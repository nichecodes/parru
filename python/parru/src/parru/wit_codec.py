"""Bounded, non-recursive TWIT v1 value codec for Python 3.15.3+.

The same source is suitable for host CPython and the Wasm64 CPython guest.

Wire format
-----------
Every document starts with b"TWIT\\x01" followed by exactly one value.
All lengths and counts are unsigned, little-endian, fixed-width u32 values.
All numeric payloads are little-endian. NaNs have one canonical encoding
per floating-point width.

Persistence
-----------
The stock shelf hooks always reject live resource references. Importing this
module does not import shelve. The direct WitDbmShelf implementation uses
the standard DBM interface without loading shelve.

Traversal
---------
Encoding uses an explicit stack of child iterators and container identities.
Decoding uses an explicit stack of suspended, non-recursive value parsers.
Neither traversal calls itself recursively.

Limits
------
The default depth, byte and value-node budgets follow the TWIT v1 contract.
Custom budgets are subject to defensive implementation ceilings.
"""

import codecs
import math
import struct
from collections.abc import MutableMapping
from dataclasses import dataclass, field, fields, is_dataclass
from enum import IntFlag, StrEnum
from typing import TYPE_CHECKING, Any, Final, Literal, Self, override
lazy from collections.abc import Callable, Generator, Iterable, Iterator
lazy from os import PathLike

if TYPE_CHECKING:
    import shelve


MAGIC: Final = b"TWIT\x01"

DEFAULT_MAX_DEPTH: Final = 64
DEFAULT_MAX_BYTES: Final = 4 * 1024 * 1024
DEFAULT_MAX_ITEMS: Final = 65_536
CALLBACK_MAX_BYTES: Final = 1024 * 1024
DEFAULT_MAX_KEY_BYTES: Final = 4_096
DEFAULT_MAX_SHELF_ENTRIES: Final = 10_000

MAX_DEPTH: Final = DEFAULT_MAX_DEPTH
MAX_BYTES: Final = DEFAULT_MAX_BYTES
MAX_ITEMS: Final = DEFAULT_MAX_ITEMS

_HARD_MAX_DEPTH: Final = 128
_HARD_MAX_BYTES: Final = 64 * 1024 * 1024
_HARD_MAX_ITEMS: Final = 1_048_576
_HARD_MAX_KEY_BYTES: Final = 65_536
_HARD_MAX_SHELF_ENTRIES: Final = 1_048_576

_CANONICAL_F32_NAN: Final = 0x7FC0_0000
_CANONICAL_F64_NAN: Final = 0x7FF8_0000_0000_0000

_U32: Final = struct.Struct("<I")
_U64: Final = struct.Struct("<Q")
_HANDLE: Final = struct.Struct("<BIIQ")

_F32_NAN_BYTES: Final = _U32.pack(_CANONICAL_F32_NAN)
_F64_NAN_BYTES: Final = _U64.pack(_CANONICAL_F64_NAN)

_MISSING: Final = object()

_UNIT: Final = 0x00
_FALSE: Final = 0x01
_TRUE: Final = 0x02
_S8: Final = 0x03
_S16: Final = 0x04
_S32: Final = 0x05
_S64: Final = 0x06
_U8: Final = 0x07
_U16: Final = 0x08
_U32_TAG: Final = 0x09
_U64_TAG: Final = 0x0A
_F32: Final = 0x0B
_F64: Final = 0x0C
_CHAR: Final = 0x0D
_STRING: Final = 0x0E
_BYTES: Final = 0x0F
_LIST: Final = 0x10
_TUPLE: Final = 0x11
_RECORD: Final = 0x12
_MAP: Final = 0x13
_VARIANT: Final = 0x14
_ENUM: Final = 0x15
_OPTION_NONE: Final = 0x16
_OPTION_SOME: Final = 0x17
_RESULT_OK: Final = 0x18
_RESULT_ERR: Final = 0x19
_FLAGS: Final = 0x1A
_RESOURCE: Final = 0x1B

_INTEGER_FORMATS: Final = (
    struct.Struct("<b"),
    struct.Struct("<h"),
    struct.Struct("<i"),
    struct.Struct("<q"),
    struct.Struct("<B"),
    struct.Struct("<H"),
    struct.Struct("<I"),
    struct.Struct("<Q"),
)

_FLOAT_FORMATS: Final = (struct.Struct("<f"), struct.Struct("<d"))
_FLOAT_NANS: Final = (_F32_NAN_BYTES, _F64_NAN_BYTES)


class WitCodecError(ValueError):
    """A value or frame violates TWIT v1 or its configured limits."""

    limit_exceeded: bool = False


def _limit_error(message: str) -> WitCodecError:
    # Keep one public exception type across the guest and host. Callers can
    # classify budget failures independently of the human-readable message.
    error = WitCodecError(message)
    error.limit_exceeded = True
    return error


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise WitCodecError(message)


def _validate_limits(
    max_depth: int,
    max_bytes: int,
    max_items: int,
    allow_resources: bool,
    allow_non_finite: bool,
) -> None:
    for name, value, ceiling in (
        ("max_depth", max_depth, _HARD_MAX_DEPTH),
        ("max_bytes", max_bytes, _HARD_MAX_BYTES),
        ("max_items", max_items, _HARD_MAX_ITEMS),
    ):
        if type(value) is not int or not 0 <= value <= ceiling:
            raise WitCodecError(f"{name} must be an integer in [0, {ceiling}]")

    if type(allow_resources) is not bool:
        raise WitCodecError("allow_resources must be a bool")

    if type(allow_non_finite) is not bool:
        raise WitCodecError("allow_non_finite must be a bool")


def _bounded_bytes(data: Any, budget: int) -> bytes:
    """Check buffer size before materializing a mutable or non-contiguous view."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise WitCodecError("expected bytes, bytearray or memoryview")

    if type(data) is bytes:
        if len(data) > budget:
            raise _limit_error("TWIT byte limit exceeded")
        return data

    try:
        with memoryview(data) as view:
            if view.nbytes > budget:
                raise _limit_error("TWIT byte limit exceeded")
            return view.tobytes()
    except WitCodecError:
        raise
    except (BufferError, TypeError, ValueError) as exc:
        raise WitCodecError("invalid or released byte buffer") from exc


def _validate_scalar_text(value: Any) -> None:
    if type(value) is not str:
        raise WitCodecError("expected a string")

    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise WitCodecError("invalid Unicode scalar in string") from exc


def _validate_identifier(value: Any) -> str:
    """Validate TWIT record field, variant case, enum case, and flag identifiers (P-P1-05)."""
    if type(value) is not str:
        raise WitCodecError("expected a string")
    _validate_scalar_text(value)
    if not value or "\0" in value:
        raise WitCodecError("TWIT identifier must be non-empty and contain no NUL bytes")
    return value


def _validate_map_key(root: Any) -> None:
    """Iteratively validate map-key admissibility matching Lane 2 wit_codec.rs (P-P1-06)."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        kind = type(current)
        if current is None or kind in (bool, int, str, bytes, Char, EnumValue, OptionNone):
            continue
        if kind in _INTEGER_TYPES:
            continue
        if kind in (float, F32, F64):
            if math.isnan(current):
                raise WitCodecError("NaN cannot be a TWIT map key")
            continue
        if kind is tuple:
            stack.extend(current)
            continue
        if kind is Some:
            stack.append(current.value)
            continue
        if kind is Variant:
            if current.payload is not _MISSING:
                stack.append(current.payload)
            continue
        if kind in (Ok, Err):
            if current.value is not _MISSING:
                stack.append(current.value)
            continue
        raise WitCodecError(f"unsupported TWIT map key type: {kind.__name__}")


def _validate_char(value: Any) -> None:
    if not isinstance(value, str) or len(value) != 1:
        raise WitCodecError("char requires exactly one Unicode scalar")

    codepoint = ord(value)
    if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
        raise WitCodecError("invalid Unicode scalar value")


class _Integer(int):
    """Base class for int-compatible, width-preserving WIT scalars."""

    __slots__ = ()

    def __new__(cls, value: int) -> Self:
        if type(value) is not int and type(value) not in _INTEGER_TYPES:
            raise WitCodecError("WIT integers require an integer without bool coercion")

        try:
            index = _INTEGER_TYPES.index(cls)
        except ValueError as exc:
            raise WitCodecError("unsupported WIT integer type") from exc

        bits = _INTEGER_FORMATS[index].size * 8
        lower = -(1 << (bits - 1)) if index < 4 else 0
        upper = lower + (1 << bits) - 1
        number = int(value)

        if not lower <= number <= upper:
            raise WitCodecError(f"{cls.__name__} requires a value in [{lower}, {upper}]")

        return int.__new__(cls, number)


class S8(_Integer):
    __slots__ = ()


class S16(_Integer):
    __slots__ = ()


class S32(_Integer):
    __slots__ = ()


class S64(_Integer):
    __slots__ = ()


class U8(_Integer):
    __slots__ = ()


class U16(_Integer):
    __slots__ = ()


class U32(_Integer):
    __slots__ = ()


class U64(_Integer):
    __slots__ = ()


_INTEGER_TYPES: Final = (S8, S16, S32, S64, U8, U16, U32, U64)


class F64(float):
    """An IEEE-754 binary64 scalar."""

    __slots__ = ()

    def __new__(cls, value: float) -> Self:
        if type(value) not in (int, float, F32, F64) and type(value) not in _INTEGER_TYPES:
            raise WitCodecError("WIT floats require a numeric scalar")

        try:
            return float.__new__(cls, value)
        except (OverflowError, ValueError) as exc:
            raise WitCodecError("floating-point value out of range") from exc


class F32(F64):
    """An IEEE-754 binary32 scalar, rounded to binary32 on construction."""

    __slots__ = ()

    def __new__(cls, value: float) -> Self:
        number = F64(value)

        try:
            rounded = _FLOAT_FORMATS[0].unpack(_FLOAT_FORMATS[0].pack(number))[0]
        except (OverflowError, struct.error) as exc:
            raise WitCodecError("f32 value out of range") from exc

        if math.isfinite(number) and not math.isfinite(rounded):
            raise WitCodecError("f32 value out of range")

        return float.__new__(cls, rounded)


class Char(str):
    """A single Unicode scalar value."""

    __slots__ = ()

    def __new__(cls, value: str) -> Self:
        _validate_char(value)
        return str.__new__(cls, value)


@dataclass(frozen=True, slots=True)
class Variant:
    """A WIT variant with a distinct absent-payload representation."""

    case: str
    payload: Any = _MISSING

    @property
    def has_payload(self) -> bool:
        return self.payload is not _MISSING


@dataclass(frozen=True, slots=True)
class EnumValue:
    """A WIT enum case."""

    case: str


@dataclass(frozen=True, slots=True)
class OptionNone:
    """Explicit WIT option::none."""


@dataclass(frozen=True, slots=True)
class Some:
    """Explicit WIT option::some, including some(unit)."""

    value: Any


@dataclass(frozen=True, slots=True)
class Ok:
    """The success arm of a WIT result."""

    value: Any = _MISSING

    @property
    def has_payload(self) -> bool:
        return self.value is not _MISSING


@dataclass(frozen=True, slots=True)
class Err:
    """The error arm of a WIT result."""

    value: Any = _MISSING

    @property
    def has_payload(self) -> bool:
        return self.value is not _MISSING


type Result = Ok | Err


@dataclass(frozen=True, slots=True)
class Record:
    """An ordered WIT record, distinct from an untyped Python map."""

    fields: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Flags:
    """An ordered sequence of distinct WIT flag names.

    Tuple input retains declaration order. Frozenset input is sorted to
    obtain deterministic output independent of the Python hash seed.
    """

    names: frozenset[str] | tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.names) not in (tuple, frozenset):
            raise WitCodecError("flags require a tuple or frozenset of names")

        if any(type(name) is not str for name in self.names):
            raise WitCodecError("flag names must be strings")

        if len(self.names) != len(set(self.names)):
            raise WitCodecError("duplicate flag name")

        if isinstance(self.names, frozenset):
            object.__setattr__(self, "names", tuple(sorted(self.names)))


@dataclass(frozen=True, slots=True)
class ResourceHandleRef:
    """A live resource identity, never a persisted capability.

    The local type_name is descriptive metadata. TWIT v1 transmits only
    ownership, type_id, rep_id and generation. The receiving runtime must
    validate those values against its own session resource table.
    """

    owned: bool
    type_id: int
    rep_id: int
    generation: int
    type_name: str = field(default="", compare=False)

    def __post_init__(self) -> None:
        _require(type(self.owned) is bool, "resource ownership must be a bool")
        _require(type(self.type_name) is str, "resource type_name must be a string")
        U32(self.type_id)
        U32(self.rep_id)
        U64(self.generation)


def to_wit_kebab(name: str) -> str:
    """Translate a Python field identifier to its ordinary WIT spelling."""
    _validate_scalar_text(name)
    return name.replace("_", "-")


def from_wit_kebab(name: str) -> str:
    """Translate an ordinary WIT field name to its Python spelling."""
    _validate_scalar_text(name)
    return name.replace("-", "_")


def intflag_to_names(value: IntFlag) -> tuple[str, ...]:
    """Return selected flag names in declaration order.

    Unknown bits and ambiguous normalized names are rejected.
    """
    if not isinstance(value, IntFlag):
        raise WitCodecError("expected an IntFlag instance")

    number = int(value)
    if number < 0:
        raise WitCodecError("negative flag mask")

    selected: list[str] = []
    covered = 0
    declared: set[str] = set()

    for member in type(value):
        name = member.name
        if name is None:
            raise WitCodecError("unnamed IntFlag member")

        normalized = name.lower().replace("_", "-")
        if normalized in declared:
            raise WitCodecError("ambiguous IntFlag declaration")

        declared.add(normalized)
        bits = int(member)

        if number & bits:
            covered |= bits
            selected.append(normalized)

    if covered != number:
        raise WitCodecError("unknown IntFlag bits")

    return tuple(selected)


def names_to_intflag[T: IntFlag](cls: type[T], names: Iterable[str] | Flags) -> T:
    """Construct an IntFlag from canonical WIT flag names."""
    if not isinstance(cls, type) or not issubclass(cls, IntFlag):
        raise WitCodecError("expected an IntFlag class")

    if isinstance(names, Flags):
        names = names.names

    if isinstance(names, (str, bytes, bytearray)):
        raise WitCodecError("expected a sequence of flag names")

    mapping: dict[str, int] = {}

    for member in cls:
        name = member.name
        if name is None:
            raise WitCodecError("unnamed IntFlag member")

        normalized = name.lower().replace("_", "-")
        if normalized in mapping:
            raise WitCodecError("ambiguous IntFlag declaration")

        mapping[normalized] = int(member)

    result = 0
    seen: set[str] = set()

    for name in names:
        if type(name) is not str or name not in mapping:
            raise WitCodecError("unknown flag name")
        if name in seen:
            raise WitCodecError("duplicate flag name")

        seen.add(name)
        result |= mapping[name]

    return cls(result)


def dataclass_to_record(value: Any) -> Record:
    """Project a dataclass to a WIT record without recursive conversion."""
    if isinstance(value, (type, ResourceHandleRef)) or not is_dataclass(value):
        raise WitCodecError("expected a dataclass instance")

    result: dict[str, Any] = {}

    for descriptor in fields(value):
        name = to_wit_kebab(descriptor.name)

        if name in result:
            raise WitCodecError("duplicate normalized dataclass field")

        try:
            result[name] = getattr(value, descriptor.name)
        except AttributeError as exc:
            raise WitCodecError("uninitialized dataclass field") from exc

    return Record(result)


def decode_dataclass[T](cls: type[T], value: Record | dict[str, Any]) -> T:
    """Explicitly reconstruct a caller-selected dataclass.

    No type or constructor is selected by wire data. Nested records stay
    ordinary Record values until the caller explicitly converts them.
    """
    if not isinstance(cls, type) or not is_dataclass(cls) or issubclass(cls, ResourceHandleRef):
        raise WitCodecError("expected a non-resource dataclass class")

    source = value.fields if isinstance(value, Record) else value
    if type(source) is not dict:
        raise WitCodecError("expected a Record or dictionary")

    descriptors = fields(cls)

    if any(not descriptor.init for descriptor in descriptors):
        raise WitCodecError("dataclass reconstruction requires initializer fields")

    python_names = {descriptor.name for descriptor in descriptors}
    wit_names = {to_wit_kebab(name) for name in python_names}

    if len(wit_names) != len(python_names):
        raise WitCodecError("ambiguous dataclass field mapping")

    if any(type(name) is not str for name in source):
        raise WitCodecError("record field names must be strings")

    incoming = set(source)

    if incoming == python_names:
        arguments = dict(source)
    elif incoming == wit_names:
        arguments = {from_wit_kebab(name): item for name, item in source.items()}
    else:
        raise WitCodecError("missing, mixed, ambiguous or unexpected record fields")

    if len(arguments) != len(source) or set(arguments) != python_names:
        raise WitCodecError("ambiguous normalized record fields")

    try:
        return cls(**arguments)
    except (TypeError, ValueError) as exc:
        raise WitCodecError("invalid dataclass initializer arguments") from exc


record_to_dataclass = decode_dataclass


class _Encoder:
    """Iterative depth-first encoder with explicit container exit frames."""

    __slots__ = (
        "active_ids",
        "allow_non_finite",
        "allow_resources",
        "key_depth",
        "max_bytes",
        "max_depth",
        "out",
        "remaining",
        "stack",
    )

    def __init__(
        self,
        max_depth: int,
        max_bytes: int,
        max_items: int,
        allow_resources: bool,
        allow_non_finite: bool,
    ) -> None:
        self.max_depth = max_depth
        self.max_bytes = max_bytes
        self.remaining = max_items
        self.allow_resources = allow_resources
        self.allow_non_finite = allow_non_finite

        self.out = bytearray()
        self.active_ids: set[int] = set()
        self.key_depth = 0

        # A frame retains its owner so its identity cannot be reused while
        # the container is open. Exhausting the iterator executes its exit.
        self.stack: list[tuple[Any, Iterator[Any]]] = []

    def _reserve(self, size: int) -> None:
        if size < 0 or size > self.max_bytes - len(self.out):
            raise _limit_error("TWIT byte limit exceeded")

    def _put(self, data: bytes) -> None:
        self._reserve(len(data))
        self.out.extend(data)

    def _tag(self, tag: int) -> None:
        self._reserve(1)
        self.out.append(tag)

    def _u32(self, value: int) -> None:
        if not 0 <= value <= 0xFFFF_FFFF:
            raise _limit_error("length or count exceeds u32")
        self._put(_U32.pack(value))

    def _blob(self, data: bytes) -> None:
        self._reserve(4 + len(data))
        self._u32(len(data))
        self._put(data)

    def _text(self, value: str) -> None:
        if type(value) is not str:
            raise WitCodecError("expected a plain UTF-8 string")

        # Each Unicode code point requires at least one UTF-8 byte.
        self._reserve(4 + len(value))

        try:
            data = value.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise WitCodecError("invalid Unicode string") from exc

        self._blob(data)

    def _count(self, count: int, *, nodes_per_entry: int = 1) -> None:
        if count < 0 or count > self.remaining // nodes_per_entry:
            raise _limit_error("TWIT item limit exceeded")
        self._u32(count)

    def _enter(self, owner: Any, children: Iterator[Any]) -> None:
        identity = id(owner)

        if identity in self.active_ids:
            raise WitCodecError("cyclic TWIT value")

        if len(self.active_ids) >= self.max_depth:
            raise _limit_error("TWIT depth limit exceeded")

        self.active_ids.add(identity)
        self.stack.append((owner, children))

    def _record_children(self, mapping: dict[str, Any]) -> Iterator[Any]:
        for name, value in mapping.items():
            self._text(_validate_identifier(name))
            yield value

    def _map_children(self, mapping: dict[Any, Any]) -> Iterator[Any]:
        # Python dictionaries already enforce ordinary Python key equality.
        # Canonical wire comparison additionally catches distinct NaN objects
        # and different Python representations of the same WIT key.
        seen: set[bytes] = set()

        for key, value in mapping.items():
            start = len(self.out)
            self.key_depth += 1
            yield key
            self.key_depth -= 1

            encoded_key = bytes(self.out[start:])
            if encoded_key in seen:
                raise WitCodecError("duplicate canonical map key")

            seen.add(encoded_key)
            yield value

    def _integer(self, value: int) -> None:
        if type(value) is int:
            if -(1 << 63) <= value < 1 << 63:
                index = 3
            elif 1 << 63 <= value < 1 << 64:
                index = 7
            else:
                raise WitCodecError("integer outside the TWIT signed/unsigned 64-bit range")
        else:
            index = _INTEGER_TYPES.index(type(value))

        self._tag(_S8 + index)

        try:
            self._put(_INTEGER_FORMATS[index].pack(value))
        except (OverflowError, struct.error) as exc:
            raise WitCodecError("integer outside its declared width") from exc

    def _floating(self, value: float) -> None:
        index = 0 if type(value) is F32 else 1

        if self.key_depth and math.isnan(value):
            raise WitCodecError("NaN cannot be a TWIT map key")

        if not self.allow_non_finite and not math.isfinite(value):
            raise WitCodecError("non-finite float rejected")

        self._tag(_F32 + index)

        if math.isnan(value):
            self._put(_FLOAT_NANS[index])
            return

        try:
            self._put(_FLOAT_FORMATS[index].pack(value))
        except (OverflowError, struct.error) as exc:
            raise WitCodecError("float outside its declared width") from exc

    def _flags(self, names: tuple[str, ...] | frozenset[str]) -> None:
        if self.key_depth:
            raise WitCodecError("flags cannot be a TWIT map key")

        if type(names) not in (tuple, frozenset):
            raise WitCodecError("invalid flags container")

        if len(names) > self.remaining:
            raise _limit_error("flag count exceeds remaining item budget")

        for name in names:
            _validate_identifier(name)

        if len(names) != len(set(names)):
            raise WitCodecError("duplicate flag name")

        self.remaining -= len(names)
        ordered = tuple(sorted(names)) if isinstance(names, frozenset) else names

        self._tag(_FLAGS)
        self._u32(len(ordered))

        for name in ordered:
            self._text(name)

    def _resource(self, value: ResourceHandleRef) -> None:
        if not self.allow_resources:
            raise WitCodecError("resource handles are forbidden in persistent TWIT values")

        if self.key_depth:
            raise WitCodecError("resource handle cannot be a TWIT map key")

        if type(value) is not ResourceHandleRef:
            raise WitCodecError("unsupported resource reference subclass")

        value.__post_init__()
        self._tag(_RESOURCE)

        try:
            payload = _HANDLE.pack(
                int(value.owned),
                value.type_id,
                value.rep_id,
                value.generation,
            )
        except (OverflowError, struct.error) as exc:
            raise WitCodecError("invalid resource reference") from exc

        self._put(payload)

    def _wrapper(self, value: Variant | Some | Ok | Err) -> None:
        if isinstance(value, Variant):
            self._tag(_VARIANT)
            self._text(_validate_identifier(value.case))
            child = value.payload
            has_presence = True
        elif isinstance(value, Some):
            self._tag(_OPTION_SOME)
            child = value.value
            has_presence = False
        elif isinstance(value, Ok):
            self._tag(_RESULT_OK)
            child = value.value
            has_presence = True
        else:
            self._tag(_RESULT_ERR)
            child = value.value
            has_presence = True

        if has_presence:
            self._tag(int(child is not _MISSING))
            if child is _MISSING:
                return

        if self.remaining < 1:
            raise _limit_error("TWIT item limit exceeded")

        self._enter(value, iter((child,)))

    def _visit(self, value: Any) -> None:
        if self.remaining <= 0:
            raise _limit_error("TWIT item limit exceeded")

        self.remaining -= 1
        kind = type(value)

        if value is None:
            self._tag(_UNIT)
            return

        if kind is bool:
            self._tag(_TRUE if value else _FALSE)
            return

        if kind is int or kind in _INTEGER_TYPES:
            self._integer(value)
            return

        if kind in (float, F32, F64):
            self._floating(value)
            return

        if kind is Char:
            _validate_char(value)
            self._tag(_CHAR)
            self._u32(ord(value))
            return

        if kind is str:
            self._tag(_STRING)
            self._text(value)
            return

        if kind in (bytes, bytearray, memoryview):
            self._tag(_BYTES)
            available = self.max_bytes - len(self.out) - 4
            self._blob(_bounded_bytes(value, available))
            return

        if isinstance(value, ResourceHandleRef):
            self._resource(value)
            return

        if kind is EnumValue:
            self._tag(_ENUM)
            self._text(_validate_identifier(value.case))
            return

        if isinstance(value, StrEnum):
            self._tag(_ENUM)
            self._text(_validate_identifier(value.value))
            return

        if isinstance(value, IntFlag):
            self._flags(intflag_to_names(value))
            return

        if kind is Flags:
            self._flags(value.names)
            return

        if kind is OptionNone:
            self._tag(_OPTION_NONE)
            return

        if kind in (Variant, Some, Ok, Err):
            self._wrapper(value)
            return

        if kind is list:
            if self.key_depth:
                raise WitCodecError("list cannot be a map key")

            self._tag(_LIST)
            self._count(len(value))
            self._enter(value, iter(value))
            return

        if kind is tuple:
            self._tag(_TUPLE)
            self._count(len(value))
            self._enter(value, iter(value))
            return

        if kind is dict:
            if self.key_depth:
                raise WitCodecError("map cannot be a map key")

            self._tag(_MAP)
            self._count(len(value), nodes_per_entry=2)
            self._enter(value, self._map_children(value))
            return

        if kind is Record:
            if self.key_depth:
                raise WitCodecError("record cannot be a map key")

            mapping = value.fields
            if type(mapping) is not dict:
                raise WitCodecError("record requires a dictionary of fields")

            self._tag(_RECORD)
            self._count(len(mapping))
            self._enter(value, self._record_children(mapping))
            return

        if not isinstance(value, type) and is_dataclass(value):
            if self.key_depth:
                raise WitCodecError("dataclass record cannot be a map key")

            if id(value) in self.active_ids:
                raise WitCodecError("cyclic dataclass value")

            if len(self.active_ids) >= self.max_depth:
                raise _limit_error("TWIT depth limit exceeded")

            descriptors = fields(value)
            if len(descriptors) > self.remaining:
                raise _limit_error("dataclass exceeds remaining item budget")

            mapping = dataclass_to_record(value).fields

            self._tag(_RECORD)
            self._count(len(mapping))
            self._enter(value, self._record_children(mapping))
            return

        raise WitCodecError("unsupported Python value")

    def run(self, value: Any) -> bytes:
        self._put(MAGIC)
        self._visit(value)

        while self.stack:
            owner, children = self.stack[-1]

            try:
                child = next(children)
            except StopIteration:
                # Explicit exit frame. A shared reference can now be entered
                # again from another branch without being mistaken for a cycle.
                self.stack.pop()
                self.active_ids.remove(id(owner))
            except RuntimeError as exc:
                raise WitCodecError("container changed during encoding") from exc
            else:
                self._visit(child)

        return bytes(self.out)


def encode(
    value: Any,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_items: int = DEFAULT_MAX_ITEMS,
    allow_resources: bool = False,
    allow_non_finite: bool = True,
) -> bytes:
    """Encode one Python value as a complete TWIT v1 document.

    Plain integers use S64 whenever representable and U64 above that range.
    Explicit scalar wrappers preserve their precise WIT width.
    """
    _validate_limits(
        max_depth,
        max_bytes,
        max_items,
        allow_resources,
        allow_non_finite,
    )

    writer = _Encoder(
        max_depth,
        max_bytes,
        max_items,
        allow_resources,
        allow_non_finite,
    )
    return writer.run(value)


class _Decoder:
    """Bounded reader whose child parsers are advanced by an explicit stack."""

    __slots__ = (
        "allow_non_finite",
        "allow_resources",
        "data",
        "max_depth",
        "pos",
        "remaining",
    )

    def __init__(
        self,
        data: bytes,
        max_depth: int,
        max_items: int,
        allow_resources: bool,
        allow_non_finite: bool,
    ) -> None:
        self.data = data
        self.pos = 0
        self.max_depth = max_depth
        self.remaining = max_items
        self.allow_resources = allow_resources
        self.allow_non_finite = allow_non_finite

    def _take(self, length: int) -> bytes:
        if length < 0 or length > len(self.data) - self.pos:
            raise WitCodecError("truncated TWIT frame")

        start = self.pos
        self.pos += length
        return self.data[start : self.pos]

    def _byte(self) -> int:
        if self.pos >= len(self.data):
            raise WitCodecError("truncated TWIT frame")

        value = self.data[self.pos]
        self.pos += 1
        return value

    def _u32(self) -> int:
        return int(_U32.unpack(self._take(4))[0])

    def _bit(self) -> bool:
        value = self._byte()
        if value not in (0, 1):
            raise WitCodecError("invalid TWIT presence or ownership byte")
        return bool(value)

    def _text(self) -> str:
        size = self._u32()
        raw = self._take(size)

        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise WitCodecError("invalid UTF-8 in TWIT document") from exc

    def _enter(self, depth: int) -> None:
        if depth >= self.max_depth:
            raise _limit_error("TWIT depth limit exceeded")

    def _count(self, nodes_per_entry: int, minimum_bytes: int) -> int:
        count = self._u32()

        if count > self.remaining // nodes_per_entry:
            raise _limit_error("declared count exceeds remaining TWIT item budget")

        if count > (len(self.data) - self.pos) // minimum_bytes:
            raise WitCodecError("declared count exceeds remaining TWIT byte budget")

        return count

    def _float(self, tag: int) -> F32 | F64:
        index = tag - _F32
        layout = _FLOAT_FORMATS[index]
        bits = self._take(layout.size)
        number = layout.unpack(bits)[0]

        if math.isnan(number) and bits != _FLOAT_NANS[index]:
            raise WitCodecError("non-canonical TWIT NaN")

        if not self.allow_non_finite and not math.isfinite(number):
            raise WitCodecError("non-finite float rejected")

        return F32(number) if index == 0 else F64(number)

    def _resource(self) -> ResourceHandleRef:
        if not self.allow_resources:
            raise WitCodecError("resource handles are forbidden in persistent TWIT values")

        owned = self._bit()
        type_id = self._u32()
        rep_id = self._u32()
        generation = _U64.unpack(self._take(8))[0]

        return ResourceHandleRef(
            owned=owned,
            type_id=type_id,
            rep_id=rep_id,
            generation=generation,
        )

    def _flags(self) -> Flags:
        count = self._count(1, 4)
        self.remaining -= count
        names: list[str] = []
        seen: set[str] = set()

        for _ in range(count):
            name = _validate_identifier(self._text())

            if name in seen:
                raise WitCodecError("duplicate flag name")

            seen.add(name)
            names.append(name)

        return Flags(tuple(names))

    def _node(self, depth: int) -> Generator[None, Any, Any]:
        """Parse one node, yielding whenever another node must be parsed.

        A yield requests a child from the outer driver. No generator invokes
        this method or delegates parsing to another generator.
        """
        if self.remaining <= 0:
            raise _limit_error("TWIT item limit exceeded")

        self.remaining -= 1
        tag = self._byte()

        if tag == _UNIT:
            return None

        if tag == _FALSE:
            return False

        if tag == _TRUE:
            return True

        if _S8 <= tag <= _U64_TAG:
            index = tag - _S8
            layout = _INTEGER_FORMATS[index]
            number = layout.unpack(self._take(layout.size))[0]
            return _INTEGER_TYPES[index](number)

        if tag in (_F32, _F64):
            return self._float(tag)

        if tag == _CHAR:
            codepoint = self._u32()

            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise WitCodecError("invalid Unicode scalar value")

            return Char(chr(codepoint))

        if tag == _STRING:
            return self._text()

        if tag == _BYTES:
            length = self._u32()
            return self._take(length)

        if tag in (_LIST, _TUPLE):
            self._enter(depth)
            count = self._count(1, 1)

            # Only allocate after both count checks have succeeded.
            items: list[Any] = []

            for _ in range(count):
                child = yield
                items.append(child)

            return items if tag == _LIST else tuple(items)

        if tag == _RECORD:
            self._enter(depth)

            # Every field needs a u32 name length and at least one value tag.
            count = self._count(1, 5)
            record: dict[str, Any] = {}

            for _ in range(count):
                name = _validate_identifier(self._text())

                if name in record:
                    raise WitCodecError("duplicate record field")

                child = yield
                record[name] = child

            return Record(record)

        if tag == _MAP:
            self._enter(depth)

            # Every entry contains two tagged value nodes.
            count = self._count(2, 2)
            mapping: dict[Any, Any] = {}
            encoded_keys: set[bytes] = set()

            for _ in range(count):
                start = self.pos
                key = yield
                wire_key = self.data[start : self.pos]

                _validate_map_key(key)

                if wire_key in encoded_keys:
                    raise WitCodecError("duplicate canonical map key")

                try:
                    duplicate = key in mapping
                except (TypeError, RecursionError) as exc:
                    raise WitCodecError("map key is not safely hashable") from exc

                if duplicate:
                    raise WitCodecError("duplicate map key")

                encoded_keys.add(wire_key)
                child = yield

                try:
                    mapping[key] = child
                except (TypeError, RecursionError) as exc:
                    raise WitCodecError("invalid map key") from exc

            return mapping

        if tag == _VARIANT:
            case = _validate_identifier(self._text())

            if not self._bit():
                return Variant(case)

            self._enter(depth)
            if self.remaining < 1:
                raise _limit_error("TWIT item limit exceeded")
            if self.pos >= len(self.data):
                raise WitCodecError("missing variant payload")

            child = yield
            return Variant(case, child)

        if tag == _ENUM:
            return EnumValue(_validate_identifier(self._text()))

        if tag == _OPTION_NONE:
            return OptionNone()

        if tag == _OPTION_SOME:
            self._enter(depth)

            if self.remaining < 1:
                raise _limit_error("TWIT item limit exceeded")
            if self.pos >= len(self.data):
                raise WitCodecError("missing option payload")

            child = yield
            return Some(child)

        if tag in (_RESULT_OK, _RESULT_ERR):
            present = self._bit()

            if not present:
                return Ok() if tag == _RESULT_OK else Err()

            self._enter(depth)

            if self.remaining < 1:
                raise _limit_error("TWIT item limit exceeded")
            if self.pos >= len(self.data):
                raise WitCodecError("missing result payload")

            child = yield
            return Ok(child) if tag == _RESULT_OK else Err(child)

        if tag == _FLAGS:
            return self._flags()

        if tag == _RESOURCE:
            return self._resource()

        raise WitCodecError(f"unknown TWIT v1 tag 0x{tag:02x}")

    def run(self) -> Any:
        if self._take(len(MAGIC)) != MAGIC:
            raise WitCodecError("invalid TWIT magic or version")

        stack: list[Generator[None, Any, Any]] = [self._node(0)]
        value: Any = None

        while stack:
            current = stack[-1]

            try:
                current.send(value)
            except StopIteration as completed:
                stack.pop()
                value = completed.value
            else:
                # Depth equals the number of enclosing unfinished values.
                stack.append(self._node(len(stack)))
                value = None

        if self.pos != len(self.data):
            raise WitCodecError("trailing bytes after TWIT root value")

        return value


def decode(
    data: bytes | bytearray | memoryview,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_items: int = DEFAULT_MAX_ITEMS,
    allow_resources: bool = False,
    allow_non_finite: bool = True,
) -> Any:
    """Decode exactly one complete TWIT v1 document.

    Scalar widths are retained through int-compatible and float-compatible
    wrappers. Explicit option, variant and result payload presence survives
    round trips.
    """
    _validate_limits(
        max_depth,
        max_bytes,
        max_items,
        allow_resources,
        allow_non_finite,
    )

    raw = _bounded_bytes(data, max_bytes)

    reader = _Decoder(
        raw,
        max_depth,
        max_items,
        allow_resources,
        allow_non_finite,
    )

    return reader.run()


def wit_shelve_serializer(value: Any, protocol: int | None = None) -> bytes:
    """Python 3.15.3 shelf serializer accepting its required protocol argument.

    TWIT has its own wire version. The shelf protocol never changes the
    resulting bytes.
    """
    return encode(value, allow_resources=False)


def wit_shelve_deserializer(data: bytes) -> Any:
    """Python 3.15.3 shelf deserializer for a single TWIT document."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise WitCodecError("shelf value must be a byte buffer")

    return decode(
        _bounded_bytes(data, DEFAULT_MAX_BYTES),
        allow_resources=False,
    )


shelve_serializer = wit_shelve_serializer
shelve_deserializer = wit_shelve_deserializer


def make_shelve_codec(
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_items: int = DEFAULT_MAX_ITEMS,
    allow_non_finite: bool = True,
) -> tuple[Callable[..., bytes], Callable[[bytes], Any]]:
    """Return paired shelf hooks with fixed, resource-free TWIT limits."""
    _validate_limits(
        max_depth,
        max_bytes,
        max_items,
        False,
        allow_non_finite,
    )

    def serializer(value: Any, protocol: int | None = None) -> bytes:
        return encode(
            value,
            max_depth=max_depth,
            max_bytes=max_bytes,
            max_items=max_items,
            allow_resources=False,
            allow_non_finite=allow_non_finite,
        )

    def deserializer(data: bytes) -> Any:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise WitCodecError("shelf value must be a byte buffer")

        return decode(
            data,
            max_depth=max_depth,
            max_bytes=max_bytes,
            max_items=max_items,
            allow_resources=False,
            allow_non_finite=allow_non_finite,
        )

    return serializer, deserializer


def _validate_shelf_options(
    flag: str,
    keyencoding: str,
    writeback: bool,
) -> None:
    if type(flag) is not str or flag not in ("r", "w", "c", "n"):
        raise ValueError("shelf flag must be one of 'r', 'w', 'c' or 'n'")

    if type(writeback) is not bool:
        raise TypeError("writeback must be a bool")

    if type(keyencoding) is not str or not keyencoding:
        raise ValueError("keyencoding must be a nonempty encoding name")

    try:
        codecs.lookup(keyencoding)
        "".encode(keyencoding).decode(keyencoding)
    except (LookupError, UnicodeError, TypeError) as exc:
        raise ValueError("invalid shelf key encoding") from exc


type _ShelfFlag = Literal["r", "w", "c", "n"]


def open_safe_shelf(
    filename: str | PathLike[str],
    flag: _ShelfFlag = "c",
    *,
    writeback: bool = False,
    keyencoding: str = "utf-8",
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_items: int = DEFAULT_MAX_ITEMS,
    allow_non_finite: bool = True,
) -> shelve.Shelf[Any]:
    """Open a Python 3.15.3 DBM shelf using paired TWIT hooks.

    A writeback assignment enters the cache only after the encoded value is
    stored. If an in-place mutation breaks the TWIT contract, sync() rejects
    the mutation and evicts that entry so the last stored value can be read.

    Use WitDbmShelf when importing the stock shelf implementation itself
    is undesirable.
    """
    _validate_shelf_options(flag, keyencoding, writeback)

    serializer, deserializer = make_shelve_codec(
        max_depth=max_depth,
        max_bytes=max_bytes,
        max_items=max_items,
        allow_non_finite=allow_non_finite,
    )

    import shelve

    class _WitShelf(shelve.DbfilenameShelf[Any]):
        # CPython's Shelf.__setitem__ populates its cache before encoding.
        # Keep its hooks and read path but publish writes in the opposite order.
        @override
        def __setitem__(self, key: str, value: Any) -> None:
            state: Any = self
            data = state.serializer(value, state._protocol)
            state.dict[key.encode(state.keyencoding)] = data
            if state.writeback:
                state.cache[key] = value

        @override
        def sync(self) -> None:
            state: Any = self
            first_error: WitCodecError | None = None
            if state.writeback and state.cache:
                for key, value in list(state.cache.items()):
                    try:
                        self[key] = value
                    except WitCodecError as exc:
                        state.cache.pop(key, None)
                        if first_error is None:
                            first_error = exc
                if first_error is None:
                    state.cache.clear()
                else:
                    # Flush valid remaining entries out of the cache while leaving
                    # rejected entries evicted so callers can never read stale
                    # invalid objects back (`P1-F`).
                    state.cache.clear()
            super().sync()
            if first_error is not None:
                raise first_error

        @override
        def close(self) -> None:
            state: Any = self
            closed_cls: Any = getattr(shelve, "_ClosedDict", None)
            if getattr(state, "dict", None) is None or (
                closed_cls is not None and isinstance(state.dict, closed_cls)
            ):
                return
            sync_error: BaseException | None = None
            try:
                self.sync()
            except BaseException as exc:
                sync_error = exc
            finally:
                state.cache.clear()
                try:
                    db = state.dict
                    if hasattr(db, "close"):
                        db.close()
                finally:
                    state.dict = closed_cls() if closed_cls is not None else None
            if sync_error is not None:
                raise sync_error

    shelf = _WitShelf(
        filename,
        flag=flag,
        writeback=writeback,
        serializer=serializer,
        deserializer=deserializer,
    )

    try:
        # Python 3.15.3 exposes this setting on Shelf but omits it from
        # the shelve.open and DbfilenameShelf constructor signatures.
        shelf_obj: Any = shelf
        shelf_obj.keyencoding = keyencoding
    except BaseException:
        shelf.close()
        raise

    return shelf


class WitDbmShelf(MutableMapping[str, Any]):
    """A direct, resource-free, TWIT-backed DBM shelf.

    This implementation imports dbm only when opened and has no dependency
    on the stock shelf implementation. Each assignment is validated and
    encoded before the database is changed.

    Values are write-through. Mutating a returned mutable value requires
    assigning it back to persist the change. No aggregate value cache is
    retained. The entry limit applies to the database at open and on each
    insertion. As with dbm itself, callers must serialize concurrent access.

    Keys use the configured text encoding. Values use complete TWIT v1
    documents, making the database interoperable with open_safe_shelf
    when both callers use the same DBM backend and key encoding.
    """

    __slots__ = (
        "_db",
        "_deserialize",
        "_keyencoding",
        "_max_entries",
        "_max_key_bytes",
        "_readonly",
        "_serialize",
    )

    def __init__(
        self,
        filename: str | PathLike[str],
        flag: _ShelfFlag = "c",
        *,
        mode: int = 0o600,
        keyencoding: str = "utf-8",
        max_key_bytes: int = DEFAULT_MAX_KEY_BYTES,
        max_entries: int = DEFAULT_MAX_SHELF_ENTRIES,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_items: int = DEFAULT_MAX_ITEMS,
        allow_non_finite: bool = True,
    ) -> None:
        _validate_shelf_options(flag, keyencoding, False)

        if type(mode) is not int or not 0 <= mode <= 0o777:
            raise ValueError("mode must be a valid DBM permission mask")

        if type(max_key_bytes) is not int or not 1 <= max_key_bytes <= _HARD_MAX_KEY_BYTES:
            raise ValueError("invalid DBM key byte limit")

        if type(max_entries) is not int or not 1 <= max_entries <= _HARD_MAX_SHELF_ENTRIES:
            raise ValueError("invalid DBM entry count limit")

        serializer, deserializer = make_shelve_codec(
            max_depth=max_depth,
            max_bytes=max_bytes,
            max_items=max_items,
            allow_non_finite=allow_non_finite,
        )

        self._serialize = serializer
        self._deserialize = deserializer
        self._keyencoding = keyencoding
        self._max_entries = max_entries
        self._max_key_bytes = max_key_bytes
        self._readonly = flag == "r"
        self._db: Any | None = None

        import dbm

        database = dbm.open(filename, flag, mode)  # noqa: SIM115
        try:
            if len(database) > max_entries:
                raise _limit_error("DBM entry count limit exceeded")
        except BaseException:
            database.close()
            raise
        self._db = database

    @property
    def closed(self) -> bool:
        """Whether this database handle has been closed."""
        return self._db is None

    @property
    def keyencoding(self) -> str:
        return self._keyencoding

    @property
    def max_key_bytes(self) -> int:
        return self._max_key_bytes

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def writeback(self) -> bool:
        """Direct DBM shelves do not retain a mutable value cache."""
        return False

    def _require_open(self) -> Any:
        database = self._db

        if database is None:
            raise ValueError("operation on a closed WitDbmShelf")

        return database

    def _require_writable(self) -> Any:
        database = self._require_open()

        if self._readonly:
            raise PermissionError("WitDbmShelf is read-only")

        return database

    def _encode_key(self, key: str) -> bytes:
        if type(key) is not str:
            raise TypeError("WitDbmShelf keys must be strings")

        if len(key) > self._max_key_bytes:
            raise _limit_error("DBM key exceeds its byte limit")

        try:
            encoded = key.encode(self._keyencoding, errors="strict")
        except UnicodeError as exc:
            raise WitCodecError("invalid DBM text key") from exc

        if len(encoded) > self._max_key_bytes:
            raise _limit_error("DBM key exceeds its byte limit")

        return encoded

    def _decode_key(self, key: bytes) -> str:
        raw = _bounded_bytes(key, self._max_key_bytes)

        try:
            return raw.decode(self._keyencoding, errors="strict")
        except UnicodeError as exc:
            raise WitCodecError("invalid encoded DBM key") from exc

    @override
    def __getitem__(self, key: str) -> Any:
        database = self._require_open()
        encoded_key = self._encode_key(key)

        try:
            raw = database[encoded_key]
        except KeyError:
            raise KeyError(key) from None

        return self._deserialize(raw)

    @override
    def __setitem__(self, key: str, value: Any) -> None:
        database = self._require_writable()
        encoded_key = self._encode_key(key)

        # Serialization completes before any mutation of the DBM backend.
        encoded_value = self._serialize(value, None)
        if encoded_key not in database and len(database) >= self._max_entries:
            raise _limit_error("DBM entry count limit exceeded")
        database[encoded_key] = encoded_value

    @override
    def __delitem__(self, key: str) -> None:
        database = self._require_writable()
        encoded_key = self._encode_key(key)

        try:
            del database[encoded_key]
        except KeyError:
            raise KeyError(key) from None

    @override
    def __contains__(self, key: object) -> bool:
        database = self._require_open()

        if type(key) is not str:
            return False

        return self._encode_key(key) in database

    @override
    def __iter__(self) -> Iterator[str]:
        database = self._require_open()

        for raw_key in list(database.keys()):
            yield self._decode_key(raw_key)

    @override
    def __len__(self) -> int:
        return len(self._require_open())

    @override
    def clear(self) -> None:
        """Remove all entries without deserializing their values."""
        database = self._require_writable()

        for raw_key in list(database.keys()):
            del database[raw_key]

    def sync(self) -> None:
        """Flush the backend when it supplies an explicit synchronization API."""
        database = self._require_open()
        synchronize = getattr(database, "sync", None)

        if synchronize is not None and not self._readonly:
            synchronize()

    def close(self) -> None:
        """Flush and release the DBM handle. Repeated close calls are harmless."""
        database = self._db

        if database is None:
            return

        try:
            self.sync()
        finally:
            self._db = None
            database.close()

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def open_wit_store(
    filename: str | PathLike[str],
    flag: _ShelfFlag = "c",
    *,
    mode: int = 0o600,
    keyencoding: str = "utf-8",
    max_key_bytes: int = DEFAULT_MAX_KEY_BYTES,
    max_entries: int = DEFAULT_MAX_SHELF_ENTRIES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_items: int = DEFAULT_MAX_ITEMS,
    allow_non_finite: bool = True,
) -> WitDbmShelf:
    """Open a direct DBM-backed TWIT shelf with write-through semantics."""
    return WitDbmShelf(
        filename,
        flag,
        mode=mode,
        keyencoding=keyencoding,
        max_key_bytes=max_key_bytes,
        max_entries=max_entries,
        max_depth=max_depth,
        max_bytes=max_bytes,
        max_items=max_items,
        allow_non_finite=allow_non_finite,
    )


def golden_test_vectors() -> list[tuple[str, Any, bytes, bool]]:
    """Return deterministic, independently specified TWIT v1 test vectors.

    Every tuple contains the vector name, input value, complete expected
    document and whether resource decoding must be enabled.

    The first 28 entries are in tag order from 0x00 through 0x1B.
    The remaining entries cover borrowed ownership and canonical NaNs.

    Expected bodies are hand-authored hexadecimal literals. They are
    deliberately independent of the encoder and its struct layouts.
    """
    rows: list[tuple[str, Any, str, bool]] = [
        ("unit", None, "00", False),
        ("bool-false", False, "01", False),
        ("bool-true", True, "02", False),
        ("s8", S8(-2), "03fe", False),
        ("s16", S16(-2), "04feff", False),
        ("s32", S32(-2), "05feffffff", False),
        ("s64", S64(-2), "06feffffffffffffff", False),
        ("u8", U8(255), "07ff", False),
        ("u16", U16(0x1234), "083412", False),
        ("u32", U32(0x12345678), "0978563412", False),
        ("u64", U64(1 << 63), "0a0000000000000080", False),
        ("f32", F32(1.5), "0b0000c03f", False),
        ("f64-negative-zero", F64(-0.0), "0c0000000000000080", False),
        ("char", Char("😀"), "0d00f60100", False),
        ("string", "é", "0e02000000c3a9", False),
        ("bytes", b"\x00\xff", "0f0200000000ff", False),
        ("list", [True], "100100000002", False),
        ("tuple", (None, False), "11020000000001", False),
        ("record", Record({"x": True}), "1201000000010000007802", False),
        ("map", {"x": None}, "13010000000e010000007800", False),
        ("variant", Variant("x", None), "1401000000780100", False),
        ("enum", EnumValue("x"), "150100000078", False),
        ("option-none", OptionNone(), "16", False),
        ("option-some", Some(None), "1700", False),
        ("result-ok", Ok(), "1800", False),
        ("result-err", Err(False), "190101", False),
        (
            "flags",
            Flags(("a", "b")),
            "1a0200000001000000610100000062",
            False,
        ),
        (
            "resource-own",
            ResourceHandleRef(True, 1, 2, 3),
            "1b0101000000020000000300000000000000",
            True,
        ),
        (
            "resource-borrow",
            ResourceHandleRef(False, 1, 2, 3),
            "1b0001000000020000000300000000000000",
            True,
        ),
        ("f32-canonical-nan", F32(math.nan), "0b0000c07f", False),
        ("f64-canonical-nan", F64(math.nan), "0c000000000000f87f", False),
    ]

    return [
        (name, value, b"TWIT\x01" + bytes.fromhex(body), allow_resources)
        for name, value, body, allow_resources in rows
    ]


def _unwrap_children(value: Any) -> Iterator[Any] | None:
    kind = type(value)
    if kind in (list, tuple):
        return iter(value)
    if kind is dict:
        return (item for pair in value.items() for item in pair)
    if kind is Record:
        return iter(value.fields.values())
    if kind is Variant and value.has_payload:
        return iter((value.payload,))
    if kind is Some or (kind in (Ok, Err) and value.has_payload):
        return iter((value.value,))
    return None


def _unwrap_container(owner: Any, items: list[Any]) -> Any:
    kind = type(owner)
    if kind is list:
        return items
    if kind is tuple:
        return tuple(items)
    if kind is Record:
        return Record(dict(zip(owner.fields, items, strict=True)))
    if kind is dict:
        result: dict[Any, Any] = {}
        for idx in range(0, len(items), 2):
            key = items[idx]
            try:
                if key in result:
                    raise WitCodecError("duplicate map key after unwrapping")
                result[key] = items[idx + 1]
            except (TypeError, RecursionError) as exc:
                raise WitCodecError("unhashable map key after unwrapping") from exc
        return result
    if kind is Variant:
        return Variant(owner.case, items[0])
    return kind(items[0])  # Some, Ok or Err with a payload.


def unwrap_primitives(
    value: Any,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_items: int = DEFAULT_MAX_ITEMS,
) -> Any:
    """Adapt decoded TWIT scalars to plain Python types at callback boundaries.

    Preserve booleans, payload presence and structured carriers. Map keys and
    values use the same bounded, non-recursive traversal. Repeated references
    in separate branches are allowed and count against the work budget.
    """
    _validate_limits(max_depth, DEFAULT_MAX_BYTES, max_items, True, True)
    # Each frame holds a container, its pending children and the converted
    # prefix. A synthetic root lets scalar and compound results share one path.
    frames: list[tuple[Any, Iterator[Any], list[Any]]] = [(None, iter((value,)), [])]
    active: set[int] = set()
    remaining = max_items
    while True:
        owner, children, converted = frames[-1]
        try:
            raw = next(children)
        except StopIteration:
            frames.pop()
            if not frames:
                return converted[0]
            active.remove(id(owner))
            frames[-1][2].append(_unwrap_container(owner, converted))
            continue
        except RuntimeError as exc:
            raise WitCodecError("container changed during unwrapping") from exc

        kind = type(raw)
        remaining -= 1 + (len(raw.names) if kind is Flags else 0)
        if remaining < 0:
            raise _limit_error("TWIT item limit exceeded")

        nested = _unwrap_children(raw)
        if nested is not None:
            if id(raw) in active:
                raise WitCodecError("cyclic TWIT value")
            if len(active) >= max_depth:
                raise _limit_error("TWIT depth limit exceeded")
            active.add(id(raw))
            frames.append((raw, nested, []))
        elif kind in _INTEGER_TYPES:
            converted.append(int(raw))
        elif kind in (F32, F64):
            converted.append(float(raw))
        elif kind is Char:
            converted.append(str(raw))
        else:
            converted.append(raw)


__all__ = [
    "CALLBACK_MAX_BYTES",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_ITEMS",
    "DEFAULT_MAX_KEY_BYTES",
    "DEFAULT_MAX_SHELF_ENTRIES",
    "F32",
    "F64",
    "MAGIC",
    "MAX_BYTES",
    "MAX_DEPTH",
    "MAX_ITEMS",
    "S8",
    "S16",
    "S32",
    "S64",
    "U8",
    "U16",
    "U32",
    "U64",
    "Char",
    "EnumValue",
    "Err",
    "Flags",
    "Ok",
    "OptionNone",
    "Record",
    "ResourceHandleRef",
    "Result",
    "Some",
    "Variant",
    "WitCodecError",
    "WitDbmShelf",
    "dataclass_to_record",
    "decode",
    "decode_dataclass",
    "encode",
    "from_wit_kebab",
    "golden_test_vectors",
    "intflag_to_names",
    "make_shelve_codec",
    "names_to_intflag",
    "open_safe_shelf",
    "open_wit_store",
    "record_to_dataclass",
    "shelve_deserializer",
    "shelve_serializer",
    "to_wit_kebab",
    "unwrap_primitives",
    "wit_shelve_deserializer",
    "wit_shelve_serializer",
]
