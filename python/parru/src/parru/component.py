"""Python 3.15.3+ Component Model reflection and invocation for Parru.

Value carriers and structural type descriptors are usable without a native
extension. Compilation, instantiation, invocation, resource ownership and
channel operations are delegated to parru._native.

Native blocking operations must release the interpreter attachment while
waiting for Wasmtime or Tokio. Their asynchronous Python counterparts run
through asyncio.to_thread so that the caller's event loop remains available
for asynchronous host callbacks.

The native runtime owns store identity, resource generations, canonical ABI
conversion, stream backpressure and cancellation. Python resource metadata
does not confer authority to manufacture a live resource handle.
"""

import asyncio
import atexit
import builtins
import contextlib
import importlib
import inspect
import os
import sys
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field, is_dataclass
from typing import TYPE_CHECKING, Any, Final, Self, cast, override
lazy from collections.abc import Awaitable, Callable, Iterable, Iterator
lazy from os import PathLike
lazy from types import ModuleType

if __package__ is not None and __package__ != "":
    from parru import wit_codec as _wit
else:
    # Permit standalone extraction alongside wit_codec.py.
    _wit = importlib.import_module("wit_codec")


# ---------------------------------------------------------------------------
# Shared, lossless Python value carriers.
# ---------------------------------------------------------------------------

S8 = _wit.S8
S16 = _wit.S16
S32 = _wit.S32
S64 = _wit.S64
U8 = _wit.U8
U16 = _wit.U16
U32 = _wit.U32
U64 = _wit.U64
F32 = _wit.F32
F64 = _wit.F64
Char = _wit.Char

Variant = _wit.Variant
EnumValue = _wit.EnumValue
OptionNone = _wit.OptionNone
Some = _wit.Some
Ok = _wit.Ok
Err = _wit.Err
Result = _wit.Result
Flags = _wit.Flags
Record = _wit.Record
ResourceHandleRef = _wit.ResourceHandleRef
WitCodecError = _wit.WitCodecError

to_wit_kebab = _wit.to_wit_kebab
from_wit_kebab = _wit.from_wit_kebab
dataclass_to_record = _wit.dataclass_to_record
record_to_dataclass = _wit.record_to_dataclass
decode_dataclass = _wit.decode_dataclass
intflag_to_names = _wit.intflag_to_names
names_to_intflag = _wit.names_to_intflag


# ---------------------------------------------------------------------------
# Optional native extension and execution helpers.
# ---------------------------------------------------------------------------

_NATIVE_MODULE: Final = "parru._native"
_MAX_VALUE_DEPTH: Final = 64
_MAX_TYPE_DEPTH: Final = 64
_MAX_FIXED_LENGTH: Final = 1_073_741_824
_MAX_U32: Final = (1 << 32) - 1
_MAX_U64: Final = (1 << 64) - 1
_ABSENT: Final = object()


class ComponentUnavailableError(RuntimeError):
    """The installed Parru extension lacks the requested component API."""


if TYPE_CHECKING:
    from builtins import RuntimeError as ComponentError


def _native_module() -> ModuleType:
    """Load the extension only when a native operation is requested."""
    import importlib.util

    if _NATIVE_MODULE in sys.modules:
        return importlib.import_module(_NATIVE_MODULE)
    if importlib.util.find_spec(_NATIVE_MODULE) is None:
        raise ComponentUnavailableError(
            "Parru component execution requires the parru._native extension"
        )
    if importlib.util.find_spec("parru._duckdb_loader") is not None:
        from parru._duckdb_loader import ensure_duckdb_preloaded

        ensure_duckdb_preloaded(required=True)
    return importlib.import_module(_NATIVE_MODULE)


def _component_error_type() -> type[Exception]:
    try:
        native = _native_module()
    except ComponentUnavailableError:
        return ComponentUnavailableError

    error_type = getattr(native, "ComponentError", None)

    if isinstance(error_type, type) and issubclass(error_type, Exception):
        return error_type

    return ComponentUnavailableError


def __getattr__(name: str) -> Any:
    """Expose the actual native exception class without an eager native import."""
    if name == "ComponentError":
        return _component_error_type()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | {"ComponentError"})


def _native_class(name: str) -> Any:
    native = _native_module()

    symbol = getattr(native, "Py" + name, None)
    if symbol is None:
        symbol = getattr(native, name, None)

    if symbol is None:
        raise ComponentUnavailableError(
            f"parru._native does not export Py{name}. "
            "The Gate 2B component reflection extension is required."
        )

    return symbol


def _native_instance(value: Any, name: str) -> bool:
    """Recognize extension-owned values without importing an extension."""
    native = sys.modules.get(_NATIVE_MODULE)
    if native is None:
        return False

    native_type = getattr(native, "Py" + name, None)
    if native_type is None:
        native_type = getattr(native, name, None)

    return isinstance(native_type, type) and isinstance(value, native_type)


def _member(value: Any, name: str, default: Any = _ABSENT) -> Any:
    """Read native metadata exposed as a property, method or dictionary."""
    if isinstance(value, Mapping):
        result = value.get(name, _ABSENT)
    else:
        result = getattr(value, name, _ABSENT)

    if result is _ABSENT:
        if default is not _ABSENT:
            return default
        raise _component_error_type()(f"native metadata lacks {name!r}")

    if callable(result) and not isinstance(result, type):
        return result()

    return result


def _running_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def _require_blocking_context(async_method: str) -> None:
    if _running_loop() is not None:
        raise RuntimeError(
            f"Blocking component operation on an event-loop thread. Use {async_method}."
        )


_ACTIVE_CLOSERS_LOCK = threading.Lock()
_ACTIVE_CLOSERS: dict[int, Callable[[], None]] = {}
_NEXT_WORKER_ID = 0


def _close_active_component_endpoints() -> None:
    """Signal native close/cancel on any outstanding blocking channel wait at exit (`P1-03`)."""
    with _ACTIVE_CLOSERS_LOCK:
        closers = list(_ACTIVE_CLOSERS.values())
        _ACTIVE_CLOSERS.clear()
    for closer in closers:
        with contextlib.suppress(BaseException):
            closer()


atexit.register(_close_active_component_endpoints)


def _consume_worker(task: asyncio.Future[Any]) -> None:
    """Retrieve an abandoned worker's terminal exception."""
    if not task.cancelled():
        task.exception()


async def _worker_on[T](
    executor_kind: str,
    function: Callable[..., T],
    /,
    *args: Any,
    on_shutdown: Callable[[], None] | None = None,
    **kwargs: Any,
) -> T:
    """Run a blocking native operation on a lightweight daemon thread independent
    of the event loop's default executor so pending reads never starve paired
    writes, concurrent channels (>8), instance shutdown, or interpreter exit (`P1-03`).
    """
    global _NEXT_WORKER_ID

    loop = asyncio.get_running_loop()
    fut: asyncio.Future[Any] = loop.create_future()
    with _ACTIVE_CLOSERS_LOCK:
        _NEXT_WORKER_ID += 1
        worker_id = _NEXT_WORKER_ID
        if on_shutdown is not None:
            _ACTIVE_CLOSERS[worker_id] = on_shutdown

    def _run() -> None:
        try:
            result = function(*args, **kwargs)
        except BaseException as exc:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(
                    lambda exc=exc: None if fut.done() else fut.set_exception(exc)
                )
        else:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(
                    lambda res=result: None if fut.done() else fut.set_result(res)
                )
        finally:
            if on_shutdown is not None:
                with _ACTIVE_CLOSERS_LOCK:
                    _ACTIVE_CLOSERS.pop(worker_id, None)

    thread = threading.Thread(
        target=_run,
        name=f"parru-comp-{executor_kind}-{worker_id}",
        daemon=True,
    )
    thread.start()

    try:
        while not fut.done():
            await asyncio.wait((fut,), timeout=0.05)
        return cast("T", fut.result())
    except asyncio.CancelledError:
        fut.add_done_callback(_consume_worker)
        raise


async def _worker[T](
    function: Callable[..., T],
    /,
    *args: Any,
    **kwargs: Any,
) -> T:
    """Run a blocking native operation outside the caller's event loop.

    The periodic wait also supports restricted hosts whose asyncio self-pipe
    cannot reliably wake a sleeping selector.

    Cancellation of the Python waiter does not release native ownership.
    The worker retains its arguments until native execution finishes.
    """
    task = asyncio.create_task(asyncio.to_thread(function, *args, **kwargs))

    try:
        while not task.done():
            await asyncio.wait((task,), timeout=0.05)
        return task.result()
    except asyncio.CancelledError:
        task.add_done_callback(_consume_worker)
        raise


def _name(value: str, *, description: str = "WIT name") -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise ValueError(f"{description} must be a nonempty string without NUL")

    try:
        value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValueError(f"{description} contains invalid Unicode") from exc

    return value


def _positive_integer(value: int, name: str, maximum: int = _MAX_U32) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be an integer in [1, {maximum}]")
    return value


def _timeout(value: int | None) -> int | None:
    if value is not None and (type(value) is not int or not 0 <= value <= _MAX_U64):
        raise ValueError("timeout_ms must be a nonnegative integer or None")
    return value


def _byte_buffer(value: bytes | bytearray | memoryview) -> bytes:
    if type(value) is bytes:
        return value

    if not isinstance(value, (bytearray, memoryview)):
        raise TypeError("expected bytes, bytearray or memoryview")

    try:
        with memoryview(value) as view:
            return view.tobytes()
    except (BufferError, ValueError) as exc:
        raise ValueError("invalid or released byte buffer") from exc


def _unique_names(names: Iterable[str]) -> tuple[str, ...]:
    if isinstance(names, (str, bytes, bytearray)):
        raise TypeError("expected an iterable of WIT names")

    result = tuple(_name(name) for name in names)

    if len(set(result)) != len(result):
        raise ValueError("duplicate WIT name")

    return result


def _named_entries(entries: Any) -> tuple[tuple[str, Any], ...]:
    if isinstance(entries, Mapping):
        entries = entries.items()
    elif isinstance(entries, (str, bytes, bytearray)):
        raise TypeError("expected a mapping or iterable of name/type pairs")

    result: list[tuple[str, Any]] = []
    seen: set[str] = set()

    for entry in entries:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            raise TypeError("expected a pair containing a name and a value type")

        name, value = entry
        name = _name(name)

        if name in seen:
            raise ValueError(f"duplicate WIT name {name!r}")

        seen.add(name)
        result.append((name, value))

    return tuple(result)


# ---------------------------------------------------------------------------
# Resource type descriptors.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ResourceType:
    """A named component resource type.

    A locally constructed descriptor is structural metadata. A reflected or
    registered descriptor also retains the native resource type identity.
    """

    name: str
    type_id: int | None = None
    _raw: Any = field(default=None, repr=False, hash=False)

    def __post_init__(self) -> None:
        _name(self.name, description="resource type name")

        if self.type_id is not None:
            U32(self.type_id)

    @property
    def type_name(self) -> str:
        return self.name

    @property
    def is_native(self) -> bool:
        return self._raw is not None

    @classmethod
    def from_native(cls, raw: Any) -> Self:
        if isinstance(raw, cls):
            return raw

        if isinstance(raw, str):
            return cls(raw)

        name = _member(raw, "name", None)

        if name is None:
            name = _member(raw, "type_name")

        type_id = _member(raw, "type_id", None)

        if isinstance(raw, Mapping):
            return cls(name, type_id)

        return cls(name, type_id, raw)

    def _native_type(self) -> Any:
        if self._raw is not None:
            return self._raw

        raise _component_error_type()(
            f"resource type {self.name!r} has no native identity. "
            "Use a reflected resource type or the result of add_resource()."
        )


# ---------------------------------------------------------------------------
# Immutable structural WIT value types.
# ---------------------------------------------------------------------------

_PRIMITIVE_KINDS: Final = frozenset(
    (
        "bool",
        "s8",
        "s16",
        "s32",
        "s64",
        "u8",
        "u16",
        "u32",
        "u64",
        "f32",
        "f64",
        "char",
        "string",
        "error-context",
    )
)

_INTEGER_KINDS: Final = frozenset(("s8", "s16", "s32", "s64", "u8", "u16", "u32", "u64"))

_MAP_KEY_KINDS: Final = _INTEGER_KINDS | {"bool", "char", "string"}

_HANDLE_KINDS: Final = frozenset(("own", "borrow", "stream", "future", "error-context"))

_KIND_ALIASES: Final = {
    "float32": "f32",
    "float64": "f64",
    "fixedlengthlist": "fixed-length-list",
    "fixed-list": "fixed-length-list",
    "errorcontext": "error-context",
    "boolean": "bool",
}


def _canonical_kind(kind: str) -> str:
    if type(kind) is not str:
        raise TypeError("value type kind must be a string")

    normalized = kind.lower().replace("_", "-")
    return _KIND_ALIASES.get(normalized, normalized)


def _require_type(value: Any) -> ValType:
    if not isinstance(value, ValType):
        raise TypeError("expected a ValType")
    return value


def _optional_type(value: Any) -> ValType | None:
    return None if value is None else _require_type(value)


def _type_shape(
    kind: str,
    arguments: tuple[Any, ...],
) -> tuple[tuple[Any, ...], bool]:
    """Validate a descriptor using only its immediate children."""
    contains_handle = kind in _HANDLE_KINDS

    if kind in _PRIMITIVE_KINDS:
        if arguments:
            raise TypeError(f"{kind} does not accept type arguments")
        return (), contains_handle

    if kind in ("list", "option"):
        if len(arguments) != 1:
            raise TypeError(f"{kind} requires one element type")

        element = _require_type(arguments[0])
        return (element,), element.contains_handle

    if kind == "fixed-length-list":
        if len(arguments) != 2:
            raise TypeError("fixed-length-list requires an element type and a length")

        element = _require_type(arguments[0])
        length = _positive_integer(arguments[1], "length", _MAX_FIXED_LENGTH)
        return (element, length), element.contains_handle

    if kind == "map":
        if len(arguments) != 2:
            raise TypeError("map requires a key type and a value type")

        key = _require_type(arguments[0])
        value = _require_type(arguments[1])

        if key.kind not in _MAP_KEY_KINDS:
            raise ValueError("invalid Component Model map key type")

        if value.contains_handle:
            raise ValueError("Component Model map values cannot contain handles")

        return (key, value), False

    if kind in ("record", "variant"):
        if len(arguments) != 1:
            raise TypeError(f"{kind} requires an ordered collection of named types")

        entries = _named_entries(arguments[0])

        if kind == "variant" and not entries:
            raise ValueError("a variant requires at least one case")

        normalized: list[tuple[str, ValType | None]] = []

        for name, child in entries:
            if kind == "variant" and child is None:
                normalized.append((name, None))
            else:
                child = _require_type(child)
                contains_handle |= child.contains_handle
                normalized.append((name, child))

        return (tuple(normalized),), contains_handle

    if kind == "tuple":
        if len(arguments) != 1:
            raise TypeError("tuple requires an ordered collection of value types")

        if isinstance(arguments[0], (str, bytes, bytearray)):
            raise TypeError("tuple requires an iterable of ValType descriptors")

        items = tuple(_require_type(item) for item in arguments[0])
        contains_handle = any(item.contains_handle for item in items)
        return (items,), contains_handle

    if kind in ("enum", "flags"):
        if len(arguments) != 1:
            raise TypeError(f"{kind} requires an ordered collection of names")

        names = _unique_names(arguments[0])

        if kind == "enum" and not names:
            raise ValueError("an enum requires at least one case")

        return (names,), False

    if kind == "result":
        if len(arguments) != 2:
            raise TypeError("result requires an optional ok type and an optional err type")

        ok = _optional_type(arguments[0])
        err = _optional_type(arguments[1])
        contains_handle = any(item.contains_handle for item in (ok, err) if item is not None)
        return (ok, err), contains_handle

    if kind in ("own", "borrow"):
        if len(arguments) != 1 or not isinstance(arguments[0], ResourceType):
            raise TypeError(f"{kind} requires a ResourceType")
        return arguments, True

    if kind in ("stream", "future"):
        if len(arguments) != 1:
            raise TypeError(f"{kind} requires an optional payload type")

        return (_optional_type(arguments[0]),), True

    raise ValueError(f"unknown Component Model value type {kind!r}")


def _descriptor_depth(kind: str, normalized: builtins.tuple[Any, ...]) -> int:
    if kind in ("list", "option", "fixed-length-list"):
        return int(normalized[0]._depth) + 1
    if kind == "map":
        return max(int(normalized[0]._depth), int(normalized[1]._depth)) + 1
    if kind == "record":
        return max((int(field_type._depth) for _, field_type in normalized[0]), default=-1) + 1
    if kind == "tuple":
        return max((int(item._depth) for item in normalized[0]), default=-1) + 1
    if kind == "variant":
        return (
            max(
                (int(payload._depth) for _, payload in normalized[0] if payload is not None),
                default=-1,
            )
            + 1
        )
    if kind == "result":
        children = [int(t._depth) for t in normalized if t is not None]
        return (max(children) + 1) if children else 0
    if kind in ("stream", "future"):
        return (int(normalized[0]._depth) + 1) if normalized[0] is not None else 0
    return 0


@dataclass(frozen=True, slots=True, init=False)
class ValType:
    """Immutable Python representation of a Wasmtime 53 component value type.

    Structural descriptors can be constructed without a live Store or Engine.
    Reflected descriptors retain their native counterparts for subsequent
    typed channel construction.

    Ordered record fields and variant cases are tuples of name/type pairs.
    Enum and flag names retain their declaration order.
    """

    kind: str
    _args: builtins.tuple[Any, ...] = field(repr=False)
    _contains_handle: builtins.bool = field(repr=False, compare=False)
    _depth: int = field(repr=False, compare=False)
    _raw: Any = field(default=None, repr=False, compare=False, hash=False)

    def __init__(self, kind: str, *arguments: Any, _raw: Any = None) -> None:
        canonical = _canonical_kind(kind)

        if canonical == "bytes":
            if arguments:
                raise TypeError("bytes does not accept type arguments")
            canonical = "list"
            arguments = (type(self).u8(),)

        normalized, contains_handle = _type_shape(canonical, arguments)
        depth = _descriptor_depth(canonical, normalized)
        if depth > _MAX_TYPE_DEPTH:
            raise ValueError(f"component type exceeds maximum nesting depth ({_MAX_TYPE_DEPTH})")

        object.__setattr__(self, "kind", canonical)
        object.__setattr__(self, "_args", normalized)
        object.__setattr__(self, "_contains_handle", contains_handle)
        object.__setattr__(self, "_depth", depth)
        object.__setattr__(self, "_raw", _raw)

    @override
    def __repr__(self) -> str:
        method = self.kind.replace("-", "_")
        arguments = ", ".join(repr(argument) for argument in self._args)
        return f"ValType.{method}({arguments})"

    @classmethod
    def bool(cls) -> Self:
        return cls("bool")

    @classmethod
    def s8(cls) -> Self:
        return cls("s8")

    @classmethod
    def s16(cls) -> Self:
        return cls("s16")

    @classmethod
    def s32(cls) -> Self:
        return cls("s32")

    @classmethod
    def s64(cls) -> Self:
        return cls("s64")

    @classmethod
    def u8(cls) -> Self:
        return cls("u8")

    @classmethod
    def u16(cls) -> Self:
        return cls("u16")

    @classmethod
    def u32(cls) -> Self:
        return cls("u32")

    @classmethod
    def u64(cls) -> Self:
        return cls("u64")

    @classmethod
    def f32(cls) -> Self:
        return cls("f32")

    @classmethod
    def f64(cls) -> Self:
        return cls("f64")

    @classmethod
    def char(cls) -> Self:
        return cls("char")

    @classmethod
    def string(cls) -> Self:
        return cls("string")

    @classmethod
    def bytes(cls) -> Self:
        """Return the structural equivalent of list<u8>."""
        return cls.list(cls.u8())

    @classmethod
    def list(cls, elem: ValType) -> Self:
        return cls("list", elem)

    @classmethod
    def fixed_length_list(cls, elem: ValType, length: int) -> Self:
        return cls("fixed-length-list", elem, length)

    @classmethod
    def map(cls, key: ValType, value: ValType) -> Self:
        return cls("map", key, value)

    @classmethod
    def record(
        cls,
        fields: Mapping[str, ValType] | Iterable[builtins.tuple[str, ValType]],
    ) -> Self:
        return cls("record", fields)

    @classmethod
    def tuple(cls, items: Iterable[ValType]) -> Self:
        return cls("tuple", items)

    @classmethod
    def variant(
        cls,
        cases: (Mapping[str, ValType | None] | Iterable[builtins.tuple[str, ValType | None]]),
    ) -> Self:
        return cls("variant", cases)

    @classmethod
    def enum(cls, cases: Iterable[str]) -> Self:
        return cls("enum", cases)

    @classmethod
    def option(cls, inner: ValType) -> Self:
        return cls("option", inner)

    @classmethod
    def result(cls, ok: ValType | None = None, err: ValType | None = None) -> Self:
        return cls("result", ok, err)

    @classmethod
    def flags(cls, names: Iterable[str]) -> Self:
        return cls("flags", names)

    @classmethod
    def own(cls, resource: ResourceType) -> Self:
        return cls("own", resource)

    @classmethod
    def borrow(cls, resource: ResourceType) -> Self:
        return cls("borrow", resource)

    @classmethod
    def stream(cls, payload: ValType | None = None) -> Self:
        return cls("stream", payload)

    @classmethod
    def future(cls, payload: ValType | None = None) -> Self:
        return cls("future", payload)

    @classmethod
    def error_context(cls) -> Self:
        return cls("error-context")

    @property
    def fields(self) -> builtins.tuple[builtins.tuple[str, ValType], ...]:
        return (
            cast("builtins.tuple[builtins.tuple[str, ValType], ...]", self._args[0])
            if self.kind == "record"
            else ()
        )

    @property
    def cases(self) -> builtins.tuple[Any, ...]:
        return (
            cast("builtins.tuple[Any, ...]", self._args[0])
            if self.kind in ("variant", "enum")
            else ()
        )

    @property
    def element(self) -> ValType | None:
        if self.kind in ("list", "fixed-length-list", "option"):
            return cast("ValType", self._args[0])
        return None

    @property
    def key(self) -> ValType | None:
        return cast("ValType", self._args[0]) if self.kind == "map" else None

    @property
    def value(self) -> ValType | None:
        return cast("ValType", self._args[1]) if self.kind == "map" else None

    @property
    def ok(self) -> ValType | None:
        return cast("ValType | None", self._args[0]) if self.kind == "result" else None

    @property
    def err(self) -> ValType | None:
        return cast("ValType | None", self._args[1]) if self.kind == "result" else None

    @property
    def resource(self) -> ResourceType | None:
        return cast("ResourceType", self._args[0]) if self.kind in ("own", "borrow") else None

    @property
    def resource_name(self) -> str | None:
        resource = self.resource
        return None if resource is None else resource.name

    @property
    def payload(self) -> ValType | None:
        return cast("ValType | None", self._args[0]) if self.kind in ("stream", "future") else None

    @property
    def length(self) -> int | None:
        if self.kind == "fixed-length-list":
            return int(self._args[1])
        if self.kind == "tuple":
            return len(self._args[0])
        return None

    @property
    def len(self) -> int | None:
        return self.length

    @property
    def names(self) -> builtins.tuple[str, ...]:
        return (
            cast("builtins.tuple[str, ...]", self._args[0])
            if self.kind in ("flags", "enum")
            else ()
        )

    @property
    def items(self) -> builtins.tuple[ValType, ...]:
        return cast("builtins.tuple[ValType, ...]", self._args[0]) if self.kind == "tuple" else ()

    @property
    def types(self) -> builtins.tuple[ValType, ...]:
        return self.items

    @property
    def bits(self) -> int | None:
        if self.kind in _INTEGER_KINDS or self.kind in ("f32", "f64"):
            return int(self.kind[1:])
        return None

    @property
    def signed(self) -> builtins.bool | None:
        if self.kind in _INTEGER_KINDS:
            return self.kind.startswith("s")
        return None

    @property
    def owned(self) -> builtins.bool | None:
        if self.kind in ("own", "borrow"):
            return self.kind == "own"
        return None

    @property
    def is_bytes(self) -> builtins.bool:
        return self.kind == "list" and self.element is not None and self.element.kind == "u8"

    @property
    def contains_handle(self) -> builtins.bool:
        return self._contains_handle

    @property
    def is_native(self) -> builtins.bool:
        return self._raw is not None

    @property
    def supported(self) -> builtins.bool:
        if self.kind != "error-context":
            return True

        if self._raw is None:
            return False

        return builtins.bool(_member(self._raw, "supported", False))

    @classmethod
    def from_native(cls, raw: Any) -> Self:
        """Lift a PyValType or native descriptor dictionary into immutable metadata."""
        memo: dict[int, builtins.tuple[Any, Self]] = {}
        active: set[int] = set()

        def lift(node: Any, depth: int) -> Self:
            if isinstance(node, cls):
                return node

            if depth > _MAX_TYPE_DEPTH:
                raise ValueError("component type descriptor exceeds the depth limit")

            if isinstance(node, str):
                return cls(node)

            if node is None:
                raise TypeError("missing component type descriptor")

            identity = id(node)
            cached = memo.get(identity)

            if cached is not None and cached[0] is node:
                return cached[1]

            if identity in active:
                raise ValueError("cyclic component type descriptor")

            active.add(identity)

            try:
                metadata = node
                kind = _member(metadata, "kind", None)

                if kind is None:
                    converter = getattr(node, "to_dict", None)
                    if not callable(converter):
                        raise TypeError("expected a native component value type")
                    metadata = converter()
                    kind = _member(metadata, "kind")

                kind = _canonical_kind(kind)
                native = None if isinstance(node, Mapping) else node

                def child(item: Any) -> Self:
                    return lift(item, depth + 1)

                def optional(item: Any) -> Self | None:
                    return None if item is None else child(item)

                arguments: builtins.tuple[Any, ...]

                if kind in _PRIMITIVE_KINDS or kind == "bytes":
                    arguments = ()

                elif kind in ("list", "option", "fixed-length-list"):
                    element = _member(metadata, "element", None)

                    if element is None and kind == "option":
                        element = _member(metadata, "payload")

                    if kind == "fixed-length-list":
                        length = _member(metadata, "length", None)
                        if length is None:
                            length = _member(metadata, "len")
                        arguments = (child(element), length)
                    else:
                        arguments = (child(element),)

                elif kind == "map":
                    arguments = (
                        child(_member(metadata, "key")),
                        child(_member(metadata, "value")),
                    )

                elif kind in ("record", "variant"):
                    attr = "fields" if kind == "record" else "cases"
                    pairs = _named_entries(_member(metadata, attr))
                    arguments = (
                        builtins.tuple(
                            (name, optional(item) if kind == "variant" else child(item))
                            for name, item in pairs
                        ),
                    )

                elif kind == "tuple":
                    items = _member(metadata, "items", None)

                    if items is None:
                        items = _member(metadata, "types", None)

                    if items is None:
                        converter = getattr(node, "to_dict", None)
                        if callable(converter):
                            document = converter()
                            items = document.get("items", document.get("types"))

                    if items is None:
                        raise ValueError("native tuple descriptor lacks its element types")

                    arguments = (builtins.tuple(child(item) for item in items),)

                elif kind in ("flags", "enum"):
                    names = _member(metadata, "names", None)
                    if names is None and kind == "enum":
                        names = _member(metadata, "cases")
                    arguments = (names,)

                elif kind == "result":
                    arguments = (
                        optional(_member(metadata, "ok", None)),
                        optional(_member(metadata, "err", None)),
                    )

                elif kind in ("stream", "future"):
                    arguments = (optional(_member(metadata, "payload", None)),)

                elif kind in ("own", "borrow"):
                    resource = _member(metadata, "resource", None)

                    if resource is None:
                        resource = {
                            "name": _member(metadata, "resource_name"),
                            "type_id": _member(metadata, "type_id", None),
                        }

                    arguments = (ResourceType.from_native(resource),)

                else:
                    raise ValueError(f"unsupported native component type {kind!r}")

                result = cls(kind, *arguments, _raw=native)
                memo[identity] = (node, result)
                return result

            finally:
                active.remove(identity)

        return lift(raw, 0)

    def to_dict(self) -> dict[str, Any]:
        """Produce portable structural reflection metadata."""
        memo: dict[int, dict[str, Any]] = {}

        def describe(node: ValType, depth: int) -> dict[str, Any]:
            if depth > _MAX_TYPE_DEPTH:
                raise ValueError("component type descriptor exceeds the depth limit")

            cached = memo.get(id(node))
            if cached is not None:
                return cached

            result: dict[str, Any] = {"kind": node.kind}
            memo[id(node)] = result

            def child(value: ValType | None) -> dict[str, Any] | None:
                return None if value is None else describe(value, depth + 1)

            if node.kind in ("list", "option", "fixed-length-list"):
                result["element"] = child(node.element)
                if node.kind == "fixed-length-list":
                    result["length"] = node.length

            elif node.kind == "map":
                result["key"] = child(node.key)
                result["value"] = child(node.value)

            elif node.kind == "record":
                result["fields"] = [(name, child(value)) for name, value in node.fields]

            elif node.kind == "variant":
                result["cases"] = [(name, child(value)) for name, value in node.cases]

            elif node.kind == "tuple":
                result["items"] = [child(value) for value in node.items]

            elif node.kind in ("flags", "enum"):
                result["names"] = builtins.list(node.names)

            elif node.kind == "result":
                result["ok"] = child(node.ok)
                result["err"] = child(node.err)

            elif node.kind in ("stream", "future"):
                result["payload"] = child(node.payload)

            elif node.kind in ("own", "borrow"):
                resource = node.resource
                if resource is None:
                    raise ValueError("missing resource descriptor")

                result["resource"] = {
                    "name": resource.name,
                    "type_id": resource.type_id,
                }
                result["resource_name"] = resource.name

            return result

        return describe(self, 0)

    def to_native(self) -> Any:
        """Return or construct the corresponding native PyValType."""
        if self._raw is not None:
            return self._raw

        api = _native_class("ValType")
        memo: dict[int, Any] = {}

        def lower(node: ValType, depth: int) -> Any:
            if node._raw is not None:
                return node._raw

            if depth > _MAX_TYPE_DEPTH:
                raise ValueError("component type descriptor exceeds the depth limit")

            identity = id(node)
            if identity in memo:
                return memo[identity]

            def child(item: ValType | None) -> Any:
                return None if item is None else lower(item, depth + 1)

            constructor = getattr(api, node.kind.replace("-", "_"), None)

            if not callable(constructor):
                from_dict = getattr(api, "from_dict", None)

                if callable(from_dict) and not node.contains_handle:
                    result = from_dict(node.to_dict())
                    memo[identity] = result
                    return result

                if node.kind in _PRIMITIVE_KINDS:
                    result = api(node.kind)
                    memo[identity] = result
                    return result

                raise ComponentUnavailableError(f"PyValType lacks a constructor for {node.kind!r}")

            arguments: builtins.tuple[Any, ...]

            if node.kind in _PRIMITIVE_KINDS:
                arguments = ()

            elif node.kind in ("list", "option"):
                arguments = (child(node.element),)

            elif node.kind == "fixed-length-list":
                arguments = (child(node.element), node.length)

            elif node.kind == "map":
                arguments = (child(node.key), child(node.value))

            elif node.kind == "record":
                arguments = ([(name, child(value)) for name, value in node.fields],)

            elif node.kind == "variant":
                arguments = ([(name, child(value)) for name, value in node.cases],)

            elif node.kind == "tuple":
                arguments = ([child(item) for item in node.items],)

            elif node.kind in ("enum", "flags"):
                arguments = (builtins.list(node.names),)

            elif node.kind == "result":
                arguments = (child(node.ok), child(node.err))

            elif node.kind in ("stream", "future"):
                arguments = (child(node.payload),)

            elif node.kind in ("own", "borrow"):
                resource = node.resource

                if resource is None:
                    raise ValueError("missing native resource type")

                arguments = (resource._native_type(),)

            else:
                raise ValueError(f"unknown component type {node.kind!r}")

            result = constructor(*arguments)
            memo[identity] = result
            return result

        return lower(self, 0)


@dataclass(frozen=True, slots=True)
class FuncType:
    """Ordered component function parameters, results and WIT async typing."""

    params: tuple[tuple[str, ValType], ...]
    results: tuple[ValType, ...]
    is_async: bool = False

    def __post_init__(self) -> None:
        parameters = _named_entries(self.params)
        normalized_params = tuple((name, _require_type(value)) for name, value in parameters)
        normalized_results = tuple(_require_type(value) for value in self.results)

        if type(self.is_async) is not bool:
            raise TypeError("is_async must be a bool")

        object.__setattr__(self, "params", normalized_params)
        object.__setattr__(self, "results", normalized_results)

    @classmethod
    def from_native(cls, raw: Any) -> Self:
        if isinstance(raw, cls):
            return raw

        params = _named_entries(_member(raw, "params"))
        results = _member(raw, "results")
        is_async = _member(raw, "is_async", False)

        return cls(
            params=tuple((name, ValType.from_native(value)) for name, value in params),
            results=tuple(ValType.from_native(value) for value in results),
            is_async=is_async,
        )


FunctionType = FuncType


# ---------------------------------------------------------------------------
# Native resource and channel wrappers.
# ---------------------------------------------------------------------------


class _NativeObject:
    __slots__ = ("_raw",)

    def __init__(self, raw: Any) -> None:
        if raw is None:
            raise TypeError(f"{type(self).__name__} requires a native object")
        self._raw = raw

    @classmethod
    def _wrap(cls, raw: Any) -> Self:
        if isinstance(raw, cls):
            return raw

        instance = cls.__new__(cls)
        _NativeObject.__init__(instance, raw)
        return instance


class ResourceHandle(_NativeObject):
    """A store-bound native resource handle.

    Native ownership and generation checks remain authoritative. An owned
    handle is dropped on context-manager exit unless it was already consumed.
    Borrowed handles remain under their originating call's lifetime.
    """

    __slots__ = ()

    def __init__(self, raw: Any) -> None:
        if isinstance(raw, ResourceHandleRef):
            raise TypeError("a resource reference cannot manufacture a native handle")
        super().__init__(raw)

    @property
    def owned(self) -> bool:
        return bool(_member(self._raw, "owned"))

    @property
    def type_name(self) -> str:
        return str(_member(self._raw, "type_name"))

    @property
    def type_id(self) -> int:
        return int(_member(self._raw, "type_id"))

    @property
    def rep(self) -> int:
        return int(_member(self._raw, "rep"))

    @property
    def rep_id(self) -> int:
        return self.rep

    @property
    def generation(self) -> int:
        return int(_member(self._raw, "generation"))

    @property
    def is_dropped(self) -> bool:
        return bool(_member(self._raw, "is_dropped"))

    @property
    def resource_type(self) -> ResourceType:
        resource = _member(self._raw, "resource_type", None)

        if resource is not None:
            return ResourceType.from_native(resource)

        return ResourceType(self.type_name, self.type_id)

    def _require_live(self) -> Any:
        if self.is_dropped:
            raise _component_error_type()("resource handle has already been dropped")
        return self._raw

    def drop(self) -> None:
        """Release an owned resource through its native store."""
        if self.is_dropped:
            return

        if not self.owned:
            raise _component_error_type()("a borrowed resource cannot be dropped as owned")

        self._raw.drop()

    async def drop_async(self) -> None:
        await _worker(self.drop)

    def __enter__(self) -> Self:
        self._require_live()
        return self

    def __exit__(self, *_exc: object) -> None:
        if not self.is_dropped and self.owned:
            self.drop()

    async def __aenter__(self) -> Self:
        self._require_live()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if not self.is_dropped and self.owned:
            await self.drop_async()

    @override
    def __repr__(self) -> str:
        return (
            f"ResourceHandle(type_name={self.type_name!r}, "
            f"owned={self.owned!r}, is_dropped={self.is_dropped!r})"
        )


class _ClosableChannel(_NativeObject):
    __slots__ = ()

    @property
    def is_closed(self) -> bool:
        return bool(_member(self._raw, "is_closed", False))

    def _require_open(self) -> Any:
        if self.is_closed:
            raise _component_error_type()("component channel is closed")
        return self._raw

    def close(self) -> None:
        """Close the native endpoint and wake its waiting counterpart."""
        if not self.is_closed:
            self._raw.close()

    async def close_async(self) -> None:
        # Native close() is a fast non-blocking signal; never route it through
        # the data threadpool that a blocked read/write may be occupying (P0-02).
        self.close()

    async def aclose(self) -> None:
        await self.close_async()

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        self._require_open()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close_async()


class _StreamEndpoint(_ClosableChannel):
    __slots__ = ()

    @property
    def element_type(self) -> ValType | None:
        raw = _member(self._raw, "element_type", None)
        return None if raw is None else ValType.from_native(raw)

    @property
    def payload(self) -> ValType | None:
        return self.element_type

    @property
    def is_bytes(self) -> bool:
        native_value = _member(self._raw, "is_bytes", None)

        if native_value is not None:
            return bool(native_value)

        element = self.element_type
        return element is not None and element.kind == "u8"


class StreamReader(_StreamEndpoint):
    """Readable component stream.

    Byte streams yield nonempty bytes chunks during asynchronous iteration.
    Other streams yield individual component values. Empty byte-list items
    and unit values remain valid elements of generic streams.
    """

    __slots__ = ()

    def read(self, max_items: int = 64) -> bytes | list[Any]:
        _require_blocking_context("read_async()")
        _positive_integer(max_items, "max_items")

        raw = self._require_open()
        batch = raw.read(max_items)

        if self.is_bytes:
            if batch is None:
                return b""
            return _byte_buffer(batch)

        if batch is None:
            return []

        if not isinstance(batch, (list, tuple)):
            raise _component_error_type()("native stream returned an invalid item batch")

        if len(batch) > max_items:
            raise _component_error_type()("native stream exceeded the requested item count")

        element = self.element_type
        return [_lift_value(item, element) for item in batch]

    def read_bytes(self, max_bytes: int = 65_536) -> bytes:
        _require_blocking_context("read_bytes_async()")
        _positive_integer(max_bytes, "max_bytes")

        if not self.is_bytes:
            raise TypeError("read_bytes requires a stream<u8>")

        batch = self._require_open().read_bytes(max_bytes)

        if batch is None:
            return b""

        data = _byte_buffer(batch)

        if len(data) > max_bytes:
            raise _component_error_type()("native stream exceeded the requested byte count")

        return data

    async def read_async(self, max_items: int = 64) -> bytes | list[Any]:
        try:
            return await _worker_on("read", self.read, max_items, on_shutdown=self.close)
        except asyncio.CancelledError:
            await self.close_async()
            raise

    async def read_bytes_async(self, max_bytes: int = 65_536) -> bytes:
        try:
            return await _worker_on("read", self.read_bytes, max_bytes, on_shutdown=self.close)
        except asyncio.CancelledError:
            await self.close_async()
            raise

    def __aiter__(self) -> Self:
        return self

    async def __anext__(self) -> Any:
        if self.is_closed:
            raise StopAsyncIteration

        if self.is_bytes:
            chunk = await self.read_bytes_async()

            if not chunk:
                raise StopAsyncIteration

            return chunk

        batch = await self.read_async(1)

        if not batch:
            raise StopAsyncIteration

        return batch[0]


def _native_payload(payload: ValType | None) -> Any:
    if payload is None:
        return None
    return _require_type(payload).to_native()


def _create_endpoint(
    name: str,
    payload: ValType | None,
    *,
    capacity: int | None = None,
) -> Any:
    api = _native_class(name)
    constructor = getattr(api, "create", None)

    if not callable(constructor):
        constructor = getattr(api, "new", None)

    if not callable(constructor):
        constructor = api

    native_payload = _native_payload(payload)

    if capacity is not None:
        _positive_integer(capacity, "capacity")
        if capacity != 8:
            raise ValueError("native stream capacity is fixed at 8")

    return constructor(native_payload)


class StreamProducer(_StreamEndpoint):
    """Writable endpoint for a bounded native component stream.

    The first transfer through a typed component argument binds an unbound
    producer to its native runtime descriptor and owning store. Writes
    consume input one packet at a time (64 items or 65,536 bytes). Complete
    packets remain readable if a later item fails conversion. Keep mutable
    buffers unchanged until the write finishes.
    """

    __slots__ = ()

    @classmethod
    def create(cls, payload: ValType | None = None, *, capacity: int = 8) -> Self:
        """Create a native producer with a capacity of eight packets."""
        return cls._wrap(_create_endpoint("StreamProducer", payload, capacity=capacity))

    def write(self, items: Iterable[Any]) -> Any:
        _require_blocking_context("write_async()")
        raw = self._require_open()

        if self.is_bytes:
            if isinstance(items, (bytes, bytearray, memoryview)):
                return raw.write_bytes(items)

            if isinstance(items, str):
                raise TypeError("byte streams require a byte buffer or integer sequence")

            return raw.write(U8(item) for item in items)

        if isinstance(items, (str, bytes, bytearray, memoryview)):
            raise TypeError("generic stream writes require an iterable of component items")

        element = self.element_type
        return raw.write(_lower_value(item, element) for item in items)

    def write_bytes(self, data: bytes | bytearray | memoryview) -> Any:
        _require_blocking_context("write_bytes_async()")

        if not self.is_bytes:
            raise TypeError("write_bytes requires a stream<u8>")

        return self._require_open().write_bytes(data)

    async def write_async(self, items: Iterable[Any]) -> Any:
        try:
            return await _worker_on("write", self.write, items, on_shutdown=self.close)
        except asyncio.CancelledError:
            await self.close_async()
            raise

    async def write_bytes_async(self, data: bytes | bytearray | memoryview) -> Any:
        try:
            return await _worker_on("write", self.write_bytes, data, on_shutdown=self.close)
        except asyncio.CancelledError:
            await self.close_async()
            raise

    def send(self, item: Any) -> Any:
        """Write one logical stream item."""
        return self.write((item,))

    async def send_async(self, item: Any) -> Any:
        return await self.write_async((item,))

    def finish(self) -> None:
        self.close()


class FutureReader(_NativeObject):
    """A single-consumer component future supporting blocking and async reads."""

    __slots__ = ()

    @property
    def payload_type(self) -> ValType | None:
        raw = _member(self._raw, "payload_type", None)
        return None if raw is None else ValType.from_native(raw)

    @property
    def payload(self) -> ValType | None:
        return self.payload_type

    @property
    def is_ready(self) -> bool:
        return bool(_member(self._raw, "is_ready"))

    def read(self, timeout_ms: int | None = None) -> Any:
        _require_blocking_context("read_async()")
        timeout_ms = _timeout(timeout_ms)
        value = self._raw.read(timeout_ms)
        return _lift_value(value, self.payload_type)

    async def read_async(self, timeout_ms: int | None = None) -> Any:
        try:
            return await _worker_on("read", self.read, timeout_ms, on_shutdown=self.cancel)
        except asyncio.CancelledError:
            await self.cancel_async()
            raise

    def result(self, timeout_ms: int | None = None) -> Any:
        return self.read(timeout_ms)

    async def result_async(self, timeout_ms: int | None = None) -> Any:
        return await self.read_async(timeout_ms)

    def __await__(self) -> Iterator[Any]:
        return self.read_async().__await__()

    def cancel(self) -> Any:
        return self._raw.cancel()

    async def cancel_async(self) -> Any:
        # Native cancel() is a fast non-blocking signal; never route it through
        # the data threadpool that a blocked read may be occupying (P0-02).
        return self.cancel()

    def close(self) -> None:
        """Release the read end and discard any unread value."""
        self.cancel()

    async def aclose(self) -> None:
        self.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()


class FutureProducer(_ClosableChannel):
    """The writing endpoint of a single-assignment native component future."""

    __slots__ = ()

    @classmethod
    def create(cls, payload: ValType | None = None) -> Self:
        return cls._wrap(_create_endpoint("FutureProducer", payload))

    @property
    def payload_type(self) -> ValType | None:
        raw = _member(self._raw, "payload_type", None)
        return None if raw is None else ValType.from_native(raw)

    @property
    def payload(self) -> ValType | None:
        return self.payload_type

    def write(self, value: Any = None) -> Any:
        _require_blocking_context("write_async()")
        return self._require_open().write(_lower_value(value, self.payload_type))

    async def write_async(self, value: Any = None) -> Any:
        try:
            return await _worker_on("write", self.write, value, on_shutdown=self.close)
        except asyncio.CancelledError:
            await self.close_async()
            raise

    def set_result(self, value: Any = None) -> Any:
        return self.write(value)

    async def set_result_async(self, value: Any = None) -> Any:
        return await self.write_async(value)

    def cancel(self) -> None:
        cancel = getattr(self._raw, "cancel", None)

        if callable(cancel):
            cancel()
        else:
            self.close()


# ---------------------------------------------------------------------------
# Typed Python/native value adapters.
# ---------------------------------------------------------------------------

type RecordTypes = type[Any] | Mapping[tuple[str, ...] | str, type[Any]] | None


def _check_conversion_depth(depth: int) -> None:
    if depth > _MAX_VALUE_DEPTH:
        raise WitCodecError("component value exceeds the conversion depth limit")


def _record_schema(
    records: RecordTypes,
    names: tuple[str, ...],
) -> type[Any] | None:
    if records is None:
        return None

    if isinstance(records, type):
        if not is_dataclass(records):
            raise TypeError("record_types must identify dataclass classes")
        return records

    if not isinstance(records, Mapping):
        raise TypeError("record_types must be a dataclass class or schema mapping")

    schema = records.get(names)

    if schema is None:
        schema = records.get(",".join(names))

    if schema is not None and (not isinstance(schema, type) or not is_dataclass(schema)):
        raise TypeError("registered record schemas must be dataclass classes")

    return schema


def _record_fields(
    value: Record | dict[str, Any],
    descriptor: ValType | None,
) -> dict[str, Any]:
    source = value.fields if isinstance(value, Record) else value

    if type(source) is not dict or any(type(name) is not str for name in source):
        raise TypeError("component records require a dictionary with string field names")

    if descriptor is None or descriptor.kind != "record":
        return source

    expected = tuple(name for name, _ in descriptor.fields)
    expected_set = set(expected)

    if set(source) == expected_set:
        return {name: source[name] for name in expected}

    aliases = {from_wit_kebab(name): name for name in expected}

    if len(aliases) != len(expected):
        raise ValueError("ambiguous Python aliases for WIT record fields")

    if set(source) != set(aliases):
        raise ValueError("missing, mixed or unexpected component record fields")

    return {name: source[from_wit_kebab(name)] for name in expected}


def _lower_value(
    value: Any,
    descriptor: ValType | None = None,
    depth: int = 0,
) -> Any:
    """Convert public wrappers into native-callable values.

    The native boundary performs the final Wasmtime type, ownership and
    generation checks. Composite adaptation is depth-bounded independently
    of the persistent TWIT codec.
    """
    _check_conversion_depth(depth)

    if isinstance(value, ResourceHandleRef):
        raise TypeError("a live component argument requires a native ResourceHandle")

    if isinstance(value, ResourceHandle):
        raw = value._require_live()

        if descriptor is not None and descriptor.kind == "own" and not value.owned:
            raise _component_error_type()("a borrow cannot satisfy an own parameter")

        return raw

    if isinstance(value, StreamReader):
        return value._require_open()

    if isinstance(value, (StreamProducer, FutureProducer, FutureReader)):
        # A finished StreamProducer or pre-resolved FutureProducer still owns
        # its untransferred reader until transferred once into Wasm (P1-11).
        return value._raw

    if isinstance(value, (ResourceType, ValType, FuncType)):
        raise TypeError("a type descriptor is not a component value")

    if isinstance(value, (bytes, bytearray, memoryview)):
        return _byte_buffer(value)

    if isinstance(value, EnumValue):
        if descriptor is not None:
            if descriptor.kind != "enum":
                raise TypeError(f"EnumValue cannot satisfy {descriptor.kind!r}")
            if value.case not in descriptor.names:
                raise ValueError(f"unknown enum case {value.case!r}")
        return value.case

    if isinstance(value, Flags):
        if descriptor is not None and descriptor.kind != "flags":
            raise TypeError(f"Flags cannot satisfy {descriptor.kind!r}")
        return list(value.names)

    if isinstance(value, OptionNone):
        if descriptor is not None and descriptor.kind != "option":
            raise TypeError(f"OptionNone cannot satisfy {descriptor.kind!r}")
        return None

    if isinstance(value, Some):
        if descriptor is not None and descriptor.kind != "option":
            raise TypeError(f"Some cannot satisfy {descriptor.kind!r}")
        child_type = descriptor.element if descriptor is not None else None
        return Some(_lower_value(value.value, child_type, depth + 1))

    if isinstance(value, Variant):
        if not value.has_payload:
            return value

        child_type = None

        if descriptor is not None and descriptor.kind == "variant":
            case_types = dict(descriptor.cases)

            if value.case not in case_types:
                raise ValueError(f"unknown variant case {value.case!r}")

            child_type = case_types[value.case]

            if child_type is None:
                raise ValueError("payload supplied for a payloadless variant case")

        return Variant(value.case, _lower_value(value.payload, child_type, depth + 1))

    if isinstance(value, (Ok, Err)):
        child_type = None

        if descriptor is not None and descriptor.kind == "result":
            child_type = descriptor.ok if isinstance(value, Ok) else descriptor.err

            if value.has_payload != (child_type is not None):
                raise ValueError("result payload presence does not match its WIT arm")

        if not value.has_payload:
            return value

        return type(value)(_lower_value(value.value, child_type, depth + 1))

    if isinstance(value, Record) or (not isinstance(value, type) and is_dataclass(value)):
        record = value if isinstance(value, Record) else dataclass_to_record(value)
        source = _record_fields(record, descriptor)

        type_map = (
            dict(descriptor.fields)
            if descriptor is not None and descriptor.kind == "record"
            else {}
        )

        return Record(
            {
                name: _lower_value(item, type_map.get(name), depth + 1)
                for name, item in source.items()
            }
        )

    if type(value) is dict:
        if descriptor is not None and descriptor.kind == "record":
            source = _record_fields(value, descriptor)
            type_map = dict(descriptor.fields)

            return {
                name: _lower_value(item, type_map[name], depth + 1) for name, item in source.items()
            }

        key_type = descriptor.key if descriptor is not None else None
        item_type = descriptor.value if descriptor is not None else None
        lowered_map: dict[Any, Any] = {}

        for key, item in value.items():
            lowered_key = _lower_value(key, key_type, depth + 1)
            if lowered_key in lowered_map:
                raise ValueError("duplicate map key after component conversion")
            lowered_map[lowered_key] = _lower_value(item, item_type, depth + 1)

        return lowered_map

    if type(value) is list:
        if (
            descriptor is not None
            and descriptor.kind == "fixed-length-list"
            and len(value) != descriptor.length
        ):
            raise ValueError("incorrect fixed-length list size")

        element = descriptor.element if descriptor is not None else None
        return [_lower_value(item, element, depth + 1) for item in value]

    if type(value) is tuple:
        if descriptor is not None and descriptor.kind == "tuple":
            if len(value) != len(descriptor.items):
                raise ValueError("incorrect component tuple arity")

            return tuple(
                _lower_value(item, item_type, depth + 1)
                for item, item_type in zip(value, descriptor.items, strict=True)
            )

        return tuple(_lower_value(item, None, depth + 1) for item in value)

    if descriptor is not None and descriptor.kind == "flags":
        from enum import IntFlag

        if isinstance(value, IntFlag):
            return list(intflag_to_names(value))

    return value


def _lift_value(
    value: Any,
    descriptor: ValType | None = None,
    record_types: RecordTypes = None,
    depth: int = 0,
) -> Any:
    """Wrap native handles and optionally reconstruct explicitly selected records."""
    _check_conversion_depth(depth)

    if isinstance(value, _NativeObject):
        return value

    if _native_instance(value, "ResourceHandle"):
        return ResourceHandle._wrap(value)

    if _native_instance(value, "StreamReader"):
        return StreamReader._wrap(value)

    if _native_instance(value, "StreamProducer"):
        return StreamProducer._wrap(value)

    if _native_instance(value, "FutureReader"):
        return FutureReader._wrap(value)

    if _native_instance(value, "FutureProducer"):
        return FutureProducer._wrap(value)

    if isinstance(value, ResourceHandleRef):
        raise _component_error_type()("native result exposed an unvalidated resource reference")

    if descriptor is not None and descriptor.is_bytes:
        if isinstance(value, (bytes, bytearray, memoryview)):
            return _byte_buffer(value)

        if isinstance(value, (list, tuple)):
            return bytes(U8(item) for item in value)

        raise _component_error_type()("list<u8> result is not a byte buffer")

    if isinstance(value, (bytearray, memoryview)):
        return _byte_buffer(value)

    if isinstance(value, (bytes, str, int, float, bool)) or value is None:
        return value

    nested_records = record_types if isinstance(record_types, Mapping) else None

    if isinstance(value, Some):
        inner = descriptor.element if descriptor is not None else None
        return Some(_lift_value(value.value, inner, record_types, depth + 1))

    if isinstance(value, Variant):
        if not value.has_payload:
            return value

        payload_type = None

        if descriptor is not None and descriptor.kind == "variant":
            payload_type = dict(descriptor.cases).get(value.case)

        return Variant(
            value.case,
            _lift_value(value.payload, payload_type, record_types, depth + 1),
        )

    if isinstance(value, (Ok, Err)):
        if not value.has_payload:
            return value

        arm = None

        if descriptor is not None and descriptor.kind == "result":
            arm = descriptor.ok if isinstance(value, Ok) else descriptor.err

        return type(value)(_lift_value(value.value, arm, record_types, depth + 1))

    if isinstance(value, Record) or (
        type(value) is dict and descriptor is not None and descriptor.kind == "record"
    ):
        source = _record_fields(value, descriptor)
        field_types = dict(descriptor.fields) if descriptor is not None else {}

        converted = Record(
            {
                name: _lift_value(item, field_types.get(name), nested_records, depth + 1)
                for name, item in source.items()
            }
        )

        schema = _record_schema(record_types, tuple(converted.fields))

        if schema is not None:
            return record_to_dataclass(schema, converted)

        return converted

    if type(value) is dict:
        key_type = descriptor.key if descriptor is not None else None
        item_type = descriptor.value if descriptor is not None else None
        lifted_map: dict[Any, Any] = {}

        for key, item in value.items():
            lifted_key = _lift_value(key, key_type, None, depth + 1)
            if lifted_key in lifted_map:
                raise ValueError("duplicate map key after component conversion")
            lifted_map[lifted_key] = _lift_value(item, item_type, record_types, depth + 1)

        return lifted_map

    if type(value) is list:
        element = descriptor.element if descriptor is not None else None

        if (
            descriptor is not None
            and descriptor.kind == "fixed-length-list"
            and len(value) != descriptor.length
        ):
            raise _component_error_type()("native fixed-length list has the wrong size")

        return [_lift_value(item, element, record_types, depth + 1) for item in value]

    if type(value) is tuple:
        if descriptor is not None and descriptor.kind == "tuple":
            if len(value) != len(descriptor.items):
                raise _component_error_type()("native tuple has the wrong arity")

            return tuple(
                _lift_value(item, item_type, record_types, depth + 1)
                for item, item_type in zip(value, descriptor.items, strict=True)
            )

        return tuple(_lift_value(item, None, record_types, depth + 1) for item in value)

    return value


def _lift_results(
    result: Any,
    types: tuple[ValType, ...],
    record_types: RecordTypes,
) -> Any:
    if not types:
        if result is not None and result != ():
            raise _component_error_type()("native function returned unexpected results")
        return None

    if len(types) == 1:
        return _lift_value(result, types[0], record_types)

    if not isinstance(result, (list, tuple)) or len(result) != len(types):
        raise _component_error_type()("native function returned the wrong result arity")

    return tuple(
        _lift_value(value, descriptor, record_types)
        for value, descriptor in zip(result, types, strict=True)
    )


# ---------------------------------------------------------------------------
# Component functions and reflection metadata.
# ---------------------------------------------------------------------------


class ComponentFunc(_NativeObject):
    """A callable export bound to its native component instance and store."""

    __slots__ = ("_cached_type",)

    def __init__(self, raw: Any) -> None:
        super().__init__(raw)
        self._cached_type: FuncType | None = None

    @classmethod
    @override
    def _wrap(cls, raw: Any) -> Self:
        if isinstance(raw, cls):
            return raw
        return cls(raw)

    @property
    def name(self) -> str:
        return str(_member(self._raw, "name"))

    @property
    def ty(self) -> FuncType:
        cached = self._cached_type

        if cached is None:
            metadata = _member(self._raw, "ty", None)
            cached = FuncType.from_native(self._raw if metadata is None else metadata)
            self._cached_type = cached

        return cached

    @property
    def is_async(self) -> bool:
        return self.ty.is_async

    def params(self) -> tuple[tuple[str, ValType], ...]:
        return self.ty.params

    def results(self) -> tuple[ValType, ...]:
        return self.ty.results

    def _arguments(self, args: tuple[Any, ...]) -> tuple[Any, ...]:
        parameters = self.ty.params

        if len(args) != len(parameters):
            raise TypeError(
                f"{self.name} expects {len(parameters)} arguments, received {len(args)}"
            )

        return tuple(
            _lower_value(value, descriptor)
            for value, (_, descriptor) in zip(args, parameters, strict=True)
        )

    def _invoke(
        self,
        args: tuple[Any, ...],
        record_types: RecordTypes,
        *,
        asynchronous: bool,
    ) -> Any:
        arguments = self._arguments(args)
        result_types = self.ty.results

        result = self._raw.call_async(*arguments) if asynchronous else self._raw.call(*arguments)

        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise _component_error_type()(
                "native component calls must expose blocking GIL-detached entry points"
            )

        return _lift_results(result, result_types, record_types)

    def call(self, *args: Any, record_types: RecordTypes = None) -> Any:
        """Invoke an export from a synchronous caller.

        record_types may be a dataclass class for a record result or a mapping
        from ordered WIT field-name tuples to explicit dataclass classes.
        """
        _require_blocking_context("call_async()")
        return self._invoke(args, record_types, asynchronous=False)

    async def call_async(self, *args: Any, record_types: RecordTypes = None) -> Any:
        """Invoke through the native concurrent Component Model call path."""
        return await _worker(
            self._invoke,
            args,
            record_types,
            asynchronous=True,
        )

    def __call__(self, *args: Any, record_types: RecordTypes = None) -> Any:
        return self.call(*args, record_types=record_types)


def _lift_reflection(value: Any, depth: int = 0) -> Any:
    """Preserve native export trees while adapting recognized public types."""
    if depth > _MAX_TYPE_DEPTH:
        raise ValueError("component reflection tree exceeds the depth limit")

    if _native_instance(value, "ValType"):
        return ValType.from_native(value)

    if _native_instance(value, "ResourceType"):
        return ResourceType.from_native(value)

    if _native_instance(value, "ComponentFunc"):
        return ComponentFunc._wrap(value)

    if _native_instance(value, "ComponentInstance"):
        return ComponentInstance._wrap(value)

    if _native_instance(value, "ResourceHandle"):
        return ResourceHandle._wrap(value)

    if isinstance(value, Mapping):
        return {name: _lift_reflection(item, depth + 1) for name, item in value.items()}

    if type(value) is list:
        return [_lift_reflection(item, depth + 1) for item in value]

    if type(value) is tuple:
        return tuple(_lift_reflection(item, depth + 1) for item in value)

    return value


def _lookup_export(exports: Any, name: str) -> Any:
    if isinstance(exports, Mapping):
        return exports.get(name)

    if isinstance(exports, (tuple, list)):
        for entry in exports:
            if isinstance(entry, (tuple, list)) and len(entry) == 2:
                if entry[0] == name:
                    return entry[1]
            elif isinstance(entry, Mapping) and entry.get("name") == name:
                return entry

    return None


def _lookup_path(exports: Any, path: tuple[str, ...]) -> Any:
    current = exports

    for name in path:
        name = _name(name)

        if isinstance(current, ComponentInstance):
            current = current.exports()
        elif isinstance(current, Mapping) and "exports" in current:
            nested = current["exports"]
            if isinstance(nested, (Mapping, list, tuple)):
                current = nested

        current = _lookup_export(current, name)

        if current is None:
            return None

    return current


class ComponentInstance(_NativeObject):
    """An instantiated component with store-bound exports.

    Each store has up to 1,024 host resource slots and a separate Wasmtime
    limit of 2,048 component async resources. A conversion scope can borrow
    up to 256 handles and lend up to 256 handles independently.
    """

    __slots__ = ()

    @property
    def generation(self) -> int | None:
        value = _member(self._raw, "generation", None)
        return None if value is None else int(value)

    @property
    def is_closed(self) -> bool:
        return bool(_member(self._raw, "is_closed", False))

    def _require_open(self) -> Any:
        if self.is_closed:
            raise _component_error_type()("component instance is closed")
        return self._raw

    def exports(self) -> Any:
        return _lift_reflection(_member(self._require_open(), "exports"))

    def get_export(self, *path: str) -> Any:
        if not path:
            raise ValueError("an export path is required")

        return _lookup_path(self.exports(), path)

    def get_func(self, name: str, *, interface: str | None = None) -> ComponentFunc:
        """Resolve a function in the root or a named exported interface."""
        name = _name(name, description="export name")

        if interface is not None:
            interface = _name(interface, description="interface name")

        raw = self._require_open().get_func(interface, name)
        return ComponentFunc._wrap(raw)

    def new_resource(self, name: str, *, interface: str | None = None) -> ResourceHandle:
        """Allocate a new owned host resource handle bound to this instance generation."""
        name = _name(name, description="resource name")

        if interface is not None:
            interface = _name(interface, description="interface name")

        raw = self._require_open().new_resource(interface, name)
        return ResourceHandle._wrap(raw)

    def authorize_resource(self, handle: ResourceHandle, *, method: str) -> None:
        """Check a live host resource before dispatching a free-form operation.

        Canonical WIT methods already run this check during import dispatch.
        Free functions that implement their own operation selection can call
        this helper with the resource and the operation they intend to use.
        """
        if not isinstance(handle, ResourceHandle):
            raise TypeError("expected a native ResourceHandle")
        raw = handle._require_live()
        if not _native_instance(raw, "ResourceHandle"):
            raise TypeError("expected a native ResourceHandle")
        self._require_open().authorize_resource(
            raw.type_id,
            raw.rep,
            raw.generation,
            True if raw.owned else None,
            _name(method, description="resource method name"),
        )

    def close(self) -> None:
        """Close the instance when supported by the native ownership API."""
        if self.is_closed:
            return

        close = getattr(self._raw, "close", None)

        if callable(close):
            close()
        else:
            raise ComponentUnavailableError(
                "the installed PyComponentInstance does not expose explicit close()"
            )

    async def aclose(self) -> None:
        # Interrupt a suspended call before joining on a daemon control thread
        # independent of the caller's default executor and channel waits (P1-03).
        self._raw.request_close()
        await _worker_on("control", self._raw.close, on_shutdown=self._raw.request_close)

    def __enter__(self) -> Self:
        self._require_open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    async def __aenter__(self) -> Self:
        self._require_open()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()


class Component(_NativeObject):
    """Compiled Wasmtime component using Parru's engine and ISA policy."""

    __slots__ = ()

    def __init__(
        self,
        data: bytes | bytearray | memoryview,
        *,
        allow_simd: bool = False,
    ) -> None:
        if type(allow_simd) is not bool:
            raise TypeError("allow_simd must be a bool")

        binary = _byte_buffer(data)
        raw = _native_class("Component").from_bytes(binary, allow_simd=allow_simd)
        super().__init__(raw)

    @classmethod
    def from_bytes(
        cls,
        data: bytes | bytearray | memoryview,
        *,
        allow_simd: bool = False,
    ) -> Self:
        """Compile a component from its binary representation."""
        return cls(data, allow_simd=allow_simd)

    @classmethod
    def from_file(
        cls,
        path: str | PathLike[str],
        *,
        allow_simd: bool = False,
    ) -> Self:
        """Compile a component directly from a filesystem path."""
        if type(allow_simd) is not bool:
            raise TypeError("allow_simd must be a bool")

        filename = os.fspath(path)

        if not isinstance(filename, str) or "\x00" in filename:
            raise ValueError("expected a text filesystem path without NUL")

        raw = _native_class("Component").from_file(filename, allow_simd=allow_simd)
        return cls._wrap(raw)

    @classmethod
    async def from_bytes_async(
        cls,
        data: bytes | bytearray | memoryview,
        *,
        allow_simd: bool = False,
    ) -> Self:
        """Compile without blocking the caller's event loop."""
        return await _worker(
            cls.from_bytes,
            _byte_buffer(data),
            allow_simd=allow_simd,
        )

    @classmethod
    async def from_file_async(
        cls,
        path: str | PathLike[str],
        *,
        allow_simd: bool = False,
    ) -> Self:
        return await _worker(cls.from_file, path, allow_simd=allow_simd)

    def exports(self) -> Any:
        return _lift_reflection(_member(self._raw, "exports"))

    def imports(self) -> Any:
        return _lift_reflection(_member(self._raw, "imports"))

    def get_export(self, *path: str) -> Any:
        if not path:
            raise ValueError("an export path is required")
        return _lookup_path(self.exports(), path)

    def get_import(self, *path: str) -> Any:
        if not path:
            raise ValueError("an import path is required")
        return _lookup_path(self.imports(), path)


# ---------------------------------------------------------------------------
# Linker registrations and asynchronous callback dispatch.
# ---------------------------------------------------------------------------


def _sync_callback(function: Callable[..., Any]) -> Callable[..., Any]:
    if not callable(function):
        raise TypeError("host callback must be callable")

    if inspect.iscoroutinefunction(function) or inspect.iscoroutinefunction(
        type(function).__call__
    ):
        raise TypeError("register coroutine callbacks with add_func_async()")

    def invoke(*args: Any) -> Any:
        arguments = tuple(_lift_value(value) for value in args)
        result = function(*arguments)

        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError("synchronous callback returned an awaitable")

        return _lower_value(result)

    return invoke


def _async_callback(
    function: Callable[..., Awaitable[Any]],
) -> Callable[..., Awaitable[Any]]:
    if not callable(function):
        raise TypeError("async host callback must be callable")

    async def invoke(*args: Any) -> Any:
        arguments = tuple(_lift_value(value) for value in args)
        pending = function(*arguments)

        if not inspect.isawaitable(pending):
            raise TypeError("async host callback did not return an awaitable")

        result = await pending
        return _lower_value(result)

    return invoke


def _destructor_callback(
    destructor: Callable[..., Any] | None,
) -> Callable[..., Any] | None:
    if destructor is None:
        return None

    if not callable(destructor):
        raise TypeError("resource destructor must be callable")

    if inspect.iscoroutinefunction(destructor):
        raise TypeError("resource destructors must be synchronous")

    def invoke(*args: Any) -> None:
        result = destructor(*(_lift_value(value) for value in args))

        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError("resource destructor returned an awaitable")

        if result is not None:
            raise TypeError("resource destructor must return None")

    return invoke


class ComponentLinker:
    """A root linker or an interface-scoped view into a shared native linker.

    Registration uses the native interface-first ABI. Public methods accept
    the function or resource name first and an optional keyword interface.

    The native extension owns registered callbacks and the synchronized
    linker plan. Each instantiation obtains a fresh, store-bound instance.
    """

    __slots__ = ("_raw", "_scope")

    def __init__(self) -> None:
        api = _native_class("ComponentLinker")
        factory = getattr(api, "new", None)

        self._raw = factory() if callable(factory) else api()
        self._scope: str | None = None

    @classmethod
    def _scoped(cls, raw: Any, interface: str | None) -> Self:
        instance = cls.__new__(cls)
        instance._raw = raw
        instance._scope = interface
        return instance

    @property
    def interface(self) -> str | None:
        return self._scope

    def root(self) -> Self:
        """Return a root-scoped view sharing the same native linker."""
        return type(self)._scoped(self._raw, None)

    def instance(self, name: str) -> Self:
        """Return an interface-scoped registration builder."""
        interface = _name(name, description="interface name")
        return type(self)._scoped(self._raw, interface)

    def _interface(self, interface: str | None) -> str | None:
        if interface is None:
            return self._scope

        interface = _name(interface, description="interface name")

        if self._scope is not None and self._scope != interface:
            raise ValueError("explicit interface conflicts with the scoped linker")

        return interface

    def add_func(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        interface: str | None = None,
    ) -> None:
        """Register a synchronous Python host function."""
        name = _name(name, description="host function name")
        scope = self._interface(interface)
        handler = _sync_callback(fn)

        self._raw.add_func(scope, name, handler)

    def add_func_async(
        self,
        name: str,
        fn: Callable[..., Awaitable[Any]],
        *,
        interface: str | None = None,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        """Register an awaitable host callback with its owning event loop.

        A registration inside an asyncio task captures its running loop.
        Outside an event loop, None selects the native callback dispatcher's
        background Python loop.

        The native dispatcher schedules the coroutine without waiting for
        arbitrary Python execution on a Wasmtime store or Tokio worker.
        """
        name = _name(name, description="async host function name")
        scope = self._interface(interface)
        handler = _async_callback(fn)

        selected_loop = _running_loop() if loop is None else loop

        if selected_loop is not None:
            if not isinstance(selected_loop, asyncio.AbstractEventLoop):
                raise TypeError("loop must be an asyncio event loop or None")
            if selected_loop.is_closed():
                raise RuntimeError("cannot register a callback on a closed event loop")
            if not selected_loop.is_running():
                raise RuntimeError("the callback event loop must be running")

        self._raw.add_func_async(scope, name, handler, selected_loop)

    def add_resource(
        self,
        name: str,
        *,
        interface: str | None = None,
        destructor: Callable[..., Any] | None = None,
        methods: Iterable[str] | None = None,
    ) -> ResourceType:
        """Register a host resource and optional destruction hook.

        With an explicit allowlist, only named WIT instance and static
        methods can call handlers in this interface. For example, include
        "count" to allow "[method]database.count" on resource "database".
        When omitted, every explicitly linked public method is available.
        Free functions can use ComponentInstance.authorize_resource().
        """
        name = _name(name, description="resource name")
        scope = self._interface(interface)
        handler = _destructor_callback(destructor)

        if methods is not None:
            if isinstance(methods, (str, bytes)):
                raise TypeError("methods must be an iterable of method names")
            allowlist = [_name(method, description="resource method name") for method in methods]
            resource = self._raw.add_resource(scope, name, handler, allowlist)
        else:
            resource = self._raw.add_resource(scope, name, handler)

        if resource is None:
            return ResourceType(name)

        if type(resource) is int:
            return ResourceType(name, resource)

        return ResourceType.from_native(resource)

    def define_unknown_imports_as_traps(self) -> None:
        """Opt into native trap definitions for unresolved imports."""
        self._raw.define_unknown_imports_as_traps()

    def instantiate(self, component: Component) -> ComponentInstance:
        """Instantiate from a synchronous caller."""
        _require_blocking_context("instantiate_async()")

        if not isinstance(component, Component):
            raise TypeError("instantiate requires a compiled Component")

        raw = self._raw.instantiate(component._raw)
        return ComponentInstance._wrap(raw)

    async def instantiate_async(self, component: Component) -> ComponentInstance:
        """Instantiate through the native async-required store path."""
        if not isinstance(component, Component):
            raise TypeError("instantiate_async requires a compiled Component")

        raw = await _worker(self._raw.instantiate_async, component._raw)

        if inspect.isawaitable(raw):
            if inspect.iscoroutine(raw):
                raw.close()
            raise _component_error_type()(
                "PyComponentLinker.instantiate_async must provide a detached blocking entry point"
            )

        return ComponentInstance._wrap(raw)


# Familiar short names for callers using component-model linker conventions.
Linker = ComponentLinker
Instance = ComponentInstance
Func = ComponentFunc


__all__ = [
    "F32",
    "F64",
    "S8",
    "S16",
    "S32",
    "S64",
    "U8",
    "U16",
    "U32",
    "U64",
    "Char",
    "Component",
    "ComponentError",
    "ComponentFunc",
    "ComponentInstance",
    "ComponentLinker",
    "ComponentUnavailableError",
    "EnumValue",
    "Err",
    "Flags",
    "Func",
    "FuncType",
    "FunctionType",
    "FutureProducer",
    "FutureReader",
    "Instance",
    "Linker",
    "Ok",
    "OptionNone",
    "Record",
    "RecordTypes",
    "ResourceHandle",
    "ResourceHandleRef",
    "ResourceType",
    "Result",
    "Some",
    "StreamProducer",
    "StreamReader",
    "ValType",
    "Variant",
    "WitCodecError",
    "dataclass_to_record",
    "decode_dataclass",
    "from_wit_kebab",
    "intflag_to_names",
    "names_to_intflag",
    "record_to_dataclass",
    "to_wit_kebab",
]
