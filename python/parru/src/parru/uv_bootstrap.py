"""Fail-closed native `parru-wasm64` PEP 751 wheel resolver, verifier, and PatchFS bootstrapper.

Resolves Python packages via `uv pip compile --universal --python-version 3.15
--format pylock.toml --no-build` (zero Emscripten / zero `wasm32` platform tags,
zero host PEP 517 execution), evaluates PEP 508 environment markers natively for
`parru-wasm64` (zero `eval()`), selects strictly pure-Python `*-none-any.whl`
artifacts (or delegates compiled packages to Parru Wasm64 `dylink.0` native
bundles), builds pinned Git pure-Python wheels strictly inside a two-stage Wasm64
sandbox (Stage 1 fetch-only `dulwich >= 1.2.22` over `HostHttpBroker`, Stage 2
offline PEP 517 builder with zero host FS/env/network), verifies every wheel's
SHA-256 and every member's `*.dist-info/RECORD` digest, strips inert Windows
launcher stubs, and rejects native executable/object binaries (including
executable `.bin` magic).
"""

import base64
import csv
import email.parser
import hashlib
import importlib.util
import inspect
import io
import json
import marshal
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
lazy from collections.abc import Callable, Mapping, Sequence

from parru._version import __version__

_FORBIDDEN_SUFFIXES: tuple[str, ...] = (".so", ".pyd", ".dylib", ".dll", ".exe")
_INERT_WINDOWS_LAUNCHERS: frozenset[str] = frozenset(
    {
        "pip/_vendor/distlib/w32.exe",
        "pip/_vendor/distlib/w64.exe",
        "pip/_vendor/distlib/t32.exe",
        "pip/_vendor/distlib/t64.exe",
        "pip/_vendor/distlib/w64-arm.exe",
        "pip/_vendor/distlib/t64-arm.exe",
        "distlib/w32.exe",
        "distlib/w64.exe",
        "distlib/t32.exe",
        "distlib/t64.exe",
        "distlib/w64-arm.exe",
        "distlib/t64-arm.exe",
        "installer/_scripts/w32.exe",
        "installer/_scripts/w64.exe",
        "installer/_scripts/w_arm.exe",
        "installer/_scripts/w32-arm.exe",
        "installer/_scripts/w64-arm.exe",
        "installer/_scripts/t32.exe",
        "installer/_scripts/t64.exe",
        "installer/_scripts/t_arm.exe",
        "installer/_scripts/t32-arm.exe",
        "installer/_scripts/t64-arm.exe",
        "setuptools/cli.exe",
        "setuptools/cli-32.exe",
        "setuptools/cli-64.exe",
        "setuptools/cli-arm64.exe",
        "setuptools/gui.exe",
        "setuptools/gui-32.exe",
        "setuptools/gui-64.exe",
        "setuptools/gui-arm64.exe",
    }
)
_MACHO_MAGICS: frozenset[bytes] = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }
)
_PARRU_WASM64_ENV: dict[str, str] = {
    "os_name": "posix",
    "sys_platform": "parru-wasm64",
    "platform_machine": "wasm64",
    "platform_python_implementation": "CPython",
    "platform_release": __version__,
    "platform_system": "Parru",
    "platform_version": "wasm64-wasi-0.3.3",
    "python_version": "3.15",
    "python_full_version": "3.15.3",
    "implementation_name": "cpython",
    "implementation_version": "3.15.3",
}
_DET_ZIP_DATE: tuple[int, int, int, int, int, int] = (2026, 12, 23, 0, 0, 0)
_DEFAULT_SKIP_TOP_DIRS: frozenset[str] = frozenset({"bin", "__pycache__"})
_DEFAULT_META_UNHASHED: frozenset[str] = frozenset(
    {"RECORD", "INSTALLER", "REQUESTED", "direct_url.json"}
)
_PEP503_RE = re.compile(r"[-_.]+")
_REQ_SPLIT_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s*\[([^\]]*)\])?")
_MARKER_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<op>===|==|!=|<=|>=|<|>|~=|not\s+in\b|in\b|and\b|or\b)
        |(?P<paren>[()])
        |(?P<str>'[^']*'|"[^"]*")
        |(?P<ident>[A-Za-z_][A-Za-z0-9_.]*)
    )""",
    re.VERBOSE,
)


class WheelBootstrapError(ValueError):
    """Raised when a wheel archive violates Parru PatchFS bootstrap policy."""


@dataclass(frozen=True, slots=True)
class VerifiedWheelMember:
    """A SHA-256 verified pure-Python file ready to stage into PatchFS."""

    member_path: str
    patchfs_path: str
    sha256_hex: str
    data: bytes


@dataclass(frozen=True, slots=True)
class InstalledDistribution:
    """Summary metadata for a distribution installed or linked into the guest."""

    name: str
    version: str
    file_count: int


@dataclass(frozen=True, slots=True)
class PackageInstallResult:
    """Receipt returned after installing pure-Python packages into a guest."""

    packages: tuple[str, ...]
    distributions: tuple[InstalledDistribution, ...]
    layout: Literal["zip", "directory"]
    patchfs_paths: tuple[str, ...]
    file_count: int
    total_bytes: int
    elapsed_ms: float
    bundle_zip_path: str | None = None


@dataclass(frozen=True, slots=True)
class UniversalResolutionPlan:
    """Native `parru-wasm64` resolution plan produced from PEP 751 `pylock.toml`."""

    pure_wheels: tuple[tuple[str, str, Path], ...]  # (norm_name, version, local_whl_path)
    native_packages: tuple[tuple[str, str], ...]  # (norm_name, version)
    missing_binary_packages: tuple[tuple[str, str], ...]  # (norm_name, version)


GIT_MODE_REGULAR: int = 0o100644
GIT_MODE_EXECUTABLE: int = 0o100755
GIT_MODE_DIR: int = 0o040000
GIT_MODE_SYMLINK: int = 0o120000
GIT_MODE_SUBMODULE: int = 0o160000

DULWICH_MIN_VERSION: tuple[int, int, int] = (1, 2, 22)
DEFAULT_MAX_GIT_FILES: int = 4_096
DEFAULT_MAX_GIT_FILE_BYTES: int = 10 * 1024 * 1024
DEFAULT_MAX_GIT_TOTAL_BYTES: int = 50 * 1024 * 1024
DEFAULT_MAX_GIT_FETCH_BYTES: int = 64 * 1024 * 1024
DEFAULT_MAX_GIT_TREE_DEPTH: int = 64
DEFAULT_MAX_BUILT_WHEEL_BYTES: int = 50 * 1024 * 1024

_COMMIT_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_PY_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WHEEL_SHA_PREFIX_RE = re.compile(r"^[0-9a-f]{16}_(.+)$")

_STAGE1_SUPPORT_CLOSURES: dict[str, tuple[str, ...]] = {
    "dulwich": ("dulwich", "urllib3"),
    "urllib3": ("urllib3",),
}
_STAGE2_BACKEND_CLOSURES: dict[str, tuple[str, ...]] = {
    "flit-core": ("flit-core",),
    "hatchling": ("hatchling", "packaging", "pathspec", "pluggy", "trove-classifiers"),
    "setuptools": ("setuptools", "wheel", "packaging"),
    "wheel": ("wheel",),
    "poetry-core": ("poetry-core",),
    "setuptools-scm": ("setuptools-scm", "packaging", "setuptools", "wheel"),
    "editables": ("editables",),
    "packaging": ("packaging",),
    "pathspec": ("pathspec",),
    "pluggy": ("pluggy",),
    "trove-classifiers": ("trove-classifiers",),
    "tomli": ("tomli",),
    "pdm-backend": ("pdm-backend",),
}
_BACKEND_TOP_MODULE_TO_PKG: dict[str, str] = {
    "flit_core": "flit-core",
    "hatchling": "hatchling",
    "setuptools": "setuptools",
    "poetry": "poetry-core",
    "pdm": "pdm-backend",
}

_GIT_SANDBOX_LOCK = threading.Lock()
_GIT_SANDBOX_POOLS: dict[int, Any] = {}
_STAGE_SITE_ZIP_CACHE: dict[tuple[object, ...], bytes] = {}


@dataclass(frozen=True, slots=True)
class SandboxedGitBuildResult:
    """Verified pure-Python wheel built strictly inside the two-stage Wasm64 Git sandbox."""

    wheel_path: Path
    wheel_bytes: bytes
    wheel_filename: str
    commit_id: str
    tree_id: str
    protocol_version: int
    file_count: int
    total_source_bytes: int
    build_backend: str
    stage1_session_id: str
    stage2_session_id: str


@dataclass(frozen=True, slots=True)
class _DirectGitRequirement:
    pkg_name: str
    extras: frozenset[str]
    url: str
    commit_id: str
    subdirectory: str
    active: bool


def normalize_pep503(name: str) -> str:
    """Canonical PEP 503 package name."""
    return _PEP503_RE.sub("-", name.strip()).lower()


def _parse_req_name_and_extras(spec: str) -> tuple[str, frozenset[str]]:
    m = _REQ_SPLIT_RE.match(spec)
    if m is None:
        return "", frozenset()
    name = normalize_pep503(m.group(1))
    extras_raw = m.group(2) or ""
    extras = frozenset(normalize_pep503(e) for e in extras_raw.split(",") if e.strip())
    return name, extras


def _version_tuple(raw: str) -> tuple[int, ...]:
    parts: list[int] = []
    for tok in re.split(r"[.\-+]", raw.strip()):
        m = re.match(r"(\d+)", tok)
        if not m:
            break
        parts.append(int(m.group(1)))
    return tuple(parts) if parts else (0,)


def _cmp_marker_values(op: str, left: str, right: str) -> bool:
    if op in ("==", "==="):
        return left == right
    if op == "!=":
        return left != right
    if op == "in":
        return left in right
    if op == "not in":
        return left not in right
    if op == "~=":
        lv, rv = _version_tuple(left), _version_tuple(right)
        return lv >= rv and lv[: max(1, len(rv) - 1)] == rv[: max(1, len(rv) - 1)]
    lv, rv = _version_tuple(left), _version_tuple(right)
    if op == "<":
        return lv < rv
    if op == "<=":
        return lv <= rv
    if op == ">":
        return lv > rv
    if op == ">=":
        return lv >= rv
    raise WheelBootstrapError(f"unsupported PEP 508 marker operator: {op!r}")


def evaluate_pep508_marker(
    marker: str,
    *,
    env: Mapping[str, str] | None = None,
    extra: str = "",
) -> bool:
    """Safely evaluate a PEP 508 marker expression for `parru-wasm64` (zero `eval()`)."""
    text = marker.strip()
    if not text:
        return True
    active_env = dict(_PARRU_WASM64_ENV if env is None else env)
    active_env["extra"] = normalize_pep503(extra) if extra else ""

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        if text[pos:].isspace():
            break
        m = _MARKER_TOKEN_RE.match(text, pos)
        if m is None:
            raise WheelBootstrapError(f"invalid PEP 508 marker syntax near {text[pos:]!r}")
        kind = m.lastgroup or ""
        val = m.group(kind)
        if kind == "op":
            val = re.sub(r"\s+", " ", val)
        tokens.append((kind, val))
        pos = m.end()

    idx = 0

    def peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while (tok := peek()) is not None and tok == ("op", "or"):
            consume()
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_atom()
        while (tok := peek()) is not None and tok == ("op", "and"):
            consume()
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_value() -> str:
        kind, raw = consume()
        if kind == "str":
            return raw[1:-1]
        if kind == "ident":
            return active_env.get(raw, "")
        raise WheelBootstrapError(f"unexpected PEP 508 marker token: {raw!r}")

    def parse_atom() -> bool:
        tok = peek()
        if tok is None:
            raise WheelBootstrapError("unexpected end of PEP 508 marker")
        if tok == ("paren", "("):
            consume()
            val = parse_or()
            closing = consume() if peek() is not None else ("", "")
            if closing != ("paren", ")"):
                raise WheelBootstrapError(f"expected ')' in PEP 508 marker, got {closing!r}")
            return val
        lhs_tok = peek()
        if lhs_tok is None:
            raise WheelBootstrapError("unexpected end of PEP 508 marker lhs")
        lhs = parse_value()
        op_tok = consume() if peek() is not None else ("", "")
        if op_tok[0] != "op":
            raise WheelBootstrapError(f"expected comparison operator in marker, got {op_tok!r}")
        rhs_tok = peek()
        if rhs_tok is None:
            raise WheelBootstrapError("unexpected end of PEP 508 marker rhs")
        rhs = parse_value()
        if (lhs_tok[0] == "ident" and lhs_tok[1] == "extra") or (
            rhs_tok[0] == "ident" and rhs_tok[1] == "extra"
        ):
            lhs = normalize_pep503(lhs)
            rhs = normalize_pep503(rhs)
        return _cmp_marker_values(op_tok[1], lhs, rhs)

    result = parse_or()
    if idx != len(tokens):
        raise WheelBootstrapError(f"trailing tokens in PEP 508 marker: {tokens[idx:]!r}")
    return result


def is_inert_distlib_launcher(rel_path: str) -> bool:
    """Return True strictly for inert Windows launcher stubs in pip/distlib/installer/setuptools."""
    return rel_path in _INERT_WINDOWS_LAUNCHERS


def has_executable_magic(data: bytes) -> bool:
    """Return True if bytes start with ELF, PE/COFF MZ, Mach-O, or raw Wasm magic."""
    if data.startswith((b"\x7fELF", b"\x00asm")):
        return True
    if data.startswith(b"MZ") and len(data) >= 64:
        return True
    return len(data) >= 4 and data[:4] in _MACHO_MAGICS


def validate_member_path(
    raw: str,
    *,
    allow_inert_distlib_launcher: bool = False,
) -> str:
    """Reject traversal, absolute paths, backslashes, and native binaries."""
    if not raw or raw.startswith("/") or "\\" in raw or "\x00" in raw:
        raise WheelBootstrapError(f"invalid wheel member path: {raw!r}")
    lower = raw.lower()
    if not (allow_inert_distlib_launcher and is_inert_distlib_launcher(raw)):
        for suffix in _FORBIDDEN_SUFFIXES:
            if lower.endswith(suffix) or f"{suffix}." in lower:
                raise WheelBootstrapError(f"native binary forbidden in pure-Python wheel: {raw!r}")
    parts: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg in (".", ".."):
            raise WheelBootstrapError(f"unsafe wheel member segment in {raw!r}")
        parts.append(seg)
    return "/".join(parts)


def verify_wheel_bytes(
    wheel_bytes: bytes,
    *,
    strip_inert_distlib_launchers: bool = False,
) -> list[VerifiedWheelMember]:
    """Verify a pure-Python `.whl` archive's `RECORD` SHA-256 digests and `.bin` magic."""
    with zipfile.ZipFile(io.BytesIO(wheel_bytes), "r") as zf:
        raw_members: dict[str, bytes] = {}
        record_name: str | None = None
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise WheelBootstrapError(f"symlink forbidden in wheel: {info.filename!r}")
            if info.is_dir():
                continue
            clean = validate_member_path(
                info.filename,
                allow_inert_distlib_launcher=strip_inert_distlib_launchers,
            )
            payload = zf.read(info)
            if clean.lower().endswith(".bin") and has_executable_magic(payload):
                raise WheelBootstrapError(
                    f"executable binary disguised as .bin forbidden in wheel: {clean!r}"
                )
            raw_members[clean] = payload
            if clean.endswith(".dist-info/RECORD"):
                record_name = clean

    if record_name is None:
        raise WheelBootstrapError("wheel is missing *.dist-info/RECORD")

    expected: dict[str, str] = {}
    with io.StringIO(raw_members[record_name].decode("utf-8"), newline="") as fp:
        for row in csv.reader(fp):
            if len(row) < 2:
                continue
            member_raw, hash_field = row[0], row[1]
            if member_raw.startswith("../") or "/../" in member_raw:
                continue
            clean_member = validate_member_path(
                member_raw,
                allow_inert_distlib_launcher=strip_inert_distlib_launchers,
            )
            if clean_member == record_name or not hash_field:
                continue
            if hash_field.startswith("sha256="):
                expected[clean_member] = hash_field.removeprefix("sha256=")

    out: list[VerifiedWheelMember] = []
    for clean_path, payload in sorted(raw_members.items()):
        digest = hashlib.sha256(payload).digest()
        if clean_path != record_name:
            exp_b64 = expected.get(clean_path)
            if exp_b64 is None:
                if (
                    clean_path.rsplit("/", 1)[-1] in _DEFAULT_META_UNHASHED
                    and ".dist-info/" in clean_path
                ):
                    pass
                else:
                    raise WheelBootstrapError(f"wheel member missing from RECORD: {clean_path!r}")
            else:
                got_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                if got_b64 != exp_b64:
                    raise WheelBootstrapError(
                        f"SHA-256 mismatch for {clean_path!r}: expected {exp_b64}, got {got_b64}"
                    )
        if strip_inert_distlib_launchers and is_inert_distlib_launcher(clean_path):
            continue
        out.append(
            VerifiedWheelMember(
                member_path=clean_path,
                patchfs_path=f"/lib/site-packages/{clean_path}",
                sha256_hex=digest.hex(),
                data=payload,
            )
        )
    return out


def verify_wheel_file(
    path: Path,
    *,
    strip_inert_distlib_launchers: bool = False,
) -> list[VerifiedWheelMember]:
    """Read and verify a pure-Python `.whl` file on the host."""
    return verify_wheel_bytes(
        path.read_bytes(),
        strip_inert_distlib_launchers=strip_inert_distlib_launchers,
    )


def _normalize_package_specs(packages: str | Sequence[str]) -> tuple[str, ...]:
    raw_list = [packages] if isinstance(packages, str) else list(packages)
    specs: list[str] = []
    for item in raw_list:
        spec = item.strip()
        if not spec:
            raise WheelBootstrapError("package specifier must not be empty")
        if spec.startswith("-"):
            raise WheelBootstrapError(f"package specifier must not start with '-': {spec!r}")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in spec):
            raise WheelBootstrapError(f"invalid control character in package specifier: {spec!r}")
        specs.append(spec)
    if not specs:
        raise WheelBootstrapError("at least one package specifier is required")
    return tuple(specs)


def default_wheel_cache_dir() -> Path:
    override = os.environ.get("PARRU_WHEEL_CACHE")
    if override is not None and override:
        return Path(override)
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg is not None and xdg else Path.home() / ".cache"
    return base / "parru" / "wheels"


def _select_pure_wheel_entry(wheels: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
    pure: list[Mapping[str, Any]] = []
    for w in wheels:
        url = str(w.get("url") or w.get("path") or "")
        fname = urllib.parse.unquote(url.rsplit("/", 1)[-1])
        if fname.endswith("-none-any.whl"):
            pure.append(w)
    if not pure:
        return None
    pure.sort(
        key=lambda w: (
            0 if str(w.get("url") or "").startswith("file://") else 1,
            0 if "py3-none-any.whl" in str(w.get("url") or w.get("path") or "") else 1,
            str(w.get("url") or w.get("path") or ""),
        )
    )
    return pure[0]


def _fetch_verified_wheel(
    entry: Mapping[str, Any],
    *,
    cache_dir: Path,
    offline: bool,
) -> Path:
    raw_url = str(entry.get("url") or "")
    raw_path = str(entry.get("path") or "")
    hashes = entry.get("hashes")
    expected_sha = ""
    if isinstance(hashes, Mapping):
        expected_sha = str(hashes.get("sha256") or "").strip().lower()

    if raw_path:
        local = Path(raw_path)
        if not local.is_file():
            raise WheelBootstrapError(f"local wheel path missing: {local}")
        data = local.read_bytes()
        if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
            raise WheelBootstrapError(f"wheel SHA-256 mismatch for {local}")
        return local

    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme == "file":
        local = Path(urllib.request.url2pathname(parsed.path))
        if not local.is_file():
            raise WheelBootstrapError(f"local wheel file missing: {local}")
        data = local.read_bytes()
        if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
            raise WheelBootstrapError(f"wheel SHA-256 mismatch for {local}")
        return local

    if parsed.scheme != "https":
        raise WheelBootstrapError(f"unsupported wheel URL scheme (only file/https): {raw_url!r}")

    filename = Path(urllib.parse.unquote(parsed.path)).name
    if not filename.endswith("-none-any.whl"):
        raise WheelBootstrapError(f"refusing non-pure wheel URL: {raw_url!r}")

    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_name = f"{expected_sha[:16]}_{filename}" if expected_sha else filename
    cached = cache_dir / cache_name
    if cached.is_file():
        data = cached.read_bytes()
        if not expected_sha or hashlib.sha256(data).hexdigest() == expected_sha:
            return cached

    if offline:
        raise WheelBootstrapError(
            f"offline mode: pure wheel {filename!r} not found in cache or --find-links"
        )

    req = urllib.request.Request(  # noqa: S310
        raw_url, headers={"User-Agent": f"parru-wasm64/{__version__}"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
        data = resp.read()
    got_sha = hashlib.sha256(data).hexdigest()
    if expected_sha and got_sha != expected_sha:
        raise WheelBootstrapError(
            f"SHA-256 mismatch downloading {filename!r}: expected {expected_sha}, got {got_sha}"
        )
    tmp = cached.with_suffix(".whl.tmp")
    tmp.write_bytes(data)
    tmp.replace(cached)
    return cached


_STAGE1_GIT_FETCH_SCRIPT: str = r"""
import base64
import hashlib
import json
import sys
import urllib.parse
import zipfile
import zlib

with open("/work/_parru_stage1_cfg.json", "r", encoding="utf-8") as _cfg_fh:
    _cfg = json.load(_cfg_fh)

sys.path.insert(0, "/lib/site-packages/_parru_stage1_dulwich.zip")

import _parru_l4 as _l4
import dulwich
import urllib3.exceptions
from dulwich.client import HttpGitClient
from dulwich.objects import Blob, Commit, Tree
from dulwich.repo import MemoryRepo

_min_ver = tuple(int(x) for x in _cfg["min_dulwich_version"])
_got_ver = tuple(int(x) for x in getattr(dulwich, "__version__", (0, 0, 0))[:3])
if _got_ver < _min_ver:
    raise RuntimeError(f"dulwich version {_got_ver} is below required minimum {_min_ver}")

_MAX_FILES = int(_cfg["max_files"])
_MAX_FILE_BYTES = int(_cfg["max_file_bytes"])
_MAX_TOTAL_BYTES = int(_cfg["max_total_bytes"])
_MAX_FETCH_BYTES = int(_cfg["max_fetch_bytes"])
_MAX_TREE_DEPTH = int(_cfg["max_tree_depth"])
_TIMEOUT_MS = int(_cfg["timeout_ms"])
_DET_DATE = (2026, 12, 23, 0, 0, 0)


def _origin_key(raw_url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlsplit(raw_url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


class _CaseInsensitiveHeaders(dict):
    def get(self, key, default=None):
        kl = str(key).lower()
        for k, v in self.items():
            if str(k).lower() == kl:
                return v
        return default

    def __contains__(self, key):
        kl = str(key).lower()
        return any(str(k).lower() == kl for k in self.keys())


class _ByteBudget:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def charge(self, n: int) -> None:
        self.used += n
        if self.used > self.limit:
            raise urllib3.exceptions.HTTPError(
                f"Git HTTP fetch exceeded byte cap ({self.used} > {self.limit} bytes)"
            )


class _ParruL4Response:
    def __init__(
        self,
        handle: object,
        status: int,
        reason: str,
        headers_list,
        eof: bool,
        url: str,
        timeout_ms: int,
        budget: _ByteBudget,
        *,
        native_stream: bool = False,
    ) -> None:
        self._native_stream = bool(native_stream)
        self._handle = None if eof else (handle if self._native_stream else int(handle))
        self.status = int(status)
        self.reason = str(reason)
        self.headers = _CaseInsensitiveHeaders((str(k), str(v)) for k, v in headers_list)
        self._eof = bool(eof)
        self._url = str(url)
        self._timeout_ms = int(timeout_ms)
        self._budget = budget
        self._buf = bytearray()
        enc = str(self.headers.get("Content-Encoding") or "").strip().lower()
        self._decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS) if enc == "gzip" else None
        self.content_type = self.headers.get("Content-Type")
        self.redirect_location = ""

    def geturl(self) -> str:
        return self._url

    def _fill(self, n: int = 65536) -> None:
        if self._eof or self._handle is None:
            return
        try:
            if self._native_stream:
                try:
                    chunk, eof = _l4.http_stream_read(self._handle, int(n))
                except (
                    PermissionError,
                    TimeoutError,
                    OSError,
                    InterruptedError,
                    RuntimeError,
                ) as exc:
                    raise urllib3.exceptions.HTTPError(str(exc)) from exc
            else:
                try:
                    resp = json.loads(_l4.http_read(self._handle, int(n), self._timeout_ms))
                except (PermissionError, TimeoutError, OSError) as exc:
                    raise urllib3.exceptions.HTTPError(str(exc)) from exc
                b64 = resp.get("data_b64") or ""
                chunk = base64.b64decode(b64) if b64 else b""
                eof = bool(resp.get("eof"))
            if chunk:
                self._budget.charge(len(chunk))
                if self._decompressor is not None:
                    rem = self._budget.limit - self._budget.used + len(chunk)
                    decomp = self._decompressor.decompress(chunk, max(1, rem + 1))
                    if len(decomp) > rem:
                        raise urllib3.exceptions.HTTPError("Git HTTP gzip stream exceeded byte cap")
                    self._budget.charge(max(0, len(decomp) - len(chunk)))
                    self._buf.extend(decomp)
                else:
                    self._buf.extend(chunk)
            if eof:
                if self._decompressor is not None:
                    tail = self._decompressor.flush()
                    if tail:
                        self._budget.charge(len(tail))
                        self._buf.extend(tail)
                    if not self._decompressor.eof:
                        raise urllib3.exceptions.HTTPError("truncated Git HTTP gzip stream")
                    self._decompressor = None
                self.close()
        except BaseException:
            self.close()
            raise

    def read(self, amt=None) -> bytes:
        if amt is None or amt < 0:
            while not self._eof:
                self._fill(65536)
            out = bytes(self._buf)
            self._buf.clear()
            return out
        if amt == 0:
            return b""
        while len(self._buf) < amt and not self._eof:
            self._fill(max(amt - len(self._buf), 4096))
        out = bytes(self._buf[:amt])
        del self._buf[:amt]
        return out

    def close(self) -> None:
        h = self._handle
        self._handle = None
        self._eof = True
        self._decompressor = None
        if h is not None:
            try:
                if self._native_stream:
                    _l4.http_stream_close(h)
                else:
                    _l4.http_close(h)
            except Exception:
                pass


class _ParruL4PoolManager:
    def __init__(self, expected_origin: tuple[str, str, int], budget: _ByteBudget) -> None:
        self.headers = {"Accept-Encoding": "identity"}
        self._expected_origin = expected_origin
        self._budget = budget

    def request(
        self,
        method: str,
        url: str,
        headers=None,
        body=None,
        preload_content: bool = False,
        timeout=None,
        **_kw,
    ):
        _ = preload_content
        req_method = str(method).upper()
        cur_url = str(url)
        hdrs = [(str(k), str(v)) for k, v in (headers or {}).items()]
        raw_body = b""
        if body is not None:
            if isinstance(body, (bytes, bytearray, memoryview)):
                raw_body = bytes(body)
            elif isinstance(body, str):
                raw_body = body.encode("utf-8")
            elif hasattr(body, "read"):
                raw_body = body.read()
            else:
                raw_body = b"".join(bytes(c) for c in body)
        timeout_ms = (
            _TIMEOUT_MS
            if timeout is None
            else max(1, min(int(float(timeout) * 1000), _TIMEOUT_MS))
        )

        for _hop in range(4):
            if _origin_key(cur_url) != self._expected_origin:
                raise urllib3.exceptions.HTTPError(
                    f"cross-origin Git HTTP request denied: {cur_url!r}"
                )
            if hasattr(_l4, "http_stream_open"):
                try:
                    status, reason, response_headers, handle = _l4.http_stream_open(
                        req_method,
                        cur_url,
                        hdrs,
                        bytes(raw_body) if raw_body else None,
                        timeout_ms,
                        _MAX_FETCH_BYTES,
                    )
                except (
                    PermissionError,
                    TimeoutError,
                    OSError,
                    InterruptedError,
                    RuntimeError,
                ) as exc:
                    raise urllib3.exceptions.HTTPError(str(exc)) from exc
                resp = _ParruL4Response(
                    handle,
                    status,
                    reason,
                    response_headers,
                    False,
                    cur_url,
                    timeout_ms,
                    self._budget,
                    native_stream=True,
                )
            else:
                payload = {
                    "method": req_method,
                    "url": cur_url,
                    "headers": hdrs,
                    "timeout_ms": timeout_ms,
                    "max_response_bytes": _MAX_FETCH_BYTES,
                }
                if raw_body:
                    payload["body_b64"] = base64.b64encode(raw_body).decode("ascii")
                try:
                    resp_doc = json.loads(_l4.http_open(json.dumps(payload)))
                except (PermissionError, TimeoutError, OSError) as exc:
                    raise urllib3.exceptions.HTTPError(str(exc)) from exc
                resp = _ParruL4Response(
                    resp_doc["handle"],
                    resp_doc["status"],
                    resp_doc.get("reason") or "",
                    resp_doc.get("headers") or [],
                    bool(resp_doc.get("eof")),
                    cur_url,
                    timeout_ms,
                    self._budget,
                    native_stream=False,
                )
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location")
                resp.close()
                if not loc:
                    raise urllib3.exceptions.HTTPError(
                        f"HTTP redirect {resp.status} missing Location header"
                    )
                if req_method == "POST" and resp.status not in (307, 308):
                    raise urllib3.exceptions.HTTPError(
                        f"unsafe POST redirect status {resp.status} denied"
                    )
                next_url = urllib.parse.urljoin(cur_url, str(loc))
                if _origin_key(next_url) != self._expected_origin:
                    raise urllib3.exceptions.HTTPError(
                        f"cross-origin redirect denied: {next_url!r}"
                    )
                cur_url = next_url
                continue
            return resp
        raise urllib3.exceptions.HTTPError("too many same-origin Git HTTP redirects")


def _validate_segment(raw_name: bytes) -> str:
    if not isinstance(raw_name, (bytes, bytearray)) or not raw_name:
        raise ValueError("empty Git tree entry name")
    try:
        name = bytes(raw_name).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"non-UTF-8 Git tree entry name: {raw_name!r}") from exc
    if (
        "/" in name
        or "\\" in name
        or name in (".", "..")
        or name.lower() == ".git"
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
    ):
        raise ValueError(f"unsafe Git tree entry path segment: {name!r}")
    return name


_repo_url = str(_cfg["url"])
_target_hex = str(_cfg["commit_id"])
_target_sha = _target_hex.encode("ascii")
_subdir = str(_cfg.get("subdirectory") or "")

_budget = _ByteBudget(_MAX_FETCH_BYTES)
_pool = _ParruL4PoolManager(_origin_key(_repo_url), _budget)
_client = HttpGitClient(_repo_url, pool_manager=_pool, thin_packs=True)
_mem = MemoryRepo()
_client.fetch(
    b"",
    _mem,
    determine_wants=lambda refs, depth=None: [_target_sha],
    depth=1,
    protocol_version=2,
)

if _target_sha not in _mem.object_store:
    raise ValueError(f"fetched Git packfile did not contain commit {_target_hex}")

_commit_obj = _mem[_target_sha]
if not isinstance(_commit_obj, Commit) or _commit_obj.id != _target_sha:
    raise ValueError(f"target object {_target_hex} is not a verified Commit")

_root_tree_sha = _commit_obj.tree
if _root_tree_sha not in _mem.object_store:
    raise ValueError(f"commit {_target_hex} references missing root tree")
_start_tree = _mem[_root_tree_sha]
if not isinstance(_start_tree, Tree) or _start_tree.id != _root_tree_sha:
    raise ValueError("commit root tree object verification failed")

if _subdir:
    _cur_tree = _start_tree
    _traversed = []
    for _part in _subdir.split("/"):
        _found_entry = None
        for _ent in _cur_tree.items():
            _seg = _validate_segment(_ent.path)
            if _seg == _part:
                _found_entry = _ent
                break
        if _found_entry is None:
            raise ValueError(f"VCS subdirectory {_subdir!r} not found in commit {_target_hex[:12]}")
        _traversed.append(_part)
        _joined = "/".join(_traversed)
        if _found_entry.mode == 0o120000:
            raise ValueError(f"symlink entry forbidden in Git tree: {_joined}")
        if _found_entry.mode == 0o160000:
            raise ValueError(f"submodule entry forbidden in Git tree: {_joined}")
        if _found_entry.mode != 0o040000:
            raise ValueError(f"VCS subdirectory component is not a directory: {_joined}")
        _next_obj = _mem[_found_entry.sha]
        if not isinstance(_next_obj, Tree) or _next_obj.id != _found_entry.sha:
            raise ValueError(f"corrupt subtree object at {_joined}")
        _cur_tree = _next_obj
    _start_tree = _cur_tree

_manifest_entries = []
_seen_paths = set()
_total_bytes = 0

with zipfile.ZipFile("/work/_parru_stage1_blobs.zip", "w", compression=zipfile.ZIP_STORED) as _zf:
    _stack = [(_start_tree, "", 0, frozenset({_start_tree.id}))]
    while _stack:
        _tree_obj, _prefix, _depth, _ancestors = _stack.pop()
        if _depth > _MAX_TREE_DEPTH:
            raise ValueError(f"Git tree depth exceeded maximum ({_MAX_TREE_DEPTH})")
        _items = sorted(_tree_obj.items(), key=lambda e: e.path)
        for _entry in reversed(_items):
            _seg = _validate_segment(_entry.path)
            _rel = f"{_prefix}/{_seg}" if _prefix else _seg
            _mode = int(_entry.mode)
            if _mode == 0o120000:
                raise ValueError(f"symlink entry forbidden in Git tree: {_rel}")
            if _mode == 0o160000:
                raise ValueError(f"submodule entry forbidden in Git tree: {_rel}")
            if _mode == 0o040000:
                if _entry.sha in _ancestors:
                    raise ValueError(f"cyclic Git tree detected at {_rel}")
                _child = _mem[_entry.sha]
                if not isinstance(_child, Tree) or _child.id != _entry.sha:
                    raise ValueError(f"invalid Git subtree object at {_rel}")
                _stack.append((_child, _rel, _depth + 1, _ancestors | {_entry.sha}))
            elif _mode in (0o100644, 0o100755):
                if _rel in _seen_paths:
                    raise ValueError(f"duplicate Git tree path: {_rel}")
                _seen_paths.add(_rel)
                if len(_seen_paths) > _MAX_FILES:
                    raise ValueError(
                        f"Git tree file count exceeded limit ({len(_seen_paths)} > {_MAX_FILES})"
                    )
                _blob = _mem[_entry.sha]
                if not isinstance(_blob, Blob) or _blob.id != _entry.sha:
                    raise ValueError(f"invalid Git blob object at {_rel}")
                _data = _blob.as_raw_string()
                if len(_data) > _MAX_FILE_BYTES:
                    raise ValueError(
                        f"Git file {_rel!r} exceeds per-file limit "
                        f"({len(_data)} > {_MAX_FILE_BYTES})"
                    )
                _total_bytes += len(_data)
                if _total_bytes > _MAX_TOTAL_BYTES:
                    raise ValueError(
                        f"Git repository total bytes exceeded limit "
                        f"({_total_bytes} > {_MAX_TOTAL_BYTES})"
                    )
                _zinfo = zipfile.ZipInfo(_rel, date_time=_DET_DATE)
                _zinfo.compress_type = zipfile.ZIP_STORED
                _zinfo.external_attr = (_mode & 0xFFFF) << 16
                _zf.writestr(_zinfo, _data)
                _manifest_entries.append(
                    {
                        "path": _rel,
                        "mode": _mode,
                        "size": len(_data),
                        "sha256": hashlib.sha256(_data).hexdigest(),
                    }
                )
            else:
                raise ValueError(f"unsupported Git tree entry mode {oct(_mode)} for {_rel}")

_manifest = {
    "commit_id": _target_hex,
    "tree_id": _start_tree.id.decode("ascii"),
    "protocol_version": int(getattr(_client, "protocol_version", 0) or 0),
    "file_count": len(_manifest_entries),
    "total_bytes": _total_bytes,
    "entries": _manifest_entries,
}
with open("/work/_parru_stage1_manifest.json", "w", encoding="utf-8") as _mfh:
    json.dump(_manifest, _mfh)
"""

_STAGE2_PEP517_BUILD_SCRIPT: str = r"""
import importlib
import json
import os
import re
import sys

with open("/work/_parru_stage2_cfg.json", "r", encoding="utf-8") as _cfg_fh:
    _cfg = json.load(_cfg_fh)

if _cfg.get("has_backend_zip"):
    sys.path.insert(0, "/lib/site-packages/_parru_stage2_backends.zip")

_src_root = os.path.realpath("/work/src")
for _bp in reversed(_cfg.get("backend_path") or []):
    _cand = os.path.realpath(os.path.join(_src_root, str(_bp)))
    if _cand != _src_root and not _cand.startswith(_src_root + "/"):
        raise ValueError(f"PEP 517 backend-path escapes source tree: {_bp!r}")
    if _cand not in sys.path:
        sys.path.insert(0, _cand)

os.chdir(_src_root)
os.makedirs("/work/dist", exist_ok=True)

_spec = str(_cfg["build_backend"]).strip()
_mod_name, _sep, _obj_path = _spec.partition(":")
_ident_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
if not _mod_name or not all(_ident_re.fullmatch(p) for p in _mod_name.split(".")):
    raise ValueError(f"invalid PEP 517 build-backend module: {_spec!r}")
if _sep and (not _obj_path or not all(_ident_re.fullmatch(p) for p in _obj_path.split("."))):
    raise ValueError(f"invalid PEP 517 build-backend object: {_spec!r}")

_backend = importlib.import_module(_mod_name)
if _sep:
    for _attr in _obj_path.split("."):
        _backend = getattr(_backend, _attr)

if not hasattr(_backend, "build_wheel"):
    raise RuntimeError(f"PEP 517 backend {_spec!r} does not define build_wheel")

_whl_name = _backend.build_wheel("/work/dist")
if (
    not isinstance(_whl_name, str)
    or not _whl_name
    or "/" in _whl_name
    or "\\" in _whl_name
    or "\x00" in _whl_name
    or _whl_name in (".", "..")
):
    raise ValueError(f"PEP 517 backend returned unsafe wheel filename: {_whl_name!r}")

_whl_path = os.path.join("/work/dist", _whl_name)
if not os.path.isfile(_whl_path):
    raise FileNotFoundError(f"PEP 517 backend did not produce wheel {_whl_name!r}")

with open("/work/_parru_stage2_result.json", "w", encoding="utf-8") as _rfh:
    json.dump({"wheel_filename": _whl_name, "build_backend": _spec}, _rfh)
"""


def validate_git_rel_path(raw: str) -> str:
    """Strictly validate a relative path from a Git tree or VCS subdirectory."""
    if (
        not raw
        or raw.startswith("/")
        or "\\" in raw
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)
    ):
        raise WheelBootstrapError(f"unsafe Git tree path: {raw!r}")
    parts: list[str] = []
    for seg in raw.split("/"):
        if not seg or seg in (".", "..") or seg.lower() == ".git":
            raise WheelBootstrapError(f"unsafe Git tree path segment in {raw!r}")
        parts.append(seg)
    return "/".join(parts)


def _validate_git_commit_id(commit_id: str, pkg_name: str = "") -> str:
    cleaned = commit_id.strip().lower()
    if _COMMIT_SHA1_RE.fullmatch(cleaned) is None:
        label = f" for {pkg_name!r}" if pkg_name else ""
        raise WheelBootstrapError(
            f"VCS package{label} must be pinned to a 40-hex commit-id, got {commit_id!r}"
        )
    return cleaned


def _parse_and_validate_git_url(
    url: str,
    *,
    allow_http_plaintext: bool = False,
) -> tuple[str, str]:
    """Validate a Git remote URL and return `(clean_url, allowed_authority)`."""
    cleaned = url.strip()
    if not cleaned or any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned) or "\\" in cleaned:
        raise WheelBootstrapError(f"invalid Git VCS URL: {url!r}")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme != "https" and not (allow_http_plaintext and scheme == "http"):
        raise WheelBootstrapError(f"unsupported VCS URL scheme (only https): {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise WheelBootstrapError(f"embedded credentials forbidden in VCS URL: {url!r}")
    if parsed.query or parsed.fragment:
        raise WheelBootstrapError(f"unexpected query or fragment in Git repository URL: {url!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise WheelBootstrapError(f"missing host in Git VCS URL: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise WheelBootstrapError(f"invalid port in Git VCS URL {url!r}: {exc}") from None
    lower_path = parsed.path.lower()
    if (
        "//" in parsed.path
        or "%2e" in lower_path
        or "%2f" in lower_path
        or "%5c" in lower_path
        or any(seg in (".", "..") for seg in parsed.path.split("/"))
    ):
        raise WheelBootstrapError(f"unsafe path in Git VCS URL: {url!r}")
    host_fmt = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    authority = host_fmt if (port is None or port == default_port) else f"{host_fmt}:{port}"
    return cleaned, authority


def _split_spec_marker(spec: str) -> tuple[str, str]:
    in_quote = ""
    for i, ch in enumerate(spec):
        if in_quote:
            if ch == in_quote:
                in_quote = ""
        elif ch in ("'", '"'):
            in_quote = ch
        elif ch == ";":
            return spec[:i].strip(), spec[i + 1 :].strip()
    return spec.strip(), ""


def _parse_direct_git_requirement(
    spec: str,
    *,
    allow_http_plaintext: bool = False,
) -> _DirectGitRequirement | None:
    """Parse a PEP 508 direct `git+` requirement spec, or return None for non-Git specs."""
    head, marker = _split_spec_marker(spec)
    pkg_name = ""
    extras: frozenset[str] = frozenset()
    if head.startswith("git+"):
        git_url_raw = head[4:].strip()
    else:
        at_idx = head.find("@")
        if at_idx < 0:
            return None
        rhs = head[at_idx + 1 :].strip()
        if not rhs.startswith("git+"):
            return None
        lhs = head[:at_idx].strip()
        pkg_name, extras = _parse_req_name_and_extras(lhs)
        if not pkg_name:
            raise WheelBootstrapError(f"invalid package name in Git requirement: {spec!r}")
        git_url_raw = rhs[4:].strip()

    active = True
    if marker:
        active = evaluate_pep508_marker(marker)

    url_no_frag, _, frag = git_url_raw.partition("#")
    subdir = ""
    egg_name = ""
    if frag:
        for key, vals in urllib.parse.parse_qs(frag, keep_blank_values=True).items():
            val = vals[-1].strip() if vals else ""
            if key == "subdirectory" and val:
                subdir = validate_git_rel_path(val)
            elif key == "egg" and val:
                egg_name = normalize_pep503(val)
    if not pkg_name and egg_name:
        pkg_name = egg_name

    # Split `@<commit_id>` strictly inside the URL path component (never the authority).
    scheme_sep = url_no_frag.find("://")
    if scheme_sep < 0:
        raise WheelBootstrapError(f"malformed Git VCS URL in requirement: {spec!r}")
    path_start = url_no_frag.find("/", scheme_sep + 3)
    if path_start < 0:
        raise WheelBootstrapError(f"Git VCS URL missing repository path: {spec!r}")
    rev_at = url_no_frag.rfind("@", path_start)
    if rev_at < 0:
        raise WheelBootstrapError(
            f"Git requirement {spec!r} must be pinned to a 40-hex commit-id (@<sha1>)"
        )
    repo_url_raw = url_no_frag[:rev_at]
    commit_raw = url_no_frag[rev_at + 1 :]
    commit_id = _validate_git_commit_id(commit_raw, pkg_name=pkg_name or spec)
    clean_url, _authority = _parse_and_validate_git_url(
        repo_url_raw,
        allow_http_plaintext=allow_http_plaintext,
    )
    return _DirectGitRequirement(
        pkg_name=pkg_name,
        extras=extras,
        url=clean_url,
        commit_id=commit_id,
        subdirectory=subdir,
        active=active,
    )


def _extract_wheel_dist_and_version(filename: str) -> tuple[str, tuple[int, ...]] | None:
    if not filename.endswith("-none-any.whl"):
        return None
    m = _WHEEL_SHA_PREFIX_RE.match(filename)
    bare = m.group(1) if m is not None else filename
    stem = bare.removesuffix(".whl")
    parts = stem.split("-")
    if len(parts) < 5:
        return None
    dist = normalize_pep503(parts[0])
    ver = _version_tuple(parts[1])
    return dist, ver


def _find_cached_pure_wheel(
    pkg_name: str,
    search_dirs: Sequence[Path],
    *,
    min_version: tuple[int, ...] | None = None,
) -> Path | None:
    target = normalize_pep503(pkg_name)
    candidates: list[tuple[tuple[int, ...], str, Path]] = []
    seen_dirs: set[Path] = set()
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        resolved = directory.resolve()
        if resolved in seen_dirs:
            continue
        seen_dirs.add(resolved)
        for whl in directory.glob("*-none-any.whl"):
            if not whl.is_file():
                continue
            parsed = _extract_wheel_dist_and_version(whl.name)
            if parsed is None:
                continue
            dist, ver = parsed
            if dist != target:
                continue
            if min_version is not None and ver < min_version:
                continue
            candidates.append((ver, whl.name, whl))
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    for _ver, _name, whl in candidates:
        try:
            verify_wheel_file(whl, strip_inert_distlib_launchers=True)
        except WheelBootstrapError, OSError, zipfile.BadZipFile:
            continue
        return whl
    return None


def _expand_known_closures(
    pkg_names: Sequence[str],
    closures: Mapping[str, tuple[str, ...]],
) -> tuple[str, ...]:
    ordered: list[str] = []
    seen: set[str] = set()

    def _add(name: str) -> None:
        norm = normalize_pep503(name)
        if not norm or norm in seen:
            return
        seen.add(norm)
        for dep in closures.get(norm, (norm,)):
            if dep != norm:
                _add(dep)
        ordered.append(norm)

    for raw in pkg_names:
        _add(raw)
    return tuple(ordered)


def _resolve_support_pure_wheels(
    req_specs: Sequence[str],
    *,
    closures: Mapping[str, tuple[str, ...]],
    cache_dir: Path,
    offline: bool,
    uv_exe: str | None = None,
    find_links: Sequence[Path | str] = (),
    min_versions: Mapping[str, tuple[int, ...]] | None = None,
) -> tuple[Path, ...]:
    """Locate or fetch SHA-256 verified pure-Python support wheels (zero host builds)."""
    if not req_specs:
        return ()
    min_vers = {normalize_pep503(k): v for k, v in (min_versions or {}).items()}
    search_dirs: list[Path] = [cache_dir, default_wheel_cache_dir()]
    search_dirs.extend(Path(fl) for fl in find_links)

    parsed_names = [_parse_req_name_and_extras(s)[0] for s in req_specs]
    base_names = [n for n in parsed_names if n]
    expanded = _expand_known_closures(base_names, closures)

    found: dict[str, Path] = {}
    missing_names: list[str] = []
    for norm in expanded:
        cached = _find_cached_pure_wheel(norm, search_dirs, min_version=min_vers.get(norm))
        if cached is not None:
            found[norm] = cached
        else:
            missing_names.append(norm)

    if missing_names:
        if offline:
            raise WheelBootstrapError(
                "offline mode: missing pure-Python sandbox support wheel(s): "
                + ", ".join(missing_names)
            )
        fetch_specs: list[str] = []
        for norm in missing_names:
            mv = min_vers.get(norm)
            if mv is not None:
                ver_str = ".".join(str(x) for x in mv)
                fetch_specs.append(f"{norm}>={ver_str}")
            else:
                fetch_specs.append(norm)
        plan = resolve_universal_pylock(
            fetch_specs,
            find_links=find_links,
            offline=False,
            uv_binary=uv_exe,
            cache_dir=cache_dir,
        )
        if plan.missing_binary_packages:
            miss = ", ".join(f"{n}=={v}" for n, v in plan.missing_binary_packages)
            raise WheelBootstrapError(
                f"sandbox support dependency requires non-pure binary wheel(s): {miss}"
            )
        for norm_name, ver_str, whl_path in plan.pure_wheels:
            mv = min_vers.get(norm_name)
            if mv is not None and _version_tuple(ver_str) < mv:
                raise WheelBootstrapError(
                    f"sandbox support wheel {norm_name}=={ver_str} is below minimum {mv}"
                )
            verify_wheel_file(whl_path, strip_inert_distlib_launchers=True)
            found[norm_name] = whl_path

    still_missing = [n for n in expanded if n not in found]
    if still_missing:
        raise WheelBootstrapError(
            "failed to provision pure-Python sandbox support wheel(s): " + ", ".join(still_missing)
        )
    return tuple(found[k] for k in sorted(found))


def _build_stage_site_zip(
    wheel_paths: Sequence[Path],
    *,
    precompile_pyc: bool = True,
) -> bytes:
    """Verify and pack pure-Python support wheels into a cached deterministic site-zip."""
    digests: list[str] = []
    verified_wheels: list[tuple[Path, list[VerifiedWheelMember]]] = []
    for whl in sorted(wheel_paths, key=lambda p: p.name):
        raw = whl.read_bytes()
        digests.append(hashlib.sha256(raw).hexdigest())
        verified_wheels.append((whl, verify_wheel_bytes(raw, strip_inert_distlib_launchers=True)))

    cache_key: tuple[object, ...] = (sys.version_info[:2], bool(precompile_pyc), tuple(digests))
    with _GIT_SANDBOX_LOCK:
        cached = _STAGE_SITE_ZIP_CACHE.get(cache_key)
    if cached is not None:
        return cached

    members_by_path: dict[str, VerifiedWheelMember] = {}
    for _whl, members in verified_wheels:
        for m in members:
            top = m.member_path.split("/", 1)[0]
            if top in _DEFAULT_SKIP_TOP_DIRS or "__pycache__" in m.member_path.split("/"):
                continue
            if m.member_path.endswith(".data/") or ".data/" in m.member_path:
                continue
            members_by_path[m.member_path] = m

    payload, _sha = build_verified_site_zip(
        list(members_by_path.values()),
        precompile_pyc=precompile_pyc,
        mount_prefix="/lib/site-packages",
    )
    with _GIT_SANDBOX_LOCK:
        _STAGE_SITE_ZIP_CACHE[cache_key] = payload
    return payload


def _get_git_sandbox_warm_pool(native: Any) -> Any:
    key = id(native)
    with _GIT_SANDBOX_LOCK:
        pool = _GIT_SANDBOX_POOLS.get(key)
        if pool is None:
            pool = native.PyWarmEnginePool()
            _GIT_SANDBOX_POOLS[key] = pool
        return pool


def _make_stage1_tls_policy(
    native: Any,
    *,
    allowed_authority: str,
    allow_http_plaintext: bool,
    allow_loopback: bool,
) -> Any:
    tls_cls = getattr(native, "PyTlsPolicy", None)
    if tls_cls is None:
        raise WheelBootstrapError("parru._native.PyTlsPolicy is unavailable for sandboxed fetch")
    base_kwargs: dict[str, Any] = {
        "mode": "host_rustls",
        "allowed_hosts": [allowed_authority],
        "allow_http_plaintext": bool(allow_http_plaintext),
        "connect_timeout_ms": 15_000,
        "request_timeout_ms": 60_000,
        "max_redirects": 3,
    }
    if allow_loopback:
        try:
            return tls_cls(**base_kwargs, allow_loopback=True)
        except TypeError:
            # Running against pre-allow_loopback native module; host_rustls + explicit host applies.
            return tls_cls(**base_kwargs)
    return tls_cls(**base_kwargs)


def _open_ephemeral_git_sandbox(
    *,
    session_id: str,
    patchfs_root: Path,
    tls_policy: Any,
    warm_pool: Any,
    native_module: Any,
) -> Any:
    from parru.session import SandboxWarmSession

    kwargs: dict[str, Any] = {
        "session_id": session_id,
        "patchfs_root": patchfs_root,
        "dynamic": True,
        "tls_policy": tls_policy,
        "warm_pool": warm_pool,
        "native_module": native_module,
    }
    try:
        sig = inspect.signature(SandboxWarmSession.__init__)
        if "durability" in sig.parameters:
            kwargs["durability"] = "ephemeral"
    except TypeError, ValueError:
        pass
    return SandboxWarmSession(**kwargs)


def _format_eval_failure(stage: str, resp: Any) -> str:
    parts: list[str] = []
    exc = getattr(resp, "exception", None)
    if exc is not None:
        etype = getattr(exc, "exception_type", "")
        emsg = getattr(exc, "message", "")
        parts.append(f"{etype}: {emsg}" if etype else str(emsg))
    stderr = str(getattr(resp, "stderr", "") or "").strip()
    if stderr and (not parts or stderr not in parts[0]):
        parts.append(stderr)
    detail = " | ".join(p for p in parts if p) or "unknown Wasm64 guest error"
    return f"{stage} failed inside Wasm64 sandbox: {detail}"


def _extract_and_revalidate_stage1_blobs(
    manifest_bytes: bytes,
    blobs_zip_bytes: bytes,
    *,
    expected_commit_id: str,
    max_files: int,
    max_file_bytes: int,
    max_total_bytes: int,
) -> tuple[dict[str, bytes], str, int]:
    """Host-side zero-trust re-validation of Stage 1 output before Stage 2 handoff."""
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WheelBootstrapError(f"invalid Stage 1 manifest JSON: {exc}") from None
    if not isinstance(manifest, dict):
        raise WheelBootstrapError("Stage 1 manifest must be a JSON object")
    if str(manifest.get("commit_id") or "") != expected_commit_id:
        raise WheelBootstrapError(
            f"Stage 1 commit_id mismatch: expected {expected_commit_id}, "
            f"got {manifest.get('commit_id')!r}"
        )
    tree_id = str(manifest.get("tree_id") or "")
    protocol_version = int(manifest.get("protocol_version") or 0)
    raw_entries = manifest.get("entries")
    if not isinstance(raw_entries, list):
        raise WheelBootstrapError("Stage 1 manifest missing entries list")
    if len(raw_entries) > max_files:
        raise WheelBootstrapError(
            f"Stage 1 file count exceeded limit ({len(raw_entries)} > {max_files})"
        )

    expected_by_path: dict[str, tuple[int, int, str]] = {}
    for item in raw_entries:
        if not isinstance(item, dict):
            raise WheelBootstrapError("Stage 1 manifest entry must be an object")
        rel = validate_git_rel_path(str(item.get("path") or ""))
        mode = int(item.get("mode") or 0)
        if mode == GIT_MODE_SYMLINK:
            raise WheelBootstrapError(f"symlink entry forbidden in Stage 1 output: {rel!r}")
        if mode == GIT_MODE_SUBMODULE:
            raise WheelBootstrapError(f"submodule entry forbidden in Stage 1 output: {rel!r}")
        if mode not in (GIT_MODE_REGULAR, GIT_MODE_EXECUTABLE):
            raise WheelBootstrapError(f"unsupported mode {oct(mode)} in Stage 1 output: {rel!r}")
        size = int(item.get("size") or 0)
        if size < 0 or size > max_file_bytes:
            raise WheelBootstrapError(
                f"Stage 1 file {rel!r} exceeds per-file limit ({size} > {max_file_bytes})"
            )
        sha_hex = str(item.get("sha256") or "").lower()
        if len(sha_hex) != 64:
            raise WheelBootstrapError(f"invalid SHA-256 in Stage 1 manifest for {rel!r}")
        if rel in expected_by_path:
            raise WheelBootstrapError(f"duplicate path in Stage 1 manifest: {rel!r}")
        expected_by_path[rel] = (mode, size, sha_hex)

    validated: dict[str, bytes] = {}
    total_bytes = 0
    with zipfile.ZipFile(io.BytesIO(blobs_zip_bytes), "r") as zf:
        for info in zf.infolist():
            zmode = (info.external_attr >> 16) & 0o170000
            if zmode == stat.S_IFLNK:
                raise WheelBootstrapError(
                    f"symlink forbidden in Stage 1 archive: {info.filename!r}"
                )
            if info.is_dir():
                raise WheelBootstrapError(
                    f"unexpected directory entry in Stage 1 archive: {info.filename!r}"
                )
            clean = validate_git_rel_path(info.filename)
            if clean in validated:
                raise WheelBootstrapError(f"duplicate archive member in Stage 1: {clean!r}")
            exp = expected_by_path.get(clean)
            if exp is None:
                raise WheelBootstrapError(f"unlisted file in Stage 1 archive: {clean!r}")
            _exp_mode, exp_size, exp_sha = exp
            data = zf.read(info)
            if len(data) != exp_size or len(data) > max_file_bytes:
                raise WheelBootstrapError(f"size mismatch/overflow in Stage 1 blob {clean!r}")
            if hashlib.sha256(data).hexdigest() != exp_sha:
                raise WheelBootstrapError(f"SHA-256 mismatch in Stage 1 blob {clean!r}")
            total_bytes += len(data)
            if total_bytes > max_total_bytes:
                raise WheelBootstrapError(
                    f"Stage 1 total bytes exceeded limit ({total_bytes} > {max_total_bytes})"
                )
            validated[clean] = data

    if len(validated) != len(expected_by_path):
        raise WheelBootstrapError("Stage 1 archive is missing files listed in manifest")
    return validated, tree_id, protocol_version


def _validate_backend_path_entry(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned in (".", "./"):
        return "."
    return validate_git_rel_path(cleaned.removeprefix("./"))


def _parse_stage2_build_system(
    validated_files: Mapping[str, bytes],
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Safely inspect `pyproject.toml` via pure `tomllib` (zero code execution)."""
    raw_pp = validated_files.get("pyproject.toml")
    if raw_pp is None:
        return "setuptools.build_meta:__legacy__", (), ("setuptools", "wheel")
    try:
        pp = tomllib.loads(raw_pp.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise WheelBootstrapError(f"invalid pyproject.toml in Git repository: {exc}") from None

    bs = pp.get("build-system")
    if bs is None:
        return "setuptools.build_meta:__legacy__", (), ("setuptools", "wheel")
    if not isinstance(bs, Mapping):
        raise WheelBootstrapError("[build-system] in pyproject.toml must be a table")

    raw_backend: object = bs.get("build-backend")
    if raw_backend is None:
        build_backend = "setuptools.build_meta:__legacy__"
    elif not isinstance(raw_backend, str):
        raise WheelBootstrapError("[build-system].build-backend must be a non-empty string")
    else:
        build_backend = raw_backend.strip()
        if not build_backend:
            raise WheelBootstrapError("[build-system].build-backend must be a non-empty string")

    mod_name, sep, obj_path = build_backend.partition(":")
    if not mod_name or not all(_PY_IDENT_RE.fullmatch(p) for p in mod_name.split(".")):
        raise WheelBootstrapError(f"invalid PEP 517 build-backend module: {build_backend!r}")
    if sep and (not obj_path or not all(_PY_IDENT_RE.fullmatch(p) for p in obj_path.split("."))):
        raise WheelBootstrapError(f"invalid PEP 517 build-backend object: {build_backend!r}")

    backend_paths: list[str] = []
    raw_bp = bs.get("backend-path")
    if raw_bp is not None:
        if not isinstance(raw_bp, list) or not all(isinstance(x, str) for x in raw_bp):
            raise WheelBootstrapError("[build-system].backend-path must be a list of strings")
        backend_paths.extend(_validate_backend_path_entry(item) for item in raw_bp)

    active_reqs: list[str] = []
    raw_reqs = bs.get("requires")
    if raw_reqs is not None:
        if not isinstance(raw_reqs, list) or not all(isinstance(x, str) for x in raw_reqs):
            raise WheelBootstrapError("[build-system].requires must be a list of strings")
        for req_str in raw_reqs:
            head, marker = _split_spec_marker(req_str)
            if marker and not evaluate_pep508_marker(marker):
                continue
            if head:
                active_reqs.append(head)

    top_mod = mod_name.split(".", 1)[0]
    implied_pkg = _BACKEND_TOP_MODULE_TO_PKG.get(top_mod)
    if implied_pkg is not None:
        existing_names = {_parse_req_name_and_extras(r)[0] for r in active_reqs}
        if implied_pkg not in existing_names:
            active_reqs.append(implied_pkg)

    return build_backend, tuple(backend_paths), tuple(active_reqs)


def _verify_pure_wheel_metadata(members: Sequence[VerifiedWheelMember]) -> None:
    """Verify `*.dist-info/WHEEL` confirms a pure-Python `*-none-any` wheel."""
    wheel_meta_members = [m for m in members if m.member_path.endswith(".dist-info/WHEEL")]
    if len(wheel_meta_members) != 1:
        raise WheelBootstrapError(
            "built wheel must contain exactly one *.dist-info/WHEEL, "
            f"found {len(wheel_meta_members)}"
        )
    msg = email.parser.BytesParser().parsebytes(wheel_meta_members[0].data)
    purelib = str(msg.get("Root-Is-Purelib") or "").strip().lower()
    if purelib != "true":
        raise WheelBootstrapError(f"built wheel is not pure-Python (Root-Is-Purelib={purelib!r})")
    tags = [str(t).strip() for t in (msg.get_all("Tag") or []) if str(t).strip()]
    if not tags or any(not tag.endswith("-none-any") for tag in tags):
        raise WheelBootstrapError(f"built wheel contains non-pure platform tag(s): {tags!r}")


def _read_wheel_dist_metadata(wheel_path: Path) -> tuple[str, str, tuple[str, ...]]:
    """Read `(norm_name, version, requires_dist)` from a verified `.whl` archive."""
    with zipfile.ZipFile(wheel_path, "r") as zf:
        meta_names = [n for n in zf.namelist() if n.endswith(".dist-info/METADATA")]
        if not meta_names:
            raise WheelBootstrapError(f"wheel {wheel_path.name!r} is missing *.dist-info/METADATA")
        raw = zf.read(meta_names[0])
    msg = email.parser.BytesParser().parsebytes(raw)
    name = normalize_pep503(str(msg.get("Name") or ""))
    version = str(msg.get("Version") or "0").strip() or "0"
    requires = tuple(str(r).strip() for r in (msg.get_all("Requires-Dist") or []) if str(r).strip())
    if not name:
        raise WheelBootstrapError(f"wheel {wheel_path.name!r} METADATA missing Name")
    return name, version, requires


def build_sandboxed_git_pure_wheel(
    url: str,
    commit_id: str,
    *,
    pkg_name: str = "",
    subdirectory: str = "",
    cache_dir: Path | None = None,
    offline: bool = False,
    uv_exe: str | None = None,
    find_links: Sequence[Path | str] = (),
    allow_http_plaintext: bool = False,
    allow_loopback: bool = False,
    warm_pool: Any | None = None,
    max_files: int = DEFAULT_MAX_GIT_FILES,
    max_file_bytes: int = DEFAULT_MAX_GIT_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_GIT_TOTAL_BYTES,
    max_fetch_bytes: int = DEFAULT_MAX_GIT_FETCH_BYTES,
    max_tree_depth: int = DEFAULT_MAX_GIT_TREE_DEPTH,
    max_wheel_bytes: int = DEFAULT_MAX_BUILT_WHEEL_BYTES,
) -> SandboxedGitBuildResult | None:
    """Build a verified pure-Python wheel from a pinned Git commit inside two Wasm64 sandboxes.

    Stage 1 (fetch-only Wasm64 sandbox):
      - Runs pure-Python `dulwich >= 1.2.22` (`MemoryRepo` + `HttpGitClient`, shallow `depth=1`,
        protocol-v2) routed strictly over Parru's `HostHttpBroker` with ONLY the target Git
        authority allowlisted. Zero host `git` binary and zero host packfile parsing.
      - Walks the fetched commit's `Tree` inside Wasm64, rejecting symlinks (`0o120000`),
        submodules (`0o160000`), `..`/absolute/`.git` path traversal, and oversized repos/files.
      - Emits only validated regular-file blobs, which the host independently re-validates.

    Stage 2 (throwaway offline Wasm64 PEP 517 builder):
      - Copies ONLY validated regular-file blobs into an offline Wasm64 sandbox (network
        disabled, zero host FS, zero host `os.environ`) with pure-Python PEP 517 backends.
      - Runs `build_wheel` strictly inside Wasm64, verifies the resulting `.whl` is strictly
        pure-Python (`*-none-any.whl`, `Root-Is-Purelib: true`, full `RECORD` SHA-256 checks),
        and writes it atomically into `cache_dir / "vcs" / ...`.
    """
    clean_url, target_authority = _parse_and_validate_git_url(
        url,
        allow_http_plaintext=allow_http_plaintext,
    )
    clean_commit = _validate_git_commit_id(commit_id, pkg_name=pkg_name)
    clean_subdir = validate_git_rel_path(subdirectory.strip()) if subdirectory.strip() else ""
    wheel_cache = cache_dir if cache_dir is not None else default_wheel_cache_dir()
    norm_pkg = normalize_pep503(pkg_name) if pkg_name.strip() else ""

    if offline:
        raise WheelBootstrapError(
            f"offline mode: pure wheel for VCS {norm_pkg or clean_url}@{clean_commit[:12]} "
            "not found in cache"
        )

    from parru.session import load_native_module

    native = load_native_module()
    if native is None:
        raise WheelBootstrapError(
            "parru._native extension is required for two-stage Wasm64 Git wheel builds"
        )
    pool = warm_pool if warm_pool is not None else _get_git_sandbox_warm_pool(native)

    # Stage 1: Fetch-only Wasm64 sandbox with pure-Python dulwich >= 1.2.22 + urllib3.
    stage1_wheels = _resolve_support_pure_wheels(
        ("dulwich",),
        closures=_STAGE1_SUPPORT_CLOSURES,
        cache_dir=wheel_cache,
        offline=False,
        uv_exe=uv_exe,
        find_links=find_links,
        min_versions={"dulwich": DULWICH_MIN_VERSION},
    )
    stage1_site_zip = _build_stage_site_zip(stage1_wheels, precompile_pyc=True)
    stage1_tls = _make_stage1_tls_policy(
        native,
        allowed_authority=target_authority,
        allow_http_plaintext=allow_http_plaintext,
        allow_loopback=allow_loopback,
    )

    run_nonce = uuid.uuid4().hex[:10]
    stage1_sid = f"git-fetch-{clean_commit[:8]}-{run_nonce}"
    stage2_sid = f"git-build-{clean_commit[:8]}-{run_nonce}"

    with tempfile.TemporaryDirectory(prefix="parru-git-stage1-") as td1:
        s1 = _open_ephemeral_git_sandbox(
            session_id=stage1_sid,
            patchfs_root=Path(td1) / "pfs",
            tls_policy=stage1_tls,
            warm_pool=pool,
            native_module=native,
        )
        try:
            stage1_cfg = json.dumps(
                {
                    "url": clean_url,
                    "commit_id": clean_commit,
                    "subdirectory": clean_subdir,
                    "max_files": max_files,
                    "max_file_bytes": max_file_bytes,
                    "max_total_bytes": max_total_bytes,
                    "max_fetch_bytes": max_fetch_bytes,
                    "max_tree_depth": max_tree_depth,
                    "timeout_ms": 60_000,
                    "min_dulwich_version": list(DULWICH_MIN_VERSION),
                }
            ).encode("utf-8")
            s1.write_guest_files(
                [
                    ("/lib/site-packages/_parru_stage1_dulwich.zip", stage1_site_zip),
                    ("/work/_parru_stage1_cfg.json", stage1_cfg),
                ]
            )
            r1 = s1.eval_cell(_STAGE1_GIT_FETCH_SCRIPT, store_history=False)
            if not r1.succeeded:
                raise WheelBootstrapError(_format_eval_failure("Stage 1 Git fetch", r1))
            manifest_bytes = s1.read_guest_file("/work/_parru_stage1_manifest.json")
            blobs_zip_bytes = s1.read_guest_file("/work/_parru_stage1_blobs.zip")
        finally:
            s1.close()

    validated_files, tree_id, protocol_version = _extract_and_revalidate_stage1_blobs(
        manifest_bytes,
        blobs_zip_bytes,
        expected_commit_id=clean_commit,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )

    # Stage 2: Offline throwaway Wasm64 PEP 517 wheel builder (zero network, zero host FS/env).
    build_backend, backend_paths, build_requires = _parse_stage2_build_system(validated_files)
    stage2_site_zip: bytes | None = None
    if build_requires:
        stage2_wheels = _resolve_support_pure_wheels(
            build_requires,
            closures=_STAGE2_BACKEND_CLOSURES,
            cache_dir=wheel_cache,
            offline=False,
            uv_exe=uv_exe,
            find_links=find_links,
        )
        stage2_site_zip = _build_stage_site_zip(stage2_wheels, precompile_pyc=True)

    stage2_tls = native.PyTlsPolicy.disabled()
    with tempfile.TemporaryDirectory(prefix="parru-git-stage2-") as td2:
        s2 = _open_ephemeral_git_sandbox(
            session_id=stage2_sid,
            patchfs_root=Path(td2) / "pfs",
            tls_policy=stage2_tls,
            warm_pool=pool,
            native_module=native,
        )
        try:
            stage2_cfg = json.dumps(
                {
                    "build_backend": build_backend,
                    "backend_path": list(backend_paths),
                    "has_backend_zip": stage2_site_zip is not None,
                }
            ).encode("utf-8")
            stage2_batch: list[tuple[str, bytes]] = [
                ("/work/_parru_stage2_cfg.json", stage2_cfg),
            ]
            if stage2_site_zip is not None:
                stage2_batch.append(
                    ("/lib/site-packages/_parru_stage2_backends.zip", stage2_site_zip)
                )
            for rel_path, blob_bytes in sorted(validated_files.items()):
                stage2_batch.append((f"/work/src/{rel_path}", blob_bytes))
            s2.write_guest_files(stage2_batch)

            r2 = s2.eval_cell(_STAGE2_PEP517_BUILD_SCRIPT, store_history=False)
            if not r2.succeeded:
                raise WheelBootstrapError(_format_eval_failure("Stage 2 PEP 517 build", r2))
            res_doc = json.loads(s2.read_guest_file("/work/_parru_stage2_result.json").decode())
            wheel_filename = str(res_doc.get("wheel_filename") or "")
            if (
                not wheel_filename
                or "/" in wheel_filename
                or "\\" in wheel_filename
                or "\x00" in wheel_filename
                or wheel_filename in (".", "..")
            ):
                raise WheelBootstrapError(
                    f"Stage 2 returned unsafe wheel filename: {wheel_filename!r}"
                )
            wheel_bytes = s2.read_guest_file(f"/work/dist/{wheel_filename}")
        finally:
            s2.close()

    if len(wheel_bytes) > max_wheel_bytes:
        raise WheelBootstrapError(
            f"Stage 2 wheel {wheel_filename!r} exceeds size limit "
            f"({len(wheel_bytes)} > {max_wheel_bytes})"
        )
    if not wheel_filename.endswith("-none-any.whl"):
        return None

    verified_members = verify_wheel_bytes(wheel_bytes, strip_inert_distlib_launchers=True)
    _verify_pure_wheel_metadata(verified_members)

    parsed_whl = _extract_wheel_dist_and_version(wheel_filename)
    cache_pkg_slug = norm_pkg or (parsed_whl[0] if parsed_whl is not None else "vcs-pkg")
    vcs_dir = wheel_cache / "vcs" / f"{clean_commit[:16]}_{cache_pkg_slug}"
    vcs_dir.mkdir(parents=True, exist_ok=True)
    dest = vcs_dir / wheel_filename
    tmp_dest = vcs_dir / f"{wheel_filename}.{run_nonce}.tmp"
    tmp_dest.write_bytes(wheel_bytes)
    tmp_dest.replace(dest)

    return SandboxedGitBuildResult(
        wheel_path=dest,
        wheel_bytes=wheel_bytes,
        wheel_filename=wheel_filename,
        commit_id=clean_commit,
        tree_id=tree_id,
        protocol_version=protocol_version,
        file_count=len(validated_files),
        total_source_bytes=sum(len(v) for v in validated_files.values()),
        build_backend=build_backend,
        stage1_session_id=stage1_sid,
        stage2_session_id=stage2_sid,
    )


def _build_verified_git_pure_wheel(
    pkg_name: str,
    version: str,
    vcs_entry: Mapping[str, Any],
    *,
    cache_dir: Path,
    offline: bool,
    uv_exe: str | None = None,
    find_links: Sequence[Path | str] = (),
    allow_http_plaintext: bool = False,
    allow_loopback: bool = False,
    warm_pool: Any | None = None,
    max_files: int = DEFAULT_MAX_GIT_FILES,
    max_file_bytes: int = DEFAULT_MAX_GIT_FILE_BYTES,
    max_total_bytes: int = DEFAULT_MAX_GIT_TOTAL_BYTES,
    max_fetch_bytes: int = DEFAULT_MAX_GIT_FETCH_BYTES,
) -> Path | None:
    _ = version
    if str(vcs_entry.get("type") or "").strip().lower() != "git":
        return None
    url = str(vcs_entry.get("url") or "").strip()
    commit_id = _validate_git_commit_id(str(vcs_entry.get("commit-id") or ""), pkg_name=pkg_name)
    _parse_and_validate_git_url(url, allow_http_plaintext=allow_http_plaintext)
    subdir_raw = str(vcs_entry.get("subdirectory") or "").strip()
    subdir = validate_git_rel_path(subdir_raw) if subdir_raw else ""

    norm_pkg = normalize_pep503(pkg_name) if pkg_name.strip() else ""
    if norm_pkg:
        vcs_dir = cache_dir / "vcs" / f"{commit_id[:16]}_{norm_pkg}"
        if vcs_dir.is_dir():
            for cached_whl in sorted(vcs_dir.glob("*-none-any.whl")):
                try:
                    members = verify_wheel_file(cached_whl, strip_inert_distlib_launchers=True)
                    _verify_pure_wheel_metadata(members)
                    return cached_whl
                except WheelBootstrapError, OSError, zipfile.BadZipFile:
                    continue

    result = build_sandboxed_git_pure_wheel(
        url,
        commit_id,
        pkg_name=norm_pkg,
        subdirectory=subdir,
        cache_dir=cache_dir,
        offline=offline,
        uv_exe=uv_exe,
        find_links=find_links,
        allow_http_plaintext=allow_http_plaintext,
        allow_loopback=allow_loopback,
        warm_pool=warm_pool,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_fetch_bytes=max_fetch_bytes,
    )
    return None if result is None else result.wheel_path


def resolve_universal_pylock(
    packages: str | Sequence[str],
    *,
    python_version: str = "3.15",
    index_url: str | None = None,
    find_links: Sequence[Path | str] = (),
    offline: bool = False,
    uv_binary: Path | str | None = None,
    native_available: frozenset[str] = frozenset(),
    cache_dir: Path | None = None,
    allow_http_plaintext: bool = False,
    allow_loopback: bool = False,
    warm_pool: Any | None = None,
) -> UniversalResolutionPlan:
    """Resolve `packages` universally via PEP 751 `pylock.toml` for native `parru-wasm64`.

    Zero Emscripten and zero `wasm32` platform tags are ever passed to `uv`.
    Direct `git+` VCS requirements are intercepted BEFORE `uv pip compile` and built
    strictly inside Parru's two-stage Wasm64 sandbox (zero host `git`, zero host PEP 517).
    """
    specs = _normalize_package_specs(packages)
    wheel_cache = cache_dir if cache_dir is not None else default_wheel_cache_dir()
    norm_native = {normalize_pep503(n) for n in native_available}

    pure_wheels: dict[str, tuple[str, str, Path]] = {}
    native_pkgs: dict[str, str] = {}
    missing_bin: dict[str, str] = {}

    uv_exe: str | None = str(uv_binary) if uv_binary is not None else shutil.which("uv")

    # Intercept direct `git+` requirements before invoking `uv pip compile` so host `uv`
    # NEVER runs host `git` or untrusted host PEP 517 metadata/build hooks.
    regular_specs: list[str] = []
    for spec in specs:
        git_req = _parse_direct_git_requirement(
            spec,
            allow_http_plaintext=allow_http_plaintext,
        )
        if git_req is None:
            regular_specs.append(spec)
            continue
        if not git_req.active:
            continue
        vcs_entry: dict[str, str] = {
            "type": "git",
            "url": git_req.url,
            "commit-id": git_req.commit_id,
        }
        if git_req.subdirectory:
            vcs_entry["subdirectory"] = git_req.subdirectory
        vcs_whl = _build_verified_git_pure_wheel(
            git_req.pkg_name,
            "0",
            vcs_entry,
            cache_dir=wheel_cache,
            offline=offline,
            uv_exe=uv_exe,
            find_links=find_links,
            allow_http_plaintext=allow_http_plaintext,
            allow_loopback=allow_loopback,
            warm_pool=warm_pool,
        )
        if vcs_whl is None:
            missing_bin[git_req.pkg_name or git_req.url] = git_req.commit_id[:12]
            continue
        dist_name, dist_ver, dist_reqs = _read_wheel_dist_metadata(vcs_whl)
        if git_req.pkg_name and dist_name != git_req.pkg_name:
            raise WheelBootstrapError(
                f"Git wheel metadata name {dist_name!r} does not match requested "
                f"package {git_req.pkg_name!r}"
            )
        pure_wheels[dist_name] = (dist_name, dist_ver, vcs_whl)
        for dep_raw in dist_reqs:
            dep_head, dep_marker = _split_spec_marker(dep_raw)
            if not dep_head:
                continue
            if dep_marker:
                extras_to_check = ("", *sorted(git_req.extras))
                if not any(evaluate_pep508_marker(dep_marker, extra=ex) for ex in extras_to_check):
                    continue
            regular_specs.append(dep_head)

    if regular_specs:
        if uv_exe is None or uv_exe == "":
            raise WheelBootstrapError("`uv` binary not found on PATH")
        cmd = [
            uv_exe,
            "pip",
            "compile",
            "--universal",
            "--python-version",
            python_version,
            "--format",
            "pylock.toml",
            "--no-header",
            "--no-build",
            "-",
        ]
        if offline:
            cmd.append("--offline")
        if index_url is not None:
            cmd.extend(["--index-url", index_url])
        for link in find_links:
            cmd.extend(["--find-links", str(link)])

        stdin_reqs = "\n".join(regular_specs) + "\n"
        proc = subprocess.run(  # noqa: S603
            cmd,
            input=stdin_reqs,
            check=False,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise WheelBootstrapError(
                f"uv pip compile --universal failed ({proc.returncode}): {detail}"
            )

        lock_doc = tomllib.loads(proc.stdout)
        raw_pkgs = lock_doc.get("packages") or []
        by_name: dict[str, list[Mapping[str, Any]]] = {}
        for entry in raw_pkgs:
            if not isinstance(entry, Mapping):
                continue
            marker = str(entry.get("marker") or "").strip()
            if marker and not evaluate_pep508_marker(marker):
                continue
            norm = normalize_pep503(str(entry.get("name") or ""))
            if not norm:
                continue
            by_name.setdefault(norm, []).append(entry)

        # PEP 751 `pylock.toml` emitted by `uv pip compile --universal` already contains
        # the exact resolved transitive closure (with extras evaluated) and per-package markers.
        for pkg_name, candidates in sorted(by_name.items()):
            if pkg_name in pure_wheels:
                continue
            pkg_entry = candidates[0]
            version = str(pkg_entry.get("version") or "0")
            wheels = pkg_entry.get("wheels") or []
            if pkg_name in norm_native:
                native_pkgs[pkg_name] = version
                continue
            pure_entry = _select_pure_wheel_entry(wheels)
            if pure_entry is None:
                vcs_entry_raw = pkg_entry.get("vcs")
                if (
                    isinstance(vcs_entry_raw, Mapping)
                    and str(vcs_entry_raw.get("type") or "") == "git"
                ):
                    vcs_whl = _build_verified_git_pure_wheel(
                        pkg_name,
                        version,
                        vcs_entry_raw,
                        cache_dir=wheel_cache,
                        offline=offline,
                        uv_exe=uv_exe,
                        find_links=find_links,
                        allow_http_plaintext=allow_http_plaintext,
                        allow_loopback=allow_loopback,
                        warm_pool=warm_pool,
                    )
                    if vcs_whl is not None:
                        pure_wheels[pkg_name] = (pkg_name, version, vcs_whl)
                        continue
                missing_bin[pkg_name] = version
                continue
            whl_path = _fetch_verified_wheel(pure_entry, cache_dir=wheel_cache, offline=offline)
            pure_wheels[pkg_name] = (pkg_name, version, whl_path)

    explicit_requested = {_parse_req_name_and_extras(s)[0] for s in specs}
    if (
        "polars-runtime-64" in native_pkgs
        and "polars-runtime-32" in native_pkgs
        and "polars-runtime-32" not in explicit_requested
    ):
        del native_pkgs["polars-runtime-32"]

    return UniversalResolutionPlan(
        pure_wheels=tuple(pure_wheels[k] for k in sorted(pure_wheels)),
        native_packages=tuple((k, native_pkgs[k]) for k in sorted(native_pkgs)),
        missing_binary_packages=tuple((k, missing_bin[k]) for k in sorted(missing_bin)),
    )


def _unpack_verified_wheels(
    wheel_specs: Sequence[tuple[str, str, Path]],
    *,
    allow: frozenset[str] | None = None,
    exclude: frozenset[str] = frozenset(),
) -> tuple[list[VerifiedWheelMember], tuple[InstalledDistribution, ...]]:
    members_by_path: dict[str, VerifiedWheelMember] = {}
    distributions: list[InstalledDistribution] = []
    for norm_name, version, whl_path in wheel_specs:
        if allow is not None and norm_name not in allow:
            continue
        if norm_name in exclude:
            continue
        whl_members = verify_wheel_file(whl_path, strip_inert_distlib_launchers=True)
        kept = 0
        for m in whl_members:
            top = m.member_path.split("/", 1)[0]
            if top in _DEFAULT_SKIP_TOP_DIRS or "__pycache__" in m.member_path.split("/"):
                continue
            if m.member_path.endswith(".data/") or ".data/" in m.member_path:
                continue
            members_by_path[m.member_path] = m
            kept += 1
        distributions.append(
            InstalledDistribution(
                name=norm_name,
                version=version,
                file_count=kept,
            )
        )
    return sorted(members_by_path.values(), key=lambda m: m.member_path), tuple(distributions)


def _parse_dist_metadata(dist_info_dir: Path) -> tuple[str, str]:
    meta_path = dist_info_dir / "METADATA"
    name = dist_info_dir.name.removesuffix(".dist-info")
    version = "0"
    if meta_path.is_file():
        for line in meta_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                break
            if line.lower().startswith("name:"):
                name = line.split(":", 1)[1].strip()
            elif line.lower().startswith("version:"):
                version = line.split(":", 1)[1].strip()
    return name, version


def _verify_target_dir(
    target_dir: Path,
) -> tuple[list[VerifiedWheelMember], tuple[InstalledDistribution, ...]]:
    record_paths = sorted(target_dir.glob("*.dist-info/RECORD"))
    if not record_paths:
        raise WheelBootstrapError("resolved zero *.dist-info/RECORD manifests")

    expected_hashes: dict[str, str] = {}
    record_rel_set: set[str] = set()
    allowed_unhashed: set[str] = set()
    distributions: list[InstalledDistribution] = []

    for rec_path in record_paths:
        dist_dir = rec_path.parent
        dist_name, dist_ver = _parse_dist_metadata(dist_dir)
        rec_rel = rec_path.relative_to(target_dir).as_posix()
        record_rel_set.add(rec_rel)
        dist_file_count = 0
        with rec_path.open("r", encoding="utf-8", newline="") as fp:
            for row in csv.reader(fp):
                if not row:
                    continue
                member_raw = row[0]
                hash_field = row[1] if len(row) > 1 else ""
                if member_raw.startswith("../") or "/../" in member_raw:
                    continue
                clean = validate_member_path(
                    member_raw,
                    allow_inert_distlib_launcher=True,
                )
                top_dir = clean.split("/", 1)[0]
                if top_dir in _DEFAULT_SKIP_TOP_DIRS:
                    continue
                dist_file_count += 1
                if clean.endswith(".dist-info/RECORD") or (
                    ".dist-info/" in clean and clean.rsplit("/", 1)[-1] in _DEFAULT_META_UNHASHED
                ):
                    allowed_unhashed.add(clean)
                    if not hash_field:
                        continue
                if not hash_field.startswith("sha256="):
                    raise WheelBootstrapError(
                        f"RECORD entry missing sha256 digest: {clean!r} ({hash_field!r})"
                    )
                expected_hashes[clean] = hash_field.removeprefix("sha256=")
        distributions.append(
            InstalledDistribution(
                name=dist_name,
                version=dist_ver,
                file_count=dist_file_count,
            )
        )

    verified: list[VerifiedWheelMember] = []
    for entry in sorted(target_dir.rglob("*")):
        rel = entry.relative_to(target_dir)
        if rel.parts[0] in _DEFAULT_SKIP_TOP_DIRS or "__pycache__" in rel.parts:
            continue
        if rel.parts == (".lock",) and entry.is_file() and entry.stat().st_size == 0:
            continue
        if entry.is_symlink():
            raise WheelBootstrapError(f"symlink forbidden in installed target: {rel.as_posix()!r}")
        if not entry.is_file():
            continue
        clean = validate_member_path(
            rel.as_posix(),
            allow_inert_distlib_launcher=True,
        )
        payload = entry.read_bytes()
        if clean.lower().endswith(".bin") and has_executable_magic(payload):
            raise WheelBootstrapError(f"executable binary disguised as .bin forbidden: {clean!r}")
        digest = hashlib.sha256(payload).digest()
        if clean not in record_rel_set and clean not in allowed_unhashed:
            exp_b64 = expected_hashes.get(clean)
            if exp_b64 is None:
                raise WheelBootstrapError(f"unlisted file in uv target: {clean!r}")
            got_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            if got_b64 != exp_b64:
                raise WheelBootstrapError(
                    f"SHA-256 mismatch for {clean!r}: expected {exp_b64}, got {got_b64}"
                )
        if is_inert_distlib_launcher(clean):
            continue
        verified.append(
            VerifiedWheelMember(
                member_path=clean,
                patchfs_path=f"/lib/site-packages/{clean}",
                sha256_hex=digest.hex(),
                data=payload,
            )
        )
    return verified, tuple(distributions)


def resolve_and_verify_packages(
    packages: str | Sequence[str],
    *,
    python_version: str = "3.15",
    index_url: str | None = None,
    find_links: Sequence[Path | str] = (),
    offline: bool = False,
    uv_binary: Path | str | None = None,
    native_available: frozenset[str] = frozenset(),
    cache_dir: Path | None = None,
    allow_http_plaintext: bool = False,
    allow_loopback: bool = False,
    warm_pool: Any | None = None,
) -> tuple[list[VerifiedWheelMember], tuple[InstalledDistribution, ...]]:
    """Resolve pure-Python wheels via PEP 751 `pylock.toml` (zero Emscripten) and verify SHA-256."""
    plan = resolve_universal_pylock(
        packages,
        python_version=python_version,
        index_url=index_url,
        find_links=find_links,
        offline=offline,
        uv_binary=uv_binary,
        native_available=native_available,
        cache_dir=cache_dir,
        allow_http_plaintext=allow_http_plaintext,
        allow_loopback=allow_loopback,
        warm_pool=warm_pool,
    )
    if plan.missing_binary_packages:
        missing_str = ", ".join(f"{n}=={v}" for n, v in plan.missing_binary_packages)
        raise WheelBootstrapError(
            f"missing Parru Wasm64 dylink.0 bundle for non-pure package(s): {missing_str}"
        )
    return _unpack_verified_wheels(plan.pure_wheels)


def build_verified_site_zip(
    members: Sequence[VerifiedWheelMember],
    *,
    precompile_pyc: bool = True,
    mount_prefix: str = "/lib/site-packages",
) -> tuple[bytes, str]:
    """Pack verified pure-Python members into a deterministic deflated ZIP (with `.pyc`)."""
    buf = io.BytesIO()
    can_pyc = precompile_pyc and sys.version_info[:2] == (3, 15)
    prefix = mount_prefix.rstrip("/")
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1) as zf:
        for member in sorted(members, key=lambda m: m.member_path):
            info = zipfile.ZipInfo(member.member_path, date_time=_DET_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, member.data)
            if can_pyc and member.member_path.endswith(".py"):
                try:
                    code_obj = compile(
                        member.data,
                        f"{prefix}/{member.member_path}",
                        "exec",
                        dont_inherit=True,
                    )
                    src_hash = hashlib.blake2b(member.data, digest_size=8).digest()
                    pyc_bytes = (
                        importlib.util.MAGIC_NUMBER
                        + struct.pack("<I", 0b01)
                        + src_hash
                        + marshal.dumps(code_obj)
                    )
                    pyc_info = zipfile.ZipInfo(f"{member.member_path}c", date_time=_DET_ZIP_DATE)
                    pyc_info.compress_type = zipfile.ZIP_DEFLATED
                    zf.writestr(pyc_info, pyc_bytes)
                except SyntaxError:
                    pass
    payload = buf.getvalue()
    return payload, hashlib.sha256(payload).hexdigest()


def install_packages_into_guest(
    write_file: Callable[[str, bytes], object],
    eval_code: Callable[[str], object],
    packages: str | Sequence[str],
    *,
    layout: Literal["zip", "directory"] = "zip",
    write_files: Callable[[Sequence[tuple[str, bytes]]], object] | None = None,
    python_version: str = "3.15",
    index_url: str | None = None,
    find_links: Sequence[Path | str] = (),
    offline: bool = False,
    uv_binary: Path | str | None = None,
    precompile_pyc: bool = True,
    native_available: frozenset[str] = frozenset(),
    link_native: Callable[[str], Mapping[str, Any]] | None = None,
    cache_dir: Path | None = None,
    allow_http_plaintext: bool = False,
    allow_loopback: bool = False,
    warm_pool: Any | None = None,
) -> PackageInstallResult:
    """Resolve via PEP 751 `pylock.toml`, link Wasm64 `dylink.0` bundles, and stage pure wheels."""
    t0 = time.monotonic()
    specs = _normalize_package_specs(packages)
    plan = resolve_universal_pylock(
        specs,
        python_version=python_version,
        index_url=index_url,
        find_links=find_links,
        offline=offline,
        uv_binary=uv_binary,
        native_available=native_available,
        cache_dir=cache_dir,
        allow_http_plaintext=allow_http_plaintext,
        allow_loopback=allow_loopback,
        warm_pool=warm_pool,
    )
    if plan.missing_binary_packages:
        missing_str = ", ".join(f"{n}=={v}" for n, v in plan.missing_binary_packages)
        raise WheelBootstrapError(
            f"missing Parru Wasm64 dylink.0 bundle for non-pure package(s): {missing_str}"
        )

    linked_dists: list[InstalledDistribution] = []
    if plan.native_packages:
        if link_native is None:
            names = ", ".join(n for n, _ in plan.native_packages)
            raise WheelBootstrapError(
                f"package(s) require dynamic Wasm64 dylink.0 linking: {names}"
            )
        for pkg_name, _ver in plan.native_packages:
            receipt = link_native(pkg_name)
            linked_dists.append(
                InstalledDistribution(
                    name=pkg_name,
                    version=f"dylink-{receipt.get('variant', 'scalar')}",
                    file_count=int(receipt.get("extensions_registered", 0)) or 1,
                )
            )

    if not plan.pure_wheels:
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return PackageInstallResult(
            packages=specs,
            distributions=tuple(linked_dists),
            layout=layout,
            patchfs_paths=(),
            file_count=len(linked_dists),
            total_bytes=0,
            elapsed_ms=elapsed_ms,
            bundle_zip_path=None,
        )

    members, pure_dists = _unpack_verified_wheels(plan.pure_wheels)
    if layout == "zip":
        src_hasher = hashlib.sha256()
        for member in sorted(members, key=lambda m: m.member_path):
            src_hasher.update(member.member_path.encode("utf-8"))
            src_hasher.update(b"\x00")
            src_hasher.update(member.sha256_hex.encode("ascii"))
            src_hasher.update(b"\n")
        src_sha = src_hasher.hexdigest()
        bundle_path = f"/lib/site-packages/_parru_pkg_{src_sha[:12]}.zip"
        zip_bytes, _zip_sha = build_verified_site_zip(
            members,
            precompile_pyc=precompile_pyc,
            mount_prefix=bundle_path,
        )
        write_file(bundle_path, zip_bytes)
        patchfs_paths = (bundle_path,)
        total_bytes = len(zip_bytes)
        path_json = json.dumps(bundle_path)
        eval_code(
            "import importlib, sys\n"
            f"_parru_z = {path_json}\n"
            "_sp = '/lib/site-packages'\n"
            "_idx = sys.path.index(_sp) if _sp in sys.path else 0\n"
            "if _parru_z not in sys.path:\n"
            "    sys.path.insert(_idx, _parru_z)\n"
            "importlib.invalidate_caches()\n"
            "del _parru_z, _sp, _idx\n"
        )
        file_count = len(members)
        bundle_zip_path: str | None = bundle_path
    elif layout == "directory":
        batch = [(m.patchfs_path, m.data) for m in members]
        if write_files is not None:
            write_files(batch)
        else:
            for path, payload in batch:
                write_file(path, payload)
        patchfs_paths = tuple(m.patchfs_path for m in members)
        total_bytes = sum(len(m.data) for m in members)
        eval_code("import importlib\nimportlib.invalidate_caches()\n")
        file_count = len(members)
        bundle_zip_path = None
    else:
        raise WheelBootstrapError(f"unsupported install layout: {layout!r}")

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    return PackageInstallResult(
        packages=specs,
        distributions=(*linked_dists, *pure_dists),
        layout=layout,
        patchfs_paths=patchfs_paths,
        file_count=file_count + len(linked_dists),
        total_bytes=total_bytes,
        elapsed_ms=elapsed_ms,
        bundle_zip_path=bundle_zip_path,
    )
