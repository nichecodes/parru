#!/usr/bin/env python3
"""Fail-closed verifier for Parru non-POSIX Wasm64 components, WIT graphs, and bundles.

Enforces the locked Parru security contract (docs/architecture/parru-spec.md,
wit/runtime/l4.wit, and wit/runtime/deps/*.wit) with zero external dependencies on Python 3.15+:

1. Target world contracts:
   - `parru:l4/kernel-world@0.3.0`
   - `parru:l4/l4-os-component@0.3.0`
   - `parru:l4/user-world@0.3.0`
   - `parru:bundles/loader@0.3.0` (dynamic Wasm64 library bundles)
2. Memory64-only invariant:
   - Rejects any defined or imported `memory32`, mixed memory widths, missing core
     memories, or raw core-module fallbacks.
3. Strictly non-POSIX WASI 0.3.3 allowlist:
   - Permits only `wasi:clocks/{types,monotonic-clock,system-clock}@0.3.3`,
     `wasi:random/{random,insecure,insecure-seed}@0.3.3`, and exact `parru:*@0.3.0`
     interfaces.
   - Rejects fail-closed any `wasi:filesystem/*`, `wasi:cli/*`, `wasi:sockets/*`,
     `wasi:io/*`, `wasi:http/*`, WASI Preview 1/2, WASI 0.3.0-0.3.2, or adapters.
4. Single-Import Isolation Invariant for `user-world`:
   - Sole import MUST be `parru:l4/os@0.3.0`, sole export `parru:repl/session@0.3.0`,
     with zero direct or transitive WASI/Host authority.
5. SHA-256 content-addressed dynamic Wasm64 bundle manifest verification:
   - Rejects symlinks, path traversal, uppercase/malformed digests, missing or
     mismatched provenance fields, digest mismatches, and non-memory64/POSIX bundles.

The v1 canonical verifier (`tools/verify_cpython_component.py`) remains completely
separate and frozen for the active WASI 0.3.2 production runtime.
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, TypeIs
lazy from collections.abc import Iterable, Mapping

# ---------------------------------------------------------------------------
# Authenticated wasm-tools identity (matches Parru's pinned patched validator)
# ---------------------------------------------------------------------------

PINNED_WASM_TOOLS_VERSION = "1.263.0"
MIN_WASM_TOOLS_VERSION = (1, 263, 0)
VALIDATOR_MANIFEST_NAME = "wasm-tools-validator.json"
VALIDATOR_MANIFEST_SCHEMA = 1
VALIDATOR_SOURCE = {
    "url": "https://github.com/bytecodealliance/wasm-tools.git",
    "tag": "v1.263.0",
    "commit": "7a2fa422cdf9aeeaf488a2acac8bc94a078bfa32",
    "version": PINNED_WASM_TOOLS_VERSION,
    "cargo_lock_sha256": "bf88075eeb1fe66f8d25e2409e44ec4a3fb0005ff095a745f69873a849b22954",
}
VALIDATOR_PATCH = {
    "name": "0001-check-memory64-async-builtins.patch",
    "sha256": "4941a0bf6f9ce2281158f22c1ec6ec35f62c4395ea0db23b311a5765e8921ded",
    "series_sha256": "dd4ddbf41ccf66fecf2f242c80e2202332777bc5bd97346de0dcdd65f417b344",
}
VALIDATOR_PREPARER_SHA256 = "4f213431839f3148dffd5391f76902424c6f3dd26ae60cb970828c11747fd099"
VALIDATOR_VERSION_INFO = (
    f"{PINNED_WASM_TOOLS_VERSION} parru-cm64-validator.{VALIDATOR_PATCH['sha256'][:12]}"
)
VALIDATOR_VERSION_OUTPUT = f"wasm-tools {VALIDATOR_VERSION_INFO}"

# ---------------------------------------------------------------------------
# Parru exact WIT, WASI 0.3.3, provenance, and bundle contracts
# ---------------------------------------------------------------------------

EXPECTED_WASI_VERSION = "0.3.3"
EXPECTED_PARRU_VERSION = "0.3.0"

KERNEL_WORLD = "parru:l4/kernel-world@0.3.0"
L4_OS_COMPONENT_WORLD = "parru:l4/l4-os-component@0.3.0"
USER_WORLD = "parru:l4/user-world@0.3.0"
DIAGNOSTIC_KERNEL = "parru:l4/diagnostic-kernel@0.3.0"
DIAGNOSTIC_USER = "parru:l4/diagnostic-user@0.3.0"
DIAGNOSTIC_GUEST = "parru:l4/diagnostic-guest@0.3.0"
DIAGNOSTIC_OS = "parru:l4/diagnostic-os@0.3.0"
DIAGNOSTIC_COMMANDS = "parru:l4/commands@0.3.0"
DIAGNOSTIC_IMPORTS = frozenset(
    {"wasi:clocks/types@0.3.3", "wasi:clocks/monotonic-clock@0.3.3", "wasi:random/random@0.3.3"}
)
BUNDLE_LOADER_INTERFACE = "parru:bundles/loader@0.3.0"

WORLD_ALIASES: dict[str, str] = {
    "kernel-world": KERNEL_WORLD,
    KERNEL_WORLD: KERNEL_WORLD,
    "l4-os-component": L4_OS_COMPONENT_WORLD,
    L4_OS_COMPONENT_WORLD: L4_OS_COMPONENT_WORLD,
    "user-world": USER_WORLD,
    USER_WORLD: USER_WORLD,
    "diagnostic-kernel": DIAGNOSTIC_KERNEL,
    DIAGNOSTIC_KERNEL: DIAGNOSTIC_KERNEL,
    "diagnostic-user": DIAGNOSTIC_USER,
    DIAGNOSTIC_USER: DIAGNOSTIC_USER,
    "diagnostic-guest": DIAGNOSTIC_GUEST,
    DIAGNOSTIC_GUEST: DIAGNOSTIC_GUEST,
    "bundle": BUNDLE_LOADER_INTERFACE,
    "bundles": BUNDLE_LOADER_INTERFACE,
    "bundle-loader": BUNDLE_LOADER_INTERFACE,
    BUNDLE_LOADER_INTERFACE: BUNDLE_LOADER_INTERFACE,
}

ALLOWED_WASI_PACKAGES: frozenset[str] = frozenset(
    {
        "wasi:clocks@0.3.3",
        "wasi:random@0.3.3",
    }
)

ALLOWED_WASI_INTERFACES: frozenset[str] = frozenset(
    {
        "wasi:clocks/types@0.3.3",
        "wasi:clocks/monotonic-clock@0.3.3",
        "wasi:clocks/system-clock@0.3.3",
        "wasi:random/random@0.3.3",
        "wasi:random/insecure@0.3.3",
        "wasi:random/insecure-seed@0.3.3",
    }
)

ALLOWED_PARRU_PACKAGES: frozenset[str] = frozenset(
    {
        "parru:l4@0.3.0",
        "parru:patchfs@0.3.0",
        "parru:secrets@0.3.0",
        "parru:bundles@0.3.0",
        "parru:runtime@0.3.0",
        "parru:repl@0.3.0",
        "parru:net@0.3.0",
        "parru:host@0.3.0",
        "parru:ffi@0.3.0",
    }
)

ALLOWED_PARRU_HOST_IMPORTS: frozenset[str] = frozenset(
    {
        "parru:patchfs/channel@0.3.0",
        "parru:secrets/vault@0.3.0",
        "parru:bundles/loader@0.3.0",
        "parru:bundles/dylink@0.3.0",
        "parru:runtime/io@0.3.0",
        "parru:net/http@0.3.0",
        "parru:net/grpc@0.3.0",
        "parru:host/callbacks@0.3.0",
        "parru:ffi/abi@0.3.0",
    }
)

ALLOWED_HOST_WORLD_IMPORTS: frozenset[str] = ALLOWED_WASI_INTERFACES | ALLOWED_PARRU_HOST_IMPORTS
# A loadable library must not present itself as the kernel, session or a
# host capability. Match the namespace independently of the version suffix.
RESERVED_BUNDLE_EXPORTS = (
    "wasi:",
    *(package.partition("@")[0] + "/" for package in sorted(ALLOWED_PARRU_PACKAGES)),
)
L4_OS_INTERFACE = "parru:l4/os@0.3.0"
REPL_SESSION_INTERFACE = "parru:repl/session@0.3.0"

USER_WORLD_ALLOWED_PACKAGES: frozenset[str] = frozenset(
    {
        "parru:l4@0.3.0",
        "parru:repl@0.3.0",
    }
)

BUNDLE_LOADER_REQUIRED_FUNCTIONS: frozenset[str] = frozenset(
    {
        "list-admitted",
        "describe",
        "request-bundle",
    }
)

BUNDLE_ALLOWED_ABIS: frozenset[str] = frozenset(
    {
        "wasm64-pic-c",
        "wasm64-pic-rust",
        "wasm64-python-extension",
    }
)

ALLOWED_MANIFEST_ISA_EXTENSIONS: frozenset[str] = frozenset({"simd128"})

STRICT_COMP_FEATURES = (
    "cm64,cm-threading,cm-async,cm-async-stackful,"
    "-gc,-gc-types,-function-references,-exceptions,-relaxed-simd,-simd"
)
SIMD128_COMP_FEATURES = (
    "cm64,cm-threading,cm-async,cm-async-stackful,"
    "-gc,-gc-types,-function-references,-exceptions,-relaxed-simd,simd"
)
WASM_TOOLS_VALIDATE_FEATURES_STRICT = STRICT_COMP_FEATURES
WASM_TOOLS_VALIDATE_FEATURES_SIMD128 = SIMD128_COMP_FEATURES

COMPONENT_HEADER = b"\x00asm\x0d\x00\x01\x00"
CORE_MODULE_HEADER = b"\x00asm\x01\x00\x00\x00"
MAX_NESTED_COMPONENT_DEPTH = 16

PROVENANCE_SECTION_NAME = "parru.provenance.v1"
PROVENANCE_SCHEMA = "parru.component-provenance.v1"
DESCRIPTOR_SCHEMA = "parru.component-descriptor.v1"
BUNDLE_MANIFEST_SCHEMA = "parru.bundle-manifest.v1"

EXPECTED_WASI_POLICY_BY_WORLD: dict[str, str] = {
    KERNEL_WORLD: "wasi-0.3.3-non-posix",
    L4_OS_COMPONENT_WORLD: "wasi-0.3.3-non-posix",
    USER_WORLD: "zero-wasi",
    DIAGNOSTIC_KERNEL: "wasi-0.3.3-non-posix",
    DIAGNOSTIC_USER: "zero-wasi",
    DIAGNOSTIC_GUEST: "wasi-0.3.3-non-posix",
    BUNDLE_LOADER_INTERFACE: "zero-wasi",
}

FORBIDDEN_BINARY_MARKERS: tuple[bytes, ...] = (
    b"wasi_snapshot_preview1",
    b"wasi_unstable",
    b"wasi-preview1",
    b"wasi_preview1",
    b"preview1-adapter",
    b"preview1_adapter",
    b"wasi-preview2",
    b"wasi_preview2",
    b"preview2-adapter",
    b"preview2_adapter",
    b"wasi-adapter",
    b"wasi_adapter",
    b"componentize-py",
    b"componentize_py",
)

FORBIDDEN_WASI_NAMESPACES: frozenset[str] = frozenset(
    {
        "filesystem",
        "cli",
        "sockets",
        "io",
        "http",
    }
)

FORBIDDEN_WASI_VERSION_BYTES_RE = re.compile(
    rb"wasi:[a-z0-9_.-]+(?:/[a-z0-9_.-]+)?@(?:0\.(?:1|2)(?:\.[0-9]+)?|0\.3\.[012])(?![0-9])",
    re.IGNORECASE,
)
FORBIDDEN_WASI_NAMESPACE_BYTES_RE = re.compile(
    rb"wasi:(?:filesystem|cli|sockets|io|http)(?:/[a-z0-9_.-]+)?(?:@[0-9a-zA-Z._+-]+)?|"
    rb"wasi:clocks/wall-clock(?:@[0-9a-zA-Z._+-]+)?",
    re.IGNORECASE,
)
WASI_PACKAGE_RE = re.compile(
    r"^(?P<namespace>wasi):(?P<package>[a-z0-9_.-]+)@(?P<version>[^/]+)$",
    re.IGNORECASE,
)
PARRU_PACKAGE_RE = re.compile(
    r"^(?P<namespace>parru):(?P<package>[a-z0-9_.-]+)@(?P<version>[^/]+)$",
    re.IGNORECASE,
)
SHA256_LOWER_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_HEX_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
BUNDLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
PYTHON_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
C_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SEMVER_RE = re.compile(r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class VerificationError(Exception):
    """An artifact, WIT contract, bundle manifest, or verifier tool failed closed."""


@dataclass(frozen=True, slots=True)
class WorldContract:
    """Locked import/export policy for a Parru target world."""

    canonical_name: str
    wit_world_name: str | None
    allowed_imports: frozenset[str]
    exact_wit_imports: frozenset[str]
    required_exports: frozenset[str]
    require_exact_component_imports: bool
    allow_empty_component_imports: bool
    allow_wasi_packages: bool
    require_single_import_isolation: bool

    @property
    def allowed_nested_imports(self) -> frozenset[str]:
        if self.canonical_name == KERNEL_WORLD:
            return self.allowed_imports | {L4_OS_INTERFACE}
        if self.canonical_name == DIAGNOSTIC_GUEST:
            return self.allowed_imports | {DIAGNOSTIC_OS}
        return self.allowed_imports


WORLD_CONTRACTS: dict[str, WorldContract] = {
    KERNEL_WORLD: WorldContract(
        canonical_name=KERNEL_WORLD,
        wit_world_name="kernel-world",
        allowed_imports=ALLOWED_HOST_WORLD_IMPORTS,
        exact_wit_imports=ALLOWED_HOST_WORLD_IMPORTS,
        required_exports=frozenset({REPL_SESSION_INTERFACE}),
        require_exact_component_imports=False,
        allow_empty_component_imports=False,
        allow_wasi_packages=True,
        require_single_import_isolation=False,
    ),
    L4_OS_COMPONENT_WORLD: WorldContract(
        canonical_name=L4_OS_COMPONENT_WORLD,
        wit_world_name="l4-os-component",
        allowed_imports=ALLOWED_HOST_WORLD_IMPORTS,
        exact_wit_imports=ALLOWED_HOST_WORLD_IMPORTS,
        required_exports=frozenset({L4_OS_INTERFACE}),
        require_exact_component_imports=False,
        allow_empty_component_imports=False,
        allow_wasi_packages=True,
        require_single_import_isolation=False,
    ),
    USER_WORLD: WorldContract(
        canonical_name=USER_WORLD,
        wit_world_name="user-world",
        allowed_imports=frozenset({L4_OS_INTERFACE}),
        exact_wit_imports=frozenset({L4_OS_INTERFACE}),
        required_exports=frozenset({REPL_SESSION_INTERFACE}),
        require_exact_component_imports=True,
        allow_empty_component_imports=False,
        allow_wasi_packages=False,
        require_single_import_isolation=True,
    ),
    DIAGNOSTIC_USER: WorldContract(
        canonical_name=DIAGNOSTIC_USER,
        wit_world_name="diagnostic-user",
        allowed_imports=frozenset({DIAGNOSTIC_OS}),
        exact_wit_imports=frozenset({DIAGNOSTIC_OS}),
        required_exports=frozenset({DIAGNOSTIC_COMMANDS}),
        require_exact_component_imports=True,
        allow_empty_component_imports=False,
        allow_wasi_packages=False,
        require_single_import_isolation=True,
    ),
    **{
        world: WorldContract(
            canonical_name=world,
            wit_world_name=short_name,
            allowed_imports=DIAGNOSTIC_IMPORTS,
            exact_wit_imports=DIAGNOSTIC_IMPORTS,
            required_exports=frozenset({export}),
            require_exact_component_imports=False,
            allow_empty_component_imports=False,
            allow_wasi_packages=True,
            require_single_import_isolation=False,
        )
        for world, short_name, export in (
            (DIAGNOSTIC_KERNEL, "diagnostic-kernel", DIAGNOSTIC_OS),
            (DIAGNOSTIC_GUEST, "diagnostic-guest", DIAGNOSTIC_COMMANDS),
        )
    },
    BUNDLE_LOADER_INTERFACE: WorldContract(
        canonical_name=BUNDLE_LOADER_INTERFACE,
        wit_world_name=None,
        allowed_imports=frozenset({L4_OS_INTERFACE}),
        exact_wit_imports=frozenset(),
        required_exports=frozenset(),
        require_exact_component_imports=False,
        allow_empty_component_imports=True,
        allow_wasi_packages=False,
        require_single_import_isolation=False,
    ),
}


@dataclass(frozen=True, slots=True)
class CoreMemoryRecord:
    """Single defined or imported core WebAssembly linear memory."""

    is_memory64: bool
    imported: bool
    flags: int
    source_label: str
    # Populated by the binary reader. Hermetic WAT checks only use widths.
    module_start: int | None = None
    initial_pages: int | None = None
    max_pages: int | None = None
    page_bytes: int = 65536


@dataclass(frozen=True, slots=True)
class CoreImportRecord:
    """Single core WebAssembly import entry."""

    module: str
    field: str
    kind: int


@dataclass(frozen=True, slots=True)
class ComponentExternRecord:
    """Single component-level binary import (section 10) or export (section 11)."""

    name: str
    kind: str
    depth: int


@dataclass(frozen=True, slots=True)
class ComponentBinaryScan:
    """Direct binary inspection result for a WebAssembly component."""

    core_module_ranges: tuple[tuple[int, int], ...]
    memories: tuple[CoreMemoryRecord, ...]
    core_imports: tuple[CoreImportRecord, ...]
    component_imports: tuple[ComponentExternRecord, ...]
    component_exports: tuple[ComponentExternRecord, ...]
    provenance_payloads: tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class WatString:
    """Distinguishes quoted WAT string literals from bare WAT atoms/keywords."""

    value: str


def is_strict_int(value: Any) -> TypeIs[int]:
    """Return True only for exact Python integers (never booleans)."""
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_world_name(raw: str) -> str:
    """Resolve short aliases and full canonical WIT names fail-closed."""
    normalized = WORLD_ALIASES.get(raw.strip())
    if normalized is None:
        valid = ", ".join(sorted(WORLD_CONTRACTS))
        raise VerificationError(f"unsupported Parru target world {raw!r}; expected one of: {valid}")
    return normalized


def parse_sha256_lower(value: Any, label: str) -> str:
    """Validate an exact 64-character lowercase hexadecimal SHA-256 digest."""
    if not isinstance(value, str) or not SHA256_LOWER_HEX_RE.fullmatch(value):
        raise VerificationError(
            f"{label} must be exactly 64 lowercase hexadecimal characters (got {value!r})"
        )
    return value


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        raise VerificationError(f"cannot hash {path}: {error}") from error
    return digest.hexdigest()


def canonical_regular_file(path: Path, label: str, *, executable: bool = False) -> Path:
    """Verify `path` is a canonical regular file with zero symlink components."""
    candidate = Path(os.path.abspath(path))
    try:
        info = os.lstat(candidate)
    except OSError as error:
        raise VerificationError(f"{label} not found: {path}") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise VerificationError(f"{label} is not a regular file (symlinks forbidden): {path}")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise VerificationError(f"cannot resolve {label}: {error}") from error
    if resolved != candidate:
        raise VerificationError(f"{label} path contains a symlink: {path}")
    if executable and not os.access(candidate, os.X_OK):
        raise VerificationError(f"{label} is not executable: {path}")
    return candidate


def canonical_directory(path: Path, label: str) -> Path:
    """Verify `path` is a canonical directory with zero symlink components."""
    candidate = Path(os.path.abspath(path))
    try:
        info = os.lstat(candidate)
    except OSError as error:
        raise VerificationError(f"{label} directory not found: {path}") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise VerificationError(f"{label} is not a directory (symlinks forbidden): {path}")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise VerificationError(f"cannot resolve {label} directory: {error}") from error
    if resolved != candidate:
        raise VerificationError(f"{label} directory path contains a symlink: {path}")
    return candidate


def resolve_relative_bundle_artifact(bundle_root: Path, raw_relative: object) -> Path:
    """Resolve a bundle manifest artifact path strictly inside `bundle_root`.

    Rejects empty paths, absolute paths, drive prefixes, backslashes, NUL/control
    bytes, `.`/`..` traversal segments, non-`.wasm` suffixes, symlink directories,
    and symlink target files.
    """
    if not isinstance(raw_relative, str):
        raise VerificationError("bundle artifact path must be a non-empty relative path string")
    if not raw_relative or raw_relative != raw_relative.strip():
        raise VerificationError("bundle artifact path must be a non-empty relative path string")
    if "\x00" in raw_relative or "\\" in raw_relative:
        raise VerificationError(
            f"bundle artifact path contains forbidden characters: {raw_relative!r}"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_relative):
        raise VerificationError(
            f"bundle artifact path contains control characters: {raw_relative!r}"
        )
    if raw_relative.startswith(("/", "~")) or WINDOWS_DRIVE_RE.match(raw_relative):
        raise VerificationError(f"bundle artifact path must be relative: {raw_relative!r}")

    segments: list[str] = raw_relative.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            raise VerificationError(
                f"bundle artifact path traversal or empty segment rejected: {raw_relative!r}"
            )
    if not segments[-1].endswith(".wasm"):
        raise VerificationError(
            f"bundle artifact must reference a .wasm binary file: {raw_relative!r}"
        )

    current: Path = bundle_root
    for index, segment in enumerate(segments):
        current = current / segment
        try:
            info = os.lstat(current)
        except OSError as error:
            raise VerificationError(f"bundle artifact not found: {raw_relative!r}") from error
        if stat.S_ISLNK(info.st_mode):
            raise VerificationError(f"bundle artifact path contains a symlink: {raw_relative!r}")
        is_last = index == len(segments) - 1
        if is_last:
            if not stat.S_ISREG(info.st_mode):
                raise VerificationError(f"bundle artifact is not a regular file: {raw_relative!r}")
        elif not stat.S_ISDIR(info.st_mode):
            raise VerificationError(
                f"bundle artifact parent component is not a directory: {raw_relative!r}"
            )

    try:
        resolved = Path(current.resolve(strict=True))
    except OSError as error:
        raise VerificationError(f"cannot resolve bundle artifact: {error}") from error
    if resolved != current:
        raise VerificationError(f"bundle artifact resolved across a symlink: {raw_relative!r}")
    if not resolved.is_relative_to(bundle_root) or resolved == bundle_root:
        raise VerificationError(f"bundle artifact escapes bundle root: {raw_relative!r}")
    return resolved


# ---------------------------------------------------------------------------
# Authenticated wasm-tools resolution & invocation
# ---------------------------------------------------------------------------


def default_patched_wasm_tools_path(repo_root: Path | None = None) -> Path | None:
    """Resolve Parru's managed `wasm-tools-parru` symlink strictly inside `.build/tools`."""
    base_root = (
        Path(__file__).resolve().parent.parent
        if repo_root is None
        else repo_root.resolve(strict=True)
    )
    tools_root = base_root / "guest" / "cpython" / ".build" / "tools"
    managed_dir = tools_root / "wasm-tools-parru"
    stable = managed_dir / "wasm-tools"
    if not managed_dir.exists() and not managed_dir.is_symlink():
        return None
    try:
        resolved_tools_root = tools_root.resolve(strict=True)
        resolved = stable.resolve(strict=True)
    except OSError as error:
        raise VerificationError(
            f"managed wasm-tools-parru path is broken or unreadable: {stable}"
        ) from error
    if not resolved.is_relative_to(resolved_tools_root):
        raise VerificationError(
            f"managed wasm-tools-parru symlink escapes {resolved_tools_root}: {resolved}"
        )
    if not resolved.is_file():
        raise VerificationError(f"managed wasm-tools-parru target is not a file: {resolved}")
    return resolved


def resolve_tool(command: str) -> str:
    if os.sep in command or (os.altsep is not None and os.altsep in command):
        return str(canonical_regular_file(Path(command), "wasm-tools", executable=True))
    resolved = shutil.which(command)
    if resolved is None:
        raise VerificationError(
            f"wasm-tools {PINNED_WASM_TOOLS_VERSION} is required but was not found"
        )
    return str(canonical_regular_file(Path(resolved), "wasm-tools", executable=True))


def validator_content_key(inputs: dict[str, Any]) -> str:
    encoded = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def run_tool(tool: str, arguments: Iterable[str], *, timeout: float) -> str:
    if timeout <= 0:
        raise VerificationError("tool timeout must be greater than zero")
    command = [tool, *arguments]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise VerificationError(
            f"wasm-tools timed out after {timeout:g}s: {' '.join(command[1:])}"
        ) from error
    except OSError as error:
        raise VerificationError(f"failed to execute wasm-tools: {error}") from error

    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no diagnostic"
        raise VerificationError(f"wasm-tools {' '.join(command[1:])} failed: {detail}")
    return result.stdout


def parse_json_output(output: str, operation: str) -> Any:
    try:
        return json.loads(output)
    except json.JSONDecodeError as error:
        raise VerificationError(f"wasm-tools {operation} returned invalid JSON") from error


def _run_upstream_cm64_validator_probe(tool_path: Path, *, timeout: float) -> None:
    """Verify upstream wasm-tools >= 1.264.0 enforces CM64 threading and stackful async."""
    valid_wat = (
        "(component\n"
        '  (core module $libc (memory (export "memory") i64 1)'
        '    (table (export "start-table") 1 (ref null func)))\n'
        "  (core instance $libc (instantiate $libc))\n"
        "  (core type $start (func (param i64)))\n"
        '  (core func $tn (canon thread.new-indirect $start (core table $libc "start-table")))\n'
        '  (core module $m (import "" "tn" (func (param i32 i64) (result i32))))\n'
        '  (core instance (instantiate $m (with "" (instance (export "tn" (func $tn))))))\n'
        ")\n"
    )
    invalid_wat = valid_wat.replace("(param i32 i64)", "(param i32 i32)")
    async_wat = """(component
  (type $s (stream u8))
  (type $f (future u32))
  (core module $lib
    (memory (export "mem") i64 1)
    (func (export "run")))
  (core instance $i (instantiate $lib))
  (alias core export $i "mem" (core memory $mem))
  (core func $read (canon stream.read $s async (memory $mem)))
  (core func $get (canon future.read $f async (memory $mem)))
  (core func $wait (canon waitable-set.wait (memory $mem)))
  (core module $check
    (import "" "read" (func (param i32 i64 i64) (result i64)))
    (import "" "get" (func (param i32 i64) (result i32)))
    (import "" "wait" (func (param i32 i64) (result i32))))
  (core instance (instantiate $check (with "" (instance
    (export "read" (func $read))
    (export "get" (func $get))
    (export "wait" (func $wait))))))
  (func (export "run") async
    (canon lift (core func $i "run") async (memory $mem))))
"""

    def validate(wat: str) -> subprocess.CompletedProcess[bytes]:
        try:
            parsed = subprocess.run(
                [str(tool_path), "parse"], input=wat.encode(), capture_output=True, timeout=timeout
            )
            if parsed.returncode or not parsed.stdout.startswith(b"\0asm"):
                raise VerificationError(f"cannot parse validator probe: {parsed.stderr!r}")
            return subprocess.run(
                [str(tool_path), "validate", "--features", WASM_TOOLS_VALIDATE_FEATURES_STRICT],
                input=parsed.stdout,
                capture_output=True,
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise VerificationError("CM64 validator probe failed") from exc

    for wat in (valid_wat, async_wat):
        result = validate(wat)
        if result.returncode:
            raise VerificationError(f"valid CM64 probe rejected: {result.stderr!r}")
    if validate(invalid_wat).returncode != 1:
        raise VerificationError("CM64 self-test failed for invalid i32 thread signature")
    if validate("(module (func (drop (ref.i31 (i32.const 0)))))").returncode != 1:
        raise VerificationError("-gc-types self-test failed for ref.i31")
    bad_stream = async_wat.replace("(result i64)", "(result i32)")
    result = validate(bad_stream)
    if result.returncode != 1 or not all(
        marker in result.stderr
        for marker in (
            b"type mismatch",
            b"(param i32 i64 i64) (result i32)",
            b"(param i32 i64 i64) (result i64)",
        )
    ):
        raise VerificationError("CM64 stream.read i32 was not rejected for a type mismatch")


def verify_validator_manifest(tool: str, *, timeout: float) -> dict[str, str]:
    """Authenticate Parru's patched wasm-tools or probe upstream wasm-tools >= 1.264.0."""
    tool_path = canonical_regular_file(Path(tool), "wasm-tools", executable=True)
    candidate_manifest = tool_path.parent / VALIDATOR_MANIFEST_NAME
    if not candidate_manifest.exists() and not candidate_manifest.is_symlink():
        output = run_tool(str(tool_path), ["--version"], timeout=timeout).strip()
        match = re.search(r"wasm-tools\s+(\d+)\.(\d+)\.(\d+)", output)
        if match is None:
            raise VerificationError(f"unrecognized wasm-tools --version output: {output!r}")
        parsed = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        if parsed < (1, 264, 0):
            raise VerificationError(
                f"wasm-tools {parsed[0]}.{parsed[1]}.{parsed[2]} requires adjacent "
                f"{VALIDATOR_MANIFEST_NAME} (or upstream wasm-tools >= 1.264.0)"
            )
        executable_digest = sha256_file(tool_path)
        _run_upstream_cm64_validator_probe(tool_path, timeout=timeout)
        if sha256_file(tool_path) != executable_digest:
            raise VerificationError("validator executable changed during identity verification")
        return {
            "executable_sha256": executable_digest,
            "manifest_sha256": "",
            "manifest_path": "",
            "version_info": output.removeprefix("wasm-tools ").strip(),
        }

    manifest_path = canonical_regular_file(
        candidate_manifest,
        "validator manifest",
    )
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"cannot read validator manifest: {error}") from error
    if not isinstance(manifest, dict):
        raise VerificationError("validator manifest must be a JSON object")

    expected_keys = {"schema", "key", "inputs", "executable_sha256", "version_output"}
    if set(manifest) != expected_keys:
        raise VerificationError("validator manifest has unexpected or missing fields")
    if manifest.get("schema") != VALIDATOR_MANIFEST_SCHEMA:
        raise VerificationError("validator manifest schema is not accepted")

    inputs = manifest.get("inputs")
    if not isinstance(inputs, dict) or set(inputs) != {
        "preparer_sha256",
        "source",
        "patch",
        "toolchain",
        "version_info",
    }:
        raise VerificationError("validator manifest inputs are incomplete")
    if inputs.get("preparer_sha256") != VALIDATOR_PREPARER_SHA256:
        raise VerificationError("validator preparer digest is not the reviewed identity")
    if inputs.get("source") != VALIDATOR_SOURCE:
        raise VerificationError("validator source identity is not exact")
    if inputs.get("patch") != VALIDATOR_PATCH:
        raise VerificationError("validator patch identity is not exact")
    if inputs.get("version_info") != VALIDATOR_VERSION_INFO:
        raise VerificationError("validator version marker is not exact")

    toolchain = inputs.get("toolchain")
    if (
        not isinstance(toolchain, dict)
        or set(toolchain) != {"cargo", "rustc", "host"}
        or any(not isinstance(value, str) or not value for value in toolchain.values())
    ):
        raise VerificationError("validator toolchain identity is incomplete")

    key = validator_content_key(inputs)
    if manifest.get("key") != key:
        raise VerificationError("validator content key does not match its exact inputs")

    executable_digest = sha256_file(tool_path)
    if manifest.get("executable_sha256") != executable_digest:
        raise VerificationError("validator executable digest does not match its manifest")
    if manifest.get("version_output") != VALIDATOR_VERSION_OUTPUT:
        raise VerificationError("validator manifest version output is not exact")

    output = run_tool(str(tool_path), ["--version"], timeout=timeout).strip()
    if output != VALIDATOR_VERSION_OUTPUT:
        raise VerificationError(
            f"wrong wasm-tools identity: expected {VALIDATOR_VERSION_OUTPUT}, "
            f"got {output or '<empty>'}"
        )
    if sha256_file(tool_path) != executable_digest:
        raise VerificationError("validator executable changed during identity verification")
    if manifest_path.read_bytes() != manifest_bytes:
        raise VerificationError("validator manifest changed during identity verification")

    return {
        "executable_sha256": executable_digest,
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "manifest_path": str(manifest_path),
        "version_info": VALIDATOR_VERSION_INFO,
    }


def check_tool_min_version(tool: str, *, timeout: float) -> str:
    """Verify stock wasm-tools version is >= 1.263.0 (used for text WIT parsing only)."""
    output = run_tool(tool, ["--version"], timeout=timeout).strip()
    match = re.search(r"wasm-tools\s+(\d+)\.(\d+)\.(\d+)", output)
    if match is None:
        raise VerificationError(f"unrecognized wasm-tools --version output: {output!r}")
    parsed = tuple(int(part) for part in match.groups())
    if parsed < MIN_WASM_TOOLS_VERSION:
        raise VerificationError(
            f"wasm-tools {parsed[0]}.{parsed[1]}.{parsed[2]} is below minimum "
            f"{PINNED_WASM_TOOLS_VERSION}"
        )
    return output


def assert_validator_unchanged(tool: str, identity: Mapping[str, str]) -> None:
    if sha256_file(Path(tool)) != identity["executable_sha256"]:
        raise VerificationError("validator executable changed during verification")
    manifest_raw = identity["manifest_path"]
    if manifest_raw:
        manifest_path = Path(manifest_raw)
        if sha256_file(manifest_path) != identity["manifest_sha256"]:
            raise VerificationError("validator manifest changed during verification")


# ---------------------------------------------------------------------------
# Direct WebAssembly Component & Core Module Binary Parser
# ---------------------------------------------------------------------------


class BinaryReader:
    """Bounded decoder for WebAssembly component and core-module binary sections."""

    def __init__(self, data: bytes, *, start: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = start
        self.end = len(data) if end is None else end
        if not (0 <= self.pos <= self.end <= len(data)):
            raise VerificationError("invalid binary range")

    def remaining(self) -> int:
        return self.end - self.pos

    def read_u8(self) -> int:
        if self.pos >= self.end:
            raise VerificationError("truncated WebAssembly binary")
        value = self.data[self.pos]
        self.pos += 1
        return value

    def read_bytes(self, size: int) -> bytes:
        if size < 0 or self.pos + size > self.end:
            raise VerificationError("truncated WebAssembly binary")
        value = self.data[self.pos : self.pos + size]
        self.pos += size
        return value

    def read_uleb(self, bits: int = 32) -> int:
        value = 0
        shift = 0
        max_bytes = (bits + 6) // 7
        for _ in range(max_bytes):
            byte = self.read_u8()
            value |= (byte & 0x7F) << shift
            if byte & 0x80 == 0:
                if value >= 1 << bits:
                    raise VerificationError("WebAssembly unsigned LEB exceeds its width")
                return value
            shift += 7
        raise VerificationError("invalid WebAssembly unsigned LEB")

    def read_sleb(self, bits: int = 33) -> int:
        value = 0
        shift = 0
        max_bytes = (bits + 6) // 7
        for _ in range(max_bytes):
            byte = self.read_u8()
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte & 0x80 == 0:
                if shift < bits and byte & 0x40:
                    value |= -(1 << shift)
                return value
        raise VerificationError("invalid WebAssembly signed LEB")

    def read_name(self) -> str:
        size = self.read_uleb(32)
        try:
            return self.read_bytes(size).decode("utf-8")
        except UnicodeDecodeError as error:
            raise VerificationError("invalid UTF-8 WebAssembly name") from error


def read_limits(reader: BinaryReader, *, memory: bool) -> tuple[int, int, int | None, int]:
    flags = reader.read_uleb(32)
    allowed = 0x0F if memory else 0x07
    if flags & ~allowed:
        raise VerificationError(f"unsupported core {'memory' if memory else 'table'} flags")
    width = 64 if flags & 0x04 else 32
    minimum = reader.read_uleb(width)
    maximum = reader.read_uleb(width) if flags & 0x01 else None
    if maximum is not None and maximum < minimum:
        raise VerificationError("core maximum is smaller than minimum")
    page_log2 = reader.read_uleb(32) if memory and flags & 0x08 else 16
    if memory:
        if page_log2 not in (0, 16):
            raise VerificationError("unsupported memory page size")
        if flags & 0x02 and maximum is None:
            raise VerificationError("shared memory requires a maximum")
        if (minimum if maximum is None else maximum) > 1 << (width - page_log2):
            raise VerificationError("memory limits exceed address width")
    return flags, minimum, maximum, 1 << page_log2


def _memory_record(
    section: BinaryReader, start: int, *, imported: bool, label: str
) -> CoreMemoryRecord:
    flags, minimum, maximum, page_bytes = read_limits(section, memory=True)
    return CoreMemoryRecord(
        is_memory64=bool(flags & 4),
        imported=imported,
        flags=flags,
        source_label=label,
        module_start=start,
        initial_pages=minimum,
        max_pages=maximum,
        page_bytes=page_bytes,
    )


def read_reference_type(reader: BinaryReader) -> None:
    value = reader.read_u8()
    if value in (0x70, 0x6F):  # funcref, externref
        return
    if value in (0x63, 0x64) or (0x65 <= value <= 0x6E) or (0x71 <= value <= 0x73):
        raise VerificationError(
            f"WasmGC/typed reference type 0x{value:02x} is unconditionally forbidden"
        )
    raise VerificationError(f"unsupported core reference type 0x{value:02x}")


def read_value_type(reader: BinaryReader, *, allow_v128: bool = False) -> None:
    value = reader.read_u8()
    if value in (0x7F, 0x7E, 0x7D, 0x7C, 0x70, 0x6F):
        return
    if value == 0x7B:  # v128
        if not allow_v128:
            raise VerificationError(
                "fixed-width v128 value type requires --allow-scientific-v128 "
                'AND manifest isa_extensions=["simd128"]'
            )
        return
    if value in (0x78, 0x77):  # i8, i16 packed GC storage types
        raise VerificationError(
            f"WasmGC packed value type 0x{value:02x} is unconditionally forbidden"
        )
    if value in (0x63, 0x64) or (0x65 <= value <= 0x6E) or (0x71 <= value <= 0x73):
        raise VerificationError(
            f"WasmGC/typed reference type 0x{value:02x} is unconditionally forbidden"
        )
    raise VerificationError(f"unsupported core value type 0x{value:02x}")


def read_block_type(reader: BinaryReader, *, allow_v128: bool) -> None:
    first = reader.data[reader.pos] if reader.pos < reader.end else None
    if first is None:
        raise VerificationError("truncated WebAssembly blocktype")
    if first == 0x40:  # empty
        reader.read_u8()
        return
    if first in (0x7F, 0x7E, 0x7D, 0x7C, 0x7B, 0x7A, 0x79, 0x78, 0x77, 0x70, 0x6F):
        read_value_type(reader, allow_v128=allow_v128)
        return
    if first in (0x63, 0x64) or (0x65 <= first <= 0x6E) or (0x71 <= first <= 0x73):
        read_value_type(reader, allow_v128=allow_v128)
        return
    type_idx = reader.read_sleb(33)
    if type_idx < 0:
        raise VerificationError(f"unsupported core blocktype {type_idx}")


def skip_memarg(reader: BinaryReader) -> None:
    flags = reader.read_uleb(32)
    if flags & 0x40:
        reader.read_uleb(32)  # multi-memory memidx
    reader.read_uleb(64)  # offset (supports memory64)


def scan_wasm_expr(reader: BinaryReader, *, allow_v128: bool) -> None:
    """Walk a structured core WebAssembly expression enforcing Parru ISA gates."""
    depth = 1
    while depth > 0:
        op = reader.read_u8()
        if op in (0x00, 0x01, 0x05, 0x0F, 0x1A, 0x1B, 0xD1):
            continue
        if op == 0x0B:  # end
            depth -= 1
            continue
        if op in (0x02, 0x03, 0x04):  # block, loop, if
            read_block_type(reader, allow_v128=allow_v128)
            depth += 1
            continue
        if op in (0x06, 0x07, 0x08, 0x09, 0x0A, 0x18, 0x19, 0x1F):
            raise VerificationError(
                f"Wasm exceptions opcode 0x{op:02x} is unconditionally forbidden"
            )
        if op in (0x0C, 0x0D, 0x10, 0x12, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0xD2):
            reader.read_uleb(32)
            continue
        if op == 0x0E:  # br_table
            count = reader.read_uleb(32)
            for _ in range(count + 1):
                reader.read_uleb(32)
            continue
        if op in (0x11, 0x13):  # call_indirect, return_call_indirect
            reader.read_uleb(32)
            reader.read_uleb(32)
            continue
        if op in (0x14, 0x15, 0xD3, 0xD4, 0xD5, 0xD6):
            raise VerificationError(
                f"WasmGC/typed-ref opcode 0x{op:02x} is unconditionally forbidden"
            )
        if op == 0x1C:  # select t*
            count = reader.read_uleb(32)
            for _ in range(count):
                read_value_type(reader, allow_v128=allow_v128)
            continue
        if 0x28 <= op <= 0x3E:  # scalar load/store
            skip_memarg(reader)
            continue
        if op in (0x3F, 0x40):  # memory.size, memory.grow
            reader.read_uleb(32)
            continue
        if op == 0x41:  # i32.const
            reader.read_sleb(32)
            continue
        if op == 0x42:  # i64.const
            reader.read_sleb(64)
            continue
        if op == 0x43:  # f32.const
            reader.read_bytes(4)
            continue
        if op == 0x44:  # f64.const
            reader.read_bytes(8)
            continue
        if 0x45 <= op <= 0xC4:  # numeric/conversion ops
            continue
        if op == 0xD0:  # ref.null
            read_reference_type(reader)
            continue
        if op == 0xFB:
            raise VerificationError("WasmGC opcode prefix 0xFB is unconditionally forbidden")
        if op == 0xFC:
            sub = reader.read_uleb(32)
            if 0 <= sub <= 7:
                continue
            if sub in (8, 10, 12, 14):  # memory/table init/copy
                reader.read_uleb(32)
                reader.read_uleb(32)
                continue
            if sub in (9, 11, 13, 15, 16, 17):  # drop/fill/grow/size
                reader.read_uleb(32)
                continue
            if sub in (19, 20, 21, 22):  # Wasm 3.0 wide-arithmetic (add128/sub128/mul_wide_s/u)
                continue
            raise VerificationError(f"unsupported 0xFC sub-opcode {sub}")
        if op == 0xFD:
            sub = reader.read_uleb(32)
            if sub >= 0x100:
                raise VerificationError(
                    f"relaxed-simd opcode 0xFD 0x{sub:x} is unconditionally forbidden"
                )
            if not allow_v128:
                raise VerificationError(
                    f"fixed-width v128 opcode 0xFD 0x{sub:x} requires --allow-scientific-v128 "
                    'AND manifest isa_extensions=["simd128"]'
                )
            if 0x00 <= sub <= 0x0B or sub in (0x5C, 0x5D):
                skip_memarg(reader)
            elif sub in (0x0C, 0x0D):
                reader.read_bytes(16)
            elif 0x15 <= sub <= 0x22:
                reader.read_u8()
            elif 0x54 <= sub <= 0x5B:
                skip_memarg(reader)
                reader.read_u8()
            continue
        if op == 0xFE:
            sub = reader.read_uleb(32)
            if sub == 0x03:  # atomic.fence
                reader.read_u8()
            else:
                skip_memarg(reader)
            continue
        raise VerificationError(f"unsupported core WebAssembly opcode 0x{op:02x}")


def inspect_core_module(
    data: bytes,
    start: int,
    end: int,
    *,
    allow_v128: bool = False,
) -> tuple[list[CoreMemoryRecord], list[CoreImportRecord]]:
    return _inspect_core_sections(data, start, end, allow_v128=allow_v128, declarations_only=False)


def core_memory_declarations(data: bytes) -> list[CoreMemoryRecord]:
    """Read header data for provenance only. Does not perform ISA admission."""
    return _inspect_core_sections(data, 0, len(data), allow_v128=True, declarations_only=True)[0]


def _inspect_core_sections(
    data: bytes, start: int, end: int, *, allow_v128: bool, declarations_only: bool
) -> tuple[list[CoreMemoryRecord], list[CoreImportRecord]]:
    if not (0 <= start < end <= len(data)):
        raise VerificationError("core module byte range is out of bounds")
    if data[start : start + len(CORE_MODULE_HEADER)] != CORE_MODULE_HEADER:
        raise VerificationError("nested core module does not start with a core module header")

    source_label = f"core-module[{start}:{end}]"
    reader = BinaryReader(data, start=start + len(CORE_MODULE_HEADER), end=end)
    memories: list[CoreMemoryRecord] = []
    imports: list[CoreImportRecord] = []

    while reader.remaining():
        section_id = reader.read_u8()
        payload_size = reader.read_uleb(32)
        payload_start = reader.pos
        payload_end = payload_start + payload_size
        if payload_end > reader.end:
            raise VerificationError("truncated core module section")
        if declarations_only and section_id not in (2, 5):
            reader.pos = payload_end
            continue
        section = BinaryReader(data, start=payload_start, end=payload_end)

        if section_id == 1:  # Type section
            count = section.read_uleb(32)
            for _ in range(count):
                form = section.read_u8()
                if form in (0x5F, 0x5E, 0x50, 0x4F, 0x4E):
                    raise VerificationError(
                        f"WasmGC type form 0x{form:02x} is unconditionally forbidden"
                    )
                if form != 0x60:
                    raise VerificationError(f"unsupported core type form 0x{form:02x}")
                param_count = section.read_uleb(32)
                for _ in range(param_count):
                    read_value_type(section, allow_v128=allow_v128)
                result_count = section.read_uleb(32)
                for _ in range(result_count):
                    read_value_type(section, allow_v128=allow_v128)
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core type section")
        elif section_id == 2:  # Import section
            count = section.read_uleb(32)
            for _ in range(count):
                mod_name = section.read_name()
                field_name = section.read_name()
                kind = section.read_u8()
                imports.append(CoreImportRecord(module=mod_name, field=field_name, kind=kind))
                if kind == 0x00:  # func
                    section.read_uleb(32)
                elif kind == 0x01:  # table
                    read_reference_type(section)
                    read_limits(section, memory=False)
                elif kind == 0x02:  # memory
                    memories.append(
                        _memory_record(
                            section,
                            start,
                            imported=True,
                            label=f"{source_label} import {mod_name}.{field_name}",
                        )
                    )
                elif kind == 0x03:  # global
                    read_value_type(section, allow_v128=allow_v128)
                    section.read_u8()
                elif kind == 0x04:  # tag
                    raise VerificationError(
                        f"Wasm exceptions tag import {mod_name}.{field_name} is forbidden"
                    )
                else:
                    raise VerificationError(f"unsupported core import kind 0x{kind:02x}")
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core import section")
        elif section_id == 4:  # Table section
            count = section.read_uleb(32)
            for _ in range(count):
                peek = section.data[section.pos] if section.pos < section.end else None
                if peek == 0x40:
                    section.read_u8()
                    marker = section.read_u8()
                    if marker != 0x00:
                        raise VerificationError(f"unsupported table init marker 0x{marker:02x}")
                    read_reference_type(section)
                    read_limits(section, memory=False)
                    scan_wasm_expr(section, allow_v128=allow_v128)
                else:
                    read_reference_type(section)
                    read_limits(section, memory=False)
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core table section")
        elif section_id == 5:  # Memory section
            count = section.read_uleb(32)
            memories.extend(
                _memory_record(
                    section,
                    start,
                    imported=False,
                    label=f"{source_label} memory[{idx}]",
                )
                for idx in range(count)
            )
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core memory section")
        elif section_id == 6:  # Global section
            count = section.read_uleb(32)
            for _ in range(count):
                read_value_type(section, allow_v128=allow_v128)
                section.read_u8()  # mutability
                scan_wasm_expr(section, allow_v128=allow_v128)
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core global section")
        elif section_id == 9:  # Element section
            count = section.read_uleb(32)
            for _ in range(count):
                flags = section.read_uleb(32)
                if flags > 7:
                    raise VerificationError(f"unsupported element segment flags {flags}")
                is_passive_or_declarative = bool(flags & 0x01)
                has_table_idx = (not is_passive_or_declarative) and bool(flags & 0x02)
                has_exprs = bool(flags & 0x04)
                if has_table_idx:
                    section.read_uleb(32)
                if not is_passive_or_declarative:
                    scan_wasm_expr(section, allow_v128=allow_v128)
                if flags & 0x03:
                    if has_exprs:
                        read_reference_type(section)
                    else:
                        elemkind = section.read_u8()
                        if elemkind != 0x00:
                            raise VerificationError(f"unsupported elemkind 0x{elemkind:02x}")
                elem_count = section.read_uleb(32)
                if has_exprs:
                    for _ in range(elem_count):
                        scan_wasm_expr(section, allow_v128=allow_v128)
                else:
                    for _ in range(elem_count):
                        section.read_uleb(32)
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core element section")
        elif section_id == 10:  # Code section
            count = section.read_uleb(32)
            for _ in range(count):
                body_size = section.read_uleb(32)
                body_start = section.pos
                body_end = body_start + body_size
                if body_end > section.end:
                    raise VerificationError("truncated core code body")
                body = BinaryReader(data, start=body_start, end=body_end)
                local_decl_count = body.read_uleb(32)
                for _ in range(local_decl_count):
                    body.read_uleb(32)
                    read_value_type(body, allow_v128=allow_v128)
                scan_wasm_expr(body, allow_v128=allow_v128)
                if body.remaining() != 0:
                    raise VerificationError("trailing bytes in core code body")
                section.pos = body_end
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core code section")
        elif section_id == 11:  # Data section
            count = section.read_uleb(32)
            for _ in range(count):
                mode = section.read_uleb(32)
                if mode == 0:
                    scan_wasm_expr(section, allow_v128=allow_v128)
                elif mode == 1:
                    pass
                elif mode == 2:
                    section.read_uleb(32)
                    scan_wasm_expr(section, allow_v128=allow_v128)
                else:
                    raise VerificationError(f"unsupported data segment mode {mode}")
                data_len = section.read_uleb(32)
                section.read_bytes(data_len)
            if section.remaining() != 0:
                raise VerificationError("trailing bytes in core data section")
        elif section_id == 13:  # Tag section (exceptions proposal)
            raise VerificationError("Wasm exceptions tag section is unconditionally forbidden")

        reader.pos = payload_end

    return memories, imports


def read_component_extern_name(reader: BinaryReader) -> str:
    """Decode a WebAssembly Component Model importname/exportname."""
    disc = reader.read_u8()
    if disc not in (0x00, 0x01):
        raise VerificationError(f"unsupported component extern name kind 0x{disc:02x}")
    return reader.read_name()


def read_component_externdesc(reader: BinaryReader) -> str:
    """Decode a WebAssembly Component Model externdesc and return its kind label."""
    kind = reader.read_u8()
    if kind == 0x00:
        core_sort = reader.read_u8()
        if core_sort != 0x11:
            raise VerificationError(f"unsupported core externdesc sort 0x{core_sort:02x}")
        reader.read_uleb(32)
        return "core-module"
    if kind == 0x01:
        reader.read_uleb(32)
        return "func"
    if kind == 0x02:
        reader.read_sleb(33)
        return "value"
    if kind == 0x03:
        bound = reader.read_u8()
        if bound == 0x00:
            reader.read_uleb(32)
        elif bound != 0x01:
            raise VerificationError(f"unsupported component type bound 0x{bound:02x}")
        return "type"
    if kind == 0x04:
        reader.read_uleb(32)
        return "component"
    if kind == 0x05:
        reader.read_uleb(32)
        return "instance"
    raise VerificationError(f"unsupported component externdesc kind 0x{kind:02x}")


def read_component_import_section(
    reader: BinaryReader,
    *,
    depth: int,
) -> list[ComponentExternRecord]:
    entries: list[ComponentExternRecord] = []
    count = reader.read_uleb(32)
    for _ in range(count):
        name = read_component_extern_name(reader)
        kind = read_component_externdesc(reader)
        entries.append(ComponentExternRecord(name=name, kind=kind, depth=depth))
    if reader.remaining() != 0:
        raise VerificationError("trailing bytes in component import section")
    return entries


def read_component_export_section(
    reader: BinaryReader,
    *,
    depth: int,
) -> list[ComponentExternRecord]:
    entries: list[ComponentExternRecord] = []
    count = reader.read_uleb(32)
    for _ in range(count):
        name = read_component_extern_name(reader)
        sort = reader.read_u8()
        if sort == 0x00:
            reader.read_u8()
            reader.read_uleb(32)
            kind = "core"
        elif sort == 0x01:
            reader.read_uleb(32)
            kind = "func"
        elif sort == 0x02:
            reader.read_uleb(32)
            kind = "value"
        elif sort == 0x03:
            reader.read_uleb(32)
            kind = "type"
        elif sort == 0x04:
            reader.read_uleb(32)
            kind = "component"
        elif sort == 0x05:
            reader.read_uleb(32)
            kind = "instance"
        else:
            raise VerificationError(f"unsupported component export sort 0x{sort:02x}")

        has_desc = reader.read_u8()
        if has_desc == 0x01:
            read_component_externdesc(reader)
        elif has_desc != 0x00:
            raise VerificationError(f"unsupported component export ascription 0x{has_desc:02x}")
        entries.append(ComponentExternRecord(name=name, kind=kind, depth=depth))
    if reader.remaining() != 0:
        raise VerificationError("trailing bytes in component export section")
    return entries


def scan_component_binary(
    data: bytes,
    *,
    allow_v128: bool = False,
) -> ComponentBinaryScan:
    """Recursively inspect a component binary for modules, memories, externs, and provenance."""
    return _scan_component_sections(data, allow_v128=allow_v128, declarations_only=False)


def component_declarations(data: bytes) -> ComponentBinaryScan:
    """Read bounded component headers, without claiming validation of executable code."""
    return _scan_component_sections(data, allow_v128=True, declarations_only=True)


def _scan_component_sections(
    data: bytes, *, allow_v128: bool, declarations_only: bool
) -> ComponentBinaryScan:
    if data.startswith(CORE_MODULE_HEADER):
        raise VerificationError(
            "core-module fallback is forbidden; input must be a binary WebAssembly component"
        )
    if not data.startswith(COMPONENT_HEADER):
        raise VerificationError("input is not a binary WebAssembly component")

    module_ranges: list[tuple[int, int]] = []
    memories: list[CoreMemoryRecord] = []
    core_imports: list[CoreImportRecord] = []
    component_imports: list[ComponentExternRecord] = []
    component_exports: list[ComponentExternRecord] = []
    provenance_payloads: list[bytes] = []

    def walk(start: int, end: int, depth: int) -> None:
        if depth > MAX_NESTED_COMPONENT_DEPTH:
            raise VerificationError(
                f"nested component depth exceeds safety limit ({MAX_NESTED_COMPONENT_DEPTH})"
            )
        if data[start : start + len(COMPONENT_HEADER)] != COMPONENT_HEADER:
            raise VerificationError("nested component has invalid binary header")
        reader = BinaryReader(data, start=start + len(COMPONENT_HEADER), end=end)
        while reader.remaining():
            section_id = reader.read_u8()
            payload_size = reader.read_uleb(32)
            payload_start = reader.pos
            payload_end = payload_start + payload_size
            if payload_end > reader.end:
                raise VerificationError("truncated WebAssembly component section")
            if section_id == 0:
                custom = BinaryReader(data, start=payload_start, end=payload_end)
                name = custom.read_name()
                if depth == 0 and name == PROVENANCE_SECTION_NAME:
                    provenance_payloads.append(custom.read_bytes(custom.remaining()))
            elif section_id == 1:
                module_ranges.append((payload_start, payload_end))
                mod_memories, mod_imports = _inspect_core_sections(
                    data,
                    payload_start,
                    payload_end,
                    allow_v128=allow_v128,
                    declarations_only=declarations_only,
                )
                memories.extend(mod_memories)
                core_imports.extend(mod_imports)
            elif section_id == 4:
                walk(payload_start, payload_end, depth + 1)
            elif section_id == 10:
                imp_reader = BinaryReader(data, start=payload_start, end=payload_end)
                component_imports.extend(read_component_import_section(imp_reader, depth=depth))
            elif section_id == 11:
                exp_reader = BinaryReader(data, start=payload_start, end=payload_end)
                component_exports.extend(read_component_export_section(exp_reader, depth=depth))
            reader.pos = payload_end

    walk(0, len(data), 0)
    return ComponentBinaryScan(
        core_module_ranges=tuple(sorted(set(module_ranges))),
        memories=tuple(memories),
        core_imports=tuple(core_imports),
        component_imports=tuple(component_imports),
        component_exports=tuple(component_exports),
        provenance_payloads=tuple(provenance_payloads),
    )


def enforce_binary_component_externs(
    scan: ComponentBinaryScan,
    *,
    contract: WorldContract,
    enforce_complete_top_level: bool,
) -> tuple[list[str], list[str]]:
    """Enforce component import/export policy directly on binary component sections 10 & 11."""
    allowed_nested_imports = contract.allowed_nested_imports
    top_imports: list[str] = []
    top_exports: list[str] = []

    for entry in scan.component_imports:
        if entry.depth == 0:
            if entry.kind != "instance":
                raise VerificationError(
                    f"unresolved non-interface component import in binary ({entry.kind}): "
                    f"{entry.name!r}"
                )
            top_imports.append(entry.name)
            continue

        reject_forbidden_raw_markers(entry.name.encode("utf-8"))
        if entry.name.lower().startswith("wasi:") and (
            not contract.allow_wasi_packages or entry.name not in ALLOWED_WASI_INTERFACES
        ):
            raise VerificationError(
                f"forbidden nested WASI import for {contract.canonical_name}: {entry.name!r}"
            )
        if ":" in entry.name and entry.name not in allowed_nested_imports:
            raise VerificationError(
                f"disallowed nested component import for {contract.canonical_name}: {entry.name!r}"
            )
        if entry.kind == "instance":
            if entry.name not in allowed_nested_imports:
                raise VerificationError(
                    f"disallowed nested component import for {contract.canonical_name}: "
                    f"{entry.name!r}"
                )
        elif entry.kind not in {"func", "type", "core-module"}:
            # Real `wit-component` / `wasm-component-ld` binaries emit depth-1 export-shim
            # subcomponents with unqualified internal `func`/`type`/`core-module` wiring imports
            # satisfied by the outer component's `instantiate` section. Reject other kinds.
            raise VerificationError(
                f"unresolved non-interface nested component import ({entry.kind}): {entry.name!r}"
            )

    for entry in scan.component_exports:
        if entry.depth == 0:
            if contract.required_exports and entry.kind != "instance":
                raise VerificationError(
                    f"unresolved non-interface component export in binary ({entry.kind}): "
                    f"{entry.name!r}"
                )
            top_exports.append(entry.name)
        else:
            reject_forbidden_raw_markers(entry.name.encode("utf-8"))
            if contract.canonical_name == BUNDLE_LOADER_INTERFACE and entry.name.lower().startswith(
                RESERVED_BUNDLE_EXPORTS
            ):
                raise VerificationError(f"forbidden exports in nested bundle: {entry.name!r}")
            if entry.name.lower().startswith("wasi:"):
                raise VerificationError(
                    f"forbidden nested WASI export for {contract.canonical_name}: {entry.name!r}"
                )

    if enforce_complete_top_level:
        check_interface_allowlist(
            top_imports,
            top_exports,
            contract=contract,
            exact_world=False,
        )
    else:
        for name in top_imports:
            reject_forbidden_raw_markers(name.encode("utf-8"))
            if name.lower().startswith("wasi:") and (
                not contract.allow_wasi_packages or name not in ALLOWED_WASI_INTERFACES
            ):
                raise VerificationError(
                    f"forbidden WASI import rejected for {contract.canonical_name}: {name!r}"
                )
            if name not in contract.allowed_imports:
                raise VerificationError(
                    f"unsupported component import in binary for {contract.canonical_name}: "
                    f"{name!r}"
                )
        for name in top_exports:
            reject_forbidden_raw_markers(name.encode("utf-8"))
            if contract.required_exports and name not in contract.required_exports:
                raise VerificationError(
                    f"unexpected component export in binary for {contract.canonical_name}: {name!r}"
                )
            if not contract.required_exports and name.lower().startswith(RESERVED_BUNDLE_EXPORTS):
                raise VerificationError(
                    f"forbidden component export in binary for {contract.canonical_name}: {name!r}"
                )

    return sorted(top_imports), sorted(top_exports)


def enforce_memory64_records(
    memories: Iterable[CoreMemoryRecord],
    *,
    core_module_count: int,
) -> tuple[int, int]:
    """Fail closed unless every core memory is memory64 and at least one exists."""
    if core_module_count <= 0:
        raise VerificationError("component contains no nested core modules")
    memory_list = list(memories)
    if not memory_list:
        raise VerificationError("nested core modules contain no core memories")

    mem64_count = sum(1 for item in memory_list if item.is_memory64)
    mem32_defined = [item for item in memory_list if not item.is_memory64 and not item.imported]
    mem32_imported = [item for item in memory_list if not item.is_memory64 and item.imported]
    mem32_total = len(mem32_defined) + len(mem32_imported)

    if mem32_total > 0:
        if mem64_count > 0:
            raise VerificationError(
                f"mixed memory widths rejected ({mem64_count} memory64, "
                f"{mem32_total} memory32); every core memory must be memory64"
            )
        if mem32_imported and not mem32_defined:
            raise VerificationError(
                f"imported 32-bit core memory (memory32) rejected ({len(mem32_imported)} found); "
                "every core memory must be memory64"
            )
        raise VerificationError(
            f"32-bit core memory (memory32) rejected ({mem32_total} found); "
            "every core memory must be memory64"
        )
    return core_module_count, mem64_count


ANY_WASI_REFERENCE_BYTES_RE = re.compile(
    rb"wasi:[a-z0-9_.-]+(?:/[a-z0-9_.-]+)?(?:@[0-9a-zA-Z._+-]+)?",
    re.IGNORECASE,
)


def reject_forbidden_raw_markers(data: bytes) -> None:
    """Reject Preview 1/2 adapters, wrong WASI versions, and non-allowlisted WASI tokens."""
    lowered = data.lower()
    for marker in FORBIDDEN_BINARY_MARKERS:
        if marker in lowered:
            raise VerificationError(
                f"forbidden Preview 1/2 or adapter marker present: {marker.decode('ascii')}"
            )
    version_match = FORBIDDEN_WASI_VERSION_BYTES_RE.search(lowered)
    if version_match is not None:
        raise VerificationError(
            "forbidden WASI version present (only non-POSIX WASI @0.3.3 is allowed): "
            + version_match.group(0).decode("ascii", errors="replace")
        )
    namespace_match = FORBIDDEN_WASI_NAMESPACE_BYTES_RE.search(lowered)
    if namespace_match is not None:
        raise VerificationError(
            "forbidden POSIX WASI namespace present: "
            + namespace_match.group(0).decode("ascii", errors="replace")
        )
    allowed_wasi_tokens = ALLOWED_WASI_INTERFACES | ALLOWED_WASI_PACKAGES
    for match in ANY_WASI_REFERENCE_BYTES_RE.finditer(lowered):
        token_text = match.group(0).decode("ascii", errors="replace")
        if token_text not in allowed_wasi_tokens:
            raise VerificationError(
                f"forbidden or non-allowlisted WASI reference present: {token_text}"
            )


def reject_forbidden_core_imports(
    core_imports: Iterable[CoreImportRecord],
    *,
    contract: WorldContract,
) -> None:
    """Reject Preview 1/2, POSIX WASI, and disallowed core imports inside nested modules."""
    for entry in core_imports:
        raw = f"{entry.module}/{entry.field}".encode()
        reject_forbidden_raw_markers(raw)
        lowered_mod = entry.module.lower()
        if lowered_mod == _CLOCK and entry.field == "now-unix-ns":
            raise VerificationError("forbidden system-clock core import now-unix-ns")
        if lowered_mod.startswith("wasi:"):
            if not contract.allow_wasi_packages:
                raise VerificationError(
                    f"{contract.canonical_name} forbids any WASI core import: {entry.module!r}"
                )
            if lowered_mod not in ALLOWED_WASI_INTERFACES:
                raise VerificationError(
                    f"non-allowlisted WASI core import rejected: {entry.module!r}"
                )
        elif lowered_mod.startswith("parru:") and lowered_mod not in contract.allowed_imports:
            raise VerificationError(
                f"disallowed Parru core import for {contract.canonical_name}: {entry.module!r}"
            )


def collect_metadata_module_ranges(metadata: Any) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []

    def visit(value: Any) -> None:
        if isinstance(value, dict):
            module = value.get("module")
            if isinstance(module, dict):
                module_metadata = module.get("metadata", module)
                module_range = module_metadata.get("range")
                if not isinstance(module_range, dict):
                    raise VerificationError("core module metadata has no byte range")
                start = module_range.get("start")
                end = module_range.get("end")
                if not is_strict_int(start) or not is_strict_int(end):
                    raise VerificationError("core module metadata range is invalid")
                ranges.append((start, end))
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(metadata)
    unique = sorted(set(ranges))
    if not unique:
        raise VerificationError("wasm-tools metadata reported no nested core modules")
    return unique


def validate_component_provenance(
    decoded: Any,
    *,
    expected_world: str,
) -> dict[str, Any]:
    """Validate an embedded `parru.provenance.v1` JSON assertion."""
    if not isinstance(decoded, dict):
        raise VerificationError("provenance section must be a JSON object")
    expected_keys = {
        "schema",
        "world",
        "target",
        "memory_abi",
        "wasi_policy",
        "source_commit",
        "verification",
    }
    if set(decoded) != expected_keys:
        missing = sorted(expected_keys - set(decoded))
        extra = sorted(set(decoded) - expected_keys)
        raise VerificationError(
            f"provenance fields invalid (missing={missing}, unexpected={extra})"
        )
    if decoded["schema"] != PROVENANCE_SCHEMA:
        raise VerificationError(
            f"provenance schema mismatch: expected {PROVENANCE_SCHEMA!r}, got {decoded['schema']!r}"
        )
    if decoded["world"] != expected_world:
        raise VerificationError(
            f"provenance world mismatch: expected {expected_world!r}, got {decoded['world']!r}"
        )
    if decoded["target"] != "wasm64-parru":
        raise VerificationError(
            f"provenance target must be 'wasm64-parru', got {decoded['target']!r}"
        )
    if decoded["memory_abi"] != "memory64":
        raise VerificationError(
            f"provenance memory_abi must be 'memory64', got {decoded['memory_abi']!r}"
        )
    expected_policy = EXPECTED_WASI_POLICY_BY_WORLD[expected_world]
    if decoded["wasi_policy"] != expected_policy:
        raise VerificationError(
            f"provenance wasi_policy mismatch for {expected_world}: "
            f"expected {expected_policy!r}, got {decoded['wasi_policy']!r}"
        )
    source_commit = decoded["source_commit"]
    if not isinstance(source_commit, str) or not COMMIT_HEX_RE.fullmatch(source_commit):
        raise VerificationError(
            "provenance source_commit must be a 40- or 64-char lowercase hex digest"
        )
    verification = decoded["verification"]
    if not isinstance(verification, dict) or set(verification) != {"wasm_tools_version"}:
        raise VerificationError(
            "provenance verification block must contain only wasm_tools_version"
        )
    wt_ver = verification["wasm_tools_version"]
    if not isinstance(wt_ver, str):
        raise VerificationError("provenance wasm_tools_version must be a string")
    match = SEMVER_RE.match(wt_ver)
    if match is None:
        raise VerificationError(f"provenance wasm_tools_version is not valid semver: {wt_ver!r}")
    parsed = (int(match.group("major")), int(match.group("minor")), int(match.group("patch")))
    if parsed < MIN_WASM_TOOLS_VERSION:
        raise VerificationError(
            f"provenance wasm_tools_version {wt_ver!r} is below minimum {PINNED_WASM_TOOLS_VERSION}"
        )
    return decoded


def decode_embedded_provenance(
    payloads: tuple[bytes, ...],
    *,
    expected_world: str,
) -> dict[str, Any]:
    if len(payloads) != 1:
        raise VerificationError(
            f"expected exactly one {PROVENANCE_SECTION_NAME!r} custom section, "
            f"found {len(payloads)}"
        )
    try:
        decoded = json.loads(payloads[0].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError("provenance section is not valid UTF-8 JSON") from error
    return validate_component_provenance(decoded, expected_world=expected_world)


# ---------------------------------------------------------------------------
# Unified WIT Graph Verification (`wasm-tools component wit --json` & Hermetic)
# ---------------------------------------------------------------------------


def format_interface_name(document: Mapping[str, Any], interface_id: int) -> tuple[str, str]:
    """Return `(canonical_interface_name, canonical_package_name)` for an interface ID."""
    try:
        if not is_strict_int(interface_id) or interface_id < 0:
            raise VerificationError("invalid WIT interface id")
        interface = document["interfaces"][interface_id]
        interface_name = interface["name"]
        package_id = interface["package"]
        if not is_strict_int(package_id) or package_id < 0:
            raise VerificationError("invalid WIT package id")
        package_name = document["packages"][package_id]["name"]
    except (KeyError, IndexError, TypeError) as error:
        raise VerificationError("unexpected WIT JSON interface graph") from error

    if not isinstance(package_name, str):
        raise VerificationError("WIT JSON interface or package name is not a string")
    if interface_name is None and package_name == "root:component":
        return f"root:component/inline-{interface_id}", package_name
    if not isinstance(interface_name, str):
        raise VerificationError("WIT JSON interface or package name is not a string")

    match = re.fullmatch(
        r"(?P<namespace>[a-z0-9_.-]+):(?P<package>[a-z0-9_.-]+)@(?P<version>[^/]+)",
        package_name,
    )
    if match is None:
        return f"{package_name}/{interface_name}", package_name
    canonical = (
        f"{match.group('namespace')}:{match.group('package')}/{interface_name}"
        f"@{match.group('version')}"
    )
    return canonical, package_name


def validate_package_inventory(
    document: Mapping[str, Any],
    *,
    allow_wasi_packages: bool,
    standalone_world: str | None,
) -> list[str]:
    """Validate every package present in a WIT JSON graph fail-closed."""
    packages = document.get("packages")
    if not isinstance(packages, list):
        raise VerificationError("WIT JSON packages collection is missing or invalid")

    package_names: list[str] = []
    for package in packages:
        if not isinstance(package, dict):
            raise VerificationError("unexpected package entry in WIT JSON")
        package_name = package.get("name")
        if not isinstance(package_name, str) or not package_name:
            raise VerificationError("WIT JSON package lacks a valid name")
        package_names.append(package_name)

        if package_name == "root:component":
            continue

        lowered = package_name.lower()
        if lowered.startswith("wasi:"):
            if not allow_wasi_packages:
                raise VerificationError(
                    f"WASI package {package_name!r} is forbidden in zero-WASI world "
                    f"{standalone_world or '<isolated>'}"
                )
            match = WASI_PACKAGE_RE.fullmatch(package_name)
            if match is None:
                raise VerificationError(
                    f"WASI package lacks an exact semantic version: {package_name!r}"
                )
            pkg = match.group("package").lower()
            version = match.group("version")
            if pkg in FORBIDDEN_WASI_NAMESPACES:
                raise VerificationError(f"forbidden POSIX WASI package rejected: {package_name!r}")
            if version != EXPECTED_WASI_VERSION:
                raise VerificationError(
                    f"WASI package is not @{EXPECTED_WASI_VERSION}: {package_name!r}"
                )
            if package_name not in ALLOWED_WASI_PACKAGES:
                raise VerificationError(f"non-allowlisted WASI package rejected: {package_name!r}")
            continue

        if lowered.startswith("parru:"):
            match = PARRU_PACKAGE_RE.fullmatch(package_name)
            if match is None:
                raise VerificationError(
                    f"Parru package lacks an exact semantic version: {package_name!r}"
                )
            if match.group("version") != EXPECTED_PARRU_VERSION:
                raise VerificationError(
                    f"Parru package is not @{EXPECTED_PARRU_VERSION}: {package_name!r}"
                )
            if package_name not in ALLOWED_PARRU_PACKAGES:
                raise VerificationError(f"unsupported Parru package rejected: {package_name!r}")
            if (
                standalone_world in (USER_WORLD, DIAGNOSTIC_USER)
                and package_name not in USER_WORLD_ALLOWED_PACKAGES
            ):
                raise VerificationError(
                    "user-world component must not contain host capability package "
                    f"{package_name!r}"
                )
            if standalone_world == BUNDLE_LOADER_INTERFACE and package_name != "parru:l4@0.3.0":
                raise VerificationError(
                    f"dynamic bundle component must not contain host package {package_name!r}"
                )
            continue

        raise VerificationError(f"unsupported foreign WIT package rejected: {package_name!r}")

    interfaces = document.get("interfaces")
    if isinstance(interfaces, list):
        for iid, iface in enumerate(interfaces):
            if not isinstance(iface, dict):
                continue
            canonical_iface, pkg_name = format_interface_name(document, iid)
            if (
                pkg_name.lower().startswith("wasi:")
                and canonical_iface not in ALLOWED_WASI_INTERFACES
            ):
                raise VerificationError(
                    f"non-allowlisted WASI interface present in WIT graph: {canonical_iface!r}"
                )

    return package_names


def resolve_world_entries(
    document: Mapping[str, Any],
    entries: Any,
    direction: str,
) -> list[tuple[str, int]]:
    if not isinstance(entries, dict):
        raise VerificationError(f"WIT world {direction}s must be an object")
    resolved: list[tuple[str, int]] = []
    for external_name, value in entries.items():
        if not isinstance(value, dict):
            raise VerificationError(f"unexpected {direction} entry {external_name!r} in WIT JSON")
        interface_ref = value.get("interface")
        if interface_ref is None:
            raise VerificationError(f"unresolved non-interface {direction}: {external_name!r}")
        if not isinstance(interface_ref, dict) or not is_strict_int(interface_ref.get("id")):
            raise VerificationError(f"invalid interface reference in {direction} {external_name!r}")
        interface_id = interface_ref["id"]
        canonical, _ = format_interface_name(document, interface_id)
        resolved.append((canonical, interface_id))
    return resolved


def collect_type_ids_from_type_expr(expr: Any, out: set[int]) -> None:
    """Extract all `TypeId` integers referenced by a WIT JSON type expression."""
    if is_strict_int(expr):
        out.add(expr)
        return
    if not isinstance(expr, dict):
        return
    for key in (
        "type",
        "list",
        "option",
        "stream",
        "future",
        "own",
        "borrow",
        "ok",
        "err",
        "anon",
    ):
        if key in expr:
            collect_type_ids_from_type_expr(expr[key], out)
    if "result" in expr:
        collect_type_ids_from_type_expr(expr["result"], out)
    if "handle" in expr and isinstance(expr["handle"], dict):
        collect_type_ids_from_type_expr(expr["handle"], out)
    for fixed_key in ("fixed-length-list", "fixed-size-list"):
        if fixed_key in expr:
            fixed_val = expr[fixed_key]
            if isinstance(fixed_val, list) and fixed_val:
                collect_type_ids_from_type_expr(fixed_val[0], out)
            elif isinstance(fixed_val, dict):
                collect_type_ids_from_type_expr(fixed_val.get("type"), out)
    if "map" in expr:
        map_val = expr["map"]
        if isinstance(map_val, list):
            for item in map_val:
                collect_type_ids_from_type_expr(item, out)
        elif isinstance(map_val, dict):
            collect_type_ids_from_type_expr(map_val.get("key"), out)
            collect_type_ids_from_type_expr(map_val.get("value"), out)
    if "named" in expr and isinstance(expr["named"], list):
        for item in expr["named"]:
            if isinstance(item, dict):
                collect_type_ids_from_type_expr(item.get("type"), out)
    if "tuple" in expr and isinstance(expr["tuple"], dict):
        tuple_types = expr["tuple"].get("types")
        if isinstance(tuple_types, list):
            for item in tuple_types:
                collect_type_ids_from_type_expr(item, out)
    if "record" in expr and isinstance(expr["record"], dict):
        fields = expr["record"].get("fields")
        if isinstance(fields, list):
            for field in fields:
                if isinstance(field, dict):
                    collect_type_ids_from_type_expr(field.get("type"), out)
    if "variant" in expr and isinstance(expr["variant"], dict):
        cases = expr["variant"].get("cases")
        if isinstance(cases, list):
            for case in cases:
                if isinstance(case, dict):
                    collect_type_ids_from_type_expr(case.get("type"), out)


def verify_user_world_transitive_isolation(
    document: Mapping[str, Any],
    seed_interface_ids: Iterable[int],
) -> None:
    """Prove `user-world` has zero transitive type/interface references to WASI or Host caps."""
    interfaces = document.get("interfaces")
    types = document.get("types", [])
    if not isinstance(interfaces, list) or not isinstance(types, list):
        raise VerificationError("WIT JSON interfaces/types collections are invalid")

    pending_type_ids: set[int] = set()
    visited_type_ids: set[int] = set()
    visited_interfaces: set[int] = set()

    def inspect_interface(interface_id: int) -> None:
        if interface_id in visited_interfaces:
            return
        visited_interfaces.add(interface_id)
        canonical, package_name = format_interface_name(document, interface_id)
        if package_name not in USER_WORLD_ALLOWED_PACKAGES:
            raise VerificationError(
                "user-world single-import isolation violated: transitive dependency on "
                f"{canonical!r} (package {package_name!r})"
            )
        interface = interfaces[interface_id]
        if not isinstance(interface, dict):
            return
        iface_types = interface.get("types")
        if isinstance(iface_types, dict):
            for tid in iface_types.values():
                if is_strict_int(tid):
                    pending_type_ids.add(tid)
        uses = interface.get("uses")
        if isinstance(uses, list):
            for used_iface in uses:
                if is_strict_int(used_iface):
                    inspect_interface(used_iface)
        functions = interface.get("functions")
        if isinstance(functions, dict):
            for fn in functions.values():
                if not isinstance(fn, dict):
                    continue
                params = fn.get("params")
                if isinstance(params, list):
                    for param in params:
                        if isinstance(param, dict):
                            collect_type_ids_from_type_expr(param.get("type"), pending_type_ids)
                for result_key in ("result", "results"):
                    res_val = fn.get(result_key)
                    if is_strict_int(res_val) or isinstance(res_val, dict):
                        collect_type_ids_from_type_expr(res_val, pending_type_ids)
                    elif isinstance(res_val, list):
                        for res in res_val:
                            if isinstance(res, dict):
                                collect_type_ids_from_type_expr(res.get("type"), pending_type_ids)
                            elif is_strict_int(res):
                                pending_type_ids.add(res)

    for iid in seed_interface_ids:
        inspect_interface(iid)

    while pending_type_ids:
        tid = pending_type_ids.pop()
        if tid in visited_type_ids:
            continue
        visited_type_ids.add(tid)
        if not (0 <= tid < len(types)):
            raise VerificationError(f"WIT JSON references out-of-range type id {tid}")
        type_def = types[tid]
        if not isinstance(type_def, dict):
            continue
        owner = type_def.get("owner")
        if isinstance(owner, dict) and is_strict_int(owner.get("interface")):
            inspect_interface(owner["interface"])
        collect_type_ids_from_type_expr(type_def.get("kind"), pending_type_ids)


def check_interface_allowlist(
    imports: list[str],
    exports: list[str],
    *,
    contract: WorldContract,
    exact_world: bool,
) -> None:
    """Enforce allowed/exact imports & exports for a single Parru world."""
    import_set = set(imports)
    export_set = set(exports)
    if len(import_set) != len(imports) or len(export_set) != len(exports):
        raise VerificationError("duplicate component interface")

    # First check every import & export for forbidden WASI or wrong versions explicitly.
    for direction, names in (("import", imports), ("export", exports)):
        for name in names:
            reject_forbidden_raw_markers(name.encode("utf-8"))
            if name.lower().startswith("wasi:") and name not in ALLOWED_WASI_INTERFACES:
                raise VerificationError(
                    f"forbidden WASI {direction} rejected for {contract.canonical_name}: {name!r}"
                )

    if contract.require_single_import_isolation:
        if import_set != contract.exact_wit_imports:
            rendered = ", ".join(sorted(import_set)) if import_set else "<none>"
            raise VerificationError(
                f"{contract.canonical_name} single-import isolation violated: "
                f"expected sole import {next(iter(contract.exact_wit_imports))!r}, got {rendered}"
            )
    else:
        disallowed_imports = sorted(import_set - contract.allowed_imports)
        if disallowed_imports:
            raise VerificationError(
                f"unsupported component imports for {contract.canonical_name}: "
                + ", ".join(disallowed_imports)
            )
        if exact_world and contract.exact_wit_imports:
            missing_imports = sorted(contract.exact_wit_imports - import_set)
            if missing_imports:
                raise VerificationError(
                    f"incomplete WIT world imports for {contract.canonical_name}; missing: "
                    + ", ".join(missing_imports)
                )
        elif not import_set and not contract.allow_empty_component_imports:
            raise VerificationError(
                f"component targeting {contract.canonical_name} exposes no allowed imports"
            )

    if contract.required_exports:
        if export_set != contract.required_exports:
            expected = ", ".join(sorted(contract.required_exports))
            actual = ", ".join(sorted(export_set)) if export_set else "<none>"
            raise VerificationError(
                f"unexpected exports for {contract.canonical_name}: "
                f"expected {expected}, got {actual}"
            )
    else:
        # Dynamic bundle components must not export WASI or host-only interfaces.
        forbidden_exports = sorted(
            name
            for name in export_set
            if name.lower().startswith(RESERVED_BUNDLE_EXPORTS)
            or (name.lower().startswith("parru:") and name.endswith("@0.2.0"))
        )
        if forbidden_exports:
            raise VerificationError(
                f"forbidden exports for {contract.canonical_name}: " + ", ".join(forbidden_exports)
            )


def find_world_id(
    document: Mapping[str, Any],
    *,
    contract: WorldContract,
    standalone_component: bool,
) -> int:
    packages = document.get("packages")
    worlds = document.get("worlds")
    if not isinstance(packages, list) or not isinstance(worlds, list):
        raise VerificationError("WIT JSON packages/worlds collections are invalid")

    if standalone_component:
        root_world_ids: list[int] = []
        for package in packages:
            if isinstance(package, dict) and package.get("name") == "root:component":
                pkg_worlds = package.get("worlds")
                if not isinstance(pkg_worlds, dict):
                    raise VerificationError("root:component has no WIT world map")
                for wid in pkg_worlds.values():
                    if not is_strict_int(wid):
                        raise VerificationError("root:component world ID is not an integer")
                    root_world_ids.append(wid)
        if len(root_world_ids) != 1:
            raise VerificationError(
                f"expected exactly one root:component WIT world, found {len(root_world_ids)}"
            )
        return root_world_ids[0]

    assert_name = contract.wit_world_name
    if assert_name is None:
        raise VerificationError(f"{contract.canonical_name} is an interface, not a WIT world")
    for package in packages:
        if isinstance(package, dict) and package.get("name") == "parru:l4@0.3.0":
            pkg_worlds = package.get("worlds")
            if isinstance(pkg_worlds, dict) and assert_name in pkg_worlds:
                wid = pkg_worlds[assert_name]
                if not is_strict_int(wid):
                    raise VerificationError(f"WIT world {assert_name!r} ID is not an integer")
                return wid
    raise VerificationError(f"WIT graph does not define world {contract.canonical_name!r}")


def verify_bundle_loader_interface_in_wit(document: Mapping[str, Any]) -> dict[str, Any]:
    """Verify the `parru:bundles/loader@0.3.0` interface definition inside a WIT graph."""
    packages = document.get("packages")
    interfaces = document.get("interfaces")
    if not isinstance(packages, list) or not isinstance(interfaces, list):
        raise VerificationError("WIT JSON packages/interfaces collections are invalid")

    loader_id: int | None = None
    for package in packages:
        if isinstance(package, dict) and package.get("name") == "parru:bundles@0.3.0":
            pkg_ifaces = package.get("interfaces")
            if isinstance(pkg_ifaces, dict) and "loader" in pkg_ifaces:
                candidate = pkg_ifaces["loader"]
                if not is_strict_int(candidate):
                    raise VerificationError("parru:bundles/loader@0.3.0 id is not an integer")
                loader_id = candidate
                break

    if loader_id is None or not (0 <= loader_id < len(interfaces)):
        raise VerificationError(f"WIT graph does not define {BUNDLE_LOADER_INTERFACE!r}")

    iface = interfaces[loader_id]
    if not isinstance(iface, dict):
        raise VerificationError(f"invalid interface entry for {BUNDLE_LOADER_INTERFACE!r}")
    functions = iface.get("functions")
    if not isinstance(functions, dict):
        raise VerificationError(f"{BUNDLE_LOADER_INTERFACE} has no functions table")
    present_fns = set(functions.keys())
    missing = sorted(BUNDLE_LOADER_REQUIRED_FUNCTIONS - present_fns)
    if missing:
        raise VerificationError(
            f"{BUNDLE_LOADER_INTERFACE} missing required functions: {', '.join(missing)}"
        )

    types_map = iface.get("types")
    if not isinstance(types_map, dict) or "bundle-handle" not in types_map:
        raise VerificationError(
            f"{BUNDLE_LOADER_INTERFACE} missing required resource bundle-handle"
        )

    return {
        "interface": BUNDLE_LOADER_INTERFACE,
        "functions": sorted(present_fns),
        "types": sorted(types_map.keys()),
    }


# Exact named types and ordered declarations reachable from the seven operations.
# A bare type name in these declarations refers to the same interface's TypeId.
_CLOCK = "wasi:clocks/system-clock@0.3.3"
_HTTP = "parru:net/http@0.3.0"
_CALLBACKS = "parru:host/callbacks@0.3.0"
_METHOD = "[method]host-object.call-method"
_REQUIRED_WIT = {
    DIAGNOSTIC_OS: {
        "current-task": "func()->u64",
        "active-task-count": "func()->u32",
        "begin-task": "func()->u64",
        "check-interrupt": "func()->bool",
        "self-test": "func(payload-len:u32)->u64",
        "seal-payload": "func(label:string,payload:list<u8>)->result<list<u8>,string>",
        "arena-info": "record{name:string,allocated-bytes:u64,capacity-bytes:u64}",
        "inspect-arenas": "func()->list<arena-info>",
    },
    DIAGNOSTIC_COMMANDS: {
        "native-eval-response": (
            "record{cell-id:u64,execution-count:u64,value:s64,l4-checksum:u64,"
            "policy-code:s32,summary:string,sealed:list<u8>}"
        ),
        "session-arena-info": "record{name:string,allocated-bytes:u64,capacity-bytes:u64}",
        "native-telemetry": (
            "record{uptime-ns:u64,cells-executed:u64,last-value:s64,linear-memory-bytes:u64,"
            "arenas:list<session-arena-info>}"
        ),
        "eval-native": "func(cell-id:u64,code:string)->result<native-eval-response,string>",
        "telemetry-native": "func()->native-telemetry",
        "eval-cell-cmd": "func(cell-id:u64)->u64",
        "cancel": "func(cell-id:u64)->u32",
    },
    _CLOCK: {
        "instant": "record{seconds:s64,nanoseconds:u32}",
        "now": "func()->instant",
    },
    _HTTP: {
        "method": "enum{get,head,post,put,patch,delete,options}",
        "header": "record{name:string,value:list<u8>}",
        "net-error-code": (
            "enum{policy-denied,host-not-allowed,invalid-input,tls-handshake-failed,"
            "timeout,io-error,response-too-large,redirect-denied}"
        ),
        "net-error": "record{code:net-error-code,message:string}",
        "request": (
            "record{method:method,url:string,headers:list<header>,body:option<list<u8>>,"
            "timeout-ms:option<u64>,max-response-bytes:u64}"
        ),
        "http-stream-response": (
            "record{status:u16,reason:string,headers:list<header>,body:stream<u8>,"
            "trailers:future<result<_,net-error>>}"
        ),
        "open-stream": "async func(req:request)->result<http-stream-response,net-error>",
    },
    _CALLBACKS: {
        "callback-code": "enum{denied,invalid,too-large,cancelled,busy,failed}",
        "callback-error": "record{code:callback-code,message:string}",
        "callback-stream": (
            "record{items:stream<list<u8>>,completion:future<result<_,callback-error>>}"
        ),
        "host-object": "resource",
        "invoke": "async func(name:string,request:list<u8>)->result<list<u8>,callback-error>",
        "invoke-stream": (
            "async func(name:string,request:list<u8>)->result<callback-stream,callback-error>"
        ),
        _METHOD: (
            "async method(self:borrow<host-object>,method:string,request:list<u8>)"
            "->result<list<u8>,callback-error>"
        ),
    },
    REPL_SESSION_INTERFACE: {
        "session-error-code": (
            "enum{busy,invalid-input,not-initialized,cancelled,memory-exhausted,internal}"
        ),
        "session-error": "record{code:session-error-code,message:string}",
        "eval-request": (
            "record{cell-id:u64,code:string,filename:option<string>,channel-token:option<string>,"
            "store-history:bool,silent:bool}"
        ),
        "mime-bundle-entry": "record{mime-type:string,data:list<u8>}",
        "traceback-frame": (
            "record{filename:string,line:u32,column:option<u32>,function-name:string,"
            "source-line:option<string>}"
        ),
        "eval-exception": (
            "record{exception-type:string,message:string,frames:list<traceback-frame>,"
            "interrupted:bool}"
        ),
        "eval-response": (
            "record{value:s64,stdout:string,stderr:string,summary:string,cell-id:u64,"
            "execution-count:u64,succeeded:bool,result-repr:option<string>,"
            "display-bundle:list<mime-bundle-entry>,exception:option<eval-exception>,"
            "elapsed-ns:u64,cancelled:bool}"
        ),
        "init-session": "async func()->result<_,session-error>",
        "eval-cell": "async func(request:eval-request)->result<eval-response,session-error>",
    },
}


def _check_signatures(doc: Mapping[str, Any], name: str, iid: int) -> None:
    expected = _REQUIRED_WIT.get(name)
    if expected is None:
        return
    iface = doc["interfaces"][iid]
    types = doc.get("types")
    ids = iface.get("types")
    funcs = iface.get("functions")
    if not isinstance(types, list) or not isinstance(ids, dict) or not isinstance(funcs, dict):
        raise VerificationError(f"{name}: missing resolved WIT tables")

    def require(ok: bool) -> None:
        if not ok:
            raise VerificationError(f"{name}: malformed WIT signature for {key}")

    def node(ref: Any) -> dict[str, Any]:
        require(is_strict_int(ref) and 0 <= ref < len(types))
        item = types[ref]
        require(isinstance(item, dict))
        return item

    def ident(value: object) -> str:
        if not isinstance(value, str) or re.fullmatch(r"[a-z][a-z0-9-]*", value) is None:
            raise VerificationError(f"{name}: malformed WIT signature for {key}")
        return value

    def typ(ref: Any, depth: int = 0) -> str:
        require(depth <= 8)
        if isinstance(ref, str):
            require(ref in ("string", "bool", "u8", "u16", "u32", "u64", "s32", "s64"))
            return ref
        item = node(ref)
        if item["name"] is not None:
            label = ident(item["name"])
            require(label in expected and is_strict_int(ids[label]) and ids[label] == ref)
            return label
        kind = item["kind"]
        require(isinstance(kind, dict) and len(kind) == 1)
        tag, arg = next(iter(kind.items()))
        if tag == "result":
            require(isinstance(arg, dict) and set(arg) == {"ok", "err"})
            ok = "_" if arg["ok"] is None else typ(arg["ok"], depth + 1)
            return f"result<{ok},{typ(arg['err'], depth + 1)}>"
        if tag == "handle":
            require(isinstance(arg, dict) and set(arg) == {"borrow"})
            return f"borrow<{typ(arg['borrow'], depth + 1)}>"
        require(tag in ("list", "option", "stream", "future"))
        return f"{tag}<{typ(arg, depth + 1)}>"

    def fields(entries: Any) -> str:
        require(isinstance(entries, list))
        return ",".join(ident(x["name"]) + ":" + typ(x["type"]) for x in entries)

    if name == _CLOCK and any(
        k == "now-unix-ns" or (isinstance(v, dict) and v.get("name") == "now-unix-ns")
        for k, v in funcs.items()
    ):
        raise VerificationError(f"{name}: forbidden now-unix-ns")
    for key, want in expected.items():
        try:
            if want.startswith(("record{", "enum{", "resource")):
                item = node(ids[key])
                owner = item["owner"]["interface"]
                require(is_strict_int(owner) and owner == iid and item["name"] == key)
                kind = item["kind"]
                if want == "resource":
                    require(kind == "resource")
                    continue
                require(isinstance(kind, dict) and len(kind) == 1)
                if "record" in kind:
                    got = "record{" + fields(kind["record"]["fields"]) + "}"
                else:
                    cases = kind["enum"]["cases"]
                    require(isinstance(cases, list))
                    got = "enum{" + ",".join(ident(c["name"]) for c in cases) + "}"
            else:
                fn = funcs[key]
                require(fn["name"] == key and "results" not in fn)
                kind = fn["kind"]
                if key == _METHOD:
                    require(isinstance(kind, dict) and set(kind) == {"async-method"})
                    rid = kind["async-method"]
                    require(is_strict_int(rid) and rid == ids["host-object"])
                    prefix = "async method"
                else:
                    require(kind in ("freestanding", "async-freestanding"))
                    prefix = "func" if kind == "freestanding" else "async func"
                got = prefix + "(" + fields(fn["params"]) + ")->" + typ(fn["result"])
            if got != want:
                raise VerificationError(f"{name}#{key}: expected {want}, got {got}")
        except (KeyError, TypeError, IndexError) as exc:
            raise VerificationError(f"{name}: missing or invalid signature for {key}") from exc


def verify_wit_json(
    document: Any,
    *,
    target_world: str | None = None,
    standalone_component: bool = False,
    exact_world: bool = False,
) -> dict[str, Any]:
    """Verify a `wasm-tools component wit --json` document against Parru policy."""
    if not isinstance(document, dict):
        raise VerificationError("WIT JSON root must be an object")
    if "packages" not in document or "worlds" not in document or "interfaces" not in document:
        raise VerificationError("incomplete WIT JSON (expected packages, interfaces, worlds)")

    if target_world is None:
        if standalone_component:
            raise VerificationError(
                "target_world is required when verifying a standalone component"
            )
        # Check the diagnostic worlds independently of the production worlds.
        packages = validate_package_inventory(
            document,
            allow_wasi_packages=True,
            standalone_world=None,
        )
        world_reports: dict[str, Any] = {}
        for world_name in (
            KERNEL_WORLD,
            L4_OS_COMPONENT_WORLD,
            USER_WORLD,
            DIAGNOSTIC_KERNEL,
            DIAGNOSTIC_USER,
            DIAGNOSTIC_GUEST,
        ):
            world_reports[world_name] = verify_wit_json(
                document,
                target_world=world_name,
                standalone_component=False,
                exact_world=True,
            )
        bundle_loader = verify_bundle_loader_interface_in_wit(document)
        return {
            "packages": sorted(packages),
            "worlds": world_reports,
            "bundle_loader": bundle_loader,
        }

    canonical_world = normalize_world_name(target_world)
    contract = WORLD_CONTRACTS[canonical_world]

    # When verifying a multi-world WIT package directory (not a standalone component),
    # `wasi:clocks@0.3.3` and `wasi:random@0.3.3` legitimately coexist in `packages`
    # for `kernel-world` / `l4-os-component`, while `user-world` isolation is enforced
    # via exact world imports AND transitive type-graph closure!
    allow_wasi_in_inventory = contract.allow_wasi_packages if standalone_component else True
    packages = validate_package_inventory(
        document,
        allow_wasi_packages=allow_wasi_in_inventory,
        standalone_world=canonical_world if standalone_component else None,
    )

    if canonical_world == BUNDLE_LOADER_INTERFACE and not standalone_component:
        loader_report = verify_bundle_loader_interface_in_wit(document)
        return {
            "world": canonical_world,
            "packages": sorted(packages),
            **loader_report,
        }

    world_id = find_world_id(
        document,
        contract=contract,
        standalone_component=standalone_component,
    )
    worlds = document["worlds"]
    if not (0 <= world_id < len(worlds)) or not isinstance(worlds[world_id], dict):
        raise VerificationError(f"invalid WIT world index {world_id}")
    world = worlds[world_id]

    import_pairs = resolve_world_entries(document, world.get("imports"), "import")
    export_pairs = resolve_world_entries(document, world.get("exports"), "export")
    import_names = [name for name, _ in import_pairs]
    export_names = [name for name, _ in export_pairs]

    check_interface_allowlist(
        import_names,
        export_names,
        contract=contract,
        exact_world=exact_world or not standalone_component,
    )

    if contract.require_single_import_isolation:
        seed_ids = [iid for _, iid in (*import_pairs, *export_pairs)]
        verify_user_world_transitive_isolation(document, seed_ids)

    for name, iid in (*import_pairs, *export_pairs):
        _check_signatures(document, name, iid)

    return {
        "world": canonical_world,
        "imports": sorted(import_names),
        "exports": sorted(export_names),
        "packages": sorted(packages),
    }


# ---------------------------------------------------------------------------
# Pure-Python Hermetic WIT Source Directory Parser (feeds `verify_wit_json`)
# ---------------------------------------------------------------------------


def strip_wit_comments(source: str) -> str:
    """Remove `//`, `///`, and nested `/* ... */` comments from WIT source."""
    out: list[str] = []
    i = 0
    length = len(source)
    block_depth = 0
    while i < length:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < length else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < length and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        out.append(ch)
        i += 1
    if block_depth != 0:
        raise VerificationError("unterminated block comment in WIT source")
    return "".join(out)


def parse_balanced_braces(text: str, open_index: int) -> tuple[str, int]:
    """Return `(body_inside_braces, index_after_closing_brace)`."""
    if open_index >= len(text) or text[open_index] != "{":
        raise VerificationError("expected '{' in WIT block")
    depth = 0
    i = open_index
    length = len(text)
    while i < length:
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_index + 1 : i], i + 1
        i += 1
    raise VerificationError("unterminated '{' block in WIT source")


def qualify_wit_target(raw_target: str, current_package: str) -> tuple[str, str]:
    """Resolve a local or package-qualified WIT interface/world reference.

    Returns `(package_name, item_name)`.
    """
    target = raw_target.strip()
    if ":" in target:
        match = re.fullmatch(
            r"(?P<ns>[a-z0-9_.-]+):(?P<pkg>[a-z0-9_.-]+)/(?P<item>[a-z0-9_.-]+)"
            r"(?:@(?P<ver>[^\s;]+))?",
            target,
        )
        if match is None:
            raise VerificationError(f"malformed WIT package reference: {target!r}")
        pkg = f"{match.group('ns')}:{match.group('pkg')}"
        if match.group("ver") is not None:
            pkg = f"{pkg}@{match.group('ver')}"
        item_name = str(match.group("item"))
        return pkg, item_name
    return current_package, target


def _source_signatures(
    body: str, iface: dict[str, Any], iid: int, types: list[dict[str, Any]], name: str
) -> None:
    """Resolve the pinned subset in hermetic mode. Leave unrelated operations alone."""
    required = _REQUIRED_WIT[name]
    ids = iface["types"]
    funcs = iface["functions"]
    blocks: dict[str, tuple[str, str]] = {}
    operations: dict[str, str] = {}
    body = re.sub(r"@since\s*\([^()]*\)", " ", body)
    pos = 0
    header = re.compile(r"\s*([^;{}]+)([;{])")
    while pos < len(body):
        match = header.match(body, pos)
        if not match and not body[pos:].strip():
            break
        if not match:
            raise VerificationError(f"{name}: unsupported WIT declaration")
        head = match[1].strip()
        pos = match.end()
        if match[2] == ";":
            op, sep, tail = head.partition(":")
            op = op.strip().removeprefix("%")
            if sep and (op in required or op == "now-unix-ns"):
                if op in operations:
                    raise VerificationError(f"{name}: duplicate {op}")
                operations[op] = tail.strip()
            continue
        inner, pos = parse_balanced_braces(body, pos - 1)
        if head.startswith("use "):
            end = re.match(r"\s*;", body[pos:])
            if not end:
                raise VerificationError(f"{name}: malformed use")
            pos += end.end()
            continue
        parts = head.split()
        if len(parts) != 2:
            raise VerificationError(f"{name}: invalid declaration {head}")
        category, key = parts
        if key not in required:
            continue
        if key in blocks:
            raise VerificationError(f"{name}: duplicate {key}")
        blocks[key] = (category, inner)
        if category == "resource" and key == "host-object":
            for method in inner.split(";"):
                op, sep, tail = method.partition(":")
                if sep and op.strip().removeprefix("%") == "call-method":
                    if _METHOD in operations:
                        raise VerificationError(f"{name}: duplicate {_METHOD}")
                    operations[_METHOD] = tail.strip()
        elif category in ("record", "enum"):
            ids[key] = len(types)
            types.append({"name": key, "owner": {"interface": iid}})
        else:
            raise VerificationError(f"{name}: unexpected type {head}")

    def anon(kind: dict[str, Any]) -> int:
        types.append({"name": None, "owner": None, "kind": kind})
        return len(types) - 1

    def resolve(raw: str, depth: int = 0) -> Any:
        raw = raw.strip()
        if depth > 8:
            raise VerificationError(f"{name}: excessive signature nesting")
        match = re.fullmatch(r"(list|option|stream|future|result)\s*<(.+)>", raw, re.DOTALL)
        if not match:
            return ids.get(raw, raw)
        tag, arg = match.groups()
        if tag == "result":
            ok, sep, err = arg.partition(",")
            if not sep:
                raise VerificationError(f"{name}: missing result error type")
            return anon(
                {
                    "result": {
                        "ok": None if ok.strip() == "_" else resolve(ok, depth + 1),
                        "err": resolve(err, depth + 1),
                    }
                }
            )
        return anon({tag: resolve(arg, depth + 1)})

    def fields(raw: str) -> list[dict[str, Any]]:
        if not raw.strip():
            return []
        values = []
        start = level = 0
        for i, ch in enumerate(raw.strip().removesuffix(",") + ","):
            if ch == "<":
                level += 1
            elif ch == ">":
                level -= 1
            elif ch == "," and level == 0:
                label, _, ref = raw.strip()[start:i].partition(":")
                values.append({"name": label.strip(), "type": resolve(ref)})
                start = i + 1
            if not 0 <= level <= 8:
                raise VerificationError(f"{name}: invalid field nesting")
        if level:
            raise VerificationError(f"{name}: incomplete field type")
        return values

    for key, (category, inner) in blocks.items():
        if category == "record":
            types[ids[key]]["kind"] = {"record": {"fields": fields(inner)}}
        elif category == "enum":
            cases = [{"name": x.strip()} for x in inner.strip().removesuffix(",").split(",")]
            types[ids[key]]["kind"] = {"enum": {"cases": cases}}
    for key, raw in operations.items():
        match = re.fullmatch(r"(async\s+)?func\s*\(([^()]*)\)\s*->\s*(.+)", raw, re.DOTALL)
        if not match or key == "now-unix-ns":
            raise VerificationError(f"{name}: invalid signature for {key}")
        prefix = "async-" if match[1] else ""
        params = fields(match[2])
        kind: Any = prefix + "freestanding"
        if key == _METHOD:
            rid = ids.get("host-object")
            kind = {prefix + "method": rid}
            params.insert(0, {"name": "self", "type": anon({"handle": {"borrow": rid}})})
        funcs[key] = {"name": key, "kind": kind, "params": params, "result": resolve(match[3])}


def parse_wit_sources_to_json(wit_files: Iterable[Path]) -> dict[str, Any]:
    """Parse WIT source files into the canonical `wasm-tools component wit --json` shape."""
    package_names_in_order: list[str] = []
    package_id_by_name: dict[str, int] = {}
    packages_json: list[dict[str, Any]] = []
    interfaces_json: list[dict[str, Any]] = []
    interface_id_by_key: dict[tuple[str, str], int] = {}
    worlds_raw: dict[tuple[str, str], dict[str, Any]] = {}
    pending_uses: list[tuple[int, str, str]] = []
    bodies: dict[int, str] = {}

    def ensure_package(name: str) -> int:
        if name not in package_id_by_name:
            pid = len(packages_json)
            package_id_by_name[name] = pid
            package_names_in_order.append(name)
            packages_json.append({"name": name, "interfaces": {}, "worlds": {}})
        return package_id_by_name[name]

    def ensure_interface(pkg_name: str, iface_name: str) -> int:
        key = (pkg_name, iface_name)
        if key not in interface_id_by_key:
            pid = ensure_package(pkg_name)
            iid = len(interfaces_json)
            interface_id_by_key[key] = iid
            interfaces_json.append(
                {
                    "name": iface_name,
                    "types": {},
                    "functions": {},
                    "uses": [],
                    "package": pid,
                }
            )
            packages_json[pid]["interfaces"][iface_name] = iid
        return interface_id_by_key[key]

    block_header_re = re.compile(
        r"(?:@[a-zA-Z0-9_-]+\s*\([^)]*\)\s*)*\b(?P<kind>interface|world)\s+(?P<name>[a-zA-Z0-9_-]+)\s*\{"
    )
    pkg_decl_re = re.compile(r"\bpackage\s+(?P<pkg>[a-z0-9_.-]+:[a-z0-9_.-]+(?:@[^\s;]+)?)\s*;")
    use_re = re.compile(r"\buse\s+(?P<target>[a-zA-Z0-9_:./@-]+)\s*\.\s*\{[^}]*\}\s*;")
    resource_re = re.compile(r"\bresource\s+(?P<name>[a-zA-Z0-9_-]+)\b")
    func_re = re.compile(
        r"(?m)^\s*(?:@[a-zA-Z0-9_-]+\s*\([^)]*\)\s*)*(?P<name>[a-zA-Z0-9_-]+)\s*:\s*(?:async\s+)?func\b"
    )
    world_stmt_re = re.compile(
        r"(?:@[a-zA-Z0-9_-]+\s*\([^)]*\)\s*)*"
        r"\b(?P<dir>include|import|export|use)\s+(?P<rest>[^;{}]+?)(?P<term>[;{])"
    )

    file_list = sorted(wit_files)
    if not file_list:
        raise VerificationError("no .wit files found")

    for path in file_list:
        try:
            raw_text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise VerificationError(f"cannot read WIT file {path}: {error}") from error
        cleaned = strip_wit_comments(raw_text)
        pkg_match = pkg_decl_re.search(cleaned)
        if pkg_match is None:
            raise VerificationError(f"WIT file lacks a package declaration: {path}")
        current_package = pkg_match.group("pkg")
        ensure_package(current_package)

        pos = pkg_match.end()
        while True:
            match = block_header_re.search(cleaned, pos)
            if match is None:
                break
            kind = match.group("kind")
            name = match.group("name")
            body, next_pos = parse_balanced_braces(cleaned, match.end() - 1)
            pos = next_pos

            if kind == "interface":
                iid = ensure_interface(current_package, name)
                iface_entry = interfaces_json[iid]
                if iid in bodies:
                    raise VerificationError(f"duplicate WIT interface {name}")
                bodies[iid] = body
                for use_match in use_re.finditer(body):
                    target_pkg, target_iface = qualify_wit_target(
                        use_match.group("target"), current_package
                    )
                    pending_uses.append((iid, target_pkg, target_iface))
                # Collect top-level functions and resource names (skipping nested resource bodies).
                top_body_chars: list[str] = []
                brace_depth = 0
                for ch in body:
                    if ch == "{":
                        brace_depth += 1
                    elif ch == "}":
                        brace_depth -= 1
                    elif brace_depth == 0:
                        top_body_chars.append(ch)
                top_body = "".join(top_body_chars)
                for res_match in resource_re.finditer(top_body):
                    res_name = res_match.group("name")
                    iface_entry["types"][res_name] = -1
                for fn_match in func_re.finditer(top_body):
                    fn_name = fn_match.group("name")
                    iface_entry["functions"][fn_name] = {"params": [], "results": None}
            else:
                includes: list[tuple[str, str]] = []
                imports: list[tuple[str, str] | tuple[str, None]] = []
                exports: list[tuple[str, str] | tuple[str, None]] = []
                wpos = 0
                while True:
                    sm = world_stmt_re.search(body, wpos)
                    if sm is None:
                        break
                    direction = sm.group("dir")
                    rest = sm.group("rest").strip()
                    term = sm.group("term")
                    if term == "{":
                        _, wpos = parse_balanced_braces(body, sm.end() - 1)
                    else:
                        wpos = sm.end()
                    if direction == "include":
                        includes.append(qualify_wit_target(rest, current_package))
                    elif direction == "use":
                        imports.append((f"use:{rest}", None))
                    elif ":" in rest and "/" not in rest.split(":", 1)[0]:
                        # Distinguish pkg:name/iface@ver from inline `name: func(...)` / interface.
                        if re.fullmatch(
                            r"[a-z0-9_.-]+:[a-z0-9_.-]+/[a-z0-9_.-]+(?:@[^\s;]+)?",
                            rest,
                        ):
                            qualified = qualify_wit_target(rest, current_package)
                            if direction == "import":
                                imports.append(qualified)
                            else:
                                exports.append(qualified)
                        else:
                            unresolved = (rest, None)
                            if direction == "import":
                                imports.append(unresolved)
                            else:
                                exports.append(unresolved)
                    else:
                        qualified = qualify_wit_target(rest, current_package)
                        if direction == "import":
                            imports.append(qualified)
                        else:
                            exports.append(qualified)

                worlds_raw[(current_package, name)] = {
                    "package": current_package,
                    "name": name,
                    "includes": includes,
                    "imports": imports,
                    "exports": exports,
                }

    # Resolve interface `use` references.
    for iid, target_pkg, target_iface in pending_uses:
        target_iid = ensure_interface(target_pkg, target_iface)
        interfaces_json[iid]["uses"].append(target_iid)

    # Materialize types array for resource declarations (so types IDs are valid ints).
    types_json: list[dict[str, Any]] = []
    for iid, iface_entry in enumerate(interfaces_json):
        for type_name in list(iface_entry["types"].keys()):
            tid = len(types_json)
            types_json.append({"name": type_name, "kind": "resource", "owner": {"interface": iid}})
            iface_entry["types"][type_name] = tid

    for iid, body in bodies.items():
        canonical, _ = format_interface_name(
            {"packages": packages_json, "interfaces": interfaces_json}, iid
        )
        if canonical in _REQUIRED_WIT:
            _source_signatures(body, interfaces_json[iid], iid, types_json, canonical)

    # Resolve world `include` closures (fail closed on cycles or missing targets).
    resolved_cache: dict[
        tuple[str, str],
        tuple[list[tuple[str, str | None]], list[tuple[str, str | None]]],
    ] = {}

    def expand_world(
        key: tuple[str, str],
        stack: set[tuple[str, str]],
    ) -> tuple[list[tuple[str, str | None]], list[tuple[str, str | None]]]:
        if key in resolved_cache:
            return resolved_cache[key]
        if key in stack:
            raise VerificationError(f"cyclic WIT world include detected at {key[0]}/{key[1]}")
        raw = worlds_raw.get(key)
        if raw is None:
            raise VerificationError(f"WIT world include target not found: {key[0]}/{key[1]}")
        stack.add(key)
        all_imports: list[tuple[str, str | None]] = []
        all_exports: list[tuple[str, str | None]] = []
        for inc_key in raw["includes"]:
            inc_imports, inc_exports = expand_world(inc_key, stack)
            all_imports.extend(inc_imports)
            all_exports.extend(inc_exports)
        all_imports.extend(raw["imports"])
        all_exports.extend(raw["exports"])
        stack.remove(key)
        resolved_cache[key] = (all_imports, all_exports)
        return all_imports, all_exports

    worlds_json: list[dict[str, Any]] = []
    for key in worlds_raw:
        pkg_name, world_name = key
        pid = ensure_package(pkg_name)
        all_imports, all_exports = expand_world(key, set())
        imports_map: dict[str, Any] = {}
        exports_map: dict[str, Any] = {}
        for idx, (first, second) in enumerate(all_imports):
            if second is None:
                imports_map[f"unresolved-{idx}:{first}"] = {"function": {}}
            else:
                iid = ensure_interface(first, second)
                imports_map[f"interface-{iid}"] = {"interface": {"id": iid}}
        for idx, (first, second) in enumerate(all_exports):
            if second is None:
                exports_map[f"unresolved-{idx}:{first}"] = {"function": {}}
            else:
                iid = ensure_interface(first, second)
                exports_map[f"interface-{iid}"] = {"interface": {"id": iid}}

        wid = len(worlds_json)
        worlds_json.append(
            {
                "name": world_name,
                "imports": imports_map,
                "exports": exports_map,
                "package": pid,
            }
        )
        packages_json[pid]["worlds"][world_name] = wid

    return {
        "worlds": worlds_json,
        "interfaces": interfaces_json,
        "types": types_json,
        "packages": packages_json,
    }


def collect_wit_files(target: Path) -> list[Path]:
    """Collect canonical `.wit` files from a WIT directory or single file (zero symlinks).

    Recursively inspects `deps/` subdirectories (standard WIT `deps/<pkg>/*.wit` layout)
    and fails closed on any symlink file or symlink directory at any depth.
    """
    candidate = Path(os.path.abspath(target))
    try:
        info = os.lstat(candidate)
    except OSError as error:
        raise VerificationError(f"WIT path not found: {target}") from error
    if stat.S_ISLNK(info.st_mode):
        raise VerificationError(f"WIT path must not be a symlink: {target}")
    if stat.S_ISREG(info.st_mode):
        return [canonical_regular_file(candidate, "WIT file")]
    if not stat.S_ISDIR(info.st_mode):
        raise VerificationError(f"WIT path is neither a regular file nor directory: {target}")

    root = canonical_directory(candidate, "WIT")
    files: list[Path] = []

    def walk_wit_dir(directory: Path, *, label: str, depth: int, allow_subdirs: bool) -> None:
        if depth > MAX_NESTED_COMPONENT_DEPTH:
            raise VerificationError(f"{label} directory nesting exceeds safety limit")
        canonical = canonical_directory(directory, label)
        for entry in sorted(canonical.iterdir()):
            try:
                entry_info = os.lstat(entry)
            except OSError as error:
                raise VerificationError(f"cannot inspect {entry}: {error}") from error
            if stat.S_ISLNK(entry_info.st_mode):
                raise VerificationError(f"{label} directory contains symlink: {entry}")
            if stat.S_ISDIR(entry_info.st_mode):
                if allow_subdirs:
                    walk_wit_dir(
                        entry,
                        label=f"{label}/{entry.name}",
                        depth=depth + 1,
                        allow_subdirs=True,
                    )
                elif entry.name == "deps":
                    walk_wit_dir(entry, label="WIT deps", depth=depth + 1, allow_subdirs=True)
            elif stat.S_ISREG(entry_info.st_mode) and entry.suffix == ".wit":
                files.append(canonical_regular_file(entry, f"{label} file"))

    walk_wit_dir(root, label="WIT", depth=0, allow_subdirs=False)
    if not files:
        raise VerificationError(f"no .wit files found in {root}")
    return files


# ---------------------------------------------------------------------------
# WAT S-Expression Parser & Verifier (Hermetic Testing & Text Artifacts)
# ---------------------------------------------------------------------------


def parse_wat_sexprs(source: str) -> list[Any]:
    """Parse WebAssembly Text (WAT) S-expressions with nested block-comment & string support."""
    tokens: list[str | WatString] = []
    i = 0
    length = len(source)

    while i < length:
        ch = source[i]
        if ch.isspace():
            i += 1
            continue
        if ch == ";" and i + 1 < length and source[i + 1] == ";":
            i += 2
            while i < length and source[i] != "\n":
                i += 1
            continue
        if ch == "(" and i + 1 < length and source[i + 1] == ";":
            depth = 1
            i += 2
            while i < length and depth > 0:
                if source[i] == "(" and i + 1 < length and source[i + 1] == ";":
                    depth += 1
                    i += 2
                elif source[i] == ";" and i + 1 < length and source[i + 1] == ")":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise VerificationError("unterminated WAT block comment")
            continue
        if ch in ("(", ")"):
            tokens.append(ch)
            i += 1
            continue
        if ch == '"':
            i += 1
            chars: list[str] = []
            closed = False
            while i < length:
                cur = source[i]
                if cur == '"':
                    i += 1
                    closed = True
                    break
                if cur == "\\":
                    i += 1
                    if i >= length:
                        raise VerificationError("unterminated escape sequence in WAT string")
                    esc = source[i]
                    simple_escapes = {
                        "n": "\n",
                        "r": "\r",
                        "t": "\t",
                        "\\": "\\",
                        '"': '"',
                        "'": "'",
                    }
                    if esc in simple_escapes:
                        chars.append(simple_escapes[esc])
                        i += 1
                    elif esc == "u" and i + 1 < length and source[i + 1] == "{":
                        end_brace = source.find("}", i + 2)
                        if end_brace < 0:
                            raise VerificationError("unterminated unicode escape in WAT string")
                        try:
                            codepoint = int(source[i + 2 : end_brace], 16)
                            chars.append(chr(codepoint))
                        except (ValueError, OverflowError) as error:
                            raise VerificationError(
                                "invalid unicode escape in WAT string"
                            ) from error
                        i = end_brace + 1
                    elif i + 1 < length and all(
                        c in "0123456789abcdefABCDEF" for c in source[i : i + 2]
                    ):
                        chars.append(chr(int(source[i : i + 2], 16)))
                        i += 2
                    else:
                        raise VerificationError(f"unsupported WAT string escape: \\{esc}")
                else:
                    chars.append(cur)
                    i += 1
            if not closed:
                raise VerificationError("unterminated WAT string literal")
            tokens.append(WatString("".join(chars)))
            continue

        start = i
        while i < length and not source[i].isspace() and source[i] not in ("(", ")", '"', ";"):
            i += 1
        tokens.append(source[start:i])

    stack: list[list[Any]] = [[]]
    for lexeme in tokens:
        if lexeme == "(":
            new_list: list[Any] = []
            stack[-1].append(new_list)
            stack.append(new_list)
        elif lexeme == ")":
            if len(stack) == 1:
                raise VerificationError("unexpected ')' in WAT")
            stack.pop()
        else:
            stack[-1].append(lexeme)

    if len(stack) != 1:
        raise VerificationError("unclosed '(' in WAT")
    return stack[0]


def parse_wat_memory_form(
    form: list[Any],
    *,
    imported: bool,
    source_label: str,
) -> tuple[CoreMemoryRecord, tuple[str, str] | None]:
    """Parse a WAT `(memory ...)` form and return `(CoreMemoryRecord, inline_import)`."""
    idx = 1
    inline_import: tuple[str, str] | None = None
    if idx < len(form) and isinstance(form[idx], str) and form[idx].startswith("$"):
        idx += 1

    while idx < len(form) and isinstance(form[idx], list) and form[idx]:
        head = form[idx][0]
        if head == "export":
            idx += 1
        elif head == "import":
            if len(form[idx]) != 3:
                raise VerificationError(f"malformed inline memory import in {source_label}")
            mod_lit = form[idx][1]
            field_lit = form[idx][2]
            if not isinstance(mod_lit, WatString) or not isinstance(field_lit, WatString):
                raise VerificationError(f"malformed inline memory import in {source_label}")
            inline_import = (mod_lit.value, field_lit.value)
            imported = True
            idx += 1
        else:
            break

    is_64 = False
    if idx < len(form) and isinstance(form[idx], str):
        if form[idx] == "i64":
            is_64 = True
            idx += 1
        elif form[idx] == "i32":
            is_64 = False
            idx += 1

    # Reject contradictory duplicate width tokens such as `(memory i64 i32 1)`.
    for leftover in form[idx:]:
        if isinstance(leftover, str) and leftover == "i32":
            is_64 = False

    flags = 0x04 if is_64 else 0x00
    return (
        CoreMemoryRecord(
            is_memory64=is_64,
            imported=imported,
            flags=flags,
            source_label=source_label,
        ),
        inline_import,
    )


def extract_wat_inline_core_import(form: list[Any], *, label: str) -> tuple[str, str] | None:
    """Extract an inline `(import "mod" "field")` from a core WAT item if present."""
    for child in form[1:]:
        if isinstance(child, list) and child and child[0] == "import":
            if len(child) != 3:
                raise VerificationError(f"malformed inline core import in {label}")
            mod_lit = child[1]
            field_lit = child[2]
            if not isinstance(mod_lit, WatString) or not isinstance(field_lit, WatString):
                raise VerificationError(f"malformed inline core import in {label}")
            return (mod_lit.value, field_lit.value)
    return None


def extract_wat_inline_component_clauses(
    form: list[Any],
    *,
    start_idx: int,
) -> tuple[list[str], list[str]]:
    """Extract inline `(import "name")` and `(export "name")` clauses (arity 2) on a component item.

    Distinguishes 2-element inline clauses from 3-element body statements inside nested
    `(component ...)` definitions and 4-element core module imports inside `(core module ...)`.
    """
    inline_imports: list[str] = []
    inline_exports: list[str] = []
    for child in form[start_idx:]:
        if not isinstance(child, list) or len(child) != 2:
            continue
        if child[0] == "import":
            if not isinstance(child[1], WatString):
                raise VerificationError("malformed inline component import in WAT")
            inline_imports.append(child[1].value)
        elif child[0] == "export":
            if not isinstance(child[1], WatString):
                raise VerificationError("malformed inline component export in WAT")
            inline_exports.append(child[1].value)
    return inline_imports, inline_exports


def verify_wat(source: str, *, target_world: str) -> dict[str, Any]:
    """Hermetically verify a WAT component artifact against Parru policy."""
    canonical_world = normalize_world_name(target_world)
    contract = WORLD_CONTRACTS[canonical_world]

    forms = parse_wat_sexprs(source)
    if len(forms) != 1 or not isinstance(forms[0], list) or not forms[0]:
        raise VerificationError("WAT input must contain exactly one top-level S-expression")
    root = forms[0]
    head = root[0]
    if head == "module":
        raise VerificationError(
            "core-module fallback is forbidden; WAT input must be a top-level (component ...)"
        )
    if head != "component":
        raise VerificationError(f"expected top-level (component ...), got ({head!r} ...)")

    core_module_count = 0
    memories: list[CoreMemoryRecord] = []
    core_imports: list[CoreImportRecord] = []
    component_imports: list[str] = []
    component_exports: list[str] = []

    def scan_strings(node: Any) -> None:
        if isinstance(node, WatString):
            reject_forbidden_raw_markers(node.value.encode("utf-8"))
        elif isinstance(node, list):
            for child in node:
                scan_strings(child)

    scan_strings(root)

    allowed_nested_imports = contract.allowed_nested_imports

    def inspect_wat_core_module(items: list[Any], label: str) -> None:
        inline_kind_map = {"func": 0x00, "table": 0x01, "global": 0x03, "tag": 0x04}
        for item in items:
            if not isinstance(item, list) or not item:
                continue
            item_head = item[0]
            if item_head == "memory":
                mem_record, inline_mem_imp = parse_wat_memory_form(
                    item, imported=False, source_label=label
                )
                memories.append(mem_record)
                if inline_mem_imp is not None:
                    core_imports.append(
                        CoreImportRecord(
                            module=inline_mem_imp[0],
                            field=inline_mem_imp[1],
                            kind=0x02,
                        )
                    )
            elif item_head in inline_kind_map:
                inline_imp = extract_wat_inline_core_import(item, label=label)
                if inline_imp is not None:
                    core_imports.append(
                        CoreImportRecord(
                            module=inline_imp[0],
                            field=inline_imp[1],
                            kind=inline_kind_map[item_head],
                        )
                    )
            elif item_head == "import":
                if (
                    len(item) < 4
                    or not isinstance(item[1], WatString)
                    or not isinstance(item[2], WatString)
                ):
                    raise VerificationError(f"malformed core import in {label}")
                mod_name = item[1].value
                field_name = item[2].value
                desc = item[3]
                kind = 0x00
                if isinstance(desc, list) and desc:
                    if desc[0] == "memory":
                        kind = 0x02
                        mem_record, _ = parse_wat_memory_form(
                            desc,
                            imported=True,
                            source_label=f"{label} import {mod_name}.{field_name}",
                        )
                        memories.append(mem_record)
                    elif desc[0] == "table":
                        kind = 0x01
                    elif desc[0] == "global":
                        kind = 0x03
                    elif desc[0] == "tag":
                        kind = 0x04
                core_imports.append(CoreImportRecord(module=mod_name, field=field_name, kind=kind))

    def record_wat_component_import(import_name: str, *, depth: int) -> None:
        if depth == 0:
            component_imports.append(import_name)
        elif import_name not in allowed_nested_imports:
            raise VerificationError(
                f"disallowed nested component import for {contract.canonical_name}: {import_name!r}"
            )

    def walk_component(comp_form: list[Any], depth: int) -> None:
        nonlocal core_module_count
        if depth > MAX_NESTED_COMPONENT_DEPTH:
            raise VerificationError(
                f"nested WAT component depth exceeds limit ({MAX_NESTED_COMPONENT_DEPTH})"
            )
        idx = 1
        if (
            idx < len(comp_form)
            and isinstance(comp_form[idx], str)
            and comp_form[idx].startswith("$")
        ):
            idx += 1
        for item in comp_form[idx:]:
            if not isinstance(item, list) or not item:
                continue
            tag = item[0]
            if tag == "core" and len(item) >= 2 and item[1] == "module":
                inline_imps, inline_exps = extract_wat_inline_component_clauses(item, start_idx=2)
                if inline_imps:
                    raise VerificationError(
                        "unresolved non-interface inline core-module import in WAT: "
                        f"{inline_imps[0]!r}"
                    )
                if depth == 0 and inline_exps:
                    raise VerificationError(
                        "unresolved non-interface inline core-module export in WAT: "
                        f"{inline_exps[0]!r}"
                    )
                core_module_count += 1
                mod_idx = 2
                if (
                    mod_idx < len(item)
                    and isinstance(item[mod_idx], str)
                    and item[mod_idx].startswith("$")
                ):
                    mod_idx += 1
                inspect_wat_core_module(item[mod_idx:], f"wat-core-module[{core_module_count}]")
            elif tag == "component":
                inline_imps, inline_exps = extract_wat_inline_component_clauses(item, start_idx=1)
                if inline_imps:
                    raise VerificationError(
                        "unresolved non-interface inline component import in WAT: "
                        f"{inline_imps[0]!r}"
                    )
                if depth == 0 and inline_exps:
                    raise VerificationError(
                        "unresolved non-interface inline component export in WAT: "
                        f"{inline_exps[0]!r}"
                    )
                walk_component(item, depth + 1)
            elif tag == "import":
                if len(item) < 3 or not isinstance(item[1], WatString):
                    raise VerificationError("malformed component import in WAT")
                import_name = item[1].value
                desc = item[2]
                if not isinstance(desc, list) or not desc or desc[0] != "instance":
                    raise VerificationError(
                        f"unresolved non-interface component import in WAT: {import_name!r}"
                    )
                record_wat_component_import(import_name, depth=depth)
            elif tag == "export":
                if len(item) < 2 or not isinstance(item[1], WatString):
                    raise VerificationError("malformed component export in WAT")
                if depth == 0:
                    component_exports.append(item[1].value)
            else:
                start_clause = 2 if tag == "core" else 1
                inline_imps, inline_exps = extract_wat_inline_component_clauses(
                    item, start_idx=start_clause
                )
                for import_name in inline_imps:
                    if tag != "instance":
                        raise VerificationError(
                            f"unresolved non-interface inline {tag!r} import in WAT: "
                            f"{import_name!r}"
                        )
                    record_wat_component_import(import_name, depth=depth)
                if depth == 0:
                    for export_name in inline_exps:
                        if tag != "instance":
                            raise VerificationError(
                                f"unresolved non-interface inline {tag!r} export in WAT: "
                                f"{export_name!r}"
                            )
                        component_exports.append(export_name)

    walk_component(root, 0)
    reject_forbidden_core_imports(core_imports, contract=contract)
    mod_count, mem64_count = enforce_memory64_records(
        memories,
        core_module_count=core_module_count,
    )
    check_interface_allowlist(
        component_imports,
        component_exports,
        contract=contract,
        exact_world=False,
    )

    return {
        "mode": "hermetic-wat",
        "world": canonical_world,
        "imports": sorted(component_imports),
        "exports": sorted(component_exports),
        "core_modules": mod_count,
        "memory64_memories": mem64_count,
    }


# ---------------------------------------------------------------------------
# Structured JSON Component Descriptor Verification (Hermetic Testing)
# ---------------------------------------------------------------------------


def verify_component_descriptor(
    descriptor: Any,
    *,
    target_world: str | None = None,
) -> dict[str, Any]:
    """Verify a structured JSON component descriptor (`parru.component-descriptor.v1`)."""
    if not isinstance(descriptor, dict):
        raise VerificationError("component descriptor must be a JSON object")
    expected_keys = {
        "schema",
        "artifact_kind",
        "world",
        "core_modules",
        "wit",
        "provenance",
    }
    if set(descriptor) != expected_keys:
        missing = sorted(expected_keys - set(descriptor))
        extra = sorted(set(descriptor) - expected_keys)
        raise VerificationError(
            f"component descriptor has invalid fields (missing={missing}, unexpected={extra})"
        )
    if descriptor["schema"] != DESCRIPTOR_SCHEMA:
        raise VerificationError(
            f"unsupported descriptor schema: expected {DESCRIPTOR_SCHEMA!r}, "
            f"got {descriptor['schema']!r}"
        )
    artifact_kind = descriptor["artifact_kind"]
    if artifact_kind == "core-module":
        raise VerificationError(
            "core-module fallback is forbidden; artifact_kind must be 'component'"
        )
    if artifact_kind != "component":
        raise VerificationError(f"unsupported artifact_kind: {artifact_kind!r}")

    declared_world = normalize_world_name(str(descriptor["world"]))
    if target_world is not None:
        requested = normalize_world_name(target_world)
        if declared_world != requested:
            raise VerificationError(
                f"descriptor world mismatch: expected {requested!r}, got {declared_world!r}"
            )
    contract = WORLD_CONTRACTS[declared_world]

    provenance = validate_component_provenance(
        descriptor["provenance"],
        expected_world=declared_world,
    )

    raw_modules = descriptor["core_modules"]
    if not isinstance(raw_modules, list) or not raw_modules:
        raise VerificationError("descriptor contains no nested core modules")
    memories: list[CoreMemoryRecord] = []
    core_imports: list[CoreImportRecord] = []
    for idx, mod in enumerate(raw_modules):
        if not isinstance(mod, dict):
            raise VerificationError(f"core_modules[{idx}] must be an object")
        allowed_mod_keys = {"name", "defined_memories", "imported_memories", "core_imports"}
        if not set(mod).issubset(allowed_mod_keys):
            raise VerificationError(f"core_modules[{idx}] contains unexpected fields")
        mod_label = str(mod.get("name", f"module[{idx}]"))

        for field_name, imported in (("defined_memories", False), ("imported_memories", True)):
            entries = mod.get(field_name, [])
            if not isinstance(entries, list):
                raise VerificationError(f"core_modules[{idx}].{field_name} must be a list")
            for mem_idx, width in enumerate(entries):
                if width == "memory64":
                    memories.append(
                        CoreMemoryRecord(
                            is_memory64=True,
                            imported=imported,
                            flags=0x04,
                            source_label=f"{mod_label}.{field_name}[{mem_idx}]",
                        )
                    )
                elif width == "memory32":
                    memories.append(
                        CoreMemoryRecord(
                            is_memory64=False,
                            imported=imported,
                            flags=0x00,
                            source_label=f"{mod_label}.{field_name}[{mem_idx}]",
                        )
                    )
                else:
                    raise VerificationError(
                        f"unsupported memory width {width!r} in {mod_label}.{field_name}[{mem_idx}]"
                    )

        raw_core_imports = mod.get("core_imports", [])
        if not isinstance(raw_core_imports, list):
            raise VerificationError(f"core_modules[{idx}].core_imports must be a list")
        for imp in raw_core_imports:
            if not isinstance(imp, dict) or not isinstance(imp.get("module"), str):
                raise VerificationError(f"invalid core_import entry in {mod_label}")
            field = imp.get("field", "")
            if not isinstance(field, str):
                raise VerificationError(f"invalid core_import field in {mod_label}")
            core_imports.append(CoreImportRecord(module=imp["module"], field=field, kind=0x00))

    reject_forbidden_core_imports(core_imports, contract=contract)
    mod_count, mem64_count = enforce_memory64_records(
        memories,
        core_module_count=len(raw_modules),
    )

    wit_report = verify_wit_json(
        descriptor["wit"],
        target_world=declared_world,
        standalone_component=True,
        exact_world=False,
    )
    return {
        "mode": "hermetic-descriptor",
        "world": declared_world,
        "imports": wit_report["imports"],
        "exports": wit_report["exports"],
        "core_modules": mod_count,
        "memory64_memories": mem64_count,
        "provenance": provenance,
    }


# ---------------------------------------------------------------------------
# Live Binary Component Verification (with Authenticated wasm-tools)
# ---------------------------------------------------------------------------


def verify_component_binary(
    component: Path,
    *,
    target_world: str,
    wasm_tools: str | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Fail-closed verification of a binary WebAssembly component against Parru."""
    canonical_world = normalize_world_name(target_world)
    contract = WORLD_CONTRACTS[canonical_world]

    if timeout <= 0:
        raise VerificationError("tool timeout must be greater than zero")

    component_path = canonical_regular_file(component, "component")

    tool_arg = wasm_tools
    if tool_arg is None:
        env_tool = os.environ.get("WASM_TOOLS")
        if env_tool is not None and env_tool != "":
            tool_arg = env_tool
        else:
            default_tool = default_patched_wasm_tools_path()
            tool_arg = str(default_tool) if default_tool is not None else "wasm-tools"
    tool = resolve_tool(tool_arg)
    validator_identity = verify_validator_manifest(tool, timeout=timeout)

    try:
        data = component_path.read_bytes()
    except OSError as error:
        raise VerificationError(f"cannot read component: {error}") from error
    initial_digest = sha256_bytes(data)

    reject_forbidden_raw_markers(data)
    binary_scan = scan_component_binary(data, allow_v128=False)
    provenance = decode_embedded_provenance(
        binary_scan.provenance_payloads,
        expected_world=canonical_world,
    )
    reject_forbidden_core_imports(binary_scan.core_imports, contract=contract)
    enforce_binary_component_externs(
        binary_scan,
        contract=contract,
        enforce_complete_top_level=False,
    )
    mod_count, mem64_count = enforce_memory64_records(
        binary_scan.memories,
        core_module_count=len(binary_scan.core_module_ranges),
    )

    run_tool(
        tool,
        ["validate", "--features", WASM_TOOLS_VALIDATE_FEATURES_STRICT, str(component_path)],
        timeout=timeout,
    )
    wit_document = parse_json_output(
        run_tool(
            tool,
            ["component", "wit", "--json", str(component_path)],
            timeout=timeout,
        ),
        "component wit --json",
    )
    wit_report = verify_wit_json(
        wit_document,
        target_world=canonical_world,
        standalone_component=True,
        exact_world=False,
    )

    metadata = parse_json_output(
        run_tool(
            tool,
            ["metadata", "show", "--json", str(component_path)],
            timeout=timeout,
        ),
        "metadata show --json",
    )
    metadata_ranges = tuple(collect_metadata_module_ranges(metadata))
    if metadata_ranges != binary_scan.core_module_ranges:
        raise VerificationError(
            "core module range mismatch between wasm-tools metadata and direct binary scan "
            f"(metadata={metadata_ranges}, binary={binary_scan.core_module_ranges})"
        )

    assert_validator_unchanged(tool, validator_identity)
    if sha256_file(component_path) != initial_digest:
        raise VerificationError("component file changed during verification (TOCTOU)")

    return {
        "mode": "live-wasm-tools",
        "component": str(component_path),
        "sha256": initial_digest,
        "world": canonical_world,
        "wasm_tools": validator_identity["version_info"],
        "imports": wit_report["imports"],
        "exports": wit_report["exports"],
        "core_modules": mod_count,
        "memory64_memories": mem64_count,
        "provenance": provenance,
    }


# ---------------------------------------------------------------------------
# SHA-256 Content-Addressed Dynamic Wasm64 Bundle Manifest Verification
# ---------------------------------------------------------------------------


def validate_bundle_manifest_schema(manifest: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strictly validate all required fields and provenance of a bundle manifest."""
    if not isinstance(manifest, dict):
        raise VerificationError("bundle manifest must be a JSON object")
    expected_top = {"schema", "bundle", "provenance"}
    if set(manifest) != expected_top:
        missing = sorted(expected_top - set(manifest))
        extra = sorted(set(manifest) - expected_top)
        raise VerificationError(
            f"bundle manifest has invalid top-level fields (missing={missing}, unexpected={extra})"
        )
    if manifest["schema"] != BUNDLE_MANIFEST_SCHEMA:
        raise VerificationError(
            f"unsupported bundle manifest schema: expected {BUNDLE_MANIFEST_SCHEMA!r}, "
            f"got {manifest['schema']!r}"
        )

    bundle = manifest["bundle"]
    if not isinstance(bundle, dict):
        raise VerificationError("bundle manifest 'bundle' section must be an object")
    expected_bundle_keys = {
        "name",
        "version",
        "abi",
        "artifact",
        "sha256",
        "code_bytes",
        "min_linear_memory_bytes",
        "dependencies",
        "exports_python_module",
        "init_symbol",
        "symbols",
    }
    optional_bundle_keys = {"isa_extensions"}
    actual_bundle_keys = set(bundle)
    if not expected_bundle_keys.issubset(actual_bundle_keys) or not actual_bundle_keys.issubset(
        expected_bundle_keys | optional_bundle_keys
    ):
        missing = sorted(expected_bundle_keys - actual_bundle_keys)
        extra = sorted(actual_bundle_keys - (expected_bundle_keys | optional_bundle_keys))
        raise VerificationError(
            f"bundle descriptor has invalid fields (missing={missing}, unexpected={extra})"
        )

    if "isa_extensions" in bundle:
        isa_exts = bundle["isa_extensions"]
        if not isinstance(isa_exts, list):
            raise VerificationError("bundle isa_extensions must be a list of strings")
        seen_exts: set[str] = set()
        for ext in isa_exts:
            if not isinstance(ext, str) or ext not in ALLOWED_MANIFEST_ISA_EXTENSIONS:
                raise VerificationError(
                    f"bundle manifest declares forbidden or unknown ISA extension: {ext!r}"
                )
            if ext in seen_exts:
                raise VerificationError(f"duplicate bundle isa_extensions entry: {ext!r}")
            seen_exts.add(ext)

    name = bundle["name"]
    if not isinstance(name, str) or not BUNDLE_NAME_RE.fullmatch(name):
        raise VerificationError(f"invalid bundle name: {name!r}")

    version = bundle["version"]
    if (
        not isinstance(version, str)
        or not version
        or len(version) > 128
        or version != version.strip()
    ):
        raise VerificationError(f"invalid bundle version: {version!r}")

    abi = bundle["abi"]
    if not isinstance(abi, str) or abi not in BUNDLE_ALLOWED_ABIS:
        raise VerificationError(
            f"unsupported bundle ABI {abi!r}; expected one of {sorted(BUNDLE_ALLOWED_ABIS)}"
        )

    parse_sha256_lower(bundle["sha256"], "bundle sha256")

    code_bytes = bundle["code_bytes"]
    if not is_strict_int(code_bytes) or code_bytes <= 0:
        raise VerificationError(f"bundle code_bytes must be a positive integer, got {code_bytes!r}")

    min_mem = bundle["min_linear_memory_bytes"]
    if not is_strict_int(min_mem) or min_mem < 0:
        raise VerificationError(
            f"bundle min_linear_memory_bytes must be a non-negative integer, got {min_mem!r}"
        )

    deps = bundle["dependencies"]
    if not isinstance(deps, list):
        raise VerificationError("bundle dependencies must be a list")
    seen_deps: set[str] = set()
    for dep in deps:
        if not isinstance(dep, str) or not BUNDLE_NAME_RE.fullmatch(dep):
            raise VerificationError(f"invalid bundle dependency name: {dep!r}")
        if dep == name:
            raise VerificationError(f"bundle {name!r} cannot depend on itself")
        if dep in seen_deps:
            raise VerificationError(f"duplicate bundle dependency: {dep!r}")
        seen_deps.add(dep)

    py_mod = bundle["exports_python_module"]
    if py_mod is not None:
        if not isinstance(py_mod, str) or not PYTHON_MODULE_RE.fullmatch(py_mod):
            raise VerificationError(f"invalid exports_python_module: {py_mod!r}")
    elif abi == "wasm64-python-extension":
        raise VerificationError(
            "wasm64-python-extension bundle must declare a non-null exports_python_module"
        )

    init_symbol = bundle["init_symbol"]
    if init_symbol is not None and (
        not isinstance(init_symbol, str) or not C_SYMBOL_RE.fullmatch(init_symbol)
    ):
        raise VerificationError(f"invalid bundle init_symbol: {init_symbol!r}")

    symbols = bundle["symbols"]
    if not isinstance(symbols, list):
        raise VerificationError("bundle symbols must be a list")
    seen_symbols: set[str] = set()
    for sym in symbols:
        if not isinstance(sym, dict) or set(sym) != {"name", "table_index", "signature_hash"}:
            raise VerificationError(
                "bundle symbol entry must contain name, table_index, signature_hash"
            )
        sym_name = sym["name"]
        if not isinstance(sym_name, str) or not C_SYMBOL_RE.fullmatch(sym_name):
            raise VerificationError(f"invalid bundle symbol name: {sym_name!r}")
        if sym_name in seen_symbols:
            raise VerificationError(f"duplicate bundle symbol: {sym_name!r}")
        seen_symbols.add(sym_name)
        table_idx = sym["table_index"]
        sig_hash = sym["signature_hash"]
        if not is_strict_int(table_idx) or table_idx < 0 or table_idx >= (1 << 64):
            raise VerificationError(f"invalid table_index for symbol {sym_name!r}")
        if not is_strict_int(sig_hash) or sig_hash < 0 or sig_hash >= (1 << 64):
            raise VerificationError(f"invalid signature_hash for symbol {sym_name!r}")

    provenance = manifest["provenance"]
    if not isinstance(provenance, dict):
        raise VerificationError("bundle manifest 'provenance' section must be an object")
    expected_prov_keys = {
        "target",
        "wit_contract",
        "source_commit",
        "toolchain",
        "built_at_utc",
    }
    if set(provenance) != expected_prov_keys:
        missing = sorted(expected_prov_keys - set(provenance))
        extra = sorted(set(provenance) - expected_prov_keys)
        raise VerificationError(
            "bundle provenance missing or unexpected fields "
            f"(missing={missing}, unexpected={extra})"
        )
    if provenance["target"] != "wasm64-parru":
        raise VerificationError(
            f"bundle provenance target must be 'wasm64-parru', got {provenance['target']!r}"
        )
    if provenance["wit_contract"] != BUNDLE_LOADER_INTERFACE:
        raise VerificationError(
            f"bundle provenance wit_contract must be {BUNDLE_LOADER_INTERFACE!r}, "
            f"got {provenance['wit_contract']!r}"
        )
    commit = provenance["source_commit"]
    if not isinstance(commit, str) or not COMMIT_HEX_RE.fullmatch(commit):
        raise VerificationError(
            "bundle provenance source_commit must be a 40- or 64-char lowercase hex digest"
        )
    built_at = provenance["built_at_utc"]
    if not isinstance(built_at, str) or not ISO_UTC_RE.fullmatch(built_at):
        raise VerificationError(
            "bundle provenance built_at_utc must be ISO-8601 UTC "
            f"(YYYY-MM-DDTHH:MM:SSZ): {built_at!r}"
        )
    try:
        datetime.fromisoformat(built_at)
    except ValueError as error:
        raise VerificationError(
            f"bundle provenance built_at_utc is not a valid date: {built_at!r}"
        ) from error

    toolchain = provenance["toolchain"]
    if not isinstance(toolchain, dict) or set(toolchain) != {
        "compiler",
        "linker",
        "wasm_tools_version",
    }:
        raise VerificationError(
            "bundle provenance toolchain must contain exact keys: "
            "compiler, linker, wasm_tools_version"
        )
    for field_name in ("compiler", "linker", "wasm_tools_version"):
        val = toolchain[field_name]
        if not isinstance(val, str) or not val.strip():
            raise VerificationError(f"bundle provenance toolchain.{field_name} must be non-empty")
    wt_match = SEMVER_RE.match(toolchain["wasm_tools_version"])
    if wt_match is None:
        raise VerificationError(
            f"bundle provenance toolchain.wasm_tools_version is invalid: "
            f"{toolchain['wasm_tools_version']!r}"
        )
    wt_tuple = (
        int(wt_match.group("major")),
        int(wt_match.group("minor")),
        int(wt_match.group("patch")),
    )
    if wt_tuple < MIN_WASM_TOOLS_VERSION:
        raise VerificationError(
            f"bundle provenance wasm_tools_version {toolchain['wasm_tools_version']!r} "
            f"is below minimum {PINNED_WASM_TOOLS_VERSION}"
        )

    return bundle, provenance


def verify_bundle_manifest(
    manifest_path: Path,
    *,
    bundle_root: Path | None = None,
    expected_sha256: str | None = None,
    wasm_tools: str | None = None,
    allow_scientific_v128: bool = False,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Fail-closed verification of a SHA-256 content-addressed dynamic Wasm64 bundle."""
    canonical_manifest = canonical_regular_file(manifest_path, "bundle manifest")
    root = (
        canonical_directory(bundle_root, "bundle root")
        if bundle_root is not None
        else canonical_directory(canonical_manifest.parent, "bundle root")
    )
    if not canonical_manifest.is_relative_to(root):
        raise VerificationError("bundle manifest must reside inside bundle root")

    if expected_sha256 is not None:
        expected_sha256 = parse_sha256_lower(expected_sha256, "expected_sha256")

    try:
        manifest_raw = canonical_manifest.read_bytes()
        manifest_obj = json.loads(manifest_raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationError(f"cannot read bundle manifest JSON: {error}") from error

    bundle, provenance = validate_bundle_manifest_schema(manifest_obj)
    manifest_sha256 = parse_sha256_lower(bundle["sha256"], "bundle sha256")
    if expected_sha256 is not None and not hmac.compare_digest(manifest_sha256, expected_sha256):
        raise VerificationError(
            f"bundle digest mismatch against caller pin "
            f"(expected {expected_sha256}, manifest declares {manifest_sha256})"
        )

    artifact_path = resolve_relative_bundle_artifact(root, bundle["artifact"])
    try:
        artifact_bytes = artifact_path.read_bytes()
    except OSError as error:
        raise VerificationError(f"cannot read bundle artifact: {error}") from error

    if len(artifact_bytes) != bundle["code_bytes"]:
        raise VerificationError(
            f"bundle code_bytes mismatch: manifest declares {bundle['code_bytes']}, "
            f"actual file is {len(artifact_bytes)} bytes"
        )

    actual_sha256 = sha256_bytes(artifact_bytes)
    if not hmac.compare_digest(actual_sha256, manifest_sha256):
        raise VerificationError(
            f"bundle SHA-256 digest mismatch: manifest declares {manifest_sha256}, "
            f"actual artifact is {actual_sha256}"
        )

    manifest_exts = set(bundle.get("isa_extensions", []))
    effective_allow_v128 = bool(allow_scientific_v128 and "simd128" in manifest_exts)
    validate_features = (
        WASM_TOOLS_VALIDATE_FEATURES_SIMD128
        if effective_allow_v128
        else WASM_TOOLS_VALIDATE_FEATURES_STRICT
    )

    reject_forbidden_raw_markers(artifact_bytes)
    binary_scan = scan_component_binary(artifact_bytes, allow_v128=effective_allow_v128)
    contract = WORLD_CONTRACTS[BUNDLE_LOADER_INTERFACE]
    reject_forbidden_core_imports(binary_scan.core_imports, contract=contract)
    binary_imports, binary_exports = enforce_binary_component_externs(
        binary_scan,
        contract=contract,
        enforce_complete_top_level=True,
    )
    mod_count, mem64_count = enforce_memory64_records(
        binary_scan.memories,
        core_module_count=len(binary_scan.core_module_ranges),
    )

    embedded_provenance: dict[str, Any] | None = None
    if len(binary_scan.provenance_payloads) > 1:
        raise VerificationError(
            f"bundle contains {len(binary_scan.provenance_payloads)} duplicate "
            f"{PROVENANCE_SECTION_NAME!r} sections"
        )
    if len(binary_scan.provenance_payloads) == 1:
        embedded_provenance = decode_embedded_provenance(
            binary_scan.provenance_payloads,
            expected_world=BUNDLE_LOADER_INTERFACE,
        )
        if embedded_provenance["source_commit"] != provenance["source_commit"]:
            raise VerificationError(
                "bundle embedded provenance source_commit does not match manifest provenance"
            )

    mode = "hermetic-binary"
    wit_imports: list[str] = binary_imports
    wit_exports: list[str] = binary_exports
    if wasm_tools is not None:
        tool = resolve_tool(wasm_tools)
        validator_identity = verify_validator_manifest(tool, timeout=timeout)
        run_tool(
            tool,
            ["validate", "--features", validate_features, str(artifact_path)],
            timeout=timeout,
        )
        wit_document = parse_json_output(
            run_tool(
                tool,
                ["component", "wit", "--json", str(artifact_path)],
                timeout=timeout,
            ),
            "component wit --json",
        )
        wit_report = verify_wit_json(
            wit_document,
            target_world=BUNDLE_LOADER_INTERFACE,
            standalone_component=True,
            exact_world=False,
        )
        metadata = parse_json_output(
            run_tool(
                tool,
                ["metadata", "show", "--json", str(artifact_path)],
                timeout=timeout,
            ),
            "metadata show --json",
        )
        metadata_ranges = tuple(collect_metadata_module_ranges(metadata))
        if metadata_ranges != binary_scan.core_module_ranges:
            raise VerificationError(
                "bundle core module range mismatch between wasm-tools metadata and direct scan"
            )
        assert_validator_unchanged(tool, validator_identity)
        raw_imports = wit_report["imports"]
        raw_exports = wit_report["exports"]
        wit_imports = [str(item) for item in raw_imports] if isinstance(raw_imports, list) else []
        wit_exports = [str(item) for item in raw_exports] if isinstance(raw_exports, list) else []
        mode = "live-wasm-tools"

    # TOCTOU re-checks on both artifact and manifest after verification completes.
    if not hmac.compare_digest(sha256_file(artifact_path), actual_sha256):
        raise VerificationError("bundle artifact changed during verification (TOCTOU)")
    if canonical_manifest.read_bytes() != manifest_raw:
        raise VerificationError("bundle manifest changed during verification (TOCTOU)")

    return {
        "mode": mode,
        "manifest": str(canonical_manifest),
        "artifact": str(artifact_path),
        "name": bundle["name"],
        "version": bundle["version"],
        "abi": bundle["abi"],
        "sha256": actual_sha256,
        "code_bytes": len(artifact_bytes),
        "core_modules": mod_count,
        "memory64_memories": mem64_count,
        "isa_extensions": sorted(manifest_exts),
        "v128_enabled": effective_allow_v128,
        "imports": wit_imports,
        "exports": wit_exports,
        "provenance": provenance,
        "embedded_provenance": embedded_provenance,
    }


# ---------------------------------------------------------------------------
# WIT Path Verification Entrypoint (Live wasm-tools or Hermetic WIT Parser)
# ---------------------------------------------------------------------------


def verify_wit_path(
    wit_path: Path,
    *,
    target_world: str | None = None,
    mode: str = "auto",
    wasm_tools: str | None = None,
    require_authenticated_wasm_tools: bool = False,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Verify a WIT directory, `.wit` file, or pre-decoded WIT `.json` graph."""
    if mode not in {"auto", "live", "hermetic"}:
        raise VerificationError(f"invalid WIT verification mode: {mode!r}")

    candidate = Path(os.path.abspath(wit_path))
    if candidate.is_file() and candidate.suffix == ".json":
        canonical = canonical_regular_file(candidate, "WIT JSON")
        try:
            document = json.loads(canonical.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise VerificationError(f"cannot parse WIT JSON {canonical}: {error}") from error
        report = verify_wit_json(
            document,
            target_world=target_world,
            standalone_component=False,
            exact_world=True,
        )
        return {"mode": "hermetic-wit-json", "path": str(canonical), **report}

    wit_files = collect_wit_files(wit_path)
    selected_tool: str | None = None
    if mode != "hermetic":
        if wasm_tools is not None:
            selected_tool = resolve_tool(wasm_tools)
        else:
            env_tool = os.environ.get("WASM_TOOLS")
            if env_tool is not None and env_tool != "":
                selected_tool = resolve_tool(env_tool)
            else:
                default_tool = default_patched_wasm_tools_path()
                if default_tool is not None:
                    selected_tool = resolve_tool(str(default_tool))
                elif shutil.which("wasm-tools") is not None:
                    selected_tool = resolve_tool("wasm-tools")
        if mode == "live" and selected_tool is None:
            raise VerificationError(
                f"live WIT verification requested but wasm-tools {PINNED_WASM_TOOLS_VERSION} "
                "was not found"
            )

    if selected_tool is not None:
        tool_path = Path(selected_tool)
        manifest_candidate = tool_path.parent / VALIDATOR_MANIFEST_NAME
        has_manifest = manifest_candidate.exists() or manifest_candidate.is_symlink()
        validator_identity: dict[str, str] | None = None
        if require_authenticated_wasm_tools or has_manifest:
            validator_identity = verify_validator_manifest(selected_tool, timeout=timeout)
            tool_version = validator_identity["version_info"]
        else:
            tool_version = check_tool_min_version(selected_tool, timeout=timeout)

        document = parse_json_output(
            run_tool(
                selected_tool,
                ["component", "wit", "--json", str(candidate)],
                timeout=timeout,
            ),
            "component wit --json",
        )
        report = verify_wit_json(
            document,
            target_world=target_world,
            standalone_component=False,
            exact_world=True,
        )
        if validator_identity is not None:
            assert_validator_unchanged(selected_tool, validator_identity)
        return {
            "mode": "live-wasm-tools",
            "wasm_tools": tool_version,
            "path": str(candidate),
            "wit_files": len(wit_files),
            **report,
        }

    document = parse_wit_sources_to_json(wit_files)
    report = verify_wit_json(
        document,
        target_world=target_world,
        standalone_component=False,
        exact_world=True,
    )
    return {
        "mode": "hermetic-wit-parser",
        "path": str(candidate),
        "wit_files": len(wit_files),
        **report,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fail-closed Parru verifier for non-POSIX WASI 0.3.3 components, "
            "memory64-only worlds, user-world single-import isolation, and SHA-256 bundles."
        )
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    comp = subparsers.add_parser(
        "component",
        help="Verify a binary WebAssembly component using authenticated wasm-tools + binary scan",
    )
    comp.add_argument("path", type=Path, help="component .wasm binary to verify")
    comp.add_argument(
        "--world",
        required=True,
        help=("target world (kernel-world, l4-os-component, user-world, bundle, or full WIT name)"),
    )
    comp.add_argument("--wasm-tools", default=None, help="path to authenticated wasm-tools")
    comp.add_argument("--tool-timeout-seconds", type=float, default=120.0)
    comp.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")

    wit = subparsers.add_parser(
        "wit",
        help="Verify a WIT directory (e.g. wit/runtime), .wit file, or WIT JSON graph",
    )
    wit.add_argument("path", type=Path, help="WIT directory, .wit file, or .json graph")
    wit.add_argument(
        "--world",
        default=None,
        help="specific world to verify (omit to verify all worlds + bundle loader)",
    )
    wit.add_argument("--mode", choices=("auto", "live", "hermetic"), default="auto")
    wit.add_argument("--wasm-tools", default=None, help="path to wasm-tools binary")
    wit.add_argument(
        "--require-authenticated-wasm-tools",
        action="store_true",
        help="require Parru wasm-tools-validator.json authentication for live WIT parsing",
    )
    wit.add_argument("--tool-timeout-seconds", type=float, default=120.0)
    wit.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")

    wat = subparsers.add_parser(
        "wat",
        help="Hermetically verify a WAT component artifact",
    )
    wat.add_argument("path", type=Path, help="component .wat file to verify")
    wat.add_argument("--world", required=True, help="target world")
    wat.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")

    desc = subparsers.add_parser(
        "descriptor",
        help="Hermetically verify a structured JSON component descriptor",
    )
    desc.add_argument("path", type=Path, help="JSON component descriptor to verify")
    desc.add_argument("--world", default=None, help="optional expected target world")
    desc.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")

    bundle = subparsers.add_parser(
        "bundle",
        help="Verify a SHA-256 content-addressed dynamic Wasm64 library bundle manifest",
    )
    bundle.add_argument("manifest", type=Path, help="bundle manifest JSON file")
    bundle.add_argument("--bundle-root", type=Path, default=None, help="canonical bundle root dir")
    bundle.add_argument(
        "--expected-sha256", default=None, help="expected 64-char lowercase SHA-256"
    )
    bundle.add_argument(
        "--wasm-tools",
        default=None,
        help="optional authenticated wasm-tools for live validation of the bundle binary",
    )
    bundle.add_argument(
        "--allow-scientific-v128",
        action="store_true",
        default=False,
        help=(
            "allow fixed-width portable v128 SIMD when the bundle manifest also "
            'declares "isa_extensions": ["simd128"]'
        ),
    )
    bundle.add_argument("--tool-timeout-seconds", type=float, default=120.0)
    bundle.add_argument("--json", action="store_true", dest="as_json", help="emit JSON report")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)

    try:
        if args.command == "component":
            report = verify_component_binary(
                args.path,
                target_world=args.world,
                wasm_tools=args.wasm_tools,
                timeout=args.tool_timeout_seconds,
            )
        elif args.command == "wit":
            report = verify_wit_path(
                args.path,
                target_world=args.world,
                mode=args.mode,
                wasm_tools=args.wasm_tools,
                require_authenticated_wasm_tools=args.require_authenticated_wasm_tools,
                timeout=args.tool_timeout_seconds,
            )
        elif args.command == "wat":
            canonical_wat = canonical_regular_file(args.path, "WAT artifact")
            report = verify_wat(canonical_wat.read_text(encoding="utf-8"), target_world=args.world)
            report["path"] = str(canonical_wat)
        elif args.command == "descriptor":
            canonical_desc = canonical_regular_file(args.path, "component descriptor")
            try:
                decoded = json.loads(canonical_desc.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
                raise VerificationError(f"cannot read component descriptor: {error}") from error
            report = verify_component_descriptor(decoded, target_world=args.world)
            report["path"] = str(canonical_desc)
        elif args.command == "bundle":
            report = verify_bundle_manifest(
                args.manifest,
                bundle_root=args.bundle_root,
                expected_sha256=args.expected_sha256,
                wasm_tools=args.wasm_tools,
                allow_scientific_v128=args.allow_scientific_v128,
                timeout=args.tool_timeout_seconds,
            )
        else:
            raise VerificationError(f"unknown subcommand: {args.command!r}")
    except VerificationError as error:
        print(f"REJECT: {error}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"PASS: {args.command} ({report.get('mode', 'verified')})")
        for key in ("world", "name", "sha256", "core_modules", "memory64_memories"):
            if key in report:
                print(f"  {key}: {report[key]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
