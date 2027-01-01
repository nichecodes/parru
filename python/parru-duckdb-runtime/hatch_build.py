"""Custom Hatchling wheel build hook for `parru-duckdb-runtime`.

Streams the verified platform DuckDB 2.0.1 shared library directly into the
wheel via `force_include` (leaving `src/` untouched), sets `pure_python = False`,
and emits a platform-specific wheel tag (`py3-none-linux_x86_64` or
`py3-none-macosx_<major>_0_arm64`, never `py3-none-any`). Editable builds
return immediately without staging binaries.
"""

import hashlib
import json
import os
import platform
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, override
lazy from collections.abc import Mapping

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

_MAX_WHEEL_LIB_BYTES: int = 100 * 1024 * 1024
_MIN_WHEEL_LIB_BYTES: int = 1 * 1024 * 1024
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ZERO_SHA256: str = "0" * 64
_EXPECTED_PLATFORMS: frozenset[str] = frozenset({"linux_x86_64", "darwin_arm64"})
_DARWIN_UPSTREAM_LIB_SHA256: str = (
    "3a6cdbca6264639ac578f0a7ec34cc5548f4fe2094e6270c8292ca8c8e86a57f"
)
_DARWIN_UPSTREAM_RUNNER_NEEDLE: bytes = b"/Users/runner"
_DARWIN_UPSTREAM_RUNNER_PATHS: dict[int, bytes] = {
    0x2B423E0: (
        b"/Users/runner/work/duckdb/duckdb/build/release/src/storage/"
        b"external_file_cache/../../../../../src/storage/"
        b"external_file_cache/external_file_cache.cpp"
    ),
    0x2B46630: (
        b"/Users/runner/work/duckdb/duckdb/build/release/src/storage/"
        b"table/../../../../../src/storage/table/row_group_collection.cpp"
    ),
}
_RUNNER_EXEMPT_ORIGINS: frozenset[str] = frozenset({"fixed_runner", "home"})
_MACOS_TARGET_RE = re.compile(r"^(\d+)\.(\d+)$")
_READELF_DYN_RE = re.compile(r"^\s*0x[0-9a-fA-F]+\s+\((?P<tag>[A-Z0-9_]+)\)\s+(?P<rest>.*)$")
_BRACKET_VAL_RE = re.compile(r"\[(?P<val>[^\]]*)\]")
_GLIBC_VER_RE = re.compile(r"\bGLIBC_(\d+(?:\.\d+)+)\b")
_GLIBCXX_VER_RE = re.compile(r"\bGLIBCXX_(\d+(?:\.\d+)+)\b")
_MACOS_MINOS_RE = re.compile(r"^\s*minos\s+(\d+)\.(\d+)(?:\.(\d+))?\s*$")
_MACOS_VER_RE = re.compile(r"^\s*version\s+(\d+)\.(\d+)(?:\.(\d+))?\s*$")
_MACOS_PLATFORM_RE = re.compile(r"^\s*platform\s+(\S+)\s*$")
_MACOS_CMD_RE = re.compile(r"^\s*cmd\s+(\S+)\s*$")


def _locale_c_env() -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def _distinct_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise RuntimeError(f"duplicate JSON key {key!r} in DUCKDB_ABI.json")
        out[key] = val
    return out


def _validate_sha256_pin(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or _HEX64_RE.fullmatch(value) is None or value == _ZERO_SHA256:
        raise RuntimeError(
            f"DUCKDB_ABI.json must pin a non-zero lowercase 64-hex {label}, got {value!r}"
        )
    return value


def _validate_abi_manifest(abi: dict[str, Any]) -> dict[str, dict[str, Any]]:
    platforms = abi.get("platforms")
    if not isinstance(platforms, dict):
        raise RuntimeError("DUCKDB_ABI.json missing platforms table")
    validated: dict[str, dict[str, Any]] = {}
    for plat_key in sorted(_EXPECTED_PLATFORMS):
        spec = platforms.get(plat_key)
        if not isinstance(spec, dict):
            raise RuntimeError(f"invalid or missing {plat_key} spec in DUCKDB_ABI.json")
        _validate_sha256_pin(spec.get("library_sha256"), label=f"{plat_key}.library_sha256")
        _validate_sha256_pin(spec.get("archive_sha256"), label=f"{plat_key}.archive_sha256")
        validated[plat_key] = spec
    return validated


def _forbidden_host_tokens(
    project_root: Path,
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[bytes, frozenset[str]]:
    env_src = os.environ if base_env is None else base_env
    origins: dict[bytes, set[str]] = {}

    def _add(raw_path: str, origin: str) -> None:
        cleaned = raw_path.strip().rstrip("/")
        if not cleaned or cleaned == "/":
            return
        origins.setdefault(cleaned.encode("utf-8"), set()).add(origin)

    _add("/Users/runner", "fixed_runner")
    _add("/home/", "strict")
    _add(Path.home().as_posix(), "home")
    _add(Path.home().resolve().as_posix(), "home")
    _add(project_root.as_posix(), "strict")
    _add(project_root.resolve().as_posix(), "strict")
    _add(project_root.parent.parent.as_posix(), "strict")
    _add(project_root.parent.parent.resolve().as_posix(), "strict")
    _add(Path(sys.prefix).as_posix(), "strict")
    _add(Path(sys.prefix).resolve().as_posix(), "strict")
    for env_var in ("RUNNER_TEMP", "CARGO_HOME", "RUSTUP_HOME", "VIRTUAL_ENV"):
        val = env_src.get(env_var, "").strip()
        if val:
            _add(val, "strict")
            p = Path(val)
            if p.exists():
                _add(p.resolve().as_posix(), "strict")
    return {token: frozenset(tags) for token, tags in sorted(origins.items())}


def _matches_upstream_runner_paths(data: bytes) -> bool:
    return data.count(_DARWIN_UPSTREAM_RUNNER_NEEDLE) == len(_DARWIN_UPSTREAM_RUNNER_PATHS) and all(
        offset > 0 and data.startswith(b"\x00" + path + b"\x00", offset - 1)
        for offset, path in _DARWIN_UPSTREAM_RUNNER_PATHS.items()
    )


def _check_library_host_paths(
    raw_bytes: bytes,
    *,
    path: Path,
    plat_key: str,
    actual_sha: str,
    expected_sha: str,
    tokens: Mapping[bytes, frozenset[str]],
) -> None:
    allow_runner_exemption = (
        plat_key == "darwin_arm64"
        and path.name == "libduckdb.dylib"
        and actual_sha == expected_sha == _DARWIN_UPSTREAM_LIB_SHA256
        and _matches_upstream_runner_paths(raw_bytes)
    )
    for token, origins in sorted(tokens.items()):
        if token not in raw_bytes:
            continue
        if (
            allow_runner_exemption
            and token == _DARWIN_UPSTREAM_RUNNER_NEEDLE
            and origins <= _RUNNER_EXEMPT_ORIGINS
        ):
            continue
        raise RuntimeError(f"forbidden host path token {token!r} found in {path}")


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    return tuple(int(part) for part in raw.strip().split("."))


def _parse_macos_deployment_target(raw: str, min_floor: tuple[int, int]) -> tuple[int, int]:
    match = _MACOS_TARGET_RE.fullmatch(raw.strip())
    if match is None:
        raise RuntimeError(
            f"invalid MACOSX_DEPLOYMENT_TARGET {raw!r}: expected canonical MAJOR.MINOR (no patch)"
        )
    major, minor = int(match.group(1)), int(match.group(2))
    if major >= 11 and minor != 0:
        raise RuntimeError(
            f"non-canonical MACOSX_DEPLOYMENT_TARGET {raw!r}: macOS >= 11 wheel tags require "
            f"minor version 0 (e.g. '{major}.0')"
        )
    if (major, minor) < min_floor:
        raise RuntimeError(
            f"MACOSX_DEPLOYMENT_TARGET {major}.{minor} is below required floor "
            f"{min_floor[0]}.{min_floor[1]}"
        )
    return (major, minor)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_abi_manifest(root: Path) -> dict[str, Any]:
    abi_path = root / "src" / "parru_duckdb_runtime" / "DUCKDB_ABI.json"
    if not abi_path.is_file():
        raise RuntimeError(f"missing DUCKDB_ABI.json: {abi_path}")
    raw = json.loads(
        abi_path.read_text(encoding="utf-8"),
        object_pairs_hook=_distinct_json_pairs,
    )
    if not isinstance(raw, dict):
        raise RuntimeError(f"malformed DUCKDB_ABI.json: {abi_path}")
    _validate_abi_manifest(raw)
    return raw


def _resolve_platform_spec(abi: dict[str, Any]) -> tuple[str, str, str, dict[str, Any]]:
    machine = platform.machine().lower()
    platforms = _validate_abi_manifest(abi)

    if sys.platform == "linux" and machine in {"x86_64", "amd64"}:
        spec = platforms["linux_x86_64"]
        tag = str(spec["wheel_platform_tag"])
        return ("linux_x86_64", tag, str(spec["library_filename"]), spec)

    if sys.platform == "darwin" and machine in {"arm64", "aarch64"}:
        spec = platforms["darwin_arm64"]
        floor_raw = str(spec.get("min_macos_version", "15.0"))
        floor_pair = _parse_macos_deployment_target(floor_raw, (11, 0))
        deploy_raw = os.environ.get("MACOSX_DEPLOYMENT_TARGET", floor_raw)
        major, minor = _parse_macos_deployment_target(deploy_raw, floor_pair)
        tag = f"macosx_{major}_{minor}_arm64"
        return ("darwin_arm64", tag, str(spec["library_filename"]), spec)

    raise RuntimeError(
        f"unsupported platform for parru-duckdb-runtime wheel build: "
        f"sys.platform={sys.platform!r}, machine={machine!r}"
    )


def _locate_source_library(filename: str) -> Path:
    explicit_file = os.environ.get("PARRU_DUCKDB_STAGE_LIB", "").strip()
    if explicit_file:
        return Path(explicit_file)
    for env_var in ("PARRU_DUCKDB_LIB_DIR", "DUCKDB_LIB_DIR"):
        raw_dir = os.environ.get(env_var, "").strip()
        if raw_dir:
            return Path(raw_dir) / filename
    raise RuntimeError(
        f"cannot build parru-duckdb-runtime standard wheel without {filename}: "
        "set PARRU_DUCKDB_STAGE_LIB, PARRU_DUCKDB_LIB_DIR, or DUCKDB_LIB_DIR"
    )


def _parse_readelf_dynamic(path: Path) -> dict[str, list[str]]:
    proc = subprocess.run(
        ["readelf", "-dW", str(path)],
        capture_output=True,
        text=True,
        env=_locale_c_env(),
        check=True,
    )
    entries: dict[str, list[str]] = {"SONAME": [], "NEEDED": [], "RPATH": [], "RUNPATH": []}
    for line in proc.stdout.splitlines():
        match = _READELF_DYN_RE.match(line)
        if match is None:
            continue
        tag = match.group("tag")
        if tag not in entries:
            continue
        val_match = _BRACKET_VAL_RE.search(match.group("rest"))
        if val_match is None or not val_match.group("val"):
            raise RuntimeError(f"unparseable ELF {tag} entry in {path}: {line!r}")
        entries[tag].append(val_match.group("val"))
    return entries


def _verify_linux_elf(path: Path, spec: dict[str, Any]) -> None:
    expected_soname = str(spec["loader_id"])
    with path.open("rb") as handle:
        header = handle.read(64)
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise RuntimeError(f"not an ELF shared library: {path}")
    ei_class, ei_data = header[4], header[5]
    if ei_class != 2 or ei_data != 1:
        raise RuntimeError(f"expected 64-bit little-endian ELF: {path}")
    e_type, e_machine = struct.unpack_from("<HH", header, 16)
    if e_type != 3 or e_machine != 62:
        raise RuntimeError(
            f"expected x86_64 ET_DYN shared object (got e_type={e_type}, e_machine={e_machine}): "
            f"{path}"
        )

    dyn = _parse_readelf_dynamic(path)
    if dyn["SONAME"] != [expected_soname]:
        raise RuntimeError(
            f"expected exact ELF SONAME [{expected_soname}] in {path}, got {dyn['SONAME']!r}"
        )
    if dyn["RPATH"] or dyn["RUNPATH"]:
        raise RuntimeError(
            f"libduckdb.so must not carry RPATH/RUNPATH entries: "
            f"RPATH={dyn['RPATH']!r}, RUNPATH={dyn['RUNPATH']!r}"
        )
    for dep in dyn["NEEDED"]:
        if "libpython" in dep.lower() or "/" in dep:
            raise RuntimeError(f"disallowed DT_NEEDED entry in {path}: {dep!r}")

    ver_out = subprocess.check_output(
        ["readelf", "--version-info", "--wide", str(path)],
        text=True,
        env=_locale_c_env(),
    )
    max_glibc = _parse_version_tuple(str(spec["max_glibc"]))
    max_glibcxx = _parse_version_tuple(str(spec["max_glibcxx"]))
    for raw_v in _GLIBC_VER_RE.findall(ver_out):
        if _parse_version_tuple(raw_v) > max_glibc:
            raise RuntimeError(f"{path} requires GLIBC_{raw_v} > declared ceiling {max_glibc}")
    for raw_v in _GLIBCXX_VER_RE.findall(ver_out):
        if _parse_version_tuple(raw_v) > max_glibcxx:
            raise RuntimeError(f"{path} requires GLIBCXX_{raw_v} > declared ceiling {max_glibcxx}")


def _extract_macos_load_command_blocks(otool_l_output: str) -> list[list[str]]:
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in otool_l_output.splitlines():
        if line.startswith("Load command "):
            if current is not None:
                blocks.append(current)
            current = [line]
        elif current is not None:
            current.append(line)
    if current is not None:
        blocks.append(current)
    return blocks


def _verify_macos_macho(path: Path, expected_id: str, deploy_target: tuple[int, int]) -> None:
    with path.open("rb") as handle:
        magic = handle.read(4)
    valid_magics = {
        b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64 (little-endian)
        b"\xca\xfe\xba\xbe",  # FAT_MAGIC (universal)
        b"\xbe\xba\xfe\xca",  # FAT_CIGAM
        b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64
    }
    if magic not in valid_magics:
        raise RuntimeError(f"not a Mach-O 64-bit/universal dylib: {path}")

    env = _locale_c_env()
    hdr_out = subprocess.check_output(
        ["/usr/bin/otool", "-hv", "-arch", "arm64", str(path)], text=True, env=env
    )
    if "ARM64" not in hdr_out or "DYLIB" not in hdr_out:
        raise RuntimeError(f"expected Mach-O arm64 MH_DYLIB slice in {path}, got:\n{hdr_out}")

    id_out = subprocess.check_output(
        ["/usr/bin/otool", "-D", "-arch", "arm64", str(path)], text=True, env=env
    )
    id_lines = [ln.strip() for ln in id_out.splitlines()[1:] if ln.strip()]
    if id_lines != [expected_id]:
        raise RuntimeError(
            f"expected exact arm64 LC_ID_DYLIB [{expected_id!r}] in {path}, got {id_lines!r}"
        )

    deps_out = subprocess.check_output(
        ["/usr/bin/otool", "-L", "-arch", "arm64", str(path)], text=True, env=env
    )
    for dep_line in deps_out.splitlines()[1:]:
        dep_path = dep_line.strip().split(" (compatibility version", 1)[0].strip()
        if not dep_path or dep_path == expected_id:
            continue
        low = dep_path.lower()
        if "libpython" in low or "python.framework" in low:
            raise RuntimeError(f"disallowed Python linkage in {path}: {dep_path!r}")
        if dep_path.startswith(("/Users/", "/var/folders/", "/opt/homebrew/", "/usr/local/")):
            raise RuntimeError(f"disallowed host-specific dylib dependency in {path}: {dep_path!r}")

    load_out = subprocess.check_output(
        ["/usr/bin/otool", "-l", "-arch", "arm64", str(path)], text=True, env=env
    )
    macos_minos_found: list[tuple[int, int, int]] = []
    for block in _extract_macos_load_command_blocks(load_out):
        cmd_name: str | None = None
        for line in block[1:]:
            cmd_match = _MACOS_CMD_RE.match(line)
            if cmd_match is not None:
                cmd_name = str(cmd_match.group(1))
                break
        if cmd_name == "LC_RPATH":
            raise RuntimeError(f"libduckdb.dylib must not carry LC_RPATH: {path}")
        if cmd_name == "LC_BUILD_VERSION":
            plat_val: str | None = None
            minos_tuple: tuple[int, int, int] | None = None
            for line in block[1:]:
                pm = _MACOS_PLATFORM_RE.match(line)
                if pm is not None:
                    plat_val = str(pm.group(1)).lower()
                mm = _MACOS_MINOS_RE.match(line)
                if mm is not None:
                    minos_tuple = (int(mm.group(1)), int(mm.group(2)), int(mm.group(3) or "0"))
            if plat_val in {"1", "macos"} and minos_tuple is not None:
                macos_minos_found.append(minos_tuple)
        elif cmd_name == "LC_VERSION_MIN_MACOSX":
            for line in block[1:]:
                vm = _MACOS_VER_RE.match(line)
                if vm is not None:
                    macos_minos_found.append(
                        (int(vm.group(1)), int(vm.group(2)), int(vm.group(3) or "0"))
                    )

    if not macos_minos_found:
        raise RuntimeError(
            f"no macOS LC_BUILD_VERSION or LC_VERSION_MIN_MACOSX command found in {path}"
        )
    target_triple = (deploy_target[0], deploy_target[1], 0)
    for minos in macos_minos_found:
        if minos > target_triple:
            raise RuntimeError(
                f"libduckdb.dylib minos {minos[0]}.{minos[1]}.{minos[2]} exceeds wheel target "
                f"{deploy_target[0]}.{deploy_target[1]}"
            )


def _verify_library(
    path: Path,
    *,
    project_root: Path,
    plat_key: str,
    plat_tag: str,
    spec: dict[str, Any],
) -> Path:
    if plat_key not in _EXPECTED_PLATFORMS:
        raise RuntimeError(f"unsupported DuckDB runtime platform key: {plat_key!r}")

    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"refusing symlinked DuckDB library: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"DuckDB library is not a regular file: {path}")
    if (st.st_mode & stat.S_IWOTH) != 0:
        raise RuntimeError(f"refusing world-writable DuckDB library: {path}")
    if not (_MIN_WHEEL_LIB_BYTES < st.st_size < _MAX_WHEEL_LIB_BYTES):
        raise RuntimeError(f"unexpected DuckDB library size {st.st_size} bytes: {path}")

    expected_sha = _validate_sha256_pin(
        spec.get("library_sha256"),
        label=f"{plat_key}.library_sha256",
    )
    _validate_sha256_pin(
        spec.get("archive_sha256"),
        label=f"{plat_key}.archive_sha256",
    )

    raw_bytes = path.read_bytes()
    if not (_MIN_WHEEL_LIB_BYTES < len(raw_bytes) < _MAX_WHEEL_LIB_BYTES):
        raise RuntimeError(f"unexpected DuckDB library size {len(raw_bytes)} bytes: {path}")
    actual_sha = _sha256_bytes(raw_bytes)
    if actual_sha != expected_sha:
        raise RuntimeError(
            f"DuckDB library SHA-256 mismatch for {path}: expected {expected_sha}, got {actual_sha}"
        )

    _check_library_host_paths(
        raw_bytes,
        path=path,
        plat_key=plat_key,
        actual_sha=actual_sha,
        expected_sha=expected_sha,
        tokens=_forbidden_host_tokens(project_root),
    )

    if plat_key == "linux_x86_64":
        _verify_linux_elf(path, spec)
    elif plat_key == "darwin_arm64":
        parts = plat_tag.split("_")
        deploy_target = (int(parts[1]), int(parts[2]))
        _verify_macos_macho(path, str(spec["loader_id"]), deploy_target)

    return path.resolve(strict=True)


class CustomBuildHook(BuildHookInterface[Any]):
    """Inject verified platform `libduckdb.{so,dylib}` into standard wheels only."""

    @override
    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if version == "editable":
            return
        if version != "standard":
            raise RuntimeError(f"unsupported parru-duckdb-runtime wheel build version: {version!r}")

        project_root = Path(self.root)
        abi = _load_abi_manifest(project_root)
        plat_key, plat_tag, filename, spec = _resolve_platform_spec(abi)
        if plat_tag == "any":
            raise RuntimeError("parru-duckdb-runtime must never emit a py3-none-any tag")

        src_lib = _locate_source_library(filename)
        verified_lib = _verify_library(
            src_lib,
            project_root=project_root,
            plat_key=plat_key,
            plat_tag=plat_tag,
            spec=spec,
        )

        build_data["pure_python"] = False
        build_data["infer_tag"] = False
        build_data["tag"] = f"py3-none-{plat_tag}"
        force_include = build_data.setdefault("force_include", {})
        force_include[str(verified_lib)] = f"parru_duckdb_runtime/{filename}"
