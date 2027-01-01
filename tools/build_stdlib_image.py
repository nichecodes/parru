#!/usr/bin/env python3
"""Build and verify Parru's authenticated CPython standard-library image."""

import argparse
import contextlib
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
lazy from collections.abc import Iterable

SCHEMA = "parru.stdlib-image.v1"
CENSUS_SCHEMA = "parru.stdlib-module-census.v1"
GUEST_PREFIX = "/usr/local/lib/python3.15"
ARCHIVE_PREFIX = "Python-3.15.3"
LIB_PREFIX = f"{ARCHIVE_PREFIX}/Lib"
DOC_PREFIX = f"{ARCHIVE_PREFIX}/Doc/library"
LOCK_PATH = (
    Path(__file__).resolve().parents[1] / "guest" / "cpython" / "provenance" / "versions.env"
)
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 20_000
MAX_IMAGE_FILES = 10_000
MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_SUPPORT_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_PATH_BYTES = 1_024
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
MAX_CENSUS_BYTES = 32 * 1024 * 1024
MODULE_DIRECTIVE = re.compile(
    r"^\s*\.\.\s+(module|currentmodule)::\s+([A-Za-z_][A-Za-z0-9_.]*)\s*$"
)
STDLIB_NATIVE = re.compile(r"^@MODULE_[A-Z0-9_]+_TRUE@([A-Za-z_][A-Za-z0-9_]*)\s")
FROZEN_ENTRY = re.compile(r'^\s*\{"([A-Za-z_][A-Za-z0-9_.]*)",\s*_Py_M__')
INITTAB_ENTRY = re.compile(
    r'^\s*\{"([A-Za-z_][A-Za-z0-9_]*)",\s*(?:[A-Za-z_][A-Za-z0-9_]*|NULL)\s*\},'
)
MODULE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ImageError(Exception):
    """The source archive or built image violates Parru's contract."""


@dataclass(frozen=True)
class SourceIdentity:
    version: str
    tag: str
    commit: str
    archive: str
    archive_sha256: str

    @property
    def cache_tag(self) -> str:
        major, minor, _ = self.version.split(".")
        return f"cpython-{major}{minor}"


@dataclass(frozen=True)
class ArchiveInputs:
    image_files: dict[str, tuple[bytes, int]]
    support_files: dict[str, bytes]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _load_identity(lock_path: Path = LOCK_PATH) -> SourceIdentity:
    try:
        raw = lock_path.read_text(encoding="utf-8")
    except OSError as error:
        raise ImageError(f"cannot read CPython lock {lock_path}: {error}") from error
    values: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise ImageError(f"malformed assignment in CPython lock: {line!r}")
        key, value = stripped.split("=", 1)
        if not key or not value or key in values:
            raise ImageError(f"malformed or duplicate CPython lock key: {key!r}")
        values[key] = value
    required = {
        "CPYTHON_VERSION",
        "CPYTHON_TAG",
        "CPYTHON_COMMIT",
        "CPYTHON_ARCHIVE",
        "CPYTHON_SHA256",
    }
    missing = sorted(required - values.keys())
    if missing:
        raise ImageError("CPython lock is missing: " + ", ".join(missing))
    identity = SourceIdentity(
        version=values["CPYTHON_VERSION"],
        tag=values["CPYTHON_TAG"],
        commit=values["CPYTHON_COMMIT"],
        archive=values["CPYTHON_ARCHIVE"],
        archive_sha256=values["CPYTHON_SHA256"],
    )
    if identity.version != "3.15.3" or identity.tag != "v3.15.3":
        raise ImageError("stdlib image requires exact CPython 3.15.3 locks")
    if identity.archive != "Python-3.15.3.tar.xz":
        raise ImageError("stdlib image requires exact Python-3.15.3.tar.xz archive name")
    if not re.fullmatch(r"[0-9a-f]{40}", identity.commit):
        raise ImageError("CPython commit lock must be a full lowercase Git object ID")
    if not HEX_SHA256.fullmatch(identity.archive_sha256):
        raise ImageError("CPython archive lock must be a lowercase SHA-256 digest")
    if identity.cache_tag != "cpython-315":
        raise ImageError("unexpected CPython cache tag")
    return identity


def _safe_archive_name(name: str) -> PurePosixPath:
    if not name or "\x00" in name or len(name.encode("utf-8")) > MAX_PATH_BYTES:
        raise ImageError(f"invalid archive member path: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ImageError(f"unsafe archive member path: {name!r}")
    if path.parts[0] != ARCHIVE_PREFIX:
        raise ImageError(f"archive member is outside {ARCHIVE_PREFIX}: {name!r}")
    return path


def _read_archive(
    archive: Path,
    identity: SourceIdentity,
    *,
    expected_archive_sha256: str,
) -> tuple[ArchiveInputs, str]:
    try:
        archive_stat = archive.lstat()
    except OSError as error:
        raise ImageError(f"cannot inspect CPython archive {archive}: {error}") from error
    if not stat.S_ISREG(archive_stat.st_mode) or archive.is_symlink():
        raise ImageError("CPython archive must be a regular non-symlink file")
    if archive_stat.st_size > MAX_ARCHIVE_BYTES:
        raise ImageError("CPython archive exceeds the configured size limit")
    try:
        archive_bytes = archive.read_bytes()
    except OSError as error:
        raise ImageError(f"cannot read CPython archive: {error}") from error
    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise ImageError("CPython archive grew beyond the configured size limit")
    digest = _sha256(archive_bytes)
    if digest != expected_archive_sha256:
        raise ImageError(
            f"CPython archive SHA-256 mismatch: expected {expected_archive_sha256}, got {digest}"
        )
    if archive.name != identity.archive:
        raise ImageError(f"CPython archive must be named {identity.archive}, got {archive.name}")

    image_files: dict[str, tuple[bytes, int]] = {}
    support_files: dict[str, bytes] = {}
    seen: set[str] = set()
    total_bytes = 0
    support_bytes = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:xz") as source:
            member_count = 0
            for member in source:
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    raise ImageError("CPython archive exceeds the member-count limit")
                path = _safe_archive_name(member.name)
                normalized = path.as_posix()
                if normalized in seen:
                    raise ImageError(f"duplicate archive member: {normalized}")
                seen.add(normalized)
                if member.issym() or member.islnk():
                    raise ImageError(f"stdlib image rejects archive links: {normalized}")
                in_lib = normalized.startswith(LIB_PREFIX + "/")
                wanted_support = (
                    normalized.startswith(DOC_PREFIX + "/") and normalized.endswith(".rst")
                ) or normalized in {
                    f"{ARCHIVE_PREFIX}/Modules/Setup.bootstrap.in",
                    f"{ARCHIVE_PREFIX}/Modules/Setup.stdlib.in",
                    f"{ARCHIVE_PREFIX}/Modules/config.c.in",
                    f"{ARCHIVE_PREFIX}/Python/frozen.c",
                    f"{ARCHIVE_PREFIX}/configure.ac",
                }
                if in_lib and not (member.isdir() or member.isfile()):
                    raise ImageError(f"stdlib image rejects special member: {normalized}")
                if not member.isfile() or not (in_lib or wanted_support):
                    continue
                if member.size < 0 or member.size > MAX_FILE_BYTES:
                    raise ImageError(f"archive member exceeds file limit: {normalized}")
                stream = source.extractfile(member)
                if stream is None:
                    raise ImageError(f"cannot read archive member: {normalized}")
                data = stream.read(MAX_FILE_BYTES + 1)
                if len(data) != member.size or len(data) > MAX_FILE_BYTES:
                    raise ImageError(f"archive member size changed while reading: {normalized}")
                if in_lib:
                    relative = PurePosixPath(normalized).relative_to(LIB_PREFIX).as_posix()
                    if not relative or relative in image_files:
                        raise ImageError(f"duplicate stdlib image path: {relative}")
                    if _is_bytecode_path(relative):
                        raise ImageError(f"stdlib image rejects bytecode: {relative}")
                    total_bytes += len(data)
                    if len(image_files) >= MAX_IMAGE_FILES or total_bytes > MAX_IMAGE_BYTES:
                        raise ImageError("stdlib image exceeds configured file or byte limits")
                    image_files[relative] = (data, member.mode & 0o777)
                else:
                    relative = PurePosixPath(normalized).relative_to(ARCHIVE_PREFIX).as_posix()
                    support_bytes += len(data)
                    if support_bytes > MAX_SUPPORT_BYTES:
                        raise ImageError("stdlib census sources exceed configured byte limit")
                    support_files[relative] = data
            if member_count == 0:
                raise ImageError("CPython archive is empty")
    except (tarfile.TarError, lzma.LZMAError) as error:
        raise ImageError(f"cannot decode CPython XZ tar archive: {error}") from error

    required_support = {
        "Modules/Setup.bootstrap.in",
        "Modules/Setup.stdlib.in",
        "Modules/config.c.in",
        "Python/frozen.c",
        "configure.ac",
    }
    missing = sorted(required_support - support_files.keys())
    if not image_files or missing:
        raise ImageError("CPython archive is incomplete; missing " + ", ".join(missing))
    return ArchiveInputs(image_files=image_files, support_files=support_files), digest


def _decode_source(data: bytes, path: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ImageError(f"authenticated census source is not UTF-8: {path}") from error


def _python_module_for_path(path: str) -> tuple[str, str] | None:
    pure = PurePosixPath(path)
    if pure.suffix != ".py":
        return None
    parts = list(pure.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
        kind = "package"
    else:
        parts[-1] = pure.stem
        kind = "module"
    if not parts or any(not part.isidentifier() for part in parts):
        return None
    return ".".join(parts), kind


def _is_bytecode_path(path: str) -> bool:
    pure = PurePosixPath(path)
    return "__pycache__" in pure.parts or pure.suffix in {".pyc", ".pyo"}


def _parse_native_modules(inputs: ArchiveInputs) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    bootstrap_path = "Modules/Setup.bootstrap.in"
    for line in _decode_source(inputs.support_files[bootstrap_path], bootstrap_path).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "*")):
            continue
        conditional = STDLIB_NATIVE.match(stripped)
        name = conditional.group(1) if conditional else stripped.split()[0]
        if MODULE_NAME.fullmatch(name):
            result.setdefault(name, []).append(bootstrap_path)
    stdlib_path = "Modules/Setup.stdlib.in"
    for line in _decode_source(inputs.support_files[stdlib_path], stdlib_path).splitlines():
        match = STDLIB_NATIVE.match(line.strip())
        if match:
            result.setdefault(match.group(1), []).append(stdlib_path)
    config_path = "Modules/config.c.in"
    for line in _decode_source(inputs.support_files[config_path], config_path).splitlines():
        match = INITTAB_ENTRY.match(line)
        if match:
            result.setdefault(match.group(1), []).append(config_path)
    return result


def _parse_wasi_unsupported(inputs: ArchiveInputs) -> set[str]:
    path = "configure.ac"
    source = _decode_source(inputs.support_files[path], path)
    policy_anchor = "dnl Modules that are not available on some platforms\n"
    policy_start = source.find(policy_anchor)
    if policy_start < 0:
        raise ImageError("configure.ac lacks the expected stdlib module policy")
    start = source.find("  [WASI], [\n", policy_start)
    if start < 0:
        raise ImageError("configure.ac lacks the expected WASI module policy block")
    end = source.find("  [PY_STDLIB_MOD_SET_NA([_scproxy])]", start)
    if end < 0:
        raise ImageError("configure.ac WASI module policy block is unterminated")
    block = source[start:end]
    unavailable: set[str] = set()
    for call in re.finditer(r"PY_STDLIB_MOD_SET_NA\((.*?)\n\s*\)", block, re.DOTALL):
        unavailable.update(re.findall(r"\[([A-Za-z_][A-Za-z0-9_]*)\]", call.group(1)))
    if not unavailable:
        raise ImageError("configure.ac WASI module policy did not name unavailable modules")
    return unavailable


def _build_census(inputs: ArchiveInputs, identity: SourceIdentity) -> dict[str, Any]:
    entries: dict[str, dict[str, Any]] = {}

    def entry(name: str) -> dict[str, Any]:
        if not MODULE_NAME.fullmatch(name):
            raise ImageError(f"invalid module name in authenticated sources: {name!r}")
        return entries.setdefault(
            name,
            {
                "name": name,
                "lib_sources": [],
                "source_kinds": [],
                "documentation": [],
                "native_config": [],
                "frozen_declarations": [],
            },
        )

    for path in sorted(inputs.image_files):
        discovered = _python_module_for_path(path)
        if discovered is None:
            continue
        name, kind = discovered
        item = entry(name)
        item["lib_sources"].append(path)
        item["source_kinds"].append(kind)

    for path in sorted(inputs.support_files):
        if not path.startswith("Doc/library/") or not path.endswith(".rst"):
            continue
        for line_number, line in enumerate(
            _decode_source(inputs.support_files[path], path).splitlines(), start=1
        ):
            match = MODULE_DIRECTIVE.match(line)
            if match:
                item = entry(match.group(2))
                item["documentation"].append(
                    {"directive": match.group(1), "line": line_number, "path": path}
                )

    frozen_path = "Python/frozen.c"
    for line_number, line in enumerate(
        _decode_source(inputs.support_files[frozen_path], frozen_path).splitlines(), start=1
    ):
        match = FROZEN_ENTRY.match(line)
        if match:
            entry(match.group(1))["frozen_declarations"].append(
                {"line": line_number, "path": frozen_path}
            )

    native = _parse_native_modules(inputs)
    unavailable = _parse_wasi_unsupported(inputs)
    for name, sources in native.items():
        entry(name)["native_config"].extend(sorted(set(sources)))
    for name in unavailable:
        entry(name)

    records: list[dict[str, Any]] = []
    for name in sorted(entries):
        item = entries[name]
        item["lib_sources"] = sorted(set(item["lib_sources"]))
        item["source_kinds"] = sorted(set(item["source_kinds"]))
        item["documentation"].sort(
            key=lambda value: (value["path"], value["line"], value["directive"])
        )
        item["native_config"] = sorted(set(item["native_config"]))
        item["frozen_declarations"].sort(key=lambda value: (value["path"], value["line"]))
        item["packaging_status"] = "packaged-source" if item["lib_sources"] else "not-in-lib-image"
        if name in unavailable:
            item["upstream_wasi_status"] = "platform-unsupported"
        elif item["native_config"]:
            item["upstream_wasi_status"] = "not-marked-platform-unsupported"
        else:
            item["upstream_wasi_status"] = "not-native"
        item["parru_runtime_status"] = "unverified"
        records.append(item)

    source_documents = [
        {"path": path, "sha256": _sha256(inputs.support_files[path])}
        for path in sorted(inputs.support_files)
    ]
    status_counts: dict[str, int] = {}
    for record in records:
        key = record["upstream_wasi_status"]
        status_counts[key] = status_counts.get(key, 0) + 1
    return {
        "schema": CENSUS_SCHEMA,
        "source": {
            "archive_sha256": identity.archive_sha256,
            "commit": identity.commit,
            "version": identity.version,
        },
        "method": (
            "Union of importable Lib Python sources, Doc/library module and "
            "currentmodule directives, Python/frozen.c declarations, and "
            "Modules/Setup bootstrap and stdlib plus Modules/config.c.in native "
            "configuration. Runtime support is never inferred from source presence."
        ),
        "entry_count": len(records),
        "status_counts": dict(sorted(status_counts.items())),
        "source_documents": source_documents,
        "entries": records,
    }


def _installed_mode(source_mode: int) -> int:
    return 0o555 if source_mode & 0o111 else 0o444


def _tree_digest(files: Iterable[dict[str, Any]]) -> str:
    digest = hashlib.sha256()
    for item in files:
        digest.update(item["path"].encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(item["size"]).encode("ascii"))
        digest.update(b"\0")
        digest.update(item["mode"].encode("ascii"))
        digest.update(b"\0")
        digest.update(item["sha256"].encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def _write_new(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    except OSError as error:
        raise ImageError(f"cannot create output file {path}: {error}") from error
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(path, mode)
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise


def _make_writable(path: Path) -> None:
    if not path.exists():
        return
    for directory, subdirectories, files in os.walk(path, topdown=False):
        for name in files:
            os.chmod(Path(directory) / name, 0o600)
        for name in subdirectories:
            os.chmod(Path(directory) / name, 0o700)
    os.chmod(path, 0o700)


def _build_stdlib_image(
    archive: Path,
    output: Path,
    *,
    identity: SourceIdentity,
    expected_archive_sha256: str,
) -> dict[str, Any]:
    archive = archive.absolute()
    output = output.absolute()
    if output.exists() or output.is_symlink():
        raise ImageError(f"output already exists: {output}")
    parent = output.parent
    if not parent.is_dir() or parent.is_symlink():
        raise ImageError("output parent must be an existing non-symlink directory")

    inputs, actual_archive_sha256 = _read_archive(
        archive, identity, expected_archive_sha256=expected_archive_sha256
    )
    census = _build_census(inputs, identity)
    census["source"]["archive_sha256"] = actual_archive_sha256
    census_bytes = _canonical_json(census)
    if len(census_bytes) > MAX_CENSUS_BYTES:
        raise ImageError("module census exceeds configured size limit")

    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.tmp-", dir=parent))
    try:
        image_root = stage / "root" / "usr" / "local" / "lib" / "python3.15"
        file_records: list[dict[str, Any]] = []
        for relative in sorted(inputs.image_files):
            data, source_mode = inputs.image_files[relative]
            mode = _installed_mode(source_mode)
            target = image_root.joinpath(*PurePosixPath(relative).parts)
            _write_new(target, data, mode)
            file_records.append(
                {
                    "mode": f"{mode:04o}",
                    "path": relative,
                    "sha256": _sha256(data),
                    "size": len(data),
                    "source_mode": f"{source_mode:04o}",
                }
            )

        _write_new(stage / "module-census.json", census_bytes, 0o444)
        manifest = {
            "schema": SCHEMA,
            "source": {
                "archive": identity.archive,
                "archive_prefix": ARCHIVE_PREFIX,
                "archive_sha256": actual_archive_sha256,
                "commit": identity.commit,
                "tag": identity.tag,
                "version": identity.version,
            },
            "image": {
                "bytecode_policy": "source-only-no-pyc",
                "directory_mode": "0555",
                "file_count": len(file_records),
                "files": file_records,
                "guest_prefix": GUEST_PREFIX,
                "pycache_policy": "absent-from-image-read-only-mount-required",
                "pycache_tag": identity.cache_tag,
                "source_prefix": "Lib",
                "symlink_policy": "reject-all",
                "total_bytes": sum(item["size"] for item in file_records),
                "tree_sha256": _tree_digest(file_records),
            },
            "census": {
                "entry_count": census["entry_count"],
                "path": "module-census.json",
                "sha256": _sha256(census_bytes),
                "status_counts": census["status_counts"],
            },
            "trust": {
                "manifest_policy": (
                    "The colocated manifest is descriptive until its SHA-256 is "
                    "matched by deployment-owned policy."
                )
            },
        }
        manifest_bytes = _canonical_json(manifest)
        if len(manifest_bytes) > MAX_MANIFEST_BYTES:
            raise ImageError("stdlib manifest exceeds configured size limit")
        _write_new(stage / "manifest.json", manifest_bytes, 0o444)

        for directory, subdirectories, _files in os.walk(stage / "root", topdown=False):
            for name in subdirectories:
                os.chmod(Path(directory) / name, 0o555)  # noqa: S103
            os.chmod(directory, 0o555)  # noqa: S103
        if output.exists() or output.is_symlink():
            raise ImageError(f"output appeared during build: {output}")
        os.rename(stage, output)
        parent_descriptor = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(parent_descriptor)
        finally:
            os.close(parent_descriptor)
        return manifest
    except BaseException:
        _make_writable(stage)
        shutil.rmtree(stage, ignore_errors=True)
        raise


def build_stdlib_image(archive: Path, output: Path) -> dict[str, Any]:
    """Build an image from the exact archive locked by versions.env."""

    identity = _load_identity()
    return _build_stdlib_image(
        archive,
        output,
        identity=identity,
        expected_archive_sha256=identity.archive_sha256,
    )


def _read_bounded_json(path: Path, limit: int) -> tuple[dict[str, Any], bytes]:
    if path.is_symlink() or not path.is_file():
        raise ImageError(f"required image metadata is not a regular file: {path.name}")
    if stat.S_IMODE(path.stat().st_mode) != 0o444:
        raise ImageError(f"image metadata is writable or executable: {path.name}")
    if path.stat().st_size > limit:
        raise ImageError(f"image metadata exceeds size limit: {path.name}")
    raw = path.read_bytes()
    if len(raw) > limit:
        raise ImageError(f"image metadata grew beyond the size limit: {path.name}")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ImageError(f"invalid image metadata {path.name}: {error}") from error
    if not isinstance(value, dict):
        raise ImageError(f"image metadata must be an object: {path.name}")
    if _canonical_json(value) != raw:
        raise ImageError(f"image metadata is not canonical JSON: {path.name}")
    return value, raw


def _verify_stdlib_image(
    output: Path,
    *,
    identity: SourceIdentity,
    expected_archive_sha256: str,
) -> dict[str, Any]:
    output = output.absolute()
    if output.is_symlink() or not output.is_dir():
        raise ImageError("stdlib image must be a non-symlink directory")
    top = sorted(path.name for path in output.iterdir())
    if top != ["manifest.json", "module-census.json", "root"]:
        raise ImageError("stdlib image has unexpected top-level entries")
    manifest, manifest_bytes = _read_bounded_json(output / "manifest.json", MAX_MANIFEST_BYTES)
    census, census_bytes = _read_bounded_json(output / "module-census.json", MAX_CENSUS_BYTES)
    if manifest.get("schema") != SCHEMA or census.get("schema") != CENSUS_SCHEMA:
        raise ImageError("stdlib image metadata schema is not accepted")
    source = manifest.get("source")
    expected_source = {
        "archive": identity.archive,
        "archive_prefix": ARCHIVE_PREFIX,
        "archive_sha256": expected_archive_sha256,
        "commit": identity.commit,
        "tag": identity.tag,
        "version": identity.version,
    }
    if source != expected_source:
        raise ImageError("stdlib image source identity does not match the production lock")
    expected_census_source = {
        "archive_sha256": expected_archive_sha256,
        "commit": identity.commit,
        "version": identity.version,
    }
    if census.get("source") != expected_census_source:
        raise ImageError("stdlib module census source identity does not match the lock")
    census_info = manifest.get("census")
    if not isinstance(census_info, dict) or census_info.get("path") != "module-census.json":
        raise ImageError("stdlib image census metadata is malformed")
    if census_info.get("sha256") != _sha256(census_bytes):
        raise ImageError("stdlib module census digest mismatch")
    if census_info.get("entry_count") != census.get("entry_count"):
        raise ImageError("stdlib module census count mismatch")
    census_entries = census.get("entries")
    if not isinstance(census_entries, list) or census.get("entry_count") != len(census_entries):
        raise ImageError("stdlib module census entries are malformed")
    if census_info.get("status_counts") != census.get("status_counts"):
        raise ImageError("stdlib module census status counts differ from the manifest")

    image = manifest.get("image")
    if not isinstance(image, dict) or image.get("guest_prefix") != GUEST_PREFIX:
        raise ImageError("stdlib image layout is malformed")
    expected_image_policy = {
        "bytecode_policy": "source-only-no-pyc",
        "directory_mode": "0555",
        "pycache_policy": "absent-from-image-read-only-mount-required",
        "pycache_tag": identity.cache_tag,
        "source_prefix": "Lib",
        "symlink_policy": "reject-all",
    }
    if any(image.get(key) != value for key, value in expected_image_policy.items()):
        raise ImageError("stdlib image policy is not accepted")
    records = image.get("files")
    if not isinstance(records, list) or image.get("file_count") != len(records):
        raise ImageError("stdlib image file manifest is malformed")
    if len(records) > MAX_IMAGE_FILES:
        raise ImageError("stdlib image exceeds the file-count limit")
    expected_paths: set[str] = set()
    actual_total = 0
    root = output / "root"
    image_root_relative = PurePosixPath("usr/local/lib/python3.15")
    image_root = root.joinpath(*image_root_relative.parts)
    if image_root.is_symlink() or not image_root.is_dir():
        raise ImageError("stdlib image root is missing or symlinked")
    previous_path: str | None = None
    for record in records:
        if not isinstance(record, dict) or set(record) != {
            "mode",
            "path",
            "sha256",
            "size",
            "source_mode",
        }:
            raise ImageError("stdlib image contains a malformed file record")
        relative = record["path"]
        if not isinstance(relative, str):
            raise ImageError("stdlib image file path is not text")
        safe = _safe_relative_image_path(relative)
        if _is_bytecode_path(relative):
            raise ImageError(f"stdlib image file violates the bytecode policy: {relative}")
        if previous_path is not None and relative <= previous_path:
            raise ImageError("stdlib image file manifest is not strictly sorted")
        previous_path = relative
        if relative in expected_paths:
            raise ImageError(f"duplicate stdlib image path: {relative}")
        expected_paths.add(relative)
        if (
            not isinstance(record["size"], int)
            or isinstance(record["size"], bool)
            or record["size"] < 0
            or record["size"] > MAX_FILE_BYTES
            or not isinstance(record["sha256"], str)
            or not HEX_SHA256.fullmatch(record["sha256"])
            or not isinstance(record["source_mode"], str)
            or re.fullmatch(r"0[0-7]{3}", record["source_mode"]) is None
        ):
            raise ImageError(f"stdlib image file metadata is malformed: {relative}")
        path = image_root.joinpath(*safe.parts)
        if path.is_symlink() or not path.is_file():
            raise ImageError(f"stdlib image file is missing or symlinked: {relative}")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise ImageError(f"stdlib image file exceeds the size limit: {relative}")
        data = path.read_bytes()
        mode = stat.S_IMODE(path.stat().st_mode)
        if len(data) != record["size"] or _sha256(data) != record["sha256"]:
            raise ImageError(f"stdlib image file digest mismatch: {relative}")
        if f"{mode:04o}" != record["mode"] or mode not in {0o444, 0o555}:
            raise ImageError(f"stdlib image file mode mismatch: {relative}")
        actual_total += len(data)
        if actual_total > MAX_IMAGE_BYTES:
            raise ImageError("stdlib image exceeds the aggregate byte limit")
    expected_root_files = {
        (image_root_relative / PurePosixPath(relative)).as_posix() for relative in expected_paths
    }
    expected_root_directories = {"."}
    for file_path in expected_root_files:
        parent_path = PurePosixPath(file_path).parent
        while parent_path.as_posix() != ".":
            expected_root_directories.add(parent_path.as_posix())
            parent_path = parent_path.parent
    actual_root_files: set[str] = set()
    actual_root_directories: set[str] = set()
    root_entry_count = 0
    for directory, subdirectories, files in os.walk(root, followlinks=False):
        root_entry_count += 1 + len(files)
        if root_entry_count > MAX_ARCHIVE_MEMBERS:
            raise ImageError("stdlib image exceeds the filesystem-entry limit")
        directory_path = Path(directory)
        relative_directory = directory_path.relative_to(root).as_posix()
        if directory_path.is_symlink() or stat.S_IMODE(directory_path.stat().st_mode) != 0o555:
            raise ImageError("stdlib image directory is symlinked or writable")
        actual_root_directories.add(relative_directory)
        for name in subdirectories:
            path = directory_path / name
            path_mode = path.lstat().st_mode
            if not stat.S_ISDIR(path_mode):
                raise ImageError("stdlib image contains a non-directory entry")
        for name in files:
            path = directory_path / name
            path_mode = path.lstat().st_mode
            if not stat.S_ISREG(path_mode):
                raise ImageError("stdlib image contains a non-regular file")
            actual_root_files.add(path.relative_to(root).as_posix())
    if actual_root_files != expected_root_files:
        raise ImageError("stdlib image file set differs from the manifest")
    if actual_root_directories != expected_root_directories:
        raise ImageError("stdlib image directory set differs from the manifest")
    if image.get("total_bytes") != actual_total or image.get("tree_sha256") != _tree_digest(
        records
    ):
        raise ImageError("stdlib image aggregate identity mismatch")
    result = dict(manifest)
    result["manifest_sha256"] = _sha256(manifest_bytes)
    return result


def _safe_relative_image_path(value: str) -> PurePosixPath:
    if not value or "\x00" in value or len(value.encode("utf-8")) > MAX_PATH_BYTES:
        raise ImageError("invalid stdlib image path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ImageError(f"unsafe stdlib image path: {value!r}")
    return path


def verify_stdlib_image(output: Path) -> dict[str, Any]:
    """Verify an image against the exact production lock and return its manifest."""

    identity = _load_identity()
    return _verify_stdlib_image(
        output,
        identity=identity,
        expected_archive_sha256=identity.archive_sha256,
    )


def _build_stdlib_image_for_test(
    archive: Path, output: Path, expected_archive_sha256: str
) -> dict[str, Any]:
    """Private fixture entry point; its result cannot pass production verification."""

    if not HEX_SHA256.fullmatch(expected_archive_sha256):
        raise ImageError("test fixture digest must be a lowercase SHA-256")
    identity = _load_identity()
    return _build_stdlib_image(
        archive,
        output,
        identity=identity,
        expected_archive_sha256=expected_archive_sha256,
    )


def _verify_stdlib_image_for_test(output: Path, expected_archive_sha256: str) -> dict[str, Any]:
    if not HEX_SHA256.fullmatch(expected_archive_sha256):
        raise ImageError("test fixture digest must be a lowercase SHA-256")
    identity = _load_identity()
    return _verify_stdlib_image(
        output,
        identity=identity,
        expected_archive_sha256=expected_archive_sha256,
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build the exact authenticated CPython 3.15.3 stdlib image"
    )
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    arguments = parse_args(argv)
    try:
        build_stdlib_image(arguments.archive, arguments.output)
        verified = verify_stdlib_image(arguments.output)
    except ImageError as error:
        print(f"parru-stdlib-image: error: {error}", file=sys.stderr)
        return 1
    print("Parru authenticated stdlib image built")
    print(f"  output: {arguments.output.absolute()}")
    print(f"  files: {verified['image']['file_count']}")
    print(f"  bytes: {verified['image']['total_bytes']}")
    print(f"  modules: {verified['census']['entry_count']}")
    print(f"  tree SHA-256: {verified['image']['tree_sha256']}")
    print(f"  manifest SHA-256: {verified['manifest_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
