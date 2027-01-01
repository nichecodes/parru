"""Canonical guest-artifact, manifest, CDN, and daemon-binary discovery for Parru.

Dependency-light pure Python 3.15.3 stdlib module (zero imports of `session`,
`daemon`, `uv_env`, `ctypes`, or `parru._native`).

Deterministic 4-tier local resolution precedence:
1. Explicit caller argument (fail closed if invalid/missing/symlink).
2. Explicit per-artifact `PARRU_*` environment variable -> `PARRU_GUEST_DIR` overlay
   (invalid `PARRU_GUEST_DIR` or invalid present leaf fails closed; missing optional
   leaf inside a valid `PARRU_GUEST_DIR` continues to Tier 3).
3. Installed wheel package data `parru/_guest/`.
4. Verified development checkout (`target/wasm64-guest/`, `guest/cpython/provenance/`,
   `target/{release,debug}/parrud`) ONLY when `find_repo_checkout_root()` passes
   strict anti-Potemkin checks (never consulted from `site-packages`/`dist-packages`
   and never inferred from `Path.cwd()` or `.git`).
"""

import json
import os
import shutil
import stat
import sys
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from os import PathLike
from pathlib import Path
from typing import Any

from parru._version import DEFAULT_CDN_RELEASE_TAG

type PathArg = str | PathLike[str]

PARRU_GUEST_DIR_ENV: str = "PARRU_GUEST_DIR"
PARRU_CDN_INDEX_ENV: str = "PARRU_CDN_INDEX"
PARRU_CDN_MIRROR_ENV: str = "PARRU_CDN_MIRROR"
PARRU_CDN_CACHE_DIR_ENV: str = "PARRU_CDN_CACHE_DIR"
PARRU_CDN_RELEASE_TAG_ENV: str = "PARRU_CDN_RELEASE_TAG"
PARRU_CDN_OFFLINE_ENV: str = "PARRU_CDN_OFFLINE"
PARRU_CDN_ALLOW_HTTP_ENV: str = "PARRU_CDN_ALLOW_HTTP"

BUNDLE_METADATA_SCHEMA: str = "parru.dylink-bundle-metadata.v1"
_DYLINK_MANIFEST_SCHEMAS: frozenset[str] = frozenset(
    {
        "parru.dylink-scientific-bundles.v1",
        "parru.dylink-packages.v1",
    }
)
_SITE_DIR_MARKERS: frozenset[str] = frozenset({"site-packages", "dist-packages"})


class ArtifactKind(StrEnum):
    DYN = "dyn"
    SEALED = "sealed"
    DYN_CONT = "dyn_cont"
    STDLIB = "stdlib"
    DYLINK = "dylink"
    PACKAGES = "packages"
    BUNDLE_METADATA = "bundle_metadata"
    SCIENTIFIC = "scientific"
    SCIENTIFIC_SIMD128 = "scientific_simd128"
    SCIENTIFIC_SITE = "scientific_site"
    PARRUD = "parrud"


class ArtifactSource(StrEnum):
    CALLER = "caller"
    ENV = "env"
    GUEST_DIR = "guest_dir"
    WHEEL = "wheel"
    CHECKOUT = "checkout"
    REGISTRY = "registry"
    SUPPLY = "supply"


@dataclass(frozen=True, slots=True)
class ArtifactSpec:
    kind: ArtifactKind
    description: str
    filenames: tuple[str, ...]
    env_var: str
    kwarg: str
    wheel_rel: tuple[str, ...]
    checkout_rel: tuple[str, ...]
    in_guest_dir: bool = True


@dataclass(frozen=True, slots=True)
class ResolvedArtifact:
    kind: ArtifactKind
    path: Path
    source: ArtifactSource
    origin: str


@dataclass(frozen=True, slots=True)
class CdnConfig:
    index: str
    cache_dir: Path | None
    release_tag: str
    offline: bool
    allow_http: bool


class ArtifactResolutionError(RuntimeError):
    """Fail-closed error raised when a required artifact or explicit override is invalid."""


ARTIFACT_SPECS: Mapping[ArtifactKind, ArtifactSpec] = {
    ArtifactKind.DYN: ArtifactSpec(
        kind=ArtifactKind.DYN,
        description="dynamic CPython Wasm64 core guest",
        filenames=("parru-cpython-dyn.wasm",),
        env_var="PARRU_CPYTHON_DYN_WASM",
        kwarg="cpython_wasm_path",
        wheel_rel=("parru-cpython-dyn.wasm",),
        checkout_rel=("target/wasm64-guest/parru-cpython-dyn.wasm",),
    ),
    ArtifactKind.SEALED: ArtifactSpec(
        kind=ArtifactKind.SEALED,
        description="sealed CPython Wasm64 guest",
        filenames=("parru-cpython-guest.wasm",),
        env_var="PARRU_CPYTHON_GUEST_WASM",
        kwarg="cpython_wasm_path",
        wheel_rel=("parru-cpython-guest.wasm",),
        checkout_rel=("target/wasm64-guest/parru-cpython-guest.wasm",),
    ),
    ArtifactKind.DYN_CONT: ArtifactSpec(
        kind=ArtifactKind.DYN_CONT,
        description="continuation-instrumented dynamic CPython Wasm64 guest",
        filenames=("parru-cpython-dyn-cont.wasm",),
        env_var="PARRU_CPYTHON_DYN_CONT_WASM",
        kwarg="cpython_wasm_path",
        wheel_rel=("parru-cpython-dyn-cont.wasm",),
        checkout_rel=("target/wasm64-guest/parru-cpython-dyn-cont.wasm",),
    ),
    ArtifactKind.STDLIB: ArtifactSpec(
        kind=ArtifactKind.STDLIB,
        description="CPython 3.15.3 guest standard library archive",
        filenames=("parru-stdlib-3.15.3.zip", "python315.zip"),
        env_var="PARRU_STDLIB_ZIP",
        kwarg="stdlib_zip_path",
        wheel_rel=("parru-stdlib-3.15.3.zip",),
        checkout_rel=(
            "target/wasm64-guest/parru-stdlib-3.15.3.zip",
            "target/wasm64-guest/python315.zip",
        ),
    ),
    ArtifactKind.DYLINK: ArtifactSpec(
        kind=ArtifactKind.DYLINK,
        description="dylink.0 scientific bundle manifest",
        filenames=("dylink-scientific-bundles.json",),
        env_var="PARRU_DYLINK_MANIFEST",
        kwarg="dylink_manifest_path",
        wheel_rel=(),
        checkout_rel=("guest/cpython/provenance/dylink-scientific-bundles.json",),
    ),
    ArtifactKind.PACKAGES: ArtifactSpec(
        kind=ArtifactKind.PACKAGES,
        description="dylink.0 package bundle manifest",
        filenames=("dylink-packages.json",),
        env_var="PARRU_DYLINK_PACKAGES_MANIFEST",
        kwarg="dylink_manifest_path",
        wheel_rel=(),
        checkout_rel=("guest/cpython/provenance/dylink-packages.json",),
    ),
    ArtifactKind.BUNDLE_METADATA: ArtifactSpec(
        kind=ArtifactKind.BUNDLE_METADATA,
        description="embedded metadata-only dylink bundle catalog",
        filenames=("dylink-bundle-metadata.json",),
        env_var="",
        kwarg="",
        wheel_rel=("dylink-bundle-metadata.json",),
        checkout_rel=(),
        in_guest_dir=False,
    ),
    ArtifactKind.SCIENTIFIC: ArtifactSpec(
        kind=ArtifactKind.SCIENTIFIC,
        description="static scientific CPython Wasm64 guest",
        filenames=("parru-cpython-scientific-guest.wasm",),
        env_var="PARRU_SCIENTIFIC_WASM",
        kwarg="cpython_wasm_path",
        wheel_rel=(),
        checkout_rel=("target/wasm64-guest/parru-cpython-scientific-guest.wasm",),
    ),
    ArtifactKind.SCIENTIFIC_SIMD128: ArtifactSpec(
        kind=ArtifactKind.SCIENTIFIC_SIMD128,
        description="static SIMD128 scientific CPython Wasm64 guest",
        filenames=("parru-cpython-scientific-simd128-guest.wasm",),
        env_var="PARRU_SCIENTIFIC_SIMD128_WASM",
        kwarg="cpython_wasm_path",
        wheel_rel=(),
        checkout_rel=("target/wasm64-guest/parru-cpython-scientific-simd128-guest.wasm",),
    ),
    ArtifactKind.SCIENTIFIC_SITE: ArtifactSpec(
        kind=ArtifactKind.SCIENTIFIC_SITE,
        description="static scientific site-packages archive",
        filenames=("parru-scientific-site.zip",),
        env_var="PARRU_SCIENTIFIC_SITE_ZIP",
        kwarg="scientific_site_zip_path",
        wheel_rel=(),
        checkout_rel=("target/wasm64-guest/parru-scientific-site.zip",),
    ),
    ArtifactKind.PARRUD: ArtifactSpec(
        kind=ArtifactKind.PARRUD,
        description="parrud PQC QUIC daemon binary",
        filenames=("parrud.exe" if sys.platform == "win32" else "parrud",),
        env_var="PARRU_PARRUD_BIN",
        kwarg="binary_path",
        wheel_rel=(),
        checkout_rel=("target/release/parrud", "target/debug/parrud"),
        in_guest_dir=False,
    ),
}


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_regular_non_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)


def _validate_regular_file(
    candidate: Path,
    *,
    label: str,
    trusted_root: Path | None = None,
    require_executable: bool = False,
) -> Path:
    raw_str = os.fspath(candidate)
    if not raw_str or not raw_str.strip() or "\x00" in raw_str or _has_control_chars(raw_str):
        raise ArtifactResolutionError(f"invalid artifact path ({label}): {raw_str!r}")
    try:
        st = os.lstat(candidate)
    except FileNotFoundError as exc:
        raise ArtifactResolutionError(f"artifact not found ({label}): {candidate}") from exc
    except OSError as exc:
        raise ArtifactResolutionError(
            f"cannot inspect artifact ({label}): {candidate} ({exc})"
        ) from exc

    if stat.S_ISLNK(st.st_mode):
        raise ArtifactResolutionError(f"refusing symlinked artifact ({label}): {candidate}")
    if not stat.S_ISREG(st.st_mode):
        raise ArtifactResolutionError(f"artifact is not a regular file ({label}): {candidate}")
    if st.st_size <= 0:
        raise ArtifactResolutionError(f"artifact file is empty ({label}): {candidate}")

    try:
        canonical = candidate.resolve(strict=True)
        canon_st = os.stat(canonical)
    except OSError as exc:
        raise ArtifactResolutionError(
            f"cannot canonicalize artifact ({label}): {candidate} ({exc})"
        ) from exc

    if (canon_st.st_dev, canon_st.st_ino) != (st.st_dev, st.st_ino):
        raise ArtifactResolutionError(
            f"artifact identity changed during canonicalization ({label}): {candidate}"
        )
    if trusted_root is not None:
        root_resolved = trusted_root.resolve(strict=True)
        if not canonical.is_relative_to(root_resolved):
            raise ArtifactResolutionError(
                f"artifact escapes trusted root {root_resolved} ({label}): {canonical}"
            )
    if not os.access(canonical, os.R_OK):
        raise ArtifactResolutionError(f"artifact is not readable ({label}): {canonical}")
    if require_executable and not os.access(canonical, os.X_OK):
        raise ArtifactResolutionError(f"artifact is not executable ({label}): {canonical}")
    return canonical


def _validate_guest_dir(raw: str) -> Path:
    if not raw or not raw.strip():
        raise ArtifactResolutionError(f"{PARRU_GUEST_DIR_ENV} is set but empty")
    if "\x00" in raw or _has_control_chars(raw):
        raise ArtifactResolutionError(
            f"{PARRU_GUEST_DIR_ENV} contains forbidden control characters"
        )
    path = Path(raw)
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        raise ArtifactResolutionError(
            f"{PARRU_GUEST_DIR_ENV} directory does not exist: {path}"
        ) from exc
    except OSError as exc:
        raise ArtifactResolutionError(
            f"cannot inspect {PARRU_GUEST_DIR_ENV} directory {path}: {exc}"
        ) from exc
    if stat.S_ISLNK(st.st_mode):
        raise ArtifactResolutionError(f"refusing symlinked {PARRU_GUEST_DIR_ENV}: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise ArtifactResolutionError(f"{PARRU_GUEST_DIR_ENV} is not a directory: {path}")
    return path.resolve(strict=True)


def _package_root() -> Path:
    return Path(__file__).resolve().parent


def wheel_guest_dir() -> Path | None:
    """Return the installed `parru/_guest/` directory if present and valid."""
    cand = _package_root() / "_guest"
    try:
        st = os.lstat(cand)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None
    return cand.resolve(strict=True)


def find_repo_checkout_root() -> Path | None:
    """Return the verified Parru source checkout root, or `None` for installed wheels.

    Anti-Potemkin 6-point check:
    1. Anchors strictly to `parru/_artifacts.py` (`__file__`), never `Path.cwd()` or `.git`.
    2. Rejects any lexical or resolved path containing `site-packages` or `dist-packages`.
    3. Walks `parents` without any fixed-depth `parents[4]` index.
    4. Requires regular non-symlink `Cargo.toml` and `crates/parru-py/Cargo.toml`.
    5. Requires the importing package directory to equal `<root>/python/parru/src/parru`.
    6. Returns `None` otherwise so an installed wheel NEVER falls back to a checkout.
    """
    lexical = Path(__file__).absolute()
    if any(part in _SITE_DIR_MARKERS for part in lexical.parts):
        return None
    try:
        resolved = Path(__file__).resolve(strict=True)
    except OSError:
        return None
    if any(part in _SITE_DIR_MARKERS for part in resolved.parts):
        return None

    pkg_dir = resolved.parent
    for ancestor in resolved.parents:
        if not _is_regular_non_symlink(ancestor / "Cargo.toml"):
            continue
        if not _is_regular_non_symlink(ancestor / "crates" / "parru-py" / "Cargo.toml"):
            continue
        expected_pkg = ancestor / "python" / "parru" / "src" / "parru"
        try:
            if expected_pkg.is_dir() and pkg_dir == expected_pkg.resolve(strict=True):
                return ancestor
        except OSError:
            continue
    return None


def _format_missing_error(spec: ArtifactSpec) -> str:
    checked_parts: list[str] = []
    if spec.wheel_rel:
        checked_parts.append(f"installed wheel package data ('parru/_guest/{spec.wheel_rel[0]}')")
    env_hints: list[str] = []
    if spec.env_var:
        env_hints.append(f"'{spec.env_var}'")
    if spec.in_guest_dir:
        env_hints.append(f"'{PARRU_GUEST_DIR_ENV}'")
    if env_hints:
        checked_parts.append(f"environment overrides ({', '.join(env_hints)})")
    if spec.kwarg:
        checked_parts.append(f"caller argument ('{spec.kwarg}')")
    checkout_note = (
        f"Checked development checkout ({find_repo_checkout_root()})."
        if find_repo_checkout_root() is not None
        else "No eligible development checkout found."
    )
    hints: list[str] = []
    if spec.kwarg:
        hints.append(f"pass {spec.kwarg}=...")
    if spec.env_var:
        hints.append(f"set {spec.env_var}")
    if spec.in_guest_dir:
        hints.append(f"set {PARRU_GUEST_DIR_ENV}")
    if spec.kind == ArtifactKind.DYN_CONT:
        hints.append(f"configure a {DEFAULT_CDN_RELEASE_TAG} CDN mirror")
    hint_text = ", ".join(hints)
    return (
        f"Cannot resolve {spec.description} ({spec.filenames[0]!r}). "
        f"Checked {'; '.join(checked_parts)}. {checkout_note} "
        f"Install a complete 'parru' wheel or {hint_text}."
    )


def resolve_artifact(
    kind: ArtifactKind,
    explicit: PathArg | None = None,
    *,
    required: bool = True,
) -> ResolvedArtifact | None:
    """Resolve a single guest/runtime artifact following deterministic 4-tier precedence."""
    spec = ARTIFACT_SPECS[kind]

    # Tier 1: Explicit caller argument.
    if explicit is not None:
        raw = os.fspath(explicit)
        if not raw or not raw.strip():
            raise ArtifactResolutionError(
                f"explicit {spec.kwarg or kind.value} path must not be empty"
            )
        validated = _validate_regular_file(
            Path(raw),
            label=spec.kwarg or kind.value,
            require_executable=(kind == ArtifactKind.PARRUD),
        )
        return ResolvedArtifact(
            kind=kind,
            path=validated,
            source=ArtifactSource.CALLER,
            origin=spec.kwarg or "explicit",
        )

    # Tier 2a: Explicit per-artifact environment variable.
    if spec.env_var and spec.env_var in os.environ:
        raw_env = os.environ[spec.env_var]
        if not raw_env or not raw_env.strip():
            raise ArtifactResolutionError(f"{spec.env_var} is set but empty")
        validated = _validate_regular_file(
            Path(raw_env),
            label=spec.env_var,
            require_executable=(kind == ArtifactKind.PARRUD),
        )
        return ResolvedArtifact(
            kind=kind,
            path=validated,
            source=ArtifactSource.ENV,
            origin=spec.env_var,
        )

    # Tier 2b: PARRU_GUEST_DIR per-file overlay (directory must be valid; missing leaf continues).
    if spec.in_guest_dir and PARRU_GUEST_DIR_ENV in os.environ:
        guest_dir = _validate_guest_dir(os.environ[PARRU_GUEST_DIR_ENV])
        for fname in spec.filenames:
            cand = guest_dir / fname
            if os.path.lexists(cand):
                validated = _validate_regular_file(
                    cand,
                    label=f"{PARRU_GUEST_DIR_ENV}/{fname}",
                    trusted_root=guest_dir,
                )
                return ResolvedArtifact(
                    kind=kind,
                    path=validated,
                    source=ArtifactSource.GUEST_DIR,
                    origin=f"{PARRU_GUEST_DIR_ENV}:{fname}",
                )

    # Tier 3: Installed wheel package data parru/_guest/.
    if spec.wheel_rel:
        guest_root = wheel_guest_dir()
        if guest_root is not None:
            for rel in spec.wheel_rel:
                cand = guest_root / rel
                if os.path.lexists(cand):
                    validated = _validate_regular_file(
                        cand,
                        label=f"parru/_guest/{rel}",
                        trusted_root=guest_root,
                    )
                    return ResolvedArtifact(
                        kind=kind,
                        path=validated,
                        source=ArtifactSource.WHEEL,
                        origin=f"parru/_guest/{rel}",
                    )

    # Tier 4: Verified repository checkout ONLY (never reached from site-packages!).
    if spec.checkout_rel:
        checkout_root = find_repo_checkout_root()
        if checkout_root is not None:
            for rel in spec.checkout_rel:
                cand = checkout_root / rel
                if os.path.lexists(cand):
                    validated = _validate_regular_file(
                        cand,
                        label=f"checkout:{rel}",
                        trusted_root=checkout_root,
                        require_executable=(kind == ArtifactKind.PARRUD),
                    )
                    return ResolvedArtifact(
                        kind=kind,
                        path=validated,
                        source=ArtifactSource.CHECKOUT,
                        origin=rel,
                    )

    if required:
        raise ArtifactResolutionError(_format_missing_error(spec))
    return None


def _resolve_manifest_anchor(
    manifest_path: Path,
    raw: Mapping[str, Any],
    *,
    allowed_root: Path | None,
) -> Path:
    base_dir = manifest_path.parent
    main_guest = raw.get("main_guest")
    probe_raw = main_guest.get("path") if isinstance(main_guest, Mapping) else None
    if isinstance(probe_raw, str) and probe_raw.strip():
        probe_rel = Path(probe_raw)
        if not probe_rel.is_absolute():
            if (base_dir / probe_rel).exists():
                return base_dir
            for anc in manifest_path.parents:
                if allowed_root is not None and not anc.is_relative_to(allowed_root):
                    break
                if (anc / probe_rel).exists():
                    return anc
    if allowed_root is not None and (allowed_root / "guest" / "cpython" / "provenance").is_dir():
        return allowed_root
    return base_dir


def _validate_manifest_file_backing(
    manifest_path: Path,
    *,
    allowed_root: Path | None,
    required_names: tuple[str, ...],
    variant: str = "scalar",
) -> tuple[bool, str | None]:
    """Verify a dylink manifest JSON is valid and backed by readable regular `.wasm` blobs."""
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return False, f"invalid dylink manifest JSON {manifest_path}: {exc}"
    if not isinstance(raw, Mapping):
        return False, f"dylink manifest root must be an object: {manifest_path}"
    schema = raw.get("schema")
    if not isinstance(schema, str) or schema not in _DYLINK_MANIFEST_SCHEMAS:
        return False, f"unsupported dylink manifest schema {schema!r} in {manifest_path}"

    base_dir = _resolve_manifest_anchor(manifest_path, raw, allowed_root=allowed_root)
    variants = raw.get("variants")
    if not isinstance(variants, Mapping):
        return False, f"dylink manifest missing variants table: {manifest_path}"

    selected_vmap = variants.get(variant)
    if not isinstance(selected_vmap, Mapping):
        return (
            False,
            f"dylink manifest {manifest_path} missing requested variant {variant!r}",
        )

    norm_required = {
        name.strip().replace("-", "_").lower() for name in required_names if name.strip()
    }
    checked_any = False
    found_names: set[str] = set()
    for raw_key, entry in selected_vmap.items():
        if not isinstance(entry, Mapping):
            return (
                False,
                (
                    f"bundle entry {raw_key!r} in variant {variant!r} must be an object: "
                    f"{manifest_path}"
                ),
            )
        bname = str(raw_key).strip().replace("-", "_").lower()
        if not bname:
            return False, f"empty bundle name in variant {variant!r}: {manifest_path}"
        found_names.add(bname)
        if norm_required and bname not in norm_required:
            continue
        wasm_raw = entry.get("wasm_path")
        if not isinstance(wasm_raw, str) or not wasm_raw.strip():
            return False, f"bundle {bname!r} missing wasm_path in {manifest_path}"
        wasm_p = Path(wasm_raw)
        target = wasm_p if wasm_p.is_absolute() else base_dir / wasm_p
        try:
            _validate_regular_file(
                target,
                label=f"dylink bundle {bname!r} wasm",
                trusted_root=allowed_root,
            )
        except ArtifactResolutionError as exc:
            return False, f"bundle {bname!r} missing backed wasm blob: {exc}"
        sz = entry.get("site_zip")
        if sz is not None:
            if not isinstance(sz, Mapping):
                return (
                    False,
                    f"bundle {bname!r} has malformed site_zip record in {manifest_path}",
                )
            sz_raw = sz.get("path")
            if not isinstance(sz_raw, str) or not sz_raw.strip():
                return (
                    False,
                    f"bundle {bname!r} site_zip record missing path in {manifest_path}",
                )
            sz_p = Path(sz_raw)
            sz_target = sz_p if sz_p.is_absolute() else base_dir / sz_p
            try:
                _validate_regular_file(
                    sz_target,
                    label=f"dylink bundle {bname!r} site_zip",
                    trusted_root=allowed_root,
                )
            except ArtifactResolutionError as exc:
                return False, f"bundle {bname!r} missing backed site zip: {exc}"
        checked_any = True

    missing_req = sorted(norm_required - found_names)
    if missing_req:
        return (
            False,
            (
                f"dylink manifest {manifest_path} variant {variant!r} missing required bundles: "
                f"{missing_req}"
            ),
        )
    if not checked_any:
        return (
            False,
            f"dylink manifest {manifest_path} variant {variant!r} contains no valid bundles",
        )
    return True, None


def _validate_explicit_packages_manifest(
    packages_explicit: PathArg,
    *,
    variant: str,
) -> Path:
    pkg_resolved = resolve_artifact(ArtifactKind.PACKAGES, packages_explicit, required=True)
    if pkg_resolved is None:
        raise ArtifactResolutionError(f"packages manifest not found: {packages_explicit}")
    pkg_ok, pkg_detail = _validate_manifest_file_backing(
        pkg_resolved.path,
        allowed_root=None,
        required_names=(),
        variant=variant,
    )
    if not pkg_ok:
        raise ArtifactResolutionError(
            pkg_detail or f"unbacked packages manifest: {pkg_resolved.path}"
        )
    return pkg_resolved.path


def resolve_dylink_manifest(
    explicit: PathArg | None = None,
    *,
    packages_explicit: PathArg | None = None,
    required_names: tuple[str, ...] = (),
    variant: str = "scalar",
) -> Path | None:
    """Resolve a backed `dylink.0` runtime manifest, or return `None` in standalone wheel mode."""
    if packages_explicit is not None:
        _validate_explicit_packages_manifest(packages_explicit, variant=variant)

    is_explicit_override = (
        explicit is not None or ARTIFACT_SPECS[ArtifactKind.DYLINK].env_var in os.environ
    )
    resolved = resolve_artifact(
        ArtifactKind.DYLINK,
        explicit,
        required=is_explicit_override,
    )
    if resolved is None:
        return None

    allowed_root: Path | None = None
    if resolved.source == ArtifactSource.CHECKOUT:
        allowed_root = find_repo_checkout_root()
    elif resolved.source == ArtifactSource.GUEST_DIR:
        allowed_root = _validate_guest_dir(os.environ[PARRU_GUEST_DIR_ENV])

    ok, detail = _validate_manifest_file_backing(
        resolved.path,
        allowed_root=allowed_root,
        required_names=required_names,
        variant=variant,
    )
    if not ok:
        if is_explicit_override or required_names or resolved.source == ArtifactSource.GUEST_DIR:
            raise ArtifactResolutionError(detail or f"unbacked dylink manifest: {resolved.path}")
        return None

    return resolved.path


def resolve_dylink_packages_manifest(explicit: PathArg | None = None) -> Path | None:
    """Resolve optional `dylink-packages.json` provenance manifest (never uses `parents[4]`)."""
    is_explicit = (
        explicit is not None or ARTIFACT_SPECS[ArtifactKind.PACKAGES].env_var in os.environ
    )
    resolved = resolve_artifact(ArtifactKind.PACKAGES, explicit, required=is_explicit)
    return None if resolved is None else resolved.path


def resolve_bundle_metadata_path() -> Path | None:
    """Return installed `parru/_guest/dylink-bundle-metadata.json` when present."""
    resolved = resolve_artifact(ArtifactKind.BUNDLE_METADATA, required=False)
    return None if resolved is None else resolved.path


def load_embedded_bundle_metadata() -> dict[str, dict[str, Any]]:
    """Load the wheel's metadata-only 43-bundle catalog (`parru.dylink-bundle-metadata.v1`).

    Strictly metadata-only: rejects any record containing host executable paths
    (`wasm_path` or `site_zip` mappings) and is NEVER passed to Rust as a runtime manifest.
    """
    meta_path = resolve_bundle_metadata_path()
    if meta_path is None:
        return {}
    try:
        raw = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ArtifactResolutionError(
            f"corrupt embedded bundle metadata {meta_path}: {exc}"
        ) from exc
    if not isinstance(raw, Mapping) or raw.get("schema") != BUNDLE_METADATA_SCHEMA:
        raise ArtifactResolutionError(
            f"unexpected bundle metadata schema in {meta_path}: {raw.get('schema')!r}"
            if isinstance(raw, Mapping)
            else f"bundle metadata root must be a JSON object: {meta_path}"
        )
    bundles_raw = raw.get("bundles")
    if not isinstance(bundles_raw, Mapping):
        raise ArtifactResolutionError(f"bundle metadata missing 'bundles' mapping: {meta_path}")
    out: dict[str, dict[str, Any]] = {}
    for raw_key, entry in bundles_raw.items():
        if not isinstance(entry, Mapping):
            raise ArtifactResolutionError(
                f"embedded bundle metadata {meta_path} entry {raw_key!r} must be a JSON object"
            )
        if "wasm_path" in entry or isinstance(entry.get("site_zip"), Mapping):
            raise ArtifactResolutionError(
                f"embedded bundle metadata {meta_path} must not contain host paths for {raw_key!r}"
            )
        norm = str(raw_key).strip().replace("-", "_").lower()
        if not norm:
            raise ArtifactResolutionError(
                f"embedded bundle metadata {meta_path} contains an empty bundle key"
            )
        if norm in out:
            raise ArtifactResolutionError(
                f"embedded bundle metadata {meta_path} contains duplicate normalized key {norm!r}"
            )
        out[norm] = dict(entry)
    return out


def _parse_strict_bool_env(env_name: str, default: bool = False) -> bool:
    raw = os.environ.get(env_name)
    if raw is None or not raw.strip():
        return default
    norm = raw.strip().lower()
    if norm in {"1", "true", "yes"}:
        return True
    if norm in {"0", "false", "no"}:
        return False
    raise ArtifactResolutionError(
        f"invalid boolean value for {env_name}={raw!r}; expected '0' or '1' (or 'true'/'false')"
    )


def _format_mirror_index(mirror: str, release_tag: str) -> str:
    clean = mirror.strip()
    if not clean or "\x00" in clean or _has_control_chars(clean):
        raise ArtifactResolutionError(f"invalid {PARRU_CDN_MIRROR_ENV}: {mirror!r}")
    if clean.startswith("github:"):
        return clean if "@" in clean else f"{clean}@{release_tag}"
    if clean.startswith("r2:"):
        rest = clean[3:]
        parsed = urllib.parse.urlsplit(rest)
        path_clean = parsed.path.rstrip("/")
        if not path_clean.endswith((f"/{release_tag}", "/release-index.json")):
            path_clean = f"{path_clean}/{release_tag}"
        rebuilt = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, path_clean, parsed.query, parsed.fragment)
        )
        return f"r2:{rebuilt}"
    if clean.startswith(("https://", "http://")):
        parsed = urllib.parse.urlsplit(clean)
        path_clean = parsed.path.rstrip("/")
        if not path_clean.endswith((f"/{release_tag}", "/release-index.json")):
            path_clean = f"{path_clean}/{release_tag}"
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, path_clean, parsed.query, parsed.fragment)
        )
    if clean.startswith("file://"):
        p = Path(clean.removeprefix("file://"))
        if p.name == release_tag or p.name == "release-index.json":
            return f"file://{p}"
        return f"file://{p / release_tag}"
    p = Path(clean)
    if p.name == release_tag or p.name == "release-index.json":
        return str(p)
    return str(p / release_tag)


def resolve_cdn_config(
    *,
    index: str | None = None,
    cache_dir: PathArg | None = None,
    release_tag: str | None = None,
    offline: bool | None = None,
    allow_http: bool | None = None,
) -> CdnConfig | None:
    """Resolve explicit caller or opt-in `PARRU_CDN_*` configuration.

    Strict offline-by-default: returns `None` when neither caller `index` nor
    `PARRU_CDN_INDEX` / `PARRU_CDN_MIRROR` is set (zero implicit downloads!).
    """
    env_index = os.environ.get(PARRU_CDN_INDEX_ENV, "").strip()
    env_mirror = os.environ.get(PARRU_CDN_MIRROR_ENV, "").strip()
    if index is None and not env_index and not env_mirror:
        return None
    if index is None and env_index and env_mirror:
        raise ArtifactResolutionError(
            f"ambiguous CDN configuration: set at most one of "
            f"{PARRU_CDN_INDEX_ENV} or {PARRU_CDN_MIRROR_ENV}"
        )

    eff_tag = (
        release_tag.strip()
        if release_tag is not None and release_tag.strip()
        else (os.environ.get(PARRU_CDN_RELEASE_TAG_ENV, "").strip() or DEFAULT_CDN_RELEASE_TAG)
    )
    if "\x00" in eff_tag or _has_control_chars(eff_tag):
        raise ArtifactResolutionError(f"invalid {PARRU_CDN_RELEASE_TAG_ENV}: {eff_tag!r}")

    eff_offline = (
        bool(offline)
        if offline is not None
        else _parse_strict_bool_env(PARRU_CDN_OFFLINE_ENV, default=False)
    )
    eff_allow_http = (
        bool(allow_http)
        if allow_http is not None
        else _parse_strict_bool_env(PARRU_CDN_ALLOW_HTTP_ENV, default=False)
    )

    eff_cache: Path | None
    if cache_dir is not None:
        raw_cache = os.fspath(cache_dir).strip()
        if not raw_cache or "\x00" in raw_cache or _has_control_chars(raw_cache):
            raise ArtifactResolutionError(f"invalid cache_dir: {cache_dir!r}")
        eff_cache = Path(raw_cache)
    elif PARRU_CDN_CACHE_DIR_ENV in os.environ and os.environ[PARRU_CDN_CACHE_DIR_ENV].strip():
        raw_env_cache = os.environ[PARRU_CDN_CACHE_DIR_ENV].strip()
        if "\x00" in raw_env_cache or _has_control_chars(raw_env_cache):
            raise ArtifactResolutionError(f"invalid {PARRU_CDN_CACHE_DIR_ENV}")
        eff_cache = Path(raw_env_cache)
    else:
        eff_cache = None

    if index is not None:
        clean_index = index.strip()
        if not clean_index or "\x00" in clean_index or _has_control_chars(clean_index):
            raise ArtifactResolutionError(f"invalid CDN index spec: {index!r}")
        resolved_index = clean_index
    elif env_index:
        if "\x00" in env_index or _has_control_chars(env_index):
            raise ArtifactResolutionError(f"invalid {PARRU_CDN_INDEX_ENV}")
        resolved_index = env_index
    else:
        resolved_index = _format_mirror_index(env_mirror, eff_tag)

    return CdnConfig(
        index=resolved_index,
        cache_dir=eff_cache,
        release_tag=eff_tag,
        offline=eff_offline,
        allow_http=eff_allow_http,
    )


def _is_nonempty_executable(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size > 0 and os.access(path, os.X_OK)


def resolve_parrud_binary(explicit: PathArg | None = None) -> Path:
    """Resolve the `parrud` binary via deterministic 5-step search (zero `parents[4]`)."""
    exe_name = ARTIFACT_SPECS[ArtifactKind.PARRUD].filenames[0]

    # 1. Explicit caller argument (fail closed).
    if explicit is not None:
        raw = os.fspath(explicit)
        if not raw or not raw.strip():
            raise ArtifactResolutionError("explicit parrud binary_path must not be empty")
        explicit_p = Path(raw)
        if not os.path.lexists(explicit_p):
            raise ArtifactResolutionError(f"parrud binary not found: {explicit_p}")
        return _validate_regular_file(explicit_p, label="binary_path", require_executable=True)

    # 2. Explicit PARRU_PARRUD_BIN env override (fail closed).
    env_var = ARTIFACT_SPECS[ArtifactKind.PARRUD].env_var
    if env_var in os.environ:
        raw_env = os.environ[env_var]
        if not raw_env or not raw_env.strip():
            raise ArtifactResolutionError(f"{env_var} is set but empty")
        env_p = Path(raw_env)
        if not os.path.lexists(env_p):
            raise ArtifactResolutionError(f"parrud binary not found ({env_var}): {env_p}")
        return _validate_regular_file(env_p, label=env_var, require_executable=True)

    # 3. Lexical sibling of sys.executable (venv bin/parrud).
    venv_sibling = Path(sys.executable).absolute().parent / exe_name
    if _is_nonempty_executable(venv_sibling):
        return venv_sibling.resolve(strict=True)

    # 4. PATH lookup.
    found = shutil.which(exe_name)
    if found is not None and found:
        cand = Path(found)
        if _is_nonempty_executable(cand):
            return cand.resolve(strict=True)

    # 5. Verified repository checkout target/{release,debug}/parrud.
    checkout_root = find_repo_checkout_root()
    if checkout_root is not None:
        for rel in ARTIFACT_SPECS[ArtifactKind.PARRUD].checkout_rel:
            cand = checkout_root / rel
            if os.path.lexists(cand):
                return _validate_regular_file(
                    cand,
                    label=f"checkout:{rel}",
                    trusted_root=checkout_root,
                    require_executable=True,
                )

    raise ArtifactResolutionError(
        f"parrud binary not found (checked binary_path, {env_var}, "
        f"{venv_sibling}, PATH, and verified development checkout)"
    )


def _redact_cdn_target(target: str) -> str:
    if "@" in target and "://" in target:
        scheme, rest = target.split("://", 1)
        if "@" in rest:
            _, host_part = rest.split("@", 1)
            return f"{scheme}://<redacted>@{host_part}"
    return target


def describe_artifact_resolution() -> dict[str, object]:
    """Return a side-effect-free, JSON-safe diagnostic summary of artifact resolution."""
    pkg_root = _package_root()
    g_dir = wheel_guest_dir()
    checkout = find_repo_checkout_root()
    artifacts: dict[str, dict[str, object]] = {}
    for kind in (
        ArtifactKind.DYN,
        ArtifactKind.SEALED,
        ArtifactKind.DYN_CONT,
        ArtifactKind.STDLIB,
        ArtifactKind.DYLINK,
        ArtifactKind.PACKAGES,
        ArtifactKind.BUNDLE_METADATA,
        ArtifactKind.SCIENTIFIC,
        ArtifactKind.SCIENTIFIC_SIMD128,
        ArtifactKind.SCIENTIFIC_SITE,
    ):
        try:
            res = resolve_artifact(kind, required=False)
            if kind == ArtifactKind.DYLINK and res is not None:
                backed = resolve_dylink_manifest()
                if backed is None:
                    res = None
            artifacts[kind.value] = {
                "available": res is not None,
                "path": None if res is None else str(res.path),
                "source": None if res is None else res.source.value,
                "origin": None if res is None else res.origin,
            }
        except ArtifactResolutionError as exc:
            artifacts[kind.value] = {
                "available": False,
                "path": None,
                "source": None,
                "origin": None,
                "error": str(exc),
            }

    cdn_summary: dict[str, object] | None = None
    try:
        cdn_cfg = resolve_cdn_config()
        if cdn_cfg is not None:
            cdn_summary = {
                "configured": True,
                "index": _redact_cdn_target(cdn_cfg.index),
                "release_tag": cdn_cfg.release_tag,
                "offline": cdn_cfg.offline,
                "allow_http": cdn_cfg.allow_http,
                "cache_dir_set": cdn_cfg.cache_dir is not None,
            }
    except ArtifactResolutionError as exc:
        cdn_summary = {"configured": False, "error": str(exc)}

    return {
        "package_root": str(pkg_root),
        "wheel_guest_dir": None if g_dir is None else str(g_dir),
        "checkout_root": None if checkout is None else str(checkout),
        "default_cdn_release_tag": DEFAULT_CDN_RELEASE_TAG,
        "artifacts": artifacts,
        "cdn": cdn_summary,
    }


__all__ = [
    "ARTIFACT_SPECS",
    "BUNDLE_METADATA_SCHEMA",
    "DEFAULT_CDN_RELEASE_TAG",
    "PARRU_CDN_ALLOW_HTTP_ENV",
    "PARRU_CDN_CACHE_DIR_ENV",
    "PARRU_CDN_INDEX_ENV",
    "PARRU_CDN_MIRROR_ENV",
    "PARRU_CDN_OFFLINE_ENV",
    "PARRU_CDN_RELEASE_TAG_ENV",
    "PARRU_GUEST_DIR_ENV",
    "ArtifactKind",
    "ArtifactResolutionError",
    "ArtifactSource",
    "ArtifactSpec",
    "CdnConfig",
    "ResolvedArtifact",
    "describe_artifact_resolution",
    "find_repo_checkout_root",
    "load_embedded_bundle_metadata",
    "resolve_artifact",
    "resolve_bundle_metadata_path",
    "resolve_cdn_config",
    "resolve_dylink_manifest",
    "resolve_dylink_packages_manifest",
    "resolve_parrud_binary",
    "wheel_guest_dir",
]
