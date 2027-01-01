"""Astral `uv 0.14.0` (`=0.0.110`) environment, TOML, venv, two-tier subsetting, and CDN SDK.

Implements:
- `CdnMirror` and `ArtifactRegistry` wrapping `parru._native.PyArtifactRegistry`.
- `configure_uv_venv` and `inspect_uv_venv` delegating to `uv-python-interpreter`.
- TOML config parsing (`parru.toml`, `pyproject.toml`, `uv.lock`, PEP 723 scripts).
- Tier-1 `RuntimePackageSupply` (per-distribution SHA-256 verified pure-Python zips +
  optional subsetted Wasm64 `dylink.0` native bundles).
- Tier-2 `PythonEnvSpec` and `activate_env_in_guest()` enforcing strict live import
  isolation (`sys.prefix`, `/envs/<name>/pyvenv.cfg`, `_ParruEnvGuardFinder`, and
  `sys.modules` purging/stashing for native C-extension bundles).
"""

import base64
import contextlib
import csv
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import tomllib
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast
lazy from collections.abc import Mapping, Sequence

from parru.uv_bootstrap import (
    VerifiedWheelMember,
    WheelBootstrapError,
    _fetch_verified_wheel,
    _select_pure_wheel_entry,
    build_verified_site_zip,
    default_wheel_cache_dir,
    has_executable_magic,
    is_inert_distlib_launcher,
    resolve_universal_pylock,
    validate_member_path,
    verify_wheel_file,
)

_SKIP_TOP_DIRS: frozenset[str] = frozenset({"bin", "__pycache__"})
_EDITABLE_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".git",
        ".hg",
        ".svn",
        ".venv",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "node_modules",
        "target",
        "build",
        "dist",
    }
)
_BENIGN_EDITABLE_PTH_RE = re.compile(
    r"^import\s+(__editable___[A-Za-z0-9_]+_finder|_editable_impl_[A-Za-z0-9_]+)\s*;\s*\1\.install\(\)\s*$"
)
_EDITABLE_FINDER_FILE_RE = re.compile(
    r"^(?:__editable___[A-Za-z0-9_]+_finder|_editable_impl_[A-Za-z0-9_]+)\.py$"
)
_META_UNHASHED: frozenset[str] = frozenset({"RECORD", "INSTALLER", "REQUESTED", "direct_url.json"})
_PEP503_RE = re.compile(r"[-_.]+")
_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_NATIVE_BUNDLE_ROOT_MODULES: dict[str, tuple[str, ...]] = {
    "blas_lapack": (),
    "numpy": ("numpy",),
    "scipy": ("scipy",),
}
_BUILTIN_BUNDLE_NAMES: frozenset[str] = frozenset(_NATIVE_BUNDLE_ROOT_MODULES)
_EXTRA_SITE_ZIP_ROOT_MODULES: dict[str, tuple[str, ...]] = {
    "brotli": ("_brotli", "brotli"),
    "cffi": ("_cffi_backend", "cffi"),
    "hypothesis": (
        "_hypothesis_ftz_detector",
        "_hypothesis_globals",
        "_hypothesis_pytestplugin",
        "hypothesis",
    ),
    "matplotlib": ("matplotlib", "mpl_toolkits", "pylab"),
    "tiktoken": ("tiktoken", "tiktoken_ext"),
    "time_machine": ("_time_machine", "time_machine"),
}


def _load_native() -> Any:
    from parru.session import load_native_module

    mod = load_native_module()
    if mod is None:
        raise RuntimeError("parru._native extension is required for parru.uv_env")
    return mod


def normalize_package_name(raw: str) -> str:
    """PEP 503 canonical package name."""
    return _PEP503_RE.sub("-", raw.strip()).lower()


def normalize_bundle_name(raw: str) -> str:
    """Normalize a native Wasm64 `dylink.0` bundle name (`blas-lapack` -> `blas_lapack`)."""
    base = raw.strip().split(":", 1)[0].split("+", 1)[0]
    return base.strip().replace("-", "_").lower()


def _canonical_bundle_name(raw: str) -> str:
    norm = normalize_bundle_name(raw)
    if norm in {"blas_lapack", "openblas"}:
        return "blas_lapack"
    return norm


def _extract_req_name(spec: str) -> str | None:
    match = _REQ_NAME_RE.match(spec)
    if match is None:
        return None
    return normalize_package_name(match.group(1))


@dataclass(frozen=True, slots=True)
class _PackageBundleMeta:
    depends: tuple[str, ...]
    root_modules: tuple[str, ...]
    site_zip_mount: str | None
    requires_dist: tuple[str, ...] = ()


_MANIFEST_META_CACHE: dict[str, tuple[float, dict[str, _PackageBundleMeta]]] = {}


def _resolve_manifest_base_dir(manifest_path: Path, raw: Mapping[str, Any]) -> Path:
    from parru._artifacts import find_repo_checkout_root

    resolved = manifest_path.resolve()
    base_dir = resolved.parent
    main_guest = raw.get("main_guest")
    probe_raw = main_guest.get("path") if isinstance(main_guest, Mapping) else None
    if isinstance(probe_raw, str) and probe_raw:
        probe_rel = Path(probe_raw)
        if not probe_rel.is_absolute() and not (base_dir / probe_rel).exists():
            for anc in resolved.parents:
                if (anc / probe_rel).exists():
                    return anc
    repo_root = find_repo_checkout_root()
    if repo_root is not None and (repo_root / "guest" / "cpython" / "provenance").is_dir():
        return repo_root
    return base_dir


def _extract_zip_top_level_modules(zip_path: Path) -> tuple[str, ...]:
    modules: set[str] = set()
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            for name in names:
                if name.endswith(".dist-info/top_level.txt"):
                    raw_txt = zf.read(name).decode("utf-8", errors="replace")
                    for line in raw_txt.splitlines():
                        mod = line.strip().strip("/")
                        if mod and not mod.startswith("#"):
                            modules.add(mod.split("/", 1)[0].removesuffix(".py"))
            for name in names:
                top = name.split("/", 1)[0]
                if not top or top.endswith((".dist-info", ".data")) or top in _SKIP_TOP_DIRS:
                    continue
                if top.endswith(".py"):
                    modules.add(top.removesuffix(".py"))
                elif "/" in name or "." not in top:
                    modules.add(top)
    except OSError, zipfile.BadZipFile:
        return ()
    return tuple(sorted(modules))


def _load_manifest_bundle_meta(manifest_path: Path) -> dict[str, _PackageBundleMeta]:
    if not manifest_path.is_file():
        return {}
    cache_key = str(manifest_path.resolve())
    try:
        mtime = manifest_path.stat().st_mtime
        cached = _MANIFEST_META_CACHE.get(cache_key)
        if cached is not None and cached[0] == mtime:
            return cached[1]
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(raw, Mapping):
            return {}
        base_dir = _resolve_manifest_base_dir(manifest_path, raw)
        variants = raw.get("variants")
        if not isinstance(variants, Mapping):
            return {}
        # Prefer scalar variant first, then merge any additional variants.
        ordered_vmaps: list[Mapping[str, Any]] = []
        scalar = variants.get("scalar")
        if isinstance(scalar, Mapping):
            ordered_vmaps.append(scalar)
        for vname, vmap in variants.items():
            if vname != "scalar" and isinstance(vmap, Mapping):
                ordered_vmaps.append(vmap)

        out: dict[str, _PackageBundleMeta] = {}
        for vmap in ordered_vmaps:
            for raw_key, meta in vmap.items():
                if not isinstance(meta, Mapping):
                    continue
                norm = _canonical_bundle_name(str(raw_key))
                if not norm or norm in out:
                    continue
                deps = tuple(
                    _canonical_bundle_name(str(d))
                    for d in (meta.get("depends") or ())
                    if str(d).strip()
                )
                req_dist = tuple(
                    str(r).strip() for r in (meta.get("requires_dist") or ()) if str(r).strip()
                )
                roots: set[str] = set()
                for ext in meta.get("extensions") or ():
                    if isinstance(ext, Sequence) and not isinstance(ext, str) and ext:
                        root = str(ext[0]).split(".", 1)[0].strip()
                        if root:
                            roots.add(root)
                sz = meta.get("site_zip")
                site_zip_mount: str | None = None
                if isinstance(sz, Mapping):
                    raw_mount = sz.get("mount_path")
                    site_zip_mount = (
                        str(raw_mount)
                        if isinstance(raw_mount, str) and raw_mount.strip()
                        else f"/lib/site-packages/parru-{norm}-site.zip"
                    )
                    raw_path = sz.get("path")
                    if isinstance(raw_path, str) and raw_path.strip():
                        p = Path(raw_path)
                        cand = p if p.is_absolute() else base_dir / p
                        if cand.is_file():
                            roots.update(_extract_zip_top_level_modules(cand))
                    roots.update(_EXTRA_SITE_ZIP_ROOT_MODULES.get(norm, ()))
                out[norm] = _PackageBundleMeta(
                    depends=deps,
                    root_modules=tuple(sorted(roots)),
                    site_zip_mount=site_zip_mount,
                    requires_dist=req_dist,
                )
        _MANIFEST_META_CACHE[cache_key] = (mtime, out)
        return out
    except OSError, ValueError, TypeError:
        return {}


def _default_dylink_packages_manifest() -> Path | None:
    from parru._artifacts import resolve_dylink_packages_manifest

    return resolve_dylink_packages_manifest()


def _load_embedded_bundle_meta() -> dict[str, _PackageBundleMeta]:
    """Load metadata-only 43-bundle catalog from installed wheel `parru/_guest/`."""
    from parru._artifacts import ArtifactResolutionError, load_embedded_bundle_metadata

    try:
        raw_bundles = load_embedded_bundle_metadata()
    except ArtifactResolutionError:
        return {}
    out: dict[str, _PackageBundleMeta] = {}
    for raw_key, entry in raw_bundles.items():
        norm = _canonical_bundle_name(raw_key)
        if not norm:
            continue
        deps = tuple(
            _canonical_bundle_name(str(d)) for d in (entry.get("depends") or ()) if str(d).strip()
        )
        req_dist = tuple(
            str(r).strip() for r in (entry.get("requires_dist") or ()) if str(r).strip()
        )
        roots: set[str] = {
            str(r).strip() for r in (entry.get("root_modules") or ()) if str(r).strip()
        }
        for ext in entry.get("extensions") or ():
            if isinstance(ext, str) and ext.strip():
                roots.add(ext.strip().split(".", 1)[0])
            elif isinstance(ext, Sequence) and not isinstance(ext, str) and ext:
                root = str(ext[0]).split(".", 1)[0].strip()
                if root:
                    roots.add(root)
        roots.update(_EXTRA_SITE_ZIP_ROOT_MODULES.get(norm, ()))
        raw_mount = entry.get("site_zip_mount_path")
        mount = str(raw_mount).strip() if isinstance(raw_mount, str) and raw_mount.strip() else None
        out[norm] = _PackageBundleMeta(
            depends=deps,
            root_modules=tuple(sorted(roots)),
            site_zip_mount=mount,
            requires_dist=req_dist,
        )
    return out


def _merge_bundle_meta(
    base: _PackageBundleMeta | None,
    overlay: _PackageBundleMeta,
) -> _PackageBundleMeta:
    """Merge a sparse manifest overlay onto richer metadata without erasing omitted fields."""
    if base is None:
        return overlay
    return _PackageBundleMeta(
        depends=overlay.depends or base.depends,
        root_modules=overlay.root_modules or base.root_modules,
        site_zip_mount=(
            overlay.site_zip_mount if overlay.site_zip_mount is not None else base.site_zip_mount
        ),
        requires_dist=overlay.requires_dist or base.requires_dist,
    )


def _load_manifest_variant_bundle_names(manifest_path: Path, *, variant: str) -> set[str]:
    if not manifest_path.is_file():
        return set()
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return set()
    if not isinstance(raw, Mapping):
        return set()
    variants = raw.get("variants")
    if not isinstance(variants, Mapping):
        return set()
    vmap = variants.get(variant)
    if not isinstance(vmap, Mapping):
        return set()
    names: set[str] = set()
    for raw_key in vmap:
        norm = _canonical_bundle_name(str(raw_key))
        if norm:
            names.add(norm)
    return names


def _load_registry_bundle_meta(
    registry: Any | None,
    base_meta: Mapping[str, _PackageBundleMeta],
    *,
    variant: str = "scalar",
) -> dict[str, _PackageBundleMeta]:
    """Read selected-variant bundle entries from `registry.load_index()`."""
    if registry is None or not hasattr(registry, "load_index"):
        return {}
    try:
        idx = registry.load_index()
    except Exception as exc:
        raise WheelBootstrapError(f"failed to load CDN registry index: {exc}") from exc
    if not isinstance(idx, Mapping):
        raise WheelBootstrapError("malformed CDN registry index: expected JSON object")
    dylink_bundles = idx.get("dylink_bundles")
    if not isinstance(dylink_bundles, Mapping):
        raise WheelBootstrapError("malformed CDN registry index: missing 'dylink_bundles' mapping")
    vmap = dylink_bundles.get(variant)
    if not isinstance(vmap, Mapping):
        return {}

    out: dict[str, _PackageBundleMeta] = {}
    for raw_key, bmeta in vmap.items():
        if not isinstance(bmeta, Mapping):
            continue
        norm = _canonical_bundle_name(str(raw_key))
        if not norm or norm in out:
            continue
        fallback = base_meta.get(norm)
        if "depends" in bmeta:
            deps = tuple(
                _canonical_bundle_name(str(d))
                for d in (bmeta.get("depends") or ())
                if str(d).strip()
            )
        elif fallback is not None:
            deps = fallback.depends
        else:
            deps = ()

        if "root_modules" in bmeta:
            roots = tuple(
                sorted(
                    {str(r).strip() for r in (bmeta.get("root_modules") or ()) if str(r).strip()}
                )
            )
        elif fallback is not None:
            roots = fallback.root_modules
        else:
            roots = (norm,) if norm != "blas_lapack" else ()

        if "site_zip_mount_path" in bmeta:
            raw_m = bmeta.get("site_zip_mount_path")
            mount = str(raw_m).strip() if isinstance(raw_m, str) and raw_m.strip() else None
        elif fallback is not None:
            mount = fallback.site_zip_mount
        elif bmeta.get("site_zip_artifact"):
            mount = f"/lib/site-packages/parru-{norm}-site.zip"
        else:
            mount = None

        if "requires_dist" in bmeta:
            req_dist = tuple(
                str(r).strip() for r in (bmeta.get("requires_dist") or ()) if str(r).strip()
            )
        elif fallback is not None:
            req_dist = fallback.requires_dist
        else:
            req_dist = ()

        out[norm] = _PackageBundleMeta(
            depends=deps,
            root_modules=roots,
            site_zip_mount=mount,
            requires_dist=req_dist,
        )
    return out


def _load_all_bundle_meta(
    manifest_path: Path | None = None,
    *,
    registry: Any | None = None,
    variant: str = "scalar",
) -> dict[str, _PackageBundleMeta]:
    """Load descriptive metadata (depends/root_modules/site_zip_mount/requires_dist).

    This table is descriptive only and must NEVER be confused with provider-backed
    materializable bundle availability (`_available_dylink_bundle_names`).
    """
    meta: dict[str, _PackageBundleMeta] = {
        "blas_lapack": _PackageBundleMeta(depends=(), root_modules=(), site_zip_mount=None),
        "numpy": _PackageBundleMeta(
            depends=("blas_lapack",),
            root_modules=("numpy",),
            site_zip_mount="/lib/site-packages/parru-numpy-site.zip",
        ),
        "scipy": _PackageBundleMeta(
            depends=("blas_lapack", "numpy"),
            root_modules=("scipy",),
            site_zip_mount="/lib/site-packages/parru-scipy-site.zip",
        ),
    }
    for k, v in _load_embedded_bundle_meta().items():
        meta[k] = _merge_bundle_meta(meta.get(k), v)
    default_pkg_manifest = _default_dylink_packages_manifest()
    if default_pkg_manifest is not None:
        for k, v in _load_manifest_bundle_meta(default_pkg_manifest).items():
            meta[k] = _merge_bundle_meta(meta.get(k), v)
    if registry is not None:
        for k, v in _load_registry_bundle_meta(registry, meta, variant=variant).items():
            meta[k] = _merge_bundle_meta(meta.get(k), v)
    if manifest_path is not None and manifest_path.is_file():
        for k, v in _load_manifest_bundle_meta(manifest_path).items():
            meta[k] = _merge_bundle_meta(meta.get(k), v)
        if manifest_path.name == "dylink-scientific-bundles.json":
            sibling = manifest_path.parent / "dylink-packages.json"
            if sibling.is_file():
                for k, v in _load_manifest_bundle_meta(sibling).items():
                    meta[k] = _merge_bundle_meta(meta.get(k), v)
    return meta


def load_bundle_install_metadata(
    manifest_path: Path | None = None,
    *,
    registry: Any | None = None,
    variant: str = "scalar",
) -> dict[str, dict[str, Any]]:
    """Return `{bundle_name: {'depends': ..., 'requires_dist': ...}}` without repo assumptions."""
    all_meta = _load_all_bundle_meta(manifest_path, registry=registry, variant=variant)
    return {
        k: {
            "depends": list(v.depends),
            "requires_dist": list(v.requires_dist),
            "root_modules": list(v.root_modules),
            "site_zip_mount_path": v.site_zip_mount,
        }
        for k, v in all_meta.items()
    }


def _load_package_bundle_deps(
    *,
    manifest_path: Path | None = None,
    registry: Any | None = None,
    variant: str = "scalar",
) -> dict[str, tuple[str, ...]]:
    """Load `{bundle_name: (dep, ...)}` across wheel metadata, registry, and optional provenance."""
    return {
        k: v.depends
        for k, v in _load_all_bundle_meta(manifest_path, registry=registry, variant=variant).items()
    }


def _available_dylink_bundle_names(
    manifest_path: Path | None = None,
    *,
    registry: Any | None = None,
    variant: str = "scalar",
) -> frozenset[str]:
    """Return strictly provider-backed bundle names for `variant` (never metadata-only!)."""
    if registry is not None:
        reg_meta = _load_registry_bundle_meta(registry, {}, variant=variant)
        return frozenset(reg_meta)

    target_manifest = manifest_path
    if target_manifest is None:
        from parru._artifacts import resolve_dylink_manifest

        target_manifest = resolve_dylink_manifest(variant=variant)
    if target_manifest is None or not target_manifest.is_file():
        return frozenset()

    names = _load_manifest_variant_bundle_names(target_manifest, variant=variant)
    if target_manifest.name == "dylink-scientific-bundles.json":
        sibling = target_manifest.parent / "dylink-packages.json"
        if sibling.is_file():
            names.update(_load_manifest_variant_bundle_names(sibling, variant=variant))
    return frozenset(names)


def _bundle_root_modules(
    bundle_name: str,
    *,
    manifest_path: Path | None = None,
    registry: Any | None = None,
    variant: str = "scalar",
) -> tuple[str, ...]:
    norm = _canonical_bundle_name(bundle_name)
    if not norm:
        return ()
    all_meta = _load_all_bundle_meta(manifest_path, registry=registry, variant=variant)
    if norm in all_meta:
        return all_meta[norm].root_modules
    return (norm,)


def _bundle_site_zip_mount(
    bundle_name: str,
    *,
    manifest_path: Path | None = None,
    registry: Any | None = None,
    variant: str = "scalar",
) -> str | None:
    norm = _canonical_bundle_name(bundle_name)
    if not norm:
        return None
    all_meta = _load_all_bundle_meta(manifest_path, registry=registry, variant=variant)
    if norm in all_meta:
        return all_meta[norm].site_zip_mount
    return f"/lib/site-packages/parru-{norm}-site.zip"


def _build_native_available_names(bundles: Sequence[str]) -> frozenset[str]:
    names: set[str] = set()
    for raw in bundles:
        norm = _canonical_bundle_name(raw)
        if not norm:
            continue
        names.add(norm)
        names.add(norm.replace("_", "-"))
        names.add(normalize_package_name(norm))
        if norm == "blas_lapack":
            names.update({"blas-lapack", "blas_lapack", "openblas"})
    return frozenset(names)


def _resolve_bundle_closure(
    bundles: Sequence[str],
    *,
    manifest_path: Path | None = None,
    registry: Any | None = None,
    variant: str = "scalar",
) -> tuple[str, ...]:
    pkg_deps = _load_package_bundle_deps(
        manifest_path=manifest_path, registry=registry, variant=variant
    )
    out: set[str] = set()
    stack: list[str] = []
    for raw in bundles:
        norm = _canonical_bundle_name(raw)
        if not norm:
            continue
        stack.append(norm)
    while stack:
        cur = stack.pop()
        if cur in out:
            continue
        out.add(cur)
        if cur == "numpy":
            stack.append("blas_lapack")
        elif cur == "scipy":
            stack.extend(("blas_lapack", "numpy"))
        elif cur in pkg_deps:
            stack.extend(pkg_deps[cur])
    ordered = [name for name in ("blas_lapack", "numpy", "scipy") if name in out]
    # Topological ordering for package bundles (deps before dependents).
    remaining = sorted(name for name in out if name not in _BUILTIN_BUNDLE_NAMES)
    placed: list[str] = []
    seen_placed: set[str] = set(ordered)
    while remaining:
        progressed = False
        for name in list(remaining):
            deps = [d for d in pkg_deps.get(name, ()) if d in out]
            if all(d in seen_placed for d in deps):
                placed.append(name)
                seen_placed.add(name)
                remaining.remove(name)
                progressed = True
        if not progressed:
            placed.extend(remaining)
            break
    ordered.extend(placed)
    return tuple(ordered)


def _split_supply_specs(
    specs: Sequence[str],
    *,
    manifest_path: Path | None = None,
    registry: Any | None = None,
    variant: str = "scalar",
    available_bundles: frozenset[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Split requirement strings into `(pure_python_specs, native_bundle_names)`."""
    avail = (
        available_bundles
        if available_bundles is not None
        else _available_dylink_bundle_names(manifest_path, registry=registry, variant=variant)
    )
    pure: list[str] = []
    bundles: list[str] = []
    for raw in specs:
        text = raw.strip()
        if not text:
            continue
        name = _extract_req_name(text)
        norm = _canonical_bundle_name(name) if name is not None and name else ""
        if norm and norm in avail:
            bundles.append(norm)
        else:
            pure.append(text)
    return pure, bundles


@dataclass(frozen=True, slots=True)
class CdnMirror:
    """Provider-agnostic artifact mirror specification (R2, HTTP/S3, GitHub Releases, local)."""

    kind: str
    target: str

    @classmethod
    def cloudflare_r2(cls, base_url: str, *, release: str | None = None) -> CdnMirror:
        clean = base_url.rstrip("/")
        if release is not None and release.strip():
            clean = f"{clean}/{release.strip('/')}"
        return cls(kind="cloudflare-r2", target=f"r2:{clean}")

    @classmethod
    def http(cls, base_url: str, *, release: str | None = None) -> CdnMirror:
        clean = base_url.rstrip("/")
        if release is not None and release.strip():
            clean = f"{clean}/{release.strip('/')}"
        return cls(kind="http", target=clean)

    @classmethod
    def github_releases(cls, owner: str, repo: str, tag: str) -> CdnMirror:
        return cls(kind="github-releases", target=f"github:{owner}/{repo}@{tag}")

    @classmethod
    def local(cls, path: Path | str) -> CdnMirror:
        return cls(kind="local", target=f"file://{Path(path).resolve()}")

    def to_spec(self) -> str:
        return self.target


class ArtifactRegistry:
    """Content-addressed SHA-256 Wasm64 release artifact registry backed by Rust."""

    def __init__(
        self,
        mirrors: Sequence[CdnMirror | str] | None = None,
        *,
        cache_dir: Path | str | None = None,
        release_tag: str | None = None,
        offline: bool = False,
        allow_http_plaintext: bool = False,
        _native_registry: Any | None = None,
    ) -> None:
        if _native_registry is not None:
            self._inner = _native_registry
            return
        if mirrors is None or len(mirrors) == 0:
            raise ValueError("ArtifactRegistry requires at least one mirror")
        native = _load_native()
        cls_obj = native.PyArtifactRegistry
        specs = [m.to_spec() if isinstance(m, CdnMirror) else str(m) for m in mirrors]
        self._inner = cls_obj(
            specs,
            cache_dir=None if cache_dir is None else str(cache_dir),
            release_tag=release_tag,
            offline=offline,
            allow_http_plaintext=allow_http_plaintext,
        )

    @classmethod
    def from_toml(
        cls,
        toml_path: Path | str,
        *,
        cache_dir: Path | str | None = None,
        offline: bool | None = None,
        allow_http_plaintext: bool | None = None,
    ) -> ArtifactRegistry:
        native = _load_native()
        inner = native.PyArtifactRegistry.from_toml(
            str(toml_path),
            cache_dir=None if cache_dir is None else str(cache_dir),
            offline=offline,
            allow_http_plaintext=allow_http_plaintext,
        )
        return cls(_native_registry=inner)

    @property
    def cache_dir(self) -> Path:
        return Path(str(self._inner.cache_dir))

    def load_index(self) -> dict[str, Any]:
        return dict(self._inner.load_index())

    def fetch_artifact(self, key: str) -> dict[str, Any]:
        return dict(self._inner.fetch_artifact(key))

    def fetch_core(self) -> dict[str, Any]:
        """Fetch ONLY lean `cpython-dyn` + `stdlib` (zero BLAS/NumPy/SciPy downloads)."""
        return dict(self._inner.fetch_core())

    def materialize_dylink_catalog(
        self,
        bundles: Sequence[str] | None = None,
        *,
        variant: str = "scalar",
        allow_scientific_v128: bool = False,
    ) -> dict[str, Any]:
        """Fetch ONLY the requested bundle closure and emit a cached dylink manifest."""
        bundle_list = None if bundles is None else [str(b) for b in bundles]
        return dict(
            self._inner.materialize_dylink_catalog(
                bundles=bundle_list,
                variant=variant,
                allow_scientific_v128=allow_scientific_v128,
            )
        )


@dataclass(frozen=True, slots=True)
class UvVenvConfig:
    """Configuration for creating or updating a host `uv` virtualenv (Python >= 3.15.3)."""

    path: Path
    prompt: str | None = None
    python_executable: Path | None = None
    system_site_packages: bool = False
    relocatable: bool = False
    seed: bool = False
    clear: bool = False
    allow_existing: bool = False
    parru_env: str | None = None
    parru_supply_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class UvVenvInfo:
    """Inspection result produced by Astral's `uv-python-interpreter` crate."""

    root: Path
    python_executable: Path
    python_version: str
    implementation_name: str
    is_uv: bool
    is_seed: bool
    include_system_site_packages: bool
    relocatable: bool
    site_packages: tuple[Path, ...]
    installed_distributions: tuple[dict[str, Any], ...]


def _venv_dict_to_info(raw: Mapping[str, Any]) -> UvVenvInfo:
    return UvVenvInfo(
        root=Path(str(raw["root"])),
        python_executable=Path(str(raw["python_executable"])),
        python_version=str(raw["python_version"]),
        implementation_name=str(raw["implementation_name"]),
        is_uv=bool(raw["is_uv"]),
        is_seed=bool(raw["is_seed"]),
        include_system_site_packages=bool(raw["include_system_site_packages"]),
        relocatable=bool(raw["relocatable"]),
        site_packages=tuple(Path(str(p)) for p in raw.get("site_packages", ())),
        installed_distributions=tuple(dict(d) for d in raw.get("installed_distributions", ())),
    )


def configure_uv_venv(
    config: UvVenvConfig | Path | str,
    *,
    prompt: str | None = None,
    python_executable: Path | str | None = None,
    system_site_packages: bool = False,
    relocatable: bool = False,
    seed: bool = False,
    clear: bool = False,
    allow_existing: bool = False,
    parru_env: str | None = None,
    parru_supply_sha256: str | None = None,
) -> UvVenvInfo:
    """Create or update a host `uv` virtualenv via Rust `uv-python-interpreter`."""
    native = _load_native()
    if isinstance(config, UvVenvConfig):
        cfg = config
    else:
        cfg = UvVenvConfig(
            path=Path(config),
            prompt=prompt,
            python_executable=(None if python_executable is None else Path(python_executable)),
            system_site_packages=system_site_packages,
            relocatable=relocatable,
            seed=seed,
            clear=clear,
            allow_existing=allow_existing,
            parru_env=parru_env,
            parru_supply_sha256=parru_supply_sha256,
        )
    raw = native.configure_uv_venv(
        str(cfg.path),
        prompt=cfg.prompt,
        python_executable=None if cfg.python_executable is None else str(cfg.python_executable),
        system_site_packages=cfg.system_site_packages,
        relocatable=cfg.relocatable,
        seed=cfg.seed,
        clear=cfg.clear,
        allow_existing=cfg.allow_existing,
        parru_env=cfg.parru_env,
        parru_supply_sha256=cfg.parru_supply_sha256,
    )
    return _venv_dict_to_info(raw)


def inspect_uv_venv(path: Path | str) -> UvVenvInfo:
    """Inspect an existing host `uv` virtualenv via Rust `uv-python-interpreter`."""
    native = _load_native()
    return _venv_dict_to_info(native.inspect_uv_venv(str(path)))


def parse_pyproject_toml(path: Path | str) -> dict[str, Any]:
    return dict(_load_native().parse_pyproject_toml(str(path)))


def parse_parru_toml(path: Path | str) -> dict[str, Any]:
    return dict(_load_native().parse_parru_toml(str(path)))


def parse_uv_lock(path: Path | str) -> dict[str, Any]:
    return dict(_load_native().parse_uv_lock(str(path)))


def parse_pep723_script(source: str) -> dict[str, Any] | None:
    res = _load_native().parse_pep723_script(source)
    return None if res is None else dict(res)


def plan_runtime_supply(
    toml_path: Path | str,
    *,
    allow_scientific_v128: bool = False,
) -> dict[str, Any]:
    return dict(
        _load_native().plan_runtime_supply(
            str(toml_path),
            allow_scientific_v128=allow_scientific_v128,
        )
    )


def plan_env_subset(
    *,
    toml_path: Path | str | None = None,
    env_name: str = "",
    supplied_dists: Sequence[dict[str, Any]] | None = None,
    supplied_bundles: Sequence[str] | None = None,
    extra_packages: Sequence[str] = (),
    extra_bundles: Sequence[str] = (),
    extra_exclude: Sequence[str] = (),
    script_source: str | None = None,
    allow_scientific_v128: bool = False,
) -> dict[str, Any]:
    return dict(
        _load_native().plan_env_subset(
            toml_path=None if toml_path is None else str(toml_path),
            env_name=env_name,
            supplied_dists=None if supplied_dists is None else list(supplied_dists),
            supplied_bundles=None if supplied_bundles is None else list(supplied_bundles),
            extra_packages=list(extra_packages),
            extra_bundles=list(extra_bundles),
            extra_exclude=list(extra_exclude),
            script_source=script_source,
            allow_scientific_v128=allow_scientific_v128,
        )
    )


@dataclass(frozen=True, slots=True)
class SuppliedPackage:
    """Single pure-Python distribution packed as a verified deterministic zip for Tier-1 supply."""

    name: str
    version: str
    requires_dist: tuple[str, ...]
    top_level_modules: tuple[str, ...]
    zip_bytes: bytes
    zip_sha256: str
    patchfs_zip_path: str
    file_count: int

    def to_dist_node(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "requires_dist": list(self.requires_dist),
        }


def _parse_dist_info_meta(dist_info_dir: Path) -> tuple[str, str, tuple[str, ...]]:
    meta_path = dist_info_dir / "METADATA"
    fallback_name = dist_info_dir.name.removesuffix(".dist-info")
    name = fallback_name.split("-", 1)[0]
    version = "0"
    requires_dist: list[str] = []
    if meta_path.is_file():
        for line in meta_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                break
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            kl = key.strip().lower()
            v = val.strip()
            if kl == "name":
                name = v
            elif kl == "version":
                version = v
            elif kl == "requires-dist":
                requires_dist.append(v)
    return normalize_package_name(name), version, tuple(requires_dist)


def _extract_top_level_modules(dist_info_dir: Path, member_paths: Sequence[str]) -> tuple[str, ...]:
    tl_file = dist_info_dir / "top_level.txt"
    modules: set[str] = set()
    if tl_file.is_file():
        for line in tl_file.read_text(encoding="utf-8", errors="replace").splitlines():
            mod = line.strip().strip("/")
            if mod:
                modules.add(mod.split("/", 1)[0].removesuffix(".py"))
    if not modules:
        for rel in member_paths:
            top = rel.split("/", 1)[0]
            if top.endswith((".dist-info", ".data")) or top in _SKIP_TOP_DIRS:
                continue
            if top.endswith(".py"):
                modules.add(top.removesuffix(".py"))
            elif "." not in top:
                modules.add(top)
    return tuple(sorted(modules))


def _walk_pure_python_source_root(
    src_root: Path,
    *,
    seen_rel: set[str],
    dist_members: list[VerifiedWheelMember],
    member_rel_list: list[str],
    only_package_entries: bool = False,
) -> None:
    """Walk a local pure-Python source root without following symlinks or leaking native code."""
    if src_root.is_symlink():
        raise WheelBootstrapError(f"symlink forbidden as editable source root: {src_root!r}")
    if not src_root.is_dir():
        return

    def _visit(dir_path: Path, *, is_top: bool) -> None:
        for child in sorted(dir_path.iterdir(), key=lambda p: p.name):
            name = child.name
            if child.is_symlink():
                raise WheelBootstrapError(
                    f"symlink forbidden in editable/workspace source tree: {child!r}"
                )
            if name in _EDITABLE_SKIP_DIRS or name.endswith((".dist-info", ".egg-info")):
                continue
            if name.startswith(".") and name != "py.typed":
                continue
            if child.is_dir():
                if is_top and only_package_entries and not (child / "__init__.py").is_file():
                    continue
                _visit(child, is_top=False)
                continue
            if not child.is_file():
                continue
            if is_top and only_package_entries and (not name.endswith(".py") or name == "setup.py"):
                continue
            rel = child.relative_to(src_root).as_posix()
            clean = validate_member_path(rel, allow_inert_distlib_launcher=False)
            if clean in seen_rel:
                continue
            payload = child.read_bytes()
            if clean.lower().endswith(".bin") and has_executable_magic(payload):
                raise WheelBootstrapError(
                    f"executable binary disguised as .bin forbidden in editable source: {clean!r}"
                )
            digest = hashlib.sha256(payload).digest()
            seen_rel.add(clean)
            member_rel_list.append(clean)
            dist_members.append(
                VerifiedWheelMember(
                    member_path=clean,
                    patchfs_path=f"/lib/site-packages/{clean}",
                    sha256_hex=digest.hex(),
                    data=payload,
                )
            )

    _visit(src_root, is_top=True)


def _parse_direct_url_editable_root(dist_dir: Path) -> Path | None:
    direct_url = dist_dir / "direct_url.json"
    if not direct_url.is_file() or direct_url.is_symlink():
        return None
    try:
        raw = json.loads(direct_url.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return None
    if not isinstance(raw, Mapping):
        return None
    dir_info = raw.get("dir_info")
    if not isinstance(dir_info, Mapping) or dir_info.get("editable") is not True:
        return None
    url = str(raw.get("url") or "").strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "file":
        return None
    root = Path(urllib.request.url2pathname(parsed.path))
    if root.is_symlink():
        raise WheelBootstrapError(f"symlink forbidden as editable direct_url root: {root!r}")
    src_dir = root / "src"
    if src_dir.is_dir():
        return src_dir
    return root if root.is_dir() else None


def _collect_editable_roots(
    target_dir: Path,
    dist_dir: Path,
    pth_items: Sequence[tuple[str, bytes]],
) -> list[Path]:
    """Validate `.pth` members fail-closed and return resolved editable source directories."""
    roots: list[Path] = []
    seen_roots: set[Path] = set()
    needs_direct_url = False

    for rel_name, payload in pth_items:
        text = payload.decode("utf-8", errors="replace")
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith(("import ", "import\t")):
                if _BENIGN_EDITABLE_PTH_RE.match(line):
                    needs_direct_url = True
                    continue
                raise WheelBootstrapError(
                    f"forbidden executable import directive in .pth {rel_name!r}: {line!r}"
                )
            if "\x00" in line:
                raise WheelBootstrapError(f"invalid NUL byte in .pth {rel_name!r}")
            cand = Path(line)
            if not cand.is_absolute():
                cand = target_dir / cand
            if cand.is_symlink():
                raise WheelBootstrapError(f"symlink forbidden in .pth path: {cand!r}")
            if cand.is_dir():
                resolved = cand.resolve()
                if resolved not in seen_roots:
                    seen_roots.add(resolved)
                    roots.append(resolved)

    direct_root = _parse_direct_url_editable_root(dist_dir)
    if direct_root is not None and (needs_direct_url or not roots):
        resolved = direct_root.resolve()
        if resolved not in seen_roots:
            seen_roots.add(resolved)
            roots.append(resolved)
    return roots


def _pack_site_dir_per_dist(
    target_dir: Path,
    *,
    allow: frozenset[str] | None = None,
    exclude: frozenset[str] = frozenset(),
    precompile_pyc: bool = True,
    strict_unlisted: bool = True,
) -> dict[str, SuppliedPackage]:
    """Verify every `*.dist-info/RECORD` inside `target_dir` and pack one zip per distribution."""
    record_paths = sorted(target_dir.glob("*.dist-info/RECORD"))
    if not record_paths:
        return {}

    supplied: dict[str, SuppliedPackage] = {}
    for rec_path in record_paths:
        dist_dir = rec_path.parent
        dist_name, dist_ver, requires_dist = _parse_dist_info_meta(dist_dir)
        if allow is not None and dist_name not in allow:
            continue
        if dist_name in exclude:
            continue

        dist_members: list[VerifiedWheelMember] = []
        member_rel_list: list[str] = []
        pth_items: list[tuple[str, bytes]] = []
        editable_finder_candidates: list[tuple[str, bytes, bytes]] = []
        seen_rel: set[str] = set()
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
                if top_dir in _SKIP_TOP_DIRS or clean in seen_rel:
                    continue
                seen_rel.add(clean)
                disk_path = target_dir / clean
                if disk_path.is_symlink():
                    raise WheelBootstrapError(f"symlink forbidden in wheel member: {clean!r}")
                if not disk_path.is_file():
                    continue
                payload = disk_path.read_bytes()
                digest = hashlib.sha256(payload).digest()
                is_unhashed_meta = clean.endswith(".dist-info/RECORD") or (
                    ".dist-info/" in clean and clean.rsplit("/", 1)[-1] in _META_UNHASHED
                )
                if not is_unhashed_meta:
                    if not hash_field.startswith("sha256="):
                        if strict_unlisted:
                            raise WheelBootstrapError(
                                f"RECORD entry missing sha256 digest: {clean!r} ({hash_field!r})"
                            )
                    else:
                        exp_b64 = hash_field.removeprefix("sha256=")
                        got_b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
                        if got_b64 != exp_b64:
                            raise WheelBootstrapError(
                                f"SHA-256 mismatch for {clean!r}: expected {exp_b64}, got {got_b64}"
                            )
                if clean.lower().endswith(".bin") and has_executable_magic(payload):
                    raise WheelBootstrapError(
                        f"executable binary disguised as .bin forbidden in site-packages: {clean!r}"
                    )
                if is_inert_distlib_launcher(clean):
                    continue
                if clean.lower().endswith(".pth"):
                    pth_items.append((clean, payload))
                    continue
                if _EDITABLE_FINDER_FILE_RE.match(clean):
                    editable_finder_candidates.append((clean, payload, digest))
                    continue
                member_rel_list.append(clean)
                dist_members.append(
                    VerifiedWheelMember(
                        member_path=clean,
                        patchfs_path=f"/lib/site-packages/{clean}",
                        sha256_hex=digest.hex(),
                        data=payload,
                    )
                )

        editable_roots = _collect_editable_roots(target_dir, dist_dir, pth_items)
        if editable_roots:
            for ed_root in editable_roots:
                only_pkg = ed_root.name != "src" and (ed_root / "pyproject.toml").is_file()
                _walk_pure_python_source_root(
                    ed_root,
                    seen_rel=seen_rel,
                    dist_members=dist_members,
                    member_rel_list=member_rel_list,
                    only_package_entries=only_pkg,
                )
        else:
            for clean, payload, digest in editable_finder_candidates:
                member_rel_list.append(clean)
                dist_members.append(
                    VerifiedWheelMember(
                        member_path=clean,
                        patchfs_path=f"/lib/site-packages/{clean}",
                        sha256_hex=digest.hex(),
                        data=payload,
                    )
                )

        if not dist_members:
            continue
        patchfs_zip_path, zip_bytes, zip_sha = _build_dist_supply_zip(
            dist_name,
            dist_ver,
            dist_members,
            precompile_pyc=precompile_pyc,
        )
        top_mods = _extract_top_level_modules(dist_dir, member_rel_list)
        supplied[dist_name] = SuppliedPackage(
            name=dist_name,
            version=dist_ver,
            requires_dist=requires_dist,
            top_level_modules=top_mods,
            zip_bytes=zip_bytes,
            zip_sha256=zip_sha,
            patchfs_zip_path=patchfs_zip_path,
            file_count=len(dist_members),
        )
    return supplied


def _build_dist_supply_zip(
    dist_name: str,
    dist_ver: str,
    dist_members: Sequence[VerifiedWheelMember],
    *,
    precompile_pyc: bool = True,
) -> tuple[str, bytes, str]:
    hasher = hashlib.sha256()
    for member in sorted(dist_members, key=lambda item: item.member_path):
        hasher.update(member.member_path.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(member.sha256_hex.encode("ascii"))
        hasher.update(b"\n")
    patchfs_zip_path = f"/lib/supply/{dist_name}-{dist_ver}-{hasher.hexdigest()[:12]}.zip"
    zip_bytes, zip_sha = build_verified_site_zip(
        dist_members,
        precompile_pyc=precompile_pyc,
        mount_prefix=patchfs_zip_path,
    )
    return patchfs_zip_path, zip_bytes, zip_sha


def _pack_verified_wheel(
    norm_name: str,
    dist_ver: str,
    whl_path: Path,
    *,
    precompile_pyc: bool = True,
) -> SuppliedPackage | None:
    whl_members = verify_wheel_file(whl_path, strip_inert_distlib_launchers=True)
    dist_members: list[VerifiedWheelMember] = []
    member_rel_list: list[str] = []
    requires_dist: list[str] = []
    top_level_txt: list[str] = []
    for m in whl_members:
        top_dir = m.member_path.split("/", 1)[0]
        if top_dir in _SKIP_TOP_DIRS or "__pycache__" in m.member_path.split("/"):
            continue
        if ".data/" in m.member_path:
            continue
        if m.member_path.endswith(".dist-info/METADATA"):
            for line in m.data.decode("utf-8", errors="replace").splitlines():
                if not line.strip():
                    break
                if line.lower().startswith("requires-dist:"):
                    requires_dist.append(line.split(":", 1)[1].strip())
        elif m.member_path.endswith(".dist-info/top_level.txt"):
            top_level_txt = [
                ln.strip().replace("/", ".")
                for ln in m.data.decode("utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
        dist_members.append(m)
        member_rel_list.append(m.member_path)
    if not dist_members:
        return None
    patchfs_zip_path, zip_bytes, zip_sha = _build_dist_supply_zip(
        norm_name,
        dist_ver,
        dist_members,
        precompile_pyc=precompile_pyc,
    )
    top_mods = (
        tuple(sorted(set(top_level_txt)))
        if top_level_txt
        else tuple(
            sorted(
                {
                    rel.split("/", 1)[0].removesuffix(".py")
                    for rel in member_rel_list
                    if not rel.split("/", 1)[0].endswith(".dist-info")
                    and (rel.endswith(".py") or "/" in rel)
                }
            )
        )
    )
    return SuppliedPackage(
        name=norm_name,
        version=dist_ver,
        requires_dist=tuple(requires_dist),
        top_level_modules=top_mods,
        zip_bytes=zip_bytes,
        zip_sha256=zip_sha,
        patchfs_zip_path=patchfs_zip_path,
        file_count=len(dist_members),
    )


def _resolve_per_dist_packages(
    specs: Sequence[str],
    *,
    python_version: str = "3.15",
    index_url: str | None = None,
    find_links: Sequence[Path | str] = (),
    offline: bool = False,
    allow: frozenset[str] | None = None,
    exclude: frozenset[str] = frozenset(),
    precompile_pyc: bool = True,
    uv_binary: Path | str | None = None,
    native_available: frozenset[str] | None = None,
    explicit_bundles: frozenset[str] = frozenset(),
) -> tuple[dict[str, SuppliedPackage], tuple[str, ...]]:
    if not specs:
        return {}, ()
    eff_native = (
        _build_native_available_names(sorted(_available_dylink_bundle_names()))
        if native_available is None
        else native_available
    )
    plan = resolve_universal_pylock(
        specs,
        python_version=python_version,
        index_url=index_url,
        find_links=find_links,
        offline=offline,
        uv_binary=uv_binary,
        native_available=eff_native,
    )
    if plan.missing_binary_packages:
        missing_str = ", ".join(f"{n}=={v}" for n, v in plan.missing_binary_packages)
        raise WheelBootstrapError(
            f"missing Parru Wasm64 dylink.0 bundle for non-pure package(s): {missing_str}"
        )

    exclude_bundles = frozenset(_canonical_bundle_name(e) for e in exclude)
    allow_bundles = None if allow is None else frozenset(_canonical_bundle_name(a) for a in allow)
    resolved_native: list[str] = []
    for npkg, nver in plan.native_packages:
        norm_pkg = normalize_package_name(npkg)
        canon_b = _canonical_bundle_name(npkg)
        if canon_b not in explicit_bundles and (norm_pkg in exclude or canon_b in exclude_bundles):
            raise WheelBootstrapError(
                f"required Wasm64 dylink.0 bundle {npkg}=={nver} is excluded by supply policy"
            )
        if (
            allow is None
            or norm_pkg in allow
            or (allow_bundles is not None and canon_b in allow_bundles)
            or canon_b in explicit_bundles
        ):
            resolved_native.append(canon_b)

    supplied: dict[str, SuppliedPackage] = {}
    for norm_name, dist_ver, whl_path in plan.pure_wheels:
        if allow is not None and norm_name not in allow:
            continue
        if norm_name in exclude:
            continue
        packed = _pack_verified_wheel(
            norm_name,
            dist_ver,
            whl_path,
            precompile_pyc=precompile_pyc,
        )
        if packed is not None:
            supplied[norm_name] = packed
    return supplied, tuple(sorted(set(resolved_native)))


def _resolve_lock_pure_wheel(
    pkg_name: str,
    version: str,
    wheel_entries: Sequence[Mapping[str, Any]],
    *,
    lock_dir: Path,
    find_links: Sequence[Path | str],
    offline: bool,
) -> Path | None:
    pure_entries: list[dict[str, Any]] = []
    for raw_w in wheel_entries:
        url = str(raw_w.get("url") or "").strip()
        raw_path = str(raw_w.get("path") or "").strip()
        filename = str(raw_w.get("filename") or "").strip()
        candidate = url or raw_path or filename
        if not candidate:
            continue
        fname = urllib.parse.unquote(candidate.rsplit("/", 1)[-1])
        if not fname.endswith("-none-any.whl"):
            continue
        raw_hash = str(raw_w.get("hash") or "").strip()
        sha_hex = ""
        if raw_hash.lower().startswith("sha256:"):
            sha_hex = raw_hash.split(":", 1)[1].strip().lower()
        elif raw_hash:
            sha_hex = raw_hash.lower()
        entry: dict[str, Any] = {
            "url": url,
            "path": raw_path,
            "filename": fname,
        }
        if sha_hex:
            entry["hashes"] = {"sha256": sha_hex}
        pure_entries.append(entry)
    if not pure_entries:
        return None

    chosen = _select_pure_wheel_entry(pure_entries)
    if chosen is None:
        return None

    fname = str(chosen.get("filename") or "")
    hashes = chosen.get("hashes")
    expected_sha = (
        str(hashes.get("sha256") or "").strip().lower() if isinstance(hashes, Mapping) else ""
    )

    def _verify_local(local: Path) -> Path:
        data = local.read_bytes()
        if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
            raise WheelBootstrapError(f"wheel SHA-256 mismatch for {local}")
        return local

    # Prefer local wheel directories (`--find-links`) before network or cache lookup.
    if fname:
        for link in find_links:
            cand = Path(link) / fname
            if cand.is_file():
                return _verify_local(cand)

    raw_path = str(chosen.get("path") or "").strip()
    if raw_path:
        p = Path(raw_path)
        local = p if p.is_absolute() else (lock_dir / p)
        if not local.is_file():
            raise WheelBootstrapError(f"local wheel path missing: {local}")
        return _verify_local(local)

    if fname:
        sibling = lock_dir / fname
        if sibling.is_file():
            return _verify_local(sibling)

    if str(chosen.get("url") or "").strip():
        return _fetch_verified_wheel(
            chosen,
            cache_dir=default_wheel_cache_dir(),
            offline=offline,
        )

    raise WheelBootstrapError(
        f"pure-Python wheel {fname!r} for {pkg_name}=={version} not found locally or via URL"
    )


def _materialize_subset_manifest(
    source_manifest: Path,
    allowed_bundles: Sequence[str],
) -> Path:
    """Write a Tier-1 subsetted `dylink.0` manifest containing only `allowed_bundles`."""
    raw = json.loads(source_manifest.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return source_manifest
    base_dir = _resolve_manifest_base_dir(source_manifest, raw)
    keep = set(_resolve_bundle_closure(allowed_bundles))

    def _absolutize_if_exists(val: Any, root: Path) -> Any:
        if isinstance(val, str) and val:
            p = Path(val)
            if not p.is_absolute():
                cand = root / p
                if cand.exists():
                    return str(cand)
        return val

    def _absolutize_entry(entry: Any, root: Path) -> Any:
        if not isinstance(entry, dict):
            return entry
        updated = dict(entry)
        if "wasm_path" in updated:
            updated["wasm_path"] = _absolutize_if_exists(updated["wasm_path"], root)
        sz = updated.get("site_zip")
        if isinstance(sz, dict) and "path" in sz:
            updated["site_zip"] = {**sz, "path": _absolutize_if_exists(sz["path"], root)}
        return updated

    merged_variants: dict[str, dict[str, Any]] = {}
    variants = raw.get("variants")
    if isinstance(variants, dict):
        for var_name, vmap in variants.items():
            if not isinstance(vmap, dict):
                continue
            merged_variants[str(var_name)] = {
                str(k): _absolutize_entry(v, base_dir) for k, v in vmap.items()
            }

    if source_manifest.name == "dylink-scientific-bundles.json":
        sibling = source_manifest.parent / "dylink-packages.json"
        if sibling.is_file():
            sib_raw = json.loads(sibling.read_text(encoding="utf-8"))
            if isinstance(sib_raw, dict):
                sib_base = _resolve_manifest_base_dir(sibling, sib_raw)
                sib_variants = sib_raw.get("variants")
                if isinstance(sib_variants, dict):
                    for var_name, vmap in sib_variants.items():
                        if not isinstance(vmap, dict):
                            continue
                        dst = merged_variants.setdefault(str(var_name), {})
                        for k, v in vmap.items():
                            dst[_canonical_bundle_name(str(k))] = _absolutize_entry(v, sib_base)

    new_variants: dict[str, Any] = {}
    for var_name, vmap in merged_variants.items():
        new_variants[var_name] = {
            str(k): v for k, v in vmap.items() if _canonical_bundle_name(str(k)) in keep
        }
    out_raw = dict(raw)
    main_guest = out_raw.get("main_guest")
    if isinstance(main_guest, dict) and "path" in main_guest:
        out_raw["main_guest"] = {
            **main_guest,
            "path": _absolutize_if_exists(main_guest["path"], base_dir),
        }
    out_raw["variants"] = new_variants
    payload = json.dumps(out_raw, indent=2, sort_keys=True).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    out_dir = _private_subset_manifest_dir()
    out_path = out_dir / f"dylink-subset-{digest}.json"
    if _is_valid_cached_subset(out_path, payload):
        return out_path
    fd, tmp_name = tempfile.mkstemp(prefix=".dylink-subset-", suffix=".tmp", dir=out_dir)
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, out_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return out_path


def _is_valid_cached_subset(path: Path, expected_payload: bytes) -> bool:
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        rfd = os.open(path, open_flags)
    except OSError:
        return False
    try:
        st = os.fstat(rfd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        if (st.st_mode & 0o077) != 0:
            return False
        with os.fdopen(rfd, "rb", closefd=False) as handle:
            return handle.read() == expected_payload
    except OSError:
        return False
    finally:
        os.close(rfd)


def _ensure_private_0700_dir(target: Path) -> bool:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        try:
            dfd = os.open(target, dir_flags)
        except FileNotFoundError:
            target.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.suppress(FileExistsError):
                os.mkdir(target, 0o700)
            dfd = os.open(target, dir_flags)
        try:
            st = os.fstat(dfd)
            if not stat.S_ISDIR(st.st_mode):
                return False
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                return False
            os.fchmod(dfd, 0o700)
            return True
        finally:
            os.close(dfd)
    except OSError:
        return False


def _private_subset_manifest_dir() -> Path:
    """Return a private user-owned `0700` directory for subsetted dylink manifests."""
    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache and Path(xdg_cache).is_absolute():
        candidate = Path(xdg_cache) / "parru" / "dylink-subsets"
    elif sys.platform == "darwin":
        candidate = Path.home() / "Library" / "Caches" / "parru" / "dylink-subsets"
    else:
        candidate = Path.home() / ".cache" / "parru" / "dylink-subsets"
    if _ensure_private_0700_dir(candidate):
        return candidate
    return Path(tempfile.mkdtemp(prefix="parru-dylink-subsets-"))


@dataclass(frozen=True, slots=True)
class PythonEnvSpec:
    """Declarative specification for a Tier-2 Python sub-environment."""

    name: str
    packages: tuple[str, ...] = ()
    bundles: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    extends: str | None = None
    auto_link: bool | None = None
    strict_isolation: bool = True
    prompt: str | None = None
    env_vars: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ActivatedEnvInfo:
    """Receipt returned after activating a Tier-2 environment inside a live guest."""

    name: str
    prefix: str
    python_packages: tuple[str, ...]
    native_bundles: tuple[str, ...]
    excluded_from_supply: tuple[str, ...]
    denied_bundles: tuple[str, ...]
    staged_zips: tuple[str, ...]
    auto_link: bool
    plan_sha256: str
    pyvenv_cfg_path: str


class RuntimePackageSupply:
    """Tier-1 runtime supply of verified pure-Python distributions and Wasm64 native bundles."""

    def __init__(
        self,
        *,
        packages: Mapping[str, SuppliedPackage] | None = None,
        bundles: Sequence[str] = (),
        variant: str = "scalar",
        allow_scientific_v128: bool = False,
        auto_link_bundles: bool = False,
        toml_path: Path | None = None,
        toml_data: Mapping[str, Any] | None = None,
        registry: ArtifactRegistry | None = None,
        cpython_wasm_path: Path | None = None,
        stdlib_zip_path: Path | None = None,
        dylink_manifest_path: Path | None = None,
        plan_sha256: str | None = None,
    ) -> None:
        self._packages: dict[str, SuppliedPackage] = dict(packages or {})
        self._bundles: tuple[str, ...] = _resolve_bundle_closure(bundles)
        self._variant: str = variant.strip().lower() or "scalar"
        self._allow_scientific_v128: bool = bool(allow_scientific_v128)
        self._auto_link_bundles: bool = bool(auto_link_bundles)
        self._toml_path: Path | None = toml_path
        self._toml_data: dict[str, Any] = dict(toml_data or {})
        self._registry: ArtifactRegistry | None = registry
        self._cpython_wasm_path: Path | None = cpython_wasm_path
        self._stdlib_zip_path: Path | None = stdlib_zip_path
        self._dylink_manifest_path: Path | None = dylink_manifest_path
        if plan_sha256 is None:
            digest_src = json.dumps(
                {
                    "packages": {k: v.zip_sha256 for k, v in sorted(self._packages.items())},
                    "bundles": list(self._bundles),
                    "variant": self._variant,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            self._plan_sha256 = hashlib.sha256(digest_src).hexdigest()
        else:
            self._plan_sha256 = plan_sha256

    @property
    def packages(self) -> Mapping[str, SuppliedPackage]:
        return self._packages

    @property
    def bundles(self) -> tuple[str, ...]:
        return self._bundles

    @property
    def variant(self) -> str:
        return self._variant

    @property
    def allow_scientific_v128(self) -> bool:
        return self._allow_scientific_v128

    @property
    def auto_link_bundles(self) -> bool:
        return self._auto_link_bundles

    @property
    def toml_path(self) -> Path | None:
        return self._toml_path

    @property
    def registry(self) -> ArtifactRegistry | None:
        return self._registry

    @property
    def cpython_wasm_path(self) -> Path | None:
        return self._cpython_wasm_path

    @property
    def stdlib_zip_path(self) -> Path | None:
        return self._stdlib_zip_path

    @property
    def dylink_manifest_path(self) -> Path | None:
        return self._dylink_manifest_path

    @property
    def plan_sha256(self) -> str:
        return self._plan_sha256

    def distribution_graph(self) -> list[dict[str, Any]]:
        return [pkg.to_dist_node() for pkg in sorted(self._packages.values(), key=lambda p: p.name)]

    def list_env_names(self) -> tuple[str, ...]:
        envs = self._toml_data.get("envs")
        if isinstance(envs, Mapping):
            return tuple(sorted(str(k) for k in envs))
        return ()

    @classmethod
    def from_packages(
        cls,
        packages: Sequence[str] = (),
        *,
        bundles: Sequence[str] = (),
        exclude: Sequence[str] = (),
        allow: Sequence[str] | None = None,
        index_url: str | None = None,
        find_links: Sequence[Path | str] = (),
        offline: bool = False,
        variant: str = "scalar",
        allow_scientific_v128: bool = False,
        auto_link_bundles: bool = False,
        registry: ArtifactRegistry | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | None = None,
        precompile_pyc: bool = True,
    ) -> RuntimePackageSupply:
        cp_path = None if cpython_wasm_path is None else Path(cpython_wasm_path)
        sz_path = None if stdlib_zip_path is None else Path(stdlib_zip_path)
        dm_path = None if dylink_manifest_path is None else Path(dylink_manifest_path)

        avail_bundles = _available_dylink_bundle_names(dm_path, registry=registry, variant=variant)
        pure_specs, inferred_bundles = _split_supply_specs(
            packages,
            manifest_path=dm_path,
            registry=registry,
            variant=variant,
            available_bundles=avail_bundles,
        )
        base_bundles = _resolve_bundle_closure(
            [*bundles, *inferred_bundles],
            manifest_path=dm_path,
            registry=registry,
            variant=variant,
        )
        allow_set = None if allow is None else frozenset(normalize_package_name(a) for a in allow)
        exclude_set = frozenset(normalize_package_name(e) for e in exclude)

        native_avail = _build_native_available_names(sorted(avail_bundles))
        supplied_pkgs, resolved_native_bundles = _resolve_per_dist_packages(
            pure_specs,
            index_url=index_url,
            find_links=find_links,
            offline=offline,
            allow=allow_set,
            exclude=exclude_set,
            precompile_pyc=precompile_pyc,
            native_available=native_avail,
            explicit_bundles=frozenset(base_bundles),
        )
        resolved_bundles = _resolve_bundle_closure(
            [*base_bundles, *resolved_native_bundles],
            manifest_path=dm_path,
            registry=registry,
            variant=variant,
        )

        if registry is not None:
            if cp_path is None or sz_path is None:
                core = registry.fetch_core()
                if cp_path is None:
                    cp_path = Path(str(core["cpython_dyn_wasm"]["path"]))
                if sz_path is None:
                    sz_path = Path(str(core["stdlib_zip"]["path"]))
            if dm_path is None and resolved_bundles:
                mat = registry.materialize_dylink_catalog(
                    resolved_bundles,
                    variant=variant,
                    allow_scientific_v128=allow_scientific_v128,
                )
                dm_path = Path(str(mat["manifest_path"]))
        elif dm_path is not None and dm_path.is_file() and resolved_bundles:
            dm_path = _materialize_subset_manifest(dm_path, resolved_bundles)

        return cls(
            packages=supplied_pkgs,
            bundles=resolved_bundles,
            variant=variant,
            allow_scientific_v128=allow_scientific_v128,
            auto_link_bundles=auto_link_bundles,
            registry=registry,
            cpython_wasm_path=cp_path,
            stdlib_zip_path=sz_path,
            dylink_manifest_path=dm_path,
        )

    @classmethod
    def from_toml(
        cls,
        toml_path: Path | str,
        *,
        registry: ArtifactRegistry | None = None,
        allow_scientific_v128: bool = False,
        offline: bool | None = None,
        find_links: Sequence[Path | str] = (),
        index_url: str | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | None = None,
        precompile_pyc: bool = True,
    ) -> RuntimePackageSupply:
        path = Path(toml_path).resolve()
        toml_data = parse_parru_toml(path)
        rt_cfg = toml_data.get("runtime", {})
        eff_v128 = bool(allow_scientific_v128 or rt_cfg.get("allow_scientific_v128", False))
        plan = plan_runtime_supply(path, allow_scientific_v128=eff_v128)

        selected_reg = registry
        cdn_cfg = toml_data.get("cdn", {})
        if selected_reg is None and isinstance(cdn_cfg, Mapping) and cdn_cfg.get("mirrors"):
            selected_reg = ArtifactRegistry.from_toml(path, offline=offline)

        eff_offline = bool(plan.get("offline", False) if offline is None else offline)
        eff_index = plan.get("index_url") if index_url is None else index_url
        eff_find_links: list[Path | str] = [*(plan.get("find_links") or ()), *find_links]
        sup_cfg = toml_data.get("supply", {})
        raw_allow = sup_cfg.get("allow") if isinstance(sup_cfg, Mapping) else None
        allow_set = (
            None
            if raw_allow is None
            else frozenset(normalize_package_name(str(a)) for a in raw_allow)
        )
        exclude_set = frozenset(
            normalize_package_name(str(e)) for e in plan.get("excluded_packages", ())
        )
        cp_path = None if cpython_wasm_path is None else Path(cpython_wasm_path)
        sz_path = None if stdlib_zip_path is None else Path(stdlib_zip_path)
        dm_path = None if dylink_manifest_path is None else Path(dylink_manifest_path)

        variant = str(plan.get("variant", "scalar"))
        auto_link = bool(plan.get("auto_link_bundles", False))
        avail_bundles = _available_dylink_bundle_names(
            dm_path, registry=selected_reg, variant=variant
        )
        raw_pure_specs = [str(p) for p in plan.get("packages", ())]
        pure_specs, inferred_bundles = _split_supply_specs(
            raw_pure_specs,
            manifest_path=dm_path,
            registry=selected_reg,
            variant=variant,
            available_bundles=avail_bundles,
        )
        plan_bundles = tuple(str(b) for b in plan.get("bundles", ()))
        base_bundles = _resolve_bundle_closure(
            [*plan_bundles, *inferred_bundles],
            manifest_path=dm_path,
            registry=selected_reg,
            variant=variant,
        )

        native_avail = _build_native_available_names(sorted(avail_bundles))
        supplied_pkgs, resolved_native_bundles = _resolve_per_dist_packages(
            pure_specs,
            index_url=None if eff_index is None else str(eff_index),
            find_links=eff_find_links,
            offline=eff_offline,
            allow=allow_set,
            exclude=exclude_set,
            precompile_pyc=precompile_pyc,
            native_available=native_avail,
            explicit_bundles=frozenset(base_bundles),
        )
        bundles = _resolve_bundle_closure(
            [*base_bundles, *resolved_native_bundles],
            manifest_path=dm_path,
            registry=selected_reg,
            variant=variant,
        )

        if selected_reg is not None:
            if cp_path is None or sz_path is None:
                core = selected_reg.fetch_core()
                if cp_path is None:
                    cp_path = Path(str(core["cpython_dyn_wasm"]["path"]))
                if sz_path is None:
                    sz_path = Path(str(core["stdlib_zip"]["path"]))
            if dm_path is None and bundles:
                mat = selected_reg.materialize_dylink_catalog(
                    bundles,
                    variant=variant,
                    allow_scientific_v128=bool(plan.get("allow_scientific_v128", False)),
                )
                dm_path = Path(str(mat["manifest_path"]))
        elif dm_path is not None and dm_path.is_file() and bundles:
            dm_path = _materialize_subset_manifest(dm_path, bundles)

        raw_plan_sha = str(plan.get("plan_sha256", ""))
        eff_plan_sha = raw_plan_sha if raw_plan_sha and bundles == plan_bundles else None
        return cls(
            packages=supplied_pkgs,
            bundles=bundles,
            variant=variant,
            allow_scientific_v128=bool(plan.get("allow_scientific_v128", False)),
            auto_link_bundles=auto_link,
            toml_path=path,
            toml_data=toml_data,
            registry=selected_reg,
            cpython_wasm_path=cp_path,
            stdlib_zip_path=sz_path,
            dylink_manifest_path=dm_path,
            plan_sha256=eff_plan_sha,
        )

    @classmethod
    def from_pyproject(
        cls,
        pyproject_path: Path | str,
        *,
        registry: ArtifactRegistry | None = None,
        allow_scientific_v128: bool = False,
        offline: bool | None = None,
        find_links: Sequence[Path | str] = (),
        index_url: str | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | None = None,
        precompile_pyc: bool = True,
    ) -> RuntimePackageSupply:
        return cls.from_toml(
            pyproject_path,
            registry=registry,
            allow_scientific_v128=allow_scientific_v128,
            offline=offline,
            find_links=find_links,
            index_url=index_url,
            cpython_wasm_path=cpython_wasm_path,
            stdlib_zip_path=stdlib_zip_path,
            dylink_manifest_path=dylink_manifest_path,
            precompile_pyc=precompile_pyc,
        )

    @classmethod
    def from_host_venv(
        cls,
        venv_path: Path | str,
        *,
        allow: Sequence[str] | None = None,
        exclude: Sequence[str] = (),
        bundles: Sequence[str] = (),
        variant: str = "scalar",
        allow_scientific_v128: bool = False,
        auto_link_bundles: bool = False,
        registry: ArtifactRegistry | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | None = None,
        precompile_pyc: bool = True,
    ) -> RuntimePackageSupply:
        """Project pure-Python packages and available Wasm64 bundles from a host `uv` venv."""
        info = inspect_uv_venv(venv_path)
        allow_set = None if allow is None else frozenset(normalize_package_name(a) for a in allow)
        exclude_set = frozenset(normalize_package_name(e) for e in exclude)
        exclude_bundle_set = frozenset(_canonical_bundle_name(e) for e in exclude)

        cp_path = None if cpython_wasm_path is None else Path(cpython_wasm_path)
        sz_path = None if stdlib_zip_path is None else Path(stdlib_zip_path)
        dm_path = None if dylink_manifest_path is None else Path(dylink_manifest_path)

        available_bundles = _available_dylink_bundle_names(
            dm_path, registry=registry, variant=variant
        )
        promoted_bundles: list[str] = []
        promoted_dist_names: set[str] = set()
        for dist in info.installed_distributions:
            raw_name = str(dist.get("name") or "").strip()
            if not raw_name:
                continue
            dist_name = normalize_package_name(raw_name)
            if allow_set is not None and dist_name not in allow_set:
                continue
            canon_b = _canonical_bundle_name(dist_name)
            if dist_name in exclude_set or canon_b in exclude_bundle_set:
                continue
            if canon_b in available_bundles:
                promoted_bundles.append(canon_b)
                promoted_dist_names.add(dist_name)

        pack_exclude = exclude_set | frozenset(promoted_dist_names)
        supplied_pkgs: dict[str, SuppliedPackage] = {}
        for site_dir in info.site_packages:
            if not site_dir.is_dir():
                continue
            packed = _pack_site_dir_per_dist(
                site_dir,
                allow=allow_set,
                exclude=pack_exclude,
                precompile_pyc=precompile_pyc,
                strict_unlisted=False,
            )
            for name, pkg in packed.items():
                supplied_pkgs.setdefault(name, pkg)

        resolved_bundles = _resolve_bundle_closure(
            [*bundles, *promoted_bundles],
            manifest_path=dm_path,
            registry=registry,
            variant=variant,
        )

        if registry is not None:
            if cp_path is None or sz_path is None:
                core = registry.fetch_core()
                if cp_path is None:
                    cp_path = Path(str(core["cpython_dyn_wasm"]["path"]))
                if sz_path is None:
                    sz_path = Path(str(core["stdlib_zip"]["path"]))
            if dm_path is None and resolved_bundles:
                mat = registry.materialize_dylink_catalog(
                    resolved_bundles,
                    variant=variant,
                    allow_scientific_v128=allow_scientific_v128,
                )
                dm_path = Path(str(mat["manifest_path"]))
        elif dm_path is not None and dm_path.is_file() and resolved_bundles:
            dm_path = _materialize_subset_manifest(dm_path, resolved_bundles)

        return cls(
            packages=supplied_pkgs,
            bundles=resolved_bundles,
            variant=variant,
            allow_scientific_v128=allow_scientific_v128,
            auto_link_bundles=auto_link_bundles,
            registry=registry,
            cpython_wasm_path=cp_path,
            stdlib_zip_path=sz_path,
            dylink_manifest_path=dm_path,
        )

    @classmethod
    def from_uv_venv(
        cls,
        venv_path: Path | str,
        *,
        allow: Sequence[str] | None = None,
        exclude: Sequence[str] = (),
        bundles: Sequence[str] = (),
        variant: str = "scalar",
        allow_scientific_v128: bool = False,
        auto_link_bundles: bool = False,
        registry: ArtifactRegistry | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | None = None,
        precompile_pyc: bool = True,
    ) -> RuntimePackageSupply:
        """Alias for `from_host_venv`: project a host `uv` virtualenv into Tier-1 supply."""
        return cls.from_host_venv(
            venv_path,
            allow=allow,
            exclude=exclude,
            bundles=bundles,
            variant=variant,
            allow_scientific_v128=allow_scientific_v128,
            auto_link_bundles=auto_link_bundles,
            registry=registry,
            cpython_wasm_path=cpython_wasm_path,
            stdlib_zip_path=stdlib_zip_path,
            dylink_manifest_path=dylink_manifest_path,
            precompile_pyc=precompile_pyc,
        )

    @classmethod
    def from_uv_lock(
        cls,
        lock_path: Path | str,
        *,
        packages: Sequence[str] | None = None,
        allow: Sequence[str] | None = None,
        exclude: Sequence[str] = (),
        bundles: Sequence[str] = (),
        find_links: Sequence[Path | str] = (),
        offline: bool = False,
        variant: str = "scalar",
        allow_scientific_v128: bool = False,
        auto_link_bundles: bool = False,
        registry: ArtifactRegistry | None = None,
        cpython_wasm_path: Path | str | None = None,
        stdlib_zip_path: Path | str | None = None,
        dylink_manifest_path: Path | str | None = None,
        precompile_pyc: bool = True,
    ) -> RuntimePackageSupply:
        """Build a Tier-1 supply directly from a `uv.lock` file using pure/native projection."""
        path = Path(lock_path).resolve()
        parsed_lock = parse_uv_lock(path)
        lock_pkgs: Mapping[str, Mapping[str, Any]] = parsed_lock.get("packages") or {}

        raw_doc = tomllib.loads(path.read_text(encoding="utf-8"))
        raw_by_name: dict[str, list[Mapping[str, Any]]] = {}
        workspace_roots: set[str] = set()
        virtual_roots: set[str] = set()
        local_source_dirs: dict[str, str] = {}
        manifest_cfg = raw_doc.get("manifest")
        if isinstance(manifest_cfg, Mapping):
            for member in manifest_cfg.get("members") or ():
                if isinstance(member, str) and member.strip():
                    workspace_roots.add(normalize_package_name(member))
        for raw_pkg in raw_doc.get("package") or ():
            if not isinstance(raw_pkg, Mapping):
                continue
            raw_name = str(raw_pkg.get("name") or "").strip()
            if not raw_name:
                continue
            norm = normalize_package_name(raw_name)
            raw_by_name.setdefault(norm, []).append(raw_pkg)
            src = raw_pkg.get("source")
            if isinstance(src, Mapping) and not raw_pkg.get("wheels"):
                if "virtual" in src:
                    workspace_roots.add(norm)
                    virtual_roots.add(norm)
                elif "editable" in src or "directory" in src:
                    workspace_roots.add(norm)
                    rel_src = str(src.get("editable") or src.get("directory") or "").strip()
                    if rel_src:
                        local_source_dirs[norm] = rel_src

        def _collect_closure(seeds: Sequence[str]) -> set[str]:
            visited: set[str] = set()
            stack = list(seeds)
            while stack:
                cur = stack.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                node = lock_pkgs.get(cur)
                if node is not None:
                    for dep in node.get("dependencies") or ():
                        dep_norm = normalize_package_name(str(dep))
                        if dep_norm not in visited:
                            stack.append(dep_norm)
            return visited

        if packages is not None:
            requested_roots: list[str] = []
            for raw_req in packages:
                req_name = _extract_req_name(raw_req) or normalize_package_name(raw_req)
                if req_name not in lock_pkgs:
                    raise WheelBootstrapError(f"package {req_name!r} not found in {path.name}")
                requested_roots.append(req_name)
            selected_names = _collect_closure(requested_roots)
        elif workspace_roots:
            seed_deps: list[str] = []
            for root_name in sorted(workspace_roots):
                node = lock_pkgs.get(root_name)
                if node is not None:
                    seed_deps.extend(
                        normalize_package_name(str(dep)) for dep in (node.get("dependencies") or ())
                    )
            if seed_deps:
                selected_names = _collect_closure([*seed_deps, *(sorted(local_source_dirs))])
            else:
                selected_names = {n for n in lock_pkgs if n not in virtual_roots}
        else:
            selected_names = set(lock_pkgs)

        allow_set = None if allow is None else frozenset(normalize_package_name(a) for a in allow)
        exclude_set = frozenset(normalize_package_name(e) for e in exclude)
        exclude_bundle_set = frozenset(_canonical_bundle_name(e) for e in exclude)

        cp_path = None if cpython_wasm_path is None else Path(cpython_wasm_path)
        sz_path = None if stdlib_zip_path is None else Path(stdlib_zip_path)
        dm_path = None if dylink_manifest_path is None else Path(dylink_manifest_path)

        available_bundles = _available_dylink_bundle_names(
            dm_path, registry=registry, variant=variant
        )
        promoted_bundles: list[str] = []
        supplied_pkgs: dict[str, SuppliedPackage] = {}
        missing_binary: list[tuple[str, str]] = []

        for pkg_name in sorted(selected_names):
            raw_entries = raw_by_name.get(pkg_name, ())
            has_wheels = any(entry.get("wheels") for entry in raw_entries)
            if pkg_name in virtual_roots and not has_wheels:
                continue
            if allow_set is not None and pkg_name not in allow_set:
                continue
            canon_b = _canonical_bundle_name(pkg_name)
            if pkg_name in exclude_set or canon_b in exclude_bundle_set:
                continue
            if canon_b in available_bundles:
                promoted_bundles.append(canon_b)
                continue

            node = lock_pkgs.get(pkg_name)
            version = str(node.get("version") or "0") if node is not None else "0"
            if not has_wheels and pkg_name in local_source_dirs:
                rel_src = local_source_dirs[pkg_name]
                if "\x00" in rel_src:
                    raise WheelBootstrapError(
                        f"invalid NUL byte in workspace source path for {pkg_name!r}"
                    )
                member_dir = (path.parent / rel_src).resolve()
                raw_member_dir = path.parent / rel_src
                if raw_member_dir.is_symlink():
                    raise WheelBootstrapError(
                        f"symlink forbidden as workspace member path: {raw_member_dir!r}"
                    )
                if not member_dir.is_dir():
                    continue
                src_sub = member_dir / "src"
                walk_root = src_sub if src_sub.is_dir() else member_dir
                dist_members: list[VerifiedWheelMember] = []
                member_rel_list: list[str] = []
                seen_rel: set[str] = set()
                _walk_pure_python_source_root(
                    walk_root,
                    seen_rel=seen_rel,
                    dist_members=dist_members,
                    member_rel_list=member_rel_list,
                    only_package_entries=not src_sub.is_dir(),
                )
                if not dist_members:
                    continue
                patchfs_zip_path, zip_bytes, zip_sha = _build_dist_supply_zip(
                    pkg_name,
                    version,
                    dist_members,
                    precompile_pyc=precompile_pyc,
                )
                top_mods = tuple(
                    sorted(
                        {
                            rel.split("/", 1)[0].removesuffix(".py")
                            for rel in member_rel_list
                            if rel.endswith(".py") or "/" in rel
                        }
                    )
                )
                req_deps = (
                    tuple(str(d) for d in (node.get("dependencies") or ()))
                    if node is not None
                    else ()
                )
                supplied_pkgs[pkg_name] = SuppliedPackage(
                    name=pkg_name,
                    version=version,
                    requires_dist=req_deps,
                    top_level_modules=top_mods,
                    zip_bytes=zip_bytes,
                    zip_sha256=zip_sha,
                    patchfs_zip_path=patchfs_zip_path,
                    file_count=len(dist_members),
                )
                continue
            if pkg_name in workspace_roots and not has_wheels:
                continue

            raw_wheels: list[Mapping[str, Any]] = [
                w
                for entry in raw_entries
                for w in (entry.get("wheels") or ())
                if isinstance(w, Mapping)
            ]

            whl_path = _resolve_lock_pure_wheel(
                pkg_name,
                version,
                raw_wheels,
                lock_dir=path.parent,
                find_links=find_links,
                offline=offline,
            )
            if whl_path is None:
                missing_binary.append((pkg_name, version))
                continue
            packed = _pack_verified_wheel(
                pkg_name,
                version,
                whl_path,
                precompile_pyc=precompile_pyc,
            )
            if packed is not None:
                supplied_pkgs[pkg_name] = packed

        if missing_binary:
            missing_str = ", ".join(f"{n}=={v}" for n, v in missing_binary)
            raise WheelBootstrapError(
                f"missing Parru Wasm64 dylink.0 bundle for non-pure package(s): {missing_str}"
            )

        resolved_bundles = _resolve_bundle_closure(
            [*bundles, *promoted_bundles],
            manifest_path=dm_path,
            registry=registry,
            variant=variant,
        )

        if registry is not None:
            if cp_path is None or sz_path is None:
                core = registry.fetch_core()
                if cp_path is None:
                    cp_path = Path(str(core["cpython_dyn_wasm"]["path"]))
                if sz_path is None:
                    sz_path = Path(str(core["stdlib_zip"]["path"]))
            if dm_path is None and resolved_bundles:
                mat = registry.materialize_dylink_catalog(
                    resolved_bundles,
                    variant=variant,
                    allow_scientific_v128=allow_scientific_v128,
                )
                dm_path = Path(str(mat["manifest_path"]))
        elif dm_path is not None and dm_path.is_file() and resolved_bundles:
            dm_path = _materialize_subset_manifest(dm_path, resolved_bundles)

        return cls(
            packages=supplied_pkgs,
            bundles=resolved_bundles,
            variant=variant,
            allow_scientific_v128=allow_scientific_v128,
            auto_link_bundles=auto_link_bundles,
            registry=registry,
            cpython_wasm_path=cp_path,
            stdlib_zip_path=sz_path,
            dylink_manifest_path=dm_path,
        )

    def plan_env(
        self,
        env_name: str,
        *,
        packages: Sequence[str] = (),
        bundles: Sequence[str] = (),
        exclude: Sequence[str] = (),
        script_source: str | None = None,
        allow_scientific_v128: bool | None = None,
    ) -> dict[str, Any]:
        """Plan and validate a Tier-2 environment strictly satisfying `env ⊆ supply`."""
        eff_v128 = (
            self._allow_scientific_v128
            if allow_scientific_v128 is None
            else bool(allow_scientific_v128)
        )
        return plan_env_subset(
            toml_path=self._toml_path,
            env_name=env_name,
            supplied_dists=self.distribution_graph(),
            supplied_bundles=self._bundles,
            extra_packages=packages,
            extra_bundles=bundles,
            extra_exclude=exclude,
            script_source=script_source,
            allow_scientific_v128=eff_v128,
        )


def _build_guest_env_activation_code(
    *,
    env_name: str,
    prefix: str,
    active_zips: Sequence[str],
    allowed_native_modules: Sequence[str],
    denied_pure_modules: Sequence[str],
    denied_native_modules: Sequence[str],
    env_vars: Mapping[str, str],
    strict_isolation: bool,
    allowed_site_zips: Sequence[str] | None = None,
    denied_site_zips: Sequence[str] | None = None,
) -> str:
    eff_allowed_zips = (
        sorted(set(allowed_site_zips))
        if allowed_site_zips is not None
        else sorted({f"/lib/site-packages/parru-{n}-site.zip" for n in allowed_native_modules})
    )
    eff_denied_zips = (
        sorted(set(denied_site_zips))
        if denied_site_zips is not None
        else sorted({f"/lib/site-packages/parru-{n}-site.zip" for n in denied_native_modules})
    )
    payload = {
        "env_name": env_name,
        "prefix": prefix,
        "active_zips": list(active_zips),
        "allowed_native": sorted(set(allowed_native_modules)),
        "denied_pure": sorted(set(denied_pure_modules)),
        "denied_native": sorted(set(denied_native_modules)),
        "allowed_site_zips": eff_allowed_zips,
        "denied_site_zips": eff_denied_zips,
        "env_vars": {str(k): str(v) for k, v in env_vars.items()},
        "strict_isolation": bool(strict_isolation),
    }
    payload_json = json.dumps(payload)
    return (
        "import importlib, importlib.abc, json, os, sys\n"
        f"_parru_cfg = json.loads({payload_json!r})\n"
        "_parru_state = getattr(sys, '_parru_env_state', None)\n"
        "if _parru_state is None:\n"
        "    _parru_state = {'finder': None, 'stashed_native': {}, 'prev_env_keys': set()}\n"
        "    sys._parru_env_state = _parru_state\n"
        "class _ParruEnvGuardFinder(importlib.abc.MetaPathFinder):\n"
        "    def __init__(self):\n"
        "        self.blocked = set()\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        root = fullname.split('.', 1)[0]\n"
        "        if root in self.blocked:\n"
        "            raise ModuleNotFoundError(\n"
        '                f"No module named {fullname!r} (not enabled in parru env "\n'
        '                f"{self.env_name!r})",\n'
        "                name=fullname,\n"
        "            )\n"
        "        return None\n"
        "_finder = _parru_state['finder']\n"
        "if _finder is None:\n"
        "    _finder = _ParruEnvGuardFinder()\n"
        "    _parru_state['finder'] = _finder\n"
        "_finder.env_name = _parru_cfg['env_name']\n"
        "_denied_pure = set(_parru_cfg['denied_pure'])\n"
        "_denied_native = set(_parru_cfg['denied_native'])\n"
        "_allowed_native = set(_parru_cfg['allowed_native'])\n"
        "_finder.blocked = (\n"
        "    (_denied_pure | _denied_native) if _parru_cfg['strict_isolation'] else set()\n"
        ")\n"
        "sys.meta_path[:] = [m for m in sys.meta_path if m is not _finder]\n"
        "sys.meta_path.insert(0, _finder)\n"
        "# Restore any previously stashed native bundle modules that are now allowed.\n"
        "_stash = _parru_state['stashed_native']\n"
        "for _root in list(_stash.keys()):\n"
        "    if _root in _allowed_native:\n"
        "        for _mk, _mv in _stash.pop(_root).items():\n"
        "            sys.modules[_mk] = _mv\n"
        "# Stash newly denied native bundle modules (avoids single-phase C-ext reload error).\n"
        "for _root in _denied_native:\n"
        "    _bucket = _stash.setdefault(_root, {})\n"
        "    for _mk in [\n"
        "        k for k in list(sys.modules.keys()) if k == _root or k.startswith(_root + '.')\n"
        "    ]:\n"
        "        _bucket[_mk] = sys.modules.pop(_mk)\n"
        "    if not _bucket:\n"
        "        _stash.pop(_root, None)\n"
        "# Purge disallowed pure-Python modules from sys.modules.\n"
        "for _root in _denied_pure:\n"
        "    for _mk in [\n"
        "        k for k in list(sys.modules.keys()) if k == _root or k.startswith(_root + '.')\n"
        "    ]:\n"
        "        del sys.modules[_mk]\n"
        "# Rewrite sys.path to expose ONLY active supply zips and allowed native site zips.\n"
        "_active_zips = list(_parru_cfg['active_zips'])\n"
        "_denied_site_zips = set(_parru_cfg['denied_site_zips'])\n"
        "_allowed_site_zips = set(_parru_cfg['allowed_site_zips'])\n"
        "_clean_path = [\n"
        "    _p for _p in sys.path\n"
        "    if not _p.startswith('/lib/supply/') and _p not in _denied_site_zips\n"
        "]\n"
        "for _sz in sorted(_allowed_site_zips):\n"
        "    if _sz not in _clean_path and os.path.exists(_sz):\n"
        "        _clean_path.insert(0, _sz)\n"
        "for _zp in reversed(_active_zips):\n"
        "    _clean_path.insert(0, _zp)\n"
        "sys.path[:] = _clean_path\n"
        "# Update interpreter prefix and environment variables.\n"
        "sys.prefix = _parru_cfg['prefix']\n"
        "sys.exec_prefix = _parru_cfg['prefix']\n"
        "for _old_k in list(_parru_state['prev_env_keys']):\n"
        "    os.environ.pop(_old_k, None)\n"
        "_parru_state['prev_env_keys'] = set(_parru_cfg['env_vars'].keys())\n"
        "os.environ['VIRTUAL_ENV'] = _parru_cfg['prefix']\n"
        "os.environ['PARRU_ENV'] = _parru_cfg['env_name']\n"
        "for _ek, _ev in _parru_cfg['env_vars'].items():\n"
        "    os.environ[_ek] = _ev\n"
        "importlib.invalidate_caches()\n"
        "del _parru_cfg, _parru_state, _finder, _denied_pure, _denied_native\n"
        "del _allowed_native, _stash, _active_zips, _denied_site_zips\n"
        "del _allowed_site_zips, _clean_path\n"
    )


def activate_env_in_guest(
    session: Any,
    supply: RuntimePackageSupply,
    env_plan: Mapping[str, Any],
    *,
    link_now: bool = False,
) -> ActivatedEnvInfo:
    """Stage and activate a validated Tier-2 `env_plan` inside a live guest session."""
    env_name = str(env_plan["env_name"])
    prefix = f"/envs/{env_name}"
    py_pkgs = tuple(str(p) for p in env_plan.get("python_packages", ()))
    native_bundles = tuple(str(b) for b in env_plan.get("native_bundles", ()))
    excluded_from_supply = tuple(str(p) for p in env_plan.get("excluded_from_supply", ()))
    denied_bundles = tuple(str(b) for b in env_plan.get("denied_bundles", ()))
    auto_link = bool(env_plan.get("auto_link", False))
    strict_isolation = bool(env_plan.get("strict_isolation", True))
    env_vars = {str(k): str(v) for k, v in dict(env_plan.get("env_vars", {})).items()}
    pyvenv_cfg_text = str(env_plan.get("pyvenv_cfg_text", ""))
    plan_sha256 = str(env_plan.get("plan_sha256", ""))

    raw_staged = getattr(session, "_parru_staged_supply_zips", None)
    if isinstance(raw_staged, set):
        staged_cache = cast("set[str]", raw_staged)
    else:
        staged_cache: set[str] = set()
        session._parru_staged_supply_zips = staged_cache

    active_zips: list[str] = []
    files_to_write: list[tuple[str, bytes]] = []
    allowed_pure_modules: set[str] = set()
    denied_pure_modules: set[str] = set()

    for pkg_name in py_pkgs:
        supplied_pkg = supply.packages.get(pkg_name)
        if supplied_pkg is None:
            raise ValueError(f"package {pkg_name!r} missing from Tier-1 supply")
        active_zips.append(supplied_pkg.patchfs_zip_path)
        allowed_pure_modules.update(supplied_pkg.top_level_modules)
        if supplied_pkg.patchfs_zip_path not in staged_cache:
            files_to_write.append((supplied_pkg.patchfs_zip_path, supplied_pkg.zip_bytes))
            staged_cache.add(supplied_pkg.patchfs_zip_path)

    for ex_name in excluded_from_supply:
        supplied_pkg = supply.packages.get(ex_name)
        if supplied_pkg is not None:
            for mod in supplied_pkg.top_level_modules:
                if mod not in allowed_pure_modules:
                    denied_pure_modules.add(mod)

    pyvenv_cfg_path = f"{prefix}/pyvenv.cfg"
    env_json_path = f"{prefix}/parru-env.json"
    env_manifest_bytes = json.dumps(
        {
            "env_name": env_name,
            "python_packages": list(py_pkgs),
            "native_bundles": list(native_bundles),
            "excluded_from_supply": list(excluded_from_supply),
            "denied_bundles": list(denied_bundles),
            "staged_zips": active_zips,
            "auto_link": auto_link,
            "plan_sha256": plan_sha256,
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    files_to_write.append((pyvenv_cfg_path, pyvenv_cfg_text.encode("utf-8")))
    files_to_write.append((env_json_path, env_manifest_bytes))

    if hasattr(session, "write_guest_files"):
        session.write_guest_files(files_to_write)
    else:
        for path, data in files_to_write:
            session.write_guest_file(path, data)

    # Tighten live native bundle allowlist inside Rust dynamic linker.
    guest = getattr(session, "_cpython_guest", None)
    if guest is not None and hasattr(guest, "set_allowed_bundles"):
        supports_dyn = bool(getattr(guest, "supports_dynamic_linking", lambda: False)())
        if supports_dyn:
            guest.set_allowed_bundles(list(native_bundles), auto_link=auto_link)

    if link_now and native_bundles and hasattr(session, "link_bundle"):
        for bname in native_bundles:
            session.link_bundle(bname)

    manifest_hint = supply.dylink_manifest_path
    reg_hint = supply.registry
    var_hint = supply.variant
    allowed_native_mods: set[str] = set()
    allowed_site_zips: set[str] = set()
    for bname in native_bundles:
        allowed_native_mods.update(
            _bundle_root_modules(
                bname, manifest_path=manifest_hint, registry=reg_hint, variant=var_hint
            )
        )
        sz_mount = _bundle_site_zip_mount(
            bname, manifest_path=manifest_hint, registry=reg_hint, variant=var_hint
        )
        if sz_mount is not None:
            allowed_site_zips.add(sz_mount)

    denied_pure_modules -= allowed_native_mods
    denied_native_mods: set[str] = set()
    denied_site_zips: set[str] = set()
    for bname in denied_bundles:
        for mod in _bundle_root_modules(
            bname, manifest_path=manifest_hint, registry=reg_hint, variant=var_hint
        ):
            if mod not in allowed_native_mods and mod not in allowed_pure_modules:
                denied_native_mods.add(mod)
        sz_mount = _bundle_site_zip_mount(
            bname, manifest_path=manifest_hint, registry=reg_hint, variant=var_hint
        )
        if sz_mount is not None and sz_mount not in allowed_site_zips:
            denied_site_zips.add(sz_mount)

    code = _build_guest_env_activation_code(
        env_name=env_name,
        prefix=prefix,
        active_zips=active_zips,
        allowed_native_modules=sorted(allowed_native_mods),
        denied_pure_modules=sorted(denied_pure_modules),
        denied_native_modules=sorted(denied_native_mods),
        allowed_site_zips=sorted(allowed_site_zips),
        denied_site_zips=sorted(denied_site_zips),
        env_vars=env_vars,
        strict_isolation=strict_isolation,
    )
    resp = session.eval_cell(code, store_history=False, silent=True)
    if not resp.succeeded:
        detail = ""
        if resp.exception is not None:
            detail = f"{resp.exception.exception_type}: {resp.exception.message}"
        else:
            detail = resp.stderr
        raise RuntimeError(f"failed to activate guest environment {env_name!r}: {detail}")

    return ActivatedEnvInfo(
        name=env_name,
        prefix=prefix,
        python_packages=py_pkgs,
        native_bundles=native_bundles,
        excluded_from_supply=excluded_from_supply,
        denied_bundles=denied_bundles,
        staged_zips=tuple(active_zips),
        auto_link=auto_link,
        plan_sha256=plan_sha256,
        pyvenv_cfg_path=pyvenv_cfg_path,
    )
