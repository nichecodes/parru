#!/usr/bin/env python3
"""Build, verify, and offline-install Parru optional Wasm64 scientific archives.

Keeps the core `parru` wheel lean by packaging verified, manifest-pinned `dylink.0`
scientific side modules (BLAS/LAPACK, NumPy, and optionally SciPy) into a separate,
deterministic, offline-verifiable `.tar.gz` archive with explicit prerequisites,
verbatim upstream license texts, sizes, support status (clearly distinguishing
release-candidate packages from stable releases), and `SHA256SUMS`.

Invariants enforced (100% active under `python -O`, zero `assert` statements):
  - Zero network fetching; operates strictly on verified local inputs.
  - Never modifies or regenerates expected digests to accept unknown/mismatched files.
  - Verifies every input side module, site zip, and matching `parru-cpython-dyn.wasm`
    against the supplied `dylink-scientific-bundles.json` before packaging.
  - Bundles actual verbatim upstream license texts for every included component and
    fails closed if required upstream license files are missing.
  - Rejects symlinks, hardlinks, device nodes, absolute paths, `..` traversal,
    duplicate tar filenames (exact or case-folded), excessive member counts, and
    excessive per-file or total extracted byte sizes.
  - `install` never deletes or overwrites an existing destination path.
  - Verifies every file listed in `SHA256SUMS` and rejects extra unchecksummed files.
  - Anchors `dylink-scientific-bundles.json` cleanly inside the extracted archive root
    (`main_guest.path = "parru-cpython-dyn.wasm"`, `blobs/...`) so offline environments
    never fall back to or leak a development checkout.
"""

import argparse
import ast
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PARRU_VERSION_FILE = REPO_ROOT / "python" / "parru" / "src" / "parru" / "_version.py"
ARCHIVE_SCHEMA = "parru.scientific-archive.v1"
DYLINK_SCHEMA = "parru.dylink-scientific-bundles.v1"
DEFAULT_SOURCE_DATE_EPOCH = 1798502400  # 2026-12-29T00:00:00Z
VERSION_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:a(?:0|[1-9][0-9]*))?$"
)

# Hard fail-closed extraction safety bounds (prevent tar bombs / exhaustion).
MAX_ARCHIVE_MEMBERS = 128
MAX_SINGLE_FILE_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_TOTAL_EXTRACTED_BYTES = 256 * 1024 * 1024  # 256 MiB
EXTRACT_CHUNK_BYTES = 1024 * 1024  # 1 MiB

PACKAGE_METADATA: Mapping[str, Mapping[str, Any]] = {
    "blas_lapack": {
        "display_name": "OpenBLAS + semicolon-LAPACK (Wasm64 dylink.0)",
        "upstream_version": "openblas-0.3.34+semicolon-lapack",
        "release_channel": "stable-upstream",
        "is_prerelease": False,
        "support_status": "experimental-alpha",
        "license_spdx": "BSD-3-Clause",
        "upstream_url": "https://github.com/OpenMathLib/OpenBLAS",
        "notes": (
            "Pure C/Wasm64 BLAS/LAPACK runtime built with zero Fortran and zero wasi-libc. "
            "Required dependency of NumPy and SciPy bundles."
        ),
    },
    "numpy": {
        "display_name": "NumPy (Wasm64 dylink.0)",
        "upstream_version": "2.6.0rc1",
        "release_channel": "release-candidate",
        "is_prerelease": True,
        "support_status": "experimental-alpha",
        "license_spdx": "BSD-3-Clause AND 0BSD AND MIT AND CC0-1.0",
        "upstream_url": "https://github.com/numpy/numpy",
        "notes": (
            "Upstream NumPy 2.6.0rc1 is a release candidate (prerelease), not a final "
            "stable release. Verified for CPython 3.15.3 Wasm64 dynamic linking."
        ),
    },
    "scipy": {
        "display_name": "SciPy (Wasm64 dylink.0)",
        "upstream_version": "2.0.0rc1",
        "release_channel": "release-candidate",
        "is_prerelease": True,
        "support_status": "experimental-alpha",
        "license_spdx": (
            "BSD-3-Clause AND BSD-2-Clause AND BSL-1.0 AND MIT AND Qhull AND "
            "BSD-3-Clause-LBNL AND Apache-2.0 WITH LLVM-exception AND Zlib AND Minpack"
        ),
        "upstream_url": "https://github.com/scipy/scipy",
        "notes": (
            "Upstream SciPy 2.0.0rc1 is a release candidate (prerelease), not a final "
            "stable release. Depends on both blas_lapack and numpy bundles."
        ),
    },
}


class ScientificArchiveError(RuntimeError):
    """Fail-closed error raised during archive build, verification, or offline install."""


def load_default_version(version_file: Path = PARRU_VERSION_FILE) -> str:
    try:
        tree = ast.parse(version_file.read_text(encoding="utf-8"), filename=str(version_file))
    except (OSError, SyntaxError) as exc:
        raise ScientificArchiveError(f"cannot read version from {version_file}: {exc}") from exc
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id == "__version__"
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            return stmt.value.value
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "__version__"
                    and isinstance(stmt.value, ast.Constant)
                    and isinstance(stmt.value.value, str)
                ):
                    return stmt.value.value
    raise ScientificArchiveError(f"could not find literal __version__ in {version_file}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(EXTRACT_CHUNK_BYTES), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_regular_input(path: Path, *, label: str, trusted_root: Path | None = None) -> Path:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ScientificArchiveError(f"missing {label}: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ScientificArchiveError(f"refusing symlink for {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ScientificArchiveError(f"{label} is not a regular file: {path}")
    if st.st_size <= 0:
        raise ScientificArchiveError(f"{label} is empty: {path}")
    resolved = path.resolve(strict=True)
    if trusted_root is not None:
        root_resolved = trusted_root.resolve(strict=True)
        if not resolved.is_relative_to(root_resolved):
            raise ScientificArchiveError(
                f"{label} escapes trusted root {root_resolved}: {resolved}"
            )
    return resolved


def _resolve_manifest_anchor(manifest_path: Path, raw: Mapping[str, Any]) -> Path:
    base_dir = manifest_path.parent
    mg = raw.get("main_guest")
    probe_raw = mg.get("path") if isinstance(mg, Mapping) else None
    if isinstance(probe_raw, str) and probe_raw.strip():
        probe_rel = Path(probe_raw)
        if not probe_rel.is_absolute():
            if (base_dir / probe_rel).exists():
                return base_dir
            for anc in manifest_path.parents:
                if (anc / probe_rel).exists():
                    return anc
    return base_dir


def _normalize_bundles(raw_bundles: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    for item in raw_bundles:
        for piece in item.split(","):
            norm = piece.strip().replace("-", "_").lower()
            if norm and norm not in out:
                out.append(norm)
    if not out:
        raise ScientificArchiveError("at least one bundle must be requested")
    return tuple(out)


def _normalize_variants(variants_arg: str) -> tuple[str, ...]:
    if variants_arg == "both":
        return ("scalar", "simd128")
    if variants_arg in {"scalar", "simd128"}:
        return (variants_arg,)
    raise ScientificArchiveError(f"unsupported --variants value: {variants_arg!r}")


def _verify_dependency_closure(
    selected: Sequence[str],
    vmap: Mapping[str, Any],
    *,
    variant: str,
) -> None:
    selected_set = set(selected)
    for bname in selected:
        entry = vmap.get(bname)
        if not isinstance(entry, Mapping):
            raise ScientificArchiveError(
                f"bundle {bname!r} is not defined in manifest variant {variant!r}"
            )
        deps = entry.get("depends", [])
        if not isinstance(deps, list):
            raise ScientificArchiveError(
                f"bundle {bname!r} in variant {variant!r} has invalid depends field"
            )
        for dep in deps:
            dep_norm = str(dep).strip().replace("-", "_").lower()
            if dep_norm not in selected_set:
                raise ScientificArchiveError(
                    f"bundle {bname!r} in variant {variant!r} depends on {dep_norm!r}, "
                    f"which is missing from selected bundles {list(selected)}"
                )


def _read_regular_bytes(path: Path, *, label: str) -> bytes:
    validated = _validate_regular_input(path, label=label)
    return validated.read_bytes()


def _find_first_file(roots: Sequence[Path], rel_candidates: Sequence[str]) -> Path | None:
    for root in roots:
        for rel in rel_candidates:
            cand = root / rel
            if cand.is_file() and not stat.S_ISLNK(os.lstat(cand).st_mode):
                return cand.resolve(strict=True)
    return None


def _find_first_dir(roots: Sequence[Path], rel_candidates: Sequence[str]) -> Path | None:
    for root in roots:
        for rel in rel_candidates:
            cand = root / rel
            if cand.is_dir() and not stat.S_ISLNK(os.lstat(cand).st_mode):
                return cand.resolve(strict=True)
    return None


def _extract_member_bytes_from_tar(tar_path: Path, suffix: str) -> bytes | None:
    if not tar_path.is_file():
        return None
    with tarfile.open(tar_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.isreg() and member.name.endswith(suffix):
                fh = tf.extractfile(member)
                if fh is not None:
                    return fh.read()
    return None


def _collect_pyproject_license_files(
    pkg_dir: Path,
    *,
    dest_prefix: str,
    required_primary: str,
) -> dict[str, bytes]:
    """Collect upstream license files declared in `pyproject.toml` (plus required primary)."""
    collected: dict[str, bytes] = {}
    primary_path = pkg_dir / required_primary
    if not primary_path.is_file():
        raise ScientificArchiveError(
            f"missing required upstream license file {required_primary!r} under {pkg_dir}"
        )
    rel_list: list[str] = [required_primary]
    pyproject = pkg_dir / "pyproject.toml"
    if pyproject.is_file():
        try:
            parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ScientificArchiveError(f"cannot parse {pyproject}: {exc}") from exc
        proj = parsed.get("project")
        raw_files = proj.get("license-files") if isinstance(proj, Mapping) else None
        if isinstance(raw_files, list):
            for item in raw_files:
                rel = str(item).strip()
                if rel and rel not in rel_list:
                    rel_list.append(rel)

    for rel in rel_list:
        p = pkg_dir / rel
        if not p.is_file():
            if rel == required_primary:
                raise ScientificArchiveError(f"missing upstream license file: {p}")
            continue
        norm_rel = PurePosixPath(rel).as_posix().lstrip("/")
        if norm_rel.startswith("..") or "/../" in norm_rel:
            raise ScientificArchiveError(f"unsafe license-files entry {rel!r} in {pyproject}")
        arc_rel = f"{dest_prefix}/{norm_rel}"
        collected[arc_rel] = _read_regular_bytes(p, label=f"upstream license {arc_rel}")
    return collected


def _collect_upstream_licenses(
    *,
    bundles: Sequence[str],
    search_roots: Sequence[Path],
) -> tuple[dict[str, tuple[bytes, str]], dict[str, list[str]]]:
    """Return `(license_files{relpath: (bytes, bundle)}, bundle_license_map{bundle: [relpath]})`.

    Fails closed when any required upstream license file cannot be located locally.
    """
    dedup_roots: list[Path] = []
    for root in search_roots:
        resolved = root.resolve()
        if resolved.is_dir() and resolved not in dedup_roots:
            dedup_roots.append(resolved)

    files: dict[str, tuple[bytes, str]] = {}
    by_bundle: dict[str, list[str]] = {b: [] for b in bundles}

    def _add(relpath: str, payload: bytes, bundle: str) -> None:
        if not payload.strip():
            raise ScientificArchiveError(f"upstream license file is empty: {relpath}")
        files[relpath] = (payload, bundle)
        if bundle in by_bundle and relpath not in by_bundle[bundle]:
            by_bundle[bundle].append(relpath)

    # Always include Parru LICENSE and NOTICE when present in search roots.
    parru_lic = _find_first_file(dedup_roots, ("LICENSE",))
    if parru_lic is not None:
        _add(
            "licenses/parru/LICENSE", _read_regular_bytes(parru_lic, label="Parru LICENSE"), "parru"
        )
    parru_notice = _find_first_file(dedup_roots, ("NOTICE",))
    if parru_notice is not None:
        _add(
            "licenses/parru/NOTICE",
            _read_regular_bytes(parru_notice, label="Parru NOTICE"),
            "parru",
        )

    if "blas_lapack" in bundles:
        ob_lic = _find_first_file(
            dedup_roots,
            (
                "target/phase-j/blas-lapack-build/openblas-src/OpenBLAS-0.3.34/LICENSE",
                "OpenBLAS-0.3.34/LICENSE",
                "licenses/blas_lapack/OpenBLAS-LICENSE",
            ),
        )
        ob_goto = _find_first_file(
            dedup_roots,
            (
                "target/phase-j/blas-lapack-build/openblas-src/OpenBLAS-0.3.34/GotoBLAS_00License.txt",
                "OpenBLAS-0.3.34/GotoBLAS_00License.txt",
                "licenses/blas_lapack/GotoBLAS_00License.txt",
            ),
        )
        if ob_lic is not None:
            _add(
                "licenses/blas_lapack/OpenBLAS-LICENSE",
                _read_regular_bytes(ob_lic, label="OpenBLAS LICENSE"),
                "blas_lapack",
            )
        else:
            ob_tar = _find_first_file(
                dedup_roots, ("target/phase-f/downloads/OpenBLAS-0.3.34.tar.gz",)
            )
            extracted = (
                _extract_member_bytes_from_tar(ob_tar, "OpenBLAS-0.3.34/LICENSE")
                if ob_tar is not None
                else None
            )
            if extracted is None:
                raise ScientificArchiveError(
                    "missing required upstream OpenBLAS 0.3.34 LICENSE file "
                    "(pass --license-root pointing to upstream sources)"
                )
            _add("licenses/blas_lapack/OpenBLAS-LICENSE", extracted, "blas_lapack")

        if ob_goto is not None:
            _add(
                "licenses/blas_lapack/GotoBLAS_00License.txt",
                _read_regular_bytes(ob_goto, label="GotoBLAS_00License.txt"),
                "blas_lapack",
            )
        else:
            ob_tar = _find_first_file(
                dedup_roots, ("target/phase-f/downloads/OpenBLAS-0.3.34.tar.gz",)
            )
            extracted_goto = (
                _extract_member_bytes_from_tar(ob_tar, "OpenBLAS-0.3.34/GotoBLAS_00License.txt")
                if ob_tar is not None
                else None
            )
            if extracted_goto is not None:
                _add("licenses/blas_lapack/GotoBLAS_00License.txt", extracted_goto, "blas_lapack")

        semi_lic = _find_first_file(
            dedup_roots,
            (
                "target/phase-i/src/semicolon-lapack/LICENSE",
                "semicolon-lapack/LICENSE",
                "licenses/blas_lapack/semicolon-lapack-LICENSE",
            ),
        )
        if semi_lic is None:
            raise ScientificArchiveError(
                "missing required upstream semicolon-lapack LICENSE file "
                "(pass --license-root pointing to upstream sources)"
            )
        _add(
            "licenses/blas_lapack/semicolon-lapack-LICENSE",
            _read_regular_bytes(semi_lic, label="semicolon-lapack LICENSE"),
            "blas_lapack",
        )

    if "numpy" in bundles:
        np_dir = _find_first_dir(
            dedup_roots,
            (
                "target/phase-j/src/numpy-2.6.0rc1",
                "numpy-2.6.0rc1",
                "licenses/numpy",
            ),
        )
        if np_dir is None:
            raise ScientificArchiveError(
                "missing required upstream NumPy 2.6.0rc1 source/license directory "
                "(pass --license-root pointing to upstream sources)"
            )
        np_files = _collect_pyproject_license_files(
            np_dir, dest_prefix="licenses/numpy", required_primary="LICENSE.txt"
        )
        for rel, payload in sorted(np_files.items()):
            _add(rel, payload, "numpy")

    if "scipy" in bundles:
        sp_dir = _find_first_dir(
            dedup_roots,
            (
                "target/phase-j/src/scipy-2.0.0rc1",
                "scipy-2.0.0rc1",
                "licenses/scipy",
            ),
        )
        if sp_dir is None:
            raise ScientificArchiveError(
                "missing required upstream SciPy 2.0.0rc1 source/license directory "
                "(pass --license-root pointing to upstream sources)"
            )
        sp_files = _collect_pyproject_license_files(
            sp_dir, dest_prefix="licenses/scipy", required_primary="LICENSE.txt"
        )
        for rel, payload in sorted(sp_files.items()):
            _add(rel, payload, "scipy")

    for bname in by_bundle:
        by_bundle[bname].sort()
    return files, by_bundle


def _render_licenses_text(
    *,
    version: str,
    bundles: Sequence[str],
    variants: Sequence[str],
    license_files: Mapping[str, tuple[bytes, str]],
    by_bundle: Mapping[str, Sequence[str]],
) -> str:
    lines: list[str] = [
        f"Parru Optional Scientific Wasm64 Archive ({version}) — Verbatim Upstream Licenses",
        "=" * 80,
        "",
        "This optional archive redistributes compiled Wasm64 dylink.0 side modules and",
        "Python site-packages archives built for Parru CPython 3.15.3. Verbatim upstream",
        "license texts for every bundled component are included directly in `licenses/`",
        "inside this archive and summarized below.",
        "",
        f"Included bundles : {', '.join(bundles)}",
        f"Included variants: {', '.join(variants)}",
        "",
    ]
    for bname in bundles:
        meta = PACKAGE_METADATA.get(bname)
        if meta is None:
            continue
        prerelease_tag = (
            "PRERELEASE / RELEASE CANDIDATE" if meta["is_prerelease"] else "stable upstream"
        )
        lines.extend(
            [
                f"- {meta['display_name']}",
                f"  Bundle name    : {bname}",
                f"  Version        : {meta['upstream_version']} ({prerelease_tag})",
                f"  Support status : {meta['support_status']}",
                f"  SPDX license   : {meta['license_spdx']}",
                f"  Upstream URL   : {meta['upstream_url']}",
                f"  Notes          : {meta['notes']}",
                "  Bundled license files:",
            ]
        )
        lines.extend(f"    - {rel}" for rel in by_bundle.get(bname, ()))
        lines.append("")

    # Embed verbatim primary upstream license texts directly in LICENSES.txt as well.
    primary_order = (
        "licenses/blas_lapack/OpenBLAS-LICENSE",
        "licenses/blas_lapack/GotoBLAS_00License.txt",
        "licenses/blas_lapack/semicolon-lapack-LICENSE",
        "licenses/numpy/LICENSE.txt",
        "licenses/scipy/LICENSE.txt",
    )
    for rel in primary_order:
        if rel not in license_files:
            continue
        text = license_files[rel][0].decode("utf-8", errors="replace").strip()
        lines.extend(
            [
                "-" * 80,
                f"BEGIN {rel}",
                "-" * 80,
                text,
                f"END {rel}",
                "",
            ]
        )
    lines.append(
        "All bundled subcomponent license files are preserved verbatim under `licenses/` "
        "and covered by `SHA256SUMS`."
    )
    return "\n".join(lines) + "\n"


def _render_readme_text(
    *,
    version: str,
    archive_name: str,
    bundles: Sequence[str],
    variants: Sequence[str],
    main_guest_sha256: str,
    stdlib_sha256: str | None,
) -> str:
    prereleases = [
        f"{bname} {PACKAGE_METADATA[bname]['upstream_version']}"
        for bname in bundles
        if bname in PACKAGE_METADATA and PACKAGE_METADATA[bname]["is_prerelease"]
    ]
    pre_note = (
        f"Prerelease notice: {', '.join(prereleases)} are upstream release candidates "
        "(not final stable releases).\n\n"
        if prereleases
        else ""
    )
    stdlib_line = (
        f"- Matching `parru-stdlib-3.15.3.zip` SHA-256: `{stdlib_sha256}`\n"
        if stdlib_sha256 is not None
        else ""
    )
    return (
        f"Parru Optional Scientific Bundles ({version})\n"
        f"{'=' * (35 + len(version))}\n\n"
        f"Archive : {archive_name}\n"
        f"Bundles : {', '.join(bundles)}\n"
        f"Variants: {', '.join(variants)}\n\n"
        f"{pre_note}"
        "Prerequisites\n"
        "-------------\n"
        f"- Parru `{version}` (CPython 3.15.3 Wasm64 dynamic guest, "
        "host Python >= 3.15.3, uv >= 0.14.0)\n"
        f"- Matching `parru-cpython-dyn.wasm` SHA-256: `{main_guest_sha256}`\n"
        f"{stdlib_line}"
        "- SIMD128 variant (`numpy:simd128`) is opt-in and requires `allow_scientific_v128=True`.\n"
        "- Guest SQL uses Python stdlib `sqlite3`. Guest `import duckdb` is NOT included.\n"
        "- Verbatim upstream licenses are bundled under `licenses/` and indexed in "
        "`LICENSES.txt`.\n\n"
        "Offline verification & use\n"
        "--------------------------\n"
        "1. Verify archive checksums offline:\n"
        "   shasum -a 256 -c SHA256SUMS\n\n"
        "2. Point Parru at the extracted manifest (no network or checkout needed):\n"
        "   export PARRU_DYLINK_MANIFEST=/path/to/extracted/dylink-scientific-bundles.json\n"
        "   export PARRU_NO_DAEMON=1\n\n"
        "3. Link NumPy on demand inside a dynamic session:\n"
        "   python -c 'import parru; s = parru.SandboxWarmSession(dynamic=True); "
        'print(s.link_bundle("numpy")); '
        'print(s.eval_cell("import numpy as np; np.__version__").result_repr); s.close()\'\n'
    )


def _add_tar_bytes(
    tar: tarfile.TarFile,
    arcname: str,
    payload: bytes,
    *,
    mtime: int,
    mode: int = 0o644,
) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(payload)
    info.mtime = mtime
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tar.addfile(info, io.BytesIO(payload))


def build_scientific_archive(
    *,
    manifest_path: Path,
    guest_dir: Path,
    out_dir: Path,
    side_root: Path | None = None,
    license_roots: Sequence[Path] = (),
    bundles: Sequence[str] = ("blas_lapack", "numpy"),
    variants: Sequence[str] = ("scalar", "simd128"),
    version: str | None = None,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
) -> dict[str, Any]:
    resolved_version = version if version is not None else load_default_version()
    if VERSION_RE.fullmatch(resolved_version) is None:
        raise ScientificArchiveError(
            f"invalid archive version {resolved_version!r}; expected MAJOR.MINOR.PATCH[aN]"
        )

    norm_bundles = _normalize_bundles(bundles)
    norm_variants = tuple(variants)
    for v in norm_variants:
        if v not in {"scalar", "simd128"}:
            raise ScientificArchiveError(f"unsupported variant: {v!r}")

    manifest_file = _validate_regular_input(manifest_path, label="dylink manifest")
    manifest_sha = sha256_file(manifest_file)
    try:
        raw_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ScientificArchiveError(f"invalid JSON in {manifest_file}: {exc}") from exc

    if not isinstance(raw_manifest, Mapping) or raw_manifest.get("schema") != DYLINK_SCHEMA:
        raise ScientificArchiveError(f"manifest {manifest_file} must have schema {DYLINK_SCHEMA!r}")

    main_guest = raw_manifest.get("main_guest")
    if not isinstance(main_guest, Mapping) or not isinstance(main_guest.get("sha256"), str):
        raise ScientificArchiveError(f"manifest {manifest_file} missing main_guest.sha256")
    expected_dyn_sha = str(main_guest["sha256"])

    # Verify the matching core dynamic guest and stdlib in guest_dir.
    guest_root = guest_dir.resolve()
    if not guest_root.is_dir():
        raise ScientificArchiveError(f"--guest-dir is not a directory: {guest_dir}")
    dyn_wasm = _validate_regular_input(
        guest_root / "parru-cpython-dyn.wasm",
        label="core dynamic guest (parru-cpython-dyn.wasm)",
        trusted_root=guest_root,
    )
    actual_dyn_sha = sha256_file(dyn_wasm)
    if actual_dyn_sha != expected_dyn_sha:
        raise ScientificArchiveError(
            f"parru-cpython-dyn.wasm SHA-256 mismatch against manifest {manifest_file}: "
            f"manifest expects {expected_dyn_sha}, got {actual_dyn_sha} at {dyn_wasm}"
        )
    dyn_size = dyn_wasm.stat().st_size
    if isinstance(main_guest.get("size_bytes"), int) and int(main_guest["size_bytes"]) != dyn_size:
        raise ScientificArchiveError(
            f"parru-cpython-dyn.wasm size mismatch: manifest expects "
            f"{main_guest['size_bytes']}, got {dyn_size}"
        )

    stdlib_path = guest_root / "parru-stdlib-3.15.3.zip"
    stdlib_record: dict[str, Any] | None = None
    if stdlib_path.exists():
        stdlib_valid = _validate_regular_input(
            stdlib_path, label="stdlib archive", trusted_root=guest_root
        )
        stdlib_record = {
            "filename": stdlib_valid.name,
            "size_bytes": stdlib_valid.stat().st_size,
            "sha256": sha256_file(stdlib_valid),
        }

    cont_record: dict[str, Any] | None = None
    raw_cont = raw_manifest.get("main_guest_cont")
    if isinstance(raw_cont, Mapping) and isinstance(raw_cont.get("sha256"), str):
        cont_path = guest_root / "parru-cpython-dyn-cont.wasm"
        if cont_path.exists():
            cont_valid = _validate_regular_input(
                cont_path, label="continuation dynamic guest", trusted_root=guest_root
            )
            actual_cont_sha = sha256_file(cont_valid)
            if actual_cont_sha != str(raw_cont["sha256"]):
                raise ScientificArchiveError(
                    f"parru-cpython-dyn-cont.wasm SHA-256 mismatch: manifest expects "
                    f"{raw_cont['sha256']}, got {actual_cont_sha}"
                )
        cont_record = {
            "filename": "parru-cpython-dyn-cont.wasm",
            "size_bytes": int(raw_cont.get("size_bytes", 0)),
            "sha256": str(raw_cont["sha256"]),
            "embedded_core_sha256": str(raw_cont.get("embedded_core_sha256", "")),
            "world": str(raw_cont.get("world", "parru:l4/kernel-world@0.3.0")),
        }

    # Resolve side-module anchor directory strictly.
    anchor_dir = (
        side_root.resolve(strict=True)
        if side_root is not None
        else _resolve_manifest_anchor(manifest_file, raw_manifest)
    )
    trusted_side_root = side_root.resolve(strict=True) if side_root is not None else None

    raw_variants = raw_manifest.get("variants")
    if not isinstance(raw_variants, Mapping):
        raise ScientificArchiveError(f"manifest {manifest_file} missing variants table")

    # Collect required verbatim upstream license files (fails closed if missing).
    effective_license_roots: list[Path] = list(license_roots)
    if not effective_license_roots:
        if side_root is not None:
            effective_license_roots.append(side_root)
        effective_license_roots.extend([anchor_dir, REPO_ROOT])
    collected_licenses, bundle_license_map = _collect_upstream_licenses(
        bundles=norm_bundles,
        search_roots=effective_license_roots,
    )

    # Collect and verify every requested blob before writing any output.
    blobs_by_rel: dict[str, tuple[Path, str, int, str, str, str]] = {}
    out_variants: dict[str, dict[str, Any]] = {}

    for vname in norm_variants:
        vmap = raw_variants.get(vname)
        if not isinstance(vmap, Mapping):
            raise ScientificArchiveError(f"manifest {manifest_file} missing variant {vname!r}")
        _verify_dependency_closure(norm_bundles, vmap, variant=vname)
        out_vmap: dict[str, Any] = {}
        for bname in norm_bundles:
            entry = dict(vmap[bname])
            isa_exts = [str(x) for x in entry.get("isa_extensions", [])]
            if vname == "scalar" and isa_exts:
                raise ScientificArchiveError(
                    f"scalar bundle {bname!r} unexpectedly declares isa_extensions={isa_exts}"
                )
            if vname == "simd128" and "simd128" not in isa_exts:
                raise ScientificArchiveError(
                    f"simd128 bundle {bname!r} missing 'simd128' in isa_extensions={isa_exts}"
                )

            wasm_raw = str(entry.get("wasm_path", ""))
            expected_wasm_sha = str(entry.get("wasm_sha256", ""))
            wasm_candidate = (
                Path(wasm_raw) if Path(wasm_raw).is_absolute() else anchor_dir / wasm_raw
            )
            wasm_file = _validate_regular_input(
                wasm_candidate,
                label=f"{vname}/{bname} side module",
                trusted_root=trusted_side_root,
            )
            actual_wasm_sha = sha256_file(wasm_file)
            if actual_wasm_sha != expected_wasm_sha:
                raise ScientificArchiveError(
                    f"SHA-256 mismatch for {vname}/{bname} ({wasm_file}): "
                    f"manifest expects {expected_wasm_sha}, got {actual_wasm_sha}. "
                    "Never override expected hashes to accept an unverified file."
                )
            wasm_size = wasm_file.stat().st_size
            if (
                isinstance(entry.get("wasm_size_bytes"), int)
                and int(entry["wasm_size_bytes"]) != wasm_size
            ):
                raise ScientificArchiveError(
                    f"size mismatch for {vname}/{bname}: manifest expects "
                    f"{entry['wasm_size_bytes']}, got {wasm_size}"
                )

            blob_rel = f"blobs/{wasm_file.name}"
            existing = blobs_by_rel.get(blob_rel)
            if existing is not None and existing[1] != actual_wasm_sha:
                raise ScientificArchiveError(f"conflicting blob filename {blob_rel}")
            blobs_by_rel[blob_rel] = (
                wasm_file,
                actual_wasm_sha,
                wasm_size,
                "dylink_side_module",
                bname,
                vname,
            )
            entry["wasm_path"] = blob_rel

            sz = entry.get("site_zip")
            if isinstance(sz, Mapping):
                sz_copy = dict(sz)
                sz_raw = str(sz_copy.get("path", ""))
                expected_sz_sha = str(sz_copy.get("sha256", ""))
                sz_candidate = Path(sz_raw) if Path(sz_raw).is_absolute() else anchor_dir / sz_raw
                sz_file = _validate_regular_input(
                    sz_candidate,
                    label=f"{vname}/{bname} site_zip",
                    trusted_root=trusted_side_root,
                )
                actual_sz_sha = sha256_file(sz_file)
                if actual_sz_sha != expected_sz_sha:
                    raise ScientificArchiveError(
                        f"SHA-256 mismatch for {vname}/{bname} site_zip ({sz_file}): "
                        f"manifest expects {expected_sz_sha}, got {actual_sz_sha}"
                    )
                sz_size = sz_file.stat().st_size
                if (
                    isinstance(sz_copy.get("size_bytes"), int)
                    and int(sz_copy["size_bytes"]) != sz_size
                ):
                    raise ScientificArchiveError(
                        f"size mismatch for {vname}/{bname} site_zip: manifest expects "
                        f"{sz_copy['size_bytes']}, got {sz_size}"
                    )
                sz_blob_rel = f"blobs/{sz_file.name}"
                existing_sz = blobs_by_rel.get(sz_blob_rel)
                if existing_sz is not None and existing_sz[1] != actual_sz_sha:
                    raise ScientificArchiveError(f"conflicting site_zip filename {sz_blob_rel}")
                blobs_by_rel[sz_blob_rel] = (
                    sz_file,
                    actual_sz_sha,
                    sz_size,
                    "python_site_zip",
                    bname,
                    "shared",
                )
                sz_copy["path"] = sz_blob_rel
                entry["site_zip"] = sz_copy

            out_vmap[bname] = entry
        out_variants[vname] = out_vmap

    # Build the clean, self-contained archive dylink manifest.
    out_main_guest = dict(main_guest)
    out_main_guest["path"] = "parru-cpython-dyn.wasm"
    archive_dylink_manifest: dict[str, Any] = {
        "schema": DYLINK_SCHEMA,
        "built_at_utc": str(raw_manifest.get("built_at_utc", "")),
        "compiler": str(raw_manifest.get("compiler", "")),
        "cpython_version": str(raw_manifest.get("cpython_version", "3.15.3")),
        "numpy_version": str(raw_manifest.get("numpy_version", "2.6.0rc1")),
        "scipy_version": str(raw_manifest.get("scipy_version", "2.0.0rc1")),
        "fortran_files": int(raw_manifest.get("fortran_files", 0)),
        "faer_used": bool(raw_manifest.get("faer_used", False)),
        "wasi_libc_present": bool(raw_manifest.get("wasi_libc_present", False)),
        "main_guest": out_main_guest,
        "default_variant": norm_variants[0],
        "variants": out_variants,
    }
    if isinstance(raw_cont, Mapping):
        out_cont = dict(raw_cont)
        out_cont["path"] = "parru-cpython-dyn-cont.wasm"
        archive_dylink_manifest["main_guest_cont"] = out_cont

    bundle_label = "full" if "scipy" in norm_bundles else "numpy"
    root_dir_name = f"parru-scientific-{bundle_label}-{resolved_version}"
    archive_filename = f"{root_dir_name}-py3.15.3-wasm64.tar.gz"

    dylink_bytes = (json.dumps(archive_dylink_manifest, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    licenses_bytes = _render_licenses_text(
        version=resolved_version,
        bundles=norm_bundles,
        variants=norm_variants,
        license_files=collected_licenses,
        by_bundle=bundle_license_map,
    ).encode("utf-8")
    readme_bytes = _render_readme_text(
        version=resolved_version,
        archive_name=archive_filename,
        bundles=norm_bundles,
        variants=norm_variants,
        main_guest_sha256=actual_dyn_sha,
        stdlib_sha256=stdlib_record["sha256"] if stdlib_record is not None else None,
    ).encode("utf-8")

    # Assemble structured archive metadata (`SCIENTIFIC-ARCHIVE.json`).
    package_records: dict[str, Any] = {}
    for bname in norm_bundles:
        meta = PACKAGE_METADATA.get(bname)
        rec: dict[str, Any]
        if meta is not None:
            rec = dict(meta)
        else:
            sample_entry = out_variants[norm_variants[0]][bname]
            rec = {
                "display_name": bname,
                "upstream_version": str(sample_entry.get("version", "unknown")),
                "release_channel": "unknown",
                "is_prerelease": False,
                "support_status": "experimental-alpha",
                "license_spdx": "see bundled licenses/",
                "upstream_url": "",
                "notes": "",
            }
        rec["license_files"] = list(bundle_license_map.get(bname, ()))
        package_records[bname] = rec

    file_inventory: list[dict[str, Any]] = [
        {
            "relpath": "dylink-scientific-bundles.json",
            "role": "dylink_manifest",
            "bundle": None,
            "variant": None,
            "size_bytes": len(dylink_bytes),
            "sha256": sha256_bytes(dylink_bytes),
        },
        {
            "relpath": "LICENSES.txt",
            "role": "licenses_index",
            "bundle": None,
            "variant": None,
            "size_bytes": len(licenses_bytes),
            "sha256": sha256_bytes(licenses_bytes),
        },
        {
            "relpath": "README.txt",
            "role": "readme",
            "bundle": None,
            "variant": None,
            "size_bytes": len(readme_bytes),
            "sha256": sha256_bytes(readme_bytes),
        },
    ]
    for relpath in sorted(collected_licenses):
        lic_bytes, lic_bundle = collected_licenses[relpath]
        file_inventory.append(
            {
                "relpath": relpath,
                "role": "upstream_license",
                "bundle": lic_bundle,
                "variant": None,
                "size_bytes": len(lic_bytes),
                "sha256": sha256_bytes(lic_bytes),
            }
        )

    total_payload_bytes = 0
    for relpath in sorted(blobs_by_rel):
        _src_path, blob_sha, blob_size, role, bname, vname = blobs_by_rel[relpath]
        total_payload_bytes += blob_size
        file_inventory.append(
            {
                "relpath": relpath,
                "role": role,
                "bundle": bname,
                "variant": vname,
                "size_bytes": blob_size,
                "sha256": blob_sha,
            }
        )
    file_inventory.sort(key=lambda r: str(r["relpath"]))

    prerequisites: dict[str, Any] = {
        "parru_version": resolved_version,
        "host_python": ">=3.15.3",
        "uv": ">=0.14.0",
        "guest_target": "wasm64-parru",
        "main_guest": {
            "filename": "parru-cpython-dyn.wasm",
            "size_bytes": dyn_size,
            "sha256": actual_dyn_sha,
            "embedded_core_sha256": str(main_guest.get("embedded_core_sha256", "")),
            "world": str(main_guest.get("world", "parru:l4/kernel-world@0.3.0")),
        },
        "simd128_opt_in": (
            "Linking `:simd128` bundles requires `allow_scientific_v128=True` "
            "on SandboxWarmSession / PyWarmEnginePool."
        ),
    }
    if cont_record is not None:
        prerequisites["main_guest_cont"] = cont_record
    if stdlib_record is not None:
        prerequisites["stdlib_zip"] = stdlib_record

    archive_meta: dict[str, Any] = {
        "schema": ARCHIVE_SCHEMA,
        "parru_version": resolved_version,
        "archive_version": resolved_version,
        "archive_filename": archive_filename,
        "root_dir": root_dir_name,
        "cpython_version": str(raw_manifest.get("cpython_version", "3.15.3")),
        "built_at_utc": str(raw_manifest.get("built_at_utc", "")),
        "compiler": str(raw_manifest.get("compiler", "")),
        "source_manifest_sha256": manifest_sha,
        "bundles": list(norm_bundles),
        "variants": list(norm_variants),
        "packages": package_records,
        "prerequisites": prerequisites,
        "total_payload_bytes": total_payload_bytes,
        "files": file_inventory,
    }
    archive_meta_bytes = (json.dumps(archive_meta, indent=2, sort_keys=True) + "\n").encode("utf-8")

    # Build SHA256SUMS covering every non-checksum file inside the archive root.
    checksum_entries: list[tuple[str, str]] = [
        ("SCIENTIFIC-ARCHIVE.json", sha256_bytes(archive_meta_bytes)),
    ]
    checksum_entries.extend((str(item["relpath"]), str(item["sha256"])) for item in file_inventory)
    checksum_entries.sort(key=lambda pair: pair[0])
    sha256sums_bytes = (
        "\n".join(f"{digest}  {rel}" for rel, digest in checksum_entries) + "\n"
    ).encode("utf-8")

    # Write deterministic tar.gz atomically into out_dir.
    out_root = out_dir.resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    archive_path = out_root / archive_filename
    sha_sidecar_path = out_root / f"{archive_filename}.sha256"
    meta_sidecar_path = out_root / "SCIENTIFIC-ARCHIVE.json"

    with tempfile.NamedTemporaryFile(
        dir=out_root, prefix=f".{archive_filename}.", delete=False
    ) as tmp_fh:
        tmp_archive = Path(tmp_fh.name)
    try:
        with (
            tmp_archive.open("wb") as raw_out,
            gzip.GzipFile(
                filename="",
                mode="wb",
                fileobj=raw_out,
                compresslevel=6,
                mtime=source_date_epoch,
            ) as gz_out,
            tarfile.open(fileobj=gz_out, mode="w", format=tarfile.PAX_FORMAT) as tar,
        ):
            all_payloads: list[tuple[str, bytes]] = [
                ("LICENSES.txt", licenses_bytes),
                ("README.txt", readme_bytes),
                ("SCIENTIFIC-ARCHIVE.json", archive_meta_bytes),
                ("SHA256SUMS", sha256sums_bytes),
                ("dylink-scientific-bundles.json", dylink_bytes),
            ]
            all_payloads.extend(
                (rel, collected_licenses[rel][0]) for rel in sorted(collected_licenses)
            )
            all_payloads.extend(
                (rel, blobs_by_rel[rel][0].read_bytes()) for rel in sorted(blobs_by_rel)
            )
            all_payloads.sort(key=lambda pair: pair[0])
            for rel, payload in all_payloads:
                _add_tar_bytes(
                    tar,
                    f"{root_dir_name}/{rel}",
                    payload,
                    mtime=source_date_epoch,
                )
        os.replace(tmp_archive, archive_path)
    except Exception:
        tmp_archive.unlink(missing_ok=True)
        raise

    archive_sha = sha256_file(archive_path)
    archive_size = archive_path.stat().st_size
    sha_sidecar_path.write_text(f"{archive_sha}  {archive_filename}\n", encoding="utf-8")
    meta_sidecar_path.write_bytes(archive_meta_bytes)

    return {
        "schema": ARCHIVE_SCHEMA,
        "archive_path": str(archive_path),
        "archive_sha256": archive_sha,
        "archive_size_bytes": archive_size,
        "sha256_sidecar": str(sha_sidecar_path),
        "metadata_sidecar": str(meta_sidecar_path),
        "parru_version": resolved_version,
        "bundles": list(norm_bundles),
        "variants": list(norm_variants),
        "total_payload_bytes": total_payload_bytes,
        "main_guest_sha256": actual_dyn_sha,
        "blob_count": len(blobs_by_rel),
        "license_file_count": len(collected_licenses),
    }


def _normalize_tar_member_name(raw_name: str) -> PurePosixPath:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name:
        raise ScientificArchiveError(f"unsafe path in archive: {raw_name!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_name):
        raise ScientificArchiveError(f"control characters in archive path: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ScientificArchiveError(f"unsafe absolute path in archive: {raw_name!r}")
    raw_parts = raw_name.split("/")
    if any(part in {"..", "."} for part in raw_parts if part):
        raise ScientificArchiveError(f"unsafe relative segment in archive path: {raw_name!r}")
    cleaned = [part for part in raw_parts if part]
    if not cleaned:
        raise ScientificArchiveError(f"empty normalized archive path: {raw_name!r}")
    return PurePosixPath(*cleaned)


def _safe_extract_tar(
    archive_path: Path,
    dest_parent: Path,
    *,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_file_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
) -> Path:
    """Safely extract a scientific tar.gz with link, traversal, duplicate, and size checks."""
    if not archive_path.is_file():
        raise ScientificArchiveError(f"archive not found: {archive_path}")

    top_dirs: set[str] = set()
    seen_exact: set[str] = set()
    seen_folded: set[str] = set()
    total_declared = 0
    total_written = 0

    with tarfile.open(archive_path, mode="r:gz") as tar:
        members = tar.getmembers()
        if not members:
            raise ScientificArchiveError(f"archive is empty: {archive_path}")
        if len(members) > max_members:
            raise ScientificArchiveError(
                f"archive member count ({len(members)}) exceeds limit ({max_members})"
            )

        normalized: list[tuple[tarfile.TarInfo, PurePosixPath]] = []
        for member in members:
            if member.issym() or member.islnk():
                raise ScientificArchiveError(f"refusing link entry in archive: {member.name!r}")
            if not (member.isreg() or member.isdir()):
                raise ScientificArchiveError(f"refusing special entry in archive: {member.name!r}")
            norm = _normalize_tar_member_name(member.name)
            norm_str = norm.as_posix()
            folded = norm_str.casefold()
            if norm_str in seen_exact or folded in seen_folded:
                raise ScientificArchiveError(f"duplicate archive entry rejected: {member.name!r}")
            seen_exact.add(norm_str)
            seen_folded.add(folded)
            top_dirs.add(norm.parts[0])

            if member.isreg():
                if member.size < 0:
                    raise ScientificArchiveError(
                        f"negative file size in archive entry: {member.name!r}"
                    )
                if member.size > max_file_bytes:
                    raise ScientificArchiveError(
                        f"archive entry {member.name!r} size ({member.size} B) "
                        f"exceeds per-file limit ({max_file_bytes} B)"
                    )
                total_declared += member.size
                if total_declared > max_total_bytes:
                    raise ScientificArchiveError(
                        f"archive declared total size ({total_declared} B) "
                        f"exceeds extraction limit ({max_total_bytes} B)"
                    )
            normalized.append((member, norm))

        if len(top_dirs) != 1:
            raise ScientificArchiveError(
                f"archive must have exactly one top-level directory, found {sorted(top_dirs)}"
            )

        dest_root = dest_parent.resolve(strict=True)
        for member, norm in normalized:
            target = (dest_root / Path(*norm.parts)).resolve()
            if not target.is_relative_to(dest_root):
                raise ScientificArchiveError(f"tar entry escapes destination: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                raise ScientificArchiveError(
                    f"duplicate target path during extraction: {member.name!r}"
                )
            extracted = tar.extractfile(member)
            if extracted is None:
                raise ScientificArchiveError(f"cannot read tar member: {member.name!r}")
            written_for_file = 0
            with extracted, target.open("wb") as out:
                while True:
                    chunk = extracted.read(EXTRACT_CHUNK_BYTES)
                    if not chunk:
                        break
                    written_for_file += len(chunk)
                    total_written += len(chunk)
                    if written_for_file > max_file_bytes:
                        raise ScientificArchiveError(
                            f"extracted entry {member.name!r} exceeded per-file limit "
                            f"({max_file_bytes} B)"
                        )
                    if total_written > max_total_bytes:
                        raise ScientificArchiveError(
                            f"total extracted bytes exceeded limit ({max_total_bytes} B)"
                        )
                    out.write(chunk)
            if written_for_file != member.size:
                raise ScientificArchiveError(
                    f"truncated or mismatched tar entry {member.name!r}: "
                    f"header={member.size} B, read={written_for_file} B"
                )
            os.chmod(target, 0o644)

    root_name = next(iter(top_dirs))
    extracted_root = dest_parent / root_name
    if not extracted_root.is_dir():
        raise ScientificArchiveError(f"missing extracted root directory: {extracted_root}")
    return extracted_root


def _verify_extracted_dir(
    root: Path,
    *,
    dyn_wasm: Path | None = None,
    guest_dir: Path | None = None,
) -> dict[str, Any]:
    resolved_root = root.resolve(strict=True)
    if not resolved_root.is_dir():
        raise ScientificArchiveError(f"archive root is not a directory: {root}")

    sums_path = _validate_regular_input(
        resolved_root / "SHA256SUMS", label="SHA256SUMS", trusted_root=resolved_root
    )
    listed_sums: dict[str, str] = {}
    for lineno, raw_line in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise ScientificArchiveError(f"malformed SHA256SUMS line {lineno}: {raw_line!r}")
        rel = parts[1]
        rel_p = Path(rel)
        if rel_p.is_absolute() or ".." in rel_p.parts:
            raise ScientificArchiveError(f"unsafe path in SHA256SUMS: {rel!r}")
        if rel in listed_sums:
            raise ScientificArchiveError(f"duplicate entry in SHA256SUMS: {rel!r}")
        listed_sums[rel] = parts[0]

    # Walk every file in the extracted directory and require exact 1:1 coverage by SHA256SUMS.
    actual_files: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dp = Path(dirpath)
        for dname in dirnames:
            dpath = dp / dname
            if stat.S_ISLNK(os.lstat(dpath).st_mode):
                raise ScientificArchiveError(f"refusing symlinked directory in archive: {dpath}")
        for fname in filenames:
            fpath = dp / fname
            rel = fpath.relative_to(resolved_root).as_posix()
            if rel == "SHA256SUMS":
                continue
            _validate_regular_input(fpath, label=f"archive file {rel}", trusted_root=resolved_root)
            actual_files.add(rel)

    missing_files = sorted(set(listed_sums) - actual_files)
    extra_files = sorted(actual_files - set(listed_sums))
    if missing_files:
        raise ScientificArchiveError(f"missing files listed in SHA256SUMS: {missing_files}")
    if extra_files:
        raise ScientificArchiveError(f"unchecksummed extra files in archive: {extra_files}")

    for rel, expected_sha in sorted(listed_sums.items()):
        actual_sha = sha256_file(resolved_root / rel)
        if actual_sha != expected_sha:
            raise ScientificArchiveError(
                f"SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}"
            )

    meta_path = resolved_root / "SCIENTIFIC-ARCHIVE.json"
    dylink_path = resolved_root / "dylink-scientific-bundles.json"
    if not meta_path.is_file() or not dylink_path.is_file():
        raise ScientificArchiveError(
            "archive missing SCIENTIFIC-ARCHIVE.json or dylink-scientific-bundles.json"
        )

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(meta, Mapping) or meta.get("schema") != ARCHIVE_SCHEMA:
        raise ScientificArchiveError(f"unsupported SCIENTIFIC-ARCHIVE.json schema in {meta_path}")
    dylink = json.loads(dylink_path.read_text(encoding="utf-8"))
    if not isinstance(dylink, Mapping) or dylink.get("schema") != DYLINK_SCHEMA:
        raise ScientificArchiveError(
            f"unsupported dylink-scientific-bundles.json schema in {dylink_path}"
        )

    # Verify bundled upstream license files exist for every declared package.
    packages_meta = meta.get("packages")
    if not isinstance(packages_meta, Mapping) or not packages_meta:
        raise ScientificArchiveError("SCIENTIFIC-ARCHIVE.json missing packages metadata")
    license_count = 0
    for bname, pinfo in packages_meta.items():
        if not isinstance(pinfo, Mapping):
            raise ScientificArchiveError(f"invalid package metadata for {bname!r}")
        lic_list = pinfo.get("license_files")
        if not isinstance(lic_list, list) or not lic_list:
            raise ScientificArchiveError(f"package {bname!r} has no bundled upstream license files")
        for lic_rel in lic_list:
            _validate_regular_input(
                resolved_root / str(lic_rel),
                label=f"upstream license {lic_rel}",
                trusted_root=resolved_root,
            )
            license_count += 1

    meta_main_sha = str(meta.get("prerequisites", {}).get("main_guest", {}).get("sha256", ""))
    dylink_main_sha = str(dylink.get("main_guest", {}).get("sha256", ""))
    if not meta_main_sha or meta_main_sha != dylink_main_sha:
        raise ScientificArchiveError(
            f"main_guest SHA-256 inconsistency between SCIENTIFIC-ARCHIVE.json ({meta_main_sha}) "
            f"and dylink-scientific-bundles.json ({dylink_main_sha})"
        )

    # Verify every file in dylink-scientific-bundles.json resolves strictly inside resolved_root.
    variants = dylink.get("variants")
    if not isinstance(variants, Mapping) or not variants:
        raise ScientificArchiveError("dylink manifest contains no variants")
    checked_bundles = 0
    for vname, vmap in variants.items():
        if not isinstance(vmap, Mapping):
            raise ScientificArchiveError(f"invalid variant table {vname!r}")
        _verify_dependency_closure(list(vmap.keys()), vmap, variant=str(vname))
        for bname, entry in vmap.items():
            if not isinstance(entry, Mapping):
                raise ScientificArchiveError(f"invalid bundle entry {vname}/{bname}")
            wasm_rel = str(entry.get("wasm_path", ""))
            wasm_p = _validate_regular_input(
                resolved_root / wasm_rel,
                label=f"{vname}/{bname} wasm",
                trusted_root=resolved_root,
            )
            actual_sha = sha256_file(wasm_p)
            if actual_sha != str(entry.get("wasm_sha256", "")):
                raise ScientificArchiveError(
                    f"dylink manifest SHA-256 mismatch for {vname}/{bname}: "
                    f"expected {entry.get('wasm_sha256')}, got {actual_sha}"
                )
            sz = entry.get("site_zip")
            if isinstance(sz, Mapping):
                sz_p = _validate_regular_input(
                    resolved_root / str(sz.get("path", "")),
                    label=f"{vname}/{bname} site_zip",
                    trusted_root=resolved_root,
                )
                sz_sha = sha256_file(sz_p)
                if sz_sha != str(sz.get("sha256", "")):
                    raise ScientificArchiveError(
                        f"dylink manifest site_zip SHA-256 mismatch for {vname}/{bname}: "
                        f"expected {sz.get('sha256')}, got {sz_sha}"
                    )
            checked_bundles += 1

    # Optional cross-check against a target Parru installation's dynamic guest / stdlib.
    effective_dyn = dyn_wasm
    effective_stdlib: Path | None = None
    if guest_dir is not None:
        gdir = guest_dir.resolve(strict=True)
        if effective_dyn is None:
            effective_dyn = gdir / "parru-cpython-dyn.wasm"
        cand_stdlib = gdir / "parru-stdlib-3.15.3.zip"
        if cand_stdlib.exists():
            effective_stdlib = cand_stdlib

    guest_compatibility = "not_checked"
    if effective_dyn is not None:
        dyn_file = _validate_regular_input(effective_dyn, label="target parru-cpython-dyn.wasm")
        actual_dyn = sha256_file(dyn_file)
        if actual_dyn != dylink_main_sha:
            raise ScientificArchiveError(
                f"incompatible dynamic guest {dyn_file}: archive requires parru-cpython-dyn.wasm "
                f"SHA-256 {dylink_main_sha}, found {actual_dyn}"
            )
        guest_compatibility = "verified"

    if effective_stdlib is not None:
        expected_stdlib = meta.get("prerequisites", {}).get("stdlib_zip", {}).get("sha256")
        if isinstance(expected_stdlib, str) and expected_stdlib:
            stdlib_file = _validate_regular_input(
                effective_stdlib, label="target parru-stdlib-3.15.3.zip"
            )
            actual_stdlib = sha256_file(stdlib_file)
            if actual_stdlib != expected_stdlib:
                raise ScientificArchiveError(
                    f"incompatible stdlib archive {stdlib_file}: archive expects "
                    f"SHA-256 {expected_stdlib}, found {actual_stdlib}"
                )

    return {
        "ok": True,
        "schema": ARCHIVE_SCHEMA,
        "parru_version": str(meta.get("parru_version", "")),
        "bundles": list(meta.get("bundles", [])),
        "variants": list(meta.get("variants", [])),
        "verified_files": len(listed_sums),
        "verified_bundle_entries": checked_bundles,
        "verified_license_files": license_count,
        "main_guest_sha256": dylink_main_sha,
        "guest_compatibility": guest_compatibility,
        "manifest_path": str(dylink_path),
    }


def verify_scientific_archive(
    *,
    target: Path,
    dyn_wasm: Path | None = None,
    guest_dir: Path | None = None,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_file_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
) -> dict[str, Any]:
    if target.is_dir():
        return _verify_extracted_dir(target, dyn_wasm=dyn_wasm, guest_dir=guest_dir)
    if target.is_file():
        with tempfile.TemporaryDirectory(prefix="parru-sci-verify-") as tmp:
            extracted_root = _safe_extract_tar(
                target,
                Path(tmp),
                max_members=max_members,
                max_file_bytes=max_file_bytes,
                max_total_bytes=max_total_bytes,
            )
            result = _verify_extracted_dir(extracted_root, dyn_wasm=dyn_wasm, guest_dir=guest_dir)
            result["archive_path"] = str(target.resolve())
            result["archive_sha256"] = sha256_file(target)
            result["manifest_path"] = "dylink-scientific-bundles.json"
            return result
    raise ScientificArchiveError(f"verification target does not exist: {target}")


def install_scientific_archive(
    *,
    archive: Path,
    dest: Path,
    dyn_wasm: Path | None = None,
    guest_dir: Path | None = None,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_file_bytes: int = MAX_SINGLE_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_EXTRACTED_BYTES,
) -> dict[str, Any]:
    """Verify and install a scientific archive into a fresh, non-existent destination."""
    dest_resolved = dest.parent.resolve() / dest.name
    if os.path.lexists(dest_resolved):
        raise ScientificArchiveError(
            f"destination already exists: {dest_resolved} "
            "(choose an unused destination directory; existing paths are never deleted)"
        )

    dest_resolved.parent.mkdir(parents=True, exist_ok=True)
    stage_parent = Path(tempfile.mkdtemp(prefix=".parru-sci-stage-", dir=dest_resolved.parent))
    try:
        extracted_root = _safe_extract_tar(
            archive,
            stage_parent,
            max_members=max_members,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
        )
        report = _verify_extracted_dir(extracted_root, dyn_wasm=dyn_wasm, guest_dir=guest_dir)
        if os.path.lexists(dest_resolved):
            raise ScientificArchiveError(f"destination appeared concurrently: {dest_resolved}")
        os.rename(extracted_root, dest_resolved)
    finally:
        shutil.rmtree(stage_parent, ignore_errors=True)

    manifest_final = dest_resolved / "dylink-scientific-bundles.json"
    report["installed_dir"] = str(dest_resolved)
    report["manifest_path"] = str(manifest_final)
    return report


def _opt_path(value: object) -> Path | None:
    if value is None:
        return None
    if isinstance(value, Path):
        return value
    return Path(str(value))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Package verified scientific dylink bundles offline.")
    p_build.add_argument(
        "--candidate-root",
        type=Path,
        default=None,
        help=(
            "Matched candidate checkout/stage root containing "
            "guest/cpython/provenance/dylink-scientific-bundles.json, "
            "target/wasm64-guest/, and target/wasm64-bundles/dylink/."
        ),
    )
    p_build.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="dylink-scientific-bundles.json (defaults under --candidate-root).",
    )
    p_build.add_argument(
        "--guest-dir",
        type=Path,
        default=None,
        help="Matching core wasm64-guest dir (defaults under --candidate-root).",
    )
    p_build.add_argument(
        "--side-root",
        type=Path,
        default=None,
        help="Root containing side modules/site zips (defaults to --candidate-root if set).",
    )
    p_build.add_argument(
        "--license-root",
        type=Path,
        action="append",
        default=[],
        help="Optional root directory to search for verbatim upstream license files (repeatable).",
    )
    p_build.add_argument(
        "--bundles",
        default="blas_lapack,numpy",
        help="Comma-separated bundle names to package (default: blas_lapack,numpy).",
    )
    p_build.add_argument(
        "--variants",
        choices=("scalar", "simd128", "both"),
        default="both",
        help="ISA variants to package (default: both).",
    )
    p_build.add_argument("--out-dir", type=Path, required=True, help="Output directory")
    p_build.add_argument(
        "--version",
        default=None,
        help="Archive version (default: workspace version from parru/_version.py).",
    )
    p_build.add_argument(
        "--source-date-epoch",
        type=int,
        default=DEFAULT_SOURCE_DATE_EPOCH,
        help="Deterministic archive mtime epoch.",
    )
    p_build.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_verify = sub.add_parser(
        "verify", help="Verify an offline scientific archive or extracted dir."
    )
    p_verify.add_argument("target", type=Path, help="Archive .tar.gz or extracted directory")
    p_verify.add_argument(
        "--candidate-root",
        type=Path,
        default=None,
        help="Optional candidate root providing target/wasm64-guest for compatibility check.",
    )
    p_verify.add_argument(
        "--dyn-wasm", type=Path, default=None, help="Target parru-cpython-dyn.wasm"
    )
    p_verify.add_argument(
        "--guest-dir", type=Path, default=None, help="Target core guest directory"
    )
    p_verify.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_inst = sub.add_parser(
        "install", help="Verify and install a scientific archive into a fresh directory."
    )
    p_inst.add_argument("archive", type=Path, help="Scientific archive .tar.gz")
    p_inst.add_argument("--dest", type=Path, required=True, help="Unused target directory")
    p_inst.add_argument(
        "--candidate-root",
        type=Path,
        default=None,
        help="Optional candidate root providing target/wasm64-guest for compatibility check.",
    )
    p_inst.add_argument("--dyn-wasm", type=Path, default=None, help="Target parru-cpython-dyn.wasm")
    p_inst.add_argument("--guest-dir", type=Path, default=None, help="Target core guest directory")
    p_inst.add_argument("--json", action="store_true", help="Emit JSON output.")

    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            cand = _opt_path(args.candidate_root)
            manifest_path = _opt_path(args.manifest)
            guest_dir = _opt_path(args.guest_dir)
            side_root = _opt_path(args.side_root)
            lic_roots = [Path(p) for p in args.license_root]
            if cand is not None:
                cand_resolved = cand.resolve()
                if manifest_path is None:
                    manifest_path = (
                        cand_resolved
                        / "guest"
                        / "cpython"
                        / "provenance"
                        / "dylink-scientific-bundles.json"
                    )
                if guest_dir is None:
                    guest_dir = cand_resolved / "target" / "wasm64-guest"
                if side_root is None:
                    side_root = cand_resolved
            if manifest_path is None or guest_dir is None:
                raise ScientificArchiveError(
                    "pass --candidate-root <dir> or both --manifest <path> and --guest-dir <dir>"
                )
            result = build_scientific_archive(
                manifest_path=manifest_path,
                guest_dir=guest_dir,
                out_dir=Path(args.out_dir),
                side_root=side_root,
                license_roots=lic_roots,
                bundles=[str(args.bundles)],
                variants=_normalize_variants(str(args.variants)),
                version=None if args.version is None else str(args.version),
                source_date_epoch=int(args.source_date_epoch),
            )
        elif args.command == "verify":
            v_cand = _opt_path(args.candidate_root)
            v_guest_dir = _opt_path(args.guest_dir)
            if v_guest_dir is None and v_cand is not None:
                v_guest_dir = v_cand.resolve() / "target" / "wasm64-guest"
            result = verify_scientific_archive(
                target=Path(args.target),
                dyn_wasm=_opt_path(args.dyn_wasm),
                guest_dir=v_guest_dir,
            )
        else:
            i_cand = _opt_path(args.candidate_root)
            i_guest_dir = _opt_path(args.guest_dir)
            if i_guest_dir is None and i_cand is not None:
                i_guest_dir = i_cand.resolve() / "target" / "wasm64-guest"
            result = install_scientific_archive(
                archive=Path(args.archive),
                dest=Path(args.dest),
                dyn_wasm=_opt_path(args.dyn_wasm),
                guest_dir=i_guest_dir,
            )
    except ScientificArchiveError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif args.command == "build":
        print(
            f"BUILT {result['archive_path']} ({result['archive_size_bytes']} B, "
            f"sha256={result['archive_sha256']})"
        )
    elif args.command == "verify":
        print(
            f"VERIFIED {args.target} (version={result['parru_version']}, "
            f"files={result['verified_files']}, "
            f"guest_compatibility={result['guest_compatibility']})"
        )
    else:
        print(
            f"INSTALLED {result['installed_dir']}\n"
            f"  export PARRU_DYLINK_MANIFEST={result['manifest_path']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
