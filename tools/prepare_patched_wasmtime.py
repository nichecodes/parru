#!/usr/bin/env python3
"""Materialize and verify Parru's patched Wasmtime 53.0.0-dev cm64 tree.

Reproducibly builds `target/wasmtime-cm64-src` from the pinned upstream commit
`02fda6edc6f58d9fbaeebe7f5711824af3da7781` via `git archive` from a cached checkout
or a shallow fetch into a bare repository, applies the 7 clean `cm64` patches
in `guest/cpython/patches/wasmtime/`, verifies zero remaining `FIXME(#4311)` markers
across `crates/`, and writes `target/wasmtime-cm64-src/.parru-cm64-stamp.json`.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PATCH_DIR = REPO_ROOT / "guest" / "cpython" / "patches" / "wasmtime"
DEFAULT_DST = REPO_ROOT / "target" / "wasmtime-cm64-src"
UPSTREAM_REPO = "https://github.com/bytecodealliance/wasmtime.git"
UPSTREAM_REV = "02fda6edc6f58d9fbaeebe7f5711824af3da7781"
UPSTREAM_SHORT = UPSTREAM_REV[:7]
STAMP_NAME = ".parru-cm64-stamp.json"
STAMP_SCHEMA = "parru.wasmtime-cm64-stamp.v2"
# Digest of the pinned git archive after applying PATCH_FILES in order. A
# cache stamp is a receipt, never the authority for the expected source tree.
TREE_SHA256 = "07352c14aa4c3692f69f6a06ee9684be931d67984de7b826e260b186f555e900"
PATCH_FILES = [
    "0001-cm64-environ-and-fact-64bit-abi.patch",
    "0002-cm64-cranelift-and-component-macro.patch",
    "0003-cm64-runtime-sync-canonical-abi.patch",
    "0004-cm64-runtime-async-streams-futures.patch",
    "0005-wasm-tools-main-remove-legacy-cm-gc-options.patch",
    "0006-cm64-core-instance-and-dynamic-async.patch",
    "0007-rollback-failed-async-registration.patch",
]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _expected_patch_digests() -> dict[str, str]:
    digests: dict[str, str] = {}
    for name in PATCH_FILES:
        p = PATCH_DIR / name
        if not p.is_file():
            raise RuntimeError(f"missing required cm64 patch: {p}")
        digests[name] = _sha256_file(p)
    return digests


def _tree_sha256(root: Path) -> str:
    """Bind paths, file kinds, executable bits and bytes. Ignore mtimes and umask."""
    tree = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel == STAMP_NAME:
            continue
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            kind = "link"
            digest = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        elif stat.S_ISREG(mode):
            kind = "exec" if mode & stat.S_IXUSR else "file"
            digest = _sha256_file(path)
        elif stat.S_ISDIR(mode):
            continue
        else:
            raise RuntimeError(f"unexpected entry in Wasmtime source tree: {rel}")
        tree.update(json.dumps([rel, kind, digest], separators=(",", ":")).encode() + b"\n")
    return tree.hexdigest()


def _verify_source_tree(root: Path) -> str:
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError(f"expected a real source tree directory: {root}")
    digest = _tree_sha256(root)
    if digest != TREE_SHA256:
        raise RuntimeError(f"Wasmtime source tree mismatch: got {digest}, expected {TREE_SHA256}")
    return digest


def _count_4311_fixmes(dst: Path) -> list[str]:
    hits: list[str] = []
    crates_dir = dst / "crates"
    if not crates_dir.is_dir():
        raise RuntimeError(f"missing crates directory: {crates_dir}")
    pat = re.compile(r"\b4311\b")
    for rs_file in sorted(crates_dir.rglob("*.rs")):
        text = rs_file.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            if pat.search(line):
                hits.append(f"{rs_file.relative_to(dst)}:{lineno}: {line.strip()}")
    return hits


def _find_cached_checkout() -> Path | None:
    cargo_home = Path(os.environ.get("CARGO_HOME", "/opt/cargo"))
    candidates = [
        cargo_home / "git" / "checkouts",
        Path.home() / ".cargo" / "git" / "checkouts",
    ]
    for base in candidates:
        if not base.is_dir():
            continue
        for entry in sorted(base.glob(f"wasmtime-*/{UPSTREAM_SHORT}*")):
            if not (entry / ".git").exists():
                continue
            try:
                revision = _run(["git", "-C", str(entry), "rev-parse", "HEAD"]).strip()
            except RuntimeError:
                continue
            if revision == UPSTREAM_REV:
                return entry
    return None


def _run(cmd: list[str], *, cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
        )
    return proc.stdout


def _verify_existing(dst: Path, expected_digests: dict[str, str]) -> dict[str, object]:
    stamp_path = dst / STAMP_NAME
    if stamp_path.is_symlink() or not stamp_path.is_file():
        raise RuntimeError(f"missing stamp file: {stamp_path}")
    if not _has_valid_ownership_stamp(dst):
        raise RuntimeError(f"invalid stamp JSON in {stamp_path}")
    data = json.loads(stamp_path.read_text(encoding="utf-8"))
    if data.get("schema") != STAMP_SCHEMA:
        raise RuntimeError(f"legacy stamp needs a fresh reconstruction: {stamp_path}")
    if data.get("upstream_rev") != UPSTREAM_REV:
        raise RuntimeError(
            f"upstream_rev mismatch: got {data.get('upstream_rev')!r}, expected {UPSTREAM_REV!r}"
        )
    if data.get("patches") != expected_digests:
        raise RuntimeError(f"patch digest mismatch in {stamp_path}")
    if _verify_source_tree(dst) != data.get("tree_sha256"):
        raise RuntimeError(f"source tree digest mismatch in {stamp_path}")
    hits = _count_4311_fixmes(dst)
    if hits:
        sample = "\n".join(hits[:10])
        raise RuntimeError(f"found {len(hits)} remaining #4311 hits:\n{sample}")
    if data.get("remaining_4311_fixmes") != 0:
        raise RuntimeError("stamp remaining_4311_fixmes is not 0")
    return {str(k): v for k, v in data.items()}


def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _has_valid_ownership_stamp(dst: Path) -> bool:
    stamp_path = dst / STAMP_NAME
    if not stamp_path.is_file() or stamp_path.is_symlink():
        return False
    try:
        data = json.loads(stamp_path.read_text(encoding="utf-8"))
    except OSError:
        return False
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    patches = data.get("patches")
    return bool(
        data.get("schema") in (STAMP_SCHEMA, "parru.wasmtime-cm64-stamp.v1")
        and data.get("upstream_repo") == UPSTREAM_REPO
        and data.get("upstream_rev") == UPSTREAM_REV
        and isinstance(data.get("source"), str)
        and isinstance(patches, dict)
        and bool(patches)
        and all(
            name in PATCH_FILES and isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest)
            for name, digest in patches.items()
        )
    )


def _validate_materialize_dst(dst: Path, cached: Path | None, *, force: bool) -> None:
    if dst.is_symlink():
        raise RuntimeError(f"refusing to materialize into symlink destination: {dst}")

    dst_resolved = dst.resolve(strict=False)
    repo_resolved = REPO_ROOT.resolve()
    patch_resolved = PATCH_DIR.resolve()
    default_resolved = DEFAULT_DST.resolve(strict=False)

    if dst_resolved == dst_resolved.parent:
        raise RuntimeError(f"refusing to materialize into filesystem root: {dst}")
    if dst_resolved == repo_resolved or repo_resolved.is_relative_to(dst_resolved):
        raise RuntimeError(
            f"refusing to materialize into repository root or ancestor: {dst_resolved}"
        )
    if _paths_overlap(dst_resolved, patch_resolved):
        raise RuntimeError(f"refusing to materialize into patch directory overlap: {dst_resolved}")
    if cached is not None and _paths_overlap(dst_resolved, cached.resolve()):
        raise RuntimeError(f"refusing to materialize into Cargo cache overlap: {dst_resolved}")

    if not dst.exists():
        return
    if not dst.is_dir():
        raise RuntimeError(f"destination exists and is not a directory: {dst}")

    is_nonempty = any(dst.iterdir())
    if not is_nonempty:
        return

    if not _has_valid_ownership_stamp(dst):
        raise RuntimeError(
            f"refusing to overwrite existing non-empty destination without a valid "
            f"{STAMP_NAME!r} ownership stamp: {dst}. Remove it manually if intended."
        )

    if dst_resolved != default_resolved and not force:
        raise RuntimeError(
            f"refusing to replace existing stamped custom destination without --force: {dst}"
        )


def _materialize(
    dst: Path,
    expected_digests: dict[str, str],
    *,
    force: bool = False,
) -> dict[str, object]:
    cached = _find_cached_checkout()
    _validate_materialize_dst(dst, cached, force=force)

    dst.parent.mkdir(parents=True, exist_ok=True)
    stage_parent = Path(tempfile.mkdtemp(prefix=f".{dst.name}.staging-", dir=str(dst.parent)))
    stage = stage_parent / "tree"
    backup = stage_parent / "previous"
    try:
        # Only export the pinned commit. A dirty checkout, .cargo-ok and the
        # upstream test-suite submodules must not change a cache hit's inputs.
        source = cached or stage_parent / "upstream.git"
        if cached is None:
            _run(["git", "init", "--bare", "-q", str(source)])
            _run(
                [
                    "git",
                    "-C",
                    str(source),
                    "fetch",
                    "--depth=1",
                    "--no-tags",
                    UPSTREAM_REPO,
                    UPSTREAM_REV,
                ]
            )
        archive = stage_parent / "upstream.tar"
        _run(
            [
                "git",
                "-C",
                str(source),
                "archive",
                "--format=tar",
                f"--output={archive}",
                UPSTREAM_REV,
            ]
        )
        stage.mkdir()
        with tarfile.open(archive, mode="r:") as tar:
            tar.extractall(stage, filter="data")

        # Do not let git apply target the enclosing Parru repository.
        _run(["git", "-C", str(stage), "init", "-q"])
        for name in PATCH_FILES:
            patch_path = PATCH_DIR / name
            _run(["git", "-C", str(stage), "apply", "--whitespace=nowarn", str(patch_path)])
        shutil.rmtree(stage / ".git")
        stamp = write_stamp_for_current(stage, expected_digests)

        # Verify the staged tree before touching any existing destination.
        _verify_existing(stage, expected_digests)

        _validate_materialize_dst(dst, cached, force=force)
        if dst.exists():
            dst.rename(backup)
        stage.rename(dst)
    except BaseException:
        # If restoring the previous destination also failed, preserve the
        # backup for recovery instead of deleting the only surviving copy.
        if backup.exists():
            if dst.exists() or dst.is_symlink():
                raise
            backup.rename(dst)
        shutil.rmtree(stage_parent)
        raise

    shutil.rmtree(stage_parent)
    return stamp


def write_stamp_for_current(dst: Path, expected_digests: dict[str, str]) -> dict[str, object]:
    """Verify the already-patched `dst` matches `PATCH_FILES` and write its stamp JSON."""
    tree_sha256 = _verify_source_tree(dst)
    if expected_digests != _expected_patch_digests():
        raise RuntimeError("patches changed during materialization")
    hits = _count_4311_fixmes(dst)
    if hits:
        sample = "\n".join(hits[:10])
        raise RuntimeError(f"found {len(hits)} remaining #4311 hits:\n{sample}")
    stamp: dict[str, object] = {
        "schema": STAMP_SCHEMA,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_rev": UPSTREAM_REV,
        "source": "git-archive",
        "tree_sha256": tree_sha256,
        "patches": expected_digests,
        "remaining_4311_fixmes": 0,
    }
    stamp_text = json.dumps(stamp, indent=2, sort_keys=True) + "\n"
    with tempfile.TemporaryDirectory(dir=dst) as tmp:
        path = Path(tmp) / STAMP_NAME
        path.write_text(stamp_text, encoding="utf-8")
        os.replace(path, dst / STAMP_NAME)
    return stamp


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dst", type=Path, default=DEFAULT_DST)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-only", action="store_true")
    mode.add_argument("--write-stamp", action="store_true")
    mode.add_argument("--force", action="store_true")
    args = parser.parse_args()
    args.dst = args.dst.absolute()

    expected_digests = _expected_patch_digests()
    if args.verify_only:
        report = _verify_existing(args.dst, expected_digests)
    elif args.write_stamp:
        report = write_stamp_for_current(args.dst, expected_digests)
    elif not args.force and (args.dst / STAMP_NAME).is_file():
        try:
            report = _verify_existing(args.dst, expected_digests)
        except RuntimeError:
            report = _materialize(args.dst, expected_digests, force=False)
    else:
        report = _materialize(args.dst, expected_digests, force=args.force)

    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
