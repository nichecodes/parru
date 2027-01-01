#!/usr/bin/env python3
"""Actionable environment preflight diagnostics for Parru development and testing.

Verifies the prerequisites required to run Parru's Python/Rust test suites or
isolated wheel smoke checks without relying on Python `assert` statements
(identical behavior under `python -O`):

  - CPython >= 3.15.3 (and arm64 architecture check on macOS)
  - `uv >= 0.14.0` on `PATH` (or via `--uv`)
  - Writable `UV_CACHE_DIR` and `PARRU_WASMTIME_CACHE_DIR`
  - `parru` import origin: source checkout vs installed wheel vs staged SDK
  - `parru._native` availability, SHA-256, and version parity with `parru`
  - DuckDB 2.0.1 shared library path (absolute env var or companion wheel) & SHA-256
  - Core Wasm64 guest artifacts (sealed, dynamic, continuation, stdlib) & digests
  - L4 diagnostic component (`target/wasm64-l4os/l4-os-component.wasm`)
  - Optional patched Wasmtime tree (`target/wasmtime-cm64-src`)
  - Optional `dylink-scientific-bundles.json` blob & main-guest SHA-256 coherence
"""

import argparse
import hashlib
import importlib
import importlib.util
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

REPO_ROOT = Path(__file__).resolve().parent.parent
MIN_PYTHON: tuple[int, int, int] = (3, 15, 3)
MIN_UV: tuple[int, int, int] = (0, 14, 0)
UV_VERSION_RE = re.compile(r"^uv\s+(\d+)\.(\d+)\.(\d+)(?=$|\s|\+)")
SITE_MARKERS = frozenset({"site-packages", "dist-packages"})

CORE_GUEST_FILES: tuple[tuple[str, bool], ...] = (
    ("parru-cpython-guest.wasm", True),
    ("parru-cpython-dyn.wasm", True),
    ("parru-stdlib-3.15.3.zip", True),
    ("parru-cpython-dyn-cont.wasm", False),
)

type Status = Literal["pass", "warn", "fail", "skip"]


@dataclass(frozen=True, slots=True)
class CheckResult:
    name: str
    status: Status
    summary: str
    details: dict[str, Any]
    fix: str | None = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_uv_version(output: str) -> tuple[int, int, int] | None:
    match = UV_VERSION_RE.match(output.strip())
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _probe_dir_writable(path: Path) -> tuple[bool, str, bool]:
    """Return `(writable, detail, existed)` by probing file creation safely."""
    if path.exists():
        if not path.is_dir():
            return False, f"path exists but is not a directory: {path}", True
        try:
            with tempfile.NamedTemporaryFile(
                dir=path, prefix=".parru-preflight-", delete=True
            ) as fh:
                fh.write(b"ok")
                fh.flush()
            return True, f"writable directory: {path}", True
        except OSError as exc:
            return False, f"directory is not writable ({exc}): {path}", True

    # Walk up to nearest existing parent without creating directories.
    probe = path.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if not probe.is_dir():
        return False, f"parent path is not a directory: {probe}", False
    try:
        with tempfile.NamedTemporaryFile(dir=probe, prefix=".parru-preflight-", delete=True) as fh:
            fh.write(b"ok")
            fh.flush()
        return True, f"does not exist yet; parent is writable: {probe}", False
    except OSError as exc:
        return False, f"does not exist and parent is not writable ({exc}): {probe}", False


def _read_workspace_version(repo_root: Path) -> str | None:
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        return None
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return None
    proj = data.get("project")
    if isinstance(proj, Mapping) and isinstance(proj.get("version"), str):
        return str(proj["version"])
    return None


def classify_parru_location(
    parru_file: Path,
    repo_root: Path,
) -> Literal["source", "wheel", "other"]:
    lexical_parts = parru_file.absolute().parts
    resolved = parru_file.resolve()
    if any(part in SITE_MARKERS for part in lexical_parts) or any(
        part in SITE_MARKERS for part in resolved.parts
    ):
        return "wheel"
    expected_src = (repo_root / "python" / "parru" / "src" / "parru").resolve()
    if resolved.parent == expected_src:
        return "source"
    return "other"


def check_python_runtime() -> CheckResult:
    ver = (sys.version_info.major, sys.version_info.minor, sys.version_info.micro)
    ver_str = f"{ver[0]}.{ver[1]}.{ver[2]}"
    arch = platform.machine()
    details: dict[str, Any] = {
        "executable": sys.executable,
        "version": ver_str,
        "machine": arch,
        "platform": sys.platform,
    }
    if ver < MIN_PYTHON:
        return CheckResult(
            name="python",
            status="fail",
            summary=f"CPython {ver_str} is below required >= 3.15.3",
            details=details,
            fix="Install and activate CPython 3.15.3 (e.g., `uv python install 3.15.3`).",
        )
    if sys.platform == "darwin" and arch != "arm64":
        return CheckResult(
            name="python",
            status="fail",
            summary=f"macOS architecture is {arch!r}; Apple Silicon arm64 is required",
            details=details,
            fix="Run inside a native arm64 shell with arm64 CPython 3.15.3.",
        )
    return CheckResult(
        name="python",
        status="pass",
        summary=f"CPython {ver_str} ({arch}) at {sys.executable}",
        details=details,
    )


def check_uv_tool(uv_bin: str | None = None) -> CheckResult:
    resolved_bin = uv_bin or shutil.which("uv")
    if resolved_bin is None or not resolved_bin:
        return CheckResult(
            name="uv",
            status="fail",
            summary="`uv` executable not found on PATH",
            details={"uv_bin": None},
            fix="Install uv >= 0.14.0 and place it first on PATH (do not use old Homebrew uv).",
        )
    try:
        proc = subprocess.run(
            [resolved_bin, "--version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CheckResult(
            name="uv",
            status="fail",
            summary=f"failed to execute {resolved_bin!r}: {exc}",
            details={"uv_bin": resolved_bin},
            fix="Verify the `uv` binary is executable and matches the host architecture.",
        )
    raw = (proc.stdout or proc.stderr).strip()
    parsed = parse_uv_version(raw)
    details: dict[str, Any] = {
        "uv_bin": str(Path(resolved_bin).resolve()),
        "raw_version": raw,
        "parsed_version": list(parsed) if parsed is not None else None,
    }
    if proc.returncode != 0 or parsed is None:
        return CheckResult(
            name="uv",
            status="fail",
            summary=f"unrecognized `uv --version` output from {resolved_bin}: {raw!r}",
            details=details,
            fix="Install uv >= 0.14.0 and prepend its bin directory to PATH.",
        )
    if parsed < MIN_UV:
        ver_str = ".".join(str(x) for x in parsed)
        return CheckResult(
            name="uv",
            status="fail",
            summary=f"uv {ver_str} at {resolved_bin} is below required >= 0.14.0",
            details=details,
            fix=(
                "Install uv >= 0.14.0 and prepend its bin directory to PATH "
                "(do not use an older Homebrew uv on PATH)."
            ),
        )
    return CheckResult(
        name="uv",
        status="pass",
        summary=f"{raw} ({resolved_bin})",
        details=details,
    )


def check_cache_dir(
    *,
    name: str,
    env_var: str,
    env: Mapping[str, str],
    default_path: Path | None,
    recommended_rel: str,
    require_explicit: bool = False,
) -> CheckResult:
    raw = env.get(env_var, "").strip()
    if raw:
        target = Path(raw).expanduser()
        writable, detail, existed = _probe_dir_writable(target)
        details = {
            "env_var": env_var,
            "configured": raw,
            "resolved": str(target),
            "existed": existed,
            "writable": writable,
        }
        if not writable:
            return CheckResult(
                name=name,
                status="fail",
                summary=f"{env_var} is not writable ({detail})",
                details=details,
                fix=f'export {env_var}="$PWD/{recommended_rel}" && mkdir -p "${env_var}"',
            )
        return CheckResult(
            name=name,
            status="pass",
            summary=f"{env_var}={target} ({detail})",
            details=details,
        )

    if default_path is not None:
        writable, detail, existed = _probe_dir_writable(default_path)
        details = {
            "env_var": env_var,
            "configured": None,
            "default_path": str(default_path),
            "existed": existed,
            "writable": writable,
        }
        if not writable:
            return CheckResult(
                name=name,
                status="fail",
                summary=f"{env_var} unset and default cache is not writable ({detail})",
                details=details,
                fix=f'export {env_var}="$PWD/{recommended_rel}" && mkdir -p "${env_var}"',
            )
        if require_explicit:
            return CheckResult(
                name=name,
                status="warn",
                summary=(
                    f"{env_var} unset (falling back to {default_path}); "
                    "pin a local cache dir for reproducible test isolation"
                ),
                details=details,
                fix=f'export {env_var}="$PWD/{recommended_rel}" && mkdir -p "${env_var}"',
            )
        return CheckResult(
            name=name,
            status="pass",
            summary=f"{env_var} unset; default cache writable ({detail})",
            details=details,
        )

    return CheckResult(
        name=name,
        status="warn",
        summary=f"{env_var} unset; Wasmtime will use the ambient OS cache directory",
        details={"env_var": env_var, "configured": None},
        fix=f'export {env_var}="$PWD/{recommended_rel}" && mkdir -p "${env_var}"',
    )


def check_parru_and_native(
    *,
    repo_root: Path,
    mode: Literal["auto", "source", "wheel"],
    strict_version: bool,
) -> tuple[CheckResult, CheckResult, str | None, Path | None]:
    workspace_version = _read_workspace_version(repo_root)
    try:
        parru_mod = importlib.import_module("parru")
    except Exception as exc:
        loc_res = CheckResult(
            name="parru_package",
            status="fail",
            summary=f"cannot import `parru`: {exc}",
            details={"mode": mode, "workspace_version": workspace_version},
            fix=(
                "Activate the Parru environment or set "
                '`PYTHONPATH="$PWD/python/parru/src:$PWD/python/parru-duckdb-runtime/src:'
                '$PWD/python/datasette-agent-parru/src"` for a source checkout.'
            ),
        )
        nat_res = CheckResult(
            name="parru_native",
            status="fail",
            summary="skipped native module check because `parru` failed to import",
            details={},
            fix="Resolve the `parru` import error first.",
        )
        return loc_res, nat_res, None, None

    raw_file = getattr(parru_mod, "__file__", None)
    parru_ver = str(getattr(parru_mod, "__version__", "unknown"))
    if not isinstance(raw_file, str):
        loc_res = CheckResult(
            name="parru_package",
            status="fail",
            summary="`parru.__file__` is missing (namespace package shadowing?)",
            details={"version": parru_ver, "mode": mode},
            fix="Check PYTHONPATH and cwd so an empty `parru/` directory does not shadow the SDK.",
        )
        return (
            loc_res,
            CheckResult(
                name="parru_native",
                status="fail",
                summary="cannot verify `parru._native` when `parru.__file__` is missing",
                details={},
            ),
            parru_ver,
            None,
        )

    parru_path = Path(raw_file).resolve()
    origin = classify_parru_location(parru_path, repo_root)
    loc_details: dict[str, Any] = {
        "parru_file": str(parru_path),
        "parru_version": parru_ver,
        "origin": origin,
        "mode": mode,
        "workspace_version": workspace_version,
    }
    if mode == "source" and origin != "source":
        loc_res = CheckResult(
            name="parru_package",
            status="fail",
            summary=(
                f"expected source-checkout `parru` under {repo_root / 'python/parru/src/parru'}, "
                f"got {origin} ({parru_path})"
            ),
            details=loc_details,
            fix=(
                "Avoid mixing an installed wheel with a source test suite. "
                "Use an editable source install or set "
                '`PYTHONPATH="$PWD/python/parru/src:$PWD/python/parru-duckdb-runtime/src:'
                '$PWD/python/datasette-agent-parru/src"`.'
            ),
        )
    elif mode == "wheel" and origin != "wheel":
        loc_res = CheckResult(
            name="parru_package",
            status="fail",
            summary=(
                f"expected isolated wheel `parru` in site-packages, got {origin} ({parru_path})"
            ),
            details=loc_details,
            fix=(
                "Unset PYTHONPATH and run from an empty directory outside the checkout "
                "using the isolated wheel environment's Python executable."
            ),
        )
    elif origin == "source" and workspace_version is not None and parru_ver != workspace_version:
        loc_res = CheckResult(
            name="parru_package",
            status="fail",
            summary=(
                f"`parru.__version__` ({parru_ver}) differs from "
                f"pyproject.toml ({workspace_version})"
            ),
            details=loc_details,
            fix="Run `python -B tools/bump_version.py --check` to inspect version alignment.",
        )
    else:
        loc_res = CheckResult(
            name="parru_package",
            status="pass",
            summary=f"parru {parru_ver} [{origin}] at {parru_path}",
            details=loc_details,
        )

    # Check native PyO3 extension `parru._native`.
    try:
        native_mod = importlib.import_module("parru._native")
    except Exception as exc:
        nat_res = CheckResult(
            name="parru_native",
            status="fail",
            summary=f"cannot import `parru._native`: {exc}",
            details={"parru_version": parru_ver, "origin": origin},
            fix=(
                "Build/stage the matching `parru._native` extension "
                "(`bash tools/build_apple_silicon.sh ...` or `maturin develop --release`) "
                "and ensure `DUCKDB_LIB_DIR` points to DuckDB 2.0.1."
            ),
        )
        return loc_res, nat_res, parru_ver, parru_path

    native_file_raw = getattr(native_mod, "__file__", None)
    native_ver = str(getattr(native_mod, "__version__", "unknown"))
    native_path = Path(native_file_raw).resolve() if isinstance(native_file_raw, str) else None
    native_sha = sha256_file(native_path) if native_path and native_path.is_file() else None
    native_details: dict[str, Any] = {
        "native_file": str(native_path) if native_path else None,
        "native_version": native_ver,
        "native_sha256": native_sha,
        "parru_version": parru_ver,
    }
    if native_ver != parru_ver:
        status: Status = "fail" if strict_version else "warn"
        nat_res = CheckResult(
            name="parru_native",
            status=status,
            summary=(
                f"`parru._native` version ({native_ver}) differs from `parru` ({parru_ver}) "
                f"at {native_path}"
            ),
            details=native_details,
            fix=(
                "Rebuild or restage `parru._native` from the matching revision so "
                "`parru.__version__ == parru._native.__version__`."
            ),
        )
    else:
        sha_short = native_sha[:12] if native_sha is not None and native_sha else "n/a"
        nat_res = CheckResult(
            name="parru_native",
            status="pass",
            summary=f"parru._native {native_ver} at {native_path} (sha256={sha_short})",
            details=native_details,
        )
    return loc_res, nat_res, parru_ver, parru_path


def _installed_duckdb_runtime_dir() -> Path | None:
    spec = importlib.util.find_spec("parru_duckdb_runtime")
    if spec is None or not isinstance(spec.origin, str):
        return None
    return Path(spec.origin).resolve().parent


def check_duckdb_runtime(repo_root: Path, env: Mapping[str, str]) -> CheckResult:
    abi_path = (
        repo_root
        / "python"
        / "parru-duckdb-runtime"
        / "src"
        / "parru_duckdb_runtime"
        / "DUCKDB_ABI.json"
    )
    rt_dir = _installed_duckdb_runtime_dir()
    if not abi_path.is_file() and rt_dir is not None:
        abi_path = rt_dir / "DUCKDB_ABI.json"

    if not abi_path.is_file():
        return CheckResult(
            name="duckdb_runtime",
            status="fail",
            summary="cannot locate DUCKDB_ABI.json",
            details={},
            fix="Install `parru-duckdb-runtime` or run from a valid Parru checkout.",
        )

    abi = json.loads(abi_path.read_text(encoding="utf-8"))
    plat_key = "darwin_arm64" if sys.platform == "darwin" else "linux_x86_64"
    plat_info = abi.get("platforms", {}).get(plat_key)
    if not isinstance(plat_info, Mapping):
        return CheckResult(
            name="duckdb_runtime",
            status="fail",
            summary=f"unsupported platform key {plat_key!r} in {abi_path}",
            details={"abi_path": str(abi_path)},
        )
    expected_name = str(plat_info["library_filename"])
    expected_sha = str(plat_info["library_sha256"])
    duckdb_ver = str(abi.get("duckdb_version", "2.0.1"))

    # Check env overrides first (matching parru._duckdb_loader rules: absolute paths required).
    candidates: list[tuple[str, Path]] = []
    for var in ("PARRU_DUCKDB_LIB_DIR", "DUCKDB_LIB_DIR"):
        raw = env.get(var, "").strip()
        if not raw:
            continue
        p = Path(raw)
        if not p.is_absolute():
            return CheckResult(
                name="duckdb_runtime",
                status="fail",
                summary=f"{var} must be an absolute path, got relative path {raw!r}",
                details={"env_var": var, "value": raw},
                fix=f'Export an absolute path, e.g. `export {var}="$PWD/{raw}"`.',
            )
        candidates.append((var, p / expected_name))

    # Also check installed `parru_duckdb_runtime` package.
    if rt_dir is not None:
        candidates.append(("parru_duckdb_runtime", rt_dir / expected_name))

    for source_label, lib_path in candidates:
        if not lib_path.is_file():
            continue
        actual_sha = sha256_file(lib_path)
        details: dict[str, Any] = {
            "source": source_label,
            "path": str(lib_path.resolve()),
            "duckdb_version": duckdb_ver,
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
        }
        if actual_sha != expected_sha:
            return CheckResult(
                name="duckdb_runtime",
                status="fail",
                summary=(
                    f"DuckDB library SHA-256 mismatch at {lib_path} ({source_label}): "
                    f"expected {expected_sha[:12]}, got {actual_sha[:12]}"
                ),
                details=details,
                fix=(
                    f"Stage the pinned DuckDB {duckdb_ver} shared library matching "
                    f"{abi_path} ({plat_key})."
                ),
            )
        return CheckResult(
            name="duckdb_runtime",
            status="pass",
            summary=f"DuckDB {duckdb_ver} verified via {source_label} ({lib_path.resolve()})",
            details=details,
        )

    return CheckResult(
        name="duckdb_runtime",
        status="fail",
        summary=f"could not locate {expected_name} (DuckDB {duckdb_ver})",
        details={"checked": [f"{lbl}:{p}" for lbl, p in candidates]},
        fix=(
            f"Install the matching `parru-duckdb-runtime` wheel or set "
            f"`export DUCKDB_LIB_DIR=/absolute/path/to/duckdb-{duckdb_ver}`."
        ),
    )


def _locate_guest_dir(
    repo_root: Path,
    explicit_guest_dir: Path | None,
    parru_path: Path | None,
    env: Mapping[str, str],
) -> tuple[Path | None, str]:
    if explicit_guest_dir is not None:
        return explicit_guest_dir.resolve(), "cli:--guest-dir"
    env_guest = env.get("PARRU_GUEST_DIR", "").strip()
    if env_guest:
        return Path(env_guest).expanduser().resolve(), "env:PARRU_GUEST_DIR"
    if parru_path is not None:
        wheel_dir = parru_path.parent / "_guest"
        if wheel_dir.is_dir():
            return wheel_dir.resolve(), "wheel:parru/_guest"
    checkout_dir = repo_root / "target" / "wasm64-guest"
    if checkout_dir.is_dir():
        return checkout_dir.resolve(), "checkout:target/wasm64-guest"
    return None, "none"


def check_core_guests(
    *,
    repo_root: Path,
    explicit_guest_dir: Path | None,
    parru_path: Path | None,
    env: Mapping[str, str],
    require_dyn_cont: bool,
    digests_path: Path | None,
) -> tuple[CheckResult, Path | None]:
    guest_dir, source = _locate_guest_dir(repo_root, explicit_guest_dir, parru_path, env)
    if guest_dir is None or not guest_dir.is_dir():
        return (
            CheckResult(
                name="core_guests",
                status="fail",
                summary=f"core Wasm64 guest directory not found ({source})",
                details={"source": source, "guest_dir": str(guest_dir) if guest_dir else None},
                fix=(
                    "Stage core guests into `target/wasm64-guest/` or set "
                    "`export PARRU_GUEST_DIR=/path/to/guests`."
                ),
            ),
            None,
        )

    expected_pins: dict[str, str] = {}
    if digests_path is not None:
        try:
            raw_d = json.loads(digests_path.read_text(encoding="utf-8"))
            if not isinstance(raw_d, dict):
                raise ValueError("expected a JSON object")
        except (OSError, ValueError) as exc:
            return (
                CheckResult(
                    name="core_guests",
                    status="fail",
                    summary=f"cannot parse --digests file {digests_path}: {exc}",
                    details={"digests_path": str(digests_path)},
                ),
                None,
            )
        artifacts_map = raw_d.get("artifacts")
        if isinstance(artifacts_map, Mapping):
            for rel_key, entry in artifacts_map.items():
                if isinstance(entry, Mapping) and isinstance(entry.get("sha256"), str):
                    expected_pins[Path(str(rel_key)).name] = str(entry["sha256"])
        for key, fname in (
            ("main_guest", "parru-cpython-dyn.wasm"),
            ("main_guest_cont", "parru-cpython-dyn-cont.wasm"),
        ):
            mg = raw_d.get(key)
            if isinstance(mg, Mapping) and isinstance(mg.get("sha256"), str):
                expected_pins[fname] = str(mg["sha256"])

        # An empty or partial lock must never pass as a verified inventory.
        required = {name for name, required in CORE_GUEST_FILES if required}
        if require_dyn_cont:
            required.add("parru-cpython-dyn-cont.wasm")
        if "artifacts" not in raw_d and "main_guest" in raw_d:
            # Scientific catalogs pin the main dynamic guest separately.
            required = {name for name in required if "-dyn" in name}
        missing = sorted(required.difference(expected_pins))
        if missing:
            return (
                CheckResult(
                    name="core_guests",
                    status="fail",
                    summary=f"Missing SHA-256 pins for {', '.join(missing)}",
                    details={"digests_path": str(digests_path)},
                ),
                None,
            )

    found: dict[str, dict[str, Any]] = {}
    missing_req: list[str] = []
    missing_opt: list[str] = []
    mismatches: list[str] = []
    dyn_path: Path | None = None

    for fname, default_required in CORE_GUEST_FILES:
        is_req = default_required or (require_dyn_cont and fname == "parru-cpython-dyn-cont.wasm")
        fpath = guest_dir / fname
        if not fpath.is_file() or fpath.stat().st_size == 0:
            if is_req:
                missing_req.append(fname)
            else:
                missing_opt.append(fname)
            continue
        digest = sha256_file(fpath)
        size = fpath.stat().st_size
        rec: dict[str, Any] = {"path": str(fpath), "size_bytes": size, "sha256": digest}
        if fname in expected_pins:
            rec["expected_sha256"] = expected_pins[fname]
            if digest != expected_pins[fname]:
                mismatches.append(
                    f"{fname}: expected {expected_pins[fname][:12]}, got {digest[:12]}"
                )
        found[fname] = rec
        if fname == "parru-cpython-dyn.wasm":
            dyn_path = fpath

    details: dict[str, Any] = {
        "source": source,
        "guest_dir": str(guest_dir),
        "artifacts": found,
        "missing_required": missing_req,
        "missing_optional": missing_opt,
        "digest_mismatches": mismatches,
    }
    if missing_req:
        return (
            CheckResult(
                name="core_guests",
                status="fail",
                summary=f"missing required guest files in {guest_dir}: {', '.join(missing_req)}",
                details=details,
                fix=(
                    "Stage all core guest files (`parru-cpython-guest.wasm`, "
                    "`parru-cpython-dyn.wasm`, `parru-stdlib-3.15.3.zip`, and optionally "
                    "`parru-cpython-dyn-cont.wasm`) from a single matching build."
                ),
            ),
            dyn_path,
        )
    if mismatches:
        return (
            CheckResult(
                name="core_guests",
                status="fail",
                summary=(
                    f"core guest SHA-256 mismatch against {digests_path}: {'; '.join(mismatches)}"
                ),
                details=details,
                fix=(
                    "Restore matching guest binaries for the selected inventory; do not mix builds."
                ),
            ),
            dyn_path,
        )
    opt_note = f" (optional absent: {', '.join(missing_opt)})" if missing_opt else ""
    return (
        CheckResult(
            name="core_guests",
            status="pass",
            summary=(
                f"{len(found)} core guest artifacts verified in {guest_dir} [{source}]{opt_note}"
            ),
            details=details,
        ),
        dyn_path,
    )


def check_l4_component(
    *,
    repo_root: Path,
    l4_path: Path | None,
    required: bool,
) -> CheckResult:
    target = (
        l4_path
        if l4_path is not None
        else (repo_root / "target" / "wasm64-l4os" / "l4-os-component.wasm")
    )
    wasm_tools_bin = shutil.which("wasm-tools")
    wt_hint = (
        ""
        if wasm_tools_bin is not None and wasm_tools_bin
        else " (pass `--wasm-tools /path/to/wasm-tools` or add `wasm-tools` to PATH)"
    )
    try:
        st = os.lstat(target)
    except OSError:
        status: Status = "fail" if required else "warn"
        return CheckResult(
            name="l4_component",
            status=status,
            summary=f"L4 diagnostic component missing: {target}",
            details={"path": str(target), "wasm_tools": wasm_tools_bin, "required": required},
            fix=f"Build L4 cleanly with `python tools/build_l4os_component.py`{wt_hint}.",
        )
    if stat.S_ISLNK(st.st_mode):
        return CheckResult(
            name="l4_component",
            status="fail",
            summary=f"L4 diagnostic component must be a regular file, not a symlink: {target}",
            details={"path": str(target)},
            fix="Copy or rebuild `target/wasm64-l4os/l4-os-component.wasm` as a regular file.",
        )
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
        status = "fail" if required else "warn"
        return CheckResult(
            name="l4_component",
            status=status,
            summary=f"L4 diagnostic component is empty or not a regular file: {target}",
            details={"path": str(target), "wasm_tools": wasm_tools_bin, "required": required},
            fix=f"Build L4 cleanly with `python tools/build_l4os_component.py`{wt_hint}.",
        )
    resolved = target.resolve()
    digest = sha256_file(resolved)
    return CheckResult(
        name="l4_component",
        status="pass",
        summary=(
            f"L4 diagnostic component present ({st.st_size} B, sha256={digest[:12]}) at {resolved}"
        ),
        details={
            "path": str(resolved),
            "size_bytes": st.st_size,
            "sha256": digest,
            "wasm_tools": wasm_tools_bin,
        },
    )


def check_patched_wasmtime(repo_root: Path, *, required: bool) -> CheckResult:
    cargo_toml = repo_root / "target" / "wasmtime-cm64-src" / "Cargo.toml"
    if cargo_toml.is_file():
        return CheckResult(
            name="patched_wasmtime",
            status="pass",
            summary=f"patched Wasmtime tree present at {cargo_toml.parent}",
            details={"path": str(cargo_toml.parent)},
        )
    return CheckResult(
        name="patched_wasmtime",
        status="fail" if required else "warn",
        summary=f"patched Wasmtime tree not materialized at {cargo_toml.parent}",
        details={"path": str(cargo_toml.parent), "required": required},
        fix=(
            "Run `uv run --no-sync python -B tools/prepare_patched_wasmtime.py` "
            "before Cargo builds."
        ),
    )


def check_dylink_manifest_coherence(
    *,
    manifest_path: Path,
    side_root: Path | None,
    dyn_wasm_path: Path | None,
) -> CheckResult:
    resolved_manifest = manifest_path.resolve()
    if not resolved_manifest.is_file():
        return CheckResult(
            name="dylink_manifest",
            status="fail",
            summary=f"dylink manifest not found: {resolved_manifest}",
            details={"manifest": str(resolved_manifest)},
            fix="Point `--dylink-manifest` to a coherent `dylink-scientific-bundles.json`.",
        )
    try:
        raw = json.loads(resolved_manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return CheckResult(
            name="dylink_manifest",
            status="fail",
            summary=f"invalid JSON in {resolved_manifest}: {exc}",
            details={"manifest": str(resolved_manifest)},
        )

    base_dir = side_root.resolve() if side_root is not None else resolved_manifest.parent
    if side_root is None:
        mg = raw.get("main_guest")
        probe_raw = mg.get("path") if isinstance(mg, Mapping) else None
        if isinstance(probe_raw, str) and probe_raw.strip():
            probe_rel = Path(probe_raw)
            if not probe_rel.is_absolute() and not (base_dir / probe_rel).exists():
                for anc in resolved_manifest.parents:
                    if (anc / probe_rel).exists():
                        base_dir = anc
                        break

    errors: list[str] = []
    checked_blobs = 0
    mg = raw.get("main_guest")
    if isinstance(mg, Mapping) and isinstance(mg.get("sha256"), str) and dyn_wasm_path is not None:
        expected_main = str(mg["sha256"])
        actual_main = sha256_file(dyn_wasm_path)
        if actual_main != expected_main:
            errors.append(
                f"main_guest mismatch ({dyn_wasm_path.name}): "
                f"manifest expects {expected_main[:12]}, active dyn guest is {actual_main[:12]}"
            )

    variants = raw.get("variants")
    if not isinstance(variants, Mapping) or not variants:
        errors.append("manifest has no `variants` mapping")
    else:
        for vname, vmap in variants.items():
            if not isinstance(vmap, Mapping):
                errors.append(f"variant {vname!r} is not an object")
                continue
            for bname, entry in vmap.items():
                if not isinstance(entry, Mapping):
                    errors.append(f"bundle {vname}/{bname} is not an object")
                    continue
                wasm_rel = str(entry.get("wasm_path", ""))
                expected_sha = str(entry.get("wasm_sha256", ""))
                wasm_p = Path(wasm_rel) if Path(wasm_rel).is_absolute() else base_dir / wasm_rel
                if not wasm_p.is_file():
                    errors.append(f"{vname}/{bname}: missing wasm file {wasm_p}")
                else:
                    actual = sha256_file(wasm_p)
                    checked_blobs += 1
                    if actual != expected_sha:
                        errors.append(
                            f"{vname}/{bname}: wasm SHA-256 mismatch "
                            f"(expected {expected_sha[:12]}, got {actual[:12]} at {wasm_p})"
                        )
                sz = entry.get("site_zip")
                if isinstance(sz, Mapping):
                    sz_rel = str(sz.get("path", ""))
                    sz_expected = str(sz.get("sha256", ""))
                    sz_p = Path(sz_rel) if Path(sz_rel).is_absolute() else base_dir / sz_rel
                    if not sz_p.is_file():
                        errors.append(f"{vname}/{bname}: missing site_zip {sz_p}")
                    else:
                        sz_actual = sha256_file(sz_p)
                        checked_blobs += 1
                        if sz_actual != sz_expected:
                            errors.append(
                                f"{vname}/{bname}: site_zip SHA-256 mismatch "
                                f"(expected {sz_expected[:12]}, got {sz_actual[:12]} at {sz_p})"
                            )

    details: dict[str, Any] = {
        "manifest": str(resolved_manifest),
        "manifest_sha256": sha256_file(resolved_manifest),
        "anchor_dir": str(base_dir),
        "checked_blobs": checked_blobs,
        "errors": errors,
    }
    if errors:
        return CheckResult(
            name="dylink_manifest",
            status="fail",
            summary=f"dylink manifest coherence failed ({len(errors)} issue(s)): {errors[0]}",
            details=details,
            fix=(
                "Use a matched dynamic guest, manifest, and side-module set "
                "(never edit expected hashes to accept unverified files)."
            ),
        )
    return CheckResult(
        name="dylink_manifest",
        status="pass",
        summary=(
            f"dylink manifest coherent ({checked_blobs} verified blob(s)) at {resolved_manifest}"
        ),
        details=details,
    )


def run_preflight(
    *,
    repo_root: Path,
    mode: Literal["auto", "source", "wheel"] = "auto",
    uv_bin: str | None = None,
    guest_dir: Path | None = None,
    digests_path: Path | None = None,
    l4_path: Path | None = None,
    require_l4: bool | None = None,
    require_dyn_cont: bool = False,
    require_wasmtime: bool = False,
    strict_version: bool = False,
    dylink_manifest: Path | None = None,
    side_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    active_env = dict(os.environ) if env is None else dict(env)
    resolved_root = repo_root.resolve()

    results: list[CheckResult] = [
        check_python_runtime(),
        check_uv_tool(uv_bin),
        check_cache_dir(
            name="uv_cache",
            env_var="UV_CACHE_DIR",
            env=active_env,
            default_path=Path.home() / ".cache" / "uv",
            recommended_rel="target/alpha-test/uv-cache",
            require_explicit=(mode == "source"),
        ),
        check_cache_dir(
            name="wasmtime_cache",
            env_var="PARRU_WASMTIME_CACHE_DIR",
            env=active_env,
            default_path=None,
            recommended_rel="target/alpha-test/wasmtime-cache",
            require_explicit=False,
        ),
    ]

    loc_res, nat_res, _parru_ver, parru_path = check_parru_and_native(
        repo_root=resolved_root,
        mode=mode,
        strict_version=strict_version,
    )
    results.extend([loc_res, nat_res])
    results.append(check_duckdb_runtime(resolved_root, active_env))

    guest_res, dyn_wasm_path = check_core_guests(
        repo_root=resolved_root,
        explicit_guest_dir=guest_dir,
        parru_path=parru_path,
        env=active_env,
        require_dyn_cont=require_dyn_cont,
        digests_path=digests_path,
    )
    results.append(guest_res)

    effective_require_l4 = (mode == "source") if require_l4 is None else require_l4
    results.append(
        check_l4_component(
            repo_root=resolved_root,
            l4_path=l4_path,
            required=effective_require_l4,
        )
    )

    if mode != "wheel" or require_wasmtime:
        results.append(check_patched_wasmtime(resolved_root, required=require_wasmtime))

    if dylink_manifest is not None:
        results.append(
            check_dylink_manifest_coherence(
                manifest_path=dylink_manifest,
                side_root=side_root,
                dyn_wasm_path=dyn_wasm_path,
            )
        )

    ok = all(item.status != "fail" for item in results)
    return {
        "schema": "parru.dev-preflight.v1",
        "ok": ok,
        "mode": mode,
        "repo_root": str(resolved_root),
        "parru_no_daemon": active_env.get("PARRU_NO_DAEMON"),
        "checks": [asdict(item) for item in results],
    }


def _format_report(report: Mapping[str, Any]) -> str:
    lines: list[str] = [
        f"Parru environment preflight (mode={report['mode']}, ok={report['ok']})",
        f"  repo_root: {report['repo_root']}",
    ]
    for item in report["checks"]:
        tag = str(item["status"]).upper()
        lines.append(f"  [{tag:4}] {item['name']}: {item['summary']}")
        fix = item.get("fix")
        if fix and tag in {"FAIL", "WARN"}:
            lines.append(f"         Fix: {fix}")
    if report.get("parru_no_daemon") != "1":
        lines.append(
            "  [NOTE] PARRU_NO_DAEMON is not '1'; set `export PARRU_NO_DAEMON=1` "
            "for direct in-process test runs."
        )
    return "\n".join(lines)


def _opt_path(value: object) -> Path | None:
    if value is None:
        return None
    if isinstance(value, Path):
        return value
    return Path(str(value))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Parru repository checkout root (default: parent of tools/).",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "source", "wheel"),
        default="auto",
        help="Expected Parru environment mode: source checkout, isolated wheel, or auto.",
    )
    parser.add_argument("--uv", dest="uv_bin", default=None, help="Explicit path to uv binary.")
    parser.add_argument(
        "--candidate-root",
        type=Path,
        default=None,
        help=(
            "Optional matched candidate stage root providing target/wasm64-guest/ and "
            "guest/cpython/provenance/dylink-scientific-bundles.json."
        ),
    )
    parser.add_argument(
        "--guest-dir",
        type=Path,
        default=None,
        help="Explicit directory containing core Wasm64 guest artifacts.",
    )
    parser.add_argument(
        "--digests",
        type=Path,
        default=None,
        help="Optional guest-digests.json or dylink manifest to pin core guest SHA-256 digests.",
    )
    parser.add_argument(
        "--l4-path",
        type=Path,
        default=None,
        help="Explicit path to l4-os-component.wasm.",
    )
    parser.add_argument(
        "--require-l4",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Require l4-os-component.wasm (defaults to true in --mode source, false otherwise).",
    )
    parser.add_argument(
        "--require-dyn-cont",
        action="store_true",
        help="Require parru-cpython-dyn-cont.wasm in addition to sealed, dynamic, and stdlib.",
    )
    parser.add_argument(
        "--require-wasmtime",
        action="store_true",
        help="Fail if target/wasmtime-cm64-src has not been materialized yet.",
    )
    parser.add_argument(
        "--strict-version",
        action="store_true",
        help="Fail (instead of warn) if parru._native.__version__ != parru.__version__.",
    )
    parser.add_argument(
        "--dylink-manifest",
        type=Path,
        default=None,
        help="Optional dylink-scientific-bundles.json to verify blob and main_guest coherence.",
    )
    parser.add_argument(
        "--side-root",
        type=Path,
        default=None,
        help="Optional root directory containing dylink side modules when separate from manifest.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of human-readable text.",
    )
    args = parser.parse_args(argv)

    cand_root = _opt_path(args.candidate_root)
    guest_dir = _opt_path(args.guest_dir)
    dylink_manifest = _opt_path(args.dylink_manifest)
    side_root = _opt_path(args.side_root)
    if cand_root is not None:
        cand = cand_root.resolve()
        if guest_dir is None:
            guest_dir = cand / "target" / "wasm64-guest"
        if dylink_manifest is None:
            cand_manifest = (
                cand / "guest" / "cpython" / "provenance" / "dylink-scientific-bundles.json"
            )
            if cand_manifest.is_file():
                dylink_manifest = cand_manifest
        if side_root is None:
            side_root = cand

    report = run_preflight(
        repo_root=args.repo_root,
        mode=args.mode,
        uv_bin=args.uv_bin,
        guest_dir=guest_dir,
        digests_path=args.digests,
        l4_path=args.l4_path,
        require_l4=args.require_l4,
        require_dyn_cont=args.require_dyn_cont,
        require_wasmtime=args.require_wasmtime,
        strict_version=args.strict_version,
        dylink_manifest=dylink_manifest,
        side_root=side_root,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
