"""Track the exact Clang inputs and object list used to link each CPython guest."""

import concurrent.futures
import functools
import hashlib
import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from clang_toolchain import find_clang

_INDEX = "objects.json"


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _dependencies(path: Path) -> list[str]:
    # -MT object gives a fixed target, even when the worktree path has spaces.
    rule = path.read_text().replace("\\\n", " ")
    if not rule.startswith("object:"):
        raise ValueError(f"invalid Clang dependency file: {path}")
    return sorted(set(shlex.split(rule.removeprefix("object:").replace("$$", "$"))))


def _configuration(clang: str, flags: list[str]) -> dict[str, object]:
    return {
        "compiler": str(Path(clang).resolve()),
        "compiler_sha256": _sha256(Path(clang)),
        "version": subprocess.check_output([clang, "--version"], text=True),
        "flags": flags,
        "plugins": {
            flag: _sha256(Path(flag.split("=", 1)[1]))
            for flag in flags
            if flag.startswith("-fpass-plugin=")
        },
        "environment": {
            name: os.getenv(name)
            for name in (
                "CPATH",
                "C_INCLUDE_PATH",
                "SOURCE_DATE_EPOCH",
                "PARRU_PASS_EH_ONLY",
            )
        },
    }


def compile_objects(
    root: Path, directory: Path, clang: str, flags: list[str], sources: list[Path], workers: int
) -> list[Path]:
    """Recheck the compiler, flags, inputs and output bytes before any reuse."""
    index = directory / _INDEX
    config = _configuration(clang, flags)
    previous = json.loads(index.read_bytes()) if index.is_file() else {}
    old = previous.get("objects", {}) if previous.get("config") == config else {}
    digest = functools.cache(_sha256)
    env = os.environ.copy()
    # Stabilize CPython's __DATE__ and __TIME__ on a clean rebuild.
    env.setdefault("SOURCE_DATE_EPOCH", "0")

    with tempfile.TemporaryDirectory(dir=directory) as temp:
        stage = Path(temp)

        def compile_one(src: Path) -> tuple[str, dict[str, Any]]:
            rel = src.relative_to(root).as_posix()
            key = hashlib.sha256(rel.encode()).hexdigest()[:12]
            name = f"{key}_{src.stem}.o"
            obj = directory / name
            cached = old.get(name)
            if (
                cached
                and cached["source"] == rel
                and cached["inputs"]
                and obj.is_file()
                and cached["sha256"] == digest(obj)
                and all(
                    Path(p).is_file() and digest(Path(p)) == h for p, h in cached["inputs"].items()
                )
            ):
                return name, cached

            dep = stage / (name + ".d")
            staged = stage / name
            result = subprocess.run(
                [
                    clang,
                    *flags,
                    "-MD",
                    "-MF",
                    str(dep),
                    "-MT",
                    "object",
                    "-c",
                    str(src),
                    "-o",
                    str(staged),
                ],
                env=env,
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode:
                raise RuntimeError(f"failed to compile {rel}: {result.stderr[:1200]}")
            deps = _dependencies(dep)
            if str(src) not in deps:
                raise ValueError(f"Clang did not record source dependency: {rel}")
            return name, {
                "source": rel,
                "sha256": digest(staged),
                "inputs": {p: digest(Path(p)) for p in deps},
            }

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            objects = dict(pool.map(compile_one, sources))
        if not objects or len(objects) != len(sources):
            raise RuntimeError("empty or colliding CPython object names")
        # Publish after the entire compile succeeds. A stale object outside the
        # recorded inventory can never be picked up by a later glob.
        (stage / _INDEX).write_text(json.dumps({"config": config, "objects": objects}))
        for name in objects:
            if (stage / name).is_file():
                os.replace(stage / name, directory / name)
        os.replace(stage / _INDEX, index)
    return [directory / name for name in objects]


def verified_objects(directory: Path) -> list[Path]:
    """Use the completed build's inventory for both scientific and dynamic links."""
    receipt = json.loads((directory / _INDEX).read_bytes())
    config = receipt["config"]
    if _configuration(find_clang(), config["flags"]) != config:
        raise RuntimeError(f"compiler inputs changed, rebuild CPython objects in {directory}")
    digest = functools.cache(_sha256)
    objects: list[Path] = []
    for name, record in receipt["objects"].items():
        obj = directory / name
        if (
            obj.name != name
            or obj.suffix != ".o"
            or not obj.is_file()
            or record["sha256"] != digest(obj)
            or not record["inputs"]
            or any(
                not Path(p).is_file() or digest(Path(p)) != h for p, h in record["inputs"].items()
            )
        ):
            raise RuntimeError(f"stale CPython object or input: {obj}")
        objects.append(obj)
    if not objects:
        raise RuntimeError(f"no CPython objects in {directory}")
    return objects
