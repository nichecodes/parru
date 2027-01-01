"""Tests enforcing minimum Python 3.15.3 across host, PyO3 native extension, and MCP."""

import json
import os
import sys
from pathlib import Path

import pytest
from fastmcp import Client

import parru
from parru import (
    MIN_PYTHON_VERSION,
    check_min_python_version,
    create_mcp_server,
    load_native_extension_from_path,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
NATIVE_EXT_CANDIDATES: tuple[Path, ...] = (
    REPO_ROOT / "python" / "parru" / "src" / "parru" / "_native.abi3.so",
    REPO_ROOT / "target" / "release" / "libparru_py.so",
    REPO_ROOT / "target" / "debug" / "libparru_py.so",
)


def test_active_interpreter_meets_minimum_python_3_15_3() -> None:
    assert MIN_PYTHON_VERSION == (3, 15, 3)
    assert tuple(sys.version_info[:3]) >= (3, 15, 3)
    if tuple(sys.version_info[:3]) == (3, 15, 3):
        assert sys.version_info.releaselevel == "final"
    check_min_python_version()


@pytest.mark.parametrize(
    ("version", "releaselevel"),
    [
        ((3, 15, 2), "final"),
        ((3, 14, 11), "final"),
        ((3, 15, 3), "candidate"),
    ],
)
def test_check_min_python_version_rejects_older_or_prerelease(
    version: tuple[int, int, int],
    releaselevel: str,
) -> None:
    with pytest.raises(RuntimeError, match=r"requires Python >= 3\.15\.3"):
        check_min_python_version(version, releaselevel=releaselevel)


@pytest.mark.parametrize(
    ("version", "releaselevel"),
    [
        ((3, 15, 3), "final"),
        ((3, 15, 4), "final"),
        ((3, 16, 0), "alpha"),
    ],
)
def test_check_min_python_version_accepts_3_15_3_and_newer(
    version: tuple[int, int, int],
    releaselevel: str,
) -> None:
    check_min_python_version(version, releaselevel=releaselevel)


@pytest.mark.requires_native
def test_native_extension_exposes_min_python_version() -> None:
    ext_path = next((p for p in NATIVE_EXT_CANDIDATES if p.is_file()), None)
    if ext_path is None:
        if os.environ.get("PARRU_REQUIRE_LIVE_WASM") == "1":
            pytest.fail(
                f"PARRU_REQUIRE_LIVE_WASM=1: native extension not built in {NATIVE_EXT_CANDIDATES}"
            )
        pytest.skip(f"native extension not built in {NATIVE_EXT_CANDIDATES}")
    native = load_native_extension_from_path(ext_path)
    assert native.MIN_PYTHON_VERSION == (3, 15, 3)
    assert parru.MIN_PYTHON_VERSION == (3, 15, 3)


async def test_capabilities_reports_min_python_version() -> None:
    server = create_mcp_server(no_daemon=True)
    async with Client(server) as client:
        caps_res = await client.read_resource("parru://capabilities")
        caps = json.loads(caps_res[0].text)
        assert caps["min_python_version"] == "3.15.3"


def test_cli_reports_sdk_version_without_a_guest(capsys: pytest.CaptureFixture[str]) -> None:
    from parru.__main__ import main

    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out == f"parru {parru.__version__}\n"
