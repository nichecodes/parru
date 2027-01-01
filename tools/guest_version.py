"""Read the synchronized workspace version without importing the native SDK."""

import tomllib
from pathlib import Path

with (Path(__file__).resolve().parents[1] / "pyproject.toml").open("rb") as manifest:
    version = tomllib.load(manifest)["project"]["version"]
if not isinstance(version, str):
    raise ValueError("Expected a string for project.version")
PARRU_RELEASE = version

PARRU_RELEASE_FLAG = f'-DPARRU_RELEASE="{PARRU_RELEASE}"'
