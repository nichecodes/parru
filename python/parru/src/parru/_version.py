"""Single source of truth for Parru package version and pinned CDN release tag.

Dependency-free pure Python 3.15.3 module (zero third-party or native imports).
"""

__version__: str = "0.1.0a1"
DEFAULT_CDN_RELEASE_TAG: str = "v0.0.3-py3.15.3"

__all__ = [
    "DEFAULT_CDN_RELEASE_TAG",
    "__version__",
]
