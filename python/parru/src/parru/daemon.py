"""Host-side Python 3.15.3 client for the local ``parrud`` PQC QUIC warm-pool daemon.

Connects strictly over dual-stack loopback PQC QUIC (``h3`` primary + isolated
experimental ``moqt``) backed by the Rust/PyO3 ``_native.PyParrudClient``:
- Mandatory hybrid PQ KEX (``X25519MLKEM768`` / ``SECP384R1MLKEM1024``) and
  ephemeral ``ML-DSA-65`` / ``ML-DSA-87`` mTLS via ``aws_lc_rs``
- Strictly non-secret ``0600`` ``daemon.json`` discovery pinning ``server_cert_sha256``
- Zero private keys on APFS/ext4 disk (macOS RAM-disk ``file-lease ^0.2.1`` mode ``0400``
  or Linux in-memory ephemeral key provider / inherited pipe FD)
- Zero UDS daemon RPC sockets, zero host ``exec()``/``eval()``, scrubbed spawn env.
"""

import base64
import contextlib
import errno
import ipaddress
import json
import os
import select
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal, Self
lazy from collections.abc import Sequence

MAX_FRAME_BYTES = 6 * 1024 * 1024
MAX_BATCH_RAW_BYTES = 2 * 1024 * 1024
MAX_DISCOVERY_BYTES = 64 * 1024
MAX_IDENTITY_ENVELOPE_BYTES = 1 * 1024 * 1024
MIN_INHERITED_KEY_FD = 3
DEFAULT_IDLE_TIMEOUT_SECS = 600
PARRU_NO_DAEMON_ENV = "PARRU_NO_DAEMON"
PARRU_RUNTIME_DIR_ENV = "PARRU_RUNTIME_DIR"
PARRU_LINUX_INMEM_KEY_FD_ENV = "PARRU_LINUX_INMEM_KEY_FD"

_ALLOWED_DISCOVERY_KEYS = frozenset(
    {
        "version",
        "pid",
        "instance_id",
        "started_at_unix_ms",
        "build_id",
        "addr",
        "v6_addr",
        "port",
        "v6_port",
        "server_cert_sha256",
        "client_key_lease_path",
        "alpn",
        "pqc_kex_groups",
        "pqc_sig_alg",
    }
)

_FORBIDDEN_DISCOVERY_MARKERS = (
    "private key",
    "-----begin",
    "auth_token",
    "bearer_token",
    "private_key",
    "client_key_pkcs8",
)

_ALLOWED_PQC_SIG_ALGS = frozenset({"ml_dsa_65", "ml_dsa_87"})


class ParrudError(RuntimeError):
    """Raised when communicating with or authenticating to ``parrud`` fails."""


def _load_native_daemon_classes() -> tuple[Any, Any, type[BaseException]]:
    from parru.session import load_native_module

    native = load_native_module()
    if native is None:
        raise ParrudError("parru._native extension is required for PQC QUIC parrud communication")
    client_cls = getattr(native, "PyParrudClient", None)
    embedded_cls = getattr(native, "PyEmbeddedParrud", None)
    err_cls = getattr(native, "ParrudClientError", RuntimeError)
    if client_cls is None or embedded_cls is None:
        raise ParrudError(
            "parru._native does not export PyParrudClient/PyEmbeddedParrud; "
            "rebuild parru-py for Gate 2C"
        )
    return client_cls, embedded_cls, err_cls


def _reap_process(proc: subprocess.Popen[bytes], *, grace_secs: float = 2.0) -> None:
    """Terminate, kill if needed, reap, and close pipes for a spawned ``parrud`` child."""
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=grace_secs)
            except subprocess.TimeoutExpired:
                proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=grace_secs)
        else:
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=grace_secs)
    except OSError:
        pass
    finally:
        if proc.stderr is not None:
            with contextlib.suppress(OSError):
                proc.stderr.close()


def parse_no_daemon_env(env: dict[str, str] | None = None) -> bool | None:
    """Parse ``PARRU_NO_DAEMON`` strictly: ``"1"`` -> True, ``"0"`` -> False, unset -> None."""
    source = os.environ if env is None else env
    raw = source.get(PARRU_NO_DAEMON_ENV)
    if raw is None or raw == "":
        return None
    val = raw.strip()
    if val == "1":
        return True
    if val == "0":
        return False
    raise ValueError(f"invalid {PARRU_NO_DAEMON_ENV}={raw!r}; expected '0' or '1' (or unset)")


def default_runtime_dir() -> Path:
    """Resolve the default ``parrud`` runtime directory (macOS primary; Linux opt-in)."""
    override = os.environ.get(PARRU_RUNTIME_DIR_ENV, "").strip()
    if override:
        p = Path(override)
        if not p.is_absolute():
            raise ParrudError(f"{PARRU_RUNTIME_DIR_ENV} must be an absolute path: {override!r}")
        return p
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "parru"
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg:
        return Path(xdg) / "parru"
    return Path.home() / ".cache" / "parru"


def daemon_auto_spawn_enabled(env: dict[str, str] | None = None) -> bool:
    """Return True when CLI/MCP should auto-spawn ``parrud`` by default."""
    explicit = parse_no_daemon_env(env)
    if explicit is not None:
        return not explicit
    # Apple Silicon macOS is the primary daemon target; Linux CLI/MCP defaults to in-process.
    return sys.platform == "darwin"


@dataclass(frozen=True, slots=True)
class ParrudConfig:
    """Startup and connection settings for PQC QUIC ``parrud``."""

    runtime_dir: Path | None = None
    daemon_json: Path | None = None
    cpython_wasm: Path | None = None
    cpython_dyn_wasm: Path | None = None
    dylink_manifest: Path | None = None
    env_toml: Path | None = None
    cdn_index: str | None = None
    cdn_cache_dir: Path | None = None
    supply_bundles: tuple[str, ...] | None = None
    cdn_offline: bool = False
    cdn_allow_http: bool = False
    scientific_wasm: Path | None = None
    scientific_simd128_wasm: Path | None = None
    scientific_site_zip: Path | None = None
    allow_scientific_v128: bool = False
    stdlib_zip: Path | None = None
    composed_wasm: Path | None = None
    idle_timeout_secs: int = DEFAULT_IDLE_TIMEOUT_SECS
    bind_v6: bool = True
    ml_dsa_level: Literal[65, 87] = 65
    binary_path: Path | None = None

    def resolved_runtime_dir(self) -> Path:
        if self.runtime_dir is not None:
            return Path(self.runtime_dir)
        if self.daemon_json is not None:
            return Path(self.daemon_json).parent
        return default_runtime_dir()

    def resolved_daemon_json(self) -> Path:
        if self.daemon_json is not None:
            return Path(self.daemon_json)
        return self.resolved_runtime_dir() / "daemon.json"


def _find_parrud_binary(explicit: Path | None) -> Path:
    from parru._artifacts import ArtifactResolutionError, resolve_parrud_binary

    try:
        return resolve_parrud_binary(explicit)
    except ArtifactResolutionError as exc:
        raise ParrudError(str(exc)) from None


def _resolve_daemon_config(config: ParrudConfig) -> ParrudConfig:
    """Resolve immutable daemon startup config with wheel `_guest/` defaults.

    Preserves Rust CDN ownership whenever `cdn_index` or `env_toml` is configured
    (explicitly or via opt-in `PARRU_CDN_*` env vars), never prefilling
    `cpython_dyn_wasm` or `stdlib_zip` in CDN mode.
    """
    from parru._artifacts import (
        ArtifactKind,
        ArtifactResolutionError,
        resolve_artifact,
        resolve_cdn_config,
        resolve_dylink_manifest,
    )

    try:
        resolved_cpython = (
            None
            if config.cpython_wasm is None
            else resolve_artifact(ArtifactKind.SEALED, explicit=config.cpython_wasm, required=True)
        )
        resolved_dyn = (
            None
            if config.cpython_dyn_wasm is None
            else resolve_artifact(ArtifactKind.DYN, explicit=config.cpython_dyn_wasm, required=True)
        )
        resolved_stdlib = (
            None
            if config.stdlib_zip is None
            else resolve_artifact(ArtifactKind.STDLIB, explicit=config.stdlib_zip, required=True)
        )
        resolved_manifest = (
            None
            if config.dylink_manifest is None
            else resolve_dylink_manifest(explicit=config.dylink_manifest)
        )

        cdn_index = config.cdn_index
        cdn_cache_dir = config.cdn_cache_dir
        cdn_offline = config.cdn_offline
        cdn_allow_http = config.cdn_allow_http
        if cdn_index is None and config.env_toml is None:
            env_cdn = resolve_cdn_config()
            if env_cdn is not None:
                cdn_index = env_cdn.index
                if cdn_cache_dir is None:
                    cdn_cache_dir = env_cdn.cache_dir
                cdn_offline = bool(cdn_offline or env_cdn.offline)
                cdn_allow_http = bool(cdn_allow_http or env_cdn.allow_http)

        # In Rust-managed CDN mode, leave unspecified guest fields as None so Rust's
        # ArtifactRegistry::fetch_core() & materialize_dylink_catalog() own them.
        if cdn_index is not None or config.env_toml is not None:
            return replace(
                config,
                cpython_wasm=None if resolved_cpython is None else resolved_cpython.path,
                cpython_dyn_wasm=None if resolved_dyn is None else resolved_dyn.path,
                dylink_manifest=resolved_manifest,
                stdlib_zip=None if resolved_stdlib is None else resolved_stdlib.path,
                cdn_index=cdn_index,
                cdn_cache_dir=cdn_cache_dir,
                cdn_offline=cdn_offline,
                cdn_allow_http=cdn_allow_http,
            )

        if resolved_cpython is None and resolved_dyn is None:
            resolved_cpython = resolve_artifact(ArtifactKind.SEALED, required=False)
            resolved_dyn = resolve_artifact(ArtifactKind.DYN, required=False)
        if resolved_stdlib is None:
            resolved_stdlib = resolve_artifact(ArtifactKind.STDLIB, required=False)

        return replace(
            config,
            cpython_wasm=None if resolved_cpython is None else resolved_cpython.path,
            cpython_dyn_wasm=None if resolved_dyn is None else resolved_dyn.path,
            dylink_manifest=resolved_manifest,
            stdlib_zip=None if resolved_stdlib is None else resolved_stdlib.path,
        )
    except ArtifactResolutionError as exc:
        raise ParrudError(str(exc)) from None


def _check_stat_owner_only(
    st: os.stat_result,
    path: Path,
    label: str,
    *,
    allowed_modes: tuple[int, ...] | None = None,
    require_regular_file: bool = False,
    require_directory: bool = False,
) -> os.stat_result:
    if stat.S_ISLNK(st.st_mode):
        raise ParrudError(f"refusing symlinked {label}: {path}")
    if require_regular_file and not stat.S_ISREG(st.st_mode):
        raise ParrudError(f"refusing non-regular {label}: {path}")
    if require_directory and not stat.S_ISDIR(st.st_mode):
        raise ParrudError(f"refusing non-directory {label}: {path}")
    if st.st_uid != os.getuid():
        raise ParrudError(f"{label} uid mismatch: {st.st_uid} != {os.getuid()}")
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) != 0:
        raise ParrudError(
            f"insecure permissions on {label} ({oct(mode)}); expected owner-only permissions"
        )
    if allowed_modes is not None and mode not in allowed_modes:
        expected = "/".join(oct(m) for m in allowed_modes)
        raise ParrudError(f"unexpected permissions on {label} ({oct(mode)}); expected {expected}")
    return st


def _verify_owner_only_mode(
    path: Path,
    label: str,
    *,
    allowed_modes: tuple[int, ...] | None = None,
    require_regular_file: bool = False,
) -> os.stat_result:
    st = os.lstat(path)
    return _check_stat_owner_only(
        st,
        path,
        label,
        allowed_modes=allowed_modes,
        require_regular_file=require_regular_file,
    )


def _ensure_private_dir_0700(path: Path, label: str) -> None:
    """Create ``path`` with ``0700`` if absent, or fail closed if pre-existing dir is insecure."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        os.mkdir(path, 0o700)
        os.chmod(path, 0o700)
        return
    except FileExistsError:
        pass
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, os.O_RDONLY | o_dir | o_nofollow)
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise ParrudError(f"refusing symlinked or non-directory {label}: {path}") from None
        raise ParrudError(f"failed to open {label} {path}: {exc}") from None
    try:
        st = os.fstat(fd)
        _check_stat_owner_only(
            st,
            path,
            label,
            allowed_modes=(0o700,),
            require_directory=True,
        )
    finally:
        os.close(fd)


def _open_read_regular_nofollow(
    path: Path,
    label: str,
    *,
    allowed_modes: tuple[int, ...],
    max_bytes: int,
) -> bytes:
    """Atomically open with ``O_RDONLY | O_NOFOLLOW``, verify ``fstat``, and read bounded bytes."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, os.O_RDONLY | o_nofollow)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ParrudError(f"refusing symlinked {label}: {path}") from None
        raise ParrudError(f"failed to open {label} {path}: {exc}") from None
    try:
        st = os.fstat(fd)
        _check_stat_owner_only(
            st,
            path,
            label,
            allowed_modes=allowed_modes,
            require_regular_file=True,
        )
        if st.st_size > max_bytes:
            raise ParrudError(f"{label} exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            total += len(part)
            if total > max_bytes:
                raise ParrudError(f"{label} exceeds {max_bytes} byte limit")
            chunks.append(part)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _validate_loopback_socket_addr(addr: str, field: str) -> None:
    host_port = addr.strip()
    if host_port.startswith("["):
        end = host_port.find("]")
        if end < 0:
            raise ParrudError(f"invalid IPv6 {field}: {addr!r}")
        host = host_port[1:end]
    else:
        host = host_port.rsplit(":", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ParrudError(f"invalid IP address in {field}: {addr!r}") from None
    if not ip.is_loopback:
        raise ParrudError(f"refusing non-loopback daemon address in {field}: {addr!r}")


def _validate_hex64(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ParrudError(f"daemon.json {field} must be a 64-char hex digest")
    try:
        bytes.fromhex(value)
    except ValueError:
        raise ParrudError(f"daemon.json {field} is not valid hex") from None
    return value


def _validate_port(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 65535):
        raise ParrudError(f"daemon.json {field} must be a valid TCP/UDP port (1..65535)")
    return value


def _read_daemon_discovery(path: Path) -> dict[str, Any]:
    """Validate and parse strictly non-secret ``0600`` ``daemon.json`` (TOCTOU-safe ``fstat``)."""
    raw_bytes = _open_read_regular_nofollow(
        path,
        "daemon discovery",
        allowed_modes=(0o600,),
        max_bytes=MAX_DISCOVERY_BYTES,
    )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ParrudError(f"invalid UTF-8 in daemon.json: {exc}") from None
    lowered = raw_text.lower()
    for marker in _FORBIDDEN_DISCOVERY_MARKERS:
        if marker in lowered:
            raise ParrudError(f"refusing daemon.json containing forbidden secret marker {marker!r}")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ParrudError(f"invalid daemon.json: {exc}") from None
    if not isinstance(data, dict):
        raise ParrudError("daemon.json must be a JSON object")

    unknown = sorted(set(data) - _ALLOWED_DISCOVERY_KEYS)
    if unknown:
        raise ParrudError(f"refusing daemon.json with unknown/secret keys: {unknown}")

    if data.get("version") != 1:
        raise ParrudError(f"unsupported daemon.json schema version: {data.get('version')!r}")
    pid = data.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ParrudError("daemon.json pid must be a positive integer")
    instance_id = data.get("instance_id")
    if not isinstance(instance_id, str) or not instance_id:
        raise ParrudError("daemon.json instance_id must be a non-empty string")
    started = data.get("started_at_unix_ms")
    if isinstance(started, bool) or not isinstance(started, int) or started < 0:
        raise ParrudError("daemon.json started_at_unix_ms must be a non-negative integer")
    _validate_hex64(data.get("build_id"), "build_id")

    addr = data.get("addr")
    if not isinstance(addr, str) or not addr:
        raise ParrudError("daemon.json missing loopback addr")
    _validate_loopback_socket_addr(addr, "addr")
    _validate_port(data.get("port"), "port")

    v6_addr = data.get("v6_addr")
    if v6_addr is not None:
        if not isinstance(v6_addr, str) or not v6_addr:
            raise ParrudError("daemon.json v6_addr must be a non-empty string")
        _validate_loopback_socket_addr(v6_addr, "v6_addr")
    v6_port = data.get("v6_port")
    if v6_port is not None:
        _validate_port(v6_port, "v6_port")

    _validate_hex64(data.get("server_cert_sha256"), "server_cert_sha256")

    alpn = data.get("alpn")
    if not isinstance(alpn, list) or not alpn or not all(isinstance(x, str) for x in alpn):
        raise ParrudError("daemon.json alpn must be a non-empty list of strings")
    kex = data.get("pqc_kex_groups")
    if not isinstance(kex, list) or not kex or not all(isinstance(x, str) for x in kex):
        raise ParrudError("daemon.json pqc_kex_groups must be a non-empty list of strings")
    sig_alg = data.get("pqc_sig_alg")
    if not isinstance(sig_alg, str) or sig_alg not in _ALLOWED_PQC_SIG_ALGS:
        allowed = sorted(_ALLOWED_PQC_SIG_ALGS)
        raise ParrudError(f"daemon.json pqc_sig_alg must be one of {allowed}, got {sig_alg!r}")

    lease_path = data.get("client_key_lease_path")
    if lease_path is not None:
        if not isinstance(lease_path, str) or not lease_path:
            raise ParrudError("daemon.json client_key_lease_path must be a non-empty string")
        # macOS file-lease finalizes leased payloads as 0400 (read-only owner-only).
        o_nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            lease_fd = os.open(Path(lease_path), os.O_RDONLY | o_nofollow)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ParrudError(f"refusing symlinked client key lease: {lease_path}") from None
            raise ParrudError(f"failed to open client key lease {lease_path}: {exc}") from None
        try:
            _check_stat_owner_only(
                os.fstat(lease_fd),
                Path(lease_path),
                "client key lease",
                allowed_modes=(0o400, 0o600),
                require_regular_file=True,
            )
        finally:
            os.close(lease_fd)
    return data


def _build_scrubbed_daemon_env(
    *,
    runtime_dir: Path,
    parrud_bin: Path,
    linux_inmem_key_fd: int | None = None,
    base_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a strictly allowlisted child environment matching Rust ``build_scrubbed_spawn_env``.

    Strips ALL ``SECRETSPEC_*``, API keys, temp lease paths, and dynamic loader injection
    variables (``LD_PRELOAD``, ``LD_LIBRARY_PATH``, ``DYLD_*``). Sets fixed ``PATH``,
    ``LANG=C``, ``LC_ALL=C``, private ``TMPDIR=<runtime_dir>/tmp``, absolute ``HOME`` only,
    macOS-only ``SECRETSPEC_BIN``, and Linux-only ``PARRU_LINUX_INMEM_KEY_FD`` (``>= 3``).
    """
    source = os.environ if base_env is None else base_env
    private_tmp = runtime_dir / "tmp"
    clean: dict[str, str] = {
        "PATH": "/usr/bin:/bin",
        "TMPDIR": str(private_tmp),
        "LANG": "C",
        "LC_ALL": "C",
        PARRU_RUNTIME_DIR_ENV: str(runtime_dir),
    }
    raw_home = source.get("HOME", "").strip()
    if raw_home and Path(raw_home).is_absolute():
        clean["HOME"] = raw_home
    if sys.platform == "darwin":
        clean["SECRETSPEC_BIN"] = str(parrud_bin)
    elif linux_inmem_key_fd is not None:
        if linux_inmem_key_fd < MIN_INHERITED_KEY_FD:
            raise ParrudError(
                f"{PARRU_LINUX_INMEM_KEY_FD_ENV} must be >= {MIN_INHERITED_KEY_FD}, "
                f"got {linux_inmem_key_fd}"
            )
        clean[PARRU_LINUX_INMEM_KEY_FD_ENV] = str(linux_inmem_key_fd)
    return clean


def _read_framed_identity_from_pipe(read_fd: int, *, timeout_secs: float) -> bytes:
    """Read 4-byte BE length + serialized ``ClientIdentityEnvelope`` (<= 1 MiB) from pipe FD."""
    if read_fd < MIN_INHERITED_KEY_FD:
        raise ParrudError(f"refusing stdio/invalid pipe fd {read_fd} (< {MIN_INHERITED_KEY_FD})")
    deadline = time.monotonic() + timeout_secs
    buf = bytearray()
    expected_len: int | None = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ParrudError("timed out reading ephemeral client identity from parrud pipe")
        ready, _, _ = select.select([read_fd], [], [], min(remaining, 0.1))
        if not ready:
            continue
        chunk = os.read(read_fd, 65536)
        if not chunk:
            break
        buf.extend(chunk)
        if expected_len is None and len(buf) >= 4:
            expected_len = struct.unpack(">I", buf[:4])[0]
            if expected_len == 0 or expected_len > MAX_IDENTITY_ENVELOPE_BYTES:
                raise ParrudError(
                    f"invalid ephemeral client identity frame length: {expected_len} "
                    f"(max {MAX_IDENTITY_ENVELOPE_BYTES})"
                )
        if expected_len is not None and len(buf) >= 4 + expected_len:
            break
    if expected_len is None or len(buf) < 4 + expected_len:
        raise ParrudError("incomplete ephemeral client identity frame from parrud pipe")
    return bytes(buf[4 : 4 + expected_len])


class ParrudClient:
    """Thread-safe PQC QUIC (``h3`` + ``moqt``) client speaking to local ``parrud``."""

    def __init__(
        self,
        native_client: Any,
        *,
        daemon_json: Path | None = None,
        proc: subprocess.Popen[bytes] | None = None,
        embedded_server: Any | None = None,
        identity_bytes: bytearray | None = None,
        native_error_cls: type[BaseException] = RuntimeError,
        resolved_config: ParrudConfig | None = None,
    ) -> None:
        self._native = native_client
        self._daemon_json = daemon_json
        self._proc = proc
        self._embedded = embedded_server
        self._identity_bytes = identity_bytes
        self._native_err = native_error_cls
        self._resolved_config = resolved_config
        self._shutdown_lock = threading.Lock()
        self._shutdown_started = False
        self._shutdown_done = threading.Event()

    def connect_peer(
        self,
        *,
        alpn: Literal["h3", "moqt"] = "h3",
        connect_timeout_secs: float = 60.0,
        expected_server_cert_sha256: str | None = None,
    ) -> ParrudClient:
        """Open a fresh independent PQC QUIC mTLS connection to this daemon."""
        client_cls, _, err_cls = _load_native_daemon_classes()
        if self._embedded is not None:
            try:
                native = self._embedded.connect_client(alpn=alpn, timeout_secs=connect_timeout_secs)
            except (err_cls, TimeoutError) as exc:
                raise ParrudError(str(exc)) from None
            return ParrudClient(
                native,
                daemon_json=self._daemon_json,
                native_error_cls=err_cls,
            )
        if self._daemon_json is None:
            raise ParrudError("cannot open peer connection without daemon.json path")
        if self._identity_bytes is not None:
            try:
                native = client_cls.connect_with_ephemeral_identity(
                    self._daemon_json,
                    bytes(self._identity_bytes),
                    alpn=alpn,
                    timeout_secs=connect_timeout_secs,
                    expected_server_cert_sha256=expected_server_cert_sha256,
                )
            except (err_cls, TimeoutError) as exc:
                raise ParrudError(str(exc)) from None
            return ParrudClient(
                native,
                daemon_json=self._daemon_json,
                native_error_cls=err_cls,
            )
        return ParrudClient.connect(
            self._daemon_json,
            alpn=alpn,
            connect_timeout_secs=connect_timeout_secs,
            expected_server_cert_sha256=expected_server_cert_sha256,
        )

    @property
    def daemon_json(self) -> Path | None:
        return self._daemon_json

    @property
    def resolved_config(self) -> ParrudConfig | None:
        return self._resolved_config

    @property
    def alpn(self) -> str:
        return str(self._native.alpn)

    @property
    def remote_addr(self) -> str:
        return str(self._native.remote_addr)

    @property
    def server_cert_sha256(self) -> str:
        return str(self._native.server_cert_sha256)

    @property
    def embedded_server(self) -> Any | None:
        return self._embedded

    def _wrap_call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except self._native_err as exc:
            raise ParrudError(str(exc)) from None
        except TimeoutError as exc:
            raise ParrudError(str(exc)) from None

    @classmethod
    def connect(
        cls,
        daemon_json: Path | str | None = None,
        *,
        runtime_dir: Path | str | None = None,
        alpn: Literal["h3", "moqt"] = "h3",
        connect_timeout_secs: float = 60.0,
        expected_server_cert_sha256: str | None = None,
    ) -> ParrudClient:
        client_cls, _, err_cls = _load_native_daemon_classes()
        if daemon_json is not None:
            disc_path = Path(daemon_json)
        elif runtime_dir is not None:
            disc_path = Path(runtime_dir) / "daemon.json"
        else:
            disc_path = default_runtime_dir() / "daemon.json"
        _read_daemon_discovery(disc_path)
        try:
            native = client_cls.connect(
                disc_path,
                alpn=alpn,
                timeout_secs=connect_timeout_secs,
                expected_server_cert_sha256=expected_server_cert_sha256,
            )
        except (err_cls, TimeoutError) as exc:
            raise ParrudError(str(exc)) from None
        return cls(native, daemon_json=disc_path, native_error_cls=err_cls)

    @classmethod
    def start_in_memory(
        cls,
        config: ParrudConfig,
        *,
        alpn: Literal["h3", "moqt"] = "h3",
        connect_timeout_secs: float = 60.0,
    ) -> ParrudClient:
        """Start a live dual-stack loopback PQC QUIC ``parrud`` with in-memory ephemeral keys.

        Writes strictly non-secret ``0600`` ``daemon.json`` (``client_key_lease_path: null``)
        and ZERO private-key files anywhere on disk. Ideal for offline Linux & macOS E2E tests.
        """
        _, embedded_cls, err_cls = _load_native_daemon_classes()
        resolved = _resolve_daemon_config(config)
        run_dir = resolved.resolved_runtime_dir()
        _ensure_private_dir_0700(run_dir, "daemon runtime dir")
        try:
            embedded = embedded_cls(
                runtime_dir=run_dir,
                cpython_wasm=resolved.cpython_wasm,
                cpython_dyn_wasm=resolved.cpython_dyn_wasm,
                dylink_manifest=resolved.dylink_manifest,
                stdlib_zip=resolved.stdlib_zip,
                composed_wasm=resolved.composed_wasm,
                env_toml=resolved.env_toml,
                cdn_index=resolved.cdn_index,
                cdn_cache_dir=resolved.cdn_cache_dir,
                supply_bundles=(
                    None if resolved.supply_bundles is None else list(resolved.supply_bundles)
                ),
                cdn_offline=resolved.cdn_offline,
                cdn_allow_http=resolved.cdn_allow_http,
                scientific_wasm=resolved.scientific_wasm,
                scientific_simd128_wasm=resolved.scientific_simd128_wasm,
                scientific_site_zip=resolved.scientific_site_zip,
                allow_scientific_v128=resolved.allow_scientific_v128,
                idle_timeout_secs=resolved.idle_timeout_secs,
                bind_v6=resolved.bind_v6,
                ml_dsa_level=resolved.ml_dsa_level,
            )
            native = embedded.connect_client(alpn=alpn, timeout_secs=connect_timeout_secs)
        except (err_cls, TimeoutError) as exc:
            raise ParrudError(str(exc)) from None
        return cls(
            native,
            daemon_json=Path(embedded.daemon_json_path),
            embedded_server=embedded,
            native_error_cls=err_cls,
            resolved_config=resolved,
        )

    @classmethod
    def spawn(
        cls,
        config: ParrudConfig,
        *,
        startup_timeout_secs: float = 15.0,
        connect_timeout_secs: float = 60.0,
        alpn: Literal["h3", "moqt"] = "h3",
    ) -> ParrudClient:
        """Spawn the ``parrud`` binary with a scrubbed environment and connect over PQC QUIC.

        On macOS uses RAM-disk ``file-lease ^0.2.1`` (fail-closed, zero APFS keys).
        On Linux uses an anonymous pipe (``PARRU_LINUX_INMEM_KEY_FD``) for zero-disk-key
        cross-process verification of the compiled ``parrud`` binary.
        """
        client_cls, _, err_cls = _load_native_daemon_classes()
        resolved = _resolve_daemon_config(config)
        run_dir = resolved.resolved_runtime_dir()
        disc_path = resolved.resolved_daemon_json()
        expected_disc = run_dir / "daemon.json"
        if disc_path.name != "daemon.json" or disc_path.parent != run_dir:
            raise ParrudError(
                f"spawned parrud always writes {expected_disc}; "
                f"unsupported custom daemon_json path: {disc_path}"
            )
        binary = _find_parrud_binary(resolved.binary_path)
        _ensure_private_dir_0700(run_dir, "daemon runtime dir")
        private_tmp = run_dir / "tmp"
        _ensure_private_dir_0700(private_tmp, "daemon private tmpdir")

        cmd = [
            str(binary),
            "--runtime-dir",
            str(run_dir),
            "--idle-timeout-secs",
            str(max(0, resolved.idle_timeout_secs)),
            "--ml-dsa-level",
            str(resolved.ml_dsa_level),
        ]
        if resolved.bind_v6:
            cmd.append("--bind-v6")
        if resolved.cpython_wasm is not None:
            cmd.extend(["--cpython-wasm", str(resolved.cpython_wasm)])
        if resolved.cpython_dyn_wasm is not None:
            cmd.extend(["--cpython-dyn-wasm", str(resolved.cpython_dyn_wasm)])
        if resolved.dylink_manifest is not None:
            cmd.extend(["--dylink-manifest", str(resolved.dylink_manifest)])
        if resolved.env_toml is not None:
            cmd.extend(["--env-toml", str(resolved.env_toml)])
        if resolved.cdn_index is not None:
            cmd.extend(["--cdn-index", str(resolved.cdn_index)])
        if resolved.cdn_cache_dir is not None:
            cmd.extend(["--cdn-cache-dir", str(resolved.cdn_cache_dir)])
        if resolved.supply_bundles is not None:
            cmd.extend(["--supply-bundles", ",".join(resolved.supply_bundles)])
        if resolved.cdn_offline:
            cmd.append("--cdn-offline")
        if resolved.cdn_allow_http:
            cmd.append("--cdn-allow-http")
        if resolved.scientific_wasm is not None:
            cmd.extend(["--scientific-wasm", str(resolved.scientific_wasm)])
        if resolved.scientific_simd128_wasm is not None:
            cmd.extend(["--scientific-simd128-wasm", str(resolved.scientific_simd128_wasm)])
        if resolved.scientific_site_zip is not None:
            cmd.extend(["--scientific-site-zip", str(resolved.scientific_site_zip)])
        if resolved.allow_scientific_v128:
            cmd.append("--allow-scientific-v128")
        if resolved.stdlib_zip is not None:
            cmd.extend(["--stdlib-zip", str(resolved.stdlib_zip)])
        if resolved.composed_wasm is not None:
            cmd.extend(["--composed-wasm", str(resolved.composed_wasm)])

        use_linux_pipe = sys.platform != "darwin"
        r_fd: int | None = None
        w_fd: int | None = None
        pass_fds: tuple[int, ...] = ()
        if use_linux_pipe:
            cmd.extend(["--key-provider", "in-memory"])
            r_fd, w_fd = os.pipe()
            if r_fd < MIN_INHERITED_KEY_FD or w_fd < MIN_INHERITED_KEY_FD:
                os.close(r_fd)
                os.close(w_fd)
                raise ParrudError(
                    f"os.pipe() returned stdio fd ({r_fd}, {w_fd}) < {MIN_INHERITED_KEY_FD}"
                )
            os.set_inheritable(w_fd, True)
            pass_fds = (w_fd,)

        env = _build_scrubbed_daemon_env(
            runtime_dir=run_dir,
            parrud_bin=binary,
            linux_inmem_key_fd=w_fd,
        )

        # Single monotonic startup deadline covering pipe read, discovery wait, and connect (C4-25).
        deadline = time.monotonic() + startup_timeout_secs
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(  # noqa: S603 — invokes resolved parrud binary with scrubbed env
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
                close_fds=True,
                pass_fds=pass_fds,
            )
            if w_fd is not None:
                os.close(w_fd)
                w_fd = None

            identity_bytes: bytes | None = None
            if r_fd is not None:
                pipe_budget = max(0.05, deadline - time.monotonic())
                identity_bytes = _read_framed_identity_from_pipe(r_fd, timeout_secs=pipe_budget)
                os.close(r_fd)
                r_fd = None

            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    stderr_txt = (
                        proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                    )
                    raise ParrudError(
                        f"parrud exited early ({proc.returncode}): {stderr_txt.strip()}"
                    )
                if disc_path.exists():
                    remaining = max(0.05, deadline - time.monotonic())
                    attempt_timeout = min(connect_timeout_secs, remaining)
                    try:
                        _read_daemon_discovery(disc_path)
                        if identity_bytes is not None:
                            native = client_cls.connect_with_ephemeral_identity(
                                disc_path,
                                identity_bytes,
                                alpn=alpn,
                                timeout_secs=attempt_timeout,
                            )
                        else:
                            native = client_cls.connect(
                                disc_path,
                                alpn=alpn,
                                timeout_secs=attempt_timeout,
                            )
                        client = cls(
                            native,
                            daemon_json=disc_path,
                            proc=proc,
                            identity_bytes=(
                                None if identity_bytes is None else bytearray(identity_bytes)
                            ),
                            native_error_cls=err_cls,
                            resolved_config=resolved,
                        )
                        client.ping()
                        return client
                    except OSError, TimeoutError, ParrudError, err_cls:
                        pass
                time.sleep(0.025)
            raise ParrudError(f"timed out waiting for parrud discovery {disc_path}")
        except BaseException:
            if w_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(w_fd)
            if r_fd is not None:
                with contextlib.suppress(OSError):
                    os.close(r_fd)
            if proc is not None:
                _reap_process(proc)
            raise

    @classmethod
    def ensure_running(
        cls,
        config: ParrudConfig | None = None,
        *,
        auto_spawn: bool | None = None,
        startup_timeout_secs: float = 15.0,
        connect_timeout_secs: float = 60.0,
    ) -> ParrudClient | None:
        """Connect to or auto-spawn ``parrud`` obeying CLI > env > OS precedence.

        Returns ``None`` when ``auto_spawn=False``, or when ``PARRU_NO_DAEMON=1`` (unless
        overridden by explicit ``auto_spawn=True``), or on Linux with no explicit daemon target.
        """
        if auto_spawn is False:
            return None
        no_daemon = None if auto_spawn is True else parse_no_daemon_env()
        if auto_spawn is None and no_daemon is True:
            return None
        cfg = ParrudConfig() if config is None else config
        disc_path = cfg.resolved_daemon_json()
        if disc_path.exists():
            try:
                client = cls.connect(disc_path, connect_timeout_secs=connect_timeout_secs)
                client.ping()
                return client
            except ParrudError:
                pass
        should_spawn = (
            (not no_daemon if no_daemon is not None else sys.platform == "darwin")
            if auto_spawn is None
            else bool(auto_spawn)
        )
        if not should_spawn:
            if no_daemon is False:
                raise ParrudError(
                    f"PARRU_NO_DAEMON=0 requested daemon mode, but no live parrud at {disc_path}"
                )
            return None
        return cls.spawn(
            cfg,
            startup_timeout_secs=startup_timeout_secs,
            connect_timeout_secs=connect_timeout_secs,
        )

    # -----------------------------------------------------------------------
    # Introspection & Control-Plane Methods
    # -----------------------------------------------------------------------

    def handshake_info(self, *, alpn: Literal["h3", "moqt"] | None = None) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.handshake_info, alpn=alpn))

    def daemon_info(self) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.daemon_info))

    def ping(self) -> dict[str, Any]:
        return self.call("ping")

    def health_ping(self) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.ping))

    def status(self) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.status))

    def ps(self) -> Any:
        return self._wrap_call(self._native.ps)

    def kill(
        self,
        target: str | None = None,
        *,
        all_sessions: bool = False,
        daemon: bool = False,
        force: bool = False,
        reason: str | None = None,
    ) -> dict[str, Any]:
        return dict(
            self._wrap_call(
                self._native.kill,
                target,
                all_sessions=all_sessions,
                daemon=daemon,
                force=force,
                reason=reason,
            )
        )

    def mcp_call(
        self,
        request_json: dict[str, Any] | str,
        *,
        protocol_version: str | None = "2026-07-28",
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        return dict(
            self._wrap_call(
                self._native.mcp_call,
                request_json,
                protocol_version=protocol_version,
                extra_headers=extra_headers,
            )
        )

    def raw_h3_request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> dict[str, Any]:
        return dict(
            self._wrap_call(
                self._native.raw_h3_request,
                method,
                path,
                headers=headers,
                body=body,
            )
        )

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        result = self._wrap_call(self._native.rpc, method, {} if params is None else params)
        return result if isinstance(result, dict) else {"value": result}

    # -----------------------------------------------------------------------
    # Experimental ALPN "moqt" Client Methods
    # -----------------------------------------------------------------------

    def moqt_handshake_info(self) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.moqt_handshake_info))

    def subscribe_track(
        self,
        namespace: Sequence[str] | str,
        track_name: str,
        *,
        fill_latest: bool = False,
    ) -> int:
        ns_arg: Any = namespace if isinstance(namespace, str) else list(namespace)
        return int(
            self._wrap_call(
                self._native.subscribe_track,
                ns_arg,
                track_name,
                fill_latest=fill_latest,
            )
        )

    def unsubscribe_track(self, subscription_id: int) -> None:
        self._wrap_call(self._native.unsubscribe_track, subscription_id)

    def read_track_object(
        self,
        subscription_id: int,
        *,
        timeout_secs: float = 5.0,
    ) -> dict[str, Any] | None:
        raw = self._wrap_call(
            self._native.read_track_object,
            subscription_id,
            timeout_secs=timeout_secs,
        )
        return None if raw is None else dict(raw)

    def fetch_track_latest(
        self,
        namespace: Sequence[str] | str,
        track_name: str,
    ) -> list[dict[str, Any]]:
        ns_arg: Any = namespace if isinstance(namespace, str) else list(namespace)
        return [
            dict(item)
            for item in self._wrap_call(self._native.fetch_track_latest, ns_arg, track_name)
        ]

    def discover_skills(
        self,
        *,
        skill_name: str | None = None,
        include_instructions: bool = False,
    ) -> Any:
        return self._wrap_call(
            self._native.discover_skills,
            skill_name=skill_name,
            include_instructions=include_instructions,
        )

    def mcp_call_moqt(
        self,
        request_json: dict[str, Any] | str,
        *,
        timeout_secs: float = 10.0,
    ) -> dict[str, Any]:
        return dict(
            self._wrap_call(
                self._native.mcp_call_moqt,
                request_json,
                timeout_secs=timeout_secs,
            )
        )

    def send_raw_moqt_bytes(self, payload: bytes) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.send_raw_moqt_bytes, payload))

    # -----------------------------------------------------------------------
    # Session, Eval, PatchFS, CoW Snapshots & Package Delegation RPCs
    # -----------------------------------------------------------------------

    def create_session(
        self,
        kind: str | None = None,
        *,
        session_id: str | None = None,
        channel: str | None = None,
        redacted_values: list[str] | None = None,
        scientific: bool = False,
        allow_scientific_v128: bool = False,
        dynamic: bool | None = None,
        bundles: Sequence[str] | None = None,
        auto_link_bundles: bool = False,
        allowed_bundles: Sequence[str] | None = None,
        env: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {} if kind is None else {"kind": kind}
        if session_id is not None:
            params["session_id"] = session_id
        if channel is not None:
            params["channel"] = channel
        if redacted_values is not None and len(redacted_values) > 0:
            params["redacted_values"] = list(redacted_values)
        if scientific:
            params["scientific"] = True
        if allow_scientific_v128:
            params["allow_scientific_v128"] = True
        if dynamic is not None:
            params["dynamic"] = bool(dynamic)
        if bundles is not None and len(bundles) > 0:
            params["bundles"] = [str(b) for b in bundles]
        if auto_link_bundles:
            params["auto_link_bundles"] = True
        if allowed_bundles is not None:
            params["allowed_bundles"] = [str(b) for b in allowed_bundles]
        if env is not None and env.strip():
            params["env"] = env.strip()
        return self.call("create_session", params)

    def list_envs(self, session_id: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {} if session_id is None else {"session_id": session_id}
        return self.call("list_envs", params)

    def link_bundle(self, session_id: str, bundle: str) -> dict[str, Any]:
        return self.call("link_bundle", {"session_id": session_id, "bundle": bundle})

    def link_dylink_bytes(
        self,
        session_id: str,
        name: str,
        wasm_bytes: bytes,
        extensions: Sequence[tuple[str, str]] = (),
    ) -> dict[str, Any]:
        return self.call(
            "link_dylink_bytes",
            {
                "session_id": session_id,
                "name": name,
                "wasm_base64": base64.b64encode(wasm_bytes).decode("ascii"),
                "extensions": [[str(m), str(s)] for m, s in extensions],
            },
        )

    def list_bundles(self, session_id: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {} if session_id is None else {"session_id": session_id}
        return self.call("list_bundles", params)

    def list_sessions(self) -> list[str]:
        res = self.call("list_sessions")
        raw = res.get("sessions", [])
        if not isinstance(raw, list):
            raise ParrudError("list_sessions returned non-list sessions field")
        return [str(item) for item in raw]

    def eval(
        self,
        session_id: str,
        code: str,
        *,
        cell_id: int | None = None,
        filename: str | None = None,
        store_history: bool = True,
        silent: bool = False,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "session_id": session_id,
            "code": code,
            "cell_id": cell_id,
            "store_history": store_history,
            "silent": silent,
        }
        if filename is not None:
            params["filename"] = filename
        return self.call("eval", params)

    def cancel(
        self,
        session_id: str,
        *,
        cell_id: int | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        return dict(
            self._wrap_call(
                self._native.cancel,
                session_id,
                cell_id=cell_id,
                task_id=task_id,
            )
        )

    def active_cell_id(self, session_id: str) -> int | None:
        raw = self.call("active_cell_id", {"session_id": session_id}).get("cell_id")
        return None if raw is None else int(raw)

    def describe_permissions(self, session_id: str) -> dict[str, Any]:
        return self.call("describe_permissions", {"session_id": session_id})

    def http_audit_log(self, session_id: str) -> list[dict[str, Any]]:
        return list(self.call("http_audit_log", {"session_id": session_id})["entries"])

    def create_snapshot(
        self, session_id: str, label: str | None = None, *, channel: str | None = None
    ) -> dict[str, Any]:
        return self.call(
            "patchfs.create_snapshot",
            {"session_id": session_id, "channel": channel, "label": label},
        )

    def list_snapshots(
        self, session_id: str, *, channel: str | None = None
    ) -> list[dict[str, Any]]:
        return list(
            self.call("patchfs.list_snapshots", {"session_id": session_id, "channel": channel})[
                "snapshots"
            ]
        )

    def restore_snapshot(
        self,
        session_id: str,
        snapshot_id: int | str,
        *,
        include_inputs: bool = False,
        channel: str | None = None,
    ) -> dict[str, Any]:
        if type(include_inputs) is not bool:
            raise TypeError("include_inputs must be a bool")
        return self.call(
            "patchfs.restore_snapshot",
            {
                "session_id": session_id,
                "snapshot_id": snapshot_id,
                "channel": channel,
                "include_inputs": include_inputs,
            },
        )

    def unapply_change(
        self, session_id: str, change_id: str, *, channel: str | None = None
    ) -> dict[str, Any]:
        return self.call(
            "patchfs.unapply_change",
            {
                "session_id": session_id,
                "change_id": change_id,
                "channel": channel,
            },
        )

    def patchfs_write(self, session_id: str, path: str, data: bytes) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.patchfs_write, session_id, path, data))

    def patchfs_read(self, session_id: str, path: str) -> bytes:
        return bytes(self._wrap_call(self._native.patchfs_read, session_id, path))

    def patchfs_delete(
        self, session_id: str, path: str, *, channel: str | None = None
    ) -> dict[str, Any]:
        return dict(self._wrap_call(self._native.patchfs_delete, session_id, path, channel=channel))

    def patchfs_write_b64(self, session_id: str, path: str, data: bytes) -> dict[str, Any]:
        """Write raw bytes to PatchFS using base64 framing (chunked over 2 MiB)."""
        if len(data) <= MAX_BATCH_RAW_BYTES:
            encoded = base64.b64encode(data).decode("ascii")
            return self.call(
                "patchfs_write_b64",
                {"session_id": session_id, "path": path, "data_b64": encoded},
            )
        offset = 0
        append = False
        while offset < len(data):
            chunk = data[offset : offset + MAX_BATCH_RAW_BYTES]
            encoded = base64.b64encode(chunk).decode("ascii")
            self.call(
                "patchfs_write_b64",
                {
                    "session_id": session_id,
                    "path": path,
                    "data_b64": encoded,
                    "append": append,
                },
            )
            offset += len(chunk)
            append = True
        return {"written_bytes": len(data)}

    def patchfs_write_batch(
        self,
        session_id: str,
        entries: Sequence[tuple[str, bytes]],
    ) -> int:
        """Write multiple ``(patchfs_path, data)`` files, chunked under ``MAX_FRAME_BYTES``."""
        total_written = 0
        chunk: list[dict[str, str]] = []
        chunk_raw_bytes = 0
        for path, data in entries:
            payload = bytes(data)
            if len(payload) > MAX_BATCH_RAW_BYTES:
                if chunk:
                    self.call("patchfs_write_batch", {"session_id": session_id, "files": chunk})
                    chunk = []
                    chunk_raw_bytes = 0
                self.patchfs_write_b64(session_id, path, payload)
                total_written += 1
                continue
            if chunk and chunk_raw_bytes + len(payload) > MAX_BATCH_RAW_BYTES:
                self.call("patchfs_write_batch", {"session_id": session_id, "files": chunk})
                chunk = []
                chunk_raw_bytes = 0
            chunk.append({"path": path, "data_b64": base64.b64encode(payload).decode("ascii")})
            chunk_raw_bytes += len(payload)
            total_written += 1
        if chunk:
            self.call("patchfs_write_batch", {"session_id": session_id, "files": chunk})
        return total_written

    def install_packages(
        self,
        session_id: str,
        packages: str | Sequence[str],
        *,
        layout: Literal["zip", "directory"] = "zip",
        offline: bool = False,
        index_url: str | None = None,
        find_links: Sequence[Path | str] = (),
        precompile_pyc: bool = True,
    ) -> Any:
        """Install pure-Python packages and dynamically link numpy/scipy bundles."""
        from parru.session import _normalize_packages, _pep508_base_name
        from parru.uv_bootstrap import (
            InstalledDistribution,
            PackageInstallResult,
            WheelBootstrapError,
            install_packages_into_guest,
        )

        normalized = _normalize_packages(packages)
        sci_specs: list[str] = []
        pure_py: list[str] = []
        for spec in normalized:
            base = _pep508_base_name(spec)
            if base in ("numpy", "scipy", "blas-lapack"):
                sci_specs.append(base.replace("-", "_"))
            else:
                pure_py.append(spec)

        linked_dists: list[InstalledDistribution] = []
        if sci_specs:
            info = self.list_bundles(session_id)
            if info.get("supports_dynamic_linking"):
                for bname in sci_specs:
                    self.link_bundle(session_id, bname)
                    linked_dists.append(
                        InstalledDistribution(name=bname, version="dylink", file_count=1)
                    )
            else:
                pure_py = list(normalized)

        if not pure_py:
            return PackageInstallResult(
                packages=normalized,
                distributions=tuple(linked_dists),
                layout=layout,
                patchfs_paths=(),
                file_count=len(linked_dists),
                total_bytes=0,
                elapsed_ms=0.0,
                bundle_zip_path=None,
            )

        def _write_one(path: str, data: bytes) -> None:
            self.patchfs_write_b64(session_id, path, data)

        def _write_many(entries: Sequence[tuple[str, bytes]]) -> int:
            return self.patchfs_write_batch(session_id, entries)

        def _eval_guest(code: str) -> None:
            res = self.eval(session_id, code)
            if not res.get("ok"):
                detail = str(res.get("stderr") or res.get("summary") or "import refresh failed")
                raise ParrudError(detail)

        try:
            res = install_packages_into_guest(
                _write_one,
                _eval_guest,
                pure_py,
                layout=layout,
                write_files=_write_many,
                index_url=index_url,
                find_links=find_links,
                offline=offline,
                precompile_pyc=precompile_pyc,
            )
            if linked_dists:
                return PackageInstallResult(
                    packages=normalized,
                    distributions=(*linked_dists, *res.distributions),
                    layout=res.layout,
                    patchfs_paths=res.patchfs_paths,
                    file_count=res.file_count + len(linked_dists),
                    total_bytes=res.total_bytes,
                    elapsed_ms=res.elapsed_ms,
                    bundle_zip_path=res.bundle_zip_path,
                )
            return res
        except WheelBootstrapError as exc:
            raise ParrudError(str(exc)) from None

    def reset_session(
        self,
        session_id: str,
        *,
        clear_namespace: bool = True,
        hard: bool = False,
        clear_history: bool = False,
        unload_dynamic_bundles: bool = False,
    ) -> dict[str, Any]:
        return self.call(
            "reset_session",
            {
                "session_id": session_id,
                "clear_namespace": clear_namespace,
                "hard": hard,
                "clear_history": clear_history,
                "unload_dynamic_bundles": unload_dynamic_bundles,
            },
        )

    def telemetry(self, session_id: str) -> dict[str, Any]:
        return self.call("telemetry", {"session_id": session_id})

    def close_session(self, session_id: str) -> dict[str, Any]:
        return self.call("close_session", {"session_id": session_id})

    def close(self) -> None:
        with contextlib.suppress(OSError, ParrudError, self._native_err):
            self._native.close()

    def shutdown(self) -> None:
        with self._shutdown_lock:
            if self._shutdown_started:
                already_started = True
            else:
                self._shutdown_started = True
                already_started = False
        if already_started:
            self._shutdown_done.wait()
            return
        try:
            try:
                with contextlib.suppress(OSError, ParrudError, self._native_err):
                    self._native.shutdown()
                self.close()
            finally:
                if self._identity_bytes is not None:
                    for i in range(len(self._identity_bytes)):
                        self._identity_bytes[i] = 0
                    self._identity_bytes.clear()
                    self._identity_bytes = None
                if self._embedded is not None:
                    emb = self._embedded
                    self._embedded = None
                    with contextlib.suppress(OSError, ParrudError, self._native_err):
                        emb.shutdown()
                if self._proc is not None:
                    proc = self._proc
                    self._proc = None
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=3.0)
                    _reap_process(proc, grace_secs=2.0)
        finally:
            self._shutdown_done.set()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.shutdown()
