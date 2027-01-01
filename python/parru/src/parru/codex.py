"""First-class host helpers for running `simonw/llm-openai-via-codex` inside Parru wasm64.

Host `~/.codex/auth.json` tokens NEVER enter guest memory or PatchFS. The host
`HostHttpBroker` substitutes real credentials strictly inside `rustls` for
authorized HTTPS `chatgpt.com/backend-api/codex/*` calls and scrubs any echoed
secrets via `secretspec 0.22`.

Security invariants (SEC-07 Python parity):
- `enable_codex_auth` / `disable_codex_auth` transitions are serialized per session,
  atomic, and fail closed (rolling back TLS policy, broker state, and guest sentinel
  on any partial failure; disabling revokes both broker and allowlisted authority).
- Raw token strings (JWTs, Bearer/Authorization headers, JSON OAuth fields, API keys)
  never appear in exception messages, logs, CLI outputs, or `repr()`.
"""

import contextlib
import json
import re
import sys
import threading
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any, override
lazy from collections.abc import Sequence

from parru.session import SandboxWarmSession, load_native_module

DEFAULT_CODEX_PLUGIN_SPEC = (
    "llm-openai-via-codex @ git+https://github.com/simonw/llm-openai-via-codex.git"
    "@c2073fd51ce6bb260bedb5c8d771f9186d42de7e"
)

_CONTROL_CHARS = ("\x00", "\r", "\n")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b")
_JSON_SECRET_FIELD_RE = re.compile(
    r'(?i)"(access_token|refresh_token|id_token|api_key|client_secret|authorization|'
    r'account_id|chatgpt[-_]account[-_]id|token)"\s*:\s*"[^"]*"'
)
_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:bearer\s+)?)([^\s\"',;}\])]+)")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(access_token|refresh_token|id_token|api_key|client_secret|account_id|"
    r"chatgpt[-_]account[-_]id|token)\s*[:=]\s*['\"]?([^\s\"',;}\])]+)['\"]?"
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|rt_[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{16,}|"
    r"github_pat_[A-Za-z0-9_]{16,}|oa_[A-Za-z0-9_-]{8,}|sess-[A-Za-z0-9_-]{8,}|"
    r"acct-[A-Za-z0-9_-]{8,})\b"
)


def sanitize_codex_text(
    text: str,
    *,
    secret_vault: Any | None = None,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Scrub raw OAuth/JWT/API token strings from Codex outputs, logs, and errors."""
    if not text:
        return text
    cleaned = text
    if secret_vault is not None:
        redact_fn = getattr(secret_vault, "redact_text", None)
        if callable(redact_fn):
            cleaned = str(redact_fn(cleaned))
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = _JWT_RE.sub("[REDACTED]", cleaned)
    cleaned = _JSON_SECRET_FIELD_RE.sub(r'"\1": "[REDACTED]"', cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1=[REDACTED]", cleaned)
    cleaned = _KNOWN_TOKEN_PREFIX_RE.sub("[REDACTED]", cleaned)
    return cleaned


class CodexAuthError(RuntimeError):
    """Fail-closed Codex auth error whose message and repr never expose raw tokens."""

    def __init__(
        self,
        message: str,
        *,
        secret_vault: Any | None = None,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        safe = sanitize_codex_text(
            message,
            secret_vault=secret_vault,
            extra_secrets=extra_secrets,
        )
        super().__init__(safe)

    @override
    def __repr__(self) -> str:
        safe = sanitize_codex_text(str(self))
        return f"CodexAuthError({safe!r})"


@dataclass(slots=True)
class _CodexTransitionState:
    lock: threading.RLock
    enabled: bool = False
    previous_tls_policy: Any | None = None
    codex_home: str = "/work/.codex"
    allowed_authority: str = "chatgpt.com"


_STATES_LOCK = threading.Lock()
_SESSION_STATES: weakref.WeakKeyDictionary[Any, _CodexTransitionState] = weakref.WeakKeyDictionary()


def _state_for_session(session: Any) -> _CodexTransitionState:
    with _STATES_LOCK:
        state = _SESSION_STATES.get(session)
        if state is None:
            state = _CodexTransitionState(lock=threading.RLock())
            _SESSION_STATES[session] = state
        return state


def _validate_non_empty_no_ctl(value: str, *, field_name: str) -> None:
    if not value or not value.strip():
        raise CodexAuthError(f"{field_name} must be non-empty")
    if any(ch in value for ch in _CONTROL_CHARS):
        raise CodexAuthError(f"{field_name} must not contain control characters")


def _validate_path_prefix(prefix: str) -> None:
    _validate_non_empty_no_ctl(prefix, field_name="allowed_path_prefix")
    if not prefix.startswith("/"):
        raise CodexAuthError("allowed_path_prefix must start with '/'")
    lower = prefix.lower()
    if any(bad in lower for bad in ("//", "\\", "%2e", "%2f", "%5c")):
        raise CodexAuthError("allowed_path_prefix contains forbidden traversal or escape sequence")
    segments = [seg for seg in prefix.split("/") if seg]
    if any(seg in (".", "..") for seg in segments):
        raise CodexAuthError("allowed_path_prefix must not contain dot segments")


def _build_disabled_tls_policy(session: Any, native_module: Any | None = None) -> Any | None:
    native = native_module or getattr(session, "native_module", None)
    if native is None:
        native = load_native_module()
    tls_cls = getattr(native, "PyTlsPolicy", None) if native is not None else None
    if tls_cls is not None:
        disabled_ctor = getattr(tls_cls, "disabled", None)
        if callable(disabled_ctor):
            return disabled_ctor()
        return tls_cls(mode="disabled", allowed_hosts=[])

    current = getattr(session, "tls_policy", None)
    if current is not None:
        cur_cls = type(current)
        with contextlib.suppress(Exception):
            return cur_cls(mode="disabled", allowed_hosts=[])
    return None


def _remove_guest_codex_sentinel(session: Any, codex_home: str) -> None:
    eval_fn = getattr(session, "eval_cell", None)
    if not callable(eval_fn):
        return
    cleanup_cell = (
        "def _parru_unmount_codex():\n"
        "    import os\n"
        f"    _ch = {codex_home!r}\n"
        "    _auth = os.path.join(_ch, 'auth.json')\n"
        "    try:\n"
        "        os.remove(_auth)\n"
        "    except FileNotFoundError:\n"
        "        pass\n"
        "    os.environ.pop('CODEX_HOME', None)\n"
        "_parru_unmount_codex()\n"
        "del _parru_unmount_codex\n"
    )
    with contextlib.suppress(Exception):
        eval_fn(cleanup_cell, store_history=False, silent=True)


def _restore_or_disable_tls_policy(
    session: Any,
    previous_tls_policy: Any | None,
    *,
    native_module: Any | None = None,
) -> None:
    set_tls_fn = getattr(session, "set_tls_policy", None)
    if not callable(set_tls_fn):
        return
    target = (
        previous_tls_policy
        if previous_tls_policy is not None
        else _build_disabled_tls_policy(session, native_module=native_module)
    )
    if target is not None:
        set_tls_fn(target)


@dataclass(frozen=True, slots=True, repr=False)
class CodexLlmConfig:
    """Configuration for launching an `llm-openai-via-codex` Wasm64 session."""

    auth_path: Path | None = None
    patchfs_root: Path | None = None
    packages: tuple[str, ...] = (DEFAULT_CODEX_PLUGIN_SPEC,)
    extra_packages: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ("chatgpt.com",)
    connect_timeout_ms: int = 15_000
    request_timeout_ms: int = 180_000
    offline: bool = False
    codex_home: str = "/work/.codex"
    llm_user_path: str = "/work/.llm"

    def __post_init__(self) -> None:
        if self.connect_timeout_ms < 1:
            raise CodexAuthError("connect_timeout_ms must be >= 1")
        if self.request_timeout_ms < 1:
            raise CodexAuthError("request_timeout_ms must be >= 1")
        _validate_non_empty_no_ctl(self.codex_home, field_name="codex_home")
        _validate_non_empty_no_ctl(self.llm_user_path, field_name="llm_user_path")
        for host in self.allowed_hosts:
            _validate_non_empty_no_ctl(host, field_name="allowed_hosts entry")
            if any(ch.isspace() for ch in host):
                raise CodexAuthError("allowed_hosts entry must not contain whitespace")

    @override
    def __repr__(self) -> str:
        auth_state = "<configured>" if self.auth_path is not None else "None"
        pfs_state = "<configured>" if self.patchfs_root is not None else "None"
        return (
            f"CodexLlmConfig(auth_path={auth_state}, patchfs_root={pfs_state}, "
            f"allowed_hosts={self.allowed_hosts!r}, offline={self.offline!r}, "
            f"codex_home={self.codex_home!r}, llm_user_path={self.llm_user_path!r})"
        )


@dataclass(frozen=True, slots=True, repr=False)
class CodexCliResult:
    """Structured outcome from running the `llm` CLI inside the Wasm64 guest."""

    exit_code: int
    stdout: str
    stderr: str
    succeeded: bool

    @override
    def __repr__(self) -> str:
        return (
            f"CodexCliResult(exit_code={self.exit_code}, succeeded={self.succeeded}, "
            f"stdout_bytes={len(self.stdout.encode('utf-8'))}, "
            f"stderr_bytes={len(self.stderr.encode('utf-8'))})"
        )


def enable_codex_auth(
    session: Any,
    auth_path: Path | str | None = None,
    *,
    codex_home: str = "/work/.codex",
    llm_user_path: str = "/work/.llm",
    allowed_authority: str = "chatgpt.com",
    allowed_path_prefix: str = "/backend-api/codex/",
    allowed_hosts: Sequence[str] | None = None,
    connect_timeout_ms: int = 15_000,
    request_timeout_ms: int = 180_000,
    native_module: Any | None = None,
) -> dict[str, Any]:
    """Atomically enable host-brokered Codex OAuth on `session`, failing closed on any error."""
    _validate_non_empty_no_ctl(codex_home, field_name="codex_home")
    _validate_non_empty_no_ctl(llm_user_path, field_name="llm_user_path")
    _validate_non_empty_no_ctl(allowed_authority, field_name="allowed_authority")
    if any(ch.isspace() for ch in allowed_authority):
        raise CodexAuthError("allowed_authority must not contain whitespace")
    _validate_path_prefix(allowed_path_prefix)
    if connect_timeout_ms < 1 or request_timeout_ms < 1:
        raise CodexAuthError("connect_timeout_ms and request_timeout_ms must be >= 1")
    if auth_path is not None and any(ch in str(auth_path) for ch in _CONTROL_CHARS):
        raise CodexAuthError("auth_path must not contain control characters")

    enable_fn = getattr(session, "enable_codex_auth", None)
    if not callable(enable_fn):
        raise CodexAuthError("session does not support enable_codex_auth")

    vault = getattr(session, "secret_vault", None)
    state = _state_for_session(session)
    with state.lock:
        prev_tls_policy = getattr(session, "tls_policy", None)
        saved_prev = state.previous_tls_policy if state.enabled else prev_tls_policy
        try:
            info = enable_fn(
                auth_path=auth_path,
                codex_home=codex_home,
                llm_user_path=llm_user_path,
                allowed_authority=allowed_authority,
                allowed_path_prefix=allowed_path_prefix,
                request_timeout_ms=request_timeout_ms,
            )
            if allowed_hosts is not None or connect_timeout_ms != 15_000:
                native = native_module or getattr(session, "native_module", None)
                tls_cls = getattr(native, "PyTlsPolicy", None) if native is not None else None
                set_tls_fn = getattr(session, "set_tls_policy", None)
                if tls_cls is not None and callable(set_tls_fn):
                    merged_hosts: list[str] = []
                    seen: set[str] = set()
                    for host in (*(allowed_hosts or ()), allowed_authority):
                        _validate_non_empty_no_ctl(host, field_name="allowed_hosts entry")
                        low = host.lower()
                        if low not in seen:
                            seen.add(low)
                            merged_hosts.append(host)
                    cur_pol = getattr(session, "tls_policy", None)
                    cur_plain = bool(getattr(cur_pol, "allow_http_plaintext", False))
                    cur_redirects = int(getattr(cur_pol, "max_redirects", 0))
                    updated_tls = tls_cls(
                        mode="host_rustls",
                        allowed_hosts=merged_hosts,
                        allow_http_plaintext=cur_plain,
                        use_native_roots=True,
                        connect_timeout_ms=connect_timeout_ms,
                        request_timeout_ms=request_timeout_ms,
                        max_redirects=cur_redirects,
                    )
                    set_tls_fn(updated_tls)
        except BaseException as exc:
            # Fail closed and atomically roll back broker, guest sentinel, and TLS policy.
            disable_fn = getattr(session, "disable_codex_auth", None)
            if callable(disable_fn):
                with contextlib.suppress(Exception):
                    disable_fn()
            _remove_guest_codex_sentinel(session, codex_home)
            with contextlib.suppress(Exception):
                _restore_or_disable_tls_policy(
                    session,
                    saved_prev,
                    native_module=native_module,
                )
            state.enabled = False
            state.previous_tls_policy = None
            if isinstance(exc, KeyboardInterrupt):
                raise
            raise CodexAuthError(str(exc), secret_vault=vault) from None

        state.enabled = True
        state.previous_tls_policy = saved_prev
        state.codex_home = codex_home
        state.allowed_authority = allowed_authority
        return {
            str(k): sanitize_codex_text(str(v), secret_vault=vault) if isinstance(v, str) else v
            for k, v in dict(info).items()
        }


def disable_codex_auth(
    session: Any,
    *,
    restore_tls_policy: bool = True,
    remove_guest_sentinel: bool = True,
    codex_home: str | None = None,
    native_module: Any | None = None,
) -> None:
    """Atomically disable Codex OAuth broker, remove guest sentinel, and restore/close TLS."""
    vault = getattr(session, "secret_vault", None)
    state = _state_for_session(session)
    with state.lock:
        target_codex_home = codex_home or state.codex_home
        prev_policy = state.previous_tls_policy
        first_error: Exception | None = None

        disable_fn = getattr(session, "disable_codex_auth", None)
        if callable(disable_fn):
            try:
                disable_fn()
            except Exception as exc:
                first_error = exc

        if remove_guest_sentinel:
            _remove_guest_codex_sentinel(session, target_codex_home)

        if restore_tls_policy:
            try:
                _restore_or_disable_tls_policy(
                    session,
                    prev_policy,
                    native_module=native_module,
                )
            except Exception as exc:
                if first_error is None:
                    first_error = exc

        state.enabled = False
        state.previous_tls_policy = None
        if first_error is not None:
            raise CodexAuthError(str(first_error), secret_vault=vault) from None


def open_codex_llm_session(
    config: CodexLlmConfig | None = None,
    *,
    warm_pool: Any | None = None,
    session_id: str | None = None,
    native_module: Any | None = None,
) -> SandboxWarmSession:
    """Open a dynamic Wasm64 CPython 3.15.3 session with `llm-openai-via-codex` and Codex auth."""
    cfg = config or CodexLlmConfig()
    native = load_native_module() if native_module is None else native_module
    if native is None or not hasattr(native, "PyTlsPolicy"):
        raise CodexAuthError("parru._native.PyTlsPolicy is missing; rebuild parru-py")
    pkgs = [*cfg.packages, *cfg.extra_packages]
    if cfg.offline:
        from parru.uv_env import RuntimePackageSupply

        supply = RuntimePackageSupply.from_packages(pkgs, offline=True)
        session = SandboxWarmSession(
            session_id=session_id,
            patchfs_root=cfg.patchfs_root,
            dynamic=True,
            supply=supply,
            tls_policy=None,
            codex_auth=False,
            warm_pool=warm_pool,
            native_module=native,
        )
    else:
        session = SandboxWarmSession(
            session_id=session_id,
            patchfs_root=cfg.patchfs_root,
            dynamic=True,
            packages=pkgs,
            tls_policy=None,
            codex_auth=False,
            warm_pool=warm_pool,
            native_module=native,
        )
    try:
        enable_codex_auth(
            session,
            auth_path=cfg.auth_path,
            codex_home=cfg.codex_home,
            llm_user_path=cfg.llm_user_path,
            allowed_hosts=cfg.allowed_hosts,
            connect_timeout_ms=cfg.connect_timeout_ms,
            request_timeout_ms=cfg.request_timeout_ms,
            native_module=native,
        )
    except BaseException as exc:
        with contextlib.suppress(Exception):
            session.close()
        if isinstance(exc, (CodexAuthError, KeyboardInterrupt)):
            raise
        raise CodexAuthError(str(exc), secret_vault=session.secret_vault) from None
    return session


def run_codex_llm_cli(
    argv: Sequence[str],
    *,
    session: SandboxWarmSession | None = None,
    config: CodexLlmConfig | None = None,
    stdin_text: str | None = None,
) -> CodexCliResult:
    """Invoke `llm.cli.cli` inside a Parru Wasm64 session and return stdout, stderr, and code."""
    owns_session = session is None
    active = open_codex_llm_session(config) if session is None else session
    vault = getattr(active, "secret_vault", None)
    try:
        argv_lit = json.dumps([str(a) for a in argv])
        stdin_lit = json.dumps(stdin_text)
        code = (
            "def _parru_run_llm_cli():\n"
            "    import io, json, sys\n"
            "    import click.exceptions\n"
            "    from llm.cli import cli as _llm_cli\n"
            f"    _args = json.loads({argv_lit!r})\n"
            f"    _stdin = json.loads({stdin_lit!r})\n"
            "    _old_stdin = sys.stdin\n"
            "    _old_argv = sys.argv\n"
            "    _rc = 0\n"
            "    try:\n"
            "        sys.argv = ['llm', *_args]\n"
            "        if _stdin is not None:\n"
            "            sys.stdin = io.StringIO(_stdin)\n"
            "        _llm_cli.main(args=_args, prog_name='llm', standalone_mode=False)\n"
            "    except click.exceptions.Exit as _exc:\n"
            "        _rc = int(_exc.exit_code)\n"
            "    except SystemExit as _exc:\n"
            "        _code = _exc.code\n"
            "        if _code is None:\n"
            "            _rc = 0\n"
            "        elif isinstance(_code, int):\n"
            "            _rc = _code\n"
            "        else:\n"
            "            print(_code, file=sys.stderr)\n"
            "            _rc = 1\n"
            "    except click.ClickException as _exc:\n"
            "        _exc.show(file=sys.stderr)\n"
            "        _rc = int(_exc.exit_code)\n"
            "    finally:\n"
            "        sys.stdin = _old_stdin\n"
            "        sys.argv = _old_argv\n"
            "    return _rc\n"
            "_parru_llm_rc = _parru_run_llm_cli()\n"
            "del _parru_run_llm_cli\n"
            "_parru_llm_rc\n"
        )
        try:
            res = active.eval_cell(code)
        except Exception as exc:
            raise CodexAuthError(str(exc), secret_vault=vault) from None

        safe_stdout = sanitize_codex_text(res.stdout, secret_vault=vault)
        safe_stderr = sanitize_codex_text(res.stderr, secret_vault=vault)
        if not res.succeeded:
            raw_err = res.stderr or (res.exception.message if res.exception is not None else "")
            err_msg = sanitize_codex_text(raw_err, secret_vault=vault)
            return CodexCliResult(
                exit_code=1,
                stdout=safe_stdout,
                stderr=err_msg,
                succeeded=False,
            )
        exit_code = 0
        if res.result_repr is not None:
            try:
                exit_code = int(res.result_repr.strip())
            except ValueError:
                exit_code = 0
        return CodexCliResult(
            exit_code=exit_code,
            stdout=safe_stdout,
            stderr=safe_stderr,
            succeeded=exit_code == 0,
        )
    finally:
        if owns_session:
            active.close()


def main_cli(argv: Sequence[str] | None = None) -> int:
    """Host CLI entry point for `python -m parru llm`."""
    raw = list(sys.argv[1:] if argv is None else argv)
    patchfs_root: Path | None = None
    auth_path: Path | None = None
    offline = False
    i = 0
    while i < len(raw):
        arg = raw[i]
        if arg == "--":
            i += 1
            break
        if arg == "--patchfs-root" and i + 1 < len(raw):
            patchfs_root = Path(raw[i + 1])
            i += 2
        elif arg == "--auth-path" and i + 1 < len(raw):
            auth_path = Path(raw[i + 1])
            i += 2
        elif arg == "--offline":
            offline = True
            i += 1
        else:
            break
    llm_args = raw[i:]
    try:
        cfg = CodexLlmConfig(auth_path=auth_path, patchfs_root=patchfs_root, offline=offline)
        stdin_text = None if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
        res = run_codex_llm_cli(llm_args, config=cfg, stdin_text=stdin_text)
    except Exception as exc:
        safe = sanitize_codex_text(str(exc))
        sys.stderr.write(f"parru llm error: {safe}\n")
        sys.stderr.flush()
        return 1
    if res.stdout:
        sys.stdout.write(res.stdout)
        sys.stdout.flush()
    if res.stderr:
        sys.stderr.write(res.stderr)
        sys.stderr.flush()
    return res.exit_code
