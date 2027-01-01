"""Host-side SecretSpec (`>=0.22.0`) configuration and PyPI/native bridging.

Allows configuring Parru's host secret boundary using either:
- the PyPI Python ``secretspec`` SDK (``SecretSpec.builder()``, ``Resolved``,
  ``CallerContext``, inline-spec v2 dicts, manifest paths, or ambient discovery), or
- the compiled Pure PyO3 ``parru._native`` Rust engine (supporting zero-disk
  ``ZeroizingMemoryVault`` RAM delivery, ``RetryPolicy``, ``schema_json``, and
  ``secretspec-ipc`` metadata).

Security invariants:
- Fail closed by default: ``AsPathDeliveryMode.FORBIDDEN``,
  ``allow_guest_read_only_bytes=False``, ``allow_as_path=False``,
  ``allow_generation=False``, ``redact_in_output=True``.
- Side-effect-free value-free ``report()`` preflight runs BEFORE ``load()`` /
  ``validate()`` so denied ``as_path`` or ``generate`` secrets never write temp
  files or mint values.
- ``repr()``, ``str()``, and raised error messages never leak plaintext secret
  values, raw filesystem paths, or credentialed provider URIs.
- Never fakes zero-disk ``memory_vault`` semantics when PyPI ``secretspec``
  resolves ``as_path=True`` secrets without ``parru._native``.
"""

import contextlib
import importlib
import importlib.util
import json
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, override

if TYPE_CHECKING:
    from parru.session import HostSecretVault, SecretPolicySpec

_VALID_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+-")
_CONTROL_CHARS = ("\r", "\n", "\0")
_CONFIG_ALLOWED_KEYS = frozenset(
    {
        "manifest_path",
        "toml",
        "inline_spec",
        "base_dir",
        "discover",
        "profile",
        "provider",
        "provider_scheme",
        "scope",
        "reason",
        "caller",
        "retry_max_attempts",
        "policies",
        "as_path_delivery",
        "backend",
    }
)


class AsPathDeliveryMode(StrEnum):
    """Host delivery policy for ``secretspec`` ``as_path = true`` secrets."""

    FORBIDDEN = "forbidden"
    MEMORY_VAULT = "memory_vault"
    EPHEMERAL_FILE_LEASE = "ephemeral_file_lease"


class SecretSpecBackend(StrEnum):
    """Backend used to resolve a ``SecretSpecRuntimeConfig``."""

    AUTO = "auto"
    NATIVE = "native"
    PYPI = "pypi"


@dataclass(frozen=True, slots=True)
class SecretSpecCallerContext:
    """Caller-asserted software-integration attribution metadata (SecretSpec 0.20+)."""

    name: str
    version: str | None = None
    operation: str | None = None
    resource: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            _raise_invalid("caller.name must be non-empty")
        for field_name, value in (
            ("caller.name", self.name),
            ("caller.version", self.version),
            ("caller.operation", self.operation),
            ("caller.resource", self.resource),
        ):
            if value is not None and any(ch in value for ch in _CONTROL_CHARS):
                _raise_invalid(f"{field_name} must not contain control characters")

    def to_pypi_caller(self) -> Any:
        """Convert to a PyPI ``secretspec.CallerContext`` instance."""
        ss = _require_pypi_secretspec()
        return ss.CallerContext(
            name=self.name,
            version=self.version,
            operation=self.operation,
            resource=self.resource,
        )

    def to_dict(self) -> dict[str, str]:
        data: dict[str, str] = {"name": self.name}
        if self.version is not None:
            data["version"] = self.version
        if self.operation is not None:
            data["operation"] = self.operation
        if self.resource is not None:
            data["resource"] = self.resource
        return data

    @classmethod
    def from_any(cls, caller: Any) -> SecretSpecCallerContext:
        """Construct from ``SecretSpecCallerContext``, PyPI/native ``CallerContext``, or mapping."""
        if isinstance(caller, cls):
            return caller
        if isinstance(caller, Mapping):
            raw_name = caller.get("name")
            if not isinstance(raw_name, str):
                _raise_invalid("caller.name must be str")
            return cls(
                name=raw_name,
                version=_opt_str(caller.get("version"), "caller.version"),
                operation=_opt_str(caller.get("operation"), "caller.operation"),
                resource=_opt_str(caller.get("resource"), "caller.resource"),
            )
        raw_name = getattr(caller, "name", None)
        if not isinstance(raw_name, str):
            _raise_invalid("caller must expose a non-empty str `name` attribute")
        return cls(
            name=raw_name,
            version=_opt_str(getattr(caller, "version", None), "caller.version"),
            operation=_opt_str(getattr(caller, "operation", None), "caller.operation"),
            resource=_opt_str(getattr(caller, "resource", None), "caller.resource"),
        )


@dataclass(frozen=True, slots=True)
class SecretSpecIpcInfoSummary:
    """Wire protocol constants exported by ``secretspec-ipc = "=0.22.0"``."""

    wire_version: int
    max_frame_bytes: int
    min_frame_bytes: int
    max_in_flight: int


@dataclass(frozen=True, slots=True)
class SecretReportEntrySummary:
    """Value-free resolution provenance entry for one declared secret."""

    name: str
    status: str
    required: bool
    source_provider: str | None
    default_applied: bool
    generated: bool
    as_path: bool


@dataclass(frozen=True, slots=True)
class SecretReportSummary:
    """Value-free, credential-sanitized resolution report for a profile/scope."""

    provider_scheme: str
    profile: str
    secrets: tuple[SecretReportEntrySummary, ...]
    scope: str | None = None

    @classmethod
    def from_pypi_report(cls, report: Any) -> SecretReportSummary:
        raw_provider = str(getattr(report, "provider", ""))
        entries = tuple(
            SecretReportEntrySummary(
                name=str(item.name),
                status=str(item.status),
                required=bool(getattr(item, "required", False)),
                source_provider=(
                    extract_provider_scheme(str(item.source_provider))
                    if getattr(item, "source_provider", None)
                    else None
                ),
                default_applied=bool(getattr(item, "default_applied", False)),
                generated=bool(getattr(item, "generated", False)),
                as_path=bool(getattr(item, "as_path", False)),
            )
            for item in getattr(report, "secrets", ())
        )
        raw_scope = getattr(report, "scope", None)
        return cls(
            provider_scheme=extract_provider_scheme(raw_provider) or "",
            profile=str(getattr(report, "profile", "default")),
            secrets=entries,
            scope=None if raw_scope is None else str(raw_scope),
        )

    @classmethod
    def from_native_report(cls, report: Any) -> SecretReportSummary:
        entries = tuple(
            SecretReportEntrySummary(
                name=str(item.name),
                status=str(item.status),
                required=bool(item.required),
                source_provider=(
                    extract_provider_scheme(str(item.source_provider))
                    if item.source_provider is not None
                    else None
                ),
                default_applied=bool(item.default_applied),
                generated=bool(item.generated),
                as_path=bool(item.as_path),
            )
            for item in report.secrets
        )
        return cls(
            provider_scheme=extract_provider_scheme(str(report.provider_scheme)) or "",
            profile=str(report.profile),
            secrets=entries,
            scope=None if report.scope is None else str(report.scope),
        )


def _raise_invalid(message: str) -> NoReturn:
    from parru.session import SessionErrorCode, WarmSessionProtocolError

    raise WarmSessionProtocolError(SessionErrorCode.INVALID_INPUT, message)


def _raise_not_initialized(message: str) -> NoReturn:
    from parru.session import SessionErrorCode, WarmSessionProtocolError

    raise WarmSessionProtocolError(SessionErrorCode.NOT_INITIALIZED, message)


def _opt_str(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        _raise_invalid(f"{field_name} must be str or None")
    return value


def _validate_no_control_chars(value: str | None, field_name: str) -> None:
    if value is not None and any(ch in value for ch in _CONTROL_CHARS):
        _raise_invalid(f"{field_name} must not contain control characters")


def _validate_retry_max_attempts(value: int | None) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or not (1 <= value <= 10):
        _raise_invalid("retry_max_attempts must be an integer between 1 and 10")


def _require_pypi_secretspec() -> Any:
    if not pypi_secretspec_available():
        _raise_not_initialized(
            "PyPI secretspec package is not installed; install `secretspec>=0.22.0`"
        )
    return importlib.import_module("secretspec")


def pypi_secretspec_available() -> bool:
    """Return True when the PyPI ``secretspec`` package is importable."""
    return importlib.util.find_spec("secretspec") is not None


def pypi_secretspec_abi_version() -> str | None:
    """Return PyPI ``secretspec.abi_version()`` when installed, else ``None``."""
    if not pypi_secretspec_available():
        return None
    ss = importlib.import_module("secretspec")
    abi_fn = getattr(ss, "abi_version", None)
    if callable(abi_fn):
        return str(abi_fn())
    return None


def extract_provider_scheme(provider: str | None) -> str | None:
    """Extract a credential-free, path-free scheme token from a provider specification."""
    if provider is None:
        return None
    trimmed = provider.strip()
    if not trimmed:
        return None
    scheme = trimmed.split(":", 1)[0]
    if scheme and all(ch in _VALID_SCHEME_CHARS for ch in scheme):
        return scheme.lower()
    return "custom"


def sanitize_secretspec_error(exc: Exception) -> str:
    """Convert any ``secretspec`` exception into a leak-free diagnostic message."""
    missing = getattr(exc, "missing", None)
    if isinstance(missing, (list, tuple)) and missing:
        names = ", ".join(str(name) for name in missing)
        return f"missing required secret(s): {names}"
    kind = getattr(exc, "kind", None)
    if isinstance(kind, str) and kind:
        return f"secretspec error ({kind})"
    return "secretspec resolution failed"


def toml_to_inline_spec_v2(toml_source: str) -> dict[str, Any]:
    """Convert a ``secretspec.toml`` string into an inline-spec v2 dictionary.

    In ``secretspec.toml``, secret entries sit directly under ``[profiles.<p>.<SECRET>]``
    while profile defaults sit under ``[profiles.<p>.defaults]``. Inline-spec v2 nests
    secret entries under ``profiles.<p>.secrets.<SECRET>``. Presence groups remain nested
    under ``required = {"at_least_one": [...], "exactly_one": [...]}`` in both formats.
    """
    try:
        parsed = tomllib.loads(toml_source)
    except tomllib.TOMLDecodeError:
        _raise_invalid("invalid secretspec TOML syntax")
    if not isinstance(parsed, dict):
        _raise_invalid("secretspec TOML root must be a table")

    project = parsed.get("project")
    if not isinstance(project, dict) or not isinstance(project.get("name"), str):
        _raise_invalid("secretspec TOML must define [project] with string name")

    profiles_raw = parsed.get("profiles")
    if not isinstance(profiles_raw, dict):
        _raise_invalid("secretspec TOML must define [profiles]")

    inline: dict[str, Any] = {"project": dict(project)}
    if "defaults" in parsed and parsed["defaults"] is not None:
        if not isinstance(parsed["defaults"], dict):
            _raise_invalid("secretspec TOML [defaults] must be a table")
        inline["defaults"] = dict(parsed["defaults"])
    if "providers" in parsed and parsed["providers"] is not None:
        if not isinstance(parsed["providers"], dict):
            _raise_invalid("secretspec TOML [providers] must be a table")
        inline["providers"] = dict(parsed["providers"])
    if "scopes" in parsed and parsed["scopes"] is not None:
        if not isinstance(parsed["scopes"], dict):
            _raise_invalid("secretspec TOML [scopes] must be a table")
        inline["scopes"] = dict(parsed["scopes"])

    inline_profiles: dict[str, Any] = {}
    for profile_name, profile_table in profiles_raw.items():
        if not isinstance(profile_table, dict):
            _raise_invalid(f"profile {profile_name!r} must be a table")
        profile_entry: dict[str, Any] = {}
        secrets_map: dict[str, Any] = {}
        for key, value in profile_table.items():
            if key == "defaults":
                if not isinstance(value, dict):
                    _raise_invalid(f"profile {profile_name!r} defaults must be a table")
                profile_entry["defaults"] = dict(value)
            else:
                if not isinstance(value, dict):
                    _raise_invalid(f"secret declaration {key!r} must be a table")
                secrets_map[key] = dict(value)
        profile_entry["secrets"] = secrets_map
        inline_profiles[profile_name] = profile_entry
    inline["profiles"] = inline_profiles
    return inline


def _inline_spec_has_extends(inline_spec: Mapping[str, Any] | None) -> bool:
    if inline_spec is None:
        return False
    project = inline_spec.get("project")
    if not isinstance(project, Mapping):
        return False
    extends = project.get("extends")
    return isinstance(extends, list) and len(extends) > 0


def _policy_map(
    policies: Sequence[SecretPolicySpec] | None,
    report: SecretReportSummary | None,
    present_names: Sequence[str],
) -> dict[str, SecretPolicySpec]:
    from parru.session import SecretPolicySpec

    result: dict[str, SecretPolicySpec] = {}
    if policies is not None:
        for spec in policies:
            if spec.name in result:
                _raise_invalid(f"duplicate secret policy entry: {spec.name}")
            result[spec.name] = spec
        return result
    if report is not None:
        for entry in report.secrets:
            result[entry.name] = SecretPolicySpec(name=entry.name, required=entry.required)
    for name in present_names:
        result.setdefault(name, SecretPolicySpec(name=name, required=True))
    return result


def _enforce_report_preflight(
    report: SecretReportSummary,
    policies: Mapping[str, SecretPolicySpec],
    as_path_delivery: AsPathDeliveryMode,
    *,
    is_pure_pypi: bool,
) -> None:
    for entry in report.secrets:
        pe = policies.get(entry.name)
        if entry.as_path:
            if as_path_delivery == AsPathDeliveryMode.FORBIDDEN or not (
                pe is not None and pe.allow_as_path
            ):
                _raise_invalid(
                    f"as_path materialization is denied by policy for secret {entry.name}"
                )
            if is_pure_pypi and as_path_delivery == AsPathDeliveryMode.MEMORY_VAULT:
                _raise_not_initialized(
                    "as_path_delivery='memory_vault' requires compiled parru._native for "
                    "zero-disk RAM materialization; use native backend or explicitly opt into "
                    "'ephemeral_file_lease'"
                )
        if entry.generated and not (pe is not None and pe.allow_generation):
            _raise_invalid(f"secret generation is denied by policy for secret {entry.name}")


def _close_quietly(owner: Any | None) -> None:
    if owner is None:
        return
    close_fn = getattr(owner, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def _resolve_via_pypi_builder(
    builder: Any,
    *,
    policies: Sequence[SecretPolicySpec] | None,
    as_path_delivery: AsPathDeliveryMode,
    project: str | None = None,
    native_module: Any | None = None,
) -> HostSecretVault:
    raw_req = getattr(builder, "_request", None)
    if isinstance(raw_req, Mapping) and raw_req.get("no_values"):
        _raise_invalid("no_values=True builders cannot populate a HostSecretVault")

    try:
        raw_report = builder.report()
    except Exception as exc:
        _raise_invalid(sanitize_secretspec_error(exc))
    report_summary = SecretReportSummary.from_pypi_report(raw_report)
    declared_names = [entry.name for entry in report_summary.secrets]
    pol_map = _policy_map(policies, report_summary, declared_names)
    _enforce_report_preflight(
        report_summary,
        pol_map,
        as_path_delivery,
        is_pure_pypi=True,
    )

    try:
        resolved = builder.load()
    except Exception as exc:
        _raise_invalid(sanitize_secretspec_error(exc))

    try:
        return build_vault_from_pypi_resolved(
            resolved,
            policies=policies,
            as_path_delivery=as_path_delivery,
            project=project,
            report=report_summary,
            take_lease_ownership=True,
            native_module=native_module,
            auto_load_native=False,
        )
    except BaseException:
        _close_quietly(resolved)
        raise


def build_vault_from_pypi_resolved(
    resolved: Any,
    *,
    policies: Sequence[SecretPolicySpec] | None = None,
    as_path_delivery: AsPathDeliveryMode | str = AsPathDeliveryMode.FORBIDDEN,
    project: str | None = None,
    report: SecretReportSummary | None = None,
    take_lease_ownership: bool = True,
    native_module: Any | None = None,
    auto_load_native: bool = True,
) -> HostSecretVault:
    """Wrap an already-resolved PyPI ``secretspec.Resolved`` into a ``HostSecretVault``."""
    from parru.session import (
        HostSecretVault,
        _build_native_secret_policies,
        load_native_module,
    )

    delivery = AsPathDeliveryMode(as_path_delivery)

    profile = getattr(resolved, "profile", None)
    if not isinstance(profile, str) or not profile or any(ch in profile for ch in "\r\n\0 "):
        _raise_invalid("invalid secret profile name on resolved secretspec result")
    raw_secrets = getattr(resolved, "secrets", None)
    if not isinstance(raw_secrets, Mapping):
        _raise_invalid("resolved secretspec object must expose a `secrets` mapping")

    pol_map = _policy_map(policies, report, list(raw_secrets))
    bound_pairs: dict[str, bytes] = {}
    extra_redactions: list[bytes] = []

    for name, entry in raw_secrets.items():
        if not isinstance(name, str):
            _raise_invalid("secret name must be str")
        pe = pol_map.get(name)
        is_as_path = bool(getattr(entry, "as_path", False))
        value = getattr(entry, "value", None)
        path = getattr(entry, "path", None)
        source = str(getattr(entry, "source", ""))

        if value is None and path is None:
            _raise_invalid(
                f"resolved secret {name} has no value or path (no_values results are rejected)"
            )
        if source == "generated" and not (pe is not None and pe.allow_generation):
            _raise_invalid(f"secret generation is denied by policy for secret {name}")

        if is_as_path:
            if delivery == AsPathDeliveryMode.FORBIDDEN or not (
                pe is not None and pe.allow_as_path
            ):
                _raise_invalid(f"as_path materialization is denied by policy for secret {name}")
            if delivery == AsPathDeliveryMode.MEMORY_VAULT:
                _raise_not_initialized(
                    "as_path_delivery='memory_vault' cannot accept already-materialized PyPI "
                    "as_path files; use native backend or 'ephemeral_file_lease'"
                )
            if not isinstance(path, str) or not path:
                _raise_invalid(f"as_path secret {name} is missing a materialized path")
            try:
                raw_file_bytes = Path(path).read_bytes()
            except OSError:
                _raise_invalid(f"failed to read materialized as_path file for secret {name}")
            if raw_file_bytes and pe.redact_in_output:
                extra_redactions.append(raw_file_bytes)
            bound_pairs[name] = path.encode("utf-8")
        else:
            if not isinstance(value, str):
                _raise_invalid(f"inline secret {name} must expose a str value")
            bound_pairs[name] = value.encode("utf-8")

    # Enforce required secrets for explicit policies.
    final_policies: dict[str, SecretPolicySpec] = {}
    for spec_name, spec in pol_map.items():
        if spec_name not in bound_pairs:
            if spec.required:
                _raise_invalid(f"required secret is not available: {spec_name}")
            continue
        final_policies[spec_name] = spec

    # Only retain secrets that are permitted by policy map.
    filtered_pairs = {name: bound_pairs[name] for name in final_policies}

    raw_provider = getattr(resolved, "provider", None)
    provider_scheme = extract_provider_scheme(str(raw_provider)) if raw_provider else None
    raw_scope = getattr(resolved, "scope", None)
    scope = None if raw_scope is None else str(raw_scope)
    owner = resolved if take_lease_ownership else None

    mod = (
        native_module
        if native_module is not None
        else (load_native_module() if auto_load_native else None)
    )
    vault_cls = None if mod is None else getattr(mod, "PySecretVault", None)
    if vault_cls is not None and hasattr(vault_cls, "from_resolved_entries"):
        native_policies = _build_native_secret_policies(mod, list(final_policies.values()))
        try:
            native_vault = vault_cls.from_resolved_entries(
                profile,
                filtered_pairs,
                policies=native_policies,
                project=project,
                scope=scope,
                provider_scheme=provider_scheme,
                as_path_delivery=delivery.value,
                extra_redaction_patterns=extra_redactions,
            )
        except Exception as exc:
            _raise_invalid(str(exc))
        return HostSecretVault(
            profile=str(native_vault.profile),
            native_vault=native_vault,
            project=native_vault.project,
            scope=native_vault.scope,
            provider_scheme=native_vault.provider_scheme,
            as_path_delivery=delivery.value,
            secretspec_backend="pypi+native",
            report=report,
            pypi_resolved_owner=owner,
        )

    return HostSecretVault(
        profile=profile,
        fallback_secrets=filtered_pairs,
        fallback_policies=final_policies,
        project=project,
        scope=scope,
        provider_scheme=provider_scheme,
        as_path_delivery=delivery.value,
        secretspec_backend="pypi",
        report=report,
        pypi_resolved_owner=owner,
        extra_redaction_patterns=extra_redactions,
    )


@dataclass(frozen=True, slots=True)
class SecretSpecRuntimeConfig:
    """Host-side SecretSpec configuration convertible to either PyPI or native backends."""

    manifest_path: Path | str | None = None
    toml: str | None = None
    inline_spec: Mapping[str, Any] | None = None
    base_dir: Path | str | None = None
    builder: Any | None = None
    discover: bool = False
    profile: str = "default"
    provider: str | None = None
    scope: str | None = None
    reason: str | None = None
    caller: SecretSpecCallerContext | Any | None = None
    retry_max_attempts: int | None = None
    policies: tuple[SecretPolicySpec, ...] | None = None
    as_path_delivery: AsPathDeliveryMode = AsPathDeliveryMode.FORBIDDEN
    backend: SecretSpecBackend = SecretSpecBackend.AUTO

    def __post_init__(self) -> None:
        if not self.profile or any(ch in self.profile for ch in (*_CONTROL_CHARS, " ")):
            _raise_invalid("invalid secret profile name")
        _validate_no_control_chars(self.scope, "scope")
        _validate_no_control_chars(self.provider, "provider")
        _validate_no_control_chars(self.reason, "reason")
        _validate_retry_max_attempts(self.retry_max_attempts)

        if self.policies is not None:
            seen: set[str] = set()
            for spec in self.policies:
                if spec.name in seen:
                    _raise_invalid(f"duplicate secret policy entry: {spec.name}")
                seen.add(spec.name)

        if self.caller is not None:
            normalized_caller = SecretSpecCallerContext.from_any(self.caller)
            object.__setattr__(self, "caller", normalized_caller)

        object.__setattr__(self, "as_path_delivery", AsPathDeliveryMode(self.as_path_delivery))
        object.__setattr__(self, "backend", SecretSpecBackend(self.backend))

        if self.policies is not None and not isinstance(self.policies, tuple):
            object.__setattr__(self, "policies", tuple(self.policies))

        explicit_count = (
            int(self.manifest_path is not None)
            + int(self.toml is not None)
            + int(self.inline_spec is not None)
        )
        if explicit_count > 1:
            _raise_invalid("supply at most one of manifest_path, toml, or inline_spec")
        if self.builder is None and explicit_count == 0 and not self.discover:
            _raise_invalid("supply manifest_path, toml, inline_spec, builder, or set discover=True")
        if (self.toml is not None or self.inline_spec is not None) and self.base_dir is None:
            _raise_invalid("base_dir is required when using toml or inline_spec")

    @classmethod
    def from_manifest(
        cls,
        manifest_path: Path | str,
        *,
        profile: str = "default",
        provider: str | None = None,
        scope: str | None = None,
        reason: str | None = None,
        caller: SecretSpecCallerContext | Any | None = None,
        retry_max_attempts: int | None = None,
        policies: Sequence[SecretPolicySpec] | None = None,
        as_path_delivery: AsPathDeliveryMode | str = AsPathDeliveryMode.FORBIDDEN,
        backend: SecretSpecBackend | str = SecretSpecBackend.AUTO,
    ) -> SecretSpecRuntimeConfig:
        return cls(
            manifest_path=manifest_path,
            profile=profile,
            provider=provider,
            scope=scope,
            reason=reason,
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=None if policies is None else tuple(policies),
            as_path_delivery=AsPathDeliveryMode(as_path_delivery),
            backend=SecretSpecBackend(backend),
        )

    @classmethod
    def from_toml(
        cls,
        toml: str,
        base_dir: Path | str,
        *,
        profile: str = "default",
        provider: str | None = None,
        scope: str | None = None,
        reason: str | None = None,
        caller: SecretSpecCallerContext | Any | None = None,
        retry_max_attempts: int | None = None,
        policies: Sequence[SecretPolicySpec] | None = None,
        as_path_delivery: AsPathDeliveryMode | str = AsPathDeliveryMode.FORBIDDEN,
        backend: SecretSpecBackend | str = SecretSpecBackend.AUTO,
    ) -> SecretSpecRuntimeConfig:
        return cls(
            toml=toml,
            base_dir=base_dir,
            profile=profile,
            provider=provider,
            scope=scope,
            reason=reason,
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=None if policies is None else tuple(policies),
            as_path_delivery=AsPathDeliveryMode(as_path_delivery),
            backend=SecretSpecBackend(backend),
        )

    @classmethod
    def from_inline_spec(
        cls,
        inline_spec: Mapping[str, Any],
        base_dir: Path | str,
        *,
        profile: str = "default",
        provider: str | None = None,
        scope: str | None = None,
        reason: str | None = None,
        caller: SecretSpecCallerContext | Any | None = None,
        retry_max_attempts: int | None = None,
        policies: Sequence[SecretPolicySpec] | None = None,
        as_path_delivery: AsPathDeliveryMode | str = AsPathDeliveryMode.FORBIDDEN,
        backend: SecretSpecBackend | str = SecretSpecBackend.AUTO,
    ) -> SecretSpecRuntimeConfig:
        return cls(
            inline_spec=dict(inline_spec),
            base_dir=base_dir,
            profile=profile,
            provider=provider,
            scope=scope,
            reason=reason,
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=None if policies is None else tuple(policies),
            as_path_delivery=AsPathDeliveryMode(as_path_delivery),
            backend=SecretSpecBackend(backend),
        )

    @classmethod
    def from_pypi_builder(
        cls,
        builder: Any,
        *,
        policies: Sequence[SecretPolicySpec] | None = None,
        as_path_delivery: AsPathDeliveryMode | str = AsPathDeliveryMode.FORBIDDEN,
        retry_max_attempts: int | None = None,
        backend: SecretSpecBackend | str = SecretSpecBackend.AUTO,
    ) -> SecretSpecRuntimeConfig:
        """Capture configuration from a PyPI ``secretspec.SecretSpec.builder()`` without loading."""
        if not callable(getattr(builder, "report", None)) or not callable(
            getattr(builder, "load", None)
        ):
            _raise_invalid("builder must expose callable `report()` and `load()` methods")

        raw_req = getattr(builder, "_request", None)
        req: Mapping[str, Any] = raw_req if isinstance(raw_req, Mapping) else {}
        if req.get("no_values"):
            _raise_invalid("no_values=True builders cannot populate a HostSecretVault")

        raw_inline = getattr(builder, "_inline", None)
        inline_spec: dict[str, Any] | None = None
        base_dir: str | None = None
        manifest_path: str | None = None
        if (
            isinstance(raw_inline, tuple)
            and len(raw_inline) == 2
            and isinstance(raw_inline[0], Mapping)
        ):
            inline_spec = dict(raw_inline[0])
            base_dir = str(raw_inline[1])
        elif isinstance(req.get("path"), (str, Path)):
            manifest_path = str(req["path"])

        raw_caller = req.get("caller")
        caller = None if raw_caller is None else SecretSpecCallerContext.from_any(raw_caller)
        profile = req.get("profile")
        return cls(
            manifest_path=manifest_path,
            inline_spec=inline_spec,
            base_dir=base_dir,
            builder=builder,
            discover=(manifest_path is None and inline_spec is None),
            profile=str(profile) if isinstance(profile, str) and profile else "default",
            provider=_opt_str(req.get("provider"), "provider"),
            scope=_opt_str(req.get("scope"), "scope"),
            reason=_opt_str(req.get("reason"), "reason"),
            caller=caller,
            retry_max_attempts=retry_max_attempts,
            policies=None if policies is None else tuple(policies),
            as_path_delivery=AsPathDeliveryMode(as_path_delivery),
            backend=SecretSpecBackend(backend),
        )

    def to_dict(self, *, include_provider: bool = False) -> dict[str, Any]:
        """Serialize configuration to a JSON-safe dictionary.

        ``include_provider`` defaults to ``False`` so serialized configs never
        persist credentialed provider URIs accidentally (only ``provider_scheme``).
        """
        data: dict[str, Any] = {
            "discover": self.discover,
            "profile": self.profile,
            "as_path_delivery": self.as_path_delivery.value,
            "backend": self.backend.value,
        }
        if self.manifest_path is not None:
            data["manifest_path"] = str(self.manifest_path)
        if self.toml is not None:
            data["toml"] = self.toml
        if self.inline_spec is not None:
            data["inline_spec"] = dict(self.inline_spec)
        if self.base_dir is not None:
            data["base_dir"] = str(self.base_dir)
        if include_provider and self.provider is not None:
            data["provider"] = self.provider
        else:
            scheme = extract_provider_scheme(self.provider)
            if scheme is not None:
                data["provider_scheme"] = scheme
        if self.scope is not None:
            data["scope"] = self.scope
        if self.reason is not None:
            data["reason"] = self.reason
        if isinstance(self.caller, SecretSpecCallerContext):
            data["caller"] = self.caller.to_dict()
        if self.retry_max_attempts is not None:
            data["retry_max_attempts"] = self.retry_max_attempts
        if self.policies is not None:
            data["policies"] = [
                {
                    "name": p.name,
                    "required": p.required,
                    "allow_guest_read_only_bytes": p.allow_guest_read_only_bytes,
                    "allow_as_path": p.allow_as_path,
                    "allow_generation": p.allow_generation,
                    "allowed_headers": list(p.allowed_headers),
                    "redact_in_output": p.redact_in_output,
                }
                for p in self.policies
            ]
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SecretSpecRuntimeConfig:
        """Parse and validate a ``SecretSpecRuntimeConfig`` from a mapping."""
        unknown = set(data) - _CONFIG_ALLOWED_KEYS
        if unknown:
            _raise_invalid(f"unknown SecretSpecRuntimeConfig field(s): {sorted(unknown)}")
        from parru.session import SecretPolicySpec

        raw_policies = data.get("policies")
        policies: tuple[SecretPolicySpec, ...] | None = None
        if raw_policies is not None:
            if not isinstance(raw_policies, Sequence) or isinstance(raw_policies, (str, bytes)):
                _raise_invalid("policies must be a sequence of policy objects or mappings")
            parsed_policies: list[SecretPolicySpec] = []
            for item in raw_policies:
                if isinstance(item, SecretPolicySpec):
                    parsed_policies.append(item)
                elif isinstance(item, Mapping):
                    parsed_policies.append(
                        SecretPolicySpec(
                            name=str(item["name"]),
                            required=bool(item.get("required", True)),
                            allow_guest_read_only_bytes=bool(
                                item.get("allow_guest_read_only_bytes", False)
                            ),
                            allowed_headers=tuple(str(h) for h in item.get("allowed_headers", ())),
                            redact_in_output=bool(item.get("redact_in_output", True)),
                            allow_as_path=bool(item.get("allow_as_path", False)),
                            allow_generation=bool(item.get("allow_generation", False)),
                        )
                    )
                else:
                    _raise_invalid("each policy entry must be a SecretPolicySpec or mapping")
            policies = tuple(parsed_policies)

        raw_inline = data.get("inline_spec")
        inline_spec = dict(raw_inline) if isinstance(raw_inline, Mapping) else None
        if raw_inline is not None and inline_spec is None:
            _raise_invalid("inline_spec must be a mapping")

        raw_caller = data.get("caller")
        caller = None if raw_caller is None else SecretSpecCallerContext.from_any(raw_caller)

        return cls(
            manifest_path=data.get("manifest_path"),
            toml=_opt_str(data.get("toml"), "toml"),
            inline_spec=inline_spec,
            base_dir=data.get("base_dir"),
            discover=bool(data.get("discover", False)),
            profile=str(data.get("profile", "default")),
            provider=_opt_str(data.get("provider"), "provider"),
            scope=_opt_str(data.get("scope"), "scope"),
            reason=_opt_str(data.get("reason"), "reason"),
            caller=caller,
            retry_max_attempts=data.get("retry_max_attempts"),
            policies=policies,
            as_path_delivery=AsPathDeliveryMode(
                data.get("as_path_delivery", AsPathDeliveryMode.FORBIDDEN)
            ),
            backend=SecretSpecBackend(data.get("backend", SecretSpecBackend.AUTO)),
        )

    def _project_name(self) -> str | None:
        if self.inline_spec is not None:
            proj = self.inline_spec.get("project")
            if isinstance(proj, Mapping) and isinstance(proj.get("name"), str):
                return str(proj["name"])
        if self.toml is not None:
            with contextlib.suppress(tomllib.TOMLDecodeError):
                parsed = tomllib.loads(self.toml)
                proj = parsed.get("project")
                if isinstance(proj, Mapping) and isinstance(proj.get("name"), str):
                    return str(proj["name"])
        return None

    def _select_backend(self, native_module: Any | None) -> tuple[SecretSpecBackend, Any | None]:
        from parru.session import load_native_module

        mod = native_module if native_module is not None else load_native_module()
        vault_cls = None if mod is None else getattr(mod, "PySecretVault", None)
        has_native_spec = vault_cls is not None and hasattr(
            vault_cls, "from_secretspec_inline_spec"
        )
        has_extends = _inline_spec_has_extends(self.inline_spec)

        if self.backend == SecretSpecBackend.PYPI:
            return (SecretSpecBackend.PYPI, native_module)
        if self.backend == SecretSpecBackend.NATIVE:
            if not has_native_spec:
                _raise_not_initialized(
                    "native secretspec backend requires compiled parru._native extension"
                )
            if self.discover and (
                self.manifest_path is None and self.toml is None and self.inline_spec is None
            ):
                _raise_invalid(
                    "discover=True requires PyPI secretspec backend or an explicit manifest_path"
                )
            if has_extends:
                _raise_invalid(
                    "inline secretspec with project.extends requires a manifest path "
                    "or PyPI secretspec backend"
                )
            return (SecretSpecBackend.NATIVE, mod)

        # AUTO mode: prefer native when compiled and compatible (e.g. for zero-disk RAM
        # memory_vault and RetryPolicy); route discover / inline project.extends / no-native
        # seamlessly to PyPI secretspec.
        if (
            self.manifest_path is None
            and self.toml is None
            and self.inline_spec is None
            and self.discover
        ):
            return (SecretSpecBackend.PYPI, native_module)
        if has_extends:
            return (SecretSpecBackend.PYPI, native_module)
        if has_native_spec:
            return (SecretSpecBackend.NATIVE, mod)
        if pypi_secretspec_available() or self.builder is not None:
            return (SecretSpecBackend.PYPI, native_module)
        _raise_not_initialized(
            "live secretspec loading requires compiled parru._native or PyPI `secretspec>=0.22.0`"
        )

    def to_pypi_builder(self) -> Any:
        """Build a configured PyPI ``secretspec.SecretSpec.builder()`` for this config."""
        if self.builder is not None:
            return self.builder
        ss = _require_pypi_secretspec()
        builder = ss.SecretSpec.builder()
        if self.manifest_path is not None:
            builder = builder.with_path(str(self.manifest_path))
        elif self.toml is not None:
            assert self.base_dir is not None  # noqa: S101
            builder = builder.with_inline_spec(
                toml_to_inline_spec_v2(self.toml), str(self.base_dir)
            )
        elif self.inline_spec is not None:
            assert self.base_dir is not None  # noqa: S101
            builder = builder.with_inline_spec(dict(self.inline_spec), str(self.base_dir))
        if self.provider is not None:
            builder = builder.with_provider(self.provider)
        builder = builder.with_profile(self.profile)
        if self.scope is not None:
            builder = builder.with_scope(self.scope)
        if self.reason is not None:
            builder = builder.with_reason(self.reason)
        if isinstance(self.caller, SecretSpecCallerContext):
            builder = builder.with_caller(self.caller.to_pypi_caller())
        return builder

    def report(self, *, native_module: Any | None = None) -> SecretReportSummary:
        """Run a value-free, side-effect-free preflight report on the selected backend."""
        chosen, mod = self._select_backend(native_module)
        if chosen == SecretSpecBackend.PYPI:
            builder = self.to_pypi_builder()
            try:
                raw_report = builder.report()
            except Exception as exc:
                _raise_invalid(sanitize_secretspec_error(exc))
            return SecretReportSummary.from_pypi_report(raw_report)

        if mod is None:
            _raise_not_initialized(
                "native secretspec backend requires compiled parru._native extension"
            )
        vault_cls = mod.PySecretVault
        inline_json = None if self.inline_spec is None else json.dumps(dict(self.inline_spec))
        caller_arg = (
            self.caller.to_pypi_caller()
            if (isinstance(self.caller, SecretSpecCallerContext) and pypi_secretspec_available())
            else self.caller
        )
        try:
            native_report = vault_cls.report_secretspec(
                manifest_path=None if self.manifest_path is None else str(self.manifest_path),
                toml=self.toml,
                inline_spec_json=inline_json,
                base_dir=None if self.base_dir is None else str(self.base_dir),
                profile=self.profile,
                provider=self.provider,
                scope=self.scope,
                reason=self.reason,
                caller=caller_arg,
                retry_max_attempts=self.retry_max_attempts,
            )
        except Exception as exc:
            _raise_invalid(str(exc))
        return SecretReportSummary.from_native_report(native_report)

    def schema_json(
        self,
        profile: str | None = None,
        *,
        native_module: Any | None = None,
    ) -> str:
        """Emit a value-free JSON Schema via ``parru._native``."""
        from parru.session import load_native_module

        mod = native_module if native_module is not None else load_native_module()
        vault_cls = None if mod is None else getattr(mod, "PySecretVault", None)
        if vault_cls is None or not hasattr(vault_cls, "schema_json_from_secretspec"):
            _raise_not_initialized("schema_json requires compiled parru._native extension")
        inline_json = None if self.inline_spec is None else json.dumps(dict(self.inline_spec))
        try:
            return str(
                vault_cls.schema_json_from_secretspec(
                    manifest_path=None if self.manifest_path is None else str(self.manifest_path),
                    toml=self.toml,
                    inline_spec_json=inline_json,
                    base_dir=None if self.base_dir is None else str(self.base_dir),
                    profile=profile,
                )
            )
        except Exception as exc:
            _raise_invalid(str(exc))

    @staticmethod
    def ipc_capabilities(*, native_module: Any | None = None) -> SecretSpecIpcInfoSummary:
        """Return ``secretspec-ipc = "=0.22.0"`` wire constants via ``parru._native``."""
        from parru.session import load_native_module

        mod = native_module if native_module is not None else load_native_module()
        vault_cls = None if mod is None else getattr(mod, "PySecretVault", None)
        if vault_cls is None or not hasattr(vault_cls, "ipc_capabilities"):
            _raise_not_initialized("ipc_capabilities requires compiled parru._native extension")
        info = vault_cls.ipc_capabilities()
        return SecretSpecIpcInfoSummary(
            wire_version=int(info.wire_version),
            max_frame_bytes=int(info.max_frame_bytes),
            min_frame_bytes=int(info.min_frame_bytes),
            max_in_flight=int(info.max_in_flight),
        )

    def build_vault(self, *, native_module: Any | None = None) -> HostSecretVault:
        """Resolve secrets under fail-closed policies into a ``HostSecretVault``."""
        from parru.session import HostSecretVault, _build_native_secret_policies

        chosen, mod = self._select_backend(native_module)
        if chosen == SecretSpecBackend.PYPI:
            builder = self.to_pypi_builder()
            return _resolve_via_pypi_builder(
                builder,
                policies=self.policies,
                as_path_delivery=self.as_path_delivery,
                project=self._project_name(),
                native_module=mod,
            )

        if mod is None:
            _raise_not_initialized(
                "native secretspec backend requires compiled parru._native extension"
            )
        vault_cls = mod.PySecretVault
        native_policies = _build_native_secret_policies(mod, self.policies)
        try:
            if self.manifest_path is not None:
                native_vault = vault_cls.from_secretspec(
                    str(self.manifest_path),
                    profile=self.profile,
                    provider=self.provider,
                    scope=self.scope,
                    reason=self.reason,
                    policies=native_policies,
                    caller=self.caller,
                    retry_max_attempts=self.retry_max_attempts,
                    as_path_delivery=self.as_path_delivery.value,
                )
            elif self.toml is not None:
                assert self.base_dir is not None  # noqa: S101
                native_vault = vault_cls.from_secretspec_toml(
                    self.toml,
                    str(self.base_dir),
                    profile=self.profile,
                    provider=self.provider,
                    scope=self.scope,
                    reason=self.reason,
                    policies=native_policies,
                    caller=self.caller,
                    retry_max_attempts=self.retry_max_attempts,
                    as_path_delivery=self.as_path_delivery.value,
                )
            elif self.inline_spec is not None:
                assert self.base_dir is not None  # noqa: S101
                native_vault = vault_cls.from_secretspec_inline_spec(
                    json.dumps(dict(self.inline_spec)),
                    str(self.base_dir),
                    profile=self.profile,
                    provider=self.provider,
                    scope=self.scope,
                    reason=self.reason,
                    policies=native_policies,
                    caller=self.caller,
                    retry_max_attempts=self.retry_max_attempts,
                    as_path_delivery=self.as_path_delivery.value,
                )
            else:
                _raise_invalid("native secretspec backend requires an explicit source")
        except Exception as exc:
            _raise_invalid(str(exc))

        raw_report = getattr(native_vault, "report", None)
        report_summary = (
            None if raw_report is None else SecretReportSummary.from_native_report(raw_report)
        )
        return HostSecretVault(
            profile=str(native_vault.profile),
            native_vault=native_vault,
            project=native_vault.project,
            scope=native_vault.scope,
            provider_scheme=native_vault.provider_scheme,
            as_path_delivery=str(native_vault.as_path_delivery),
            secretspec_backend="native",
            report=report_summary,
        )

    @override
    def __repr__(self) -> str:
        source_kind = (
            "builder"
            if self.builder is not None
            else "manifest"
            if self.manifest_path is not None
            else "toml"
            if self.toml is not None
            else "inline_spec"
            if self.inline_spec is not None
            else "discover"
        )
        return (
            f"SecretSpecRuntimeConfig(source={source_kind!r}, profile={self.profile!r}, "
            f"provider_scheme={extract_provider_scheme(self.provider)!r}, "
            f"scope={self.scope!r}, as_path_delivery={self.as_path_delivery.value!r}, "
            f"backend={self.backend.value!r})"
        )
