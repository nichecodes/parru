"""Comprehensive, fast, hermetic unit tests for cython_build, secrets, daemon, and __main__."""

import base64
import hashlib
import json
import os
import stat
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any
lazy from collections.abc import Sequence

import pytest

from parru import __main__ as parru_main
from parru import cython_build, daemon
from parru._version import __version__
from parru.cython_build import (
    CythonToolchain,
    _base_clang_flags,
    _default_cache_dir,
    _detect_source_deps,
    _find_cython,
    _parse_clang_major,
    _strip_cython_cpp_exceptions,
    compile_c_shared_lib,
    compile_cython,
    parse_wasm_imports_exports,
)
from parru.daemon import (
    ParrudClient,
    ParrudConfig,
    ParrudError,
    _build_scrubbed_daemon_env,
    _ensure_private_dir_0700,
    _find_parrud_binary,
    _read_daemon_discovery,
    _verify_owner_only_mode,
)
from parru.secrets import (
    AsPathDeliveryMode,
    SecretReportEntrySummary,
    SecretReportSummary,
    SecretSpecBackend,
    SecretSpecCallerContext,
    SecretSpecRuntimeConfig,
    _enforce_report_preflight,
    build_vault_from_pypi_resolved,
    extract_provider_scheme,
    pypi_secretspec_available,
    sanitize_secretspec_error,
    toml_to_inline_spec_v2,
)
from parru.session import (
    HostRedactionStream,
    HostSecretVault,
    SecretPolicySpec,
    SessionErrorCode,
    WarmSessionProtocolError,
    load_native_module,
)


def _encode_uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _encode_name(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _encode_uleb(len(raw)) + raw


def _build_minimal_wasm(
    *,
    imports: Sequence[tuple[str, str, int, bytes]] = (),
    exports: Sequence[tuple[str, int, int]] = (),
) -> bytes:
    """Build a syntactically valid minimal core Wasm module binary."""
    buf = bytearray(b"\x00asm\x01\x00\x00\x00")
    if imports:
        sec = bytearray(_encode_uleb(len(imports)))
        for mod, name, kind, desc in imports:
            sec.extend(_encode_name(mod))
            sec.extend(_encode_name(name))
            sec.append(kind)
            sec.extend(desc)
        buf.append(2)
        buf.extend(_encode_uleb(len(sec)))
        buf.extend(sec)
    if exports:
        sec = bytearray(_encode_uleb(len(exports)))
        for name, kind, idx in exports:
            sec.extend(_encode_name(name))
            sec.append(kind)
            sec.extend(_encode_uleb(idx))
        buf.append(7)
        buf.extend(_encode_uleb(len(sec)))
        buf.extend(sec)
    return bytes(buf)


def _fake_toolchain(root: Path) -> CythonToolchain:
    return CythonToolchain(
        repo_root=root,
        cython_exe=root / "bin" / "cython",
        clang=root / "bin" / "clang",
        clangxx=root / "bin" / "clang++",
        wasm_ld=root / "bin" / "wasm-ld",
        wasm_tools=root / "bin" / "wasm-tools",
        cpython_include=root / "inc" / "cpython",
        freestanding_include=root / "inc" / "freestanding",
        sysroot_include=root / "inc" / "sysroot",
        sysroot_cxx_include=root / "inc" / "sysroot_cxx",
        clang_resource_include=root / "inc" / "clang_res",
        numpy_include_dirs=(root / "inc" / "numpy",),
        scipy_pxd_dirs=(root / "inc" / "scipy",),
        cython_version="Cython version 3.3.2",
        clang_version="clang version 24.0.0git",
    )


# ---------------------------------------------------------------------------
# parru.cython_build unit tests
# ---------------------------------------------------------------------------


def test_cython_helpers_dep_detection_and_cpp_exception_stripping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _parse_clang_major("Debian clang version 24.0.0git") == 24
    assert _parse_clang_major("not a compiler banner") == 0

    assert _detect_source_deps("def f(int x): return x + 1\n") == (False, False, False)
    assert _detect_source_deps("cimport numpy as np\n") == (True, False, False)
    assert _detect_source_deps("from numpy cimport ndarray\n") == (True, False, False)
    assert _detect_source_deps(
        "# distutils: language = c++\nfrom scipy.linalg cimport cython_blas\n"
    ) == (False, True, True)

    cpp_src = (
        "static void __Pyx_CppExn2PyErr() {\n"
        "  try { throw; } catch (...) {}\n"
        "}\n"
        "void helper() {\n"
        "    try {\n"
        "        work();\n"
        "    } catch (const std::exception& e) {\n"
        "        __Pyx_CppExn2PyErr();\n"
        "    }\n"
        "}\n"
    )
    stripped = _strip_cython_cpp_exceptions(cpp_src)
    assert "throw;" not in stripped
    assert "/* -fno-exceptions Wasm64 */" in stripped
    assert "    if (1) {" in stripped
    assert "    } else if (0) {" in stripped

    tc = _fake_toolchain(tmp_path)
    monkeypatch.delenv("PARRU_CYTHON_CACHE", raising=False)
    assert _default_cache_dir(tc) == tmp_path / "target" / "cython-cache"
    monkeypatch.setenv("PARRU_CYTHON_CACHE", "")
    assert _default_cache_dir(tc) == tmp_path / "target" / "cython-cache"
    monkeypatch.setenv("PARRU_CYTHON_CACHE", str(tmp_path / "custom-cache"))
    assert _default_cache_dir(tc) == tmp_path / "custom-cache"

    # _find_cython env / explicit / missing failure.
    fake_cy = tmp_path / "my-cython"
    fake_cy.write_text("#!/bin/sh\n", encoding="utf-8")
    assert _find_cython(tmp_path, explicit=fake_cy) == fake_cy
    monkeypatch.setenv("PARRU_CYTHON", str(fake_cy))
    assert _find_cython(tmp_path) == fake_cy
    monkeypatch.delenv("PARRU_CYTHON", raising=False)
    monkeypatch.setattr("parru.cython_build.shutil.which", lambda _name: None)
    with pytest.raises(FileNotFoundError, match="Cython executable not found"):
        _find_cython(tmp_path / "empty-repo")


def test_parse_wasm_imports_exports_all_kinds_and_invalid_inputs() -> None:
    wasm = _build_minimal_wasm(
        imports=[
            ("env", "py_fn", 0, _encode_uleb(0)),  # func
            ("env", "tbl", 1, b"\x70\x00" + _encode_uleb(1)),  # table (no max)
            ("env", "memory", 2, b"\x01" + _encode_uleb(1) + _encode_uleb(16)),  # mem (min+max)
            ("env", "stack_ptr", 3, b"\x7e\x01"),  # global i64 mut
            ("env", "tag0", 4, b"\x00" + _encode_uleb(0)),  # tag
        ],
        exports=[
            ("PyInit_fast", 0, 0),
            ("add_i64", 0, 1),
        ],
    )
    imports, exports = parse_wasm_imports_exports(wasm)
    assert imports == ("env.py_fn", "env.tbl", "env.memory", "env.stack_ptr", "env.tag0")
    assert exports == ("PyInit_fast", "add_i64")

    with pytest.raises(ValueError, match="not a core Wasm module"):
        parse_wasm_imports_exports(b"not-wasm-bytes")

    bad_kind_wasm = _build_minimal_wasm(imports=[("env", "bad", 99, b"\x00")])
    with pytest.raises(ValueError, match="unknown import kind 99"):
        parse_wasm_imports_exports(bad_kind_wasm)


def test_base_clang_flags_scalar_simd_c_and_cpp(tmp_path: Path) -> None:
    tc = _fake_toolchain(tmp_path)
    c_scalar = _base_clang_flags(
        tc,
        language="c",
        simd128=False,
        optimize="-O2",
        include_dirs=(tmp_path / "extra_inc",),
        defines=("FOO=1",),
        visibility="hidden",
        include_python=True,
        include_numpy=True,
    )
    assert "--target=wasm64-unknown-unknown" in c_scalar
    assert "-fPIC" in c_scalar
    assert "-mno-simd128" in c_scalar
    assert "-mno-relaxed-simd" in c_scalar
    assert "-msimd128" not in c_scalar
    assert "-std=c11" in c_scalar
    assert "-DPARRU_EXT_MODULE=1" in c_scalar
    assert "-DNPY_NO_DEPRECATED_API=NPY_2_0_API_VERSION" in c_scalar
    assert "-DFOO=1" in c_scalar
    assert f"-I{tmp_path / 'extra_inc'}" in c_scalar

    cpp_simd = _base_clang_flags(
        tc,
        language="c++",
        simd128=True,
        optimize="-O3",
        include_dirs=(),
        defines=(),
        visibility="default",
        include_python=False,
        include_numpy=False,
    )
    assert "-msimd128" in cpp_simd
    assert "-mno-relaxed-simd" in cpp_simd
    assert "-std=c++17" in cpp_simd
    assert "-fno-exceptions" in cpp_simd
    assert "-fno-rtti" in cpp_simd
    assert "-DPARRU_EXT_MODULE=1" not in cpp_simd
    assert "-DNPY_NO_DEPRECATED_API=NPY_2_0_API_VERSION" not in cpp_simd


def test_compile_cython_and_shared_lib_validation_cache_determinism_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tc = _fake_toolchain(tmp_path)
    cache_dir = tmp_path / "cy-cache"

    # Invalid module / library names fail closed BEFORE invoking toolchain.
    for bad_mod in ("", "1bad", "a..b", "foo-bar", "../evil", "a/b", "pkg.1sub"):
        with pytest.raises(ValueError, match="invalid Cython module name"):
            compile_cython(
                "def f(): return 1\n",
                bad_mod,
                toolchain=tc,
                cache_dir=cache_dir,
                allow_host_compiler=True,
            )
    for bad_lib in ("", "../evil", "dir/lib", "bad space", "a$b"):
        with pytest.raises(ValueError, match="invalid shared library name"):
            compile_c_shared_lib(
                "int f(void) { return 1; }",
                bad_lib,
                toolchain=tc,
                allow_host_compiler=True,
            )

    # Hermetic pipeline mock executing real cache key hashing, temp layout, and Wasm parsing.
    sample_wasm = _build_minimal_wasm(
        imports=[("env", "PyModule_Create2", 0, _encode_uleb(0))],
        exports=[("PyInit_myext", 0, 0)],
    )
    invocations: list[list[str]] = []
    fail_stage: dict[str, str | None] = {"tool": None}

    def _fake_run_tool(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        invocations.append(list(cmd))
        tool = Path(cmd[0]).name
        if fail_stage["tool"] == tool:
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr=f"{tool} synthetic failure"
            )
        if tool == "cython":
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_text("/* generated cython */\n", encoding="utf-8")
        elif tool in ("clang", "clang++"):
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_bytes(b"FAKE_OBJ")
        elif tool == "wasm-ld":
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_bytes(sample_wasm)
        elif tool == "wasm-tools":
            pass
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(cython_build, "_run_tool", _fake_run_tool)

    # First build populates cache.
    art1 = compile_cython(
        "def add(int a, int b): return a + b\n",
        "pkg.myext",
        compiler_directives={"boundscheck": False},
        toolchain=tc,
        cache_dir=cache_dir,
        allow_host_compiler=True,
    )
    assert art1.cache_hit is False
    assert art1.init_symbol == "PyInit_myext"
    assert art1.wasm_sha256 == hashlib.sha256(sample_wasm).hexdigest()
    assert art1.exports == ("PyInit_myext",)
    assert art1.imports == ("env.PyModule_Create2",)
    assert art1.isa_extensions == ()
    assert len(invocations) == 4  # cython, clang, wasm-ld, wasm-tools

    # Identical call hits cache deterministically with zero tool invocations!
    invocations.clear()
    art2 = compile_cython(
        "def add(int a, int b): return a + b\n",
        "pkg.myext",
        compiler_directives={"boundscheck": False},
        toolchain=tc,
        cache_dir=cache_dir,
        allow_host_compiler=True,
    )
    assert art2.cache_hit is True
    assert art2.wasm_sha256 == art1.wasm_sha256
    assert invocations == []

    # Changing simd128 or directives invalidates cache key and triggers rebuild.
    art_simd = compile_cython(
        "def add(int a, int b): return a + b\n",
        "pkg.myext",
        compiler_directives={"boundscheck": False},
        simd128=True,
        toolchain=tc,
        cache_dir=cache_dir,
        allow_host_compiler=True,
    )
    assert art_simd.cache_hit is False
    assert art_simd.isa_extensions == ("simd128",)
    assert any("--features=memory64,-gc,simd," in " ".join(c) for c in invocations)

    # Error reporting at every pipeline stage.
    for stage, pattern in (
        ("cython", "Cython compilation failed"),
        ("clang", "Clang Wasm64 compilation failed"),
        ("wasm-ld", "wasm-ld link failed"),
        ("wasm-tools", "wasm-tools validate failed"),
    ):
        fail_stage["tool"] = stage
        with pytest.raises(RuntimeError, match=pattern):
            compile_cython(
                f"def fail_{stage.replace('-', '_')}(): return 0\n",
                "failmod",
                toolchain=tc,
                cache_dir=cache_dir,
                allow_host_compiler=True,
            )
    fail_stage["tool"] = None

    # compile_c_shared_lib builds + caches + supports explicit exported_symbols.
    invocations.clear()
    lib1 = compile_c_shared_lib(
        "int add(int a, int b) { return a + b; }\n",
        "mathlib",
        exported_symbols=("add",),
        toolchain=tc,
        cache_dir=cache_dir,
        allow_host_compiler=True,
    )
    assert lib1.cache_hit is False
    assert any("--export=add" in c for c in invocations)
    invocations.clear()
    lib2 = compile_c_shared_lib(
        "int add(int a, int b) { return a + b; }\n",
        "mathlib",
        exported_symbols=("add",),
        toolchain=tc,
        cache_dir=cache_dir,
        allow_host_compiler=True,
    )
    assert lib2.cache_hit is True
    assert invocations == []


# ---------------------------------------------------------------------------
# parru.secrets & HostRedactionStream / HostSecretVault unit tests
# ---------------------------------------------------------------------------


def test_secrets_caller_scheme_sanitizer_and_toml_conversion() -> None:
    caller = SecretSpecCallerContext(name="parru", version=__version__, operation="eval")
    assert caller.to_dict() == {"name": "parru", "version": __version__, "operation": "eval"}
    assert SecretSpecCallerContext.from_any(caller) is caller
    assert SecretSpecCallerContext.from_any({"name": "agent", "resource": "ws1"}).name == "agent"

    with pytest.raises(WarmSessionProtocolError, match=r"caller\.name must be non-empty"):
        SecretSpecCallerContext(name="   ")
    with pytest.raises(WarmSessionProtocolError, match="control characters"):
        SecretSpecCallerContext(name="bad\nname")
    with pytest.raises(WarmSessionProtocolError, match=r"caller\.name must be str"):
        SecretSpecCallerContext.from_any({"name": 123})

    assert extract_provider_scheme(None) is None
    assert extract_provider_scheme("   ") is None
    assert extract_provider_scheme("dotenv:/secret/path/.env") == "dotenv"
    assert extract_provider_scheme("vault:https://root:TOPSECRET@vault.local") == "vault"
    assert extract_provider_scheme("ENV") == "env"
    assert extract_provider_scheme("bad scheme!") == "custom"

    class _MissingErr(Exception):
        missing = ("API_KEY", "DB_PASS")

    class _KindErr(Exception):
        kind = "provider_unavailable"

    assert sanitize_secretspec_error(_MissingErr("RAW_SECRET")) == (
        "missing required secret(s): API_KEY, DB_PASS"
    )
    assert sanitize_secretspec_error(_KindErr("RAW_SECRET")) == (
        "secretspec error (provider_unavailable)"
    )
    assert sanitize_secretspec_error(RuntimeError("sk-live-SUPERSECRET")) == (
        "secretspec resolution failed"
    )

    inline = toml_to_inline_spec_v2(
        """
[project]
name = "demo"
revision = "1.0"

[defaults]
provider = "env"

[profiles.default.defaults]
required = true

[profiles.default.API_KEY]
description = "API token"
required = true
"""
    )
    assert inline["project"]["name"] == "demo"
    assert inline["profiles"]["default"]["defaults"] == {"required": True}
    assert "API_KEY" in inline["profiles"]["default"]["secrets"]

    with pytest.raises(WarmSessionProtocolError, match="invalid secretspec TOML syntax"):
        toml_to_inline_spec_v2("[unclosed")
    with pytest.raises(WarmSessionProtocolError, match=r"\[project\]"):
        toml_to_inline_spec_v2("[profiles.default]\n")
    with pytest.raises(WarmSessionProtocolError, match=r"\[profiles\]"):
        toml_to_inline_spec_v2('[project]\nname = "x"\n')


def test_secretspec_config_validation_sanitized_serialization_and_as_path_policy(
    tmp_path: Path,
) -> None:
    with pytest.raises(WarmSessionProtocolError, match="invalid secret profile name"):
        SecretSpecRuntimeConfig(discover=True, profile="bad profile")
    with pytest.raises(WarmSessionProtocolError, match="retry_max_attempts"):
        SecretSpecRuntimeConfig(discover=True, retry_max_attempts=0)
    with pytest.raises(WarmSessionProtocolError, match="retry_max_attempts"):
        SecretSpecRuntimeConfig(discover=True, retry_max_attempts=11)
    with pytest.raises(WarmSessionProtocolError, match="retry_max_attempts"):
        SecretSpecRuntimeConfig(discover=True, retry_max_attempts=True)
    with pytest.raises(WarmSessionProtocolError, match="at most one"):
        SecretSpecRuntimeConfig(
            manifest_path=tmp_path / "a.toml",
            toml="[project]\nname='x'\n[profiles.default]\n",
            base_dir=tmp_path,
        )
    with pytest.raises(WarmSessionProtocolError, match="supply manifest_path"):
        SecretSpecRuntimeConfig()
    with pytest.raises(WarmSessionProtocolError, match="base_dir is required"):
        SecretSpecRuntimeConfig(toml="[project]\nname='x'\n[profiles.default]\n")
    with pytest.raises(WarmSessionProtocolError, match="duplicate secret policy"):
        SecretSpecRuntimeConfig(
            discover=True,
            policies=(SecretPolicySpec(name="K"), SecretPolicySpec(name="K")),
        )

    # Credentialed provider URI is stripped from repr() and default to_dict().
    cfg = SecretSpecRuntimeConfig.from_manifest(
        tmp_path / "secretspec.toml",
        provider="vault:https://admin:SUPER_CRED_VALUE@vault.internal",
        scope="ci",
        retry_max_attempts=3,
        caller={"name": "parru-test"},
        policies=(SecretPolicySpec(name="API_KEY", required=True),),
    )
    assert "SUPER_CRED_VALUE" not in repr(cfg)
    assert str(tmp_path) not in repr(cfg)
    d = cfg.to_dict()
    assert "provider" not in d
    assert d["provider_scheme"] == "vault"
    assert d["as_path_delivery"] == "forbidden"

    # from_dict roundtrip & unknown key rejection.
    cfg_rt = SecretSpecRuntimeConfig.from_dict(
        {
            "manifest_path": str(tmp_path / "secretspec.toml"),
            "profile": "default",
            "policies": [{"name": "API_KEY", "required": True}],
        }
    )
    assert cfg_rt.as_path_delivery == AsPathDeliveryMode.FORBIDDEN
    assert cfg_rt.policies is not None
    assert cfg_rt.policies[0].name == "API_KEY"
    with pytest.raises(WarmSessionProtocolError, match="unknown SecretSpecRuntimeConfig field"):
        SecretSpecRuntimeConfig.from_dict({"discover": True, "bogus_key": 1})

    # Preflight denies as_path by default, denies pure-PyPI memory_vault, and denies generation.
    as_path_report = SecretReportSummary(
        provider_scheme="env",
        profile="default",
        secrets=(
            SecretReportEntrySummary(
                name="TLS_KEY",
                status="resolved",
                required=True,
                source_provider="env",
                default_applied=False,
                generated=False,
                as_path=True,
            ),
        ),
    )
    with pytest.raises(WarmSessionProtocolError, match="as_path materialization is denied"):
        _enforce_report_preflight(
            as_path_report,
            {"TLS_KEY": SecretPolicySpec(name="TLS_KEY", allow_as_path=False)},
            AsPathDeliveryMode.FORBIDDEN,
            is_pure_pypi=True,
        )
    with pytest.raises(WarmSessionProtocolError) as exc_info:
        _enforce_report_preflight(
            as_path_report,
            {"TLS_KEY": SecretPolicySpec(name="TLS_KEY", allow_as_path=True)},
            AsPathDeliveryMode.MEMORY_VAULT,
            is_pure_pypi=True,
        )
    assert exc_info.value.code == SessionErrorCode.NOT_INITIALIZED

    gen_report = SecretReportSummary(
        provider_scheme="env",
        profile="default",
        secrets=(
            SecretReportEntrySummary(
                name="GEN_TOK",
                status="resolved",
                required=True,
                source_provider="env",
                default_applied=False,
                generated=True,
                as_path=False,
            ),
        ),
    )
    with pytest.raises(WarmSessionProtocolError, match="secret generation is denied"):
        _enforce_report_preflight(
            gen_report,
            {"GEN_TOK": SecretPolicySpec(name="GEN_TOK", allow_generation=False)},
            AsPathDeliveryMode.FORBIDDEN,
            is_pure_pypi=True,
        )


def test_secrets_ephemeral_lease_redaction_and_revocation(tmp_path: Path) -> None:
    lease_file = tmp_path / "ephemeral_key.pem"
    pem_body = "-----BEGIN TEST MATERIAL-----\nUNIT_PEM_MATERIAL_999\n-----END-----\n"
    lease_file.write_text(pem_body, encoding="utf-8")

    @dataclass
    class _FakeEntry:
        value: str | None = None
        path: str | None = None
        as_path: bool = False
        source: str = "provider"

    class _FakeResolved:
        profile = "prod"
        provider = "env"
        scope = None

        def __init__(self) -> None:
            self.closed = 0
            self.secrets = {
                "CERT_FILE": _FakeEntry(path=str(lease_file), as_path=True),
                "API_KEY": _FakeEntry(value="sk-unit-secret-value-42"),
            }

        def close(self) -> None:
            self.closed += 1

    # Default forbidden denies as_path immediately.
    resolved_deny = _FakeResolved()
    with pytest.raises(WarmSessionProtocolError, match="as_path materialization is denied"):
        build_vault_from_pypi_resolved(
            resolved_deny,
            as_path_delivery=AsPathDeliveryMode.FORBIDDEN,
            auto_load_native=False,
        )

    # Explicit ephemeral_file_lease + allow_as_path succeeds, redacts BOTH path and file body!
    resolved_ok = _FakeResolved()
    vault = build_vault_from_pypi_resolved(
        resolved_ok,
        policies=(
            SecretPolicySpec(name="CERT_FILE", allow_as_path=True, redact_in_output=True),
            SecretPolicySpec(name="API_KEY", allow_guest_read_only_bytes=False),
        ),
        as_path_delivery=AsPathDeliveryMode.EPHEMERAL_FILE_LEASE,
        auto_load_native=False,
    )
    assert "sk-unit-secret-value-42" not in repr(vault)
    assert "UNIT_PEM_MATERIAL_999" not in repr(vault)
    assert str(lease_file) not in repr(vault)
    assert "[REDACTED]" in vault.redact_text(f"leaked={pem_body}")
    assert "UNIT_PEM_MATERIAL_999" not in vault.redact_text(f"leaked={pem_body}")
    assert "sk-unit-secret-value-42" not in vault.redact_text("tok=sk-unit-secret-value-42")
    assert str(lease_file) not in vault.redact_text(f"path={lease_file}")

    # Default read-only byte access is denied.
    with pytest.raises(WarmSessionProtocolError, match="read-only guest byte access is denied"):
        vault.resolve_named_bytes_read_only("API_KEY")

    # Lease revocation via close() is idempotent.
    assert vault.close() is True
    assert resolved_ok.closed == 1
    assert vault.close() is False
    assert resolved_ok.closed == 1


def test_secrets_pypi_live_bridge_with_env_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert pypi_secretspec_available() is True
    monkeypatch.delenv("SECRETSPEC_REASON", raising=False)
    monkeypatch.setenv("UNIT_API_KEY", "sk-live-pypi-bridge-secret-777")
    manifest = tmp_path / "secretspec.toml"
    manifest.write_text(
        """
[project]
name = "parru-unit-bridge"
revision = "1.0"

[profiles.default.UNIT_API_KEY]
description = "Unit bridge key"
required = true
""",
        encoding="utf-8",
    )
    cfg = SecretSpecRuntimeConfig.from_manifest(
        manifest,
        provider="env",
        reason="unit test: verify PyPI SecretSpec env provider bridge",
        backend=SecretSpecBackend.PYPI,
        policies=(SecretPolicySpec(name="UNIT_API_KEY", allow_guest_read_only_bytes=True),),
    )
    report = cfg.report()
    assert report.profile == "default"
    assert any(e.name == "UNIT_API_KEY" for e in report.secrets)

    with HostSecretVault.from_secretspec_config(cfg) as vault:
        assert vault.secretspec_backend == "pypi"
        assert vault.resolve_named_bytes_read_only("UNIT_API_KEY") == (
            b"sk-live-pypi-bridge-secret-777"
        )
        assert vault.redact_text("key=sk-live-pypi-bridge-secret-777!") == "key=[REDACTED]!"


def test_streaming_redaction_edge_cases_pure_and_native() -> None:
    with pytest.raises(TypeError, match="iterable of secret values"):
        HostRedactionStream("raw-string-not-iterable")

    native_mod = load_native_module()
    streams = [
        HostRedactionStream(["secret", "secret_token_long"]),
        HostRedactionStream.from_native_or_patterns(
            ["secret", "secret_token_long"], native_module=native_mod
        ),
    ]
    for stream in streams:
        # Byte-by-byte streaming across longest overlapping match.
        payload = b"before:secret_token_long:mid:secret:after"
        chunks = [stream.write_chunk(payload[i : i + 1]) for i in range(len(payload))]
        chunks.append(stream.end_region())
        rendered = b"".join(chunks)
        assert rendered == b"before:[REDACTED]:mid:[REDACTED]:after"
        assert stream.redactions == 2
        assert stream.pending_len == 0
        assert stream.regions_ended == 1

        # Turn boundary isolation via end_region(): trailing prefix of turn 1 is flushed
        # without coalescing into turn 2's suffix.
        out1 = stream.write_chunk(b"lead sec")
        assert b"sec" not in out1  # held in pending buffer as prefix of "secret"
        assert stream.pending_len == 3
        tail1 = stream.end_region()
        assert out1 + tail1 == b"lead sec"
        assert stream.pending_len == 0
        out2 = stream.write_chunk(b"ret tail") + stream.end_region()
        assert out2 == b"ret tail"
        assert stream.regions_ended == 3


# ---------------------------------------------------------------------------
# parru.daemon unit tests (PQC QUIC discovery, scrubbed env, RPC chunking)
# ---------------------------------------------------------------------------


def test_daemon_discovery_mode_and_binary_validation(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    cfg = ParrudConfig(runtime_dir=run_dir)
    assert cfg.resolved_daemon_json() == run_dir / "daemon.json"

    with pytest.raises(ParrudError, match="parrud binary not found"):
        _find_parrud_binary(tmp_path / "does-not-exist")

    disc_file = tmp_path / "daemon.json"
    valid_doc = {
        "version": 1,
        "pid": os.getpid(),
        "instance_id": "unit-inst-1",
        "started_at_unix_ms": 1,
        "build_id": "a" * 64,
        "addr": "127.0.0.1:54321",
        "port": 54321,
        "server_cert_sha256": "b" * 64,
        "alpn": ["h3", "moqt"],
        "pqc_kex_groups": ["X25519MLKEM768"],
        "pqc_sig_alg": "ml_dsa_65",
    }
    disc_file.write_text(json.dumps(valid_doc), encoding="utf-8")

    # Group/world readable permissions fail closed.
    disc_file.chmod(0o644)
    with pytest.raises(ParrudError, match="insecure permissions"):
        _read_daemon_discovery(disc_file)

    # Valid 0600 non-secret discovery succeeds.
    disc_file.chmod(0o600)
    assert _read_daemon_discovery(disc_file)["addr"] == "127.0.0.1:54321"

    # Symlinked discovery file fails closed.
    link = tmp_path / "daemon.link"
    link.symlink_to(disc_file)
    with pytest.raises(ParrudError, match="refusing symlinked"):
        _verify_owner_only_mode(link, "daemon discovery")

    # Secret keys / non-loopback address fail closed.
    bad_disc = tmp_path / "bad.json"
    bad_disc.write_text(json.dumps({**valid_doc, "addr": "0.0.0.0:54321"}), encoding="utf-8")
    bad_disc.chmod(0o600)
    with pytest.raises(ParrudError, match="non-loopback"):
        _read_daemon_discovery(bad_disc)

    clean_env = _build_scrubbed_daemon_env(
        runtime_dir=run_dir,
        parrud_bin=tmp_path / "parrud",
        base_env={"HOME": str(tmp_path), "SECRETSPEC_API_KEY": "do-not-leak"},
    )
    assert "SECRETSPEC_API_KEY" not in clean_env
    assert clean_env["PARRU_RUNTIME_DIR"] == str(run_dir)

    # Insecure pre-existing runtime directory fails closed instead of silent chmod (S4-02).
    bad_dir = tmp_path / "world-readable-run"
    bad_dir.mkdir(mode=0o755)
    bad_dir.chmod(0o755)
    with pytest.raises(ParrudError, match="insecure permissions"):
        _ensure_private_dir_0700(bad_dir, "daemon runtime dir")
    assert stat.S_IMODE(os.lstat(bad_dir).st_mode) == 0o755


@pytest.mark.requires_native
def test_daemon_client_start_and_spawn_prechecks_fail_closed(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    disc_file = tmp_path / "daemon.json"
    disc_file.write_text("{}", encoding="utf-8")

    # Insecure pre-existing runtime directory fails closed instead of silent chmod (S4-02).
    bad_dir = tmp_path / "world-readable-run"
    bad_dir.mkdir(mode=0o755)
    bad_dir.chmod(0o755)
    with pytest.raises(ParrudError, match="insecure permissions"):
        ParrudClient.start_in_memory(ParrudConfig(runtime_dir=bad_dir))
    assert stat.S_IMODE(os.lstat(bad_dir).st_mode) == 0o755

    # Unsupported custom daemon_json filename fails closed on spawn (C4-31).
    with pytest.raises(ParrudError, match="unsupported custom daemon_json"):
        ParrudClient.spawn(
            ParrudConfig(
                runtime_dir=run_dir,
                daemon_json=run_dir / "custom.json",
                binary_path=disc_file,
            )
        )


def test_daemon_client_rpc_forwarding_and_chunking_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    received: list[dict[str, Any]] = []

    class _RecordingNative:
        alpn = "h3"
        remote_addr = "127.0.0.1:54321"
        server_cert_sha256 = "b" * 64

        def ping(self) -> dict[str, Any]:
            received.append({"method": "ping", "params": {}})
            return {"value": "pong"}

        def rpc(self, method: str, params: dict[str, Any]) -> Any:
            received.append({"method": method, "params": params})
            if method == "ping":
                return {"value": "pong"}
            if method == "list_sessions":
                return {"sessions": ["s1", "s2"]}
            return {"echo_method": method}

        def patchfs_read(self, session_id: str, path: str) -> bytes:
            received.append(
                {"method": "patchfs_read", "params": {"session_id": session_id, "path": path}}
            )
            return b"hello"

        def patchfs_write(self, session_id: str, path: str, data: bytes) -> dict[str, Any]:
            received.append(
                {
                    "method": "patchfs_write",
                    "params": {"session_id": session_id, "path": path, "data_hex": data.hex()},
                }
            )
            return {"written": len(data)}

        def close(self) -> None:
            pass

        def shutdown(self) -> None:
            pass

    disc_path = tmp_path / "daemon.json"
    with ParrudClient(_RecordingNative(), daemon_json=disc_path) as client:
        assert client.daemon_json == disc_path
        assert client.ping() == {"value": "pong"}
        assert client.list_sessions() == ["s1", "s2"]
        assert client.patchfs_read("s1", "/a.txt") == b"hello"
        client.patchfs_write("s1", "/b.txt", b"\x01\x02")
        assert received[-1]["params"]["data_hex"] == "0102"

        client.create_session(
            "cpython",
            redacted_values=["s3cr3t"],
            dynamic=True,
            bundles=("numpy",),
            auto_link_bundles=True,
            env="  ml  ",
        )
        cs_params = received[-1]["params"]
        assert cs_params["env"] == "ml"
        assert cs_params["bundles"] == ["numpy"]
        assert cs_params["auto_link_bundles"] is True

        client.link_dylink_bytes("s1", "mod", b"\x00asm", [("mod", "PyInit_mod")])
        assert received[-1]["params"]["wasm_base64"] == base64.b64encode(b"\x00asm").decode()

        monkeypatch.setattr(daemon, "MAX_BATCH_RAW_BYTES", 8)
        received.clear()
        receipt = client.patchfs_write_b64("s1", "/big.bin", b"0123456789ABCDEF0123")
        assert receipt == {"written_bytes": 20}
        assert [r["params"]["append"] for r in received] == [False, True, True]

        received.clear()
        count = client.patchfs_write_batch(
            "s1",
            [("/f1", b"1234"), ("/f2", b"56789"), ("/f3", b"0123456789")],
        )
        assert count == 3
        assert [r["method"] for r in received] == [
            "patchfs_write_batch",
            "patchfs_write_batch",
            "patchfs_write_b64",
            "patchfs_write_b64",
        ]


# ---------------------------------------------------------------------------
# parru.__main__ CLI dispatch unit tests
# ---------------------------------------------------------------------------


def test_package_cli_main_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, Any]] = []
    monkeypatch.setattr(parru_main, "mcp_main", lambda args: calls.append(("mcp", args)))

    def _fake_ipython_main(
        args: list[str],
        *,
        package_cli: bool = False,
        require_target: bool = False,
    ) -> int:
        calls.append(("ipython", (list(args), package_cli, require_target)))
        return 7

    monkeypatch.setattr(parru_main, "ipython_main", _fake_ipython_main)

    assert parru_main.main(["mcp"]) == 0
    assert parru_main.main(["mcp", "--no-daemon"]) == 0
    assert parru_main.main(["ipython", "--exec", "1+1"]) == 7
    assert parru_main.main(["--exec", "2+2"]) == 7
    assert parru_main.main(["run", "-c", "3+3"]) == 7
    assert calls == [
        ("mcp", []),
        ("mcp", ["--no-daemon"]),
        ("ipython", (["--exec", "1+1"], False, False)),
        ("ipython", (["--exec", "2+2"], True, False)),
        ("ipython", (["-c", "3+3"], True, True)),
    ]


def test_package_cli_run_without_target_fails_closed() -> None:
    # P2-P7: `parru run --memory 256` (flags only, no script or -c) must fail closed
    # with exit code 2 rather than falling into the interactive REPL.
    with pytest.raises(SystemExit) as exc_info:
        parru_main.main(["run", "--memory", "256"])
    assert exc_info.value.code == 2


def test_session_lock_callback_accepts_fn_and_self_kwargs() -> None:
    # P2-P8: positional-only `self, fn, /` must never collide with callback kwargs.
    from parru.embedded import _SessionLock

    lock = _SessionLock()
    result = lock.callback(lambda fn, self: f"{fn}:{self}", fn="a", self="b")
    assert result == "a:b"


@pytest.mark.asyncio
async def test_new_session_closes_on_repeated_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # P2-P2: repeated CancelledError during _new_session cleanup must still close the session.
    import asyncio

    import parru.embedded as emb
    import parru.session as sess_mod

    started = threading.Event()
    release = threading.Event()
    closed = threading.Event()

    class _FakeSession:
        def __init__(self, **_kwargs: Any) -> None:
            started.set()
            release.wait(timeout=5.0)

        def close(self) -> None:
            closed.set()

    monkeypatch.setattr(sess_mod, "SandboxWarmSession", _FakeSession)

    task = asyncio.create_task(emb._new_session({}))
    assert await asyncio.to_thread(started.wait, 5.0)
    task.cancel()
    await asyncio.sleep(0.01)
    # Deliver a second cancellation while _new_session is awaiting worker completion.
    task.cancel()
    await asyncio.sleep(0.01)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5.0)
    assert closed.is_set()


def test_daemon_reap_process_kills_unresponsive_child_and_closes_stderr() -> None:
    # P2-P3: _reap_process escalates terminate -> kill -> wait and closes stderr.
    from parru.daemon import _reap_process

    events: list[str] = []

    class _FakePipe:
        def close(self) -> None:
            events.append("stderr_close")

    class _StubbornProc:
        def __init__(self) -> None:
            self.stderr = _FakePipe()
            self._killed = False

        def poll(self) -> int | None:
            return 0 if self._killed else None

        def terminate(self) -> None:
            events.append("terminate")

        def kill(self) -> None:
            events.append("kill")
            self._killed = True

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            if not self._killed:
                events.append("wait_timeout")
                raise subprocess.TimeoutExpired(cmd=["parrud"], timeout=0.01)
            events.append("wait_ok")
            return -9

    proc: Any = _StubbornProc()
    _reap_process(proc, grace_secs=0.01)
    assert events == ["terminate", "wait_timeout", "kill", "wait_ok", "stderr_close"]


def test_compiler_uses_the_selected_component_validator(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    selected = tmp_path / "build" / "wasm-tools"
    default = tmp_path / "PATH" / "wasm-tools"
    resolved = {"wasm-tools": str(default), str(selected): str(selected)}
    monkeypatch.setattr(cython_build.shutil, "which", resolved.get)
    monkeypatch.setenv("WASM_TOOLS", str(selected))
    assert cython_build._find_wasm_tools() == selected
    monkeypatch.setenv("WASM_TOOLS", str(tmp_path / "missing"))
    with pytest.raises(FileNotFoundError, match="WASM_TOOLS"):
        cython_build._find_wasm_tools()
    monkeypatch.delenv("WASM_TOOLS")
    assert cython_build._find_wasm_tools() == default
