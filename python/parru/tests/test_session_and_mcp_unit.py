"""Comprehensive, fast, hermetic unit tests for session, mcp_server, and ipython_frontend."""

import base64
import io
import json
import types
from typing import Any, override
lazy from pathlib import Path

import pytest
from _test_double_session import TestDoubleWarmSession
from fastmcp import Client
from fastmcp.exceptions import ToolError
from pydantic import ValidationError

from parru.ipython_frontend import (
    SUPPORTED_MAGICS,
    ParruTerminalFrontend,
    _is_complete_python_input,
    format_eval_exception,
    format_inspect_result,
    parse_inspect_syntax,
)
from parru.mcp_server import (
    MAX_CODE_BYTES,
    MCP_PROTOCOL_VERSION,
    ChannelModel,
    EvalModel,
    SessionModel,
    create_mcp_server,
)
from parru.session import (
    CompletionKind,
    ConflictSideSummary,
    ConflictSummary,
    EvalException,
    HostPatchWorkspace,
    HostSecretVault,
    InspectDetail,
    InspectResult,
    SecretPolicySpec,
    SessionErrorCode,
    TracebackFrame,
    WarmSessionHub,
    WarmSessionProtocolError,
    _build_completion_item,
    _extract_shape_summary,
    _get_default_warm_pool,
    _normalize_packages,
    _normalize_relative_path,
    _pep508_base_name,
    _render_repr_pretty,
    _safe_getattr,
    _split_scientific_packages,
)


class _FakeNativeModule(types.ModuleType):
    PyWarmEnginePool: Any


# ---------------------------------------------------------------------------
# parru.session unit tests
# ---------------------------------------------------------------------------


def test_default_warm_pool_sharing_and_v128_isolation() -> None:
    created: list[bool] = []

    class _FakePool:
        def __init__(self, *, allow_scientific_v128: bool = False) -> None:
            self.allow_scientific_v128 = allow_scientific_v128
            created.append(allow_scientific_v128)

    fake_mod = _FakeNativeModule("fake_parru_native")
    fake_mod.PyWarmEnginePool = _FakePool

    # Check missing PyWarmEnginePool fails closed.
    empty_mod = types.ModuleType("empty_parru_native")
    with pytest.raises(WarmSessionProtocolError) as exc_info:
        _get_default_warm_pool(empty_mod, allow_scientific_v128=False)
    assert exc_info.value.code == SessionErrorCode.NOT_INITIALIZED

    p_scalar_1 = _get_default_warm_pool(fake_mod, allow_scientific_v128=False)
    p_scalar_2 = _get_default_warm_pool(fake_mod, allow_scientific_v128=False)
    p_simd_1 = _get_default_warm_pool(fake_mod, allow_scientific_v128=True)
    p_simd_2 = _get_default_warm_pool(fake_mod, allow_scientific_v128=True)

    assert p_scalar_1 is p_scalar_2
    assert p_simd_1 is p_simd_2
    assert p_scalar_1 is not p_simd_1
    assert p_scalar_1.allow_scientific_v128 is False
    assert p_simd_1.allow_scientific_v128 is True
    assert created == [False, True]


def test_warm_session_hub_validation_capacity_pooling_and_cleanup() -> None:
    with pytest.raises(WarmSessionProtocolError, match="max_sessions must be >= 1"):
        WarmSessionHub(max_sessions=0)

    vault = HostSecretVault.from_entries("default", {"K": "val"})
    with pytest.raises(WarmSessionProtocolError, match="at most one"):
        WarmSessionHub(secret_vault=vault, secretspec_config=object())

    # Hub warm pool caching separates scalar vs simd128.
    fake_mod = _FakeNativeModule("fake_hub_native")

    class _HubPool:
        def __init__(self, *, allow_scientific_v128: bool = False) -> None:
            self.allow_scientific_v128 = allow_scientific_v128

    fake_mod.PyWarmEnginePool = _HubPool

    hub = WarmSessionHub(
        session_factory=TestDoubleWarmSession,
        native_module=fake_mod,
        dylink_manifest_path=False,
        max_sessions=2,
        eviction_policy="reject",
    )
    assert hub.dylink_manifest_path is None
    assert hub._ensure_warm_pool(allow_scientific_v128=False) is hub._ensure_warm_pool(
        allow_scientific_v128=False
    )
    assert hub._ensure_warm_pool(allow_scientific_v128=True) is not hub._ensure_warm_pool(
        allow_scientific_v128=False
    )

    s1 = hub.create_session(session_id="s-alpha")
    s2 = hub.create_session(session_id="s-beta")
    assert hub.list_session_ids() == ("s-alpha", "s-beta")
    assert hub.get("s-alpha") is s1
    # Re-registering same session instance is idempotent.
    assert hub.register(s2) is s2

    # Duplicate session_id fails closed.
    with pytest.raises(WarmSessionProtocolError, match="already exists"):
        hub.create_session(session_id="s-alpha")

    # Capacity limit enforced.
    with pytest.raises(WarmSessionProtocolError, match="capacity reached"):
        hub.create_session(session_id="s-gamma")

    with pytest.raises(WarmSessionProtocolError, match="not found"):
        hub.get("s-missing")

    # Failing install_packages during create_session closes the session cleanly.
    closed_ids: list[str] = []

    class _FailingInstallSession(TestDoubleWarmSession):
        def install_packages(self, _pkgs: Any) -> Any:
            raise WarmSessionProtocolError(SessionErrorCode.INVALID_INPUT, "install boom")

        @override
        def close(self) -> None:
            closed_ids.append(self.session_id)
            super().close()

    fail_hub = WarmSessionHub(session_factory=_FailingInstallSession, packages=("demo",))
    with pytest.raises(WarmSessionProtocolError, match="install boom"):
        fail_hub.create_session(session_id="s-cleanup")
    assert closed_ids == ["s-cleanup"]
    assert fail_hub.list_session_ids() == ()


def test_session_package_and_introspection_helpers() -> None:
    assert _normalize_packages(" alpha ", ["beta", "alpha", "", " gamma "]) == (
        "alpha",
        "beta",
        "gamma",
    )
    assert _pep508_base_name("My_Pkg.Sub[extra]>=1.0 ; python_version >= '3.15'") == "my-pkg-sub"
    assert _split_scientific_packages(["requests>=2.0", "NumPy==2.6.0", "click"]) == (
        True,
        ("requests>=2.0", "click"),
    )
    assert _split_scientific_packages(["click", "rich"]) == (False, ("click", "rich"))

    def _sample_fn(x: int, y: str = "a") -> str:
        return f"{x}:{y}"

    class _SampleCls:
        @property
        def boom(self) -> int:
            raise RuntimeError("never called")

    assert _build_completion_item("io", io).kind == CompletionKind.MODULE
    assert _build_completion_item("Cls", _SampleCls).kind == CompletionKind.CLASS_DEF
    fn_item = _build_completion_item("fn", _sample_fn)
    assert fn_item.kind == CompletionKind.FUNCTION
    assert fn_item.signature is not None
    assert "x: int" in fn_item.signature
    assert _build_completion_item("val", 123).kind == CompletionKind.VARIABLE

    # _safe_getattr does not trigger property getters on instances and ignores Mapping keys.
    inst = _SampleCls()
    assert isinstance(_safe_getattr(inst, "boom"), property)
    assert _safe_getattr({"k": 1}, "nonexistent") is not None

    # _extract_shape_summary handles arrays, dataframes, and >6 column truncation.
    class _FakeFrame:
        shape = (10, 8)
        dtype = "float64"
        columns = ("c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8")

    summary = _extract_shape_summary(_FakeFrame())
    assert summary == "shape=(10, 8), dtype=float64, columns=[c1, c2, c3, c4, c5, c6, ...]"
    assert _extract_shape_summary(object()) is None

    # _render_repr_pretty formats custom pretty objects and suppresses broken hooks.
    class _PrettyObj:
        def _repr_pretty_(self, p: Any, _cycle: bool) -> None:
            p.text("Pretty")
            p.breakable("-")
            p.text("Value")

    class _BrokenPretty:
        def _repr_pretty_(self, _p: Any, _cycle: bool) -> None:
            raise ValueError("broken repr")

    assert _render_repr_pretty(_PrettyObj()) == "Pretty-Value"
    assert _render_repr_pretty(_BrokenPretty()) is None
    assert _render_repr_pretty(42) is None


def test_host_patch_workspace_confinement_mutations_moves_diffs_and_errors(tmp_path: Path) -> None:
    assert _normalize_relative_path("/a/./b//c/") == "a/b/c"
    assert _normalize_relative_path("", allow_root=True) == ""
    with pytest.raises(WarmSessionProtocolError, match="NUL bytes"):
        _normalize_relative_path("a\x00b")
    with pytest.raises(WarmSessionProtocolError, match="escapes channel root"):
        _normalize_relative_path("a/../../escape")
    with pytest.raises(WarmSessionProtocolError, match="empty channel root"):
        _normalize_relative_path("/", allow_root=False)

    ws = HostPatchWorkspace(initial_channel="main")
    assert ws.backend == "python_double"
    assert ws.uses_native is False
    main = ws.resolve_channel("main")
    assert ws.resolve_channel(main.token).channel_id == main.channel_id

    # Channel creation errors.
    with pytest.raises(WarmSessionProtocolError, match="already exists"):
        ws.create_channel("main")
    with pytest.raises(WarmSessionProtocolError, match="non-empty"):
        ws.create_channel("")

    # Directory + file CRUD + splice + directory subtree move.
    ws.create_directory(main.channel_id, "src")
    ws.create_directory(main.channel_id, "src/sub")
    ws.upsert_bytes(main.channel_id, "src/app.py", b"hello world")
    ws.upsert_bytes(main.channel_id, "src/sub/mod.py", b"x = 1")
    ws.splice_bytes(main.channel_id, "src/app.py", 6, 5, b"parru")
    assert ws.read_bytes(main.channel_id, "src/app.py") == b"hello parru"

    with pytest.raises(WarmSessionProtocolError, match="out of bounds"):
        ws.splice_bytes(main.channel_id, "src/app.py", 100, 1, b"x")

    # Reject invalid moves: self-move and moving dir into its own descendant.
    with pytest.raises(WarmSessionProtocolError, match="must differ"):
        ws.move_path(main.channel_id, "src", "src")
    with pytest.raises(WarmSessionProtocolError, match="own descendant"):
        ws.move_path(main.channel_id, "src", "src/sub/moved")

    # Fork read-only branch and confirm all mutations fail closed.
    ro = ws.fork_channel(main.channel_id, "snapshot", read_only=True)
    with pytest.raises(WarmSessionProtocolError, match="read-only"):
        ws.upsert_bytes(ro.channel_id, "nope.txt", b"x")
    with pytest.raises(WarmSessionProtocolError, match="read-only"):
        ws.create_directory(ro.channel_id, "nope_dir")
    with pytest.raises(WarmSessionProtocolError, match="read-only"):
        ws.splice_bytes(ro.channel_id, "src/app.py", 0, 1, b"H")
    with pytest.raises(WarmSessionProtocolError, match="read-only"):
        ws.move_path(ro.channel_id, "src/app.py", "src/app2.py")
    with pytest.raises(WarmSessionProtocolError, match="read-only"):
        ws.delete_path(ro.channel_id, "src/app.py")

    # Fork writable branch, relocate directory subtree, add & delete files, verify diff.
    feat = ws.fork_channel(main.channel_id, "feat")
    ws.move_path(feat.channel_id, "src", "pkg")
    assert ws.read_bytes(feat.channel_id, "pkg/sub/mod.py") == b"x = 1"
    ws.upsert_bytes(feat.channel_id, "README.md", b"# hi")
    ws.delete_path(feat.channel_id, "pkg/app.py")
    diffs = {d.path: d.kind for d in ws.diff_channels(main.channel_id, feat.channel_id)}
    assert diffs["README.md"] == "added"
    assert diffs["pkg/sub/mod.py"] == "added"
    assert diffs["src/app.py"] == "deleted"

    # Cursor pagination & invalid list_dir params.
    ws.upsert_bytes(feat.channel_id, "a.txt", b"a")
    ws.upsert_bytes(feat.channel_id, "b.txt", b"b")
    page1 = ws.list_dir(feat.channel_id, "", limit=2)
    assert len(page1.entries) == 2
    assert page1.next_cursor is not None
    page2 = ws.list_dir(feat.channel_id, "", cursor=page1.next_cursor, limit=10)
    assert len(page2.entries) >= 1
    with pytest.raises(WarmSessionProtocolError, match="limit must be >= 1"):
        ws.list_dir(feat.channel_id, "", limit=0)
    with pytest.raises(WarmSessionProtocolError, match="cursor must not contain"):
        ws.list_dir(feat.channel_id, "", cursor="bad/cursor")

    # open_duckdb fails closed without native extension.
    empty_native = types.ModuleType("no_patchfs")
    with pytest.raises(WarmSessionProtocolError) as exc_info:
        HostPatchWorkspace.open_duckdb(tmp_path / "db", native_module=empty_native)
    assert exc_info.value.code == SessionErrorCode.NOT_INITIALIZED

    # Native error translation wraps native RuntimeError into WarmSessionProtocolError.
    class _BrokenNativePf:
        def list_channels(self) -> list[Any]:
            return []

        def create_channel(self, _name: str, _ro: bool) -> Any:
            raise RuntimeError("native duckdb error")

    with pytest.raises(WarmSessionProtocolError, match="native duckdb error"):
        HostPatchWorkspace(native_patchfs=_BrokenNativePf())


def test_host_secret_vault_in_memory_validation_and_error_paths() -> None:
    with pytest.raises(WarmSessionProtocolError, match="invalid secret profile name"):
        HostSecretVault.from_entries("bad profile", {"K": "v"})
    with pytest.raises(WarmSessionProtocolError, match="duplicate secret policy"):
        HostSecretVault.from_entries(
            "default",
            {"K": "v"},
            policies=(SecretPolicySpec(name="K"), SecretPolicySpec(name="K")),
        )
    with pytest.raises(WarmSessionProtocolError, match="required secret is not available"):
        HostSecretVault.from_entries(
            "default",
            {},
            policies=(SecretPolicySpec(name="MISSING", required=True),),
        )

    vault = HostSecretVault.from_entries(
        "default",
        {"A": "alpha-secret"},
        policies=(
            SecretPolicySpec(name="A", allow_guest_read_only_bytes=False),
            SecretPolicySpec(name="OPT", required=False),
        ),
    )
    assert [h.name for h in vault.handles()] == ["A"]
    assert vault.handle_for_name("A") == 1
    assert vault.handle_for_name("OPT") is None
    with pytest.raises(WarmSessionProtocolError, match="denied by policy"):
        vault.resolve_named_bytes_read_only("A")
    with pytest.raises(WarmSessionProtocolError) as exc_info:
        vault.inject_header(1, "Authorization", "Bearer {secret}")
    assert exc_info.value.code == SessionErrorCode.NOT_INITIALIZED

    with pytest.raises(WarmSessionProtocolError, match="source must be"):
        HostSecretVault.from_pypi_secretspec(12345)


# ---------------------------------------------------------------------------
# parru.mcp_server unit tests
# ---------------------------------------------------------------------------


def test_mcp_server_server_constructor_and_pydantic_forbid_extra() -> None:
    vault = HostSecretVault.from_entries("default", {"API_TOKEN": "tok-123"})
    with pytest.raises(ValueError, match="at most one"):
        create_mcp_server(secret_vault=vault, secretspec_config=object())
    hub = WarmSessionHub(session_factory=TestDoubleWarmSession)
    with pytest.raises(ValueError, match="pass secretspec_config to WarmSessionHub"):
        create_mcp_server(hub, secretspec_config=object())

    with pytest.raises(ValidationError):
        ChannelModel.model_validate(
            {
                "channel_id": 1,
                "token": "t",
                "name": "main",
                "read_only": False,
                "head_state": "h",
                "parent_channel_id": None,
                "unexpected": "boom",
            }
        )
    with pytest.raises(ValidationError):
        EvalModel.model_validate(
            {
                "session_id": "s1",
                "cell_id": 1,
                "execution_count": 1,
                "succeeded": True,
                "result_repr": None,
                "stdout": "",
                "stderr": "",
                "cancelled": False,
                "elapsed_ns": 1,
                "exception_type": None,
                "exception_message": None,
                "extra_field": 123,
            }
        )
    with pytest.raises(ValidationError):
        SessionModel.model_validate(
            {
                "session_id": "s1",
                "channel": {
                    "channel_id": 1,
                    "token": "t",
                    "name": "main",
                    "read_only": False,
                    "head_state": "h",
                    "parent_channel_id": None,
                },
                "allowed_bundles": [],
                "loaded_bundles": [],
                "bogus": True,
            }
        )


@pytest.mark.requires_native
async def test_mcp_server_tool_registration_validation_redaction_and_boundaries(
    tmp_path: Path,
) -> None:
    marker_val = "sk-mcp-unit-boundary-marker-9999"
    vault = HostSecretVault.from_entries("ci", {"API_TOKEN": marker_val})
    ws = HostPatchWorkspace(initial_channel="main")
    hub = WarmSessionHub(
        workspace=ws,
        secret_vault=vault,
        session_factory=TestDoubleWarmSession,
    )
    hub._managed_venv_root = tmp_path / "managed-venvs"
    hub._managed_venv_root.mkdir()
    server = create_mcp_server(
        hub,
        allow_host_cython=True,
        allow_host_venv_mutation=True,
    )

    expected_tools = {
        "parru_session_create",
        "parru_link_bundle",
        "parru_compile_cython",
        "parru_list_bundles",
        "parru_eval_cell",
        "parru_session_reset",
        "parru_session_telemetry",
        "parru_channel_list",
        "parru_channel_branch",
        "parru_channel_switch",
        "parru_patchfs_list_dir",
        "parru_patchfs_read_bytes",
        "parru_patchfs_upsert_bytes",
        "parru_patchfs_move_path",
        "parru_patchfs_diff",
        "parru_patchfs_conflicts",
        "parru_install_packages",
        "parru_env_list",
        "parru_env_plan",
        "parru_env_activate",
        "parru_venv_configure",
    }

    async with Client(server) as client:
        tools = await client.list_tools()
        assert expected_tools.issubset({t.name for t in tools})

        # Verify capabilities resource exposes metadata without secret values or host paths.
        caps_raw = await client.read_resource("parru://capabilities")
        caps_text = caps_raw[0].text
        assert marker_val not in caps_text
        caps = json.loads(caps_text)
        assert caps["mcp_protocol_version"] == MCP_PROTOCOL_VERSION
        assert caps["host_path_exposed"] is False
        assert caps["sandbox_only"] is True
        assert caps["host_exec_eval"] is False
        assert caps["secret_vault"]["secret_names"] == ["API_TOKEN"]

        # Create session.
        created = await client.call_tool(
            "parru_session_create",
            {"session_id": "mcp-u1", "channel": "main"},
        )
        assert created.structured_content["session_id"] == "mcp-u1"

        # PatchFS upsert validation: neither, both, invalid base64, traversal all fail closed.
        with pytest.raises(ToolError, match="exactly one"):
            await client.call_tool(
                "parru_patchfs_upsert_bytes",
                {"channel": "main", "path": "a.txt"},
            )
        with pytest.raises(ToolError, match="exactly one"):
            await client.call_tool(
                "parru_patchfs_upsert_bytes",
                {"channel": "main", "path": "a.txt", "content_utf8": "a", "content_base64": "YQ=="},
            )
        with pytest.raises(ToolError, match="not valid base64"):
            await client.call_tool(
                "parru_patchfs_upsert_bytes",
                {"channel": "main", "path": "a.txt", "content_base64": "!!!not-b64!!!"},
            )
        with pytest.raises(ToolError, match="escapes channel root"):
            await client.call_tool(
                "parru_patchfs_upsert_bytes",
                {"channel": "main", "path": "../escape.txt", "content_utf8": "x"},
            )

        # Upsert text containing secret => read_bytes redacts BOTH utf8 and base64!
        await client.call_tool(
            "parru_patchfs_upsert_bytes",
            {
                "channel": "main",
                "path": "notes/leak.txt",
                "content_utf8": f"token={marker_val}",
            },
        )
        read_res = await client.call_tool(
            "parru_patchfs_read_bytes",
            {"channel": "main", "path": "notes/leak.txt"},
        )
        assert read_res.structured_content["content_utf8"] == "token=[REDACTED]"
        assert (
            base64.b64decode(read_res.structured_content["content_base64"]) == b"token=[REDACTED]"
        )

        # Non-UTF8 binary payload => content_utf8 is None, base64 matches exact bytes.
        raw_bin = b"\xff\xfe\x00\x01"
        await client.call_tool(
            "parru_patchfs_upsert_bytes",
            {
                "channel": "main",
                "path": "blob.bin",
                "content_base64": base64.b64encode(raw_bin).decode("ascii"),
            },
        )
        bin_res = await client.call_tool(
            "parru_patchfs_read_bytes",
            {"channel": "main", "path": "blob.bin"},
        )
        assert bin_res.structured_content["content_utf8"] is None
        assert base64.b64decode(bin_res.structured_content["content_base64"]) == raw_bin

        # Reading a directory as bytes fails closed.
        main_ch = ws.resolve_channel("main")
        ws.create_directory(main_ch.channel_id, "adir")
        with pytest.raises(ToolError, match="not a byte stream"):
            await client.call_tool(
                "parru_patchfs_read_bytes",
                {"channel": "main", "path": "adir"},
            )

        # Conflict preview redaction!
        ws.record_conflict(
            main_ch.channel_id,
            ConflictSummary(
                conflict_id=7,
                path="notes/leak.txt",
                kind="content_overlap",
                byte_offset=0,
                sides=(
                    ConflictSideSummary(
                        change_id="c1",
                        preview_bytes=f"sideA={marker_val}".encode(),
                        total_bytes=64,
                    ),
                ),
            ),
        )
        conflicts_res = await client.call_tool(
            "parru_patchfs_conflicts",
            {"channel": "main"},
        )
        preview = base64.b64decode(
            conflicts_res.structured_content["result"][0]["sides"][0]["preview_base64"]
        )
        assert preview == b"sideA=[REDACTED]"
        assert marker_val.encode() not in preview

        # Code size cap and redacted ToolError when session id contains secret.
        with pytest.raises(ToolError, match=r"MAX_CODE_BYTES|String should have at most"):
            await client.call_tool(
                "parru_eval_cell",
                {"session_id": "mcp-u1", "code": "a" * (MAX_CODE_BYTES + 1)},
            )
        with pytest.raises(ToolError) as err_box:
            await client.call_tool(
                "parru_eval_cell",
                {"session_id": f"missing-{marker_val}", "code": "1+1"},
            )
        assert marker_val not in str(err_box.value)
        assert "[REDACTED]" in str(err_box.value)

        # Unsupported capability boundaries on test-double session fail cleanly.
        with pytest.raises(ToolError, match="does not support dynamic linking"):
            await client.call_tool(
                "parru_link_bundle",
                {"session_id": "mcp-u1", "bundle": "numpy"},
            )
        with pytest.raises(ToolError, match="does not support Cython compilation"):
            await client.call_tool(
                "parru_compile_cython",
                {"session_id": "mcp-u1", "source": "def f(): return 1"},
            )
        with pytest.raises(ToolError, match="no configured Tier-1 package supply"):
            await client.call_tool(
                "parru_env_plan",
                {"session_id": "mcp-u1", "env_name": "default"},
            )
        with pytest.raises(ToolError, match="does not support activate_env"):
            await client.call_tool(
                "parru_env_activate",
                {"session_id": "mcp-u1", "env_name": "default"},
            )
        with pytest.raises(ToolError, match="does not support install_packages"):
            await client.call_tool(
                "parru_install_packages",
                {"session_id": "mcp-u1", "packages": ["click"]},
            )

        # venv_configure rejects traversal names via Pydantic regex and configures safe names.
        with pytest.raises(ToolError):
            await client.call_tool("parru_venv_configure", {"venv_name": "../escape"})
        venv_res = await client.call_tool(
            "parru_venv_configure",
            {"venv_name": "safe-venv_1", "clear": True},
        )
        assert venv_res.structured_content["venv_name"] == "safe-venv_1"
        assert venv_res.structured_content["is_uv"] is True
        assert str(tmp_path) not in json.dumps(venv_res.structured_content)


# ---------------------------------------------------------------------------
# parru.ipython_frontend unit tests
# ---------------------------------------------------------------------------


def test_ipython_syntax_and_output_formatting_helpers() -> None:
    assert parse_inspect_syntax("foo?") == ("foo", InspectDetail.BRIEF)
    assert parse_inspect_syntax("foo.bar??") == ("foo.bar", InspectDetail.VERBOSE)
    assert parse_inspect_syntax("?foo") == ("foo", InspectDetail.BRIEF)
    assert parse_inspect_syntax("??foo.bar") == ("foo.bar", InspectDetail.VERBOSE)
    assert parse_inspect_syntax("a\nb?") is None
    assert parse_inspect_syntax("123?") is None

    res = InspectResult(
        found=True,
        name="demo_fn",
        type_name="function",
        module_name="mod",
        signature="(x: int) -> int",
        docstring="Doubles x.",
        source="def demo_fn(x: int) -> int:\n    return x * 2\n",
        shape_summary="shape=(2, 2)",
    )
    brief_txt = format_inspect_result(res, InspectDetail.BRIEF)
    assert "Name:        demo_fn" in brief_txt
    assert "Signature:   demo_fn(x: int) -> int" in brief_txt
    assert "Shape:       shape=(2, 2)" in brief_txt
    assert "Docstring:\nDoubles x." in brief_txt
    assert "Source:" not in brief_txt

    verbose_txt = format_inspect_result(res, InspectDetail.VERBOSE)
    assert "Source:\ndef demo_fn" in verbose_txt

    tb_exc = EvalException(
        exception_type="ZeroDivisionError",
        message="division by zero",
        frames=(
            TracebackFrame(
                filename="<cell-1>",
                line=2,
                column=12,
                function_name="calc",
                source_line="return 1 / 0",
            ),
        ),
    )
    formatted_tb = format_eval_exception(tb_exc)
    assert "Traceback (most recent call last):" in formatted_tb
    assert 'File "<cell-1>", line 2, in calc' in formatted_tb
    assert "    return 1 / 0" in formatted_tb
    assert "ZeroDivisionError: division by zero" in formatted_tb

    empty_msg_exc = EvalException(exception_type="StopIteration", message="")
    assert format_eval_exception(empty_msg_exc).endswith("StopIteration")

    intr_exc = EvalException(exception_type="KeyboardInterrupt", message="user", interrupted=True)
    assert format_eval_exception(intr_exc) == "KeyboardInterrupt: user"

    assert _is_complete_python_input("x = 1") is True
    assert _is_complete_python_input("def f():") is False
    assert _is_complete_python_input("def broken(:") is True


def test_ipython_frontend_cell_formatting_magics_completions_and_repl() -> None:
    ws = HostPatchWorkspace(initial_channel="main")
    hub = WarmSessionHub(workspace=ws, session_factory=TestDoubleWarmSession)
    sess = hub.create_session(session_id="fe-1")
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    fe = ParruTerminalFrontend(sess, hub=hub, output_stream=out_buf, error_stream=err_buf)

    # Noop on blank input.
    noop = fe.execute_input("   \n\t ")
    assert noop.kind == "noop"
    assert noop.succeeded is True

    # Cell stdout + Out[N] formatting + emit to streams.
    cell_ok = fe.execute_input("print('hi')\n2 + 3", emit=True)
    assert cell_ok.kind == "cell"
    assert cell_ok.succeeded is True
    assert "hi" in cell_ok.output
    assert "Out[1]: 5" in cell_ok.output
    assert "Out[1]: 5\n" in out_buf.getvalue()

    # Cell exception formatting + emit to error_stream.
    cell_err = fe.execute_input("1 / 0", emit=True)
    assert cell_err.succeeded is False
    assert "ZeroDivisionError" in cell_err.error_output
    assert "ZeroDivisionError" in err_buf.getvalue()

    # Inspect missing object vs found object.
    fe.execute_input("def my_adder(a, b):\n    '''Adds.'''\n    return a + b\n")
    insp_ok = fe.execute_input("my_adder?")
    assert insp_ok.kind == "inspect"
    assert insp_ok.succeeded is True
    assert "Adds." in insp_ok.output
    insp_miss = fe.execute_input("does_not_exist?")
    assert insp_miss.kind == "inspect"
    assert insp_miss.succeeded is False
    assert "not found" in insp_miss.error_output

    # Magic completion covers all SUPPORTED_MAGICS + %pip.
    comp = fe.complete_input("%parru_")
    texts = {m.text for m in comp.matches}
    assert "%parru_stats" in texts
    assert "%parru_channel" in texts
    for m in SUPPORTED_MAGICS:
        if m.startswith("%parru_"):
            assert m in texts
    assert any(m.text == "%pip" for m in fe.complete_input("%pi").matches)

    # Channel ls, mv, branch, switch, and usage error branches.
    main_ch = ws.resolve_channel("main")
    ws.upsert_bytes(main_ch.channel_id, "hello.txt", b"world")
    assert "hello.txt" in fe.execute_input("%parru_channel ls").output
    assert fe.execute_input("%parru_channel ls --limit notint").succeeded is False
    assert fe.execute_input("%parru_channel ls --bogus").succeeded is False
    assert fe.execute_input("%parru_channel mv hello.txt moved.txt").succeeded is True
    assert fe.execute_input("%parru_channel mv only_one").succeeded is False
    assert fe.execute_input("%parru_channel branch").succeeded is False
    assert fe.execute_input("%parru_channel switch").succeeded is False

    # Other magic error & usage paths.
    assert fe.execute_input('%parru_channel "unclosed').succeeded is False
    assert fe.execute_input("%parru_unknown").succeeded is False
    assert fe.execute_input("%pip freeze").succeeded is False
    assert fe.execute_input("%parru_install --layout=tar foo").succeeded is False
    assert fe.execute_input("%parru_install --unknown foo").succeeded is False
    assert fe.execute_input("%parru_install").succeeded is False
    assert fe.execute_input("%parru_install click").succeeded is False  # unsupported on double
    assert fe.execute_input("%parru_diff a b").succeeded is False
    assert fe.execute_input("%parru_conflicts a b").succeeded is False
    assert fe.execute_input("%parru_bundle load a b").succeeded is False
    assert fe.execute_input("%parru_link list").succeeded is True
    assert fe.execute_input("%parru_link --bad").succeeded is False
    assert fe.execute_input("%parru_link numpy").succeeded is False
    assert fe.execute_input("%parru_reset --bogus").succeeded is False
    assert fe.execute_input("%parru_reset --hard").succeeded is True
    assert fe.execute_input("%parru_attach a b").succeeded is False
    assert "fe-1" in fe.execute_input("%parru_attach").output
    assert fe.execute_input("%parru_env list").succeeded is True
    assert "No active env." in fe.execute_input("%parru_env show").output
    assert fe.execute_input("%parru_env activate foo").succeeded is False
    assert fe.execute_input("%parru_env sync").succeeded is False
    assert fe.execute_input("%parru_env bogus").succeeded is False
    assert fe.execute_input("%parru_venv").succeeded is False
    assert fe.execute_input("%parru_venv configure /tmp/x --badflag").succeeded is False
    assert fe.execute_input("%parru_run").succeeded is False
    assert fe.execute_input("%parru_run foo.py").succeeded is False
    assert fe.execute_input("%%cython\n").succeeded is False
    assert fe.execute_input("%%cython --bad-flag\ndef f(): pass").succeeded is False
    assert fe.execute_input("%%cython\ndef f(): return 1").succeeded is False

    # Interactive pure-stdlib REPL loop handles multiline input, KeyboardInterrupt, and exit.
    scripted: list[str | BaseException] = [
        "def sq(n):",
        KeyboardInterrupt(),  # clears multiline buffer
        KeyboardInterrupt(),  # idle cancel on empty buffer
        "def sq(n):",
        "    return n * n",
        "",
        "sq(6)",
        "%parru_stats",
        "quit()",
    ]
    it = iter(scripted)

    def _reader(_prompt: str) -> str:
        item = next(it)
        if isinstance(item, BaseException):
            raise item
        return item

    repl_out = io.StringIO()
    repl_err = io.StringIO()
    fe_repl = ParruTerminalFrontend(sess, hub=hub, output_stream=repl_out, error_stream=repl_err)
    assert fe_repl.run_repl(input_reader=_reader, banner=True) == 0
    assert "Parru Host Terminal REPL" in repl_out.getvalue()
    assert "36" in repl_out.getvalue()
    assert "input buffer cleared" in repl_err.getvalue()
    assert "cancel=no_active_cell" in repl_err.getvalue()
