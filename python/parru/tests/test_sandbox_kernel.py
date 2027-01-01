"""End-to-end Phase C tests over the real Rust `parru._native.HostKernel`,
`SandboxWarmSession`, toggleable `PyTlsPolicy`, live `wasm64` `l4-os-component.wasm`,
`ParruTerminalFrontend`, and MCP `2026-07-28` (`parru.mcp_server`)."""

import json
from pathlib import Path

import pytest
from fastmcp import Client

from parru._version import __version__
from parru.ipython_frontend import ParruTerminalFrontend
from parru.mcp_server import MCP_PROTOCOL_VERSION, create_mcp_server
from parru.session import (
    SandboxWarmSession,
    WarmSessionHub,
    load_native_module,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
L4OS_COMPONENT = REPO_ROOT / "target" / "wasm64-l4os" / "l4-os-component.wasm"


def test_sandbox_warm_session_real_kernel_tls_and_live_l4os_component(tmp_path: Path) -> None:
    native = load_native_module()
    assert native is not None
    assert hasattr(native, "PyHostKernel")
    assert hasattr(native, "PyTlsPolicy")
    assert L4OS_COMPONENT.is_file()

    tls_disabled = native.PyTlsPolicy.disabled()
    assert tls_disabled.mode == "disabled"
    assert not tls_disabled.allows_host_rustls()
    assert not tls_disabled.allows_guest_openssl()

    tls_host = native.PyTlsPolicy.host_rustls(allowed_hosts=["api.example.test:443"])
    assert tls_host.allows_host_rustls()
    assert not tls_host.allows_guest_openssl()

    session = SandboxWarmSession(
        session_id="phase-c-live-1",
        patchfs_root=tmp_path / "kernel-pfs",
        tls_policy=tls_host,
        l4os_component_path=L4OS_COMPONENT,
        native_module=native,
    )
    try:
        assert session.l4os_component_attached is True
        probe = session.l4os_probe(64)
        assert probe["current_task"] == 0
        assert probe["active_task_count"] == 0
        assert probe["interrupt_toggled_ok"] is True
        assert int(str(probe["self_test_checksum"])) != 0

        # Empty/comment turn succeeds inside Rust HostKernel.
        noop = session.eval_cell("# harmless comment\n")
        assert noop.succeeded is True

        # Live wasm64 L4-OS probe sentinel executes in guest.
        probe_resp = session.eval_cell("__parru_l4os_probe__")
        assert probe_resp.succeeded is True
        assert "l4os_probe(" in (probe_resp.result_repr or "")
        next_probe = session.l4os_probe(64)
        assert next_probe["current_task"] == 0
        assert next_probe["active_task_count"] == 0

        # The attached interpreter has the guest-only module and cannot see host files.
        host_file = tmp_path / "host-only"
        host_file.write_text("host")
        result = session.eval_cell(
            f"import _parru_l4, os\nassert not os.path.exists({str(host_file)!r})\n1 + 1"
        )
        assert result.succeeded
        assert result.result_repr == "2"

        # Branching & rebinding via real DuckDB PatchFS inside HostKernel.
        branched = session.branch_channel("exp-phase-c")
        assert branched.name == "exp-phase-c"
        assert session.channel_info().name == "exp-phase-c"

        # Terminal frontend renders TLS status cleanly without host exec().
        frontend = ParruTerminalFrontend(session)
        stats_res = frontend.execute_input("%parru_stats")
        assert stats_res.succeeded is True
        assert "TLS: mode=host_rustls" in stats_res.output
    finally:
        session.close()

    # An unattached kernel must still fail closed without evaluating on the host.
    kernel = native.PyHostKernel.boot()
    try:
        blocked = kernel.eval_cell("1 + 1")
        assert not blocked["succeeded"]
        assert blocked["exception_type"] == "NotImplementedError"
    finally:
        kernel.close()


@pytest.mark.asyncio
async def test_mcp_server_reports_mcp_2026_07_28_sandbox_only_and_uses_real_kernel(
    tmp_path: Path,
) -> None:
    native = load_native_module()
    assert native is not None
    tls = native.PyTlsPolicy.guest_openssl(allowed_hosts=["api.example.test:443"])
    hub = WarmSessionHub(
        native_module=native,
        tls_policy=tls,
        l4os_component_path=L4OS_COMPONENT,
    )
    server = create_mcp_server(hub)
    async with Client(server) as client:
        caps_res = await client.read_resource("parru://capabilities")
        caps = json.loads(getattr(caps_res[0], "text", ""))
        assert caps["version"] == __version__
        assert caps["mcp_protocol_version"] == MCP_PROTOCOL_VERSION == "2026-07-28"
        assert caps["sandbox_only"] is True
        assert caps["host_exec_eval"] is False
        assert caps["tls_policy"]["mode"] == "guest_openssl"
        assert caps["tls_policy"]["allows_guest_openssl"] is True
        assert caps["tls_policy"]["allows_host_rustls"] is False

        created = await client.call_tool(
            "parru_session_create",
            {"session_id": "mcp-live-1", "channel": "main"},
        )
        assert not created.is_error
        try:
            probe = await client.call_tool(
                "parru_eval_cell",
                {"session_id": "mcp-live-1", "code": "__parru_l4os_probe__"},
            )
            assert not probe.is_error
            assert probe.structured_content["succeeded"] is True

            result = await client.call_tool(
                "parru_eval_cell",
                {"session_id": "mcp-live-1", "code": "import _parru_l4\n6 * 7"},
            )
            assert not result.is_error
            assert result.structured_content["succeeded"] is True
            assert result.structured_content["result_repr"] == "42"
        finally:
            created_sess = hub.get("mcp-live-1")
            assert isinstance(created_sess, SandboxWarmSession)
            created_sess.close()
    _ = tmp_path
