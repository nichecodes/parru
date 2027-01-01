"""Comprehensive pytest suite for Parru Host Warm REPL & Terminal IPython Frontend."""

import ast
import importlib.util
import io
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
lazy from types import ModuleType

import pytest
from _test_double_session import TestDoubleWarmSession

from parru.ipython_frontend import (
    SUPPORTED_MAGICS,
    ParruTerminalFrontend,
    ipython_available,
    parse_inspect_syntax,
)
from parru.ipython_frontend import main as ipython_main
from parru.session import (
    CancelDisposition,
    CompletionKind,
    ConflictSideSummary,
    ConflictSummary,
    HostPatchWorkspace,
    HostRedactionStream,
    HostSecretVault,
    PatchFsBackend,
    SandboxWarmSession,
    SecretPolicySpec,
    SessionErrorCode,
    WarmReplSession,
    WarmSessionHub,
    WarmSessionProtocolError,
    load_native_extension_from_path,
    load_native_module,
)


def _load_built_native_extension(tmp_path: Path) -> ModuleType | None:
    """Return installed `parru._native` or load freshly built `libparru_py.dylib`."""
    installed = load_native_module()
    if installed is not None:
        return installed

    repo_root = Path(__file__).resolve().parents[3]
    candidates = [
        repo_root / "target" / "debug" / "libparru_py.dylib",
        repo_root / "target" / "release" / "libparru_py.dylib",
        repo_root / "target" / "debug" / "libparru_py.so",
        repo_root / "target" / "release" / "libparru_py.so",
    ]
    artifact = next((path for path in candidates if path.is_file()), None)
    if artifact is None:
        return None

    # On macOS, a non-`extension-module` dylib links `libpython` directly and must not
    # be `dlopen`'d into a statically-linked standalone `python3.15` executable.
    if sys.platform == "darwin":
        otool = subprocess.run(
            ["otool", "-L", str(artifact)],
            capture_output=True,
            text=True,
            check=False,
        )
        dep_lines = otool.stdout.splitlines()[1:]
        if otool.returncode != 0 or any("libpython" in line for line in dep_lines):
            return None

    staged = tmp_path / "_native.abi3.so"
    shutil.copy2(artifact, staged)
    spec = importlib.util.spec_from_file_location("_native", staged)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_warm_cell_persistence_history_and_mime_display() -> None:
    session = TestDoubleWarmSession(session_id="ipy-persist-1")
    assert isinstance(session, WarmReplSession)
    frontend = ParruTerminalFrontend(session)

    r1 = frontend.execute_input("x = 21\ny = x * 2\ny")
    assert r1.succeeded is True
    assert r1.kind == "cell"
    assert r1.eval_response is not None
    assert r1.eval_response.execution_count == 1
    assert r1.eval_response.result_repr == "42"
    assert "Out[1]: 42" in r1.output

    # Define a rich object and verify state + MIME display + `_repr_pretty_` persist across turns.
    r2 = frontend.execute_input(
        "class Report:\n"
        "    def _repr_html_(self):\n"
        "        return '<b>value=42</b>'\n"
        "    def _repr_pretty_(self, p, cycle):\n"
        "        p.text('PrettyReport(42)')\n"
        "    def __repr__(self):\n"
        "        return 'Report(42)'\n"
        "Report()"
    )
    assert r2.succeeded is True
    assert r2.eval_response is not None
    mime_types = {entry.mime_type: entry.data for entry in r2.eval_response.display_bundle}
    assert mime_types["text/html"] == b"<b>value=42</b>"
    assert mime_types["text/plain"] == b"PrettyReport(42)"
    assert r2.eval_response.result_repr == "PrettyReport(42)"

    # Exceptions must NOT destroy prior warm namespace variables.
    r3 = frontend.execute_input("1 / 0")
    assert r3.succeeded is False
    assert r3.eval_response is not None
    assert r3.eval_response.exception is not None
    assert r3.eval_response.exception.exception_type == "ZeroDivisionError"
    assert "ZeroDivisionError" in r3.error_output

    r4 = frontend.execute_input("x + y")
    assert r4.succeeded is True
    assert r4.eval_response is not None
    assert r4.eval_response.result_repr == "63"


def test_live_completion_for_namespace_attributes_utf8_and_magics() -> None:
    session = TestDoubleWarmSession()
    frontend = ParruTerminalFrontend(session)

    session.eval_cell(
        "class DataTable:\n"
        "    def summarize(self, limit: int = 10) -> str:\n"
        "        return f'top-{limit}'\n"
        "    row_count = 128\n"
        "sales_frame = DataTable()\n"
        "sales_total = 99\n"
    )

    # Top-level variable completion.
    top = frontend.complete_input("sales_")
    names = {item.text: item for item in top.matches}
    assert "sales_frame" in names
    assert "sales_total" in names
    assert names["sales_frame"].kind == CompletionKind.VARIABLE

    # Dotted attribute completion with multi-byte UTF-8 prefix.
    code = 'label = "λ"; sales_frame.sum'
    byte_offset = len(code.encode("utf-8"))
    attr = frontend.complete_input(code, cursor_byte_offset=byte_offset)
    attr_names = {item.text: item for item in attr.matches}
    assert "summarize" in attr_names
    assert attr_names["summarize"].kind == CompletionKind.FUNCTION
    assert attr_names["summarize"].signature == "(limit: int = 10) -> str"
    assert code.encode("utf-8")[attr.cursor_start : attr.cursor_end] == b"sum"

    # Host magic completion.
    magic_comp = frontend.complete_input("%parru_c")
    magic_texts = [item.text for item in magic_comp.matches]
    assert "%parru_channel" in magic_texts
    assert "%parru_conflicts" in magic_texts
    assert all(m.startswith("%parru_c") for m in magic_texts)

    all_magics = frontend.complete_input("%parru_")
    assert tuple(item.text for item in all_magics.matches) == tuple(
        m for m in SUPPORTED_MAGICS if m.startswith("%parru_")
    )
    cell_magics = frontend.complete_input("%%")
    assert "%%cython" in [item.text for item in cell_magics.matches]


def test_introspection_brief_verbose_shape_and_non_inspect_strings() -> None:
    session = TestDoubleWarmSession()
    frontend = ParruTerminalFrontend(session)

    session.eval_cell(
        "def compute_norm(vec: list[float]) -> float:\n"
        "    '''Compute L2 norm of a vector.'''\n"
        "    return sum(v * v for v in vec) ** 0.5\n"
        "class FakeFrame:\n"
        "    '''Columnar table preview.'''\n"
        "    shape = (1000, 4)\n"
        "    dtype = 'float64'\n"
        "    columns = ['id', 'price', 'qty', 'region']\n"
        "df = FakeFrame()\n"
    )

    # Brief introspection (`?`): signature + docstring, no source.
    brief = frontend.execute_input("compute_norm?")
    assert brief.succeeded is True
    assert brief.kind == "inspect"
    assert brief.inspect_result is not None
    assert brief.inspect_result.found is True
    assert brief.inspect_result.source is None
    assert "Compute L2 norm of a vector." in brief.output
    assert "(vec: list[float]) -> float" in brief.output

    # Verbose introspection (`??`): includes source defined inside an interactive cell!
    verbose = frontend.execute_input("compute_norm??")
    assert verbose.succeeded is True
    assert verbose.inspect_result is not None
    assert verbose.inspect_result.source is not None
    assert "return sum(v * v for v in vec) ** 0.5" in verbose.output

    # Leading `?` / `??` syntax + DataFrame/tensor shape summary.
    shape_res = frontend.execute_input("?df")
    assert shape_res.succeeded is True
    assert shape_res.inspect_result is not None
    assert shape_res.inspect_result.shape_summary is not None
    assert "shape=(1000, 4)" in shape_res.output
    assert "dtype=float64" in shape_res.output
    assert "columns=[id, price, qty, region]" in shape_res.output

    # Missing symbol returns clean error without raising.
    missing = frontend.execute_input("does_not_exist?")
    assert missing.succeeded is False
    assert missing.inspect_result is not None
    assert missing.inspect_result.found is False

    # Strings containing `?` are normal Python cells, NOT introspection!
    assert parse_inspect_syntax('"what?"') is None
    str_cell = frontend.execute_input('"what?"')
    assert str_cell.kind == "cell"
    assert str_cell.succeeded is True
    assert str_cell.eval_response is not None
    assert str_cell.eval_response.result_repr == "'what?'"


@pytest.mark.requires_native
@pytest.mark.parametrize("dynamic", [False, True])
def test_terminal_reports_targeted_reset(tmp_path: Path, dynamic: bool) -> None:
    """RLM-D03-03. A live Store reset must be visible even with emit=False."""
    from concurrent.futures import ThreadPoolExecutor

    with SandboxWarmSession(
        patchfs_root=tmp_path, dynamic=dynamic, durability="ephemeral", turn_timeout_ms=5000
    ) as session:
        frontend = ParruTerminalFrontend(session)
        assert frontend.execute_input("saved = 42").succeeded
        assert session.eval_cell("saved").result_repr == "42"
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(frontend.execute_input, "while True: pass")
            deadline = time.monotonic() + 3
            while (cell := session.active_cell_id) is None and time.monotonic() < deadline:
                time.sleep(0.002)
            assert cell is not None
            assert session.cancel(cell) == CancelDisposition.SIGNALLED
            result = pending.result(timeout=10)
        assert result.eval_response is not None
        assert result.eval_response.interpreter_reset
        assert session.eval_cell("'saved' in globals()").result_repr == "False"
        assert result.error_output.count("Interpreter restarted.") == 1


@pytest.mark.requires_native
def test_live_terminal_sigint_and_timeout_report_reset_once(tmp_path: Path) -> None:
    errors = io.StringIO()
    notice = (
        "Interpreter restarted. Earlier Python variables were cleared. "
        "Saved workspace files remain available."
    )
    with SandboxWarmSession(
        patchfs_root=tmp_path, durability="ephemeral", turn_timeout_ms=5000
    ) as session:
        frontend = ParruTerminalFrontend(session, error_stream=errors)
        assert frontend.handle_interrupt() == CancelDisposition.NO_ACTIVE_CELL
        assert not frontend.execute_input("1/0", emit=True).succeeded
        assert notice not in errors.getvalue()
        previous = signal.getsignal(signal.SIGINT)
        observed = threading.Event()

        def ready() -> bool:
            observed.set()
            signal.raise_signal(signal.SIGINT)
            return True

        session.add_func("ready", ready)
        for cancelled in (True, False):
            setup = session.eval_cell("marker = 42\nwith open('saved','w') as f: f.write('ok')")
            assert setup.succeeded
            if not cancelled:
                session.set_turn_timeout_ms(120)
            errors.seek(0)
            errors.truncate()
            result = frontend.execute_input(
                ("ready()\n" if cancelled else "") + "while True: pass", emit=True
            )
            session.set_turn_timeout_ms(5000)
            assert signal.getsignal(signal.SIGINT) == previous
            reply = result.eval_response
            assert reply is not None
            assert reply.interpreter_reset, str(reply)
            assert reply.store_generation == setup.store_generation + 1
            assert result.cancelled is reply.cancelled is cancelled
            assert reply.exception is not None
            assert reply.exception.exception_type == (
                "KeyboardInterrupt" if cancelled else "TimeoutError"
            )
            if cancelled:
                assert observed.is_set()
            assert errors.getvalue().count(notice) == 1
            assert "preserved" not in result.error_output
            after = session.eval_cell("('marker' in globals(), open('saved').read(), 6 * 7)")
            assert after.result_repr == "(False, 'ok', 42)"


def test_test_double_interrupt_keeps_state_without_reset_notice() -> None:
    session = TestDoubleWarmSession(session_id="ipy-cancel-1")
    frontend = ParruTerminalFrontend(session)

    # Idle cancel is a safe no-op.
    assert frontend.handle_interrupt() == CancelDisposition.NO_ACTIVE_CELL

    # Establish warm state in Turn 1.
    setup = frontend.execute_input("preserved_value = [10, 20, 30]\niterations = 0")
    assert setup.succeeded is True

    # Start an infinite loop cell on a worker thread and cancel it via host interrupt.
    results: list[Any] = []
    started = threading.Event()

    def _run_long_cell() -> None:
        started.set()
        results.append(frontend.execute_input("while True:\n    iterations += 1\n"))

    worker = threading.Thread(target=_run_long_cell)
    worker.start()
    assert started.wait(timeout=2.0)

    # Wait briefly until eval_cell enters active execution, then signal cancel.
    disposition = CancelDisposition.NO_ACTIVE_CELL
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        disposition = frontend.handle_interrupt()
        if disposition == CancelDisposition.SIGNALLED:
            break
        time.sleep(0.005)

    assert disposition == CancelDisposition.SIGNALLED
    worker.join(timeout=3.0)
    assert not worker.is_alive()
    assert len(results) == 1

    cancelled_res = results[0]
    assert cancelled_res.succeeded is False
    assert cancelled_res.cancelled is True
    assert cancelled_res.eval_response is not None
    assert cancelled_res.eval_response.exception is not None
    assert cancelled_res.eval_response.exception.interrupted is True
    assert cancelled_res.eval_response.exception.exception_type == "KeyboardInterrupt"
    assert "Interpreter restarted" not in cancelled_res.error_output

    # Warm session survived intact with prior variables AND partial progress visible.
    after = frontend.execute_input("(preserved_value, iterations > 0)")
    assert after.succeeded is True
    assert after.eval_response is not None
    assert after.eval_response.result_repr == "([10, 20, 30], True)"
    assert session.telemetry().turns_cancelled == 1


def test_all_host_parru_magics_channel_diff_conflicts_bundle_stats_reset_attach() -> None:
    hub = WarmSessionHub(
        session_factory=TestDoubleWarmSession,
    )
    ws = hub.workspace
    main_ch = ws.resolve_channel("main")
    ws.upsert_bytes(main_ch.channel_id, "models/weights.bin", b"\x00\x01\x02\x03")

    agent_session = hub.create_session(
        session_id="mcp-agent-42",
        channel_name="main",
        allowed_bundles=("numpy", "polars", "sqlite"),
    )
    agent_session.eval_cell("agent_answer = 777")

    human_session = hub.create_session(
        session_id="ipy-human-1",
        channel_name="main",
        allowed_bundles=("numpy", "polars"),
    )
    frontend = ParruTerminalFrontend(human_session, hub=hub)

    # 1. %parru_channel show & branch & switch
    ch_show = frontend.execute_input("%parru_channel")
    assert ch_show.succeeded is True
    assert "Active channel: main" in ch_show.output

    ch_branch = frontend.execute_input("%parru_channel branch exp-feature")
    assert ch_branch.succeeded is True
    assert "exp-feature" in ch_branch.output
    assert human_session.channel_info().name == "exp-feature"

    # Mutate files on exp-feature and verify %parru_diff against parent (`main`).
    exp_id = human_session.channel_info().channel_id
    ws.upsert_bytes(exp_id, "models/weights.bin", b"\x00\x01\x02\x03\x04\x05")
    ws.upsert_bytes(exp_id, "notebooks/notes.txt", b"experiment notes")

    diff_res = frontend.execute_input("%parru_diff")
    assert diff_res.succeeded is True
    assert "modified" in diff_res.output
    assert "models/weights.bin" in diff_res.output
    assert "added" in diff_res.output
    assert "notebooks/notes.txt" in diff_res.output

    # 2. %parru_conflicts (structured conflicts with zero inline conflict markers)
    no_conflicts = frontend.execute_input("%parru_conflicts")
    assert no_conflicts.succeeded is True
    assert "No structured conflicts" in no_conflicts.output

    ws.record_conflict(
        exp_id,
        ConflictSummary(
            conflict_id=101,
            path="models/weights.bin",
            kind="concurrent_edit",
            byte_offset=2,
            sides=(
                ConflictSideSummary(
                    change_id="a" * 64,
                    preview_bytes=b"\xaa\xbb",
                    total_bytes=2,
                ),
                ConflictSideSummary(
                    change_id="b" * 64,
                    preview_bytes=b"\xcc\xdd",
                    total_bytes=2,
                ),
            ),
        ),
    )
    conflicts_res = frontend.execute_input("%parru_conflicts models")
    assert conflicts_res.succeeded is True
    assert "conflict#101" in conflicts_res.output
    assert "concurrent_edit" in conflicts_res.output
    assert "preview_hex=aabb" in conflicts_res.output
    assert "<<<<<<<" not in conflicts_res.output

    # Switch back to main by name and by token.
    sw_main = frontend.execute_input("%parru_channel switch main")
    assert sw_main.succeeded is True
    assert human_session.channel_info().name == "main"
    exp_token = ws.resolve_channel("exp-feature").token
    sw_tok = frontend.execute_input(f"%parru_channel {exp_token}")
    assert sw_tok.succeeded is True
    assert human_session.channel_info().name == "exp-feature"

    # 3. %parru_bundle (allowlist enforced fail-closed)
    b_list = frontend.execute_input("%parru_bundle")
    assert b_list.succeeded is True
    assert "Allowed bundles: numpy, polars" in b_list.output

    b_load = frontend.execute_input("%parru_bundle load polars")
    assert b_load.succeeded is True
    assert "Active bundles: polars" in b_load.output

    b_denied = frontend.execute_input("%parru_bundle scipy")
    assert b_denied.succeeded is False
    assert "not permitted" in b_denied.error_output

    # 4. %parru_stats
    frontend.execute_input("z = 123")
    stats_res = frontend.execute_input("%parru_stats")
    assert stats_res.succeeded is True
    assert "Session: ipy-human-1" in stats_res.output
    assert "L4 Arenas:" in stats_res.output
    assert "loaded=[polars]" in stats_res.output

    # 5. %parru_reset (soft vs --hard)
    soft_reset = frontend.execute_input("%parru_reset")
    assert soft_reset.succeeded is True
    assert "(soft)" in soft_reset.output
    assert frontend.execute_input("z").succeeded is False
    assert human_session.list_bundles()[1] == ("polars",)

    hard_reset = frontend.execute_input("%parru_reset --hard")
    assert hard_reset.succeeded is True
    assert "(hard)" in hard_reset.output
    assert human_session.list_bundles()[1] == ()

    # 6. %parru_attach <session_id> (attach to live FastMCP agent warm session!)
    attach_list = frontend.execute_input("%parru_attach")
    assert attach_list.succeeded is True
    assert "mcp-agent-42" in attach_list.output

    attached = frontend.execute_input("%parru_attach mcp-agent-42")
    assert attached.succeeded is True
    assert frontend.session.session_id == "mcp-agent-42"
    peek = frontend.execute_input("agent_answer")
    assert peek.succeeded is True
    assert peek.eval_response is not None
    assert peek.eval_response.result_repr == "777"

    # Unknown magic fails cleanly on host and does not run in guest.
    bad_magic = frontend.execute_input("%parru_unknown_cmd")
    assert bad_magic.succeeded is False
    assert "Unknown Parru magic" in bad_magic.error_output


def test_redaction_stream_chunk_boundaries_and_cell_output_redaction() -> None:
    sample_long = "sk-live-supervalue-987654"
    sample_short = "sk-live"
    stream = HostRedactionStream([sample_long, sample_short])
    assert sample_long not in repr(stream)
    assert sample_short not in repr(stream)

    payload = f"a={sample_long} b={sample_short} end".encode()
    expected = b"a=[REDACTED] b=[REDACTED] end"
    for chunk_size in range(1, len(payload) + 1):
        s = HostRedactionStream([sample_long, sample_short])
        collected = bytearray()
        for idx in range(0, len(payload), chunk_size):
            collected.extend(s.write_chunk(payload[idx : idx + chunk_size]))
            assert b"supervalue-987654" not in collected
        collected.extend(s.end_region())
        assert bytes(collected) == expected
        assert s.redactions == 2
        assert s.pending_len == 0

    # `end_region()` isolates partial prefixes between turns.
    region_stream = HostRedactionStream(["SUPERMARKER"])
    out1 = region_stream.write_chunk(b"turn1: SUPER")
    assert out1 == b"turn1: "
    assert region_stream.pending_len == 5
    out1_tail = region_stream.end_region()
    assert out1_tail == b"SUPER"
    out2 = region_stream.write_chunk(b"MARKER ok") + region_stream.end_region()
    assert out2 == b"MARKER ok"
    assert region_stream.regions_ended == 2
    assert region_stream.redactions == 0

    # End-to-end cell stdout, stderr, result_repr, display bundle, and traceback redaction.
    session = TestDoubleWarmSession(redacted_values=[sample_long])
    frontend = ParruTerminalFrontend(session)

    r_out = frontend.execute_input(
        "import sys\n"
        f"print('stdout:{sample_long}')\n"
        f"print('stderr:{sample_long}', file=sys.stderr)\n"
        f"'{sample_long}'\n"
    )
    assert r_out.succeeded is True
    assert sample_long not in r_out.output
    assert sample_long not in r_out.error_output
    assert "stdout:[REDACTED]" in r_out.output
    assert "stderr:[REDACTED]" in r_out.error_output
    assert r_out.eval_response is not None
    assert r_out.eval_response.result_repr == "'[REDACTED]'"

    r_err = frontend.execute_input(f"raise ValueError('leaked {sample_long}')")
    assert r_err.succeeded is False
    assert sample_long not in r_err.error_output
    assert "[REDACTED]" in r_err.error_output


def test_pure_stdlib_repl_loop_multiline_interrupt_and_zero_guest_posix() -> None:
    # Verify neither session.py nor ipython_frontend.py imports TTY/POSIX modules.
    forbidden_modules = {"termios", "tty", "pty", "fcntl"}
    src_dir = Path(__file__).resolve().parents[1] / "src" / "parru"
    for filename in ("session.py", "ipython_frontend.py", "mcp_server.py", "__main__.py"):
        tree = ast.parse((src_dir / filename).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_modules
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert node.module.split(".")[0] not in forbidden_modules

    # Exercise interactive REPL loop with multiline function, magic, `?`, Ctrl+C, and EOF.
    out_stream = io.StringIO()
    err_stream = io.StringIO()
    frontend = ParruTerminalFrontend(
        TestDoubleWarmSession(),
        output_stream=out_stream,
        error_stream=err_stream,
    )

    scripted_events: list[str | BaseException] = [
        "def double(n):",
        "    return n * 2",
        "",
        "double(21)",
        "double?",
        "%parru_stats",
        KeyboardInterrupt(),
        EOFError(),
    ]
    cursor = 0

    def _reader(_prompt: str) -> str:
        nonlocal cursor
        event = scripted_events[cursor]
        cursor += 1
        if isinstance(event, BaseException):
            raise event
        return event

    exit_code = frontend.run_repl(input_reader=_reader, banner=True)
    assert exit_code == 0
    captured_out = out_stream.getvalue()
    captured_err = err_stream.getvalue()
    assert "Parru Host Terminal REPL" in captured_out
    assert "Out[2]: 42" in captured_out
    assert "Signature:   double(n)" in captured_out
    assert "L4 Arenas:" in captured_out
    assert "KeyboardInterrupt" in captured_err
    assert isinstance(ipython_available(), bool)


@pytest.mark.requires_native
def test_pyo3_native_extension_smoke_if_built(tmp_path: Path) -> None:
    native = _load_built_native_extension(tmp_path)
    if native is None:
        if os.environ.get("PARRU_REQUIRE_LIVE_WASM") == "1":
            pytest.fail(
                "PARRU_REQUIRE_LIVE_WASM=1: parru._native PyO3 extension is not built in target/"
            )
        pytest.skip("parru._native PyO3 extension is not built in target/")

    assert native.ABI_TARGET == "abi3-py315"
    assert native.GIL_USED is False

    # 1. PyPatchFs / PyChannel round-trip including structured conflict & resolution.
    pf = native.PyPatchFs(str(tmp_path / "patchfs-native"))
    main_ch = pf.create_channel("main")
    c0 = main_ch.upsert_bytes("data/raw.bin", b"\x00\x01hello\xfe\xff")
    assert len(c0) == 64
    assert main_ch.read_bytes("data/raw.bin") == b"\x00\x01hello\xfe\xff"

    branch_ch = main_ch.fork("branch-1")
    change_main = main_ch.splice_bytes("data/raw.bin", 2, 5, b"MAIN!")
    change_branch = branch_ch.splice_bytes("data/raw.bin", 2, 5, b"BRAN!")

    diffs = main_ch.diff_to(branch_ch)
    assert len(diffs) == 1
    assert diffs[0].kind == "modified"
    assert diffs[0].path == "data/raw.bin"

    outcome = main_ch.apply_change(change_branch)
    assert len(outcome.new_conflicts) == 1
    conflicts = main_ch.list_conflicts()
    assert len(conflicts) == 1
    assert b"<<<<<<<" not in main_ch.read_bytes("data/raw.bin")

    main_ch.resolve_conflict_keep_side(conflicts[0].conflict_id, change_main)
    assert main_ch.list_conflicts() == []
    assert main_ch.read_bytes("data/raw.bin") == b"\x00\x01MAIN!\xfe\xff"

    # 2. PySecretVault: opaque handles, deny-by-default reads, opt-in reads, injection, redaction.
    policies = [
        native.PySecretPolicyEntry(
            "API_TOKEN",
            required=True,
            allow_guest_read_only_bytes=False,
            allowed_headers=["Authorization"],
            redact_in_output=True,
        ),
        native.PySecretPolicyEntry(
            "OPTIN_KEY",
            required=True,
            allow_guest_read_only_bytes=True,
            allowed_headers=[],
            redact_in_output=True,
        ),
    ]
    vault = native.PySecretVault.from_entries(
        "prod",
        {"API_TOKEN": b"sk-native-secret-12345", "OPTIN_KEY": "ro-optin-99"},
        policies,
    )
    assert "sk-native-secret-12345" not in repr(vault)
    api_handle = vault.handle_for_name("API_TOKEN")
    assert api_handle is not None
    with pytest.raises(native.SecretVaultError):
        vault.resolve_named_bytes_read_only("API_TOKEN")
    assert vault.resolve_named_bytes_read_only("OPTIN_KEY") == b"ro-optin-99"

    injected = vault.inject_header(api_handle, "Authorization", "Bearer {{secret}}")
    assert injected.name == "authorization"
    assert "sk-native-secret-12345" not in repr(injected)
    assert injected.expose_value_str() == "Bearer sk-native-secret-12345"
    assert vault.redact_str("tok=sk-native-secret-12345!") == "tok=[REDACTED]!"

    # 3. PyWarmSessionRegistry + TestDoubleWarmSession wired directly to native Rust engines!
    workspace = HostPatchWorkspace.open(
        root=tmp_path / "workspace-native",
        native_module=native,
        initial_channel="main",
    )
    assert workspace.uses_native is True
    session = TestDoubleWarmSession(
        session_id="native-wired-1",
        workspace=workspace,
        native_module=native,
        native_vault=vault,
        allowed_bundles=("numpy", "polars"),
    )
    assert session.uses_native_registry is True
    frontend = ParruTerminalFrontend(session)
    res = frontend.execute_input("print('hdr=sk-native-secret-12345')\n2 + 3")
    assert res.succeeded is True
    assert "hdr=[REDACTED]" in res.output
    assert "sk-native-secret-12345" not in res.output
    assert "Out[1]: 5" in res.output

    assert frontend.execute_input("%parru_channel branch native-exp").succeeded is True
    assert frontend.execute_input("%parru_bundle load numpy").succeeded is True
    stats = session.telemetry()
    assert stats.loaded_bundles == ("numpy",)
    assert stats.cells_executed == 1

    # Soft reset preserves loaded bundles consistently on native registry too.
    assert frontend.execute_input("%parru_reset").succeeded is True
    assert session.telemetry().loaded_bundles == ("numpy",)
    assert frontend.execute_input("%parru_reset --hard").succeeded is True
    assert session.telemetry().loaded_bundles == ()

    with pytest.raises(WarmSessionProtocolError):
        session.load_bundle("disallowed")
    session.close()
    # Closed native session fails closed cleanly and does NOT wedge the execution lock.
    with pytest.raises(WarmSessionProtocolError):
        session.eval_cell("1 + 1")
    with pytest.raises(WarmSessionProtocolError):
        session.eval_cell("1 + 1")

    # Closed native session magics translate native errors cleanly (no uncaught WarmSessionError).
    for magic_cmd in (
        "%parru_stats",
        "%parru_reset",
        "%parru_channel switch main",
        "%parru_bundle load numpy",
    ):
        magic_res = frontend.execute_input(magic_cmd)
        assert magic_res.succeeded is False
        assert magic_res.kind == "magic"
        assert magic_res.error_output

    with pytest.raises(WarmSessionProtocolError):
        session.cancel()

    # Read-only native channel writes and missing reads translate PatchFsError cleanly.
    ro_ch = workspace.fork_channel(
        workspace.resolve_channel("main").channel_id, "ro-ch", read_only=True
    )
    with pytest.raises(WarmSessionProtocolError):
        workspace.upsert_bytes(ro_ch.channel_id, "blocked.bin", b"nope")
    with pytest.raises(WarmSessionProtocolError):
        workspace.read_bytes(ro_ch.channel_id, "missing.bin")
    with pytest.raises(WarmSessionProtocolError):
        workspace.get_channel(999_999)


def test_redaction_stream_is_thread_safe_under_concurrent_access() -> None:
    marker = "sk-concurrent-redaction-8888"
    stream = HostRedactionStream([marker])
    errors: list[BaseException] = []

    def _worker(worker_id: int) -> None:
        try:
            for step in range(40):
                raw = f"w{worker_id}-s{step}:{marker}:tail"
                redacted = stream.redact_text(raw)
                assert redacted == f"w{worker_id}-s{step}:[REDACTED]:tail"
                assert marker not in redacted
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(idx,)) for idx in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)
        assert not t.is_alive()
    assert errors == []
    assert stream.redactions == 240
    assert stream.pending_len == 0


@pytest.mark.requires_native
def test_native_concurrent_close_during_active_turn_does_not_wedge_lock(tmp_path: Path) -> None:
    native = _load_built_native_extension(tmp_path)
    if native is None:
        if os.environ.get("PARRU_REQUIRE_LIVE_WASM") == "1":
            pytest.fail(
                "PARRU_REQUIRE_LIVE_WASM=1: parru._native PyO3 extension is not built in target/"
            )
        pytest.skip("parru._native PyO3 extension is not built in target/")

    workspace = HostPatchWorkspace.open(
        root=tmp_path / "workspace-close",
        native_module=native,
        initial_channel="main",
    )
    registry = native.PyWarmSessionRegistry(8)
    session = TestDoubleWarmSession(
        session_id="native-close-race-1",
        workspace=workspace,
        native_module=native,
        native_registry=registry,
        allowed_bundles=("numpy",),
    )
    frontend = ParruTerminalFrontend(session)

    worker_results: list[Any] = []
    worker_errors: list[BaseException] = []

    def _spin_cell() -> None:
        try:
            worker_results.append(session.eval_cell("i = 0\nwhile True:\n    i += 1\n"))
        except BaseException as exc:
            worker_errors.append(exc)

    worker = threading.Thread(target=_spin_cell)
    worker.start()

    # Wait until the native registry confirms the turn is actively running.
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        snap = registry.snapshot(session.session_id)
        if snap.state == "running":
            break
        time.sleep(0.005)
    assert registry.snapshot(session.session_id).state == "running"

    # Concurrently close the session mid-turn.
    session.close()
    worker.join(timeout=3.0)
    assert not worker.is_alive()
    assert worker_errors == []
    assert len(worker_results) == 1
    assert worker_results[0].cancelled is True

    # Execution lock must NOT be wedged: calls fail with NOT_INITIALIZED, never BUSY/deadlock.
    with pytest.raises(WarmSessionProtocolError) as exc_info:
        session.eval_cell("1 + 1")
    assert exc_info.value.code == SessionErrorCode.NOT_INITIALIZED

    assert frontend.execute_input("%parru_reset").succeeded is False
    assert frontend.execute_input("%parru_stats").succeeded is False
    assert frontend.execute_input("%parru_channel switch main").succeeded is False
    assert frontend.execute_input("%parru_bundle load numpy").succeeded is False


def test_channel_ls_mv_magics_and_hub_limits() -> None:
    hub = WarmSessionHub(
        session_factory=TestDoubleWarmSession,
    )
    ws = hub.workspace
    main_id = ws.resolve_channel("main").channel_id
    ws.create_directory(main_id, "docs")
    ws.upsert_bytes(main_id, "docs/a.txt", b"alpha")
    ws.upsert_bytes(main_id, "docs/b.txt", b"beta")
    ws.upsert_bytes(main_id, "docs/c.txt", b"gamma")

    frontend = ParruTerminalFrontend(hub=hub)
    ls1 = frontend.execute_input("%parru_channel ls docs --limit 2")
    assert ls1.succeeded is True
    assert "a.txt" in ls1.output
    assert "b.txt" in ls1.output
    assert "next_cursor=b.txt" in ls1.output

    ls2 = frontend.execute_input("%parru_channel ls docs --limit 2 --cursor b.txt")
    assert ls2.succeeded is True
    assert "c.txt" in ls2.output
    assert "next_cursor=" not in ls2.output

    mv = frontend.execute_input("%parru_channel mv docs/c.txt docs/z.txt")
    assert mv.succeeded is True
    assert ws.read_bytes(main_id, "docs/z.txt") == b"gamma"

    # Invalid cursors and scalar secret strings fail closed on pure-Python double too.
    for bad_cursor in ("nested/cursor", "nul\x00cursor"):
        with pytest.raises(WarmSessionProtocolError):
            ws.list_dir(main_id, "docs", cursor=bad_cursor)
    for bad_patterns in ("not-a-list", b"not-a-list", bytearray(b"not-a-list")):
        with pytest.raises(TypeError):
            HostRedactionStream(bad_patterns)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            HostRedactionStream.from_native_or_patterns(bad_patterns)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            TestDoubleWarmSession(redacted_values=bad_patterns)  # ty: ignore[invalid-argument-type]

    # Regression: WarmSessionHub rejects duplicate session_ids and enforces max_sessions.
    cap_hub = WarmSessionHub(
        session_factory=TestDoubleWarmSession, max_sessions=2, eviction_policy="reject"
    )
    s1 = cap_hub.create_session(session_id="dup-id")
    # Idempotent register of same session object succeeds.
    assert cap_hub.register(s1) is s1
    with pytest.raises(WarmSessionProtocolError, match="already exists"):
        cap_hub.create_session(session_id="dup-id")
    with pytest.raises(WarmSessionProtocolError, match="already exists"):
        cap_hub.register(TestDoubleWarmSession(session_id="dup-id"))
    cap_hub.create_session(session_id="second-id")
    with pytest.raises(WarmSessionProtocolError, match="capacity reached"):
        cap_hub.create_session(session_id="third-id")

    # Regression: ParruTerminalFrontend(session) without hub inherits session.workspace!
    standalone_ws = HostPatchWorkspace()
    standalone_main = standalone_ws.resolve_channel("main").channel_id
    standalone_ws.upsert_bytes(standalone_main, "solo.txt", b"solo-data")
    standalone_sess = TestDoubleWarmSession(session_id="solo-1", workspace=standalone_ws)
    standalone_fe = ParruTerminalFrontend(standalone_sess)
    solo_ls = standalone_fe.execute_input("%parru_channel ls")
    assert solo_ls.succeeded is True
    assert "solo.txt" in solo_ls.output
    solo_mv = standalone_fe.execute_input("%parru_channel mv solo.txt renamed.txt")
    assert solo_mv.succeeded is True
    assert standalone_ws.read_bytes(standalone_main, "renamed.txt") == b"solo-data"


def test_cli_requires_native_patchfs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("parru.ipython_frontend.load_native_module", lambda: None)
    monkeypatch.setattr("parru.session.load_native_module", lambda: None)
    for backend_arg in ("duckdb", "in_memory"):
        fail_err = io.StringIO()
        fail_rc = ipython_main(
            [
                "--patchfs-root",
                str(tmp_path / f"no-native-{backend_arg}"),
                "--patchfs-backend",
                backend_arg,
                "--exec",
                "1 + 1",
            ],
            output_stream=io.StringIO(),
            error_stream=fail_err,
        )
        assert fail_rc == 2
        assert "requires compiled parru._native" in fail_err.getvalue()


@pytest.mark.live_wasm
def test_ipython_cli_entrypoints() -> None:
    # CLI module entrypoint (`python -m parru.ipython_frontend` and `python -m parru ipython`).
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    rc = ipython_main(
        ["--session-id", "cli-test-1", "--exec", "20 + 22", "--no-ipython"],
        output_stream=out_buf,
        error_stream=err_buf,
    )
    assert rc == 0, err_buf.getvalue()
    assert "Out[1]: 42" in out_buf.getvalue()

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "parru.ipython_frontend",
            "--session-id",
            "subproc-cli-1",
            "--exec",
            "%parru_stats",
            "--no-ipython",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "Session: subproc-cli-1" in proc.stdout
    assert "PatchFS: backend=" in proc.stdout

    pkg_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "parru",
            "ipython",
            "--session-id",
            "subproc-pkg-1",
            "--exec",
            "6 * 7",
            "--no-ipython",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert pkg_proc.returncode == 0, pkg_proc.stderr
    assert "Out[1]: 42" in pkg_proc.stdout


def _secretspec_manifest(tmp_path: Path) -> Path:
    manifest_path = tmp_path / "secretspec.toml"
    dotenv_path = tmp_path / ".env.prod"
    manifest_path.write_text(
        '[project]\nname = "parru-host-test"\nrevision = "1.0"\n\n'
        "[profiles.default]\n"
        'OPENAI_KEY = { description = "OpenAI API key", required = true }\n'
        'OPTIN_TOKEN = { description = "Opt-in read-only token", required = true }\n'
        'MISSING_OPT = { description = "Optional secret", required = false }\n',
        encoding="utf-8",
    )
    dotenv_path.write_text(
        "OPENAI_KEY=sk-secretspec-live-host-112233\nOPTIN_TOKEN=optin-host-token-99\n",
        encoding="utf-8",
    )

    return manifest_path


@pytest.mark.live_wasm
def test_ipython_cli_persistent_duckdb_and_secretspec(tmp_path: Path) -> None:
    native = _load_built_native_extension(tmp_path)
    assert native is not None
    manifest_path = _secretspec_manifest(tmp_path)
    # Wire live DuckDB + live secretspec vault through ParruTerminalFrontend & CLI `main()`!
    cli_db_root = tmp_path / "cli-persistent-duckdb"
    cli_out = io.StringIO()
    cli_err = io.StringIO()
    cli_rc = ipython_main(
        [
            "--session-id",
            "live-cli-duck-1",
            "--patchfs-root",
            str(cli_db_root),
            "--patchfs-backend",
            "duckdb",
            "--secretspec",
            str(manifest_path),
            "--secretspec-profile",
            "default",
            "--secretspec-provider",
            "dotenv:.env.prod",
            "--exec",
            "print('secret=sk-secretspec-live-host-112233')\n40 + 2",
            "--no-ipython",
        ],
        native_module=native,
        output_stream=cli_out,
        error_stream=cli_err,
    )
    assert cli_rc == 0, cli_err.getvalue()
    assert "Out[1]: 42" in cli_out.getvalue()
    assert "secret=[REDACTED]" in cli_out.getvalue()
    assert "sk-secretspec-live-host-112233" not in cli_out.getvalue()
    assert "sk-secretspec-live-host-112233" not in cli_err.getvalue()
    assert (cli_db_root / "patchfs_graph.duckdb").is_file()


@pytest.mark.requires_native
def test_native_persistent_duckdb_secretspec_concurrency(tmp_path: Path) -> None:
    native = _load_built_native_extension(tmp_path)
    if native is None:
        if os.environ.get("PARRU_REQUIRE_LIVE_WASM") == "1":
            pytest.fail(
                "PARRU_REQUIRE_LIVE_WASM=1: parru._native PyO3 extension is not built in target/"
            )
        pytest.skip("parru._native PyO3 extension is not built in target/")

    # Verify load_native_extension_from_path helper also succeeds on the real cdylib.
    repo_root = Path(__file__).resolve().parents[3]
    built_lib = next(
        (
            p
            for p in (
                repo_root / "target" / "debug" / "libparru_py.dylib",
                repo_root / "target" / "release" / "libparru_py.dylib",
                repo_root / "target" / "debug" / "libparru_py.so",
                repo_root / "target" / "release" / "libparru_py.so",
            )
            if p.is_file()
        ),
        None,
    )
    if built_lib is not None:
        reloaded = load_native_extension_from_path(built_lib, staging_dir=tmp_path / "stage")
        assert reloaded.ABI_TARGET == "abi3-py315"
        assert reloaded.GIL_USED is False

    # 1. Persistent DuckDB 2.0.1 PatchFS: move_path, cursor list_dir, reopen durability.
    db_root = tmp_path / "persistent-duckdb"
    ws1 = HostPatchWorkspace.open_duckdb(db_root, native_module=native, initial_channel="main")
    assert ws1.uses_native is True
    assert ws1.backend == "duckdb"
    assert ws1.duckdb_version is not None
    assert "2.0" in ws1.duckdb_version

    main_id = ws1.resolve_channel("main").channel_id
    ws1.create_directory(main_id, "datasets")
    ws1.upsert_bytes(main_id, "datasets/01_a.bin", b"\x00\x01alpha")
    ws1.upsert_bytes(main_id, "datasets/02_b.bin", b"\x02\x03beta")
    ws1.upsert_bytes(main_id, "datasets/03_c.bin", b"\x04\x05gamma")

    # Cursor-paginated list_dir across 3 entries with limit=2.
    p1 = ws1.list_dir(main_id, "datasets", limit=2)
    assert [e.name for e in p1.entries] == ["01_a.bin", "02_b.bin"]
    assert p1.next_cursor == "02_b.bin"
    p2 = ws1.list_dir(main_id, "datasets", cursor=p1.next_cursor, limit=2)
    assert [e.name for e in p2.entries] == ["03_c.bin"]
    assert p2.next_cursor is None

    # Zero-copy atomic move_path on directory (moves all descendants).
    ws1.move_path(main_id, "datasets", "archive/run1")
    assert ws1.read_bytes(main_id, "archive/run1/02_b.bin") == b"\x02\x03beta"
    ws1.fork_channel(main_id, "branch-duck")
    # Drop ws1 to close DuckDB + fjall, then reopen from disk!
    del ws1

    ws2 = HostPatchWorkspace.open_duckdb(db_root, native_module=native, initial_channel="main")
    assert {ch.name for ch in ws2.list_channels()} == {"main", "branch-duck"}
    main2_id = ws2.resolve_channel("main").channel_id
    assert ws2.read_bytes(main2_id, "archive/run1/01_a.bin") == b"\x00\x01alpha"
    reopened_page = ws2.list_dir(main2_id, "archive/run1", limit=10)
    assert [e.name for e in reopened_page.entries] == ["01_a.bin", "02_b.bin", "03_c.bin"]

    # 2. Live secretspec 0.22.0 manifest/profile loading + zero plaintext/path leakage!
    manifest_path = _secretspec_manifest(tmp_path)
    # Default least-privilege vault via from_secretspec.
    default_vault = HostSecretVault.from_secretspec(
        manifest_path,
        profile="default",
        provider="dotenv:.env.prod",
        reason="pytest live secretspec",
        native_module=native,
    )
    assert default_vault.uses_native is True
    assert default_vault.project == "parru-host-test"
    assert default_vault.provider_scheme == "dotenv"
    assert "sk-secretspec-live-host-112233" not in repr(default_vault)
    assert ".env.prod" not in repr(default_vault)
    with pytest.raises(WarmSessionProtocolError):
        default_vault.resolve_named_bytes_read_only("OPENAI_KEY")

    # Explicit policy vault granting header injection on OPENAI_KEY & opt-in bytes on OPTIN_TOKEN.
    policy_vault = HostSecretVault.from_secretspec(
        manifest_path,
        profile="default",
        provider="dotenv:.env.prod",
        policies=(
            SecretPolicySpec(
                name="OPENAI_KEY",
                allowed_headers=("Authorization",),
                allow_guest_read_only_bytes=False,
            ),
            SecretPolicySpec(
                name="OPTIN_TOKEN",
                allow_guest_read_only_bytes=True,
            ),
        ),
        native_module=native,
    )
    assert policy_vault.resolve_named_bytes_read_only("OPTIN_TOKEN") == b"optin-host-token-99"
    api_h = policy_vault.handle_for_name("OPENAI_KEY")
    assert api_h is not None
    hdr = policy_vault.inject_header(api_h, "Authorization", "Bearer {{secret}}")
    assert hdr.expose_value_str() == "Bearer sk-secretspec-live-host-112233"
    assert "sk-secretspec-live-host-112233" not in repr(hdr)

    # Check `%parru_stats`, `%parru_channel ls`, and `%parru_channel mv` when
    # ParruTerminalFrontend(sess) is constructed WITHOUT passing hub= explicitly!
    hub = WarmSessionHub(
        session_factory=TestDoubleWarmSession,
        workspace=ws2,
        secret_vault=policy_vault,
        native_module=native,
        max_sessions=2,
        eviction_policy="reject",
    )
    sess = hub.create_session(session_id="live-stats-1", channel_name="main")
    sess_second = hub.create_session(session_id="live-stats-2", channel_name="main")
    # Shared native PyWarmSessionRegistry across hub sessions + duplicate/capacity fail-closed.
    assert isinstance(sess, TestDoubleWarmSession)
    assert isinstance(sess_second, TestDoubleWarmSession)
    assert sess.native_registry is hub.native_registry
    assert sess_second.native_registry is hub.native_registry
    with pytest.raises(WarmSessionProtocolError, match="already exists"):
        hub.create_session(session_id="live-stats-1", channel_name="main")
    with pytest.raises(WarmSessionProtocolError, match="capacity reached"):
        hub.create_session(session_id="live-stats-3", channel_name="main")

    # Standalone ParruTerminalFrontend(sess) inherits live DuckDB workspace & vault!
    fe = ParruTerminalFrontend(sess)
    stats_out = fe.execute_input("%parru_stats")
    assert stats_out.succeeded is True
    assert "PatchFS: backend=duckdb" in stats_out.output
    assert "native=True" in stats_out.output
    assert "Secrets: profile=default, provider=dotenv" in stats_out.output
    assert "sk-secretspec-live-host-112233" not in stats_out.output
    assert ".env.prod" not in stats_out.output
    ls_out = fe.execute_input("%parru_channel ls archive/run1")
    assert ls_out.succeeded is True
    assert "01_a.bin" in ls_out.output
    mv_out = fe.execute_input("%parru_channel mv archive/run1/03_c.bin archive/run1/03_moved.bin")
    assert mv_out.succeeded is True
    assert ws2.read_bytes(main2_id, "archive/run1/03_moved.bin") == b"\x04\x05gamma"

    # 3. Oversized >64 KiB redaction pattern & scalar str/bytes fail closed (never panic/split).
    with pytest.raises(native.SecretVaultError):
        native.PyRedactionStream.from_secrets([b"X" * (64 * 1024 + 1)])
    with pytest.raises(TypeError):
        native.PyRedactionStream.from_secrets("scalar-secret")
    with pytest.raises(TypeError):
        native.PyRedactionStream.from_secrets(b"scalar-secret")
    with pytest.raises(TypeError):
        HostRedactionStream.from_native_or_patterns("scalar-secret", native_module=native)
    for bad_cursor in ("bad/cursor", "nul\x00cursor"):
        with pytest.raises(WarmSessionProtocolError):
            ws2.list_dir(main2_id, "archive/run1", cursor=bad_cursor)

    # 4. Concurrent multi-threaded Python 3.15 access to RwLock-backed DuckDB PatchFS + Vault.
    mt_errors: list[BaseException] = []
    mt_ws = HostPatchWorkspace.open(
        root=tmp_path / "mt-duckdb",
        backend=PatchFsBackend.DUCKDB_IN_MEMORY,
        native_module=native,
        initial_channel="main",
    )
    mt_main = mt_ws.resolve_channel("main").channel_id
    mt_ws.upsert_bytes(mt_main, "shared.bin", b"shared-payload-0123456789")

    def _mt_worker(idx: int) -> None:
        try:
            branch = mt_ws.fork_channel(mt_main, f"mt-br-{idx}")
            buf = bytearray(f"worker-{idx}-payload".encode())
            mt_ws.upsert_bytes(branch.channel_id, f"item-{idx}.bin", bytes(buf))
            for _ in range(10):
                assert mt_ws.read_bytes(mt_main, "shared.bin") == b"shared-payload-0123456789"
                assert mt_ws.read_bytes(branch.channel_id, f"item-{idx}.bin") == bytes(buf)
                page = mt_ws.list_dir(branch.channel_id, "", limit=10)
                assert len(page.entries) == 2
                assert (
                    policy_vault.redact_text(f"w={idx} sk-secretspec-live-host-112233")
                    == f"w={idx} [REDACTED]"
                )
        except BaseException as exc:
            mt_errors.append(exc)

    threads = [threading.Thread(target=_mt_worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
        assert not t.is_alive()
    assert mt_errors == []
