"""Live Wasm64 SDK regression tests for hard-cancel and timeout reset semantics (R1)."""

import asyncio
import threading
import time

import pytest

from parru import CancelDisposition, SandboxWarmSession


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _wasm_section(section_id: int, payload: bytes) -> bytes:
    return bytes([section_id]) + _encode_uleb128(len(payload)) + payload


def _wasm_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return _encode_uleb128(len(raw)) + raw


def _minimal_dylink_wasm64_side_module(export_name: str = "parru_reset_probe_inc") -> bytes:
    """Build a self-contained Wasm64 `dylink.0` side module exporting `(i64) -> i64`."""
    mem_info = bytes([1]) + _encode_uleb128(4) + bytes([0, 0, 0, 0])
    dylink_payload = _wasm_str("dylink.0") + mem_info
    type_sec = _encode_uleb128(1) + bytes([0x60, 1, 0x7E, 1, 0x7E])
    func_sec = _encode_uleb128(1) + _encode_uleb128(0)
    export_sec = _encode_uleb128(1) + _wasm_str(export_name) + bytes([0x00]) + _encode_uleb128(0)
    body = bytes([0x00, 0x20, 0x00, 0x42, 0x01, 0x7C, 0x0B])
    code_sec = _encode_uleb128(1) + _encode_uleb128(len(body)) + body
    return (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(0, dylink_payload)
        + _wasm_section(1, type_sec)
        + _wasm_section(3, func_sec)
        + _wasm_section(7, export_sec)
        + _wasm_section(10, code_sec)
    )


def _cancel_after_ready(
    session: SandboxWarmSession,
    ready: threading.Event,
    *,
    delay_s: float = 0.0,
    check_stale_and_dup: bool = False,
) -> tuple[threading.Thread, dict[str, object]]:
    outcome: dict[str, object] = {}

    def _worker() -> None:
        try:
            if not ready.wait(timeout=10.0):
                outcome["error"] = TimeoutError("guest cell did not signal readiness")
                return
            if delay_s > 0.0:
                time.sleep(delay_s)
            cid = session.active_cell_id
            outcome["active_cell_id"] = cid
            if cid is None:
                outcome["error"] = AssertionError("expected active_cell_id while cell is running")
                return
            if check_stale_and_dup:
                outcome["stale"] = session.cancel(cid + 999)
            outcome["disposition"] = session.cancel(cid)
            if check_stale_and_dup:
                outcome["duplicate"] = session.cancel(cid)
        except BaseException as exc:  # pragma: no cover - surfaced in test assertion
            outcome["error"] = exc

    thread = threading.Thread(target=_worker, name="parru-r1-cancel-worker", daemon=True)
    thread.start()
    return thread, outcome


@pytest.mark.live_wasm
@pytest.mark.parametrize(
    ("dynamic", "continuation"),
    [
        pytest.param(True, False, id="dynamic"),
        pytest.param(False, False, id="sealed"),
        pytest.param(True, True, id="continuation"),
    ],
)
def test_live_cancel_and_timeout_reset_contract(dynamic: bool, continuation: bool) -> None:
    """Verify exact reset, generation, state loss, and file survival across guest variants."""
    ready = threading.Event()
    side_effect_calls = 0

    def signal_ready() -> bool:
        ready.set()
        return True

    def record_side_effect() -> int:
        nonlocal side_effect_calls
        side_effect_calls += 1
        return side_effect_calls

    with SandboxWarmSession(
        dynamic=dynamic,
        continuation=continuation,
        dylink_manifest_path=False,
        turn_timeout_ms=5000,
        durability="ephemeral",
    ) as session:
        assert session.supports_dynamic_linking is dynamic
        assert session.continuation is continuation
        session.add_func("signal_ready", signal_ready)
        session.add_func("record_side_effect", record_side_effect)
        session.add_resource("config", {"base": 20}, methods=["get"])

        # Establish variables, imports, a function, a committed workspace file, and a host call.
        setup = session.eval_cell(
            "import math\n"
            "marker = 42\n"
            "def double(x):\n"
            "    return x * 2\n"
            "with open('/work/saved.txt', 'w', encoding='utf-8') as f:\n"
            "    f.write('committed-before-interrupt')\n"
            "(marker, double(21), int(math.sqrt(16)), config.get('base'), record_side_effect())"
        )
        assert setup.succeeded, setup
        assert setup.result_repr == "(42, 42, 4, 20, 1)"
        assert setup.store_generation == 0
        assert not setup.interpreter_reset
        assert side_effect_calls == 1

        # Control 1: ordinary Python exception keeps warm state and generation unchanged.
        ordinary_err = session.eval_cell("1 / 0")
        assert not ordinary_err.succeeded
        assert not ordinary_err.cancelled
        assert not ordinary_err.interpreter_reset
        assert ordinary_err.store_generation == 0
        assert ordinary_err.exception is not None
        assert ordinary_err.exception.exception_type == "ZeroDivisionError"
        assert not ordinary_err.exception.interrupted

        kept_after_err = session.eval_cell(
            "(marker, double(21), int(math.sqrt(16)), open('/work/saved.txt').read())"
        )
        assert kept_after_err.succeeded, kept_after_err
        assert kept_after_err.result_repr == "(42, 42, 4, 'committed-before-interrupt')"
        assert not kept_after_err.interpreter_reset
        assert kept_after_err.store_generation == 0

        # Control 2: idle cancel is a safe no-op.
        assert session.active_cell_id is None
        assert session.cancel() == CancelDisposition.NO_ACTIVE_CELL
        assert session.cancel(999) == CancelDisposition.NO_ACTIVE_CELL
        assert session.telemetry().store_generation == 0

        # Active CPU loop cancellation by exact cell ID.
        ready.clear()
        worker, cancel_info = _cancel_after_ready(session, ready, check_stale_and_dup=True)
        try:
            cancelled_loop = session.eval_cell(
                "record_side_effect()\nsignal_ready()\nwhile True:\n    pass"
            )
        finally:
            worker.join(timeout=10.0)
        assert not worker.is_alive()
        assert "error" not in cancel_info, cancel_info
        assert isinstance(cancel_info["active_cell_id"], int)
        assert cancel_info["stale"] == CancelDisposition.STALE_CELL
        assert cancel_info["disposition"] == CancelDisposition.SIGNALLED
        assert cancel_info["duplicate"] == CancelDisposition.ALREADY_CANCELLING

        assert not cancelled_loop.succeeded
        assert cancelled_loop.cancelled
        assert cancelled_loop.interpreter_reset
        assert cancelled_loop.store_generation == 1
        assert cancelled_loop.exception is not None
        assert cancelled_loop.exception.exception_type == "KeyboardInterrupt"
        assert cancelled_loop.exception.interrupted
        assert session.active_cell_id is None
        assert session.telemetry().store_generation == 1
        assert side_effect_calls == 2

        # Next cell reports reset=False, confirms Python state cleared, file kept, no replay.
        after_loop = session.eval_cell(
            "("
            "'marker' in globals(), "
            "'double' in globals(), "
            "'math' in globals(), "
            "open('/work/saved.txt').read(), "
            "config.get('base'), "
            "6 * 7"
            ")"
        )
        assert after_loop.succeeded, after_loop
        assert not after_loop.interpreter_reset
        assert after_loop.store_generation == 1
        assert after_loop.result_repr == (
            "(False, False, False, 'committed-before-interrupt', 20, 42)"
        )
        assert side_effect_calls == 2

        # Active sleep cancellation by exact cell ID.
        reseed = session.eval_cell(
            "import json\nmarker = 99\ndef triple(x):\n    return x * 3\nmarker"
        )
        assert reseed.succeeded, reseed
        ready.clear()
        sleep_worker, sleep_cancel = _cancel_after_ready(session, ready, delay_s=0.03)
        t0 = time.perf_counter()
        try:
            cancelled_sleep = session.eval_cell("import time\nsignal_ready()\ntime.sleep(5)")
        finally:
            sleep_worker.join(timeout=10.0)
        elapsed_s = time.perf_counter() - t0
        assert not sleep_worker.is_alive()
        assert "error" not in sleep_cancel, sleep_cancel
        assert sleep_cancel["disposition"] == CancelDisposition.SIGNALLED
        assert elapsed_s < 4.0, f"sleep cancellation did not wake promptly ({elapsed_s:.2f}s)"
        assert not cancelled_sleep.succeeded
        assert cancelled_sleep.cancelled
        assert cancelled_sleep.interpreter_reset
        assert cancelled_sleep.store_generation == 2
        assert cancelled_sleep.exception is not None
        assert cancelled_sleep.exception.exception_type == "KeyboardInterrupt"
        assert cancelled_sleep.exception.interrupted

        after_sleep = session.eval_cell(
            "("
            "'marker' in globals(), "
            "'json' in globals(), "
            "'triple' in globals(), "
            "open('/work/saved.txt').read()"
            ")"
        )
        assert after_sleep.succeeded, after_sleep
        assert not after_sleep.interpreter_reset
        assert after_sleep.store_generation == 2
        assert after_sleep.result_repr == "(False, False, False, 'committed-before-interrupt')"

        # Wall-clock timeouts retain distinct TimeoutError (cancelled=False) and reset once.
        expected_gen = 2
        for timeout_code in ("while True:\n    pass", "import time\ntime.sleep(5)"):
            assert session.eval_cell("marker = 123").succeeded
            session.set_turn_timeout_ms(80)
            try:
                timed_out = session.eval_cell(timeout_code)
            finally:
                session.set_turn_timeout_ms(5000)
            expected_gen += 1
            assert not timed_out.succeeded
            assert not timed_out.cancelled
            assert timed_out.interpreter_reset
            assert timed_out.store_generation == expected_gen
            assert timed_out.exception is not None
            assert timed_out.exception.exception_type == "TimeoutError"
            assert not timed_out.exception.interrupted

            after_timeout = session.eval_cell(
                "('marker' in globals(), open('/work/saved.txt').read(), 6 * 7)"
            )
            assert after_timeout.succeeded, after_timeout
            assert not after_timeout.interpreter_reset
            assert after_timeout.store_generation == expected_gen
            assert after_timeout.result_repr == "(False, 'committed-before-interrupt', 42)"


@pytest.mark.live_wasm
def test_live_previously_linked_dynamic_session_reset_preserves_link() -> None:
    """Hard cancel and timeout on a linked dynamic session clear globals but keep linked code."""
    ready = threading.Event()
    side_wasm = _minimal_dylink_wasm64_side_module("parru_reset_probe_inc")

    with SandboxWarmSession(
        dynamic=True,
        dylink_manifest_path=False,
        turn_timeout_ms=5000,
        durability="ephemeral",
    ) as session:
        receipt = session.link_dylink_bytes("reset_probe_side", side_wasm, [])
        assert "parru_reset_probe_inc" in receipt["exported_functions"]
        session.add_func("signal_ready", ready.set)

        call_linked_code = (
            "import ctypes\n"
            "_lib = ctypes.CDLL(None)\n"
            "_fn = _lib.parru_reset_probe_inc\n"
            "_fn.argtypes = [ctypes.c_int64]\n"
            "_fn.restype = ctypes.c_int64\n"
            "_fn(41)"
        )
        setup = session.eval_cell(
            "marker = 'linked-before'\n"
            "with open('/work/linked.txt', 'w', encoding='utf-8') as f:\n"
            "    f.write('kept-across-linked-reset')\n" + call_linked_code
        )
        assert setup.succeeded, setup
        assert setup.result_repr == "42"
        assert setup.store_generation == 0

        # 1. Hard cancel active loop.
        ready.clear()
        worker, cancel_info = _cancel_after_ready(session, ready)
        try:
            cancelled = session.eval_cell("signal_ready()\nwhile True:\n    pass")
        finally:
            worker.join(timeout=10.0)
        assert not worker.is_alive()
        assert "error" not in cancel_info, cancel_info
        assert cancel_info["disposition"] == CancelDisposition.SIGNALLED
        assert not cancelled.succeeded
        assert cancelled.cancelled
        assert cancelled.interpreter_reset
        assert cancelled.store_generation == 1

        after_cancel = session.eval_cell(
            "had_marker = 'marker' in globals()\n"
            "had_fn = '_fn' in globals()\n"
            + call_linked_code
            + "\n(had_marker, had_fn, _fn(41), open('/work/linked.txt').read())"
        )
        assert after_cancel.succeeded, after_cancel
        assert not after_cancel.interpreter_reset
        assert after_cancel.store_generation == 1
        assert after_cancel.result_repr == "(False, False, 42, 'kept-across-linked-reset')"

        # 2. Wall-clock timeout also preserves the dynamically linked module.
        assert session.eval_cell("marker = 'before-timeout'").succeeded
        session.set_turn_timeout_ms(80)
        try:
            timed_out = session.eval_cell("while True:\n    pass")
        finally:
            session.set_turn_timeout_ms(5000)
        assert not timed_out.succeeded
        assert not timed_out.cancelled
        assert timed_out.interpreter_reset
        assert timed_out.store_generation == 2
        assert timed_out.exception is not None
        assert timed_out.exception.exception_type == "TimeoutError"

        after_timeout = session.eval_cell(
            "had_marker = 'marker' in globals()\n"
            + call_linked_code
            + "\n(had_marker, _fn(99), open('/work/linked.txt').read())"
        )
        assert after_timeout.succeeded, after_timeout
        assert not after_timeout.interpreter_reset
        assert after_timeout.store_generation == 2
        assert after_timeout.result_repr == "(False, 100, 'kept-across-linked-reset')"


@pytest.mark.live_wasm
@pytest.mark.asyncio
@pytest.mark.parametrize("dynamic", [True, False], ids=["dynamic", "sealed"])
async def test_live_async_queued_cancel_vs_active_cell_reset(dynamic: bool) -> None:
    """Cancelling a queued async task preserves active state; cancelling active resets once."""
    loop = asyncio.get_running_loop()
    ready = asyncio.Event()
    release = threading.Event()

    def block_until_released() -> bool:
        loop.call_soon_threadsafe(ready.set)
        return release.wait(timeout=10.0)

    def signal_ready() -> bool:
        loop.call_soon_threadsafe(ready.set)
        return True

    async with SandboxWarmSession(
        dynamic=dynamic,
        dylink_manifest_path=False,
        turn_timeout_ms=5000,
        durability="ephemeral",
    ) as session:
        session.add_func("block_until_released", block_until_released)
        session.add_func("signal_ready", signal_ready)

        setup = await session.eval_cell_async(
            "marker = 77\n"
            "with open('/work/async_saved.txt', 'w', encoding='utf-8') as f:\n"
            "    f.write('persisted-async')\n"
            "marker"
        )
        assert setup.succeeded, setup
        assert setup.store_generation == 0

        # 1. Cancel a queued task while an active cell is running: zero state loss, zero reset.
        ready.clear()
        release.clear()
        active_task = asyncio.create_task(
            session.eval_cell_async("block_until_released()\nmarker + 1")
        )
        try:
            await asyncio.wait_for(ready.wait(), timeout=10.0)
            active_id = session.active_cell_id
            assert active_id is not None

            queued_task = asyncio.create_task(
                session.eval_cell_async(
                    "marker = 999\nopen('/work/queued_unwanted.txt', 'w').write('bad')"
                )
            )
            await asyncio.sleep(0.05)
            queued_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(queued_task, timeout=2.0)

            assert session.active_cell_id == active_id
            release.set()
            active_reply = await asyncio.wait_for(active_task, timeout=10.0)
        finally:
            release.set()
            if not active_task.done():
                active_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(active_task, timeout=10.0)

        assert active_reply.succeeded, active_reply
        assert active_reply.result_repr == "78"
        assert not active_reply.interpreter_reset
        assert active_reply.store_generation == 0
        assert "work/queued_unwanted.txt" not in session.list_files()
        assert (await session.eval_cell_async("marker")).result_repr == "77"

        # 2. Cancel the active async cell: generation increments once, globals clear, file kept.
        ready.clear()
        loop_task = asyncio.create_task(
            session.eval_cell_async("signal_ready()\nwhile True:\n    pass")
        )
        await asyncio.wait_for(ready.wait(), timeout=10.0)
        assert session.active_cell_id is not None
        loop_task.cancel()
        loop.call_soon(loop_task.cancel)
        loop.call_soon(loop_task.cancel)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(loop_task, timeout=10.0)

        assert session.active_cell_id is None
        telemetry = session.telemetry()
        assert telemetry.store_generation == 1
        assert telemetry.turns_cancelled == 1

        next_reply = await session.eval_cell_async(
            "('marker' in globals(), open('/work/async_saved.txt').read(), 6 * 7)"
        )
        assert next_reply.succeeded, next_reply
        assert not next_reply.interpreter_reset
        assert next_reply.store_generation == 1
        assert next_reply.result_repr == "(False, 'persisted-async', 42)"
