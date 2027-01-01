"""Real guest checkpoints, forced escalation and isolation of adjacent turns."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from parru import CancelDisposition, SandboxWarmSession
from parru.session import WarmSessionProtocolError

pytestmark = pytest.mark.live_wasm


@pytest.mark.parametrize(("dynamic", "continuation"), [(False, False), (True, False), (True, True)])
def test_cooperative_delivery_and_hard_fallback(dynamic: bool, continuation: bool) -> None:
    ready = threading.Event()

    def started() -> bool:
        ready.set()
        return True

    with (
        SandboxWarmSession(
            dynamic=dynamic,
            continuation=continuation,
            dylink_manifest_path=False,
            turn_timeout_ms=4000,
            durability="ephemeral",
        ) as session,
        ThreadPoolExecutor(max_workers=1) as worker,
    ):
        session.add_func("started", started)
        assert session.eval_cell("import time\nmarker = [42]\noriginal = marker").succeeded
        assert session.interrupt(1) == CancelDisposition.NO_ACTIVE_CELL
        for grace in (-1, 1001, True, 0.5):
            with pytest.raises(WarmSessionProtocolError):
                session.interrupt(1, grace_ms=grace)

        def request(code: str, grace_ms: int = 250):
            ready.clear()
            future = worker.submit(session.eval_cell, code)
            assert ready.wait(3)
            # Get past the readiness callback so the sleep/loop must wake on its own.
            time.sleep(0.03)
            cell = session.active_cell_id
            assert cell is not None
            assert session.interrupt(cell + 1) == CancelDisposition.STALE_CELL
            assert session.interrupt(cell, grace_ms=grace_ms) == CancelDisposition.SIGNALLED
            return future.result(timeout=6)

        for code in ("time.sleep(3)", "while True:\n    started()"):
            response = request("started()\n" + code)
            assert not response.succeeded, response
            assert not response.interpreter_reset, response
            assert response.store_generation == 0
            assert response.exception
            assert response.exception.exception_type == "KeyboardInterrupt"
            assert session.eval_cell("marker is original and marker[0]").result_repr == "42"
        caught = request(
            "started()\ntry:\n    time.sleep(3)\nexcept KeyboardInterrupt:\n"
            "    marker.append(7)\nmarker"
        )
        assert caught.succeeded, caught
        assert caught.result_repr == "[42, 7]", caught
        # This turn spans the previous grace period. A stale timer would reset it.
        assert session.eval_cell("time.sleep(0.35)\nmarker[0]").result_repr == "42"
        forced = request("started()\nwhile True:\n    pass", grace_ms=50)
        assert forced.interpreter_reset
        assert forced.cancelled
        assert forced.store_generation == 1
        assert session.eval_cell("'marker' in globals()").result_repr == "False"
        session.set_turn_timeout_ms(200)
        expired = request("started()\nwhile True:\n    pass", grace_ms=1000)
        assert expired.interpreter_reset
        assert not expired.cancelled
        assert expired.store_generation == 2
        assert expired.exception
        assert expired.exception.exception_type == "TimeoutError"
        session.set_turn_timeout_ms(4000)
        assert session.eval_cell("6*7").result_repr == "42"


def test_interrupt_escalation_is_session_local() -> None:
    ready = threading.Event()

    def started() -> bool:
        ready.set()
        return True

    with (
        SandboxWarmSession(durability="ephemeral", turn_timeout_ms=4000) as left,
        SandboxWarmSession(durability="ephemeral", turn_timeout_ms=4000) as right,
        ThreadPoolExecutor(max_workers=2) as worker,
    ):
        left.add_func("started", started)
        assert right.eval_cell("import time\nmarker = 42").succeeded
        task = worker.submit(left.eval_cell, "started()\nwhile True:\n    pass")
        assert ready.wait(3)
        other = worker.submit(right.eval_cell, "time.sleep(0.4)\nmarker")
        time.sleep(0.03)
        cell = left.active_cell_id
        assert cell is not None
        assert left.interrupt(cell, grace_ms=100) == CancelDisposition.SIGNALLED
        assert left.interrupt(cell) == CancelDisposition.ALREADY_CANCELLING
        assert task.result(timeout=6).interpreter_reset
        result = other.result(timeout=6)
        assert result.result_repr == "42"
        assert result.store_generation == 0
