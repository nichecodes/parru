"""Compare native Python and warm Parru guests. Run with Python or IPython."""

import argparse
import inspect
import statistics
from contextlib import ExitStack
from pathlib import Path

from parru import SandboxWarmSession


def workload(case: str) -> int:
    if case == "arithmetic":
        total = 0
        for i in range(1_000_000):
            total += (i ^ 123) & 255
        return total
    if case == "dict":
        counts: dict[int, int] = {}
        for i in range(600_000):
            key = i & 4095
            counts[key] = counts.get(key, 0) + 1
        return sum(counts.values())
    if case == "tuples":
        pairs = [(i, i + 2) for i in range(200_000)]
        return sum(y - x for x, y in pairs)
    if case == "calls":

        def inc(x: int) -> int:
            return x + 1

        total = 0
        for _ in range(1_000_000):
            total = inc(total)
        return total
    if case == "sum":
        return sum(range(3_000_000))
    if case == "buffers":
        total = 0
        for i in range(8):
            data = bytearray(8 * 1024 * 1024)
            data[-1] = i
            copy = bytearray(data)
            total += len(copy) + copy[0] + copy[-1]
        return total
    raise ValueError(case)


def measure(case: str, expected: int) -> int:
    from time import perf_counter_ns

    start = perf_counter_ns()
    answer = workload(case)
    elapsed = perf_counter_ns() - start
    if answer != expected or elapsed <= 0:
        raise ValueError((case, answer, elapsed))
    return elapsed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "guests",
        nargs="+",
        type=Path,
        help="sealed or dynamic guest components (keep parru-cpython-dyn*.wasm names for dynamic)",
    )
    parser.add_argument("--stdlib", type=Path, help="shared parru-stdlib ZIP")
    parser.add_argument("--runs", type=int, default=7, help="samples after one warm-up")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    for guest in args.guests:
        if not guest.is_file():
            parser.error(f"guest component not found: {guest}")
    if args.stdlib is not None and not args.stdlib.is_file():
        parser.error(f"stdlib archive not found: {args.stdlib}")

    cases = {
        "arithmetic": 127_497_952,
        "dict": 600_000,
        "tuples": 400_000,
        "calls": 1_000_000,
        "sum": 4_499_998_500_000,
        "buffers": 67_108_892,
    }
    # Time inside each interpreter so compilation, cell parsing and IPC stay out.
    setup = inspect.getsource(workload) + "\n" + inspect.getsource(measure)
    with ExitStack() as stack:
        sessions: list[SandboxWarmSession | None] = [None]
        for guest in args.guests:
            session = stack.enter_context(
                SandboxWarmSession(
                    cpython_wasm_path=guest,
                    stdlib_zip_path=args.stdlib,
                    dylink_manifest_path=False,
                    durability="ephemeral",
                )
            )
            result = session.eval_cell(setup)
            if not result.succeeded:
                raise RuntimeError(guest, result.exception)
            sessions.append(session)

        print("Median ms", "native", *args.guests, sep="\t")
        for case, expected in cases.items():
            samples: list[list[int]] = [[] for _ in sessions]
            for run in range(args.runs + 1):
                # Rotate the starting interpreter so one build never goes first every time.
                for j in range(len(sessions)):
                    i = (j + run) % len(sessions)
                    session = sessions[i]
                    if session is None:
                        elapsed = measure(case, expected)
                    else:
                        result = session.eval_cell(f"measure({case!r}, {expected})")
                        if not result.succeeded or result.result_repr is None:
                            raise RuntimeError(args.guests[i - 1], case, result.exception)
                        elapsed = int(result.result_repr)
                    if run:
                        samples[i].append(elapsed)
            print(case, *(f"{statistics.median(s) / 1e6:.3f}" for s in samples), sep="\t")


if __name__ == "__main__":
    main()
