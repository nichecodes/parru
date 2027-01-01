"""Measure an installed Parru wheel in fresh processes without checkout overrides."""

import argparse
import hashlib
import json
import math
import os
import resource
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def sample(fn, *args, **kwargs):
    start = time.perf_counter_ns()
    value = fn(*args, **kwargs)
    return (time.perf_counter_ns() - start) / 1e6, value


def describe(values):
    return {
        "p50": statistics.median(values),
        "p95": sorted(values)[math.ceil(len(values) * 0.95) - 1],
        "max": max(values),
        "samples": values,
    }


def require_reply(reply, expected=None):
    if not reply.succeeded or (expected is not None and reply.result_repr != expected):
        raise RuntimeError(reply)


def startup():
    start = time.perf_counter_ns()
    import parru

    result = {"import": (time.perf_counter_ns() - start) / 1e6}
    import parru.session as sdk

    get_pool = sdk._get_default_warm_pool

    def timed_pool(*args, **kwargs):
        elapsed, pool = sample(get_pool, *args, **kwargs)
        result.setdefault("engine_pool", elapsed)
        return pool

    sdk._get_default_warm_pool = timed_pool
    for label in ("first", "second"):
        construct, session = sample(parru.SandboxWarmSession)
        with session:
            first, reply = sample(session.eval_cell, "1+1")
            require_reply(reply, "2")
            stats = session._warm_pool.stats()
            setup = session.eval_cell("def add(a, b): return a+b")
            require_reply(setup)
            times = {}
            for operation, fn, args in (
                ("eval", session.eval_cell, ("1+1",)),
                ("call", session.call, ("add", 1, 1)),
            ):
                measurements = []
                for _ in range(100):
                    elapsed, reply = sample(fn, *args)
                    require_reply(reply, "2")
                    measurements.append(elapsed)
                times[operation] = describe(measurements)
            result[label] = {
                "construct": construct,
                "result": construct + first,
                "eval_with_init": first,
                "init_estimate": first - times["eval"]["p50"],
                "pool_stats": stats,
                **times,
            }
    elapsed, reply = sample(parru.run, "1+1")
    require_reply(reply, "2")
    result["one_shot"] = elapsed
    result["maxrss"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return result


def sleeps(runs):
    import parru

    for dynamic in (True, False):
        with parru.SandboxWarmSession(dynamic=dynamic) as session:
            require_reply(session.eval_cell("import time"))
            for ms in (0, 1, 10, 40, 100, 250, 500, 1000):
                code = (
                    f"import time\nt = time.monotonic_ns()\ntime.sleep({ms / 1000!r})\n"
                    "(time.monotonic_ns()-t)/1e6"
                )
                for kind in ("warm", "one_shot"):
                    host, guest = [], []
                    for _ in range(runs):
                        elapsed, response = (
                            sample(session.eval_cell, code)
                            if kind == "warm"
                            else sample(parru.run, code, dynamic=dynamic)
                        )
                        require_reply(response)
                        host.append(elapsed)
                        guest.append(float(response.result_repr))
                    yield {
                        "dynamic": dynamic,
                        "ms": ms,
                        "kind": kind,
                        "host": describe(host),
                        "guest": describe(guest),
                    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("startup", "sleep", "child"))
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.runs < 1 or not __debug__:
        parser.error("Use positive runs and leave assertions enabled")
    if args.mode == "child":
        print(json.dumps(startup()))
        return

    import parru
    import parru._native as native

    for module in (parru, native):
        path = Path(module.__file__).resolve()
        if not path.is_relative_to(Path(sys.prefix).resolve()):
            parser.error(f"Expected a wheel installed in the test environment, got {path}")
        print(path, hashlib.sha256(path.read_bytes()).hexdigest(), file=sys.stderr)
    if args.mode == "sleep":
        for row in sleeps(args.runs):
            print(json.dumps(row), flush=True)
        return
    for _ in range(args.runs):
        with tempfile.TemporaryDirectory() as cache:
            env = dict(os.environ, PARRU_WASMTIME_CACHE_DIR=cache, PARRU_NO_DAEMON="1")
            for label in ("cold", "cached"):
                data = subprocess.check_output(
                    [sys.executable, "-I", __file__, "child"], env=env, text=True
                )
                print(json.dumps({"cache": label, **json.loads(data)}), flush=True)


if __name__ == "__main__":
    main()
