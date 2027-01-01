#!/usr/bin/env python3
"""Generate CPython's stackful CM64 shell from the live kernel-world graph."""

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
W = shutil.which("wasm-tools") or "wasm-tools"
STRICT_COMP_FEATURES = (
    "cm64,cm-threading,cm-async,cm-async-stackful,"
    "-gc,-gc-types,-function-references,-exceptions,-relaxed-simd,-simd"
)
SIMD128_COMP_FEATURES = STRICT_COMP_FEATURES.removesuffix("-simd") + "simd"


def graph(wasm_tools: str = W) -> dict[str, Any]:
    d = ROOT / "wit/runtime"
    if "package parru:l4@0.3.0;" not in (d / "l4.wit").read_text():
        raise RuntimeError("Lane 2 wit/runtime @0.3.0 graph is required")
    return json.loads(subprocess.check_output([wasm_tools, "component", "wit", str(d), "--json"]))


# Columns: core name, signature, canonical target, options.
# i=i32, l=i64, > separates parameters/results.
# a=async, m=memory, r=realloc. Missing options means direct.
L4 = """fs-open lli>l channel.open m
fs-close l>i channel.close
fs-read-checked llll> channel.read mr
fs-splice lllll>l channel.splice m
fs-truncate ll>i channel.truncate
fs-fdatasync l>i channel.fdatasync
fs-stat lll> channel.stat-raw m
fs-fstat ll> channel.fstat-raw m
fs-unlink ll>i channel.unlink m
fs-mkdir ll>i channel.mkdir m
fs-rmdir ll>i channel.rmdir m
fs-rename llll>i channel.rename m
fs-listdir-count ll>l channel.listdir-count m
fs-listdir-entry llll> channel.listdir-entry mr
io-write ill>l io.write-bytes m
read-stdin ll> io.read-stdin mr
sleep-ns l> io.sleep-ns
child-spawn llllllll>l io.child-spawn m
child-stdin-write lll>l io.child-stdin-write m
child-stdin-close l>i io.child-stdin-close
child-poll l>i io.child-poll
child-cancel li>i io.child-cancel
child-wait ll> io.child-wait mr
monotonic-now-ns >l monotonic-clock.now
system-now l> system-clock.now m
hash-seed-xor >l random.get-random-u64
check-interrupt >i io.check-interrupt
set-interrupt i> io.set-interrupt
http-policy-json l> http.policy-json mr
http-open ll>i http.open-stream amr
acquire lll> callbacks.acquire mr
invoke lllll>i callbacks.invoke amr
invoke-stream lllll>i callbacks.invoke-stream amr
call-method ll>i callbacks.[method]host-object.call-method amr"""

DYN = """link-bundle ll>i dylink.link-bundle m
auto-link-enabled >i dylink.auto-link-enabled
dlopen llill>l dylink.dlopen m
dlsym lllll>l dylink.dlsym m
dlclose l>i dylink.dlclose
ffi-call liillll>i abi.ffi-call
ffi-alloc-closure-slot >l abi.ffi-alloc-closure-slot
ffi-prep-closure lilllll>i abi.ffi-prep-closure
ffi-free-closure l>i abi.ffi-free-closure"""

CM = """wait il>i waitable-set.wait m
poll il>i waitable-set.poll m
new >i waitable-set.new
join ii> waitable.join
drop i> waitable-set.drop
sub-drop i> subtask.drop
sub-cancel i>i subtask.cancel
task-cancel > task.cancel
object-drop i> resource.drop:$host-object"""

SESSION = {
    "init-session": ">",
    "eval-cell": "lllillillii>",
    "complete": "lli>",
    "inspect": "lli>",
    "cancel": "il>l",
    "reset-state": "iiii>",
    "telemetry": ">l",
}


def core_exports(dyn: bool) -> dict[str, str]:
    """Expected core function exports, also used to check the linked LLVM module."""
    ex = {"cabi_realloc": "llll>l", "parru_cabi_free": "l>"}
    legacy = {
        "eval-native": "lll>l",
        "eval-named": "lllll>l",
        "cancel": "l>i",
        "reset-state": "i>i",
        "telemetry-native": ">l",
    }
    ex.update({"parru:repl/session@0.2.0#" + k: v for k, v in legacy.items()})
    ex.update({"session-" + k: v for k, v in SESSION.items()})
    if dyn:
        ex.update(
            __parru_cont_mailbox=">l",
            parru_dylink_alloc="ll>l",
            parru_register_dyn_ext="lll>i",
            parru_register_dyn_ext_batch="ll>i",
            parru_add_site_zip="ll>i",
        )
    return ex


type ImportRow = tuple[str, str, str, str, str]


def rows(dyn: bool) -> list[ImportRow]:
    """Describe each import once for the wrapper and binary ABI checks."""

    def parse(module: str, descriptors: str) -> list[ImportRow]:
        result = []
        for line in descriptors.splitlines():
            name, signature, target, *options = line.split()
            result.append((module, name, signature, target, options[0] if options else ""))
        return result

    imports = parse("l4", L4 + ("\n" + DYN if dyn else "")) + parse("cm", CM)
    for n in ("body", "items", "trailers", "completion"):
        k, s = ("stream", "ill>l") if n in ("body", "items") else ("future", "il>i")
        for op, sig, opt in [
            ("read", s, "am" if n == "body" else "amr"),
            ("cancel-read", "i>i", ""),
            ("drop-readable", "i>", ""),
        ]:
            imports.append(("cm", n + "-" + op, sig, k + "." + op + ":$" + n, opt))
    for n, s in SESSION.items():
        if s.endswith(">"):
            sig = (
                "iill>"
                if n in ("init-session", "reset-state")
                else ("iilll>" if n == "complete" else "l>")
            )
            imports.append(("cm", "return-" + n, sig, "task.return:" + n, "m"))
    return imports


def sig(s: str) -> str:
    p, r = s.split(">")
    return "".join(
        "(" + k + " " + " ".join("i64" if x == "l" else "i32" for x in v) + ")"
        for k, v in [("param", p), ("result", r)]
        if v
    )


def shell(
    resolved: dict[str, Any],
    dyn: bool,
    *,
    mem_min: int = 512,
    mem_max: int | None = None,
    table_min: int = 10707,
    table_max: int | None = None,
) -> str:
    """Build Fixup, the replaceable core, and FixupInit in that order."""
    imports = rows(dyn)
    ty = resolved["types"]
    out = ["(component"]
    emit = out.append

    def t(x: int | str, define: bool = False) -> str:
        if isinstance(x, str):
            return x
        q = ty[x]
        if q["name"] and not define:
            return f"${q['name']}"
        k, v = next(iter(q["kind"].items()))
        if k == "type":
            return t(v)
        if k == "record":
            return f"(record {fields(v['fields'], 'field')})"
        if k == "enum":
            cases = " ".join(f'"{case["name"]}"' for case in v["cases"])
            return f"(enum {cases})"
        if k == "handle":
            h, y = next(iter(v.items()))
            return f"({h} {t(y)})"
        if k == "tuple":
            return "(tuple " + " ".join(map(t, v["types"])) + ")"
        if k == "result":
            ok, err = v["ok"], v["err"]
            return (
                "(result"
                + (" " + t(ok) if ok is not None else "")
                + (" (error " + t(err) + ")" if err is not None else "")
                + ")"
            )
        if k not in ("list", "stream", "future", "option"):
            raise ValueError(k)
        return f"({k} {t(v)})"

    def fields(v: list[dict[str, Any]], k: str = "param") -> str:
        return "".join(f'({k} "{p["name"]}" {t(p["type"])})' for p in v)

    def result(f: dict[str, Any]) -> str:
        return "(result " + t(f["result"]) + ")" if f.get("result") is not None else ""

    def fn(f: dict[str, Any]) -> str:
        return (" async " if "async" in str(f["kind"]) else " ") + fields(f["params"]) + result(f)

    def full(i: dict[str, Any]) -> str:
        pkg, v = resolved["packages"][i["package"]]["name"].split("@")
        return f"{pkg}/{i['name']}@{v}"

    world = next(w for w in resolved["worlds"] if w["name"] == "kernel-world")

    def interfaces(k):
        return [resolved["interfaces"][v["interface"]["id"]] for v in world[k].values()]

    (sess,) = interfaces("exports")
    if full(sess) != "parru:repl/session@0.3.0" or set(sess["functions"]) != set(SESSION):
        raise ValueError("unexpected kernel-world session interface")
    for i in interfaces("imports"):
        n = i["name"]
        want = [
            z.split(".", 1)[1] for m, _, _, z, _ in imports if m == "l4" and z.startswith(n + ".")
        ]
        if not want and n not in ("types", "insecure", "insecure-seed"):
            continue
        if n.startswith("insecure"):
            want = list(i["functions"])
        emit(f'(import "{full(i)}" (instance ${n}')
        for name, x in i["types"].items():
            if n == "channel" and not name.startswith("raw-"):
                continue
            if n == "io" and name != "child-wait-result":
                continue
            if n != "types" and name == "duration":
                continue
            if ty[x]["kind"] == "resource":
                emit(f'(export "{name}" (type ${name} (sub resource)))')
            else:
                emit(f'(type $_{name} {t(x, True)})(export "{name}" (type ${name} (eq $_{name})))')
        for name in want:
            emit(f'(export "{name}" (func{fn(i["functions"][name])}))')
        emit("))")
    emit("""(alias export $callbacks "host-object" (type $host-object))
(alias export $http "net-error" (type $net-error))
(alias export $callbacks "callback-error" (type $callback-error))
(type $body (stream u8))
(type $items (stream (list u8)))
(type $trailers (future (result (error $net-error))))
(type $completion (future (result (error $callback-error))))""")
    for n, x in sess["types"].items():
        emit(f"(type ${n} {t(x, True)})")

    def lower(row: ImportRow) -> None:
        module, core_name, _, target, options = row
        if module == "l4":
            iface, name = target.split(".", 1)
            f = f'lower (func ${iface} "{name}")'
        elif target.startswith("task.return:"):
            f = "task.return " + result(sess["functions"][target.split(":")[1]])
        else:
            f = target.replace(":", " ")
        for k, v in zip("amr", (" async", " (memory $mem)", " (realloc $realloc)"), strict=True):
            if k in options:
                f += v
        emit(f"(core func $c-{core_name} (canon {f}))")

    # Memory-dependent lowers cannot be instantiated until CPython exports memory
    # and realloc. Only these calls go through the private forwarding table.
    fix = [r for r in imports if "m" in r[4]]
    table = f"{len(fix)} {len(fix)} funcref"
    emit(f'(core module $Fixup (table (export "t") {table})')
    for idx, (_, n, s, _, _) in enumerate(fix):
        args = "".join(f"local.get {i} " for i in range(s.index(">")))
        emit(f'(func (export "{n}") {sig(s)} {args}i32.const {idx} call_indirect {sig(s)})')
    emit(")(core instance $fix (instantiate $Fixup))")
    for r in imports:
        if r not in fix:
            lower(r)
    # The real core replaces this placeholder byte-for-byte in the binary shell.
    core = "$CpythonDynCore" if dyn else "$CpythonCore"
    emit(f"(core module {core}")
    for m, n, s, _, _ in imports:
        emit(f'(import "{m}" "{n}" (func {sig(s)}))')
    mem_lim = f"{mem_min}" if mem_max is None else f"{mem_min} {mem_max}"
    emit(f'(memory (export "memory") i64 {mem_lim})')
    if dyn:
        tbl_lim = f"{table_min}" if table_max is None else f"{table_min} {table_max}"
        emit(f"""(table (export "__indirect_function_table") i64 {tbl_lim} funcref)
(global (export "__stack_pointer") (mut i64) (i64.const 8388608))
(global (export "__dso_handle") i64 (i64.const 8388608))""")
    for n, s in core_exports(dyn).items():
        emit(f'(func (export "{n}") {sig(s)} unreachable)')
    emit(f")(core instance $core (instantiate {core}")
    for m in ("l4", "cm"):
        emit(f'(with "{m}" (instance')
        for r in imports:
            if r[0] != m:
                continue
            n = r[1]
            src = f'$fix "{n}"' if r in fix else "$c-" + n
            emit(f'(export "{n}" (func {src}))')
        emit("))")
    emit(""" ) )
(alias core export $core "memory" (core memory $mem))
(alias core export $core "cabi_realloc" (core func $realloc))""")
    for r in fix:
        lower(r)
    emit(f'(core module $FixupInit (import "" "t" (table {table}))')
    for _, n, s, _, _ in fix:
        emit(f'(import "" "{n}" (func ${n} {sig(s)}))')
    emit("(elem (i32.const 0) " + " ".join("$" + r[1] for r in fix) + "))")
    emit(
        '(core instance $init (instantiate $FixupInit (with "" (instance '
        '(export "t" (table $fix "t"))'
    )
    for _, n, _, _, _ in fix:
        emit(f'(export "{n}" (func $c-{n}))')
    emit("))))")
    for n, s in SESSION.items():
        opt = " async" if s.endswith(">") else ""
        emit(
            f"(func $w-{n}{fn(sess['functions'][n])} (canon lift "
            f'(core func $core "session-{n}"){opt} (memory $mem) (realloc $realloc)))'
        )
    emit("(instance $sess")
    for n in sess["types"]:
        emit(f'(export "{n}" (type ${n}))')
    for n in SESSION:
        emit(f'(export "{n}" (func $w-{n}))')
    emit(')(export "parru:repl/session@0.3.0" (instance $sess)))')
    return "\n".join(out) + "\n"


def self_test(wasm_tools: str = W) -> None:
    """Check both feature policies and run the same admission gate as real guests."""
    from build_cpython_w64 import _kernel_provenance, _provenance_section
    from verify_component import verify_component_binary, verify_wat

    resolved = graph(wasm_tools)
    section = _provenance_section(_kernel_provenance(wasm_tools))
    with tempfile.TemporaryDirectory() as tmp:
        for name, dyn, minimum in (
            ("sealed", False, 0),
            ("dyn", True, 10707),
            ("dyn-cont", True, 10711),
        ):
            wat = shell(resolved, dyn, table_min=minimum)
            verify_wat(wat, target_world="kernel-world")
            binary = (
                subprocess.check_output([wasm_tools, "parse", "-"], input=wat.encode()) + section
            )
            for features in (STRICT_COMP_FEATURES, SIMD128_COMP_FEATURES):
                subprocess.run(
                    [wasm_tools, "validate", f"--features={features}", "-"],
                    input=binary,
                    check=True,
                )
            candidate = Path(tmp) / f"{name}.wasm"
            candidate.write_bytes(binary)
            report = verify_component_binary(
                candidate, target_world="kernel-world", wasm_tools=wasm_tools
            )
            print(f"{name}: PASS ({report['core_modules']} modules, {report['world']})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wasm-tools", default=W)
    parser.add_argument("--self-test", action="store_true", help="validate all shells (default)")
    self_test(parser.parse_args().wasm_tools)
