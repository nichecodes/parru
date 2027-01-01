"""Check Wasm64 memory intrinsics, linker flags and runtime behavior."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _extract_wasm_asm_function(asm: str, name: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(name)}:[ \t]*(?:#[^\n]*)?\n(.*?)^[ \t]*end_function\b",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(asm)
    assert match is not None, f"missing function {name!r} in assembly"
    body = match.group(1)
    assert isinstance(body, str)
    return body


def test_freestanding_cpython_memory_operations(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fixed-size unaligned reads should not call libc in the interpreter loop."""
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    from clang_toolchain import find_clang

    clang = find_clang()
    common = [
        clang,
        "--target=wasm64-unknown-unknown",
        "-ffreestanding",
        "-nostdinc",
        "-isystem",
        str(ROOT / "guest/sysroot-w64/include"),
        "-O3",
        "-S",
    ]
    sample = """
        #include <string.h>
        unsigned long read_word(const void *p) {
            unsigned long value;
            memcpy(&value, p, sizeof(value));
            return value;
        }
        void write_word(void *p, unsigned long value) {
            memcpy(p, &value, sizeof(value));
        }
        void *copy_buf(void *dst, const void *src, size_t n) {
            return memcpy(dst, src, n);
        }
        void transfer(void *dst, void *src, size_t n) {
            memmove(dst, src, n);
            memset(src, 0, n);
        }
    """

    asm = subprocess.check_output(
        [*common, "-DPy_BUILD_CORE=1", "-mbulk-memory", "-x", "c", "-", "-o", "-"],
        input=sample,
        text=True,
    )
    read_fn = _extract_wasm_asm_function(asm, "read_word")
    write_fn = _extract_wasm_asm_function(asm, "write_word")
    copy_fn = _extract_wasm_asm_function(asm, "copy_buf")
    transfer_fn = _extract_wasm_asm_function(asm, "transfer")
    assert "i64.load" in read_fn
    assert "i64.store" in write_fn
    assert "memory.copy" in copy_fn
    assert "memory.copy" in transfer_fn
    assert "memory.fill" in transfer_fn
    assert not re.search(r"\bcall\s+(?:memcpy|memmove|memset)\b", asm)

    # Taking function addresses and parenthesized calls still refer to libc symbols.
    addr_asm = subprocess.check_output(
        [*common, "-DPy_BUILD_CORE=1", "-mbulk-memory", "-x", "c", "-", "-o", "-"],
        input="""
            #include <string.h>
            typedef void *(*cpy_t)(void *, const void *, size_t);
            typedef void *(*set_t)(void *, int, size_t);
            cpy_t get_memcpy(void) { return memcpy; }
            cpy_t get_memmove(void) { return &memmove; }
            set_t get_memset(void) { return memset; }
            void *call_libc(void *dst, const void *src, size_t n) {
                return (memcpy)(dst, src, n);
            }
        """,
        text=True,
    )
    assert "memcpy" in addr_asm
    assert "memmove" in addr_asm
    assert "memset" in addr_asm
    assert re.search(
        r"\b(?:call|return_call)\s+memcpy\b", _extract_wasm_asm_function(addr_asm, "call_libc")
    )

    # Without -mbulk-memory or without Py_BUILD_CORE, direct calls stay on libc.
    for extra in (["-DPy_BUILD_CORE=1", "-mno-bulk-memory"], ["-mbulk-memory"]):
        fallback_asm = subprocess.check_output(
            [*common, *extra, "-x", "c", "-", "-o", "-"],
            input=sample,
            text=True,
        )
        assert "memory.copy" not in fallback_asm
        assert "memory.fill" not in fallback_asm
        assert re.search(r"\bcall\s+memcpy\b", fallback_asm)
        assert re.search(r"\bcall\s+memmove\b", fallback_asm)
        assert re.search(r"\bcall\s+memset\b", fallback_asm)

    # C++ mode must never define function-like macros over memcpy/memmove/memset.
    cpp_asm = subprocess.check_output(
        [
            *common,
            "-std=c++17",
            "-DPy_BUILD_CORE=1",
            "-mbulk-memory",
            "-x",
            "c++",
            "-",
            "-o",
            "-",
        ],
        input="""
            #include <string.h>
            struct Ops {
                int memcpy(int x) const { return x + 1; }
                int memmove(int x) const { return x + 2; }
                int memset(int x) const { return x + 3; }
            };
            int use_ops(const Ops *ops, int v) {
                return ops->memcpy(v) + ops->memmove(v) + ops->memset(v);
            }
            void *use_global(void *dst, const void *src, size_t n) {
                return ::memcpy(dst, src, n);
            }
        """,
        text=True,
    )
    assert re.search(r"\b(?:call|return_call)\s+memcpy\b", cpp_asm)


def test_sysroot_mem_str_requires_and_lowers_bulk_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Sysroot memcpy/memmove/memset require -mbulk-memory and never recurse."""
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import build_freestanding_sysroot as sysroot
    from clang_toolchain import find_clang

    clang = find_clang()
    src = ROOT / "guest/sysroot-w64/src/mem_str.c"
    inc = ROOT / "guest/sysroot-w64/include"

    # Without -mbulk-memory, mem_str.c must fail closed with #error.
    no_bulk_flags = [flag for flag in sysroot.CLANG_FLAGS if flag != "-mbulk-memory"]
    failed = subprocess.run(
        [
            clang,
            *no_bulk_flags,
            "-mno-bulk-memory",
            "-isystem",
            str(inc),
            "-S",
            str(src),
            "-o",
            "-",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert failed.returncode != 0
    assert "-mbulk-memory" in failed.stderr

    # With sysroot flags (and even if Py_BUILD_CORE is injected), lower cleanly without recursion.
    for extra in ([], ["-DPy_BUILD_CORE=1"]):
        asm = subprocess.check_output(
            [clang, *sysroot.CLANG_FLAGS, *extra, "-isystem", str(inc), "-S", str(src), "-o", "-"],
            text=True,
        )
        for fn_name, expected_op in (
            ("memcpy", "memory.copy"),
            ("memmove", "memory.copy"),
            ("memset", "memory.fill"),
        ):
            body = _extract_wasm_asm_function(asm, fn_name)
            assert expected_op in body, f"{fn_name} missing {expected_op}"
            assert not re.search(r"\b(?:call|return_call)\b", body), (
                f"{fn_name} emitted recursive or external call:\n{body}"
            )
        assert not sysroot.FORBIDDEN_WAT_OPCODES_RE.findall(asm)


@pytest.mark.parametrize("use_lto", [False, True])
def test_cpython_linker_selection_and_defaults(
    use_lto: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ordinary builds use rust-lld + switch dispatch; --lto uses LLVM wasm-ld + ThinLTO."""
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    import build_cpython_w64 as cpython
    import clang_toolchain

    work = tmp_path / "build"
    guest_dir = tmp_path / "guest"
    inter_dir = guest_dir / "intermediate"
    composed = guest_dir / "parru-cpython-guest.wasm"
    report = tmp_path / "report.json"
    source = tmp_path / "unit.c"
    source.write_text("int ok(void) { return 0; }\n")

    captured_cflags: list[str] = []
    captured_cmds: list[list[str]] = []

    def fake_compile(
        _root: Path, directory: Path, _clang: str, flags: list[str], _sources: list[Path], _w: int
    ) -> list[Path]:
        captured_cflags[:] = flags
        obj = directory / "unit.o"
        obj.write_bytes(b"\0asm")
        return [obj]

    def fake_run(cmd: list[str]) -> str:
        captured_cmds.append(cmd)
        if "-o" in cmd:
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"\0asm")
        if any("verify_component.py" in str(arg) for arg in cmd):
            return '{"status": "PASS"}'
        return ""

    def fake_wrap(_core: Path, out_wasm: Path, **_kwargs: object) -> dict[str, object]:
        out_wasm.parent.mkdir(parents=True, exist_ok=True)
        out_wasm.write_bytes(b"\0asm\r\0\1\0")
        return {
            "embedded_core_sha256": "0" * 64,
            "wit_graph_sha256": "1" * 64,
            "wit_sources_sha256": "2" * 64,
        }

    monkeypatch.setattr(cpython, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(cpython, "BUILD_DIR", work)
    monkeypatch.setattr(cpython, "GUEST_DIR", guest_dir)
    monkeypatch.setattr(cpython, "INTERMEDIATE_DIR", inter_dir)
    monkeypatch.setattr(cpython, "COMPOSED_WASM", composed)
    monkeypatch.setattr(cpython, "REPORT_OUT", report)
    monkeypatch.setattr(cpython, "_generate_frozen_headers", lambda _gen: None)
    monkeypatch.setattr(cpython, "_collect_sources", lambda _gen: [source])
    monkeypatch.setattr(cpython, "compile_objects", fake_compile)
    monkeypatch.setattr(cpython, "_run", fake_run)
    monkeypatch.setattr(cpython, "wrap_cpython_component", fake_wrap)
    monkeypatch.setattr(cpython, "_package_stdlib_zip", lambda: {"path": "stdlib.zip"})
    monkeypatch.setattr(cpython, "_find_tool", lambda name, _fb=None: f"/fake/{name}")
    monkeypatch.setattr(clang_toolchain, "find_clang", lambda min_major=24: "/fake/clang-24")
    monkeypatch.setattr(
        clang_toolchain, "find_llvm_tool", lambda base, min_major=24: f"/fake/llvm-{base}"
    )

    argv = ["build_cpython_w64.py", *(["--lto"] if use_lto else [])]
    monkeypatch.setattr(sys, "argv", argv)
    assert cpython.main() == 0

    assert "-O3" in captured_cflags
    assert "-DNDEBUG" in captured_cflags
    assert "-mbulk-memory" in captured_cflags
    assert "-DPy_BUILD_CORE=1" in captured_cflags
    assert "-UPy_TAIL_CALL_INTERP" in captured_cflags
    assert "-mtail-call" not in captured_cflags

    link_cmd = captured_cmds[0]
    if use_lto:
        assert "-flto=thin" in captured_cflags
        assert link_cmd[0] == "/fake/llvm-wasm-ld"
        assert "-flavor" not in link_cmd
        assert "--lto-O3" in link_cmd
    else:
        assert "-flto=thin" not in captured_cflags
        assert link_cmd[0] == "/fake/rust-lld"
        assert link_cmd[1:3] == ["-flavor", "wasm"]
        assert "--lto-O3" not in link_cmd


def _import_tools_module(name: str):
    tools_dir = str(ROOT / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    return __import__(name)


_BULK_MEMORY_HARNESS_C = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#define PAGE_BYTES 65536u
#define SPAN (PAGE_BYTES + 3u)
#define TOTAL (2u * SPAN + 2u)

static unsigned char g_buf[TOTAL];

int CONTRACT_FN(void) {
    unsigned char *buf = g_buf;
    unsigned char *p = buf + 1;
    CHECK(memset(buf, 0x1a5, TOTAL) == buf);
    for (size_t i = 0; i < TOTAL; ++i) {
        CHECK(buf[i] == 0xa5);
    }
    CHECK(memset(p, -1, 17) == p);
    for (size_t i = 0; i < 17; ++i) {
        CHECK(p[i] == 0xff);
    }
    CHECK(buf[0] == 0xa5 && p[17] == 0xa5);
    CHECK(memset(p, -0x5b, 17) == p);
    for (size_t i = 0; i < 17; ++i) {
        CHECK(p[i] == 0xa5);
    }
    for (size_t i = 0; i < SPAN; ++i) {
        p[i] = (unsigned char)i;
    }
    CHECK(memcpy(p + SPAN, p, SPAN) == p + SPAN);
    CHECK(memcmp(p + SPAN, p, SPAN) == 0);

    /* Overlapping forward (dst > src) and backward (dst < src) moves across a Wasm page. */
    CHECK(memmove(p + 1, p, SPAN) == p + 1);
    CHECK(p[0] == 0 && p[SPAN + 1] == 1);
    for (size_t i = 0; i < SPAN; ++i) {
        CHECK(p[i + 1] == (unsigned char)i);
    }
    CHECK(memmove(p, p + 1, SPAN) == p);
    CHECK(p[SPAN] == (unsigned char)(SPAN - 1));
    for (size_t i = 0; i < SPAN; ++i) {
        CHECK(p[i] == (unsigned char)i);
    }

    /* Multi-byte overlapping shifts crossing 8-byte alignment boundaries. */
    CHECK(memmove(p + 7, p, 97) == p + 7);
    for (size_t i = 0; i < 97; ++i) {
        CHECK(p[i + 7] == (unsigned char)i);
    }
    CHECK(memmove(p, p + 7, 97) == p);
    for (size_t i = 0; i < 97; ++i) {
        CHECK(p[i] == (unsigned char)i);
    }
    CHECK(memcpy(p + 97, p + SPAN + 97, 7) == p + 97);

    /* Self-overlap and zero-length ops including one-past-the-end. */
    volatile size_t zero = 0;
    CHECK(memmove(p, p, SPAN) == p);
    CHECK(memset(p + 1, 0, zero) == p + 1);
    CHECK(memcpy(p, p + SPAN, zero) == p);
    CHECK(memmove(p, p + 1, zero) == p);
    unsigned char *end = buf + TOTAL;
    CHECK(memset(end, 0x33, zero) == end);
    CHECK(memcpy(end, end, zero) == end);
    CHECK(memmove(end, end, zero) == end);

    /* Small constant-sized unaligned reads/writes (1, 2, 4, 8 bytes). */
    unsigned char raw[16];
    for (size_t i = 0; i < sizeof(raw); ++i) {
        raw[i] = (unsigned char)(0x10 + i);
    }
    uint64_t word = 0;
    CHECK(memcpy(&word, raw + 3, sizeof(word)) == &word);
    uint64_t expected = 0;
    for (size_t i = 0; i < sizeof(word); ++i) {
        expected |= ((uint64_t)raw[3 + i]) << (8u * i);
    }
    CHECK(word == expected);
    unsigned char out[16];
    CHECK(memset(out, 0xee, sizeof(out)) == out);
    CHECK(memcpy(out + 1, &word, sizeof(word)) == out + 1);
    CHECK(out[0] == 0xee && out[9] == 0xee);
    CHECK(memcmp(out + 1, raw + 3, sizeof(word)) == 0);

    /* Taking function addresses and parenthesized libc calls work in both modes. */
    void *(*volatile fn_cpy)(void *, const void *, size_t) = memcpy;
    void *(*volatile fn_move)(void *, const void *, size_t) = memmove;
    void *(*volatile fn_set)(void *, int, size_t) = memset;
    CHECK(fn_set(out, 0x35a, 12) == out);
    for (size_t i = 0; i < 12; ++i) {
        CHECK(out[i] == 0x5a);
    }
    CHECK(fn_cpy(out + 1, raw + 2, 9) == out + 1);
    CHECK(fn_move(out + 3, out + 1, 9) == out + 3);
    for (size_t i = 0; i < 9; ++i) {
        CHECK(out[i + 3] == (unsigned char)(0x12 + i));
    }
    CHECK((memcpy)(out, raw, 5) == out);
    CHECK((memmove)(out + 2, out, 5) == out + 2);
    CHECK((memset)(out, 0x77, 2) == out);
    CHECK(out[0] == 0x77 && out[1] == 0x77 && out[2] == 0x10 && out[6] == 0x14);

    for (size_t i = 0; i < SPAN; ++i) {
        CHECK(p[i] == (unsigned char)i);
    }
    CHECK(buf[0] == 0xa5 && p[2 * SPAN] == 0xa5);
    return 0;
}
"""


@pytest.mark.live_wasm
def test_bulk_memory_source_contract_in_wasm64(tmp_path: Path) -> None:
    """Compile current mem_str.c + string.h directly and run both libc and Py_BUILD_CORE paths."""
    toolchain = _import_tools_module("clang_toolchain")
    sysroot = _import_tools_module("build_freestanding_sysroot")
    clang = toolchain.find_clang()
    wasm_ld = toolchain.find_llvm_tool("wasm-ld")
    wasm_tools = sysroot._find_tool("wasm-tools", ROOT / "target/parru-checks/bin/wasm-tools")

    mem_str_obj = tmp_path / "mem_str.o"
    subprocess.run(
        [
            clang,
            *sysroot.CLANG_FLAGS,
            "-isystem",
            str(ROOT / "guest/sysroot-w64/include"),
            "-c",
            str(ROOT / "guest/sysroot-w64/src/mem_str.c"),
            "-o",
            mem_str_obj,
        ],
        cwd=ROOT,
        check=True,
    )

    harness_src = tmp_path / "bulk_harness.c"
    harness_src.write_text(_BULK_MEMORY_HARNESS_C, encoding="utf-8")
    libc_obj = tmp_path / "libc_harness.o"
    core_obj = tmp_path / "core_harness.o"
    subprocess.run(
        [
            clang,
            "--target=wasm64-unknown-unknown",
            "-nostdinc",
            "-std=c11",
            "-ffreestanding",
            "-fno-builtin",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-DCONTRACT_FN=libc_bulk_memory_contract",
            "-isystem",
            str(ROOT / "guest/sysroot-w64/include"),
            "-c",
            harness_src,
            "-o",
            libc_obj,
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        [
            clang,
            "--target=wasm64-unknown-unknown",
            "-nostdinc",
            "-std=c11",
            "-ffreestanding",
            "-mno-simd128",
            "-mno-relaxed-simd",
            "-mbulk-memory",
            "-DPy_BUILD_CORE=1",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O3",
            "-DCONTRACT_FN=core_bulk_memory_contract",
            "-isystem",
            str(ROOT / "guest/sysroot-w64/include"),
            "-c",
            harness_src,
            "-o",
            core_obj,
        ],
        cwd=ROOT,
        check=True,
    )

    wasm = tmp_path / "bulk_contract.wasm"
    subprocess.run(
        [
            wasm_ld,
            "-mwasm64",
            "--no-entry",
            "--gc-sections",
            "-z",
            "stack-size=262144",
            "--export=libc_bulk_memory_contract",
            "--export=core_bulk_memory_contract",
            libc_obj,
            core_obj,
            mem_str_obj,
            "-o",
            wasm,
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(
        [
            wasm_tools,
            "validate",
            "--features=memory64,-gc,-simd,-relaxed-simd,-function-references,-exceptions",
            str(wasm),
        ],
        cwd=ROOT,
        check=True,
    )
    for fn_name in ("libc_bulk_memory_contract", "core_bulk_memory_contract"):
        proc = subprocess.run(
            [
                "wasmtime",
                "run",
                "-W",
                "memory64=y,exceptions=n,gc=n,simd=n,relaxed-simd=n",
                "--invoke",
                fn_name,
                wasm,
            ],
            cwd=ROOT,
            check=True,
            text=True,
            capture_output=True,
            timeout=30,
        )
        assert proc.stdout.strip() == "0", f"{fn_name} failed at C line {proc.stdout.strip()}"
