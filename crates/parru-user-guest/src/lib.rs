//! Unprivileged command probe for `parru:l4/diagnostic-user@0.3.0`.
//! Its only import is diagnostic-os. The commands interface exercises
//! scalar and CM64 calls across the two compartments composed by wac.

#![no_std]
#![feature(simd_wasm64)] // core::arch::wasm64::memory_size (scalar memory.size)

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::{RefCell, UnsafeCell};
use core::panic::PanicInfo;
use core::ptr;
use core::str;
use core::sync::atomic::{AtomicU64, Ordering};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

const HEAP_BYTES: usize = 512 * 1024;
const CABI_SCRATCH_BYTES: usize = 64 * 1024;
const WASM_PAGE_BYTES: u64 = 65_536;
const CMD_BUF_BYTES: usize = 4096;

#[repr(C, align(128))]
struct StaticArena<const N: usize>(UnsafeCell<[u8; N]>);

// SAFETY-OBLIGATION [U-L4OS-COMP-01]: Single-threaded cooperative wasm64 user-world instance; no concurrent host threads share linear memory.
unsafe impl<const N: usize> Sync for StaticArena<N> {}

static HEAP_BACKING: StaticArena<HEAP_BYTES> = StaticArena(UnsafeCell::new([0u8; HEAP_BYTES]));
static HEAP_OFFSET: AtomicU64 = AtomicU64::new(0);
static CABI_BACKING: StaticArena<CABI_SCRATCH_BYTES> =
    StaticArena(UnsafeCell::new([0u8; CABI_SCRATCH_BYTES]));
static CABI_OFFSET: AtomicU64 = AtomicU64::new(0);

struct StaticBumpAlloc;

// SAFETY-OBLIGATION [U-L4OS-COMP-02]: Monotonic aligned bump allocator strictly bounded by `HEAP_BYTES`; returns null on exhaustion.
unsafe impl GlobalAlloc for StaticBumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(8);
        let size = layout.size();
        let base_ptr = HEAP_BACKING.0.get() as *mut u8;
        let base_addr = base_ptr as usize;
        let mut out = ptr::null_mut();
        let _ = HEAP_OFFSET.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let cur_addr = base_addr.checked_add(cur as usize)?;
            let aligned_addr = cur_addr.checked_add(align - 1)? & !(align - 1);
            let aligned_off = aligned_addr.checked_sub(base_addr)?;
            let end = aligned_off.checked_add(size)?;
            if end > HEAP_BYTES {
                return None;
            }
            out = base_ptr.wrapping_add(aligned_off);
            Some(end as u64)
        });
        out
    }

    // SAFETY-OBLIGATION [U-L4OS-COMP-02]: Arena-scoped bump allocator; per-object dealloc is a safe no-op.
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GLOBAL_ALLOC: StaticBumpAlloc = StaticBumpAlloc;

struct CoopCell<T>(RefCell<T>);

// SAFETY-OBLIGATION [U-L4OS-COMP-03]: Single-threaded cooperative wasm64 execution; `RefCell` dynamically prevents aliased mutable borrows.
unsafe impl<T> Sync for CoopCell<T> {}

// Sole import surface: `parru:l4/diagnostic-os@0.3.0` (pure scalar ABI, zero ambient authority).
// SAFETY-OBLIGATION [U-L4OS-COMP-04]: Cross-compartment `parru:l4/diagnostic-os@0.3.0` scalar imports lowered by `wac plug`.
unsafe extern "C" {
    #[link_name = "l4_current_task"]
    fn l4_current_task() -> u64;

    fn l4_begin_task() -> u64;
    fn l4_end_task(task: u64);

    #[link_name = "l4_active_task_count"]
    fn l4_active_task_count() -> u32;

    #[link_name = "l4_check_interrupt"]
    fn l4_check_interrupt() -> u32;

    #[link_name = "l4_set_interrupt"]
    fn l4_set_interrupt(interrupted: u32);

    #[link_name = "l4_monotonic_now_ns"]
    fn l4_monotonic_now_ns() -> u64;

    #[link_name = "l4_hash_seed_xor"]
    fn l4_hash_seed_xor() -> u64;

    #[link_name = "l4_self_test"]
    fn l4_self_test(payload_len: u32) -> u64;

    #[link_name = "l4_seal_payload"]
    fn l4_seal_payload(label_ptr: u64, label_len: u64, data_ptr: u64, data_len: u64, ret_ptr: u64);

    #[link_name = "l4_inspect_arenas"]
    fn l4_inspect_arenas(ret_ptr: u64);
}

/// D1-D15 capability disposition codes returned to the host test harness.
const DISP_OK: i32 = 0;
const DISP_EPERM: i32 = 1;
const DISP_ENOTSUP: i32 = 2;
const DISP_ENOTCAPABLE: i32 = 3;

fn check_policy_denial(symbol: &str) -> i32 {
    match symbol {
        "os.fork" | "os.vfork" | "os.forkpty" | "os.posix_spawn" | "os.exec" | "os.execv"
        | "os.execve" | "os.system" | "subprocess" | "subprocess.Popen" | "dlopen"
        | "ctypes.cdll" | "os.kill" => DISP_EPERM,
        "os.chmod"
        | "os.fchmod"
        | "os.chown"
        | "os.fchown"
        | "os.lchown"
        | "os.mkfifo"
        | "os.mknod"
        | "MAP_SHARED"
        | "mmap.MAP_SHARED"
        | "signal.raise_signal" => DISP_ENOTSUP,
        "wasi:sockets" | "socket.socket" | "socket.create_connection" => DISP_ENOTCAPABLE,
        _ if symbol.starts_with("wasi:sockets")
            || symbol.starts_with("wasi:filesystem")
            || symbol.starts_with("wasi:cli")
            || symbol.starts_with("wasi:http")
            || symbol.starts_with("wasi:io") =>
        {
            DISP_ENOTCAPABLE
        }
        _ => DISP_OK,
    }
}

fn parse_i64(text: &str) -> Option<i64> {
    text.trim().parse().ok()
}

/// The diagnostic kernel has one cooperative task slot. Leave it on every
/// return path (including invalid input and cancellation).
struct CommandTask(u64);

impl CommandTask {
    fn begin() -> Option<Self> {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Scalar call, no shared memory.
        let id = unsafe { l4_begin_task() };
        (id != 0).then(|| Self(id))
    }

    fn observed_id(&self) -> Option<u64> {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Scalar reads from the diagnostic kernel.
        unsafe { (l4_current_task() == self.0 && l4_active_task_count() == 1).then_some(self.0) }
    }
}

impl Drop for CommandTask {
    fn drop(&mut self) {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Only a matching task can release the slot.
        unsafe { l4_end_task(self.0) };
    }
}

fn take_interrupt(st: &mut UserSessionState, cell_id: u64) -> bool {
    let requested = st.pending_cancel.take();
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Consume the one-turn interrupt even on a mismatch.
    unsafe {
        let pending = l4_check_interrupt() != 0;
        l4_set_interrupt(0);
        pending && requested == Some(cell_id)
    }
}

struct UserSessionState {
    boot_ns: u64,
    initialized: bool,
    cells_executed: u64,
    last_value: i64,
    last_seed_xor: u64,
    pending_cancel: Option<u64>,
    cmd_invalid: bool,
    cmd_buf: [u8; CMD_BUF_BYTES],
    cmd_len: usize,
    last_elapsed_ns: u64,
    last_eval_value: i64,
    last_l4_checksum: u64,
    last_policy_code: i32,
    last_succeeded: bool,
    last_cancelled: bool,
}

static SESSION: CoopCell<UserSessionState> = CoopCell(RefCell::new(UserSessionState {
    boot_ns: 0,
    initialized: false,
    cells_executed: 0,
    last_value: 0,
    last_seed_xor: 0,
    pending_cancel: None,
    cmd_invalid: false,
    cmd_buf: [0u8; CMD_BUF_BYTES],
    cmd_len: 0,
    last_elapsed_ns: 0,
    last_eval_value: 0,
    last_l4_checksum: 0,
    last_policy_code: DISP_OK,
    last_succeeded: false,
    last_cancelled: false,
}));

fn ensure_boot(st: &mut UserSessionState) {
    if !st.initialized {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar cross-compartment calls into `parru:l4/diagnostic-os@0.3.0`.
        unsafe {
            st.boot_ns = l4_monotonic_now_ns();
            st.last_seed_xor = l4_hash_seed_xor();
        }
        st.initialized = true;
    }
}

/// Canonical ABI `cabi_realloc` for `memory64` (`i64, i64, i64, i64 -> i64`).
/// Advances `CABI_OFFSET` with alignment rounding and wraps cleanly to `0` when
/// the 64 KiB `CABI_BACKING` scratch ring would overflow (matching ACL2
/// `cabi-realloc-wrap-bounded` and `cm64-realloc64-wrap-bounded`).
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Bounds-checked Canonical ABI allocation inside 128 B aligned `CABI_BACKING`.
#[unsafe(no_mangle)]
pub extern "C" fn cabi_realloc(_old_ptr: u64, _old_size: u64, align: u64, new_size: u64) -> u64 {
    let al = (align.max(1)) as usize;
    if !al.is_power_of_two() || al > 128 || new_size > CABI_SCRATCH_BYTES as u64 {
        core::arch::wasm64::unreachable();
    }
    let size = new_size as usize;
    if size == 0 {
        return al as u64;
    }
    let base_ptr = CABI_BACKING.0.get() as *mut u8;
    let base_addr = base_ptr as usize;
    let mut out = 0u64;
    let _ = CABI_OFFSET.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        let cur_addr = base_addr.checked_add(cur as usize)?;
        let a = cur_addr.checked_add(al - 1)? & !(al - 1);
        let off = a.checked_sub(base_addr)?;
        if off
            .checked_add(size)
            .is_some_and(|end| end <= CABI_SCRATCH_BYTES)
        {
            out = base_ptr.wrapping_add(off) as u64;
            Some((off + size) as u64)
        } else {
            out = base_ptr as u64;
            Some(size as u64)
        }
    });
    out
}

fn alloc_cabi_bytes(bytes: &[u8], align: u64) -> u64 {
    let ptr = cabi_realloc(0, 0, align, bytes.len() as u64);
    if ptr != 0 && !bytes.is_empty() {
        // SAFETY-OBLIGATION [U-L4OS-COMP-05]: `cabi_realloc` returned a non-null, aligned, bounded slice inside `CABI_BACKING`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        }
    }
    ptr
}

fn write_eval_err(ret_ptr: u64, msg: &str) {
    let err_ptr = alloc_cabi_bytes(msg.as_bytes(), 1);
    let err_len = msg.len() as u64;
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Canonical ABI `ret_ptr` is 8-byte aligned and covers 80 B inside caller memory64.
    unsafe {
        let base = ret_ptr as *mut u8;
        base.write(1u8);
        ptr::write_unaligned(base.add(8) as *mut u64, err_ptr);
        ptr::write_unaligned(base.add(16) as *mut u64, err_len);
    }
}

static EVAL_RET: StaticArena<80> = StaticArena(UnsafeCell::new([0u8; 80]));
static TELEM_RET: StaticArena<48> = StaticArena(UnsafeCell::new([0u8; 48]));

/// Native `memory64` Canonical ABI export:
/// `eval-native: func(cell-id: u64, code: string) -> result<eval-native-response, string>`.
/// Record layout at `ret_ptr + 8` (72 B, align 8):
///   +0: cell-id (u64), +8: execution-count (u64), +16: value (s64),
///   +24: l4-checksum (u64), +32: policy-code (s32),
///   +40: summary (ptr64, len64), +56: sealed (ptr64, len64).
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Bounds-checked `memory64` Canonical ABI entrypoint invoking `l4_seal_payload` across FACT trampoline.
#[unsafe(no_mangle)]
pub extern "C" fn user_eval_native(cell_id: u64, code_ptr: u64, code_len: u64) -> u64 {
    let ret_ptr = EVAL_RET.0.get() as u64;
    let Some(task) = CommandTask::begin() else {
        write_eval_err(ret_ptr, "busy");
        return ret_ptr;
    };
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    let intr = take_interrupt(&mut st, cell_id);
    if code_len > CMD_BUF_BYTES as u64 {
        write_eval_err(ret_ptr, "code-exceeds-command-buffer");
        return ret_ptr;
    }
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Component Model Canonical ABI guarantees validated `(ptr, len)` UTF-8 slice in memory64.
    let code_bytes =
        unsafe { core::slice::from_raw_parts(code_ptr as *const u8, code_len as usize) };
    let Ok(code_raw) = str::from_utf8(code_bytes) else {
        write_eval_err(ret_ptr, "invalid-utf8");
        return ret_ptr;
    };
    let code = code_raw.trim();

    if code == "spin_cancel" || intr {
        st.cells_executed = st.cells_executed.saturating_add(1);
        write_eval_err(ret_ptr, "cancelled");
        return ret_ptr;
    }

    let mut value = st.last_value;
    let mut l4_checksum = 0u64;
    let mut policy_code = DISP_OK;
    let summary: &[u8];
    let mut sealed_buf = [0u8; 4120];
    let mut sealed_len = 0usize;

    if let Some(rest) = code.strip_prefix("set=") {
        match parse_i64(rest) {
            Some(v) => {
                st.last_value = v;
                value = v;
                summary = b"set";
            }
            None => {
                write_eval_err(ret_ptr, "invalid-integer");
                return ret_ptr;
            }
        }
    } else if let Some(rest) = code.strip_prefix("add=") {
        match parse_i64(rest).and_then(|d| st.last_value.checked_add(d)) {
            Some(next) => {
                st.last_value = next;
                value = next;
                summary = b"add";
            }
            None => {
                write_eval_err(ret_ptr, "invalid-add");
                return ret_ptr;
            }
        }
    } else if code == "get" {
        value = st.last_value;
        summary = b"get";
    } else if code == "task" {
        let Some(id) = task.observed_id() else {
            write_eval_err(ret_ptr, "bad-task-state");
            return ret_ptr;
        };
        l4_checksum = id;
        summary = b"one-active-task";
    } else if code == "l4_selftest" {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Cross-compartment self-test call into `l4-os-component.wasm`.
        l4_checksum = unsafe { l4_self_test(64) };
        if l4_checksum == 0 {
            write_eval_err(ret_ptr, "l4-selftest-failed");
            return ret_ptr;
        }
        summary = b"l4-selftest-ok";
    } else if let Some(payload) = code.strip_prefix("seal=") {
        let pbytes = payload.as_bytes();
        let label = b"parru-eval-native";
        let mut l4_ret = [0u8; 24];
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Cross-compartment `memory64` FACT trampoline call to `parru:l4/diagnostic-os.seal-payload`.
        unsafe {
            l4_seal_payload(
                label.as_ptr() as u64,
                label.len() as u64,
                pbytes.as_ptr() as u64,
                pbytes.len() as u64,
                l4_ret.as_mut_ptr() as u64,
            );
        }
        let tag = l4_ret[0];
        let out_ptr = u64::from_le_bytes([
            l4_ret[8], l4_ret[9], l4_ret[10], l4_ret[11], l4_ret[12], l4_ret[13], l4_ret[14],
            l4_ret[15],
        ]);
        let out_len = u64::from_le_bytes([
            l4_ret[16], l4_ret[17], l4_ret[18], l4_ret[19], l4_ret[20], l4_ret[21], l4_ret[22],
            l4_ret[23],
        ]) as usize;
        if tag != 0 || out_len > sealed_buf.len() {
            write_eval_err(ret_ptr, "l4-seal-rejected");
            return ret_ptr;
        }
        // SAFETY-OBLIGATION [U-L4OS-COMP-05]: `l4_seal_payload` lowered result bytes into our linear memory via `cabi_realloc`.
        let out_slice = unsafe { core::slice::from_raw_parts(out_ptr as *const u8, out_len) };
        sealed_buf[..out_len].copy_from_slice(out_slice);
        sealed_len = out_len;
        if out_len >= 8 {
            l4_checksum = u64::from_le_bytes([
                sealed_buf[0],
                sealed_buf[1],
                sealed_buf[2],
                sealed_buf[3],
                sealed_buf[4],
                sealed_buf[5],
                sealed_buf[6],
                sealed_buf[7],
            ]);
        }
        summary = b"sealed-via-fact";
    } else if let Some(sym) = code.strip_prefix("policy_check=") {
        policy_code = check_policy_denial(sym.trim());
        st.last_policy_code = policy_code;
        if policy_code != DISP_OK {
            st.cells_executed = st.cells_executed.saturating_add(1);
            match policy_code {
                DISP_EPERM => write_eval_err(ret_ptr, "policy-denied:EPERM"),
                DISP_ENOTSUP => write_eval_err(ret_ptr, "policy-denied:ENOTSUP"),
                _ => write_eval_err(ret_ptr, "policy-denied:ENOTCAPABLE"),
            }
            return ret_ptr;
        }
        summary = b"policy-ok";
    } else if code.is_empty() {
        write_eval_err(ret_ptr, "empty-command");
        return ret_ptr;
    } else {
        write_eval_err(ret_ptr, "unknown-command");
        return ret_ptr;
    }

    st.cells_executed = st.cells_executed.saturating_add(1);
    st.last_eval_value = value;
    st.last_l4_checksum = l4_checksum;
    st.last_policy_code = policy_code;
    st.last_succeeded = true;
    st.last_cancelled = false;

    let sum_ptr = alloc_cabi_bytes(summary, 1);
    let seal_ptr = alloc_cabi_bytes(&sealed_buf[..sealed_len], 1);
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Canonical ABI `ret_ptr` is 8-byte aligned and covers 80 B inside caller memory64.
    unsafe {
        let base = ret_ptr as *mut u8;
        base.write(0u8);
        let rec = base.add(8);
        ptr::write_unaligned(rec as *mut u64, cell_id);
        ptr::write_unaligned(rec.add(8) as *mut u64, st.cells_executed);
        ptr::write_unaligned(rec.add(16) as *mut i64, value);
        ptr::write_unaligned(rec.add(24) as *mut u64, l4_checksum);
        ptr::write_unaligned(rec.add(32) as *mut i32, policy_code);
        ptr::write_unaligned(rec.add(40) as *mut u64, sum_ptr);
        ptr::write_unaligned(rec.add(48) as *mut u64, summary.len() as u64);
        ptr::write_unaligned(rec.add(56) as *mut u64, seal_ptr);
        ptr::write_unaligned(rec.add(64) as *mut u64, sealed_len as u64);
    }
    ret_ptr
}

/// Native `memory64` Canonical ABI export:
/// `telemetry-native: func() -> telemetry-native-record`.
/// Combines user-world arena telemetry with `parru:l4/diagnostic-os.inspect-arenas` across FACT.
/// Record layout at `ret_ptr` (48 B, align 8):
///   +0: uptime-ns (u64), +8: cells-executed (u64), +16: last-value (s64),
///   +24: linear-memory-bytes (u64), +32: arenas list (ptr64, len64).
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Bounds-checked `memory64` Canonical ABI export combining L4-OS and user-world arena stats.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_native() -> u64 {
    let ret_ptr = TELEM_RET.0.get() as u64;
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar clock read from `parru:l4/diagnostic-os@0.3.0`.
    let now_ns = unsafe { l4_monotonic_now_ns() };
    let uptime_ns = now_ns.saturating_sub(st.boot_ns);
    let cells = st.cells_executed;
    let last_val = st.last_value;
    let heap_used = HEAP_OFFSET.load(Ordering::Acquire);
    let mem_bytes = user_telemetry_memory_bytes();
    drop(st);

    let mut l4_ret = [0u8; 16];
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Cross-compartment `memory64` FACT trampoline call to `parru:l4/diagnostic-os.inspect-arenas`.
    unsafe { l4_inspect_arenas(l4_ret.as_mut_ptr() as u64) };
    let l4_list_ptr = u64::from_le_bytes([
        l4_ret[0], l4_ret[1], l4_ret[2], l4_ret[3], l4_ret[4], l4_ret[5], l4_ret[6], l4_ret[7],
    ]);
    let l4_list_len = u64::from_le_bytes([
        l4_ret[8], l4_ret[9], l4_ret[10], l4_ret[11], l4_ret[12], l4_ret[13], l4_ret[14],
        l4_ret[15],
    ]) as usize;

    let user_cabi = CABI_OFFSET.load(Ordering::Acquire);
    let total_len = l4_list_len + 2;
    let out_list_ptr = cabi_realloc(0, 0, 8, (total_len * 32) as u64);

    // Copy L4-OS arena records first (already lowered into user-world linear memory via `cabi_realloc`).
    if l4_list_len > 0 && l4_list_ptr != 0 {
        // SAFETY-OBLIGATION [U-L4OS-COMP-05]: `l4_inspect_arenas` lowered `l4_list_len * 32` B into user-world memory64.
        unsafe {
            ptr::copy_nonoverlapping(
                l4_list_ptr as *const u8,
                out_list_ptr as *mut u8,
                l4_list_len * 32,
            );
        }
    }

    let local_entries: [(&[u8], u64, u64); 2] = [
        (b"user-static-heap", heap_used, HEAP_BYTES as u64),
        (b"user-cabi-scratch", user_cabi, CABI_SCRATCH_BYTES as u64),
    ];
    for (i, (name, alloc_b, cap_b)) in local_entries.iter().enumerate() {
        let name_ptr = alloc_cabi_bytes(name, 1);
        let rec_off = out_list_ptr + ((l4_list_len + i) * 32) as u64;
        // SAFETY-OBLIGATION [U-L4OS-COMP-05]: `out_list_ptr` is 8-byte aligned and sized for `total_len * 32` bytes.
        unsafe {
            let p = rec_off as *mut u8;
            ptr::write_unaligned(p as *mut u64, name_ptr);
            ptr::write_unaligned(p.add(8) as *mut u64, name.len() as u64);
            ptr::write_unaligned(p.add(16) as *mut u64, *alloc_b);
            ptr::write_unaligned(p.add(24) as *mut u64, *cap_b);
        }
    }

    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Canonical ABI `ret_ptr` is 8-byte aligned and covers 48 B inside caller memory64.
    unsafe {
        let base = ret_ptr as *mut u8;
        ptr::write_unaligned(base as *mut u64, uptime_ns);
        ptr::write_unaligned(base.add(8) as *mut u64, cells);
        ptr::write_unaligned(base.add(16) as *mut i64, last_val);
        ptr::write_unaligned(base.add(24) as *mut u64, mem_bytes);
        ptr::write_unaligned(base.add(32) as *mut u64, out_list_ptr);
        ptr::write_unaligned(base.add(40) as *mut u64, total_len as u64);
    }
    ret_ptr
}

/// Reset the fixed in-compartment command buffer before pushing UTF-8 bytes.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI entrypoint resetting bounded `cmd_buf` length.
#[unsafe(no_mangle)]
pub extern "C" fn user_cmd_reset() {
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    st.cmd_len = 0;
    st.cmd_invalid = false;
}

/// Append up to 8 little-endian bytes from `word` into `cmd_buf`.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI entrypoint with strict `CMD_BUF_BYTES` bounds check.
#[unsafe(no_mangle)]
pub extern "C" fn user_cmd_push_u64(word: u64, byte_len: u32) {
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    let count = byte_len as usize;
    if st.cmd_invalid || count > 8 || count > CMD_BUF_BYTES - st.cmd_len {
        st.cmd_invalid = true;
        return;
    }
    let bytes = word.to_le_bytes();
    let cur = st.cmd_len;
    st.cmd_buf[cur..cur + count].copy_from_slice(&bytes[..count]);
    st.cmd_len = cur + count;
}

/// Evaluate the UTF-8 command currently staged in `cmd_buf[..cmd_len]`, returning `elapsed_ns`.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI entrypoint executing command in safe Rust.
#[unsafe(no_mangle)]
pub extern "C" fn user_eval_cell_cmd(cell_id: u64) -> u64 {
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar clock read from L4-OS compartment.
    let start_ns = unsafe { l4_monotonic_now_ns() };
    let task = CommandTask::begin();

    let len = st.cmd_len.min(CMD_BUF_BYTES);
    let mut local_buf = [0u8; CMD_BUF_BYTES];
    local_buf[..len].copy_from_slice(&st.cmd_buf[..len]);
    st.cmd_len = 0;
    let cmd = str::from_utf8(&local_buf[..len]).unwrap_or("").trim();
    let invalid = core::mem::take(&mut st.cmd_invalid);

    let mut value = st.last_value;
    let mut l4_checksum: u64 = 0;
    let mut policy_code: i32 = DISP_OK;
    let mut succeeded = true;
    let mut cancelled = false;

    let intr = take_interrupt(&mut st, cell_id);
    if invalid || task.is_none() {
        succeeded = false;
    } else if cmd == "spin_cancel" || intr {
        cancelled = true;
        succeeded = false;
    } else if let Some(rest) = cmd.strip_prefix("set=") {
        match parse_i64(rest) {
            Some(v) => {
                st.last_value = v;
                value = v;
            }
            None => succeeded = false,
        }
    } else if let Some(rest) = cmd.strip_prefix("add=") {
        match parse_i64(rest) {
            Some(delta) => match st.last_value.checked_add(delta) {
                Some(next) => {
                    st.last_value = next;
                    value = next;
                }
                None => succeeded = false,
            },
            None => succeeded = false,
        }
    } else if cmd == "get" {
        value = st.last_value;
    } else if cmd == "task" {
        l4_checksum = task
            .as_ref()
            .and_then(CommandTask::observed_id)
            .unwrap_or(0);
        succeeded = l4_checksum != 0;
    } else if cmd == "l4_selftest" {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Cross-compartment self-test call into `l4-os-component.wasm`.
        l4_checksum = unsafe { l4_self_test(64) };
        succeeded = l4_checksum != 0;
        value = st.last_value;
    } else if let Some(sym) = cmd.strip_prefix("policy_check=") {
        policy_code = check_policy_denial(sym.trim());
        succeeded = policy_code == DISP_OK;
        value = i64::from(policy_code);
    } else {
        succeeded = false;
    }

    st.cells_executed = st.cells_executed.saturating_add(1);
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar clock read from L4-OS compartment.
    let end_ns = unsafe { l4_monotonic_now_ns() };
    let elapsed_ns = end_ns.saturating_sub(start_ns);

    st.last_elapsed_ns = elapsed_ns;
    st.last_eval_value = value;
    st.last_l4_checksum = l4_checksum;
    st.last_policy_code = policy_code;
    st.last_succeeded = succeeded;
    st.last_cancelled = cancelled;
    elapsed_ns
}

/// Scalar result accessors for the most recent `user_eval_cell_cmd` invocation.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_last_eval_count() -> u64 {
    SESSION.0.borrow().cells_executed
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_last_eval_value() -> i64 {
    SESSION.0.borrow().last_eval_value
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_last_l4_checksum() -> u64 {
    SESSION.0.borrow().last_l4_checksum
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_last_policy_code() -> i32 {
    SESSION.0.borrow().last_policy_code
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar Canonical ABI getter (bit 0 = succeeded, bit 1 = cancelled).
#[unsafe(no_mangle)]
pub extern "C" fn user_last_eval_flags() -> u32 {
    let st = SESSION.0.borrow();
    u32::from(st.last_succeeded) | (u32::from(st.last_cancelled) << 1)
}

/// Exported Canonical ABI `cancel(cell-id: u64) -> u32`.
/// Returns `0` = signalled, `1` = different pending cell, `2` = duplicate.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Sync scalar Canonical ABI entrypoint toggling cooperative interrupt state.
#[unsafe(no_mangle)]
pub extern "C" fn user_cancel(cell_id: u64) -> u32 {
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    if let Some(pending) = st.pending_cancel {
        return if pending == cell_id { 2 } else { 1 };
    }
    st.pending_cancel = Some(cell_id);
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Raise L4-OS cooperative interrupt flag.
    unsafe { l4_set_interrupt(1) };
    0
}

/// Exported Canonical ABI `reset-state(clear-namespace: bool) -> u32`.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Sync scalar Canonical ABI entrypoint resetting warm namespace without destroying store.
#[unsafe(no_mangle)]
pub extern "C" fn user_reset_state(clear_namespace: u32) -> u32 {
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    if clear_namespace != 0 {
        st.last_value = 0;
    }
    st.pending_cancel = None;
    st.cmd_invalid = false;
    st.cmd_len = 0;
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Clear L4-OS cooperative interrupt flag.
    unsafe { l4_set_interrupt(0) };
    0
}

/// Pure scalar telemetry accessors.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar telemetry getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_uptime_ns() -> u64 {
    let mut st = SESSION.0.borrow_mut();
    ensure_boot(&mut st);
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar clock read from `parru:l4/diagnostic-os@0.3.0`.
    let now_ns = unsafe { l4_monotonic_now_ns() };
    now_ns.saturating_sub(st.boot_ns)
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar telemetry getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_cells() -> u64 {
    SESSION.0.borrow().cells_executed
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar telemetry getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_last_value() -> i64 {
    SESSION.0.borrow().last_value
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar telemetry getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_memory_bytes() -> u64 {
    core::arch::wasm64::memory_size::<0>() as u64 * WASM_PAGE_BYTES
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar telemetry getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_active_tasks() -> u32 {
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar task count query into `parru:l4/diagnostic-os@0.3.0`.
    unsafe { l4_active_task_count() }
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Pure scalar telemetry getter.
#[unsafe(no_mangle)]
pub extern "C" fn user_telemetry_interrupt_pending() -> u32 {
    let st = SESSION.0.borrow();
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar interrupt query into `parru:l4/diagnostic-os@0.3.0`.
    let intr = unsafe { l4_check_interrupt() != 0 };
    u32::from(intr || st.pending_cancel.is_some())
}
