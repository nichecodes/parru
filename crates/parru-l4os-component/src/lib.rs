//! Standalone pure-Rust `1.102+` `wasm64` L4-OS microkernel guest component
//! (`parru:l4/diagnostic-kernel@0.3.0`).
//!
//! - Zero `std`, zero `wasi-libc`, zero POSIX WASI (`filesystem`, `cli`, `sockets`,
//!   `io`, `http`), zero WasmGC, zero `v128` SIMD, zero `memory32`.
//! - Reuses `parru-l4os`'s exact `no_std`+`alloc` Clements O(1) bitset slab
//!   pool, zero-`unsafe` `ExchangeSlab`, `QuotaBumpArena`, and Pareto MCS laws.
//! - Only imports the monotonic clock and random number generator from WASI 0.3.3.

#![no_std]
#![feature(simd_wasm64)] // core::arch::wasm64::unreachable (scalar trap)

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::cell::{RefCell, UnsafeCell};
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use parru_l4os::{ClementsSlabPool, ExchangeSlab, McsPolicyMode, select_step_rounds};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

// -----------------------------------------------------------------------------
// Single-threaded cooperative wasm64 static heap (1 MiB, 128 B aligned).
// -----------------------------------------------------------------------------
const HEAP_BYTES: usize = 1024 * 1024;
const CABI_SCRATCH_BYTES: usize = 64 * 1024;

#[repr(C, align(128))]
struct StaticArena<const N: usize>(UnsafeCell<[u8; N]>);

// SAFETY-OBLIGATION [U-L4OS-COMP-01]: Single-threaded cooperative wasm64 component instance; no concurrent host threads share linear memory.
unsafe impl<const N: usize> Sync for StaticArena<N> {}

static HEAP_BACKING: StaticArena<HEAP_BYTES> = StaticArena(UnsafeCell::new([0u8; HEAP_BYTES]));
static HEAP_OFFSET: AtomicU64 = AtomicU64::new(0);

struct StaticBumpGlobalAlloc;

// SAFETY-OBLIGATION [U-L4OS-COMP-02]: Monotonic aligned bump allocation strictly bounded by `HEAP_BYTES`; returns null on exhaustion (no ambient host heap).
unsafe impl GlobalAlloc for StaticBumpGlobalAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(8);
        let size = layout.size();
        let base_ptr = HEAP_BACKING.0.get() as *mut u8;
        let base_addr = base_ptr as usize;
        let mut out = ptr::null_mut();
        let _ = HEAP_OFFSET.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            let cur_usize = cur as usize;
            let cur_addr = base_addr.checked_add(cur_usize)?;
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

    // SAFETY-OBLIGATION [U-L4OS-COMP-02]: Bump global allocator reclaims wholesale per component instance; individual dealloc is a safe no-op.
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GLOBAL_ALLOC: StaticBumpGlobalAlloc = StaticBumpGlobalAlloc;

static CABI_BACKING: StaticArena<CABI_SCRATCH_BYTES> =
    StaticArena(UnsafeCell::new([0u8; CABI_SCRATCH_BYTES]));
static CABI_OFFSET: AtomicU64 = AtomicU64::new(0);

struct CoopCell<T>(RefCell<T>);

// SAFETY-OBLIGATION [U-L4OS-COMP-03]: Single-threaded cooperative wasm64 execution; `RefCell` dynamically forbids aliased mutable borrows.
unsafe impl<T> Sync for CoopCell<T> {}

struct GuestKernelState {
    initialized: bool,
    slabs: Option<ClementsSlabPool>,
    exchange: Option<ExchangeSlab>,
    mcs_mode: McsPolicyMode,
    interrupt_flag: bool,
    current_task: u64,
    next_task_id: u64,
    next_arena_id: u32,
}

static STATE: CoopCell<GuestKernelState> = CoopCell(RefCell::new(GuestKernelState {
    initialized: false,
    slabs: None,
    exchange: None,
    mcs_mode: McsPolicyMode::SymPyClosedForm,
    interrupt_flag: false,
    current_task: 0,
    next_task_id: 1,
    next_arena_id: 1,
}));

// Non-POSIX WASI 0.3.3 & Parru host imports wired by Component Model wrapper.
// SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure 64-bit scalar WASI 0.3.3 host ABI (zero pointer sharing or linear-memory aliasing).
unsafe extern "C" {
    #[link_name = "parru_host_monotonic_now_ns"]
    fn host_monotonic_now_ns() -> u64;

    #[link_name = "parru_host_random_u64"]
    fn host_random_u64() -> u64;
}

fn ensure_init(st: &mut GuestKernelState) {
    if !st.initialized {
        // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar `() -> u64` WASI 0.3.3 random import.
        let seed = unsafe { host_random_u64() };
        st.slabs = Some(ClementsSlabPool::new());
        st.exchange = Some(ExchangeSlab::new(seed ^ 0x517C_C1B7_2722_0A95));
        st.initialized = true;
    }
}

/// Canonical ABI `cabi_realloc` for `memory64` (`i64, i64, i64, i64 -> i64`).
/// Advances `CABI_OFFSET` with alignment rounding and wraps cleanly to `0` when
/// the 64 KiB `CABI_BACKING` scratch ring would overflow (matching ACL2
/// `cabi-realloc-wrap-bounded` and `cm64-realloc64-wrap-bounded`).
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Bounds-checked Canonical ABI `memory64` allocation from 128 B aligned `CABI_BACKING`.
#[unsafe(no_mangle)]
pub extern "C" fn cabi_realloc(_old_ptr: u64, _old_size: u64, align: u64, new_size: u64) -> u64 {
    let al = (align.max(1)) as usize;
    if !al.is_power_of_two() || al > 128 || new_size > CABI_SCRATCH_BYTES as u64 {
        // Address zero is a valid guest address and cannot signal failure.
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
        let aligned_addr = cur_addr.checked_add(al - 1)? & !(al - 1);
        let aligned_off = aligned_addr.checked_sub(base_addr)?;
        if aligned_off
            .checked_add(size)
            .is_some_and(|e| e <= CABI_SCRATCH_BYTES)
        {
            out = base_ptr.wrapping_add(aligned_off) as u64;
            Some((aligned_off + size) as u64)
        } else {
            // Ring wrap to 0 (base_ptr is 128 B aligned).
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

/// Write a `memory64` `result<list<u8>, string>` into `ret_ptr` (24 B, align 8).
fn write_result_bytes_or_err(ret_ptr: u64, ok_data: Option<&[u8]>, err_msg: &str) {
    let (tag, payload) = match ok_data {
        Some(b) => (0u8, b),
        None => (1u8, err_msg.as_bytes()),
    };
    let out_ptr = alloc_cabi_bytes(payload, 1);
    let out_len = payload.len() as u64;
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Canonical ABI `ret_ptr` is 8-byte aligned and covers 24 B inside caller memory64.
    unsafe {
        let base = ret_ptr as *mut u8;
        base.write(tag);
        ptr::write_unaligned(base.add(8) as *mut u64, out_ptr);
        ptr::write_unaligned(base.add(16) as *mut u64, out_len);
    }
}

static SEAL_RET: StaticArena<24> = StaticArena(UnsafeCell::new([0u8; 24]));
static ARENAS_RET: StaticArena<16> = StaticArena(UnsafeCell::new([0u8; 16]));

/// Native `memory64` Canonical ABI export:
/// `seal-payload: func(label: string, payload: list<u8>) -> result<list<u8>, string>`.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Bounds-checked `memory64` Canonical ABI entrypoint using `ExchangeSlab`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_seal_payload(
    label_ptr: u64,
    label_len: u64,
    data_ptr: u64,
    data_len: u64,
) -> u64 {
    let ret_ptr = SEAL_RET.0.get() as u64;
    if label_len > 256 || data_len > 4096 {
        write_result_bytes_or_err(ret_ptr, None, "payload-exceeds-exchange-slab-limit");
        return ret_ptr;
    }
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Component Model Canonical ABI guarantees validated `(ptr, len)` slices in memory64.
    let label = unsafe { core::slice::from_raw_parts(label_ptr as *const u8, label_len as usize) };
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Component Model Canonical ABI guarantees validated `(ptr, len)` slices in memory64.
    let data = unsafe { core::slice::from_raw_parts(data_ptr as *const u8, data_len as usize) };

    let mut st = STATE.0.borrow_mut();
    ensure_init(&mut st);
    let Some(ex) = st.exchange.as_mut() else {
        write_result_bytes_or_err(ret_ptr, None, "exchange-slab-uninitialized");
        return ret_ptr;
    };
    let mut tag_id = 0x10u64;
    for b in label {
        tag_id = tag_id.wrapping_mul(1099511628211) ^ u64::from(*b);
    }
    let Ok(handle) = ex.write_and_seal(data, tag_id) else {
        write_result_bytes_or_err(ret_ptr, None, "exchange-seal-failed");
        return ret_ptr;
    };
    let mut framed = [0u8; 4120];
    let header_len = 16usize;
    let total_len = header_len + data.len();
    framed[..8].copy_from_slice(&handle.seal.to_le_bytes());
    framed[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    framed[16..total_len].copy_from_slice(data);
    let verified = match ex.verify_and_read(handle) {
        Ok(b) if b.len() == data.len() => {
            let mut eq = true;
            let mut i = 0usize;
            while i < data.len() {
                if b[i] != data[i] {
                    eq = false;
                    break;
                }
                i += 1;
            }
            eq
        }
        _ => false,
    };
    // The ABI returns a copy, never a retained handle. Release the slot
    // on both verification outcomes before allocating the result.
    if ex.release_slot(handle).is_err() {
        write_result_bytes_or_err(ret_ptr, None, "exchange-release-failed");
        return ret_ptr;
    }
    if !verified {
        write_result_bytes_or_err(ret_ptr, None, "exchange-verify-mismatch");
        return ret_ptr;
    }
    write_result_bytes_or_err(ret_ptr, Some(&framed[..total_len]), "");
    ret_ptr
}

/// Native `memory64` Canonical ABI export:
/// `inspect-arenas: func() -> list<record { name: string, allocated-bytes: u64, capacity-bytes: u64 }>`.
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Bounds-checked `memory64` Canonical ABI export returning arena telemetry list.
#[unsafe(no_mangle)]
pub extern "C" fn l4_inspect_arenas() -> u64 {
    let ret_ptr = ARENAS_RET.0.get() as u64;
    let heap_used = HEAP_OFFSET.load(Ordering::Acquire);
    let cabi_used = CABI_OFFSET.load(Ordering::Acquire);
    let entries: [(&[u8], u64, u64); 2] = [
        (b"l4-static-heap", heap_used, HEAP_BYTES as u64),
        (b"l4-cabi-scratch", cabi_used, CABI_SCRATCH_BYTES as u64),
    ];
    let list_bytes = (entries.len() * 32) as u64;
    let list_ptr = cabi_realloc(0, 0, 8, list_bytes);
    for (idx, (name, alloc_b, cap_b)) in entries.iter().enumerate() {
        let name_ptr = alloc_cabi_bytes(name, 1);
        let rec_off = list_ptr + (idx * 32) as u64;
        // SAFETY-OBLIGATION [U-L4OS-COMP-05]: `list_ptr` is 8-byte aligned and sized for `entries.len() * 32` bytes.
        unsafe {
            let p = rec_off as *mut u8;
            ptr::write_unaligned(p as *mut u64, name_ptr);
            ptr::write_unaligned(p.add(8) as *mut u64, name.len() as u64);
            ptr::write_unaligned(p.add(16) as *mut u64, *alloc_b);
            ptr::write_unaligned(p.add(24) as *mut u64, *cap_b);
        }
    }
    // SAFETY-OBLIGATION [U-L4OS-COMP-05]: Canonical ABI `ret_ptr` is 8-byte aligned and covers 16 B `(ptr64, len64)`.
    unsafe {
        let base = ret_ptr as *mut u8;
        ptr::write_unaligned(base as *mut u64, list_ptr);
        ptr::write_unaligned(base.add(8) as *mut u64, entries.len() as u64);
    }
    ret_ptr
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI scalar query `() -> u64`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_current_task() -> u64 {
    STATE.0.borrow().current_task
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: The scalar handle is nonzero and unique in this Store.
#[unsafe(no_mangle)]
pub extern "C" fn l4_begin_task() -> u64 {
    let mut st = STATE.0.borrow_mut();
    ensure_init(&mut st);
    if st.current_task != 0 || st.next_task_id == 0 {
        return 0;
    }
    st.current_task = st.next_task_id;
    st.next_task_id = st.next_task_id.checked_add(1).unwrap_or(0);
    st.current_task
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: A stale scalar handle cannot finish another command.
#[unsafe(no_mangle)]
pub extern "C" fn l4_end_task(task: u64) {
    let mut st = STATE.0.borrow_mut();
    if task == st.current_task {
        st.current_task = 0;
    }
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI scalar query `() -> u32`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_active_task_count() -> u32 {
    u32::from(STATE.0.borrow().current_task != 0)
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI scalar query `() -> u32`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_check_interrupt() -> u32 {
    u32::from(STATE.0.borrow().interrupt_flag)
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI scalar setter `(u32) -> ()`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_set_interrupt(interrupted: u32) {
    STATE.0.borrow_mut().interrupt_flag = interrupted != 0;
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI scalar clock query `() -> u64`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_monotonic_now_ns() -> u64 {
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar `() -> u64` WASI 0.3.3 monotonic clock import.
    unsafe { host_monotonic_now_ns() }
}

// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI scalar seed mixer `() -> u64`.
#[unsafe(no_mangle)]
pub extern "C" fn l4_hash_seed_xor() -> u64 {
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar `() -> u64` WASI 0.3.3 random import.
    let a = unsafe { host_random_u64() };
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar `() -> u64` WASI 0.3.3 random import.
    let b = unsafe { host_random_u64() };
    a ^ b.rotate_left(17)
}

/// Exercise real Clements slab alloc/write/read/free, `ExchangeSlab`
/// seal/verify/revoke, and SymPy Pareto MCS law inside the `wasm64` guest,
/// returning a deterministic non-zero checksum (`0` on failure).
// SAFETY-OBLIGATION [U-L4OS-COMP-05]: Exported Canonical ABI self-test `(u32) -> u64` exercising bounded slab, ExchangeSlab, and integer MCS law.
#[unsafe(no_mangle)]
pub extern "C" fn l4_self_test(payload_len: u32) -> u64 {
    let mut st = STATE.0.borrow_mut();
    ensure_init(&mut st);
    let clamped = (payload_len as usize).clamp(1, 256);

    // 1. Real Clements O(1) bitset slab round-trip.
    let slab_ok = {
        let Some(pool) = st.slabs.as_ref() else {
            return 0;
        };
        let Ok(h) = pool.alloc_for_size(clamped) else {
            return 0;
        };
        let mut tmp = [0xA5u8; 256];
        tmp[0] = clamped as u8;
        if pool.write_slot(h, &tmp[..clamped]).is_err() {
            let _ = pool.free_slot(h);
            return 0;
        }
        let mut read_back = [0u8; 256];
        let ok = pool.read_slot(h, &mut read_back[..clamped]).is_ok()
            && read_back[0] == clamped as u8
            && read_back[clamped - 1] == if clamped == 1 { clamped as u8 } else { 0xA5 };
        let _ = pool.free_slot(h);
        ok && pool.aggregate_stats().allocated_slots == 0
    };
    if !slab_ok {
        return 0;
    }

    // 2. Real zero-unsafe ExchangeSlab seal/verify/tamper-reject/revoke round-trip.
    let exchange_seal = {
        let Some(ex) = st.exchange.as_mut() else {
            return 0;
        };
        let msg = [0x5Au8; 32];
        let Ok(h) = ex.write_and_seal(&msg, 0x77) else {
            return 0;
        };
        let ok_read = ex.verify_and_read(h).is_ok_and(|b| b == msg);
        let mut bad = h;
        bad.seal ^= 1;
        let bad_rejected = ex.verify_and_read(bad).is_err();
        let new_epoch = ex.revoke_epoch().get();
        let stale_rejected = ex.verify_and_read(h).is_err();
        if !(ok_read && bad_rejected && stale_rejected && new_epoch >= 2) {
            return 0;
        }
        h.seal
    };

    // 3. Real SymPy closed-form MCS Pareto law (zero FP, zero v128).
    let rounds = select_step_rounds(st.mcs_mode, 25_000, 12_000, 1);
    if !(48..=3600).contains(&rounds) {
        return 0;
    }

    // 4. Advance logical arena counter and mix with WASI 0.3.3 clock + random.
    let arena_id = st.next_arena_id;
    st.next_arena_id = st.next_arena_id.saturating_add(1);
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar `() -> u64` WASI 0.3.3 monotonic clock import.
    let now = unsafe { host_monotonic_now_ns() };
    // SAFETY-OBLIGATION [U-L4OS-COMP-04]: Pure scalar `() -> u64` WASI 0.3.3 random import.
    let rnd = unsafe { host_random_u64() };
    let tag = (u64::from(arena_id) << 32) | u64::from(rounds);
    (exchange_seal ^ tag ^ rnd ^ (now & 0xFFFF_FFFF)).max(1)
}
