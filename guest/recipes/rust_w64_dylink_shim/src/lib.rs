//! Shared allocator + CSPRNG shim for Rust/PyO3 Wasm64 `dylink.0` extensions.
//!
//! 1. Routes Rust's `#[global_allocator]` directly to CPython's exported
//!    `malloc` / `free` / `realloc` / `aligned_alloc` (eliminating `dlmalloc`
//!    and `GOT.mem.__heap_base` / `__heap_end` collisions across side modules).
//! 2. Provides custom `getrandom` v0.2 and v0.3 backends delegating directly
//!    to CPython's exported `getentropy` (zero Emscripten, zero JS, zero WASI preview1).

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn aligned_alloc(alignment: usize, size: usize) -> *mut c_void;
    fn getentropy(buf: *mut c_void, buflen: usize) -> c_int;
}

pub struct ParruGuestAllocator;

unsafe impl GlobalAlloc for ParruGuestAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(1);
        if layout.align() <= 16 {
            unsafe { malloc(size) as *mut u8 }
        } else {
            let align = layout.align();
            let rounded = (size + align - 1) & !(align - 1);
            unsafe { aligned_alloc(align, rounded) as *mut u8 }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if !ptr.is_null() {
            unsafe { free(ptr as *mut c_void) };
        }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= 16 {
            unsafe { realloc(ptr as *mut c_void, new_size.max(1)) as *mut u8 }
        } else {
            let new_layout = match Layout::from_size_align(new_size.max(1), layout.align()) {
                Ok(l) => l,
                Err(_) => return core::ptr::null_mut(),
            };
            let dst = unsafe { self.alloc(new_layout) };
            if !dst.is_null() && !ptr.is_null() {
                unsafe {
                    core::ptr::copy_nonoverlapping(ptr, dst, layout.size().min(new_size));
                    self.dealloc(ptr, layout);
                }
            }
            dst
        }
    }
}

#[global_allocator]
static PARRU_ALLOC: ParruGuestAllocator = ParruGuestAllocator;

fn fill_entropy(mut dest: *mut u8, mut len: usize) -> c_int {
    // POSIX `getentropy` accepts at most 256 bytes per call.
    while len > 0 {
        let chunk = len.min(256);
        let rc = unsafe { getentropy(dest as *mut c_void, chunk) };
        if rc != 0 {
            return rc;
        }
        dest = unsafe { dest.add(chunk) };
        len -= chunk;
    }
    0
}

/// `getrandom` v0.3 and v0.4 custom backend symbol (`--cfg getrandom_backend="custom"`).
/// `Error` is `#[repr(transparent)]` wrapping `NonZeroI32` on non-UEFI targets.
#[unsafe(no_mangle)]
pub unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), core::num::NonZeroI32> {
    if dest.is_null() && len > 0 {
        return Err(core::num::NonZeroI32::new(-1).unwrap());
    }
    let rc = fill_entropy(dest, len);
    if rc == 0 {
        Ok(())
    } else {
        Err(core::num::NonZeroI32::new(rc).unwrap_or_else(|| core::num::NonZeroI32::new(-1).unwrap()))
    }
}

/// `getrandom` v0.2 custom backend symbol (`getrandom` feature `custom`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __getrandom_custom(dest: *mut u8, len: usize) -> u32 {
    if dest.is_null() && len > 0 {
        return 1;
    }
    fill_entropy(dest, len) as u32
}

/// Minimal `c_void` export helper so linkers keep this crate linked when used via `extern crate`.
#[unsafe(no_mangle)]
pub extern "C" fn parru_rust_w64_shim_keep() {}
