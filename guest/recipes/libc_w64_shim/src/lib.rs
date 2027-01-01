//! Minimal freestanding non-Emscripten LP64 Wasm64 `libc` shim for Parru
//! guest `dylink.0` extensions (PyO3, OpenSSL-sys, etc.).
//!
//! Zero Emscripten, zero `wasi-libc`, zero POSIX socket assumptions.
//! Types match `guest/sysroot-w64/include/` (LP64: 64-bit pointers/`long`).

#![no_std]
#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

pub use core::ffi::{
    c_char, c_double, c_float, c_int, c_long, c_longlong, c_schar, c_short, c_uchar, c_uint,
    c_ulong, c_ulonglong, c_ushort, c_void,
};

pub type size_t = usize;
pub type ssize_t = isize;
pub type ptrdiff_t = isize;
pub type intptr_t = isize;
pub type uintptr_t = usize;
pub type wchar_t = i32;
pub type wint_t = u32;
pub type clock_t = i64;
pub type time_t = i64;
pub type suseconds_t = i64;
pub type off_t = i64;
pub type pid_t = i32;
pub type uid_t = u32;
pub type gid_t = u32;
pub type mode_t = u32;
pub type dev_t = u64;
pub type ino_t = u64;
pub type nlink_t = u64;
pub type blksize_t = i64;
pub type blkcnt_t = i64;
pub type socklen_t = u32;
pub type sa_family_t = u16;
pub type nfds_t = u64;

pub type int8_t = i8;
pub type int16_t = i16;
pub type int32_t = i32;
pub type int64_t = i64;
pub type uint8_t = u8;
pub type uint16_t = u16;
pub type uint32_t = u32;
pub type uint64_t = u64;

pub type pthread_t = u64;
pub type pthread_key_t = u32;
pub type pthread_once_t = i32;

#[repr(C)]
pub struct FILE {
    _private: [u8; 0],
}

#[repr(C)]
pub struct DIR {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct timespec {
    pub tv_sec: time_t,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct timeval {
    pub tv_sec: time_t,
    pub tv_usec: suseconds_t,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct tm {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
    pub tm_gmtoff: c_long,
    pub tm_zone: *const c_char,
}

pub const EOF: c_int = -1;
pub const SEEK_SET: c_int = 0;
pub const SEEK_CUR: c_int = 1;
pub const SEEK_END: c_int = 2;

pub const ENOENT: c_int = 2;
pub const EINTR: c_int = 4;
pub const EIO: c_int = 5;
pub const EBADF: c_int = 9;
pub const EAGAIN: c_int = 11;
pub const ENOMEM: c_int = 12;
pub const EACCES: c_int = 13;
pub const EEXIST: c_int = 17;
pub const EINVAL: c_int = 22;
pub const ERANGE: c_int = 34;
pub const ENOSYS: c_int = 38;
pub const EWOULDBLOCK: c_int = EAGAIN;

pub const _SC_PAGESIZE: c_int = 30;
pub const _SC_PAGE_SIZE: c_int = 30;
pub const _SC_NPROCESSORS_ONLN: c_int = 84;

pub const PROT_NONE: c_int = 0x0;
pub const PROT_READ: c_int = 0x1;
pub const PROT_WRITE: c_int = 0x2;
pub const PROT_EXEC: c_int = 0x4;

unsafe extern "C" {
    pub fn malloc(size: size_t) -> *mut c_void;
    pub fn calloc(nmemb: size_t, size: size_t) -> *mut c_void;
    pub fn realloc(ptr: *mut c_void, size: size_t) -> *mut c_void;
    pub fn free(ptr: *mut c_void);
    pub fn aligned_alloc(alignment: size_t, size: size_t) -> *mut c_void;
    pub fn posix_memalign(memptr: *mut *mut c_void, alignment: size_t, size: size_t) -> c_int;
    pub fn getenv(name: *const c_char) -> *mut c_char;
    pub fn strlen(s: *const c_char) -> size_t;
    pub fn strcmp(s1: *const c_char, s2: *const c_char) -> c_int;
    pub fn strncmp(s1: *const c_char, s2: *const c_char, n: size_t) -> c_int;
    pub fn memcmp(s1: *const c_void, s2: *const c_void, n: size_t) -> c_int;
    pub fn memcpy(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void;
    pub fn memmove(dest: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void;
    pub fn memset(s: *mut c_void, c: c_int, n: size_t) -> *mut c_void;
    pub fn memchr(s: *const c_void, c: c_int, n: size_t) -> *mut c_void;
    pub fn abort() -> !;
    pub fn exit(status: c_int) -> !;
    pub fn getentropy(buf: *mut c_void, buflen: size_t) -> c_int;
    pub fn sysconf(name: c_int) -> c_long;
    pub fn clock_gettime(clk_id: c_int, tp: *mut timespec) -> c_int;
    pub fn strtod(nptr: *const c_char, endptr: *mut *mut c_char) -> c_double;
    pub fn strtol(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> c_long;
    pub fn strtoul(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> c_ulong;
}

// Host-only Linux declarations so Cargo `[patch.crates-io] libc` does not break
// host-compiled build scripts / proc-macros (e.g. `ahash`/`getrandom 0.2`).
// Completely compiled out on `wasm64-unknown-unknown`.
#[cfg(all(unix, not(target_family = "wasm")))]
pub use self::host_unix::*;

#[cfg(all(unix, not(target_family = "wasm")))]
mod host_unix {
    use super::*;

    pub const EPERM: c_int = 1;
    pub const RTLD_DEFAULT: *mut c_void = core::ptr::null_mut();
    pub const O_RDONLY: c_int = 0;
    pub const O_NONBLOCK: c_int = 0o4000;
    pub const O_CLOEXEC: c_int = 0o2000000;
    pub const F_GETFD: c_int = 1;
    pub const F_SETFD: c_int = 2;
    pub const F_GETFL: c_int = 3;
    pub const F_SETFL: c_int = 4;
    pub const FD_CLOEXEC: c_int = 1;
    pub const FIONREAD: c_ulong = 0x541B;
    pub const S_IFIFO: mode_t = 0o010000;
    pub const SIGUSR1: c_int = 10;
    pub const SA_SIGINFO: c_int = 0x00000004;
    pub const POLLIN: c_short = 0x001;
    pub const SYS_getrandom: c_long = 318;
    pub const SYS_pidfd_open: c_long = 434;
    pub const GRND_NONBLOCK: c_uint = 0x0001;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    pub struct pollfd {
        pub fd: c_int,
        pub events: c_short,
        pub revents: c_short,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    pub struct sigset_t {
        pub __val: [c_ulong; 16],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct siginfo_t {
        pub si_signo: c_int,
        pub si_errno: c_int,
        pub si_code: c_int,
        pub _pad: [c_int; 29],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct sigaction {
        pub sa_sigaction: usize,
        pub sa_mask: sigset_t,
        pub sa_flags: c_int,
        pub sa_restorer: Option<unsafe extern "C" fn()>,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    pub struct stat {
        pub st_dev: dev_t,
        pub st_ino: ino_t,
        pub st_nlink: nlink_t,
        pub st_mode: mode_t,
        pub st_uid: uid_t,
        pub st_gid: gid_t,
        pub __pad0: c_int,
        pub st_rdev: dev_t,
        pub st_size: off_t,
        pub st_blksize: blksize_t,
        pub st_blocks: blkcnt_t,
        pub st_atime: time_t,
        pub st_atime_nsec: i64,
        pub st_mtime: time_t,
        pub st_mtime_nsec: i64,
        pub st_ctime: time_t,
        pub st_ctime_nsec: i64,
        pub __unused: [i64; 3],
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct pthread_mutex_t {
        size: [u64; 5],
    }

    pub const PTHREAD_MUTEX_INITIALIZER: pthread_mutex_t = pthread_mutex_t { size: [0; 5] };

    unsafe extern "C" {
        pub fn __errno_location() -> *mut c_int;
        #[cfg_attr(target_env = "gnu", link_name = "__xpg_strerror_r")]
        pub fn strerror_r(errnum: c_int, buf: *mut c_char, buflen: size_t) -> c_int;
        pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        pub fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t;
        pub fn close(fd: c_int) -> c_int;
        pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        pub fn fstat(fildes: c_int, buf: *mut stat) -> c_int;
        pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        pub fn pipe(fds: *mut c_int) -> c_int;
        pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
        pub fn poll(fds: *mut pollfd, nfds: nfds_t, timeout: c_int) -> c_int;
        pub fn syscall(num: c_long, ...) -> c_long;
        pub fn sigaction(signum: c_int, act: *const sigaction, oldact: *mut sigaction) -> c_int;
        pub fn pthread_kill(thread: pthread_t, sig: c_int) -> c_int;
        pub fn pthread_mutex_lock(lock: *mut pthread_mutex_t) -> c_int;
        pub fn pthread_mutex_unlock(lock: *mut pthread_mutex_t) -> c_int;
        pub fn pthread_atfork(
            prepare: Option<unsafe extern "C" fn()>,
            parent: Option<unsafe extern "C" fn()>,
            child: Option<unsafe extern "C" fn()>,
        ) -> c_int;
    }
}
