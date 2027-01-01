#ifndef Py_PYCONFIG_H
#define Py_PYCONFIG_H

/* Freestanding Parru wasm64 LP64 pyconfig.h for CPython 3.15.3.
 * Zero wasi-libc, zero POSIX sockets/fork/exec/pthread kernel semantics,
 * zero v128, zero WasmGC. Math backed by upstream OpenLibm v0.8.8.
 *
 * NOTE: CPython sources test autoconf feature macros with #ifdef, so all
 * disabled features MUST use #undef rather than #define <X> 0.
 */

#undef _REENTRANT
#undef Py_ENABLE_SHARED
#define HAVE_PTHREAD_STUBS 1
#define WITH_PYMALLOC 1
#undef USE_COMPUTED_GOTOS
#ifndef PARRU_EXT_MODULE
#define Py_BUILD_CORE 1
#endif

/* Exact LP64 sizes on Clang >= 24.0.0git --target=wasm64-unknown-unknown */
#define SIZEOF_DOUBLE 8
#define SIZEOF_FLOAT 4
#define SIZEOF_FPOS_T 8
#define SIZEOF_INT 4
#define SIZEOF_LONG 8
#define SIZEOF_LONG_DOUBLE 16
#define SIZEOF_LONG_LONG 8
#define SIZEOF_OFF_T 8
#define SIZEOF_PID_T 4
#define SIZEOF_PTHREAD_KEY_T 4
#define SIZEOF_PTHREAD_T 8
#define SIZEOF_SHORT 2
#define SIZEOF_SIZE_T 8
#define SIZEOF_TIME_T 8
#define SIZEOF_UINTPTR_T 8
#define SIZEOF_VOID_P 8
#define SIZEOF_WCHAR_T 4
#define SIZEOF__BOOL 1
#define ALIGNOF_LONG 8
#define ALIGNOF_MAX_ALIGN_T 16
#define ALIGNOF_SIZE_T 8

#define DOUBLE_IS_LITTLE_ENDIAN_IEEE754 1
#define HAVE_STDINT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define HAVE_STRINGS_H 1
#define HAVE_UNISTD_H 1
#define HAVE_FCNTL_H 1
#define HAVE_DIRENT_H 1
#define HAVE_ERRNO_H 1
#define HAVE_SIGNAL_H 1
#define HAVE_SYS_STAT_H 1
#define HAVE_SYS_TIME_H 1
#define HAVE_SYS_TYPES_H 1
#define HAVE_SYS_UIO_H 1
#define HAVE_SYS_PARAM_H 1
#define HAVE_SYS_UTSNAME_H 1
#define HAVE_SYS_SELECT_H 1
#define HAVE_SYS_TIMES_H 1
#define HAVE_LANGINFO_H 1
#define HAVE_POLL_H 1
#define HAVE_UTIME_H 1
#define HAVE_ALLOCA_H 1
#define HAVE_WCHAR_H 1
#define HAVE_WCTYPE_H 1
#define HAVE_STDATOMIC_H 1
#define HAVE_STDBOOL_H 1
#define HAVE_DLFCN_H 1
#define STDC_HEADERS 1

/* C11 & freestanding math (OpenLibm v0.8.8) */
#define HAVE_ACOSH 1
#define HAVE_ASINH 1
#define HAVE_ATANH 1
#define HAVE_CBRT 1
#define HAVE_COPYSIGN 1
#define HAVE_ERF 1
#define HAVE_ERFC 1
#define HAVE_EXP2 1
#define HAVE_EXPM1 1
#define HAVE_FMA 1
#define HAVE_FMOD 1
#define HAVE_HYPOT 1
#define HAVE_LGAMMA 1
#define HAVE_LOG1P 1
#define HAVE_LOG2 1
#define HAVE_NEXTAFTER 1
#define HAVE_REMAINDER 1
#define HAVE_ROUND 1
#define HAVE_TGAMMA 1
#define HAVE_TRUNC 1
#define HAVE_ISFINITE 1
#define HAVE_ISINF 1
#define HAVE_ISNAN 1
#undef HAVE_IEEEFP_H
#define HAVE_SIGNBIT 1
#define HAVE_LARGEFILE_SUPPORT 1
#define HAVE_LONG_LONG 1
#define HAVE_SSIZE_T 1
#define HAVE_UINTPTR_T 1
#define HAVE_INTPTR_T 1
#define HAVE_UINT32_T 1
#define HAVE_UINT64_T 1
#define HAVE_INT32_T 1
#define HAVE_INT64_T 1
#define HAVE_STD_ATOMIC 1
#define HAVE_BUILTIN_ATOMIC 1
#define HAVE_PROTOTYPES 1
#define HAVE_STDARG_PROTOTYPES 1
#undef HAVE_GCC_ASM_FOR_X87
#undef HAVE_GCC_ASM_FOR_X64
#define HAVE_GCC_UINT128_T 1
#define HAVE_DECL_ISFINITE 1
#define HAVE_DECL_ISINF 1
#define HAVE_DECL_ISNAN 1

/* Clocks, RNG, FS veneer */
#define HAVE_CLOCK 1
#define HAVE_CLOCK_GETTIME 1
#define HAVE_CLOCK_GETRES 1
#define HAVE_NANOSLEEP 1
#define HAVE_GETTIMEOFDAY 1
#define HAVE_GETENTROPY 1
#define HAVE_TIMEGM 1
#define HAVE_MKTIME 1
#define HAVE_STRFTIME 1
#define HAVE_TZNAME 1
#define HAVE_STRUCT_TM_TM_ZONE 1
#define HAVE_STRUCT_STAT_ST_BLKSIZE 1
#define HAVE_STRUCT_STAT_ST_BLOCKS 1
#define HAVE_STRUCT_STAT_ST_RDEV 1
#define HAVE_GETPID 1
#define HAVE_GETPPID 1
#define HAVE_GETUID 1
#define HAVE_GETEUID 1
#define HAVE_GETGID 1
#define HAVE_GETEGID 1
#define HAVE_GETHOSTNAME 1
#define HAVE_UNAME 1
#define HAVE_SYSCONF 1
#define HAVE_PATHCONF 1
#define HAVE_OPENAT 1
#define HAVE_FSTATAT 1
#define HAVE_PREAD 1
#define HAVE_PWRITE 1
#define HAVE_READV 1
#define HAVE_WRITEV 1
#define HAVE_FTRUNCATE 1
#define HAVE_TRUNCATE 1
#define HAVE_FSYNC 1
#define HAVE_FDATASYNC 1
#define HAVE_LSEEK 1
#define HAVE_FSEEKO 1
#define HAVE_FTELLO 1
#define HAVE_DUP 1
#define HAVE_DUP2 1
#define HAVE_DUP3 1
#define HAVE_SIGACTION 1
#undef HAVE_SIGINTERRUPT
#define HAVE_OPENDIR 1
#define HAVE_READDIR 1
#define HAVE_CLOSEDIR 1
#define HAVE_ACCESS 1
#define HAVE_CHDIR 1
#define HAVE_GETCWD 1
#define HAVE_MKDIR 1
#define HAVE_RMDIR 1
#define HAVE_UNLINK 1
#define HAVE_RENAME 1
#define HAVE_LSTAT 1
#define HAVE_READLINK 1
#define HAVE_STAT 1
#define HAVE_UMASK 1
#define HAVE_CHMOD 1
#define HAVE_FCHMOD 1
#define HAVE_UTIME 1
#define HAVE_UTIMES 1
#define HAVE_UTIMENSAT 1
#define HAVE_FUTIMENS 1
#define HAVE_REALPATH 1
#define HAVE_STRDUP 1
#define HAVE_STRNDUP 1
#define HAVE_MEMMEM 1
#define HAVE_MEMRCHR 1
#define HAVE_SNPRINTF 1
#define HAVE_VSNPRINTF 1
#define HAVE_STRTOD 1
#define HAVE_STRTOLL 1
#define HAVE_STRTOULL 1
#undef HAVE_WCSCOLL
#undef HAVE_WCSFTIME
#define HAVE_MBRTOWC 1
#define HAVE_WCRTOMB 1
#define HAVE_MBSINIT 1
#define HAVE_MBSTATE_T 1
#define HAVE_SETLOCALE 1
#define HAVE_TMPFILE 1
#define HAVE_QSORT 1
#define HAVE_SETENV 1
#define HAVE_UNSETENV 1
#define HAVE_PUTENV 1

/* Codecs & SQLite 3.55.0 */
#define HAVE_ZLIB_COPY 1
#define HAVE_LIBZ 1
#define HAVE_LIBSQLITE3 1
#define HAVE_SQLITE3_OPEN_V2 1
#define HAVE_SQLITE3_CLOSE_V2 1
#define HAVE_SQLITE3_SERIALIZE 1
#define HAVE_SQLITE3_DESERIALIZE 1
#undef HAVE_SQLITE3_ENABLE_LOAD_EXTENSION
#define HAVE_EXPAT_CONFIG_H 1
#define HAVE_LIBBZ2 1
#define HAVE_LIBLZMA 1
#define HAVE_LIBZSTD 1

/* Explicitly disabled POSIX / host-unsafe capabilities (D1-D15) */
#undef HAVE_FORK
#undef HAVE_VFORK
#undef HAVE_POSIX_SPAWN
#undef HAVE_EXECV
#undef HAVE_SYSTEM
#undef HAVE_POPEN
#undef HAVE_PIPE
#undef HAVE_SOCKETPAIR
#undef HAVE_MMAP
#undef HAVE_DYNAMIC_LOADING
#undef HAVE_WORKING_TZSET

/* Platform identity (passed via -D only to CPython core, never expat) */
#define PY_COERCE_C_LOCALE 0
#undef Py_HAVE_CONDVAR

/* Standard feature flags for CPython 3.15 */
#define PYLONG_BITS_IN_DIGIT 30
#define PY_FORMAT_SIZE_T "z"
#define Py_SSIZE_T_CLEAN 1
#define RETSIGTYPE void
#define HAVE_SIG_ATOMIC_T 1
#define TIME_WITH_SYS_TIME 1
#define HAVE_C99_BOOL 1
#define HAVE_BUILTIN_EXPECT 1
#undef HAVE_ATTRIBUTE_FORMAT_PARSETUPLE
#undef Py_USING_MEMORY_DEBUGGER
#define WITH_DOC_STRINGS 1
#undef WITH_MIMALLOC
#ifdef PARRU_ENABLE_TAILCALL
#undef Py_NO_TAILCALL_INTERPRETER
#define _Py_TAIL_CALL_INTERP 1
#else
#define Py_NO_TAILCALL_INTERPRETER 1
#undef Py_TAIL_CALL_INTERP
#undef _Py_TAIL_CALL_INTERP
#endif

/* Avoid host-specific inline asm or pthread */
#define WITH_THREAD 1
#undef _POSIX_THREADS

#undef HAVE_GETPWUID
#undef HAVE_GETPWNAM
#undef HAVE_GETGRGID
#undef HAVE_GETGRNAM

#define HAVE_ZLIB_H 1

/* Needed by Modules/Setup and pycore */
#define Py_USING_UNICODE 1
#undef HAVE_UNICODE_H
#undef HAVE_READLINE
#undef HAVE_CURSES

/* Ensure _Py_stat_struct uses struct stat */
#undef HAVE_STRUCT_STAT_ST_FLAGS
#undef HAVE_STRUCT_STAT_ST_GEN
#undef HAVE_STRUCT_STAT_ST_BIRTHTIME

/* Stub macro for Py_FORCE_DOUBLE */
#define HAVE_DECL_TZNAME 1

/* Freestanding Wasm64 libffi_w64 + sandboxed dlopen capabilities for _ctypes */
#define HAVE_FFI_CLOSURE_ALLOC 1
#define HAVE_FFI_PREP_CLOSURE_LOC 1
#define HAVE_FFI_PREP_CIF_VAR 1
#define HAVE_DECL_RTLD_LOCAL 1
#define HAVE_DECL_RTLD_GLOBAL 1

#endif /* !Py_PYCONFIG_H */
