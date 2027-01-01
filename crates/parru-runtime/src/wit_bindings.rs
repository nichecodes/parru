//! The three production worlds share the versioned WIT graph in `wit/runtime`.

#![forbid(unsafe_code)]

pub(crate) mod kernel {
    wasmtime::component::bindgen!({
        path: "../../wit/runtime",
        world: "kernel-world",
        // WIT async imports already receive an Accessor. The synchronous
        // stream operations need Store access to create their endpoints.
        imports: {
            "parru:bundles/dylink@0.3.0": async | store | trappable,
            "parru:ffi/abi@0.3.0": async | store | trappable,
            "parru:patchfs/channel@0.3.0.[method]byte-handle.read-stream": store | trappable,
            "parru:patchfs/channel@0.3.0.[method]byte-handle.write-stream": store | trappable,
            "parru:runtime/io@0.3.0.open-output-stream": store | trappable,
            "parru:runtime/io@0.3.0.child-spawn": store | trappable,
            default: trappable,
        },
        exports: { default: async },
        with: {
            "wasi:clocks@0.3.3": wasmtime_wasi::p3::bindings::clocks,
            "wasi:random@0.3.3": wasmtime_wasi::p3::bindings::random,
        },
    });
}

pub(crate) mod l4_os {
    // Keep resource identities and host traits identical across both
    // consumers of host-imports.
    wasmtime::component::bindgen!({
        path: "../../wit/runtime",
        world: "l4-os-component",
        exports: { default: async },
        with: {
            "wasi:clocks@0.3.3": wasmtime_wasi::p3::bindings::clocks,
            "wasi:random@0.3.3": wasmtime_wasi::p3::bindings::random,
            "parru:patchfs@0.3.0": super::kernel::parru::patchfs,
            "parru:runtime@0.3.0": super::kernel::parru::runtime,
            "parru:bundles@0.3.0": super::kernel::parru::bundles,
            "parru:secrets@0.3.0": super::kernel::parru::secrets,
            "parru:ffi@0.3.0": super::kernel::parru::ffi,
            "parru:net@0.3.0": super::kernel::parru::net,
            "parru:host@0.3.0": super::kernel::parru::host,
        },
    });
}

pub(crate) mod user {
    // The user compartment imports only parru:l4/os. Its resource handles
    // belong to the host side of that interface.
    wasmtime::component::bindgen!({
        path: "../../wit/runtime",
        world: "user-world",
        imports: {
            "parru:l4/os@0.3.0.[method]fs-cap.read-stream": store | trappable,
            "parru:l4/os@0.3.0.[method]fs-cap.write-stream": store | trappable,
            default: trappable,
        },
        exports: { default: async },
    });
}

/// Dedicated ABI for the authenticated v0.0.2 sealed CPython Component.
/// Extracted with `wasm-tools component wit` (world renamed for Rust).
/// SHA-256: 1637273678b376fcd3a572ebad1a5ffdc9b045a2c17b02e4c724a188d4a080f4
/// Keep its `now-unix-ns` linker separate from the official P3 system clock.
pub(crate) mod frozen_v002 {
    wasmtime::component::bindgen!({
        inline: r#"
            package root:component;

            world frozen-cpython {
              import wasi:clocks/monotonic-clock@0.3.3;
              import wasi:clocks/system-clock@0.3.3;
              import wasi:random/random@0.3.3;
              import parru:patchfs/channel@0.2.0;
              import parru:runtime/io@0.2.0;

              export parru:repl/session@0.2.0;
            }
            package wasi:clocks@0.3.3 {
              interface monotonic-clock {
                now: func() -> u64;
              }
              interface system-clock {
                now-unix-ns: func() -> u64;
              }
            }

            package wasi:random@0.3.3 {
              interface random {
                get-random-u64: func() -> u64;
              }
            }

            package parru:patchfs@0.2.0 {
              interface channel {
                resource fs-stat-info;

                record raw-stat {
                  status: s32,
                  is-dir: s32,
                  size-bytes: u64,
                  mtime-ns: s64,
                  has-conflicts: s32,
                  pad: s32,
                }

                record raw-dir-entry {
                  status: s32,
                  is-dir: s32,
                  name: string,
                }

                open: func(path: string, %flags: u32) -> s64;

                close: func(handle: s64) -> s32;

                read: func(handle: s64, offset: u64, max-len: u64) -> list<u8>;

                splice: func(handle: s64, offset: u64, delete-len: u64, data: list<u8>) -> s64;

                truncate: func(handle: s64, new-size: u64) -> s32;

                fdatasync: func(handle: s64) -> s32;

                stat-raw: func(path: string) -> raw-stat;

                fstat-raw: func(handle: s64) -> raw-stat;

                unlink: func(path: string) -> s32;

                mkdir: func(path: string) -> s32;

                rmdir: func(path: string) -> s32;

                rename: func(old-path: string, new-path: string) -> s32;

                listdir-count: func(path: string) -> s64;

                listdir-entry: func(path: string, index: s64) -> raw-dir-entry;
              }
            }

            package parru:runtime@0.2.0 {
              interface io {
                record child-wait-result {
                  status: s32,
                  exit-code: s32,
                  stdout: list<u8>,
                  stderr: list<u8>,
                }

                write-bytes: func(kind: s32, data: list<u8>) -> s64;

                read-stdin: func(max-len: u64) -> list<u8>;

                sleep-ns: func(ns: u64);

                child-spawn: func(argv-json: string, cwd: string, env-json: string, sys-path-json: string) -> s64;

                child-stdin-write: func(handle: s64, data: list<u8>) -> s64;

                child-stdin-close: func(handle: s64) -> s32;

                child-poll: func(handle: s64) -> s32;

                child-wait: func(handle: s64) -> child-wait-result;
              }
            }

            package parru:repl@0.2.0 {
              interface session {
                record cpython-eval-response {
                  ok: s32,
                  pad: s32,
                  cell-id: u64,
                  execution-count: u64,
                  value: s64,
                  stdout: string,
                  stderr: string,
                  summary: string,
                }

                record cpython-telemetry {
                  uptime-ns: u64,
                  cells-executed: u64,
                  last-value: s64,
                  linear-memory-bytes: u64,
                  heap-allocated-bytes: u64,
                  heap-capacity-bytes: u64,
                }

                eval-native: func(cell-id: u64, code: string) -> cpython-eval-response;

                cancel: func(cell-id: u64) -> u32;

                reset-state: func(clear-namespace: u32) -> u32;

                telemetry-native: func() -> cpython-telemetry;
              }
            }
        "#,
        world: "frozen-cpython",
    });
}
