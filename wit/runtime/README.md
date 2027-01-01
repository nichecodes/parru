# Parru WIT Contracts (`wit/runtime/`)

This directory defines the locked Component Model `0.3.0` (`@0.3.0` / WASI `@0.3.3`) WIT boundary for **Parru**.

## Authority and trust

Under [complete guest compromise](../../SECURITY.md#complete-guest-compromise)
the host must treat every request reachable from user code as untrusted.
The worlds in [`l4.wit`](l4.wit) describe different interfaces.

| World | Interface | Security interpretation |
| --- | --- | --- |
| `user-world` | Imports `os` and exports the REPL session | User CPython and its extensions share one trust domain. The operations available through `os` still matter even with only one import. |
| `l4-os-component` | Includes `host-imports` and exports `os` | Any decision delegated to this privileged mediator depends on its correctness and isolation from user code. |
| `kernel-world` | Includes `host-imports` and exports the REPL session | This is the outer contract of the [sealed and dynamic CPython components](../../guest/cpython/README.md). Matching the contract alone establishes neither internal separation nor permission to perform an operation. |

A WIT type describes the shape of a call. The trusted implementation must
authorize its effect using the current session, resource and grants. See
[the host security model](../../SECURITY.md).

## Package Layout

`wit/runtime/` follows the standard `wit-parser` / `wasmtime::component::bindgen!` root-package + `deps/` convention so the entire contract resolves as a single validated WIT graph (`wasm-tools component wit wit/runtime`) while every dependency package in `deps/` also validates standalone:

| File | WIT Package | Interfaces / Worlds | Role |
| --- | --- | --- | --- |
| [`l4.wit`](l4.wit) | `parru:l4@0.3.0` | `interface os`, `world host-imports`, `world kernel-world`, `world l4-os-component`, `world user-world` | Two-compartment Wasm64 boundary & minimal L4 capability IPC |
| [`deps/parru-patchfs.wit`](deps/parru-patchfs.wit) | `parru:patchfs@0.3.0` | `interface channel` | Non-POSIX Pijul/ojo-style byte-span patch-FS over DuckDB `2.0.1+` + `fjall` |
| [`deps/parru-secrets.wit`](deps/parru-secrets.wit) | `parru:secrets@0.3.0` | `interface vault` | `secretspec 0.22` opaque handles, host-injected HTTP egress, opt-in read-only bytes |
| [`diagnostic.wit`](diagnostic.wit) | `parru:l4@0.3.0` | `interface diagnostic-os`, `interface commands`, `diagnostic-kernel`, `diagnostic-user`, `diagnostic-guest` | Isolated L4 test commands and cooperative task probes |
| [`deps/parru-bundles.wit`](deps/parru-bundles.wit) | `parru:bundles@0.3.0` | `loader`, `dylink` | Content-addressed bundle admission and dynamic library operations |
| [`deps/parru-host.wit`](deps/parru-host.wit) | `parru:host@0.3.0` | `callbacks` | Unary and streaming callbacks, typed `host-object` handles |
| [`deps/parru-net.wit`](deps/parru-net.wit) | `parru:net@0.3.0` | `tls-policy`, `http`, `grpc` | Host-brokered HTTP and gRPC with explicit stream completion |
| [`deps/parru-ffi.wit`](deps/parru-ffi.wit) | `parru:ffi@0.3.0` | `abi` | Guest libffi operations using memory64 offsets and table slots |
| [`deps/parru-runtime.wit`](deps/parru-runtime.wit) | `parru:runtime@0.3.0` | `interface io` | Bounded stdout/stderr/display/event streams routed to Host `RedactionStream` |
| [`deps/parru-repl.wit`](deps/parru-repl.wit) | `parru:repl@0.3.0` | `interface session` | Warm-`Store` interactive Python session API (`init-session`, `eval-cell`, `complete`, `inspect`, `cancel`, `reset-state`, `telemetry`) |
| [`deps/wasi-clocks.wit`](deps/wasi-clocks.wit) | `wasi:clocks@0.3.3` | `types`, `monotonic-clock`, `system-clock`, `world imports` | Strictly non-POSIX WASI `0.3.3` clocks (`system-clock` is the WASI 0.3 successor to `wall-clock`) |
| [`deps/wasi-random.wit`](deps/wasi-random.wit) | `wasi:random@0.3.3` | `random`, `insecure`, `insecure-seed`, `world imports` | Strictly non-POSIX WASI `0.3.3` CSPRNG & hash-DoS seed |

## Non-POSIX Policy

- **Permitted WASI `0.3.3` primitives**: `wasi:clocks/*@0.3.3`, `wasi:random/*@0.3.3`, and native Component Model `0.3.3` async / cooperative threading Canonical ABI (`async func`, `stream<T>`, `future<T>`, cooperative thread built-ins).
- **Strictly Forbidden**: `wasi:filesystem/*`, `wasi:cli/*`, `wasi:sockets/*`, any WASI Preview 1/2 imports, compatibility adapters, and `memory32` core modules.

## Validation

Validate the complete resolved graph (and binary WIT encoding) with `wasm-tools`:

```bash
wasm-tools component wit wit/runtime --wasm -o /tmp/parru-wit.wasm
wasm-tools component wit wit/runtime --json >/dev/null
for f in wit/runtime/deps/*.wit; do
  wasm-tools component wit "$f" >/dev/null
done
```

## Gate 2B (`@0.3.0` + `cm-async`) Additions

- Unified all production host/guest bindings onto `wit/runtime/` `@0.3.0` (retaining isolated legacy compatibility bindings only for frozen `v0.0.2` / Gate 2A tests).
- HTTP `open-stream` returns a `stream<u8>` body and a trailers future.
  gRPC `open-stream` accepts and returns `stream<list<u8>>` messages. An empty
  message is data. The completion future reports the terminal RPC status.
- Host `invoke-stream` yields `stream<list<u8>>` with one TWIT value per item
  and a separate completion future. Calls on a `host-object` require a live
  resource and a registered method.
- The CPython shells implement `kernel-world`. The three diagnostic worlds
  use separate interfaces and provide no Python session.
- Standardized `wasi:clocks/system-clock@0.3.3#now() -> instant` (retiring custom `now-unix-ns`).
- Preserved exact `user-world` 1-import (`os`) / 1-export (`parru:repl/session@0.3.0`) transitive isolation
  and kept optional `wit/terminal/terminal.wit` isolated from default worlds.
