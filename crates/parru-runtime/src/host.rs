//! Phase 3 Host <-> L4-OS backend and warm-session kernel facade (`host`).
//!
//! Wires [`parru_l4os::L4Kernel`] directly to Parru's native Phase 1/2 host
//! subsystems with zero POSIX guest leakage:
//!
//! - **Patch-FS (`parru:patchfs/channel@0.3.0`)**: backed directly by
//!   [`parru_os::patchfs::PatchFsEngine<DuckDbPatchGraph>`] (DuckDB `2.0.1+` +
//!   `fjall` FastCDC byte-span store, O(1) branching, cursor pagination,
//!   structured conflicts).
//! - **Secrets & Redaction (`parru:secrets/vault@0.3.0`, `parru:runtime/io@0.3.0`)**:
//!   backed directly by [`crate::secrets::SecretVault`] and chunk-boundary-safe
//!   [`crate::secrets::RedactionStream`] (`secretspec 0.22.0`). Zero plaintext
//!   secrets enter L4-OS or user-space by default; authenticated HTTP egress
//!   injects headers strictly on the Host and scrubs all response headers,
//!   response bodies, stdout/stderr chunks, and MIME display payloads.
//! - **Dynamic Wasm64 Bundle Admission (`parru:bundles/loader@0.3.0`)**:
//!   strict SHA-256 content-addressed [`BundleRegistry`] enforcing canonical
//!   non-symlinked artifact paths, exact digest pinning, TOCTOU on-disk
//!   re-verification at load time, **memory64-only** inspection via
//!   `wasmparser`, and fail-closed rejection of Preview 1/2 or POSIX WASI
//!   imports.
//! - **Warm Session Lifecycle (`parru:repl/session@0.3.0`)**: high-level
//!   [`HostKernel`] coordinating [`crate::warm_session::WarmSessionRegistry`]
//!   turn leases, non-destructive cooperative/epoch cancellation, channel
//!   rebinding, and warm reset semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as StdError;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use parru_l4os::{
    AccessMode as L4AccessMode, BundleMapping, BundleSymbol, CancelDisposition, CapHandle,
    CellExecutionOutcome, CompartmentId, CompletionResult, DisplayItem, EgressHeader,
    EgressHttpMethod, EgressRequest, EgressResponse, EvalRequest, EvalResponse, FsConflictSummary,
    FsEntry, FsPatchReceipt, FsSpliceOp, FsStat, HostBackend, HostBundleId, HostChannelId,
    HostSecretId, HostStreamId, InspectDetail, InspectResult, IpcError, IpcErrorCode, L4Kernel,
    L4KernelConfig, NodeKind as L4NodeKind, OutputKind, ReplExecutor, ResetOptions,
    SecretHeaderFormat, SecretInfo, SessionError, SessionErrorCode, SessionTelemetry,
    WASM64_PAGE_BYTES, validate_sha256_hex,
};
use parru_os::patchfs::{
    ByteSplice, ChangeId, ChangeMetadata, ChannelId, ChannelInfo, DuckDbPatchGraph,
    NodeKind as PatchNodeKind, NodeStat, PatchError, PatchErrorCode, PatchFsEngine, PatchFsPathAcl,
    PatchGraphStore, RestoreSnapshotReport, SnapshotInfo, UnapplyOutcome, decode_byte_path,
    encode_byte_path, parent_byte_path, rebase_byte_path,
};
use parru_os::{AccessMode as OsAccessMode, BytePath, CancellationToken};
use sha2::{Digest, Sha256};
use wasmtime::wasmparser::{
    ComponentTypeRef, CompositeInnerType, Encoding, OperatorsReader, Parser, Payload, TypeRef,
    ValType,
};

use crate::cpython_guest::{
    HostFunctionHandler, HostFunctionRegistry, MAX_HOST_FUNCTION_REQUEST_BYTES,
    MAX_HOST_FUNCTION_RESPONSE_BYTES, SessionPermissionsLimits, SessionPermissionsSummary,
    apply_env_toml_to_http_broker, restore_snapshot_by_id_on_engine,
    restore_snapshot_uuid_on_engine,
};
use crate::secrets::{
    InjectedHeader, RedactionStream, Redactor, SecretError, SecretHandle, SecretValue, SecretVault,
};
use crate::warm_session::{
    ChannelBinding, SessionConfig, SessionId, SessionSnapshot, TurnLease, TurnOutcome,
    WarmSessionError, WarmSessionRegistry,
};
use crate::{RunFailureKind, RunLimits};

const MAX_BUNDLE_NAME_LEN: usize = 64;
const MAX_BUNDLE_VERSION_LEN: usize = 64;
const DEFAULT_BUNDLE_BASE_VA: u64 = 0x1000_0000; // 256 MiB base inside Wasm64 address space
const DEFAULT_BUNDLE_TABLE_BASE: u64 = 1024;
const DEFAULT_BUNDLE_TABLE_STRIDE: u64 = 256;
const MAX_TRUNCATE_ZERO_EXTEND_BYTES: u64 = 16 * 1024 * 1024;

/// Strictly enforces the Single-Import Isolation Invariant for user-space
/// dynamic Wasm64 component bundles: ONLY `parru:l4/os@0.3.0` is allowed
/// (zero raw Host interfaces and zero direct WASI authority).
const L4_OS_INTERFACE: &str = "parru:l4/os@0.3.0";

/// Privileged Host / L4 / WASI interface prefixes that a dynamic Wasm64 bundle
/// component must NEVER export (prevents interface spoofing).
const FORBIDDEN_BUNDLE_EXPORT_PREFIXES: &[&str] = &[
    "wasi:",
    "wasi_snapshot_preview1",
    "wasi_unstable",
    "parru:l4/",
    "parru:patchfs/",
    "parru:secrets/",
    "parru:bundles/",
    "parru:runtime/",
    "parru:host/",
    "parru:net/",
    "parru:ffi/",
    "parru:repl/",
];

/// Relocatable Wasm64 PIC dynamic-linking import namespaces permitted on core modules.
const ALLOWED_CORE_PIC_MODULES: &[&str] = &["env", "GOT.mem", "GOT.func", L4_OS_INTERFACE];

// =============================================================================
// 1. Dynamic Wasm64 Bundle Admission Registry (`parru:bundles/loader@0.3.0`)
// =============================================================================

/// Relocatable Wasm64 ABI family matching `parru:bundles/loader.abi-kind`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleAbiKind {
    Wasm64PicC,
    Wasm64PicRust,
    Wasm64PythonExtension,
}

/// Immutable manifest descriptor aligned with `parru:bundles/loader.bundle-descriptor`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleManifest {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub abi: BundleAbiKind,
    pub min_linear_memory_bytes: u64,
    pub dependencies: Vec<String>,
    pub init_symbol: Option<String>,
    pub exports_python_module: Option<String>,
    pub symbols: Vec<BundleSymbol>,
    /// Optional manifest-declared ISA extension opt-ins. Only `"simd128"` is
    /// recognized; it activates only when the host policy also sets
    /// `allow_scientific_v128 = true`.
    pub isa_extensions: BTreeSet<String>,
}

const ALLOWED_MANIFEST_ISA_EXTENSIONS: &[&str] = &["simd128"];

impl BundleManifest {
    pub fn validate(&self) -> Result<(), BundleAdmissionError> {
        validate_bundle_ident(&self.name)?;
        if self.version.is_empty()
            || self.version.len() > MAX_BUNDLE_VERSION_LEN
            || !self.version.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(BundleAdmissionError::InvalidManifest(
                "bundle version must be 1..=64 printable ASCII characters".to_owned(),
            ));
        }
        if validate_sha256_hex(&self.sha256).is_err() {
            return Err(BundleAdmissionError::InvalidManifest(
                "bundle sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        if self.min_linear_memory_bytes == 0 {
            return Err(BundleAdmissionError::InvalidManifest(
                "min_linear_memory_bytes must be non-zero".to_owned(),
            ));
        }
        for dep in &self.dependencies {
            validate_bundle_ident(dep)?;
            if dep == &self.name {
                return Err(BundleAdmissionError::InvalidManifest(format!(
                    "bundle {:?} cannot depend on itself",
                    self.name
                )));
            }
        }
        for ext in &self.isa_extensions {
            if !ALLOWED_MANIFEST_ISA_EXTENSIONS.contains(&ext.as_str()) {
                return Err(BundleAdmissionError::ForbiddenIsaExtension {
                    detail: format!("manifest declares forbidden or unknown ISA extension {ext:?}"),
                });
            }
        }
        Ok(())
    }
}

/// Fail-closed dynamic Wasm64 bundle admission errors matching
/// `parru:bundles/loader.bundle-error-code`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BundleAdmissionError {
    NotFound {
        name: String,
    },
    NotAllowlisted {
        name: String,
    },
    DigestMismatch {
        name: String,
        expected: String,
        actual: String,
    },
    InvalidManifest(String),
    SymlinkForbidden(String),
    Memory32Forbidden {
        detail: String,
    },
    ForbiddenIsaExtension {
        detail: String,
    },
    PosixImportForbidden {
        import: String,
    },
    InvalidWasmBinary(String),
    DependencyMissing {
        bundle: String,
        dependency: String,
    },
    OutOfMemory(String),
    AlreadyLoaded {
        name: String,
    },
    Io(String),
}

impl fmt::Display for BundleAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { name } => write!(formatter, "bundle {name:?} not found"),
            Self::NotAllowlisted { name } => {
                write!(formatter, "bundle {name:?} is not allowlisted")
            }
            Self::DigestMismatch {
                name,
                expected,
                actual,
            } => write!(
                formatter,
                "bundle {name:?} SHA-256 mismatch (expected {expected}, got {actual})"
            ),
            Self::InvalidManifest(msg) => write!(formatter, "invalid bundle manifest: {msg}"),
            Self::SymlinkForbidden(msg) => write!(formatter, "symlink forbidden: {msg}"),
            Self::Memory32Forbidden { detail } => {
                write!(formatter, "memory32 forbidden in Wasm64 bundle: {detail}")
            }
            Self::ForbiddenIsaExtension { detail } => {
                write!(
                    formatter,
                    "forbidden Wasm ISA extension in bundle: {detail}"
                )
            }
            Self::PosixImportForbidden { import } => {
                write!(
                    formatter,
                    "forbidden POSIX/WASI import `{import}` in bundle"
                )
            }
            Self::InvalidWasmBinary(msg) => {
                write!(formatter, "invalid WebAssembly bundle binary: {msg}")
            }
            Self::DependencyMissing { bundle, dependency } => write!(
                formatter,
                "bundle {bundle:?} requires unadmitted dependency {dependency:?}"
            ),
            Self::OutOfMemory(msg) => write!(formatter, "bundle mapping out of memory: {msg}"),
            Self::AlreadyLoaded { name } => write!(formatter, "bundle {name:?} is already loaded"),
            Self::Io(msg) => write!(formatter, "bundle I/O error: {msg}"),
        }
    }
}

impl StdError for BundleAdmissionError {}

impl From<BundleAdmissionError> for IpcError {
    fn from(error: BundleAdmissionError) -> Self {
        let code = match &error {
            BundleAdmissionError::NotFound { .. } => IpcErrorCode::NotFound,
            BundleAdmissionError::NotAllowlisted { .. }
            | BundleAdmissionError::DigestMismatch { .. }
            | BundleAdmissionError::SymlinkForbidden(_)
            | BundleAdmissionError::Memory32Forbidden { .. }
            | BundleAdmissionError::ForbiddenIsaExtension { .. }
            | BundleAdmissionError::PosixImportForbidden { .. }
            | BundleAdmissionError::DependencyMissing { .. } => IpcErrorCode::PolicyDenied,
            BundleAdmissionError::InvalidManifest(_)
            | BundleAdmissionError::InvalidWasmBinary(_) => IpcErrorCode::InvalidInput,
            BundleAdmissionError::OutOfMemory(_) => IpcErrorCode::OutOfMemory,
            BundleAdmissionError::AlreadyLoaded { .. } => IpcErrorCode::AlreadyExists,
            BundleAdmissionError::Io(_) => IpcErrorCode::Internal,
        };
        IpcError::new(code, error.to_string())
    }
}

fn validate_bundle_ident(name: &str) -> Result<(), BundleAdmissionError> {
    if name.is_empty()
        || name.len() > MAX_BUNDLE_NAME_LEN
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(BundleAdmissionError::InvalidManifest(format!(
            "invalid bundle identifier {name:?}"
        )));
    }
    Ok(())
}

/// Compute lowercase 64-character hex SHA-256 over `bytes` using `sha2::Sha256`.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn format_external_name(name: &str, suffix: Option<&str>) -> String {
    match suffix {
        Some(s) if s.starts_with('@') => format!("{name}{s}"),
        Some(s) => format!("{name}@{s}"),
        None => name.to_owned(),
    }
}

/// Strict fail-closed WebAssembly binary admission verifier for dynamic Wasm64
/// bundles (`parru:bundles/loader@0.3.0`) with fixed-width `v128` forbidden.
pub fn validate_wasm64_bundle_bytes(bytes: &[u8]) -> Result<usize, BundleAdmissionError> {
    validate_wasm64_bundle_bytes_with_isa(bytes, false)
}

/// Read an unsigned LEB128 SIMD sub-opcode starting immediately after a `0xFD`
/// prefix byte in `bytes`.
fn read_uleb_u32(bytes: &[u8], start: usize) -> Result<u32, BundleAdmissionError> {
    let mut result: u32 = 0;
    let mut shift: u32 = 0;
    for i in 0..5 {
        let &byte = bytes.get(start + i).ok_or_else(|| {
            BundleAdmissionError::InvalidWasmBinary("truncated SIMD sub-opcode".to_owned())
        })?;
        result |= u32::from(byte & 0x7f).checked_shl(shift).ok_or_else(|| {
            BundleAdmissionError::InvalidWasmBinary("SIMD sub-opcode overflow".to_owned())
        })?;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(BundleAdmissionError::InvalidWasmBinary(
        "SIMD sub-opcode exceeds 5-byte LEB128".to_owned(),
    ))
}

fn check_val_type_isa(val_ty: ValType, allow_v128: bool) -> Result<(), BundleAdmissionError> {
    match val_ty {
        ValType::V128 if !allow_v128 => Err(BundleAdmissionError::ForbiddenIsaExtension {
            detail: "fixed-width v128 value type requires host allow_scientific_v128=true AND manifest isa_extensions=[\"simd128\"]".to_owned(),
        }),
        ValType::Ref(ref_ty) => {
            if !matches!(
                ref_ty.heap_type(),
                wasmtime::wasmparser::HeapType::Abstract {
                    shared: false,
                    ty: wasmtime::wasmparser::AbstractHeapType::Func
                        | wasmtime::wasmparser::AbstractHeapType::Extern
                        | wasmtime::wasmparser::AbstractHeapType::NoFunc
                        | wasmtime::wasmparser::AbstractHeapType::NoExtern,
                }
            ) {
                Err(BundleAdmissionError::ForbiddenIsaExtension {
                    detail: format!("WasmGC/typed reference type {ref_ty:?} is unconditionally forbidden"),
                })
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

fn scan_operators_isa(
    bytes: &[u8],
    mut ops: OperatorsReader<'_>,
    allow_v128: bool,
) -> Result<(), BundleAdmissionError> {
    while !ops.eof() {
        let (_op, offset_u64) = ops
            .read_with_offset()
            .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
        let offset = usize::try_from(offset_u64).map_err(|_| {
            BundleAdmissionError::InvalidWasmBinary("operator offset exceeds usize".to_owned())
        })?;
        let &prefix = bytes.get(offset).ok_or_else(|| {
            BundleAdmissionError::InvalidWasmBinary("operator offset out of bounds".to_owned())
        })?;
        match prefix {
            0xFB => {
                return Err(BundleAdmissionError::ForbiddenIsaExtension {
                    detail: "WasmGC opcode prefix 0xFB is unconditionally forbidden".to_owned(),
                });
            }
            0xFD => {
                let sub = read_uleb_u32(bytes, offset + 1)?;
                if sub >= 0x100 {
                    return Err(BundleAdmissionError::ForbiddenIsaExtension {
                        detail: format!(
                            "relaxed-simd opcode 0xFD 0x{sub:x} is unconditionally forbidden"
                        ),
                    });
                }
                if !allow_v128 {
                    return Err(BundleAdmissionError::ForbiddenIsaExtension {
                        detail: format!(
                            "fixed-width v128 opcode 0xFD 0x{sub:x} requires host allow_scientific_v128=true AND manifest isa_extensions=[\"simd128\"]"
                        ),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Strict fail-closed WebAssembly binary admission verifier for dynamic Wasm64
/// bundles (`parru:bundles/loader@0.3.0`):
///
/// - Rejects malformed or empty binaries.
/// - Requires at least one core linear memory and rejects ANY `memory32`
///   (defined or imported) at any nesting depth.
/// - Unconditionally rejects WasmGC (`struct`/`array`, typed GC refs, `0xFB`)
///   and `relaxed-simd` (`0xFD >= 0x100`).
/// - Rejects fixed-width `v128` (`0xFD < 0x100`, `ValType::V128`) unless
///   `allow_v128` is true (caller MUST verify BOTH host policy flag AND
///   manifest tag).
/// - Rejects Preview 1/2 imports, POSIX WASI imports (`wasi:filesystem/*`,
///   `wasi:cli/*`, `wasi:sockets/*`, `wasi:io/*`, `wasi:http/*`), and any
///   unallowlisted core or component import namespace.
pub fn validate_wasm64_bundle_bytes_with_isa(
    bytes: &[u8],
    allow_v128: bool,
) -> Result<usize, BundleAdmissionError> {
    if bytes.is_empty() {
        return Err(BundleAdmissionError::InvalidWasmBinary(
            "bundle image is empty".to_owned(),
        ));
    }

    let mut saw_version = false;
    let mut core_memories = 0usize;
    let mut encoding_stack: Vec<Encoding> = Vec::new();

    for payload in Parser::new(0).parse_all(bytes) {
        let payload =
            payload.map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
        match payload {
            Payload::Version { encoding, .. } => {
                if !saw_version {
                    saw_version = true;
                    if !matches!(encoding, Encoding::Module | Encoding::Component) {
                        return Err(BundleAdmissionError::InvalidWasmBinary(
                            "unsupported WebAssembly encoding".to_owned(),
                        ));
                    }
                }
                encoding_stack.push(encoding);
            }
            Payload::End(_) => {
                encoding_stack.pop();
            }
            Payload::TypeSection(section) => {
                for rec_group in section {
                    let rec_group = rec_group
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    for sub_type in rec_group.types() {
                        match &sub_type.composite_type.inner {
                            CompositeInnerType::Struct(_) | CompositeInnerType::Array(_) => {
                                return Err(BundleAdmissionError::ForbiddenIsaExtension {
                                    detail: "WasmGC struct/array type is unconditionally forbidden"
                                        .to_owned(),
                                });
                            }
                            CompositeInnerType::Func(func_ty) => {
                                for &ty in func_ty.params().iter().chain(func_ty.results().iter()) {
                                    check_val_type_isa(ty, allow_v128)?;
                                }
                            }
                            CompositeInnerType::Cont(_) => {
                                return Err(BundleAdmissionError::ForbiddenIsaExtension {
                                    detail: "Wasm continuation type is forbidden in bundles"
                                        .to_owned(),
                                });
                            }
                        }
                    }
                }
            }
            Payload::TagSection(_) => {
                return Err(BundleAdmissionError::ForbiddenIsaExtension {
                    detail: "Wasm exceptions tag section is unconditionally forbidden".to_owned(),
                });
            }
            Payload::TableSection(section) => {
                for table in section {
                    let table = table
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    check_val_type_isa(ValType::Ref(table.ty.element_type), allow_v128)?;
                    if let wasmtime::wasmparser::TableInit::Expr(expr) = table.init {
                        scan_operators_isa(bytes, expr.get_operators_reader(), allow_v128)?;
                    }
                }
            }
            Payload::ElementSection(section) => {
                for element in section {
                    let element = element
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    if let wasmtime::wasmparser::ElementKind::Active { offset_expr, .. } =
                        element.kind
                    {
                        scan_operators_isa(bytes, offset_expr.get_operators_reader(), allow_v128)?;
                    }
                    if let wasmtime::wasmparser::ElementItems::Expressions(ref_ty, reader) =
                        element.items
                    {
                        check_val_type_isa(ValType::Ref(ref_ty), allow_v128)?;
                        for expr in reader {
                            let expr = expr.map_err(|err| {
                                BundleAdmissionError::InvalidWasmBinary(err.to_string())
                            })?;
                            scan_operators_isa(bytes, expr.get_operators_reader(), allow_v128)?;
                        }
                    }
                }
            }
            Payload::DataSection(section) => {
                for data in section {
                    let data = data
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    if let wasmtime::wasmparser::DataKind::Active { offset_expr, .. } = data.kind {
                        scan_operators_isa(bytes, offset_expr.get_operators_reader(), allow_v128)?;
                    }
                }
            }
            Payload::GlobalSection(section) => {
                for global in section {
                    let global = global
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    check_val_type_isa(global.ty.content_type, allow_v128)?;
                    scan_operators_isa(bytes, global.init_expr.get_operators_reader(), allow_v128)?;
                }
            }
            Payload::CodeSectionEntry(body) => {
                let locals = body
                    .get_locals_reader()
                    .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                for entry in locals {
                    let (_count, ty) = entry
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    check_val_type_isa(ty, allow_v128)?;
                }
                let ops = body
                    .get_operators_reader()
                    .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                scan_operators_isa(bytes, ops, allow_v128)?;
            }
            Payload::MemorySection(section) => {
                for memory in section {
                    let memory = memory
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    core_memories = core_memories.saturating_add(1);
                    if !memory.memory64 {
                        return Err(BundleAdmissionError::Memory32Forbidden {
                            detail: "defined core linear memory uses 32-bit addressing".to_owned(),
                        });
                    }
                }
            }
            Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    if !ALLOWED_CORE_PIC_MODULES.contains(&import.module) {
                        return Err(BundleAdmissionError::PosixImportForbidden {
                            import: format!("{}::{}", import.module, import.name),
                        });
                    }
                    match import.ty {
                        TypeRef::Memory(memory) => {
                            core_memories = core_memories.saturating_add(1);
                            if !memory.memory64 {
                                return Err(BundleAdmissionError::Memory32Forbidden {
                                    detail: format!(
                                        "imported core linear memory `{}::{}` uses 32-bit addressing",
                                        import.module, import.name
                                    ),
                                });
                            }
                        }
                        TypeRef::Tag(_) => {
                            return Err(BundleAdmissionError::ForbiddenIsaExtension {
                                detail: format!(
                                    "imported Wasm exception tag `{}::{}` is unconditionally forbidden",
                                    import.module, import.name
                                ),
                            });
                        }
                        TypeRef::Global(global) => {
                            check_val_type_isa(global.content_type, allow_v128)?;
                        }
                        TypeRef::Table(table) => {
                            check_val_type_isa(ValType::Ref(table.element_type), allow_v128)?;
                        }
                        TypeRef::Func(_) | TypeRef::FuncExact(_) => {}
                    }
                }
            }
            Payload::ComponentImportSection(section) => {
                // Depth 0 = root component external imports; depth > 0 = nested
                // subcomponents (e.g., internal `wit-component` export shims).
                let component_depth = encoding_stack
                    .iter()
                    .filter(|&&enc| enc == Encoding::Component)
                    .count()
                    .saturating_sub(1);
                for import in section {
                    let import = import
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    let semantic = import.name.implements.unwrap_or(import.name.name);
                    let full = format_external_name(semantic, import.name.version_suffix);
                    if component_depth == 0 || full.contains(':') {
                        if !matches!(import.ty, ComponentTypeRef::Instance(_))
                            || full != L4_OS_INTERFACE
                        {
                            return Err(BundleAdmissionError::PosixImportForbidden {
                                import: full,
                            });
                        }
                    } else if !matches!(
                        import.ty,
                        ComponentTypeRef::Func(_)
                            | ComponentTypeRef::Type(_)
                            | ComponentTypeRef::Module(_)
                    ) || FORBIDDEN_BUNDLE_EXPORT_PREFIXES
                        .iter()
                        .any(|prefix| full.starts_with(prefix))
                    {
                        return Err(BundleAdmissionError::PosixImportForbidden { import: full });
                    }
                }
            }
            Payload::ComponentExportSection(section) => {
                for export in section {
                    let export = export
                        .map_err(|err| BundleAdmissionError::InvalidWasmBinary(err.to_string()))?;
                    let semantic = export.name.implements.unwrap_or(export.name.name);
                    let full = format_external_name(semantic, export.name.version_suffix);
                    if FORBIDDEN_BUNDLE_EXPORT_PREFIXES
                        .iter()
                        .any(|prefix| full.starts_with(prefix))
                    {
                        return Err(BundleAdmissionError::PosixImportForbidden {
                            import: format!("export:{full}"),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    if !saw_version {
        return Err(BundleAdmissionError::InvalidWasmBinary(
            "missing WebAssembly magic header".to_owned(),
        ));
    }
    if core_memories == 0 {
        return Err(BundleAdmissionError::Memory32Forbidden {
            detail: "bundle declares or imports zero Wasm64 linear memories".to_owned(),
        });
    }
    Ok(core_memories)
}

/// Read an on-disk bundle artifact under canonical `root_dir` while strictly
/// rejecting symlinks at EVERY path segment, path traversal (`..`), and
/// non-regular files.
fn read_canonical_non_symlink_bundle(
    root_dir: &Path,
    relative_path: &Path,
) -> Result<(PathBuf, Vec<u8>), BundleAdmissionError> {
    if !root_dir.is_absolute() {
        return Err(BundleAdmissionError::SymlinkForbidden(
            "bundle root directory must be absolute".to_owned(),
        ));
    }
    let canonical_root = fs::canonicalize(root_dir)
        .map_err(|err| BundleAdmissionError::Io(format!("canonicalize bundle root: {err}")))?;
    if canonical_root != root_dir {
        return Err(BundleAdmissionError::SymlinkForbidden(
            "bundle root directory must already be canonical with no symlinks".to_owned(),
        ));
    }

    let mut cursor = canonical_root.clone();
    let mut saw_component = false;
    for component in relative_path.components() {
        match component {
            Component::Normal(segment) => {
                saw_component = true;
                cursor.push(segment);
                let meta = fs::symlink_metadata(&cursor).map_err(|err| {
                    BundleAdmissionError::Io(format!(
                        "inspect bundle path {}: {err}",
                        cursor.display()
                    ))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(BundleAdmissionError::SymlinkForbidden(format!(
                        "bundle path component {} is a symlink",
                        cursor.display()
                    )));
                }
            }
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return Err(BundleAdmissionError::InvalidManifest(
                    "bundle relative path must contain only normal path components".to_owned(),
                ));
            }
        }
    }
    if !saw_component {
        return Err(BundleAdmissionError::InvalidManifest(
            "bundle relative path must not be empty".to_owned(),
        ));
    }

    let final_meta = fs::symlink_metadata(&cursor).map_err(|err| {
        BundleAdmissionError::Io(format!("stat bundle artifact {}: {err}", cursor.display()))
    })?;
    if final_meta.file_type().is_symlink() || !final_meta.is_file() {
        return Err(BundleAdmissionError::SymlinkForbidden(format!(
            "bundle artifact {} must be a regular non-symlink file",
            cursor.display()
        )));
    }
    let canonical_artifact = fs::canonicalize(&cursor).map_err(|err| {
        BundleAdmissionError::Io(format!(
            "canonicalize bundle artifact {}: {err}",
            cursor.display()
        ))
    })?;
    if canonical_artifact != cursor || !canonical_artifact.starts_with(&canonical_root) {
        return Err(BundleAdmissionError::SymlinkForbidden(format!(
            "bundle artifact {} escapes canonical root or contains a symlink",
            cursor.display()
        )));
    }
    let bytes = fs::read(&canonical_artifact).map_err(|err| {
        BundleAdmissionError::Io(format!(
            "read bundle artifact {}: {err}",
            canonical_artifact.display()
        ))
    })?;
    Ok((canonical_artifact, bytes))
}

#[derive(Clone)]
enum BundleStorage {
    InMemory(Arc<[u8]>),
    CanonicalFile {
        root_dir: PathBuf,
        relative_path: PathBuf,
        cached_bytes: Arc<[u8]>,
    },
}

#[derive(Clone)]
struct RegisteredBundle {
    manifest: BundleManifest,
    storage: BundleStorage,
}

#[derive(Clone)]
struct MappedHostBundle {
    name: String,
    mapping: BundleMapping,
    image: Arc<[u8]>,
}

/// Strict SHA-256 content-addressed registry for dynamic Wasm64 library bundles
/// matching `wit/runtime/deps/parru-bundles.wit`.
#[derive(Clone)]
pub struct BundleRegistry {
    bundles: BTreeMap<String, RegisteredBundle>,
    allowlist: BTreeSet<String>,
    linear_memory_ceiling: u64,
    next_va_offset: u64,
    next_table_base: u64,
    mapped_bytes_total: u64,
    allow_scientific_v128: bool,
}

impl fmt::Debug for BundleRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BundleRegistry")
            .field("registered", &self.bundles.keys().collect::<Vec<_>>())
            .field("allowlisted", &self.allowlist)
            .field("linear_memory_ceiling", &self.linear_memory_ceiling)
            .field("mapped_bytes_total", &self.mapped_bytes_total)
            .field("allow_scientific_v128", &self.allow_scientific_v128)
            .finish()
    }
}

impl BundleRegistry {
    /// Create a new fail-closed bundle registry with a hard linear-memory
    /// ceiling for dynamically mapped Wasm64 bundles.
    pub fn new(linear_memory_ceiling: u64) -> Result<Self, BundleAdmissionError> {
        if linear_memory_ceiling < WASM64_PAGE_BYTES {
            return Err(BundleAdmissionError::InvalidManifest(
                "bundle registry linear_memory_ceiling must be at least 64 KiB".to_owned(),
            ));
        }
        Ok(Self {
            bundles: BTreeMap::new(),
            allowlist: BTreeSet::new(),
            linear_memory_ceiling,
            next_va_offset: DEFAULT_BUNDLE_BASE_VA,
            next_table_base: DEFAULT_BUNDLE_TABLE_BASE,
            mapped_bytes_total: 0,
            allow_scientific_v128: false,
        })
    }

    /// Builder flag enabling dual-gated portable `v128` SIMD for scientific
    /// bundles that also declare `isa_extensions: ["simd128"]` in their manifest.
    pub fn with_allow_scientific_v128(mut self, allow: bool) -> Self {
        self.allow_scientific_v128 = allow;
        self
    }

    /// Set the per-session host policy flag for dual-gated portable `v128` SIMD.
    pub fn set_allow_scientific_v128(&mut self, allow: bool) {
        self.allow_scientific_v128 = allow;
    }

    pub fn allow_scientific_v128(&self) -> bool {
        self.allow_scientific_v128
    }

    fn effective_allow_v128(&self, manifest: &BundleManifest) -> bool {
        self.allow_scientific_v128 && manifest.isa_extensions.contains("simd128")
    }

    /// Admit an in-memory Wasm64 bundle after verifying its manifest, exact
    /// SHA-256 digest, memory64-only invariant, ISA dual-gate, and non-POSIX
    /// import policy.
    ///
    /// When `allowlist` is true, the bundle is also added to the session
    /// allowlist; when false, the bundle stays registered but unadmitted until
    /// explicitly allowlisted via [`Self::allowlist_bundle`].
    pub fn register_bundle_bytes(
        &mut self,
        manifest: BundleManifest,
        bytes: impl Into<Vec<u8>>,
        allowlist: bool,
    ) -> Result<(), BundleAdmissionError> {
        manifest.validate()?;
        let bytes = bytes.into();
        let actual_sha = sha256_hex_bytes(&bytes);
        if actual_sha != manifest.sha256 {
            return Err(BundleAdmissionError::DigestMismatch {
                name: manifest.name,
                expected: manifest.sha256,
                actual: actual_sha,
            });
        }
        let _ =
            validate_wasm64_bundle_bytes_with_isa(&bytes, self.effective_allow_v128(&manifest))?;
        let name = manifest.name.clone();
        self.bundles.insert(
            name.clone(),
            RegisteredBundle {
                manifest,
                storage: BundleStorage::InMemory(bytes.into()),
            },
        );
        if allowlist {
            self.allowlist.insert(name);
        }
        Ok(())
    }

    /// Admit an on-disk Wasm64 bundle under canonical `root_dir`, rejecting any
    /// symlink component, path traversal, SHA-256 mismatch, memory32 module,
    /// forbidden ISA extension, or POSIX import fail-closed.
    pub fn register_bundle_file(
        &mut self,
        manifest: BundleManifest,
        root_dir: impl AsRef<Path>,
        relative_path: impl AsRef<Path>,
        allowlist: bool,
    ) -> Result<(), BundleAdmissionError> {
        manifest.validate()?;
        let root_dir = root_dir.as_ref();
        let relative_path = relative_path.as_ref();
        let (_canonical, bytes) = read_canonical_non_symlink_bundle(root_dir, relative_path)?;
        let actual_sha = sha256_hex_bytes(&bytes);
        if actual_sha != manifest.sha256 {
            return Err(BundleAdmissionError::DigestMismatch {
                name: manifest.name,
                expected: manifest.sha256,
                actual: actual_sha,
            });
        }
        let _ =
            validate_wasm64_bundle_bytes_with_isa(&bytes, self.effective_allow_v128(&manifest))?;
        let name = manifest.name.clone();
        self.bundles.insert(
            name.clone(),
            RegisteredBundle {
                manifest,
                storage: BundleStorage::CanonicalFile {
                    root_dir: root_dir.to_path_buf(),
                    relative_path: relative_path.to_path_buf(),
                    cached_bytes: bytes.into(),
                },
            },
        );
        if allowlist {
            self.allowlist.insert(name);
        }
        Ok(())
    }

    /// Explicitly allowlist an already-registered bundle.
    pub fn allowlist_bundle(&mut self, name: &str) -> Result<(), BundleAdmissionError> {
        if !self.bundles.contains_key(name) {
            return Err(BundleAdmissionError::NotFound {
                name: name.to_owned(),
            });
        }
        self.allowlist.insert(name.to_owned());
        Ok(())
    }

    /// Return pinned `(bundle_name -> sha256)` entries for all allowlisted bundles.
    pub fn allowlisted_digests(&self) -> BTreeMap<String, String> {
        self.allowlist
            .iter()
            .filter_map(|name| {
                self.bundles
                    .get(name)
                    .map(|entry| (name.clone(), entry.manifest.sha256.clone()))
            })
            .collect()
    }

    /// List logical names of all allowlisted bundles matching `parru:bundles/loader.list-admitted`.
    pub fn list_allowlisted(&self) -> Vec<String> {
        self.allowlist
            .iter()
            .filter(|name| self.bundles.contains_key(*name))
            .cloned()
            .collect()
    }

    /// Inspect manifest descriptor for a registered bundle (`parru:bundles/loader.describe`).
    pub fn describe(&self, name: &str) -> Result<&BundleManifest, BundleAdmissionError> {
        self.bundles
            .get(name)
            .map(|entry| &entry.manifest)
            .ok_or_else(|| BundleAdmissionError::NotFound {
                name: name.to_owned(),
            })
    }

    /// Verify allowlist, pinned SHA-256, dependencies, on-disk TOCTOU integrity,
    /// memory64-only invariant, ISA dual-gate, and allocate a non-overlapping
    /// Wasm64 mapping.
    fn admit_and_map(
        &mut self,
        name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(BundleMapping, Arc<[u8]>), BundleAdmissionError> {
        validate_bundle_ident(name)?;
        let Some(entry) = self.bundles.get(name) else {
            return Err(BundleAdmissionError::NotFound {
                name: name.to_owned(),
            });
        };
        if !self.allowlist.contains(name) {
            return Err(BundleAdmissionError::NotAllowlisted {
                name: name.to_owned(),
            });
        }
        if let Some(expected) = expected_sha256 {
            if validate_sha256_hex(expected).is_err() {
                return Err(BundleAdmissionError::InvalidManifest(
                    "expected_sha256 must be 64 lowercase hexadecimal characters".to_owned(),
                ));
            }
            if expected != entry.manifest.sha256 {
                return Err(BundleAdmissionError::DigestMismatch {
                    name: name.to_owned(),
                    expected: expected.to_owned(),
                    actual: entry.manifest.sha256.clone(),
                });
            }
        }
        // Verify full transitive dependency closure: every transitive dependency
        // must be registered + allowlisted and the dependency graph must be acyclic.
        let mut visiting: BTreeSet<String> = BTreeSet::new();
        let mut verified_deps: BTreeSet<String> = BTreeSet::new();
        self.verify_dependency_closure(name, &mut visiting, &mut verified_deps)?;

        let entry = self
            .bundles
            .get(name)
            .ok_or_else(|| BundleAdmissionError::NotFound {
                name: name.to_owned(),
            })?;
        let allow_v128 = self.effective_allow_v128(&entry.manifest);

        // Re-verify artifact bytes at load time (eliminates TOCTOU file tampering/symlink swap).
        let verified_bytes: Arc<[u8]> = match &entry.storage {
            BundleStorage::InMemory(bytes) => {
                let actual = sha256_hex_bytes(bytes);
                if actual != entry.manifest.sha256 {
                    return Err(BundleAdmissionError::DigestMismatch {
                        name: name.to_owned(),
                        expected: entry.manifest.sha256.clone(),
                        actual,
                    });
                }
                let _ = validate_wasm64_bundle_bytes_with_isa(bytes, allow_v128)?;
                Arc::clone(bytes)
            }
            BundleStorage::CanonicalFile {
                root_dir,
                relative_path,
                cached_bytes,
            } => {
                let (_canonical, disk_bytes) =
                    read_canonical_non_symlink_bundle(root_dir, relative_path)?;
                let actual = sha256_hex_bytes(&disk_bytes);
                if actual != entry.manifest.sha256 {
                    return Err(BundleAdmissionError::DigestMismatch {
                        name: name.to_owned(),
                        expected: entry.manifest.sha256.clone(),
                        actual,
                    });
                }
                let _ = validate_wasm64_bundle_bytes_with_isa(&disk_bytes, allow_v128)?;
                if disk_bytes.as_slice() == cached_bytes.as_ref() {
                    Arc::clone(cached_bytes)
                } else {
                    disk_bytes.into()
                }
            }
        };

        let mapped_bytes = align_up_page(
            entry
                .manifest
                .min_linear_memory_bytes
                .max(verified_bytes.len() as u64),
        )
        .ok_or_else(|| BundleAdmissionError::OutOfMemory("mapped_bytes overflow".to_owned()))?;

        let new_total = self
            .mapped_bytes_total
            .checked_add(mapped_bytes)
            .ok_or_else(|| BundleAdmissionError::OutOfMemory("mapped total overflow".to_owned()))?;
        if new_total > self.linear_memory_ceiling {
            return Err(BundleAdmissionError::OutOfMemory(format!(
                "mapping bundle {name:?} ({mapped_bytes} bytes) exceeds ceiling {}",
                self.linear_memory_ceiling
            )));
        }

        let base_memory_offset = self.next_va_offset;
        self.next_va_offset = base_memory_offset
            .checked_add(mapped_bytes)
            .ok_or_else(|| BundleAdmissionError::OutOfMemory("VA offset overflow".to_owned()))?;

        let table_base = self.next_table_base;
        let table_slots = (entry.manifest.symbols.len() as u64).max(DEFAULT_BUNDLE_TABLE_STRIDE);
        self.next_table_base = table_base.saturating_add(table_slots);
        self.mapped_bytes_total = new_total;

        let symbols = entry
            .manifest
            .symbols
            .iter()
            .enumerate()
            .map(|(offset, sym)| BundleSymbol {
                name: sym.name.clone(),
                table_index: table_base.saturating_add(offset as u64),
                signature_hash: sym.signature_hash,
            })
            .collect();

        let mapping = BundleMapping {
            name: entry.manifest.name.clone(),
            version: entry.manifest.version.clone(),
            sha256: entry.manifest.sha256.clone(),
            base_memory_offset,
            mapped_bytes,
            table_base,
            init_symbol: entry.manifest.init_symbol.clone(),
            exports_python_module: entry.manifest.exports_python_module.clone(),
            symbols,
        };
        Ok((mapping, verified_bytes))
    }

    fn release_mapped_bytes(&mut self, mapped_bytes: u64) {
        self.mapped_bytes_total = self.mapped_bytes_total.saturating_sub(mapped_bytes);
    }

    fn verify_dependency_closure(
        &self,
        bundle_name: &str,
        visiting: &mut BTreeSet<String>,
        verified: &mut BTreeSet<String>,
    ) -> Result<(), BundleAdmissionError> {
        if verified.contains(bundle_name) {
            return Ok(());
        }
        if !visiting.insert(bundle_name.to_owned()) {
            return Err(BundleAdmissionError::InvalidManifest(format!(
                "cyclic dynamic bundle dependency involving {bundle_name:?}"
            )));
        }
        let Some(entry) = self.bundles.get(bundle_name) else {
            return Err(BundleAdmissionError::NotFound {
                name: bundle_name.to_owned(),
            });
        };
        for dep in &entry.manifest.dependencies {
            if !self.allowlist.contains(dep) || !self.bundles.contains_key(dep) {
                return Err(BundleAdmissionError::DependencyMissing {
                    bundle: bundle_name.to_owned(),
                    dependency: dep.clone(),
                });
            }
            self.verify_dependency_closure(dep, visiting, verified)?;
        }
        visiting.remove(bundle_name);
        verified.insert(bundle_name.to_owned());
        Ok(())
    }
}

#[inline]
fn align_up_page(value: u64) -> Option<u64> {
    let mask = WASM64_PAGE_BYTES - 1;
    value.checked_add(mask).map(|v| v & !mask)
}

// =============================================================================
// 2. Host-Side Secret Egress Policy, Header Injection & Redaction Sink
// =============================================================================

/// Exact `host[:port]` allowlist policy augmenting [`SecretVault`] for
/// `parru:secrets/vault@0.3.0` authenticated egress.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SecretEgressPolicy {
    allowed_hosts_by_secret: BTreeMap<String, BTreeSet<String>>,
}

impl SecretEgressPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Grant `secret_name` permission to inject headers on requests targeting
    /// the exact `host[:port]` authority (case-normalized to lowercase).
    pub fn allow_host(
        mut self,
        secret_name: impl Into<String>,
        host_port: impl AsRef<str>,
    ) -> Result<Self, IpcError> {
        let authority = validate_policy_host(host_port.as_ref())?;
        self.allowed_hosts_by_secret
            .entry(secret_name.into())
            .or_default()
            .insert(authority);
        Ok(self)
    }

    pub fn allowed_hosts(&self, secret_name: &str) -> Vec<String> {
        self.allowed_hosts_by_secret
            .get(secret_name)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn permits_host(&self, secret_name: &str, normalized_authority: &str) -> bool {
        self.allowed_hosts_by_secret
            .get(secret_name)
            .is_some_and(|set| set.contains(normalized_authority))
    }
}

fn validate_policy_host(raw: &str) -> Result<String, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            format!("invalid egress allowlist host {raw:?}"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Host-only authenticated header produced exclusively in Host memory.
/// Never prints plaintext values in `Debug` and zeroizes backing memory on drop.
#[derive(Clone)]
pub enum HostAuthHeader {
    Vault(InjectedHeader),
    Basic { name: String, value: SecretValue },
}

impl HostAuthHeader {
    pub fn name(&self) -> &str {
        match self {
            Self::Vault(h) => h.name(),
            Self::Basic { name, .. } => name.as_str(),
        }
    }

    pub fn value_bytes(&self) -> &[u8] {
        match self {
            Self::Vault(h) => h.value_bytes(),
            Self::Basic { value, .. } => value.expose_bytes(),
        }
    }
}

impl fmt::Debug for HostAuthHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostAuthHeader")
            .field("name", &self.name())
            .field("value", &crate::secrets::REDACTED_PLACEHOLDER)
            .finish()
    }
}

/// Host-constructed egress HTTP request carrying the injected secret header
/// strictly inside Host memory.
#[derive(Clone, Debug)]
pub struct PreparedEgressRequest {
    pub method: EgressHttpMethod,
    pub url: String,
    pub authority: String,
    pub injected_header: HostAuthHeader,
    pub extra_headers: Vec<EgressHeader>,
    pub body: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
    pub max_response_bytes: u64,
}

/// Raw unredacted response returned by a host [`EgressTransport`].
/// [`RuntimeHostBackend`] always scrubs headers and body through [`RedactionStream`]
/// and bounds `body` to `max_response_bytes` before returning to L4-OS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawEgressResponse {
    pub status: u16,
    pub headers: Vec<EgressHeader>,
    pub body: Vec<u8>,
}

/// Pluggable Host-side transport executing authenticated HTTP requests after
/// Host secret header injection and exact host-allowlist verification.
pub trait EgressTransport: Send + Sync {
    fn execute(&self, request: &PreparedEgressRequest) -> Result<RawEgressResponse, IpcError>;
}

/// Default fail-closed transport denying all outbound network requests when no
/// explicit host transport is attached.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllEgressTransport;

impl EgressTransport for DenyAllEgressTransport {
    fn execute(&self, request: &PreparedEgressRequest) -> Result<RawEgressResponse, IpcError> {
        Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            format!(
                "no host egress transport configured for outbound request to {:?}",
                request.authority
            ),
        ))
    }
}

/// Captured display item after passing through Host [`RedactionStream`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturedDisplayItem {
    pub items: Vec<DisplayItem>,
    pub transient_id: Option<String>,
}

/// Live accounting snapshot aligned with `parru:runtime/io.budget-status`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutputBudgetStatus {
    pub written_bytes: u64,
    pub limit_bytes: u64,
    pub remaining_bytes: u64,
    pub truncated: bool,
    pub redactions_applied: u64,
}

/// Host-side output sink routing every stdout, stderr, and MIME display byte
/// through `secretspec 0.22` [`RedactionStream`] under a sticky aggregate budget.
pub struct RedactedHostOutput {
    vault: Arc<SecretVault>,
    extra_redactor: crate::net_http::SharedExtraRedactor,
    stdout_stream: RedactionStream,
    stderr_stream: RedactionStream,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    displays: Vec<CapturedDisplayItem>,
    written_bytes: u64,
    limit_bytes: u64,
    truncated: bool,
    display_redactions: u64,
    extra_redactions: u64,
    turn_redaction_baseline: u64,
    flushes: u64,
}

impl RedactedHostOutput {
    pub fn new(vault: Arc<SecretVault>, limit_bytes: u64) -> Self {
        let redactor = vault.redactor();
        Self {
            vault,
            extra_redactor: Arc::new(RwLock::new(None)),
            stdout_stream: RedactionStream::new(Arc::clone(&redactor)),
            stderr_stream: RedactionStream::new(redactor),
            stdout: Vec::new(),
            stderr: Vec::new(),
            displays: Vec::new(),
            written_bytes: 0,
            limit_bytes,
            truncated: false,
            display_redactions: 0,
            extra_redactions: 0,
            turn_redaction_baseline: 0,
            flushes: 0,
        }
    }

    fn total_redactions(&self) -> u64 {
        (self.stdout_stream.redactions() as u64)
            .saturating_add(self.stderr_stream.redactions() as u64)
            .saturating_add(self.display_redactions)
            .saturating_add(self.extra_redactions)
    }

    pub fn set_extra_redactor(&mut self, extra_redactor: crate::net_http::SharedExtraRedactor) {
        self.extra_redactor = extra_redactor;
    }

    fn current_extra_redactor(&self) -> Option<Arc<Redactor>> {
        self.extra_redactor.read().ok().and_then(|g| g.clone())
    }

    fn reserve_budget(&mut self, bytes: u64) -> Result<(), IpcError> {
        if self.truncated {
            return Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                "host output byte budget already exceeded",
            ));
        }
        let Some(next) = self.written_bytes.checked_add(bytes) else {
            self.truncated = true;
            return Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                "host output byte budget overflow",
            ));
        };
        if next > self.limit_bytes {
            self.truncated = true;
            return Err(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                format!(
                    "host output byte budget exceeded ({next} > {})",
                    self.limit_bytes
                ),
            ));
        }
        self.written_bytes = next;
        Ok(())
    }

    pub fn write_chunk(&mut self, kind: OutputKind, data: &[u8]) -> Result<u64, IpcError> {
        let len = data.len() as u64;
        self.reserve_budget(len)?;
        match kind {
            OutputKind::Stdout => self.stdout_stream.write_chunk(data, &mut self.stdout),
            OutputKind::Stderr => self.stderr_stream.write_chunk(data, &mut self.stderr),
        }
        Ok(len)
    }

    pub fn emit_display(
        &mut self,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        let total = items.iter().try_fold(0u64, |acc, item| {
            acc.checked_add(item.data.len() as u64).ok_or_else(|| {
                IpcError::new(IpcErrorCode::BudgetExceeded, "display payload overflow")
            })
        })?;
        self.reserve_budget(total)?;
        let extra = self.current_extra_redactor();
        let mut redacted_items = Vec::with_capacity(items.len());
        for item in items {
            let mut stream = RedactionStream::new(self.vault.redactor());
            let mut buf = Vec::with_capacity(item.data.len());
            stream.write_chunk(&item.data, &mut buf);
            stream.end_region(&mut buf);
            self.display_redactions = self
                .display_redactions
                .saturating_add(stream.redactions() as u64);
            if let Some(er) = &extra {
                let mut extra_stream = RedactionStream::new(Arc::clone(er));
                let mut scrubbed = Vec::with_capacity(buf.len());
                extra_stream.write_chunk(&buf, &mut scrubbed);
                extra_stream.end_region(&mut scrubbed);
                self.extra_redactions = self
                    .extra_redactions
                    .saturating_add(extra_stream.redactions() as u64);
                buf = scrubbed;
            }
            redacted_items.push(DisplayItem {
                mime_type: item.mime_type.clone(),
                data: buf,
            });
        }
        self.displays.push(CapturedDisplayItem {
            items: redacted_items,
            transient_id: transient_id.map(str::to_owned),
        });
        Ok(())
    }

    /// Finalize active redaction regions (`RedactionStream::end_region`) so any
    /// trailing non-secret buffered suffix flushes cleanly while preserving
    /// stream reusability across warm `Store` turns.
    pub fn flush(&mut self) {
        self.stdout_stream.end_region(&mut self.stdout);
        self.stderr_stream.end_region(&mut self.stderr);
        self.flushes = self.flushes.saturating_add(1);
    }

    pub fn budget_status(&self) -> OutputBudgetStatus {
        let redactions_applied = self
            .total_redactions()
            .saturating_sub(self.turn_redaction_baseline);
        OutputBudgetStatus {
            written_bytes: self.written_bytes,
            limit_bytes: self.limit_bytes,
            remaining_bytes: self.limit_bytes.saturating_sub(self.written_bytes),
            truncated: self.truncated,
            redactions_applied,
        }
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    pub fn displays(&self) -> &[CapturedDisplayItem] {
        &self.displays
    }

    pub fn flushes(&self) -> u64 {
        self.flushes
    }

    /// Reset per-turn capture buffers and output budget ceiling for a fresh warm turn.
    pub fn begin_turn(&mut self, limit_bytes: u64) {
        self.stdout.clear();
        self.stderr.clear();
        self.displays.clear();
        self.written_bytes = 0;
        self.limit_bytes = limit_bytes;
        self.truncated = false;
        self.turn_redaction_baseline = self.total_redactions();
    }

    /// Finalize active regions and drain captured redacted output for a completed turn.
    pub fn finish_turn(
        &mut self,
    ) -> (
        Vec<u8>,
        Vec<u8>,
        Vec<CapturedDisplayItem>,
        OutputBudgetStatus,
    ) {
        self.flush();
        let extra = self.current_extra_redactor();
        let mut stdout = std::mem::take(&mut self.stdout);
        let mut stderr = std::mem::take(&mut self.stderr);
        if let Some(er) = extra {
            let mut s1 = RedactionStream::new(Arc::clone(&er));
            let mut out1 = Vec::with_capacity(stdout.len());
            s1.write_chunk(&stdout, &mut out1);
            s1.end_region(&mut out1);
            self.extra_redactions = self.extra_redactions.saturating_add(s1.redactions() as u64);
            stdout = out1;

            let mut s2 = RedactionStream::new(er);
            let mut err1 = Vec::with_capacity(stderr.len());
            s2.write_chunk(&stderr, &mut err1);
            s2.end_region(&mut err1);
            self.extra_redactions = self.extra_redactions.saturating_add(s2.redactions() as u64);
            stderr = err1;
        }
        let status = self.budget_status();
        let displays = std::mem::take(&mut self.displays);
        (stdout, stderr, displays, status)
    }
}

// =============================================================================
// 3. Real Phase 3 `HostBackend` Implementation (`RuntimeHostBackend`)
// =============================================================================

#[derive(Clone)]
struct OpenHostChannel {
    channel_id: ChannelId,
    mode: L4AccessMode,
}

#[derive(Clone)]
struct OpenHostStream {
    channel_id: ChannelId,
    path: BytePath,
    mode: L4AccessMode,
}

/// Real Phase 3 Host backend implementing [`parru_l4os::HostBackend`] directly
/// over `PatchFsEngine<DuckDbPatchGraph>`, `SecretVault` + `RedactionStream`,
/// `BundleRegistry`, and host monotonic/system clocks + OS CSPRNG.
pub struct RuntimeHostBackend {
    patchfs: PatchFsEngine<DuckDbPatchGraph>,
    fs_acl: PatchFsPathAcl,
    default_channel_token: String,
    author: String,
    run_id: String,
    vault: Arc<SecretVault>,
    egress_policy: SecretEgressPolicy,
    egress_transport: Box<dyn EgressTransport>,
    tls_policy: crate::net_tls::NetworkTlsPolicy,
    http_broker: Arc<Mutex<crate::net_http::HostHttpBroker>>,
    host_functions: Arc<RwLock<HostFunctionRegistry>>,
    virtual_pty: crate::virtual_pty::VirtualPty,
    bundles: BundleRegistry,
    output: RedactedHostOutput,
    cancel_token: CancellationToken,
    boot_instant: Instant,
    rng_counter: u64,
    rng_seed: [u8; 32],
    next_channel_id: u64,
    next_stream_id: u64,
    next_secret_id: u64,
    next_bundle_id: u64,
    open_channels: BTreeMap<HostChannelId, OpenHostChannel>,
    open_streams: BTreeMap<HostStreamId, OpenHostStream>,
    open_secrets: BTreeMap<HostSecretId, SecretHandle>,
    open_bundles: BTreeMap<HostBundleId, MappedHostBundle>,
    egress_redactions: u64,
}

impl RuntimeHostBackend {
    /// Construct a real Phase 3 Host backend bound to `patchfs`, `vault`,
    /// `egress_policy`, `egress_transport`, and `bundles`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        patchfs: PatchFsEngine<DuckDbPatchGraph>,
        default_channel_token: impl Into<String>,
        author: impl Into<String>,
        run_id: impl Into<String>,
        vault: Arc<SecretVault>,
        egress_policy: SecretEgressPolicy,
        egress_transport: Box<dyn EgressTransport>,
        bundles: BundleRegistry,
        output_limit_bytes: u64,
    ) -> Result<Self, IpcError> {
        let default_channel_token = default_channel_token.into();
        let _ = patchfs
            .get_channel_by_token(&default_channel_token)
            .map_err(map_patch_error)?;
        let rng_seed = seed_host_entropy();
        let extra_redactor: crate::net_http::SharedExtraRedactor = Arc::new(RwLock::new(None));
        let mut output = RedactedHostOutput::new(Arc::clone(&vault), output_limit_bytes);
        output.set_extra_redactor(Arc::clone(&extra_redactor));
        let http_broker = Arc::new(Mutex::new(crate::net_http::HostHttpBroker::new(
            crate::net_tls::NetworkTlsPolicy::disabled(),
            vault.redactor(),
            extra_redactor,
        )?));
        let pty_redactor = vault.redactor();
        Ok(Self {
            patchfs,
            fs_acl: PatchFsPathAcl::default_session(),
            default_channel_token,
            author: author.into(),
            run_id: run_id.into(),
            vault,
            egress_policy,
            egress_transport,
            tls_policy: crate::net_tls::NetworkTlsPolicy::disabled(),
            http_broker,
            host_functions: Arc::new(RwLock::new(HostFunctionRegistry::default())),
            virtual_pty: crate::virtual_pty::VirtualPty::new(
                crate::virtual_pty::VirtualPtyPolicy::disabled(),
                pty_redactor,
            ),
            bundles,
            output,
            cancel_token: CancellationToken::default(),
            boot_instant: Instant::now(),
            rng_counter: 1,
            rng_seed,
            next_channel_id: 1,
            next_stream_id: 1,
            next_secret_id: 1,
            next_bundle_id: 1,
            open_channels: BTreeMap::new(),
            open_streams: BTreeMap::new(),
            open_secrets: BTreeMap::new(),
            open_bundles: BTreeMap::new(),
            egress_redactions: 0,
        })
    }

    pub fn fs_acl(&self) -> &PatchFsPathAcl {
        &self.fs_acl
    }

    pub fn set_fs_acl(&mut self, acl: PatchFsPathAcl) {
        self.fs_acl = acl;
    }

    pub fn with_fs_acl(mut self, acl: PatchFsPathAcl) -> Self {
        self.fs_acl = acl;
        self
    }

    pub fn http_broker(&self) -> &Arc<Mutex<crate::net_http::HostHttpBroker>> {
        &self.http_broker
    }

    pub(crate) fn host_functions(&self) -> &Arc<RwLock<HostFunctionRegistry>> {
        &self.host_functions
    }

    pub fn tls_policy(&self) -> &crate::net_tls::NetworkTlsPolicy {
        &self.tls_policy
    }

    pub fn set_tls_policy(&mut self, policy: crate::net_tls::NetworkTlsPolicy) {
        if let Ok(mut broker) = self.http_broker.lock() {
            let _ = broker.set_policy(policy.clone());
        }
        self.tls_policy = policy;
    }

    pub fn virtual_pty(&self) -> &crate::virtual_pty::VirtualPty {
        &self.virtual_pty
    }

    pub fn virtual_pty_mut(&mut self) -> &mut crate::virtual_pty::VirtualPty {
        &mut self.virtual_pty
    }

    pub fn set_virtual_pty_policy(&mut self, policy: crate::virtual_pty::VirtualPtyPolicy) {
        self.virtual_pty = crate::virtual_pty::VirtualPty::new(policy, self.vault.redactor());
    }

    /// Configure a toggleable host `rustls` TLS policy and install
    /// [`crate::net_tls::RustlsEgressTransport`] as this backend's egress transport.
    pub fn with_rustls_tls(
        mut self,
        policy: crate::net_tls::NetworkTlsPolicy,
    ) -> Result<Self, IpcError> {
        let transport = crate::net_tls::RustlsEgressTransport::new(policy.clone())?;
        if let Ok(mut broker) = self.http_broker.lock() {
            broker.set_policy(policy.clone())?;
        }
        self.tls_policy = policy;
        self.egress_transport = Box::new(transport);
        Ok(self)
    }

    pub fn patchfs(&self) -> &PatchFsEngine<DuckDbPatchGraph> {
        &self.patchfs
    }

    pub fn patchfs_mut(&mut self) -> &mut PatchFsEngine<DuckDbPatchGraph> {
        &mut self.patchfs
    }

    pub fn default_channel_token(&self) -> &str {
        &self.default_channel_token
    }

    pub fn set_default_channel_token(&mut self, token: impl Into<String>) -> Result<(), IpcError> {
        let token = token.into();
        let _ = self
            .patchfs
            .get_channel_by_token(&token)
            .map_err(map_patch_error)?;
        self.default_channel_token = token;
        Ok(())
    }

    pub fn vault(&self) -> &Arc<SecretVault> {
        &self.vault
    }

    pub fn bundles(&self) -> &BundleRegistry {
        &self.bundles
    }

    pub fn bundles_mut(&mut self) -> &mut BundleRegistry {
        &mut self.bundles
    }

    pub fn output(&self) -> &RedactedHostOutput {
        &self.output
    }

    pub fn output_mut(&mut self) -> &mut RedactedHostOutput {
        &mut self.output
    }

    pub fn egress_redactions(&self) -> u64 {
        self.egress_redactions
    }

    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel_token
    }

    pub fn reset_cancel_token(&mut self) {
        self.cancel_token = CancellationToken::default();
    }

    /// Bounded read over a mapped Wasm64 bundle's verified relocatable image,
    /// matching `parru:bundles/loader.bundle-handle.read-relocatable-image`.
    pub fn read_bundle_relocatable_image(
        &self,
        bundle: HostBundleId,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        let mapped = self
            .open_bundles
            .get(&bundle)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host bundle"))?;
        let image = mapped.image.as_ref();
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(image.len());
        let len = usize::try_from(max_len).unwrap_or(usize::MAX);
        let end = start.saturating_add(len).min(image.len());
        Ok(image[start..end].to_vec())
    }

    /// Bounded read over a mapped Wasm64 bundle's verified relocatable image by
    /// logical bundle name.
    pub fn read_loaded_bundle_image_by_name(
        &self,
        name: &str,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        let Some((&bundle_id, _)) = self
            .open_bundles
            .iter()
            .find(|(_, mapped)| mapped.name == name)
        else {
            return Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("bundle {name:?} is not currently loaded"),
            ));
        };
        self.read_bundle_relocatable_image(bundle_id, offset, max_len)
    }

    /// Reject creating or moving a path beneath an ancestor that already exists
    /// as a `ByteStream` node.
    fn ensure_no_byte_stream_ancestor(
        &self,
        channel_id: ChannelId,
        path: &BytePath,
    ) -> Result<(), IpcError> {
        let components: Vec<Vec<u8>> = path.components().map(|c| c.to_vec()).collect();
        for depth in 1..components.len() {
            let ancestor =
                BytePath::from_components(components[..depth].to_vec()).map_err(|err| {
                    IpcError::new(IpcErrorCode::InvalidInput, format!("invalid path: {err}"))
                })?;
            match self.patchfs.stat_path(channel_id, &ancestor) {
                Ok(stat) if stat.kind != PatchNodeKind::Directory => {
                    return Err(IpcError::new(
                        IpcErrorCode::NotDirectory,
                        "ancestor path is a byte-stream, not a directory",
                    ));
                }
                Ok(_) => {}
                Err(err) if err.code() == PatchErrorCode::NotFound => {}
                Err(err) => return Err(map_patch_error(err)),
            }
        }
        Ok(())
    }

    pub fn open_channel_count(&self) -> usize {
        self.open_channels.len()
    }

    pub fn open_stream_count(&self) -> usize {
        self.open_streams.len()
    }

    pub fn open_secret_count(&self) -> usize {
        self.open_secrets.len()
    }

    pub fn open_bundle_count(&self) -> usize {
        self.open_bundles.len()
    }

    fn change_metadata(&self, commit_message: Option<&str>) -> ChangeMetadata {
        ChangeMetadata {
            author: self.author.clone(),
            run_id: self.run_id.clone(),
            commit_message: commit_message.map(str::to_owned),
            metadata_json: None,
            timestamp_unix_ns: self.system_now_unix_ns(),
        }
    }

    fn channel_entry(&self, channel: HostChannelId) -> Result<&OpenHostChannel, IpcError> {
        self.open_channels
            .get(&channel)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host channel"))
    }

    fn stream_entry(&self, stream: HostStreamId) -> Result<&OpenHostStream, IpcError> {
        self.open_streams
            .get(&stream)
            .ok_or_else(|| IpcError::new(IpcErrorCode::StaleHandle, "unknown host byte-stream"))
    }

    fn secret_info_for_handle(&self, handle: SecretHandle) -> Result<SecretInfo, IpcError> {
        let desc = self.vault.describe(handle).map_err(map_secret_error)?;
        let allowed_hosts = self.egress_policy.allowed_hosts(&desc.name);
        let allow_egress_injection = !desc.allowed_headers.is_empty() && !allowed_hosts.is_empty();
        Ok(SecretInfo {
            name: desc.name,
            profile: self.vault.profile().to_owned(),
            allow_egress_injection,
            allow_read_only_bytes: desc.allow_guest_read_only_bytes,
            allowed_hosts,
        })
    }

    fn fill_random_bytes(&mut self, buf: &mut [u8]) {
        if buf.is_empty() {
            return;
        }
        if let Ok(mut urandom) = File::open("/dev/urandom")
            && urandom.read_exact(buf).is_ok()
        {
            return;
        }
        // Fallback deterministic SHA-256 CTR expansion from boot entropy.
        let mut offset = 0usize;
        while offset < buf.len() {
            let mut hasher = Sha256::new();
            hasher.update(self.rng_seed);
            hasher.update(self.rng_counter.to_le_bytes());
            hasher.update(self.monotonic_now_ns().to_le_bytes());
            self.rng_counter = self.rng_counter.wrapping_add(1);
            let block = hasher.finalize();
            let take = (buf.len() - offset).min(block.len());
            buf[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
    }

    fn build_host_auth_header(
        &self,
        vault_handle: SecretHandle,
        request: &EgressRequest,
    ) -> Result<HostAuthHeader, IpcError> {
        match request.format {
            SecretHeaderFormat::Raw => {
                let injected = self
                    .vault
                    .inject_header(vault_handle, &request.header_name, "{{secret}}")
                    .map_err(map_secret_error)?;
                Ok(HostAuthHeader::Vault(injected))
            }
            SecretHeaderFormat::BearerToken => {
                let injected = self
                    .vault
                    .inject_header(vault_handle, &request.header_name, "Bearer {{secret}}")
                    .map_err(map_secret_error)?;
                Ok(HostAuthHeader::Vault(injected))
            }
            SecretHeaderFormat::BasicAuth => {
                let username = request.username.as_deref().unwrap_or("");
                if username.contains(':')
                    || username.contains("{{")
                    || username.contains("}}")
                    || username.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
                {
                    return Err(IpcError::new(
                        IpcErrorCode::InvalidInput,
                        "invalid basic-auth username",
                    ));
                }
                let template = format!("{username}:{{{{secret}}}}");
                // Enforce SecretVault's header allowlist + zeroizing host resolution.
                let raw_creds = self
                    .vault
                    .inject_header(vault_handle, &request.header_name, &template)
                    .map_err(map_secret_error)?;
                let mut encoded = b"Basic ".to_vec();
                encode_base64_into(raw_creds.value_bytes(), &mut encoded);
                Ok(HostAuthHeader::Basic {
                    name: raw_creds.name().to_owned(),
                    value: SecretValue::new(encoded),
                })
            }
        }
    }
}

impl HostBackend for RuntimeHostBackend {
    fn monotonic_now_ns(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn system_now_unix_ns(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_nanos()).ok())
            .unwrap_or(0)
    }

    fn random_bytes(&mut self, max_len: u64) -> Result<Vec<u8>, IpcError> {
        let len = usize::try_from(max_len)
            .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "random_bytes len overflow"))?;
        let mut out = vec![0u8; len];
        self.fill_random_bytes(&mut out);
        Ok(out)
    }

    fn hash_seed(&mut self) -> (u64, u64) {
        let mut buf = [0u8; 16];
        self.fill_random_bytes(&mut buf);
        let lo = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let hi = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        (lo, hi)
    }

    fn open_default_channel(&mut self) -> Result<(HostChannelId, L4AccessMode), IpcError> {
        let token = self.default_channel_token.clone();
        self.open_channel_by_token(&token)
    }

    fn open_channel_by_token(
        &mut self,
        token: &str,
    ) -> Result<(HostChannelId, L4AccessMode), IpcError> {
        let info = self
            .patchfs
            .get_channel_by_token(token)
            .map_err(map_patch_error)?;
        let mode = map_os_access(info.access);
        let id = HostChannelId(self.next_channel_id);
        self.next_channel_id = self.next_channel_id.saturating_add(1);
        self.open_channels.insert(
            id,
            OpenHostChannel {
                channel_id: info.id,
                mode,
            },
        );
        Ok((id, mode))
    }

    fn close_channel(&mut self, channel: HostChannelId) {
        self.open_channels.remove(&channel);
    }

    fn fs_lookup(&self, channel: HostChannelId, path: &[u8]) -> Result<FsStat, IpcError> {
        let ch = self.channel_entry(channel)?;
        if path.is_empty() {
            self.fs_acl
                .enforce_read(&BytePath::root())
                .map_err(map_patch_error)?;
            let info = self
                .patchfs
                .get_channel(ch.channel_id)
                .map_err(map_patch_error)?;
            let has_conflicts = !self
                .patchfs
                .graph()
                .list_conflicts(ch.channel_id, None)
                .map_err(map_patch_error)?
                .is_empty();
            return Ok(FsStat {
                kind: L4NodeKind::Directory,
                byte_length: 0,
                latest_change: *info.head_state.as_bytes(),
                modified_unix_nanos: info.created_unix_ns,
                has_conflicts,
            });
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        self.fs_acl.enforce_read(&bp).map_err(map_patch_error)?;
        let stat = self
            .patchfs
            .stat_path(ch.channel_id, &bp)
            .map_err(map_patch_error)?;
        Ok(map_node_stat(&stat))
    }

    fn fs_list(
        &self,
        channel: HostChannelId,
        path: &[u8],
        cursor: Option<&[u8]>,
        limit: u32,
    ) -> Result<(Vec<FsEntry>, Option<Vec<u8>>), IpcError> {
        let ch = self.channel_entry(channel)?;
        let dir_path = if path.is_empty() {
            BytePath::root()
        } else {
            decode_byte_path(path).map_err(map_patch_error)?
        };
        self.fs_acl
            .enforce_read(&dir_path)
            .map_err(map_patch_error)?;
        let page = self
            .patchfs
            .list_dir(ch.channel_id, &dir_path, cursor, limit, &self.cancel_token)
            .map_err(map_patch_error)?;
        let entries = page
            .entries
            .into_iter()
            .filter(|entry| self.fs_acl.is_readable(&entry.path))
            .map(|entry| FsEntry {
                name: entry.name,
                path: encode_byte_path(&entry.path),
                stat: map_node_stat(&entry.stat),
            })
            .collect();
        Ok((entries, page.next_cursor))
    }

    fn fs_open(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        mode: L4AccessMode,
        create: bool,
        exclusive: bool,
    ) -> Result<HostStreamId, IpcError> {
        let ch = self.channel_entry(channel)?.clone();
        if ch.mode == L4AccessMode::ReadOnly && (mode == L4AccessMode::ReadWrite || create) {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot open writable or create stream on read-only channel",
            ));
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        if bp.is_root() {
            return Err(IpcError::new(
                IpcErrorCode::IsDirectory,
                "cannot open channel root as a byte-stream",
            ));
        }
        if mode == L4AccessMode::ReadWrite || create {
            self.fs_acl.enforce_write(&bp).map_err(map_patch_error)?;
        } else {
            self.fs_acl.enforce_read(&bp).map_err(map_patch_error)?;
        }

        match self.patchfs.stat_path(ch.channel_id, &bp) {
            Ok(stat) => {
                if stat.kind == PatchNodeKind::Directory {
                    return Err(IpcError::new(
                        IpcErrorCode::IsDirectory,
                        "path refers to a directory",
                    ));
                }
                if create && exclusive {
                    return Err(IpcError::new(
                        IpcErrorCode::AlreadyExists,
                        "exclusive creation failed: path already exists",
                    ));
                }
            }
            Err(err) if err.code() == PatchErrorCode::NotFound => {
                if !create {
                    return Err(IpcError::new(
                        IpcErrorCode::NotFound,
                        "byte-stream path not found",
                    ));
                }
                self.ensure_no_byte_stream_ancestor(ch.channel_id, &bp)?;
                let meta = self.change_metadata(None);
                self.patchfs
                    .upsert_path(ch.channel_id, &bp, b"", meta, &self.cancel_token)
                    .map_err(map_patch_error)?;
            }
            Err(err) => return Err(map_patch_error(err)),
        }

        let id = HostStreamId(self.next_stream_id);
        self.next_stream_id = self.next_stream_id.saturating_add(1);
        self.open_streams.insert(
            id,
            OpenHostStream {
                channel_id: ch.channel_id,
                path: bp,
                mode,
            },
        );
        Ok(id)
    }

    fn close_stream(&mut self, stream: HostStreamId) {
        self.open_streams.remove(&stream);
    }

    fn fs_create_dir(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let ch = self.channel_entry(channel)?.clone();
        if ch.mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot create directory on read-only channel",
            ));
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        if bp.is_root() {
            return Err(IpcError::new(
                IpcErrorCode::AlreadyExists,
                "channel root already exists",
            ));
        }
        self.fs_acl.enforce_write(&bp).map_err(map_patch_error)?;

        if !recursive {
            let parent = parent_byte_path(&bp);
            if !parent.is_root() {
                let parent_stat = self
                    .patchfs
                    .stat_path(ch.channel_id, &parent)
                    .map_err(map_patch_error)?;
                if parent_stat.kind != PatchNodeKind::Directory {
                    return Err(IpcError::new(
                        IpcErrorCode::NotDirectory,
                        "parent path is not a directory",
                    ));
                }
            }
            let meta = self.change_metadata(None);
            let change = self
                .patchfs
                .create_directory(ch.channel_id, &bp, meta, &self.cancel_token)
                .map_err(map_patch_error)?;
            return Ok(FsPatchReceipt {
                change: *change.id.as_bytes(),
                new_byte_length: 0,
                bytes_inserted: 0,
                bytes_deleted: 0,
            });
        }

        let components: Vec<Vec<u8>> = bp.components().map(|c| c.to_vec()).collect();
        let mut last_change = [0u8; 32];
        for depth in 1..=components.len() {
            let prefix =
                BytePath::from_components(components[..depth].to_vec()).map_err(|err| {
                    IpcError::new(IpcErrorCode::InvalidInput, format!("invalid path: {err}"))
                })?;
            match self.patchfs.stat_path(ch.channel_id, &prefix) {
                Ok(stat) if stat.kind == PatchNodeKind::Directory => {
                    last_change = *stat.latest_change.as_bytes();
                }
                Ok(_) => {
                    let code = if depth < components.len() {
                        IpcErrorCode::NotDirectory
                    } else {
                        IpcErrorCode::AlreadyExists
                    };
                    return Err(IpcError::new(
                        code,
                        "path component already exists as a byte-stream",
                    ));
                }
                Err(err) if err.code() == PatchErrorCode::NotFound => {
                    self.fs_acl
                        .enforce_write(&prefix)
                        .map_err(map_patch_error)?;
                    let meta = self.change_metadata(None);
                    let change = self
                        .patchfs
                        .create_directory(ch.channel_id, &prefix, meta, &self.cancel_token)
                        .map_err(map_patch_error)?;
                    last_change = *change.id.as_bytes();
                }
                Err(err) => return Err(map_patch_error(err)),
            }
        }
        Ok(FsPatchReceipt {
            change: last_change,
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_remove(
        &mut self,
        channel: HostChannelId,
        path: &[u8],
        recursive: bool,
    ) -> Result<FsPatchReceipt, IpcError> {
        let ch = self.channel_entry(channel)?.clone();
        if ch.mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot remove path on read-only channel",
            ));
        }
        let bp = decode_byte_path(path).map_err(map_patch_error)?;
        self.fs_acl.enforce_write(&bp).map_err(map_patch_error)?;
        let stat = self
            .patchfs
            .stat_path(ch.channel_id, &bp)
            .map_err(map_patch_error)?;

        let mut bytes_deleted = 0u64;
        if stat.kind == PatchNodeKind::Directory {
            let mut descendants: Vec<NodeStat> = self
                .patchfs
                .list_paths(ch.channel_id, Some(&bp))
                .map_err(map_patch_error)?
                .into_iter()
                .filter(|entry| entry.path != bp)
                .collect();
            if !descendants.is_empty() && !recursive {
                return Err(IpcError::new(
                    IpcErrorCode::NotEmpty,
                    "directory is not empty (pass recursive=true)",
                ));
            }
            // Pre-validate every descendant against ACL before mutating any node.
            for desc in &descendants {
                self.fs_acl
                    .enforce_write(&desc.path)
                    .map_err(map_patch_error)?;
            }
            // Delete deepest descendants first.
            descendants.sort_by(|a, b| {
                b.path
                    .components()
                    .count()
                    .cmp(&a.path.components().count())
                    .then_with(|| encode_byte_path(&b.path).cmp(&encode_byte_path(&a.path)))
            });
            for desc in descendants {
                bytes_deleted = bytes_deleted.saturating_add(desc.byte_length);
                let meta = self.change_metadata(None);
                self.patchfs
                    .delete_path(ch.channel_id, &desc.path, meta, &self.cancel_token)
                    .map_err(map_patch_error)?;
            }
        }

        bytes_deleted = bytes_deleted.saturating_add(stat.byte_length);
        let meta = self.change_metadata(None);
        let change = self
            .patchfs
            .delete_path(ch.channel_id, &bp, meta, &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *change.id.as_bytes(),
            new_byte_length: 0,
            bytes_inserted: 0,
            bytes_deleted,
        })
    }

    fn fs_move(
        &mut self,
        channel: HostChannelId,
        from_path: &[u8],
        to_path: &[u8],
    ) -> Result<FsPatchReceipt, IpcError> {
        let ch = self.channel_entry(channel)?.clone();
        if ch.mode == L4AccessMode::ReadOnly {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot move path on read-only channel",
            ));
        }
        let from_bp = decode_byte_path(from_path).map_err(map_patch_error)?;
        let to_bp = decode_byte_path(to_path).map_err(map_patch_error)?;
        self.fs_acl
            .enforce_move(&from_bp, &to_bp)
            .map_err(map_patch_error)?;
        if let Ok(stat) = self.patchfs.stat_path(ch.channel_id, &from_bp)
            && stat.kind == PatchNodeKind::Directory
        {
            for desc in self
                .patchfs
                .list_paths(ch.channel_id, Some(&from_bp))
                .map_err(map_patch_error)?
            {
                if desc.path == from_bp {
                    continue;
                }
                self.fs_acl
                    .enforce_write(&desc.path)
                    .map_err(map_patch_error)?;
                let rebased =
                    rebase_byte_path(&desc.path, &from_bp, &to_bp).map_err(map_patch_error)?;
                self.fs_acl
                    .enforce_write(&rebased)
                    .map_err(map_patch_error)?;
            }
        }
        self.ensure_no_byte_stream_ancestor(ch.channel_id, &to_bp)?;
        let meta = self.change_metadata(None);
        let change = self
            .patchfs
            .move_path(ch.channel_id, &from_bp, &to_bp, meta, &self.cancel_token)
            .map_err(map_patch_error)?;
        let moved_stat = self
            .patchfs
            .stat_path(ch.channel_id, &to_bp)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *change.id.as_bytes(),
            new_byte_length: moved_stat.byte_length,
            bytes_inserted: 0,
            bytes_deleted: 0,
        })
    }

    fn fs_conflicts(
        &self,
        channel: HostChannelId,
        path_prefix: Option<&[u8]>,
    ) -> Result<Vec<FsConflictSummary>, IpcError> {
        let ch = self.channel_entry(channel)?;
        let prefix = match path_prefix {
            Some(bytes) if !bytes.is_empty() => {
                let bp = decode_byte_path(bytes).map_err(map_patch_error)?;
                self.fs_acl.enforce_read(&bp).map_err(map_patch_error)?;
                Some(bp)
            }
            _ => {
                self.fs_acl
                    .enforce_read(&BytePath::root())
                    .map_err(map_patch_error)?;
                None
            }
        };
        let conflicts = self
            .patchfs
            .list_conflicts(ch.channel_id, prefix.as_ref(), &self.cancel_token)
            .map_err(map_patch_error)?;
        Ok(conflicts
            .into_iter()
            .filter(|c| self.fs_acl.is_readable(&c.path))
            .map(|c| FsConflictSummary {
                conflict_id: c.conflict_id,
                path: encode_byte_path(&c.path),
                byte_offset: c.byte_offset,
                side_count: u32::try_from(c.sides.len()).unwrap_or(u32::MAX),
            })
            .collect())
    }

    fn stream_stat(&self, stream: HostStreamId) -> Result<FsStat, IpcError> {
        let entry = self.stream_entry(stream)?;
        self.fs_acl
            .enforce_read(&entry.path)
            .map_err(map_patch_error)?;
        let stat = self
            .patchfs
            .stat_path(entry.channel_id, &entry.path)
            .map_err(map_patch_error)?;
        Ok(map_node_stat(&stat))
    }

    fn stream_read_range(
        &self,
        stream: HostStreamId,
        offset: u64,
        max_len: u64,
    ) -> Result<Vec<u8>, IpcError> {
        let entry = self.stream_entry(stream)?;
        self.fs_acl
            .enforce_read(&entry.path)
            .map_err(map_patch_error)?;
        self.patchfs
            .read_range(
                entry.channel_id,
                &entry.path,
                offset,
                max_len,
                &self.cancel_token,
            )
            .map_err(map_patch_error)
    }

    fn stream_splice(
        &mut self,
        stream: HostStreamId,
        ops: &[FsSpliceOp],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let entry = self.stream_entry(stream)?.clone();
        if entry.mode != L4AccessMode::ReadWrite {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot splice read-only byte-stream",
            ));
        }
        self.fs_acl
            .enforce_write(&entry.path)
            .map_err(map_patch_error)?;
        let initial_stat = self
            .patchfs
            .stat_path(entry.channel_id, &entry.path)
            .map_err(map_patch_error)?;
        if ops.is_empty() {
            return Ok(FsPatchReceipt {
                change: *initial_stat.latest_change.as_bytes(),
                new_byte_length: initial_stat.byte_length,
                bytes_inserted: 0,
                bytes_deleted: 0,
            });
        }

        // Pre-validate every splice op in the batch against the simulated length
        // before mutating DuckDB so invalid multi-op batches fail atomically.
        let max_file_size = self
            .patchfs
            .chunk_store()
            .config()
            .quota
            .max_logical_file_size;
        let mut sim_len = initial_stat.byte_length;
        for op in ops {
            let del_end = op.offset.checked_add(op.delete_len).ok_or_else(|| {
                IpcError::new(IpcErrorCode::InvalidInput, "splice delete range overflow")
            })?;
            if del_end > sim_len {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "splice range [{}..{}) exceeds logical byte length {sim_len}",
                        op.offset, del_end
                    ),
                ));
            }
            let ins_len = u64::try_from(op.insert_bytes.len()).map_err(|_| {
                IpcError::new(IpcErrorCode::InvalidInput, "splice insert length overflow")
            })?;
            sim_len = sim_len
                .checked_sub(op.delete_len)
                .and_then(|v| v.checked_add(ins_len))
                .ok_or_else(|| {
                    IpcError::new(IpcErrorCode::InvalidInput, "splice result length overflow")
                })?;
            if sim_len > max_file_size {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    "splice batch exceeds max_logical_file_size quota",
                ));
            }
        }

        let mut total_inserted = 0u64;
        let mut total_deleted = 0u64;
        let mut last_change = [0u8; 32];
        for op in ops {
            let meta = self.change_metadata(commit_message);
            let change = self
                .patchfs
                .splice_bytes(
                    entry.channel_id,
                    &entry.path,
                    ByteSplice::new(op.offset, op.delete_len, op.insert_bytes.clone()),
                    meta,
                    &self.cancel_token,
                )
                .map_err(map_patch_error)?;
            total_inserted = total_inserted.saturating_add(op.insert_bytes.len() as u64);
            total_deleted = total_deleted.saturating_add(op.delete_len);
            last_change = *change.id.as_bytes();
        }

        let final_stat = self
            .patchfs
            .stat_path(entry.channel_id, &entry.path)
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: last_change,
            new_byte_length: final_stat.byte_length,
            bytes_inserted: total_inserted,
            bytes_deleted: total_deleted,
        })
    }

    fn stream_append(
        &mut self,
        stream: HostStreamId,
        data: &[u8],
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let entry = self.stream_entry(stream)?.clone();
        if entry.mode != L4AccessMode::ReadWrite {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot append to read-only byte-stream",
            ));
        }
        self.fs_acl
            .enforce_write(&entry.path)
            .map_err(map_patch_error)?;
        let stat = self
            .patchfs
            .stat_path(entry.channel_id, &entry.path)
            .map_err(map_patch_error)?;
        let meta = self.change_metadata(commit_message);
        let change = self
            .patchfs
            .splice_bytes(
                entry.channel_id,
                &entry.path,
                ByteSplice::insert(stat.byte_length, data.to_vec()),
                meta,
                &self.cancel_token,
            )
            .map_err(map_patch_error)?;
        let len = data.len() as u64;
        Ok(FsPatchReceipt {
            change: *change.id.as_bytes(),
            new_byte_length: stat.byte_length.saturating_add(len),
            bytes_inserted: len,
            bytes_deleted: 0,
        })
    }

    fn stream_truncate(
        &mut self,
        stream: HostStreamId,
        new_len: u64,
        commit_message: Option<&str>,
    ) -> Result<FsPatchReceipt, IpcError> {
        let entry = self.stream_entry(stream)?.clone();
        if entry.mode != L4AccessMode::ReadWrite {
            return Err(IpcError::new(
                IpcErrorCode::ReadOnly,
                "cannot truncate read-only byte-stream",
            ));
        }
        self.fs_acl
            .enforce_write(&entry.path)
            .map_err(map_patch_error)?;
        let stat = self
            .patchfs
            .stat_path(entry.channel_id, &entry.path)
            .map_err(map_patch_error)?;
        if new_len == stat.byte_length {
            return Ok(FsPatchReceipt {
                change: *stat.latest_change.as_bytes(),
                new_byte_length: stat.byte_length,
                bytes_inserted: 0,
                bytes_deleted: 0,
            });
        }
        let (splice, inserted, deleted) = if new_len < stat.byte_length {
            let del = stat.byte_length - new_len;
            (ByteSplice::delete(new_len, del), 0u64, del)
        } else {
            let ext = new_len - stat.byte_length;
            if ext > MAX_TRUNCATE_ZERO_EXTEND_BYTES {
                return Err(IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    format!(
                        "truncate zero-extension {ext} exceeds limit {MAX_TRUNCATE_ZERO_EXTEND_BYTES}"
                    ),
                ));
            }
            let ext_usize = usize::try_from(ext).map_err(|_| {
                IpcError::new(IpcErrorCode::QuotaExceeded, "truncate length overflow")
            })?;
            (
                ByteSplice::insert(stat.byte_length, vec![0u8; ext_usize]),
                ext,
                0u64,
            )
        };
        let meta = self.change_metadata(commit_message);
        let change = self
            .patchfs
            .splice_bytes(
                entry.channel_id,
                &entry.path,
                splice,
                meta,
                &self.cancel_token,
            )
            .map_err(map_patch_error)?;
        Ok(FsPatchReceipt {
            change: *change.id.as_bytes(),
            new_byte_length: new_len,
            bytes_inserted: inserted,
            bytes_deleted: deleted,
        })
    }

    fn list_secrets(&self) -> Vec<SecretInfo> {
        self.vault
            .handles()
            .into_iter()
            .filter_map(|desc| self.secret_info_for_handle(desc.handle).ok())
            .collect()
    }

    fn acquire_secret(&mut self, name: &str) -> Result<(HostSecretId, SecretInfo), IpcError> {
        let Some(vault_handle) = self.vault.handle_for_name(name) else {
            return Err(IpcError::new(
                IpcErrorCode::NotFound,
                format!("unknown secret {name:?}"),
            ));
        };
        let info = self.secret_info_for_handle(vault_handle)?;
        let id = HostSecretId(self.next_secret_id);
        self.next_secret_id = self.next_secret_id.saturating_add(1);
        self.open_secrets.insert(id, vault_handle);
        Ok((id, info))
    }

    fn release_secret(&mut self, secret: HostSecretId) {
        self.open_secrets.remove(&secret);
    }

    fn secret_authenticated_http(
        &mut self,
        secret: HostSecretId,
        request: &EgressRequest,
    ) -> Result<EgressResponse, IpcError> {
        let Some(&vault_handle) = self.open_secrets.get(&secret) else {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                "unknown host secret handle",
            ));
        };
        let desc = self
            .vault
            .describe(vault_handle)
            .map_err(map_secret_error)?;
        if is_forbidden_host_egress_header(&request.header_name) {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                format!(
                    "forbidden framing header {:?} for secret injection",
                    request.header_name
                ),
            ));
        }
        for header in &request.extra_headers {
            if header.name.eq_ignore_ascii_case(&request.header_name) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "extra HTTP header {:?} collides with secret-injected header",
                        header.name
                    ),
                ));
            }
            if is_forbidden_host_egress_header(&header.name) {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    format!(
                        "forbidden framing header {:?} in extra_headers",
                        header.name
                    ),
                ));
            }
        }
        let authority = extract_host_authority(&request.url)?;
        if !self.egress_policy.permits_host(&desc.name, &authority) {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                format!(
                    "egress host {authority:?} is not allowlisted for secret {:?}",
                    desc.name
                ),
            ));
        }

        let injected_header = self.build_host_auth_header(vault_handle, request)?;
        let prepared = PreparedEgressRequest {
            method: request.method,
            url: request.url.clone(),
            authority,
            injected_header,
            extra_headers: request.extra_headers.clone(),
            body: request.body.clone(),
            timeout_ms: request.timeout_ms,
            max_response_bytes: request.max_response_bytes,
        };

        let raw_response = self.egress_transport.execute(&prepared)?;

        // Scrub every response header name, header value, and response body
        // through `secretspec 0.22` `RedactionStream` BEFORE returning bytes
        // across the L4-OS boundary. For `BasicAuth`, build a fail-closed,
        // zeroizing secondary redactor for the Base64 credential token.
        let basic_extra_redactor = if request.format == SecretHeaderFormat::BasicAuth {
            let token_bytes = prepared
                .injected_header
                .value_bytes()
                .strip_prefix(b"Basic ")
                .unwrap_or_else(|| prepared.injected_header.value_bytes());
            let secret_token = secretspec::SecretBytes::from_slice(token_bytes);
            Some(Arc::new(
                Redactor::try_from_secret_bytes([secret_token]).map_err(map_secret_error)?,
            ))
        } else {
            None
        };

        let redactor = self.vault.redactor();
        let mut redacted_headers = Vec::with_capacity(raw_response.headers.len());
        for header in raw_response.headers {
            let scrubbed_name_bytes = redact_slice_with(
                header.name.as_bytes(),
                &redactor,
                basic_extra_redactor.as_ref(),
                &mut self.egress_redactions,
            );
            let scrubbed_name = String::from_utf8_lossy(&scrubbed_name_bytes).into_owned();
            let scrubbed_value = redact_slice_with(
                &header.value,
                &redactor,
                basic_extra_redactor.as_ref(),
                &mut self.egress_redactions,
            );
            redacted_headers.push(EgressHeader {
                name: scrubbed_name,
                value: scrubbed_value,
            });
        }

        let mut redacted_body = redact_slice_with(
            &raw_response.body,
            &redactor,
            basic_extra_redactor.as_ref(),
            &mut self.egress_redactions,
        );

        let max_bytes = usize::try_from(request.max_response_bytes).unwrap_or(usize::MAX);
        let truncated = redacted_body.len() > max_bytes;
        if truncated {
            redacted_body.truncate(max_bytes);
        }

        Ok(EgressResponse {
            status: raw_response.status,
            headers: redacted_headers,
            body: redacted_body,
            truncated,
        })
    }

    fn secret_resolve_read_only_bytes(&self, secret: HostSecretId) -> Result<Vec<u8>, IpcError> {
        let Some(&vault_handle) = self.open_secrets.get(&secret) else {
            return Err(IpcError::new(
                IpcErrorCode::StaleHandle,
                "unknown host secret handle",
            ));
        };
        self.vault
            .resolve_handle_bytes_read_only(vault_handle)
            .map(|slice| slice.to_vec())
            .map_err(map_secret_error)
    }

    fn list_bundles(&self) -> Vec<String> {
        self.bundles.list_allowlisted()
    }

    fn load_bundle(
        &mut self,
        name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(HostBundleId, BundleMapping), IpcError> {
        if self.open_bundles.values().any(|mapped| mapped.name == name) {
            return Err(BundleAdmissionError::AlreadyLoaded {
                name: name.to_owned(),
            }
            .into());
        }
        self.tls_policy.ensure_bundle_allowed(name)?;
        let (mapping, image) = self.bundles.admit_and_map(name, expected_sha256)?;
        let id = HostBundleId(self.next_bundle_id);
        self.next_bundle_id = self.next_bundle_id.saturating_add(1);
        self.open_bundles.insert(
            id,
            MappedHostBundle {
                name: name.to_owned(),
                mapping: mapping.clone(),
                image,
            },
        );
        Ok((id, mapping))
    }

    fn unload_bundle(&mut self, bundle: HostBundleId) {
        if let Some(mapped) = self.open_bundles.remove(&bundle) {
            self.bundles
                .release_mapped_bytes(mapped.mapping.mapped_bytes);
        }
    }

    fn io_write_chunk(&mut self, kind: OutputKind, data: &[u8]) -> Result<u64, IpcError> {
        self.output.write_chunk(kind, data)
    }

    fn io_emit_display(
        &mut self,
        items: &[DisplayItem],
        transient_id: Option<&str>,
    ) -> Result<(), IpcError> {
        self.output.emit_display(items, transient_id)
    }

    fn io_flush(&mut self) -> Result<(), IpcError> {
        self.output.flush();
        Ok(())
    }
}

// =============================================================================
// 4. High-Level `HostKernel` Facade
// =============================================================================

/// Unified error type returned by [`HostKernel`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KernelError {
    WarmSession(WarmSessionError),
    Ipc(IpcError),
    Session(SessionError),
    Bundle(BundleAdmissionError),
    PatchFs(String),
    Host(String),
    TurnActive { cell_id: u64 },
    NoActiveTurn,
}

impl fmt::Display for KernelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WarmSession(err) => write!(formatter, "warm session error: {err}"),
            Self::Ipc(err) => write!(formatter, "L4 IPC error: {err}"),
            Self::Session(err) => write!(formatter, "REPL session error: {err}"),
            Self::Bundle(err) => write!(formatter, "dynamic bundle error: {err}"),
            Self::PatchFs(msg) => write!(formatter, "patch-FS error: {msg}"),
            Self::Host(msg) => write!(formatter, "host error: {msg}"),
            Self::TurnActive { cell_id } => {
                write!(
                    formatter,
                    "cancellable turn for cell {cell_id} is already active"
                )
            }
            Self::NoActiveTurn => formatter.write_str("no active cancellable turn"),
        }
    }
}

impl StdError for KernelError {}

impl From<WarmSessionError> for KernelError {
    fn from(error: WarmSessionError) -> Self {
        Self::WarmSession(error)
    }
}

impl From<IpcError> for KernelError {
    fn from(error: IpcError) -> Self {
        Self::Ipc(error)
    }
}

impl From<SessionError> for KernelError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

impl From<BundleAdmissionError> for KernelError {
    fn from(error: BundleAdmissionError) -> Self {
        Self::Bundle(error)
    }
}

/// Complete redacted turn result returned by [`HostKernel::eval_turn`] and
/// [`HostKernel::finish_cancellable_turn`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TurnResult {
    pub response: EvalResponse,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub displays: Vec<CapturedDisplayItem>,
    pub output_budget: OutputBudgetStatus,
    pub session_snapshot: SessionSnapshot,
}

struct ActiveHostTurn {
    lease: TurnLease,
    cell_id: u64,
    code: String,
}

/// High-level Phase 3 Host kernel facade combining [`WarmSessionRegistry`],
/// [`L4Kernel<RuntimeHostBackend>`], `PatchFsEngine<DuckDbPatchGraph>`,
/// `SecretVault` + `RedactionStream`, and [`BundleRegistry`].
pub struct HostKernel {
    session_id: SessionId,
    sessions: WarmSessionRegistry,
    kernel: L4Kernel<RuntimeHostBackend>,
    limits: RunLimits,
    active_turn: Option<ActiveHostTurn>,
    last_output_truncated: bool,
    truncated_cell_count: u64,
    l4os_component: Option<crate::component::LiveL4OsComponent>,
    composed_guest: Option<crate::component::LiveComposedGuest>,
}

impl HostKernel {
    /// Boot a warm Phase 3 Host + L4-OS session, synchronizing bundle
    /// allowlists across [`BundleRegistry`], [`SessionConfig`], and
    /// [`L4KernelConfig`], registering the session in [`WarmSessionRegistry`],
    /// and binding the default DuckDB PatchFS channel.
    pub fn boot(
        sessions: WarmSessionRegistry,
        session_id: Option<SessionId>,
        mut session_config: SessionConfig,
        mut kernel_config: L4KernelConfig,
        backend: RuntimeHostBackend,
    ) -> Result<Self, KernelError> {
        // Verify default PatchFS channel matches initial SessionConfig ChannelBinding.
        let default_info = backend
            .patchfs()
            .get_channel_by_token(backend.default_channel_token())
            .map_err(map_patch_error)?;
        validate_channel_binding_matches_info(&session_config.channel, &default_info)?;

        // Fail closed if caller pinned any bundle digest in `kernel_config` that
        // conflicts with or is absent from the Host `BundleRegistry`.
        let host_digests = backend.bundles().allowlisted_digests();
        for (pinned_name, pinned_sha) in &kernel_config.bundle_allowlist {
            let Some(host_sha) = host_digests.get(pinned_name) else {
                return Err(BundleAdmissionError::NotAllowlisted {
                    name: pinned_name.clone(),
                }
                .into());
            };
            if host_sha != pinned_sha {
                return Err(BundleAdmissionError::DigestMismatch {
                    name: pinned_name.clone(),
                    expected: pinned_sha.clone(),
                    actual: host_sha.clone(),
                }
                .into());
            }
        }
        // Synchronize SHA-256 pinned allowlist from Host BundleRegistry -> L4KernelConfig & SessionConfig.
        for (bundle_name, sha256) in host_digests {
            kernel_config = kernel_config.allow_bundle(&bundle_name, &sha256)?;
            session_config = session_config.allow_bundle(&bundle_name)?;
        }

        let captured_limits = session_config.default_turn_limits.clone();
        let redactor = backend.vault().redactor();
        let id = session_id.unwrap_or_else(SessionId::generate);
        let created = sessions.create_session_with_id(id.clone(), session_config, redactor)?;

        let mut kernel = match L4Kernel::boot(backend, kernel_config) {
            Ok(kernel) => kernel,
            Err(err) => {
                let _ = sessions.close_session(&created.session_id);
                return Err(err.into());
            }
        };

        if let Err(err) = kernel.bind_default_channel(CompartmentId::USER_SPACE) {
            let _ = sessions.close_session(&created.session_id);
            return Err(err.into());
        }

        Ok(Self {
            session_id: created.session_id,
            sessions,
            kernel,
            limits: captured_limits,
            active_turn: None,
            last_output_truncated: false,
            truncated_cell_count: 0,
            l4os_component: None,
            composed_guest: None,
        })
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn sessions(&self) -> &WarmSessionRegistry {
        &self.sessions
    }

    pub fn session_snapshot(&self) -> Result<SessionSnapshot, KernelError> {
        Ok(self.sessions.snapshot(&self.session_id)?)
    }

    pub fn kernel(&self) -> &L4Kernel<RuntimeHostBackend> {
        &self.kernel
    }

    pub fn kernel_mut(&mut self) -> &mut L4Kernel<RuntimeHostBackend> {
        &mut self.kernel
    }

    pub fn tls_policy(&self) -> &crate::net_tls::NetworkTlsPolicy {
        self.kernel.host().tls_policy()
    }

    pub fn fs_acl(&self) -> &PatchFsPathAcl {
        self.kernel.host().fs_acl()
    }

    pub fn set_fs_acl(&mut self, acl: PatchFsPathAcl) {
        self.kernel.host_mut().set_fs_acl(acl);
    }

    /// Whether the most recently completed turn truncated output.
    pub fn output_truncated(&self) -> bool {
        self.last_output_truncated
    }

    /// Monotonic cumulative count of completed turns whose output truncated since boot
    /// including across namespace resets.
    pub fn truncated_cell_count(&self) -> u64 {
        self.truncated_cell_count
    }

    /// Create an immutable PatchFS snapshot on `channel` (defaults to the active channel).
    pub fn create_snapshot(
        &mut self,
        channel: Option<&str>,
        label: Option<String>,
    ) -> Result<SnapshotInfo, KernelError> {
        let target_ch = match channel {
            Some(name) => {
                self.kernel
                    .host()
                    .patchfs()
                    .resolve_channel(name)
                    .map_err(|e| KernelError::PatchFs(e.to_string()))?
                    .id
            }
            None => {
                let tok = self.kernel.host().default_channel_token().to_owned();
                self.kernel
                    .host()
                    .patchfs()
                    .get_channel_by_token(&tok)
                    .map_err(|e| KernelError::PatchFs(e.to_string()))?
                    .id
            }
        };
        self.kernel
            .host_mut()
            .patchfs_mut()
            .create_snapshot(target_ch, label)
            .map_err(|e| KernelError::PatchFs(e.to_string()))
    }

    /// List recorded PatchFS snapshots (optionally scoped to `channel`).
    pub fn list_snapshots(&self, channel: Option<&str>) -> Result<Vec<SnapshotInfo>, KernelError> {
        let ch_id = match channel {
            Some(name) => Some(
                self.kernel
                    .host()
                    .patchfs()
                    .resolve_channel(name)
                    .map_err(|e| KernelError::PatchFs(e.to_string()))?
                    .id,
            ),
            None => None,
        };
        self.kernel
            .host()
            .patchfs()
            .list_snapshots(ch_id)
            .map_err(|e| KernelError::PatchFs(e.to_string()))
    }

    /// Non-destructive CoW snapshot restore by RFC 9562 `snapshot_uuid` string,
    /// preserving DuckDB audit history and honoring this session's [`PatchFsPathAcl`]
    /// when `include_inputs == false`.
    pub fn restore_snapshot(
        &mut self,
        channel: &str,
        snapshot_uuid: &str,
        include_inputs: bool,
    ) -> Result<RestoreSnapshotReport, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        let acl = self.kernel.host().fs_acl().clone();
        restore_snapshot_uuid_on_engine(
            self.kernel.host_mut().patchfs_mut(),
            channel,
            snapshot_uuid,
            Some(&acl),
            include_inputs,
        )
        .map_err(|e| KernelError::PatchFs(e.to_string()))
    }

    /// Non-destructive CoW snapshot restore by numeric `snapshot_id`.
    pub fn restore_snapshot_by_id(
        &mut self,
        channel: &str,
        snapshot_id: u64,
        include_inputs: bool,
    ) -> Result<RestoreSnapshotReport, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        let acl = self.kernel.host().fs_acl().clone();
        restore_snapshot_by_id_on_engine(
            self.kernel.host_mut().patchfs_mut(),
            channel,
            snapshot_id,
            Some(&acl),
            include_inputs,
        )
        .map_err(|e| KernelError::PatchFs(e.to_string()))
    }

    /// Algebraically unapply a recorded PatchFS [`ChangeId`] on `channel`,
    /// preserving DuckDB audit history and enforcing this session's [`PatchFsPathAcl`].
    pub fn unapply_change(
        &mut self,
        channel: &str,
        change_id: ChangeId,
    ) -> Result<UnapplyOutcome, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        let acl = self.kernel.host().fs_acl().clone();
        self.kernel
            .host_mut()
            .patchfs_mut()
            .unapply_change_on_channel_with_acl(channel, change_id, &acl)
            .map_err(|e| KernelError::PatchFs(e.to_string()))
    }

    /// Convenience helper accepting a hex-encoded PatchFS [`ChangeId`].
    pub fn unapply_change_hex(
        &mut self,
        channel: &str,
        change_id_hex: &str,
    ) -> Result<UnapplyOutcome, KernelError> {
        let cid = ChangeId::from_hex(change_id_hex).map_err(|e| {
            KernelError::PatchFs(format!("invalid change_id {change_id_hex:?}: {e}"))
        })?;
        self.unapply_change(channel, cid)
    }

    pub fn http_broker(&self) -> &Arc<Mutex<crate::net_http::HostHttpBroker>> {
        self.kernel.host().http_broker()
    }

    pub fn set_http_rules(
        &mut self,
        rules: Vec<crate::net_http::HttpRule>,
    ) -> Result<(), KernelError> {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.set_rules(rules).map_err(KernelError::Ipc)
    }

    pub fn enable_http_rules(
        &mut self,
        rules: Vec<crate::net_http::HttpRule>,
    ) -> Result<(), KernelError> {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.enable_rules(rules).map_err(KernelError::Ipc)?;
        let updated_policy = broker.policy().clone();
        drop(broker);
        self.kernel.host_mut().tls_policy = updated_policy;
        Ok(())
    }

    pub fn http_rules(&self) -> Vec<crate::net_http::HttpRule> {
        let broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.rules().to_vec()
    }

    pub fn clear_http_rules(&mut self) {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.clear_rules();
    }

    pub fn register_http_credential_provider(
        &mut self,
        provider: Arc<dyn crate::net_http::HttpCredentialProvider>,
    ) -> Result<(), String> {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker
            .register_credential_provider(provider)
            .map_err(|e| e.message)
    }

    pub fn clear_http_credential_providers(&mut self) {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.clear_credential_providers();
    }

    pub fn set_http_approval_callback(&mut self, cb: crate::net_http::HttpApprovalCallback) {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.set_approval_callback(cb);
    }

    pub fn clear_http_approval_callback(&mut self) {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.clear_approval_callback();
    }

    pub fn http_audit_log(&self) -> Vec<crate::net_http::HttpEgressAuditEntry> {
        let broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.audit_log().to_vec()
    }

    pub fn http_audit_log_json(&self) -> String {
        let broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.audit_log_json()
    }

    pub fn clear_http_audit_log(&mut self) {
        let mut broker = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        broker.clear_audit_log();
    }

    /// Apply declarative `[http_policy]` and `[[http_rules]]` from `parru.toml` /
    /// `[tool.parru]` directly onto this kernel's HTTP broker.
    pub fn apply_env_toml(
        &mut self,
        env_toml: &crate::uv_env::ParruEnvToml,
    ) -> Result<(), KernelError> {
        let updated_policy = {
            let mut broker = self
                .kernel
                .host()
                .http_broker()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            apply_env_toml_to_http_broker(&mut broker, env_toml).map_err(KernelError::Host)?;
            broker.policy().clone()
        };
        self.kernel.host_mut().tls_policy = updated_policy;
        Ok(())
    }

    /// Register a bounded Gate 2A host-function callback handler.
    pub fn set_host_function_handler(&mut self, handler: HostFunctionHandler) {
        self.kernel
            .host()
            .host_functions()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_handler(handler);
    }

    /// Register an allowlist-scoped Gate 2A host-function callback handler.
    pub fn set_host_function_handler_with_names(
        &mut self,
        handler: HostFunctionHandler,
        allowed_names: impl IntoIterator<Item = String>,
    ) -> Result<(), KernelError> {
        self.kernel
            .host()
            .host_functions()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_handler_with_names(handler, allowed_names)
            .map_err(KernelError::Host)
    }

    /// Clear any registered Gate 2A host-function callback handler (fail-closed).
    pub fn clear_host_function_handler(&mut self) {
        self.kernel
            .host()
            .host_functions()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub fn host_function_names(&self) -> Vec<String> {
        self.kernel
            .host()
            .host_functions()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .function_names()
    }

    /// Invoke a registered Gate 2A host-function callback with `1 MiB` request/response
    /// caps and dual secret redaction (`SecretVault` + `HostHttpBroker` extra redactor).
    pub fn invoke_host_function(&self, name: &str, payload: &str) -> Result<String, KernelError> {
        if payload.len() > MAX_HOST_FUNCTION_REQUEST_BYTES {
            return Err(KernelError::Ipc(IpcError::new(
                IpcErrorCode::BudgetExceeded,
                format!(
                    "host function request payload ({} bytes) exceeds {MAX_HOST_FUNCTION_REQUEST_BYTES} byte cap",
                    payload.len()
                ),
            )));
        }
        let handler = {
            let reg = self
                .kernel
                .host()
                .host_functions()
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reg.resolve_handler(name).map_err(|_| {
                KernelError::Ipc(IpcError::new(
                    IpcErrorCode::PolicyDenied,
                    format!("host function {name:?} is not registered or allowlisted"),
                ))
            })?
        };
        let extra = self
            .kernel
            .host()
            .http_broker()
            .lock()
            .ok()
            .and_then(|b| b.current_extra_redactor());
        let primary = self.kernel.host().vault().redactor();
        let scrub = |raw: &[u8]| -> String {
            let pass1 = primary.redact_bytes(raw);
            let final_bytes = match &extra {
                Some(er) => er.redact_bytes(&pass1),
                None => pass1,
            };
            String::from_utf8_lossy(&final_bytes).into_owned()
        };
        let res =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (handler)(name, payload)))
                .map_err(|_| KernelError::Host("host function callback panicked".to_owned()))?;
        match res {
            Ok(resp) => {
                if resp.len() > MAX_HOST_FUNCTION_RESPONSE_BYTES {
                    return Err(KernelError::Ipc(IpcError::new(
                        IpcErrorCode::BudgetExceeded,
                        format!(
                            "host function response payload ({} bytes) exceeds {MAX_HOST_FUNCTION_RESPONSE_BYTES} byte cap",
                            resp.len()
                        ),
                    )));
                }
                Ok(scrub(resp.as_bytes()))
            }
            Err(err_msg) => Err(KernelError::Host(scrub(err_msg.as_bytes()))),
        }
    }

    /// Return a complete, value-free structured summary of ALL active session
    /// permissions (FS ACL, HTTP rules/providers, limits, durability, host functions).
    pub fn describe_permissions(&self) -> SessionPermissionsSummary {
        let host = self.kernel.host();
        let channel = host
            .patchfs()
            .get_channel_by_token(host.default_channel_token())
            .map(|info| info.name)
            .unwrap_or_else(|_| "main".to_owned());
        let durability_mode = host.patchfs().durability_mode().as_str().to_owned();
        let max_workspace_bytes = host.patchfs().max_workspace_bytes();
        let filesystem = host.fs_acl().describe_rules();
        let http = host
            .http_broker()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .describe_permissions();
        let (host_functions, host_function_handler_registered) = {
            let reg = host
                .host_functions()
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (reg.function_names(), reg.is_registered())
        };
        SessionPermissionsSummary {
            channel,
            durability_mode,
            filesystem,
            http,
            limits: SessionPermissionsLimits {
                memory_limit_bytes: self.limits.memory_bytes_total,
                backing_capacity_bytes: parru_vm_alloc::MemoryBackingConfig::default()
                    .capacity_bytes,
                turn_timeout_ms: Some(
                    u64::try_from(self.limits.wall_time.as_millis()).unwrap_or(u64::MAX),
                ),
                fuel_enabled: true,
                turn_fuel: self.limits.fuel,
                max_output_bytes: self.limits.output_bytes_total,
                max_workspace_bytes,
                allow_unsigned_guest_dlopen: false,
            },
            host_functions,
            host_function_handler_registered,
        }
    }

    /// Serialize [`Self::describe_permissions`] as canonical JSON (zero secret values).
    pub fn describe_permissions_json(&self) -> String {
        self.describe_permissions().to_json_string()
    }

    pub fn virtual_pty(&self) -> &crate::virtual_pty::VirtualPty {
        self.kernel.host().virtual_pty()
    }

    pub fn virtual_pty_mut(&mut self) -> &mut crate::virtual_pty::VirtualPty {
        self.kernel.host_mut().virtual_pty_mut()
    }

    pub fn set_virtual_pty_policy(&mut self, policy: crate::virtual_pty::VirtualPtyPolicy) {
        self.kernel.host_mut().set_virtual_pty_policy(policy);
    }

    /// Attach an already-instantiated live `wasm64` `l4-os-component.wasm`.
    pub fn attach_l4os_component(&mut self, component: crate::component::LiveL4OsComponent) {
        self.l4os_component = Some(component);
    }

    /// Instantiate and attach a live `wasm64` `l4-os-component.wasm` from disk
    /// under the strict non-POSIX WASI `0.3.3` runtime profile.
    pub fn attach_l4os_component_file(&mut self, path: &Path) -> Result<(), KernelError> {
        let rt = crate::component::ComponentRuntime::new().map_err(KernelError::Host)?;
        let live = rt.instantiate_file(path).map_err(KernelError::Host)?;
        self.l4os_component = Some(live);
        Ok(())
    }

    /// Return a cloneable handle to the attached live `l4-os-component.wasm`, if any.
    pub fn l4os_component(&self) -> Option<crate::component::LiveL4OsComponent> {
        self.l4os_component.clone()
    }

    /// Whether a live `wasm64` `l4-os-component.wasm` is attached to this kernel.
    pub fn l4os_component_attached(&self) -> bool {
        self.l4os_component.is_some()
    }

    /// Attach an already-instantiated two-compartment `parru-guest.wasm`.
    pub fn attach_composed_guest(&mut self, guest: crate::component::LiveComposedGuest) {
        self.composed_guest = Some(guest);
    }

    /// Instantiate and attach a `wac plug`-composed `parru-guest.wasm` from disk
    /// under the strict non-POSIX WASI `0.3.3` runtime profile.
    pub fn attach_composed_guest_file(&mut self, path: &Path) -> Result<(), KernelError> {
        let rt = crate::component::ComponentRuntime::new().map_err(KernelError::Host)?;
        let live = rt
            .instantiate_composed_guest_file(path)
            .map_err(KernelError::Host)?;
        self.composed_guest = Some(live);
        Ok(())
    }

    /// Return a cloneable handle to the attached two-compartment guest, if any.
    pub fn composed_guest(&self) -> Option<crate::component::LiveComposedGuest> {
        self.composed_guest.clone()
    }

    /// Whether a live two-compartment `parru-guest.wasm` is attached to this kernel.
    pub fn composed_guest_attached(&self) -> bool {
        self.composed_guest.is_some()
    }

    /// Invoke the live `parru:l4/diagnostic-os@0.3.0` probe on the attached `wasm64` guest.
    pub fn l4os_probe(
        &self,
        payload_len: u32,
    ) -> Result<crate::component::L4OsProbeReport, KernelError> {
        let live = self
            .l4os_component
            .as_ref()
            .ok_or_else(|| KernelError::Host("l4-os-component.wasm is not attached".to_owned()))?;
        live.probe(payload_len).map_err(KernelError::Host)
    }

    /// Snapshot live warm-session telemetry (`parru:repl/session.telemetry`).
    pub fn telemetry(&self, cpython_objects_tracked: u64) -> SessionTelemetry {
        self.kernel.telemetry(cpython_objects_tracked)
    }

    /// Fork an existing PatchFS channel in O(1) via DuckDB, returning its
    /// [`ChannelInfo`] (including the new opaque token ready for guest binding).
    pub fn fork_channel(
        &mut self,
        parent_token: &str,
        new_name: &str,
        access: OsAccessMode,
    ) -> Result<ChannelInfo, KernelError> {
        let parent = self
            .kernel
            .host()
            .patchfs()
            .get_channel_by_token(parent_token)
            .map_err(|err| KernelError::PatchFs(err.to_string()))?;
        self.kernel
            .host_mut()
            .patchfs_mut()
            .fork_channel(parent.id, new_name, access)
            .map_err(|err| KernelError::PatchFs(err.to_string()))
    }

    /// Rebind an idle warm session to a different PatchFS channel (backing host
    /// IPython `%parru_channel` or explicit FastMCP channel switches).
    ///
    /// Validates `binding` against the target PatchFS channel's exact name and
    /// access mode and commits the kernel rebind BEFORE updating
    /// [`WarmSessionRegistry`] (rolling back on error) so the two can never
    /// split-brain.
    pub fn rebind_channel(
        &mut self,
        binding: ChannelBinding,
        channel_token: &str,
    ) -> Result<SessionSnapshot, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        binding.validate()?;
        let target_info = self
            .kernel
            .host()
            .patchfs()
            .get_channel_by_token(channel_token)
            .map_err(map_patch_error)?;
        validate_channel_binding_matches_info(&binding, &target_info)?;

        let previous_token = self.kernel.host().default_channel_token().to_owned();
        let _ = self
            .kernel
            .bind_channel(CompartmentId::USER_SPACE, channel_token)?;
        if let Err(err) = self
            .kernel
            .host_mut()
            .set_default_channel_token(channel_token)
        {
            let _ = self
                .kernel
                .bind_channel(CompartmentId::USER_SPACE, &previous_token);
            return Err(err.into());
        }

        match self.sessions.rebind_channel(&self.session_id, binding) {
            Ok(snapshot) => Ok(snapshot),
            Err(err) => {
                let _ = self
                    .kernel
                    .host_mut()
                    .set_default_channel_token(&previous_token);
                let _ = self
                    .kernel
                    .bind_channel(CompartmentId::USER_SPACE, &previous_token);
                Err(err.into())
            }
        }
    }

    /// Admit, SHA-256 verify, map, and record a dynamic Wasm64 bundle across
    /// BOTH `L4Kernel` and `WarmSessionRegistry`.
    pub fn load_bundle(
        &mut self,
        name: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(CapHandle, BundleMapping), KernelError> {
        let handle = self
            .kernel
            .load_bundle(CompartmentId::USER_SPACE, name, expected_sha256)?;
        let mapping = self.kernel.bundle_info(CompartmentId::USER_SPACE, handle)?;
        if let Err(err) = self.sessions.attach_bundle(&self.session_id, name) {
            let _ = self.kernel.revoke_handle(CompartmentId::USER_SPACE, handle);
            return Err(err.into());
        }
        Ok((handle, mapping))
    }

    /// Execute a full warm REPL turn synchronously inside a drop-safe
    /// [`TurnLease`], flushing all captured output through Host
    /// [`RedactionStream`] and synchronizing loaded bundles into
    /// [`WarmSessionRegistry`].
    pub fn eval_turn<E: ReplExecutor<RuntimeHostBackend>>(
        &mut self,
        executor: &mut E,
        request: EvalRequest,
        turn_limits: Option<RunLimits>,
        expected_channel: Option<&ChannelBinding>,
    ) -> Result<TurnResult, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        let lease = self
            .sessions
            .begin_turn(&self.session_id, turn_limits, expected_channel)?;
        let output_limit = lease.limits().output_bytes_total as u64;
        self.kernel.reset_turn_output_budget(Some(output_limit));
        self.kernel.host_mut().reset_cancel_token();
        self.kernel.host_mut().output_mut().begin_turn(output_limit);

        let eval_result = self.kernel.eval_cell(executor, request);
        let (stdout, stderr, displays, mut output_budget) =
            self.kernel.host_mut().output_mut().finish_turn();
        if self.kernel.output_budget_tripped() {
            output_budget.truncated = true;
        }
        let output_bytes = total_captured_output_bytes(&stdout, &stderr, &displays);

        // Synchronize any bundles loaded by user-space during this cell.
        for loaded_name in self.kernel.telemetry(0).loaded_bundles {
            let _ = self.sessions.attach_bundle(&self.session_id, &loaded_name);
        }

        let fuel_consumed = self.kernel.last_cell_fuel_consumed();
        match eval_result {
            Ok(response) => {
                self.last_output_truncated = output_budget.truncated;
                if output_budget.truncated {
                    self.truncated_cell_count = self.truncated_cell_count.saturating_add(1);
                }
                let outcome = if response.cancelled {
                    TurnOutcome::CancelledNonDestructive {
                        fuel_consumed,
                        output_bytes,
                    }
                } else {
                    TurnOutcome::Completed {
                        fuel_consumed,
                        output_bytes,
                    }
                };
                let session_snapshot = lease.complete(outcome)?;
                Ok(TurnResult {
                    response,
                    stdout,
                    stderr,
                    displays,
                    output_budget,
                    session_snapshot,
                })
            }
            Err(session_err) => {
                match session_err.code {
                    SessionErrorCode::MemoryExhausted => {
                        let _ = lease.complete(TurnOutcome::HardLimitTripped {
                            kind: RunFailureKind::MemoryLimitExceeded,
                            fuel_consumed,
                            output_bytes,
                        });
                    }
                    SessionErrorCode::Cancelled => {
                        let _ = lease.complete(TurnOutcome::CancelledNonDestructive {
                            fuel_consumed,
                            output_bytes,
                        });
                    }
                    _ => {
                        // Drop lease cleanly so protocol errors do not inflate `turns_completed`.
                        drop(lease);
                    }
                }
                Err(session_err.into())
            }
        }
    }

    /// Begin a step-driven cancellable warm turn (paired with
    /// [`Self::cancel_active_turn`] and [`Self::finish_cancellable_turn`]).
    pub fn begin_cancellable_turn(
        &mut self,
        request: &EvalRequest,
        turn_limits: Option<RunLimits>,
        expected_channel: Option<&ChannelBinding>,
    ) -> Result<parru_l4os::ActiveCellInfo, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        let lease = self
            .sessions
            .begin_turn(&self.session_id, turn_limits, expected_channel)?;
        let output_limit = lease.limits().output_bytes_total as u64;
        self.kernel.reset_turn_output_budget(Some(output_limit));
        self.kernel.host_mut().reset_cancel_token();
        self.kernel.host_mut().output_mut().begin_turn(output_limit);

        let active_cell = match self.kernel.begin_cell(request) {
            Ok(info) => info,
            Err(err) => {
                drop(lease);
                return Err(err.into());
            }
        };
        self.active_turn = Some(ActiveHostTurn {
            lease,
            cell_id: request.cell_id,
            code: request.code.clone(),
        });
        Ok(active_cell)
    }

    /// Propagate non-destructive host cancellation (`Ctrl+C`) simultaneously to:
    /// 1. [`WarmSessionRegistry::cancel_active_turn`] (per-turn token + Wasmtime epoch bump),
    /// 2. [`parru_os::CancellationToken::cancel`] (aborting in-flight PatchFS I/O cleanly), and
    /// 3. [`L4Kernel::cancel`] (waking parked cooperative tasks with `WakeReason::Interrupted`).
    ///
    /// Preserves warm `Store`, interpreter variables, loaded bundles, and committed PatchFS state.
    pub fn cancel_active_turn(
        &mut self,
        cell_id: Option<u64>,
    ) -> Result<CancelDisposition, KernelError> {
        let disposition = self.kernel.cancel(cell_id)?;
        if disposition == CancelDisposition::Signalled {
            self.kernel.host().cancel_token().cancel();
            let _ = self.sessions.cancel_active_turn(&self.session_id)?;
        }
        Ok(disposition)
    }

    /// Complete a step-driven cancellable turn started via [`Self::begin_cancellable_turn`].
    pub fn finish_cancellable_turn(
        &mut self,
        outcome: CellExecutionOutcome,
    ) -> Result<TurnResult, KernelError> {
        let Some(active) = self.active_turn.take() else {
            return Err(KernelError::NoActiveTurn);
        };
        let response = self.kernel.finish_cell(&active.code, outcome)?;
        let fuel_consumed = self.kernel.last_cell_fuel_consumed();
        let (stdout, stderr, displays, mut output_budget) =
            self.kernel.host_mut().output_mut().finish_turn();
        if self.kernel.output_budget_tripped() {
            output_budget.truncated = true;
        }
        let output_bytes = total_captured_output_bytes(&stdout, &stderr, &displays);

        self.last_output_truncated = output_budget.truncated;
        if output_budget.truncated {
            self.truncated_cell_count = self.truncated_cell_count.saturating_add(1);
        }

        for loaded_name in self.kernel.telemetry(0).loaded_bundles {
            let _ = self.sessions.attach_bundle(&self.session_id, &loaded_name);
        }

        let turn_outcome = if response.cancelled {
            TurnOutcome::CancelledNonDestructive {
                fuel_consumed,
                output_bytes,
            }
        } else {
            TurnOutcome::Completed {
                fuel_consumed,
                output_bytes,
            }
        };
        let session_snapshot = active.lease.complete(turn_outcome)?;
        Ok(TurnResult {
            response,
            stdout,
            stderr,
            displays,
            output_budget,
            session_snapshot,
        })
    }

    /// Live completion query forwarded cleanly through `L4Kernel`.
    pub fn complete<E: ReplExecutor<RuntimeHostBackend>>(
        &self,
        executor: &E,
        code: &str,
        cursor_byte_offset: u32,
    ) -> Result<CompletionResult, KernelError> {
        Ok(self.kernel.complete(executor, code, cursor_byte_offset)?)
    }

    /// Live object introspection (`?` / `??`) forwarded cleanly through `L4Kernel`.
    pub fn inspect<E: ReplExecutor<RuntimeHostBackend>>(
        &self,
        executor: &E,
        expression: &str,
        detail: InspectDetail,
    ) -> Result<InspectResult, KernelError> {
        Ok(self.kernel.inspect(executor, expression, detail)?)
    }

    /// Reset warm interpreter state, scratch arena, and/or dynamic bundles while
    /// keeping the warm session alive (`%parru_reset`).
    pub fn reset_warm_state<E: ReplExecutor<RuntimeHostBackend>>(
        &mut self,
        executor: &mut E,
        options: ResetOptions,
    ) -> Result<SessionSnapshot, KernelError> {
        if let Some(active) = &self.active_turn {
            return Err(KernelError::TurnActive {
                cell_id: active.cell_id,
            });
        }
        self.kernel.reset_state(executor, options)?;
        self.last_output_truncated = false;
        let surviving_bundles = self.kernel.telemetry(0).loaded_bundles;
        let mut snapshot = self.sessions.reset_session(&self.session_id)?;
        if !options.unload_dynamic_bundles {
            for bundle_name in surviving_bundles {
                snapshot = self
                    .sessions
                    .attach_bundle(&self.session_id, &bundle_name)?;
            }
        }
        Ok(snapshot)
    }

    /// Cleanly revoke all user-space capabilities and close the session in
    /// [`WarmSessionRegistry`].
    pub fn close(mut self) -> Result<SessionSnapshot, KernelError> {
        drop(self.active_turn.take());
        let _ = self
            .kernel
            .revoke_compartment_handles(CompartmentId::USER_SPACE);
        Ok(self.sessions.close_session(&self.session_id)?)
    }
}

// =============================================================================
// Helpers (Error Mapping, Authority Extraction, Base64, Host Entropy)
// =============================================================================

fn validate_channel_binding_matches_info(
    binding: &ChannelBinding,
    info: &ChannelInfo,
) -> Result<(), IpcError> {
    if info.name != binding.channel_name {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            format!(
                "channel token resolves to {:?}, which does not match ChannelBinding {:?}",
                info.name, binding.channel_name
            ),
        ));
    }
    let info_read_only = info.access == OsAccessMode::ReadOnly;
    if info_read_only != binding.read_only {
        return Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            format!(
                "channel token access mode (read_only={info_read_only}) does not match ChannelBinding (read_only={})",
                binding.read_only
            ),
        ));
    }
    Ok(())
}

fn total_captured_output_bytes(
    stdout: &[u8],
    stderr: &[u8],
    displays: &[CapturedDisplayItem],
) -> usize {
    let display_bytes = displays
        .iter()
        .flat_map(|item| item.items.iter())
        .fold(0usize, |acc, entry| acc.saturating_add(entry.data.len()));
    stdout
        .len()
        .saturating_add(stderr.len())
        .saturating_add(display_bytes)
}

fn is_forbidden_host_egress_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("keep-alive")
}

fn redact_slice_with(
    input: &[u8],
    primary: &Arc<Redactor>,
    extra: Option<&Arc<Redactor>>,
    counter: &mut u64,
) -> Vec<u8> {
    let mut stream = RedactionStream::new(Arc::clone(primary));
    let mut out = Vec::with_capacity(input.len());
    stream.write_chunk(input, &mut out);
    stream.end_region(&mut out);
    *counter = counter.saturating_add(stream.redactions() as u64);

    if let Some(extra_redactor) = extra {
        let mut extra_stream = RedactionStream::new(Arc::clone(extra_redactor));
        let mut scrubbed = Vec::with_capacity(out.len());
        extra_stream.write_chunk(&out, &mut scrubbed);
        extra_stream.end_region(&mut scrubbed);
        *counter = counter.saturating_add(extra_stream.redactions() as u64);
        out = scrubbed;
    }
    out
}

fn seed_host_entropy() -> [u8; 32] {
    let mut seed = [0u8; 32];
    if let Ok(mut urandom) = File::open("/dev/urandom")
        && urandom.read_exact(&mut seed).is_ok()
    {
        return seed;
    }
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.update(nanos.to_le_bytes());
    hasher.finalize().into()
}

fn map_os_access(access: OsAccessMode) -> L4AccessMode {
    match access {
        OsAccessMode::ReadOnly => L4AccessMode::ReadOnly,
        OsAccessMode::ReadWrite => L4AccessMode::ReadWrite,
    }
}

fn map_node_stat(stat: &NodeStat) -> FsStat {
    FsStat {
        kind: match stat.kind {
            PatchNodeKind::ByteStream => L4NodeKind::ByteStream,
            PatchNodeKind::Directory => L4NodeKind::Directory,
        },
        byte_length: stat.byte_length,
        latest_change: *stat.latest_change.as_bytes(),
        modified_unix_nanos: stat.modified_unix_ns,
        has_conflicts: stat.has_conflicts,
    }
}

fn map_patch_error(err: PatchError) -> IpcError {
    let code = match err.code() {
        PatchErrorCode::AccessDenied => IpcErrorCode::AccessDenied,
        PatchErrorCode::AlreadyExists => IpcErrorCode::AlreadyExists,
        PatchErrorCode::Cancelled => IpcErrorCode::Cancelled,
        PatchErrorCode::Conflict => IpcErrorCode::Conflict,
        PatchErrorCode::Corrupt | PatchErrorCode::Storage => IpcErrorCode::Internal,
        PatchErrorCode::InvalidInput
        | PatchErrorCode::InvalidRevision
        | PatchErrorCode::Overflow => IpcErrorCode::InvalidInput,
        PatchErrorCode::IsDirectory => IpcErrorCode::IsDirectory,
        PatchErrorCode::NotDirectory => IpcErrorCode::NotDirectory,
        PatchErrorCode::NotEmpty => IpcErrorCode::NotEmpty,
        PatchErrorCode::NotFound => IpcErrorCode::NotFound,
        PatchErrorCode::QuotaExceeded => IpcErrorCode::QuotaExceeded,
        PatchErrorCode::ReadOnly => IpcErrorCode::ReadOnly,
        PatchErrorCode::StaleHandle => IpcErrorCode::StaleHandle,
        PatchErrorCode::Unsupported => IpcErrorCode::Unsupported,
    };
    IpcError::new(code, err.to_string())
}

fn map_secret_error(err: SecretError) -> IpcError {
    let code = match err {
        SecretError::SecretNotFound { .. } => IpcErrorCode::NotFound,
        SecretError::UnknownHandle(_) => IpcErrorCode::StaleHandle,
        SecretError::ReadOnlyBytesDenied { .. }
        | SecretError::AsPathDenied { .. }
        | SecretError::GenerationDenied { .. }
        | SecretError::HeaderInjectionDenied { .. } => IpcErrorCode::PolicyDenied,
        SecretError::InvalidProfileName
        | SecretError::InvalidSecretName { .. }
        | SecretError::DuplicateSecretName { .. }
        | SecretError::InvalidHeaderName
        | SecretError::InvalidHeaderValue
        | SecretError::InvalidTemplate
        | SecretError::UnknownTemplateBinding { .. } => IpcErrorCode::InvalidInput,
        SecretError::Provider(_) => IpcErrorCode::Internal,
    };
    IpcError::new(code, err.to_string())
}

fn extract_host_authority(url: &str) -> Result<String, IpcError> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "egress URL contains control, whitespace, or backslash characters",
        ));
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::InvalidInput,
                "egress URL must use https:// or http:// scheme",
            )
        })?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "egress URL authority is empty or contains userinfo",
        ));
    }
    if let Some(bracket_rest) = authority.strip_prefix('[') {
        let Some(close_idx) = bracket_rest.find(']') else {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "unterminated IPv6 host in egress URL",
            ));
        };
        let ipv6 = &bracket_rest[..close_idx];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err(IpcError::new(
                IpcErrorCode::InvalidInput,
                "invalid IPv6 host in egress URL",
            ));
        }
        let after = &bracket_rest[close_idx + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(IpcError::new(
                    IpcErrorCode::InvalidInput,
                    "invalid port delimiter after IPv6 host",
                ));
            };
            validate_host_port(port_str)?;
        }
        return Ok(authority.to_ascii_lowercase());
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "invalid hostname in egress URL",
        ));
    }
    if let Some(port_str) = port_opt {
        validate_host_port(port_str)?;
    }
    Ok(authority.to_ascii_lowercase())
}

fn validate_host_port(port_str: &str) -> Result<u16, IpcError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "invalid numeric port in egress URL",
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| IpcError::new(IpcErrorCode::InvalidInput, "port out of range"))?;
    if port == 0 {
        return Err(IpcError::new(
            IpcErrorCode::InvalidInput,
            "port 0 is forbidden in egress URL",
        ));
    }
    Ok(port)
}

fn encode_base64_into(input: &[u8], out: &mut Vec<u8>) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    out.reserve(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(TABLE[(n & 0x3f) as usize]);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(b'=');
            out.push(b'=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(TABLE[((n >> 6) & 0x3f) as usize]);
            out.push(b'=');
        }
        _ => {}
    }
}

// =============================================================================
// 5. Comprehensive End-to-End Integration Tests & Microbenchmarks
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use parru_l4os::{CapKind, CompletionItem, CompletionKind, UserSyscallGate, WakeReason};
    use parru_os::patchfs::PatchFsConfig;
    use std::hint::black_box;
    use std::os::unix::fs::symlink;
    use std::sync::Mutex;
    use tempfile::TempDir;
    use wasmtime::Engine;

    use crate::engine_config;
    use crate::secrets::{InMemorySecretProvider, SecretPolicy, SecretPolicyEntry};
    use crate::warm_session::{SessionClientKind, SessionState};

    /// Recording in-process egress transport verifying Host-side header injection
    /// while echoing secret material in headers & body to test `RedactionStream`.
    struct EchoingEgressTransport {
        seen_headers: Mutex<Vec<(String, String, Vec<u8>)>>,
        echo_secret_in_response: bool,
    }

    impl EchoingEgressTransport {
        fn new(echo_secret_in_response: bool) -> Self {
            Self {
                seen_headers: Mutex::new(Vec::new()),
                echo_secret_in_response,
            }
        }

        fn seen(&self) -> Vec<(String, String, Vec<u8>)> {
            self.seen_headers.lock().unwrap().clone()
        }
    }

    impl EgressTransport for EchoingEgressTransport {
        fn execute(&self, request: &PreparedEgressRequest) -> Result<RawEgressResponse, IpcError> {
            let injected_name = request.injected_header.name().to_owned();
            let injected_val = request.injected_header.value_bytes().to_vec();
            self.seen_headers.lock().unwrap().push((
                request.authority.clone(),
                injected_name,
                injected_val.clone(),
            ));

            let (headers, body) = if self.echo_secret_in_response {
                (
                    vec![EgressHeader {
                        name: "x-echo-auth".to_owned(),
                        value: injected_val.clone(),
                    }],
                    [
                        b"upstream-ack:".as_slice(),
                        injected_val.as_slice(),
                        b":done",
                    ]
                    .concat(),
                )
            } else {
                (vec![], b"ok".to_vec())
            };

            Ok(RawEgressResponse {
                status: 200,
                headers,
                body,
            })
        }
    }

    /// Minimal warm guest REPL executor exercising PatchFS, Secrets, Bundles,
    /// Output Redaction, and Scratch Arena reclamation through `UserSyscallGate`.
    struct Phase3GuestRepl {
        vars: BTreeMap<String, String>,
        scratch_arena: parru_l4os::ArenaId,
        stdout_cap: Option<CapHandle>,
        stderr_cap: Option<CapHandle>,
    }

    impl Phase3GuestRepl {
        fn new(scratch_arena: parru_l4os::ArenaId) -> Self {
            Self {
                vars: BTreeMap::new(),
                scratch_arena,
                stdout_cap: None,
                stderr_cap: None,
            }
        }

        fn ensure_outputs(
            &mut self,
            gate: &mut UserSyscallGate<'_, RuntimeHostBackend>,
        ) -> Result<(CapHandle, CapHandle), IpcError> {
            let out = match self.stdout_cap {
                Some(h) => h,
                None => {
                    let h = gate.open_output(OutputKind::Stdout)?;
                    self.stdout_cap = Some(h);
                    h
                }
            };
            let err = match self.stderr_cap {
                Some(h) => h,
                None => {
                    let h = gate.open_output(OutputKind::Stderr)?;
                    self.stderr_cap = Some(h);
                    h
                }
            };
            Ok((out, err))
        }
    }

    impl ReplExecutor<RuntimeHostBackend> for Phase3GuestRepl {
        fn eval(
            &mut self,
            gate: &mut UserSyscallGate<'_, RuntimeHostBackend>,
            request: &EvalRequest,
        ) -> Result<CellExecutionOutcome, SessionError> {
            let _scratch = gate.arena_alloc(self.scratch_arena, 512, 64)?;
            let (stdout, stderr) = self.ensure_outputs(gate)?;

            let code = request.code.trim();
            if let Some(rest) = code.strip_prefix("set ") {
                let (k, v) = rest.split_once('=').ok_or_else(|| {
                    SessionError::new(SessionErrorCode::InvalidInput, "expected set k=v")
                })?;
                self.vars.insert(k.trim().to_owned(), v.trim().to_owned());
                return Ok(CellExecutionOutcome::ok(Some(v.trim().to_owned())));
            }
            if let Some(name) = code.strip_prefix("get ") {
                let val = self.vars.get(name.trim()).cloned();
                return Ok(CellExecutionOutcome::ok(val));
            }
            if let Some(rest) = code.strip_prefix("write_file ") {
                let (path, content) = rest.split_once(':').ok_or_else(|| {
                    SessionError::new(SessionErrorCode::InvalidInput, "expected write_file p:body")
                })?;
                let h = gate.fs_open(path.as_bytes(), L4AccessMode::ReadWrite, true, false)?;
                let receipt = gate.fs_stream_append(h, content.as_bytes(), Some("cell-write"))?;
                gate.revoke_handle(h)?;
                return Ok(CellExecutionOutcome::ok(Some(format!(
                    "len={}",
                    receipt.new_byte_length
                ))));
            }
            if let Some(path) = code.strip_prefix("read_file ") {
                let h = gate.fs_open(path.as_bytes(), L4AccessMode::ReadOnly, false, false)?;
                let bytes = gate.fs_stream_read_range(h, 0, 4096)?;
                gate.revoke_handle(h)?;
                return Ok(CellExecutionOutcome::ok(Some(
                    String::from_utf8_lossy(&bytes).into_owned(),
                )));
            }
            if let Some(msg) = code.strip_prefix("split_print ") {
                // Deliberately emit output 3 bytes at a time to stress RedactionStream chunking.
                // Output budget overflow truncates remaining stream output non-fatally (matching
                // `SandboxReplExecutor` and live CPython guests).
                let mut emit = || -> Result<(), IpcError> {
                    for chunk in msg.as_bytes().chunks(3) {
                        gate.stream_write(stdout, chunk)?;
                    }
                    gate.stream_write(stderr, b"err:")?;
                    for chunk in msg.as_bytes().chunks(4) {
                        gate.stream_write(stderr, chunk)?;
                    }
                    gate.stream_emit_display(
                        stdout,
                        &[DisplayItem {
                            mime_type: "text/plain".to_owned(),
                            data: format!("display:{msg}").into_bytes(),
                        }],
                        Some("disp-1"),
                    )?;
                    Ok(())
                };
                if let Err(err) = emit()
                    && err.code != IpcErrorCode::BudgetExceeded
                {
                    return Err(err.into());
                }
                gate.stream_flush(stdout)?;
                return Ok(CellExecutionOutcome::ok(Some("printed".to_owned())));
            }
            if let Some(bundle_name) = code.strip_prefix("load_bundle ") {
                let handle = gate.load_bundle(bundle_name.trim(), None)?;
                let info = gate.bundle_info(handle)?;
                return Ok(CellExecutionOutcome::ok(Some(format!(
                    "{}@0x{:x}",
                    info.name, info.base_memory_offset
                ))));
            }

            Err(SessionError::new(
                SessionErrorCode::InvalidInput,
                format!("unknown command: {code}"),
            ))
        }

        fn complete(
            &self,
            code: &str,
            cursor_byte_offset: u32,
        ) -> Result<CompletionResult, SessionError> {
            let prefix = &code[..cursor_byte_offset as usize];
            let matches = self
                .vars
                .keys()
                .filter(|k| k.starts_with(prefix))
                .map(|k| CompletionItem {
                    text: k.clone(),
                    kind: CompletionKind::Variable,
                    type_hint: Some("str".to_owned()),
                    signature: None,
                })
                .collect();
            Ok(CompletionResult {
                cursor_start: 0,
                cursor_end: cursor_byte_offset,
                matches,
            })
        }

        fn inspect(
            &self,
            expression: &str,
            detail: InspectDetail,
        ) -> Result<InspectResult, SessionError> {
            let Some(val) = self.vars.get(expression) else {
                return Ok(InspectResult {
                    found: false,
                    name: expression.to_owned(),
                    type_name: None,
                    signature: None,
                    docstring: None,
                    source: None,
                    shape_summary: None,
                    module_name: None,
                });
            };
            Ok(InspectResult {
                found: true,
                name: expression.to_owned(),
                type_name: Some("str".to_owned()),
                signature: None,
                docstring: Some(format!("value={val}")),
                source: (detail == InspectDetail::Verbose)
                    .then(|| format!("{expression} = {val:?}")),
                shape_summary: None,
                module_name: Some("__main__".to_owned()),
            })
        }

        fn reset(&mut self, options: &ResetOptions) -> Result<(), SessionError> {
            if options.clear_namespace {
                self.vars.clear();
            }
            Ok(())
        }

        fn tracked_objects(&self) -> u64 {
            self.vars.len() as u64
        }
    }

    fn valid_wasm64_bundle_bytes(init_export: &str) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(module
                (memory i64 1)
                (func (export "{init_export}") (result i64)
                    i64.const 42)
            )"#
        ))
        .expect("parse valid wasm64 wat")
    }

    fn test_manifest(name: &str, bytes: &[u8], init_symbol: &str) -> BundleManifest {
        BundleManifest {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            sha256: sha256_hex_bytes(bytes),
            abi: BundleAbiKind::Wasm64PythonExtension,
            min_linear_memory_bytes: WASM64_PAGE_BYTES,
            dependencies: Vec::new(),
            init_symbol: Some(init_symbol.to_owned()),
            exports_python_module: Some(name.to_owned()),
            symbols: vec![BundleSymbol {
                name: init_symbol.to_owned(),
                table_index: 0,
                signature_hash: 0x55aa_1234,
            }],
            isa_extensions: BTreeSet::new(),
        }
    }

    fn make_vault() -> Arc<SecretVault> {
        let provider = InMemorySecretProvider::new("production")
            .unwrap()
            .with_secret("API_TOKEN", b"sk-parru-live-secret-998877")
            .unwrap()
            .with_secret("BASIC_PASS", b"p@ss-secret-42")
            .unwrap()
            .with_secret("OPTIN_CERT", b"cert-readonly-optin-bytes")
            .unwrap();
        let policy = SecretPolicy::new("production")
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("API_TOKEN")
                    .unwrap()
                    .allow_header("Authorization")
                    .unwrap()
                    .allow_header("X-Api-Key")
                    .unwrap(),
            )
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("BASIC_PASS")
                    .unwrap()
                    .allow_header("Authorization")
                    .unwrap(),
            )
            .unwrap()
            .add_entry(
                SecretPolicyEntry::new("OPTIN_CERT")
                    .unwrap()
                    .allow_guest_read_only_bytes(true),
            )
            .unwrap();
        Arc::new(SecretVault::from_provider(&provider, &policy).unwrap())
    }

    fn open_test_patchfs(dir: &TempDir) -> (PatchFsEngine<DuckDbPatchGraph>, ChannelInfo) {
        let mut engine = PatchFsEngine::open_duckdb(PatchFsConfig::new(dir.path().join("pfs")))
            .expect("open DuckDB PatchFsEngine");
        let main = engine
            .create_channel("main", OsAccessMode::ReadWrite)
            .expect("create main channel");
        (engine, main)
    }

    #[test]
    fn host_end_to_end_patchfs_duckdb_warm_turns_branching_and_conflicts() {
        let tmp = TempDir::new().unwrap();
        let (patchfs, main_chan) = open_test_patchfs(&tmp);
        let vault = make_vault();
        let bundles = BundleRegistry::new(16 * 1024 * 1024).unwrap();

        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "v2-test",
            "sess-e2e",
            vault,
            SecretEgressPolicy::new(),
            Box::new(DenyAllEgressTransport),
            bundles,
            64 * 1024,
        )
        .expect("create RuntimeHostBackend");

        let sessions = WarmSessionRegistry::new(4).unwrap();
        let session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::HostTerminalIpython,
        );
        let mut host_kernel = HostKernel::boot(
            sessions,
            Some(SessionId::parse("sess-patchfs-e2e").unwrap()),
            session_cfg,
            L4KernelConfig::default(),
            backend,
        )
        .expect("boot HostKernel");

        let mut repl = Phase3GuestRepl::new(host_kernel.kernel().scratch_arena_id());

        // Turn 1: persist warm variable + create binary byte-stream in real DuckDB PatchFS.
        let t1 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 1,
                    code: "set greeting=hello_v2".to_owned(),
                    filename: Some("<cell-1>".to_owned()),
                    channel_token: None,
                    store_history: true,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 1");
        assert!(t1.response.succeeded);
        assert_eq!(t1.session_snapshot.turns_completed, 1);

        // Turn 2: warm state persists AND writes to DuckDB + fjall PatchFS via L4 IPC!
        let t2 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 2,
                    code: "write_file work/data/sample.bin:abcdef0123456789".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: true,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 2");
        assert!(t2.response.succeeded);
        assert_eq!(t2.response.result_repr.as_deref(), Some("len=16"));

        // Direct L4 UserSyscallGate operations: splice, binary bytes, mkdir, pagination, move, remove.
        {
            let mut gate = host_kernel
                .kernel_mut()
                .user_gate(CompartmentId::USER_SPACE);
            gate.fs_create_dir(b"work/nested/dir", true)
                .expect("recursive mkdir");
            // Non-recursive mkdir with missing parent fails closed with NotFound.
            assert_eq!(
                gate.fs_create_dir(b"work/missing_parent/child", false)
                    .unwrap_err()
                    .code,
                IpcErrorCode::NotFound
            );

            // Create files under work/nested/dir and paginate via DuckDB cursor list_dir.
            for name in [
                b"work/nested/dir/a.bin".as_slice(),
                b"work/nested/dir/b.bin",
                b"work/nested/dir/c.bin",
            ] {
                let h = gate
                    .fs_open(name, L4AccessMode::ReadWrite, true, true)
                    .expect("create paginated entry");
                gate.fs_stream_append(h, &[0u8, 1, 2, 255], Some("bin-append"))
                    .expect("binary append");
                gate.revoke_handle(h).expect("close");
            }
            let (p1, c1) = gate.fs_list(b"work/nested/dir", None, 2).expect("page 1");
            assert_eq!(p1.len(), 2);
            assert_eq!(p1[0].name, b"a.bin");
            assert_eq!(p1[1].name, b"b.bin");
            let c1 = c1.expect("cursor 1");
            let (p2, c2) = gate
                .fs_list(b"work/nested/dir", Some(&c1), 2)
                .expect("page 2");
            assert_eq!(p2.len(), 1);
            assert_eq!(p2[0].name, b"c.bin");
            assert!(c2.is_none());

            // Non-recursive remove of non-empty dir fails with NotEmpty; recursive succeeds.
            assert_eq!(
                gate.fs_remove(b"work/nested/dir", false).unwrap_err().code,
                IpcErrorCode::NotEmpty
            );
            gate.fs_move(b"work/nested/dir/c.bin", b"work/nested/dir/moved.bin")
                .expect("move path");
            assert_eq!(
                gate.fs_lookup(b"work/nested/dir/moved.bin")
                    .expect("stat moved")
                    .byte_length,
                4
            );
            gate.fs_remove(b"work/nested", true)
                .expect("recursive remove");
            assert_eq!(
                gate.fs_lookup(b"work/nested").unwrap_err().code,
                IpcErrorCode::NotFound
            );

            // Exact byte-span splice + truncate on `work/data/sample.bin`.
            let h = gate
                .fs_open(
                    b"work/data/sample.bin",
                    L4AccessMode::ReadWrite,
                    false,
                    false,
                )
                .expect("open sample");
            let spliced = gate
                .fs_stream_splice(
                    h,
                    &[FsSpliceOp {
                        offset: 6,
                        delete_len: 4,
                        insert_bytes: b"WXYZ!!".to_vec(),
                    }],
                    Some("mid-splice"),
                )
                .expect("splice");
            assert_eq!(spliced.new_byte_length, 18);
            assert_eq!(
                gate.fs_stream_read_range(h, 0, 32).expect("read spliced"),
                b"abcdefWXYZ!!456789"
            );
            let trunc = gate
                .fs_stream_truncate(h, 10, Some("shrink"))
                .expect("truncate");
            assert_eq!(trunc.new_byte_length, 10);
            assert_eq!(
                gate.fs_stream_read_range(h, 0, 32).expect("read truncated"),
                b"abcdefWXYZ"
            );
            gate.revoke_handle(h).expect("close");
        }

        // O(1) DuckDB channel fork + concurrent conflicting edits -> inspect via L4 `fs_conflicts`!
        let branch = host_kernel
            .fork_channel(&main_chan.token, "exp-branch", OsAccessMode::ReadWrite)
            .expect("fork DuckDB channel");
        let path_bp = decode_byte_path(b"work/data/sample.bin").unwrap();
        let cancel = CancellationToken::default();
        let c_main = host_kernel
            .kernel_mut()
            .host_mut()
            .patchfs_mut()
            .splice_bytes(
                main_chan.id,
                &path_bp,
                ByteSplice::new(6, 4, b"MAIN".to_vec()),
                ChangeMetadata::default(),
                &cancel,
            )
            .expect("edit on main");
        let c_branch = host_kernel
            .kernel_mut()
            .host_mut()
            .patchfs_mut()
            .splice_bytes(
                branch.id,
                &path_bp,
                ByteSplice::new(6, 4, b"BRAN".to_vec()),
                ChangeMetadata::default(),
                &cancel,
            )
            .expect("concurrent edit on branch");
        let applied = host_kernel
            .kernel_mut()
            .host_mut()
            .patchfs_mut()
            .apply_change(branch.id, &c_main, &cancel)
            .expect("merge main into branch");
        assert!(!applied.new_conflicts.is_empty());
        let _ = c_branch;

        // Rebind warm session onto `exp-branch` and query structured conflicts through L4 IPC!
        host_kernel
            .rebind_channel(
                ChannelBinding::writable("exp-branch").unwrap(),
                &branch.token,
            )
            .expect("rebind channel");
        let conflicts = host_kernel
            .kernel()
            .fs_conflicts(
                CompartmentId::USER_SPACE,
                None,
                Some(b"work/data/sample.bin"),
            )
            .expect("query L4 conflicts");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, b"work/data/sample.bin");
        assert!(conflicts[0].side_count >= 2);
        // Zero inline conflict markers in stream bytes!
        let t3 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 3,
                    code: "read_file work/data/sample.bin".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 3 read conflicted stream");
        let body = t3.response.result_repr.as_deref().unwrap();
        assert!(!body.contains("<<<<<<<"));

        // Verify live completion & introspection work on warm namespace.
        let comp = host_kernel.complete(&repl, "greet", 5).expect("complete");
        assert_eq!(comp.matches.len(), 1);
        assert_eq!(comp.matches[0].text, "greeting");
        let insp = host_kernel
            .inspect(&repl, "greeting", InspectDetail::Verbose)
            .expect("inspect");
        assert!(insp.found);
        assert_eq!(insp.source.as_deref(), Some("greeting = \"hello_v2\""));

        let closed = host_kernel.close().expect("close warm kernel");
        assert_eq!(closed.state, SessionState::Closed);
    }

    #[test]
    fn host_secret_injection_redaction_across_chunks_and_deny_by_default() {
        let tmp = TempDir::new().unwrap();
        let (patchfs, main_chan) = open_test_patchfs(&tmp);
        let vault = make_vault();
        let egress_policy = SecretEgressPolicy::new()
            .allow_host("API_TOKEN", "api.openai.com")
            .unwrap()
            .allow_host("BASIC_PASS", "db.internal:8443")
            .unwrap();
        let transport = Arc::new(EchoingEgressTransport::new(true));

        struct SharedTransport(Arc<EchoingEgressTransport>);
        impl EgressTransport for SharedTransport {
            fn execute(
                &self,
                request: &PreparedEgressRequest,
            ) -> Result<RawEgressResponse, IpcError> {
                self.0.execute(request)
            }
        }

        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "v2-sec-test",
            "sess-sec",
            vault,
            egress_policy,
            Box::new(SharedTransport(Arc::clone(&transport))),
            BundleRegistry::new(4 * 1024 * 1024).unwrap(),
            64 * 1024,
        )
        .expect("backend");

        let sessions = WarmSessionRegistry::new(2).unwrap();
        let session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::StatelessFastMcp,
        );
        let mut host_kernel = HostKernel::boot(
            sessions,
            None,
            session_cfg,
            L4KernelConfig::default(),
            backend,
        )
        .expect("boot");

        // 1. Secret capability policy: deny-by-default read-only bytes, opt-in allowed,
        //    Bearer + BasicAuth host injection with full response redaction!
        {
            let mut gate = host_kernel
                .kernel_mut()
                .user_gate(CompartmentId::USER_SPACE);
            let api_cap = gate.acquire_secret("API_TOKEN").expect("acquire api");
            let basic_cap = gate.acquire_secret("BASIC_PASS").expect("acquire basic");
            let optin_cap = gate.acquire_secret("OPTIN_CERT").expect("acquire cert");

            assert_eq!(
                gate.secret_resolve_read_only_bytes(api_cap)
                    .unwrap_err()
                    .code,
                IpcErrorCode::PolicyDenied
            );
            assert_eq!(
                gate.secret_resolve_read_only_bytes(optin_cap).unwrap(),
                b"cert-readonly-optin-bytes"
            );

            // Allowlisted BearerToken egress succeeds AND scrubs echoed secret from headers & body!
            let bearer_resp = gate
                .secret_authenticated_http(
                    api_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Post,
                        url: "https://api.openai.com/v1/chat".to_owned(),
                        header_name: "Authorization".to_owned(),
                        format: SecretHeaderFormat::BearerToken,
                        username: None,
                        extra_headers: Vec::new(),
                        body: Some(b"{}".to_vec()),
                        timeout_ms: Some(1000),
                        max_response_bytes: 1024,
                    },
                )
                .expect("bearer egress");
            assert_eq!(bearer_resp.status, 200);
            assert!(!bearer_resp.truncated);
            let body_str = String::from_utf8_lossy(&bearer_resp.body);
            assert!(!body_str.contains("sk-parru-live-secret-998877"));
            assert!(body_str.contains("[REDACTED]"));
            assert_eq!(bearer_resp.headers[0].value, b"Bearer [REDACTED]");

            // Non-allowlisted header for API_TOKEN fails closed inside Host SecretVault!
            assert_eq!(
                gate.secret_authenticated_http(
                    api_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Get,
                        url: "https://api.openai.com/v1/chat".to_owned(),
                        header_name: "Cookie".to_owned(),
                        format: SecretHeaderFormat::Raw,
                        username: None,
                        extra_headers: Vec::new(),
                        body: None,
                        timeout_ms: None,
                        max_response_bytes: 256,
                    },
                )
                .unwrap_err()
                .code,
                IpcErrorCode::PolicyDenied
            );

            // Non-allowlisted host fails closed.
            assert_eq!(
                gate.secret_authenticated_http(
                    api_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Get,
                        url: "https://evil.example/leak".to_owned(),
                        header_name: "Authorization".to_owned(),
                        format: SecretHeaderFormat::BearerToken,
                        username: None,
                        extra_headers: Vec::new(),
                        body: None,
                        timeout_ms: None,
                        max_response_bytes: 256,
                    },
                )
                .unwrap_err()
                .code,
                IpcErrorCode::PolicyDenied
            );

            // BasicAuth injection encodes `alice:p@ss-secret-42` strictly in Host memory
            // AND scrubs any echoed Base64 credential from response headers & body!
            let basic_resp = gate
                .secret_authenticated_http(
                    basic_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Get,
                        url: "https://db.internal:8443/query".to_owned(),
                        header_name: "Authorization".to_owned(),
                        format: SecretHeaderFormat::BasicAuth,
                        username: Some("alice".to_owned()),
                        extra_headers: Vec::new(),
                        body: None,
                        timeout_ms: None,
                        max_response_bytes: 512,
                    },
                )
                .expect("basic auth egress");
            assert_eq!(basic_resp.status, 200);
            let mut raw_b64 = Vec::new();
            encode_base64_into(b"alice:p@ss-secret-42", &mut raw_b64);
            assert!(
                !basic_resp
                    .body
                    .windows(raw_b64.len())
                    .any(|w| w == raw_b64.as_slice()),
                "Base64 BasicAuth token leaked into response body"
            );
            assert_eq!(basic_resp.headers[0].value, b"Basic [REDACTED]");
        }

        // Verify the Host transport actually received the real injected headers.
        let seen = transport.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, "api.openai.com");
        assert_eq!(seen[0].1, "authorization");
        assert_eq!(seen[0].2, b"Bearer sk-parru-live-secret-998877");
        assert_eq!(seen[1].0, "db.internal:8443");
        let mut expected_basic = b"Basic ".to_vec();
        encode_base64_into(b"alice:p@ss-secret-42", &mut expected_basic);
        assert_eq!(seen[1].2, expected_basic);
        assert!(host_kernel.kernel().host().egress_redactions() >= 2);

        // 2. Chunk-boundary-safe `RedactionStream` across stdout, stderr, and MIME displays!
        let mut repl = Phase3GuestRepl::new(host_kernel.kernel().scratch_arena_id());
        let turn = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 1,
                    code: "split_print leak=sk-parru-live-secret-998877/end".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .expect("redacted print turn");
        assert_eq!(turn.stdout, b"leak=[REDACTED]/end");
        assert_eq!(turn.stderr, b"err:leak=[REDACTED]/end");
        assert_eq!(turn.displays.len(), 1);
        assert_eq!(
            turn.displays[0].items[0].data,
            b"display:leak=[REDACTED]/end"
        );
        assert!(turn.output_budget.redactions_applied >= 3);
    }

    #[test]
    fn gate2b_bundle_admission_uses_the_current_l4_contract() {
        for version in ["0.3.0", "0.2.0"] {
            for source in [
                format!(
                    r#"(component (import "parru:l4/os@{version}" (instance))
                                   (core module (memory i64 1)))"#
                ),
                format!(
                    r#"(module (import "parru:l4/os@{version}" "now" (func))
                               (memory i64 1))"#
                ),
            ] {
                let bytes = wat::parse_str(&source).unwrap();
                let result = validate_wasm64_bundle_bytes(&bytes);
                if version == "0.3.0" {
                    result.expect("current L4 import");
                } else {
                    assert!(matches!(
                        result,
                        Err(BundleAdmissionError::PosixImportForbidden { .. })
                    ));
                }
            }
        }
        for interface in ["parru:host/callbacks", "parru:net/http", "parru:ffi/abi"] {
            let bytes = wat::parse_str(format!(
                r#"(component (core module (memory i64 1))
                               (type $t (instance))
                               (export "{interface}@0.3.0" (type $t)))"#
            ))
            .unwrap();
            assert!(
                matches!(
                    validate_wasm64_bundle_bytes(&bytes),
                    Err(BundleAdmissionError::PosixImportForbidden { .. })
                ),
                "{interface}"
            );
        }
    }

    #[test]
    fn host_bundle_admission_rejects_tamper_symlinks_memory32_posix_and_unallowlisted() {
        let tmp = TempDir::new().unwrap();
        let canonical_root = fs::canonicalize(tmp.path()).unwrap();
        let bundles_dir = canonical_root.join("bundles");
        fs::create_dir_all(&bundles_dir).unwrap();

        // 1. Valid Wasm64 bundle on disk.
        let numpy_bytes = valid_wasm64_bundle_bytes("PyInit_numpy");
        let numpy_path = bundles_dir.join("numpy.wasm");
        fs::write(&numpy_path, &numpy_bytes).unwrap();
        let numpy_manifest = test_manifest("numpy", &numpy_bytes, "PyInit_numpy");

        // 2. Unallowlisted valid Wasm64 bundle.
        let scipy_bytes = valid_wasm64_bundle_bytes("PyInit_scipy");
        let scipy_manifest = test_manifest("scipy", &scipy_bytes, "PyInit_scipy");

        // 3. Adversarial memory32 bundle (defined).
        let mem32_bytes = wat::parse_str("(module (memory 1) (func (export \"init\")))").unwrap();
        let mem32_manifest = test_manifest("bad_mem32", &mem32_bytes, "init");

        // 4. Adversarial memory32 bundle (imported).
        let imp_mem32_bytes =
            wat::parse_str("(module (import \"env\" \"memory\" (memory 1)))").unwrap();
        let imp_mem32_manifest = test_manifest("bad_imp_mem32", &imp_mem32_bytes, "init");

        // 5. Adversarial POSIX WASI Preview 1 import bundle.
        let posix_p1_bytes = wat::parse_str(
            "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (memory i64 1))",
        )
        .unwrap();
        let posix_p1_manifest = test_manifest("bad_p1", &posix_p1_bytes, "init");

        // 6. Adversarial Wasm64 component importing forbidden `wasi:filesystem/types@0.3.3`
        //    OR raw host `parru:secrets/vault@0.3.0` (Single-Import Isolation Invariant!).
        let posix_comp_bytes = wat::parse_str(
            r#"(component
                (import "wasi:filesystem/types@0.3.3" (instance))
                (core module (memory i64 1))
            )"#,
        )
        .unwrap();
        let posix_comp_manifest = test_manifest("bad_fs_comp", &posix_comp_bytes, "init");

        let escape_comp_bytes = wat::parse_str(
            r#"(component
                (import "parru:secrets/vault@0.3.0" (instance))
                (core module (memory i64 1))
            )"#,
        )
        .unwrap();
        let escape_comp_manifest = test_manifest("bad_escape_comp", &escape_comp_bytes, "init");

        // 7. Symlinked artifact pointing at valid Wasm64 file -> MUST fail closed!
        let symlink_path = bundles_dir.join("symlink_numpy.wasm");
        symlink(&numpy_path, &symlink_path).unwrap();
        let symlink_manifest = test_manifest("sym_numpy", &numpy_bytes, "PyInit_numpy");

        // 8. Second file-backed bundle to test post-registration TOCTOU tamper detection!
        let polars_bytes = valid_wasm64_bundle_bytes("PyInit_polars");
        let polars_path = bundles_dir.join("polars.wasm");
        fs::write(&polars_path, &polars_bytes).unwrap();
        let polars_manifest = test_manifest("polars", &polars_bytes, "PyInit_polars");

        let mut registry = BundleRegistry::new(16 * 1024 * 1024).unwrap();
        assert!(matches!(
            registry.register_bundle_bytes(mem32_manifest, mem32_bytes, true),
            Err(BundleAdmissionError::Memory32Forbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_bytes(imp_mem32_manifest, imp_mem32_bytes, true),
            Err(BundleAdmissionError::Memory32Forbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_bytes(posix_p1_manifest, posix_p1_bytes, true),
            Err(BundleAdmissionError::PosixImportForbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_bytes(posix_comp_manifest, posix_comp_bytes, true),
            Err(BundleAdmissionError::PosixImportForbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_bytes(escape_comp_manifest, escape_comp_bytes, true),
            Err(BundleAdmissionError::PosixImportForbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_file(
                symlink_manifest,
                &bundles_dir,
                Path::new("symlink_numpy.wasm"),
                true,
            ),
            Err(BundleAdmissionError::SymlinkForbidden(_))
        ));
        // Path traversal `../` rejected!
        assert!(matches!(
            registry.register_bundle_file(
                numpy_manifest.clone(),
                &bundles_dir,
                Path::new("../bundles/numpy.wasm"),
                true,
            ),
            Err(BundleAdmissionError::InvalidManifest(_))
        ));
        // Digest mismatch at registration rejected!
        let mut wrong_sha = numpy_manifest.clone();
        wrong_sha.sha256 = "0".repeat(64);
        assert!(matches!(
            registry.register_bundle_bytes(wrong_sha, numpy_bytes.clone(), true),
            Err(BundleAdmissionError::DigestMismatch { .. })
        ));

        // Admit valid numpy (allowlisted), polars (allowlisted), and scipy (NOT allowlisted).
        registry
            .register_bundle_file(
                numpy_manifest.clone(),
                &bundles_dir,
                Path::new("numpy.wasm"),
                true,
            )
            .expect("register numpy");
        registry
            .register_bundle_file(
                polars_manifest,
                &bundles_dir,
                Path::new("polars.wasm"),
                true,
            )
            .expect("register polars");
        registry
            .register_bundle_bytes(scipy_manifest, scipy_bytes, false)
            .expect("register unallowlisted scipy");

        let (patchfs, main_chan) = open_test_patchfs(&tmp);
        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "v2-bundle-test",
            "sess-bundles",
            make_vault(),
            SecretEgressPolicy::new(),
            Box::new(DenyAllEgressTransport),
            registry,
            64 * 1024,
        )
        .expect("backend");

        let sessions = WarmSessionRegistry::new(2).unwrap();
        let session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::PythonSdk,
        );
        let mut host_kernel = HostKernel::boot(
            sessions,
            None,
            session_cfg,
            L4KernelConfig::default(),
            backend,
        )
        .expect("boot");

        // Unallowlisted `scipy` fails closed with PolicyDenied.
        assert!(matches!(
            host_kernel.load_bundle("scipy", None),
            Err(KernelError::Ipc(err)) if err.code == IpcErrorCode::PolicyDenied
        ));

        // Tamper `polars.wasm` on disk AFTER registration -> TOCTOU load check rejects fail-closed!
        fs::write(&polars_path, valid_wasm64_bundle_bytes("PyInit_evil")).unwrap();
        assert!(matches!(
            host_kernel.load_bundle("polars", None),
            Err(KernelError::Ipc(err)) if err.code == IpcErrorCode::PolicyDenied
        ));

        // Verified `numpy` loads cleanly, maps into Wasm64 address space, and registers in WarmSessionRegistry!
        let (numpy_cap, mapping) = host_kernel
            .load_bundle("numpy", Some(&numpy_manifest.sha256))
            .expect("load verified numpy");
        assert_eq!(mapping.name, "numpy");
        assert_eq!(mapping.sha256, numpy_manifest.sha256);
        assert!(mapping.base_memory_offset >= DEFAULT_BUNDLE_BASE_VA);
        assert!(
            host_kernel
                .session_snapshot()
                .unwrap()
                .loaded_bundles
                .contains("numpy")
        );

        let sym = host_kernel
            .kernel()
            .bundle_lookup_symbol(CompartmentId::USER_SPACE, numpy_cap, "PyInit_numpy")
            .expect("lookup symbol")
            .expect("PyInit_numpy exists");
        assert_eq!(sym.table_index, mapping.table_base);
        // Verify Host relocatable image read matches exact admitted bytes.
        let image_head = host_kernel
            .kernel()
            .host()
            .read_loaded_bundle_image_by_name("numpy", 0, 8)
            .expect("read image");
        assert_eq!(&image_head[..4], b"\0asm");
    }

    #[test]
    fn host_non_destructive_cancel_and_warm_reset_preserve_session_and_patchfs() {
        let tmp = TempDir::new().unwrap();
        let (patchfs, main_chan) = open_test_patchfs(&tmp);
        let numpy_bytes = valid_wasm64_bundle_bytes("PyInit_numpy");
        let numpy_manifest = test_manifest("numpy", &numpy_bytes, "PyInit_numpy");
        let mut bundles = BundleRegistry::new(16 * 1024 * 1024).unwrap();
        bundles
            .register_bundle_bytes(numpy_manifest, numpy_bytes, true)
            .unwrap();

        let engine = Engine::new(&engine_config()).expect("wasmtime engine");
        let sessions = WarmSessionRegistry::with_engine(4, engine).unwrap();
        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "v2-cancel-test",
            "sess-cancel",
            make_vault(),
            SecretEgressPolicy::new(),
            Box::new(DenyAllEgressTransport),
            bundles,
            64 * 1024,
        )
        .unwrap();

        let session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::HostTerminalIpython,
        );
        let mut host_kernel = HostKernel::boot(
            sessions,
            Some(SessionId::parse("sess-warm-cancel").unwrap()),
            session_cfg,
            L4KernelConfig::default(),
            backend,
        )
        .unwrap();
        let mut repl = Phase3GuestRepl::new(host_kernel.kernel().scratch_arena_id());

        // Turn 1: bind state + load dynamic bundle + persist PatchFS file.
        host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 1,
                    code: "set counter=100".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: true,
                    silent: false,
                },
                None,
                None,
            )
            .unwrap();
        host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 2,
                    code: "load_bundle numpy".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: true,
                    silent: false,
                },
                None,
                None,
            )
            .unwrap();
        host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 3,
                    code: "write_file work/state.txt:persisted".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: true,
                    silent: false,
                },
                None,
                None,
            )
            .unwrap();

        // Turn 4: begin cancellable turn, cooperatively park, and send Ctrl+C!
        let cell4_req = EvalRequest {
            cell_id: 4,
            code: "long_running()".to_owned(),
            filename: Some("<cell-4>".to_owned()),
            channel_token: None,
            store_history: true,
            silent: false,
        };
        let active4 = host_kernel
            .begin_cancellable_turn(&cell4_req, None, None)
            .expect("begin cancellable turn 4");
        assert_eq!(
            host_kernel.kernel_mut().park(Some(60_000_000)).unwrap(),
            None
        );

        assert_eq!(
            host_kernel.cancel_active_turn(Some(4)).unwrap(),
            CancelDisposition::Signalled
        );
        assert!(host_kernel.kernel().host().cancel_token().is_cancelled());
        assert_eq!(
            host_kernel
                .kernel()
                .scheduler()
                .task_snapshot(active4.task_id)
                .unwrap()
                .last_wake_reason,
            Some(WakeReason::Interrupted)
        );
        let cancelled_turn = host_kernel
            .finish_cancellable_turn(CellExecutionOutcome::interrupted("Ctrl+C"))
            .expect("finish cancelled turn 4");
        assert!(cancelled_turn.response.cancelled);
        assert!(!cancelled_turn.response.succeeded);
        assert_eq!(cancelled_turn.session_snapshot.state, SessionState::Idle);
        assert_eq!(cancelled_turn.session_snapshot.turns_cancelled, 1);
        assert_eq!(cancelled_turn.session_snapshot.epoch_interrupts_sent, 1);

        // Turn 5: warm namespace, loaded `numpy` bundle, AND PatchFS file ALL SURVIVED cancel!
        let t5 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 5,
                    code: "get counter".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: true,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 5 after cancel");
        assert_eq!(t5.response.result_repr.as_deref(), Some("100"));
        assert!(t5.session_snapshot.loaded_bundles.contains("numpy"));

        let t6 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 6,
                    code: "read_file work/state.txt".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 6 read patchfs after cancel");
        assert_eq!(t6.response.result_repr.as_deref(), Some("persisted"));

        // Warm reset unloads dynamic bundles and clears namespace while keeping session Idle!
        let reset_snap = host_kernel
            .reset_warm_state(
                &mut repl,
                ResetOptions {
                    clear_namespace: true,
                    clear_history: true,
                    run_gc: true,
                    unload_dynamic_bundles: true,
                },
            )
            .expect("warm reset");
        assert_eq!(reset_snap.state, SessionState::Idle);
        assert_eq!(reset_snap.reset_count, 1);
        assert!(reset_snap.loaded_bundles.is_empty());
        assert_eq!(host_kernel.kernel().host().open_bundle_count(), 0);
        assert!(
            host_kernel
                .telemetry(repl.tracked_objects())
                .loaded_bundles
                .is_empty()
        );
    }

    #[test]
    fn microbench_host_ipc_arena_mac_and_redaction() {
        let tmp = TempDir::new().unwrap();
        let (patchfs, main_chan) = open_test_patchfs(&tmp);
        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "bench",
            "sess-bench",
            make_vault(),
            SecretEgressPolicy::new(),
            Box::new(DenyAllEgressTransport),
            BundleRegistry::new(16 * 1024 * 1024).unwrap(),
            256 * 1024 * 1024,
        )
        .unwrap();

        let sessions = WarmSessionRegistry::new(2).unwrap();
        let session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::PythonSdk,
        );
        let kernel_cfg = L4KernelConfig {
            max_output_bytes: 256 * 1024 * 1024,
            max_total_read_bytes: 256 * 1024 * 1024,
            ..L4KernelConfig::default()
        };
        let mut host_kernel =
            HostKernel::boot(sessions, None, session_cfg, kernel_cfg, backend).unwrap();

        let user = CompartmentId::USER_SPACE;
        let scratch = host_kernel.kernel().scratch_arena_id();
        let stdout_cap = host_kernel
            .kernel_mut()
            .open_output(user, OutputKind::Stdout)
            .unwrap();
        let stream_cap = host_kernel
            .kernel_mut()
            .fs_open(
                user,
                None,
                b"work/bench.bin",
                L4AccessMode::ReadWrite,
                true,
                true,
            )
            .unwrap();
        host_kernel
            .kernel_mut()
            .fs_stream_append(user, stream_cap, &[0x42u8; 4096], Some("seed"))
            .unwrap();

        let fast_iters: usize = if cfg!(debug_assertions) {
            2_000
        } else {
            50_000
        };
        let io_iters: usize = if cfg!(debug_assertions) { 50 } else { 500 };

        // 1. UserSyscallGate Arena alloc + O(1) reset throughput.
        let t0 = Instant::now();
        let batch = 32usize;
        let batches = (fast_iters / batch).max(1);
        for _ in 0..batches {
            for _ in 0..batch {
                let ptr = host_kernel
                    .kernel()
                    .arena_alloc(user, scratch, 256, 16)
                    .unwrap();
                black_box(ptr);
            }
            let report = host_kernel.kernel().reset_arena(user, scratch).unwrap();
            black_box(report);
        }
        let arena_ns = t0.elapsed().as_nanos() as f64 / (batches * batch) as f64;

        // 2. Capability HMAC-SHA256 verification latency on live HostKernel.
        let t1 = Instant::now();
        for _ in 0..fast_iters {
            host_kernel
                .kernel()
                .verify_capability_mac(user, stream_cap, CapKind::ByteStream)
                .unwrap();
        }
        let mac_ns = t1.elapsed().as_nanos() as f64 / fast_iters as f64;

        // 3. L4 IPC -> Host RedactionStream write_chunk latency (64-byte chunks containing a secret).
        let payload = b"log: token=sk-parru-live-secret-998877 status=200 ok!\n";
        let t2 = Instant::now();
        for _ in 0..fast_iters {
            let written = host_kernel
                .kernel_mut()
                .stream_write(user, stdout_cap, payload)
                .unwrap();
            black_box(written);
        }
        host_kernel
            .kernel_mut()
            .stream_flush(user, stdout_cap)
            .unwrap();
        let redact_ipc_ns = t2.elapsed().as_nanos() as f64 / fast_iters as f64;
        assert!(
            !host_kernel
                .kernel()
                .host()
                .output()
                .stdout()
                .windows(b"sk-parru-live-secret-998877".len())
                .any(|w| w == b"sk-parru-live-secret-998877")
        );

        // 4. L4 IPC -> real DuckDB + fjall PatchFS `stream_read_range` (4 KiB) latency.
        let t3 = Instant::now();
        for _ in 0..io_iters {
            let data = host_kernel
                .kernel_mut()
                .fs_stream_read_range(user, stream_cap, 0, 4096)
                .unwrap();
            black_box(data.len());
        }
        let patchfs_read_us = t3.elapsed().as_secs_f64() * 1e6 / io_iters as f64;

        eprintln!(
            "[host microbench ({mode}, fast_n={fast_iters}, io_n={io_iters})] \
             arena_gate_alloc_reset={arena_ns:.1}ns/op \
             cap_hmac_verify={mac_ns:.1}ns/op \
             ipc_redaction_write={redact_ipc_ns:.1}ns/op \
             ipc_duckdb_patchfs_read_4k={patchfs_read_us:.1}us/op",
            mode = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
    }

    #[test]
    fn host_adversarial_regressions_rebind_budget_secrets_and_bundles() {
        let tmp = TempDir::new().unwrap();
        let (mut patchfs, main_chan) = open_test_patchfs(&tmp);
        let ro_chan = patchfs
            .fork_channel(main_chan.id, "ro-view", OsAccessMode::ReadOnly)
            .expect("fork ro-view");

        // 1. Egress transport that echoes secret material inside response HEADER NAMES too!
        struct HeaderNameEchoTransport;
        impl EgressTransport for HeaderNameEchoTransport {
            fn execute(
                &self,
                request: &PreparedEgressRequest,
            ) -> Result<RawEgressResponse, IpcError> {
                let raw_val = String::from_utf8_lossy(request.injected_header.value_bytes());
                Ok(RawEgressResponse {
                    status: 200,
                    headers: vec![EgressHeader {
                        name: format!("x-leak-{raw_val}"),
                        value: b"ok".to_vec(),
                    }],
                    body: b"ok".to_vec(),
                })
            }
        }

        // 2. Bundle registry regression checks:
        //    - Forbidden component export (`wasi:*`, `parru:secrets/*`) rejected
        //    - Non-instance depth-0 component import rejected
        //    - Valid depth-1 `wit-component` export shim `import-func-*` accepted
        //    - Unallowlisted transitive dependency & cyclic dependency (`a -> b -> a`) rejected
        let bad_export_comp = wat::parse_str(
            r#"(component
                (core module (memory i64 1))
                (type $t (instance))
                (export "parru:secrets/vault@0.3.0" (type $t))
            )"#,
        )
        .unwrap();
        let bad_wasi_export = wat::parse_str(
            r#"(component
                (core module (memory i64 1))
                (type $t (instance))
                (export "wasi:filesystem/types@0.3.3" (type $t))
            )"#,
        )
        .unwrap();
        let non_instance_depth0 = wat::parse_str(
            r#"(component
                (import "parru:l4/os@0.3.0" (func))
                (core module (memory i64 1))
            )"#,
        )
        .unwrap();
        let valid_depth1_shim = wat::parse_str(
            r#"(component
                (import "parru:l4/os@0.3.0" (instance))
                (core module (memory i64 1))
                (component $shim
                    (import "import-func-eval" (func))
                )
            )"#,
        )
        .unwrap();

        let mut registry = BundleRegistry::new(16 * 1024 * 1024).unwrap();
        assert!(matches!(
            registry.register_bundle_bytes(
                test_manifest("bad_exp", &bad_export_comp, "init"),
                bad_export_comp,
                true,
            ),
            Err(BundleAdmissionError::PosixImportForbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_bytes(
                test_manifest("bad_wasi_exp", &bad_wasi_export, "init"),
                bad_wasi_export,
                true,
            ),
            Err(BundleAdmissionError::PosixImportForbidden { .. })
        ));
        assert!(matches!(
            registry.register_bundle_bytes(
                test_manifest("bad_non_inst", &non_instance_depth0, "init"),
                non_instance_depth0,
                true,
            ),
            Err(BundleAdmissionError::PosixImportForbidden { .. })
        ));
        registry
            .register_bundle_bytes(
                test_manifest("shim_ok", &valid_depth1_shim, "init"),
                valid_depth1_shim,
                true,
            )
            .expect("depth-1 wit-component export shim accepted");

        // Transitive unallowlisted dep: top -> mid -> unlisted_leaf
        let leaf_bytes = valid_wasm64_bundle_bytes("PyInit_leaf");
        let mid_bytes = valid_wasm64_bundle_bytes("PyInit_mid");
        let top_bytes = valid_wasm64_bundle_bytes("PyInit_top");
        let leaf_m = test_manifest("leaf", &leaf_bytes, "PyInit_leaf");
        let mut mid_m = test_manifest("mid", &mid_bytes, "PyInit_mid");
        mid_m.dependencies = vec!["leaf".to_owned()];
        let mut top_m = test_manifest("top", &top_bytes, "PyInit_top");
        top_m.dependencies = vec!["mid".to_owned()];
        registry
            .register_bundle_bytes(leaf_m, leaf_bytes, false)
            .unwrap();
        registry
            .register_bundle_bytes(mid_m, mid_bytes, true)
            .unwrap();
        registry
            .register_bundle_bytes(top_m, top_bytes, true)
            .unwrap();

        // Cyclic dependency: cyc_a <-> cyc_b
        let ca_bytes = valid_wasm64_bundle_bytes("PyInit_ca");
        let cb_bytes = valid_wasm64_bundle_bytes("PyInit_cb");
        let mut ca_m = test_manifest("cyc_a", &ca_bytes, "PyInit_ca");
        ca_m.dependencies = vec!["cyc_b".to_owned()];
        let mut cb_m = test_manifest("cyc_b", &cb_bytes, "PyInit_cb");
        cb_m.dependencies = vec!["cyc_a".to_owned()];
        registry
            .register_bundle_bytes(ca_m, ca_bytes, true)
            .unwrap();
        registry
            .register_bundle_bytes(cb_m, cb_bytes, true)
            .unwrap();

        let egress_policy = SecretEgressPolicy::new()
            .allow_host("API_TOKEN", "api.openai.com")
            .unwrap()
            .allow_host("BASIC_PASS", "db.internal:8443")
            .unwrap();
        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "v2-reg",
            "sess-reg",
            make_vault(),
            egress_policy,
            Box::new(HeaderNameEchoTransport),
            registry,
            64 * 1024,
        )
        .unwrap();

        let sessions = WarmSessionRegistry::new(4).unwrap();
        let mut session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::HostTerminalIpython,
        );
        session_cfg.default_turn_limits.output_bytes_total = 32;
        let mut host_kernel = HostKernel::boot(
            sessions,
            Some(SessionId::parse("sess-regressions").unwrap()),
            session_cfg,
            L4KernelConfig::default(),
            backend,
        )
        .expect("boot");

        // Transitive missing dependency and cyclic dependency both fail closed!
        assert!(matches!(
            host_kernel.load_bundle("top", None),
            Err(KernelError::Ipc(err)) if err.code == IpcErrorCode::PolicyDenied
        ));
        assert!(matches!(
            host_kernel.load_bundle("cyc_a", None),
            Err(KernelError::Ipc(err)) if err.code == IpcErrorCode::InvalidInput
        ));
        let (_shim_cap, _) = host_kernel
            .load_bundle("shim_ok", None)
            .expect("depth-1 shim bundle loads cleanly");

        // 3. Rebind consistency & zero split-brain on error:
        //    - Invalid token must NOT mutate WarmSessionRegistry!
        assert!(
            host_kernel
                .rebind_channel(
                    ChannelBinding::read_only("ro-view").unwrap(),
                    "nonexistent-token",
                )
                .is_err()
        );
        assert_eq!(
            host_kernel.session_snapshot().unwrap().channel.channel_name,
            "main"
        );
        //    - Access-mode mismatch (read_only("main") against writable token) rejected!
        assert!(matches!(
            host_kernel.rebind_channel(
                ChannelBinding::read_only("main").unwrap(),
                &main_chan.token,
            ),
            Err(KernelError::Ipc(err)) if err.code == IpcErrorCode::PolicyDenied
        ));
        //    - Channel-name mismatch rejected!
        assert!(matches!(
            host_kernel.rebind_channel(
                ChannelBinding::read_only("wrong-name").unwrap(),
                &ro_chan.token,
            ),
            Err(KernelError::Ipc(err)) if err.code == IpcErrorCode::InvalidInput
        ));
        //    - Exact match succeeds!
        let rebound = host_kernel
            .rebind_channel(
                ChannelBinding::read_only("ro-view").unwrap(),
                &ro_chan.token,
            )
            .expect("exact ro-view rebind");
        assert!(rebound.channel.read_only);
        assert_eq!(rebound.channel.channel_name, "ro-view");

        // 4. Response header NAME scrubbing (both Bearer and BasicAuth) + header smuggling defense!
        {
            let mut gate = host_kernel
                .kernel_mut()
                .user_gate(CompartmentId::USER_SPACE);
            let api_cap = gate.acquire_secret("API_TOKEN").unwrap();
            let basic_cap = gate.acquire_secret("BASIC_PASS").unwrap();

            let resp_bearer = gate
                .secret_authenticated_http(
                    api_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Get,
                        url: "https://api.openai.com/v1".to_owned(),
                        header_name: "Authorization".to_owned(),
                        format: SecretHeaderFormat::BearerToken,
                        username: None,
                        extra_headers: Vec::new(),
                        body: None,
                        timeout_ms: None,
                        max_response_bytes: 256,
                    },
                )
                .unwrap();
            assert!(
                !resp_bearer.headers[0]
                    .name
                    .contains("sk-parru-live-secret-998877")
            );
            assert!(resp_bearer.headers[0].name.contains("[REDACTED]"));

            let resp_basic = gate
                .secret_authenticated_http(
                    basic_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Get,
                        url: "https://db.internal:8443/q".to_owned(),
                        header_name: "Authorization".to_owned(),
                        format: SecretHeaderFormat::BasicAuth,
                        username: Some("alice".to_owned()),
                        extra_headers: Vec::new(),
                        body: None,
                        timeout_ms: None,
                        max_response_bytes: 256,
                    },
                )
                .unwrap();
            let mut raw_b64 = Vec::new();
            encode_base64_into(b"alice:p@ss-secret-42", &mut raw_b64);
            let raw_b64_str = String::from_utf8(raw_b64).unwrap();
            assert!(!resp_basic.headers[0].name.contains(&raw_b64_str));
            assert!(resp_basic.headers[0].name.contains("[REDACTED]"));

            // Colliding/framing extra_headers rejected fail-closed!
            assert_eq!(
                gate.secret_authenticated_http(
                    api_cap,
                    &EgressRequest {
                        method: EgressHttpMethod::Get,
                        url: "https://api.openai.com/v1".to_owned(),
                        header_name: "Authorization".to_owned(),
                        format: SecretHeaderFormat::BearerToken,
                        username: None,
                        extra_headers: vec![EgressHeader {
                            name: "Host".to_owned(),
                            value: b"evil.host".to_vec(),
                        }],
                        body: None,
                        timeout_ms: None,
                        max_response_bytes: 256,
                    },
                )
                .unwrap_err()
                .code,
                IpcErrorCode::InvalidInput
            );
        }

        // 5. Per-turn output budget replenishment (tripping budget in Turn 1 MUST NOT brick Turn 2!),
        //    display bytes included in `total_output_bytes`, stale fuel cleared on error, and
        //    soft reset increments `reset_count` while keeping loaded bundles!
        struct FuelAndBudgetRepl;
        impl ReplExecutor<RuntimeHostBackend> for FuelAndBudgetRepl {
            fn eval(
                &mut self,
                gate: &mut UserSyscallGate<'_, RuntimeHostBackend>,
                request: &EvalRequest,
            ) -> Result<CellExecutionOutcome, SessionError> {
                match request.code.as_str() {
                    "burn_fuel" => {
                        let _ = gate.consume_fuel(123)?;
                        Ok(CellExecutionOutcome::ok(Some("fueled".to_owned())))
                    }
                    "fail_zero_fuel" => Err(SessionError::new(
                        SessionErrorCode::InvalidInput,
                        "syntax error before running",
                    )),
                    "overflow_output" => {
                        let out = gate.open_output(OutputKind::Stdout)?;
                        let err = gate.stream_write(out, &[b'x'; 64]).unwrap_err();
                        assert_eq!(err.code, IpcErrorCode::BudgetExceeded);
                        // Sticky within the same turn!
                        assert_eq!(
                            gate.stream_write(out, b"!").unwrap_err().code,
                            IpcErrorCode::BudgetExceeded
                        );
                        gate.revoke_handle(out)?;
                        Ok(CellExecutionOutcome::ok(None))
                    }
                    "emit_display_only" => {
                        let out = gate.open_output(OutputKind::Stdout)?;
                        gate.stream_emit_display(
                            out,
                            &[DisplayItem {
                                mime_type: "text/plain".to_owned(),
                                data: b"1234567890".to_vec(),
                            }],
                            None,
                        )?;
                        gate.revoke_handle(out)?;
                        Ok(CellExecutionOutcome::ok(Some("shown".to_owned())))
                    }
                    _ => unreachable!(),
                }
            }
            fn complete(&self, _: &str, c: u32) -> Result<CompletionResult, SessionError> {
                Ok(CompletionResult {
                    cursor_start: c,
                    cursor_end: c,
                    matches: Vec::new(),
                })
            }
            fn inspect(&self, n: &str, _: InspectDetail) -> Result<InspectResult, SessionError> {
                Ok(InspectResult {
                    found: false,
                    name: n.to_owned(),
                    type_name: None,
                    signature: None,
                    docstring: None,
                    source: None,
                    shape_summary: None,
                    module_name: None,
                })
            }
            fn reset(&mut self, _: &ResetOptions) -> Result<(), SessionError> {
                Ok(())
            }
            fn tracked_objects(&self) -> u64 {
                0
            }
        }

        let mut repl = FuelAndBudgetRepl;
        // Turn 1 consumes 123 fuel.
        let r1 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 1,
                    code: "burn_fuel".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .unwrap();
        assert_eq!(r1.session_snapshot.total_fuel_consumed, 123);

        // Turn 2 fails before consuming fuel -> last_cell_fuel_consumed MUST be 0 (not stale 123)!
        assert!(
            host_kernel
                .eval_turn(
                    &mut repl,
                    EvalRequest {
                        cell_id: 2,
                        code: "fail_zero_fuel".to_owned(),
                        filename: None,
                        channel_token: None,
                        store_history: false,
                        silent: false,
                    },
                    None,
                    None,
                )
                .is_err()
        );
        assert_eq!(host_kernel.kernel().last_cell_fuel_consumed(), 0);
        assert_eq!(
            host_kernel.session_snapshot().unwrap().total_fuel_consumed,
            123
        );

        // Turn 3 trips sticky output budget (>32 bytes); Turn 4 STILL works cleanly and counts display bytes!
        host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 3,
                    code: "overflow_output".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 3 finishes after tripping output budget");
        let r4 = host_kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 4,
                    code: "emit_display_only".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .expect("turn 4 recovers fresh per-turn output budget");
        assert_eq!(r4.session_snapshot.total_output_bytes, 10);

        // Soft reset (`unload_dynamic_bundles = false`) increments `reset_count` AND keeps `shim_ok` loaded!
        let soft_reset = host_kernel
            .reset_warm_state(
                &mut repl,
                ResetOptions {
                    clear_namespace: true,
                    clear_history: true,
                    run_gc: true,
                    unload_dynamic_bundles: false,
                },
            )
            .expect("soft reset");
        assert_eq!(soft_reset.reset_count, 1);
        assert!(soft_reset.loaded_bundles.contains("shim_ok"));
    }

    #[test]
    fn bundle_registry_allows_scalar_wasm64_in_both_modes() {
        let bytes = valid_wasm64_bundle_bytes("PyInit_scalar");
        let manifest = test_manifest("scalar_ok", &bytes, "PyInit_scalar");

        let mut strict = BundleRegistry::new(4 * 1024 * 1024).unwrap();
        assert!(!strict.allow_scientific_v128());
        strict
            .register_bundle_bytes(manifest.clone(), bytes.clone(), true)
            .expect("scalar wasm64 allowed in strict mode");

        let mut opt_in = BundleRegistry::new(4 * 1024 * 1024)
            .unwrap()
            .with_allow_scientific_v128(true);
        opt_in
            .register_bundle_bytes(manifest, bytes, true)
            .expect("scalar wasm64 allowed in opt-in mode");
    }

    #[test]
    fn bundle_registry_rejects_wasmgc_unconditionally() {
        let bytes = wat::parse_str(
            r#"(module
                (memory i64 1)
                (type $box (struct (field i32)))
                (func (export "PyInit_gc") (result (ref $box))
                    i32.const 7
                    struct.new $box)
            )"#,
        )
        .unwrap();
        let mut manifest = test_manifest("gc_bad", &bytes, "PyInit_gc");

        let mut strict = BundleRegistry::new(4 * 1024 * 1024).unwrap();
        assert!(matches!(
            strict.register_bundle_bytes(manifest.clone(), bytes.clone(), true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));

        let mut opt_in = BundleRegistry::new(4 * 1024 * 1024)
            .unwrap()
            .with_allow_scientific_v128(true);
        manifest.isa_extensions.insert("simd128".to_owned());
        assert!(matches!(
            opt_in.register_bundle_bytes(manifest.clone(), bytes.clone(), true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));

        manifest.isa_extensions.insert("gc".to_owned());
        assert!(matches!(
            opt_in.register_bundle_bytes(manifest, bytes, true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));
    }

    #[test]
    fn bundle_registry_enforces_dual_gate_for_fixed_v128() {
        let bytes = wat::parse_str(
            r#"(module
                (memory i64 1)
                (func (export "PyInit_vec") (param i32) (result v128)
                    local.get 0
                    i32x4.splat)
            )"#,
        )
        .unwrap();

        let manifest_plain = test_manifest("vec_plain", &bytes, "PyInit_vec");
        let mut manifest_tagged = manifest_plain.clone();
        manifest_tagged.isa_extensions.insert("simd128".to_owned());

        // 1. Neither flag nor tag -> rejected
        let mut strict = BundleRegistry::new(4 * 1024 * 1024).unwrap();
        assert!(matches!(
            strict.register_bundle_bytes(manifest_plain.clone(), bytes.clone(), true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));
        // 2. Manifest tag only (host flag false) -> rejected
        assert!(matches!(
            strict.register_bundle_bytes(manifest_tagged.clone(), bytes.clone(), true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));
        // 3. Host flag only (manifest tag absent) -> rejected
        let mut opt_in = BundleRegistry::new(4 * 1024 * 1024)
            .unwrap()
            .with_allow_scientific_v128(true);
        assert!(matches!(
            opt_in.register_bundle_bytes(manifest_plain, bytes.clone(), true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));
        // 4. Both host flag AND manifest tag -> accepted
        opt_in
            .register_bundle_bytes(manifest_tagged.clone(), bytes, true)
            .expect("fixed v128 allowed only when both host flag and manifest tag are set");
        // Toggling host flag back off fails closed at admit_and_map time!
        opt_in.set_allow_scientific_v128(false);
        assert!(matches!(
            opt_in.admit_and_map("vec_plain", None),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));
    }

    #[test]
    fn bundle_registry_rejects_relaxed_simd_unconditionally() {
        let bytes = wat::parse_str(
            r#"(module
                (memory i64 1)
                (func (export "PyInit_relaxed") (param v128 v128 v128) (result v128)
                    local.get 0
                    local.get 1
                    local.get 2
                    f32x4.relaxed_madd)
            )"#,
        )
        .unwrap();
        let mut manifest = test_manifest("relaxed_bad", &bytes, "PyInit_relaxed");
        manifest.isa_extensions.insert("simd128".to_owned());

        let mut opt_in = BundleRegistry::new(4 * 1024 * 1024)
            .unwrap()
            .with_allow_scientific_v128(true);
        assert!(matches!(
            opt_in.register_bundle_bytes(manifest, bytes, true),
            Err(BundleAdmissionError::ForbiddenIsaExtension { .. })
        ));
    }

    #[test]
    fn gate2a_host_kernel_acl_snapshots_unapply_http_host_fn_and_permissions() {
        use crate::net_http::StaticMemoryCredentialProvider;
        use crate::uv_env::ParruEnvToml;
        use parru_os::patchfs::{PatchFsAclRule, PathAccessMode};

        let tmp = TempDir::new().unwrap();
        let (mut patchfs, main_chan) = open_test_patchfs(&tmp);
        let cancel = CancellationToken::default();

        // Host-side staging populates /inputs/raw.csv and /work/model.txt.
        let inputs_bp = decode_byte_path(b"inputs/raw.csv").unwrap();
        let work_bp = decode_byte_path(b"work/model.txt").unwrap();
        patchfs
            .upsert_path(
                main_chan.id,
                &inputs_bp,
                b"v1-input",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();
        patchfs
            .upsert_path(
                main_chan.id,
                &work_bp,
                b"v1-work",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();

        let backend = RuntimeHostBackend::new(
            patchfs,
            &main_chan.token,
            "tester",
            "sess-gate2a",
            make_vault(),
            SecretEgressPolicy::new(),
            Box::new(DenyAllEgressTransport),
            BundleRegistry::new(16 * 1024 * 1024).unwrap(),
            64,
        )
        .unwrap();

        let sessions = WarmSessionRegistry::new(4).unwrap();
        let mut session_cfg = SessionConfig::new(
            ChannelBinding::writable("main").unwrap(),
            SessionClientKind::PythonSdk,
        );
        session_cfg.default_turn_limits.output_bytes_total = 32;
        let mut kernel = HostKernel::boot(
            sessions,
            None,
            session_cfg,
            L4KernelConfig::default(),
            backend,
        )
        .unwrap();

        // 1. Default PatchFsPathAcl::default_session(): /inputs/** RO, /lib/** immutable RO, /work/** RW.
        {
            let mut gate = kernel.kernel_mut().user_gate(CompartmentId::USER_SPACE);
            assert_eq!(
                gate.fs_open(b"inputs/raw.csv", L4AccessMode::ReadWrite, false, false)
                    .unwrap_err()
                    .code,
                IpcErrorCode::ReadOnly
            );
            assert_eq!(
                gate.fs_open(b"lib/evil.py", L4AccessMode::ReadWrite, true, false)
                    .unwrap_err()
                    .code,
                IpcErrorCode::ReadOnly
            );
            let h_in = gate
                .fs_open(b"inputs/raw.csv", L4AccessMode::ReadOnly, false, false)
                .unwrap();
            assert_eq!(gate.fs_stream_read_range(h_in, 0, 32).unwrap(), b"v1-input");
            gate.revoke_handle(h_in).unwrap();
        }

        // 2. Snapshot, mutate both /work and /inputs (host-side), restore with include_inputs=false vs true!
        let snap1 = kernel
            .create_snapshot(None, Some("baseline".to_owned()))
            .expect("create snapshot");
        assert!(!kernel.list_snapshots(Some("main")).unwrap().is_empty());

        let c_work_v2 = kernel
            .kernel_mut()
            .host_mut()
            .patchfs_mut()
            .upsert_path(
                main_chan.id,
                &work_bp,
                b"v2-work-edited",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();
        kernel
            .kernel_mut()
            .host_mut()
            .patchfs_mut()
            .upsert_path(
                main_chan.id,
                &inputs_bp,
                b"v2-input-updated-by-host",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();

        // Unapply specific change on /work -> reverts /work/model.txt cleanly while preserving /inputs!
        let unapplied = kernel
            .unapply_change("main", c_work_v2.id)
            .expect("unapply change");
        assert_eq!(unapplied.change_id, c_work_v2.id);
        assert_eq!(
            kernel
                .kernel()
                .host()
                .patchfs()
                .read_bytes(main_chan.id, &work_bp, &cancel)
                .unwrap(),
            b"v1-work"
        );

        // Mutate /work again, then restore_snapshot(include_inputs=false) preserves /inputs v2!
        kernel
            .kernel_mut()
            .host_mut()
            .patchfs_mut()
            .upsert_path(
                main_chan.id,
                &work_bp,
                b"v3-work",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();
        let r_no_inputs = kernel
            .restore_snapshot("main", &snap1.snapshot_uuid.to_string(), false)
            .expect("restore_snapshot include_inputs=false");
        assert!(!r_no_inputs.include_inputs);
        assert_eq!(
            kernel
                .kernel()
                .host()
                .patchfs()
                .read_bytes(main_chan.id, &work_bp, &cancel)
                .unwrap(),
            b"v1-work"
        );
        assert_eq!(
            kernel
                .kernel()
                .host()
                .patchfs()
                .read_bytes(main_chan.id, &inputs_bp, &cancel)
                .unwrap(),
            b"v2-input-updated-by-host"
        );

        // Host-only restore_snapshot(include_inputs=true) also restores /inputs/raw.csv to v1!
        let r_with_inputs = kernel
            .restore_snapshot("main", &snap1.snapshot_uuid.to_string(), true)
            .expect("restore_snapshot include_inputs=true");
        assert!(r_with_inputs.include_inputs);
        assert_eq!(
            kernel
                .kernel()
                .host()
                .patchfs()
                .read_bytes(main_chan.id, &inputs_bp, &cancel)
                .unwrap(),
            b"v1-input"
        );

        // 3. Apply declarative parru.toml HTTP rules + credential provider + host functions + describe_permissions()!
        let env_toml = ParruEnvToml::parse_str(
            r#"
[http_policy]
allow_loopback = false

[[http_rules]]
hosts = ["api.github.com"]
methods = ["GET"]
path_prefixes = ["/repos/"]
inject_headers = [{ header = "Authorization", secret_ref = "GITHUB_TOKEN", template = "Bearer {secret}" }]
"#,
            tmp.path().to_path_buf(),
            None,
        )
        .unwrap();
        kernel.apply_env_toml(&env_toml).unwrap();
        assert_eq!(kernel.http_rules().len(), 1);
        let secret_val = "ghp_super_secret_token_xyz987";
        let mem_provider =
            Arc::new(StaticMemoryCredentialProvider::new().with_secret("GITHUB_TOKEN", secret_val));
        kernel
            .register_http_credential_provider(mem_provider)
            .unwrap();

        // Custom Deny ACL on /work/private/**
        let deny_acl = PatchFsPathAcl::default_session()
            .with_rule(PatchFsAclRule::glob("/work/private/**", PathAccessMode::Deny).unwrap())
            .unwrap();
        kernel.set_fs_acl(deny_acl);

        // Host function callback (fail-closed before registration, redacted after registration).
        assert!(kernel.invoke_host_function("greet", "{}").is_err());
        let h_fn: HostFunctionHandler = Arc::new(move |name, payload| {
            Ok(format!(
                "fn={name};payload={payload};leak=sk-parru-live-secret-998877;gh={secret_val}"
            ))
        });
        kernel
            .set_host_function_handler_with_names(h_fn, ["greet".to_owned()])
            .unwrap();
        let resp = kernel.invoke_host_function("greet", "{\"a\":1}").unwrap();
        assert!(!resp.contains("sk-parru-live-secret-998877"));
        assert!(!resp.contains(secret_val));
        assert!(resp.contains("fn=greet"));
        assert!(kernel.invoke_host_function("unlisted", "{}").is_err());

        // describe_permissions_json() contains ALL sections and ZERO secret values!
        let perms_json = kernel.describe_permissions_json();
        assert!(!perms_json.contains(secret_val));
        assert!(!perms_json.contains("sk-parru-live-secret-998877"));
        let perms: serde_json::Value = serde_json::from_str(&perms_json).unwrap();
        assert_eq!(perms["channel"], "main");
        assert_eq!(perms["filesystem"]["immutable_lib_readonly"], true);
        assert_eq!(perms["http"]["rules"][0]["hosts"][0], "api.github.com");
        assert_eq!(perms["host_functions"][0], "greet");
        assert_eq!(perms["host_function_handler_registered"], true);

        // 4. truncated_cell_count increments strictly on truncated turns and survives reset_warm_state().
        let mut repl = Phase3GuestRepl::new(kernel.kernel().scratch_arena_id());
        assert_eq!(kernel.truncated_cell_count(), 0);
        assert!(!kernel.output_truncated());
        // Oversized turn exceeds 32-byte limit -> truncated == true, count == 1.
        let t_trunc = kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 10,
                    code: format!("split_print {}", "X".repeat(64)),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .unwrap();
        assert!(t_trunc.output_budget.truncated);
        assert!(kernel.output_truncated());
        assert_eq!(kernel.truncated_cell_count(), 1);
        // Small non-truncated turn -> output_truncated == false, count STILL 1!
        let t_ok = kernel
            .eval_turn(
                &mut repl,
                EvalRequest {
                    cell_id: 11,
                    code: "split_print hi".to_owned(),
                    filename: None,
                    channel_token: None,
                    store_history: false,
                    silent: false,
                },
                None,
                None,
            )
            .unwrap();
        assert!(!t_ok.output_budget.truncated);
        assert!(!kernel.output_truncated());
        assert_eq!(kernel.truncated_cell_count(), 1);
        // reset_warm_state clears the latest flag, preserving the lifetime count.
        kernel
            .reset_warm_state(
                &mut repl,
                ResetOptions {
                    clear_namespace: true,
                    clear_history: true,
                    run_gc: true,
                    unload_dynamic_bundles: false,
                },
            )
            .unwrap();
        assert!(!kernel.output_truncated());
        assert_eq!(kernel.truncated_cell_count(), 1);
    }
}
