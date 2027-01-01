//! Safe Rust Wasm64 `dylink.0` dynamic linker and host bridge for Parru's
//! on-demand scientific bundles (`#![forbid(unsafe_code)]`).
//!
//! Launches a lean CM64 CPython `3.15.3` module (`parru-cpython-dyn.wasm`,
//! ZERO BLAS, ZERO LAPACK, ZERO NumPy, ZERO SciPy) and dynamically links
//! `dylink.0` shared side modules (`blas_lapack`, `numpy`, `scipy`) into the
//! live running `Store` at any time — preserving 100% of live Python state,
//! closures, SQLite connections, and PatchFS files.

#![forbid(unsafe_code)]

use crate::component::{KernelWorld, KernelWorldPre, kernel_session as session};
use crate::cpython_guest::{WitCallbackHandler, WitCallbackRegistry, WitStreamCallbackHandler};
use crate::wit_bindings::kernel::parru::{bundles::dylink, ffi::abi};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use wasmtime::component::{Access, Component, HasSelf, Linker as ComponentLinker};
use wasmtime::{AsContextMut, Result as W};

use parru_os::patchfs::{
    ChangeId, ChannelId, DuckDbPatchGraph, PatchFsEngine, PatchFsPathAcl, RestoreSnapshotReport,
    SnapshotInfo, UnapplyOutcome, encode_byte_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmtime::wasmparser::{Operator, Parser, Payload};
use wasmtime::{
    Caller, Engine, Extern, ExternType, Func, FuncType, Global, GlobalType, Instance, InstancePre,
    Linker, Memory, Mutability, Ref, Store, StoreContextMut, Table, TypedFunc, Val, ValType,
};

use crate::EngineIsaPolicy;
use crate::cpython_guest::KernelChildHost;
use crate::cpython_guest::{
    CellCancellation, CpythonEvalOutcome, CpythonHostState, CpythonTelemetry,
    DEFAULT_CPYTHON_TURN_FUEL, ERR_ENOMEM, GuestSessionLimits, HostFunctionHandler,
    HostFunctionRegistry, ReadonlyZipCache, SessionMemoryLimiterState, SessionPermissionsLimits,
    SessionPermissionsSummary, TurnControl, TurnWatchdogScheduler, apply_env_toml_to_http_broker,
    cap_bytes_to_limit, create_snapshot_shared, default_guest_fs_acl, engine_has_fuel,
    install_epoch_deadline_callback, is_immutable_lib_zip, is_scientific_bundle_name,
    is_turn_deadline_expired, list_snapshots_shared, maybe_set_fuel,
    mount_readonly_rom_file_shared, normalize_guest_byte_path, patchfs_host_ops,
    resolve_or_create_channel, restore_snapshot_by_id_on_engine, restore_snapshot_uuid_on_engine,
    runtime_io_host_ops, unix_now_ns, write_workspace_file_shared,
};
use crate::secrets::Redactor;

pub const WASM_COMPONENT_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
pub const WASM_CORE_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

/// Maximum compiled Wasm64 `dylink.0` side modules retained in `module_cache` (`SEC-08`).
pub const MAX_DYLINK_MODULE_CACHE_ENTRIES: usize = 64;

/// Alias matching roadmap terminology for [`CpythonEvalOutcome`].
pub type DylinkEvalOutput = CpythonEvalOutcome;

/// Alias matching roadmap terminology for [`DynamicCpythonGuest`].
pub type DylinkCpythonGuest = DynamicCpythonGuest;

/// Alias matching Gate 2A terminology for [`DynamicCpythonGuest`].
pub type DynamicCpythonGuestInstance = DynamicCpythonGuest;

/// Alias matching Gate 2A terminology for [`CpythonTelemetry`].
pub type DynamicGuestTelemetry = CpythonTelemetry;

const ERR_EPERM: i32 = -1;
const ERR_ENOENT: i32 = -2;
const ERR_EIO: i32 = -5;
const ERR_EACCES: i32 = -13;

/// Returns `true` if `wasm_bytes` begins with the Core Wasm module magic header.
pub fn is_core_wasm_module(wasm_bytes: &[u8]) -> bool {
    wasm_bytes.len() >= 8 && wasm_bytes[..8] == WASM_CORE_MAGIC
}

/// Returns `true` if `wasm_bytes` begins with the Component Model magic header.
pub fn is_wasm_component(wasm_bytes: &[u8]) -> bool {
    wasm_bytes.len() >= 8 && wasm_bytes[..8] == WASM_COMPONENT_MAGIC
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DylinkSiteZip {
    pub path: String,
    pub mount_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub py_files: usize,
    #[serde(default)]
    pub data_files: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DylinkBundleEntry {
    pub name: String,
    pub version: String,
    pub variant: String,
    pub wasm_path: String,
    pub wasm_size_bytes: u64,
    pub wasm_sha256: String,
    #[serde(default)]
    pub isa_extensions: Vec<String>,
    #[serde(default)]
    pub depends: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<[String; 2]>,
    #[serde(default)]
    pub site_zip: Option<DylinkSiteZip>,
    #[serde(default)]
    pub import_count: usize,
    #[serde(default)]
    pub export_count: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DylinkMainGuestMeta {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub export_count: usize,
    #[serde(default)]
    pub isa_extensions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DylinkBundleManifest {
    pub schema: String,
    #[serde(default)]
    pub built_at_utc: String,
    #[serde(default)]
    pub compiler: String,
    #[serde(default)]
    pub cpython_version: String,
    #[serde(default)]
    pub numpy_version: String,
    #[serde(default)]
    pub scipy_version: String,
    pub main_guest: DylinkMainGuestMeta,
    #[serde(default = "default_variant_name")]
    pub default_variant: String,
    #[serde(default)]
    pub variants: BTreeMap<String, BTreeMap<String, DylinkBundleEntry>>,
}

fn default_variant_name() -> String {
    "scalar".to_owned()
}

/// Receipt returned after linking a bundle (and its transitive dependencies).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LinkedBundleReceipt {
    pub requested: String,
    pub variant: String,
    pub newly_linked: Vec<String>,
    pub all_linked: Vec<String>,
    pub extensions_registered: usize,
    pub site_zips_mounted: Vec<String>,
    pub isa_extensions: Vec<String>,
}

/// Resolved host catalog of linkable `dylink.0` scientific bundles.
#[derive(Clone, Debug)]
pub struct DylinkBundleCatalog {
    base_dir: PathBuf,
    manifest: Option<DylinkBundleManifest>,
}

impl DylinkBundleCatalog {
    pub fn empty() -> Self {
        Self {
            base_dir: PathBuf::new(),
            manifest: None,
        }
    }

    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let (base_dir, manifest) = Self::read_manifest_file(path)?;
        let mut catalog = Self {
            base_dir,
            manifest: Some(manifest),
        };
        // Auto-merge sibling `dylink-packages.json` (compiled C/Cython/C++/Rust-PyO3 bundles)
        // when loading `dylink-scientific-bundles.json`, keeping standalone lean mode untouched.
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "dylink-scientific-bundles.json")
            && let Some(parent) = path.parent()
        {
            let pkgs_manifest = parent.join("dylink-packages.json");
            if pkgs_manifest.is_file() {
                let _ = catalog.merge_from_file(&pkgs_manifest);
            }
        }
        Ok(catalog)
    }

    fn read_manifest_file(path: &Path) -> Result<(PathBuf, DylinkBundleManifest), String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read dylink manifest {}: {e}", path.display()))?;
        let manifest: DylinkBundleManifest = serde_json::from_str(&raw)
            .map_err(|e| format!("parse dylink manifest {}: {e}", path.display()))?;
        if manifest.schema != "parru.dylink-scientific-bundles.v1"
            && manifest.schema != "parru.dylink-packages.v1"
        {
            return Err(format!(
                "unsupported dylink manifest schema {:?} in {}",
                manifest.schema,
                path.display()
            ));
        }
        // Resolve relative bundle paths against the repository root (when nested in
        // `guest/cpython/provenance/...`) or the manifest's parent directory.
        let mut base_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let probe_rel = Path::new(&manifest.main_guest.path);
        if !probe_rel.is_absolute() && !base_dir.join(probe_rel).exists() {
            for anc in path.ancestors().skip(1) {
                if anc.join(probe_rel).exists() {
                    base_dir = anc.to_path_buf();
                    break;
                }
            }
        }
        Ok((base_dir, manifest))
    }

    /// Merge another `dylink.0` manifest file into this catalog, resolving its relative paths
    /// against its own `base_dir` and normalizing bundle keys (`-` -> `_`).
    pub fn merge_from_file(&mut self, path: &Path) -> Result<usize, String> {
        let (other_base, other) = Self::read_manifest_file(path)?;
        let Some(target) = self.manifest.as_mut() else {
            self.base_dir = other_base;
            let count: usize = other.variants.values().map(BTreeMap::len).sum();
            self.manifest = Some(other);
            return Ok(count);
        };
        let mut added = 0usize;
        for (variant, vmap) in other.variants {
            let dst = target.variants.entry(variant).or_default();
            for (raw_key, mut entry) in vmap {
                let norm_key = raw_key.trim().replace('-', "_").to_ascii_lowercase();
                entry.name = entry.name.trim().replace('-', "_").to_ascii_lowercase();
                entry.depends = entry
                    .depends
                    .into_iter()
                    .map(|d| d.trim().replace('-', "_").to_ascii_lowercase())
                    .collect();
                let wp = Path::new(&entry.wasm_path);
                if !wp.is_absolute() {
                    entry.wasm_path = other_base.join(wp).to_string_lossy().into_owned();
                }
                if let Some(sz) = entry.site_zip.as_mut() {
                    let sp = Path::new(&sz.path);
                    if !sp.is_absolute() {
                        sz.path = other_base.join(sp).to_string_lossy().into_owned();
                    }
                }
                dst.insert(norm_key, entry);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Construct a catalog directly from an in-memory manifest and base directory.
    pub fn from_manifest(base_dir: PathBuf, manifest: DylinkBundleManifest) -> Self {
        Self {
            base_dir,
            manifest: Some(manifest),
        }
    }

    /// Retain only the transitive dependency closure of `allowed` bundle names in every variant.
    ///
    /// Physically strips unsupplied bundles from the catalog so Tier-1 runtime subsetting
    /// guarantees unsupplied native bundles cannot even be resolved or linked.
    pub fn subset(&self, allowed: &BTreeSet<String>) -> Self {
        let Some(m) = &self.manifest else {
            return Self::empty();
        };
        if allowed.is_empty() {
            let mut stripped = m.clone();
            for vmap in stripped.variants.values_mut() {
                vmap.clear();
            }
            return Self {
                base_dir: self.base_dir.clone(),
                manifest: Some(stripped),
            };
        }
        let norm_allowed: BTreeSet<String> = allowed
            .iter()
            .map(|s| s.trim().replace('-', "_").to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mut next = m.clone();
        for (variant, vmap) in &mut next.variants {
            let mut keep = BTreeSet::new();
            for req in &norm_allowed {
                if let Ok(ordered) = self.resolve_order(req, variant) {
                    for entry in ordered {
                        keep.insert(entry.name);
                    }
                }
            }
            vmap.retain(|k, _| keep.contains(k));
        }
        Self {
            base_dir: self.base_dir.clone(),
            manifest: Some(next),
        }
    }

    pub fn manifest(&self) -> Option<&DylinkBundleManifest> {
        self.manifest.as_ref()
    }

    pub fn is_empty(&self) -> bool {
        self.manifest.is_none()
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn resolve_path(&self, rel_or_abs: &str) -> PathBuf {
        let p = Path::new(rel_or_abs);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }

    pub fn available_names(&self) -> Vec<String> {
        let Some(m) = &self.manifest else {
            return Vec::new();
        };
        let mut names = BTreeSet::new();
        for map in m.variants.values() {
            for k in map.keys() {
                names.insert(k.clone());
            }
        }
        names.into_iter().collect()
    }

    pub fn available_variants(&self) -> Vec<String> {
        let Some(m) = &self.manifest else {
            return Vec::new();
        };
        m.variants.keys().cloned().collect()
    }

    /// Parse a bundle specifier like `"numpy"`, `"numpy:simd128"`, or `"scipy+scalar"`.
    pub fn parse_spec<'a>(&'a self, raw: &'a str) -> (String, String) {
        let trimmed = raw.trim();
        let (name_part, var_part) = if let Some((n, v)) = trimmed.split_once(':') {
            (n, Some(v))
        } else if let Some((n, v)) = trimmed.split_once('+') {
            (n, Some(v))
        } else {
            (trimmed, None)
        };
        let norm_name = name_part.trim().replace('-', "_").to_ascii_lowercase();
        let default_var = self
            .manifest
            .as_ref()
            .map_or("scalar", |m| m.default_variant.as_str());
        let norm_var = var_part
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_var)
            .to_ascii_lowercase();
        (norm_name, norm_var)
    }

    /// Resolve a bundle and its transitive dependencies in topological order.
    pub fn resolve_order(
        &self,
        name: &str,
        variant: &str,
    ) -> Result<Vec<DylinkBundleEntry>, String> {
        let Some(m) = &self.manifest else {
            return Err(format!(
                "bundle '{name}' is unavailable: no dylink bundle catalog configured"
            ));
        };
        let Some(vmap) = m.variants.get(variant) else {
            return Err(format!(
                "bundle variant '{variant}' is unavailable (available: {:?})",
                self.available_variants()
            ));
        };
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut visiting = BTreeSet::new();
        fn dfs(
            vmap: &BTreeMap<String, DylinkBundleEntry>,
            cur: &str,
            visited: &mut BTreeSet<String>,
            visiting: &mut BTreeSet<String>,
            out: &mut Vec<DylinkBundleEntry>,
        ) -> Result<(), String> {
            if visited.contains(cur) {
                return Ok(());
            }
            if !visiting.insert(cur.to_owned()) {
                return Err(format!("cyclic bundle dependency involving '{cur}'"));
            }
            let Some(entry) = vmap.get(cur) else {
                return Err(format!("bundle '{cur}' is not present in dylink catalog"));
            };
            for dep in &entry.depends {
                dfs(vmap, dep, visited, visiting, out)?;
            }
            visiting.remove(cur);
            visited.insert(cur.to_owned());
            out.push(entry.clone());
            Ok(())
        }
        dfs(vmap, name, &mut visited, &mut visiting, &mut out)?;
        Ok(out)
    }
}

/// Parsed `dylink.0` memory and table layout metadata.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DylinkMemInfo {
    pub memory_size: u64,
    pub memory_alignment: u32,
    pub table_size: u64,
    pub table_alignment: u32,
}

fn read_uleb64(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let Some(&b) = buf.get(*pos) else {
            return Err("truncated LEB128 in dylink.0 section".to_owned());
        };
        *pos += 1;
        let low = u64::from(b & 0x7f);
        if shift >= 64 || (shift == 63 && low > 1) {
            return Err("LEB128 overflow in dylink.0 section".to_owned());
        }
        val |= low << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Parse `WASM_DYLINK_MEM_INFO` (subsection 1) from a module's `dylink.0` custom section.
pub fn parse_dylink_info(wasm_bytes: &[u8]) -> Result<DylinkMemInfo, String> {
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| format!("wasmparser error: {e}"))?;
        if let Payload::CustomSection(sec) = payload
            && sec.name() == "dylink.0"
        {
            let data = sec.data();
            let mut pos = 0;
            while pos < data.len() {
                let kind = data[pos];
                pos += 1;
                let size = usize::try_from(read_uleb64(data, &mut pos)?)
                    .map_err(|_| "dylink.0 subsection size overflow".to_owned())?;
                let end = pos
                    .checked_add(size)
                    .filter(|&e| e <= data.len())
                    .ok_or_else(|| "truncated dylink.0 subsection".to_owned())?;
                if kind == 1 {
                    let sub = &data[pos..end];
                    let mut p = 0;
                    let memory_size = read_uleb64(sub, &mut p)?;
                    let memory_alignment = u32::try_from(read_uleb64(sub, &mut p)?)
                        .map_err(|_| "invalid dylink.0 memory_alignment".to_owned())?;
                    let table_size = read_uleb64(sub, &mut p)?;
                    let table_alignment = u32::try_from(read_uleb64(sub, &mut p)?)
                        .map_err(|_| "invalid dylink.0 table_alignment".to_owned())?;
                    return Ok(DylinkMemInfo {
                        memory_size,
                        memory_alignment,
                        table_size,
                        table_alignment,
                    });
                }
                pos = end;
            }
        }
    }
    Err("module is missing dylink.0 WASM_DYLINK_MEM_INFO subsection".to_owned())
}

/// Extract `exported_func_name -> indirect_table_slot` from a module's active element sections.
/// Supports both constant offsets (main module) and `global.get $__table_base` (+ optional const)
/// offsets (PIC `dylink.0` side modules).
pub fn parse_exported_elem_slots(
    wasm_bytes: &[u8],
    table_base: u64,
) -> Result<HashMap<String, u64>, String> {
    let mut table_base_global_idx: Option<u32> = None;
    let mut next_global_idx: u32 = 0;
    let mut func_to_slot: HashMap<u32, u64> = HashMap::new();
    let mut exports: Vec<(String, u32)> = Vec::new();
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| format!("wasmparser error: {e}"))?;
        match payload {
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports() {
                    let imp = imp.map_err(|e| format!("parse import section: {e}"))?;
                    if matches!(imp.ty, wasmtime::wasmparser::TypeRef::Global(_)) {
                        if imp.module == "env" && imp.name == "__table_base" {
                            table_base_global_idx = Some(next_global_idx);
                        }
                        next_global_idx = next_global_idx.saturating_add(1);
                    }
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem.map_err(|e| format!("parse element section: {e}"))?;
                    if let wasmtime::wasmparser::ElementKind::Active {
                        table_index,
                        offset_expr,
                    } = elem.kind
                        && table_index.unwrap_or(0) == 0
                    {
                        let mut stack: Vec<u64> = Vec::new();
                        let mut valid = true;
                        let mut ops = offset_expr.get_operators_reader();
                        while !ops.eof() {
                            match ops.read().map_err(|e| format!("parse elem offset: {e}"))? {
                                Operator::I32Const { value } => stack.push(u64::from(value as u32)),
                                Operator::I64Const { value } => stack.push(value as u64),
                                Operator::GlobalGet { global_index }
                                    if table_base_global_idx == Some(global_index) =>
                                {
                                    stack.push(table_base);
                                }
                                Operator::I32Add | Operator::I64Add => {
                                    if let (Some(b), Some(a)) = (stack.pop(), stack.pop()) {
                                        stack.push(a.wrapping_add(b));
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                }
                                Operator::End => break,
                                _ => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                        if valid
                            && stack.len() == 1
                            && let wasmtime::wasmparser::ElementItems::Functions(funcs) = elem.items
                        {
                            let start_slot = stack[0];
                            for (idx, f) in funcs.into_iter().enumerate() {
                                if let Ok(func_idx) = f {
                                    func_to_slot
                                        .entry(func_idx)
                                        .or_insert_with(|| start_slot + idx as u64);
                                }
                            }
                        }
                    }
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp.map_err(|e| format!("parse export section: {e}"))?;
                    if exp.kind == wasmtime::wasmparser::ExternalKind::Func {
                        exports.push((exp.name.to_owned(), exp.index));
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = HashMap::new();
    for (name, fidx) in exports {
        if let Some(&slot) = func_to_slot.get(&fidx) {
            out.insert(name, slot);
        }
    }
    Ok(out)
}

const FROZEN_DYN: &str = "b14a031141f6e2774eb7cc116bd7b3f889dffe939120ece9ba30d2bb50ceceec";
const FROZEN_CONT: &str = "24de7c44ebb42431b3c49ab6f3fc749b3d3b90f3fd11e63e72c268e04bc37877";

/// Identify the dynamic shell by its root imports. This is a routing hint only.
pub fn is_dynamic_cpython_component(bytes: &[u8]) -> bool {
    if !is_wasm_component(bytes) {
        return false;
    }
    let mut depth = 0;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload {
            Ok(Payload::Version { .. }) => depth += 1,
            Ok(Payload::End(_)) => depth -= 1,
            Ok(Payload::ComponentImportSection(reader)) if depth == 1 => {
                if reader.into_iter().flatten().any(|i| {
                    matches!(
                        i.name.full_name().as_ref(),
                        "parru:bundles/dylink@0.3.0" | "parru:ffi/abi@0.3.0"
                    )
                }) {
                    return true;
                }
            }
            Err(_) => return false,
            _ => {}
        }
    }
    false
}

#[derive(Debug)]
pub struct AdmittedCpythonComponent {
    pub core_sha256: String,
    pub continuation_instrumented: bool,
    pub table64_min: u64,
    pub memory64_min: u64,
    pub elem_slots: HashMap<String, u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    schema: String,
    world: String,
    target: String,
    memory_abi: String,
    source_commit: String,
    wasi_policy: String,
    verification: Verification,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    wasm_tools_version: String,
}

fn extract_cpython_core_module_bytes(
    bytes: &[u8],
    policy: EngineIsaPolicy,
) -> Result<&[u8], String> {
    let mut main = None;
    let mut provenance = None;
    let mut depth = 0;
    let mut imports = HashSet::new();
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.map_err(|e| e.to_string())? {
            Payload::Version { .. } => depth += 1,
            Payload::End(_) => depth -= 1,
            Payload::CustomSection(s) if depth == 1 && s.name() == "parru.provenance.v1" => {
                if provenance.replace(s.data()).is_some() {
                    return Err("duplicate root provenance".into());
                }
            }
            Payload::ComponentImportSection(reader) if depth == 1 => {
                for i in reader {
                    imports.insert(i.map_err(|e| e.to_string())?.name.full_name());
                }
            }
            Payload::ModuleSection {
                unchecked_range, ..
            } => {
                let core = bytes
                    .get(
                        usize::try_from(unchecked_range.start)
                            .map_err(|_| "module offset overflow")?
                            ..usize::try_from(unchecked_range.end)
                                .map_err(|_| "module end overflow")?,
                    )
                    .ok_or("invalid nested module range")?;
                validate_dylink_isa(core, policy)?;
                let mut dynamic = false;
                let mut start = false;
                for p in Parser::new(0).parse_all(core) {
                    match p.map_err(|e| e.to_string())? {
                        Payload::StartSection { .. } => start = true,
                        Payload::ExportSection(r) => {
                            for e in r {
                                dynamic |=
                                    e.map_err(|e| e.to_string())?.name == "parru_dylink_alloc";
                            }
                        }
                        _ => {}
                    }
                }
                if dynamic && (start || main.replace(core).is_some()) {
                    return Err("started or ambiguous embedded CPython core".into());
                }
            }
            _ => {}
        }
    }
    for interface in ["parru:bundles/dylink@0.3.0", "parru:ffi/abi@0.3.0"] {
        if !imports.contains(interface) {
            return Err(format!("missing kernel import {interface}"));
        }
    }
    let p: Provenance = serde_json::from_slice(provenance.ok_or("missing root provenance")?)
        .map_err(|e| format!("invalid CPython provenance: {e}"))?;
    if p.schema != "parru.component-provenance.v1"
        || p.world != "parru:l4/kernel-world@0.3.0"
        || p.memory_abi != "memory64"
        || p.target != "wasm64-parru"
        || p.wasi_policy != "wasi-0.3.3-non-posix"
        || p.source_commit.len() != 40
        || !p.source_commit.bytes().all(|b| b.is_ascii_hexdigit())
        || p.verification.wasm_tools_version.is_empty()
    {
        return Err("CPython component provenance mismatch".into());
    }
    main.ok_or_else(|| "missing embedded CPython core".into())
}

// Signatures use the builder's notation, i = i32 and l = i64.
const CORE_FUNCTIONS: &[(&str, &str)] = &[
    ("cabi_realloc", "llll>l"),
    ("parru_dylink_alloc", "ll>l"),
    ("parru_register_dyn_ext", "lll>i"),
    ("parru_register_dyn_ext_batch", "ll>i"),
    ("parru_add_site_zip", "ll>i"),
    ("__parru_cont_mailbox", ">l"),
    ("session-init-session", ">"),
    ("session-eval-cell", "lllillillii>"),
    ("session-complete", "lli>"),
    ("session-inspect", "lli>"),
    ("session-reset-state", "iiii>"),
    ("session-cancel", "il>l"),
    ("session-telemetry", ">l"),
];

/// Validate the complete shell before trusting any nested index space.
pub fn admit_cpython_component(
    bytes: &[u8],
    expected_core_sha256: Option<&str>,
    policy: EngineIsaPolicy,
) -> Result<AdmittedCpythonComponent, String> {
    use wasmtime::wasmparser::{
        ExternalKind as K, RefType, TypeRef, ValType as V, Validator, WasmFeatures as F,
    };
    if !is_wasm_component(bytes) {
        return Err("expected a WebAssembly component".into());
    }
    let mut features = F::WASM2
        | F::MEMORY64
        | F::WIDE_ARITHMETIC
        | F::TAIL_CALL
        | F::EXTENDED_CONST
        | F::COMPONENT_MODEL
        | F::CM64
        | F::CM_ASYNC
        | F::CM_ASYNC_STACKFUL
        | F::CM_THREADING
        | F::CM_MORE_ASYNC_BUILTINS;
    features.set(F::SIMD, policy.allow_scientific_v128);
    Validator::new_with_features(features)
        .validate_all(bytes)
        .map_err(|e| format!("validate CM64 kernel: {e}"))?;
    let core = extract_cpython_core_module_bytes(bytes, policy)?;
    let core_sha256 = sha256_hex(core);
    if expected_core_sha256.is_some_and(|pin| pin != core_sha256) {
        return Err("embedded CPython SHA-256 mismatch".into());
    }
    let mut exports = HashMap::new();
    let mut types = Vec::new();
    let mut funcs = Vec::new();
    let mut globals = Vec::new();
    let mut tables = Vec::new();
    let mut memories = Vec::new();
    let mut continuation_instrumented = false;
    for p in Parser::new(0).parse_all(core) {
        match p.map_err(|e| e.to_string())? {
            Payload::TypeSection(r) => {
                for t in r.into_iter_err_on_gc_types() {
                    types.push(t.map_err(|e| e.to_string())?);
                }
            }
            Payload::ImportSection(r) => {
                for i in r.into_imports() {
                    match i.map_err(|e| e.to_string())?.ty {
                        TypeRef::Func(idx) => funcs.push(idx),
                        _ => return Err("CPython must own its table, memory and globals".into()),
                    }
                }
            }
            Payload::FunctionSection(r) => {
                for f in r {
                    funcs.push(f.map_err(|e| e.to_string())?);
                }
            }
            Payload::GlobalSection(r) => {
                for g in r {
                    globals.push(g.map_err(|e| e.to_string())?.ty);
                }
            }
            Payload::MemorySection(r) => {
                for m in r {
                    memories.push(m.map_err(|e| e.to_string())?);
                }
            }
            Payload::TableSection(r) => {
                for t in r {
                    tables.push(t.map_err(|e| e.to_string())?.ty);
                }
            }
            Payload::ExportSection(r) => {
                for e in r {
                    let e = e.map_err(|e| e.to_string())?;
                    exports.insert(e.name, (e.kind, e.index));
                }
            }
            // Both profiles export the EH runtime. The LLVM pass emits calls
            // to the continuation resume-point helpers only in instrumented code.
            Payload::CodeSectionEntry(body) if !continuation_instrumented => {
                if let Some(&(K::Func, push)) = exports.get("parru_l4_cont_push_u32") {
                    for op in body.get_operators_reader().map_err(|e| e.to_string())? {
                        if matches!(op,Ok(Operator::Call{function_index}) if function_index==push) {
                            continuation_instrumented = true;
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let index = |name: &str, k: K| {
        exports
            .get(name)
            .filter(|(kind, _)| *kind == k)
            .map(|(_, i)| *i as usize)
            .ok_or_else(|| format!("missing CPython {k:?} export {name}"))
    };
    let ti = index("__indirect_function_table", K::Table)?;
    let t = tables[ti];
    let m = memories[index("memory", K::Memory)?];
    if ti != 0
        || !t.table64
        || t.element_type != RefType::FUNCREF
        || !m.memory64
        || m.initial == 0
        || t.initial == 0
    {
        return Err("invalid CPython memory64/table64 descriptors".into());
    }
    for (name, mutable) in [("__stack_pointer", true), ("__dso_handle", false)] {
        let g = globals[index(name, K::Global)?];
        if g.content_type != V::I64 || g.mutable != mutable {
            return Err(format!("invalid {name}"));
        }
    }
    for &(name, sig) in CORE_FUNCTIONS {
        let ft = &types[funcs[index(name, K::Func)?] as usize];
        let encode = |v: &V| match v {
            V::I64 => 'l',
            V::I32 => 'i',
            _ => '?',
        };
        if !ft
            .params()
            .iter()
            .map(encode)
            .chain(['>'])
            .chain(ft.results().iter().map(encode))
            .eq(sig.chars())
        {
            return Err(format!("wrong signature for {name}"));
        }
    }
    let elem_slots = parse_exported_elem_slots(core, 0)?;
    if elem_slots.is_empty() || elem_slots.values().any(|&v| v == 0 || v >= t.initial) {
        return Err("invalid CPython table slots".into());
    }
    Ok(AdmittedCpythonComponent {
        core_sha256,
        continuation_instrumented,
        table64_min: t.initial,
        memory64_min: m.initial,
        elem_slots,
    })
}

pub(crate) enum DynamicMainPre {
    FrozenCore {
        pre: Arc<InstancePre<DynHostState>>,
        elem_slots: Arc<HashMap<String, u64>>,
        authenticated: bool,
    },
    Component {
        pre: Arc<KernelWorldPre<DynHostState>>,
        elem_slots: Arc<HashMap<String, u64>>,
        core_sha256: String,
        continuation_instrumented: bool,
    },
}

impl DynamicMainPre {
    pub(crate) fn frozen(
        digest: &str,
        pre: Arc<InstancePre<DynHostState>>,
        elem_slots: Arc<HashMap<String, u64>>,
    ) -> Result<Self, String> {
        if !matches!(digest, FROZEN_DYN | FROZEN_CONT) {
            return Err("unauthenticated frozen CPython core".into());
        }
        Ok(Self::FrozenCore {
            pre,
            elem_slots,
            authenticated: true,
        })
    }

    pub(crate) fn component(
        engine: &Engine,
        bytes: &[u8],
        policy: EngineIsaPolicy,
    ) -> Result<Self, String> {
        let a = admit_cpython_component(bytes, None, policy)?;
        let compile = || -> W<_> {
            let mut linker = ComponentLinker::new(engine);
            crate::cpython_guest::add_kernel_shared_imports_to_linker(
                &mut linker,
                |s: &mut DynHostState| &mut s.host,
            )?;
            dylink::add_to_linker::<_, HasSelf<DynHostState>>(&mut linker, |s| s)?;
            abi::add_to_linker::<_, HasSelf<DynHostState>>(&mut linker, |s| s)?;
            let component = Component::new(engine, bytes)?;
            KernelWorldPre::new(linker.instantiate_pre(&component)?)
        };
        let pre = Arc::new(compile().map_err(|e| format!("prepare dynamic kernel: {e:#}"))?);
        Ok(Self::Component {
            pre,
            elem_slots: Arc::new(a.elem_slots),
            core_sha256: a.core_sha256,
            continuation_instrumented: a.continuation_instrumented,
        })
    }
}

/// Cached compiled `dylink.0` side module with pre-parsed metadata, element slots, and SHA-256 digest.
#[derive(Clone)]
pub struct CachedDylinkSideModule {
    ctor: bool,
    pub sha256: String,
    pub mem_info: DylinkMemInfo,
    pub rel_elem_slots: Arc<HashMap<String, u64>>,
    pub module: Arc<wasmtime::Module>,
}

pub type BundleWasmCache = Arc<Mutex<HashMap<PathBuf, (u64, u128, CachedDylinkSideModule)>>>;
pub type SiteZipCache = Arc<Mutex<HashMap<PathBuf, (u64, u128, String, Arc<Vec<u8>>)>>>;

fn file_stat_key(path: &Path) -> Option<(u64, u128)> {
    let meta = std::fs::metadata(path).ok()?;
    let len = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((len, mtime_ns))
}

pub(crate) fn module_cache_get(
    cache: &Mutex<BTreeMap<String, Arc<wasmtime::Module>>>,
    order: &Mutex<VecDeque<String>>,
    key: &str,
) -> Option<Arc<wasmtime::Module>> {
    let found = lock_unpoisoned(cache).get(key).cloned();
    if found.is_some() {
        let mut ord = lock_unpoisoned(order);
        if let Some(pos) = ord.iter().position(|k| k == key) {
            ord.remove(pos);
        }
        ord.push_back(key.to_owned());
    }
    found
}

pub(crate) fn module_cache_insert(
    cache: &Mutex<BTreeMap<String, Arc<wasmtime::Module>>>,
    order: &Mutex<VecDeque<String>>,
    key: String,
    module: Arc<wasmtime::Module>,
    max_entries: usize,
) {
    let cap = max_entries.max(1);
    let mut map = lock_unpoisoned(cache);
    let mut ord = lock_unpoisoned(order);
    if !map.contains_key(&key) {
        while map.len() >= cap {
            if let Some(oldest) = ord.pop_front() {
                map.remove(&oldest);
            } else if map.pop_first().is_none() {
                break;
            }
        }
    } else if let Some(pos) = ord.iter().position(|k| k == &key) {
        ord.remove(pos);
    }
    map.insert(key.clone(), module);
    ord.push_back(key);
}

/// Shared dynamic-linking policy/catalog configuration for a session.
pub struct DylinkConfig {
    pub catalog: DylinkBundleCatalog,
    pub policy: EngineIsaPolicy,
    pub allowed_bundles: Option<BTreeSet<String>>,
    pub auto_link: bool,
    /// Opt-in gate allowing guest code to call `dlopen` on arbitrary unsigned
    /// PatchFS `.wasm` modules (`SEC-08`). Default `false` (signed catalog bundles
    /// and builtin self handles remain allowed).
    pub allow_unsigned_guest_dlopen: bool,
    pub module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
    pub module_cache_order: Arc<Mutex<VecDeque<String>>>,
    pub bundle_wasm_cache: BundleWasmCache,
    pub site_zip_cache: SiteZipCache,
}

impl DylinkConfig {
    pub fn empty(policy: EngineIsaPolicy) -> Self {
        Self {
            catalog: DylinkBundleCatalog::empty(),
            policy,
            allowed_bundles: None,
            auto_link: false,
            allow_unsigned_guest_dlopen: false,
            module_cache: Arc::new(Mutex::new(BTreeMap::new())),
            module_cache_order: Arc::new(Mutex::new(VecDeque::new())),
            bundle_wasm_cache: Arc::new(Mutex::new(HashMap::new())),
            site_zip_cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

/// Receipt returned after linking an ad-hoc Wasm64 `dylink.0` module (e.g. Cython extension).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LinkedExtensionReceipt {
    pub name: String,
    pub wasm_sha256: String,
    pub extensions: Vec<[String; 2]>,
    pub exported_functions: Vec<String>,
    pub exported_data: Vec<String>,
    pub isa_extensions: Vec<String>,
}

const ABI_VOID: u32 = 0;
const ABI_I8_S: u32 = 1;
const ABI_I8_U: u32 = 2;
const ABI_I16_S: u32 = 3;
const ABI_I16_U: u32 = 4;
const ABI_I32_S: u32 = 5;
const ABI_I32_U: u32 = 6;
const ABI_I64_S: u32 = 7;
const ABI_I64_U: u32 = 8;
const ABI_F32: u32 = 9;
const ABI_F64: u32 = 10;
const ABI_PTR: u32 = 11;
const ABI_LONGDOUBLE: u32 = 12;
const ABI_STRUCT_INDIRECT: u32 = 13;
const ABI_STRUCT_I32: u32 = 14;
const ABI_STRUCT_I64: u32 = 15;
const ABI_STRUCT_F32: u32 = 16;
const ABI_STRUCT_F64: u32 = 17;

const ERR_LINUX_EPERM: i32 = 1;
const ERR_LINUX_EACCES: i32 = 13;
const ERR_LINUX_ENOEXEC: i32 = 8;
const ERR_LINUX_EINVAL: i32 = 22;

const GLOBAL_SELF_DL_HANDLE: i64 = 1;

#[derive(Clone, Copy, Debug)]
struct FfiArgDesc {
    kind: u32,
    size: u32,
    align: u32,
}

impl FfiArgDesc {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        Some(Self {
            kind: read_u32_le(bytes, 0),
            size: read_u32_le(bytes, 4),
            align: read_u32_le(bytes, 8).max(1),
        })
    }

    fn is_sret(&self, wasm_results: &[ValType], wasm_params: &[ValType]) -> bool {
        matches!(self.kind, ABI_LONGDOUBLE | ABI_STRUCT_INDIRECT)
            || (matches!(
                self.kind,
                ABI_STRUCT_I32 | ABI_STRUCT_I64 | ABI_STRUCT_F32 | ABI_STRUCT_F64
            ) && wasm_results.is_empty()
                && matches!(wasm_params.first(), Some(ValType::I64)))
    }

    fn closure_sret(&self) -> bool {
        matches!(self.kind, ABI_LONGDOUBLE | ABI_STRUCT_INDIRECT)
    }

    fn scalar_val_type(&self) -> Option<ValType> {
        match self.kind {
            ABI_VOID => None,
            ABI_I8_S | ABI_I8_U | ABI_I16_S | ABI_I16_U | ABI_I32_S | ABI_I32_U
            | ABI_STRUCT_I32 => Some(ValType::I32),
            ABI_I64_S | ABI_I64_U | ABI_PTR | ABI_STRUCT_I64 => Some(ValType::I64),
            ABI_F32 | ABI_STRUCT_F32 => Some(ValType::F32),
            ABI_F64 | ABI_STRUCT_F64 => Some(ValType::F64),
            _ => None,
        }
    }
}

/// Classify instructions directly from the pinned parser's proposal table.
/// Formatting every instruction for a string-prefix check is expensive on
/// multi-megabyte components. Only construct diagnostics on rejection.
fn check_dylink_operator(op: &Operator<'_>) -> Result<bool, &'static str> {
    macro_rules! check {
        ($( @$proposal:ident $name:ident $({ $($arg:ident: $ty:ty),* })? => $visit:ident ($($ann:tt)*))*) => {
            match op {
                $(Operator::$name $({ $($arg: _),* })? => check!(@$proposal),)*
                _ => Err("unrecognized Wasm instruction"),
            }
        };
        (@simd) => { Ok(true) };
        (@relaxed_simd) => { Err("relaxed-simd instruction forbidden in Parru") };
        (@gc) => { Err("WasmGC instruction forbidden in Parru") };
        (@custom_descriptors) => { Err("WasmGC instruction forbidden in Parru") };
        (@shared_everything_threads) => { Err("shared-everything threads forbidden in Parru") };
        (@exceptions) => { Err("Wasm exception instructions forbidden in Parru") };
        (@legacy_exceptions) => { Err("Wasm exception instructions forbidden in Parru") };
        (@$other:ident) => { Ok(false) };
    }
    wasmtime::wasmparser::for_each_operator!(check)
}

/// Validate a Wasm64 `dylink.0` module against Parru's ISA policy (zero WasmGC,
/// zero `relaxed-simd`, zero Wasm exceptions, and `simd128` strictly dual-gated).
pub fn validate_dylink_isa(
    wasm_bytes: &[u8],
    policy: EngineIsaPolicy,
) -> Result<Vec<String>, String> {
    if !is_core_wasm_module(wasm_bytes) {
        return Err("D15: artifact is not a valid core Wasm64 module".to_owned());
    }
    let mut uses_simd = false;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| format!("wasmparser error: {e}"))?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec in reader {
                    let rec = rec.map_err(|e| format!("parse type section: {e}"))?;
                    for ty in rec.types() {
                        match &ty.composite_type.inner {
                            wasmtime::wasmparser::CompositeInnerType::Struct(_)
                            | wasmtime::wasmparser::CompositeInnerType::Array(_) => {
                                return Err(
                                    "policy denied: WasmGC types are forbidden in Parru".to_owned()
                                );
                            }
                            wasmtime::wasmparser::CompositeInnerType::Func(ft) => {
                                for vt in ft.params().iter().chain(ft.results().iter()) {
                                    if matches!(vt, wasmtime::wasmparser::ValType::V128) {
                                        uses_simd = true;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Payload::TagSection(_) => {
                return Err(
                    "policy denied: Wasm exception-handling tags are forbidden in Parru".to_owned(),
                );
            }
            Payload::CodeSectionEntry(body) => {
                let locals = body
                    .get_locals_reader()
                    .map_err(|e| format!("parse locals: {e}"))?;
                for loc in locals {
                    let (_, vt) = loc.map_err(|e| format!("parse local: {e}"))?;
                    if matches!(vt, wasmtime::wasmparser::ValType::V128) {
                        uses_simd = true;
                    }
                }
                let mut ops = body
                    .get_operators_reader()
                    .map_err(|e| format!("parse operators: {e}"))?;
                while !ops.eof() {
                    let op = ops.read().map_err(|e| format!("read operator: {e}"))?;
                    uses_simd |= check_dylink_operator(&op)
                        .map_err(|reason| format!("policy denied: {reason} ({op:?})"))?;
                }
            }
            _ => {}
        }
    }
    if uses_simd && !policy.allow_scientific_v128 {
        return Err(
            "policy denied: dylink module requires simd128 opt-in (EngineIsaPolicy.allow_scientific_v128 = false)"
                .to_owned(),
        );
    }
    if uses_simd {
        Ok(vec!["simd128".to_owned()])
    } else {
        Ok(Vec::new())
    }
}

#[derive(Clone)]
enum DlHandleEntry {
    GlobalSelf,
    SideModule {
        exported_funcs: HashMap<String, Func>,
        exported_data_addrs: HashMap<String, u64>,
    },
}

/// Replay only committed host links, in dependency order. Retain compiled
/// modules, not paths or guest-controlled file handles that may have changed.
#[derive(Clone)]
enum RestoreLink {
    Bundle(String),
    Extension {
        name: String,
        module: Arc<wasmtime::Module>,
        layout: DylinkMemInfo,
        slots: HashMap<String, u64>,
        extensions: Vec<(String, String)>,
    },
}

#[derive(Clone)]
struct DynSymbolTable {
    restore_links: Vec<RestoreLink>,
    mailbox_head_addr: Option<u64>,
    main_memory: Option<Memory>,
    main_table: Option<Table>,
    main_stack_pointer: Option<Global>,
    exported_funcs: HashMap<String, Func>,
    exported_globals: HashMap<String, Global>,
    /// Absolute linear-memory addresses for exported Const data symbols
    /// (main module exports absolute addresses; `--shared` side modules export
    /// offsets relative to `__memory_base`, relocated here on link).
    exported_data_addrs: HashMap<String, u64>,
    func_slots: HashMap<String, u64>,
    free_closure_slots: Vec<u64>,
    self_import_funcs: Vec<Option<Func>>,
    dl_handles: HashMap<i64, DlHandleEntry>,
    dl_by_path_sha: HashMap<(String, String), i64>,
    next_dl_handle: i64,
    ad_hoc_modules: Vec<String>,
    linked_bundles: Vec<String>,
    linked_set: BTreeSet<String>,
    linked_variant_by_name: BTreeMap<String, String>,
    site_zips_mounted: Vec<String>,
    extensions_registered: usize,
    last_error: Option<String>,
    eval_native_fn: Option<TypedFunc<(u64, u64, u64), u64>>,
    cabi_realloc_fn: Option<TypedFunc<(u64, u64, u64, u64), u64>>,
    py_err_set_interrupt_fn: Option<TypedFunc<(), ()>>,
    has_python_runtime: bool,
    py_warmed: bool,
}

impl DynSymbolTable {
    fn new(main_elem_slots: HashMap<String, u64>) -> Self {
        let mut dl_handles = HashMap::new();
        dl_handles.insert(GLOBAL_SELF_DL_HANDLE, DlHandleEntry::GlobalSelf);
        Self {
            mailbox_head_addr: None,
            main_memory: None,
            main_table: None,
            main_stack_pointer: None,
            exported_funcs: HashMap::new(),
            exported_globals: HashMap::new(),
            exported_data_addrs: HashMap::new(),
            func_slots: main_elem_slots,
            free_closure_slots: Vec::new(),
            self_import_funcs: Vec::new(),
            dl_handles,
            dl_by_path_sha: HashMap::new(),
            next_dl_handle: GLOBAL_SELF_DL_HANDLE + 1,
            restore_links: Vec::new(),
            ad_hoc_modules: Vec::new(),
            linked_bundles: Vec::new(),
            linked_set: BTreeSet::new(),
            linked_variant_by_name: BTreeMap::new(),
            site_zips_mounted: Vec::new(),
            extensions_registered: 0,
            last_error: None,
            eval_native_fn: None,
            cabi_realloc_fn: None,
            py_err_set_interrupt_fn: None,
            has_python_runtime: false,
            py_warmed: false,
        }
    }
}

pub struct DynHostState {
    pub host: CpythonHostState,
    engine: Engine,
    main: Arc<DynamicMainPre>,
    world: Option<Arc<KernelWorld>>,
    retire: bool,
    staging: Option<Plan>,
    host_staged_plan: Option<Plan>,
    host_published: bool,
    open_grpc_handles: HashSet<i64>,
    pending: Vec<Pending>,
    scratch_slot: Option<u64>,
    thunks: HashMap<u64, Func>,
    closure_slots: HashSet<u64>,
    last_value: i64,
    config: Arc<RwLock<DylinkConfig>>,
    syms: DynSymbolTable,
    readonly_zip_cache: ReadonlyZipCache,
    patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    channel_name: String,
    base_redactor: Arc<Redactor>,
    extra_redactor: crate::net_http::SharedExtraRedactor,
    soft_interrupt_requested: Arc<AtomicBool>,
    grpc_broker: Arc<Mutex<crate::net_grpc::HostGrpcBroker>>,
    http_broker: Arc<Mutex<crate::net_http::HostHttpBroker>>,
    legacy_ext_reg_dirty: bool,
}

// A cancelled spawn_blocking join can discard a successful open before
// the Store ever sees the handle. The ticket owns it until registration.
struct GrpcTicket {
    broker: Arc<Mutex<crate::net_grpc::HostGrpcBroker>>,
    handle: Option<i64>,
}

impl GrpcTicket {
    fn open(
        broker: Arc<Mutex<crate::net_grpc::HostGrpcBroker>>,
        req: &crate::net_grpc::GrpcStreamOpenRequest,
    ) -> Result<Self, parru_l4os::IpcError> {
        let handle = lock_unpoisoned(&broker).open_stream(req)?;
        Ok(Self {
            broker,
            handle: Some(handle),
        })
    }

    fn register(mut self, state: &mut DynHostState) -> i64 {
        let handle = self.handle.take().expect("new gRPC ticket");
        state.open_grpc_handles.insert(handle);
        handle
    }
}

impl Drop for GrpcTicket {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            lock_unpoisoned(&self.broker).close_stream(handle);
        }
    }
}

impl Drop for DynHostState {
    fn drop(&mut self) {
        // Child Stores can exit before the worker/recovery cleanup paths.
        self.retire_grpc();
    }
}

impl DynHostState {
    fn owned_grpc_broker(
        &self,
        handle: i64,
    ) -> Result<Arc<Mutex<crate::net_grpc::HostGrpcBroker>>, parru_l4os::IpcError> {
        if !self.open_grpc_handles.contains(&handle) {
            return Err(parru_l4os::IpcError::new(
                parru_l4os::IpcErrorCode::NotFound,
                "unknown gRPC stream handle",
            ));
        }
        Ok(self.grpc_broker.clone())
    }

    fn close_grpc(&mut self, handle: i64) -> i32 {
        if !self.open_grpc_handles.remove(&handle) {
            return ERR_ENOENT;
        }
        lock_unpoisoned(&self.grpc_broker).close_stream(handle)
    }

    fn retire_grpc(&mut self) {
        if self.open_grpc_handles.is_empty() {
            return;
        }
        let mut broker = lock_unpoisoned(&self.grpc_broker);
        for handle in std::mem::take(&mut self.open_grpc_handles) {
            broker.close_stream(handle);
        }
    }

    /// Allocate a guest buffer via `cabi_realloc` and copy `bytes` into guest linear memory.
    ///
    /// Fails closed with `Err(...)` whenever `bytes` is non-empty and `cabi_realloc`
    /// returns `0` (NULL / guest OOM) or an out-of-bounds address — NEVER writing to
    /// linear-memory address `0` (`SEC-06`).
    fn try_alloc_cabi(caller: &mut Caller<'_, Self>, bytes: &[u8]) -> Result<u64, String> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let realloc_fn = caller
            .data()
            .syms
            .exported_funcs
            .get("cabi_realloc")
            .copied()
            .ok_or_else(|| "guest missing cabi_realloc export".to_owned())?;
        let realloc: TypedFunc<(u64, u64, u64, u64), u64> = realloc_fn
            .typed(&mut *caller)
            .map_err(|e| format!("type cabi_realloc: {e}"))?;
        let ptr = realloc
            .call(&mut *caller, (0, 0, 1, bytes.len() as u64))
            .map_err(|e| format!("guest cabi_realloc trap: {e}"))?;
        if ptr == 0 {
            return Err(format!(
                "OutOfMemory: guest cabi_realloc returned NULL (0) for {} bytes",
                bytes.len()
            ));
        }
        let mem = caller
            .data()
            .syms
            .main_memory
            .ok_or_else(|| "guest main memory missing".to_owned())?;
        let start =
            usize::try_from(ptr).map_err(|_| "guest cabi_realloc pointer overflow".to_owned())?;
        let end = start
            .checked_add(bytes.len())
            .ok_or_else(|| "guest cabi_realloc range overflow".to_owned())?;
        let dst = mem
            .data_mut(&mut *caller)
            .get_mut(start..end)
            .ok_or_else(|| {
                format!(
                    "guest cabi_realloc pointer 0x{ptr:x}..+{} out of linear memory bounds",
                    bytes.len()
                )
            })?;
        dst.copy_from_slice(bytes);
        Ok(ptr)
    }

    fn write_mem_i32(caller: &mut Caller<'_, Self>, ptr: u64, val: i32) {
        if ptr == 0 {
            return;
        }
        if let Some(mem) = caller.data().syms.main_memory
            && let Ok(s) = usize::try_from(ptr)
            && let Some(end) = s.checked_add(4)
            && let Some(dst) = mem.data_mut(&mut *caller).get_mut(s..end)
        {
            dst.copy_from_slice(&val.to_le_bytes());
        }
    }

    fn write_mem_i64(caller: &mut Caller<'_, Self>, ptr: u64, val: i64) {
        if ptr == 0 {
            return;
        }
        if let Some(mem) = caller.data().syms.main_memory
            && let Ok(s) = usize::try_from(ptr)
            && let Some(end) = s.checked_add(8)
            && let Some(dst) = mem.data_mut(&mut *caller).get_mut(s..end)
        {
            dst.copy_from_slice(&val.to_le_bytes());
        }
    }

    fn write_mem_u64(caller: &mut Caller<'_, Self>, ptr: u64, val: u64) {
        if ptr == 0 {
            return;
        }
        if let Some(mem) = caller.data().syms.main_memory
            && let Ok(s) = usize::try_from(ptr)
            && let Some(end) = s.checked_add(8)
            && let Some(dst) = mem.data_mut(&mut *caller).get_mut(s..end)
        {
            dst.copy_from_slice(&val.to_le_bytes());
        }
    }
}

fn maybe_deliver_soft_interrupt(caller: &mut Caller<'_, DynHostState>) {
    if caller
        .data()
        .soft_interrupt_requested
        .swap(false, Ordering::SeqCst)
        && let Some(f) = caller.data().syms.py_err_set_interrupt_fn.clone()
    {
        let _ = f.call(&mut *caller, ());
    }
}

fn read_str_from_caller(caller: &mut Caller<'_, DynHostState>, ptr: u64, len: u64) -> String {
    let mem = match caller.data().syms.main_memory {
        Some(m) => m,
        None => return String::new(),
    };
    let Ok(s) = usize::try_from(ptr) else {
        return String::new();
    };
    let Ok(n) = usize::try_from(len) else {
        return String::new();
    };
    let Some(end) = s.checked_add(n) else {
        return String::new();
    };
    match mem.data(&mut *caller).get(s..end) {
        Some(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        None => String::new(),
    }
}

fn prepare_grpc_send(
    caller: &Caller<'_, DynHostState>,
    handle: i64,
    ptr: u64,
    len: u64,
    mode: i32,
) -> Result<Option<crate::net_grpc::PendingGrpcSend>, parru_l4os::IpcError> {
    use parru_l4os::{IpcError, IpcErrorCode};
    let broker = caller.data().owned_grpc_broker(handle)?;
    if len > crate::net_grpc::MAX_GRPC_FRAME_BYTES as u64 {
        return Err(IpcError::new(
            IpcErrorCode::QuotaExceeded,
            "gRPC payload too large",
        ));
    }
    let invalid = || IpcError::new(IpcErrorCode::InvalidInput, "invalid gRPC payload range");
    let data = if len == 0 {
        &[][..]
    } else {
        let start = usize::try_from(ptr)
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(invalid)?;
        let end = start.checked_add(len as usize).ok_or_else(invalid)?;
        let memory = caller.data().syms.main_memory.ok_or_else(invalid)?;
        memory.data(caller).get(start..end).ok_or_else(invalid)?
    };
    lock_unpoisoned(&broker).prepare_guest_frame(handle, data, mode)
}

fn read_bytes_from_caller(caller: &mut Caller<'_, DynHostState>, ptr: u64, len: u64) -> Vec<u8> {
    let mem = match caller.data().syms.main_memory {
        Some(m) => m,
        None => return Vec::new(),
    };
    let Ok(s) = usize::try_from(ptr) else {
        return Vec::new();
    };
    let Ok(n) = usize::try_from(len) else {
        return Vec::new();
    };
    let Some(end) = s.checked_add(n) else {
        return Vec::new();
    };
    mem.data(&mut *caller)
        .get(s..end)
        .map(<[u8]>::to_vec)
        .unwrap_or_default()
}

fn read_cabi_str_from_store(store: &mut Store<DynHostState>, ptr: u64, len: u64) -> String {
    if ptr == 0 || len == 0 {
        return String::new();
    }
    let Some(mem) = store.data().syms.main_memory else {
        return String::new();
    };
    let Ok(s) = usize::try_from(ptr) else {
        return String::new();
    };
    let Ok(n) = usize::try_from(len) else {
        return String::new();
    };
    let Some(end) = s.checked_add(n) else {
        return String::new();
    };
    mem.data(&mut *store)
        .get(s..end)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

fn read_bytes_at(data: &[u8], off: usize, len: usize) -> Option<&[u8]> {
    data.get(off..off.checked_add(len)?)
}

fn read_i32_le(data: &[u8], off: usize) -> i32 {
    read_bytes_at(data, off, 4)
        .and_then(|s| s.try_into().ok())
        .map(i32::from_le_bytes)
        .unwrap_or(0)
}

fn read_u32_le(data: &[u8], off: usize) -> u32 {
    read_bytes_at(data, off, 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

fn read_i64_le(data: &[u8], off: usize) -> i64 {
    read_bytes_at(data, off, 8)
        .and_then(|s| s.try_into().ok())
        .map(i64::from_le_bytes)
        .unwrap_or(0)
}

fn read_u64_le(data: &[u8], off: usize) -> u64 {
    read_bytes_at(data, off, 8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
        .unwrap_or(0)
}

impl KernelChildHost for DynHostState {
    fn spawn_kernel_child(
        &mut self,
        argv_json: String,
        cwd: String,
        env_json: String,
        sp_json: String,
    ) -> i64 {
        let parsed_argv = serde_json::from_str::<Vec<String>>(&argv_json).ok();
        let is_self_py = parsed_argv
            .as_ref()
            .and_then(|v| v.first())
            .is_some_and(|exe| crate::cpython_guest::is_allowed_python_exe(exe));
        if is_self_py {
            let cur_depth = self.host.spawn_depth();
            if cur_depth >= crate::cpython_guest::MAX_CHILD_SPAWN_DEPTH {
                return i64::from(crate::cpython_guest::ERR_EPERM);
            }
            let main = self.main.clone();
            if let Err(errno) = self.host.flush_all_dirty() {
                return i64::from(errno);
            }
            let engine = self.engine.clone();

            let patchfs = Arc::clone(&self.patchfs);
            let channel_id = self.channel_id;
            let channel_name = self.channel_name.clone();
            let base_redactor = Arc::clone(&self.base_redactor);
            let extra_redactor = Arc::clone(&self.extra_redactor);
            let turn_fuel = self.host.turn_fuel_arc();
            let parent_cancel = self.host.cancel_requested_arc();
            let soft_interrupt = Arc::new(AtomicBool::new(false));
            let turn_deadline = self.host.turn_deadline_arc();
            let timed_out = self.host.timed_out_arc();
            let max_output_bytes = self.host.max_output_bytes_arc();
            let child_limiter = self.host.memory_limiter_state().child_snapshot();
            let max_instances = self.host.max_instances();
            let readonly_zip_cache = Arc::clone(&self.readonly_zip_cache);
            let fs_acl = self.host.fs_acl_arc();
            let fs_acl_generation = self.host.fs_acl_generation_arc();
            let host_functions = self.host.host_functions_arc();
            let config = Arc::clone(&self.config);
            let grpc_broker = Arc::clone(&self.grpc_broker);
            let http_broker = Arc::clone(&self.http_broker);
            let parent_bundles: Vec<String> = {
                let syms = &self.syms;
                syms.linked_bundles
                    .iter()
                    .map(|name| match syms.linked_variant_by_name.get(name) {
                        Some(v) if !v.is_empty() => format!("{name}:{v}"),
                        _ => name.clone(),
                    })
                    .collect()
            };
            let child_code = crate::cpython_guest::build_child_bootstrap_code(
                &argv_json, &cwd, &env_json, &sp_json,
            );
            let next_depth = cur_depth.saturating_add(1);
            return self.host.spawn_child_actor(
                "parru-dyn-py-child",
                8 * 1024 * 1024,
                true,
                Some(engine.clone()),
                move |child_stdin, cancel| {
                    let mut result = crate::cpython_guest::ChildWaitResult {
                        status: 0,
                        exit_code: 1,
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    };
                    if cancel.load(Ordering::SeqCst)
                        || is_turn_deadline_expired(&turn_deadline, &timed_out)
                    {
                        result.status = crate::cpython_guest::ERR_EIO;
                        result.stderr = b"dynamic child cancelled before start".to_vec();
                        return result;
                    }
                    let Ok(mut store) = DynamicCpythonGuest::build_store(
                        &engine,
                        &main,
                        Arc::default(),
                        Arc::default(),
                        Arc::clone(&patchfs),
                        channel_id,
                        &channel_name,
                        Arc::clone(&base_redactor),
                        Arc::clone(&extra_redactor),
                        Arc::clone(&turn_fuel),
                        Arc::clone(&cancel),
                        Arc::clone(&soft_interrupt),
                        Arc::clone(&turn_deadline),
                        Arc::clone(&timed_out),
                        Arc::clone(&max_output_bytes),
                        Arc::new(AtomicBool::new(false)),
                        child_limiter,
                        max_instances,
                        Arc::clone(&readonly_zip_cache),
                        Arc::clone(&fs_acl),
                        Arc::clone(&fs_acl_generation),
                        Arc::clone(&host_functions),
                        Arc::clone(&config),
                        Arc::clone(&grpc_broker),
                        Arc::clone(&http_broker),
                    ) else {
                        result.status = crate::cpython_guest::ERR_EIO;
                        result.stderr = b"failed to instantiate dynamic child store".to_vec();
                        return result;
                    };
                    store
                        .data_mut()
                        .host
                        .set_child_context(Some(child_stdin), next_depth);
                    crate::cpython_guest::install_child_epoch_deadline_callback(
                        &mut store,
                        cancel,
                        Some(parent_cancel),
                        turn_deadline,
                        timed_out,
                    );
                    store.set_epoch_deadline(0);
                    if matches!(main.as_ref(), DynamicMainPre::Component { .. }) {
                        return DynamicCpythonGuest::run_component_child(
                            &mut store,
                            &parent_bundles,
                            child_code,
                        )
                        .unwrap_or_else(|message| {
                            crate::cpython_guest::ChildWaitResult {
                                status: crate::cpython_guest::ERR_EIO,
                                exit_code: 1,
                                stdout: Vec::new(),
                                stderr: message.into_bytes(),
                            }
                        });
                    }
                    for spec in &parent_bundles {
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut store);
                        if let Err(err) = drive(None, link_bundle_on_ctx(&mut ctx, spec)) {
                            result.status = crate::cpython_guest::ERR_EIO;
                            result.stderr =
                                format!("failed to link child bundle {spec}: {err}").into_bytes();
                            return result;
                        }
                    }
                    // Preserve per-store epoch isolation & wall-clock deadline (`X2-05`).
                    store.set_epoch_deadline(1);
                    let eval_typed = store.data().syms.eval_native_fn.clone();
                    let realloc_typed = store.data().syms.cabi_realloc_fn.clone();
                    let (Some(eval_fn), Some(realloc_fn)) = (eval_typed, realloc_typed) else {
                        result.status = crate::cpython_guest::ERR_EIO;
                        result.stderr = b"child guest missing eval-native export".to_vec();
                        return result;
                    };
                    let code_bytes = child_code.as_bytes();
                    let code_ptr = if code_bytes.is_empty() {
                        0
                    } else {
                        let Ok(p) = realloc_fn.call(&mut store, (0, 0, 1, code_bytes.len() as u64))
                        else {
                            result.status = crate::cpython_guest::ERR_EIO;
                            return result;
                        };
                        if p == 0 {
                            result.status = ERR_ENOMEM;
                            result.stderr =
                                b"OutOfMemory: child cabi_realloc returned NULL".to_vec();
                            return result;
                        }
                        let Some(mem) = store.data().syms.main_memory else {
                            result.status = crate::cpython_guest::ERR_EIO;
                            return result;
                        };
                        let Ok(start) = usize::try_from(p) else {
                            result.status = ERR_ENOMEM;
                            return result;
                        };
                        let Some(end) = start.checked_add(code_bytes.len()) else {
                            result.status = ERR_ENOMEM;
                            return result;
                        };
                        let Some(dst) = mem.data_mut(&mut store).get_mut(start..end) else {
                            result.status = ERR_ENOMEM;
                            result.stderr =
                                b"OutOfMemory: child cabi_realloc out of bounds".to_vec();
                            return result;
                        };
                        dst.copy_from_slice(code_bytes);
                        p
                    };
                    match eval_fn.call(&mut store, (1, code_ptr, code_bytes.len() as u64)) {
                        Ok(ret_ptr) => {
                            let raw_hdr = if ret_ptr == 0 {
                                Vec::new()
                            } else {
                                store
                                    .data()
                                    .syms
                                    .main_memory
                                    .and_then(|mem| {
                                        let off = usize::try_from(ret_ptr).ok()?;
                                        let end = off.checked_add(80)?;
                                        mem.data(&store).get(off..end).map(<[u8]>::to_vec)
                                    })
                                    .unwrap_or_default()
                            };
                            if raw_hdr.len() == 80 {
                                let ok = read_i32_le(&raw_hdr, 0);
                                let value = read_i64_le(&raw_hdr, 24);
                                let out_ptr = read_u64_le(&raw_hdr, 32);
                                let out_len = read_u64_le(&raw_hdr, 40);
                                let err_ptr = read_u64_le(&raw_hdr, 48);
                                let err_len = read_u64_le(&raw_hdr, 56);
                                let sum_ptr = read_u64_le(&raw_hdr, 64);
                                let sum_len = read_u64_le(&raw_hdr, 72);
                                let resp_out =
                                    read_cabi_str_from_store(&mut store, out_ptr, out_len);
                                let resp_err =
                                    read_cabi_str_from_store(&mut store, err_ptr, err_len);
                                let resp_sum =
                                    read_cabi_str_from_store(&mut store, sum_ptr, sum_len);
                                let extra = extra_redactor.read().ok().and_then(|g| g.clone());
                                let (h_out, h_err) = store.data_mut().host.drain_redacted();
                                let out_s = if h_out.is_empty() {
                                    crate::cpython_guest::redact_utf8_with_extra(
                                        &base_redactor,
                                        extra.as_deref(),
                                        resp_out.as_bytes(),
                                    )
                                } else {
                                    h_out
                                };
                                let err_s = if h_err.is_empty() {
                                    crate::cpython_guest::redact_utf8_with_extra(
                                        &base_redactor,
                                        extra.as_deref(),
                                        resp_err.as_bytes(),
                                    )
                                } else {
                                    h_err
                                };
                                result.status = 0;
                                result.exit_code = if ok == 0 {
                                    i32::try_from(value).unwrap_or(0)
                                } else {
                                    1
                                };
                                result.stdout = out_s.into_bytes();
                                result.stderr = err_s.into_bytes();
                                if ok != 0 && result.stderr.is_empty() {
                                    result.stderr = crate::cpython_guest::redact_utf8_with_extra(
                                        &base_redactor,
                                        extra.as_deref(),
                                        resp_sum.as_bytes(),
                                    )
                                    .into_bytes();
                                }
                            } else {
                                result.status = crate::cpython_guest::ERR_EIO;
                            }
                        }
                        Err(err) => {
                            result.status = crate::cpython_guest::ERR_EIO;
                            result.exit_code = 1;
                            result.stderr = format!("dynamic child trap: {err:#}").into_bytes();
                        }
                    }
                    if let Err(errno) = store.data_mut().host.flush_all_dirty() {
                        result.status = errno;
                        result.exit_code = 1;
                        result.stderr = b"child PatchFS flush failed".to_vec();
                    }
                    result
                },
            );
        }
        runtime_io_host_ops::child_spawn(&mut self.host, argv_json, cwd, env_json, sp_json)
    }
}

pub(crate) fn build_l4_linker(engine: &Engine) -> Result<Linker<DynHostState>, String> {
    let mut linker: Linker<DynHostState> = Linker::new(engine);

    linker
        .func_wrap(
            "l4",
            "fs-open",
            |mut caller: Caller<'_, DynHostState>, ptr: u64, len: u64, flags: u32| -> i64 {
                maybe_deliver_soft_interrupt(&mut caller);
                let path = read_str_from_caller(&mut caller, ptr, len);
                patchfs_host_ops::open(&mut caller.data_mut().host, path, flags)
            },
        )
        .map_err(|e| format!("link l4.fs-open: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-close",
            |mut caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                patchfs_host_ops::close(&mut caller.data_mut().host, handle)
            },
        )
        .map_err(|e| format!("link l4.fs-close: {e}"))?;

    // The checked ABI is the canonical memory64 result<list<u8>, s32>.
    // Legacy modules only have a slice return. Trap on error in that ABI.
    for (import, checked) in [("fs-read-checked", true), ("fs-read", false)] {
        linker
            .func_wrap(
                "l4",
                import,
                move |mut caller: Caller<'_, DynHostState>,
                      handle: i64,
                      offset: u64,
                      max_len: u64,
                      ret_ptr: u64|
                      -> wasmtime::Result<()> {
                    maybe_deliver_soft_interrupt(&mut caller);
                    let mut ret = [0u8; 24];
                    let payload = if checked { 8 } else { 0 };
                    match patchfs_host_ops::read(
                        &mut caller.data_mut().host,
                        handle,
                        offset,
                        max_len,
                    ) {
                        Ok(bytes) => {
                            if !bytes.is_empty() {
                                let ptr = DynHostState::try_alloc_cabi(&mut caller, &bytes)
                                    .map_err(|msg| {
                                        wasmtime::Error::msg(format!("l4.fs-read: {msg}"))
                                    })?;
                                ret[payload..payload + 8].copy_from_slice(&ptr.to_le_bytes());
                                ret[payload + 8..payload + 16]
                                    .copy_from_slice(&(bytes.len() as u64).to_le_bytes());
                            }
                        }
                        Err(errno) if checked => {
                            ret[0] = 1;
                            ret[8..12].copy_from_slice(&errno.to_le_bytes());
                        }
                        Err(errno) => {
                            return Err(wasmtime::Error::msg(format!("l4.fs-read: errno {errno}")));
                        }
                    }
                    let mem = caller
                        .data()
                        .syms
                        .main_memory
                        .ok_or_else(|| wasmtime::Error::msg("missing guest memory"))?;
                    let start = usize::try_from(ret_ptr)
                        .map_err(|_| wasmtime::Error::msg("invalid fs-read result pointer"))?;
                    mem.write(&mut caller, start, &ret[..payload + 16])
                        .map_err(|_| wasmtime::Error::msg("fs-read result out of bounds"))
                },
            )
            .map_err(|e| format!("link l4.{import}: {e}"))?;
    }

    linker
        .func_wrap(
            "l4",
            "fs-splice",
            |mut caller: Caller<'_, DynHostState>,
             handle: i64,
             offset: u64,
             delete_len: u64,
             data_ptr: u64,
             data_len: u64|
             -> i64 {
                maybe_deliver_soft_interrupt(&mut caller);
                let data = read_bytes_from_caller(&mut caller, data_ptr, data_len);
                patchfs_host_ops::splice(
                    &mut caller.data_mut().host,
                    handle,
                    offset,
                    delete_len,
                    data,
                )
            },
        )
        .map_err(|e| format!("link l4.fs-splice: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-truncate",
            |mut caller: Caller<'_, DynHostState>, handle: i64, new_size: u64| -> i32 {
                patchfs_host_ops::truncate(&mut caller.data_mut().host, handle, new_size)
            },
        )
        .map_err(|e| format!("link l4.fs-truncate: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-fdatasync",
            |mut caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                patchfs_host_ops::fdatasync(&mut caller.data_mut().host, handle)
            },
        )
        .map_err(|e| format!("link l4.fs-fdatasync: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-stat",
            |mut caller: Caller<'_, DynHostState>, path_ptr: u64, path_len: u64, ret_ptr: u64| {
                let path = read_str_from_caller(&mut caller, path_ptr, path_len);
                let st = patchfs_host_ops::stat_raw(&mut caller.data_mut().host, path);
                DynHostState::write_mem_i32(&mut caller, ret_ptr, st.status);
                if let Some(p) = ret_ptr.checked_add(4) {
                    DynHostState::write_mem_i32(&mut caller, p, st.is_dir);
                }
                if let Some(p) = ret_ptr.checked_add(8) {
                    DynHostState::write_mem_u64(&mut caller, p, st.size_bytes);
                }
                if let Some(p) = ret_ptr.checked_add(16) {
                    DynHostState::write_mem_i64(&mut caller, p, st.mtime_ns);
                }
                if let Some(p) = ret_ptr.checked_add(24) {
                    DynHostState::write_mem_i32(&mut caller, p, st.has_conflicts);
                }
                if let Some(p) = ret_ptr.checked_add(28) {
                    DynHostState::write_mem_i32(&mut caller, p, st.pad);
                }
            },
        )
        .map_err(|e| format!("link l4.fs-stat: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-fstat",
            |mut caller: Caller<'_, DynHostState>, handle: i64, ret_ptr: u64| {
                let st = patchfs_host_ops::fstat_raw(&mut caller.data_mut().host, handle);
                DynHostState::write_mem_i32(&mut caller, ret_ptr, st.status);
                if let Some(p) = ret_ptr.checked_add(4) {
                    DynHostState::write_mem_i32(&mut caller, p, st.is_dir);
                }
                if let Some(p) = ret_ptr.checked_add(8) {
                    DynHostState::write_mem_u64(&mut caller, p, st.size_bytes);
                }
                if let Some(p) = ret_ptr.checked_add(16) {
                    DynHostState::write_mem_i64(&mut caller, p, st.mtime_ns);
                }
                if let Some(p) = ret_ptr.checked_add(24) {
                    DynHostState::write_mem_i32(&mut caller, p, st.has_conflicts);
                }
                if let Some(p) = ret_ptr.checked_add(28) {
                    DynHostState::write_mem_i32(&mut caller, p, st.pad);
                }
            },
        )
        .map_err(|e| format!("link l4.fs-fstat: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-unlink",
            |mut caller: Caller<'_, DynHostState>, ptr: u64, len: u64| -> i32 {
                let path = read_str_from_caller(&mut caller, ptr, len);
                patchfs_host_ops::unlink(&mut caller.data_mut().host, path)
            },
        )
        .map_err(|e| format!("link l4.fs-unlink: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-mkdir",
            |mut caller: Caller<'_, DynHostState>, ptr: u64, len: u64| -> i32 {
                let path = read_str_from_caller(&mut caller, ptr, len);
                patchfs_host_ops::mkdir(&mut caller.data_mut().host, path)
            },
        )
        .map_err(|e| format!("link l4.fs-mkdir: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-rmdir",
            |mut caller: Caller<'_, DynHostState>, ptr: u64, len: u64| -> i32 {
                let path = read_str_from_caller(&mut caller, ptr, len);
                patchfs_host_ops::rmdir(&mut caller.data_mut().host, path)
            },
        )
        .map_err(|e| format!("link l4.fs-rmdir: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-rename",
            |mut caller: Caller<'_, DynHostState>,
             old_ptr: u64,
             old_len: u64,
             new_ptr: u64,
             new_len: u64|
             -> i32 {
                let old_path = read_str_from_caller(&mut caller, old_ptr, old_len);
                let new_path = read_str_from_caller(&mut caller, new_ptr, new_len);
                patchfs_host_ops::rename(&mut caller.data_mut().host, old_path, new_path)
            },
        )
        .map_err(|e| format!("link l4.fs-rename: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-listdir-count",
            |mut caller: Caller<'_, DynHostState>, ptr: u64, len: u64| -> i64 {
                let path = read_str_from_caller(&mut caller, ptr, len);
                patchfs_host_ops::listdir_count(&mut caller.data_mut().host, path)
            },
        )
        .map_err(|e| format!("link l4.fs-listdir-count: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "fs-listdir-entry",
            |mut caller: Caller<'_, DynHostState>,
             path_ptr: u64,
             path_len: u64,
             index: i64,
             ret_ptr: u64| {
                let path = read_str_from_caller(&mut caller, path_ptr, path_len);
                let entry =
                    patchfs_host_ops::listdir_entry(&mut caller.data_mut().host, path, index);
                let name_bytes = entry.name.as_bytes();
                let (status, is_dir, nptr, nlen) = if name_bytes.is_empty() {
                    (entry.status, entry.is_dir, 0u64, 0u64)
                } else {
                    match DynHostState::try_alloc_cabi(&mut caller, name_bytes) {
                        Ok(ptr) => (entry.status, entry.is_dir, ptr, name_bytes.len() as u64),
                        Err(_) => (ERR_ENOMEM, 0, 0u64, 0u64),
                    }
                };
                DynHostState::write_mem_i32(&mut caller, ret_ptr, status);
                if let Some(p) = ret_ptr.checked_add(4) {
                    DynHostState::write_mem_i32(&mut caller, p, is_dir);
                }
                if let Some(p) = ret_ptr.checked_add(8) {
                    DynHostState::write_mem_u64(&mut caller, p, nptr);
                }
                if let Some(p) = ret_ptr.checked_add(16) {
                    DynHostState::write_mem_u64(&mut caller, p, nlen);
                }
            },
        )
        .map_err(|e| format!("link l4.fs-listdir-entry: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "io-write",
            |mut caller: Caller<'_, DynHostState>, kind: i32, ptr: u64, len: u64| -> i64 {
                let data = read_bytes_from_caller(&mut caller, ptr, len);
                let rc = runtime_io_host_ops::write_bytes(&mut caller.data_mut().host, kind, data);
                maybe_deliver_soft_interrupt(&mut caller);
                rc
            },
        )
        .map_err(|e| format!("link l4.io-write: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "read-stdin",
            |mut caller: Caller<'_, DynHostState>,
             max_len: u64,
             ret_ptr: u64|
             -> wasmtime::Result<()> {
                let data = runtime_io_host_ops::read_stdin(&mut caller.data_mut().host, max_len);
                maybe_deliver_soft_interrupt(&mut caller);
                let out_ptr = if data.is_empty() {
                    0
                } else {
                    match DynHostState::try_alloc_cabi(&mut caller, &data) {
                        Ok(ptr) => ptr,
                        Err(msg) => {
                            DynHostState::write_mem_u64(&mut caller, ret_ptr, 0);
                            if let Some(len_ptr) = ret_ptr.checked_add(8) {
                                DynHostState::write_mem_u64(&mut caller, len_ptr, 0);
                            }
                            return Err(wasmtime::Error::msg(format!("l4.read-stdin: {msg}")));
                        }
                    }
                };
                let out_len = if out_ptr == 0 { 0 } else { data.len() as u64 };
                DynHostState::write_mem_u64(&mut caller, ret_ptr, out_ptr);
                if let Some(len_ptr) = ret_ptr.checked_add(8) {
                    DynHostState::write_mem_u64(&mut caller, len_ptr, out_len);
                }
                Ok(())
            },
        )
        .map_err(|e| format!("link l4.read-stdin: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "sleep-ns",
            |mut caller: Caller<'_, DynHostState>, ns: u64| {
                runtime_io_host_ops::sleep_ns(&mut caller.data_mut().host, ns);
                maybe_deliver_soft_interrupt(&mut caller);
            },
        )
        .map_err(|e| format!("link l4.sleep-ns: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "child-spawn",
            |mut caller: Caller<'_, DynHostState>,
             argv_ptr: u64,
             argv_len: u64,
             cwd_ptr: u64,
             cwd_len: u64,
             env_ptr: u64,
             env_len: u64,
             sp_ptr: u64,
             sp_len: u64|
             -> i64 {
                let argv_json = read_str_from_caller(&mut caller, argv_ptr, argv_len);
                let cwd = read_str_from_caller(&mut caller, cwd_ptr, cwd_len);
                let env_json = read_str_from_caller(&mut caller, env_ptr, env_len);
                let sp_json = read_str_from_caller(&mut caller, sp_ptr, sp_len);
                caller
                    .data_mut()
                    .spawn_kernel_child(argv_json, cwd, env_json, sp_json)
            },
        )
        .map_err(|e| format!("link l4.child-spawn: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "child-stdin-write",
            |mut caller: Caller<'_, DynHostState>, handle: i64, ptr: u64, len: u64| -> i64 {
                let data = read_bytes_from_caller(&mut caller, ptr, len);
                runtime_io_host_ops::child_stdin_write(&mut caller.data_mut().host, handle, data)
            },
        )
        .map_err(|e| format!("link l4.child-stdin-write: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "child-stdin-close",
            |mut caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                runtime_io_host_ops::child_stdin_close(&mut caller.data_mut().host, handle)
            },
        )
        .map_err(|e| format!("link l4.child-stdin-close: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "child-poll",
            |mut caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                runtime_io_host_ops::child_poll(&mut caller.data_mut().host, handle)
            },
        )
        .map_err(|e| format!("link l4.child-poll: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "child-wait",
            |mut caller: Caller<'_, DynHostState>, handle: i64, ret_ptr: u64| {
                let res = runtime_io_host_ops::child_wait(&mut caller.data_mut().host, handle);
                let mut status = res.status;
                let (out_ptr, out_len) = if res.stdout.is_empty() {
                    (0u64, 0u64)
                } else {
                    match DynHostState::try_alloc_cabi(&mut caller, &res.stdout) {
                        Ok(ptr) => (ptr, res.stdout.len() as u64),
                        Err(_) => {
                            status = ERR_ENOMEM;
                            (0u64, 0u64)
                        }
                    }
                };
                let (err_ptr, err_len) = if status == ERR_ENOMEM || res.stderr.is_empty() {
                    (0u64, 0u64)
                } else {
                    match DynHostState::try_alloc_cabi(&mut caller, &res.stderr) {
                        Ok(ptr) => (ptr, res.stderr.len() as u64),
                        Err(_) => {
                            status = ERR_ENOMEM;
                            (0u64, 0u64)
                        }
                    }
                };
                DynHostState::write_mem_i32(&mut caller, ret_ptr, status);
                if let Some(p) = ret_ptr.checked_add(4) {
                    DynHostState::write_mem_i32(&mut caller, p, res.exit_code);
                }
                if let Some(p) = ret_ptr.checked_add(8) {
                    DynHostState::write_mem_u64(&mut caller, p, out_ptr);
                }
                if let Some(p) = ret_ptr.checked_add(16) {
                    DynHostState::write_mem_u64(&mut caller, p, out_len);
                }
                if let Some(p) = ret_ptr.checked_add(24) {
                    DynHostState::write_mem_u64(&mut caller, p, err_ptr);
                }
                if let Some(p) = ret_ptr.checked_add(32) {
                    DynHostState::write_mem_u64(&mut caller, p, err_len);
                }
            },
        )
        .map_err(|e| format!("link l4.child-wait: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "monotonic-now-ns",
            |mut caller: Caller<'_, DynHostState>| -> u64 {
                maybe_deliver_soft_interrupt(&mut caller);
                caller.data().host.monotonic_now_ns()
            },
        )
        .map_err(|e| format!("link l4.monotonic-now-ns: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "system-now-ns",
            |mut caller: Caller<'_, DynHostState>| -> u64 {
                maybe_deliver_soft_interrupt(&mut caller);
                unix_now_ns()
            },
        )
        .map_err(|e| format!("link l4.system-now-ns: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "hash-seed-xor",
            |mut caller: Caller<'_, DynHostState>| -> u64 {
                caller.data_mut().host.next_random_u64()
            },
        )
        .map_err(|e| format!("link l4.hash-seed-xor: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "check-interrupt",
            |mut caller: Caller<'_, DynHostState>| -> u32 {
                maybe_deliver_soft_interrupt(&mut caller);
                u32::from(caller.data().host.check_guest_interrupt())
            },
        )
        .map_err(|e| format!("link l4.check-interrupt: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "set-interrupt",
            |caller: Caller<'_, DynHostState>, flag: u32| {
                caller.data().host.set_cancelled(flag != 0);
            },
        )
        .map_err(|e| format!("link l4.set-interrupt: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "auto-link-enabled",
            |caller: Caller<'_, DynHostState>| -> i32 {
                let cfg = caller
                    .data()
                    .config
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                i32::from(cfg.auto_link && !cfg.catalog.is_empty())
            },
        )
        .map_err(|e| format!("link l4.auto-link-enabled: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "link-bundle",
            |mut caller: Caller<'_, DynHostState>, name_ptr: u64, name_len: u64| -> i32 {
                let spec = read_str_from_caller(&mut caller, name_ptr, name_len);
                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                match drive(None, link_bundle_on_ctx(&mut ctx, &spec)) {
                    Ok(_) => 0,
                    Err(msg) => {
                        let code =
                            if msg.contains("policy denied") || msg.contains("requires simd128") {
                                ERR_EACCES
                            } else if msg.contains("unavailable") || msg.contains("not present") {
                                ERR_ENOENT
                            } else if msg.contains("cyclic") {
                                ERR_EPERM
                            } else {
                                ERR_EIO
                            };
                        ctx.data_mut().syms.last_error = Some(msg);
                        code
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.link-bundle: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "ffi-call",
            |mut caller: Caller<'_, DynHostState>,
             fn_slot: u64,
             nfixed: u32,
             nargs: u32,
             rdesc_ptr: u64,
             adesc_ptr: u64,
             rval_ptr: u64,
             avalues_ptr: u64|
             -> i32 {
                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                drive(
                    None,
                    host_ffi_call(
                        &mut ctx,
                        fn_slot,
                        nfixed,
                        nargs,
                        rdesc_ptr,
                        adesc_ptr,
                        rval_ptr,
                        avalues_ptr,
                    ),
                )
            },
        )
        .map_err(|e| format!("link l4.ffi-call: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "ffi-alloc-closure-slot",
            |mut caller: Caller<'_, DynHostState>| -> u64 {
                if let Some(slot) = caller.data_mut().syms.free_closure_slots.pop() {
                    return slot;
                }
                let Some(table) = caller.data().syms.main_table else {
                    return 0;
                };
                match table.grow(&mut caller, 1, Ref::Func(None)) {
                    Ok(slot) => {
                        if slot == 0 {
                            table.grow(&mut caller, 1, Ref::Func(None)).unwrap_or(0)
                        } else {
                            slot
                        }
                    }
                    Err(_) => 0,
                }
            },
        )
        .map_err(|e| format!("link l4.ffi-alloc-closure-slot: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "ffi-prep-closure",
            |mut caller: Caller<'_, DynHostState>,
             slot: u64,
             nargs: u32,
             rdesc_ptr: u64,
             adesc_ptr: u64,
             fun_slot: u64,
             cif_ptr: u64,
             user_data_ptr: u64|
             -> i32 {
                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                host_ffi_prep_closure(
                    &mut ctx,
                    slot,
                    nargs,
                    rdesc_ptr,
                    adesc_ptr,
                    fun_slot,
                    cif_ptr,
                    user_data_ptr,
                )
            },
        )
        .map_err(|e| format!("link l4.ffi-prep-closure: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "ffi-free-closure",
            |mut caller: Caller<'_, DynHostState>, slot: u64| -> i32 {
                if slot == 0 {
                    return 0;
                }
                if let Some(table) = caller.data().syms.main_table {
                    let _ = table.set(&mut caller, slot, Ref::Func(None));
                    caller.data_mut().syms.free_closure_slots.push(slot);
                }
                0
            },
        )
        .map_err(|e| format!("link l4.ffi-free-closure: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "dlopen",
            |mut caller: Caller<'_, DynHostState>,
             path_ptr: u64,
             path_len: u64,
             _flags: i32,
             err_ptr: u64,
             err_cap: u64|
             -> i64 {
                let path = if path_ptr == 0 || path_len == 0 {
                    String::new()
                } else {
                    read_str_from_caller(&mut caller, path_ptr, path_len)
                };
                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                match drive(None, host_dlopen(&mut ctx, &path)) {
                    Ok(h) => h,
                    Err((errno, msg)) => {
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &msg);
                        -i64::from(errno)
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.dlopen: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "dlsym",
            |mut caller: Caller<'_, DynHostState>,
             handle: i64,
             sym_ptr: u64,
             sym_len: u64,
             err_ptr: u64,
             err_cap: u64|
             -> u64 {
                let sym = read_str_from_caller(&mut caller, sym_ptr, sym_len);
                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                match drive(None, host_dlsym(&mut ctx, handle, &sym)) {
                    Some(addr) => addr,
                    None => {
                        write_c_err_buf(
                            &mut ctx,
                            err_ptr,
                            err_cap,
                            &format!("dlsym: symbol '{sym}' not found"),
                        );
                        0
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.dlsym: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "dlclose",
            |caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                if caller.data().syms.dl_handles.contains_key(&handle) {
                    0
                } else {
                    -1
                }
            },
        )
        .map_err(|e| format!("link l4.dlclose: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "grpc-policy-json",
            |mut caller: Caller<'_, DynHostState>, out_ptr: u64, out_cap: u64| -> i32 {
                let json = {
                    let broker = lock_unpoisoned(&caller.data().grpc_broker);
                    broker.policy_json()
                };
                let bytes = json.as_bytes();
                let to_write = usize::try_from(out_cap)
                    .map(|c| bytes.len().min(c))
                    .unwrap_or(0);
                if out_ptr != 0
                    && to_write > 0
                    && let Ok(off) = usize::try_from(out_ptr)
                    && let Some(mem) = caller.data().syms.main_memory
                {
                    let _ = mem.write(&mut caller, off, &bytes[..to_write]);
                }
                i32::try_from(bytes.len()).unwrap_or(i32::MAX)
            },
        )
        .map_err(|e| format!("link l4.grpc-policy-json: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "grpc-guest-authorize",
            |mut caller: Caller<'_, DynHostState>,
             auth_ptr: u64,
             auth_len: u64,
             use_tls: i32,
             err_ptr: u64,
             err_cap: u64|
             -> i32 {
                let authority = read_str_from_caller(&mut caller, auth_ptr, auth_len);
                let res = {
                    let broker = lock_unpoisoned(&caller.data().grpc_broker);
                    broker.authorize_guest_core(&authority, use_tls != 0)
                };
                match res {
                    Ok(()) => 0,
                    Err(e) => {
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &e.message);
                        -1
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.grpc-guest-authorize: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "grpc-cap-stream-open",
            |mut caller: Caller<'_, DynHostState>,
             req_ptr: u64,
             req_len: u64,
             err_ptr: u64,
             err_cap: u64|
             -> i64 {
                maybe_deliver_soft_interrupt(&mut caller);
                let req_str = read_str_from_caller(&mut caller, req_ptr, req_len);
                let parsed: Result<crate::net_grpc::GrpcStreamOpenRequest, _> =
                    serde_json::from_str(&req_str);
                let res = match parsed {
                    Ok(req) => GrpcTicket::open(caller.data().grpc_broker.clone(), &req),
                    Err(e) => Err(parru_l4os::IpcError::new(
                        parru_l4os::IpcErrorCode::InvalidInput,
                        format!("invalid grpc open JSON: {e}"),
                    )),
                };
                match res {
                    Ok(ticket) => ticket.register(caller.data_mut()),
                    Err(e) => {
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &e.message);
                        -1
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.grpc-cap-stream-open: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "grpc-cap-stream-send",
            |mut caller: Caller<'_, DynHostState>,
             handle: i64,
             data_ptr: u64,
             data_len: u64,
             end_stream: i32,
             err_ptr: u64,
             err_cap: u64|
             -> i32 {
                let res = prepare_grpc_send(&caller, handle, data_ptr, data_len, end_stream)
                    .and_then(|send| match send {
                        Some(send) => send.send_with_mutex(&caller.data().grpc_broker),
                        None => Ok(()),
                    });
                match res {
                    Ok(()) => 0,
                    Err(e) => {
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &e.message);
                        -1
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.grpc-cap-stream-send: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "grpc-cap-stream-read",
            |mut caller: Caller<'_, DynHostState>,
             handle: i64,
             timeout_ms: u64,
             ret_ptr: u64,
             err_ptr: u64,
             err_cap: u64|
             -> i32 {
                let res = caller
                    .data()
                    .owned_grpc_broker(handle)
                    .and_then(|broker| lock_unpoisoned(&broker).read_frames(handle, timeout_ms));
                maybe_deliver_soft_interrupt(&mut caller);
                match res {
                    Ok(resp) => {
                        let Ok(json) = serde_json::to_vec(&resp) else {
                            return -1;
                        };
                        match DynHostState::try_alloc_cabi(&mut caller, &json) {
                            Ok(out_ptr) => {
                                let out_len = if out_ptr == 0 { 0 } else { json.len() as u64 };
                                DynHostState::write_mem_u64(&mut caller, ret_ptr, out_ptr);
                                if let Some(p) = ret_ptr.checked_add(8) {
                                    DynHostState::write_mem_u64(&mut caller, p, out_len);
                                }
                                0
                            }
                            Err(msg) => {
                                DynHostState::write_mem_u64(&mut caller, ret_ptr, 0);
                                if let Some(p) = ret_ptr.checked_add(8) {
                                    DynHostState::write_mem_u64(&mut caller, p, 0);
                                }
                                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                                write_c_err_buf(&mut ctx, err_ptr, err_cap, &msg);
                                -1
                            }
                        }
                    }
                    Err(e) => {
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &e.message);
                        if e.code == parru_l4os::IpcErrorCode::BudgetExceeded {
                            -2
                        } else {
                            -1
                        }
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.grpc-cap-stream-read: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "grpc-cap-stream-close",
            |mut caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                caller.data_mut().close_grpc(handle)
            },
        )
        .map_err(|e| format!("link l4.grpc-cap-stream-close: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "http-policy-json",
            |mut caller: Caller<'_, DynHostState>, out_ptr: u64, out_cap: u64| -> i32 {
                let json = {
                    let broker = lock_unpoisoned(&caller.data().http_broker);
                    broker.policy_json()
                };
                let bytes = json.as_bytes();
                let to_write = usize::try_from(out_cap)
                    .map(|c| bytes.len().min(c))
                    .unwrap_or(0);
                if out_ptr != 0
                    && to_write > 0
                    && let Ok(off) = usize::try_from(out_ptr)
                    && let Some(mem) = caller.data().syms.main_memory
                {
                    let _ = mem.write(&mut caller, off, &bytes[..to_write]);
                }
                i32::try_from(bytes.len()).unwrap_or(i32::MAX)
            },
        )
        .map_err(|e| format!("link l4.http-policy-json: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "http-cap-stream-open",
            |mut caller: Caller<'_, DynHostState>,
             req_ptr: u64,
             req_len: u64,
             ret_ptr: u64,
             err_ptr: u64,
             err_cap: u64|
             -> i32 {
                maybe_deliver_soft_interrupt(&mut caller);
                let req_str = read_str_from_caller(&mut caller, req_ptr, req_len);
                let parsed: Result<crate::net_http::HttpStreamOpenRequest, _> =
                    serde_json::from_str(&req_str);
                let res = match parsed {
                    Ok(req) => {
                        let seq = caller.data().host.active_turn_seq.load(Ordering::Acquire);
                        let deadline_arc = caller.data().host.turn_deadline_arc();
                        let deadline = *lock_unpoisoned(&deadline_arc);
                        let turn = crate::net_http::HttpOpenTurn {
                            id: seq,
                            epoch: None,
                            validity: Some(crate::net_http::HttpTurnValidity {
                                sequence: Arc::clone(&caller.data().host.active_turn_seq),
                                cancel: caller.data().host.cancel_requested_arc(),
                                timeout: caller.data().host.timed_out_arc(),
                                deadline,
                                io: crate::net_http::current_turn_io_token(),
                            }),
                        };
                        crate::net_http::HostHttpBroker::open_stream_for_turn_with_mutex(
                            &caller.data().http_broker,
                            &req,
                            turn,
                        )
                    }
                    Err(e) => Err(parru_l4os::IpcError::new(
                        parru_l4os::IpcErrorCode::InvalidInput,
                        format!("invalid http open JSON: {e}"),
                    )),
                };
                match res {
                    Ok(resp) => {
                        let json = serde_json::to_vec(&resp).unwrap_or_default();
                        match DynHostState::try_alloc_cabi(&mut caller, &json) {
                            Ok(out_ptr) => {
                                let out_len = if out_ptr == 0 { 0 } else { json.len() as u64 };
                                DynHostState::write_mem_u64(&mut caller, ret_ptr, out_ptr);
                                if let Some(p) = ret_ptr.checked_add(8) {
                                    DynHostState::write_mem_u64(&mut caller, p, out_len);
                                }
                                0
                            }
                            Err(msg) => {
                                DynHostState::write_mem_u64(&mut caller, ret_ptr, 0);
                                if let Some(p) = ret_ptr.checked_add(8) {
                                    DynHostState::write_mem_u64(&mut caller, p, 0);
                                }
                                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                                write_c_err_buf(&mut ctx, err_ptr, err_cap, &msg);
                                -1
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!("{:?}: {}", e.code, e.message);
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &msg);
                        -1
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.http-cap-stream-open: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "http-cap-stream-read",
            |mut caller: Caller<'_, DynHostState>,
             handle: i64,
             max_bytes: u64,
             timeout_ms: u64,
             ret_ptr: u64,
             err_ptr: u64,
             err_cap: u64|
             -> i32 {
                let res = {
                    let mut broker = lock_unpoisoned(&caller.data().http_broker);
                    broker.read_stream(
                        handle,
                        usize::try_from(max_bytes)
                            .unwrap_or(crate::net_http::DEFAULT_READ_CHUNK_BYTES),
                        timeout_ms,
                    )
                };
                maybe_deliver_soft_interrupt(&mut caller);
                match res {
                    Ok(resp) => {
                        let json = serde_json::to_vec(&resp).unwrap_or_default();
                        match DynHostState::try_alloc_cabi(&mut caller, &json) {
                            Ok(out_ptr) => {
                                let out_len = if out_ptr == 0 { 0 } else { json.len() as u64 };
                                DynHostState::write_mem_u64(&mut caller, ret_ptr, out_ptr);
                                if let Some(p) = ret_ptr.checked_add(8) {
                                    DynHostState::write_mem_u64(&mut caller, p, out_len);
                                }
                                0
                            }
                            Err(msg) => {
                                DynHostState::write_mem_u64(&mut caller, ret_ptr, 0);
                                if let Some(p) = ret_ptr.checked_add(8) {
                                    DynHostState::write_mem_u64(&mut caller, p, 0);
                                }
                                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                                write_c_err_buf(&mut ctx, err_ptr, err_cap, &msg);
                                -1
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!("{:?}: {}", e.code, e.message);
                        let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut caller);
                        write_c_err_buf(&mut ctx, err_ptr, err_cap, &msg);
                        -1
                    }
                }
            },
        )
        .map_err(|e| format!("link l4.http-cap-stream-read: {e}"))?;

    linker
        .func_wrap(
            "l4",
            "http-cap-stream-close",
            |caller: Caller<'_, DynHostState>, handle: i64| -> i32 {
                let mut broker = lock_unpoisoned(&caller.data().http_broker);
                broker.close_stream(handle)
            },
        )
        .map_err(|e| format!("link l4.http-cap-stream-close: {e}"))?;

    Ok(linker)
}

fn write_c_err_buf(ctx: &mut StoreContextMut<'_, DynHostState>, ptr: u64, cap: u64, msg: &str) {
    if ptr == 0 || cap == 0 {
        return;
    }
    let Some(mem) = ctx.data().syms.main_memory else {
        return;
    };
    let Ok(start) = usize::try_from(ptr) else {
        return;
    };
    let Ok(cap_n) = usize::try_from(cap) else {
        return;
    };
    let max_copy = cap_n.saturating_sub(1);
    let bytes = msg.as_bytes();
    let n = bytes.len().min(max_copy);
    let Some(end) = start.checked_add(n).and_then(|v| v.checked_add(1)) else {
        return;
    };
    let Some(dst) = mem.data_mut(&mut *ctx).get_mut(start..end) else {
        return;
    };
    dst[..n].copy_from_slice(&bytes[..n]);
    dst[n] = 0;
}

fn shadow_stack_get(ctx: &mut StoreContextMut<'_, DynHostState>) -> Option<u64> {
    let sp = ctx.data().syms.main_stack_pointer?;
    match sp.get(&mut *ctx) {
        Val::I64(v) => Some(v as u64),
        _ => None,
    }
}

fn shadow_stack_set(ctx: &mut StoreContextMut<'_, DynHostState>, val: u64) {
    if let Some(sp) = ctx.data().syms.main_stack_pointer
        && sp.set(&mut *ctx, Val::I64(val as i64)).is_err()
    {
        ctx.data_mut().retire = true;
    }
}

fn shadow_stack_alloc(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    cur_sp: &mut u64,
    size: u64,
    align: u64,
) -> Option<u64> {
    let a = align.max(1).next_power_of_two().max(16);
    let padded = (size.max(1) + 15) & !15;
    let next = cur_sp.checked_sub(padded)? & !(a - 1);
    if next < 4096 {
        return None;
    }
    *cur_sp = next;
    shadow_stack_set(ctx, next);
    Some(next)
}

fn align_up_u64(v: u64, align: u64) -> u64 {
    let a = align.max(1).next_power_of_two();
    (v + (a - 1)) & !(a - 1)
}

fn read_arg_desc_slice(
    ctx: &StoreContextMut<'_, DynHostState>,
    mem: Memory,
    ptr: u64,
    count: usize,
) -> Option<Vec<FfiArgDesc>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let start = usize::try_from(ptr).ok()?;
    let total = count.checked_mul(16)?;
    let bytes = mem.data(ctx).get(start..start.checked_add(total)?)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(FfiArgDesc::from_bytes(&bytes[i * 16..(i + 1) * 16])?);
    }
    Some(out)
}

fn coerce_int_to_val(raw_u64: u64, signed_i64: i64, target: ValType) -> Val {
    match target {
        ValType::I32 => Val::I32(signed_i64 as i32),
        ValType::I64 => Val::I64(raw_u64 as i64),
        ValType::F32 => Val::F32((signed_i64 as f32).to_bits()),
        ValType::F64 => Val::F64((signed_i64 as f64).to_bits()),
        _ => Val::I64(raw_u64 as i64),
    }
}

fn read_scalar_arg_from_mem(
    data: &[u8],
    desc: FfiArgDesc,
    val_ptr: u64,
) -> Option<(u64, i64, Val)> {
    let off = usize::try_from(val_ptr).ok()?;
    match desc.kind {
        ABI_I8_S => {
            let v = *data.get(off)? as i8;
            Some((v as i64 as u64, i64::from(v), Val::I32(i32::from(v))))
        }
        ABI_I8_U => {
            let v = *data.get(off)?;
            Some((u64::from(v), i64::from(v), Val::I32(i32::from(v))))
        }
        ABI_I16_S => {
            let s = data.get(off..off + 2)?;
            let v = i16::from_le_bytes(s.try_into().ok()?);
            Some((v as i64 as u64, i64::from(v), Val::I32(i32::from(v))))
        }
        ABI_I16_U => {
            let s = data.get(off..off + 2)?;
            let v = u16::from_le_bytes(s.try_into().ok()?);
            Some((u64::from(v), i64::from(v), Val::I32(i32::from(v))))
        }
        ABI_I32_S => {
            let s = data.get(off..off + 4)?;
            let v = i32::from_le_bytes(s.try_into().ok()?);
            Some((v as i64 as u64, i64::from(v), Val::I32(v)))
        }
        ABI_I32_U | ABI_STRUCT_I32 => {
            let s = data.get(off..off + 4)?;
            let v = u32::from_le_bytes(s.try_into().ok()?);
            Some((u64::from(v), i64::from(v), Val::I32(v as i32)))
        }
        ABI_I64_S => {
            let s = data.get(off..off + 8)?;
            let v = i64::from_le_bytes(s.try_into().ok()?);
            Some((v as u64, v, Val::I64(v)))
        }
        ABI_I64_U | ABI_PTR | ABI_STRUCT_I64 => {
            let s = data.get(off..off + 8)?;
            let v = u64::from_le_bytes(s.try_into().ok()?);
            Some((v, v as i64, Val::I64(v as i64)))
        }
        ABI_F32 | ABI_STRUCT_F32 => {
            let s = data.get(off..off + 4)?;
            let bits = u32::from_le_bytes(s.try_into().ok()?);
            Some((u64::from(bits), i64::from(bits), Val::F32(bits)))
        }
        ABI_F64 | ABI_STRUCT_F64 => {
            let s = data.get(off..off + 8)?;
            let bits = u64::from_le_bytes(s.try_into().ok()?);
            Some((bits, bits as i64, Val::F64(bits)))
        }
        _ => None,
    }
}

const MB_BEGIN: u32 = 1;
const MB_WORK: u32 = 2;
const MB_ACK: u32 = 3;
const MB_DONE: u32 = 4;
// Match ParruContinuationMailbox.operation in parru_cpython_entry.c.
const OP_LINK: u32 = 1;
const OP_OPEN: u32 = 2;
const OP_FFI: u32 = 3;

enum Operation {
    Link(String),
    Open(String, u64, u64),
    Ffi {
        slot: u64,
        fixed: u32,
        count: u32,
        rdesc: u64,
        adesc: u64,
        rval: u64,
        values: u64,
    },
}
impl Operation {
    fn code(&self) -> u32 {
        match self {
            Self::Link(_) => OP_LINK,
            Self::Open(..) => OP_OPEN,
            Self::Ffi { .. } => OP_FFI,
        }
    }
    async fn prepare(&self, ctx: &mut DynCtx<'_>) -> Result<i64, (i64, String)> {
        match self {
            Self::Link(spec) => link_bundle_on_ctx(ctx, spec)
                .await
                .map(|_| 0)
                .map_err(|msg| {
                    let code = if msg.contains("policy denied") || msg.contains("requires simd128")
                    {
                        ERR_EACCES
                    } else if msg.contains("unavailable") || msg.contains("not present") {
                        ERR_ENOENT
                    } else if msg.contains("cyclic") {
                        ERR_EPERM
                    } else {
                        ERR_EIO
                    };
                    (i64::from(code), msg)
                }),
            Self::Open(path, ..) => host_dlopen(ctx, path)
                .await
                .map_err(|(errno, msg)| (-i64::from(errno.abs()), msg)),
            Self::Ffi {
                slot,
                fixed,
                count,
                rdesc,
                adesc,
                rval,
                values,
            } => {
                let rc =
                    host_ffi_call(ctx, *slot, *fixed, *count, *rdesc, *adesc, *rval, *values).await;
                if rc == 0 {
                    Ok(0)
                } else {
                    Err((i64::from(rc), "ffi call failed".into()))
                }
            }
        }
    }
}

enum Work {
    Reloc(Func),
    Ctor(Func),
    Batch(u64, u64),
    Zip(u64, u64),
    Ffi(Func, u64),
}

#[derive(Default)]
struct Plan {
    work: VecDeque<Work>,
    ffi: Option<FfiReturn>,
    scratch: Vec<u64>,
    allocations: Vec<u64>,
}

struct Pending {
    mailbox: Mailbox,
    // The outstanding work and the entire plan have different lifetimes.
    publishing: bool,
    guest_published: bool,
    plan: Plan,
    result: i64,
    before: Option<Box<DynSymbolTable>>,
    commits: Vec<RestoreLink>,
    table_start: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Mailbox {
    addr: usize,
    previous: u64,
    generation: u64,
    operation: u32,
}

impl Mailbox {
    fn can_nest_under(self, ancestor: Self) -> bool {
        // Only one link or dlopen transaction may publish symbols at a time.
        // An FFI call may nest in either direction. Check every ancestor so an
        // intervening FFI call cannot open a second transaction. The host owns
        // the snapshot for a staged plan, the guest-driven frame owns its own.
        self.addr != ancestor.addr
            && self.generation > ancestor.generation
            && (ancestor.operation == OP_FFI || self.operation == OP_FFI)
    }

    fn read(ctx: &DynCtx<'_>, mem: Memory) -> W<Option<(Self, u32, i32)>> {
        let data = mem.data(ctx);
        let head = ctx
            .data()
            .syms
            .mailbox_head_addr
            .ok_or_else(|| wasmtime::Error::msg("missing mailbox head"))?;
        let addr = usize::try_from(read_u64_le(data, head as usize))
            .map_err(|_| wasmtime::Error::msg("mailbox address overflow"))?;
        if addr == 0 {
            return Ok(None);
        }
        let m = read_bytes_at(data, addr, 64)
            .ok_or_else(|| wasmtime::Error::msg("mailbox out of bounds"))?;
        let id = Self {
            addr,
            previous: read_u64_le(m, 0),
            generation: read_u64_le(m, 8),
            operation: read_u32_le(m, 16),
        };
        Ok(Some((id, read_u32_le(m, 20), read_i32_le(m, 28))))
    }

    fn done(self, ctx: &mut DynCtx<'_>, mem: Memory, result: i64) {
        let m = &mut mem.data_mut(ctx)[self.addr..self.addr + 64];
        m[56..64].copy_from_slice(&result.to_le_bytes());
        m[20..24].copy_from_slice(&MB_DONE.to_le_bytes());
    }

    async fn emit(self, ctx: &mut DynCtx<'_>, mem: Memory, work: Work) -> W<()> {
        let (kind, f, a, b) = match work {
            Work::Reloc(f) => (1u32, Some(f), 0, 0),
            Work::Ctor(f) => (2, Some(f), 0, 0),
            Work::Batch(a, b) => (3, None, a, b),
            Work::Zip(a, b) => (4, None, a, b),
            Work::Ffi(f, a) => (5, Some(f), a, 0),
        };
        let slot = if let Some(f) = f {
            let table = ctx.data().syms.main_table.unwrap();
            let slot = match ctx.data().scratch_slot {
                Some(s) => s,
                None => {
                    let s = grow_slots(ctx, table, 1).await?;
                    ctx.data_mut().scratch_slot = Some(s);
                    s
                }
            };
            table.set(&mut *ctx, slot, Ref::Func(Some(f)))?;
            slot
        } else {
            0
        };
        let m = &mut mem.data_mut(ctx)[self.addr..self.addr + 64];
        m[24..28].copy_from_slice(&kind.to_le_bytes());
        m[28..32].fill(0);
        m[32..40].copy_from_slice(&slot.to_le_bytes());
        m[40..48].copy_from_slice(&a.to_le_bytes());
        m[48..56].copy_from_slice(&b.to_le_bytes());
        m[20..24].copy_from_slice(&MB_WORK.to_le_bytes());
        Ok(())
    }
}

impl Pending {
    async fn finish(mut self, ctx: &mut DynCtx<'_>, success: bool) -> i64 {
        if let Some(ffi) = self.plan.ffi {
            if success {
                self.result = i64::from(ffi.complete(ctx));
            } else {
                shadow_stack_set(ctx, ffi.old_sp);
            }
        }
        if let Some(slot) = ctx.data().scratch_slot {
            let table = ctx.data().syms.main_table.unwrap();
            let _ = table.set(&mut *ctx, slot, Ref::Func(None));
        }
        if !success && let Some(before) = self.before {
            ctx.data_mut().syms = *before;
            let table = ctx.data().syms.main_table.unwrap();
            for slot in self.table_start..table.size(&*ctx) {
                let _ = table.set(&mut *ctx, slot, Ref::Func(None));
            }
            for ptr in self.plan.allocations {
                free_dylink_region(ctx, ptr).await;
            }
        }
        for ptr in self.plan.scratch {
            free_dylink_region(ctx, ptr).await;
        }
        if success {
            ctx.data_mut().syms.restore_links.extend(self.commits);
        }
        self.result
    }
}

// A canonical lower temporarily switches Guest to DeferredHost. Leave the
// lower before any import-capable work. Each nested DRIVE owns its own frame.
async fn drive_mailbox(ctx: &mut DynCtx<'_>, op: Operation) -> W<i64> {
    let mem = ctx.data().syms.main_memory.unwrap();
    let Some((id, state, status)) = Mailbox::read(ctx, mem)? else {
        return match op.prepare(ctx).await {
            Ok(rc) => Ok(rc),
            Err((rc, msg)) => {
                ctx.data_mut().syms.last_error = Some(msg);
                Ok(rc)
            }
        };
    };
    let invalid = -(ERR_LINUX_EINVAL as i64);
    let mut failure = None;
    let mut frame = match state {
        MB_BEGIN
            if id.operation == op.code()
                && id.generation != 0
                && ctx
                    .data()
                    .pending
                    .last()
                    .map_or(0, |p| p.mailbox.addr as u64)
                    == id.previous
                && ctx
                    .data()
                    .pending
                    .iter()
                    .all(|p| id.can_nest_under(p.mailbox)) =>
        {
            let table_start = ctx.data().syms.main_table.unwrap().size(&*ctx);
            let (before, plan, commits, result) = if matches!(&op, Operation::Link(s) if s.is_empty())
                && let Some(plan) = ctx.data_mut().host_staged_plan.take()
            {
                (None, plan, Vec::new(), 0)
            } else {
                let before = (id.operation != OP_FFI).then(|| Box::new(ctx.data().syms.clone()));
                ctx.data_mut().staging = Some(Plan::default());
                let res = op.prepare(ctx).await;
                let plan = ctx.data_mut().staging.take().unwrap();
                let commits = if let Some(old) = &before {
                    ctx.data_mut()
                        .syms
                        .restore_links
                        .split_off(old.restore_links.len())
                } else {
                    Vec::new()
                };
                let result = match res {
                    Ok(v) => v,
                    Err(e) => {
                        failure = Some(e);
                        0
                    }
                };
                (before, plan, commits, result)
            };
            Pending {
                mailbox: id,
                publishing: false,
                guest_published: false,
                plan,
                result,
                before,
                commits,
                table_start,
            }
        }
        MB_ACK if !ctx.data().pending.is_empty() => {
            let mut p = ctx.data_mut().pending.pop().unwrap();
            if p.mailbox != id || id.operation != op.code() {
                failure = Some((invalid, "mismatched continuation acknowledgement".into()));
            } else if status != 0 {
                failure = Some((i64::from(status), format!("guest work failed: {status}")));
            } else if p.publishing {
                p.guest_published = true;
                if p.before.is_none() {
                    // The host owns the snapshot until init-session returns.
                    ctx.data_mut().host_published = true;
                }
            }
            p
        }
        _ => {
            id.done(ctx, mem, invalid);
            return Ok(invalid);
        }
    };
    if failure.is_none()
        && let Some(work) = frame.plan.work.pop_front()
    {
        frame.publishing = matches!(&work, Work::Batch(..) | Work::Zip(..));
        match id.emit(ctx, mem, work).await {
            Ok(()) => {
                ctx.data_mut().pending.push(frame);
                return Ok(0);
            }
            Err(e) => failure = Some((i64::from(ERR_EIO), e.to_string())),
        }
    }
    if failure.is_some() && frame.guest_published {
        // A symbol-table rollback cannot undo an acknowledged Python mutation.
        ctx.data_mut().retire = true;
    }
    let result = frame.finish(ctx, failure.is_none()).await;
    let rc = if let Some((code, msg)) = failure {
        if let Operation::Open(_, err, cap) = op {
            write_c_err_buf(ctx, err, cap, &msg);
        }
        ctx.data_mut().syms.last_error = Some(msg);
        code
    } else {
        result
    };
    id.done(ctx, mem, rc);
    if ctx.data().retire {
        return Err(wasmtime::Error::msg("trapped dynamic Component Store"));
    }
    Ok(rc)
}

impl dylink::Host for DynHostState {}
impl abi::Host for DynHostState {}
impl dylink::HostWithStore<DynHostState> for HasSelf<DynHostState> {
    async fn link_bundle(mut host: Access<'_, DynHostState>, spec: String) -> W<i32> {
        Ok(drive_mailbox(&mut host.as_context_mut(), Operation::Link(spec)).await? as i32)
    }
    async fn auto_link_enabled(mut host: Access<'_, DynHostState>) -> W<bool> {
        let cfg = host
            .get()
            .config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(cfg.auto_link && !cfg.catalog.is_empty())
    }
    async fn dlopen(
        mut host: Access<'_, DynHostState>,
        path: String,
        _flags: i32,
        err: u64,
        cap: u64,
    ) -> W<i64> {
        drive_mailbox(&mut host.as_context_mut(), Operation::Open(path, err, cap)).await
    }
    async fn dlsym(
        mut host: Access<'_, DynHostState>,
        handle: i64,
        symbol: String,
        err: u64,
        cap: u64,
    ) -> W<u64> {
        let mut ctx = host.as_context_mut();
        Ok(host_dlsym(&mut ctx, handle, &symbol)
            .await
            .unwrap_or_else(|| {
                write_c_err_buf(
                    &mut ctx,
                    err,
                    cap,
                    &format!("dlsym: symbol '{symbol}' not found"),
                );
                0
            }))
    }
    async fn dlclose(mut host: Access<'_, DynHostState>, handle: i64) -> W<i32> {
        Ok(if host.get().syms.dl_handles.contains_key(&handle) {
            0
        } else {
            -1
        })
    }
}
impl abi::HostWithStore<DynHostState> for HasSelf<DynHostState> {
    async fn ffi_call(
        mut host: Access<'_, DynHostState>,
        slot: u64,
        fixed: u32,
        count: u32,
        rdesc: u64,
        adesc: u64,
        rval: u64,
        values: u64,
    ) -> W<i32> {
        Ok(drive_mailbox(
            &mut host.as_context_mut(),
            Operation::Ffi {
                slot,
                fixed,
                count,
                rdesc,
                adesc,
                rval,
                values,
            },
        )
        .await? as i32)
    }
    async fn ffi_alloc_closure_slot(mut host: Access<'_, DynHostState>) -> W<u64> {
        let mut ctx = host.as_context_mut();
        let table = ctx.data().syms.main_table.unwrap();
        let slot = match ctx.data_mut().syms.free_closure_slots.pop() {
            Some(s) => s,
            None => grow_slots(&mut ctx, table, 1).await.unwrap_or(0),
        };
        if slot != 0 {
            ctx.data_mut().closure_slots.insert(slot);
        }
        Ok(slot)
    }
    async fn ffi_prep_closure(
        mut host: Access<'_, DynHostState>,
        slot: u64,
        nargs: u32,
        rdesc: u64,
        adesc: u64,
        fun: u64,
        cif: u64,
        data: u64,
    ) -> W<i32> {
        if !host.get().closure_slots.contains(&slot) {
            return Ok(-ERR_LINUX_EINVAL);
        }
        host.get().thunks.remove(&slot);
        Ok(host_ffi_prep_closure(
            &mut host.as_context_mut(),
            slot,
            nargs,
            rdesc,
            adesc,
            fun,
            cif,
            data,
        ))
    }
    async fn ffi_free_closure(mut host: Access<'_, DynHostState>, slot: u64) -> W<i32> {
        if host.get().closure_slots.remove(&slot) {
            host.get().thunks.remove(&slot);
            let table = host.get().syms.main_table.unwrap();
            table.set(&mut host, slot, Ref::Func(None))?;
            host.get().syms.free_closure_slots.push(slot);
        }
        Ok(0)
    }
}

struct FfiReturn {
    old_sp: u64,
    ptr: u64,
    ty: Option<ValType>,
    rdesc: FfiArgDesc,
    rval_ptr: u64,
    uses_sret: bool,
}

impl FfiReturn {
    fn complete(self, ctx: &mut DynCtx<'_>) -> i32 {
        shadow_stack_set(ctx, self.old_sp);
        let mem = ctx.data().syms.main_memory.unwrap();
        let data = mem.data(&*ctx);
        let off = self.ptr as usize;
        let value = match self.ty {
            Some(ValType::I32) => Some(Val::I32(read_i32_le(data, off))),
            Some(ValType::I64) => Some(Val::I64(read_i64_le(data, off))),
            Some(ValType::F32) => Some(Val::F32(read_u32_le(data, off))),
            Some(ValType::F64) => Some(Val::F64(read_u64_le(data, off))),
            _ => None,
        };
        finish_ffi(ctx, mem, self.rdesc, self.rval_ptr, self.uses_sret, value)
    }
}

fn leb(out: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Encode (func (export "run") (param i64)) with a typed direct call to
/// t.f. Offset zero holds the result, then one eight-byte slot per argument.
/// A core Wasm call keeps the current Component guest task installed.
fn encode_ffi_thunk(params: &[u8], results: &[u8]) -> Vec<u8> {
    fn section(module: &mut Vec<u8>, id: u8, contents: &[u8]) {
        module.push(id);
        leb(module, contents.len());
        module.extend_from_slice(contents);
    }
    let mut module = WASM_CORE_MAGIC.to_vec();
    let mut types = vec![2, 0x60];
    leb(&mut types, params.len());
    types.extend(params);
    leb(&mut types, results.len());
    types.extend(results);
    types.extend([0x60, 1, 0x7e, 0]);
    section(&mut module, 1, &types);
    section(
        &mut module,
        2,
        b"\x02\x03env\x06memory\x02\x04\x00\x01t\x01f\x00\x00",
    );
    section(&mut module, 3, &[1, 1]);
    section(&mut module, 7, b"\x01\x03run\x00\x01");
    let mut body = vec![0];
    if !results.is_empty() {
        body.extend([0x20, 0]);
    }
    for (i, ty) in params.iter().enumerate() {
        body.extend([0x20, 0, 0x28 + (0x7f - ty), 0]);
        leb(&mut body, 8 * (i + 1));
    }
    body.extend([0x10, 0]);
    if let Some(ty) = results.first() {
        body.extend([0x36 + (0x7f - ty), 0, 0]);
    }
    body.push(0x0b);
    let mut code = vec![1];
    leb(&mut code, body.len());
    code.extend(body);
    section(&mut module, 10, &code);
    module
}

async fn prepare_ffi_thunk(
    ctx: &mut DynCtx<'_>,
    key: u64,
    target: Func,
    args: &[Val],
    results: &[ValType],
    sp: &mut u64,
) -> Result<(Func, u64), String> {
    fn code(ty: ValType) -> Result<u8, String> {
        match ty {
            ValType::I32 => Ok(0x7f),
            ValType::I64 => Ok(0x7e),
            ValType::F32 => Ok(0x7d),
            ValType::F64 => Ok(0x7c),
            _ => Err("non-scalar ffi signature".into()),
        }
    }
    if results.len() > 1 {
        return Err("multiple ffi results".into());
    }
    let params = target
        .ty(&*ctx)
        .params()
        .map(code)
        .collect::<Result<Vec<_>, _>>()?;
    let returns = results
        .iter()
        .cloned()
        .map(code)
        .collect::<Result<Vec<_>, _>>()?;
    let mut descriptor = vec![0u8; 8];
    for (arg, ty) in args.iter().zip(&params) {
        let bits = match (arg, ty) {
            (Val::I32(v), 0x7f) => *v as u32 as u64,
            (Val::I64(v), 0x7e) => *v as u64,
            (Val::F32(v), 0x7d) => u64::from(*v),
            (Val::F64(v), 0x7c) => *v,
            _ => return Err("mismatched ffi argument".into()),
        };
        descriptor.extend(bits.to_le_bytes());
    }
    let mem = ctx.data().syms.main_memory.unwrap();
    let ptr =
        shadow_stack_alloc(ctx, sp, descriptor.len() as u64, 16).ok_or("ffi scratch exhausted")?;
    mem.write(&mut *ctx, ptr as usize, &descriptor)
        .map_err(|e| e.to_string())?;

    if let Some(run) = ctx.data().thunks.get(&key) {
        return Ok((*run, ptr));
    }
    let bytes = encode_ffi_thunk(&params, &returns);
    let module = wasmtime::Module::new(ctx.engine(), bytes)
        .map_err(|e| format!("compile ffi thunk: {e:#}"))?;
    let instance = Instance::new_async(
        &mut *ctx,
        &module,
        &[Extern::Memory(mem), Extern::Func(target)],
    )
    .await
    .map_err(|e| format!("instantiate ffi thunk: {e:#}"))?;
    let run = instance
        .get_func(&mut *ctx, "run")
        .ok_or("ffi thunk missing run")?;
    ctx.data_mut().thunks.insert(key, run);
    Ok((run, ptr))
}

#[allow(clippy::too_many_arguments)]
async fn host_ffi_call(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    fn_slot: u64,
    nfixed: u32,
    nargs: u32,
    rdesc_ptr: u64,
    adesc_ptr: u64,
    rval_ptr: u64,
    avalues_ptr: u64,
) -> i32 {
    if fn_slot == 0 {
        return -ERR_LINUX_EINVAL;
    }
    let Some(mem) = ctx.data().syms.main_memory else {
        return -ERR_LINUX_EINVAL;
    };
    let Some(table) = ctx.data().syms.main_table else {
        return -ERR_LINUX_EINVAL;
    };
    let Some(Ref::Func(Some(func))) = table.get(&mut *ctx, fn_slot) else {
        return -ERR_LINUX_EINVAL;
    };
    let fty = func.ty(&*ctx);
    let wasm_params: Vec<ValType> = fty.params().collect();
    let wasm_results: Vec<ValType> = fty.results().collect();

    let rdesc = {
        let Ok(off) = usize::try_from(rdesc_ptr) else {
            return -ERR_LINUX_EINVAL;
        };
        let Some(slice) = mem.data(&*ctx).get(off..off + 16) else {
            return -ERR_LINUX_EINVAL;
        };
        let Some(d) = FfiArgDesc::from_bytes(slice) else {
            return -ERR_LINUX_EINVAL;
        };
        d
    };
    let nargs_usize = nargs as usize;
    let Some(adescs) = read_arg_desc_slice(ctx, mem, adesc_ptr, nargs_usize) else {
        return -ERR_LINUX_EINVAL;
    };
    let aval_ptrs: Vec<u64> = if nargs_usize == 0 {
        Vec::new()
    } else {
        let Ok(off) = usize::try_from(avalues_ptr) else {
            return -ERR_LINUX_EINVAL;
        };
        let Some(total) = nargs_usize.checked_mul(8) else {
            return -ERR_LINUX_EINVAL;
        };
        let Some(slice) = mem.data(&*ctx).get(off..off + total) else {
            return -ERR_LINUX_EINVAL;
        };
        (0..nargs_usize)
            .map(|i| read_u64_le(slice, i * 8))
            .collect()
    };

    let Some(old_sp) = shadow_stack_get(ctx) else {
        return -ERR_LINUX_EINVAL;
    };
    let mut cur_sp = old_sp;

    let uses_sret = rdesc.is_sret(&wasm_results, &wasm_params);
    let sret_offset = usize::from(uses_sret);

    // Determine fixed vs variadic boundary (handling both ffi_prep_cif_var and
    // untyped ctypes calls to variadic C functions like snprintf).
    let mut fixed_count = (nfixed as usize).min(nargs_usize);
    let mut is_variadic = fixed_count < nargs_usize;
    let expected_fixed_wasm_slots = |count: usize| -> usize {
        sret_offset
            + adescs[..count]
                .iter()
                .map(|d| if d.kind == ABI_LONGDOUBLE { 2 } else { 1 })
                .sum::<usize>()
    };
    if !is_variadic
        && matches!(wasm_params.last(), Some(ValType::I64))
        && expected_fixed_wasm_slots(nargs_usize) + 1 == wasm_params.len()
    {
        is_variadic = true;
    } else if !is_variadic
        && matches!(wasm_params.last(), Some(ValType::I64))
        && expected_fixed_wasm_slots(nargs_usize) > wasm_params.len()
        && wasm_params.len() > sret_offset
    {
        // Auto-split for untyped ctypes variadic calls.
        let mut slots = sret_offset;
        let target_fixed_slots = wasm_params.len() - 1;
        let mut split = 0usize;
        for d in &adescs {
            let need = if d.kind == ABI_LONGDOUBLE { 2 } else { 1 };
            if slots + need > target_fixed_slots {
                break;
            }
            slots += need;
            split += 1;
        }
        if slots == target_fixed_slots {
            fixed_count = split;
            is_variadic = true;
        }
    }

    let mut wasm_args: Vec<Val> = Vec::with_capacity(wasm_params.len());
    if uses_sret {
        let sret_ptr = if rval_ptr != 0 {
            rval_ptr
        } else {
            let Some(p) = shadow_stack_alloc(
                ctx,
                &mut cur_sp,
                u64::from(rdesc.size.max(16)),
                u64::from(rdesc.align.max(16)),
            ) else {
                shadow_stack_set(ctx, old_sp);
                return -ERR_LINUX_EINVAL;
            };
            p
        };
        wasm_args.push(Val::I64(sret_ptr as i64));
    }

    for i in 0..fixed_count {
        let desc = adescs[i];
        let vptr = aval_ptrs[i];
        let expected_ty = wasm_params.get(wasm_args.len()).cloned();
        match desc.kind {
            ABI_LONGDOUBLE => {
                let Ok(off) = usize::try_from(vptr) else {
                    shadow_stack_set(ctx, old_sp);
                    return -ERR_LINUX_EINVAL;
                };
                let (lo, hi) = {
                    let data = mem.data(&*ctx);
                    let Some(s) = data.get(off..off + 16) else {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    };
                    (read_u64_le(s, 0), read_u64_le(s, 8))
                };
                wasm_args.push(Val::I64(lo as i64));
                wasm_args.push(Val::I64(hi as i64));
            }
            ABI_STRUCT_INDIRECT => {
                let sz = u64::from(desc.size);
                let Some(copy_ptr) =
                    shadow_stack_alloc(ctx, &mut cur_sp, sz.max(1), u64::from(desc.align.max(8)))
                else {
                    shadow_stack_set(ctx, old_sp);
                    return -ERR_LINUX_EINVAL;
                };
                if sz > 0 {
                    let Ok(src) = usize::try_from(vptr) else {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    };
                    let Ok(dst) = usize::try_from(copy_ptr) else {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    };
                    let sz_u = sz as usize;
                    let data = mem.data_mut(&mut *ctx);
                    if src.checked_add(sz_u).is_none_or(|e| e > data.len())
                        || dst.checked_add(sz_u).is_none_or(|e| e > data.len())
                    {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    }
                    data.copy_within(src..src + sz_u, dst);
                }
                wasm_args.push(Val::I64(copy_ptr as i64));
            }
            ABI_STRUCT_I32 | ABI_STRUCT_I64 | ABI_STRUCT_F32 | ABI_STRUCT_F64
                if matches!(expected_ty, Some(ValType::I64)) && desc.kind != ABI_STRUCT_I64 =>
            {
                let sz = u64::from(desc.size);
                let Some(copy_ptr) =
                    shadow_stack_alloc(ctx, &mut cur_sp, sz.max(1), u64::from(desc.align.max(8)))
                else {
                    shadow_stack_set(ctx, old_sp);
                    return -ERR_LINUX_EINVAL;
                };
                if sz > 0 {
                    let Ok(src) = usize::try_from(vptr) else {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    };
                    let Ok(dst) = usize::try_from(copy_ptr) else {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    };
                    let sz_u = sz as usize;
                    let data = mem.data_mut(&mut *ctx);
                    if src.checked_add(sz_u).is_none_or(|e| e > data.len())
                        || dst.checked_add(sz_u).is_none_or(|e| e > data.len())
                    {
                        shadow_stack_set(ctx, old_sp);
                        return -ERR_LINUX_EINVAL;
                    }
                    data.copy_within(src..src + sz_u, dst);
                }
                wasm_args.push(Val::I64(copy_ptr as i64));
            }
            _ => {
                let parsed = read_scalar_arg_from_mem(mem.data(&*ctx), desc, vptr);
                let Some((raw_u64, signed_i64, native_val)) = parsed else {
                    shadow_stack_set(ctx, old_sp);
                    return -ERR_LINUX_EINVAL;
                };
                let coerced = match expected_ty {
                    Some(t)
                        if matches!(
                            (&native_val, &t),
                            (Val::I32(_), ValType::I32)
                                | (Val::I64(_), ValType::I64)
                                | (Val::F32(_), ValType::F32)
                                | (Val::F64(_), ValType::F64)
                        ) =>
                    {
                        native_val
                    }
                    Some(t)
                        if matches!(
                            desc.kind,
                            ABI_I8_S
                                | ABI_I8_U
                                | ABI_I16_S
                                | ABI_I16_U
                                | ABI_I32_S
                                | ABI_I32_U
                                | ABI_I64_S
                                | ABI_I64_U
                                | ABI_PTR
                        ) =>
                    {
                        coerce_int_to_val(raw_u64, signed_i64, t)
                    }
                    Some(ValType::F64) if desc.kind == ABI_F32 => {
                        let f = match native_val {
                            Val::F32(b) => f32::from_bits(b) as f64,
                            _ => 0.0,
                        };
                        Val::F64(f.to_bits())
                    }
                    Some(ValType::F32) if desc.kind == ABI_F64 => {
                        let f = match native_val {
                            Val::F64(b) => f64::from_bits(b) as f32,
                            _ => 0.0,
                        };
                        Val::F32(f.to_bits())
                    }
                    _ => native_val,
                };
                wasm_args.push(coerced);
            }
        }
    }

    if is_variadic {
        let var_descs = &adescs[fixed_count..];
        if var_descs.is_empty() {
            wasm_args.push(Val::I64(0));
        } else {
            // Pack variadic arguments using C default promotions on wasm64-unknown-unknown.
            let mut offsets: Vec<(u64, u64, u64)> = Vec::with_capacity(var_descs.len());
            let mut off = 0u64;
            for d in var_descs {
                let (sz, al) = match d.kind {
                    ABI_I8_S | ABI_I8_U | ABI_I16_S | ABI_I16_U | ABI_I32_S | ABI_I32_U => (4, 4),
                    ABI_F32 | ABI_F64 | ABI_I64_S | ABI_I64_U | ABI_PTR => (8, 8),
                    ABI_LONGDOUBLE => (16, 16),
                    _ => (u64::from(d.size.max(1)), u64::from(d.align.max(1))),
                };
                off = align_up_u64(off, al);
                offsets.push((off, sz, al));
                off += sz;
            }
            let total_sz = align_up_u64(off, 16);
            let Some(va_ptr) = shadow_stack_alloc(ctx, &mut cur_sp, total_sz, 16) else {
                shadow_stack_set(ctx, old_sp);
                return -ERR_LINUX_EINVAL;
            };
            {
                let data = mem.data_mut(&mut *ctx);
                let va_u = va_ptr as usize;
                if va_u
                    .checked_add(total_sz as usize)
                    .is_none_or(|e| e > data.len())
                {
                    shadow_stack_set(ctx, old_sp);
                    return -ERR_LINUX_EINVAL;
                }
                data[va_u..va_u + total_sz as usize].fill(0);
                for (j, d) in var_descs.iter().enumerate() {
                    let (rel, sz, _al) = offsets[j];
                    let dst = va_u + rel as usize;
                    let src_ptr = aval_ptrs[fixed_count + j];
                    match d.kind {
                        ABI_I8_S | ABI_I8_U | ABI_I16_S | ABI_I16_U | ABI_I32_S | ABI_I32_U => {
                            let Some((_, signed_i64, _)) =
                                read_scalar_arg_from_mem(data, *d, src_ptr)
                            else {
                                shadow_stack_set(ctx, old_sp);
                                return -ERR_LINUX_EINVAL;
                            };
                            data[dst..dst + 4].copy_from_slice(&(signed_i64 as i32).to_le_bytes());
                        }
                        ABI_F32 => {
                            let Ok(s) = usize::try_from(src_ptr) else {
                                shadow_stack_set(ctx, old_sp);
                                return -ERR_LINUX_EINVAL;
                            };
                            let Some(raw) = data.get(s..s + 4) else {
                                shadow_stack_set(ctx, old_sp);
                                return -ERR_LINUX_EINVAL;
                            };
                            let f = f32::from_le_bytes(raw.try_into().unwrap_or([0; 4])) as f64;
                            data[dst..dst + 8].copy_from_slice(&f.to_le_bytes());
                        }
                        _ => {
                            let Ok(s) = usize::try_from(src_ptr) else {
                                shadow_stack_set(ctx, old_sp);
                                return -ERR_LINUX_EINVAL;
                            };
                            let sz_u = sz as usize;
                            if s.checked_add(sz_u).is_none_or(|e| e > data.len()) {
                                shadow_stack_set(ctx, old_sp);
                                return -ERR_LINUX_EINVAL;
                            }
                            data.copy_within(s..s + sz_u, dst);
                        }
                    }
                }
            }
            wasm_args.push(Val::I64(va_ptr as i64));
        }
    }

    if wasm_args.len() != wasm_params.len() {
        shadow_stack_set(ctx, old_sp);
        return -ERR_LINUX_EINVAL;
    }

    let mut wasm_results_out: Vec<Val> = wasm_results
        .iter()
        .map(|ty| match ty {
            ValType::I32 => Val::I32(0),
            ValType::I64 => Val::I64(0),
            ValType::F32 => Val::F32(0),
            ValType::F64 => Val::F64(0),
            _ => Val::I64(0),
        })
        .collect();

    if ctx.data().staging.is_some() {
        let prepared =
            prepare_ffi_thunk(ctx, fn_slot, func, &wasm_args, &wasm_results, &mut cur_sp).await;
        match prepared {
            Ok((thunk, ptr)) => {
                let plan = ctx.data_mut().staging.as_mut().unwrap();
                plan.ffi = Some(FfiReturn {
                    old_sp,
                    ptr,
                    ty: wasm_results.first().cloned(),
                    rdesc,
                    rval_ptr,
                    uses_sret,
                });
                plan.work.push_back(Work::Ffi(thunk, ptr));
                return 0;
            }
            Err(e) => {
                shadow_stack_set(ctx, old_sp);
                ctx.data_mut().syms.last_error = Some(e);
                return -ERR_LINUX_EINVAL;
            }
        }
    }
    let call_res = if ctx.data().world.is_some() {
        func.call_async(&mut *ctx, &wasm_args, &mut wasm_results_out)
            .await
    } else {
        func.call(&mut *ctx, &wasm_args, &mut wasm_results_out)
    };
    shadow_stack_set(ctx, old_sp);
    if let Err(e) = call_res {
        if ctx.data().world.is_some() {
            ctx.data_mut().retire = true;
        }
        ctx.data_mut().syms.last_error = Some(format!("ffi_call trap: {e:#}"));
        return -ERR_LINUX_EINVAL;
    }

    finish_ffi(
        ctx,
        mem,
        rdesc,
        rval_ptr,
        uses_sret,
        wasm_results_out.first().copied(),
    )
}

fn finish_ffi(
    ctx: &mut DynCtx<'_>,
    mem: Memory,
    rdesc: FfiArgDesc,
    rval_ptr: u64,
    uses_sret: bool,
    result: Option<Val>,
) -> i32 {
    if rval_ptr != 0
        && !uses_sret
        && let Some(rv) = result
    {
        let Ok(dst) = usize::try_from(rval_ptr) else {
            return -ERR_LINUX_EINVAL;
        };
        if dst.checked_add(8).is_none() {
            return -ERR_LINUX_EINVAL;
        }
        let data = mem.data_mut(&mut *ctx);
        match rdesc.kind {
            ABI_VOID => {}
            ABI_I8_S => {
                let v = match rv {
                    Val::I32(x) => i64::from(x as i8),
                    Val::I64(x) => i64::from(x as i8),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_I8_U => {
                let v = match rv {
                    Val::I32(x) => u64::from(x as u8),
                    Val::I64(x) => u64::from(x as u8),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_I16_S => {
                let v = match rv {
                    Val::I32(x) => i64::from(x as i16),
                    Val::I64(x) => i64::from(x as i16),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_I16_U => {
                let v = match rv {
                    Val::I32(x) => u64::from(x as u16),
                    Val::I64(x) => u64::from(x as u16),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_I32_S => {
                let v = match rv {
                    Val::I32(x) => i64::from(x),
                    Val::I64(x) => i64::from(x as i32),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_I32_U => {
                let v = match rv {
                    Val::I32(x) => u64::from(x as u32),
                    Val::I64(x) => u64::from(x as u32),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_I64_S | ABI_I64_U | ABI_PTR | ABI_STRUCT_I64 => {
                let v = match rv {
                    Val::I64(x) => x as u64,
                    Val::I32(x) => x as i64 as u64,
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&v.to_le_bytes());
                }
            }
            ABI_F32 | ABI_STRUCT_F32 => {
                let bits = match rv {
                    Val::F32(b) => b,
                    Val::F64(b) => (f64::from_bits(b) as f32).to_bits(),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 4) {
                    out.copy_from_slice(&bits.to_le_bytes());
                }
            }
            ABI_F64 | ABI_STRUCT_F64 => {
                let bits = match rv {
                    Val::F64(b) => b,
                    Val::F32(b) => (f32::from_bits(b) as f64).to_bits(),
                    _ => 0,
                };
                if let Some(out) = data.get_mut(dst..dst + 8) {
                    out.copy_from_slice(&bits.to_le_bytes());
                }
            }
            ABI_STRUCT_I32 => {
                let v = match rv {
                    Val::I32(x) => x as u32,
                    Val::I64(x) => x as u32,
                    _ => 0,
                };
                let sz = (rdesc.size as usize).clamp(1, 4);
                if let Some(out) = data.get_mut(dst..dst + sz) {
                    out.copy_from_slice(&v.to_le_bytes()[..sz]);
                }
            }
            _ => {}
        }
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn host_ffi_prep_closure(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    slot: u64,
    nargs: u32,
    rdesc_ptr: u64,
    adesc_ptr: u64,
    fun_slot: u64,
    cif_ptr: u64,
    user_data_ptr: u64,
) -> i32 {
    if slot == 0 || fun_slot == 0 {
        return -ERR_LINUX_EINVAL;
    }
    let Some(mem) = ctx.data().syms.main_memory else {
        return -ERR_LINUX_EINVAL;
    };
    let Some(table) = ctx.data().syms.main_table else {
        return -ERR_LINUX_EINVAL;
    };
    let Some(Ref::Func(Some(cb_func))) = table.get(&mut *ctx, fun_slot) else {
        return -ERR_LINUX_EINVAL;
    };
    let Ok(cb_typed) = cb_func.typed::<(u64, u64, u64, u64), ()>(&*ctx) else {
        return -ERR_LINUX_EINVAL;
    };
    let rdesc = {
        let Ok(off) = usize::try_from(rdesc_ptr) else {
            return -ERR_LINUX_EINVAL;
        };
        let Some(slice) = mem.data(&*ctx).get(off..off + 16) else {
            return -ERR_LINUX_EINVAL;
        };
        let Some(d) = FfiArgDesc::from_bytes(slice) else {
            return -ERR_LINUX_EINVAL;
        };
        d
    };
    let Some(adescs) = read_arg_desc_slice(ctx, mem, adesc_ptr, nargs as usize) else {
        return -ERR_LINUX_EINVAL;
    };

    let uses_sret = rdesc.closure_sret();
    let mut wasm_params = Vec::with_capacity(adescs.len() + 2);
    if uses_sret {
        wasm_params.push(ValType::I64);
    }
    for d in &adescs {
        match d.kind {
            ABI_LONGDOUBLE => {
                wasm_params.push(ValType::I64);
                wasm_params.push(ValType::I64);
            }
            ABI_STRUCT_INDIRECT => wasm_params.push(ValType::I64),
            _ => match d.scalar_val_type() {
                Some(vt) => wasm_params.push(vt),
                None => return -ERR_LINUX_EINVAL,
            },
        }
    }
    let mut wasm_results = Vec::new();
    if !uses_sret && let Some(vt) = rdesc.scalar_val_type() {
        wasm_results.push(vt);
    }

    let engine = ctx.data().engine.clone();
    let func_ty = FuncType::new(&engine, wasm_params, wasm_results);

    let info = Arc::new(ClosureInfo {
        cb_typed,
        adescs_owned: adescs,
        rdesc,
        uses_sret,
        cif_ptr,
        user_data_ptr,
    });
    let closure = if ctx.data().world.is_some() {
        Func::new_async(&mut *ctx, func_ty, move |caller, p, r| {
            Box::new(run_closure(info.clone(), caller, p, r))
        })
    } else {
        Func::new(&mut *ctx, func_ty, move |caller, p, r| {
            drive(None, run_closure(info.clone(), caller, p, r))
        })
    };

    if table
        .set(&mut *ctx, slot, Ref::Func(Some(closure)))
        .is_err()
    {
        return -ERR_LINUX_EINVAL;
    }
    0
}

struct ClosureInfo {
    cb_typed: TypedFunc<(u64, u64, u64, u64), ()>,
    adescs_owned: Vec<FfiArgDesc>,
    rdesc: FfiArgDesc,
    uses_sret: bool,
    cif_ptr: u64,
    user_data_ptr: u64,
}
async fn run_closure(
    info: Arc<ClosureInfo>,
    mut cb_caller: Caller<'_, DynHostState>,
    params: &[Val],
    results: &mut [Val],
) -> W<()> {
    let ClosureInfo {
        ref cb_typed,
        ref adescs_owned,
        rdesc,
        uses_sret,
        cif_ptr,
        user_data_ptr,
    } = *info;
    let mem = cb_caller
        .data()
        .syms
        .main_memory
        .ok_or_else(|| wasmtime::Error::msg("closure: missing main memory"))?;
    let sp_glob = cb_caller
        .data()
        .syms
        .main_stack_pointer
        .ok_or_else(|| wasmtime::Error::msg("closure: missing __stack_pointer"))?;
    let old_sp = match sp_glob.get(&mut cb_caller) {
        Val::I64(v) => v as u64,
        _ => return Err(wasmtime::Error::msg("closure: invalid __stack_pointer")),
    };

    let resp_size = if uses_sret {
        0u64
    } else {
        align_up_u64(u64::from(rdesc.size.max(8)), 16)
    };
    let arg_slots_size = align_up_u64((adescs_owned.len() as u64) * 16, 16);
    let avalue_ptrs_size = align_up_u64((adescs_owned.len() as u64) * 8, 16);
    let frame_size = align_up_u64(resp_size + arg_slots_size + avalue_ptrs_size, 16);
    let frame_base = old_sp
        .checked_sub(frame_size)
        .ok_or_else(|| wasmtime::Error::msg("closure: shadow stack exhausted"))?
        & !15;
    sp_glob.set(&mut cb_caller, Val::I64(frame_base as i64))?;

    let resp_ptr = if uses_sret {
        match params[0] {
            Val::I64(p) => p as u64,
            _ => 0,
        }
    } else {
        frame_base
    };
    let arg_buf_base = frame_base + resp_size;
    let avalue_ptrs_base = arg_buf_base + arg_slots_size;

    {
        let data = mem.data_mut(&mut cb_caller);
        let fb = frame_base as usize;
        let fs = frame_size as usize;
        if fb.checked_add(fs).is_none_or(|e| e > data.len()) {
            sp_glob.set(&mut cb_caller, Val::I64(old_sp as i64))?;
            return Err(wasmtime::Error::msg("closure: frame out of bounds"));
        }
        data[fb..fb + fs].fill(0);
        let mut pidx = usize::from(uses_sret);
        for (i, d) in adescs_owned.iter().enumerate() {
            let ptr_off = (avalue_ptrs_base as usize) + i * 8;
            let slot_off = (arg_buf_base as usize) + i * 16;
            let elem_ptr = match d.kind {
                ABI_STRUCT_INDIRECT => {
                    let p = match params[pidx] {
                        Val::I64(v) => v as u64,
                        _ => 0,
                    };
                    pidx += 1;
                    p
                }
                ABI_LONGDOUBLE => {
                    let lo = match params[pidx] {
                        Val::I64(v) => v as u64,
                        _ => 0,
                    };
                    let hi = match params[pidx + 1] {
                        Val::I64(v) => v as u64,
                        _ => 0,
                    };
                    pidx += 2;
                    data[slot_off..slot_off + 8].copy_from_slice(&lo.to_le_bytes());
                    data[slot_off + 8..slot_off + 16].copy_from_slice(&hi.to_le_bytes());
                    arg_buf_base + (i as u64) * 16
                }
                _ => {
                    match params[pidx] {
                        Val::I32(v) => {
                            data[slot_off..slot_off + 4].copy_from_slice(&v.to_le_bytes());
                        }
                        Val::I64(v) => {
                            data[slot_off..slot_off + 8].copy_from_slice(&v.to_le_bytes());
                        }
                        Val::F32(b) => {
                            data[slot_off..slot_off + 4].copy_from_slice(&b.to_le_bytes());
                        }
                        Val::F64(b) => {
                            data[slot_off..slot_off + 8].copy_from_slice(&b.to_le_bytes());
                        }
                        _ => {}
                    }
                    pidx += 1;
                    arg_buf_base + (i as u64) * 16
                }
            };
            data[ptr_off..ptr_off + 8].copy_from_slice(&elem_ptr.to_le_bytes());
        }
    }

    let args = (cif_ptr, resp_ptr, avalue_ptrs_base, user_data_ptr);
    let cb_res = call_guest(&mut cb_caller.as_context_mut(), cb_typed, args).await;
    sp_glob.set(&mut cb_caller, Val::I64(old_sp as i64))?;
    cb_res?;
    if !uses_sret && !results.is_empty() {
        let rp = resp_ptr as usize;
        let data = mem.data(&cb_caller);
        results[0] = match rdesc.scalar_val_type() {
            Some(ValType::I32) => Val::I32(read_i32_le(data, rp)),
            Some(ValType::I64) => Val::I64(read_i64_le(data, rp)),
            Some(ValType::F32) => Val::F32(read_u32_le(data, rp)),
            Some(ValType::F64) => Val::F64(read_u64_le(data, rp)),
            _ => Val::I32(0),
        };
    }

    Ok(())
}

const DLOPEN_FORBIDDEN_HOST_PREFIXES: &[&str] = &[
    "/usr/", "/etc/", "/proc/", "/sys/", "/dev/", "/bin/", "/sbin/", "/var/", "/opt/", "/home/",
    "/root/", "/lib64/", "/System/",
];

/// Validate a non-builtin `dlopen` target against PatchFS-only confinement rules:
/// rejects host OS directories (`/usr/...`, `/etc/...`, etc.), `..` traversal
/// segments, control/NUL/DEL characters, backslashes, and Windows drive prefixes.
fn validate_dlopen_patchfs_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("empty dlopen path".to_owned());
    }
    if path.bytes().any(|b| b < 32 || b == 127 || b == b'\\') {
        return Err(format!(
            "D15: dlopen denied — '{path}' contains forbidden control character or backslash"
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!(
            "D15: dlopen denied — '{path}' uses forbidden Windows drive prefix"
        ));
    }
    if DLOPEN_FORBIDDEN_HOST_PREFIXES
        .iter()
        .any(|pref| path.starts_with(pref))
    {
        return Err(format!(
            "D15: dlopen denied — '{path}' targets forbidden host OS path"
        ));
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "D15: dlopen denied — '{path}' contains forbidden '..' traversal segment"
        ));
    }
    if path.split('/').all(|seg| seg.is_empty() || seg == ".") {
        return Err(format!(
            "D15: dlopen denied — '{path}' resolves to empty PatchFS path"
        ));
    }
    Ok(())
}

// The frozen branch has no suspension points. Never enter another Tokio
// runtime from a synchronous Wasmtime host function.
fn drive<R>(rt: Option<&Runtime>, f: impl Future<Output = R>) -> R {
    if let Some(rt) = rt {
        return rt.block_on(f);
    }
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(f).poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("frozen synchronous Store suspended"),
    }
}

type DynCtx<'a> = StoreContextMut<'a, DynHostState>;

async fn call_guest<
    P: wasmtime::WasmParams + Send + Sync,
    R: wasmtime::WasmResults + Send + Sync,
>(
    ctx: &mut DynCtx<'_>,
    f: &TypedFunc<P, R>,
    args: P,
) -> W<R> {
    if ctx.data().world.is_none() {
        return f.call(&mut *ctx, args);
    }
    let result = f.call_async(&mut *ctx, args).await;
    // Wasmtime marks a Component Store trapped even for a failed raw core
    // invocation. Its component_trapped() is private. Mirror that boundary.
    if result.is_err() {
        ctx.data_mut().retire = true;
    }
    result
}

async fn grow_slots(ctx: &mut DynCtx<'_>, table: Table, n: u64) -> W<u64> {
    if ctx.data().world.is_some() {
        table.grow_async(&mut *ctx, n, Ref::Func(None)).await
    } else {
        table.grow(&mut *ctx, n, Ref::Func(None))
    }
}

/// The scalar grpcio side image predates WIT streams. Never give a side
/// module access to the main module's full legacy l4 linker.
fn resolve_side_l4_grpc_import(
    ctx: &mut DynCtx<'_>,
    admitted: bool,
    name: &str,
    ty: FuncType,
) -> Result<Extern, String> {
    let signature = match name {
        "grpc-policy-json" => "ll>i",
        "grpc-guest-authorize" => "llill>i",
        "grpc-cap-stream-open" => "llll>l",
        "grpc-cap-stream-send" => "lllill>i",
        "grpc-cap-stream-read" => "lllll>i",
        "grpc-cap-stream-close" => "l>i",
        _ => return Err(format!("unsupported side import l4.{name}")),
    };
    let code = |ty| match ty {
        ValType::I64 => 'l',
        ValType::I32 => 'i',
        _ => '?',
    };
    if !admitted
        || !ty
            .params()
            .map(code)
            .chain(['>'])
            .chain(ty.results().map(code))
            .eq(signature.chars())
    {
        return Err(format!("unauthorized or invalid side import l4.{name}"));
    }
    if ctx.data().world.is_none() {
        return build_l4_linker(ctx.engine())?
            .get(&mut *ctx, "l4", name)
            .map_err(|e| e.to_string());
    }
    let name = name.to_owned();
    Ok(Extern::Func(Func::new_async(
        &mut *ctx,
        ty,
        move |mut caller, args, results| {
            let name = name.clone();
            Box::new(async move {
                let arg = |i: usize| args[i].unwrap_i64() as u64;
                let broker = caller.data().grpc_broker.clone();
                let (err, cap, res) = match name.as_str() {
                    "grpc-policy-json" => {
                        let json = lock_unpoisoned(&broker).policy_json();
                        let n = json.len().min(arg(1) as usize);
                        if arg(0) != 0 && n > 0 {
                            let mem = caller.data().syms.main_memory.unwrap();
                            mem.write(&mut caller, arg(0) as usize, &json.as_bytes()[..n])
                                .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                        }
                        results[0] = Val::I32(json.len() as i32);
                        return Ok(());
                    }
                    "grpc-guest-authorize" => {
                        let authority = read_str_from_caller(&mut caller, arg(0), arg(1));
                        let result = lock_unpoisoned(&broker)
                            .authorize_guest_core(&authority, args[2].unwrap_i32() != 0);
                        (arg(3), arg(4), result.map(|()| Val::I32(0)))
                    }
                    "grpc-cap-stream-open" => {
                        let req = read_str_from_caller(&mut caller, arg(0), arg(1));
                        let result = tokio::task::spawn_blocking(move || {
                            let req = serde_json::from_str(&req).map_err(|e| {
                                parru_l4os::IpcError::new(
                                    parru_l4os::IpcErrorCode::InvalidInput,
                                    format!("invalid grpc open JSON: {e}"),
                                )
                            })?;
                            GrpcTicket::open(broker, &req)
                        })
                        .await
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                        (
                            arg(2),
                            arg(3),
                            result.map(|ticket| Val::I64(ticket.register(caller.data_mut()))),
                        )
                    }
                    "grpc-cap-stream-send" => {
                        let handle = args[0].unwrap_i64();
                        let mode = args[3].unwrap_i32();
                        let result = match prepare_grpc_send(&caller, handle, arg(1), arg(2), mode)
                        {
                            Ok(Some(send)) => {
                                tokio::task::spawn_blocking(move || send.send_with_mutex(&broker))
                                    .await
                                    .map_err(|e| wasmtime::Error::msg(e.to_string()))?
                            }
                            Ok(None) => Ok(()),
                            Err(e) => Err(e),
                        };
                        (arg(4), arg(5), result.map(|()| Val::I32(0)))
                    }
                    "grpc-cap-stream-read" => {
                        let handle = args[0].unwrap_i64();
                        let timeout = arg(1);
                        let owned = caller.data().owned_grpc_broker(handle);
                        let result = tokio::task::spawn_blocking(move || {
                            let broker = owned?;
                            lock_unpoisoned(&broker).read_frames(handle, timeout)
                        })
                        .await
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                        let ret = arg(2);
                        let len_address = ret
                            .checked_add(8)
                            .ok_or_else(|| wasmtime::Error::msg("invalid grpc retptr"))?;
                        DynHostState::write_mem_u64(&mut caller, ret, 0);
                        DynHostState::write_mem_u64(&mut caller, len_address, 0);
                        match result {
                            Ok(response) => {
                                let json = serde_json::to_vec(&response)
                                    .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
                                let ptr = write_scratch_cabi(&mut caller.as_context_mut(), &json)
                                    .await
                                    .map_err(wasmtime::Error::msg)?;
                                DynHostState::write_mem_u64(&mut caller, ret, ptr);
                                DynHostState::write_mem_u64(
                                    &mut caller,
                                    len_address,
                                    json.len() as u64,
                                );
                                (arg(3), arg(4), Ok(Val::I32(0)))
                            }
                            Err(e) => (arg(3), arg(4), Err(e)),
                        }
                    }
                    "grpc-cap-stream-close" => {
                        results[0] = Val::I32(caller.data_mut().close_grpc(args[0].unwrap_i64()));
                        return Ok(());
                    }
                    _ => unreachable!(),
                };
                results[0] = res.unwrap_or_else(|e| {
                    write_c_err_buf(&mut caller.as_context_mut(), err, cap, &e.message);
                    if name == "grpc-cap-stream-open" {
                        Val::I64(-1)
                    } else if name == "grpc-cap-stream-read"
                        && e.code == parru_l4os::IpcErrorCode::BudgetExceeded
                    {
                        Val::I32(-2)
                    } else {
                        Val::I32(-1)
                    }
                });
                Ok(())
            })
        },
    )))
}

fn self_target(caller: &Caller<'_, DynHostState>, slot: usize) -> W<Func> {
    caller
        .data()
        .syms
        .self_import_funcs
        .get(slot)
        .copied()
        .flatten()
        .ok_or_else(|| wasmtime::Error::msg("unbound self-imported weak symbol"))
}

// During a canonical lower only the audited, import-free linker startup
// helpers can run. Resolve direct calls transitively, rejecting indirect ones.
fn verify_side_start(bytes: &[u8]) -> Result<bool, String> {
    let mut imported = 0;
    let mut bodies = Vec::new();
    let mut start = None;
    let mut ctor = None;
    for p in Parser::new(0).parse_all(bytes) {
        match p.map_err(|e| e.to_string())? {
            Payload::ImportSection(r) => {
                for i in r.into_imports() {
                    if matches!(
                        i.map_err(|e| e.to_string())?.ty,
                        wasmtime::wasmparser::TypeRef::Func(_)
                    ) {
                        imported += 1;
                    }
                }
            }
            Payload::ExportSection(r) => {
                for e in r {
                    let e = e.map_err(|e| e.to_string())?;
                    if e.name == "__wasm_call_ctors" {
                        ctor = Some(e.index);
                    }
                }
            }
            Payload::StartSection { func, .. } => start = Some(func),
            Payload::CodeSectionEntry(body) => bodies.push(body),
            _ => {}
        }
    }
    let body = |index: u32| {
        index
            .checked_sub(imported)
            .and_then(|idx| bodies.get(idx as usize))
    };
    let mut seen = HashSet::new();
    let mut pending: Vec<_> = start.into_iter().collect();
    while let Some(index) = pending.pop() {
        if !seen.insert(index) {
            continue;
        }
        let f = body(index).ok_or("side module start calls an import")?;
        for op in f.get_operators_reader().map_err(|e| e.to_string())? {
            match op.map_err(|e| e.to_string())? {
                Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
                    pending.push(function_index)
                }
                Operator::CallIndirect { .. }
                | Operator::ReturnCallIndirect { .. }
                | Operator::CallRef { .. }
                | Operator::ReturnCallRef { .. } => {
                    return Err("indirect call in side module start".into());
                }
                _ => {}
            }
        }
    }
    Ok(ctor
        .and_then(body)
        .is_none_or(|f| f.as_bytes() != [0, 0x0b]))
}

async fn host_dlopen(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    path: &str,
) -> Result<i64, (i32, String)> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(GLOBAL_SELF_DL_HANDLE);
    }
    let builtin_self = matches!(
        trimmed,
        "libc"
            | "libc.so"
            | "libc.so.6"
            | "libm"
            | "libm.so"
            | "libm.so.6"
            | "libpython"
            | "libsqlite3"
            | "libz"
            | "sqlite355"
            | "zlib14"
            | "bzip2"
            | "xz584"
            | "zstd157"
            | "expat"
            | "parru-linalg-scalar"
    );
    if builtin_self {
        return Ok(GLOBAL_SELF_DL_HANDLE);
    }
    if matches!(trimmed, "openblas" | "blas_lapack") {
        if !ctx.data().syms.linked_set.contains("blas_lapack") {
            let has_catalog = !ctx
                .data()
                .config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .catalog
                .is_empty();
            if has_catalog {
                link_bundle_on_ctx(ctx, "blas_lapack")
                    .await
                    .map_err(|e| (ERR_LINUX_EPERM, e))?;
            }
        }
        return Ok(GLOBAL_SELF_DL_HANDLE);
    }

    // Fail closed on forbidden host OS paths, traversal, NUL/control chars, or backslashes
    // before touching PatchFS.
    validate_dlopen_patchfs_path(trimmed).map_err(|msg| (ERR_LINUX_EPERM, msg))?;

    let (policy, allow_unsigned, module_cache, module_cache_order, engine) = {
        let cfg = ctx
            .data()
            .config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            cfg.policy,
            cfg.allow_unsigned_guest_dlopen,
            Arc::clone(&cfg.module_cache),
            Arc::clone(&cfg.module_cache_order),
            ctx.data().engine.clone(),
        )
    };
    if !allow_unsigned {
        return Err((
            ERR_LINUX_EPERM,
            format!(
                "SEC-08: dlopen denied — unsigned guest-authored Wasm module '{trimmed}' \
                 is disabled by default (enable allow_unsigned_guest_dlopen to opt in)"
            ),
        ));
    }

    // Only admit Wasm64 dylink.0 shared libraries stored inside the sandbox PatchFS.
    ctx.data_mut()
        .host
        .sync_workspace()
        .map_err(|msg| (ERR_EIO, msg))?;
    let pfs = Arc::clone(&ctx.data().patchfs);
    let ch = ctx.data().channel_id;
    let bytes =
        crate::cpython_guest::read_workspace_file_shared(&pfs, ch, trimmed).map_err(|_| {
            (
                ERR_LINUX_EPERM,
                format!("D15: dlopen denied — '{trimmed}' not found in sandbox PatchFS"),
            )
        })?;

    if !is_core_wasm_module(&bytes) {
        return Err((
            ERR_LINUX_EPERM,
            format!("D15: dlopen denied — '{trimmed}' is not a core Wasm64 dylink.0 module"),
        ));
    }
    let mem_info = parse_dylink_info(&bytes).map_err(|_| {
        (
            ERR_LINUX_ENOEXEC,
            format!("D15: dlopen denied — '{trimmed}' is missing dylink.0 section"),
        )
    })?;

    validate_dylink_isa(&bytes, policy).map_err(|e| (ERR_LINUX_EACCES, e))?;

    let sha = sha256_hex(&bytes);
    let dedup_key = (trimmed.to_owned(), sha.clone());
    if let Some(&existing) = ctx.data().syms.dl_by_path_sha.get(&dedup_key) {
        return Ok(existing);
    }

    let module = if let Some(m) = module_cache_get(&module_cache, &module_cache_order, &sha) {
        m
    } else {
        let m = Arc::new(
            wasmtime::Module::new(&engine, &bytes)
                .map_err(|e| (ERR_LINUX_ENOEXEC, format!("compile '{trimmed}': {e}")))?,
        );
        module_cache_insert(
            &module_cache,
            &module_cache_order,
            sha.clone(),
            Arc::clone(&m),
            MAX_DYLINK_MODULE_CACHE_ENTRIES,
        );
        m
    };

    let rel_elem_slots =
        parse_exported_elem_slots(&bytes, 0).map_err(|e| (ERR_LINUX_ENOEXEC, e))?;
    let ctor = verify_side_start(&bytes).map_err(|e| (ERR_LINUX_ENOEXEC, e))?;
    let (exported_funcs, exported_data_addrs, _) = link_ad_hoc_side_module_on_ctx(
        ctx,
        trimmed,
        &mem_info,
        &rel_elem_slots,
        &module,
        &[],
        SideProfile {
            ctor,
            grpcio: false,
        },
    )
    .await
    .map_err(|e| (ERR_LINUX_ENOEXEC, e))?;

    let syms = &mut ctx.data_mut().syms;
    let handle = syms.next_dl_handle;
    syms.next_dl_handle = syms.next_dl_handle.saturating_add(1);
    syms.dl_handles.insert(
        handle,
        DlHandleEntry::SideModule {
            exported_funcs,
            exported_data_addrs,
        },
    );
    syms.dl_by_path_sha.insert(dedup_key, handle);
    syms.ad_hoc_modules.push(trimmed.to_owned());
    Ok(handle)
}

async fn host_dlsym(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    handle: i64,
    sym: &str,
) -> Option<u64> {
    if sym.is_empty() {
        return None;
    }
    enum Lookup {
        Func(Func),
        Data(u64),
        Missing,
    }
    let lookup = match ctx.data().syms.dl_handles.get(&handle) {
        Some(DlHandleEntry::GlobalSelf) => {
            if let Some(f) = ctx.data().syms.exported_funcs.get(sym).copied() {
                Lookup::Func(f)
            } else if let Some(&addr) = ctx.data().syms.exported_data_addrs.get(sym) {
                Lookup::Data(addr)
            } else {
                Lookup::Missing
            }
        }
        Some(DlHandleEntry::SideModule {
            exported_funcs,
            exported_data_addrs,
        }) => {
            if let Some(f) = exported_funcs.get(sym).copied() {
                Lookup::Func(f)
            } else if let Some(&addr) = exported_data_addrs.get(sym) {
                Lookup::Data(addr)
            } else {
                Lookup::Missing
            }
        }
        None => Lookup::Missing,
    };
    match lookup {
        Lookup::Func(f) => ensure_func_table_slot(ctx, sym, f).await.ok(),
        Lookup::Data(addr) => Some(addr),
        Lookup::Missing => None,
    }
}

async fn ensure_func_table_slot(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    sym: &str,
    func: Func,
) -> Result<u64, String> {
    if let Some(&slot) = ctx.data().syms.func_slots.get(sym) {
        return Ok(slot);
    }
    let table = ctx
        .data()
        .syms
        .main_table
        .ok_or_else(|| "main indirect function table not initialized".to_owned())?;
    let slot = grow_slots(ctx, table, 1)
        .await
        .map_err(|e| format!("grow indirect function table for '{sym}': {e}"))?;
    table
        .set(&mut *ctx, slot, Ref::Func(Some(func)))
        .map_err(|e| format!("populate indirect function table slot {slot} for '{sym}': {e}"))?;
    ctx.data_mut().syms.func_slots.insert(sym.to_owned(), slot);
    Ok(slot)
}

fn resolve_got_mem_addr(ctx: &StoreContextMut<'_, DynHostState>, sym: &str) -> Option<u64> {
    if let Some(addr) = ctx.data().syms.exported_data_addrs.get(sym).copied() {
        return Some(addr);
    }
    // Rust/PyO3 `wasm64-unknown-unknown` `--shared` modules import GOT.mem.__heap_base /
    // GOT.mem.__heap_end even when delegating all allocations to CPython's malloc/free.
    // Bind both weakly to the current linear memory end so no unused dlmalloc path can
    // alias address 0 or touch live heap state.
    if sym == "__heap_base" || sym == "__heap_end" {
        return ctx
            .data()
            .syms
            .main_memory
            .as_ref()
            .map(|mem| mem.data_size(&*ctx) as u64);
    }
    None
}

async fn free_dylink_region(ctx: &mut StoreContextMut<'_, DynHostState>, ptr: u64) {
    if ptr == 0 {
        return;
    }
    let free_fn = ctx
        .data()
        .syms
        .exported_funcs
        .get("parru_dylink_free")
        .or_else(|| ctx.data().syms.exported_funcs.get("free"))
        .copied();
    if let Some(f) = free_fn
        && let Ok(typed) = f.typed::<u64, ()>(&mut *ctx)
        && !ctx.data().retire
    {
        let _ = call_guest(ctx, &typed, ptr).await;
    }
}

async fn alloc_dylink_region(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    size: u64,
    align: u64,
) -> Result<u64, String> {
    if size == 0 {
        return Ok(0);
    }
    let effective_align = align.max(16);
    if !effective_align.is_power_of_two() {
        return Err(format!(
            "parru_dylink_alloc alignment {align} must be a power of two"
        ));
    }
    if size.checked_add(effective_align - 1).is_none() {
        return Err(format!(
            "parru_dylink_alloc({size}, {align}) rounded size overflow"
        ));
    }
    let alloc_fn = ctx
        .data()
        .syms
        .exported_funcs
        .get("parru_dylink_alloc")
        .copied()
        .ok_or_else(|| "main module missing parru_dylink_alloc export".to_owned())?;
    let typed: TypedFunc<(u64, u64), u64> = alloc_fn
        .typed(&mut *ctx)
        .map_err(|e| format!("type parru_dylink_alloc: {e}"))?;
    let addr = call_guest(ctx, &typed, (size, align))
        .await
        .map_err(|e| format!("call parru_dylink_alloc({size}, {align}): {e}"))?;
    if addr == 0 {
        return Err(format!(
            "parru_dylink_alloc({size}, {align}) returned NULL (guest heap exhausted)"
        ));
    }
    // D08-04: Validate guest allocation contract (alignment and in-bounds span).
    let required_align = align.max(1);
    if required_align.is_power_of_two() && !addr.is_multiple_of(required_align) {
        free_dylink_region(ctx, addr).await;
        return Err(format!(
            "parru_dylink_alloc({size}, {align}) returned unaligned address {addr:#x}"
        ));
    }
    let mem_bytes = ctx
        .data()
        .syms
        .main_memory
        .as_ref()
        .map(|m| m.data_size(&*ctx) as u64)
        .ok_or("main memory missing")?;
    if addr.checked_add(size).is_none_or(|end| end > mem_bytes) {
        free_dylink_region(ctx, addr).await;
        return Err(format!(
            "parru_dylink_alloc({size}, {align}) returned out-of-bounds span [{addr:#x}, +{size}) > {mem_bytes}"
        ));
    }
    Ok(addr)
}

async fn write_scratch_cabi(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    bytes: &[u8],
) -> Result<u64, String> {
    if bytes.is_empty() {
        return Ok(0);
    }
    let realloc_fn = ctx
        .data()
        .syms
        .exported_funcs
        .get("cabi_realloc")
        .copied()
        .ok_or_else(|| "main module missing cabi_realloc export".to_owned())?;
    let typed: TypedFunc<(u64, u64, u64, u64), u64> = realloc_fn
        .typed(&mut *ctx)
        .map_err(|e| format!("type cabi_realloc: {e}"))?;
    let ptr = call_guest(ctx, &typed, (0, 0, 1, bytes.len() as u64))
        .await
        .map_err(|e| format!("call cabi_realloc: {e}"))?;
    if ptr == 0 {
        return Err("OutOfMemory: cabi_realloc returned NULL (0)".to_owned());
    }
    let mem = ctx
        .data()
        .syms
        .main_memory
        .ok_or_else(|| "main memory missing".to_owned())?;
    let start = usize::try_from(ptr).map_err(|_| "scratch ptr overflow".to_owned())?;
    let end = start
        .checked_add(bytes.len())
        .ok_or_else(|| "scratch end overflow".to_owned())?;
    mem.data_mut(&mut *ctx)
        .get_mut(start..end)
        .ok_or_else(|| "scratch write out of bounds".to_owned())?
        .copy_from_slice(bytes);
    if let Some(plan) = &mut ctx.data_mut().staging {
        plan.scratch.push(ptr);
    }
    Ok(ptr)
}

#[derive(Clone, Copy, Default)]
struct SideProfile {
    ctor: bool,
    grpcio: bool,
}
type AdHocLinkExports = (HashMap<String, Func>, HashMap<String, u64>, usize);

async fn link_ad_hoc_side_module_on_ctx(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    module_name: &str,
    mem_info: &DylinkMemInfo,
    rel_elem_slots: &HashMap<String, u64>,
    module: &wasmtime::Module,
    extensions: &[(String, String)],
    profile: SideProfile,
) -> Result<AdHocLinkExports, String> {
    // -------------------------------------------------------------------------
    // Phase 1 (X1-14): Zero-mutation preflight validation BEFORE any guest
    // allocation, table growth, or symbol-table mutation (matching ACL2
    // `dylink_loader_safety.lisp:dylink-place-all-fail-closed-atomic`).
    // -------------------------------------------------------------------------
    let main_memory = ctx
        .data()
        .syms
        .main_memory
        .ok_or_else(|| "main memory missing".to_owned())?;
    let main_table = ctx
        .data()
        .syms
        .main_table
        .ok_or_else(|| "main indirect function table missing".to_owned())?;
    let main_sp = ctx
        .data()
        .syms
        .main_stack_pointer
        .ok_or_else(|| "main __stack_pointer missing".to_owned())?;

    let mem_align = 1u64 << mem_info.memory_alignment.min(20);
    let mem_alloc_align = mem_align.max(16);
    if mem_info.memory_size > 0 {
        if mem_info
            .memory_size
            .checked_add(mem_alloc_align - 1)
            .is_none()
        {
            return Err("memory size alignment overflow".to_owned());
        }
        let alloc_fn = ctx
            .data()
            .syms
            .exported_funcs
            .get("parru_dylink_alloc")
            .copied()
            .ok_or_else(|| "main module missing parru_dylink_alloc export".to_owned())?;
        let _: TypedFunc<(u64, u64), u64> = alloc_fn
            .typed(&mut *ctx)
            .map_err(|e| format!("type parru_dylink_alloc: {e}"))?;
    }

    let table_align = 1u64 << mem_info.table_alignment.min(20);
    let cur_table_sz = main_table.size(&mut *ctx);
    let table_base = cur_table_sz
        .checked_add(table_align - 1)
        .ok_or_else(|| "table alignment overflow".to_owned())?
        & !(table_align - 1);
    let needed_end = table_base
        .checked_add(mem_info.table_size)
        .ok_or_else(|| "table size overflow".to_owned())?;

    let self_exported_funcs: HashSet<&str> = module
        .exports()
        .filter_map(|e| {
            if matches!(e.ty(), ExternType::Func(_)) {
                Some(e.name())
            } else {
                None
            }
        })
        .collect();
    let self_exported_const_globals: HashSet<&str> = module
        .exports()
        .filter_map(|e| {
            let ename = e.name();
            if matches!(
                ename,
                "__wasm_apply_data_relocs"
                    | "__wasm_call_ctors"
                    | "__dso_handle"
                    | "__stack_pointer"
                    | "__memory_base"
                    | "__table_base"
            ) {
                return None;
            }
            if let ExternType::Global(gt) = e.ty()
                && gt.mutability() == Mutability::Const
                && matches!(gt.content(), ValType::I64 | ValType::I32)
            {
                Some(ename)
            } else {
                None
            }
        })
        .collect();

    let has_batch_ext_reg = if !extensions.is_empty() {
        let reg_fn = ctx
            .data()
            .syms
            .exported_funcs
            .get("parru_register_dyn_ext")
            .copied()
            .ok_or_else(|| "main module missing parru_register_dyn_ext export".to_owned())?;
        let _: TypedFunc<(u64, u64, u64), i32> = reg_fn
            .typed(&mut *ctx)
            .map_err(|e| format!("type parru_register_dyn_ext: {e}"))?;
        let realloc_fn = ctx
            .data()
            .syms
            .exported_funcs
            .get("cabi_realloc")
            .copied()
            .ok_or_else(|| "main module missing cabi_realloc export".to_owned())?;
        let _: TypedFunc<(u64, u64, u64, u64), u64> = realloc_fn
            .typed(&mut *ctx)
            .map_err(|e| format!("type cabi_realloc: {e}"))?;
        let has_batch = if ctx.data().world.is_some() || extensions.len() > 1 {
            if let Some(batch) = ctx
                .data()
                .syms
                .exported_funcs
                .get("parru_register_dyn_ext_batch")
                .copied()
            {
                batch
                    .typed::<(u64, u64), i32>(&mut *ctx)
                    .map_err(|e| format!("type parru_register_dyn_ext_batch: {e}"))?;
                true
            } else {
                false
            }
        } else {
            false
        };
        let mut unique = HashSet::new();
        for (name, init_sym) in extensions {
            if name.is_empty() || name.contains('\0') || !unique.insert(name) {
                return Err(format!(
                    "invalid or duplicate Python extension name {name:?}"
                ));
            }
            if !self_exported_funcs.contains(init_sym.as_str()) {
                return Err(format!(
                    "module '{module_name}' missing extension export '{init_sym}'"
                ));
            }
        }
        has_batch
    } else {
        false
    };

    let mut missing_env: Vec<String> = Vec::new();
    let mut missing_got: Vec<String> = Vec::new();
    let mut extra_got_func_syms: HashSet<String> = HashSet::new();
    let mut grpc_imports = HashMap::new();

    for imp in module.imports() {
        let imod = imp.module();
        let iname = imp.name();
        match (imod, iname) {
            (
                "env",
                "memory"
                | "__indirect_function_table"
                | "__stack_pointer"
                | "__memory_base"
                | "__table_base",
            ) => {}
            ("env", sym) => {
                let syms = &ctx.data().syms;
                let ok = syms.exported_funcs.contains_key(sym)
                    || syms.exported_globals.contains_key(sym)
                    || (self_exported_funcs.contains(sym)
                        && matches!(imp.ty(), ExternType::Func(_)));
                if !ok {
                    missing_env.push(format!("env.{sym}"));
                }
            }
            ("GOT.mem", sym) => {
                if resolve_got_mem_addr(ctx, sym).is_none()
                    && !self_exported_const_globals.contains(sym)
                {
                    missing_got.push(format!("GOT.mem.{sym}"));
                }
            }
            ("GOT.func", sym) => {
                let syms = &ctx.data().syms;
                let has_func = syms.exported_funcs.contains_key(sym)
                    || syms.func_slots.contains_key(sym)
                    || self_exported_funcs.contains(sym)
                    || rel_elem_slots.contains_key(sym);
                if !has_func {
                    missing_got.push(format!("GOT.func.{sym}"));
                } else if !syms.func_slots.contains_key(sym) && !rel_elem_slots.contains_key(sym) {
                    extra_got_func_syms.insert(sym.to_owned());
                }
            }
            ("l4", sym) => {
                let ExternType::Func(ty) = imp.ty() else {
                    return Err(format!("invalid l4.{sym}"));
                };
                let ext = resolve_side_l4_grpc_import(ctx, profile.grpcio, sym, ty)?;
                grpc_imports.insert(sym, ext);
            }
            (other_mod, sym) => {
                missing_env.push(format!("{other_mod}.{sym}"));
            }
        }
    }

    if !missing_env.is_empty() {
        let sample = missing_env
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "cannot link '{module_name}': {} unresolved import(s): {sample}",
            missing_env.len()
        ));
    }
    if !missing_got.is_empty() {
        let sample = missing_got
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "cannot link '{module_name}': {} unresolved GOT slot(s): {sample}",
            missing_got.len()
        ));
    }

    let total_needed_table_end = needed_end
        .checked_add(extra_got_func_syms.len() as u64)
        .and_then(|v| v.checked_add(extensions.len() as u64))
        .ok_or_else(|| "table size overflow".to_owned())?;
    if let Some(max_table_sz) = main_table.ty(&*ctx).maximum()
        && total_needed_table_end > max_table_sz
    {
        return Err(format!(
            "grow indirect table from {cur_table_sz} to {total_needed_table_end} exceeds maximum {max_table_sz} for {module_name}"
        ));
    }

    // -------------------------------------------------------------------------
    // Phase 2 (X1-14): Perform fallible table growth BEFORE guest memory
    // allocation so table-growth failures never leak guest heap memory.
    // -------------------------------------------------------------------------
    if needed_end > cur_table_sz {
        grow_slots(ctx, main_table, needed_end - cur_table_sz)
            .await
            .map_err(|e| {
                format!(
                    "grow indirect table from {cur_table_sz} to {needed_end} for {module_name}: {e}"
                )
            })?;
    }

    let mem_base = alloc_dylink_region(ctx, mem_info.memory_size, mem_align).await?;

    // -------------------------------------------------------------------------
    // Phase 3 (X1-14): Transactional instantiation & registration with rollback
    // cleanup (frees guest allocation + reverts symbol registry on ANY failure).
    // -------------------------------------------------------------------------
    let saved_self_import_len = ctx.data().syms.self_import_funcs.len();
    let mut prev_func_slots: Vec<(String, Option<u64>)> = Vec::new();
    let mut inserted_exported_funcs: Vec<String> = Vec::new();
    let mut inserted_exported_globals: Vec<String> = Vec::new();
    let mut inserted_exported_data_addrs: Vec<String> = Vec::new();
    let mut populated_table_slots: Vec<u64> = Vec::new();

    let link_result: Result<AdHocLinkExports, String> = async {
        let mem_base_glob = Global::new(
            &mut *ctx,
            GlobalType::new(ValType::I64, Mutability::Const),
            Val::I64(mem_base as i64),
        )
        .map_err(|e| format!("create __memory_base global: {e}"))?;
        let table_base_glob = Global::new(
            &mut *ctx,
            GlobalType::new(ValType::I64, Mutability::Const),
            Val::I64(table_base as i64),
        )
        .map_err(|e| format!("create __table_base global: {e}"))?;

        let mut pending_self_funcs: Vec<(String, usize)> = Vec::new();
        let mut imports: Vec<Extern> = Vec::with_capacity(module.imports().len());
        let mut pending_got_mem: Vec<(String, Global)> = Vec::new();
        let mut pending_got_func: Vec<(String, Global)> = Vec::new();

        for imp in module.imports() {
            let imod = imp.module();
            let iname = imp.name();
            match (imod, iname) {
                ("env", "memory") => imports.push(Extern::Memory(main_memory)),
                ("env", "__indirect_function_table") => {
                    imports.push(Extern::Table(main_table));
                }
                ("env", "__stack_pointer") => imports.push(Extern::Global(main_sp)),
                ("env", "__memory_base") => imports.push(Extern::Global(mem_base_glob)),
                ("env", "__table_base") => imports.push(Extern::Global(table_base_glob)),
                ("env", sym) => {
                    if let Some(f) = ctx.data().syms.exported_funcs.get(sym).copied() {
                        imports.push(Extern::Func(f));
                    } else if let Some(g) = ctx.data().syms.exported_globals.get(sym).copied() {
                        imports.push(Extern::Global(g));
                    } else if self_exported_funcs.contains(sym)
                        && let ExternType::Func(func_ty) = imp.ty()
                    {
                        let slot = ctx.data().syms.self_import_funcs.len();
                        ctx.data_mut().syms.self_import_funcs.push(None);
                        pending_self_funcs.push((sym.to_owned(), slot));
                        let tramp=if ctx.data().world.is_some(){
                            Func::new_async(&mut *ctx,func_ty,move |mut caller,params,results|Box::new(async move{
                                self_target(&caller,slot)?.call_async(&mut caller,params,results).await
                            }))
                        }else{
                            Func::new(&mut *ctx,func_ty,move |mut caller,params,results| self_target(&caller,slot)?.call(&mut caller,params,results))
                        };
                        imports.push(Extern::Func(tramp));
                    } else {
                        return Err(format!("cannot link '{module_name}': unresolved env.{sym}"));
                    }
                }
                ("GOT.mem", sym) => {
                    let existing = resolve_got_mem_addr(ctx, sym);
                    let g = Global::new(
                        &mut *ctx,
                        GlobalType::new(ValType::I64, Mutability::Var),
                        Val::I64(existing.unwrap_or(0) as i64),
                    )
                    .map_err(|e| format!("create GOT.mem.{sym}: {e}"))?;
                    if existing.is_none() {
                        pending_got_mem.push((sym.to_owned(), g));
                    }
                    imports.push(Extern::Global(g));
                }
                ("GOT.func", sym) => {
                    let existing_func = ctx.data().syms.exported_funcs.get(sym).copied();
                    let init_slot = if let Some(f) = existing_func {
                        let had_slot = ctx.data().syms.func_slots.contains_key(sym);
                        let slot = ensure_func_table_slot(ctx, sym, f).await?;
                        if !had_slot {
                            prev_func_slots.push((sym.to_owned(), None));
                            populated_table_slots.push(slot);
                        }
                        Some(slot)
                    } else {
                        ctx.data().syms.func_slots.get(sym).copied()
                    };
                    let g = Global::new(
                        &mut *ctx,
                        GlobalType::new(ValType::I64, Mutability::Var),
                        Val::I64(init_slot.unwrap_or(0) as i64),
                    )
                    .map_err(|e| format!("create GOT.func.{sym}: {e}"))?;
                    if init_slot.is_none() {
                        pending_got_func.push((sym.to_owned(), g));
                    }
                    imports.push(Extern::Global(g));
                }
                ("l4", sym) => {
                    imports.push(grpc_imports[sym].clone());
                }
                (other_mod, sym) => {
                    return Err(format!(
                        "cannot link '{module_name}': unresolved {other_mod}.{sym}"
                    ));
                }
            }
        }

        let instance=if ctx.data().world.is_some(){
            let r=Instance::new_async(&mut *ctx,module,&imports).await;
            if r.is_err(){ctx.data_mut().retire=true;}
            r
        }else{Instance::new(&mut *ctx,module,&imports)}
            .map_err(|e| format!("instantiate dylink module '{module_name}': {e:#}"))?;

        // Register active element slots exported by this side module (relocated by table_base)
        // so cross-DSO GOT.func references reuse identical indirect table indices.
        {
            let syms = &mut ctx.data_mut().syms;
            for (name, &rel_slot) in rel_elem_slots {
                if !syms.func_slots.contains_key(name) {
                    prev_func_slots.push((name.clone(), None));
                    syms.func_slots
                        .insert(name.clone(), rel_slot.wrapping_add(table_base));
                }
            }
        }

        // Collect exports before resolving deferred GOT slots and calling relocs/ctors.
        let mut new_funcs: Vec<(String, Func)> = Vec::new();
        let mut new_globals: Vec<(String, Global)> = Vec::new();
        for exp in instance.exports(&mut *ctx) {
            let ename = exp.name().to_owned();
            if matches!(
                ename.as_str(),
                "__wasm_apply_data_relocs"
                    | "__wasm_call_ctors"
                    | "__dso_handle"
                    | "__stack_pointer"
                    | "__memory_base"
                    | "__table_base"
            ) {
                continue;
            }
            match exp.into_extern() {
                Extern::Func(f) => new_funcs.push((ename, f)),
                Extern::Global(g) => new_globals.push((ename, g)),
                _ => {}
            }
        }
        let mut new_data_addrs: Vec<(String, u64)> = Vec::new();
        for (ename, g) in &new_globals {
            if g.ty(&*ctx).mutability() == Mutability::Const {
                let rel = match g.get(&mut *ctx) {
                    Val::I64(v) => Some(v as u64),
                    Val::I32(v) => Some(u64::from(v as u32)),
                    _ => None,
                };
                if let Some(off) = rel {
                    // `--shared` side modules export data globals as offsets relative to __memory_base.
                    new_data_addrs.push((ename.clone(), mem_base.wrapping_add(off)));
                }
            }
        }
        let mut mod_funcs_map: HashMap<String, Func> = HashMap::with_capacity(new_funcs.len());
        let mut mod_data_map: HashMap<String, u64> = HashMap::with_capacity(new_data_addrs.len());
        for (name, f) in &new_funcs {
            mod_funcs_map.insert(name.clone(), *f);
        }
        for (name, addr) in &new_data_addrs {
            mod_data_map.insert(name.clone(), *addr);
        }
        if !pending_self_funcs.is_empty() {
            let syms = &mut ctx.data_mut().syms;
            for (sym, slot) in pending_self_funcs {
                let target = mod_funcs_map.get(&sym).copied().ok_or_else(|| {
                    format!(
                        "self-imported weak symbol '{sym}' missing from '{module_name}' exports"
                    )
                })?;
                syms.self_import_funcs[slot] = Some(target);
            }
        }
        {
            let syms = &mut ctx.data_mut().syms;
            for (name, f) in new_funcs {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    syms.exported_funcs.entry(name)
                {
                    inserted_exported_funcs.push(e.key().clone());
                    e.insert(f);
                }
            }
            for (name, g) in new_globals {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    syms.exported_globals.entry(name)
                {
                    inserted_exported_globals.push(e.key().clone());
                    e.insert(g);
                }
            }
            for (name, addr) in new_data_addrs {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    syms.exported_data_addrs.entry(name)
                {
                    inserted_exported_data_addrs.push(e.key().clone());
                    e.insert(addr);
                }
            }
        }

        let mut still_missing: Vec<String> = Vec::new();
        for (sym, g) in pending_got_mem {
            if let Some(addr) = resolve_got_mem_addr(ctx, &sym) {
                g.set(&mut *ctx, Val::I64(addr as i64))
                    .map_err(|e| format!("patch GOT.mem.{sym}: {e}"))?;
            } else {
                still_missing.push(format!("GOT.mem.{sym}"));
            }
        }
        for (sym, g) in pending_got_func {
            if let Some(f) = ctx.data().syms.exported_funcs.get(&sym).copied() {
                let had_slot = ctx.data().syms.func_slots.contains_key(&sym);
                let slot = ensure_func_table_slot(ctx, &sym, f).await?;
                if !had_slot {
                    prev_func_slots.push((sym.clone(), None));
                    populated_table_slots.push(slot);
                }
                g.set(&mut *ctx, Val::I64(slot as i64))
                    .map_err(|e| format!("patch GOT.func.{sym}: {e}"))?;
            } else {
                still_missing.push(format!("GOT.func.{sym}"));
            }
        }
        if !still_missing.is_empty() {
            let sample = still_missing
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "cannot link '{module_name}': {} unresolved GOT slot(s): {sample}",
                still_missing.len()
            ));
        }

        // Apply data relocations and run module constructors.
        if let Some(reloc_fn) = instance.get_func(&mut *ctx, "__wasm_apply_data_relocs") {
            let typed: TypedFunc<(), ()> = reloc_fn
                .typed(&mut *ctx)
                .map_err(|e| format!("type __wasm_apply_data_relocs: {e}"))?;
            if let Some(plan)=&mut ctx.data_mut().staging{
                plan.work.push_back(Work::Reloc(reloc_fn));
            }else{call_guest(ctx,&typed,()).await.map_err(|e|format!("relocate {module_name}: {e:#}"))?;}
        }
        if profile.ctor && let Some(ctor_fn) = instance.get_func(&mut *ctx, "__wasm_call_ctors") {
            // C++ Python extensions (e.g. pybind11 modules like matplotlib) may call
            // PyGILState_Ensure() inside static constructors. Match native dlopen semantics
            // by ensuring CPython is initialized before invoking __wasm_call_ctors.
            if ctx.data().world.is_none() && !extensions.is_empty() {
                let py_ready = match ctx
                    .data()
                    .syms
                    .exported_funcs
                    .get("Py_IsInitialized")
                    .copied()
                {
                    Some(f) => {
                        f.typed::<(), i32>(&mut *ctx)
                            .map_err(|e| format!("type Py_IsInitialized: {e}"))?
                            .call(&mut *ctx, ())
                            .map_err(|e| format!("call Py_IsInitialized: {e:#}"))?
                            != 0
                    }
                    None => false,
                };
                if !py_ready && let Some(eval_fn) = ctx.data().syms.eval_native_fn.clone() {
                    eval_fn.call(&mut *ctx, (0u64, 0u64, 0u64)).map_err(|e| {
                        format!("pre-init CPython before '{module_name}' ctors: {e:#}")
                    })?;
                }
            }
            let typed: TypedFunc<(), ()> = ctor_fn
                .typed(&mut *ctx)
                .map_err(|e| format!("type __wasm_call_ctors: {e}"))?;
            if let Some(plan)=&mut ctx.data_mut().staging{
                plan.work.push_back(Work::Ctor(ctor_fn));
            }else{call_guest(ctx,&typed,()).await.map_err(|e|format!("call __wasm_call_ctors for '{module_name}': {e:#}"))?;}
        }

        // Register CPython extension init functions in the live guest registry.
        let mut reg_count = 0usize;
        if !extensions.is_empty() {
            let reg_fn = ctx
                .data()
                .syms
                .exported_funcs
                .get("parru_register_dyn_ext")
                .copied()
                .ok_or_else(|| "main module missing parru_register_dyn_ext export".to_owned())?;
            let reg_typed: TypedFunc<(u64, u64, u64), i32> = reg_fn
                .typed(&mut *ctx)
                .map_err(|e| format!("type parru_register_dyn_ext: {e}"))?;

            let mut registrations = Vec::new();
            let mut prepared: Vec<(&str, u64)> = Vec::with_capacity(extensions.len());
            for (mod_name, init_sym) in extensions {
                let f = instance.get_func(&mut *ctx, init_sym).ok_or_else(|| {
                    format!("module '{module_name}' missing extension export '{init_sym}'")
                })?;
                // Force a fresh table slot for hot-reloaded init symbols so old module exports never alias.
                let table = ctx
                    .data()
                    .syms
                    .main_table
                    .ok_or_else(|| "main indirect function table not initialized".to_owned())?;
                let slot = grow_slots(ctx,table,1).await
                    .map_err(|e| format!("grow indirect table for '{init_sym}': {e}"))?;
                table
                    .set(&mut *ctx, slot, Ref::Func(Some(f)))
                    .map_err(|e| {
                        format!("populate indirect table slot {slot} for '{init_sym}': {e}")
                    })?;
                populated_table_slots.push(slot);
                let prev = ctx
                    .data_mut()
                    .syms
                    .func_slots
                    .insert(init_sym.clone(), slot);
                prev_func_slots.push((init_sym.clone(), prev));
                prepared.push((mod_name.as_str(), slot));
                if has_batch_ext_reg {
                    registrations.extend_from_slice(&(mod_name.len() as u64).to_le_bytes());
                    registrations.extend_from_slice(&slot.to_le_bytes());
                    registrations.extend_from_slice(mod_name.as_bytes());
                }
            }
            // Never publish an init function while another resolve, allocation
            // or table write can still fail. Prefer atomic batch registration when
            // exported; fall back to pre-allocated per-extension registration for
            // frozen v0.0.2 cores that only export `parru_register_dyn_ext`.
            if has_batch_ext_reg {
                let ptr = write_scratch_cabi(ctx, &registrations).await?;
                let batch = ctx.data().syms.exported_funcs["parru_register_dyn_ext_batch"];
                let len=registrations.len() as u64;
                let rc=if let Some(plan)=&mut ctx.data_mut().staging {
                    plan.work.push_back(Work::Batch(ptr,len));0
                }else{
                    let typed=batch.typed::<(u64,u64),i32>(&*ctx).map_err(|e|e.to_string())?;
                    call_guest(ctx,&typed,(ptr,len)).await.map_err(|e|format!("register extensions for {module_name}: {e}"))?
                };
                if rc != 0 {
                    return Err(format!(
                        "register extensions for '{module_name}' failed with rc={rc}"
                    ));
                }
            } else {
                for (mod_name, slot) in &prepared {
                    if mod_name.is_empty() || mod_name.as_bytes().contains(&0) || *slot == 0 {
                        return Err(format!(
                            "invalid legacy extension registration entry '{mod_name}' for '{module_name}'"
                        ));
                    }
                }
                let mut staged_ptrs: Vec<(u64, u64, u64, &str)> =
                    Vec::with_capacity(prepared.len());
                for (mod_name, slot) in prepared {
                    let ptr = write_scratch_cabi(ctx, mod_name.as_bytes()).await?;
                    staged_ptrs.push((ptr, mod_name.len() as u64, slot, mod_name));
                }
                let mut published_legacy = 0usize;
                for (ptr, len, slot, mod_name) in staged_ptrs {
                    let call_res = call_guest(ctx,&reg_typed,(ptr,len,slot)).await
                        .map_err(|e| format!("register extension '{mod_name}': {e}"));
                    match call_res {
                        Ok(0) => {
                            published_legacy += 1;
                        }
                        Ok(rc) => {
                            if published_legacy > 0 {
                                ctx.data_mut().legacy_ext_reg_dirty = true;
                            }
                            return Err(format!(
                                "register extension '{mod_name}' for '{module_name}' failed with rc={rc}"
                            ));
                        }
                        Err(err) => {
                            if published_legacy > 0 {
                                ctx.data_mut().legacy_ext_reg_dirty = true;
                            }
                            return Err(err);
                        }
                    }
                }
            }
            reg_count = extensions.len();
        }

        Ok((mod_funcs_map, mod_data_map, reg_count))
    }.await;

    if link_result.is_err() {
        {
            let syms = &mut ctx.data_mut().syms;
            syms.self_import_funcs.truncate(saved_self_import_len);
            for name in inserted_exported_funcs {
                syms.exported_funcs.remove(&name);
            }
            for name in inserted_exported_globals {
                syms.exported_globals.remove(&name);
            }
            for name in inserted_exported_data_addrs {
                syms.exported_data_addrs.remove(&name);
            }
            for (name, prev) in prev_func_slots.into_iter().rev() {
                match prev {
                    Some(slot) => {
                        syms.func_slots.insert(name, slot);
                    }
                    None => {
                        syms.func_slots.remove(&name);
                    }
                }
            }
        }
        for slot in populated_table_slots {
            let _ = main_table.set(&mut *ctx, slot, Ref::Func(None));
        }
        free_dylink_region(ctx, mem_base).await;
    }

    if link_result.is_ok()
        && let Some(plan) = &mut ctx.data_mut().staging
    {
        plan.allocations.push(mem_base);
    }
    link_result
}

async fn link_side_module_on_ctx(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    entry: &DylinkBundleEntry,
    mem_info: &DylinkMemInfo,
    rel_elem_slots: &HashMap<String, u64>,
    module: &wasmtime::Module,
    ctor: bool,
) -> Result<usize, String> {
    let exts: Vec<(String, String)> = entry
        .extensions
        .iter()
        .map(|[m, s]| (m.clone(), s.clone()))
        .collect();
    let (_, _, count) = link_ad_hoc_side_module_on_ctx(
        ctx,
        &entry.name,
        mem_info,
        rel_elem_slots,
        module,
        &exts,
        SideProfile {
            ctor,
            grpcio: entry.name == "grpcio"
                && entry.variant == "scalar"
                && entry.wasm_sha256
                    == "abf9f2934fec4b6b979cce8c2c8e67b6da45cfd876cfb5bd6cd9f5b57c649055",
        },
    )
    .await?;
    Ok(count)
}

async fn link_bundle_on_ctx(
    ctx: &mut StoreContextMut<'_, DynHostState>,
    bundle_spec: &str,
) -> Result<LinkedBundleReceipt, String> {
    let (
        catalog,
        policy,
        allowed_bundles,
        module_cache,
        module_cache_order,
        bundle_wasm_cache,
        site_zip_cache,
        engine,
    ) = {
        let cfg = ctx
            .data()
            .config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            cfg.catalog.clone(),
            cfg.policy,
            cfg.allowed_bundles.clone(),
            Arc::clone(&cfg.module_cache),
            Arc::clone(&cfg.module_cache_order),
            Arc::clone(&cfg.bundle_wasm_cache),
            Arc::clone(&cfg.site_zip_cache),
            ctx.data().engine.clone(),
        )
    };

    let (norm_name, norm_variant) = catalog.parse_spec(bundle_spec);
    if let Some(allow) = &allowed_bundles
        && !allow.contains(&norm_name)
    {
        return Err(format!(
            "policy denied: bundle '{norm_name}' is not in session allowed_bundles"
        ));
    }

    let ordered = catalog.resolve_order(&norm_name, &norm_variant)?;
    for entry in &ordered {
        // Mandatory transitive runtime dependencies (e.g. blas_lapack for numpy,
        // blas_lapack + numpy for scipy) are permitted once the requested bundle is allowed.
        if entry.isa_extensions.iter().any(|x| x == "simd128") && !policy.allow_scientific_v128 {
            return Err(format!(
                "policy denied: bundle '{}/{}' requires simd128 opt-in (EngineIsaPolicy.allow_scientific_v128 = false)",
                entry.name, entry.variant
            ));
        }
        if let Some(existing_var) = ctx.data().syms.linked_variant_by_name.get(&entry.name)
            && existing_var != &entry.variant
        {
            return Err(format!(
                "bundle '{}' is already linked with variant '{existing_var}', cannot re-link as '{}'",
                entry.name, entry.variant
            ));
        }
    }

    // Automatically raise default 512 MiB linear-memory ceiling to 2 GiB when any
    // scientific bundle (numpy, scipy, polars, pandas, pyarrow, blas_lapack, etc.)
    // is linked, unless the caller explicitly pinned a custom `memory_limit_bytes`.
    if is_scientific_bundle_name(&norm_name)
        || ordered.iter().any(|e| is_scientific_bundle_name(&e.name))
    {
        ctx.data().host.maybe_promote_scientific_memory_limit();
    }

    let mut newly_linked = Vec::new();
    let mut newly_zips = Vec::new();
    let mut ext_added = 0usize;
    let mut isa_set = BTreeSet::new();

    for entry in &ordered {
        for x in &entry.isa_extensions {
            isa_set.insert(x.clone());
        }
        if ctx.data().syms.linked_set.contains(&entry.name) {
            continue;
        }
        let wasm_path = catalog.resolve_path(&entry.wasm_path);
        let stat_key = file_stat_key(&wasm_path);
        let cached_mod = stat_key.and_then(|(len, mtime)| {
            let guard = lock_unpoisoned(&bundle_wasm_cache);
            guard.get(&wasm_path).and_then(|(clen, cmtime, cmod)| {
                if *clen == len && *cmtime == mtime && cmod.sha256 == entry.wasm_sha256 {
                    Some(cmod.clone())
                } else {
                    None
                }
            })
        });
        let cached_mod = match cached_mod {
            Some(c) => c,
            None => {
                let wasm_bytes = std::fs::read(&wasm_path)
                    .map_err(|e| format!("read bundle wasm {}: {e}", wasm_path.display()))?;
                let actual_sha = sha256_hex(&wasm_bytes);
                if actual_sha != entry.wasm_sha256 {
                    return Err(format!(
                        "SHA-256 mismatch for bundle '{}/{}': expected {}, got {actual_sha}",
                        entry.name, entry.variant, entry.wasm_sha256
                    ));
                }
                let ctor = verify_side_start(&wasm_bytes)?;
                let mem_info = parse_dylink_info(&wasm_bytes)?;
                let rel_elem_slots = Arc::new(parse_exported_elem_slots(&wasm_bytes, 0)?);
                let module = if let Some(m) =
                    module_cache_get(&module_cache, &module_cache_order, &actual_sha)
                {
                    m
                } else {
                    let m = Arc::new(
                        wasmtime::Module::new(&engine, &wasm_bytes)
                            .map_err(|e| format!("compile dylink module '{}': {e}", entry.name))?,
                    );
                    module_cache_insert(
                        &module_cache,
                        &module_cache_order,
                        actual_sha.clone(),
                        Arc::clone(&m),
                        MAX_DYLINK_MODULE_CACHE_ENTRIES,
                    );
                    m
                };
                let entry_cached = CachedDylinkSideModule {
                    sha256: actual_sha,
                    ctor,
                    mem_info,
                    rel_elem_slots,
                    module,
                };
                if let Some((len, mtime)) = stat_key {
                    lock_unpoisoned(&bundle_wasm_cache)
                        .insert(wasm_path, (len, mtime, entry_cached.clone()));
                }
                entry_cached
            }
        };

        // Verify and stage optional site-packages zip bytes BEFORE registering
        // guest extensions so a corrupt or missing site zip never fails after
        // side-module publication.
        let verified_site_zip: Option<Arc<Vec<u8>>> = if let Some(sz) = &entry.site_zip {
            let zip_path = catalog.resolve_path(&sz.path);
            let zstat = file_stat_key(&zip_path);
            let cached_zip = zstat.and_then(|(len, mtime)| {
                let guard = lock_unpoisoned(&site_zip_cache);
                guard.get(&zip_path).and_then(|(clen, cmtime, csha, zarc)| {
                    if *clen == len && *cmtime == mtime && csha == &sz.sha256 {
                        Some(Arc::clone(zarc))
                    } else {
                        None
                    }
                })
            });
            let zip_arc = match cached_zip {
                Some(a) => a,
                None => {
                    let zip_bytes = std::fs::read(&zip_path)
                        .map_err(|e| format!("read bundle site zip {}: {e}", zip_path.display()))?;
                    let zip_sha = sha256_hex(&zip_bytes);
                    if zip_sha != sz.sha256 {
                        return Err(format!(
                            "SHA-256 mismatch for bundle '{}' site zip: expected {}, got {zip_sha}",
                            entry.name, sz.sha256
                        ));
                    }
                    let arc = Arc::new(zip_bytes);
                    if let Some((len, mtime)) = zstat {
                        lock_unpoisoned(&site_zip_cache)
                            .insert(zip_path, (len, mtime, zip_sha, Arc::clone(&arc)));
                    }
                    arc
                }
            };
            Some(zip_arc)
        } else {
            None
        };

        let count = link_side_module_on_ctx(
            ctx,
            entry,
            &cached_mod.mem_info,
            &cached_mod.rel_elem_slots,
            &cached_mod.module,
            cached_mod.ctor,
        )
        .await?;
        ext_added += count;

        // Mount separate site-packages zip if present (zero-copy ROM overlay for immutable lib zips).
        if let (Some(sz), Some(zip_arc)) = (&entry.site_zip, verified_site_zip) {
            let pfs = Arc::clone(&ctx.data().patchfs);
            let ch = ctx.data().channel_id;
            let ro_cache = Arc::clone(&ctx.data().readonly_zip_cache);
            let mut mounted_as_rom = false;
            if let Ok(bp) = normalize_guest_byte_path(&sz.mount_path) {
                let key = encode_byte_path(&bp);
                if is_immutable_lib_zip(&key) {
                    ro_cache
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(key, Arc::clone(&zip_arc));
                    mounted_as_rom = true;
                }
            }
            if !mounted_as_rom {
                write_workspace_file_shared(&pfs, ch, &ro_cache, &sz.mount_path, &zip_arc)?;
            }
            let add_zip_fn = ctx
                .data()
                .syms
                .exported_funcs
                .get("parru_add_site_zip")
                .copied()
                .ok_or_else(|| "main module missing parru_add_site_zip export".to_owned())?;
            let add_zip_typed: TypedFunc<(u64, u64), i32> = add_zip_fn
                .typed(&mut *ctx)
                .map_err(|e| format!("type parru_add_site_zip: {e}"))?;
            let zptr = write_scratch_cabi(ctx, sz.mount_path.as_bytes()).await?;
            let len = sz.mount_path.len() as u64;
            let zrc = if let Some(plan) = &mut ctx.data_mut().staging {
                plan.work.push_back(Work::Zip(zptr, len));
                0
            } else {
                call_guest(ctx, &add_zip_typed, (zptr, len))
                    .await
                    .map_err(|e| format!("add site zip: {e:#}"))?
            };
            if zrc != 0 {
                return Err(format!(
                    "parru_add_site_zip('{}') failed with rc={zrc}",
                    sz.mount_path
                ));
            }
            ctx.data_mut()
                .syms
                .site_zips_mounted
                .push(sz.mount_path.clone());
            newly_zips.push(sz.mount_path.clone());
        }

        let syms = &mut ctx.data_mut().syms;
        syms.linked_set.insert(entry.name.clone());
        syms.linked_bundles.push(entry.name.clone());
        syms.linked_variant_by_name
            .insert(entry.name.clone(), entry.variant.clone());
        syms.extensions_registered += count;
        newly_linked.push(entry.name.clone());
    }

    if !newly_linked.is_empty() {
        ctx.data_mut()
            .syms
            .restore_links
            .push(RestoreLink::Bundle(format!("{norm_name}:{norm_variant}")));
    }
    let all_linked = ctx.data().syms.linked_bundles.clone();
    Ok(LinkedBundleReceipt {
        requested: norm_name,
        variant: norm_variant,
        newly_linked,
        all_linked,
        extensions_registered: ext_added,
        site_zips_mounted: newly_zips,
        isa_extensions: isa_set.into_iter().collect(),
    })
}

type Runtime = tokio::runtime::Runtime;
type DynJob = Box<dyn FnOnce(&mut Store<DynHostState>, &Runtime) + Send>;

enum DynOwner {
    Frozen(Mutex<Store<DynHostState>>),
    Component(DynWorker),
}

struct DynWorker {
    jobs: Option<std::sync::mpsc::SyncSender<DynJob>>,
    thread: Option<std::thread::JoinHandle<()>>,
    gate: Mutex<()>,
}

impl DynWorker {
    fn start(mut store: Store<DynHostState>) -> Result<Self, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<DynJob>(1);
        let (ready, status) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("parru-dyn-kernel".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let init = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())
                    .and_then(|rt| {
                        rt.block_on(instantiate_dynamic_component_async(&mut store))?;
                        Ok(rt)
                    });
                let rt = match init {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                let _ = ready.send(Ok(()));
                for job in rx {
                    job(&mut store, &rt);
                }
                lock_unpoisoned(&store.data().http_broker)
                    .cancel_all_streams("dynamic CPython session closed");
                store.data_mut().retire_grpc();
                drop(store);
                rt.shutdown_background();
            })
            .map_err(|e| e.to_string())?;
        status
            .recv()
            .map_err(|_| "dynamic CPython worker startup failed")??;
        Ok(Self {
            jobs: Some(tx),
            thread: Some(thread),
            gate: Mutex::new(()),
        })
    }

    fn call<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Store<DynHostState>, &Runtime) -> Result<R, String> + Send + 'static,
    ) -> Result<R, String> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.jobs
            .as_ref()
            .ok_or("dynamic worker closed")?
            .send(Box::new(move |store, rt| {
                let _ = tx.send(job(store, rt));
            }))
            .map_err(|_| "dynamic worker stopped")?;
        rx.recv()
            .map_err(|_| "dynamic worker failed during request")?
    }
}

impl Drop for DynWorker {
    fn drop(&mut self) {
        drop(self.jobs.take());
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != std::thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

fn is_admitted_cpython_core(store: &mut Store<DynHostState>, core: &Instance) -> bool {
    let module = core.module(&*store);
    let Some(ExternType::Memory(memory)) = module.get_export("memory") else {
        return false;
    };
    let Some(ExternType::Table(table)) = module.get_export("__indirect_function_table") else {
        return false;
    };
    if !memory.is_64()
        || !table.is_64()
        || !wasmtime::RefType::eq(table.element(), &wasmtime::RefType::FUNCREF)
    {
        return false;
    }
    for (name, mutability) in [
        ("__stack_pointer", Mutability::Var),
        ("__dso_handle", Mutability::Const),
    ] {
        let Some(ExternType::Global(g)) = module.get_export(name) else {
            return false;
        };
        if g.mutability() != mutability || !matches!(g.content(), ValType::I64) {
            return false;
        }
    }
    CORE_FUNCTIONS.iter().all(|&(name, signature)| {
        let Some(ExternType::Func(f)) = module.get_export(name) else {
            return false;
        };
        let code = |v| match v {
            ValType::I32 => 'i',
            ValType::I64 => 'l',
            _ => '?',
        };
        f.params()
            .map(code)
            .chain(['>'])
            .chain(f.results().map(code))
            .eq(signature.chars())
    })
}

async fn instantiate_dynamic_component_async(
    store: &mut Store<DynHostState>,
) -> Result<(), String> {
    let main = store.data().main.clone();
    let DynamicMainPre::Component { pre, .. } = main.as_ref() else {
        return Err("kernel Component required".into());
    };
    store
        .set_component_async_resource_limit(4096)
        .map_err(|e| e.to_string())?;
    let component = pre
        .instance_pre()
        .instantiate_async(&mut *store)
        .await
        .map_err(|e| format!("instantiate dynamic kernel: {e:#}"))?;
    let mut found = None;
    for idx in 0..component
        .core_instance_count(&*store)
        .map_err(|e| e.to_string())?
    {
        if let Some(core) = component
            .core_instance(&*store, idx)
            .map_err(|e| e.to_string())?
            && is_admitted_cpython_core(store, &core)
            && found.replace(core).is_some()
        {
            return Err("ambiguous live CPython cores".into());
        }
    }
    let core = found.ok_or("missing live CPython core")?;
    DynamicCpythonGuest::populate_main_symbols(store, &core)?;
    let mailbox = core
        .get_typed_func::<(), u64>(&mut *store, "__parru_cont_mailbox")
        .map_err(|e| e.to_string())?
        .call_async(&mut *store, ())
        .await
        .map_err(|e| format!("read mailbox address: {e:#}"))?;
    let mem = store.data().syms.main_memory.ok_or("missing main memory")?;
    if mailbox == 0
        || !mailbox.is_multiple_of(8)
        || mailbox
            .checked_add(8)
            .is_none_or(|n| n > mem.data_size(&*store) as u64)
    {
        return Err("invalid continuation mailbox head".into());
    }
    store.data_mut().syms.mailbox_head_addr = Some(mailbox);
    let world =
        KernelWorld::new(&mut *store, &component).map_err(|e| format!("bind kernel: {e:#}"))?;
    store.data_mut().world = Some(Arc::new(world));
    Ok(())
}

/// Thread-safe handle to a live lean CPython `3.15.3` Wasm64 core module with
/// on-demand `dylink.0` dynamic linking for `blas_lapack`, `numpy`, and `scipy`.
#[derive(Clone)]
pub struct DynamicCpythonGuest {
    patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    active_channel: Arc<RwLock<(ChannelId, String)>>,
    channel_name: String,
    engine: Engine,
    main: Arc<DynamicMainPre>,
    wit_callbacks: Arc<Mutex<WitCallbackRegistry>>,
    active_turn_seq: Arc<AtomicU64>,
    redactor: Arc<Redactor>,
    extra_redactor: crate::net_http::SharedExtraRedactor,
    fuel_enabled: bool,
    turn_fuel: Arc<AtomicU64>,
    total_fuel_consumed: Arc<AtomicU64>,
    cancel_requested: Arc<AtomicBool>,
    soft_interrupt_requested: Arc<AtomicBool>,
    supports_soft_interrupt: Arc<AtomicBool>,
    turn_timeout_ms: Arc<AtomicU64>,
    turn_deadline: Arc<Mutex<Option<Instant>>>,
    timed_out: Arc<AtomicBool>,
    max_output_bytes: Arc<AtomicUsize>,
    last_output_truncated: Arc<AtomicBool>,
    truncated_cell_count: Arc<AtomicU64>,
    memory_limiter: Arc<SessionMemoryLimiterState>,
    backing_capacity_bytes: Arc<AtomicUsize>,
    max_instances: usize,
    pub(crate) turns: Arc<TurnControl>,
    readonly_zip_cache: ReadonlyZipCache,
    fs_acl: Arc<RwLock<PatchFsPathAcl>>,
    fs_acl_generation: Arc<AtomicU64>,
    host_functions: Arc<RwLock<HostFunctionRegistry>>,
    config: Arc<RwLock<DylinkConfig>>,
    grpc_broker: Arc<Mutex<crate::net_grpc::HostGrpcBroker>>,
    http_broker: Arc<Mutex<crate::net_http::HostHttpBroker>>,
    store: Arc<DynOwner>,
    /// Declared last so `patchfs` and `store` drop before temp dir removal.
    ephemeral_guard: Arc<Mutex<Option<Arc<crate::warm_pool::StandbyDirGuard>>>>,
}

impl DynamicCpythonGuest {
    pub fn supports_wit_callbacks(&self) -> bool {
        matches!(&*self.main, DynamicMainPre::Component { .. })
    }
    pub fn is_frozen_v002_core(&self) -> bool {
        matches!(
            &*self.main,
            DynamicMainPre::FrozenCore {
                authenticated: true,
                ..
            }
        )
    }
    pub fn component_core_sha256(&self) -> Option<&str> {
        match &*self.main {
            DynamicMainPre::Component { core_sha256, .. } => Some(core_sha256),
            _ => None,
        }
    }
    pub fn continuation_instrumented(&self) -> bool {
        matches!(
            &*self.main,
            DynamicMainPre::Component {
                continuation_instrumented: true,
                ..
            }
        )
    }
    pub(crate) fn callback_registry(&self) -> Result<&Mutex<WitCallbackRegistry>, String> {
        if !self.supports_wit_callbacks() {
            return Err("denied: WIT callbacks require a kernel Component".into());
        }
        Ok(&self.wit_callbacks)
    }

    pub fn set_wit_callback_handler(
        &self,
        names: Vec<String>,
        handler: Option<WitCallbackHandler>,
    ) -> Result<(), String> {
        WitCallbackRegistry::set_wit_callback_handler(self.callback_registry()?, names, handler)
    }

    pub fn set_wit_stream_callback_handler(
        &self,
        names: Vec<String>,
        handler: Option<WitStreamCallbackHandler>,
    ) -> Result<(), String> {
        WitCallbackRegistry::set_wit_stream_callback_handler(
            self.callback_registry()?,
            names,
            handler,
        )
    }

    pub fn register_host_resource(
        &self,
        name: String,
        methods: Vec<String>,
        handler: WitCallbackHandler,
    ) -> Result<(), String> {
        WitCallbackRegistry::register_host_resource(
            self.callback_registry()?,
            name,
            methods,
            handler,
        )
    }

    pub fn unregister_host_resource(&self, name: &str) -> Result<bool, String> {
        WitCallbackRegistry::unregister_host_resource(self.callback_registry()?, name)
    }

    #[cfg(test)]
    fn frozen_store(&self) -> std::sync::MutexGuard<'_, Store<DynHostState>> {
        let DynOwner::Frozen(store) = &*self.store else {
            panic!("expected core fixture")
        };
        lock_unpoisoned(store)
    }

    fn with_store<R: Send + 'static>(
        &self,
        run: impl FnOnce(&Self, &mut Store<DynHostState>, Option<&Runtime>) -> Result<R, String>
        + Send
        + 'static,
    ) -> Result<R, String> {
        match &*self.store {
            DynOwner::Frozen(store) => run(self, &mut lock_unpoisoned(store), None),
            DynOwner::Component(worker) => {
                if worker
                    .thread
                    .as_ref()
                    .is_some_and(|t| t.thread().id() == std::thread::current().id())
                    || lock_unpoisoned(&self.wit_callbacks).in_flight != 0
                {
                    return Err("busy: cannot re-enter the originating CPython session".into());
                }
                let _gate = lock_unpoisoned(&worker.gate);
                let guest = self.clone();
                worker.call(move |store, rt| {
                    guest.turns.ensure_usable()?;
                    let result = run(&guest, store, Some(rt));
                    if store.data().retire && guest.turns.ensure_usable().is_ok() {
                        guest.recover_store(store, Some(rt))?;
                    }
                    result
                })
            }
        }
    }

    fn kernel_call<R>(
        rt: &Runtime,
        store: &mut Store<DynHostState>,
        call: impl AsyncFnOnce(
            &wasmtime::component::Accessor<DynHostState>,
        ) -> W<Result<R, session::SessionError>>,
    ) -> W<Result<R, session::SessionError>> {
        let host = &store.data().host;
        let cancel = host.cancel_requested_arc();
        let deadline = host.turn_deadline_arc();
        let timeout = host.timed_out_arc();
        let result=rt.block_on(async {
            tokio::select! {
                result=store.run_concurrent(call)=>result?,
                ()=async {
                    while !cancel.load(Ordering::Acquire) && !is_turn_deadline_expired(&deadline,&timeout) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }=>Err(wasmtime::Error::msg("dynamic CPython interrupted"))
            }
        });
        if result.is_err() {
            store.data_mut().retire = true;
        }
        result
    }

    fn initialize_kernel(store: &mut Store<DynHostState>, rt: &Runtime) -> W<()> {
        if !store.data().syms.py_warmed {
            let world = store.data().world.clone().expect("kernel worker");
            Self::kernel_call(rt, store, async |a| {
                world.parru_repl_session().call_init_session(a).await
            })?
            .map_err(|e| wasmtime::Error::msg(e.message))?;
            store.data_mut().syms.py_warmed = true;
        }
        Ok(())
    }

    pub fn complete(&self, code: String, cursor: u32) -> Result<session::CompletionResult, String> {
        self.with_store(move |_, store, rt| {
            let rt = rt.ok_or("completion requires a kernel Component")?;
            maybe_set_fuel(store, DEFAULT_CPYTHON_TURN_FUEL)?;
            Self::initialize_kernel(store, rt).map_err(|e| e.to_string())?;
            let world = store.data().world.clone().expect("kernel worker");
            Self::kernel_call(rt, store, async |a| {
                world
                    .parru_repl_session()
                    .call_complete(a, code, cursor)
                    .await
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.message)
        })
    }

    pub fn inspect(
        &self,
        name: String,
        detail: session::InspectDetail,
    ) -> Result<session::InspectResult, String> {
        self.with_store(move |_, store, rt| {
            let rt = rt.ok_or("inspection requires a kernel Component")?;
            maybe_set_fuel(store, DEFAULT_CPYTHON_TURN_FUEL)?;
            Self::initialize_kernel(store, rt).map_err(|e| e.to_string())?;
            let world = store.data().world.clone().expect("kernel worker");
            Self::kernel_call(rt, store, async |a| {
                world
                    .parru_repl_session()
                    .call_inspect(a, name, detail)
                    .await
            })
            .map_err(|e| e.to_string())?
            .map_err(|e| e.message)
        })
    }

    fn current_channel_id(&self) -> ChannelId {
        self.active_channel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    fn current_channel_pair(&self) -> (ChannelId, String) {
        self.active_channel
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn instantiate(
        engine: &Engine,
        main_module: &wasmtime::Module,
        main_elem_slots: HashMap<String, u64>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        policy: EngineIsaPolicy,
        module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
    ) -> Result<Self, String> {
        Self::instantiate_with_limits(
            engine,
            main_module,
            main_elem_slots,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            policy,
            module_cache,
            GuestSessionLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_with_limits(
        engine: &Engine,
        main_module: &wasmtime::Module,
        main_elem_slots: HashMap<String, u64>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        policy: EngineIsaPolicy,
        module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
        limits: GuestSessionLimits,
    ) -> Result<Self, String> {
        let linker = build_l4_linker(engine)?;
        let pre = linker
            .instantiate_pre(main_module)
            .map_err(|e| format!("pre-link parru-cpython-dyn.wasm: {e:#}"))?;
        Self::instantiate_from_pre_with_limits(
            engine,
            &pre,
            main_elem_slots,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            policy,
            module_cache,
            Arc::new(Mutex::new(VecDeque::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            limits,
        )
    }

    /// Instantiate a dynamic `dylink.0` CPython guest directly over an external shared
    /// [`PatchFsEngine`] and channel name (`LIVE-04`: collapses host/kernel/guest split-brain).
    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_with_shared_patchfs(
        engine: &Engine,
        main_module: &wasmtime::Module,
        main_elem_slots: HashMap<String, u64>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_name: &str,
        redactor: Arc<Redactor>,
        policy: EngineIsaPolicy,
        module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
        limits: GuestSessionLimits,
    ) -> Result<Self, String> {
        let channel_id = resolve_or_create_channel(&patchfs, channel_name)?;
        Self::instantiate_with_limits(
            engine,
            main_module,
            main_elem_slots,
            patchfs,
            channel_id,
            channel_name.to_owned(),
            redactor,
            policy,
            module_cache,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_store(
        engine: &Engine,
        main: &Arc<DynamicMainPre>,
        wit_callbacks: Arc<Mutex<WitCallbackRegistry>>,
        active_turn_seq: Arc<AtomicU64>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: &str,
        redactor: Arc<Redactor>,
        extra_redactor: crate::net_http::SharedExtraRedactor,
        turn_fuel: Arc<AtomicU64>,
        cancel_requested: Arc<AtomicBool>,
        soft_interrupt_requested: Arc<AtomicBool>,
        turn_deadline: Arc<Mutex<Option<Instant>>>,
        timed_out: Arc<AtomicBool>,
        max_output_bytes: Arc<AtomicUsize>,
        last_output_truncated: Arc<AtomicBool>,
        memory_limiter: Arc<SessionMemoryLimiterState>,
        max_instances: usize,
        readonly_zip_cache: ReadonlyZipCache,
        fs_acl: Arc<RwLock<PatchFsPathAcl>>,
        fs_acl_generation: Arc<AtomicU64>,
        host_functions: Arc<RwLock<HostFunctionRegistry>>,
        config: Arc<RwLock<DylinkConfig>>,
        grpc_broker: Arc<Mutex<crate::net_grpc::HostGrpcBroker>>,
        http_broker: Arc<Mutex<crate::net_http::HostHttpBroker>>,
    ) -> Result<Store<DynHostState>, String> {
        let mut host = CpythonHostState::new(
            Arc::clone(&patchfs),
            channel_id,
            channel_name.to_owned(),
            Arc::clone(&redactor),
        );
        host.set_runtime_controls(
            Arc::clone(&turn_fuel),
            Arc::clone(&cancel_requested),
            Arc::clone(&readonly_zip_cache),
        );
        host.set_isolation_controls(
            Arc::clone(&turn_deadline),
            Arc::clone(&timed_out),
            max_output_bytes,
            last_output_truncated,
            memory_limiter,
            max_instances,
        );
        host.set_capability_controls(fs_acl, fs_acl_generation, host_functions);
        host.set_extra_redactor(Arc::clone(&extra_redactor));
        host.wit_callbacks = wit_callbacks;
        host.soft_interrupt_requested = soft_interrupt_requested.clone();
        host.active_turn_seq = active_turn_seq;
        host.attach_http_broker(http_broker.clone());
        let main_elem_slots = match main.as_ref() {
            DynamicMainPre::FrozenCore { elem_slots, .. }
            | DynamicMainPre::Component { elem_slots, .. } => elem_slots,
        };
        let state = DynHostState {
            host,
            engine: engine.clone(),
            main: main.clone(),
            world: None,
            retire: false,
            last_value: 0,
            staging: None,
            host_staged_plan: None,
            host_published: false,
            open_grpc_handles: HashSet::new(),
            pending: Vec::new(),
            scratch_slot: None,
            thunks: HashMap::new(),
            closure_slots: HashSet::new(),
            config,
            syms: DynSymbolTable::new((**main_elem_slots).clone()),
            readonly_zip_cache,
            patchfs,
            channel_id,
            channel_name: channel_name.to_owned(),
            base_redactor: redactor,
            extra_redactor,
            soft_interrupt_requested,
            grpc_broker,
            http_broker,
            legacy_ext_reg_dirty: false,
        };
        let mut store = Store::new(engine, state);
        store.limiter(|s| s.host.resource_limiter_mut());
        // Keep trusted module instantiation immune to duplicate cancel_active() bursts
        // during Store rebuild; arm the per-session interrupt callback immediately after.
        store.epoch_deadline_callback(|_| Ok(wasmtime::UpdateDeadline::Continue(1)));
        store.set_epoch_deadline(1);
        maybe_set_fuel(&mut store, DEFAULT_CPYTHON_TURN_FUEL)?;
        if let DynamicMainPre::FrozenCore { pre, .. } = main.as_ref() {
            let instance = pre
                .instantiate(&mut store)
                .map_err(|e| format!("instantiate dynamic core: {e:#}"))?;
            Self::populate_main_symbols(&mut store, &instance)?;
        }
        install_epoch_deadline_callback(&mut store, cancel_requested, turn_deadline, timed_out);
        store.set_epoch_deadline(1);
        maybe_set_fuel(&mut store, turn_fuel.load(Ordering::SeqCst))?;

        Ok(store)
    }
    fn populate_main_symbols(
        store: &mut Store<DynHostState>,
        instance: &Instance,
    ) -> Result<(), String> {
        let mem = instance
            .get_memory(&mut *store, "memory")
            .ok_or_else(|| "parru-cpython-dyn.wasm missing exported memory".to_owned())?;
        let table = instance
            .get_table(&mut *store, "__indirect_function_table")
            .ok_or_else(|| {
                "parru-cpython-dyn.wasm missing exported __indirect_function_table".to_owned()
            })?;
        let sp = instance
            .get_global(&mut *store, "__stack_pointer")
            .ok_or_else(|| "parru-cpython-dyn.wasm missing exported __stack_pointer".to_owned())?;

        let mut funcs = HashMap::new();
        let mut globals = HashMap::new();
        for exp in instance.exports(&mut *store) {
            let ename = exp.name().to_owned();
            match exp.into_extern() {
                Extern::Func(f) => {
                    funcs.insert(ename, f);
                }
                Extern::Global(g) => {
                    globals.insert(ename, g);
                }
                _ => {}
            }
        }
        let eval_native_fn = if matches!(&*store.data().main, DynamicMainPre::Component { .. }) {
            None
        } else {
            funcs
                .get("parru:repl/session@0.2.0#eval-native")
                .and_then(|f| f.typed::<(u64, u64, u64), u64>(&mut *store).ok())
        };
        let cabi_realloc_fn = funcs
            .get("cabi_realloc")
            .and_then(|f| f.typed::<(u64, u64, u64, u64), u64>(&mut *store).ok());
        let py_err_set_interrupt_fn = funcs
            .get("PyErr_SetInterrupt")
            .and_then(|f| f.typed::<(), ()>(&mut *store).ok());
        let mut data_addrs = HashMap::new();
        for (ename, g) in &globals {
            if g.ty(&*store).mutability() == Mutability::Const {
                let abs = match g.get(&mut *store) {
                    Val::I64(v) => Some(v as u64),
                    Val::I32(v) => Some(u64::from(v as u32)),
                    _ => None,
                };
                if let Some(addr) = abs {
                    data_addrs.insert(ename.clone(), addr);
                }
            }
        }
        let has_python_runtime = funcs.contains_key("Py_InitializeFromConfig");
        let syms = &mut store.data_mut().syms;
        syms.main_memory = Some(mem);
        syms.main_table = Some(table);
        syms.main_stack_pointer = Some(sp);
        syms.exported_funcs = funcs;
        syms.exported_globals = globals;
        syms.exported_data_addrs = data_addrs;
        syms.eval_native_fn = eval_native_fn;
        syms.cabi_realloc_fn = cabi_realloc_fn;
        syms.py_err_set_interrupt_fn = py_err_set_interrupt_fn;
        syms.has_python_runtime = has_python_runtime;
        syms.py_warmed = false;

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_from_pre(
        engine: &Engine,
        pre: &InstancePre<DynHostState>,
        main_elem_slots: HashMap<String, u64>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        policy: EngineIsaPolicy,
        module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
        bundle_wasm_cache: BundleWasmCache,
        site_zip_cache: SiteZipCache,
    ) -> Result<Self, String> {
        Self::instantiate_from_pre_with_limits(
            engine,
            pre,
            main_elem_slots,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            policy,
            module_cache,
            Arc::new(Mutex::new(VecDeque::new())),
            bundle_wasm_cache,
            site_zip_cache,
            GuestSessionLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_from_pre_with_limits(
        engine: &Engine,
        pre: &InstancePre<DynHostState>,
        main_elem_slots: HashMap<String, u64>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        policy: EngineIsaPolicy,
        module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
        module_cache_order: Arc<Mutex<VecDeque<String>>>,
        bundle_wasm_cache: BundleWasmCache,
        site_zip_cache: SiteZipCache,
        limits: GuestSessionLimits,
    ) -> Result<Self, String> {
        let main = Arc::new(DynamicMainPre::FrozenCore {
            pre: Arc::new(pre.clone()),
            elem_slots: Arc::new(main_elem_slots),
            authenticated: false,
        });
        Self::instantiate_main(
            engine,
            main,
            patchfs,
            channel_id,
            channel_name,
            redactor,
            policy,
            module_cache,
            module_cache_order,
            bundle_wasm_cache,
            site_zip_cache,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn instantiate_main(
        engine: &Engine,
        main: Arc<DynamicMainPre>,
        patchfs: Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
        redactor: Arc<Redactor>,
        policy: EngineIsaPolicy,
        module_cache: Arc<Mutex<BTreeMap<String, Arc<wasmtime::Module>>>>,
        module_cache_order: Arc<Mutex<VecDeque<String>>>,
        bundle_wasm_cache: BundleWasmCache,
        site_zip_cache: SiteZipCache,
        limits: GuestSessionLimits,
    ) -> Result<Self, String> {
        let ch_name = channel_name.into();
        let fuel_enabled = engine_has_fuel(engine);
        let turn_fuel = Arc::new(AtomicU64::new(DEFAULT_CPYTHON_TURN_FUEL));
        let cancel_requested = Arc::new(AtomicBool::new(false));
        let soft_interrupt_requested = Arc::new(AtomicBool::new(false));
        let turn_timeout_ms = Arc::new(AtomicU64::new(limits.normalized_timeout_ms()));
        let turn_deadline = Arc::new(Mutex::new(None));
        let timed_out = Arc::new(AtomicBool::new(false));
        let max_output_bytes = Arc::new(AtomicUsize::new(limits.max_output_bytes));
        let last_output_truncated = Arc::new(AtomicBool::new(false));
        let truncated_cell_count = Arc::new(AtomicU64::new(0));
        let memory_limiter = Arc::new(SessionMemoryLimiterState::from_limits(&limits)?);
        let backing_capacity_bytes = Arc::new(AtomicUsize::new(
            parru_vm_alloc::MemoryBackingConfig::default().capacity_bytes,
        ));
        let readonly_zip_cache: ReadonlyZipCache = Arc::new(RwLock::new(HashMap::new()));
        let fs_acl = Arc::new(RwLock::new(default_guest_fs_acl()));
        let fs_acl_generation = Arc::new(AtomicU64::new(0));
        let host_functions = Arc::new(RwLock::new(HostFunctionRegistry::default()));
        let extra_redactor: crate::net_http::SharedExtraRedactor = Arc::new(RwLock::new(None));
        let active_channel = Arc::new(RwLock::new((channel_id, ch_name.clone())));
        let config = Arc::new(RwLock::new(DylinkConfig {
            catalog: DylinkBundleCatalog::empty(),
            policy,
            allowed_bundles: None,
            auto_link: false,
            allow_unsigned_guest_dlopen: limits.allow_unsigned_guest_dlopen,
            module_cache,
            module_cache_order,
            bundle_wasm_cache,
            site_zip_cache,
        }));
        let grpc_broker = Arc::new(Mutex::new(
            crate::net_grpc::HostGrpcBroker::new(
                crate::net_grpc::NetworkGrpcPolicy::disabled(),
                Arc::clone(&redactor),
            )
            .map_err(|e| format!("init grpc broker: {}", e.message))?,
        ));
        let http_broker = Arc::new(Mutex::new(
            crate::net_http::HostHttpBroker::new(
                crate::net_tls::NetworkTlsPolicy::disabled(),
                Arc::clone(&redactor),
                Arc::clone(&extra_redactor),
            )
            .map_err(|e| format!("init http broker: {}", e.message))?,
        ));
        let wit_callbacks = Arc::new(Mutex::new(WitCallbackRegistry::new(limits.callback_limits)));
        let active_turn_seq = Arc::new(AtomicU64::new(0));
        let store = Self::build_store(
            engine,
            &main,
            Arc::clone(&wit_callbacks),
            active_turn_seq.clone(),
            Arc::clone(&patchfs),
            channel_id,
            &ch_name,
            Arc::clone(&redactor),
            Arc::clone(&extra_redactor),
            Arc::clone(&turn_fuel),
            Arc::clone(&cancel_requested),
            Arc::clone(&soft_interrupt_requested),
            Arc::clone(&turn_deadline),
            Arc::clone(&timed_out),
            Arc::clone(&max_output_bytes),
            Arc::clone(&last_output_truncated),
            Arc::clone(&memory_limiter),
            limits.max_instances,
            Arc::clone(&readonly_zip_cache),
            Arc::clone(&fs_acl),
            Arc::clone(&fs_acl_generation),
            Arc::clone(&host_functions),
            Arc::clone(&config),
            Arc::clone(&grpc_broker),
            Arc::clone(&http_broker),
        )?;
        let has_soft_intr = matches!(main.as_ref(), DynamicMainPre::Component { .. })
            || store.data().syms.py_err_set_interrupt_fn.is_some();
        let store = if matches!(main.as_ref(), DynamicMainPre::Component { .. }) {
            DynOwner::Component(DynWorker::start(store)?)
        } else {
            DynOwner::Frozen(Mutex::new(store))
        };

        Ok(Self {
            patchfs,
            active_channel,
            channel_name: ch_name,
            engine: engine.clone(),
            main,
            wit_callbacks,
            active_turn_seq,
            redactor,
            extra_redactor,
            fuel_enabled,
            turn_fuel,
            total_fuel_consumed: Arc::new(AtomicU64::new(0)),
            cancel_requested,
            soft_interrupt_requested,
            supports_soft_interrupt: Arc::new(AtomicBool::new(has_soft_intr)),
            turn_timeout_ms,
            turn_deadline,
            timed_out,
            max_output_bytes,
            last_output_truncated,
            truncated_cell_count,
            memory_limiter,
            backing_capacity_bytes,
            max_instances: limits.max_instances,
            turns: Arc::default(),
            readonly_zip_cache,
            fs_acl,
            fs_acl_generation,
            host_functions,
            config,
            grpc_broker,
            http_broker,
            store: Arc::new(store),
            ephemeral_guard: Arc::new(Mutex::new(None)),
        })
    }

    pub fn backing_capacity_bytes(&self) -> usize {
        self.backing_capacity_bytes.load(Ordering::SeqCst)
    }

    pub(crate) fn set_backing_capacity_bytes(&self, capacity_bytes: usize) {
        self.backing_capacity_bytes
            .store(capacity_bytes, Ordering::SeqCst);
    }

    pub fn fs_acl(&self) -> PatchFsPathAcl {
        self.fs_acl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn set_fs_acl(&self, acl: PatchFsPathAcl) {
        *self
            .fs_acl
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = acl;
        self.fs_acl_generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn create_snapshot(
        &self,
        channel: Option<&str>,
        label: Option<String>,
    ) -> Result<SnapshotInfo, String> {
        let channel = channel.map(str::to_owned);
        self.with_store(move |guest, store, _| {
            store.data_mut().host.sync_workspace()?;
            let name = channel.unwrap_or_else(|| guest.current_channel_pair().1);
            create_snapshot_shared(&guest.patchfs, &name, label)
        })
    }

    pub fn list_snapshots(&self, channel: Option<&str>) -> Result<Vec<SnapshotInfo>, String> {
        list_snapshots_shared(&self.patchfs, channel)
    }

    pub fn restore_snapshot(
        &self,
        channel: Option<&str>,
        snapshot_uuid: &str,
        include_inputs: bool,
    ) -> Result<RestoreSnapshotReport, String> {
        let snapshot_uuid = snapshot_uuid.to_owned();
        let channel = channel.map(str::to_owned);
        self.with_store(move |guest, store, _| {
            store.data_mut().host.sync_workspace()?;
            store.data_mut().host.clear_dir_cache();
            let ch_name = channel.unwrap_or_else(|| guest.current_channel_pair().1);
            let acl = guest.fs_acl();
            let mut pfs = lock_unpoisoned(&guest.patchfs);
            let report = restore_snapshot_uuid_on_engine(
                &mut pfs,
                &ch_name,
                &snapshot_uuid,
                Some(&acl),
                include_inputs,
            )
            .map_err(|e| format!("restore_snapshot({snapshot_uuid}): {e}"))?;
            store.data_mut().host.clear_dir_cache();
            Ok(report)
        })
    }

    pub fn restore_snapshot_by_id(
        &self,
        channel: Option<&str>,
        snapshot_id: u64,
        include_inputs: bool,
    ) -> Result<RestoreSnapshotReport, String> {
        let channel = channel.map(str::to_owned);
        self.with_store(move |guest, store, _| {
            store.data_mut().host.sync_workspace()?;
            store.data_mut().host.clear_dir_cache();
            let ch_name = channel.unwrap_or_else(|| guest.current_channel_pair().1);
            let acl = guest.fs_acl();
            let mut pfs = lock_unpoisoned(&guest.patchfs);
            let report = restore_snapshot_by_id_on_engine(
                &mut pfs,
                &ch_name,
                snapshot_id,
                Some(&acl),
                include_inputs,
            )
            .map_err(|e| format!("restore_snapshot_by_id({snapshot_id}): {e}"))?;
            store.data_mut().host.clear_dir_cache();
            Ok(report)
        })
    }

    pub fn unapply_change(
        &self,
        channel: Option<&str>,
        change_id: ChangeId,
    ) -> Result<UnapplyOutcome, String> {
        let channel = channel.map(str::to_owned);
        self.with_store(move |guest, store, _| {
            store.data_mut().host.sync_workspace()?;
            store.data_mut().host.clear_dir_cache();
            let ch_name = channel.unwrap_or_else(|| guest.current_channel_pair().1);
            let acl = guest.fs_acl();
            let mut pfs = lock_unpoisoned(&guest.patchfs);
            let outcome = pfs
                .unapply_change_on_channel_with_acl(&ch_name, change_id, &acl)
                .map_err(|e| format!("unapply_change({}): {e}", change_id.to_hex()))?;
            store.data_mut().host.clear_dir_cache();
            Ok(outcome)
        })
    }

    pub fn unapply_change_hex(
        &self,
        channel: Option<&str>,
        change_id_hex: &str,
    ) -> Result<UnapplyOutcome, String> {
        let cid = ChangeId::from_hex(change_id_hex)
            .map_err(|e| format!("invalid change_id {change_id_hex:?}: {e}"))?;
        self.unapply_change(channel, cid)
    }

    pub fn set_ephemeral_guard(&self, guard: crate::warm_pool::StandbyDirGuard) {
        *lock_unpoisoned(&self.ephemeral_guard) = Some(Arc::new(guard));
    }

    /// Return the underlying shared `PatchFsEngine` `Arc` (`LIVE-04`).
    pub fn patchfs(&self) -> Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>> {
        Arc::clone(&self.patchfs)
    }

    /// Atomically rebind this live guest to another channel on the shared PatchFS engine.
    pub fn rebind_channel(
        &self,
        channel_id: ChannelId,
        channel_name: impl Into<String>,
    ) -> Result<(), String> {
        let name = channel_name.into();
        {
            let pfs = lock_unpoisoned(&self.patchfs);
            pfs.get_channel(channel_id)
                .map_err(|e| format!("rebind channel '{name}': {e}"))?;
        }

        self.with_store(move |guest, store, _| {
            store.data_mut().host.set_channel_id(channel_id)?;
            store.data_mut().channel_id = channel_id;
            store.data_mut().channel_name = name.clone();
            *guest
                .active_channel
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (channel_id, name);
            Ok(())
        })
    }

    /// Look up an existing channel by name or token on the shared PatchFS engine and rebind.
    pub fn rebind_channel_by_name(&self, channel_name: &str) -> Result<ChannelId, String> {
        let target = {
            let pfs = lock_unpoisoned(&self.patchfs);
            pfs.list_channels()
                .map_err(|e| format!("list channels: {e}"))?
                .into_iter()
                .find(|c| c.name == channel_name || c.token == channel_name)
                .ok_or_else(|| format!("unknown patchfs channel '{channel_name}'"))?
        };
        self.rebind_channel(target.id, target.name)?;
        Ok(target.id)
    }

    pub fn channel(&self) -> &str {
        &self.channel_name
    }

    pub fn active_channel_name(&self) -> String {
        self.current_channel_pair().1
    }

    pub fn channel_id(&self) -> ChannelId {
        self.current_channel_id()
    }

    pub fn fuel_enabled(&self) -> bool {
        self.fuel_enabled
    }

    pub fn turn_fuel(&self) -> u64 {
        self.turn_fuel.load(Ordering::SeqCst)
    }

    /// Set the per-turn Wasm instruction fuel budget.
    ///
    /// Fails loudly with `Err(...)` on epoch-only engines (`consume_fuel(false)`).
    pub fn set_turn_fuel(&self, fuel: u64) -> Result<(), String> {
        if !self.fuel_enabled {
            return Err(
                "set_turn_fuel requires a fuel-enabled Engine/WarmEnginePool \
                 (use WarmEnginePool::new_with_fuel or engine_config_with_fuel); \
                 current engine is epoch-only"
                    .to_owned(),
            );
        }
        self.turn_fuel.store(fuel.max(1), Ordering::SeqCst);
        Ok(())
    }

    pub fn memory_limit_bytes(&self) -> usize {
        self.memory_limiter.memory_limit_bytes()
    }

    pub fn set_memory_limit_bytes(&self, limit_bytes: usize) -> Result<(), String> {
        self.memory_limiter.set_memory_limit_bytes(limit_bytes)
    }

    pub fn turn_timeout_ms(&self) -> Option<u64> {
        let ms = self.turn_timeout_ms.load(Ordering::SeqCst);
        if ms == 0 { None } else { Some(ms) }
    }

    pub fn set_turn_timeout_ms(&self, timeout_ms: Option<u64>) {
        self.turn_timeout_ms
            .store(timeout_ms.unwrap_or(0), Ordering::SeqCst);
    }

    pub fn max_output_bytes(&self) -> usize {
        self.max_output_bytes.load(Ordering::SeqCst)
    }

    pub fn set_max_output_bytes(&self, max_bytes: usize) {
        self.max_output_bytes.store(max_bytes, Ordering::SeqCst);
    }

    pub fn allow_unsigned_guest_dlopen(&self) -> bool {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allow_unsigned_guest_dlopen
    }

    pub fn set_allow_unsigned_guest_dlopen(&self, allow: bool) {
        self.config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .allow_unsigned_guest_dlopen = allow;
    }

    pub fn configure_dylink_bundles(
        &self,
        catalog: DylinkBundleCatalog,
        allowed_bundles: Option<BTreeSet<String>>,
        auto_link: bool,
    ) {
        let mut cfg = self
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cfg.catalog = catalog;
        cfg.allowed_bundles = allowed_bundles;
        cfg.auto_link = auto_link;
    }

    pub fn update_allowed_bundles(
        &self,
        allowed_bundles: Option<BTreeSet<String>>,
        auto_link: Option<bool>,
    ) {
        let mut cfg = self
            .config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cfg.allowed_bundles = allowed_bundles;
        if let Some(auto) = auto_link {
            cfg.auto_link = auto;
        }
    }

    pub fn set_grpc_policy(
        &self,
        policy: crate::net_grpc::NetworkGrpcPolicy,
    ) -> Result<(), String> {
        let mut broker = lock_unpoisoned(&self.grpc_broker);
        broker.set_policy(policy).map_err(|e| e.message)
    }

    pub fn register_grpc_secret(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut broker = lock_unpoisoned(&self.grpc_broker);
        broker.register_secret(key, value);
    }

    pub fn register_grpc_loopback_handler(
        &self,
        authority: impl Into<String>,
        handler: crate::net_grpc::LoopbackGrpcHandler,
    ) {
        let mut broker = lock_unpoisoned(&self.grpc_broker);
        broker.register_loopback_handler(authority, handler);
    }

    pub fn grpc_policy_json(&self) -> String {
        let broker = lock_unpoisoned(&self.grpc_broker);
        broker.policy_json()
    }

    pub fn set_tls_policy(&self, policy: crate::net_tls::NetworkTlsPolicy) -> Result<(), String> {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.set_policy(policy).map_err(|e| e.message)
    }

    pub fn tls_policy_json(&self) -> String {
        let broker = lock_unpoisoned(&self.http_broker);
        broker.policy_json()
    }

    pub fn set_http_rules(&self, rules: Vec<crate::net_http::HttpRule>) -> Result<(), String> {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.set_rules(rules).map_err(|e| e.message)
    }

    pub fn enable_http_rules(&self, rules: Vec<crate::net_http::HttpRule>) -> Result<(), String> {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.enable_rules(rules).map_err(|e| e.message)
    }

    pub fn http_rules(&self) -> Vec<crate::net_http::HttpRule> {
        let broker = lock_unpoisoned(&self.http_broker);
        broker.rules().to_vec()
    }

    pub fn clear_http_rules(&self) {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.clear_rules();
    }

    pub fn register_http_credential_provider(
        &self,
        provider: Arc<dyn crate::net_http::HttpCredentialProvider>,
    ) -> Result<(), String> {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker
            .register_credential_provider(provider)
            .map_err(|e| e.message)
    }

    pub fn clear_http_credential_providers(&self) {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.clear_credential_providers();
    }

    pub fn set_http_approval_callback(&self, cb: crate::net_http::HttpApprovalCallback) {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.set_approval_callback(cb);
    }

    pub fn clear_http_approval_callback(&self) {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.clear_approval_callback();
    }

    pub fn http_audit_log(&self) -> Vec<crate::net_http::HttpEgressAuditEntry> {
        let broker = lock_unpoisoned(&self.http_broker);
        broker.audit_log().to_vec()
    }

    pub fn http_audit_log_json(&self) -> String {
        let broker = lock_unpoisoned(&self.http_broker);
        broker.audit_log_json()
    }

    pub fn clear_http_audit_log(&self) {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.clear_audit_log();
    }

    pub fn apply_env_toml(&self, env_toml: &crate::uv_env::ParruEnvToml) -> Result<(), String> {
        let mut broker = lock_unpoisoned(&self.http_broker);
        apply_env_toml_to_http_broker(&mut broker, env_toml)
    }

    pub fn set_host_function_handler(&self, handler: HostFunctionHandler) {
        self.host_functions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_handler(handler);
    }

    pub fn set_host_function_handler_with_names(
        &self,
        handler: HostFunctionHandler,
        allowed_names: impl IntoIterator<Item = String>,
    ) -> Result<(), String> {
        self.host_functions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .set_handler_with_names(handler, allowed_names)
    }

    pub fn clear_host_function_handler(&self) {
        self.host_functions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub fn host_function_names(&self) -> Vec<String> {
        self.host_functions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .function_names()
    }

    pub fn describe_permissions(&self) -> SessionPermissionsSummary {
        let (durability_mode, max_workspace_bytes) = {
            let pfs = lock_unpoisoned(&self.patchfs);
            (
                pfs.durability_mode().as_str().to_owned(),
                pfs.max_workspace_bytes(),
            )
        };
        let filesystem = self
            .fs_acl
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .describe_rules();
        let http = {
            let broker = lock_unpoisoned(&self.http_broker);
            broker.describe_permissions()
        };
        let (host_functions, host_function_handler_registered) = {
            let reg = self
                .host_functions
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (reg.function_names(), reg.is_registered())
        };
        SessionPermissionsSummary {
            channel: self.current_channel_pair().1,
            durability_mode,
            filesystem,
            http,
            limits: SessionPermissionsLimits {
                memory_limit_bytes: self.memory_limiter.memory_limit_bytes(),
                backing_capacity_bytes: self.backing_capacity_bytes.load(Ordering::SeqCst),
                turn_timeout_ms: self.turn_timeout_ms(),
                fuel_enabled: self.fuel_enabled,
                turn_fuel: self.turn_fuel.load(Ordering::SeqCst),
                max_output_bytes: self.max_output_bytes.load(Ordering::SeqCst),
                max_workspace_bytes,
                allow_unsigned_guest_dlopen: self.allow_unsigned_guest_dlopen(),
            },
            host_functions,
            host_function_handler_registered,
        }
    }

    pub fn describe_permissions_json(&self) -> String {
        self.describe_permissions().to_json_string()
    }

    pub fn configure_codex_auth(
        &self,
        config: crate::net_http::CodexAuthConfig,
    ) -> Result<crate::net_http::CodexAuthMountInfo, String> {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.configure_codex_auth(config).map_err(|e| e.message)
    }

    pub fn disable_codex_auth(&self) {
        let mut broker = lock_unpoisoned(&self.http_broker);
        broker.disable_codex_auth();
    }

    fn abort_host_staged_plan(
        store: &mut Store<DynHostState>,
        rt: &Runtime,
        before: DynSymbolTable,
        table_start: u64,
        plan: Plan,
    ) {
        let retired = store.data().retire;
        store.data_mut().syms = before;
        if let Some(table) = store.data().syms.main_table {
            for slot in table_start..table.size(&*store) {
                let _ = table.set(&mut *store, slot, Ref::Func(None));
            }
        }
        if !retired {
            let mut ctx = store.as_context_mut();
            for ptr in plan.allocations {
                drive(Some(rt), free_dylink_region(&mut ctx, ptr));
            }
            for ptr in plan.scratch {
                drive(Some(rt), free_dylink_region(&mut ctx, ptr));
            }
        }
    }

    fn drain_host_staged_plan(
        store: &mut Store<DynHostState>,
        rt: &Runtime,
        before: DynSymbolTable,
        table_start: u64,
        mut plan: Plan,
    ) -> Result<(), String> {
        if plan.work.is_empty() {
            if !store.data().retire {
                let mut ctx = store.as_context_mut();
                for ptr in plan.scratch {
                    drive(Some(rt), free_dylink_region(&mut ctx, ptr));
                }
            }
            return Ok(());
        }
        let allocations = std::mem::take(&mut plan.allocations);
        let mem = store
            .data()
            .syms
            .main_memory
            .ok_or_else(|| "missing main memory".to_owned())?;
        let head = store
            .data()
            .syms
            .mailbox_head_addr
            .ok_or_else(|| "missing continuation mailbox head".to_owned())?;
        let head_off =
            usize::try_from(head).map_err(|_| "mailbox head address overflow".to_owned())?;
        mem.write(&mut *store, head_off, &1u64.to_le_bytes())
            .map_err(|e| format!("arm host continuation mailbox: {e}"))?;
        store.data_mut().host_staged_plan = Some(plan);
        let world = store
            .data()
            .world
            .clone()
            .ok_or_else(|| "missing dynamic Component world".to_owned())?;
        store.data_mut().host_published = false;
        let drain = Self::kernel_call(rt, store, async |a| {
            world.parru_repl_session().call_init_session(a).await
        });
        let published = std::mem::take(&mut store.data_mut().host_published);
        if published && !matches!(&drain, Ok(Ok(()))) {
            store.data_mut().retire = true;
        }
        let leftover = store.data_mut().host_staged_plan.take();
        if !store.data().retire {
            let _ = mem.write(&mut *store, head_off, &0u64.to_le_bytes());
        }
        match drain {
            Ok(Ok(())) => Ok(()),
            other => {
                let err_msg =
                    store
                        .data_mut()
                        .syms
                        .last_error
                        .take()
                        .unwrap_or_else(|| match other {
                            Ok(Err(se)) => format!("host link continuation failed: {}", se.message),
                            Err(e) => format!("host link continuation trap: {e:#}"),
                            Ok(Ok(())) => unreachable!(),
                        });
                let retired = store.data().retire;
                store.data_mut().syms = before;
                if let Some(table) = store.data().syms.main_table {
                    for slot in table_start..table.size(&*store) {
                        let _ = table.set(&mut *store, slot, Ref::Func(None));
                    }
                }
                if !retired {
                    let mut ctx = store.as_context_mut();
                    for ptr in allocations {
                        drive(Some(rt), free_dylink_region(&mut ctx, ptr));
                    }
                    if let Some(leftover) = leftover {
                        for ptr in leftover.scratch {
                            drive(Some(rt), free_dylink_region(&mut ctx, ptr));
                        }
                    }
                }
                Err(err_msg)
            }
        }
    }

    fn link_bundle_in_store(
        store: &mut Store<DynHostState>,
        rt: Option<&Runtime>,
        spec: &str,
    ) -> Result<LinkedBundleReceipt, String> {
        if let Some(rt) = rt {
            let before = store.data().syms.clone();
            let table_start = store.data().syms.main_table.unwrap().size(&*store);
            store.data_mut().staging = Some(Plan::default());
            let prepared = drive(
                Some(rt),
                link_bundle_on_ctx(&mut store.as_context_mut(), spec),
            );
            let plan = store.data_mut().staging.take().unwrap_or_default();
            match prepared {
                Ok(receipt) => Self::drain_host_staged_plan(store, rt, before, table_start, plan)
                    .map(|()| receipt),
                Err(err) => {
                    Self::abort_host_staged_plan(store, rt, before, table_start, plan);
                    Err(err)
                }
            }
        } else {
            drive(None, link_bundle_on_ctx(&mut store.as_context_mut(), spec))
        }
    }

    fn run_component_child(
        store: &mut Store<DynHostState>,
        inherited: &[String],
        code: String,
    ) -> Result<crate::cpython_guest::ChildWaitResult, String> {
        // Each child owns its runtime and Wasmtime store. Reuse the compiled
        // Component and repeat admitted links through the canonical mailbox.
        let rt = crate::cpython_guest::component_runtime()?;
        rt.block_on(instantiate_dynamic_component_async(store))?;
        Self::initialize_kernel(store, &rt).map_err(|e| format!("child initialization: {e:#}"))?;
        for spec in inherited {
            Self::link_bundle_in_store(store, Some(&rt), spec)
                .map_err(|e| format!("child bundle {spec}: {e}"))?;
        }
        store.set_epoch_deadline(0);
        let fuel = store.data().host.turn_fuel_arc().load(Ordering::Acquire);
        maybe_set_fuel(store, fuel)?;
        let world = store
            .data()
            .world
            .clone()
            .ok_or("child kernel not instantiated")?;
        let request = session::EvalRequest {
            cell_id: 1,
            code,
            filename: Some("<child>".into()),
            channel_token: None,
            store_history: false,
            silent: true,
        };
        let response = Self::kernel_call(&rt, store, async |a| {
            world.parru_repl_session().call_eval_cell(a, request).await
        })
        .map_err(|e| format!("child evaluation: {e:#}"))?
        .map_err(|e| e.message)?;
        store.data_mut().host.sync_workspace()?;
        let (mut stdout, mut stderr) = store.data_mut().host.drain_redacted();
        let state = store.data();
        let extra = state.extra_redactor.read().ok().and_then(|g| g.clone());
        let redact = |s: &str| {
            crate::cpython_guest::redact_utf8_with_extra(
                &state.base_redactor,
                extra.as_deref(),
                s.as_bytes(),
            )
        };
        if stdout.is_empty() {
            stdout = redact(&response.stdout);
        }
        if stderr.is_empty() {
            stderr = redact(&response.stderr);
        }
        let exit_code = if response.succeeded && !response.cancelled {
            i32::try_from(response.value).unwrap_or(1)
        } else {
            if stderr.is_empty() {
                stderr = redact(&response.summary);
            }
            1
        };
        Ok(crate::cpython_guest::ChildWaitResult {
            status: 0,
            exit_code,
            stdout: stdout.into_bytes(),
            stderr: stderr.into_bytes(),
        })
    }

    pub fn link_bundle(&self, bundle_spec: &str) -> Result<LinkedBundleReceipt, String> {
        let spec = bundle_spec.to_owned();
        self.with_store(move |guest, store, rt| {
            guest.prepare_link(store, rt)?;
            let res = Self::link_bundle_in_store(store, rt, &spec);
            if res.is_err() && store.data().legacy_ext_reg_dirty {
                guest.recover_store(store, rt)?;
            }
            res
        })
    }

    fn prepare_link(
        &self,
        store: &mut Store<DynHostState>,
        rt: Option<&Runtime>,
    ) -> Result<(), String> {
        self.turns.ensure_usable()?;
        store.set_epoch_deadline(1);
        if let Some(rt) = rt {
            maybe_set_fuel(store, DEFAULT_CPYTHON_TURN_FUEL)?;
            Self::initialize_kernel(store, rt).map_err(|e| format!("initialize CPython: {e:#}"))?;
        }
        maybe_set_fuel(store, self.turn_fuel.load(Ordering::SeqCst))
    }

    pub fn link_dylink_bytes(
        &self,
        name: &str,
        wasm_bytes: &[u8],
        extensions: &[(String, String)],
    ) -> Result<LinkedExtensionReceipt, String> {
        let (policy, module_cache, module_cache_order) = {
            let cfg = self
                .config
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                cfg.policy,
                Arc::clone(&cfg.module_cache),
                Arc::clone(&cfg.module_cache_order),
            )
        };
        let isa_extensions = validate_dylink_isa(wasm_bytes, policy)?;
        let mem_info = parse_dylink_info(wasm_bytes)
            .map_err(|_| format!("dylink module '{name}' is missing dylink.0 section"))?;
        let sha = sha256_hex(wasm_bytes);
        let module = if let Some(m) = module_cache_get(&module_cache, &module_cache_order, &sha) {
            m
        } else {
            let m = Arc::new(
                wasmtime::Module::new(&self.engine, wasm_bytes)
                    .map_err(|e| format!("compile dylink module '{name}': {e}"))?,
            );
            module_cache_insert(
                &module_cache,
                &module_cache_order,
                sha.clone(),
                Arc::clone(&m),
                MAX_DYLINK_MODULE_CACHE_ENTRIES,
            );
            m
        };

        let rel_elem_slots = parse_exported_elem_slots(wasm_bytes, 0)?;
        let ctor = verify_side_start(wasm_bytes)?;
        let name = name.to_owned();
        let extensions = extensions.to_vec();
        self.with_store(move |guest, store, rt| {
            guest.prepare_link(store, rt)?;
            let name = name.as_str();
            let link_res = if let Some(rt) = rt {
                let before = store.data().syms.clone();
                let table_start = store.data().syms.main_table.unwrap().size(&*store);
                store.data_mut().staging = Some(Plan::default());
                let prepared = {
                    let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut *store);
                    drive(
                        Some(rt),
                        link_ad_hoc_side_module_on_ctx(
                            &mut ctx,
                            name,
                            &mem_info,
                            &rel_elem_slots,
                            &module,
                            &extensions,
                            SideProfile {
                                ctor,
                                grpcio: false,
                            },
                        ),
                    )
                };
                let plan = store.data_mut().staging.take().unwrap_or_default();
                match prepared {
                    Ok(v) => Self::drain_host_staged_plan(store, rt, before, table_start, plan)
                        .map(|()| v),
                    Err(err) => {
                        Self::abort_host_staged_plan(store, rt, before, table_start, plan);
                        Err(err)
                    }
                }
            } else {
                let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut *store);
                drive(
                    None,
                    link_ad_hoc_side_module_on_ctx(
                        &mut ctx,
                        name,
                        &mem_info,
                        &rel_elem_slots,
                        &module,
                        &extensions,
                        SideProfile {
                            ctor,
                            grpcio: false,
                        },
                    ),
                )
            };
            let (mod_funcs, mod_data, reg_count) = match link_res {
                Ok(v) => v,
                Err(err) => {
                    if store.data().legacy_ext_reg_dirty {
                        guest.recover_store(store, rt)?;
                    }
                    return Err(err);
                }
            };

            let mut exported_functions: Vec<String> = mod_funcs.keys().cloned().collect();
            exported_functions.sort();
            let mut exported_data: Vec<String> = mod_data.keys().cloned().collect();
            exported_data.sort();

            let syms = &mut store.data_mut().syms;
            syms.extensions_registered += reg_count;
            syms.restore_links.push(RestoreLink::Extension {
                name: name.to_owned(),
                module,
                layout: mem_info,
                slots: rel_elem_slots,
                extensions: extensions.to_vec(),
            });
            if !syms.ad_hoc_modules.iter().any(|m| m == name) {
                syms.ad_hoc_modules.push(name.to_owned());
            }

            Ok(LinkedExtensionReceipt {
                name: name.to_owned(),
                wasm_sha256: sha,
                extensions: extensions
                    .iter()
                    .map(|(m, s)| [m.clone(), s.clone()])
                    .collect(),
                exported_functions,
                exported_data,
                isa_extensions,
            })
        })
    }

    pub fn linked_bundles(&self) -> Vec<String> {
        self.with_store(|_, store, _| Ok(store.data().syms.linked_bundles.clone()))
            .unwrap_or_default()
    }

    pub fn available_bundles(&self) -> Vec<String> {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .catalog
            .available_names()
    }

    pub fn auto_link_enabled(&self) -> bool {
        let cfg = self
            .config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cfg.auto_link && !cfg.catalog.is_empty()
    }

    pub fn write_workspace_file(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        write_workspace_file_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            path,
            bytes,
        )
    }

    pub fn write_workspace_files(&self, entries: &[(&str, &[u8])]) -> Result<usize, String> {
        crate::cpython_guest::write_workspace_files_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            entries,
        )
    }

    pub fn append_workspace_file(
        &self,
        path: &str,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<usize, String> {
        let path = path.to_owned();
        let bytes = bytes.to_vec();
        self.with_store(move |guest, store, _| {
            store.data_mut().host.sync_workspace()?;
            let new_len = crate::cpython_guest::append_workspace_file_shared(
                &guest.patchfs,
                guest.current_channel_id(),
                &guest.readonly_zip_cache,
                &path,
                &bytes,
                max_bytes,
            )?;
            store.data_mut().host.clear_dir_cache();
            Ok(new_len)
        })
    }

    pub fn read_workspace_file(&self, path: &str) -> Result<Vec<u8>, String> {
        match &*self.store {
            DynOwner::Frozen(store) => {
                if let Ok(mut store) = store.try_lock() {
                    store.data_mut().host.sync_workspace()?;
                }
            }
            DynOwner::Component(worker) => {
                if let Ok(_gate) = worker.gate.try_lock() {
                    worker.call(|store, _| store.data_mut().host.sync_workspace())?;
                }
            }
        }
        crate::cpython_guest::read_workspace_file_with_rom_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            path,
        )
    }

    pub fn mount_readonly_rom_file(&self, path: &str, bytes: Arc<Vec<u8>>) -> Result<(), String> {
        mount_readonly_rom_file_shared(&self.readonly_zip_cache, path, bytes)
    }

    pub fn mount_stdlib_zip(&self, zip_bytes: &[u8]) -> Result<(), String> {
        crate::cpython_guest::mount_stdlib_zip_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            zip_bytes,
        )
    }

    pub fn mount_stdlib_zip_arc(&self, zip_bytes: Arc<Vec<u8>>) -> Result<(), String> {
        crate::cpython_guest::mount_stdlib_zip_arc_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            zip_bytes,
        )
    }

    pub fn mount_scientific_site_zip(&self, zip_bytes: &[u8]) -> Result<(), String> {
        self.memory_limiter.maybe_promote_scientific_memory_limit();
        crate::cpython_guest::mount_scientific_site_zip_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            zip_bytes,
        )
    }

    pub fn mount_scientific_site_zip_arc(&self, zip_bytes: Arc<Vec<u8>>) -> Result<(), String> {
        self.memory_limiter.maybe_promote_scientific_memory_limit();
        crate::cpython_guest::mount_scientific_site_zip_arc_shared(
            &self.patchfs,
            self.current_channel_id(),
            &self.readonly_zip_cache,
            zip_bytes,
        )
    }

    /// Returns `true` if the dynamic guest exports `PyErr_SetInterrupt`.
    pub fn supports_soft_interrupt(&self) -> bool {
        self.supports_soft_interrupt.load(Ordering::SeqCst)
    }

    /// Request a cooperative soft `PyErr_SetInterrupt` without tearing down the `Store`.
    pub fn try_soft_interrupt(&self) -> bool {
        if !self.supports_soft_interrupt() {
            return false;
        }
        self.turns
            .soft_signal(&self.soft_interrupt_requested)
            .is_some()
    }

    /// Immediately interrupt an in-flight `eval_cell` on THIS session only without
    /// disturbing concurrent sessions on the same shared `WarmEnginePool` / `Engine`.
    ///
    /// Hard-cancel Store rebuild semantics: trapping an active Wasm turn rebuilds a fresh
    /// `Store` cleanly so subsequent cells execute reliably — committed PatchFS files and
    /// previously linked dynamic bundles persist, while in-RAM Python globals reset.
    pub fn cancel_active(&self) {
        self.cancel_cell(None);
    }

    pub fn cancel_cell(&self, id: Option<u64>) -> CellCancellation {
        self.turns.signal(id, &self.cancel_requested, &self.engine)
    }

    pub(crate) fn interrupt_cell(&self, id: u64, grace: Duration) -> CellCancellation {
        self.turns.interrupt(
            id,
            grace,
            &self.soft_interrupt_requested,
            &self.cancel_requested,
            &self.engine,
        )
    }

    pub fn active_cell_id(&self) -> Option<u64> {
        self.turns.current()
    }

    /// Attempt cooperative soft `PyErr_SetInterrupt` for up to `soft_grace` (preserving
    /// in-RAM Python globals if the guest unwinds via hostcall interrupt delivery), then
    /// escalate to hard epoch interruption (`cancel_active`) if the turn is still running.
    pub fn cancel_active_with_soft_grace(&self, soft_grace: Duration) {
        if !soft_grace.is_zero() && self.supports_soft_interrupt() {
            if let Some(seq) = self.turns.soft_signal(&self.soft_interrupt_requested) {
                self.turns
                    .escalate(seq, soft_grace, &self.cancel_requested, &self.engine);
            }
        } else {
            self.cancel_active();
        }
    }

    pub fn store_generation(&self) -> u64 {
        self.turns.generation()
    }

    fn recover_store(
        &self,
        store: &mut Store<DynHostState>,
        rt: Option<&Runtime>,
    ) -> Result<(), String> {
        self.replace_store(store, rt, true)
    }

    /// Explicit unloading needs a fresh Store without any restored link state.
    /// A cancellation instead restores committed host links, never user cells.
    pub fn unload_and_reset(&self) -> Result<(), String> {
        self.with_store(|guest, store, rt| {
            guest.turns.ensure_usable()?;
            guest.replace_store(store, rt, false)?;
            guest.last_output_truncated.store(false, Ordering::Release);
            Ok(())
        })
    }

    fn replace_store(
        &self,
        store: &mut Store<DynHostState>,
        rt: Option<&Runtime>,
        restore: bool,
    ) -> Result<(), String> {
        self.turns.recover(|| {
            store.data_mut().retire_grpc();
            self.active_turn_seq.fetch_add(1, Ordering::AcqRel);
            lock_unpoisoned(&self.wit_callbacks).rebuild()?;
            lock_unpoisoned(&self.http_broker).cancel_all_streams("dynamic Store retired");
            store.data_mut().host.sync_workspace()?;
            let restore_links = if restore {
                store.data().syms.restore_links.clone()
            } else {
                Vec::new()
            };
            let (ch_id, ch_name) = self.current_channel_pair();
            let mut fresh_store = Self::build_store(
                &self.engine,
                &self.main,
                self.wit_callbacks.clone(),
                self.active_turn_seq.clone(),
                Arc::clone(&self.patchfs),
                ch_id,
                &ch_name,
                Arc::clone(&self.redactor),
                Arc::clone(&self.extra_redactor),
                Arc::clone(&self.turn_fuel),
                Arc::clone(&self.cancel_requested),
                Arc::clone(&self.soft_interrupt_requested),
                Arc::clone(&self.turn_deadline),
                Arc::clone(&self.timed_out),
                Arc::clone(&self.max_output_bytes),
                Arc::clone(&self.last_output_truncated),
                Arc::clone(&self.memory_limiter),
                self.max_instances,
                Arc::clone(&self.readonly_zip_cache),
                Arc::clone(&self.fs_acl),
                Arc::clone(&self.fs_acl_generation),
                Arc::clone(&self.host_functions),
                Arc::clone(&self.config),
                Arc::clone(&self.grpc_broker),
                Arc::clone(&self.http_broker),
            )?;
            // Avoid a second user-budget trap during recovery, but keep the
            // limiter and an independent deadline on extension constructors.
            self.cancel_requested.store(false, Ordering::SeqCst);
            self.soft_interrupt_requested.store(false, Ordering::SeqCst);
            self.timed_out.store(false, Ordering::SeqCst);
            let _watchdog = TurnWatchdogScheduler::global().arm(
                self.engine.clone(),
                crate::DEFAULT_TURN_TIMEOUT_MS,
                Arc::clone(&self.turn_deadline),
                Arc::clone(&self.timed_out),
            );
            fresh_store.set_epoch_deadline(1);
            maybe_set_fuel(&mut fresh_store, DEFAULT_CPYTHON_TURN_FUEL)?;
            if let Some(rt) = rt {
                rt.block_on(instantiate_dynamic_component_async(&mut fresh_store))?;
                if !restore_links.is_empty() {
                    Self::initialize_kernel(&mut fresh_store, rt)
                        .map_err(|e| format!("restore CPython: {e:#}"))?;
                }
            }
            for link in &restore_links {
                match link {
                    RestoreLink::Bundle(spec) => {
                        if let Some(rt) = rt {
                            let before = fresh_store.data().syms.clone();
                            let table_start = fresh_store
                                .data()
                                .syms
                                .main_table
                                .unwrap()
                                .size(&fresh_store);
                            fresh_store.data_mut().staging = Some(Plan::default());
                            let prepared = drive(
                                Some(rt),
                                link_bundle_on_ctx(&mut fresh_store.as_context_mut(), spec),
                            );
                            let plan = fresh_store.data_mut().staging.take().unwrap_or_default();
                            match prepared {
                                Ok(_) => Self::drain_host_staged_plan(
                                    &mut fresh_store,
                                    rt,
                                    before,
                                    table_start,
                                    plan,
                                )
                                .map_err(|e| format!("restore bundle {spec}: {e}"))?,
                                Err(e) => {
                                    Self::abort_host_staged_plan(
                                        &mut fresh_store,
                                        rt,
                                        before,
                                        table_start,
                                        plan,
                                    );
                                    return Err(format!("restore bundle {spec}: {e}"));
                                }
                            }
                        } else {
                            let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut fresh_store);
                            drive(None, link_bundle_on_ctx(&mut ctx, spec))
                                .map_err(|e| format!("restore bundle {spec}: {e}"))?;
                        }
                    }
                    RestoreLink::Extension {
                        name,
                        module,
                        layout,
                        slots,
                        extensions,
                    } => {
                        let (_, _, count) = if let Some(rt) = rt {
                            let before = fresh_store.data().syms.clone();
                            let table_start = fresh_store
                                .data()
                                .syms
                                .main_table
                                .unwrap()
                                .size(&fresh_store);
                            fresh_store.data_mut().staging = Some(Plan::default());
                            let prepared = {
                                let mut ctx =
                                    wasmtime::AsContextMut::as_context_mut(&mut fresh_store);
                                drive(
                                    Some(rt),
                                    link_ad_hoc_side_module_on_ctx(
                                        &mut ctx,
                                        name,
                                        layout,
                                        slots,
                                        module,
                                        extensions,
                                        SideProfile {
                                            ctor: true,
                                            grpcio: false,
                                        },
                                    ),
                                )
                            };
                            let plan = fresh_store.data_mut().staging.take().unwrap_or_default();
                            match prepared {
                                Ok(v) => Self::drain_host_staged_plan(
                                    &mut fresh_store,
                                    rt,
                                    before,
                                    table_start,
                                    plan,
                                )
                                .map(|()| v)
                                .map_err(|e| format!("restore extension {name}: {e}"))?,
                                Err(e) => {
                                    Self::abort_host_staged_plan(
                                        &mut fresh_store,
                                        rt,
                                        before,
                                        table_start,
                                        plan,
                                    );
                                    return Err(format!("restore extension {name}: {e}"));
                                }
                            }
                        } else {
                            let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut fresh_store);
                            drive(
                                None,
                                link_ad_hoc_side_module_on_ctx(
                                    &mut ctx,
                                    name,
                                    layout,
                                    slots,
                                    module,
                                    extensions,
                                    SideProfile {
                                        ctor: true,
                                        grpcio: false,
                                    },
                                ),
                            )
                            .map_err(|e| format!("restore extension {name}: {e}"))?
                        };
                        let syms = &mut fresh_store.data_mut().syms;
                        syms.extensions_registered += count;
                        if !syms.ad_hoc_modules.contains(name) {
                            syms.ad_hoc_modules.push(name.clone());
                        }
                    }
                }
            }
            fresh_store.data_mut().syms.restore_links = restore_links;
            self.supports_soft_interrupt.store(
                fresh_store.data().syms.py_err_set_interrupt_fn.is_some(),
                Ordering::SeqCst,
            );
            *store = fresh_store;
            Ok(())
        })
    }

    pub fn eval_cell(&self, cell_id: u64, code: &str) -> Result<CpythonEvalOutcome, String> {
        self.eval_cell_named(cell_id, code, "<cell>")
    }

    pub fn eval_cell_named(
        &self,
        cell_id: u64,
        code: &str,
        filename: &str,
    ) -> Result<CpythonEvalOutcome, String> {
        if filename.contains('\0') {
            return Err("filename contains a NUL byte".into());
        }
        let code = code.to_owned();
        let filename = filename.to_owned();
        self.with_store(move |guest, store, rt| {
            guest.eval_on_store(store, rt, cell_id, &code, &filename)
        })
    }
    fn eval_on_store(
        &self,
        store: &mut Store<DynHostState>,
        rt: Option<&Runtime>,
        cell_id: u64,
        code: &str,
        filename: &str,
    ) -> Result<CpythonEvalOutcome, String> {
        let seq = self.active_turn_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.turns.ensure_usable()?;
        let active = self.turns.begin(
            cell_id,
            &self.cancel_requested,
            &self.soft_interrupt_requested,
            &self.timed_out,
        );
        let stream_turn = crate::cpython_guest::StreamTurnGuard {
            broker: &self.http_broker,
            callbacks: &self.wit_callbacks,
            turn: seq,
        };
        store.data_mut().host.reset_turn_output_state();
        let timeout_ms = self.turn_timeout_ms.load(Ordering::SeqCst);

        // One-time CPython interpreter pre-warm per fresh/rebuilt Store BEFORE arming
        // the caller's per-turn `turn_timeout_ms` and `turn_fuel` budgets (#125).
        if (rt.is_some() || store.data().syms.has_python_runtime) && !store.data().syms.py_warmed {
            let boot_timeout = if timeout_ms == 0 {
                0
            } else {
                timeout_ms.max(crate::DEFAULT_TURN_TIMEOUT_MS)
            };
            let _boot_wd = TurnWatchdogScheduler::global().arm(
                self.engine.clone(),
                boot_timeout,
                Arc::clone(&self.turn_deadline),
                Arc::clone(&self.timed_out),
            );
            store.data().host.set_boot_only_prewarm(true);
            // Check immediately. A cancellation may have arrived since begin().
            store.set_epoch_deadline(0);
            maybe_set_fuel(store, DEFAULT_CPYTHON_TURN_FUEL)?;
            let warm_res = if let Some(rt) = rt {
                Self::initialize_kernel(store, rt)
            } else {
                let eval = store
                    .data()
                    .syms
                    .eval_native_fn
                    .clone()
                    .ok_or("missing eval-native export")?;
                eval.call(&mut *store, (0, 0, 0)).map(|_| ())
            };
            drop(_boot_wd);
            let guest_consumed_prewarm = !store.data().host.is_boot_only_prewarm();
            store.data().host.set_boot_only_prewarm(false);
            store.data_mut().host.reset_turn_output_state();
            if warm_res.is_ok() && guest_consumed_prewarm {
                store.data_mut().syms.py_warmed = true;
            } else if let Err(err) = warm_res {
                let signalled = active.finish();
                drop(stream_turn);
                let cancelled = self.cancel_requested.swap(false, Ordering::SeqCst) || signalled;
                self.recover_store(store, rt)?;
                if !cancelled {
                    return Err(format!("dynamic CPython prewarm trapped: {err:#}"));
                }
                self.last_output_truncated.store(false, Ordering::SeqCst);
                return Ok(CpythonEvalOutcome {
                    cell_id,
                    execution_count: 0,
                    ok: false,
                    value: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    summary: "KeyboardInterrupt: cell cancelled by epoch interrupt".to_owned(),
                    truncated: false,
                    fuel_consumed: 0,
                });
            }
            self.timed_out.store(false, Ordering::SeqCst);
        }

        let _watchdog = TurnWatchdogScheduler::global().arm(
            self.engine.clone(),
            timeout_ms,
            Arc::clone(&self.turn_deadline),
            Arc::clone(&self.timed_out),
        );
        // Check immediately. A cancellation may have arrived since begin().
        store.set_epoch_deadline(0);
        let configured_fuel = self.turn_fuel.load(Ordering::SeqCst);
        maybe_set_fuel(store, configured_fuel)?;

        enum Reply {
            Kernel(Box<Result<session::EvalResponse, session::SessionError>>),
            Frozen(u64),
        }
        let response = if let Some(rt) = rt {
            let world = store.data().world.clone().expect("kernel worker");
            let req = session::EvalRequest {
                cell_id,
                code: code.to_owned(),
                filename: Some(filename.to_owned()),
                channel_token: None,
                store_history: true,
                silent: false,
            };
            Self::kernel_call(rt, store, async |a| {
                world.parru_repl_session().call_eval_cell(a, req).await
            })
            .map(Box::new)
            .map(Reply::Kernel)
        } else {
            let eval_typed = store
                .data()
                .syms
                .eval_native_fn
                .clone()
                .ok_or("missing eval-native export")?;
            let realloc_typed = store
                .data()
                .syms
                .cabi_realloc_fn
                .clone()
                .ok_or("missing cabi_realloc export")?;
            let named = if filename.is_empty() || filename == "<cell>" {
                None
            } else {
                let f = store
                    .data()
                    .syms
                    .exported_funcs
                    .get("parru:repl/session@0.2.0#eval-named")
                    .copied()
                    .ok_or_else(|| "guest does not support source filenames".to_owned())?;
                Some(
                    f.typed::<(u64, u64, u64, u64, u64), u64>(&mut *store)
                        .map_err(|e| format!("type eval-named: {e}"))?,
                )
            };
            // Allocate once so that a second cabi_realloc cannot reuse the source buffer.
            let name_bytes = if named.is_some() {
                filename.as_bytes()
            } else {
                &[]
            };
            let input_len = code
                .len()
                .checked_add(name_bytes.len())
                .ok_or("cell input overflow")?;
            // Allocation is part of the metered call. A trap in cabi_realloc
            // needs exactly the same accounting and recovery as a trap in eval.
            let allocation = if input_len == 0 {
                Ok(0)
            } else {
                realloc_typed.call(&mut *store, (0, 0, 1, input_len as u64))
            };
            allocation
                .and_then(|p| {
                    let code_ptr = if input_len == 0 {
                        0
                    } else {
                        if p == 0 {
                            return Err(wasmtime::Error::msg(format!(
                                "OutOfMemory: cabi_realloc returned NULL (0) for {} cell bytes",
                                input_len
                            )));
                        }
                        let mem = store
                            .data()
                            .syms
                            .main_memory
                            .ok_or_else(|| wasmtime::Error::msg("main memory missing"))?;
                        let start = usize::try_from(p)
                            .map_err(|_| wasmtime::Error::msg("code ptr overflow"))?;
                        let end = start
                            .checked_add(input_len)
                            .ok_or_else(|| wasmtime::Error::msg("code end overflow"))?;
                        let dst = mem
                            .data_mut(&mut *store)
                            .get_mut(start..end)
                            .ok_or_else(|| wasmtime::Error::msg("code write out of bounds"))?;
                        dst[..code.len()].copy_from_slice(code.as_bytes());
                        dst[code.len()..].copy_from_slice(name_bytes);
                        p
                    };

                    if let Some(f) = named {
                        f.call(
                            &mut *store,
                            (
                                cell_id,
                                code_ptr,
                                code.len() as u64,
                                code_ptr + code.len() as u64,
                                name_bytes.len() as u64,
                            ),
                        )
                    } else {
                        eval_typed.call(&mut *store, (cell_id, code_ptr, code.len() as u64))
                    }
                })
                .map(Reply::Frozen)
        };
        let signalled = active.finish();
        drop(stream_turn);
        let response = if (signalled || self.timed_out.load(Ordering::Acquire)) && response.is_ok()
        {
            Err(wasmtime::Error::msg("turn interrupted"))
        } else {
            response
        };
        let reply = match response {
            Ok(p) => p,
            Err(e) => {
                let fuel_consumed = if self.fuel_enabled {
                    configured_fuel.saturating_sub(store.get_fuel().unwrap_or(0))
                } else {
                    0
                };
                if fuel_consumed > 0 {
                    self.total_fuel_consumed
                        .fetch_add(fuel_consumed, Ordering::SeqCst);
                }
                let cancelled = self.cancel_requested.swap(false, Ordering::SeqCst) || signalled;
                let timed_out = self.timed_out.swap(false, Ordering::SeqCst);
                let out_of_fuel =
                    e.downcast_ref::<wasmtime::Trap>() == Some(&wasmtime::Trap::OutOfFuel);
                drop(_watchdog);
                let (stdout, stderr, truncated) =
                    store.data_mut().host.drain_redacted_with_truncated();
                let returns_outcome = cancelled || timed_out || out_of_fuel;
                self.recover_store(store, rt)?;
                if returns_outcome {
                    self.last_output_truncated
                        .store(truncated, Ordering::SeqCst);
                    if truncated {
                        let _ = self.truncated_cell_count.try_update(
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                            |n| Some(n.saturating_add(1)),
                        );
                    }
                }
                if cancelled && !timed_out {
                    return Ok(CpythonEvalOutcome {
                        cell_id,
                        execution_count: 0,
                        ok: false,
                        value: 0,
                        stdout,
                        stderr,
                        summary: "KeyboardInterrupt: cell cancelled by epoch interrupt".to_owned(),
                        truncated,
                        fuel_consumed,
                    });
                }
                if timed_out {
                    return Ok(CpythonEvalOutcome {
                        cell_id,
                        execution_count: 0,
                        ok: false,
                        value: 0,
                        stdout,
                        stderr,
                        summary: format!(
                            "TimeoutError: cell exceeded wall-clock timeout ({timeout_ms} ms)"
                        ),
                        truncated,
                        fuel_consumed,
                    });
                }
                if out_of_fuel {
                    return Ok(CpythonEvalOutcome {
                        cell_id,
                        execution_count: 0,
                        ok: false,
                        value: 0,
                        stdout,
                        stderr,
                        summary: format!(
                            "FuelExhausted: cell exceeded turn fuel budget ({configured_fuel})"
                        ),
                        truncated,
                        fuel_consumed,
                    });
                }
                return Err(format!("call dylink eval-native: {e:#}"));
            }
        };

        let fuel_consumed = if self.fuel_enabled {
            configured_fuel.saturating_sub(store.get_fuel().unwrap_or(0))
        } else {
            0
        };
        if fuel_consumed > 0 {
            self.total_fuel_consumed
                .fetch_add(fuel_consumed, Ordering::SeqCst);
        }
        drop(_watchdog);
        self.cancel_requested.store(false, Ordering::SeqCst);
        self.soft_interrupt_requested.store(false, Ordering::SeqCst);
        self.timed_out.store(false, Ordering::SeqCst);
        store.data_mut().host.sync_workspace()?;

        let (ok, resp_cell_id, execution_count, value, resp_out, resp_err, resp_sum) = match reply {
            Reply::Kernel(response) => {
                let r = (*response).map_err(|e| e.message)?;
                let summary = if !r.summary.is_empty() {
                    r.summary
                } else if let Some(e) = r.exception {
                    format!("{}: {}", e.exception_type, e.message)
                } else {
                    r.result_repr.unwrap_or_default()
                };
                store.data_mut().last_value = r.value;
                (
                    i32::from(!r.succeeded || r.cancelled),
                    r.cell_id,
                    r.execution_count,
                    r.value,
                    r.stdout,
                    r.stderr,
                    summary,
                )
            }
            Reply::Frozen(ret_ptr) => {
                if ret_ptr == 0 {
                    return Err("eval-native returned NULL return struct pointer".to_owned());
                }
                let raw_hdr = {
                    let mem = store
                        .data()
                        .syms
                        .main_memory
                        .ok_or_else(|| "main memory missing".to_owned())?;
                    let off =
                        usize::try_from(ret_ptr).map_err(|_| "ret_ptr overflow".to_owned())?;
                    let end = off
                        .checked_add(80)
                        .ok_or_else(|| "eval-native return struct overflow".to_owned())?;
                    mem.data(&*store)
                        .get(off..end)
                        .ok_or_else(|| "eval-native return struct out of bounds".to_owned())?
                        .to_vec()
                };
                let ok = read_i32_le(&raw_hdr, 0);
                let resp_cell_id = read_u64_le(&raw_hdr, 8);
                let execution_count = read_u64_le(&raw_hdr, 16);
                let value = read_i64_le(&raw_hdr, 24);
                let out_ptr = read_u64_le(&raw_hdr, 32);
                let out_len = read_u64_le(&raw_hdr, 40);
                let err_ptr = read_u64_le(&raw_hdr, 48);
                let err_len = read_u64_le(&raw_hdr, 56);
                let sum_ptr = read_u64_le(&raw_hdr, 64);
                let sum_len = read_u64_le(&raw_hdr, 72);

                let resp_out = read_cabi_str_from_store(store, out_ptr, out_len);
                let resp_err = read_cabi_str_from_store(store, err_ptr, err_len);
                let resp_sum = read_cabi_str_from_store(store, sum_ptr, sum_len);

                (
                    ok,
                    resp_cell_id,
                    execution_count,
                    value,
                    resp_out,
                    resp_err,
                    resp_sum,
                )
            }
        };
        let extra = self.extra_redactor.read().ok().and_then(|g| g.clone());
        let (host_out, host_err, mut truncated) =
            store.data_mut().host.drain_redacted_with_truncated();
        let max_out = self.max_output_bytes.load(Ordering::SeqCst);
        let stdout = if host_out.is_empty() {
            let (slice, trunc) = cap_bytes_to_limit(resp_out.as_bytes(), max_out);
            truncated |= trunc;
            crate::cpython_guest::redact_utf8_with_extra(&self.redactor, extra.as_deref(), slice)
        } else {
            host_out
        };
        let remaining_for_err = max_out.saturating_sub(stdout.len());
        let stderr = if host_err.is_empty() {
            let (slice, trunc) = cap_bytes_to_limit(resp_err.as_bytes(), remaining_for_err);
            truncated |= trunc;
            crate::cpython_guest::redact_utf8_with_extra(&self.redactor, extra.as_deref(), slice)
        } else {
            host_err
        };
        self.last_output_truncated
            .store(truncated, Ordering::SeqCst);
        if truncated {
            let _ = self
                .truncated_cell_count
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    Some(n.saturating_add(1))
                });
        }
        let summary = crate::cpython_guest::redact_utf8_with_extra(
            &self.redactor,
            extra.as_deref(),
            resp_sum.as_bytes(),
        );
        Ok(CpythonEvalOutcome {
            cell_id: resp_cell_id,
            execution_count,
            ok: ok == 0 && !signalled,
            value,
            stdout,
            stderr,
            summary: if signalled {
                "KeyboardInterrupt: cell cancelled".to_owned()
            } else {
                summary
            },
            truncated,
            fuel_consumed,
        })
    }

    pub fn cancel(&self, cell_id: u64) -> Result<u32, String> {
        let disposition = self.cancel_cell(Some(cell_id));
        if disposition == CellCancellation::NoActiveCell && self.supports_wit_callbacks() {
            return self.with_store(move |_, store, rt| {
                maybe_set_fuel(store, 10_000_000)?;
                let world = store.data().world.clone().expect("kernel worker");
                let result = rt.unwrap().block_on(
                    world
                        .parru_repl_session()
                        .call_cancel(&mut *store, Some(cell_id)),
                );
                if result.is_err() {
                    store.data_mut().retire = true;
                }
                let status = result.map_err(|e| e.to_string())?.map_err(|e| e.message)?;
                Ok(u32::from(!matches!(
                    status,
                    session::CancelDisposition::NoActiveCell
                )))
            });
        }
        Ok(u32::from(disposition.accepted()))
    }

    pub fn reset_state(&self, clear_namespace: bool) -> Result<u32, String> {
        self.with_store(move |guest, store, rt| {
            guest.turns.ensure_usable()?;
            maybe_set_fuel(store, 50_000_000)?;
            if let Some(rt) = rt {
                let world = store.data().world.clone().expect("kernel worker");
                let options = session::ResetOptions {
                    clear_namespace,
                    clear_history: false,
                    run_gc: false,
                    unload_dynamic_bundles: false,
                };
                Self::kernel_call(rt, store, async |a| {
                    world
                        .parru_repl_session()
                        .call_reset_state(a, options)
                        .await
                })
                .map_err(|e| e.to_string())?
                .map_err(|e| e.message)?;
                if clear_namespace {
                    store.data_mut().last_value = 0;
                }
                guest.last_output_truncated.store(false, Ordering::Release);
                return Ok(0);
            }
            let f = store
                .data()
                .syms
                .exported_funcs
                .get("parru:repl/session@0.2.0#reset-state")
                .copied()
                .ok_or_else(|| "missing reset-state export".to_owned())?;
            let typed: TypedFunc<u32, u32> = f
                .typed(&mut *store)
                .map_err(|e| format!("type reset-state: {e}"))?;
            let res = typed
                .call(&mut *store, u32::from(clear_namespace))
                .map_err(|e| format!("call reset-state: {e}"))?;
            guest.last_output_truncated.store(false, Ordering::SeqCst);
            Ok(res)
        })
    }

    pub fn telemetry(&self) -> Result<CpythonTelemetry, String> {
        self.with_store(move |guest, store, rt| {
            guest.turns.ensure_usable()?;
            maybe_set_fuel(store, 10_000_000)?;
            let (
                uptime_ns,
                cells_executed,
                last_value,
                live_linear_memory_bytes,
                heap_allocated_bytes,
                heap_capacity_bytes,
            ) = if let Some(rt) = rt {
                let world = store.data().world.clone().expect("kernel worker");
                let t = rt.block_on(world.parru_repl_session().call_telemetry(&mut *store));
                if t.is_err() {
                    store.data_mut().retire = true;
                }
                let t = t.map_err(|e| e.to_string())?;
                let heap = t.l4_arenas.iter().find(|a| a.name == "cpython");
                (
                    t.warm_store_uptime_ns,
                    t.cells_executed,
                    store.data().last_value,
                    t.linear_memory_bytes,
                    heap.map_or(0, |a| a.allocated_bytes),
                    heap.map_or(0, |a| a.capacity_bytes),
                )
            } else {
                let f = store
                    .data()
                    .syms
                    .exported_funcs
                    .get("parru:repl/session@0.2.0#telemetry-native")
                    .copied()
                    .ok_or_else(|| "missing telemetry-native export".to_owned())?;
                let typed: TypedFunc<(), u64> = f
                    .typed(&mut *store)
                    .map_err(|e| format!("type telemetry-native: {e}"))?;
                let ptr = typed
                    .call(&mut *store, ())
                    .map_err(|e| format!("call telemetry-native: {e}"))?;
                if ptr == 0 {
                    return Err("telemetry-native returned NULL struct pointer".to_owned());
                }
                let mem = store
                    .data()
                    .syms
                    .main_memory
                    .ok_or_else(|| "main memory missing".to_owned())?;
                let live_linear_memory_bytes = mem.data_size(&*store) as u64;
                let off = usize::try_from(ptr).map_err(|_| "telemetry ptr overflow".to_owned())?;
                let end = off
                    .checked_add(48)
                    .ok_or_else(|| "telemetry return struct overflow".to_owned())?;
                let raw = mem
                    .data(&*store)
                    .get(off..end)
                    .ok_or_else(|| "telemetry return struct out of bounds".to_owned())?;
                (
                    read_u64_le(raw, 0),
                    read_u64_le(raw, 8),
                    read_i64_le(raw, 16),
                    live_linear_memory_bytes,
                    read_u64_le(raw, 32),
                    read_u64_le(raw, 40),
                )
            };
            let peak =
                (guest.memory_limiter.peak_memory_bytes() as u64).max(live_linear_memory_bytes);
            Ok(CpythonTelemetry {
                store_generation: guest.turns.generation(),
                uptime_ns,
                cells_executed,
                last_value,
                linear_memory_bytes: live_linear_memory_bytes,
                linear_memory_limit_bytes: guest.memory_limiter.memory_limit_bytes() as u64,
                peak_linear_memory_bytes: peak,
                heap_allocated_bytes,
                heap_capacity_bytes,
                output_truncated: guest.last_output_truncated.load(Ordering::SeqCst),
                truncated_cell_count: guest.truncated_cell_count.load(Ordering::SeqCst),
                fuel_enabled: guest.fuel_enabled,
                total_fuel_consumed: guest.total_fuel_consumed.load(Ordering::SeqCst),
                turn_timeout_ms: guest.turn_timeout_ms.load(Ordering::SeqCst),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parru_os::AccessMode;
    use parru_os::patchfs::PatchFsConfig;
    use std::fs;

    #[test]
    fn live_wasm64_pending_zip_failure_is_sticky_before_first_cell() {
        use crate::cpython_guest::LiveCpythonGuest;
        use crate::secrets::SecretVault;
        use crate::warm_pool::WarmEnginePool;

        let artifacts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/wasm64-guest");
        let wasm = artifacts.join("parru-cpython-dyn.wasm");
        let stdlib = artifacts.join("parru-stdlib-3.15.3.zip");
        if !wasm.is_file() || !stdlib.is_file() {
            if std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1") {
                panic!("missing live dynamic guest or stdlib");
            }
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut fs = PatchFsEngine::open_duckdb(PatchFsConfig::new(tmp.path())).unwrap();
        let ch = fs.create_channel("main", AccessMode::ReadWrite).unwrap();
        let guest = WarmEnginePool::new()
            .unwrap()
            .instantiate_cpython(
                &fs::read(wasm).unwrap(),
                Arc::new(Mutex::new(fs)),
                ch.id,
                "main",
                SecretVault::empty("test").unwrap().redactor(),
            )
            .unwrap();
        guest.mount_stdlib_zip(&fs::read(stdlib).unwrap()).unwrap();
        let LiveCpythonGuest::Dylink(guest) = guest else {
            panic!("expected dynamic CM64 guest");
        };
        guest
            .with_store(|_, store, rt| {
                let rt = rt.expect("CM64 runtime");
                // Before Py_Initialize the registration ABI only queues bytes.
                // Decoding is deferred to pending ZIP publication during init-session.
                let zip = store.data().syms.exported_funcs["parru_add_site_zip"]
                    .typed::<(u64, u64), i32>(&*store)
                    .unwrap();
                let mut ctx = store.as_context_mut();
                let ptr = rt.block_on(write_scratch_cabi(&mut ctx, b"/lib/\xff.zip"))?;
                assert_eq!(
                    rt.block_on(call_guest(&mut ctx, &zip, (ptr, 10))).unwrap(),
                    0
                );
                for _ in 0..2 {
                    let err = DynamicCpythonGuest::initialize_kernel(store, rt)
                        .unwrap_err()
                        .to_string();
                    assert!(
                        err.contains("pending site ZIP") && err.contains("UnicodeDecodeError"),
                        "{err}"
                    );
                    assert!(!store.data().syms.py_warmed);
                }
                Ok(())
            })
            .unwrap();
    }

    fn push_uleb64(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn append_custom_section(wasm: &mut Vec<u8>, name: &str, payload: &[u8]) {
        let mut body = Vec::new();
        push_uleb64(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(payload);
        wasm.push(0x00); // custom section id
        push_uleb64(wasm, body.len() as u64);
        wasm.extend_from_slice(&body);
    }

    fn build_dylink0_mem_info_section(info: DylinkMemInfo) -> Vec<u8> {
        let mut sub = Vec::new();
        push_uleb64(&mut sub, info.memory_size);
        push_uleb64(&mut sub, u64::from(info.memory_alignment));
        push_uleb64(&mut sub, info.table_size);
        push_uleb64(&mut sub, u64::from(info.table_alignment));
        let mut sec = Vec::new();
        sec.push(1u8); // WASM_DYLINK_MEM_INFO
        push_uleb64(&mut sec, sub.len() as u64);
        sec.extend_from_slice(&sub);
        sec
    }

    fn attach_dylink0(mut wasm: Vec<u8>, info: DylinkMemInfo) -> Vec<u8> {
        let sec = build_dylink0_mem_info_section(info);
        append_custom_section(&mut wasm, "dylink.0", &sec);
        wasm
    }

    fn make_entry(name: &str, variant: &str, depends: &[&str], isa: &[&str]) -> DylinkBundleEntry {
        DylinkBundleEntry {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            variant: variant.to_owned(),
            wasm_path: format!("{name}_{variant}.wasm"),
            wasm_size_bytes: 0,
            wasm_sha256: "0".repeat(64),
            isa_extensions: isa.iter().map(|s| (*s).to_owned()).collect(),
            depends: depends.iter().map(|s| (*s).to_owned()).collect(),
            extensions: Vec::new(),
            site_zip: None,
            import_count: 0,
            export_count: 0,
        }
    }

    fn make_manifest(
        variants: BTreeMap<String, BTreeMap<String, DylinkBundleEntry>>,
    ) -> DylinkBundleManifest {
        DylinkBundleManifest {
            schema: "parru.dylink-scientific-bundles.v1".to_owned(),
            built_at_utc: "2026-12-25T00:00:00Z".to_owned(),
            compiler: "clang-20".to_owned(),
            cpython_version: "3.15.3".to_owned(),
            numpy_version: "2.6.0".to_owned(),
            scipy_version: "1.17.0".to_owned(),
            main_guest: DylinkMainGuestMeta {
                path: "main.wasm".to_owned(),
                size_bytes: 0,
                sha256: "0".repeat(64),
                export_count: 0,
                isa_extensions: Vec::new(),
            },
            default_variant: "scalar".to_owned(),
            variants,
        }
    }

    /// Build a real minimal Wasm64 main guest supporting `parru_dylink_alloc`
    /// (aligned bump allocation strictly above `[0..65536)`), `cabi_realloc`,
    /// `parru_register_dyn_ext`, `parru_add_site_zip`, and `l4.{dlopen,dlsym,dlclose}`.
    fn build_minimal_wasm64_main_guest() -> Vec<u8> {
        wat::parse_str(
            r#"
            (module
              (import "l4" "dlopen" (func $l4_dlopen (param i64 i64 i32 i64 i64) (result i64)))
              (import "l4" "dlsym" (func $l4_dlsym (param i64 i64 i64 i64 i64) (result i64)))
              (import "l4" "dlclose" (func $l4_dlclose (param i64) (result i32)))

              (memory (export "memory") i64 8)
              (table (export "__indirect_function_table") i64 8 funcref)
              (global (export "__stack_pointer") (mut i64) (i64.const 32768))
              (global $bump (mut i64) (i64.const 65536))
              (global $reg_ext_count (mut i32) (i32.const 0))
              (global $site_zip_count (mut i32) (i32.const 0))
              (global (export "main_const_addr") i64 (i64.const 4096))

              (func $main_add (export "main_add") (param i64 i64) (result i64)
                local.get 0
                local.get 1
                i64.add)

              (elem (i64.const 1) func $main_add)

              (func $alloc (export "parru_dylink_alloc") (param $size i64) (param $align i64) (result i64)
                (local $a i64)
                (local $base i64)
                (local $end i64)
                (local.set $a
                  (select (local.get $align) (i64.const 1) (i64.gt_u (local.get $align) (i64.const 0))))
                (local.set $base
                  (i64.and
                    (i64.add (global.get $bump) (i64.sub (local.get $a) (i64.const 1)))
                    (i64.xor (i64.sub (local.get $a) (i64.const 1)) (i64.const -1))))
                (local.set $end (i64.add (local.get $base) (local.get $size)))
                (global.set $bump (local.get $end))
                (local.get $base))

              (func (export "cabi_realloc") (param i64 i64 i64 i64) (result i64)
                (call $alloc (local.get 3) (local.get 2)))

              (func (export "parru_register_dyn_ext") (param i64 i64 i64) (result i32)
                (global.set $reg_ext_count (i32.add (global.get $reg_ext_count) (i32.const 1)))
                (i32.const 0))

              (func (export "parru_add_site_zip") (param i64 i64) (result i32)
                (global.set $site_zip_count (i32.add (global.get $site_zip_count) (i32.const 1)))
                (i32.const 0))

              (func (export "test_reg_ext_count") (result i32)
                (global.get $reg_ext_count))

              (func (export "test_site_zip_count") (result i32)
                (global.get $site_zip_count))

              (func (export "test_dlopen") (param i64 i64 i64 i64) (result i64)
                (call $l4_dlopen (local.get 0) (local.get 1) (i32.const 0) (local.get 2) (local.get 3)))

              (func (export "test_dlsym") (param i64 i64 i64 i64 i64) (result i64)
                (call $l4_dlsym (local.get 0) (local.get 1) (local.get 2) (local.get 3) (local.get 4)))

              (func (export "test_dlclose") (param i64) (result i32)
                (call $l4_dlclose (local.get 0)))
            )
            "#,
        )
        .expect("parse minimal wasm64 main guest")
    }

    fn boot_test_guest(policy: EngineIsaPolicy) -> (tempfile::TempDir, DynamicCpythonGuest) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut pfs = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(PatchFsConfig::new(
            dir.path(),
        ))
        .expect("open patchfs");
        let ch = pfs
            .create_channel("main", AccessMode::ReadWrite)
            .expect("create channel");
        let engine = Engine::new(&crate::engine_config_with_policy(policy)).expect("engine");
        let main_bytes = build_minimal_wasm64_main_guest();
        let main_slots = parse_exported_elem_slots(&main_bytes, 0).expect("main elem slots");
        let main_mod = wasmtime::Module::new(&engine, &main_bytes).expect("compile main");
        let guest = DynamicCpythonGuest::instantiate(
            &engine,
            &main_mod,
            main_slots,
            Arc::new(Mutex::new(pfs)),
            ch.id,
            "main",
            Arc::new(Redactor::empty()),
            policy,
            Arc::new(Mutex::new(BTreeMap::new())),
        )
        .expect("instantiate DynamicCpythonGuest");
        (dir, guest)
    }

    fn call_guest_dlopen(guest: &DynamicCpythonGuest, path: &str) -> (i64, String) {
        let mut store = guest.frozen_store();
        maybe_set_fuel(&mut store, 10_000_000).unwrap();
        let mem = store.data().syms.main_memory.unwrap();
        let path_off = 1024usize;
        let err_off = 2048usize;
        let err_cap = 256usize;
        {
            let data = mem.data_mut(&mut *store);
            data[path_off..path_off + path.len()].copy_from_slice(path.as_bytes());
            data[err_off..err_off + err_cap].fill(0);
        }
        let f = store.data().syms.exported_funcs["test_dlopen"];
        let typed: TypedFunc<(u64, u64, u64, u64), i64> = f.typed(&mut *store).unwrap();
        let rc = typed
            .call(
                &mut *store,
                (
                    if path.is_empty() { 0 } else { path_off as u64 },
                    path.len() as u64,
                    err_off as u64,
                    err_cap as u64,
                ),
            )
            .unwrap();
        let err_slice = &mem.data(&*store)[err_off..err_off + err_cap];
        let nul = err_slice.iter().position(|&b| b == 0).unwrap_or(err_cap);
        let err_msg = String::from_utf8_lossy(&err_slice[..nul]).into_owned();
        (rc, err_msg)
    }

    fn call_guest_dlsym(guest: &DynamicCpythonGuest, handle: i64, sym: &str) -> u64 {
        let mut store = guest.frozen_store();
        maybe_set_fuel(&mut store, 10_000_000).unwrap();
        let mem = store.data().syms.main_memory.unwrap();
        let sym_off = 1536usize;
        let err_off = 2560usize;
        mem.data_mut(&mut *store)[sym_off..sym_off + sym.len()].copy_from_slice(sym.as_bytes());
        let f = store.data().syms.exported_funcs["test_dlsym"];
        let typed: TypedFunc<(i64, u64, u64, u64, u64), u64> = f.typed(&mut *store).unwrap();
        typed
            .call(
                &mut *store,
                (
                    handle,
                    sym_off as u64,
                    sym.len() as u64,
                    err_off as u64,
                    256,
                ),
            )
            .unwrap()
    }

    fn call_guest_dlclose(guest: &DynamicCpythonGuest, handle: i64) -> i32 {
        let mut store = guest.frozen_store();
        maybe_set_fuel(&mut store, 10_000_000).unwrap();
        let f = store.data().syms.exported_funcs["test_dlclose"];
        let typed: TypedFunc<i64, i32> = f.typed(&mut *store).unwrap();
        typed.call(&mut *store, handle).unwrap()
    }

    #[test]
    fn magic_header_classification_core_vs_component() {
        assert!(is_core_wasm_module(&WASM_CORE_MAGIC));
        assert!(!is_wasm_component(&WASM_CORE_MAGIC));
        assert!(is_wasm_component(&WASM_COMPONENT_MAGIC));
        assert!(!is_core_wasm_module(&WASM_COMPONENT_MAGIC));
        assert!(!is_core_wasm_module(&WASM_CORE_MAGIC[..7]));
        assert!(!is_wasm_component(&WASM_COMPONENT_MAGIC[..7]));
        assert!(!is_core_wasm_module(b"\x7fELF\x02\x01\x01\x00"));
        assert!(!is_core_wasm_module(b""));
    }

    #[test]
    fn parse_dylink_info_valid_and_skips_preceding_subsections() {
        let base = wat::parse_str("(module)").unwrap();
        let expected = DylinkMemInfo {
            memory_size: 131_072,
            memory_alignment: 12,
            table_size: 42,
            table_alignment: 3,
        };
        let wasm = attach_dylink0(base.clone(), expected);
        assert_eq!(parse_dylink_info(&wasm).unwrap(), expected);

        // Preceded by a WASM_DYLINK_NEEDED (kind=2) subsection.
        let mut multi = base;
        let mut sec = vec![2u8, 4u8, 1u8, 2u8, b'a', b'b'];
        sec.extend_from_slice(&build_dylink0_mem_info_section(expected));
        append_custom_section(&mut multi, "dylink.0", &sec);
        assert_eq!(parse_dylink_info(&multi).unwrap(), expected);
    }

    #[test]
    fn parse_dylink_info_rejects_missing_truncated_and_overflow() {
        let bare = wat::parse_str("(module)").unwrap();
        assert!(
            parse_dylink_info(&bare)
                .unwrap_err()
                .contains("missing dylink.0 WASM_DYLINK_MEM_INFO")
        );

        // dylink.0 present but only contains subsection kind=2 (no kind=1).
        let mut no_mem = bare.clone();
        append_custom_section(&mut no_mem, "dylink.0", &[2, 1, 0]);
        assert!(
            parse_dylink_info(&no_mem)
                .unwrap_err()
                .contains("missing dylink.0 WASM_DYLINK_MEM_INFO")
        );

        // Subsection declares length exceeding custom section bytes.
        let mut trunc_sub = bare.clone();
        append_custom_section(&mut trunc_sub, "dylink.0", &[1, 20, 0, 0]);
        assert!(
            parse_dylink_info(&trunc_sub)
                .unwrap_err()
                .contains("truncated dylink.0 subsection")
        );

        // Truncated subsection 1 payload (only 2 fields) FOLLOWED by subsection 2 MUST NOT read past end!
        let mut bleed = bare.clone();
        append_custom_section(&mut bleed, "dylink.0", &[1, 2, 16, 4, 2, 4, 1, 2, 3, 4]);
        assert!(
            parse_dylink_info(&bleed)
                .unwrap_err()
                .contains("truncated LEB128 in dylink.0 section")
        );

        // LEB128 64-bit overflow (10 bytes with top bits > 1).
        let mut leb_ovf = bare.clone();
        let mut bad_sub = vec![0x80u8; 9];
        bad_sub.push(0x02); // shift=63, low=2 -> overflow
        let mut sec = vec![1u8];
        push_uleb64(&mut sec, bad_sub.len() as u64);
        sec.extend_from_slice(&bad_sub);
        append_custom_section(&mut leb_ovf, "dylink.0", &sec);
        assert!(
            parse_dylink_info(&leb_ovf)
                .unwrap_err()
                .contains("LEB128 overflow")
        );

        // memory_alignment > u32::MAX fails closed.
        let mut bad_ma = bare.clone();
        let mut sub = Vec::new();
        push_uleb64(&mut sub, 64);
        push_uleb64(&mut sub, u64::from(u32::MAX) + 1);
        push_uleb64(&mut sub, 0);
        push_uleb64(&mut sub, 0);
        let mut sec = vec![1u8];
        push_uleb64(&mut sec, sub.len() as u64);
        sec.extend_from_slice(&sub);
        append_custom_section(&mut bad_ma, "dylink.0", &sec);
        assert!(
            parse_dylink_info(&bad_ma)
                .unwrap_err()
                .contains("invalid dylink.0 memory_alignment")
        );

        // table_alignment > u32::MAX fails closed.
        let mut bad_ta = bare;
        let mut sub = Vec::new();
        push_uleb64(&mut sub, 64);
        push_uleb64(&mut sub, 4);
        push_uleb64(&mut sub, 1);
        push_uleb64(&mut sub, u64::from(u32::MAX) + 1);
        let mut sec = vec![1u8];
        push_uleb64(&mut sec, sub.len() as u64);
        sec.extend_from_slice(&sub);
        append_custom_section(&mut bad_ta, "dylink.0", &sec);
        assert!(
            parse_dylink_info(&bad_ta)
                .unwrap_err()
                .contains("invalid dylink.0 table_alignment")
        );
    }

    #[test]
    fn alignment_math_pow2_clamp_and_table_overflow_fail_closed() {
        // Verify 2^(min(20, p2align)) bounds and exact bitmask == arithmetic ceil equivalence.
        for p2align in [0u32, 1, 3, 4, 12, 16, 20, 21, 31, 64, u32::MAX] {
            let align = 1u64 << p2align.min(20);
            assert!((1..=1_048_576).contains(&align));
            assert!(align.is_power_of_two());
            for cur in [0u64, 1, 7, 16, 4095, 4096, 65_537, 1_048_575, 1_048_576] {
                let bitmask = cur.checked_add(align - 1).unwrap() & !(align - 1);
                let arith = cur.div_ceil(align) * align;
                assert_eq!(bitmask, arith);
                assert!(bitmask >= cur && bitmask < cur + align);
                assert_eq!(bitmask % align, 0);
            }
        }
        assert_eq!(align_up_u64(0, 0), 0);
        assert_eq!(align_up_u64(13, 8), 16);
        assert_eq!(align_up_u64(17, 12), 32); // next_power_of_two(12) == 16 -> 32

        // Live table_size = u64::MAX fails closed with "table size overflow".
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let side = attach_dylink0(
            wat::parse_str("(module)").unwrap(),
            DylinkMemInfo {
                memory_size: 0,
                memory_alignment: 0,
                table_size: u64::MAX,
                table_alignment: 0,
            },
        );
        let err = guest
            .link_dylink_bytes("ovf_table", &side, &[])
            .unwrap_err();
        assert!(err.contains("table size overflow"), "got: {err}");
    }

    #[test]
    fn validate_dylink_isa_accepts_scalar_and_dual_gated_v128() {
        let scalar = wat::parse_str(
            "(module (func (export \"f\") (param i64 i64) (result i64) local.get 0 local.get 1 i64.add))",
        )
        .unwrap();
        assert_eq!(
            validate_dylink_isa(&scalar, EngineIsaPolicy::core_strict()).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            validate_dylink_isa(&scalar, EngineIsaPolicy::scientific_bundle_opt_in()).unwrap(),
            Vec::<String>::new()
        );

        // v128 via instruction + signature
        let simd_op = wat::parse_str(
            "(module (func (export \"v\") (param v128 v128) (result v128) local.get 0 local.get 1 f64x2.add))",
        )
        .unwrap();
        assert!(
            validate_dylink_isa(&simd_op, EngineIsaPolicy::core_strict())
                .unwrap_err()
                .contains("requires simd128 opt-in")
        );
        assert_eq!(
            validate_dylink_isa(&simd_op, EngineIsaPolicy::scientific_bundle_opt_in()).unwrap(),
            vec!["simd128"]
        );

        // No SIMD signature or local. The instruction alone requires opt-in.
        let only_op = wat::parse_str("(module (func v128.const i32x4 0 0 0 0 drop))").unwrap();
        assert!(validate_dylink_isa(&only_op, EngineIsaPolicy::core_strict()).is_err());
        assert_eq!(
            validate_dylink_isa(&only_op, EngineIsaPolicy::scientific_bundle_opt_in()).unwrap(),
            vec!["simd128"]
        );

        // v128 via local declaration only
        let simd_local =
            wat::parse_str("(module (func (local v128) (v128.const i32x4 1 2 3 4) local.set 0))")
                .unwrap();
        assert!(
            validate_dylink_isa(&simd_local, EngineIsaPolicy::core_strict())
                .unwrap_err()
                .contains("requires simd128 opt-in")
        );
        assert_eq!(
            validate_dylink_isa(&simd_local, EngineIsaPolicy::scientific_bundle_opt_in()).unwrap(),
            vec!["simd128"]
        );
    }

    #[test]
    fn validate_dylink_isa_rejects_non_core_wasmgc_relaxed_simd_and_exceptions() {
        // Non-core artifacts (component magic, ELF, garbage).
        for non_core in [
            WASM_COMPONENT_MAGIC.as_slice(),
            b"\x7fELF\x02\x01\x01\x00".as_slice(),
            b"not-wasm".as_slice(),
        ] {
            assert!(
                validate_dylink_isa(non_core, EngineIsaPolicy::scientific_bundle_opt_in())
                    .unwrap_err()
                    .contains("not a valid core Wasm64 module")
            );
        }

        // WasmGC struct and array types rejected even under scientific opt-in.
        let gc_struct = wat::parse_str("(module (type (struct (field i32))))").unwrap();
        assert!(
            validate_dylink_isa(&gc_struct, EngineIsaPolicy::scientific_bundle_opt_in())
                .unwrap_err()
                .contains("WasmGC types are forbidden")
        );
        let gc_array = wat::parse_str("(module (type (array i32)))").unwrap();
        assert!(
            validate_dylink_isa(&gc_array, EngineIsaPolicy::scientific_bundle_opt_in())
                .unwrap_err()
                .contains("WasmGC types are forbidden")
        );

        // relaxed-simd rejected unconditionally (even with scientific_bundle_opt_in).
        let relaxed = wat::parse_str(
            "(module (func (param v128 v128 v128) (result v128) local.get 0 local.get 1 local.get 2 f32x4.relaxed_madd))",
        )
        .unwrap();
        assert!(
            validate_dylink_isa(&relaxed, EngineIsaPolicy::scientific_bundle_opt_in())
                .unwrap_err()
                .contains("relaxed-simd instruction forbidden")
        );

        // Wasm exception-handling tags rejected unconditionally.
        let exc = wat::parse_str("(module (tag $e) (func (throw $e)))").unwrap();
        assert!(
            validate_dylink_isa(&exc, EngineIsaPolicy::scientific_bundle_opt_in())
                .unwrap_err()
                .contains("exception-handling tags are forbidden")
        );
    }

    #[test]
    fn catalog_parse_spec_available_and_resolve_order_diamond_dag() {
        let empty = DylinkBundleCatalog::empty();
        assert!(empty.is_empty());
        assert!(empty.available_names().is_empty());
        assert!(empty.available_variants().is_empty());
        assert_eq!(
            empty.parse_spec("BLAS-LAPACK"),
            ("blas_lapack".to_owned(), "scalar".to_owned())
        );
        assert!(
            empty
                .resolve_order("numpy", "scalar")
                .unwrap_err()
                .contains("no dylink bundle catalog")
        );

        let mut scalar = BTreeMap::new();
        scalar.insert("a".to_owned(), make_entry("a", "scalar", &[], &[]));
        scalar.insert("b".to_owned(), make_entry("b", "scalar", &["a"], &[]));
        scalar.insert("c".to_owned(), make_entry("c", "scalar", &["a"], &[]));
        scalar.insert("d".to_owned(), make_entry("d", "scalar", &["b", "c"], &[]));
        let mut variants = BTreeMap::new();
        variants.insert("scalar".to_owned(), scalar);
        let cat =
            DylinkBundleCatalog::from_manifest(PathBuf::from("/base"), make_manifest(variants));

        assert_eq!(
            cat.parse_spec("numpy:SIMD128"),
            ("numpy".to_owned(), "simd128".to_owned())
        );
        assert_eq!(
            cat.parse_spec("blas-lapack+scalar"),
            ("blas_lapack".to_owned(), "scalar".to_owned())
        );
        assert_eq!(
            cat.resolve_path("rel.wasm"),
            PathBuf::from("/base/rel.wasm")
        );
        assert_eq!(cat.resolve_path("/abs.wasm"), PathBuf::from("/abs.wasm"));

        let order: Vec<String> = cat
            .resolve_order("d", "scalar")
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(order, vec!["a", "b", "c", "d"]);
        assert!(
            cat.resolve_order("d", "missing")
                .unwrap_err()
                .contains("unavailable")
        );
        assert!(
            cat.resolve_order("ghost", "scalar")
                .unwrap_err()
                .contains("not present")
        );
    }

    #[test]
    fn catalog_resolve_order_rejects_self_cycle_and_two_cycle() {
        let mut scalar = BTreeMap::new();
        scalar.insert(
            "self_c".to_owned(),
            make_entry("self_c", "scalar", &["self_c"], &[]),
        );
        scalar.insert("x".to_owned(), make_entry("x", "scalar", &["y"], &[]));
        scalar.insert("y".to_owned(), make_entry("y", "scalar", &["x"], &[]));
        scalar.insert("p".to_owned(), make_entry("p", "scalar", &["q"], &[]));
        scalar.insert("q".to_owned(), make_entry("q", "scalar", &["r"], &[]));
        scalar.insert("r".to_owned(), make_entry("r", "scalar", &["p"], &[]));
        let mut variants = BTreeMap::new();
        variants.insert("scalar".to_owned(), scalar);
        let cat = DylinkBundleCatalog::from_manifest(PathBuf::from("."), make_manifest(variants));

        assert!(
            cat.resolve_order("self_c", "scalar")
                .unwrap_err()
                .contains("cyclic bundle dependency")
        );
        assert!(
            cat.resolve_order("x", "scalar")
                .unwrap_err()
                .contains("cyclic bundle dependency")
        );
        assert!(
            cat.resolve_order("p", "scalar")
                .unwrap_err()
                .contains("cyclic bundle dependency")
        );
    }

    #[test]
    fn catalog_subset_load_from_file_and_merge_from_file() {
        let tmp = tempfile::tempdir().unwrap();
        let mut scalar = BTreeMap::new();
        scalar.insert(
            "blas_lapack".to_owned(),
            make_entry("blas_lapack", "scalar", &[], &[]),
        );
        scalar.insert(
            "numpy".to_owned(),
            make_entry("numpy", "scalar", &["blas_lapack"], &[]),
        );
        scalar.insert(
            "scipy".to_owned(),
            make_entry("scipy", "scalar", &["numpy"], &[]),
        );
        let mut variants = BTreeMap::new();
        variants.insert("scalar".to_owned(), scalar);
        let main_path = tmp.path().join("dylink-scientific-bundles.json");
        fs::write(
            &main_path,
            serde_json::to_string_pretty(&make_manifest(variants)).unwrap(),
        )
        .unwrap();

        // Sibling dylink-packages.json auto-merged with '-' -> '_' normalization!
        let mut pkg_scalar = BTreeMap::new();
        pkg_scalar.insert(
            "my-pkg".to_owned(),
            make_entry("my-pkg", "scalar", &["blas-lapack"], &[]),
        );
        let mut pkg_variants = BTreeMap::new();
        pkg_variants.insert("scalar".to_owned(), pkg_scalar);
        let mut pkg_manifest = make_manifest(pkg_variants);
        pkg_manifest.schema = "parru.dylink-packages.v1".to_owned();
        fs::write(
            tmp.path().join("dylink-packages.json"),
            serde_json::to_string_pretty(&pkg_manifest).unwrap(),
        )
        .unwrap();

        let loaded = DylinkBundleCatalog::load_from_file(&main_path).unwrap();
        assert_eq!(
            loaded.available_names(),
            vec!["blas_lapack", "my_pkg", "numpy", "scipy"]
        );

        // Subset to {"numpy"} keeps transitive closure ["blas_lapack", "numpy"] and strips scipy & my_pkg.
        let keep_np: BTreeSet<String> = ["numpy".to_owned()].into_iter().collect();
        let sub = loaded.subset(&keep_np);
        assert_eq!(sub.available_names(), vec!["blas_lapack", "numpy"]);

        // Empty allowed strips all bundles.
        assert!(loaded.subset(&BTreeSet::new()).available_names().is_empty());
        assert!(DylinkBundleCatalog::empty().subset(&keep_np).is_empty());

        // Unsupported manifest schema fails closed.
        let bad_path = tmp.path().join("bad.json");
        let mut bad_m = make_manifest(BTreeMap::new());
        bad_m.schema = "parru.unknown.v99".to_owned();
        fs::write(&bad_path, serde_json::to_string(&bad_m).unwrap()).unwrap();
        assert!(
            DylinkBundleCatalog::load_from_file(&bad_path)
                .unwrap_err()
                .contains("unsupported dylink manifest schema")
        );
    }

    #[test]
    fn parse_exported_elem_slots_constant_and_pic_table_base() {
        let main_w = wat::parse_str(
            r#"
            (module
              (table i64 16 funcref)
              (func $f1 (export "f1"))
              (func $f2 (export "f2"))
              (elem (i64.const 5) func $f1 $f2))
            "#,
        )
        .unwrap();
        let slots = parse_exported_elem_slots(&main_w, 0).unwrap();
        assert_eq!(slots.get("f1"), Some(&5));
        assert_eq!(slots.get("f2"), Some(&6));

        // PIC side module using global.get $__table_base + i64.const 3.
        let pic_w = wat::parse_str(
            r#"
            (module
              (import "env" "__indirect_function_table" (table i64 0 funcref))
              (import "env" "__table_base" (global i64))
              (func $s1 (export "s1"))
              (func $s2 (export "s2"))
              (elem (i64.add (global.get 0) (i64.const 3)) func $s1 $s2))
            "#,
        )
        .unwrap();
        let pic_slots = parse_exported_elem_slots(&pic_w, 100).unwrap();
        assert_eq!(pic_slots.get("s1"), Some(&103));
        assert_eq!(pic_slots.get("s2"), Some(&104));
    }

    #[test]
    fn ffi_arg_desc_decoding_sret_scalar_types_and_mem_reads() {
        assert!(FfiArgDesc::from_bytes(&[0u8; 15]).is_none());
        let mut raw = [0u8; 16];
        raw[0..4].copy_from_slice(&ABI_STRUCT_I32.to_le_bytes());
        raw[4..8].copy_from_slice(&4u32.to_le_bytes());
        raw[8..12].copy_from_slice(&0u32.to_le_bytes()); // align 0 clamped to 1
        let d = FfiArgDesc::from_bytes(&raw).unwrap();
        assert_eq!(d.kind, ABI_STRUCT_I32);
        assert_eq!(d.size, 4);
        assert_eq!(d.align, 1);
        assert!(d.is_sret(&[], &[ValType::I64]));
        assert!(!d.is_sret(&[ValType::I32], &[ValType::I64]));
        assert!(!d.closure_sret());
        assert!(matches!(d.scalar_val_type(), Some(ValType::I32)));

        let ld = FfiArgDesc {
            kind: ABI_LONGDOUBLE,
            size: 16,
            align: 16,
        };
        assert!(ld.is_sret(&[], &[]));
        assert!(ld.closure_sret());
        assert!(ld.scalar_val_type().is_none());

        let void_d = FfiArgDesc {
            kind: ABI_VOID,
            size: 0,
            align: 1,
        };
        assert!(void_d.scalar_val_type().is_none());

        // read_scalar_arg_from_mem signed vs unsigned & OOB.
        let mut buf = [0u8; 16];
        buf[0] = 0xfe; // -2 as i8, 254 as u8
        let s8 = read_scalar_arg_from_mem(
            &buf,
            FfiArgDesc {
                kind: ABI_I8_S,
                size: 1,
                align: 1,
            },
            0,
        )
        .unwrap();
        assert_eq!(s8.1, -2);
        let u8v = read_scalar_arg_from_mem(
            &buf,
            FfiArgDesc {
                kind: ABI_I8_U,
                size: 1,
                align: 1,
            },
            0,
        )
        .unwrap();
        assert_eq!(u8v.0, 254);
        assert!(
            read_scalar_arg_from_mem(
                &buf,
                FfiArgDesc {
                    kind: ABI_I64_S,
                    size: 8,
                    align: 8,
                },
                12
            )
            .is_none()
        );
        assert!(matches!(
            coerce_int_to_val(42, 42, ValType::I32),
            Val::I32(42)
        ));
        assert!(matches!(
            coerce_int_to_val(42, 42, ValType::I64),
            Val::I64(42)
        ));
    }

    #[test]
    fn dlopen_path_hygiene_rejects_host_dirs_traversal_nul_backslash_and_windows_drive() {
        for bad in [
            "",
            "/",
            "./.",
            "/usr/lib/libc.so.6",
            "/etc/passwd",
            "/proc/self/exe",
            "/sys/kernel/notes",
            "/dev/null",
            "/bin/sh",
            "/sbin/init",
            "/var/tmp/evil.wasm",
            "/opt/lib/foo.wasm",
            "/home/user/mod.wasm",
            "/root/mod.wasm",
            "/lib64/ld-linux.so",
            "/System/Library/Frameworks/x",
            "../work/mod.wasm",
            "/work/../work/mod.wasm",
            "work/sub/..",
            "/work/mod\0.wasm",
            "/work/mod\n.wasm",
            "/work/mod\x7f.wasm",
            "work\\mod.wasm",
            "C:/work/mod.wasm",
        ] {
            assert!(
                validate_dlopen_patchfs_path(bad).is_err(),
                "expected dlopen path rejection for {bad:?}"
            );
        }
        for ok in [
            "/work/libdemo.wasm",
            "work/ext/my_mod.wasm",
            "/lib/ext.wasm",
        ] {
            assert!(
                validate_dlopen_patchfs_path(ok).is_ok(),
                "expected valid PatchFS dlopen path: {ok:?}"
            );
        }
    }

    #[test]
    fn live_wasm64_k_dso_disjoint_memory_and_table_placement() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());

        // Link 3 K-DSOs with distinct sizes and alignments (2^4=16, 2^8=256, 2^12=4096).
        // Each DSO's __wasm_call_ctors writes a distinct magic sentinel into its own
        // [__memory_base .. __memory_base + memory_size) region!
        let specs: [(&str, u64, u32, u64, u32, u32); 3] = [
            ("dso1", 100, 4, 2, 1, 0x1111_1111),
            ("dso2", 300, 8, 3, 2, 0x2222_2222),
            ("dso3", 512, 12, 1, 0, 0x3333_3333),
        ];
        let mut intervals: Vec<(u64, u64, u32)> = Vec::new();
        for &(name, mem_sz, mem_p2, tab_sz, tab_p2, sentinel) in &specs {
            let wat_src = format!(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (import "env" "__indirect_function_table" (table i64 0 funcref))
                  (import "env" "__stack_pointer" (global (mut i64)))
                  (import "env" "__memory_base" (global i64))
                  (import "env" "__table_base" (global i64))
                  (global (export "{name}_base") i64 (i64.const 0))
                  (func (export "{name}_fn") (result i32) (i32.const {sentinel}))
                  (func (export "__wasm_call_ctors")
                    (i32.store (global.get 1) (i32.const {sentinel}))))
                "#
            );
            let bytes = attach_dylink0(
                wat::parse_str(&wat_src).unwrap(),
                DylinkMemInfo {
                    memory_size: mem_sz,
                    memory_alignment: mem_p2,
                    table_size: tab_sz,
                    table_alignment: tab_p2,
                },
            );
            let receipt = guest.link_dylink_bytes(name, &bytes, &[]).unwrap();
            assert!(receipt.exported_data.contains(&format!("{name}_base")));
            let store = guest.frozen_store();
            let base = store.data().syms.exported_data_addrs[&format!("{name}_base")];
            let align = 1u64 << mem_p2.min(20);
            assert!(
                base >= 65_536,
                "{name} must be placed above main guest static region (got {base})"
            );
            assert_eq!(base % align, 0, "{name} base {base} not aligned to {align}");
            intervals.push((base, base + mem_sz, sentinel));
        }

        // Verify strict pairwise disjointness AND intact sentinels (zero cross-DSO corruption).
        for i in 0..intervals.len() {
            for j in (i + 1)..intervals.len() {
                let (s1, e1, _) = intervals[i];
                let (s2, e2, _) = intervals[j];
                assert!(
                    e1 <= s2 || e2 <= s1,
                    "overlapping DSO intervals: [{s1},{e1}) vs [{s2},{e2})"
                );
            }
        }
        let store = guest.frozen_store();
        let mem = store.data().syms.main_memory.unwrap();
        let data = mem.data(&*store);
        for &(base, _, sentinel) in &intervals {
            let off = base as usize;
            let val = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            assert_eq!(val, sentinel);
        }
    }

    #[test]
    fn live_wasm64_dylink_got_mem_got_func_and_self_import_resolution() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());

        // DSO A exports a function `dso_a_mul` and a const data symbol `dso_a_data` at offset 8.
        let dso_a = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (import "env" "__memory_base" (global i64))
                  (global (export "dso_a_data") i64 (i64.const 8))
                  (func (export "dso_a_mul") (param i64 i64) (result i64)
                    local.get 0 local.get 1 i64.mul))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 64,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        guest.link_dylink_bytes("dso_a", &dso_a, &[]).unwrap();

        // DSO B imports env.dso_a_mul, GOT.mem.dso_a_data, GOT.mem.__heap_base,
        // GOT.func.dso_a_mul, AND self-imports its own weak export `self_weak`!
        let dso_b = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (import "env" "__indirect_function_table" (table i64 0 funcref))
                  (import "env" "dso_a_mul" (func $mul (param i64 i64) (result i64)))
                  (import "env" "self_weak" (func $self_w (param i64) (result i64)))
                  (import "GOT.mem" "dso_a_data" (global $got_data (mut i64)))
                  (import "GOT.mem" "__heap_base" (global $got_heap (mut i64)))
                  (import "GOT.func" "dso_a_mul" (global $got_fn (mut i64)))
                  (func (export "self_weak") (param i64) (result i64)
                    local.get 0 i64.const 10 i64.add)
                  (func (export "check_all") (result i64)
                    (i64.add
                      (call $mul (i64.const 6) (i64.const 7))
                      (call $self_w (i64.const 5))))
                  (func (export "read_got_data") (result i64) (global.get $got_data))
                  (func (export "read_got_heap") (result i64) (global.get $got_heap))
                  (func (export "read_got_fn") (result i64) (global.get $got_fn)))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 32,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        guest.link_dylink_bytes("dso_b", &dso_b, &[]).unwrap();

        let mut store = guest.frozen_store();
        maybe_set_fuel(&mut store, 10_000_000).unwrap();
        let check_all = store.data().syms.exported_funcs["check_all"];
        let res = check_all
            .typed::<(), i64>(&mut *store)
            .unwrap()
            .call(&mut *store, ())
            .unwrap();
        assert_eq!(res, 57); // 6*7 + (5+10)

        let expected_data_addr = store.data().syms.exported_data_addrs["dso_a_data"];
        let f_data = store.data().syms.exported_funcs["read_got_data"];
        let got_data = f_data
            .typed::<(), i64>(&mut *store)
            .unwrap()
            .call(&mut *store, ())
            .unwrap() as u64;
        assert_eq!(got_data, expected_data_addr);

        let f_heap = store.data().syms.exported_funcs["read_got_heap"];
        let got_heap = f_heap
            .typed::<(), i64>(&mut *store)
            .unwrap()
            .call(&mut *store, ())
            .unwrap() as u64;
        assert!(got_heap > 0);

        let f_fn = store.data().syms.exported_funcs["read_got_fn"];
        let got_fn = f_fn
            .typed::<(), i64>(&mut *store)
            .unwrap()
            .call(&mut *store, ())
            .unwrap() as u64;
        assert!(got_fn > 0);
    }

    #[test]
    fn live_wasm64_dylink_unresolved_import_and_got_fail_closed() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let info = DylinkMemInfo {
            memory_size: 16,
            memory_alignment: 4,
            table_size: 0,
            table_alignment: 0,
        };

        let missing_env = attach_dylink0(
            wat::parse_str("(module (import \"env\" \"no_such_sym\" (func)))").unwrap(),
            info,
        );
        assert!(
            guest
                .link_dylink_bytes("m1", &missing_env, &[])
                .unwrap_err()
                .contains("unresolved import(s): env.no_such_sym")
        );

        let missing_mod = attach_dylink0(
            wat::parse_str("(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)))")
                .unwrap(),
            info,
        );
        assert!(
            guest
                .link_dylink_bytes("m2", &missing_mod, &[])
                .unwrap_err()
                .contains("unresolved import(s): wasi_snapshot_preview1.fd_write")
        );

        let missing_got_mem = attach_dylink0(
            wat::parse_str("(module (import \"GOT.mem\" \"ghost_data\" (global (mut i64))))")
                .unwrap(),
            info,
        );
        assert!(
            guest
                .link_dylink_bytes("m3", &missing_got_mem, &[])
                .unwrap_err()
                .contains("unresolved GOT slot(s): GOT.mem.ghost_data")
        );

        let missing_got_func = attach_dylink0(
            wat::parse_str("(module (import \"GOT.func\" \"ghost_fn\" (global (mut i64))))")
                .unwrap(),
            info,
        );
        assert!(
            guest
                .link_dylink_bytes("m4", &missing_got_func, &[])
                .unwrap_err()
                .contains("unresolved GOT slot(s): GOT.func.ghost_fn")
        );
    }

    #[test]
    fn live_wasm64_dylink_dlopen_self_handles_patchfs_and_traversal_denial() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());

        // 1. NULL/empty and builtin self handles return GLOBAL_SELF_DL_HANDLE (1).
        for self_name in [
            "",
            "libc",
            "libc.so.6",
            "libm",
            "sqlite355",
            "parru-linalg-scalar",
        ] {
            let (h, _) = call_guest_dlopen(&guest, self_name);
            assert_eq!(
                h, GLOBAL_SELF_DL_HANDLE,
                "expected self handle for {self_name:?}"
            );
        }
        assert_eq!(
            call_guest_dlsym(&guest, GLOBAL_SELF_DL_HANDLE, "main_add"),
            1
        );
        assert_eq!(
            call_guest_dlsym(&guest, GLOBAL_SELF_DL_HANDLE, "main_const_addr"),
            4096
        );
        assert_eq!(
            call_guest_dlsym(&guest, GLOBAL_SELF_DL_HANDLE, "missing_sym"),
            0
        );
        assert_eq!(call_guest_dlclose(&guest, GLOBAL_SELF_DL_HANDLE), 0);
        assert_eq!(call_guest_dlclose(&guest, 9999), -1);

        // 2. Stage a valid dylink.0 Wasm64 module in PatchFS under /work/mod.wasm AND ALSO
        //    under forbidden /usr/lib/evil.wasm to prove forbidden host prefixes are denied
        //    even if staged inside PatchFS!
        let valid_side = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (import "env" "__memory_base" (global i64))
                  (global (export "side_var") i64 (i64.const 16))
                  (func (export "side_fn") (result i32) (i32.const 77)))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 64,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        guest
            .write_workspace_file("/work/mod.wasm", &valid_side)
            .unwrap();
        guest
            .write_workspace_file("/usr/lib/evil.wasm", &valid_side)
            .unwrap();
        guest
            .write_workspace_file("/work/elf.so", b"\x7fELF\x02\x01\x01\x00")
            .unwrap();
        guest
            .write_workspace_file("/work/no_dylink.wasm", &wat::parse_str("(module)").unwrap())
            .unwrap();

        // /usr/lib/... and `..` traversal denied with -EPERM.
        let (rc_usr, err_usr) = call_guest_dlopen(&guest, "/usr/lib/evil.wasm");
        assert_eq!(rc_usr, -i64::from(ERR_LINUX_EPERM));
        assert!(err_usr.contains("forbidden host OS path"), "got: {err_usr}");

        let (rc_dotdot, err_dotdot) = call_guest_dlopen(&guest, "/work/../work/mod.wasm");
        assert_eq!(rc_dotdot, -i64::from(ERR_LINUX_EPERM));
        assert!(err_dotdot.contains("'..' traversal"), "got: {err_dotdot}");

        // SEC-08: unsigned guest-authored Wasm modules in PatchFS are DENIED by default!
        assert!(!guest.allow_unsigned_guest_dlopen());
        let (rc_default_deny, err_default_deny) = call_guest_dlopen(&guest, "/work/mod.wasm");
        assert_eq!(rc_default_deny, -i64::from(ERR_LINUX_EPERM));
        assert!(
            err_default_deny.contains("SEC-08") && err_default_deny.contains("disabled by default"),
            "expected SEC-08 default-deny message, got: {err_default_deny}"
        );

        // Opt in explicitly via `set_allow_unsigned_guest_dlopen(true)`.
        guest.set_allow_unsigned_guest_dlopen(true);
        assert!(guest.allow_unsigned_guest_dlopen());

        // Non-wasm ELF and missing dylink.0 denied.
        let (rc_elf, _) = call_guest_dlopen(&guest, "/work/elf.so");
        assert_eq!(rc_elf, -i64::from(ERR_LINUX_EPERM));
        let (rc_nod, _) = call_guest_dlopen(&guest, "/work/no_dylink.wasm");
        assert_eq!(rc_nod, -i64::from(ERR_LINUX_ENOEXEC));

        // Valid PatchFS dylink.0 Wasm64 module succeeds, deduplicates, and resolves via dlsym!
        let (h1, err1) = call_guest_dlopen(&guest, "/work/mod.wasm");
        assert!(
            h1 > GLOBAL_SELF_DL_HANDLE,
            "expected side handle, got {h1}: {err1}"
        );
        let (h2, _) = call_guest_dlopen(&guest, "/work/mod.wasm");
        assert_eq!(h1, h2, "identical path+sha must deduplicate handle");
        assert!(call_guest_dlsym(&guest, h1, "side_fn") > 0);
        assert!(call_guest_dlsym(&guest, h1, "side_var") >= 65_536);
        assert_eq!(call_guest_dlsym(&guest, h1, "nonexistent"), 0);
        assert_eq!(call_guest_dlclose(&guest, h1), 0);
    }

    #[test]
    fn live_wasm64_dylink_dlopen_openblas_alias_and_bundle_policy() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let cat_dir = tempfile::tempdir().unwrap();
        let blas_wasm = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (func (export "dgemm_stub") (result i32) (i32.const 1)))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 32,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        let blas_path = cat_dir.path().join("blas_scalar.wasm");
        fs::write(&blas_path, &blas_wasm).unwrap();
        let mut scalar_entry = make_entry("blas_lapack", "scalar", &[], &[]);
        scalar_entry.wasm_path = blas_path.to_string_lossy().into_owned();
        scalar_entry.wasm_size_bytes = blas_wasm.len() as u64;
        scalar_entry.wasm_sha256 = sha256_hex(&blas_wasm);

        let mut simd_entry = scalar_entry.clone();
        simd_entry.variant = "simd128".to_owned();
        simd_entry.isa_extensions = vec!["simd128".to_owned()];

        let mut variants = BTreeMap::new();
        variants.insert(
            "scalar".to_owned(),
            BTreeMap::from([("blas_lapack".to_owned(), scalar_entry)]),
        );
        variants.insert(
            "simd128".to_owned(),
            BTreeMap::from([("blas_lapack".to_owned(), simd_entry)]),
        );
        let catalog = DylinkBundleCatalog::from_manifest(
            cat_dir.path().to_path_buf(),
            make_manifest(variants),
        );

        // Configure allowed_bundles WITHOUT blas_lapack -> dlopen("openblas") fails closed!
        let only_np: BTreeSet<String> = ["numpy".to_owned()].into_iter().collect();
        guest.configure_dylink_bundles(catalog, Some(only_np), false);
        let (rc_denied, err_denied) = call_guest_dlopen(&guest, "openblas");
        assert_eq!(rc_denied, -i64::from(ERR_LINUX_EPERM));
        assert!(
            err_denied.contains("not in session allowed_bundles"),
            "got: {err_denied}"
        );

        // Permit blas_lapack -> dlopen("openblas") links blas_lapack and returns self handle!
        let allow_blas: BTreeSet<String> = ["blas_lapack".to_owned()].into_iter().collect();
        guest.update_allowed_bundles(Some(allow_blas), Some(true));
        assert!(guest.auto_link_enabled());
        let (rc_ok, err_ok) = call_guest_dlopen(&guest, "openblas");
        assert_eq!(rc_ok, GLOBAL_SELF_DL_HANDLE, "err: {err_ok}");
        assert_eq!(guest.linked_bundles(), vec!["blas_lapack"]);

        // Attempt to link simd128 variant under strict policy -> denied!
        assert!(
            guest
                .link_bundle("blas_lapack:simd128")
                .unwrap_err()
                .contains("requires simd128 opt-in")
        );
    }

    #[test]
    fn live_wasm64_dylink_bundle_sha256_tamper_rejected_before_link() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let cat_dir = tempfile::tempdir().unwrap();
        let wasm = attach_dylink0(
            wat::parse_str("(module)").unwrap(),
            DylinkMemInfo {
                memory_size: 16,
                memory_alignment: 4,
                table_size: 0,
                table_alignment: 0,
            },
        );
        let wasm_path = cat_dir.path().join("tampered.wasm");
        fs::write(&wasm_path, &wasm).unwrap();
        let zip_path = cat_dir.path().join("site.zip");
        fs::write(&zip_path, b"PK\x05\x06").unwrap();

        let mut bad_wasm = make_entry("bad_wasm", "scalar", &[], &[]);
        bad_wasm.wasm_path = wasm_path.to_string_lossy().into_owned();
        bad_wasm.wasm_sha256 = "f".repeat(64); // Mismatch!

        let mut bad_zip = make_entry("bad_zip", "scalar", &[], &[]);
        bad_zip.wasm_path = wasm_path.to_string_lossy().into_owned();
        bad_zip.wasm_sha256 = sha256_hex(&wasm);
        bad_zip.site_zip = Some(DylinkSiteZip {
            path: zip_path.to_string_lossy().into_owned(),
            mount_path: "/lib/site-packages/parru-bad-site.zip".to_owned(),
            size_bytes: 4,
            sha256: "e".repeat(64), // Mismatch!
            py_files: 1,
            data_files: 0,
        });

        let mut variants = BTreeMap::new();
        variants.insert(
            "scalar".to_owned(),
            BTreeMap::from([
                ("bad_wasm".to_owned(), bad_wasm),
                ("bad_zip".to_owned(), bad_zip),
            ]),
        );
        guest.configure_dylink_bundles(
            DylinkBundleCatalog::from_manifest(
                cat_dir.path().to_path_buf(),
                make_manifest(variants),
            ),
            None,
            false,
        );

        assert!(
            guest
                .link_bundle("bad_wasm")
                .unwrap_err()
                .contains("SHA-256 mismatch")
        );
        assert!(
            guest
                .link_bundle("bad_zip")
                .unwrap_err()
                .contains("SHA-256 mismatch")
        );
    }

    #[test]
    fn live_wasm64_dylink_extension_registration_site_zip_and_idempotence() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let cat_dir = tempfile::tempdir().unwrap();
        let wasm = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (func (export "PyInit_demo") (result i64) (i64.const 0)))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 32,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        let wasm_path = cat_dir.path().join("demo.wasm");
        fs::write(&wasm_path, &wasm).unwrap();
        let zip_bytes =
            b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        let zip_path = cat_dir.path().join("demo-site.zip");
        fs::write(&zip_path, zip_bytes).unwrap();

        let mut entry = make_entry("demo", "scalar", &[], &[]);
        entry.wasm_path = wasm_path.to_string_lossy().into_owned();
        entry.wasm_size_bytes = wasm.len() as u64;
        entry.wasm_sha256 = sha256_hex(&wasm);
        entry.extensions = vec![["demo._ext".to_owned(), "PyInit_demo".to_owned()]];
        entry.site_zip = Some(DylinkSiteZip {
            path: zip_path.to_string_lossy().into_owned(),
            mount_path: "/lib/site-packages/parru-demo-site.zip".to_owned(),
            size_bytes: zip_bytes.len() as u64,
            sha256: sha256_hex(zip_bytes),
            py_files: 1,
            data_files: 0,
        });

        let mut variants = BTreeMap::new();
        variants.insert(
            "scalar".to_owned(),
            BTreeMap::from([("demo".to_owned(), entry)]),
        );
        guest.configure_dylink_bundles(
            DylinkBundleCatalog::from_manifest(
                cat_dir.path().to_path_buf(),
                make_manifest(variants),
            ),
            None,
            false,
        );

        let r1 = guest.link_bundle("demo").unwrap();
        assert_eq!(r1.newly_linked, vec!["demo"]);
        assert_eq!(r1.all_linked, vec!["demo"]);
        assert_eq!(r1.extensions_registered, 1);
        assert_eq!(
            r1.site_zips_mounted,
            vec!["/lib/site-packages/parru-demo-site.zip"]
        );

        // Second link_bundle is idempotent (newly_linked is empty).
        let r2 = guest.link_bundle("demo").unwrap();
        assert!(r2.newly_linked.is_empty());
        assert_eq!(r2.all_linked, vec!["demo"]);
        assert_eq!(r2.extensions_registered, 0);

        // Verify mounted zip is readable through guest ROM/workspace reader.
        let mounted = guest
            .read_workspace_file("/lib/site-packages/parru-demo-site.zip")
            .unwrap();
        assert_eq!(mounted.as_slice(), zip_bytes);

        // A fresh store must see committed bundle and direct registrations,
        // exactly once each, even after repeated recoveries.
        let extension = attach_dylink0(
            wat::parse_str(
                r#"(module
              (import "env" "memory" (memory i64 0))
              (func (export "PyInit_extra") (result i64) (i64.const 0)))"#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 32,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        guest
            .link_dylink_bytes(
                "extra",
                &extension,
                &[("extra".into(), "PyInit_extra".into())],
            )
            .unwrap();
        for expected in 1..=2 {
            let mut store = guest.frozen_store();
            guest.recover_store(&mut store, None).unwrap();
            assert_eq!(guest.store_generation(), expected);
            let count = store.data().syms.exported_funcs["test_reg_ext_count"]
                .typed::<(), i32>(&*store)
                .unwrap();
            assert_eq!(count.call(&mut *store, ()).unwrap(), 2);
            assert_eq!(store.data().syms.restore_links.len(), 2);
            assert_eq!(store.data().syms.ad_hoc_modules, vec!["extra"]);
        }
        guest.config.write().unwrap().allowed_bundles = Some(BTreeSet::new());
        let err = guest
            .recover_store(&mut guest.frozen_store(), None)
            .unwrap_err();
        assert!(err.contains("restore bundle demo:scalar"), "{err}");
        assert_eq!(guest.store_generation(), 2);
        assert!(guest.eval_cell(1, "1").unwrap_err().contains("recreate"));
    }

    #[test]
    fn live_wasm64_dylink_simd128_rejected_strict_and_accepted_opt_in() {
        let simd_side = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (func (export "vadd") (param v128 v128) (result v128)
                    local.get 0 local.get 1 f64x2.add))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 16,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );

        // Under core_strict: BOTH dlopen (even with unsigned opt-in) and link_dylink_bytes fail closed!
        let (_dir1, strict_guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        strict_guest.set_allow_unsigned_guest_dlopen(true);
        strict_guest
            .write_workspace_file("/work/simd.wasm", &simd_side)
            .unwrap();
        let (rc, err) = call_guest_dlopen(&strict_guest, "/work/simd.wasm");
        assert_eq!(rc, -i64::from(ERR_LINUX_EACCES));
        assert!(err.contains("requires simd128 opt-in"), "got: {err}");
        assert!(
            strict_guest
                .link_dylink_bytes("simd", &simd_side, &[])
                .unwrap_err()
                .contains("requires simd128 opt-in")
        );

        // Under scientific_bundle_opt_in: link_dylink_bytes succeeds and tags isa_extensions!
        let (_dir2, opt_in_guest) = boot_test_guest(EngineIsaPolicy::scientific_bundle_opt_in());
        let receipt = opt_in_guest
            .link_dylink_bytes("simd", &simd_side, &[])
            .unwrap();
        assert_eq!(receipt.isa_extensions, vec!["simd128"]);
        assert!(receipt.exported_functions.contains(&"vadd".to_owned()));
    }

    #[test]
    fn live_wasm64_dylink_variant_conflict_rejected_on_relink() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::scientific_bundle_opt_in());
        let cat_dir = tempfile::tempdir().unwrap();
        let wasm = attach_dylink0(
            wat::parse_str("(module (import \"env\" \"memory\" (memory i64 0)))").unwrap(),
            DylinkMemInfo {
                memory_size: 16,
                memory_alignment: 4,
                table_size: 0,
                table_alignment: 0,
            },
        );
        let p = cat_dir.path().join("b.wasm");
        fs::write(&p, &wasm).unwrap();
        let mut s_entry = make_entry("blas_lapack", "scalar", &[], &[]);
        s_entry.wasm_path = p.to_string_lossy().into_owned();
        s_entry.wasm_sha256 = sha256_hex(&wasm);
        let mut v_entry = s_entry.clone();
        v_entry.variant = "simd128".to_owned();
        v_entry.isa_extensions = vec!["simd128".to_owned()];

        let mut variants = BTreeMap::new();
        variants.insert(
            "scalar".to_owned(),
            BTreeMap::from([("blas_lapack".to_owned(), s_entry)]),
        );
        variants.insert(
            "simd128".to_owned(),
            BTreeMap::from([("blas_lapack".to_owned(), v_entry)]),
        );
        guest.configure_dylink_bundles(
            DylinkBundleCatalog::from_manifest(
                cat_dir.path().to_path_buf(),
                make_manifest(variants),
            ),
            None,
            false,
        );

        guest.link_bundle("blas_lapack:scalar").unwrap();
        let err = guest.link_bundle("blas_lapack:simd128").unwrap_err();
        assert!(
            err.contains("already linked with variant 'scalar'"),
            "got: {err}"
        );
    }

    #[test]
    fn mailbox_nesting_separates_ffi_from_link_and_open_ownership() {
        let ancestor = Mailbox {
            addr: 1024,
            previous: 0,
            generation: 4,
            operation: OP_LINK,
        };
        let child = Mailbox {
            addr: 2048,
            previous: 1024,
            generation: 5,
            operation: OP_FFI,
        };
        for outer in [OP_LINK, OP_OPEN, OP_FFI] {
            let parent = Mailbox {
                operation: outer,
                ..ancestor
            };
            assert!(child.can_nest_under(parent));
            for inner in [OP_LINK, OP_OPEN] {
                let next = Mailbox {
                    operation: inner,
                    ..child
                };
                assert_eq!(next.can_nest_under(parent), outer == OP_FFI);
            }
        }
        assert!(
            !Mailbox {
                addr: 1024,
                ..child
            }
            .can_nest_under(ancestor)
        );
        assert!(
            !Mailbox {
                generation: 4,
                ..child
            }
            .can_nest_under(ancestor)
        );
    }

    #[test]
    fn mailbox_host_staged_link_defers_nested_opens_until_publication() {
        let (_tmp, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let mut store = guest.frozen_store();
        let mem = store.data().syms.main_memory.unwrap();
        store.data_mut().syms.mailbox_head_addr = Some(1024);
        store.data_mut().host_staged_plan = Some(Plan {
            work: VecDeque::from([Work::Batch(0, 0)]),
            ..Plan::default()
        });
        let mut step = |addr: u64, previous: u64, generation: u64, state: u32, op: Operation| {
            mem.write(&mut *store, 1024, &addr.to_le_bytes()).unwrap();
            let mut message = [0u8; 64];
            message[0..8].copy_from_slice(&previous.to_le_bytes());
            message[8..16].copy_from_slice(&generation.to_le_bytes());
            message[16..20].copy_from_slice(&op.code().to_le_bytes());
            message[20..24].copy_from_slice(&state.to_le_bytes());
            mem.write(&mut *store, addr as usize, &message).unwrap();
            let rc = drive(None, drive_mailbox(&mut store.as_context_mut(), op)).unwrap();
            let mut state_bytes = [0; 4];
            mem.read(&*store, addr as usize + 20, &mut state_bytes)
                .unwrap();
            (rc, u32::from_le_bytes(state_bytes))
        };
        let open = || Operation::Open("libc".to_owned(), 0, 0);
        let link = || Operation::Link(String::new());
        assert_eq!(step(2048, 0, 1, MB_BEGIN, link()), (0, MB_WORK));
        let rejected = (-i64::from(ERR_LINUX_EINVAL), MB_DONE);
        assert_eq!(step(3072, 2048, 2, MB_BEGIN, open()), rejected);
        assert_eq!(step(3072, 2048, 3, MB_BEGIN, link()), rejected);
        assert_eq!(step(2048, 0, 1, MB_ACK, link()), (0, MB_DONE));
        assert_eq!(
            step(3072, 0, 4, MB_BEGIN, open()),
            (GLOBAL_SELF_DL_HANDLE, MB_DONE)
        );
        assert!(store.data().host_published);
        assert!(store.data().pending.is_empty());
        assert!(!store.data().retire);
    }

    #[test]
    fn acknowledged_publication_then_failed_zip_retires_store() {
        let (_tmp, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let mut store = guest.frozen_store();
        let mem = store.data().syms.main_memory.unwrap();
        store.data_mut().syms.mailbox_head_addr = Some(1024);
        mem.write(&mut *store, 1024, &2048u64.to_le_bytes())
            .unwrap();
        let mut message = [0u8; 64];
        message[8..16].copy_from_slice(&1u64.to_le_bytes());
        message[16..20].copy_from_slice(&1u32.to_le_bytes());
        message[20..24].copy_from_slice(&MB_BEGIN.to_le_bytes());
        mem.write(&mut *store, 2048, &message).unwrap();
        store.data_mut().host_staged_plan = Some(Plan {
            work: VecDeque::from([Work::Batch(0, 0), Work::Zip(0, 0)]),
            ..Plan::default()
        });
        let step = |store: &mut Store<DynHostState>| {
            drive(
                None,
                drive_mailbox(&mut store.as_context_mut(), Operation::Link(String::new())),
            )
        };
        step(&mut store).unwrap();
        assert!(!store.data().host_published);
        mem.write(&mut *store, 2048 + 20, &MB_ACK.to_le_bytes())
            .unwrap();
        step(&mut store).unwrap();
        assert!(store.data().host_published);
        assert!(!store.data().retire);
        mem.write(&mut *store, 2048 + 20, &MB_ACK.to_le_bytes())
            .unwrap();
        mem.write(&mut *store, 2048 + 28, &(-1i32).to_le_bytes())
            .unwrap();
        assert!(step(&mut store).is_err());
        assert!(store.data().retire);
        assert!(store.data().pending.is_empty());
    }

    #[test]
    fn child_store_drop_retires_its_streams_and_isolates_parent_handles() {
        use crate::net_grpc::{GrpcStreamOpenRequest, NetworkGrpcPolicy};
        let (_parent_dir, parent) = boot_test_guest(EngineIsaPolicy::core_strict());
        let authority = "shared.parru:443";
        parent
            .set_grpc_policy(
                NetworkGrpcPolicy::host_broker()
                    .with_native_roots(false)
                    .allow_host(authority)
                    .unwrap(),
            )
            .unwrap();
        parent.register_grpc_loopback_handler(
            authority,
            Arc::new(|_, _, _| (0, "ok".into(), vec![], vec![])),
        );
        let broker = &parent.grpc_broker;
        let req = GrpcStreamOpenRequest {
            authority: authority.into(),
            path: "/svc/Echo".into(),
            use_tls: true,
            metadata: vec![],
            secret_headers: vec![],
            timeout_ms: None,
        };
        let open = || GrpcTicket::open(broker.clone(), &req).unwrap();
        let mut store = parent.frozen_store();
        let parent_handle = open().register(store.data_mut());
        let child_handle;
        {
            let (_child_dir, child) = boot_test_guest(EngineIsaPolicy::core_strict());
            let mut child_store = child.frozen_store();
            // As in spawn_child_actor, share the broker but not the handle set.
            child_store.data_mut().grpc_broker = broker.clone();
            child_handle = open().register(child_store.data_mut());
            assert_eq!(lock_unpoisoned(broker).active_stream_count(), 2);
            for (owner, foreign) in [
                (child_store.data_mut(), parent_handle),
                (store.data_mut(), child_handle),
            ] {
                assert!(owner.owned_grpc_broker(foreign).is_err());
                assert_eq!(owner.close_grpc(foreign), ERR_ENOENT);
            }
            assert_eq!(lock_unpoisoned(broker).active_stream_count(), 2);
            // Simulate an early return with no explicit close or recovery.
        }
        let owned = store.data().owned_grpc_broker(parent_handle).unwrap();
        let mut shared = lock_unpoisoned(&owned);
        assert_eq!(shared.active_stream_count(), 1);
        assert_eq!(shared.close_stream(child_handle), ERR_ENOENT);
        shared.send_frame(parent_handle, b"ok", true).unwrap();
        assert!(shared.read_frames(parent_handle, 100).unwrap().ok);
        drop(shared);
        assert_eq!(store.data_mut().close_grpc(parent_handle), 0);
    }

    #[test]
    fn grpc_ticket_and_store_recovery_retire_only_owned_handles() {
        use crate::net_grpc::{GrpcStreamOpenRequest, NetworkGrpcPolicy};
        let (_tmp, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        let authority = "loopback.parru:443";
        guest
            .set_grpc_policy(
                NetworkGrpcPolicy::host_broker()
                    .with_native_roots(false)
                    .allow_host(authority)
                    .unwrap(),
            )
            .unwrap();
        guest.register_grpc_loopback_handler(
            authority,
            Arc::new(|_, _, _| (0, "ok".to_owned(), vec![], vec![])),
        );
        let req = GrpcStreamOpenRequest {
            authority: authority.to_owned(),
            path: "/svc/Echo".into(),
            use_tls: true,
            metadata: vec![],
            secret_headers: vec![],
            timeout_ms: Some(1000),
        };
        let broker = &guest.grpc_broker;
        let open = || GrpcTicket::open(broker.clone(), &req).unwrap();
        drop(open()); // A completed blocking operation whose join was cancelled.
        assert_eq!(lock_unpoisoned(broker).active_stream_count(), 0);
        let unrelated = lock_unpoisoned(broker).open_stream(&req).unwrap();
        let mut store = guest.frozen_store();
        let closed = open().register(store.data_mut());
        assert_eq!(store.data_mut().close_grpc(closed), 0);
        assert!(store.data().open_grpc_handles.is_empty());
        let live = open().register(store.data_mut());
        assert_eq!(lock_unpoisoned(broker).active_stream_count(), 2);
        let generation = guest.store_generation();
        guest.recover_store(&mut store, None).unwrap();
        assert!(guest.store_generation() > generation);
        assert!(store.data().open_grpc_handles.is_empty());
        let mut broker = lock_unpoisoned(broker);
        assert_eq!(broker.active_stream_count(), 1);
        assert_ne!(broker.close_stream(live), 0);
        assert_eq!(broker.close_stream(unrelated), 0);
    }

    #[test]
    fn dynamic_guest_turn_fuel_channel_and_grpc_policy_controls() {
        let (_dir, guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        assert_eq!(guest.channel(), "main");
        assert!(guest.available_bundles().is_empty());
        assert!(!guest.auto_link_enabled());
        assert!(guest.fuel_enabled());
        assert_eq!(guest.turn_fuel(), DEFAULT_CPYTHON_TURN_FUEL);
        guest.set_turn_fuel(0).unwrap(); // clamped to >= 1
        assert_eq!(guest.turn_fuel(), 1);
        guest.set_turn_fuel(42_000).unwrap();
        assert_eq!(guest.turn_fuel(), 42_000);
        assert!(guest.grpc_policy_json().contains("disabled"));
    }

    #[test]
    fn dylink_config_empty_and_symbol_table_defaults() {
        let cfg = DylinkConfig::empty(EngineIsaPolicy::core_strict());
        assert!(cfg.catalog.is_empty());
        assert!(!cfg.policy.allow_scientific_v128);
        assert!(cfg.allowed_bundles.is_none());
        assert!(!cfg.auto_link);
        assert!(!cfg.allow_unsigned_guest_dlopen);

        let syms = DynSymbolTable::new(HashMap::from([("foo".to_owned(), 7)]));
        assert!(syms.dl_handles.contains_key(&GLOBAL_SELF_DL_HANDLE));
        assert_eq!(syms.func_slots.get("foo"), Some(&7));
        assert_eq!(syms.next_dl_handle, GLOBAL_SELF_DL_HANDLE + 1);
    }

    #[test]
    fn sec_06_cabi_realloc_null_fails_closed_without_writing_to_address_zero() {
        // Minimal Wasm64 guest whose `cabi_realloc` ALWAYS returns 0 (NULL / guest OOM).
        let wat = r#"
        (module
          (import "l4" "fs-open" (func $fs_open (param i64 i64 i32) (result i64)))
          (import "l4" "fs-read" (func $fs_read (param i64 i64 i64 i64)))
          (import "l4" "fs-listdir-entry" (func $fs_listdir_entry (param i64 i64 i64 i64)))
          (memory (export "memory") i64 2)
          (table (export "__indirect_function_table") i64 8 funcref)
          (global (export "__stack_pointer") (mut i64) (i64.const 65536))
          (func (export "cabi_realloc") (param i64 i64 i64 i64) (result i64)
            (i64.const 0))
          (func (export "parru:repl/session@0.2.0#eval-native") (param i64 i64 i64) (result i64)
            (i64.const 0))
          (func (export "try_fs_read") (param i64 i64 i64)
            (local $h i64)
            (local.set $h (call $fs_open (local.get 0) (local.get 1) (i32.const 0)))
            (call $fs_read (local.get $h) (i64.const 0) (i64.const 64) (local.get 2)))
          (func (export "try_listdir_entry") (param i64 i64 i64) (result i32)
            (call $fs_listdir_entry (local.get 0) (local.get 1) (i64.const 0) (local.get 2))
            (i32.load (local.get 2))))
        "#;
        let bytes = wat::parse_str(wat).unwrap();
        let engine = Engine::new(&crate::engine_config_epoch_only(
            EngineIsaPolicy::core_strict(),
        ))
        .unwrap();
        let main_mod = wasmtime::Module::new(&engine, &bytes).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut pfs = PatchFsEngine::open_duckdb(PatchFsConfig::new(dir.path().join("pfs")))
            .expect("open pfs");
        let ch = pfs.create_channel("main", AccessMode::ReadWrite).unwrap();
        let redactor = crate::secrets::SecretVault::empty("default")
            .unwrap()
            .redactor();
        let guest = DynamicCpythonGuest::instantiate(
            &engine,
            &main_mod,
            HashMap::new(),
            Arc::new(Mutex::new(pfs)),
            ch.id,
            "main",
            redactor,
            EngineIsaPolicy::core_strict(),
            Arc::new(Mutex::new(BTreeMap::new())),
        )
        .unwrap();
        guest
            .write_workspace_file("/work/hello.txt", b"non-empty-payload")
            .unwrap();

        // 1. eval_cell with non-empty code must fail closed with OutOfMemory, NOT write to addr 0!
        let err = guest.eval_cell(1, "print('hello')").unwrap_err();
        assert!(
            err.contains("OutOfMemory") || err.contains("NULL"),
            "expected OutOfMemory/NULL error, got: {err}"
        );
        {
            let store = guest.frozen_store();
            let mem = store.data().syms.main_memory.unwrap();
            assert_eq!(
                &mem.data(&*store)[0..16],
                &[0u8; 16],
                "SEC-06: address 0 must remain untouched on cabi_realloc OOM"
            );
        }

        // 2. l4.fs-read must fail closed (trap with OutOfMemory) rather than silently returning EOF!
        {
            let mut store = guest.frozen_store();
            let mem = store.data().syms.main_memory.unwrap();
            let path = b"/work/hello.txt";
            mem.write(&mut *store, 1024, path).unwrap();
            let f = store.data().syms.exported_funcs["try_fs_read"];
            let typed = f.typed::<(u64, u64, u64), ()>(&mut *store).unwrap();
            let trap = typed
                .call(&mut *store, (1024, path.len() as u64, 2048))
                .unwrap_err();
            assert!(
                format!("{trap:#}").contains("OutOfMemory"),
                "expected OutOfMemory trap on fs-read OOM, got: {trap:#}"
            );
            assert_eq!(&mem.data(&*store)[0..16], &[0u8; 16]);
        }

        // 3. l4.fs-listdir-entry must report ERR_ENOMEM instead of status=0 with NULL name!
        {
            let mut store = guest.frozen_store();
            let mem = store.data().syms.main_memory.unwrap();
            let path = b"/work";
            mem.write(&mut *store, 1024, path).unwrap();
            let f = store.data().syms.exported_funcs["try_listdir_entry"];
            let typed = f.typed::<(u64, u64, u64), i32>(&mut *store).unwrap();
            let status = typed
                .call(&mut *store, (1024, path.len() as u64, 2048))
                .unwrap();
            assert_eq!(status, ERR_ENOMEM);
            assert_eq!(&mem.data(&*store)[0..16], &[0u8; 16]);
        }
    }

    #[test]
    fn sec_08_module_cache_enforces_64_entry_lru_cap() {
        let engine = Engine::new(&crate::engine_config_epoch_only(
            EngineIsaPolicy::core_strict(),
        ))
        .unwrap();
        let wasm = wat::parse_str("(module (memory i64 1))").unwrap();
        let compiled = Arc::new(wasmtime::Module::new(&engine, &wasm).unwrap());
        let cache = Mutex::new(BTreeMap::new());
        let order = Mutex::new(VecDeque::new());

        for i in 0..MAX_DYLINK_MODULE_CACHE_ENTRIES {
            module_cache_insert(
                &cache,
                &order,
                format!("sha-{i:03}"),
                Arc::clone(&compiled),
                MAX_DYLINK_MODULE_CACHE_ENTRIES,
            );
        }
        assert_eq!(
            lock_unpoisoned(&cache).len(),
            MAX_DYLINK_MODULE_CACHE_ENTRIES
        );

        // Touch `sha-000` so it becomes most-recently-used and survives eviction.
        assert!(module_cache_get(&cache, &order, "sha-000").is_some());

        // Insert 16 more unique modules -> cache MUST stay strictly capped at 64 entries!
        for i in MAX_DYLINK_MODULE_CACHE_ENTRIES..(MAX_DYLINK_MODULE_CACHE_ENTRIES + 16) {
            module_cache_insert(
                &cache,
                &order,
                format!("sha-{i:03}"),
                Arc::clone(&compiled),
                MAX_DYLINK_MODULE_CACHE_ENTRIES,
            );
            assert!(
                lock_unpoisoned(&cache).len() <= MAX_DYLINK_MODULE_CACHE_ENTRIES,
                "module_cache exceeded MAX_DYLINK_MODULE_CACHE_ENTRIES"
            );
        }
        assert_eq!(
            lock_unpoisoned(&cache).len(),
            MAX_DYLINK_MODULE_CACHE_ENTRIES
        );
        assert!(
            lock_unpoisoned(&cache).contains_key("sha-000"),
            "recently accessed LRU entry must survive eviction"
        );
        assert!(
            !lock_unpoisoned(&cache).contains_key("sha-001"),
            "oldest untouched entry must be evicted"
        );
    }

    #[test]
    fn live_02_dylink_scientific_bundle_auto_raises_512mib_to_2gib_unless_explicitly_pinned() {
        let cat_dir = tempfile::tempdir().unwrap();
        let blas_wasm = attach_dylink0(
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 0))
                  (func (export "dgemm_stub") (result i32) (i32.const 1)))
                "#,
            )
            .unwrap(),
            DylinkMemInfo {
                memory_size: 32,
                memory_alignment: 4,
                table_size: 1,
                table_alignment: 0,
            },
        );
        let blas_path = cat_dir.path().join("blas.wasm");
        fs::write(&blas_path, &blas_wasm).unwrap();
        let mut entry = make_entry("blas_lapack", "scalar", &[], &[]);
        entry.wasm_path = blas_path.to_string_lossy().into_owned();
        entry.wasm_size_bytes = blas_wasm.len() as u64;
        entry.wasm_sha256 = sha256_hex(&blas_wasm);
        let mut variants = BTreeMap::new();
        variants.insert(
            "scalar".to_owned(),
            BTreeMap::from([("blas_lapack".to_owned(), entry)]),
        );
        let catalog = DylinkBundleCatalog::from_manifest(
            cat_dir.path().to_path_buf(),
            make_manifest(variants),
        );

        // Case 1: Default session starts at 512 MiB and auto-raises to 2 GiB when linking blas_lapack!
        let (_dir1, default_guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        assert_eq!(
            default_guest.memory_limit_bytes(),
            crate::DEFAULT_LINEAR_MEMORY_LIMIT_BYTES
        );
        default_guest.configure_dylink_bundles(catalog.clone(), None, false);
        default_guest.link_bundle("blas_lapack").unwrap();
        assert_eq!(
            default_guest.memory_limit_bytes(),
            crate::DEFAULT_SCIENTIFIC_LINEAR_MEMORY_LIMIT_BYTES
        );

        // Case 2: Explicitly pinned ceiling (256 MiB) is NOT overridden by linking blas_lapack!
        let (_dir2, pinned_guest) = boot_test_guest(EngineIsaPolicy::core_strict());
        pinned_guest
            .set_memory_limit_bytes(256 * 1024 * 1024)
            .unwrap();
        pinned_guest.configure_dylink_bundles(catalog, None, false);
        pinned_guest.link_bundle("blas_lapack").unwrap();
        assert_eq!(pinned_guest.memory_limit_bytes(), 256 * 1024 * 1024);
    }

    #[test]
    fn live_02_epoch_only_dynamic_guest_fails_loud_on_set_turn_fuel() {
        let engine = Engine::new(&crate::engine_config_epoch_only(
            EngineIsaPolicy::core_strict(),
        ))
        .unwrap();
        let main_bytes = build_minimal_wasm64_main_guest();
        let slots = parse_exported_elem_slots(&main_bytes, 0).unwrap();
        let main_mod = wasmtime::Module::new(&engine, &main_bytes).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut pfs = PatchFsEngine::open_duckdb(PatchFsConfig::new(dir.path().join("pfs")))
            .expect("open pfs");
        let ch = pfs.create_channel("main", AccessMode::ReadWrite).unwrap();
        let redactor = crate::secrets::SecretVault::empty("default")
            .unwrap()
            .redactor();
        let guest = DynamicCpythonGuest::instantiate(
            &engine,
            &main_mod,
            slots,
            Arc::new(Mutex::new(pfs)),
            ch.id,
            "main",
            redactor,
            EngineIsaPolicy::core_strict(),
            Arc::new(Mutex::new(BTreeMap::new())),
        )
        .unwrap();
        assert!(!guest.fuel_enabled());
        let err = guest.set_turn_fuel(1_000_000).unwrap_err();
        assert!(
            err.contains("epoch-only") && err.contains("new_with_fuel"),
            "expected loud epoch-only error, got: {err}"
        );
    }

    #[test]
    fn live_04_dynamic_guest_shared_patchfs_constructor_and_channel_rebind() {
        let engine = Engine::new(&crate::engine_config_epoch_only(
            EngineIsaPolicy::core_strict(),
        ))
        .unwrap();
        let main_bytes = build_minimal_wasm64_main_guest();
        let slots = parse_exported_elem_slots(&main_bytes, 0).unwrap();
        let main_mod = wasmtime::Module::new(&engine, &main_bytes).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let shared_pfs = Arc::new(Mutex::new(
            PatchFsEngine::open_duckdb(PatchFsConfig::new(dir.path().join("shared-pfs")))
                .expect("open shared pfs"),
        ));
        let redactor = crate::secrets::SecretVault::empty("default")
            .unwrap()
            .redactor();
        let guest = DynamicCpythonGuest::instantiate_with_shared_patchfs(
            &engine,
            &main_mod,
            slots,
            Arc::clone(&shared_pfs),
            "main",
            redactor,
            EngineIsaPolicy::core_strict(),
            Arc::new(Mutex::new(BTreeMap::new())),
            GuestSessionLimits::default(),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&guest.patchfs(), &shared_pfs));
        assert_eq!(guest.active_channel_name(), "main");

        // Write via guest -> immediately visible via shared_pfs, zero split-brain.
        guest
            .write_workspace_file("/work/shared.txt", b"ONE_ENGINE")
            .unwrap();
        let main_id = guest.channel_id();
        let ro_info = {
            let mut pfs = lock_unpoisoned(&shared_pfs);
            let bp = normalize_guest_byte_path("/work/shared.txt").unwrap();
            let raw = pfs
                .read_bytes(main_id, &bp, &parru_os::CancellationToken::default())
                .unwrap();
            assert_eq!(raw, b"ONE_ENGINE");
            pfs.fork_channel(main_id, "ro-view", AccessMode::ReadOnly)
                .unwrap()
        };

        // Rebind live guest to ReadOnly forked channel -> reads succeed, writes fail with EROFS.
        let rebound_id = guest.rebind_channel_by_name("ro-view").unwrap();
        assert_eq!(rebound_id, ro_info.id);
        assert_eq!(guest.active_channel_name(), "ro-view");
        assert_eq!(
            guest.read_workspace_file("/work/shared.txt").unwrap(),
            b"ONE_ENGINE"
        );
        let mut store = guest.frozen_store();
        assert_eq!(
            patchfs_host_ops::open(&mut store.data_mut().host, "/work/shared.txt".to_owned(), 1),
            i64::from(-30)
        );
    }

    #[test]
    fn x1_14_failed_side_module_placement_and_ctor_preserve_heap_table_and_registry() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut pfs = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(PatchFsConfig::new(
            dir.path(),
        ))
        .expect("open patchfs");
        let ch = pfs
            .create_channel("main", AccessMode::ReadWrite)
            .expect("create channel");
        let policy = EngineIsaPolicy::core_strict();
        let engine = Engine::new(&crate::engine_config_with_policy(policy)).expect("engine");

        // Minimal main guest with bounded table (initial=8, max=10) and alloc/free counters.
        let main_bytes = wat::parse_str(
            r#"
            (module
              (import "l4" "dlopen" (func $l4_dlopen (param i64 i64 i32 i64 i64) (result i64)))
              (import "l4" "dlsym" (func $l4_dlsym (param i64 i64 i64 i64 i64) (result i64)))
              (import "l4" "dlclose" (func $l4_dlclose (param i64) (result i32)))

              (memory (export "memory") i64 8)
              (table (export "__indirect_function_table") i64 8 10 funcref)
              (global (export "__stack_pointer") (mut i64) (i64.const 32768))
              (global $bump (mut i64) (i64.const 65536))
              (global $alloc_calls (mut i32) (i32.const 0))
              (global $free_calls (mut i32) (i32.const 0))
              (global $last_alloc_ptr (mut i64) (i64.const 0))
              (global $last_free_ptr (mut i64) (i64.const 0))

              (func $alloc (export "parru_dylink_alloc") (param $size i64) (param $align i64) (result i64)
                (local $a i64)
                (local $base i64)
                (global.set $alloc_calls (i32.add (global.get $alloc_calls) (i32.const 1)))
                (local.set $a
                  (select (local.get $align) (i64.const 16) (i64.gt_u (local.get $align) (i64.const 16))))
                (local.set $base
                  (i64.and
                    (i64.add (global.get $bump) (i64.sub (local.get $a) (i64.const 1)))
                    (i64.xor (i64.sub (local.get $a) (i64.const 1)) (i64.const -1))))
                (global.set $bump (i64.add (local.get $base) (local.get $size)))
                (global.set $last_alloc_ptr (local.get $base))
                (local.get $base))

              (func (export "parru_dylink_free") (param $ptr i64)
                (global.set $free_calls (i32.add (global.get $free_calls) (i32.const 1)))
                (global.set $last_free_ptr (local.get $ptr)))

              (func (export "cabi_realloc") (param i64 i64 i64 i64) (result i64)
                (call $alloc (local.get 3) (local.get 2)))

              (func (export "parru_register_dyn_ext") (param i64 i64 i64) (result i32)
                (i32.const 0))

              (func (export "get_alloc_calls") (result i32) (global.get $alloc_calls))
              (func (export "get_free_calls") (result i32) (global.get $free_calls))
              (func (export "get_last_alloc_ptr") (result i64) (global.get $last_alloc_ptr))
              (func (export "get_last_free_ptr") (result i64) (global.get $last_free_ptr))
            )
            "#,
        )
        .expect("parse main guest");
        let main_slots = parse_exported_elem_slots(&main_bytes, 0).expect("main slots");
        let main_mod = wasmtime::Module::new(&engine, &main_bytes).expect("compile main");
        let guest = DynamicCpythonGuest::instantiate(
            &engine,
            &main_mod,
            main_slots,
            Arc::new(Mutex::new(pfs)),
            ch.id,
            "main",
            Arc::new(Redactor::empty()),
            policy,
            Arc::new(Mutex::new(BTreeMap::new())),
        )
        .expect("instantiate guest");

        let read_i32 = |store: &mut Store<DynHostState>, name: &str| -> i32 {
            let f = store.data().syms.exported_funcs[name];
            f.typed::<(), i32>(&mut *store)
                .unwrap()
                .call(&mut *store, ())
                .unwrap()
        };
        let read_u64 = |store: &mut Store<DynHostState>, name: &str| -> u64 {
            let f = store.data().syms.exported_funcs[name];
            f.typed::<(), u64>(&mut *store)
                .unwrap()
                .call(&mut *store, ())
                .unwrap()
        };

        let mut store = guest.frozen_store();
        maybe_set_fuel(&mut store, 10_000_000).unwrap();
        let init_funcs_len = store.data().syms.exported_funcs.len();
        let init_data_len = store.data().syms.exported_data_addrs.len();
        let init_slots_len = store.data().syms.func_slots.len();
        let main_table = store.data().syms.main_table.unwrap();
        assert_eq!(main_table.size(&mut *store), 8);

        // 1. Table maximum exceeded -> preflight fails BEFORE any guest allocation or table growth!
        let simple_side = wasmtime::Module::new(
            &engine,
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 1))
                  (import "env" "__indirect_function_table" (table i64 0 funcref))
                  (import "env" "__memory_base" (global i64))
                  (import "env" "__table_base" (global i64))
                  (func (export "side_fn") (result i32) (i32.const 7))
                )
                "#,
            )
            .unwrap(),
        )
        .unwrap();
        let bad_table_max = DylinkMemInfo {
            memory_size: 4096,
            memory_alignment: 4,
            table_size: 16, // 8 + 16 = 24 > max 10
            table_alignment: 0,
        };
        {
            let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut *store);
            let err = drive(
                None,
                link_ad_hoc_side_module_on_ctx(
                    &mut ctx,
                    "oversize_table.wasm",
                    &bad_table_max,
                    &HashMap::new(),
                    &simple_side,
                    &[],
                    SideProfile {
                        ctor: true,
                        grpcio: false,
                    },
                ),
            )
            .expect_err("table max overflow must fail closed");
            assert!(err.contains("exceeds maximum"), "unexpected err: {err}");
        }
        assert_eq!(read_i32(&mut store, "get_alloc_calls"), 0);
        assert_eq!(read_i32(&mut store, "get_free_calls"), 0);
        assert_eq!(main_table.size(&mut *store), 8);
        assert_eq!(store.data().syms.exported_funcs.len(), init_funcs_len);
        assert!(!store.data().syms.exported_funcs.contains_key("side_fn"));

        // 2. Checked table_size u64 overflow -> preflight fails BEFORE any guest allocation!
        let overflow_table = DylinkMemInfo {
            memory_size: 4096,
            memory_alignment: 4,
            table_size: u64::MAX,
            table_alignment: 0,
        };
        {
            let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut *store);
            let err = drive(
                None,
                link_ad_hoc_side_module_on_ctx(
                    &mut ctx,
                    "overflow_table.wasm",
                    &overflow_table,
                    &HashMap::new(),
                    &simple_side,
                    &[],
                    SideProfile {
                        ctor: true,
                        grpcio: false,
                    },
                ),
            )
            .expect_err("table size overflow must fail closed");
            assert!(err.contains("table size overflow"), "unexpected err: {err}");
        }
        assert_eq!(read_i32(&mut store, "get_alloc_calls"), 0);
        assert_eq!(main_table.size(&mut *store), 8);

        // 3. Unresolved import -> preflight fails BEFORE guest allocation OR table growth!
        let unresolved_side = wasmtime::Module::new(
            &engine,
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 1))
                  (import "env" "missing_symbol_xyz" (func))
                  (func (export "never_registered") (result i32) (i32.const 1))
                )
                "#,
            )
            .unwrap(),
        )
        .unwrap();
        let valid_mem_info = DylinkMemInfo {
            memory_size: 4096,
            memory_alignment: 4,
            table_size: 1,
            table_alignment: 0,
        };
        {
            let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut *store);
            let err = drive(
                None,
                link_ad_hoc_side_module_on_ctx(
                    &mut ctx,
                    "unresolved.wasm",
                    &valid_mem_info,
                    &HashMap::new(),
                    &unresolved_side,
                    &[],
                    SideProfile {
                        ctor: true,
                        grpcio: false,
                    },
                ),
            )
            .expect_err("unresolved import must fail closed");
            assert!(err.contains("missing_symbol_xyz"), "unexpected err: {err}");
        }
        assert_eq!(read_i32(&mut store, "get_alloc_calls"), 0);
        assert_eq!(main_table.size(&mut *store), 8);
        assert_eq!(store.data().syms.exported_funcs.len(), init_funcs_len);
        assert_eq!(store.data().syms.exported_data_addrs.len(), init_data_len);
        assert_eq!(store.data().syms.func_slots.len(), init_slots_len);

        // 4. Post-allocation constructor trap -> frees allocated guest region AND rolls back exports!
        let trapping_ctor_side = wasmtime::Module::new(
            &engine,
            wat::parse_str(
                r#"
                (module
                  (import "env" "memory" (memory i64 1))
                  (import "env" "__indirect_function_table" (table i64 0 funcref))
                  (import "env" "__memory_base" (global i64))
                  (import "env" "__table_base" (global i64))
                  (global (export "leaked_data_sym") i64 (i64.const 16))
                  (func (export "leaked_fn_sym") (result i32) (i32.const 99))
                  (func (export "__wasm_call_ctors") (unreachable))
                )
                "#,
            )
            .unwrap(),
        )
        .unwrap();
        let mut rel_slots = HashMap::new();
        rel_slots.insert("leaked_fn_sym".to_owned(), 0u64);
        {
            let mut ctx = wasmtime::AsContextMut::as_context_mut(&mut *store);
            let err = drive(
                None,
                link_ad_hoc_side_module_on_ctx(
                    &mut ctx,
                    "trapping_ctor.wasm",
                    &valid_mem_info,
                    &rel_slots,
                    &trapping_ctor_side,
                    &[],
                    SideProfile {
                        ctor: true,
                        grpcio: false,
                    },
                ),
            )
            .expect_err("trapping ctor must fail closed");
            assert!(err.contains("__wasm_call_ctors"), "unexpected err: {err}");
        }
        assert_eq!(read_i32(&mut store, "get_alloc_calls"), 1);
        assert_eq!(read_i32(&mut store, "get_free_calls"), 1);
        assert_eq!(
            read_u64(&mut store, "get_last_free_ptr"),
            read_u64(&mut store, "get_last_alloc_ptr")
        );
        assert_eq!(store.data().syms.exported_funcs.len(), init_funcs_len);
        assert_eq!(store.data().syms.exported_data_addrs.len(), init_data_len);
        assert_eq!(store.data().syms.func_slots.len(), init_slots_len);
        assert!(
            !store
                .data()
                .syms
                .exported_funcs
                .contains_key("leaked_fn_sym")
        );
        assert!(
            !store
                .data()
                .syms
                .exported_data_addrs
                .contains_key("leaked_data_sym")
        );
        assert!(!store.data().syms.func_slots.contains_key("leaked_fn_sym"));
    }
}
