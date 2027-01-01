//! Non-POSIX, host-executed PatchFS-native virtual CLI (`#![forbid(unsafe_code)]`).
//!
//! Ruthless `uutils` POSIX-tech-debt disposition:
//! - **Adopted**: `uutils/diffutils` (`diffutilslib`, pinned git rev `6671f1b`)
//!   **strictly** for its pure in-memory byte-slice diff formatters
//!   (`unified_diff`, `context_diff`, `normal_diff`, `side_by_side_diff`).
//!   We always set `from_missing = true`, `to_missing = true`, and explicit
//!   `from_label`/`to_label` so `diffutilslib` performs **zero** host
//!   `std::fs::metadata` syscalls. `diffutilslib::cmp` (which uses
//!   `unsafe File::from_raw_fd` and `fs::metadata("/dev/null")`) and any
//!   directory walker are strictly forbidden and never called.
//! - **Ruthlessly ditched**: `uucore` (unconditional `libc` + `fluent` i18n +
//!   POSIX `xattr`/`selinux`/`procfs`/`utmp`), all `uu_*` coreutils wrappers
//!   (hardcoded `std::fs`/`std::io::stdout`), `uu_grep` (`onig_sys` C FFI +
//!   `walkdir` + `uucore`), and `findutils` (`nix` + `faccess` + `argmax` +
//!   `onig` C FFI + `walkdir` + `uucore`).
//! - **Replaced**: pure-Rust, `#![forbid(unsafe_code)]`, zero-host-`std::fs`,
//!   zero-`std::process`, zero-`std::env` implementations operating directly on
//!   `PatchFsEngine<DuckDbPatchGraph>` (`DuckDB 2.0.1 LTS` + `fjall v4`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use diffutilslib::color::ColorWhen;
use diffutilslib::params::{Format as DiffFormat, Params as DiffParams};
use globset::{GlobBuilder, GlobMatcher};
use memchr::memmem;
use parru_os::patchfs::{
    ChangeMetadata, ChannelDiffKind, ChannelId, ChannelInfo, DuckDbPatchGraph, NodeKind, NodeStat,
    PatchError, PatchErrorCode, PatchFsEngine, PatchFsPathAcl, encode_byte_path, rebase_byte_path,
};
use parru_os::{AccessMode, BytePath, CancellationToken};
use regex::bytes::RegexBuilder as BytesRegexBuilder;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

/// Maximum bytes accepted from stdin for a single virtual CLI invocation.
pub const MAX_CLI_STDIN_BYTES: usize = 16 * 1024 * 1024;
/// Maximum bytes emitted per output stream (`stdout` / `stderr`).
pub const MAX_CLI_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// Allowlisted non-POSIX virtual CLI commands routed directly to PatchFS.
pub const ALLOWED_COMMANDS: &[&str] = &[
    "diff",
    "cmp",
    "grep",
    "find",
    "cat",
    "wc",
    "head",
    "tail",
    "sort",
    "uniq",
    "cut",
    "tr",
    "nl",
    "base64",
    "sha256sum",
    "b3sum",
    "ls",
    "stat",
    "cp",
    "mv",
    "rm",
    "mkdir",
    "touch",
    "echo",
    "true",
    "false",
    "pwd",
    "patchfs",
];

const ALLOWED_BIN_PREFIXES: &[&str] = &["/bin/", "/usr/bin/", "/parru/bin/"];

/// Structured result of one virtual CLI execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CliExecOutput {
    fn ok(stdout: Vec<u8>) -> Self {
        Self::with_code(0, stdout, Vec::new())
    }

    fn with_code(exit_code: i32, stdout: Vec<u8>, stderr: Vec<u8>) -> Self {
        if stdout.len() > MAX_CLI_OUTPUT_BYTES || stderr.len() > MAX_CLI_OUTPUT_BYTES {
            return Self::output_limit();
        }
        Self {
            exit_code,
            stdout,
            stderr,
        }
    }

    fn output_limit() -> Self {
        Self {
            exit_code: 2,
            stdout: Vec::new(),
            stderr: format!("PatchFS CLI output exceeds {MAX_CLI_OUTPUT_BYTES} bytes\n")
                .into_bytes(),
        }
    }

    fn err(exit_code: i32, msg: impl Into<String>) -> Self {
        let mut s = msg.into();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        Self::with_code(exit_code, Vec::new(), s.into_bytes())
    }
}

/// Entry in the ruthless `uutils` POSIX-tech-debt disposition matrix.
#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub upstream: &'static str,
    pub decision: &'static str,
    pub reason: &'static str,
    pub parru_replacement: &'static str,
}

/// Authoritative ruthless `uutils` POSIX-tech-debt audit matrix.
pub const UUTILS_AUDIT: &[AuditEntry] = &[
    AuditEntry {
        upstream: "uutils/diffutils (diffutilslib @ 6671f1b)",
        decision: "ADOPT (pure-slice APIs only)",
        reason: "Zero uucore, zero libc/nix/onig_sys/walkdir/fluent. Setting from_missing/to_missing=true + explicit labels eliminates all host std::fs::metadata calls.",
        parru_replacement: "diff (-u/-U/-c/-C/-y/-q/-s/-i/-b/-w/-B/-r/--channel) via unified_diff/context_diff/normal_diff/side_by_side_diff",
    },
    AuditEntry {
        upstream: "uutils/diffutils::cmp & dir_diff",
        decision: "DITCH",
        reason: "cmp.rs contains unsafe File::from_raw_fd + fs::metadata(\"/dev/null\"); dir_diff walks host std::fs.",
        parru_replacement: "Pure-Rust #![forbid(unsafe_code)] cmp and PatchFS-native diff_channels traversal",
    },
    AuditEntry {
        upstream: "uutils/coreutils (uucore 0.13.0)",
        decision: "DITCH",
        reason: "Unconditionally pulls Unix libc, fluent i18n runtime, and POSIX xattr/selinux/procfs/utmp abstractions.",
        parru_replacement: "Zero uucore; direct PatchFsEngine<DuckDbPatchGraph> handlers in #![forbid(unsafe_code)] Rust",
    },
    AuditEntry {
        upstream: "uutils/coreutils (uu_* crates)",
        decision: "DITCH",
        reason: "Binaries only expose uumain hardcoded to host std::fs::File, host std::io::stdin/stdout, libc/rustix/memmap2/notify/ctrlc/rlimit.",
        parru_replacement: "Pure-Rust PatchFS-native cat, wc, head, tail, sort, uniq, cut, tr, nl, base64, sha256sum, b3sum, ls, stat, cp, mv, rm, mkdir, touch, echo, true, false, pwd",
    },
    AuditEntry {
        upstream: "uutils/grep (uu_grep 0.2.0)",
        decision: "DITCH",
        reason: "Unconditionally pulls onig/onig_sys (C library FFI), uucore (libc + fluent), and walkdir (host POSIX std::fs).",
        parru_replacement: "Pure-Rust regex (linear-time NFA/DFA, zero C FFI) + memchr::memmem + globset over PatchFS",
    },
    AuditEntry {
        upstream: "uutils/findutils (findutils 0.11.0)",
        decision: "DITCH",
        reason: "Unconditionally pulls nix (fs/user), faccess, argmax, onig C FFI, uucore, and walkdir (host POSIX std::fs).",
        parru_replacement: "DuckDB-indexed PatchFS find (list_paths/stat_path/globset/regex/-conflicts/--channel); POSIX -uid/-gid/-perm/-inum/-exec explicitly rejected",
    },
];

/// Returns the canonical allowlisted command name if `exe` is admitted.
///
/// Accepts bare `<cmd>`, `/bin/<cmd>`, `/usr/bin/<cmd>`, or `/parru/bin/<cmd>`.
/// Everything else (including `/bin/sh`, `bash`, `curl`, `chmod`, arbitrary paths)
/// returns `None` and fails closed.
pub fn command_basename(exe: &str) -> Option<&str> {
    let candidate = if let Some(rest) = ALLOWED_BIN_PREFIXES
        .iter()
        .find_map(|prefix| exe.strip_prefix(prefix))
    {
        if rest.contains('/') {
            return None;
        }
        rest
    } else if !exe.contains('/') {
        exe
    } else {
        return None;
    };
    ALLOWED_COMMANDS
        .iter()
        .copied()
        .find(|allowed| *allowed == candidate)
}

/// Returns `true` iff `exe` names an allowlisted PatchFS-native virtual command.
pub fn is_allowed_patchfs_cli(exe: &str) -> bool {
    command_basename(exe).is_some()
}

/// Returns `true` iff the command may mutate PatchFS state (requiring parent cache invalidation).
pub fn is_mutating_command(exe: &str) -> bool {
    matches!(
        command_basename(exe),
        Some("cp" | "mv" | "rm" | "mkdir" | "touch" | "patchfs")
    )
}

fn lock_unpoisoned<T>(mu: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mu.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn change_meta(cmd: &str) -> ChangeMetadata {
    ChangeMetadata {
        author: String::from("patchfs-cli"),
        run_id: String::from(concat!("parru-", env!("CARGO_PKG_VERSION"))),
        commit_message: Some(format!("cli:{cmd}")),
        metadata_json: None,
        timestamp_unix_ns: 0,
    }
}

fn display_byte_path(bp: &BytePath) -> String {
    if bp.is_root() {
        return "/".to_owned();
    }
    let encoded = encode_byte_path(bp);
    format!("/{}", String::from_utf8_lossy(&encoded))
}

fn rel_display_path(bp: &BytePath) -> String {
    let encoded = encode_byte_path(bp);
    String::from_utf8_lossy(&encoded).into_owned()
}

fn path_depth(bp: &BytePath) -> usize {
    bp.components().count()
}

fn basename_bytes(bp: &BytePath) -> &[u8] {
    bp.components().last().unwrap_or(b"")
}

/// Resolves a guest path strictly inside the virtual PatchFS namespace.
/// Collapses `.` and `..` without ever escaping virtual root `/` and rejects NUL.
pub fn resolve_patchfs_path(cwd: &str, raw: &str) -> Result<BytePath, String> {
    if cwd.as_bytes().contains(&0) || raw.as_bytes().contains(&0) {
        return Err("path contains NUL byte".to_owned());
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let seed = if raw.starts_with('/') { "" } else { cwd };
    for src in [seed, raw] {
        for seg in src.as_bytes().split(|&b| b == b'/') {
            if seg.is_empty() || seg == b"." {
                continue;
            }
            if seg == b".." {
                parts.pop();
                continue;
            }
            parts.push(seg.to_vec());
        }
    }
    BytePath::from_components(parts).map_err(|e| format!("invalid path {raw:?}: {e}"))
}

fn resolve_channel_by_name(
    pfs: &PatchFsEngine<DuckDbPatchGraph>,
    name_or_id: &str,
) -> Result<ChannelInfo, String> {
    let channels = pfs
        .list_channels()
        .map_err(|e| format!("list_channels failed: {e}"))?;
    if let Some(ch) = channels.iter().find(|c| c.name == name_or_id) {
        return Ok(ch.clone());
    }
    if let Ok(id) = name_or_id.parse::<u64>()
        && let Some(ch) = channels.iter().find(|c| c.id.get() == id)
    {
        return Ok(ch.clone());
    }
    Err(format!("unknown PatchFS channel: {name_or_id}"))
}

fn ensure_parent_dirs(
    pfs: &mut PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
    bp: &BytePath,
    cancel: &CancellationToken,
) -> Result<(), PatchError> {
    let comps: Vec<Vec<u8>> = bp.components().map(|c| c.to_vec()).collect();
    if comps.len() <= 1 {
        return Ok(());
    }
    for i in 1..comps.len() {
        let Ok(dir_bp) = BytePath::from_components(comps[..i].to_vec()) else {
            continue;
        };
        match pfs.create_directory(channel_id, &dir_bp, change_meta("mkdir-p"), cancel) {
            Ok(_) => {}
            Err(e) if e.code() == PatchErrorCode::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn make_glob(pattern: &str, case_insensitive: bool) -> Result<GlobMatcher, String> {
    GlobBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .literal_separator(false)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("invalid glob {pattern:?}: {e}"))
}

fn format_patchfs_label(display: &str, mtime_ns: i64) -> String {
    if mtime_ns == 0 {
        display.to_owned()
    } else {
        format!("{display}\tpatchfs-ns:{mtime_ns}")
    }
}

fn split_lines_inclusive(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    for pos in memchr::memchr_iter(b'\n', data) {
        out.push(&data[start..=pos]);
        start = pos + 1;
    }
    if start < data.len() {
        out.push(&data[start..]);
    }
    out
}

fn strip_eol(line: &[u8]) -> (&[u8], &[u8]) {
    if let Some(rest) = line.strip_suffix(b"\r\n") {
        (rest, b"\r\n")
    } else if let Some(rest) = line.strip_suffix(b"\n") {
        (rest, b"\n")
    } else {
        (line, b"")
    }
}

fn format_acl_err(err: PatchError) -> String {
    let label = match err.code() {
        PatchErrorCode::ReadOnly => "Read-only file system (EROFS)",
        PatchErrorCode::AccessDenied => "Permission denied (EACCES)",
        _ => "Operation not permitted",
    };
    format!("{label}: {err}")
}

fn cli_acl_err(cmd: &str, err: PatchError) -> CliExecOutput {
    CliExecOutput::err(1, format!("{cmd}: {}", format_acl_err(err)))
}

fn acl_is_readable(acl: Option<&PatchFsPathAcl>, path: &BytePath) -> bool {
    acl.is_none_or(|a| a.is_readable(path))
}

fn enforce_acl_read(
    cmd: &str,
    acl: Option<&PatchFsPathAcl>,
    path: &BytePath,
) -> Result<(), CliExecOutput> {
    if let Some(a) = acl
        && let Err(err) = a.enforce_read(path)
    {
        return Err(cli_acl_err(cmd, err));
    }
    Ok(())
}

fn enforce_acl_write(
    cmd: &str,
    acl: Option<&PatchFsPathAcl>,
    path: &BytePath,
) -> Result<(), CliExecOutput> {
    if let Some(a) = acl
        && let Err(err) = a.enforce_write(path)
    {
        return Err(cli_acl_err(cmd, err));
    }
    Ok(())
}

fn enforce_channel_writable(
    cmd: &str,
    pfs: &PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
) -> Result<(), CliExecOutput> {
    if pfs
        .get_channel(channel_id)
        .is_ok_and(|info| info.access == AccessMode::ReadOnly)
    {
        return Err(CliExecOutput::err(
            1,
            format!("{cmd}: Read-only file system (EROFS): channel is read-only"),
        ));
    }
    Ok(())
}

fn acl_allows_any_write(acl: &PatchFsPathAcl) -> bool {
    acl.default_mode().allows_write() || acl.rules().iter().any(|r| r.mode().allows_write())
}

/// Executes an allowlisted PatchFS-native virtual CLI command without a session ACL
/// (host-trusted invocations).
pub fn execute_patchfs_cli(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    argv: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    execute_patchfs_cli_with_acl(patchfs, channel_id, None, argv, cwd, stdin)
}

/// Executes an allowlisted PatchFS-native virtual CLI command while enforcing an
/// optional [`PatchFsPathAcl`] directly at every PatchFS read, listing, traversal,
/// and mutation boundary.
pub fn execute_patchfs_cli_with_acl(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    argv: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let Some(exe) = argv.first() else {
        return CliExecOutput::err(2, "missing command");
    };
    let Some(cmd) = command_basename(exe) else {
        return CliExecOutput::err(
            126,
            format!("D1: non-allowlisted command denied in Parru PatchFS CLI: {exe}"),
        );
    };
    let args = &argv[1..];
    if stdin.len() > MAX_CLI_STDIN_BYTES {
        return CliExecOutput::err(
            2,
            format!("PatchFS CLI stdin exceeds {MAX_CLI_STDIN_BYTES} bytes"),
        );
    }
    match cmd {
        "true" => CliExecOutput::ok(Vec::new()),
        "false" => CliExecOutput::with_code(1, Vec::new(), Vec::new()),
        "pwd" => {
            let norm = match resolve_patchfs_path(cwd, ".") {
                Ok(p) => display_byte_path(&p),
                Err(e) => return CliExecOutput::err(2, e),
            };
            CliExecOutput::ok(format!("{norm}\n").into_bytes())
        }
        "echo" => cmd_echo(args),
        "diff" => cmd_diff(patchfs, channel_id, acl, args, cwd, stdin),
        "cmp" => cmd_cmp(patchfs, channel_id, acl, args, cwd, stdin),
        "grep" => cmd_grep(patchfs, channel_id, acl, args, cwd, stdin),
        "find" => cmd_find(patchfs, channel_id, acl, args, cwd),
        "cat" => cmd_cat(patchfs, channel_id, acl, args, cwd, stdin),
        "nl" => cmd_nl(patchfs, channel_id, acl, args, cwd, stdin),
        "wc" => cmd_wc(patchfs, channel_id, acl, args, cwd, stdin),
        "head" => cmd_head(patchfs, channel_id, acl, args, cwd, stdin),
        "tail" => cmd_tail(patchfs, channel_id, acl, args, cwd, stdin),
        "sort" => cmd_sort(patchfs, channel_id, acl, args, cwd, stdin),
        "uniq" => cmd_uniq(patchfs, channel_id, acl, args, cwd, stdin),
        "cut" => cmd_cut(patchfs, channel_id, acl, args, cwd, stdin),
        "tr" => cmd_tr(args, stdin),
        "base64" => cmd_base64(patchfs, channel_id, acl, args, cwd, stdin),
        "sha256sum" => cmd_digest(patchfs, channel_id, acl, args, cwd, stdin, HashKind::Sha256),
        "b3sum" => cmd_digest(patchfs, channel_id, acl, args, cwd, stdin, HashKind::Blake3),
        "ls" => cmd_ls(patchfs, channel_id, acl, args, cwd),
        "stat" => cmd_stat(patchfs, channel_id, acl, args, cwd),
        "cp" => cmd_cp(patchfs, channel_id, acl, args, cwd),
        "mv" => cmd_mv(patchfs, channel_id, acl, args, cwd),
        "rm" => cmd_rm(patchfs, channel_id, acl, args, cwd),
        "mkdir" => cmd_mkdir(patchfs, channel_id, acl, args, cwd),
        "touch" => cmd_touch(patchfs, channel_id, acl, args, cwd),
        "patchfs" => cmd_patchfs(patchfs, channel_id, acl, args, cwd),
        other => CliExecOutput::err(126, format!("unsupported command: {other}")),
    }
}

fn read_input_bytes(
    pfs: &PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    cwd: &str,
    arg: &str,
    stdin: &[u8],
) -> Result<(Vec<u8>, String, i64), String> {
    if arg == "-" {
        return Ok((stdin.to_vec(), "-".to_owned(), 0));
    }
    let bp = resolve_patchfs_path(cwd, arg)?;
    if let Some(a) = acl
        && let Err(err) = a.enforce_read(&bp)
    {
        return Err(format!("{arg}: {}", format_acl_err(err)));
    }
    let cancel = CancellationToken::default();
    let st = pfs
        .stat_path(channel_id, &bp)
        .map_err(|e| format!("{arg}: {e}"))?;
    if st.kind == NodeKind::Directory {
        return Err(format!("{arg}: Is a directory"));
    }
    let data = pfs
        .read_bytes(channel_id, &bp, &cancel)
        .map_err(|e| format!("{arg}: {e}"))?;
    Ok((data, display_byte_path(&bp), st.modified_unix_ns))
}

fn cmd_echo(args: &[String]) -> CliExecOutput {
    let mut newline = true;
    let mut idx = 0;
    if args.first().is_some_and(|a| a == "-n") {
        newline = false;
        idx = 1;
    }
    let mut out = args[idx..].join(" ");
    if newline {
        out.push('\n');
    }
    CliExecOutput::ok(out.into_bytes())
}

// --- diff (powered by uutils/diffutils `diffutilslib`, pure in-memory slice APIs only) ---

fn normalize_ws_bytes(input: &[u8], ignore_all: bool, ignore_change: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for line in split_lines_inclusive(input) {
        let (body, eol) = strip_eol(line);
        if ignore_all {
            for &b in body {
                if !b.is_ascii_whitespace() {
                    out.push(b);
                }
            }
        } else if ignore_change {
            let mut in_ws = false;
            for &b in body {
                if b.is_ascii_whitespace() {
                    if !in_ws {
                        out.push(b' ');
                        in_ws = true;
                    }
                } else {
                    out.push(b);
                    in_ws = false;
                }
            }
            while out.last().is_some_and(|b| *b == b' ') {
                out.pop();
            }
        } else {
            out.extend_from_slice(body);
        }
        out.extend_from_slice(eol);
    }
    out
}

fn strip_blank_lines(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for line in split_lines_inclusive(input) {
        let (body, _) = strip_eol(line);
        if !body.is_empty() {
            out.extend_from_slice(line);
        }
    }
    out
}

#[derive(Clone, Debug)]
struct DiffOpts {
    format: DiffFormat,
    context_count: usize,
    width: usize,
    brief: bool,
    report_identical: bool,
    ignore_case: bool,
    ignore_space_change: bool,
    ignore_all_space: bool,
    ignore_blank_lines: bool,
    recursive: bool,
    labels: Vec<String>,
    channel: Option<String>,
    from_channel: Option<String>,
    to_channel: Option<String>,
    paths: Vec<String>,
}

fn parse_diff_opts(args: &[String]) -> Result<DiffOpts, String> {
    let mut opts = DiffOpts {
        format: DiffFormat::Normal,
        context_count: 3,
        width: 130,
        brief: false,
        report_identical: false,
        ignore_case: false,
        ignore_space_change: false,
        ignore_all_space: false,
        ignore_blank_lines: false,
        recursive: false,
        labels: Vec::new(),
        channel: None,
        from_channel: None,
        to_channel: None,
        paths: Vec::new(),
    };
    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if end_opts || a == "-" || !a.starts_with('-') {
            opts.paths.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a == "--unified" {
            opts.format = DiffFormat::Unified;
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix("--unified=") {
            opts.format = DiffFormat::Unified;
            opts.context_count = v
                .parse()
                .map_err(|_| format!("invalid context count: {v}"))?;
            i += 1;
            continue;
        }
        if a == "--context" {
            opts.format = DiffFormat::Context;
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix("--context=") {
            opts.format = DiffFormat::Context;
            opts.context_count = v
                .parse()
                .map_err(|_| format!("invalid context count: {v}"))?;
            i += 1;
            continue;
        }
        if a == "--side-by-side" {
            opts.format = DiffFormat::SideBySide;
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix("--width=") {
            opts.width = v.parse().map_err(|_| format!("invalid width: {v}"))?;
            i += 1;
            continue;
        }
        if a == "--brief" {
            opts.brief = true;
            i += 1;
            continue;
        }
        if a == "--report-identical-files" {
            opts.report_identical = true;
            i += 1;
            continue;
        }
        if a == "--ignore-case" {
            opts.ignore_case = true;
            i += 1;
            continue;
        }
        if a == "--ignore-space-change" {
            opts.ignore_space_change = true;
            i += 1;
            continue;
        }
        if a == "--ignore-all-space" {
            opts.ignore_all_space = true;
            i += 1;
            continue;
        }
        if a == "--ignore-blank-lines" {
            opts.ignore_blank_lines = true;
            i += 1;
            continue;
        }
        if a == "--recursive" {
            opts.recursive = true;
            i += 1;
            continue;
        }
        if a == "--label" {
            let v = args.get(i + 1).ok_or("--label requires an argument")?;
            opts.labels.push(v.clone());
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--label=") {
            opts.labels.push(v.to_owned());
            i += 1;
            continue;
        }
        if a == "--channel" {
            let v = args.get(i + 1).ok_or("--channel requires an argument")?;
            opts.channel = Some(v.clone());
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--channel=") {
            opts.channel = Some(v.to_owned());
            i += 1;
            continue;
        }
        if a == "--from-channel" {
            let v = args
                .get(i + 1)
                .ok_or("--from-channel requires an argument")?;
            opts.from_channel = Some(v.clone());
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--from-channel=") {
            opts.from_channel = Some(v.to_owned());
            i += 1;
            continue;
        }
        if a == "--to-channel" {
            let v = args.get(i + 1).ok_or("--to-channel requires an argument")?;
            opts.to_channel = Some(v.clone());
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--to-channel=") {
            opts.to_channel = Some(v.to_owned());
            i += 1;
            continue;
        }
        if a == "-U" || a == "-C" || a == "-W" {
            let v = args
                .get(i + 1)
                .ok_or_else(|| format!("{a} requires a numeric argument"))?;
            let n: usize = v.parse().map_err(|_| format!("invalid integer: {v}"))?;
            if a == "-U" {
                opts.format = DiffFormat::Unified;
                opts.context_count = n;
            } else if a == "-C" {
                opts.format = DiffFormat::Context;
                opts.context_count = n;
            } else {
                opts.width = n.max(1);
            }
            i += 2;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-U") {
            opts.format = DiffFormat::Unified;
            opts.context_count = rest
                .parse()
                .map_err(|_| format!("invalid context count: {rest}"))?;
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-C") {
            opts.format = DiffFormat::Context;
            opts.context_count = rest
                .parse()
                .map_err(|_| format!("invalid context count: {rest}"))?;
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-W") {
            opts.width = rest
                .parse::<usize>()
                .map_err(|_| format!("invalid width: {rest}"))?
                .max(1);
            i += 1;
            continue;
        }
        for ch in a[1..].chars() {
            match ch {
                'u' => opts.format = DiffFormat::Unified,
                'c' => opts.format = DiffFormat::Context,
                'y' => opts.format = DiffFormat::SideBySide,
                'q' => opts.brief = true,
                's' => opts.report_identical = true,
                'i' => opts.ignore_case = true,
                'b' => opts.ignore_space_change = true,
                'w' => opts.ignore_all_space = true,
                'B' => opts.ignore_blank_lines = true,
                'r' => opts.recursive = true,
                other => return Err(format!("diff: unsupported option -{other}")),
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn run_diffutils_pair(
    left: &[u8],
    right: &[u8],
    left_label: &str,
    right_label: &str,
    left_mtime_ns: i64,
    right_mtime_ns: i64,
    opts: &DiffOpts,
) -> (Vec<u8>, bool) {
    let mut lhs_owned;
    let mut rhs_owned;
    let mut lhs: &[u8] = left;
    let mut rhs: &[u8] = right;
    if opts.ignore_all_space || opts.ignore_space_change {
        lhs_owned = normalize_ws_bytes(lhs, opts.ignore_all_space, opts.ignore_space_change);
        rhs_owned = normalize_ws_bytes(rhs, opts.ignore_all_space, opts.ignore_space_change);
        lhs = &lhs_owned;
        rhs = &rhs_owned;
    }
    if opts.ignore_blank_lines {
        lhs_owned = strip_blank_lines(lhs);
        rhs_owned = strip_blank_lines(rhs);
        lhs = &lhs_owned;
        rhs = &rhs_owned;
    }
    let eq = if opts.ignore_case {
        lhs.eq_ignore_ascii_case(rhs)
    } else {
        lhs == rhs
    };
    if eq {
        if opts.report_identical {
            return (
                format!("Files {left_label} and {right_label} are identical\n").into_bytes(),
                false,
            );
        }
        return (Vec::new(), false);
    }
    if opts.brief {
        return (
            format!("Files {left_label} and {right_label} differ\n").into_bytes(),
            true,
        );
    }
    let from_lbl = opts
        .labels
        .first()
        .cloned()
        .unwrap_or_else(|| format_patchfs_label(left_label, left_mtime_ns));
    let to_lbl = opts
        .labels
        .get(1)
        .cloned()
        .unwrap_or_else(|| format_patchfs_label(right_label, right_mtime_ns));
    // CRITICAL: ALWAYS set `from_missing = true`, `to_missing = true`, and explicit
    // `from_label` / `to_label` so `diffutilslib` performs ZERO host `std::fs::metadata` syscalls.
    let params = DiffParams {
        executable: OsString::from("diff"),
        from: OsString::from(left_label),
        to: OsString::from(right_label),
        format: opts.format,
        context_count: opts.context_count,
        report_identical_files: opts.report_identical,
        brief: false,
        width: opts.width.max(1),
        color: ColorWhen::Never,
        ignore_case: opts.ignore_case,
        from_missing: true,
        to_missing: true,
        from_label: Some(OsString::from(from_lbl)),
        to_label: Some(OsString::from(to_lbl)),
        ..DiffParams::default()
    };
    let out = match opts.format {
        DiffFormat::Unified => diffutilslib::unified_diff(lhs, rhs, &params),
        DiffFormat::Context => diffutilslib::context_diff(lhs, rhs, &params),
        DiffFormat::SideBySide => {
            let mut buf = Vec::new();
            let _ = diffutilslib::side_by_side_diff(lhs, rhs, &mut buf, &params);
            buf
        }
        _ => diffutilslib::normal_diff(lhs, rhs, &params).0,
    };
    let differed = !out.is_empty();
    (out, differed)
}

/// Only a missing stat can mean "absent". Losing a blob after a successful
/// stat is always an error, even when its peer is an empty file.
fn compare_channel_path(
    pfs: &PatchFsEngine<DuckDbPatchGraph>,
    base: &ChannelInfo,
    branch: &ChannelInfo,
    path: &BytePath,
    expected: Option<ChannelDiffKind>,
    opts: &DiffOpts,
) -> Result<(Vec<u8>, bool), String> {
    let display = display_byte_path(path);
    let side = |ch: &ChannelInfo| -> Result<Option<NodeStat>, String> {
        match pfs.stat_path(ch.id, path) {
            Ok(st) => Ok(Some(st)),
            Err(e) if e.code() == PatchErrorCode::NotFound => Ok(None),
            Err(e) => Err(format!("diff: {}:{display}: {e}", ch.name)),
        }
    };
    let left = side(base)?;
    let right = side(branch)?;
    let kind = match (&left, &right) {
        (None, None) => return Err(format!("diff: {display} not found in either channel")),
        (None, Some(_)) => ChannelDiffKind::Added,
        (Some(_), None) => ChannelDiffKind::Deleted,
        (Some(_), Some(_)) => ChannelDiffKind::Modified,
    };
    if expected.is_some_and(|want| want != kind) {
        return Err(format!("diff: inconsistent channel metadata for {display}"));
    }
    let read = |ch: &ChannelInfo, st: Option<&NodeStat>| -> Result<(Vec<u8>, i64), String> {
        let Some(st) = st else {
            return Ok((Vec::new(), 0));
        };
        if st.kind == NodeKind::Directory {
            return Ok((Vec::new(), st.modified_unix_ns));
        }
        let data = pfs
            .read_bytes(ch.id, path, &CancellationToken::default())
            .map_err(|e| format!("diff: {}:{display}: {e}", ch.name))?;
        Ok((data, st.modified_unix_ns))
    };
    let (lhs, lm) = read(base, left.as_ref())?;
    let (rhs, rm) = read(branch, right.as_ref())?;
    let left_kind = left.as_ref().map(|st| st.kind);
    let right_kind = right.as_ref().map(|st| st.kind);
    let (mut out, differed) = run_diffutils_pair(
        &lhs,
        &rhs,
        &format!("{}:{display}", base.name),
        &format!("{}:{display}", branch.name),
        lm,
        rm,
        opts,
    );
    if !differed && left_kind != right_kind {
        out.clear();
        match kind {
            ChannelDiffKind::Added => writeln!(out, "Only in {}: {display}", branch.name),
            ChannelDiffKind::Deleted => writeln!(out, "Only in {}: {display}", base.name),
            ChannelDiffKind::Modified => writeln!(out, "File types differ: {display}"),
        }
        .map_err(|e| e.to_string())?;
        return Ok((out, true));
    }
    Ok((out, differed))
}

fn cmd_diff(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let opts = match parse_diff_opts(args) {
        Ok(o) => o,
        Err(e) => return CliExecOutput::err(2, e),
    };
    let pfs = lock_unpoisoned(patchfs);
    // PatchFS-native cross-channel diff mode (`--channel <other>` or `--from-channel A --to-channel B`).
    if opts.channel.is_some() || opts.from_channel.is_some() || opts.to_channel.is_some() {
        let base_ch = if let Some(ref name) = opts.from_channel {
            match resolve_channel_by_name(&pfs, name) {
                Ok(c) => c,
                Err(e) => return CliExecOutput::err(2, e),
            }
        } else {
            match pfs.get_channel(channel_id) {
                Ok(c) => c,
                Err(e) => return CliExecOutput::err(2, format!("get_channel: {e}")),
            }
        };
        let target_name = opts.to_channel.as_deref().or(opts.channel.as_deref());
        let branch_ch = match target_name {
            Some(name) => match resolve_channel_by_name(&pfs, name) {
                Ok(c) => c,
                Err(e) => return CliExecOutput::err(2, e),
            },
            None => return CliExecOutput::err(2, "diff: --to-channel or --channel required"),
        };
        if opts.paths.len() == 1 {
            let bp = match resolve_patchfs_path(cwd, &opts.paths[0]) {
                Ok(p) => p,
                Err(e) => return CliExecOutput::err(2, e),
            };
            if let Err(out) = enforce_acl_read("diff", acl, &bp) {
                return out;
            }
            return match compare_channel_path(&pfs, &base_ch, &branch_ch, &bp, None, &opts) {
                Ok((out, differed)) => {
                    CliExecOutput::with_code(i32::from(differed), out, Vec::new())
                }
                Err(e) => CliExecOutput::err(2, e),
            };
        }
        if !opts.paths.is_empty() {
            return CliExecOutput::err(2, "diff: --channel accepts at most one path");
        }
        let entries = match pfs.diff_channels(base_ch.id, branch_ch.id) {
            Ok(e) => e,
            Err(e) => return CliExecOutput::err(2, format!("diff_channels: {e}")),
        };
        let mut out = Vec::new();
        let mut differed = false;
        for entry in entries {
            if !acl_is_readable(acl, &entry.path) {
                continue;
            }
            let (chunk, d) = match compare_channel_path(
                &pfs,
                &base_ch,
                &branch_ch,
                &entry.path,
                Some(entry.kind),
                &opts,
            ) {
                Ok(pair) => pair,
                Err(e) => return CliExecOutput::err(2, e),
            };
            if d {
                differed = true;
            }
            out.extend_from_slice(&chunk);
            if out.len() > MAX_CLI_OUTPUT_BYTES {
                return CliExecOutput::output_limit();
            }
        }
        return CliExecOutput::with_code(i32::from(differed), out, Vec::new());
    }

    if opts.paths.len() != 2 {
        return CliExecOutput::err(2, "diff: expected 2 operands (or --channel <name>)");
    }
    let left_arg = &opts.paths[0];
    let right_arg = &opts.paths[1];
    if opts.recursive && left_arg != "-" && right_arg != "-" {
        let lp = match resolve_patchfs_path(cwd, left_arg) {
            Ok(p) => p,
            Err(e) => return CliExecOutput::err(2, e),
        };
        let rp = match resolve_patchfs_path(cwd, right_arg) {
            Ok(p) => p,
            Err(e) => return CliExecOutput::err(2, e),
        };
        if let Err(out) = enforce_acl_read("diff", acl, &lp) {
            return out;
        }
        if let Err(out) = enforce_acl_read("diff", acl, &rp) {
            return out;
        }
        let lstat = pfs.stat_path(channel_id, &lp);
        let rstat = pfs.stat_path(channel_id, &rp);
        if matches!(lstat, Ok(ref s) if s.kind == NodeKind::Directory)
            && matches!(rstat, Ok(ref s) if s.kind == NodeKind::Directory)
        {
            return diff_dirs_patchfs(&pfs, channel_id, acl, &lp, &rp, &opts);
        }
    }
    let (lhs, llabel, lm) = match read_input_bytes(&pfs, channel_id, acl, cwd, left_arg, stdin) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("diff: {e}")),
    };
    let (rhs, rlabel, rm) = match read_input_bytes(&pfs, channel_id, acl, cwd, right_arg, stdin) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("diff: {e}")),
    };
    let (out, differed) = run_diffutils_pair(&lhs, &rhs, &llabel, &rlabel, lm, rm, &opts);
    CliExecOutput::with_code(i32::from(differed), out, Vec::new())
}

fn diff_dirs_patchfs(
    pfs: &PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    lp: &BytePath,
    rp: &BytePath,
    opts: &DiffOpts,
) -> CliExecOutput {
    let cancel = CancellationToken::default();
    let lprefix = encode_byte_path(lp);
    let rprefix = encode_byte_path(rp);
    let mut lmap: BTreeMap<Vec<u8>, NodeStat> = BTreeMap::new();
    let mut rmap: BTreeMap<Vec<u8>, NodeStat> = BTreeMap::new();
    let llist = match pfs.list_paths(channel_id, Some(lp)) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("diff: {e}")),
    };
    let rlist = match pfs.list_paths(channel_id, Some(rp)) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("diff: {e}")),
    };
    for st in llist {
        if st.path != *lp && acl_is_readable(acl, &st.path) {
            let full = encode_byte_path(&st.path);
            let rel = full
                .strip_prefix(lprefix.as_slice())
                .map(|b| b.strip_prefix(b"/").unwrap_or(b))
                .unwrap_or(&full)
                .to_vec();
            lmap.insert(rel, st);
        }
    }
    for st in rlist {
        if st.path != *rp && acl_is_readable(acl, &st.path) {
            let full = encode_byte_path(&st.path);
            let rel = full
                .strip_prefix(rprefix.as_slice())
                .map(|b| b.strip_prefix(b"/").unwrap_or(b))
                .unwrap_or(&full)
                .to_vec();
            rmap.insert(rel, st);
        }
    }
    let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    keys.extend(lmap.keys().cloned());
    keys.extend(rmap.keys().cloned());
    let mut out = Vec::new();
    let mut differed = false;
    for k in keys {
        let kstr = String::from_utf8_lossy(&k);
        match (lmap.get(&k), rmap.get(&k)) {
            (Some(ls), Some(rs)) => {
                if ls.kind != rs.kind {
                    differed = true;
                    let _ = writeln!(out, "File types differ: {kstr}");
                    if out.len() > MAX_CLI_OUTPUT_BYTES {
                        return CliExecOutput::output_limit();
                    }
                    continue;
                }
                if ls.kind == NodeKind::Directory {
                    continue;
                }
                let lhs = match pfs.read_bytes(channel_id, &ls.path, &cancel) {
                    Ok(data) => data,
                    Err(e) => {
                        return CliExecOutput::err(
                            2,
                            format!("diff: {}: {e}", display_byte_path(&ls.path)),
                        );
                    }
                };
                let rhs = match pfs.read_bytes(channel_id, &rs.path, &cancel) {
                    Ok(data) => data,
                    Err(e) => {
                        return CliExecOutput::err(
                            2,
                            format!("diff: {}: {e}", display_byte_path(&rs.path)),
                        );
                    }
                };
                let (chunk, d) = run_diffutils_pair(
                    &lhs,
                    &rhs,
                    &display_byte_path(&ls.path),
                    &display_byte_path(&rs.path),
                    ls.modified_unix_ns,
                    rs.modified_unix_ns,
                    opts,
                );
                if d {
                    differed = true;
                }
                out.extend_from_slice(&chunk);
            }
            (Some(_), None) => {
                differed = true;
                out.extend_from_slice(
                    format!("Only in {}: {kstr}\n", display_byte_path(lp)).as_bytes(),
                );
            }
            (None, Some(_)) => {
                differed = true;
                out.extend_from_slice(
                    format!("Only in {}: {kstr}\n", display_byte_path(rp)).as_bytes(),
                );
            }
            (None, None) => {}
        }
        if out.len() > MAX_CLI_OUTPUT_BYTES {
            return CliExecOutput::output_limit();
        }
    }
    CliExecOutput::with_code(i32::from(differed), out, Vec::new())
}

// --- cmp (pure-Rust non-POSIX byte comparison; replaces diffutilslib::cmp) ---

fn cmd_cmp(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut silent = false;
    let mut verbose = false;
    let mut max_bytes: Option<usize> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-s" | "--silent" | "--quiet" => silent = true,
            "-l" | "--verbose" => verbose = true,
            "-n" => {
                let Some(v) = args.get(i + 1) else {
                    return CliExecOutput::err(2, "cmp: -n requires an integer");
                };
                match v.parse::<usize>() {
                    Ok(n) => max_bytes = Some(n),
                    Err(_) => return CliExecOutput::err(2, format!("cmp: invalid count {v}")),
                }
                i += 1;
            }
            "--" => {
                paths.extend(args[i + 1..].iter().cloned());
                break;
            }
            s if s != "-" && s.starts_with('-') => {
                return CliExecOutput::err(2, format!("cmp: unsupported option {s}"));
            }
            _ => paths.push(a.clone()),
        }
        i += 1;
    }
    if paths.len() != 2 {
        return CliExecOutput::err(2, "cmp: expected 2 operands");
    }
    let pfs = lock_unpoisoned(patchfs);
    let (lhs, llabel, _) = match read_input_bytes(&pfs, channel_id, acl, cwd, &paths[0], stdin) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("cmp: {e}")),
    };
    let (rhs, rlabel, _) = match read_input_bytes(&pfs, channel_id, acl, cwd, &paths[1], stdin) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("cmp: {e}")),
    };
    let lhs = max_bytes.map_or(lhs.as_slice(), |n| &lhs[..lhs.len().min(n)]);
    let rhs = max_bytes.map_or(rhs.as_slice(), |n| &rhs[..rhs.len().min(n)]);
    let common = lhs.len().min(rhs.len());
    let mut line = 1usize;
    let mut out = String::new();
    let mut differed = false;
    for idx in 0..common {
        if lhs[idx] != rhs[idx] {
            differed = true;
            if silent {
                return CliExecOutput::with_code(1, Vec::new(), Vec::new());
            }
            if verbose {
                let _ = writeln!(out, "{} {:o} {:o}", idx + 1, lhs[idx], rhs[idx]);
                if out.len() > MAX_CLI_OUTPUT_BYTES {
                    return CliExecOutput::output_limit();
                }
            } else {
                let _ = writeln!(
                    out,
                    "{llabel} {rlabel} differ: byte {}, line {line}",
                    idx + 1
                );
                return CliExecOutput::with_code(1, out.into_bytes(), Vec::new());
            }
        }
        if lhs[idx] == b'\n' {
            line += 1;
        }
    }
    if lhs.len() != rhs.len() {
        differed = true;
        if !silent {
            let shorter = if lhs.len() < rhs.len() {
                &llabel
            } else {
                &rlabel
            };
            let msg = format!("cmp: EOF on {shorter} after byte {common}\n");
            return CliExecOutput::with_code(1, out.into_bytes(), msg.into_bytes());
        }
    }
    CliExecOutput::with_code(i32::from(differed), out.into_bytes(), Vec::new())
}

// --- grep (pure-Rust regex + memchr + globset over PatchFS; zero onig_sys/walkdir) ---

enum GrepMatcher {
    Regex(regex::bytes::Regex),
    Fixed {
        needle: Vec<u8>,
        ignore_case: bool,
        word: bool,
        line_exact: bool,
    },
}

impl GrepMatcher {
    fn find_all(&self, line: &[u8]) -> Vec<(usize, usize)> {
        match self {
            Self::Regex(re) => re.find_iter(line).map(|m| (m.start(), m.end())).collect(),
            Self::Fixed {
                needle,
                ignore_case,
                word,
                line_exact,
            } => {
                if needle.is_empty() {
                    return if *line_exact && !line.is_empty() {
                        Vec::new()
                    } else {
                        vec![(0, 0)]
                    };
                }
                if *line_exact {
                    let matched = if *ignore_case {
                        line.eq_ignore_ascii_case(needle)
                    } else {
                        line == needle.as_slice()
                    };
                    return if matched {
                        vec![(0, line.len())]
                    } else {
                        Vec::new()
                    };
                }
                let hay_owned;
                let ndl_owned;
                let (hay, ndl): (&[u8], &[u8]) = if *ignore_case {
                    hay_owned = line.to_ascii_lowercase();
                    ndl_owned = needle.to_ascii_lowercase();
                    (&hay_owned, &ndl_owned)
                } else {
                    (line, needle.as_slice())
                };
                let finder = memmem::Finder::new(ndl);
                let mut hits = Vec::new();
                let mut offset = 0;
                while let Some(pos) = finder.find(&hay[offset..]) {
                    let start = offset + pos;
                    let end = start + ndl.len();
                    let word_ok = if *word {
                        let left_ok = start == 0 || !is_word_byte(line[start - 1]);
                        let right_ok = end == line.len() || !is_word_byte(line[end]);
                        left_ok && right_ok
                    } else {
                        true
                    };
                    if word_ok {
                        hits.push((start, end));
                    }
                    offset = end.max(start + 1);
                    if offset > hay.len() {
                        break;
                    }
                }
                hits
            }
        }
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn cmd_grep(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut fixed = false;
    let mut ignore_case = false;
    let mut invert = false;
    let mut line_num = false;
    let mut count_only = false;
    let mut files_with_matches = false;
    let mut files_without_matches = false;
    let mut only_matching = false;
    let mut force_filename = false;
    let mut no_filename = false;
    let mut quiet = false;
    let mut word = false;
    let mut line_exact = false;
    let mut recursive = false;
    let mut after_ctx = 0usize;
    let mut before_ctx = 0usize;
    let mut max_count: Option<usize> = None;
    let mut patterns: Vec<String> = Vec::new();
    let mut includes: Vec<GlobMatcher> = Vec::new();
    let mut excludes: Vec<GlobMatcher> = Vec::new();
    let mut channel_override: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    let mut end_opts = false;
    while i < args.len() {
        let a = &args[i];
        if end_opts || a == "-" || !a.starts_with('-') {
            positionals.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a == "--channel" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, "grep: --channel requires an argument");
            };
            channel_override = Some(v.clone());
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--channel=") {
            channel_override = Some(v.to_owned());
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix("--include=") {
            match make_glob(v, false) {
                Ok(g) => includes.push(g),
                Err(e) => return CliExecOutput::err(2, format!("grep: {e}")),
            }
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix("--exclude=") {
            match make_glob(v, false) {
                Ok(g) => excludes.push(g),
                Err(e) => return CliExecOutput::err(2, format!("grep: {e}")),
            }
            i += 1;
            continue;
        }
        if a == "-e" || a == "-A" || a == "-B" || a == "-C" || a == "-m" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, format!("grep: {a} requires an argument"));
            };
            match a.as_str() {
                "-e" => patterns.push(v.clone()),
                "-A" => match v.parse() {
                    Ok(n) => after_ctx = n,
                    Err(_) => return CliExecOutput::err(2, format!("grep: invalid -A {v}")),
                },
                "-B" => match v.parse() {
                    Ok(n) => before_ctx = n,
                    Err(_) => return CliExecOutput::err(2, format!("grep: invalid -B {v}")),
                },
                "-C" => match v.parse::<usize>() {
                    Ok(n) => {
                        before_ctx = n;
                        after_ctx = n;
                    }
                    Err(_) => return CliExecOutput::err(2, format!("grep: invalid -C {v}")),
                },
                "-m" => match v.parse() {
                    Ok(n) => max_count = Some(n),
                    Err(_) => return CliExecOutput::err(2, format!("grep: invalid -m {v}")),
                },
                _ => {}
            }
            i += 2;
            continue;
        }
        let mut chars = a[1..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                'E' => fixed = false,
                'F' => fixed = true,
                'i' => ignore_case = true,
                'v' => invert = true,
                'n' => line_num = true,
                'c' => count_only = true,
                'l' => files_with_matches = true,
                'L' => files_without_matches = true,
                'o' => only_matching = true,
                'H' => force_filename = true,
                'h' => no_filename = true,
                'q' => quiet = true,
                'w' => word = true,
                'x' => line_exact = true,
                'r' | 'R' => recursive = true,
                'e' => {
                    let rest: String = chars.collect();
                    if rest.is_empty() {
                        let Some(v) = args.get(i + 1) else {
                            return CliExecOutput::err(2, "grep: -e requires pattern");
                        };
                        patterns.push(v.clone());
                        i += 1;
                    } else {
                        patterns.push(rest);
                    }
                    break;
                }
                'A' | 'B' | 'C' | 'm' => {
                    let rest: String = chars.collect();
                    let val = if rest.is_empty() {
                        i += 1;
                        match args.get(i) {
                            Some(v) => v.as_str(),
                            None => return CliExecOutput::err(2, format!("grep: -{ch} needs N")),
                        }
                    } else {
                        rest.as_str()
                    };
                    let Ok(n) = val.parse::<usize>() else {
                        return CliExecOutput::err(2, format!("grep: invalid -{ch} {val}"));
                    };
                    match ch {
                        'A' => after_ctx = n,
                        'B' => before_ctx = n,
                        'C' => {
                            before_ctx = n;
                            after_ctx = n;
                        }
                        'm' => max_count = Some(n),
                        _ => {}
                    }
                    break;
                }
                other => {
                    return CliExecOutput::err(2, format!("grep: unsupported option -{other}"));
                }
            }
        }
        i += 1;
    }

    if patterns.is_empty() {
        if positionals.is_empty() {
            return CliExecOutput::err(2, "grep: missing pattern");
        }
        patterns.push(positionals.remove(0));
    }

    let matchers: Vec<GrepMatcher> = if fixed {
        patterns
            .into_iter()
            .map(|p| GrepMatcher::Fixed {
                needle: p.into_bytes(),
                ignore_case,
                word,
                line_exact,
            })
            .collect()
    } else {
        let joined = patterns
            .iter()
            .map(|p| format!("(?:{p})"))
            .collect::<Vec<_>>()
            .join("|");
        let wrapped = if line_exact {
            format!("^(?:{joined})$")
        } else if word {
            format!(r"\b(?:{joined})\b")
        } else {
            joined
        };
        match BytesRegexBuilder::new(&wrapped)
            .case_insensitive(ignore_case)
            .build()
        {
            Ok(re) => vec![GrepMatcher::Regex(re)],
            Err(e) => return CliExecOutput::err(2, format!("grep: invalid regex: {e}")),
        }
    };

    let pfs = lock_unpoisoned(patchfs);
    let target_ch = match channel_override.as_deref() {
        Some(name) => match resolve_channel_by_name(&pfs, name) {
            Ok(c) => c.id,
            Err(e) => return CliExecOutput::err(2, format!("grep: {e}")),
        },
        None => channel_id,
    };

    let mut targets: Vec<(String, Vec<u8>)> = Vec::new();
    let cancel = CancellationToken::default();
    let collect_dir_targets =
        |dir_bp: &BytePath, targets: &mut Vec<(String, Vec<u8>)>| -> Result<(), CliExecOutput> {
            enforce_acl_read("grep", acl, dir_bp)?;
            let prefix = if dir_bp.is_root() { None } else { Some(dir_bp) };
            if let Some(a) = acl {
                let entries = pfs
                    .with_acl(a)
                    .list_paths(target_ch, prefix)
                    .map_err(|e| CliExecOutput::err(2, format!("grep: {e}")))?;
                for st in entries {
                    if st.kind != NodeKind::ByteStream {
                        continue;
                    }
                    let name = String::from_utf8_lossy(basename_bytes(&st.path));
                    if !includes.is_empty() && !includes.iter().any(|g| g.is_match(name.as_ref())) {
                        continue;
                    }
                    if excludes.iter().any(|g| g.is_match(name.as_ref())) {
                        continue;
                    }
                    let data = pfs
                        .with_acl(a)
                        .read_bytes(target_ch, &st.path, &cancel)
                        .map_err(|e| CliExecOutput::err(2, format!("grep: {e}")))?;
                    targets.push((display_byte_path(&st.path), data));
                }
            } else {
                let batch = pfs
                    .read_bytes_under_prefix(target_ch, prefix, &cancel)
                    .map_err(|e| CliExecOutput::err(2, format!("grep: {e}")))?;
                for (st, data) in batch {
                    let name = String::from_utf8_lossy(basename_bytes(&st.path));
                    if !includes.is_empty() && !includes.iter().any(|g| g.is_match(name.as_ref())) {
                        continue;
                    }
                    if excludes.iter().any(|g| g.is_match(name.as_ref())) {
                        continue;
                    }
                    targets.push((display_byte_path(&st.path), data));
                }
            }
            Ok(())
        };
    if positionals.is_empty() {
        if recursive {
            let root = match resolve_patchfs_path(cwd, ".") {
                Ok(p) => p,
                Err(e) => return CliExecOutput::err(2, e),
            };
            if let Err(out) = collect_dir_targets(&root, &mut targets) {
                return out;
            }
        } else {
            targets.push(("(standard input)".to_owned(), stdin.to_vec()));
        }
    } else {
        for p in &positionals {
            if p == "-" {
                targets.push(("(standard input)".to_owned(), stdin.to_vec()));
                continue;
            }
            let bp = match resolve_patchfs_path(cwd, p) {
                Ok(v) => v,
                Err(e) => return CliExecOutput::err(2, format!("grep: {e}")),
            };
            if let Err(out) = enforce_acl_read("grep", acl, &bp) {
                return out;
            }
            if recursive {
                let is_dir = bp.is_root()
                    || pfs
                        .stat_path(target_ch, &bp)
                        .is_ok_and(|s| s.kind == NodeKind::Directory);
                if is_dir {
                    if let Err(out) = collect_dir_targets(&bp, &mut targets) {
                        return out;
                    }
                    continue;
                }
            }
            let data = match pfs.read_bytes(target_ch, &bp, &cancel) {
                Ok(d) => d,
                Err(e) => return CliExecOutput::err(2, format!("grep: {p}: {e}")),
            };
            targets.push((display_byte_path(&bp), data));
        }
    }

    let show_name = !no_filename && (force_filename || recursive || targets.len() > 1);
    let mut out = Vec::new();
    let mut any_match = false;

    for (label, data) in &targets {
        let lines = split_lines_inclusive(data);
        let mut matched_indices: Vec<usize> = Vec::new();
        let mut spans_per_line: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
        for (idx, raw) in lines.iter().enumerate() {
            let (body, _) = strip_eol(raw);
            let mut spans = Vec::new();
            for m in &matchers {
                spans.extend(m.find_all(body));
            }
            let hit = if invert {
                spans.is_empty()
            } else {
                !spans.is_empty()
            };
            if hit {
                matched_indices.push(idx);
                if only_matching && !invert {
                    spans_per_line.insert(idx, spans);
                }
                if let Some(limit) = max_count
                    && matched_indices.len() >= limit
                {
                    break;
                }
            }
        }
        let file_hit = !matched_indices.is_empty();
        if file_hit {
            any_match = true;
            if quiet {
                return CliExecOutput::with_code(0, Vec::new(), Vec::new());
            }
        }
        if files_with_matches {
            if file_hit {
                out.extend_from_slice(label.as_bytes());
                out.push(b'\n');
            }
            continue;
        }
        if files_without_matches {
            if !file_hit {
                out.extend_from_slice(label.as_bytes());
                out.push(b'\n');
            }
            continue;
        }
        if count_only {
            if show_name {
                out.extend_from_slice(label.as_bytes());
                out.push(b':');
            }
            out.extend_from_slice(format!("{}\n", matched_indices.len()).as_bytes());
            continue;
        }
        if only_matching && !invert {
            for idx in matched_indices {
                let (body, _) = strip_eol(lines[idx]);
                for (s, e) in spans_per_line.get(&idx).into_iter().flatten() {
                    if show_name {
                        out.extend_from_slice(label.as_bytes());
                        out.push(b':');
                    }
                    if line_num {
                        out.extend_from_slice(format!("{}:", idx + 1).as_bytes());
                    }
                    out.extend_from_slice(&body[*s..*e]);
                    out.push(b'\n');
                }
            }
            continue;
        }
        if before_ctx == 0 && after_ctx == 0 {
            for idx in matched_indices {
                if show_name {
                    out.extend_from_slice(label.as_bytes());
                    out.push(b':');
                }
                if line_num {
                    out.extend_from_slice(format!("{}:", idx + 1).as_bytes());
                }
                let (body, _) = strip_eol(lines[idx]);
                out.extend_from_slice(body);
                out.push(b'\n');
                if out.len() > MAX_CLI_OUTPUT_BYTES {
                    return CliExecOutput::output_limit();
                }
            }
        } else {
            let match_set: BTreeSet<usize> = matched_indices.iter().copied().collect();
            let mut emit: BTreeSet<usize> = BTreeSet::new();
            for &idx in &matched_indices {
                let start = idx.saturating_sub(before_ctx);
                let end = (idx + after_ctx).min(lines.len().saturating_sub(1));
                for j in start..=end {
                    emit.insert(j);
                }
            }
            let mut prev: Option<usize> = None;
            for idx in emit {
                if let Some(p) = prev
                    && idx > p + 1
                {
                    out.extend_from_slice(b"--\n");
                }
                let sep = if match_set.contains(&idx) { ':' } else { '-' };
                if show_name {
                    out.extend_from_slice(label.as_bytes());
                    out.push(sep as u8);
                }
                if line_num {
                    out.extend_from_slice(format!("{}{sep}", idx + 1).as_bytes());
                }
                let (body, _) = strip_eol(lines[idx]);
                out.extend_from_slice(body);
                out.push(b'\n');
                prev = Some(idx);
                if out.len() > MAX_CLI_OUTPUT_BYTES {
                    return CliExecOutput::output_limit();
                }
            }
        }
    }
    CliExecOutput::with_code(i32::from(!any_match), out, Vec::new())
}

// --- find (DuckDB-indexed PatchFS traversal; zero nix/faccess/argmax/walkdir) ---

enum FindAtom {
    Name(GlobMatcher),
    Path(GlobMatcher),
    Regex(regex::Regex),
    Type(NodeKind),
    Size { op: SizeOp, bytes: u64 },
    Empty,
    Conflicts,
}

#[derive(Clone, Copy)]
enum SizeOp {
    Eq,
    Gt,
    Lt,
}

enum FindExpr {
    True,
    Atom(FindAtom),
    Not(Box<FindExpr>),
    And(Box<FindExpr>, Box<FindExpr>),
    Or(Box<FindExpr>, Box<FindExpr>),
}

impl FindExpr {
    fn eval(&self, st: &NodeStat) -> bool {
        match self {
            Self::True => true,
            Self::Atom(atom) => match atom {
                FindAtom::Name(g) => {
                    g.is_match(String::from_utf8_lossy(basename_bytes(&st.path)).as_ref())
                }
                FindAtom::Path(g) => g.is_match(display_byte_path(&st.path)),
                FindAtom::Regex(re) => re.is_match(&display_byte_path(&st.path)),
                FindAtom::Type(k) => st.kind == *k,
                FindAtom::Size { op, bytes } => match op {
                    SizeOp::Eq => st.byte_length == *bytes,
                    SizeOp::Gt => st.byte_length > *bytes,
                    SizeOp::Lt => st.byte_length < *bytes,
                },
                FindAtom::Empty => st.byte_length == 0,
                FindAtom::Conflicts => st.has_conflicts,
            },
            Self::Not(e) => !e.eval(st),
            Self::And(a, b) => a.eval(st) && b.eval(st),
            Self::Or(a, b) => a.eval(st) || b.eval(st),
        }
    }
}

fn parse_size_spec(spec: &str) -> Result<(SizeOp, u64), String> {
    let (op, rest) = if let Some(r) = spec.strip_prefix('+') {
        (SizeOp::Gt, r)
    } else if let Some(r) = spec.strip_prefix('-') {
        (SizeOp::Lt, r)
    } else {
        (SizeOp::Eq, spec)
    };
    let (num_s, mult) = if let Some(n) = rest.strip_suffix('c') {
        (n, 1u64)
    } else if let Some(n) = rest.strip_suffix('k') {
        (n, 1024u64)
    } else if let Some(n) = rest.strip_suffix('M') {
        (n, 1024u64 * 1024)
    } else {
        (rest, 512u64)
    };
    let n: u64 = num_s
        .parse()
        .map_err(|_| format!("invalid -size value {spec:?}"))?;
    Ok((op, n.saturating_mul(mult)))
}

const FORBIDDEN_POSIX_FIND_FLAGS: &[&str] = &[
    "-uid", "-gid", "-user", "-group", "-perm", "-inum", "-links", "-xdev", "-mount", "-exec",
    "-execdir", "-ok", "-okdir",
];

fn cmd_find(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let mut roots: Vec<String> = Vec::new();
    let mut idx = 0;
    while idx < args.len() {
        let a = &args[idx];
        if a.starts_with('-') || a == "!" || a == "(" || a == ")" {
            break;
        }
        roots.push(a.clone());
        idx += 1;
    }
    if roots.is_empty() {
        roots.push(".".to_owned());
    }

    let mut max_depth: Option<usize> = None;
    let mut min_depth: usize = 0;
    let mut print0 = false;
    let mut json_out = false;
    let mut channel_override: Option<String> = None;

    // Collect expression tokens (supporting -not / !, -a / -and, -o / -or).
    let mut tokens: Vec<&str> = Vec::new();
    while idx < args.len() {
        let a = args[idx].as_str();
        if FORBIDDEN_POSIX_FIND_FLAGS.contains(&a) {
            return CliExecOutput::err(
                2,
                format!(
                    "find: POSIX tech-debt predicate {a} is rejected in Parru non-POSIX PatchFS (use -type, -name, -size, -conflicts, --channel)"
                ),
            );
        }
        match a {
            "-maxdepth" => {
                let Some(v) = args.get(idx + 1) else {
                    return CliExecOutput::err(2, "find: -maxdepth requires N");
                };
                match v.parse() {
                    Ok(n) => max_depth = Some(n),
                    Err(_) => return CliExecOutput::err(2, format!("find: invalid -maxdepth {v}")),
                }
                idx += 2;
            }
            "-mindepth" => {
                let Some(v) = args.get(idx + 1) else {
                    return CliExecOutput::err(2, "find: -mindepth requires N");
                };
                match v.parse() {
                    Ok(n) => min_depth = n,
                    Err(_) => return CliExecOutput::err(2, format!("find: invalid -mindepth {v}")),
                }
                idx += 2;
            }
            "-channel" | "--channel" => {
                let Some(v) = args.get(idx + 1) else {
                    return CliExecOutput::err(2, "find: -channel requires name");
                };
                channel_override = Some(v.clone());
                idx += 2;
            }
            "-print" => idx += 1,
            "-print0" => {
                print0 = true;
                idx += 1;
            }
            "-json" => {
                json_out = true;
                idx += 1;
            }
            _ => {
                tokens.push(a);
                idx += 1;
            }
        }
    }

    let expr = match parse_find_expr(&tokens) {
        Ok(e) => e,
        Err(e) => return CliExecOutput::err(2, format!("find: {e}")),
    };

    let pfs = lock_unpoisoned(patchfs);
    let target_ch = match channel_override.as_deref() {
        Some(name) => match resolve_channel_by_name(&pfs, name) {
            Ok(c) => c.id,
            Err(e) => return CliExecOutput::err(2, format!("find: {e}")),
        },
        None => channel_id,
    };

    let mut matched_stats: Vec<NodeStat> = Vec::new();
    for root in &roots {
        let bp = match resolve_patchfs_path(cwd, root) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("find: {e}")),
        };
        if let Err(out) = enforce_acl_read("find", acl, &bp) {
            return out;
        }
        let base_depth = path_depth(&bp);
        let prefix = if bp.is_root() { None } else { Some(&bp) };
        let entries = match pfs.list_paths(target_ch, prefix) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("find: {root}: {e}")),
        };
        for st in entries {
            if !acl_is_readable(acl, &st.path) {
                continue;
            }
            let rel_depth = path_depth(&st.path).saturating_sub(base_depth);
            if rel_depth < min_depth {
                continue;
            }
            if max_depth.is_some_and(|m| rel_depth > m) {
                continue;
            }
            if expr.eval(&st) {
                matched_stats.push(st);
            }
        }
    }

    if json_out {
        #[derive(Serialize)]
        struct JsonNode {
            path: String,
            kind: &'static str,
            byte_length: u64,
            modified_unix_ns: i64,
            has_conflicts: bool,
        }
        let rows: Vec<JsonNode> = matched_stats
            .iter()
            .map(|st| JsonNode {
                path: display_byte_path(&st.path),
                kind: match st.kind {
                    NodeKind::Directory => "dir",
                    NodeKind::ByteStream => "file",
                },
                byte_length: st.byte_length,
                modified_unix_ns: st.modified_unix_ns,
                has_conflicts: st.has_conflicts,
            })
            .collect();
        let mut s = serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned());
        s.push('\n');
        return CliExecOutput::ok(s.into_bytes());
    }

    let mut out = Vec::new();
    let sep = if print0 { b'\0' } else { b'\n' };
    for st in &matched_stats {
        out.extend_from_slice(display_byte_path(&st.path).as_bytes());
        out.push(sep);
    }
    CliExecOutput::ok(out)
}

fn parse_find_expr(tokens: &[&str]) -> Result<FindExpr, String> {
    if tokens.is_empty() {
        return Ok(FindExpr::True);
    }
    let mut pos = 0usize;
    let expr = parse_find_or(tokens, &mut pos)?;
    if pos < tokens.len() {
        return Err(format!("unexpected token {:?}", tokens[pos]));
    }
    Ok(expr)
}

fn parse_find_or(tokens: &[&str], pos: &mut usize) -> Result<FindExpr, String> {
    let mut left = parse_find_and(tokens, pos)?;
    while *pos < tokens.len() && matches!(tokens[*pos], "-o" | "-or") {
        *pos += 1;
        let right = parse_find_and(tokens, pos)?;
        left = FindExpr::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_find_and(tokens: &[&str], pos: &mut usize) -> Result<FindExpr, String> {
    let mut left = parse_find_not(tokens, pos)?;
    while *pos < tokens.len() {
        if matches!(tokens[*pos], "-o" | "-or" | ")") {
            break;
        }
        if matches!(tokens[*pos], "-a" | "-and") {
            *pos += 1;
        }
        let right = parse_find_not(tokens, pos)?;
        left = FindExpr::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_find_not(tokens: &[&str], pos: &mut usize) -> Result<FindExpr, String> {
    if *pos < tokens.len() && matches!(tokens[*pos], "!" | "-not") {
        *pos += 1;
        let inner = parse_find_not(tokens, pos)?;
        return Ok(FindExpr::Not(Box::new(inner)));
    }
    parse_find_atom(tokens, pos)
}

fn parse_find_atom(tokens: &[&str], pos: &mut usize) -> Result<FindExpr, String> {
    let Some(&tok) = tokens.get(*pos) else {
        return Err("unexpected end of expression".to_owned());
    };
    *pos += 1;
    if tok == "(" {
        let inner = parse_find_or(tokens, pos)?;
        if tokens.get(*pos) != Some(&")") {
            return Err("missing closing ')'".to_owned());
        }
        *pos += 1;
        return Ok(inner);
    }
    match tok {
        "-name" | "-iname" => {
            let Some(&pat) = tokens.get(*pos) else {
                return Err(format!("{tok} requires a pattern"));
            };
            *pos += 1;
            Ok(FindExpr::Atom(FindAtom::Name(make_glob(
                pat,
                tok == "-iname",
            )?)))
        }
        "-path" | "-ipath" => {
            let Some(&pat) = tokens.get(*pos) else {
                return Err(format!("{tok} requires a pattern"));
            };
            *pos += 1;
            Ok(FindExpr::Atom(FindAtom::Path(make_glob(
                pat,
                tok == "-ipath",
            )?)))
        }
        "-regex" => {
            let Some(&pat) = tokens.get(*pos) else {
                return Err("-regex requires a pattern".to_owned());
            };
            *pos += 1;
            let re = regex::Regex::new(pat).map_err(|e| format!("invalid -regex: {e}"))?;
            Ok(FindExpr::Atom(FindAtom::Regex(re)))
        }
        "-type" => {
            let Some(&t) = tokens.get(*pos) else {
                return Err("-type requires f or d".to_owned());
            };
            *pos += 1;
            let kind = match t {
                "f" => NodeKind::ByteStream,
                "d" => NodeKind::Directory,
                other => return Err(format!("unsupported -type {other:?}")),
            };
            Ok(FindExpr::Atom(FindAtom::Type(kind)))
        }
        "-size" => {
            let Some(&spec) = tokens.get(*pos) else {
                return Err("-size requires a value".to_owned());
            };
            *pos += 1;
            let (op, bytes) = parse_size_spec(spec)?;
            Ok(FindExpr::Atom(FindAtom::Size { op, bytes }))
        }
        "-empty" => Ok(FindExpr::Atom(FindAtom::Empty)),
        "-conflicts" => Ok(FindExpr::Atom(FindAtom::Conflicts)),
        other => Err(format!("unsupported predicate {other:?}")),
    }
}

// --- Pure-Rust PatchFS-native coreutils ---

fn collect_stream_inputs(
    pfs: &PatchFsEngine<DuckDbPatchGraph>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    cwd: &str,
    files: &[String],
    stdin: &[u8],
) -> Result<Vec<u8>, String> {
    if files.is_empty() {
        return Ok(stdin.to_vec());
    }
    let mut out = Vec::new();
    for f in files {
        let (data, _, _) = read_input_bytes(pfs, channel_id, acl, cwd, f, stdin)?;
        if data.len() > MAX_CLI_STDIN_BYTES.saturating_sub(out.len()) {
            return Err(format!(
                "combined input exceeds {MAX_CLI_STDIN_BYTES} bytes"
            ));
        }
        out.extend_from_slice(&data);
    }
    Ok(out)
}

fn cmd_cat(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut number_all = false;
    let mut number_nonblank = false;
    let mut squeeze_blank = false;
    let mut files = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a != "-" && a.starts_with('-') {
            for ch in a[1..].chars() {
                match ch {
                    'n' => number_all = true,
                    'b' => number_nonblank = true,
                    's' => squeeze_blank = true,
                    other => {
                        return CliExecOutput::err(2, format!("cat: unsupported option -{other}"));
                    }
                }
            }
            continue;
        }
        files.push(a.clone());
    }
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(&pfs, channel_id, acl, cwd, &files, stdin) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("cat: {e}")),
    };
    if !number_all && !number_nonblank && !squeeze_blank {
        return CliExecOutput::ok(raw);
    }
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut lineno = 1usize;
    let mut prev_blank = false;
    for line in split_lines_inclusive(&raw) {
        let (body, _) = strip_eol(line);
        let is_blank = body.is_empty();
        if squeeze_blank && is_blank && prev_blank {
            continue;
        }
        prev_blank = is_blank;
        if number_nonblank {
            if !is_blank {
                out.extend_from_slice(format!("{lineno:6}\t").as_bytes());
                lineno += 1;
            }
        } else if number_all {
            out.extend_from_slice(format!("{lineno:6}\t").as_bytes());
            lineno += 1;
        }
        out.extend_from_slice(line);
    }
    CliExecOutput::ok(out)
}

fn cmd_nl(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut forwarded = vec!["-b".to_owned()];
    forwarded.extend(args.iter().cloned());
    cmd_cat(patchfs, channel_id, acl, &forwarded, cwd, stdin)
}

#[derive(Default)]
struct WcCounts {
    lines: usize,
    words: usize,
    bytes: usize,
    chars: usize,
    max_line: usize,
}

fn compute_wc(data: &[u8]) -> WcCounts {
    let lines = memchr::memchr_iter(b'\n', data).count();
    let bytes = data.len();
    let text = String::from_utf8_lossy(data);
    let chars = text.chars().count();
    let words = text.split_whitespace().count();
    let max_line = split_lines_inclusive(data)
        .iter()
        .map(|l| String::from_utf8_lossy(strip_eol(l).0).chars().count())
        .max()
        .unwrap_or(0);
    WcCounts {
        lines,
        words,
        bytes,
        chars,
        max_line,
    }
}

fn cmd_wc(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let (mut show_l, mut show_w, mut show_c, mut show_m, mut show_max) =
        (false, false, false, false, false);
    let mut files = Vec::new();
    for a in args {
        if a != "-" && a.starts_with('-') {
            for ch in a[1..].chars() {
                match ch {
                    'l' => show_l = true,
                    'w' => show_w = true,
                    'c' => show_c = true,
                    'm' => show_m = true,
                    'L' => show_max = true,
                    other => {
                        return CliExecOutput::err(2, format!("wc: unsupported option -{other}"));
                    }
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    if !(show_l || show_w || show_c || show_m || show_max) {
        show_l = true;
        show_w = true;
        show_c = true;
    }
    let fmt_row = |c: &WcCounts, label: Option<&str>| -> String {
        let mut parts = Vec::new();
        if show_l {
            parts.push(c.lines.to_string());
        }
        if show_w {
            parts.push(c.words.to_string());
        }
        if show_m {
            parts.push(c.chars.to_string());
        }
        if show_c {
            parts.push(c.bytes.to_string());
        }
        if show_max {
            parts.push(c.max_line.to_string());
        }
        let mut s = parts.join(" ");
        if let Some(l) = label {
            s.push(' ');
            s.push_str(l);
        }
        s.push('\n');
        s
    };
    if files.is_empty() {
        return CliExecOutput::ok(fmt_row(&compute_wc(stdin), None).into_bytes());
    }
    let pfs = lock_unpoisoned(patchfs);
    let mut total = WcCounts::default();
    let mut out = String::new();
    for f in &files {
        let (data, label, _) = match read_input_bytes(&pfs, channel_id, acl, cwd, f, stdin) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(1, format!("wc: {e}")),
        };
        let c = compute_wc(&data);
        total.lines += c.lines;
        total.words += c.words;
        total.bytes += c.bytes;
        total.chars += c.chars;
        total.max_line = total.max_line.max(c.max_line);
        out.push_str(&fmt_row(&c, Some(if f == "-" { "-" } else { &label })));
    }
    if files.len() > 1 {
        out.push_str(&fmt_row(&total, Some("total")));
    }
    CliExecOutput::ok(out.into_bytes())
}

fn cmd_head(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut n_lines = Some(10usize);
    let mut n_bytes: Option<usize> = None;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-n" || a == "-c" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, format!("head: {a} requires N"));
            };
            let Ok(n) = v.parse::<usize>() else {
                return CliExecOutput::err(2, format!("head: invalid count {v}"));
            };
            if a == "-n" {
                n_lines = Some(n);
                n_bytes = None;
            } else {
                n_bytes = Some(n);
                n_lines = None;
            }
            i += 2;
        } else if let Some(v) = a.strip_prefix("-n") {
            let Ok(n) = v.parse::<usize>() else {
                return CliExecOutput::err(2, format!("head: invalid count {v}"));
            };
            n_lines = Some(n);
            n_bytes = None;
            i += 1;
        } else if let Some(v) = a.strip_prefix("-c") {
            let Ok(n) = v.parse::<usize>() else {
                return CliExecOutput::err(2, format!("head: invalid count {v}"));
            };
            n_bytes = Some(n);
            n_lines = None;
            i += 1;
        } else {
            files.push(a.clone());
            i += 1;
        }
    }
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(&pfs, channel_id, acl, cwd, &files, stdin) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("head: {e}")),
    };
    if let Some(nb) = n_bytes {
        return CliExecOutput::ok(raw[..raw.len().min(nb)].to_vec());
    }
    let nl = n_lines.unwrap_or(10);
    let mut out = Vec::new();
    for line in split_lines_inclusive(&raw).into_iter().take(nl) {
        out.extend_from_slice(line);
    }
    CliExecOutput::ok(out)
}

fn cmd_tail(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut n_lines = Some(10usize);
    let mut n_bytes: Option<usize> = None;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-n" || a == "-c" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, format!("tail: {a} requires N"));
            };
            let Ok(n) = v.parse::<usize>() else {
                return CliExecOutput::err(2, format!("tail: invalid count {v}"));
            };
            if a == "-n" {
                n_lines = Some(n);
                n_bytes = None;
            } else {
                n_bytes = Some(n);
                n_lines = None;
            }
            i += 2;
        } else if let Some(v) = a.strip_prefix("-n") {
            let Ok(n) = v.parse::<usize>() else {
                return CliExecOutput::err(2, format!("tail: invalid count {v}"));
            };
            n_lines = Some(n);
            n_bytes = None;
            i += 1;
        } else if let Some(v) = a.strip_prefix("-c") {
            let Ok(n) = v.parse::<usize>() else {
                return CliExecOutput::err(2, format!("tail: invalid count {v}"));
            };
            n_bytes = Some(n);
            n_lines = None;
            i += 1;
        } else {
            files.push(a.clone());
            i += 1;
        }
    }
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(&pfs, channel_id, acl, cwd, &files, stdin) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("tail: {e}")),
    };
    if let Some(nb) = n_bytes {
        let start = raw.len().saturating_sub(nb);
        return CliExecOutput::ok(raw[start..].to_vec());
    }
    let nl = n_lines.unwrap_or(10);
    let lines = split_lines_inclusive(&raw);
    let start = lines.len().saturating_sub(nl);
    let mut out = Vec::new();
    for line in &lines[start..] {
        out.extend_from_slice(line);
    }
    CliExecOutput::ok(out)
}

fn cmd_sort(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let (mut reverse, mut numeric, mut unique, mut fold_case) = (false, false, false, false);
    let mut delim: Option<String> = None;
    let mut key_spec: Option<(usize, Option<usize>)> = None;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-t" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, "sort: -t requires delimiter");
            };
            delim = Some(v.clone());
            i += 2;
        } else if a == "-k" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, "sort: -k requires field spec");
            };
            let mut parts = v.split(',');
            let Ok(start) = parts.next().unwrap_or("").parse::<usize>() else {
                return CliExecOutput::err(2, format!("sort: invalid -k {v}"));
            };
            let end = parts.next().and_then(|s| s.parse::<usize>().ok());
            key_spec = Some((start.max(1), end));
            i += 2;
        } else if a != "-" && a.starts_with('-') {
            for ch in a[1..].chars() {
                match ch {
                    'r' => reverse = true,
                    'n' => numeric = true,
                    'u' => unique = true,
                    'f' => fold_case = true,
                    other => {
                        return CliExecOutput::err(2, format!("sort: unsupported option -{other}"));
                    }
                }
            }
            i += 1;
        } else {
            files.push(a.clone());
            i += 1;
        }
    }
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(&pfs, channel_id, acl, cwd, &files, stdin) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("sort: {e}")),
    };
    let mut lines: Vec<String> = split_lines_inclusive(&raw)
        .into_iter()
        .map(|l| String::from_utf8_lossy(strip_eol(l).0).into_owned())
        .collect();
    let extract_key = |s: &str| -> String {
        let slice = if let Some((start, end)) = key_spec {
            let fields: Vec<&str> = match delim.as_deref() {
                Some(d) => s.split(d).collect(),
                None => s.split_whitespace().collect(),
            };
            let s_idx = start.saturating_sub(1);
            let e_idx = end.unwrap_or(fields.len()).min(fields.len());
            if s_idx >= fields.len() {
                String::new()
            } else {
                fields[s_idx..e_idx].join(delim.as_deref().unwrap_or(" "))
            }
        } else {
            s.to_owned()
        };
        if fold_case {
            slice.to_ascii_lowercase()
        } else {
            slice
        }
    };
    let parse_num = |s: &str| -> f64 {
        let trimmed = s.trim_start();
        let end = trimmed
            .find(|c: char| !(c.is_ascii_digit() || c == '-' || c == '+' || c == '.'))
            .unwrap_or(trimmed.len());
        trimmed[..end].parse::<f64>().unwrap_or(0.0)
    };
    lines.sort_by(|a, b| {
        let ka = extract_key(a);
        let kb = extract_key(b);
        let ord = if numeric {
            parse_num(&ka)
                .total_cmp(&parse_num(&kb))
                .then_with(|| ka.cmp(&kb))
        } else {
            ka.cmp(&kb)
        };
        if reverse { ord.reverse() } else { ord }
    });
    if unique {
        lines.dedup_by(|a, b| {
            let ka = extract_key(a);
            let kb = extract_key(b);
            if numeric {
                parse_num(&ka).total_cmp(&parse_num(&kb)).is_eq()
            } else {
                ka == kb
            }
        });
    }
    let mut out = String::new();
    for line in lines {
        out.push_str(&line);
        out.push('\n');
    }
    CliExecOutput::ok(out.into_bytes())
}

fn cmd_uniq(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let (mut count, mut only_dup, mut only_uniq, mut ignore_case) = (false, false, false, false);
    let mut files = Vec::new();
    for a in args {
        if a != "-" && a.starts_with('-') {
            for ch in a[1..].chars() {
                match ch {
                    'c' => count = true,
                    'd' => only_dup = true,
                    'u' => only_uniq = true,
                    'i' => ignore_case = true,
                    other => {
                        return CliExecOutput::err(2, format!("uniq: unsupported option -{other}"));
                    }
                }
            }
        } else {
            files.push(a.clone());
        }
    }
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(
        &pfs,
        channel_id,
        acl,
        cwd,
        &files[..files.len().min(1)],
        stdin,
    ) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("uniq: {e}")),
    };
    let mut runs: Vec<(String, usize)> = Vec::new();
    for line in split_lines_inclusive(&raw) {
        let s = String::from_utf8_lossy(strip_eol(line).0).into_owned();
        let same = runs.last().is_some_and(|(prev, _)| {
            if ignore_case {
                prev.eq_ignore_ascii_case(&s)
            } else {
                prev == &s
            }
        });
        if same {
            if let Some((_, c)) = runs.last_mut() {
                *c += 1;
            }
        } else {
            runs.push((s, 1));
        }
    }
    let mut out = String::new();
    for (s, c) in runs {
        if only_dup && c < 2 {
            continue;
        }
        if only_uniq && c > 1 {
            continue;
        }
        if count {
            let _ = writeln!(out, "{c:7} {s}");
        } else {
            out.push_str(&s);
            out.push('\n');
        }
    }
    CliExecOutput::ok(out.into_bytes())
}

fn parse_range_list(spec: &str) -> Result<Vec<(usize, Option<usize>)>, String> {
    let mut ranges = Vec::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = if a.is_empty() {
                1
            } else {
                a.parse::<usize>()
                    .map_err(|_| format!("invalid range {spec:?}"))?
                    .max(1)
            };
            let end = if b.is_empty() {
                None
            } else {
                Some(
                    b.parse::<usize>()
                        .map_err(|_| format!("invalid range {spec:?}"))?,
                )
            };
            ranges.push((start, end));
        } else {
            let n = p
                .parse::<usize>()
                .map_err(|_| format!("invalid range {spec:?}"))?
                .max(1);
            ranges.push((n, Some(n)));
        }
    }
    if ranges.is_empty() {
        return Err(format!("empty list {spec:?}"));
    }
    Ok(ranges)
}

fn cmd_cut(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut delim = "\t".to_owned();
    let mut suppress = false;
    type RangeList = Vec<(usize, Option<usize>)>;
    let mut mode: Option<(char, RangeList)> = None;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-d" => {
                let Some(v) = args.get(i + 1) else {
                    return CliExecOutput::err(2, "cut: -d requires delimiter");
                };
                delim = v.clone();
                i += 2;
            }
            "-s" => {
                suppress = true;
                i += 1;
            }
            "-f" | "-c" | "-b" => {
                let Some(v) = args.get(i + 1) else {
                    return CliExecOutput::err(2, format!("cut: {a} requires list"));
                };
                match parse_range_list(v) {
                    Ok(r) => mode = Some((a.chars().nth(1).unwrap_or('f'), r)),
                    Err(e) => return CliExecOutput::err(2, format!("cut: {e}")),
                }
                i += 2;
            }
            s if s.starts_with("-d") && s.len() > 2 => {
                delim = s[2..].to_owned();
                i += 1;
            }
            s if (s.starts_with("-f") || s.starts_with("-c") || s.starts_with("-b"))
                && s.len() > 2 =>
            {
                let ch = s.chars().nth(1).unwrap_or('f');
                match parse_range_list(&s[2..]) {
                    Ok(r) => mode = Some((ch, r)),
                    Err(e) => return CliExecOutput::err(2, format!("cut: {e}")),
                }
                i += 1;
            }
            _ => {
                files.push(a.clone());
                i += 1;
            }
        }
    }
    let Some((kind, ranges)) = mode else {
        return CliExecOutput::err(2, "cut: specify -f, -c, or -b");
    };
    let in_ranges = |pos1: usize| {
        ranges
            .iter()
            .any(|(s, e)| pos1 >= *s && e.is_none_or(|x| pos1 <= x))
    };
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(&pfs, channel_id, acl, cwd, &files, stdin) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("cut: {e}")),
    };
    let mut out = Vec::new();
    for line in split_lines_inclusive(&raw) {
        let (body, _) = strip_eol(line);
        match kind {
            'b' => {
                for (idx, &b) in body.iter().enumerate() {
                    if in_ranges(idx + 1) {
                        out.push(b);
                    }
                }
            }
            'c' => {
                let s = String::from_utf8_lossy(body);
                for (idx, ch) in s.chars().enumerate() {
                    if in_ranges(idx + 1) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                }
            }
            _ => {
                let s = String::from_utf8_lossy(body);
                if !s.contains(&delim) {
                    if !suppress {
                        out.extend_from_slice(body);
                        out.push(b'\n');
                    }
                    continue;
                }
                let picked: Vec<&str> = s
                    .split(&delim)
                    .enumerate()
                    .filter(|(idx, _)| in_ranges(idx + 1))
                    .map(|(_, f)| f)
                    .collect();
                out.extend_from_slice(picked.join(&delim).as_bytes());
            }
        }
        out.push(b'\n');
    }
    CliExecOutput::ok(out)
}

fn expand_tr_set(spec: &str) -> Vec<char> {
    let chars: Vec<char> = spec.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = if chars[i] == '\\' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '\\' => '\\',
                other => other,
            }
        } else {
            chars[i]
        };
        if i + 2 < chars.len() && chars[i + 1] == '-' {
            let end = chars[i + 2];
            if (ch as u32) <= (end as u32) {
                for code in (ch as u32)..=(end as u32) {
                    if let Some(c) = char::from_u32(code) {
                        out.push(c);
                    }
                }
                i += 3;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn cmd_tr(args: &[String], stdin: &[u8]) -> CliExecOutput {
    let (mut delete, mut squeeze, mut complement) = (false, false, false);
    let mut sets = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'd' => delete = true,
                    's' => squeeze = true,
                    'c' | 'C' => complement = true,
                    other => {
                        return CliExecOutput::err(2, format!("tr: unsupported option -{other}"));
                    }
                }
            }
        } else {
            sets.push(a.clone());
        }
    }
    let Some(s1_raw) = sets.first() else {
        return CliExecOutput::err(2, "tr: missing operand");
    };
    let s1 = expand_tr_set(s1_raw);
    let s2 = sets.get(1).map(|s| expand_tr_set(s)).unwrap_or_default();
    let in_s1 = |c: char| {
        if complement {
            !s1.contains(&c)
        } else {
            s1.contains(&c)
        }
    };
    let text = String::from_utf8_lossy(stdin);
    let mut out = String::with_capacity(text.len());
    let mut prev_squeezed: Option<char> = None;
    for ch in text.chars() {
        if delete && in_s1(ch) {
            continue;
        }
        let mapped = if !delete && !s2.is_empty() && in_s1(ch) {
            let pos = s1.iter().position(|&x| x == ch).unwrap_or(s2.len() - 1);
            s2[pos.min(s2.len() - 1)]
        } else {
            ch
        };
        let sq_set = if !s2.is_empty() { &s2 } else { &s1 };
        if squeeze && sq_set.contains(&mapped) && prev_squeezed == Some(mapped) {
            continue;
        }
        prev_squeezed = Some(mapped);
        out.push(mapped);
    }
    CliExecOutput::ok(out.into_bytes())
}

fn cmd_base64(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
) -> CliExecOutput {
    let mut decode = false;
    let mut wrap = 76usize;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-d" | "--decode" => decode = true,
            "-w" | "--wrap" => {
                let Some(v) = args.get(i + 1) else {
                    return CliExecOutput::err(2, "base64: -w requires COLS");
                };
                match v.parse::<usize>() {
                    Ok(n) => wrap = n,
                    Err(_) => return CliExecOutput::err(2, format!("base64: invalid wrap {v}")),
                }
                i += 1;
            }
            s if s != "-" && s.starts_with('-') => {
                return CliExecOutput::err(2, format!("base64: unsupported option {s}"));
            }
            _ => files.push(a.clone()),
        }
        i += 1;
    }
    let pfs = lock_unpoisoned(patchfs);
    let raw = match collect_stream_inputs(
        &pfs,
        channel_id,
        acl,
        cwd,
        &files[..files.len().min(1)],
        stdin,
    ) {
        Ok(b) => b,
        Err(e) => return CliExecOutput::err(1, format!("base64: {e}")),
    };
    if decode {
        let cleaned: Vec<u8> = raw
            .into_iter()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        return match BASE64_STANDARD.decode(&cleaned) {
            Ok(bytes) => CliExecOutput::ok(bytes),
            Err(e) => CliExecOutput::err(1, format!("base64: invalid input: {e}")),
        };
    }
    let enc = BASE64_STANDARD.encode(&raw);
    if wrap == 0 || enc.is_empty() {
        let mut out = enc.into_bytes();
        out.push(b'\n');
        return CliExecOutput::ok(out);
    }
    let mut out = Vec::with_capacity(enc.len() + enc.len() / wrap + 2);
    for chunk in enc.as_bytes().chunks(wrap) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    CliExecOutput::ok(out)
}

#[derive(Clone, Copy)]
enum HashKind {
    Sha256,
    Blake3,
}

fn digest_hex(data: &[u8], kind: HashKind) -> String {
    match kind {
        HashKind::Sha256 => {
            let mut h = Sha256::new();
            h.update(data);
            let sum = h.finalize();
            hex_lower(&sum)
        }
        HashKind::Blake3 => blake3::hash(data).to_hex().to_string(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn cmd_digest(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
    stdin: &[u8],
    kind: HashKind,
) -> CliExecOutput {
    let mut check = false;
    let mut files = Vec::new();
    for a in args {
        if a == "-c" || a == "--check" {
            check = true;
        } else if a != "-" && a.starts_with('-') {
            return CliExecOutput::err(2, format!("unsupported option {a}"));
        } else {
            files.push(a.clone());
        }
    }
    let pfs = lock_unpoisoned(patchfs);
    if check {
        let manifest = match collect_stream_inputs(&pfs, channel_id, acl, cwd, &files, stdin) {
            Ok(b) => b,
            Err(e) => return CliExecOutput::err(1, e),
        };
        let mut out = String::new();
        let mut failed = false;
        for line in String::from_utf8_lossy(&manifest).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((expected, path)) = trimmed.split_once(char::is_whitespace) else {
                failed = true;
                continue;
            };
            let path = path.trim_start().trim_start_matches('*');
            let Ok((data, _, _)) = read_input_bytes(&pfs, channel_id, acl, cwd, path, stdin) else {
                let _ = writeln!(out, "{path}: FAILED open or read");
                failed = true;
                continue;
            };
            let actual = digest_hex(&data, kind);
            if actual.eq_ignore_ascii_case(expected) {
                let _ = writeln!(out, "{path}: OK");
            } else {
                let _ = writeln!(out, "{path}: FAILED");
                failed = true;
            }
        }
        return CliExecOutput::with_code(i32::from(failed), out.into_bytes(), Vec::new());
    }
    if files.is_empty() {
        return CliExecOutput::ok(format!("{}  -\n", digest_hex(stdin, kind)).into_bytes());
    }
    let mut out = String::new();
    for f in &files {
        let (data, label, _) = match read_input_bytes(&pfs, channel_id, acl, cwd, f, stdin) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(1, e),
        };
        let _ = writeln!(out, "{}  {label}", digest_hex(&data, kind));
    }
    CliExecOutput::ok(out.into_bytes())
}

// --- Non-POSIX PatchFS metadata & tree commands ---

fn cmd_ls(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let (mut long, mut recursive, mut by_size, mut reverse, mut all) =
        (false, false, false, false, false);
    let mut channel_override: Option<String> = None;
    let mut targets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--channel" {
            let Some(v) = args.get(i + 1) else {
                return CliExecOutput::err(2, "ls: --channel requires name");
            };
            channel_override = Some(v.clone());
            i += 2;
        } else if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'l' => long = true,
                    'R' => recursive = true,
                    'S' => by_size = true,
                    'r' => reverse = true,
                    'a' => all = true,
                    '1' => {}
                    other => {
                        return CliExecOutput::err(2, format!("ls: unsupported option -{other}"));
                    }
                }
            }
            i += 1;
        } else {
            targets.push(a.clone());
            i += 1;
        }
    }
    if targets.is_empty() {
        targets.push(".".to_owned());
    }
    let pfs = lock_unpoisoned(patchfs);
    let target_ch = match channel_override.as_deref() {
        Some(name) => match resolve_channel_by_name(&pfs, name) {
            Ok(c) => c.id,
            Err(e) => return CliExecOutput::err(2, format!("ls: {e}")),
        },
        None => channel_id,
    };
    let mut out = String::new();
    for t in &targets {
        let bp = match resolve_patchfs_path(cwd, t) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("ls: {e}")),
        };
        if let Err(err_out) = enforce_acl_read("ls", acl, &bp) {
            return err_out;
        }
        let is_file = !bp.is_root()
            && match pfs.stat_path(target_ch, &bp) {
                Ok(st) => {
                    if st.kind == NodeKind::ByteStream {
                        if long {
                            let cflag = if st.has_conflicts { '!' } else { '-' };
                            let _ = writeln!(
                                out,
                                "f {cflag} {:>10} {:>19} {}",
                                st.byte_length,
                                st.modified_unix_ns,
                                display_byte_path(&st.path)
                            );
                        } else {
                            let _ = writeln!(out, "{}", display_byte_path(&st.path));
                        }
                        true
                    } else {
                        false
                    }
                }
                Err(e) => return CliExecOutput::err(1, format!("ls: {t}: {e}")),
            };
        if is_file {
            continue;
        }
        let prefix = if bp.is_root() { None } else { Some(&bp) };
        let mut entries = match pfs.list_paths(target_ch, prefix) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(1, format!("ls: {t}: {e}")),
        };
        let base_depth = path_depth(&bp);
        entries.retain(|st| {
            if !acl_is_readable(acl, &st.path) {
                return false;
            }
            let d = path_depth(&st.path);
            if d == base_depth {
                return false;
            }
            if !recursive && d != base_depth + 1 {
                return false;
            }
            if !all && basename_bytes(&st.path).starts_with(b".") {
                return false;
            }
            true
        });
        if by_size {
            entries.sort_by_key(|s| std::cmp::Reverse(s.byte_length));
        } else {
            entries.sort_by_key(|s| encode_byte_path(&s.path));
        }
        if reverse {
            entries.reverse();
        }
        for st in entries {
            let name = if recursive {
                display_byte_path(&st.path)
            } else {
                String::from_utf8_lossy(basename_bytes(&st.path)).into_owned()
            };
            if long {
                let kind_ch = match st.kind {
                    NodeKind::Directory => 'd',
                    NodeKind::ByteStream => 'f',
                };
                let cflag = if st.has_conflicts { '!' } else { '-' };
                let _ = writeln!(
                    out,
                    "{kind_ch} {cflag} {:>10} {:>19} {name}",
                    st.byte_length, st.modified_unix_ns
                );
            } else {
                let _ = writeln!(out, "{name}");
            }
        }
    }
    CliExecOutput::ok(out.into_bytes())
}

fn cmd_stat(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let mut json_out = false;
    let mut channel_override: Option<String> = None;
    let mut paths = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--json" => json_out = true,
            "--channel" => {
                let Some(v) = args.get(i + 1) else {
                    return CliExecOutput::err(2, "stat: --channel requires name");
                };
                channel_override = Some(v.clone());
                i += 1;
            }
            s if s.starts_with('-') => {
                return CliExecOutput::err(2, format!("stat: unsupported option {s}"));
            }
            _ => paths.push(a.clone()),
        }
        i += 1;
    }
    if paths.is_empty() {
        return CliExecOutput::err(2, "stat: missing path");
    }
    let pfs = lock_unpoisoned(patchfs);
    let ch_info = match channel_override.as_deref() {
        Some(name) => match resolve_channel_by_name(&pfs, name) {
            Ok(c) => c,
            Err(e) => return CliExecOutput::err(2, format!("stat: {e}")),
        },
        None => match pfs.get_channel(channel_id) {
            Ok(c) => c,
            Err(e) => return CliExecOutput::err(2, format!("stat: {e}")),
        },
    };
    #[derive(Serialize)]
    struct StatView {
        channel: String,
        path: String,
        kind: &'static str,
        byte_length: u64,
        modified_unix_ns: i64,
        latest_change: String,
        has_conflicts: bool,
    }
    let mut views = Vec::new();
    for p in &paths {
        let bp = match resolve_patchfs_path(cwd, p) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("stat: {e}")),
        };
        if let Err(err_out) = enforce_acl_read("stat", acl, &bp) {
            return err_out;
        }
        let st = match pfs.stat_path(ch_info.id, &bp) {
            Ok(s) => s,
            Err(e) => return CliExecOutput::err(1, format!("stat: {p}: {e}")),
        };
        views.push(StatView {
            channel: ch_info.name.clone(),
            path: display_byte_path(&st.path),
            kind: match st.kind {
                NodeKind::Directory => "dir",
                NodeKind::ByteStream => "file",
            },
            byte_length: st.byte_length,
            modified_unix_ns: st.modified_unix_ns,
            latest_change: st.latest_change.to_hex(),
            has_conflicts: st.has_conflicts,
        });
    }
    if json_out {
        let val = if views.len() == 1 {
            serde_json::to_string_pretty(&views[0])
        } else {
            serde_json::to_string_pretty(&views)
        };
        let mut s = val.unwrap_or_else(|_| "{}".to_owned());
        s.push('\n');
        return CliExecOutput::ok(s.into_bytes());
    }
    let mut out = String::new();
    for v in views {
        let _ = writeln!(
            out,
            "path: {}\nchannel: {}\nkind: {}\nsize: {}\nmtime_ns: {}\nchange: {}\nhas_conflicts: {}",
            v.path,
            v.channel,
            v.kind,
            v.byte_length,
            v.modified_unix_ns,
            v.latest_change,
            v.has_conflicts
        );
    }
    CliExecOutput::ok(out.into_bytes())
}

fn cmd_cp(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let mut recursive = false;
    let mut paths = Vec::new();
    for a in args {
        if a == "-r" || a == "-R" || a == "--recursive" {
            recursive = true;
        } else if a.starts_with('-') {
            return CliExecOutput::err(2, format!("cp: unsupported option {a}"));
        } else {
            paths.push(a.clone());
        }
    }
    if paths.len() != 2 {
        return CliExecOutput::err(2, "cp: expected <src> <dst>");
    }
    let src = match resolve_patchfs_path(cwd, &paths[0]) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("cp: {e}")),
    };
    let dst = match resolve_patchfs_path(cwd, &paths[1]) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("cp: {e}")),
    };
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    if let Err(err_out) = enforce_channel_writable("cp", &pfs, channel_id) {
        return err_out;
    }
    if let Err(err_out) = enforce_acl_read("cp", acl, &src) {
        return err_out;
    }
    if let Err(err_out) = enforce_acl_write("cp", acl, &dst) {
        return err_out;
    }
    let src_stat = match pfs.stat_path(channel_id, &src) {
        Ok(s) => s,
        Err(e) => return CliExecOutput::err(1, format!("cp: {}: {e}", paths[0])),
    };
    if src_stat.kind == NodeKind::Directory {
        if !recursive {
            return CliExecOutput::err(1, "cp: -r not specified; omitting directory");
        }
        let entries = match pfs.list_paths(channel_id, Some(&src)) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(1, format!("cp: {e}")),
        };
        let src_prefix = encode_byte_path(&src);
        let dst_prefix = encode_byte_path(&dst);
        let mut planned: Vec<(NodeStat, BytePath)> = Vec::with_capacity(entries.len());
        for st in entries {
            if st.path == src {
                continue;
            }
            if let Err(err_out) = enforce_acl_read("cp", acl, &st.path) {
                return err_out;
            }
            let full = encode_byte_path(&st.path);
            let Some(tail) = full
                .strip_prefix(src_prefix.as_slice())
                .and_then(|b| b.strip_prefix(b"/"))
            else {
                continue;
            };
            let target_raw = if dst_prefix.is_empty() {
                format!("/{}", String::from_utf8_lossy(tail))
            } else {
                format!(
                    "/{}/{}",
                    String::from_utf8_lossy(&dst_prefix),
                    String::from_utf8_lossy(tail)
                )
            };
            let Ok(target_bp) = resolve_patchfs_path("/", &target_raw) else {
                continue;
            };
            if let Err(err_out) = enforce_acl_write("cp", acl, &target_bp) {
                return err_out;
            }
            planned.push((st, target_bp));
        }
        if let Err(e) = ensure_parent_dirs(&mut pfs, channel_id, &dst, &cancel) {
            return CliExecOutput::err(1, format!("cp: {e}"));
        }
        let _ = pfs.create_directory(channel_id, &dst, change_meta("cp-r"), &cancel);
        for (st, target_bp) in planned {
            if st.kind == NodeKind::Directory {
                let _ = ensure_parent_dirs(&mut pfs, channel_id, &target_bp, &cancel);
                let _ = pfs.create_directory(channel_id, &target_bp, change_meta("cp-r"), &cancel);
            } else {
                let data = match pfs.read_bytes(channel_id, &st.path, &cancel) {
                    Ok(d) => d,
                    Err(e) => return CliExecOutput::err(1, format!("cp: {e}")),
                };
                if let Err(e) = ensure_parent_dirs(&mut pfs, channel_id, &target_bp, &cancel) {
                    return CliExecOutput::err(1, format!("cp: {e}"));
                }
                if let Err(e) =
                    pfs.upsert_path(channel_id, &target_bp, &data, change_meta("cp-r"), &cancel)
                {
                    return CliExecOutput::err(1, format!("cp: {e}"));
                }
            }
        }
        return CliExecOutput::ok(Vec::new());
    }
    let final_dst = if !dst.is_root()
        && pfs
            .stat_path(channel_id, &dst)
            .is_ok_and(|s| s.kind == NodeKind::Directory)
    {
        let mut comps: Vec<Vec<u8>> = dst.components().map(|c| c.to_vec()).collect();
        comps.push(basename_bytes(&src).to_vec());
        match BytePath::from_components(comps) {
            Ok(p) => p,
            Err(e) => return CliExecOutput::err(1, format!("cp: {e}")),
        }
    } else {
        dst
    };
    if let Err(err_out) = enforce_acl_write("cp", acl, &final_dst) {
        return err_out;
    }
    let data = match pfs.read_bytes(channel_id, &src, &cancel) {
        Ok(d) => d,
        Err(e) => return CliExecOutput::err(1, format!("cp: {e}")),
    };
    if let Err(e) = ensure_parent_dirs(&mut pfs, channel_id, &final_dst, &cancel) {
        return CliExecOutput::err(1, format!("cp: {e}"));
    }
    match pfs.upsert_path(channel_id, &final_dst, &data, change_meta("cp"), &cancel) {
        Ok(_) => CliExecOutput::ok(Vec::new()),
        Err(e) => CliExecOutput::err(1, format!("cp: {e}")),
    }
}

fn cmd_mv(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if paths.len() != 2 {
        return CliExecOutput::err(2, "mv: expected <src> <dst>");
    }
    let src = match resolve_patchfs_path(cwd, paths[0]) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("mv: {e}")),
    };
    let dst = match resolve_patchfs_path(cwd, paths[1]) {
        Ok(v) => v,
        Err(e) => return CliExecOutput::err(2, format!("mv: {e}")),
    };
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    if let Err(err_out) = enforce_channel_writable("mv", &pfs, channel_id) {
        return err_out;
    }
    if let Some(a) = acl {
        if let Err(err) = a.enforce_move(&src, &dst) {
            return cli_acl_err("mv", err);
        }
        if let Ok(src_st) = pfs.stat_path(channel_id, &src)
            && src_st.kind == NodeKind::Directory
            && let Ok(descs) = pfs.list_paths(channel_id, Some(&src))
        {
            for d in descs {
                if d.path == src {
                    continue;
                }
                if let Err(err) = a.enforce_write(&d.path) {
                    return cli_acl_err("mv", err);
                }
                match rebase_byte_path(&d.path, &src, &dst) {
                    Ok(rebased) => {
                        if let Err(err) = a.enforce_write(&rebased) {
                            return cli_acl_err("mv", err);
                        }
                    }
                    Err(err) => return cli_acl_err("mv", err),
                }
            }
        }
    }
    if let Err(e) = ensure_parent_dirs(&mut pfs, channel_id, &dst, &cancel) {
        return CliExecOutput::err(1, format!("mv: {e}"));
    }
    match pfs.move_path(channel_id, &src, &dst, change_meta("mv"), &cancel) {
        Ok(_) => CliExecOutput::ok(Vec::new()),
        Err(e) => CliExecOutput::err(1, format!("mv: {e}")),
    }
}

fn cmd_rm(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let mut recursive = false;
    let mut force = false;
    let mut paths = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    other => {
                        return CliExecOutput::err(2, format!("rm: unsupported option -{other}"));
                    }
                }
            }
        } else {
            paths.push(a.clone());
        }
    }
    if paths.is_empty() {
        return if force {
            CliExecOutput::ok(Vec::new())
        } else {
            CliExecOutput::err(2, "rm: missing operand")
        };
    }
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    if let Err(err_out) = enforce_channel_writable("rm", &pfs, channel_id) {
        return err_out;
    }
    for p in &paths {
        let bp = match resolve_patchfs_path(cwd, p) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("rm: {e}")),
        };
        if bp.is_root() {
            return CliExecOutput::err(1, "rm: refusing to remove virtual root /");
        }
        if let Err(err_out) = enforce_acl_write("rm", acl, &bp) {
            return err_out;
        }
        let st = match pfs.stat_path(channel_id, &bp) {
            Ok(s) => s,
            Err(e) if force && e.code() == PatchErrorCode::NotFound => continue,
            Err(e) => return CliExecOutput::err(1, format!("rm: {p}: {e}")),
        };
        if st.kind == NodeKind::Directory {
            if !recursive {
                return CliExecOutput::err(1, format!("rm: {p}: is a directory"));
            }
            let mut descendants = match pfs.list_paths(channel_id, Some(&bp)) {
                Ok(v) => v,
                Err(e) => return CliExecOutput::err(1, format!("rm: {p}: {e}")),
            };
            for d in &descendants {
                if let Err(err_out) = enforce_acl_write("rm", acl, &d.path) {
                    return err_out;
                }
            }
            descendants.sort_by_key(|s| std::cmp::Reverse(path_depth(&s.path)));
            for d in descendants {
                if let Err(e) = pfs.delete_path(channel_id, &d.path, change_meta("rm-r"), &cancel)
                    && !(force && e.code() == PatchErrorCode::NotFound)
                {
                    return CliExecOutput::err(1, format!("rm: {e}"));
                }
            }
        } else if let Err(e) = pfs.delete_path(channel_id, &bp, change_meta("rm"), &cancel)
            && !(force && e.code() == PatchErrorCode::NotFound)
        {
            return CliExecOutput::err(1, format!("rm: {p}: {e}"));
        }
    }
    CliExecOutput::ok(Vec::new())
}

fn cmd_mkdir(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let mut parents = false;
    let mut paths = Vec::new();
    for a in args {
        if a == "-p" || a == "--parents" {
            parents = true;
        } else if a.starts_with('-') {
            return CliExecOutput::err(2, format!("mkdir: unsupported option {a}"));
        } else {
            paths.push(a.clone());
        }
    }
    if paths.is_empty() {
        return CliExecOutput::err(2, "mkdir: missing operand");
    }
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    if let Err(err_out) = enforce_channel_writable("mkdir", &pfs, channel_id) {
        return err_out;
    }
    for p in &paths {
        let bp = match resolve_patchfs_path(cwd, p) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("mkdir: {e}")),
        };
        if bp.is_root() {
            continue;
        }
        if let Err(err_out) = enforce_acl_write("mkdir", acl, &bp) {
            return err_out;
        }
        if parents && let Err(e) = ensure_parent_dirs(&mut pfs, channel_id, &bp, &cancel) {
            return CliExecOutput::err(1, format!("mkdir: {p}: {e}"));
        }
        match pfs.create_directory(channel_id, &bp, change_meta("mkdir"), &cancel) {
            Ok(_) => {}
            Err(e) if parents && e.code() == PatchErrorCode::AlreadyExists => {}
            Err(e) => return CliExecOutput::err(1, format!("mkdir: {p}: {e}")),
        }
    }
    CliExecOutput::ok(Vec::new())
}

fn cmd_touch(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    cwd: &str,
) -> CliExecOutput {
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if paths.is_empty() {
        return CliExecOutput::err(2, "touch: missing file operand");
    }
    let cancel = CancellationToken::default();
    let mut pfs = lock_unpoisoned(patchfs);
    if let Err(err_out) = enforce_channel_writable("touch", &pfs, channel_id) {
        return err_out;
    }
    for p in paths {
        let bp = match resolve_patchfs_path(cwd, p) {
            Ok(v) => v,
            Err(e) => return CliExecOutput::err(2, format!("touch: {e}")),
        };
        if let Err(err_out) = enforce_acl_write("touch", acl, &bp) {
            return err_out;
        }
        if pfs.stat_path(channel_id, &bp).is_ok() {
            continue;
        }
        if let Err(e) = ensure_parent_dirs(&mut pfs, channel_id, &bp, &cancel) {
            return CliExecOutput::err(1, format!("touch: {p}: {e}"));
        }
        if let Err(e) = pfs.upsert_path(channel_id, &bp, &[], change_meta("touch"), &cancel) {
            return CliExecOutput::err(1, format!("touch: {p}: {e}"));
        }
    }
    CliExecOutput::ok(Vec::new())
}

// --- PatchFS-native showcase CLI (`patchfs <subcommand>`) ---

fn cmd_patchfs(
    patchfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
    channel_id: ChannelId,
    acl: Option<&PatchFsPathAcl>,
    args: &[String],
    _cwd: &str,
) -> CliExecOutput {
    let Some(sub) = args.first().map(String::as_str) else {
        return CliExecOutput::err(
            2,
            "usage: patchfs <channels|fork|snapshot|diff|conflicts|stats|audit>",
        );
    };
    let rest = &args[1..];
    match sub {
        "audit" => {
            if rest.iter().any(|a| a == "--json") {
                let mut s =
                    serde_json::to_string_pretty(UUTILS_AUDIT).unwrap_or_else(|_| "[]".to_owned());
                s.push('\n');
                return CliExecOutput::ok(s.into_bytes());
            }
            let mut out = String::new();
            for entry in UUTILS_AUDIT {
                let _ = writeln!(
                    out,
                    "[{}] {}\n  reason: {}\n  parru: {}",
                    entry.decision, entry.upstream, entry.reason, entry.parru_replacement
                );
            }
            CliExecOutput::ok(out.into_bytes())
        }
        "channels" => {
            let pfs = lock_unpoisoned(patchfs);
            let channels = match pfs.list_channels() {
                Ok(c) => c,
                Err(e) => return CliExecOutput::err(1, format!("patchfs channels: {e}")),
            };
            if rest.iter().any(|a| a == "--json") {
                #[derive(Serialize)]
                struct ChRow {
                    id: u64,
                    name: String,
                    access: &'static str,
                    head_state: String,
                    parent_channel: Option<u64>,
                }
                let rows: Vec<ChRow> = channels
                    .into_iter()
                    .map(|c| ChRow {
                        id: c.id.get(),
                        name: c.name,
                        access: match c.access {
                            AccessMode::ReadOnly => "ro",
                            AccessMode::ReadWrite => "rw",
                        },
                        head_state: c.head_state.to_hex(),
                        parent_channel: c.parent_channel.map(ChannelId::get),
                    })
                    .collect();
                let mut s = serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned());
                s.push('\n');
                return CliExecOutput::ok(s.into_bytes());
            }
            let mut out = String::new();
            for c in channels {
                let mode = match c.access {
                    AccessMode::ReadOnly => "ro",
                    AccessMode::ReadWrite => "rw",
                };
                let cur = if c.id == channel_id { "*" } else { " " };
                let _ = writeln!(
                    out,
                    "{cur} {:>3} {:<20} {mode} {}",
                    c.id.get(),
                    c.name,
                    &c.head_state.to_hex()[..12]
                );
            }
            CliExecOutput::ok(out.into_bytes())
        }
        "fork" => {
            let readonly = rest.iter().any(|a| a == "--readonly");
            let Some(name) = rest.iter().find(|a| !a.starts_with('-')) else {
                return CliExecOutput::err(2, "usage: patchfs fork <name> [--readonly]");
            };
            let mode = if readonly {
                AccessMode::ReadOnly
            } else {
                AccessMode::ReadWrite
            };
            let mut pfs = lock_unpoisoned(patchfs);
            if let Some(a) = acl {
                if let Err(err_out) = enforce_channel_writable("patchfs", &pfs, channel_id) {
                    return err_out;
                }
                if !acl_allows_any_write(a) {
                    return CliExecOutput::err(
                        1,
                        "patchfs: Read-only file system (EROFS): session ACL denies channel fork",
                    );
                }
            }
            match pfs.fork_channel(channel_id, name, mode) {
                Ok(ch) => CliExecOutput::ok(format!("{} {}\n", ch.id.get(), ch.name).into_bytes()),
                Err(e) => CliExecOutput::err(1, format!("patchfs fork: {e}")),
            }
        }
        "snapshot" => {
            let label = rest.first().cloned();
            let mut pfs = lock_unpoisoned(patchfs);
            if let Some(a) = acl {
                if let Err(err_out) = enforce_channel_writable("patchfs", &pfs, channel_id) {
                    return err_out;
                }
                if !acl_allows_any_write(a) {
                    return CliExecOutput::err(
                        1,
                        "patchfs: Read-only file system (EROFS): session ACL denies snapshot creation",
                    );
                }
            }
            match pfs.create_snapshot(channel_id, label) {
                Ok(snap) => CliExecOutput::ok(
                    format!(
                        "{} {} {}\n",
                        snap.snapshot_id,
                        snap.state_hash.to_hex(),
                        snap.label.unwrap_or_default()
                    )
                    .into_bytes(),
                ),
                Err(e) => CliExecOutput::err(1, format!("patchfs snapshot: {e}")),
            }
        }
        "diff" => {
            let unified = rest.iter().any(|a| a == "--unified" || a == "-u");
            let json_out = rest.iter().any(|a| a == "--json");
            let Some(other_name) = rest.iter().find(|a| !a.starts_with('-')) else {
                return CliExecOutput::err(2, "usage: patchfs diff <channel> [--unified|--json]");
            };
            if unified {
                return cmd_diff(
                    patchfs,
                    channel_id,
                    acl,
                    &["-u".to_owned(), "--channel".to_owned(), other_name.clone()],
                    "/",
                    &[],
                );
            }
            let pfs = lock_unpoisoned(patchfs);
            let other = match resolve_channel_by_name(&pfs, other_name) {
                Ok(c) => c,
                Err(e) => return CliExecOutput::err(2, format!("patchfs diff: {e}")),
            };
            let mut entries = match pfs.diff_channels(channel_id, other.id) {
                Ok(e) => e,
                Err(e) => return CliExecOutput::err(1, format!("patchfs diff: {e}")),
            };
            entries.retain(|e| acl_is_readable(acl, &e.path));
            if json_out {
                #[derive(Serialize)]
                struct DiffRow {
                    kind: &'static str,
                    path: String,
                    base_bytes: Option<u64>,
                    branch_bytes: Option<u64>,
                }
                let rows: Vec<DiffRow> = entries
                    .iter()
                    .map(|e| DiffRow {
                        kind: match e.kind {
                            ChannelDiffKind::Added => "added",
                            ChannelDiffKind::Deleted => "deleted",
                            ChannelDiffKind::Modified => "modified",
                        },
                        path: display_byte_path(&e.path),
                        base_bytes: e.base_bytes,
                        branch_bytes: e.branch_bytes,
                    })
                    .collect();
                let mut s = serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_owned());
                s.push('\n');
                return CliExecOutput::ok(s.into_bytes());
            }
            let mut out = String::new();
            for e in &entries {
                let code = match e.kind {
                    ChannelDiffKind::Added => 'A',
                    ChannelDiffKind::Deleted => 'D',
                    ChannelDiffKind::Modified => 'M',
                };
                let _ = writeln!(out, "{code} {}", rel_display_path(&e.path));
            }
            CliExecOutput::ok(out.into_bytes())
        }
        "conflicts" => {
            let prefix = rest
                .first()
                .map(|p| resolve_patchfs_path("/", p))
                .transpose();
            let prefix = match prefix {
                Ok(p) => p,
                Err(e) => return CliExecOutput::err(2, format!("patchfs conflicts: {e}")),
            };
            if let Some(ref p) = prefix
                && let Err(err_out) = enforce_acl_read("patchfs", acl, p)
            {
                return err_out;
            }
            let pfs = lock_unpoisoned(patchfs);
            let cancel = CancellationToken::default();
            match pfs.list_conflicts(channel_id, prefix.as_ref(), &cancel) {
                Ok(conflicts) => {
                    let mut out = String::new();
                    for c in conflicts {
                        if !acl_is_readable(acl, &c.path) {
                            continue;
                        }
                        let _ = writeln!(
                            out,
                            "{} {} {:?} offset={}",
                            c.conflict_id,
                            display_byte_path(&c.path),
                            c.kind,
                            c.byte_offset
                        );
                    }
                    CliExecOutput::ok(out.into_bytes())
                }
                Err(e) => CliExecOutput::err(1, format!("patchfs conflicts: {e}")),
            }
        }
        "stats" => {
            let json_out = rest.iter().any(|a| a == "--json");
            let pfs = lock_unpoisoned(patchfs);
            let nodes = pfs
                .list_paths(channel_id, None)
                .map(|v| {
                    v.into_iter()
                        .filter(|st| acl_is_readable(acl, &st.path))
                        .count()
                })
                .unwrap_or(0);
            let channels = pfs.list_channels().map(|v| v.len()).unwrap_or(0);
            let fjall = pfs.fjall_v4_stats().ok();
            let duckdb_ver = pfs.graph().duckdb_version().to_owned();
            if json_out {
                #[derive(Serialize)]
                struct StatsView {
                    duckdb_version: String,
                    channels: usize,
                    nodes_in_channel: usize,
                    fjall_format_version: Option<u8>,
                    fjall_disk_bytes: Option<u64>,
                }
                let view = StatsView {
                    duckdb_version: duckdb_ver,
                    channels,
                    nodes_in_channel: nodes,
                    fjall_format_version: fjall.as_ref().map(|f| f.format_version),
                    fjall_disk_bytes: fjall.as_ref().map(|f| f.disk_space_bytes),
                };
                let mut s = serde_json::to_string_pretty(&view).unwrap_or_else(|_| "{}".to_owned());
                s.push('\n');
                return CliExecOutput::ok(s.into_bytes());
            }
            let out = format!(
                "duckdb_version: {duckdb_ver}\nchannels: {channels}\nnodes_in_channel: {nodes}\nfjall_v4_format: {}\nfjall_disk_bytes: {}\n",
                fjall.as_ref().map_or(0, |f| f.format_version),
                fjall.as_ref().map_or(0, |f| f.disk_space_bytes)
            );
            CliExecOutput::ok(out.into_bytes())
        }
        other => CliExecOutput::err(2, format!("patchfs: unknown subcommand {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parru_os::patchfs::PatchFsConfig;

    fn make_engine() -> (
        tempfile::TempDir,
        Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        ChannelId,
    ) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let mut pfs = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(PatchFsConfig::new(
            dir.path(),
        ))
        .expect("open duckdb in-memory");
        let ch = pfs
            .create_channel("main", AccessMode::ReadWrite)
            .expect("create channel");
        (dir, Arc::new(Mutex::new(pfs)), ch.id)
    }

    fn seed(
        pfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        ch: ChannelId,
        path: &str,
        data: &[u8],
    ) {
        let cancel = CancellationToken::default();
        let mut guard = lock_unpoisoned(pfs);
        let bp = resolve_patchfs_path("/", path).unwrap();
        ensure_parent_dirs(&mut guard, ch, &bp, &cancel).unwrap();
        guard
            .upsert_path(ch, &bp, data, change_meta("seed"), &cancel)
            .unwrap();
    }

    fn run(
        pfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        ch: ChannelId,
        args: &[&str],
        stdin: &[u8],
    ) -> CliExecOutput {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        execute_patchfs_cli(pfs, ch, &argv, "/", stdin)
    }

    #[test]
    fn gate2a_cli_limits_do_not_acknowledge_prefixes() {
        let (_dir, pfs, ch) = make_engine();
        let bytes = vec![b'x'; MAX_CLI_STDIN_BYTES + 1];
        let exact = &bytes[..MAX_CLI_STDIN_BYTES];
        let count = run(&pfs, ch, &["wc", "-c"], exact);
        assert_eq!(count.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&count.stdout).trim(),
            MAX_CLI_STDIN_BYTES.to_string()
        );
        let oversized = run(&pfs, ch, &["wc", "-c"], &bytes);
        assert_eq!(oversized.exit_code, 2);
        assert!(oversized.stdout.is_empty());
        assert!(String::from_utf8_lossy(&oversized.stderr).contains("stdin exceeds"));
        let combined = run(&pfs, ch, &["cat", "-", "-"], exact);
        assert_ne!(combined.exit_code, 0);
        assert!(combined.stdout.is_empty());
        let encoded = run(&pfs, ch, &["base64"], exact);
        assert_eq!(encoded.exit_code, 2);
        assert!(encoded.stdout.is_empty());
        assert!(String::from_utf8_lossy(&encoded.stderr).contains("output exceeds"));
    }

    #[test]
    fn gate2a_cross_channel_diff_distinguishes_missing_and_empty() {
        let (_dir, pfs, ch) = make_engine();
        let branch = lock_unpoisoned(&pfs)
            .fork_channel(ch, "feat", AccessMode::ReadWrite)
            .unwrap();
        let missing = run(&pfs, ch, &["diff", "--channel", "feat", "/empty"], &[]);
        assert_eq!(missing.exit_code, 2);
        assert!(!missing.stderr.is_empty());
        seed(&pfs, branch.id, "/empty", b"");
        for args in [
            vec!["diff", "--channel", "feat", "/empty"],
            vec!["diff", "--channel", "feat"],
        ] {
            let diff = run(&pfs, ch, &args, &[]);
            assert_eq!(diff.exit_code, 1, "{diff:?}");
            assert!(String::from_utf8_lossy(&diff.stdout).contains("/empty"));
        }
        seed(&pfs, ch, "/left/a/file", b"x");
        seed(&pfs, ch, "/right/a", b"");
        let diff = run(&pfs, ch, &["diff", "-r", "/left", "/right"], &[]);
        assert_eq!(diff.exit_code, 1);
        assert!(String::from_utf8_lossy(&diff.stdout).contains("File types differ"));
    }

    #[test]
    fn allowlist_rejects_posix_and_shell_binaries() {
        for ok in [
            "diff",
            "/bin/diff",
            "/usr/bin/grep",
            "/parru/bin/find",
            "patchfs",
        ] {
            assert!(is_allowed_patchfs_cli(ok), "expected allowed: {ok}");
        }
        for bad in [
            "/bin/sh",
            "sh",
            "bash",
            "/usr/bin/env",
            "curl",
            "chmod",
            "chown",
            "/tmp/evil/grep",
            "/usr/bin/sub/cat",
        ] {
            assert!(!is_allowed_patchfs_cli(bad), "expected denied: {bad}");
        }
        assert!(is_mutating_command("cp"));
        assert!(is_mutating_command("/bin/rm"));
        assert!(!is_mutating_command("grep"));
        assert!(!is_mutating_command("diff"));
    }

    #[test]
    fn path_resolution_never_escapes_virtual_root() {
        let bp = resolve_patchfs_path("/work/sub", "../../../../../../etc/passwd").unwrap();
        assert_eq!(display_byte_path(&bp), "/etc/passwd");
        assert!(resolve_patchfs_path("/work", "bad\0name").is_err());
    }

    #[test]
    fn diffutilslib_formats_and_cross_channel_diff_work_without_host_fs() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/a.txt", b"alpha\nbeta\ngamma\n");
        seed(&pfs, ch, "/b.txt", b"alpha\nBETA\ngamma\ndelta\n");

        let u = run(&pfs, ch, &["diff", "-u", "/a.txt", "/b.txt"], &[]);
        assert_eq!(u.exit_code, 1);
        let u_s = String::from_utf8_lossy(&u.stdout);
        assert!(u_s.contains("--- /a.txt"), "{u_s}");
        assert!(u_s.contains("+++ /b.txt"), "{u_s}");
        assert!(u_s.contains("-beta"), "{u_s}");
        assert!(u_s.contains("+BETA"), "{u_s}");

        let c = run(&pfs, ch, &["diff", "-c", "/a.txt", "/b.txt"], &[]);
        assert_eq!(c.exit_code, 1);
        assert!(String::from_utf8_lossy(&c.stdout).contains("*** /a.txt"));

        let y = run(
            &pfs,
            ch,
            &["diff", "-y", "-W", "60", "/a.txt", "/b.txt"],
            &[],
        );
        assert_eq!(y.exit_code, 1);
        assert!(!y.stdout.is_empty());

        let n = run(&pfs, ch, &["diff", "/a.txt", "/b.txt"], &[]);
        assert_eq!(n.exit_code, 1);
        assert!(String::from_utf8_lossy(&n.stdout).contains("< beta"));

        let q = run(&pfs, ch, &["diff", "-q", "/a.txt", "/b.txt"], &[]);
        assert_eq!(q.exit_code, 1);
        assert!(String::from_utf8_lossy(&q.stdout).contains("differ"));

        let same_i = run(&pfs, ch, &["diff", "-i", "-s", "/a.txt", "/a.txt"], &[]);
        assert_eq!(same_i.exit_code, 0);
        assert!(String::from_utf8_lossy(&same_i.stdout).contains("identical"));

        let ws = run(&pfs, ch, &["diff", "-w", "-", "-"], b"");
        assert_eq!(ws.exit_code, 0);

        // Cross-channel PatchFS diff
        let fork = run(&pfs, ch, &["patchfs", "fork", "feat"], &[]);
        assert_eq!(fork.exit_code, 0);
        let feat_id = ChannelId::new(
            String::from_utf8_lossy(&fork.stdout)
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap(),
        );
        seed(&pfs, feat_id, "/a.txt", b"alpha\nomega\ngamma\n");
        let ch_diff = run(&pfs, ch, &["diff", "-u", "--channel", "feat"], &[]);
        assert_eq!(ch_diff.exit_code, 1);
        let ch_s = String::from_utf8_lossy(&ch_diff.stdout);
        assert!(ch_s.contains("main:/a.txt"), "{ch_s}");
        assert!(ch_s.contains("feat:/a.txt"), "{ch_s}");
        assert!(ch_s.contains("+omega"), "{ch_s}");
    }

    #[test]
    fn cmp_grep_find_and_posix_rejection() {
        let (_dir, pfs, ch) = make_engine();
        seed(
            &pfs,
            ch,
            "/src/one.py",
            b"def foo():\n    return 42\n# needle\n",
        );
        seed(&pfs, ch, "/src/two.txt", b"hello world\nneedle again\n");
        seed(&pfs, ch, "/src/empty.log", b"");

        let c_eq = run(&pfs, ch, &["cmp", "-s", "/src/one.py", "/src/one.py"], &[]);
        assert_eq!(c_eq.exit_code, 0);
        let c_ne = run(&pfs, ch, &["cmp", "/src/one.py", "/src/two.txt"], &[]);
        assert_eq!(c_ne.exit_code, 1);
        assert!(String::from_utf8_lossy(&c_ne.stdout).contains("differ: byte 1, line 1"));

        let g = run(
            &pfs,
            ch,
            &["grep", "-rn", "--include=*.py", "needle", "/src"],
            &[],
        );
        assert_eq!(g.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&g.stdout),
            "/src/one.py:3:# needle\n"
        );

        let gf = run(
            &pfs,
            ch,
            &["grep", "-F", "-o", "-i", "NEEDLE"],
            b"xx needle yy\n",
        );
        assert_eq!(gf.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&gf.stdout), "needle\n");

        let f = run(
            &pfs,
            ch,
            &["find", "/src", "-type", "f", "-name", "*.py"],
            &[],
        );
        assert_eq!(f.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&f.stdout), "/src/one.py\n");

        let fe = run(&pfs, ch, &["find", "/src", "-type", "f", "-empty"], &[]);
        assert_eq!(fe.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&fe.stdout), "/src/empty.log\n");

        for posix_flag in ["-uid", "-gid", "-perm", "-exec", "-inum"] {
            let bad = run(&pfs, ch, &["find", "/src", posix_flag, "0"], &[]);
            assert_eq!(bad.exit_code, 2, "expected rejection for {posix_flag}");
            assert!(String::from_utf8_lossy(&bad.stderr).contains("POSIX tech-debt"));
        }
    }

    #[test]
    fn pure_coreutils_and_tree_mutations_work() {
        let (_dir, pfs, ch) = make_engine();
        let mk = run(&pfs, ch, &["mkdir", "-p", "/work/dir"], &[]);
        assert_eq!(mk.exit_code, 0);
        seed(&pfs, ch, "/work/nums.txt", b"10\n2\n30\n2\n");

        let wc = run(&pfs, ch, &["wc", "-l", "/work/nums.txt"], &[]);
        assert_eq!(String::from_utf8_lossy(&wc.stdout), "4 /work/nums.txt\n");

        let s = run(&pfs, ch, &["sort", "-n", "-u", "/work/nums.txt"], &[]);
        assert_eq!(String::from_utf8_lossy(&s.stdout), "2\n10\n30\n");

        let u = run(&pfs, ch, &["uniq", "-c"], b"a\na\nb\n");
        assert_eq!(String::from_utf8_lossy(&u.stdout), "      2 a\n      1 b\n");

        let cut = run(&pfs, ch, &["cut", "-d", ",", "-f", "1,3"], b"x,y,z\n");
        assert_eq!(String::from_utf8_lossy(&cut.stdout), "x,z\n");

        let tr = run(&pfs, ch, &["tr", "a-z", "A-Z"], b"parru\n");
        assert_eq!(String::from_utf8_lossy(&tr.stdout), "PARRU\n");

        let b64 = run(&pfs, ch, &["base64", "-w", "0"], b"hello");
        assert_eq!(String::from_utf8_lossy(&b64.stdout), "aGVsbG8=\n");
        let b64d = run(&pfs, ch, &["base64", "-d"], &b64.stdout);
        assert_eq!(b64d.stdout, b"hello");

        let h256 = run(&pfs, ch, &["sha256sum"], b"abc");
        assert!(
            String::from_utf8_lossy(&h256.stdout)
                .starts_with("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        let b3 = run(&pfs, ch, &["b3sum"], b"abc");
        assert_eq!(b3.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&b3.stdout)
                .split_whitespace()
                .next()
                .unwrap()
                .len(),
            64
        );

        let cp = run(
            &pfs,
            ch,
            &["cp", "/work/nums.txt", "/work/dir/copy.txt"],
            &[],
        );
        assert_eq!(cp.exit_code, 0);
        let mv = run(
            &pfs,
            ch,
            &["mv", "/work/dir/copy.txt", "/work/dir/moved.txt"],
            &[],
        );
        assert_eq!(mv.exit_code, 0);
        let st = run(&pfs, ch, &["stat", "--json", "/work/dir/moved.txt"], &[]);
        assert_eq!(st.exit_code, 0);
        assert!(String::from_utf8_lossy(&st.stdout).contains("\"byte_length\": 10"));
        let rm = run(&pfs, ch, &["rm", "-r", "/work/dir"], &[]);
        assert_eq!(rm.exit_code, 0);

        let stats = run(&pfs, ch, &["patchfs", "stats", "--json"], &[]);
        assert_eq!(stats.exit_code, 0);
        assert!(String::from_utf8_lossy(&stats.stdout).contains("duckdb_version"));

        let audit = run(&pfs, ch, &["patchfs", "audit", "--json"], &[]);
        assert_eq!(audit.exit_code, 0);
        assert!(String::from_utf8_lossy(&audit.stdout).contains("DITCH"));
    }

    fn run_cwd(
        pfs: &Arc<Mutex<PatchFsEngine<DuckDbPatchGraph>>>,
        ch: ChannelId,
        cwd: &str,
        args: &[&str],
        stdin: &[u8],
    ) -> CliExecOutput {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        execute_patchfs_cli(pfs, ch, &argv, cwd, stdin)
    }

    #[test]
    fn ls_flags_long_recursive_all_size_reverse_and_single_file() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/dir/.hidden", b"secret");
        seed(&pfs, ch, "/dir/small.txt", b"a");
        seed(&pfs, ch, "/dir/big.txt", b"0123456789");
        seed(&pfs, ch, "/dir/sub/nested.txt", b"nest");

        // Dotfiles hidden by default, shown with -a.
        let basic = run(&pfs, ch, &["ls", "/dir"], &[]);
        assert_eq!(basic.exit_code, 0);
        let basic_s = String::from_utf8_lossy(&basic.stdout);
        assert!(!basic_s.contains(".hidden"));
        assert_eq!(basic_s, "big.txt\nsmall.txt\nsub\n");

        let with_all = run(&pfs, ch, &["ls", "-a", "/dir"], &[]);
        assert_eq!(with_all.exit_code, 0);
        assert!(String::from_utf8_lossy(&with_all.stdout).contains(".hidden"));

        // Size sort (-S) and reverse (-Sr).
        let by_sz = run(&pfs, ch, &["ls", "-S", "/dir"], &[]);
        let lines: Vec<&str> = std::str::from_utf8(&by_sz.stdout)
            .unwrap()
            .lines()
            .collect();
        assert_eq!(lines[0], "big.txt");
        let rev = run(&pfs, ch, &["ls", "-r", "/dir"], &[]);
        assert_eq!(
            String::from_utf8_lossy(&rev.stdout),
            "sub\nsmall.txt\nbig.txt\n"
        );

        // Long recursive (-lR) includes directory & nested file.
        let lr = run(&pfs, ch, &["ls", "-lR", "/dir"], &[]);
        assert_eq!(lr.exit_code, 0);
        let lr_s = String::from_utf8_lossy(&lr.stdout);
        assert!(lr_s.contains("/dir/sub/nested.txt"), "{lr_s}");
        assert!(lr_s.contains("d -"), "{lr_s}");
        assert!(lr_s.contains("f -"), "{lr_s}");

        // Single file long listing.
        let single = run(&pfs, ch, &["ls", "-l", "/dir/big.txt"], &[]);
        assert_eq!(single.exit_code, 0);
        assert!(String::from_utf8_lossy(&single.stdout).contains("10"));

        // Error paths: missing path & unsupported option.
        assert_eq!(run(&pfs, ch, &["ls", "/nope"], &[]).exit_code, 1);
        assert_eq!(run(&pfs, ch, &["ls", "-Z", "/dir"], &[]).exit_code, 2);
    }

    #[test]
    fn cat_and_nl_flags_stdin_multifile_and_errors() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/f1.txt", b"a\n\n\nb\n");
        seed(&pfs, ch, "/f2.txt", b"c\n");

        let raw = run(&pfs, ch, &["cat", "/f1.txt", "/f2.txt"], &[]);
        assert_eq!(raw.exit_code, 0);
        assert_eq!(raw.stdout, b"a\n\n\nb\nc\n");

        let squeezed = run(&pfs, ch, &["cat", "-s", "/f1.txt"], &[]);
        assert_eq!(squeezed.stdout, b"a\n\nb\n");

        let numbered = run(&pfs, ch, &["cat", "-n", "/f1.txt"], &[]);
        let num_s = String::from_utf8_lossy(&numbered.stdout);
        assert!(num_s.contains("     1\ta\n"));
        assert!(num_s.contains("     4\tb\n"));

        let nonblank = run(&pfs, ch, &["nl", "/f1.txt"], &[]);
        let nb_s = String::from_utf8_lossy(&nonblank.stdout);
        assert!(nb_s.contains("     1\ta\n"));
        assert!(nb_s.contains("     2\tb\n"));

        let from_stdin = run(&pfs, ch, &["cat", "-"], b"piped\n");
        assert_eq!(from_stdin.stdout, b"piped\n");

        let _ = run(&pfs, ch, &["mkdir", "/adir"], &[]);
        assert_eq!(run(&pfs, ch, &["cat", "/adir"], &[]).exit_code, 1);
        assert_eq!(run(&pfs, ch, &["cat", "-z", "/f1.txt"], &[]).exit_code, 2);
    }

    #[test]
    fn head_and_tail_lines_bytes_attached_flags_and_errors() {
        let (_dir, pfs, ch) = make_engine();
        let twelve: String = (1..=12).map(|n| format!("line{n}\n")).collect();
        seed(&pfs, ch, "/lines.txt", twelve.as_bytes());

        // Default head/tail take 10 lines.
        let h_def = run(&pfs, ch, &["head", "/lines.txt"], &[]);
        assert_eq!(String::from_utf8_lossy(&h_def.stdout).lines().count(), 10);
        assert!(String::from_utf8_lossy(&h_def.stdout).starts_with("line1\n"));

        let t_def = run(&pfs, ch, &["tail", "/lines.txt"], &[]);
        assert_eq!(String::from_utf8_lossy(&t_def.stdout).lines().count(), 10);
        assert!(String::from_utf8_lossy(&t_def.stdout).starts_with("line3\n"));

        // Separate and attached -n / -c flags.
        assert_eq!(
            run(&pfs, ch, &["head", "-n", "2", "/lines.txt"], &[]).stdout,
            b"line1\nline2\n"
        );
        assert_eq!(
            run(&pfs, ch, &["head", "-n1", "/lines.txt"], &[]).stdout,
            b"line1\n"
        );
        assert_eq!(
            run(&pfs, ch, &["head", "-c", "5", "/lines.txt"], &[]).stdout,
            b"line1"
        );
        assert_eq!(run(&pfs, ch, &["head", "-c4"], b"abcdef").stdout, b"abcd");
        assert_eq!(
            run(&pfs, ch, &["tail", "-n", "2", "/lines.txt"], &[]).stdout,
            b"line11\nline12\n"
        );
        assert_eq!(
            run(&pfs, ch, &["tail", "-n1", "/lines.txt"], &[]).stdout,
            b"line12\n"
        );
        assert_eq!(
            run(&pfs, ch, &["tail", "-c", "4"], b"abcdef").stdout,
            b"cdef"
        );
        assert_eq!(run(&pfs, ch, &["tail", "-c3"], b"abcdef").stdout, b"def");

        // Errors on missing/invalid counts.
        assert_eq!(run(&pfs, ch, &["head", "-n"], &[]).exit_code, 2);
        assert_eq!(run(&pfs, ch, &["head", "-n", "abc"], &[]).exit_code, 2);
        assert_eq!(run(&pfs, ch, &["tail", "-c"], &[]).exit_code, 2);
        assert_eq!(run(&pfs, ch, &["tail", "-cabc"], &[]).exit_code, 2);
    }

    #[test]
    fn wc_all_flags_multifile_totals_and_utf8_chars() {
        let (_dir, pfs, ch) = make_engine();
        // Multi-byte UTF-8: "é" is 2 bytes, 1 char.
        seed(&pfs, ch, "/u1.txt", "café bar\nhi\n".as_bytes());
        seed(&pfs, ch, "/u2.txt", b"one two three\n");

        let m_vs_c = run(&pfs, ch, &["wc", "-m", "-c", "-L", "/u1.txt"], &[]);
        assert_eq!(m_vs_c.exit_code, 0);
        // chars=12, bytes=13, max_line=8 ("café bar")
        assert_eq!(String::from_utf8_lossy(&m_vs_c.stdout), "12 13 8 /u1.txt\n");

        let multi = run(&pfs, ch, &["wc", "/u1.txt", "/u2.txt"], &[]);
        assert_eq!(multi.exit_code, 0);
        let ms = String::from_utf8_lossy(&multi.stdout);
        assert!(ms.contains("2 3 13 /u1.txt\n"), "{ms}");
        assert!(ms.contains("1 3 14 /u2.txt\n"), "{ms}");
        assert!(ms.contains("3 6 27 total\n"), "{ms}");

        let stdin_wc = run(&pfs, ch, &["wc", "-w"], b"a b c\n");
        assert_eq!(String::from_utf8_lossy(&stdin_wc.stdout), "3\n");
        assert_eq!(run(&pfs, ch, &["wc", "-z"], b"").exit_code, 2);
    }

    #[test]
    fn grep_regex_flags_context_word_line_exact_invert_and_counts() {
        let (_dir, pfs, ch) = make_engine();
        seed(
            &pfs,
            ch,
            "/log/a.txt",
            b"zero\nfoo\nfoobar\nFOO\nfour\nfive\nfoo\n",
        );
        seed(&pfs, ch, "/log/b.log", b"nothing here\n");

        // -w word boundary + -i case-insensitive + -n line number + -m 2 max matches.
        let gw = run(
            &pfs,
            ch,
            &["grep", "-win", "-m", "2", "foo", "/log/a.txt"],
            &[],
        );
        assert_eq!(gw.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&gw.stdout), "2:foo\n4:FOO\n");

        // -x exact whole line + -c count.
        let gx = run(&pfs, ch, &["grep", "-xc", "foo", "/log/a.txt"], &[]);
        assert_eq!(String::from_utf8_lossy(&gx.stdout), "2\n");

        // -v invert match + multiple -e patterns.
        let gv = run(
            &pfs,
            ch,
            &["grep", "-v", "-e", "foo", "-e", "FOO", "/log/a.txt"],
            &[],
        );
        assert_eq!(String::from_utf8_lossy(&gv.stdout), "zero\nfour\nfive\n");

        // Context lines -C 1 produce `--` separator between non-adjacent hunks.
        let ctx = run(
            &pfs,
            ch,
            &["grep", "-n", "-C", "1", "^foo$", "/log/a.txt"],
            &[],
        );
        let ctx_s = String::from_utf8_lossy(&ctx.stdout);
        assert!(
            ctx_s.contains("1-zero\n2:foo\n3-foobar\n--\n6-five\n7:foo\n"),
            "{ctx_s}"
        );

        // -l files with matches, -L files without matches, --exclude.
        let gl = run(&pfs, ch, &["grep", "-rl", "foo", "/log"], &[]);
        assert_eq!(String::from_utf8_lossy(&gl.stdout), "/log/a.txt\n");
        let gcap = run(&pfs, ch, &["grep", "-rL", "foo", "/log"], &[]);
        assert_eq!(String::from_utf8_lossy(&gcap.stdout), "/log/b.log\n");
        let excl = run(
            &pfs,
            ch,
            &["grep", "-rL", "--exclude=*.log", "foo", "/log"],
            &[],
        );
        assert_eq!(excl.exit_code, 0);
        assert!(excl.stdout.is_empty());

        // -q quiet exits 0 with empty stdout on match, 1 on miss.
        let q_hit = run(&pfs, ch, &["grep", "-q", "four", "/log/a.txt"], &[]);
        assert_eq!(q_hit.exit_code, 0);
        assert!(q_hit.stdout.is_empty());
        let q_miss = run(&pfs, ch, &["grep", "-q", "zzz", "/log/a.txt"], &[]);
        assert_eq!(q_miss.exit_code, 1);

        // Invalid regex and unsupported flag return exit code 2.
        assert_eq!(
            run(&pfs, ch, &["grep", "[unclosed", "/log/a.txt"], &[]).exit_code,
            2
        );
        assert_eq!(run(&pfs, ch, &["grep", "-Z", "a"], b"a").exit_code, 2);
    }

    #[test]
    fn find_boolean_combinators_depth_size_regex_json_and_print0() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/t/a.py", b"123456789012345"); // 15 bytes
        seed(&pfs, ch, "/t/B.RS", b"12"); // 2 bytes
        seed(&pfs, ch, "/t/deep/c.py", b"hello");

        // -maxdepth 1 excludes /t/deep/c.py; -mindepth 1 excludes /t itself.
        let depth = run(
            &pfs,
            ch,
            &[
                "find",
                "/t",
                "-mindepth",
                "1",
                "-maxdepth",
                "1",
                "-type",
                "f",
            ],
            &[],
        );
        let d_s = String::from_utf8_lossy(&depth.stdout);
        assert!(d_s.contains("/t/a.py"));
        assert!(d_s.contains("/t/B.RS"));
        assert!(!d_s.contains("/t/deep/c.py"));

        // Boolean grouping: ( -iname *.rs -o -size +10c ) -a -not -path *deep*
        let expr = run(
            &pfs,
            ch,
            &[
                "find", "/t", "-type", "f", "(", "-iname", "*.rs", "-o", "-size", "+10c", ")",
                "-not", "-path", "*deep*",
            ],
            &[],
        );
        assert_eq!(expr.exit_code, 0);
        let e_s = String::from_utf8_lossy(&expr.stdout);
        assert!(e_s.contains("/t/a.py") && e_s.contains("/t/B.RS") && !e_s.contains("deep"));

        // -regex + -print0.
        let re_p0 = run(
            &pfs,
            ch,
            &["find", "/t", "-regex", r"/t/deep/.*\.py$", "-print0"],
            &[],
        );
        assert_eq!(re_p0.stdout, b"/t/deep/c.py\0");

        // -json output parses cleanly.
        let jf = run(&pfs, ch, &["find", "/t", "-type", "d", "-json"], &[]);
        assert_eq!(jf.exit_code, 0);
        let rows: serde_json::Value = serde_json::from_slice(&jf.stdout).unwrap();
        assert!(rows.as_array().unwrap().len() >= 2);

        // Size predicates < and == and syntax errors.
        let small = run(&pfs, ch, &["find", "/t", "-type", "f", "-size", "-3c"], &[]);
        assert_eq!(String::from_utf8_lossy(&small.stdout), "/t/B.RS\n");
        let exact = run(&pfs, ch, &["find", "/t", "-type", "f", "-size", "5c"], &[]);
        assert_eq!(String::from_utf8_lossy(&exact.stdout), "/t/deep/c.py\n");

        // All forbidden POSIX flags rejected with exit code 2.
        for flag in FORBIDDEN_POSIX_FIND_FLAGS {
            let res = run(&pfs, ch, &["find", "/t", flag], &[]);
            assert_eq!(res.exit_code, 2, "expected exit 2 for {flag}");
        }
        assert_eq!(
            run(&pfs, ch, &["find", "/t", "(", "-empty"], &[]).exit_code,
            2
        );
        assert_eq!(
            run(&pfs, ch, &["find", "/t", "-type", "l"], &[]).exit_code,
            2
        );
        assert_eq!(
            run(&pfs, ch, &["find", "/t", "-size", "bad"], &[]).exit_code,
            2
        );
    }

    #[test]
    fn diff_whitespace_blank_case_labels_recursive_dirs_and_errors() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/w1.txt", b"a  b\n\nc\n");
        seed(&pfs, ch, "/w2.txt", b"a b\nc\n");
        seed(&pfs, ch, "/c1.txt", b"Hello\n");
        seed(&pfs, ch, "/c2.txt", b"hello\n");

        // -b -B treats space-change and blank lines as identical.
        assert_eq!(
            run(&pfs, ch, &["diff", "-bB", "/w1.txt", "/w2.txt"], &[]).exit_code,
            0
        );
        assert_eq!(
            run(&pfs, ch, &["diff", "-i", "/c1.txt", "/c2.txt"], &[]).exit_code,
            0
        );

        // Custom --label with --unified=0.
        let lbl = run(
            &pfs,
            ch,
            &[
                "diff",
                "--unified=0",
                "--label",
                "OLD",
                "--label",
                "NEW",
                "/c1.txt",
                "/c2.txt",
            ],
            &[],
        );
        assert_eq!(lbl.exit_code, 1);
        let ls = String::from_utf8_lossy(&lbl.stdout);
        assert!(ls.contains("--- OLD"), "{ls}");
        assert!(ls.contains("+++ NEW"), "{ls}");

        // Recursive directory diff reports Only in + file diffs.
        seed(&pfs, ch, "/d1/same.txt", b"ok\n");
        seed(&pfs, ch, "/d2/same.txt", b"ok\n");
        seed(&pfs, ch, "/d1/only_left.txt", b"L\n");
        seed(&pfs, ch, "/d2/only_right.txt", b"R\n");
        seed(&pfs, ch, "/d1/changed.txt", b"v1\n");
        seed(&pfs, ch, "/d2/changed.txt", b"v2\n");
        let rd = run(&pfs, ch, &["diff", "-ru", "/d1", "/d2"], &[]);
        assert_eq!(rd.exit_code, 1);
        let rs = String::from_utf8_lossy(&rd.stdout);
        assert!(rs.contains("Only in /d1: only_left.txt"), "{rs}");
        assert!(rs.contains("Only in /d2: only_right.txt"), "{rs}");
        assert!(rs.contains("-v1") && rs.contains("+v2"), "{rs}");

        // Single-file cross-channel diff via --from-channel / --to-channel.
        let _ = run(&pfs, ch, &["patchfs", "fork", "b2"], &[]);
        let single_ch = run(
            &pfs,
            ch,
            &[
                "diff",
                "-u",
                "--from-channel",
                "main",
                "--to-channel",
                "b2",
                "/c1.txt",
            ],
            &[],
        );
        assert_eq!(single_ch.exit_code, 0);

        // Invalid option & wrong operand count -> exit 2.
        assert_eq!(
            run(&pfs, ch, &["diff", "-Z", "/c1.txt", "/c2.txt"], &[]).exit_code,
            2
        );
        assert_eq!(run(&pfs, ch, &["diff", "/c1.txt"], &[]).exit_code, 2);
    }

    #[test]
    fn cmp_verbose_max_bytes_eof_and_errors() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/p1.bin", b"ABCD12");
        seed(&pfs, ch, "/p2.bin", b"ABCD99");
        seed(&pfs, ch, "/short.bin", b"ABCD");

        assert_eq!(
            run(&pfs, ch, &["cmp", "-n", "4", "/p1.bin", "/p2.bin"], &[]).exit_code,
            0
        );
        let verb = run(&pfs, ch, &["cmp", "-l", "/p1.bin", "/p2.bin"], &[]);
        assert_eq!(verb.exit_code, 1);
        assert_eq!(String::from_utf8_lossy(&verb.stdout).lines().count(), 2);

        let eof = run(&pfs, ch, &["cmp", "/p1.bin", "/short.bin"], &[]);
        assert_eq!(eof.exit_code, 1);
        assert!(String::from_utf8_lossy(&eof.stderr).contains("EOF on /short.bin after byte 4"));

        assert_eq!(
            run(&pfs, ch, &["cmp", "-n", "bad", "/p1.bin", "/p2.bin"], &[]).exit_code,
            2
        );
        assert_eq!(
            run(&pfs, ch, &["cmp", "-z", "/p1.bin", "/p2.bin"], &[]).exit_code,
            2
        );
        assert_eq!(run(&pfs, ch, &["cmp", "/p1.bin"], &[]).exit_code, 2);
    }

    #[test]
    fn sort_reverse_numeric_fold_case_keys_and_delimiters() {
        let (_dir, pfs, ch) = make_engine();
        let rev = run(&pfs, ch, &["sort", "-r"], b"b\na\nc\n");
        assert_eq!(String::from_utf8_lossy(&rev.stdout), "c\nb\na\n");

        let fold = run(&pfs, ch, &["sort", "-fu"], b"Beta\nalpha\nbeta\n");
        assert_eq!(String::from_utf8_lossy(&fold.stdout), "alpha\nBeta\n");

        let keyed = run(
            &pfs,
            ch,
            &["sort", "-t", ",", "-k", "2,2", "-n"],
            b"z,100\na,2\nm,15\n",
        );
        assert_eq!(String::from_utf8_lossy(&keyed.stdout), "a,2\nm,15\nz,100\n");

        assert_eq!(run(&pfs, ch, &["sort", "-t"], b"").exit_code, 2);
        assert_eq!(run(&pfs, ch, &["sort", "-k", "bad"], b"").exit_code, 2);
        assert_eq!(run(&pfs, ch, &["sort", "-Z"], b"").exit_code, 2);
    }

    #[test]
    fn uniq_flags_count_dup_unique_and_ignore_case() {
        let (_dir, pfs, ch) = make_engine();
        let data = b"Apple\napple\nbanana\ncherry\ncherry\n";

        let d = run(&pfs, ch, &["uniq", "-di"], data);
        assert_eq!(String::from_utf8_lossy(&d.stdout), "Apple\ncherry\n");

        let u = run(&pfs, ch, &["uniq", "-ui"], data);
        assert_eq!(String::from_utf8_lossy(&u.stdout), "banana\n");

        let c = run(&pfs, ch, &["uniq", "-ci"], data);
        assert_eq!(
            String::from_utf8_lossy(&c.stdout),
            "      2 Apple\n      1 banana\n      2 cherry\n"
        );

        assert_eq!(run(&pfs, ch, &["uniq", "-Z"], data).exit_code, 2);
    }

    #[test]
    fn cut_fields_chars_bytes_suppress_and_open_ranges() {
        let (_dir, pfs, ch) = make_engine();
        let open_end = run(&pfs, ch, &["cut", "-d:", "-f2-"], b"a:b:c:d\n");
        assert_eq!(String::from_utf8_lossy(&open_end.stdout), "b:c:d\n");

        let open_start = run(&pfs, ch, &["cut", "-d,", "-f-2"], b"1,2,3\n");
        assert_eq!(String::from_utf8_lossy(&open_start.stdout), "1,2\n");

        let sup = run(&pfs, ch, &["cut", "-d,", "-f1", "-s"], b"nodelim\nx,y\n");
        assert_eq!(String::from_utf8_lossy(&sup.stdout), "x\n");
        let pass = run(&pfs, ch, &["cut", "-d,", "-f1"], b"nodelim\nx,y\n");
        assert_eq!(String::from_utf8_lossy(&pass.stdout), "nodelim\nx\n");

        // Multi-byte UTF-8 characters vs raw bytes.
        let chars = run(&pfs, ch, &["cut", "-c", "1-4"], "café!\n".as_bytes());
        assert_eq!(String::from_utf8_lossy(&chars.stdout), "café\n");
        let bytes = run(&pfs, ch, &["cut", "-b", "1-3"], b"abcdef\n");
        assert_eq!(bytes.stdout, b"abc\n");

        assert_eq!(run(&pfs, ch, &["cut", "-d", ","], b"a,b\n").exit_code, 2);
        assert_eq!(run(&pfs, ch, &["cut", "-f", "bad"], b"a\n").exit_code, 2);
    }

    #[test]
    fn tr_translate_delete_squeeze_complement_and_escapes() {
        let (_dir, pfs, ch) = make_engine();
        assert_eq!(
            run(&pfs, ch, &["tr", "-d", "0-9"], b"a1b23c\n").stdout,
            b"abc\n"
        );
        assert_eq!(
            run(&pfs, ch, &["tr", "-s", " "], b"a   b  c\n").stdout,
            b"a b c\n"
        );
        assert_eq!(
            run(&pfs, ch, &["tr", "-cd", r"a-z\n"], b"hi 123!\n").stdout,
            b"hi\n"
        );
        // Shorter set2 clamps to its final character; escape sequences work.
        assert_eq!(
            run(&pfs, ch, &["tr", r"\t", " "], b"x\ty\n").stdout,
            b"x y\n"
        );
        assert_eq!(
            run(&pfs, ch, &["tr", "abc", "X"], b"abcdef\n").stdout,
            b"XXXdef\n"
        );
        assert_eq!(run(&pfs, ch, &["tr"], b"").exit_code, 2);
        assert_eq!(run(&pfs, ch, &["tr", "-Z", "a", "b"], b"").exit_code, 2);
    }

    #[test]
    fn digest_sha256sum_b3sum_check_mode_and_tamper_detection() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/a.bin", b"alpha");
        seed(&pfs, ch, "/b.bin", b"beta");

        let s256 = run(&pfs, ch, &["sha256sum", "/a.bin", "/b.bin"], &[]);
        assert_eq!(s256.exit_code, 0);
        let chk_ok = run(&pfs, ch, &["sha256sum", "-c"], &s256.stdout);
        assert_eq!(chk_ok.exit_code, 0);
        let ok_s = String::from_utf8_lossy(&chk_ok.stdout);
        assert!(ok_s.contains("/a.bin: OK") && ok_s.contains("/b.bin: OK"));

        // Tamper with /b.bin -> check fails with exit code 1.
        seed(&pfs, ch, "/b.bin", b"tampered");
        let chk_fail = run(&pfs, ch, &["sha256sum", "-c"], &s256.stdout);
        assert_eq!(chk_fail.exit_code, 1);
        let fail_s = String::from_utf8_lossy(&chk_fail.stdout);
        assert!(fail_s.contains("/a.bin: OK") && fail_s.contains("/b.bin: FAILED"));

        // Missing file & malformed manifest line fail closed.
        let miss = run(
            &pfs,
            ch,
            &["sha256sum", "-c"],
            b"0000 /no_such.bin\nbadline\n",
        );
        assert_eq!(miss.exit_code, 1);
        assert!(String::from_utf8_lossy(&miss.stdout).contains("FAILED open or read"));

        // b3sum check mode pass + fail.
        let b3 = run(&pfs, ch, &["b3sum", "/a.bin"], &[]);
        assert_eq!(
            run(&pfs, ch, &["b3sum", "--check"], &b3.stdout).exit_code,
            0
        );
        assert_eq!(run(&pfs, ch, &["b3sum", "-Z"], &[]).exit_code, 2);
    }

    #[test]
    fn tree_ops_cp_recursive_rm_root_guard_mkdir_touch_echo_pwd_and_dispatch() {
        let (_dir, pfs, ch) = make_engine();
        // Empty argv and denied commands.
        assert_eq!(execute_patchfs_cli(&pfs, ch, &[], "/", &[]).exit_code, 2);
        let denied = run(&pfs, ch, &["bash", "-c", "id"], &[]);
        assert_eq!(denied.exit_code, 126);
        assert!(String::from_utf8_lossy(&denied.stderr).contains("non-allowlisted command"));

        assert_eq!(run(&pfs, ch, &["true"], &[]).exit_code, 0);
        assert_eq!(run(&pfs, ch, &["false"], &[]).exit_code, 1);
        assert_eq!(
            run(&pfs, ch, &["echo", "hi", "there"], &[]).stdout,
            b"hi there\n"
        );
        assert_eq!(
            run(&pfs, ch, &["echo", "-n", "no-nl"], &[]).stdout,
            b"no-nl"
        );
        assert_eq!(
            run_cwd(&pfs, ch, "/work/sub/../../../..", &["pwd"], &[]).stdout,
            b"/\n"
        );

        // mkdir vs mkdir -p
        assert_eq!(run(&pfs, ch, &["mkdir", "-p", "/a/b"], &[]).exit_code, 0);
        assert_eq!(run(&pfs, ch, &["mkdir", "-p", "/a/b"], &[]).exit_code, 0);
        assert_eq!(run(&pfs, ch, &["mkdir", "/a/b"], &[]).exit_code, 1);

        // touch creates empty file and does not clobber existing data.
        assert_eq!(run(&pfs, ch, &["touch", "/a/b/new.txt"], &[]).exit_code, 0);
        seed(&pfs, ch, "/a/b/keep.txt", b"data");
        assert_eq!(run(&pfs, ch, &["touch", "/a/b/keep.txt"], &[]).exit_code, 0);
        assert_eq!(
            run(&pfs, ch, &["cat", "/a/b/keep.txt"], &[]).stdout,
            b"data"
        );

        // cp dir without -r fails; cp -r succeeds; cp file into dir uses basename.
        assert_eq!(run(&pfs, ch, &["cp", "/a", "/a_copy"], &[]).exit_code, 1);
        assert_eq!(
            run(&pfs, ch, &["cp", "-r", "/a", "/a_copy"], &[]).exit_code,
            0
        );
        assert_eq!(
            run(&pfs, ch, &["cat", "/a_copy/b/keep.txt"], &[]).stdout,
            b"data"
        );
        assert_eq!(run(&pfs, ch, &["mkdir", "/dest"], &[]).exit_code, 0);
        assert_eq!(
            run(&pfs, ch, &["cp", "/a/b/keep.txt", "/dest"], &[]).exit_code,
            0
        );
        assert_eq!(
            run(&pfs, ch, &["cat", "/dest/keep.txt"], &[]).stdout,
            b"data"
        );

        // rm refuses virtual root /, refuses dir without -r, -f ignores missing.
        let rm_root = run(&pfs, ch, &["rm", "-rf", "/"], &[]);
        assert_eq!(rm_root.exit_code, 1);
        assert!(String::from_utf8_lossy(&rm_root.stderr).contains("virtual root"));
        assert_eq!(run(&pfs, ch, &["rm", "/a_copy"], &[]).exit_code, 1);
        assert_eq!(
            run(&pfs, ch, &["rm", "-f", "/nonexistent"], &[]).exit_code,
            0
        );
    }

    #[test]
    fn patchfs_subcommands_channels_fork_snapshot_diff_conflicts_and_root_escape() {
        let (_dir, pfs, ch) = make_engine();
        seed(&pfs, ch, "/doc.txt", b"hello world\n");

        // Root-escape clamping: `../../../../doc.txt` from `/sub/dir` resolves safely inside virtual root.
        let clamped = run_cwd(&pfs, ch, "/sub/dir", &["cat", "../../../../doc.txt"], &[]);
        assert_eq!(clamped.exit_code, 0);
        assert_eq!(clamped.stdout, b"hello world\n");
        assert_eq!(run(&pfs, ch, &["cat", "bad\0path"], &[]).exit_code, 1);

        // Snapshot + readonly fork + channels listing (text & JSON).
        let snap = run(&pfs, ch, &["patchfs", "snapshot", "v1"], &[]);
        assert_eq!(snap.exit_code, 0);
        assert!(String::from_utf8_lossy(&snap.stdout).contains("v1"));

        let ro_fork = run(
            &pfs,
            ch,
            &["patchfs", "fork", "ro-branch", "--readonly"],
            &[],
        );
        assert_eq!(ro_fork.exit_code, 0);

        let ch_txt = run(&pfs, ch, &["patchfs", "channels"], &[]);
        assert!(String::from_utf8_lossy(&ch_txt.stdout).contains("ro-branch"));
        let ch_json = run(&pfs, ch, &["patchfs", "channels", "--json"], &[]);
        let parsed: serde_json::Value = serde_json::from_slice(&ch_json.stdout).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 2);

        // Fork rw branch, create concurrent conflicting splices, and verify patchfs conflicts & find -conflicts!
        let rw_fork = run(&pfs, ch, &["patchfs", "fork", "rw-branch"], &[]);
        assert_eq!(rw_fork.exit_code, 0);
        let rw_id = ChannelId::new(
            String::from_utf8_lossy(&rw_fork.stdout)
                .split_whitespace()
                .next()
                .unwrap()
                .parse()
                .unwrap(),
        );
        {
            let cancel = CancellationToken::default();
            let bp = resolve_patchfs_path("/", "/doc.txt").unwrap();
            let mut guard = lock_unpoisoned(&pfs);
            let _c1 = guard
                .splice_bytes(
                    ch,
                    &bp,
                    parru_os::patchfs::ByteSplice::new(0, 5, b"ALPHA".to_vec()),
                    change_meta("c1"),
                    &cancel,
                )
                .unwrap();
            let c2 = guard
                .splice_bytes(
                    rw_id,
                    &bp,
                    parru_os::patchfs::ByteSplice::new(0, 5, b"BETA".to_vec()),
                    change_meta("c2"),
                    &cancel,
                )
                .unwrap();
            let _ = guard.apply_change(ch, &c2, &cancel).unwrap();
        }
        let conf = run(&pfs, ch, &["patchfs", "conflicts"], &[]);
        assert_eq!(conf.exit_code, 0);
        assert!(String::from_utf8_lossy(&conf.stdout).contains("/doc.txt"));

        let find_conf = run(&pfs, ch, &["find", "/", "-conflicts"], &[]);
        assert_eq!(String::from_utf8_lossy(&find_conf.stdout), "/doc.txt\n");

        let ls_conf = run(&pfs, ch, &["ls", "-l", "/doc.txt"], &[]);
        assert!(String::from_utf8_lossy(&ls_conf.stdout).contains("f !"));

        // patchfs diff (summary, --json, --unified) + unknown subcommand.
        let pdiff = run(&pfs, ch, &["patchfs", "diff", "ro-branch"], &[]);
        assert_eq!(pdiff.exit_code, 0);
        assert!(String::from_utf8_lossy(&pdiff.stdout).contains("M doc.txt"));
        let pdiff_json = run(&pfs, ch, &["patchfs", "diff", "ro-branch", "--json"], &[]);
        assert!(String::from_utf8_lossy(&pdiff_json.stdout).contains("\"modified\""));
        let pdiff_u = run(&pfs, ch, &["patchfs", "diff", "ro-branch", "-u"], &[]);
        assert_eq!(pdiff_u.exit_code, 1);

        let pstats = run(&pfs, ch, &["patchfs", "stats"], &[]);
        assert!(String::from_utf8_lossy(&pstats.stdout).contains("duckdb_version"));
        let paudit = run(&pfs, ch, &["patchfs", "audit"], &[]);
        assert!(String::from_utf8_lossy(&paudit.stdout).contains("ADOPT"));
        assert_eq!(run(&pfs, ch, &["patchfs", "unknown-sub"], &[]).exit_code, 2);
        assert_eq!(run(&pfs, ch, &["patchfs"], &[]).exit_code, 2);
    }

    #[test]
    fn gate2a_redteam_cli_acl_denies_grep_diff_patchfs_ls_and_digest_bypasses() {
        use parru_os::patchfs::{PatchFsAclRule, PathAccessMode};

        let (_dir, pfs, ch) = make_engine();
        let secret_marker = "TOP_SECRET_DENY_TOKEN_424242";
        seed(&pfs, ch, "/work/public.txt", b"hello public\n");
        seed(
            &pfs,
            ch,
            "/work/secret.key",
            format!("{secret_marker}\n").as_bytes(),
        );
        seed(
            &pfs,
            ch,
            "/work/my secret.key",
            format!("SPACE_{secret_marker}\n").as_bytes(),
        );
        seed(&pfs, ch, "/work/empty/placeholder.txt", b"placeholder\n");

        // Fork a branch and mutate public + splice secret.key concurrently to test diff & conflicts.
        let br_ch = {
            let mut g = lock_unpoisoned(&pfs);
            g.fork_channel(ch, "other", AccessMode::ReadWrite).unwrap()
        };
        seed(&pfs, br_ch.id, "/work/public.txt", b"hello branch\n");
        // Also introduce a conflict on the denied file to test `patchfs conflicts` filtering.
        {
            let cancel = CancellationToken::default();
            let bp = resolve_patchfs_path("/", "/work/secret.key").unwrap();
            let mut g = lock_unpoisoned(&pfs);
            let _c1 = g
                .splice_bytes(
                    ch,
                    &bp,
                    parru_os::patchfs::ByteSplice::new(0, 3, b"AAA".to_vec()),
                    change_meta("c1"),
                    &cancel,
                )
                .unwrap();
            let c2 = g
                .splice_bytes(
                    br_ch.id,
                    &bp,
                    parru_os::patchfs::ByteSplice::new(0, 3, b"BBB".to_vec()),
                    change_meta("c2"),
                    &cancel,
                )
                .unwrap();
            let _ = g.apply_change(ch, &c2, &cancel).unwrap();
        }

        let acl = PatchFsPathAcl::from_rules_with_default(
            vec![
                PatchFsAclRule::prefix("/work", PathAccessMode::ReadWrite).unwrap(),
                PatchFsAclRule::glob("*.key", PathAccessMode::Deny).unwrap(),
            ],
            PathAccessMode::ReadOnly,
        )
        .unwrap();
        let run_acl = |argv: &[&str]| {
            let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
            execute_patchfs_cli_with_acl(&pfs, ch, Some(&acl), &owned, "/", &[])
        };

        // P0-1: grep -e<PAT>, -re<PAT>, and --channel=<name> MUST NOT read Deny files!
        let g1 = run_acl(&["grep", "-e.", "/work/secret.key"]);
        assert_ne!(g1.exit_code, 0);
        assert!(!String::from_utf8_lossy(&g1.stdout).contains(secret_marker));
        assert!(String::from_utf8_lossy(&g1.stderr).contains("EACCES"));

        let g2 = run_acl(&["grep", "-re.", "/work/secret.key"]);
        assert_ne!(g2.exit_code, 0);
        assert!(!String::from_utf8_lossy(&g2.stdout).contains(secret_marker));

        let g3 = run_acl(&["grep", "-r", "--channel=other", ".", "/work"]);
        assert_eq!(g3.exit_code, 0);
        let g3_out = String::from_utf8_lossy(&g3.stdout);
        assert!(g3_out.contains("hello branch"));
        assert!(!g3_out.contains(secret_marker));
        assert!(!g3_out.contains("secret.key"));

        // P0-2: diff -r, diff --channel, patchfs diff --unified, patchfs conflicts, ls with spaces!
        let d_rec = run_acl(&["diff", "-ru", "/work", "/work/empty"]);
        let d_rec_out = String::from_utf8_lossy(&d_rec.stdout);
        assert!(!d_rec_out.contains(secret_marker));
        assert!(!d_rec_out.contains("secret.key"));

        let d_ch = run_acl(&["diff", "-u", "--channel", "other"]);
        let d_ch_out = String::from_utf8_lossy(&d_ch.stdout);
        assert!(d_ch_out.contains("hello public"));
        assert!(!d_ch_out.contains(secret_marker));
        assert!(!d_ch_out.contains("secret.key"));

        let pd_u = run_acl(&["patchfs", "diff", "other", "--unified"]);
        let pd_u_out = String::from_utf8_lossy(&pd_u.stdout);
        assert!(pd_u_out.contains("hello public"));
        assert!(!pd_u_out.contains(secret_marker));
        assert!(!pd_u_out.contains("secret.key"));

        let pconf = run_acl(&["patchfs", "conflicts"]);
        assert_eq!(pconf.exit_code, 0);
        assert!(!String::from_utf8_lossy(&pconf.stdout).contains("secret.key"));

        let ls_out = run_acl(&["ls", "-l", "/work"]);
        assert_eq!(ls_out.exit_code, 0);
        let ls_text = String::from_utf8_lossy(&ls_out.stdout);
        assert!(ls_text.contains("public.txt"));
        assert!(!ls_text.contains("secret.key"));
        assert!(!ls_text.contains("my secret.key"));

        // Bonus P0-2: sha256sum -c manifest referencing a Deny file MUST fail open/read!
        let expected_hash = digest_hex(b"AAA_SECRET", HashKind::Sha256);
        seed(
            &pfs,
            ch,
            "/work/manifest.txt",
            format!("{expected_hash}  /work/secret.key\n").as_bytes(),
        );
        let dig = run_acl(&["sha256sum", "-c", "/work/manifest.txt"]);
        assert_ne!(dig.exit_code, 0);
        assert!(String::from_utf8_lossy(&dig.stdout).contains("FAILED open or read"));

        // P0-2: patchfs fork & snapshot MUST be rejected under a read-only ACL or RO channel!
        let ro_acl = PatchFsPathAcl::read_only_all();
        let owned_fork: Vec<String> = ["patchfs", "fork", "escape"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let fork_denied =
            execute_patchfs_cli_with_acl(&pfs, ch, Some(&ro_acl), &owned_fork, "/", &[]);
        assert_ne!(fork_denied.exit_code, 0);
        assert!(String::from_utf8_lossy(&fork_denied.stderr).contains("EROFS"));
    }
}
