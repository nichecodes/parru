//! Fail-closed `uv` pure-Python wheel verifier, Git tree validator, and PatchFS bootstrapper
//! (`#![forbid(unsafe_code)]`).
//!
//! Security invariants (SEC-05):
//! - Zero host `git` subprocesses and zero host `uv build` / PEP 517 build hooks.
//!   All Git fetching (`dulwich`) and PEP 517 wheel builds execute strictly inside
//!   Parru's two-stage Wasm64 sandbox.
//! - Validates every Git tree entry before Stage 2 handoff:
//!   - Rejects symlinks (`0o120000`), submodules/gitlinks (`0o160000`), and non-regular modes.
//!   - Rejects path traversal (`..`, `.`), absolute paths, backslashes, NUL/control bytes,
//!     and `.git` metadata entries.
//!   - Enforces file-count, per-file byte, and total workspace byte caps.
//! - Validates every wheel entry before unpacking into `/lib/site-packages`:
//!   - Rejects path traversal (`..`), absolute paths, backslashes, and symlinks.
//!   - Rejects native shared libraries (`.so`, `.pyd`, `.dylib`, `.dll`, `.exe`).
//!   - Verifies `dist-info/RECORD` SHA-256 digests (`sha256=<urlsafe-b64>`).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

const FORBIDDEN_SUFFIXES: &[&str] = &[".so", ".pyd", ".dylib", ".dll", ".exe"];

/// Git tree mode for a regular non-executable file.
pub const GIT_MODE_REGULAR: u32 = 0o100644;
/// Git tree mode for a regular executable file.
pub const GIT_MODE_EXECUTABLE: u32 = 0o100755;
/// Git tree mode for a subtree directory.
pub const GIT_MODE_DIR: u32 = 0o040000;
/// Git tree mode for a symbolic link (always rejected).
pub const GIT_MODE_SYMLINK: u32 = 0o120000;
/// Git tree mode for a submodule / gitlink (always rejected).
pub const GIT_MODE_SUBMODULE: u32 = 0o160000;

/// Default maximum number of regular files accepted from a fetched Git tree.
pub const DEFAULT_MAX_GIT_TREE_FILES: usize = 4_096;
/// Default maximum single regular-file size (10 MiB) accepted from a fetched Git tree.
pub const DEFAULT_MAX_GIT_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Default maximum cumulative regular-file bytes (50 MiB) accepted from a fetched Git tree.
pub const DEFAULT_MAX_GIT_TOTAL_BYTES: u64 = 50 * 1024 * 1024;

/// Errors returned while validating a wheel file list for PatchFS installation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WheelBootstrapError {
    InvalidPath(String),
    NativeBinaryForbidden(String),
    MissingRecord,
    DigestMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    UnlistedFile(String),
}

/// Validated pure-Python wheel entry ready to stage into PatchFS `/lib/site-packages`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedWheelFile {
    pub patchfs_path: String,
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
}

/// Errors returned while validating Git source tree entries for sandboxed Stage 2 PEP 517 builds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GitTreeValidationError {
    InvalidCommitId(String),
    InvalidPath(String),
    SymlinkForbidden(String),
    SubmoduleForbidden(String),
    UnsupportedMode { path: String, mode: u32 },
    FileTooLarge { path: String, size: u64, limit: u64 },
    TotalSizeExceeded { total: u64, limit: u64 },
    FileCountExceeded { count: usize, limit: usize },
    DuplicatePath(String),
}

/// Resource caps enforced when validating regular-file blobs extracted from a Git commit tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GitTreeLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for GitTreeLimits {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_GIT_TREE_FILES,
            max_file_bytes: DEFAULT_MAX_GIT_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_GIT_TOTAL_BYTES,
        }
    }
}

/// Validated regular-file blob extracted from a Git commit tree (safe for offline Stage 2 build).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedGitBlob {
    pub rel_path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
}

/// Return `true` only for inert Windows launcher stubs bundled inside
/// `pip`, `distlib`, `installer`, or `setuptools` (never staged into PatchFS).
pub fn is_inert_distlib_launcher(rel_path: &str) -> bool {
    if matches!(
        rel_path,
        "pip/_vendor/distlib/w32.exe"
            | "pip/_vendor/distlib/w64.exe"
            | "pip/_vendor/distlib/t32.exe"
            | "pip/_vendor/distlib/t64.exe"
            | "pip/_vendor/distlib/w64-arm.exe"
            | "pip/_vendor/distlib/t64-arm.exe"
            | "distlib/w32.exe"
            | "distlib/w64.exe"
            | "distlib/t32.exe"
            | "distlib/t64.exe"
            | "distlib/w64-arm.exe"
            | "distlib/t64-arm.exe"
            | "installer/_scripts/w32.exe"
            | "installer/_scripts/w64.exe"
            | "installer/_scripts/w_arm.exe"
            | "installer/_scripts/t32.exe"
            | "installer/_scripts/t64.exe"
            | "installer/_scripts/t_arm.exe"
    ) {
        return true;
    }
    if let Some(name) = rel_path.strip_prefix("setuptools/") {
        return matches!(
            name,
            "cli.exe"
                | "cli-32.exe"
                | "cli-64.exe"
                | "cli-arm64.exe"
                | "gui.exe"
                | "gui-32.exe"
                | "gui-64.exe"
                | "gui-arm64.exe"
        );
    }
    false
}

/// Returns `true` if `bytes` begin with a known native executable/object magic header
/// (ELF, PE/COFF `MZ`, Mach-O 32/64/fat, or raw WebAssembly `\0asm`).
pub fn has_executable_magic(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\x7fELF") || bytes.starts_with(b"\x00asm") {
        return true;
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 64 {
        return true;
    }
    if bytes.len() >= 4 {
        let head = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            head,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
        ) {
            return true;
        }
    }
    false
}

/// Validate a wheel archive's member path against traversal and native-binary rules.
pub fn validate_wheel_member_path(rel_path: &str) -> Result<String, WheelBootstrapError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return Err(WheelBootstrapError::InvalidPath(rel_path.to_owned()));
    }
    let lower = rel_path.to_ascii_lowercase();
    for suffix in FORBIDDEN_SUFFIXES {
        if lower.ends_with(suffix) || lower.contains(&format!("{suffix}.")) {
            return Err(WheelBootstrapError::NativeBinaryForbidden(
                rel_path.to_owned(),
            ));
        }
    }
    let mut parts = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(WheelBootstrapError::InvalidPath(rel_path.to_owned()));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Verify wheel entries against its `*.dist-info/RECORD` SHA-256 manifest.
///
/// Each input pair is `(relative_member_path, member_bytes)`. Returns verified
/// PatchFS target paths under `/lib/site-packages/<member>`.
pub fn verify_pure_python_wheel_entries(
    entries: &[(String, Vec<u8>)],
) -> Result<Vec<VerifiedWheelFile>, WheelBootstrapError> {
    let mut record_path: Option<&str> = None;
    let mut record_bytes: Option<&[u8]> = None;

    for (path, bytes) in entries {
        let clean = validate_wheel_member_path(path)?;
        if clean.to_ascii_lowercase().ends_with(".bin") && has_executable_magic(bytes) {
            return Err(WheelBootstrapError::NativeBinaryForbidden(clean));
        }
        if clean.ends_with(".dist-info/RECORD") {
            record_path = Some(path.as_str());
            record_bytes = Some(bytes.as_slice());
        }
    }
    let (Some(rec_name), Some(rec_raw)) = (record_path, record_bytes) else {
        return Err(WheelBootstrapError::MissingRecord);
    };
    let rec_text = std::str::from_utf8(rec_raw)
        .map_err(|_| WheelBootstrapError::InvalidPath(rec_name.to_owned()))?;

    let mut expected_hashes: BTreeMap<String, String> = BTreeMap::new();
    for line in rec_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut cols = line.splitn(3, ',');
        let member = cols.next().unwrap_or("");
        let hash_field = cols.next().unwrap_or("");
        if member == rec_name || hash_field.is_empty() {
            continue;
        }
        let clean = validate_wheel_member_path(member)?;
        if let Some(b64) = hash_field.strip_prefix("sha256=") {
            expected_hashes.insert(clean, b64.to_owned());
        }
    }

    let mut verified = Vec::with_capacity(entries.len());
    for (path, bytes) in entries {
        let clean = validate_wheel_member_path(path)?;
        let digest = Sha256::digest(bytes);
        let hex = hex_lower(&digest);
        if clean != rec_name {
            let Some(expected_b64) = expected_hashes.get(&clean) else {
                return Err(WheelBootstrapError::UnlistedFile(clean));
            };
            let actual_b64 = base64url_no_pad(&digest);
            if &actual_b64 != expected_b64 {
                return Err(WheelBootstrapError::DigestMismatch {
                    path: clean,
                    expected: expected_b64.clone(),
                    actual: actual_b64,
                });
            }
        }
        verified.push(VerifiedWheelFile {
            patchfs_path: format!("/lib/site-packages/{clean}"),
            bytes: bytes.clone(),
            sha256_hex: hex,
        });
    }
    Ok(verified)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64url_no_pad(bytes: &[u8]) -> String {
    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = u32::from(bytes[i]);
        let b1 = if i + 1 < bytes.len() {
            u32::from(bytes[i + 1])
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            u32::from(bytes[i + 2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPH[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPH[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(ALPH[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(ALPH[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

/// Validate a pinned 40-hex Git commit SHA-1 identifier (lowercase hex only).
pub fn validate_git_commit_id(commit_id: &str) -> Result<String, GitTreeValidationError> {
    let trimmed = commit_id.trim();
    if trimmed.len() != 40
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(GitTreeValidationError::InvalidCommitId(
            commit_id.to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validate a relative path extracted from a Git commit tree.
///
/// Rejects empty paths, absolute paths, backslashes, NUL/ASCII control chars,
/// `.` / `..` traversal segments, empty segments, and `.git` metadata entries.
pub fn validate_git_tree_path(rel_path: &str) -> Result<String, GitTreeValidationError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GitTreeValidationError::InvalidPath(rel_path.to_owned()));
    }
    let mut parts = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.eq_ignore_ascii_case(".git") {
            return Err(GitTreeValidationError::InvalidPath(rel_path.to_owned()));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Validate a Git tree entry mode for regular-file extraction.
///
/// Explicitly rejects symlinks (`0o120000`), submodules/gitlinks (`0o160000`),
/// directories, and any non-regular file mode.
pub fn validate_git_tree_mode(rel_path: &str, mode: u32) -> Result<u32, GitTreeValidationError> {
    match mode {
        GIT_MODE_REGULAR | GIT_MODE_EXECUTABLE => Ok(mode),
        GIT_MODE_SYMLINK => Err(GitTreeValidationError::SymlinkForbidden(
            rel_path.to_owned(),
        )),
        GIT_MODE_SUBMODULE => Err(GitTreeValidationError::SubmoduleForbidden(
            rel_path.to_owned(),
        )),
        other => Err(GitTreeValidationError::UnsupportedMode {
            path: rel_path.to_owned(),
            mode: other,
        }),
    }
}

/// Validate a batch of `(rel_path, mode, bytes)` entries extracted from a fetched Git tree.
pub fn validate_git_tree_blobs(
    entries: &[(String, u32, Vec<u8>)],
    limits: &GitTreeLimits,
) -> Result<Vec<VerifiedGitBlob>, GitTreeValidationError> {
    if entries.len() > limits.max_files {
        return Err(GitTreeValidationError::FileCountExceeded {
            count: entries.len(),
            limit: limits.max_files,
        });
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes: u64 = 0;
    let mut out = Vec::with_capacity(entries.len());

    for (raw_path, mode, bytes) in entries {
        let clean = validate_git_tree_path(raw_path)?;
        let valid_mode = validate_git_tree_mode(&clean, *mode)?;
        if !seen.insert(clean.clone()) {
            return Err(GitTreeValidationError::DuplicatePath(clean));
        }
        let size = bytes.len() as u64;
        if size > limits.max_file_bytes {
            return Err(GitTreeValidationError::FileTooLarge {
                path: clean,
                size,
                limit: limits.max_file_bytes,
            });
        }
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > limits.max_total_bytes {
            return Err(GitTreeValidationError::TotalSizeExceeded {
                total: total_bytes,
                limit: limits.max_total_bytes,
            });
        }
        let digest = Sha256::digest(bytes);
        out.push(VerifiedGitBlob {
            rel_path: clean,
            mode: valid_mode,
            bytes: bytes.clone(),
            sha256_hex: hex_lower(&digest),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_native_so() {
        assert_eq!(
            validate_wheel_member_path("../evil.py"),
            Err(WheelBootstrapError::InvalidPath("../evil.py".to_owned()))
        );
        assert_eq!(
            validate_wheel_member_path("pkg/_ext.cpython-315.so"),
            Err(WheelBootstrapError::NativeBinaryForbidden(
                "pkg/_ext.cpython-315.so".to_owned()
            ))
        );
        assert_eq!(
            validate_wheel_member_path("pkg/libfoo.dylib"),
            Err(WheelBootstrapError::NativeBinaryForbidden(
                "pkg/libfoo.dylib".to_owned()
            ))
        );
    }

    #[test]
    fn verifies_valid_record_and_catches_tampering() {
        let body = b"VALUE = 42\n".to_vec();
        let digest = base64url_no_pad(&Sha256::digest(&body));
        let record = format!(
            "demo/__init__.py,sha256={digest},{}\ndemo-0.1.dist-info/RECORD,,\n",
            body.len()
        )
        .into_bytes();
        let ok = verify_pure_python_wheel_entries(&[
            ("demo/__init__.py".to_owned(), body),
            ("demo-0.1.dist-info/RECORD".to_owned(), record.clone()),
        ])
        .expect("valid wheel");
        assert_eq!(ok[0].patchfs_path, "/lib/site-packages/demo/__init__.py");

        let err = verify_pure_python_wheel_entries(&[
            ("demo/__init__.py".to_owned(), b"VALUE = 99\n".to_vec()),
            ("demo-0.1.dist-info/RECORD".to_owned(), record),
        ])
        .expect_err("tampered wheel must fail");
        assert!(matches!(err, WheelBootstrapError::DigestMismatch { .. }));
    }

    #[test]
    fn validate_wheel_member_path_rejects_malformed_and_traversal_forms() {
        for bad in [
            "",
            "/abs/path.py",
            "pkg\\win.py",
            "pkg/nul\0byte.py",
            "./mod.py",
            "pkg/./mod.py",
            "pkg/../other.py",
            "pkg/sub/..",
            "pkg//double.py",
            "pkg/trailing/",
        ] {
            assert_eq!(
                validate_wheel_member_path(bad),
                Err(WheelBootstrapError::InvalidPath(bad.to_owned())),
                "expected InvalidPath for {bad:?}"
            );
        }
        assert_eq!(
            validate_wheel_member_path("pkg/sub/mod.py"),
            Ok("pkg/sub/mod.py".to_owned())
        );
        assert_eq!(
            validate_wheel_member_path("pkg-1.0.dist-info/RECORD"),
            Ok("pkg-1.0.dist-info/RECORD".to_owned())
        );
    }

    #[test]
    fn validate_wheel_member_path_rejects_all_native_suffixes_and_versioned_so() {
        for native in [
            "pkg/ext.so",
            "pkg/EXT.SO",
            "pkg/libfoo.so.6",
            "pkg/libfoo.so.1.2.3",
            "pkg/_mod.pyd",
            "pkg/_mod.PYD",
            "pkg/libbar.dylib",
            "pkg/libbar.dylib.1",
            "pkg/baz.dll",
            "pkg/baz.DLL.bak",
            "pkg/tool.exe",
        ] {
            assert_eq!(
                validate_wheel_member_path(native),
                Err(WheelBootstrapError::NativeBinaryForbidden(
                    native.to_owned()
                )),
                "expected NativeBinaryForbidden for {native:?}"
            );
        }
        for allowed in [
            "pkg/mod.py",
            "pkg/mod.pyi",
            "pkg/data.json",
            "pkg/some_so_helper.py",
            "pkg/notes.txt",
        ] {
            assert!(
                validate_wheel_member_path(allowed).is_ok(),
                "expected pure-Python path {allowed:?} to be allowed"
            );
        }
    }

    #[test]
    fn is_inert_distlib_launcher_exact_allowlist_and_rejects_impostors() {
        for allowed in [
            "pip/_vendor/distlib/w32.exe",
            "pip/_vendor/distlib/t64-arm.exe",
            "distlib/w64.exe",
            "distlib/t32.exe",
            "installer/_scripts/w_arm.exe",
            "installer/_scripts/t64.exe",
            "setuptools/cli.exe",
            "setuptools/cli-arm64.exe",
            "setuptools/gui-64.exe",
            "setuptools/gui-arm64.exe",
        ] {
            assert!(
                is_inert_distlib_launcher(allowed),
                "expected inert launcher: {allowed}"
            );
        }
        for denied in [
            "evil/w64.exe",
            "setuptools/evil.exe",
            "setuptools/sub/cli.exe",
            "distlib/w64.exe.bak",
            "pip/_vendor/distlib/../w64.exe",
            "installer/_scripts/custom.exe",
            "",
        ] {
            assert!(
                !is_inert_distlib_launcher(denied),
                "expected non-allowlisted launcher rejected: {denied}"
            );
        }
    }

    #[test]
    fn has_executable_magic_detects_elf_pe_macho_wasm_and_ignores_text() {
        assert!(has_executable_magic(b"\x7fELF\x02\x01\x01\x00"));
        assert!(has_executable_magic(b"\x00asm\x01\x00\x00\x00"));
        // PE/COFF MZ requires at least 64 bytes (DOS header size).
        assert!(!has_executable_magic(b"MZshort"));
        let mut pe_short = vec![0u8; 63];
        pe_short[0] = b'M';
        pe_short[1] = b'Z';
        assert!(!has_executable_magic(&pe_short));
        let mut pe = vec![0u8; 64];
        pe[0] = b'M';
        pe[1] = b'Z';
        assert!(has_executable_magic(&pe));
        // Mach-O 32/64 big/little endian and fat universal header.
        for magic in [
            [0xfe, 0xed, 0xfa, 0xce],
            [0xce, 0xfa, 0xed, 0xfe],
            [0xfe, 0xed, 0xfa, 0xcf],
            [0xcf, 0xfa, 0xed, 0xfe],
            [0xca, 0xfe, 0xba, 0xbe],
        ] {
            assert!(has_executable_magic(&magic));
        }
        assert!(!has_executable_magic(b""));
        assert!(!has_executable_magic(b"def f(): return 1\n"));
        assert!(!has_executable_magic(&[0xfe, 0xed, 0xfa]));
    }

    #[test]
    fn verify_wheel_rejects_executable_bin_and_allows_data_bin() {
        let elf_bin = b"\x7fELF\x02\x01\x01\x00payload".to_vec();
        let elf_digest = base64url_no_pad(&Sha256::digest(&elf_bin));
        let elf_record = format!(
            "pkg/blob.bin,sha256={elf_digest},{}\npkg-0.1.dist-info/RECORD,,\n",
            elf_bin.len()
        )
        .into_bytes();
        assert_eq!(
            verify_pure_python_wheel_entries(&[
                ("pkg/blob.bin".to_owned(), elf_bin),
                ("pkg-0.1.dist-info/RECORD".to_owned(), elf_record),
            ]),
            Err(WheelBootstrapError::NativeBinaryForbidden(
                "pkg/blob.bin".to_owned()
            ))
        );

        // Plain non-executable `.bin` data asset with matching RECORD digest succeeds.
        let data_bin = b"TABLE_DATA_V1\x00\x01\x02".to_vec();
        let data_digest = base64url_no_pad(&Sha256::digest(&data_bin));
        let data_record = format!(
            "pkg/table.BIN,sha256={data_digest},{}\npkg-0.1.dist-info/RECORD,,\n",
            data_bin.len()
        )
        .into_bytes();
        let verified = verify_pure_python_wheel_entries(&[
            ("pkg/table.BIN".to_owned(), data_bin.clone()),
            ("pkg-0.1.dist-info/RECORD".to_owned(), data_record),
        ])
        .expect("non-executable data .bin should pass");
        assert_eq!(verified.len(), 2);
        assert_eq!(verified[0].patchfs_path, "/lib/site-packages/pkg/table.BIN");
        assert_eq!(verified[0].bytes, data_bin);
    }

    #[test]
    fn verify_wheel_rejects_missing_record_and_non_utf8_record() {
        assert_eq!(
            verify_pure_python_wheel_entries(&[(
                "pkg/__init__.py".to_owned(),
                b"x = 1\n".to_vec()
            )]),
            Err(WheelBootstrapError::MissingRecord)
        );
        assert_eq!(
            verify_pure_python_wheel_entries(&[(
                "pkg-0.1.dist-info/RECORD".to_owned(),
                vec![0xff, 0xfe, 0xfd]
            )]),
            Err(WheelBootstrapError::InvalidPath(
                "pkg-0.1.dist-info/RECORD".to_owned()
            ))
        );
    }

    #[test]
    fn verify_wheel_rejects_unlisted_file_weak_hash_and_bad_record_path() {
        let body = b"OK = True\n".to_vec();
        let digest = base64url_no_pad(&Sha256::digest(&body));
        let rec = format!(
            "pkg/__init__.py,sha256={digest},{}\npkg-1.0.dist-info/RECORD,,\n",
            body.len()
        )
        .into_bytes();
        // Extra unlisted file in wheel fails closed.
        assert_eq!(
            verify_pure_python_wheel_entries(&[
                ("pkg/__init__.py".to_owned(), body.clone()),
                ("pkg/sneaky.py".to_owned(), b"import os\n".to_vec()),
                ("pkg-1.0.dist-info/RECORD".to_owned(), rec),
            ]),
            Err(WheelBootstrapError::UnlistedFile(
                "pkg/sneaky.py".to_owned()
            ))
        );

        // Weak non-sha256 algorithm in RECORD is ignored, failing closed as UnlistedFile.
        let weak_rec = b"pkg/__init__.py,md5=deadbeef,10\npkg-1.0.dist-info/RECORD,,\n".to_vec();
        assert_eq!(
            verify_pure_python_wheel_entries(&[
                ("pkg/__init__.py".to_owned(), body.clone()),
                ("pkg-1.0.dist-info/RECORD".to_owned(), weak_rec),
            ]),
            Err(WheelBootstrapError::UnlistedFile(
                "pkg/__init__.py".to_owned()
            ))
        );

        // Traversal path inside RECORD fails closed.
        let bad_rec =
            format!("../escape.py,sha256={digest},10\npkg-1.0.dist-info/RECORD,,\n").into_bytes();
        assert_eq!(
            verify_pure_python_wheel_entries(&[
                ("pkg/__init__.py".to_owned(), body),
                ("pkg-1.0.dist-info/RECORD".to_owned(), bad_rec),
            ]),
            Err(WheelBootstrapError::InvalidPath("../escape.py".to_owned()))
        );
    }

    #[test]
    fn verify_wheel_handles_multi_file_crlf_record_and_sha256_hex() {
        let f1 = b"A = 1\n".to_vec();
        let f2 = b"B = 2\n".to_vec();
        let d1 = Sha256::digest(&f1);
        let d2 = Sha256::digest(&f2);
        let rec = format!(
            "\r\npkg/__init__.py,sha256={},{}\r\n\r\npkg/sub/helper.py,sha256={},{}\r\npkg-1.0.dist-info/RECORD,,\r\n",
            base64url_no_pad(&d1),
            f1.len(),
            base64url_no_pad(&d2),
            f2.len(),
        )
        .into_bytes();
        let verified = verify_pure_python_wheel_entries(&[
            ("pkg/__init__.py".to_owned(), f1),
            ("pkg/sub/helper.py".to_owned(), f2),
            ("pkg-1.0.dist-info/RECORD".to_owned(), rec),
        ])
        .expect("multi-file wheel with CRLF RECORD");
        assert_eq!(verified.len(), 3);
        assert_eq!(verified[0].sha256_hex, hex_lower(&d1));
        assert_eq!(verified[0].sha256_hex.len(), 64);
        assert_eq!(
            verified[1].patchfs_path,
            "/lib/site-packages/pkg/sub/helper.py"
        );
        assert_eq!(verified[1].sha256_hex, hex_lower(&d2));
        assert_eq!(
            verified[2].patchfs_path,
            "/lib/site-packages/pkg-1.0.dist-info/RECORD"
        );
    }

    #[test]
    fn base64url_no_pad_and_hex_lower_cover_all_remainders_and_urlsafe_chars() {
        assert_eq!(base64url_no_pad(b""), "");
        assert_eq!(base64url_no_pad(b"f"), "Zg");
        assert_eq!(base64url_no_pad(b"fo"), "Zm8");
        assert_eq!(base64url_no_pad(b"foo"), "Zm9v");
        assert_eq!(base64url_no_pad(b"foob"), "Zm9vYg");
        // 0xfb, 0xff, 0xbf exercises '-' (62) and '_' (63) in URL-safe alphabet without '=' padding.
        let urlsafe = base64url_no_pad(&[0xfb, 0xff, 0xbf]);
        assert_eq!(urlsafe, "-_-_");
        assert!(!urlsafe.contains('='));
        assert!(!urlsafe.contains('+'));
        assert!(!urlsafe.contains('/'));

        assert_eq!(hex_lower(b""), "");
        assert_eq!(hex_lower(&[0x00, 0x0a, 0x5f, 0xff]), "000a5fff");
    }

    #[test]
    fn validate_git_commit_id_accepts_only_40_lowercase_hex() {
        let ok = "c2073fd51ce6bb260bedb5c8d771f9186d42de7e";
        assert_eq!(validate_git_commit_id(ok), Ok(ok.to_owned()));
        for bad in [
            "",
            "main",
            "HEAD",
            "c2073fd5",
            "C2073FD51CE6BB260BEDB5C8D771F9186D42DE7E",
            "g2073fd51ce6bb260bedb5c8d771f9186d42de7e",
            "c2073fd51ce6bb260bedb5c8d771f9186d42de7e0",
        ] {
            assert_eq!(
                validate_git_commit_id(bad),
                Err(GitTreeValidationError::InvalidCommitId(bad.to_owned())),
                "expected InvalidCommitId for {bad:?}"
            );
        }
    }

    #[test]
    fn validate_git_tree_path_and_mode_reject_traversal_dotgit_symlinks_submodules() {
        for bad_path in [
            "",
            "/",
            "/etc/passwd",
            "..",
            "../evil.py",
            "pkg/../escape.py",
            "./pkg/mod.py",
            "pkg/./mod.py",
            "pkg//mod.py",
            "pkg/trailing/",
            "pkg\\win.py",
            "pkg/nul\0byte.py",
            "pkg/nl\nbyte.py",
            ".git",
            ".git/config",
            ".GIT/hooks/post-checkout",
            "sub/.git/HEAD",
        ] {
            assert_eq!(
                validate_git_tree_path(bad_path),
                Err(GitTreeValidationError::InvalidPath(bad_path.to_owned())),
                "expected InvalidPath for {bad_path:?}"
            );
        }
        assert_eq!(
            validate_git_tree_path("pyproject.toml"),
            Ok("pyproject.toml".to_owned())
        );
        assert_eq!(
            validate_git_tree_path("src/demo/__init__.py"),
            Ok("src/demo/__init__.py".to_owned())
        );

        assert_eq!(
            validate_git_tree_mode("pkg/__init__.py", GIT_MODE_REGULAR),
            Ok(GIT_MODE_REGULAR)
        );
        assert_eq!(
            validate_git_tree_mode("scripts/cli.py", GIT_MODE_EXECUTABLE),
            Ok(GIT_MODE_EXECUTABLE)
        );
        assert_eq!(
            validate_git_tree_mode("link.py", GIT_MODE_SYMLINK),
            Err(GitTreeValidationError::SymlinkForbidden(
                "link.py".to_owned()
            ))
        );
        assert_eq!(
            validate_git_tree_mode("vendor/submod", GIT_MODE_SUBMODULE),
            Err(GitTreeValidationError::SubmoduleForbidden(
                "vendor/submod".to_owned()
            ))
        );
        assert_eq!(
            validate_git_tree_mode("dir", GIT_MODE_DIR),
            Err(GitTreeValidationError::UnsupportedMode {
                path: "dir".to_owned(),
                mode: GIT_MODE_DIR,
            })
        );
    }

    #[test]
    fn validate_git_tree_blobs_enforces_modes_duplicates_and_size_quotas() {
        let limits = GitTreeLimits {
            max_files: 2,
            max_file_bytes: 16,
            max_total_bytes: 20,
        };
        let valid = validate_git_tree_blobs(
            &[
                (
                    "pyproject.toml".to_owned(),
                    GIT_MODE_REGULAR,
                    b"name='ok'\n".to_vec(),
                ),
                (
                    "pkg/__init__.py".to_owned(),
                    GIT_MODE_EXECUTABLE,
                    b"X = 1\n".to_vec(),
                ),
            ],
            &limits,
        )
        .expect("valid blobs should pass");
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[0].sha256_hex.len(), 64);

        assert_eq!(
            validate_git_tree_blobs(
                &[
                    ("a.py".to_owned(), GIT_MODE_REGULAR, b"1".to_vec()),
                    ("a.py".to_owned(), GIT_MODE_REGULAR, b"2".to_vec()),
                ],
                &limits,
            ),
            Err(GitTreeValidationError::DuplicatePath("a.py".to_owned()))
        );
        assert_eq!(
            validate_git_tree_blobs(
                &[("big.py".to_owned(), GIT_MODE_REGULAR, vec![b'x'; 17])],
                &limits,
            ),
            Err(GitTreeValidationError::FileTooLarge {
                path: "big.py".to_owned(),
                size: 17,
                limit: 16,
            })
        );
        assert_eq!(
            validate_git_tree_blobs(
                &[
                    ("a.py".to_owned(), GIT_MODE_REGULAR, vec![b'a'; 12]),
                    ("b.py".to_owned(), GIT_MODE_REGULAR, vec![b'b'; 12]),
                ],
                &limits,
            ),
            Err(GitTreeValidationError::TotalSizeExceeded {
                total: 24,
                limit: 20,
            })
        );
        assert_eq!(
            validate_git_tree_blobs(
                &[
                    ("a.py".to_owned(), GIT_MODE_REGULAR, b"1".to_vec()),
                    ("b.py".to_owned(), GIT_MODE_REGULAR, b"2".to_vec()),
                    ("c.py".to_owned(), GIT_MODE_REGULAR, b"3".to_vec()),
                ],
                &limits,
            ),
            Err(GitTreeValidationError::FileCountExceeded { count: 3, limit: 2 })
        );
    }
}
