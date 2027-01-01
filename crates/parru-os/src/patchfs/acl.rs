//! Session-layer per-path prefix/glob RO/RW ACL policy for PatchFS.
//!
//! PatchFS remains strictly copy-in/copy-out with zero host-directory preopens.
//! [`PatchFsPathAcl`] enforces per-path [`PathAccessMode`] policies over
//! canonicalized [`BytePath`] values produced via [`BytePath::parse`], ensuring
//! path traversal (`..`, `//`, trailing slashes, `/work/../inputs/x`) can never
//! bypass ACLs.
//!
//! # Hard Security Invariant
//! `/lib` and `/lib/**` are **unconditionally [`PathAccessMode::ReadOnly`]**.
//! No rule, default mode, or deserialized policy may ever grant `ReadWrite`
//! (or deny guest reads) on any path whose canonical first component is `lib`.

use crate::{
    AccessMode, BytePath, CancellationToken, Quota,
    patchfs::{
        graph::{PatchFsEngine, PatchGraphStore},
        types::{
            ByteSplice, ChangeMetadata, ChangeRecord, ChannelId, ListDirPage, NodeKind, NodeStat,
            PatchError, PatchErrorCode, PatchFsBatch, PatchFsBatchOp, PatchFsHandleId, PatchResult,
            RestoreSnapshotReport, format_canonical_byte_path, path_matches_prefix,
            rebase_byte_path,
        },
    },
};
use std::{fmt, str::FromStr};
use uuid::Uuid;

/// Default maximum byte length accepted when canonicalizing raw ACL paths.
pub const DEFAULT_ACL_MAX_PATH_BYTES: usize = 4096;

/// Default maximum component depth accepted when canonicalizing raw ACL paths.
pub const DEFAULT_ACL_MAX_PATH_DEPTH: usize = 128;

/// Maximum number of explicit rules permitted in a single [`PatchFsPathAcl`].
pub const MAX_ACL_RULES: usize = 1024;

/// Maximum raw byte length of a single ACL pattern string.
pub const MAX_ACL_PATTERN_BYTES: usize = 4096;

/// Effective access policy for a canonical PatchFS path.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PathAccessMode {
    /// Reads/stats/listings allowed; mutations rejected with `PatchErrorCode::ReadOnly` (`ERR_EROFS`).
    ReadOnly,
    /// Full read and write access (subject to channel access mode, quotas, and immutable `/lib/**`).
    ReadWrite,
    /// Both reads and mutations rejected with `PatchErrorCode::AccessDenied` (`ERR_EACCES`).
    Deny,
}

impl PathAccessMode {
    /// Canonical lowercase serialization token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReadWrite => "read_write",
            Self::Deny => "deny",
        }
    }

    /// Short compact token (`"ro"`, `"rw"`, `"deny"`).
    pub const fn short_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
            Self::Deny => "deny",
        }
    }

    pub const fn allows_read(self) -> bool {
        !matches!(self, Self::Deny)
    }

    pub const fn allows_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    pub fn to_json_value(self) -> serde_json::Value {
        serde_json::Value::String(self.as_str().to_owned())
    }

    pub fn from_json_value(value: &serde_json::Value) -> PatchResult<Self> {
        let raw = value.as_str().ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::InvalidInput,
                "PathAccessMode JSON value must be a string",
            )
        })?;
        Self::from_str(raw)
    }
}

impl fmt::Display for PathAccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PathAccessMode {
    type Err = PatchError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ro" | "readonly" | "read_only" | "read-only" => Ok(Self::ReadOnly),
            "rw" | "readwrite" | "read_write" | "read-write" => Ok(Self::ReadWrite),
            "deny" | "denied" | "none" => Ok(Self::Deny),
            other => Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "unknown PathAccessMode {other:?}; expected \"read_only\" (\"ro\"), \"read_write\" (\"rw\"), or \"deny\""
                ),
            )),
        }
    }
}

/// Matching semantics of a [`PatchFsAclRule`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PatchFsPatternKind {
    /// Component-wise directory/path prefix (matches prefix itself and all descendants).
    Prefix,
    /// Deterministic path-segment glob supporting `**`, `*`, and `?`.
    Glob,
    /// Exact canonical path match (no descendant matching).
    Exact,
}

impl PatchFsPatternKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prefix => "prefix",
            Self::Glob => "glob",
            Self::Exact => "exact",
        }
    }
}

impl fmt::Display for PatchFsPatternKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PatchFsPatternKind {
    type Err = PatchError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prefix" => Ok(Self::Prefix),
            "glob" => Ok(Self::Glob),
            "exact" => Ok(Self::Exact),
            other => Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "unknown PatchFsPatternKind {other:?}; expected \"prefix\", \"glob\", or \"exact\""
                ),
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum GlobSegment {
    /// Matches zero or more path components (`**`).
    DoubleStar,
    /// Matches exactly one path component using `*` and `?` byte wildcards.
    Pattern(Vec<u8>),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum CompiledPattern {
    Prefix(BytePath),
    Exact(BytePath),
    Glob(Vec<GlobSegment>),
}

/// Single deterministic path-ACL rule matching canonicalized [`BytePath`]s.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PatchFsAclRule {
    pattern: String,
    kind: PatchFsPatternKind,
    mode: PathAccessMode,
    compiled: CompiledPattern,
}

impl PatchFsAclRule {
    /// Constructs a rule by auto-detecting glob metacharacters (`*`, `?`):
    /// - Patterns containing `*` or `?` compile as [`PatchFsPatternKind::Glob`].
    /// - Wildcard-free patterns compile as [`PatchFsPatternKind::Prefix`].
    pub fn new(pattern: impl AsRef<str>, mode: PathAccessMode) -> PatchResult<Self> {
        let raw = pattern.as_ref();
        if raw.contains('*') || raw.contains('?') {
            Self::glob(raw, mode)
        } else {
            Self::prefix(raw, mode)
        }
    }

    /// Constructs a component-wise prefix rule matching `prefix` itself and all
    /// descendants (zero sibling-prefix confusion: `/work` never matches `/work2`).
    ///
    /// A trailing `/**` is accepted as syntactic sugar for the same prefix.
    pub fn prefix(prefix: impl AsRef<str>, mode: PathAccessMode) -> PatchResult<Self> {
        let raw = prefix.as_ref().trim();
        validate_raw_pattern_basics(raw)?;
        let stripped = raw
            .strip_suffix("/**")
            .or_else(|| if raw == "**" { Some("/") } else { None })
            .unwrap_or(raw);
        if stripped.contains('*') || stripped.contains('?') {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "prefix ACL pattern {raw:?} contains wildcard characters; use PatchFsAclRule::glob"
                ),
            ));
        }
        reject_dot_segments_in_pattern(stripped)?;
        let bp = canonicalize_path(stripped)?;
        let display = if bp.is_root() {
            String::from("/")
        } else {
            format_canonical_byte_path(&bp)
        };
        Ok(Self {
            pattern: display,
            kind: PatchFsPatternKind::Prefix,
            mode,
            compiled: CompiledPattern::Prefix(bp),
        })
    }

    /// Constructs an exact canonical path rule (matches only `path`, not descendants).
    pub fn exact(path: impl AsRef<str>, mode: PathAccessMode) -> PatchResult<Self> {
        let raw = path.as_ref().trim();
        validate_raw_pattern_basics(raw)?;
        if raw.contains('*') || raw.contains('?') {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!(
                    "exact ACL pattern {raw:?} contains wildcard characters; use PatchFsAclRule::glob"
                ),
            ));
        }
        reject_dot_segments_in_pattern(raw)?;
        let bp = canonicalize_path(raw)?;
        let display = format_canonical_byte_path(&bp);
        Ok(Self {
            pattern: display,
            kind: PatchFsPatternKind::Exact,
            mode,
            compiled: CompiledPattern::Exact(bp),
        })
    }

    /// Constructs a deterministic path-segment glob rule supporting `**`, `*`, and `?`.
    ///
    /// - Patterns containing `/` (e.g., `/work/**`, `/work/*.csv`, `/work/**/*.csv`)
    ///   are anchored at `/` and matched component-by-component.
    /// - Single-segment slash-less wildcard patterns (e.g., `*.csv`, `secret_?.key`)
    ///   match any canonical path whose final component matches the segment pattern
    ///   (equivalent to `**/<pattern>`).
    pub fn glob(pattern: impl AsRef<str>, mode: PathAccessMode) -> PatchResult<Self> {
        let raw = pattern.as_ref().trim();
        validate_raw_pattern_basics(raw)?;

        let has_slash = raw.contains('/');
        let mut segments = Vec::new();

        if !has_slash && raw != "**" {
            reject_dot_segments_in_pattern(raw)?;
            segments.push(GlobSegment::DoubleStar);
            segments.push(GlobSegment::Pattern(collapse_segment_stars(raw.as_bytes())));
            return Ok(Self {
                pattern: raw.to_owned(),
                kind: PatchFsPatternKind::Glob,
                mode,
                compiled: CompiledPattern::Glob(segments),
            });
        }

        for part in raw.split('/') {
            if part.is_empty() {
                continue;
            }
            if part == "." || part == ".." {
                return Err(PatchError::new(
                    PatchErrorCode::InvalidInput,
                    format!("ACL pattern {raw:?} must not contain `.` or `..` traversal segments"),
                ));
            }
            if part == "**" {
                if !matches!(segments.last(), Some(GlobSegment::DoubleStar)) {
                    segments.push(GlobSegment::DoubleStar);
                }
            } else {
                segments.push(GlobSegment::Pattern(collapse_segment_stars(
                    part.as_bytes(),
                )));
            }
        }

        if segments.len() > DEFAULT_ACL_MAX_PATH_DEPTH {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                "ACL glob pattern exceeds maximum segment depth",
            ));
        }

        let display = if segments.is_empty() {
            String::from("/")
        } else {
            let mut out = String::new();
            for seg in &segments {
                out.push('/');
                match seg {
                    GlobSegment::DoubleStar => out.push_str("**"),
                    GlobSegment::Pattern(bytes) => {
                        out.push_str(&String::from_utf8_lossy(bytes));
                    }
                }
            }
            out
        };

        Ok(Self {
            pattern: display,
            kind: PatchFsPatternKind::Glob,
            mode,
            compiled: CompiledPattern::Glob(segments),
        })
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    pub const fn kind(&self) -> PatchFsPatternKind {
        self.kind
    }

    pub const fn mode(&self) -> PathAccessMode {
        self.mode
    }

    /// Evaluates whether this rule matches an already-canonicalized [`BytePath`].
    pub fn matches(&self, path: &BytePath) -> bool {
        match &self.compiled {
            CompiledPattern::Prefix(prefix) => path_matches_prefix(path, prefix),
            CompiledPattern::Exact(exact) => path == exact,
            CompiledPattern::Glob(segments) => match_glob_segments(segments, path.parts()),
        }
    }

    /// Returns `true` if this rule targets `/lib` or `/lib/**` with a mode other
    /// than `ReadOnly` (such rules are unconditionally overridden by the
    /// immutable `/lib/**` ReadOnly security invariant).
    pub fn targets_immutable_lib(&self) -> bool {
        match &self.compiled {
            CompiledPattern::Prefix(bp) | CompiledPattern::Exact(bp) => is_immutable_lib_path(bp),
            CompiledPattern::Glob(segs) => matches!(
                segs.first(),
                Some(GlobSegment::Pattern(first)) if first.as_slice() == b"lib"
            ),
        }
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "pattern": self.pattern,
            "kind": self.kind.as_str(),
            "mode": self.mode.as_str(),
        })
    }

    pub fn from_json_value(value: &serde_json::Value) -> PatchResult<Self> {
        let obj = value.as_object().ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::InvalidInput,
                "PatchFsAclRule JSON value must be an object",
            )
        })?;
        let pattern = obj
            .get("pattern")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::InvalidInput,
                    "PatchFsAclRule JSON object missing string field `pattern`",
                )
            })?;
        let mode_val = obj.get("mode").ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::InvalidInput,
                "PatchFsAclRule JSON object missing field `mode`",
            )
        })?;
        let mode = PathAccessMode::from_json_value(mode_val)?;
        match obj.get("kind").and_then(serde_json::Value::as_str) {
            Some(kind_raw) => match PatchFsPatternKind::from_str(kind_raw)? {
                PatchFsPatternKind::Prefix => Self::prefix(pattern, mode),
                PatchFsPatternKind::Glob => Self::glob(pattern, mode),
                PatchFsPatternKind::Exact => Self::exact(pattern, mode),
            },
            None => Self::new(pattern, mode),
        }
    }
}

/// Structured description of a single effective rule for `session.describe_permissions()`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchFsAclRuleDescription {
    pub pattern: String,
    pub kind: PatchFsPatternKind,
    pub mode: PathAccessMode,
    pub immutable: bool,
    pub overridden_by_immutable_lib: bool,
}

impl PatchFsAclRuleDescription {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "pattern": self.pattern,
            "kind": self.kind.as_str(),
            "mode": self.mode.as_str(),
            "immutable": self.immutable,
            "overridden_by_immutable_lib": self.overridden_by_immutable_lib,
        })
    }
}

/// Structured JSON-serializable permission summary returned by
/// [`PatchFsPathAcl::describe_rules`] for `session.describe_permissions()`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchFsAclDescription {
    pub copy_in_copy_out_only: bool,
    pub immutable_lib_readonly: bool,
    pub evaluation_order: String,
    pub default_mode: PathAccessMode,
    pub rules: Vec<PatchFsAclRuleDescription>,
}

impl PatchFsAclDescription {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "copy_in_copy_out_only": self.copy_in_copy_out_only,
            "immutable_lib_readonly": self.immutable_lib_readonly,
            "evaluation_order": self.evaluation_order,
            "default_mode": self.default_mode.as_str(),
            "rules": self.rules.iter().map(PatchFsAclRuleDescription::to_json_value).collect::<Vec<_>>(),
        })
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }
}

/// Session-layer per-path prefix/glob RO/RW ACL policy for PatchFS.
///
/// Evaluation semantics:
/// 1. **Immutable system guard (highest precedence):** `/lib` and `/lib/**`
///    always resolve to [`PathAccessMode::ReadOnly`], regardless of any rule or
///    `default_mode`.
/// 2. **Configured rules (last-match-wins):** Rules are scanned in order; the
///    last matching rule determines the effective [`PathAccessMode`]. This allows
///    appending narrow overrides (e.g., `*.csv -> ReadOnly` or
///    `/work/outputs/** -> ReadWrite`) cleanly onto [`Self::default_session`].
/// 3. **Fallback:** If no rule matches, `default_mode` applies (defaults to
///    [`PathAccessMode::ReadOnly`], rejecting writes with `PatchErrorCode::ReadOnly`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PatchFsPathAcl {
    rules: Vec<PatchFsAclRule>,
    default_mode: PathAccessMode,
}

impl Default for PatchFsPathAcl {
    fn default() -> Self {
        Self::default_session()
    }
}

impl PatchFsPathAcl {
    /// Default Gate 2A session ACL:
    /// - `/lib/**` → `ReadOnly` (immutable, highest precedence)
    /// - `/inputs/**` → `ReadOnly`
    /// - `/work/**` → `ReadWrite`
    /// - Any other path → `ReadOnly` (writes rejected with `PatchErrorCode::ReadOnly` / `ERR_EROFS`)
    pub fn default_session() -> Self {
        let inputs = PatchFsAclRule::glob("/inputs/**", PathAccessMode::ReadOnly)
            .expect("static /inputs/** rule is valid");
        let work = PatchFsAclRule::glob("/work/**", PathAccessMode::ReadWrite)
            .expect("static /work/** rule is valid");
        Self {
            rules: vec![inputs, work],
            default_mode: PathAccessMode::ReadOnly,
        }
    }

    /// Strict read-only session ACL where every path resolves to `ReadOnly`
    /// (zero writable paths, `/lib/**` unconditionally `ReadOnly`).
    pub fn read_only_all() -> Self {
        Self {
            rules: Vec::new(),
            default_mode: PathAccessMode::ReadOnly,
        }
    }

    /// Constructs a policy from explicit rules with `default_mode = ReadOnly`.
    ///
    /// Even if `rules` contains a rule granting `ReadWrite` to `/` or `/lib/**`,
    /// `/lib` and `/lib/**` remain unconditionally [`PathAccessMode::ReadOnly`].
    pub fn from_rules(rules: Vec<PatchFsAclRule>) -> PatchResult<Self> {
        Self::from_rules_with_default(rules, PathAccessMode::ReadOnly)
    }

    /// Constructs a policy from explicit rules and a custom fallback `default_mode`.
    ///
    /// Even if `rules` or `default_mode` grants `ReadWrite` (or `Deny`) to `/`
    /// or `/lib/**`, `/lib` and `/lib/**` remain unconditionally
    /// [`PathAccessMode::ReadOnly`].
    pub fn from_rules_with_default(
        rules: Vec<PatchFsAclRule>,
        default_mode: PathAccessMode,
    ) -> PatchResult<Self> {
        if rules.len() > MAX_ACL_RULES {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!(
                    "PatchFsPathAcl rule count ({}) exceeds limit ({MAX_ACL_RULES})",
                    rules.len()
                ),
            ));
        }
        Ok(Self {
            rules,
            default_mode,
        })
    }

    /// Appends a rule (last-match-wins relative to prior user rules; the
    /// immutable `/lib/** -> ReadOnly` invariant still overrides unconditionally).
    pub fn with_rule(mut self, rule: PatchFsAclRule) -> PatchResult<Self> {
        if self.rules.len() >= MAX_ACL_RULES {
            return Err(PatchError::new(
                PatchErrorCode::QuotaExceeded,
                format!("PatchFsPathAcl rule count exceeds limit ({MAX_ACL_RULES})"),
            ));
        }
        self.rules.push(rule);
        Ok(self)
    }

    /// Sets the fallback mode for paths that match no explicit rule (never
    /// affects `/lib` or `/lib/**`, which are unconditionally `ReadOnly`).
    pub const fn with_default_mode(mut self, default_mode: PathAccessMode) -> Self {
        self.default_mode = default_mode;
        self
    }

    /// Returns the configured user rules (excluding the implicit immutable `/lib/**` guard).
    pub fn rules(&self) -> &[PatchFsAclRule] {
        &self.rules
    }

    /// Returns the fallback [`PathAccessMode`] applied when no rule matches.
    pub const fn default_mode(&self) -> PathAccessMode {
        self.default_mode
    }

    /// Resolves the effective [`PathAccessMode`] for an already-canonicalized [`BytePath`].
    pub fn resolve_mode(&self, path: &BytePath) -> PathAccessMode {
        if is_immutable_lib_path(path) {
            return PathAccessMode::ReadOnly;
        }
        let mut resolved = self.default_mode;
        for rule in &self.rules {
            if rule.matches(path) {
                resolved = rule.mode;
            }
        }
        resolved
    }

    /// Canonicalizes `raw` via [`BytePath::parse`] and resolves its effective [`PathAccessMode`].
    pub fn resolve_mode_path(&self, raw: impl AsRef<[u8]>) -> PatchResult<PathAccessMode> {
        let canonical = canonicalize_path(raw)?;
        Ok(self.resolve_mode(&canonical))
    }

    /// Returns `true` iff `path` permits read/stat/list access.
    pub fn is_readable(&self, path: &BytePath) -> bool {
        self.resolve_mode(path).allows_read()
    }

    /// Returns `true` iff `path` permits write/create/splice/move/delete mutations.
    pub fn is_writable(&self, path: &BytePath) -> bool {
        self.resolve_mode(path).allows_write()
    }

    /// Canonicalizes `raw` via [`BytePath::parse`] and checks read permission.
    pub fn is_readable_path(&self, raw: impl AsRef<[u8]>) -> PatchResult<bool> {
        Ok(self.resolve_mode_path(raw)?.allows_read())
    }

    /// Canonicalizes `raw` via [`BytePath::parse`] and checks write permission.
    pub fn is_writable_path(&self, raw: impl AsRef<[u8]>) -> PatchResult<bool> {
        Ok(self.resolve_mode_path(raw)?.allows_write())
    }

    /// Enforces read access on an already-canonicalized [`BytePath`].
    pub fn enforce_read(&self, path: &BytePath) -> PatchResult<()> {
        match self.resolve_mode(path) {
            PathAccessMode::ReadOnly | PathAccessMode::ReadWrite => Ok(()),
            PathAccessMode::Deny => Err(PatchError::new(
                PatchErrorCode::AccessDenied,
                format!(
                    "PatchFS ACL denies read access to `{}`",
                    format_canonical_byte_path(path)
                ),
            )),
        }
    }

    /// Enforces write/mutation access on an already-canonicalized [`BytePath`].
    ///
    /// Returns `PatchErrorCode::ReadOnly` (mapping to guest `ERR_EROFS`) for
    /// read-only paths and `PatchErrorCode::AccessDenied` (`ERR_EACCES`) for
    /// explicitly denied paths.
    pub fn enforce_write(&self, path: &BytePath) -> PatchResult<()> {
        if is_immutable_lib_path(path) {
            return Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!(
                    "PatchFS ACL enforces immutable read-only access on `{}`",
                    format_canonical_byte_path(path)
                ),
            ));
        }
        match self.resolve_mode(path) {
            PathAccessMode::ReadWrite => Ok(()),
            PathAccessMode::ReadOnly => Err(PatchError::new(
                PatchErrorCode::ReadOnly,
                format!(
                    "PatchFS ACL denies write access to read-only path `{}`",
                    format_canonical_byte_path(path)
                ),
            )),
            PathAccessMode::Deny => Err(PatchError::new(
                PatchErrorCode::AccessDenied,
                format!(
                    "PatchFS ACL denies write access to `{}`",
                    format_canonical_byte_path(path)
                ),
            )),
        }
    }

    /// Enforces write access on both source and destination paths of a move/rename.
    pub fn enforce_move(&self, from: &BytePath, to: &BytePath) -> PatchResult<()> {
        self.enforce_write(from)?;
        self.enforce_write(to)?;
        Ok(())
    }

    /// Canonicalizes `raw` via [`BytePath::parse`], enforces read access, and
    /// returns the canonical [`BytePath`].
    pub fn enforce_read_path(&self, raw: impl AsRef<[u8]>) -> PatchResult<BytePath> {
        let canonical = canonicalize_path(raw)?;
        self.enforce_read(&canonical)?;
        Ok(canonical)
    }

    /// Canonicalizes `raw` via [`BytePath::parse`], enforces write access, and
    /// returns the canonical [`BytePath`].
    pub fn enforce_write_path(&self, raw: impl AsRef<[u8]>) -> PatchResult<BytePath> {
        let canonical = canonicalize_path(raw)?;
        self.enforce_write(&canonical)?;
        Ok(canonical)
    }

    /// Canonicalizes `from` and `to` via [`BytePath::parse`], enforces write
    /// access on both, and returns both canonical [`BytePath`]s.
    pub fn enforce_move_paths(
        &self,
        from: impl AsRef<[u8]>,
        to: impl AsRef<[u8]>,
    ) -> PatchResult<(BytePath, BytePath)> {
        let from_bp = canonicalize_path(from)?;
        let to_bp = canonicalize_path(to)?;
        self.enforce_move(&from_bp, &to_bp)?;
        Ok((from_bp, to_bp))
    }

    /// Returns a structured, JSON-serializable permission summary suitable for
    /// `session.describe_permissions()`.
    pub fn describe_rules(&self) -> PatchFsAclDescription {
        let mut rules = Vec::with_capacity(self.rules.len() + 1);
        rules.push(PatchFsAclRuleDescription {
            pattern: String::from("/lib/**"),
            kind: PatchFsPatternKind::Glob,
            mode: PathAccessMode::ReadOnly,
            immutable: true,
            overridden_by_immutable_lib: false,
        });
        for rule in &self.rules {
            let overridden = rule.targets_immutable_lib() && rule.mode != PathAccessMode::ReadOnly;
            rules.push(PatchFsAclRuleDescription {
                pattern: rule.pattern.clone(),
                kind: rule.kind,
                mode: rule.mode,
                immutable: false,
                overridden_by_immutable_lib: overridden,
            });
        }
        PatchFsAclDescription {
            copy_in_copy_out_only: true,
            immutable_lib_readonly: true,
            evaluation_order: String::from("last_match_wins_with_immutable_lib_ro"),
            default_mode: self.default_mode,
            rules,
        }
    }

    /// Serializes this policy into a canonical [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "copy_in_copy_out_only": true,
            "immutable_lib_readonly": true,
            "default_mode": self.default_mode.as_str(),
            "rules": self.rules.iter().map(PatchFsAclRule::to_json_value).collect::<Vec<_>>(),
        })
    }

    /// Serializes this policy into a canonical JSON string.
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_string()
    }

    /// Deserializes a [`PatchFsPathAcl`] from a [`serde_json::Value`].
    ///
    /// Regardless of serialized contents, `/lib` and `/lib/**` remain
    /// unconditionally [`PathAccessMode::ReadOnly`].
    pub fn from_json_value(value: &serde_json::Value) -> PatchResult<Self> {
        let obj = value.as_object().ok_or_else(|| {
            PatchError::new(
                PatchErrorCode::InvalidInput,
                "PatchFsPathAcl JSON value must be an object",
            )
        })?;
        let default_mode = match obj.get("default_mode") {
            Some(v) => PathAccessMode::from_json_value(v)?,
            None => PathAccessMode::ReadOnly,
        };
        let mut rules = Vec::new();
        if let Some(arr_val) = obj.get("rules") {
            let arr = arr_val.as_array().ok_or_else(|| {
                PatchError::new(
                    PatchErrorCode::InvalidInput,
                    "PatchFsPathAcl JSON field `rules` must be an array",
                )
            })?;
            if arr.len() > MAX_ACL_RULES {
                return Err(PatchError::new(
                    PatchErrorCode::QuotaExceeded,
                    format!(
                        "PatchFsPathAcl rule count ({}) exceeds limit ({MAX_ACL_RULES})",
                        arr.len()
                    ),
                ));
            }
            for item in arr {
                rules.push(PatchFsAclRule::from_json_value(item)?);
            }
        }
        Self::from_rules_with_default(rules, default_mode)
    }

    /// Deserializes a [`PatchFsPathAcl`] from a JSON string.
    pub fn from_json_str(raw: &str) -> PatchResult<Self> {
        let value: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
            PatchError::with_source(
                PatchErrorCode::InvalidInput,
                "invalid JSON for PatchFsPathAcl",
                err,
            )
        })?;
        Self::from_json_value(&value)
    }
}

/// Returns `true` iff `path` is `/lib` or any descendant under `/lib/**`.
///
/// Uses component-wise comparison so sibling names such as `/library` or
/// `/lib2` are never confused with `/lib`.
pub fn is_immutable_lib_path(path: &BytePath) -> bool {
    path.parts().first().map(Vec::as_slice) == Some(b"lib")
}

/// Canonicalizes a raw guest or host path through [`BytePath::parse`] using
/// default path quotas (`4096` bytes, `128` components), rejecting NUL bytes
/// (`InvalidInput`), oversize paths (`QuotaExceeded`), and root escapes
/// (`AccessDenied`).
pub fn canonicalize_path(raw: impl AsRef<[u8]>) -> PatchResult<BytePath> {
    BytePath::parse(
        raw.as_ref(),
        DEFAULT_ACL_MAX_PATH_BYTES,
        DEFAULT_ACL_MAX_PATH_DEPTH,
    )
    .map_err(PatchError::from)
}

/// Canonicalizes a raw path through [`BytePath::parse`] enforcing `quota`.
pub fn canonicalize_path_with_quota(raw: &[u8], quota: &Quota) -> PatchResult<BytePath> {
    BytePath::parse(raw, quota.max_path_bytes, quota.max_path_depth).map_err(PatchError::from)
}

fn validate_raw_pattern_basics(raw: &str) -> PatchResult<()> {
    if raw.is_empty() {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            "ACL pattern must not be empty",
        ));
    }
    if raw.len() > MAX_ACL_PATTERN_BYTES {
        return Err(PatchError::new(
            PatchErrorCode::QuotaExceeded,
            format!("ACL pattern exceeds {MAX_ACL_PATTERN_BYTES} bytes"),
        ));
    }
    if raw.as_bytes().contains(&0) {
        return Err(PatchError::new(
            PatchErrorCode::InvalidInput,
            "ACL pattern must not contain NUL bytes",
        ));
    }
    Ok(())
}

fn reject_dot_segments_in_pattern(raw: &str) -> PatchResult<()> {
    for seg in raw.split('/') {
        if seg == "." || seg == ".." {
            return Err(PatchError::new(
                PatchErrorCode::InvalidInput,
                format!("ACL pattern {raw:?} must not contain `.` or `..` traversal segments"),
            ));
        }
    }
    Ok(())
}

fn collapse_segment_stars(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if b == b'*' && out.last() == Some(&b'*') {
            continue;
        }
        out.push(b);
    }
    out
}

/// Iterative bounded two-pointer matcher for single-component `*` and `?` globs.
fn match_segment_bytes(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Iterative bounded two-pointer matcher for multi-component `**` globs.
fn match_glob_segments(pattern: &[GlobSegment], path_parts: &[Vec<u8>]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < path_parts.len() {
        match pattern.get(pi) {
            Some(GlobSegment::Pattern(seg_pat))
                if match_segment_bytes(seg_pat, &path_parts[ti]) =>
            {
                pi += 1;
                ti += 1;
            }
            Some(GlobSegment::DoubleStar) => {
                star_pi = Some(pi);
                pi += 1;
                star_ti = ti;
            }
            _ => {
                if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_ti += 1;
                    ti = star_ti;
                } else {
                    return false;
                }
            }
        }
    }

    while matches!(pattern.get(pi), Some(GlobSegment::DoubleStar)) {
        pi += 1;
    }
    pi == pattern.len()
}

// =============================================================================
// Ergonomic Session-Capability Wrappers Around PatchFsEngine
// =============================================================================

/// Shared read-only session-capability view wrapping [`PatchFsEngine`] with a
/// [`PatchFsPathAcl`].
///
/// Every read/stat/list/open operation is checked against `acl` before touching
/// the underlying PatchFS graph or chunk store.
pub struct PatchFsAclRef<'a, G: PatchGraphStore> {
    engine: &'a PatchFsEngine<G>,
    acl: &'a PatchFsPathAcl,
}

impl<'a, G: PatchGraphStore> PatchFsAclRef<'a, G> {
    pub(crate) fn new(engine: &'a PatchFsEngine<G>, acl: &'a PatchFsPathAcl) -> Self {
        Self { engine, acl }
    }

    pub fn acl(&self) -> &'a PatchFsPathAcl {
        self.acl
    }

    pub fn describe_permissions(&self) -> PatchFsAclDescription {
        self.acl.describe_rules()
    }

    pub fn stat_path(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat> {
        self.acl.enforce_read(path)?;
        self.engine.stat_path(channel, path)
    }

    pub fn read_bytes(
        &self,
        channel: ChannelId,
        path: &BytePath,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        self.acl.enforce_read(path)?;
        self.engine.read_bytes(channel, path, cancel)
    }

    pub fn read_range(
        &self,
        channel: ChannelId,
        path: &BytePath,
        offset: u64,
        max_len: u64,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        self.acl.enforce_read(path)?;
        self.engine
            .read_range(channel, path, offset, max_len, cancel)
    }

    pub fn list_paths(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<NodeStat>> {
        if let Some(p) = prefix {
            self.acl.enforce_read(p)?;
        } else {
            self.acl.enforce_read(&BytePath::root())?;
        }
        let entries = self.engine.list_paths(channel, prefix)?;
        Ok(entries
            .into_iter()
            .filter(|st| self.acl.is_readable(&st.path))
            .collect())
    }

    pub fn list_dir(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
        cursor: Option<&[u8]>,
        limit: u32,
        cancel: &CancellationToken,
    ) -> PatchResult<ListDirPage> {
        self.acl.enforce_read(dir_path)?;
        let mut page = self
            .engine
            .list_dir(channel, dir_path, cursor, limit, cancel)?;
        page.entries
            .retain(|entry| self.acl.is_readable(&entry.path));
        Ok(page)
    }

    pub fn open_handle(
        &self,
        channel: ChannelId,
        path: &BytePath,
        access: AccessMode,
    ) -> PatchResult<PatchFsHandleId> {
        match access {
            AccessMode::ReadOnly => self.acl.enforce_read(path)?,
            AccessMode::ReadWrite => self.acl.enforce_write(path)?,
        }
        self.engine.open_handle(channel, path, access)
    }
}

/// Mutable session-capability wrapper around [`PatchFsEngine`] enforcing a
/// [`PatchFsPathAcl`] on every guest filesystem read, write, move, delete,
/// batch commit, and snapshot restore operation.
pub struct PatchFsAclMut<'a, G: PatchGraphStore> {
    engine: &'a mut PatchFsEngine<G>,
    acl: &'a PatchFsPathAcl,
}

impl<'a, G: PatchGraphStore> PatchFsAclMut<'a, G> {
    pub(crate) fn new(engine: &'a mut PatchFsEngine<G>, acl: &'a PatchFsPathAcl) -> Self {
        Self { engine, acl }
    }

    pub fn acl(&self) -> &'a PatchFsPathAcl {
        self.acl
    }

    pub fn as_ref(&self) -> PatchFsAclRef<'_, G> {
        PatchFsAclRef::new(self.engine, self.acl)
    }

    pub fn describe_permissions(&self) -> PatchFsAclDescription {
        self.acl.describe_rules()
    }

    pub fn stat_path(&self, channel: ChannelId, path: &BytePath) -> PatchResult<NodeStat> {
        self.as_ref().stat_path(channel, path)
    }

    pub fn read_bytes(
        &self,
        channel: ChannelId,
        path: &BytePath,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        self.as_ref().read_bytes(channel, path, cancel)
    }

    pub fn read_range(
        &self,
        channel: ChannelId,
        path: &BytePath,
        offset: u64,
        max_len: u64,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<u8>> {
        self.as_ref()
            .read_range(channel, path, offset, max_len, cancel)
    }

    pub fn list_paths(
        &self,
        channel: ChannelId,
        prefix: Option<&BytePath>,
    ) -> PatchResult<Vec<NodeStat>> {
        self.as_ref().list_paths(channel, prefix)
    }

    pub fn list_dir(
        &self,
        channel: ChannelId,
        dir_path: &BytePath,
        cursor: Option<&[u8]>,
        limit: u32,
        cancel: &CancellationToken,
    ) -> PatchResult<ListDirPage> {
        self.as_ref()
            .list_dir(channel, dir_path, cursor, limit, cancel)
    }

    pub fn open_handle(
        &self,
        channel: ChannelId,
        path: &BytePath,
        access: AccessMode,
    ) -> PatchResult<PatchFsHandleId> {
        self.as_ref().open_handle(channel, path, access)
    }

    pub fn create_directory(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        self.acl.enforce_write(path)?;
        self.engine
            .create_directory(channel, path, metadata, cancel)
    }

    pub fn upsert_path(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        data: &[u8],
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        self.acl.enforce_write(path)?;
        self.engine
            .upsert_path(channel, path, data, metadata, cancel)
    }

    pub fn splice_bytes(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        splice: ByteSplice,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        self.acl.enforce_write(path)?;
        self.engine
            .splice_bytes(channel, path, splice, metadata, cancel)
    }

    pub fn delete_path(
        &mut self,
        channel: ChannelId,
        path: &BytePath,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        self.acl.enforce_write(path)?;
        self.engine.delete_path(channel, path, metadata, cancel)
    }

    pub fn move_path(
        &mut self,
        channel: ChannelId,
        from_path: &BytePath,
        to_path: &BytePath,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<ChangeRecord> {
        self.acl.enforce_move(from_path, to_path)?;
        // Prevent moving a directory containing read-only or denied descendants
        // (or relocating descendants into a read-only or denied destination).
        if let Ok(stat) = self.engine.stat_path(channel, from_path)
            && stat.kind == NodeKind::Directory
        {
            for desc in self.engine.list_paths(channel, Some(from_path))? {
                if desc.path == *from_path {
                    continue;
                }
                self.acl.enforce_write(&desc.path)?;
                let rebased = rebase_byte_path(&desc.path, from_path, to_path)?;
                self.acl.enforce_write(&rebased)?;
            }
        }
        self.engine
            .move_path(channel, from_path, to_path, metadata, cancel)
    }

    pub fn ensure_directories_batch(
        &mut self,
        channel: ChannelId,
        paths: &[BytePath],
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        for path in paths {
            self.acl.enforce_write(path)?;
        }
        self.engine
            .ensure_directories_batch(channel, paths, metadata, cancel)
    }

    pub fn upsert_paths_batch(
        &mut self,
        channel: ChannelId,
        entries: &[(BytePath, &[u8])],
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Vec<ChangeRecord>> {
        for (path, _) in entries {
            self.acl.enforce_write(path)?;
        }
        self.engine
            .upsert_paths_batch(channel, entries, metadata, cancel)
    }

    pub fn upsert_batch(
        &mut self,
        channel: ChannelId,
        entries: &[(BytePath, &[u8])],
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        for (path, _) in entries {
            self.acl.enforce_write(path)?;
        }
        self.engine.upsert_batch(channel, entries, metadata, cancel)
    }

    pub fn commit_batch(
        &mut self,
        channel: ChannelId,
        batch: PatchFsBatch,
        metadata: ChangeMetadata,
        cancel: &CancellationToken,
    ) -> PatchResult<Option<ChangeRecord>> {
        for op in batch.ops() {
            match op {
                PatchFsBatchOp::CreateDirectory { path }
                | PatchFsBatchOp::UpsertFile { path, .. }
                | PatchFsBatchOp::DeletePath { path } => {
                    self.acl.enforce_write(path)?;
                }
                PatchFsBatchOp::MovePath { from_path, to_path } => {
                    self.acl.enforce_move(from_path, to_path)?;
                    if let Ok(stat) = self.engine.stat_path(channel, from_path)
                        && stat.kind == NodeKind::Directory
                    {
                        for desc in self.engine.list_paths(channel, Some(from_path))? {
                            if desc.path == *from_path {
                                continue;
                            }
                            self.acl.enforce_write(&desc.path)?;
                            let rebased = rebase_byte_path(&desc.path, from_path, to_path)?;
                            self.acl.enforce_write(&rebased)?;
                        }
                    }
                }
            }
        }
        self.engine.commit_batch(channel, batch, metadata, cancel)
    }

    /// Executes a non-destructive CoW snapshot restore scoped by this wrapper's ACL.
    pub fn restore_snapshot(
        &mut self,
        channel: &str,
        snapshot_id: Uuid,
        include_inputs: bool,
    ) -> PatchResult<RestoreSnapshotReport> {
        self.engine
            .restore_snapshot(channel, snapshot_id, Some(self.acl), include_inputs)
    }

    /// Algebraically unapplies `change_id` on `channel`, enforcing this wrapper's ACL
    /// (and immutable `/lib/**` RO invariant) across every path touched by the change.
    pub fn unapply_change(
        &mut self,
        channel: &str,
        change_id: crate::patchfs::types::ChangeId,
    ) -> PatchResult<crate::patchfs::types::UnapplyOutcome> {
        self.engine
            .unapply_change_on_channel_with_acl(channel, change_id, self.acl)
    }
}
