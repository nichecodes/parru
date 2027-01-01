//! Capability-scoped persistent services for Parru.
//!
//! This crate is deliberately independent of Wasmtime and enforces
//! `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

mod network;
pub mod patchfs;
mod path;
mod types;

pub use network::{NetworkGrants, NetworkOperation};
pub use patchfs::{
    PatchFsAclDescription, PatchFsAclMut, PatchFsAclRef, PatchFsAclRule, PatchFsAclRuleDescription,
    PatchFsPathAcl, PatchFsPatternKind, PathAccessMode, RestoreSnapshotReport, SnapshotEntry,
};
pub use path::BytePath;
pub use types::{AccessMode, CancellationToken, Quota};

use std::{error::Error, fmt};

/// Stable error categories intended for translation at an ABI boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    AccessDenied,
    AlreadyExists,
    Cancelled,
    Corrupt,
    DirectoryNotEmpty,
    InvalidInput,
    IsDirectory,
    NotDirectory,
    NotFound,
    Overflow,
    QuotaExceeded,
    ReadOnly,
    StaleHandle,
    Storage,
    Unsupported,
}

/// A classified VFS failure with retained diagnostic context.
#[derive(Debug)]
pub struct VfsError {
    code: ErrorCode,
    context: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl VfsError {
    pub fn new(code: ErrorCode, context: impl Into<String>) -> Self {
        Self {
            code,
            context: context.into(),
            source: None,
        }
    }

    pub fn with_source(
        code: ErrorCode,
        context: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            context: context.into(),
            source: Some(Box::new(source)),
        }
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.context, self.code)
    }
}

impl Error for VfsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

pub type Result<T> = std::result::Result<T, VfsError>;
