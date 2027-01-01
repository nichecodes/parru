//! Core capability-scoped types shared across Parru PatchFS and host bindings.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Clone, Debug)]
pub struct Quota {
    pub max_open_handles: u32,
    pub max_path_bytes: usize,
    pub max_path_depth: usize,
    pub max_directory_entries: usize,
    pub max_read_bytes_per_operation: usize,
    pub max_write_bytes_per_operation: usize,
    pub max_total_read_bytes: u64,
    pub max_total_write_bytes: u64,
    pub max_logical_file_size: u64,
    pub max_snapshot_entries: usize,
    pub max_gc_chunks_per_operation: usize,
}

impl Default for Quota {
    fn default() -> Self {
        Self {
            max_open_handles: 1024,
            max_path_bytes: 4096,
            max_path_depth: 128,
            max_directory_entries: 100_000,
            max_read_bytes_per_operation: 64 * 1024 * 1024,
            max_write_bytes_per_operation: 64 * 1024 * 1024,
            max_total_read_bytes: 1024 * 1024 * 1024,
            max_total_write_bytes: 1024 * 1024 * 1024,
            max_logical_file_size: 1_u64 << 40,
            max_snapshot_entries: 1_000_000,
            max_gc_chunks_per_operation: 10_000,
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
