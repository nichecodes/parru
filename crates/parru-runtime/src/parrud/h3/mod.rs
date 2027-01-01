//! Primary QUIC ALPN `"h3"` HTTP/3 server, control-plane & delegation routes,
//! stream-close cancellation adapter, and PQC HTTP/3 client (`#![forbid(unsafe_code)]`).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod cancel_adapter;
pub mod client;
pub mod routes;
pub mod server;

pub use client::{H3ClientError, ParrudH3Client};
pub use server::H3Server;

pub const MAX_H3_CONCURRENT_CONNS: usize = 64;
pub const MAX_H3_STREAMS_PER_CONN: usize = 128;
pub const MAX_H3_HEADER_BYTES: usize = 64 * 1024;
pub const MAX_CONTROL_BODY_BYTES: usize = 256 * 1024;
pub const H3_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const H3_SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct H3Config {
    pub max_concurrent_conns: usize,
    pub max_streams_per_conn: usize,
    pub max_header_bytes: usize,
    pub header_read_timeout: Duration,
}

impl Default for H3Config {
    fn default() -> Self {
        Self {
            max_concurrent_conns: MAX_H3_CONCURRENT_CONNS,
            max_streams_per_conn: MAX_H3_STREAMS_PER_CONN,
            max_header_bytes: MAX_H3_HEADER_BYTES,
            header_read_timeout: H3_HEADER_READ_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpHttpReply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Value>,
    pub raw_body: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawH3Reply {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}
