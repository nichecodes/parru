//! Ironclad isolation supervisor for experimental ALPN `"moqt"` (`#![forbid(unsafe_code)]`).
//!
//! Guarantees that malformed frames, varint floods, connection storms, stalled
//! subscribers, or panics inside `moqt` NEVER crash, stall, exhaust RAM/FD budgets of,
//! or prevent idle shutdown of primary `h3`, CLI, or running Wasm actors.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::FutureExt as _;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::broker::{
    DEFAULT_GLOBAL_BROKER_MAX_BYTES, DEFAULT_SUBSCRIBER_QUEUE_CAP, MoqtBroker, MoqtTaskEventSink,
};
use super::mcp_adapter::MoqtMcpAdapter;
use super::session::run_moqt_session;
use super::skills::MoqtSkillsPublisher;
use super::wire::{MAX_OBJECT_BYTES, MOQT_ERR_EXCESSIVE_LOAD, MOQT_ERR_INTERNAL};
use crate::parrud::mcp::{McpCore, TaskEventSink};
use crate::parrud_pqc::quic::AcceptedQuicConnection;

#[derive(Clone, Debug)]
pub struct MoqtLimits {
    pub max_connections: usize,
    pub max_subscriptions_per_conn: usize,
    pub max_uni_streams_per_conn: usize,
    pub max_control_msgs_per_sec: u32,
    pub setup_timeout: Duration,
    pub max_broker_bytes: usize,
    pub subscriber_queue_cap: usize,
    pub max_object_bytes: usize,
}

impl Default for MoqtLimits {
    fn default() -> Self {
        Self {
            max_connections: 16,
            max_subscriptions_per_conn: 64,
            max_uni_streams_per_conn: 64,
            max_control_msgs_per_sec: 500,
            setup_timeout: Duration::from_secs(5),
            max_broker_bytes: DEFAULT_GLOBAL_BROKER_MAX_BYTES,
            subscriber_queue_cap: DEFAULT_SUBSCRIBER_QUEUE_CAP,
            max_object_bytes: MAX_OBJECT_BYTES,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MoqtMetricsSnapshot {
    pub active_connections: usize,
    pub rejected_connections: u64,
    pub panics_contained: u64,
    pub slow_subscriber_evictions: u64,
    pub broker_bytes: usize,
    pub total_objects_published: u64,
}

pub struct MoqtSupervisor {
    limits: MoqtLimits,
    conn_sem: Arc<Semaphore>,
    broker: Arc<MoqtBroker>,
    mcp_adapter: Arc<MoqtMcpAdapter>,
    task_sink: Arc<MoqtTaskEventSink>,
    moqt_shutdown: CancellationToken,
    active_conns: Arc<AtomicUsize>,
    rejected_conns: Arc<AtomicU64>,
    panics_contained: Arc<AtomicU64>,
}

impl MoqtSupervisor {
    /// Construct an isolated `MoqtSupervisor`, seed immutable progressive Agent Skills
    /// + MCP catalog tracks, and install the redacting `TaskEventSink` onto `mcp`.
    pub fn new(mcp: Arc<McpCore>, limits: MoqtLimits, daemon_shutdown: CancellationToken) -> Self {
        let broker = Arc::new(MoqtBroker::new(
            limits.max_broker_bytes,
            limits.subscriber_queue_cap,
        ));
        MoqtSkillsPublisher::new().seed_broker(&broker);
        let task_sink = Arc::new(MoqtTaskEventSink::new(Arc::clone(&broker)));
        mcp.set_task_event_sink(Arc::clone(&task_sink) as Arc<dyn TaskEventSink>);
        let mcp_adapter = Arc::new(MoqtMcpAdapter::new(mcp, Arc::clone(&broker)));
        Self {
            conn_sem: Arc::new(Semaphore::new(limits.max_connections.max(1))),
            limits,
            broker,
            mcp_adapter,
            task_sink,
            moqt_shutdown: daemon_shutdown.child_token(),
            active_conns: Arc::new(AtomicUsize::new(0)),
            rejected_conns: Arc::new(AtomicU64::new(0)),
            panics_contained: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn broker(&self) -> &Arc<MoqtBroker> {
        &self.broker
    }

    pub fn task_sink(&self) -> Arc<dyn TaskEventSink> {
        Arc::clone(&self.task_sink) as Arc<dyn TaskEventSink>
    }

    pub fn metrics_snapshot(&self) -> MoqtMetricsSnapshot {
        MoqtMetricsSnapshot {
            active_connections: self.active_conns.load(Ordering::Relaxed),
            rejected_connections: self.rejected_conns.load(Ordering::Relaxed),
            panics_contained: self.panics_contained.load(Ordering::Relaxed),
            slow_subscriber_evictions: self.broker.slow_subscriber_evictions(),
            broker_bytes: self.broker.stored_bytes(),
            total_objects_published: self.broker.total_objects_published(),
        }
    }

    /// Shut down ONLY the experimental `moqt` subsystem without affecting `h3` or actors.
    pub fn shutdown_moqt_only(&self) {
        self.moqt_shutdown.cancel();
    }

    /// Accept and run an isolated ALPN `"moqt"` connection.
    ///
    /// Notice: NEVER increments `IdleTracker::open_control_streams`!
    pub fn spawn_connection(&self, accepted: AcceptedQuicConnection) {
        if self.moqt_shutdown.is_cancelled() {
            accepted
                .conn
                .close(quinn::VarInt::from_u32(0), b"moqt_disabled");
            return;
        }
        let Ok(permit) = self.conn_sem.clone().try_acquire_owned() else {
            self.rejected_conns.fetch_add(1, Ordering::Relaxed);
            accepted.conn.close(
                quinn::VarInt::from_u32(MOQT_ERR_EXCESSIVE_LOAD as u32),
                b"moqt_excessive_load",
            );
            return;
        };

        let conn_for_panic = accepted.conn.clone();
        let broker = Arc::clone(&self.broker);
        let adapter = Arc::clone(&self.mcp_adapter);
        let limits = self.limits.clone();
        let shutdown = self.moqt_shutdown.clone();
        let active = Arc::clone(&self.active_conns);
        let panics = Arc::clone(&self.panics_contained);

        active.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _permit = permit;
            let result = AssertUnwindSafe(run_moqt_session(
                accepted.conn,
                accepted.evidence,
                broker,
                adapter,
                limits,
                shutdown,
            ))
            .catch_unwind()
            .await;

            active.fetch_sub(1, Ordering::Relaxed);
            if result.is_err() {
                panics.fetch_add(1, Ordering::Relaxed);
                eprintln!("parrud[moqt]: isolated session task panicked; closing moqt conn only");
                conn_for_panic.close(
                    quinn::VarInt::from_u32(MOQT_ERR_INTERNAL as u32),
                    b"moqt_internal_panic",
                );
            }
        });
    }

    /// Deterministic panic-containment verification helper used by Gate 2C isolation tests.
    pub async fn run_isolated_fault_probe<F>(&self, fut: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let panics = Arc::clone(&self.panics_contained);
        let res = AssertUnwindSafe(fut).catch_unwind().await;
        if res.is_err() {
            panics.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}
