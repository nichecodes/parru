//! Primary QUIC ALPN `"h3"` HTTP/3 server loop (`#![forbid(unsafe_code)]`).
//!
//! Each incoming HTTP/3 request executes concurrently on its own QUIC bidirectional
//! stream (zero head-of-line blocking between busy Wasm evals and `ping`/`status`/
//! `ps`/`cancel`/`kill`), guarded by `IdleTracker::try_acquire_control_stream()`,
//! `H3_HEADER_READ_TIMEOUT`, and `CancellingH3QuicConn` stream-close cancellation.

use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::cancel_adapter::{CancellingH3QuicConn, StreamCancelGuard, StreamCancelRegistry};
use super::{H3Config, routes};
use crate::parrud::lifecycle::IdleTracker;
use crate::parrud::mcp::{McpCore, McpServiceBackend};
use crate::parrud::moqt::MoqtSupervisor;
use crate::parrud_pqc::quic::AcceptedQuicConnection;

pub struct H3Server {
    mcp: Arc<McpCore>,
    backend: Arc<dyn McpServiceBackend>,
    idle: Arc<IdleTracker>,
    moqt: Option<Arc<MoqtSupervisor>>,
    config: H3Config,
    conn_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
}

impl H3Server {
    pub fn new(
        mcp: Arc<McpCore>,
        backend: Arc<dyn McpServiceBackend>,
        idle: Arc<IdleTracker>,
        moqt: Option<Arc<MoqtSupervisor>>,
        config: H3Config,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            conn_sem: Arc::new(Semaphore::new(config.max_concurrent_conns.max(1))),
            mcp,
            backend,
            idle,
            moqt,
            config,
            shutdown,
        }
    }

    pub async fn serve_connection(&self, accepted: AcceptedQuicConnection) {
        let Ok(conn_permit) = self.conn_sem.clone().try_acquire_owned() else {
            accepted.conn.close(
                quinn::VarInt::from_u32(0x10b), // H3_REQUEST_REJECTED
                b"h3_connection_limit",
            );
            return;
        };

        let conn_cancel = self.shutdown.child_token();
        let cancel_registry = StreamCancelRegistry::new();
        let qconn = CancellingH3QuicConn::new(
            accepted.conn.clone(),
            cancel_registry.clone(),
            conn_cancel.clone(),
        );

        let mut h3_conn = match h3::server::builder()
            .max_field_section_size(self.config.max_header_bytes as u64)
            .build(qconn)
            .await
        {
            Ok(c) => c,
            Err(_) => {
                drop(conn_permit);
                return;
            }
        };

        let stream_sem = Arc::new(Semaphore::new(self.config.max_streams_per_conn.max(1)));
        let evidence = Arc::new(accepted.evidence);

        loop {
            let next_req = tokio::select! {
                _ = conn_cancel.cancelled() => {
                    let _ = h3_conn.shutdown(0).await;
                    break;
                }
                res = h3_conn.accept() => res,
            };

            match next_req {
                Ok(Some(resolver)) => {
                    let Ok(stream_permit) = stream_sem.clone().try_acquire_owned() else {
                        drop(resolver);
                        continue;
                    };
                    let mcp = Arc::clone(&self.mcp);
                    let backend = Arc::clone(&self.backend);
                    let idle = Arc::clone(&self.idle);
                    let moqt = self.moqt.clone();
                    let evidence = Arc::clone(&evidence);
                    let shutdown = self.shutdown.clone();
                    let cancel_reg = cancel_registry.clone();
                    let conn_cancel_c = conn_cancel.clone();
                    let hdr_timeout = self.config.header_read_timeout;

                    tokio::spawn(async move {
                        let _stream_permit = stream_permit;
                        // Hold `open_control_streams` strictly while an active `h3` request
                        // or request-scoped SSE stream is executing!
                        let Some(_ctrl_guard) = idle.try_acquire_control_stream() else {
                            drop(resolver);
                            return;
                        };
                        idle.touch();

                        let resolved =
                            match tokio::time::timeout(hdr_timeout, resolver.resolve_request())
                                .await
                            {
                                Ok(Ok(pair)) => pair,
                                _ => return,
                            };
                        let (req, stream) = resolved;
                        let stream_id = stream.id().into_inner();
                        let req_cancel = cancel_reg.token_for(stream_id, &conn_cancel_c);
                        let _cancel_guard = StreamCancelGuard::new(cancel_reg, stream_id);

                        routes::handle_h3_request(
                            req, stream, mcp, backend, idle, moqt, evidence, req_cancel, shutdown,
                        )
                        .await;
                    });
                }
                Ok(None) | Err(_) => break,
            }
        }

        conn_cancel.cancel();
        cancel_registry.clear_all();
        drop(conn_permit);
    }
}
