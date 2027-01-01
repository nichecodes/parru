//! Zero-unsafe HTTP/3 stream-close (`STOP_SENDING(H3_REQUEST_CANCELLED)`)
//! cancellation bridge (`#![forbid(unsafe_code)]`).
//!
//! Verified 1:1 against `h3 = "=0.0.9"` (`src/quic.rs`) and `quinn = "=0.11.12"`
//! (`src/send_stream.rs:242`). Implements `h3::quic::{Connection, OpenStreams,
//! BidiStream, SendStream, SendStreamUnframed, RecvStream, Is0rtt}` directly over
//! `quinn` while capturing `quinn::SendStream::stopped(&self)` on every accepted
//! bidirectional stream so peer `STOP_SENDING(H3_REQUEST_CANCELLED)` cancels that
//! stream's [`CancellationToken`] within `<1 ms` even while a Wasm cell is busy.
//!
//! Strictly separates per-HTTP-request cancellation from durable MCP Tasks
//! (which own independent `McpTaskRecord::cancel_token`s cancelled ONLY via `tasks/cancel`).

use std::convert::TryInto as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use dashmap::DashMap;
use futures_util::{Stream, StreamExt as _, stream};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{AcceptBi, AcceptUni, OpenBi, OpenUni, ReadError, VarInt};
use tokio_util::sync::{CancellationToken, ReusableBoxFuture};

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Sync + Send + 'a>>;

struct StreamCancelEntry {
    token: CancellationToken,
    watcher_stop: CancellationToken,
}

/// Per-connection registry mapping QUIC stream ID -> per-request `CancellationToken`.
#[derive(Clone, Default)]
pub struct StreamCancelRegistry {
    tokens: Arc<DashMap<u64, StreamCancelEntry>>,
}

impl StreamCancelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn a lightweight watcher on `quinn::SendStream::stopped(&self)` so peer
    /// `STOP_SENDING(H3_REQUEST_CANCELLED)` or connection loss cancels the token
    /// immediately even while the server handler is awaiting Wasm execution.
    ///
    /// H4: When `stopped()` fires early (before `resolve_request()` finishes), the
    /// cancelled token REMAINS registered until `StreamCancelGuard::drop()` or
    /// `clear_all()` removes it, so early `STOP_SENDING` is NEVER lost!
    pub fn register_quinn_send(&self, send: &quinn::SendStream, conn_cancel: &CancellationToken) {
        let stream_id = u64::from(send.id());
        let tok = conn_cancel.child_token();
        let watcher_stop = conn_cancel.child_token();
        self.tokens.insert(
            stream_id,
            StreamCancelEntry {
                token: tok.clone(),
                watcher_stop: watcher_stop.clone(),
            },
        );
        let stopped_fut = send.stopped();
        tokio::spawn(async move {
            tokio::select! {
                _ = watcher_stop.cancelled() => {}
                res = stopped_fut => {
                    // `Ok(None)` => local side finished cleanly and peer acked all data.
                    // `Ok(Some(code))` => peer sent STOP_SENDING; `Err(_)` => connection lost.
                    if !matches!(res, Ok(None)) {
                        tok.cancel();
                    }
                }
            }
        });
    }

    /// Retrieve the registered stream token. If missing (e.g., connection already
    /// tore down), returns a pre-cancelled token instead of a fresh active one (`H4`).
    pub fn token_for(
        &self,
        stream_id: u64,
        _fallback_parent: &CancellationToken,
    ) -> CancellationToken {
        if let Some(entry) = self.tokens.get(&stream_id) {
            entry.value().token.clone()
        } else {
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            cancelled
        }
    }

    pub fn remove(&self, stream_id: u64) {
        if let Some((_, entry)) = self.tokens.remove(&stream_id) {
            entry.watcher_stop.cancel();
        }
    }

    pub fn clear_all(&self) {
        let keys: Vec<u64> = self.tokens.iter().map(|e| *e.key()).collect();
        for k in keys {
            self.remove(k);
        }
    }
}

/// RAII drop guard cleaning up the stream cancel entry and stopping its watcher task.
pub struct StreamCancelGuard {
    registry: StreamCancelRegistry,
    stream_id: u64,
}

impl StreamCancelGuard {
    pub fn new(registry: StreamCancelRegistry, stream_id: u64) -> Self {
        Self {
            registry,
            stream_id,
        }
    }
}

impl Drop for StreamCancelGuard {
    fn drop(&mut self) {
        self.registry.remove(self.stream_id);
    }
}

// ---------------------------------------------------------------------------
// Error Conversion Helpers (matching h3-quinn 0.0.12 exactly)
// ---------------------------------------------------------------------------

fn convert_connection_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(ac) => {
            ConnectionErrorIncoming::ApplicationClose {
                error_code: ac.error_code.into(),
            }
        }
        quinn::ConnectionError::ConnectionClosed(cc) => ConnectionErrorIncoming::ConnectionClosed {
            error_code: cc.error_code.into(),
        },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other @ quinn::ConnectionError::VersionMismatch
        | other @ quinn::ConnectionError::Reset
        | other @ quinn::ConnectionError::LocallyClosed
        | other @ quinn::ConnectionError::CidsExhausted
        | other @ quinn::ConnectionError::TransportError(_) => {
            ConnectionErrorIncoming::Undefined(Arc::new(other))
        }
    }
}

fn convert_read_error(err: ReadError) -> StreamErrorIncoming {
    match err {
        ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        ReadError::ConnectionLost(c) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(c),
        },
        other @ ReadError::ClosedStream | other @ ReadError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(other))
        }
        ReadError::IllegalOrderedRead => {
            StreamErrorIncoming::Unknown(Box::new(std::io::Error::other("illegal ordered read")))
        }
    }
}

fn convert_write_error(err: quinn::WriteError) -> StreamErrorIncoming {
    match err {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(c) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_connection_error(c),
        },
        other @ quinn::WriteError::ClosedStream | other @ quinn::WriteError::ZeroRttRejected => {
            StreamErrorIncoming::Unknown(Box::new(other))
        }
    }
}

// ---------------------------------------------------------------------------
// CancellingH3QuicConn & CancellingOpenStreams (`h3 0.0.9` exact trait impls)
// ---------------------------------------------------------------------------

pub struct CancellingH3QuicConn {
    conn: quinn::Connection,
    registry: StreamCancelRegistry,
    conn_cancel: CancellationToken,
    incoming_bi: BoxStreamSync<'static, <AcceptBi<'static> as Future>::Output>,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    incoming_uni: BoxStreamSync<'static, <AcceptUni<'static> as Future>::Output>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl CancellingH3QuicConn {
    pub fn new(
        conn: quinn::Connection,
        registry: StreamCancelRegistry,
        conn_cancel: CancellationToken,
    ) -> Self {
        Self {
            conn: conn.clone(),
            registry,
            conn_cancel,
            incoming_bi: Box::pin(stream::unfold(conn.clone(), |c| async {
                Some((c.accept_bi().await, c))
            })),
            opening_bi: None,
            incoming_uni: Box::pin(stream::unfold(conn, |c| async {
                Some((c.accept_uni().await, c))
            })),
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for CancellingH3QuicConn {
    type SendStream = CancellingSendStream<B>;
    type BidiStream = CancellingBidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_bi().await, c))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("unfold stream never terminates")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(CancellingBidiStream::new(send, recv)))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_uni().await, c))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("unfold stream never terminates")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(CancellingSendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn_cancel.cancel();
        self.conn.close(
            VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX),
            reason,
        );
    }
}

impl<B: Buf> quic::Connection<B> for CancellingH3QuicConn {
    type RecvStream = CancellingRecvStream;
    type OpenStreams = CancellingOpenStreams;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(self.incoming_bi.poll_next_unpin(cx))
            .expect("unfold stream never terminates")
            .map_err(convert_connection_error)?;
        // Register `send.stopped()` BEFORE handing ownership to `h3`!
        self.registry.register_quinn_send(&send, &self.conn_cancel);
        Poll::Ready(Ok(CancellingBidiStream::new(send, recv)))
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("unfold stream never terminates")
            .map_err(convert_connection_error)?;
        Poll::Ready(Ok(CancellingRecvStream::new(recv)))
    }

    fn opener(&self) -> Self::OpenStreams {
        CancellingOpenStreams {
            conn: self.conn.clone(),
            conn_cancel: self.conn_cancel.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

pub struct CancellingOpenStreams {
    conn: quinn::Connection,
    conn_cancel: CancellationToken,
    opening_bi: Option<BoxStreamSync<'static, <OpenBi<'static> as Future>::Output>>,
    opening_uni: Option<BoxStreamSync<'static, <OpenUni<'static> as Future>::Output>>,
}

impl Clone for CancellingOpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            conn_cancel: self.conn_cancel.clone(),
            opening_bi: None,
            opening_uni: None,
        }
    }
}

impl<B: Buf> quic::OpenStreams<B> for CancellingOpenStreams {
    type SendStream = CancellingSendStream<B>;
    type BidiStream = CancellingBidiStream<B>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_bi().await, c))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("unfold stream never terminates")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(CancellingBidiStream::new(send, recv)))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |c| async {
                Some((c.open_uni().await, c))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("unfold stream never terminates")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_connection_error(e),
            })?;
        Poll::Ready(Ok(CancellingSendStream::new(send)))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn_cancel.cancel();
        self.conn.close(
            VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX),
            reason,
        );
    }
}

// ---------------------------------------------------------------------------
// Stream Types (`CancellingBidiStream`, `CancellingSendStream`, `CancellingRecvStream`)
// ---------------------------------------------------------------------------

pub struct CancellingBidiStream<B: Buf> {
    send: CancellingSendStream<B>,
    recv: CancellingRecvStream,
}

impl<B: Buf> CancellingBidiStream<B> {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send: CancellingSendStream::new(send),
            recv: CancellingRecvStream::new(recv),
        }
    }
}

impl<B: Buf> quic::BidiStream<B> for CancellingBidiStream<B> {
    type SendStream = CancellingSendStream<B>;
    type RecvStream = CancellingRecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for CancellingBidiStream<B> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for CancellingBidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for CancellingBidiStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

impl<B: Buf> quic::Is0rtt for CancellingBidiStream<B> {
    fn is_0rtt(&self) -> bool {
        self.recv.is_0rtt()
    }
}

type ReadChunkFuture =
    ReusableBoxFuture<'static, (quinn::RecvStream, Result<Option<quinn::Chunk>, ReadError>)>;

pub struct CancellingRecvStream {
    stream: Option<quinn::RecvStream>,
    read_chunk_fut: ReadChunkFuture,
    id: StreamId,
    is_0rtt: bool,
    stop_token: CancellationToken,
    stop_code: Arc<std::sync::atomic::AtomicU64>,
}

impl CancellingRecvStream {
    fn new(stream: quinn::RecvStream) -> Self {
        let id = u64::from(stream.id())
            .try_into()
            .expect("valid quic stream id");
        let is_0rtt = stream.is_0rtt();
        Self {
            stream: Some(stream),
            read_chunk_fut: ReusableBoxFuture::new(async { unreachable!() }),
            id,
            is_0rtt,
            stop_token: CancellationToken::new(),
            stop_code: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }
}

impl quic::RecvStream for CancellingRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if let Some(mut stream) = self.stream.take() {
            let stop_tok = self.stop_token.clone();
            let stop_code = Arc::clone(&self.stop_code);
            self.read_chunk_fut.set(async move {
                tokio::select! {
                    biased;
                    _ = stop_tok.cancelled() => {
                        let code = VarInt::from_u64(
                            stop_code.load(std::sync::atomic::Ordering::Acquire)
                        ).unwrap_or(VarInt::MAX);
                        let _ = stream.stop(code);
                        (stream, Ok(None))
                    }
                    chunk = stream.read_chunk(usize::MAX, true) => (stream, chunk),
                }
            });
        }
        let (mut stream, chunk) = ready!(self.read_chunk_fut.poll(cx));
        if self.stop_token.is_cancelled() {
            let code = VarInt::from_u64(self.stop_code.load(std::sync::atomic::Ordering::Acquire))
                .unwrap_or(VarInt::MAX);
            let _ = stream.stop(code);
        }
        self.stream = Some(stream);
        Poll::Ready(Ok(chunk.map_err(convert_read_error)?.map(|c| c.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.stop_code
            .store(error_code, std::sync::atomic::Ordering::Release);
        self.stop_token.cancel();
        let code = VarInt::from_u64(error_code).unwrap_or(VarInt::MAX);
        if let Some(stream) = self.stream.as_mut() {
            let _ = stream.stop(code);
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

impl quic::Is0rtt for CancellingRecvStream {
    fn is_0rtt(&self) -> bool {
        self.is_0rtt
    }
}

pub struct CancellingSendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
}

impl<B: Buf> CancellingSendStream<B> {
    fn new(stream: quinn::SendStream) -> Self {
        Self {
            stream,
            writing: None,
        }
    }
}

impl<B: Buf> quic::SendStream<B> for CancellingSendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let stream = Pin::new(&mut self.stream);
                let written =
                    ready!(stream.poll_write(cx, data.chunk())).map_err(convert_write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while stream was not ready".to_owned(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        ready!(self.poll_ready(cx))?;
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        u64::from(self.stream.id())
            .try_into()
            .expect("valid quic stream id")
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for CancellingSendStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "poll_send called while buffered frame pending".to_owned(),
                ),
            }));
        }
        let s = Pin::new(&mut self.stream);
        let written = ready!(s.poll_write(cx, buf.chunk())).map_err(convert_write_error)?;
        buf.advance(written);
        Poll::Ready(Ok(written))
    }
}
