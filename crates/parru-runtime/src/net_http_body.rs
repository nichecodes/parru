//! Demand-driven HTTP response bodies for Wasmtime 53.
//!
//! Lock order is broker, then body state. Never acquire the broker while
//! holding body state. Socket reads hold neither lock. A single outstanding
//! demand permits one redacted chunk, including its final EOF marker.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use parru_l4os::ipc::{IpcError, IpcErrorCode};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use wasmtime::component::{
    ComponentType, Destination, FutureReader, Lift, Lower, StreamProducer, StreamReader,
    StreamResult,
};
use wasmtime::{AsContextMut, StoreContextMut};
use zeroize::Zeroizing;

use super::{
    ActiveHttpStream, DEFAULT_READ_CHUNK_BYTES, HostHttpBroker, HttpIoStream, HttpRawReadChunk,
    HttpStreamOpenRequest, HttpStreamOpenResponse, TcpStream, read_one_chunk,
};

pub const MAX_STREAM_PUBLISH_CHUNK_BYTES: usize = DEFAULT_READ_CHUNK_BYTES;
pub const MAX_GLOBAL_HTTP_STREAM_WORKERS: usize = 256;

static WORKERS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_GLOBAL_HTTP_STREAM_WORKERS)));

type Interrupt = Box<dyn FnOnce() + Send>;
type Completion = Result<(), HttpStreamTerminalError>;
type Shared = Arc<(Mutex<SharedBodyState>, Condvar)>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl HttpIoStream {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Plain(s) => s,
            Self::Tls(s) => &s.sock,
        }
    }

    #[cfg(not(test))]
    fn interrupt_handle(&self) -> std::io::Result<Option<Interrupt>> {
        let socket = self.socket().try_clone()?;
        Ok(Some(Box::new(move || {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        })))
    }

    // The process-local fixture transport has no cloneable socket.
    // BodyReader uses interruptible timeout slices for this transport.
    #[cfg(test)]
    fn interrupt_handle(&self) -> std::io::Result<Option<Interrupt>> {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(enum)]
#[repr(u8)]
pub enum HttpStreamTerminalCode {
    #[component(name = "policy-denied")]
    PolicyDenied,
    #[component(name = "host-not-allowed")]
    HostNotAllowed,
    #[component(name = "invalid-input")]
    InvalidInput,
    #[component(name = "tls-handshake-failed")]
    TlsHandshakeFailed,
    #[component(name = "timeout")]
    Timeout,
    #[component(name = "io-error")]
    IoError,
    #[component(name = "response-too-large")]
    ResponseTooLarge,
    #[component(name = "redirect-denied")]
    RedirectDenied,
}

#[derive(Clone, Debug, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(record)]
pub struct HttpStreamTerminalError {
    pub code: HttpStreamTerminalCode,
    pub message: String,
}

impl HttpStreamTerminalError {
    fn io() -> Self {
        Self {
            code: HttpStreamTerminalCode::IoError,
            message: "HTTP transport or framing failure".into(),
        }
    }

    fn cancelled() -> Self {
        Self {
            code: HttpStreamTerminalCode::IoError,
            message: "HTTP body cancelled".into(),
        }
    }

    fn from_read(err: &IpcError) -> Self {
        match err.code {
            IpcErrorCode::QuotaExceeded => Self {
                code: HttpStreamTerminalCode::ResponseTooLarge,
                message: "HTTP response exceeded a configured limit".into(),
            },
            IpcErrorCode::BudgetExceeded => Self {
                code: HttpStreamTerminalCode::Timeout,
                message: "HTTP read timed out".into(),
            },
            IpcErrorCode::PolicyDenied => Self {
                code: HttpStreamTerminalCode::PolicyDenied,
                message: "HTTP policy revoked".into(),
            },
            _ => Self::io(),
        }
    }
}

#[derive(Default)]
struct SharedBodyState {
    chunk: Option<HttpRawReadChunk>,
    demand: bool,
    eof_delivered: bool,
    aborted: Option<HttpStreamTerminalError>,
    producer_dropped: bool,
    waker: Option<Waker>,
    interrupt: Option<Interrupt>,
}

impl SharedBodyState {
    fn stopped(&self) -> bool {
        self.aborted.is_some() || self.producer_dropped || self.eof_delivered
    }

    fn abort(&mut self, err: HttpStreamTerminalError) -> (Option<Interrupt>, Option<Waker>) {
        if self.eof_delivered || self.aborted.is_some() {
            return (None, None);
        }
        self.aborted = Some(err);
        self.chunk = None;
        self.demand = false;
        (self.interrupt.take(), self.waker.take())
    }
}

fn signal(shared: &Shared, actions: (Option<Interrupt>, Option<Waker>)) {
    shared.1.notify_all();
    if let Some(interrupt) = actions.0 {
        interrupt();
    }
    if let Some(waker) = actions.1 {
        waker.wake();
    }
}

#[derive(Clone)]
pub(super) struct DetachedStreamControl {
    turn_id: Option<u64>,
    shared: Shared,
}

impl DetachedStreamControl {
    fn abort(&self, err: HttpStreamTerminalError) {
        let actions = lock(&self.shared.0).abort(err);
        signal(&self.shared, actions);
    }

    fn stopped(&self) -> bool {
        lock(&self.shared.0).stopped()
    }
}

impl HostHttpBroker {
    /// Register turn ownership before releasing the broker's open guard.
    pub fn open_stream_for_turn(
        &mut self,
        request: &HttpStreamOpenRequest,
        turn_id: u64,
    ) -> Result<HttpStreamOpenResponse, IpcError> {
        let opened = self.open_stream(request)?;
        if let Some(active) = self.streams.get_mut(&opened.handle) {
            active.turn_id = Some(turn_id);
        }
        Ok(opened)
    }

    fn terminate_streams(&mut self, turn: Option<u64>, code: HttpStreamTerminalCode, reason: &str) {
        let reason = self.scrub_str_with_redactors(reason, self.current_extra_redactor().as_ref());
        let handles: Vec<i64> = self
            .streams
            .iter()
            .filter(|(_, active)| turn.is_none() || active.turn_id == turn)
            .map(|(&handle, _)| handle)
            .collect();

        for handle in handles {
            if let Some(active) = self.streams.remove(&handle) {
                let error_code = match code {
                    HttpStreamTerminalCode::PolicyDenied => IpcErrorCode::PolicyDenied,
                    _ => IpcErrorCode::Cancelled,
                };
                self.record_terminated_stream(handle, IpcError::new(error_code, reason.clone()));
                self.update_audit_stream_progress(
                    active.audit_id,
                    active.total_read,
                    Some(reason.clone()),
                );
            }
        }

        for control in self.detached_streams.values() {
            if turn.is_none() || control.turn_id == turn {
                control.abort(HttpStreamTerminalError {
                    code,
                    message: reason.clone(),
                });
            }
        }
    }

    /// Invalidate previous opens and interrupt every outstanding response.
    pub fn revoke_active_streams(&mut self, reason: &str) {
        self.policy_epoch.fetch_add(1, Ordering::AcqRel);
        self.revoked_before = self.next_handle;
        self.terminate_streams(None, HttpStreamTerminalCode::PolicyDenied, reason);
    }

    /// Cancel responses registered to this specific turn.
    pub fn cancel_turn_streams(&mut self, turn_id: u64) {
        self.terminate_streams(
            Some(turn_id),
            HttpStreamTerminalCode::IoError,
            "HTTP body cancelled",
        );
    }

    /// Cancel the entire session without changing its network policy.
    pub fn cancel_all_streams(&mut self, reason: &str) {
        self.terminate_streams(None, HttpStreamTerminalCode::IoError, reason);
    }
}

/// Preserve timeout classification across the framing parser's IPC conversion.
struct BodyReader<'a> {
    inner: &'a mut BufReader<HttpIoStream>,
    timeout: bool,
    control: Option<&'a DetachedStreamControl>,
    #[cfg(test)]
    timeout_limit: Duration,
}

impl Read for BodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let available = self.fill_buf()?;
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for BodyReader<'_> {
    #[cfg(not(test))]
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        if self.control.is_some_and(DetachedStreamControl::stopped) {
            return Err(std::io::ErrorKind::ConnectionAborted.into());
        }
        match self.inner.fill_buf().map(|_| ()) {
            Ok(()) => Ok(self.inner.buffer()),
            Err(err) => {
                self.timeout = matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                );
                Err(err)
            }
        }
    }

    #[cfg(test)]
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        let started = std::time::Instant::now();

        loop {
            if self.control.is_some_and(DetachedStreamControl::stopped) {
                return Err(std::io::ErrorKind::ConnectionAborted.into());
            }
            match self.inner.fill_buf().map(|_| ()) {
                Ok(()) => return Ok(self.inner.buffer()),
                Err(err) => {
                    let timed_out = matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    );
                    if timed_out && self.control.is_some() && started.elapsed() < self.timeout_limit
                    {
                        continue;
                    }
                    self.timeout = timed_out;
                    return Err(err);
                }
            }
        }
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

impl ActiveHttpStream {
    pub(super) fn read_raw(
        &mut self,
        max: usize,
        timeout: Duration,
        control: Option<&DetachedStreamControl>,
    ) -> Result<HttpRawReadChunk, IpcError> {
        #[cfg(test)]
        let socket_timeout = if control.is_some() {
            timeout.min(Duration::from_millis(20))
        } else {
            timeout
        };
        #[cfg(not(test))]
        let socket_timeout = timeout;

        self.reader
            .get_ref()
            .socket()
            .set_read_timeout(Some(socket_timeout))
            .map_err(|_| IpcError::new(IpcErrorCode::Internal, "cannot set HTTP read timeout"))?;

        let remaining = self
            .max_response_bytes
            .saturating_sub(self.total_read)
            .saturating_add(1);
        let cap = max.clamp(1, DEFAULT_READ_CHUNK_BYTES);
        let size = cap.min(usize::try_from(remaining).unwrap_or(cap));
        let mut buf = Zeroizing::new(vec![0u8; size]);
        let mut reader = BodyReader {
            inner: &mut self.reader,
            timeout: false,
            control,
            #[cfg(test)]
            timeout_limit: timeout,
        };

        let (n, eof) = match read_one_chunk(&mut reader, &mut self.framing, &mut buf) {
            Err(_) if reader.timeout => {
                return Err(IpcError::new(
                    IpcErrorCode::BudgetExceeded,
                    "HTTP read timed out",
                ));
            }
            other => other?,
        };

        self.total_read = self.total_read.checked_add(n as u64).ok_or_else(|| {
            IpcError::new(
                IpcErrorCode::QuotaExceeded,
                "HTTP response byte count overflow",
            )
        })?;
        if self.total_read > self.max_response_bytes {
            return Err(IpcError::new(
                IpcErrorCode::QuotaExceeded,
                format!(
                    "HTTP response body exceeded max_response_bytes ({})",
                    self.max_response_bytes
                ),
            ));
        }

        // Never finalize the redactor on a quota error, interrupted read,
        // cancellation, or framing failure.
        let mut data = Vec::new();
        if n != 0 {
            self.scrub_chunk(&buf[..n], &mut data);
        }
        if eof {
            self.scrub_finish(&mut data);
        }

        let max_redacted_bytes = self
            .max_response_bytes
            .saturating_mul(16)
            .max(DEFAULT_READ_CHUNK_BYTES as u64 * 4);

        self.redacted_bytes = self
            .redacted_bytes
            .checked_add(data.len() as u64)
            .filter(|&total| total <= max_redacted_bytes)
            .ok_or_else(|| {
                IpcError::new(
                    IpcErrorCode::QuotaExceeded,
                    "HTTP redacted response exceeded its byte ceiling",
                )
            })?;

        Ok(HttpRawReadChunk { data, eof })
    }
}

struct Pump {
    broker: Arc<Mutex<HostHttpBroker>>,
    handle: i64,
    active: ActiveHttpStream,
    control: DetachedStreamControl,
    permit: Option<OwnedSemaphorePermit>,
    done: Option<oneshot::Sender<Completion>>,
}

impl Pump {
    fn run(mut self) {
        let timeout = self.active.timeout;
        let shared = Arc::clone(&self.control.shared);

        loop {
            {
                let state = shared
                    .1
                    .wait_while(lock(&shared.0), |s| !s.demand && !s.stopped())
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.stopped() {
                    return;
                }
            }

            // Demand remains outstanding while redaction retains a suffix.
            // No broker or body-state guard survives the socket read.
            if self.control.stopped() {
                return;
            }
            let result =
                self.active
                    .read_raw(DEFAULT_READ_CHUNK_BYTES, timeout, Some(&self.control));
            if self.control.stopped() {
                return;
            }

            let chunk = match result {
                Ok(chunk) => chunk,
                Err(err) => {
                    self.control.abort(HttpStreamTerminalError::from_read(&err));
                    return;
                }
            };

            lock(&self.broker).update_audit_stream_progress(
                self.active.audit_id,
                self.active.total_read,
                None,
            );

            if chunk.data.is_empty() && !chunk.eof {
                continue;
            }

            let eof = chunk.eof;
            let wake = {
                let mut state = lock(&shared.0);
                if state.stopped() {
                    return;
                }
                debug_assert!(state.chunk.is_none());
                state.chunk = Some(chunk);
                state.demand = false;
                state.waker.take()
            };
            if let Some(waker) = wake {
                waker.wake();
            }

            if eof {
                let state = shared
                    .1
                    .wait_while(lock(&shared.0), |s| !s.stopped())
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(state);
                return;
            }
        }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        let shared = &self.control.shared;

        // Serialize terminal status with policy revocation. All broker
        // changes use broker -> state, never state -> broker.
        let mut broker = lock(&self.broker);
        let (outcome, actions) = {
            let mut state = lock(&shared.0);
            let actions = if !state.eof_delivered && state.aborted.is_none() {
                state.abort(HttpStreamTerminalError::io())
            } else {
                (None, None)
            };
            let outcome = match &state.aborted {
                Some(err) => Err(err.clone()),
                None if state.eof_delivered => Ok(()),
                None => Err(HttpStreamTerminalError::io()),
            };
            state.interrupt = None;
            (outcome, actions)
        };

        broker.update_audit_stream_progress(
            self.active.audit_id,
            self.active.total_read,
            outcome.as_ref().err().map(|err| err.message.clone()),
        );
        broker.detached_streams.remove(&self.handle);
        drop(broker);
        drop(self.permit.take());
        signal(shared, actions);

        if let Some(done) = self.done.take() {
            // A dropped trailers reader does not affect the body lifecycle.
            let _ = done.send(outcome);
        }
    }
}

/// A demand-driven producer with at most one unpublished chunk.
pub struct HttpBodyStreamProducer {
    shared: Shared,
    pending: Bytes,
    eof: bool,
}

impl HttpBodyStreamProducer {
    fn stop(&mut self) {
        self.pending = Bytes::new();
        let actions = {
            let mut state = lock(&self.shared.0);
            state.producer_dropped = true;
            state.abort(HttpStreamTerminalError::cancelled())
        };
        signal(&self.shared, actions);
    }

    // The publish callback runs under the state lock. This places publication
    // and revocation in one total order, including previously buffered bytes.
    fn poll_publish<T>(
        &mut self,
        cx: &mut Context<'_>,
        capacity: usize,
        finish: bool,
        publish: impl FnOnce(Bytes) -> T,
    ) -> Poll<(StreamResult, T)> {
        let shared = Arc::clone(&self.shared);
        let mut state = lock(&shared.0);

        if state.aborted.is_some() || state.producer_dropped || state.eof_delivered {
            self.pending = Bytes::new();
            return Poll::Ready((StreamResult::Dropped, publish(Bytes::new())));
        }
        if finish {
            self.pending = Bytes::new();
            state.producer_dropped = true;
            let actions = state.abort(HttpStreamTerminalError::cancelled());
            drop(state);
            signal(&shared, actions);
            return Poll::Ready((StreamResult::Cancelled, publish(Bytes::new())));
        }

        let capacity = capacity.min(MAX_STREAM_PUBLISH_CHUNK_BYTES);

        if self.pending.is_empty() && !self.eof {
            if let Some(chunk) = state.chunk.take() {
                self.pending = Bytes::from(chunk.data);
                self.eof = chunk.eof;
            } else {
                state.waker = Some(cx.waker().clone());
                if !state.demand {
                    state.demand = true;
                    shared.1.notify_one();
                }
                return Poll::Pending;
            }
        }

        if self.pending.is_empty() && self.eof {
            let output = publish(Bytes::new());
            state.eof_delivered = true;
            state.waker = None;
            shared.1.notify_all();
            return Poll::Ready((StreamResult::Dropped, output));
        }

        if capacity == 0 {
            return Poll::Ready((StreamResult::Completed, publish(Bytes::new())));
        }

        if self.pending.is_empty() {
            state.waker = Some(cx.waker().clone());
            state.demand = true;
            shared.1.notify_one();
            return Poll::Pending;
        }

        let count = capacity.min(self.pending.len());
        let bytes = self.pending.split_to(count);
        let output = publish(bytes);
        let result = if self.eof && self.pending.is_empty() {
            state.eof_delivered = true;
            state.waker = None;
            shared.1.notify_all();
            StreamResult::Dropped
        } else {
            StreamResult::Completed
        };
        Poll::Ready((result, output))
    }

    #[cfg(test)]
    fn poll_bytes(
        &mut self,
        cx: &mut Context<'_>,
        capacity: usize,
        finish: bool,
    ) -> Poll<(StreamResult, Bytes)> {
        self.poll_publish(cx, capacity, finish, std::convert::identity)
    }
}

impl Drop for HttpBodyStreamProducer {
    fn drop(&mut self) {
        self.stop();
    }
}

impl<D> StreamProducer<D> for HttpBodyStreamProducer {
    type Item = u8;
    type Buffer = Bytes;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: StoreContextMut<'a, D>,
        mut destination: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let capacity = if finish {
            0
        } else {
            destination
                .remaining(store)?
                .unwrap_or(MAX_STREAM_PUBLISH_CHUNK_BYTES)
                .min(MAX_STREAM_PUBLISH_CHUNK_BYTES)
        };

        let (result, ()) =
            std::task::ready!(self.get_mut().poll_publish(cx, capacity, finish, |bytes| {
                if !bytes.is_empty() {
                    destination.set_buffer(bytes);
                }
            },));
        Poll::Ready(Ok(result))
    }
}

/// Detached body and its independent terminal result.
pub struct HttpBody {
    producer: HttpBodyStreamProducer,
    completion: oneshot::Receiver<Completion>,
}

/// `trailers` resolves after body EOF delivery, read failure, cancellation,
/// policy revocation, or abandonment of the body reader.
///
/// Dropping a Rust reader value does not dispose of its endpoint in a live
/// store. Call [`HttpBodyReaders::close`] or use [`HttpBodyReaders::into_parts`]
/// and close, pipe or lower each Wasmtime reader into a component.
///
/// Closing the body or disposing of its guest endpoint interrupts the worker
/// and reports cancellation to any remaining trailers reader. Closing only
/// the trailers endpoint leaves body delivery intact.
///
/// Normal completion requires the consumer to drain the body to EOF.
pub struct HttpBodyReaders<E = HttpStreamTerminalError> {
    pub body: StreamReader<u8>,
    pub trailers: FutureReader<Result<(), E>>,
}

impl<E> HttpBodyReaders<E>
where
    E: Lift + Lower + Send + Sync + 'static,
{
    /// Close both endpoints in their owning store, returning the first error.
    pub fn close(mut self, mut store: impl AsContextMut) -> wasmtime::Result<()> {
        let body = self.body.close(store.as_context_mut());
        let trailers = self.trailers.close(store);
        body.and(trailers)
    }

    /// The caller assumes responsibility for disposing of both endpoints.
    pub fn into_parts(self) -> (StreamReader<u8>, FutureReader<Result<(), E>>) {
        (self.body, self.trailers)
    }
}

impl HttpBody {
    pub fn into_readers(self, store: impl AsContextMut) -> wasmtime::Result<HttpBodyReaders> {
        self.into_readers_with(store, std::convert::identity)
    }

    pub fn into_readers_with<E>(
        self,
        mut store: impl AsContextMut,
        map: impl FnOnce(HttpStreamTerminalError) -> E + Send + 'static,
    ) -> wasmtime::Result<HttpBodyReaders<E>>
    where
        E: Lift + Lower + Send + Sync + 'static,
    {
        let mut body = StreamReader::new(store.as_context_mut(), self.producer)?;
        let future = async move {
            let status = self
                .completion
                .await
                .unwrap_or_else(|_| Err(HttpStreamTerminalError::io()));
            Ok::<_, wasmtime::Error>(status.map_err(map))
        };
        match FutureReader::new(store.as_context_mut(), future) {
            Ok(trailers) => Ok(HttpBodyReaders { body, trailers }),
            Err(err) => {
                body.close(store)?;
                Err(err)
            }
        }
    }
}

pub(super) fn detach(
    broker: &Arc<Mutex<HostHttpBroker>>,
    opened: &HttpStreamOpenResponse,
    turn_id: Option<u64>,
) -> Result<HttpBody, IpcError> {
    let (done, completion) = oneshot::channel();
    let shared = Arc::new((Mutex::new(SharedBodyState::default()), Condvar::new()));

    if opened.eof {
        lock(&shared.0).eof_delivered = true;
        let _ = done.send(Ok(()));
        return Ok(HttpBody {
            producer: HttpBodyStreamProducer {
                shared,
                pending: Bytes::new(),
                eof: true,
            },
            completion,
        });
    }

    let mut guard = lock(broker);
    let Some(active) = guard.streams.get(&opened.handle) else {
        if opened.handle > 0 && opened.handle < guard.revoked_before {
            return Err(IpcError::new(
                IpcErrorCode::PolicyDenied,
                "HTTP policy revoked",
            ));
        }
        return Err(IpcError::new(
            IpcErrorCode::StaleHandle,
            "HTTP stream already closed or detached",
        ));
    };

    if active.opened_epoch != guard.policy_epoch.load(Ordering::Acquire) {
        let (id, total) = (active.audit_id, active.total_read);
        let err = IpcError::new(IpcErrorCode::PolicyDenied, "HTTP policy revoked");
        guard.streams.remove(&opened.handle);
        guard.update_audit_stream_progress(id, total, Some(err.message.clone()));
        guard.record_terminated_stream(opened.handle, err.clone());
        return Err(err);
    }
    if active.turn_id.is_some() && active.turn_id != turn_id {
        return Err(IpcError::new(
            IpcErrorCode::PolicyDenied,
            "HTTP stream belongs to another turn",
        ));
    }

    // Keep the handle attached until all fallible worker setup has succeeded.
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|_| IpcError::new(IpcErrorCode::Internal, "HTTP streaming requires Tokio"))?;
    let permit = Arc::clone(&WORKERS).try_acquire_owned().map_err(|_| {
        IpcError::new(
            IpcErrorCode::BudgetExceeded,
            "HTTP streaming worker budget exhausted",
        )
    })?;
    let interrupt = active.reader.get_ref().interrupt_handle().map_err(|_| {
        IpcError::new(
            IpcErrorCode::Internal,
            "cannot prepare HTTP stream cancellation",
        )
    })?;
    let mut active = guard
        .streams
        .remove(&opened.handle)
        .expect("stream validated under the same broker lock");

    active.timeout = active.timeout.min(Duration::from_millis(
        guard.policy.request_timeout_ms.max(1),
    ));

    lock(&shared.0).interrupt = interrupt;
    let control = DetachedStreamControl {
        turn_id: active.turn_id.or(turn_id),
        shared: Arc::clone(&shared),
    };
    guard
        .detached_streams
        .insert(opened.handle, control.clone());
    drop(guard);

    let pump = Pump {
        broker: Arc::clone(broker),
        handle: opened.handle,
        active,
        control,
        permit: Some(permit),
        done: Some(done),
    };
    drop(runtime.spawn_blocking(move || pump.run()));

    Ok(HttpBody {
        producer: HttpBodyStreamProducer {
            shared,
            pending: Bytes::new(),
            eof: false,
        },
        completion,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::thread;

    use wasmtime::component::{FutureConsumer, Source, StreamConsumer};

    use super::*;
    use crate::net_http::NetworkTlsPolicy;
    use crate::net_http::tests::{make_extra, read_raw_http_head};
    use crate::secrets::Redactor;
    use crate::test_transport::Listener as TcpListener;

    const SPLIT: &[u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nsec\r\n6\r\nret hi\r\n5\r\ndden!\r\n0\r\n\r\n";
    const WAIT: Duration = Duration::from_secs(3);

    fn request(addr: std::net::SocketAddr, limit: u64) -> HttpStreamOpenRequest {
        HttpStreamOpenRequest {
            method: "GET".into(),
            url: format!("http://{addr}/events"),
            headers: vec![],
            body_b64: None,
            timeout_ms: Some(10_000),
            max_response_bytes: Some(limit),
        }
    }

    fn host(addr: std::net::SocketAddr) -> HostHttpBroker {
        let policy = NetworkTlsPolicy::host_rustls()
            .with_native_roots(false)
            .with_allow_loopback(true)
            .with_allow_http_plaintext(true)
            .allow_host(addr.to_string())
            .unwrap();
        let base = Arc::new(Redactor::from_secrets(["secret"]));
        let extra = make_extra();
        *extra.write().unwrap() = Some(Arc::new(Redactor::from_secrets(["hidden"])));
        HostHttpBroker::new(policy, base, extra).unwrap()
    }

    type TestBroker = Arc<Mutex<HostHttpBroker>>;
    type OpenResult = Result<HttpStreamOpenResponse, IpcError>;

    fn try_fixture(wire: &'static [u8], limit: u64) -> (TestBroker, OpenResult) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            read_raw_http_head(&mut socket);
            socket.write_all(wire).unwrap();
            let _ = socket.shutdown(std::net::Shutdown::Write);
        });
        let mut broker = host(addr);
        let opened = broker.open_stream(&request(addr, limit));
        server.join().unwrap();
        (Arc::new(Mutex::new(broker)), opened)
    }

    fn fixture(wire: &'static [u8], limit: u64) -> (TestBroker, HttpStreamOpenResponse) {
        let (broker, opened) = try_fixture(wire, limit);
        (broker, opened.unwrap())
    }

    async fn next(producer: &mut HttpBodyStreamProducer, cap: usize) -> (StreamResult, Bytes) {
        tokio::time::timeout(
            WAIT,
            std::future::poll_fn(|cx| producer.poll_bytes(cx, cap, false)),
        )
        .await
        .unwrap()
    }

    async fn terminal(rx: oneshot::Receiver<Completion>) -> Completion {
        tokio::time::timeout(WAIT, rx).await.unwrap().unwrap()
    }

    async fn drain(producer: &mut HttpBodyStreamProducer, cap: usize) -> Vec<u8> {
        let mut data = Vec::new();
        loop {
            let (state, bytes) = next(producer, cap).await;
            assert!(bytes.len() <= cap.min(MAX_STREAM_PUBLISH_CHUNK_BYTES));
            data.extend_from_slice(&bytes);
            if matches!(state, StreamResult::Dropped) {
                return data;
            }
            assert!(matches!(state, StreamResult::Completed));
            assert!(!bytes.is_empty());
        }
    }

    #[test]
    fn raw_empty_is_not_eof_and_both_redactors_finish() {
        let (broker, open) = fixture(SPLIT, 14);
        let mut broker = lock(&broker);
        let mut read = || broker.read_stream_raw(open.handle, 1, 5_000).unwrap();
        let first = read();
        assert!(first.data.is_empty() && !first.eof);
        let mut data = Vec::new();
        loop {
            let next = read();
            data.extend(next.data);
            if next.eof {
                break;
            }
        }
        assert_eq!(data, b"[REDACTED] [REDACTED]!");
        assert_eq!(read(), HttpRawReadChunk::end());
        assert_eq!(broker.audit_log()[0].response_bytes, 14);
        assert_eq!(broker.close_stream(open.handle), -1);
    }

    #[test]
    fn gzip_is_rejected_before_detach() {
        let (broker, result) = try_fixture(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\ndata",
            16,
        );
        assert_eq!(result.unwrap_err().code, IpcErrorCode::PolicyDenied);
        let guard = lock(&broker);
        assert_eq!(guard.active_count(), 0);
        assert!(guard.audit_log().last().unwrap().deny_reason.is_some());
    }

    #[test]
    fn redaction_is_invariant_under_fragmentation() {
        let redactor = Arc::new(Redactor::from_secrets([
            "secret",
            "secret-long",
            "long-tail",
            "hidden",
        ]));
        for input in [
            b"before secret-long-tail after".as_slice(),
            b"secrethiddensecret".as_slice(),
            b"secret-longsecret".as_slice(),
            b"incomplete secre".as_slice(),
            b"before hidden".as_slice(),
            b"secret-long-".as_slice(),
        ] {
            let expected = redactor.redact_bytes(input);
            for width in 1..=input.len() {
                let mut stream = redactor.stream();
                let mut actual = Vec::new();
                for fragment in input.chunks(width) {
                    stream.write_chunk(fragment, &mut actual);
                }
                stream.finish(&mut actual);
                assert_eq!(actual.as_slice(), &expected[..], "width {width}");
            }
            for split in 0..=input.len() {
                let mut stream = redactor.stream();
                let mut actual = Vec::new();
                stream.write_chunk(&input[..split], &mut actual);
                stream.write_chunk(&input[split..], &mut actual);
                stream.finish(&mut actual);
                assert_eq!(actual.as_slice(), &expected[..], "split {split}");
            }
        }
    }

    #[tokio::test]
    async fn body_preserves_remainder_and_waits_for_demand() {
        let (broker, open) = fixture(SPLIT, 14);
        let HttpBody {
            mut producer,
            mut completion,
        } = HostHttpBroker::detach_stream(&broker, &open).unwrap();
        assert_eq!(lock(&broker).describe_permissions().active_streams, 1);
        assert_eq!(lock(&broker).audit_log()[0].response_bytes, 0);
        let (state, bytes) = next(&mut producer, 0).await;
        assert!(matches!(state, StreamResult::Completed) && bytes.is_empty());
        assert!(!producer.pending.is_empty());
        assert!(completion.try_recv().is_err());
        assert_eq!(drain(&mut producer, 2).await, b"[REDACTED] [REDACTED]!");
        assert_eq!(terminal(completion).await, Ok(()));
        assert_eq!(lock(&broker).describe_permissions().active_streams, 0);
    }

    #[tokio::test]
    async fn revoke_discards_pending_and_wakes_idle_trailers() {
        for buffered in [false, true] {
            let (broker, open) = fixture(SPLIT, 14);
            let HttpBody {
                mut producer,
                completion,
            } = HostHttpBroker::detach_stream(&broker, &open).unwrap();
            if buffered {
                let (result, bytes) = next(&mut producer, 1).await;
                assert!(matches!(result, StreamResult::Completed));
                assert_eq!(bytes.len(), 1);
                assert!(!producer.pending.is_empty());
            }
            let waiter = tokio::spawn(terminal(completion));
            tokio::task::yield_now().await;
            lock(&broker).clear_rules();
            let err = waiter.await.unwrap().unwrap_err();
            assert_eq!(err.code, HttpStreamTerminalCode::PolicyDenied);
            let (result, bytes) = next(&mut producer, usize::MAX).await;
            assert!(matches!(result, StreamResult::Dropped));
            assert!(bytes.is_empty());
            assert!(producer.pending.is_empty());
            let guard = lock(&broker);
            assert_eq!(guard.describe_permissions().active_streams, 0);
            assert_eq!(
                guard.audit_log()[0].deny_reason.as_deref(),
                Some("HTTP policy revoked"),
            );
        }
    }

    #[tokio::test]
    async fn revocation_between_open_and_detach_is_policy_denied() {
        let (broker, open) = fixture(SPLIT, 14);
        lock(&broker).clear_rules();
        let result = HostHttpBroker::detach_stream(&broker, &open);
        assert!(matches!(result, Err(e) if e.code == IpcErrorCode::PolicyDenied));
        assert_eq!(lock(&broker).active_count(), 0);
    }

    #[tokio::test]
    async fn turn_cancellation_is_selective() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut socket, _) = listener.accept().unwrap();
                read_raw_http_head(&mut socket);
                socket.write_all(SPLIT).unwrap();
                let _ = socket.shutdown(std::net::Shutdown::Write);
            }
        });
        let mut host = host(addr);
        let a = host.open_stream_for_turn(&request(addr, 14), 7).unwrap();
        let b = host.open_stream_for_turn(&request(addr, 14), 8).unwrap();
        let c = host.open_stream_for_turn(&request(addr, 14), 7).unwrap();
        server.join().unwrap();
        let broker = Arc::new(Mutex::new(host));
        let first = HostHttpBroker::detach_stream_for_turn(&broker, &a, Some(7)).unwrap();
        let mut second = HostHttpBroker::detach_stream_for_turn(&broker, &b, Some(8)).unwrap();
        lock(&broker).cancel_turn_streams(7);
        assert_eq!(
            terminal(first.completion).await.unwrap_err().message,
            "HTTP body cancelled",
        );
        assert!(!lock(&broker).streams.contains_key(&c.handle));
        assert_eq!(lock(&broker).active_count(), 1);
        assert_eq!(
            drain(&mut second.producer, 3).await,
            b"[REDACTED] [REDACTED]!",
        );
        assert_eq!(terminal(second.completion).await, Ok(()));
        assert_eq!(lock(&broker).active_count(), 0);
    }

    #[test]
    fn raw_reads_preserve_revocation_and_cancellation_until_close() {
        for revoke in [true, false] {
            let (broker, open) = fixture(SPLIT, 14);
            let mut host = lock(&broker);
            let handle = open.handle;
            host.streams.get_mut(&handle).unwrap().turn_id = Some(7);
            let first = host.read_stream_raw(handle, 64, 1000).unwrap();
            assert!(!first.eof && first.data.is_empty());
            let second = host.read_stream_raw(handle, 64, 1000).unwrap();
            assert!(!second.eof && !second.data.is_empty());
            let expected = if revoke {
                host.clear_rules();
                IpcErrorCode::PolicyDenied
            } else {
                host.cancel_turn_streams(7);
                IpcErrorCode::Cancelled
            };
            for _ in 0..2 {
                let err = host.read_stream_raw(handle, 1, 1000).unwrap_err();
                assert_eq!(err.code, expected);
            }
            assert_eq!(host.close_stream(handle), -1);
            assert_eq!(
                host.read_stream_raw(handle, 1, 1000).unwrap(),
                super::super::HttpRawReadChunk::end()
            );
        }
    }

    #[test]
    fn raw_eof_is_idempotent() {
        let (broker, open) = fixture(SPLIT, 14);
        let mut host = lock(&broker);
        let mut bytes = Vec::new();
        loop {
            let chunk = host.read_stream_raw(open.handle, 64, 1000).unwrap();
            bytes.extend(chunk.data);
            if chunk.eof {
                break;
            }
        }
        assert_eq!(bytes, b"[REDACTED] [REDACTED]!");
        for _ in 0..2 {
            assert_eq!(
                host.read_stream_raw(open.handle, 64, 1000).unwrap(),
                super::super::HttpRawReadChunk::end()
            );
        }
    }

    #[tokio::test]
    async fn detach_turn_mismatch_preserves_stream_for_owner() {
        let (broker, open) = fixture(SPLIT, 14);
        let handle = open.handle;
        lock(&broker).streams.get_mut(&handle).unwrap().turn_id = Some(7);
        for turn in [Some(999), None] {
            let Err(err) = HostHttpBroker::detach_stream_for_turn(&broker, &open, turn) else {
                panic!("unauthorized detach succeeded");
            };
            assert_eq!(err.code, IpcErrorCode::PolicyDenied);
            assert!(lock(&broker).streams.contains_key(&open.handle));
        }
        let mut body = HostHttpBroker::detach_stream_for_turn(&broker, &open, Some(7)).unwrap();
        assert_eq!(
            drain(&mut body.producer, 3).await,
            b"[REDACTED] [REDACTED]!",
        );
        assert_eq!(terminal(body.completion).await, Ok(()));
        assert_eq!(lock(&broker).active_count(), 0);
    }

    #[tokio::test]
    async fn unknown_capacity_is_bounded_and_final_bytes_are_delivered() {
        let shared = Arc::new((Mutex::new(SharedBodyState::default()), Condvar::new()));
        let mut producer = HttpBodyStreamProducer {
            shared,
            pending: Bytes::from(vec![42; MAX_STREAM_PUBLISH_CHUNK_BYTES + 17]),
            eof: true,
        };
        let (first, bytes) = next(&mut producer, usize::MAX).await;
        assert!(matches!(first, StreamResult::Completed));
        assert_eq!(bytes.len(), MAX_STREAM_PUBLISH_CHUNK_BYTES);
        let (last, bytes) = next(&mut producer, usize::MAX).await;
        assert!(matches!(last, StreamResult::Dropped));
        assert_eq!(bytes.len(), 17);
        assert!(lock(&producer.shared.0).eof_delivered);
    }

    #[tokio::test]
    async fn dropping_trailers_preserves_body_and_reclaims_worker() {
        let (broker, open) = fixture(SPLIT, 14);
        let HttpBody {
            mut producer,
            completion,
        } = HostHttpBroker::detach_stream(&broker, &open).unwrap();
        drop(completion);
        assert_eq!(drain(&mut producer, 1).await, b"[REDACTED] [REDACTED]!");
        tokio::time::timeout(WAIT, async {
            while lock(&broker).active_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(lock(&broker).detached_streams.is_empty());
    }

    #[tokio::test]
    async fn explicit_reader_close_reclaims_worker_and_permit_while_store_lives()
    -> wasmtime::Result<()> {
        let mut config = wasmtime::Config::new();
        config
            .wasm_component_model_async(true)
            .concurrency_support(true);
        let engine = wasmtime::Engine::new(&config)?;
        let mut store = wasmtime::Store::new(&engine, ());

        for trailers_only in [false, true] {
            let (broker, open) = fixture(SPLIT, 14);
            let baseline = WORKERS.available_permits();
            let body = HostHttpBroker::detach_stream(&broker, &open).unwrap();
            let shared = Arc::clone(&body.producer.shared);
            let mut readers = body.into_readers(&mut store)?;
            assert_eq!(lock(&broker).active_count(), 1);
            let reclaimed = async {
                while lock(&broker).active_count() != 0 || WORKERS.available_permits() < baseline {
                    tokio::task::yield_now().await;
                }
            };
            if trailers_only {
                readers.trailers.close(&mut store)?;
                store
                    .run_concurrent(async |accessor| {
                        accessor.with(|mut cx| readers.body.pipe(&mut cx, Drain))?;
                        tokio::time::timeout(WAIT, reclaimed).await.unwrap();
                        Ok::<_, wasmtime::Error>(())
                    })
                    .await??;
            } else {
                readers.close(&mut store)?;
                tokio::time::timeout(WAIT, reclaimed).await.unwrap();
            }
            assert_eq!(lock(&shared.0).eof_delivered, trailers_only);
            assert_eq!(lock(&broker).active_count(), 0);
            assert!(lock(&broker).detached_streams.is_empty());
            // Other tests can return additional permits in parallel.
            assert!(WORKERS.available_permits() >= baseline);
        }
        drop(store);
        Ok(())
    }

    #[tokio::test]
    async fn redacted_byte_ceiling_is_checked() {
        let (broker, open) = fixture(SPLIT, 14);
        {
            let mut guard = lock(&broker);
            guard.streams.get_mut(&open.handle).unwrap().redacted_bytes =
                DEFAULT_READ_CHUNK_BYTES as u64 * 4;
        }
        let mut body = HostHttpBroker::detach_stream(&broker, &open).unwrap();
        assert!(drain(&mut body.producer, 2).await.is_empty());
        assert_eq!(
            terminal(body.completion).await.unwrap_err().code,
            HttpStreamTerminalCode::ResponseTooLarge,
        );
        assert_eq!(lock(&broker).active_count(), 0);
    }

    struct Drain;

    impl StreamConsumer<()> for Drain {
        type Item = u8;

        fn poll_consume(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            mut store: StoreContextMut<'_, ()>,
            mut source: Source<'_, u8>,
            _: bool,
        ) -> Poll<wasmtime::Result<StreamResult>> {
            let mut data =
                Vec::with_capacity(source.remaining(&mut store)?.min(DEFAULT_READ_CHUNK_BYTES));
            source.read(store, &mut data)?;
            Poll::Ready(Ok(StreamResult::Completed))
        }
    }

    struct Capture(Option<oneshot::Sender<Completion>>);

    impl FutureConsumer<()> for Capture {
        type Item = Completion;

        fn poll_consume(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            store: StoreContextMut<'_, ()>,
            mut source: Source<'_, Completion>,
            _: bool,
        ) -> Poll<wasmtime::Result<()>> {
            let mut status = None;
            source.read(store, &mut status)?;
            self.0.take().unwrap().send(status.unwrap()).unwrap();
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn http_failures_reach_wasmtime_future_without_trapping() -> wasmtime::Result<()> {
        let mut config = wasmtime::Config::new();
        config
            .wasm_component_model_async(true)
            .concurrency_support(true);
        let engine = wasmtime::Engine::new(&config)?;
        let truncated: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc";
        for (wire, limit, code) in [
            (SPLIT, 5, HttpStreamTerminalCode::ResponseTooLarge),
            (truncated, 10, HttpStreamTerminalCode::IoError),
        ] {
            let (broker, open) = fixture(wire, limit);
            let mut store = wasmtime::Store::new(&engine, ());
            let readers =
                HostHttpBroker::detach_stream(&broker, &open)?.into_readers(&mut store)?;
            let (tx, rx) = oneshot::channel();
            readers.trailers.pipe(&mut store, Capture(Some(tx)))?;
            readers.body.pipe(&mut store, Drain)?;
            let status =
                tokio::time::timeout(WAIT, store.run_concurrent(async |_| rx.await)).await???;
            assert_eq!(status.unwrap_err().code, code);
            assert!(lock(&broker).audit_log()[0].deny_reason.is_some());
            assert_eq!(lock(&broker).active_count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn cancel_or_drop_wakes_blocked_read_and_releases_slot() {
        for action in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                read_raw_http_head(&mut socket);
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsec")
                    .unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            });
            let mut host = host(addr);
            let open = host.open_stream(&request(addr, 16)).unwrap();
            let broker = Arc::new(Mutex::new(host));
            let HttpBody {
                mut producer,
                completion,
            } = HostHttpBroker::detach_stream(&broker, &open).unwrap();

            let mut cx = Context::from_waker(Waker::noop());
            assert!(producer.poll_bytes(&mut cx, 1, false).is_pending());

            tokio::time::timeout(WAIT, async {
                loop {
                    if broker
                        .try_lock()
                        .is_ok_and(|b| b.audit_log()[0].response_bytes == 3)
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            match action {
                0 => drop(producer),
                1 => {
                    assert!(matches!(
                        producer.poll_bytes(&mut cx, 1, true),
                        Poll::Ready((StreamResult::Cancelled, _))
                    ));
                    drop(producer);
                }
                _ => {
                    lock(&broker).clear_rules();
                    let (state, bytes) = next(&mut producer, 1).await;
                    assert!(matches!(state, StreamResult::Dropped));
                    assert!(bytes.is_empty());
                    drop(producer);
                }
            }

            let err = terminal(completion).await.unwrap_err();
            if action == 2 {
                assert_eq!(err.code, HttpStreamTerminalCode::PolicyDenied);
            } else {
                assert_eq!(err.message, "HTTP body cancelled");
            }
            assert_eq!(lock(&broker).describe_permissions().active_streams, 0);
            server.join().unwrap();
        }
    }
}
