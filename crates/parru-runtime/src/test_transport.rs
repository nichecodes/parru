//! Optional, process-local transport for HTTP fixtures on offline builders.
//! Only compiled for unit tests with `--features local-ipc-fixtures`.
//! Keep the normal DNS, grant checks, HTTP framing, rustls and Wasm paths. The
//! final connection can reach only a registered listener in this test process.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{LazyLock, Mutex, mpsc};
use std::time::Duration;

type Endpoints = HashMap<SocketAddr, mpsc::Sender<Stream>>;
static LISTENERS: LazyLock<Mutex<Endpoints>> = LazyLock::new(Mutex::default);
static NEXT_PORT: AtomicU16 = AtomicU16::new(32768);

pub(crate) struct Listener {
    addr: SocketAddr,
    incoming: mpsc::Receiver<Stream>,
    nonblocking: AtomicBool,
}

impl Listener {
    pub fn bind(addr: &str) -> io::Result<Self> {
        if addr != "127.0.0.1:0" {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let addr = SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            NEXT_PORT.fetch_add(1, Ordering::Relaxed),
        ));
        let (sender, incoming) = mpsc::channel();
        LISTENERS.lock().unwrap().insert(addr, sender);
        Ok(Self {
            addr,
            incoming,
            nonblocking: AtomicBool::new(false),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }

    pub fn set_nonblocking(&self, yes: bool) -> io::Result<()> {
        self.nonblocking.store(yes, Ordering::Release);
        Ok(())
    }

    pub fn accept(&self) -> io::Result<(Stream, SocketAddr)> {
        let stream = if self.nonblocking.load(Ordering::Acquire) {
            self.incoming
                .try_recv()
                .map_err(|_| io::ErrorKind::WouldBlock)?
        } else {
            self.incoming
                .recv_timeout(Duration::from_secs(30))
                .map_err(|_| io::ErrorKind::TimedOut)?
        };
        Ok((stream, self.addr))
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        LISTENERS.lock().unwrap().remove(&self.addr);
    }
}

/// One side of a duplex byte stream. All data stays in this process.
#[derive(Debug)]
pub(crate) struct Stream {
    incoming: mpsc::Receiver<Vec<u8>>,
    outgoing: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    timeout: Mutex<Duration>,
    pending: io::Cursor<Vec<u8>>,
}

impl Stream {
    fn new(incoming: mpsc::Receiver<Vec<u8>>, outgoing: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            incoming,
            outgoing: Mutex::new(Some(outgoing)),
            timeout: Mutex::new(Duration::from_secs(30)),
            pending: io::Cursor::default(),
        }
    }

    pub fn connect_timeout(addr: &SocketAddr, _timeout: Duration) -> io::Result<Self> {
        let sender = LISTENERS
            .lock()
            .unwrap()
            .get(addr)
            .cloned()
            .ok_or(io::ErrorKind::ConnectionRefused)?;
        let (request, server) = mpsc::channel();
        let (response, client) = mpsc::channel();
        sender
            .send(Self::new(server, response))
            .map_err(|_| io::ErrorKind::ConnectionRefused)?;
        Ok(Self::new(client, request))
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self.timeout.lock().unwrap() = timeout.unwrap_or(Duration::from_secs(30));
        Ok(())
    }

    pub fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
        Ok(()) // Unbounded in-process sends cannot block.
    }

    pub fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        assert_eq!(how, std::net::Shutdown::Write);
        self.outgoing.lock().unwrap().take();
        Ok(())
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.pending.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let timeout = *self.timeout.lock().unwrap();
            match self.incoming.recv_timeout(timeout) {
                Ok(bytes) => self.pending = io::Cursor::new(bytes),
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.outgoing
            .lock()
            .unwrap()
            .as_ref()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .send(buf.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
