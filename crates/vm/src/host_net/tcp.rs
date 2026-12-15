//! TCP sockets of the host: [`TokioTcpStream`] and [`TokioTcpListener`].
//!
//! A stream is read and written in place, through a second handle of the same socket
//! (`ctrl`), inside Tokio's `try_io` so that a read or write that would block also clears
//! the readiness Tokio remembers. Without that a socket the guest has drained keeps looking
//! readable, and a poll on it never sleeps (`docs/arch-plan.md` M2-05).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream};
use wasmos_abi::Errno;
use wasmos_kernel::net::{AcceptedTcp, HostFuture, HostInterest, HostReady, HostTcpListener, HostTcpStream};

use super::errno::io_errno;

/// How long a listener waits before it accepts again after the host ran out of descriptors
/// or memory for a connection.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

pub(super) struct TokioTcpStream {
    stream: TcpStream,
    /// A second handle of the socket, for the calls Tokio's does not have without `unsafe`:
    /// `peek` without a task context, `shutdown`, `take_error`.
    ctrl: std::net::TcpStream,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
}

impl TokioTcpStream {
    pub(super) fn new(stream: TcpStream) -> Result<Self, Errno> {
        let (local, peer) = (stream.local_addr().ok(), stream.peer_addr().ok());
        let std_stream = stream.into_std().map_err(|e| io_errno(&e))?;
        let ctrl = std_stream.try_clone().map_err(|e| io_errno(&e))?;
        let stream = TcpStream::from_std(std_stream).map_err(|e| io_errno(&e))?;
        Ok(Self { stream, ctrl, local, peer })
    }

    /// Runs `op` on the socket as Tokio would: a `WouldBlock` clears the readiness Tokio
    /// remembers for `interest`. When Tokio believes the socket is not ready it does not
    /// run `op` at all, and data that arrived a moment ago would be missed, so `op` runs
    /// directly then.
    fn try_io<T>(&self, interest: Interest, mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        let mut ran = false;
        let res = self.stream.try_io(interest, || {
            ran = true;
            op()
        });
        if ran { res } else { op() }
    }
}

/// What Tokio waits for: the directions asked, and errors.
fn tokio_interest(interest: HostInterest) -> Interest {
    match (interest.read, interest.write) {
        (true, true) => Interest::READABLE | Interest::WRITABLE | Interest::ERROR,
        (false, true) => Interest::WRITABLE | Interest::ERROR,
        _ => Interest::READABLE | Interest::ERROR,
    }
}

pub(super) fn host_ready(r: tokio::io::Ready) -> HostReady {
    HostReady {
        readable: r.is_readable(),
        read_closed: r.is_read_closed(),
        writable: r.is_writable(),
        write_closed: r.is_write_closed(),
        error: r.is_error(),
    }
}

impl HostTcpStream for TokioTcpStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    fn try_read(&self, buf: &mut [u8], peek: bool) -> Result<usize, Errno> {
        let mut ctrl = &self.ctrl;
        self.try_io(Interest::READABLE, || if peek { ctrl.peek(buf) } else { ctrl.read(buf) })
            .map_err(|e| io_errno(&e))
    }

    fn try_write(&self, data: &[u8]) -> Result<usize, Errno> {
        let mut ctrl = &self.ctrl;
        self.try_io(Interest::WRITABLE, || ctrl.write(data)).map_err(|e| io_errno(&e))
    }

    fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno> {
        let how = match (read, write) {
            (true, true) => Shutdown::Both,
            (true, false) => Shutdown::Read,
            (false, true) => Shutdown::Write,
            (false, false) => return Ok(()),
        };
        self.ctrl.shutdown(how).map_err(|e| io_errno(&e))
    }

    fn set_nodelay(&self, nodelay: bool) {
        let _ = self.ctrl.set_nodelay(nodelay);
    }

    fn set_linger_zero(&self, abort: bool) {
        #[cfg(unix)]
        let _ = rustix::net::sockopt::set_socket_linger(&self.ctrl, abort.then_some(Duration::ZERO));
        #[cfg(not(unix))]
        if abort {
            let _ = self.stream.set_zero_linger();
        }
    }

    fn take_error(&self) -> Option<Errno> {
        self.ctrl.take_error().ok().flatten().map(|e| io_errno(&e))
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            self.stream.ready(tokio_interest(interest)).await.map(host_ready).map_err(|e| io_errno(&e))
        })
    }
}

pub(super) struct TokioTcpListener {
    listener: TcpListener,
    local: Option<SocketAddr>,
}

impl TokioTcpListener {
    pub(super) fn new(listener: TcpListener) -> Self {
        let local = listener.local_addr().ok();
        Self { listener, local }
    }
}

impl HostTcpListener for TokioTcpListener {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn accept(&self) -> HostFuture<'_, Result<AcceptedTcp, Errno>> {
        Box::pin(async move {
            loop {
                let errno = match self.listener.accept().await {
                    Ok((stream, peer)) => match TokioTcpStream::new(stream) {
                        Ok(stream) => {
                            let stream: Arc<dyn HostTcpStream> = Arc::new(stream);
                            return Ok((stream, peer));
                        }
                        Err(errno) => errno,
                    },
                    Err(e) => io_errno(&e),
                };
                match errno {
                    // The host has no room for another connection now. The listener is
                    // fine; taking it up again at once would spin.
                    Errno::Emfile | Errno::Enfile | Errno::Enobufs | Errno::Enomem => {
                        tokio::time::sleep(ACCEPT_RETRY).await;
                    }
                    // What went wrong with one connection before it was accepted, which
                    // `accept(2)` reports in its place.
                    Errno::Econnaborted
                    | Errno::Econnreset
                    | Errno::Eintr
                    | Errno::Enetdown
                    | Errno::Enetunreach
                    | Errno::Ehostdown
                    | Errno::Ehostunreach
                    | Errno::Etimedout => {}
                    fatal => return Err(fatal),
                }
            }
        })
    }
}
