//! Readiness-only host TCP socket (`fdnotifier` + direct non-blocking OS buffer I/O)
//! and pluggable [`HostNetProvider`] trait (`TokioHostNet` default).

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::io::{Interest, Ready};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT, SHUT_RD, SHUT_RDWR,
    SHUT_WR,
};
use wasmos_abi::Errno;

use crate::event::WaitQueue;

use super::addr::io_err_to_errno;

/// Boxed future resolving an outbound host TCP connection.
pub type ConnectTcpFuture =
    Pin<Box<dyn Future<Output = Result<TcpStream, Errno>> + Send + 'static>>;

/// Pluggable host socket factory (SOLID Dependency Inversion Principle).
///
/// Production OS instances default to [`TokioHostNet`]. Embedders and tests can
/// inject custom implementations to enforce fine-grained egress/ingress policy,
/// remap target addresses, or deny host TCP/UDP creation entirely.
pub trait HostNetProvider: Send + Sync {
    /// Authorize and start a non-blocking outbound TCP connection.
    fn connect_tcp(&self, target: SocketAddr) -> Result<ConnectTcpFuture, Errno>;

    /// Bind a non-blocking host TCP listener (`--network host` or `-p`).
    fn bind_tcp_listener(&self, bind_addr: SocketAddr) -> Result<std::net::TcpListener, Errno>;

    /// Bind a non-blocking host UDP socket (`--network host`, `-p .../udp`, or outbound UDP).
    fn bind_udp(&self, bind_addr: SocketAddr) -> Result<std::net::UdpSocket, Errno>;
}

/// Default host network provider backed by `std::net` and `tokio::net`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokioHostNet;

impl HostNetProvider for TokioHostNet {
    fn connect_tcp(&self, target: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Ok(Box::pin(async move {
            TcpStream::connect(target)
                .await
                .map_err(|e| io_err_to_errno(&e))
        }))
    }

    fn bind_tcp_listener(&self, bind_addr: SocketAddr) -> Result<std::net::TcpListener, Errno> {
        let listener =
            std::net::TcpListener::bind(bind_addr).map_err(|e| io_err_to_errno(&e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| io_err_to_errno(&e))?;
        Ok(listener)
    }

    fn bind_udp(&self, bind_addr: SocketAddr) -> Result<std::net::UdpSocket, Errno> {
        let sock = std::net::UdpSocket::bind(bind_addr).map_err(|e| io_err_to_errno(&e))?;
        sock.set_nonblocking(true)
            .map_err(|e| io_err_to_errno(&e))?;
        Ok(sock)
    }
}

struct HostTcpInner {
    stream: Arc<TcpStream>,
    /// Cloned non-blocking `std::net::TcpStream` handle for safe `peek()`, `shutdown()`,
    /// `take_error()`, and `set_nodelay()` with zero `unsafe` code.
    ctrl: std::net::TcpStream,
    local: SocketAddr,
    peer: SocketAddr,
    arm_read: Arc<Notify>,
    arm_write: Arc<Notify>,
    stop: Arc<Notify>,
    cached_ready: Arc<Mutex<u32>>,
}

enum HostConnectPhase {
    Connecting,
    Connected(HostTcpInner),
    Failed(Errno),
}

#[derive(Clone)]
pub(super) struct HostTcpSocket {
    phase: Arc<Mutex<HostConnectPhase>>,
    so_error: Arc<Mutex<Option<Errno>>>,
    wq: WaitQueue,
}

impl HostTcpSocket {
    pub(super) fn spawn_connect(
        provider: &dyn HostNetProvider,
        target: SocketAddr,
        wq: WaitQueue,
        wake_tx: mpsc::UnboundedSender<()>,
    ) -> Result<Self, Errno> {
        let connect_fut = provider.connect_tcp(target)?;
        let phase = Arc::new(Mutex::new(HostConnectPhase::Connecting));
        let so_error = Arc::new(Mutex::new(None));
        let phase_task = Arc::clone(&phase);
        let err_task = Arc::clone(&so_error);
        let wq_task = wq.clone();

        tokio::spawn(async move {
            let outcome = connect_fut.await.and_then(|tokio_stream| {
                let local = tokio_stream.local_addr().unwrap_or_else(|_| {
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                });
                let peer = tokio_stream.peer_addr().unwrap_or(target);
                build_host_tcp_inner(tokio_stream, local, peer, wq_task.clone(), wake_tx.clone())
                    .map_err(|_| Errno::Eio)
            });
            match outcome {
                Ok(inner) => {
                    if let Ok(mut p) = phase_task.lock() {
                        *p = HostConnectPhase::Connected(inner);
                    }
                    wq_task.notify(POLLOUT | EPOLLWRNORM | POLLIN | EPOLLRDNORM);
                }
                Err(errno) => {
                    if let Ok(mut p) = phase_task.lock() {
                        *p = HostConnectPhase::Failed(errno);
                    }
                    if let Ok(mut e) = err_task.lock() {
                        *e = Some(errno);
                    }
                    wq_task.notify(POLLIN | POLLOUT | POLLERR | POLLHUP);
                }
            }
            let _ = wake_tx.send(());
        });

        Ok(Self {
            phase,
            so_error,
            wq,
        })
    }

    pub(super) fn from_accepted(
        tokio_stream: TcpStream,
        local: SocketAddr,
        peer: SocketAddr,
        wq: WaitQueue,
        wake_tx: mpsc::UnboundedSender<()>,
    ) -> Result<Self, Errno> {
        let inner = build_host_tcp_inner(tokio_stream, local, peer, wq.clone(), wake_tx)?;
        Ok(Self {
            phase: Arc::new(Mutex::new(HostConnectPhase::Connected(inner))),
            so_error: Arc::new(Mutex::new(None)),
            wq,
        })
    }

    pub(super) fn poll_connect(&self) -> Result<bool, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connecting => Ok(false),
            HostConnectPhase::Connected(_) => Ok(true),
            HostConnectPhase::Failed(errno) => {
                let code = *errno;
                drop(p);
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(code)
            }
        }
    }

    pub(super) fn local_addr(&self) -> Option<SocketAddr> {
        let p = self.phase.lock().ok()?;
        match &*p {
            HostConnectPhase::Connected(inner) => Some(inner.local),
            _ => None,
        }
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddr, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connected(inner) => Ok(inner.peer),
            _ => Err(Errno::Enotconn),
        }
    }

    pub(super) fn arm(&self) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                inner.arm_read.notify_one();
                inner.arm_write.notify_one();
            }
        }
    }

    pub(super) fn poll_events(&self) -> u32 {
        let Ok(p) = self.phase.lock() else {
            return POLLERR;
        };
        match &*p {
            HostConnectPhase::Connecting => 0,
            HostConnectPhase::Failed(_) => POLLIN | POLLOUT | POLLERR | POLLHUP,
            HostConnectPhase::Connected(inner) => {
                let mut probe = [0_u8; 1];
                let mut ev = inner.cached_ready.lock().map_or(POLLOUT, |c| *c);
                match inner.ctrl.peek(&mut probe) {
                    Ok(0) => ev |= POLLIN | EPOLLRDHUP,
                    Ok(_) => ev |= POLLIN | EPOLLRDNORM,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        ev &= !(POLLIN | EPOLLRDNORM);
                        inner.arm_read.notify_one();
                    }
                    Err(_) => ev |= POLLIN | POLLERR | POLLHUP,
                }
                if self.so_error.lock().is_ok_and(|e| e.is_some()) {
                    ev |= POLLERR;
                }
                ev
            }
        }
    }

    pub(super) fn readable_len(&self) -> usize {
        let Ok(p) = self.phase.lock() else {
            return 0;
        };
        if let HostConnectPhase::Connected(inner) = &*p {
            let mut buf = [0_u8; 8192];
            if let Ok(n) = inner.ctrl.peek(&mut buf) {
                return n;
            }
        }
        0
    }

    pub(super) fn take_so_error(&self) -> i32 {
        if let Ok(mut e) = self.so_error.lock() {
            if let Some(errno) = e.take() {
                return errno as i32;
            }
        }
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                if let Ok(Some(os_err)) = inner.ctrl.take_error() {
                    return io_err_to_errno(&os_err) as i32;
                }
            }
        }
        0
    }

    /// Direct non-blocking read from the OS kernel socket buffer — zero intermediate copy.
    pub(super) fn try_read(&self, max_len: usize, peek: bool) -> Result<Option<Vec<u8>>, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connecting => Err(Errno::Eagain),
            HostConnectPhase::Failed(errno) => {
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(*errno)
            }
            HostConnectPhase::Connected(inner) => {
                let mut buf = vec![0_u8; max_len.min(65_536)];
                let io_res = if peek {
                    inner.ctrl.peek(&mut buf)
                } else {
                    inner.stream.try_read(&mut buf)
                };
                match io_res {
                    Ok(n) => {
                        buf.truncate(n);
                        if n == 0 {
                            if let Ok(mut c) = inner.cached_ready.lock() {
                                *c |= POLLIN | EPOLLRDHUP;
                            }
                        }
                        Ok(Some(buf))
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c &= !(POLLIN | EPOLLRDNORM);
                        }
                        inner.arm_read.notify_one();
                        Ok(None)
                    }
                    Err(e) => Err(io_err_to_errno(&e)),
                }
            }
        }
    }

    /// Direct non-blocking write to the OS kernel socket buffer — zero intermediate copy.
    pub(super) fn try_write(&self, data: &[u8]) -> Result<Option<usize>, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connecting => Ok(None),
            HostConnectPhase::Failed(errno) => {
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(*errno)
            }
            HostConnectPhase::Connected(inner) => match inner.stream.try_write(data) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(mut c) = inner.cached_ready.lock() {
                        *c &= !(POLLOUT | EPOLLWRNORM);
                    }
                    inner.arm_write.notify_one();
                    Ok(None)
                }
                Err(e) => Err(io_err_to_errno(&e)),
            },
        }
    }

    pub(super) fn shutdown(&self, how: i32) -> Result<(), Errno> {
        let mode = match how {
            SHUT_RD => Shutdown::Read,
            SHUT_WR => Shutdown::Write,
            SHUT_RDWR => Shutdown::Both,
            _ => return Err(Errno::Einval),
        };
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        if let HostConnectPhase::Connected(inner) = &*p {
            inner.ctrl.shutdown(mode).map_err(|e| io_err_to_errno(&e))?;
            self.wq.notify(POLLIN | EPOLLRDHUP);
            return Ok(());
        }
        Err(Errno::Enotconn)
    }

    pub(super) fn set_nodelay(&self, nodelay: bool) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                let _ = inner.ctrl.set_nodelay(nodelay);
            }
        }
    }

    pub(super) fn close(&self) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                inner.stop.notify_waiters();
            }
        }
    }
}

fn spawn_fd_notifier(
    stream: Arc<TcpStream>,
    interest: Interest,
    (arm, stop): (Arc<Notify>, Arc<Notify>),
    cached: Arc<Mutex<u32>>,
    wq: WaitQueue,
    wake_tx: mpsc::UnboundedSender<()>,
    map_ready: fn(Ready) -> u32,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop.notified() => break,
                () = arm.notified() => {}
            }
            tokio::select! {
                () = stop.notified() => break,
                res = stream.ready(interest) => {
                    let Ok(r) = res else { break };
                    let bits = map_ready(r);
                    if let Ok(mut c) = cached.lock() {
                        *c |= bits;
                    }
                    wq.notify(bits);
                    let _ = wake_tx.send(());
                }
            }
        }
    });
}

fn build_host_tcp_inner(
    tokio_stream: TcpStream,
    local: SocketAddr,
    peer: SocketAddr,
    wq: WaitQueue,
    wake_tx: mpsc::UnboundedSender<()>,
) -> Result<HostTcpInner, Errno> {
    let std_stream = tokio_stream.into_std().map_err(|e| io_err_to_errno(&e))?;
    let _ = std_stream.set_nodelay(true);
    let ctrl = std_stream.try_clone().map_err(|e| io_err_to_errno(&e))?;
    let stream = Arc::new(TcpStream::from_std(std_stream).map_err(|e| io_err_to_errno(&e))?);

    let arm_read = Arc::new(Notify::new());
    let arm_write = Arc::new(Notify::new());
    let stop = Arc::new(Notify::new());
    let cached_ready = Arc::new(Mutex::new(POLLOUT | EPOLLWRNORM));

    arm_read.notify_one();
    spawn_fd_notifier(
        Arc::clone(&stream),
        Interest::READABLE,
        (Arc::clone(&arm_read), Arc::clone(&stop)),
        Arc::clone(&cached_ready),
        wq.clone(),
        wake_tx.clone(),
        |r| {
            let mut bits = POLLIN | EPOLLRDNORM;
            if r.is_read_closed() {
                bits |= EPOLLRDHUP;
            }
            bits
        },
    );
    spawn_fd_notifier(
        Arc::clone(&stream),
        Interest::WRITABLE,
        (Arc::clone(&arm_write), Arc::clone(&stop)),
        Arc::clone(&cached_ready),
        wq,
        wake_tx,
        |r| {
            let mut bits = POLLOUT | EPOLLWRNORM;
            if r.is_write_closed() {
                bits |= POLLERR | POLLHUP;
            }
            bits
        },
    );

    Ok(HostTcpInner {
        stream,
        ctrl,
        local,
        peer,
        arm_read,
        arm_write,
        stop,
        cached_ready,
    })
}

pub(super) fn spawn_host_tcp_listener<F>(
    provider: &dyn HostNetProvider,
    bind_addr: SocketAddr,
    listener_wq: WaitQueue,
    wake_tx: mpsc::UnboundedSender<()>,
    on_accept: F,
) -> Result<mpsc::UnboundedSender<()>, Errno>
where
    F: Fn(TcpStream, SocketAddr, SocketAddr) + Send + 'static,
{
    let std_listener = provider.bind_tcp_listener(bind_addr)?;
    let listener = TcpListener::from_std(std_listener).map_err(|e| io_err_to_errno(&e))?;
    let (stop_tx, mut stop_rx) = mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.recv() => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break };
                    let local = stream.local_addr().unwrap_or(bind_addr);
                    on_accept(stream, local, peer);
                    listener_wq.notify(POLLIN | EPOLLRDNORM);
                    let _ = wake_tx.send(());
                }
            }
        }
    });
    Ok(stop_tx)
}
