//! Pluggable host network capability provider ([`HostNetProvider`], [`TokioHostNet`]),
//! owned host TCP listener spawning, and Tokio `try_io` / readiness notifier helpers
//! (`docs/arch-plan.md` M2-05).

#![forbid(unsafe_code)]

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::io::{Interest, Ready};
use tokio::net::{TcpListener, TcpStream};
use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT,
};

use crate::event::WaitQueue;

use super::addr::io_err_to_errno;
use super::tasks::{ARM_READ, ARM_WRITE, NotifierArm, SocketTaskHandle, SocketTaskRegistry};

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

/// Probes `ctrl.peek(buf)` through Tokio's `try_io(Interest::READABLE, ...)` so `WouldBlock`
/// clears Tokio's cached edge-triggered readiness, with a direct fallback when Tokio's cached
/// readiness is already clear so non-blocking polls never miss just-arrived data.
pub(super) fn try_io_peek(
    stream: &TcpStream,
    ctrl: &std::net::TcpStream,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut ran = false;
    let res = stream.try_io(Interest::READABLE, || {
        ran = true;
        ctrl.peek(buf)
    });
    if ran { res } else { ctrl.peek(buf) }
}

pub(super) fn try_io_read(
    stream: &TcpStream,
    ctrl: &std::net::TcpStream,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut ran = false;
    let res = stream.try_io(Interest::READABLE, || {
        ran = true;
        let mut r = ctrl;
        r.read(buf)
    });
    if ran {
        res
    } else {
        let mut r = ctrl;
        r.read(buf)
    }
}

pub(super) fn try_io_write(
    stream: &TcpStream,
    ctrl: &std::net::TcpStream,
    data: &[u8],
) -> io::Result<usize> {
    let mut ran = false;
    let res = stream.try_io(Interest::WRITABLE, || {
        ran = true;
        let mut w = ctrl;
        w.write(data)
    });
    if ran {
        res
    } else {
        let mut w = ctrl;
        w.write(data)
    }
}

fn map_tcp_ready(mask: u8, r: Ready) -> (u8, u32) {
    let mut disarm = 0_u8;
    let mut bits = 0_u32;
    if (mask & ARM_READ) != 0 && (r.is_readable() || r.is_read_closed()) {
        disarm |= ARM_READ;
        bits |= POLLIN | EPOLLRDNORM;
        if r.is_read_closed() {
            bits |= EPOLLRDHUP;
        }
    }
    if (mask & ARM_WRITE) != 0 && (r.is_writable() || r.is_write_closed()) {
        disarm |= ARM_WRITE;
        bits |= POLLOUT | EPOLLWRNORM;
        if r.is_write_closed() {
            bits |= POLLERR | POLLHUP;
        }
    }
    if r.is_error() {
        disarm |= mask;
        bits |= POLLERR | POLLHUP;
    }
    if disarm == 0 {
        disarm = mask;
    }
    (disarm, bits)
}

pub(super) fn spawn_tcp_notifier(
    stream: Arc<TcpStream>,
    arm: Arc<NotifierArm>,
    cached: Arc<Mutex<u32>>,
    wq: WaitQueue,
    tasks: &SocketTaskRegistry,
) -> Result<SocketTaskHandle, Errno> {
    tasks
        .spawn(async move {
            loop {
                let arm_fut = arm.notify_handle().notified();
                tokio::pin!(arm_fut);
                arm_fut.as_mut().enable();

                let mask = arm.load();
                let interest = match ((mask & ARM_READ) != 0, (mask & ARM_WRITE) != 0) {
                    (false, false) => {
                        arm_fut.await;
                        continue;
                    }
                    (true, false) => Interest::READABLE | Interest::ERROR,
                    (false, true) => Interest::WRITABLE | Interest::ERROR,
                    (true, true) => Interest::READABLE | Interest::WRITABLE | Interest::ERROR,
                };

                tokio::select! {
                    () = arm_fut => continue,
                    res = stream.ready(interest) => {
                        let Ok(r) = res else { break };
                        let (disarm, bits) = map_tcp_ready(mask, r);
                        arm.disarm(disarm);
                        if bits != 0 {
                            if let Ok(mut c) = cached.lock() {
                                *c |= bits;
                            }
                            wq.notify(bits);
                        }
                    }
                }
            }
        })
        .ok_or(Errno::Eio)
}

pub(super) fn spawn_host_tcp_listener<F>(
    provider: &dyn HostNetProvider,
    bind_addr: SocketAddr,
    listener_wq: WaitQueue,
    tasks: &SocketTaskRegistry,
    on_accept: F,
) -> Result<SocketTaskHandle, Errno>
where
    F: Fn(TcpStream, SocketAddr, SocketAddr) + Send + 'static,
{
    let std_listener = provider.bind_tcp_listener(bind_addr)?;
    let listener = TcpListener::from_std(std_listener).map_err(|e| io_err_to_errno(&e))?;
    tasks
        .spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let local = stream.local_addr().unwrap_or(bind_addr);
                on_accept(stream, local, peer);
                listener_wq.notify(POLLIN | EPOLLRDNORM);
            }
        })
        .ok_or(Errno::Eio)
}
