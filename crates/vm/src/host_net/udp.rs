//! A UDP socket of the host: [`TokioUdpSocket`]. Once the kernel asks for its ICMP errors
//! (`watch_errors`) they come as `icmp_err.rs` says, and no longer as the socket's pending
//! error.

#![forbid(unsafe_code)]

use std::io;
use std::net::SocketAddr;
use std::sync::OnceLock;

use tokio::io::Interest;
use tokio::net::UdpSocket;
use wasmos_abi::Errno;
use wasmos_kernel::net::{HostFuture, HostInterest, HostReady, HostUdpSocket, IcmpError, PROTO_UDP};

use super::errno::io_errno;
use super::icmp_err::{ErrorWatch, hides};

/// Gives the host socket `ctrl` of the family of `v6` the time to live `ttl`.
pub(super) fn set_ttl(ctrl: &std::net::UdpSocket, v6: bool, ttl: u8) -> Result<(), Errno> {
    if v6 {
        set_v6_hops(ctrl, ttl)
    } else {
        ctrl.set_ttl(u32::from(ttl)).map_err(|e| io_errno(&e))
    }
}

#[cfg(unix)]
fn set_v6_hops(ctrl: &std::net::UdpSocket, ttl: u8) -> Result<(), Errno> {
    rustix::net::sockopt::set_ipv6_unicast_hops(ctrl, Some(ttl))
        .map_err(|e| io_errno(&io::Error::from(e)))
}

#[cfg(not(unix))]
fn set_v6_hops(_ctrl: &std::net::UdpSocket, _ttl: u8) -> Result<(), Errno> {
    Err(Errno::Eopnotsupp)
}

pub(super) struct TokioUdpSocket {
    sock: UdpSocket,
    /// A second handle of the socket, for `peek_from` and `take_error`.
    ctrl: std::net::UdpSocket,
    local: Option<SocketAddr>,
    errors: OnceLock<ErrorWatch>,
}

impl TokioUdpSocket {
    /// Takes over `socket`, in the Tokio runtime the caller is in.
    pub(super) fn new(socket: std::net::UdpSocket) -> Result<Self, Errno> {
        socket.set_nonblocking(true).map_err(|e| io_errno(&e))?;
        let local = socket.local_addr().ok();
        let ctrl = socket.try_clone().map_err(|e| io_errno(&e))?;
        let sock = UdpSocket::from_std(socket).map_err(|e| io_errno(&e))?;
        Ok(Self { sock, ctrl, local, errors: OnceLock::new() })
    }

    fn v6(&self) -> bool {
        self.local.is_some_and(|a| a.is_ipv6())
    }

    /// Runs `op` again once, after clearing the pending error an ICMP error left, if that is
    /// what failed it and the socket keeps its errors for `try_recv_error`.
    fn unhidden<T>(&self, mut op: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
        match op() {
            Err(e) if hides(e) && self.errors.get().is_some() => {
                let _ = self.ctrl.take_error();
                op()
            }
            other => other,
        }
    }
}

impl HostUdpSocket for TokioUdpSocket {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn try_recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        self.unhidden(|| {
            let mut recv = || if peek { self.ctrl.peek_from(buf) } else { self.ctrl.recv_from(buf) };
            // As for TCP (`tcp.rs`): inside `try_io` so an empty socket clears Tokio's
            // readiness, and directly when Tokio would not have looked.
            let mut ran = false;
            let res: io::Result<(usize, SocketAddr)> = self.sock.try_io(Interest::READABLE, || {
                ran = true;
                recv()
            });
            let res = if ran { res } else { recv() };
            res.map_err(|e| io_errno(&e))
        })
    }

    fn try_send_to(&self, data: &[u8], to: SocketAddr) -> Result<usize, Errno> {
        self.unhidden(|| self.sock.try_send_to(data, to).map_err(|e| io_errno(&e)))
    }

    fn take_error(&self) -> Option<Errno> {
        let err = self.ctrl.take_error().ok().flatten().map(|e| io_errno(&e));
        err.filter(|e| self.errors.get().is_none() || !hides(*e))
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), Errno> {
        set_ttl(&self.ctrl, self.v6(), ttl)
    }

    fn watch_errors(&self) -> Result<(), Errno> {
        if self.errors.get().is_some() {
            return Ok(());
        }
        let port = self.local.map(|a| a.port()).ok_or(Errno::Einval)?;
        let watch = ErrorWatch::open(&self.ctrl, self.v6(), PROTO_UDP, port)?;
        let _ = self.errors.set(watch);
        Ok(())
    }

    fn try_recv_error(&self) -> Result<IcmpError, Errno> {
        self.errors.get().ok_or(Errno::Eagain)?.take(&self.sock)
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(super::icmp_err::ready(&self.sock, interest, self.errors.get()))
    }
}
