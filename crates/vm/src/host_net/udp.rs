//! A UDP socket of the host: [`TokioUdpSocket`].

#![forbid(unsafe_code)]

use std::io;
use std::net::SocketAddr;

use tokio::io::Interest;
use tokio::net::UdpSocket;
use wasmos_abi::Errno;
use wasmos_kernel::net::{HostFuture, HostInterest, HostReady, HostUdpSocket};

use super::errno::io_errno;
use super::tcp::host_ready;

pub(super) struct TokioUdpSocket {
    sock: UdpSocket,
    /// A second handle of the socket, for `peek_from` and `take_error`.
    ctrl: std::net::UdpSocket,
    local: Option<SocketAddr>,
}

impl TokioUdpSocket {
    /// Takes over `socket`, in the Tokio runtime the caller is in.
    pub(super) fn new(socket: std::net::UdpSocket) -> Result<Self, Errno> {
        socket.set_nonblocking(true).map_err(|e| io_errno(&e))?;
        let local = socket.local_addr().ok();
        let ctrl = socket.try_clone().map_err(|e| io_errno(&e))?;
        let sock = UdpSocket::from_std(socket).map_err(|e| io_errno(&e))?;
        Ok(Self { sock, ctrl, local })
    }
}

impl HostUdpSocket for TokioUdpSocket {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn try_recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        let mut recv = || if peek { self.ctrl.peek_from(buf) } else { self.ctrl.recv_from(buf) };
        // As for TCP (`tcp.rs`): inside `try_io` so an empty socket clears Tokio's readiness,
        // and directly when Tokio would not have looked.
        let mut ran = false;
        let res: io::Result<(usize, SocketAddr)> = self.sock.try_io(Interest::READABLE, || {
            ran = true;
            recv()
        });
        let res = if ran { res } else { recv() };
        res.map_err(|e| io_errno(&e))
    }

    fn try_send_to(&self, data: &[u8], to: SocketAddr) -> Result<usize, Errno> {
        self.sock.try_send_to(data, to).map_err(|e| io_errno(&e))
    }

    fn take_error(&self) -> Option<Errno> {
        self.ctrl.take_error().ok().flatten().map(|e| io_errno(&e))
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        let interest = match (interest.read, interest.write) {
            (true, true) => Interest::READABLE | Interest::WRITABLE | Interest::ERROR,
            (false, true) => Interest::WRITABLE | Interest::ERROR,
            _ => Interest::READABLE | Interest::ERROR,
        };
        Box::pin(async move { self.sock.ready(interest).await.map(host_ready).map_err(|e| io_errno(&e)) })
    }
}
