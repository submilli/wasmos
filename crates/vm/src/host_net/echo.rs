//! An ICMP echo socket of the host: [`TokioEchoSocket`].
//!
//! Linux and macOS give a process without privileges a datagram socket for echo (`SOCK_DGRAM`
//! with `IPPROTO_ICMP` or `IPPROTO_ICMPV6`). They differ in what it does:
//!
//! - **Linux** writes the socket's own identifier into each request, delivers only the replies
//!   to it, and delivers the ICMP message alone. A host whose `net.ipv4.ping_group_range`
//!   leaves out the process's group refuses the socket, `EACCES`, which the guest sees.
//! - **macOS** sends the request as it is given and delivers every echo reply that arrives,
//!   an IPv4 one behind its IP header. The identifier this socket writes tells its replies from
//!   those to other sockets, which are dropped.
//!
//! Other hosts have none here (`TokioHostNet::open_echo` is `EOPNOTSUPP`): Windows's is
//! `IcmpSendEcho`, a call this crate cannot make without `unsafe`.

#![forbid(unsafe_code)]

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};

use tokio::io::Interest;
use tokio::net::UdpSocket;
use wasmos_abi::Errno;
use wasmos_kernel::net::{
    ECHO_HEADER, Echo, EchoKind, EchoReply, HostEchoSocket, HostFuture, HostInterest, HostReady, MAX_ECHO_MESSAGE,
    strip_ipv4_header,
};

use super::errno::io_errno;
use super::tcp::host_ready;

/// Most datagrams one call drops as another socket's before it returns.
const MAX_DROPS_PER_CALL: usize = 64;
/// The longest datagram: an echo message behind the longest IPv4 header.
const MAX_DATAGRAM: usize = MAX_ECHO_MESSAGE.saturating_add(60);

/// The identifier the next socket's requests carry, where the host does not choose it.
static NEXT_IDENT: AtomicU16 = AtomicU16::new(0);

pub(super) struct TokioEchoSocket {
    sock: UdpSocket,
    /// A second handle of the socket, for `send_to`, `peek_from`, `recv_from` and
    /// `take_error`.
    ctrl: std::net::UdpSocket,
    v6: bool,
    ident: u16,
}

impl TokioEchoSocket {
    /// Opens an echo socket for IPv6 (`v6`) or IPv4, in the Tokio runtime the caller is in.
    pub(super) fn open(v6: bool) -> Result<Self, Errno> {
        use rustix::net::{AddressFamily, SocketType, ipproto, socket};
        let (family, proto) = if v6 { (AddressFamily::INET6, ipproto::ICMPV6) } else { (AddressFamily::INET, ipproto::ICMP) };
        let fd = socket(family, SocketType::DGRAM, Some(proto)).map_err(|e| io_errno(&io::Error::from(e)))?;
        // A datagram socket of the host as any other: what `std` and Tokio do with one, read,
        // write and wait, they do with this.
        let socket = std::net::UdpSocket::from(fd);
        socket.set_nonblocking(true).map_err(|e| io_errno(&e))?;
        let ctrl = socket.try_clone().map_err(|e| io_errno(&e))?;
        let sock = UdpSocket::from_std(socket).map_err(|e| io_errno(&e))?;
        // Unlike a `ping` of the host, which takes its process ID, so that the two are told apart.
        let pid = u16::try_from(std::process::id() & 0xffff).unwrap_or(0);
        let ident = NEXT_IDENT.fetch_add(1, Ordering::Relaxed) ^ pid.rotate_left(8);
        Ok(Self { sock, ctrl, v6, ident })
    }

    /// Whether a reply with `ident` answers a request of this socket.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const fn answers_us(&self, _ident: u16) -> bool {
        // The host wrote an identifier of its own and delivers only what carries it.
        true
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const fn answers_us(&self, ident: u16) -> bool {
        ident == self.ident
    }

    /// Reads the head datagram, taking it unless `peek`.
    fn recv(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        let mut recv = || if peek { self.ctrl.peek_from(buf) } else { self.ctrl.recv_from(buf) };
        // As for UDP (`udp.rs`): inside `try_io` so an empty socket clears Tokio's readiness,
        // and directly when Tokio would not have looked.
        let mut ran = false;
        let res: io::Result<(usize, SocketAddr)> = self.sock.try_io(Interest::READABLE, || {
            ran = true;
            recv()
        });
        let res = if ran { res } else { recv() };
        res.map_err(|e| io_errno(&e))
    }
}

impl HostEchoSocket for TokioEchoSocket {
    fn try_send_echo(&self, to: IpAddr, seq: u16, payload: &[u8]) -> Result<usize, Errno> {
        if to.is_ipv6() != self.v6 {
            return Err(Errno::Eafnosupport);
        }
        if payload.len() > MAX_ECHO_MESSAGE.saturating_sub(ECHO_HEADER) {
            return Err(Errno::Emsgsize);
        }
        let msg = Echo { kind: EchoKind::request(self.v6), ident: self.ident, seq, payload }.encode();
        let send = || self.ctrl.send_to(&msg, SocketAddr::new(to, 0));
        // As `recv`: a socket Tokio has not seen writable yet is tried all the same, so the
        // first request of a socket is not refused for nothing.
        let mut ran = false;
        let res = self.sock.try_io(Interest::WRITABLE, || {
            ran = true;
            send()
        });
        let res = if ran { res } else { send() };
        res.map(|_| payload.len()).map_err(|e| io_errno(&e))
    }

    fn try_recv_echo(&self, buf: &mut [u8], peek: bool) -> Result<EchoReply, Errno> {
        let mut datagram = vec![0_u8; MAX_DATAGRAM];
        for _ in 0..MAX_DROPS_PER_CALL {
            let (n, from) = self.recv(&mut datagram, peek)?;
            let data = datagram.get(..n).unwrap_or(&[]);
            let msg = if self.v6 { data } else { strip_ipv4_header(data) };
            match Echo::parse(msg, EchoKind::reply(self.v6)) {
                Some(echo) if self.answers_us(echo.ident) => {
                    let len = buf.len().min(echo.payload.len());
                    if let (Some(dst), Some(src)) = (buf.get_mut(..len), echo.payload.get(..len)) {
                        dst.copy_from_slice(src);
                    }
                    return Ok(EchoReply { from: from.ip().to_canonical(), seq: echo.seq, len });
                }
                // Another socket's, or no echo reply: dropped. A peek left it at the head.
                _ if peek => {
                    let _ = self.ctrl.recv_from(&mut [0_u8; 1]);
                }
                _ => {}
            }
        }
        // More may be waiting: the socket is still readable, and its reader is woken again.
        Err(Errno::Eagain)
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
