//! The ICMP errors the datagrams of a host socket bring back, without privileges
//! (`docs/arch.md` §12.6). The two hosts differ:
//!
//! - **Linux** keeps a socket's own errors on its error queue once it asks (`IP_RECVERR`,
//!   `IPV6_RECVERR`), each with the address of who sent it, read with `MSG_ERRQUEUE`; an echo
//!   socket's as well. It also makes the latest the socket's pending error, which would fail
//!   its next send or read: the sockets here clear it ([`hides`]).
//! - **macOS** has no error queue, but its unprivileged ICMP socket delivers every ICMP message
//!   the host receives. A sniffer is one, and keeps the errors that quote a datagram the
//!   socket it serves sent: a UDP one from its port, an echo request with its identifier.
//!
//! [`ErrorWatch`] is either, and gives the kernel each error as `HostUdpSocket` and
//! `HostEchoSocket` say: for an echo socket, the sequence number and payload of the request.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use tokio::io::Interest;
use tokio::net::UdpSocket;
use wasmos_abi::Errno;
use wasmos_kernel::net::{Echo, EchoKind, HostInterest, HostReady, IcmpError, PROTO_UDP};

use super::errno::io_errno;
use super::tcp::host_ready;

/// Whether `errno` is what an ICMP error makes of a socket's pending error. A socket that keeps
/// its errors reports them nowhere else.
pub(super) const fn hides(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::Econnrefused
            | Errno::Ehostunreach
            | Errno::Enetunreach
            | Errno::Ehostdown
            | Errno::Enonet
            | Errno::Eproto
            | Errno::Enoprotoopt
    )
}

/// The ICMP errors of one host socket, which sends datagrams of the protocol `proto` (UDP, or
/// ICMP echo).
pub(super) struct ErrorWatch {
    proto: u8,
    inner: Inner,
}

impl ErrorWatch {
    /// Starts keeping the errors of the socket whose second handle is `ctrl`, of the family of
    /// `v6`, whose datagrams leave from `src_port` (an echo socket's identifier).
    pub(super) fn open(ctrl: &std::net::UdpSocket, v6: bool, proto: u8, src_port: u16) -> Result<Self, Errno> {
        Ok(Self { proto, inner: Inner::open(ctrl, v6, proto, src_port)? })
    }

    /// The next error of `sock`, `EAGAIN` when there is none.
    pub(super) fn take(&self, sock: &UdpSocket) -> Result<IcmpError, Errno> {
        self.inner.take(sock).map(|err| self.shaped(err))
    }

    /// An echo socket's error names its destination without a port; on Linux it quotes the
    /// whole request, which the sniffer of macOS has already taken apart.
    fn shaped(&self, err: IcmpError) -> IcmpError {
        if self.proto == PROTO_UDP {
            return err;
        }
        let to = SocketAddr::new(err.to.ip(), 0);
        match Echo::parse(&err.payload, EchoKind::request(err.is_v6())) {
            Some(echo) if QUOTES_WHOLE => IcmpError { to, seq: echo.seq, payload: echo.payload.to_vec(), ..err },
            _ => IcmpError { to, ..err },
        }
    }
}

/// What `sock` is ready for of `interest`, and whether an error of `watch` waits.
pub(super) async fn ready(sock: &UdpSocket, interest: HostInterest, watch: Option<&ErrorWatch>) -> Result<HostReady, Errno> {
    let want = match (interest.read, interest.write) {
        (true, true) => Interest::READABLE | Interest::WRITABLE | Interest::ERROR,
        (false, true) => Interest::WRITABLE | Interest::ERROR,
        (true, false) => Interest::READABLE | Interest::ERROR,
        (false, false) => Interest::ERROR,
    };
    let own = async { sock.ready(want).await.map(host_ready).map_err(|e| io_errno(&e)) };
    match watch.filter(|_| interest.error) {
        None => own.await,
        Some(w) => tokio::select! {
            r = own => r,
            r = w.inner.ready() => r.map(|()| HostReady { error: true, ..HostReady::default() }),
        },
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
use self::linux::{Inner, QUOTES_WHOLE};
#[cfg(not(unix))]
use self::none::{Inner, QUOTES_WHOLE};
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
use self::sniff::{Inner, QUOTES_WHOLE};

/// A host with neither: the guest's datagrams bring no errors back.
#[cfg(not(unix))]
mod none {
    use tokio::net::UdpSocket;
    use wasmos_abi::Errno;
    use wasmos_kernel::net::IcmpError;

    pub(super) const QUOTES_WHOLE: bool = false;

    pub(super) struct Inner;

    impl Inner {
        pub(super) const fn open(_: &std::net::UdpSocket, _: bool, _: u8, _: u16) -> Result<Self, Errno> {
            Ok(Self)
        }

        pub(super) const fn take(&self, _: &UdpSocket) -> Result<IcmpError, Errno> {
            Err(Errno::Eagain)
        }

        pub(super) async fn ready(&self) -> Result<(), Errno> {
            std::future::pending().await
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::io::IoSliceMut;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsFd, AsRawFd};

    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt};
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use wasmos_abi::Errno;
    use wasmos_kernel::net::{IcmpError, MAX_QUOTED};

    use super::io_errno;

    /// The origins of a `sock_extended_err` that are an ICMP message; others are the host's own.
    const ORIGIN_ICMP: u8 = 2;
    const ORIGIN_ICMP6: u8 = 3;
    /// Most entries one take reads past that are not an ICMP error.
    const MAX_SKIPPED: usize = 64;

    /// The host quotes an echo request whole, behind no IP header.
    pub(super) const QUOTES_WHOLE: bool = true;

    /// The socket's own error queue.
    pub(super) struct Inner;

    impl Inner {
        pub(super) fn open(ctrl: &std::net::UdpSocket, v6: bool, _proto: u8, _src_port: u16) -> Result<Self, Errno> {
            watch(ctrl, v6)?;
            Ok(Self)
        }

        pub(super) fn take(&self, sock: &UdpSocket) -> Result<IcmpError, Errno> {
            take_queued(sock)
        }

        /// The socket's own readiness shows an error queued.
        pub(super) async fn ready(&self) -> Result<(), Errno> {
            std::future::pending().await
        }
    }

    fn errno_of(e: nix::errno::Errno) -> Errno {
        io_errno(&std::io::Error::from_raw_os_error(e as i32))
    }

    /// Has the host keep the socket's ICMP errors on its error queue.
    fn watch(fd: &impl AsFd, v6: bool) -> Result<(), Errno> {
        let set = if v6 { setsockopt(fd, sockopt::Ipv6RecvErr, &true) } else { setsockopt(fd, sockopt::Ipv4RecvErr, &true) };
        set.map_err(errno_of)
    }

    fn sock_addr(addr: &SockaddrStorage) -> Option<SocketAddr> {
        if let Some(v4) = addr.as_sockaddr_in() {
            return Some(SocketAddr::new(IpAddr::V4(v4.ip()), v4.port()));
        }
        addr.as_sockaddr_in6().map(|v6| SocketAddr::new(IpAddr::V6(v6.ip()).to_canonical(), v6.port()))
    }

    /// Takes the next ICMP error off the error queue of `sock`: where its datagram was going,
    /// and the datagram's payload behind its UDP header, or for an echo socket the request
    /// itself. Errors the host made itself (a datagram too long, say) are dropped.
    fn take_queued(sock: &UdpSocket) -> Result<IcmpError, Errno> {
        for _ in 0..MAX_SKIPPED {
            let mut data = vec![0_u8; MAX_QUOTED.saturating_add(8)];
            let mut cmsg = vec![0_u8; 256];
            let read = sock.try_io(Interest::ERROR, || {
                let mut iov = [IoSliceMut::new(&mut data)];
                let flags = MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT;
                let msg = recvmsg::<SockaddrStorage>(sock.as_raw_fd(), &mut iov, Some(&mut cmsg), flags)
                    .map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
                let to = msg.address.as_ref().and_then(sock_addr);
                let mut found = None;
                for c in msg.cmsgs().map_err(|e| std::io::Error::from_raw_os_error(e as i32))? {
                    found = match c {
                        ControlMessageOwned::Ipv4RecvErr(ee, Some(off)) if ee.ee_origin == ORIGIN_ICMP => {
                            let from = IpAddr::V4(Ipv4Addr::from(u32::from_be(off.sin_addr.s_addr)));
                            Some((ee, from))
                        }
                        ControlMessageOwned::Ipv6RecvErr(ee, Some(off)) if ee.ee_origin == ORIGIN_ICMP6 => {
                            Some((ee, IpAddr::V6(Ipv6Addr::from(off.sin6_addr.s6_addr)).to_canonical()))
                        }
                        _ => found,
                    };
                }
                Ok((msg.bytes, to, found))
            });
            let (n, to, found) = read.map_err(|e| io_errno(&e))?;
            let (Some(to), Some((ee, from))) = (to, found) else { continue };
            data.truncate(n);
            return Ok(IcmpError { from, kind: ee.ee_type, code: ee.ee_code, info: ee.ee_info, to, seq: 0, payload: data });
        }
        Err(Errno::Eagain)
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
mod sniff {
    use std::collections::VecDeque;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use wasmos_abi::Errno;
    use wasmos_kernel::net::{IcmpError, MAX_ECHO_MESSAGE, parse_error, strip_ipv4_header};

    use super::super::echo::open_icmp;
    use super::io_errno;

    /// Most errors a sniffer keeps untaken; one more is lost.
    const KEPT: usize = 64;
    /// Most messages one look reads before it lets go.
    const MAX_READ_PER_CALL: usize = 64;

    /// An ICMP socket that sees every ICMP message the host receives, and keeps the errors
    /// about the datagrams of the protocol `proto` that left from `src_port` (an echo
    /// request's identifier).
    /// The sniffer has taken the quoted request apart.
    pub(super) const QUOTES_WHOLE: bool = false;

    pub(super) struct Inner {
        sock: UdpSocket,
        ctrl: std::net::UdpSocket,
        v6: bool,
        proto: u8,
        src_port: u16,
        kept: Mutex<VecDeque<IcmpError>>,
    }

    impl Inner {
        pub(super) fn open(_ctrl: &std::net::UdpSocket, v6: bool, proto: u8, src_port: u16) -> Result<Self, Errno> {
            let (sock, ctrl) = open_icmp(v6)?;
            Ok(Self { sock, ctrl, v6, proto, src_port, kept: Mutex::new(VecDeque::new()) })
        }

        fn kept(&self) -> MutexGuard<'_, VecDeque<IcmpError>> {
            self.kept.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Reads what has arrived and keeps the errors that are ours. Whether one is kept.
        fn sift(&self) -> bool {
            let mut buf = vec![0_u8; MAX_ECHO_MESSAGE.saturating_add(60)];
            for _ in 0..MAX_READ_PER_CALL {
                let read: io::Result<(usize, SocketAddr)> = self.sock.try_io(Interest::READABLE, || self.ctrl.recv_from(&mut buf));
                let Ok((n, from)) = read else { break };
                let data = buf.get(..n).unwrap_or(&[]);
                let msg = if self.v6 { data } else { strip_ipv4_header(data) };
                let Some(q) = parse_error(msg, self.v6, from.ip().to_canonical()) else { continue };
                let mut kept = self.kept();
                if q.proto == self.proto && q.src_port == self.src_port && kept.len() < KEPT {
                    kept.push_back(q.error);
                }
            }
            !self.kept().is_empty()
        }

        pub(super) fn take(&self, _sock: &UdpSocket) -> Result<IcmpError, Errno> {
            if self.kept().is_empty() {
                self.sift();
            }
            self.kept().pop_front().ok_or(Errno::Eagain)
        }

        /// Resolves when an error of ours waits to be taken.
        pub(super) async fn ready(&self) -> Result<(), Errno> {
            loop {
                if self.sift() {
                    return Ok(());
                }
                self.sock.ready(Interest::READABLE).await.map_err(|e| io_errno(&e))?;
            }
        }
    }
}
