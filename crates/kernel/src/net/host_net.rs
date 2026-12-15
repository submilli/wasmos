//! The host network capability (`docs/arch.md` §5.4, §12.6): what a socket of the host is to
//! the kernel.
//!
//! The kernel opens no socket of the host. An OS is given a [`HostNet`] by its embedder, and a
//! guest socket that leaves the OS holds what that returns: a [`HostTcpStream`], a
//! [`HostTcpListener`], a [`HostUdpSocket`] or a [`HostEchoSocket`]. Whether a destination
//! may be asked for at all is the kernel's decision, taken from the OS's
//! [`NetPolicy`](super::NetPolicy) before any call here; a `HostNet` is only ever asked for
//! what the policy allowed.
//!
//! Nothing here blocks. Reads and writes return [`Errno::Eagain`] when they would wait, and a
//! task the kernel owns ([`SocketTaskRegistry`](super::SocketTaskRegistry)) awaits `ready` or
//! `accept` and wakes the socket's wait queue. Dropping that task drops the future, and
//! dropping the handle closes the socket: an implementation keeps no task of its own alive.
//!
//! The kernel has no implementation that touches the host. The host's is `TokioHostNet` in
//! `wasmos-vm`; [`MemHostNet`](super::MemHostNet) is an in-memory one for tests.

#![forbid(unsafe_code)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use wasmos_abi::Errno;

/// A future a host socket operation returns.
pub type HostFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An outbound TCP connection in progress.
pub type ConnectTcpFuture = HostFuture<'static, Result<Arc<dyn HostTcpStream>, Errno>>;

/// A connection a host listener accepted, and the address of its peer.
pub type AcceptedTcp = (Arc<dyn HostTcpStream>, SocketAddr);

/// The directions of a host socket a wait is for. `error` is a datagram socket's: an ICMP
/// error waits to be taken (`try_recv_error`), whatever else it holds. A socket reports a
/// failure as `HostReady::error` whatever the interest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostInterest {
    pub read: bool,
    pub write: bool,
    pub error: bool,
}

impl HostInterest {
    pub const READ: Self = Self { read: true, write: false, error: false };
    pub const WRITE: Self = Self { read: false, write: true, error: false };
    pub const BOTH: Self = Self { read: true, write: true, error: false };
    pub const ERROR: Self = Self { read: false, write: false, error: true };
}

/// An ICMP error that came back about a datagram a host socket sent (`docs/arch.md` §12.6):
/// a router that did not pass it on, or the destination that did not take it. `kind` and
/// `code` are those of the message, ICMPv6 ones when the datagram was IPv6, and `info` the
/// word after its checksum (the next hop's MTU of "fragmentation needed").
///
/// What the error says of the datagram it is about: where it was going (port 0 for an echo
/// request), an echo request's sequence number (0 for UDP), and as much of its payload, behind
/// the UDP or echo header, as the error quotes and [`MAX_QUOTED`] keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpError {
    pub from: IpAddr,
    pub kind: u8,
    pub code: u8,
    pub info: u32,
    pub to: SocketAddr,
    pub seq: u16,
    pub payload: Vec<u8>,
}

/// The most of a datagram's payload an [`IcmpError`] keeps.
pub const MAX_QUOTED: usize = 512;

/// What a host socket is ready for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostReady {
    /// A read would return data, or the end of the stream.
    pub readable: bool,
    /// The peer has sent everything it will.
    pub read_closed: bool,
    /// A write would take data.
    pub writable: bool,
    /// Nothing more can be written.
    pub write_closed: bool,
    /// The socket has an error pending.
    pub error: bool,
}

/// The host's network, as far as one OS may use it.
pub trait HostNet: Send + Sync {
    /// Starts a TCP connection to `to`. An error here is one known before anything is sent.
    fn connect_tcp(&self, to: SocketAddr) -> Result<ConnectTcpFuture, Errno>;

    /// Listens for TCP connections at `at`, holding at most `backlog` the kernel has not
    /// taken yet.
    fn listen_tcp(&self, at: SocketAddr, backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno>;

    /// Binds a UDP socket at `at`; port 0 is any free port.
    fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno>;

    /// Opens an ICMP echo socket for IPv6 destinations (`ipv6`) or IPv4 ones. A host that
    /// does not let this process send echo requests answers `EACCES`.
    fn open_echo(&self, ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno>;

    /// Whether `ip` is an address of this host itself: one a connection to would end at the
    /// host, whatever interface it was assigned to. Loopback and the unspecified address the
    /// kernel knows without asking. Only the host can tell, and its answer changes as
    /// interfaces come and go, so the policy asks each time it has to decide for
    /// [`NetTarget::Host`](super::NetTarget::Host). An implementation that cannot tell
    /// answers `true`: the policy then treats the address as the host's.
    fn is_host_address(&self, ip: IpAddr) -> bool;
}

/// A connected TCP socket of the host.
pub trait HostTcpStream: Send + Sync {
    fn local_addr(&self) -> Option<SocketAddr>;

    fn peer_addr(&self) -> Option<SocketAddr>;

    /// Reads what is there into `buf` without waiting: `Ok(0)` is the end of the stream,
    /// [`Errno::Eagain`] nothing yet. With `peek` the bytes stay to be read again.
    fn try_read(&self, buf: &mut [u8], peek: bool) -> Result<usize, Errno>;

    /// Writes as much of `data` as the socket takes without waiting; [`Errno::Eagain`] when
    /// it takes none.
    fn try_write(&self, data: &[u8]) -> Result<usize, Errno>;

    /// Ends the directions given, as `shutdown(2)` does.
    fn shutdown(&self, read: bool, write: bool) -> Result<(), Errno>;

    fn set_nodelay(&self, nodelay: bool);

    /// Whether closing the socket aborts the connection (`SO_LINGER` with `l_onoff = 1, l_linger = 0`).
    fn set_linger_zero(&self, abort: bool);

    /// The socket's pending error, cleared by reading it (`SO_ERROR`).
    fn take_error(&self) -> Option<Errno>;

    /// Resolves when the socket is ready in a direction of `interest`, or has failed. An
    /// error means the socket can never become ready.
    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>>;
}

/// A listening TCP socket of the host.
pub trait HostTcpListener: Send + Sync {
    fn local_addr(&self) -> Option<SocketAddr>;

    /// The next connection and its peer's address. An error ends the listener; one that only
    /// concerns a single connection is not reported.
    fn accept(&self) -> HostFuture<'_, Result<AcceptedTcp, Errno>>;
}

/// A bound UDP socket of the host.
pub trait HostUdpSocket: Send + Sync {
    fn local_addr(&self) -> Option<SocketAddr>;

    /// Takes the next datagram into `buf` without waiting and returns how much of it was
    /// copied and its source; [`Errno::Eagain`] when there is none. What does not fit in `buf`
    /// is lost. With `peek` the datagram stays.
    fn try_recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno>;

    /// Sends one datagram without waiting; [`Errno::Eagain`] when the socket takes none now.
    fn try_send_to(&self, data: &[u8], to: SocketAddr) -> Result<usize, Errno>;

    /// The socket's pending error, cleared by reading it (`SO_ERROR`).
    fn take_error(&self) -> Option<Errno>;

    /// The time to live, or IPv6 hop limit, of what the socket sends from now on.
    fn set_ttl(&self, ttl: u8) -> Result<(), Errno>;

    /// From now on, keeps the ICMP errors about what the socket sends for
    /// [`try_recv_error`](Self::try_recv_error), and reports them nowhere else: not as the
    /// socket's pending error, nor as the failure of a later send or read. Until then they are
    /// what the host makes of them.
    fn watch_errors(&self) -> Result<(), Errno>;

    /// Takes the next ICMP error about what the socket sent, of those kept since
    /// [`watch_errors`](Self::watch_errors), without waiting; [`Errno::Eagain`] when there is
    /// none. It is ready for `HostInterest::error` while one waits.
    fn try_recv_error(&self) -> Result<IcmpError, Errno>;

    /// Resolves when the socket is ready in a direction of `interest`, or has failed.
    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>>;
}

/// An echo reply a [`HostEchoSocket`] took: who sent it, the sequence number of the request it
/// answers, and how many bytes of its payload were copied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoReply {
    pub from: IpAddr,
    pub seq: u16,
    pub len: usize,
}

/// An ICMP echo socket of the host: it sends echo requests and takes back the replies to them,
/// and the errors about them, and nothing else. Which identifier the requests carry is the socket's business, so a
/// reply comes with its sequence number only; the kernel puts the guest's identifier back.
pub trait HostEchoSocket: Send + Sync {
    /// Sends an echo request with `seq` and `payload` to `to` without waiting, and returns the
    /// length of the payload; [`Errno::Eagain`] when the socket takes none now.
    fn try_send_echo(&self, to: IpAddr, seq: u16, payload: &[u8]) -> Result<usize, Errno>;

    /// Takes the next reply to a request of this socket, its payload into `buf`, without
    /// waiting; [`Errno::Eagain`] when there is none. What does not fit in `buf` is lost. With
    /// `peek` the reply stays.
    fn try_recv_echo(&self, buf: &mut [u8], peek: bool) -> Result<EchoReply, Errno>;

    /// The socket's pending error, cleared by reading it (`SO_ERROR`).
    fn take_error(&self) -> Option<Errno>;

    /// The time to live, or IPv6 hop limit, of the requests the socket sends from now on.
    fn set_ttl(&self, ttl: u8) -> Result<(), Errno>;

    /// Takes the next ICMP error about a request of this socket without waiting;
    /// [`Errno::Eagain`] when there is none. An echo socket keeps its errors from the start,
    /// as a UDP socket does after `watch_errors`, and is ready for `HostInterest::error` while
    /// one waits.
    fn try_recv_error(&self) -> Result<IcmpError, Errno>;

    /// Resolves when the socket is ready in a direction of `interest`, or has failed.
    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>>;
}

/// No host network: every operation fails with `ENETDOWN`. What an OS has when its embedder
/// gave it none, and what the kernel's own tests run on when they are not about sockets of
/// the host.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHostNet;

impl HostNet for NoHostNet {
    fn connect_tcp(&self, _to: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Err(Errno::Enetdown)
    }

    fn listen_tcp(&self, _at: SocketAddr, _backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno> {
        Err(Errno::Enetdown)
    }

    fn bind_udp(&self, _at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        Err(Errno::Enetdown)
    }

    fn open_echo(&self, _ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        Err(Errno::Enetdown)
    }

    fn is_host_address(&self, _ip: IpAddr) -> bool {
        true
    }
}
