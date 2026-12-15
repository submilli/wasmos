//! [`MemHostNet`]: a network in memory that stands in for the host's in tests.
//!
//! A test puts servers on it ([`MemHostNet::serve_tcp`]), says which addresses are the
//! host's own ([`MemHostNet::add_host_address`]), connects to what the guest listens on
//! ([`MemHostNet::connect_to_guest`]) and sends it datagrams. It also records everything the
//! kernel asked of it ([`MemHostNet::ops`]), so a test about the policy can show that a
//! refused destination was never asked for, not only that the guest got an error.
//!
//! A destination can have a path of routers ([`MemHostNet::route_through`]): what is sent
//! to it with too few hops to live comes back as Time Exceeded from the router where it ran
//! out, and a UDP datagram that gets there with no socket to take it as Port Unreachable,
//! for a socket that keeps its errors.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::Notify;
use wasmos_abi::Errno;

use super::host_net::{ConnectTcpFuture, HostEchoSocket, HostNet, HostTcpListener, HostTcpStream, HostUdpSocket, IcmpError};
use super::mem_host_net_sock::{Live, MemEchoSocket, MemIcmp, MemTcpListener, MemTcpPeer, MemUdpSocket, tcp_pair};

/// One thing the kernel asked of a [`MemHostNet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemNetOp {
    Connect(SocketAddr),
    Listen(SocketAddr),
    BindUdp(SocketAddr),
    SendTo(SocketAddr),
    /// An echo socket opened, for IPv6 (`true`) or IPv4.
    OpenEcho(bool),
    /// An echo request sent.
    Echo(IpAddr),
    IsHostAddress(IpAddr),
}

/// The address connections and datagrams of the guest come from on this network.
const GUEST_SIDE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// A datagram the guest sent: where from, where to, and what.
pub type SentDatagram = (SocketAddr, SocketAddr, Vec<u8>);

#[derive(Default)]
struct Inner {
    ops: Vec<MemNetOp>,
    host_addrs: BTreeSet<IpAddr>,
    /// Servers of the test, and the connections the guest made to each.
    servers: BTreeMap<SocketAddr, VecDeque<MemTcpPeer>>,
    hang_connects: bool,
    listeners: BTreeMap<SocketAddr, Weak<MemTcpListener>>,
    udp: BTreeMap<SocketAddr, Weak<MemUdpSocket>>,
    sent: Vec<SentDatagram>,
    /// Sends the host has no room for yet: each answers `EAGAIN`.
    busy_sends: usize,
    next_port: u16,
    /// The addresses that answer echo requests.
    echo_answers: BTreeSet<IpAddr>,
    /// What opening an echo socket fails with, if it does.
    echo_refused: Option<Errno>,
    /// The routers on the way to a destination.
    routes: BTreeMap<IpAddr, Vec<IpAddr>>,
}

/// An in-memory host network. Clones are the same network.
#[derive(Clone, Default)]
pub struct MemHostNet {
    inner: Arc<Mutex<Inner>>,
    live: Arc<AtomicUsize>,
}

impl MemHostNet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes `ip` an address of the host itself.
    pub fn add_host_address(&self, ip: IpAddr) {
        self.lock().host_addrs.insert(ip);
    }

    /// Puts a TCP server at `addr`: a connection to it succeeds and waits in
    /// [`Self::accept_tcp`]. A connection to an address without one is refused.
    pub fn serve_tcp(&self, addr: SocketAddr) {
        self.lock().servers.entry(addr).or_default();
    }

    /// Makes every later connection attempt hang: it neither succeeds nor fails.
    pub fn hang_connects(&self) {
        self.lock().hang_connects = true;
    }

    /// The next connection the guest made to the server at `addr`.
    #[must_use]
    pub fn accept_tcp(&self, addr: SocketAddr) -> Option<MemTcpPeer> {
        self.lock().servers.get_mut(&addr)?.pop_front()
    }

    /// Connects from `from` to a listener the guest has at the host address `at`. `None` when
    /// nothing listens there. The connection waits in the host until the kernel accepts it.
    #[must_use]
    pub fn connect_to_guest(&self, from: SocketAddr, at: SocketAddr) -> Option<MemTcpPeer> {
        let listener = self.lock().listeners.get(&at)?.upgrade()?;
        let (stream, peer) = tcp_pair(at, from, Live::new(&self.live));
        listener.pending.lock().unwrap_or_else(PoisonError::into_inner).push_back((stream, from));
        listener.arrived.notify_waiters();
        Some(peer)
    }

    /// How many connections to the guest's listener at `at` the kernel has not accepted.
    #[must_use]
    pub fn waiting_in_host(&self, at: SocketAddr) -> usize {
        let listener = self.lock().listeners.get(&at).and_then(Weak::upgrade);
        listener.map_or(0, |l| l.pending.lock().unwrap_or_else(PoisonError::into_inner).len())
    }

    /// Delivers a datagram from `from` to the UDP socket the guest has at `to`. `false` when
    /// there is none.
    pub fn send_udp_to_guest(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) -> bool {
        let Some(sock) = self.lock().udp.get(&to).and_then(Weak::upgrade) else {
            return false;
        };
        sock.received.lock().unwrap_or_else(PoisonError::into_inner).push_back((from, data.to_vec()));
        sock.arrived.notify_waiters();
        true
    }

    /// Makes `ip` answer every echo request sent to it.
    pub fn answer_echo(&self, ip: IpAddr) {
        self.lock().echo_answers.insert(ip);
    }

    /// Makes opening an echo socket fail with `errno`, as a host that does not let the
    /// process send echo requests does (`EACCES`).
    pub fn refuse_echo(&self, errno: Errno) {
        self.lock().echo_refused = Some(errno);
    }

    /// Puts the routers `hops` on the way to `to`, nearest first.
    pub fn route_through(&self, to: IpAddr, hops: &[IpAddr]) {
        self.lock().routes.insert(to, hops.to_vec());
    }

    /// The error that comes back for a datagram to `to` sent with `ttl` hops to live: Time
    /// Exceeded from the router where it ran out; for UDP (`seq` `None`) to a routed
    /// destination where no socket has the port, Port Unreachable.
    pub(super) fn error_for(&self, to: SocketAddr, ttl: u8, seq: Option<u16>, payload: &[u8]) -> Option<IcmpError> {
        let inner = self.lock();
        let hops = inner.routes.get(&to.ip())?;
        if let Some(router) = hops.get(usize::from(ttl).saturating_sub(1)).filter(|_| ttl > 0) {
            return Some(IcmpError::time_exceeded(*router, to, seq.unwrap_or(0), payload));
        }
        let taken = inner.udp.get(&to).is_some_and(|s| s.strong_count() > 0);
        (seq.is_none() && !taken).then(|| IcmpError::port_unreachable(to.ip(), to, payload))
    }

    /// Records an echo request to `to` and whether `to` answers it.
    pub(super) fn record_echo(&self, to: IpAddr) -> bool {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::Echo(to));
        inner.echo_answers.contains(&to)
    }

    /// Every datagram the guest sent.
    #[must_use]
    pub fn sent(&self) -> Vec<SentDatagram> {
        self.lock().sent.clone()
    }

    /// Everything the kernel asked, in order.
    #[must_use]
    pub fn ops(&self) -> Vec<MemNetOp> {
        self.lock().ops.clone()
    }

    /// What the kernel asked that reaches the network: everything but the questions about
    /// which addresses are the host's.
    #[must_use]
    pub fn reached(&self) -> Vec<MemNetOp> {
        self.ops().into_iter().filter(|op| !matches!(op, MemNetOp::IsHostAddress(_))).collect()
    }

    /// How many sockets of this network the kernel holds open.
    #[must_use]
    pub fn open_sockets(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    /// Called as the listener at `at` is dropped. A later one at the same address stays.
    pub(super) fn forget_listener(&self, at: SocketAddr) {
        let mut inner = self.lock();
        if inner.listeners.get(&at).is_some_and(|l| l.strong_count() == 0) {
            inner.listeners.remove(&at);
        }
    }

    pub(super) fn forget_udp(&self, at: SocketAddr) {
        let mut inner = self.lock();
        if inner.udp.get(&at).is_some_and(|s| s.strong_count() == 0) {
            inner.udp.remove(&at);
        }
    }

    /// The next `n` datagrams the guest sends find the host without room (`EAGAIN`), as a
    /// real socket can before its first writable event.
    pub fn busy_udp_sends(&self, n: usize) {
        self.lock().busy_sends = n;
    }

    /// Takes one of the sends [`Self::busy_udp_sends`] holds back, if any is left.
    pub(super) fn take_busy_send(&self) -> bool {
        let mut inner = self.lock();
        let busy = inner.busy_sends > 0;
        inner.busy_sends = inner.busy_sends.saturating_sub(1);
        busy
    }

    pub(super) fn record_datagram(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::SendTo(to));
        inner.sent.push((from, to, data.to_vec()));
    }

    /// `at` with a port of its own if it has none.
    fn with_port(inner: &mut Inner, mut at: SocketAddr) -> SocketAddr {
        if at.port() == 0 {
            inner.next_port = inner.next_port.max(40_000).saturating_add(1);
            at.set_port(inner.next_port);
        }
        at
    }
}

impl HostNet for MemHostNet {
    fn connect_tcp(&self, to: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::Connect(to));
        if inner.hang_connects {
            return Ok(Box::pin(std::future::pending()));
        }
        let local = Self::with_port(&mut inner, SocketAddr::new(GUEST_SIDE_IP, 0));
        let Some(queue) = inner.servers.get_mut(&to) else {
            return Ok(Box::pin(async { Err(Errno::Econnrefused) }));
        };
        let (stream, peer) = tcp_pair(local, to, Live::new(&self.live));
        queue.push_back(peer);
        Ok(Box::pin(async move {
            let stream: Arc<dyn HostTcpStream> = stream;
            Ok(stream)
        }))
    }

    fn listen_tcp(&self, at: SocketAddr, _backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno> {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::Listen(at));
        let at = Self::with_port(&mut inner, at);
        if inner.listeners.get(&at).is_some_and(|l| l.strong_count() > 0) {
            return Err(Errno::Eaddrinuse);
        }
        let listener = Arc::new(MemTcpListener {
            at,
            pending: Mutex::new(VecDeque::new()),
            arrived: Notify::new(),
            net: self.clone(),
            _live: Live::new(&self.live),
        });
        inner.listeners.insert(at, Arc::downgrade(&listener));
        Ok(listener)
    }

    fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::BindUdp(at));
        let at = Self::with_port(&mut inner, at);
        if inner.udp.get(&at).is_some_and(|s| s.strong_count() > 0) {
            return Err(Errno::Eaddrinuse);
        }
        let sock = Arc::new(MemUdpSocket {
            at,
            received: Mutex::new(VecDeque::new()),
            arrived: Notify::new(),
            net: self.clone(),
            icmp: MemIcmp::new(false),
            _live: Live::new(&self.live),
        });
        inner.udp.insert(at, Arc::downgrade(&sock));
        Ok(sock)
    }

    fn open_echo(&self, ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::OpenEcho(ipv6));
        if let Some(errno) = inner.echo_refused {
            return Err(errno);
        }
        Ok(Arc::new(MemEchoSocket::new(self.clone(), Live::new(&self.live))))
    }

    fn is_host_address(&self, ip: IpAddr) -> bool {
        let mut inner = self.lock();
        inner.ops.push(MemNetOp::IsHostAddress(ip));
        inner.host_addrs.contains(&ip)
    }
}
