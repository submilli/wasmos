//! Async Linux networking (`AF_UNIX`, `AF_INET`, `AF_INET6`), loopback, host-bridge,
//! `-p host:guest` port publishing, `eventfd`, and gVisor-style `WaitQueue` + O(1)
//! `ready_list` `epoll` (`EPOLLET`, `EPOLLONESHOT`, and level-triggered).
//!
//! Host sockets use **Option B (readiness-only `fdnotifier`)**:
//! - Zero shadow byte-pumping buffers: bytes stay inside the host OS kernel's TCP/UDP
//!   socket buffers until the guest calls `recv`/`read`, preserving true TCP backpressure,
//!   real `MSG_PEEK`, and real `shutdown(SHUT_WR)`.
//! - `tokio::net::TcpStream::ready()` / `UdpSocket::ready()` (backed by Tokio's shared
//!   `mio` reactor) fires `WaitQueue::notify()` without blocking Tokio worker threads.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex};

use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};
use wasmos_abi::Errno;

use crate::budget::{BudgetGuard, BudgetedVec, MemoryBudget};
use crate::vfs::normalize_lexical;

// Address families
pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

// Socket types & creation flags
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
pub const SOCK_NONBLOCK: i32 = 0o4000;
pub const SOCK_CLOEXEC: i32 = 0o2_000_000;

// Shutdown modes
pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

// Socket option levels & options
pub const SOL_SOCKET: i32 = 1;
pub const IPPROTO_IP: i32 = 0;
pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_UDP: i32 = 17;
pub const IPPROTO_IPV6: i32 = 41;

pub const SO_REUSEADDR: i32 = 2;
pub const SO_TYPE: i32 = 3;
pub const SO_ERROR: i32 = 4;
pub const SO_SNDBUF: i32 = 7;
pub const SO_RCVBUF: i32 = 8;
pub const SO_KEEPALIVE: i32 = 9;
pub const SO_REUSEPORT: i32 = 15;
pub const SO_PEERCRED: i32 = 17;
pub const SO_ACCEPTCONN: i32 = 30;
pub const SO_PROTOCOL: i32 = 38;
pub const SO_DOMAIN: i32 = 39;

pub const TCP_NODELAY: i32 = 1;
pub const TCP_FASTOPEN: i32 = 23;
pub const TCP_FASTOPEN_CONNECT: i32 = 30;
pub const IPV6_V6ONLY: i32 = 26;

// Message flags
pub const MSG_PEEK: i32 = 0x0002;
pub const MSG_TRUNC: i32 = 0x0020;
pub const MSG_DONTWAIT: i32 = 0x0040;
pub const MSG_WAITALL: i32 = 0x0100;
pub const MSG_NOSIGNAL: i32 = 0x4000;
pub const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;

// Poll / Epoll event bits
pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;
pub const POLLNVAL: u32 = 0x0020;
pub const EPOLLRDNORM: u32 = 0x0040;
pub const EPOLLWRNORM: u32 = 0x0100;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

pub const EPOLL_CTL_ADD: i32 = 1;
pub const EPOLL_CTL_DEL: i32 = 2;
pub const EPOLL_CTL_MOD: i32 = 3;

const MAX_IN_STORE_DGRAMS: usize = 256;

/// Container network isolation mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkMode {
    /// Default for library embeds: in-Store `AF_UNIX` and `127.0.0.1` / `::1` loopback only;
    /// external `AF_INET` / `AF_INET6` returns `EACCES`.
    #[default]
    Isolated,
    /// CLI `--network none`: identical to `Isolated` (`AF_UNIX` + in-Store loopback only).
    None,
    /// CLI default `--network bridge`: in-Store `AF_UNIX` + loopback, outbound host TCP/UDP,
    /// and explicit `-p host_port:guest_port` inbound port forwarding.
    Bridge,
    /// CLI `--network host`: guest `AF_INET`/`AF_INET6` sockets bind and connect directly on host.
    Host,
}

impl NetworkMode {
    #[must_use]
    pub const fn allows_external(self) -> bool {
        matches!(self, Self::Bridge | Self::Host)
    }
}

/// Published port rule (`-p [host_ip:]host_port:guest_port[/tcp|udp]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortMapping {
    pub host_ip: IpAddr,
    pub host_port: u16,
    pub guest_port: u16,
    pub udp: bool,
}

impl PortMapping {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (addr_part, udp) = if let Some(s) = spec.strip_suffix("/udp") {
            (s, true)
        } else if let Some(s) = spec.strip_suffix("/tcp") {
            (s, false)
        } else {
            (spec, false)
        };
        let parts: Vec<&str> = addr_part.split(':').collect();
        match parts.as_slice() {
            [hp, gp] => {
                let host_port = hp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid host port in -p {spec}"))?;
                let guest_port = gp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid container port in -p {spec}"))?;
                Ok(Self {
                    host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    host_port,
                    guest_port,
                    udp,
                })
            }
            [hip, hp, gp] => {
                let host_ip = hip
                    .parse::<IpAddr>()
                    .map_err(|_| format!("invalid host IP in -p {spec}"))?;
                let host_port = hp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid host port in -p {spec}"))?;
                let guest_port = gp
                    .parse::<u16>()
                    .map_err(|_| format!("invalid container port in -p {spec}"))?;
                Ok(Self {
                    host_ip,
                    host_port,
                    guest_port,
                    udp,
                })
            }
            _ => Err(format!(
                "invalid port publish spec '{spec}' (expected [host_ip:]host_port:container_port[/tcp|udp])"
            )),
        }
    }
}

/// Per-VM networking configuration.
#[derive(Clone, Debug, Default)]
pub struct NetworkConfig {
    pub mode: NetworkMode,
    pub published_ports: Vec<PortMapping>,
    pub dns_servers: Vec<IpAddr>,
}

// ============================================================================
// gVisor-style WaitQueue + O(1) Ready-List Epoll (`EPOLLET` + Level-Triggered)
// ============================================================================

/// Shared ready-list queue inside an `EpollInstance` pushed to by `WaitQueue::notify`.
#[derive(Default)]
pub struct EpollReadyState {
    pub queue: VecDeque<(i32, u64)>,
    pub queued_set: BTreeMap<(i32, u64), bool>,
}

#[derive(Clone)]
struct EpollWaiterLink {
    epoll_id: u64,
    key: (i32, u64),
    mask: u32,
    ready_state: Arc<Mutex<EpollReadyState>>,
}

/// Attached to every watchable open file description (`Socket`, `Pipe`, `Tty`, `EventFd`).
#[derive(Clone, Default)]
pub struct WaitQueue {
    waiters: Arc<Mutex<Vec<EpollWaiterLink>>>,
}

impl WaitQueue {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(
        &self,
        epoll_id: u64,
        key: (i32, u64),
        mask: u32,
        ready_state: Arc<Mutex<EpollReadyState>>,
    ) {
        if let Ok(mut list) = self.waiters.lock() {
            list.retain(|w| !(w.epoll_id == epoll_id && w.key == key));
            list.push(EpollWaiterLink {
                epoll_id,
                key,
                mask: mask | POLLERR | POLLHUP,
                ready_state,
            });
        }
    }

    pub fn unsubscribe(&self, epoll_id: u64, key: (i32, u64)) {
        if let Ok(mut list) = self.waiters.lock() {
            list.retain(|w| !(w.epoll_id == epoll_id && w.key == key));
        }
    }

    /// Pushes matching watchers onto their `Epoll` O(1) `ready_list`!
    pub fn notify(&self, events: u32) {
        let Ok(list) = self.waiters.lock() else {
            return;
        };
        for w in list.iter() {
            if (w.mask & events) != 0 {
                if let Ok(mut rs) = w.ready_state.lock() {
                    if !rs.queued_set.get(&w.key).copied().unwrap_or(false) {
                        rs.queued_set.insert(w.key, true);
                        rs.queue.push_back(w.key);
                    }
                }
            }
        }
    }
}

/// Registration entry in an `EpollInstance`.
#[derive(Clone)]
pub struct EpollReg {
    pub events: u32,
    pub data: u64,
    pub edge_triggered: bool,
    pub oneshot: bool,
    pub disabled: bool,
    pub wait_queue: WaitQueue,
}

/// Kernel `epoll` instance with gVisor-style O(1) `ready_state` queue.
pub struct EpollInstance {
    pub id: u64,
    pub regs: BTreeMap<(i32, u64), EpollReg>,
    pub ready_state: Arc<Mutex<EpollReadyState>>,
}

impl EpollInstance {
    #[must_use]
    pub fn new(id: u64) -> Self {
        Self {
            id,
            regs: BTreeMap::new(),
            ready_state: Arc::new(Mutex::new(EpollReadyState::default())),
        }
    }

    pub fn enqueue_key(&self, key: (i32, u64)) {
        if let Ok(mut rs) = self.ready_state.lock() {
            if !rs.queued_set.get(&key).copied().unwrap_or(false) {
                rs.queued_set.insert(key, true);
                rs.queue.push_back(key);
            }
        }
    }

    #[must_use]
    pub fn has_potentially_ready(&self) -> bool {
        self.ready_state
            .lock()
            .is_ok_and(|rs| !rs.queue.is_empty())
    }
}

/// Kernel `eventfd` file description.
pub struct EventFdState {
    pub counter: u64,
    pub semaphore: bool,
    pub wq: WaitQueue,
}

// ============================================================================
// Linux `struct sockaddr` Encoding & Decoding
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuestSockAddr {
    UnixUnnamed,
    UnixPath(String),
    UnixAbstract(Vec<u8>),
    Inet(SocketAddr),
}

impl GuestSockAddr {
    pub fn decode(raw: &[u8], cwd: &str) -> Result<Self, Errno> {
        let fam_bytes: [u8; 2] = raw
            .get(0..2)
            .and_then(|s| s.try_into().ok())
            .ok_or(Errno::Einval)?;
        let family = u16::from_le_bytes(fam_bytes);
        match family {
            AF_UNIX => {
                if raw.len() <= 2 {
                    return Ok(Self::UnixUnnamed);
                }
                let sun_path = raw.get(2..).unwrap_or(&[]);
                if sun_path.first() == Some(&0) {
                    let abstract_name = sun_path.get(1..).unwrap_or(&[]);
                    if abstract_name.is_empty() {
                        return Ok(Self::UnixUnnamed);
                    }
                    return Ok(Self::UnixAbstract(abstract_name.to_vec()));
                }
                let nul = sun_path
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(sun_path.len());
                let slice = sun_path.get(..nul).unwrap_or(&[]);
                if slice.is_empty() {
                    return Ok(Self::UnixUnnamed);
                }
                let s = String::from_utf8(slice.to_vec()).map_err(|_| Errno::Einval)?;
                let full = if s.starts_with('/') {
                    normalize_lexical(&s)
                } else {
                    normalize_lexical(&format!("{cwd}/{s}"))
                };
                Ok(Self::UnixPath(full))
            }
            AF_INET => {
                if raw.len() < 16 {
                    return Err(Errno::Einval);
                }
                let port = u16::from_be_bytes(
                    raw.get(2..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                let ip_octets: [u8; 4] = raw
                    .get(4..8)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(Errno::Einval)?;
                Ok(Self::Inet(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(ip_octets),
                    port,
                ))))
            }
            AF_INET6 => {
                if raw.len() < 28 {
                    return Err(Errno::Einval);
                }
                let port = u16::from_be_bytes(
                    raw.get(2..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                let flowinfo = u32::from_le_bytes(
                    raw.get(4..8)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                let ip_octets: [u8; 16] = raw
                    .get(8..24)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(Errno::Einval)?;
                let scope_id = u32::from_le_bytes(
                    raw.get(24..28)
                        .and_then(|s| s.try_into().ok())
                        .ok_or(Errno::Einval)?,
                );
                Ok(Self::Inet(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(ip_octets),
                    port,
                    flowinfo,
                    scope_id,
                ))))
            }
            _ => Err(Errno::Eafnosupport),
        }
    }

    #[must_use]
    pub fn encode_for_family(&self, sock_family: u16) -> Vec<u8> {
        match self {
            Self::UnixUnnamed => AF_UNIX.to_le_bytes().to_vec(),
            Self::UnixPath(p) => {
                let mut out = Vec::with_capacity(2_usize.saturating_add(p.len()).saturating_add(1));
                out.extend_from_slice(&AF_UNIX.to_le_bytes());
                out.extend_from_slice(p.as_bytes());
                out.push(0);
                out
            }
            Self::UnixAbstract(bytes) => {
                let mut out = Vec::with_capacity(3_usize.saturating_add(bytes.len()));
                out.extend_from_slice(&AF_UNIX.to_le_bytes());
                out.push(0);
                out.extend_from_slice(bytes);
                out
            }
            Self::Inet(SocketAddr::V4(v4)) if sock_family == AF_INET6 => {
                let mapped = v4.ip().to_ipv6_mapped();
                let mut out = vec![0_u8; 28];
                if let Some(s) = out.get_mut(0..2) {
                    s.copy_from_slice(&AF_INET6.to_le_bytes());
                }
                if let Some(s) = out.get_mut(2..4) {
                    s.copy_from_slice(&v4.port().to_be_bytes());
                }
                if let Some(s) = out.get_mut(8..24) {
                    s.copy_from_slice(&mapped.octets());
                }
                out
            }
            Self::Inet(SocketAddr::V4(v4)) => {
                let mut out = vec![0_u8; 16];
                if let Some(s) = out.get_mut(0..2) {
                    s.copy_from_slice(&AF_INET.to_le_bytes());
                }
                if let Some(s) = out.get_mut(2..4) {
                    s.copy_from_slice(&v4.port().to_be_bytes());
                }
                if let Some(s) = out.get_mut(4..8) {
                    s.copy_from_slice(&v4.ip().octets());
                }
                out
            }
            Self::Inet(SocketAddr::V6(v6)) => {
                let mut out = vec![0_u8; 28];
                if let Some(s) = out.get_mut(0..2) {
                    s.copy_from_slice(&AF_INET6.to_le_bytes());
                }
                if let Some(s) = out.get_mut(2..4) {
                    s.copy_from_slice(&v6.port().to_be_bytes());
                }
                if let Some(s) = out.get_mut(4..8) {
                    s.copy_from_slice(&v6.flowinfo().to_le_bytes());
                }
                if let Some(s) = out.get_mut(8..24) {
                    s.copy_from_slice(&v6.ip().octets());
                }
                if let Some(s) = out.get_mut(24..28) {
                    s.copy_from_slice(&v6.scope_id().to_le_bytes());
                }
                out
            }
        }
    }
}

fn normalize_dual_stack_target(addr: SocketAddr, ipv6_v6only: bool) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr {
        if !ipv6_v6only {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                return SocketAddr::V4(SocketAddrV4::new(v4, v6.port()));
            }
        }
    }
    addr
}

fn is_loopback_inet(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn io_err_to_errno(err: &io::Error) -> Errno {
    if let Some(raw) = err.raw_os_error() {
        match raw {
            1 => return Errno::Eperm,
            13 => return Errno::Eacces,
            22 => return Errno::Einval,
            32 => return Errno::Epipe,
            35 | 11 => return Errno::Eagain,
            36 | 115 => return Errno::Einprogress,
            47 | 97 => return Errno::Eafnosupport,
            48 | 98 => return Errno::Eaddrinuse,
            49 | 99 => return Errno::Eaddrnotavail,
            50 | 51 | 100 | 101 => return Errno::Enetunreach,
            53 | 103 => return Errno::Econnaborted,
            54 | 104 => return Errno::Econnreset,
            56 | 106 => return Errno::Eisconn,
            57 | 107 => return Errno::Enotconn,
            60 | 110 => return Errno::Etimedout,
            61 | 111 => return Errno::Econnrefused,
            64 | 65 | 112 | 113 => return Errno::Ehostunreach,
            _ => {}
        }
    }
    match err.kind() {
        io::ErrorKind::ConnectionRefused => Errno::Econnrefused,
        io::ErrorKind::ConnectionReset => Errno::Econnreset,
        io::ErrorKind::ConnectionAborted => Errno::Econnaborted,
        io::ErrorKind::NotConnected => Errno::Enotconn,
        io::ErrorKind::AddrInUse => Errno::Eaddrinuse,
        io::ErrorKind::AddrNotAvailable => Errno::Eaddrnotavail,
        io::ErrorKind::BrokenPipe => Errno::Epipe,
        io::ErrorKind::TimedOut => Errno::Etimedout,
        io::ErrorKind::WouldBlock => Errno::Eagain,
        io::ErrorKind::PermissionDenied => Errno::Eacces,
        io::ErrorKind::InvalidInput => Errno::Einval,
        _ => Errno::Eio,
    }
}

// ============================================================================
// In-Store Bidirectional Stream (`AF_UNIX` & in-Store `127.0.0.1` loopback)
// ============================================================================

struct HalfStream {
    buf: BudgetedVec,
    read_pos: usize,
    ancillary_fds: VecDeque<Vec<u64>>,
    shut_wr: bool,
    closed: bool,
}

impl HalfStream {
    fn new(budget: Arc<MemoryBudget>) -> Self {
        Self {
            buf: BudgetedVec::new(budget),
            read_pos: 0,
            ancillary_fds: VecDeque::new(),
            shut_wr: false,
            closed: false,
        }
    }

    fn avail(&self) -> &[u8] {
        self.buf.as_slice().get(self.read_pos..).unwrap_or(&[])
    }

    fn maybe_compact(&mut self, budget: &Arc<MemoryBudget>) {
        if self.read_pos > 0 && self.read_pos == self.buf.len() {
            self.buf = BudgetedVec::new(Arc::clone(budget));
            self.read_pos = 0;
        }
    }
}

struct InStoreStreamPair {
    budget: Arc<MemoryBudget>,
    a_to_b: HalfStream,
    b_to_a: HalfStream,
}

type StreamReadOutcome = Option<(Vec<u8>, Vec<u64>)>;

#[derive(Clone)]
struct InStoreEndpoint {
    pair: Arc<Mutex<InStoreStreamPair>>,
    is_a: bool,
    local_addr: GuestSockAddr,
    peer_addr: GuestSockAddr,
    own_wq: WaitQueue,
    peer_wq: WaitQueue,
}

impl InStoreEndpoint {
    fn new_pair(
        budget: Arc<MemoryBudget>,
        addr_a: GuestSockAddr,
        addr_b: GuestSockAddr,
        wq_a: WaitQueue,
        wq_b: WaitQueue,
    ) -> (Self, Self) {
        let pair = Arc::new(Mutex::new(InStoreStreamPair {
            a_to_b: HalfStream::new(Arc::clone(&budget)),
            b_to_a: HalfStream::new(Arc::clone(&budget)),
            budget,
        }));
        let ep_a = Self {
            pair: Arc::clone(&pair),
            is_a: true,
            local_addr: addr_a.clone(),
            peer_addr: addr_b.clone(),
            own_wq: wq_a.clone(),
            peer_wq: wq_b.clone(),
        };
        let ep_b = Self {
            pair,
            is_a: false,
            local_addr: addr_b,
            peer_addr: addr_a,
            own_wq: wq_b,
            peer_wq: wq_a,
        };
        (ep_a, ep_b)
    }

    fn poll_events(&self) -> u32 {
        let Ok(guard) = self.pair.lock() else {
            return POLLERR;
        };
        let (rx, tx) = if self.is_a {
            (&guard.b_to_a, &guard.a_to_b)
        } else {
            (&guard.a_to_b, &guard.b_to_a)
        };
        let mut ev = 0_u32;
        if !rx.avail().is_empty() || !rx.ancillary_fds.is_empty() {
            ev |= POLLIN | EPOLLRDNORM;
        }
        if rx.shut_wr || rx.closed {
            ev |= POLLIN | EPOLLRDHUP;
            if rx.closed && tx.closed {
                ev |= POLLHUP;
            }
        }
        if !tx.shut_wr && !tx.closed {
            ev |= POLLOUT | EPOLLWRNORM;
        } else if tx.closed {
            ev |= POLLERR | POLLHUP;
        }
        ev
    }

    fn readable_len(&self) -> usize {
        let Ok(guard) = self.pair.lock() else {
            return 0;
        };
        let rx = if self.is_a {
            &guard.b_to_a
        } else {
            &guard.a_to_b
        };
        rx.avail().len()
    }

    fn try_read(&self, max_len: usize, peek: bool) -> Result<StreamReadOutcome, Errno> {
        let Ok(mut guard) = self.pair.lock() else {
            return Err(Errno::Eio);
        };
        let budget = Arc::clone(&guard.budget);
        let rx = if self.is_a {
            &mut guard.b_to_a
        } else {
            &mut guard.a_to_b
        };
        let avail = rx.avail();
        if !avail.is_empty() || !rx.ancillary_fds.is_empty() {
            let take = avail.len().min(max_len);
            let out = avail.get(..take).unwrap_or(&[]).to_vec();
            let fds = if peek {
                rx.ancillary_fds.front().cloned().unwrap_or_default()
            } else {
                rx.read_pos = rx.read_pos.saturating_add(take);
                rx.maybe_compact(&budget);
                rx.ancillary_fds.pop_front().unwrap_or_default()
            };
            return Ok(Some((out, fds)));
        }
        if rx.shut_wr || rx.closed {
            return Ok(Some((Vec::new(), Vec::new())));
        }
        Ok(None)
    }

    fn write_bytes(&self, data: &[u8], rights_ofds: Vec<u64>) -> Result<usize, Errno> {
        {
            let Ok(mut guard) = self.pair.lock() else {
                return Err(Errno::Eio);
            };
            let tx = if self.is_a {
                &mut guard.a_to_b
            } else {
                &mut guard.b_to_a
            };
            if tx.shut_wr || tx.closed {
                return Err(Errno::Epipe);
            }
            tx.buf
                .try_extend_from_slice(data)
                .map_err(|_| Errno::Enobufs)?;
            if !rights_ofds.is_empty() {
                tx.ancillary_fds.push_back(rights_ofds);
            }
        }
        self.peer_wq.notify(POLLIN | EPOLLRDNORM);
        Ok(data.len())
    }

    fn shutdown(&self, how: i32) {
        if let Ok(mut guard) = self.pair.lock() {
            if how == SHUT_RD || how == SHUT_RDWR {
                let rx = if self.is_a {
                    &mut guard.b_to_a
                } else {
                    &mut guard.a_to_b
                };
                rx.shut_wr = true;
            }
            if how == SHUT_WR || how == SHUT_RDWR {
                let tx = if self.is_a {
                    &mut guard.a_to_b
                } else {
                    &mut guard.b_to_a
                };
                tx.shut_wr = true;
            }
        }
        self.own_wq.notify(POLLIN | EPOLLRDHUP);
        self.peer_wq.notify(POLLIN | EPOLLRDHUP | POLLHUP);
    }

    fn close_endpoint(&self) -> Vec<u64> {
        let mut orphaned_ofds = Vec::new();
        if let Ok(mut guard) = self.pair.lock() {
            let InStoreStreamPair { a_to_b, b_to_a, .. } = &mut *guard;
            let (rx, tx) = if self.is_a {
                (b_to_a, a_to_b)
            } else {
                (a_to_b, b_to_a)
            };
            tx.closed = true;
            tx.shut_wr = true;
            rx.shut_wr = true;
            while let Some(fds) = rx.ancillary_fds.pop_front() {
                orphaned_ofds.extend(fds);
            }
        }
        self.peer_wq
            .notify(POLLIN | EPOLLRDNORM | EPOLLRDHUP | POLLHUP | POLLERR);
        orphaned_ofds
    }
}

// ============================================================================
// Readiness-Only Host TCP Socket (`fdnotifier` + direct `try_read`/`try_write`)
// ============================================================================

struct HostTcpInner {
    stream: Arc<TcpStream>,
    /// Cloned non-blocking `std::net::TcpStream` handle for safe `peek()`, `shutdown()`,
    /// `take_error()`, and `set_nodelay()` with zero `unsafe` code!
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
struct HostTcpSocket {
    phase: Arc<Mutex<HostConnectPhase>>,
    so_error: Arc<Mutex<Option<Errno>>>,
    wq: WaitQueue,
}

impl HostTcpSocket {
    fn spawn_connect(
        target: SocketAddr,
        wq: WaitQueue,
        wake_tx: mpsc::UnboundedSender<()>,
    ) -> Self {
        let phase = Arc::new(Mutex::new(HostConnectPhase::Connecting));
        let so_error = Arc::new(Mutex::new(None));
        let phase_task = Arc::clone(&phase);
        let err_task = Arc::clone(&so_error);
        let wq_task = wq.clone();

        tokio::spawn(async move {
            match TcpStream::connect(target).await {
                Ok(tokio_stream) => {
                    let local = tokio_stream.local_addr().unwrap_or_else(|_| {
                        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                    });
                    let peer = tokio_stream.peer_addr().unwrap_or(target);
                    if let Ok(inner) = build_host_tcp_inner(
                        tokio_stream,
                        local,
                        peer,
                        wq_task.clone(),
                        wake_tx.clone(),
                    ) {
                        if let Ok(mut p) = phase_task.lock() {
                            *p = HostConnectPhase::Connected(inner);
                        }
                        wq_task.notify(POLLOUT | EPOLLWRNORM | POLLIN | EPOLLRDNORM);
                        let _ = wake_tx.send(());
                    } else {
                        if let Ok(mut p) = phase_task.lock() {
                            *p = HostConnectPhase::Failed(Errno::Eio);
                        }
                        if let Ok(mut e) = err_task.lock() {
                            *e = Some(Errno::Eio);
                        }
                        wq_task.notify(POLLIN | POLLOUT | POLLERR | POLLHUP);
                        let _ = wake_tx.send(());
                    }
                }
                Err(err) => {
                    let errno = io_err_to_errno(&err);
                    if let Ok(mut p) = phase_task.lock() {
                        *p = HostConnectPhase::Failed(errno);
                    }
                    if let Ok(mut e) = err_task.lock() {
                        *e = Some(errno);
                    }
                    wq_task.notify(POLLIN | POLLOUT | POLLERR | POLLHUP);
                    let _ = wake_tx.send(());
                }
            }
        });

        Self {
            phase,
            so_error,
            wq,
        }
    }

    fn from_accepted(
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

    fn arm(&self) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                inner.arm_read.notify_one();
                inner.arm_write.notify_one();
            }
        }
    }

    fn poll_events(&self) -> u32 {
        let Ok(p) = self.phase.lock() else {
            return POLLERR;
        };
        match &*p {
            HostConnectPhase::Connecting => 0,
            HostConnectPhase::Failed(_) => POLLIN | POLLOUT | POLLERR | POLLHUP,
            HostConnectPhase::Connected(inner) => {
                // Probe OS socket non-blockingly via 1-byte `peek` so level-triggered `poll` /
                // `select` / `epoll` sees exact live readability without draining any bytes!
                let mut probe = [0_u8; 1];
                let mut ev = inner.cached_ready.lock().map_or(POLLOUT, |c| *c);
                match inner.ctrl.peek(&mut probe) {
                    Ok(0) => {
                        ev |= POLLIN | EPOLLRDHUP;
                    }
                    Ok(_) => {
                        ev |= POLLIN | EPOLLRDNORM;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        ev &= !(POLLIN | EPOLLRDNORM);
                        inner.arm_read.notify_one();
                    }
                    Err(_) => {
                        ev |= POLLIN | POLLERR | POLLHUP;
                    }
                }
                if self.so_error.lock().is_ok_and(|e| e.is_some()) {
                    ev |= POLLERR;
                }
                ev
            }
        }
    }

    fn readable_len(&self) -> usize {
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

    fn take_so_error(&self) -> i32 {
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

    /// Direct non-blocking read from the OS kernel socket buffer — zero intermediate copy!
    fn try_read(&self, max_len: usize, peek: bool) -> Result<Option<Vec<u8>>, Errno> {
        let Ok(p) = self.phase.lock() else {
            return Err(Errno::Eio);
        };
        match &*p {
            HostConnectPhase::Connecting => Err(Errno::Eagain),
            HostConnectPhase::Failed(errno) => {
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(*errno)
            }
            HostConnectPhase::Connected(inner) => {
                let cap = max_len.min(65_536);
                let mut buf = vec![0_u8; cap];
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

    /// Direct non-blocking write to the OS kernel socket buffer — zero intermediate copy!
    fn try_write(&self, data: &[u8]) -> Result<Option<usize>, Errno> {
        let Ok(p) = self.phase.lock() else {
            return Err(Errno::Eio);
        };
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

    fn shutdown(&self, how: i32) -> Result<(), Errno> {
        let mode = match how {
            SHUT_RD => Shutdown::Read,
            SHUT_WR => Shutdown::Write,
            SHUT_RDWR => Shutdown::Both,
            _ => return Err(Errno::Einval),
        };
        let Ok(p) = self.phase.lock() else {
            return Err(Errno::Eio);
        };
        if let HostConnectPhase::Connected(inner) = &*p {
            inner.ctrl.shutdown(mode).map_err(|e| io_err_to_errno(&e))?;
            self.wq.notify(POLLIN | EPOLLRDHUP);
            return Ok(());
        }
        Err(Errno::Enotconn)
    }

    fn set_nodelay(&self, nodelay: bool) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                let _ = inner.ctrl.set_nodelay(nodelay);
            }
        }
    }

    fn close(&self) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                inner.stop.notify_waiters();
            }
        }
    }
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

    // Read-readiness `fdnotifier` (reads ZERO bytes — purely notifies `WaitQueue` & wakes VM!)
    {
        let s = Arc::clone(&stream);
        let arm = Arc::clone(&arm_read);
        let st = Arc::clone(&stop);
        let cached = Arc::clone(&cached_ready);
        let wq_r = wq.clone();
        let wake_r = wake_tx.clone();
        arm.notify_one();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = st.notified() => break,
                    () = arm.notified() => {}
                }
                tokio::select! {
                    () = st.notified() => break,
                    res = s.ready(Interest::READABLE) => {
                        let Ok(r) = res else { break };
                        let mut bits = POLLIN | EPOLLRDNORM;
                        if r.is_read_closed() {
                            bits |= EPOLLRDHUP;
                        }
                        if let Ok(mut c) = cached.lock() {
                            *c |= bits;
                        }
                        wq_r.notify(bits);
                        let _ = wake_r.send(());
                    }
                }
            }
        });
    }

    // Write-readiness `fdnotifier` (only armed when `try_write` hits `WouldBlock`!)
    {
        let s = Arc::clone(&stream);
        let arm = Arc::clone(&arm_write);
        let st = Arc::clone(&stop);
        let cached = Arc::clone(&cached_ready);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = st.notified() => break,
                    () = arm.notified() => {}
                }
                tokio::select! {
                    () = st.notified() => break,
                    res = s.ready(Interest::WRITABLE) => {
                        let Ok(r) = res else { break };
                        let mut bits = POLLOUT | EPOLLWRNORM;
                        if r.is_write_closed() {
                            bits |= POLLERR | POLLHUP;
                        }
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

// ============================================================================
// Readiness-Only Host UDP Socket (`fdnotifier` + direct `try_send_to`/`try_recv_from`)
// ============================================================================

#[derive(Clone)]
struct HostUdpSocket {
    sock: Arc<UdpSocket>,
    ctrl: Arc<std::net::UdpSocket>,
    local_addr: SocketAddr,
    arm_read: Arc<Notify>,
    stop: Arc<Notify>,
}

impl HostUdpSocket {
    fn bind_new(
        bind_addr: SocketAddr,
        wq: WaitQueue,
        wake_tx: mpsc::UnboundedSender<()>,
    ) -> Result<Self, Errno> {
        let std_sock = std::net::UdpSocket::bind(bind_addr).map_err(|e| io_err_to_errno(&e))?;
        std_sock
            .set_nonblocking(true)
            .map_err(|e| io_err_to_errno(&e))?;
        let local_addr = std_sock.local_addr().unwrap_or(bind_addr);
        let ctrl = Arc::new(std_sock.try_clone().map_err(|e| io_err_to_errno(&e))?);
        let sock = Arc::new(UdpSocket::from_std(std_sock).map_err(|e| io_err_to_errno(&e))?);
        let arm_read = Arc::new(Notify::new());
        let stop = Arc::new(Notify::new());

        let s = Arc::clone(&sock);
        let arm = Arc::clone(&arm_read);
        let st = Arc::clone(&stop);
        arm.notify_one();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = st.notified() => break,
                    () = arm.notified() => {}
                }
                tokio::select! {
                    () = st.notified() => break,
                    res = s.ready(Interest::READABLE) => {
                        if res.is_err() {
                            break;
                        }
                        wq.notify(POLLIN | EPOLLRDNORM);
                        let _ = wake_tx.send(());
                    }
                }
            }
        });

        Ok(Self {
            sock,
            ctrl,
            local_addr,
            arm_read,
            stop,
        })
    }

    fn has_readable_packet(&self) -> bool {
        let mut probe = [0_u8; 1];
        match self.ctrl.peek_from(&mut probe) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.arm_read.notify_one();
                false
            }
            Err(_) => true,
        }
    }

    fn readable_len(&self) -> usize {
        let mut buf = [0_u8; 8192];
        self.ctrl.peek_from(&mut buf).map_or(0, |(n, _)| n)
    }

    fn try_recv_from(
        &self,
        max_len: usize,
        peek: bool,
    ) -> Result<Option<(Vec<u8>, SocketAddr, bool)>, Errno> {
        // Allocate up to 64 KiB so UDP datagram truncation (`MSG_TRUNC`) is detected accurately.
        let mut buf = vec![0_u8; 65_536];
        let res = if peek {
            self.ctrl.peek_from(&mut buf)
        } else {
            self.sock.try_recv_from(&mut buf)
        };
        match res {
            Ok((n, src)) => {
                let truncated = n > max_len;
                let take = n.min(max_len);
                buf.truncate(take);
                Ok(Some((buf, src, truncated)))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.arm_read.notify_one();
                Ok(None)
            }
            Err(e) => Err(io_err_to_errno(&e)),
        }
    }

    fn try_send_to(&self, data: &[u8], dst: SocketAddr) -> Result<usize, Errno> {
        self.sock
            .try_send_to(data, dst)
            .map_err(|e| io_err_to_errno(&e))
    }

    fn close(&self) {
        self.stop.notify_waiters();
    }
}

// ============================================================================
// Listener (`listen` / `accept` / `accept4` — unified In-Store + Host `-p`)
// ============================================================================

enum PendingAccept {
    InStore {
        peer_ep_pair: Arc<Mutex<InStoreStreamPair>>,
        local_addr: GuestSockAddr,
        peer_addr: GuestSockAddr,
        client_wq: WaitQueue,
        server_wq: WaitQueue,
    },
    HostStream {
        stream: TcpStream,
        local: SocketAddr,
        peer: SocketAddr,
    },
}

struct ListenerState {
    queue: Arc<Mutex<VecDeque<PendingAccept>>>,
    stop_txs: Vec<mpsc::UnboundedSender<()>>,
}

// ============================================================================
// In-Store Datagram Queue (`AF_UNIX` DGRAM + `127.0.0.1` UDP Loopback)
// ============================================================================

struct InStoreDatagram {
    payload: Vec<u8>,
    sender: GuestSockAddr,
    rights_ofds: Vec<u64>,
    _guard: BudgetGuard,
}

#[derive(Default)]
struct InStoreDgramQueue {
    packets: VecDeque<InStoreDatagram>,
    wq: WaitQueue,
}

// ============================================================================
// Socket Entry & NetSubsystem
// ============================================================================

enum SocketState {
    Unconnected,
    Listening(ListenerState),
    InStoreStream(InStoreEndpoint),
    HostTcp(HostTcpSocket),
    Datagram {
        loopback_rx: Arc<Mutex<InStoreDgramQueue>>,
        host_udp: Option<HostUdpSocket>,
        peer: Option<GuestSockAddr>,
    },
}

pub struct SocketEntry {
    pub id: u64,
    pub domain: u16,
    pub sock_type: i32,
    pub protocol: i32,
    pub reuse_addr: bool,
    pub ipv6_v6only: bool,
    pub tcp_nodelay: bool,
    pub bound_addr: Option<GuestSockAddr>,
    pub wq: WaitQueue,
    state: SocketState,
}

/// Return payload from [`NetSubsystem::try_recv_socket`]: `(bytes, peer_addr, rights_ofds, msg_trunc)`.
pub type SocketRecvOutcome = Option<(Vec<u8>, Option<GuestSockAddr>, Vec<u64>, bool)>;

/// Per-VM networking, `epoll`, and `eventfd` manager inside `StoreState`.
pub struct NetSubsystem {
    pub config: NetworkConfig,
    budget: Arc<MemoryBudget>,
    wake_tx: mpsc::UnboundedSender<()>,
    next_sock_id: u64,
    next_ephemeral_port: u16,
    pub sockets: BTreeMap<u64, SocketEntry>,
    unix_listeners: BTreeMap<GuestSockAddr, u64>,
    unix_dgrams: BTreeMap<GuestSockAddr, Arc<Mutex<InStoreDgramQueue>>>,
    inet_tcp_listeners: BTreeMap<u16, u64>,
    inet_udp_sockets: BTreeMap<u16, Arc<Mutex<InStoreDgramQueue>>>,
    pub epolls: BTreeMap<u64, EpollInstance>,
    next_epoll_id: u64,
    pub eventfds: BTreeMap<u64, EventFdState>,
    next_eventfd_id: u64,
}

impl NetSubsystem {
    #[must_use]
    pub fn new(
        config: NetworkConfig,
        budget: Arc<MemoryBudget>,
        wake_tx: mpsc::UnboundedSender<()>,
    ) -> Self {
        Self {
            config,
            budget,
            wake_tx,
            next_sock_id: 1,
            next_ephemeral_port: 49_152,
            sockets: BTreeMap::new(),
            unix_listeners: BTreeMap::new(),
            unix_dgrams: BTreeMap::new(),
            inet_tcp_listeners: BTreeMap::new(),
            inet_udp_sockets: BTreeMap::new(),
            epolls: BTreeMap::new(),
            next_epoll_id: 1,
            eventfds: BTreeMap::new(),
            next_eventfd_id: 1,
        }
    }

    fn alloc_ephemeral_port(&mut self) -> u16 {
        for _ in 0..16_000 {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= 65_530 {
                49_152
            } else {
                p.saturating_add(1)
            };
            if !self.inet_tcp_listeners.contains_key(&p) && !self.inet_udp_sockets.contains_key(&p)
            {
                return p;
            }
        }
        55_000
    }

    pub fn create_eventfd(&mut self, initval: u32, semaphore: bool) -> u64 {
        let id = self.next_eventfd_id;
        self.next_eventfd_id = self.next_eventfd_id.saturating_add(1);
        self.eventfds.insert(
            id,
            EventFdState {
                counter: u64::from(initval),
                semaphore,
                wq: WaitQueue::new(),
            },
        );
        id
    }

    pub fn create_epoll(&mut self) -> u64 {
        let id = self.next_epoll_id;
        self.next_epoll_id = self.next_epoll_id.saturating_add(1);
        self.epolls.insert(id, EpollInstance::new(id));
        id
    }

    pub fn create_socket(
        &mut self,
        domain: i32,
        raw_type: i32,
        protocol: i32,
    ) -> Result<(u64, bool, bool), Errno> {
        let dom = u16::try_from(domain).map_err(|_| Errno::Eafnosupport)?;
        if !matches!(dom, AF_UNIX | AF_INET | AF_INET6) {
            return Err(Errno::Eafnosupport);
        }
        let nonblock = (raw_type & SOCK_NONBLOCK) != 0;
        let cloexec = (raw_type & SOCK_CLOEXEC) != 0;
        let base_type = raw_type & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
        if !matches!(base_type, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
            return Err(Errno::Eprotonosupport);
        }

        let id = self.next_sock_id;
        self.next_sock_id = self.next_sock_id.saturating_add(1);
        let wq = WaitQueue::new();
        let init_state = if base_type == SOCK_DGRAM {
            SocketState::Datagram {
                loopback_rx: Arc::new(Mutex::new(InStoreDgramQueue {
                    packets: VecDeque::new(),
                    wq: wq.clone(),
                })),
                host_udp: None,
                peer: None,
            }
        } else {
            SocketState::Unconnected
        };

        self.sockets.insert(
            id,
            SocketEntry {
                id,
                domain: dom,
                sock_type: base_type,
                protocol,
                reuse_addr: true,
                ipv6_v6only: false,
                tcp_nodelay: true,
                bound_addr: None,
                wq,
                state: init_state,
            },
        );
        Ok((id, nonblock, cloexec))
    }

    pub fn create_socketpair(
        &mut self,
        domain: i32,
        raw_type: i32,
        protocol: i32,
    ) -> Result<(u64, u64, bool, bool), Errno> {
        let dom = u16::try_from(domain).map_err(|_| Errno::Eafnosupport)?;
        if dom != AF_UNIX {
            return Err(Errno::Eopnotsupp);
        }
        let nonblock = (raw_type & SOCK_NONBLOCK) != 0;
        let cloexec = (raw_type & SOCK_CLOEXEC) != 0;
        let base_type = raw_type & !(SOCK_NONBLOCK | SOCK_CLOEXEC);

        let (id_a, _, _) = self.create_socket(domain, base_type, protocol)?;
        let (id_b, _, _) = self.create_socket(domain, base_type, protocol)?;
        let wq_a = self
            .sockets
            .get(&id_a)
            .map(|s| s.wq.clone())
            .ok_or(Errno::Eio)?;
        let wq_b = self
            .sockets
            .get(&id_b)
            .map(|s| s.wq.clone())
            .ok_or(Errno::Eio)?;

        if base_type == SOCK_DGRAM {
            let addr_a = GuestSockAddr::UnixAbstract(format!("socketpair:{id_a}").into_bytes());
            let addr_b = GuestSockAddr::UnixAbstract(format!("socketpair:{id_b}").into_bytes());
            let qa = Arc::new(Mutex::new(InStoreDgramQueue {
                packets: VecDeque::new(),
                wq: wq_a,
            }));
            let qb = Arc::new(Mutex::new(InStoreDgramQueue {
                packets: VecDeque::new(),
                wq: wq_b,
            }));
            self.unix_dgrams.insert(addr_a.clone(), Arc::clone(&qa));
            self.unix_dgrams.insert(addr_b.clone(), Arc::clone(&qb));
            if let Some(sa) = self.sockets.get_mut(&id_a) {
                sa.bound_addr = Some(addr_a.clone());
                sa.state = SocketState::Datagram {
                    loopback_rx: qa,
                    host_udp: None,
                    peer: Some(addr_b.clone()),
                };
            }
            if let Some(sb) = self.sockets.get_mut(&id_b) {
                sb.bound_addr = Some(addr_b);
                sb.state = SocketState::Datagram {
                    loopback_rx: qb,
                    host_udp: None,
                    peer: Some(addr_a),
                };
            }
        } else {
            let (ep_a, ep_b) = InStoreEndpoint::new_pair(
                Arc::clone(&self.budget),
                GuestSockAddr::UnixUnnamed,
                GuestSockAddr::UnixUnnamed,
                wq_a,
                wq_b,
            );
            if let Some(sa) = self.sockets.get_mut(&id_a) {
                sa.state = SocketState::InStoreStream(ep_a);
            }
            if let Some(sb) = self.sockets.get_mut(&id_b) {
                sb.state = SocketState::InStoreStream(ep_b);
            }
        }
        Ok((id_a, id_b, nonblock, cloexec))
    }

    pub fn bind_socket(
        &mut self,
        sock_id: u64,
        addr: GuestSockAddr,
    ) -> Result<Option<String>, Errno> {
        let (dom, sock_type, wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            (s.domain, s.sock_type, s.wq.clone())
        };
        let mut created_vfs_sock_path = None;

        match addr {
            GuestSockAddr::UnixUnnamed => return Ok(None),
            GuestSockAddr::UnixPath(ref p) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                created_vfs_sock_path = Some(p.clone());
                if sock_type == SOCK_DGRAM {
                    if let Some(s) = self.sockets.get(&sock_id) {
                        if let SocketState::Datagram { loopback_rx, .. } = &s.state {
                            self.unix_dgrams.insert(addr.clone(), Arc::clone(loopback_rx));
                        }
                    }
                }
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.bound_addr = Some(addr);
                }
            }
            GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                if self.unix_listeners.contains_key(&addr) || self.unix_dgrams.contains_key(&addr) {
                    return Err(Errno::Eaddrinuse);
                }
                if sock_type == SOCK_DGRAM {
                    if let Some(s) = self.sockets.get(&sock_id) {
                        if let SocketState::Datagram { loopback_rx, .. } = &s.state {
                            self.unix_dgrams.insert(addr.clone(), Arc::clone(loopback_rx));
                        }
                    }
                }
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.bound_addr = Some(addr);
                }
            }
            GuestSockAddr::Inet(mut sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Einval);
                }
                if sa.port() == 0 {
                    sa.set_port(self.alloc_ephemeral_port());
                }
                let port = sa.port();
                if sock_type == SOCK_DGRAM {
                    let rx_q = match self.sockets.get(&sock_id).map(|s| &s.state) {
                        Some(SocketState::Datagram { loopback_rx, .. }) => Arc::clone(loopback_rx),
                        _ => return Err(Errno::Einval),
                    };
                    self.inet_udp_sockets.insert(port, rx_q);

                    if self.config.mode == NetworkMode::Host {
                        let host_udp = HostUdpSocket::bind_new(sa, wq, self.wake_tx.clone())?;
                        sa.set_port(host_udp.local_addr.port());
                        if let Some(s) = self.sockets.get_mut(&sock_id) {
                            if let SocketState::Datagram {
                                host_udp: slot, ..
                            } = &mut s.state
                            {
                                *slot = Some(host_udp);
                            }
                        }
                    } else if self.config.mode == NetworkMode::Bridge {
                        for pm in self.config.published_ports.clone() {
                            if pm.udp && pm.guest_port == port {
                                let host_bind = SocketAddr::new(pm.host_ip, pm.host_port);
                                let host_udp = HostUdpSocket::bind_new(
                                    host_bind,
                                    wq.clone(),
                                    self.wake_tx.clone(),
                                )?;
                                if let Some(s) = self.sockets.get_mut(&sock_id) {
                                    if let SocketState::Datagram {
                                        host_udp: slot, ..
                                    } = &mut s.state
                                    {
                                        *slot = Some(host_udp);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.bound_addr = Some(GuestSockAddr::Inet(sa));
                }
            }
        }
        Ok(created_vfs_sock_path)
    }

    pub fn listen_socket(&mut self, sock_id: u64) -> Result<(), Errno> {
        let (dom, bound_opt, reuse_addr, listener_wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            if !matches!(s.sock_type, SOCK_STREAM | SOCK_SEQPACKET) {
                return Err(Errno::Eopnotsupp);
            }
            if matches!(s.state, SocketState::Listening(_)) {
                return Ok(());
            }
            (s.domain, s.bound_addr.clone(), s.reuse_addr, s.wq.clone())
        };

        let bound = match bound_opt {
            Some(b) => b,
            None => {
                if matches!(dom, AF_INET | AF_INET6) {
                    let p = self.alloc_ephemeral_port();
                    let b = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::UNSPECIFIED,
                        p,
                    )));
                    if let Some(s) = self.sockets.get_mut(&sock_id) {
                        s.bound_addr = Some(b.clone());
                    }
                    b
                } else {
                    return Err(Errno::Einval);
                }
            }
        };

        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut stop_txs = Vec::new();

        match &bound {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                if !reuse_addr && self.unix_listeners.contains_key(&bound) {
                    return Err(Errno::Eaddrinuse);
                }
                self.unix_listeners.insert(bound, sock_id);
            }
            GuestSockAddr::Inet(sa) => {
                let guest_port = sa.port();
                if !reuse_addr && self.inet_tcp_listeners.contains_key(&guest_port) {
                    return Err(Errno::Eaddrinuse);
                }
                self.inet_tcp_listeners.insert(guest_port, sock_id);

                let mut host_binds = Vec::new();
                if self.config.mode == NetworkMode::Host {
                    host_binds.push(*sa);
                } else if self.config.mode == NetworkMode::Bridge && !is_loopback_inet(*sa) {
                    for pm in &self.config.published_ports {
                        if !pm.udp && pm.guest_port == guest_port {
                            host_binds.push(SocketAddr::new(pm.host_ip, pm.host_port));
                        }
                    }
                }

                for hb in host_binds {
                    let std_listener =
                        std::net::TcpListener::bind(hb).map_err(|e| io_err_to_errno(&e))?;
                    std_listener
                        .set_nonblocking(true)
                        .map_err(|e| io_err_to_errno(&e))?;
                    let listener =
                        TcpListener::from_std(std_listener).map_err(|e| io_err_to_errno(&e))?;
                    let (stop_tx, mut stop_rx) = mpsc::unbounded_channel::<()>();
                    stop_txs.push(stop_tx);

                    let q_clone = Arc::clone(&queue);
                    let wq_clone = listener_wq.clone();
                    let wake_tx = self.wake_tx.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = stop_rx.recv() => break,
                                res = listener.accept() => {
                                    let Ok((stream, peer)) = res else { break };
                                    let local = stream.local_addr().unwrap_or(hb);
                                    if let Ok(mut q) = q_clone.lock() {
                                        q.push_back(PendingAccept::HostStream { stream, local, peer });
                                    }
                                    wq_clone.notify(POLLIN | EPOLLRDNORM);
                                    let _ = wake_tx.send(());
                                }
                            }
                        }
                    });
                }
            }
            GuestSockAddr::UnixUnnamed => return Err(Errno::Einval),
        }

        if let Some(s) = self.sockets.get_mut(&sock_id) {
            s.state = SocketState::Listening(ListenerState { queue, stop_txs });
        }
        Ok(())
    }

    pub fn try_accept(
        &mut self,
        listener_sock_id: u64,
        flags: i32,
    ) -> Result<Option<(u64, GuestSockAddr, bool, bool)>, Errno> {
        let nonblock = (flags & SOCK_NONBLOCK) != 0;
        let cloexec = (flags & SOCK_CLOEXEC) != 0;
        let (dom, sock_type, proto, popped) = {
            let s = self.sockets.get(&listener_sock_id).ok_or(Errno::Ebadf)?;
            let SocketState::Listening(ls) = &s.state else {
                return Err(Errno::Einval);
            };
            let item = ls.queue.lock().ok().and_then(|mut q| q.pop_front());
            (s.domain, s.sock_type, s.protocol, item)
        };
        let Some(pending) = popped else {
            return Ok(None);
        };

        let id = self.next_sock_id;
        self.next_sock_id = self.next_sock_id.saturating_add(1);

        let (peer_addr, bound_addr, server_wq, state) = match pending {
            PendingAccept::InStore {
                peer_ep_pair,
                local_addr,
                peer_addr,
                client_wq,
                server_wq,
            } => {
                let ep = InStoreEndpoint {
                    pair: peer_ep_pair,
                    is_a: false,
                    local_addr: local_addr.clone(),
                    peer_addr: peer_addr.clone(),
                    own_wq: server_wq.clone(),
                    peer_wq: client_wq,
                };
                (
                    peer_addr,
                    Some(local_addr),
                    server_wq,
                    SocketState::InStoreStream(ep),
                )
            }
            PendingAccept::HostStream {
                stream,
                local,
                peer,
            } => {
                let server_wq = WaitQueue::new();
                let host_tcp = HostTcpSocket::from_accepted(
                    stream,
                    local,
                    peer,
                    server_wq.clone(),
                    self.wake_tx.clone(),
                )?;
                (
                    GuestSockAddr::Inet(peer),
                    Some(GuestSockAddr::Inet(local)),
                    server_wq,
                    SocketState::HostTcp(host_tcp),
                )
            }
        };

        self.sockets.insert(
            id,
            SocketEntry {
                id,
                domain: dom,
                sock_type,
                protocol: proto,
                reuse_addr: true,
                ipv6_v6only: false,
                tcp_nodelay: true,
                bound_addr,
                wq: server_wq,
                state,
            },
        );
        Ok(Some((id, peer_addr, nonblock, cloexec)))
    }

    pub fn start_or_poll_connect(
        &mut self,
        sock_id: u64,
        target: &GuestSockAddr,
    ) -> Result<bool, Errno> {
        if let Some(s) = self.sockets.get(&sock_id) {
            match &s.state {
                SocketState::InStoreStream(_) => return Err(Errno::Eisconn),
                SocketState::HostTcp(ht) => {
                    let p = ht.phase.lock().map_err(|_| Errno::Eio)?;
                    return match &*p {
                        HostConnectPhase::Connecting => Ok(false),
                        HostConnectPhase::Connected(_) => Ok(true),
                        HostConnectPhase::Failed(errno) => {
                            let code = *errno;
                            drop(p);
                            if let Ok(mut e) = ht.so_error.lock() {
                                *e = None;
                            }
                            Err(code)
                        }
                    };
                }
                SocketState::Listening(_) => return Err(Errno::Einval),
                SocketState::Datagram { .. } | SocketState::Unconnected => {}
            }
        } else {
            return Err(Errno::Ebadf);
        }

        let (dom, sock_type, ipv6_v6only, client_wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            (s.domain, s.sock_type, s.ipv6_v6only, s.wq.clone())
        };

        if sock_type == SOCK_DGRAM {
            let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
            if let SocketState::Datagram { peer, .. } = &mut s.state {
                *peer = Some(target.clone());
                return Ok(true);
            }
        }

        match target {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Eafnosupport);
                }
                let &listener_id = self
                    .unix_listeners
                    .get(target)
                    .ok_or(Errno::Econnrefused)?;
                let (queue, listener_wq) = match self.sockets.get(&listener_id) {
                    Some(ls_sock) => match &ls_sock.state {
                        SocketState::Listening(ls) => (Arc::clone(&ls.queue), ls_sock.wq.clone()),
                        _ => return Err(Errno::Econnrefused),
                    },
                    None => return Err(Errno::Econnrefused),
                };
                let client_addr = self
                    .sockets
                    .get(&sock_id)
                    .and_then(|s| s.bound_addr.clone())
                    .unwrap_or(GuestSockAddr::UnixUnnamed);
                let server_wq = WaitQueue::new();
                let (ep_client, _unused) = InStoreEndpoint::new_pair(
                    Arc::clone(&self.budget),
                    client_addr.clone(),
                    target.clone(),
                    client_wq.clone(),
                    server_wq.clone(),
                );
                let pair_arc = Arc::clone(&ep_client.pair);
                if let Ok(mut q) = queue.lock() {
                    q.push_back(PendingAccept::InStore {
                        peer_ep_pair: pair_arc,
                        local_addr: target.clone(),
                        peer_addr: client_addr,
                        client_wq: client_wq.clone(),
                        server_wq,
                    });
                }
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.state = SocketState::InStoreStream(ep_client);
                }
                client_wq.notify(POLLOUT | EPOLLWRNORM);
                listener_wq.notify(POLLIN | EPOLLRDNORM);
                let _ = self.wake_tx.send(());
                Ok(true)
            }
            GuestSockAddr::Inet(raw_sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Eafnosupport);
                }
                let sa = normalize_dual_stack_target(*raw_sa, ipv6_v6only);

                if self.config.mode != NetworkMode::Host && is_loopback_inet(sa) {
                    let &listener_id = self
                        .inet_tcp_listeners
                        .get(&sa.port())
                        .ok_or(Errno::Econnrefused)?;
                    let (queue, listener_wq) = match self.sockets.get(&listener_id) {
                        Some(ls_sock) => match &ls_sock.state {
                            SocketState::Listening(ls) => {
                                (Arc::clone(&ls.queue), ls_sock.wq.clone())
                            }
                            _ => return Err(Errno::Econnrefused),
                        },
                        None => return Err(Errno::Econnrefused),
                    };
                    let eph_port = self.alloc_ephemeral_port();
                    let client_sa = GuestSockAddr::Inet(SocketAddr::new(sa.ip(), eph_port));
                    let server_sa = GuestSockAddr::Inet(sa);
                    let server_wq = WaitQueue::new();
                    let (ep_client, _) = InStoreEndpoint::new_pair(
                        Arc::clone(&self.budget),
                        client_sa.clone(),
                        server_sa.clone(),
                        client_wq.clone(),
                        server_wq.clone(),
                    );
                    let pair_arc = Arc::clone(&ep_client.pair);
                    if let Ok(mut q) = queue.lock() {
                        q.push_back(PendingAccept::InStore {
                            peer_ep_pair: pair_arc,
                            local_addr: server_sa,
                            peer_addr: client_sa.clone(),
                            client_wq: client_wq.clone(),
                            server_wq,
                        });
                    }
                    if let Some(s) = self.sockets.get_mut(&sock_id) {
                        s.bound_addr = Some(client_sa);
                        s.state = SocketState::InStoreStream(ep_client);
                    }
                    client_wq.notify(POLLOUT | EPOLLWRNORM);
                    listener_wq.notify(POLLIN | EPOLLRDNORM);
                    let _ = self.wake_tx.send(());
                    return Ok(true);
                }

                if !self.config.mode.allows_external() {
                    return Err(Errno::Eacces);
                }
                let ht = HostTcpSocket::spawn_connect(sa, client_wq, self.wake_tx.clone());
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.state = SocketState::HostTcp(ht);
                }
                Ok(false)
            }
            GuestSockAddr::UnixUnnamed => Err(Errno::Einval),
        }
    }

    /// Attempts a non-blocking `send`/`sendto`. Returns `Ok(None)` if `WouldBlock` (caller suspends if blocking).
    pub fn try_send_socket(
        &mut self,
        sock_id: u64,
        data: &[u8],
        dest_opt: Option<GuestSockAddr>,
        rights_ofds: Vec<u64>,
    ) -> Result<Option<usize>, Errno> {
        let (dom, ipv6_v6only, sock_wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            (s.domain, s.ipv6_v6only, s.wq.clone())
        };

        enum Action {
            InStore(InStoreEndpoint),
            Host(HostTcpSocket),
            Dgram,
        }
        let act = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            match &s.state {
                SocketState::InStoreStream(ep) => Action::InStore(ep.clone()),
                SocketState::HostTcp(ht) => Action::Host(ht.clone()),
                SocketState::Datagram { .. } => Action::Dgram,
                SocketState::Unconnected | SocketState::Listening(_) => return Err(Errno::Enotconn),
            }
        };

        match act {
            Action::InStore(ep) => {
                let n = ep.write_bytes(data, rights_ofds)?;
                let _ = self.wake_tx.send(());
                Ok(Some(n))
            }
            Action::Host(ht) => ht.try_write(data),
            Action::Dgram => {
                let target = {
                    let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
                    let SocketState::Datagram { peer, .. } = &s.state else {
                        return Err(Errno::Einval);
                    };
                    dest_opt
                        .or_else(|| peer.clone())
                        .ok_or(Errno::Edestaddrreq)?
                };

                if self
                    .sockets
                    .get(&sock_id)
                    .and_then(|s| s.bound_addr.as_ref())
                    .is_none()
                    && matches!(dom, AF_INET | AF_INET6)
                {
                    let p = self.alloc_ephemeral_port();
                    let bind_ip = if dom == AF_INET6 {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    };
                    let _ =
                        self.bind_socket(sock_id, GuestSockAddr::Inet(SocketAddr::new(bind_ip, p)))?;
                }

                let sender_addr = self
                    .sockets
                    .get(&sock_id)
                    .and_then(|s| s.bound_addr.clone())
                    .unwrap_or(GuestSockAddr::UnixUnnamed);

                match target {
                    GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                        let dst_q = self
                            .unix_dgrams
                            .get(&target)
                            .cloned()
                            .ok_or(Errno::Econnrefused)?;
                        let reserve_bytes =
                            u64::try_from(data.len().saturating_add(64)).unwrap_or(u64::MAX);
                        let guard = self
                            .budget
                            .try_reserve(reserve_bytes)
                            .map_err(|_| Errno::Enobufs)?;
                        let dst_wq = {
                            let Ok(mut q) = dst_q.lock() else {
                                return Err(Errno::Eio);
                            };
                            if q.packets.len() >= MAX_IN_STORE_DGRAMS {
                                return Ok(None);
                            }
                            q.packets.push_back(InStoreDatagram {
                                payload: data.to_vec(),
                                sender: sender_addr,
                                rights_ofds,
                                _guard: guard,
                            });
                            q.wq.clone()
                        };
                        dst_wq.notify(POLLIN | EPOLLRDNORM);
                        let _ = self.wake_tx.send(());
                        Ok(Some(data.len()))
                    }
                    GuestSockAddr::Inet(raw_sa) => {
                        let sa = normalize_dual_stack_target(raw_sa, ipv6_v6only);
                        if self.config.mode != NetworkMode::Host && is_loopback_inet(sa) {
                            if let Some(dst_q) = self.inet_udp_sockets.get(&sa.port()).cloned() {
                                let local_loop = match sender_addr {
                                    GuestSockAddr::Inet(lsa) => {
                                        GuestSockAddr::Inet(SocketAddr::new(sa.ip(), lsa.port()))
                                    }
                                    other => other,
                                };
                                let reserve_bytes =
                                    u64::try_from(data.len().saturating_add(64))
                                        .unwrap_or(u64::MAX);
                                let guard = self
                                    .budget
                                    .try_reserve(reserve_bytes)
                                    .map_err(|_| Errno::Enobufs)?;
                                let dst_wq = {
                                    let Ok(mut q) = dst_q.lock() else {
                                        return Err(Errno::Eio);
                                    };
                                    q.packets.push_back(InStoreDatagram {
                                        payload: data.to_vec(),
                                        sender: local_loop,
                                        rights_ofds: Vec::new(),
                                        _guard: guard,
                                    });
                                    q.wq.clone()
                                };
                                dst_wq.notify(POLLIN | EPOLLRDNORM);
                                let _ = self.wake_tx.send(());
                            }
                            return Ok(Some(data.len()));
                        }

                        if !self.config.mode.allows_external() {
                            return Err(Errno::Eacces);
                        }

                        let need_udp = self.sockets.get(&sock_id).is_some_and(|s| {
                            matches!(&s.state, SocketState::Datagram { host_udp: None, .. })
                        });
                        if need_udp {
                            let bind_family = match sa {
                                SocketAddr::V6(_) => {
                                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                                }
                                SocketAddr::V4(_) => {
                                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                                }
                            };
                            let host_udp =
                                HostUdpSocket::bind_new(bind_family, sock_wq, self.wake_tx.clone())?;
                            if let Some(s) = self.sockets.get_mut(&sock_id) {
                                if let SocketState::Datagram { host_udp: slot, .. } = &mut s.state {
                                    *slot = Some(host_udp);
                                }
                            }
                        }

                        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
                        if let SocketState::Datagram {
                            host_udp: Some(hu), ..
                        } = &s.state
                        {
                            match hu.try_send_to(data, sa) {
                                Ok(n) => return Ok(Some(n)),
                                Err(Errno::Eagain) => return Ok(None),
                                Err(e) => return Err(e),
                            }
                        }
                        Err(Errno::Eio)
                    }
                    GuestSockAddr::UnixUnnamed => Err(Errno::Einval),
                }
            }
        }
    }

    pub fn try_recv_socket(
        &mut self,
        sock_id: u64,
        max_len: usize,
        flags: i32,
    ) -> Result<SocketRecvOutcome, Errno> {
        let peek = (flags & MSG_PEEK) != 0;
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        match &s.state {
            SocketState::InStoreStream(ep) => {
                let res = ep.try_read(max_len, peek)?;
                Ok(res.map(|(bytes, fds)| (bytes, Some(ep.peer_addr.clone()), fds, false)))
            }
            SocketState::HostTcp(ht) => {
                let res = ht.try_read(max_len, peek)?;
                Ok(res.map(|bytes| (bytes, None, Vec::new(), false)))
            }
            SocketState::Datagram {
                loopback_rx,
                host_udp,
                ..
            } => {
                if let Ok(mut q) = loopback_rx.lock() {
                    if peek {
                        if let Some(front) = q.packets.front() {
                            let truncated = front.payload.len() > max_len;
                            let take = front.payload.len().min(max_len);
                            let out = front.payload.get(..take).unwrap_or(&[]).to_vec();
                            return Ok(Some((
                                out,
                                Some(front.sender.clone()),
                                front.rights_ofds.clone(),
                                truncated,
                            )));
                        }
                    } else if let Some(pkt) = q.packets.pop_front() {
                        let truncated = pkt.payload.len() > max_len;
                        let take = pkt.payload.len().min(max_len);
                        let out = pkt.payload.get(..take).unwrap_or(&[]).to_vec();
                        return Ok(Some((out, Some(pkt.sender), pkt.rights_ofds, truncated)));
                    }
                }
                if let Some(hu) = host_udp {
                    if let Some((bytes, src, truncated)) = hu.try_recv_from(max_len, peek)? {
                        return Ok(Some((
                            bytes,
                            Some(GuestSockAddr::Inet(src)),
                            Vec::new(),
                            truncated,
                        )));
                    }
                }
                Ok(None)
            }
            SocketState::Unconnected | SocketState::Listening(_) => Err(Errno::Enotconn),
        }
    }

    pub fn shutdown_socket(&mut self, sock_id: u64, how: i32) -> Result<(), Errno> {
        if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
            return Err(Errno::Einval);
        }
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        match &s.state {
            SocketState::InStoreStream(ep) => {
                ep.shutdown(how);
                let _ = self.wake_tx.send(());
                Ok(())
            }
            SocketState::HostTcp(ht) => ht.shutdown(how),
            _ => Err(Errno::Enotconn),
        }
    }

    pub fn getsockname(&self, sock_id: u64) -> Result<(u16, GuestSockAddr), Errno> {
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        if let SocketState::HostTcp(ht) = &s.state {
            if let Ok(p) = ht.phase.lock() {
                if let HostConnectPhase::Connected(inner) = &*p {
                    return Ok((s.domain, GuestSockAddr::Inet(inner.local)));
                }
            }
        }
        if let SocketState::InStoreStream(ep) = &s.state {
            return Ok((s.domain, ep.local_addr.clone()));
        }
        if let Some(b) = &s.bound_addr {
            return Ok((s.domain, b.clone()));
        }
        let default = match s.domain {
            AF_UNIX => GuestSockAddr::UnixUnnamed,
            AF_INET6 => GuestSockAddr::Inet(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::UNSPECIFIED,
                0,
                0,
                0,
            ))),
            _ => GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))),
        };
        Ok((s.domain, default))
    }

    pub fn getpeername(&self, sock_id: u64) -> Result<(u16, GuestSockAddr), Errno> {
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        match &s.state {
            SocketState::InStoreStream(ep) => Ok((s.domain, ep.peer_addr.clone())),
            SocketState::HostTcp(ht) => {
                let p = ht.phase.lock().map_err(|_| Errno::Eio)?;
                match &*p {
                    HostConnectPhase::Connected(inner) => {
                        Ok((s.domain, GuestSockAddr::Inet(inner.peer)))
                    }
                    _ => Err(Errno::Enotconn),
                }
            }
            SocketState::Datagram {
                peer: Some(peer), ..
            } => Ok((s.domain, peer.clone())),
            _ => Err(Errno::Enotconn),
        }
    }

    pub fn setsockopt(
        &mut self,
        sock_id: u64,
        level: i32,
        optname: i32,
        optval: &[u8],
    ) -> Result<(), Errno> {
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        let flag = optval
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, i32::from_le_bytes)
            != 0;
        match (level, optname) {
            (IPPROTO_TCP, TCP_FASTOPEN | TCP_FASTOPEN_CONNECT) => Err(Errno::Enoprotoopt),
            (IPPROTO_TCP, TCP_NODELAY) => {
                s.tcp_nodelay = flag;
                if let SocketState::HostTcp(ht) = &s.state {
                    ht.set_nodelay(flag);
                }
                Ok(())
            }
            (IPPROTO_IPV6, IPV6_V6ONLY) => {
                s.ipv6_v6only = flag;
                Ok(())
            }
            (SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT) => {
                s.reuse_addr = flag;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn getsockopt(
        &self,
        sock_id: u64,
        level: i32,
        optname: i32,
        caller_pid: i32,
    ) -> Result<Vec<u8>, Errno> {
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        let val_i32 = |v: i32| v.to_le_bytes().to_vec();
        match (level, optname) {
            (SOL_SOCKET, SO_ERROR) => {
                let err = match &s.state {
                    SocketState::HostTcp(ht) => ht.take_so_error(),
                    SocketState::Datagram {
                        host_udp: Some(hu), ..
                    } => hu
                        .ctrl
                        .take_error()
                        .ok()
                        .flatten()
                        .map_or(0, |e| io_err_to_errno(&e) as i32),
                    _ => 0,
                };
                Ok(val_i32(err))
            }
            (SOL_SOCKET, SO_TYPE) => Ok(val_i32(s.sock_type)),
            (SOL_SOCKET, SO_DOMAIN) => Ok(val_i32(i32::from(s.domain))),
            (SOL_SOCKET, SO_PROTOCOL) => Ok(val_i32(s.protocol)),
            (SOL_SOCKET, SO_ACCEPTCONN) => {
                Ok(val_i32(i32::from(matches!(s.state, SocketState::Listening(_)))))
            }
            (SOL_SOCKET, SO_REUSEADDR) => Ok(val_i32(i32::from(s.reuse_addr))),
            (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => Ok(val_i32(262_144)),
            (SOL_SOCKET, SO_PEERCRED) => {
                let mut ucred = Vec::with_capacity(12);
                ucred.extend_from_slice(&caller_pid.to_le_bytes());
                ucred.extend_from_slice(&0_u32.to_le_bytes());
                ucred.extend_from_slice(&0_u32.to_le_bytes());
                Ok(ucred)
            }
            (IPPROTO_IPV6, IPV6_V6ONLY) => Ok(val_i32(i32::from(s.ipv6_v6only))),
            (IPPROTO_TCP, TCP_NODELAY) => Ok(val_i32(i32::from(s.tcp_nodelay))),
            _ => Ok(val_i32(0)),
        }
    }

    pub fn arm_socket_notifiers(&self, sock_id: u64) {
        if let Some(s) = self.sockets.get(&sock_id) {
            match &s.state {
                SocketState::HostTcp(ht) => ht.arm(),
                SocketState::Datagram {
                    host_udp: Some(hu), ..
                } => hu.arm_read.notify_one(),
                _ => {}
            }
        }
    }

    #[must_use]
    pub fn poll_socket(&self, sock_id: u64) -> u32 {
        let Some(s) = self.sockets.get(&sock_id) else {
            return POLLNVAL;
        };
        match &s.state {
            SocketState::Unconnected => POLLOUT | EPOLLWRNORM,
            SocketState::Listening(ls) => {
                if ls.queue.lock().is_ok_and(|q| !q.is_empty()) {
                    POLLIN | EPOLLRDNORM
                } else {
                    0
                }
            }
            SocketState::InStoreStream(ep) => ep.poll_events(),
            SocketState::HostTcp(ht) => ht.poll_events(),
            SocketState::Datagram {
                loopback_rx,
                host_udp,
                ..
            } => {
                let mut ev = POLLOUT | EPOLLWRNORM;
                if loopback_rx.lock().is_ok_and(|q| !q.packets.is_empty())
                    || host_udp
                        .as_ref()
                        .is_some_and(HostUdpSocket::has_readable_packet)
                {
                    ev |= POLLIN | EPOLLRDNORM;
                }
                ev
            }
        }
    }

    #[must_use]
    pub fn readable_len(&self, sock_id: u64) -> usize {
        let Some(s) = self.sockets.get(&sock_id) else {
            return 0;
        };
        match &s.state {
            SocketState::InStoreStream(ep) => ep.readable_len(),
            SocketState::HostTcp(ht) => ht.readable_len(),
            SocketState::Datagram {
                loopback_rx,
                host_udp,
                ..
            } => {
                if let Some(len) = loopback_rx
                    .lock()
                    .ok()
                    .and_then(|q| q.packets.front().map(|p| p.payload.len()))
                {
                    return len;
                }
                host_udp.as_ref().map_or(0, HostUdpSocket::readable_len)
            }
            _ => 0,
        }
    }

    pub fn close_socket(&mut self, sock_id: u64) -> Vec<u64> {
        let mut orphaned = Vec::new();
        let Some(s) = self.sockets.remove(&sock_id) else {
            return orphaned;
        };
        if let Some(bound) = &s.bound_addr {
            match bound {
                GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                    if self.unix_listeners.get(bound) == Some(&sock_id) {
                        self.unix_listeners.remove(bound);
                    }
                    if s.sock_type == SOCK_DGRAM {
                        self.unix_dgrams.remove(bound);
                    }
                }
                GuestSockAddr::Inet(sa) => {
                    let p = sa.port();
                    if self.inet_tcp_listeners.get(&p) == Some(&sock_id) {
                        self.inet_tcp_listeners.remove(&p);
                    }
                    if s.sock_type == SOCK_DGRAM {
                        self.inet_udp_sockets.remove(&p);
                    }
                }
                GuestSockAddr::UnixUnnamed => {}
            }
        }
        match s.state {
            SocketState::InStoreStream(ep) => {
                orphaned.extend(ep.close_endpoint());
                let _ = self.wake_tx.send(());
            }
            SocketState::HostTcp(ht) => {
                ht.close();
            }
            SocketState::Listening(ls) => {
                for tx in ls.stop_txs {
                    let _ = tx.send(());
                }
            }
            SocketState::Datagram {
                loopback_rx,
                host_udp,
                ..
            } => {
                if let Some(hu) = host_udp {
                    hu.close();
                }
                if let Ok(mut q) = loopback_rx.lock() {
                    while let Some(pkt) = q.packets.pop_front() {
                        orphaned.extend(pkt.rights_ofds);
                    }
                }
            }
            SocketState::Unconnected => {}
        }
        orphaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_store_unix_socketpair_passes_scm_rights_and_loopback_tcp_works() {
        let budget = Arc::new(MemoryBudget::new(64 * 1024 * 1024));
        let (wake_tx, _wake_rx) = mpsc::unbounded_channel();
        let mut net = NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), wake_tx);

        // 1. AF_UNIX socketpair + SCM_RIGHTS fd passing
        let pair_res = net.create_socketpair(i32::from(AF_UNIX), SOCK_STREAM, 0);
        assert!(pair_res.is_ok());
        let (a, b, _, _) = pair_res.unwrap_or((0, 0, false, false));

        // Wire WaitQueue -> EpollReadyState to verify O(1) notification!
        let ep_id = net.create_epoll();
        let ready_state = net
            .epolls
            .get(&ep_id)
            .map(|e| Arc::clone(&e.ready_state))
            .unwrap_or_default();
        if let Some(sb) = net.sockets.get(&b) {
            sb.wq
                .subscribe(ep_id, (4, 99), POLLIN, Arc::clone(&ready_state));
        }
        assert!(ready_state.lock().is_ok_and(|rs| rs.queue.is_empty()));

        let sent = net.try_send_socket(a, b"ping", None, vec![777]);
        assert_eq!(sent, Ok(Some(4)));
        assert!(
            ready_state
                .lock()
                .is_ok_and(|rs| rs.queue.front().copied() == Some((4, 99))),
            "WaitQueue should enqueue (fd, ofd_id) into EpollReadyState in O(1)"
        );

        let recvd = net.try_recv_socket(b, 64, 0);
        assert_eq!(
            recvd,
            Ok(Some((
                b"ping".to_vec(),
                Some(GuestSockAddr::UnixUnnamed),
                vec![777],
                false
            )))
        );

        let _ = net.close_socket(a);
        let _ = net.close_socket(b);

        // 2. In-Store 127.0.0.1 TCP bind + listen + connect + accept + send/recv (zero host sockets!)
        let mut net_isolated = NetSubsystem::new(
            NetworkConfig {
                mode: NetworkMode::None,
                ..NetworkConfig::default()
            },
            Arc::clone(&budget),
            mpsc::unbounded_channel().0,
        );
        let (srv, _, _) = net_isolated
            .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
            .unwrap_or((0, false, false));
        let lo_addr = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            8080,
        )));
        assert_eq!(net_isolated.bind_socket(srv, lo_addr.clone()), Ok(None));
        assert_eq!(net_isolated.listen_socket(srv), Ok(()));

        let (cli, _, _) = net_isolated
            .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
            .unwrap_or((0, false, false));
        assert_eq!(net_isolated.start_or_poll_connect(cli, &lo_addr), Ok(true));

        let accepted = net_isolated.try_accept(srv, 0);
        assert!(matches!(accepted, Ok(Some(_))));
        let peer_sock = accepted.ok().flatten().map_or(0, |t| t.0);

        let tcp_ep_id = net_isolated.create_epoll();
        let tcp_ready = net_isolated
            .epolls
            .get(&tcp_ep_id)
            .map(|e| Arc::clone(&e.ready_state))
            .unwrap_or_default();
        if let Some(ps) = net_isolated.sockets.get(&peer_sock) {
            ps.wq
                .subscribe(tcp_ep_id, (8, 200), POLLIN, Arc::clone(&tcp_ready));
        }

        assert_eq!(
            net_isolated.try_send_socket(cli, b"GET / HTTP/1.0\r\n\r\n", None, Vec::new()),
            Ok(Some(18))
        );
        assert!(
            tcp_ready
                .lock()
                .is_ok_and(|rs| rs.queue.front().copied() == Some((8, 200))),
            "Client send should notify accepted server socket's WaitQueue"
        );
        let got = net_isolated.try_recv_socket(peer_sock, 128, 0);
        assert_eq!(
            got.ok().flatten().map(|t| t.0),
            Some(b"GET / HTTP/1.0\r\n\r\n".to_vec())
        );

        // External IP under NetworkMode::None returns EACCES immediately
        let (ext, _, _) = net_isolated
            .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
            .unwrap_or((0, false, false));
        let ext_addr = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(93, 184, 216, 34),
            80,
        )));
        assert_eq!(
            net_isolated.start_or_poll_connect(ext, &ext_addr),
            Err(Errno::Eacces)
        );

        let _ = net_isolated.close_socket(ext);
        let _ = net_isolated.close_socket(cli);
        let _ = net_isolated.close_socket(peer_sock);
        let _ = net_isolated.close_socket(srv);
        assert_eq!(budget.used(), 0);
    }
}
