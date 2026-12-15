//! Async Linux networking (`AF_UNIX`, `AF_INET`, `AF_INET6`), loopback, host-bridge,
//! `-p host:guest` port publishing, `eventfd`, and gVisor-style `WaitQueue` + O(1)
//! `ready_list` `epoll` (`EPOLLET`, `EPOLLONESHOT`, and level-triggered).

mod accept_queue;
mod addr;
mod connect;
mod datagram;
mod echo;
mod err_queue;
mod host_net;
mod host_notify;
mod host_tcp;
mod host_udp;
mod icmp;
mod icmp_error;
mod icmp_route;
mod ip_opts;
mod in_store;
mod in_store_dgram;
mod link;
mod mem_host_net;
mod mem_host_net_sock;
mod netlink;
mod netlink_link;
mod policy;
mod policy_parse;
mod sockopt;
mod tasks;
#[cfg(test)]
mod echo_tests;
#[cfg(test)]
mod icmp_route_tests;
#[cfg(test)]
mod host_bounds_tests;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod regression_tests;
#[cfg(test)]
mod reset_tests;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::wire::Linger;

use crate::budget::{BudgetGuard, MemoryBudget};

pub(crate) use self::in_store::{EPHEMERAL_PORT_FIRST, EPHEMERAL_PORT_LAST};
pub use self::addr::{GuestSockAddr, NetNamespace, NetworkConfig, PortMapping};
pub use self::connect::ConnectStep;
pub use self::host_net::{
    AcceptedTcp, ConnectTcpFuture, EchoReply, HostEchoSocket, HostFuture, HostInterest, HostNet, HostReady,
    HostTcpListener, HostTcpStream, HostUdpSocket, IcmpError, MAX_QUOTED, NoHostNet,
};
pub use self::icmp_error::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP, Quoted, encode_error, parse_error};
pub use self::icmp_route::ErrQueueRead;
pub use self::icmp::{ECHO_HEADER, Echo, EchoKind, MAX_ECHO_MESSAGE, checksum as icmp_checksum, strip_ipv4_header};
pub use self::link::{LINK_INDEX, LINK_MTU, LINK_NAME, NetLink};
pub use self::mem_host_net::{MemHostNet, MemNetOp, SentDatagram};
pub use self::mem_host_net_sock::MemTcpPeer;
pub use self::policy::{IpNet, NetDirection, NetPolicy, NetProto, NetRule, NetTarget};
pub use self::tasks::SocketTaskRegistry;
pub use crate::event::{
    EpollInstance, EpollReadyState, EpollReg, EventFdState, NetWakeQueue, WaitQueue,
};
pub use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_NETLINK, AF_UNIX, AF_UNSPEC, EPOLLONESHOT, EPOLLRDHUP, EPOLLRDNORM,
    EPOLLWRNORM, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLET, IPPROTO_IP, IPPROTO_IPV6,
    IPPROTO_TCP, IPPROTO_UDP, IPV6_V6ONLY, MSG_CMSG_CLOEXEC, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK,
    MSG_TRUNC, MSG_WAITALL, NETLINK_ROUTE, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI,
    SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_SEQPACKET,
    SOCK_STREAM, SOL_SOCKET, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_LINGER, SO_PEERCRED,
    SO_PROTOCOL, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE, TCP_FASTOPEN,
    TCP_FASTOPEN_CONNECT, TCP_NODELAY,
};

use self::accept_queue::AcceptQueue;
use self::addr::decode_socket_open;
use self::datagram::{DatagramSocket, DgramEnv};
use self::echo::{EchoEnv, EchoSocket, Sent, echo_kind};
use self::host_udp::HostSockEnv;
use self::ip_opts::IpOpts;
use self::host_tcp::HostTcpSocket;
use self::in_store::{InStoreEndpoint, InStoreRegistry};
use self::netlink::NetlinkSocket;
use self::tasks::SocketTaskHandle;

struct ListenerState {
    queue: Arc<AcceptQueue>,
    /// The accept loops of the host listeners behind this socket, and what each is charged.
    _tasks: Vec<SocketTaskHandle>,
    _charges: Vec<BudgetGuard>,
}

impl Drop for ListenerState {
    fn drop(&mut self) {
        self.queue.close();
    }
}

enum SocketState {
    Unconnected,
    Listening(ListenerState),
    InStoreStream(InStoreEndpoint),
    HostTcp(HostTcpSocket),
    Datagram(DatagramSocket),
    Echo(EchoSocket),
    Netlink(NetlinkSocket),
}

pub struct SocketEntry {
    pub id: u64,
    pub domain: u16,
    pub sock_type: i32,
    pub protocol: i32,
    pub reuse_addr: bool,
    pub ipv6_v6only: bool,
    pub tcp_nodelay: bool,
    pub linger: Linger,
    pub bound_addr: Option<GuestSockAddr>,
    pub wq: WaitQueue,
    ip: IpOpts,
    state: SocketState,
    /// What the socket is charged for existing (`charge.rs`), beside what it queues.
    _charge: BudgetGuard,
}

impl SocketEntry {
    #[allow(clippy::too_many_arguments)]
    fn new(id: u64, domain: u16, sock_type: i32, protocol: i32, bound_addr: Option<GuestSockAddr>, wq: WaitQueue, state: SocketState, charge: BudgetGuard) -> Self {
        Self { id, domain, sock_type, protocol, reuse_addr: true, ipv6_v6only: false, tcp_nodelay: true, linger: Linger::default(), bound_addr, wq, ip: IpOpts::default(), state, _charge: charge }
    }

    pub(super) const fn linger_zero(&self) -> bool {
        self.linger.l_onoff != 0 && self.linger.l_linger == 0
    }

    fn has_host_event_source(&self) -> bool {
        match &self.state {
            SocketState::HostTcp(_) => true,
            SocketState::Listening(ls) => !ls._tasks.is_empty(),
            SocketState::Datagram(dg) => dg.has_host_udp(),
            SocketState::Echo(e) => e.has_host_socket(),
            SocketState::Unconnected | SocketState::InStoreStream(_) | SocketState::Netlink(_) => false,
        }
    }
}

/// Return payload from [`NetSubsystem::try_recv_socket`]: `(bytes, peer_addr, rights_ofds, msg_trunc)`.
pub type SocketRecvOutcome = Option<(Vec<u8>, Option<GuestSockAddr>, Vec<u64>, bool)>;

/// Per-OS networking, `epoll`, and `eventfd` manager inside `KernelState`.
pub struct NetSubsystem {
    pub config: NetworkConfig,
    budget: Arc<MemoryBudget>,
    wakes: NetWakeQueue,
    host_net: Arc<dyn HostNet>,
    tasks: SocketTaskRegistry,
    next_sock_id: u64,
    pub sockets: BTreeMap<u64, SocketEntry>,
    in_store: InStoreRegistry,
    pub epolls: BTreeMap<u64, EpollInstance>,
    next_epoll_id: u64,
    pub eventfds: BTreeMap<u64, EventFdState>,
    next_eventfd_id: u64,
    /// The wait queue every raw ICMP socket of the OS waits on (`icmp_route.rs`), and how
    /// many there are.
    raw_wq: WaitQueue,
    raw_icmp: usize,
}

impl Drop for NetSubsystem {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

impl NetSubsystem {
    /// A network with no host behind it: whatever the policy allows, nothing leaves the OS.
    #[must_use]
    pub fn new(config: NetworkConfig, budget: Arc<MemoryBudget>, wakes: NetWakeQueue) -> Self {
        Self::with_host_net(config, budget, wakes, Arc::new(NoHostNet))
    }

    #[must_use]
    pub fn with_host_net(config: NetworkConfig, budget: Arc<MemoryBudget>, wakes: NetWakeQueue, host_net: Arc<dyn HostNet>) -> Self {
        let raw_wq = WaitQueue::with_wake_queue(wakes.clone());
        Self {
            config, budget, wakes, host_net, tasks: SocketTaskRegistry::new(), next_sock_id: 1,
            sockets: BTreeMap::new(), in_store: InStoreRegistry::new(), epolls: BTreeMap::new(),
            next_epoll_id: 1, eventfds: BTreeMap::new(), next_eventfd_id: 1, raw_wq, raw_icmp: 0,
        }
    }

    #[must_use]
    pub fn task_registry(&self) -> &SocketTaskRegistry { &self.tasks }

    #[must_use]
    pub fn active_host_socket_tasks(&self) -> usize { self.tasks.active_tasks() }

    /// Whether the OS's policy lets an operation reach the host (`docs/arch.md` §12.6).
    fn allows(&self, direction: NetDirection, proto: NetProto, addr: SocketAddr) -> bool {
        self.config.policy.allows(direction, proto, addr, self.host_net.as_ref())
    }

    /// Whether the guest may send to `addr`, outside the OS: a member of its network or the
    /// gateway, which membership grants, or what the policy lets it reach.
    fn reach(&self, proto: NetProto, addr: SocketAddr) -> Result<(), Errno> {
        self.config.reach(addr, || self.allows(NetDirection::Outbound, proto, addr))
    }

    fn may_reach(&self, proto: NetProto, addr: SocketAddr) -> bool {
        self.reach(proto, addr).is_ok()
    }

    fn new_wq(&self) -> WaitQueue { WaitQueue::with_wake_queue(self.wakes.clone()) }

    /// The OS's address on its network, if it is on one.
    fn own_v4(&self) -> Option<Ipv4Addr> { self.config.link().map(NetLink::addr) }

    #[must_use]
    pub fn drain_wakes(&self) -> Vec<(WaitQueue, u32)> { self.wakes.drain() }

    /// Where wake-ups from outside the kernel lock wait to be delivered under it.
    #[must_use]
    pub fn wake_queue(&self) -> &NetWakeQueue { &self.wakes }

    #[must_use]
    pub fn socket_wq(&self, sock_id: u64) -> Option<WaitQueue> {
        self.sockets.get(&sock_id).map(|s| s.wq.clone())
    }

    /// Returns `true` if any active waiter satisfying `pred` can still be woken by an external
    /// host socket event (directly or through a subscribed `epoll` chain). Purely in-OS sockets
    /// (`AF_UNIX` / loopback) are excluded so self-deadlocked local IPC is detected promptly.
    pub fn has_active_waiters(&self, pred: impl Fn(i32) -> bool) -> bool {
        let raw_fed = self.raw_has_sources();
        self.sockets
            .values()
            .any(|s| (s.has_host_event_source() || (raw_fed && self.is_raw_icmp(s.id))) && s.wq.any_waiter(&pred))
    }

    fn alloc_sock_id(&mut self) -> u64 {
        let id = self.next_sock_id;
        self.next_sock_id = self.next_sock_id.saturating_add(1);
        id
    }

    pub fn create_eventfd(&mut self, initval: u32, semaphore: bool) -> u64 {
        let id = self.next_eventfd_id;
        self.next_eventfd_id = self.next_eventfd_id.saturating_add(1);
        self.eventfds.insert(id, EventFdState { counter: u64::from(initval), semaphore, wq: self.new_wq() });
        id
    }

    pub fn create_epoll(&mut self) -> u64 {
        let id = self.next_epoll_id;
        self.next_epoll_id = self.next_epoll_id.saturating_add(1);
        self.epolls.insert(id, EpollInstance::charged(id, self.new_wq(), &self.budget));
        id
    }

    pub fn create_socket(&mut self, domain: i32, raw_type: i32, protocol: i32) -> Result<(u64, bool, bool), Errno> {
        let (dom, base_type, nonblock, cloexec) = decode_socket_open(domain, raw_type, false)?;
        let echo = echo_kind(dom, base_type, protocol)?;
        let charge = self.charge_socket()?;
        let id = self.alloc_sock_id();
        let raw = echo == Some(true);
        // The raw ICMP sockets of the OS read what every socket's ICMP brings, on one queue.
        let wq = if raw { self.raw_wq.clone() } else { self.new_wq() };
        let state = match (dom, base_type) {
            _ if echo.is_some() => SocketState::Echo(EchoSocket::new(id, dom == AF_INET6, raw, &self.budget)),
            (AF_NETLINK, _) => SocketState::Netlink(NetlinkSocket::new(protocol, wq.clone(), &self.budget, self.config.link().copied())?),
            (_, SOCK_DGRAM) => SocketState::Datagram(DatagramSocket::new(wq.clone(), &self.budget)),
            _ => SocketState::Unconnected,
        };
        if raw {
            self.raw_icmp = self.raw_icmp.saturating_add(1);
            for s in self.sockets.values_mut() {
                if let SocketState::Datagram(dg) = &mut s.state {
                    // A host that cannot keep a socket's errors brings the raw socket none of them.
                    let _ = dg.sync_host(&s.ip, true);
                }
            }
        }
        self.sockets.insert(id, SocketEntry::new(id, dom, base_type, protocol, None, wq, state, charge));
        Ok((id, nonblock, cloexec))
    }

    pub fn create_socketpair(&mut self, domain: i32, raw_type: i32, protocol: i32) -> Result<(u64, u64, bool, bool), Errno> {
        let (_, base_type, nonblock, cloexec) = decode_socket_open(domain, raw_type, true)?;
        let (id_a, _, _) = self.create_socket(domain, base_type, protocol)?;
        let (id_b, _, _) = self.create_socket(domain, base_type, protocol).inspect_err(|_| {
            self.sockets.remove(&id_a);
        })?;
        let wq_a = self.sockets.get(&id_a).map(|s| s.wq.clone()).ok_or(Errno::Eio)?;
        let wq_b = self.sockets.get(&id_b).map(|s| s.wq.clone()).ok_or(Errno::Eio)?;
        if base_type == SOCK_DGRAM {
            let ((addr_a, da), (addr_b, db)) = DatagramSocket::new_unix_pair((id_a, id_b), wq_a, wq_b, &mut self.in_store, &self.budget);
            if let Some(sa) = self.sockets.get_mut(&id_a) { (sa.bound_addr, sa.state) = (Some(addr_a), SocketState::Datagram(da)); }
            if let Some(sb) = self.sockets.get_mut(&id_b) { (sb.bound_addr, sb.state) = (Some(addr_b), SocketState::Datagram(db)); }
        } else {
            let u = GuestSockAddr::UnixUnnamed;
            let (ep_a, ep_b) = InStoreEndpoint::new_pair(Arc::clone(&self.budget), u.clone(), u, wq_a, wq_b);
            if let Some(sa) = self.sockets.get_mut(&id_a) { sa.state = SocketState::InStoreStream(ep_a); }
            if let Some(sb) = self.sockets.get_mut(&id_b) { sb.state = SocketState::InStoreStream(ep_b); }
        }
        Ok((id_a, id_b, nonblock, cloexec))
    }

    pub fn bind_socket(&mut self, sock_id: u64, addr: GuestSockAddr) -> Result<Option<String>, Errno> {
        let raws = self.raw_icmp > 0;
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        let (bound, vfs_path) = match &mut s.state {
            SocketState::Netlink(nl) => (Some(nl.bind(sock_id, addr)?), None),
            SocketState::Echo(e) => (Some(e.bind(&addr, &self.config)?), None),
            SocketState::Datagram(dg) => {
                let mut env = DgramEnv { in_store: &mut self.in_store, budget: &self.budget, config: &self.config, host_net: self.host_net.as_ref(), tasks: &self.tasks, raw_wq: &self.raw_wq, ip: s.ip, raws, unreachable: None };
                dg.bind((s.domain, s.ipv6_v6only), addr, &s.wq, &mut env)?
            }
            _ => self.in_store.bind_stream_addr(s.domain, s.ipv6_v6only, addr)?,
        };
        if bound.is_some() {
            s.bound_addr = bound;
        }
        Ok(vfs_path)
    }

    pub fn try_send_socket(&mut self, sock_id: u64, data: &[u8], dest_opt: Option<GuestSockAddr>, rights_ofds: Vec<u64>) -> Result<Option<usize>, Errno> {
        self.take_in_icmp(sock_id);
        let raws = self.raw_icmp > 0;
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        // Descriptors travel only between `AF_UNIX` sockets. Elsewhere the control message is
        // refused, as Linux refuses it, and the caller keeps its references.
        if !rights_ofds.is_empty() && s.domain != AF_UNIX {
            return Err(Errno::Einval);
        }
        match &mut s.state {
            SocketState::InStoreStream(ep) => ep.write_bytes(data, rights_ofds),
            SocketState::HostTcp(ht) => ht.try_write(data),
            SocketState::Datagram(dg) => {
                let mut env = DgramEnv { in_store: &mut self.in_store, budget: &self.budget, config: &self.config, host_net: self.host_net.as_ref(), tasks: &self.tasks, raw_wq: &self.raw_wq, ip: s.ip, raws, unreachable: None };
                let sent = dg.send((s.domain, s.ipv6_v6only, s.wq.clone()), &mut s.bound_addr, data, dest_opt, rights_ofds, &mut env)?;
                if let Some(err) = env.unreachable.take() {
                    self.deliver_error(sock_id, &err);
                }
                Ok(sent)
            }
            SocketState::Echo(e) => {
                let host = HostSockEnv { host_net: self.host_net.as_ref(), tasks: &self.tasks, budget: &self.budget, raw_wq: &self.raw_wq };
                let env = EchoEnv { host, config: &self.config, ip: s.ip };
                match e.send(data, dest_opt.as_ref(), &mut s.bound_addr, &s.wq, &env)? {
                    Sent::Out(sent) => Ok(sent),
                    Sent::Here(len, reply) => self.deliver_reply(sock_id, &reply).map(|()| Some(len)),
                }
            }
            SocketState::Netlink(nl) => Ok(Some(nl.send(sock_id, data)?)),
            SocketState::Unconnected | SocketState::Listening(_) => Err(Errno::Enotconn),
        }
    }

    pub fn try_recv_socket(&mut self, sock_id: u64, max_len: usize, flags: i32) -> Result<SocketRecvOutcome, Errno> {
        let peek = (flags & MSG_PEEK) != 0;
        self.take_in_icmp(sock_id);
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        let admit = |src| self.may_reach(NetProto::Udp, src);
        match &s.state {
            SocketState::InStoreStream(ep) => Ok(ep.try_read(max_len, peek)?.map(|(b, fds)| (b, Some(ep.peer_addr().clone()), fds, false))),
            SocketState::HostTcp(ht) => Ok(ht.try_read(max_len, peek)?.map(|b| (b, None, Vec::new(), false))),
            SocketState::Datagram(dg) => dg.try_recv(max_len, peek, &admit),
            SocketState::Echo(e) => e.try_recv(max_len, peek, self.own_v4()),
            SocketState::Netlink(nl) => nl.try_recv(max_len, peek),
            SocketState::Unconnected | SocketState::Listening(_) => Err(Errno::Enotconn),
        }
    }

    pub fn shutdown_socket(&mut self, sock_id: u64, how: i32) -> Result<(), Errno> {
        if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) { return Err(Errno::Einval); }
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        match &s.state {
            SocketState::InStoreStream(ep) => { ep.shutdown(how); Ok(()) }
            SocketState::HostTcp(ht) => ht.shutdown(how),
            _ => Err(Errno::Enotconn),
        }
    }

    pub fn getsockname(&self, sock_id: u64) -> Result<(u16, GuestSockAddr), Errno> {
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        let addr = match &s.state {
            SocketState::HostTcp(ht) if ht.local_addr().is_some() => {
                GuestSockAddr::Inet(ht.local_addr().unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))))
            }
            SocketState::InStoreStream(ep) => ep.local_addr().clone(),
            _ => s.bound_addr.clone().unwrap_or_else(|| GuestSockAddr::unspecified_for_domain(s.domain, 0)),
        };
        Ok((s.domain, addr))
    }

    pub fn getpeername(&self, sock_id: u64) -> Result<(u16, GuestSockAddr), Errno> {
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        match &s.state {
            SocketState::InStoreStream(ep) => Ok((s.domain, ep.peer_addr().clone())),
            SocketState::HostTcp(ht) => Ok((s.domain, GuestSockAddr::Inet(ht.peer_addr()?))),
            SocketState::Datagram(dg) => dg.peer().cloned().map(|p| (s.domain, p)).ok_or(Errno::Enotconn),
            SocketState::Echo(e) => e.peer().map(|ip| (s.domain, GuestSockAddr::Inet(SocketAddr::new(ip, 0)))).ok_or(Errno::Enotconn),
            _ => Err(Errno::Enotconn),
        }
    }

    pub fn arm_socket_interest(&self, sock_id: u64, mask: u32) {
        if self.is_raw_icmp(sock_id) {
            self.arm_for_raw();
        }
        if let Some(s) = self.sockets.get(&sock_id) {
            match &s.state {
                SocketState::HostTcp(ht) => ht.arm_interest(mask),
                SocketState::Datagram(dg) => dg.arm_interest(mask),
                SocketState::Echo(e) => e.arm_interest(mask),
                _ => {}
            }
        }
    }

    #[must_use]
    pub fn poll_socket(&self, sock_id: u64) -> u32 {
        self.take_in_icmp(sock_id);
        let Some(s) = self.sockets.get(&sock_id) else { return POLLNVAL };
        let admit = |src| self.may_reach(NetProto::Udp, src);
        match &s.state {
            SocketState::Unconnected => POLLOUT | EPOLLWRNORM,
            SocketState::Listening(ls) => {
                if ls.queue.is_empty() { 0 } else { POLLIN | EPOLLRDNORM }
            }
            SocketState::InStoreStream(ep) => ep.poll_events(),
            SocketState::HostTcp(ht) => ht.poll_events(),
            SocketState::Datagram(dg) => dg.poll_events(&admit),
            SocketState::Echo(e) => e.poll_events(),
            SocketState::Netlink(nl) => nl.poll_events(),
        }
    }

    #[must_use]
    pub fn readable_len(&self, sock_id: u64) -> usize {
        let Some(s) = self.sockets.get(&sock_id) else { return 0 };
        let admit = |src| self.may_reach(NetProto::Udp, src);
        match &s.state {
            SocketState::InStoreStream(ep) => ep.readable_len(),
            SocketState::HostTcp(ht) => ht.readable_len(),
            SocketState::Datagram(dg) => dg.readable_len(&admit),
            SocketState::Echo(e) => e.readable_len(self.own_v4()),
            _ => 0,
        }
    }

    pub fn close_socket(&mut self, sock_id: u64) -> Vec<u64> {
        let mut orphaned = Vec::new();
        let Some(s) = self.sockets.remove(&sock_id) else { return orphaned };
        if matches!(&s.state, SocketState::Echo(e) if e.is_raw()) {
            self.raw_icmp = self.raw_icmp.saturating_sub(1);
        }
        // An echo socket's port is its identifier, not a port of the OS's.
        if let (Some(bound), false) = (&s.bound_addr, matches!(s.state, SocketState::Echo(_))) {
            self.in_store.unbind(sock_id, s.sock_type, bound);
        }
        let linger_zero = s.linger_zero();
        s.wq.notify(POLLIN | POLLOUT | POLLERR | POLLHUP | POLLNVAL);
        match s.state {
            SocketState::InStoreStream(ep) => orphaned.extend(ep.close_endpoint(linger_zero)),
            SocketState::HostTcp(ht) => ht.close(),
            SocketState::Listening(ls) => drop(ls),
            SocketState::Datagram(dg) => orphaned.extend(dg.close()),
            SocketState::Unconnected | SocketState::Echo(_) | SocketState::Netlink(_) => {}
        }
        orphaned
    }
}
