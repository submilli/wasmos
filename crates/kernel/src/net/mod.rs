//! Async Linux networking (`AF_UNIX`, `AF_INET`, `AF_INET6`), loopback, host-bridge,
//! `-p host:guest` port publishing, `eventfd`, and gVisor-style `WaitQueue` + O(1)
//! `ready_list` `epoll` (`EPOLLET`, `EPOLLONESHOT`, and level-triggered).

mod addr;
mod host_tcp;
mod host_udp;
mod in_store;
mod netlink;
mod provider;
mod tasks;
#[cfg(test)]
mod host_wake_tests;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use tokio::net::TcpStream;
use wasmos_abi::Errno;

use crate::budget::MemoryBudget;

pub(crate) use self::in_store::{EPHEMERAL_PORT_FIRST, EPHEMERAL_PORT_LAST};
pub use self::addr::{GuestSockAddr, NetworkConfig, NetworkMode, PortMapping};
pub use self::provider::{ConnectTcpFuture, HostNetProvider, TokioHostNet};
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
    SOCK_STREAM, SOL_SOCKET, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_PEERCRED,
    SO_PROTOCOL, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF, SO_TYPE, TCP_FASTOPEN,
    TCP_FASTOPEN_CONNECT, TCP_NODELAY,
};

use self::addr::{
    apply_setsockopt_flags, decode_socket_open, encode_getsockopt_val, normalize_dual_stack_target,
};
use self::host_tcp::HostTcpSocket;
use self::host_udp::{DatagramSocket, DgramEnv};
use self::in_store::{InStoreEndpoint, InStorePendingAccept, InStoreRegistry};
use self::netlink::NetlinkSocket;
use self::provider::spawn_host_tcp_listener;
use self::tasks::SocketTaskHandle;

enum PendingAccept {
    InStore(InStorePendingAccept),
    HostStream { stream: TcpStream, local: SocketAddr, peer: SocketAddr },
}

struct ListenerState {
    queue: Arc<Mutex<VecDeque<PendingAccept>>>,
    _tasks: Vec<SocketTaskHandle>,
}

enum SocketState {
    Unconnected,
    Listening(ListenerState),
    InStoreStream(InStoreEndpoint),
    HostTcp(HostTcpSocket),
    Datagram(DatagramSocket),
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
    pub bound_addr: Option<GuestSockAddr>,
    pub wq: WaitQueue,
    state: SocketState,
}

impl SocketEntry {
    fn new(id: u64, domain: u16, sock_type: i32, protocol: i32, bound_addr: Option<GuestSockAddr>, wq: WaitQueue, state: SocketState) -> Self {
        Self { id, domain, sock_type, protocol, reuse_addr: true, ipv6_v6only: false, tcp_nodelay: true, bound_addr, wq, state }
    }

    fn has_host_event_source(&self) -> bool {
        match &self.state {
            SocketState::HostTcp(_) => true,
            SocketState::Listening(ls) => !ls._tasks.is_empty(),
            SocketState::Datagram(dg) => dg.has_host_udp(),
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
    host_net: Arc<dyn HostNetProvider>,
    tasks: SocketTaskRegistry,
    next_sock_id: u64,
    pub sockets: BTreeMap<u64, SocketEntry>,
    in_store: InStoreRegistry,
    pub epolls: BTreeMap<u64, EpollInstance>,
    next_epoll_id: u64,
    pub eventfds: BTreeMap<u64, EventFdState>,
    next_eventfd_id: u64,
}

impl Drop for NetSubsystem {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

impl NetSubsystem {
    #[must_use]
    pub fn new(config: NetworkConfig, budget: Arc<MemoryBudget>, wakes: NetWakeQueue) -> Self {
        Self::with_host_net(config, budget, wakes, Arc::new(TokioHostNet))
    }

    #[must_use]
    pub fn with_host_net(config: NetworkConfig, budget: Arc<MemoryBudget>, wakes: NetWakeQueue, host_net: Arc<dyn HostNetProvider>) -> Self {
        Self {
            config, budget, wakes, host_net, tasks: SocketTaskRegistry::new(), next_sock_id: 1,
            sockets: BTreeMap::new(), in_store: InStoreRegistry::new(), epolls: BTreeMap::new(),
            next_epoll_id: 1, eventfds: BTreeMap::new(), next_eventfd_id: 1,
        }
    }

    #[must_use]
    pub fn task_registry(&self) -> &SocketTaskRegistry { &self.tasks }

    #[must_use]
    pub fn active_host_socket_tasks(&self) -> usize { self.tasks.active_tasks() }

    fn new_wq(&self) -> WaitQueue { WaitQueue::with_wake_queue(self.wakes.clone()) }

    #[must_use]
    pub fn drain_wakes(&self) -> Vec<(WaitQueue, u32)> { self.wakes.drain() }

    #[must_use]
    pub fn socket_wq(&self, sock_id: u64) -> Option<WaitQueue> {
        self.sockets.get(&sock_id).map(|s| s.wq.clone())
    }

    /// Returns `true` if any active waiter satisfying `pred` can still be woken by an external
    /// host socket event (directly or through a subscribed `epoll` chain). Purely in-OS sockets
    /// (`AF_UNIX` / loopback) are excluded so self-deadlocked local IPC is detected promptly.
    pub fn has_active_waiters(&self, pred: impl Fn(i32) -> bool) -> bool {
        self.sockets
            .values()
            .any(|s| s.has_host_event_source() && s.wq.any_waiter(&pred))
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
        self.epolls.insert(id, EpollInstance::with_wq(id, self.new_wq()));
        id
    }

    pub fn create_socket(&mut self, domain: i32, raw_type: i32, protocol: i32) -> Result<(u64, bool, bool), Errno> {
        let (dom, base_type, nonblock, cloexec) = decode_socket_open(domain, raw_type, false)?;
        let id = self.alloc_sock_id();
        let wq = self.new_wq();
        let state = match (dom, base_type) {
            (AF_NETLINK, _) => SocketState::Netlink(NetlinkSocket::new(protocol, wq.clone())?),
            (_, SOCK_DGRAM) => SocketState::Datagram(DatagramSocket::new(wq.clone())),
            _ => SocketState::Unconnected,
        };
        self.sockets.insert(id, SocketEntry::new(id, dom, base_type, protocol, None, wq, state));
        Ok((id, nonblock, cloexec))
    }

    pub fn create_socketpair(&mut self, domain: i32, raw_type: i32, protocol: i32) -> Result<(u64, u64, bool, bool), Errno> {
        let (_, base_type, nonblock, cloexec) = decode_socket_open(domain, raw_type, true)?;
        let (id_a, _, _) = self.create_socket(domain, base_type, protocol)?;
        let (id_b, _, _) = self.create_socket(domain, base_type, protocol)?;
        let wq_a = self.sockets.get(&id_a).map(|s| s.wq.clone()).ok_or(Errno::Eio)?;
        let wq_b = self.sockets.get(&id_b).map(|s| s.wq.clone()).ok_or(Errno::Eio)?;
        if base_type == SOCK_DGRAM {
            let ((addr_a, da), (addr_b, db)) = DatagramSocket::new_unix_pair(id_a, id_b, wq_a, wq_b, &mut self.in_store);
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
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        let (bound, vfs_path) = match &mut s.state {
            SocketState::Netlink(nl) => (Some(nl.bind(sock_id, addr)?), None),
            SocketState::Datagram(dg) => {
                let mut env = DgramEnv { in_store: &mut self.in_store, budget: &self.budget, config: &self.config, host_net: self.host_net.as_ref(), tasks: &self.tasks };
                dg.bind(s.domain, addr, &s.wq, &mut env)?
            }
            _ => self.in_store.bind_stream_addr(s.domain, addr)?,
        };
        if bound.is_some() {
            s.bound_addr = bound;
        }
        Ok(vfs_path)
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
            None if matches!(dom, AF_INET | AF_INET6) => {
                let b = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, self.in_store.alloc_ephemeral_port())));
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.bound_addr = Some(b.clone());
                }
                b
            }
            None => return Err(Errno::Einval),
        };

        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut tasks = Vec::new();
        match &bound {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                self.in_store.register_unix_listener(bound, sock_id, reuse_addr)?;
            }
            GuestSockAddr::Inet(sa) => {
                self.in_store.register_inet_listener(sa.port(), sock_id, reuse_addr)?;
                for hb in self.config.tcp_host_binds(*sa) {
                    let q_clone = Arc::clone(&queue);
                    let push = move |stream, local, peer| {
                        if let Ok(mut q) = q_clone.lock() {
                            q.push_back(PendingAccept::HostStream { stream, local, peer });
                        }
                    };
                    tasks.push(spawn_host_tcp_listener(self.host_net.as_ref(), hb, listener_wq.clone(), &self.tasks, push)?);
                }
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => return Err(Errno::Einval),
        }
        if let Some(s) = self.sockets.get_mut(&sock_id) {
            s.state = SocketState::Listening(ListenerState { queue, _tasks: tasks });
        }
        Ok(())
    }

    pub fn try_accept(&mut self, listener_sock_id: u64, flags: i32) -> Result<Option<(u64, GuestSockAddr, bool, bool)>, Errno> {
        let (nonblock, cloexec) = ((flags & SOCK_NONBLOCK) != 0, (flags & SOCK_CLOEXEC) != 0);
        let (dom, sock_type, proto, popped) = {
            let s = self.sockets.get(&listener_sock_id).ok_or(Errno::Ebadf)?;
            let SocketState::Listening(ls) = &s.state else { return Err(Errno::Einval) };
            (s.domain, s.sock_type, s.protocol, ls.queue.lock().ok().and_then(|mut q| q.pop_front()))
        };
        let Some(pending) = popped else { return Ok(None) };

        let id = self.alloc_sock_id();
        let (peer_addr, bound_addr, server_wq, state) = match pending {
            PendingAccept::InStore(ins) => {
                let (peer, local, wq, ep) = ins.into_accepted();
                (peer, Some(local), wq, SocketState::InStoreStream(ep))
            }
            PendingAccept::HostStream { stream, local, peer } => {
                let wq = self.new_wq();
                let ht = HostTcpSocket::from_accepted(stream, local, peer, wq.clone(), &self.tasks)?;
                (GuestSockAddr::Inet(peer), Some(GuestSockAddr::Inet(local)), wq, SocketState::HostTcp(ht))
            }
        };
        self.sockets.insert(id, SocketEntry::new(id, dom, sock_type, proto, bound_addr, server_wq, state));
        Ok(Some((id, peer_addr, nonblock, cloexec)))
    }

    fn complete_in_store_connect(&mut self, sock_id: u64, listener_id: u64, client_addr: GuestSockAddr, server_addr: GuestSockAddr, update_bound: bool, client_wq: WaitQueue) -> Result<bool, Errno> {
        let ls_sock = self.sockets.get(&listener_id).ok_or(Errno::Econnrefused)?;
        let SocketState::Listening(ls) = &ls_sock.state else { return Err(Errno::Econnrefused) };
        let (queue, listener_wq) = (Arc::clone(&ls.queue), ls_sock.wq.clone());
        let (ep_client, pending) = InStoreEndpoint::connect_to_listener(Arc::clone(&self.budget), client_addr.clone(), server_addr, client_wq, &listener_wq);
        if let Ok(mut q) = queue.lock() {
            q.push_back(PendingAccept::InStore(pending));
        }
        if let Some(s) = self.sockets.get_mut(&sock_id) {
            if update_bound { s.bound_addr = Some(client_addr); }
            s.state = SocketState::InStoreStream(ep_client);
        }
        Ok(true)
    }

    pub fn start_or_poll_connect(&mut self, sock_id: u64, target: &GuestSockAddr) -> Result<bool, Errno> {
        let (dom, sock_type, ipv6_v6only, client_wq) = {
            let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
            match &s.state {
                SocketState::InStoreStream(_) => return Err(Errno::Eisconn),
                SocketState::HostTcp(ht) => return ht.poll_connect(),
                SocketState::Listening(_) | SocketState::Netlink(_) => return Err(Errno::Einval),
                SocketState::Datagram(_) | SocketState::Unconnected => {}
            }
            (s.domain, s.sock_type, s.ipv6_v6only, s.wq.clone())
        };

        if sock_type == SOCK_DGRAM {
            let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
            if let SocketState::Datagram(dg) = &mut s.state {
                dg.set_peer(target.clone());
                return Ok(true);
            }
        }

        match target {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Eafnosupport);
                }
                let listener_id = self.in_store.unix_listener(target).ok_or(Errno::Econnrefused)?;
                let client_addr = self.sockets.get(&sock_id).and_then(|s| s.bound_addr.clone()).unwrap_or(GuestSockAddr::UnixUnnamed);
                self.complete_in_store_connect(sock_id, listener_id, client_addr, target.clone(), false, client_wq)
            }
            GuestSockAddr::Inet(raw_sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Eafnosupport);
                }
                let sa = normalize_dual_stack_target(*raw_sa, ipv6_v6only);
                if self.config.routes_in_store_loopback(sa) {
                    let listener_id = self.in_store.inet_listener(sa.port()).ok_or(Errno::Econnrefused)?;
                    let client_sa = GuestSockAddr::Inet(SocketAddr::new(sa.ip(), self.in_store.alloc_ephemeral_port()));
                    return self.complete_in_store_connect(sock_id, listener_id, client_sa, GuestSockAddr::Inet(sa), true, client_wq);
                }
                if !self.config.mode.allows_external() {
                    return Err(Errno::Eacces);
                }
                let ht = HostTcpSocket::spawn_connect(self.host_net.as_ref(), sa, client_wq, &self.tasks)?;
                if let Some(s) = self.sockets.get_mut(&sock_id) {
                    s.state = SocketState::HostTcp(ht);
                }
                Ok(false)
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => Err(Errno::Einval),
        }
    }

    pub fn try_send_socket(&mut self, sock_id: u64, data: &[u8], dest_opt: Option<GuestSockAddr>, rights_ofds: Vec<u64>) -> Result<Option<usize>, Errno> {
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        match &mut s.state {
            SocketState::InStoreStream(ep) => Ok(Some(ep.write_bytes(data, rights_ofds)?)),
            SocketState::HostTcp(ht) => ht.try_write(data),
            SocketState::Datagram(dg) => {
                let mut env = DgramEnv { in_store: &mut self.in_store, budget: &self.budget, config: &self.config, host_net: self.host_net.as_ref(), tasks: &self.tasks };
                dg.send((s.domain, s.ipv6_v6only, s.wq.clone()), &mut s.bound_addr, data, dest_opt, rights_ofds, &mut env)
            }
            SocketState::Netlink(nl) => Ok(Some(nl.send(sock_id, data)?)),
            SocketState::Unconnected | SocketState::Listening(_) => Err(Errno::Enotconn),
        }
    }

    pub fn try_recv_socket(&mut self, sock_id: u64, max_len: usize, flags: i32) -> Result<SocketRecvOutcome, Errno> {
        let peek = (flags & MSG_PEEK) != 0;
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        match &s.state {
            SocketState::InStoreStream(ep) => Ok(ep.try_read(max_len, peek)?.map(|(b, fds)| (b, Some(ep.peer_addr().clone()), fds, false))),
            SocketState::HostTcp(ht) => Ok(ht.try_read(max_len, peek)?.map(|b| (b, None, Vec::new(), false))),
            SocketState::Datagram(dg) => dg.try_recv(max_len, peek),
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
            _ => Err(Errno::Enotconn),
        }
    }

    pub fn setsockopt(&mut self, sock_id: u64, level: i32, optname: i32, optval: &[u8]) -> Result<(), Errno> {
        let s = self.sockets.get_mut(&sock_id).ok_or(Errno::Ebadf)?;
        let flags = (&mut s.tcp_nodelay, &mut s.ipv6_v6only, &mut s.reuse_addr);
        if let Some(nodelay) = apply_setsockopt_flags(level, optname, optval, flags)? {
            if let SocketState::HostTcp(ht) = &s.state { ht.set_nodelay(nodelay); }
        }
        Ok(())
    }

    pub fn getsockopt(&self, sock_id: u64, level: i32, optname: i32, caller_pid: i32) -> Result<Vec<u8>, Errno> {
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        if (level, optname) == (SOL_SOCKET, SO_ERROR) {
            let err = match &s.state {
                SocketState::HostTcp(ht) => ht.take_so_error(),
                SocketState::Datagram(dg) => dg.take_so_error(),
                _ => 0,
            };
            return Ok(err.to_le_bytes().to_vec());
        }
        let is_listening = matches!(s.state, SocketState::Listening(_));
        let meta = (s.domain, s.sock_type, s.protocol, is_listening, s.reuse_addr, s.ipv6_v6only, s.tcp_nodelay);
        Ok(encode_getsockopt_val(level, optname, caller_pid, meta))
    }

    pub fn arm_socket_interest(&self, sock_id: u64, mask: u32) {
        if let Some(s) = self.sockets.get(&sock_id) {
            match &s.state {
                SocketState::HostTcp(ht) => ht.arm_interest(mask),
                SocketState::Datagram(dg) => dg.arm_interest(mask),
                _ => {}
            }
        }
    }

    #[must_use]
    pub fn poll_socket(&self, sock_id: u64) -> u32 {
        let Some(s) = self.sockets.get(&sock_id) else { return POLLNVAL };
        match &s.state {
            SocketState::Unconnected => POLLOUT | EPOLLWRNORM,
            SocketState::Listening(ls) => {
                if ls.queue.lock().is_ok_and(|q| !q.is_empty()) { POLLIN | EPOLLRDNORM } else { 0 }
            }
            SocketState::InStoreStream(ep) => ep.poll_events(),
            SocketState::HostTcp(ht) => ht.poll_events(),
            SocketState::Datagram(dg) => dg.poll_events(),
            SocketState::Netlink(nl) => nl.poll_events(),
        }
    }

    #[must_use]
    pub fn readable_len(&self, sock_id: u64) -> usize {
        let Some(s) = self.sockets.get(&sock_id) else { return 0 };
        match &s.state {
            SocketState::InStoreStream(ep) => ep.readable_len(),
            SocketState::HostTcp(ht) => ht.readable_len(),
            SocketState::Datagram(dg) => dg.readable_len(),
            _ => 0,
        }
    }

    pub fn close_socket(&mut self, sock_id: u64) -> Vec<u64> {
        let mut orphaned = Vec::new();
        let Some(s) = self.sockets.remove(&sock_id) else { return orphaned };
        if let Some(bound) = &s.bound_addr {
            self.in_store.unbind(sock_id, s.sock_type, bound);
        }
        s.wq.notify(POLLIN | POLLOUT | POLLERR | POLLHUP | POLLNVAL);
        match s.state {
            SocketState::InStoreStream(ep) => orphaned.extend(ep.close_endpoint()),
            SocketState::HostTcp(ht) => ht.close(),
            SocketState::Listening(ls) => drop(ls),
            SocketState::Datagram(dg) => orphaned.extend(dg.close()),
            SocketState::Unconnected | SocketState::Netlink(_) => {}
        }
        orphaned
    }
}
