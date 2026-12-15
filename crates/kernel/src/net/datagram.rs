//! [`DatagramSocket`]: one `SOCK_DGRAM` socket, which is a queue inside the OS (`AF_UNIX`,
//! loopback) and, once it reaches the host, a host UDP socket as well.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{AF_INET, AF_INET6, AF_UNIX, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLIN, POLLOUT};

use crate::budget::MemoryBudget;
use crate::event::WaitQueue;

use super::SocketRecvOutcome;
use super::addr::{GuestSockAddr, NetNamespace, NetworkConfig, normalize_dual_stack_target};
use super::err_queue::ErrQueue;
use super::host_net::{HostNet, IcmpError};
use super::host_udp::{HostSockEnv, HostUdp};
use super::ip_opts::IpOpts;
use super::in_store::InStoreRegistry;
use super::in_store_dgram::InStoreDgramQueue;
use super::policy::{NetDirection, NetProto};
use super::tasks::SocketTaskRegistry;

/// Borrowed subsystem environment passed into [`DatagramSocket`] operations: the socket's IP
/// options, and whether the OS has raw ICMP sockets, which read every ICMP error. A send to a
/// port of the OS nobody has leaves the error it causes in `unreachable`.
pub(super) struct DgramEnv<'a> {
    pub(super) in_store: &'a mut InStoreRegistry,
    pub(super) budget: &'a Arc<MemoryBudget>,
    pub(super) config: &'a NetworkConfig,
    pub(super) host_net: &'a dyn HostNet,
    pub(super) tasks: &'a SocketTaskRegistry,
    pub(super) raw_wq: &'a WaitQueue,
    pub(super) ip: IpOpts,
    pub(super) raws: bool,
    pub(super) unreachable: Option<IcmpError>,
}

impl DgramEnv<'_> {
    fn host(&self) -> HostSockEnv<'_> {
        HostSockEnv { host_net: self.host_net, tasks: self.tasks, budget: self.budget, raw_wq: self.raw_wq }
    }

    /// What a host socket of the family of `v6` is given: its time to live, and whether it
    /// keeps its ICMP errors, which a connected socket is told of as well.
    fn host_opts(&self, v6: bool, connected: bool) -> (u8, bool) {
        (self.ip.ttl(v6), self.ip.wants_errors() || self.raws || connected)
    }

    fn allows(&self, direction: NetDirection, addr: SocketAddr) -> bool {
        self.config.policy.allows(direction, NetProto::Udp, addr, self.host_net)
    }

    /// Whether the guest may send to `addr`, outside the OS: on its network, which
    /// membership grants, or where the policy lets it.
    fn reach(&self, addr: SocketAddr) -> Result<(), Errno> {
        self.config.reach(addr, || self.allows(NetDirection::Outbound, addr))
    }
}

/// Where a datagram goes.
enum Route {
    /// To an `AF_UNIX` socket of the OS.
    Unix,
    /// To a socket of the OS by loopback.
    Own(SocketAddr),
    /// Out through the host: to where the policy allowed, or to the OS's network.
    Host(SocketAddr),
}

/// Unified `SOCK_DGRAM` state combining in-Store `AF_UNIX`/loopback queue and optional host UDP.
pub(super) struct DatagramSocket {
    loopback_rx: Arc<Mutex<InStoreDgramQueue>>,
    host_udp: Option<HostUdp>,
    peer: Option<GuestSockAddr>,
    errors: ErrQueue,
}

impl DatagramSocket {
    pub(super) fn new(wq: WaitQueue, budget: &Arc<MemoryBudget>) -> Self {
        Self {
            loopback_rx: InStoreDgramQueue::new_shared(wq),
            host_udp: None,
            peer: None,
            errors: ErrQueue::new(budget),
        }
    }

    pub(super) const fn has_host_udp(&self) -> bool {
        self.host_udp.is_some()
    }

    pub(super) const fn host_udp(&self) -> Option<&HostUdp> {
        self.host_udp.as_ref()
    }

    pub(super) const fn errors(&self) -> &ErrQueue {
        &self.errors
    }

    /// Gives the host socket, if there is one, the time to live and the watch of `ip`.
    pub(super) fn sync_host(&mut self, ip: &IpOpts, raws: bool) -> Result<(), Errno> {
        match &mut self.host_udp {
            Some(hu) => {
                let v6 = hu.local_addr.is_ipv6();
                hu.sync(ip.ttl(v6), ip.wants_errors() || raws || self.peer.is_some())
            }
            None => Ok(()),
        }
    }

    pub(super) fn new_unix_pair(
        (id_a, id_b): (u64, u64),
        wq_a: WaitQueue,
        wq_b: WaitQueue,
        in_store: &mut InStoreRegistry,
        budget: &Arc<MemoryBudget>,
    ) -> ((GuestSockAddr, Self), (GuestSockAddr, Self)) {
        let addr_a = GuestSockAddr::UnixAbstract(format!("socketpair:{id_a}").into_bytes());
        let addr_b = GuestSockAddr::UnixAbstract(format!("socketpair:{id_b}").into_bytes());
        let qa = InStoreDgramQueue::new_shared(wq_a);
        let qb = InStoreDgramQueue::new_shared(wq_b);
        in_store.register_unix_dgram(addr_a.clone(), Arc::clone(&qa));
        in_store.register_unix_dgram(addr_b.clone(), Arc::clone(&qb));
        let da = Self {
            loopback_rx: qa,
            host_udp: None,
            peer: Some(addr_b.clone()),
            errors: ErrQueue::new(budget),
        };
        let db = Self {
            loopback_rx: qb,
            host_udp: None,
            peer: Some(addr_a.clone()),
            errors: ErrQueue::new(budget),
        };
        ((addr_a, da), (addr_b, db))
    }

    pub(super) fn bind(
        &mut self,
        (dom, ipv6_v6only): (u16, bool),
        addr: GuestSockAddr,
        wq: &WaitQueue,
        env: &mut DgramEnv<'_>,
    ) -> Result<(Option<GuestSockAddr>, Option<String>), Errno> {
        match addr {
            GuestSockAddr::UnixUnnamed => Ok((None, None)),
            GuestSockAddr::Netlink { .. } => Err(Errno::Eafnosupport),
            GuestSockAddr::UnixPath(ref p) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                let vfs = p.clone();
                env.in_store
                    .register_unix_dgram(addr.clone(), Arc::clone(&self.loopback_rx));
                Ok((Some(addr), Some(vfs)))
            }
            GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                env.in_store.check_unix_abstract_free(&addr)?;
                env.in_store
                    .register_unix_dgram(addr.clone(), Arc::clone(&self.loopback_rx));
                Ok((Some(addr), None))
            }
            GuestSockAddr::Inet(sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Einval);
                }
                let bound = self.bind_inet(sa, dom == AF_INET6 && ipv6_v6only, wq, env)?;
                Ok((Some(bound), None))
            }
        }
    }

    /// `bind` to an address the guest chose. In the host's namespace that is an address of
    /// the host, which the policy has to allow; in the OS's own it is a port inside the OS,
    /// and a host socket as well where the embedder published that port or where the OS is
    /// on a network. The socket on the network takes datagrams from the members and, from
    /// outside, only from where the guest may send.
    fn bind_inet(
        &mut self,
        mut sa: SocketAddr,
        ipv6_v6only: bool,
        wq: &WaitQueue,
        env: &mut DgramEnv<'_>,
    ) -> Result<GuestSockAddr, Errno> {
        if env.config.namespace == NetNamespace::Host {
            if !env.allows(NetDirection::Inbound, sa) {
                return Err(Errno::Eacces);
            }
            let hu = HostUdp::bind_new(&env.host(), sa, true, wq.clone())?;
            sa.set_port(hu.local_addr.port());
            self.host_udp = Some(hu);
        } else {
            if sa.port() == 0 {
                sa.set_port(env.in_store.alloc_ephemeral_port());
            }
            for pm in &env.config.published_ports {
                if pm.udp && pm.guest_port == sa.port() {
                    let at = SocketAddr::new(pm.host_ip, pm.host_port);
                    self.host_udp = Some(HostUdp::bind_new(&env.host(), at, true, wq.clone())?);
                }
            }
            if let (None, Some(at)) = (&self.host_udp, env.config.link_bind(sa, ipv6_v6only)) {
                self.host_udp = Some(HostUdp::bind_new(&env.host(), at, false, wq.clone())?);
            }
        }
        self.sync_host(&env.ip, env.raws)?;
        env.in_store
            .register_inet_udp(sa.port(), Arc::clone(&self.loopback_rx));
        Ok(GuestSockAddr::Inet(sa))
    }

    /// The address a socket gets when it sends before it was bound: any free port. This asks
    /// nothing of the policy, and the host socket behind it takes datagrams only from where
    /// the guest may send.
    fn autobind(&mut self, dom: u16, wq: &WaitQueue, env: &mut DgramEnv<'_>) -> Result<GuestSockAddr, Errno> {
        let GuestSockAddr::Inet(mut sa) = GuestSockAddr::unspecified_for_domain(dom, 0) else {
            return Err(Errno::Einval);
        };
        if env.config.namespace == NetNamespace::Host {
            let hu = HostUdp::bind_new(&env.host(), sa, false, wq.clone())?;
            sa.set_port(hu.local_addr.port());
            self.host_udp = Some(hu);
            self.sync_host(&env.ip, env.raws)?;
        } else {
            sa.set_port(env.in_store.alloc_ephemeral_port());
        }
        env.in_store
            .register_inet_udp(sa.port(), Arc::clone(&self.loopback_rx));
        Ok(GuestSockAddr::Inet(sa))
    }

    pub(super) fn peer(&self) -> Option<&GuestSockAddr> {
        self.peer.as_ref()
    }

    /// `connect` on a datagram socket: the address later sends go to. One the policy would
    /// refuse every datagram to is refused here.
    pub(super) fn connect(
        &mut self,
        peer: GuestSockAddr,
        ipv6_v6only: bool,
        env: &DgramEnv<'_>,
    ) -> Result<(), Errno> {
        if let GuestSockAddr::Inet(raw_sa) = &peer {
            let sa = normalize_dual_stack_target(*raw_sa, ipv6_v6only);
            if !env.config.stays_in_os(sa) {
                env.reach(sa)?;
            }
        }
        self.peer = Some(peer);
        Ok(())
    }

    pub(super) fn send(
        &mut self,
        (dom, ipv6_v6only, wq): (u16, bool, WaitQueue),
        bound_addr: &mut Option<GuestSockAddr>,
        data: &[u8],
        dest_opt: Option<GuestSockAddr>,
        rights_ofds: Vec<u64>,
        env: &mut DgramEnv<'_>,
    ) -> Result<Option<usize>, Errno> {
        let target = dest_opt
            .or_else(|| self.peer.clone())
            .ok_or(Errno::Edestaddrreq)?;
        // An error that came back for an earlier datagram fails this send, as on Linux.
        if let Some(errno) = self.errors.take_pending() {
            return Err(errno);
        }
        // Where the datagram goes is settled, and the policy asked, before the socket is
        // given an address: a refused destination costs the host nothing.
        let route = match &target {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => Route::Unix,
            GuestSockAddr::Inet(raw_sa) => {
                let sa = normalize_dual_stack_target(*raw_sa, ipv6_v6only);
                if env.config.stays_in_os(sa) {
                    Route::Own(sa)
                } else {
                    env.reach(sa)?;
                    Route::Host(sa)
                }
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => return Err(Errno::Einval),
        };
        if bound_addr.is_none() && matches!(dom, AF_INET | AF_INET6) {
            *bound_addr = Some(self.autobind(dom, &wq, env)?);
        }
        let sender = bound_addr.clone().unwrap_or(GuestSockAddr::UnixUnnamed);
        // Descriptors travel only to an `AF_UNIX` socket; the caller keeps its references.
        if !rights_ofds.is_empty() && !matches!(route, Route::Unix) {
            return Err(Errno::Einval);
        }

        match route {
            Route::Unix => env
                .in_store
                .send_unix_dgram(env.budget, &target, sender, data, rights_ofds),
            Route::Own(sa) => {
                if !env.in_store.send_loopback_udp(env.budget, sa, sender, data)? {
                    // Nobody has the port: the OS says so, as Linux does even to itself.
                    let from = match sa.ip() {
                        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                        ip => ip,
                    };
                    env.unreachable = Some(IcmpError::port_unreachable(from, sa, data));
                }
                Ok(Some(data.len()))
            }
            Route::Host(sa) => {
                // On a network the socket is known there by the OS's address and its own port.
                let from = match (env.config.link(), &*bound_addr) {
                    (Some(link), Some(GuestSockAddr::Inet(bound))) => Some(link.at(bound.port())),
                    _ => None,
                };
                let opts = env.host_opts(sa.is_ipv6(), self.peer.is_some());
                HostUdp::send_or_lazy_bind(&mut self.host_udp, &env.host(), data, (from, sa), wq, opts)
            }
        }
    }

    pub(super) fn try_recv(
        &self,
        max_len: usize,
        peek: bool,
        admit: &dyn Fn(SocketAddr) -> bool,
    ) -> Result<SocketRecvOutcome, Errno> {
        if let Some(errno) = self.errors.take_pending() {
            return Err(errno);
        }
        if let Some(pkt) = InStoreDgramQueue::try_recv(&self.loopback_rx, max_len, peek) {
            return Ok(Some(pkt));
        }
        if let Some(hu) = &self.host_udp {
            if let Some((bytes, src, truncated)) = hu.try_recv_from(max_len, peek, admit)? {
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

    pub(super) fn arm_interest(&self, mask: u32) {
        if let Some(hu) = &self.host_udp {
            hu.arm_interest(mask);
        }
    }

    pub(super) fn take_so_error(&self) -> i32 {
        match self.errors.take_pending() {
            Some(errno) => errno as i32,
            None => self.host_udp.as_ref().map_or(0, HostUdp::take_so_error),
        }
    }

    pub(super) fn poll_events(&self, admit: &dyn Fn(SocketAddr) -> bool) -> u32 {
        let mut ev = POLLOUT | EPOLLWRNORM;
        if self.errors.any() {
            ev |= POLLERR;
        }
        if InStoreDgramQueue::has_packets(&self.loopback_rx)
            || self.host_udp.as_ref().is_some_and(|hu| hu.has_readable_packet(admit))
        {
            ev |= POLLIN | EPOLLRDNORM;
        }
        ev
    }

    pub(super) fn readable_len(&self, admit: &dyn Fn(SocketAddr) -> bool) -> usize {
        let lo_len = InStoreDgramQueue::readable_len(&self.loopback_rx);
        if lo_len > 0 {
            lo_len
        } else {
            self.host_udp.as_ref().map_or(0, |hu| hu.readable_len(admit))
        }
    }

    pub(super) fn close(mut self) -> Vec<u64> {
        drop(self.host_udp.take());
        InStoreDgramQueue::drain_orphaned_rights(&self.loopback_rx)
    }
}
