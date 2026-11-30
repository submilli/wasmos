//! Readiness-only host UDP socket (`fdnotifier` + direct `try_send_to`/`try_recv_from`)
//! and unified [`DatagramSocket`] transport (in-Store loopback/Unix + optional host UDP).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex};

use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use wasmos_abi::linux::{AF_INET, AF_INET6, AF_UNIX, EPOLLRDNORM, EPOLLWRNORM, POLLIN, POLLOUT};
use wasmos_abi::Errno;

use crate::budget::MemoryBudget;
use crate::event::WaitQueue;

use super::addr::{
    io_err_to_errno, normalize_dual_stack_target, GuestSockAddr, NetworkConfig, NetworkMode,
};
use super::host_tcp::HostNetProvider;
use super::in_store::{InStoreDgramQueue, InStoreRegistry};
use super::SocketRecvOutcome;

#[derive(Clone)]
pub(super) struct HostUdpSocket {
    sock: Arc<UdpSocket>,
    ctrl: Arc<std::net::UdpSocket>,
    local_addr: SocketAddr,
    arm_read: Arc<Notify>,
    stop: Arc<Notify>,
}

impl HostUdpSocket {
    pub(super) fn bind_new(
        provider: &dyn HostNetProvider,
        bind_addr: SocketAddr,
        wq: WaitQueue,
        wake_tx: mpsc::UnboundedSender<()>,
    ) -> Result<Self, Errno> {
        let std_sock = provider.bind_udp(bind_addr)?;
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

    pub(super) fn bind_for_guest_port(
        provider: &dyn HostNetProvider,
        config: &NetworkConfig,
        sa: &mut SocketAddr,
        wq: &WaitQueue,
        wake_tx: &mpsc::UnboundedSender<()>,
    ) -> Result<Option<Self>, Errno> {
        let port = sa.port();
        if config.mode == NetworkMode::Host {
            let host_udp = Self::bind_new(provider, *sa, wq.clone(), wake_tx.clone())?;
            sa.set_port(host_udp.local_addr.port());
            return Ok(Some(host_udp));
        }
        if config.mode == NetworkMode::Bridge {
            let mut bound = None;
            for pm in &config.published_ports {
                if pm.udp && pm.guest_port == port {
                    let host_bind = SocketAddr::new(pm.host_ip, pm.host_port);
                    bound = Some(Self::bind_new(provider, host_bind, wq.clone(), wake_tx.clone())?);
                }
            }
            return Ok(bound);
        }
        Ok(None)
    }

    pub(super) fn send_or_lazy_bind(
        slot: &mut Option<Self>,
        provider: &dyn HostNetProvider,
        data: &[u8],
        target: SocketAddr,
        wq: WaitQueue,
        wake_tx: &mpsc::UnboundedSender<()>,
    ) -> Result<Option<usize>, Errno> {
        if slot.is_none() {
            let bind_family = match target {
                SocketAddr::V6(_) => {
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                }
                SocketAddr::V4(_) => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            };
            *slot = Some(Self::bind_new(provider, bind_family, wq, wake_tx.clone())?);
        }
        let Some(hu) = slot.as_ref() else {
            return Err(Errno::Eio);
        };
        match hu.try_send_to(data, target) {
            Ok(n) => Ok(Some(n)),
            Err(Errno::Eagain) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(super) fn arm(&self) {
        self.arm_read.notify_one();
    }

    pub(super) fn take_so_error(&self) -> i32 {
        self.ctrl
            .take_error()
            .ok()
            .flatten()
            .map_or(0, |e| io_err_to_errno(&e) as i32)
    }

    pub(super) fn has_readable_packet(&self) -> bool {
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

    pub(super) fn readable_len(&self) -> usize {
        let mut buf = [0_u8; 8192];
        self.ctrl.peek_from(&mut buf).map_or(0, |(n, _)| n)
    }

    pub(super) fn try_recv_from(
        &self,
        max_len: usize,
        peek: bool,
    ) -> Result<Option<(Vec<u8>, SocketAddr, bool)>, Errno> {
        let mut buf = vec![0_u8; 65_536];
        let res = if peek {
            self.ctrl.peek_from(&mut buf)
        } else {
            self.sock.try_recv_from(&mut buf)
        };
        match res {
            Ok((n, src)) => {
                let truncated = n > max_len;
                buf.truncate(n.min(max_len));
                Ok(Some((buf, src, truncated)))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.arm_read.notify_one();
                Ok(None)
            }
            Err(e) => Err(io_err_to_errno(&e)),
        }
    }

    pub(super) fn try_send_to(&self, data: &[u8], dst: SocketAddr) -> Result<usize, Errno> {
        self.sock.try_send_to(data, dst).map_err(|e| io_err_to_errno(&e))
    }

    pub(super) fn close(&self) {
        self.stop.notify_waiters();
    }
}

/// Borrowed subsystem environment passed into [`DatagramSocket`] operations.
pub(super) struct DgramEnv<'a> {
    pub(super) in_store: &'a mut InStoreRegistry,
    pub(super) budget: &'a Arc<MemoryBudget>,
    pub(super) config: &'a NetworkConfig,
    pub(super) host_net: &'a dyn HostNetProvider,
    pub(super) wake_tx: &'a mpsc::UnboundedSender<()>,
}

/// Unified `SOCK_DGRAM` state combining in-Store `AF_UNIX`/loopback queue and optional host UDP.
pub(super) struct DatagramSocket {
    loopback_rx: Arc<Mutex<InStoreDgramQueue>>,
    host_udp: Option<HostUdpSocket>,
    peer: Option<GuestSockAddr>,
}

impl DatagramSocket {
    pub(super) fn new(wq: WaitQueue) -> Self {
        Self {
            loopback_rx: InStoreDgramQueue::new_shared(wq),
            host_udp: None,
            peer: None,
        }
    }

    pub(super) fn new_unix_pair(
        id_a: u64,
        id_b: u64,
        wq_a: WaitQueue,
        wq_b: WaitQueue,
        in_store: &mut InStoreRegistry,
    ) -> ((GuestSockAddr, Self), (GuestSockAddr, Self)) {
        let addr_a = GuestSockAddr::UnixAbstract(format!("socketpair:{id_a}").into_bytes());
        let addr_b = GuestSockAddr::UnixAbstract(format!("socketpair:{id_b}").into_bytes());
        let qa = InStoreDgramQueue::new_shared(wq_a);
        let qb = InStoreDgramQueue::new_shared(wq_b);
        in_store.register_unix_dgram(addr_a.clone(), Arc::clone(&qa));
        in_store.register_unix_dgram(addr_b.clone(), Arc::clone(&qb));
        let da = Self { loopback_rx: qa, host_udp: None, peer: Some(addr_b.clone()) };
        let db = Self { loopback_rx: qb, host_udp: None, peer: Some(addr_a.clone()) };
        ((addr_a, da), (addr_b, db))
    }

    pub(super) fn bind(
        &mut self,
        dom: u16,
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
                env.in_store.register_unix_dgram(addr.clone(), Arc::clone(&self.loopback_rx));
                Ok((Some(addr), Some(vfs)))
            }
            GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                env.in_store.check_unix_abstract_free(&addr)?;
                env.in_store.register_unix_dgram(addr.clone(), Arc::clone(&self.loopback_rx));
                Ok((Some(addr), None))
            }
            GuestSockAddr::Inet(sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Einval);
                }
                let bound = self.bind_inet(sa, wq, env)?;
                Ok((Some(bound), None))
            }
        }
    }

    fn bind_inet(
        &mut self,
        mut sa: SocketAddr,
        wq: &WaitQueue,
        env: &mut DgramEnv<'_>,
    ) -> Result<GuestSockAddr, Errno> {
        if sa.port() == 0 {
            sa.set_port(env.in_store.alloc_ephemeral_port());
        }
        env.in_store.register_inet_udp(sa.port(), Arc::clone(&self.loopback_rx));
        if let Some(hu) =
            HostUdpSocket::bind_for_guest_port(env.host_net, env.config, &mut sa, wq, env.wake_tx)?
        {
            self.host_udp = Some(hu);
        }
        Ok(GuestSockAddr::Inet(sa))
    }

    pub(super) fn peer(&self) -> Option<&GuestSockAddr> {
        self.peer.as_ref()
    }

    pub(super) fn set_peer(&mut self, peer: GuestSockAddr) {
        self.peer = Some(peer);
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
        let target = dest_opt.or_else(|| self.peer.clone()).ok_or(Errno::Edestaddrreq)?;
        if bound_addr.is_none() && matches!(dom, AF_INET | AF_INET6) {
            let p = env.in_store.alloc_ephemeral_port();
            let GuestSockAddr::Inet(unspec) = GuestSockAddr::unspecified_for_domain(dom, p) else {
                return Err(Errno::Einval);
            };
            *bound_addr = Some(self.bind_inet(unspec, &wq, env)?);
        }
        let sender = bound_addr.clone().unwrap_or(GuestSockAddr::UnixUnnamed);

        match target {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                let res = env.in_store.send_unix_dgram(env.budget, &target, sender, data, rights_ofds)?;
                if res.is_some() {
                    let _ = env.wake_tx.send(());
                }
                Ok(res)
            }
            GuestSockAddr::Inet(raw_sa) => {
                let sa = normalize_dual_stack_target(raw_sa, ipv6_v6only);
                if env.config.routes_in_store_loopback(sa) {
                    if env.in_store.send_loopback_udp(env.budget, sa, sender, data)? {
                        let _ = env.wake_tx.send(());
                    }
                    return Ok(Some(data.len()));
                }
                if !env.config.mode.allows_external() {
                    return Err(Errno::Eacces);
                }
                HostUdpSocket::send_or_lazy_bind(&mut self.host_udp, env.host_net, data, sa, wq, env.wake_tx)
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => Err(Errno::Einval),
        }
    }

    pub(super) fn try_recv(&self, max_len: usize, peek: bool) -> Result<SocketRecvOutcome, Errno> {
        if let Some(pkt) = InStoreDgramQueue::try_recv(&self.loopback_rx, max_len, peek) {
            return Ok(Some(pkt));
        }
        if let Some(hu) = &self.host_udp {
            if let Some((bytes, src, truncated)) = hu.try_recv_from(max_len, peek)? {
                return Ok(Some((bytes, Some(GuestSockAddr::Inet(src)), Vec::new(), truncated)));
            }
        }
        Ok(None)
    }

    pub(super) fn arm(&self) {
        if let Some(hu) = &self.host_udp {
            hu.arm();
        }
    }

    pub(super) fn take_so_error(&self) -> i32 {
        self.host_udp.as_ref().map_or(0, HostUdpSocket::take_so_error)
    }

    pub(super) fn poll_events(&self) -> u32 {
        let mut ev = POLLOUT | EPOLLWRNORM;
        if InStoreDgramQueue::has_packets(&self.loopback_rx)
            || self.host_udp.as_ref().is_some_and(HostUdpSocket::has_readable_packet)
        {
            ev |= POLLIN | EPOLLRDNORM;
        }
        ev
    }

    pub(super) fn readable_len(&self) -> usize {
        let lo_len = InStoreDgramQueue::readable_len(&self.loopback_rx);
        if lo_len > 0 { lo_len } else { self.host_udp.as_ref().map_or(0, HostUdpSocket::readable_len) }
    }

    pub(super) fn close(self) -> Vec<u64> {
        if let Some(hu) = self.host_udp {
            hu.close();
        }
        InStoreDgramQueue::drain_orphaned_rights(&self.loopback_rx)
    }
}
