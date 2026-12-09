//! In-Store Unix domain (`AF_UNIX`) and loopback (`127.0.0.1` / `::1`) stream and
//! datagram transports, `SCM_RIGHTS` ancillary fd queues, and address routing registry.

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_UNIX, EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN,
    POLLOUT, SHUT_RD, SHUT_RDWR, SHUT_WR, SOCK_DGRAM,
};
use wasmos_abi::Errno;

use crate::budget::{BudgetGuard, BudgetedVec, MemoryBudget};
use crate::event::WaitQueue;

use super::addr::GuestSockAddr;
use super::SocketRecvOutcome;

pub(super) const MAX_IN_STORE_DGRAMS: usize = 256;
pub(super) const IN_STORE_STREAM_BUF_CAP: usize = 262_144;

pub(super) struct HalfStream {
    buf: BudgetedVec,
    read_pos: usize,
    total_read: u64,
    total_written: u64,
    ancillary_fds: VecDeque<(u64, Vec<u64>)>,
    shut_wr: bool,
    closed: bool,
}

impl HalfStream {
    fn new(budget: Arc<MemoryBudget>) -> Self {
        Self {
            buf: BudgetedVec::new(budget),
            read_pos: 0,
            total_read: 0,
            total_written: 0,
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
        } else if self.read_pos >= IN_STORE_STREAM_BUF_CAP / 2 {
            let tail_len = self.avail().len();
            self.buf.as_mut_slice().copy_within(self.read_pos.., 0);
            let _ = self.buf.try_resize_zeroed(tail_len);
            self.read_pos = 0;
        }
    }
}

pub(super) struct InStoreStreamPair {
    budget: Arc<MemoryBudget>,
    a_to_b: HalfStream,
    b_to_a: HalfStream,
}

impl InStoreStreamPair {
    fn sides(&self, is_a: bool) -> (&HalfStream, &HalfStream) {
        if is_a { (&self.b_to_a, &self.a_to_b) } else { (&self.a_to_b, &self.b_to_a) }
    }

    fn sides_mut(&mut self, is_a: bool) -> (&mut HalfStream, &mut HalfStream) {
        if is_a { (&mut self.b_to_a, &mut self.a_to_b) } else { (&mut self.a_to_b, &mut self.b_to_a) }
    }
}

pub(super) type StreamReadOutcome = Option<(Vec<u8>, Vec<u64>)>;

/// Pending server-side endpoint queued onto a listening socket's accept backlog.
pub(super) struct InStorePendingAccept {
    peer_ep_pair: Arc<Mutex<InStoreStreamPair>>,
    local_addr: GuestSockAddr,
    peer_addr: GuestSockAddr,
    client_wq: WaitQueue,
    server_wq: WaitQueue,
}

impl InStorePendingAccept {
    pub(super) fn into_accepted(self) -> (GuestSockAddr, GuestSockAddr, WaitQueue, InStoreEndpoint) {
        let ep = InStoreEndpoint {
            pair: self.peer_ep_pair,
            is_a: false,
            local_addr: self.local_addr.clone(),
            peer_addr: self.peer_addr.clone(),
            own_wq: self.server_wq.clone(),
            peer_wq: self.client_wq,
        };
        (self.peer_addr, self.local_addr, self.server_wq, ep)
    }
}

#[derive(Clone)]
pub(super) struct InStoreEndpoint {
    pair: Arc<Mutex<InStoreStreamPair>>,
    is_a: bool,
    local_addr: GuestSockAddr,
    peer_addr: GuestSockAddr,
    own_wq: WaitQueue,
    peer_wq: WaitQueue,
}

impl InStoreEndpoint {
    pub(super) fn new_pair(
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

    pub(super) fn connect_to_listener(
        budget: Arc<MemoryBudget>,
        client_addr: GuestSockAddr,
        server_addr: GuestSockAddr,
        client_wq: WaitQueue,
        listener_wq: &WaitQueue,
    ) -> (Self, InStorePendingAccept) {
        let server_wq = listener_wq.new_sibling();
        let (ep_client, _) = Self::new_pair(
            budget,
            client_addr.clone(),
            server_addr.clone(),
            client_wq.clone(),
            server_wq.clone(),
        );
        let pending = InStorePendingAccept {
            peer_ep_pair: Arc::clone(&ep_client.pair),
            local_addr: server_addr,
            peer_addr: client_addr,
            client_wq: client_wq.clone(),
            server_wq,
        };
        client_wq.notify(POLLOUT | EPOLLWRNORM);
        listener_wq.notify(POLLIN | EPOLLRDNORM);
        (ep_client, pending)
    }

    pub(super) fn local_addr(&self) -> &GuestSockAddr {
        &self.local_addr
    }

    pub(super) fn peer_addr(&self) -> &GuestSockAddr {
        &self.peer_addr
    }

    pub(super) fn poll_events(&self) -> u32 {
        let Ok(guard) = self.pair.lock() else { return POLLERR };
        let (rx, tx) = guard.sides(self.is_a);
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
        if !tx.shut_wr && !tx.closed && tx.avail().len() < IN_STORE_STREAM_BUF_CAP {
            ev |= POLLOUT | EPOLLWRNORM;
        } else if tx.closed {
            ev |= POLLERR | POLLHUP;
        }
        ev
    }

    pub(super) fn readable_len(&self) -> usize {
        self.pair.lock().map_or(0, |g| g.sides(self.is_a).0.avail().len())
    }

    pub(super) fn try_read(&self, max_len: usize, peek: bool) -> Result<StreamReadOutcome, Errno> {
        let (out, wake_peer) = {
            let mut guard = self.pair.lock().map_err(|_| Errno::Eio)?;
            let budget = Arc::clone(&guard.budget);
            let (rx, _) = guard.sides_mut(self.is_a);
            let avail_len = rx.avail().len();
            if avail_len > 0 || !rx.ancillary_fds.is_empty() {
                let mut take = avail_len.min(max_len);
                let mut fds = Vec::new();
                if let Some(&(off, _)) = rx.ancillary_fds.front() {
                    if off > rx.total_read {
                        take = take.min(usize::try_from(off.saturating_sub(rx.total_read)).unwrap_or(usize::MAX));
                    } else {
                        if let Some(&(next_off, _)) = rx.ancillary_fds.get(1) {
                            take = take.min(usize::try_from(next_off.saturating_sub(rx.total_read)).unwrap_or(usize::MAX));
                        }
                        fds = if peek {
                            rx.ancillary_fds.front().map(|(_, l)| l.clone()).unwrap_or_default()
                        } else {
                            rx.ancillary_fds.pop_front().map(|(_, l)| l).unwrap_or_default()
                        };
                    }
                }
                let out = rx.avail().get(..take).unwrap_or(&[]).to_vec();
                if !peek {
                    rx.read_pos = rx.read_pos.saturating_add(take);
                    rx.total_read = rx.total_read.saturating_add(u64::try_from(take).unwrap_or(0));
                    rx.maybe_compact(&budget);
                }
                (Some((out, fds)), !peek && take > 0)
            } else if rx.shut_wr || rx.closed {
                (Some((Vec::new(), Vec::new())), false)
            } else {
                (None, false)
            }
        };
        if wake_peer {
            self.peer_wq.notify(POLLOUT | EPOLLWRNORM);
        }
        Ok(out)
    }

    pub(super) fn write_bytes(&self, data: &[u8], rights_ofds: Vec<u64>) -> Result<Option<usize>, Errno> {
        let written = {
            let mut guard = self.pair.lock().map_err(|_| Errno::Eio)?;
            let (_, tx) = guard.sides_mut(self.is_a);
            if tx.shut_wr || tx.closed {
                return Err(Errno::Epipe);
            }
            if data.is_empty() {
                if !rights_ofds.is_empty() {
                    tx.ancillary_fds.push_back((tx.total_written, rights_ofds));
                }
                0
            } else {
                let free = IN_STORE_STREAM_BUF_CAP.saturating_sub(tx.avail().len());
                if free == 0 {
                    return Ok(None);
                }
                let take = data.len().min(free);
                let chunk = data.get(..take).unwrap_or(&[]);
                tx.buf.try_extend_from_slice(chunk).map_err(|_| Errno::Enobufs)?;
                if !rights_ofds.is_empty() {
                    tx.ancillary_fds.push_back((tx.total_written, rights_ofds));
                }
                tx.total_written =
                    tx.total_written.saturating_add(u64::try_from(take).unwrap_or(0));
                take
            }
        };
        self.peer_wq.notify(POLLIN | EPOLLRDNORM);
        Ok(Some(written))
    }

    pub(super) fn shutdown(&self, how: i32) {
        if let Ok(mut guard) = self.pair.lock() {
            let (rx, tx) = guard.sides_mut(self.is_a);
            if how == SHUT_RD || how == SHUT_RDWR {
                rx.shut_wr = true;
            }
            if how == SHUT_WR || how == SHUT_RDWR {
                tx.shut_wr = true;
            }
        }
        self.own_wq.notify(POLLIN | EPOLLRDHUP);
        self.peer_wq.notify(POLLIN | EPOLLRDHUP | POLLHUP);
    }

    pub(super) fn close_endpoint(&self) -> Vec<u64> {
        let mut orphaned_ofds = Vec::new();
        if let Ok(mut guard) = self.pair.lock() {
            let (rx, tx) = guard.sides_mut(self.is_a);
            tx.closed = true;
            tx.shut_wr = true;
            rx.shut_wr = true;
            while let Some((_, fds)) = rx.ancillary_fds.pop_front() {
                orphaned_ofds.extend(fds);
            }
        }
        self.peer_wq.notify(POLLIN | EPOLLRDNORM | EPOLLRDHUP | POLLHUP | POLLERR);
        orphaned_ofds
    }
}

pub(super) struct InStoreDatagram {
    payload: Vec<u8>,
    sender: GuestSockAddr,
    rights_ofds: Vec<u64>,
    _guard: BudgetGuard,
}

#[derive(Default)]
pub(super) struct InStoreDgramQueue {
    packets: VecDeque<InStoreDatagram>,
    wq: WaitQueue,
}

impl InStoreDgramQueue {
    pub(super) fn new_shared(wq: WaitQueue) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self { packets: VecDeque::new(), wq }))
    }

    pub(super) fn enqueue(
        queue: &Arc<Mutex<Self>>,
        budget: &Arc<MemoryBudget>,
        data: &[u8],
        sender: GuestSockAddr,
        rights_ofds: Vec<u64>,
        enforce_cap: bool,
    ) -> Result<bool, Errno> {
        let reserve_bytes = u64::try_from(data.len().saturating_add(64)).unwrap_or(u64::MAX);
        let guard = budget.try_reserve(reserve_bytes).map_err(|_| Errno::Enobufs)?;
        let dst_wq = {
            let mut q = queue.lock().map_err(|_| Errno::Eio)?;
            if enforce_cap && q.packets.len() >= MAX_IN_STORE_DGRAMS {
                return Ok(false);
            }
            q.packets.push_back(InStoreDatagram {
                payload: data.to_vec(),
                sender,
                rights_ofds,
                _guard: guard,
            });
            q.wq.clone()
        };
        dst_wq.notify(POLLIN | EPOLLRDNORM);
        Ok(true)
    }

    pub(super) fn try_recv(
        queue: &Arc<Mutex<Self>>,
        max_len: usize,
        peek: bool,
    ) -> SocketRecvOutcome {
        let mut q = queue.lock().ok()?;
        if peek {
            let f = q.packets.front()?;
            let out = f.payload.get(..f.payload.len().min(max_len)).unwrap_or(&[]).to_vec();
            Some((out, Some(f.sender.clone()), f.rights_ofds.clone(), f.payload.len() > max_len))
        } else {
            let p = q.packets.pop_front()?;
            let out = p.payload.get(..p.payload.len().min(max_len)).unwrap_or(&[]).to_vec();
            Some((out, Some(p.sender), p.rights_ofds, p.payload.len() > max_len))
        }
    }

    pub(super) fn has_packets(queue: &Arc<Mutex<Self>>) -> bool {
        queue.lock().is_ok_and(|q| !q.packets.is_empty())
    }

    pub(super) fn readable_len(queue: &Arc<Mutex<Self>>) -> usize {
        queue.lock().ok().and_then(|q| q.packets.front().map(|p| p.payload.len())).unwrap_or(0)
    }

    pub(super) fn drain_orphaned_rights(queue: &Arc<Mutex<Self>>) -> Vec<u64> {
        let mut out = Vec::new();
        if let Ok(mut q) = queue.lock() {
            while let Some(pkt) = q.packets.pop_front() {
                out.extend(pkt.rights_ofds);
            }
        }
        out
    }
}

/// First port `bind` to port 0 and `connect` hand out on the in-Store
/// network, as `/proc/sys/net/ipv4/ip_local_port_range` reports.
pub(crate) const EPHEMERAL_PORT_FIRST: u16 = 49_152;
/// Last port of that range.
pub(crate) const EPHEMERAL_PORT_LAST: u16 = 65_530;

/// In-Store routing table for `AF_UNIX` paths/abstract names and `127.0.0.1`/`::1` ports.
pub(super) struct InStoreRegistry {
    next_ephemeral_port: u16,
    unix_listeners: BTreeMap<GuestSockAddr, u64>,
    unix_dgrams: BTreeMap<GuestSockAddr, Arc<Mutex<InStoreDgramQueue>>>,
    inet_tcp_listeners: BTreeMap<u16, u64>,
    inet_udp_sockets: BTreeMap<u16, Arc<Mutex<InStoreDgramQueue>>>,
}

impl InStoreRegistry {
    pub(super) fn new() -> Self {
        Self {
            next_ephemeral_port: EPHEMERAL_PORT_FIRST,
            unix_listeners: BTreeMap::new(),
            unix_dgrams: BTreeMap::new(),
            inet_tcp_listeners: BTreeMap::new(),
            inet_udp_sockets: BTreeMap::new(),
        }
    }

    pub(super) fn alloc_ephemeral_port(&mut self) -> u16 {
        for _ in 0..16_000 {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= EPHEMERAL_PORT_LAST { EPHEMERAL_PORT_FIRST } else { p.saturating_add(1) };
            if !self.inet_tcp_listeners.contains_key(&p) && !self.inet_udp_sockets.contains_key(&p) {
                return p;
            }
        }
        55_000
    }

    pub(super) fn bind_stream_addr(
        &mut self,
        dom: u16,
        addr: GuestSockAddr,
    ) -> Result<(Option<GuestSockAddr>, Option<String>), Errno> {
        match addr {
            GuestSockAddr::UnixUnnamed => Ok((None, None)),
            GuestSockAddr::Netlink { .. } => Err(Errno::Eafnosupport),
            GuestSockAddr::UnixPath(ref p) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                let vfs = p.clone();
                Ok((Some(addr), Some(vfs)))
            }
            GuestSockAddr::UnixAbstract(_) => {
                if dom != AF_UNIX {
                    return Err(Errno::Einval);
                }
                self.check_unix_abstract_free(&addr)?;
                Ok((Some(addr), None))
            }
            GuestSockAddr::Inet(mut sa) => {
                if !matches!(dom, AF_INET | AF_INET6) {
                    return Err(Errno::Einval);
                }
                if sa.port() == 0 {
                    sa.set_port(self.alloc_ephemeral_port());
                } else if self.inet_tcp_listeners.contains_key(&sa.port()) {
                    return Err(Errno::Eaddrinuse);
                }
                Ok((Some(GuestSockAddr::Inet(sa)), None))
            }
        }
    }

    pub(super) fn check_unix_abstract_free(&self, addr: &GuestSockAddr) -> Result<(), Errno> {
        if self.unix_listeners.contains_key(addr) || self.unix_dgrams.contains_key(addr) {
            return Err(Errno::Eaddrinuse);
        }
        Ok(())
    }

    pub(super) fn register_unix_dgram(&mut self, addr: GuestSockAddr, q: Arc<Mutex<InStoreDgramQueue>>) {
        self.unix_dgrams.insert(addr, q);
    }

    pub(super) fn register_inet_udp(&mut self, port: u16, q: Arc<Mutex<InStoreDgramQueue>>) {
        self.inet_udp_sockets.insert(port, q);
    }

    pub(super) fn register_unix_listener(&mut self, addr: GuestSockAddr, sock_id: u64) -> Result<(), Errno> {
        if self.unix_listeners.contains_key(&addr) {
            return Err(Errno::Eaddrinuse);
        }
        self.unix_listeners.insert(addr, sock_id);
        Ok(())
    }

    pub(super) fn register_inet_listener(&mut self, port: u16, sock_id: u64) -> Result<(), Errno> {
        if self.inet_tcp_listeners.contains_key(&port) {
            return Err(Errno::Eaddrinuse);
        }
        self.inet_tcp_listeners.insert(port, sock_id);
        Ok(())
    }

    pub(super) fn unix_listener(&self, addr: &GuestSockAddr) -> Option<u64> {
        self.unix_listeners.get(addr).copied()
    }

    pub(super) fn inet_listener(&self, port: u16) -> Option<u64> {
        self.inet_tcp_listeners.get(&port).copied()
    }

    pub(super) fn send_unix_dgram(&self, budget: &Arc<MemoryBudget>, target: &GuestSockAddr, sender: GuestSockAddr, data: &[u8], rights_ofds: Vec<u64>) -> Result<Option<usize>, Errno> {
        let dst_q = self.unix_dgrams.get(target).ok_or(Errno::Econnrefused)?;
        Ok(InStoreDgramQueue::enqueue(dst_q, budget, data, sender, rights_ofds, true)?.then_some(data.len()))
    }

    pub(super) fn send_loopback_udp(&self, budget: &Arc<MemoryBudget>, sa: SocketAddr, sender: GuestSockAddr, data: &[u8]) -> Result<bool, Errno> {
        let Some(dst_q) = self.inet_udp_sockets.get(&sa.port()) else { return Ok(false) };
        let local_loop = match sender {
            GuestSockAddr::Inet(lsa) => GuestSockAddr::Inet(SocketAddr::new(sa.ip(), lsa.port())),
            other => other,
        };
        InStoreDgramQueue::enqueue(dst_q, budget, data, local_loop, Vec::new(), false)
    }

    pub(super) fn unbind(&mut self, sock_id: u64, sock_type: i32, bound: &GuestSockAddr) {
        match bound {
            GuestSockAddr::UnixPath(_) | GuestSockAddr::UnixAbstract(_) => {
                if self.unix_listeners.get(bound) == Some(&sock_id) {
                    self.unix_listeners.remove(bound);
                }
                if sock_type == SOCK_DGRAM {
                    self.unix_dgrams.remove(bound);
                }
            }
            GuestSockAddr::Inet(sa) => {
                let p = sa.port();
                if self.inet_tcp_listeners.get(&p) == Some(&sock_id) {
                    self.inet_tcp_listeners.remove(&p);
                }
                if sock_type == SOCK_DGRAM {
                    self.inet_udp_sockets.remove(&p);
                }
            }
            GuestSockAddr::UnixUnnamed | GuestSockAddr::Netlink { .. } => {}
        }
    }
}
