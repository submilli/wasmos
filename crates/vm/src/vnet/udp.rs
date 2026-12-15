//! A member's datagram socket on a virtual network.
//!
//! It is three things behind one [`HostUdpSocket`]: a queue the switch fills with what
//! other members send to its address, the gateway's name server at port 53, and, for
//! destinations outside the subnet, a socket of the host bound when the first datagram
//! leaves. A datagram for an address of the subnet never reaches the host. What a router
//! would say of them is `icmp.rs`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use wasmos_abi::Errno;
use wasmos_kernel::budget::{BudgetGuard, MemoryBudget};
use wasmos_kernel::net::{HostFuture, HostInterest, HostReady, HostUdpSocket, IcmpError};

use super::dns::{self, Answer};
use super::icmp::{self, Hops};
use super::pipe::{bytes_u64, lock};
use super::port::MemberDns;
use super::switch::Switch;

/// Most datagrams a socket holds unread; one that arrives at a full queue is lost.
const QUEUE_DGRAMS: usize = 256;
/// Most bytes they are charged together.
const QUEUE_BYTES: u64 = 262_144;
/// What a queued datagram costs beyond its payload.
const DGRAM_OVERHEAD: u64 = 64;
/// The largest payload of a UDP datagram over IPv4.
const MAX_DGRAM: usize = 65_507;
const DNS_PORT: u16 = 53;

struct Rx {
    queue: VecDeque<(Vec<u8>, SocketAddr)>,
    /// What is queued, in the budget of the OS whose socket this is.
    charge: BudgetGuard,
}

/// What the switch knows of a datagram socket: where datagrams to its address go.
pub(super) struct UdpCore {
    at: SocketAddrV4,
    rx: Mutex<Rx>,
    changed: Notify,
}

impl UdpCore {
    pub(super) fn new(at: SocketAddrV4, budget: &Arc<MemoryBudget>) -> Arc<Self> {
        let rx = Rx { queue: VecDeque::new(), charge: budget.reservation() };
        Arc::new(Self { at, rx: Mutex::new(rx), changed: Notify::new() })
    }

    /// Queues a datagram from `from`. One the queue or the OS's budget has no room for is
    /// lost, as on any network.
    pub(super) fn deliver(&self, data: &[u8], from: SocketAddr) {
        {
            let mut rx = lock(&self.rx);
            let cost = bytes_u64(data.len()).saturating_add(DGRAM_OVERHEAD);
            if rx.queue.len() >= QUEUE_DGRAMS
                || rx.charge.bytes().saturating_add(cost) > QUEUE_BYTES
                || rx.charge.try_grow(cost).is_err()
            {
                return;
            }
            rx.queue.push_back((data.to_vec(), from));
        }
        self.changed.notify_waiters();
    }

    fn take(&self, buf: &mut [u8], peek: bool) -> Option<(usize, SocketAddr)> {
        let mut rx = lock(&self.rx);
        let (data, from) = rx.queue.front()?;
        let (n, from) = (data.len().min(buf.len()), *from);
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), data.get(..n)) {
            dst.copy_from_slice(src);
        }
        if !peek {
            let cost = bytes_u64(data.len()).saturating_add(DGRAM_OVERHEAD);
            rx.queue.pop_front();
            rx.charge.shrink(cost);
        }
        Some((n, from))
    }
}

/// The sockets of the host a member's socket sends through: one for what the guest sends
/// outside the network, which is IPv4 as the network is, and one per address family for
/// the name queries the gateway relays, so that an answer to a relayed query is told from
/// any other datagram. The gateway is on the host: its resolvers can be IPv6.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Guest = 0,
    RelayV4 = 1,
    RelayV6 = 2,
}

const SLOTS: [Slot; 3] = [Slot::Guest, Slot::RelayV4, Slot::RelayV6];

impl Slot {
    fn relay_to(resolver: IpAddr) -> Self {
        if resolver.is_ipv4() { Self::RelayV4 } else { Self::RelayV6 }
    }

    const fn is_relay(self) -> bool {
        !matches!(self, Self::Guest)
    }
}

type Outside = Option<Arc<dyn HostUdpSocket>>;

#[derive(Default)]
struct OutsideSockets {
    slots: [Outside; 3],
    /// The socket whose last send found the host without room.
    blocked: Option<Slot>,
    /// The queries relayed last and how often each was: a query that is repeated goes to
    /// the next resolver.
    relayed: VecDeque<(u16, usize)>,
}

/// How many relayed queries are remembered.
const RELAYED_KEPT: usize = 8;

pub(super) struct VUdpSocket {
    core: Arc<UdpCore>,
    switch: Arc<Switch>,
    dns: Arc<MemberDns>,
    outside: Mutex<OutsideSockets>,
    hops: Hops,
}

impl Drop for VUdpSocket {
    fn drop(&mut self) {
        self.switch.forget_udp(self.core.at, &self.core);
    }
}

async fn outside_ready(sock: Option<&Arc<dyn HostUdpSocket>>, interest: HostInterest) -> bool {
    match sock {
        Some(sock) => sock.ready(interest).await.is_ok(),
        None => std::future::pending().await,
    }
}

impl VUdpSocket {
    pub(super) fn new(core: Arc<UdpCore>, switch: Arc<Switch>, dns: Arc<MemberDns>, budget: &Arc<MemoryBudget>) -> Self {
        let hops = Hops::new(budget, false);
        Self { core, switch, dns, outside: Mutex::new(OutsideSockets::default()), hops }
    }

    /// Keeps the error `err` if the kernel asked for errors, and wakes whoever waits for it.
    fn said(&self, err: IcmpError) {
        if self.hops.keep(err) {
            self.core.changed.notify_waiters();
        }
    }

    fn gateway_dns(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.switch.subnet().gateway()), DNS_PORT)
    }

    fn slot(&self, slot: Slot) -> Outside {
        lock(&self.outside).slots.get(slot as usize).cloned().flatten()
    }

    /// The host socket of `slot`, bound at any free port the first time it is needed.
    fn outside(&self, slot: Slot) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        if let Some(sock) = self.slot(slot) {
            return Ok(sock);
        }
        let any = match slot {
            Slot::Guest | Slot::RelayV4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            Slot::RelayV6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let sock = self.switch.outside().bind_udp(any)?;
        if slot == Slot::Guest {
            self.hops.new_outside();
            if self.hops.watching() {
                // A host that cannot keep them brings no errors back; the datagrams still go.
                let _ = sock.watch_errors();
            }
        }
        if let Some(place) = lock(&self.outside).slots.get_mut(slot as usize) {
            *place = Some(Arc::clone(&sock));
        }
        // Whoever waits on this socket now waits on the new one as well.
        self.core.changed.notify_waiters();
        Ok(sock)
    }

    fn drop_slot(&self, slot: Slot) {
        let mut outside = lock(&self.outside);
        if let Some(place) = outside.slots.get_mut(slot as usize) {
            *place = None;
        }
        if outside.blocked == Some(slot) {
            outside.blocked = None;
        }
    }

    /// Which of the member's resolvers a query with `id` goes to: the first, and the next
    /// one each time the same query comes again.
    fn resolver_for(&self, id: u16) -> Option<SocketAddr> {
        let mut outside = lock(&self.outside);
        let seen = outside.relayed.iter().position(|(q, _)| *q == id);
        let attempt = match seen.and_then(|i| outside.relayed.remove(i)) {
            Some((_, n)) => n.saturating_add(1),
            None => 0,
        };
        if outside.relayed.len() >= RELAYED_KEPT {
            outside.relayed.pop_front();
        }
        outside.relayed.push_back((id, attempt));
        let count = self.dns.udp.len().max(1);
        self.dns.udp.get(attempt.checked_rem(count).unwrap_or(0)).copied()
    }

    /// A datagram to the gateway's name server: answered here when it asks about the
    /// network, relayed to a resolver the member may reach otherwise. A member with no
    /// such resolver is told the name does not exist.
    fn name_query(&self, data: &[u8]) {
        let Some(query) = dns::parse_query(data) else { return };
        if let Some(reply) = self.switch.answer(&query) {
            return self.core.deliver(&reply, self.gateway_dns());
        }
        let Some(resolver) = self.resolver_for(query.id) else {
            return self.core.deliver(&dns::answer(&query, &Answer::Missing), self.gateway_dns());
        };
        if let Ok(sock) = self.outside(Slot::relay_to(resolver.ip())) {
            // A query that cannot be sent now is one the resolver of the guest sends again.
            let _ = sock.try_send_to(data, resolver);
        }
    }

    /// Takes the next datagram of the host socket in `slot` the guest is to see. Those
    /// that claim to come from the subnet are dropped: nothing outside is a member. On a
    /// relay socket only a resolver's answers count, and they come from the gateway.
    fn take_outside(&self, slot: Slot, sock: &Arc<dyn HostUdpSocket>, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        loop {
            let (n, from) = sock.try_recv_from(buf, peek)?;
            let from = SocketAddr::new(from.ip().to_canonical(), from.port());
            let seen_as = if self.switch.subnet().inside(from.ip()).is_some() {
                None
            } else if slot.is_relay() {
                self.dns.udp.contains(&from).then(|| self.gateway_dns())
            } else {
                Some(from)
            };
            if let Some(from) = seen_as {
                return Ok((n, from));
            }
            if peek {
                // It is still there: take it, so that the next one can be looked at.
                let _ = sock.try_recv_from(&mut [0_u8; 1], false);
            }
        }
    }
}

impl HostUdpSocket for VUdpSocket {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(SocketAddr::V4(self.core.at))
    }

    fn try_recv_from(&self, buf: &mut [u8], peek: bool) -> Result<(usize, SocketAddr), Errno> {
        if let Some(got) = self.core.take(buf, peek) {
            return Ok(got);
        }
        for slot in SLOTS {
            let Some(sock) = self.slot(slot) else { continue };
            match self.take_outside(slot, &sock, buf, peek) {
                Ok(got) => return Ok(got),
                Err(Errno::Eagain) => {}
                // An error of a relay socket is the gateway's, not the guest's.
                Err(_) if slot.is_relay() => self.drop_slot(slot),
                Err(errno) => return Err(errno),
            }
        }
        Err(Errno::Eagain)
    }

    fn try_send_to(&self, data: &[u8], to: SocketAddr) -> Result<usize, Errno> {
        if data.len() > MAX_DGRAM {
            return Err(Errno::Emsgsize);
        }
        let to = SocketAddr::new(to.ip().to_canonical(), to.port());
        if let Some(member) = self.switch.subnet().inside(to.ip()) {
            let gateway = member == self.switch.subnet().gateway();
            if gateway && to.port() == DNS_PORT {
                self.name_query(data);
            } else if let Some(peer) = self.switch.udp_socket(member, to.port()).filter(|_| !gateway) {
                peer.deliver(data, SocketAddr::V4(self.core.at));
            } else if self.switch.answers_echo(member) {
                // A port nobody has: the gateway or the member says so, as its kernel would.
                self.said(IcmpError::port_unreachable(IpAddr::V4(member), to, data));
            }
            // What nobody on the network takes is lost there. It does not leave it.
            return Ok(data.len());
        }
        if !to.is_ipv4() {
            return Err(Errno::Enetunreach);
        }
        let gateway = IpAddr::V4(self.switch.subnet().gateway());
        if self.hops.dies_at_gateway(|| IcmpError::time_exceeded(gateway, to, 0, data)) {
            self.core.changed.notify_waiters();
            return Ok(data.len());
        }
        let sock = self.outside(Slot::Guest)?;
        self.hops.leave(|ttl| sock.set_ttl(ttl))?;
        let sent = sock.try_send_to(data, to);
        if sent == Err(Errno::Eagain) {
            lock(&self.outside).blocked = Some(Slot::Guest);
        }
        sent
    }

    fn take_error(&self) -> Option<Errno> {
        self.slot(Slot::Guest)?.take_error()
    }

    fn set_ttl(&self, ttl: u8) -> Result<(), Errno> {
        self.hops.set_ttl(ttl);
        Ok(())
    }

    fn watch_errors(&self) -> Result<(), Errno> {
        self.hops.watch();
        if let Some(sock) = self.slot(Slot::Guest) {
            let _ = sock.watch_errors();
        }
        Ok(())
    }

    fn try_recv_error(&self) -> Result<IcmpError, Errno> {
        if let Some(err) = self.hops.take() {
            return Ok(err);
        }
        let sock = self.slot(Slot::Guest).ok_or(Errno::Eagain)?;
        icmp::from_outside(self.switch.subnet(), || sock.try_recv_error())
    }

    fn ready(&self, interest: HostInterest) -> HostFuture<'_, Result<HostReady, Errno>> {
        Box::pin(async move {
            loop {
                let changed = self.core.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let queued = !lock(&self.core.rx).queue.is_empty();
                let (socks, blocked) = {
                    let outside = lock(&self.outside);
                    (outside.slots.clone(), outside.blocked)
                };
                // A send waits only for the host socket that had no room.
                let writable = blocked.is_none();
                let error = interest.error && self.hops.any();
                if (interest.read && queued) || (interest.write && writable) || error {
                    return Ok(HostReady { readable: queued, writable, error, ..HostReady::default() });
                }
                let [guest, relay_v4, relay_v6] = &socks;
                let full = blocked.and_then(|slot| socks.get(slot as usize)).and_then(Option::as_ref);
                let read = HostInterest::READ;
                let woke = tokio::select! {
                    () = &mut changed => None,
                    ok = outside_ready(guest.as_ref(), read), if interest.read => Some((Slot::Guest, ok, true)),
                    ok = outside_ready(relay_v4.as_ref(), read), if interest.read => Some((Slot::RelayV4, ok, true)),
                    ok = outside_ready(relay_v6.as_ref(), read), if interest.read => Some((Slot::RelayV6, ok, true)),
                    ok = outside_ready(full, HostInterest::WRITE), if interest.write => {
                        Some((blocked.unwrap_or(Slot::Guest), ok, false))
                    }
                    ok = outside_ready(guest.as_ref(), HostInterest::ERROR), if interest.error => {
                        if ok {
                            return Ok(HostReady { readable: queued, writable, error: true, ..HostReady::default() });
                        }
                        Some((Slot::Guest, false, true))
                    }
                };
                match woke {
                    None => {}
                    // A host socket that failed is given up; the next send binds another.
                    Some((slot, false, _)) => self.drop_slot(slot),
                    Some((_, true, true)) => {
                        return Ok(HostReady { readable: true, writable, ..HostReady::default() });
                    }
                    Some((_, true, false)) => {
                        lock(&self.outside).blocked = None;
                        return Ok(HostReady { readable: queued, writable: true, ..HostReady::default() });
                    }
                }
            }
        })
    }
}
