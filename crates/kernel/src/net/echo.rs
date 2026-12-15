//! [`EchoSocket`]: an ICMP echo socket, what `ping` sends with (`docs/arch.md` §12.6).
//!
//! Linux has two kinds: a datagram socket (`SOCK_DGRAM` with `IPPROTO_ICMP` or
//! `IPPROTO_ICMPV6`), which needs no privilege, and a raw one (`SOCK_RAW`), which BusyBox's
//! `ping` opens and a guest, being root, may open. Both are served here, and only for echo: a
//! guest sends echo requests and reads the replies to its own. A message of another type is
//! `EINVAL`, as Linux's datagram socket answers.
//!
//! - **Identifiers.** A datagram socket's identifier is its port, given by `bind` or chosen at
//!   the first request; it replaces whatever identifier the guest wrote, and its replies come
//!   with it. A raw socket's requests keep their own, and a reply comes back with the one its
//!   request had (for replies from outside the OS, the last request's).
//! - **Replies** are read as Linux gives them: the ICMP message, behind an IPv4 header on a raw
//!   IPv4 socket, from the address that answered, at port 0.
//! - **Where a request goes.** An echo to the OS itself (loopback, the unspecified address,
//!   its address on a network) is answered by the OS ([`Sent::Here`]). Any other destination is
//!   outside the OS: one on its network, which membership grants, or one the policy allows for
//!   [`NetProto::Icmp`], asked before anything else and refused with `EACCES`. The host's
//!   [`HostEchoSocket`] is opened when the first request leaves, charged as every host socket
//!   is, and the host's socket buffers bound the replies it holds.
//! - **What a socket queues** is ICMP messages the OS received: its own replies from the OS,
//!   and on a raw socket every ICMP message of its family the OS received, as on Linux: replies
//!   to other sockets and errors about what any socket sent (`icmp_route.rs`). The queue holds
//!   at most [`MAX_LOCAL_REPLIES`], each charged to the OS.
//! - **Errors** about a datagram socket's requests are kept as Linux keeps them (`err_queue.rs`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, AF_INET6, EPOLLRDNORM, EPOLLWRNORM, IPPROTO_ICMP, IPPROTO_ICMPV6, POLLERR, POLLIN, POLLOUT,
    SOCK_DGRAM, SOCK_RAW,
};

use crate::budget::{BudgetGuard, MemoryBudget};
use crate::event::WaitQueue;

use super::SocketRecvOutcome;
use super::addr::{GuestSockAddr, NetNamespace, NetworkConfig};
use super::err_queue::ErrQueue;
use super::host_net::HostEchoSocket;
use super::host_notify::spawn_dgram_notifier;
use super::host_udp::HostSockEnv;
use super::icmp::{ECHO_HEADER, Echo, EchoKind, MAX_ECHO_MESSAGE, with_ipv4_header};
use super::ip_opts::{DEFAULT_TTL, IpOpts};
use super::policy::{NetDirection, NetProto};
use super::tasks::{ARM_ERROR, ARM_READ, ARM_WRITE, NotifierArm, SocketTaskHandle};

/// Most replies from inside the OS a socket holds unread; one more is lost.
pub(super) const MAX_LOCAL_REPLIES: usize = 64;
/// What a queued reply is charged beyond its payload.
const LOCAL_REPLY_OVERHEAD: usize = 64;
/// The longest payload of an echo.
const MAX_PAYLOAD: usize = MAX_ECHO_MESSAGE.saturating_sub(ECHO_HEADER);
/// The identifiers a datagram socket is given when the guest names none.
const AUTO_IDENT_FIRST: u64 = 1024;

/// Whether a socket of `domain`, `base_type` and `protocol` is an echo socket: `Some(raw)`
/// when it is. ICMP of the other family, ICMP on a stream, and a raw socket of anything but
/// ICMP are `EPROTONOSUPPORT`.
pub(super) fn echo_kind(domain: u16, base_type: i32, protocol: i32) -> Result<Option<bool>, Errno> {
    let icmp = match domain {
        AF_INET => IPPROTO_ICMP,
        AF_INET6 => IPPROTO_ICMPV6,
        _ => return Ok(None),
    };
    let any_icmp = protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6;
    match base_type {
        SOCK_DGRAM | SOCK_RAW if protocol == icmp => Ok(Some(base_type == SOCK_RAW)),
        SOCK_RAW => Err(Errno::Eprotonosupport),
        _ if any_icmp => Err(Errno::Eprotonosupport),
        _ => Ok(None),
    }
}

/// What an echo socket is served with: the host's sockets, the OS's network, and the
/// socket's IP options.
pub(super) struct EchoEnv<'a> {
    pub(super) host: HostSockEnv<'a>,
    pub(super) config: &'a NetworkConfig,
    pub(super) ip: IpOpts,
}

/// An echo request the OS answers itself: the reply, which the subsystem delivers to the
/// socket and to the OS's raw sockets.
pub(super) struct LocalEcho {
    pub(super) from: IpAddr,
    pub(super) ident: u16,
    pub(super) seq: u16,
    pub(super) payload: Vec<u8>,
}

/// What became of a request: sent out, or not yet for want of room (`None`), or answered by
/// the OS.
pub(super) enum Sent {
    Out(Option<usize>),
    Here(usize, LocalEcho),
}

/// An ICMP message queued for the guest, without the IP header a raw IPv4 socket reads.
struct Inbound {
    from: IpAddr,
    msg: Vec<u8>,
    _charge: BudgetGuard,
}

/// The host's echo socket behind a guest's, and the task that waits on it.
struct HostEcho {
    sock: Arc<dyn HostEchoSocket>,
    arm: Arc<NotifierArm>,
    /// The time to live the host socket was given.
    ttl: u8,
    _task: SocketTaskHandle,
    _charge: BudgetGuard,
}

pub(super) struct EchoSocket {
    v6: bool,
    raw: bool,
    /// The identifier a datagram socket is given if `bind` names none.
    auto_ident: u16,
    /// A datagram socket's identifier once it has one.
    ident: Option<u16>,
    /// The identifier of the last request a raw socket sent outside the OS.
    last_ident: u16,
    peer: Option<IpAddr>,
    inbox: Mutex<VecDeque<Inbound>>,
    errors: ErrQueue,
    host: Option<HostEcho>,
}

fn unspecified(v6: bool) -> IpAddr {
    if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
}

impl EchoSocket {
    pub(super) fn new(id: u64, v6: bool, raw: bool, budget: &Arc<MemoryBudget>) -> Self {
        let span = u64::from(u16::MAX).saturating_sub(AUTO_IDENT_FIRST);
        let auto = id.checked_rem(span).unwrap_or(0).saturating_add(AUTO_IDENT_FIRST);
        Self {
            v6,
            raw,
            auto_ident: u16::try_from(auto).unwrap_or(u16::MAX),
            ident: None,
            last_ident: 0,
            peer: None,
            inbox: Mutex::new(VecDeque::new()),
            errors: ErrQueue::new(budget),
            host: None,
        }
    }

    fn inbox(&self) -> MutexGuard<'_, VecDeque<Inbound>> {
        self.inbox.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) const fn has_host_socket(&self) -> bool {
        self.host.is_some()
    }

    pub(super) const fn is_raw(&self) -> bool {
        self.raw
    }

    pub(super) const fn is_v6(&self) -> bool {
        self.v6
    }

    pub(super) const fn errors(&self) -> &ErrQueue {
        &self.errors
    }

    pub(super) fn host_sock(&self) -> Option<&Arc<dyn HostEchoSocket>> {
        self.host.as_ref().map(|h| &h.sock)
    }

    /// Gives the host socket, if there is one, the time to live of `ip`.
    pub(super) fn apply_ip(&mut self, ip: &IpOpts) -> Result<(), Errno> {
        let ttl = ip.ttl(self.v6);
        match &mut self.host {
            Some(host) if host.ttl != ttl => {
                host.sock.set_ttl(ttl)?;
                host.ttl = ttl;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The address of a request or `bind`, of the socket's own family. An IPv4-mapped
    /// address on an IPv6 socket is `EINVAL`: ICMPv6 does not reach IPv4.
    fn inet(&self, addr: &GuestSockAddr) -> Result<IpAddr, Errno> {
        let GuestSockAddr::Inet(sa) = addr else { return Err(Errno::Eafnosupport) };
        match sa.ip() {
            IpAddr::V4(_) if self.v6 => Err(Errno::Eafnosupport),
            IpAddr::V6(_) if !self.v6 => Err(Errno::Eafnosupport),
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => Err(Errno::Einval),
            ip => Ok(ip),
        }
    }

    /// `bind`: an address of the OS, and for a datagram socket its identifier as the port.
    pub(super) fn bind(&mut self, addr: &GuestSockAddr, config: &NetworkConfig) -> Result<GuestSockAddr, Errno> {
        let ip = self.inet(addr)?;
        if self.ident.is_some() {
            return Err(Errno::Einval);
        }
        let own = ip.is_unspecified() || ip.is_loopback() || config.link().is_some_and(|l| l.is_own(ip));
        if config.namespace == NetNamespace::Own && !own {
            return Err(Errno::Eaddrnotavail);
        }
        let port = match addr {
            GuestSockAddr::Inet(sa) if sa.port() != 0 => sa.port(),
            _ => self.auto_ident,
        };
        if self.raw {
            return Ok(GuestSockAddr::Inet(SocketAddr::new(ip, 0)));
        }
        self.ident = Some(port);
        Ok(GuestSockAddr::Inet(SocketAddr::new(ip, port)))
    }

    /// `connect`: where later requests go. One the policy would refuse every request to is
    /// refused here.
    pub(super) fn connect(&mut self, peer: &GuestSockAddr, config: &NetworkConfig, env: &HostSockEnv<'_>) -> Result<(), Errno> {
        let ip = self.inet(peer)?;
        let sa = SocketAddr::new(ip, 0);
        if !config.stays_in_os(sa) {
            reach(config, env, sa)?;
        }
        self.peer = Some(ip);
        Ok(())
    }

    pub(super) const fn peer(&self) -> Option<IpAddr> {
        self.peer
    }

    /// Sends one echo request.
    pub(super) fn send(
        &mut self,
        data: &[u8],
        dest: Option<&GuestSockAddr>,
        bound: &mut Option<GuestSockAddr>,
        wq: &WaitQueue,
        env: &EchoEnv<'_>,
    ) -> Result<Sent, Errno> {
        if let Some(errno) = self.errors.take_pending() {
            return Err(errno);
        }
        let to = match dest {
            Some(addr) => self.inet(addr)?,
            None => self.peer.ok_or(Errno::Edestaddrreq)?,
        };
        if data.len() > MAX_ECHO_MESSAGE {
            return Err(Errno::Emsgsize);
        }
        let request = Echo::parse(data, EchoKind::request(self.v6)).ok_or(Errno::Einval)?;
        let sa = SocketAddr::new(to, 0);
        let stays = env.config.stays_in_os(sa);
        if !stays {
            reach(env.config, &env.host, sa)?;
        }
        let ident = if self.raw {
            request.ident
        } else {
            let ident = *self.ident.get_or_insert(self.auto_ident);
            if bound.is_none() {
                *bound = Some(GuestSockAddr::Inet(SocketAddr::new(unspecified(self.v6), ident)));
            }
            ident
        };
        if stays {
            // Linux answers an echo to "this machine" from loopback.
            let from = match to {
                IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
                other => other,
            };
            let reply = LocalEcho { from, ident, seq: request.seq, payload: request.payload.to_vec() };
            return Ok(Sent::Here(data.len(), reply));
        }
        let host = self.host_socket(wq, env)?;
        match host.sock.try_send_echo(to, request.seq, request.payload) {
            Ok(_) => {
                self.last_ident = ident;
                Ok(Sent::Out(Some(data.len())))
            }
            // The sender sleeps on `POLLOUT`: the notifier wakes it when the host has room.
            Err(Errno::Eagain) => {
                host.arm.arm(ARM_WRITE);
                Ok(Sent::Out(None))
            }
            Err(e) => Err(e),
        }
    }

    /// Queues an ICMP message from `from` for the guest, charged to `budget` until it is read.
    /// One the queue has no room for is lost, as a full receive buffer loses it; one the budget
    /// has no room for is `ENOBUFS`.
    pub(super) fn deliver(&self, from: IpAddr, msg: Vec<u8>, budget: &Arc<MemoryBudget>) -> Result<(), Errno> {
        let cost = u64::try_from(msg.len().saturating_add(LOCAL_REPLY_OVERHEAD)).unwrap_or(u64::MAX);
        let mut inbox = self.inbox();
        if inbox.len() >= MAX_LOCAL_REPLIES {
            return Ok(());
        }
        let charge = budget.try_reserve(cost).map_err(|_| Errno::Enobufs)?;
        inbox.push_back(Inbound { from, msg, _charge: charge });
        Ok(())
    }

    /// The host's echo socket, opened the first time a request leaves the OS with the time to
    /// live of the socket's options. Its replies and errors wake the OS's raw sockets.
    fn host_socket(&mut self, wq: &WaitQueue, env: &EchoEnv<'_>) -> Result<&HostEcho, Errno> {
        if self.host.is_none() {
            let host = &env.host;
            let charge = host.charge()?;
            let sock = host.host_net.open_echo(self.v6)?;
            let ttl = env.ip.ttl(self.v6);
            if ttl != DEFAULT_TTL {
                sock.set_ttl(ttl)?;
            }
            let arm = Arc::new(NotifierArm::new(0));
            let also = if self.raw { None } else { host.also_wake(POLLIN | POLLERR) };
            let task = spawn_dgram_notifier(Arc::clone(&sock), Arc::clone(&arm), wq.clone(), also, host.tasks)?;
            self.host = Some(HostEcho { sock, arm, ttl, _task: task, _charge: charge });
        }
        self.host.as_ref().ok_or(Errno::Eio)
    }

    /// The next message, as the guest reads it. `own` is the OS's address on its network, the
    /// destination a raw IPv4 socket's header shows for a message from outside.
    pub(super) fn try_recv(&self, max_len: usize, peek: bool, own: Option<Ipv4Addr>) -> Result<SocketRecvOutcome, Errno> {
        if let Some(errno) = self.errors.take_pending() {
            return Err(errno);
        }
        let mut inbox = self.inbox();
        if let Some(head) = inbox.front() {
            let (msg, from) = (self.framed(head.from, head.msg.clone(), own), head.from);
            if !peek {
                inbox.pop_front();
            }
            return Ok(Some(cut(msg, reply_source(from), max_len)));
        }
        drop(inbox);
        let Some(host) = &self.host else { return Ok(None) };
        let mut buf = vec![0_u8; MAX_PAYLOAD];
        match host.sock.try_recv_echo(&mut buf, peek) {
            Ok(reply) => {
                buf.truncate(reply.len);
                let msg = self.reply(self.host_ident(), reply.seq, &buf);
                Ok(Some(cut(self.framed(reply.from, msg, own), reply_source(reply.from), max_len)))
            }
            Err(Errno::Eagain) => {
                host.arm.arm(ARM_READ);
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Takes the next reply of the host socket, for the OS's raw sockets to read as well:
    /// who sent it, its sequence number and its payload.
    pub(super) fn take_host_reply(&self) -> Option<(IpAddr, u16, Vec<u8>)> {
        let host = self.host.as_ref()?;
        let mut buf = vec![0_u8; MAX_PAYLOAD];
        let reply = host.sock.try_recv_echo(&mut buf, false).ok()?;
        buf.truncate(reply.len);
        Some((reply.from, reply.seq, buf))
    }

    /// The identifier requests outside the OS went with, which their replies and errors come
    /// back with.
    pub(super) fn host_ident(&self) -> u16 {
        if self.raw { self.last_ident } else { self.ident.unwrap_or(self.auto_ident) }
    }

    /// An echo reply of the socket's family.
    pub(super) fn reply(&self, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        Echo { kind: EchoKind::reply(self.v6), ident, seq, payload }.encode()
    }

    /// `msg` as the socket reads it: behind an IPv4 header on a raw IPv4 socket.
    fn framed(&self, from: IpAddr, msg: Vec<u8>, own: Option<Ipv4Addr>) -> Vec<u8> {
        match from {
            IpAddr::V4(src) if self.raw => {
                let dst = if src.is_loopback() { src } else { own.unwrap_or(Ipv4Addr::UNSPECIFIED) };
                with_ipv4_header(&msg, src, dst)
            }
            _ => msg,
        }
    }

    pub(super) fn poll_events(&self) -> u32 {
        let waiting = !self.inbox().is_empty()
            || self.host.as_ref().is_some_and(|h| h.sock.try_recv_echo(&mut [0_u8; 1], true) != Err(Errno::Eagain));
        let mut ev = POLLOUT | EPOLLWRNORM;
        if self.errors.any() {
            ev |= POLLERR;
        }
        if waiting { ev | POLLIN | EPOLLRDNORM } else { ev }
    }

    /// The length of the next reply, 0 when there is none.
    pub(super) fn readable_len(&self, own: Option<Ipv4Addr>) -> usize {
        self.try_recv(MAX_ECHO_MESSAGE.saturating_add(64), true, own)
            .ok()
            .flatten()
            .map_or(0, |(msg, _, _, _)| msg.len())
    }

    pub(super) fn arm_interest(&self, mask: u32) {
        if let Some(host) = &self.host {
            if (mask & (POLLIN | EPOLLRDNORM)) != 0 || mask == 0 {
                host.arm.arm(ARM_READ);
            }
            host.arm.arm(ARM_ERROR);
        }
    }

    /// Has the notifier report the next reply or error of the host socket, which a raw socket
    /// of the OS waits for.
    pub(super) fn arm_for_raw(&self) {
        if let Some(host) = &self.host {
            host.arm.arm(ARM_READ | ARM_ERROR);
        }
    }

    pub(super) fn take_so_error(&self) -> i32 {
        match self.errors.take_pending() {
            Some(errno) => errno as i32,
            None => self.host.as_ref().and_then(|h| h.sock.take_error()).map_or(0, |e| e as i32),
        }
    }
}

/// Whether the guest may send an echo to `sa`, outside the OS.
fn reach(config: &NetworkConfig, env: &HostSockEnv<'_>, sa: SocketAddr) -> Result<(), Errno> {
    config.reach(sa, || config.policy.allows(NetDirection::Outbound, NetProto::Icmp, sa, env.host_net))
}

fn reply_source(from: IpAddr) -> GuestSockAddr {
    GuestSockAddr::Inet(SocketAddr::new(from, 0))
}

/// `msg` cut to what the guest reads, and whether it was longer.
fn cut(mut msg: Vec<u8>, from: GuestSockAddr, max_len: usize) -> (Vec<u8>, Option<GuestSockAddr>, Vec<u64>, bool) {
    let truncated = msg.len() > max_len;
    msg.truncate(max_len);
    (msg, Some(from), Vec::new(), truncated)
}
