//! Where the ICMP messages the OS receives go (`docs/arch.md` §12.6), as on Linux:
//!
//! - An echo reply goes to the socket whose request it answers, and an error to the socket
//!   that sent the datagram it is about, which keeps it as `err_queue.rs` says.
//! - Every raw ICMP socket of the same family gets a copy of each: what `traceroute` reads, on a
//!   socket other than the one it sends its probes from. An error is rebuilt as the guest's
//!   datagram would have been quoted, with the guest's own port or identifier.
//!
//! The OS's own answers (an echo to itself, a datagram to one of its ports nobody has) are
//! delivered when they are made. What host sockets received is taken in when a socket that
//! reads it looks ([`NetSubsystem::take_in_icmp`]): a socket its own errors, a raw socket
//! those of every host socket of the OS and the replies of every other echo socket. The raw
//! sockets share one wait queue, which the notifier of each such host socket wakes.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, AF_INET6, EPOLLRDNORM, IP_RECVERR, IPPROTO_IP, IPPROTO_IPV6, IPV6_RECVERR, POLLERR, POLLIN,
    SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6,
};

use super::echo::{EchoSocket, LocalEcho};
use super::err_queue::QueuedError;
use super::host_net::IcmpError;
use super::icmp::{Echo, EchoKind};
use super::icmp_error::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP, encode_error};
use super::{GuestSockAddr, NetSubsystem, SocketEntry, SocketState};

/// Most messages one look takes in from one host socket.
const MAX_TAKEN_PER_SOCKET: usize = 64;

/// An error `recvmsg(MSG_ERRQUEUE)` reads: the data and the name, and the control message,
/// a `sock_extended_err` and the address of who sent the error, at `level` and `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrQueueRead {
    pub data: Vec<u8>,
    pub name: GuestSockAddr,
    pub level: i32,
    pub kind: i32,
    pub cmsg: Vec<u8>,
}

impl NetSubsystem {
    /// The raw ICMP sockets of the family of `v6`.
    fn raw_sockets(&self, v6: bool) -> impl Iterator<Item = (u64, &EchoSocket)> {
        self.sockets.iter().filter_map(move |(&id, s)| match &s.state {
            SocketState::Echo(e) if e.is_raw() && e.is_v6() == v6 => Some((id, e)),
            _ => None,
        })
    }

    /// Gives every raw socket of the family of `v6` but `except` a copy of `msg` from `from`.
    fn copy_to_raw(&self, v6: bool, except: u64, from: IpAddr, msg: &[u8]) {
        let mut any = false;
        for (_, raw) in self.raw_sockets(v6).filter(|(id, _)| *id != except) {
            // A copy the socket has no room for is lost, as on Linux.
            any |= raw.deliver(from, msg.to_vec(), &self.budget).is_ok();
        }
        if any {
            self.raw_wq.notify(POLLIN | EPOLLRDNORM);
        }
    }

    /// Delivers the OS's reply to an echo request of `owner`, and a copy to every other raw
    /// socket. `ENOBUFS` when the budget has no room for the owner's.
    pub(super) fn deliver_reply(&self, owner: u64, reply: &LocalEcho) -> Result<(), Errno> {
        let Some((s, SocketState::Echo(e))) = self.sockets.get(&owner).map(|s| (s, &s.state)) else { return Ok(()) };
        let msg = e.reply(reply.ident, reply.seq, &reply.payload);
        e.deliver(reply.from, msg.clone(), &self.budget)?;
        s.wq.notify(POLLIN | EPOLLRDNORM);
        self.copy_to_raw(e.is_v6(), owner, reply.from, &msg);
        Ok(())
    }

    /// Delivers an ICMP error about a datagram `owner` sent: to `owner`, and to every raw socket.
    pub(super) fn deliver_error(&self, owner: u64, err: &IcmpError) {
        let Some(s) = self.sockets.get(&owner) else { return };
        let v6 = err.is_v6();
        let (proto, port, reported) = match &s.state {
            SocketState::Datagram(dg) => {
                let port = bound_port(s);
                let quoted = (err.payload.clone(), err.to);
                (PROTO_UDP, port, dg.errors().report(err, quoted, s.ip.recverr, dg.peer().is_some()))
            }
            SocketState::Echo(e) => {
                let ident = e.host_ident();
                let reported = !e.is_raw() && {
                    let request = Echo { kind: EchoKind::request(v6), ident, seq: err.seq, payload: &err.payload };
                    let quoted = (request.encode(), SocketAddr::new(err.to.ip(), 0));
                    e.errors().report(err, quoted, s.ip.recverr, e.peer().is_some())
                };
                (if v6 { PROTO_ICMPV6 } else { PROTO_ICMP }, ident, reported)
            }
            _ => return,
        };
        if reported {
            s.wq.notify(POLLERR);
        }
        let src = SocketAddr::new(self.source_ip(s, err.to.ip()), port);
        self.copy_to_raw(v6, u64::MAX, err.from, &encode_error(err, proto, src));
    }

    /// The address a datagram of `s` to `to` went from: the one it is bound to, or the OS's
    /// own on the way there.
    fn source_ip(&self, s: &SocketEntry, to: IpAddr) -> IpAddr {
        if let Some(GuestSockAddr::Inet(bound)) = &s.bound_addr {
            if !bound.ip().is_unspecified() {
                return bound.ip();
            }
        }
        match to {
            IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(_) => IpAddr::V4(self.own_v4().unwrap_or(Ipv4Addr::UNSPECIFIED)),
            IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }

    /// Takes in what host sockets received for `reader` to read: its own errors, and for a raw
    /// socket the errors of every host socket of the OS and the replies of every other echo
    /// socket.
    pub(super) fn take_in_icmp(&self, reader: u64) {
        let raw_reader = self.is_raw_icmp(reader);
        let ids: Vec<u64> = if raw_reader { self.sockets.keys().copied().collect() } else { vec![reader] };
        for id in ids {
            let Some(s) = self.sockets.get(&id) else { continue };
            let mut errors = Vec::new();
            let mut replies = Vec::new();
            let mut take = |next: &dyn Fn() -> Result<IcmpError, Errno>| {
                errors.extend((0..MAX_TAKEN_PER_SOCKET).map_while(|_| next().ok()));
            };
            match &s.state {
                SocketState::Datagram(dg) => {
                    if let Some(hu) = dg.host_udp().filter(|hu| hu.watching()) {
                        take(&|| hu.sock().try_recv_error());
                    }
                }
                SocketState::Echo(e) => {
                    if let Some(sock) = e.host_sock() {
                        take(&|| sock.try_recv_error());
                    }
                    if raw_reader && id != reader {
                        replies.extend((0..MAX_TAKEN_PER_SOCKET).map_while(|_| e.take_host_reply()).map(|(from, seq, payload)| {
                            LocalEcho { from, ident: e.host_ident(), seq, payload }
                        }));
                    }
                }
                _ => {}
            }
            for err in &errors {
                self.deliver_error(id, err);
            }
            for reply in &replies {
                // The owner's is lost when it has no room, and the raw sockets' with it.
                let _ = self.deliver_reply(id, reply);
            }
        }
    }

    pub(super) fn is_raw_icmp(&self, sock_id: u64) -> bool {
        matches!(self.sockets.get(&sock_id).map(|s| &s.state), Some(SocketState::Echo(e)) if e.is_raw())
    }

    /// Has the notifier of every host socket whose ICMP messages a raw socket reads report the
    /// next one.
    pub(super) fn arm_for_raw(&self) {
        for s in self.sockets.values() {
            match &s.state {
                SocketState::Datagram(dg) => {
                    if let Some(hu) = dg.host_udp() {
                        hu.arm_errors();
                    }
                }
                SocketState::Echo(e) => e.arm_for_raw(),
                _ => {}
            }
        }
    }

    /// Whether a host socket of the OS can bring a raw socket something.
    pub(super) fn raw_has_sources(&self) -> bool {
        self.sockets.values().any(|s| match &s.state {
            SocketState::Datagram(dg) => dg.host_udp().is_some_and(|hu| hu.watching()),
            SocketState::Echo(e) => e.has_host_socket(),
            _ => false,
        })
    }

    /// `recvmsg(MSG_ERRQUEUE)`: the oldest error the socket queued, taken unless `peek`;
    /// `EAGAIN` when there is none, as Linux never waits for one.
    pub fn recv_error(&self, sock_id: u64, peek: bool) -> Result<ErrQueueRead, Errno> {
        self.take_in_icmp(sock_id);
        let s = self.sockets.get(&sock_id).ok_or(Errno::Ebadf)?;
        let queued = match &s.state {
            SocketState::Datagram(dg) => dg.errors().pop(peek),
            SocketState::Echo(e) => e.errors().pop(peek),
            _ => None,
        };
        queued.map(|q| errqueue_read(&q)).ok_or(Errno::Eagain)
    }
}

fn bound_port(s: &SocketEntry) -> u16 {
    match &s.bound_addr {
        Some(GuestSockAddr::Inet(sa)) => sa.port(),
        _ => 0,
    }
}

/// What `recvmsg(MSG_ERRQUEUE)` reads of `q`: its `sock_extended_err` is the errno, the
/// origin, the ICMP type, code and information, and behind it who sent the error
/// (`SO_EE_OFFENDER`).
fn errqueue_read(q: &QueuedError) -> ErrQueueRead {
    let v6 = q.err.is_v6();
    let (level, kind, origin, domain) = if v6 {
        (IPPROTO_IPV6, IPV6_RECVERR, SO_EE_ORIGIN_ICMP6, AF_INET6)
    } else {
        (IPPROTO_IP, IP_RECVERR, SO_EE_ORIGIN_ICMP, AF_INET)
    };
    let mut cmsg = Vec::with_capacity(44);
    cmsg.extend_from_slice(&(q.errno as u32).to_le_bytes());
    cmsg.extend_from_slice(&[origin, q.err.kind, q.err.code, 0]);
    cmsg.extend_from_slice(&q.err.info.to_le_bytes());
    cmsg.extend_from_slice(&0_u32.to_le_bytes());
    cmsg.extend_from_slice(&GuestSockAddr::Inet(SocketAddr::new(q.err.from, 0)).encode_for_family(domain));
    ErrQueueRead { data: q.data.clone(), name: GuestSockAddr::Inet(q.name), level, kind, cmsg }
}
