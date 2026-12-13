//! Minimal Linux `AF_NETLINK` (`NETLINK_ROUTE`) socket implementation.
//!
//! Serves `RTM_GETLINK`, `RTM_GETADDR`, and `RTM_GETROUTE` queries (used by musl `getifaddrs`,
//! BusyBox `ip`, ZeroMQ `ip_resolver`, Go `net.Interfaces`, etc.) with `lo` (`127.0.0.1/8`,
//! `::1/128`) and, for an OS on a network, its link (`netlink_link.rs`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, AF_INET6, AF_UNSPEC, EPOLLRDNORM, EPOLLWRNORM, NETLINK_ROUTE, POLLIN, POLLOUT,
};

use super::SocketRecvOutcome;
use super::addr::GuestSockAddr;
use super::link::NetLink;
use super::netlink_link;
use crate::budget::{BudgetGuard, MemoryBudget};
use crate::charge::NETLINK_MSG_BYTES;
use crate::event::WaitQueue;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_MULTI: u16 = 0x0002;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP_MASK: u16 = 0x0300; // NLM_F_ROOT | NLM_F_MATCH

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_GETROUTE: u16 = 26;

const ARPHRD_LOOPBACK: u16 = 772;
const IFF_LOOPBACK_FLAGS: u32 = 0x0001_0049; // IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP
const LO_INDEX: u32 = 1;
const LO_MTU: u32 = 65_536;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_QDISC: u16 = 6;
const IFLA_TXQLEN: u16 = 13;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_F_PERMANENT: u8 = 0x80;
const RT_SCOPE_HOST: u8 = 254;

/// Replies the guest has not read: a request is refused with `ENOBUFS` while this many bytes
/// wait, so a guest that asks and never reads grows nothing.
const NETLINK_RX_CAP: u64 = 65_536;

/// The replies waiting to be read, and what they are charged.
struct NetlinkRx {
    queue: VecDeque<Vec<u8>>,
    charge: BudgetGuard,
}

fn msg_cost(msg: &[u8]) -> u64 {
    u64::try_from(msg.len()).unwrap_or(u64::MAX).saturating_add(NETLINK_MSG_BYTES)
}

pub(super) struct NetlinkSocket {
    port_id: u32,
    groups: u32,
    /// The OS's link to a network, if it has one.
    link: Option<NetLink>,
    rx_queue: Mutex<NetlinkRx>,
    wq: WaitQueue,
}

impl NetlinkSocket {
    pub(super) fn new(
        protocol: i32,
        wq: WaitQueue,
        budget: &Arc<MemoryBudget>,
        link: Option<NetLink>,
    ) -> Result<Self, Errno> {
        if protocol != NETLINK_ROUTE {
            return Err(Errno::Eprotonosupport);
        }
        let rx = NetlinkRx { queue: VecDeque::new(), charge: budget.reservation() };
        Ok(Self { port_id: 0, groups: 0, link, rx_queue: Mutex::new(rx), wq })
    }

    pub(super) fn bind(&mut self, sock_id: u64, addr: GuestSockAddr) -> Result<GuestSockAddr, Errno> {
        let GuestSockAddr::Netlink { pid, groups } = addr else {
            return Err(Errno::Einval);
        };
        self.port_id = if pid == 0 { auto_port_id(sock_id) } else { pid };
        self.groups = groups;
        Ok(GuestSockAddr::Netlink { pid: self.port_id, groups: self.groups })
    }

    pub(super) fn send(&mut self, sock_id: u64, data: &[u8]) -> Result<usize, Errno> {
        if self.port_id == 0 {
            self.port_id = auto_port_id(sock_id);
        }
        if self.rx_queue.lock().is_ok_and(|rx| rx.charge.bytes() >= NETLINK_RX_CAP) {
            return Err(Errno::Enobufs);
        }
        let mut replies = Vec::new();
        let mut off = 0_usize;
        while off.saturating_add(NLMSG_HDRLEN) <= data.len() {
            let hdr = data.get(off..off.saturating_add(NLMSG_HDRLEN)).ok_or(Errno::Einval)?;
            let msg_len = usize::try_from(read_u32(hdr, 0)).unwrap_or(0);
            if msg_len < NLMSG_HDRLEN || off.saturating_add(msg_len) > data.len() {
                break;
            }
            let msg_type = read_u16(hdr, 4);
            let msg_flags = read_u16(hdr, 6);
            let seq = read_u32(hdr, 8);
            let payload = data.get(off.saturating_add(NLMSG_HDRLEN)..off.saturating_add(msg_len)).unwrap_or(&[]);
            self.handle_message(msg_type, msg_flags, seq, hdr, payload, &mut replies);
            let step = align4(msg_len);
            if step == 0 {
                break;
            }
            off = off.saturating_add(step);
        }
        if !replies.is_empty() {
            let mut refused = false;
            if let Ok(mut rx) = self.rx_queue.lock() {
                for msg in replies {
                    if rx.charge.try_grow(msg_cost(&msg)).is_err() {
                        refused = true;
                        break;
                    }
                    rx.queue.push_back(msg);
                }
            }
            self.wq.notify(POLLIN | EPOLLRDNORM);
            if refused {
                return Err(Errno::Enobufs);
            }
        }
        Ok(data.len())
    }

    fn handle_message(
        &self,
        msg_type: u16,
        msg_flags: u16,
        seq: u32,
        req_hdr: &[u8],
        payload: &[u8],
        out: &mut Vec<Vec<u8>>,
    ) {
        let is_dump = (msg_flags & NLM_F_DUMP_MASK) != 0;
        let reply_flags = if is_dump { NLM_F_MULTI } else { 0 };
        match msg_type {
            RTM_GETLINK => {
                out.push(build_lo_newlink(reply_flags, seq, self.port_id));
                if let Some(link) = &self.link {
                    out.push(netlink_link::newlink(link, reply_flags, seq, self.port_id));
                }
                if is_dump {
                    out.push(build_done(seq, self.port_id));
                }
            }
            RTM_GETADDR => {
                let req_family = payload.first().copied().unwrap_or(0);
                let fam = u16::from(req_family);
                if fam == AF_UNSPEC || fam == AF_INET {
                    out.push(build_lo_newaddr_v4(reply_flags, seq, self.port_id));
                    if let Some(link) = &self.link {
                        out.push(netlink_link::newaddr(link, reply_flags, seq, self.port_id));
                    }
                }
                if fam == AF_UNSPEC || fam == AF_INET6 {
                    out.push(build_lo_newaddr_v6(reply_flags, seq, self.port_id));
                }
                if is_dump {
                    out.push(build_done(seq, self.port_id));
                }
            }
            RTM_GETROUTE => {
                let fam = u16::from(payload.first().copied().unwrap_or(0));
                if let (Some(link), true) = (&self.link, fam == AF_UNSPEC || fam == AF_INET) {
                    out.extend(netlink_link::routes(link, NLM_F_MULTI, seq, self.port_id));
                }
                out.push(build_done(seq, self.port_id));
            }
            NLMSG_NOOP => {
                if (msg_flags & NLM_F_ACK) != 0 {
                    out.push(build_error(0, seq, self.port_id, req_hdr));
                }
            }
            _ => {
                let err_code = i32::from(Errno::Eopnotsupp as i16).saturating_neg();
                out.push(build_error(err_code, seq, self.port_id, req_hdr));
            }
        }
    }

    pub(super) fn try_recv(&self, max_len: usize, peek: bool) -> Result<SocketRecvOutcome, Errno> {
        let mut rx = self.rx_queue.lock().map_err(|_| Errno::Eio)?;
        let Some(msg) = (if peek { rx.queue.front().cloned() } else { rx.queue.pop_front() }) else {
            return Ok(None);
        };
        if !peek {
            rx.charge.shrink(msg_cost(&msg));
        }
        let truncated = msg.len() > max_len;
        let bytes = msg.get(..msg.len().min(max_len)).unwrap_or(&[]).to_vec();
        let peer = GuestSockAddr::Netlink { pid: 0, groups: 0 };
        Ok(Some((bytes, Some(peer), Vec::new(), truncated)))
    }

    #[must_use]
    pub(super) fn poll_events(&self) -> u32 {
        let mut ev = POLLOUT | EPOLLWRNORM;
        if self.rx_queue.lock().is_ok_and(|rx| !rx.queue.is_empty()) {
            ev |= POLLIN | EPOLLRDNORM;
        }
        ev
    }
}

fn auto_port_id(sock_id: u64) -> u32 {
    u32::try_from(sock_id).unwrap_or(1).max(1)
}

const fn align4(len: usize) -> usize {
    len.saturating_add(3) & !3
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    buf.get(off..off.saturating_add(2))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_le_bytes)
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    buf.get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes)
}

pub(super) fn push_rtattr(dst: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let raw_len = 4_usize.saturating_add(payload.len());
    let len_u16 = u16::try_from(raw_len).unwrap_or(u16::MAX);
    dst.extend_from_slice(&len_u16.to_le_bytes());
    dst.extend_from_slice(&rta_type.to_le_bytes());
    dst.extend_from_slice(payload);
    let pad = align4(raw_len).saturating_sub(raw_len);
    dst.resize(dst.len().saturating_add(pad), 0);
}

pub(super) fn finish_nlmsg(msg_type: u16, flags: u16, seq: u32, pid: u32, body: &[u8]) -> Vec<u8> {
    let total = align4(NLMSG_HDRLEN.saturating_add(body.len()));
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&u32::try_from(total).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(total, 0);
    out
}

fn build_done(seq: u32, pid: u32) -> Vec<u8> {
    finish_nlmsg(NLMSG_DONE, NLM_F_MULTI, seq, pid, &0_i32.to_le_bytes())
}

fn build_error(err_code: i32, seq: u32, pid: u32, req_hdr: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4_usize.saturating_add(req_hdr.len()));
    body.extend_from_slice(&err_code.to_le_bytes());
    body.extend_from_slice(req_hdr);
    finish_nlmsg(NLMSG_ERROR, 0, seq, pid, &body)
}

fn build_lo_newlink(flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    body.push(0); // ifi_family = AF_UNSPEC
    body.push(0); // __ifi_pad
    body.extend_from_slice(&ARPHRD_LOOPBACK.to_le_bytes());
    body.extend_from_slice(&LO_INDEX.to_le_bytes());
    body.extend_from_slice(&IFF_LOOPBACK_FLAGS.to_le_bytes());
    body.extend_from_slice(&0_u32.to_le_bytes()); // ifi_change
    push_rtattr(&mut body, IFLA_IFNAME, b"lo\0");
    push_rtattr(&mut body, IFLA_MTU, &LO_MTU.to_le_bytes());
    push_rtattr(&mut body, IFLA_QDISC, b"noqueue\0");
    push_rtattr(&mut body, IFLA_TXQLEN, &1000_u32.to_le_bytes());
    push_rtattr(&mut body, IFLA_ADDRESS, &[0_u8; 6]);
    push_rtattr(&mut body, IFLA_BROADCAST, &[0_u8; 6]);
    finish_nlmsg(RTM_NEWLINK, flags, seq, pid, &body)
}

fn build_lo_newaddr_v4(flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(40);
    body.push(u8::try_from(AF_INET).unwrap_or(2));
    body.push(8); // /8
    body.push(IFA_F_PERMANENT);
    body.push(RT_SCOPE_HOST);
    body.extend_from_slice(&LO_INDEX.to_le_bytes());
    push_rtattr(&mut body, IFA_ADDRESS, &[127, 0, 0, 1]);
    push_rtattr(&mut body, IFA_LOCAL, &[127, 0, 0, 1]);
    push_rtattr(&mut body, IFA_LABEL, b"lo\0");
    finish_nlmsg(RTM_NEWADDR, flags, seq, pid, &body)
}

fn build_lo_newaddr_v6(flags: u16, seq: u32, pid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(56);
    body.push(u8::try_from(AF_INET6).unwrap_or(10));
    body.push(128); // /128
    body.push(IFA_F_PERMANENT);
    body.push(RT_SCOPE_HOST);
    body.extend_from_slice(&LO_INDEX.to_le_bytes());
    let lo6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    push_rtattr(&mut body, IFA_ADDRESS, &lo6);
    push_rtattr(&mut body, IFA_LOCAL, &lo6);
    finish_nlmsg(RTM_NEWADDR, flags, seq, pid, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_msg(msg_type: u16, flags: u16, seq: u32, family: u8) -> Vec<u8> {
        finish_nlmsg(msg_type, flags, seq, 0, &[family, 0, 0, 0])
    }

    #[test]
    fn netlink_bind_getlink_and_getaddr_roundtrip() {
        let mut nl = NetlinkSocket::new(NETLINK_ROUTE, WaitQueue::new(), &MemoryBudget::new(1 << 20), None).unwrap_or_else(|_| unreachable_err());
        let bound = nl.bind(7, GuestSockAddr::Netlink { pid: 0, groups: 0 });
        assert_eq!(bound, Ok(GuestSockAddr::Netlink { pid: 7, groups: 0 }));
        assert_eq!(nl.poll_events(), POLLOUT | EPOLLWRNORM);

        // RTM_GETLINK dump -> RTM_NEWLINK(lo) + NLMSG_DONE
        let req = req_msg(RTM_GETLINK, NLM_F_DUMP_MASK | 1, 42, 0);
        assert_eq!(nl.send(7, &req), Ok(req.len()));
        assert_eq!(nl.poll_events() & POLLIN, POLLIN);

        let r1 = nl.try_recv(4096, false).ok().flatten();
        let bytes1 = r1.as_ref().map(|t| t.0.as_slice()).unwrap_or(&[]);
        assert_eq!(read_u16(bytes1, 4), RTM_NEWLINK);
        assert_eq!(read_u32(bytes1, 8), 42);
        assert_eq!(read_u32(bytes1, 12), 7);
        assert!(bytes1.windows(3).any(|w| w == b"lo\0"));

        let r2 = nl.try_recv(4096, false).ok().flatten();
        let bytes2 = r2.as_ref().map(|t| t.0.as_slice()).unwrap_or(&[]);
        assert_eq!(read_u16(bytes2, 4), NLMSG_DONE);
        assert_eq!(nl.try_recv(4096, false), Ok(None));

        // RTM_GETADDR(AF_UNSPEC) -> IPv4 127.0.0.1 + IPv6 ::1 + NLMSG_DONE
        let addr_req = req_msg(RTM_GETADDR, NLM_F_DUMP_MASK | 1, 99, 0);
        assert_eq!(nl.send(7, &addr_req), Ok(addr_req.len()));
        let a1 = nl.try_recv(4096, false).ok().flatten();
        let a2 = nl.try_recv(4096, false).ok().flatten();
        let a3 = nl.try_recv(4096, false).ok().flatten();
        assert_eq!(read_u16(a1.as_ref().map_or(&[][..], |t| &t.0), 4), RTM_NEWADDR);
        assert_eq!(a1.as_ref().and_then(|t| t.0.get(16)).copied(), Some(2));
        assert_eq!(read_u16(a2.as_ref().map_or(&[][..], |t| &t.0), 4), RTM_NEWADDR);
        assert_eq!(a2.as_ref().and_then(|t| t.0.get(16)).copied(), Some(10));
        assert_eq!(read_u16(a3.as_ref().map_or(&[][..], |t| &t.0), 4), NLMSG_DONE);
    }

    #[test]
    fn netlink_rejects_unsupported_protocol_and_reports_error_for_unknown_type() {
        assert_eq!(NetlinkSocket::new(99, WaitQueue::new(), &MemoryBudget::new(1 << 20), None).err(), Some(Errno::Eprotonosupport));
        let mut nl = NetlinkSocket::new(NETLINK_ROUTE, WaitQueue::new(), &MemoryBudget::new(1 << 20), None).unwrap_or_else(|_| unreachable_err());
        let bad = req_msg(250, 1, 5, 0);
        assert_eq!(nl.send(3, &bad), Ok(bad.len()));
        let reply = nl.try_recv(4096, false).ok().flatten();
        let b = reply.as_ref().map_or(&[][..], |t| &t.0);
        assert_eq!(read_u16(b, 4), NLMSG_ERROR);
        assert_eq!(read_u32(b, 8), 5);
        assert_eq!(read_u32(b, 12), 3);
    }

    fn unreachable_err() -> NetlinkSocket {
        let budget = MemoryBudget::new(1 << 20);
        let rx = NetlinkRx { queue: VecDeque::new(), charge: budget.reservation() };
        NetlinkSocket { port_id: 0, groups: 0, link: None, rx_queue: Mutex::new(rx), wq: WaitQueue::new() }
    }
}
