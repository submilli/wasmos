//! ICMP errors (RFC 792, RFC 4443): what one says, read by a host from the wire
//! ([`parse_error`]); what Linux makes of it ([`IcmpError::errno`]); and the message a guest's
//! raw socket reads ([`encode_error`]), which quotes the datagram the guest sent as the guest
//! sent it.
//!
//! An error is an ICMP header (type, code, checksum, a word of information) and the start of
//! the datagram it is about: its IP header and at least the eight bytes after it, which are a
//! UDP header or an echo request's. As in `icmp.rs`, an ICMPv6 checksum, which covers the IP
//! addresses, is left zero.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use wasmos_abi::Errno;

use super::host_net::{IcmpError, MAX_QUOTED};
use super::icmp::{Echo, EchoKind, checksum};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

const ICMP_HEADER: usize = 8;
const UDP_HEADER: usize = 8;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;

/// Destination Unreachable: ICMP's and ICMPv6's types, and the code each gives a port.
const UNREACH_V4: (u8, u8) = (3, 3);
const UNREACH_V6: (u8, u8) = (1, 4);
/// Time Exceeded in transit.
const EXCEEDED_V4: (u8, u8) = (11, 0);
const EXCEEDED_V6: (u8, u8) = (3, 0);

/// Linux's `icmp_err_convert`: the errno of each code of an ICMP Destination Unreachable, and
/// whether it ends what a connected socket was doing.
const UNREACH_ERRNO_V4: [(Errno, bool); 16] = [
    (Errno::Enetunreach, false),
    (Errno::Ehostunreach, false),
    (Errno::Enoprotoopt, true),
    (Errno::Econnrefused, true),
    (Errno::Emsgsize, false),
    (Errno::Eopnotsupp, false),
    (Errno::Enetunreach, true),
    (Errno::Ehostdown, true),
    (Errno::Enonet, true),
    (Errno::Enetunreach, true),
    (Errno::Ehostunreach, true),
    (Errno::Enetunreach, false),
    (Errno::Ehostunreach, false),
    (Errno::Ehostunreach, true),
    (Errno::Ehostunreach, true),
    (Errno::Ehostunreach, true),
];

/// Linux's `icmpv6_err_convert` for an ICMPv6 Destination Unreachable.
const UNREACH_ERRNO_V6: [(Errno, bool); 7] = [
    (Errno::Enetunreach, false),
    (Errno::Eacces, true),
    (Errno::Ehostunreach, false),
    (Errno::Ehostunreach, false),
    (Errno::Econnrefused, true),
    (Errno::Eacces, true),
    (Errno::Eacces, true),
];

impl IcmpError {
    /// What `from` says of a UDP datagram to a port it has no socket at: Port Unreachable.
    #[must_use]
    pub fn port_unreachable(from: IpAddr, to: SocketAddr, payload: &[u8]) -> Self {
        let (kind, code) = if to.is_ipv6() { UNREACH_V6 } else { UNREACH_V4 };
        Self::about(from, (kind, code), to, 0, payload)
    }

    /// What a router at `from` says of a datagram whose time to live ran out there.
    #[must_use]
    pub fn time_exceeded(from: IpAddr, to: SocketAddr, seq: u16, payload: &[u8]) -> Self {
        let (kind, code) = if to.is_ipv6() { EXCEEDED_V6 } else { EXCEEDED_V4 };
        Self::about(from, (kind, code), to, seq, payload)
    }

    fn about(from: IpAddr, (kind, code): (u8, u8), to: SocketAddr, seq: u16, payload: &[u8]) -> Self {
        let kept = payload.get(..payload.len().min(MAX_QUOTED)).unwrap_or(&[]);
        Self { from, kind, code, info: 0, to, seq, payload: kept.to_vec() }
    }

    /// Whether the datagram it is about was IPv6, so the error is ICMPv6.
    #[must_use]
    pub const fn is_v6(&self) -> bool {
        self.to.is_ipv6()
    }

    /// The errno Linux reports for the error, and whether it is "hard": one that a connected
    /// socket reports though it did not ask for errors (`IP_RECVERR`). `None` for one Linux
    /// does not report at all.
    #[must_use]
    pub fn errno(&self) -> Option<(Errno, bool)> {
        let code = usize::from(self.code);
        match (self.is_v6(), self.kind) {
            (false, 3) => Some(UNREACH_ERRNO_V4.get(code).copied().unwrap_or((Errno::Ehostunreach, true))),
            (false, 11) | (true, 3) => Some((Errno::Ehostunreach, false)),
            (false, 12) | (true, 4) => Some((Errno::Eproto, true)),
            (true, 1) => Some(UNREACH_ERRNO_V6.get(code).copied().unwrap_or((Errno::Ehostunreach, false))),
            (true, 2) => Some((Errno::Emsgsize, false)),
            _ => None,
        }
    }
}

fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at.checked_add(1)?)?]))
}

/// The datagram an error quotes, as a host reads it: its protocol, its source port (an echo
/// request's identifier), and the error, in which it is the datagram's destination, sequence
/// number and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quoted {
    pub proto: u8,
    pub src_port: u16,
    pub error: IcmpError,
}

/// Reads `msg`, an ICMP message from `from` without its IP header (ICMPv6 when `v6`), as an
/// error about a UDP datagram or an echo request. `None` for any other message, and for one
/// too short to say which datagram it is about.
#[must_use]
pub fn parse_error(msg: &[u8], v6: bool, from: IpAddr) -> Option<Quoted> {
    let (kind, code) = (*msg.first()?, *msg.get(1)?);
    let is_error = if v6 { matches!(kind, 1..=4) } else { matches!(kind, 3 | 11 | 12) };
    if !is_error {
        return None;
    }
    let info = u32::from_be_bytes(msg.get(4..ICMP_HEADER)?.try_into().ok()?);
    let inner = msg.get(ICMP_HEADER..)?;
    let (proto, dst, transport) = if v6 {
        if inner.first()? >> 4 != 6 {
            return None;
        }
        let dst: [u8; 16] = inner.get(24..IPV6_HEADER)?.try_into().ok()?;
        (*inner.get(6)?, IpAddr::V6(Ipv6Addr::from(dst)), inner.get(IPV6_HEADER..)?)
    } else {
        let first = *inner.first()?;
        let ihl = usize::from(first & 0x0f).saturating_mul(4);
        if first >> 4 != 4 || ihl < IPV4_HEADER {
            return None;
        }
        let dst: [u8; 4] = inner.get(16..IPV4_HEADER)?.try_into().ok()?;
        (*inner.get(9)?, IpAddr::V4(Ipv4Addr::from(dst)), inner.get(ihl..)?)
    };
    let error = |port: u16, seq: u16, payload: &[u8]| {
        let kept = payload.get(..payload.len().min(MAX_QUOTED)).unwrap_or(&[]);
        IcmpError { from, kind, code, info, to: SocketAddr::new(dst, port), seq, payload: kept.to_vec() }
    };
    match proto {
        PROTO_UDP => {
            let (src_port, dst_port) = (be16(transport, 0)?, be16(transport, 2)?);
            let payload = transport.get(UDP_HEADER..)?;
            Some(Quoted { proto, src_port, error: error(dst_port, 0, payload) })
        }
        PROTO_ICMP | PROTO_ICMPV6 if (proto == PROTO_ICMPV6) == v6 => {
            let echo = Echo::parse(transport, EchoKind::request(v6))?;
            Some(Quoted { proto, src_port: echo.ident, error: error(0, echo.seq, echo.payload) })
        }
        _ => None,
    }
}

/// `err` as a guest's raw ICMP socket reads it, without the IP header an IPv4 one reads it
/// behind: an ICMP message that quotes the datagram the guest sent from `src`, whose port is
/// a UDP source port or, for an echo request (`proto` ICMP), its identifier.
#[must_use]
pub fn encode_error(err: &IcmpError, proto: u8, src: SocketAddr) -> Vec<u8> {
    let v6 = err.is_v6();
    let transport = if proto == PROTO_UDP {
        let len = u16::try_from(UDP_HEADER.saturating_add(err.payload.len())).unwrap_or(u16::MAX);
        let mut udp = Vec::with_capacity(usize::from(len));
        udp.extend_from_slice(&src.port().to_be_bytes());
        udp.extend_from_slice(&err.to.port().to_be_bytes());
        udp.extend_from_slice(&len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&err.payload);
        udp
    } else {
        Echo { kind: EchoKind::request(v6), ident: src.port(), seq: err.seq, payload: &err.payload }.encode()
    };
    let mut msg = vec![err.kind, err.code, 0, 0];
    msg.extend_from_slice(&err.info.to_be_bytes());
    match (src.ip(), err.to.ip()) {
        (IpAddr::V6(s), IpAddr::V6(d)) => quote_ipv6(&mut msg, proto, s, d, transport.len()),
        (s, d) => quote_ipv4(&mut msg, proto, v4_of(s), v4_of(d), transport.len()),
    }
    msg.extend_from_slice(&transport);
    if !v6 {
        let sum = checksum(&msg).to_be_bytes();
        if let Some(field) = msg.get_mut(2..4) {
            field.copy_from_slice(&sum);
        }
    }
    msg
}

fn v4_of(ip: IpAddr) -> Ipv4Addr {
    match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
    }
}

/// The IPv4 header of the quoted datagram: it had one hop left where it was stopped.
fn quote_ipv4(msg: &mut Vec<u8>, proto: u8, src: Ipv4Addr, dst: Ipv4Addr, transport: usize) {
    let total = u16::try_from(IPV4_HEADER.saturating_add(transport)).unwrap_or(u16::MAX);
    let mut header = vec![0x45, 0];
    header.extend_from_slice(&total.to_be_bytes());
    header.extend_from_slice(&[0, 0, 0, 0, 1, proto, 0, 0]);
    header.extend_from_slice(&src.octets());
    header.extend_from_slice(&dst.octets());
    let sum = checksum(&header).to_be_bytes();
    if let Some(field) = header.get_mut(10..12) {
        field.copy_from_slice(&sum);
    }
    msg.extend_from_slice(&header);
}

fn quote_ipv6(msg: &mut Vec<u8>, proto: u8, src: Ipv6Addr, dst: Ipv6Addr, transport: usize) {
    let len = u16::try_from(transport).unwrap_or(u16::MAX);
    msg.extend_from_slice(&[0x60, 0, 0, 0]);
    msg.extend_from_slice(&len.to_be_bytes());
    msg.extend_from_slice(&[proto, 1]);
    msg.extend_from_slice(&src.octets());
    msg.extend_from_slice(&dst.octets());
}

#[cfg(test)]
#[path = "icmp_error_tests.rs"]
mod tests;
