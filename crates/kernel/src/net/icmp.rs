//! ICMP echo messages (RFC 792, RFC 4443): what an echo socket takes from a guest and gives
//! back, and what a host's echo socket puts on the wire.
//!
//! An echo message is an eight-byte header (type, code, checksum, identifier, sequence
//! number) and a payload the peer sends back unchanged. The checksum of an ICMPv6 message
//! covers the IP addresses as well, and the host's kernel computes and checks it; this one
//! is left zero.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;

/// The length of an echo message's header.
pub const ECHO_HEADER: usize = 8;

/// The longest echo message: what an IP datagram's length field can hold.
pub const MAX_ECHO_MESSAGE: usize = 65_535;

const IPV4_HEADER: usize = 20;
/// The time to live an IPv4 header made here shows.
const TTL: u8 = 64;
const PROTO_ICMP: u8 = 1;

/// Which echo message: a request or a reply, of ICMP or ICMPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchoKind {
    RequestV4,
    ReplyV4,
    RequestV6,
    ReplyV6,
}

impl EchoKind {
    #[must_use]
    pub const fn request(ipv6: bool) -> Self {
        if ipv6 { Self::RequestV6 } else { Self::RequestV4 }
    }

    #[must_use]
    pub const fn reply(ipv6: bool) -> Self {
        if ipv6 { Self::ReplyV6 } else { Self::ReplyV4 }
    }

    const fn type_code(self) -> u8 {
        match self {
            Self::RequestV4 => 8,
            Self::ReplyV4 => 0,
            Self::RequestV6 => 128,
            Self::ReplyV6 => 129,
        }
    }

    const fn is_v6(self) -> bool {
        matches!(self, Self::RequestV6 | Self::ReplyV6)
    }
}

/// One echo message, its payload borrowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Echo<'a> {
    pub kind: EchoKind,
    pub ident: u16,
    pub seq: u16,
    pub payload: &'a [u8],
}

impl<'a> Echo<'a> {
    /// Reads `msg` as an echo message of `kind`, with code 0. `None` for anything else.
    #[must_use]
    pub fn parse(msg: &'a [u8], kind: EchoKind) -> Option<Self> {
        let header = msg.get(..ECHO_HEADER)?;
        let field = |at: usize| Some(u16::from_be_bytes([*header.get(at)?, *header.get(at.checked_add(1)?)?]));
        if header.first() != Some(&kind.type_code()) || header.get(1) != Some(&0) {
            return None;
        }
        Some(Self { kind, ident: field(4)?, seq: field(6)?, payload: msg.get(ECHO_HEADER..)? })
    }

    /// The message as it goes on the wire, with its checksum for ICMP.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(ECHO_HEADER.saturating_add(self.payload.len()));
        msg.extend_from_slice(&[self.kind.type_code(), 0, 0, 0]);
        msg.extend_from_slice(&self.ident.to_be_bytes());
        msg.extend_from_slice(&self.seq.to_be_bytes());
        msg.extend_from_slice(self.payload);
        if !self.kind.is_v6() {
            let sum = checksum(&msg).to_be_bytes();
            if let Some(field) = msg.get_mut(2..4) {
                field.copy_from_slice(&sum);
            }
        }
        msg
    }
}

/// The Internet checksum of `data` (RFC 1071): the ones' complement of the ones' complement
/// sum of its 16-bit words, an odd last byte padded with zero.
#[must_use]
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in data.chunks(2) {
        let word = match *pair {
            [hi, lo] => u16::from_be_bytes([hi, lo]),
            [hi] => u16::from_be_bytes([hi, 0]),
            _ => 0,
        };
        sum = sum.wrapping_add(u32::from(word));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// `msg` behind the IPv4 header a raw ICMP socket reads with it: from `src` to `dst`.
#[must_use]
pub fn with_ipv4_header(msg: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let total = u16::try_from(IPV4_HEADER.saturating_add(msg.len())).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(usize::from(total));
    // Version 4, five words of header, no options; no fragment.
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, TTL, PROTO_ICMP, 0, 0]);
    out.extend_from_slice(&src.octets());
    out.extend_from_slice(&dst.octets());
    let sum = checksum(&out).to_be_bytes();
    if let Some(field) = out.get_mut(10..12) {
        field.copy_from_slice(&sum);
    }
    out.extend_from_slice(msg.get(..usize::from(total).saturating_sub(IPV4_HEADER)).unwrap_or(msg));
    out
}

/// The ICMP message inside `datagram` when it starts with an IPv4 header, as some hosts'
/// echo sockets deliver it; `datagram` itself when it does not. An ICMP message never starts
/// as an IPv4 header does: no type of one is 0x4_.
#[must_use]
pub fn strip_ipv4_header(datagram: &[u8]) -> &[u8] {
    match datagram.first() {
        Some(first) if first >> 4 == 4 => {
            let len = usize::from(first & 0x0f).saturating_mul(4);
            datagram.get(len..).unwrap_or(&[])
        }
        _ => datagram,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_echo_goes_out_and_comes_back_whole() {
        let request = Echo { kind: EchoKind::RequestV4, ident: 0x1234, seq: 7, payload: b"hello" };
        let wire = request.encode();
        assert_eq!(wire.get(..2), Some(&[8_u8, 0][..]));
        assert_eq!(checksum(&wire), 0, "a message with its checksum sums to nothing");
        assert_eq!(Echo::parse(&wire, EchoKind::RequestV4), Some(request));
        assert_eq!(Echo::parse(&wire, EchoKind::ReplyV4), None, "a request is no reply");
        assert_eq!(Echo::parse(wire.get(..7).unwrap_or(&[]), EchoKind::RequestV4), None);

        let v6 = Echo { kind: EchoKind::ReplyV6, ident: 1, seq: 2, payload: &[] }.encode();
        assert_eq!(v6, vec![129, 0, 0, 0, 0, 1, 0, 2], "the host computes ICMPv6's checksum");
        let mut coded = v6;
        if let Some(code) = coded.get_mut(1) {
            *code = 1;
        }
        assert_eq!(Echo::parse(&coded, EchoKind::ReplyV6), None, "an echo has code 0");
    }

    #[test]
    fn an_ipv4_header_is_added_and_taken_off() {
        let msg = Echo { kind: EchoKind::ReplyV4, ident: 9, seq: 1, payload: b"abc" }.encode();
        let datagram = with_ipv4_header(&msg, Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(datagram.len(), msg.len().saturating_add(20));
        assert_eq!(checksum(datagram.get(..20).unwrap_or(&[])), 0);
        assert_eq!(datagram.get(12..16), Some(&[10_u8, 0, 0, 1][..]));
        assert_eq!(strip_ipv4_header(&datagram), msg.as_slice());
        assert_eq!(strip_ipv4_header(&msg), msg.as_slice(), "a bare message is left as it is");
    }

    #[test]
    fn the_checksum_is_rfc_1071s() {
        // The example of RFC 1071, section 3.
        assert_eq!(checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        assert_eq!(checksum(&[0xff]), !0xff00);
        assert_eq!(checksum(&[]), 0xffff);
    }
}
