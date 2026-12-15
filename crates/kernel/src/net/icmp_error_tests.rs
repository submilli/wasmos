use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use wasmos_abi::Errno;

use super::*;
use crate::net::icmp::{checksum, strip_ipv4_header, with_ipv4_header};

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

#[test]
fn an_error_a_guest_reads_is_one_a_host_reads_back() {
    let router = v4(10, 0, 0, 1);
    let probe = SocketAddr::new(v4(1, 1, 1, 1), 33_435);
    let sent_from = SocketAddr::new(v4(10, 42, 0, 2), 40_000);
    let err = IcmpError::time_exceeded(router, probe, 0, b"probe");
    let msg = encode_error(&err, PROTO_UDP, sent_from);
    assert_eq!(checksum(&msg), 0, "an ICMP message sums to zero with its checksum");
    assert_eq!(msg.get(..2), Some(&[11_u8, 0][..]));
    let quoted = parse_error(&msg, false, router);
    assert_eq!(quoted, Some(Quoted { proto: PROTO_UDP, src_port: 40_000, error: err.clone() }));
    // The quoted IP header is what BusyBox reads: version and length, protocol, destination.
    let inner = msg.get(8..28).unwrap_or(&[]);
    assert_eq!(inner.first(), Some(&0x45));
    assert_eq!(inner.get(9), Some(&PROTO_UDP));
    assert_eq!(inner.get(16..20), Some(&[1_u8, 1, 1, 1][..]));
    assert_eq!(checksum(inner), 0);

    let echo = IcmpError::port_unreachable(router, SocketAddr::new(v4(8, 8, 8, 8), 0), b"");
    let echo = IcmpError { seq: 7, ..echo };
    let msg = encode_error(&echo, PROTO_ICMP, SocketAddr::new(v4(127, 0, 0, 1), 0x4242));
    let quoted = parse_error(&msg, false, router);
    assert_eq!(quoted.map(|q| (q.proto, q.src_port, q.error)), Some((PROTO_ICMP, 0x4242, echo)));
}

#[test]
fn icmpv6_errors_quote_an_ipv6_header() {
    let router = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let probe = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 33_434);
    let err = IcmpError::port_unreachable(router, probe, b"x");
    assert_eq!((err.kind, err.code), (1, 4));
    let msg = encode_error(&err, PROTO_UDP, SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5000));
    assert_eq!(msg.get(8), Some(&0x60));
    assert_eq!(parse_error(&msg, true, router).map(|q| (q.src_port, q.error)), Some((5000, err)));
    let echo = IcmpError::time_exceeded(router, SocketAddr::new(probe.ip(), 0), 3, b"abc");
    let msg = encode_error(&echo, PROTO_ICMPV6, SocketAddr::new(probe.ip(), 99));
    assert_eq!(parse_error(&msg, true, router).map(|q| (q.proto, q.src_port, q.error)), Some((PROTO_ICMPV6, 99, echo)));
}

#[test]
fn what_a_mac_read_from_its_own_echo_socket_parses() {
    // Port Unreachable for a UDP datagram to 127.0.0.1:33434 from port 53375, as an
    // unprivileged ICMP socket of macOS delivered it: behind its IPv4 header.
    let from = v4(127, 0, 0, 1);
    let err = IcmpError::port_unreachable(from, SocketAddr::new(from, 33_434), b"xxxxxxxx");
    let wire = with_ipv4_header(&encode_error(&err, PROTO_UDP, SocketAddr::new(from, 53_375)), Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
    let quoted = parse_error(strip_ipv4_header(&wire), false, from);
    assert_eq!(quoted.map(|q| (q.src_port, q.error.to, q.error.payload)), Some((53_375, err.to, b"xxxxxxxx".to_vec())));
}

#[test]
fn only_errors_about_udp_or_echo_requests_parse() {
    let from = v4(10, 0, 0, 1);
    let reply = crate::net::icmp::Echo { kind: crate::net::icmp::EchoKind::ReplyV4, ident: 1, seq: 1, payload: &[] }.encode();
    assert_eq!(parse_error(&reply, false, from), None, "a reply is no error");
    let err = IcmpError::port_unreachable(from, SocketAddr::new(from, 9), b"");
    let mut msg = encode_error(&err, PROTO_UDP, SocketAddr::new(from, 1));
    if let Some(proto) = msg.get_mut(8 + 9) {
        *proto = 6;
    }
    assert_eq!(parse_error(&msg, false, from), None, "TCP is not ours to report");
    assert_eq!(parse_error(msg.get(..20).unwrap_or(&[]), false, from), None, "too short to say");
    assert_eq!(parse_error(&[], false, from), None);
}

#[test]
fn errors_map_to_what_linux_reports() {
    let at = |kind, code, v6: bool| {
        let to = if v6 { SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1) } else { SocketAddr::new(v4(1, 1, 1, 1), 1) };
        IcmpError { from: to.ip(), kind, code, info: 0, to, seq: 0, payload: Vec::new() }.errno()
    };
    assert_eq!(at(3, 3, false), Some((Errno::Econnrefused, true)));
    assert_eq!(at(3, 1, false), Some((Errno::Ehostunreach, false)));
    assert_eq!(at(3, 4, false), Some((Errno::Emsgsize, false)));
    assert_eq!(at(3, 200, false), Some((Errno::Ehostunreach, true)));
    assert_eq!(at(11, 0, false), Some((Errno::Ehostunreach, false)));
    assert_eq!(at(4, 0, false), None, "a source quench is ignored");
    assert_eq!(at(1, 4, true), Some((Errno::Econnrefused, true)));
    assert_eq!(at(3, 0, true), Some((Errno::Ehostunreach, false)));
    assert_eq!(at(2, 0, true), Some((Errno::Emsgsize, false)));
}
