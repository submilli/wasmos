//! Where the ICMP the OS receives goes (`icmp_route.rs`; `docs/arch.md` §12.6): what
//! `traceroute` reads on its raw socket, what a socket that asked for its errors queues, and
//! what a connected one is told.

#![allow(clippy::panic)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{IP_RECVERR, IP_TTL, IPPROTO_ICMP};

use crate::budget::MemoryBudget;

use super::*;

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn addr(text: &str) -> GuestSockAddr {
    GuestSockAddr::Inet(sa(text))
}

fn fixture(policy: NetPolicy) -> (NetSubsystem, MemHostNet) {
    let mem = MemHostNet::new();
    let cfg = NetworkConfig { policy, ..NetworkConfig::default() };
    let net = NetSubsystem::with_host_net(cfg, MemoryBudget::new(1 << 20), NetWakeQueue::new(), Arc::new(mem.clone()));
    (net, mem)
}

fn allow(to: &str, proto: NetProto) -> NetPolicy {
    NetPolicy::new(vec![NetRule::allow(NetTarget::Net(IpNet::single(ip(to)))).proto(proto)])
}

fn socket(net: &mut NetSubsystem, ty: i32, proto: i32) -> u64 {
    net.create_socket(i32::from(AF_INET), ty | SOCK_NONBLOCK, proto).unwrap_or_else(|e| panic!("socket: {e:?}")).0
}

fn set(net: &mut NetSubsystem, s: u64, level: i32, opt: i32, v: i32) {
    assert_eq!(net.setsockopt(s, level, opt, &v.to_le_bytes()), Ok(()));
}

fn send(net: &mut NetSubsystem, s: u64, data: &[u8], to: &str) -> Result<Option<usize>, Errno> {
    net.try_send_socket(s, data, Some(addr(to)), Vec::new())
}

fn request(ident: u16, seq: u16) -> Vec<u8> {
    Echo { kind: EchoKind::RequestV4, ident, seq, payload: b"probe" }.encode()
}

/// The next ICMP message a raw IPv4 socket reads: who sent it and the message without its IP
/// header. `None` when there is none.
fn raw_read(net: &mut NetSubsystem, raw: u64) -> Option<(IpAddr, Vec<u8>)> {
    let (datagram, from, _, _) = net.try_recv_socket(raw, 1 << 16, 0).unwrap_or_else(|e| panic!("recv: {e:?}"))?;
    let Some(GuestSockAddr::Inet(from)) = from else { panic!("no source: {from:?}") };
    assert_eq!(datagram.first().map(|b| b >> 4), Some(4), "a raw IPv4 socket reads the IP header");
    Some((from.ip(), strip_ipv4_header(&datagram).to_vec()))
}

/// The error a raw socket read: who sent it and what it quotes.
fn raw_error(net: &mut NetSubsystem, raw: u64) -> (IpAddr, Quoted) {
    let (from, msg) = raw_read(net, raw).unwrap_or_else(|| panic!("no message"));
    (from, parse_error(&msg, false, from).unwrap_or_else(|| panic!("not an error: {msg:?}")))
}

fn port_of(net: &NetSubsystem, s: u64) -> u16 {
    match net.getsockname(s) {
        Ok((_, GuestSockAddr::Inet(sa))) => sa.port(),
        other => panic!("getsockname: {other:?}"),
    }
}

#[test]
fn a_raw_socket_reads_port_unreachable_for_a_port_of_the_os_nobody_has() {
    let (mut net, mem) = fixture(NetPolicy::deny_all());
    let raw = socket(&mut net, SOCK_RAW, IPPROTO_ICMP);
    let udp = socket(&mut net, SOCK_DGRAM, 0);
    assert_eq!(send(&mut net, udp, b"probe", "127.0.0.1:33434"), Ok(Some(5)));
    let (from, quoted) = raw_error(&mut net, raw);
    assert_eq!(from, ip("127.0.0.1"));
    assert_eq!((quoted.error.kind, quoted.error.code), (3, 3), "Port Unreachable");
    assert_eq!((quoted.proto, quoted.src_port), (PROTO_UDP, port_of(&net, udp)), "the guest's own datagram");
    assert_eq!((quoted.error.to, quoted.error.payload.as_slice()), (sa("127.0.0.1:33434"), &b"probe"[..]));
    assert_eq!(raw_read(&mut net, raw), None);
    // The socket that sent it is unconnected and did not ask: nothing is its concern.
    assert_eq!(net.poll_socket(udp) & POLLERR, 0);
    assert_eq!(send(&mut net, udp, b"again", "127.0.0.1:33434"), Ok(Some(5)));
    assert!(mem.reached().is_empty(), "nothing left the OS");
}

#[test]
fn a_connected_socket_is_refused_and_one_that_asked_queues_its_errors() {
    let (mut net, _mem) = fixture(NetPolicy::deny_all());
    let connected = socket(&mut net, SOCK_DGRAM, 0);
    assert_eq!(net.connect_step(connected, &addr("127.0.0.1:9")).map(|_| ()), Ok(()));
    assert_eq!(net.try_send_socket(connected, b"x", None, Vec::new()), Ok(Some(1)));
    assert_ne!(net.poll_socket(connected) & POLLERR, 0);
    assert_eq!(net.try_send_socket(connected, b"x", None, Vec::new()), Err(Errno::Econnrefused), "reported once");
    assert_eq!(net.poll_socket(connected) & POLLERR, 0);
    assert_eq!(net.recv_error(connected, false).map(|_| ()), Err(Errno::Eagain), "it did not ask to queue it");

    let asked = socket(&mut net, SOCK_DGRAM, 0);
    set(&mut net, asked, IPPROTO_IP, IP_RECVERR, 1);
    assert_eq!(net.getsockopt(asked, IPPROTO_IP, IP_RECVERR, 1), Ok(1_i32.to_le_bytes().to_vec()));
    assert_eq!(send(&mut net, asked, b"payload", "127.0.0.1:9"), Ok(Some(7)));
    assert_ne!(net.poll_socket(asked) & POLLERR, 0);
    let read = net.recv_error(asked, true).unwrap_or_else(|e| panic!("peek: {e:?}"));
    assert_eq!(net.recv_error(asked, false), Ok(read.clone()), "a peek leaves it");
    assert_eq!((read.data.as_slice(), read.name), (&b"payload"[..], addr("127.0.0.1:9")));
    assert_eq!((read.level, read.kind), (IPPROTO_IP, IP_RECVERR));
    let ee = &read.cmsg;
    assert_eq!(ee.get(..4), Some(&(Errno::Econnrefused as u32).to_le_bytes()[..]));
    assert_eq!(ee.get(4..8), Some(&[2_u8, 3, 3, 0][..]), "origin ICMP, type and code");
    assert_eq!(ee.get(16..18), Some(&2_u16.to_le_bytes()[..]), "the offender is a sockaddr_in");
    assert_eq!(ee.get(20..24), Some(&[127_u8, 0, 0, 1][..]));
    assert_eq!(net.poll_socket(asked) & POLLERR, 0, "taking the error clears it");
    assert_eq!(net.recv_error(asked, false).map(|_| ()), Err(Errno::Eagain));
}

#[tokio::test]
async fn a_trace_through_the_host_names_each_router_then_the_destination() {
    let (mut net, mem) = fixture(allow("1.1.1.1", NetProto::Udp));
    mem.route_through(ip("1.1.1.1"), &[ip("10.0.0.1"), ip("10.0.0.2")]);
    let raw = socket(&mut net, SOCK_RAW, IPPROTO_ICMP);
    let udp = socket(&mut net, SOCK_DGRAM, 0);
    let mut seen = Vec::new();
    for ttl in 1..=3_u16 {
        set(&mut net, udp, IPPROTO_IP, IP_TTL, i32::from(ttl));
        let to = format!("1.1.1.1:{}", 33_434_u16.saturating_add(ttl));
        assert_eq!(send(&mut net, udp, b"probe", &to), Ok(Some(5)));
        let (from, quoted) = raw_error(&mut net, raw);
        assert_eq!(quoted.error.to, sa(&to), "matched by its destination port");
        seen.push((from, quoted.error.kind));
    }
    assert_eq!(seen, vec![(ip("10.0.0.1"), 11), (ip("10.0.0.2"), 11), (ip("1.1.1.1"), 3)]);
    assert_eq!(net.getsockopt(udp, IPPROTO_IP, IP_TTL, 1), Ok(3_i32.to_le_bytes().to_vec()));
}

#[tokio::test]
async fn echo_probes_and_their_replies_reach_every_raw_socket() {
    let (mut net, mem) = fixture(allow("9.9.9.9", NetProto::Icmp));
    mem.route_through(ip("9.9.9.9"), &[ip("10.0.0.1")]);
    mem.answer_echo(ip("9.9.9.9"));
    let (probes, reader) = (socket(&mut net, SOCK_RAW, IPPROTO_ICMP), socket(&mut net, SOCK_RAW, IPPROTO_ICMP));
    set(&mut net, probes, IPPROTO_IP, IP_TTL, 1);
    assert_eq!(send(&mut net, probes, &request(0x1234, 1), "9.9.9.9:0"), Ok(Some(13)));
    let (from, quoted) = raw_error(&mut net, reader);
    assert_eq!((from, quoted.error.kind), (ip("10.0.0.1"), 11));
    assert_eq!((quoted.proto, quoted.src_port, quoted.error.seq), (PROTO_ICMP, 0x1234, 1), "the guest's identifier");

    set(&mut net, probes, IPPROTO_IP, IP_TTL, 2);
    assert_eq!(send(&mut net, probes, &request(0x1234, 2), "9.9.9.9:0"), Ok(Some(13)));
    let (from, msg) = raw_read(&mut net, reader).unwrap_or_else(|| panic!("no reply"));
    let echo = Echo::parse(&msg, EchoKind::ReplyV4).unwrap_or_else(|| panic!("not a reply: {msg:?}"));
    assert_eq!((from, echo.ident, echo.seq), (ip("9.9.9.9"), 0x1234, 2), "a copy of another socket's reply");

    // An echo to the OS itself is answered at once, to its sender and to the reader.
    assert_eq!(send(&mut net, probes, &request(0x1234, 3), "127.0.0.1:0"), Ok(Some(13)));
    let copy = raw_read(&mut net, reader).map(|(from, msg)| (from, Echo::parse(&msg, EchoKind::ReplyV4).map(|e| e.seq)));
    assert_eq!(copy, Some((ip("127.0.0.1"), Some(3))));
}

#[tokio::test]
async fn a_ping_socket_that_asked_reads_its_requests_back_with_the_error() {
    let (mut net, mem) = fixture(allow("9.9.9.9", NetProto::Icmp));
    mem.route_through(ip("9.9.9.9"), &[ip("10.0.0.1")]);
    let ping = socket(&mut net, SOCK_DGRAM, IPPROTO_ICMP);
    set(&mut net, ping, IPPROTO_IP, IP_RECVERR, 1);
    set(&mut net, ping, IPPROTO_IP, IP_TTL, 1);
    assert_eq!(send(&mut net, ping, &request(0, 5), "9.9.9.9:0"), Ok(Some(13)));
    let read = net.recv_error(ping, false).unwrap_or_else(|e| panic!("errqueue: {e:?}"));
    assert_eq!(read.name, addr("9.9.9.9:0"));
    let echo = Echo::parse(&read.data, EchoKind::RequestV4).unwrap_or_else(|| panic!("not the request: {:?}", read.data));
    assert_eq!((echo.ident, echo.seq, echo.payload), (port_of(&net, ping), 5, &b"probe"[..]));
    assert_eq!(read.cmsg.get(..8), Some(&[113_u8, 0, 0, 0, 2, 11, 0, 0][..]), "EHOSTUNREACH, Time Exceeded");
    assert_eq!(read.cmsg.get(20..24), Some(&[10_u8, 0, 0, 1][..]));
}

#[tokio::test]
async fn a_raw_socket_is_woken_by_another_sockets_error() {
    let (mut net, mem) = fixture(allow("1.1.1.1", NetProto::Udp));
    mem.route_through(ip("1.1.1.1"), &[ip("10.0.0.1")]);
    let udp = socket(&mut net, SOCK_DGRAM, 0);
    set(&mut net, udp, IPPROTO_IP, IP_TTL, 5);
    assert_eq!(send(&mut net, udp, b"x", "1.1.1.1:33434"), Ok(Some(1)), "the host socket exists");
    let raw = socket(&mut net, SOCK_RAW, IPPROTO_ICMP);
    assert_eq!(raw_error(&mut net, raw).0, ip("1.1.1.1"), "it got there: nobody has the port");
    assert_eq!(raw_read(&mut net, raw), None);
    let _ = net.drain_wakes();
    net.arm_socket_interest(raw, POLLIN);
    set(&mut net, udp, IPPROTO_IP, IP_TTL, 1);
    assert_eq!(send(&mut net, udp, b"y", "1.1.1.1:33435"), Ok(Some(1)));
    let raw_wq = net.socket_wq(raw).unwrap_or_else(|| panic!("no raw socket"));
    let woke = tokio::time::timeout(Duration::from_secs(2), async {
        while !net.drain_wakes().iter().any(|(wq, bits)| wq.same(&raw_wq) && bits & POLLIN != 0) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(woke.is_ok(), "the UDP socket's notifier woke the raw socket");
    assert_ne!(net.poll_socket(raw) & POLLIN, 0);
    assert_eq!(raw_error(&mut net, raw).0, ip("10.0.0.1"));
}
