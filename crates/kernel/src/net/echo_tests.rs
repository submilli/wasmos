//! ICMP echo sockets (`echo.rs`; `docs/arch.md` §12.6): what `ping` can make, where its
//! requests go, and what it reads back.

#![allow(clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{IPPROTO_ICMP, IPPROTO_ICMPV6};

use crate::budget::MemoryBudget;

use super::echo::MAX_LOCAL_REPLIES;
use super::host_notify::HOST_SOCKET_CHARGE;
use super::*;

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn addr(text: &str) -> GuestSockAddr {
    GuestSockAddr::Inet(sa(text))
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

struct Fixture {
    net: NetSubsystem,
    mem: MemHostNet,
    budget: Arc<MemoryBudget>,
}

fn fixture(policy: NetPolicy, link: Option<NetLink>) -> Fixture {
    let (mem, budget) = (MemHostNet::new(), MemoryBudget::new(1 << 20));
    let cfg = NetworkConfig { policy, link, ..NetworkConfig::default() };
    let net = NetSubsystem::with_host_net(cfg, Arc::clone(&budget), NetWakeQueue::new(), Arc::new(mem.clone()));
    Fixture { net, mem, budget }
}

fn allow_icmp(to: &str) -> NetPolicy {
    NetPolicy::new(vec![NetRule::allow(NetTarget::Net(IpNet::single(ip(to)))).proto(NetProto::Icmp)])
}

fn echo_socket(net: &mut NetSubsystem, v6: bool, sock_type: i32) -> u64 {
    let (family, proto) = if v6 { (AF_INET6, IPPROTO_ICMPV6) } else { (AF_INET, IPPROTO_ICMP) };
    net.create_socket(i32::from(family), sock_type | SOCK_NONBLOCK, proto).unwrap_or_else(|e| panic!("socket: {e:?}")).0
}

fn request(v6: bool, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    Echo { kind: EchoKind::request(v6), ident, seq, payload }.encode()
}

/// The next reply's message and source; `None` when there is none.
fn recv(net: &mut NetSubsystem, s: u64) -> Option<(Vec<u8>, Option<GuestSockAddr>)> {
    let got = net.try_recv_socket(s, 1 << 16, 0).unwrap_or_else(|e| panic!("recv: {e:?}"));
    got.map(|(msg, from, _, truncated)| {
        assert!(!truncated);
        (msg, from)
    })
}

fn reply(msg: &[u8], v6: bool) -> Echo<'_> {
    Echo::parse(msg, EchoKind::reply(v6)).unwrap_or_else(|| panic!("not an echo reply: {msg:?}"))
}

fn port_of(net: &NetSubsystem, s: u64) -> u16 {
    match net.getsockname(s) {
        Ok((_, GuestSockAddr::Inet(sa))) => sa.port(),
        other => panic!("getsockname: {other:?}"),
    }
}

#[test]
fn echo_sockets_are_icmp_of_their_own_family_datagram_or_raw() {
    let mut f = fixture(NetPolicy::deny_all(), None);
    let open = |net: &mut NetSubsystem, family: u16, ty: i32, proto: i32| net.create_socket(i32::from(family), ty, proto).map(|_| ());
    assert_eq!(open(&mut f.net, AF_INET, SOCK_DGRAM, IPPROTO_ICMP), Ok(()));
    assert_eq!(open(&mut f.net, AF_INET, SOCK_RAW, IPPROTO_ICMP), Ok(()));
    assert_eq!(open(&mut f.net, AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6), Ok(()));
    assert_eq!(open(&mut f.net, AF_INET6, SOCK_RAW, IPPROTO_ICMPV6), Ok(()));
    assert_eq!(open(&mut f.net, AF_INET, SOCK_DGRAM, 0), Ok(()), "UDP is still UDP");
    for (family, ty, proto) in [
        (AF_INET, SOCK_DGRAM, IPPROTO_ICMPV6),
        (AF_INET6, SOCK_RAW, IPPROTO_ICMP),
        (AF_INET, SOCK_STREAM, IPPROTO_ICMP),
        (AF_INET, SOCK_RAW, 0),
        (AF_INET, SOCK_RAW, IPPROTO_UDP),
    ] {
        assert_eq!(open(&mut f.net, family, ty, proto), Err(Errno::Eprotonosupport), "{family} {ty} {proto}");
    }
}

#[test]
fn an_echo_to_the_os_itself_is_answered_inside_it() {
    let link = NetLink::new(Ipv4Addr::new(10, 42, 0, 4), 24, Ipv4Addr::new(10, 42, 0, 1));
    let mut f = fixture(NetPolicy::deny_all(), link);
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    for (to, from) in [("127.0.0.1", "127.0.0.1"), ("127.9.9.9", "127.9.9.9"), ("0.0.0.0", "127.0.0.1"), ("10.42.0.4", "10.42.0.4")] {
        let sent = f.net.try_send_socket(s, &request(false, 0x9999, 3, b"abc"), Some(addr(&format!("{to}:0"))), Vec::new());
        assert_eq!(sent, Ok(Some(11)), "{to}");
        let (msg, src) = recv(&mut f.net, s).unwrap_or_else(|| panic!("no reply from {to}"));
        let echo = reply(&msg, false);
        assert_eq!((echo.ident, echo.seq, echo.payload), (port_of(&f.net, s), 3, &b"abc"[..]), "{to}");
        assert_eq!(icmp_checksum(&msg), 0);
        assert_eq!(src, Some(addr(&format!("{from}:0"))));
    }
    assert_ne!(port_of(&f.net, s), 0x9999, "a datagram socket's identifier is its own");
    assert_eq!(recv(&mut f.net, s), None);

    let s6 = echo_socket(&mut f.net, true, SOCK_DGRAM);
    assert_eq!(f.net.try_send_socket(s6, &request(true, 1, 4, b"x"), Some(addr("[::1]:0")), Vec::new()), Ok(Some(9)));
    let (msg, src) = recv(&mut f.net, s6).unwrap_or_else(|| panic!("no reply from ::1"));
    assert_eq!(reply(&msg, true).seq, 4);
    assert_eq!(src, Some(addr("[::1]:0")));
    assert_eq!(f.mem.reached(), Vec::new(), "nothing of it left the OS");
}

#[test]
fn a_raw_socket_reads_an_ip_header_and_keeps_its_identifier() {
    let mut f = fixture(NetPolicy::deny_all(), None);
    let s = echo_socket(&mut f.net, false, SOCK_RAW);
    let sent = f.net.try_send_socket(s, &request(false, 0x4242, 9, b"payload"), Some(addr("127.0.0.1:0")), Vec::new());
    assert_eq!(sent, Ok(Some(15)));
    assert_eq!(f.net.readable_len(s), 35);
    assert_ne!(f.net.poll_socket(s) & POLLIN, 0);
    let (datagram, _) = recv(&mut f.net, s).unwrap_or_else(|| panic!("no reply"));
    assert_eq!(datagram.get(..1), Some(&[0x45_u8][..]));
    assert_eq!((datagram.get(9), datagram.get(12..16)), (Some(&1), Some(&[127_u8, 0, 0, 1][..])));
    let echo = reply(strip_ipv4_header(&datagram), false);
    assert_eq!((echo.ident, echo.seq, echo.payload), (0x4242, 9, &b"payload"[..]));
    assert_eq!(f.net.poll_socket(s) & POLLIN, 0);
}

#[test]
fn only_echo_requests_are_sent() {
    let mut f = fixture(NetPolicy::allow_all(), None);
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    let mut send = |data: &[u8], to: Option<&str>| f.net.try_send_socket(s, data, to.map(addr), Vec::new());
    let reply_msg = Echo { kind: EchoKind::ReplyV4, ident: 1, seq: 1, payload: &[] }.encode();
    assert_eq!(send(&reply_msg, Some("127.0.0.1:0")), Err(Errno::Einval), "a reply is not a request");
    assert_eq!(send(request(false, 1, 1, &[]).get(..7).unwrap_or(&[]), Some("127.0.0.1:0")), Err(Errno::Einval));
    assert_eq!(send(&request(true, 1, 1, &[]), Some("127.0.0.1:0")), Err(Errno::Einval), "ICMPv6 on ICMP");
    assert_eq!(send(&request(false, 1, 1, &[]), Some("[::1]:0")), Err(Errno::Eafnosupport));
    assert_eq!(send(&request(false, 1, 1, &[]), None), Err(Errno::Edestaddrreq));
    assert_eq!(send(&request(false, 1, 1, &vec![0; 65_528]), Some("127.0.0.1:0")), Err(Errno::Emsgsize));
    let mut coded = request(false, 1, 1, &[]);
    if let Some(code) = coded.get_mut(1) {
        *code = 3;
    }
    assert_eq!(send(&coded, Some("127.0.0.1:0")), Err(Errno::Einval), "an echo has code 0");
    let s6 = echo_socket(&mut f.net, true, SOCK_DGRAM);
    let mapped = f.net.try_send_socket(s6, &request(true, 1, 1, &[]), Some(addr("[::ffff:127.0.0.1]:0")), Vec::new());
    assert_eq!(mapped, Err(Errno::Einval), "ICMPv6 does not reach IPv4");
    assert_eq!(f.mem.reached(), Vec::new());
}

#[tokio::test]
async fn the_policy_decides_echo_beyond_the_os_before_the_host_is_asked() {
    let tcp_only = NetPolicy::new(vec![NetRule::allow(NetTarget::Any).proto(NetProto::Tcp)]);
    for policy in [NetPolicy::deny_all(), tcp_only, allow_icmp("8.8.4.4")] {
        let mut f = fixture(policy, None);
        let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
        assert_eq!(f.net.try_send_socket(s, &request(false, 1, 1, b"x"), Some(addr("8.8.8.8:0")), Vec::new()), Err(Errno::Eacces));
        assert_eq!(f.net.start_or_poll_connect(s, &addr("8.8.8.8:0")), Err(Errno::Eacces));
        assert_eq!(f.mem.reached(), Vec::new(), "a refused echo asks the host for nothing");
    }

    let mut f = fixture(allow_icmp("8.8.8.8"), None);
    f.mem.answer_echo(ip("8.8.8.8"));
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    let before = f.budget.used();
    assert_eq!(f.net.try_send_socket(s, &request(false, 7, 1, b"hi"), Some(addr("8.8.8.8:0")), Vec::new()), Ok(Some(10)));
    assert_eq!(f.mem.reached(), vec![MemNetOp::OpenEcho(false), MemNetOp::Echo(ip("8.8.8.8"))]);
    assert_eq!(f.budget.used().saturating_sub(before), HOST_SOCKET_CHARGE, "the host socket is charged as any is");
    let (msg, src) = recv(&mut f.net, s).unwrap_or_else(|| panic!("no reply"));
    assert_eq!((reply(&msg, false).ident, reply(&msg, false).seq), (port_of(&f.net, s), 1));
    assert_eq!(src, Some(addr("8.8.8.8:0")));

    // Connected, a raw socket's replies from outside come back with its request's identifier.
    let raw = echo_socket(&mut f.net, false, SOCK_RAW);
    assert_eq!(f.net.start_or_poll_connect(raw, &addr("8.8.8.8:0")), Ok(true));
    assert_eq!(f.net.getpeername(raw).map(|(_, p)| p), Ok(addr("8.8.8.8:0")));
    assert_eq!(f.net.try_send_socket(raw, &request(false, 0xbeef, 2, b"hi"), None, Vec::new()), Ok(Some(10)));
    let (datagram, _) = recv(&mut f.net, raw).unwrap_or_else(|| panic!("no reply"));
    assert_eq!(reply(strip_ipv4_header(&datagram), false).ident, 0xbeef);
    assert_eq!(f.net.active_host_socket_tasks(), 2, "one task per host echo socket");
    assert_eq!(f.mem.open_sockets(), 2);
    f.net.close_socket(s);
    f.net.close_socket(raw);
    // The aborted notifiers let go of the host sockets as the runtime drops them.
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        while f.mem.open_sockets() != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(closed.is_ok(), "closing the guest's sockets closes the host's");
}

#[tokio::test]
async fn the_host_has_no_room_or_a_reply_and_the_socket_is_woken() {
    let mut f = fixture(allow_icmp("8.8.8.8"), None);
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    f.mem.busy_udp_sends(1);
    let send = |net: &mut NetSubsystem| net.try_send_socket(s, &request(false, 1, 1, b""), Some(addr("8.8.8.8:0")), Vec::new());
    assert_eq!(send(&mut f.net), Ok(None), "no room: the sender waits for POLLOUT");
    f.mem.answer_echo(ip("8.8.8.8"));
    assert_eq!(send(&mut f.net), Ok(Some(8)));
    let _ = f.net.drain_wakes();
    f.net.arm_socket_interest(s, POLLIN);
    let woke = tokio::time::timeout(Duration::from_secs(2), async {
        while !f.net.drain_wakes().iter().any(|(_, bits)| bits & POLLIN != 0) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(woke.is_ok(), "the notifier saw the reply");
    assert_ne!(f.net.poll_socket(s) & POLLIN, 0);
    assert!(recv(&mut f.net, s).is_some());
}

#[tokio::test]
async fn a_host_that_forbids_echo_is_eacces() {
    let mut f = fixture(allow_icmp("8.8.8.8"), None);
    f.mem.refuse_echo(Errno::Eacces);
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    let before = f.budget.used();
    assert_eq!(f.net.try_send_socket(s, &request(false, 1, 1, b""), Some(addr("8.8.8.8:0")), Vec::new()), Err(Errno::Eacces));
    assert_eq!(f.net.active_host_socket_tasks(), 0);
    assert_eq!(f.budget.used(), before, "the charge for the socket went with it");
}

#[tokio::test]
async fn on_a_network_the_subnet_needs_no_policy_and_ipv6_has_no_route() {
    let link = NetLink::new(Ipv4Addr::new(10, 42, 0, 4), 24, Ipv4Addr::new(10, 42, 0, 1));
    let mut f = fixture(NetPolicy::deny_all(), link);
    f.mem.answer_echo(ip("10.42.0.1"));
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    assert_eq!(f.net.try_send_socket(s, &request(false, 1, 5, b""), Some(addr("10.42.0.1:0")), Vec::new()), Ok(Some(8)));
    assert_eq!(recv(&mut f.net, s).map(|(m, _)| reply(&m, false).seq), Some(5));
    assert_eq!(f.net.try_send_socket(s, &request(false, 1, 6, b""), Some(addr("1.1.1.1:0")), Vec::new()), Err(Errno::Eacces));
    let s6 = echo_socket(&mut f.net, true, SOCK_DGRAM);
    let v6 = f.net.try_send_socket(s6, &request(true, 1, 1, b""), Some(addr("[2001:db8::1]:0")), Vec::new());
    assert_eq!(v6, Err(Errno::Enetunreach));
    assert_eq!(f.mem.reached(), vec![MemNetOp::OpenEcho(false), MemNetOp::Echo(ip("10.42.0.1"))]);
}

#[test]
fn bind_gives_a_datagram_socket_its_identifier_and_nothing_of_a_udp_port() {
    let mut f = fixture(NetPolicy::deny_all(), None);
    let udp = f.net.create_socket(i32::from(AF_INET), SOCK_DGRAM | SOCK_NONBLOCK, 0).unwrap_or_else(|e| panic!("{e:?}")).0;
    assert_eq!(f.net.bind_socket(udp, addr("0.0.0.0:777")), Ok(None));

    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    assert_eq!(f.net.bind_socket(s, addr("8.8.8.8:777")), Err(Errno::Eaddrnotavail), "not an address of the OS");
    assert_eq!(f.net.bind_socket(s, addr("0.0.0.0:777")), Ok(None));
    assert_eq!(f.net.bind_socket(s, addr("0.0.0.0:778")), Err(Errno::Einval), "bound once");
    assert_eq!(port_of(&f.net, s), 777);
    assert_eq!(f.net.try_send_socket(s, &request(false, 1, 1, b""), Some(addr("127.0.0.1:0")), Vec::new()), Ok(Some(8)));
    assert_eq!(recv(&mut f.net, s).map(|(m, _)| reply(&m, false).ident), Some(777));
    f.net.close_socket(s);

    // The UDP socket at the same port still has it.
    let sender = f.net.create_socket(i32::from(AF_INET), SOCK_DGRAM | SOCK_NONBLOCK, 0).unwrap_or_else(|e| panic!("{e:?}")).0;
    assert_eq!(f.net.try_send_socket(sender, b"udp", Some(addr("127.0.0.1:777")), Vec::new()), Ok(Some(3)));
    assert_eq!(recv(&mut f.net, udp).map(|(m, _)| m), Some(b"udp".to_vec()));
}

#[test]
fn replies_inside_the_os_are_bounded() {
    let mut f = fixture(NetPolicy::deny_all(), None);
    let s = echo_socket(&mut f.net, false, SOCK_DGRAM);
    for seq in 0..80_u16 {
        assert_eq!(f.net.try_send_socket(s, &request(false, 1, seq, b""), Some(addr("127.0.0.1:0")), Vec::new()), Ok(Some(8)));
    }
    let mut got = 0_usize;
    while recv(&mut f.net, s).is_some() {
        got = got.saturating_add(1);
    }
    assert_eq!(got, MAX_LOCAL_REPLIES, "the rest were lost, as a full receive buffer loses them");
}
