//! The policy at work: what a guest can and cannot reach, on an in-memory host network that
//! records everything the kernel asks of it (`docs/arch-plan.md` M7-05).

#![allow(clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use wasmos_abi::Errno;

use crate::budget::MemoryBudget;

use super::*;

/// An address assigned to an interface of the pretend host.
const HOST_LAN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
const HOST_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20));

fn host() -> MemHostNet {
    let mem = MemHostNet::new();
    mem.add_host_address(HOST_LAN);
    mem.add_host_address(HOST_V6);
    mem
}

fn subsystem(namespace: NetNamespace, policy: NetPolicy, mem: &MemHostNet) -> NetSubsystem {
    let cfg = NetworkConfig { namespace, policy, ..NetworkConfig::default() };
    NetSubsystem::with_host_net(cfg, MemoryBudget::new(8 << 20), NetWakeQueue::new(), Arc::new(mem.clone()))
}

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn addr(text: &str) -> GuestSockAddr {
    GuestSockAddr::Inet(sa(text))
}

fn socket(net: &mut NetSubsystem, target: &str, sock_type: i32) -> u64 {
    let family = if sa(target).is_ipv6() { AF_INET6 } else { AF_INET };
    net.create_socket(i32::from(family), sock_type | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("socket: {e:?}"))
        .0
}

/// `connect` on a new TCP socket: `Ok(false)` is a connection the host was asked for.
fn tcp_connect(net: &mut NetSubsystem, target: &str) -> Result<bool, Errno> {
    let s = socket(net, target, SOCK_STREAM);
    net.start_or_poll_connect(s, &addr(target))
}

fn udp_send(net: &mut NetSubsystem, target: &str) -> Result<Option<usize>, Errno> {
    let s = socket(net, target, SOCK_DGRAM);
    net.try_send_socket(s, b"ping", Some(addr(target)), Vec::new())
}

fn udp_connect(net: &mut NetSubsystem, target: &str) -> Result<bool, Errno> {
    let s = socket(net, target, SOCK_DGRAM);
    net.start_or_poll_connect(s, &addr(target))
}

#[tokio::test]
async fn the_default_policy_reaches_nothing_and_asks_the_host_for_nothing() {
    let mem = host();
    mem.serve_tcp(sa("93.184.216.34:443"));
    let mut net = subsystem(NetNamespace::Own, NetPolicy::default(), &mem);
    for target in ["93.184.216.34:443", "192.168.1.20:22", "10.0.0.1:80", "[2001:db8::20]:22"] {
        assert_eq!(tcp_connect(&mut net, target), Err(Errno::Eacces), "tcp {target}");
        assert_eq!(udp_send(&mut net, target), Err(Errno::Eacces), "udp {target}");
        assert_eq!(udp_connect(&mut net, target), Err(Errno::Eacces), "udp connect {target}");
    }
    assert_eq!(mem.ops(), Vec::new(), "a refused destination is never asked of the host");

    // In the host's namespace nothing is the OS's own: loopback is refused too, and so is
    // waiting on any address of the host.
    let mut net = subsystem(NetNamespace::Host, NetPolicy::deny_all(), &mem);
    for target in ["127.0.0.1:22", "0.0.0.0:22", "[::1]:22", "93.184.216.34:443"] {
        assert_eq!(tcp_connect(&mut net, target), Err(Errno::Eacces), "tcp {target}");
        assert_eq!(udp_send(&mut net, target), Err(Errno::Eacces), "udp {target}");
    }
    let listener = socket(&mut net, "0.0.0.0:8080", SOCK_STREAM);
    assert_eq!(net.bind_socket(listener, addr("0.0.0.0:8080")), Ok(None));
    assert_eq!(net.listen_socket(listener, 16), Err(Errno::Eacces));
    let bound = socket(&mut net, "0.0.0.0:5353", SOCK_DGRAM);
    assert_eq!(net.bind_socket(bound, addr("0.0.0.0:5353")), Err(Errno::Eacces));
    assert_eq!(mem.reached(), Vec::new());
    assert_eq!(mem.open_sockets(), 0);
}

#[tokio::test]
async fn a_guest_cannot_reach_the_host_itself_by_any_of_its_addresses() {
    let mem = host();
    for server in ["192.168.1.20:22", "169.254.169.254:80", "93.184.216.34:443", "10.1.2.3:5432"] {
        mem.serve_tcp(sa(server));
    }
    let mut net = subsystem(NetNamespace::Own, NetPolicy::external(), &mem);

    let refused = [
        "192.168.1.20:22",          // the host's address on its LAN
        "[::ffff:192.168.1.20]:22", // the same, as a dual-stack socket writes it
        "[2001:db8::20]:22",        // its IPv6 address
        "169.254.169.254:80",       // link-local: a cloud's metadata service
        "[fe80::1]:80",
        "224.0.0.251:5353", // multicast, which the host receives itself
        "[ff02::fb]:5353",
        "255.255.255.255:67",
    ];
    for target in refused {
        assert_eq!(tcp_connect(&mut net, target), Err(Errno::Eacces), "tcp {target}");
        assert_eq!(udp_send(&mut net, target), Err(Errno::Eacces), "udp {target}");
        assert_eq!(udp_connect(&mut net, target), Err(Errno::Eacces), "udp connect {target}");
    }
    assert_eq!(mem.reached(), Vec::new(), "nothing refused was asked of the host");

    // Loopback and the unspecified address are the OS's own: they never leave it, so with
    // nothing listening inside the OS they are refused by the OS, not carried to the host.
    for own in ["127.0.0.1:22", "127.8.9.1:22", "0.0.0.0:22", "[::1]:22", "[::]:22", "[::ffff:127.0.0.1]:22"] {
        assert_eq!(tcp_connect(&mut net, own), Err(Errno::Econnrefused), "tcp {own}");
    }
    assert_eq!(mem.reached(), Vec::new());

    // What is outside the host is reached, a private network included.
    assert_eq!(tcp_connect(&mut net, "93.184.216.34:443"), Ok(false));
    assert_eq!(tcp_connect(&mut net, "10.1.2.3:5432"), Ok(false));
    assert_eq!(
        mem.reached(),
        vec![MemNetOp::Connect(sa("93.184.216.34:443")), MemNetOp::Connect(sa("10.1.2.3:5432"))]
    );
}

#[tokio::test]
async fn in_the_hosts_namespace_a_policy_still_keeps_the_guest_off_the_host() {
    let mem = host();
    mem.serve_tcp(sa("127.0.0.1:22"));
    mem.serve_tcp(sa("93.184.216.34:443"));
    let policy = NetPolicy::new(vec![NetRule::deny(NetTarget::Host), NetRule::allow(NetTarget::Any)]);
    let mut net = subsystem(NetNamespace::Host, policy, &mem);
    let host_local = [
        "127.0.0.1:22",
        "127.8.9.1:22",
        "0.0.0.0:22",
        "[::1]:22",
        "[::]:22",
        "[::ffff:127.0.0.1]:22",
        "[::ffff:0.0.0.0]:22",
        "192.168.1.20:22",
        "[2001:db8::20]:22",
    ];
    for target in host_local {
        assert_eq!(tcp_connect(&mut net, target), Err(Errno::Eacces), "tcp {target}");
        assert_eq!(udp_send(&mut net, target), Err(Errno::Eacces), "udp {target}");
    }
    assert_eq!(tcp_connect(&mut net, "93.184.216.34:443"), Ok(false));
    assert_eq!(mem.reached(), vec![MemNetOp::Connect(sa("93.184.216.34:443"))]);
}

#[test]
fn rules_are_read_in_order_by_block_port_protocol_and_direction() {
    let mem = host();
    let net = |text: &str| NetTarget::Net(IpNet::parse(text).unwrap_or_else(|e| panic!("{e}")));
    let policy = NetPolicy::new(vec![
        NetRule::deny(net("10.0.0.0/8")).ports(22, 22),
        NetRule::allow(net("10.0.0.0/8")).proto(NetProto::Tcp),
        NetRule::allow(net("10.0.0.53")).proto(NetProto::Udp).ports(53, 53),
        NetRule::allow(net("2001:db8::/32")),
        NetRule::allow(NetTarget::Any).inbound().proto(NetProto::Tcp).ports(8000, 8999),
    ]);
    let out = |proto, target: &str| policy.allows(NetDirection::Outbound, proto, sa(target), &mem);
    assert!(out(NetProto::Tcp, "10.200.3.4:443"));
    assert!(!out(NetProto::Tcp, "10.200.3.4:22"), "the first rule that matches decides");
    assert!(!out(NetProto::Tcp, "11.0.0.1:443"), "what no rule matches is refused");
    assert!(!out(NetProto::Udp, "10.200.3.4:443"));
    assert!(out(NetProto::Udp, "10.0.0.53:53"));
    assert!(!out(NetProto::Udp, "10.0.0.53:54"));
    assert!(out(NetProto::Tcp, "[::ffff:10.200.3.4]:443"), "an IPv4-mapped address is its IPv4 one");
    assert!(out(NetProto::Udp, "[2001:db8:1::9]:9"));
    assert!(!out(NetProto::Udp, "[2001:db9::9]:9"));
    assert!(!out(NetProto::Tcp, "0.0.0.0:8080"), "an inbound rule allows nothing outbound");

    let inbound = |proto, at: &str| policy.allows(NetDirection::Inbound, proto, sa(at), &mem);
    assert!(inbound(NetProto::Tcp, "0.0.0.0:8080"));
    assert!(!inbound(NetProto::Tcp, "0.0.0.0:80"));
    assert!(!inbound(NetProto::Udp, "0.0.0.0:8080"));
    assert_eq!(mem.ops(), Vec::new(), "no rule about the host, so the host is not asked");

    // The host is asked which addresses are its own only when a rule about it is reached,
    // and once however many such rules there are.
    let about_host = NetPolicy::new(vec![
        NetRule::allow(net("10.0.0.0/8")),
        NetRule::allow(NetTarget::Host).ports(5432, 5432),
        NetRule::deny(NetTarget::Host),
        NetRule::allow(NetTarget::Any),
    ]);
    let out = |target: &str| about_host.allows(NetDirection::Outbound, NetProto::Tcp, sa(target), &mem);
    assert!(out("10.1.1.1:80"));
    assert!(out("127.0.0.1:5432"));
    assert_eq!(mem.ops(), Vec::new(), "a block before it decided, and loopback needs no asking");
    assert!(out("192.168.1.20:5432"));
    assert!(!out("192.168.1.20:22"));
    assert!(out("192.168.1.21:22"));
    let asked = |ip: &str| MemNetOp::IsHostAddress(ip.parse().unwrap_or(HOST_LAN));
    assert_eq!(mem.ops(), vec![asked("192.168.1.20"), asked("192.168.1.20"), asked("192.168.1.21")]);

    assert!(NetPolicy::external().has_outbound());
    assert!(!NetPolicy::deny_all().has_outbound());
    assert!(!NetPolicy::new(vec![NetRule::allow(NetTarget::Any).inbound()]).has_outbound());
}

#[test]
fn echo_is_a_protocol_of_its_own_without_ports() {
    let mem = host();
    let net = |text: &str| NetTarget::Net(IpNet::parse(text).unwrap_or_else(|e| panic!("{e}")));
    let policy = NetPolicy::new(vec![
        NetRule::deny(net("10.0.0.9")).proto(NetProto::Icmp),
        NetRule::allow(net("10.0.0.0/8")).ports(0, 1023),
        NetRule::allow(net("10.0.0.0/8")).proto(NetProto::Udp),
        NetRule::allow(net("192.168.0.0/16")),
    ]);
    let ping = |target: &str| policy.allows(NetDirection::Outbound, NetProto::Icmp, sa(target), &mem);
    assert!(!ping("10.0.0.9:0"), "a rule about echo decides it");
    assert!(!ping("10.0.0.10:0"), "a rule about some ports, or about UDP, is not about echo");
    assert!(ping("192.168.7.7:0"), "a rule about every protocol is about echo too");
    assert!(ping("192.168.7.7:4242"), "the port of an echo is not looked at");
    assert!(NetPolicy::external().allows(NetDirection::Outbound, NetProto::Icmp, sa("8.8.8.8:0"), &mem));
    assert!(!NetPolicy::external().allows(NetDirection::Outbound, NetProto::Icmp, sa("192.168.1.20:0"), &mem));
    assert!(!NetPolicy::deny_all().allows(NetDirection::Outbound, NetProto::Icmp, sa("8.8.8.8:0"), &mem));

    assert_eq!(NetRule::parse("10.0.0.0/8/icmp", true), Ok(NetRule::allow(net("10.0.0.0/8")).proto(NetProto::Icmp)));
    assert!(NetRule::parse("10.0.0.1:7/icmp", true).is_err(), "echo has no ports");
}

#[test]
fn rules_and_blocks_parse() {
    let rule = |spec: &str| NetRule::parse(spec, true).unwrap_or_else(|e| panic!("{e}"));
    let block = |text: &str| NetTarget::Net(IpNet::parse(text).unwrap_or_else(|e| panic!("{e}")));
    assert_eq!(rule("any"), NetRule::allow(NetTarget::Any));
    assert_eq!(rule("host:5432/tcp"), NetRule::allow(NetTarget::Host).ports(5432, 5432).proto(NetProto::Tcp));
    assert_eq!(rule("10.0.0.0/8"), NetRule::allow(block("10.0.0.0/8")));
    assert_eq!(rule("10.1.2.3:8000-8999/udp"), NetRule::allow(block("10.1.2.3")).ports(8000, 8999).proto(NetProto::Udp));
    assert_eq!(rule("2001:db8::/32"), NetRule::allow(block("2001:db8::/32")));
    assert_eq!(rule("[2001:db8::1]:443"), NetRule::allow(block("2001:db8::1")).ports(443, 443));
    assert_eq!(NetRule::parse("any:53", false), Ok(NetRule::deny(NetTarget::Any).ports(53, 53)));
    for bad in ["", "example.com", "10.0.0.0/33", "[::1", "[::1]x", "10.0.0.1:0x50", "10.0.0.1:9-1", "1.2.3.4:"] {
        assert!(NetRule::parse(bad, true).is_err(), "`{bad}` is not a rule");
    }

    // Bits after the prefix do not count, and a block holds only its own family.
    let net = IpNet::parse("192.168.77.9/16").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((net.addr(), net.prefix()), (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16));
    assert!(net.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255))));
    assert!(!net.contains(IpAddr::V4(Ipv4Addr::new(192, 169, 0, 0))));
    assert!(!net.contains(IpAddr::V6(Ipv4Addr::new(192, 168, 0, 1).to_ipv6_mapped())));
    let all_v4 = IpNet::parse("0.0.0.0/0").unwrap_or_else(|e| panic!("{e}"));
    assert!(all_v4.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
    assert!(!all_v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    let all_v6 = IpNet::parse("::/0").unwrap_or_else(|e| panic!("{e}"));
    assert!(all_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert_eq!(IpNet::single(HOST_V6).prefix(), 128);
}

#[tokio::test]
async fn datagrams_go_only_where_allowed_and_come_back_only_from_there() {
    let mem = host();
    let resolver = IpNet::parse("10.0.0.53").unwrap_or_else(|e| panic!("{e}"));
    let policy =
        NetPolicy::new(vec![NetRule::allow(NetTarget::Net(resolver)).proto(NetProto::Udp).ports(53, 53)]);
    let mut net = subsystem(NetNamespace::Own, policy, &mem);

    let s = socket(&mut net, "10.0.0.53:53", SOCK_DGRAM);
    assert_eq!(net.try_send_socket(s, b"query", Some(addr("10.0.0.53:53")), Vec::new()), Ok(Some(5)));
    assert_eq!(net.try_send_socket(s, b"leak", Some(addr("10.0.0.54:53")), Vec::new()), Err(Errno::Eacces));
    assert_eq!(net.try_send_socket(s, b"leak", Some(addr("10.0.0.53:5353")), Vec::new()), Err(Errno::Eacces));
    assert_eq!(net.start_or_poll_connect(s, &addr("192.168.1.20:53")), Err(Errno::Eacces));
    let sent = mem.sent();
    let [(guest_at, to, data)] = sent.as_slice() else { panic!("one datagram left the OS: {sent:?}") };
    assert_eq!((*to, data.as_slice()), (sa("10.0.0.53:53"), b"query".as_slice()));

    // Two datagrams from where the guest may not send, then the answer. Only the answer is
    // the guest's, whether it looks first (`MSG_PEEK`, `poll`) or reads.
    assert!(mem.send_udp_to_guest(sa("10.0.0.99:53"), *guest_at, b"spoof"));
    assert!(mem.send_udp_to_guest(sa("192.168.1.20:53"), *guest_at, b"from the host"));
    assert!(mem.send_udp_to_guest(sa("10.0.0.53:53"), *guest_at, b"answer"));
    assert_ne!(net.poll_socket(s) & POLLIN, 0);
    assert_eq!(net.readable_len(s), 6);
    let got = net.try_recv_socket(s, 64, MSG_PEEK).unwrap_or_else(|e| panic!("peek: {e:?}"));
    assert_eq!(got.map(|(b, from, _, _)| (b, from)), Some((b"answer".to_vec(), Some(addr("10.0.0.53:53")))));
    let got = net.try_recv_socket(s, 64, 0).unwrap_or_else(|e| panic!("recv: {e:?}"));
    assert_eq!(got.map(|(b, _, _, _)| b), Some(b"answer".to_vec()));

    // A dropped datagram is gone: nothing is left to read, and nothing is reported.
    assert!(mem.send_udp_to_guest(sa("10.0.0.99:53"), *guest_at, b"spoof"));
    assert_eq!(net.try_recv_socket(s, 64, 0), Ok(None));
    assert_eq!(net.poll_socket(s) & POLLIN, 0);
    assert_eq!(net.readable_len(s), 0);

    let _ = net.close_socket(s);
    net.task_registry().wait_all_stopped().await;
    assert_eq!(mem.open_sockets(), 0);
}

#[tokio::test]
async fn waiting_on_the_host_takes_a_rule_or_a_published_port() {
    // In the host's namespace an address of the host is bound only where an inbound rule
    // allows it. A socket that only sends is bound to any port without one.
    let mem = host();
    let policy = NetPolicy::new(vec![
        NetRule::allow(NetTarget::Any),
        NetRule::allow(NetTarget::Any).inbound().proto(NetProto::Tcp).ports(8080, 8080),
    ]);
    let mut net = subsystem(NetNamespace::Host, policy, &mem);
    let listen = |net: &mut NetSubsystem, at: &str| {
        let s = socket(net, at, SOCK_STREAM);
        net.bind_socket(s, addr(at)).and_then(|_| net.listen_socket(s, 8))
    };
    assert_eq!(listen(&mut net, "0.0.0.0:8080"), Ok(()));
    assert_eq!(listen(&mut net, "0.0.0.0:9090"), Err(Errno::Eacces));
    let udp = socket(&mut net, "0.0.0.0:5353", SOCK_DGRAM);
    assert_eq!(net.bind_socket(udp, addr("0.0.0.0:5353")), Err(Errno::Eacces));
    assert_eq!(net.try_send_socket(udp, b"out", Some(addr("10.0.0.1:9")), Vec::new()), Ok(Some(3)));
    assert_eq!(
        mem.reached(),
        vec![
            MemNetOp::Listen(sa("0.0.0.0:8080")),
            MemNetOp::BindUdp(sa("0.0.0.0:0")),
            MemNetOp::SendTo(sa("10.0.0.1:9")),
        ]
    );

    // In a namespace of its own a published port is the grant: no rule is asked.
    let mem = host();
    let cfg = NetworkConfig {
        published_ports: vec![
            PortMapping::parse("127.0.0.1:18080:80").unwrap_or_else(|e| panic!("{e}")),
            PortMapping::parse("15353:53/udp").unwrap_or_else(|e| panic!("{e}")),
        ],
        ..NetworkConfig::default()
    };
    let mut net =
        NetSubsystem::with_host_net(cfg, MemoryBudget::new(8 << 20), NetWakeQueue::new(), Arc::new(mem.clone()));
    assert_eq!(listen(&mut net, "0.0.0.0:80"), Ok(()));
    assert_eq!(listen(&mut net, "0.0.0.0:81"), Ok(()), "a port that is not published stays inside the OS");
    let udp = socket(&mut net, "0.0.0.0:53", SOCK_DGRAM);
    assert_eq!(net.bind_socket(udp, addr("0.0.0.0:53")), Ok(None));
    assert_eq!(
        mem.reached(),
        vec![MemNetOp::Listen(sa("127.0.0.1:18080")), MemNetOp::BindUdp(sa("0.0.0.0:15353"))]
    );
    // A published UDP port takes datagrams from anyone, though the policy allows no
    // destination at all.
    assert!(mem.send_udp_to_guest(sa("203.0.113.7:4000"), sa("0.0.0.0:15353"), b"hello"));
    let got = net.try_recv_socket(udp, 64, 0).unwrap_or_else(|e| panic!("recv: {e:?}"));
    assert_eq!(got.map(|(b, _, _, _)| b), Some(b"hello".to_vec()));
    assert_eq!(net.try_send_socket(udp, b"reply", Some(addr("203.0.113.7:4000")), Vec::new()), Err(Errno::Eacces));
}

#[test]
fn an_os_without_a_host_network_has_none_whatever_the_policy() {
    let cfg = NetworkConfig { namespace: NetNamespace::Host, policy: NetPolicy::allow_all(), ..NetworkConfig::default() };
    let mut net = NetSubsystem::new(cfg, MemoryBudget::new(8 << 20), NetWakeQueue::new());
    assert_eq!(tcp_connect(&mut net, "93.184.216.34:443"), Err(Errno::Enetdown));
    assert_eq!(udp_send(&mut net, "93.184.216.34:53"), Err(Errno::Enetdown));
    let s = socket(&mut net, "0.0.0.0:80", SOCK_STREAM);
    assert_eq!(net.bind_socket(s, addr("0.0.0.0:80")), Ok(None));
    assert_eq!(net.listen_socket(s, 1), Err(Errno::Enetdown));
}
