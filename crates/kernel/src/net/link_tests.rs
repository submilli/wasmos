//! An OS on a virtual network, as far as the kernel is concerned (`link.rs`; `docs/arch.md`
//! §12.6): its own address stays inside it, the other addresses of the subnet are reached
//! without asking the policy, and what it listens on is offered to the network at its
//! address. The network itself is a `HostNet` of the embedder; here it is [`MemHostNet`].

#![allow(clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{IPPROTO_IPV6, IPV6_V6ONLY};

use crate::budget::MemoryBudget;
use crate::charge::SOCKET_BYTES;

use super::host_notify::HOST_SOCKET_CHARGE;
use super::*;

fn sa(text: &str) -> SocketAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn addr(text: &str) -> GuestSockAddr {
    GuestSockAddr::Inet(sa(text))
}

/// The member `10.42.0.4` of `10.42.0.0/24`, whose gateway is `10.42.0.1`.
fn member() -> Option<NetLink> {
    NetLink::new(Ipv4Addr::new(10, 42, 0, 4), 24, Ipv4Addr::new(10, 42, 0, 1))
}

struct Fixture {
    net: NetSubsystem,
    mem: MemHostNet,
    budget: Arc<MemoryBudget>,
}

fn fixture(namespace: NetNamespace, policy: NetPolicy) -> Fixture {
    let (mem, budget) = (MemHostNet::new(), MemoryBudget::new(1 << 20));
    let cfg = NetworkConfig { namespace, policy, link: member(), ..NetworkConfig::default() };
    let net = NetSubsystem::with_host_net(cfg, Arc::clone(&budget), NetWakeQueue::new(), Arc::new(mem.clone()));
    Fixture { net, mem, budget }
}

fn on_network() -> Fixture {
    fixture(NetNamespace::Own, NetPolicy::deny_all())
}

fn socket(net: &mut NetSubsystem, family: u16, sock_type: i32) -> u64 {
    net.create_socket(i32::from(family), sock_type | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("socket: {e:?}"))
        .0
}

fn tcp_connect(net: &mut NetSubsystem, target: &str) -> Result<bool, Errno> {
    let family = if sa(target).is_ipv6() { AF_INET6 } else { AF_INET };
    let s = socket(net, family, SOCK_STREAM);
    net.start_or_poll_connect(s, &addr(target))
}

fn listen(net: &mut NetSubsystem, at: &str) -> u64 {
    let s = socket(net, AF_INET, SOCK_STREAM);
    assert_eq!(net.bind_socket(s, addr(at)), Ok(None));
    assert_eq!(net.listen_socket(s, 8), Ok(()));
    s
}

async fn settle(what: &str, mut done: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(2), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out waiting for {what}");
}

#[tokio::test]
async fn a_member_reaches_its_network_whatever_its_policy_says() {
    let mut f = on_network();
    f.mem.serve_tcp(sa("10.42.0.2:5432"));

    // Another member, the gateway, and the same member as a dual-stack socket writes it.
    assert_eq!(tcp_connect(&mut f.net, "10.42.0.2:5432"), Ok(false));
    assert_eq!(tcp_connect(&mut f.net, "[::ffff:10.42.0.2]:5432"), Ok(false));
    let udp = socket(&mut f.net, AF_INET, SOCK_DGRAM);
    assert_eq!(f.net.try_send_socket(udp, b"ping", Some(addr("10.42.0.1:53")), Vec::new()), Ok(Some(4)));
    assert_eq!(f.net.start_or_poll_connect(udp, &addr("10.42.0.3:9")), Ok(true));

    // The policy still decides everything else: a deny-all member reaches only its network.
    for outside in ["93.184.216.34:443", "10.42.1.2:5432", "192.168.1.20:22"] {
        assert_eq!(tcp_connect(&mut f.net, outside), Err(Errno::Eacces), "tcp {outside}");
        let s = socket(&mut f.net, AF_INET, SOCK_DGRAM);
        assert_eq!(
            f.net.try_send_socket(s, b"ping", Some(addr(outside)), Vec::new()),
            Err(Errno::Eacces),
            "udp {outside}"
        );
    }

    // A network is IPv4: there is no route to an IPv6 address, whatever the policy says.
    let mut open = fixture(NetNamespace::Own, NetPolicy::allow_all());
    assert_eq!(tcp_connect(&mut open.net, "[2001:db8::1]:443"), Err(Errno::Enetunreach));
    let v6 = socket(&mut open.net, AF_INET6, SOCK_DGRAM);
    assert_eq!(open.net.start_or_poll_connect(v6, &addr("[2001:db8::1]:53")), Err(Errno::Enetunreach));
    assert_eq!(open.net.try_send_socket(v6, b"x", Some(addr("[2001:db8::1]:53")), Vec::new()), Err(Errno::Enetunreach));
    assert_eq!(open.net.start_or_poll_connect(v6, &addr("[::1]:53")), Ok(true), "loopback is the OS's own");
    assert_eq!(tcp_connect(&mut open.net, "[::ffff:93.184.216.34]:443"), Ok(false), "an IPv4 address, as IPv6 writes it");
    assert_eq!(open.mem.reached(), vec![MemNetOp::Connect(sa("93.184.216.34:443"))]);

    // A datagram socket is known on the network by the OS's address and its own port.
    let (_, GuestSockAddr::Inet(bound)) = f.net.getsockname(udp).unwrap_or_else(|e| panic!("{e:?}")) else {
        panic!("the socket has no address");
    };
    let from = sa(&format!("10.42.0.4:{}", bound.port()));
    assert_eq!(
        f.mem.reached(),
        vec![
            MemNetOp::Connect(sa("10.42.0.2:5432")),
            MemNetOp::Connect(sa("10.42.0.2:5432")),
            MemNetOp::BindUdp(from),
            MemNetOp::SendTo(sa("10.42.0.1:53")),
        ]
    );
    assert_eq!(f.mem.sent(), vec![(from, sa("10.42.0.1:53"), b"ping".to_vec())]);
}

#[tokio::test]
async fn the_members_own_address_stays_inside_the_os() {
    let mut f = on_network();
    // Nothing listens: the OS refuses, and the network is not asked.
    assert_eq!(tcp_connect(&mut f.net, "10.42.0.4:8080"), Err(Errno::Econnrefused));
    assert_eq!(tcp_connect(&mut f.net, "[::ffff:10.42.0.4]:8080"), Err(Errno::Econnrefused));
    assert_eq!(f.mem.reached(), Vec::new());

    // A listener of the OS is reached at that address as at loopback, inside the OS.
    let listener = listen(&mut f.net, "0.0.0.0:8080");
    let asked = f.mem.reached().len();
    assert_eq!(tcp_connect(&mut f.net, "10.42.0.4:8080"), Ok(true));
    assert_eq!(tcp_connect(&mut f.net, "127.0.0.1:8080"), Ok(true));
    assert!(f.net.try_accept(listener, 0).is_ok_and(|a| a.is_some()));
    assert_eq!(f.mem.reached().len(), asked, "a connection to oneself asks nothing of the network");

    let udp = socket(&mut f.net, AF_INET, SOCK_DGRAM);
    assert_eq!(f.net.bind_socket(udp, addr("127.0.0.1:5353")), Ok(None));
    let sender = socket(&mut f.net, AF_INET, SOCK_DGRAM);
    assert_eq!(f.net.try_send_socket(sender, b"own", Some(addr("10.42.0.4:5353")), Vec::new()), Ok(Some(3)));
    let got = f.net.try_recv_socket(udp, 64, 0).ok().flatten().map(|r| r.0);
    assert_eq!(got, Some(b"own".to_vec()));
    assert!(!f.mem.reached().iter().any(|op| matches!(op, MemNetOp::SendTo(_) | MemNetOp::BindUdp(_))));
}

#[tokio::test]
async fn a_listener_is_offered_to_the_network_at_the_members_address() {
    let mut f = on_network();
    let listener = listen(&mut f.net, "0.0.0.0:5432");
    let by_address = listen(&mut f.net, "10.42.0.4:6379");
    let loopback_only = listen(&mut f.net, "127.0.0.1:9000");
    assert_eq!(
        f.mem.reached(),
        vec![MemNetOp::Listen(sa("10.42.0.4:5432")), MemNetOp::Listen(sa("10.42.0.4:6379"))],
        "a listener on loopback is the OS's alone"
    );
    assert_eq!(f.budget.used(), 3 * SOCKET_BYTES + 2 * HOST_SOCKET_CHARGE);

    // An IPv6 socket that takes no IPv4 traffic is not on the network, which is IPv4: it
    // can have the port of an IPv4 listener that is, as on Linux.
    let v6 = socket(&mut f.net, AF_INET6, SOCK_STREAM);
    assert_eq!(f.net.setsockopt(v6, IPPROTO_IPV6, IPV6_V6ONLY, &1_i32.to_le_bytes()), Ok(()));
    assert_eq!(f.net.bind_socket(v6, addr("[::]:5432")), Ok(None));
    assert_eq!(f.net.listen_socket(v6, 8), Ok(()));
    assert_eq!(f.mem.reached().len(), 2, "nothing more was asked of the network");
    let _ = f.net.close_socket(v6);

    // Another member connects: the guest accepts it and sees who it is.
    let peer = f.mem.connect_to_guest(sa("10.42.0.2:40000"), sa("10.42.0.4:5432"));
    assert!(peer.is_some(), "the network found the listener");
    let mut accepted = None;
    settle("the connection", || {
        accepted = f.net.try_accept(listener, 0).ok().flatten();
        accepted.is_some()
    })
    .await;
    let Some((conn, from, _, _)) = accepted else { panic!("nothing accepted") };
    assert_eq!(from, addr("10.42.0.2:40000"));
    assert_eq!(f.net.getsockname(conn).map(|(_, a)| a), Ok(addr("10.42.0.4:5432")));

    let tasks = f.net.task_registry().clone();
    for s in [conn, listener, by_address, loopback_only] {
        let _ = f.net.close_socket(s);
    }
    drop(peer);
    assert_eq!(f.budget.used(), 0, "a listener's place on the network is released with it");
    tasks.wait_all_stopped().await;
    assert_eq!(f.mem.open_sockets(), 0);
}

#[tokio::test]
async fn a_bound_datagram_socket_hears_its_network_and_only_whom_the_policy_allows_beyond() {
    let allowed = NetRule::allow(NetTarget::Net(IpNet::single(sa("8.8.8.8:0").ip()))).proto(NetProto::Udp);
    let mut f = fixture(NetNamespace::Own, NetPolicy::new(vec![allowed]));
    let udp = socket(&mut f.net, AF_INET, SOCK_DGRAM);
    assert_eq!(f.net.bind_socket(udp, addr("0.0.0.0:5353")), Ok(None));
    let at = sa("10.42.0.4:5353");
    assert_eq!(f.mem.reached(), vec![MemNetOp::BindUdp(at)]);
    assert_eq!(f.budget.used(), SOCKET_BYTES + HOST_SOCKET_CHARGE);

    // A stranger first, then a member, then a source the policy lets the guest send to: the
    // stranger's datagram is dropped unread.
    assert!(f.mem.send_udp_to_guest(sa("203.0.113.9:1000"), at, b"stranger"));
    assert!(f.mem.send_udp_to_guest(sa("10.42.0.3:7000"), at, b"member"));
    assert!(f.mem.send_udp_to_guest(sa("8.8.8.8:53"), at, b"resolver"));
    let mut recv = || f.net.try_recv_socket(udp, 64, 0).ok().flatten().map(|r| (r.0, r.1));
    assert_eq!(recv(), Some((b"member".to_vec(), Some(addr("10.42.0.3:7000")))));
    assert_eq!(recv(), Some((b"resolver".to_vec(), Some(addr("8.8.8.8:53")))));
    assert_eq!(recv(), None);

    let _ = f.net.close_socket(udp);
    assert_eq!(f.budget.used(), 0);
}

#[tokio::test]
async fn a_link_means_nothing_in_the_hosts_namespace() {
    let mut f = fixture(NetNamespace::Host, NetPolicy::deny_all());
    assert_eq!(f.net.config.link(), None);
    for target in ["10.42.0.2:5432", "10.42.0.4:8080", "10.42.0.1:53"] {
        assert_eq!(tcp_connect(&mut f.net, target), Err(Errno::Eacces), "tcp {target}");
    }
    assert_eq!(f.mem.reached(), Vec::new());
}

/// The `RTM_NEW*` message types in what a netlink socket answers to a dump of `request`.
fn netlink_dump(net: &mut NetSubsystem, request: u16) -> Vec<(u16, Vec<u8>)> {
    let nl = socket(net, AF_NETLINK, SOCK_RAW);
    let mut req = Vec::new();
    req.extend_from_slice(&20_u32.to_le_bytes());
    req.extend_from_slice(&request.to_le_bytes());
    req.extend_from_slice(&0x0301_u16.to_le_bytes()); // NLM_F_REQUEST | NLM_F_DUMP
    req.extend_from_slice(&[0_u8; 12]); // seq, pid, family and padding
    assert_eq!(net.try_send_socket(nl, &req, None, Vec::new()), Ok(Some(20)));
    let mut out = Vec::new();
    while let Some((msg, ..)) = net.try_recv_socket(nl, 4096, 0).ok().flatten() {
        let kind = msg.get(4..6).and_then(|b| <[u8; 2]>::try_from(b).ok()).map_or(0, u16::from_le_bytes);
        out.push((kind, msg));
    }
    let _ = net.close_socket(nl);
    out
}

fn has(msg: &[u8], bytes: &[u8]) -> bool {
    msg.windows(bytes.len()).any(|w| w == bytes)
}

#[tokio::test]
async fn netlink_shows_the_link_its_address_and_its_routes() {
    let (get_link, get_addr, get_route) = (18_u16, 22_u16, 26_u16);
    let (new_link, new_addr, new_route, done) = (16_u16, 20_u16, 24_u16, 3_u16);
    let mut f = on_network();

    let links = netlink_dump(&mut f.net, get_link);
    assert_eq!(links.iter().map(|m| m.0).collect::<Vec<_>>(), [new_link, new_link, done]);
    assert!(links.first().is_some_and(|m| has(&m.1, b"lo\0")));
    assert!(links.get(1).is_some_and(|m| has(&m.1, b"eth0\0") && has(&m.1, &[0x02, 0x42, 10, 42, 0, 4])));

    let addrs = netlink_dump(&mut f.net, get_addr);
    assert_eq!(addrs.iter().map(|m| m.0).collect::<Vec<_>>(), [new_addr, new_addr, new_addr, done]);
    // `ifaddrmsg`: family, prefix length, flags, scope, then the interface index.
    let eth = addrs.get(1).map_or(&[][..], |m| &m.1);
    assert_eq!(eth.get(16..18), Some(&[2_u8, 24][..]), "AF_INET, /24");
    assert_eq!(eth.get(20..24), Some(&LINK_INDEX.to_le_bytes()[..]));
    assert!(has(eth, &[10, 42, 0, 4]) && has(eth, &[10, 42, 0, 255]) && has(eth, b"eth0\0"));

    let routes = netlink_dump(&mut f.net, get_route);
    assert_eq!(routes.iter().map(|m| m.0).collect::<Vec<_>>(), [new_route, new_route, done]);
    let (default, subnet) = (routes.first().map_or(&[][..], |m| &m.1), routes.get(1).map_or(&[][..], |m| &m.1));
    assert_eq!(default.get(17), Some(&0), "the default route has no destination bits");
    assert!(has(default, &[10, 42, 0, 1]), "through the gateway");
    assert_eq!(subnet.get(17), Some(&24));
    assert!(has(subnet, &[10, 42, 0, 0]) && has(subnet, &[10, 42, 0, 4]));

    // An OS on no network has loopback and no route.
    let mut alone = fixture(NetNamespace::Host, NetPolicy::deny_all());
    assert_eq!(netlink_dump(&mut alone.net, get_link).iter().map(|m| m.0).collect::<Vec<_>>(), [new_link, done]);
    assert_eq!(netlink_dump(&mut alone.net, get_route).iter().map(|m| m.0).collect::<Vec<_>>(), [done]);
}
