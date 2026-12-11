//! What a host socket costs the OS and what a peer outside it can make the kernel hold
//! (`docs/arch-plan.md` M7-05): every host socket is charged to the budget, a listener's
//! queue is bounded by its backlog, and the tasks behind a socket stop when it is closed.

#![allow(clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;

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

struct Fixture {
    net: NetSubsystem,
    mem: MemHostNet,
    budget: Arc<MemoryBudget>,
    wakes: NetWakeQueue,
}

fn fixture(cfg: NetworkConfig, budget_bytes: u64) -> Fixture {
    let (mem, budget, wakes) = (MemHostNet::new(), MemoryBudget::new(budget_bytes), NetWakeQueue::new());
    let net = NetSubsystem::with_host_net(cfg, Arc::clone(&budget), wakes.clone(), Arc::new(mem.clone()));
    Fixture { net, mem, budget, wakes }
}

fn open_network() -> NetworkConfig {
    NetworkConfig { policy: NetPolicy::external(), ..NetworkConfig::default() }
}

/// A network whose port 80 is published at the host address `0.0.0.0:18080`.
fn published() -> NetworkConfig {
    NetworkConfig {
        published_ports: vec![PortMapping::parse("18080:80").unwrap_or_else(|e| panic!("{e}"))],
        ..NetworkConfig::default()
    }
}

fn stream_socket(net: &mut NetSubsystem) -> u64 {
    net.create_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("socket: {e:?}"))
        .0
}

fn listen_on_80(net: &mut NetSubsystem, backlog: i32) -> u64 {
    let s = stream_socket(net);
    assert_eq!(net.bind_socket(s, addr("0.0.0.0:80")), Ok(None));
    assert_eq!(net.listen_socket(s, backlog), Ok(()));
    s
}

/// Lets the kernel's socket tasks run until `done`, for at most two seconds.
async fn settle(what: &str, mut done: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(2), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out waiting for {what}");
}

async fn connect(f: &mut Fixture, target: &str) -> u64 {
    let s = stream_socket(&mut f.net);
    assert_eq!(f.net.start_or_poll_connect(s, &addr(target)), Ok(false));
    let mut connected = false;
    settle("the connection", || {
        connected = f.net.start_or_poll_connect(s, &addr(target)) == Ok(true);
        connected
    })
    .await;
    let _ = f.net.drain_wakes();
    s
}

#[tokio::test]
async fn every_host_socket_is_charged_until_it_is_closed() {
    let mut f = fixture(open_network(), 1 << 20);
    f.mem.serve_tcp(sa("93.184.216.34:443"));

    // A connection is charged from the moment the host is asked for it.
    let tcp = stream_socket(&mut f.net);
    assert_eq!(f.net.start_or_poll_connect(tcp, &addr("93.184.216.34:443")), Ok(false));
    assert_eq!(f.budget.used(), SOCKET_BYTES + HOST_SOCKET_CHARGE, "the socket and the host's");

    // A datagram socket is charged once it has a socket of the host, not before.
    let (udp, _, _) = f
        .net
        .create_socket(i32::from(AF_INET), SOCK_DGRAM, 0)
        .unwrap_or_else(|e| panic!("socket: {e:?}"));
    assert_eq!(f.budget.used(), 2 * SOCKET_BYTES + HOST_SOCKET_CHARGE);
    assert_eq!(f.net.try_send_socket(udp, b"x", Some(addr("93.184.216.34:53")), Vec::new()), Ok(Some(1)));
    assert_eq!(f.net.try_send_socket(udp, b"y", Some(addr("93.184.216.34:53")), Vec::new()), Ok(Some(1)));
    assert_eq!(f.budget.used(), 2 * (SOCKET_BYTES + HOST_SOCKET_CHARGE));
    assert_eq!(f.mem.open_sockets(), 2);

    let tasks = f.net.task_registry().clone();
    let _ = f.net.close_socket(tcp);
    let _ = f.net.close_socket(udp);
    assert_eq!(f.budget.used(), 0);
    tasks.wait_all_stopped().await;
    assert_eq!(f.mem.open_sockets(), 0, "closing the guest's socket closes the host's");
}

#[tokio::test]
async fn a_socket_the_budget_cannot_hold_is_not_asked_of_the_host() {
    // Room for three sockets of the guest and one of the host.
    let mut f = fixture(open_network(), 3 * SOCKET_BYTES + HOST_SOCKET_CHARGE + 100);
    f.mem.serve_tcp(sa("93.184.216.34:443"));
    let first = stream_socket(&mut f.net);
    assert_eq!(f.net.start_or_poll_connect(first, &addr("93.184.216.34:443")), Ok(false));

    let second = stream_socket(&mut f.net);
    assert_eq!(f.net.start_or_poll_connect(second, &addr("93.184.216.34:443")), Err(Errno::Enobufs));
    let (udp, _, _) = f.net.create_socket(i32::from(AF_INET), SOCK_DGRAM, 0).unwrap_or((0, false, false));
    assert_eq!(f.net.try_send_socket(udp, b"x", Some(addr("93.184.216.34:53")), Vec::new()), Err(Errno::Enobufs));
    assert_eq!(f.mem.reached(), vec![MemNetOp::Connect(sa("93.184.216.34:443"))]);
    assert_eq!(f.mem.open_sockets(), 1);
}

#[tokio::test]
async fn a_listeners_backlog_bounds_what_peers_make_the_kernel_hold() {
    let mut f = fixture(published(), 1 << 20);
    let at = sa("0.0.0.0:18080");
    // `listen(fd, 2)` holds three connections, as on Linux.
    let listener = listen_on_80(&mut f.net, 2);
    assert_eq!(f.budget.used(), SOCKET_BYTES + HOST_SOCKET_CHARGE, "the listener and the host's");

    let peers: Vec<MemTcpPeer> = (0..10_u16)
        .map(|i| {
            let from = SocketAddr::from(([203, 0, 113, 7], 4000_u16.saturating_add(i)));
            f.mem.connect_to_guest(from, at).unwrap_or_else(|| panic!("nothing listens at {at}"))
        })
        .collect();
    settle("the kernel to take three connections", || f.mem.waiting_in_host(at) == 7).await;
    // It takes no more however long the peers wait: the rest are the host's to hold.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(f.mem.waiting_in_host(at), 7);
    assert_eq!(f.budget.used(), SOCKET_BYTES + 4 * HOST_SOCKET_CHARGE, "the listener and three connections");

    // Each `accept` makes room for one more.
    let accepted = f.net.try_accept(listener, 0).unwrap_or_else(|e| panic!("accept: {e:?}"));
    let Some((conn, peer_addr, _, _)) = accepted else { panic!("a connection was waiting") };
    assert_eq!(peer_addr, addr("203.0.113.7:4000"));
    settle("the kernel to take one more", || f.mem.waiting_in_host(at) == 6).await;
    // The accepted connection is a socket of the guest now.
    assert_eq!(f.budget.used(), 2 * SOCKET_BYTES + 5 * HOST_SOCKET_CHARGE);

    // The accepted socket is the peer's connection.
    let Some(first) = peers.first() else { panic!("ten peers") };
    first.write(b"hello");
    assert_eq!(
        f.net.try_recv_socket(conn, 64, 0).unwrap_or_else(|e| panic!("recv: {e:?}")).map(|(b, _, _, _)| b),
        Some(b"hello".to_vec())
    );
    assert_eq!(f.net.try_send_socket(conn, b"world", None, Vec::new()), Ok(Some(5)));
    assert_eq!(first.read_all(), b"world".to_vec());

    // A longer backlog on a second `listen` lets the rest in.
    assert_eq!(f.net.listen_socket(listener, 64), Ok(()));
    settle("the kernel to take the rest", || f.mem.waiting_in_host(at) == 0).await;
    assert_eq!(f.budget.used(), 2 * SOCKET_BYTES + 11 * HOST_SOCKET_CHARGE);

    // Closing the listener gives back what it held; closing the connection, the rest.
    let tasks = f.net.task_registry().clone();
    let _ = f.net.close_socket(listener);
    assert_eq!(f.budget.used(), SOCKET_BYTES + HOST_SOCKET_CHARGE, "only the accepted connection is left");
    let _ = f.net.close_socket(conn);
    assert_eq!(f.budget.used(), 0);
    tasks.wait_all_stopped().await;
    assert_eq!(f.mem.open_sockets(), 0);
    assert!(peers.iter().all(MemTcpPeer::guest_finished), "every peer sees its connection closed");
}

#[tokio::test]
async fn a_connection_the_budget_cannot_hold_is_closed_not_queued() {
    // Room for the listener and one connection, each a socket of the guest and one of the host.
    let mut f = fixture(published(), 2 * (SOCKET_BYTES + HOST_SOCKET_CHARGE) + 100);
    let at = sa("0.0.0.0:18080");
    let listener = listen_on_80(&mut f.net, 16);
    let peers: Vec<MemTcpPeer> = (0..3_u16)
        .map(|i| {
            let from = SocketAddr::from(([203, 0, 113, 7], 4000_u16.saturating_add(i)));
            f.mem.connect_to_guest(from, at).unwrap_or_else(|| panic!("nothing listens at {at}"))
        })
        .collect();
    settle("the kernel to look at all three", || f.mem.waiting_in_host(at) == 0).await;
    settle("the two it cannot hold to be closed", || peers.iter().filter(|p| p.guest_finished()).count() == 2).await;
    assert_eq!(f.budget.used(), SOCKET_BYTES + 2 * HOST_SOCKET_CHARGE);
    assert!(matches!(f.net.try_accept(listener, 0), Ok(Some(_))));
    assert_eq!(f.net.try_accept(listener, 0), Ok(None));
}

#[tokio::test]
async fn datagrams_the_policy_drops_are_dropped_a_bounded_number_a_call() {
    let resolver = IpNet::parse("10.0.0.53").unwrap_or_else(|e| panic!("{e}"));
    let cfg = NetworkConfig {
        policy: NetPolicy::new(vec![NetRule::allow(NetTarget::Net(resolver))]),
        ..NetworkConfig::default()
    };
    let mut f = fixture(cfg, 1 << 20);
    let (s, _, _) = f.net.create_socket(i32::from(AF_INET), SOCK_DGRAM, 0).unwrap_or((0, false, false));
    assert_eq!(f.net.try_send_socket(s, b"q", Some(addr("10.0.0.53:53")), Vec::new()), Ok(Some(1)));
    let guest_at = f.mem.sent().first().map_or_else(|| panic!("a datagram was sent"), |(from, _, _)| *from);

    for _ in 0..200 {
        assert!(f.mem.send_udp_to_guest(sa("203.0.113.7:9"), guest_at, b"flood"));
    }
    assert!(f.mem.send_udp_to_guest(sa("10.0.0.53:53"), guest_at, b"answer"));

    // One call gives up after some drops, with the socket armed so the reader is woken to go
    // on: the flood is paid for a piece at a time, not in one hold of the kernel lock.
    assert_eq!(f.net.try_recv_socket(s, 64, 0), Ok(None));
    let before = f.wakes.push_count();
    settle("the reader to be woken again", || f.wakes.push_count() > before).await;
    let mut got = None;
    for _ in 0..8 {
        got = f.net.try_recv_socket(s, 64, 0).unwrap_or_else(|e| panic!("recv: {e:?}"));
        if got.is_some() {
            break;
        }
    }
    assert_eq!(got.map(|(b, _, _, _)| b), Some(b"answer".to_vec()));
}

#[tokio::test]
async fn a_host_socket_wakes_its_reader_only_when_it_is_armed_and_ready() {
    let mut f = fixture(open_network(), 1 << 20);
    f.mem.serve_tcp(sa("93.184.216.34:443"));
    let s = connect(&mut f, "93.184.216.34:443").await;
    let peer = f.mem.accept_tcp(sa("93.184.216.34:443")).unwrap_or_else(|| panic!("the server has a connection"));
    assert!(peer.nodelay());
    assert_eq!(f.net.active_host_socket_tasks(), 1);

    // Armed and idle: no wake-ups.
    assert_eq!(f.net.poll_socket(s) & POLLIN, 0);
    f.net.arm_socket_interest(s, POLLIN);
    let idle = f.wakes.push_count();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(f.wakes.push_count(), idle);

    // Data wakes the reader.
    peer.write(b"first");
    settle("the wake-up for the data", || f.net.drain_wakes().iter().any(|(_, ev)| (*ev & POLLIN) != 0)).await;
    assert_eq!(
        f.net.try_recv_socket(s, 64, 0).unwrap_or_else(|e| panic!("recv: {e:?}")).map(|(b, _, _, _)| b),
        Some(b"first".to_vec())
    );

    // Not armed: data arrives without a wake-up, and is there when the guest looks.
    let unarmed = f.wakes.push_count();
    peer.write(b"second");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(f.wakes.push_count(), unarmed);
    assert_ne!(f.net.poll_socket(s) & POLLIN, 0);

    // The end of the stream is readable, and closing stops the socket's task.
    peer.finish();
    assert_eq!(f.net.try_recv_socket(s, 64, 0).map(|o| o.map(|(b, _, _, _)| b)), Ok(Some(b"second".to_vec())));
    assert_eq!(f.net.try_recv_socket(s, 64, 0).map(|o| o.map(|(b, _, _, _)| b)), Ok(Some(Vec::new())));
    let tasks = f.net.task_registry().clone();
    let _ = f.net.close_socket(s);
    tasks.wait_all_stopped().await;
    assert_eq!(f.net.active_host_socket_tasks(), 0);
    assert!(peer.guest_finished());
}

#[tokio::test]
async fn a_datagram_the_host_has_no_room_for_yet_wakes_its_sender_when_it_has() {
    let mut f = fixture(open_network(), 1 << 20);
    let s = f.net.create_socket(i32::from(AF_INET), SOCK_DGRAM, 0).unwrap_or_else(|e| panic!("socket: {e:?}")).0;
    let to = || Some(addr("93.184.216.34:53"));
    f.mem.busy_udp_sends(1);
    assert_eq!(f.net.try_send_socket(s, b"query", to(), Vec::new()), Ok(None));
    assert!(f.mem.sent().is_empty());

    // The sender sleeps on POLLOUT; the socket's task wakes it once the host has room.
    settle("the wake-up for room", || f.net.drain_wakes().iter().any(|(_, ev)| (*ev & POLLOUT) != 0)).await;
    assert_eq!(f.net.try_send_socket(s, b"query", to(), Vec::new()), Ok(Some(5)));
    assert_eq!(f.mem.sent().len(), 1);
}
