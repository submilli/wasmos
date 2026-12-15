//! The kernel's sockets on the real thing: per-socket wakeups, zero-CPU idle polling,
//! write backpressure and task ownership (`docs/arch-plan.md` M2-05), with [`TokioHostNet`]
//! behind a `NetSubsystem` and peers on the host's loopback.
//!
//! These were the kernel's own tests while it opened host sockets itself. What they guard is
//! in two places now: the arming and the tasks in the kernel, and in this module the
//! `try_io` that keeps Tokio's remembered readiness true to the socket.

#![allow(clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use wasmos_abi::Errno;
use wasmos_abi::linux::{AF_INET, POLLIN, POLLOUT, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM};
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::net::{
    ConnectTcpFuture, GuestSockAddr, HostEchoSocket, HostNet, HostTcpListener, HostUdpSocket, NetNamespace, NetPolicy,
    NetSubsystem, NetWakeQueue, NetworkConfig, SocketTaskRegistry,
};

use super::TokioHostNet;

/// The host's own namespace with nothing refused: every socket is a host socket.
fn host_network() -> NetworkConfig {
    NetworkConfig { namespace: NetNamespace::Host, policy: NetPolicy::allow_all(), ..NetworkConfig::default() }
}

fn host_net_subsystem() -> (NetSubsystem, NetWakeQueue, SocketTaskRegistry) {
    let budget = MemoryBudget::new(16 << 20);
    let wakes = NetWakeQueue::new();
    let net = NetSubsystem::with_host_net(host_network(), budget, wakes.clone(), Arc::new(TokioHostNet::new()));
    let tasks = net.task_registry().clone();
    (net, wakes, tasks)
}

async fn connect_host_tcp(
    net: &mut NetSubsystem,
    wakes: &NetWakeQueue,
    target: SocketAddr,
) -> u64 {
    let (sid, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("create_socket: {e:?}"));
    let target_addr = GuestSockAddr::Inet(target);
    assert_eq!(net.start_or_poll_connect(sid, &target_addr), Ok(false));
    loop {
        let notified = wakes.notify_handle().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match net.start_or_poll_connect(sid, &target_addr) {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => panic!("host TCP connect to {target} failed: {e:?}"),
        }
        notified.await;
        let _ = net.drain_wakes();
    }
    let _ = net.drain_wakes();
    sid
}

#[tokio::test]
async fn idle_host_tcp_poll_after_read_generates_zero_spurious_wakes() {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let (mut net, wakes, tasks) = host_net_subsystem();
    let sid = connect_host_tcp(&mut net, &wakes, addr).await;
    let (mut peer, _) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept: {e}"));
    assert_eq!(net.active_host_socket_tasks(), 1);

    // Phase 1: idle poll before any data arrives — arm ONLY POLLIN, never POLLOUT.
    assert_eq!(net.poll_socket(sid) & POLLIN, 0);
    assert_ne!(net.poll_socket(sid) & POLLOUT, 0);
    net.arm_socket_interest(sid, POLLIN);
    let pushes_before = wakes.push_count();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        wakes.push_count(),
        pushes_before,
        "idle host TCP poll must not trigger spurious wakeups"
    );

    // Phase 2: peer sends data -> notifier fires ONCE for this socket, guest drains it cleanly.
    peer.write_all(b"first")
        .await
        .unwrap_or_else(|e| panic!("write: {e}"));
    let got_wake = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let drained = net.drain_wakes();
            if drained.iter().any(|(_, ev)| (*ev & POLLIN) != 0) {
                break;
            }
            notified.await;
        }
    })
    .await;
    assert!(got_wake.is_ok(), "expected POLLIN wake after peer write");
    assert_eq!(
        net.try_recv_socket(sid, 64, 0)
            .ok()
            .flatten()
            .map(|(b, _, _, _)| b),
        Some(b"first".to_vec())
    );

    // Phase 3: CRITICAL regression for the stale-Tokio-readiness busy loop!
    // `try_recv_socket` returned Ok(5) (not WouldBlock), leaving Tokio's cached READABLE bit set.
    // `poll_socket` MUST clear Tokio's READABLE bit via `try_io` so re-arming POLLIN stays 100% idle.
    assert_eq!(net.poll_socket(sid) & POLLIN, 0);
    net.arm_socket_interest(sid, POLLIN);
    let pushes_after_drain = wakes.push_count();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        wakes.push_count(),
        pushes_after_drain,
        "idle host TCP poll after draining recv must produce zero spurious wakeups"
    );

    // Phase 4: second message wakes cleanly.
    peer.write_all(b"second")
        .await
        .unwrap_or_else(|e| panic!("write 2: {e}"));
    let got_wake2 = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let drained = net.drain_wakes();
            if drained.iter().any(|(_, ev)| (*ev & POLLIN) != 0) {
                break;
            }
            notified.await;
        }
    })
    .await;
    assert!(got_wake2.is_ok(), "expected second POLLIN wake");
    assert_eq!(
        net.try_recv_socket(sid, 64, 0)
            .ok()
            .flatten()
            .map(|(b, _, _, _)| b),
        Some(b"second".to_vec())
    );

    // Closing the socket stops its notifier task immediately.
    let _ = net.close_socket(sid);
    tasks.wait_all_stopped().await;
    assert_eq!(net.active_host_socket_tasks(), 0);
}

#[tokio::test]
async fn ready_host_socket_wakes_only_its_own_wait_queue() {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let (mut net, wakes, tasks) = host_net_subsystem();
    let s1 = connect_host_tcp(&mut net, &wakes, addr).await;
    let (mut peer1, _) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept1: {e}"));
    let s2 = connect_host_tcp(&mut net, &wakes, addr).await;
    let (_peer2, _) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept2: {e}"));

    let wq1 = net.socket_wq(s1).unwrap_or_else(|| panic!("wq1"));
    let wq2 = net.socket_wq(s2).unwrap_or_else(|| panic!("wq2"));
    wq1.register_thread(101, POLLIN);
    wq2.register_thread(202, POLLIN);

    assert_eq!(net.poll_socket(s1) & POLLIN, 0);
    assert_eq!(net.poll_socket(s2) & POLLIN, 0);
    net.arm_socket_interest(s1, POLLIN);
    net.arm_socket_interest(s2, POLLIN);

    peer1
        .write_all(b"only-s1")
        .await
        .unwrap_or_else(|e| panic!("write peer1: {e}"));

    let mut woken_tids = Vec::new();
    let wait_res = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            for (wq, ev) in net.drain_wakes() {
                woken_tids.extend(wq.notify_and_take_threads(ev));
            }
            if !woken_tids.is_empty() {
                break;
            }
            notified.await;
        }
    })
    .await;
    assert!(wait_res.is_ok(), "timed out waiting for s1 wake");
    assert_eq!(woken_tids, vec![101], "only s1's waiter should wake");
    assert!(wq2.has_thread_waiter(202), "s2's waiter must remain untouched");

    drop(net);
    tasks.wait_all_stopped().await;
    assert_eq!(tasks.active_tasks(), 0);
}

#[tokio::test]
async fn idle_host_udp_poll_after_recv_has_zero_spurious_wakes_and_stops_on_close() {
    let peer = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap_or_else(|e| panic!("udp bind: {e}"));
    let peer_addr = peer.local_addr().unwrap_or_else(|e| panic!("udp addr: {e}"));

    let (mut net, wakes, tasks) = host_net_subsystem();
    let (uid, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("create udp: {e:?}"));
    let bind_zero = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)));
    assert_eq!(net.bind_socket(uid, bind_zero), Ok(None));
    let GuestSockAddr::Inet(guest_udp_addr) = net
        .getsockname(uid)
        .unwrap_or_else(|e| panic!("getsockname: {e:?}"))
        .1
    else {
        panic!("expected inet udp addr");
    };
    assert_eq!(net.active_host_socket_tasks(), 1);

    // Send & receive packet #1, then arm idle poll — must produce zero spurious wakes.
    peer.send_to(b"pkt1", guest_udp_addr)
        .await
        .unwrap_or_else(|e| panic!("send pkt1: {e}"));
    net.arm_socket_interest(uid, POLLIN);
    let wait1 = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Ok(Some((b, _, _, _))) = net.try_recv_socket(uid, 64, 0) {
                break b;
            }
            notified.await;
            let _ = net.drain_wakes();
        }
    })
    .await;
    assert_eq!(wait1.ok(), Some(b"pkt1".to_vec()));
    let _ = net.drain_wakes();

    assert_eq!(net.poll_socket(uid) & POLLIN, 0);
    net.arm_socket_interest(uid, POLLIN);
    let before = wakes.push_count();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        wakes.push_count(),
        before,
        "idle host UDP poll after recv must produce zero spurious wakes"
    );

    // Packet #2 wakes cleanly.
    peer.send_to(b"pkt2", guest_udp_addr)
        .await
        .unwrap_or_else(|e| panic!("send pkt2: {e}"));
    let wait2 = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if net.drain_wakes().iter().any(|(_, ev)| (*ev & POLLIN) != 0) {
                break;
            }
            notified.await;
        }
    })
    .await;
    assert!(wait2.is_ok());
    assert_eq!(
        net.try_recv_socket(uid, 64, 0)
            .ok()
            .flatten()
            .map(|(b, src, _, _)| (b, src)),
        Some((b"pkt2".to_vec(), Some(GuestSockAddr::Inet(peer_addr))))
    );

    let _ = net.close_socket(uid);
    tasks.wait_all_stopped().await;
    assert_eq!(net.active_host_socket_tasks(), 0);
}

/// The host's network, but for connections, which never complete.
#[derive(Default)]
struct HangingConnectNet(TokioHostNet);

impl HostNet for HangingConnectNet {
    fn connect_tcp(&self, _to: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Ok(Box::pin(std::future::pending()))
    }

    fn listen_tcp(&self, at: SocketAddr, backlog: u32) -> Result<Arc<dyn HostTcpListener>, Errno> {
        self.0.listen_tcp(at, backlog)
    }

    fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno> {
        self.0.bind_udp(at)
    }

    fn open_echo(&self, ipv6: bool) -> Result<Arc<dyn HostEchoSocket>, Errno> {
        self.0.open_echo(ipv6)
    }

    fn is_host_address(&self, ip: std::net::IpAddr) -> bool {
        self.0.is_host_address(ip)
    }
}

#[tokio::test]
async fn close_and_drop_stop_connecting_listening_connected_and_udp_tasks() {
    let budget = MemoryBudget::new(16 << 20);
    let wakes = NetWakeQueue::new();
    let mut net =
        NetSubsystem::with_host_net(host_network(), budget, wakes, Arc::new(HangingConnectNet::default()));
    let tasks = net.task_registry().clone();

    // 1. Connecting TCP socket aborted on close.
    let (conn_id, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("{e:?}"));
    let dummy_sa = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9)));
    assert_eq!(net.start_or_poll_connect(conn_id, &dummy_sa), Ok(false));
    assert_eq!(tasks.active_tasks(), 1);
    let _ = net.close_socket(conn_id);
    tasks.wait_all_stopped().await;
    assert_eq!(tasks.active_tasks(), 0);

    // 2. Host TCP listener + connected accepted stream + hanging connect + host UDP all open,
    //    then dropped wholesale (simulating OS drop without guest close).
    let probe = std::net::TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        0,
    )))
    .unwrap_or_else(|e| panic!("probe bind: {e}"));
    let free_port = probe
        .local_addr()
        .unwrap_or_else(|e| panic!("probe addr: {e}"))
        .port();
    drop(probe);

    let (ls_id, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("{e:?}"));
    let ls_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_port));
    assert_eq!(net.bind_socket(ls_id, GuestSockAddr::Inet(ls_addr)), Ok(None));
    assert_eq!(net.listen_socket(ls_id, 16), Ok(()));

    let _host_client = tokio::net::TcpStream::connect(ls_addr)
        .await
        .unwrap_or_else(|e| panic!("connect to guest listener: {e}"));
    let accepted_id = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(Some((id, _, _, _))) = net.try_accept(ls_id, SOCK_NONBLOCK) {
                break id;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out accepting host stream"));
    assert!(accepted_id > 0);

    let (conn2, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(net.start_or_poll_connect(conn2, &dummy_sa), Ok(false));

    let (udp_id, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_DGRAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        net.bind_socket(
            udp_id,
            GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        ),
        Ok(None)
    );
    // 4 owned tasks: listener accept + accepted TCP notifier + hanging connect + UDP notifier.
    assert_eq!(tasks.active_tasks(), 4);

    // Drop NetSubsystem without closing any socket — all 4 tasks must stop and release the port!
    drop(net);
    tasks.wait_all_stopped().await;
    assert_eq!(tasks.active_tasks(), 0);
    assert!(tasks.is_closed());

    // Host TCP listener port must be immediately re-bindable after NetSubsystem drop.
    let rebind = std::net::TcpListener::bind(ls_addr);
    assert!(rebind.is_ok(), "host TCP port leaked after NetSubsystem drop");
}

#[tokio::test]
async fn host_tcp_write_backpressure_arms_and_wakes_pollout_once() {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let (mut net, wakes, tasks) = host_net_subsystem();
    let sid = connect_host_tcp(&mut net, &wakes, addr).await;
    let (mut peer, _) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept: {e}"));

    // Fill OS TCP send buffer until try_send_socket hits WouldBlock (`Ok(None)`).
    let chunk = vec![0x5a_u8; 64 * 1024];
    let mut total_written = 0_usize;
    let mut hit_backpressure = false;
    for _ in 0..512 {
        match net.try_send_socket(sid, &chunk, None, Vec::new()) {
            Ok(Some(n)) => total_written = total_written.saturating_add(n),
            Ok(None) => {
                hit_backpressure = true;
                break;
            }
            Err(e) => panic!("unexpected send error: {e:?}"),
        }
    }
    assert!(hit_backpressure, "expected OS TCP send buffer to fill");
    assert_eq!(net.poll_socket(sid) & POLLOUT, 0);
    let _ = net.drain_wakes();

    // Drain on peer side -> notifier should fire POLLOUT wake.
    let drain_task = tokio::spawn(async move {
        let mut buf = vec![0_u8; 64 * 1024];
        let mut remaining = total_written;
        while remaining > 0 {
            // A host TCP stream, spelled so the guest-memory guard (`.read(` on a memory) does
            // not take it for one.
            let n = AsyncReadExt::read(&mut peer, &mut buf).await.unwrap_or_else(|e| panic!("peer read: {e}"));
            if n == 0 {
                break;
            }
            remaining = remaining.saturating_sub(n);
        }
    });

    let got_pollout = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if net.drain_wakes().iter().any(|(_, ev)| (*ev & POLLOUT) != 0) {
                break;
            }
            notified.await;
        }
    })
    .await;
    assert!(got_pollout.is_ok(), "expected POLLOUT wake after peer drained");
    assert_ne!(net.poll_socket(sid) & POLLOUT, 0);

    let _ = net.close_socket(sid);
    tasks.wait_all_stopped().await;
    let _ = drain_task.await;
}
