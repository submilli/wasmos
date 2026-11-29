use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use tokio::sync::mpsc;
use wasmos_abi::Errno;

use crate::budget::MemoryBudget;

use super::*;

#[test]
fn in_store_unix_socketpair_passes_scm_rights_and_loopback_tcp_works() {
    let budget = Arc::new(MemoryBudget::new(64 * 1024 * 1024));
    let (wake_tx, _wake_rx) = mpsc::unbounded_channel();
    let mut net = NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), wake_tx);

    // 1. AF_UNIX socketpair + SCM_RIGHTS fd passing
    let pair_res = net.create_socketpair(i32::from(AF_UNIX), SOCK_STREAM, 0);
    assert!(pair_res.is_ok());
    let (a, b, _, _) = pair_res.unwrap_or((0, 0, false, false));

    // Wire WaitQueue -> EpollReadyState to verify O(1) notification!
    let ep_id = net.create_epoll();
    let ready_state = net
        .epolls
        .get(&ep_id)
        .map(|e| Arc::clone(&e.ready_state))
        .unwrap_or_default();
    if let Some(sb) = net.sockets.get(&b) {
        sb.wq
            .subscribe(ep_id, (4, 99), POLLIN, Arc::clone(&ready_state));
    }
    assert!(ready_state.lock().is_ok_and(|rs| rs.queue.is_empty()));

    let sent = net.try_send_socket(a, b"ping", None, vec![777]);
    assert_eq!(sent, Ok(Some(4)));
    assert!(
        ready_state
            .lock()
            .is_ok_and(|rs| rs.queue.front().copied() == Some((4, 99))),
        "WaitQueue should enqueue (fd, ofd_id) into EpollReadyState in O(1)"
    );

    let recvd = net.try_recv_socket(b, 64, 0);
    assert_eq!(
        recvd,
        Ok(Some((
            b"ping".to_vec(),
            Some(GuestSockAddr::UnixUnnamed),
            vec![777],
            false
        )))
    );

    let _ = net.close_socket(a);
    let _ = net.close_socket(b);

    // 2. In-Store 127.0.0.1 TCP bind + listen + connect + accept + send/recv (zero host sockets!)
    let mut net_isolated = NetSubsystem::new(
        NetworkConfig {
            mode: NetworkMode::None,
            ..NetworkConfig::default()
        },
        Arc::clone(&budget),
        mpsc::unbounded_channel().0,
    );
    let (srv, _, _) = net_isolated
        .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
        .unwrap_or((0, false, false));
    let lo_addr = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        8080,
    )));
    assert_eq!(net_isolated.bind_socket(srv, lo_addr.clone()), Ok(None));
    assert_eq!(net_isolated.listen_socket(srv), Ok(()));

    let (cli, _, _) = net_isolated
        .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
        .unwrap_or((0, false, false));
    assert_eq!(net_isolated.start_or_poll_connect(cli, &lo_addr), Ok(true));

    let accepted = net_isolated.try_accept(srv, 0);
    assert!(matches!(accepted, Ok(Some(_))));
    let peer_sock = accepted.ok().flatten().map_or(0, |t| t.0);

    let tcp_ep_id = net_isolated.create_epoll();
    let tcp_ready = net_isolated
        .epolls
        .get(&tcp_ep_id)
        .map(|e| Arc::clone(&e.ready_state))
        .unwrap_or_default();
    if let Some(ps) = net_isolated.sockets.get(&peer_sock) {
        ps.wq
            .subscribe(tcp_ep_id, (8, 200), POLLIN, Arc::clone(&tcp_ready));
    }

    assert_eq!(
        net_isolated.try_send_socket(cli, b"GET / HTTP/1.0\r\n\r\n", None, Vec::new()),
        Ok(Some(18))
    );
    assert!(
        tcp_ready
            .lock()
            .is_ok_and(|rs| rs.queue.front().copied() == Some((8, 200))),
        "Client send should notify accepted server socket's WaitQueue"
    );
    let got = net_isolated.try_recv_socket(peer_sock, 128, 0);
    assert_eq!(
        got.ok().flatten().map(|t| t.0),
        Some(b"GET / HTTP/1.0\r\n\r\n".to_vec())
    );

    // External IP under NetworkMode::None returns EACCES immediately
    let (ext, _, _) = net_isolated
        .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
        .unwrap_or((0, false, false));
    let ext_addr = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(93, 184, 216, 34),
        80,
    )));
    assert_eq!(
        net_isolated.start_or_poll_connect(ext, &ext_addr),
        Err(Errno::Eacces)
    );

    let _ = net_isolated.close_socket(ext);
    let _ = net_isolated.close_socket(cli);
    let _ = net_isolated.close_socket(peer_sock);
    let _ = net_isolated.close_socket(srv);
    assert_eq!(budget.used(), 0);
}

#[test]
fn port_mapping_parse_valid_and_invalid_specs() {
    assert_eq!(
        PortMapping::parse("8080:80"),
        Ok(PortMapping {
            host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            host_port: 8080,
            guest_port: 80,
            udp: false,
        })
    );
    assert_eq!(
        PortMapping::parse("8080:80/tcp"),
        Ok(PortMapping {
            host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            host_port: 8080,
            guest_port: 80,
            udp: false,
        })
    );
    assert_eq!(
        PortMapping::parse("127.0.0.1:8080:80/udp"),
        Ok(PortMapping {
            host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host_port: 8080,
            guest_port: 80,
            udp: true,
        })
    );
    assert_eq!(
        PortMapping::parse("192.168.1.5:9000:3000/tcp"),
        Ok(PortMapping {
            host_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            host_port: 9000,
            guest_port: 3000,
            udp: false,
        })
    );

    for invalid in [
        "",
        "8080",
        ":80",
        "8080:",
        "70000:80",
        "8080:70000",
        "8080:http",
        "not_an_ip:8080:80",
        "8080:80/sctp",
        "127.0.0.1:8080:80:90",
    ] {
        assert!(
            PortMapping::parse(invalid).is_err(),
            "expected invalid port spec '{invalid}' to fail"
        );
    }
}

#[test]
fn guest_sock_addr_encode_decode_roundtrips() {
    // AF_INET roundtrip + IPv4-mapped AF_INET6 encoding
    let v4 = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(127, 0, 0, 1),
        8080,
    )));
    let raw_v4 = v4.encode_for_family(AF_INET);
    assert_eq!(raw_v4.len(), 16);
    assert_eq!(GuestSockAddr::decode(&raw_v4, "/"), Ok(v4.clone()));
    if let Some(short_v4) = raw_v4.get(..15) {
        assert_eq!(GuestSockAddr::decode(short_v4, "/"), Err(Errno::Einval));
    }

    let mapped_v6 = v4.encode_for_family(AF_INET6);
    assert_eq!(mapped_v6.len(), 28);
    assert_eq!(
        GuestSockAddr::decode(&mapped_v6, "/"),
        Ok(GuestSockAddr::Inet(SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            8080,
            0,
            0,
        ))))
    );

    // AF_INET6 roundtrip preserving flowinfo and scope_id
    let v6 = GuestSockAddr::Inet(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::LOCALHOST,
        9090,
        0x0102_0304,
        11,
    )));
    let raw_v6 = v6.encode_for_family(AF_INET6);
    assert_eq!(raw_v6.len(), 28);
    assert_eq!(GuestSockAddr::decode(&raw_v6, "/"), Ok(v6));
    if let Some(short_v6) = raw_v6.get(..27) {
        assert_eq!(GuestSockAddr::decode(short_v6, "/"), Err(Errno::Einval));
    }

    // AF_UNIX absolute path, relative path normalization, abstract namespace, and unnamed
    let unix_path = GuestSockAddr::UnixPath("/tmp/wasmos.sock".to_string());
    let raw_unix_path = unix_path.encode_for_family(AF_UNIX);
    assert_eq!(GuestSockAddr::decode(&raw_unix_path, "/"), Ok(unix_path));

    let mut rel_unix = Vec::new();
    rel_unix.extend_from_slice(&AF_UNIX.to_le_bytes());
    rel_unix.extend_from_slice(b"nested/../daemon.sock\0extra");
    assert_eq!(
        GuestSockAddr::decode(&rel_unix, "/var/run"),
        Ok(GuestSockAddr::UnixPath("/var/run/daemon.sock".to_string()))
    );

    let unix_abs = GuestSockAddr::UnixAbstract(b"dbus\x00session".to_vec());
    let raw_unix_abs = unix_abs.encode_for_family(AF_UNIX);
    assert_eq!(GuestSockAddr::decode(&raw_unix_abs, "/"), Ok(unix_abs));

    let unnamed = GuestSockAddr::UnixUnnamed;
    let raw_unnamed = unnamed.encode_for_family(AF_UNIX);
    assert_eq!(raw_unnamed.len(), 2);
    assert_eq!(GuestSockAddr::decode(&raw_unnamed, "/"), Ok(unnamed));

    // Short header and unsupported address family
    assert_eq!(GuestSockAddr::decode(&[1], "/"), Err(Errno::Einval));
    assert_eq!(
        GuestSockAddr::decode(&999_u16.to_le_bytes(), "/"),
        Err(Errno::Eafnosupport)
    );
}

fn drain_epoll_once(ep: &mut EpollInstance, live_events: u32) -> Vec<((i32, u64), u32, u64)> {
    let batch: Vec<(i32, u64)> = {
        let Ok(mut rs) = ep.ready_state.lock() else {
            return Vec::new();
        };
        let n = rs.queue.len();
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(k) = rs.queue.pop_front() {
                rs.queued_set.insert(k, false);
                out.push(k);
            }
        }
        out
    };
    let mut delivered = Vec::new();
    for key in batch {
        if let Some(reg) = ep.regs.get_mut(&key) {
            if reg.disabled {
                continue;
            }
            let rev = live_events & (reg.events | POLLERR | POLLHUP);
            if rev != 0 {
                delivered.push((key, rev, reg.data));
                if reg.oneshot {
                    reg.disabled = true;
                } else if !reg.edge_triggered {
                    ep.enqueue_key(key);
                }
            }
        }
    }
    delivered
}

#[test]
fn wait_queue_and_epoll_multi_subscriber_unsubscribe_and_oneshot() {
    let budget = MemoryBudget::new(8 << 20);
    let (wake_tx, _wake_rx) = mpsc::unbounded_channel();
    let mut net = NetSubsystem::new(NetworkConfig::default(), budget, wake_tx);
    assert_eq!(net.config.mode, NetworkMode::Isolated);

    let efd_id = net.create_eventfd(0, false);
    let wq = net
        .eventfds
        .get(&efd_id)
        .map(|e| e.wq.clone())
        .unwrap_or_default();

    let ep1_id = net.create_epoll();
    let ep2_id = net.create_epoll();
    let rs1 = net
        .epolls
        .get(&ep1_id)
        .map(|e| Arc::clone(&e.ready_state))
        .unwrap_or_default();
    let rs2 = net
        .epolls
        .get(&ep2_id)
        .map(|e| Arc::clone(&e.ready_state))
        .unwrap_or_default();

    // Multiple subscribers across two epoll instances + mask filtering on same WaitQueue
    wq.subscribe(ep1_id, (3, 50), POLLIN, Arc::clone(&rs1));
    wq.subscribe(ep1_id, (4, 50), POLLOUT, Arc::clone(&rs1));
    wq.subscribe(ep2_id, (5, 50), POLLIN, Arc::clone(&rs2));

    // Duplicate notifications coalesce in O(1) via `queued_set`.
    wq.notify(POLLIN);
    wq.notify(POLLIN);
    assert!(net
        .epolls
        .get(&ep1_id)
        .is_some_and(EpollInstance::has_potentially_ready));
    assert!(net
        .epolls
        .get(&ep2_id)
        .is_some_and(EpollInstance::has_potentially_ready));
    assert_eq!(
        rs1.lock().ok().map(|r| r.queue.iter().copied().collect::<Vec<_>>()),
        Some(vec![(3, 50)])
    );
    assert_eq!(
        rs2.lock().ok().map(|r| r.queue.iter().copied().collect::<Vec<_>>()),
        Some(vec![(5, 50)])
    );

    // POLLHUP implicitly wakes subscribers even if they only registered POLLOUT.
    wq.notify(POLLHUP);
    assert_eq!(
        rs1.lock().ok().map(|r| r.queue.iter().copied().collect::<Vec<_>>()),
        Some(vec![(3, 50), (4, 50)])
    );

    // Drain queues and unsubscribe ep1 keys (simulating close / EPOLL_CTL_DEL).
    if let Ok(mut r) = rs1.lock() {
        r.queue.clear();
        r.queued_set.clear();
    }
    if let Ok(mut r) = rs2.lock() {
        r.queue.clear();
        r.queued_set.clear();
    }
    wq.unsubscribe(ep1_id, (3, 50));
    wq.unsubscribe(ep1_id, (4, 50));

    wq.notify(POLLIN);
    assert!(!net
        .epolls
        .get(&ep1_id)
        .is_some_and(EpollInstance::has_potentially_ready));
    assert!(net
        .epolls
        .get(&ep2_id)
        .is_some_and(EpollInstance::has_potentially_ready));
    wq.unsubscribe(ep2_id, (5, 50));

    // EPOLLONESHOT disarm after first delivery, then rearm via EPOLL_CTL_MOD semantics.
    let mut ep_oneshot = EpollInstance::new(99);
    let key = (6, 77);
    wq.subscribe(ep_oneshot.id, key, POLLIN, Arc::clone(&ep_oneshot.ready_state));
    ep_oneshot.regs.insert(
        key,
        EpollReg {
            events: POLLIN,
            data: 0xcafe_babe,
            edge_triggered: false,
            oneshot: true,
            disabled: false,
            wait_queue: wq.clone(),
        },
    );
    ep_oneshot.enqueue_key(key);
    assert!(ep_oneshot.has_potentially_ready());

    // First poll delivers the ready event and disarms the registration.
    let batch1 = drain_epoll_once(&mut ep_oneshot, POLLIN);
    assert_eq!(batch1, vec![(key, POLLIN, 0xcafe_babe)]);
    assert_eq!(ep_oneshot.regs.get(&key).map(|r| r.disabled), Some(true));

    // Subsequent WaitQueue notifications while disarmed do not emit events.
    wq.notify(POLLIN);
    let batch_disarmed = drain_epoll_once(&mut ep_oneshot, POLLIN);
    assert!(batch_disarmed.is_empty());
    assert!(!ep_oneshot.has_potentially_ready());

    // Rearming (`disabled = false` + `enqueue_key`) delivers the next event once more.
    if let Some(reg) = ep_oneshot.regs.get_mut(&key) {
        reg.disabled = false;
    }
    wq.subscribe(ep_oneshot.id, key, POLLIN, Arc::clone(&ep_oneshot.ready_state));
    ep_oneshot.enqueue_key(key);
    assert!(ep_oneshot.has_potentially_ready());

    let batch_rearmed = drain_epoll_once(&mut ep_oneshot, POLLIN);
    assert_eq!(batch_rearmed, vec![(key, POLLIN, 0xcafe_babe)]);
    assert_eq!(ep_oneshot.regs.get(&key).map(|r| r.disabled), Some(true));
}

struct DenyHostNet;

impl HostNetProvider for DenyHostNet {
    fn connect_tcp(&self, _target: SocketAddr) -> Result<ConnectTcpFuture, Errno> {
        Err(Errno::Eperm)
    }

    fn bind_tcp_listener(&self, _bind_addr: SocketAddr) -> Result<std::net::TcpListener, Errno> {
        Err(Errno::Eperm)
    }

    fn bind_udp(&self, _bind_addr: SocketAddr) -> Result<std::net::UdpSocket, Errno> {
        Err(Errno::Eperm)
    }
}

#[test]
fn custom_host_net_provider_intercepts_tcp_and_udp_creation() {
    let budget = MemoryBudget::new(8 << 20);
    let (wake_tx, _wake_rx) = mpsc::unbounded_channel();
    let cfg = NetworkConfig {
        mode: NetworkMode::Host,
        published_ports: Vec::new(),
        dns_servers: Vec::new(),
    };
    let mut net = NetSubsystem::with_host_net(cfg, budget, wake_tx, Arc::new(DenyHostNet));

    let (tcp_id, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM, 0)
        .unwrap_or((0, false, false));
    let ext = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(1, 1, 1, 1),
        443,
    )));
    assert_eq!(net.start_or_poll_connect(tcp_id, &ext), Err(Errno::Eperm));
    assert_eq!(net.listen_socket(tcp_id), Err(Errno::Eperm));

    let (udp_id, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_DGRAM, 0)
        .unwrap_or((0, false, false));
    assert_eq!(
        net.try_send_socket(udp_id, b"hi", Some(ext), Vec::new()),
        Err(Errno::Eperm)
    );
}
