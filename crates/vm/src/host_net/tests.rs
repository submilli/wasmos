//! What only the real host network can show: which addresses the host calls its own, and
//! that a listener is bound with the backlog and the options asked for.

#![allow(clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use wasmos_abi::Errno;
use wasmos_abi::linux::{AF_INET, EPOLLRDHUP, POLLIN, SOCK_NONBLOCK, SOCK_STREAM};
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::event::{EpollInstance, WaitQueue};
use wasmos_kernel::net::{
    GuestSockAddr, HostInterest, HostNet, NetNamespace, NetPolicy, NetSubsystem, NetWakeQueue,
    NetworkConfig,
};

use super::TokioHostNet;

/// An address assigned to an interface of this machine that is not loopback, if it has one:
/// the source address the host would use towards another network. Nothing is sent.
pub(crate) fn interface_address() -> Option<IpAddr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

#[test]
fn the_hosts_own_addresses_are_told_from_everyone_elses() {
    let net = TokioHostNet::new();
    assert!(net.is_host_address(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(net.is_host_address(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped())));
    // Documentation addresses (RFC 5737, RFC 3849) are assigned to no machine.
    assert!(!net.is_host_address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))));
    assert!(!net.is_host_address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
    assert!(!net.is_host_address(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))));

    // The address that matters: the one this machine has on its network, which is neither
    // loopback nor anything the kernel could know.
    let Some(own) = interface_address() else {
        eprintln!("skipped: this machine has no address but loopback");
        return;
    };
    assert!(net.is_host_address(own), "{own} is this machine's address");
    let mapped = match own {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        v6 @ IpAddr::V6(_) => v6,
    };
    assert!(net.is_host_address(mapped), "{mapped} is the same address");
    // An answer is remembered for a second: the second question costs no socket, and gets
    // the same answer.
    assert!(net.is_host_address(own));
}

#[tokio::test]
async fn a_listener_accepts_reads_writes_and_frees_its_address() {
    let net = TokioHostNet::new();
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let listener = net.listen_tcp(any, 4).unwrap_or_else(|e| panic!("listen: {e:?}"));
    let at = listener.local_addr().unwrap_or_else(|| panic!("a listener has an address"));
    assert_ne!(at.port(), 0);
    // The address is taken while the listener lives, and free once it is dropped.
    assert_eq!(net.listen_tcp(at, 4).err(), Some(Errno::Eaddrinuse));

    let mut client = tokio::net::TcpStream::connect(at).await.unwrap_or_else(|e| panic!("connect: {e}"));
    let (stream, peer) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap_or_else(|_| panic!("accept timed out"))
        .unwrap_or_else(|e| panic!("accept: {e:?}"));
    assert_eq!(Some(peer), client.local_addr().ok());
    assert_eq!(stream.peer_addr(), Some(peer));
    assert_eq!(stream.local_addr(), Some(at));
    let mut byte = [0_u8; 1];
    assert_eq!(stream.try_read(&mut byte, false), Err(Errno::Eagain));
    assert_eq!(stream.try_write(b"hi"), Ok(2));
    let mut got = [0_u8; 2];
    client.read_exact(&mut got).await.unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(&got, b"hi");
    drop(client);
    let ready = tokio::time::timeout(Duration::from_secs(2), stream.ready(HostInterest::READ))
        .await
        .unwrap_or_else(|_| panic!("the end of the stream never showed"))
        .unwrap_or_else(|e| panic!("ready: {e:?}"));
    assert!(ready.readable || ready.read_closed);
    assert_eq!(stream.try_read(&mut byte, false), Ok(0));

    drop(listener);
    assert!(net.listen_tcp(at, 4).is_ok());

    // A connection nobody listens for fails with the host's reason, as a Linux number.
    let refused = net.connect_tcp(at).unwrap_or_else(|e| panic!("connect: {e:?}"));
    drop(net.listen_tcp(at, 4));
    assert_eq!(refused.await.err(), Some(Errno::Econnrefused));
}

#[test]
fn outside_a_runtime_there_is_no_network() {
    let net = TokioHostNet::new();
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    assert_eq!(net.listen_tcp(any, 4).err(), Some(Errno::Enetdown));
    assert_eq!(net.bind_udp(any).err(), Some(Errno::Enetdown));
}

#[tokio::test]
async fn host_tcp_short_read_rearms_read_interest_for_subsequent_peer_eof() {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("addr: {e}"));

    let budget = MemoryBudget::new(8 << 20);
    let wakes = NetWakeQueue::new();
    let cfg = NetworkConfig {
        namespace: NetNamespace::Host,
        policy: NetPolicy::allow_all(),
        ..NetworkConfig::default()
    };
    let mut net = NetSubsystem::with_host_net(cfg, budget, wakes.clone(), Arc::new(TokioHostNet::new()));
    let tasks = net.task_registry().clone();

    let (sid, _, _) = net
        .create_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)
        .unwrap_or_else(|e| panic!("create_socket: {e:?}"));
    let target = GuestSockAddr::Inet(addr);
    assert_eq!(net.start_or_poll_connect(sid, &target), Ok(false));
    loop {
        let notified = wakes.notify_handle().notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if matches!(net.start_or_poll_connect(sid, &target), Ok(true)) {
            break;
        }
        notified.await;
        let _ = net.drain_wakes();
    }
    let (mut peer, _) = listener
        .accept()
        .await
        .unwrap_or_else(|e| panic!("accept: {e}"));

    // Subscribe an epoll watcher (as Tokio/mio does with EPOLLET), arm read interest, receive a
    // short chunk (< buffer size), and drain it without calling `poll_socket` or issuing a
    // follow-up `WouldBlock` read.
    let ep = EpollInstance::with_wq(1, WaitQueue::new());
    let sock_wq = net.socket_wq(sid).unwrap_or_else(|| panic!("socket_wq missing"));
    sock_wq.subscribe_epoll(1, (3, 1), POLLIN | EPOLLRDHUP, Arc::clone(&ep.ready_state), ep.wq.clone());
    net.arm_socket_interest(sid, POLLIN | EPOLLRDHUP);
    let _ = net.drain_wakes();
    peer.write_all(b"HTTP/1.1 200 OK\r\n\r\nbody")
        .await
        .unwrap_or_else(|e| panic!("write: {e}"));
    let got_data = tokio::time::timeout(Duration::from_secs(2), async {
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
    assert!(got_data.is_ok(), "timed out waiting for initial POLLIN");
    assert_eq!(
        net.try_recv_socket(sid, 1024, 0)
            .ok()
            .flatten()
            .map(|(b, _, _, _)| b),
        Some(b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec())
    );
    let _ = net.drain_wakes();

    // Now the peer closes the connection. Even though the guest never called `try_recv_socket`
    // again or re-armed `POLLIN`, the short read must have re-armed the host notifier so FIN wakes it.
    drop(peer);
    let got_eof = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let notified = wakes.notify_handle().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if net
                .drain_wakes()
                .iter()
                .any(|(_, ev)| (*ev & (POLLIN | EPOLLRDHUP)) != 0)
            {
                break;
            }
            notified.await;
        }
    })
    .await;
    assert!(
        got_eof.is_ok(),
        "timed out waiting for peer FIN wake after EPOLLET short read"
    );
    assert_eq!(
        net.try_recv_socket(sid, 1024, 0)
            .ok()
            .flatten()
            .map(|(b, _, _, _)| b),
        Some(Vec::new())
    );

    let _ = net.close_socket(sid);
    tasks.wait_all_stopped().await;
}

/// An echo of loopback through the host's own echo socket, for IPv6 (`v6`) or IPv4. A host
/// that does not let this process send echo (Linux's `net.ipv4.ping_group_range`) says so,
/// and there is nothing to show.
async fn echo_loopback(v6: bool) {
    let net = TokioHostNet::new();
    let sock = match net.open_echo(v6) {
        Ok(sock) => sock,
        Err(errno @ (Errno::Eacces | Errno::Eperm | Errno::Eafnosupport)) => {
            eprintln!("skipped: this host gives this process no echo socket ({errno:?})");
            return;
        }
        Err(errno) => panic!("open_echo: {errno:?}"),
    };
    let to = if v6 { IpAddr::V6(Ipv6Addr::LOCALHOST) } else { IpAddr::V4(Ipv4Addr::LOCALHOST) };
    for seq in [7_u16, 8] {
        assert_eq!(sock.try_send_echo(to, seq, b"wasmos ping"), Ok(11));
        let reply = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut buf = [0_u8; 64];
                match sock.try_recv_echo(&mut buf, false) {
                    Ok(reply) => return (reply, buf),
                    Err(Errno::Eagain) => {
                        let ready = sock.ready(HostInterest::READ).await;
                        assert!(ready.is_ok(), "ready: {ready:?}");
                    }
                    Err(errno) => panic!("try_recv_echo: {errno:?}"),
                }
            }
        })
        .await;
        let Ok((reply, buf)) = reply else { panic!("no echo reply from {to}") };
        assert_eq!((reply.from, reply.seq, buf.get(..reply.len)), (to, seq, Some(&b"wasmos ping"[..])));
    }
    assert_eq!(sock.try_send_echo(IpAddr::V4(Ipv4Addr::LOCALHOST), 1, b"").err().filter(|_| v6), v6.then_some(Errno::Eafnosupport));
}

#[tokio::test]
async fn the_hosts_echo_socket_pings_loopback() {
    echo_loopback(false).await;
    echo_loopback(true).await;
}
