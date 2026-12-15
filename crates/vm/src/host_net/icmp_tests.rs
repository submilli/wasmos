//! The ICMP errors of the host's datagram sockets (`icmp_err.rs`): what only the real host
//! can show, with a port of loopback nobody has.

#![allow(clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_kernel::net::{HostInterest, HostNet, HostUdpSocket, IcmpError};

use super::TokioHostNet;

/// A port of loopback nobody has: one just freed.
fn closed_port() -> SocketAddr {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap_or_else(|e| panic!("bind: {e}"));
    sock.local_addr().unwrap_or_else(|e| panic!("local_addr: {e}"))
}

fn bind(net: &TokioHostNet) -> std::sync::Arc<dyn HostUdpSocket> {
    net.bind_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap_or_else(|e| panic!("bind: {e:?}"))
}

/// Sends `data` to `to` as the kernel does: when there is no room, after the socket says
/// there is.
async fn send(sock: &dyn HostUdpSocket, data: &[u8], to: SocketAddr) {
    for _ in 0..100 {
        match sock.try_send_to(data, to) {
            Ok(n) => return assert_eq!(n, data.len()),
            Err(Errno::Eagain) => {
                let _ = sock.ready(HostInterest::WRITE).await;
            }
            Err(e) => panic!("send: {e:?}"),
        }
    }
    panic!("the socket never had room");
}

/// Sends `data` to `to` until an error comes back. A host answers only so many datagrams to
/// closed ports a second (macOS a handful), as a router does: `traceroute` sends again too.
async fn probe(sock: &dyn HostUdpSocket, data: &[u8], to: SocketAddr) -> IcmpError {
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            send(sock, data, to).await;
            let wait = tokio::time::timeout(Duration::from_millis(200), async {
                loop {
                    match sock.try_recv_error() {
                        Ok(err) => return err,
                        Err(Errno::Eagain) => {}
                        Err(e) => panic!("try_recv_error: {e:?}"),
                    }
                    let ready = sock.ready(HostInterest::ERROR).await.unwrap_or_else(|e| panic!("ready: {e:?}"));
                    assert!(ready.error, "only errors were asked for: {ready:?}");
                }
            });
            if let Ok(err) = wait.await {
                return err;
            }
        }
    })
    .await;
    got.unwrap_or_else(|_| panic!("no error came back for {data:?}"))
}

#[tokio::test]
async fn a_datagram_to_a_port_nobody_has_comes_back_as_port_unreachable() {
    let net = TokioHostNet::new();
    let to = closed_port();
    let unasked = bind(&net);
    send(unasked.as_ref(), b"unasked", to).await;

    let sock = bind(&net);
    match sock.watch_errors() {
        Ok(()) => {}
        Err(e) => return eprintln!("skipped: this host keeps no ICMP errors for a process ({e:?})"),
    }
    assert_eq!(sock.set_ttl(7), Ok(()));
    let err = probe(sock.as_ref(), b"probe", to).await;
    assert_eq!((err.kind, err.code), (3, 3), "Port Unreachable: {err:?}");
    assert_eq!((err.from, err.to), (IpAddr::V4(Ipv4Addr::LOCALHOST), to));
    // Linux quotes the whole datagram; macOS only its UDP header (`net.inet.icmp.quotelen`).
    assert!(b"probe".starts_with(&err.payload), "{:?}", err.payload);

    // The error is the queue's, not the socket's: the next datagram goes, and nothing is
    // pending.
    let again = probe(sock.as_ref(), b"again", to).await;
    assert!(b"again".starts_with(&again.payload), "{:?}", again.payload);
    assert_eq!(sock.take_error(), None);
    assert_eq!(sock.try_recv_from(&mut [0_u8; 16], false), Err(Errno::Eagain));

    // A socket that did not ask keeps nothing.
    assert_eq!(unasked.try_recv_error().map(|_| ()), Err(Errno::Eagain));
}
