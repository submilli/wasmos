//! What only the real host network can show: which addresses the host calls its own, and
//! that a listener is bound with the backlog and the options asked for.

#![allow(clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use wasmos_abi::Errno;
use wasmos_kernel::net::{HostInterest, HostNet};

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
