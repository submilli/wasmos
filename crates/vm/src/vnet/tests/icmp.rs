//! What the network says of a member's datagrams (`icmp.rs`): a member is one hop, the
//! gateway the first hop out, and the routers beyond answer as they would a host.

use std::net::IpAddr;

use wasmos_kernel::net::{HostEchoSocket, HostUdpSocket, IcmpError};

use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

/// What a socket was told, as (who, ICMP type, where its datagram went).
fn said(err: Result<IcmpError, Errno>) -> Option<(IpAddr, u8, SocketAddr)> {
    err.ok().map(|e| (e.from, e.kind, e.to))
}

fn udp(member: &Member) -> Arc<dyn HostUdpSocket> {
    let sock = ok("bind", member.port.bind_udp(member.at(0)));
    assert_eq!(sock.watch_errors(), Ok(()));
    sock
}

#[tokio::test]
async fn a_port_nobody_has_on_the_network_is_unreachable_from_its_address() {
    let (net, mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let sock = udp(&app);
    let gateway = IpAddr::V4(net.gateway());
    let before = app.budget.used();
    assert_eq!(sock.try_send_to(b"x", db.at(9)), Ok(1));
    assert_eq!(app.budget.used().saturating_sub(before), 1 + 128, "what it quotes and its bookkeeping");
    assert_eq!(sock.try_send_to(b"x", SocketAddr::new(gateway, 9)), Ok(1));
    assert_eq!(sock.try_send_to(b"x", sa("10.42.0.200:9")), Ok(1), "nobody has the address");
    let ready = within("ready", sock.ready(HostInterest::ERROR)).await;
    assert!(ready.is_ok_and(|r| r.error));
    assert_eq!(said(sock.try_recv_error()), Some((IpAddr::V4(db.addr), 3, db.at(9))));
    assert_eq!(said(sock.try_recv_error()), Some((gateway, 3, SocketAddr::new(gateway, 9))));
    assert_eq!(said(sock.try_recv_error()), None);
    assert_eq!(app.budget.used(), before, "taken, they are charged no more");

    // A socket that did not ask is told nothing, and charged nothing.
    let quiet = ok("bind", app.port.bind_udp(app.at(0)));
    let before = app.budget.used();
    assert_eq!(quiet.try_send_to(b"x", db.at(9)), Ok(1));
    assert_eq!((said(quiet.try_recv_error()), app.budget.used()), (None, before));
    assert_eq!(mem.reached(), Vec::new(), "nothing left the network");
}

#[tokio::test]
async fn beyond_the_subnet_the_gateway_is_the_first_hop() {
    let (net, mem) = network();
    mem.route_through(ip("1.1.1.1"), &[ip("192.168.1.1"), ip("10.42.0.77"), ip("100.64.0.1")]);
    let app = join_open(&net, "app");
    let sock = udp(&app);
    let gateway = IpAddr::V4(net.gateway());
    let to = sa("1.1.1.1:33434");
    let mut seen = Vec::new();
    for ttl in 1..=5_u8 {
        assert_eq!(sock.set_ttl(ttl), Ok(()));
        assert_eq!(sock.try_send_to(b"probe", to), Ok(5));
        seen.push(said(sock.try_recv_error()).map(|(from, kind, _)| (from, kind)));
    }
    let expected = [
        Some((gateway, 11)),
        Some((ip("192.168.1.1"), 11)),
        None, // A router outside that claims an address of the subnet is nobody.
        Some((ip("100.64.0.1"), 11)),
        Some((ip("1.1.1.1"), 3)),
    ];
    assert_eq!(seen, expected);
    let sent = mem.sent().len();
    assert_eq!(sent, 4, "the probe that died at the gateway never left it");

    // The first probe of a socket that dies at the gateway asks the host for nothing.
    let fresh = udp(&app);
    let asked = mem.ops().len();
    assert_eq!(fresh.set_ttl(1), Ok(()));
    assert_eq!(fresh.try_send_to(b"probe", to), Ok(5));
    assert_eq!(said(fresh.try_recv_error()), Some((gateway, 11, to)));
    assert_eq!(mem.ops().len(), asked);
}

#[tokio::test]
async fn an_echo_dies_at_the_gateway_and_keeps_its_sequence() {
    let (net, mem) = network();
    mem.route_through(ip("9.9.9.9"), &[ip("192.168.1.1")]);
    let app = join_open(&net, "app");
    let sock: Arc<dyn HostEchoSocket> = ok("open_echo", app.port.open_echo(false));
    assert_eq!(sock.set_ttl(1), Ok(()));
    assert_eq!(sock.try_send_echo(ip("9.9.9.9"), 7, b"hi"), Ok(2));
    let ready = within("ready", sock.ready(HostInterest::ERROR)).await;
    assert!(ready.is_ok_and(|r| r.error));
    let err = ok("error", sock.try_recv_error());
    assert_eq!((err.from, err.kind, err.to, err.seq), (IpAddr::V4(net.gateway()), 11, sa("9.9.9.9:0"), 7));
    assert_eq!(mem.reached(), Vec::new(), "it never left");

    assert_eq!(sock.set_ttl(2), Ok(()));
    assert_eq!(sock.try_send_echo(ip("9.9.9.9"), 8, b"hi"), Ok(2));
    let err = ok("error", sock.try_recv_error());
    assert_eq!((err.from, err.kind, err.seq), (ip("192.168.1.1"), 11, 8));
}
