//! Echo (`ping`) on a virtual network: the switch answers for the gateway and the members, and
//! the gateway sends what goes beyond the subnet.

use std::net::IpAddr;

use wasmos_kernel::net::{EchoReply, HostEchoSocket, MemNetOp};

use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn recv(sock: &dyn HostEchoSocket) -> Option<(EchoReply, Vec<u8>)> {
    let mut buf = vec![0_u8; 256];
    let reply = sock.try_recv_echo(&mut buf, false).ok()?;
    buf.truncate(reply.len);
    Some((reply, buf))
}

#[tokio::test]
async fn the_switch_answers_for_the_gateway_and_the_members() {
    let (net, mem) = network();
    let (db, app) = (join(&net, "db"), join(&net, "app"));
    let sock = ok("open_echo", app.port.open_echo(false));
    for (to, seq) in [(net.gateway(), 1_u16), (db.addr, 2), (app.addr, 3)] {
        assert_eq!(sock.try_send_echo(IpAddr::V4(to), seq, b"hello"), Ok(5));
        let reply = within("ready", sock.ready(HostInterest::READ)).await;
        assert!(reply.is_ok_and(|r| r.readable));
        let (reply, payload) = recv(sock.as_ref()).unwrap_or_else(|| panic!("no reply from {to}"));
        assert_eq!((reply.from, reply.seq, payload.as_slice()), (IpAddr::V4(to), seq, &b"hello"[..]));
    }

    // Nobody has the address: nothing comes back, and nothing leaves the network.
    assert_eq!(sock.try_send_echo(ip("10.42.0.200"), 4, b""), Ok(0));
    assert!(recv(sock.as_ref()).is_none());
    assert_eq!(mem.reached(), Vec::new());

    // A member that left is nobody.
    let db_addr = db.addr;
    drop(db);
    assert_eq!(sock.try_send_echo(IpAddr::V4(db_addr), 5, b""), Ok(0));
    assert!(recv(sock.as_ref()).is_none());
    assert_eq!(refused(app.port.open_echo(true)), Some(Errno::Enetunreach), "the network is IPv4");
}

#[tokio::test]
async fn replies_nobody_reads_are_bounded_and_charged_to_the_member() {
    let (net, _mem) = network();
    let app = join(&net, "app");
    let sock = ok("open_echo", app.port.open_echo(false));
    let before = app.budget.used();
    for seq in 0..100_u16 {
        assert_eq!(sock.try_send_echo(IpAddr::V4(net.gateway()), seq, &[0; 100]), Ok(100));
    }
    assert_eq!(app.budget.used().saturating_sub(before), 64 * 164, "64 replies, each its payload and 64 bytes");
    let mut got = 0_usize;
    while recv(sock.as_ref()).is_some() {
        got = got.saturating_add(1);
    }
    assert_eq!(got, 64);
    assert_eq!(app.budget.used(), before);
}

#[tokio::test]
async fn an_echo_beyond_the_subnet_leaves_through_the_gateway() {
    let (net, mem) = network();
    mem.answer_echo(ip("8.8.8.8"));
    let app = join_open(&net, "app");
    let sock = ok("open_echo", app.port.open_echo(false));
    assert_eq!(mem.reached(), Vec::new(), "the gateway opens nothing before an echo leaves");
    assert_eq!(sock.try_send_echo(ip("8.8.8.8"), 9, b"out"), Ok(3));
    assert_eq!(mem.reached(), vec![MemNetOp::OpenEcho(false), MemNetOp::Echo(ip("8.8.8.8"))]);
    let ready = within("ready", sock.ready(HostInterest::READ)).await;
    assert!(ready.is_ok_and(|r| r.readable));
    let (reply, payload) = recv(sock.as_ref()).unwrap_or_else(|| panic!("no reply from outside"));
    assert_eq!((reply.from, reply.seq, payload.as_slice()), (ip("8.8.8.8"), 9, &b"out"[..]));
    assert_eq!(sock.try_send_echo(ip("2001:db8::1"), 1, b""), Err(Errno::Enetunreach));
}
