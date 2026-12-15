//! Loopback TCP reset (`ECONNRESET`), `SO_ERROR`, `POLLERR | POLLHUP`, and `SO_LINGER` tests.

#![allow(clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, MSG_NOSIGNAL, MSG_PEEK, POLLERR, POLLHUP, POLLIN, SHUT_WR, SOCK_NONBLOCK, SOCK_STREAM,
    SOL_SOCKET, SO_ERROR, SO_LINGER,
};
use wasmos_abi::wire::{Linger, PollFd};

use crate::budget::MemoryBudget;
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::SIGPIPE;
use crate::syscall::io::sys_close;
use crate::syscall::net::{
    sys_accept, sys_bind, sys_connect, sys_getsockopt, sys_listen, sys_recvfrom, sys_sendto,
    sys_setsockopt, sys_shutdown, sys_socket,
};
use crate::syscall::poll::sys_ppoll;
use crate::syscall::{SyscallHarness, SyscallOutcome};

use super::{GuestSockAddr, MemHostNet, NetPolicy, NetSubsystem, NetWakeQueue, NetworkConfig};

fn expect_fd(out: SyscallOutcome, what: &str) -> i32 {
    let SyscallOutcome::Done(v) = out else { panic!("{what}: {out:?}") };
    i32::try_from(v).unwrap_or_else(|_| panic!("{what}: invalid fd {v}"))
}

fn loopback_pair(h: &mut SyscallHarness, port: u16) -> (i32, i32, i32) {
    let srv = expect_fd(h.call(|c| sys_socket(c, i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)), "srv");
    let raw_sa = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
        .encode_for_family(AF_INET);
    let sa_ptr = h.alloc(32);
    assert_eq!(h.mem.write_bytes(sa_ptr, &raw_sa), Ok(()));
    assert_eq!(h.call(|c| sys_bind(c, srv, sa_ptr, 16)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_listen(c, srv, 8)), SyscallOutcome::ok(0));

    let cli = expect_fd(h.call(|c| sys_socket(c, i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)), "cli");
    assert_eq!(h.call(|c| sys_connect(c, cli, sa_ptr, 16)), SyscallOutcome::ok(0));
    let acc = expect_fd(h.call(|c| sys_accept(c, srv, 0, 0)), "acc");
    (srv, cli, acc)
}

fn send_bytes(h: &mut SyscallHarness, fd: i32, data: &[u8], flags: i32) -> SyscallOutcome {
    let ptr = h.alloc(u64::try_from(data.len().max(1)).unwrap_or(1));
    assert_eq!(h.mem.write_bytes(ptr, data), Ok(()));
    h.call(|c| sys_sendto(c, fd, ptr, u64::try_from(data.len()).unwrap_or(0), flags, 0, 0))
}

fn recv_bytes(h: &mut SyscallHarness, fd: i32, cap: usize, flags: i32) -> (SyscallOutcome, Vec<u8>) {
    let ptr = h.alloc(u64::try_from(cap.max(1)).unwrap_or(1));
    let out = h.call(|c| sys_recvfrom(c, fd, ptr, u64::try_from(cap).unwrap_or(0), flags, 0, 0));
    let data = match out {
        SyscallOutcome::Done(n) if n > 0 => {
            h.mem.read_bytes(ptr, u64::try_from(n).unwrap_or(0)).unwrap_or_default()
        }
        _ => Vec::new(),
    };
    (out, data)
}

fn get_so_error(h: &mut SyscallHarness, fd: i32) -> i32 {
    let val = h.alloc(8);
    let len = h.alloc(8);
    assert_eq!(h.mem.write_u32(len, 4), Ok(()));
    assert_eq!(h.call(|c| sys_getsockopt(c, fd, SOL_SOCKET, SO_ERROR, val, len)), SyscallOutcome::ok(0));
    h.mem.read_i32(val).unwrap_or(-1)
}

fn set_linger(h: &mut SyscallHarness, fd: i32, linger: Linger) -> SyscallOutcome {
    let ptr = h.alloc(16);
    assert_eq!(h.mem.write_bytes(ptr, &linger.encode()), Ok(()));
    h.call(|c| sys_setsockopt(c, fd, SOL_SOCKET, SO_LINGER, ptr, 8))
}

fn get_linger(h: &mut SyscallHarness, fd: i32) -> (Linger, u32) {
    let val = h.alloc(16);
    let len = h.alloc(8);
    assert_eq!(h.mem.write_u32(len, 8), Ok(()));
    assert_eq!(h.call(|c| sys_getsockopt(c, fd, SOL_SOCKET, SO_LINGER, val, len)), SyscallOutcome::ok(0));
    let raw = h.mem.read_bytes(val, 8).unwrap_or_default();
    let got = Linger::decode(&raw).unwrap_or_else(|e| panic!("linger decode: {e:?}"));
    let out_len = h.mem.read_u32(len).unwrap_or(0);
    (got, out_len)
}

fn poll_revents(h: &mut SyscallHarness, fd: i32, events: i16) -> u32 {
    let pfd_ptr = h.alloc(16);
    let tmo_ptr = h.alloc(16);
    assert_eq!(h.mem.write_struct(pfd_ptr, &PollFd { fd, events, revents: 0 }), Ok(()));
    assert_eq!(h.mem.write_bytes(tmo_ptr, &[0_u8; 16]), Ok(()));
    let _ = h.call(|c| sys_ppoll(c, pfd_ptr, 1, tmo_ptr, 0, 8));
    let rev = h.mem.read_struct::<PollFd>(pfd_ptr).map_or(0, |p| p.revents);
    u32::from(u16::from_ne_bytes(rev.to_ne_bytes()))
}

#[test]
fn loopback_close_with_unread_data_resets_peer_and_discards_queued_bytes() {
    let mut h = SyscallHarness::new();
    let (srv, cli, acc) = loopback_pair(&mut h, 18_100);

    // Client sends data server never reads; server also queues data for client before closing.
    assert_eq!(send_bytes(&mut h, cli, b"unread-by-server", 0), SyscallOutcome::ok(16));
    assert_eq!(send_bytes(&mut h, acc, b"queued-for-client", 0), SyscallOutcome::ok(17));
    assert_eq!(h.call(|c| sys_close(c, acc)), SyscallOutcome::ok(0));

    let rev = poll_revents(&mut h, cli, i16::try_from(POLLIN).unwrap_or(1));
    assert_ne!(rev & POLLERR, 0, "expected POLLERR in revents {rev:#x}");
    assert_ne!(rev & POLLHUP, 0, "expected POLLHUP in revents {rev:#x}");

    // Peek reports ECONNRESET without consuming it; real recv consumes it once and discards queued bytes.
    assert_eq!(recv_bytes(&mut h, cli, 64, MSG_PEEK).0, SyscallOutcome::err(Errno::Econnreset));
    assert_eq!(recv_bytes(&mut h, cli, 64, 0).0, SyscallOutcome::err(Errno::Econnreset));
    assert_eq!(recv_bytes(&mut h, cli, 64, 0).0, SyscallOutcome::ok(0));
    assert_eq!(get_so_error(&mut h, cli), 0);

    // A later write fails with EPIPE, raising SIGPIPE only without MSG_NOSIGNAL.
    let has_sigpipe = |h: &SyscallHarness| {
        h.kernel.threads.get(&h.tid).is_some_and(|t| t.sig_pending.has(SIGPIPE))
    };
    assert_eq!(send_bytes(&mut h, cli, b"late", MSG_NOSIGNAL), SyscallOutcome::err(Errno::Epipe));
    assert!(!has_sigpipe(&h));
    assert_eq!(send_bytes(&mut h, cli, b"late", 0), SyscallOutcome::err(Errno::Epipe));
    assert!(has_sigpipe(&h));

    assert_eq!(h.call(|c| sys_close(c, cli)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, srv)), SyscallOutcome::ok(0));
}

#[test]
fn loopback_reset_reports_so_error_once() {
    let mut h = SyscallHarness::new();
    let (srv, cli, acc) = loopback_pair(&mut h, 18_101);

    assert_eq!(send_bytes(&mut h, cli, b"unread", 0), SyscallOutcome::ok(6));
    assert_eq!(h.call(|c| sys_close(c, acc)), SyscallOutcome::ok(0));

    assert_eq!(get_so_error(&mut h, cli), Errno::Econnreset as i32);
    assert_eq!(get_so_error(&mut h, cli), 0);
    assert_eq!(recv_bytes(&mut h, cli, 64, 0).0, SyscallOutcome::ok(0));

    assert_eq!(h.call(|c| sys_close(c, cli)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, srv)), SyscallOutcome::ok(0));
}

#[test]
fn loopback_so_linger_zero_resets_with_nothing_unread_and_roundtrips() {
    let mut h = SyscallHarness::new();
    let (srv, cli, acc) = loopback_pair(&mut h, 18_102);

    assert_eq!(get_linger(&mut h, acc), (Linger { l_onoff: 0, l_linger: 0 }, 8));
    let short = h.alloc(8);
    assert_eq!(h.call(|c| sys_setsockopt(c, acc, SOL_SOCKET, SO_LINGER, short, 4)), SyscallOutcome::err(Errno::Einval));

    // Linger with non-zero timeout roundtrips and still closes cleanly when nothing is unread.
    let positive = Linger { l_onoff: 1, l_linger: 5 };
    assert_eq!(set_linger(&mut h, acc, positive), SyscallOutcome::ok(0));
    assert_eq!(get_linger(&mut h, acc), (positive, 8));
    assert_eq!(send_bytes(&mut h, acc, b"clean", 0), SyscallOutcome::ok(5));
    assert_eq!(h.call(|c| sys_close(c, acc)), SyscallOutcome::ok(0));
    assert_eq!(recv_bytes(&mut h, cli, 64, 0), (SyscallOutcome::ok(5), b"clean".to_vec()));
    assert_eq!(recv_bytes(&mut h, cli, 64, 0).0, SyscallOutcome::ok(0));
    assert_eq!(get_so_error(&mut h, cli), 0);
    assert_eq!(h.call(|c| sys_close(c, cli)), SyscallOutcome::ok(0));

    // Linger zero aborts with RST even when the closer has nothing unread, discarding queued data.
    let cli2 = expect_fd(h.call(|c| sys_socket(c, i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0)), "cli2");
    let raw_sa = GuestSockAddr::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18_102)))
        .encode_for_family(AF_INET);
    let sa_ptr = h.alloc(32);
    assert_eq!(h.mem.write_bytes(sa_ptr, &raw_sa), Ok(()));
    assert_eq!(h.call(|c| sys_connect(c, cli2, sa_ptr, 16)), SyscallOutcome::ok(0));
    let acc2 = expect_fd(h.call(|c| sys_accept(c, srv, 0, 0)), "acc2");

    let abort = Linger { l_onoff: 1, l_linger: 0 };
    assert_eq!(set_linger(&mut h, acc2, abort), SyscallOutcome::ok(0));
    assert_eq!(get_linger(&mut h, acc2), (abort, 8));
    assert_eq!(send_bytes(&mut h, acc2, b"discard-me", 0), SyscallOutcome::ok(10));
    assert_eq!(h.call(|c| sys_close(c, acc2)), SyscallOutcome::ok(0));

    let rev = poll_revents(&mut h, cli2, i16::try_from(POLLIN).unwrap_or(1));
    assert_ne!(rev & POLLERR, 0);
    assert_ne!(rev & POLLHUP, 0);
    assert_eq!(recv_bytes(&mut h, cli2, 64, 0).0, SyscallOutcome::err(Errno::Econnreset));
    assert_eq!(recv_bytes(&mut h, cli2, 64, 0).0, SyscallOutcome::ok(0));
    assert_eq!(send_bytes(&mut h, cli2, b"x", MSG_NOSIGNAL), SyscallOutcome::err(Errno::Epipe));

    assert_eq!(h.call(|c| sys_close(c, cli2)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, srv)), SyscallOutcome::ok(0));
}

#[test]
fn loopback_clean_close_and_shutdown_give_eof_after_queued_data() {
    let mut h = SyscallHarness::new();
    let (srv, cli, acc) = loopback_pair(&mut h, 18_103);

    // shutdown(SHUT_WR) gives EOF after queued data, even if the caller has unread data.
    assert_eq!(send_bytes(&mut h, cli, b"unread", 0), SyscallOutcome::ok(6));
    assert_eq!(send_bytes(&mut h, acc, b"reply", 0), SyscallOutcome::ok(5));
    assert_eq!(h.call(|c| sys_shutdown(c, acc, SHUT_WR)), SyscallOutcome::ok(0));
    assert_eq!(recv_bytes(&mut h, cli, 64, 0), (SyscallOutcome::ok(5), b"reply".to_vec()));
    assert_eq!(recv_bytes(&mut h, cli, 64, 0).0, SyscallOutcome::ok(0));
    assert_eq!(get_so_error(&mut h, cli), 0);

    // Closing acc now still has unread data, so it resets.
    assert_eq!(h.call(|c| sys_close(c, acc)), SyscallOutcome::ok(0));
    assert_eq!(get_so_error(&mut h, cli), Errno::Econnreset as i32);
    assert_eq!(h.call(|c| sys_close(c, cli)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_close(c, srv)), SyscallOutcome::ok(0));
}

#[tokio::test]
async fn host_tcp_propagates_so_linger_zero_before_and_after_connect() {
    let mem = MemHostNet::new();
    let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 80));
    mem.serve_tcp(target);
    let cfg = NetworkConfig { policy: NetPolicy::external(), ..NetworkConfig::default() };
    let budget = MemoryBudget::new(1 << 20);
    let mut net = NetSubsystem::with_host_net(cfg, budget, NetWakeQueue::new(), Arc::new(mem.clone()));

    let (sock, _, _) = net.create_socket(i32::from(AF_INET), SOCK_STREAM, 0).unwrap_or_else(|e| panic!("{e:?}"));
    let abort = Linger { l_onoff: 1, l_linger: 0 }.encode();
    assert_eq!(net.setsockopt(sock, SOL_SOCKET, SO_LINGER, &abort), Ok(()));
    assert_eq!(net.start_or_poll_connect(sock, &GuestSockAddr::Inet(target)), Ok(false));

    let peer = tokio::time::timeout(Duration::from_secs(2), async {
        let mut peer = None;
        loop {
            if peer.is_none() {
                peer = mem.accept_tcp(target);
            }
            if net.start_or_poll_connect(sock, &GuestSockAddr::Inet(target)) == Ok(true) {
                if let Some(p) = peer {
                    return p;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out connecting"));

    assert!(peer.linger_zero(), "SO_LINGER 0 set before connect must reach HostTcpStream");
    let off = Linger { l_onoff: 0, l_linger: 0 }.encode();
    assert_eq!(net.setsockopt(sock, SOL_SOCKET, SO_LINGER, &off), Ok(()));
    assert!(!peer.linger_zero(), "clearing SO_LINGER must update HostTcpStream");
    assert_eq!(net.setsockopt(sock, SOL_SOCKET, SO_LINGER, &abort), Ok(()));
    assert!(peer.linger_zero(), "setting SO_LINGER 0 after connect must update HostTcpStream");

    let _ = net.close_socket(sock);
}
