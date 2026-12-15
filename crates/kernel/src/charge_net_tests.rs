//! What sockets cost and what bounds the queues between sockets inside the OS
//! (`docs/arch.md` §6.3, §12.6; `docs/arch-plan.md` M7-07): sockets, connections waiting to
//! be accepted, the backlog of an in-OS listener, loopback datagrams, echo replies inside the
//! OS and netlink replies.

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    AF_INET, AF_NETLINK, AF_UNIX, IPPROTO_ICMP, NETLINK_ROUTE, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::Errno;

use super::fd_tests::{arg, close, fd_of, fd_pair, held, ok, OFD};
use super::SOCKET_BYTES;
use crate::fd::OpenFileKind;
use crate::mem::GuestMem;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::SyscallOutcome;

/// A socket with its description and descriptor.
const SOCK: u64 = OFD + SOCKET_BYTES;

fn socket(h: &mut SyscallHarness, family: u16, kind: i32, proto: i32) -> i32 {
    fd_of(h.step_nr(nr::SOCKET, &[u64::from(family), arg(kind), arg(proto)]))
}

/// A system call that takes `fd` and a socket address, `raw`.
fn with_addr(h: &mut SyscallHarness, sys_nr: u32, fd: i32, raw: &[u8]) -> SyscallOutcome {
    let addr = h.alloc(32);
    assert_eq!(h.mem.write_bytes(addr, raw), Ok(()));
    h.step_nr(sys_nr, &[arg(fd), addr, u64::try_from(raw.len()).unwrap_or(0)])
}

fn unix_addr(path: &str) -> Vec<u8> {
    let mut raw = AF_UNIX.to_le_bytes().to_vec();
    raw.extend_from_slice(path.as_bytes());
    raw.push(0);
    raw
}

fn loopback(port: u16) -> Vec<u8> {
    let mut raw = AF_INET.to_le_bytes().to_vec();
    raw.extend_from_slice(&port.to_be_bytes());
    raw.extend_from_slice(&[127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    raw
}

fn sock_id(h: &SyscallHarness, fd: i32) -> u64 {
    let ofd = h.kernel.active_proc().ok().and_then(|p| p.fds.get(&fd).map(|e| e.ofd_id));
    match ofd.and_then(|id| h.kernel.open_files.get(&id)).map(|o| &o.kind) {
        Some(OpenFileKind::Socket(id)) => *id,
        _ => panic!("descriptor {fd} is not a socket"),
    }
}

#[test]
fn a_socket_is_charged_from_socket_to_close() {
    let mut h = SyscallHarness::new();
    let tcp = socket(&mut h, AF_INET, SOCK_STREAM, 0);
    assert_eq!(held(&h), SOCK);
    let udp = socket(&mut h, AF_INET, SOCK_DGRAM, 0);
    assert_eq!(held(&h), 2 * SOCK);
    close(&mut h, tcp);
    close(&mut h, udp);
    assert_eq!(held(&h), 0);

    let (a, b) = fd_pair(&mut h, nr::SOCKETPAIR, &[u64::from(AF_UNIX), arg(SOCK_STREAM), 0], &[]);
    assert_eq!(held(&h), 2 * SOCK, "a connected pair is two sockets; its buffers are charged as they fill");
    close(&mut h, a);
    close(&mut h, b);
    assert_eq!(held(&h), 0);

    // A socket the budget cannot hold is `ENOBUFS`, and leaves nothing.
    let free = h.kernel.budget.limit().saturating_sub(h.kernel.budget.used());
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(SOCKET_BYTES - 1));
    assert!(fill.is_ok());
    let refused = h.step_nr(nr::SOCKET, &[u64::from(AF_INET), arg(SOCK_STREAM), 0]);
    assert_eq!(refused, SyscallOutcome::err(Errno::Enobufs));
    drop(fill);
    assert_eq!(h.kernel.budget.used(), 0);
}

/// A listening `AF_UNIX` socket at `/tmp/l` that holds `backlog + 1` connections.
fn listener(h: &mut SyscallHarness, backlog: i32) -> i32 {
    let l = socket(h, AF_UNIX, SOCK_STREAM, 0);
    assert_eq!(with_addr(h, nr::BIND, l, &unix_addr("/tmp/l")), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::LISTEN, &[arg(l), arg(backlog)]), SyscallOutcome::ok(0));
    l
}

#[test]
fn a_listener_inside_the_os_holds_no_more_connections_than_its_backlog() {
    let mut h = SyscallHarness::new();
    let l = listener(&mut h, 1);
    assert_eq!(held(&h), SOCK);

    // Each waiting connection is the client's socket and the socket `accept` will return.
    let c1 = socket(&mut h, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    let c2 = socket(&mut h, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    let c3 = socket(&mut h, AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    assert_eq!(with_addr(&mut h, nr::CONNECT, c1, &unix_addr("/tmp/l")), SyscallOutcome::ok(0));
    assert_eq!(with_addr(&mut h, nr::CONNECT, c2, &unix_addr("/tmp/l")), SyscallOutcome::ok(0));
    assert_eq!(held(&h), 4 * SOCK + 2 * SOCKET_BYTES);

    // The queue is full: a third connection is not made, and costs nothing.
    assert_eq!(with_addr(&mut h, nr::CONNECT, c3, &unix_addr("/tmp/l")), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(with_addr(&mut h, nr::CONNECT, c3, &unix_addr("/tmp/l")), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(held(&h), 4 * SOCK + 2 * SOCKET_BYTES);

    // `accept` turns a waiting connection into a socket, with the charge it already had,
    // and makes room for one more.
    let s1 = fd_of(h.step_nr(nr::ACCEPT4, &[arg(l), 0, 0, 0]));
    assert_eq!(held(&h), 4 * SOCK + OFD + 2 * SOCKET_BYTES);
    assert_eq!(with_addr(&mut h, nr::CONNECT, c3, &unix_addr("/tmp/l")), SyscallOutcome::ok(0));
    assert_eq!(held(&h), 4 * SOCK + OFD + 3 * SOCKET_BYTES);

    // Closing the listener drops the two it still held; closing the rest gives all back.
    close(&mut h, l);
    assert_eq!(held(&h), 3 * SOCK + SOCK);
    for fd in [c1, c2, c3, s1] {
        close(&mut h, fd);
    }
    assert_eq!(held(&h), 0);
}

#[test]
fn a_blocking_connect_waits_for_room_in_the_backlog() {
    let mut h = SyscallHarness::new();
    let l = listener(&mut h, 0);
    let first = socket(&mut h, AF_UNIX, SOCK_STREAM, 0);
    assert_eq!(with_addr(&mut h, nr::CONNECT, first, &unix_addr("/tmp/l")), SyscallOutcome::ok(0));

    let second = socket(&mut h, AF_UNIX, SOCK_STREAM, 0);
    let addr = h.alloc(32);
    let raw = unix_addr("/tmp/l");
    assert_eq!(h.mem.write_bytes(addr, &raw), Ok(()));
    let args = [arg(second), addr, u64::try_from(raw.len()).unwrap_or(0)];
    h.begin();
    assert_eq!(h.step_nr(nr::CONNECT, &args), SyscallOutcome::Block);
    assert!(!h.kernel.is_thread_runnable(h.tid));

    // Another thread accepts: the connector is woken and its connection is made.
    let listener_sock = sock_id(&h, l);
    assert!(matches!(h.kernel.net.try_accept(listener_sock, 0), Ok(Some(_))));
    h.kernel.flush_net_wakes();
    assert!(h.kernel.is_thread_runnable(h.tid), "room in the backlog wakes who waits for it");
    assert_eq!(h.step_nr(nr::CONNECT, &args), SyscallOutcome::ok(0));

    // A connector that waits on a listener that closes is refused.
    let third = socket(&mut h, AF_UNIX, SOCK_STREAM, 0);
    let args = [arg(third), addr, u64::try_from(raw.len()).unwrap_or(0)];
    h.begin();
    assert_eq!(h.step_nr(nr::CONNECT, &args), SyscallOutcome::Block);
    for orphan in h.kernel.net.close_socket(listener_sock) {
        h.kernel.release_ofd(orphan);
    }
    h.kernel.flush_net_wakes();
    assert!(h.kernel.is_thread_runnable(h.tid));
    assert_eq!(h.step_nr(nr::CONNECT, &args), SyscallOutcome::err(Errno::Econnrefused));
}

#[test]
fn loopback_datagrams_nobody_reads_are_dropped_past_a_bound() {
    let mut h = SyscallHarness::new();
    let rx = socket(&mut h, AF_INET, SOCK_DGRAM, 0);
    assert_eq!(with_addr(&mut h, nr::BIND, rx, &loopback(5353)), SyscallOutcome::ok(0));
    let tx = socket(&mut h, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let (payload, addr) = (h.alloc(1024), h.alloc(16));
    assert_eq!(h.mem.write_bytes(addr, &loopback(5353)), Ok(()));

    // UDP has no back-pressure: every send succeeds, and what does not fit is lost.
    let mut high = 0;
    for _ in 0..1000 {
        assert_eq!(ok(h.step_nr(nr::SENDTO, &[arg(tx), payload, 1024, 0, addr, 16])), 1024);
        high = high.max(held(&h));
    }
    assert!(high <= 2 * SOCK + 256 * (1024 + 256), "the queue is bounded, and so is its charge: {high}");
    assert!(high >= 2 * SOCK + 256 * 1024, "what is queued is charged");

    let buf = h.alloc(2048);
    let mut read = 0;
    let rx_nb = [arg(rx), buf, 2048, 0x40, 0, 0];
    while h.step_nr(nr::RECVFROM, &rx_nb) == SyscallOutcome::ok(1024) {
        read += 1;
    }
    assert_eq!(read, 256);
    assert_eq!(held(&h), 2 * SOCK, "read, the datagrams are charged no more");
    close(&mut h, rx);
    close(&mut h, tx);
    assert_eq!(held(&h), 0);
}

#[test]
fn a_unix_datagram_socket_nobody_reads_makes_its_senders_wait() {
    let mut h = SyscallHarness::new();
    let rx = socket(&mut h, AF_UNIX, SOCK_DGRAM, 0);
    assert_eq!(with_addr(&mut h, nr::BIND, rx, &unix_addr("/tmp/d")), SyscallOutcome::ok(0));
    let tx = socket(&mut h, AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    let (payload, addr) = (h.alloc(512), h.alloc(32));
    let raw = unix_addr("/tmp/d");
    assert_eq!(h.mem.write_bytes(addr, &raw), Ok(()));
    let send = [arg(tx), payload, 512, 0, addr, u64::try_from(raw.len()).unwrap_or(0)];

    // A Unix socket loses nothing: at the bound the sender is told to wait.
    for _ in 0..256 {
        assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::ok(512));
    }
    let full = held(&h);
    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(held(&h), full, "a datagram that was not queued is not charged");

    let buf = h.alloc(1024);
    assert_eq!(h.step_nr(nr::RECVFROM, &[arg(rx), buf, 1024, 0, 0, 0]), SyscallOutcome::ok(512));
    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::ok(512), "room for one more");
    close(&mut h, rx);
    close(&mut h, tx);
    assert_eq!(held(&h), 0, "closing the socket drops what it never read");
}

#[test]
fn netlink_replies_nobody_reads_are_charged_and_bounded() {
    let mut h = SyscallHarness::new();
    let nl = socket(&mut h, AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, NETLINK_ROUTE);
    assert_eq!(held(&h), SOCK);

    // RTM_GETLINK with NLM_F_REQUEST | NLM_F_DUMP: each request queues a reply.
    let req = h.alloc(32);
    let mut raw = Vec::new();
    raw.extend_from_slice(&20_u32.to_le_bytes());
    raw.extend_from_slice(&18_u16.to_le_bytes());
    raw.extend_from_slice(&0x301_u16.to_le_bytes());
    raw.extend_from_slice(&[0; 12]);
    assert_eq!(h.mem.write_bytes(req, &raw), Ok(()));
    let send = [arg(nl), req, 20, 0, 0, 0];

    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::ok(20));
    let one = held(&h).saturating_sub(SOCK);
    assert!(one > 0, "a queued reply is charged");

    let mut refused = None;
    for sent in 1..10_000_u32 {
        if h.step_nr(nr::SENDTO, &send) != SyscallOutcome::ok(20) {
            refused = Some(sent);
            break;
        }
    }
    assert!(refused.is_some(), "a socket that never reads stops getting replies");
    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::err(Errno::Enobufs));
    assert!(held(&h) <= SOCK + 65_536 + one, "the queue is bounded: {}", held(&h));

    // Reading makes room again, and closing gives back whatever is left.
    let buf = h.alloc(4096);
    let recv = [arg(nl), buf, 4096, 0, 0, 0];
    while matches!(h.step_nr(nr::RECVFROM, &recv), SyscallOutcome::Done(n) if n > 0) {}
    assert_eq!(held(&h), SOCK);
    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::ok(20));
    close(&mut h, nl);
    assert_eq!(held(&h), 0);
}

#[test]
fn echo_replies_inside_the_os_are_charged_until_read() {
    let mut h = SyscallHarness::new();
    let ping = socket(&mut h, AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMP);
    assert_eq!(held(&h), SOCK);

    // An echo request with 100 bytes of payload, to loopback.
    let (req, addr, buf) = (h.alloc(108), h.alloc(16), h.alloc(256));
    let mut msg = vec![8_u8, 0, 0, 0, 0, 1, 0, 1];
    msg.extend_from_slice(&[7; 100]);
    assert_eq!(h.mem.write_bytes(req, &msg), Ok(()));
    assert_eq!(h.mem.write_bytes(addr, &loopback(0)), Ok(()));
    let send = [arg(ping), req, 108, 0, addr, 16];
    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::ok(108));
    assert_eq!(held(&h), SOCK + 100 + 64, "the reply waiting is its payload and its bookkeeping");
    assert_eq!(h.step_nr(nr::RECVFROM, &[arg(ping), buf, 256, 0, 0, 0]), SyscallOutcome::ok(108));
    assert_eq!(held(&h), SOCK, "read, it is charged no more");

    // A reply the budget cannot hold is `ENOBUFS`, and leaves nothing behind.
    let free = h.kernel.budget.limit().saturating_sub(h.kernel.budget.used());
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(100));
    assert!(fill.is_ok());
    let before = h.kernel.budget.used();
    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::err(Errno::Enobufs));
    assert_eq!(h.kernel.budget.used(), before);
    drop(fill);

    assert_eq!(h.step_nr(nr::SENDTO, &send), SyscallOutcome::ok(108));
    close(&mut h, ping);
    assert_eq!(held(&h), 0, "closing the socket drops the replies it never read");
}
