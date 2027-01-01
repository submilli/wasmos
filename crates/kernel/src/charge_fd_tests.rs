//! What descriptors and the objects behind them are charged, and that closing gives it back
//! (`docs/arch.md` §6.3; `docs/arch-plan.md` M7-07): open file descriptions, descriptors and
//! `dup`s, descriptors in flight, pipes, `eventfd`, `signalfd`, `epoll` and its registrations,
//! directory streams and record locks.

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    AF_UNIX, AT_FDCWD, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, F_SETLK, F_UNLCK, F_WRLCK,
    O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR, POLLIN, SCM_RIGHTS, SEEK_SET, SOCK_STREAM, SOL_SOCKET,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::{CMsgHdr, EpollEvent, Flock, IoVec, MsgHdr};
use wasmos_abi::Errno;

use super::{
    DIR_STREAM_BYTES, DIR_STREAM_NAME_BYTES, EPOLL_BYTES, EPOLL_ENTRY_BYTES, EVENTFD_BYTES,
    FD_BYTES, FILE_LOCK_BYTES, OPEN_FILE_BYTES, PIDFD_BYTES, PIPE_BYTES, SIGNALFD_BYTES,
};
use crate::fd::PIPE_CAPACITY_BYTES;
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::SyscallOutcome;
use crate::vfs::DirCursorState;

/// One open file description with the one descriptor that names it.
pub(super) const OFD: u64 = OPEN_FILE_BYTES + FD_BYTES;

/// A signed argument as the register a system call takes it in.
pub(super) fn arg(v: i32) -> u64 {
    u64::from_ne_bytes(i64::from(v).to_ne_bytes())
}

pub(super) fn ok(out: SyscallOutcome) -> i64 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => v,
        other => panic!("expected success, got {other:?}"),
    }
}

pub(super) fn fd_of(out: SyscallOutcome) -> i32 {
    i32::try_from(ok(out)).unwrap_or_else(|_| panic!("not a descriptor"))
}

pub(super) fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    fd_of(h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), p, arg(flags), 0o644]))
}

pub(super) fn close(h: &mut SyscallHarness, fd: i32) {
    assert_eq!(h.step_nr(nr::CLOSE, &[arg(fd)]), SyscallOutcome::ok(0));
}

/// What is charged besides the files the test left in the filesystem.
pub(super) fn held(h: &SyscallHarness) -> u64 {
    h.kernel.budget.used().saturating_sub(h.kernel.vfs.tmpfs_metadata_bytes())
}

/// Two descriptors from a call that stores them at a pointer (`pipe2`, `socketpair`).
pub(super) fn fd_pair(h: &mut SyscallHarness, sys_nr: u32, before: &[u64], after: &[u64]) -> (i32, i32) {
    let ptr = h.alloc(8);
    let args: Vec<u64> = before.iter().chain(&[ptr]).chain(after).copied().collect();
    assert_eq!(h.step_nr(sys_nr, &args), SyscallOutcome::ok(0));
    let read = |h: &SyscallHarness, at: u64| h.mem.read_i32(at).unwrap_or_else(|e| panic!("{e:?}"));
    (read(h, ptr), read(h, ptr.saturating_add(4)))
}

fn ofd_id(h: &SyscallHarness, fd: i32) -> u64 {
    h.kernel
        .active_fds()
        .ok()
        .and_then(|fds| fds.get(&fd).map(|e| e.ofd_id))
        .unwrap_or_else(|| panic!("descriptor {fd} is not open"))
}

#[test]
fn a_description_is_charged_with_each_descriptor_that_names_it() {
    let mut h = SyscallHarness::new();
    assert_eq!(held(&h), 0, "the harness's own descriptors are not charged");

    let fd = open(&mut h, "/tmp/file", O_CREAT | O_RDWR);
    assert_eq!(held(&h), OFD);
    let dup = fd_of(h.step_nr(nr::DUP, &[arg(fd)]));
    assert_eq!(held(&h), OFD + FD_BYTES, "a second descriptor, the same description");

    close(&mut h, fd);
    assert_eq!(held(&h), OFD, "the description lives while a descriptor names it");
    close(&mut h, dup);
    assert_eq!(held(&h), 0);
}

#[test]
fn a_description_the_budget_cannot_hold_is_not_made() {
    let mut h = SyscallHarness::new();
    let fd = open(&mut h, "/tmp/file", O_CREAT | O_RDWR);
    close(&mut h, fd);
    let before = h.kernel.budget.used();

    // Room for a pipe's buffer, its channel and one of its two descriptions.
    let room = u64::try_from(PIPE_CAPACITY_BYTES).unwrap_or(0) + PIPE_BYTES + OFD;
    let free = h.kernel.budget.limit().saturating_sub(before);
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(room));
    assert!(fill.is_ok());
    let ptr = h.alloc(8);
    assert_eq!(h.step_nr(nr::PIPE2, &[ptr, 0]), SyscallOutcome::err(Errno::Enomem));
    assert!(h.kernel.pipes.is_empty(), "the pipe went with the description that could not be made");
    assert_eq!(h.kernel.budget.used(), before.saturating_add(free.saturating_sub(room)));

    // No room at all: an open fails, and the file it found is not left open.
    let rest = h.kernel.budget.try_reserve(room);
    assert!(rest.is_ok());
    let p = h.alloc_cstr("/tmp/file");
    assert_eq!(
        h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), p, arg(O_RDWR), 0]),
        SyscallOutcome::err(Errno::Enomem)
    );
    drop((fill, rest));
    assert_eq!(h.kernel.budget.used(), before);
    let fd3 = fd_of(h.step_nr(nr::DUP, &[0]));
    assert_eq!(fd3, 3, "the descriptor the open would have taken is free");
    close(&mut h, fd3);

    // The refused `dup` of a charged description: no new reference.
    let fd = open(&mut h, "/tmp/file", O_RDWR);
    let free = h.kernel.budget.limit().saturating_sub(h.kernel.budget.used());
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(FD_BYTES - 1));
    assert!(fill.is_ok());
    assert_eq!(h.step_nr(nr::DUP, &[arg(fd)]), SyscallOutcome::err(Errno::Enomem));
    drop(fill);
    close(&mut h, fd);
    assert_eq!(h.kernel.budget.used(), before);
}

#[test]
fn a_pipe_is_its_buffer_its_channel_and_two_descriptions() {
    let mut h = SyscallHarness::new();
    let (r, w) = fd_pair(&mut h, nr::PIPE2, &[], &[0]);
    assert_eq!(held(&h), u64::try_from(PIPE_CAPACITY_BYTES).unwrap_or(0) + PIPE_BYTES + 2 * OFD);
    close(&mut h, r);
    close(&mut h, w);
    assert_eq!(held(&h), 0);
    assert!(h.kernel.pipes.is_empty());
}

#[test]
fn an_eventfd_and_a_signalfd_are_charged_with_their_descriptions() {
    let mut h = SyscallHarness::new();
    let efd = fd_of(h.step_nr(nr::EVENTFD2, &[0, 0]));
    assert_eq!(held(&h), OFD + EVENTFD_BYTES);
    close(&mut h, efd);
    assert_eq!(held(&h), 0);

    let mask = h.alloc(8);
    assert_eq!(h.mem.write_u64(mask, 1 << 9), Ok(()));
    let sfd = fd_of(h.step_nr(nr::SIGNALFD4, &[arg(-1), mask, 8, 0]));
    assert_eq!(held(&h), OFD + SIGNALFD_BYTES);
    close(&mut h, sfd);
    assert_eq!(held(&h), 0);
}

#[test]
fn a_pidfd_is_charged_until_closed_and_refused_cleanly_on_enomem() {
    let mut h = SyscallHarness::new();
    let pfd = fd_of(h.step_nr(nr::PIDFD_OPEN, &[1, 0]));
    assert_eq!(held(&h), OFD + PIDFD_BYTES);

    // `dup` and `pidfd_getfd` each add one descriptor reference (`FD_BYTES`).
    let dup = fd_of(h.step_nr(nr::DUP, &[arg(pfd)]));
    assert_eq!(held(&h), OFD + PIDFD_BYTES + FD_BYTES);
    let got = fd_of(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), arg(pfd), 0]));
    assert_eq!(held(&h), OFD + PIDFD_BYTES + 2 * FD_BYTES);

    // Refused `pidfd_open` and `pidfd_getfd` on `ENOMEM` leave budget and `pidfds` untouched.
    let before = h.kernel.budget.used();
    let free = h.kernel.budget.limit().saturating_sub(before);
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(OFD + PIDFD_BYTES - 1));
    assert!(fill.is_ok());
    assert_eq!(h.step_nr(nr::PIDFD_OPEN, &[1, 0]), SyscallOutcome::err(Errno::Enomem));
    drop(fill);
    assert_eq!(h.kernel.budget.used(), before);

    let fill_fd = h.kernel.budget.try_reserve(free.saturating_sub(FD_BYTES - 1));
    assert!(fill_fd.is_ok());
    assert_eq!(h.step_nr(nr::PIDFD_GETFD, &[arg(pfd), arg(pfd), 0]), SyscallOutcome::err(Errno::Enomem));
    drop(fill_fd);
    assert_eq!(h.kernel.budget.used(), before);

    close(&mut h, got);
    close(&mut h, dup);
    close(&mut h, pfd);
    assert_eq!(held(&h), 0);
    assert!(h.kernel.pidfds.is_empty());
}

fn epoll_ctl(h: &mut SyscallHarness, ep: i32, op: i32, fd: i32, events: u32) -> SyscallOutcome {
    let ev = h.alloc(16);
    assert_eq!(h.mem.write_struct(ev, &EpollEvent { events, data: 7 }), Ok(()));
    h.step_nr(nr::EPOLL_CTL, &[arg(ep), arg(op), arg(fd), ev])
}

#[test]
fn an_epoll_instance_is_charged_for_itself_and_for_each_registration() {
    let mut h = SyscallHarness::new();
    let (r, w) = fd_pair(&mut h, nr::PIPE2, &[], &[0]);
    let pipe = held(&h);

    let ep = fd_of(h.step_nr(nr::EPOLL_CREATE1, &[0]));
    assert_eq!(held(&h), pipe + OFD + EPOLL_BYTES);
    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_ADD, r, POLLIN), SyscallOutcome::ok(0));
    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_ADD, w, POLLIN), SyscallOutcome::ok(0));
    assert_eq!(held(&h), pipe + OFD + EPOLL_BYTES + 2 * EPOLL_ENTRY_BYTES);
    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_MOD, r, POLLIN), SyscallOutcome::ok(0));
    assert_eq!(held(&h), pipe + OFD + EPOLL_BYTES + 2 * EPOLL_ENTRY_BYTES, "a changed entry is the same entry");

    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_DEL, w, 0), SyscallOutcome::ok(0));
    assert_eq!(held(&h), pipe + OFD + EPOLL_BYTES + EPOLL_ENTRY_BYTES);

    // Closing what an entry watches removes the entry, and what the ready list held of it.
    assert_eq!(ok(h.step_nr(nr::WRITE, &[arg(w), h.sp, 1])), 1);
    close(&mut h, r);
    let pipe_now = u64::try_from(PIPE_CAPACITY_BYTES).unwrap_or(0) + PIPE_BYTES + OFD;
    assert_eq!(held(&h), pipe_now + OFD + EPOLL_BYTES);
    let ready = h.kernel.net.epolls.values().map(|e| e.ready_state.lock().map_or(0, |rs| rs.len())).sum::<usize>();
    assert_eq!(ready, 0, "no key of a closed description stays queued");

    // An instance closed with entries in it gives them back with itself.
    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_ADD, w, POLLIN), SyscallOutcome::ok(0));
    close(&mut h, ep);
    assert_eq!(held(&h), pipe_now);
    close(&mut h, w);
    assert_eq!(held(&h), 0);
}

#[test]
fn an_epoll_registration_the_budget_cannot_hold_is_refused() {
    let mut h = SyscallHarness::new();
    let efd = fd_of(h.step_nr(nr::EVENTFD2, &[0, 0]));
    let ep = fd_of(h.step_nr(nr::EPOLL_CREATE1, &[0]));
    let before = h.kernel.budget.used();
    let free = h.kernel.budget.limit().saturating_sub(before);
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(EPOLL_ENTRY_BYTES - 1));
    assert!(fill.is_ok());
    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_ADD, efd, POLLIN), SyscallOutcome::err(Errno::Enomem));
    drop(fill);
    assert_eq!(h.kernel.budget.used(), before);
    assert_eq!(epoll_ctl(&mut h, ep, EPOLL_CTL_ADD, efd, POLLIN), SyscallOutcome::ok(0));
}

#[test]
fn a_directory_stream_is_charged_once_and_remembers_a_bounded_number_of_names() {
    let mut h = SyscallHarness::new();
    let dir = open(&mut h, "/tmp", O_RDONLY | O_DIRECTORY);
    assert_eq!(held(&h), OFD, "an open directory nobody listed is a description");

    let buf = h.alloc(1024);
    assert!(ok(h.step_nr(nr::GETDENTS64, &[arg(dir), buf, 1024])) > 0);
    assert_eq!(held(&h), OFD + DIR_STREAM_BYTES);
    let _ = h.step_nr(nr::GETDENTS64, &[arg(dir), buf, 1024]);
    assert_eq!(held(&h), OFD + DIR_STREAM_BYTES, "charged once");
    close(&mut h, dir);
    assert_eq!(held(&h), 0);

    // What the charge stands for: the names a stream keeps for `telldir` never pass a bound,
    // whatever the directory holds.
    let mut state = DirCursorState::default();
    let long = "n".repeat(1000);
    for pos in 3..500_u64 {
        state.record_child(pos, &long);
        state.record_child(pos, "short");
        assert!(state.tell_bytes() <= DIR_STREAM_NAME_BYTES);
    }
    assert!(state.lookup_tell(499).is_some(), "the latest position is remembered");
    state.record_child(600, &"x".repeat(DIR_STREAM_NAME_BYTES));
    assert!(state.tell_bytes() <= DIR_STREAM_NAME_BYTES, "a name the cache cannot hold is not kept");
}

fn lock(h: &mut SyscallHarness, fd: i32, l_type: i16, start: i64, len: i64) -> SyscallOutcome {
    let fl = h.alloc(32);
    let flock = Flock { l_type, l_whence: SEEK_SET, l_start: start, l_len: len, l_pid: 0 };
    assert_eq!(h.mem.write_struct(fl, &flock), Ok(()));
    h.step_nr(nr::FCNTL, &[arg(fd), arg(F_SETLK), fl])
}

#[test]
fn every_record_lock_is_charged_until_it_is_released() {
    let mut h = SyscallHarness::new();
    let fd = open(&mut h, "/tmp/locked", O_CREAT | O_RDWR);
    assert_eq!(lock(&mut h, fd, F_WRLCK, 0, 100), SyscallOutcome::ok(0));
    assert_eq!(held(&h), OFD + FILE_LOCK_BYTES);
    assert_eq!(lock(&mut h, fd, F_WRLCK, 200, 100), SyscallOutcome::ok(0));
    assert_eq!(held(&h), OFD + 2 * FILE_LOCK_BYTES);
    // Unlocking the middle of a lock leaves two.
    assert_eq!(lock(&mut h, fd, F_UNLCK, 40, 20), SyscallOutcome::ok(0));
    assert_eq!(held(&h), OFD + 3 * FILE_LOCK_BYTES);

    // A lock the budget cannot hold is `ENOLCK`, and the locks stay as they were.
    let free = h.kernel.budget.limit().saturating_sub(h.kernel.budget.used());
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(FILE_LOCK_BYTES - 1));
    assert!(fill.is_ok());
    assert_eq!(lock(&mut h, fd, F_WRLCK, 1000, 1), SyscallOutcome::err(Errno::Enolck));
    drop(fill);
    assert_eq!(held(&h), OFD + 3 * FILE_LOCK_BYTES);

    assert_eq!(lock(&mut h, fd, F_UNLCK, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(held(&h), OFD);
    // Closing the file releases the locks its process still holds.
    assert_eq!(lock(&mut h, fd, F_WRLCK, 0, 10), SyscallOutcome::ok(0));
    close(&mut h, fd);
    assert_eq!(held(&h), 0);
}

/// `sendmsg` of one byte and the descriptor `pass` over the `AF_UNIX` socket `sock`.
fn send_fd(h: &mut SyscallHarness, sock: i32, pass: i32) -> SyscallOutcome {
    let (byte, iov, control, msg) = (h.alloc(1), h.alloc(16), h.alloc(24), h.alloc(56));
    let cmsg = CMsgHdr { cmsg_len: 20, cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS };
    assert_eq!(h.mem.write_bytes(control, &cmsg.encode()), Ok(()));
    assert_eq!(h.mem.write_i32(control.saturating_add(16), pass), Ok(()));
    assert_eq!(h.mem.write_struct(iov, &IoVec { iov_base: byte, iov_len: 1 }), Ok(()));
    let hdr = MsgHdr { msg_iov: iov, msg_iovlen: 1, msg_control: control, msg_controllen: 24, ..MsgHdr::default() };
    assert_eq!(h.mem.write_bytes(msg, &hdr.encode()), Ok(()));
    h.step_nr(nr::SENDMSG, &[arg(sock), msg, 0])
}

#[test]
fn a_descriptor_in_flight_is_a_charged_reference_until_it_is_received_or_dropped() {
    let mut h = SyscallHarness::new();
    let (a, b) = fd_pair(&mut h, nr::SOCKETPAIR, &[u64::from(AF_UNIX), arg(SOCK_STREAM), 0], &[]);
    let sockets = held(&h);
    let file = open(&mut h, "/tmp/passed", O_CREAT | O_RDWR);
    let ofd = ofd_id(&h, file);
    let charge = |h: &SyscallHarness| h.kernel.open_files.get(&ofd).map(|o| (o.ref_count, o.charge.bytes()));
    assert_eq!(charge(&h), Some((1, OFD)));

    assert_eq!(send_fd(&mut h, a, file), SyscallOutcome::ok(1));
    assert_eq!(charge(&h), Some((2, OFD + FD_BYTES)), "the message holds a reference");
    close(&mut h, file);
    assert_eq!(charge(&h), Some((1, OFD)), "in flight, the file stays open");

    // Nobody receives it: closing the sockets closes the file.
    close(&mut h, a);
    close(&mut h, b);
    assert_eq!(charge(&h), None);
    assert!(sockets > 0);
    assert_eq!(held(&h), 0);

    // Descriptors travel between `AF_UNIX` sockets only; elsewhere nothing takes a reference.
    let file = open(&mut h, "/tmp/passed", O_RDWR);
    let before = h.kernel.budget.used();
    let udp = fd_of(h.step_nr(nr::SOCKET, &[2, 2, 0]));
    assert_eq!(send_fd(&mut h, udp, file), SyscallOutcome::err(Errno::Einval));
    close(&mut h, udp);
    assert_eq!(h.kernel.budget.used(), before);
}

#[test]
fn a_thread_with_a_table_of_its_own_is_charged_for_each_copied_descriptor() {
    use wasmos_abi::linux::CLONE_FILES;
    use crate::state::ThreadEntry;

    let mut h = SyscallHarness::new();
    let f1 = open(&mut h, "/tmp/one", O_CREAT | O_RDWR);
    let f2 = open(&mut h, "/tmp/two", O_CREAT | O_RDWR);
    assert_eq!(held(&h), 2 * OFD);

    // Sharing the table (`CLONE_FILES`) adds no descriptor reference and charges nothing.
    let mut t2 = ThreadEntry::new(2, h.pid, SyscallHarness::KB_ADDR);
    t2.fd_table = h
        .kernel
        .share_thread_fd_table(1)
        .unwrap_or_else(|e| panic!("share: {e:?}"));
    h.kernel.threads.insert(2, t2);
    if let Some(p) = h.kernel.processes.get_mut(&h.pid) {
        p.threads.push(2);
    }
    assert_eq!(held(&h), 2 * OFD);

    // Not enough budget for 2 copied charged descriptors (stdio 0..2 are uncharged harness OFDs,
    // wait: `retain_ofd` grows every `OpenFileDesc::charge` by `FD_BYTES`, so all 5 open
    // descriptors in the table — 0, 1, 2, f1, f2 — need `5 * FD_BYTES`!).
    let needed = 5 * FD_BYTES;
    let before = h.kernel.budget.used();
    let free = h.kernel.budget.limit().saturating_sub(before);
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(needed - 1));
    assert!(fill.is_ok());

    h.tid = 2;
    assert_eq!(h.step_nr(nr::UNSHARE, &[CLONE_FILES]), SyscallOutcome::err(Errno::Enomem));
    assert_eq!(h.kernel.clone_thread_fd_table(1), Err(Errno::Enomem));
    assert_eq!(h.kernel.thread_fd_table(2), h.kernel.thread_fd_table(1), "still shared on ENOMEM");
    drop(fill);
    assert_eq!(h.kernel.budget.used(), before);

    // With room, `unshare(CLONE_FILES)` charges `FD_BYTES` per copied descriptor, and thread exit
    // releases every copied reference.
    assert_eq!(h.step_nr(nr::UNSHARE, &[CLONE_FILES]), SyscallOutcome::ok(0));
    assert_eq!(held(&h), 2 * OFD + needed);

    assert!(h.kernel.mark_thread_dead(2).is_some());
    assert_eq!(held(&h), 2 * OFD);
    h.tid = 1;
    close(&mut h, f1);
    close(&mut h, f2);
    assert_eq!(held(&h), 0);
}
