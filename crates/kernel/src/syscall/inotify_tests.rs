//! `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch` and the descriptor: flags, errors,
//! `read` framing, blocking and signals, `poll`/`epoll` readiness, `FIONREAD`, `dup`, `close`
//! and `/proc`. The events the VFS produces are in `inotify_vfs_tests.rs`.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, EPOLL_CTL_ADD, F_GETFD, F_GETFL, FIONREAD, O_CREAT, O_NONBLOCK, O_RDWR, POLLIN,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::inotify::{
    IN_ALL_EVENTS, IN_CLOEXEC, IN_CREATE, IN_DONT_FOLLOW, IN_IGNORED, IN_ISDIR, IN_MASK_ADD,
    IN_MASK_CREATE, IN_MODIFY, IN_NONBLOCK, IN_ONLYDIR, event_len,
};
use wasmos_abi::wire::{EpollEvent, KStat, PollFd};

use super::fs::{sys_fstat, sys_linkat, sys_mkdirat, sys_openat, sys_symlinkat};
use super::inotify::{sys_inotify_add_watch, sys_inotify_init1, sys_inotify_rm_watch};
use super::io::{sys_close, sys_dup, sys_fcntl, sys_ioctl, sys_pipe2, sys_read};
use super::poll::{sys_epoll_create1, sys_epoll_ctl, sys_epoll_pwait, sys_ppoll, EpollTimeout};
use super::signal::sys_rt_sigaction;
use super::{SyscallHarness, SyscallOutcome};
use crate::mem::{GuestMem, GuestMemExt};
use crate::signal::{KSigAction, SIGUSR1};

pub(super) type Ev = (i32, u32, u32, String);

pub(super) fn num(out: SyscallOutcome) -> i32 {
    match out {
        SyscallOutcome::Done(n) if n >= 0 => i32::try_from(n).unwrap_or(-1),
        other => panic!("expected a number, got {other:?}"),
    }
}

pub(super) fn init(h: &mut SyscallHarness) -> i32 {
    num(h.call(|c| sys_inotify_init1(c, IN_NONBLOCK)))
}

pub(super) fn add(h: &mut SyscallHarness, fd: i32, path: &str, mask: u32) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    let mask = i32::from_ne_bytes(mask.to_ne_bytes());
    h.call(|c| sys_inotify_add_watch(c, fd, p, mask))
}

pub(super) fn watch(h: &mut SyscallHarness, fd: i32, path: &str, mask: u32) -> i32 {
    num(add(h, fd, path, mask))
}

pub(super) fn decode(raw: &[u8]) -> Vec<Ev> {
    let mut out = Vec::new();
    let mut rest = raw;
    while rest.len() >= 16 {
        let word = |at: usize| rest.get(at..at.saturating_add(4)).and_then(|b| <[u8; 4]>::try_from(b).ok()).map_or(0, u32::from_le_bytes);
        let len = usize::try_from(word(12)).unwrap_or(0);
        let name = String::from_utf8_lossy(rest.get(16..16_usize.saturating_add(len)).unwrap_or(&[]));
        out.push((i32::from_ne_bytes(word(0).to_ne_bytes()), word(4), word(8), name.trim_end_matches('\0').to_string()));
        rest = rest.get(16_usize.saturating_add(len)..).unwrap_or(&[]);
    }
    out
}

/// Everything queued on the nonblocking instance `fd`.
pub(super) fn events(h: &mut SyscallHarness, fd: i32) -> Vec<Ev> {
    let buf = h.alloc(65_536);
    match h.call(|c| sys_read(c, fd, buf, 65_536)) {
        SyscallOutcome::Done(n) if n >= 0 => decode(&h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default()),
        SyscallOutcome::Done(-11) => Vec::new(),
        other => panic!("read of inotify fd: {other:?}"),
    }
}

pub(super) fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    num(h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644)))
}

pub(super) fn mkdir(h: &mut SyscallHarness, path: &str) {
    let p = h.alloc_cstr(path);
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
}

pub(super) fn close(h: &mut SyscallHarness, fd: i32) {
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
}

/// A new file at `path`, closed again.
pub(super) fn touch(h: &mut SyscallHarness, path: &str) {
    let fd = open(h, path, O_CREAT | O_RDWR);
    close(h, fd);
}

#[test]
fn init1_takes_nonblock_and_cloexec_only() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.call(|c| sys_inotify_init1(c, 1)), SyscallOutcome::err(Errno::Einval));
    let fd = num(h.call(|c| sys_inotify_init1(c, IN_NONBLOCK | IN_CLOEXEC)));
    assert_eq!(h.call(|c| sys_fcntl(c, fd, F_GETFD, 0)), SyscallOutcome::ok(1));
    assert_eq!(num(h.call(|c| sys_fcntl(c, fd, F_GETFL, 0))) & O_NONBLOCK, O_NONBLOCK);
    let blocking = num(h.call(|c| sys_inotify_init1(c, 0)));
    assert_eq!(h.call(|c| sys_fcntl(c, blocking, F_GETFD, 0)), SyscallOutcome::ok(0));
    let st = h.alloc(128);
    assert_eq!(h.call(|c| sys_fstat(c, fd, st)), SyscallOutcome::ok(0));
    assert!(h.mem.read_struct::<KStat>(st).is_ok_and(|s| s.ino != 0));
    let links = crate::fd::ops::proc_fd_links(
        &h.kernel.vfs,
        &h.kernel.open_files,
        &h.kernel.active_proc().map(|p| p.fds.clone()).unwrap_or_default(),
    );
    assert!(links.contains(&(fd, "anon_inode:inotify".to_string())));
}

#[test]
fn add_watch_errors_are_linuxs() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    touch(&mut h, "/d/f");
    assert_eq!(add(&mut h, 99, "/d", IN_CREATE), SyscallOutcome::err(Errno::Ebadf));
    let pipe = h.alloc(16);
    assert_eq!(h.call(|c| sys_pipe2(c, pipe, 0)), SyscallOutcome::ok(0));
    let rfd = h.mem.read_i32(pipe).unwrap_or(-1);
    assert_eq!(add(&mut h, rfd, "/d", IN_CREATE), SyscallOutcome::err(Errno::Einval));
    assert_eq!(add(&mut h, fd, "/d", 0), SyscallOutcome::err(Errno::Einval));
    assert_eq!(add(&mut h, fd, "/d", IN_ONLYDIR), SyscallOutcome::err(Errno::Einval));
    assert_eq!(add(&mut h, fd, "/d", IN_CREATE | IN_MASK_ADD | IN_MASK_CREATE), SyscallOutcome::err(Errno::Einval));
    assert_eq!(add(&mut h, fd, "/nope", IN_CREATE), SyscallOutcome::err(Errno::Enoent));
    assert_eq!(add(&mut h, fd, "/d/f/x", IN_CREATE), SyscallOutcome::err(Errno::Enotdir));
    assert_eq!(add(&mut h, fd, "/d/f", IN_CREATE | IN_ONLYDIR), SyscallOutcome::err(Errno::Enotdir));
    assert_eq!(add(&mut h, fd, "", IN_CREATE), SyscallOutcome::err(Errno::Enoent));
    assert!(!h.kernel.inotify.has_watches());
}

#[test]
fn one_object_has_one_descriptor_whatever_name_reaches_it() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    touch(&mut h, "/d/f");
    let (old, new) = (h.alloc_cstr("/d/f"), h.alloc_cstr("/d/g"));
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, old, AT_FDCWD, new, 0)), SyscallOutcome::ok(0));
    let (target, link) = (h.alloc_cstr("f"), h.alloc_cstr("/d/s"));
    assert_eq!(h.call(|c| sys_symlinkat(c, target, AT_FDCWD, link)), SyscallOutcome::ok(0));
    let wd = watch(&mut h, fd, "/d/f", IN_MODIFY);
    assert_eq!(watch(&mut h, fd, "/d/g", IN_MODIFY), wd);
    assert_eq!(watch(&mut h, fd, "/d/s", IN_MODIFY), wd);
    let own = watch(&mut h, fd, "/d/s", IN_MODIFY | IN_DONT_FOLLOW);
    assert_ne!(own, wd);
    assert_eq!(add(&mut h, fd, "/d/g", IN_MODIFY | IN_MASK_CREATE), SyscallOutcome::err(Errno::Eexist));
    // Another instance numbers its own watches.
    let other = init(&mut h);
    assert_eq!(watch(&mut h, other, "/d/g", IN_MODIFY), 1);
}

#[test]
fn reads_are_eagain_when_empty_einval_when_short_and_whole_events_otherwise() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    let wd = watch(&mut h, fd, "/d", IN_CREATE);
    let buf = h.alloc(256);
    assert_eq!(h.call(|c| sys_read(c, fd, buf, 256)), SyscallOutcome::err(Errno::Eagain));
    touch(&mut h, "/d/ab");
    mkdir(&mut h, "/d/sub");
    let n = h.alloc(8);
    assert_eq!(h.call(|c| sys_ioctl(c, fd, FIONREAD, n)), SyscallOutcome::ok(0));
    let one = i32::try_from(event_len(2)).unwrap_or(0);
    assert_eq!(h.mem.read_i32(n), Ok(one.saturating_mul(2)));
    assert_eq!(h.call(|c| sys_read(c, fd, buf, 16)), SyscallOutcome::err(Errno::Einval));
    let short = u64::try_from(one).unwrap_or(0).saturating_add(4);
    assert_eq!(h.call(|c| sys_read(c, fd, buf, short)), SyscallOutcome::ok(i64::from(one)));
    let raw = h.mem.read_bytes(buf, u64::try_from(one).unwrap_or(0)).unwrap_or_default();
    assert_eq!(decode(&raw), vec![(wd, IN_CREATE, 0, "ab".to_string())]);
    assert_eq!(events(&mut h, fd), vec![(wd, IN_CREATE | IN_ISDIR, 0, "sub".to_string())]);
}

#[test]
fn a_blocking_read_waits_for_an_event_and_a_signal_interrupts_it() {
    let mut h = SyscallHarness::new();
    let fd = num(h.call(|c| sys_inotify_init1(c, 0)));
    mkdir(&mut h, "/d");
    let wd = watch(&mut h, fd, "/d", IN_CREATE);
    let buf = h.alloc(256);
    let args = [u64::try_from(fd).unwrap_or(0), buf, 256];
    let out = h.run_nr_with_wakeup(nr::READ, &args, |k, _| {
        assert!(k.vfs.ensure_file("/d/late", 0o644, false, true).is_ok());
        k.fsn_changed("/d/late", crate::inotify::hooks::FsChange::Create { dir: false }, None);
    });
    let n = num(out);
    let raw = h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
    assert_eq!(decode(&raw), vec![(wd, IN_CREATE, 0, "late".to_string())]);

    let act = h.alloc(32);
    assert_eq!(h.mem.write_struct(act, &KSigAction { handler: 19, flags: 0, restorer: 0, mask: 0 }), Ok(()));
    assert_eq!(h.call(|c| sys_rt_sigaction(c, i32::from(SIGUSR1), act, 0, 8)), SyscallOutcome::ok(0));
    let out = h.run_nr_with_wakeup(nr::READ, &args, |k, _| k.send_signal_to_tid(1, SIGUSR1));
    assert_eq!(out, SyscallOutcome::err(Errno::Eintr));
}

#[test]
fn poll_and_epoll_see_a_non_empty_queue() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    let _ = watch(&mut h, fd, "/d", IN_ALL_EVENTS);
    let pfd = h.alloc(16);
    let ts = h.alloc(16);
    let events_in = i16::try_from(POLLIN).unwrap_or(1);
    assert_eq!(h.mem.write_struct(pfd, &PollFd { fd, events: events_in, revents: 0 }), Ok(()));
    assert_eq!(h.mem.write_bytes(ts, &[0; 16]), Ok(()));
    assert_eq!(h.call(|c| sys_ppoll(c, pfd, 1, ts, 0, 0)), SyscallOutcome::ok(0));
    let ep = num(h.call(|c| sys_epoll_create1(c, 0)));
    let ev = h.alloc(16);
    assert_eq!(h.mem.write_struct(ev, &EpollEvent { events: POLLIN, data: 9 }), Ok(()));
    assert_eq!(h.call(|c| sys_epoll_ctl(c, ep, EPOLL_CTL_ADD, fd, ev)), SyscallOutcome::ok(0));
    let out = h.alloc(64);
    assert_eq!(h.call(|c| sys_epoll_pwait(c, ep, out, 4, EpollTimeout::Millis(0), 0, 8)), SyscallOutcome::ok(0));
    touch(&mut h, "/d/x");
    assert_eq!(h.call(|c| sys_ppoll(c, pfd, 1, ts, 0, 0)), SyscallOutcome::ok(1));
    assert_eq!(h.mem.read_struct::<PollFd>(pfd).map(|p| p.revents), Ok(events_in));
    h.begin();
    assert_eq!(h.call(|c| sys_epoll_pwait(c, ep, out, 4, EpollTimeout::Millis(0), 0, 8)), SyscallOutcome::ok(1));
    assert_eq!(h.mem.read_struct::<EpollEvent>(out).map(|e| e.data), Ok(9));
    assert!(!events(&mut h, fd).is_empty());
    h.begin();
    assert_eq!(h.call(|c| sys_ppoll(c, pfd, 1, ts, 0, 0)), SyscallOutcome::ok(0));
}

#[test]
fn rm_watch_queues_ignored() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    let wd = watch(&mut h, fd, "/d", IN_CREATE);
    assert_eq!(h.call(|c| sys_inotify_rm_watch(c, fd, wd)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_inotify_rm_watch(c, fd, wd)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_inotify_rm_watch(c, fd, 77)), SyscallOutcome::err(Errno::Einval));
    touch(&mut h, "/d/x");
    assert_eq!(events(&mut h, fd), vec![(wd, IN_IGNORED, 0, String::new())]);
}

#[test]
fn a_dup_shares_the_instance_and_the_last_close_ends_it() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    let wd = watch(&mut h, fd, "/d", IN_CREATE);
    let copy = num(h.call(|c| sys_dup(c, fd, 0, false)));
    close(&mut h, fd);
    touch(&mut h, "/d/x");
    assert_eq!(events(&mut h, copy), vec![(wd, IN_CREATE, 0, "x".to_string())]);
    assert!(h.kernel.inotify.has_watches());
    close(&mut h, copy);
    assert!(!h.kernel.inotify.has_watches());
}

#[test]
fn fdinfo_lists_the_watches() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/d");
    let wd = watch(&mut h, fd, "/d", IN_CREATE | IN_MODIFY);
    let path = format!("/proc/self/fdinfo/{fd}");
    let pfd = open(&mut h, &path, 0);
    let buf = h.alloc(4096);
    let n = num(h.call(|c| sys_read(c, pfd, buf, 4096)));
    let text = String::from_utf8_lossy(&h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default()).into_owned();
    let line = text.lines().find(|l| l.starts_with("inotify ")).unwrap_or_default().to_string();
    assert!(line.starts_with(&format!("inotify wd:{wd:x} ino:")), "{text}");
    assert!(line.ends_with(&format!("sdev:1 mask:{:x} ignored_mask:0", IN_CREATE | IN_MODIFY)), "{text}");
}
