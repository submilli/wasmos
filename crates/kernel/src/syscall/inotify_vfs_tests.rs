//! The inotify events guests' own VFS operations produce, on the overlay and on a host bind
//! mount: names, `IN_ISDIR`, move cookies, `IN_*_SELF` and `IN_IGNORED`, hard links, and
//! watches that follow renames.

#![allow(clippy::panic)]

use std::path::PathBuf;

use wasmos_abi::linux::{AT_FDCWD, AT_REMOVEDIR, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, RENAME_EXCHANGE};
use wasmos_abi::wire::inotify::{
    IN_ACCESS, IN_ALL_EVENTS, IN_ATTRIB, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_CREATE, IN_DELETE,
    IN_DELETE_SELF, IN_IGNORED, IN_ISDIR, IN_MODIFY, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO,
    IN_OPEN,
};

use super::fs::{sys_fchmodat, sys_linkat, sys_renameat2, sys_truncate, sys_unlinkat};
use super::inotify_tests::{Ev, close, events, init, mkdir, open, touch, watch};
use super::io::{sys_pread64, sys_pwrite64};
use super::{SyscallHarness, SyscallOutcome};
use crate::mem::GuestMem;

fn e(wd: i32, mask: u32, cookie: u32, name: &str) -> Ev {
    (wd, mask, cookie, name.to_string())
}

fn write(h: &mut SyscallHarness, fd: i32, data: &[u8]) {
    let buf = h.alloc(64);
    assert_eq!(h.mem.copy_out(buf, data), Ok(()));
    let len = u64::try_from(data.len()).unwrap_or(0);
    assert_eq!(h.call(|c| sys_pwrite64(c, fd, buf, len, 0)), SyscallOutcome::ok(i64::try_from(len).unwrap_or(0)));
}

fn rename2(h: &mut SyscallHarness, old: &str, new: &str, flags: u32) {
    let (o, n) = (h.alloc_cstr(old), h.alloc_cstr(new));
    let flags = i32::from_ne_bytes(flags.to_ne_bytes());
    assert_eq!(h.call(|c| sys_renameat2(c, AT_FDCWD, o, AT_FDCWD, n, flags)), SyscallOutcome::ok(0));
}

fn unlink(h: &mut SyscallHarness, path: &str, flags: i32) {
    let p = h.alloc_cstr(path);
    assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, p, flags)), SyscallOutcome::ok(0));
}

/// The cookie the first event with `mask` carries, checked to be shared by its pair.
fn moved_pair(evs: &[Ev]) -> u32 {
    let from = evs.iter().find(|e| e.1 & IN_MOVED_FROM != 0).map_or(0, |e| e.2);
    let to = evs.iter().find(|e| e.1 & IN_MOVED_TO != 0).map_or(1, |e| e.2);
    assert_eq!(from, to, "{evs:?}");
    assert_ne!(from, 0);
    from
}

/// A harness with a fresh host directory bind-mounted read-write at `/mnt`.
fn bind_harness(tag: &str) -> (SyscallHarness, PathBuf) {
    let dir = std::env::temp_dir().join(format!("wasmos-inotify-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_mount("/mnt", dir.clone(), false);
    (h, dir)
}

/// Creates, writes, closes, renames and deletes in watched directory `dir`, checking each step.
fn directory_lifecycle(h: &mut SyscallHarness, dir: &str) {
    let fd = init(h);
    let wd = watch(h, fd, dir, IN_ALL_EVENTS);
    let f = open(h, &format!("{dir}/a"), O_CREAT | O_WRONLY);
    write(h, f, b"x");
    write(h, f, b"y");
    close(h, f);
    assert_eq!(
        events(h, fd),
        vec![e(wd, IN_CREATE, 0, "a"), e(wd, IN_OPEN, 0, "a"), e(wd, IN_MODIFY, 0, "a"), e(wd, IN_CLOSE_WRITE, 0, "a")]
    );
    rename2(h, &format!("{dir}/a"), &format!("{dir}/b"), 0);
    let evs = events(h, fd);
    let c = moved_pair(&evs);
    assert_eq!(evs, vec![e(wd, IN_MOVED_FROM, c, "a"), e(wd, IN_MOVED_TO, c, "b")]);
    mkdir(h, &format!("{dir}/sub"));
    unlink(h, &format!("{dir}/sub"), AT_REMOVEDIR);
    unlink(h, &format!("{dir}/b"), 0);
    assert_eq!(
        events(h, fd),
        vec![e(wd, IN_CREATE | IN_ISDIR, 0, "sub"), e(wd, IN_DELETE | IN_ISDIR, 0, "sub"), e(wd, IN_DELETE, 0, "b")]
    );
}

#[test]
fn a_watched_overlay_directory_sees_its_children_come_and_go() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/w");
    directory_lifecycle(&mut h, "/w");
}

#[test]
fn a_watched_bind_mounted_directory_sees_its_children_come_and_go() {
    let (mut h, dir) = bind_harness("dir");
    mkdir(&mut h, "/mnt/w");
    directory_lifecycle(&mut h, "/mnt/w");
    let _ = std::fs::remove_dir_all(dir);
}

/// A watch on file `path` (in watched directory `dir`): attribute and content changes, a
/// rename it follows, and its deletion.
fn watched_file(h: &mut SyscallHarness, dir: &str) {
    let path = format!("{dir}/f");
    touch(h, &path);
    let fd = init(h);
    let fw = watch(h, fd, &path, IN_ALL_EVENTS);
    let p = h.alloc_cstr(&path);
    assert_eq!(h.call(|c| sys_fchmodat(c, AT_FDCWD, p, 0o600, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_truncate(c, p, 3)), SyscallOutcome::ok(0));
    let r = open(h, &path, O_RDONLY);
    let buf = h.alloc(16);
    assert_eq!(h.call(|c| sys_pread64(c, r, buf, 16, 0)), SyscallOutcome::ok(3));
    close(h, r);
    assert_eq!(
        events(h, fd),
        vec![e(fw, IN_ATTRIB, 0, ""), e(fw, IN_MODIFY, 0, ""), e(fw, IN_OPEN, 0, ""), e(fw, IN_ACCESS, 0, ""), e(fw, IN_CLOSE_NOWRITE, 0, "")]
    );
    let dw = watch(h, fd, dir, IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE);
    let moved = format!("{dir}/g");
    rename2(h, &path, &moved, 0);
    let evs = events(h, fd);
    let c = moved_pair(&evs);
    assert_eq!(evs, vec![e(dw, IN_MOVED_FROM, c, "f"), e(dw, IN_MOVED_TO, c, "g"), e(fw, IN_MOVE_SELF, 0, "")]);
    // The watch followed the file: a write under its new name reaches it.
    let w = open(h, &moved, O_WRONLY | O_TRUNC);
    close(h, w);
    assert_eq!(events(h, fd), vec![e(fw, IN_MODIFY, 0, ""), e(fw, IN_OPEN, 0, ""), e(fw, IN_CLOSE_WRITE, 0, "")]);
    unlink(h, &moved, 0);
    assert_eq!(
        events(h, fd),
        vec![e(fw, IN_ATTRIB, 0, ""), e(dw, IN_DELETE, 0, "g"), e(fw, IN_DELETE_SELF, 0, ""), e(fw, IN_IGNORED, 0, "")]
    );
}

#[test]
fn a_watched_overlay_file_reports_changes_follows_a_rename_and_goes_with_its_deletion() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/w");
    watched_file(&mut h, "/w");
    assert!(h.kernel.inotify.path_is_dir("/w"));
}

#[test]
fn a_watched_bind_mounted_file_reports_changes_follows_a_rename_and_goes_with_its_deletion() {
    let (mut h, dir) = bind_harness("file");
    mkdir(&mut h, "/mnt/w");
    watched_file(&mut h, "/mnt/w");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn moves_between_directories_share_a_cookie_and_a_watched_directory_moves_itself() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/a");
    mkdir(&mut h, "/b");
    mkdir(&mut h, "/a/sub");
    let fd = init(&mut h);
    let wa = watch(&mut h, fd, "/a", IN_ALL_EVENTS);
    let wb = watch(&mut h, fd, "/b", IN_ALL_EVENTS);
    let ws = watch(&mut h, fd, "/a/sub", IN_ALL_EVENTS);
    rename2(&mut h, "/a/sub", "/b/dir", 0);
    let evs = events(&mut h, fd);
    let c = moved_pair(&evs);
    let d = IN_ISDIR;
    assert_eq!(evs, vec![e(wa, IN_MOVED_FROM | d, c, "sub"), e(wb, IN_MOVED_TO | d, c, "dir"), e(ws, IN_MOVE_SELF | d, 0, "")]);
    touch(&mut h, "/b/dir/x");
    let evs = events(&mut h, fd);
    assert_eq!(evs.first(), Some(&e(ws, IN_CREATE, 0, "x")));
    // A second move gets a new cookie.
    rename2(&mut h, "/b/dir/x", "/a/x", 0);
    let evs = events(&mut h, fd);
    assert_ne!(moved_pair(&evs), c);
}

#[test]
fn a_rename_over_a_watched_file_ends_its_watch() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/w");
    touch(&mut h, "/w/src");
    touch(&mut h, "/w/dst");
    let fd = init(&mut h);
    let ws = watch(&mut h, fd, "/w/src", IN_ALL_EVENTS);
    let wd = watch(&mut h, fd, "/w/dst", IN_ALL_EVENTS);
    rename2(&mut h, "/w/src", "/w/dst", 0);
    assert_eq!(
        events(&mut h, fd),
        vec![e(wd, IN_ATTRIB, 0, ""), e(ws, IN_MOVE_SELF, 0, ""), e(wd, IN_DELETE_SELF, 0, ""), e(wd, IN_IGNORED, 0, "")]
    );
    rename2(&mut h, "/w/dst", "/w/dst", 0);
    assert!(events(&mut h, fd).is_empty());
}

#[test]
fn an_exchange_moves_both_names() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/w");
    touch(&mut h, "/w/f");
    mkdir(&mut h, "/w/d");
    let fd = init(&mut h);
    let dir = watch(&mut h, fd, "/w", IN_MOVED_FROM | IN_MOVED_TO);
    let wf = watch(&mut h, fd, "/w/f", IN_MOVE_SELF);
    rename2(&mut h, "/w/f", "/w/d", RENAME_EXCHANGE);
    let evs = events(&mut h, fd);
    let names: Vec<(u32, &str)> = evs.iter().filter(|x| x.0 == dir).map(|x| (x.1, x.3.as_str())).collect();
    assert_eq!(names, vec![(IN_MOVED_FROM, "f"), (IN_MOVED_TO, "d"), (IN_MOVED_FROM | IN_ISDIR, "d"), (IN_MOVED_TO | IN_ISDIR, "f")]);
    assert!(evs.contains(&e(wf, IN_MOVE_SELF, 0, "")));
}

#[test]
fn hard_links_share_one_watch_and_only_the_last_unlink_deletes() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/w");
    touch(&mut h, "/w/a");
    let fd = init(&mut h);
    let dw = watch(&mut h, fd, "/w", IN_CREATE | IN_DELETE);
    let fw = watch(&mut h, fd, "/w/a", IN_ALL_EVENTS);
    let (a, b) = (h.alloc_cstr("/w/a"), h.alloc_cstr("/w/b"));
    assert_eq!(h.call(|c| sys_linkat(c, AT_FDCWD, a, AT_FDCWD, b, 0)), SyscallOutcome::ok(0));
    assert_eq!(events(&mut h, fd), vec![e(fw, IN_ATTRIB, 0, ""), e(dw, IN_CREATE, 0, "b")]);
    // A write through the other name is a write to the watched inode.
    let w = open(&mut h, "/w/b", O_RDWR);
    write(&mut h, w, b"z");
    close(&mut h, w);
    assert_eq!(events(&mut h, fd), vec![e(fw, IN_OPEN, 0, ""), e(fw, IN_MODIFY, 0, ""), e(fw, IN_CLOSE_WRITE, 0, "")]);
    unlink(&mut h, "/w/a", 0);
    assert_eq!(events(&mut h, fd), vec![e(fw, IN_ATTRIB, 0, ""), e(dw, IN_DELETE, 0, "a")]);
    unlink(&mut h, "/w/b", 0);
    assert_eq!(
        events(&mut h, fd),
        vec![e(fw, IN_ATTRIB, 0, ""), e(dw, IN_DELETE, 0, "b"), e(fw, IN_DELETE_SELF, 0, ""), e(fw, IN_IGNORED, 0, "")]
    );
}

#[test]
fn deleting_a_watched_directory_ends_its_watch() {
    let mut h = SyscallHarness::new();
    mkdir(&mut h, "/w");
    mkdir(&mut h, "/w/d");
    let fd = init(&mut h);
    let wd = watch(&mut h, fd, "/w/d", IN_ALL_EVENTS);
    unlink(&mut h, "/w/d", AT_REMOVEDIR);
    assert_eq!(events(&mut h, fd), vec![e(wd, IN_DELETE_SELF | IN_ISDIR, 0, ""), e(wd, IN_IGNORED, 0, "")]);
    assert!(!h.kernel.inotify.has_watches());
}

#[test]
fn nothing_is_reported_while_nothing_is_watched() {
    let mut h = SyscallHarness::new();
    let fd = init(&mut h);
    mkdir(&mut h, "/w");
    touch(&mut h, "/w/a");
    assert!(events(&mut h, fd).is_empty());
    let wd = watch(&mut h, fd, "/w", IN_CREATE);
    touch(&mut h, "/w/a");
    touch(&mut h, "/w/b");
    assert_eq!(events(&mut h, fd), vec![e(wd, IN_CREATE, 0, "b")]);
}
