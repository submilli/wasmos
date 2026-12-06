//! `openat2`: `struct open_how` checks and the `RESOLVE_*` flags on the in-memory filesystems
//! and across host bind mounts.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_NOFOLLOW, O_PATH, O_RDONLY, O_RDWR, O_TMPFILE,
    O_WRONLY, RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS,
    RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
};

use super::fs::{sys_mkdirat, sys_openat, sys_openat2, sys_symlinkat};
use super::io::{sys_close, sys_read, sys_write};
use super::{SyscallHarness, SyscallOutcome};
use crate::mem::GuestMem;

const B: u64 = RESOLVE_BENEATH;

fn openat2_sized(h: &mut SyscallHarness, dirfd: i32, path: &str, how: [u64; 3], size: u64) -> Result<i32, Errno> {
    let p = h.alloc_cstr(path);
    let ptr = h.alloc(64);
    let mut raw = vec![0_u8; 64];
    for (i, w) in how.iter().enumerate() {
        let at = i.saturating_mul(8);
        if let Some(dst) = raw.get_mut(at..at.saturating_add(8)) {
            dst.copy_from_slice(&w.to_le_bytes());
        }
    }
    assert!(h.mem.write_bytes(ptr, &raw).is_ok());
    match h.call(|c| sys_openat2(c, dirfd, p, ptr, size)) {
        SyscallOutcome::Done(n) if n >= 0 => Ok(i32::try_from(n).unwrap_or(-1)),
        SyscallOutcome::Done(n) => Err(Errno::from_raw(i32::try_from(n.saturating_neg()).unwrap_or(0)).unwrap_or(Errno::Eio)),
        other => panic!("openat2 {path}: {other:?}"),
    }
}

fn openat2(h: &mut SyscallHarness, dirfd: i32, path: &str, flags: i32, resolve: u64) -> Result<i32, Errno> {
    let flags = u64::try_from(flags).unwrap_or(0);
    let mode = if flags & u64::try_from(O_CREAT).unwrap_or(0) != 0 { 0o644 } else { 0 };
    openat2_sized(h, dirfd, path, [flags, mode, resolve], 24)
}

/// Opens `path` under `dirfd` with `resolve`, reads it and closes it.
fn read_via(h: &mut SyscallHarness, dirfd: i32, path: &str, resolve: u64) -> Result<String, Errno> {
    let fd = openat2(h, dirfd, path, O_RDONLY, resolve)?;
    let buf = h.alloc(256);
    let n = match h.call(|c| sys_read(c, fd, buf, 256)) {
        SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
        other => panic!("read: {other:?}"),
    };
    let _ = h.call(|c| sys_close(c, fd));
    Ok(String::from_utf8_lossy(&h.mem.read_bytes(buf, n).unwrap_or_default()).into_owned())
}

fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    match h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644)) {
        SyscallOutcome::Done(n) if n >= 0 => i32::try_from(n).unwrap_or(-1),
        other => panic!("open {path}: {other:?}"),
    }
}

fn write_file(h: &mut SyscallHarness, path: &str, text: &str) {
    let fd = open(h, path, O_CREAT | O_WRONLY);
    let buf = h.alloc_cstr(text);
    let len = u64::try_from(text.len()).unwrap_or(0);
    assert_eq!(h.call(|c| sys_write(c, fd, buf, len)), SyscallOutcome::ok(i64::try_from(len).unwrap_or(0)));
    let _ = h.call(|c| sys_close(c, fd));
}

fn mkdir(h: &mut SyscallHarness, path: &str) {
    let p = h.alloc_cstr(path);
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0), "{path}");
}

fn symlink(h: &mut SyscallHarness, target: &str, link: &str) {
    let (t, l) = (h.alloc_cstr(target), h.alloc_cstr(link));
    assert_eq!(h.call(|c| sys_symlinkat(c, t, AT_FDCWD, l)), SyscallOutcome::ok(0), "{link}");
}

#[test]
fn open_how_size_flags_and_mode_are_checked_as_linux_does() {
    let mut h = SyscallHarness::new();
    write_file(&mut h, "/tmp/f", "x");
    let rd = [0, 0, 0];
    assert_eq!(openat2_sized(&mut h, AT_FDCWD, "/tmp/f", rd, 16), Err(Errno::Einval));
    assert!(openat2_sized(&mut h, AT_FDCWD, "/tmp/f", rd, 32).is_ok(), "a larger zero-padded struct");
    assert_eq!(openat2_sized(&mut h, AT_FDCWD, "/tmp/f", rd, 8192), Err(Errno::E2big));
    // A nonzero byte past the known fields: write one into the padding.
    let p = h.alloc_cstr("/tmp/f");
    let how = h.alloc(32);
    assert!(h.mem.write_bytes(how, &[0; 32]).is_ok() && h.mem.write_bytes(how.saturating_add(31), &[1]).is_ok());
    assert_eq!(h.call(|c| sys_openat2(c, AT_FDCWD, p, how, 32)), SyscallOutcome::err(Errno::E2big));

    let bad = |flags: u64, mode: u64, resolve: u64| [flags, mode, resolve];
    let creat = u64::try_from(O_CREAT).unwrap_or(0);
    for (how, want) in [
        (bad(1 << 40, 0, 0), Errno::Einval),
        (bad(0o40_000_000, 0, 0), Errno::Einval),
        (bad(0, 0, 0x40), Errno::Einval),
        (bad(0, 0o644, 0), Errno::Einval),
        (bad(creat, 0o10_000, 0), Errno::Einval),
        (bad(0, 0, RESOLVE_BENEATH | RESOLVE_IN_ROOT), Errno::Einval),
        (bad(u64::try_from(O_PATH | O_RDWR).unwrap_or(0), 0, 0), Errno::Einval),
        (bad(u64::try_from(O_CREAT | O_DIRECTORY).unwrap_or(0), 0, 0), Errno::Einval),
        (bad(0, 0, RESOLVE_CACHED), Errno::Eagain),
        (bad(u64::try_from(O_TMPFILE | O_RDWR).unwrap_or(0), 0o600, 0), Errno::Eopnotsupp),
    ] {
        assert_eq!(openat2_sized(&mut h, AT_FDCWD, "/tmp", how, 24), Err(want), "{how:?}");
    }
    // Plain openat2 opens as openat does; O_PATH gives a descriptor of the directory.
    assert!(openat2(&mut h, AT_FDCWD, "/tmp/f", O_RDONLY | O_CLOEXEC, 0).is_ok());
    assert!(openat2(&mut h, AT_FDCWD, ".", O_PATH | O_DIRECTORY | O_CLOEXEC, B | RESOLVE_NO_MAGICLINKS).is_ok());
}

/// `/tmp/r` holding `a/file`, links that stay inside and links that leave.
fn tree(h: &mut SyscallHarness) -> i32 {
    mkdir(h, "/tmp/r");
    mkdir(h, "/tmp/r/a");
    write_file(h, "/tmp/r/a/file", "inside");
    write_file(h, "/tmp/outside", "outside");
    symlink(h, "a/file", "/tmp/r/rel");
    symlink(h, "../a", "/tmp/r/a/up");
    symlink(h, "../outside", "/tmp/r/out");
    symlink(h, "/tmp/r/a/file", "/tmp/r/abs");
    symlink(h, "/a/file", "/tmp/r/rooted");
    open(h, "/tmp/r", O_RDONLY | O_DIRECTORY)
}

#[test]
fn beneath_refuses_every_way_out_of_the_directory() {
    let mut h = SyscallHarness::new();
    let r = tree(&mut h);
    assert_eq!(read_via(&mut h, r, "a/file", B).as_deref(), Ok("inside"));
    assert_eq!(read_via(&mut h, r, "rel", B).as_deref(), Ok("inside"));
    assert_eq!(read_via(&mut h, r, "a/up/file", B).as_deref(), Ok("inside"));
    assert_eq!(read_via(&mut h, r, "a/../a/file", B).as_deref(), Ok("inside"));
    for path in ["..", "../outside", "../r/a/file", "out", "abs", "/tmp/r/a/file"] {
        assert_eq!(read_via(&mut h, r, path, B), Err(Errno::Exdev), "{path}");
    }
    assert!(openat2(&mut h, r, ".", O_RDONLY | O_DIRECTORY, B).is_ok());
    assert!(openat2(&mut h, r, "a/new", O_CREAT | O_WRONLY, B).is_ok());
    assert_eq!(openat2(&mut h, r, "../new", O_CREAT | O_WRONLY, B), Err(Errno::Exdev));
    // Without the flag the same paths resolve.
    assert_eq!(read_via(&mut h, r, "out", 0).as_deref(), Ok("outside"));
}

#[test]
fn in_root_treats_the_directory_as_slash() {
    let mut h = SyscallHarness::new();
    let r = tree(&mut h);
    for path in ["../a/file", "/a/file", "rooted", "../../a/up/file"] {
        assert_eq!(read_via(&mut h, r, path, RESOLVE_IN_ROOT).as_deref(), Ok("inside"), "{path}");
    }
    assert_eq!(read_via(&mut h, r, "out", RESOLVE_IN_ROOT), Err(Errno::Enoent), "../outside is r/outside");
}

#[test]
fn no_symlinks_and_no_magiclinks_refuse_links_with_eloop() {
    let mut h = SyscallHarness::new();
    let r = tree(&mut h);
    assert_eq!(read_via(&mut h, r, "rel", RESOLVE_NO_SYMLINKS), Err(Errno::Eloop));
    assert_eq!(read_via(&mut h, r, "a/up/file", B | RESOLVE_NO_SYMLINKS), Err(Errno::Eloop));
    assert_eq!(read_via(&mut h, r, "a/file", B | RESOLVE_NO_SYMLINKS).as_deref(), Ok("inside"));
    assert_eq!(openat2(&mut h, r, "rel", O_RDONLY | O_NOFOLLOW, RESOLVE_NO_SYMLINKS), Err(Errno::Eloop));

    let f = open(&mut h, "/tmp/r/a/file", O_RDONLY);
    let link = format!("/proc/self/fd/{f}");
    assert_eq!(read_via(&mut h, AT_FDCWD, &link, RESOLVE_NO_MAGICLINKS), Err(Errno::Eloop));
    assert_eq!(read_via(&mut h, AT_FDCWD, "/proc/self/cwd", RESOLVE_NO_MAGICLINKS), Err(Errno::Eloop));
    assert!(read_via(&mut h, AT_FDCWD, "/proc/self/status", RESOLVE_NO_MAGICLINKS).is_ok(), "self is no magic link");
    assert_eq!(read_via(&mut h, AT_FDCWD, &link, 0).as_deref(), Ok("inside"));
    let proc_dir = open(&mut h, "/proc", O_RDONLY | O_DIRECTORY);
    assert_eq!(read_via(&mut h, proc_dir, &format!("self/fd/{f}"), B), Err(Errno::Exdev));
    assert!(read_via(&mut h, proc_dir, "self/status", B).is_ok());
}

#[test]
fn no_xdev_refuses_to_cross_a_mount() {
    let mut h = SyscallHarness::new();
    let root = open(&mut h, "/", O_RDONLY | O_DIRECTORY);
    assert_eq!(read_via(&mut h, root, "proc/self/status", RESOLVE_NO_XDEV), Err(Errno::Exdev));
    assert_eq!(read_via(&mut h, AT_FDCWD, "/dev/null", RESOLVE_NO_XDEV), Err(Errno::Exdev));
    let proc_dir = open(&mut h, "/proc", O_RDONLY | O_DIRECTORY);
    assert!(read_via(&mut h, proc_dir, "self/status", RESOLVE_NO_XDEV).is_ok());
    assert_eq!(read_via(&mut h, proc_dir, "../etc", RESOLVE_NO_XDEV), Err(Errno::Exdev));
}

#[test]
fn resolve_flags_hold_inside_and_between_host_bind_mounts() {
    let dir = std::env::temp_dir().join(format!("wasmos-openat2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = std::fs::create_dir_all(dir.join("w/actual")).is_ok()
        && std::fs::create_dir_all(dir.join("w/sub")).is_ok()
        && std::fs::write(dir.join("w/actual/file"), "payload").is_ok()
        && std::fs::write(dir.join("w/sub/s"), "nested").is_ok()
        && std::fs::write(dir.join("outside"), "secret").is_ok();
    assert!(ok);
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink as ln;
        let links = [
            ("actual", "w/alias"), ("../actual", "w/actual/up"), ("../outside", "w/escape"),
            ("/actual/file", "w/absolute"), ("../newout", "w/dangling"),
        ];
        assert!(links.iter().all(|(t, l)| ln(t, dir.join(l)).is_ok()));
    }
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_mount("/w", dir.join("w"), false);
    h.kernel.vfs.add_bind_mount("/w/sub", dir.join("w/sub"), true);
    let w = open(&mut h, "/w", O_RDONLY | O_DIRECTORY);
    for path in ["actual/file", "alias/file", "actual/up/file", "alias/../actual/file"] {
        assert_eq!(read_via(&mut h, w, path, B | RESOLVE_NO_MAGICLINKS).as_deref(), Ok("payload"), "{path}");
    }
    for path in ["..", "../w/actual/file", "escape", "absolute", "/w/actual/file", "alias/../../x"] {
        assert_eq!(read_via(&mut h, w, path, B | RESOLVE_NO_MAGICLINKS), Err(Errno::Exdev), "{path}");
    }
    assert_eq!(openat2(&mut h, w, "dangling", O_CREAT | O_WRONLY, B), Err(Errno::Exdev));
    assert!(openat2(&mut h, w, "actual/new", O_CREAT | O_WRONLY, B).is_ok());
    assert!(dir.join("w/actual/new").exists() && !dir.join("newout").exists());

    assert_eq!(read_via(&mut h, w, "absolute", RESOLVE_IN_ROOT).as_deref(), Ok("payload"));
    assert_eq!(read_via(&mut h, w, "../actual/file", RESOLVE_IN_ROOT).as_deref(), Ok("payload"));
    assert_eq!(read_via(&mut h, w, "alias/file", B | RESOLVE_NO_SYMLINKS), Err(Errno::Eloop));
    assert_eq!(read_via(&mut h, w, "actual/file", B | RESOLVE_NO_SYMLINKS).as_deref(), Ok("payload"));

    assert_eq!(read_via(&mut h, w, "sub/s", B).as_deref(), Ok("nested"));
    assert_eq!(read_via(&mut h, w, "sub/s", RESOLVE_NO_XDEV), Err(Errno::Exdev));
    assert_eq!(read_via(&mut h, w, "..", RESOLVE_NO_XDEV), Err(Errno::Exdev));
    let sub = open(&mut h, "/w/sub", O_RDONLY | O_DIRECTORY);
    assert_eq!(read_via(&mut h, sub, "../actual/file", RESOLVE_NO_XDEV), Err(Errno::Exdev));
    assert_eq!(read_via(&mut h, sub, "../actual/file", B), Err(Errno::Exdev));
    assert_eq!(read_via(&mut h, sub, "s", B | RESOLVE_NO_XDEV).as_deref(), Ok("nested"));
    let _ = std::fs::remove_dir_all(&dir);
}
