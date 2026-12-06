//! `/proc/<pid>/fdinfo/<fd>` through syscalls: Linux's lines, a `mnt_id` that names the
//! descriptor's mount in `/proc/self/mountinfo` (the check `hidepid` detectors make), and the
//! same directory under `self`, `thread-self` and `task/<tid>`.

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AT_FDCWD, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY,
};

use super::fs::{sys_getdents64, sys_openat};
use super::io::{sys_close, sys_lseek, sys_pipe2, sys_read};
use super::{SyscallHarness, SyscallOutcome};
use crate::mem::GuestMem;

fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> Result<i32, SyscallOutcome> {
    let p = h.alloc_cstr(path);
    match h.call(|c| sys_openat(c, AT_FDCWD, p, flags, 0o644)) {
        SyscallOutcome::Done(n) if n >= 0 => Ok(i32::try_from(n).unwrap_or(-1)),
        other => Err(other),
    }
}

/// Reads all of `path` through `openat` and `read`, as a guest does.
fn read_text(h: &mut SyscallHarness, path: &str) -> Result<String, SyscallOutcome> {
    let fd = open(h, path, O_RDONLY | O_CLOEXEC)?;
    let buf = h.alloc(8192);
    let out = match h.call(|c| sys_read(c, fd, buf, 8192)) {
        SyscallOutcome::Done(n) if n >= 0 => h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default(),
        other => return Err(other),
    };
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.split_once(':').filter(|(k, _)| *k == key).map(|(_, v)| v.trim()))
}

fn fdinfo(h: &mut SyscallHarness, fd: i32) -> String {
    read_text(h, &format!("/proc/self/fdinfo/{fd}")).unwrap_or_else(|e| panic!("fdinfo {fd}: {e:?}"))
}

/// The `mountinfo` line whose mount ID is `id`, split into fields.
fn mount_line(h: &mut SyscallHarness, id: &str) -> Vec<String> {
    let info = read_text(h, "/proc/self/mountinfo").unwrap_or_default();
    info.lines()
        .map(|l| l.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .find(|f| f.first().map(String::as_str) == Some(id))
        .unwrap_or_else(|| panic!("no mount {id} in {info}"))
}

#[test]
fn proc_directory_fdinfo_names_the_proc_mount_without_hidepid() {
    let mut h = SyscallHarness::new();
    let fd = open(&mut h, "/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC).unwrap_or(-1);
    let info = fdinfo(&mut h, fd);
    let lines: Vec<&str> = info.lines().collect();
    assert_eq!(lines.first().copied(), Some("pos:\t0"), "{info}");
    assert_eq!(lines.get(1).copied(), Some(format!("flags:\t0{:o}", O_DIRECTORY | O_CLOEXEC).as_str()), "{info}");
    assert!(lines.get(2).is_some_and(|l| l.starts_with("mnt_id:\t")), "{info}");
    assert!(lines.get(3).is_some_and(|l| l.starts_with("ino:\t")), "{info}");
    // What openclaw's proc-safe checks: the mount is proc, and no option hides PIDs.
    let mnt = field(&info, "mnt_id").unwrap_or_default().to_string();
    let f = mount_line(&mut h, &mnt);
    let sep = f.iter().position(|x| x == "-").unwrap_or(usize::MAX);
    assert_eq!(f.get(4).map(String::as_str), Some("/proc"), "{f:?}");
    assert_eq!(f.get(sep.saturating_add(1)).map(String::as_str), Some("proc"), "{f:?}");
    let opts = [f.get(5).cloned().unwrap_or_default(), f.get(sep.saturating_add(3)).cloned().unwrap_or_default()];
    assert!(opts.iter().all(|o| !o.contains("hidepid")), "{f:?}");
    // The inode is the one fstat gives.
    let st = super::fs::sys_fstat;
    let buf = h.alloc(128);
    assert_eq!(h.call(|c| st(c, fd, buf)), SyscallOutcome::ok(0));
    let ino = h.mem.read_bytes(buf.saturating_add(8), 8).unwrap_or_default();
    let ino = u64::from_le_bytes(<[u8; 8]>::try_from(ino.as_slice()).unwrap_or([0; 8]));
    assert_eq!(field(&info, "ino"), Some(ino.to_string().as_str()));
}

#[test]
fn fdinfo_shows_position_flags_and_mount_of_files_pipes_and_eventfds() {
    let mut h = SyscallHarness::new();
    let f = open(&mut h, "/tmp/f", O_CREAT | O_RDWR | O_APPEND).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_lseek(c, f, 5, 0)), SyscallOutcome::ok(5));
    let info = fdinfo(&mut h, f);
    assert_eq!(field(&info, "pos"), Some("5"));
    // O_CREAT is an open-time flag and is not kept; no O_CLOEXEC on this descriptor.
    assert_eq!(field(&info, "flags"), Some(format!("0{:o}", O_RDWR | O_APPEND).as_str()));
    assert_eq!(field(&info, "mnt_id"), Some("1"));
    assert_eq!(mount_line(&mut h, "1").get(4).map(String::as_str), Some("/"));

    let fds = h.alloc(8);
    assert_eq!(h.call(|c| sys_pipe2(c, fds, O_NONBLOCK | O_CLOEXEC)), SyscallOutcome::ok(0));
    let w = i32::from_le_bytes(<[u8; 4]>::try_from(h.mem.read_bytes(fds.saturating_add(4), 4).unwrap_or_default().as_slice()).unwrap_or([0; 4]));
    let info = fdinfo(&mut h, w);
    assert_eq!(field(&info, "flags"), Some(format!("0{:o}", O_WRONLY | O_NONBLOCK | O_CLOEXEC).as_str()));
    assert_eq!(field(&info, "mnt_id"), Some(crate::vfs::mounts::PIPEFS_MOUNT_ID.to_string().as_str()));

    let efd = match h.call(|c| super::poll::sys_eventfd2(c, 3, 0)) {
        SyscallOutcome::Done(n) => i32::try_from(n).unwrap_or(-1),
        other => panic!("eventfd: {other:?}"),
    };
    assert!(fdinfo(&mut h, efd).ends_with("eventfd-count:                3\n"));
    let null = open(&mut h, "/dev/null", O_WRONLY).unwrap_or(-1);
    assert_eq!(field(&fdinfo(&mut h, null), "mnt_id"), Some("3"));
}

#[test]
fn fdinfo_of_a_bind_mounted_file_names_the_bind_mount() {
    let dir = std::env::temp_dir().join(format!("wasmos-fdinfo-bind-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(dir.join("sub")).is_ok());
    assert!(std::fs::write(dir.join("sub/f"), b"x").is_ok());
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_mount("/w", dir.clone(), false);
    h.kernel.vfs.add_bind_mount("/w/sub", dir.join("sub"), true);
    let a = open(&mut h, "/w", O_RDONLY | O_DIRECTORY).unwrap_or(-1);
    let b = open(&mut h, "/w/sub/f", O_RDONLY).unwrap_or(-1);
    let (ia, ib) = (fdinfo(&mut h, a), fdinfo(&mut h, b));
    let (ma, mb) = (field(&ia, "mnt_id").unwrap_or_default(), field(&ib, "mnt_id").unwrap_or_default());
    let (la, lb) = (mount_line(&mut h, ma), mount_line(&mut h, mb));
    assert_eq!((la.get(4).map(String::as_str), la.get(5).map(String::as_str)), (Some("/w"), Some("rw")));
    assert_eq!((lb.get(4).map(String::as_str), lb.get(5).map(String::as_str)), (Some("/w/sub"), Some("ro")));
    assert_eq!(lb.get(1).map(String::as_str), Some(ma), "the nested mount's parent");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let host_ino = std::fs::metadata(dir.join("sub/f")).map(|m| m.ino()).unwrap_or(0);
        assert_eq!(field(&ib, "ino"), Some(host_ino.to_string().as_str()));
    }
    let mounts = read_text(&mut h, "/proc/mounts").unwrap_or_default();
    assert!(mounts.contains("hostfs /w/sub hostfs ro 0 0"), "{mounts}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Names in the directory `path`, from `getdents64`.
fn list(h: &mut SyscallHarness, path: &str) -> Vec<String> {
    let fd = open(h, path, O_RDONLY | O_DIRECTORY).unwrap_or_else(|e| panic!("open {path}: {e:?}"));
    let buf = h.alloc(4096);
    let n = match h.call(|c| sys_getdents64(c, fd, buf, 4096)) {
        SyscallOutcome::Done(n) => u64::try_from(n).unwrap_or(0),
        other => panic!("getdents64: {other:?}"),
    };
    let raw = h.mem.read_bytes(buf, n).unwrap_or_default();
    let mut names = Vec::new();
    let mut off = 0_usize;
    while let Some(rec) = raw.get(off..) {
        let reclen = rec.get(16..18).and_then(|b| <[u8; 2]>::try_from(b).ok()).map_or(0, |b| usize::from(u16::from_le_bytes(b)));
        if reclen == 0 {
            break;
        }
        let name = rec.get(19..reclen).unwrap_or(&[]);
        let name = name.split(|&c| c == 0).next().unwrap_or(&[]);
        names.push(String::from_utf8_lossy(name).into_owned());
        off = off.saturating_add(reclen);
    }
    assert_eq!(h.call(|c| sys_close(c, fd)), SyscallOutcome::ok(0));
    names.retain(|n| n != "." && n != ".." && n.parse::<i32>().is_ok_and(|v| v != fd));
    names.sort();
    names
}

#[test]
fn fdinfo_lists_like_fd_under_self_thread_self_and_task() {
    let mut h = SyscallHarness::new();
    let _ = open(&mut h, "/tmp/a", O_CREAT | O_RDWR);
    let _ = open(&mut h, "/proc", O_RDONLY | O_DIRECTORY);
    let (pid, tid) = (h.pid, h.tid);
    let fd_names = list(&mut h, "/proc/self/fd");
    assert!(!fd_names.is_empty());
    for dir in [
        "/proc/self/fdinfo".to_string(),
        "/proc/thread-self/fdinfo".to_string(),
        format!("/proc/{pid}/fdinfo"),
        format!("/proc/{pid}/task/{tid}/fdinfo"),
    ] {
        assert_eq!(list(&mut h, &dir), fd_names, "{dir}");
    }
    let via_task = read_text(&mut h, &format!("/proc/{pid}/task/{tid}/fdinfo/3")).unwrap_or_default();
    assert_eq!(via_task, read_text(&mut h, "/proc/thread-self/fdinfo/3").unwrap_or_default());
    assert!(via_task.starts_with("pos:\t"));
    assert_eq!(read_text(&mut h, "/proc/self/fdinfo/999").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));
    assert_eq!(read_text(&mut h, "/proc/self/fdinfo/x").map(|_| ()), Err(SyscallOutcome::err(Errno::Enoent)));
}
