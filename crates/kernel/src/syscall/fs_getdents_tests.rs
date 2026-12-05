//! `getdents64` pages from a snapshot of the directory: removing each entry as it is read
//! (`rm -rf`) sees every entry, in the overlay and in a bind mount alike, and `lseek` to a
//! returned `d_off` resumes there.

#![allow(clippy::panic)]

use wasmos_abi::linux::{AT_FDCWD, AT_REMOVEDIR, O_CREAT, O_DIRECTORY, O_RDONLY, O_WRONLY};

use super::open_rename_tests::{bind_harness, close, open};
use super::*;
use crate::mem::GuestMem;
use crate::syscall::SyscallHarness;
use crate::syscall::io::sys_lseek;

const FILES: usize = 300;

/// One `getdents64` call on `fd` into a small buffer: each entry's name and `d_off`.
fn read_page(h: &mut SyscallHarness, fd: i32, buf: u64) -> Vec<(String, i64)> {
    let n = match h.call(|c| sys_getdents64(c, fd, buf, 512)) {
        SyscallOutcome::Done(n) => usize::try_from(n).unwrap_or(0),
        other => panic!("getdents64: {other:?}"),
    };
    let bytes = h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default();
    let mut out = Vec::new();
    let mut at = 0_usize;
    while let Some(rec) = bytes.get(at..) {
        let (Some(off), Some(len)) = (rec.get(8..16), rec.get(16..18)) else { break };
        let off = i64::from_le_bytes(off.try_into().unwrap_or([0; 8]));
        let len = usize::from(u16::from_le_bytes(len.try_into().unwrap_or([0; 2])));
        let name = rec.get(19..len).unwrap_or(&[]).split(|&b| b == 0).next().unwrap_or(&[]);
        out.push((String::from_utf8_lossy(name).into_owned(), off));
        at = at.saturating_add(len.max(1));
    }
    out
}

fn create_files(h: &mut SyscallHarness, dir: &str) {
    for i in 0..FILES {
        let fd = open(h, &format!("{dir}/file-{i:04}-of-a-directory-long-enough-to-page"), O_CREAT | O_WRONLY);
        close(h, fd);
    }
}

/// Lists `dir` once, unlinking each entry as it comes, and returns how many it unlinked.
fn remove_while_listing(h: &mut SyscallHarness, dir: &str) -> usize {
    let fd = open(h, dir, O_RDONLY | O_DIRECTORY);
    let (buf, name_buf) = (h.alloc(512), h.alloc(256));
    let mut removed = 0_usize;
    loop {
        let page = read_page(h, fd, buf);
        if page.is_empty() {
            break;
        }
        for (name, _) in page.into_iter().filter(|(n, _)| n != "." && n != "..") {
            let path = format!("{dir}/{name}\0");
            assert_eq!(h.mem.copy_out(name_buf, path.as_bytes()), Ok(()));
            assert_eq!(h.call(|c| sys_unlinkat(c, AT_FDCWD, name_buf, 0)), SyscallOutcome::ok(0), "{name}");
            removed = removed.saturating_add(1);
        }
    }
    close(h, fd);
    removed
}

fn rmdir(h: &mut SyscallHarness, dir: &str) -> SyscallOutcome {
    let p = h.alloc_cstr(dir);
    h.call(|c| sys_unlinkat(c, AT_FDCWD, p, AT_REMOVEDIR))
}

#[test]
fn removing_entries_while_listing_an_overlay_directory_sees_them_all() {
    let mut h = SyscallHarness::new();
    let p = h.alloc_cstr("/d");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
    create_files(&mut h, "/d");
    assert_eq!(remove_while_listing(&mut h, "/d"), FILES);
    assert_eq!(rmdir(&mut h, "/d"), SyscallOutcome::ok(0));
}

#[test]
fn removing_entries_while_listing_a_bind_mounted_directory_sees_them_all() {
    let (mut h, host) = bind_harness("getdents-rm");
    let p = h.alloc_cstr("/mnt/d");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
    create_files(&mut h, "/mnt/d");
    assert_eq!(remove_while_listing(&mut h, "/mnt/d"), FILES);
    assert_eq!(rmdir(&mut h, "/mnt/d"), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.budget.used(), 0, "a closed listing keeps no charge");
    let _ = std::fs::remove_dir_all(host);
}

#[test]
fn seeking_to_a_returned_offset_resumes_there_and_rewinding_lists_afresh() {
    let mut h = SyscallHarness::new();
    let p = h.alloc_cstr("/d");
    assert_eq!(h.call(|c| sys_mkdirat(c, AT_FDCWD, p, 0o755)), SyscallOutcome::ok(0));
    create_files(&mut h, "/d");
    let fd = open(&mut h, "/d", O_RDONLY | O_DIRECTORY);
    let buf = h.alloc(512);
    let first = read_page(&mut h, fd, buf);
    let (Some((_, mark)), Some((after_mark, _))) = (first.get(2), first.get(3)) else {
        panic!("short first page: {first:?}");
    };
    let (mark, after_mark) = (*mark, after_mark.clone());
    let _ = read_page(&mut h, fd, buf);
    let at = u64::try_from(mark).unwrap_or(0);
    assert_eq!(h.call(|c| sys_lseek(c, fd, at, 0)), SyscallOutcome::ok(mark));
    assert_eq!(read_page(&mut h, fd, buf).first().map(|(n, _)| n.clone()), Some(after_mark));

    let late = open(&mut h, "/d/late", O_CREAT | O_WRONLY);
    close(&mut h, late);
    let mut names = Vec::new();
    assert_eq!(h.call(|c| sys_lseek(c, fd, 0, 0)), SyscallOutcome::ok(0));
    loop {
        let page = read_page(&mut h, fd, buf);
        if page.is_empty() {
            break;
        }
        names.extend(page.into_iter().map(|(n, _)| n));
    }
    assert_eq!(names.len(), FILES.saturating_add(3));
    assert!(names.iter().any(|n| n == "late"));
    close(&mut h, fd);
}
