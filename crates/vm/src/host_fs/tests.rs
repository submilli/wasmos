//! The host implementation on a real temporary directory: an operation never leaves the
//! directory its handle is of, a handle is of the file whatever its name does, and the
//! never-shrink rule for mapped files (`docs/arch.md` I10, §11.5, §12.5).

#![allow(clippy::panic)]

#[path = "tests_mode.rs"]
mod mode;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_kernel::vfs::{BindRoot, HostAccess, HostDir, HostEntryKind, HostFile, RenameMode};

use super::{open_mount, portable};

pub(super) fn tmp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wasmos-hostfs-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::canonicalize(&dir).unwrap_or_else(|e| panic!("canonicalize: {e}"))
}

pub(super) fn root(path: &Path) -> Arc<dyn HostDir> {
    match open_mount(path) {
        Ok(BindRoot::Dir(dir)) => dir,
        other => panic!("not a directory mount: {:?}", other.map(|_| ())),
    }
}

pub(super) fn open(dir: &Arc<dyn HostDir>, name: &str, access: HostAccess) -> Arc<dyn HostFile> {
    dir.open_file(name, access).unwrap_or_else(|e| panic!("open {name}: {e:?}"))
}

fn kind(dir: &Arc<dyn HostDir>, name: &str) -> Result<HostEntryKind, Errno> {
    dir.lookup(name).map(|m| m.kind)
}

fn names(dir: &Arc<dyn HostDir>) -> Vec<(String, HostEntryKind)> {
    let mut out = Vec::new();
    let listed = dir.read_dir(&mut |name, kind| {
        out.push((name.to_string(), kind));
        true
    });
    assert_eq!(listed, Ok(()));
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn a_name_is_one_component_and_a_symbolic_link_is_never_followed() {
    let d = tmp("contain");
    let outside = tmp("contain-outside");
    fs::write(outside.join("secret"), b"host").unwrap_or_else(|e| panic!("write: {e}"));
    fs::create_dir(d.join("sub")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::os::unix::fs::symlink(&outside, d.join("out")).unwrap_or_else(|e| panic!("ln: {e}"));
    std::os::unix::fs::symlink(outside.join("secret"), d.join("leak"))
        .unwrap_or_else(|e| panic!("ln: {e}"));
    let dir = root(&d);

    assert_eq!(kind(&dir, "out"), Ok(HostEntryKind::Symlink));
    assert_eq!(dir.open_dir("out").map(|_| ()), Err(Errno::Enotdir));
    assert_eq!(dir.open_file("leak", HostAccess::READ).map(|_| ()), Err(Errno::Eloop));
    assert_eq!(dir.open_file("leak", HostAccess::READ_WRITE).map(|_| ()), Err(Errno::Eloop));
    assert_eq!(dir.set_mode_of("leak", 0o600), Err(Errno::Eopnotsupp));
    assert_eq!(dir.readlink("out"), Ok(outside.to_string_lossy().into_owned()));
    for bad in ["", ".", "..", "sub/..", "out/secret", "/etc", "a\0b"] {
        assert_eq!(dir.lookup(bad).map(|_| ()), Err(Errno::Einval), "{bad:?}");
        assert_eq!(dir.open_dir(bad).map(|_| ()), Err(Errno::Einval), "{bad:?}");
        assert_eq!(dir.open_file(bad, HostAccess::READ).map(|_| ()), Err(Errno::Einval));
        assert_eq!(dir.create_file(bad, 0o644, HostAccess::WRITE).map(|_| ()), Err(Errno::Einval));
        assert_eq!(dir.unlink(bad, false), Err(Errno::Einval), "{bad:?}");
        assert_eq!(dir.mkdir(bad, 0o755), Err(Errno::Einval), "{bad:?}");
    }
    // Creating over a link does not create what it points to.
    std::os::unix::fs::symlink(outside.join("made"), d.join("dangling"))
        .unwrap_or_else(|e| panic!("ln: {e}"));
    let made = dir.create_file("dangling", 0o644, HostAccess::WRITE).map(|_| ());
    assert_eq!(made, Err(Errno::Eexist));
    assert!(!outside.join("made").exists());
    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn a_directory_swapped_for_a_link_does_not_move_its_handle() {
    let d = tmp("swap");
    let outside = tmp("swap-outside");
    fs::create_dir(d.join("work")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let dir = root(&d);
    let work = dir.open_dir("work").unwrap_or_else(|e| panic!("open_dir: {e:?}"));
    // The host swaps the directory for a link that leads out of the mount.
    fs::rename(d.join("work"), d.join("moved")).unwrap_or_else(|e| panic!("mv: {e}"));
    std::os::unix::fs::symlink(&outside, d.join("work")).unwrap_or_else(|e| panic!("ln: {e}"));

    let file = work.create_file("f", 0o644, HostAccess::WRITE);
    let file = file.unwrap_or_else(|e| panic!("create: {e:?}"));
    assert_eq!(file.write_at(0, b"inside", false, 1 << 20), Ok((6, 6)));
    assert_eq!(fs::read(d.join("moved/f")).ok(), Some(b"inside".to_vec()));
    assert!(!outside.join("f").exists(), "nothing was made outside the mount");
    assert_eq!(dir.open_dir("work").map(|_| ()), Err(Errno::Enotdir));
    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn a_handle_is_of_the_file_whatever_its_name_does() {
    let d = tmp("handle");
    fs::write(d.join("a"), b"first").unwrap_or_else(|e| panic!("write: {e}"));
    let dir = root(&d);
    let a = open(&dir, "a", HostAccess::READ_WRITE);
    let ino = a.metadata().map(|m| m.ino);

    assert_eq!(dir.rename("a", &*dir, "b", RenameMode::Replace), Ok(()));
    fs::write(d.join("a"), b"another").unwrap_or_else(|e| panic!("write: {e}"));
    assert_eq!(a.write_at(5, b"!", false, 1 << 20), Ok((1, 6)));
    assert_eq!(fs::read(d.join("b")).ok(), Some(b"first!".to_vec()));
    assert_eq!(fs::read(d.join("a")).ok(), Some(b"another".to_vec()));

    assert_eq!(dir.unlink("b", false), Ok(()));
    assert_eq!(a.read_all(64), Ok(b"first!".to_vec()));
    assert_eq!(a.read_at(1, 3), Ok(b"irs".to_vec()));
    assert_eq!(a.metadata().map(|m| (m.ino, m.nlink)), ino.map(|i| (i, 0)));
    assert_eq!(a.set_len(2), Ok(()));
    assert_eq!(a.read_all(64), Ok(b"fi".to_vec()));
    assert_eq!(a.read_all(1), Err(Errno::Enomem));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn appends_land_at_the_end_and_positioned_writes_where_they_say() {
    let d = tmp("append");
    fs::write(d.join("log"), b"0123").unwrap_or_else(|e| panic!("write: {e}"));
    let dir = root(&d);
    let (one, two) = (open(&dir, "log", HostAccess::WRITE), open(&dir, "log", HostAccess::WRITE));
    assert_eq!(one.write_at(0, b"ab", true, 1 << 20), Ok((2, 6)));
    assert_eq!(two.write_at(0, b"cd", true, 1 << 20), Ok((2, 8)));
    // The same descriptor leaves append mode again.
    assert_eq!(one.write_at(1, b"X", false, 1 << 20), Ok((1, 2)));
    assert_eq!(one.write_at(0, b"e", true, 1 << 20), Ok((1, 9)));
    // An append of nothing still says where the end is.
    assert_eq!(one.write_at(0, b"", true, 1 << 20), Ok((0, 9)));
    assert_eq!(fs::read(d.join("log")).ok(), Some(b"0X23abcde".to_vec()));
    assert_eq!(one.write_at(0, b"zz", true, 10), Err(Errno::Enospc));
    assert_eq!(one.write_at(9, b"zz", false, 10), Err(Errno::Enospc));
    assert_eq!(one.read_at(0, 4).map(|_| ()), Err(Errno::Eio), "opened to write only");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn directories_list_create_link_and_rename_by_name() {
    let d = tmp("names");
    let dir = root(&d);
    assert_eq!(dir.mkdir("sub", 0o755), Ok(()));
    assert_eq!(dir.mkdir("sub", 0o755), Err(Errno::Eexist));
    let sub = dir.open_dir("sub").unwrap_or_else(|e| panic!("open_dir: {e:?}"));
    let f = sub.create_file("f", 0o644, HostAccess::READ_WRITE);
    assert_eq!(f.map(|f| f.write_at(0, b"x", false, 64)).ok(), Some(Ok((1, 1))));
    assert_eq!(sub.symlink("f", "l"), Ok(()));
    assert_eq!(sub.hard_link("f", &*dir, "hard"), Ok(()));
    assert_eq!(dir.lookup("hard").map(|m| m.nlink), Ok(2));
    let listed = names(&sub);
    let want = [("f", HostEntryKind::File), ("l", HostEntryKind::Symlink)];
    assert_eq!(listed, want.map(|(n, k)| (n.to_string(), k)).to_vec());
    assert_eq!(names(&dir).len(), 2);

    assert_eq!(dir.open_file("sub", HostAccess::READ).map(|_| ()), Err(Errno::Eisdir));
    assert_eq!(dir.open_dir("hard").map(|_| ()), Err(Errno::Enotdir));
    assert_eq!(dir.unlink("sub", true), Err(Errno::Enotempty));
    assert_eq!(sub.rename("f", &*dir, "hard", RenameMode::NoReplace), Err(Errno::Eexist));
    assert_eq!(sub.rename("f", &*dir, "moved", RenameMode::NoReplace), Ok(()));
    fs::write(d.join("other"), b"other").unwrap_or_else(|e| panic!("write: {e}"));
    assert_eq!(dir.rename("moved", &*dir, "other", RenameMode::Exchange), Ok(()));
    assert_eq!(fs::read(d.join("moved")).ok(), Some(b"other".to_vec()));
    assert_eq!(fs::read(d.join("other")).ok(), Some(b"x".to_vec()));
    assert_eq!(sub.unlink("l", false), Ok(()));
    assert_eq!(dir.unlink("sub", true), Ok(()));
    assert_eq!(kind(&dir, "sub"), Err(Errno::Enoent));
    // A directory of another implementation is another filesystem.
    let other = wasmos_kernel::vfs::MemHostFs::new().root();
    assert_eq!(dir.rename("moved", &*other, "x", RenameMode::Replace), Err(Errno::Exdev));
    assert_eq!(dir.hard_link("moved", &*other, "x"), Err(Errno::Exdev));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_mount_is_an_open_directory_or_a_name_in_one() {
    let d = tmp("mount");
    fs::create_dir(d.join("real")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    fs::write(d.join("real/conf"), b"k=v").unwrap_or_else(|e| panic!("write: {e}"));
    std::os::unix::fs::symlink("real", d.join("alias")).unwrap_or_else(|e| panic!("ln: {e}"));
    std::os::unix::fs::symlink("real/conf", d.join("conf-link"))
        .unwrap_or_else(|e| panic!("ln: {e}"));
    // The embedder's path is followed, once.
    let via_link = root(&d.join("alias"));
    assert_eq!(kind(&via_link, "conf"), Ok(HostEntryKind::File));
    match open_mount(&d.join("conf-link")) {
        Ok(BindRoot::File { dir, name }) => {
            assert_eq!(name, "conf");
            assert_eq!(open(&dir, &name, HostAccess::READ).read_all(64), Ok(b"k=v".to_vec()));
        }
        other => panic!("not a file mount: {:?}", other.map(|_| ())),
    }
    assert_eq!(open_mount(&d.join("missing")).map(|_| ()), Err(Errno::Enoent));
    let _ = fs::remove_dir_all(&d);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn a_mapped_file_grows_but_does_not_shrink_until_its_last_mapping_is_gone() {
    let d = tmp("shrink");
    fs::write(d.join("a"), [1_u8; 100]).unwrap_or_else(|e| panic!("write: {e}"));
    fs::write(d.join("b"), [2_u8; 100]).unwrap_or_else(|e| panic!("write: {e}"));
    let dir = root(&d);
    let (a, b) = (open(&dir, "a", HostAccess::READ_WRITE), open(&dir, "b", HostAccess::WRITE));
    let len = |name: &str| fs::metadata(d.join(name)).map_or(u64::MAX, |m| m.len());
    let map = |file: &Arc<dyn HostFile>, writable| match file.mapping(writable) {
        Ok(Some(mapping)) => mapping,
        other => panic!("a regular file can be mapped: {:?}", other.map(|_| ())),
    };

    let first = map(&a, true);
    assert!(first.writable);
    assert_eq!(a.set_len(99), Err(Errno::Etxtbsy));
    assert_eq!(a.set_len(100), Ok(()), "the same length is no shrink");
    assert_eq!(a.set_len(300), Ok(()));
    assert_eq!(len("a"), 300);
    assert_eq!(a.set_len(299), Err(Errno::Etxtbsy), "nor back to where it was");
    assert_eq!(b.set_len(10), Ok(()), "another file is not held");
    assert_eq!(len("b"), 10);

    // The file by another name, after the first was renamed: one identity, held twice.
    assert_eq!(dir.hard_link("a", &*dir, "a-link"), Ok(()));
    assert_eq!(dir.rename("a", &*dir, "a-moved", RenameMode::Replace), Ok(()));
    let link = open(&dir, "a-link", HostAccess::READ);
    let second = map(&link, true);
    assert!(!second.writable, "the descriptor was opened to read");
    assert_eq!(first.id, second.id);
    assert_eq!(map(&a, false).id, first.id, "a mapping made after the rename is of the same file");
    assert_eq!(open(&dir, "a-moved", HostAccess::WRITE).set_len(0), Err(Errno::Etxtbsy));
    drop(first);
    assert_eq!(a.set_len(0), Err(Errno::Etxtbsy), "one mapping is left");
    drop(second);
    assert_eq!(a.set_len(7), Ok(()));
    assert_eq!(len("a-link"), 7);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn the_fallback_by_path_looks_before_it_acts() {
    let d = tmp("portable");
    fs::create_dir(d.join("sub")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::os::unix::fs::symlink("sub", d.join("link")).unwrap_or_else(|e| panic!("ln: {e}"));
    let dir = portable::PathDir::open(&d).unwrap_or_else(|e| panic!("open: {e:?}"));
    assert_eq!(dir.open_dir("link").map(|_| ()), Err(Errno::Enotdir));
    assert_eq!(dir.open_file("link", HostAccess::READ).map(|_| ()), Err(Errno::Eloop));
    assert_eq!(dir.lookup("../x").map(|_| ()), Err(Errno::Einval));
    let sub = dir.open_dir("sub").unwrap_or_else(|e| panic!("open_dir: {e:?}"));
    let f = sub.create_file("f", 0o644, HostAccess::READ_WRITE);
    let f = f.unwrap_or_else(|e| panic!("create: {e:?}"));
    assert_eq!(f.write_at(0, b"abc", false, 64), Ok((3, 3)));
    assert_eq!(sub.rename("f", &*dir, "g", RenameMode::Replace), Ok(()));
    assert_eq!(open(&dir, "g", HostAccess::READ).read_at(1, 8), Ok(b"bc".to_vec()));
    assert_eq!(names(&dir).len(), 3);
    assert_eq!(dir.unlink("g", false), Ok(()));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn unlink_of_a_directory_without_removedir_is_eisdir() {
    let d = tmp("unlink-dir");
    let dir = root(&d);
    assert_eq!(dir.mkdir("sub", 0o755), Ok(()));
    assert_eq!(dir.unlink("sub", false), Err(Errno::Eisdir));
    assert_eq!(dir.unlink("sub", true), Ok(()));
    let _ = fs::remove_dir_all(&d);
}
