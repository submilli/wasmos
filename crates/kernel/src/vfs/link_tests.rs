//! Unit tests for POSIX hardlinks (`Vfs::link` / `OverlayTmpFs::link` / bind mounts).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::Errno;

use super::{BaseImage, MemHostFs, ProcView, Vfs};
use crate::budget::MemoryBudget;

fn empty_proc_view() -> ProcView {
    ProcView {
        current_pid: 1,
        current_tid: 1,
        mounts: Default::default(),
        vcpu_count: 1,
        procs: BTreeMap::new(),
        uptime_ticks: 0,
        boot_time_secs: 0,
        mem_total_bytes: 4 << 20,
        mem_used_bytes: 0,
        mem_oom_count: 0,
        mem_oom_kill_count: 0,
        pids_max: crate::state::DEFAULT_PIDS_MAX,
        pids_current: 1,
        pids_max_events: 0,
    }
}

#[test]
fn overlay_hardlink_shares_inode_content_metadata_and_nlink() {
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let view = empty_proc_view();

    assert_eq!(vfs.ensure_file("/tmp/a.txt", 0o644, false, true), Ok(()));
    assert_eq!(vfs.write_at("/tmp/a.txt", 0, b"hello", false), Ok((5, 5)));
    let st_a0 = vfs.stat("/tmp/a.txt", &view);
    assert_eq!(st_a0.as_ref().map(|s| s.nlink), Ok(1));

    assert_eq!(vfs.link("/tmp/a.txt", "/tmp/b.txt"), Ok(()));
    let st_a1 = vfs.stat("/tmp/a.txt", &view);
    let st_b1 = vfs.stat("/tmp/b.txt", &view);
    assert_eq!(st_a1.as_ref().map(|s| (s.ino, s.nlink)), st_b1.as_ref().map(|s| (s.ino, s.nlink)));
    assert_eq!(st_a1.as_ref().map(|s| s.nlink), Ok(2));

    // Mutating through one link is immediately visible through the other.
    assert_eq!(vfs.write_at("/tmp/b.txt", 5, b" world", false), Ok((6, 11)));
    assert_eq!(vfs.read_all("/tmp/a.txt", &view), Ok(b"hello world".to_vec()));
    assert_eq!(vfs.chmod("/tmp/b.txt", 0o755), Ok(()));
    assert_eq!(vfs.stat("/tmp/a.txt", &view).map(|s| s.mode & 0o7777), Ok(0o755));
    assert_eq!(vfs.truncate_file("/tmp/a.txt", 5), Ok(()));
    assert_eq!(vfs.read_all("/tmp/b.txt", &view), Ok(b"hello".to_vec()));

    // Renaming a hardlink onto another hardlink of the same inode is a POSIX no-op.
    assert_eq!(vfs.rename("/tmp/a.txt", "/tmp/b.txt"), Ok(()));
    assert_eq!(vfs.stat("/tmp/a.txt", &view).map(|s| s.nlink), Ok(2));

    // Unlinking the original leaves the second link intact with nlink == 1.
    assert_eq!(vfs.unlink("/tmp/a.txt", false), Ok(()));
    assert_eq!(vfs.stat("/tmp/a.txt", &view), Err(Errno::Enoent));
    assert_eq!(vfs.stat("/tmp/b.txt", &view).map(|s| s.nlink), Ok(1));
    assert_eq!(vfs.read_all("/tmp/b.txt", &view), Ok(b"hello".to_vec()));
}

#[test]
fn overlay_hardlink_unlinked_while_open_keeps_remaining_link_and_shares_writes() {
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let view = empty_proc_view();

    assert_eq!(vfs.ensure_file("/tmp/open.txt", 0o644, false, true), Ok(()));
    assert_eq!(vfs.write_at("/tmp/open.txt", 0, b"v1", false), Ok((2, 2)));
    assert_eq!(vfs.link("/tmp/open.txt", "/tmp/keep.txt"), Ok(()));

    let Ok(super::OverlayOpen::Inode { ino, dentry, .. }) =
        vfs.open_overlay("/tmp/open.txt", wasmos_abi::linux::O_RDWR, 0)
    else {
        return;
    };
    vfs.retain_open_inode(ino, dentry);
    assert_eq!(vfs.unlink("/tmp/open.txt", false), Ok(()));
    assert_eq!(vfs.dentry_display_path(dentry), "/tmp/open.txt (deleted)");

    assert_eq!(vfs.stat("/tmp/keep.txt", &view).map(|s| s.nlink), Ok(1));
    assert_eq!(vfs.write_inode_at(ino, 0, b"v2", false), Ok((2, 2)));
    assert_eq!(vfs.read_all("/tmp/keep.txt", &view), Ok(b"v2".to_vec()));

    vfs.release_open_inode(ino, dentry);
    assert_eq!(vfs.read_all("/tmp/keep.txt", &view), Ok(b"v2".to_vec()));
}

#[test]
fn overlay_hardlink_error_cases() {
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    assert_eq!(vfs.ensure_file("/tmp/src", 0o644, false, true), Ok(()));
    assert_eq!(vfs.mkdir("/tmp/dir", 0o755), Ok(()));

    assert_eq!(vfs.link("/tmp/missing", "/tmp/dst"), Err(Errno::Enoent));
    assert_eq!(vfs.link("/tmp/dir", "/tmp/dir_link"), Err(Errno::Eperm));
    assert_eq!(vfs.link("/tmp/src", "/tmp/src"), Err(Errno::Eexist));
    assert_eq!(vfs.link("/tmp/src", "/tmp/no_parent/dst"), Err(Errno::Enoent));
    assert_eq!(vfs.link("/tmp/src", "/tmp/src/child"), Err(Errno::Enotdir));
    assert_eq!(vfs.link("/proc/version", "/tmp/pv"), Err(Errno::Eperm));
    assert_eq!(vfs.link("/dev/null", "/tmp/dn"), Err(Errno::Eperm));
}

#[test]
fn bind_mount_hardlink_works_and_enforces_sandbox_boundaries() {
    let host = MemHostFs::new();
    assert_eq!(host.write("orig.txt", b"host-data"), Ok(()));

    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    vfs.add_bind_dir("/mnt", host.root(), false);
    vfs.add_bind_dir("/ro", host.root(), true);
    let view = empty_proc_view();

    assert_eq!(vfs.link("/mnt/orig.txt", "/mnt/hard.txt"), Ok(()));
    assert_eq!(vfs.read_all("/mnt/hard.txt", &view), Ok(b"host-data".to_vec()));
    // The host made the link: one file with two names, which is what `stat` shows.
    let on_host = |name: &str| host.metadata(name).map(|m| (m.ino, m.nlink));
    assert_eq!(on_host("hard.txt"), on_host("orig.txt"));
    assert_eq!(on_host("hard.txt").map(|(_, nlink)| nlink), Some(2));
    let st_orig = vfs.stat("/mnt/orig.txt", &view).map(|s| (s.ino, s.nlink));
    assert_eq!(vfs.stat("/mnt/hard.txt", &view).map(|s| (s.ino, s.nlink)), st_orig);
    assert_eq!(st_orig.map(|(_, nlink)| nlink), Ok(2));

    // Cross-mount hardlinks must fail with EXDEV; read-only bind must fail with EROFS.
    assert_eq!(vfs.ensure_file("/tmp/ov.txt", 0o644, false, true), Ok(()));
    assert_eq!(vfs.link("/tmp/ov.txt", "/mnt/cross.txt"), Err(Errno::Exdev));
    assert_eq!(vfs.link("/mnt/orig.txt", "/tmp/cross.txt"), Err(Errno::Exdev));
    assert_eq!(vfs.link("/ro/orig.txt", "/ro/ro_hard.txt"), Err(Errno::Erofs));
    assert_eq!(vfs.link("/mnt/orig.txt", "/ro/cross_bind.txt"), Err(Errno::Erofs));
    assert_eq!(host.list(""), ["hard.txt", "orig.txt"], "a refused link leaves no name behind");
}

#[test]
fn overlay_rename_rejects_moving_directory_into_descendant() {
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), MemoryBudget::new(4 << 20));
    let view = empty_proc_view();
    assert_eq!(vfs.mkdir("/tmp/dir", 0o755), Ok(()));
    assert_eq!(vfs.mkdir("/tmp/dir/sub", 0o755), Ok(()));
    assert_eq!(vfs.rename("/tmp/dir", "/tmp/dir/sub"), Err(Errno::Einval));
    assert_eq!(vfs.rename("/tmp/dir", "/tmp/dir/sub/nested"), Err(Errno::Einval));
    assert!(vfs.stat("/tmp/dir/sub", &view).is_ok());
    // Sibling prefix must still succeed.
    assert_eq!(vfs.rename("/tmp/dir", "/tmp/dir2"), Ok(()));
    assert!(vfs.stat("/tmp/dir2/sub", &view).is_ok());
}
