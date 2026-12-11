//! What the guest's files cost besides their bytes, and that removing them gives it back
//! (`docs/arch.md` §6.3; `docs/arch-plan.md` M7-07): inodes, directory entries, symbolic link
//! targets and `memfd`s of the overlay. What the image brought is not charged.

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::linux::{
    AF_UNIX, AT_FDCWD, AT_REMOVEDIR, O_CREAT, O_RDWR, RENAME_EXCHANGE, SOCK_STREAM, S_IFIFO,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::Errno;

use super::fd_tests::{arg, close, fd_of, held, open, OFD};
use super::{DENTRY_BYTES, INODE_BYTES};
use crate::budget::MemoryBudget;
use crate::mem::GuestMem;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::SyscallOutcome;
use crate::vfs::{BaseImage, Vfs};

/// A directory entry named `name`.
fn dentry(name: &str) -> u64 {
    DENTRY_BYTES.saturating_add(u64::try_from(name.len()).unwrap_or(0).saturating_mul(2))
}

/// An inode that holds nothing, with its one name.
fn node(name: &str) -> u64 {
    INODE_BYTES.saturating_add(dentry(name))
}

fn meta(h: &SyscallHarness) -> u64 {
    h.kernel.vfs.tmpfs_metadata_bytes()
}

fn at(h: &mut SyscallHarness, sys_nr: u32, path: &str, rest: &[u64]) -> SyscallOutcome {
    let p = h.alloc_cstr(path);
    let args: Vec<u64> = [arg(AT_FDCWD), p].iter().chain(rest).copied().collect();
    h.step_nr(sys_nr, &args)
}

fn create(h: &mut SyscallHarness, path: &str) {
    let fd = open(h, path, O_CREAT | O_RDWR);
    close(h, fd);
}

fn unlink(h: &mut SyscallHarness, path: &str) -> SyscallOutcome {
    at(h, nr::UNLINKAT, path, &[0])
}

fn symlink(h: &mut SyscallHarness, target: &str, link: &str) -> SyscallOutcome {
    let (t, l) = (h.alloc_cstr(target), h.alloc_cstr(link));
    h.step_nr(nr::SYMLINKAT, &[t, arg(AT_FDCWD), l])
}

fn two_paths(h: &mut SyscallHarness, sys_nr: u32, old: &str, new: &str, flags: u32) -> SyscallOutcome {
    let (o, n) = (h.alloc_cstr(old), h.alloc_cstr(new));
    h.step_nr(sys_nr, &[arg(AT_FDCWD), o, arg(AT_FDCWD), n, u64::from(flags)])
}

#[test]
fn an_inode_and_each_of_its_names_are_charged_until_they_are_gone() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.budget.used(), 0, "the directories the kernel made are not charged");

    create(&mut h, "/tmp/data");
    assert_eq!(meta(&h), node("data"));
    assert_eq!(at(&mut h, nr::MKDIRAT, "/tmp/dir", &[0o755]), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("data") + node("dir"));

    // A symbolic link holds its target; a hard link is one more name of the same inode.
    assert_eq!(symlink(&mut h, "some/where/else", "/tmp/link"), SyscallOutcome::ok(0));
    let link = node("link") + 15;
    assert_eq!(meta(&h), node("data") + node("dir") + link);
    assert_eq!(two_paths(&mut h, nr::LINKAT, "/tmp/data", "/tmp/dir/again", 0), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("data") + node("dir") + link + dentry("again"));
    assert_eq!(h.kernel.budget.used(), meta(&h), "empty files cost their metadata and no more");

    assert_eq!(unlink(&mut h, "/tmp/data"), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), INODE_BYTES + node("dir") + link + dentry("again"), "the inode has a name left");
    assert_eq!(unlink(&mut h, "/tmp/dir/again"), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("dir") + link);
    assert_eq!(unlink(&mut h, "/tmp/link"), SyscallOutcome::ok(0));
    assert_eq!(at(&mut h, nr::UNLINKAT, "/tmp/dir", &[arg(AT_REMOVEDIR)]), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.budget.used(), 0);
}

#[test]
fn an_unlinked_file_is_charged_while_it_is_open_and_a_memfd_while_it_lives() {
    let mut h = SyscallHarness::new();
    let fd = open(&mut h, "/tmp/gone", O_CREAT | O_RDWR);
    assert_eq!(unlink(&mut h, "/tmp/gone"), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("gone"), "open, it is still an inode and the entry it was opened by");
    close(&mut h, fd);
    assert_eq!(h.kernel.budget.used(), 0);

    let name = h.alloc_cstr("buf");
    let mfd = fd_of(h.step_nr(nr::MEMFD_CREATE, &[name, 0]));
    assert_eq!(meta(&h), node("memfd:buf"));
    assert_eq!(held(&h), OFD);
    close(&mut h, mfd);
    assert_eq!(h.kernel.budget.used(), 0);
}

#[test]
fn a_rename_is_charged_for_the_longer_name_and_an_exchange_for_nothing() {
    let mut h = SyscallHarness::new();
    create(&mut h, "/tmp/a");
    create(&mut h, "/tmp/quite-a-long-name");
    let both = node("a") + node("quite-a-long-name");
    assert_eq!(meta(&h), both);

    assert_eq!(two_paths(&mut h, nr::RENAMEAT2, "/tmp/a", "/tmp/longer", 0), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("longer") + node("quite-a-long-name"));
    assert_eq!(two_paths(&mut h, nr::RENAMEAT2, "/tmp/longer", "/tmp/b", 0), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), both);

    // Two entries swap names: the same names are held after as before.
    assert_eq!(
        two_paths(&mut h, nr::RENAMEAT2, "/tmp/b", "/tmp/quite-a-long-name", RENAME_EXCHANGE),
        SyscallOutcome::ok(0)
    );
    assert_eq!(meta(&h), both);
    // A rename onto an existing name frees what that name held.
    assert_eq!(two_paths(&mut h, nr::RENAMEAT2, "/tmp/b", "/tmp/quite-a-long-name", 0), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("quite-a-long-name"));
    assert_eq!(unlink(&mut h, "/tmp/quite-a-long-name"), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.budget.used(), 0, "each entry gave back exactly what it was charged");
}

#[test]
fn fifos_and_socket_names_are_inodes_too() {
    let mut h = SyscallHarness::new();
    assert_eq!(at(&mut h, nr::MKNODAT, "/tmp/fifo", &[u64::from(S_IFIFO | 0o644), 0]), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("fifo"));
    assert_eq!(unlink(&mut h, "/tmp/fifo"), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.budget.used(), 0);

    let sock = fd_of(h.step_nr(nr::SOCKET, &[u64::from(AF_UNIX), arg(SOCK_STREAM), 0]));
    let addr = h.alloc(32);
    let mut raw = AF_UNIX.to_le_bytes().to_vec();
    raw.extend_from_slice(b"/tmp/sock\0");
    assert_eq!(h.mem.write_bytes(addr, &raw), Ok(()));
    let len = u64::try_from(raw.len()).unwrap_or(0);
    assert_eq!(h.step_nr(nr::BIND, &[arg(sock), addr, len]), SyscallOutcome::ok(0));
    assert_eq!(meta(&h), node("sock"));
    close(&mut h, sock);
    assert_eq!(meta(&h), node("sock"), "the name outlives the socket, as on Linux");
    assert_eq!(unlink(&mut h, "/tmp/sock"), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.budget.used(), 0);
}

#[test]
fn a_filesystem_the_budget_cannot_grow_refuses_new_names_and_changes_nothing() {
    let mut h = SyscallHarness::new();
    create(&mut h, "/tmp/kept");
    let before = h.kernel.budget.used();
    let free = h.kernel.budget.limit().saturating_sub(before);
    // Not even one more name fits.
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(DENTRY_BYTES));
    assert!(fill.is_ok());
    let full = h.kernel.budget.used();

    let p = h.alloc_cstr("/tmp/new");
    assert_eq!(
        h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), p, arg(O_CREAT | O_RDWR), 0o644]),
        SyscallOutcome::err(Errno::Enospc)
    );
    assert_eq!(at(&mut h, nr::MKDIRAT, "/tmp/new", &[0o755]), SyscallOutcome::err(Errno::Enospc));
    assert_eq!(symlink(&mut h, "kept", "/tmp/new"), SyscallOutcome::err(Errno::Enospc));
    assert_eq!(two_paths(&mut h, nr::LINKAT, "/tmp/kept", "/tmp/new", 0), SyscallOutcome::err(Errno::Enospc));
    let long = format!("/tmp/{}", "n".repeat(200));
    assert_eq!(two_paths(&mut h, nr::RENAMEAT2, "/tmp/kept", &long, 0), SyscallOutcome::err(Errno::Enospc));
    let name = h.alloc_cstr("m");
    assert_eq!(h.step_nr(nr::MEMFD_CREATE, &[name, 0]), SyscallOutcome::err(Errno::Enospc));

    assert_eq!(h.kernel.budget.used(), full, "a refusal charges nothing");
    assert_eq!(
        h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), p, arg(O_RDWR), 0]),
        SyscallOutcome::err(Errno::Enoent),
        "none of them left a name behind"
    );
    // A shorter name always fits, and so does removing.
    assert_eq!(two_paths(&mut h, nr::RENAMEAT2, "/tmp/kept", "/tmp/k", 0), SyscallOutcome::ok(0));
    assert_eq!(unlink(&mut h, "/tmp/k"), SyscallOutcome::ok(0));
    drop(fill);
    assert_eq!(h.kernel.budget.used(), 0);
}

#[test]
fn what_the_image_brought_is_not_charged() {
    let mut base = BaseImage::new();
    base.insert_file("/etc/config", 0o644, b"from-the-image".as_slice());
    base.insert_file("/usr/lib/deep/tree/lib.so", 0o755, vec![0_u8; 4096]);
    let budget = MemoryBudget::new(1 << 20);
    let mut vfs = Vfs::from_base_image(&base, Arc::clone(&budget));
    assert_eq!((budget.used(), vfs.tmpfs_metadata_bytes()), (0, 0));

    // Removing an image's file gives back nothing, since nothing was taken for it; the name
    // the guest then makes in its place is charged like any other.
    assert_eq!(vfs.unlink("/etc/config", false), Ok(()));
    assert_eq!(budget.used(), 0);
    assert_eq!(vfs.ensure_file("/etc/config", 0o644, false, false), Ok(()));
    assert_eq!(budget.used(), node("config"));
    assert_eq!(vfs.unlink("/etc/config", false), Ok(()));
    assert_eq!(budget.used(), 0);
}
