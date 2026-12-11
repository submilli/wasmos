//! A process with 4 KiB pages maps, unmaps and protects at any multiple of them, over a
//! kernel whose mappings are whole 64 KiB pages.

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    MADV_DONTNEED, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED,
    MREMAP_MAYMOVE, O_RDONLY, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};
use wasmos_abi::{DEFAULT_TASK_SIZE, Errno, PAGE_SIZE};

use super::*;
use crate::fd::{FdEntry, OpenFileKind, alloc_lowest_fd};
use crate::mem::GuestMem;
use crate::mm::AddressSpace;
use crate::syscall::SyscallHarness;

const SMALL: u64 = 4096;
const RW: i32 = PROT_READ | PROT_WRITE;
const RX: i32 = PROT_READ | PROT_EXEC;
const ANON: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

/// A process with small pages whose address space allows executable mappings.
fn harness() -> SyscallHarness {
    let mut h = SyscallHarness::new();
    match h.kernel.active_proc_mut() {
        Ok(p) => {
            p.mm = AddressSpace::new_sparse(SyscallHarness::INITIAL_BRK, DEFAULT_TASK_SIZE);
            p.mm.use_small_pages();
        }
        Err(e) => panic!("no process: {e:?}"),
    }
    h
}

/// Opens `/lib.so`: three small pages of `A`, `B` and `C`, and five bytes of `D`.
fn library(h: &mut SyscallHarness) -> i32 {
    let mut content = Vec::new();
    for byte in *b"ABC" {
        content.extend([byte; SMALL as usize]);
    }
    content.extend(*b"DDDDD");
    assert_eq!(h.kernel.vfs.ensure_file("/lib.so", 0o755, true, false), Ok(()));
    let written = h.kernel.vfs.write_at("/lib.so", 0, &content, false);
    assert_eq!(written.map(|(n, _)| n), Ok(content.len()));
    let Ok(crate::vfs::OverlayOpen::Inode { ino, dentry, .. }) = h.kernel.vfs.open_overlay("/lib.so", O_RDONLY, 0)
    else {
        panic!("open /lib.so");
    };
    let ofd_id = h.kernel.alloc_ofd(OpenFileKind::vfs_inode(ino, dentry), O_RDONLY).unwrap_or_default();
    match h.kernel.active_proc_mut() {
        Ok(p) => {
            let fd = alloc_lowest_fd(&p.fds, 3).unwrap_or(3);
            p.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
            fd
        }
        Err(e) => panic!("no process: {e:?}"),
    }
}

fn mapped(out: SyscallOutcome) -> u64 {
    match out {
        SyscallOutcome::Done(at) if at > 0 => at.unsigned_abs(),
        other => panic!("not mapped: {other:?}"),
    }
}

fn in_use(h: &SyscallHarness, page: u64) -> u16 {
    h.kernel.active_proc().map_or(0, |p| p.mm.small_in_use(page))
}

fn prot_at(h: &SyscallHarness, addr: u64) -> Option<i32> {
    h.kernel.active_proc().ok()?.mm.vma_at(addr).map(|vma| vma.prot.to_linux_prot())
}

fn byte(h: &SyscallHarness, addr: u64) -> u8 {
    h.mem.read_bytes(addr, 1).ok().and_then(|bytes| bytes.first().copied()).unwrap_or(0xee)
}

#[test]
fn a_library_is_mapped_segment_by_segment_inside_one_kernel_page() {
    let mut h = harness();
    let fd = library(&mut h);
    // The whole file first, as its first segment: this is where the linker learns the address.
    let base = mapped(h.call(|c| sys_mmap(c, 0, 5 * SMALL, PROT_READ, MAP_PRIVATE, fd, 0)));
    assert_eq!(base % PAGE_SIZE, 0);
    assert_eq!(in_use(&h, base), 0b1_1111);
    assert_eq!([byte(&h, base), byte(&h, base + SMALL), byte(&h, base + 2 * SMALL)], *b"ABC");
    assert_eq!([byte(&h, base + 3 * SMALL + 4), byte(&h, base + 3 * SMALL + 5)], [b'D', 0]);

    // Its code, from the second small page of the file to the second of the mapping. The
    // kernel says so to the VM, and the call's result travels with it.
    let code = base + SMALL;
    let out = h.call(|c| sys_mmap(c, code, SMALL, RX, MAP_PRIVATE | MAP_FIXED, fd, SMALL));
    let expected = SyscallControl::MapCode {
        result: i64::try_from(code).unwrap_or(0),
        addr: code,
        offset: SMALL,
        path: "/lib.so".into(),
    };
    assert_eq!(out, SyscallOutcome::Control(expected));
    // What was around it is still there, and the kernel page has the access of both.
    assert_eq!([byte(&h, base), byte(&h, code), byte(&h, base + 2 * SMALL)], *b"ABC");
    assert_eq!(prot_at(&h, base), Some(RX));
    assert_eq!(in_use(&h, base), 0b1_1111);

    // Its data, writable, then zeros where the file ends, and one more page of them.
    let data = base + 2 * SMALL;
    let flags = MAP_PRIVATE | MAP_FIXED;
    assert_eq!(mapped(h.call(|c| sys_mmap(c, data, 2 * SMALL, RW, flags, fd, 2 * SMALL))), data);
    let bss = base + 4 * SMALL;
    assert_eq!(mapped(h.call(|c| sys_mmap(c, bss, 2 * SMALL, RW, ANON | MAP_FIXED, -1, 0))), bss);
    assert_eq!([byte(&h, base), byte(&h, code), byte(&h, data), byte(&h, data + SMALL)], *b"ABCD");
    assert_eq!([byte(&h, data + SMALL + 5), byte(&h, bss), byte(&h, bss + SMALL)], [0, 0, 0]);
    assert_eq!(prot_at(&h, base), Some(RW | PROT_EXEC));
    assert_eq!(in_use(&h, base), 0b11_1111);
    assert_eq!(h.mem.write_bytes(data, b"relocated"), Ok(()));

    // Read-only after relocation: the page keeps the write access its other parts have.
    assert_eq!(h.call(|c| sys_mprotect(c, data, SMALL, PROT_READ)), SyscallOutcome::ok(0));
    assert_eq!(prot_at(&h, base), Some(RW | PROT_EXEC));
    assert_eq!(h.mem.read_bytes(data, 9), Ok(b"relocated".to_vec()));
}

#[test]
fn a_kernel_page_goes_when_its_last_small_page_does() {
    let mut h = harness();
    let at = mapped(h.call(|c| sys_mmap(c, 0, PAGE_SIZE + 3 * SMALL, RW, ANON, -1, 0)));
    let last = at + PAGE_SIZE;
    assert_eq!((in_use(&h, at), in_use(&h, last)), (u16::MAX, 0b111));
    assert_eq!(h.mem.write_bytes(last + 2 * SMALL, b"kept"), Ok(()));

    assert_eq!(h.call(|c| sys_munmap(c, last, SMALL)), SyscallOutcome::ok(0));
    assert_eq!(in_use(&h, last), 0b110);
    assert_eq!(h.mem.read_bytes(last + 2 * SMALL, 4), Ok(b"kept".to_vec()));
    // The end of the first kernel page and the rest of the second.
    let from = last - SMALL;
    assert_eq!(h.call(|c| sys_munmap(c, from, 3 * SMALL + 1)), SyscallOutcome::ok(0));
    assert_eq!((in_use(&h, at), in_use(&h, last)), (0x7fff, 0));
    assert_eq!(prot_at(&h, last), None);
    assert_eq!(h.mem.read_bytes(last, 1), Err(Errno::Efault));
    assert_eq!(h.call(|c| sys_munmap(c, at, PAGE_SIZE - SMALL)), SyscallOutcome::ok(0));
    assert_eq!(prot_at(&h, at), None);
    // Unmapping what is not mapped is not an error; an address inside a small page is.
    assert_eq!(h.call(|c| sys_munmap(c, at, PAGE_SIZE)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_munmap(c, at + 8, SMALL)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_munmap(c, at, 0)), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn a_fixed_mapping_that_must_not_replace_sees_small_pages() {
    let mut h = harness();
    let at = mapped(h.call(|c| sys_mmap(c, 0, 2 * SMALL, RW, ANON, -1, 0)));
    assert_eq!(h.mem.write_bytes(at, b"first"), Ok(()));
    let flags = ANON | MAP_FIXED_NOREPLACE;
    let taken = h.call(|c| sys_mmap(c, at + SMALL, 2 * SMALL, RW, flags, -1, 0));
    assert_eq!(taken, SyscallOutcome::err(Errno::Eexist));
    let free = at + 2 * SMALL;
    assert_eq!(mapped(h.call(|c| sys_mmap(c, free, SMALL, RW, flags, -1, 0))), free);
    assert_eq!(in_use(&h, at), 0b111);
    assert_eq!(h.mem.read_bytes(at, 5), Ok(b"first".to_vec()));
    // Over kernel pages that are in use whole.
    let whole = mapped(h.call(|c| sys_mmap(c, 0, 2 * PAGE_SIZE, RW, ANON, -1, 0)));
    let over = h.call(|c| sys_mmap(c, whole - SMALL, PAGE_SIZE, RW, flags, -1, 0));
    assert_eq!(over, SyscallOutcome::err(Errno::Eexist));
}

#[test]
fn protection_of_part_of_a_kernel_page_only_adds_access() {
    let mut h = harness();
    let at = mapped(h.call(|c| sys_mmap(c, 0, 3 * PAGE_SIZE, PROT_READ, ANON, -1, 0)));
    // From the middle of the first page to the middle of the third.
    let (from, len) = (at + 8 * SMALL, 2 * PAGE_SIZE);
    assert_eq!(h.call(|c| sys_mprotect(c, from, len, RW)), SyscallOutcome::ok(0));
    assert_eq!([prot_at(&h, at), prot_at(&h, at + PAGE_SIZE), prot_at(&h, at + 2 * PAGE_SIZE)], [Some(RW); 3]);
    assert_eq!(h.call(|c| sys_mprotect(c, from, len, PROT_NONE)), SyscallOutcome::ok(0));
    let after = [prot_at(&h, at), prot_at(&h, at + PAGE_SIZE), prot_at(&h, at + 2 * PAGE_SIZE)];
    assert_eq!(after, [Some(RW), Some(PROT_NONE), Some(RW)]);
    // A hole in the range is still an error, as is an address inside a small page.
    let hole = h.call(|c| sys_mprotect(c, at + 2 * PAGE_SIZE + SMALL, PAGE_SIZE, RW));
    assert_eq!(hole, SyscallOutcome::err(Errno::Enomem));
    assert_eq!(h.call(|c| sys_mprotect(c, at + 1, SMALL, RW)), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn dropping_part_of_a_kernel_page_empties_it() {
    let mut h = harness();
    let at = mapped(h.call(|c| sys_mmap(c, 0, 2 * PAGE_SIZE, RW, ANON, -1, 0)));
    for page in [at, at + PAGE_SIZE - SMALL, at + PAGE_SIZE, at + PAGE_SIZE + SMALL] {
        assert_eq!(h.mem.write_bytes(page, b"dirty"), Ok(()));
    }
    let from = at + PAGE_SIZE - SMALL;
    assert_eq!(h.call(|c| sys_madvise(c, from, 2 * SMALL, MADV_DONTNEED)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_bytes(from, 5), Ok(vec![0; 5]));
    assert_eq!(h.mem.read_bytes(at + PAGE_SIZE, 5), Ok(vec![0; 5]));
    assert_eq!(h.mem.read_bytes(at, 5), Ok(b"dirty".to_vec()));
    assert_eq!(h.mem.read_bytes(at + PAGE_SIZE + SMALL, 5), Ok(b"dirty".to_vec()));
    assert_eq!(h.call(|c| sys_madvise(c, at, SMALL, 1_000)), SyscallOutcome::err(Errno::Einval));
}

#[test]
fn what_cannot_share_a_kernel_page_is_refused() {
    let mut h = harness();
    let fd = library(&mut h);
    // A shared mapping, and one from the middle of a small page of the file.
    let shared = h.call(|c| sys_mmap(c, 0, SMALL, PROT_READ, MAP_SHARED, fd, SMALL));
    assert_eq!(shared, SyscallOutcome::err(Errno::Einval));
    let odd = h.call(|c| sys_mmap(c, 0, SMALL, PROT_READ, MAP_PRIVATE, fd, 100));
    assert_eq!(odd, SyscallOutcome::err(Errno::Einval));
    let at = mapped(h.call(|c| sys_mmap(c, 0, PAGE_SIZE, RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0)));
    let into = h.call(|c| sys_mmap(c, at + SMALL, SMALL, RW, ANON | MAP_FIXED, -1, 0));
    assert_eq!(into, SyscallOutcome::err(Errno::Einval));
    // Moving a mapping that does not start on a kernel page: the caller copies instead.
    let private = mapped(h.call(|c| sys_mmap(c, 0, PAGE_SIZE, RW, ANON, -1, 0)));
    let moved = h.call(|c| sys_mremap(c, private + SMALL, SMALL, 2 * PAGE_SIZE, MREMAP_MAYMOVE, 0));
    assert_eq!(moved, SyscallOutcome::err(Errno::Enomem));
    let grown = mapped(h.call(|c| sys_mremap(c, private, PAGE_SIZE, PAGE_SIZE + SMALL, MREMAP_MAYMOVE, 0)));
    assert_eq!(in_use(&h, grown + PAGE_SIZE), 1);
}

#[test]
fn a_process_with_kernel_pages_is_not_affected() {
    let mut h = SyscallHarness::new();
    let at = mapped(h.call(|c| sys_mmap(c, 0, SMALL, RW, ANON, -1, 0)));
    assert_eq!(in_use(&h, at), u16::MAX);
    let inside = h.call(|c| sys_mmap(c, at + SMALL, SMALL, RW, ANON | MAP_FIXED, -1, 0));
    assert_eq!(inside, SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_munmap(c, at + SMALL, SMALL)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_mprotect(c, at + SMALL, SMALL, RW)), SyscallOutcome::err(Errno::Einval));
}
