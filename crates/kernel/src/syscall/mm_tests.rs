//! Unit tests for engine-free virtual memory syscalls (`brk`, `mmap`, `munmap`, `msync`,
//! `mprotect`, `madvise`, `mremap`) routed through [`crate::mm::AddressSpace`].

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    MADV_DONTNEED, MADV_NORMAL, MADV_POPULATE_WRITE, MADV_WIPEONFORK, MAP_FIXED_NOREPLACE,
    MAP_PRIVATE, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE, MS_ASYNC, MS_SYNC, O_RDONLY,
    O_RDWR, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
};

use super::*;
use crate::fd::{FdEntry, OpenFileKind, alloc_lowest_fd};
use crate::mem::{GuestMem, PagePerm, SliceGuestMem};
use crate::syscall::SyscallHarness;

const RW: i32 = PROT_READ | PROT_WRITE;
const ANON_PRIV: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

#[test]
fn brk_grows_shrinks_and_stops_at_mmap_boundary() {
    let mut h = SyscallHarness::new();
    let initial_end = h.mem.mem_len();
    assert_eq!(
        h.call(|c| sys_brk(c, initial_end)),
        SyscallOutcome::ok(i64::try_from(initial_end).unwrap_or(0))
    );
    assert_eq!(
        h.call(|c| sys_brk(c, 0)),
        SyscallOutcome::ok(i64::try_from(initial_end).unwrap_or(0))
    );

    let step1 = initial_end.saturating_add(0x4000);
    assert_eq!(
        h.call(|c| sys_brk(c, step1)),
        SyscallOutcome::ok(i64::try_from(step1).unwrap_or(0))
    );
    assert_eq!(h.mem.mem_len(), initial_end.saturating_add(PAGE_SIZE));

    let step2 = initial_end.saturating_add(0x9000);
    assert_eq!(
        h.call(|c| sys_brk(c, step2)),
        SyscallOutcome::ok(i64::try_from(step2).unwrap_or(0))
    );
    assert_eq!(h.mem.mem_len(), initial_end.saturating_add(PAGE_SIZE));

    // Dirty new heap page, shrink brk back to initial_end, regrow -> must be zero-filled!
    assert_eq!(h.mem.write_bytes(initial_end, b"HEAP_DIRTY!!"), Ok(()));
    assert_eq!(
        h.call(|c| sys_brk(c, initial_end)),
        SyscallOutcome::ok(i64::try_from(initial_end).unwrap_or(0))
    );
    assert_eq!(
        h.call(|c| sys_brk(c, step2)),
        SyscallOutcome::ok(i64::try_from(step2).unwrap_or(0))
    );
    assert_eq!(h.mem.read_bytes(initial_end, 12), Ok(vec![0_u8; 12]));

    assert!(matches!(
        h.call(|c| sys_mmap(c, 0, 4096, RW, ANON_PRIV, -1, 0)),
        SyscallOutcome::Done(v) if v > 0
    ));
    assert_eq!(
        h.call(|c| sys_brk(c, step2.saturating_add(PAGE_SIZE))),
        SyscallOutcome::ok(i64::try_from(step2).unwrap_or(0))
    );
}

#[test]
fn anon_mmap_munmap_mprotect_madvise_mremap_and_64k_alignment() {
    let mut h = SyscallHarness::new();
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, 0, PROT_READ, ANON_PRIV, -1, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    // Non-64KiB-aligned addresses are rejected on munmap, MAP_FIXED, mprotect, madvise, mremap.
    assert_eq!(h.call(|c| sys_munmap(c, 0x10_1000, 4096)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(
        h.call(|c| sys_mmap(c, 0x10_1000, 4096, RW, ANON_PRIV | MAP_FIXED, -1, 0)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, PAGE_SIZE, PROT_READ | PROT_EXEC, ANON_PRIV, -1, 0)),
        SyscallOutcome::err(Errno::Eacces)
    );

    let SyscallOutcome::Done(addr1_i64) = h.call(|c| sys_mmap(c, 0, 8192, RW, ANON_PRIV, -1, 0))
    else {
        panic!("expected first mmap to succeed");
    };
    let addr1 = u64::try_from(addr1_i64).unwrap_or(0);
    assert_eq!(addr1 & (PAGE_SIZE - 1), 0);
    assert_eq!(h.mem.write_bytes(addr1, b"dirty-bytes!"), Ok(()));

    // madvise(MADV_DONTNEED) zeroes anonymous private pages immediately!
    assert_eq!(h.call(|c| sys_madvise(c, addr1, PAGE_SIZE, MADV_DONTNEED)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_bytes(addr1, 12), Ok(vec![0_u8; 12]));
    assert_eq!(h.call(|c| sys_madvise(c, addr1, PAGE_SIZE, 999)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_madvise(c, addr1, PAGE_SIZE, MADV_WIPEONFORK)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_madvise(c, addr1, PAGE_SIZE, MADV_NORMAL)), SyscallOutcome::ok(0));

    // mprotect records protection, rejects unmapped gaps (ENOMEM) and PROT_EXEC (EACCES in flat mode).
    assert_eq!(h.call(|c| sys_mprotect(c, addr1, PAGE_SIZE, PROT_READ)), SyscallOutcome::ok(0));
    assert_eq!(
        h.call(|c| sys_madvise(c, addr1, PAGE_SIZE, MADV_POPULATE_WRITE)),
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(
        h.call(|c| sys_mprotect(c, addr1, PAGE_SIZE, PROT_READ | PROT_EXEC)),
        SyscallOutcome::err(Errno::Eacces)
    );
    assert_eq!(
        h.call(|c| sys_mprotect(c, addr1.saturating_add(PAGE_SIZE), PAGE_SIZE, PROT_READ)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(h.call(|c| sys_mprotect(c, addr1, PAGE_SIZE, RW)), SyscallOutcome::ok(0));

    assert_eq!(h.mem.write_bytes(addr1, b"reused-dirty"), Ok(()));
    assert_eq!(h.call(|c| sys_munmap(c, addr1, 8192)), SyscallOutcome::ok(0));
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, 4096, RW, ANON_PRIV, -1, 0)),
        SyscallOutcome::ok(addr1_i64)
    );
    assert_eq!(h.mem.read_bytes(addr1, 12), Ok(vec![0_u8; 12]));

    // MAP_FIXED_NOREPLACE rejects overlap, succeeds on free page.
    assert_eq!(
        h.call(|c| sys_mmap(c, addr1, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED_NOREPLACE, -1, 0)),
        SyscallOutcome::err(Errno::Eexist)
    );
    let fixed_target = addr1.saturating_add(2_u64.saturating_mul(PAGE_SIZE));
    assert_eq!(
        h.call(|c| sys_mmap(c, fixed_target, PAGE_SIZE, RW, ANON_PRIV | MAP_FIXED, -1, 0)),
        SyscallOutcome::ok(i64::try_from(fixed_target).unwrap_or(0))
    );
    assert_eq!(h.mem.write_bytes(fixed_target, b"MREMAP_SRC!!"), Ok(()));

    // mremap: grow in place, then move with MREMAP_FIXED, then MREMAP_DONTUNMAP.
    assert_eq!(
        h.call(|c| sys_mremap(c, fixed_target, PAGE_SIZE, PAGE_SIZE.saturating_mul(2), 0, 0)),
        SyscallOutcome::ok(i64::try_from(fixed_target).unwrap_or(0))
    );
    assert_eq!(h.mem.read_bytes(fixed_target, 12), Ok(b"MREMAP_SRC!!".to_vec()));
    let dst = fixed_target.saturating_add(PAGE_SIZE.saturating_mul(4));
    assert_eq!(
        h.call(|c| sys_mremap(
            c,
            fixed_target,
            PAGE_SIZE,
            PAGE_SIZE,
            MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
            dst,
        )),
        SyscallOutcome::ok(i64::try_from(dst).unwrap_or(0))
    );
    assert_eq!(h.mem.read_bytes(dst, 12), Ok(b"MREMAP_SRC!!".to_vec()));
    assert_eq!(h.mem.read_bytes(fixed_target, 12), Ok(vec![0_u8; 12]));
    assert_eq!(h.call(|c| sys_mprotect(c, dst, PAGE_SIZE, PROT_NONE)), SyscallOutcome::ok(0));
}

#[test]
fn map_shared_msync_mprotect_ro_and_exit_flush_writeback_to_vfs() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.vfs.ensure_file("/shared.dat", 0o644, true, false), Ok(()));
    assert_eq!(h.kernel.vfs.write_at("/shared.dat", 0, b"hello world!", false), Ok((12, 12)));

    let Ok(crate::vfs::OverlayOpen::Inode { ino, dentry, .. }) =
        h.kernel.vfs.open_overlay("/shared.dat", O_RDWR, 0)
    else {
        panic!("open_overlay /shared.dat");
    };
    let kind = OpenFileKind::vfs_inode(ino, dentry);
    let ofd_id = h.kernel.alloc_ofd(kind.clone(), O_RDWR).unwrap_or_default();
    let ro_ofd_id = h.kernel.alloc_ofd(kind, O_RDONLY).unwrap_or_default();
    let (file_fd, ro_fd) = if let Ok(p) = h.kernel.active_proc_mut() {
        let fd = alloc_lowest_fd(&p.fds, 3).unwrap_or(3);
        p.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
        let rfd = alloc_lowest_fd(&p.fds, 4).unwrap_or(4);
        p.fds.insert(rfd, FdEntry { ofd_id: ro_ofd_id, cloexec: false });
        (fd, rfd)
    } else {
        panic!("missing active proc");
    };

    // Unaligned file offset rejected with EINVAL.
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, 12, PROT_READ, MAP_SHARED, ro_fd, 4096)),
        SyscallOutcome::err(Errno::Einval)
    );
    // O_RDONLY MAP_SHARED mapping cannot be upgraded to PROT_WRITE via mprotect.
    let SyscallOutcome::Done(ro_addr_i64) =
        h.call(|c| sys_mmap(c, 0, 12, PROT_READ, MAP_SHARED, ro_fd, 0))
    else {
        panic!("expected RO MAP_SHARED to succeed");
    };
    let ro_addr = u64::try_from(ro_addr_i64).unwrap_or(0);
    assert_eq!(h.call(|c| sys_mprotect(c, ro_addr, PAGE_SIZE, RW)), SyscallOutcome::err(Errno::Eacces));
    assert_eq!(h.call(|c| sys_munmap(c, ro_addr, PAGE_SIZE)), SyscallOutcome::ok(0));

    let SyscallOutcome::Done(mapped_i64) = h.call(|c| sys_mmap(c, 0, 12, RW, MAP_SHARED, file_fd, 0))
    else {
        panic!("expected MAP_SHARED mmap to succeed");
    };
    let mapped_addr = u64::try_from(mapped_i64).unwrap_or(0);
    assert_eq!(h.mem.read_bytes(mapped_addr, 12), Ok(b"hello world!".to_vec()));

    assert_eq!(h.mem.write_bytes(mapped_addr, b"WASM-KERNEL!"), Ok(()));
    assert_eq!(
        h.call(|c| sys_msync(c, mapped_addr, 12, MS_SYNC | MS_ASYNC)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(h.call(|c| sys_msync(c, mapped_addr, 12, MS_SYNC)), SyscallOutcome::ok(0));
    let view2 = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.read_at("/shared.dat", 0, 12, &view2), Ok(b"WASM-KERNEL!".to_vec()));

    assert_eq!(h.mem.write_bytes(mapped_addr.saturating_add(5), b"SHARED!"), Ok(()));
    assert_eq!(flush_shared_mmaps_range_mem(&mut h.kernel, &mut h.mem, 1, None), Ok(()));
    let view3 = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.read_at("/shared.dat", 0, 12, &view3), Ok(b"WASM-SHARED!".to_vec()));

    assert_eq!(h.call(|c| sys_munmap(c, mapped_addr, 12)), SyscallOutcome::ok(0));
    assert!(h.kernel.active_proc().is_ok_and(|p| !p.mm.has_shared_file_mmaps()));
    // msync on unmapped range now returns ENOMEM.
    assert_eq!(
        h.call(|c| sys_msync(c, mapped_addr, 12, MS_SYNC)),
        SyscallOutcome::err(Errno::Enomem)
    );
}

/// The pages of a shared file mapping are the kernel's only copy of what was written to the
/// file, so their protection is the guest's business and not the writeback's (M3-04).
#[test]
fn shared_file_writeback_does_not_depend_on_the_guests_protection() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.vfs.ensure_file("/hidden.dat", 0o644, true, false), Ok(()));
    assert_eq!(h.kernel.vfs.write_at("/hidden.dat", 0, b"............", false), Ok((12, 12)));
    let Ok(crate::vfs::OverlayOpen::Inode { ino, dentry, .. }) =
        h.kernel.vfs.open_overlay("/hidden.dat", O_RDWR, 0)
    else {
        panic!("open_overlay /hidden.dat");
    };
    let kind = OpenFileKind::vfs_inode(ino, dentry);
    let ofd_id = h.kernel.alloc_ofd(kind, O_RDWR).unwrap_or_default();
    let fd = match h.kernel.active_proc_mut() {
        Ok(p) => {
            let fd = alloc_lowest_fd(&p.fds, 3).unwrap_or(3);
            p.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
            fd
        }
        Err(e) => panic!("missing active proc: {e:?}"),
    };
    let file = |h: &SyscallHarness| {
        let view = h.kernel.build_proc_view();
        h.kernel.vfs.read_at("/hidden.dat", 0, 12, &view)
    };
    let SyscallOutcome::Done(addr) = h.call(|c| sys_mmap(c, 0, 12, RW, MAP_SHARED, fd, 0)) else {
        panic!("mmap");
    };
    let addr = u64::try_from(addr).unwrap_or(0);
    let page = addr >> wasmos_abi::PAGE_SHIFT;

    // Written, then hidden from the guest: `msync` still writes it, and leaves it hidden.
    assert_eq!(h.mem.write_bytes(addr, b"first write!"), Ok(()));
    assert_eq!(h.call(|c| sys_mprotect(c, addr, PAGE_SIZE, PROT_NONE)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_bytes(addr, 12), Err(Errno::Efault));
    assert_eq!(h.call(|c| sys_msync(c, addr, 12, MS_SYNC)), SyscallOutcome::ok(0));
    assert_eq!(file(&h), Ok(b"first write!".to_vec()));
    assert_eq!(h.mem.page_perm(page), PagePerm::NONE);

    // Changed and hidden again: unmapping writes it back and returns the pages.
    assert_eq!(h.call(|c| sys_mprotect(c, addr, PAGE_SIZE, RW)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.write_bytes(addr, b"second write"), Ok(()));
    assert_eq!(h.call(|c| sys_mprotect(c, addr, PAGE_SIZE, PROT_NONE)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_munmap(c, addr, PAGE_SIZE)), SyscallOutcome::ok(0));
    assert_eq!(file(&h), Ok(b"second write".to_vec()));
    assert_eq!(h.mem.page_perm(page), PagePerm::NONE);
    assert_eq!(h.mem.as_slice().get(usize::try_from(addr).unwrap_or(0)), Some(&0));

    // And so does the end of the process, for a mapping that is still there.
    let SyscallOutcome::Done(addr) = h.call(|c| sys_mmap(c, 0, 12, RW, MAP_SHARED, fd, 0)) else {
        panic!("mmap again");
    };
    let addr = u64::try_from(addr).unwrap_or(0);
    assert_eq!(h.mem.write_bytes(addr, b"final write!"), Ok(()));
    assert_eq!(h.call(|c| sys_mprotect(c, addr, PAGE_SIZE, PROT_NONE)), SyscallOutcome::ok(0));
    assert!(take_bind_shared_mmap_teardown(&mut h.kernel, &mut h.mem, 1).is_none());
    assert_eq!(file(&h), Ok(b"final write!".to_vec()));
}

#[test]
fn slice_guest_mem_yields_grow_memory_control_for_brk_mmap_and_mremap() {
    let mut h = SyscallHarness::new();
    let mut backing = vec![0_u8; 4 * 65_536];
    let req = 4 * PAGE_SIZE + 0x2000;
    let step1 = {
        let mut sm = SliceGuestMem(&mut backing);
        let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
        sys_brk(&mut ctx, req)
    };
    assert_eq!(step1, SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: 1 }));

    backing.resize(5 * 65_536, 0);
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.block_state = SyscallBlockState::MemoryGrown { base_addr: 4 * PAGE_SIZE, pages: 1 };
    }
    let step2 = {
        let mut sm = SliceGuestMem(&mut backing);
        let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
        sys_brk(&mut ctx, req)
    };
    assert_eq!(step2, SyscallOutcome::ok(i64::try_from(req).unwrap_or(0)));

    h.begin();
    let m1 = {
        let mut sm = SliceGuestMem(&mut backing);
        let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
        sys_mmap(&mut ctx, 0, PAGE_SIZE + 1, RW, ANON_PRIV, -1, 0)
    };
    assert_eq!(m1, SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: 2 }));
    backing.resize(7 * 65_536, 0);
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.block_state = SyscallBlockState::MemoryGrown { base_addr: 5 * PAGE_SIZE, pages: 2 };
    }
    let m2 = {
        let mut sm = SliceGuestMem(&mut backing);
        let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
        sys_mmap(&mut ctx, 0, PAGE_SIZE + 1, RW, ANON_PRIV, -1, 0)
    };
    assert_eq!(m2, SyscallOutcome::ok(i64::try_from(5 * PAGE_SIZE).unwrap_or(0)));

    // mremap expanding beyond current backing also yields GrowMemory without mutating AddressSpace.
    h.begin();
    let mr1 = {
        let mut sm = SliceGuestMem(&mut backing);
        let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
        sys_mremap(&mut ctx, 5 * PAGE_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE, MREMAP_MAYMOVE, 0)
    };
    assert_eq!(mr1, SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: 1 }));
    backing.resize(8 * 65_536, 0);
    if let Some(t) = h.kernel.threads.get_mut(&1) {
        t.block_state = SyscallBlockState::MemoryGrown { base_addr: 7 * PAGE_SIZE, pages: 1 };
    }
    let mr2 = {
        let mut sm = SliceGuestMem(&mut backing);
        let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
        sys_mremap(&mut ctx, 5 * PAGE_SIZE, 2 * PAGE_SIZE, 3 * PAGE_SIZE, MREMAP_MAYMOVE, 0)
    };
    assert_eq!(mr2, SyscallOutcome::ok(i64::try_from(5 * PAGE_SIZE).unwrap_or(0)));
}
