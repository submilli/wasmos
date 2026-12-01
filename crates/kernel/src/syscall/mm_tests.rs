//! Unit tests for engine-free virtual memory syscalls (`brk`, `mmap`, `munmap`, `msync`).

#![allow(clippy::panic)]

use wasmos_abi::linux::{MAP_PRIVATE, O_RDWR, PROT_READ};

use super::*;
use crate::fd::{FdEntry, alloc_lowest_fd};
use crate::mem::{GuestMem, SliceGuestMem};
use crate::syscall::SyscallHarness;

const RW: i32 = PROT_READ | PROT_WRITE;
const ANON_PRIV: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

#[test]
fn brk_grows_within_and_across_pages_and_stops_at_mmap_boundary() {
    let mut h = SyscallHarness::new();
    let initial_end = h.mem.mem_len();
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.brk_pos = initial_end;
    }
    assert_eq!(h.call(|c| sys_brk(c, 0)), SyscallOutcome::ok(i64::try_from(initial_end).unwrap_or(0)));

    let step1 = initial_end.saturating_add(0x4000);
    assert_eq!(h.call(|c| sys_brk(c, step1)), SyscallOutcome::ok(i64::try_from(step1).unwrap_or(0)));
    assert_eq!(h.mem.mem_len(), initial_end.saturating_add(PAGE_SIZE));

    let step2 = initial_end.saturating_add(0x9000);
    assert_eq!(h.call(|c| sys_brk(c, step2)), SyscallOutcome::ok(i64::try_from(step2).unwrap_or(0)));
    assert_eq!(h.mem.mem_len(), initial_end.saturating_add(PAGE_SIZE));

    assert!(matches!(h.call(|c| sys_mmap(c, 0, 4096, RW, ANON_PRIV, -1, 0)), SyscallOutcome::Done(v) if v > 0));
    assert_eq!(
        h.call(|c| sys_brk(c, step2.saturating_add(PAGE_SIZE))),
        SyscallOutcome::ok(i64::try_from(step2).unwrap_or(0))
    );
}

#[test]
fn anon_mmap_munmap_reuses_vma_and_zeros_dirty_memory_plus_map_fixed() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.call(|c| sys_mmap(c, 0, 0, PROT_READ, ANON_PRIV, -1, 0)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_munmap(c, 0x1001, 4096)), SyscallOutcome::err(Errno::Einval));

    let SyscallOutcome::Done(addr1_i64) = h.call(|c| sys_mmap(c, 0, 8192, RW, ANON_PRIV, -1, 0)) else {
        panic!("expected first mmap to succeed");
    };
    let addr1 = u64::try_from(addr1_i64).unwrap_or(0);
    assert_eq!(h.mem.write_bytes(addr1, b"dirty-bytes!"), Ok(()));
    assert_eq!(h.call(|c| sys_munmap(c, addr1, 8192)), SyscallOutcome::ok(0));

    assert_eq!(h.call(|c| sys_mmap(c, 0, 4096, RW, ANON_PRIV, -1, 0)), SyscallOutcome::ok(addr1_i64));
    assert_eq!(h.mem.read_bytes(addr1, 12), Ok(vec![0_u8; 12]));

    let fixed_target = addr1.saturating_add(2_u64.saturating_mul(PAGE_SIZE));
    assert_eq!(
        h.call(|c| sys_mmap(c, fixed_target, 8192, RW, ANON_PRIV | MAP_FIXED, -1, 0)),
        SyscallOutcome::ok(i64::try_from(fixed_target).unwrap_or(0))
    );
    assert_eq!(h.mem.mem_len(), fixed_target.saturating_add(PAGE_SIZE));
    assert_eq!(h.call(|c| sys_mprotect(c, fixed_target, 4096, PROT_READ)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_madvise(c, fixed_target, 4096, 0)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_mremap(c, fixed_target, 4096, 8192, 0, 0)), SyscallOutcome::err(Errno::Enosys));
}

#[test]
fn map_shared_msync_and_exit_flush_writeback_to_vfs() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.kernel.vfs.ensure_file("/shared.dat", 0o644, true, false), Ok(()));
    assert_eq!(h.kernel.vfs.write_at("/shared.dat", 0, b"hello world!", false), Ok((12, 12)));

    let kind = OpenFileKind::VfsFile { path: "/shared.dat".to_string(), offset: 0, dir_index: 0 };
    let ofd_id = h.kernel.alloc_ofd(kind, O_RDWR);
    let file_fd = if let Ok(p) = h.kernel.active_proc_mut() {
        let fd = alloc_lowest_fd(&p.fds, 3).unwrap_or(3);
        p.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
        fd
    } else {
        panic!("missing active proc");
    };

    let SyscallOutcome::Done(mapped_i64) = h.call(|c| sys_mmap(c, 0, 12, RW, MAP_SHARED, file_fd, 0)) else {
        panic!("expected MAP_SHARED mmap to succeed");
    };
    let mapped_addr = u64::try_from(mapped_i64).unwrap_or(0);
    assert_eq!(h.mem.read_bytes(mapped_addr, 12), Ok(b"hello world!".to_vec()));

    assert_eq!(h.mem.write_bytes(mapped_addr, b"WASM-KERNEL!"), Ok(()));
    assert_eq!(h.call(|c| sys_msync(c, mapped_addr, 12)), SyscallOutcome::ok(0));
    let view2 = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.read_at("/shared.dat", 0, 12, &view2), Ok(b"WASM-KERNEL!".to_vec()));

    assert_eq!(h.mem.write_bytes(mapped_addr.saturating_add(5), b"SHARED!"), Ok(()));
    assert_eq!(flush_shared_mmaps_range_mem(&mut h.kernel, &h.mem, 1, None), Ok(()));
    let view3 = h.kernel.build_proc_view();
    assert_eq!(h.kernel.vfs.read_at("/shared.dat", 0, 12, &view3), Ok(b"WASM-SHARED!".to_vec()));

    assert_eq!(h.call(|c| sys_munmap(c, mapped_addr, 12)), SyscallOutcome::ok(0));
    assert!(h.kernel.active_proc().is_ok_and(|p| p.shared_mmaps.is_empty()));
}

#[test]
fn slice_guest_mem_yields_grow_memory_control_for_brk_and_mmap() {
    let mut h = SyscallHarness::new();
    let mut backing = vec![0_u8; 4 * 65_536];
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.brk_pos = 4 * PAGE_SIZE;
    }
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
}
