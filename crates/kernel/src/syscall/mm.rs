//! Engine-free virtual memory syscalls (`brk`, `mmap`, `munmap`, `msync`, `mprotect`,
//! `madvise`, `mremap`) and `MAP_SHARED` VFS writeback helpers.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`].
//! When running over a non-inline-growable [`GuestMem`] (such as `SliceGuestMem` in `wasmos-vm`),
//! memory growth yields [`SyscallControl::GrowMemory`] so the VM drops the slice, grows Wasm
//! linear memory, sets [`SyscallBlockState::MemoryGrown`] / [`SyscallBlockState::MemoryGrowFailed`],
//! and re-enters the handler.

#![forbid(unsafe_code)]

use wasmos_abi::linux::{MAP_ANONYMOUS, MAP_FIXED, MAP_SHARED, PROT_WRITE};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::seam::{SyscallBlockState, SyscallControl, SyscallCtx, SyscallOutcome};
use crate::fd::OpenFileKind;
use crate::mem::GuestMem;
use crate::mm::{SharedMmap, insert_free_vma, remove_free_vma_range, take_free_vma};
use crate::state::KernelState;

const PAGE_MASK: u64 = PAGE_SIZE.saturating_sub(1);
const SUBPAGE_MASK: u64 = 4_095;

const fn bytes_to_pages(bytes: u64) -> u64 {
    bytes.saturating_add(PAGE_MASK) / PAGE_SIZE
}

const fn align_up_page(bytes: u64) -> u64 {
    bytes.saturating_add(PAGE_MASK) & !PAGE_MASK
}

fn flush_shared_mmaps_impl(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    pid: i32,
    range: Option<(u64, u64)>,
    remove_unmapped: bool,
) -> Result<(), Errno> {
    if let Some((_, 0)) = range {
        return Ok(());
    }
    let bounds = range.map(|(start, len)| (start, start.saturating_add(len)));
    let overlapping: Vec<(u64, SharedMmap)> = {
        let Some(p) = kernel.processes.get(&pid) else {
            return Ok(());
        };
        p.shared_mmaps
            .iter()
            .filter_map(|(&m_start, m)| {
                let m_end = m_start.saturating_add(m.len);
                let hits = bounds.is_none_or(|(rs, re)| m_start < re && m_end > rs);
                hits.then(|| (m_start, m.clone()))
            })
            .collect()
    };

    let mem_bytes = mem.mem_len();
    for (m_start, m) in overlapping {
        let m_end = m_start.saturating_add(m.len);
        let (ov_start, ov_end) = match bounds {
            Some((rs, re)) => (m_start.max(rs), m_end.min(re).min(mem_bytes)),
            None => (m_start, m_end.min(mem_bytes)),
        };
        if ov_end > ov_start {
            let bytes = mem.read_bytes(ov_start, ov_end.saturating_sub(ov_start))?;
            let file_off = m.offset.saturating_add(ov_start.saturating_sub(m_start));
            let _ = kernel.vfs.write_at(&m.path, file_off, &bytes, false);
        }
        if remove_unmapped && bounds.is_none_or(|(rs, re)| rs <= m_start && re >= m_end) {
            if let Some(p) = kernel.processes.get_mut(&pid) {
                p.shared_mmaps.remove(&m_start);
            }
        }
    }
    Ok(())
}

/// Flushes dirty `MAP_SHARED` file-backed mappings for `pid` back to `kernel.vfs`.
///
/// Passing `range = None` flushes all active `MAP_SHARED` mappings owned by `pid` (e.g. on exit).
pub fn flush_shared_mmaps_range_mem(
    kernel: &mut KernelState,
    mem: &dyn GuestMem,
    pid: i32,
    range: Option<(u64, u64)>,
) -> Result<(), Errno> {
    flush_shared_mmaps_impl(kernel, mem, pid, range, false)
}

/// `SYS_brk` (`nr = 214`).
pub fn sys_brk(ctx: &mut SyscallCtx<'_>, requested: u64) -> SyscallOutcome {
    let cur_brk = match ctx.kernel.active_proc() {
        Ok(p) => p.brk_pos,
        Err(e) => return SyscallOutcome::err(e),
    };
    if requested <= cur_brk || ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let cur_mem_bytes = ctx.mem.mem_len();
    let already_grew = matches!(ctx.block_state(), SyscallBlockState::MemoryGrown { .. });
    if !already_grew && align_up_page(cur_brk) != cur_mem_bytes {
        return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let needed_pages = bytes_to_pages(requested);
    let cur_pages = cur_mem_bytes / PAGE_SIZE;
    if needed_pages > cur_pages {
        let delta = needed_pages.saturating_sub(cur_pages);
        if ctx.mem.grow_pages(delta).is_err() {
            if !ctx.mem.can_grow_inline() {
                return SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: delta });
            }
            return SyscallOutcome::ok(i64::try_from(cur_brk).unwrap_or(0));
        }
    }
    if let Ok(p) = ctx.kernel.active_proc_mut() {
        p.brk_pos = requested;
    }
    SyscallOutcome::ok(i64::try_from(requested).unwrap_or(0))
}

/// `SYS_msync` (`nr = 227`).
pub fn sys_msync(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) -> SyscallOutcome {
    let pid = match ctx.kernel.active_proc() {
        Ok(p) => p.pid,
        Err(e) => return SyscallOutcome::err(e),
    };
    flush_shared_mmaps_range_mem(ctx.kernel, ctx.mem, pid, Some((addr, len)))
        .map(|()| 0)
        .into()
}

/// `SYS_munmap` (`nr = 215`).
pub fn sys_munmap(ctx: &mut SyscallCtx<'_>, addr: u64, len: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if len == 0 || (addr & SUBPAGE_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let aligned_4k_len = len.checked_add(SUBPAGE_MASK).ok_or(Errno::Einval)? & !SUBPAGE_MASK;
        let (pid, brk_pos) = {
            let p = ctx.kernel.active_proc()?;
            (p.pid, p.brk_pos)
        };
        flush_shared_mmaps_impl(ctx.kernel, ctx.mem, pid, Some((addr, aligned_4k_len)), true)?;
        let mem_bytes = ctx.mem.mem_len();
        if addr < align_up_page(brk_pos) || addr >= mem_bytes {
            return Ok(0);
        }
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            let reclaim_opt = match p.mmap_tails.remove(&addr) {
                Some((orig_4k_len, alloc_64k_len)) if orig_4k_len == aligned_4k_len => {
                    Some((addr, alloc_64k_len))
                }
                _ => {
                    let start_64k = align_up_page(addr);
                    let end_64k = addr.saturating_add(aligned_4k_len).min(mem_bytes) & !PAGE_MASK;
                    (end_64k > start_64k).then(|| (start_64k, end_64k.saturating_sub(start_64k)))
                }
            };
            if let Some((rec_start, rec_len)) = reclaim_opt {
                let clamped_len = rec_start
                    .saturating_add(rec_len)
                    .min(mem_bytes)
                    .saturating_sub(rec_start);
                if clamped_len > 0 {
                    insert_free_vma(&mut p.free_vmas, rec_start, clamped_len);
                }
            }
        }
        Ok(0)
    })();
    res.into()
}

/// `SYS_mmap` (`nr = 222`).
#[allow(clippy::too_many_arguments)]
pub fn sys_mmap(
    ctx: &mut SyscallCtx<'_>,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
) -> SyscallOutcome {
    if ctx.block_state() == SyscallBlockState::MemoryGrowFailed {
        return SyscallOutcome::err(Errno::Enomem);
    }
    if len == 0 || ((flags & MAP_FIXED) != 0 && (addr & SUBPAGE_MASK) != 0) {
        return SyscallOutcome::err(Errno::Einval);
    }
    if let Err(e) = ctx.kernel.active_proc() {
        return SyscallOutcome::err(e);
    }

    let file_backing = if (flags & MAP_ANONYMOUS) == 0 {
        let Ok(max_len) = usize::try_from(len) else {
            return SyscallOutcome::err(Errno::Enomem);
        };
        let path = match (|| -> Result<String, Errno> {
            let ofd_id = ctx.kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
            match &ofd.kind {
                OpenFileKind::VfsFile { path, .. } => Ok(path.clone()),
                _ => Err(Errno::Enodev),
            }
        })() {
            Ok(p) => p,
            Err(e) => return SyscallOutcome::err(e),
        };
        let view = ctx.kernel.build_proc_view();
        let bytes = match ctx.kernel.vfs.read_at(&path, offset, max_len, &view) {
            Ok(b) => b,
            Err(e) => return SyscallOutcome::err(e),
        };
        Some((path, bytes))
    } else {
        None
    };

    let pages = bytes_to_pages(len);
    let alloc_bytes = pages.saturating_mul(PAGE_SIZE);
    let aligned_4k_len = len.saturating_add(SUBPAGE_MASK) & !SUBPAGE_MASK;

    let base_addr = if (flags & MAP_FIXED) != 0 {
        let cur_bytes = ctx.mem.mem_len();
        let Some(needed_end) = addr.checked_add(len) else {
            return SyscallOutcome::err(Errno::Enomem);
        };
        if needed_end > cur_bytes {
            let needed_pages = bytes_to_pages(needed_end);
            let cur_pages = cur_bytes / PAGE_SIZE;
            if needed_pages > cur_pages {
                let delta = needed_pages.saturating_sub(cur_pages);
                if let Err(e) = ctx.mem.grow_pages(delta) {
                    if !ctx.mem.can_grow_inline() {
                        return SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: delta });
                    }
                    return SyscallOutcome::err(e);
                }
            }
        }
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            p.mmap_tails.remove(&addr);
            let start_64k = addr & !PAGE_MASK;
            let end_64k = align_up_page(needed_end);
            remove_free_vma_range(&mut p.free_vmas, start_64k, end_64k.saturating_sub(start_64k));
        }
        if let Err(e) = ctx.mem.validate_range(addr, len).and_then(|_| ctx.mem.zero_range(addr, len)) {
            return SyscallOutcome::err(e);
        }
        addr
    } else {
        let base = if let SyscallBlockState::MemoryGrown { base_addr, .. } = ctx.block_state() {
            base_addr
        } else {
            let reused = ctx
                .kernel
                .active_proc_mut()
                .ok()
                .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
            if let Some(reused_addr) = reused {
                if let Err(e) = ctx
                    .mem
                    .validate_range(reused_addr, alloc_bytes)
                    .and_then(|_| ctx.mem.zero_range(reused_addr, alloc_bytes))
                {
                    return SyscallOutcome::err(e);
                }
                reused_addr
            } else {
                let old_pages = ctx.mem.mem_len() / PAGE_SIZE;
                if let Err(e) = ctx.mem.grow_pages(pages) {
                    if !ctx.mem.can_grow_inline() {
                        return SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: pages });
                    }
                    return SyscallOutcome::err(e);
                }
                old_pages.saturating_mul(PAGE_SIZE)
            }
        };
        if let Ok(p) = ctx.kernel.active_proc_mut() {
            p.mmap_tails.insert(base, (aligned_4k_len, alloc_bytes));
        }
        base
    };

    if let Some((path, bytes)) = file_backing {
        if let Err(e) = ctx.mem.copy_out(base_addr, &bytes) {
            return SyscallOutcome::err(e);
        }
        if (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 {
            if let Ok(p) = ctx.kernel.active_proc_mut() {
                p.shared_mmaps.insert(base_addr, SharedMmap { len, path, offset });
            }
        }
    }

    SyscallOutcome::ok(i64::try_from(base_addr).unwrap_or(0))
}

/// `SYS_mprotect` (`nr = 226`) — flat-mode bring-up no-op (`docs/arch.md` §6.2).
pub fn sys_mprotect(_ctx: &SyscallCtx<'_>, _addr: u64, _len: u64, _prot: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

/// `SYS_madvise` (`nr = 233`) — advisory no-op.
pub fn sys_madvise(_ctx: &SyscallCtx<'_>, _addr: u64, _len: u64, _advice: i32) -> SyscallOutcome {
    SyscallOutcome::ok(0)
}

/// `SYS_mremap` (`nr = 216`) — unsupported without moving Wasm linear addresses (`ENOSYS`).
pub fn sys_mremap(
    _ctx: &SyscallCtx<'_>,
    _old_addr: u64,
    _old_size: u64,
    _new_size: u64,
    _flags: i32,
    _new_addr: u64,
) -> SyscallOutcome {
    SyscallOutcome::err(Errno::Enosys)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{MAP_PRIVATE, O_RDWR, PROT_READ};

    use super::*;
    use crate::fd::{FdEntry, alloc_lowest_fd};
    use crate::mem::SliceGuestMem;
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
        // Step 1 on SliceGuestMem: `brk` requests 1 page via `SyscallControl::GrowMemory`.
        let req = 4 * PAGE_SIZE + 0x2000;
        let step1 = {
            let mut sm = SliceGuestMem(&mut backing);
            let mut ctx = SyscallCtx::new(&mut h.kernel, 1, 1, 0, &mut sm);
            sys_brk(&mut ctx, req)
        };
        assert_eq!(step1, SyscallOutcome::Control(SyscallControl::GrowMemory { delta_pages: 1 }));

        // VM grows backing by 1 page and sets `MemoryGrown` before re-entering.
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

        // Non-fixed `mmap` on SliceGuestMem yields `GrowMemory { delta_pages: 2 }`, then returns base.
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
}
