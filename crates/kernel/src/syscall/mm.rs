//! Engine-free virtual memory syscalls (`brk`, `mmap`, `munmap`, `msync`, `mprotect`,
//! `madvise`, `mremap`) and `MAP_SHARED` VFS writeback helpers.

use wasmos_abi::linux::{MAP_ANONYMOUS, MAP_FIXED, MAP_SHARED, PROT_WRITE};
use wasmos_abi::{Errno, PAGE_SIZE};

use crate::fd::OpenFileKind;
use crate::mem::GuestMemory;
use crate::mm::{SharedMmap, insert_free_vma, remove_free_vma_range, take_free_vma};
use crate::state::KernelState;

use super::SyscallEnv;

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
    mem: &dyn GuestMemory,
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
    mem: &dyn GuestMemory,
    pid: i32,
    range: Option<(u64, u64)>,
) -> Result<(), Errno> {
    flush_shared_mmaps_impl(kernel, mem, pid, range, false)
}

/// `SYS_brk` (`nr = 214`).
pub fn sys_brk(env: &mut dyn SyscallEnv, requested: u64) -> Result<i64, Errno> {
    let cur_brk = env.kernel().active_proc()?.brk_pos;
    if requested <= cur_brk {
        return Ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let cur_mem_bytes = env.mem_len();
    if align_up_page(cur_brk) != cur_mem_bytes {
        return Ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    let needed_pages = bytes_to_pages(requested);
    let cur_pages = cur_mem_bytes / PAGE_SIZE;
    if needed_pages > cur_pages
        && env.grow_pages(needed_pages.saturating_sub(cur_pages)).is_err()
    {
        return Ok(i64::try_from(cur_brk).unwrap_or(0));
    }
    if let Ok(p) = env.kernel_mut().active_proc_mut() {
        p.brk_pos = requested;
    }
    Ok(i64::try_from(requested).unwrap_or(0))
}

/// `SYS_msync` (`nr = 227`).
pub fn sys_msync(env: &mut dyn SyscallEnv, addr: u64, len: u64) -> Result<i64, Errno> {
    let pid = env.kernel().active_proc()?.pid;
    let mut res = Ok(());
    env.with_kernel_and_mem(&mut |kernel, mem| {
        res = flush_shared_mmaps_range_mem(kernel, mem, pid, Some((addr, len)));
    });
    res?;
    Ok(0)
}

/// `SYS_munmap` (`nr = 215`).
pub fn sys_munmap(env: &mut dyn SyscallEnv, addr: u64, len: u64) -> Result<i64, Errno> {
    if len == 0 || (addr & SUBPAGE_MASK) != 0 {
        return Err(Errno::Einval);
    }
    let aligned_4k_len = len.checked_add(SUBPAGE_MASK).ok_or(Errno::Einval)? & !SUBPAGE_MASK;
    let (pid, brk_pos) = {
        let p = env.kernel().active_proc()?;
        (p.pid, p.brk_pos)
    };
    {
        let mut res = Ok(());
        env.with_kernel_and_mem(&mut |kernel, mem| {
            res = flush_shared_mmaps_impl(kernel, mem, pid, Some((addr, aligned_4k_len)), true);
        });
        res?;
    }
    let mem_bytes = env.mem_len();
    if addr < align_up_page(brk_pos) || addr >= mem_bytes {
        return Ok(0);
    }
    if let Ok(p) = env.kernel_mut().active_proc_mut() {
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
}

/// `SYS_mmap` (`nr = 222`).
pub fn sys_mmap(
    env: &mut dyn SyscallEnv,
    addr: u64,
    len: u64,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: u64,
) -> Result<i64, Errno> {
    if len == 0 || ((flags & MAP_FIXED) != 0 && (addr & SUBPAGE_MASK) != 0) {
        return Err(Errno::Einval);
    }
    let _ = env.kernel().active_proc()?;

    let file_backing = if (flags & MAP_ANONYMOUS) == 0 {
        let max_len = usize::try_from(len).map_err(|_| Errno::Enomem)?;
        let path = {
            let k = env.kernel();
            let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
            match &ofd.kind {
                OpenFileKind::VfsFile { path, .. } => path.clone(),
                _ => return Err(Errno::Enodev),
            }
        };
        let bytes = {
            let k = env.kernel();
            let view = k.build_proc_view();
            k.vfs.read_at(&path, offset, max_len, &view)?
        };
        Some((path, bytes))
    } else {
        None
    };

    let pages = bytes_to_pages(len);
    let alloc_bytes = pages.saturating_mul(PAGE_SIZE);
    let aligned_4k_len = len.saturating_add(SUBPAGE_MASK) & !SUBPAGE_MASK;

    let base_addr = if (flags & MAP_FIXED) != 0 {
        let cur_bytes = env.mem_len();
        let needed_end = addr.checked_add(len).ok_or(Errno::Enomem)?;
        if needed_end > cur_bytes {
            let needed_pages = bytes_to_pages(needed_end);
            let cur_pages = cur_bytes / PAGE_SIZE;
            if needed_pages > cur_pages {
                env.grow_pages(needed_pages.saturating_sub(cur_pages))?;
            }
        }
        if let Ok(p) = env.kernel_mut().active_proc_mut() {
            p.mmap_tails.remove(&addr);
            let start_64k = addr & !PAGE_MASK;
            let end_64k = align_up_page(needed_end);
            remove_free_vma_range(&mut p.free_vmas, start_64k, end_64k.saturating_sub(start_64k));
        }
        let _ = env.validate_range(addr, len)?;
        env.zero_range(addr, len)?;
        addr
    } else {
        let reused = env
            .kernel_mut()
            .active_proc_mut()
            .ok()
            .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes));
        let base = if let Some(reused_addr) = reused {
            let _ = env.validate_range(reused_addr, alloc_bytes)?;
            env.zero_range(reused_addr, alloc_bytes)?;
            reused_addr
        } else {
            let old_pages = env.mem_len() / PAGE_SIZE;
            env.grow_pages(pages)?;
            old_pages.saturating_mul(PAGE_SIZE)
        };
        if let Ok(p) = env.kernel_mut().active_proc_mut() {
            p.mmap_tails.insert(base, (aligned_4k_len, alloc_bytes));
        }
        base
    };

    if let Some((path, bytes)) = file_backing {
        env.write_bytes(base_addr, &bytes)?;
        if (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 {
            if let Ok(p) = env.kernel_mut().active_proc_mut() {
                p.shared_mmaps.insert(base_addr, SharedMmap { len, path, offset });
            }
        }
    }

    Ok(i64::try_from(base_addr).unwrap_or(0))
}

/// `SYS_mprotect` (`nr = 226`) — flat-mode bring-up no-op (`docs/arch.md` §6.2).
pub fn sys_mprotect(_env: &mut dyn SyscallEnv, _addr: u64, _len: u64, _prot: i32) -> Result<i64, Errno> {
    Ok(0)
}

/// `SYS_madvise` (`nr = 233`) — advisory no-op.
pub fn sys_madvise(_env: &mut dyn SyscallEnv, _addr: u64, _len: u64, _advice: i32) -> Result<i64, Errno> {
    Ok(0)
}

/// `SYS_mremap` (`nr = 216`) — unsupported without moving Wasm linear addresses (`ENOSYS`).
pub fn sys_mremap(
    _env: &mut dyn SyscallEnv,
    _old_addr: u64,
    _old_size: u64,
    _new_size: u64,
    _flags: i32,
    _new_addr: u64,
) -> Result<i64, Errno> {
    Err(Errno::Enosys)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::{MAP_PRIVATE, O_RDWR, PROT_READ};

    use super::*;
    use crate::fd::{FdEntry, alloc_lowest_fd};
    use crate::syscall::TestSyscallEnv;

    const RW: i32 = PROT_READ | PROT_WRITE;
    const ANON_PRIV: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

    #[test]
    fn brk_grows_within_and_across_pages_and_stops_at_mmap_boundary() {
        let mut env = TestSyscallEnv::new();
        let initial_end = env.mem_len();
        if let Ok(p) = env.kernel.active_proc_mut() {
            p.brk_pos = initial_end;
        }
        assert_eq!(sys_brk(&mut env, 0), Ok(i64::try_from(initial_end).unwrap_or(0)));

        let step1 = initial_end.saturating_add(0x4000);
        assert_eq!(sys_brk(&mut env, step1), Ok(i64::try_from(step1).unwrap_or(0)));
        assert_eq!(env.mem_len(), initial_end.saturating_add(PAGE_SIZE));

        // Sub-page bump inside already-grown Wasm page does not allocate another page.
        let step2 = initial_end.saturating_add(0x9000);
        assert_eq!(sys_brk(&mut env, step2), Ok(i64::try_from(step2).unwrap_or(0)));
        assert_eq!(env.mem_len(), initial_end.saturating_add(PAGE_SIZE));

        // Once an anonymous mmap grows linear memory above aligned brk, brk refuses to collide.
        assert!(sys_mmap(&mut env, 0, 4096, RW, ANON_PRIV, -1, 0).is_ok());
        assert_eq!(
            sys_brk(&mut env, step2.saturating_add(PAGE_SIZE)),
            Ok(i64::try_from(step2).unwrap_or(0))
        );
    }

    #[test]
    fn anon_mmap_munmap_reuses_vma_and_zeros_dirty_memory_plus_map_fixed() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_mmap(&mut env, 0, 0, PROT_READ, ANON_PRIV, -1, 0), Err(Errno::Einval));
        assert_eq!(sys_munmap(&mut env, 0x1001, 4096), Err(Errno::Einval));

        let Ok(addr1_i64) = sys_mmap(&mut env, 0, 8192, RW, ANON_PRIV, -1, 0) else {
            panic!("expected first mmap to succeed");
        };
        let addr1 = u64::try_from(addr1_i64).unwrap_or(0);
        assert_eq!(env.write_bytes(addr1, b"dirty-bytes!"), Ok(()));
        assert_eq!(sys_munmap(&mut env, addr1, 8192), Ok(0));

        // Next anonymous mmap of <= 64 KiB reuses the freed VMA and zeroes dirty contents.
        assert_eq!(sys_mmap(&mut env, 0, 4096, RW, ANON_PRIV, -1, 0), Ok(addr1_i64));
        assert_eq!(env.read_bytes(addr1, 12), Ok(vec![0_u8; 12]));

        // MAP_FIXED at a higher 64 KiB boundary grows linear memory using needed_pages - cur_pages.
        let fixed_target = addr1.saturating_add(2_u64.saturating_mul(PAGE_SIZE));
        assert_eq!(
            sys_mmap(&mut env, fixed_target, 8192, RW, ANON_PRIV | MAP_FIXED, -1, 0),
            Ok(i64::try_from(fixed_target).unwrap_or(0))
        );
        assert_eq!(env.mem_len(), fixed_target.saturating_add(PAGE_SIZE));
        assert_eq!(sys_mprotect(&mut env, fixed_target, 4096, PROT_READ), Ok(0));
        assert_eq!(sys_madvise(&mut env, fixed_target, 4096, 0), Ok(0));
        assert_eq!(sys_mremap(&mut env, fixed_target, 4096, 8192, 0, 0), Err(Errno::Enosys));
    }

    #[test]
    fn map_shared_msync_and_exit_flush_writeback_to_vfs() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(env.kernel.vfs.ensure_file("/shared.dat", 0o644, true, false), Ok(()));
        assert_eq!(
            env.kernel.vfs.write_at("/shared.dat", 0, b"hello world!", false),
            Ok((12, 12))
        );

        let kind = OpenFileKind::VfsFile { path: "/shared.dat".to_string(), offset: 0, dir_index: 0 };
        let ofd_id = env.kernel.alloc_ofd(kind, O_RDWR);
        let file_fd = if let Ok(p) = env.kernel.active_proc_mut() {
            let fd = alloc_lowest_fd(&p.fds, 3).unwrap_or(3);
            p.fds.insert(fd, FdEntry { ofd_id, cloexec: false });
            fd
        } else {
            panic!("missing active proc");
        };

        let Ok(mapped_i64) = sys_mmap(&mut env, 0, 12, RW, MAP_SHARED, file_fd, 0) else {
            panic!("expected MAP_SHARED mmap to succeed");
        };
        let mapped_addr = u64::try_from(mapped_i64).unwrap_or(0);
        assert_eq!(env.read_bytes(mapped_addr, 12), Ok(b"hello world!".to_vec()));

        assert_eq!(env.write_bytes(mapped_addr, b"WASM-KERNEL!"), Ok(()));
        assert_eq!(sys_msync(&mut env, mapped_addr, 12), Ok(0));
        let view2 = env.kernel.build_proc_view();
        assert_eq!(env.kernel.vfs.read_at("/shared.dat", 0, 12, &view2), Ok(b"WASM-KERNEL!".to_vec()));

        assert_eq!(env.write_bytes(mapped_addr.saturating_add(5), b"SHARED!"), Ok(()));
        assert_eq!(flush_shared_mmaps_range_mem(&mut env.kernel, &env.mem, 1, None), Ok(()));
        let view3 = env.kernel.build_proc_view();
        assert_eq!(env.kernel.vfs.read_at("/shared.dat", 0, 12, &view3), Ok(b"WASM-SHARED!".to_vec()));

        assert_eq!(sys_munmap(&mut env, mapped_addr, 12), Ok(0));
        assert!(env.kernel.active_proc().is_ok_and(|p| p.shared_mmaps.is_empty()));
    }
}
