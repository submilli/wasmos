//! M3-07 kernel unit tests for lazy per-thread `fork` frame buffer allocation
//! (`docs/abi.md` §3, §6, §8.1; `docs/arch.md` §7.1; `docs/arch-plan.md` M3-07).

#![allow(clippy::panic)]

use wasmos_abi::linux::{MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, PROT_NONE, PROT_READ, PROT_WRITE};
use wasmos_abi::{DEFAULT_FORK_FRAME_BUF_BYTES, Errno, PAGE_SIZE, kernel_block};

use super::mm::{sys_mmap, sys_mprotect, sys_munmap};
use super::process::sys_fork;
use super::seam::{SyscallControl, SyscallOutcome};
use super::SyscallHarness;
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, VMA_METADATA_BYTES};
use crate::mem::{GuestMem, GuestMemExt, PagePerm};
use crate::oom::OomPolicy;
use crate::state::ForkRequest;

fn read_kb(h: &SyscallHarness) -> kernel_block::KernelBlock {
    h.mem
        .read_struct::<kernel_block::KernelBlock>(SyscallHarness::KB_ADDR)
        .unwrap_or_else(|e| panic!("read kernel block failed: {e:?}"))
}

fn fb_vma_count(h: &SyscallHarness) -> usize {
    h.kernel
        .processes
        .get(&1)
        .map_or(0, |p| p.mm.iter_vmas().filter(|v| v.is_fork_frame_buffer()).count())
}

#[test]
fn sys_fork_lazily_allocates_frame_buffer_once_protects_it_and_resets_top() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let init_used = h.kernel.budget.used();
    let init_vmas = h.kernel.budget.vma_count();

    assert_eq!(h.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), None);
    assert_eq!(fb_vma_count(&h), 0);
    let kb0 = read_kb(&h);
    assert_eq!(kb0.frame_buf_start, 0);
    assert_eq!(kb0.frame_buf_end, 0);
    assert_eq!(kb0.frame_buf_top, 0);

    assert_eq!(
        h.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::Control(SyscallControl::Fork(ForkRequest::default()))
    );

    let fb = h
        .kernel
        .threads
        .get(&1)
        .and_then(|t| t.frame_buf_addr)
        .unwrap_or_else(|| panic!("first fork must allocate frame_buf_addr"));
    assert_eq!(fb % PAGE_SIZE, 0);
    assert_eq!(fb_vma_count(&h), 1);
    let expected_charge = DEFAULT_FORK_FRAME_BUF_BYTES.saturating_add(VMA_METADATA_BYTES);
    assert_eq!(h.kernel.budget.used(), init_used.saturating_add(expected_charge));
    assert_eq!(h.kernel.budget.vma_count(), init_vmas.saturating_add(1));

    let kb1 = read_kb(&h);
    assert_eq!(kb1.state, kernel_block::STATE_UNWINDING);
    assert_eq!(kb1.frame_buf_start, fb);
    assert_eq!(kb1.frame_buf_end, fb.saturating_add(DEFAULT_FORK_FRAME_BUF_BYTES));
    assert_eq!(kb1.frame_buf_top, fb);

    // Frame buffer is backed read-write and protected against guest munmap/mprotect/MAP_FIXED.
    assert_eq!(h.mem.write_u64(fb, 0x1122_3344_5566_7788), Ok(()));
    assert_eq!(h.mem.read_u64(fb), Ok(0x1122_3344_5566_7788));
    assert_eq!(
        h.call(|c| sys_munmap(c, fb, DEFAULT_FORK_FRAME_BUF_BYTES)),
        SyscallOutcome::err(Errno::Einval)
    );
    assert_eq!(
        h.call(|c| sys_mprotect(c, fb, DEFAULT_FORK_FRAME_BUF_BYTES, PROT_NONE)),
        SyscallOutcome::err(Errno::Eacces)
    );
    assert_eq!(
        h.call(|c| sys_mmap(
            c,
            fb,
            PAGE_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
            -1,
            0
        )),
        SyscallOutcome::err(Errno::Eacces)
    );

    // Simulate post-fork state + dirty/corrupted kernel-block frame_buf fields: second fork
    // must reuse the existing frame buffer without allocating or charging again, and reset fields.
    let mut dirty = kb1;
    dirty.state = kernel_block::STATE_RUNNING;
    dirty.frame_buf_start = 0xdead_beef;
    dirty.frame_buf_end = 0xdead_c0de;
    dirty.frame_buf_top = fb.saturating_add(4096);
    assert_eq!(h.mem.write_struct(SyscallHarness::KB_ADDR, &dirty), Ok(()));

    let used_after_first = h.kernel.budget.used();
    let vmas_after_first = h.kernel.budget.vma_count();
    assert_eq!(
        h.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::Control(SyscallControl::Fork(ForkRequest::default()))
    );
    assert_eq!(h.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), Some(fb));
    assert_eq!(fb_vma_count(&h), 1);
    assert_eq!(h.kernel.budget.used(), used_after_first);
    assert_eq!(h.kernel.budget.vma_count(), vmas_after_first);

    let kb2 = read_kb(&h);
    assert_eq!(kb2.state, kernel_block::STATE_UNWINDING);
    assert_eq!(kb2.frame_buf_start, fb);
    assert_eq!(kb2.frame_buf_end, fb.saturating_add(DEFAULT_FORK_FRAME_BUF_BYTES));
    assert_eq!(kb2.frame_buf_top, fb);
}

#[test]
fn sys_fork_refused_in_signal_handler_allocates_no_frame_buffer() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let init_used = h.kernel.budget.used();
    let init_vmas = h.kernel.budget.vma_count();
    let _ = h.mem.write_u32(
        SyscallHarness::KB_ADDR.saturating_add(kernel_block::SIG_DEPTH_OFFSET),
        1,
    );

    assert_eq!(
        h.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::err(Errno::Enosys)
    );
    assert_eq!(h.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), None);
    assert_eq!(fb_vma_count(&h), 0);
    assert_eq!(h.kernel.budget.used(), init_used);
    assert_eq!(h.kernel.budget.vma_count(), init_vmas);
    let kb = read_kb(&h);
    assert_eq!(kb.state, kernel_block::STATE_RUNNING);
    assert_eq!(kb.frame_buf_start, 0);
    assert_eq!(kb.frame_buf_end, 0);
    assert_eq!(kb.frame_buf_top, 0);
}

#[test]
fn sys_fork_frame_buffer_oom_vma_cap_and_kb_fault_leave_state_clean() {
    // 1. OomPolicy::Fail with < 512 KiB headroom -> -ENOMEM, STATE_RUNNING, zero leak.
    let mut h_fail = SyscallHarness::with_budget_config(
        600 << 10,
        OomPolicy::Fail,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let used0 = h_fail.kernel.budget.used();
    let vmas0 = h_fail.kernel.budget.vma_count();
    assert_eq!(
        h_fail.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(h_fail.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), None);
    assert_eq!(fb_vma_count(&h_fail), 0);
    assert_eq!(h_fail.kernel.budget.used(), used0);
    assert_eq!(h_fail.kernel.budget.vma_count(), vmas0);
    assert_eq!(h_fail.kernel.budget.oom_count(), 1);
    let kb = read_kb(&h_fail);
    assert_eq!(kb.state, kernel_block::STATE_RUNNING);
    assert_eq!(kb.frame_buf_start, 0);

    // 2. OomPolicy::KillOs at VMA cap -> -ENOMEM without killing OS.
    let mut h_vma = SyscallHarness::with_budget_config(8 << 20, OomPolicy::KillOs, 1, true);
    assert_eq!(
        h_vma.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(h_vma.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), None);
    assert_eq!(fb_vma_count(&h_vma), 0);
    assert_eq!(h_vma.kernel.budget.oom_kill_count(), 0);

    // 3. OomPolicy::KillOs crossing memory.max -> SyscallControl::OomKill("fork_frame_buf").
    let mut h_kill = SyscallHarness::with_budget_config(
        600 << 10,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let out = h_kill.call(|c| sys_fork(c, ForkRequest::default()));
    match out {
        SyscallOutcome::Control(SyscallControl::OomKill(diag)) => {
            assert_eq!(diag.operation, "fork_frame_buf");
            assert_eq!(diag.pid, 1);
        }
        other => panic!("expected OomKill for fork_frame_buf under KillOs, got {other:?}"),
    }
    assert_eq!(h_kill.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), None);
    assert_eq!(fb_vma_count(&h_kill), 0);

    // 4. Unwritable kernel block rolls back newly allocated frame buffer cleanly.
    let mut h_efault = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let used_ef0 = h_efault.kernel.budget.used();
    let vmas_ef0 = h_efault.kernel.budget.vma_count();
    let kb_page = SyscallHarness::KB_ADDR / PAGE_SIZE;
    h_efault.mem.set_page_perm(kb_page, PagePerm::RO);
    assert_eq!(
        h_efault.call(|c| sys_fork(c, ForkRequest::default())),
        SyscallOutcome::err(Errno::Efault)
    );
    assert_eq!(h_efault.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr), None);
    assert_eq!(fb_vma_count(&h_efault), 0);
    assert_eq!(h_efault.kernel.budget.used(), used_ef0);
    assert_eq!(h_efault.kernel.budget.vma_count(), vmas_ef0);
}
