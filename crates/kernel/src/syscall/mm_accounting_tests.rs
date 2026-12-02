//! Engine-free unit tests for M3-05 commit accounting, `OomPolicy::{KillOs, Fail}`, oversized
//! request `ENOMEM`, VMA cap, `tmpfs` `ENOSPC`, `/proc/meminfo`, and `/sys/fs/cgroup/memory.*`.

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    AT_FDCWD, MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_RDWR, PROT_NONE, PROT_READ,
    PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::{sys_brk, sys_madvise, sys_mmap, sys_mprotect, sys_mremap, sys_munmap};
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, VMA_METADATA_BYTES};
use crate::oom::OomPolicy;
use crate::syscall::fs::sys_openat;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::io::sys_write;
use crate::syscall::seam::{SyscallControl, SyscallOutcome};

const RW: i32 = PROT_READ | PROT_WRITE;
const ANON: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

#[test]
fn commit_charge_release_prot_none_madvise_brk_and_mremap() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();
    let base_vmas = h.kernel.budget.vma_count();
    assert!(base_used >= PAGE_SIZE.saturating_mul(3));
    assert_eq!(base_vmas, 1);

    // 1. PROT_NONE anonymous mapping holds no pages and costs only VMA metadata.
    let guard_len = PAGE_SIZE.saturating_mul(4);
    let guard_addr = match h.call(|c| sys_mmap(c, 0, guard_len, PROT_NONE, ANON, -1, 0)) {
        SyscallOutcome::Done(a) if a > 0 => u64::try_from(a).unwrap_or(0),
        other => panic!("PROT_NONE mmap failed: {other:?}"),
    };
    assert_eq!(h.kernel.budget.used(), base_used.saturating_add(VMA_METADATA_BYTES));
    assert_eq!(h.kernel.budget.vma_count(), base_vmas.saturating_add(1));

    // Upgrading PROT_NONE -> RW charges all 4 pages.
    assert_eq!(
        h.call(|c| sys_mprotect(c, guard_addr, guard_len, RW)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.kernel.budget.used(),
        base_used.saturating_add(guard_len).saturating_add(VMA_METADATA_BYTES)
    );

    // Downgrading RW -> PROT_NONE keeps content and stays charged.
    assert_eq!(
        h.call(|c| sys_mprotect(c, guard_addr, guard_len, PROT_NONE)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(
        h.kernel.budget.used(),
        base_used.saturating_add(guard_len).saturating_add(VMA_METADATA_BYTES)
    );

    // MADV_DONTNEED on PROT_NONE private anonymous pages drops the committed page charge!
    assert_eq!(
        h.call(|c| sys_madvise(c, guard_addr, guard_len, MADV_DONTNEED)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.kernel.budget.used(), base_used.saturating_add(VMA_METADATA_BYTES));

    // Unmapping releases VMA metadata too.
    assert_eq!(
        h.call(|c| sys_munmap(c, guard_addr, guard_len)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.kernel.budget.used(), base_used);
    assert_eq!(h.kernel.budget.vma_count(), base_vmas);

    // 2. brk grow charges pages and brk shrink releases them.
    let brk0 = SyscallHarness::INITIAL_BRK;
    let brk1 = brk0.saturating_add(PAGE_SIZE.saturating_mul(2));
    assert_eq!(
        h.call(|c| sys_brk(c, brk1)),
        SyscallOutcome::ok(i64::try_from(brk1).unwrap_or(0))
    );
    assert!(h.kernel.budget.used() >= base_used.saturating_add(PAGE_SIZE.saturating_mul(2)));
    assert_eq!(
        h.call(|c| sys_brk(c, brk0)),
        SyscallOutcome::ok(i64::try_from(brk0).unwrap_or(0))
    );
    assert_eq!(h.kernel.budget.used(), base_used);

    // 3. mremap grow charges delta and shrink releases delta.
    let m_addr = match h.call(|c| sys_mmap(c, 0, PAGE_SIZE, RW, ANON, -1, 0)) {
        SyscallOutcome::Done(a) if a > 0 => u64::try_from(a).unwrap_or(0),
        other => panic!("mmap failed: {other:?}"),
    };
    let after_1 = h.kernel.budget.used();
    assert_eq!(
        h.call(|c| sys_mremap(
            c,
            m_addr,
            PAGE_SIZE,
            PAGE_SIZE.saturating_mul(3),
            wasmos_abi::linux::MREMAP_MAYMOVE,
            0,
        )),
        SyscallOutcome::ok(i64::try_from(m_addr).unwrap_or(0))
    );
    assert_eq!(
        h.kernel.budget.used(),
        after_1.saturating_add(PAGE_SIZE.saturating_mul(2))
    );
    assert_eq!(
        h.call(|c| sys_mremap(c, m_addr, PAGE_SIZE.saturating_mul(3), PAGE_SIZE, 0, 0)),
        SyscallOutcome::ok(i64::try_from(m_addr).unwrap_or(0))
    );
    assert_eq!(h.kernel.budget.used(), after_1);
    assert_eq!(h.call(|c| sys_munmap(c, m_addr, PAGE_SIZE)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.budget.used(), base_used);

    // Dropping the process releases its entire budget to zero.
    h.kernel.processes.clear();
    assert_eq!(h.kernel.budget.used(), 0);
    assert_eq!(h.kernel.budget.vma_count(), 0);
}

#[test]
fn kill_os_fail_oversize_vma_cap_enospc_and_proc_cgroup_files() {
    // A. KillOs: single request > limit returns ENOMEM without ending OS; incremental over-limit
    //    yields SyscallControl::OomKill with diagnosis.
    let limit = 1 << 20; // 1 MiB
    let mut h = SyscallHarness::with_budget_config(
        limit,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, 2 << 20, RW, ANON, -1, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(h.kernel.budget.oom_kill_count(), 0);

    // Stored-data growth in tmpfs returns ENOSPC without ending the OS.
    let tmp_path = h.alloc_cstr("/tmp/fill");
    let fd = match h.call(|c| sys_openat(c, AT_FDCWD, tmp_path, O_CREAT | O_RDWR, 0o644)) {
        SyscallOutcome::Done(fd) if fd >= 3 => i32::try_from(fd).unwrap_or(-1),
        other => panic!("openat /tmp/fill: {other:?}"),
    };
    let buf = h.alloc(65_536);
    let mut saw_enospc = false;
    for _ in 0..32 {
        match h.call(|c| sys_write(c, fd, buf, 65_536)) {
            SyscallOutcome::Done(n) if n > 0 => {}
            SyscallOutcome::Done(v) if v == Errno::Enospc.to_syscall_ret() => {
                saw_enospc = true;
                break;
            }
            other => panic!("unexpected tmpfs write outcome: {other:?}"),
        }
    }
    assert!(saw_enospc, "tmpfs growth must fail with ENOSPC");
    assert_eq!(h.kernel.budget.oom_kill_count(), 0);

    // Now a commit charge that cannot fit in remaining budget triggers KillOs!
    let outcome = h.call(|c| sys_mmap(c, 0, PAGE_SIZE.saturating_mul(8), RW, ANON, -1, 0));
    match outcome {
        SyscallOutcome::Control(SyscallControl::OomKill(diag)) => {
            assert_eq!(diag.pid, 1);
            assert_eq!(diag.process_name, "/bin/test");
            assert_eq!(diag.operation, "mmap");
            assert_eq!(diag.limit_bytes, limit);
            assert!(diag.requested_bytes >= PAGE_SIZE.saturating_mul(8));
            assert!(!diag.largest_consumers.is_empty());
        }
        other => panic!("expected OomKill, got {other:?}"),
    }
    assert_eq!(h.kernel.budget.oom_count(), 1);
    assert_eq!(h.kernel.budget.oom_kill_count(), 1);

    // B. Fail policy + /proc/meminfo + /sys/fs/cgroup/memory.*.
    let mut hf = SyscallHarness::with_budget_config(
        limit,
        OomPolicy::Fail,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let mut hit_enomem = false;
    for _ in 0..32 {
        match hf.call(|c| sys_mmap(c, 0, PAGE_SIZE.saturating_mul(2), RW, ANON, -1, 0)) {
            SyscallOutcome::Done(a) if a > 0 => {}
            SyscallOutcome::Done(v) if v == Errno::Enomem.to_syscall_ret() => {
                hit_enomem = true;
                break;
            }
            other => panic!("unexpected Fail-policy mmap outcome: {other:?}"),
        }
    }
    assert!(hit_enomem);
    assert_eq!(hf.kernel.budget.oom_count(), 1);
    assert_eq!(hf.kernel.budget.oom_kill_count(), 0);

    let view = hf.kernel.build_proc_view();
    assert_eq!(
        hf.kernel.vfs.read_all("/sys/fs/cgroup/memory.max", &view),
        Ok(format!("{limit}\n").into_bytes())
    );
    assert_eq!(
        hf.kernel.vfs.read_all("/sys/fs/cgroup/memory.current", &view),
        Ok(format!("{}\n", hf.kernel.budget.used()).into_bytes())
    );
    assert_eq!(
        hf.kernel.vfs.read_all("/sys/fs/cgroup/memory.events", &view),
        Ok(b"low 0\nhigh 0\nmax 1\noom 1\noom_kill 0\noom_group_kill 0\n".to_vec())
    );
    let meminfo = String::from_utf8(
        hf.kernel.vfs.read_all("/proc/meminfo", &view).unwrap_or_default(),
    )
    .unwrap_or_default();
    assert!(meminfo.contains("MemTotal:           1024 kB"));
    assert!(meminfo.contains("CommitLimit:        1024 kB"));
    assert!(meminfo.contains("Committed_AS:"));

    // C. VMA cap returns ENOMEM without ending OS even under KillOs.
    let mut hv = SyscallHarness::with_budget_config(16 << 20, OomPolicy::KillOs, 5, true);
    let mut mapped = Vec::new();
    let mut hit_cap = false;
    for i in 0..10 {
        let prot = if i % 2 == 0 { PROT_NONE } else { PROT_READ };
        match hv.call(|c| sys_mmap(c, 0, PAGE_SIZE, prot, ANON, -1, 0)) {
            SyscallOutcome::Done(a) if a > 0 => mapped.push(u64::try_from(a).unwrap_or(0)),
            SyscallOutcome::Done(v) if v == Errno::Enomem.to_syscall_ret() => {
                hit_cap = true;
                break;
            }
            other => panic!("unexpected VMA-cap outcome: {other:?}"),
        }
    }
    assert!(hit_cap, "must hit VMA cap with ENOMEM");
    assert_eq!(hv.kernel.budget.oom_kill_count(), 0);
    assert_eq!(hv.kernel.budget.vma_count(), 5);
    if let Some(first) = mapped.pop() {
        assert_eq!(hv.call(|c| sys_munmap(c, first, PAGE_SIZE)), SyscallOutcome::ok(0));
        assert!(matches!(
            hv.call(|c| sys_mmap(c, 0, PAGE_SIZE, PROT_NONE, ANON, -1, 0)),
            SyscallOutcome::Done(a) if a > 0
        ));
    }
    hv.kernel.processes.clear();
    assert_eq!(hv.kernel.budget.used(), 0);
    assert_eq!(hv.kernel.budget.vma_count(), 0);
}
