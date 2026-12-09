//! Engine-free unit tests for M6-07 shared futex keys (`docs/arch.md` §9.4; `docs/arch-plan.md`
//! M6-07): cross-process `WAIT`/`WAKE`/`BITSET`/`REQUEUE`/`CMP_REQUEUE`/`WAKE_OP`,
//! `FUTEX_PRIVATE_FLAG` isolation, `PROT_NONE`/`PROT_READ` permissions, `mremap` address shifts,
//! cross-process PI futexes (`LOCK_PI`/`UNLOCK_PI`/`WAIT_REQUEUE_PI`/`CMP_REQUEUE_PI`), and
//! cross-process robust-list & PI owner-death handoff.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use wasmos_abi::linux::{
    AT_FDCWD, FUTEX_OWNER_DIED, FUTEX_WAITERS, MAP_ANONYMOUS, MAP_FIXED, MAP_SHARED,
    MREMAP_FIXED, MREMAP_MAYMOVE, O_CREAT, O_RDWR, PROT_NONE, PROT_READ, PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::*;
use crate::mem::{GuestMem, VecGuestMem};
use crate::mm::{MmapBackingReq, MmapRequest, SharedObjectRef, VmaBacking};
use crate::state::KernelState;
use crate::state::tests::insert_test_proc_and_thread;
use crate::syscall::fs::{sys_ftruncate, sys_openat};
use crate::syscall::mm::{sys_mmap, sys_mprotect, sys_mremap, sys_munmap};
use crate::syscall::seam::{SyscallCtx, begin_syscall, run_handler_step};
use crate::syscall::{SyscallHarness, SyscallOutcome};

const P: u64 = PAGE_SIZE;
const RW: i32 = PROT_READ | PROT_WRITE;
const SHARED_ANON: i32 = MAP_SHARED | MAP_ANONYMOUS;

fn i32_op(cmd: u32) -> i32 {
    i32::from_ne_bytes(cmd.to_ne_bytes())
}

fn expect_u64(out: SyscallOutcome) -> u64 {
    match out {
        SyscallOutcome::Done(v) if v >= 0 => u64::try_from(v).unwrap_or(0),
        other => panic!("expected non-negative Done, got {other:?}"),
    }
}

fn step_in(
    k: &mut KernelState,
    mem: &mut VecGuestMem,
    pid: i32,
    tid: i32,
    fresh: bool,
    f: impl FnOnce(&mut SyscallCtx<'_>) -> SyscallOutcome,
) -> SyscallOutcome {
    if fresh {
        begin_syscall(k, tid);
    }
    let mut ctx = SyscallCtx::new(k, pid, tid, SyscallHarness::DEFAULT_SP, mem);
    run_handler_step(&mut ctx, f)
}

#[allow(clippy::too_many_arguments)]
fn fx(
    k: &mut KernelState,
    mem: &mut VecGuestMem,
    pid: i32,
    tid: i32,
    fresh: bool,
    uaddr: u64,
    op: u32,
    val: u32,
    t2: u64,
    uaddr2: u64,
    val3: u32,
) -> SyscallOutcome {
    step_in(k, mem, pid, tid, fresh, |c| {
        sys_futex(c, uaddr, i32_op(op), i32_op(val), t2, uaddr2, i32_op(val3))
    })
}

#[allow(clippy::too_many_arguments)]
fn map_shared_into_proc(
    k: &mut KernelState,
    mem: &mut VecGuestMem,
    pid: i32,
    fixed_addr: u64,
    len: u64,
    obj: &SharedObjectRef,
    obj_offset: u64,
    prot: i32,
) {
    let end = fixed_addr.saturating_add(len);
    if end > mem.mem_len() {
        assert_eq!(mem.grow_pages(end.saturating_sub(mem.mem_len()).div_ceil(P)), Ok(()));
    }
    let req = MmapRequest {
        addr: fixed_addr,
        len,
        prot,
        flags: MAP_SHARED | MAP_FIXED,
        backing: MmapBackingReq::Anonymous,
    };
    let p = k.processes.get_mut(&pid).unwrap_or_else(|| panic!("missing proc {pid}"));
    let plan = p.mm.plan_mmap(&req, Some(mem.mem_len())).unwrap_or_else(|e| panic!("plan: {e:?}"));
    assert_eq!(mem.map_shared_pages(plan.start, plan.aligned_len, obj, obj_offset, plan.prot.into()), Ok(()));
    let _ = p.mm.commit_mmap_with_commit(
        &plan,
        MmapBackingReq::SharedObject { object: obj.clone(), offset: obj_offset, writable: (prot & PROT_WRITE) != 0 },
        true,
    );
}

fn setup_two_procs() -> (SyscallHarness, VecGuestMem) {
    let mut h = SyscallHarness::new();
    insert_test_proc_and_thread(&mut h.kernel, 2, 20, SyscallHarness::KB_ADDR);
    let mem2_id = h.kernel.alloc_mem_id();
    if let Some(p2) = h.kernel.processes.get_mut(&2) {
        p2.mem_id = mem2_id;
    }
    let mem2 = VecGuestMem::new(usize::try_from(16 * P).unwrap_or(0));
    let _ = h.grow_scratch(12);
    (h, mem2)
}

fn shared_obj_at(h: &SyscallHarness, addr: u64) -> SharedObjectRef {
    match h.kernel.processes.get(&1).and_then(|p| p.mm.vma_at(addr)).map(|v| &v.backing) {
        Some(VmaBacking::SharedObject { object, .. }) => object.clone(),
        other => panic!("expected SharedObject VMA, got {other:?}"),
    }
}

#[test]
fn shared_futex_matches_across_processes_at_different_addresses_and_vma_offsets() {
    let (mut h, mut mem2) = setup_two_procs();

    let path1 = h.alloc_cstr("/dev/shm/fx_off");
    let fd1 = i32::try_from(expect_u64(h.call(|c| sys_openat(c, AT_FDCWD, path1, O_CREAT | O_RDWR, 0o600)))).unwrap_or(-1);
    assert_eq!(h.call(|c| sys_ftruncate(c, fd1, 2 * P)), SyscallOutcome::ok(0));
    let addr1 = expect_u64(h.call(|c| sys_mmap(c, 0, 2 * P, RW, MAP_SHARED, fd1, 0)));

    let path2 = 0x2_0000_u64;
    assert_eq!(mem2.write_bytes(path2, b"/dev/shm/fx_off\0"), Ok(()));
    let fd2 = i32::try_from(expect_u64(
        step_in(&mut h.kernel, &mut mem2, 2, 20, true, |c| sys_openat(c, AT_FDCWD, path2, O_RDWR, 0)),
    ))
    .unwrap_or(-1);
    let addr2 = expect_u64(step_in(&mut h.kernel, &mut mem2, 2, 20, true, |c| {
        sys_mmap(c, 8 * P, P, RW, MAP_SHARED | MAP_FIXED, fd2, P)
    }));
    assert_ne!(addr1.saturating_add(P), addr2);

    let (u1, u2) = (addr1.saturating_add(P).saturating_add(0x40), addr2.saturating_add(0x40));
    assert_eq!(h.mem.write_u32(u1, 11), Ok(()));
    assert_eq!(mem2.read_u32(u2), Ok(11));

    let k1 = h.kernel.resolve_futex_key_for_proc(1, u1, false);
    assert_eq!(k1, h.kernel.resolve_futex_key_for_proc(2, u2, false));
    assert!(matches!(k1, Ok(FutexKey::Shared { offset, .. }) if offset == P + 0x40));

    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, u1, FUTEX_WAIT_BITSET, 11, 0, 0, 0b010), SyscallOutcome::Block);
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, u2, FUTEX_WAKE_BITSET, 1, 0, 0, 0b100), SyscallOutcome::ok(0));
    assert_eq!(mem2.write_u32(u2, 12), Ok(()));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, u2, FUTEX_WAKE_BITSET, 1, 0, 0, 0b010), SyscallOutcome::ok(1));
    assert!(h.kernel.is_thread_runnable(1));
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, false, u1, FUTEX_WAIT_BITSET, 11, 0, 0, 0b010), SyscallOutcome::ok(0));
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn private_flag_isolates_shared_mappings_and_prot_none_returns_efault() {
    let (mut h, mut mem2) = setup_two_procs();

    let addr1 = expect_u64(h.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)));
    let obj = shared_obj_at(&h, addr1);
    map_shared_into_proc(&mut h.kernel, &mut mem2, 2, addr1, P, &obj, 0, PROT_READ);
    assert_eq!(h.mem.write_u32(addr1, 5), Ok(()));

    // 1. `FUTEX_PRIVATE_FLAG` on a shared mapping is isolated from shared wakes and peer processes.
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, addr1, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 5, 0, 0, 0), SyscallOutcome::Block);
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, addr1, FUTEX_WAKE, 1, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, addr1, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0), SyscallOutcome::ok(0));
    insert_test_proc_and_thread(&mut h.kernel, 1, 2, SyscallHarness::KB_ADDR);
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 2, true, addr1, FUTEX_WAKE, 1, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 2, true, addr1, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0), SyscallOutcome::ok(1));
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, false, addr1, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 5, 0, 0, 0), SyscallOutcome::ok(0));

    // 2. `PROT_READ` allows `FUTEX_WAIT` but refuses `FUTEX_LOCK_PI`; already-woken waiter survives `PROT_NONE`.
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, addr1, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::err(Errno::Efault));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, addr1, FUTEX_WAIT, 5, 0, 0, 0), SyscallOutcome::Block);
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, addr1, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, addr1, FUTEX_WAKE, 1, 0, 0, 0), SyscallOutcome::ok(1));
    insert_test_proc_and_thread(&mut h.kernel, 2, 21, SyscallHarness::KB_ADDR);
    assert_eq!(step_in(&mut h.kernel, &mut mem2, 2, 21, true, |c| sys_mprotect(c, addr1, P, PROT_NONE)), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, false, addr1, FUTEX_WAIT, 5, 0, 0, 0), SyscallOutcome::ok(0));

    // 3. `PROT_NONE` shared VMA returns `EFAULT` on both `FUTEX_WAKE` and `FUTEX_WAIT`.
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, addr1, FUTEX_WAKE, 1, 0, 0, 0), SyscallOutcome::err(Errno::Efault));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, addr1, FUTEX_WAIT, 5, 0, 0, 0), SyscallOutcome::err(Errno::Efault));
}

#[test]
fn shared_requeue_wake_op_and_spurious_wakeup_after_mremap_work_across_processes() {
    let (mut h, mut mem2) = setup_two_procs();

    let addr1 = expect_u64(h.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)));
    let obj = shared_obj_at(&h, addr1);
    let addr2 = 10 * P;
    map_shared_into_proc(&mut h.kernel, &mut mem2, 2, addr2, P, &obj, 0, RW);

    let (src1, dst1, src2) = (addr1, addr1.saturating_add(0x80), addr2);
    assert_eq!(h.mem.write_u32(src1, 100), Ok(()));
    assert_eq!(h.mem.write_u32(dst1, 50), Ok(()));

    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, src2, FUTEX_WAIT, 100, 0, 0, 0), SyscallOutcome::Block);
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, src1, FUTEX_CMP_REQUEUE, 0, 1, dst1, 100), SyscallOutcome::ok(1));
    let dst_key = FutexKey::shared(obj.id(), 0x80);
    assert_eq!(h.kernel.futex_queues.front_tid(dst_key), Some(20));

    // Sibling thread relocates Process 2's mapping via `mremap(MREMAP_FIXED)` while tid 20 is
    // blocked; spurious wakeup must re-read the relocated address (`12*P + 0x80`) and stay blocked.
    insert_test_proc_and_thread(&mut h.kernel, 2, 21, SyscallHarness::KB_ADDR);
    let moved2 = 12 * P;
    assert_eq!(
        step_in(&mut h.kernel, &mut mem2, 2, 21, true, |c| sys_mremap(c, addr2, P, P, MREMAP_MAYMOVE | MREMAP_FIXED, moved2)),
        SyscallOutcome::ok(i64::try_from(moved2).unwrap_or(0))
    );
    let _ = h.kernel.wake_thread(20);
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, false, src2, FUTEX_WAIT, 100, 0, 0, 0), SyscallOutcome::Block);
    assert_eq!(h.kernel.futex_queues.front_tid(dst_key), Some(20));

    let wake_op = (FUTEX_OP_ADD << 28) | (FUTEX_OP_CMP_EQ << 24) | (1 << 12) | 50;
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, src1, FUTEX_WAKE_OP, 0, 1, dst1, wake_op), SyscallOutcome::ok(1));
    assert_eq!(mem2.read_u32(moved2.saturating_add(0x80)), Ok(51));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, false, src2, FUTEX_WAIT, 100, 0, 0, 0), SyscallOutcome::ok(0));
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn shared_pi_futex_handoff_requeue_pi_and_alias_rejection_work_across_processes() {
    let (mut h, mut mem2) = setup_two_procs();

    let addr1 = expect_u64(h.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)));
    let obj = shared_obj_at(&h, addr1);
    let alias1 = addr1.saturating_add(2 * P);
    map_shared_into_proc(&mut h.kernel, &mut h.mem, 1, alias1, P, &obj, 0, RW);
    let addr2 = 10 * P;
    map_shared_into_proc(&mut h.kernel, &mut mem2, 2, addr2, P, &obj, 0, RW);

    // Distinct virtual addresses aliasing the same `(object_id, offset)` are rejected (`EINVAL`).
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, addr1, FUTEX_WAIT_REQUEUE_PI, 0, 0, alias1, 0), SyscallOutcome::err(Errno::Einval));
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, addr1, FUTEX_CMP_REQUEUE_PI, 1, 1, alias1, 0), SyscallOutcome::err(Errno::Einval));

    // Direct shared `FUTEX_LOCK_PI` / `FUTEX_UNLOCK_PI` handoff across processes.
    let (pi1, pi2) = (addr1, addr2);
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, pi1, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(mem2.read_u32(pi2), Ok(1));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, pi2, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::Block);
    assert_eq!(h.kernel.futex_queues.pi_owner(FutexKey::shared(obj.id(), 0)), Some(1));
    assert_eq!(h.mem.read_u32(pi1), Ok(1 | FUTEX_WAITERS));
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, pi1, FUTEX_UNLOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(mem2.read_u32(pi2), Ok(20));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, false, pi2, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, pi2, FUTEX_UNLOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));

    // Cross-process `FUTEX_WAIT_REQUEUE_PI` -> `FUTEX_CMP_REQUEUE_PI`.
    let (cond1, cond2) = (addr1.saturating_add(0x40), addr2.saturating_add(0x40));
    assert_eq!(h.mem.write_u32(cond1, 7), Ok(()));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, cond2, FUTEX_WAIT_REQUEUE_PI, 7, 0, pi2, 0), SyscallOutcome::Block);
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, cond1, FUTEX_CMP_REQUEUE_PI, 1, 0, pi1, 7), SyscallOutcome::ok(1));
    assert_eq!(mem2.read_u32(pi2), Ok(20));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, false, cond2, FUTEX_WAIT_REQUEUE_PI, 7, 0, pi2, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, pi2, FUTEX_UNLOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    assert!(h.kernel.futex_queues.is_empty());
}

#[test]
fn shared_robust_list_and_pi_owner_death_wake_peer_process_including_after_unmap() {
    let (mut h, mut mem2) = setup_two_procs();

    let addr1 = expect_u64(h.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)));
    let obj = shared_obj_at(&h, addr1);
    let addr2 = 10 * P;
    map_shared_into_proc(&mut h.kernel, &mut mem2, 2, addr2, P, &obj, 0, RW);

    // 1. Cross-process non-PI robust mutex + 2. Cross-process PI mutex owner death.
    let (head, node1, futex_off) = (h.alloc(32), addr1.saturating_add(0x100), 8_u64);
    let (rob1, rob2) = (node1.saturating_add(futex_off), addr2.saturating_add(0x108));
    assert_eq!(h.mem.write_u64(head, node1), Ok(()));
    assert_eq!(h.mem.write_u64(head.saturating_add(8), futex_off), Ok(()));
    assert_eq!(h.mem.write_u64(head.saturating_add(16), 0), Ok(()));
    assert_eq!(h.mem.write_u64(node1, head), Ok(()));
    assert_eq!(h.mem.write_u32(rob1, 1 | FUTEX_WAITERS), Ok(()));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 20, true, rob2, FUTEX_WAIT, 1 | FUTEX_WAITERS, 0, 0, 0), SyscallOutcome::Block);

    let (pi1, pi2) = (addr1, addr2);
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, pi1, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    insert_test_proc_and_thread(&mut h.kernel, 2, 21, SyscallHarness::KB_ADDR);
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 21, true, pi2, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::Block);

    h.kernel.exit_thread_futex_state(&mut h.mem, 1, 1, head);
    assert_eq!(mem2.read_u32(rob2), Ok(FUTEX_OWNER_DIED | FUTEX_WAITERS));
    assert!(h.kernel.is_thread_runnable(20));
    assert_eq!(mem2.read_u32(pi2), Ok(21 | FUTEX_OWNER_DIED));
    assert!(h.kernel.is_thread_runnable(21));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 21, false, pi2, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 21, true, pi2, FUTEX_UNLOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));

    // 3. Unmapped-owner edge case: Process 1 unmaps `pi1` before dying -> tid 21 wakes with `ESRCH`.
    assert_eq!(fx(&mut h.kernel, &mut h.mem, 1, 1, true, pi1, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::ok(0));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 21, true, pi2, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::Block);
    assert_eq!(h.call(|c| sys_munmap(c, addr1, P)), SyscallOutcome::ok(0));
    h.kernel.exit_thread_futex_state(&mut h.mem, 1, 1, 0);
    h.kernel.mark_thread_dead(1);
    assert!(h.kernel.is_thread_runnable(21));
    assert_eq!(fx(&mut h.kernel, &mut mem2, 2, 21, false, pi2, FUTEX_LOCK_PI, 0, 0, 0, 0), SyscallOutcome::err(Errno::Esrch));
    assert!(h.kernel.futex_queues.is_empty());
}
