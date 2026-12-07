//! Engine-free unit tests for M6-03 shared anonymous mappings (`MAP_SHARED | MAP_ANONYMOUS`),
//! once-per-object budget accounting, `clone_for_fork` aliasing, `mprotect`, `madvise`,
//! `mremap`, `OomPolicy::{KillOs, Fail}`, VMA cap, and `OomDiagnosis` (`docs/arch.md` §6.3,
//! §11.1, §11.4; `docs/arch-plan.md` M6-03).

#![allow(clippy::panic)]

use wasmos_abi::linux::{
    MADV_DONTFORK, MADV_DONTNEED, MADV_FREE, MADV_WIPEONFORK, MAP_ANONYMOUS, MAP_FIXED,
    MAP_PRIVATE, MAP_SHARED, MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE, MS_SYNC, PROT_NONE,
    PROT_READ, PROT_WRITE,
};
use wasmos_abi::{Errno, PAGE_SIZE};

use super::super::{sys_madvise, sys_mmap, sys_mprotect, sys_mremap, sys_msync, sys_munmap};
use crate::budget::{DEFAULT_MAX_VMAS_PER_OS, VMA_METADATA_BYTES};
use crate::mem::{GuestMem, PagePerm, VecGuestMem};
use crate::mm::VmaBacking;
use crate::oom::OomPolicy;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::{SyscallControl, SyscallOutcome};

const P: u64 = PAGE_SIZE;
const RW: i32 = PROT_READ | PROT_WRITE;
const SHARED_ANON: i32 = MAP_SHARED | MAP_ANONYMOUS;
const PRIV_ANON: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

fn expect_addr(out: SyscallOutcome) -> u64 {
    match out {
        SyscallOutcome::Done(a) if a > 0 => u64::try_from(a).unwrap_or(0),
        other => panic!("expected mapped address, got {other:?}"),
    }
}

#[test]
fn shared_anon_charges_once_to_object_and_releases_on_last_unmap() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();
    let base_vmas = h.kernel.budget.vma_count();
    let base_priv = h.kernel.processes.get(&1).map_or(0, |p| p.mm.committed_bytes());
    assert_eq!(h.kernel.shm.live_bytes(), 0);

    // Map 2 pages MAP_SHARED | MAP_ANONYMOUS.
    let addr = expect_addr(h.call(|c| sys_mmap(c, 0, 2 * P, RW, SHARED_ANON, -1, 0)));
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);
    assert_eq!(
        h.kernel.processes.get(&1).map_or(0, |p| p.mm.committed_bytes()),
        base_priv,
        "shared object must not be counted as private committed bytes"
    );
    assert_eq!(
        h.kernel.budget.used(),
        base_used.saturating_add(2 * P).saturating_add(VMA_METADATA_BYTES)
    );
    assert_eq!(h.kernel.budget.vma_count(), base_vmas.saturating_add(1));

    // Write across both pages and verify read-back through the shared backing.
    assert_eq!(h.mem.write_u64(addr, 0xDEAD_BEEF_CAFE_BABE), Ok(()));
    assert_eq!(h.mem.write_u64(addr.saturating_add(P), 0x1122_3344_5566_7788), Ok(()));
    assert_eq!(h.mem.read_u64(addr), Ok(0xDEAD_BEEF_CAFE_BABE));
    assert_eq!(h.mem.read_u64(addr.saturating_add(P)), Ok(0x1122_3344_5566_7788));

    // Partial munmap of page 0: object never shrinks (I10), so shm.live_bytes() stays 2 * P.
    assert_eq!(h.call(|c| sys_munmap(c, addr, P)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);
    assert_eq!(h.mem.read_u64(addr), Err(Errno::Efault));
    assert_eq!(h.mem.read_u64(addr.saturating_add(P)), Ok(0x1122_3344_5566_7788));
    if let Some(p) = h.kernel.processes.get(&1) {
        assert_eq!(p.mm.check_invariants(), Ok(()));
    }

    // Unmapping the last page drops the SharedMemObject and releases all 2 * P + VMA metadata.
    assert_eq!(h.call(|c| sys_munmap(c, addr.saturating_add(P), P)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    assert_eq!(h.kernel.budget.used(), base_used);
    assert_eq!(h.kernel.budget.vma_count(), base_vmas);
}

#[test]
fn shared_anon_prot_none_mprotect_madvise_and_msync() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();

    // PROT_NONE shared anonymous mapping still charges the shared object once at creation.
    let addr = expect_addr(h.call(|c| sys_mmap(c, 0, 2 * P, PROT_NONE, SHARED_ANON, -1, 0)));
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);
    assert_eq!(
        h.kernel.budget.used(),
        base_used.saturating_add(2 * P).saturating_add(VMA_METADATA_BYTES)
    );
    assert_eq!(h.mem.read_u64(addr), Err(Errno::Efault));

    // mprotect PROT_NONE -> RW adds zero extra byte charge.
    assert_eq!(h.call(|c| sys_mprotect(c, addr, 2 * P, RW)), SyscallOutcome::ok(0));
    assert_eq!(
        h.kernel.budget.used(),
        base_used.saturating_add(2 * P).saturating_add(VMA_METADATA_BYTES)
    );
    assert_eq!(h.mem.write_u64(addr, 0xAAAA_BBBB_CCCC_DDDD), Ok(()));

    // mprotect RW -> RO blocks writes, allows reads.
    assert_eq!(h.call(|c| sys_mprotect(c, addr, P, PROT_READ)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u64(addr), Ok(0xAAAA_BBBB_CCCC_DDDD));
    assert_eq!(h.mem.write_u64(addr, 1), Err(Errno::Efault));

    // MADV_DONTNEED on shared anonymous mapping must NOT discard content or release object charge.
    assert_eq!(h.call(|c| sys_mprotect(c, addr, P, PROT_NONE)), SyscallOutcome::ok(0));
    assert_eq!(h.call(|c| sys_madvise(c, addr, P, MADV_DONTNEED)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);
    assert_eq!(h.call(|c| sys_mprotect(c, addr, P, RW)), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_u64(addr), Ok(0xAAAA_BBBB_CCCC_DDDD));

    // MADV_WIPEONFORK and MADV_FREE are rejected on shared mappings; msync is a no-op.
    assert_eq!(h.call(|c| sys_madvise(c, addr, P, MADV_WIPEONFORK)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_madvise(c, addr, P, MADV_FREE)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_msync(c, addr, 2 * P, MS_SYNC)), SyscallOutcome::ok(0));

    // MADV_DONTFORK excludes the shared VMA from clone_for_fork without touching the parent.
    assert_eq!(h.call(|c| sys_madvise(c, addr, P, MADV_DONTFORK)), SyscallOutcome::ok(0));
    let snap = h
        .kernel
        .processes
        .get(&1)
        .unwrap_or_else(|| panic!("missing pid 1"))
        .mm
        .clone_for_fork(&[]);
    assert_eq!(snap.shared_objects.len(), 1);
    assert_eq!(snap.shared_objects.first().map(|v| (v.start, v.len, v.object_offset)), Some((addr + P, P, P)));
}

#[test]
fn shared_anon_aliases_across_fork_and_survives_parent_unmap_until_child_drops() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let addr = expect_addr(h.call(|c| sys_mmap(c, 0, 2 * P, RW, SHARED_ANON, -1, 0)));
    assert_eq!(h.mem.write_u64(addr, 0x1234_5678_9ABC_DEF0), Ok(()));
    assert_eq!(h.mem.write_u32(addr.saturating_add(16), 10), Ok(()));

    let mut snap = h
        .kernel
        .processes
        .get(&1)
        .unwrap_or_else(|| panic!("missing pid 1"))
        .mm
        .clone_for_fork(&[]);
    assert_eq!(snap.shared_objects.len(), 1);
    let shm_entry = snap.shared_objects.first().unwrap_or_else(|| panic!("missing shm")).clone();
    assert_eq!(shm_entry.object.ref_count(), 4, "parent VMA + child VMA + ForkSharedObjectVma + local clone");

    // Charging child_mm must NOT charge the 2*P shared object a second time.
    let used_before_child = h.kernel.budget.used();
    assert_eq!(snap.child_mm.charge_initial(&h.kernel.budget, false), Ok(()));
    let child_delta = h.kernel.budget.used().saturating_sub(used_before_child);
    let expected_child = snap
        .child_mm
        .committed_bytes()
        .saturating_add(u64::try_from(snap.child_mm.vma_count()).unwrap_or(0).saturating_mul(VMA_METADATA_BYTES));
    assert_eq!(child_delta, expected_child);
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);

    // Map the shared object into a separate child VecGuestMem and verify bidirectional aliasing.
    let mut child_mem = VecGuestMem::new(usize::try_from(addr.saturating_add(4 * P)).unwrap_or(0));
    assert_eq!(
        child_mem.map_shared_pages(
            shm_entry.start,
            shm_entry.len,
            &shm_entry.object,
            shm_entry.object_offset,
            PagePerm::from(shm_entry.prot),
        ),
        Ok(())
    );
    assert_eq!(child_mem.read_u64(addr), Ok(0x1234_5678_9ABC_DEF0));
    assert_eq!(child_mem.write_u64(addr.saturating_add(P), 0xFEED_FACE_CAFE_0001), Ok(()));
    assert_eq!(h.mem.read_u64(addr.saturating_add(P)), Ok(0xFEED_FACE_CAFE_0001));
    assert_eq!(child_mem.atomic_cmpxchg_u32(addr.saturating_add(16), 10, 42), Ok(Ok(10)));
    assert_eq!(h.mem.atomic_load_u32(addr.saturating_add(16)), Ok(42));

    // Parent unmaps its mapping: child still sees bytes and shm remains charged.
    assert_eq!(h.call(|c| sys_munmap(c, addr, 2 * P)), SyscallOutcome::ok(0));
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);
    assert_eq!(child_mem.read_u64(addr), Ok(0x1234_5678_9ABC_DEF0));

    // Drop child memory + snapshot + parent process -> shm and budget both return to zero.
    drop(shm_entry);
    drop(child_mem);
    drop(snap);
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    h.kernel.processes.clear();
    assert_eq!(h.kernel.budget.used(), 0);
    assert_eq!(h.kernel.budget.vma_count(), 0);
}

#[test]
fn shared_anon_mremap_preserves_aliasing_on_move_grow_and_shrink() {
    let mut h = SyscallHarness::with_budget_config(
        8 << 20,
        OomPolicy::KillOs,
        DEFAULT_MAX_VMAS_PER_OS,
        true,
    );
    let base_used = h.kernel.budget.used();
    let addr = expect_addr(h.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)));
    assert_eq!(h.mem.write_u64(addr, 0xABCD_1234), Ok(()));

    // Keep an independent alias to verify mremap keeps the exact same shared object.
    let obj = match h.kernel.processes.get(&1).and_then(|p| p.mm.vma_at(addr)).map(|v| &v.backing) {
        Some(VmaBacking::SharedObject { object, .. }) => object.clone(),
        other => panic!("expected SharedObject VMA, got {other:?}"),
    };
    let mut peer = VecGuestMem::new(usize::try_from(8 * P).unwrap_or(0));
    assert_eq!(peer.map_shared_pages(2 * P, P, &obj, 0, PagePerm::RW), Ok(()));
    assert_eq!(peer.read_u64(2 * P), Ok(0xABCD_1234));

    // MREMAP_DONTUNMAP is refused on shared mappings.
    assert_eq!(
        h.call(|c| sys_mremap(c, addr, P, P, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, 0)),
        SyscallOutcome::err(Errno::Einval)
    );

    // Grow in-place from 1 page to 2 pages: object grows monotonically and charges delta once.
    let grown = expect_addr(h.call(|c| sys_mremap(c, addr, P, 2 * P, MREMAP_MAYMOVE, 0)));
    assert_eq!(grown, addr);
    assert_eq!(obj.size(), 2 * P);
    assert_eq!(h.kernel.shm.live_bytes(), 2 * P);
    assert_eq!(h.mem.write_u64(grown, 0x9999_8888), Ok(()));
    assert_eq!(peer.read_u64(2 * P), Ok(0x9999_8888), "grow must preserve aliasing");

    // Move via MREMAP_FIXED to a fresh address: aliasing stays intact and old address unmaps.
    let target = addr.saturating_add(4 * P);
    let moved = expect_addr(h.call(|c| {
        sys_mremap(c, grown, 2 * P, 2 * P, MREMAP_MAYMOVE | MREMAP_FIXED, target)
    }));
    assert_eq!(moved, target);
    assert_eq!(h.mem.read_u64(grown), Err(Errno::Efault));
    assert_eq!(peer.write_u64(2 * P, 0x5555_6666), Ok(()));
    assert_eq!(h.mem.read_u64(moved), Ok(0x5555_6666), "move must preserve aliasing");

    // Shrink from 2 pages to 1 page: object never shrinks (I10), tail unmaps in caller.
    let shrunk = expect_addr(h.call(|c| sys_mremap(c, moved, 2 * P, P, 0, 0)));
    assert_eq!(shrunk, moved);
    assert_eq!(obj.size(), 2 * P);
    assert_eq!(h.mem.read_u64(moved.saturating_add(P)), Err(Errno::Efault));
    assert_eq!(h.mem.read_u64(moved), Ok(0x5555_6666));

    // Cleanup returns all budget to baseline.
    assert_eq!(h.call(|c| sys_munmap(c, moved, P)), SyscallOutcome::ok(0));
    drop(peer);
    drop(obj);
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    assert_eq!(h.kernel.budget.used(), base_used);
}

#[test]
fn shared_anon_enforces_oom_policy_vma_cap_and_reports_shm_in_diagnosis() {
    let limit = 1 << 20; // 1 MiB
    // 1. Oversized single request fails with ENOMEM without killing the OS.
    let mut h = SyscallHarness::with_budget_config(limit, OomPolicy::KillOs, DEFAULT_MAX_VMAS_PER_OS, true);
    assert_eq!(
        h.call(|c| sys_mmap(c, 0, 2 << 20, RW, SHARED_ANON, -1, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(h.kernel.budget.oom_kill_count(), 0);
    assert_eq!(h.kernel.shm.live_bytes(), 0);

    // 2. Allocate 8 pages (512 KiB) shared anon, then cross limit -> KillOs diagnosis names "shm".
    let _ = expect_addr(h.call(|c| sys_mmap(c, 0, 8 * P, RW, SHARED_ANON, -1, 0)));
    assert_eq!(h.kernel.shm.live_bytes(), 8 * P);
    match h.call(|c| sys_mmap(c, 0, 8 * P, RW, SHARED_ANON, -1, 0)) {
        SyscallOutcome::Control(SyscallControl::OomKill(diag)) => {
            assert_eq!(diag.operation, "mmap");
            assert!(
                diag.largest_consumers
                    .iter()
                    .any(|c| c.pid == 0 && c.name == "shm" && c.bytes == 8 * P),
                "OomDiagnosis must list shm consumer: {:?}",
                diag.largest_consumers
            );
        }
        other => panic!("expected OomKill, got {other:?}"),
    }
    h.kernel.processes.clear();
    assert_eq!(h.kernel.shm.live_bytes(), 0);
    assert_eq!(h.kernel.budget.used(), 0);

    // 3. OomPolicy::Fail returns ENOMEM cleanly without leaking shm bytes.
    let mut hf = SyscallHarness::with_budget_config(limit, OomPolicy::Fail, DEFAULT_MAX_VMAS_PER_OS, true);
    let a = expect_addr(hf.call(|c| sys_mmap(c, 0, 8 * P, RW, SHARED_ANON, -1, 0)));
    assert_eq!(
        hf.call(|c| sys_mmap(c, 0, 8 * P, RW, SHARED_ANON, -1, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(hf.kernel.shm.live_bytes(), 8 * P);
    // MAP_FIXED replacing private mapping with shared anon works cleanly.
    let priv_a = expect_addr(hf.call(|c| sys_mmap(c, 0, P, RW, PRIV_ANON, -1, 0)));
    let _ = expect_addr(hf.call(|c| sys_mmap(c, priv_a, P, RW, SHARED_ANON | MAP_FIXED, -1, 0)));
    assert_eq!(hf.kernel.shm.live_bytes(), 9 * P);
    assert_eq!(hf.call(|c| sys_munmap(c, a, 8 * P)), SyscallOutcome::ok(0));
    assert_eq!(hf.call(|c| sys_munmap(c, priv_a, P)), SyscallOutcome::ok(0));
    assert_eq!(hf.kernel.shm.live_bytes(), 0);

    // 4. VMA cap returns ENOMEM without killing OS or leaking SharedMemObject.
    let mut hv = SyscallHarness::with_budget_config(16 << 20, OomPolicy::KillOs, 2, true);
    let m1 = expect_addr(hv.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)));
    assert_eq!(hv.kernel.budget.vma_count(), 2);
    assert_eq!(
        hv.call(|c| sys_mmap(c, 0, P, RW, SHARED_ANON, -1, 0)),
        SyscallOutcome::err(Errno::Enomem)
    );
    assert_eq!(hv.kernel.budget.oom_kill_count(), 0);
    assert_eq!(hv.kernel.shm.live_bytes(), P);
    assert_eq!(hv.call(|c| sys_munmap(c, m1, P)), SyscallOutcome::ok(0));
    assert_eq!(hv.kernel.shm.live_bytes(), 0);
}
