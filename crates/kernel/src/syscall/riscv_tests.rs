//! Tests for `riscv_hwprobe` and `riscv_flush_icache` against [`SyscallHarness`].

#![allow(clippy::panic)]

use wasmos_abi::DEFAULT_TASK_SIZE;
use wasmos_abi::linux::RISCV_HWPROBE_WHICH_CPUS;

use super::*;
use crate::mem::{GuestMem, PagePerm};
use crate::syscall::SyscallHarness;

fn write_keys(h: &mut SyscallHarness, keys: &[i64]) -> u64 {
    let len = u64::try_from(keys.len()).unwrap_or(0).saturating_mul(16);
    let ptr = h.alloc(len);
    for (i, &key) in keys.iter().enumerate() {
        let at = ptr.saturating_add(u64::try_from(i).unwrap_or(0).saturating_mul(16));
        assert_eq!(h.mem.write_u64(at, u64::from_ne_bytes(key.to_ne_bytes())), Ok(()));
        assert_eq!(h.mem.write_u64(at.saturating_add(8), 0xdead_beef), Ok(()));
    }
    ptr
}

fn read_pairs(h: &SyscallHarness, ptr: u64, n: usize) -> Vec<(i64, u64)> {
    (0..n)
        .map(|i| {
            let at = ptr.saturating_add(u64::try_from(i).unwrap_or(0).saturating_mul(16));
            let key = h.mem.read_u64(at).unwrap_or_else(|e| panic!("key: {e:?}"));
            let value = h.mem.read_u64(at.saturating_add(8)).unwrap_or_else(|e| panic!("value: {e:?}"));
            (i64::from_ne_bytes(key.to_ne_bytes()), value)
        })
        .collect()
}

#[test]
fn hwprobe_reports_ima_fd_c_v_zba_zbb_zbs_and_fast_misaligned() {
    let mut h = SyscallHarness::new();
    let keys = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 4_000, -5];
    let ptr = write_keys(&mut h, &keys);
    let n = u64::try_from(keys.len()).unwrap_or(0);
    let ext = RISCV_HWPROBE_IMA_FD
        | RISCV_HWPROBE_IMA_C
        | RISCV_HWPROBE_IMA_V
        | RISCV_HWPROBE_EXT_ZBA
        | RISCV_HWPROBE_EXT_ZBB
        | RISCV_HWPROBE_EXT_ZBS;
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, ptr, n, 0, 0, 0)), SyscallOutcome::ok(0));
    assert_eq!(
        read_pairs(&h, ptr, keys.len()),
        [
            (0, 0),                                  // mvendorid
            (1, 0),                                  // marchid
            (2, 0),                                  // mimpid
            (3, RISCV_HWPROBE_BASE_BEHAVIOR_IMA),    // base behavior: IMA
            (4, ext),                                // F, D, C, V, Zba, Zbb, Zbs
            (5, RISCV_HWPROBE_MISALIGNED_FAST),
            (6, 0),                                  // no Zicboz
            (7, DEFAULT_TASK_SIZE - 1),
            (8, 1_000_000_000),                      // the time CSR counts nanoseconds
            (9, RISCV_HWPROBE_MISALIGNED_FAST),
            (-1, 0),                                 // unknown keys
            (-1, 0),
            (-1, 0),
        ]
    );
    // No pairs is a valid question with no answers.
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, 0, 0, 0, 0, 0)), SyscallOutcome::ok(0));
}

#[test]
fn hwprobe_answers_for_any_set_naming_an_online_cpu() {
    let mut h = SyscallHarness::new();
    h.kernel.vcpu_count = 4;
    let ptr = write_keys(&mut h, &[RISCV_HWPROBE_KEY_IMA_EXT_0]);
    let set = h.alloc(16);
    let probe_with = |h: &mut SyscallHarness, mask: u64, size: u64, cpus: u64| {
        assert_eq!(h.mem.write_u64(set, mask), Ok(()));
        h.call(|c| sys_riscv_hwprobe(c, ptr, 1, size, cpus, 0))
    };
    assert_eq!(probe_with(&mut h, 0b0100, 8, set), SyscallOutcome::ok(0));
    assert_eq!(probe_with(&mut h, 0b0001, 1, set), SyscallOutcome::ok(0));
    // Only CPUs that do not exist, an empty set, or a set of size 0 name no online CPU.
    assert_eq!(probe_with(&mut h, 0b1_0000, 8, set), SyscallOutcome::err(Errno::Einval));
    assert_eq!(probe_with(&mut h, 0, 8, set), SyscallOutcome::err(Errno::Einval));
    assert_eq!(probe_with(&mut h, 1, 0, set), SyscallOutcome::err(Errno::Einval));
    // A size beyond the kernel's mask is cut to it, as on Linux.
    assert_eq!(probe_with(&mut h, 1, 4_096, set), SyscallOutcome::ok(0));
    // A set that cannot be read.
    assert_eq!(probe_with(&mut h, 1, 8, 0), SyscallOutcome::err(Errno::Efault));
}

#[test]
fn hwprobe_refuses_flags_and_unreadable_pairs() {
    let mut h = SyscallHarness::new();
    let ptr = write_keys(&mut h, &[RISCV_HWPROBE_KEY_BASE_BEHAVIOR]);
    let which = i32::try_from(RISCV_HWPROBE_WHICH_CPUS).unwrap_or(0);
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, ptr, 1, 0, 0, which)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(read_pairs(&h, ptr, 1), [(RISCV_HWPROBE_KEY_BASE_BEHAVIOR, 0xdead_beef)]);
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, 0, 1, 0, 0, 0)), SyscallOutcome::err(Errno::Efault));
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, u64::MAX - 7, 1, 0, 0, 0)), SyscallOutcome::err(Errno::Efault));
    // Pairs on a read-only page cannot be answered.
    h.mem.set_page_perm(3, PagePerm::RO);
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, 0x3_0000, 1, 0, 0, 0)), SyscallOutcome::err(Errno::Efault));
    // More pairs than one copy holds are all answered.
    let many = vec![RISCV_HWPROBE_KEY_IMA_EXT_0; 600];
    let ptr = write_keys(&mut h, &many);
    assert_eq!(h.call(|c| sys_riscv_hwprobe(c, ptr, 600, 0, 0, 0)), SyscallOutcome::ok(0));
    let ext = RISCV_HWPROBE_IMA_FD
        | RISCV_HWPROBE_IMA_C
        | RISCV_HWPROBE_IMA_V
        | RISCV_HWPROBE_EXT_ZBA
        | RISCV_HWPROBE_EXT_ZBB
        | RISCV_HWPROBE_EXT_ZBS;
    assert!(read_pairs(&h, ptr, 600).iter().all(|&p| p == (RISCV_HWPROBE_KEY_IMA_EXT_0, ext)));
}

#[test]
fn flush_icache_accepts_zero_and_local_only() {
    let mut h = SyscallHarness::new();
    assert_eq!(h.call(|c| sys_riscv_flush_icache(c, 0, 0, 0)), SyscallOutcome::ok(0));
    assert_eq!(
        h.call(|c| sys_riscv_flush_icache(c, 0, u64::MAX, SYS_RISCV_FLUSH_ICACHE_LOCAL)),
        SyscallOutcome::ok(0)
    );
    assert_eq!(h.call(|c| sys_riscv_flush_icache(c, 0, 0, 2)), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.call(|c| sys_riscv_flush_icache(c, 0, 0, 3)), SyscallOutcome::err(Errno::Einval));
}
