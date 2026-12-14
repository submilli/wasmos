//! `prctl(PR_SET_CHILD_SUBREAPER)` and `prctl(PR_GET_CHILD_SUBREAPER)`.

use wasmos_abi::Errno;
use wasmos_abi::linux::{PR_GET_CHILD_SUBREAPER, PR_SET_CHILD_SUBREAPER};
use wasmos_abi::syscalls::nr;

use crate::mem::GuestMem;
use crate::state::ThreadEntry;
use crate::syscall::{SyscallHarness, SyscallOutcome};

fn prctl(h: &mut SyscallHarness, option: i32, arg2: u64) -> SyscallOutcome {
    let opt = u64::from(u32::from_ne_bytes(option.to_ne_bytes()));
    h.step_nr(nr::PRCTL, &[opt, arg2, 0, 0, 0])
}

fn get(h: &mut SyscallHarness) -> Option<u32> {
    let out = h.alloc(8);
    let _ = h.mem.write_u32(out, 0xdead_beef);
    (prctl(h, PR_GET_CHILD_SUBREAPER, out) == SyscallOutcome::ok(0)).then(|| h.mem.read_u32(out).unwrap_or(99))
}

#[test]
fn set_and_get_child_subreaper() {
    let mut h = SyscallHarness::new();
    assert_eq!(get(&mut h), Some(0), "a process starts without the mark");
    assert_eq!(prctl(&mut h, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));
    assert_eq!(get(&mut h), Some(1));
    assert_eq!(prctl(&mut h, PR_SET_CHILD_SUBREAPER, 0), SyscallOutcome::ok(0));
    assert_eq!(get(&mut h), Some(0));
    // Any non-zero arg2 sets it, and GET reports it as 1 (`!!arg2`).
    assert_eq!(prctl(&mut h, PR_SET_CHILD_SUBREAPER, 0x1_0000_0000), SyscallOutcome::ok(0));
    assert_eq!(get(&mut h), Some(1));
    assert_eq!(h.kernel.processes.get(&1).map(|p| p.child_subreaper), Some(true));
}

#[test]
fn get_child_subreaper_to_a_bad_pointer_is_efault() {
    let mut h = SyscallHarness::new();
    assert_eq!(prctl(&mut h, PR_GET_CHILD_SUBREAPER, 0), SyscallOutcome::err(Errno::Efault));
    assert_eq!(prctl(&mut h, PR_GET_CHILD_SUBREAPER, u64::MAX - 2), SyscallOutcome::err(Errno::Efault));
}

#[test]
fn the_mark_belongs_to_the_process_not_the_thread() {
    let mut h = SyscallHarness::new();
    h.kernel.threads.insert(2, ThreadEntry::new(2, 1, 0x3_0000));
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.threads.push(2);
    }
    assert_eq!(prctl(&mut h, PR_SET_CHILD_SUBREAPER, 1), SyscallOutcome::ok(0));
    h.tid = 2;
    assert_eq!(get(&mut h), Some(1));
    assert_eq!(prctl(&mut h, PR_SET_CHILD_SUBREAPER, 0), SyscallOutcome::ok(0));
    h.tid = 1;
    assert_eq!(get(&mut h), Some(0));
}

#[test]
fn other_options_keep_succeeding_without_effect() {
    let mut h = SyscallHarness::new();
    let name = h.alloc_cstr("worker");
    for (option, arg2) in [(15, name), (38, 1), (4, 0), (0, 0), (-1, 0)] {
        assert_eq!(prctl(&mut h, option, arg2), SyscallOutcome::ok(0), "option {option}");
    }
    assert_eq!(get(&mut h), Some(0));
}

#[test]
fn the_instruction_set_of_generated_code_is_rv64_until_set() {
    use wasmos_abi::linux::{EM_AARCH64, EM_RISCV, PR_GET_DYNCODE_ARCH, PR_SET_DYNCODE_ARCH};

    use crate::mm::CodeArch;

    let mut h = SyscallHarness::new();
    let machine = |value: u64| SyscallOutcome::ok(i64::try_from(value).unwrap_or(0));
    assert_eq!(prctl(&mut h, PR_GET_DYNCODE_ARCH, 0), machine(EM_RISCV));
    assert_eq!(prctl(&mut h, PR_SET_DYNCODE_ARCH, EM_AARCH64), SyscallOutcome::ok(0));
    assert_eq!(prctl(&mut h, PR_GET_DYNCODE_ARCH, 0), machine(EM_AARCH64));
    assert_eq!(h.kernel.processes.get(&1).map(|p| p.mm.code_arch()), Some(CodeArch::Aarch64));
    // A `fork` child has what its parent had.
    let child = h.kernel.processes.get(&1).map(|p| p.mm.clone_for_fork(&[]).child_mm.code_arch());
    assert_eq!(child, Some(CodeArch::Aarch64));
    // Any other machine is refused and changes nothing.
    for other in [0, 62, u64::MAX] {
        assert_eq!(prctl(&mut h, PR_SET_DYNCODE_ARCH, other), SyscallOutcome::err(Errno::Einval));
    }
    assert_eq!(prctl(&mut h, PR_GET_DYNCODE_ARCH, 0), machine(EM_AARCH64));
    assert_eq!(prctl(&mut h, PR_SET_DYNCODE_ARCH, EM_RISCV), SyscallOutcome::ok(0));
    assert_eq!(prctl(&mut h, PR_GET_DYNCODE_ARCH, 0), machine(EM_RISCV));
}
