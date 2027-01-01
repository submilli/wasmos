//! `clone3` argument checks and the process it creates.

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_PARENT_SETTID, CLONE_PIDFD, CLONE_SIGHAND,
    CLONE_THREAD, CLONE_VFORK, CLONE_VM,
};
use wasmos_abi::syscalls::nr;

use crate::state::ForkRequest;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::{SyscallControl, SyscallOutcome};

const SIGCHLD: u64 = 17;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// `struct clone_args`, by field.
#[derive(Clone, Copy, Default)]
struct Args {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

impl Args {
    fn fork() -> Self {
        Self { exit_signal: SIGCHLD, ..Self::default() }
    }

    fn words(self) -> [u64; 11] {
        [
            self.flags,
            self.pidfd,
            self.child_tid,
            self.parent_tid,
            self.exit_signal,
            self.stack,
            self.stack_size,
            self.tls,
            self.set_tid,
            self.set_tid_size,
            self.cgroup,
        ]
    }
}

/// Calls `clone3` with `args` followed by `tail`, passing `size` as the structure's size.
fn clone3_sized(h: &mut SyscallHarness, args: Args, tail: &[u8], size: u64) -> SyscallOutcome {
    let mut bytes: Vec<u8> = args.words().iter().flat_map(|word| word.to_le_bytes()).collect();
    bytes.extend_from_slice(tail);
    let addr = h.alloc(bytes.len() as u64);
    assert_eq!(h.call(|c| c.mem.write_bytes(addr, &bytes)), Ok(()));
    h.step_nr(nr::CLONE3, &[addr, size])
}

fn clone3(h: &mut SyscallHarness, args: Args) -> SyscallOutcome {
    clone3_sized(h, args, &[], 88)
}

fn forks(outcome: &SyscallOutcome) -> Option<ForkRequest> {
    match outcome {
        SyscallOutcome::Control(SyscallControl::Fork(request)) => Some(*request),
        _ => None,
    }
}

#[test]
fn a_plain_clone3_is_a_fork() {
    let mut h = SyscallHarness::new();
    assert_eq!(forks(&clone3(&mut h, Args::fork())), Some(ForkRequest::default()));
    // The structure of Linux 5.3 (64 bytes) and of 5.5 (80), and a longer one with a zero tail.
    for (tail, size) in [(&[][..], 64), (&[], 80), (&[0; 40], 128)] {
        let outcome = clone3_sized(&mut h, Args::fork(), tail, size);
        assert_eq!(forks(&outcome), Some(ForkRequest::default()), "size {size}");
    }
    // Reached through its own import and through the generic one, and marked as a call that
    // can create a process for both (abi §8.2).
    let addr = h.alloc(64);
    assert_eq!(h.call(|c| c.mem.write_u64(addr.saturating_add(32), SIGCHLD)), Ok(()));
    for (import, number, args) in [
        ("SYS_clone3", Some(nr::CLONE3), &[addr, 64][..]),
        ("SYS__syscall", None, &[u64::from(nr::CLONE3), addr, 64][..]),
    ] {
        assert!(forks(&h.step_import(import, number, args)).is_some(), "{import}");
        assert!(wasmos_abi::syscalls::lookup_by_import_name(import).is_some_and(|spec| spec.is_process_fork));
    }
}

#[test]
fn the_tid_fields_are_honoured_only_with_their_flags() {
    let mut h = SyscallHarness::new();
    let with_tids = Args { child_tid: 0x2_1000, parent_tid: 0x2_2000, ..Args::fork() };
    assert_eq!(forks(&clone3(&mut h, with_tids)), Some(ForkRequest::default()));
    let flags = CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    assert_eq!(
        forks(&clone3(&mut h, Args { flags, ..with_tids })),
        Some(ForkRequest {
            parent_tid_ptr: Some(0x2_2000),
            child_tid_ptr: Some(0x2_1000),
            clear_child_tid: 0x2_1000,
            pidfd_ptr: None,
        })
    );

    // `clone3` allows `CLONE_PIDFD` alongside `CLONE_PARENT_SETTID` (separate fields) and
    // returns `EFAULT` if `pidfd` is null or unwritable.
    let pidfd_addr = h.alloc(8);
    assert_eq!(
        forks(&clone3(&mut h, Args { flags: flags | CLONE_PIDFD, pidfd: pidfd_addr, ..with_tids })),
        Some(ForkRequest {
            parent_tid_ptr: Some(0x2_2000),
            child_tid_ptr: Some(0x2_1000),
            clear_child_tid: 0x2_1000,
            pidfd_ptr: Some(pidfd_addr),
        })
    );
    assert_eq!(
        clone3(&mut h, Args { flags: CLONE_PIDFD, pidfd: 0, ..Args::fork() }),
        SyscallOutcome::err(Errno::Efault)
    );
}

#[test]
fn a_vfork_style_clone3_forks_on_the_callers_stack_only() {
    let mut h = SyscallHarness::new();
    let vfork = Args { flags: CLONE_VM | CLONE_VFORK, ..Args::fork() };
    assert!(forks(&clone3(&mut h, vfork)).is_some());
    // A child that starts on another stack needs its caller's help (abi §16.4), as with `clone`.
    let own_stack = Args { stack: 0x3_0000, stack_size: 0x1000, ..vfork };
    assert_eq!(clone3(&mut h, own_stack), SyscallOutcome::err(Errno::Enosys));
    assert_eq!(
        clone3(&mut h, Args { stack: 0x3_0000, stack_size: 0x1000, ..Args::fork() }),
        SyscallOutcome::err(Errno::Enosys)
    );
}

#[test]
fn what_the_kernel_does_not_do_is_enosys() {
    let mut h = SyscallHarness::new();
    let thread = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
    for (why, args) in [
        ("a thread", Args { flags: thread, stack: 0x3_0000, stack_size: 0x1000, ..Args::default() }),
        ("shared memory without vfork", Args { flags: CLONE_VM, ..Args::fork() }),
        ("a namespace", Args { flags: CLONE_NEWNS, ..Args::fork() }),
        ("a cgroup", Args { flags: CLONE_INTO_CGROUP, cgroup: 3, ..Args::fork() }),
        ("no exit signal", Args::default()),
        ("another exit signal", Args { exit_signal: 10, ..Args::default() }),
        ("a chosen pid", Args { set_tid: 0x2_1000, set_tid_size: 1, ..Args::fork() }),
    ] {
        assert_eq!(clone3(&mut h, args), SyscallOutcome::err(Errno::Enosys), "{why}");
    }
}

#[test]
fn malformed_arguments_fail_as_on_linux() {
    let mut h = SyscallHarness::new();
    let einval = SyscallOutcome::err(Errno::Einval);
    for (why, args) in [
        ("an exit signal in the flags", Args { flags: SIGCHLD, ..Args::fork() }),
        ("CLONE_DETACHED", Args { flags: 0x40_0000, ..Args::fork() }),
        ("a flag Linux does not define", Args { flags: 1 << 40, ..Args::fork() }),
        ("an exit signal that is not a signal", Args { exit_signal: 65, ..Args::default() }),
        ("an exit signal wider than a byte", Args { exit_signal: 0x100 | SIGCHLD, ..Args::default() }),
        ("a thread with an exit signal", Args { flags: CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, ..Args::fork() }),
        ("a thread with CLONE_PIDFD", Args { flags: CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_PIDFD, ..Args::default() }),
        ("a stack without a size", Args { stack: 0x3_0000, ..Args::fork() }),
        ("a size without a stack", Args { stack_size: 0x1000, ..Args::fork() }),
        ("a stack that wraps", Args { stack: u64::MAX, stack_size: 2, ..Args::fork() }),
        ("set_tid without a count", Args { set_tid: 0x2_1000, ..Args::fork() }),
        ("a count without set_tid", Args { set_tid_size: 1, ..Args::fork() }),
        ("too many set_tid entries", Args { set_tid: 0x2_1000, set_tid_size: 33, ..Args::fork() }),
        ("a cgroup that is not a descriptor", Args { flags: CLONE_INTO_CGROUP, cgroup: 1 << 31, ..Args::fork() }),
    ] {
        assert_eq!(clone3(&mut h, args), einval, "{why}");
    }
    // `CLONE_INTO_CGROUP` in a structure too short to hold `cgroup`.
    assert_eq!(clone3_sized(&mut h, Args { flags: CLONE_INTO_CGROUP, ..Args::fork() }, &[], 80), einval);

    // The size: too small, larger than a page, and larger than known with something in the tail.
    assert_eq!(clone3_sized(&mut h, Args::fork(), &[], 56), einval);
    assert_eq!(clone3_sized(&mut h, Args::fork(), &[], 0), einval);
    assert_eq!(clone3_sized(&mut h, Args::fork(), &[], 4097), SyscallOutcome::err(Errno::E2big));
    let mut tail = [0_u8; 8];
    tail[7] = 1;
    assert_eq!(clone3_sized(&mut h, Args::fork(), &tail, 96), SyscallOutcome::err(Errno::E2big));
    // The structure is not readable memory.
    assert_eq!(h.step_nr(nr::CLONE3, &[u64::MAX - 128, 88]), SyscallOutcome::err(Errno::Efault));
}
