//! The alternate stack in signal frames, as Linux keeps it: the stack as `sigaltstack` set
//! it, flags included, in `uc_stack`, and set again from there by `rt_sigreturn`. Each case
//! is what a probe printed on Linux 7.0 arm64 (`crates/kernel/tests/fixtures/aarch64/README.md`).
#![allow(clippy::panic)]

use wasmos_abi::signal::{
    MINSIGSTKSZ, SA_ONSTACK, SS_AUTODISARM, SS_DISABLE, SS_ONSTACK, SigFrame, StackT, UContext,
};

use super::delivery::{sys_rt_sigreturn_mem, sys_sigaltstack_mem, sys_sigdeliver_mem};
use super::{KSigAction, SIGUSR1, disabled_alt_stack};
use crate::mem::{GuestMemExt, VecGuestMem};
use crate::state::KernelState;
use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};

const SS_IN: u64 = 0x1_2000;
const SS_OUT: u64 = 0x1_2100;
/// Where the thread runs when it is not on its alternate stack.
const SP: u64 = 0x2_8000;
const ALT: StackT = StackT { ss_sp: 0x3_0000, ss_flags: 0, ss_size: 0x4000 };
const OTHER: StackT = StackT { ss_sp: 0x4_0000, ss_flags: 0, ss_size: 0x4000 };

fn setup(handler_flags: u64) -> (KernelState, VecGuestMem) {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
    if let Some(p) = k.processes.get_mut(&1) {
        let act = KSigAction { handler: 12, flags: handler_flags, restorer: 0, mask: 0 };
        let _ = p.sig_actions.set(SIGUSR1, act);
    }
    (k, VecGuestMem::new(0x6_0000))
}

fn sigaltstack(k: &mut KernelState, mem: &mut VecGuestMem, sp: u64, new: StackT) {
    assert_eq!(mem.write_struct(SS_IN, &new), Ok(()));
    assert_eq!(sys_sigaltstack_mem(k, mem, sp, SS_IN, 0), Ok(0));
}

/// What `sigaltstack(0, &old)` reports at `sp`.
fn reported(k: &mut KernelState, mem: &mut VecGuestMem, sp: u64) -> StackT {
    assert_eq!(sys_sigaltstack_mem(k, mem, sp, 0, SS_OUT), Ok(0));
    mem.read_struct::<StackT>(SS_OUT).unwrap_or_else(|e| panic!("old stack: {e:?}"))
}

fn uc_stack_at(frame: u64) -> u64 {
    let offset = SigFrame::UC_OFFSET.saturating_add(UContext::UC_STACK_OFFSET);
    frame.saturating_add(u64::try_from(offset).unwrap_or(0))
}

/// Delivers `SIGUSR1` at `sp` and returns the frame and its `uc_stack`.
fn deliver(k: &mut KernelState, mem: &mut VecGuestMem, sp: u64) -> (u64, StackT) {
    k.send_signal_to_tid(1, SIGUSR1);
    let frame = sys_sigdeliver_mem(k, mem, sp).unwrap_or_else(|e| panic!("deliver: {e:?}"));
    let frame = u64::from_ne_bytes(frame.to_ne_bytes());
    assert_ne!(frame, 0, "nothing delivered");
    let uc_stack = mem.read_struct::<StackT>(uc_stack_at(frame));
    (frame, uc_stack.unwrap_or_else(|e| panic!("uc_stack: {e:?}")))
}

#[test]
fn a_frame_holds_the_stack_as_it_was_set() {
    let (mut k, mut mem) = setup(0);
    // Never set: zeros in the frame, though `sigaltstack` says `SS_DISABLE`.
    let (frame, uc_stack) = deliver(&mut k, &mut mem, SP);
    assert_eq!(uc_stack, StackT::default());
    assert_eq!(reported(&mut k, &mut mem, SP).ss_flags, SS_DISABLE);
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert!(k.sig2.alt_stacks.is_empty(), "the return set nothing");

    sigaltstack(&mut k, &mut mem, SP, ALT);
    let (frame, uc_stack) = deliver(&mut k, &mut mem, SP);
    assert_eq!(uc_stack, ALT);
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));

    // A handler on the stack finds it as it was set too, not `SS_ONSTACK`.
    let on_alt = ALT.ss_sp.saturating_add(0x100);
    assert_eq!(reported(&mut k, &mut mem, on_alt).ss_flags, SS_ONSTACK);
    let (_, uc_stack) = deliver(&mut k, &mut mem, on_alt);
    assert_eq!(uc_stack, ALT);

    // Disabled: `SS_DISABLE` and no stack.
    let mut k = setup(0).0;
    sigaltstack(&mut k, &mut mem, SP, ALT);
    sigaltstack(&mut k, &mut mem, SP, StackT { ss_flags: SS_DISABLE, ..ALT });
    let (_, uc_stack) = deliver(&mut k, &mut mem, SP);
    assert_eq!(uc_stack, disabled_alt_stack());
}

#[test]
fn the_return_from_a_handler_sets_the_stack_its_frame_holds() {
    let (mut k, mut mem) = setup(0);
    sigaltstack(&mut k, &mut mem, SP, ALT);

    // A handler that edits `uc_stack` changes the stack.
    let (frame, _) = deliver(&mut k, &mut mem, SP);
    assert_eq!(mem.write_struct(uc_stack_at(frame), &OTHER), Ok(()));
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert_eq!(reported(&mut k, &mut mem, SP), OTHER);

    // One that calls `sigaltstack` has the change undone.
    let (frame, _) = deliver(&mut k, &mut mem, SP);
    sigaltstack(&mut k, &mut mem, frame, ALT);
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert_eq!(reported(&mut k, &mut mem, SP), OTHER);

    // And a `uc_stack` that `sigaltstack` refuses is ignored.
    let (frame, _) = deliver(&mut k, &mut mem, SP);
    let tiny = StackT { ss_size: MINSIGSTKSZ.saturating_sub(1), ..ALT };
    assert_eq!(mem.write_struct(uc_stack_at(frame), &tiny), Ok(()));
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert_eq!(reported(&mut k, &mut mem, SP), OTHER);

    // One that runs on the stack can change it for the code it returns to, which is not on
    // it: what counts is the `sp` of the frame's context, as Linux restores the registers
    // first.
    let (mut k, mut mem) = setup(SA_ONSTACK);
    sigaltstack(&mut k, &mut mem, SP, ALT);
    let (frame, _) = deliver(&mut k, &mut mem, SP);
    assert!(frame > ALT.ss_sp && frame < ALT.ss_sp.saturating_add(ALT.ss_size));
    assert_eq!(mem.write_struct(uc_stack_at(frame), &OTHER), Ok(()));
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert_eq!(reported(&mut k, &mut mem, SP), OTHER);

    // One that returns to code on the stack cannot: the return ignores the `EPERM`.
    let on_other = OTHER.ss_sp.saturating_add(0x1000);
    let (frame, _) = deliver(&mut k, &mut mem, on_other);
    assert_eq!(mem.write_struct(uc_stack_at(frame), &ALT), Ok(()));
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert_eq!(reported(&mut k, &mut mem, SP), OTHER);
}

#[test]
fn a_stack_that_disarms_itself_is_in_the_frame_and_set_again_on_return() {
    let (mut k, mut mem) = setup(0);
    let armed = StackT { ss_flags: SS_AUTODISARM, ..ALT };
    sigaltstack(&mut k, &mut mem, SP, armed);
    assert_eq!(reported(&mut k, &mut mem, SP), armed);
    // Any signal disarms it, whatever stack its handler runs on.
    let (frame, uc_stack) = deliver(&mut k, &mut mem, SP);
    assert_eq!(uc_stack, armed);
    assert_eq!(reported(&mut k, &mut mem, frame), disabled_alt_stack());
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));
    assert_eq!(reported(&mut k, &mut mem, SP), armed);
}

#[test]
fn a_new_thread_has_it_disabled_and_exec_keeps_only_the_flags() {
    let (mut k, mut mem) = setup(0);
    k.sig2.start_thread(1);
    let (frame, uc_stack) = deliver(&mut k, &mut mem, SP);
    assert_eq!(uc_stack, disabled_alt_stack());
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame), Ok(0));

    // Set and never disabled: the program after `execve` starts with zeros.
    sigaltstack(&mut k, &mut mem, SP, ALT);
    assert_eq!(k.sig2.alt_stack_after_exec(1), None);
    k.sig2.prepare_exec(1, &[1], 1);
    assert!(k.sig2.alt_stacks.is_empty());

    // Disabled, or disarming itself: the flags stay.
    sigaltstack(&mut k, &mut mem, SP, StackT { ss_flags: SS_AUTODISARM, ..ALT });
    let kept = StackT { ss_sp: 0, ss_flags: SS_AUTODISARM, ss_size: 0 };
    assert_eq!(k.sig2.alt_stack_after_exec(1), Some(kept));
    sigaltstack(&mut k, &mut mem, SP, disabled_alt_stack());
    k.sig2.prepare_exec(1, &[1], 1);
    let (_, uc_stack) = deliver(&mut k, &mut mem, SP);
    assert_eq!(uc_stack, disabled_alt_stack());
}
