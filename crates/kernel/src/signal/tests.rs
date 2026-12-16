#![allow(clippy::panic)]

use wasmos_abi::signal::{
    MINSIGSTKSZ, SA_ONSTACK, SI_TKILL, SS_DISABLE, SS_ONSTACK, SigFrame, StackT,
};
use wasmos_abi::{Errno, PAGE_SIZE, RESTART_SYSCALL, kernel_block};

use super::delivery::{
    SignalFault, fork_refused_in_handler_mem, publish_pending_mem, sys_rt_sigreturn_mem,
    sys_sigaltstack_mem, sys_sigdeliver_mem, syscall_exit_mem,
};
use super::{
    DefaultSignalAction, KSigAction, NSIG, SA_RESETHAND, SA_RESTART, SA_SIGINFO, SIG_BLOCK,
    SIG_DFL, SIG_IGN, SIG_SETMASK, SIG_UNBLOCK, SIGCHLD, SIGCONT, SIGHUP, SIGINT, SIGKILL, SIGSEGV,
    SIGSTOP, SIGTERM, SIGUSR1, SIGUSR2, SignalActions, apply_sigprocmask, default_action,
    dequeue_unmasked, sig_bit, user_siginfo,
};
use crate::mem::{GuestMemory, VecGuestMem};
use crate::state::ForkRequest;
use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};

#[test]
fn ksigaction_encode_decode_roundtrip_and_strips_unblockable_signals() {
    let orig = KSigAction {
        handler: 0x0040_1234,
        flags: SA_RESTART | SA_SIGINFO,
        restorer: 0x0080_5678,
        mask: sig_bit(SIGINT) | sig_bit(SIGKILL) | sig_bit(SIGSTOP) | sig_bit(NSIG),
    };
    let encoded = orig.encode();
    assert_eq!(encoded.len(), 32);

    let decoded_res = KSigAction::decode(&encoded);
    assert!(decoded_res.is_ok());
    let Ok(decoded) = decoded_res else { return };
    assert_eq!(decoded.handler, orig.handler);
    assert_eq!(decoded.flags, orig.flags);
    assert_eq!(decoded.restorer, orig.restorer);
    assert_eq!(decoded.mask & sig_bit(SIGKILL), 0);
    assert_eq!(decoded.mask & sig_bit(SIGSTOP), 0);
    assert_eq!(
        decoded.mask,
        sig_bit(SIGINT) | sig_bit(NSIG),
        "decode must preserve normal & realtime mask bits while stripping SIGKILL/SIGSTOP"
    );

    assert_eq!(KSigAction::decode(&[]).map(|_| ()), Err(Errno::Efault));
    if let Some(short) = encoded.get(..31) {
        assert_eq!(KSigAction::decode(short).map(|_| ()), Err(Errno::Efault));
    }
}

#[test]
fn signal_actions_set_rejects_invalid_and_unblockable_signals() {
    let mut actions = SignalActions::default();
    assert_eq!(actions.get(0).map(|a| a.handler), None);
    assert_eq!(actions.get(65).map(|a| a.handler), None);
    assert_eq!(actions.get(SIGINT).map(|a| a.handler), Some(SIG_DFL));

    let custom = KSigAction {
        handler: 42,
        flags: SA_RESTART,
        restorer: 99,
        mask: sig_bit(SIGUSR1),
    };

    assert_eq!(actions.set(0, custom), Err(Errno::Einval));
    assert_eq!(actions.set(65, custom), Err(Errno::Einval));
    assert_eq!(actions.set(u8::MAX, custom), Err(Errno::Einval));
    assert_eq!(actions.set(SIGKILL, custom), Err(Errno::Einval));
    assert_eq!(actions.set(SIGSTOP, custom), Err(Errno::Einval));

    // SIGKILL and SIGSTOP remain at SIG_DFL.
    assert_eq!(actions.get(SIGKILL).map(|a| a.handler), Some(SIG_DFL));
    assert_eq!(actions.get(SIGSTOP).map(|a| a.handler), Some(SIG_DFL));

    // Boundary signals 1 (SIGHUP) and 64 (NSIG) succeed.
    assert_eq!(actions.set(SIGHUP, custom), Ok(()));
    assert_eq!(actions.set(NSIG, custom), Ok(()));
    assert_eq!(actions.get(SIGHUP).map(|a| a.handler), Some(42));
    assert_eq!(actions.get(NSIG).map(|a| a.handler), Some(42));
}

#[test]
fn signal_actions_reset_on_exec_resets_caught_handlers_and_preserves_sig_ign() {
    let mut actions = SignalActions::default();
    assert_eq!(
        actions.set(
            SIGUSR1,
            KSigAction {
                handler: 0x1000,
                flags: SA_RESTART | SA_SIGINFO,
                restorer: 0x2000,
                mask: sig_bit(SIGTERM),
            }
        ),
        Ok(())
    );
    assert_eq!(
        actions.set(
            SIGUSR2,
            KSigAction {
                handler: SIG_IGN,
                flags: SA_RESTART,
                restorer: 0x3000,
                mask: 0,
            }
        ),
        Ok(())
    );

    actions.reset_on_exec();

    let usr1 = actions.get(SIGUSR1).unwrap_or_default();
    assert_eq!(usr1.handler, SIG_DFL);
    assert_eq!(usr1.flags, 0);
    assert_eq!(usr1.restorer, 0);
    assert_eq!(usr1.mask, 0);

    let usr2 = actions.get(SIGUSR2).unwrap_or_default();
    assert_eq!(usr2.handler, SIG_IGN);
    assert_eq!(usr2.restorer, 0);
}

#[test]
fn apply_sigprocmask_updates_mask_and_never_blocks_sigkill_or_sigstop() {
    let mut blocked = 0_u64;

    assert_eq!(
        apply_sigprocmask(
            &mut blocked,
            SIG_BLOCK,
            sig_bit(SIGINT) | sig_bit(SIGTERM) | sig_bit(SIGKILL) | sig_bit(SIGSTOP)
        ),
        Ok(())
    );
    assert_eq!(blocked, sig_bit(SIGINT) | sig_bit(SIGTERM));

    assert_eq!(
        apply_sigprocmask(&mut blocked, SIG_UNBLOCK, sig_bit(SIGINT) | sig_bit(SIGUSR1)),
        Ok(())
    );
    assert_eq!(blocked, sig_bit(SIGTERM));

    assert_eq!(apply_sigprocmask(&mut blocked, SIG_SETMASK, u64::MAX), Ok(()));
    assert_eq!(blocked & sig_bit(SIGKILL), 0);
    assert_eq!(blocked & sig_bit(SIGSTOP), 0);
    assert_eq!(blocked, !(sig_bit(SIGKILL) | sig_bit(SIGSTOP)));

    // Invalid `how` returns EINVAL without corrupting the mask.
    let prev = blocked;
    assert_eq!(apply_sigprocmask(&mut blocked, 999, 0), Err(Errno::Einval));
    assert_eq!(blocked, prev);
}

#[test]
fn dequeue_unmasked_picks_lowest_numbered_unblocked_signal() {
    assert_eq!(sig_bit(0), 0);
    assert_eq!(sig_bit(65), 0);
    assert_eq!(default_action(SIGCHLD), DefaultSignalAction::Ignore);
    assert_eq!(default_action(SIGSTOP), DefaultSignalAction::Stop);
    assert_eq!(default_action(SIGCONT), DefaultSignalAction::Continue);
    assert_eq!(default_action(SIGTERM), DefaultSignalAction::Terminate);

    let mut pending = 0_u64;
    assert_eq!(dequeue_unmasked(&mut pending, 0), None);

    pending = sig_bit(SIGHUP) | sig_bit(SIGINT) | sig_bit(SIGTERM) | sig_bit(NSIG);
    let blocked = sig_bit(SIGHUP) | sig_bit(SIGTERM);

    // SIGHUP (1) is blocked, so SIGINT (2) is lowest-numbered deliverable, followed by 64.
    assert_eq!(dequeue_unmasked(&mut pending, blocked), Some(SIGINT));
    assert_eq!(
        pending,
        sig_bit(SIGHUP) | sig_bit(SIGTERM) | sig_bit(NSIG)
    );
    assert_eq!(dequeue_unmasked(&mut pending, blocked), Some(NSIG));
    assert_eq!(dequeue_unmasked(&mut pending, blocked), None);
    assert_eq!(pending, sig_bit(SIGHUP) | sig_bit(SIGTERM));

    // Once unmasked, SIGHUP (1) precedes SIGTERM (15).
    assert_eq!(dequeue_unmasked(&mut pending, 0), Some(SIGHUP));
    assert_eq!(dequeue_unmasked(&mut pending, 0), Some(SIGTERM));
    assert_eq!(dequeue_unmasked(&mut pending, 0), None);
    assert_eq!(pending, 0);
}

#[test]
fn publish_pending_syscall_exit_and_fork_guard_operate_on_vec_guest_mem() {
    let mut k = test_kernel_state();
    let kb = 0x1_0000_u64;
    insert_test_proc_and_thread(&mut k, 1, 1, kb);
    let mut mem = VecGuestMem::new(0x4_0000);

    if let Some(p) = k.processes.get_mut(&1) {
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction {
                handler: 7,
                flags: SA_RESTART,
                restorer: 0,
                mask: 0,
            },
        );
    }
    k.send_signal_to_pid(1, SIGUSR1);

    // STATE_RUNNING (0) publishes signal_pending = 1.
    assert_eq!(
        mem.write_u32(kb.saturating_add(kernel_block::STATE_OFFSET), kernel_block::STATE_RUNNING),
        Ok(())
    );
    assert!(publish_pending_mem(&k, &mut mem, 1));
    assert_eq!(
        mem.read_u32(kb.saturating_add(kernel_block::SIGNAL_PENDING_OFFSET)),
        Ok(1)
    );

    // Non-running fork state suppresses signal_pending.
    if let Some(t) = k.threads.get_mut(&1) {
        t.fork_requested = Some(ForkRequest::default());
    }
    assert!(!publish_pending_mem(&k, &mut mem, 1));
    assert_eq!(
        mem.read_u32(kb.saturating_add(kernel_block::SIGNAL_PENDING_OFFSET)),
        Ok(0)
    );
    if let Some(t) = k.threads.get_mut(&1) {
        t.fork_requested = None;
    }

    // syscall_exit_mem converts EINTR to RESTART_SYSCALL once when restart is queued.
    k.sig2.restart.insert(1);
    assert_eq!(
        syscall_exit_mem(&mut k, &mut mem, Errno::Eintr.to_syscall_ret()),
        RESTART_SYSCALL
    );
    assert_eq!(
        syscall_exit_mem(&mut k, &mut mem, Errno::Eintr.to_syscall_ret()),
        Errno::Eintr.to_syscall_ret()
    );

    // fork_refused_in_handler_mem inspects SIG_DEPTH_OFFSET in kernel block.
    assert!(!fork_refused_in_handler_mem(&k, &mem));
    assert_eq!(
        mem.write_u32(kb.saturating_add(kernel_block::SIG_DEPTH_OFFSET), 1),
        Ok(())
    );
    assert!(fork_refused_in_handler_mem(&k, &mem));
}

#[test]
fn sigaltstack_sigdeliver_and_sigreturn_roundtrip_on_vec_guest_mem() {
    let mut k = test_kernel_state();
    let kb = 0x1_0000_u64;
    insert_test_proc_and_thread(&mut k, 1, 1, kb);
    let mut mem = VecGuestMem::new(0x6_0000);

    let new_ss_ptr = 0x1_2000_u64;
    let old_ss_ptr = 0x1_2100_u64;
    let alt_base = 0x3_0000_u64;
    let alt_size = MINSIGSTKSZ.saturating_add(4096);

    // Too-small sigaltstack fails with ENOMEM.
    let tiny = StackT {
        ss_sp: alt_base,
        ss_flags: 0,
        ss_size: MINSIGSTKSZ.saturating_sub(1),
    };
    assert_eq!(mem.write_bytes(new_ss_ptr, &tiny.encode()), Ok(()));
    assert_eq!(
        sys_sigaltstack_mem(&mut k, &mut mem, 0x2_8000, new_ss_ptr, 0),
        Err(Errno::Enomem)
    );

    // Valid alternate stack registers cleanly; modifying while sp is on alt stack returns EPERM.
    let valid_ss = StackT {
        ss_sp: alt_base,
        ss_flags: 0,
        ss_size: alt_size,
    };
    assert_eq!(mem.write_bytes(new_ss_ptr, &valid_ss.encode()), Ok(()));
    assert_eq!(
        sys_sigaltstack_mem(&mut k, &mut mem, 0x2_8000, new_ss_ptr, old_ss_ptr),
        Ok(0)
    );
    let prev = mem
        .read_array::<{ StackT::BYTES }>(old_ss_ptr)
        .and_then(|r| StackT::decode(&r));
    assert_eq!(prev.map(|s| s.ss_flags), Ok(SS_DISABLE));
    assert_eq!(
        sys_sigaltstack_mem(&mut k, &mut mem, alt_base.saturating_add(64), new_ss_ptr, old_ss_ptr),
        Err(Errno::Eperm)
    );
    // A refused call writes nothing back, as on Linux.
    let untouched = mem
        .read_array::<{ StackT::BYTES }>(old_ss_ptr)
        .and_then(|r| StackT::decode(&r));
    assert_eq!(untouched.map(|s| s.ss_flags), Ok(SS_DISABLE));
    assert_eq!(
        sys_sigaltstack_mem(&mut k, &mut mem, alt_base.saturating_add(64), 0, old_ss_ptr),
        Ok(0)
    );
    let active = mem
        .read_array::<{ StackT::BYTES }>(old_ss_ptr)
        .and_then(|r| StackT::decode(&r));
    assert_eq!(active.map(|s| s.ss_flags), Ok(SS_ONSTACK));

    // Configure SA_ONSTACK | SA_RESETHAND handler for SIGUSR1 and deliver from normal sp.
    if let Some(p) = k.processes.get_mut(&1) {
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction {
                handler: 12,
                flags: SA_ONSTACK | SA_RESETHAND,
                restorer: 0,
                mask: sig_bit(SIGUSR2),
            },
        );
    }
    k.stash_suspend_mask(sig_bit(SIGTERM));
    k.send_signal_to_tid_info(1, SIGUSR1, user_siginfo(SIGUSR1, 99, true));

    let caller_sp = 0x2_8000_u64;
    let frame_res = sys_sigdeliver_mem(&mut k, &mut mem, caller_sp);
    assert!(frame_res.is_ok());
    let frame_addr = u64::from_ne_bytes(frame_res.unwrap_or(0).to_ne_bytes());
    assert!(frame_addr >= alt_base && frame_addr < alt_base.saturating_add(alt_size));

    let raw_frame = mem
        .read_bytes(frame_addr, u64::try_from(SigFrame::BYTES).unwrap_or(0))
        .and_then(|b| SigFrame::decode(&b));
    assert!(raw_frame.is_ok());
    if let Ok(f) = raw_frame {
        assert_eq!(f.handler, 12);
        assert_eq!(f.signo, i32::from(SIGUSR1));
        assert_eq!(f.info.si_code, SI_TKILL);
        assert_eq!(f.info.si_pid, 99);
        assert_eq!(f.uc.uc_sigmask, sig_bit(SIGTERM));
        assert_eq!(f.uc.uc_mcontext.sp, caller_sp);
    }

    // Handler mask blocks SIGUSR1 + SIGUSR2, and SA_RESETHAND resets SIGUSR1 to SIG_DFL.
    assert_eq!(
        k.threads.get(&1).map(|t| t.sig_blocked),
        Some(sig_bit(SIGUSR1) | sig_bit(SIGUSR2))
    );
    assert_eq!(k.signal_action(1, SIGUSR1).handler, SIG_DFL);

    // rt_sigreturn restores saved uc_sigmask (stripping SIGKILL/SIGSTOP if guest edited it).
    let mask_at = frame_addr.saturating_add(u64::try_from(SigFrame::UC_SIGMASK_OFFSET).unwrap_or(0));
    assert_eq!(
        mem.write_u64(mask_at, sig_bit(SIGTERM) | sig_bit(SIGKILL) | sig_bit(SIGSTOP)),
        Ok(())
    );
    assert_eq!(sys_rt_sigreturn_mem(&mut k, &mut mem, frame_addr), Ok(0));
    assert_eq!(k.threads.get(&1).map(|t| t.sig_blocked), Some(sig_bit(SIGTERM)));
}

#[test]
fn sigdeliver_and_sigreturn_fault_with_sigsegv_on_invalid_guest_stack() {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
    let mut mem = VecGuestMem::new(0x2_0000);

    assert_eq!(
        sys_rt_sigreturn_mem(&mut k, &mut mem, PAGE_SIZE.saturating_sub(16)),
        Err(SignalFault)
    );
    assert_eq!(
        k.processes.get(&1).and_then(|p| p.group_exit_status),
        Some(i32::from(SIGSEGV))
    );

    if let Some(p) = k.processes.get_mut(&1) {
        p.group_exit_status = None;
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction {
                handler: 5,
                flags: 0,
                restorer: 0,
                mask: 0,
            },
        );
    }
    k.send_signal_to_tid(1, SIGUSR1);
    assert_eq!(sys_sigdeliver_mem(&mut k, &mut mem, 0x9_0000), Err(SignalFault));
    assert_eq!(
        k.processes.get(&1).and_then(|p| p.group_exit_status),
        Some(i32::from(SIGSEGV))
    );
}
