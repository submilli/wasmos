//! Faults of RV64 code raised for a handler (`docs/abi.md` §12.8).

#![allow(clippy::panic)]

use wasmos_abi::PAGE_SIZE;
use wasmos_abi::signal::{BUS_ADRALN, ILL_ILLOPC, SEGV_ACCERR, SEGV_MAPERR, SigFrame};

use super::delivery::sys_sigdeliver_mem;
use super::{KSigAction, SA_SIGINFO, SIGBUS, SIGILL, SIGSEGV, SIGUSR1, sig_bit};
use crate::mem::{GuestMemExt, VecGuestMem};
use crate::state::KernelState;
use crate::state::tests::{insert_test_proc_and_thread, test_kernel_state};

const PC: u64 = 0x0100_0124;
const REGS: u64 = 0x3_ff00;
const ADDR: u64 = 0x7_0000;

fn kernel_with_handlers(sigs: &[u8]) -> KernelState {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 1, 0x1_0000);
    if let Some(p) = k.processes.get_mut(&1) {
        for (handler, &sig) in (20_u64..).zip(sigs) {
            let _ = p.sig_actions.set(sig, KSigAction { handler, flags: SA_SIGINFO, restorer: 0, mask: 0 });
        }
    }
    k
}

fn deliver(k: &mut KernelState, mem: &mut VecGuestMem) -> SigFrame {
    let Ok(frame) = sys_sigdeliver_mem(k, mem, 0x4_0000) else { panic!("sigdeliver failed") };
    let Ok(frame) = mem.read_struct::<SigFrame>(u64::from_ne_bytes(frame.to_ne_bytes())) else {
        panic!("no frame at {frame:#x}")
    };
    frame
}

#[test]
fn a_fault_frame_carries_the_pc_the_address_and_the_register_block() {
    let mut k = kernel_with_handlers(&[SIGSEGV]);
    let mut mem = VecGuestMem::new(0x5_0000);
    assert!(k.raise_rv64_fault(1, 1, SIGSEGV, ADDR, PC, REGS));
    let frame = deliver(&mut k, &mut mem);
    assert_eq!((frame.signo, frame.info.si_code, frame.info.si_addr), (i32::from(SIGSEGV), SEGV_MAPERR, ADDR));
    let mcontext = frame.uc.uc_mcontext;
    assert_eq!((mcontext.sp, mcontext.pc, mcontext.fault_address, mcontext.rv64_regs), (0x4_0000, PC, ADDR, REGS));
    assert!(k.sig2.faults.is_empty(), "delivery takes the context");
    assert_eq!(k.take_fault_context(1), None);
}

#[test]
fn a_fault_of_aarch64_code_names_its_registers_in_their_own_field() {
    use crate::mm::CodeArch;
    use crate::signal::FaultContext;

    let mut k = kernel_with_handlers(&[SIGSEGV]);
    let mut mem = VecGuestMem::new(0x5_0000);
    let context = FaultContext { sig: SIGSEGV, pc: PC, regs: REGS, arch: CodeArch::Aarch64 };
    assert!(k.raise_code_fault(1, 1, context, ADDR));
    let mcontext = deliver(&mut k, &mut mem).uc.uc_mcontext;
    assert_eq!((mcontext.pc, mcontext.fault_address), (PC, ADDR));
    assert_eq!((mcontext.rv64_regs, mcontext.a64_regs), (0, REGS));
}

#[test]
fn a_fault_goes_before_a_lower_numbered_signal_which_gets_no_context() {
    let mut k = kernel_with_handlers(&[SIGUSR1, SIGSEGV]);
    let mut mem = VecGuestMem::new(0x5_0000);
    k.send_signal_to_tid(1, SIGUSR1);
    const { assert!(SIGUSR1 < SIGSEGV) };
    assert!(k.raise_rv64_fault(1, 1, SIGSEGV, ADDR, PC, REGS));

    let first = deliver(&mut k, &mut mem);
    assert_eq!((first.signo, first.uc.uc_mcontext.rv64_regs), (i32::from(SIGSEGV), REGS));
    // The handler of the fault blocks it; what was pending before comes next, as before.
    if let Some(t) = k.threads.get_mut(&1) {
        t.sig_blocked = 0;
    }
    let second = deliver(&mut k, &mut mem);
    assert_eq!(second.signo, i32::from(SIGUSR1));
    let mcontext = second.uc.uc_mcontext;
    assert_eq!((mcontext.pc, mcontext.fault_address, mcontext.rv64_regs), (0, 0, 0));
}

#[test]
fn a_fault_without_a_handler_that_can_run_is_not_raised() {
    let mut k = kernel_with_handlers(&[SIGUSR1]);
    assert!(!k.raise_rv64_fault(1, 1, SIGSEGV, ADDR, PC, REGS), "SIG_DFL");
    assert!(!k.raise_rv64_fault(1, 1, SIGUSR1, ADDR, PC, REGS), "not a fault signal");

    let mut k = kernel_with_handlers(&[SIGSEGV]);
    if let Some(t) = k.threads.get_mut(&1) {
        t.sig_blocked = sig_bit(SIGSEGV);
    }
    assert!(!k.raise_rv64_fault(1, 1, SIGSEGV, ADDR, PC, REGS), "blocked");
    assert!(k.sig2.faults.is_empty());
    assert_eq!(k.threads.get(&1).map(|t| t.sig_pending.mask()), Some(0));
}

#[test]
fn a_fault_the_poll_did_not_deliver_is_taken_back_with_its_signal() {
    let mut k = kernel_with_handlers(&[SIGSEGV]);
    assert!(k.raise_rv64_fault(1, 1, SIGSEGV, ADDR, PC, REGS));
    let context = k.take_fault_context(1);
    assert_eq!(context.map(|c| (c.sig, c.pc, c.regs)), Some((SIGSEGV, PC, REGS)));
    assert_eq!(k.threads.get(&1).map(|t| t.sig_pending.mask()), Some(0));

    assert!(k.raise_rv64_fault(1, 1, SIGSEGV, ADDR, PC, REGS));
    k.sig2.forget_thread(1);
    assert!(k.sig2.faults.is_empty(), "a thread that exits leaves no context");
}

#[test]
fn each_fault_has_its_si_code() {
    let k = kernel_with_handlers(&[]);
    assert_eq!(k.fault_code(1, SIGSEGV, PAGE_SIZE), SEGV_ACCERR, "mapped");
    assert_eq!(k.fault_code(1, SIGSEGV, 8), SEGV_MAPERR, "the null page");
    assert_eq!(k.fault_code(1, SIGSEGV, ADDR.saturating_mul(0x100)), SEGV_MAPERR, "past every mapping");
    assert_eq!(k.fault_code(1, SIGBUS, PAGE_SIZE), BUS_ADRALN);
    assert_eq!(k.fault_code(1, SIGILL, PC), ILL_ILLOPC);
}
