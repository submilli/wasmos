//! Faults of AArch64 code delivered to a handler (`docs/abi.md` §12.9).
//!
//! A load, store or fetch the process memory refuses, a misaligned exclusive access and an
//! illegal instruction raise their signal for a handler, as on Linux, if the process has one
//! that can run. The registers go in a block below the code's `sp`, arm64 Linux's
//! `struct user_pt_regs`, and the kernel names it in the frame's `mcontext_t`. The poll runs
//! the handler below the block, and the code goes on from the registers the block then holds:
//! a handler that changed nothing makes the instruction fault again, one that moved `pc` past
//! it goes on there. That is what the trap handler of a WebAssembly engine or of a Java
//! virtual machine does with a fault of the code it generated.
//!
//! Without a handler, a poll, or room on the stack for the block, the fault ends the process.

#![forbid(unsafe_code)]

use wasmos_aarch64::decode::SP;
use wasmos_aarch64::{Cpu, Fault};
use wasmos_abi::PAGE_SIZE;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::mm::CodeArch;
use wasmos_kernel::signal::{FaultContext, SIGBUS, SIGILL, SIGSEGV};
use wasmtime::Caller;

use super::super::callout::call_below;
use super::super::signals::poll_func;
use super::super::{Task, proc_mem};
use crate::linker::lock_caller_kernel;
use crate::os::Os;
use crate::state::StoreData;

/// The register block: `x0` to `x30`, `sp`, `pc` and `pstate`, eight bytes each.
const REGS_BYTES: u64 = 272;

/// The signal `fault` raises for the instruction at `pc`, and its `si_addr`.
pub(super) const fn signal_of(fault: Fault, pc: u64) -> (u8, u64) {
    match fault {
        Fault::Illegal => (SIGILL, pc),
        Fault::Fetch { addr } | Fault::Load { addr } | Fault::Store { addr } => (SIGSEGV, addr),
        Fault::Misaligned { addr } => (SIGBUS, addr),
    }
}

/// The register block of `cpu`, in the order of `struct user_pt_regs`. `pstate` has the
/// condition flags and nothing else: the code runs at EL0 with every mask clear.
fn regs(cpu: &Cpu) -> Vec<u8> {
    let general = (0..31_u8).map(|reg| cpu.x(reg));
    general.chain([cpu.x(SP), cpu.pc(), cpu.nzcv()]).flat_map(u64::to_le_bytes).collect()
}

/// Gives `cpu` the general registers, `sp`, `pc` and the condition flags of a register
/// block. Nothing else changes: the SIMD registers are the code's own throughout.
fn set_regs(cpu: &mut Cpu, block: &[u8]) {
    let mut words = block.as_chunks::<8>().0.iter().map(|word| u64::from_le_bytes(*word));
    for (reg, value) in (0..31_u8).zip(words.by_ref()) {
        cpu.set_x(reg, value);
    }
    if let (Some(sp), Some(pc), Some(pstate)) = (words.next(), words.next(), words.next()) {
        cpu.set_x(SP, sp);
        cpu.set_pc(pc);
        cpu.set_nzcv(pstate);
    }
}

/// Where the register block goes for code whose stack pointer is `sp`: below it, aligned to
/// 16, and above the null page.
fn block_below(sp: u64) -> Option<u64> {
    sp.checked_sub(REGS_BYTES).map(|at| at & !15).filter(|&at| at >= PAGE_SIZE)
}

/// Delivers `fault` of the hart `cpu`, which stopped at the faulting instruction, to the
/// process's handler, and leaves the hart with the registers the handler left. `false` if no
/// handler took it, and the fault ends the process.
///
/// A handler that leaves through `siglongjmp` comes back as the error, as from any poll.
pub(super) fn raise(
    caller: &mut Caller<'_, StoreData>,
    os: &Os,
    task: Task,
    cpu: &mut Cpu,
    fault: Fault,
) -> wasmtime::Result<bool> {
    let Some(poll) = poll_func(caller, os, task.pid) else {
        return Ok(false);
    };
    let Some(block) = block_below(cpu.x(SP)) else {
        return Ok(false);
    };
    if proc_mem(caller, os, task.pid)?.write_bytes(block, &regs(cpu)).is_err() {
        return Ok(false);
    }
    let (sig, addr) = signal_of(fault, cpu.pc());
    let context = FaultContext { sig, pc: cpu.pc(), regs: block, arch: CodeArch::Aarch64 };
    if !lock_caller_kernel(os)?.raise_code_fault(task.pid, task.tid, context, addr) {
        return Ok(false);
    }
    let outcome = call_below(caller, os, task.tid, block, poll, &[], &mut []);
    // A context `SYS_sigdeliver` did not take was never delivered.
    let delivered = lock_caller_kernel(os)?.take_fault_context(task.tid).is_none();
    outcome?;
    if !delivered {
        return Ok(false);
    }
    let Ok(regs) = proc_mem(caller, os, task.pid)?.read_bytes(block, REGS_BYTES) else {
        return Ok(false);
    };
    set_regs(cpu, &regs);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use wasmos_abi::DYN_BASE;

    use super::*;

    #[test]
    fn the_block_is_user_pt_regs_and_gives_back_what_a_handler_may_change() {
        let mut cpu = Cpu::new(DYN_BASE);
        for reg in 0..31_u8 {
            cpu.set_x(reg, 0x5100 | u64::from(reg));
            cpu.vregs_mut().set(reg, 0xf000 | u128::from(reg));
        }
        cpu.set_x(SP, 0x7_ff00);
        cpu.set_pc(DYN_BASE + 0x40);
        cpu.set_nzcv(0x6000_0000);
        let block = regs(&cpu);
        assert_eq!(u64::try_from(block.len()), Ok(REGS_BYTES));
        let word = |i: usize| block.get(i * 8..i * 8 + 8).map(<[u8]>::to_vec);
        assert_eq!(word(0), Some(0x5100_u64.to_le_bytes().to_vec()), "regs[0] is x0");
        assert_eq!(word(30), Some(0x511e_u64.to_le_bytes().to_vec()), "regs[30] is the link register");
        assert_eq!(word(31), Some(0x7_ff00_u64.to_le_bytes().to_vec()), "then sp");
        assert_eq!(word(32), Some((DYN_BASE + 0x40).to_le_bytes().to_vec()), "then pc");
        assert_eq!(word(33), Some(0x6000_0000_u64.to_le_bytes().to_vec()), "then pstate");

        // A handler moves pc, changes a register and clears the flags; the SIMD registers
        // are untouched.
        let mut edited = block.clone();
        edited.splice(256..264, (DYN_BASE + 0x80).to_le_bytes());
        edited.splice(80..88, 7_u64.to_le_bytes());
        edited.splice(264..272, 0_u64.to_le_bytes());
        let mut back = cpu.clone();
        set_regs(&mut back, &edited);
        assert_eq!((back.pc(), back.x(10), back.x(SP), back.nzcv()), (DYN_BASE + 0x80, 7, 0x7_ff00, 0));
        assert_eq!(back.vregs(), cpu.vregs());
        set_regs(&mut back, &block);
        assert_eq!(back, cpu, "an unedited block gives back the hart");
    }

    #[test]
    fn each_fault_raises_its_signal_at_its_address() {
        let pc = DYN_BASE + 4;
        assert_eq!(signal_of(Fault::Illegal, pc), (SIGILL, pc));
        assert_eq!(signal_of(Fault::Fetch { addr: 8 }, pc), (SIGSEGV, 8));
        assert_eq!(signal_of(Fault::Load { addr: 9 }, pc), (SIGSEGV, 9));
        assert_eq!(signal_of(Fault::Store { addr: 10 }, pc), (SIGSEGV, 10));
        assert_eq!(signal_of(Fault::Misaligned { addr: 11 }, pc), (SIGBUS, 11));
    }

    #[test]
    fn the_block_is_below_sp_aligned_and_never_in_the_null_page() {
        assert_eq!(block_below(0x8_0000), Some(0x8_0000 - 272));
        assert_eq!(block_below(0x8_0008), Some(0x8_0000 - 272), "rounded down to 16");
        assert_eq!(block_below(PAGE_SIZE), None);
        assert_eq!(block_below(16), None);
    }
}
