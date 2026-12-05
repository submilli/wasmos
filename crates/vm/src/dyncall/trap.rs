//! Faults of RV64 code delivered to a handler (`docs/abi.md` §12.8).
//!
//! A load, store or fetch the process memory refuses, a misaligned atomic and an illegal
//! instruction raise their signal for a handler, as a page fault does on Linux, if the process
//! has one that can run. The registers go in a block below the code's `sp`, riscv64 Linux's
//! `__gregs`, and the kernel names it in the frame's `mcontext_t`. The poll runs the handler
//! below the block, and the code goes on from the registers the block then holds: a handler
//! that changed nothing makes the instruction fault again, one that moved `pc` past it goes on
//! there. That is what a WebAssembly engine's trap handler does with a fault of the code it
//! generated.
//!
//! Without a handler, a poll, or room on the stack for the block, the fault ends the process
//! as it did before handlers could see it: with no frame to put the registers in, Linux ends
//! it too.

#![forbid(unsafe_code)]

use wasmos_abi::PAGE_SIZE;
use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGBUS, SIGILL, SIGSEGV};
use wasmos_rv64::{Cpu, Fault};
use wasmtime::Caller;

use super::bridge::SP;
use super::callout::call_below;
use super::signals::poll_func;
use super::{Task, proc_mem};
use crate::linker::lock_caller_kernel;
use crate::os::Os;
use crate::state::StoreData;

/// The register block: `pc`, then `x1` to `x31`, eight bytes each.
const GREGS_BYTES: u64 = 256;

/// The signal `fault` raises for the instruction at `pc`, and its `si_addr`.
pub(super) const fn signal_of(fault: Fault, pc: u64) -> (u8, u64) {
    match fault {
        Fault::Illegal => (SIGILL, pc),
        Fault::Fetch { addr } | Fault::Load { addr } | Fault::Store { addr } => (SIGSEGV, addr),
        Fault::Misaligned { addr } => (SIGBUS, addr),
    }
}

/// The register block of `cpu`, in riscv64 Linux's `__gregs` order.
fn gregs(cpu: &Cpu) -> Vec<u8> {
    let regs = (1..32_u8).map(|reg| cpu.x(reg));
    std::iter::once(cpu.pc()).chain(regs).flat_map(u64::to_le_bytes).collect()
}

/// Gives `cpu` the `pc` and `x1` to `x31` of a register block. Nothing else changes: the
/// floating-point and vector registers are the code's own throughout.
fn set_gregs(cpu: &mut Cpu, block: &[u8]) {
    let mut words = block.as_chunks::<8>().0.iter().map(|word| u64::from_le_bytes(*word));
    if let Some(pc) = words.next() {
        cpu.set_pc(pc);
    }
    for (reg, value) in (1..32_u8).zip(words) {
        cpu.set_x(reg, value);
    }
}

/// Where the register block goes for code whose stack pointer is `sp`: below it, aligned to
/// 16, and above the null page.
fn block_below(sp: u64) -> Option<u64> {
    sp.checked_sub(GREGS_BYTES).map(|at| at & !15).filter(|&at| at >= PAGE_SIZE)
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
    if proc_mem(caller, os, task.pid)?.write_bytes(block, &gregs(cpu)).is_err() {
        return Ok(false);
    }
    let (sig, addr) = signal_of(fault, cpu.pc());
    if !lock_caller_kernel(os)?.raise_rv64_fault(task.pid, task.tid, sig, addr, cpu.pc(), block) {
        return Ok(false);
    }
    let outcome = call_below(caller, os, task.tid, block, poll, &[], &mut []);
    // A context `SYS_sigdeliver` did not take was never delivered.
    let delivered = lock_caller_kernel(os)?.take_fault_context(task.tid).is_none();
    outcome?;
    if !delivered {
        return Ok(false);
    }
    let Ok(regs) = proc_mem(caller, os, task.pid)?.read_bytes(block, GREGS_BYTES) else {
        return Ok(false);
    };
    set_gregs(cpu, &regs);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use wasmos_abi::DYN_BASE;

    use super::*;

    #[test]
    fn the_block_is_linux_gregs_and_gives_back_pc_and_the_integer_registers() {
        let mut cpu = Cpu::new(DYN_BASE);
        for reg in 0..32_u8 {
            cpu.set_x(reg, 0x5100 | u64::from(reg));
            cpu.set_f(reg, 0xf000 | u64::from(reg));
        }
        cpu.set_pc(DYN_BASE + 0x40);
        let block = gregs(&cpu);
        assert_eq!(u64::try_from(block.len()), Ok(GREGS_BYTES));
        let word = |i: usize| block.get(i * 8..i * 8 + 8).map(|w| w.to_vec());
        assert_eq!(word(0), Some((DYN_BASE + 0x40).to_le_bytes().to_vec()), "gregs[0] is pc");
        assert_eq!(word(2), Some(0x5102_u64.to_le_bytes().to_vec()), "gregs[2] is sp");
        assert_eq!(word(31), Some(0x511f_u64.to_le_bytes().to_vec()));

        // A handler moves pc and changes a register; x0 stays zero, the float ones are untouched.
        let mut edited = block.clone();
        edited.splice(0..8, (DYN_BASE + 0x80).to_le_bytes());
        edited.splice(80..88, 7_u64.to_le_bytes());
        let mut back = cpu.clone();
        set_gregs(&mut back, &edited);
        assert_eq!((back.pc(), back.x(10), back.x(0), back.x(2)), (DYN_BASE + 0x80, 7, 0, 0x5102));
        assert_eq!((back.f(3), back.fcsr()), (cpu.f(3), cpu.fcsr()));
        set_gregs(&mut back, &block);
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
        assert_eq!(block_below(0x8_0000), Some(0x8_0000 - 256));
        assert_eq!(block_below(0x8_0008), Some(0x8_0000 - 256), "rounded down to 16");
        assert_eq!(block_below(PAGE_SIZE), None);
        assert_eq!(block_below(16), None);
    }
}
