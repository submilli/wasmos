//! The thunks the code calls a helper through: the registers go to the thread's globals
//! and come back, and a stack pointer the helper left outside the process is not taken.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::decode::SP;

use super::{
    engine, entered, global, host, regs, run, slot_at, vm, End, Thread, GUEST_FPCR, HOST, HOST_FPCR, MEMORY, RETURN,
    STACK, THREAD, VMCTX,
};
use crate::lower::Layout;
use crate::native::buffer::{Callee, Helper};
use crate::native::slot;
use crate::native::thunk::{helper, FRAME};

#[test]
fn a_helper_is_called_with_the_registers_stored_and_returns_with_them_loaded() {
    let (regs, vm) = (regs(), vm());
    for which in [Helper::Fallback, Helper::Poll, Helper::Fault, Helper::Trap, Helper::Syscall, Helper::IcIvau] {
        let blob = helper(&regs, &vm, HOST, which).unwrap_or_else(|| panic!("no thunk"));
        let (mut cpu, mut memory) = (host(), engine(&vm));
        let (before, after) = (Thread(3), Thread(4));
        // In the guest's code: its frame, and two records on the host stack below it.
        let frame = STACK - 16;
        let stack = frame - u64::from(FRAME) - 32;
        cpu.set_x(29, frame);
        cpu.set_x(SP, stack);
        cpu.set_fpcr(GUEST_FPCR);
        entered(&vm, frame, &mut memory);
        memory.write(slot_at(frame, slot::MEM), MEMORY);
        memory.write(slot_at(frame, slot::HOST_FPCR), HOST_FPCR);
        memory.write(slot_at(frame, slot::ADDR), 0xdead_0000);
        cpu.set_x(regs.mem, MEMORY);
        before.to_code(&regs, frame, &mut cpu, &mut memory);
        cpu.set_x(regs.t0, 0x40_1000);
        let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, memory| {
            assert_eq!(callee, Callee::Compiled(which));
            before.assert_in_globals(&vm, memory);
            let want_fpcr = if which == Helper::Syscall { GUEST_FPCR } else { HOST_FPCR };
            assert_eq!((cpu.x(2), cpu.x(3), cpu.x(4), cpu.fpcr()), (VMCTX, THREAD, 0x40_1000, want_fpcr));
            if matches!(which, Helper::Fault | Helper::Trap) {
                assert_eq!(cpu.x(5), 0xdead_0000);
            }
            assert_eq!(cpu.x(SP), stack - 16);
            // The function changed the thread, and returns an address.
            after.to_globals(&vm, memory);
            cpu.set_x(2, 0x40_2000);
            true
        });
        assert_eq!(end, End::Returned, "{which:?}");
        after.assert_in_code(&vm, &regs, frame, &cpu, &memory);
        assert_eq!((cpu.x(regs.t0), cpu.x(SP), cpu.x(29)), (0x40_2000, stack, frame), "{which:?}");
    }
}

#[test]
fn a_helper_that_leaves_the_stack_pointer_outside_the_process_bails_out() {
    let (regs, vm) = (regs(), vm());
    let blob = helper(&regs, &vm, HOST, Helper::Syscall).unwrap_or_else(|| panic!("no thunk"));
    for bad_sp in [0, 8, 0xffff, (1 << 38) + 0x1_0000, u64::MAX] {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        let frame = STACK - 16;
        cpu.set_x(29, frame);
        cpu.set_x(SP, frame - u64::from(FRAME) - 32);
        cpu.set_fpcr(GUEST_FPCR);
        entered(&vm, frame, &mut memory);
        memory.write(slot_at(frame, slot::MEM), MEMORY);
        memory.write(slot_at(frame, slot::HOST_FPCR), HOST_FPCR);
        memory.write(slot_at(frame, slot::BAIL), RETURN);
        cpu.set_x(regs.mem, MEMORY);
        Thread(3).to_code(&regs, frame, &mut cpu, &mut memory);
        let end = run(&blob, &mut cpu, &mut memory, |_, cpu, memory| {
            memory.write(global(&vm, Layout::x_global(SP)), bad_sp);
            cpu.set_x(2, 0x40_2000);
            true
        });
        assert_eq!(end, End::Returned, "{bad_sp:#x}");
        assert_eq!(cpu.x(SP), frame - u64::from(FRAME), "{bad_sp:#x}");
        assert_eq!(memory.read(slot_at(frame, slot::ADDR)), bad_sp, "{bad_sp:#x}");
        assert_eq!(cpu.x(regs.t0), 0x40_2000, "{bad_sp:#x}");
        assert_eq!(cpu.fpcr(), GUEST_FPCR, "{bad_sp:#x}");
    }
}
