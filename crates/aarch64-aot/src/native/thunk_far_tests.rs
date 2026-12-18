//! The thunks of a module of a process of several (`far`): an object's, which imports the
//! register file, and the code directory they tell the code where to find.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::tests::{engine, global, host, regs, run, slot_at, End, Memory, Thread, HOST, STACK, VMCTX};
use super::FRAME;
use super::{enter, helper, Table, Vm};
use crate::lower::Layout;
use crate::native::buffer::{Callee, Helper};
use crate::native::slot;

/// The table's definition, when it is the module's own.
const OWN_TABLE: u32 = 0x300;
/// An imported table's definition.
const TABLE: u64 = 0x2500_0000;
const SLOTS: u64 = 0x2600_0000;

/// An object's: the register file one global after the other, from the first, which the
/// context has the address of; the directory imported or its own.
fn object(imported: bool) -> Vm {
    let globals = (0..Layout::GLOBAL_END).map(|index| 16 * index.saturating_sub(Layout::FIRST_DEFINED_GLOBAL)).collect();
    let at = if imported { 0x90 } else { OWN_TABLE };
    let code_directory = Some(Table { at, imported, base: 0, length: 8 });
    Vm { globals, imported: Some(0x80), code_directory, ..super::tests::vm() }
}

/// The directory with `slots` slots.
fn directory(vm: &Vm, memory: &mut Memory, slots: u64) {
    let Some(table) = vm.code_directory else { return };
    let definition = if table.imported {
        memory.write(VMCTX + u64::from(table.at), TABLE);
        TABLE
    } else {
        VMCTX + u64::from(table.at)
    };
    memory.write(definition, SLOTS);
    memory.write(definition + 8, slots);
}

#[test]
fn an_objects_thunk_enters_with_the_executables_registers_and_the_directory() {
    let regs = regs();
    for imported in [true, false] {
        let vm = object(imported);
        let blob = enter(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
        let (mut cpu, mut memory) = (host(), engine(&vm));
        directory(&vm, &mut memory, 4);
        let (before, after) = (Thread(7), Thread(8));
        before.to_globals(&vm, &mut memory);
        assert_eq!(global(&vm, Layout::x_global(0)), super::tests::IMPORTED + 16 * u64::from(Layout::x_global(0) - Layout::FIRST_DEFINED_GLOBAL));
        cpu.set_x(2, VMCTX);
        cpu.set_x(4, 0x40_1000);
        let frame = STACK - 16;
        let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, memory| {
            assert_eq!(callee, Callee::Code);
            assert_eq!(cpu.x(SP_REG), frame - u64::from(FRAME));
            before.assert_in_code(&regs, frame, cpu, memory);
            assert_eq!(memory.read(slot_at(frame, slot::CODE_DIRECTORY)), SLOTS);
            assert_eq!(memory.read(slot_at(frame, slot::CODE_DIRECTORY_LAST)), 3);
            after.to_code(&regs, frame, cpu, memory);
            cpu.set_x(regs.t0, crate::lower::UNWOUND);
            true
        });
        assert_eq!(end, End::Returned, "{imported}");
        after.assert_in_globals(&vm, &memory);
    }
}

/// A helper may map code, which grows the directory and can move it: the code is told where
/// it is now.
#[test]
fn a_helper_tells_the_code_where_the_directory_is_now() {
    let (regs, vm) = (regs(), object(true));
    let blob = helper(&regs, &vm, HOST, Helper::Syscall).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    directory(&vm, &mut memory, 4);
    let frame = STACK - 16;
    cpu.set_x(29, frame);
    cpu.set_x(SP_REG, frame - u64::from(FRAME));
    memory.write(slot_at(frame, slot::VMCTX), VMCTX);
    memory.write(slot_at(frame, slot::MEM), super::tests::MEMORY);
    cpu.set_x(regs.mem, super::tests::MEMORY);
    let thread = Thread(9);
    thread.to_code(&regs, frame, &mut cpu, &mut memory);
    let end = run(&blob, &mut cpu, &mut memory, |_, _, memory| {
        thread.assert_in_globals(&vm, memory);
        memory.write(TABLE, SLOTS + 0x1000);
        memory.write(TABLE + 8, 0);
        true
    });
    assert_eq!(end, End::Returned);
    // No slot at all: the last is past every index.
    assert_eq!(memory.read(slot_at(frame, slot::CODE_DIRECTORY)), SLOTS + 0x1000);
    assert_eq!(memory.read(slot_at(frame, slot::CODE_DIRECTORY_LAST)), u64::MAX);
}

const SP_REG: u8 = crate::decode::SP;
