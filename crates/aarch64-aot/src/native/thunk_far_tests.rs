//! The thunks of a module of a process of several (`far`): an object's, which imports the
//! register file, and the code directory they tell the code where to find.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::encode::asm;
use wasmos_aarch64::step;

use super::tests::{
    after_the_call, engine, global, host, regs, run, slot_at, vm, End, Memory, Thread, HOST, HOST_FPCR, LIMIT, MEMORY,
    RETURN, STACK, VMCTX,
};
use super::{enter, helper, run as run_thunk, Table, Vm, FRAME, RESERVE};
use crate::lower::Layout;
use crate::native::buffer::{Callee, Helper};
use crate::native::plan::Regs;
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
        let mut calls = 0;
        let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, memory| {
            calls += 1;
            assert_eq!(callee, Callee::Code);
            assert_eq!(cpu.x(SP_REG), frame - u64::from(FRAME));
            before.assert_in_code(&regs, frame, cpu, memory);
            assert_eq!(memory.read(slot_at(frame, slot::CODE_DIRECTORY)), SLOTS);
            assert_eq!(memory.read(slot_at(frame, slot::CODE_DIRECTORY_LAST)), 3);
            after.to_code(&regs, frame, cpu, memory);
            cpu.set_x(regs.t0, 0x40_2000);
            true
        });
        assert_eq!((end, calls, cpu.x(2)), (End::Returned, 1, 0x40_2000), "{imported}");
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

/// `enter` is called by compiled guest code: it returns the address the code gives back
/// directly (even before the deadline, and even after `Shared::reset` drops records) so
/// that the compiled caller can resume or unwind instead of stacking nested frames.
#[test]
fn enter_returns_to_compiled_caller_without_looping_even_after_reset() {
    let (regs, vm) = (regs(), vm());
    let blob = enter(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let (before, after) = (Thread(11), Thread(12));
    before.to_globals(&vm, &mut memory);
    cpu.set_x(2, VMCTX);
    cpu.set_x(4, 0x40_1000);
    let frame = STACK - 16;
    let mut calls = 0;
    let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, memory| {
        calls += 1;
        assert_eq!(callee, Callee::Code);
        assert_eq!(memory.read(slot_at(frame, slot::RETURN)), after_the_call(&blob));
        cpu.set_x(SP_REG, LIMIT + u64::from(RESERVE) - 16);
        cpu.set_x(30, 0x1234);
        after.to_code(&regs, frame, cpu, memory);
        cpu.set_x(regs.t0, 0x40_2000);
        for word in [asm::sub_imm(asm::SP, 29, slot::FRAME, false), asm::ldur(30, 29, slot::offset(slot::RETURN)), asm::RET] {
            step(cpu, memory, word).unwrap_or_else(|event| panic!("{event:?}"));
        }
        assert_eq!(cpu.pc(), after_the_call(&blob));
        cpu.set_pc(cpu.pc() - 4);
        true
    });
    assert_eq!((end, calls), (End::Returned, 1));
    after.assert_in_globals(&vm, &memory);
    assert_eq!((cpu.x(2), cpu.x(SP_REG), cpu.x(29)), (0x40_2000, STACK, 0xaaaa_0000 + 29));
}

/// Leaving own code via `slot::BAIL` with an out-of-range guest stack pointer in `slot::ADDR`
/// does not loop back through `thunk::go_on` even in `run`, stores every register including
/// the exact out-of-range `sp` to globals, and restores the host frame and `FPCR`.
#[test]
fn bail_out_stores_the_out_of_range_stack_pointer_without_looping_back() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let (before, after) = (Thread(13), Thread(14));
    before.to_globals(&vm, &mut memory);
    cpu.set_x(2, VMCTX);
    cpu.set_x(4, 0x40_1000);
    let frame = STACK - 16;
    let bad_sp = 0xdead_beef_cafe_babe_u64;
    let mut calls = 0;
    let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, memory| {
        calls += 1;
        assert_eq!(callee, Callee::Code);
        cpu.set_x(SP_REG, LIMIT + u64::from(RESERVE) - 16);
        cpu.set_x(30, 0x1234);
        after.to_code(&regs, frame, cpu, memory);
        memory.write(slot_at(frame, slot::ADDR), bad_sp);
        cpu.set_x(regs.t0, 0x40_2000);
        for word in [asm::sub_imm(asm::SP, 29, slot::FRAME, false), asm::ldur(30, 29, slot::offset(slot::BAIL)), asm::RET] {
            step(cpu, memory, word).unwrap_or_else(|event| panic!("{event:?}"));
        }
        cpu.set_pc(cpu.pc() - 4);
        true
    });
    assert_eq!((end, calls), (End::Returned, 1));
    assert_eq!(memory.read(global(&vm, Layout::x_global(SP_REG))), bad_sp);
    for reg in 0..31 {
        assert_eq!(memory.read(global(&vm, Layout::x_global(reg))), after.x(reg), "x{reg}");
    }
    assert_eq!((cpu.x(2), cpu.x(SP_REG), cpu.x(29), cpu.fpcr()), (0x40_2000, STACK, 0xaaaa_0000 + 29, HOST_FPCR));
    for reg in 19..=28 {
        assert_eq!(cpu.x(reg), 0xaaaa_0000 + u64::from(reg), "callee-saved x{reg}");
    }
    for reg in 8..=15 {
        assert_eq!(cpu.vregs().get(reg) as u64, 0xbbbb_0000 + u64::from(reg), "callee-saved d{reg}");
    }
}

/// Entry and helper thunks with a `Home::Base` register (such as Go's `x28`):
/// valid values (including 0) enter with `MEMORY + val`, out-of-range values tail-call
/// `Fallback`, and a helper returning an out-of-range `base` bails with exact `base` and `sp`.
#[test]
fn home_base_enters_bails_and_roundtrips_through_thunks() {
    let counts = std::array::from_fn(|reg| 1000 - reg as u64);
    let regs = Regs::assign_with_base(&counts, Some(28));
    let vm = vm();
    let entry_blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no run thunk"));
    let helper_blob = helper(&regs, &vm, HOST, Helper::Syscall).unwrap_or_else(|| panic!("no helper thunk"));

    // 1. Valid `x28` (including 0) enters with `MEMORY + x28` and stores back cleanly.
    for init_base in [0_u64, 0x20_4000] {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        let before = Thread(3);
        before.to_globals(&vm, &mut memory);
        memory.write(global(&vm, Layout::x_global(28)), init_base);
        cpu.set_x(2, VMCTX);
        cpu.set_x(4, 0x40_1000);
        let (_, base_host) = regs.base().unwrap_or_else(|| panic!("expected base"));
        let end = run(&entry_blob, &mut cpu, &mut memory, |callee, cpu, _| {
            assert_eq!(callee, Callee::Code);
            assert_eq!(cpu.x(base_host), MEMORY + init_base);
            cpu.set_x(base_host, MEMORY + 0x30_5000);
            cpu.set_x(regs.t0, crate::lower::UNWOUND);
            true
        });
        assert_eq!(end, End::Returned);
        assert_eq!(memory.read(global(&vm, Layout::x_global(28))), 0x30_5000);
    }

    // 2. Out-of-range `x28 >= 2^address_bits` tail-calls `Fallback` without entering own code.
    let (mut cpu, mut memory) = (host(), engine(&vm));
    Thread(4).to_globals(&vm, &mut memory);
    memory.write(global(&vm, Layout::x_global(28)), 1_u64 << HOST.address_bits);
    cpu.set_x(2, VMCTX);
    cpu.set_x(4, 0x40_1000);
    let end = run(&entry_blob, &mut cpu, &mut memory, |_, _, _| false);
    assert_eq!(end, End::Called(Callee::Compiled(Helper::Fallback)));

    // 3. Helper thunk returning an out-of-range `x28` bails to `slot::BAIL` with exact `x28`
    //    in `t1` and exact `sp` in `slot::ADDR`.
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let frame = STACK - 16;
    let sp_in = frame - u64::from(slot::FRAME);
    cpu.set_x(29, frame);
    cpu.set_x(SP_REG, sp_in);
    cpu.set_x(regs.mem, MEMORY);
    let before = Thread(5);
    before.to_code(&regs, frame, &mut cpu, &mut memory);
    memory.write(slot_at(frame, slot::VMCTX), VMCTX);
    memory.write(slot_at(frame, slot::MEM), MEMORY);
    memory.write(slot_at(frame, slot::HOST_FPCR), HOST_FPCR);
    memory.write(slot_at(frame, slot::BAIL), RETURN);
    let bad_base = 0xffff_8000_0000_1234_u64;
    let new_sp = 0x50_2000_u64;
    let end = run(&helper_blob, &mut cpu, &mut memory, |callee, cpu, memory| {
        assert_eq!(callee, Callee::Compiled(Helper::Syscall));
        memory.write(global(&vm, Layout::x_global(28)), bad_base);
        memory.write(global(&vm, Layout::x_global(SP_REG)), new_sp);
        cpu.set_x(2, 0x40_9990);
        true
    });
    assert_eq!(end, End::Returned);
    assert_eq!(cpu.x(regs.t0), 0x40_9990);
    assert_eq!(cpu.x(regs.t1), bad_base);
    assert_eq!(memory.read(slot_at(frame, slot::ADDR)), new_sp);
    assert_eq!(cpu.x(SP_REG), sp_in);
}

const SP_REG: u8 = crate::decode::SP;
