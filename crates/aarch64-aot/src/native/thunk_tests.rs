//! The thunks, run on the reference executor as the host's processor runs them.
//!
//! `verify::verify_thunk` proves their host-safety invariants independently of the emitter;
//! this module tests their functional register-shuffling behaviour on the executor: every
//! register of the thread gets from the module's globals to where the guest's code has it
//! and back, the registers the engine's convention has a callee keep come back as they
//! were, and the host's stack is where it was.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use std::collections::HashMap;

use wasmos_aarch64::encode::asm;
use wasmos_aarch64::{step, Bus, BusFault, Cpu};

use super::{enter, helper, run as run_thunk, Vm, DEFAULT_NAN, FRAME, HEADROOM, RESERVE};
use crate::decode::{Reg, SP};
use crate::lower::Layout;
use crate::native::buffer::{Blob, Callee, Helper, Trap};
use crate::native::plan::{Home, Regs};
use crate::native::{slot, Host};

pub(super) const HOST: Host = Host { address_bits: 38, lse: true };
/// Where the thunk returns to.
pub(super) const RETURN: u64 = 0x7777_0000;
pub(super) const CODE: u64 = 0x10_0000;
pub(super) const VMCTX: u64 = 0x2000_0000;
pub(super) const DEFINITION: u64 = 0x2100_0000;
pub(super) const STORE: u64 = 0x2200_0000;
pub(super) const EPOCH: u64 = 0x2300_0000;
pub(super) const MEMORY: u64 = 0x40_0000_0000;
pub(super) const LIMIT: u64 = 0x3000_0000;
pub(super) const STACK: u64 = 0x3010_0000;
pub(super) const DEADLINE: u64 = 0x1234;
pub(super) const HOST_FPCR: u64 = 0x0040_0000;
pub(super) const GUEST_FPCR: u64 = (DEFAULT_NAN as u64) << 16;

#[derive(Default)]
pub(super) struct Memory(HashMap<u64, u8>);

impl Memory {
    pub(super) fn read(&self, addr: u64) -> u64 {
        u64::from_le_bytes(std::array::from_fn(|i| self.0.get(&(addr + i as u64)).copied().unwrap_or(0)))
    }

    pub(super) fn write(&mut self, addr: u64, value: u64) {
        self.put(addr, &value.to_le_bytes());
    }

    fn put(&mut self, addr: u64, bytes: &[u8]) {
        for (i, &byte) in bytes.iter().enumerate() {
            self.0.insert(addr + i as u64, byte);
        }
    }
}

impl Bus for Memory {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        self.load(addr, buf)
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = self.0.get(&(addr + i as u64)).copied().unwrap_or(0);
        }
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.put(addr, bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, _: u64, _: &mut [u8], _: &[u8]) -> Result<bool, BusFault> {
        Ok(false)
    }

    fn time(&mut self) -> u64 {
        0
    }
}

pub(super) fn vm() -> Vm {
    let globals = (0..Layout::GLOBAL_END).map(|index| 0x400 + 16 * index).collect();
    Vm { globals, imported: None, code_directory: None, memory: 0x40, memory_base: 8, store: 0x48, epoch: 0x50, deadline: 0x10, stack_limit: 0x18 }
}

pub(super) fn regs() -> Regs {
    Regs::assign(&std::array::from_fn(|reg| 1000 - reg as u64))
}

/// What the engine keeps, as [`vm`] says where.
pub(super) fn engine(vm: &Vm) -> Memory {
    let mut memory = Memory::default();
    memory.write(VMCTX + u64::from(vm.memory), DEFINITION);
    memory.write(DEFINITION + u64::from(vm.memory_base), MEMORY);
    memory.write(VMCTX + u64::from(vm.store), STORE);
    memory.write(VMCTX + u64::from(vm.epoch), EPOCH);
    memory.write(STORE + u64::from(vm.deadline), DEADLINE);
    memory.write(STORE + u64::from(vm.stack_limit), LIMIT);
    if let Some(import) = vm.imported {
        memory.write(VMCTX + u64::from(import), IMPORTED);
    }
    memory
}

/// Where an object's module finds the register file it imports.
pub(super) const IMPORTED: u64 = 0x2400_0000;

pub(super) fn global(vm: &Vm, index: u32) -> u64 {
    let base = if vm.imported.is_some() { IMPORTED } else { VMCTX };
    base + u64::from(vm.globals[index as usize])
}

/// The values of a thread's registers: a different set for each `seed`.
pub(super) struct Thread(pub(super) u64);

impl Thread {
    pub(super) fn x(&self, reg: Reg) -> u64 {
        if reg == SP { 0x7000_0000 + self.0 * 0x1000 } else { (self.0 << 32) + 0x1000 * (u64::from(reg) + 1) + 5 }
    }

    fn v(&self, reg: u8) -> u128 {
        (u128::from(self.0) << 100) + (u128::from(reg) << 64) + 0xfeed_0000 + u128::from(reg)
    }

    fn nzcv(&self) -> u64 {
        (self.0 & 0xf) << 28
    }

    /// `FPCR`, `FPSR` and the thread pointer.
    fn others(&self) -> [(u32, u8, u64); 3] {
        let seed = self.0;
        [(Layout::FPCR, slot::FPCR, 0x0100_0000), (Layout::FPSR, slot::FPSR, seed), (Layout::TPIDR, slot::TPIDR, 0x5000 + seed)]
    }

    /// In the module's globals, where compiled code has them.
    pub(super) fn to_globals(&self, vm: &Vm, memory: &mut Memory) {
        for reg in (0..31).chain([SP]) {
            memory.write(global(vm, Layout::x_global(reg)), self.x(reg));
        }
        for reg in 0..32 {
            memory.put(global(vm, Layout::v_global(reg)), &self.v(reg).to_le_bytes());
        }
        memory.write(global(vm, Layout::NZCV), self.nzcv());
        for (index, _, value) in self.others() {
            memory.write(global(vm, index), value);
        }
    }

    pub(super) fn assert_in_globals(&self, vm: &Vm, memory: &Memory) {
        for reg in (0..31).chain([SP]) {
            assert_eq!(memory.read(global(vm, Layout::x_global(reg))), self.x(reg), "x{reg}");
        }
        for reg in 0..32 {
            let at = global(vm, Layout::v_global(reg));
            let value = u128::from(memory.read(at)) | u128::from(memory.read(at + 8)) << 64;
            assert_eq!(value, self.v(reg), "v{reg}");
        }
        assert_eq!(memory.read(global(vm, Layout::NZCV)), self.nzcv());
        for (index, _, value) in self.others() {
            assert_eq!(memory.read(global(vm, index)), value, "global {index}");
        }
    }

    /// Where the guest's code has them, in the frame at `frame`.
    pub(super) fn to_code(&self, regs: &Regs, frame: u64, cpu: &mut Cpu, memory: &mut Memory) {
        for reg in (0..31).chain([SP]) {
            match regs.home(reg) {
                Home::Reg(host) => cpu.set_x(host, self.x(reg)),
                Home::Frame(n) => memory.write(slot_at(frame, slot::GUEST + n), self.x(reg)),
                Home::Stack(host) | Home::Base(host) => cpu.set_x(host, MEMORY + self.x(reg)),
            }
        }
        for reg in 0..32 {
            cpu.vregs_mut().set(reg, self.v(reg));
        }
        cpu.set_nzcv(self.nzcv());
        for (_, slot, value) in self.others() {
            memory.write(slot_at(frame, slot), value);
        }
    }

    pub(super) fn assert_in_code(&self, regs: &Regs, frame: u64, cpu: &Cpu, memory: &Memory) {
        for reg in (0..31).chain([SP]) {
            match regs.home(reg) {
                Home::Reg(host) => assert_eq!(cpu.x(host), self.x(reg), "x{reg}"),
                Home::Frame(n) => assert_eq!(memory.read(slot_at(frame, slot::GUEST + n)), self.x(reg), "x{reg}"),
                Home::Stack(host) | Home::Base(host) => assert_eq!(cpu.x(host), MEMORY + self.x(reg), "x{reg}"),
            }
        }
        for reg in 0..32 {
            assert_eq!(cpu.vregs().get(reg), self.v(reg), "v{reg}");
        }
        assert_eq!(cpu.nzcv(), self.nzcv());
        for (_, slot, value) in self.others() {
            assert_eq!(memory.read(slot_at(frame, slot)), value, "slot {slot}");
        }
        // What the code relies on besides: the memory, the deadline, the model's `FPCR`.
        assert_eq!(cpu.x(regs.mem), MEMORY);
        assert_eq!(memory.read(slot_at(frame, slot::DEADLINE)), DEADLINE);
        assert_eq!(cpu.fpcr(), GUEST_FPCR);
    }
}

pub(super) fn slot_at(frame: u64, slot: u8) -> u64 {
    frame.wrapping_add(slot::offset(slot) as u64)
}

/// How a thunk ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum End {
    Returned,
    Trapped(Trap),
    /// At a call the test did not go on from.
    Called(Callee),
}

/// Runs `blob` from its first word. At a call of another function `at_call` says whether
/// to go on behind it, as if that function had returned.
pub(super) fn run(blob: &Blob, cpu: &mut Cpu, memory: &mut Memory, mut at_call: impl FnMut(Callee, &mut Cpu, &mut Memory) -> bool) -> End {
    cpu.set_pc(CODE);
    cpu.set_x(30, RETURN);
    for _ in 0..10_000 {
        if cpu.pc() == RETURN {
            return End::Returned;
        }
        let offset = (cpu.pc() - CODE) as u32;
        if let Some(&(_, trap)) = blob.traps.iter().find(|&&(at, _)| at == offset) {
            return End::Trapped(trap);
        }
        if let Some(&(_, callee)) = blob.calls.iter().find(|&&(at, _)| at == offset) {
            if !at_call(callee, cpu, memory) {
                return End::Called(callee);
            }
            cpu.set_pc(cpu.pc() + 4);
            continue;
        }
        if let Err(event) = step(cpu, memory, blob.words[(offset / 4) as usize]) {
            panic!("{event:?} at {offset:#x}");
        }
    }
    panic!("the thunk did not end");
}

/// The host's registers as the engine's code leaves them at a call.
pub(super) fn host() -> Cpu {
    let mut cpu = Cpu::new(0);
    for reg in 0..31 {
        cpu.set_x(reg, 0xaaaa_0000 + u64::from(reg));
    }
    for reg in 0..32 {
        cpu.vregs_mut().set(reg, 0xbbbb_0000 + u128::from(reg));
    }
    cpu.set_x(SP, STACK);
    cpu.set_fpcr(HOST_FPCR);
    cpu
}

#[test]
fn entering_loads_the_registers_and_leaving_stores_them() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let (before, after) = (Thread(1), Thread(2));
    before.to_globals(&vm, &mut memory);
    cpu.set_x(2, VMCTX);
    cpu.set_x(4, 0x40_1000);
    let frame = STACK - 16;
    let mut calls = 0;
    let end = run(&blob, &mut cpu, &mut memory, |callee, cpu, memory| {
        assert_eq!(callee, Callee::Code);
        assert_eq!(cpu.x(SP), frame - u64::from(FRAME));
        calls += 1;
        if calls == 1 {
            assert_eq!((cpu.x(29), cpu.x(regs.t0)), (frame, 0x40_1000));
            before.assert_in_code(&regs, frame, cpu, memory);
            // The guest's code ran, and returns an address. The deadline has not come, so
            // the thunk goes on there in the code, with the registers where they are.
            after.to_code(&regs, frame, cpu, memory);
            cpu.set_x(regs.t0, 0x40_2000);
        } else {
            assert_eq!((cpu.x(29), cpu.x(regs.t0)), (frame, 0x40_2000));
            after.assert_in_code(&regs, frame, cpu, memory);
            // Now it has: the loop of `__a64_enter` takes the next address.
            memory.write(EPOCH, DEADLINE);
            cpu.set_x(regs.t0, 0x40_3000);
        }
        true
    });
    assert_eq!((end, calls), (End::Returned, 2));
    after.assert_in_globals(&vm, &memory);
    assert_eq!((cpu.x(2), cpu.x(SP), cpu.x(29), cpu.fpcr()), (0x40_3000, STACK, 0xaaaa_0000 + 29, HOST_FPCR));
    for reg in 19..=28 {
        assert_eq!(cpu.x(reg), 0xaaaa_0000 + u64::from(reg), "x{reg}");
    }
    for reg in 8..=15 {
        assert_eq!(cpu.vregs().get(reg) as u64, 0xbbbb_0000 + u64::from(reg), "d{reg}");
    }
}

/// Between two runs of the code the thunk reads the deadline again, as the engine may have
/// moved it, and the `fork` unwind ends the loop whatever the deadline.
#[test]
fn going_on_reads_the_deadline_again_and_unwound_ends_it() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let thread = Thread(3);
    thread.to_globals(&vm, &mut memory);
    cpu.set_x(2, VMCTX);
    cpu.set_x(4, 0x40_1000);
    let frame = STACK - 16;
    let mut calls = 0;
    let end = run(&blob, &mut cpu, &mut memory, |_, cpu, memory| {
        calls += 1;
        if calls == 1 {
            memory.write(STORE + u64::from(vm.deadline), DEADLINE + 5);
            cpu.set_x(regs.t0, 0x40_2000);
        } else {
            assert_eq!(cpu.x(regs.t0), 0x40_2000);
            assert_eq!(memory.read(slot_at(frame, slot::DEADLINE)), DEADLINE + 5);
            cpu.set_x(regs.t0, crate::lower::UNWOUND);
        }
        true
    });
    assert_eq!((end, calls), (End::Returned, 2));
    thread.assert_in_globals(&vm, &memory);
    assert_eq!((cpu.x(2), cpu.x(SP), cpu.fpcr()), (crate::lower::UNWOUND, STACK, HOST_FPCR));
}

/// Where the code's call of nothing but the thunk returns to.
pub(super) fn after_the_call(blob: &Blob) -> u64 {
    let (at, _) = blob.calls.iter().find(|&&(_, callee)| callee == Callee::Code).unwrap_or_else(|| panic!("no call"));
    CODE + u64::from(*at) + 4
}

/// The code's records stop short of the engine's limit, to leave stack for what the code
/// calls; when they reach where they stop, the code drops them all and goes back to where
/// the thunk called it (`Shared::reset`), which goes on at the address it gives, with the
/// registers where they are.
#[test]
fn the_code_drops_its_records_and_goes_on_from_the_thunk() {
    let (regs, vm) = (regs(), vm());
    let blob = run_thunk(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let (mut cpu, mut memory) = (host(), engine(&vm));
    let (before, after) = (Thread(5), Thread(6));
    before.to_globals(&vm, &mut memory);
    cpu.set_x(2, VMCTX);
    cpu.set_x(4, 0x40_1000);
    let frame = STACK - 16;
    let mut calls = 0;
    let end = run(&blob, &mut cpu, &mut memory, |_, cpu, memory| {
        calls += 1;
        assert_eq!(cpu.x(SP), frame - u64::from(FRAME));
        assert_eq!(memory.read(slot_at(frame, slot::LIMIT)), LIMIT + u64::from(RESERVE));
        assert_eq!(memory.read(slot_at(frame, slot::RETURN)), after_the_call(&blob));
        if calls == 1 {
            // Records down to the limit, and the code's way back.
            cpu.set_x(SP, LIMIT + u64::from(RESERVE) - 16);
            cpu.set_x(30, 0x1234);
            after.to_code(&regs, frame, cpu, memory);
            cpu.set_x(regs.t0, 0x40_2000);
            for word in [asm::sub_imm(asm::SP, 29, slot::FRAME, false), asm::ldur(30, 29, slot::offset(slot::RETURN)), asm::RET] {
                step(cpu, memory, word).unwrap_or_else(|event| panic!("{event:?}"));
            }
            assert_eq!(cpu.pc(), after_the_call(&blob));
            // `run` goes on behind the call.
            cpu.set_pc(cpu.pc() - 4);
        } else {
            assert_eq!(cpu.x(regs.t0), 0x40_2000);
            after.assert_in_code(&regs, frame, cpu, memory);
            cpu.set_x(regs.t0, crate::lower::UNWOUND);
        }
        true
    });
    assert_eq!((end, calls), (End::Returned, 2));
    after.assert_in_globals(&vm, &memory);
    assert_eq!((cpu.x(2), cpu.x(SP), cpu.x(29)), (crate::lower::UNWOUND, STACK, 0xaaaa_0000 + 29));
}

/// Entered deep in the stack, by a helper the code called, the code gets the least room
/// for records it makes progress with, and with less than that the stack is used up.
#[test]
fn deep_in_the_host_stack_the_code_gets_its_headroom_or_none() {
    let (regs, vm) = (regs(), vm());
    let blob = enter(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    let headroom = u64::from(HEADROOM);
    for (room, limit) in [
        (u64::from(RESERVE) + headroom, Some(LIMIT + u64::from(RESERVE))),
        (u64::from(RESERVE) + headroom - 16, Some(LIMIT + u64::from(RESERVE) - 16)),
        (headroom, Some(LIMIT)),
        (headroom - 16, None),
    ] {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        Thread(1).to_globals(&vm, &mut memory);
        let base = LIMIT + room;
        cpu.set_x(SP, base + u64::from(FRAME) + 16);
        cpu.set_x(2, VMCTX);
        let mut found = None;
        let end = run(&blob, &mut cpu, &mut memory, |_, cpu, memory| {
            found = Some(memory.read(slot_at(cpu.x(29), slot::LIMIT)));
            false
        });
        match limit {
            Some(_) => assert_eq!(end, End::Called(Callee::Code), "{room:#x}"),
            None => assert_eq!(end, End::Trapped(Trap::Stack), "{room:#x}"),
        }
        assert_eq!(found, limit, "{room:#x}");
    }
}

#[test]
fn a_stack_pointer_outside_the_process_or_a_full_host_stack_does_not_enter() {
    let (regs, vm) = (regs(), vm());
    let blob = enter(&regs, &vm, HOST).unwrap_or_else(|| panic!("no thunk"));
    // Compiled code runs instead, called with what the thunk was called with. The end of
    // the address space is a stack pointer a process can have: that of an empty stack there.
    for outside in [0, 0xffff, (1 << 38) + 0x1_0000, u64::MAX] {
        let (mut cpu, mut memory) = (host(), engine(&vm));
        Thread(1).to_globals(&vm, &mut memory);
        memory.write(global(&vm, Layout::x_global(SP)), outside);
        cpu.set_x(2, VMCTX);
        cpu.set_x(4, 0x40_1000);
        let end = run(&blob, &mut cpu, &mut memory, |_, _, _| false);
        assert_eq!(end, End::Called(Callee::Compiled(Helper::Fallback)), "{outside:#x}");
        assert_eq!((cpu.x(2), cpu.x(4), cpu.x(SP), cpu.x(30)), (VMCTX, 0x40_1000, STACK, RETURN), "{outside:#x}");
    }
    let (mut cpu, mut memory) = (host(), engine(&vm));
    Thread(1).to_globals(&vm, &mut memory);
    memory.write(STORE + u64::from(vm.stack_limit), STACK);
    cpu.set_x(2, VMCTX);
    assert_eq!(run(&blob, &mut cpu, &mut memory, |_, _, _| false), End::Trapped(Trap::Stack));
}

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
        memory.write(slot_at(frame, slot::VMCTX), VMCTX);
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
            assert_eq!((cpu.x(2), cpu.x(3), cpu.x(4), cpu.fpcr()), (VMCTX, VMCTX, 0x40_1000, want_fpcr));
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
        after.assert_in_code(&regs, frame, &cpu, &memory);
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
        memory.write(slot_at(frame, slot::VMCTX), VMCTX);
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
