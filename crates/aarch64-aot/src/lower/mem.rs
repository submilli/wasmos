//! Loads and stores.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{F32, F64, I16, I32, I64, I64X2, I8, I8X16};
use cranelift_codegen::ir::{AtomicRmwOp, InstBuilder, MemFlagsData, Type, Value};
use wasmos_abi::PAGE_SIZE;
use wasmtime_environ::WasmResult;

use super::{Layout, Lower};
use crate::decode::{Extend, Inst, Mode, Op};
use crate::flow;

/// Where an instruction accesses memory.
pub(super) struct Place {
    /// A guest address and a constant to add to it: the bounds check takes them apart.
    pub index: Value,
    pub offset: u32,
    /// What the instruction writes back to its base register.
    pub back: Option<Value>,
}

impl Lower<'_, '_, '_, '_> {
    /// The place `inst`, which is at `pc`, accesses.
    ///
    /// A non-negative displacement is passed to the bounds check as a static offset, so one
    /// check on the base register covers every field reached from it.
    pub(super) fn place(&mut self, pc: u64, inst: &Inst) -> Place {
        if inst.mode == Mode::Literal {
            return Place { index: self.addr(pc.wrapping_add(inst.imm as u64)), offset: 0, back: None };
        }
        let base = self.x(inst.rn);
        match inst.mode {
            Mode::Imm => match u32::try_from(inst.imm) {
                Ok(offset) => Place { index: base, offset, back: None },
                Err(_) => Place { index: self.cx.builder.ins().iadd_imm_s(base, inst.imm), offset: 0, back: None },
            },
            Mode::Pre => {
                let addr = self.cx.builder.ins().iadd_imm_s(base, inst.imm);
                Place { index: addr, offset: 0, back: Some(addr) }
            }
            Mode::Post => Place { index: base, offset: 0, back: Some(self.cx.builder.ins().iadd_imm_s(base, inst.imm)) },
            _ => {
                let index = self.x(inst.rm);
                let index = self.extend(index, Extend::of(inst.shift));
                let index = if inst.amount == 0 {
                    index
                } else {
                    self.cx.builder.ins().ishl_imm_u(index, i64::from(inst.amount))
                };
                Place { index: self.cx.builder.ins().iadd(base, index), offset: 0, back: None }
            }
        }
    }

    /// Native address and access flags for `size` bytes at `place`, after the null test of
    /// `inst`'s base register if it is one that is tested (`fault`).
    pub(super) fn access(&mut self, inst: &Inst, place: &Place, size: u8) -> WasmResult<(Value, MemFlagsData)> {
        if let Some(base) = flow::fault_base(inst) {
            self.null_check(base, place.index, place.offset)?;
        }
        Ok(self.native(place.index, place.offset, size))
    }

    /// Native address and access flags for `size` bytes at guest address `index + offset`.
    /// The only difference from A64 is an address that wraps past 2^64, which traps here
    /// instead of wrapping.
    pub(super) fn native(&mut self, index: Value, offset: u32, size: u8) -> (Value, MemFlagsData) {
        match self.cx.heap_addr(Layout::MEMORY, index, offset, size) {
            Some(access) => access,
            None => {
                // Statically out of bounds: a trap ended the block. What follows is dead.
                let dead = self.cx.builder.create_block();
                self.cx.builder.switch_to_block(dead);
                (self.iconst(0), MemFlagsData::new())
            }
        }
    }

    /// Before a store of `size` bytes at `place`, whose native address is `addr`, that is made
    /// of more than one host store, in a region of generated code: if it crosses into the next
    /// page, a write that changes nothing to its first byte and to its last, so that a page it
    /// may not write traps before any of it is written, as the interpreter writes none of it
    /// (`docs/arch.md` §8.16). A store is at most 64 bytes, so those two pages are all it
    /// touches. One host store needs none of this: a processor writes nothing of an
    /// instruction that faults.
    ///
    /// An executable's own code does not need it either: a fault there that is not through a
    /// null pointer ends the process (`fault`).
    pub(super) fn whole_store(&mut self, place: &Place, addr: Value, flags: MemFlagsData, size: u8) {
        if self.hart.is_none() {
            return;
        }
        let ins = self.cx.builder.ins();
        let guest = if place.offset == 0 { place.index } else { ins.iadd_imm_s(place.index, i64::from(place.offset)) };
        let in_page = self.cx.builder.ins().band_imm_s(guest, PAGE_SIZE.wrapping_sub(1) as i64);
        let last = PAGE_SIZE.wrapping_sub(u64::from(size)) as i64;
        let crosses = self.cx.builder.ins().icmp_imm_u(IntCC::UnsignedGreaterThan, in_page, last);
        let probe = self.cx.builder.create_block();
        let store = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(probe);
        self.cx.builder.ins().brif(crosses, probe, &[], store, &[]);

        self.cx.builder.switch_to_block(probe);
        let zero = self.cx.builder.ins().iconst(I8, 0);
        let end = self.cx.builder.ins().iadd_imm_s(addr, i64::from(size).wrapping_sub(1));
        for at in [addr, end] {
            self.cx.builder.ins().atomic_rmw(I8, flags, AtomicRmwOp::Or, at, zero);
        }
        self.cx.builder.ins().jump(store, &[]);
        self.cx.builder.switch_to_block(store);
    }

    fn back(&mut self, inst: &Inst, place: &Place) {
        if let Some(value) = place.back {
            self.set_x(inst.rn, value);
        }
    }

    /// Loads `1 << size` bytes as a general register's value: zero-extended, or
    /// sign-extended to the width `sf` names.
    fn load_general(&mut self, size: u8, signed: bool, sf: bool, flags: MemFlagsData, addr: Value, offset: i32) -> Value {
        let ins = self.cx.builder.ins();
        match (size, signed) {
            (3, _) => ins.load(I64, flags, addr, offset),
            (0, false) => ins.uload8(I64, flags, addr, offset),
            (1, false) => ins.uload16(I64, flags, addr, offset),
            (_, false) => ins.uload32(flags, addr, offset),
            (0, true) if sf => ins.sload8(I64, flags, addr, offset),
            (1, true) if sf => ins.sload16(I64, flags, addr, offset),
            (_, true) if sf => ins.sload32(flags, addr, offset),
            (_, true) => {
                let narrow = if size == 0 { ins.sload8(I32, flags, addr, offset) } else { ins.sload16(I32, flags, addr, offset) };
                self.cx.builder.ins().uextend(I64, narrow)
            }
        }
    }

    fn store_general(&mut self, size: u8, value: Value, flags: MemFlagsData, addr: Value, offset: i32) {
        let ins = self.cx.builder.ins();
        match size {
            0 => ins.istore8(flags, value, addr, offset),
            1 => ins.istore16(flags, value, addr, offset),
            2 => ins.istore32(flags, value, addr, offset),
            _ => ins.store(flags, value, addr, offset),
        };
    }

    /// Loads the low `1 << size` bytes of SIMD register `reg`, clearing the rest.
    fn load_vector(&mut self, reg: u8, size: u8, flags: MemFlagsData, addr: Value, offset: i32) {
        let ins = self.cx.builder.ins();
        match size {
            4 => {
                let value = ins.load(I8X16, flags, addr, offset);
                self.set_v(reg, value);
            }
            3 => {
                let value = ins.load(F64, flags, addr, offset);
                self.set_scalar(reg, value);
            }
            2 => {
                let value = ins.load(F32, flags, addr, offset);
                self.set_scalar(reg, value);
            }
            _ => {
                let value = if size == 0 { ins.uload8(I32, flags, addr, offset) } else { ins.uload16(I32, flags, addr, offset) };
                self.set_bits(reg, value);
            }
        }
    }

    fn store_vector(&mut self, reg: u8, size: u8, flags: MemFlagsData, addr: Value, offset: i32) {
        match size {
            4 => {
                let value = self.v(reg);
                self.cx.builder.ins().store(flags, value, addr, offset);
            }
            3 => {
                let value = self.scalar(reg, F64);
                self.cx.builder.ins().store(flags, value, addr, offset);
            }
            2 => {
                let value = self.scalar(reg, F32);
                self.cx.builder.ins().store(flags, value, addr, offset);
            }
            _ => {
                let value = self.bits(reg, I32);
                let narrow: Type = if size == 0 { I8 } else { I16 };
                let value = self.cx.builder.ins().ireduce(narrow, value);
                self.cx.builder.ins().store(flags, value, addr, offset);
            }
        }
    }

    /// `stp` of two general registers, or of two `s` or `d` registers, as one host store of
    /// the 8 or 16 bytes, so that a fault leaves both unwritten.
    fn store_pair(&mut self, inst: &Inst, flags: MemFlagsData, addr: Value) {
        let (first, last) = if inst.op == Op::Stp {
            (self.x(inst.rd), self.x(inst.ra))
        } else {
            let ty = if inst.size == 2 { I32 } else { I64 };
            let (first, last) = (self.bits(inst.rd, ty), self.bits(inst.ra, ty));
            if ty == I32 {
                (self.cx.builder.ins().uextend(I64, first), self.cx.builder.ins().uextend(I64, last))
            } else {
                (first, last)
            }
        };
        let both = if inst.size == 2 {
            let low = self.cx.builder.ins().band_imm_s(first, 0xffff_ffff);
            let high = self.cx.builder.ins().ishl_imm_u(last, 32);
            self.cx.builder.ins().bor(low, high)
        } else {
            let vector = self.cx.builder.ins().scalar_to_vector(I64X2, first);
            self.cx.builder.ins().insertlane(vector, last, 1)
        };
        self.cx.builder.ins().store(flags, both, addr, 0);
    }

    /// A load or store. Memory is accessed first, the base register is written back next and
    /// a loaded register last, as the reference executor does.
    pub(super) fn load_store(&mut self, pc: u64, inst: &Inst) -> WasmResult<()> {
        let place = self.place(pc, inst);
        let bytes = 1_u8.wrapping_shl(inst.size.into());
        let second = i32::from(bytes);
        let pair = matches!(inst.op, Op::Ldp | Op::Ldpsw | Op::Stp | Op::LdpV | Op::StpV);
        // Values to store are read before the base register is written back.
        let stored = if inst.op == Op::Str { Some(self.x(inst.rd)) } else { None };
        let total = if pair { bytes.wrapping_mul(2) } else { bytes };
        let (addr, flags) = self.access(inst, &place, total)?;
        match inst.op {
            Op::Ldr | Op::Ldrs => {
                let value = self.load_general(inst.size, inst.op == Op::Ldrs, inst.sf, flags, addr, 0);
                self.back(inst, &place);
                self.set_x(inst.rd, value);
            }
            Op::Ldp | Op::Ldpsw => {
                let signed = inst.op == Op::Ldpsw;
                let first = self.load_general(inst.size, signed, true, flags, addr, 0);
                let last = self.load_general(inst.size, signed, true, flags, addr, second);
                self.back(inst, &place);
                self.set_x(inst.rd, first);
                self.set_x(inst.ra, last);
            }
            Op::Str => {
                if let Some(value) = stored {
                    self.store_general(inst.size, value, flags, addr, 0);
                }
                self.back(inst, &place);
            }
            Op::Stp => {
                self.store_pair(inst, flags, addr);
                self.back(inst, &place);
            }
            Op::LdrV => {
                self.load_vector(inst.rd, inst.size, flags, addr, 0);
                self.back(inst, &place);
            }
            Op::LdpV => {
                // Both are read before either register is written: they may be one.
                let ty = match inst.size {
                    2 => F32,
                    3 => F64,
                    _ => I8X16,
                };
                let first = self.cx.builder.ins().load(ty, flags, addr, 0);
                let last = self.cx.builder.ins().load(ty, flags, addr, second);
                self.back(inst, &place);
                for (reg, value) in [(inst.rd, first), (inst.ra, last)] {
                    if ty == I8X16 { self.set_v(reg, value) } else { self.set_scalar(reg, value) }
                }
            }
            Op::StrV => {
                self.store_vector(inst.rd, inst.size, flags, addr, 0);
                self.back(inst, &place);
            }
            _ if inst.size < 4 => {
                self.store_pair(inst, flags, addr);
                self.back(inst, &place);
            }
            _ => {
                // Two `q` registers: two host stores.
                self.whole_store(&place, addr, flags, total);
                self.store_vector(inst.rd, inst.size, flags, addr, 0);
                self.store_vector(inst.ra, inst.size, flags, addr, second);
                self.back(inst, &place);
            }
        }
        Ok(())
    }
}
