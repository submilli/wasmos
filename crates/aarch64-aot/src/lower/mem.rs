//! Loads and stores.

use cranelift_codegen::ir::types::{F32, F64, I16, I32, I64, I8, I8X16};
use cranelift_codegen::ir::{InstBuilder, MemFlagsData, Type, Value};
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

    /// A load or store. Memory is accessed first, the base register is written back next and
    /// a loaded register last, as the reference executor does.
    pub(super) fn load_store(&mut self, pc: u64, inst: &Inst) -> WasmResult<()> {
        let place = self.place(pc, inst);
        let bytes = 1_u8.wrapping_shl(inst.size.into());
        let second = i32::from(bytes);
        let pair = matches!(inst.op, Op::Ldp | Op::Ldpsw | Op::Stp | Op::LdpV | Op::StpV);
        // Values to store are read before the base register is written back.
        let stored = match inst.op {
            Op::Str => Some((self.x(inst.rd), None)),
            Op::Stp => Some((self.x(inst.rd), Some(self.x(inst.ra)))),
            _ => None,
        };
        let (addr, flags) = self.access(inst, &place, if pair { bytes.wrapping_mul(2) } else { bytes })?;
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
            Op::Str | Op::Stp => {
                if let Some((first, last)) = stored {
                    self.store_general(inst.size, first, flags, addr, 0);
                    if let Some(last) = last {
                        self.store_general(inst.size, last, flags, addr, second);
                    }
                }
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
            _ => {
                self.store_vector(inst.rd, inst.size, flags, addr, 0);
                self.store_vector(inst.ra, inst.size, flags, addr, second);
                self.back(inst, &place);
            }
        }
        Ok(())
    }
}
