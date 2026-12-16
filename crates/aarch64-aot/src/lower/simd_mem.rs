//! Loads and stores of Advanced SIMD that move whole lanes in order (`simd`): `ld1` and `st1`
//! of registers and of one lane, and `ld1r`..`ld4r`. Memory is accessed first, the base
//! register is written back next and the loaded registers last, as the reference executor
//! does; a fault leaves every register as it was.

use cranelift_codegen::ir::types::{I64, I64X2, I8X16};
use cranelift_codegen::ir::{InstBuilder, Value};
use wasmos_aarch64::simd::Transfer;
use wasmtime_environ::WasmResult;

use super::mem::Place;
use super::simd::{lane_type, vector_type};
use super::Lower;
use crate::decode::{Inst, Mode, ZR};

impl Lower<'_, '_, '_, '_> {
    /// The address `inst` accesses and what it writes back to its base register.
    fn simd_place(&mut self, inst: &Inst) -> (Value, Option<Value>) {
        let base = self.x(inst.rn);
        if inst.mode != Mode::Post {
            return (base, None);
        }
        let step = if inst.rm == ZR { self.iconst(inst.imm as u64) } else { self.x(inst.rm) };
        (base, Some(self.cx.builder.ins().iadd(base, step)))
    }

    pub(super) fn simd_load(&mut self, inst: &Inst, transfer: Transfer) -> WasmResult<()> {
        let (base, back) = self.simd_place(inst);
        let place = Place { index: base, offset: 0, back: None };
        let (addr, flags) = self.access(inst, &place, transfer.bytes())?;
        let mut loaded = Vec::with_capacity(4);
        match transfer {
            Transfer::Registers { rt, registers, q } => {
                for number in 0..registers {
                    let value = if q {
                        self.cx.builder.ins().load(I8X16, flags, addr, i32::from(number).wrapping_mul(16))
                    } else {
                        let low = self.cx.builder.ins().load(I64, flags, addr, i32::from(number).wrapping_mul(8));
                        let vector = self.cx.builder.ins().scalar_to_vector(I64X2, low);
                        self.bytes(vector)
                    };
                    loaded.push((rt.wrapping_add(number) & 31, value));
                }
            }
            Transfer::Lane { rt, size, index } => {
                let lane = self.cx.builder.ins().load(lane_type(size), flags, addr, 0);
                let d = self.typed(rt, size);
                let value = self.cx.builder.ins().insertlane(d, lane, index);
                loaded.push((rt, self.bytes(value)));
            }
            Transfer::Replicate { rt, registers, size, q } => {
                for number in 0..registers {
                    let offset = i32::from(number).wrapping_shl(u32::from(size));
                    let lane = self.cx.builder.ins().load(lane_type(size), flags, addr, offset);
                    let vector = self.cx.builder.ins().splat(vector_type(size), lane);
                    let vector = self.bytes(vector);
                    loaded.push((rt.wrapping_add(number) & 31, self.half(vector, q)));
                }
            }
        }
        if let Some(back) = back {
            self.set_x(inst.rn, back);
        }
        for (reg, value) in loaded {
            self.set_v(reg, value);
        }
        Ok(())
    }

    pub(super) fn simd_store(&mut self, inst: &Inst, transfer: Transfer) -> WasmResult<()> {
        let (base, back) = self.simd_place(inst);
        let place = Place { index: base, offset: 0, back: None };
        let (addr, flags) = self.access(inst, &place, transfer.bytes())?;
        if let Transfer::Registers { registers: 2.., .. } = transfer {
            // One host store a register.
            self.whole_store(&place, addr, flags, transfer.bytes());
        }
        match transfer {
            Transfer::Registers { rt, registers, q } => {
                for number in 0..registers {
                    let reg = rt.wrapping_add(number) & 31;
                    if q {
                        let value = self.v(reg);
                        self.cx.builder.ins().store(flags, value, addr, i32::from(number).wrapping_mul(16));
                    } else {
                        let lanes = self.typed(reg, 3);
                        let low = self.cx.builder.ins().extractlane(lanes, 0);
                        self.cx.builder.ins().store(flags, low, addr, i32::from(number).wrapping_mul(8));
                    }
                }
            }
            Transfer::Lane { rt, size, index } => {
                let lanes = self.typed(rt, size);
                let lane = self.cx.builder.ins().extractlane(lanes, index);
                self.cx.builder.ins().store(flags, lane, addr, 0);
            }
            // No store replicates (`form`).
            Transfer::Replicate { .. } => return self.execute(inst),
        }
        if let Some(back) = back {
            self.set_x(inst.rn, back);
        }
        Ok(())
    }
}
