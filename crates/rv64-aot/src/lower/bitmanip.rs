//! Zba, Zbb and Zbs bit-manipulation instructions (`Lower::bitmanip`).

use cranelift_codegen::ir::types::{I16, I64, I8};
use cranelift_codegen::ir::{InstBuilder, Value};

use super::Lower;
use crate::decode::{Inst, Op};

impl Lower<'_, '_, '_, '_> {
    pub(super) fn bitmanip(&mut self, inst: &Inst) {
        use Op::*;
        let (rd, rs1, rs2, imm) = (inst.rd, inst.rs1, inst.rs2, inst.imm);
        let a = self.x(rs1);
        let value = match inst.op {
            AddUw => {
                let uw = self.uext32(rs1);
                let b = self.x(rs2);
                self.cx.builder.ins().iadd(uw, b)
            }
            Sh1Add | Sh2Add | Sh3Add => {
                let sh = match inst.op {
                    Sh1Add => 1,
                    Sh2Add => 2,
                    _ => 3,
                };
                let b = self.x(rs2);
                let s = self.iconst(sh);
                let shifted = self.cx.builder.ins().ishl(a, s);
                self.cx.builder.ins().iadd(shifted, b)
            }
            Sh1AddUw | Sh2AddUw | Sh3AddUw => {
                let sh = match inst.op {
                    Sh1AddUw => 1,
                    Sh2AddUw => 2,
                    _ => 3,
                };
                let uw = self.uext32(rs1);
                let b = self.x(rs2);
                let s = self.iconst(sh);
                let shifted = self.cx.builder.ins().ishl(uw, s);
                self.cx.builder.ins().iadd(shifted, b)
            }
            SlliUw => {
                let uw = self.uext32(rs1);
                let s = self.iconst(imm as u64);
                self.cx.builder.ins().ishl(uw, s)
            }
            Andn | Orn | Xnor => {
                let b = self.x(rs2);
                let nb = self.cx.builder.ins().bnot(b);
                match inst.op {
                    Andn => self.cx.builder.ins().band(a, nb),
                    Orn => self.cx.builder.ins().bor(a, nb),
                    _ => self.cx.builder.ins().bxor(a, nb),
                }
            }
            Clz => self.cx.builder.ins().clz(a),
            Ctz => self.cx.builder.ins().ctz(a),
            Cpop => self.cx.builder.ins().popcnt(a),
            Clzw | Ctzw | Cpopw => {
                let a32 = self.low32(rs1);
                let r32 = match inst.op {
                    Clzw => self.cx.builder.ins().clz(a32),
                    Ctzw => self.cx.builder.ins().ctz(a32),
                    _ => self.cx.builder.ins().popcnt(a32),
                };
                self.cx.builder.ins().uextend(I64, r32)
            }
            Max | Maxu | Min | Minu => {
                let b = self.x(rs2);
                match inst.op {
                    Max => self.cx.builder.ins().smax(a, b),
                    Maxu => self.cx.builder.ins().umax(a, b),
                    Min => self.cx.builder.ins().smin(a, b),
                    _ => self.cx.builder.ins().umin(a, b),
                }
            }
            SextB => {
                let low = self.cx.builder.ins().ireduce(I8, a);
                self.cx.builder.ins().sextend(I64, low)
            }
            SextH => {
                let low = self.cx.builder.ins().ireduce(I16, a);
                self.cx.builder.ins().sextend(I64, low)
            }
            ZextH => {
                let low = self.cx.builder.ins().ireduce(I16, a);
                self.cx.builder.ins().uextend(I64, low)
            }
            Rol | Ror => {
                let b = self.x(rs2);
                match inst.op {
                    Rol => self.cx.builder.ins().rotl(a, b),
                    _ => self.cx.builder.ins().rotr(a, b),
                }
            }
            Rori => {
                let s = self.iconst(imm as u64);
                self.cx.builder.ins().rotr(a, s)
            }
            Rolw | Rorw | Roriw => {
                let a32 = self.low32(rs1);
                let s32 = if matches!(inst.op, Roriw) { self.c32(imm as u32) } else { self.low32(rs2) };
                let r32 = match inst.op {
                    Rolw => self.cx.builder.ins().rotl(a32, s32),
                    _ => self.cx.builder.ins().rotr(a32, s32),
                };
                self.cx.builder.ins().sextend(I64, r32)
            }
            OrcB => self.orc_b(a),
            Rev8 => self.cx.builder.ins().bswap(a),
            Bext | Bexti => {
                let sh = if matches!(inst.op, Bexti) { self.iconst(imm as u64) } else { self.x(rs2) };
                let shifted = self.cx.builder.ins().ushr(a, sh);
                let one = self.iconst(1);
                self.cx.builder.ins().band(shifted, one)
            }
            Bclr | Bclri | Binv | Binvi | Bset | Bseti => {
                let sh = if matches!(inst.op, Bclri | Binvi | Bseti) {
                    self.iconst(imm as u64)
                } else {
                    self.x(rs2)
                };
                let one = self.iconst(1);
                let bit = self.cx.builder.ins().ishl(one, sh);
                match inst.op {
                    Bset | Bseti => self.cx.builder.ins().bor(a, bit),
                    Binv | Binvi => self.cx.builder.ins().bxor(a, bit),
                    _ => {
                        let mask = self.cx.builder.ins().bnot(bit);
                        self.cx.builder.ins().band(a, mask)
                    }
                }
            }
            _ => a,
        };
        self.set_x(rd, value);
    }

    fn uext32(&mut self, reg: u8) -> Value {
        let low = self.low32(reg);
        self.cx.builder.ins().uextend(I64, low)
    }

    fn orc_b(&mut self, a: Value) -> Value {
        let m7f = self.iconst(0x7f7f_7f7f_7f7f_7f7f);
        let m80 = self.iconst(0x8080_8080_8080_8080);
        let seven = self.iconst(7);
        let low = self.cx.builder.ins().band(a, m7f);
        let sum = self.cx.builder.ins().iadd(low, m7f);
        let any = self.cx.builder.ins().bor(sum, a);
        let hi = self.cx.builder.ins().band(any, m80);
        let lo = self.cx.builder.ins().ushr(hi, seven);
        let diff = self.cx.builder.ins().isub(hi, lo);
        self.cx.builder.ins().bor(diff, hi)
    }
}
