//! Integer, memory, atomic and CSR instructions.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64};
use cranelift_codegen::ir::{AtomicRmwOp, InstBuilder, TrapCode, Type, Value};
use wasmtime_environ::WasmResult;

use crate::decode::COUNTER_CSRS;
use super::{Layout, Lower};
use crate::decode::{Inst, Op};

impl Lower<'_, '_, '_, '_> {
    pub(super) fn c32(&mut self, value: u32) -> Value {
        self.cx.builder.ins().iconst(I32, i64::from(value as i32))
    }

    pub(super) fn low32(&mut self, reg: u8) -> Value {
        let value = self.x(reg);
        self.cx.builder.ins().ireduce(I32, value)
    }

    fn set_x32(&mut self, reg: u8, value: Value) {
        let wide = self.cx.builder.ins().sextend(I64, value);
        self.set_x(reg, wide);
    }

    fn flag(&mut self, cc: IntCC, a: Value, b: Value) -> Value {
        let bit = self.cx.builder.ins().icmp(cc, a, b);
        self.cx.builder.ins().uextend(I64, bit)
    }

    /// A non-terminator instruction.
    pub(super) fn inst(&mut self, pc: u64, inst: &Inst) -> WasmResult<()> {
        use Op::*;
        let (rd, rs1, rs2, imm) = (inst.rd, inst.rs1, inst.rs2, inst.imm);
        match inst.op {
            Lui => {
                let value = self.iconst(imm as u64);
                self.set_x(rd, value);
            }
            Auipc => {
                let value = self.addr(pc.wrapping_add(imm as u64));
                self.set_x(rd, value);
            }
            Addi | Slti | Sltiu | Xori | Ori | Andi | Slli | Srli | Srai => {
                let a = self.x(rs1);
                let b = self.iconst(imm as u64);
                let value = self.int_op(inst.op, a, b);
                self.set_x(rd, value);
            }
            Add | Sub | Sll | Slt | Sltu | Xor | Srl | Sra | Or | And | Mul | Mulh | Mulhsu | Mulhu | Div
            | Divu | Rem | Remu => {
                let (a, b) = (self.x(rs1), self.x(rs2));
                let value = self.int_op(inst.op, a, b);
                self.set_x(rd, value);
            }
            Addiw | Slliw | Srliw | Sraiw => {
                let a = self.low32(rs1);
                let b = self.c32(imm as u32);
                let value = self.int_op32(inst.op, a, b);
                self.set_x32(rd, value);
            }
            Addw | Subw | Sllw | Srlw | Sraw | Mulw | Divw | Divuw | Remw | Remuw => {
                let (a, b) = (self.low32(rs1), self.low32(rs2));
                let value = self.int_op32(inst.op, a, b);
                self.set_x32(rd, value);
            }
            AddUw | Sh1Add | Sh2Add | Sh3Add | Sh1AddUw | Sh2AddUw | Sh3AddUw | SlliUw | Andn | Orn | Xnor | Clz
            | Clzw | Ctz | Ctzw | Cpop | Cpopw | Max | Maxu | Min | Minu | SextB | SextH | ZextH | Rol | Rolw
            | Ror | Rori | Roriw | Rorw | OrcB | Rev8 | Bclr | Bclri | Bext | Bexti | Binv | Binvi | Bset
            | Bseti => self.bitmanip(inst),
            Lb | Lh | Lw | Ld | Lbu | Lhu | Lwu => {
                let size = match inst.op {
                    Lb | Lbu => 1,
                    Lh | Lhu => 2,
                    Lw | Lwu => 4,
                    _ => 8,
                };
                let (addr, flags) = self.mem(rs1, imm, size)?;
                let ins = self.cx.builder.ins();
                let value = match inst.op {
                    Lb => ins.sload8(I64, flags, addr, 0),
                    Lbu => ins.uload8(I64, flags, addr, 0),
                    Lh => ins.sload16(I64, flags, addr, 0),
                    Lhu => ins.uload16(I64, flags, addr, 0),
                    Lw => ins.sload32(flags, addr, 0),
                    Lwu => ins.uload32(flags, addr, 0),
                    _ => ins.load(I64, flags, addr, 0),
                };
                self.set_x(rd, value);
            }
            Sb | Sh | Sw | Sd => {
                let size = match inst.op {
                    Sb => 1,
                    Sh => 2,
                    Sw => 4,
                    _ => 8,
                };
                let value = self.x(rs2);
                let (addr, flags) = self.mem(rs1, imm, size)?;
                let ins = self.cx.builder.ins();
                match inst.op {
                    Sb => ins.istore8(flags, value, addr, 0),
                    Sh => ins.istore16(flags, value, addr, 0),
                    Sw => ins.istore32(flags, value, addr, 0),
                    _ => ins.store(flags, value, addr, 0),
                };
            }
            // One hart, and translated code is immutable: nothing to order or flush.
            Fence | FenceI => {}
            Lr | Sc | AmoSwap | AmoAdd | AmoXor | AmoAnd | AmoOr | AmoMin | AmoMax | AmoMinu | AmoMaxu => {
                self.atomic(inst)?;
            }
            Csrrw | Csrrs | Csrrc | Csrrwi | Csrrsi | Csrrci => self.csr(inst)?,
            Vsetvli | Vsetivli | Vsetvl | Vv | Vx | Vf | VtoX | VtoF | Vload | Vstore => self.vector(inst)?,
            Fl | Fs | Fmadd | Fmsub | Fnmsub | Fnmadd | Fadd | Fsub | Fmul | Fdiv | Fsqrt | Fsgnj | Fsgnjn
            | Fsgnjx | Fmin | Fmax | FcvtToInt | FcvtFromInt | FcvtFloat | FmvToInt | FmvFromInt | Feq | Flt
            | Fle | Fclass => self.float(inst)?,
            // These end a block and are lowered as its terminator (`control`).
            Jal | Jalr | Beq | Bne | Blt | Bge | Bltu | Bgeu | Ecall | Ebreak | Illegal => {}
        }
        Ok(())
    }

    fn int_op(&mut self, op: Op, a: Value, b: Value) -> Value {
        use Op::*;
        match op {
            Addi | Add => self.cx.builder.ins().iadd(a, b),
            Sub => self.cx.builder.ins().isub(a, b),
            Xori | Xor => self.cx.builder.ins().bxor(a, b),
            Ori | Or => self.cx.builder.ins().bor(a, b),
            Andi | And => self.cx.builder.ins().band(a, b),
            // Cranelift takes a shift amount modulo the operand width, as RISC-V does.
            Slli | Sll => self.cx.builder.ins().ishl(a, b),
            Srli | Srl => self.cx.builder.ins().ushr(a, b),
            Srai | Sra => self.cx.builder.ins().sshr(a, b),
            Slti | Slt => self.flag(IntCC::SignedLessThan, a, b),
            Sltiu | Sltu => self.flag(IntCC::UnsignedLessThan, a, b),
            Mul => self.cx.builder.ins().imul(a, b),
            Mulh => self.cx.builder.ins().smulhi(a, b),
            Mulhu => self.cx.builder.ins().umulhi(a, b),
            Mulhsu => {
                // signed(a) * unsigned(b) = unsigned(a) * unsigned(b) - (a < 0 ? b << 64 : 0)
                let high = self.cx.builder.ins().umulhi(a, b);
                let sixty_three = self.iconst(63);
                let negative = self.cx.builder.ins().sshr(a, sixty_three);
                let correction = self.cx.builder.ins().band(negative, b);
                self.cx.builder.ins().isub(high, correction)
            }
            Div | Divu | Rem | Remu => self.divide(op, I64, a, b),
            // `inst` sends only the operations above here.
            _ => a,
        }
    }

    fn int_op32(&mut self, op: Op, a: Value, b: Value) -> Value {
        use Op::*;
        match op {
            Addiw | Addw => self.cx.builder.ins().iadd(a, b),
            Subw => self.cx.builder.ins().isub(a, b),
            Slliw | Sllw => self.cx.builder.ins().ishl(a, b),
            Srliw | Srlw => self.cx.builder.ins().ushr(a, b),
            Sraiw | Sraw => self.cx.builder.ins().sshr(a, b),
            Mulw => self.cx.builder.ins().imul(a, b),
            Divw => self.divide(Div, I32, a, b),
            Divuw => self.divide(Divu, I32, a, b),
            Remw => self.divide(Rem, I32, a, b),
            Remuw => self.divide(Remu, I32, a, b),
            _ => a,
        }
    }

    /// RISC-V division never traps: dividing by zero gives all ones (the dividend for a
    /// remainder), and the one signed overflow gives the dividend (zero for a remainder).
    /// Cranelift's division traps in both cases, so the divisor is replaced by one first.
    fn divide(&mut self, op: Op, ty: Type, a: Value, b: Value) -> Value {
        let zero = self.cx.builder.ins().iconst(ty, 0);
        let one = self.cx.builder.ins().iconst(ty, 1);
        let ones = self.cx.builder.ins().iconst(ty, -1);
        let by_zero = self.cx.builder.ins().icmp(IntCC::Equal, b, zero);
        let signed = matches!(op, Op::Div | Op::Rem);
        let unsafe_divisor = if signed {
            let min = self.cx.builder.ins().iconst(ty, if ty == I32 { i64::from(i32::MIN) } else { i64::MIN });
            let a_min = self.cx.builder.ins().icmp(IntCC::Equal, a, min);
            let b_ones = self.cx.builder.ins().icmp(IntCC::Equal, b, ones);
            let overflow = self.cx.builder.ins().band(a_min, b_ones);
            self.cx.builder.ins().bor(by_zero, overflow)
        } else {
            by_zero
        };
        let divisor = self.cx.builder.ins().select(unsafe_divisor, one, b);
        let ins = self.cx.builder.ins();
        // With the divisor replaced by one, the overflow case already gives the right answer:
        // MIN / 1 = MIN and MIN % 1 = 0.
        match op {
            Op::Div => {
                let q = ins.sdiv(a, divisor);
                self.cx.builder.ins().select(by_zero, ones, q)
            }
            Op::Divu => {
                let q = ins.udiv(a, divisor);
                self.cx.builder.ins().select(by_zero, ones, q)
            }
            Op::Rem => {
                let r = ins.srem(a, divisor);
                self.cx.builder.ins().select(by_zero, a, r)
            }
            _ => {
                let r = ins.urem(a, divisor);
                self.cx.builder.ins().select(by_zero, a, r)
            }
        }
    }

    /// `lr`/`sc` and the `amo*` family.
    ///
    /// `lr` records the address and the value it read; `sc` succeeds if the address matches
    /// and a compare-and-swap against that value does. Unlike a hardware reservation, this
    /// does not notice a store in between that put the same value back, when the thread
    /// itself made it. A store by another thread is noticed: the reservation does not
    /// survive any point where another thread can run (`Lower::drop_reservation`). Each of
    /// these instructions is one atomic host operation, and the engine preempts a thread only
    /// between guest instructions.
    fn atomic(&mut self, inst: &Inst) -> WasmResult<()> {
        let ty = if inst.dbl { I64 } else { I32 };
        let size = if inst.dbl { 8 } else { 4 };
        let guest_addr = self.x(inst.rs1);
        let narrow = |this: &mut Self, value: Value| {
            if inst.dbl { value } else { this.cx.builder.ins().ireduce(I32, value) }
        };
        let widen = |this: &mut Self, value: Value| {
            if inst.dbl { value } else { this.cx.builder.ins().sextend(I64, value) }
        };
        match inst.op {
            Op::Lr => {
                let (addr, flags) = self.mem(inst.rs1, 0, size)?;
                let loaded = self.cx.builder.ins().atomic_load(ty, flags, addr);
                let value = widen(self, loaded);
                self.cx.global_set(Layout::RESERVED_ADDR, guest_addr)?;
                self.cx.global_set(Layout::RESERVED_VALUE, value)?;
                self.set_x(inst.rd, value);
            }
            Op::Sc => {
                let new = self.x(inst.rs2);
                let new = narrow(self, new);
                let reserved = self.cx.global_get(Layout::RESERVED_ADDR)?;
                let same = self.cx.builder.ins().icmp(IntCC::Equal, guest_addr, reserved);
                let attempt = self.cx.builder.create_block();
                let done = self.cx.builder.create_block();
                let one = self.iconst(1);
                self.cx.builder.def_var(self.tmp, one);
                self.cx.builder.ins().brif(same, attempt, &[], done, &[]);

                self.cx.builder.switch_to_block(attempt);
                let expected = self.cx.global_get(Layout::RESERVED_VALUE)?;
                let expected = narrow(self, expected);
                let (addr, flags) = self.mem(inst.rs1, 0, size)?;
                let old = self.cx.builder.ins().atomic_cas(flags, addr, expected, new);
                let failed = self.flag(IntCC::NotEqual, old, expected);
                self.cx.builder.def_var(self.tmp, failed);
                self.cx.builder.ins().jump(done, &[]);

                self.cx.builder.switch_to_block(done);
                let none = self.iconst(u64::MAX);
                self.cx.global_set(Layout::RESERVED_ADDR, none)?;
                let result = self.cx.builder.use_var(self.tmp);
                self.set_x(inst.rd, result);
            }
            op => {
                let rmw = match op {
                    Op::AmoSwap => AtomicRmwOp::Xchg,
                    Op::AmoAdd => AtomicRmwOp::Add,
                    Op::AmoXor => AtomicRmwOp::Xor,
                    Op::AmoAnd => AtomicRmwOp::And,
                    Op::AmoOr => AtomicRmwOp::Or,
                    Op::AmoMin => AtomicRmwOp::Smin,
                    Op::AmoMax => AtomicRmwOp::Smax,
                    Op::AmoMinu => AtomicRmwOp::Umin,
                    _ => AtomicRmwOp::Umax,
                };
                let operand = self.x(inst.rs2);
                let operand = narrow(self, operand);
                if self.hart.is_some() {
                    let align_mask = self.iconst(u64::from(size).saturating_sub(1));
                    let misaligned = self.cx.builder.ins().band(guest_addr, align_mask);
                    self.cx.builder.ins().trapnz(misaligned, TrapCode::HEAP_OUT_OF_BOUNDS);
                }
                let (addr, flags) = self.mem(inst.rs1, 0, size)?;
                let old = self.cx.builder.ins().atomic_rmw(ty, flags, rmw, addr, operand);
                let value = widen(self, old);
                self.set_x(inst.rd, value);
            }
        }
        Ok(())
    }

    /// The floating-point CSRs: `fflags` (1), `frm` (2), `fcsr` (3), the counters
    /// (`counter`) and the vector CSRs (`vector`). Any other CSR is an illegal instruction in user mode here.
    fn csr(&mut self, inst: &Inst) -> WasmResult<()> {
        let (shift, mask): (u64, u64) = match inst.imm {
            1 => (0, 0x1f),
            2 => (5, 0x7),
            3 => (0, 0xff),
            csr if COUNTER_CSRS.contains(&csr) => return self.counter(inst),
            csr if wasmos_rv64::vector::is_csr(csr) => return self.vector_csr(inst),
            _ => {
                self.cx.trap_unreachable();
                let dead = self.cx.builder.create_block();
                self.cx.builder.switch_to_block(dead);
                return Ok(());
            }
        };
        let fcsr = self.cx.global_get(Layout::FCSR)?;
        let shift_value = self.iconst(shift);
        let mask_value = self.iconst(mask);
        let shifted = self.cx.builder.ins().ushr(fcsr, shift_value);
        let old = self.cx.builder.ins().band(shifted, mask_value);

        let immediate = matches!(inst.op, Op::Csrrwi | Op::Csrrsi | Op::Csrrci);
        let source = if immediate { self.iconst(u64::from(inst.rs1)) } else { self.x(inst.rs1) };
        if inst.csr_writes() {
            let new = match inst.op {
                Op::Csrrw | Op::Csrrwi => source,
                Op::Csrrs | Op::Csrrsi => self.cx.builder.ins().bor(old, source),
                _ => self.cx.builder.ins().band_not(old, source),
            };
            let field = self.cx.builder.ins().band(new, mask_value);
            let placed = self.cx.builder.ins().ishl(field, shift_value);
            let keep = self.iconst(!(mask << shift));
            let rest = self.cx.builder.ins().band(fcsr, keep);
            let updated = self.cx.builder.ins().bor(rest, placed);
            self.cx.global_set(Layout::FCSR, updated)?;
        }
        self.set_x(inst.rd, old);
        Ok(())
    }
}
