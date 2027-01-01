//! Ordered loads and stores (`ldar`, `stlr`, `ldapr`), exclusive pairs, and the LSE atomics
//! (`docs/abi.md` §18.2).
//!
//! An exclusive load records the address and the value it read; the exclusive store
//! succeeds if the address matches and a compare-and-swap against that value does. Unlike a
//! hardware reservation, this does not notice a store in between that put the same value
//! back, when the thread itself made it. A store by another thread is noticed: the
//! reservation does not survive any point where another thread can run
//! (`Lower::drop_reservation`). Each of these instructions is one atomic host operation,
//! and the engine preempts a thread only between guest instructions.
//!
//! A pair of 64-bit registers is two operations, of which the second is not atomic with
//! the first, as in the reference executor.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I16, I32, I64, I8};
use cranelift_codegen::ir::{AtomicRmwOp, InstBuilder, MemFlagsData, Type, Value};
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::TRAP_HEAP_MISALIGNED;

use super::mem::Place;
use super::{Layout, Lower};
use crate::decode::{Inst, Op};

const fn access_type(size: u8) -> Type {
    match size {
        0 => I8,
        1 => I16,
        2 => I32,
        _ => I64,
    }
}

impl Lower<'_, '_, '_, '_> {
    fn narrow(&mut self, value: Value, ty: Type) -> Value {
        if ty == I64 { value } else { self.cx.builder.ins().ireduce(ty, value) }
    }

    fn widen(&mut self, value: Value) -> Value {
        match self.cx.builder.func.dfg.value_type(value) {
            I64 => value,
            _ => self.cx.builder.ins().uextend(I64, value),
        }
    }

    /// Native address and flags for an atomic access of `bytes` bytes at the address in
    /// `inst`'s base register, which has to be a multiple of that: the host faults on one
    /// that is not, and it is the guest's fault to take.
    fn atomic_place(&mut self, inst: &Inst, bytes: u8) -> WasmResult<(Value, MemFlagsData)> {
        let addr = self.x(inst.rn);
        let place = Place { index: addr, offset: 0, back: None };
        let access = self.access(inst, &place, bytes)?;
        let misaligned = self.cx.builder.ins().band_imm_s(addr, i64::from(bytes).wrapping_sub(1));
        self.cx.builder.ins().trapnz(misaligned, TRAP_HEAP_MISALIGNED);
        Ok(access)
    }

    /// Two 32-bit values as the eight bytes they are in memory.
    fn join(&mut self, low: Value, high: Value) -> Value {
        let low = self.cx.builder.ins().band_imm_s(low, 0xffff_ffff);
        let high = self.cx.builder.ins().ishl_imm_u(high, 32);
        self.cx.builder.ins().bor(low, high)
    }

    fn split(&mut self, both: Value) -> (Value, Value) {
        let low = self.cx.builder.ins().band_imm_s(both, 0xffff_ffff);
        (low, self.cx.builder.ins().ushr_imm_u(both, 32))
    }

    pub(super) fn atomic(&mut self, inst: &Inst) -> WasmResult<()> {
        let ty = access_type(inst.size);
        let bytes = 1_u8.wrapping_shl(inst.size.into());
        match inst.op {
            Op::Ldar => {
                let (addr, flags) = self.atomic_place(inst, bytes)?;
                let loaded = self.cx.builder.ins().atomic_load(ty, flags, addr);
                let value = self.widen(loaded);
                self.set_x(inst.rd, value);
            }
            Op::Stlr => {
                let value = self.x(inst.rd);
                let value = self.narrow(value, ty);
                let (addr, flags) = self.atomic_place(inst, bytes)?;
                self.cx.builder.ins().atomic_store(flags, value, addr);
            }
            Op::Ldxr => {
                let guest = self.x(inst.rn);
                let (addr, flags) = self.atomic_place(inst, bytes)?;
                let loaded = self.cx.builder.ins().atomic_load(ty, flags, addr);
                let value = self.widen(loaded);
                self.cx.global_set(Layout::RESERVED_ADDR, guest)?;
                self.cx.global_set(Layout::RESERVED_VALUE, value)?;
                self.set_x(inst.rd, value);
            }
            Op::Ldxp => {
                let guest = self.x(inst.rn);
                let (addr, flags) = self.atomic_place(inst, bytes.wrapping_mul(2))?;
                let (low, high) = if bytes == 4 {
                    let both = self.cx.builder.ins().atomic_load(I64, flags, addr);
                    self.split(both)
                } else {
                    let low = self.cx.builder.ins().atomic_load(I64, flags, addr);
                    (low, self.cx.builder.ins().load(I64, flags, addr, 8))
                };
                self.cx.global_set(Layout::RESERVED_ADDR, guest)?;
                self.cx.global_set(Layout::RESERVED_VALUE, low)?;
                self.cx.global_set(Layout::RESERVED_VALUE2, high)?;
                self.set_x(inst.rd, low);
                self.set_x(inst.rm, high);
            }
            Op::Stxr | Op::Stxp => self.store_exclusive(inst)?,
            Op::Cas => {
                let (expected, new) = (self.x(inst.ra), self.x(inst.rd));
                let (expected, new) = (self.narrow(expected, ty), self.narrow(new, ty));
                let (addr, flags) = self.atomic_place(inst, bytes)?;
                let old = self.cx.builder.ins().atomic_cas(flags, addr, expected, new);
                let old = self.widen(old);
                self.set_x(inst.ra, old);
            }
            Op::Casp => self.compare_swap_pair(inst)?,
            op => {
                let rmw = match op {
                    Op::Swp => AtomicRmwOp::Xchg,
                    Op::Ldadd => AtomicRmwOp::Add,
                    Op::Ldclr => AtomicRmwOp::And,
                    Op::Ldeor => AtomicRmwOp::Xor,
                    Op::Ldset => AtomicRmwOp::Or,
                    Op::Ldsmax => AtomicRmwOp::Smax,
                    Op::Ldsmin => AtomicRmwOp::Smin,
                    Op::Ldumax => AtomicRmwOp::Umax,
                    _ => AtomicRmwOp::Umin,
                };
                let operand = self.x(inst.ra);
                let operand = self.narrow(operand, ty);
                let operand = if op == Op::Ldclr { self.cx.builder.ins().bnot(operand) } else { operand };
                let (addr, flags) = self.atomic_place(inst, bytes)?;
                let old = self.cx.builder.ins().atomic_rmw(ty, flags, rmw, addr, operand);
                let old = self.widen(old);
                self.set_x(inst.rd, old);
            }
        }
        Ok(())
    }

    /// `stxr` and `stxp`: the status register is zero if the store was made.
    fn store_exclusive(&mut self, inst: &Inst) -> WasmResult<()> {
        let pair = inst.op == Op::Stxp;
        let bytes = 1_u8.wrapping_shl(inst.size.into());
        let guest = self.x(inst.rn);
        let (first, second) = (self.x(inst.rd), self.x(inst.rm));
        let reserved = self.cx.global_get(Layout::RESERVED_ADDR)?;
        let same = self.cx.builder.ins().icmp(IntCC::Equal, guest, reserved);
        let attempt = self.cx.builder.create_block();
        let done = self.cx.builder.create_block();
        let one = self.iconst(1);
        self.cx.builder.def_var(self.tmp, one);
        self.cx.builder.ins().brif(same, attempt, &[], done, &[]);

        self.cx.builder.switch_to_block(attempt);
        let expected = self.cx.global_get(Layout::RESERVED_VALUE)?;
        let total = if pair { bytes.wrapping_mul(2) } else { bytes };
        let (addr, flags) = self.native(guest, 0, total);
        let misaligned = self.cx.builder.ins().band_imm_s(guest, i64::from(total).wrapping_sub(1));
        self.cx.builder.ins().trapnz(misaligned, TRAP_HEAP_MISALIGNED);
        let failed = if pair && bytes == 8 {
            // The second word must still be what was read, then the first is exchanged, and
            // only then is the second stored.
            let expected_high = self.cx.global_get(Layout::RESERVED_VALUE2)?;
            let high = self.cx.builder.ins().load(I64, flags, addr, 8);
            let high_same = self.cx.builder.ins().icmp(IntCC::Equal, high, expected_high);
            let exchange = self.cx.builder.create_block();
            let stored = self.cx.builder.create_block();
            self.cx.builder.ins().brif(high_same, exchange, &[], done, &[]);
            self.cx.builder.switch_to_block(exchange);
            let old = self.cx.builder.ins().atomic_cas(flags, addr, expected, first);
            let swapped = self.cx.builder.ins().icmp(IntCC::Equal, old, expected);
            self.cx.builder.ins().brif(swapped, stored, &[], done, &[]);
            self.cx.builder.switch_to_block(stored);
            self.cx.builder.ins().store(flags, second, addr, 8);
            self.iconst(0)
        } else {
            let (expected, new, ty) = if pair {
                let expected_high = self.cx.global_get(Layout::RESERVED_VALUE2)?;
                (self.join(expected, expected_high), self.join(first, second), I64)
            } else {
                let ty = access_type(inst.size);
                (self.narrow(expected, ty), self.narrow(first, ty), ty)
            };
            let _ = ty;
            let old = self.cx.builder.ins().atomic_cas(flags, addr, expected, new);
            let failed = self.cx.builder.ins().icmp(IntCC::NotEqual, old, expected);
            self.cx.builder.ins().uextend(I64, failed)
        };
        self.cx.builder.def_var(self.tmp, failed);
        self.cx.builder.ins().jump(done, &[]);

        self.cx.builder.switch_to_block(done);
        let none = self.iconst(u64::MAX);
        self.cx.global_set(Layout::RESERVED_ADDR, none)?;
        let status = self.cx.builder.use_var(self.tmp);
        self.set_x(inst.ra, status);
        Ok(())
    }

    /// `casp`: the pairs `rs`, `rs + 1` and `rt`, `rt + 1`.
    fn compare_swap_pair(&mut self, inst: &Inst) -> WasmResult<()> {
        let bytes = 1_u8.wrapping_shl(inst.size.into());
        let (rs2, rt2) = (inst.ra.saturating_add(1), inst.rd.saturating_add(1));
        let (expected_low, expected_high) = (self.x(inst.ra), self.x(rs2));
        let (new_low, new_high) = (self.x(inst.rd), self.x(rt2));
        let (addr, flags) = self.atomic_place(inst, bytes.wrapping_mul(2))?;
        let (found_low, found_high) = if bytes == 4 {
            let expected = self.join(expected_low, expected_high);
            let new = self.join(new_low, new_high);
            let old = self.cx.builder.ins().atomic_cas(flags, addr, expected, new);
            self.split(old)
        } else {
            // Not one step: what is found is written back when it is not what was expected,
            // so that the stores are made, and need permission, either way.
            let found_low = self.cx.builder.ins().load(I64, flags, addr, 0);
            let found_high = self.cx.builder.ins().load(I64, flags, addr, 8);
            let low_same = self.cx.builder.ins().icmp(IntCC::Equal, found_low, expected_low);
            let high_same = self.cx.builder.ins().icmp(IntCC::Equal, found_high, expected_high);
            let same = self.cx.builder.ins().band(low_same, high_same);
            let low = self.cx.builder.ins().select(same, new_low, found_low);
            let high = self.cx.builder.ins().select(same, new_high, found_high);
            self.cx.builder.ins().store(flags, low, addr, 0);
            self.cx.builder.ins().store(flags, high, addr, 8);
            (found_low, found_high)
        };
        self.set_x(inst.ra, found_low);
        self.set_x(rs2, found_high);
        Ok(())
    }
}
