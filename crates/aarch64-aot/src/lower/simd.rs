//! Advanced SIMD instructions compiled to Cranelift's vectors.
//!
//! `wasmos_aarch64::simd::form` says which instructions are compiled and what each computes;
//! this module gives each form its code, and the reference executor runs every other one
//! (`slow`). A SIMD register is an `I8X16` and is read as lanes of the size an instruction
//! names, little-endian as in memory, so lane 0 is the low bits on every host.
//!
//! Only what Cranelift lowers on every host is used. Where fewer than sixteen bytes are
//! written, the remaining upper bytes of the destination are cleared.

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I16, I16X8, I32, I32X4, I64, I64X2, I8, I8X16};
use cranelift_codegen::ir::{ConstantData, Endianness, InstBuilder, MemFlagsData, Type, Value};
use wasmos_aarch64::simd::{Compiled, Form, Lane};
use wasmtime_environ::WasmResult;

use super::Lower;
use crate::decode::Inst;

/// The flags a vector is reinterpreted under: lane 0 is the low bits, as in memory.
pub(super) fn lanes() -> MemFlagsData {
    MemFlagsData::new().with_endianness(Endianness::Little)
}

/// The vector type of lanes of `1 << size` bytes.
pub(super) const fn vector_type(size: u8) -> Type {
    match size {
        0 => I8X16,
        1 => I16X8,
        2 => I32X4,
        _ => I64X2,
    }
}

/// The scalar type of a lane of `1 << size` bytes.
pub(super) const fn lane_type(size: u8) -> Type {
    match size {
        0 => I8,
        1 => I16,
        2 => I32,
        _ => I64,
    }
}

/// Bits of a lane of `size`.
pub(super) const fn lane_bits(size: u8) -> u32 {
    8_u32.wrapping_shl(size as u32 & 3)
}

/// The low `bits` bits of a lane set.
pub(super) const fn ones(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { 1_u64.wrapping_shl(bits).wrapping_sub(1) }
}

/// Lanes of `1 << size` bytes in a register of sixteen bytes, or of eight.
const fn count(size: u8, q: bool) -> u8 {
    let bytes: u8 = if q { 16 } else { 8 };
    bytes.wrapping_shr(size as u32 & 3)
}

impl Lower<'_, '_, '_, '_> {
    /// Translated code for `inst` if the unit's description has a form for it, and the
    /// reference executor otherwise.
    pub(super) fn simd(&mut self, inst: &Inst) -> WasmResult<()> {
        let Some(compiled) = wasmos_aarch64::simd::form(inst.word) else {
            return self.execute(inst);
        };
        let Compiled { form, rd, rn, rm } = compiled;
        let value = match form {
            Form::Load(transfer) => return self.simd_load(inst, transfer),
            Form::Store(transfer) => return self.simd_store(inst, transfer),
            Form::Extract { size, index, signed, wide } => {
                let n = self.typed(rn, size);
                let lane = self.cx.builder.ins().extractlane(n, index);
                let value = match (size, signed, wide) {
                    (3, _, _) => lane,
                    (_, false, _) => self.cx.builder.ins().uextend(I64, lane),
                    (_, true, true) => self.cx.builder.ins().sextend(I64, lane),
                    (_, true, false) => {
                        let word = if size == 2 { lane } else { self.cx.builder.ins().sextend(I32, lane) };
                        self.cx.builder.ins().uextend(I64, word)
                    }
                };
                self.set_x(inst.rd, value);
                return Ok(());
            }
            Form::Lanes { op, size, count, pick } => {
                let ty = vector_type(size);
                let (d, n) = (self.typed(rd, size), self.typed(rn, size));
                let m = match pick {
                    Some(index) => self.broadcast_lane(rm, size, index),
                    None => self.typed(rm, size),
                };
                let value = self.lane(op, ty, d, n, m);
                let bytes = self.bytes(value);
                self.mask_width(bytes, size, count)
            }
            Form::FpLanes { op, double, count, pick } => self.fp_lanes(op, double, count, pick, rd, rn, rm),
            Form::Pairs { op, size, q } => self.pairs(op, size, q, rn, rm),
            Form::FpPairs { op, double, q } => self.fp_pairs(op, double, q, rn, rm),
            Form::PairLong { size, q, signed, accumulate } => self.pair_long(size, q, signed, accumulate, rd, rn),
            Form::Reduce { op, size, q } => {
                let n = self.v(rn);
                let reduced = self.reduce(op, size, count(size, q), n);
                self.only_lane_0(reduced, lane_bits(size))
            }
            Form::FpReduce { op, double, count } => {
                self.fp_reduce(op, double, count, rd, rn);
                return Ok(());
            }
            Form::FpWiden { upper } => self.fp_widen(upper, rn),
            Form::FpNarrow { upper } => self.fp_narrow(upper, rd, rn),
            Form::ReduceLong { size, q, signed } => self.reduce_long(size, q, signed, rn),
            Form::Long { op, size, count, upper, signed, wide_n, pick } => {
                self.long(op, size, count, upper, signed, wide_n, pick, rd, rn, rm)
            }
            Form::Narrow { shift, size, count, upper, round, clamp } => {
                self.narrow_lanes(shift, size, count, upper, round, clamp, rd, rn)
            }
            Form::HighHalf { sub, round, size, upper } => self.high_half(sub, round, size, upper, rd, rn, rm),
            Form::Shuffle { a, b, mask } => {
                let (a, b) = (self.v(a), self.v(b));
                self.shuffle(a, b, mask)
            }
            Form::Table { len, keep, q } => self.table(len, keep, q, rd, rn, rm),
            Form::Constant { value } => self.vector_const(value),
            Form::Bits { value, set, q } => {
                let d = self.v(rd);
                let constant = self.vector_const(value);
                let value =
                    if set { self.cx.builder.ins().bor(d, constant) } else { self.cx.builder.ins().band_not(d, constant) };
                self.half(value, q)
            }
            Form::Splat { size, q } => {
                let x = self.x(inst.rn);
                let lane = if size == 3 { x } else { self.cx.builder.ins().ireduce(lane_type(size), x) };
                let value = self.cx.builder.ins().splat(vector_type(size), lane);
                let value = self.bytes(value);
                self.half(value, q)
            }
            Form::Insert { size, index } => {
                let x = self.x(inst.rn);
                let lane = if size == 3 { x } else { self.cx.builder.ins().ireduce(lane_type(size), x) };
                let d = self.typed(rd, size);
                let value = self.cx.builder.ins().insertlane(d, lane, index);
                self.bytes(value)
            }
        };
        self.set_v(rd, value);
        Ok(())
    }

    /// SIMD register `reg` as lanes of `size`.
    pub(super) fn typed(&mut self, reg: u8, size: u8) -> Value {
        let value = self.v(reg);
        self.as_lanes(value, size)
    }

    pub(super) fn as_lanes(&mut self, value: Value, size: u8) -> Value {
        if size == 0 {
            return value;
        }
        self.cx.builder.ins().bitcast(vector_type(size), lanes(), value)
    }

    /// A vector of any lanes as the bytes a register holds.
    pub(super) fn bytes(&mut self, value: Value) -> Value {
        if self.cx.builder.func.dfg.value_type(value) == I8X16 {
            return value;
        }
        self.cx.builder.ins().bitcast(I8X16, lanes(), value)
    }

    /// The sixteen bytes of `value` as an `I8X16` constant.
    pub(super) fn vector_const(&mut self, value: u128) -> Value {
        let handle = self.cx.builder.func.dfg.constants.insert(ConstantData::from(value.to_le_bytes().to_vec()));
        self.cx.builder.ins().vconst(I8X16, handle)
    }

    /// `value` in every lane of `ty`.
    pub(super) fn splat_const(&mut self, ty: Type, value: u64) -> Value {
        let size = match ty.lane_bits() {
            8 => 0,
            16 => 1,
            32 => 2,
            _ => 3,
        };
        let bits = lane_bits(size);
        let lane = u128::from(value & ones(bits));
        let mut all = 0_u128;
        for i in 0..u32::from(count(size, true)) {
            all |= lane << i.wrapping_mul(bits);
        }
        let constant = self.vector_const(all);
        self.as_lanes(constant, size)
    }

    /// Lane `index` of `reg` (of `1 << size` bytes) broadcast to every lane of `vector_type(size)`.
    fn broadcast_lane(&mut self, reg: u8, size: u8, index: u8) -> Value {
        let bytes: u8 = 1_u8.wrapping_shl(size as u32 & 3);
        let base = index.wrapping_mul(bytes);
        let mask = core::array::from_fn(|i| base.wrapping_add((i as u8).checked_rem(bytes).unwrap_or(0)));
        let v = self.v(reg);
        let shuffled = self.shuffle(v, v, mask);
        self.as_lanes(shuffled, size)
    }

    /// Clears lanes above `count` elements of `size`.
    pub(super) fn mask_width(&mut self, bytes: Value, size: u8, count: u8) -> Value {
        let bits = u32::from(count).wrapping_mul(lane_bits(size));
        match bits {
            128 => bytes,
            64 => self.half(bytes, false),
            _ => self.only_lane_0(bytes, bits),
        }
    }

    /// `value` with its upper half cleared, unless `q`.
    pub(super) fn half(&mut self, value: Value, q: bool) -> Value {
        if q {
            return value;
        }
        let low = self.vector_const(u128::from(u64::MAX));
        self.cx.builder.ins().band(value, low)
    }

    /// The bytes of `a` followed by `b` that `mask` picks; 32 or more picks a zero.
    pub(super) fn shuffle(&mut self, a: Value, b: Value, mask: [u8; 16]) -> Value {
        let zeros = mask.iter().any(|&at| at >= 32);
        let one_source = mask.iter().all(|at| !(16..32).contains(at));
        let (second, picks) = match (zeros, one_source) {
            // The zeros come from a zero vector in the place of the second source.
            (true, true) => (self.vector_const(0), mask.map(|at| if at >= 32 { 16 } else { at })),
            (true, false) => (b, mask.map(|at| if at >= 32 { 0 } else { at })),
            (false, _) => (b, mask),
        };
        let immediate = self.cx.builder.func.dfg.immediates.push(ConstantData::from(picks.to_vec()));
        let shuffled = self.cx.builder.ins().shuffle(a, second, immediate);
        if !zeros || one_source {
            return shuffled;
        }
        let kept = mask.iter().enumerate().fold(0_u128, |kept, (i, &at)| {
            if at < 32 { kept | (0xff_u128 << i.wrapping_mul(8)) } else { kept }
        });
        let kept = self.vector_const(kept);
        self.cx.builder.ins().band(shuffled, kept)
    }

    /// `op` on lanes of type `ty`.
    #[rustfmt::skip]
    pub(super) fn lane(&mut self, op: Lane, ty: Type, d: Value, n: Value, m: Value) -> Value {
        let bits = ty.lane_bits();
        let zero = self.splat_const(ty, 0);
        let one = self.cx.builder.ins().iconst(I32, 1);
        match op {
            Lane::Add => self.cx.builder.ins().iadd(n, m),
            Lane::Sub => self.cx.builder.ins().isub(n, m),
            Lane::Mul => self.mul_lanes(ty, n, m),
            Lane::Mla => { let p = self.mul_lanes(ty, n, m); self.cx.builder.ins().iadd(d, p) }
            Lane::Mls => { let p = self.mul_lanes(ty, n, m); self.cx.builder.ins().isub(d, p) }
            Lane::Pmul => self.pmul_lanes(ty, n, m),
            Lane::And => self.cx.builder.ins().band(n, m),
            Lane::Bic => self.cx.builder.ins().band_not(n, m),
            Lane::Orr => self.cx.builder.ins().bor(n, m),
            Lane::Orn => self.cx.builder.ins().bor_not(n, m),
            Lane::Eor => self.cx.builder.ins().bxor(n, m),
            Lane::Not => self.cx.builder.ins().bnot(n),
            Lane::Bsl => self.cx.builder.ins().bitselect(d, n, m),
            Lane::Bit => self.cx.builder.ins().bitselect(m, n, d),
            Lane::Bif => self.cx.builder.ins().bitselect(m, d, n),
            Lane::Cmeq => self.cx.builder.ins().icmp(IntCC::Equal, n, m),
            Lane::Cmge => self.cx.builder.ins().icmp(IntCC::SignedGreaterThanOrEqual, n, m),
            Lane::Cmgt => self.cx.builder.ins().icmp(IntCC::SignedGreaterThan, n, m),
            Lane::Cmhi => self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThan, n, m),
            Lane::Cmhs => self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, n, m),
            Lane::Cmtst => { let both = self.cx.builder.ins().band(n, m); self.cx.builder.ins().icmp(IntCC::NotEqual, both, zero) }
            Lane::Cmeq0 => self.cx.builder.ins().icmp(IntCC::Equal, n, zero),
            Lane::Cmge0 => self.cx.builder.ins().icmp(IntCC::SignedGreaterThanOrEqual, n, zero),
            Lane::Cmgt0 => self.cx.builder.ins().icmp(IntCC::SignedGreaterThan, n, zero),
            Lane::Cmle0 => self.cx.builder.ins().icmp(IntCC::SignedLessThanOrEqual, n, zero),
            Lane::Cmlt0 => self.cx.builder.ins().icmp(IntCC::SignedLessThan, n, zero),
            Lane::Smax => self.cx.builder.ins().smax(n, m),
            Lane::Smin => self.cx.builder.ins().smin(n, m),
            Lane::Umax => self.cx.builder.ins().umax(n, m),
            Lane::Umin => self.cx.builder.ins().umin(n, m),
            Lane::Sabd | Lane::Saba => {
                let diff = self.abs_diff(ty, true, n, m);
                if op == Lane::Saba { self.cx.builder.ins().iadd(d, diff) } else { diff }
            }
            Lane::Uabd | Lane::Uaba => {
                let diff = self.abs_diff(ty, false, n, m);
                if op == Lane::Uaba { self.cx.builder.ins().iadd(d, diff) } else { diff }
            }
            // Half the sum without its carry: the common bits and half the others; rounded
            // up, all the bits less half the others.
            Lane::Shadd | Lane::Uhadd | Lane::Srhadd | Lane::Urhadd => {
                let differ = self.cx.builder.ins().bxor(n, m);
                let half = if matches!(op, Lane::Shadd | Lane::Srhadd) { self.cx.builder.ins().sshr(differ, one) } else { self.cx.builder.ins().ushr(differ, one) };
                if matches!(op, Lane::Shadd | Lane::Uhadd) {
                    let common = self.cx.builder.ins().band(n, m);
                    self.cx.builder.ins().iadd(common, half)
                } else {
                    let any = self.cx.builder.ins().bor(n, m);
                    self.cx.builder.ins().isub(any, half)
                }
            }
            Lane::Shsub => self.hsub(true, n, m),
            Lane::Uhsub => self.hsub(false, n, m),
            Lane::Sqadd => self.sqadd(ty, n, m),
            Lane::Uqadd => self.uqadd(ty, n, m),
            Lane::Sqsub => self.sqsub(ty, n, m),
            Lane::Uqsub => self.uqsub(ty, n, m),
            Lane::Sqabs => self.sqabs_or_neg(ty, true, n),
            Lane::Sqneg => self.sqabs_or_neg(ty, false, n),
            Lane::Suqadd => self.suqadd(ty, d, n),
            Lane::Usqadd => self.usqadd(ty, d, n),
            Lane::Sqdmulh => self.sqdmulh(ty, false, n, m),
            Lane::Sqrdmulh => self.sqdmulh(ty, true, n, m),
            Lane::Sqdmull => self.sqdmull(ty, n, m),
            Lane::Sqdmlal => { let p = self.sqdmull(ty, n, m); self.sqadd(ty, d, p) }
            Lane::Sqdmlsl => { let p = self.sqdmull(ty, n, m); self.sqsub(ty, d, p) }
            Lane::Abs => self.cx.builder.ins().iabs(n),
            Lane::Neg => self.cx.builder.ins().ineg(n),
            Lane::Cnt => self.cx.builder.ins().popcnt(n),
            Lane::Cls => self.cls_lanes(ty, n),
            Lane::Clz => self.clz_lanes(ty, n),
            Lane::Rbit => self.rbit_bytes(n),
            Lane::Shl(k) => self.shift_left(n, k),
            Lane::Ushr(k) => self.shift_right(n, k, false),
            Lane::Sshr(k) => self.shift_right(n, k, true),
            Lane::Urshr(k) => self.round_shift_right(n, k, false),
            Lane::Srshr(k) => self.round_shift_right(n, k, true),
            Lane::Usra(k) | Lane::Ssra(k) => {
                let shifted = self.shift_right(n, k, op == Lane::Ssra(k));
                self.cx.builder.ins().iadd(d, shifted)
            }
            Lane::Ursra(k) | Lane::Srsra(k) => {
                let shifted = self.round_shift_right(n, k, op == Lane::Srsra(k));
                self.cx.builder.ins().iadd(d, shifted)
            }
            Lane::Sqshl(k) => self.sat_shift_left(ty, n, k, true, true),
            Lane::Uqshl(k) => self.sat_shift_left(ty, n, k, false, false),
            Lane::Sqshlu(k) => self.sat_shift_left(ty, n, k, true, false),
            Lane::ShiftReg { signed, round, saturate } => self.shift_by_reg(ty, n, m, signed, round, saturate),
            Lane::Sli(k) => {
                let kept = self.splat_const(ty, ones(k.into()));
                let kept = self.cx.builder.ins().band(d, kept);
                let moved = self.shift_left(n, k);
                self.cx.builder.ins().bor(kept, moved)
            }
            Lane::Sri(k) => {
                let kept = self.splat_const(ty, !ones(bits).checked_shr(k.into()).unwrap_or(0));
                let kept = self.cx.builder.ins().band(d, kept);
                let moved = self.shift_right(n, k, false);
                self.cx.builder.ins().bor(kept, moved)
            }
        }
    }

    fn shift_left(&mut self, value: Value, places: u8) -> Value {
        let places = self.cx.builder.ins().iconst(I32, i64::from(places));
        self.cx.builder.ins().ishl(value, places)
    }

    /// `value` shifted right by `1..=width` places: the engine takes the amount modulo the
    /// width, so the whole width is a zero, or the sign in every bit.
    pub(super) fn shift_right(&mut self, value: Value, places: u8, signed: bool) -> Value {
        let ty = self.cx.builder.func.dfg.value_type(value);
        let bits = ty.lane_bits();
        if u32::from(places) >= bits && !signed {
            return self.splat_const(ty, 0);
        }
        let places = self.cx.builder.ins().iconst(I32, i64::from(u32::from(places).min(bits.wrapping_sub(1))));
        if signed { self.cx.builder.ins().sshr(value, places) } else { self.cx.builder.ins().ushr(value, places) }
    }

    /// Lane 0 of `value`, of `bits` bits, in a register otherwise clear.
    pub(super) fn only_lane_0(&mut self, value: Value, bits: u32) -> Value {
        let value = self.bytes(value);
        let low = self.vector_const(u128::from(ones(bits)));
        self.cx.builder.ins().band(value, low)
    }
}
