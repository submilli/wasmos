//! Floating-point Advanced SIMD instructions compiled to Cranelift's vectors (`simd`).
//!
//! Follows the fixed model of `wasmos_aarch64::fp` (`docs/abi.md` §18.9): round to nearest,
//! ties to even, no flags, and every arithmetic NaN result replaced by the default NaN with
//! one `fcmp(Unordered)` and `bitselect` per vector. `Abs` and `Neg` keep a NaN's bits.
//!
//! Every instruction emitted here lowers natively on both arm64 and x86-64: in particular,
//! double-precision `fcvt_to_{s,u}int_sat` decomposes to the two scalar lanes because
//! Cranelift's x86-64 backend has no vector lowering for `F64X2 -> I64X2`.

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::types::{F32X4, F64X2, I32X4, I64, I64X2};
use cranelift_codegen::ir::{InstBuilder, Type, Value};
use wasmos_aarch64::fp::{DEFAULT_NAN_32, DEFAULT_NAN_64};
use wasmos_aarch64::simd::Fp;

use super::simd::lanes;
use super::Lower;
use crate::decode::Rounding;

const fn fp_type(double: bool) -> Type {
    if double { F64X2 } else { F32X4 }
}

const fn int_type(double: bool) -> Type {
    if double { I64X2 } else { I32X4 }
}

/// Byte `at` of a vector as its lane and its byte in the lane.
fn split(at: u8, bytes: u8) -> (u8, u8) {
    (at.checked_div(bytes).unwrap_or(0), at.checked_rem(bytes).unwrap_or(0))
}

impl Lower<'_, '_, '_, '_> {
    /// Floating-point `op` on `count` lanes of `double` (64-bit) or single (32-bit).
    #[allow(clippy::too_many_arguments, reason = "the fields of one form")]
    pub(super) fn fp_lanes(
        &mut self,
        op: Fp,
        double: bool,
        count: u8,
        pick: Option<u8>,
        rd: u8,
        rn: u8,
        rm: u8,
    ) -> Value {
        let n = self.fp_reg(rn, double);
        let d = if matches!(op, Fp::Mla | Fp::Mls) { self.fp_reg(rd, double) } else { n };
        let m = match pick {
            Some(index) => self.broadcast_fp_lane(rm, double, index),
            None if needs_m(op) => self.fp_reg(rm, double),
            None => n,
        };
        let value = self.fp_lane(op, double, count, d, n, m);
        let bytes = self.bytes(value);
        self.mask_fp_width(bytes, double, count)
    }

    /// Floating-point pairwise `op` (`Add`, `Max`, `Min`, `Maxnm`, `Minnm`) of `rn` then `rm`.
    pub(super) fn fp_pairs(&mut self, op: Fp, double: bool, q: bool, rn: u8, rm: u8) -> Value {
        let bytes: u8 = if double { 8 } else { 4 };
        let count: u8 = (if q { 16_u8 } else { 8_u8 }).checked_div(bytes).unwrap_or(0);
        let source = |i: u8, k: u8| {
            let (register, lane) = if i < count { (0_u8, i) } else { (16_u8, i.wrapping_sub(count)) };
            lane.wrapping_mul(bytes).wrapping_add(k).wrapping_add(register)
        };
        let mask = |odd: u8| {
            let mut mask = [32_u8; 16];
            for (at, byte) in mask.iter_mut().enumerate().take(usize::from(count.wrapping_mul(bytes))) {
                let (i, k) = split(at as u8, bytes);
                *byte = source(i.wrapping_mul(2).wrapping_add(odd), k);
            }
            mask
        };
        let (n, m) = (self.v(rn), self.v(rm));
        let evens = self.shuffle(n, m, mask(0));
        let odds = self.shuffle(n, m, mask(1));
        let (first, second) = (self.as_fp(evens, double), self.as_fp(odds, double));
        let value = self.fp_lane(op, double, count, first, first, second);
        let bytes = self.bytes(value);
        self.half(bytes, q)
    }

    /// Floating-point tree reduction of the first `count` (2 or 4) lanes of `rn` into lane 0
    /// of `rd`, clearing the rest.
    pub(super) fn fp_reduce(&mut self, op: Fp, double: bool, count: u8, rd: u8, rn: u8) {
        if count == 2 && op == Fp::Add {
            // `faddp s/d, v.2s/.2d`: keep the scalar in `self.scalars` for chained scalar FP.
            let v = self.fp_reg(rn, double);
            let a = self.cx.builder.ins().extractlane(v, 0);
            let b = self.cx.builder.ins().extractlane(v, 1);
            let sum = self.cx.builder.ins().fadd(a, b);
            let res = self.canonical(sum);
            self.set_scalar(rd, res);
            return;
        }
        let v = self.v(rn);
        let reduced = if count == 4 {
            // Match the architecture's tree order `op(op(0, 1), op(2, 3))` for `fmaxnmv`/`fminnmv`.
            let evens = self.shuffle(v, v, [0, 1, 2, 3, 8, 9, 10, 11, 0, 1, 2, 3, 8, 9, 10, 11]);
            let odds = self.shuffle(v, v, [4, 5, 6, 7, 12, 13, 14, 15, 4, 5, 6, 7, 12, 13, 14, 15]);
            let (a, b) = (self.as_fp(evens, false), self.as_fp(odds, false));
            let pair = self.fp_lane(op, false, 4, a, a, b);
            let pair_bytes = self.bytes(pair);
            let other = self.shuffle(pair_bytes, pair_bytes, [4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7]);
            let other = self.as_fp(other, false);
            self.fp_lane(op, false, 4, pair, pair, other)
        } else {
            let mask = if double {
                [8, 9, 10, 11, 12, 13, 14, 15, 8, 9, 10, 11, 12, 13, 14, 15]
            } else {
                [4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7, 4, 5, 6, 7]
            };
            let other = self.shuffle(v, v, mask);
            let (a, b) = (self.as_fp(v, double), self.as_fp(other, double));
            self.fp_lane(op, double, 2, a, a, b)
        };
        let scalar = self.cx.builder.ins().extractlane(reduced, 0);
        self.set_scalar(rd, scalar);
    }

    /// `fcvtl`/`fcvtl2`: promote the two single-precision lanes in one half of `rn` to doubles.
    pub(super) fn fp_widen(&mut self, upper: bool, rn: u8) -> Value {
        let v = self.v(rn);
        let low = if upper {
            self.shuffle(v, v, [8, 9, 10, 11, 12, 13, 14, 15, 8, 9, 10, 11, 12, 13, 14, 15])
        } else {
            v
        };
        let singles = self.as_fp(low, false);
        let promoted = self.cx.builder.ins().fvpromote_low(singles);
        let canonical = self.canonical_vec(promoted, true);
        self.bytes(canonical)
    }

    /// `fcvtn`/`fcvtn2`: demote the two double-precision lanes of `rn` to singles.
    pub(super) fn fp_narrow(&mut self, upper: bool, rd: u8, rn: u8) -> Value {
        let doubles = self.fp_reg(rn, true);
        let demoted = self.cx.builder.ins().fvdemote(doubles);
        let canonical = self.canonical_vec(demoted, false);
        let bytes = self.bytes(canonical);
        if upper {
            let d = self.v(rd);
            self.shuffle(d, bytes, [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23])
        } else {
            self.half(bytes, false)
        }
    }

    fn as_fp(&mut self, value: Value, double: bool) -> Value {
        self.cx.builder.ins().bitcast(fp_type(double), lanes(), value)
    }

    fn fp_reg(&mut self, reg: u8, double: bool) -> Value {
        let v = self.v(reg);
        self.as_fp(v, double)
    }

    fn splat_fp_const(&mut self, double: bool, bits: u64) -> Value {
        let int = self.splat_const(int_type(double), bits);
        self.cx.builder.ins().bitcast(fp_type(double), lanes(), int)
    }

    /// Lane `index` of `reg` broadcast to every lane of `fp_type(double)`.
    fn broadcast_fp_lane(&mut self, reg: u8, double: bool, index: u8) -> Value {
        let bytes: u8 = if double { 8 } else { 4 };
        let base = index.wrapping_mul(bytes);
        let mask = core::array::from_fn(|i| base.wrapping_add((i as u8).checked_rem(bytes).unwrap_or(0)));
        let v = self.v(reg);
        let shuffled = self.shuffle(v, v, mask);
        self.as_fp(shuffled, double)
    }

    /// Clears lanes above `count` elements of `double` (64-bit) or single (32-bit).
    fn mask_fp_width(&mut self, bytes: Value, double: bool, count: u8) -> Value {
        let bits = u32::from(count).wrapping_mul(if double { 64 } else { 32 });
        match bits {
            128 => bytes,
            64 => self.half(bytes, false),
            _ => self.only_lane_0(bytes, bits),
        }
    }

    /// Replaces any NaN lane of `value` with the default NaN of its format.
    fn canonical_vec(&mut self, value: Value, double: bool) -> Value {
        let ty = fp_type(double);
        let default = self.splat_fp_const(double, if double { DEFAULT_NAN_64 } else { u64::from(DEFAULT_NAN_32) });
        let nan = self.cx.builder.ins().fcmp(FloatCC::Unordered, value, value);
        let mask = self.cx.builder.ins().bitcast(ty, lanes(), nan);
        self.cx.builder.ins().bitselect(mask, default, value)
    }

    /// Lane-wise `fmaxnm` / `fminnm`: a quiet NaN beside a number is taken as missing.
    fn fp_number(&mut self, max: bool, double: bool, a: Value, b: Value) -> Value {
        let (ty, ity) = (fp_type(double), int_type(double));
        let quiet = self.splat_const(ity, if double { 0x0008_0000_0000_0000 } else { 0x0040_0000 });
        let zero = self.splat_const(ity, 0);
        let a_nan = self.cx.builder.ins().fcmp(FloatCC::Unordered, a, a);
        let b_nan = self.cx.builder.ins().fcmp(FloatCC::Unordered, b, b);
        let mut quiet_nan = |value: Value, nan: Value| {
            let bits = self.cx.builder.ins().bitcast(ity, lanes(), value);
            let has_quiet = self.cx.builder.ins().band(bits, quiet);
            let is_quiet = self.cx.builder.ins().icmp(IntCC::NotEqual, has_quiet, zero);
            self.cx.builder.ins().band(nan, is_quiet)
        };
        let a_missing = quiet_nan(a, a_nan);
        let b_missing = quiet_nan(b, b_nan);
        let a_num = self.cx.builder.ins().bnot(a_nan);
        let b_num = self.cx.builder.ins().bnot(b_nan);
        let take_b = self.cx.builder.ins().band(a_missing, b_num);
        let take_a = self.cx.builder.ins().band(b_missing, a_num);
        let take_b = self.cx.builder.ins().bitcast(ty, lanes(), take_b);
        let take_a = self.cx.builder.ins().bitcast(ty, lanes(), take_a);
        let first = self.cx.builder.ins().bitselect(take_b, b, a);
        let second = self.cx.builder.ins().bitselect(take_a, a, b);
        if max { self.cx.builder.ins().fmax(first, second) } else { self.cx.builder.ins().fmin(first, second) }
    }

    fn fp_round_vec(&mut self, value: Value, rounding: Rounding) -> Value {
        let ins = self.cx.builder.ins();
        match rounding {
            Rounding::Nearest | Rounding::Current | Rounding::Away => ins.nearest(value),
            Rounding::Up => ins.ceil(value),
            Rounding::Down => ins.floor(value),
            Rounding::Zero => ins.trunc(value),
        }
    }

    /// `op` on lanes of `fp_type(double)`.
    fn fp_lane(&mut self, op: Fp, double: bool, count: u8, d: Value, n: Value, m: Value) -> Value {
        let (ty, ity) = (fp_type(double), int_type(double));
        match op {
            Fp::Add => {
                let r = self.cx.builder.ins().fadd(n, m);
                self.canonical_vec(r, double)
            }
            Fp::Sub => {
                let r = self.cx.builder.ins().fsub(n, m);
                self.canonical_vec(r, double)
            }
            Fp::Mul => {
                let r = self.cx.builder.ins().fmul(n, m);
                self.canonical_vec(r, double)
            }
            Fp::Div => {
                let r = self.cx.builder.ins().fdiv(n, m);
                self.canonical_vec(r, double)
            }
            Fp::Mla => {
                let r = self.cx.builder.ins().fma(n, m, d);
                self.canonical_vec(r, double)
            }
            Fp::Mls => {
                let neg_n = self.cx.builder.ins().fneg(n);
                let r = self.cx.builder.ins().fma(neg_n, m, d);
                self.canonical_vec(r, double)
            }
            Fp::Max => {
                let r = self.cx.builder.ins().fmax(n, m);
                self.canonical_vec(r, double)
            }
            Fp::Min => {
                let r = self.cx.builder.ins().fmin(n, m);
                self.canonical_vec(r, double)
            }
            Fp::Maxnm => {
                let r = self.fp_number(true, double, n, m);
                self.canonical_vec(r, double)
            }
            Fp::Minnm => {
                let r = self.fp_number(false, double, n, m);
                self.canonical_vec(r, double)
            }
            Fp::Abd => {
                let diff = self.cx.builder.ins().fsub(n, m);
                let abs = self.cx.builder.ins().fabs(diff);
                self.canonical_vec(abs, double)
            }
            Fp::Abs => self.cx.builder.ins().fabs(n),
            Fp::Neg => self.cx.builder.ins().fneg(n),
            Fp::Sqrt => {
                let r = self.cx.builder.ins().sqrt(n);
                self.canonical_vec(r, double)
            }
            Fp::Rint(rounding) => {
                let r = self.fp_round_vec(n, rounding);
                self.canonical_vec(r, double)
            }
            Fp::Cmeq => self.cx.builder.ins().fcmp(FloatCC::Equal, n, m),
            Fp::Cmge => self.cx.builder.ins().fcmp(FloatCC::GreaterThanOrEqual, n, m),
            Fp::Cmgt => self.cx.builder.ins().fcmp(FloatCC::GreaterThan, n, m),
            Fp::Acge | Fp::Acgt => {
                let an = self.cx.builder.ins().fabs(n);
                let am = self.cx.builder.ins().fabs(m);
                let cc = if op == Fp::Acge { FloatCC::GreaterThanOrEqual } else { FloatCC::GreaterThan };
                self.cx.builder.ins().fcmp(cc, an, am)
            }
            Fp::Cmeq0 | Fp::Cmge0 | Fp::Cmgt0 | Fp::Cmle0 | Fp::Cmlt0 => {
                let zero = self.splat_fp_const(double, 0);
                let cc = match op {
                    Fp::Cmeq0 => FloatCC::Equal,
                    Fp::Cmge0 => FloatCC::GreaterThanOrEqual,
                    Fp::Cmgt0 => FloatCC::GreaterThan,
                    Fp::Cmle0 => FloatCC::LessThanOrEqual,
                    _ => FloatCC::LessThan,
                };
                self.cx.builder.ins().fcmp(cc, n, zero)
            }
            Fp::FromSigned => {
                let int = self.cx.builder.ins().bitcast(ity, lanes(), n);
                self.cx.builder.ins().fcvt_from_sint(ty, int)
            }
            Fp::FromUnsigned => {
                let int = self.cx.builder.ins().bitcast(ity, lanes(), n);
                self.cx.builder.ins().fcvt_from_uint(ty, int)
            }
            Fp::ToSigned(rounding) | Fp::ToUnsigned(rounding) => {
                let signed = matches!(op, Fp::ToSigned(_));
                let rounded = if rounding == Rounding::Zero { n } else { self.fp_round_vec(n, rounding) };
                if !double {
                    if signed {
                        self.cx.builder.ins().fcvt_to_sint_sat(I32X4, rounded)
                    } else {
                        self.cx.builder.ins().fcvt_to_uint_sat(I32X4, rounded)
                    }
                } else {
                    // Cranelift's x86-64 backend lowers scalar `F64 -> I64` saturating
                    // conversions, not vector `F64X2 -> I64X2`.
                    let lane0 = self.cx.builder.ins().extractlane(rounded, 0);
                    let i0 = if signed {
                        self.cx.builder.ins().fcvt_to_sint_sat(I64, lane0)
                    } else {
                        self.cx.builder.ins().fcvt_to_uint_sat(I64, lane0)
                    };
                    let vec = self.cx.builder.ins().scalar_to_vector(I64X2, i0);
                    if count == 1 {
                        vec
                    } else {
                        let lane1 = self.cx.builder.ins().extractlane(rounded, 1);
                        let i1 = if signed {
                            self.cx.builder.ins().fcvt_to_sint_sat(I64, lane1)
                        } else {
                            self.cx.builder.ins().fcvt_to_uint_sat(I64, lane1)
                        };
                        self.cx.builder.ins().insertlane(vec, i1, 1)
                    }
                }
            }
        }
    }
}

const fn needs_m(op: Fp) -> bool {
    matches!(
        op,
        Fp::Add
            | Fp::Sub
            | Fp::Mul
            | Fp::Div
            | Fp::Mla
            | Fp::Mls
            | Fp::Max
            | Fp::Min
            | Fp::Maxnm
            | Fp::Minnm
            | Fp::Abd
            | Fp::Cmeq
            | Fp::Cmge
            | Fp::Cmgt
            | Fp::Acge
            | Fp::Acgt
    )
}
