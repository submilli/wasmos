//! The condition flags.
//!
//! An instruction that sets the flags computes nothing for them: it records what it
//! compared. The instruction that reads them, nearly always a conditional branch or select
//! right after, then tests that directly: `cmp x0, x1` and `b.lt` become one signed
//! comparison. The flags as a value (N, Z, C and V in bits 31..28 of an `i64`, as in
//! `PSTATE`) are computed only where they leave the block or the function: at its end, at a
//! sync point, or for a read no comparison answers.

use cranelift_codegen::ir::condcodes::{CondCode, FloatCC, IntCC};
use cranelift_codegen::ir::types::{I64, I8};
use cranelift_codegen::ir::{InstBuilder, Value};
use cranelift_frontend::Variable;

use super::Lower;

const N: u64 = 1 << 31;
const Z: u64 = 1 << 30;
const C: u64 = 1 << 29;
const V: u64 = 1 << 28;

/// What the flags were last set from.
#[derive(Clone, Debug)]
pub(super) enum FlagSrc {
    /// `a - b`: `cmp`, `subs`. Both are `i32` or both `i64`.
    Sub(Value, Value),
    /// `a + b`: `cmn`, `adds`.
    Add(Value, Value),
    /// A logical result, with C and V clear: `tst`, `ands`, `bics`.
    Logic(Value),
    /// A floating-point comparison of two values of one type.
    Float(Value, Value),
    /// A conditional comparison: `then` where `cond` holds, else the constant `otherwise`
    /// (N, Z, C and V in bits 3..0).
    Either { cond: Value, then: Box<FlagSrc>, otherwise: u8 },
    /// The flags as a value.
    Value(Value),
}

pub(super) struct Flags {
    /// The flags as a value, between blocks.
    var: Variable,
    /// What they were set from in this block.
    src: Option<FlagSrc>,
    /// `var` does not hold what `src` describes yet.
    stale: bool,
}

impl Flags {
    pub(super) const fn new(var: Variable) -> Self {
        Self { var, src: None, stale: false }
    }

    /// Nothing is known at the start of a block but the variable.
    pub(super) fn enter_block(&mut self) {
        self.src = None;
        self.stale = false;
    }
}

impl Lower<'_, '_, '_, '_> {
    /// Records what the flags are set from. No code is emitted.
    pub(super) fn set_flags(&mut self, src: FlagSrc) {
        self.flags.src = Some(src);
        self.flags.stale = true;
    }

    /// Sets the flags to `value` (bits 31..28).
    pub(super) fn set_flags_value(&mut self, value: Value) {
        self.cx.builder.def_var(self.flags.var, value);
        self.flags.src = None;
        self.flags.stale = false;
    }

    /// The flags as a value. Leaves what the lowering knows as it is, so that a cold path
    /// may ask.
    pub(super) fn flags_value(&mut self) -> Value {
        match self.flags.src.clone() {
            Some(src) if self.flags.stale => self.pack(&src),
            _ => self.cx.builder.use_var(self.flags.var),
        }
    }

    /// Brings the variable up to date, before control leaves the block.
    pub(super) fn materialize_flags(&mut self) {
        if self.flags.stale {
            let value = self.flags_value();
            self.cx.builder.def_var(self.flags.var, value);
            self.flags.stale = false;
        }
    }

    /// What the flags were last set from, for an instruction that sets them from that.
    pub(super) fn flag_src(&mut self) -> FlagSrc {
        match self.flags.src.clone() {
            Some(src) => src,
            None => FlagSrc::Value(self.cx.builder.use_var(self.flags.var)),
        }
    }

    /// `bit` if `cond`, the result of a comparison, holds.
    fn bit(&mut self, cond: Value, bit: u64) -> Value {
        let wide = self.cx.builder.ins().uextend(I64, cond);
        self.cx.builder.ins().ishl_imm_u(wide, i64::from(bit.trailing_zeros()))
    }

    /// The flags `src` describes, as a value.
    fn pack(&mut self, src: &FlagSrc) -> Value {
        let (n, z, c, v) = match *src {
            FlagSrc::Value(value) => return value,
            FlagSrc::Either { cond, ref then, otherwise } => {
                let then = self.pack(then);
                let otherwise = self.iconst(u64::from(otherwise) << 28);
                return self.cx.builder.ins().select(cond, then, otherwise);
            }
            FlagSrc::Sub(a, b) => {
                let result = self.cx.builder.ins().isub(a, b);
                let n = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, result, 0);
                let z = self.cx.builder.ins().icmp(IntCC::Equal, a, b);
                let c = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, a, b);
                // Overflow: the operands differ in sign and the result's is not `a`'s.
                let differ = self.cx.builder.ins().bxor(a, b);
                let changed = self.cx.builder.ins().bxor(a, result);
                let both = self.cx.builder.ins().band(differ, changed);
                let v = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, both, 0);
                (n, z, c, v)
            }
            FlagSrc::Add(a, b) => {
                let result = self.cx.builder.ins().iadd(a, b);
                let n = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, result, 0);
                let z = self.cx.builder.ins().icmp_imm_s(IntCC::Equal, result, 0);
                let c = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, result, a);
                // Overflow: the operands agree in sign and the result's is another.
                let differ = self.cx.builder.ins().bxor(a, b);
                let changed = self.cx.builder.ins().bxor(a, result);
                let both = self.cx.builder.ins().band_not(changed, differ);
                let v = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, both, 0);
                (n, z, c, v)
            }
            FlagSrc::Logic(result) => {
                let n = self.cx.builder.ins().icmp_imm_s(IntCC::SignedLessThan, result, 0);
                let z = self.cx.builder.ins().icmp_imm_s(IntCC::Equal, result, 0);
                let (n, z) = (self.bit(n, N), self.bit(z, Z));
                return self.cx.builder.ins().bor(n, z);
            }
            FlagSrc::Float(a, b) => {
                // Less 1000, equal 0110, greater 0010, unordered 0011.
                let n = self.cx.builder.ins().fcmp(FloatCC::LessThan, a, b);
                let z = self.cx.builder.ins().fcmp(FloatCC::Equal, a, b);
                let c = self.cx.builder.ins().fcmp(FloatCC::UnorderedOrGreaterThanOrEqual, a, b);
                let v = self.cx.builder.ins().fcmp(FloatCC::Unordered, a, b);
                (n, z, c, v)
            }
        };
        self.pack_bits(n, z, c, v)
    }

    /// The flags as a value, from one that is not zero for each flag that is set.
    pub(super) fn pack_bits(&mut self, n: Value, z: Value, c: Value, v: Value) -> Value {
        let (n, z, c, v) = (self.bit(n, N), self.bit(z, Z), self.bit(c, C), self.bit(v, V));
        let high = self.cx.builder.ins().bor(n, z);
        let low = self.cx.builder.ins().bor(c, v);
        self.cx.builder.ins().bor(high, low)
    }

    /// Whether condition `cond` holds: a value that is zero if it does not.
    pub(super) fn cond(&mut self, cond: u8) -> Value {
        let src = self.flag_src();
        self.test(&src, cond)
    }

    fn test(&mut self, src: &FlagSrc, cond: u8) -> Value {
        let (base, invert) = ((cond >> 1) & 7, cond & 1 == 1);
        if base == 7 {
            return self.cx.builder.ins().iconst(I8, 1);
        }
        let int = |cc: IntCC| if invert { cc.complement() } else { cc };
        let float = |cc: FloatCC| if invert { cc.complement() } else { cc };
        match *src {
            FlagSrc::Sub(a, b) => {
                let cc = match base {
                    0 => IntCC::Equal,
                    1 => IntCC::UnsignedGreaterThanOrEqual,
                    4 => IntCC::UnsignedGreaterThan,
                    5 => IntCC::SignedGreaterThanOrEqual,
                    6 => IntCC::SignedGreaterThan,
                    2 => {
                        let result = self.cx.builder.ins().isub(a, b);
                        return self.cx.builder.ins().icmp_imm_s(int(IntCC::SignedLessThan), result, 0);
                    }
                    _ => return self.test_value(src, cond),
                };
                self.cx.builder.ins().icmp(int(cc), a, b)
            }
            FlagSrc::Add(a, b) => {
                let result = self.cx.builder.ins().iadd(a, b);
                match base {
                    0 => self.cx.builder.ins().icmp_imm_s(int(IntCC::Equal), result, 0),
                    1 => self.cx.builder.ins().icmp(int(IntCC::UnsignedLessThan), result, a),
                    2 => self.cx.builder.ins().icmp_imm_s(int(IntCC::SignedLessThan), result, 0),
                    _ => self.test_value(src, cond),
                }
            }
            FlagSrc::Logic(result) => {
                // C and V are clear: `hi` never holds, `ge` is "not negative".
                let cc = match base {
                    0 => IntCC::Equal,
                    2 | 5 => IntCC::SignedLessThan,
                    6 => IntCC::SignedGreaterThan,
                    _ => return self.cx.builder.ins().iconst(I8, i64::from(invert)),
                };
                let cc = if base == 5 { cc.complement() } else { cc };
                self.cx.builder.ins().icmp_imm_s(int(cc), result, 0)
            }
            FlagSrc::Float(a, b) => {
                let cc = match base {
                    0 => FloatCC::Equal,
                    1 => FloatCC::UnorderedOrGreaterThanOrEqual,
                    2 => FloatCC::LessThan,
                    3 => FloatCC::Unordered,
                    4 => FloatCC::UnorderedOrGreaterThan,
                    5 => FloatCC::GreaterThanOrEqual,
                    _ => FloatCC::GreaterThan,
                };
                self.cx.builder.ins().fcmp(float(cc), a, b)
            }
            FlagSrc::Either { cond: taken, ref then, otherwise } => {
                let then = self.test(then, cond);
                let otherwise = self.cx.builder.ins().iconst(I8, i64::from(crate::decode::cond_holds(cond, otherwise)));
                self.cx.builder.ins().select(taken, then, otherwise)
            }
            FlagSrc::Value(_) => self.test_value(src, cond),
        }
    }

    /// The test of a condition on the flags as a value.
    fn test_value(&mut self, src: &FlagSrc, cond: u8) -> Value {
        let value = self.pack(src);
        let (base, invert) = ((cond >> 1) & 7, cond & 1 == 1);
        let masked = |this: &mut Self, mask: u64| this.cx.builder.ins().band_imm_s(value, mask as i64);
        // Each is a value that is zero, or equal to `expect`, exactly when the base
        // condition holds.
        let (bits, expect, holds_if_equal) = match base {
            0 => (masked(self, Z), 0, false),
            1 => (masked(self, C), 0, false),
            2 => (masked(self, N), 0, false),
            3 => (masked(self, V), 0, false),
            4 => (masked(self, C | Z), C, true),
            _ => {
                // N == V: bit 31 against bit 28.
                let aligned = self.cx.builder.ins().ishl_imm_u(value, 3);
                let differ = self.cx.builder.ins().bxor(aligned, value);
                let differ = self.cx.builder.ins().band_imm_s(differ, N as i64);
                let bits = if base == 6 {
                    let zero = masked(self, Z);
                    self.cx.builder.ins().bor(differ, zero)
                } else {
                    differ
                };
                (bits, 0, true)
            }
        };
        let cc = if holds_if_equal != invert { IntCC::Equal } else { IntCC::NotEqual };
        self.cx.builder.ins().icmp_imm_s(cc, bits, expect as i64)
    }
}
