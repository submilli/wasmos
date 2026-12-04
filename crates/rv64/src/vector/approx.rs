//! `vfrec7.v` and `vfrsqrt7.v`: estimates to 7 bits, defined by the tables of the V
//! specification. The algorithm is Spike's (`softfloat/fall_reciprocal.c`), with the rounding
//! mode of this model (to nearest) where a subnormal input's reciprocal overflows.

#[rustfmt::skip]
const RSQRT: [u8; 128] = [
    52, 51, 50, 48, 47, 46, 44, 43, 42, 41, 40, 39, 38, 36, 35, 34,
    33, 32, 31, 30, 30, 29, 28, 27, 26, 25, 24, 23, 23, 22, 21, 20,
    19, 19, 18, 17, 16, 16, 15, 14, 14, 13, 12, 12, 11, 10, 10, 9,
    9, 8, 7, 7, 6, 6, 5, 4, 4, 3, 3, 2, 2, 1, 1, 0,
    127, 125, 123, 121, 119, 118, 116, 114, 113, 111, 109, 108, 106, 105, 103, 102,
    100, 99, 97, 96, 95, 93, 92, 91, 90, 88, 87, 86, 85, 84, 83, 82,
    80, 79, 78, 77, 76, 75, 74, 73, 72, 71, 70, 70, 69, 68, 67, 66,
    65, 64, 63, 63, 62, 61, 60, 59, 59, 58, 57, 56, 56, 55, 54, 53,
];

#[rustfmt::skip]
const REC: [u8; 128] = [
    127, 125, 123, 121, 119, 117, 116, 114, 112, 110, 109, 107, 105, 104, 102, 100,
    99, 97, 96, 94, 93, 91, 90, 88, 87, 85, 84, 83, 81, 80, 79, 77,
    76, 75, 74, 72, 71, 70, 69, 68, 66, 65, 64, 63, 62, 61, 60, 59,
    58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48, 47, 46, 45, 44, 43,
    42, 41, 40, 40, 39, 38, 37, 36, 35, 35, 34, 33, 32, 31, 31, 30,
    29, 28, 28, 27, 26, 25, 25, 24, 23, 23, 22, 21, 21, 20, 19, 19,
    18, 17, 17, 16, 15, 15, 14, 14, 13, 12, 12, 11, 11, 10, 9, 9,
    8, 8, 7, 7, 6, 5, 5, 4, 4, 3, 3, 2, 2, 1, 1, 0,
];

/// The parts of a float with `e` exponent and `s` fraction bits.
struct Parts {
    sign: u64,
    exp: i64,
    sig: u64,
    e: u32,
    s: u32,
}

impl Parts {
    fn of(bits: u64, e: u32, s: u32) -> Self {
        let exp_max = 1_u64.wrapping_shl(e).wrapping_sub(1);
        Self {
            sign: bits.wrapping_shr(e.wrapping_add(s)) & 1,
            exp: (bits.wrapping_shr(s) & exp_max) as i64,
            sig: bits & 1_u64.wrapping_shl(s).wrapping_sub(1),
            e,
            s,
        }
    }

    fn exp_max(&self) -> i64 {
        1_i64.wrapping_shl(self.e).wrapping_sub(1)
    }

    fn inf(&self) -> u64 {
        (self.exp_max() as u64).wrapping_shl(self.s)
    }

    fn canonical_nan(&self) -> u64 {
        self.inf() | 1_u64.wrapping_shl(self.s.wrapping_sub(1))
    }

    fn signed(&self, magnitude: u64) -> u64 {
        self.sign.wrapping_shl(self.e.wrapping_add(self.s)) | magnitude
    }

    /// Normalizes a subnormal: the exponent goes below 1 and the leading one leaves `sig`.
    fn normalize(&mut self) {
        let top = 1_u64.wrapping_shl(self.s.wrapping_sub(1));
        let mask = 1_u64.wrapping_shl(self.s).wrapping_sub(1);
        while self.sig & top == 0 && self.sig != 0 {
            self.exp = self.exp.wrapping_sub(1);
            self.sig = self.sig.wrapping_shl(1);
        }
        self.sig = self.sig.wrapping_shl(1) & mask;
    }

    /// The table index from the top bits of `sig`, and the output fraction for entry `t`.
    fn out_sig(&self, t: u8) -> u64 {
        u64::from(t).wrapping_shl(self.s.wrapping_sub(7))
    }
}

/// `vfrec7.v` on the raw bits of a float with `e` exponent and `s` fraction bits.
pub(super) fn rec7(bits: u64, e: u32, s: u32) -> u64 {
    let mut p = Parts::of(bits, e, s);
    let max = p.exp_max();
    if p.exp == max {
        // Infinity gives a signed zero, a NaN the canonical NaN.
        return if p.sig == 0 { p.signed(0) } else { p.canonical_nan() };
    }
    if p.exp == 0 {
        if p.sig == 0 {
            return p.signed(p.inf());
        }
        p.normalize();
        if p.exp != 0 && p.exp != -1 {
            // Too small: the reciprocal overflows, to infinity when rounding to nearest.
            return p.signed(p.inf());
        }
    }
    let index = p.sig.wrapping_shr(s.wrapping_sub(7)) as usize;
    let mut out_sig = p.out_sig(REC.get(index).copied().unwrap_or(0));
    let mut out_exp = max.wrapping_sub(1).wrapping_sub(1).wrapping_sub(p.exp); // 2 * bias - 1 - exp
    if out_exp == 0 || out_exp == -1 {
        out_sig = out_sig.wrapping_shr(1) | 1_u64.wrapping_shl(s.wrapping_sub(1));
        if out_exp == -1 {
            out_sig = out_sig.wrapping_shr(1);
            out_exp = 0;
        }
    }
    p.signed((out_exp as u64).wrapping_shl(s) | out_sig)
}

/// `vfrsqrt7.v` on the raw bits of a float with `e` exponent and `s` fraction bits.
pub(super) fn rsqrt7(bits: u64, e: u32, s: u32) -> u64 {
    let mut p = Parts::of(bits, e, s);
    let max = p.exp_max();
    let nan = p.exp == max && p.sig != 0;
    if p.exp == 0 && p.sig == 0 {
        return p.signed(p.inf());
    }
    if nan || p.sign == 1 {
        return p.canonical_nan();
    }
    if p.exp == max {
        return 0; // +infinity
    }
    if p.exp == 0 {
        p.normalize();
    }
    let index = (((p.exp & 1) as u64).wrapping_shl(6) | p.sig.wrapping_shr(s.wrapping_sub(6))) as usize;
    let out_sig = p.out_sig(RSQRT.get(index).copied().unwrap_or(0));
    // (3 * bias - 1 - exp) / 2, with bias = 2^(e-1) - 1; `exp` may be below zero.
    let bias = max.wrapping_shr(1);
    let out_exp = bias.wrapping_mul(3).wrapping_sub(1).wrapping_sub(p.exp).wrapping_div(2);
    p.signed((out_exp as u64).wrapping_shl(s) | out_sig)
}
