//! Fixed-point arithmetic: rounding by `vxrm` and saturation, which sets `vxsat`.

/// The increment that rounds `v` shifted right by `d` bits, by the rounding mode `rm`
/// (`vxrm`: 0 round-to-nearest-up, 1 round-to-nearest-even, 2 round-down, 3 round-to-odd).
fn increment(v: u128, d: u32, rm: u64) -> u128 {
    if d == 0 {
        return 0;
    }
    let bit = |n: u32| v.wrapping_shr(n) & 1;
    let below = |n: u32| v & 1_u128.wrapping_shl(n).wrapping_sub(1);
    let half = bit(d.saturating_sub(1));
    match rm {
        0 => half,
        1 => half & u128::from(below(d.saturating_sub(1)) != 0 || bit(d) == 1),
        2 => 0,
        _ => u128::from(bit(d) == 0 && below(d) != 0),
    }
}

/// `v >> d`, rounded; `v` is unsigned.
pub(super) fn round_u(v: u128, d: u32, rm: u64) -> u128 {
    v.wrapping_shr(d).wrapping_add(increment(v, d, rm))
}

/// `v >> d`, rounded; `v` is signed.
pub(super) fn round_s(v: i128, d: u32, rm: u64) -> i128 {
    v.wrapping_shr(d).wrapping_add(increment(v as u128, d, rm) as i128)
}

/// The largest unsigned value of `bits` bits.
pub(super) fn umax(bits: u32) -> u128 {
    1_u128.wrapping_shl(bits).wrapping_sub(1)
}

/// The signed range of `bits` bits.
pub(super) fn srange(bits: u32) -> (i128, i128) {
    let max = 1_i128.wrapping_shl(bits.saturating_sub(1)).wrapping_sub(1);
    (max.wrapping_neg().wrapping_sub(1), max)
}

/// `v` clamped to `bits` bits unsigned; `sat` is set if it had to be.
pub(super) fn clamp_u(v: u128, bits: u32, sat: &mut bool) -> u64 {
    let max = umax(bits);
    if v > max {
        *sat = true;
        max as u64
    } else {
        v as u64
    }
}

/// `v` clamped to `bits` bits signed; `sat` is set if it had to be.
pub(super) fn clamp_s(v: i128, bits: u32, sat: &mut bool) -> u64 {
    let (min, max) = srange(bits);
    if v > max {
        *sat = true;
        max as u64
    } else if v < min {
        *sat = true;
        min as u64
    } else {
        v as u64
    }
}
