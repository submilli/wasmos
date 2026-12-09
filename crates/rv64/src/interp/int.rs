//! Integer arithmetic that needs more than one operator: the M extension and the 32-bit forms.
//!
//! RISC-V division never traps. Dividing by zero gives all ones, and the dividend as the
//! remainder; the one signed overflow (the most negative value by -1) gives the dividend, and
//! zero as the remainder. Those are the two cases the `checked_*` operations refuse.

/// A 32-bit result as it is written to a register: sign-extended.
pub(super) const fn sext32(value: u32) -> u64 {
    value as i32 as i64 as u64
}

pub(super) const fn mulh(a: u64, b: u64) -> u64 {
    ((a as i64 as i128).wrapping_mul(b as i64 as i128) >> 64) as u64
}

/// Signed `a` by unsigned `b`.
pub(super) const fn mulhsu(a: u64, b: u64) -> u64 {
    ((a as i64 as i128).wrapping_mul(b as i128) >> 64) as u64
}

pub(super) const fn mulhu(a: u64, b: u64) -> u64 {
    ((a as u128).wrapping_mul(b as u128) >> 64) as u64
}

pub(super) const fn div(a: u64, b: u64) -> u64 {
    match (a as i64).checked_div(b as i64) {
        Some(quotient) => quotient as u64,
        None if b == 0 => u64::MAX,
        None => a,
    }
}

pub(super) const fn divu(a: u64, b: u64) -> u64 {
    match a.checked_div(b) {
        Some(quotient) => quotient,
        None => u64::MAX,
    }
}

pub(super) const fn rem(a: u64, b: u64) -> u64 {
    match (a as i64).checked_rem(b as i64) {
        Some(remainder) => remainder as u64,
        None if b == 0 => a,
        None => 0,
    }
}

pub(super) const fn remu(a: u64, b: u64) -> u64 {
    match a.checked_rem(b) {
        Some(remainder) => remainder,
        None => a,
    }
}

pub(super) const fn divw(a: u32, b: u32) -> u32 {
    match (a as i32).checked_div(b as i32) {
        Some(quotient) => quotient as u32,
        None if b == 0 => u32::MAX,
        None => a,
    }
}

pub(super) const fn divuw(a: u32, b: u32) -> u32 {
    match a.checked_div(b) {
        Some(quotient) => quotient,
        None => u32::MAX,
    }
}

pub(super) const fn remw(a: u32, b: u32) -> u32 {
    match (a as i32).checked_rem(b as i32) {
        Some(remainder) => remainder as u32,
        None if b == 0 => a,
        None => 0,
    }
}

pub(super) const fn remuw(a: u32, b: u32) -> u32 {
    match a.checked_rem(b) {
        Some(remainder) => remainder,
        None => a,
    }
}

/// `orc.b`: sets every bit of each non-zero byte to 1 and leaves zero bytes 0.
pub(super) const fn orc_b(x: u64) -> u64 {
    let m7f = 0x7f7f_7f7f_7f7f_7f7f_u64;
    let m80 = 0x8080_8080_8080_8080_u64;
    let hi = (((x & m7f).wrapping_add(m7f)) | x) & m80;
    let lo = hi >> 7;
    hi.wrapping_sub(lo) | hi
}
