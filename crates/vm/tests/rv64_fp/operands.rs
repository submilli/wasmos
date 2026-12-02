//! The operands: the values where floating point has its edges (zeros, subnormals, the
//! largest values, infinities, NaNs of each kind and sign, halves that round either way, the
//! limits of each integer type), and a few patterns from a fixed pseudo-random sequence.

const BOX: u64 = 0xffff_ffff_0000_0000;

pub fn doubles() -> Vec<u64> {
    let values = [
        0.0, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 0.1, 3.0, 1e300, -1e300,
        f64::MAX, f64::MIN, f64::MIN_POSITIVE, f64::INFINITY, f64::NEG_INFINITY, 1e-310,
        2147483647.5, 2147483648.0, -2147483648.5, -2147483649.0, 4294967295.5, 4294967296.0,
        9223372036854775807.0, -9223372036854775808.0, 18446744073709551616.0, -1e19,
        123456789.75, std::f64::consts::PI, 1.0 + f64::EPSILON, 3.4028235677973366e38,
    ];
    let mut bits: Vec<u64> = values.iter().map(|v| v.to_bits()).collect();
    bits.extend([
        0x7ff8_0000_0000_0000, // canonical NaN
        0xfff8_0000_0000_0000, // negative quiet NaN
        0x7ff8_0000_0000_1234, // quiet NaN with a payload
        0x7ff0_0000_0000_0001, // signaling NaN
        0xfff4_0000_0000_0000, // negative signaling NaN
        0x0000_0000_0000_0001, // smallest subnormal
        0x800f_ffff_ffff_ffff, // largest negative subnormal
    ]);
    bits.extend(random(0x2545_f491_4f6c_dd1d, 7));
    bits
}

pub fn singles() -> Vec<u64> {
    let values = [
        0.0_f32, -0.0, 1.0, -1.0, 0.5, -0.5, 1.5, -1.5, 2.5, -2.5, 0.1, 3.0, 1e30, -1e30,
        f32::MAX, f32::MIN, f32::MIN_POSITIVE, f32::INFINITY, f32::NEG_INFINITY, 1e-40,
        2147483648.0, -2147483648.0, 4294967296.0, 16777217.0, 9223372036854775808.0,
        -9223372036854775808.0, 18446744073709551616.0, 1e20, 8388608.5, std::f32::consts::PI,
        1.0 + f32::EPSILON,
    ];
    let mut bits: Vec<u64> = values.iter().map(|v| BOX | u64::from(v.to_bits())).collect();
    bits.extend([
        BOX | 0x7fc0_0000, // canonical NaN
        BOX | 0xffc0_0000, // negative quiet NaN
        BOX | 0x7fc0_1234, // quiet NaN with a payload
        BOX | 0x7f80_0001, // signaling NaN
        BOX | 0xffa0_0000, // negative signaling NaN
        BOX | 0x0000_0001, // smallest subnormal
        // Not NaN-boxed: each reads as the canonical NaN.
        0x0000_0000_3f80_0000,
        0x7fff_ffff_3f80_0000,
        0xffff_fffe_4000_0000,
    ]);
    bits.extend(random(0x9e37_79b9_7f4a_7c15, 5).map(|r| BOX | (r & 0xffff_ffff)));
    bits
}

pub fn integers() -> Vec<u64> {
    let mut values = vec![
        0, 1, u64::MAX, 2, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff_ffff_8000_0000,
        0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, (1 << 53) + 1, (1 << 24) + 1,
        (1 << 63) + (1 << 11) - 1, 0x00e0, 0x00ff, 0x0105,
    ];
    values.extend(random(0x0123_4567_89ab_cdef, 9));
    values
}

/// `count` values of a xorshift sequence from `seed`.
fn random(seed: u64, count: usize) -> impl Iterator<Item = u64> {
    let mut state = seed;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    })
    .take(count)
}

/// The records: every pair of doubles, each with a third from a rotation, and singles and an
/// integer indexed the same way modulo their own lists, as little-endian bytes.
pub fn table() -> (Vec<u8>, usize) {
    let (d, s, x) = (doubles(), singles(), integers());
    let n = d.len().max(s.len());
    let mut bytes = Vec::new();
    for i in 0..n {
        for j in 0..n {
            let k = (i + 7 * j + 3) % n;
            let at = |list: &[u64], index: usize| list[index % list.len()];
            let record = [
                at(&d, i), at(&d, j), at(&d, k),
                at(&s, i), at(&s, j), at(&s, k),
                at(&x, i * n + j),
            ];
            bytes.extend(record.iter().flat_map(|v| v.to_le_bytes()));
        }
    }
    (bytes, n * n)
}
