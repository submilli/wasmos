//! Initial `WorkArea` state and architectural `Signature` layout per generated program.

/// Deterministic xorshift64* PRNG with zero external dependencies.
#[derive(Clone, Copy)]
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }

    pub fn range_i32(&mut self, lo: i32, hi_incl: i32) -> i32 {
        let span = (hi_incl as i64 - lo as i64 + 1) as usize;
        lo + self.below(span) as i32
    }

    pub fn coin(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
}

/// Working integer registers computed and recorded by each generated program.
/// Includes all eight 3-bit compressed registers `x8..x15`.
pub const WORK_GPRS: [u8; 16] = [5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30];

/// Dedicated structural registers inside a generated program:
/// - `S_SCRATCH` (`x18`): `&work_area + SCRATCH_OFF` (256-byte scalar/vector scratch)
/// - `S_ATOMIC`  (`x19`): `&work_area + ATOMIC_OFF`  (128-byte aligned atomic words)
/// - `S_LOOP`    (`x20`): bounded loop trip counter
/// - `S_ADDR`    (`x22`): address / stride / index scratch
/// - `S_PCBASE`  (`x23`): function `auipc` reference so PC deltas stay position-independent
/// - `T_TMP`     (`x31`): temporary scratch register
pub const S_SCRATCH: u8 = 18;
pub const S_ATOMIC: u8 = 19;
pub const S_LOOP: u8 = 20;
pub const S_ADDR: u8 = 22;
pub const S_PCBASE: u8 = 23;
pub const T_TMP: u8 = 31;

/// Offsets inside one 4 KiB-aligned `WorkArea`.
pub const GPR_INIT_OFF: usize = 0x000; // 16 * 8 = 128 B
pub const FPR_INIT_OFF: usize = 0x080; // 32 * 8 = 256 B
pub const VPR_INIT_OFF: usize = 0x180; // 32 * 16 = 512 B
pub const SCRATCH_OFF: usize = 0x380; // 256 B mutable scalar & vector memory
pub const ATOMIC_OFF: usize = 0x480; // 128 B 8-byte-aligned atomic memory
pub const WORK_AREA_BYTES: usize = 0x1000; // 4 KiB per program (intrapage for misaligned accesses)

/// Signature layout (in 64-bit words) written by each program's epilogue:
/// - `0..16`:    16 working GPRs (`WORK_GPRS`)
/// - `16..48`:   32 FPRs (`f0..f31`, raw 64-bit `fsd`)
/// - `48..112`:  32 VPRs (`v0..v31`, 512 bytes = 64 `u64` words)
/// - `112..116`: `vl`, `vtype`, `vxsat`, `vxrm` (plus `fcsr` in `WasmOsOnly` mode, 0 otherwise)
/// - `116..148`: 32 `u64` words of `SCRATCH_OFF` (256 B)
/// - `148..164`: 16 `u64` words of `ATOMIC_OFF` (128 B)
pub const SIG_WORDS: usize = 164;
pub const SIG_BYTES: usize = SIG_WORDS * 8;

pub fn slot_name(slot: usize) -> String {
    match slot {
        0..16 => format!("x{}", WORK_GPRS[slot]),
        16..48 => format!("f{}", slot - 16),
        48..112 => {
            let vreg = (slot - 48) / 2;
            let half = if (slot - 48).is_multiple_of(2) { "lo" } else { "hi" };
            format!("v{vreg}.{half}")
        }
        112 => "vl".into(),
        113 => "vtype".into(),
        114 => "vxsat".into(),
        115 => "vxrm_or_fcsr".into(),
        116..148 => format!("scratch[{}]", (slot - 116) * 8),
        148..164 => format!("atomic[{}]", (slot - 148) * 8),
        _ => format!("slot[{slot}]"),
    }
}

const EDGE_INTS: &[u64] = &[
    0,
    1,
    2,
    u64::MAX,
    u64::MAX - 1,
    0x7fff_ffff,
    0x8000_0000,
    0xffff_ffff,
    0xffff_ffff_8000_0000,
    0xffff_ffff_7fff_ffff,
    0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000,
    (1 << 53) + 1,
    (1 << 24) + 1,
    0x0123_4567_89ab_cdef,
    0xfedc_ba98_7654_3210,
];

const BOX: u64 = 0xffff_ffff_0000_0000;

fn sample_int(rng: &mut Rng) -> u64 {
    if rng.coin(3, 5) {
        rng.pick(EDGE_INTS)
    } else {
        rng.next_u64()
    }
}

fn sample_fp(rng: &mut Rng, reg: usize) -> u64 {
    let f64_edges: [u64; 18] = [
        0.0_f64.to_bits(),
        (-0.0_f64).to_bits(),
        1.0_f64.to_bits(),
        (-1.0_f64).to_bits(),
        0.5_f64.to_bits(),
        (-0.5_f64).to_bits(),
        2.5_f64.to_bits(),
        (-2.5_f64).to_bits(),
        2147483647.5_f64.to_bits(),
        (-2147483648.5_f64).to_bits(),
        f64::MIN_POSITIVE.to_bits(),
        f64::MAX.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7ff8_0000_0000_0000, // canonical qNaN
        0x7ff8_0000_0000_1234, // qNaN with payload
        0x7ff0_0000_0000_0001, // sNaN
        0x0000_0000_0000_0001, // min subnormal
    ];
    let f32_edges: [u64; 16] = [
        BOX | 0.0_f32.to_bits() as u64,
        BOX | (-0.0_f32).to_bits() as u64,
        BOX | 1.5_f32.to_bits() as u64,
        BOX | (-1.5_f32).to_bits() as u64,
        BOX | 0.5_f32.to_bits() as u64,
        BOX | (-0.5_f32).to_bits() as u64,
        BOX | f32::MAX.to_bits() as u64,
        BOX | f32::MIN_POSITIVE.to_bits() as u64,
        BOX | f32::INFINITY.to_bits() as u64,
        BOX | f32::NEG_INFINITY.to_bits() as u64,
        BOX | 0x7fc0_0000, // canonical qNaN
        BOX | 0x7fc0_0abc, // qNaN with payload
        BOX | 0x7f80_0001, // sNaN
        BOX | 0x0000_0001, // min subnormal
        0x0000_0000_3f80_0000, // unboxed f32 -> reads as canonical NaN
        0x7fff_ffff_4000_0000, // unboxed f32 -> reads as canonical NaN
    ];
    if reg.is_multiple_of(2) {
        if rng.coin(3, 4) {
            rng.pick(&f64_edges)
        } else {
            rng.next_u64()
        }
    } else if rng.coin(3, 4) {
        rng.pick(&f32_edges)
    } else {
        BOX | (rng.next_u64() & 0xffff_ffff)
    }
}

/// Builds a deterministic 4 KiB initial `WorkArea` for one generated program.
pub fn build_work_area(rng: &mut Rng) -> Vec<u8> {
    let mut area = vec![0_u8; WORK_AREA_BYTES];
    for i in 0..WORK_GPRS.len() {
        let off = GPR_INIT_OFF + i * 8;
        area[off..off + 8].copy_from_slice(&sample_int(rng).to_le_bytes());
    }
    for f in 0..32 {
        let off = FPR_INIT_OFF + f * 8;
        area[off..off + 8].copy_from_slice(&sample_fp(rng, f).to_le_bytes());
    }
    // Populate initial vector registers with mixed integers, f32s, and f64s.
    for v in 0..32 {
        let base = VPR_INIT_OFF + v * 16;
        if v % 3 == 0 {
            let a = sample_fp(rng, 1) as u32;
            let b = sample_fp(rng, 1) as u32;
            let c = sample_fp(rng, 1) as u32;
            let d = sample_fp(rng, 1) as u32;
            for (k, w) in [a, b, c, d].into_iter().enumerate() {
                area[base + k * 4..base + (k + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
        } else if v % 3 == 1 {
            let a = sample_fp(rng, 0);
            let b = sample_fp(rng, 0);
            area[base..base + 8].copy_from_slice(&a.to_le_bytes());
            area[base + 8..base + 16].copy_from_slice(&b.to_le_bytes());
        } else {
            let a = sample_int(rng);
            let b = sample_int(rng);
            area[base..base + 8].copy_from_slice(&a.to_le_bytes());
            area[base + 8..base + 16].copy_from_slice(&b.to_le_bytes());
        }
    }
    for off in (SCRATCH_OFF..SCRATCH_OFF + 256).step_by(8) {
        area[off..off + 8].copy_from_slice(&sample_int(rng).to_le_bytes());
    }
    for off in (ATOMIC_OFF..ATOMIC_OFF + 128).step_by(8) {
        area[off..off + 8].copy_from_slice(&sample_int(rng).to_le_bytes());
    }
    area
}
