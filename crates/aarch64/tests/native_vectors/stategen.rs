//! The machine state a test starts from, derived from its 64-bit seed.
//!
//! `tests/native/stategen.h` is the same generator in C, line for line: a vector stores only
//! a seed, so the two must agree on every bit. Change both together, regenerate every vector
//! file, and let `gen.py` record the new checksum.

pub const WINDOW: usize = 256;

/// What the trampoline loads into the processor, and the test memory.
#[derive(Clone, PartialEq, Eq)]
pub struct State {
    pub x: [u64; 31],
    /// N, Z, C, V in bits 3..0.
    pub nzcv: u8,
    pub v: [u128; 32],
    pub memory: [u8; WINDOW],
}

const MANT64: u64 = 0x000f_ffff_ffff_ffff;
const MANT32: u32 = 0x007f_ffff;

const INTS: [u64; 24] = [
    0, 1, 2, 0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_fffe, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
    0x10000, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1_0000_0000, 0x7fff_ffff_ffff_ffff,
    0x8000_0000_0000_0000, 0xffff_ffff_8000_0000, 0xffff_ffff_7fff_ffff, 0x5555_5555_5555_5555,
    0xaaaa_aaaa_aaaa_aaaa, 0x0123_4567_89ab_cdef,
];

const INTS32: [u32; 14] = [
    0, 1, 2, 0xffff_ffff, 0xffff_fffe, 0x7fff_ffff, 0x8000_0000, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x5555_5555,
];

/// Doubles as bits; `stategen.h` says what each is.
const F64S: [u64; 40] = [
    0x0000_0000_0000_0000, 0x3ff0_0000_0000_0000, 0x3fe0_0000_0000_0000, 0x3ff8_0000_0000_0000,
    0x4004_0000_0000_0000, 0x7ff0_0000_0000_0000, 0x7ff8_0000_0000_0000, 0x7ff0_0000_0000_0001,
    0x7ff4_0000_0000_0000, 0x0000_0000_0000_0001, 0x000f_ffff_ffff_ffff, 0x0010_0000_0000_0000,
    0x7fef_ffff_ffff_ffff, 0x41e0_0000_0000_0000, 0x41df_ffff_ffc0_0000, 0x41df_ffff_ffe0_0000,
    0x41e0_0000_0010_0000, 0x41f0_0000_0000_0000, 0x41ef_ffff_ffe0_0000, 0x41ef_ffff_fff0_0000,
    0x43e0_0000_0000_0000, 0x43df_ffff_ffff_ffff, 0x43f0_0000_0000_0000, 0x43ef_ffff_ffff_ffff,
    0x40ef_fc00_0000_0000, 0x40ef_fe00_0000_0000, 0x3f10_0000_0000_0000, 0x3e70_0000_0000_0000,
    0x3e60_0000_0000_0000, 0x47ef_ffff_e000_0000, 0x47ef_ffff_f000_0000, 0x3810_0000_0000_0000,
    0x36a0_0000_0000_0000, 0x3690_0000_0000_0000, 0x3fb9_9999_9999_999a, 0x3fd5_5555_5555_5555,
    0x4009_21fb_5444_2d18, 0x4340_0000_0000_0000, 0x433f_ffff_ffff_ffff, 0x4330_0000_0000_0001,
];

const LIMITS64: [u64; 8] = [
    0x41e0_0000_0000_0000, 0x41f0_0000_0000_0000, 0x43e0_0000_0000_0000, 0x43f0_0000_0000_0000,
    0x40ef_fe00_0000_0000, 0x47ef_ffff_f000_0000, 0x4330_0000_0000_0000, 0x3ff0_0000_0000_0000,
];

const F32S: [u32; 32] = [
    0x0000_0000, 0x3f80_0000, 0x3f00_0000, 0x3fc0_0000, 0x4020_0000, 0x7f80_0000, 0x7fc0_0000, 0x7f80_0001,
    0x7fa0_0000, 0x0000_0001, 0x007f_ffff, 0x0080_0000, 0x7f7f_ffff, 0x4f00_0000, 0x4eff_ffff, 0x4f80_0000,
    0x4f7f_ffff, 0x5f00_0000, 0x5eff_ffff, 0x5f80_0000, 0x5f7f_ffff, 0x477f_e000, 0x477f_f000, 0x3880_0000,
    0x3380_0000, 0x3300_0000, 0x3dcc_cccd, 0x3eaa_aaab, 0x4049_0fdb, 0x4b80_0000, 0x4b7f_ffff, 0x4b00_0001,
];

const LIMITS32: [u32; 8] = [
    0x4f00_0000, 0x4f80_0000, 0x5f00_0000, 0x5f80_0000, 0x477f_f000, 0x4b00_0000, 0x4b80_0000, 0x3f80_0000,
];

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick_f64(&mut self) -> u64 {
        let a = self.next();
        let b = self.next();
        let sign = ((a >> 8) & 1) << 63;
        match a & 15 {
            0..=2 => b,
            3 => F64S[(b % 40) as usize] ^ sign,
            4 => (((b % 2049) as i64 - 1024) as f64).to_bits(),
            5 => (((b % 2049) as i64 - 1024) as f64 + 0.5).to_bits(),
            6 => (((b % 8193) as i64 - 4096) as f64 * 0.25).to_bits(),
            7 => sign | ((1019 + ((b >> 52) % 72)) << 52) | (b & MANT64),
            8 => {
                let payload = b & MANT64;
                sign | 0x7ff0_0000_0000_0000 | if payload == 0 { 1 } else { payload }
            }
            9 => sign | (b & MANT64),
            10 => LIMITS64[((b >> 8) & 7) as usize].wrapping_add(b & 7).wrapping_sub(3) ^ sign,
            11 => sign | ((1015 + ((b >> 60) & 15)) << 52) | (b & MANT64),
            12 => sign | ((897 + ((b >> 23) % 254)) << 52) | ((b & u64::from(MANT32)) << 29),
            13 => sign | ((897 + ((b >> 23) % 254)) << 52) | ((b & u64::from(MANT32)) << 29) | (1 << 28),
            14 => (b as i64 as f64).to_bits(),
            _ => (f64::from(b as u32) + 0.5).to_bits() ^ sign,
        }
    }

    fn pick_f32(&mut self) -> u32 {
        let a = self.next();
        let b = self.next();
        let sign = (((a >> 8) & 1) as u32) << 31;
        let low = b as u32;
        match a & 15 {
            0..=2 => low,
            3 => F32S[(b % 32) as usize] ^ sign,
            4 => (((b % 2049) as i32 - 1024) as f32).to_bits(),
            5 => (((b % 2049) as i32 - 1024) as f32 + 0.5).to_bits(),
            6 => (((b % 8193) as i32 - 4096) as f32 * 0.25).to_bits(),
            7 => sign | ((123 + ((low >> 23) % 72)) << 23) | (low & MANT32),
            8 => {
                let payload = low & MANT32;
                sign | 0x7f80_0000 | if payload == 0 { 1 } else { payload }
            }
            9 => sign | (low & MANT32),
            10 => LIMITS32[((low >> 8) & 7) as usize].wrapping_add(low & 7).wrapping_sub(3) ^ sign,
            11 => sign | ((119 + ((low >> 28) & 15)) << 23) | (low & MANT32),
            12 => sign | ((113 + ((low >> 10) % 30)) << 23) | ((low & 0x3ff) << 13),
            13 => sign | ((113 + ((low >> 10) % 30)) << 23) | ((low & 0x3ff) << 13) | (1 << 12),
            14 => (b as i64 as f32).to_bits(),
            _ => ((low >> 9) as f32 + 0.5).to_bits() ^ sign,
        }
    }

    fn pick_int(&mut self) -> u64 {
        let a = self.next();
        let b = self.next();
        match a & 15 {
            0..=4 => b,
            5 => INTS[(b % 24) as usize],
            6 => 1 << (b & 63),
            7 => (1_u64 << (b & 63)).wrapping_sub(1),
            8 => !(1_u64 << (b & 63)),
            9 => b & 0xff,
            10 => 0_u64.wrapping_sub(b & 0xff),
            11 => b & 0xffff_ffff,
            12 => b as u32 as i32 as i64 as u64,
            13 => (b & 0xffff_ffff_0000_0000) | u64::from(INTS32[((b & 0xffff) % 14) as usize]),
            14 => self.pick_f64(),
            _ => (b << 32) | u64::from(self.pick_f32()),
        }
    }

    fn pick_v(&mut self) -> u128 {
        let a = self.next();
        let (low, high) = match a & 7 {
            0 | 1 => {
                let low = self.pick_f64();
                (low, self.pick_f64())
            }
            2 | 3 => {
                let f0 = u64::from(self.pick_f32());
                let f1 = u64::from(self.pick_f32());
                let f2 = u64::from(self.pick_f32());
                let f3 = u64::from(self.pick_f32());
                (f0 | (f1 << 32), f2 | (f3 << 32))
            }
            4 => {
                let low = self.next();
                (low, self.next())
            }
            5 => {
                let f0 = u64::from(self.pick_f32());
                let low = f0 | (self.next() << 32);
                (low, self.next())
            }
            6 => {
                let low = self.pick_int();
                (low, self.pick_int())
            }
            _ => {
                let low = self.pick_f64();
                (low, self.next())
            }
        };
        u128::from(low) | (u128::from(high) << 64)
    }
}

/// The state and test memory of `seed`.
pub fn generate(seed: u64) -> State {
    let mut rng = Rng(seed);
    let mode = rng.next();
    let pool = [rng.pick_int(), rng.pick_int(), rng.pick_int()];
    let mut x = [0_u64; 31];
    for slot in &mut x {
        let value = rng.pick_int();
        let choice = rng.next();
        *slot = if mode & 7 == 0 { pool[(choice % 3) as usize] } else { value };
    }
    let nzcv = (rng.next() & 15) as u8;

    let vpool = [rng.pick_v(), rng.pick_v(), rng.pick_v()];
    let mut v = [0_u128; 32];
    for slot in &mut v {
        let value = rng.pick_v();
        let choice = rng.next();
        *slot = if (mode >> 3) & 7 == 0 { vpool[(choice % 3) as usize] } else { value };
    }

    let mut memory = [0_u8; WINDOW];
    for (i, chunk) in memory.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let value = match i & 3 {
            0 => rng.pick_int(),
            1 => rng.pick_f64(),
            2 => rng.next(),
            _ => {
                let f0 = u64::from(rng.pick_f32());
                f0 | (u64::from(rng.pick_f32()) << 32)
            }
        };
        *chunk = value.to_le_bytes();
    }
    State { x, nzcv, v, memory }
}

/// The checksum `runner --selfcheck` prints: FNV-1a over the states of 4096 seeds, each as
/// the runner's `struct state` followed by the test memory.
pub fn selfcheck() -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for seed in 0..4096_u64 {
        let state = generate(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for value in state.x {
            feed(&value.to_le_bytes());
        }
        feed(&(u64::from(state.nzcv) << 28).to_le_bytes());
        for value in state.v {
            feed(&value.to_le_bytes());
        }
        feed(&state.memory);
    }
    hash
}
