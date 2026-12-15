use super::*;
use crate::bus::BusFault;

/// Memory of 256 bytes at address 0x1000.
pub(super) struct Ram(pub(super) [u8; 256]);

impl Ram {
    fn range(&mut self, addr: u64, len: usize) -> Result<&mut [u8], BusFault> {
        let start = addr.checked_sub(0x1000).and_then(|at| usize::try_from(at).ok()).ok_or(BusFault { addr })?;
        self.0.get_mut(start..start.saturating_add(len)).ok_or(BusFault { addr })
    }
}

impl Bus for Ram {
    fn fetch(&mut self, addr: u64, _: &mut [u8]) -> Result<(), BusFault> {
        Err(BusFault { addr })
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        buf.copy_from_slice(self.range(addr, buf.len())?);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        self.range(addr, bytes.len())?.copy_from_slice(bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, _: &mut [u8], _: &[u8]) -> Result<bool, BusFault> {
        Err(BusFault { addr })
    }

    fn time(&mut self) -> u64 {
        0
    }
}

const A: u128 = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100;
const B: u128 = 0xf0e0_d0c0_b0a0_9080_7060_5040_3020_1000;

/// Runs `word` with `v1 = A`, `v2 = B`, `v0 = d` and returns `v0` and the general result.
fn run(word: u32, d: u128, x: u64) -> Result<(u128, u64), SimdFault> {
    let mut regs = Vregs::new();
    regs.set(0, d);
    regs.set(1, A);
    regs.set(2, B);
    let general = execute(word, &mut regs, x, &mut Ram([0; 256]))?;
    Ok((regs.get(0), general))
}

fn v0(word: u32) -> Result<u128, SimdFault> {
    run(word, 0, 0).map(|(value, _)| value)
}

fn sets(word: u32) -> Option<(u32, u32, General)> {
    operands(word).map(|operands| (operands.reads, operands.writes, operands.general))
}

#[test]
fn integer_arithmetic_is_per_element() {
    // `add v0.16b, v1.16b, v2.16b`: no carry between bytes.
    assert_eq!(v0(0x4e22_8420), Ok(0xffee_ddcc_bbaa_9988_7766_5544_3322_1100));
    // `add v0.2d, v1.2d, v2.2d`: none between doublewords either.
    assert_eq!(v0(0x4ee2_8420), Ok(0xffee_ddcc_bbaa_9988_7766_5544_3322_1100));
    // `add v0.4h, v1.4h, v1.4h` carries within a halfword and clears the upper half.
    assert_eq!(v0(0x0e61_8420), Ok(0x0e0c_0a08_0604_0200));
    // `sub v0.8b, v1.8b, v2.8b`.
    assert_eq!(v0(0x2e22_8420), Ok(0x97a6_b5c4_d3e2_f100));
    // `eor v0.16b, v1.16b, v2.16b`, `and`, `orr`, `bic`.
    assert_eq!(v0(0x6e22_1c20), Ok(A ^ B));
    assert_eq!(v0(0x4e22_1c20), Ok(A & B));
    assert_eq!(v0(0x4ea2_1c20), Ok(A | B));
    assert_eq!(v0(0x4e62_1c20), Ok(A & !B));
    // `cmeq v0.16b, v1.16b, v2.16b`: only byte 0 is equal.
    assert_eq!(v0(0x6e22_8c20), Ok(0xff));
    // `cmhi v0.16b, v2.16b, v1.16b`.
    assert_eq!(v0(0x6e21_3440), Ok(u128::MAX << 8));
}

#[test]
fn operands_name_the_registers_and_no_others() {
    // `add v0.16b, v1.16b, v2.16b`.
    assert_eq!(sets(0x4e22_8420), Some((0b110, 0b001, General::None)));
    // `mla v0.4s, v1.4s, v2.4s` and `bsl v0.16b, v1.16b, v2.16b` read their destination.
    assert_eq!(sets(0x4ea2_9420), Some((0b111, 0b001, General::None)));
    assert_eq!(sets(0x6e62_1c20), Some((0b111, 0b001, General::None)));
    // `movi v3.4s, #0`.
    assert_eq!(sets(0x4f00_0403), Some((0, 0b1000, General::None)));
    // `orr v3.4s, #1`.
    assert_eq!(sets(0x4f00_1423), Some((0b1000, 0b1000, General::None)));
    // `dup v0.4s, w1`, `ins v0.s[1], w1`, `umov w0, v1.s[1]`, `smov x0, v1.b[3]`.
    assert_eq!(sets(0x4e04_0c20), Some((0, 0b01, General::Reads)));
    assert_eq!(sets(0x4e0c_1c20), Some((0b01, 0b01, General::Reads)));
    assert_eq!(sets(0x0e0c_3c20), Some((0b10, 0, General::Writes)));
    assert_eq!(sets(0x4e07_2c20), Some((0b10, 0, General::Writes)));
    // `xtn v0.8b, v1.8h` writes all of v0; `xtn2 v0.16b, v1.8h` keeps its lower half.
    assert_eq!(sets(0x0e21_2820), Some((0b10, 0b01, General::None)));
    assert_eq!(sets(0x4e21_2820), Some((0b11, 0b01, General::None)));
    // `tbx v0.16b, {v30.16b, v31.16b, v0.16b}, v5.16b`.
    assert_eq!(sets(0x4e05_53c0), Some((0xc000_0021, 0b01, General::None)));
    // `ld3 {v30.8b, v31.8b, v0.8b}, [x0]`, `st1 {v1.16b}, [x0]`, `ld1 {v1.s}[1], [x0]`.
    assert_eq!(sets(0x0c40_401e), Some((0, 0xc000_0001, General::None)));
    assert_eq!(sets(0x4c00_7001), Some((0b10, 0, General::None)));
    assert_eq!(sets(0x0d40_9001), Some((0b10, 0b10, General::None)));
}

#[test]
fn copies_move_elements_between_registers() {
    // `dup v0.4s, w1`.
    assert_eq!(run(0x4e04_0c20, 0, 0x1_2345_6789), Ok((0x2345_6789_2345_6789_2345_6789_2345_6789, 0)));
    // `dup v0.8b, v1.b[5]`.
    assert_eq!(v0(0x0e0b_0420), Ok(0x0505_0505_0505_0505));
    // `ins v0.s[1], w1` keeps the rest.
    assert_eq!(run(0x4e0c_1c20, u128::MAX, 0), Ok((!(0xffff_ffff_u128 << 32), 0)));
    // `ins v0.h[1], v1.h[7]`.
    assert_eq!(run(0x6e06_7420, 0, 0), Ok((0x0f0e_0000, 0)));
    // `umov w0, v1.s[1]`, `smov x0, v2.b[15]`, `smov w0, v2.h[7]`.
    assert_eq!(run(0x0e0c_3c20, 7, 0), Ok((7, 0x0706_0504)));
    assert_eq!(run(0x4e1f_2c40, 7, 0), Ok((7, 0xffff_ffff_ffff_fff0)));
    assert_eq!(run(0x0e1e_2c40, 7, 0), Ok((7, 0xffff_f0e0)));
    // `mov d0, v1.d[1]`.
    assert_eq!(v0(0x5e18_0420), Ok(A >> 64));
}

#[test]
fn permutations_pick_elements() {
    // `zip1 v0.16b, v1.16b, v2.16b` and `uzp2 v0.4s, v1.4s, v2.4s`.
    assert_eq!(v0(0x4e02_3820), Ok(0x7007_6006_5005_4004_3003_2002_1001_0000));
    assert_eq!(v0(0x4e82_5820), Ok(0xf0e0_d0c0_7060_5040_0f0e_0d0c_0706_0504));
    // `trn1 v0.2d, v1.2d, v2.2d`.
    assert_eq!(v0(0x4ec2_2820), Ok((B << 64) | (A & u128::from(u64::MAX))));
    // `ext v0.16b, v1.16b, v2.16b, #3` and `ext v0.8b, v1.8b, v2.8b, #3`.
    assert_eq!(v0(0x6e02_1820), Ok((A >> 24) | (B << 104)));
    assert_eq!(v0(0x2e02_1820), Ok(0x2010_0007_0605_0403));
    // `rev64 v0.16b, v1.16b` and `rev32 v0.8h, v1.8h`.
    assert_eq!(v0(0x4e20_0820), Ok(0x0809_0a0b_0c0d_0e0f_0001_0203_0405_0607));
    assert_eq!(v0(0x6e60_0820), Ok(0x0d0c_0f0e_0908_0b0a_0504_0706_0100_0302));
    // `tbl v0.16b, {v1.16b, v2.16b}, v1.16b`: the indices are the first table itself.
    assert_eq!(v0(0x4e01_2020), Ok(A));
    // `tbl v0.8b, {v1.16b}, v2.8b`: only index 0 and 0x10 * i < 16 are in range.
    assert_eq!(v0(0x0e02_0020), Ok(0));
}

#[test]
fn loads_and_stores_move_whole_structures() {
    let mut ram = Ram([0; 256]);
    for (at, byte) in ram.0.iter_mut().enumerate() {
        *byte = at as u8;
    }
    let mut regs = Vregs::new();
    // `ld1 {v0.16b}, [x0]` at 0x1010.
    assert_eq!(execute(0x4c40_7000, &mut regs, 0x1010, &mut ram), Ok(0));
    assert_eq!(regs.get(0), 0x1f1e_1d1c_1b1a_1918_1716_1514_1312_1110);
    // `ld2 {v31.8b, v0.8b}, [x0]`.
    assert_eq!(execute(0x0c40_801f, &mut regs, 0x1000, &mut ram), Ok(0));
    assert_eq!((regs.get(31), regs.get(0)), (0x0e0c_0a08_0604_0200, 0x0f0d_0b09_0705_0301));
    // `ld1r {v3.4h}, [x0]`.
    assert_eq!(execute(0x0d40_c403, &mut regs, 0x1021, &mut ram), Ok(0));
    assert_eq!(regs.get(3), 0x2221_2221_2221_2221);
    // `ld1 {v3.s}[3], [x0]` keeps the other elements.
    assert_eq!(execute(0x4d40_9003, &mut regs, 0x1040, &mut ram), Ok(0));
    assert_eq!(regs.get(3), 0x4342_4140_0000_0000_2221_2221_2221_2221);
    // `st2 {v31.8b, v0.8b}, [x0]` writes them back interleaved, elsewhere.
    assert_eq!(execute(0x0c00_801f, &mut regs, 0x1080, &mut ram), Ok(0));
    assert_eq!(ram.0.get(0x80..0x90), ram.0.get(0..16).map(<[u8]>::to_vec).as_deref());
    // `st1 {v3.d}[1], [x0]`.
    assert_eq!(execute(0x4d00_8403, &mut regs, 0x10f8, &mut ram), Ok(0));
    assert_eq!(ram.0.get(0xf8..), Some(&[0, 0, 0, 0, 0x40, 0x41, 0x42, 0x43][..]));
    assert_eq!(transfer_bytes(0x0c40_801f), 16);
    assert_eq!(transfer_bytes(0x4d40_9003), 4);
    assert_eq!(transfer_bytes(0x4c40_2000), 64);
}

#[test]
fn a_fault_changes_nothing() {
    let mut ram = Ram([0; 256]);
    let mut regs = Vregs::new();
    regs.set(4, A);
    regs.set(5, B);
    let before = regs.clone();
    // `ld1 {v4.16b, v5.16b}, [x0]` across the end of memory.
    assert_eq!(execute(0x4c40_a004, &mut regs, 0x10f0, &mut ram), Err(SimdFault::Load(BusFault { addr: 0x10f0 })));
    // `st1 {v4.16b, v5.16b}, [x0]`.
    assert_eq!(execute(0x4c00_a004, &mut regs, 0x10f0, &mut ram), Err(SimdFault::Store(BusFault { addr: 0x10f0 })));
    assert_eq!(regs, before);
    assert_eq!(ram.0, [0; 256]);
}

#[test]
fn what_is_not_of_the_unit_is_refused() {
    let mut regs = Vregs::new();
    // `aese v0.16b, v1.16b`, `sha1h s0, s1`, `pmull v0.1q, v1.1d, v2.1d`,
    // `sqrdmlah v0.4s, v1.4s, v2.4s`, `sdot v0.4s, v1.16b, v2.16b`, `fadd v0.8h, v1.8h, v2.8h`,
    // `fadd d0, d1, d2` (scalar floating point is decoded elsewhere), `add v0.1d` forms.
    for word in [0x4e28_4820, 0x5e28_0820, 0x0ee2_e020, 0x6e82_8420, 0x4e82_9420, 0x4e42_1420, 0x1e62_2820, 0x0ee2_8420] {
        assert_eq!(operands(word), None, "{word:#x}");
        assert_eq!(execute(word, &mut regs, 0, &mut Ram([0; 256])), Err(SimdFault::Illegal), "{word:#x}");
    }
}

#[test]
fn floating_point_follows_the_model() {
    let mut regs = Vregs::new();
    let singles = |values: [f32; 4]| values.iter().rev().fold(0_u128, |all, value| (all << 32) | u128::from(value.to_bits()));
    regs.set(1, singles([1.5, -0.0, f32::INFINITY, f32::from_bits(0x7f80_0001)]));
    regs.set(2, singles([2.25, 0.0, f32::NEG_INFINITY, 1.0]));
    let mut ram = Ram([0; 256]);
    // `fadd v0.4s, v1.4s, v2.4s`: the NaNs it computes are the default NaN.
    assert_eq!(execute(0x4e22_d420, &mut regs, 0, &mut ram), Ok(0));
    assert_eq!(regs.get(0), singles([3.75, 0.0, f32::from_bits(0x7fc0_0000), f32::from_bits(0x7fc0_0000)]));
    // `fabs v0.4s, v1.4s` keeps a NaN's bits.
    assert_eq!(execute(0x4ea0_f820, &mut regs, 0, &mut ram), Ok(0));
    assert_eq!(regs.get(0), singles([1.5, 0.0, f32::INFINITY, f32::from_bits(0x7f80_0001)]));
    // `fcmgt v0.4s, v2.4s, v1.4s`.
    assert_eq!(execute(0x6ea1_e440, &mut regs, 0, &mut ram), Ok(0));
    assert_eq!(regs.get(0), 0xffff_ffff);
    // `fcvtzs v0.4s, v2.4s`.
    assert_eq!(execute(0x4ea1_b840, &mut regs, 0, &mut ram), Ok(0));
    assert_eq!(regs.get(0), 0x0000_0001_8000_0000_0000_0000_0000_0002);
    // `scvtf d0, d0` of the low doubleword, 2.
    assert_eq!(execute(0x5e61_d800, &mut regs, 0, &mut ram), Ok(0));
    assert_eq!(regs.get(0), u128::from(2.0_f64.to_bits()));
}

/// A generator of words and register contents: splitmix64.
pub(super) struct Random(pub(super) u64);

impl Random {
    pub(super) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }
}

#[test]
fn execution_keeps_to_what_operands_says() {
    let mut random = Random(1);
    let mut executed = 0_u32;
    for round in 0..400_000_u32 {
        // Half the words are of the data-processing group, half loads and stores.
        let bits = random.next() as u32;
        let word = if round & 1 == 0 { (bits & 0x7fff_ffff) | 0x0e00_0000 } else { (bits & 0x41ff_ffff) | 0x0c00_0000 };
        let mut regs = Vregs::new();
        for reg in 0..32 {
            regs.set(reg, u128::from(random.next()) << 64 | u128::from(random.next()));
        }
        let before = regs.clone();
        let mut ram = Ram([0x5a; 256]);
        let x = 0x1000 | (random.next() & 0x3f);
        let result = execute(word, &mut regs, x, &mut ram);
        let Some(operands) = operands(word) else {
            assert_eq!(result, Err(SimdFault::Illegal), "{word:#x}");
            assert_eq!(regs, before, "{word:#x}");
            continue;
        };
        executed = executed.wrapping_add(1);
        assert!(result.is_ok(), "{word:#x}: {result:?}");
        assert!(matches!(operands.general, General::Writes) || result == Ok(0), "{word:#x}");
        for reg in 0..32 {
            let written = operands.writes >> reg & 1 == 1;
            assert!(written || regs.get(reg) == before.get(reg), "{word:#x} changed v{reg}");
        }
        // The same again with other bits in every register it does not read.
        let mut other = before.clone();
        for reg in 0..32 {
            if operands.reads >> reg & 1 == 0 {
                other.set(reg, !before.get(reg));
            }
        }
        let mut other_ram = Ram([0x5a; 256]);
        assert_eq!(execute(word, &mut other, x, &mut other_ram), result, "{word:#x}");
        for reg in 0..32 {
            if operands.writes >> reg & 1 == 1 {
                assert_eq!(other.get(reg), regs.get(reg), "{word:#x} read v{reg}");
            }
        }
        assert_eq!(other_ram.0, ram.0, "{word:#x}");
    }
    // Random words are instructions of the unit often enough for this to mean something.
    assert!(executed > 40_000, "{executed}");
}
