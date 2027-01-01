//! The encoder against the decoder and the executor.

use super::asm::{self, Index};
use super::{access, halves, indexed, logical_imm, mov_imm, rewrite, shifted, Field};
use crate::decode::{decode_word, Inst, Mode, Op, Reg, SP, ZR};
use crate::{step, Bus, BusFault, Cpu};

fn dec(word: u32) -> Inst {
    let inst = decode_word(word);
    assert_ne!(inst.op, Op::Illegal, "{word:#010x}");
    inst
}

#[test]
fn templates_decode_as_what_they_are() {
    let i = dec(asm::movz(9, 0x1234, 1));
    assert_eq!((i.op, i.rd, i.imm), (Op::MovImm, 9, 0x1234_0000));
    let i = dec(asm::movn(2, 0, 0));
    assert_eq!((i.op, i.rd, i.imm, i.sf), (Op::MovImm, 2, -1, true));
    let i = dec(asm::movk(9, 0xbeef, 2));
    assert_eq!((i.op, i.rd, i.imm, i.amount), (Op::Movk, 9, 0xbeef, 32));
    let i = dec(asm::add_imm(3, asm::SP, 16, false));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.sf), (Op::Add, 3, SP, 16, true));
    let i = dec(asm::sub_imm(3, 4, 0x10, true));
    assert_eq!((i.op, i.rd, i.rn, i.imm), (Op::Sub, 3, 4, 0x10000));
    let i = dec(asm::add_reg(1, 2, 3));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.amount), (Op::Add, 1, 2, 3, Mode::Shifted, 0));
    let i = dec(asm::sub_reg(1, 2, 3));
    assert_eq!((i.op, i.rd, i.rn, i.rm), (Op::Sub, 1, 2, 3));
    let i = dec(asm::add_ext(1, asm::SP, 3, 6, 2));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.shift, i.amount), (Op::Add, 1, SP, 3, Mode::Extended, 6, 2));
    let i = dec(asm::sub_ext(16, asm::SP, 16, 3, 0));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.shift), (Op::Sub, 16, SP, 16, Mode::Extended, 3));
    let i = dec(asm::sub_shift(16, 16, 17, 1, 16));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.shift, i.amount, i.sf), (Op::Sub, 16, 16, 17, Mode::Shifted, 1, 16, true));
    let i = dec(asm::bic_shift(16, 17, 16, 2, 63));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.shift, i.amount, i.sf), (Op::Bic, 16, 17, 16, Mode::Shifted, 2, 63, true));
    let i = dec(asm::eor_reg(1, 2, 3));
    assert_eq!((i.op, i.rd, i.rn, i.rm), (Op::Eor, 1, 2, 3));
    let i = dec(asm::eor_shift(1, 2, 3, 1, 16));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.shift, i.amount, i.sf), (Op::Eor, 1, 2, 3, Mode::Shifted, 1, 16, true));
    let i = dec(asm::and_reg(1, 2, 3));
    assert_eq!((i.op, i.rd, i.rn, i.rm), (Op::And, 1, 2, 3));
    let i = dec(asm::mov_reg(7, 8));
    assert_eq!((i.op, i.rd, i.rn, i.rm), (Op::Orr, 7, ZR, 8));
    let i = dec(asm::lsr(1, 2, 38));
    assert_eq!((i.op, i.rd, i.rn, i.amount, i.flags), (Op::Ubfm, 1, 2, 38, 63));
    let i = dec(asm::lsr_reg(1, 2, 3));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.sf), (Op::Lsrv, 1, 2, 3, true));
    let i = dec(asm::ror(1, 2, 2));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.amount), (Op::Extr, 1, 2, 2, 2));
    let i = dec(asm::ldr(1, 2, 32752));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size), (Op::Ldr, 1, 2, 32752, 3));
    let i = dec(asm::str(1, asm::SP, 8));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size), (Op::Str, 1, SP, 8, 3));
    let i = dec(asm::ldr_w(4, 5, 264));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size, i.sf), (Op::Ldr, 4, 5, 264, 2, false));
    let i = dec(asm::str_w(4, 5, 268));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size, i.sf), (Op::Str, 4, 5, 268, 2, false));
    let i = dec(asm::stsetb_zero(14));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.size, i.mode), (Op::Ldset, ZR, ZR, 14, 0, Mode::Imm));
    let i = dec(asm::ldur(1, 29, -256));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size), (Op::Ldr, 1, 29, -256, 3));
    let i = dec(asm::stur(1, 29, -8));
    assert_eq!((i.op, i.rd, i.rn, i.imm), (Op::Str, 1, 29, -8));
    let i = dec(asm::ldr_q(31, 2, 4080));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size), (Op::LdrV, 31, 2, 4080, 4));
    let i = dec(asm::str_q(0, 2, 16));
    assert_eq!((i.op, i.rd, i.rn, i.imm, i.size), (Op::StrV, 0, 2, 16, 4));
    let i = dec(asm::ldr_index(16, 17, 16));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.size, i.amount, i.sf), (Op::Ldr, 16, 17, 16, Mode::Extended, 3, 3, true));
    let i = dec(asm::ldrsw_index(1, 2, 3));
    assert_eq!((i.op, i.rd, i.rn, i.rm, i.mode, i.size, i.amount, i.sf), (Op::Ldrs, 1, 2, 3, Mode::Extended, 2, 0, true));
    let i = dec(asm::stp(Index::Pre, 30, 5, asm::SP, -16));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.mode), (Op::Stp, 30, 5, SP, -16, Mode::Pre));
    let i = dec(asm::ldp(Index::Post, 30, 5, asm::SP, 16));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.mode), (Op::Ldp, 30, 5, SP, 16, Mode::Post));
    let i = dec(asm::stp(Index::Offset, 19, 20, 29, -160));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.mode, i.size), (Op::Stp, 19, 20, 29, -160, Mode::Imm, 3));
    let i = dec(asm::stp_d(Index::Offset, 8, 9, 29, -80));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.size), (Op::StpV, 8, 9, 29, -80, 3));
    let i = dec(asm::ldp_d(Index::Offset, 8, 9, 29, -80));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.size), (Op::LdpV, 8, 9, 29, -80, 3));
    let i = dec(asm::stp_q(Index::Offset, 30, 31, asm::SP, 640));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.size, i.mode), (Op::StpV, 30, 31, SP, 640, 4, Mode::Imm));
    let i = dec(asm::ldp_q(Index::Offset, 0, 1, asm::SP, 160));
    assert_eq!((i.op, i.rd, i.ra, i.rn, i.imm, i.size, i.mode), (Op::LdpV, 0, 1, SP, 160, 4, Mode::Imm));
    assert_eq!((dec(asm::b(-3)).op, dec(asm::b(-3)).imm), (Op::B, -12));
    assert_eq!((dec(asm::bl(5)).op, dec(asm::bl(5)).imm), (Op::Bl, 20));
    assert_eq!((dec(asm::br(17)).op, dec(asm::br(17)).rn), (Op::Br, 17));
    assert_eq!((dec(asm::blr(16)).op, dec(asm::blr(16)).rn), (Op::Blr, 16));
    assert_eq!((dec(asm::RET).op, dec(asm::RET).rn), (Op::Ret, 30));
    let i = dec(asm::b_cond(0xb, -2));
    assert_eq!((i.op, i.cond, i.imm), (Op::Bcond, 0xb, -8));
    let i = dec(asm::cbz(true, true, 16, 9));
    assert_eq!((i.op, i.rd, i.imm, i.sf), (Op::Cbnz, 16, 36, true));
    let i = dec(asm::cbz(false, false, 16, -1));
    assert_eq!((i.op, i.rd, i.imm, i.sf), (Op::Cbz, 16, -4, false));
    let i = dec(asm::tbz(false, 16, 63, 7));
    assert_eq!((i.op, i.rd, i.amount, i.imm), (Op::Tbz, 16, 63, 28));
    let i = dec(asm::tbz(true, 16, 0, -7));
    assert_eq!((i.op, i.rd, i.amount, i.imm), (Op::Tbnz, 16, 0, -28));
    let i = dec(asm::adr(16, -13));
    assert_eq!((i.op, i.rd, i.imm), (Op::Adr, 16, -13));
    let i = dec(asm::adr(30, 0xf_ffff));
    assert_eq!((i.op, i.rd, i.imm), (Op::Adr, 30, 0xf_ffff));
    let i = dec(asm::adrp(16, -3));
    assert_eq!((i.op, i.rd, i.imm), (Op::Adrp, 16, -3 * 4096));
    let i = dec(asm::adrp(16, 0x12345));
    assert_eq!((i.op, i.rd, i.imm), (Op::Adrp, 16, 0x12345 * 4096));
    use crate::decode::sysreg::SysReg;
    let i = dec(asm::mrs(16, SysReg::NZCV));
    assert_eq!((i.op, i.rd, i.imm), (Op::Mrs, 16, SysReg::NZCV));
    let i = dec(asm::msr(SysReg::FPCR, 17));
    assert_eq!((i.op, i.rd, i.imm), (Op::Msr, 17, SysReg::FPCR));
    assert_eq!(dec(asm::NOP).op, Op::Nop);
    assert_eq!(decode_word(asm::UDF).op, Op::Illegal);
}

#[test]
fn constants_and_masks() {
    for value in [0, 1, 0xffff, 0x1_0000, 0x1234_5678_9abc_def0, u64::MAX, 0x40_0000, 0xffff_0000_0000_0000] {
        let mut x = 0_u64;
        for &word in mov_imm(3, value).as_slice() {
            let i = dec(word);
            match i.op {
                Op::MovImm => x = i.imm as u64,
                _ => x = (x & !(0xffff << i.amount)) | (i.imm as u64) << i.amount,
            }
            assert_eq!(i.rd, 3);
        }
        assert_eq!(x, value);
    }
    for mask in [(1_u64 << 38) - 1, !3, !63, 0xfffc, 1, 0x5555_5555_5555_5555, 0x0000_ffff_0000_ffff, 0x7fff_ffff_ffff_fffe] {
        let i = dec(asm::and_imm(1, 2, mask).unwrap_or(0));
        assert_eq!((i.op, i.rd, i.rn, i.imm as u64, i.sf), (Op::And, 1, 2, mask, true), "{mask:#x}");
    }
    assert_eq!(logical_imm(0), None);
    assert_eq!(logical_imm(0x1234), None);
}

/// A bus with no memory: an access faults, which changes nothing.
struct Nothing;

impl Bus for Nothing {
    fn fetch(&mut self, addr: u64, _: &mut [u8]) -> Result<(), BusFault> {
        Err(BusFault { addr })
    }
    fn load(&mut self, addr: u64, _: &mut [u8]) -> Result<(), BusFault> {
        Err(BusFault { addr })
    }
    fn store(&mut self, addr: u64, _: &[u8]) -> Result<(), BusFault> {
        Err(BusFault { addr })
    }
    fn compare_exchange(&mut self, addr: u64, _: &mut [u8], _: &[u8]) -> Result<bool, BusFault> {
        Err(BusFault { addr })
    }
    fn time(&mut self) -> u64 {
        0
    }
}

fn next(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// Every general register somewhere else. There is one more of them than there are places,
/// so `x30` and the stack pointer share one, and an instruction with `x30` is left out.
fn moved(reg: Reg) -> u8 {
    if reg >= 30 { 30 } else { reg.wrapping_add(13) % 30 }
}

fn state(seed: &mut u64, renamed: bool) -> Cpu {
    let mut cpu = Cpu::new(0);
    for reg in 0..30_u8 {
        let value = next(seed);
        cpu.set_x(if renamed { moved(reg) } else { reg }, value);
    }
    let sp = next(seed);
    cpu.set_x(if renamed { moved(SP) } else { SP }, sp);
    cpu.set_nzcv(next(seed) & 0xf000_0000);
    for reg in 0..32_u8 {
        cpu.vregs_mut().set(reg, u128::from(next(seed)) << 64 | u128::from(next(seed)));
    }
    cpu.set_pc(0x40_0000);
    cpu
}

/// A renamed instruction does to the renamed registers what the original does to its own.
#[test]
fn a_renamed_instruction_computes_the_same() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let (mut renamed, mut compared) = (0_u32, 0_u32);
    for _ in 0..400_000 {
        let word = next(&mut seed) as u32;
        let inst = decode_word(word);
        // Control flow and system calls are not renamed; they are written anew.
        if matches!(inst.op, Op::Illegal | Op::B | Op::Bl | Op::Br | Op::Blr | Op::Ret | Op::Svc | Op::Brk) {
            continue;
        }
        let (uses, defs) = inst.uses_defs();
        if (uses | defs) & crate::decode::xbit(30) != 0 {
            continue;
        }
        let Some(new) = rewrite(&inst, &|_, reg| moved(reg)) else { continue };
        renamed += 1;
        let mut values = seed;
        let mut plain = state(&mut values, false);
        let mut values = seed;
        let mut other = state(&mut values, true);
        let (a, b) = (step(&mut plain, &mut Nothing, word), step(&mut other, &mut Nothing, new));
        assert_eq!(a.is_ok(), b.is_ok(), "{word:#010x} -> {new:#010x}");
        if a.is_err() {
            continue;
        }
        compared += 1;
        for reg in 0..30_u8 {
            assert_eq!(plain.x(reg), other.x(moved(reg)), "{word:#010x} -> {new:#010x}: x{reg}");
        }
        assert_eq!(plain.x(SP), other.x(moved(SP)), "{word:#010x} -> {new:#010x}: sp");
        assert_eq!(other.x(SP), 0, "{word:#010x} -> {new:#010x} wrote the stack pointer");
        assert_eq!(plain.nzcv(), other.nzcv(), "{word:#010x} -> {new:#010x}: flags");
        for reg in 0..32_u8 {
            assert_eq!(plain.vregs().get(reg), other.vregs().get(reg), "{word:#010x} -> {new:#010x}: v{reg}");
        }
        assert_eq!(plain.pc(), other.pc(), "{word:#010x} -> {new:#010x}: pc");
    }
    assert!(renamed > 20_000 && compared > 10_000, "{renamed} renamed, {compared} compared");
}

/// The plain form of an access reads or writes the same registers at a base and a constant.
#[test]
fn an_access_keeps_what_it_moves() {
    let mut seed = 0x1234_5678_9abc_def1_u64;
    let mut seen = 0_u32;
    for _ in 0..400_000 {
        let word = next(&mut seed) as u32;
        let inst = decode_word(word);
        let Some((plain, _, computed)) = access(&inst) else { continue };
        seen += 1;
        assert_eq!((plain.op, plain.rd, plain.ra, plain.size, plain.sf), (inst.op, inst.rd, inst.ra, inst.size, inst.sf));
        assert_eq!(plain.mode, Mode::Imm);
        if !computed {
            assert_eq!(plain.rn, inst.rn);
        }
        // At another offset it is the same access, or none.
        for by in [-16_i64, 8, 16, 48] {
            if let Some(moved) = shifted(&plain, by) {
                assert_eq!(moved, Inst { imm: plain.imm + by, word: moved.word, ..plain });
                assert_eq!(decode_word(moved.word), moved);
            }
        }
        // And the base can be renamed, which is what the form is for.
        if let Some(new) = rewrite(&plain, &|field, reg| if field == Field::Rn { 16 } else { reg.min(30) }) {
            assert_eq!(decode_word(new).rn, 16);
        }
    }
    assert!(seen > 20_000, "{seen}");
}

/// The halves of a pair are the same registers at the same base, one element apart.
#[test]
fn a_pair_is_two_accesses() {
    // ldp x21, x22, [x3, #40]; ldp w1, w2, [x0, #-8]; ldpsw x4, x5, [sp, #16]; stp x23, x24, [x25]
    let cases = [
        (0xa942_d875_u32, Op::Ldr, 8, true),
        (0x297f_0801, Op::Ldr, 4, false),
        (0x6942_17e4, Op::Ldrs, 4, true),
        (0xa900_6337, Op::Str, 8, true),
    ];
    for (word, op, bytes, sf) in cases {
        let split = access(&decode_word(word)).and_then(|(plain, ..)| halves(&plain).map(|halves| (plain, halves)));
        assert!(split.is_some(), "{word:#x}");
        let Some((plain, [low, high])) = split else { continue };
        for (half, reg, offset) in [(low, plain.rd, plain.imm), (high, plain.ra, plain.imm + bytes)] {
            assert_eq!((half.op, half.rd, half.rn, half.imm, half.mode), (op, reg, plain.rn, offset, Mode::Imm), "{word:#x}");
            assert_eq!((half.sf, 1 << half.size), (sf, bytes), "{word:#x}");
        }
    }
    // Nothing else is a pair of general registers, and an offset may be out of a single one's reach.
    assert!(halves(&decode_word(0xf940_0020)).is_none());
    // ldp x1, x1, [x1, #-512]
    assert_eq!(access(&decode_word(0xa960_0421)).map(|(far, ..)| halves(&far)), Some(None));
}

#[test]
fn indexed_single_accesses_round_trip() {
    let cases = [
        (Op::Str, 0, false),
        (Op::Str, 1, false),
        (Op::Str, 2, false),
        (Op::Str, 3, true),
        (Op::Ldr, 0, false),
        (Op::Ldr, 1, false),
        (Op::Ldr, 2, false),
        (Op::Ldr, 3, true),
        (Op::Ldrs, 0, true),
        (Op::Ldrs, 1, true),
        (Op::Ldrs, 2, true),
        (Op::Ldrs, 0, false),
        (Op::Ldrs, 1, false),
        (Op::StrV, 0, false),
        (Op::StrV, 1, false),
        (Op::StrV, 2, false),
        (Op::StrV, 3, false),
        (Op::StrV, 4, false),
        (Op::LdrV, 0, false),
        (Op::LdrV, 1, false),
        (Op::LdrV, 2, false),
        (Op::LdrV, 3, false),
        (Op::LdrV, 4, false),
    ];
    for (op, size, sf) in cases {
        let word = indexed(op, size, sf, 7, 23, 26);
        assert!(word.is_some(), "indexed must encode {op:?} size={size} sf={sf}");
        if let Some(word) = word {
            let inst = dec(word);
            assert_eq!(
                (inst.op, inst.size, inst.sf, inst.rd, inst.rn, inst.rm, inst.mode, inst.shift, inst.amount),
                (op, size, sf, 7, 23, 26, Mode::Extended, 3, 0),
                "{op:?} size={size} sf={sf}"
            );
        }
    }
    assert_eq!(indexed(Op::Ldp, 3, true, 1, 23, 26), None);
    assert_eq!(indexed(Op::Ldrs, 2, false, 1, 23, 26), None);
    assert_eq!(indexed(Op::Ldar, 3, true, 1, 23, 26), None);
    assert_eq!(indexed(Op::Stlr, 3, true, 1, 23, 26), None);
}

#[test]
fn ordered_loads_and_stores_normalize_to_base_armv8_and_rename() {
    // ldar x2, [x3]; ldlar w4, [sp]; ldapr x5, [x6]; ldaprb w7, [x8]; stlr x9, [x10]; stllrh w11, [sp]
    let cases = [
        (0xc8df_fc62_u32, Op::Ldar, 2, 3, 3, true),
        (0x88df_7fe4, Op::Ldar, 4, SP, 2, false),
        (0xf8bf_c0c5, Op::Ldar, 5, 6, 3, true),
        (0x38bf_c107, Op::Ldar, 7, 8, 0, false),
        (0xc89f_fd49, Op::Stlr, 9, 10, 3, true),
        (0x489f_7feb, Op::Stlr, 11, SP, 1, false),
    ];
    for (word, op, rd, rn, size, sf) in cases {
        let inst = dec(word);
        assert_eq!((inst.op, inst.rd, inst.rn, inst.size, inst.sf), (op, rd, rn, size, sf), "{word:#010x}");
        let got = access(&inst);
        assert!(got.is_some(), "access({word:#010x})");
        let Some((plain, after, computed)) = got else { continue };
        assert_eq!((after, computed), (super::After::Nothing, false));
        // `access` always produces the base ARMv8.0 `0x08..` encoding so `ldapr`/`ldlar`/`stllr`
        // run as own code even on ARMv8.0 hosts without `FEAT_LRCPC` or `FEAT_LOR`.
        assert_eq!(plain.word >> 24 & 0x3f, 0b00_1000, "{word:#010x} -> {:#010x}", plain.word);
        assert_eq!(shifted(&plain, 8), None);
        let renamed = rewrite(&plain, &|field, reg| if field == Field::Rn { 26 } else { reg });
        assert!(renamed.is_some(), "rewrite({word:#010x})");
        let Some(renamed) = renamed else { continue };
        let r = dec(renamed);
        assert_eq!((r.op, r.rd, r.rn, r.size, r.sf), (op, rd, 26, size, sf));
    }
}


