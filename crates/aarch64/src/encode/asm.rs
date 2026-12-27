//! The instructions a sequence around a guest instruction is made of, as words.
//!
//! Register arguments are encodings, 0 to 31. What 31 means is the instruction's: the stack
//! pointer in [`add_imm`], [`add_ext`] and as a base, the zero register elsewhere. Every
//! function is checked against the decoder in this module's tests.

/// Register 31 where it is the zero register.
pub const ZR: u8 = 31;
/// Register 31 where it is the stack pointer.
pub const SP: u8 = 31;

/// The word of `udf #0xc11f`, which is what the engine's own traps are.
pub const UDF: u32 = 0x0000_c11f;
pub const NOP: u32 = 0xd503_201f;

const fn r(reg: u8) -> u32 {
    (reg & 31) as u32
}

const fn field(value: u32, lo: u32, len: u32) -> u32 {
    (value & !u32::MAX.wrapping_shl(len)).wrapping_shl(lo)
}

/// `movz rd, #imm, lsl #(16 * hw)`.
#[must_use]
pub const fn movz(rd: u8, imm: u16, hw: u8) -> u32 {
    0xd280_0000 | field(hw as u32, 21, 2) | field(imm as u32, 5, 16) | r(rd)
}

/// `movn rd, #imm, lsl #(16 * hw)`.
#[must_use]
pub const fn movn(rd: u8, imm: u16, hw: u8) -> u32 {
    0x9280_0000 | field(hw as u32, 21, 2) | field(imm as u32, 5, 16) | r(rd)
}

/// `movk rd, #imm, lsl #(16 * hw)`.
#[must_use]
pub const fn movk(rd: u8, imm: u16, hw: u8) -> u32 {
    0xf280_0000 | field(hw as u32, 21, 2) | field(imm as u32, 5, 16) | r(rd)
}

/// `add rd, rn, #imm`, or `#imm, lsl #12`. Register 31 is the stack pointer.
#[must_use]
pub const fn add_imm(rd: u8, rn: u8, imm: u16, lsl12: bool) -> u32 {
    0x9100_0000 | field(lsl12 as u32, 22, 1) | field(imm as u32, 10, 12) | r(rn) << 5 | r(rd)
}

/// `sub rd, rn, #imm`, or `#imm, lsl #12`. Register 31 is the stack pointer.
#[must_use]
pub const fn sub_imm(rd: u8, rn: u8, imm: u16, lsl12: bool) -> u32 {
    0xd100_0000 | field(lsl12 as u32, 22, 1) | field(imm as u32, 10, 12) | r(rn) << 5 | r(rd)
}

/// `add rd, rn, rm`. Register 31 is the zero register.
#[must_use]
pub const fn add_reg(rd: u8, rn: u8, rm: u8) -> u32 {
    0x8b00_0000 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

/// `sub rd, rn, rm`. Register 31 is the zero register.
#[must_use]
pub const fn sub_reg(rd: u8, rn: u8, rm: u8) -> u32 {
    0xcb00_0000 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

/// `add rd, rn, rm, <extend> #amount`: `option` is the three bits of a
/// [`decode::Extend`](crate::decode::Extend). `rd` and `rn` 31 are the stack pointer.
#[must_use]
pub const fn add_ext(rd: u8, rn: u8, rm: u8, option: u8, amount: u8) -> u32 {
    0x8b20_0000 | r(rm) << 16 | field(option as u32, 13, 3) | field(amount as u32, 10, 3) | r(rn) << 5 | r(rd)
}

/// `sub rd, rn, rm, <extend> #amount`, as [`add_ext`].
#[must_use]
pub const fn sub_ext(rd: u8, rn: u8, rm: u8, option: u8, amount: u8) -> u32 {
    0xcb20_0000 | r(rm) << 16 | field(option as u32, 13, 3) | field(amount as u32, 10, 3) | r(rn) << 5 | r(rd)
}

/// `sub rd, rn, rm, <shift> #amount`: `shift` is 0 for `lsl`, 1 for `lsr`, 2 for `asr`.
/// Register 31 is the zero register.
#[must_use]
pub const fn sub_shift(rd: u8, rn: u8, rm: u8, shift: u8, amount: u8) -> u32 {
    0xcb00_0000 | field(shift as u32, 22, 2) | r(rm) << 16 | field(amount as u32, 10, 6) | r(rn) << 5 | r(rd)
}

/// `bic rd, rn, rm, <shift> #amount`, as [`sub_shift`].
#[must_use]
pub const fn bic_shift(rd: u8, rn: u8, rm: u8, shift: u8, amount: u8) -> u32 {
    0x8a20_0000 | field(shift as u32, 22, 2) | r(rm) << 16 | field(amount as u32, 10, 6) | r(rn) << 5 | r(rd)
}

/// `eor rd, rn, rm`.
#[must_use]
pub const fn eor_reg(rd: u8, rn: u8, rm: u8) -> u32 {
    0xca00_0000 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

/// `eor rd, rn, rm, <shift> #amount`, as [`sub_shift`].
#[must_use]
pub const fn eor_shift(rd: u8, rn: u8, rm: u8, shift: u8, amount: u8) -> u32 {
    0xca00_0000 | field(shift as u32, 22, 2) | r(rm) << 16 | field(amount as u32, 10, 6) | r(rn) << 5 | r(rd)
}

/// `and rd, rn, rm`.
#[must_use]
pub const fn and_reg(rd: u8, rn: u8, rm: u8) -> u32 {
    0x8a00_0000 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

/// `mov rd, rm`, neither the stack pointer.
#[must_use]
pub const fn mov_reg(rd: u8, rm: u8) -> u32 {
    0xaa00_03e0 | r(rm) << 16 | r(rd)
}

/// `lsr rd, rn, #shift`.
#[must_use]
pub const fn lsr(rd: u8, rn: u8, shift: u8) -> u32 {
    0xd340_fc00 | field(shift as u32, 16, 6) | r(rn) << 5 | r(rd)
}

/// `lsr rd, rn, rm` (`lsrv`), 64 bits.
#[must_use]
pub const fn lsr_reg(rd: u8, rn: u8, rm: u8) -> u32 {
    0x9ac0_2400 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

/// `ror rd, rn, #shift`.
#[must_use]
pub const fn ror(rd: u8, rn: u8, shift: u8) -> u32 {
    0x93c0_0000 | r(rn) << 16 | field(shift as u32, 10, 6) | r(rn) << 5 | r(rd)
}

/// `and rd, rn, #mask`, if `mask` is one a logical instruction can hold.
#[must_use]
pub fn and_imm(rd: u8, rn: u8, mask: u64) -> Option<u32> {
    let bits = super::logical_imm(mask)?;
    Some(0x9200_0000 | bits << 10 | r(rn) << 5 | r(rd))
}

/// `ldr rt, [rn, #offset]`, 64 bits; `offset` a multiple of 8 below 32768.
#[must_use]
pub const fn ldr(rt: u8, rn: u8, offset: u16) -> u32 {
    0xf940_0000 | field((offset >> 3) as u32, 10, 12) | r(rn) << 5 | r(rt)
}

/// `str rt, [rn, #offset]`, as [`ldr`].
#[must_use]
pub const fn str(rt: u8, rn: u8, offset: u16) -> u32 {
    0xf900_0000 | field((offset >> 3) as u32, 10, 12) | r(rn) << 5 | r(rt)
}

/// `ldr w<rt>, [rn, #offset]`, 32 bits zero-extended; `offset` a multiple of 4 below 16384.
#[must_use]
pub const fn ldr_w(rt: u8, rn: u8, offset: u16) -> u32 {
    0xb940_0000 | field((offset >> 2) as u32, 10, 12) | r(rn) << 5 | r(rt)
}

/// `str w<rt>, [rn, #offset]`, 32 bits, as [`ldr_w`].
#[must_use]
pub const fn str_w(rt: u8, rn: u8, offset: u16) -> u32 {
    0xb900_0000 | field((offset >> 2) as u32, 10, 12) | r(rn) << 5 | r(rt)
}

/// `stsetb wzr, [rn]` (`ldsetb wzr, wzr, [rn]`): atomic byte OR with zero to probe writeability
/// without modifying memory.
#[must_use]
pub const fn stsetb_zero(rn: u8) -> u32 {
    0x383f_301f | r(rn) << 5
}

/// `ldur rt, [rn, #offset]`, 64 bits, `offset` in -256..=255.
#[must_use]
pub const fn ldur(rt: u8, rn: u8, offset: i16) -> u32 {
    0xf840_0000 | field(offset as u32, 12, 9) | r(rn) << 5 | r(rt)
}

/// `stur rt, [rn, #offset]`, as [`ldur`].
#[must_use]
pub const fn stur(rt: u8, rn: u8, offset: i16) -> u32 {
    0xf800_0000 | field(offset as u32, 12, 9) | r(rn) << 5 | r(rt)
}

/// `ldr q<vt>, [rn, #offset]`; `offset` a multiple of 16 below 65536.
#[must_use]
pub const fn ldr_q(vt: u8, rn: u8, offset: u16) -> u32 {
    0x3dc0_0000 | field((offset >> 4) as u32, 10, 12) | r(rn) << 5 | r(vt)
}

/// `str q<vt>, [rn, #offset]`, as [`ldr_q`].
#[must_use]
pub const fn str_q(vt: u8, rn: u8, offset: u16) -> u32 {
    0x3d80_0000 | field((offset >> 4) as u32, 10, 12) | r(rn) << 5 | r(vt)
}

/// `ldr rt, [rn, rm, lsl #3]`, 64 bits.
#[must_use]
pub const fn ldr_index(rt: u8, rn: u8, rm: u8) -> u32 {
    0xf860_7800 | r(rm) << 16 | r(rn) << 5 | r(rt)
}

/// `ldrsw rt, [rn, rm]`.
#[must_use]
pub const fn ldrsw_index(rt: u8, rn: u8, rm: u8) -> u32 {
    0xb8a0_6800 | r(rm) << 16 | r(rn) << 5 | r(rt)
}

/// How a pair instruction uses its offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Index {
    Offset,
    Pre,
    Post,
}

const fn pair(base: u32, index: Index, rt: u8, rt2: u8, rn: u8, offset: i16) -> u32 {
    let form = match index {
        Index::Post => 0b01,
        Index::Offset => 0b10,
        Index::Pre => 0b11,
    };
    base | form << 23 | field((offset >> 3) as u32, 15, 7) | r(rt2) << 10 | r(rn) << 5 | r(rt)
}

/// `stp rt, rt2, [rn, #offset]` and its indexed forms, 64 bits; `offset` a multiple of 8 in
/// -512..=504.
#[must_use]
pub const fn stp(index: Index, rt: u8, rt2: u8, rn: u8, offset: i16) -> u32 {
    pair(0xa800_0000, index, rt, rt2, rn, offset)
}

/// `ldp rt, rt2, [rn, #offset]`, as [`stp`].
#[must_use]
pub const fn ldp(index: Index, rt: u8, rt2: u8, rn: u8, offset: i16) -> u32 {
    pair(0xa840_0000, index, rt, rt2, rn, offset)
}

/// `stp d<vt>, d<vt2>, [rn, #offset]`, as [`stp`].
#[must_use]
pub const fn stp_d(index: Index, vt: u8, vt2: u8, rn: u8, offset: i16) -> u32 {
    pair(0x6c00_0000, index, vt, vt2, rn, offset)
}

/// `ldp d<vt>, d<vt2>, [rn, #offset]`, as [`stp`].
#[must_use]
pub const fn ldp_d(index: Index, vt: u8, vt2: u8, rn: u8, offset: i16) -> u32 {
    pair(0x6c40_0000, index, vt, vt2, rn, offset)
}

const fn pair_q(base: u32, index: Index, vt: u8, vt2: u8, rn: u8, offset: i16) -> u32 {
    let form = match index {
        Index::Post => 0b01,
        Index::Offset => 0b10,
        Index::Pre => 0b11,
    };
    base | form << 23 | field((offset >> 4) as u32, 15, 7) | r(vt2) << 10 | r(rn) << 5 | r(vt)
}

/// `stp q<vt>, q<vt2>, [rn, #offset]`, 128 bits; `offset` a multiple of 16 in -1024..=1008.
#[must_use]
pub const fn stp_q(index: Index, vt: u8, vt2: u8, rn: u8, offset: i16) -> u32 {
    pair_q(0xac00_0000, index, vt, vt2, rn, offset)
}

/// `ldp q<vt>, q<vt2>, [rn, #offset]`, as [`stp_q`].
#[must_use]
pub const fn ldp_q(index: Index, vt: u8, vt2: u8, rn: u8, offset: i16) -> u32 {
    pair_q(0xac40_0000, index, vt, vt2, rn, offset)
}

/// `b` to `words` instructions from here.
#[must_use]
pub const fn b(words: i32) -> u32 {
    0x1400_0000 | field(words as u32, 0, 26)
}

/// `bl`, as [`b`].
#[must_use]
pub const fn bl(words: i32) -> u32 {
    0x9400_0000 | field(words as u32, 0, 26)
}

#[must_use]
pub const fn br(rn: u8) -> u32 {
    0xd61f_0000 | r(rn) << 5
}

#[must_use]
pub const fn blr(rn: u8) -> u32 {
    0xd63f_0000 | r(rn) << 5
}

/// `ret`, through `x30`.
pub const RET: u32 = 0xd65f_03c0;

/// `b.<cond>` to `words` instructions from here.
#[must_use]
pub const fn b_cond(cond: u8, words: i32) -> u32 {
    0x5400_0000 | field(words as u32, 5, 19) | field(cond as u32, 0, 4)
}

/// `cbz rt` (`cbnz` with `nonzero`), 64 bits with `sf`.
#[must_use]
pub const fn cbz(nonzero: bool, sf: bool, rt: u8, words: i32) -> u32 {
    0x3400_0000 | field(sf as u32, 31, 1) | field(nonzero as u32, 24, 1) | field(words as u32, 5, 19) | r(rt)
}

/// `tbz rt, #bit` (`tbnz` with `nonzero`).
#[must_use]
pub const fn tbz(nonzero: bool, rt: u8, bit: u8, words: i32) -> u32 {
    0x3600_0000
        | field((bit >> 5) as u32, 31, 1)
        | field(nonzero as u32, 24, 1)
        | field(bit as u32, 19, 5)
        | field(words as u32, 5, 14)
        | r(rt)
}

/// `adr rd` to the byte `bytes` from this instruction.
#[must_use]
pub const fn adr(rd: u8, bytes: i32) -> u32 {
    0x1000_0000 | field(bytes as u32, 29, 2) | field((bytes >> 2) as u32, 5, 19) | r(rd)
}

/// `adrp rd` to the page `pages` pages from this instruction's.
#[must_use]
pub const fn adrp(rd: u8, pages: i32) -> u32 {
    0x9000_0000 | field(pages as u32, 29, 2) | field((pages >> 2) as u32, 5, 19) | r(rd)
}

/// `mrs rt, <register>`: `register` as [`decode::sysreg::SysReg`](crate::decode::sysreg::SysReg)
/// has it.
#[must_use]
pub const fn mrs(rt: u8, register: i64) -> u32 {
    0xd530_0000 | field(register as u32, 5, 15) | r(rt)
}

/// `msr <register>, rt`, as [`mrs`].
#[must_use]
pub const fn msr(register: i64, rt: u8) -> u32 {
    0xd510_0000 | field(register as u32, 5, 15) | r(rt)
}
