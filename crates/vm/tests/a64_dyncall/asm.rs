//! A64 instruction words, for the few instructions the tests write. Registers are numbers:
//! `x0` to `x30`, and 31 for `sp` or `xzr`, whichever the instruction takes there.

/// The link register.
pub const LR: u8 = 30;
/// `sp` where an instruction takes the stack pointer, `xzr` where it takes a register.
pub const SP: u8 = 31;
pub const ZR: u8 = 31;
/// The intra-procedure-call temporaries, which a callee may change.
pub const X16: u8 = 16;
pub const X17: u8 = 17;
/// The first callee-saved register.
pub const X19: u8 = 19;
pub const X20: u8 = 20;

pub const RET: u32 = 0xd65f_03c0;
pub const SVC: u32 = 0xd400_0001;
pub const BRK: u32 = 0xd420_0000;
pub const NOP: u32 = 0xd503_201f;
/// `udf #0`: permanently undefined.
pub const UDF: u32 = 0;

fn r(reg: u8) -> u32 {
    assert!(reg < 32, "register {reg}");
    u32::from(reg)
}

fn field(value: i64, bits: u32, what: &str) -> u32 {
    let limit = 1_i64 << (bits - 1);
    assert!((-limit..limit).contains(&value), "{what} {value} does not fit {bits} bits");
    (value as u32) & ((1 << bits) - 1)
}

/// `movz xd, #imm16, lsl #(16 * hw)`.
pub fn movz(rd: u8, imm16: u16, hw: u32) -> u32 {
    0xd280_0000 | hw << 21 | u32::from(imm16) << 5 | r(rd)
}

/// `movk xd, #imm16, lsl #(16 * hw)`.
pub fn movk(rd: u8, imm16: u16, hw: u32) -> u32 {
    0xf280_0000 | hw << 21 | u32::from(imm16) << 5 | r(rd)
}

/// `xd = value`, in four instructions.
pub fn mov64(rd: u8, value: u64) -> [u32; 4] {
    let part = |hw: u32| (value >> (16 * hw)) as u16;
    [movz(rd, part(0), 0), movk(rd, part(1), 1), movk(rd, part(2), 2), movk(rd, part(3), 3)]
}

/// `add xd, xn, #imm` or `sub` for a negative `imm`; either register may be `sp`.
pub fn addi(rd: u8, rn: u8, imm: i32) -> u32 {
    let (op, imm) = if imm < 0 { (0xd100_0000, -imm) } else { (0x9100_0000_u32, imm) };
    assert!(imm < 4096, "immediate {imm}");
    op | (imm as u32) << 10 | r(rn) << 5 | r(rd)
}

/// `subs xd, xn, #imm`.
pub fn subsi(rd: u8, rn: u8, imm: u32) -> u32 {
    assert!(imm < 4096, "immediate {imm}");
    0xf100_0000 | imm << 10 | r(rn) << 5 | r(rd)
}

/// `mov xd, xm`.
pub fn mov(rd: u8, rm: u8) -> u32 {
    0xaa00_03e0 | r(rm) << 16 | r(rd)
}

pub fn add(rd: u8, rn: u8, rm: u8) -> u32 {
    0x8b00_0000 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

pub fn sub(rd: u8, rn: u8, rm: u8) -> u32 {
    0xcb00_0000 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

pub fn mul(rd: u8, rn: u8, rm: u8) -> u32 {
    0x9b00_7c00 | r(rm) << 16 | r(rn) << 5 | r(rd)
}

/// `b` by `offset` bytes.
pub fn b(offset: i64) -> u32 {
    0x1400_0000 | field(offset / 4, 26, "branch")
}

/// `bl` by `offset` bytes.
pub fn bl(offset: i64) -> u32 {
    0x9400_0000 | field(offset / 4, 26, "branch")
}

pub fn br(rn: u8) -> u32 {
    0xd61f_0000 | r(rn) << 5
}

pub fn blr(rn: u8) -> u32 {
    0xd63f_0000 | r(rn) << 5
}

/// `cbz xt` by `offset` bytes.
pub fn cbz(rt: u8, offset: i64) -> u32 {
    0xb400_0000 | field(offset / 4, 19, "branch") << 5 | r(rt)
}

pub fn cbnz(rt: u8, offset: i64) -> u32 {
    0xb500_0000 | field(offset / 4, 19, "branch") << 5 | r(rt)
}

/// `b.ne` by `offset` bytes.
pub fn bne(offset: i64) -> u32 {
    0x5400_0001 | field(offset / 4, 19, "branch") << 5
}

/// `ldr xt, [xn, #offset]`; `xn` may be `sp`.
pub fn ldr(rt: u8, rn: u8, offset: u32) -> u32 {
    assert!(offset.is_multiple_of(8) && offset < 32_768, "offset {offset}");
    0xf940_0000 | (offset / 8) << 10 | r(rn) << 5 | r(rt)
}

/// `str xt, [xn, #offset]`.
pub fn str(rt: u8, rn: u8, offset: u32) -> u32 {
    assert!(offset.is_multiple_of(8) && offset < 32_768, "offset {offset}");
    0xf900_0000 | (offset / 8) << 10 | r(rn) << 5 | r(rt)
}

/// `str wt, [xn, #offset]`.
pub fn strw(rt: u8, rn: u8, offset: u32) -> u32 {
    assert!(offset.is_multiple_of(4) && offset < 16_384, "offset {offset}");
    0xb900_0000 | (offset / 4) << 10 | r(rn) << 5 | r(rt)
}

/// `stp xt, xt2, [xn]`.
pub fn stp(rt: u8, rt2: u8, rn: u8) -> u32 {
    0xa900_0000 | r(rt2) << 10 | r(rn) << 5 | r(rt)
}

/// `stp wt, wt2, [xn]`.
pub fn stpw(rt: u8, rt2: u8, rn: u8) -> u32 {
    0x2900_0000 | r(rt2) << 10 | r(rn) << 5 | r(rt)
}

/// `stp st, st2, [xn]`.
pub fn stps(rt: u8, rt2: u8, rn: u8) -> u32 {
    0x2d00_0000 | r(rt2) << 10 | r(rn) << 5 | r(rt)
}

/// `stp dt, dt2, [xn]`.
pub fn stpd(rt: u8, rt2: u8, rn: u8) -> u32 {
    0x6d00_0000 | r(rt2) << 10 | r(rn) << 5 | r(rt)
}

/// `stp qt, qt2, [xn]`.
pub fn stpq(rt: u8, rt2: u8, rn: u8) -> u32 {
    0xad00_0000 | r(rt2) << 10 | r(rn) << 5 | r(rt)
}

/// `st1 {vt.16b - v(t+3).16b}, [xn]`: 64 bytes from four registers.
pub fn st1x4(rt: u8, rn: u8) -> u32 {
    0x4c00_2000 | r(rn) << 5 | r(rt)
}

/// `dup vd.2d, xn`.
pub fn dup2d(rd: u8, rn: u8) -> u32 {
    0x4e08_0c00 | r(rn) << 5 | r(rd)
}

/// `ldxr xt, [xn]`.
pub fn ldxr(rt: u8, rn: u8) -> u32 {
    0xc85f_7c00 | r(rn) << 5 | r(rt)
}

/// `stxr ws, xt, [xn]`.
pub fn stxr(rs: u8, rt: u8, rn: u8) -> u32 {
    0xc800_7c00 | r(rs) << 16 | r(rn) << 5 | r(rt)
}

/// `ic ivau, xt`: the code in the cache line at `xt` changed.
pub fn ic_ivau(rt: u8) -> u32 {
    0xd50b_7520 | r(rt)
}

/// `fadd`, `fsub` or `fmul` of doubles (`single` false) or singles.
pub fn farith(op: Arith, single: bool, rd: u8, rn: u8, rm: u8) -> u32 {
    let kind = match op {
        Arith::Add => 0x2800,
        Arith::Sub => 0x3800,
        Arith::Mul => 0x0800,
    };
    0x1e20_0000 | u32::from(!single) << 22 | r(rm) << 16 | kind | r(rn) << 5 | r(rd)
}

#[derive(Clone, Copy)]
pub enum Arith {
    Add,
    Sub,
    Mul,
}

/// `fmov xd, dn`: the bits of a double.
pub fn fmov_x_d(rd: u8, rn: u8) -> u32 {
    0x9e66_0000 | r(rn) << 5 | r(rd)
}

/// `fmov dd, xn`.
pub fn fmov_d_x(rd: u8, rn: u8) -> u32 {
    0x9e67_0000 | r(rn) << 5 | r(rd)
}

/// `fcvt dd, sn`: a single to a double.
pub fn fcvt_d_s(rd: u8, rn: u8) -> u32 {
    0x1e22_c000 | r(rn) << 5 | r(rd)
}

/// `scvtf dd, xn` (`long`) or `scvtf dd, wn`: a signed integer to a double.
pub fn scvtf_d(rd: u8, rn: u8, long: bool) -> u32 {
    0x1e62_0000 | u32::from(long) << 31 | r(rn) << 5 | r(rd)
}

/// A tail call of function-table entry `index`: the link register stays what the caller left
/// in it, so the entry returns to the caller of this code.
pub fn tail_call(index: u64) -> [u32; 2] {
    [movz(X16, index as u16, 0), br(X16)]
}

/// A function with a frame that runs `before`, calls function-table entry `index`, runs
/// `after` and returns. The frame is `frame` bytes, with the link register saved at its top.
pub fn calling(index: u64, frame: i32, before: &[u32], after: &[u32]) -> Vec<u32> {
    let saved = (frame - 8) as u32;
    let mut words = vec![addi(SP, SP, -frame), str(LR, SP, saved)];
    words.extend_from_slice(before);
    words.extend([movz(X16, index as u16, 0), blr(X16)]);
    words.extend_from_slice(after);
    words.extend([ldr(LR, SP, saved), addi(SP, SP, frame), RET]);
    words
}
