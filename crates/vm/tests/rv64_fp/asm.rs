//! The instruction formats, and the few instructions the program is written in.

pub const ECALL: u32 = 0x0000_0073;

pub fn r_type(opcode: u32, f3: u32, f7: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    f7 << 25 | u32::from(rs2) << 20 | u32::from(rs1) << 15 | f3 << 12 | u32::from(rd) << 7 | opcode
}

pub fn i_type(opcode: u32, f3: u32, rd: u8, rs1: u8, imm: i32) -> u32 {
    (imm as u32 & 0xfff) << 20 | u32::from(rs1) << 15 | f3 << 12 | u32::from(rd) << 7 | opcode
}

pub fn s_type(opcode: u32, f3: u32, rs1: u8, rs2: u8, imm: i32) -> u32 {
    let imm = imm as u32;
    (imm >> 5 & 0x7f) << 25 | u32::from(rs2) << 20 | u32::from(rs1) << 15 | f3 << 12 | (imm & 31) << 7 | opcode
}

pub fn b_type(f3: u32, rs1: u8, rs2: u8, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 12 & 1) << 31
        | (imm >> 5 & 0x3f) << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | f3 << 12
        | (imm >> 1 & 0xf) << 8
        | (imm >> 11 & 1) << 7
        | 0x63
}

pub fn j_type(rd: u8, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 1) << 31 | (imm >> 1 & 0x3ff) << 21 | (imm >> 11 & 1) << 20 | (imm >> 12 & 0xff) << 12 | u32::from(rd) << 7 | 0x6f
}

pub fn addi(rd: u8, rs1: u8, imm: i32) -> u32 {
    i_type(0x13, 0, rd, rs1, imm)
}

/// `lui` and `addi` loading `value`, which must be below 2^31 - 2^11.
pub fn li(rd: u8, value: i64) -> [u32; 2] {
    let high = (value + 0x800) >> 12;
    let low = value - (high << 12);
    [(high as u32 & 0xf_ffff) << 12 | u32::from(rd) << 7 | 0x37, addi(rd, rd, low as i32)]
}

/// An `OP-FP` instruction: `funct5` and `fmt` (0 single, 1 double) make `funct7`, `rm` is
/// `funct3`.
pub fn op_fp(funct5: u32, fmt: u32, rm: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x53, rm, funct5 << 2 | fmt, rd, rs1, rs2)
}

/// `fmadd` (0x43), `fmsub` (0x47), `fnmsub` (0x4b) or `fnmadd` (0x4f), rounding to nearest.
pub fn fma(opcode: u32, fmt: u32, rd: u8, rs1: u8, rs2: u8, rs3: u8) -> u32 {
    r_type(opcode, 0, u32::from(rs3) << 2 | fmt, rd, rs1, rs2)
}

/// `flw` (`fmt` 0) or `fld` (1).
pub fn fload(fmt: u32, rd: u8, rs1: u8, offset: i32) -> u32 {
    i_type(0x07, 2 + fmt, rd, rs1, offset)
}

/// `fsw` (`fmt` 0) or `fsd` (1).
pub fn fstore(fmt: u32, rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x27, 2 + fmt, rs1, rs2, offset)
}

/// `csrr{w,s,c}` (`funct3` 1..3) and their immediate forms (5..7).
pub fn csr(funct3: u32, csr: u32, rs1: u8, rd: u8) -> u32 {
    csr << 20 | u32::from(rs1) << 15 | funct3 << 12 | u32::from(rd) << 7 | 0x73
}
