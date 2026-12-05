//! Instruction encoders and a 2-byte-aligned code buffer for generated RV64GCV programs.

pub const RA: u8 = 1;
pub const SP: u8 = 2;

pub const ECALL: u32 = 0x0000_0073;
pub const FENCE: u32 = 0x0ff0_000f;

/// A 2-byte-aligned machine-code buffer supporting mixed 16-bit (`C`) and 32-bit encodings
/// and forward/backward branch patching.
#[derive(Clone, Default)]
pub struct CodeBuf {
    bytes: Vec<u8>,
}

impl CodeBuf {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn emit16(&mut self, half: u16) -> usize {
        let at = self.bytes.len();
        self.bytes.extend(half.to_le_bytes());
        at
    }

    pub fn emit32(&mut self, word: u32) -> usize {
        let at = self.bytes.len();
        self.bytes.extend(word.to_le_bytes());
        at
    }

    pub fn align4(&mut self) {
        if !self.bytes.len().is_multiple_of(4) {
            self.emit16(c_nop());
        }
    }

    pub fn patch_b(&mut self, at: usize, f3: u32, rs1: u8, rs2: u8, target: usize) {
        let offset = (target as i32) - (at as i32);
        let word = b_type(f3, rs1, rs2, offset);
        self.bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }

    pub fn patch_j(&mut self, at: usize, rd: u8, target: usize) {
        let offset = (target as i32) - (at as i32);
        let word = j_type(rd, offset);
        self.bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }

    pub fn patch_cb(&mut self, at: usize, bnez: bool, rs1p: u8, target: usize) {
        let offset = (target as i32) - (at as i32);
        let half = c_branch(bnez, rs1p, offset);
        self.bytes[at..at + 2].copy_from_slice(&half.to_le_bytes());
    }
}

pub fn r_type(opcode: u32, f3: u32, f7: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    f7 << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | f3 << 12
        | u32::from(rd) << 7
        | opcode
}

pub fn i_type(opcode: u32, f3: u32, rd: u8, rs1: u8, imm: i32) -> u32 {
    (imm as u32 & 0xfff) << 20 | u32::from(rs1) << 15 | f3 << 12 | u32::from(rd) << 7 | opcode
}

pub fn s_type(opcode: u32, f3: u32, rs1: u8, rs2: u8, imm: i32) -> u32 {
    let imm = imm as u32;
    (imm >> 5 & 0x7f) << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | f3 << 12
        | (imm & 31) << 7
        | opcode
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

pub fn u_type(opcode: u32, rd: u8, imm20: u32) -> u32 {
    (imm20 & 0xf_ffff) << 12 | u32::from(rd) << 7 | opcode
}

pub fn j_type(rd: u8, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 1) << 31
        | (imm >> 1 & 0x3ff) << 21
        | (imm >> 11 & 1) << 20
        | (imm >> 12 & 0xff) << 12
        | u32::from(rd) << 7
        | 0x6f
}

pub fn addi(rd: u8, rs1: u8, imm: i32) -> u32 {
    i_type(0x13, 0, rd, rs1, imm)
}

pub fn add(rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x33, 0, 0, rd, rs1, rs2)
}

pub fn sub(rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x33, 0, 0x20, rd, rs1, rs2)
}

pub fn lui(rd: u8, imm20: u32) -> u32 {
    u_type(0x37, rd, imm20)
}

pub fn auipc(rd: u8, imm20: u32) -> u32 {
    u_type(0x17, rd, imm20)
}

pub fn jalr(rd: u8, rs1: u8, imm: i32) -> u32 {
    i_type(0x67, 0, rd, rs1, imm)
}

pub fn ld(rd: u8, rs1: u8, offset: i32) -> u32 {
    i_type(0x03, 3, rd, rs1, offset)
}

pub fn sd(rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x23, 3, rs1, rs2, offset)
}

pub fn amo(funct5: u32, dbl: bool, rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x2f, if dbl { 3 } else { 2 }, funct5 << 2, rd, rs1, rs2)
}

pub fn op_fp(funct5: u32, fmt: u32, rm: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x53, rm, funct5 << 2 | fmt, rd, rs1, rs2)
}

pub fn fma(opcode: u32, fmt: u32, rm: u32, rd: u8, rs1: u8, rs2: u8, rs3: u8) -> u32 {
    r_type(opcode, rm, u32::from(rs3) << 2 | fmt, rd, rs1, rs2)
}

pub fn fload(fmt: u32, rd: u8, rs1: u8, offset: i32) -> u32 {
    i_type(0x07, 2 + fmt, rd, rs1, offset)
}

pub fn fstore(fmt: u32, rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x27, 2 + fmt, rs1, rs2, offset)
}

pub fn csr(funct3: u32, csr_num: u32, rs1: u8, rd: u8) -> u32 {
    csr_num << 20 | u32::from(rs1) << 15 | funct3 << 12 | u32::from(rd) << 7 | 0x73
}

pub fn vsetvli(rd: u8, rs1: u8, vtype: u32) -> u32 {
    (vtype & 0x7ff) << 20 | u32::from(rs1) << 15 | 7 << 12 | u32::from(rd) << 7 | 0x57
}

pub fn vsetivli(rd: u8, avl: u8, vtype: u32) -> u32 {
    3 << 30 | (vtype & 0x3ff) << 20 | u32::from(avl & 31) << 15 | 7 << 12 | u32::from(rd) << 7 | 0x57
}

pub fn vsetvl(rd: u8, rs1: u8, rs2: u8) -> u32 {
    0x40 << 25 | u32::from(rs2) << 20 | u32::from(rs1) << 15 | 7 << 12 | u32::from(rd) << 7 | 0x57
}

pub fn vop(funct6: u32, vm: bool, vs2: u8, rs1: u8, funct3: u32, vd: u8) -> u32 {
    funct6 << 26
        | u32::from(vm) << 25
        | u32::from(vs2) << 20
        | u32::from(rs1) << 15
        | funct3 << 12
        | u32::from(vd) << 7
        | 0x57
}

#[allow(clippy::too_many_arguments)]
pub fn vmem(store: bool, nf: u8, mop: u32, vm: bool, rs2: u8, rs1: u8, width: u32, vd: u8) -> u32 {
    let opcode = if store { 0x27 } else { 0x07 };
    u32::from(nf - 1) << 29
        | mop << 26
        | u32::from(vm) << 25
        | u32::from(rs2) << 20
        | u32::from(rs1) << 15
        | width << 12
        | u32::from(vd) << 7
        | opcode
}

// 16-bit RVC encoders (`r'` registers are `x8..x15` / `f8..f15`).

pub const fn c_nop() -> u16 {
    0x0001
}

pub const fn c_ret() -> u16 {
    0x8082 // c.jr ra
}

pub fn c_mem64(op3: u16, rp: u8, rs1p: u8, uimm: u16) -> u16 {
    op3 << 13
        | ((uimm >> 3) & 7) << 10
        | u16::from(rs1p & 7) << 7
        | ((uimm >> 6) & 3) << 5
        | u16::from(rp & 7) << 2
}

pub fn c_mem32(op3: u16, rp: u8, rs1p: u8, uimm: u16) -> u16 {
    op3 << 13
        | ((uimm >> 3) & 7) << 10
        | u16::from(rs1p & 7) << 7
        | ((uimm >> 2) & 1) << 6
        | ((uimm >> 6) & 1) << 5
        | u16::from(rp & 7) << 2
}

pub fn c_ci(op3: u16, q: u16, rd: u8, imm6: i8) -> u16 {
    let v = (imm6 as u16) & 0x3f;
    op3 << 13 | ((v >> 5) & 1) << 12 | u16::from(rd) << 7 | (v & 0x1f) << 2 | q
}

pub fn c_cb_imm(sub2: u16, rdp: u8, imm6: i8) -> u16 {
    let v = (imm6 as u16) & 0x3f;
    4 << 13 | ((v >> 5) & 1) << 12 | sub2 << 10 | u16::from(rdp & 7) << 7 | (v & 0x1f) << 2 | 1
}

pub fn c_alu(word32: bool, f2: u16, rdp: u8, rs2p: u8) -> u16 {
    4 << 13
        | u16::from(word32) << 12
        | 3 << 10
        | u16::from(rdp & 7) << 7
        | f2 << 5
        | u16::from(rs2p & 7) << 2
        | 1
}

pub fn c_branch(bnez: bool, rs1p: u8, offset: i32) -> u16 {
    let imm = offset as u16;
    let op3 = if bnez { 7 } else { 6 };
    op3 << 13
        | ((imm >> 8) & 1) << 12
        | ((imm >> 3) & 3) << 10
        | u16::from(rs1p & 7) << 7
        | ((imm >> 6) & 3) << 5
        | ((imm >> 1) & 3) << 3
        | ((imm >> 5) & 1) << 2
        | 1
}

pub fn c_cr(add: bool, rd: u8, rs2: u8) -> u16 {
    4 << 13 | u16::from(add) << 12 | u16::from(rd) << 7 | u16::from(rs2) << 2 | 2
}

pub fn c_ldsp(op3: u16, rd: u8, uimm: u16) -> u16 {
    op3 << 13
        | ((uimm >> 5) & 1) << 12
        | u16::from(rd) << 7
        | ((uimm >> 3) & 3) << 5
        | ((uimm >> 6) & 7) << 2
        | 2
}

pub fn c_lwsp(rd: u8, uimm: u16) -> u16 {
    2 << 13
        | ((uimm >> 5) & 1) << 12
        | u16::from(rd) << 7
        | ((uimm >> 2) & 7) << 4
        | ((uimm >> 6) & 3) << 2
        | 2
}

pub fn c_sdsp(op3: u16, rs2: u8, uimm: u16) -> u16 {
    op3 << 13 | ((uimm >> 3) & 7) << 10 | ((uimm >> 6) & 7) << 7 | u16::from(rs2) << 2 | 2
}

pub fn c_swsp(rs2: u8, uimm: u16) -> u16 {
    6 << 13 | ((uimm >> 2) & 0xf) << 9 | ((uimm >> 6) & 3) << 7 | u16::from(rs2) << 2 | 2
}
