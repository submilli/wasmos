//! What the interpreter tests share: guest memory backed by a `Vec`, and an assembler for the
//! few instruction formats, so a test reads as the program it runs.

// Each test binary uses its own part of this.
#![allow(dead_code)]

use std::ops::Range;

use wasmos_rv64::{run, Bus, BusFault, Cpu, Event};

pub const RA: u8 = 1;
pub const SP: u8 = 2;
pub const T0: u8 = 5;
pub const T1: u8 = 6;
pub const A0: u8 = 10;
pub const A1: u8 = 11;
pub const A2: u8 = 12;
pub const A7: u8 = 17;

/// Where test programs are loaded.
pub const BASE: u64 = 0x0100_0000;
pub const RAM_SIZE: usize = 0x2000;
pub const RAM_END: u64 = BASE + RAM_SIZE as u64;

/// One block of memory at `base`. The three ranges say which addresses may be executed, read
/// and written; they start out as the whole block.
pub struct Ram {
    base: u64,
    bytes: Vec<u8>,
    pub exec: Range<u64>,
    pub read: Range<u64>,
    pub write: Range<u64>,
    /// What `Bus::time` returns.
    pub now: u64,
}

impl Ram {
    pub fn new(base: u64, size: usize) -> Self {
        let whole = base..base.saturating_add(size as u64);
        Self { base, bytes: vec![0; size], exec: whole.clone(), read: whole.clone(), write: whole, now: 0 }
    }

    /// The part of `self.bytes` an access of `len` bytes at `addr` covers, if `allowed` and the
    /// block contain all of it.
    fn span(&self, allowed: &Range<u64>, addr: u64, len: usize) -> Result<Range<usize>, BusFault> {
        let mapped_end = self.base.saturating_add(self.bytes.len() as u64);
        let (low, high) = (allowed.start.max(self.base), allowed.end.min(mapped_end));
        if addr < low || addr >= high {
            return Err(BusFault { addr });
        }
        match addr.checked_add(len as u64) {
            Some(end) if end <= high => {
                let start = addr.saturating_sub(self.base) as usize;
                Ok(start..start.saturating_add(len))
            }
            _ => Err(BusFault { addr: high }),
        }
    }

    /// Test access that ignores the permission ranges.
    pub fn peek(&self, addr: u64, len: usize) -> Vec<u8> {
        let whole = self.base..u64::MAX;
        let span = self.span(&whole, addr, len).unwrap_or_else(|f| panic!("peek outside memory at {:#x}", f.addr));
        self.bytes.get(span).map(<[u8]>::to_vec).unwrap_or_default()
    }

    pub fn poke(&mut self, addr: u64, bytes: &[u8]) {
        let whole = self.base..u64::MAX;
        let span = self.span(&whole, addr, bytes.len()).unwrap_or_else(|f| panic!("poke outside memory at {:#x}", f.addr));
        if let Some(target) = self.bytes.get_mut(span) {
            target.copy_from_slice(bytes);
        }
    }

    pub fn peek_u64(&self, addr: u64) -> u64 {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&self.peek(addr, 8));
        u64::from_le_bytes(bytes)
    }
}

impl Bus for Ram {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let span = self.span(&self.exec, addr, buf.len())?;
        buf.copy_from_slice(self.bytes.get(span).ok_or(BusFault { addr })?);
        Ok(())
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let span = self.span(&self.read, addr, buf.len())?;
        buf.copy_from_slice(self.bytes.get(span).ok_or(BusFault { addr })?);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let span = self.span(&self.write, addr, bytes.len())?;
        self.bytes.get_mut(span).ok_or(BusFault { addr })?.copy_from_slice(bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        assert!(matches!(new.len(), 4 | 8) && old.len() == new.len(), "compare_exchange of {} bytes", new.len());
        assert_eq!(addr % new.len() as u64, 0, "misaligned compare_exchange at {addr:#x}");
        self.span(&self.read, addr, new.len())?;
        let span = self.span(&self.write, addr, new.len())?;
        let held = self.bytes.get_mut(span).ok_or(BusFault { addr })?;
        if held == old {
            held.copy_from_slice(new);
            Ok(true)
        } else {
            old.copy_from_slice(held);
            Ok(false)
        }
    }

    fn time(&mut self) -> u64 {
        self.now
    }
}

/// A hart at `BASE` with `program` loaded there, the stack pointer at the end of memory, and
/// everything below `BASE` outside RISC-V code.
pub fn machine(program: &[u8]) -> (Cpu, Ram) {
    let mut ram = Ram::new(BASE, RAM_SIZE);
    ram.poke(BASE, program);
    let mut cpu = Cpu::new(BASE);
    cpu.set_pc(BASE);
    cpu.set_x(SP, RAM_END);
    (cpu, ram)
}

/// Runs the single instruction `word` with `a1 = a` and `a2 = b`, and returns `a0`.
pub fn result_of(word: u32, a: u64, b: u64) -> u64 {
    let (mut cpu, mut ram) = machine(&word.to_le_bytes());
    cpu.set_x(A1, a);
    cpu.set_x(A2, b);
    assert_eq!(run(&mut cpu, &mut ram, 1), Event::Budget, "instruction {word:#010x}");
    assert_eq!(cpu.instret(), 1, "instruction {word:#010x}");
    cpu.x(A0)
}

/// The bytes of a program made of 32-bit instructions.
pub fn words(program: &[u32]) -> Vec<u8> {
    program.iter().flat_map(|word| word.to_le_bytes()).collect()
}

// The instruction formats. Immediates are given as the assembler would take them.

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

pub fn u_type(opcode: u32, rd: u8, imm20: u32) -> u32 {
    (imm20 & 0xf_ffff) << 12 | u32::from(rd) << 7 | opcode
}

pub fn j_type(rd: u8, offset: i32) -> u32 {
    let imm = offset as u32;
    (imm >> 20 & 1) << 31 | (imm >> 1 & 0x3ff) << 21 | (imm >> 11 & 1) << 20 | (imm >> 12 & 0xff) << 12 | u32::from(rd) << 7 | 0x6f
}

// The instructions the test programs are written in.

pub const ECALL: u32 = 0x0000_0073;
pub const EBREAK: u32 = 0x0010_0073;
/// `jalr x0, 0(ra)`
pub const RET: u32 = 0x0000_8067;

pub fn addi(rd: u8, rs1: u8, imm: i32) -> u32 {
    i_type(0x13, 0, rd, rs1, imm)
}

pub fn add(rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x33, 0, 0, rd, rs1, rs2)
}

pub fn mul(rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x33, 0, 1, rd, rs1, rs2)
}

pub fn lui(rd: u8, imm20: u32) -> u32 {
    u_type(0x37, rd, imm20)
}

pub fn ld(rd: u8, rs1: u8, offset: i32) -> u32 {
    i_type(0x03, 3, rd, rs1, offset)
}

pub fn sd(rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x23, 3, rs1, rs2, offset)
}

pub fn beq(rs1: u8, rs2: u8, offset: i32) -> u32 {
    b_type(0, rs1, rs2, offset)
}

pub fn bne(rs1: u8, rs2: u8, offset: i32) -> u32 {
    b_type(1, rs1, rs2, offset)
}

pub fn blt(rs1: u8, rs2: u8, offset: i32) -> u32 {
    b_type(4, rs1, rs2, offset)
}

pub fn jal(rd: u8, offset: i32) -> u32 {
    j_type(rd, offset)
}

pub fn jalr(rd: u8, rs1: u8, imm: i32) -> u32 {
    i_type(0x67, 0, rd, rs1, imm)
}

pub fn sw(rs2: u8, rs1: u8, offset: i32) -> u32 {
    s_type(0x23, 2, rs1, rs2, offset)
}

/// An instruction of the A extension: `funct5` names it, `dbl` picks `.d` over `.w`.
pub fn amo(funct5: u32, dbl: bool, rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x2f, if dbl { 3 } else { 2 }, funct5 << 2, rd, rs1, rs2)
}

pub const LR: u32 = 0x02;
pub const SC: u32 = 0x03;
pub const AMOSWAP: u32 = 0x01;
pub const AMOADD: u32 = 0x00;
pub const AMOXOR: u32 = 0x04;
pub const AMOAND: u32 = 0x0c;
pub const AMOOR: u32 = 0x08;
pub const AMOMIN: u32 = 0x10;
pub const AMOMAX: u32 = 0x14;
pub const AMOMINU: u32 = 0x18;
pub const AMOMAXU: u32 = 0x1c;

// F and D. `fmt` is 0 for single precision and 1 for double.

pub const FA0: u8 = 10;
pub const FA1: u8 = 11;
pub const FA2: u8 = 12;
pub const FA3: u8 = 13;

/// An `OP-FP` instruction: `funct5` and `fmt` make `funct7`, `rm` is `funct3`.
pub fn op_fp(funct5: u32, fmt: u32, rm: u32, rd: u8, rs1: u8, rs2: u8) -> u32 {
    r_type(0x53, rm, funct5 << 2 | fmt, rd, rs1, rs2)
}

/// `fmadd` (0x43), `fmsub` (0x47), `fnmsub` (0x4b) or `fnmadd` (0x4f).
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

/// `csrr{w,s,c}` (`funct3` 1..3) and their immediate forms (5..7): `csr`, `rs1` (or the
/// immediate), `rd`.
pub fn csr(funct3: u32, csr: u32, rs1: u8, rd: u8) -> u32 {
    (csr << 20) | (u32::from(rs1) << 15) | (funct3 << 12) | (u32::from(rd) << 7) | 0x73
}
