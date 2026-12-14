//! What the executor tests share: guest memory backed by a `Vec`, a machine that runs a few
//! instruction words, and encoders for the instructions whose operand is an offset from
//! themselves. Every other instruction is written as its word, with its assembly beside it.

// Each test binary uses its own part of this.
#![allow(dead_code)]

use std::ops::Range;

use wasmos_aarch64::{run, Bus, BusFault, Cpu, Event};

/// Where test programs are loaded, where their data is and where their stack starts.
pub const BASE: u64 = 0x0010_0000;
pub const RAM_SIZE: usize = 0x4000;
pub const RAM_END: u64 = BASE + RAM_SIZE as u64;
pub const DATA: u64 = BASE + 0x1000;
pub const STACK_TOP: u64 = BASE + 0x3000;

pub const SP: u8 = wasmos_aarch64::decode::SP;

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
        let whole = base..base + size as u64;
        Self { base, bytes: vec![0; size], exec: whole.clone(), read: whole.clone(), write: whole, now: 0 }
    }

    /// The part of `self.bytes` an access of `len` bytes at `addr` covers, if `allowed` and the
    /// block contain all of it. A refusal names the first byte that is not allowed.
    fn span(&self, allowed: &Range<u64>, addr: u64, len: usize) -> Result<Range<usize>, BusFault> {
        let mapped_end = self.base + self.bytes.len() as u64;
        let (low, high) = (allowed.start.max(self.base), allowed.end.min(mapped_end));
        if addr < low || addr >= high {
            return Err(BusFault { addr });
        }
        match addr.checked_add(len as u64) {
            Some(end) if end <= high => {
                let start = (addr - self.base) as usize;
                Ok(start..start + len)
            }
            _ => Err(BusFault { addr: high }),
        }
    }

    /// Test access that ignores the permission ranges.
    pub fn peek(&self, addr: u64, len: usize) -> Vec<u8> {
        let span = self.span(&(self.base..u64::MAX), addr, len).unwrap_or_else(|f| panic!("peek outside memory at {:#x}", f.addr));
        self.bytes[span].to_vec()
    }

    pub fn poke(&mut self, addr: u64, bytes: &[u8]) {
        let span = self.span(&(self.base..u64::MAX), addr, bytes.len()).unwrap_or_else(|f| panic!("poke outside memory at {:#x}", f.addr));
        self.bytes[span].copy_from_slice(bytes);
    }

    pub fn peek_u64(&self, addr: u64) -> u64 {
        u64::from_le_bytes(self.peek(addr, 8).try_into().unwrap())
    }

    pub fn peek_u32(&self, addr: u64) -> u32 {
        u32::from_le_bytes(self.peek(addr, 4).try_into().unwrap())
    }

    pub fn poke_u64(&mut self, addr: u64, value: u64) {
        self.poke(addr, &value.to_le_bytes());
    }
}

impl Bus for Ram {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let span = self.span(&self.exec, addr, buf.len())?;
        buf.copy_from_slice(&self.bytes[span]);
        Ok(())
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let span = self.span(&self.read, addr, buf.len())?;
        buf.copy_from_slice(&self.bytes[span]);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let span = self.span(&self.write, addr, bytes.len())?;
        self.bytes[span].copy_from_slice(bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        self.span(&self.read, addr, old.len())?;
        let span = self.span(&self.write, addr, old.len())?;
        if self.bytes[span.clone()] == *old {
            self.bytes[span].copy_from_slice(new);
            Ok(true)
        } else {
            old.copy_from_slice(&self.bytes[span]);
            Ok(false)
        }
    }

    fn time(&mut self) -> u64 {
        self.now
    }
}

/// A thread and its memory, with a program at [`BASE`] and the stack pointer at
/// [`STACK_TOP`].
pub struct Machine {
    pub cpu: Cpu,
    pub ram: Ram,
}

impl Machine {
    /// Every address is code.
    pub fn new(program: &[u32]) -> Self {
        Self::above(0, program)
    }

    /// Addresses below `code_base` are outside the code.
    pub fn above(code_base: u64, program: &[u32]) -> Self {
        let mut ram = Ram::new(BASE, RAM_SIZE);
        for (index, word) in program.iter().enumerate() {
            ram.poke(BASE + 4 * index as u64, &word.to_le_bytes());
        }
        let mut cpu = Cpu::new(code_base);
        cpu.set_pc(BASE);
        cpu.set_x(SP, STACK_TOP);
        Self { cpu, ram }
    }

    pub fn run(&mut self, budget: u64) -> Event {
        run(&mut self.cpu, &mut self.ram, budget)
    }

    /// Runs until something other than the budget stops it.
    pub fn go(&mut self) -> Event {
        self.run(10_000)
    }

    pub fn x(&self, reg: u8) -> u64 {
        self.cpu.x(reg)
    }

    pub fn set_x(&mut self, reg: u8, value: u64) {
        self.cpu.set_x(reg, value);
    }

    pub fn sp(&self) -> u64 {
        self.cpu.x(SP)
    }
}

/// The address of the instruction at `index` of the program.
pub const fn at(index: u64) -> u64 {
    BASE + 4 * index
}

fn field(offset: i64, bits: u32) -> u32 {
    assert_eq!(offset & 3, 0, "branch offsets are multiples of four");
    ((offset >> 2) as u32) & ((1 << bits) - 1)
}

pub const BRK: u32 = 0xd420_0000;
pub const NOP: u32 = 0xd503_201f;

/// `b .+offset`
pub fn b(offset: i64) -> u32 {
    0x1400_0000 | field(offset, 26)
}

/// `bl .+offset`
pub fn bl(offset: i64) -> u32 {
    0x9400_0000 | field(offset, 26)
}

/// `b.<cond> .+offset`
pub fn b_cond(cond: u32, offset: i64) -> u32 {
    0x5400_0000 | field(offset, 19) << 5 | cond
}

/// `cbz` (or `cbnz`) of `x<rt>`, or of `w<rt>` when not `wide`.
pub fn cbz(wide: bool, nonzero: bool, rt: u32, offset: i64) -> u32 {
    0x3400_0000 | u32::from(wide) << 31 | u32::from(nonzero) << 24 | field(offset, 19) << 5 | rt
}

/// `tbz` (or `tbnz`) of bit `bit` of `x<rt>`.
pub fn tbz(nonzero: bool, rt: u32, bit: u32, offset: i64) -> u32 {
    0x3600_0000 | (bit >> 5) << 31 | u32::from(nonzero) << 24 | (bit & 31) << 19 | field(offset, 14) << 5 | rt
}

/// `adr x<rd>, .+offset`
pub fn adr(rd: u32, offset: i64) -> u32 {
    let offset = offset as u32;
    0x1000_0000 | (offset & 3) << 29 | ((offset >> 2) & 0x7_ffff) << 5 | rd
}

/// `adrp x<rd>, <pages>` pages from the page of the instruction.
pub fn adrp(rd: u32, pages: i64) -> u32 {
    0x8000_0000 | adr(rd, pages)
}

/// `movz x<rd>, #imm`
pub fn movz(rd: u32, imm: u32) -> u32 {
    0xd280_0000 | imm << 5 | rd
}

/// A load of a literal at `.+offset`: `kind` is the word of the form with a zero offset
/// and register 0 (`0x5800_0000` for `ldr x`).
pub fn literal(kind: u32, rt: u32, offset: i64) -> u32 {
    kind | field(offset, 19) << 5 | rt
}
