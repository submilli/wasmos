//! Fuzz targets for `wasmos-aarch64`: the A64 decoder and the reference executor.
//!
//! The translator trusts two things the decoder says about a word: which registers it
//! reads and writes (`Inst::uses_defs`, which decides what translated code keeps in
//! registers across it), and which words the Advanced SIMD unit executes. Both are checked
//! against what the executor does.

use wasmos_aarch64::decode::{decode, decode_word, vbit, xbit, Inst, Op, RegSet, FLAGS, SP};
use wasmos_aarch64::{run, simd, step, Bus, BusFault, Cpu, Event, Fault};

use crate::{check, Cursor};

/// Every member a register set can have: x0..x30, sp, the flags and v0..v31.
const MEMBERS: RegSet = 0x7fff_ffff | 1 << 32 | FLAGS | 0xffff_ffff << 64;

fn is_simd(op: Op) -> bool {
    matches!(op, Op::SimdV | Op::SimdFromX | Op::SimdToX | Op::SimdLoad | Op::SimdStore)
}

fn verify_word(word: u32) -> Inst {
    let inst = decode_word(word);
    check(inst.word == word, "Inst::word is not the word decoded");
    check(decode(&word.to_le_bytes()) == Some(inst), "decode and decode_word differ");
    for reg in [inst.rd, inst.rn, inst.rm, inst.ra] {
        check(reg <= SP, "a register operand is no register");
    }
    let (uses, defs) = inst.uses_defs();
    check(uses & !MEMBERS == 0 && defs & !MEMBERS == 0, "a register set has a member that is no register");

    // The unit executes exactly the words the decoder gives it, and what it says it
    // touches is what the decoder says.
    match simd::operands(word) {
        Some(operands) => {
            check(is_simd(inst.op), "the SIMD unit takes a word the decoder gives to something else");
            let vectors = |set: RegSet| (set >> 64) as u32;
            check(operands.reads & !vectors(uses) == 0, "the SIMD unit reads a register outside the use set");
            check(operands.writes & !vectors(defs) == 0, "the SIMD unit writes a register outside the def set");
        }
        None => check(!is_simd(inst.op), "the decoder gives the SIMD unit a word it refuses"),
    }
    inst
}

pub fn fuzz_a64_decode(data: &[u8]) {
    check(decode(&[]).is_none(), "an empty slice decodes");
    for len in 1..4 {
        if let Some(short) = data.get(..len) {
            check(decode(short).is_none(), "less than a word decodes");
        }
    }
    for window in data.windows(4) {
        let mut bytes = [0_u8; 4];
        bytes.copy_from_slice(window);
        verify_word(u32::from_le_bytes(bytes));
    }
}

const CODE: u64 = 0x1_0000;
const RAM: u64 = 0x2_0000;
const RAM_LEN: usize = 4096;
const MAX_WORDS: usize = 16;

/// Code that cannot be written and a page of memory, with nothing around either.
#[derive(Clone, PartialEq, Eq)]
struct Machine {
    code: Vec<u8>,
    ram: Vec<u8>,
    /// The page can be read but not written.
    read_only: bool,
}

impl Machine {
    fn range(addr: u64, len: usize) -> Result<core::ops::Range<usize>, BusFault> {
        let start = addr.checked_sub(RAM).and_then(|at| usize::try_from(at).ok()).ok_or(BusFault { addr })?;
        let end = start.checked_add(len).filter(|end| *end <= RAM_LEN).ok_or(BusFault { addr })?;
        Ok(start..end)
    }
}

impl Bus for Machine {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let start = addr.checked_sub(CODE).and_then(|at| usize::try_from(at).ok()).ok_or(BusFault { addr })?;
        let end = start.checked_add(buf.len()).ok_or(BusFault { addr })?;
        buf.copy_from_slice(self.code.get(start..end).ok_or(BusFault { addr })?);
        Ok(())
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let range = Self::range(addr, buf.len())?;
        buf.copy_from_slice(self.ram.get(range).ok_or(BusFault { addr })?);
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let range = Self::range(addr, bytes.len())?;
        if self.read_only {
            return Err(BusFault { addr });
        }
        self.ram.get_mut(range).ok_or(BusFault { addr })?.copy_from_slice(bytes);
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        let range = Self::range(addr, old.len())?;
        if self.read_only {
            return Err(BusFault { addr });
        }
        let found = self.ram.get_mut(range).ok_or(BusFault { addr })?;
        if found == old {
            found.copy_from_slice(new);
            return Ok(true);
        }
        old.copy_from_slice(found);
        Ok(false)
    }

    fn time(&mut self) -> u64 {
        0
    }
}

/// A register value: often an address in or just outside the page, where loads and stores
/// either work or fault at the edge.
fn value(cursor: &mut Cursor<'_>) -> u64 {
    match cursor.u8() & 7 {
        0..=2 => RAM.wrapping_add(u64::from(cursor.u16()) & 0xfff),
        3 => RAM.wrapping_add(RAM_LEN as u64).wrapping_sub(u64::from(cursor.u8() & 31)),
        4 => CODE.wrapping_add(u64::from(cursor.u8() & 63)),
        5 => u64::from(cursor.u8()),
        _ => cursor.u64(),
    }
}

/// Everything `Inst::uses_defs` speaks of, as `(member, value)` pairs.
fn members(cpu: &Cpu) -> Vec<(RegSet, u128)> {
    let mut all: Vec<(RegSet, u128)> = (0..31_u8).map(|reg| (xbit(reg), u128::from(cpu.x(reg)))).collect();
    all.push((xbit(SP), u128::from(cpu.x(SP))));
    all.push((FLAGS, u128::from(cpu.flags())));
    all.extend((0..32_u8).map(|reg| (vbit(reg), cpu.vregs().get(reg))));
    all
}

pub fn fuzz_a64_execute(data: &[u8]) {
    let mut cursor = Cursor::new(data);
    let words = usize::from(cursor.u8()).rem_euclid(MAX_WORDS).saturating_add(1);
    let mut code = vec![0_u8; words.saturating_mul(4)];
    cursor.fill(&mut code);
    let mut ram = vec![0_u8; RAM_LEN];
    cursor.fill(ram.get_mut(..256).unwrap_or(&mut []));
    let mut machine = Machine { code, ram, read_only: cursor.u8() & 7 == 0 };

    let mut cpu = Cpu::new(CODE);
    for reg in (0..31).chain([SP]) {
        cpu.set_x(reg, value(&mut cursor));
    }
    cpu.set_flags(cursor.u8() & 15);
    for reg in 0..32 {
        let bits = u128::from(cursor.u64()) | u128::from(cursor.u64()) << 64;
        cpu.vregs_mut().set(reg, bits);
    }
    cpu.set_pc(CODE);

    for _ in 0..words.saturating_mul(4) {
        let (before, memory) = (cpu.clone(), machine.clone());
        let mut bytes = [0_u8; 4];
        let fetched = machine.fetch(cpu.pc(), &mut bytes).is_ok();
        let inst = verify_word(u32::from_le_bytes(bytes));
        let event = run(&mut cpu, &mut machine, 1);

        // The same state gives the same result.
        let (mut again, mut again_memory) = (before.clone(), memory.clone());
        check(run(&mut again, &mut again_memory, 1) == event, "the same instruction gave another event");
        check(again == cpu && again_memory == machine, "the same instruction left another state");

        match event {
            Event::Budget | Event::Svc | Event::Outside { .. } => {
                check(cpu.instret() == before.instret().wrapping_add(1), "a completed instruction was not counted");
                // What changed is in the def set; an `svc` changes nothing itself.
                let (_, defs) = inst.uses_defs();
                let defs = if event == Event::Svc { 0 } else { defs };
                for ((member, was), (_, is)) in members(&before).into_iter().zip(members(&cpu)) {
                    check(was == is || member & defs != 0, "a register outside the def set changed");
                }
                // Executing the decoded word without fetching it is the same instruction.
                if fetched && event == Event::Budget {
                    let (mut stepped, mut stepped_memory) = (before.clone(), memory.clone());
                    check(step(&mut stepped, &mut stepped_memory, inst.word).is_ok(), "step stopped where run did not");
                    stepped.drop_reservation();
                    check(stepped == cpu && stepped_memory == machine, "step and run differ");
                }
            }
            Event::Brk => check(cpu == before && machine == memory, "a brk changed something"),
            Event::Hot => check(false, "run reported a hot block"),
            Event::Fault(fault) => {
                check(cpu.pc() == before.pc() && cpu.instret() == before.instret(), "a fault moved the thread");
                check(members(&cpu) == members(&before), "a faulting instruction changed a register");
                check(machine == memory, "a faulting instruction changed memory");
                if fault == Fault::Illegal {
                    check(fetched, "an instruction that could not be fetched is illegal");
                }
            }
        }
        if event != Event::Budget {
            break;
        }
    }
}
