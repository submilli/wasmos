//! Recovers the targets of compiler-generated jump tables.
//!
//! A `switch` compiles to a bounds check, a load from a table of code addresses (or of offsets
//! from a base) and a `jr`. Some of the table's targets are reachable no other way, so the
//! instructions there start no block that a branch would reveal. Reading the table tells
//! `program` where those blocks are.
//!
//! This is a heuristic and is treated as one: a table read too far only adds entry points
//! that are never used, and a `jr` this file cannot explain leaves its function marked as
//! needing the slow, enter-anywhere copy (see `Program::twins`).

use crate::decode::{xbit, Inst, Op};
use crate::elf::Image;

/// Upper bound on entries read from one table.
const MAX_ENTRIES: u64 = 4096;

#[derive(Clone, Copy)]
enum Value {
    Unknown,
    Const(u64),
    /// A constant plus something unknown: the address of a slot in a table at that constant.
    Slot(u64),
    /// What was loaded from a slot of the table at `table`.
    Entry { table: u64, size: u64 },
    /// A loaded entry plus the constant `base`.
    Relative { table: u64, size: u64, base: u64 },
}

/// What is known about each integer register.
struct Regs([Value; 32]);

impl Regs {
    fn get(&self, reg: u8) -> Value {
        self.0.get(usize::from(reg)).copied().unwrap_or(Value::Unknown)
    }

    fn set(&mut self, reg: u8, value: Value) {
        if let Some(slot) = self.0.get_mut(usize::from(reg)) {
            *slot = value;
        }
    }
}

/// The targets of the jump table that `jump` (a `jr`) goes through, given the instructions that
/// ran just before it. `None` if the jump does not look like a table dispatch.
pub fn targets(window: &[(u64, Inst)], jump: &Inst, image: &Image) -> Option<Vec<u64>> {
    use Value::{Const, Entry, Relative, Slot, Unknown};
    let mut regs = Regs([Unknown; 32]);
    for &(pc, inst) in window {
        let (a, b) = (regs.get(inst.rs1), regs.get(inst.rs2));
        let imm = inst.imm as u64;
        let value = match inst.op {
            // A call or a system call may change anything.
            Op::Jal | Op::Jalr | Op::Ecall => {
                regs = Regs([Unknown; 32]);
                continue;
            }
            Op::Lui => Const(imm),
            Op::Auipc => Const(pc.wrapping_add(imm)),
            Op::Addi if inst.rs1 == 0 => Const(imm),
            Op::Addi => match a {
                Const(c) => Const(c.wrapping_add(imm)),
                other if imm == 0 => other,
                _ => Unknown,
            },
            Op::Add if inst.rs1 == 0 => b,
            Op::Add if inst.rs2 == 0 => a,
            Op::Add => match (a, b) {
                (Const(c), Const(d)) => Const(c.wrapping_add(d)),
                (Const(c), Unknown) | (Unknown, Const(c)) => Slot(c),
                (Const(base), Entry { table, size }) | (Entry { table, size }, Const(base)) => {
                    Relative { table, size, base }
                }
                _ => Unknown,
            },
            Op::Lw | Op::Lwu | Op::Ld => match a {
                Slot(c) => Entry { table: c.wrapping_add(imm), size: if inst.op == Op::Ld { 8 } else { 4 } },
                _ => Unknown,
            },
            _ => Unknown,
        };
        if inst.uses_defs().1 & xbit(inst.rd) != 0 {
            regs.set(inst.rd, value);
        }
    }
    if jump.imm != 0 {
        return None;
    }
    let (table, size, base) = match regs.get(jump.rs1) {
        Entry { table, size } => (table, size, None),
        Relative { table, size, base } => (table, size, Some(base)),
        _ => return None,
    };

    let mut found = Vec::new();
    for index in 0..MAX_ENTRIES {
        let Some(bytes) = image.bytes_at(table.wrapping_add(index.wrapping_mul(size))) else { break };
        let raw = if size == 4 {
            bytes.first_chunk::<4>().map(|b| u64::from(u32::from_le_bytes(*b)))
        } else {
            bytes.first_chunk::<8>().map(|b| u64::from_le_bytes(*b))
        };
        let Some(raw) = raw else { break };
        let target = match base {
            // Offsets are signed 32-bit values.
            Some(base) if size == 4 => base.wrapping_add(raw as u32 as i32 as i64 as u64),
            Some(base) => base.wrapping_add(raw),
            None => raw,
        };
        if target & 1 != 0 || !image.in_exec(target) {
            break;
        }
        found.push(target);
    }
    (found.len() >= 2).then_some(found)
}
