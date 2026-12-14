//! Recovers the targets of compiler-generated jump tables.
//!
//! A `switch` compiles to a bounds check, a load from a table and a `br`. The table holds
//! code addresses, or offsets from a label that are one, two or four bytes wide and counted
//! in instructions:
//!
//! ```text
//! cmp   w8, #5                 ; b.hi default
//! adrp  x9, table              ; add x9, x9, :lo12:table
//! adr   x10, base
//! ldrb  w11, [x9, x8]
//! add   x10, x10, x11, lsl #2
//! br    x10
//! ```
//!
//! Some of the table's targets are reachable no other way, so the instructions there start
//! no block that a branch would reveal. Reading the table tells `program` where those blocks
//! are, and which label the offsets count from, which is no function's start.
//!
//! This is a heuristic and is treated as one: a table read too far only adds entry points
//! that are never used, and a `br` this file cannot explain leaves its function marked as
//! needing the slow, enter-anywhere copy (see `Program::twins`).

use crate::decode::{xbit, Extend, Inst, Mode, Op, Reg, SP, ZR};
use crate::elf::Image;

/// Upper bound on entries read from one table whose bounds check was not found.
const MAX_ENTRIES: u64 = 1024;
/// And on one whose check was: a `cmp` with a 12-bit immediate.
const MAX_CHECKED_ENTRIES: u64 = 4097;

/// An entry of a table: its width and whether it is signed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Entry {
    table: u64,
    size: u64,
    signed: bool,
}

#[derive(Clone, Copy)]
enum Value {
    Unknown,
    Const(u64),
    /// What was loaded from a slot of a table.
    Loaded(Entry),
    /// A loaded entry, shifted left by `scale`, plus the constant `base`.
    Relative { entry: Entry, base: u64, scale: u8 },
    /// Something unknown, counted in instructions, plus the constant `base`: an entry of a
    /// table whose address this file cannot see, because the compiler kept it on the stack.
    Offset { base: u64 },
}

/// What is known about each general register.
struct Regs([Value; 33]);

impl Regs {
    fn get(&self, reg: Reg) -> Value {
        self.0.get(usize::from(reg)).copied().unwrap_or(Value::Unknown)
    }

    fn set(&mut self, reg: Reg, value: Value) {
        if let Some(slot) = self.0.get_mut(usize::from(reg)) {
            *slot = value;
        }
    }
}

/// A recovered table.
pub struct Table {
    pub targets: Vec<u64>,
    /// The label its entries are relative to, if it is in code.
    pub base: Option<u64>,
    /// Whether `targets` is everywhere the jump can go. If not, only the label is known: it
    /// starts no function, and the jump still needs the enter-anywhere copy of its own.
    pub resolved: bool,
}

/// The sign and width an extension gives a loaded entry, if it changes them.
fn extended(entry: Entry, extend: Extend) -> Entry {
    let (size, signed) = match extend {
        Extend::Sxtb => (1, true),
        Extend::Sxth => (2, true),
        Extend::Sxtw => (4, true),
        Extend::Uxtb => (1, false),
        Extend::Uxth => (2, false),
        Extend::Uxtw | Extend::Uxtx | Extend::Sxtx => return entry,
    };
    if size <= entry.size { Entry { table: entry.table, size, signed } } else { entry }
}

/// The table that `jump` (a `br`) goes through, given the instructions that ran just before
/// it. `None` if the jump does not look like a table dispatch.
pub fn targets(window: &[(u64, Inst)], jump: &Inst, image: &Image) -> Option<Table> {
    use Value::{Const, Loaded, Offset, Relative, Unknown};
    let mut regs = Regs([Unknown; 33]);
    // The largest index the bounds check lets through: the last `cmp` with a constant.
    let mut bound = None;
    for &(pc, inst) in window {
        let (n, m) = (regs.get(inst.rn), regs.get(inst.rm));
        let imm = inst.imm as u64;
        let value = match inst.op {
            // A call or a system call may change anything.
            Op::Bl | Op::Blr | Op::Svc => {
                regs = Regs([Unknown; 33]);
                bound = None;
                continue;
            }
            Op::Subs if inst.rd == ZR && inst.mode == Mode::Imm => {
                bound = Some(imm);
                continue;
            }
            Op::Adr => Const(pc.wrapping_add(imm)),
            Op::Adrp => Const((pc & !0xfff).wrapping_add(imm)),
            Op::MovImm => Const(imm),
            Op::Add if inst.mode == Mode::Imm => match n {
                Const(c) => Const(c.wrapping_add(imm)),
                _ => Unknown,
            },
            Op::Add => {
                let shifted = inst.mode == Mode::Shifted && inst.shift == 0;
                let entry_of = |value: Value| match (value, inst.mode) {
                    (Loaded(entry), Mode::Extended) => Some(extended(entry, Extend::of(inst.shift))),
                    (Loaded(entry), _) if shifted => Some(entry),
                    _ => None,
                };
                let scaled = (shifted || inst.mode == Mode::Extended) && inst.amount == 2;
                match (n, entry_of(m)) {
                    (Const(base), Some(entry)) => Relative { entry, base, scale: inst.amount },
                    (Const(base), None) if scaled && !matches!(m, Const(_)) => Offset { base },
                    _ => Unknown,
                }
            }
            // `mov`: an `orr` with the zero register.
            Op::Orr if inst.rn == ZR && inst.mode == Mode::Shifted && inst.amount == 0 => m,
            Op::Ldr | Op::Ldrs if inst.mode == Mode::Extended => match n {
                Const(table) => Loaded(Entry {
                    table,
                    size: 1_u64.wrapping_shl(inst.size.into()),
                    signed: inst.op == Op::Ldrs,
                }),
                _ => Unknown,
            },
            _ => Unknown,
        };
        if inst.rd != ZR && inst.rd != SP && inst.uses_defs().1 & xbit(inst.rd) != 0 {
            regs.set(inst.rd, value);
        }
    }
    let (entry, base, scale) = match regs.get(jump.rn) {
        Loaded(entry) if entry.size == 8 => (entry, None, 0),
        Relative { entry, base, scale } if entry.size < 8 && scale <= 2 => (entry, Some(base), scale),
        Offset { base } if image.in_exec(base) => {
            return Some(Table { targets: Vec::new(), base: Some(base), resolved: false });
        }
        _ => return None,
    };

    let limit = match bound {
        Some(last) => last.saturating_add(1).min(MAX_CHECKED_ENTRIES),
        None => MAX_ENTRIES,
    };
    let mut found = Vec::new();
    for index in 0..limit {
        let Some(bytes) = image.bytes_at(entry.table.wrapping_add(index.wrapping_mul(entry.size))) else { break };
        let raw = match (entry.size, entry.signed) {
            (1, false) => bytes.first().map(|&b| u64::from(b)),
            (1, true) => bytes.first().map(|&b| b as i8 as i64 as u64),
            (2, false) => bytes.first_chunk::<2>().map(|b| u64::from(u16::from_le_bytes(*b))),
            (2, true) => bytes.first_chunk::<2>().map(|b| i16::from_le_bytes(*b) as i64 as u64),
            (4, false) => bytes.first_chunk::<4>().map(|b| u64::from(u32::from_le_bytes(*b))),
            (4, true) => bytes.first_chunk::<4>().map(|b| i32::from_le_bytes(*b) as i64 as u64),
            _ => bytes.first_chunk::<8>().map(|b| u64::from_le_bytes(*b)),
        };
        let Some(raw) = raw else { break };
        let target = match base {
            Some(base) => base.wrapping_add(raw.wrapping_shl(scale.into())),
            // An address the file holds is one of the file, before it is loaded.
            None => raw.wrapping_add(image.bias),
        };
        if target & 3 != 0 || !image.in_exec(target) {
            break;
        }
        found.push(target);
    }
    let base = base.filter(|&base| image.in_exec(base));
    (found.len() >= 2).then_some(Table { targets: found, base, resolved: true })
}
