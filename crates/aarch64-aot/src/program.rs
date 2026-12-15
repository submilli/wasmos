//! Splits an image's code into functions and each function into basic blocks.
//!
//! A function here is what the original binary calls a function: the bytes from one function
//! start up to the next. Starts come from the symbol tables, the ELF entry point, the file's
//! unwind index and every direct call target, so a stripped binary still splits where its own
//! calls land.

use std::collections::{BTreeMap, BTreeSet};

use crate::decode::{self, Inst, Op};
use crate::elf::Image;
use crate::jumptable;
use crate::Error;

/// Most functions of an executable, enter-anywhere copies included. The engine's parser
/// allows a module a million functions; the rest is room for the imports, of which there are
/// fewer than system calls, and the module's own functions.
pub const MAX_FUNCTIONS: usize = 1_000_000 - 4096;

/// How many instructions before a `br` are examined for a jump-table load.
const JUMP_TABLE_WINDOW: usize = 16;

#[derive(Clone, Debug)]
pub struct Function {
    pub start: u64,
    pub end: u64,
    pub name: String,
}

pub struct Program {
    pub image: Image,
    /// Sorted by `start`; ranges are disjoint.
    pub functions: Vec<Function>,
    /// Addresses some other function jumps or branches to directly, or that appear in the
    /// image's data as a code pointer. A function makes each one it contains an entry point.
    pub extra_leaders: BTreeSet<u64>,
    /// Functions (by index) with an indirect jump no jump table explains. Such a jump may land
    /// on any instruction, so each of these also gets a copy in which every instruction is an
    /// entry point; the ordinary copy hands over to it when it is entered somewhere unexpected.
    pub twins: Vec<usize>,
    /// `br` instructions whose targets were read from a jump table.
    resolved_jumps: BTreeSet<u64>,
}

/// How a basic block ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Term {
    /// Runs into the instruction at `next` (the next block, or past the function's end).
    Fall { next: u64 },
    /// Conditional branch; the last instruction is the branch.
    Branch { taken: u64, fall: u64 },
    /// `b`.
    Jump { target: u64 },
    /// `bl` or `blr`. `target` is `None` for an indirect call. `ret` is the return address.
    Call { target: Option<u64>, ret: u64 },
    /// `ret`.
    Ret,
    /// `br`.
    IndirectJump,
    Svc { next: u64 },
    /// `brk` or an instruction the decoder does not know.
    Trap,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub start: u64,
    /// Instructions with their addresses, the terminator last (absent for `Term::Fall`).
    pub insts: Vec<(u64, Inst)>,
    pub term: Term,
    /// Target of a backward branch: gets the engine's preemption check.
    pub loop_header: bool,
}

impl Program {
    pub fn new(image: Image) -> Result<Self, Error> {
        let too_many = || Error::Unsupported("more functions than a module can have");
        let mut starts: BTreeMap<u64, Option<String>> = BTreeMap::new();
        // An instruction is at a multiple of four; a symbol elsewhere names data.
        for sym in image.symbols.iter().filter(|sym| sym.addr & 3 == 0) {
            // Sorted so the preferred name for an address comes first.
            starts.entry(sym.addr).or_insert_with(|| Some(sym.name.clone()));
        }
        if image.in_exec(image.entry) && image.entry & 3 == 0 {
            starts.entry(image.entry).or_insert(None);
        }
        for &(start, _) in &image.exec_ranges {
            starts.entry(start).or_insert(None);
        }
        for &start in &image.starts {
            starts.entry(start).or_insert(None);
        }

        // One linear sweep finds direct call targets (more function starts) and every direct
        // jump or branch target (candidate cross-function entry points).
        let mut direct_targets = BTreeSet::new();
        let mut table_targets = BTreeSet::new();
        let mut resolved_jumps = BTreeSet::new();
        let mut guessed = BTreeSet::new();
        // Addresses a jump table's entries are relative to: labels inside a function.
        let mut table_bases = BTreeSet::new();
        for &(range_start, range_end) in &image.exec_ranges {
            let mut pc = range_start;
            let mut prev: Option<(u64, Inst)> = None;
            let mut window: Vec<(u64, Inst)> = Vec::new();
            while pc < range_end {
                let Some(inst) = image.bytes_at(pc).and_then(decode::decode) else { break };
                // Before anything is built per function: a file can be all function starts.
                if starts.len() > MAX_FUNCTIONS {
                    return Err(too_many());
                }
                let target = pc.wrapping_add(inst.imm as u64);
                match inst.op {
                    Op::Bl => {
                        if image.in_exec(target) {
                            starts.entry(target).or_insert(None);
                        }
                    }
                    Op::B | Op::Bcond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz => {
                        direct_targets.insert((pc, target));
                    }
                    Op::Br => {
                        if let Some(table) = jumptable::targets(&window, &inst, &image) {
                            table_targets.extend(table.targets);
                            table_bases.extend(table.base);
                            if table.resolved {
                                resolved_jumps.insert(pc);
                            }
                        }
                    }
                    // The address of code taken as a value (`adr`, `adrp` + `add`): a function
                    // whose address is passed around. Or a number that only looks like one,
                    // or a label a jump table counts from, which is told apart below.
                    Op::Adr | Op::Add => {
                        if let Some(value) = materialized(pc, prev, &inst) {
                            if value & 3 == 0 && image.in_exec(value) {
                                guessed.insert(value);
                            }
                        }
                    }
                    _ => {}
                }
                prev = Some((pc, inst));
                if window.len() == JUMP_TABLE_WINDOW {
                    window.remove(0);
                }
                window.push((pc, inst));
                pc = pc.saturating_add(decode::INST_BYTES);
            }
        }

        // Starting a function at an instruction is always sound: a wrong guess only splits one
        // function in two. A jump table's base is kept inside its function, where the jump
        // through the table can reach its targets directly; it becomes an entry point.
        // A start that is only a guess is remembered as one (see the twins below).
        let mut weak = BTreeSet::new();
        for &start in guessed.difference(&table_bases) {
            if let std::collections::btree_map::Entry::Vacant(slot) = starts.entry(start) {
                slot.insert(None);
                weak.insert(start);
            }
        }
        table_targets.extend(table_bases);
        if starts.len() > MAX_FUNCTIONS {
            return Err(too_many());
        }
        let mut functions = Vec::with_capacity(starts.len());
        let mut bounds = starts.iter().peekable();
        while let Some((&start, name)) = bounds.next() {
            let range_end = image
                .exec_ranges
                .iter()
                .find(|&&(s, e)| start >= s && start < e)
                .map_or(start, |r| r.1);
            let end = bounds.peek().map_or(range_end, |&(&next, _)| next.min(range_end));
            if end > start {
                let name = name.clone().unwrap_or_else(|| format!("sub_{start:x}"));
                functions.push(Function { start, end, name });
            }
        }

        let mut program =
            Self { image, functions, extra_leaders: BTreeSet::new(), twins: Vec::new(), resolved_jumps };
        let mut extra = table_targets;
        for (from, target) in direct_targets {
            let to = program.function_containing(target);
            if to.is_some() && to != program.function_containing(from) && program.function_at(target).is_none() {
                extra.insert(target);
            }
        }
        program.scan_code_pointers(&mut extra);
        program.after_leading_nops(&mut extra);
        program.extra_leaders = extra;
        // A function with a jump this file cannot explain can be entered anywhere. So can what
        // follows it, if that only starts where a number looked like the address of code:
        // the two may be one function, and the jump's targets on both sides of the guess.
        let mut after_twin = None;
        for index in 0..program.functions.len() {
            let Some(function) = program.functions.get(index) else { break };
            let (start, end) = (function.start, function.end);
            let unexplained = program.blocks(index, false).iter().any(|block| {
                matches!(block.term, Term::IndirectJump)
                    && block.insts.last().is_none_or(|&(pc, _)| !program.resolved_jumps.contains(&pc))
            });
            if unexplained || (after_twin == Some(start) && weak.contains(&start)) {
                program.twins.push(index);
                after_twin = Some(end);
            }
        }
        if program.functions.len().saturating_add(program.twins.len()) > MAX_FUNCTIONS {
            return Err(too_many());
        }
        Ok(program)
    }

    /// Records every value in the image's data that looks like a pointer into code: jump-table
    /// entries, function pointers, saved return addresses in tables. A false positive only
    /// costs an extra entry point.
    fn scan_code_pointers(&self, out: &mut BTreeSet<u64>) {
        let (text_start, text_end) = self.image.text_span();
        let mut consider = |value: u64| {
            if value >= text_start && value < text_end && value & 3 == 0 && self.image.in_exec(value) {
                out.insert(value);
            }
        };
        // What the file's relocations put in its data: in a position-independent file the data
        // itself may hold nothing until it is relocated (`elf::hints`).
        self.image.code_pointers.iter().copied().for_each(&mut consider);
        for seg in &self.image.segments {
            // Code is not data; skipping it avoids reading instruction bits as pointers.
            let mut addr = seg.vaddr;
            for word in seg.data.as_chunks::<4>().0 {
                if !self.image.in_exec(addr) {
                    consider(u64::from(u32::from_le_bytes(*word)));
                }
                addr = addr.wrapping_add(4);
            }
            let mut addr = seg.vaddr;
            for word in seg.data.as_chunks::<8>().0 {
                if !self.image.in_exec(addr) {
                    consider(u64::from_le_bytes(*word));
                }
                addr = addr.wrapping_add(8);
            }
        }
    }

    /// Records the instruction after a `nop` that starts a function, or that starts code
    /// whose address the program takes. That is where the Go runtime sends every goroutine
    /// when its function returns: the return address it gives one is `runtime.goexit + 4`,
    /// computed at run time, and `goexit` begins with an instruction that does nothing so
    /// that the one before that address is still in `goexit` for tracebacks
    /// (`runtime/asm_arm64.s`). In a stripped executable `goexit` is no symbol, only an
    /// address in data. Other code that starts with a `nop` (patchable function entries)
    /// only gets one more entry point.
    fn after_leading_nops(&self, out: &mut BTreeSet<u64>) {
        let taken: Vec<u64> = out.iter().copied().collect();
        for start in self.functions.iter().map(|func| func.start).chain(taken) {
            let Some(first) = self.image.bytes_at(start).and_then(decode::decode) else { continue };
            // `nop`, or a register moved to itself.
            let same = first.op == Op::Orr && first.rn == decode::ZR && first.rd == first.rm
                && first.mode == decode::Mode::Shifted && first.amount == 0 && first.sf;
            let next = start.saturating_add(decode::INST_BYTES);
            let inside = self.function_containing(start).and_then(|f| self.functions.get(f)).is_some_and(|f| next < f.end);
            if (first.op == Op::Nop || same) && inside {
                out.insert(next);
            }
        }
    }

    /// Index of the function starting exactly at `addr`.
    pub fn function_at(&self, addr: u64) -> Option<usize> {
        self.functions.binary_search_by_key(&addr, |f| f.start).ok()
    }

    /// Index of the function whose range contains `addr`.
    pub fn function_containing(&self, addr: u64) -> Option<usize> {
        let idx = self.functions.partition_point(|f| f.start <= addr).checked_sub(1)?;
        (addr < self.functions.get(idx)?.end).then_some(idx)
    }

    /// The syscall number each `svc` passes, where it is known: the last write to `x8` in the
    /// block the `svc` ends loads a constant. `None` for an `svc` whose number is computed
    /// (libc's `syscall()` and its cancellation-point wrapper take it as an argument).
    ///
    /// The constant is what straight-line code leaves in `x8`. An `svc` is also an entry point
    /// of its function (a call that a signal interrupted is restarted there, `docs/abi.md`
    /// §18.6), so generated code compares `x8` with it before relying on it.
    pub fn syscall_sites(&self) -> BTreeMap<u64, Option<u32>> {
        const X8: u8 = 8;
        let mut sites = BTreeMap::new();
        for index in 0..self.functions.len() {
            for block in self.split(index, false, false) {
                let (Term::Svc { .. }, Some((&(pc, _), before))) = (block.term, block.insts.split_last()) else {
                    continue;
                };
                let number = before
                    .iter()
                    .rev()
                    .find(|(_, inst)| inst.uses_defs().1 & decode::xbit(X8) != 0)
                    .filter(|(_, inst)| inst.op == Op::MovImm)
                    .and_then(|(_, inst)| u32::try_from(inst.imm).ok());
                sites.insert(pc, number);
            }
        }
        sites
    }

    /// Decodes function `index` into basic blocks, sorted by address. With `every_instruction`,
    /// each instruction is a block of its own, so the function can be entered at any of them.
    /// An `svc`, `brk` or illegal instruction always starts a block: a restarted system call or
    /// a handler that returns without advancing `pc` (e.g. `SA_RESETHAND`) re-enters there.
    pub fn blocks(&self, index: usize, every_instruction: bool) -> Vec<Block> {
        self.split(index, every_instruction, true)
    }

    fn split(&self, index: usize, every_instruction: bool, at_svcs: bool) -> Vec<Block> {
        let Some(func) = self.functions.get(index) else { return Vec::new() };
        let mut insts = Vec::new();
        let mut pc = func.start;
        while pc < func.end {
            // Bytes the file does not have trap if reached.
            let inst = self.image.bytes_at(pc).and_then(decode::decode).unwrap_or(decode::decode_word(0));
            insts.push((pc, inst));
            pc = pc.saturating_add(decode::INST_BYTES);
        }
        let inside = |addr: u64| addr >= func.start && addr < func.end && addr & 3 == 0;

        let mut leaders = BTreeSet::from([func.start]);
        let mut loop_headers = BTreeSet::new();
        for &(pc, inst) in &insts {
            let next = pc.saturating_add(decode::INST_BYTES);
            if at_svcs && matches!(inst.op, Op::Svc | Op::Brk | Op::Illegal) {
                leaders.insert(pc);
            }
            match classify(pc, &inst) {
                Term::Fall { .. } => continue,
                Term::Branch { taken: target, .. } | Term::Jump { target } if inside(target) => {
                    leaders.insert(target);
                    if target <= pc {
                        loop_headers.insert(target);
                    }
                }
                _ => {}
            }
            if next < func.end {
                leaders.insert(next);
            }
        }
        for &addr in self.extra_leaders.range(func.start..func.end) {
            if inside(addr) {
                leaders.insert(addr);
            }
        }
        if every_instruction {
            leaders.extend(insts.iter().map(|&(pc, _)| pc));
        }

        let mut blocks: Vec<Block> = Vec::with_capacity(leaders.len());
        for (pc, inst) in insts {
            if leaders.contains(&pc) {
                blocks.push(Block {
                    start: pc,
                    insts: Vec::new(),
                    term: Term::Fall { next: pc },
                    loop_header: loop_headers.contains(&pc),
                });
            }
            // The function's first instruction is a leader, so there is always a block.
            if let Some(block) = blocks.last_mut() {
                block.insts.push((pc, inst));
                block.term = classify(pc, &inst);
            }
        }
        blocks
    }
}

/// The address a sequence leaves in a register: an `adr`, or an `adrp` at `prev` followed by
/// an `add` of an immediate to the same register.
fn materialized(pc: u64, prev: Option<(u64, Inst)>, inst: &Inst) -> Option<u64> {
    if inst.op == Op::Adr {
        return Some(pc.wrapping_add(inst.imm as u64));
    }
    let (prev_pc, prev) = prev?;
    let pair = prev.op == Op::Adrp && inst.mode == decode::Mode::Imm && prev.rd == inst.rn && prev.rd != decode::ZR;
    pair.then(|| (prev_pc & !0xfff).wrapping_add(prev.imm as u64).wrapping_add(inst.imm as u64))
}

/// The way `inst` at `pc` ends a block; `Term::Fall` if it does not.
pub(crate) fn classify(pc: u64, inst: &Inst) -> Term {
    let next = pc.saturating_add(decode::INST_BYTES);
    let target = pc.wrapping_add(inst.imm as u64);
    match inst.op {
        Op::Bcond | Op::Cbz | Op::Cbnz | Op::Tbz | Op::Tbnz => Term::Branch { taken: target, fall: next },
        Op::B => Term::Jump { target },
        Op::Bl => Term::Call { target: Some(target), ret: next },
        Op::Blr => Term::Call { target: None, ret: next },
        Op::Ret => Term::Ret,
        Op::Br => Term::IndirectJump,
        Op::Svc => Term::Svc { next },
        Op::Brk | Op::Illegal => Term::Trap,
        _ => Term::Fall { next },
    }
}
