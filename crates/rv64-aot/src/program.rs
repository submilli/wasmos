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

/// How many instructions before a `jr` are examined for a jump-table load.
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
    /// `jr` instructions whose targets were read from a jump table.
    resolved_jumps: BTreeSet<u64>,
}

/// Link registers: `ra` and the alternate link register `t0`.
pub const fn is_link(reg: u8) -> bool {
    reg == 1 || reg == 5
}

/// How a basic block ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Term {
    /// Runs into the instruction at `next` (the next block, or past the function's end).
    Fall { next: u64 },
    /// Conditional branch; the last instruction is the branch.
    Branch { taken: u64, fall: u64 },
    /// `jal` that is not a call. `link` is the register that receives the return address
    /// (0 for none).
    Jump { target: u64, link: u8 },
    /// `jal`/`jalr` whose destination register is a link register. `target` is `None` for an
    /// indirect call. `ret` is the return address.
    Call { target: Option<u64>, ret: u64 },
    /// `jalr x0, link-register`: a return.
    Ret,
    /// Any other `jalr`.
    IndirectJump { link: u8 },
    Ecall { next: u64 },
    /// `ebreak` or an instruction outside RV64GC.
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
        for sym in &image.symbols {
            // Sorted so the preferred name for an address comes first.
            starts.entry(sym.addr).or_insert_with(|| Some(sym.name.clone()));
        }
        if image.in_exec(image.entry) {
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
                    Op::Jal if is_link(inst.rd) => {
                        if image.in_exec(target) {
                            starts.entry(target).or_insert(None);
                        }
                    }
                    Op::Jal | Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu => {
                        direct_targets.insert((pc, target));
                    }
                    Op::Jalr => match pair_target(prev, &inst) {
                        Some(target) if is_link(inst.rd) && image.in_exec(target) => {
                            starts.entry(target).or_insert(None);
                        }
                        Some(target) => drop(direct_targets.insert((pc, target))),
                        None if inst.rd == 0 && !is_link(inst.rs1) => {
                            if let Some(targets) = jumptable::targets(&window, &inst, &image) {
                                table_targets.extend(targets);
                                resolved_jumps.insert(pc);
                            }
                        }
                        None => {}
                    },
                    // The address of code taken as a value (`la`, `lui`+`addi`): a function whose
                    // address is passed around. Or a number that only looks like one, which is
                    // why it is a guess until the sweep has shown an instruction there.
                    Op::Addi => {
                        if let Some(value) = materialized(prev, &inst) {
                            if value & 1 == 0 && image.in_exec(value) {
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
                pc = pc.saturating_add(u64::from(inst.len));
            }
        }

        // Starting a function where an instruction starts is always sound: a wrong guess only
        // splits one function in two. One inside an instruction would cut that instruction off.
        for start in instruction_starts(&image, &guessed) {
            starts.entry(start).or_insert(None);
        }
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
        program.twins = (0..program.functions.len())
            .filter(|&index| {
                program.blocks(index, false).iter().any(|block| {
                    matches!(block.term, Term::IndirectJump { .. })
                        && block.insts.last().is_none_or(|&(pc, _)| !program.resolved_jumps.contains(&pc))
                })
            })
            .collect();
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
            if value >= text_start && value < text_end && value & 1 == 0 && self.image.in_exec(value) {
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
    /// computed at run time, and `goexit` begins with a `nop` so that the instruction before
    /// that address is still in `goexit` for tracebacks (`runtime/asm_riscv64.s`). In a
    /// stripped executable `goexit` is no symbol, only an address in data. Other code that
    /// starts with a `nop` (patchable function entries) only gets one more entry point.
    fn after_leading_nops(&self, out: &mut BTreeSet<u64>) {
        let taken: Vec<u64> = out.iter().copied().collect();
        for start in self.functions.iter().map(|func| func.start).chain(taken) {
            let Some(first) = self.image.bytes_at(start).and_then(decode::decode) else { continue };
            let nop = first.op == Op::Addi && first.rd == 0 && first.rs1 == 0 && first.imm == 0;
            let next = start.saturating_add(u64::from(first.len));
            let inside = self.function_containing(start).and_then(|f| self.functions.get(f)).is_some_and(|f| next < f.end);
            if nop && inside {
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

    /// The syscall number each `ecall` passes, where it is known: the last write to `a7` in the
    /// block the `ecall` ends loads a constant. `None` for an `ecall` whose number is computed
    /// (libc's `syscall()` and its cancellation-point wrapper take it as an argument).
    ///
    /// The constant is what straight-line code leaves in `a7`. An `ecall` is also an entry point
    /// of its function (a call that a signal interrupted is restarted there, `docs/abi.md`
    /// §16.6), so generated code compares `a7` with it before relying on it.
    pub fn syscall_sites(&self) -> BTreeMap<u64, Option<u32>> {
        const A7: u8 = 17;
        let mut sites = BTreeMap::new();
        for index in 0..self.functions.len() {
            for block in self.split(index, false, false) {
                let (Term::Ecall { .. }, Some((&(pc, _), before))) = (block.term, block.insts.split_last()) else {
                    continue;
                };
                let number = before
                    .iter()
                    .rev()
                    .find(|(_, inst)| inst.uses_defs().1 & decode::xbit(A7) != 0)
                    .filter(|(_, inst)| inst.op == Op::Addi && inst.rs1 == 0)
                    .and_then(|(_, inst)| u32::try_from(inst.imm).ok());
                sites.insert(pc, number);
            }
        }
        sites
    }

    /// Decodes function `index` into basic blocks, sorted by address. With `every_instruction`,
    /// each instruction is a block of its own, so the function can be entered at any of them.
    /// An `ecall` always starts a block: it is where a restarted system call re-enters.
    pub fn blocks(&self, index: usize, every_instruction: bool) -> Vec<Block> {
        self.split(index, every_instruction, true)
    }

    fn split(&self, index: usize, every_instruction: bool, at_ecalls: bool) -> Vec<Block> {
        let Some(func) = self.functions.get(index) else { return Vec::new() };
        let mut insts = Vec::new();
        let mut pc = func.start;
        while pc < func.end {
            let inst = self
                .image
                .bytes_at(pc)
                .and_then(decode::decode)
                .filter(|i| pc.saturating_add(u64::from(i.len)) <= func.end)
                // Bytes that do not decode (or run past the function) trap if reached.
                .unwrap_or(Inst { len: if func.end.saturating_sub(pc) < 2 { 1 } else { 2 }, ..ILLEGAL });
            insts.push((pc, inst));
            pc = pc.saturating_add(u64::from(inst.len));
        }
        let boundaries: BTreeSet<u64> = insts.iter().map(|&(pc, _)| pc).collect();
        let inside = |addr: u64| addr >= func.start && addr < func.end;

        let mut leaders = BTreeSet::from([func.start]);
        let mut loop_headers = BTreeSet::new();
        let mut prev = None;
        for &(pc, inst) in &insts {
            let next = pc.saturating_add(u64::from(inst.len));
            let term = classify(pc, &inst, pair_target(prev, &inst));
            prev = Some((pc, inst));
            if at_ecalls && inst.op == Op::Ecall {
                leaders.insert(pc);
            }
            match term {
                Term::Fall { .. } => continue,
                Term::Branch { taken: target, .. } | Term::Jump { target, .. }
                    if inside(target) && boundaries.contains(&target) =>
                {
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
            if boundaries.contains(&addr) {
                leaders.insert(addr);
            }
        }
        if every_instruction {
            leaders.extend(boundaries.iter().copied());
        }

        let mut blocks: Vec<Block> = Vec::with_capacity(leaders.len());
        let mut prev = None;
        for (pc, inst) in insts {
            if leaders.contains(&pc) {
                blocks.push(Block {
                    start: pc,
                    insts: Vec::new(),
                    term: Term::Fall { next: pc },
                    loop_header: loop_headers.contains(&pc),
                });
                // A `jalr` that can be reached without its `auipc` is an ordinary indirect jump.
                prev = None;
            }
            // The function's first instruction is a leader, so there is always a block.
            if let Some(block) = blocks.last_mut() {
                block.insts.push((pc, inst));
                block.term = classify(pc, &inst, pair_target(prev, &inst));
            }
            prev = Some((pc, inst));
        }
        blocks
    }
}

/// Those of `addrs` at which the sweep of the code finds an instruction.
fn instruction_starts(image: &Image, addrs: &BTreeSet<u64>) -> Vec<u64> {
    let mut found = Vec::new();
    for &(start, end) in image.exec_ranges.iter().filter(|_| !addrs.is_empty()) {
        let mut pc = start;
        while pc < end {
            let Some(inst) = image.bytes_at(pc).and_then(decode::decode) else { break };
            if addrs.contains(&pc) {
                found.push(pc);
            }
            pc = pc.saturating_add(u64::from(inst.len));
        }
    }
    found
}

const ILLEGAL: Inst =
    Inst { op: Op::Illegal, rd: 0, rs1: 0, rs2: 0, rs3: 0, imm: 0, rm: 0, dbl: false, len: 2 };

/// The constant a two-instruction sequence leaves in a register: `auipc`/`lui` at `prev`
/// followed by an `addi` on the same register.
fn materialized(prev: Option<(u64, Inst)>, inst: &Inst) -> Option<u64> {
    let (prev_pc, prev) = prev?;
    if prev.rd == 0 || prev.rd != inst.rs1 {
        return None;
    }
    let high = match prev.op {
        Op::Auipc => prev_pc.wrapping_add(prev.imm as u64),
        Op::Lui => prev.imm as u64,
        _ => return None,
    };
    Some(high.wrapping_add(inst.imm as u64))
}

/// The destination of a `jalr` whose base register the previous instruction set with `auipc`:
/// the `call` and `tail` pseudo-instructions of code linked without relaxation.
pub(crate) fn pair_target(prev: Option<(u64, Inst)>, inst: &Inst) -> Option<u64> {
    pair_target_above(prev, inst, 0)
}

pub(crate) fn pair_target_above(prev: Option<(u64, Inst)>, inst: &Inst, code_base: u64) -> Option<u64> {
    if inst.op != Op::Jalr || !matches!(prev, Some((_, Inst { op: Op::Auipc, .. }))) {
        return None;
    }
    materialized(prev, inst).filter(|&target| target >= code_base).map(|target| target & !1)
}

/// The way `inst` at `pc` ends a block; `Term::Fall` if it does not. `direct` is the
/// destination of a `jalr` when it is known (see `pair_target`).
pub(crate) fn classify(pc: u64, inst: &Inst, direct: Option<u64>) -> Term {
    let next = pc.saturating_add(u64::from(inst.len));
    let target = pc.wrapping_add(inst.imm as u64);
    match inst.op {
        Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu => Term::Branch { taken: target, fall: next },
        Op::Jal if is_link(inst.rd) => Term::Call { target: Some(target), ret: next },
        Op::Jal => Term::Jump { target, link: inst.rd },
        Op::Jalr if is_link(inst.rd) => Term::Call { target: direct, ret: next },
        Op::Jalr => match direct {
            Some(target) => Term::Jump { target, link: inst.rd },
            None if inst.rd == 0 && is_link(inst.rs1) => Term::Ret,
            None => Term::IndirectJump { link: inst.rd },
        },
        Op::Ecall => Term::Ecall { next },
        Op::Ebreak | Op::Illegal => Term::Trap,
        _ => Term::Fall { next },
    }
}
