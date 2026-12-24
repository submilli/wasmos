//! Regions: hot pieces of the code a program wrote into executable memory, translated while
//! it runs (`docs/arch.md` §8.13, §8.16).
//!
//! The interpreter (`wasmos-aarch64`) runs such code and counts where the time goes. When a
//! block has run long enough, the VM layer asks this module for the *region* around it: the
//! blocks that can be reached from it without leaving through a register, up to a size limit.
//! A region is compiled like a function of an executable, by the same lowering, with two
//! differences:
//!
//! - **The registers are the interpreter's.** A region is a function `(hart, pc) -> pc`. Its
//!   first parameter is the address of the hart the interpreter was running (`Cpu`), and it
//!   loads and stores the registers there. So the interpreter and translated code hand over to
//!   each other at any block with nothing to convert.
//! - **It calls nothing but the next region.** Where a region ends, every register is stored
//!   and it goes on, by a tail call through a table of regions, in the region that starts at
//!   the address it ended at. Where none does, the address comes back to the loop that also
//!   runs the interpreter: a system call, a call to WebAssembly, an instruction this module
//!   leaves to the interpreter, code that is not hot. That loop handles each exactly as it
//!   does when the interpreter stops for it.
//!
//! A load or store that faults traps, as in any compiled code. Before each one the region has
//! stored the registers it changed since the last access, and the module's address map records
//! the instruction's index in [`Region::pcs`], so on a trap the hart is what the interpreter
//! would have before that instruction: the caller runs that one instruction on the
//! interpreter, which reports the fault with everything a signal handler may look at.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use wasm_encoder::{
    CodeSection, ExportKind, ExportSection, Function as Body, FunctionSection, ImportSection, Instruction,
    MemoryType, Module, RefType, TableSection, TableType, TypeSection, ValType,
};
use wasmos_aarch64::decode::sysreg::{self, SysReg};
use wasmos_aarch64::HartLayout;
use wasmtime_environ::{DefinedFuncIndex, WasmResult};
use wasmtime_internal_cranelift::{ForeignCode, ForeignCx, ForeignFunctionSource, ForeignMachineCode, ForeignMachineCx};

use crate::decode::{self, Inst, Op, INST_BYTES};
use crate::lower;
use crate::program::{classify, Block, Function, Term};

/// What a region returns instead of an address when it stopped with the address to continue
/// at in the hart's `pc`: the engine's preemption check found a signal poll requested, or a
/// `br`, `blr` or `ret` went to this very value, which is no instruction's address.
pub const POLL: u64 = u64::MAX;

/// Base source-location offset for a region's address map (above the envelope's length, so
/// the engine's `offset - code_section_offset` never underflows). Instruction `i` of
/// [`Region::pcs`] has location `SRCLOC_BASE + 1 + i`.
pub const SRCLOC_BASE: u32 = 0x1000;

/// The name a region's function is exported under.
pub const EXPORT: &str = "region";

/// The import a region takes its memory from: the process's.
pub const MEMORY_IMPORT: (&str, &str) = ("submilli", "memory");

/// The import a region takes the table of regions from: [`Target::table_slots`] function
/// references of the type of a region, all of them set. Where a region ends at an address,
/// it goes on in what slot [`slot`] of that address holds. A region called with an address
/// that is not one of its entries returns it, having run nothing, so what a slot holds only
/// has to be right when it can be, and the function that returns its second argument is
/// right for every slot.
pub const TABLE_IMPORT: (&str, &str) = ("submilli", "regions");

/// The slot of the table of regions that stands for `pc`, in a table of `slots` (a power of
/// two).
pub const fn slot(pc: u64, slots: u32) -> u32 {
    let word = pc >> 2;
    ((word ^ (word >> 16)) & (slots as u64).saturating_sub(1)) as u32
}

/// The export of the [`linkage`] module that is the table of regions.
pub const LINKAGE_TABLE: &str = "regions";
/// The export of the [`linkage`] module that is the function for a slot no region has.
pub const LINKAGE_MISS: &str = "miss";

/// A WebAssembly module that defines what the regions of one process share: the table of
/// regions, of `slots` function references, exported as [`LINKAGE_TABLE`], and the function
/// for a slot no region has, which returns the address it was called with, exported as
/// [`LINKAGE_MISS`]. The table starts out empty: every slot is to be set to that function
/// before a region runs.
pub fn linkage(slots: u32) -> Vec<u8> {
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64, ValType::I64], [ValType::I64]);
    let mut functions = FunctionSection::new();
    functions.function(0);
    let mut tables = TableSection::new();
    tables.table(regions_table(slots));
    let mut exports = ExportSection::new();
    exports.export(LINKAGE_TABLE, ExportKind::Table, 0);
    exports.export(LINKAGE_MISS, ExportKind::Func, 0);
    let mut code = CodeSection::new();
    let mut miss = Body::new([]);
    miss.instruction(&Instruction::LocalGet(1)).instruction(&Instruction::End);
    code.function(&miss);
    let mut module = Module::new();
    module.section(&types).section(&functions).section(&tables).section(&exports).section(&code);
    module.finish()
}

const fn regions_table(slots: u32) -> TableType {
    TableType {
        element_type: RefType::FUNCREF,
        table64: false,
        minimum: slots as u64,
        maximum: Some(slots as u64),
        shared: false,
    }
}

/// A piece of generated code to translate as one function.
#[derive(Clone, Debug)]
pub struct Region {
    /// The address the region was found from, and its main entry.
    pub head: u64,
    /// The addresses it can be entered at from outside: `head`, and where each call it makes
    /// returns to.
    pub entries: Vec<u64>,
    /// `Some(head)` when a `blr` in the region tests for `head` and stays in it.
    pub local_call: Option<u64>,
    /// The return addresses a `ret` in the region tests for and stays in it.
    pub local_returns: Vec<u64>,
    /// The bytes its instructions were decoded from, as `[start, end)` ranges in address order.
    /// The translation is of these bytes and no others.
    pub spans: Vec<(u64, u64)>,
    /// How many instructions it has.
    pub insts: usize,
    /// Instruction addresses in lowering order: what a source location names.
    pub pcs: Vec<u64>,
    /// Whether this region includes instructions that only native arm64 own code can run
    /// (such as Advanced SIMD or CRC32 that `lower::on_executor` rejects for Cranelift).
    pub native_only: bool,
    pub(crate) func: Function,
    pub(crate) blocks: Vec<Block>,
}

/// Whether a region can contain `inst`. The others end a block before them, and the
/// interpreter runs them: what needs the kernel (`svc`), what stops (`brk`, an illegal
/// instruction), what says that code changed (`ic ivau`), the exclusive loads and stores,
/// whose reservation the interpreter keeps in its own form, the counters, which read the
/// clock, and the instructions translated code runs on the reference executor (CRC32,
/// Advanced SIMD and a few rare floating-point conversions: `lower::on_executor`).
pub fn translates(inst: &Inst) -> bool {
    if lower::on_executor(inst) {
        return false;
    }
    translates_native(inst)
}

/// Whether a native arm64 own-code region can contain `inst` (`docs/arch.md` §8.16, §8.17).
/// Includes Advanced SIMD, CRC32, and all scalar floating-point instructions that Cranelift
/// regions leave to the interpreter (`lower::on_executor`). Assumes Armv8.1 LSE atomics; use
/// [`translates_native_with`] to check for a host without LSE.
pub fn translates_native(inst: &Inst) -> bool {
    translates_native_with(inst, true)
}

/// [`translates_native`], parameterized by whether the host supports Armv8.1 LSE atomics.
pub fn translates_native_with(inst: &Inst, lse: bool) -> bool {
    use Op::*;
    match inst.op {
        Svc | Brk | Illegal | IcIvau | Ldxr | Stxr | Ldxp | Stxp | Clrex => false,
        Cas | Casp | Swp | Ldadd | Ldclr | Ldeor | Ldset | Ldsmax | Ldsmin | Ldumax | Ldumin => lse,
        Msr => matches!(inst.imm, SysReg::NZCV | SysReg::FPCR | SysReg::FPSR | SysReg::TPIDR_EL0),
        Mrs => {
            matches!(inst.imm, SysReg::NZCV | SysReg::FPCR | SysReg::FPSR | SysReg::TPIDR_EL0)
                || sysreg::constant(inst.imm).is_some()
        }
        _ => true,
    }
}

/// Reads and decodes the instruction at `pc`, if it is one a region can contain.
fn fetch(read: &mut dyn FnMut(u64, &mut [u8]) -> bool, pc: u64, native_lse: Option<bool>) -> Option<Inst> {
    let mut bytes = [0_u8; 4];
    if pc & 3 != 0 || !read(pc, &mut bytes) {
        return None;
    }
    decode::decode(&bytes).filter(|inst| match native_lse {
        Some(lse) => translates_native_with(inst, lse),
        None => translates(inst),
    })
}

/// How `inst` ends a block of a region. Nothing is called from a region: a `bl` is a jump
/// that also writes the link register (`lower::control`), and a `blr`, a `br` and a `ret`
/// leave with the address in their register, unless that is one the region tests for.
fn term(pc: u64, inst: &Inst) -> Term {
    match classify(pc, inst) {
        Term::Call { target: Some(target), .. } => Term::Jump { target },
        other => other,
    }
}

/// Finds the region around `head`: the blocks reached from it by falling through, by branches
/// and by direct jumps, nearest first, until they hold `max_insts` instructions.
/// `read` fills a buffer with instruction bytes, or returns `false` where there are none to
/// execute.
///
/// The address a call returns to is followed too, and is an entry. `None` when the instruction at
/// `head` is not one a region can contain.
pub fn discover(head: u64, max_insts: usize, read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<Region> {
    discover_for(head, max_insts, None, read)
}

/// [`discover`], with `native` enabling instructions that run as arm64 own code
/// ([`translates_native`]).
pub fn discover_with(
    head: u64,
    max_insts: usize,
    native: bool,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<Region> {
    discover_for(head, max_insts, native.then_some(true), read)
}

/// [`discover`], for arm64 own-code regions on a host with or without Armv8.1 LSE atomics
/// ([`translates_native_with`]).
pub fn discover_native(
    head: u64,
    max_insts: usize,
    lse: bool,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<Region> {
    discover_for(head, max_insts, Some(lse), read)
}

fn discover_for(
    head: u64,
    max_insts: usize,
    native_lse: Option<bool>,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<Region> {
    let mut insts: BTreeMap<u64, Inst> = BTreeMap::new();
    let mut leaders = BTreeSet::from([head]);
    let mut returns = BTreeSet::new();
    let mut calls: Vec<(u64, u64)> = Vec::new();
    let mut work = VecDeque::from([head]);
    while let Some(start) = work.pop_front() {
        let mut pc = start;
        let mut ended = false;
        while insts.len() < max_insts && !insts.contains_key(&pc) {
            let Some(inst) = fetch(read, pc, native_lse) else { break };
            insts.insert(pc, inst);
            let mut follow = |addr: u64| {
                if leaders.insert(addr) {
                    work.push_back(addr);
                }
            };
            match classify(pc, &inst) {
                Term::Fall { next } => {
                    pc = next;
                    continue;
                }
                Term::Branch { taken, fall } => {
                    follow(taken);
                    follow(fall);
                }
                Term::Jump { target } => follow(target),
                Term::Call { target, ret } => {
                    // Not followed into its callee, which is a region of its own when it is
                    // hot.
                    if let Some(callee) = target {
                        calls.push((callee, ret));
                    }
                    returns.insert(ret);
                    follow(ret);
                }
                Term::Ret | Term::IndirectJump | Term::Svc { .. } | Term::Trap => {}
            }
            ended = true;
            break;
        }
        // Where a walk ran into instructions another walk decoded, a block starts.
        if !ended {
            leaders.insert(pc);
        }
    }

    // A callee that is in the region anyway starts a block.
    leaders.extend(calls.iter().map(|&(callee, _)| callee).filter(|callee| insts.contains_key(callee)));

    let mut blocks: Vec<Block> = Vec::new();
    // Where the previous instruction continues, if it continues its block.
    let mut expected = None;
    for (&pc, inst) in &insts {
        if expected != Some(pc) || leaders.contains(&pc) {
            blocks.push(Block { start: pc, insts: Vec::new(), term: Term::Fall { next: pc }, loop_header: false });
        }
        let Some(block) = blocks.last_mut() else { continue };
        let term = term(pc, inst);
        block.insts.push((pc, *inst));
        block.term = term;
        expected = match term {
            Term::Fall { next } => Some(next),
            _ => None,
        };
    }

    let starts: BTreeSet<u64> = blocks.iter().map(|block| block.start).collect();
    if !starts.contains(&head) {
        return None;
    }
    let entries: Vec<u64> =
        std::iter::once(head).chain(returns.into_iter().filter(|ret| *ret != head && starts.contains(ret))).collect();
    // With a few call sites, a `blr` is taken to be a call of the region's own function and a
    // `ret` a return to one of them, and each tests for that before it leaves. With many,
    // only the returns of calls whose callee is in the region are tested for.
    let few = (2..=5).contains(&entries.len());
    let local_call = few.then_some(head);
    let local_returns: Vec<u64> = if few {
        entries.get(1..).unwrap_or_default().to_vec()
    } else {
        let returns: BTreeSet<u64> = calls
            .into_iter()
            .filter(|(callee, ret)| starts.contains(callee) && starts.contains(ret))
            .map(|(_, ret)| ret)
            .collect();
        returns.into_iter().take(MAX_LOCAL_RETURNS).collect()
    };

    // A cycle has an edge that goes back in address order, so a preemption check at each
    // target of one covers every cycle.
    let mut headers = BTreeSet::new();
    for block in &blocks {
        let Some(&(last, _)) = block.insts.last() else { continue };
        let mut back = |target: u64| {
            if target <= last && starts.contains(&target) {
                headers.insert(target);
            }
        };
        match block.term {
            Term::Branch { taken, .. } => back(taken),
            Term::Jump { target } => back(target),
            Term::Call { target: None, .. } => {
                if let Some(callee) = local_call {
                    back(callee);
                }
            }
            Term::Ret => local_returns.iter().for_each(|&ret| back(ret)),
            _ => {}
        }
    }
    for block in &mut blocks {
        block.loop_header = headers.contains(&block.start);
    }

    let mut spans: Vec<(u64, u64)> = Vec::new();
    for block in &blocks {
        let end = block.insts.last().map_or(block.start, |&(pc, _)| pc.wrapping_add(INST_BYTES));
        match spans.last_mut() {
            Some(span) if span.1 >= block.start => span.1 = span.1.max(end),
            _ => spans.push((block.start, end)),
        }
    }
    let start = spans.first().map_or(head, |span| span.0);
    let end = spans.last().map_or(head, |span| span.1);
    let pcs = blocks.iter().flat_map(|b| b.insts.iter().map(|&(pc, _)| pc)).collect();
    let native_only = insts.values().any(lower::on_executor);
    Some(Region {
        head,
        entries,
        local_call,
        local_returns,
        spans,
        insts: insts.len(),
        pcs,
        native_only,
        func: Function { start, end, name: format!("region_{head:x}") },
        blocks,
    })
}

/// The most return addresses a `ret` tests for: each is a comparison on the way out.
const MAX_LOCAL_RETURNS: usize = 8;

/// A region, ready for the engine to compile.
pub struct Translation {
    /// A WebAssembly module with one function of type `(i64, i64) -> i64`, exported as
    /// [`EXPORT`], whose body is a placeholder, and the imports of a memory
    /// ([`MEMORY_IMPORT`]) and of the table of regions ([`TABLE_IMPORT`]).
    pub envelope: Vec<u8>,
    /// What `CodeBuilder::compile_module_with_foreign_code` takes: the function's body.
    pub code: Box<dyn std::any::Any + Send + Sync>,
}

/// What the generated code depends on besides the region's bytes.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    /// Where the registers are in the hart a region is given.
    pub hart: HartLayout,
    /// Whether the memory the region is given is a shared one.
    pub shared_memory: bool,
    /// The size of the table of regions it is given: a power of two.
    pub table_slots: u32,
}

struct RegionCode {
    region: Region,
    target: Target,
    native: bool,
}

impl ForeignFunctionSource for RegionCode {
    fn translate(&self, _index: DefinedFuncIndex, cx: &mut ForeignCx<'_, '_, '_>) -> WasmResult<()> {
        lower::region_function(cx, &self.region, &self.target)
    }

    fn machine_code(&self, _index: DefinedFuncIndex, cx: &ForeignMachineCx<'_>) -> WasmResult<Option<ForeignMachineCode>> {
        if !self.native {
            return Ok(None);
        }
        crate::machine::region_body(&self.region, &self.target, cx)
    }

    /// A region has no `__submilli_signal_poll` to call: it returns [`POLL`] to whoever
    /// called it, which delivers the signal as it does for the interpreter.
    fn takes_signal_poll(&self, _index: DefinedFuncIndex) -> bool {
        true
    }

    fn srcloc_range(&self, _index: DefinedFuncIndex) -> Option<(u32, u32)> {
        let end =
            SRCLOC_BASE.saturating_add(1).saturating_add(u32::try_from(self.region.pcs.len()).unwrap_or(0));
        Some((SRCLOC_BASE, end))
    }
}

/// Describes `region` to the engine. No native code is generated here.
pub fn translate(region: Region, target: Target) -> Translation {
    translate_with(region, target, false)
}

/// [`translate`], with `native` requesting arm64 own code (`docs/arch.md` §8.16, §8.17).
pub fn translate_with(region: Region, target: Target, native: bool) -> Translation {
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64, ValType::I64], [ValType::I64]);
    let mut imports = ImportSection::new();
    imports.import(
        MEMORY_IMPORT.0,
        MEMORY_IMPORT.1,
        MemoryType { minimum: 0, maximum: None, memory64: true, shared: target.shared_memory, page_size_log2: None },
    );
    imports.import(TABLE_IMPORT.0, TABLE_IMPORT.1, regions_table(target.table_slots));
    let mut functions = FunctionSection::new();
    functions.function(0);
    let mut exports = ExportSection::new();
    exports.export(EXPORT, ExportKind::Func, 0);
    let mut code = CodeSection::new();
    let mut placeholder = Body::new([]);
    placeholder.instruction(&Instruction::Unreachable).instruction(&Instruction::End);
    code.function(&placeholder);

    let mut module = Module::new();
    module.section(&types).section(&imports).section(&functions).section(&exports).section(&code);
    let code = RegionCode { region, target, native };
    Translation { envelope: module.finish(), code: Box::new(ForeignCode(Arc::new(code))) }
}

#[cfg(test)]
mod tests;
