//! Regions: hot pieces of the code a program wrote into executable memory, translated while
//! it runs (`docs/arch.md` §8.13).
//!
//! The interpreter (`wasmos-rv64`) runs such code and counts where the time goes. When a block
//! has run long enough, the VM layer asks this module for the *region* around it: the blocks
//! that can be reached from it without leaving through a register, up to a size limit. A
//! region is compiled like a function of an executable, by the same lowering, with two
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
//! stored the registers it changed and the address of the instruction, so the hart is what the
//! interpreter would have: the caller runs that one instruction on the interpreter, which
//! reports the fault with everything a signal handler may look at.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use wasm_encoder::{
    CodeSection, ExportKind, ExportSection, Function as Body, FunctionSection, ImportSection, Instruction,
    MemoryType, Module, RefType, TableSection, TableType, TypeSection, ValType,
};
use wasmos_rv64::HartLayout;
use wasmtime_environ::{DefinedFuncIndex, WasmResult};
use wasmtime_internal_cranelift::{ForeignCode, ForeignCx, ForeignFunctionSource};

use crate::decode::{self, Inst, Op};
use crate::lower;
use crate::program::{classify, Block, Function, Term};

/// What a region returns instead of an address when the engine's preemption check found a
/// signal poll requested. The address to continue at is in the hart's `pc`.
///
/// No address a region continues at is odd and this large: a branch target is even, and
/// `jalr` clears the low bit of a target at or above the code base.
pub const POLL: u64 = u64::MAX;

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
    ((pc >> 1) & (slots as u64).saturating_sub(1)) as u32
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
    /// The addresses it can be entered at: `head`, and where each call it makes returns to.
    pub entries: Vec<u64>,
    /// The bytes its instructions were decoded from, as `[start, end)` ranges in address order.
    /// The translation is of these bytes and no others.
    pub spans: Vec<(u64, u64)>,
    /// How many instructions it has.
    pub insts: usize,
    pub(crate) func: Function,
    pub(crate) blocks: Vec<Block>,
}

/// Whether a region can contain `op`. The others end a block before them, and the interpreter
/// runs them: what needs the kernel (`ecall`), what stops (`ebreak`, an illegal instruction),
/// what changes how code is run (`fence.i`), and the atomic, CSR and vector instructions, whose
/// state the interpreter keeps in its own form.
pub const fn translates(op: Op) -> bool {
    use Op::*;
    !matches!(
        op,
        Ecall
            | Ebreak
            | Illegal
            | FenceI
            | Lr
            | Sc
            | AmoSwap
            | AmoAdd
            | AmoXor
            | AmoAnd
            | AmoOr
            | AmoMin
            | AmoMax
            | AmoMinu
            | AmoMaxu
            | Csrrw
            | Csrrs
            | Csrrc
            | Csrrwi
            | Csrrsi
            | Csrrci
            | Vsetvli
            | Vsetivli
            | Vsetvl
            | Vv
            | Vx
            | Vf
            | VtoX
            | VtoF
            | Vload
            | Vstore
    )
}

/// Reads and decodes the instruction at `pc`, the second half only when the first asks for it.
fn fetch(read: &mut dyn FnMut(u64, &mut [u8]) -> bool, pc: u64) -> Option<Inst> {
    let mut bytes = [0_u8; 4];
    let (low, high) = bytes.split_at_mut(2);
    if !read(pc, low) {
        return None;
    }
    if low.first().is_some_and(|byte| byte & 3 == 3) && !read(pc.wrapping_add(2), high) {
        return None;
    }
    decode::decode(&bytes).filter(|inst| translates(inst.op))
}

/// Finds the region around `head`: the blocks reached from it by falling through, by branches
/// and by direct jumps, nearest first, until they hold `max_insts` instructions. `read` fills
/// a buffer with instruction bytes, or returns `false` where there are none to execute.
///
/// A call is not followed into its callee, which is a region of its own when it is hot; the
/// address the call returns to is followed, and is an entry. `None` when the instruction at
/// `head` is not one a region can contain.
pub fn discover(head: u64, max_insts: usize, read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<Region> {
    let mut insts: BTreeMap<u64, Inst> = BTreeMap::new();
    let mut leaders = BTreeSet::from([head]);
    let mut returns = BTreeSet::new();
    let mut work = VecDeque::from([head]);
    while let Some(start) = work.pop_front() {
        let mut pc = start;
        let mut ended = false;
        while insts.len() < max_insts && !insts.contains_key(&pc) {
            let Some(inst) = fetch(read, pc) else { break };
            insts.insert(pc, inst);
            let mut follow = |addr: u64| {
                if leaders.insert(addr) {
                    work.push_back(addr);
                }
            };
            match classify(pc, &inst, None) {
                Term::Fall { next } => {
                    pc = next;
                    continue;
                }
                Term::Branch { taken, fall } => {
                    follow(taken);
                    follow(fall);
                }
                Term::Jump { target, .. } => follow(target),
                Term::Call { ret, .. } => {
                    returns.insert(ret);
                    follow(ret);
                }
                Term::Ret | Term::IndirectJump { .. } | Term::Ecall { .. } | Term::Trap => {}
            }
            ended = true;
            break;
        }
        // Where a walk ran into instructions another walk decoded, a block starts.
        if !ended {
            leaders.insert(pc);
        }
    }

    let mut blocks: Vec<Block> = Vec::new();
    // Where the previous instruction continues, if it continues its block.
    let mut expected = None;
    for (&pc, &inst) in &insts {
        if expected != Some(pc) || leaders.contains(&pc) {
            blocks.push(Block { start: pc, insts: Vec::new(), term: Term::Fall { next: pc }, loop_header: false });
        }
        let Some(block) = blocks.last_mut() else { continue };
        let next = pc.wrapping_add(u64::from(inst.len));
        // Nothing is called from a region. A direct call is a jump that also writes the link
        // register, and every `jalr` leaves with the address it computed.
        let term = match classify(pc, &inst, None) {
            Term::Call { target: Some(target), .. } => Term::Jump { target, link: inst.rd },
            Term::Call { target: None, .. } | Term::Ret | Term::IndirectJump { .. } => {
                Term::Call { target: None, ret: next }
            }
            other => other,
        };
        block.insts.push((pc, inst));
        block.term = term;
        expected = matches!(term, Term::Fall { .. }).then_some(next);
    }

    // A cycle has an edge that goes back in address order, so a preemption check at the target
    // of each such edge is one on every cycle.
    let starts: BTreeSet<u64> = blocks.iter().map(|block| block.start).collect();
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
            Term::Jump { target, .. } => back(target),
            _ => {}
        }
    }
    for block in &mut blocks {
        block.loop_header = headers.contains(&block.start);
    }

    if !starts.contains(&head) {
        return None;
    }
    let mut spans: Vec<(u64, u64)> = Vec::new();
    for block in &blocks {
        let end = block.insts.last().map_or(block.start, |&(pc, inst)| pc.wrapping_add(u64::from(inst.len)));
        match spans.last_mut() {
            Some(span) if span.1 >= block.start => span.1 = span.1.max(end),
            _ => spans.push((block.start, end)),
        }
    }
    let start = spans.first().map_or(head, |span| span.0);
    let end = spans.last().map_or(head, |span| span.1);
    let entries =
        std::iter::once(head).chain(returns.into_iter().filter(|ret| *ret != head && starts.contains(ret))).collect();
    Some(Region {
        head,
        entries,
        spans,
        insts: insts.len(),
        func: Function { start, end, name: format!("region_{head:x}") },
        blocks,
    })
}

/// A region, ready for the engine to compile.
pub struct Translation {
    /// A WebAssembly module with one function of type `(i64, i64) -> i64`, exported as
    /// [`EXPORT`], whose body is a placeholder, and the import of a memory ([`MEMORY_IMPORT`]).
    pub envelope: Vec<u8>,
    /// What `CodeBuilder::compile_module_with_foreign_code` takes: the function's body.
    pub code: Box<dyn std::any::Any + Send + Sync>,
}

/// What the generated code depends on besides the region's bytes.
#[derive(Clone, Copy, Debug)]
pub struct Target {
    /// Where the registers are in the hart a region is given.
    pub hart: HartLayout,
    /// Addresses below this are not code: a `jalr` to one keeps its low bit.
    pub code_base: u64,
    /// Whether the memory the region is given is a shared one.
    pub shared_memory: bool,
    /// The size of the table of regions it is given: a power of two.
    pub table_slots: u32,
}

struct RegionCode {
    region: Region,
    target: Target,
}

impl ForeignFunctionSource for RegionCode {
    fn translate(&self, _index: DefinedFuncIndex, cx: &mut ForeignCx<'_, '_, '_>) -> WasmResult<()> {
        lower::region_function(cx, &self.region, &self.target)
    }

    /// A region has no `__submilli_signal_poll` to call: it returns [`POLL`] to whoever
    /// called it, which delivers the signal as it does for the interpreter.
    fn takes_signal_poll(&self, _index: DefinedFuncIndex) -> bool {
        true
    }
}

/// Describes `region` to the engine. No native code is generated here.
pub fn translate(region: Region, target: Target) -> Translation {
    let mut types = TypeSection::new();
    types.ty().function([ValType::I64, ValType::I64], [ValType::I64]);
    let mut imports = ImportSection::new();
    imports.import(
        MEMORY_IMPORT.0,
        MEMORY_IMPORT.1,
        MemoryType { minimum: 0, maximum: None, memory64: true, shared: target.shared_memory, page_size_log2: None },
    );
    imports.import(
        TABLE_IMPORT.0,
        TABLE_IMPORT.1,
        regions_table(target.table_slots),
    );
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
    let code = RegionCode { region, target };
    Translation { envelope: module.finish(), code: Box::new(ForeignCode(Arc::new(code))) }
}

#[cfg(test)]
mod tests;
