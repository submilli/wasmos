//! A64 -> Cranelift IR.
//!
//! One guest function becomes one Cranelift function of type `(pc: i64) -> i64`:
//!
//! - The parameter is the guest address to start at. It is the function's own start for an
//!   ordinary call; any other address inside the function enters through a dispatch block,
//!   and one outside it is handed to a neighbour (`entry`).
//! - The result is the guest address execution continues at after the function "returns".
//!   The caller compares it with the return address it expected. When they differ (a
//!   `longjmp`, a coroutine switch, a return to a frame that is no longer on the native stack)
//!   the caller returns the address in turn, until the loop in `__a64_enter` re-enters guest
//!   code at that address. The guest's own stack lives in linear memory, so dropping native
//!   frames loses nothing.
//!
//! Guest registers are SSA values inside a function and Wasm globals between functions; see
//! `flow` for when they are written back and reloaded. A general register is an `i64`, a
//! SIMD and floating-point register a `v128`, and the four condition flags are one `i64`
//! that is only computed where something reads it (`flags`).

mod atomic;
mod control;
mod crc;
mod entry;
mod exits;
mod fault;
mod flags;
mod fp;
mod glue;
mod indirect;
mod int;
mod mem;
mod ops;
mod region;
mod signal;
mod simd;
mod simd_fp;
mod simd_int;
mod simd_lanes;
mod simd_mem;
mod slow;
mod syscall;
mod system;
mod thread;

pub use fault::{fault_function, resume_function, trap_function};
pub use glue::{enter_function, fault_resume_function, poll_function, start_function, unknown_function};
pub use indirect::{arrive_function, fallback_function, route_function};
pub use region::region_function;
pub use signal::{deliver_function, sigreturn_function};
pub use slow::{ic_ivau_function, on_executor, state_function};
pub use syscall::{clock_gettime_function, svc_function, syscall_function};
pub use thread::{thread_clone_function, thread_start_function, ThreadLayout};

use std::collections::BTreeMap;

use cranelift_codegen::ir::types::{I64, I8X16};
use cranelift_codegen::ir::{self, InstBuilder, Value};
use cranelift_frontend::Variable;
use wasmos_abi::syscalls::WasmScalar;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use crate::decode::{vbit, xbit, Op, Reg, RegSet, FLAGS, SP, ZR};
use crate::elf::ProgramHeaders;
use crate::flow::{self, Flow};
use crate::program::{Block, Function, Program, Term};
use crate::tables::TableSpan;

/// A typed syscall import (`docs/abi.md` §5.1).
#[derive(Clone, Copy, Debug)]
pub struct SyscallImport {
    pub number: u32,
    pub func: u32,
    pub params: &'static [WasmScalar],
    /// Calling it can start a `fork` (`docs/abi.md` §8).
    pub may_fork: bool,
}

/// What a guest function returns instead of an address to make every frame above it return
/// too, down to the kernel: the `fork` unwind. No `ret` produces it, because the address a
/// function returns to loses its low two bits (`control`).
pub const UNWOUND: u64 = 1;

/// What signal delivery uses (`signal`, `docs/abi.md` §18.6).
#[derive(Clone, Copy, Debug)]
pub struct SignalLayout {
    /// Imported `linux.SYS_sigdeliver`.
    pub sigdeliver: Option<u32>,
    /// Imported `linux.SYS_sigfault`: raises a fault for a handler (`fault`).
    pub sigfault: Option<u32>,
    pub rt_sigreturn: Option<SyscallImport>,
    /// `__a64_signal(pc)`: starts a handler if a signal is waiting for one.
    pub deliver_func: u32,
    /// `__a64_sigreturn`: leaves a handler.
    pub return_func: u32,
    /// The return address a handler is given. Its table slot holds `return_func`.
    pub return_addr: u64,
    /// In an object: the imported global that holds the executable's `return_addr`. A handler
    /// returns to one address whichever module delivered its signal.
    pub return_addr_global: Option<u32>,
}

/// Where everything the generated code refers to sits in the module.
#[derive(Clone, Debug)]
pub struct Layout {
    /// `svc` address -> the typed `linux.SYS_*` import it calls, for every `svc` whose
    /// syscall number is known and has a typed import.
    pub typed_svcs: BTreeMap<u64, SyscallImport>,
    /// Imported `linux.SYS__syscall`, present when some `svc` computes its number.
    pub fallback_func: Option<u32>,
    /// `__a64_enter(pc)`: runs guest code from `pc` until the process ends.
    pub enter_func: u32,
    /// Receives control for an address no function covers.
    pub unknown_func: u32,
    /// Function index of guest function 0; guest function `i` follows at `+ i`.
    pub first_guest_func: u32,
    /// Function index of the first twin; `Program::twins[k]`'s twin is at `+ k`.
    pub first_twin_func: u32,
    /// Type index of `(i64) -> i64`.
    pub guest_type: u32,
    /// The function tables, in address order (`crate::tables`).
    pub tables: Vec<TableSpan>,
    /// Table index of the first of them: an object imports the directory as table 0.
    pub first_table: u32,
    /// The directory of a dynamically linked process: for each 64 KiB of its address space,
    /// `__a64_arrive` of the module whose code is there (`indirect`). `None` in a statically
    /// linked executable, which is all the code its process has.
    pub directory: Option<u32>,
    /// `__a64_route(pc)`: continues in the function that contains `pc`, in this module or
    /// another.
    pub route_func: u32,
    /// An executable's `svc` slot (`Tables::svc_addr`), whose function finds the address of its
    /// `svc` in `a64.pc`. Zero in an object, which has none.
    pub svc_addr: u64,
    /// The global that holds where the module's code is, less where it was translated for
    /// (`Layout::BIAS`). `None` in an executable, which is loaded where it was translated for.
    pub bias_global: Option<u32>,
    /// The executable names a dynamic linker, and the process starts there, at the address
    /// the kernel leaves in `a64.pc`.
    pub interp: bool,
    pub entry: u64,
    /// The amount added to a link-time address (the ones the executable's DWARF uses) to get
    /// the source location recorded for it; `None` when that would not fit in 32 bits.
    pub srcloc_bias: Option<u64>,
    /// Load address minus link-time address.
    pub load_bias: u64,
    pub phdr: Option<ProgramHeaders>,
    /// The page below the main thread's stack, made inaccessible by `_start` through this
    /// `mprotect` import so that a stack overflow faults.
    pub stack_guard: u64,
    pub mprotect: Option<SyscallImport>,
    /// What the counter registers read (`system`).
    pub clock_gettime: Option<SyscallImport>,
    pub signals: SignalLayout,
    pub threads: ThreadLayout,
    /// Imported `submilli.__a64_exec`: runs one instruction on the reference executor (`slow`).
    pub exec_func: u32,
    /// Imported `submilli.__a64_resume`: steps from a mid-block address (`fault`).
    pub resume_import: u32,
    /// Imported `submilli.__a64_generated`: runs generated code at an address no table of the
    /// module has (`indirect`).
    pub generated_import: u32,
    /// `__a64_resume(pc) -> pc`: steps mid-block code and delivers any queued signal (`fault`).
    pub resume_func: u32,
    /// `__a64_svc(_) -> pc`: executes the `svc` at `a64.pc` (`syscall`).
    pub svc_func: u32,
    /// `__a64_state() -> address`: maps the page SIMD registers travel in (`slow`).
    pub state_func: u32,
    /// The functions of the module's native code (`crate::native`), if it has that: every
    /// transfer between functions then goes there, and compiled code runs what it leaves.
    pub native: Option<crate::native::Funcs>,
}

impl Layout {
    pub const MEMORY: u32 = 0;
    /// The imported `submilli.__kernel_block`: address of the running thread's kernel block.
    pub const KERNEL_BLOCK: u32 = 0;
    /// Globals 1..=31 are `x0`..`x30`.
    pub const SP: u32 = 32;
    /// The condition flags, in bits 31..28.
    pub const NZCV: u32 = 33;
    pub const FPCR: u32 = 34;
    pub const FPSR: u32 = 35;
    /// `TPIDR_EL0`, the thread pointer.
    pub const TPIDR: u32 = 36;
    /// Address reserved by the last exclusive load, or all ones.
    pub const RESERVED_ADDR: u32 = 37;
    /// The value that load read, and for a pair the second one.
    pub const RESERVED_VALUE: u32 = 38;
    pub const RESERVED_VALUE2: u32 = 39;
    /// Set to the address after an `svc` before the host is called. The host may change it
    /// to redirect the guest (a cloned thread's first step).
    pub const PC: u32 = 40;
    /// The stack a `vfork`-style `clone` gave its child, from the call until the child takes it
    /// (see `syscall`). Zero otherwise.
    pub const CHILD_SP: u32 = 41;
    /// Address of the page the thread's SIMD registers are copied to for an instruction the
    /// reference executor runs, or zero before the first one (`slow`).
    pub const VSTATE: u32 = 42;
    /// Globals 43..=74 are `v0`..`v31`.
    pub const V0: u32 = 43;
    /// The register file is globals `FIRST_DEFINED_GLOBAL..GLOBAL_END`: an executable's own,
    /// which an object imports.
    pub const FIRST_DEFINED_GLOBAL: u32 = 1;
    pub const GLOBAL_END: u32 = 75;
    /// In a dynamically linked process: the address a signal handler returns to. The
    /// executable defines it and every object imports it.
    pub const SIGRETURN: u32 = 75;
    /// In an object: the address its code is loaded at, less the one it was translated for.
    /// The kernel sets it before any of the object's code runs.
    pub const BIAS: u32 = 76;

    /// The global of general register `reg`, which is `x0`..`x30` or [`SP`].
    pub const fn x_global(reg: Reg) -> u32 {
        if reg == SP { Self::SP } else { (reg as u32).saturating_add(1) }
    }

    pub const fn v_global(reg: u8) -> u32 {
        Self::V0.saturating_add(reg as u32 & 31)
    }

    /// The source location recorded for the instruction at `pc`.
    ///
    /// Wasmtime keeps one 32-bit "offset in the Wasm file" per machine instruction and resolves
    /// it against the module's DWARF as `offset - code_section_offset`. Recording
    /// `code_section_offset + link-time address` therefore makes that lookup land on the
    /// address the AArch64 compiler wrote into the DWARF, which is carried over untouched.
    pub fn srcloc(&self, pc: u64) -> u32 {
        self.srcloc_bias
            .and_then(|bias| pc.checked_sub(self.load_bias)?.checked_add(bias))
            .and_then(|loc| u32::try_from(loc).ok())
            .filter(|&loc| loc != u32::MAX)
            .unwrap_or(u32::MAX)
    }
}

pub(crate) struct Lower<'l, 'a, 'f, 'e> {
    cx: &'l mut ForeignCx<'a, 'f, 'e>,
    /// The executable or object the function is of; `None` for a region of generated code.
    prog: Option<&'l Program>,
    layout: &'l Layout,
    func: &'l Function,
    /// `x0`..`x30`, one unused, and the stack pointer: indexed by [`Reg`].
    xv: Vec<Variable>,
    vv: Vec<Variable>,
    flags: flags::Flags,
    /// Scratch variable for values that merge inside one instruction's lowering.
    tmp: Variable,
    dispatch_pc: Variable,
    dispatch: ir::Block,
    ir_blocks: BTreeMap<u64, (usize, ir::Block)>,
    /// Whether this is the enter-anywhere copy of the function.
    twin: bool,
    /// Signal polls at loop headers, filled in once the function's own blocks are: the block
    /// the engine's check branches to, the address of the loop header, and the registers to
    /// store there.
    polls: Vec<(ir::Block, u64, RegSet)>,
    /// Whether the function has an exclusive store: see `drop_reservation`.
    has_store_exclusive: bool,
    /// The address of the instruction being lowered.
    at: u64,
    /// The registers changed since the register file was last written: flushed before every
    /// memory access so a fault leaves the register file exact (`flow`).
    dirty: RegSet,
    /// Floating-point registers whose low bits are known as a scalar in this block (`fp`).
    scalars: [Option<Value>; 32],
    exits: exits::Exits,
    /// In an object: the value of its bias global, read at the function's entry.
    bias: Option<Value>,
    /// In a region of generated code: the hart its registers are in (`region`).
    hart: Option<region::Hart>,
    /// In a region: the address a `blr` tests for and jumps to inside it, and the ones a
    /// `ret` does (`crate::region::Region`).
    local_call: Option<u64>,
    local_returns: Vec<u64>,
    /// In a region: the source location of the next instruction, which names it in the
    /// region's address map.
    region_loc: u32,
}

/// Builds guest function `index`, or with `twin` its enter-anywhere copy.
pub fn guest_function(
    cx: &mut ForeignCx<'_, '_, '_>,
    prog: &Program,
    layout: &Layout,
    index: usize,
    twin: bool,
) -> WasmResult<()> {
    let Some(func) = prog.functions.get(index) else {
        cx.trap_unreachable();
        return Ok(());
    };
    let blocks = prog.blocks(index, twin);
    let flow = flow::analyze(&blocks);

    let xv = (0..=SP).map(|_| cx.builder.declare_var(I64)).collect();
    let vv = (0..32).map(|_| cx.builder.declare_var(I8X16)).collect();
    let flags = flags::Flags::new(cx.builder.declare_var(I64));
    let tmp = cx.builder.declare_var(I64);
    let dispatch_pc = cx.builder.declare_var(I64);
    let dispatch = cx.builder.create_block();
    let ir_blocks = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, (i, cx.builder.create_block())))
        .collect();
    let has_store_exclusive =
        blocks.iter().flat_map(|block| &block.insts).any(|(_, inst)| matches!(inst.op, Op::Stxr | Op::Stxp));
    let mut lower = Lower {
        cx,
        prog: Some(prog),
        layout,
        func,
        xv,
        vv,
        flags,
        tmp,
        dispatch_pc,
        dispatch,
        ir_blocks,
        twin,
        polls: Vec::new(),
        has_store_exclusive,
        at: 0,
        dirty: 0,
        scalars: [None; 32],
        exits: exits::Exits::default(),
        bias: None,
        hart: None,
        local_call: None,
        local_returns: Vec::new(),
        region_loc: 0,
    };
    lower.entry(index, &blocks, &flow)?;
    for (i, block) in blocks.iter().enumerate() {
        lower.block(i, block, &flow)?;
    }
    lower.polls()?;
    lower.fill_exits()?;
    lower.cx.builder.seal_all_blocks();
    Ok(())
}

impl<'l, 'a, 'f, 'e> Lower<'l, 'a, 'f, 'e> {
    fn iconst(&mut self, value: u64) -> Value {
        self.cx.builder.ins().iconst(I64, value as i64)
    }

    /// The address in the process of `nominal`, an address of the code as it was translated.
    /// The same thing in an executable; in an object, which is loaded anywhere, a sum.
    fn addr(&mut self, nominal: u64) -> Value {
        match self.bias {
            Some(bias) => self.cx.builder.ins().iadd_imm_s(bias, nominal as i64),
            None => self.iconst(nominal),
        }
    }

    /// General register `reg`; the zero register reads as zero.
    fn x(&mut self, reg: Reg) -> Value {
        match self.xv.get(usize::from(reg)) {
            Some(&var) if reg != ZR => self.cx.builder.use_var(var),
            _ => self.iconst(0),
        }
    }

    fn set_x(&mut self, reg: Reg, value: Value) {
        if let Some(&var) = self.xv.get(usize::from(reg)).filter(|_| reg != ZR) {
            self.cx.builder.def_var(var, value);
        }
    }

    /// SIMD and floating-point register `reg`, all 128 bits.
    fn v(&mut self, reg: u8) -> Value {
        let var = self.vv.get(usize::from(reg & 31)).copied().unwrap_or(self.tmp);
        self.cx.builder.use_var(var)
    }

    fn set_v(&mut self, reg: u8, value: Value) {
        if let Some(slot) = self.scalars.get_mut(usize::from(reg & 31)) {
            *slot = None;
        }
        if let Some(&var) = self.vv.get(usize::from(reg & 31)) {
            self.cx.builder.def_var(var, value);
        }
    }

    /// Stores the registers in `set` to the register file. Changes nothing the lowering
    /// knows, so it may be done on a cold path.
    fn flush(&mut self, set: RegSet) -> WasmResult<()> {
        if let Some(hart) = self.hart {
            self.region_flush(hart, set);
            return Ok(());
        }
        for reg in (0..=SP).filter(|&reg| set & xbit(reg) != 0) {
            let value = self.x(reg);
            self.cx.global_set(Layout::x_global(reg), value)?;
        }
        if set & FLAGS != 0 {
            let value = self.flags_value();
            self.cx.global_set(Layout::NZCV, value)?;
        }
        for reg in (0..32u8).filter(|&reg| set & vbit(reg) != 0) {
            let value = self.v(reg);
            self.cx.global_set(Layout::v_global(reg), value)?;
        }
        Ok(())
    }

    /// Loads the registers in `set` from the register file.
    fn reload(&mut self, set: RegSet) -> WasmResult<()> {
        if let Some(hart) = self.hart {
            self.region_reload(hart, set);
            return Ok(());
        }
        for reg in (0..=SP).filter(|&reg| set & xbit(reg) != 0) {
            let value = self.cx.global_get(Layout::x_global(reg))?;
            self.set_x(reg, value);
        }
        if set & FLAGS != 0 {
            let value = self.cx.global_get(Layout::NZCV)?;
            self.set_flags_value(value);
        }
        for reg in (0..32u8).filter(|&reg| set & vbit(reg) != 0) {
            let value = self.cx.global_get(Layout::v_global(reg))?;
            self.set_v(reg, value);
        }
        Ok(())
    }

    /// Forgets the reservation of the last exclusive load, where another thread of the
    /// process may have run since: at the function's entry and its loop headers, where the
    /// engine can preempt it, after a call, and after an `svc`.
    ///
    /// Linux drops the reservation on every switch to another thread, so an exclusive store
    /// only succeeds if nothing else ran since its load. Without this, a thread preempted
    /// between the two could come back to a word that was changed and changed back, and
    /// store over it. Only a function with an exclusive store needs it: whatever happened
    /// before control last arrived in that function is forgotten on arrival. In the
    /// sequences compilers emit, nothing between the load and the store is such a place, so
    /// they are not slowed down and never fail for this.
    pub(super) fn drop_reservation(&mut self) -> WasmResult<()> {
        if !self.has_store_exclusive {
            return Ok(());
        }
        let none = self.iconst(u64::MAX);
        self.cx.global_set(Layout::RESERVED_ADDR, none)
    }

    fn block(&mut self, index: usize, block: &Block, flow: &Flow) -> WasmResult<()> {
        let Some(ir_block) = self.ir_block(block.start) else { return Ok(()) };
        self.cx.builder.switch_to_block(ir_block);
        if block.loop_header {
            // The engine's preemption check. When it finds a signal poll requested, it
            // branches to a block that `polls` fills.
            let poll = self.cx.builder.create_block();
            self.cx.builder.set_cold_block(poll);
            self.cx.loop_header_with_poll(poll);
            self.polls.push((poll, block.start, flow.dirty_in(index)));
            self.drop_reservation()?;
        }
        self.region_tick(block.insts.len());
        let dirty = flow.dirty_at_end(index);
        self.dirty = flow.dirty_in(index);
        self.scalars = [None; 32];
        self.flags.enter_block();
        let mut insts = block.insts.iter().peekable();
        while let Some(&(pc, inst)) = insts.next() {
            self.at = pc;
            let loc = self.region_loc;
            if self.hart.is_some() {
                self.region_loc = loc.saturating_add(1);
            } else {
                self.cx.set_srcloc(self.layout.srcloc(pc));
            }
            if insts.peek().is_none() && !matches!(block.term, Term::Fall { .. }) {
                self.materialize_flags();
                return self.terminator(pc, &inst, block.term, dirty, flow);
            }
            let is_access = flow::accesses(&inst);
            if is_access {
                if self.hart.is_some() {
                    // What a fault here is traced back to the instruction by, and the registers
                    // the interpreter needs to run it again (`region`).
                    self.cx.set_srcloc(loc);
                    self.region_sync();
                } else if self.dirty != 0 {
                    // Keep the register file exact before every memory access so any trap can
                    // deliver a fault signal to a guest handler (`docs/abi.md` §18.6).
                    self.flush(self.dirty)?;
                    self.dirty = 0;
                }
            }
            self.inst(pc, &inst)?;
            if is_access {
                // Prevent Cranelift's x86-64 backend from sinking a trapping load into a
                // subsequent arithmetic/compare instruction with a different `srcloc`.
                self.cx.builder.ins().sequence_point();
            }
            self.dirty |= inst.uses_defs().1;
        }
        match block.term {
            Term::Fall { next } => {
                self.materialize_flags();
                self.goto(next, dirty)
            }
            _ => Ok(()),
        }
    }

    fn ir_block(&self, start: u64) -> Option<ir::Block> {
        self.ir_blocks.get(&start).map(|&(_, block)| block)
    }
}
