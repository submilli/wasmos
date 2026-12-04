//! RV64GC -> Cranelift IR.
//!
//! One guest function becomes one Cranelift function of type `(pc: i64) -> i64`:
//!
//! - The parameter is the guest address to start at. It is the function's own start for an
//!   ordinary call; any other address inside the function enters through a dispatch block.
//! - The result is the guest address execution continues at after the function "returns".
//!   The caller compares it with the return address it expected. When they differ (a
//!   `longjmp`, a coroutine switch, a return to a frame that is no longer on the native stack)
//!   the caller returns the address in turn, until the loop in `__rv64_enter` re-enters guest
//!   code at that address. The guest's own stack lives in linear memory, so dropping native
//!   frames loses nothing.
//!
//! Guest registers are SSA values inside a function and Wasm globals between functions; see
//! `flow` for when they are written back and reloaded.

mod control;
mod counter;
mod exits;
mod fault;
mod fp;
mod glue;
mod ops;
mod signal;
mod syscall;
mod thread;
mod vector;

pub use glue::{enter_function, start_function, unknown_function};
pub use signal::{deliver_function, sigaction_function, sigreturn_function};
pub use thread::{thread_clone_function, thread_start_function, ThreadLayout};

use std::collections::BTreeMap;

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{F64, I64};
use cranelift_codegen::ir::{self, InstBuilder, Value};
use cranelift_frontend::{Switch, Variable};
use wasmos_abi::syscalls::WasmScalar;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use crate::decode::{fbit, xbit, Op, RegSet};
use crate::elf::ProgramHeaders;
use crate::flow::{self, Flow};
use crate::program::{Block, Function, Program, Term};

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
/// too, down to the kernel: the `fork` unwind. No `jalr` produces it, because `jalr` clears
/// bit 0 of its target.
pub const UNWOUND: u64 = 1;

/// What signal delivery uses (`signal`, `docs/abi.md` §16.6).
#[derive(Clone, Copy, Debug)]
pub struct SignalLayout {
    /// Imported `linux.SYS_sigdeliver`.
    pub sigdeliver: Option<u32>,
    /// Imported `linux.SYS_sigfault`: raises a fault for a handler (`fault`).
    pub sigfault: Option<u32>,
    pub rt_sigreturn: Option<SyscallImport>,
    pub rt_sigaction: Option<SyscallImport>,
    /// `__rv64_signal(pc)`: starts a handler if a signal is waiting for one.
    pub deliver_func: u32,
    /// `__rv64_sigreturn`: leaves a handler.
    pub return_func: u32,
    /// `__rv64_sigaction`: `rt_sigaction` with riscv64's `struct sigaction`.
    pub action_func: u32,
    /// The return address a handler is given. Its table slot holds `return_func`.
    pub return_addr: u64,
}

/// Where everything the generated code refers to sits in the module.
#[derive(Clone, Debug)]
pub struct Layout {
    /// `ecall` address -> the typed `linux.SYS_*` import it calls, for every `ecall` whose
    /// syscall number is known and has a typed import.
    pub typed_ecalls: BTreeMap<u64, SyscallImport>,
    /// Imported `linux.SYS__syscall`, present when some `ecall` computes its number.
    pub fallback_func: Option<u32>,
    /// `__rv64_enter(pc)`: runs guest code from `pc` until the process ends.
    pub enter_func: u32,
    /// Receives control for an address no function covers.
    pub unknown_func: u32,
    /// Function index of guest function 0; guest function `i` follows at `+ i`.
    pub first_guest_func: u32,
    /// Function index of the first twin; `Program::twins[k]`'s twin is at `+ k`.
    pub first_twin_func: u32,
    /// Type index of `(i64) -> i64`.
    pub guest_type: u32,
    /// Address of table slot 0. Slot `(pc - text_base) / 2` holds the function containing `pc`.
    pub text_base: u64,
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
    /// What the counter CSRs read (`counter`).
    pub clock_gettime: Option<SyscallImport>,
    pub signals: SignalLayout,
    pub threads: ThreadLayout,
    /// Imported `submilli.__rv64_vector`: runs a vector instruction (`vector`).
    pub vector_func: u32,
}

impl Layout {
    pub const MEMORY: u32 = 0;
    pub const TABLE: u32 = 0;
    /// The imported `submilli.__kernel_block`: address of the running thread's kernel block.
    pub const KERNEL_BLOCK: u32 = 0;
    /// Globals 1..=31 are `x1`..`x31`, 32..=63 are `f0`..`f31`.
    pub const FCSR: u32 = 64;
    /// Address reserved by the last `lr`, or all ones.
    pub const RESERVED_ADDR: u32 = 65;
    /// The value that `lr` loaded.
    pub const RESERVED_VALUE: u32 = 66;
    /// Set to the address after an `ecall` before the host is called. The host may change it
    /// to redirect the guest (a cloned thread's first step).
    pub const PC: u32 = 67;
    /// The module's own globals are `FIRST_DEFINED_GLOBAL..GLOBAL_END`.
    pub const FIRST_DEFINED_GLOBAL: u32 = 1;
    pub const GLOBAL_END: u32 = 70;
    /// The stack a `vfork`-style `clone` gave its child, from the call until the child takes it
    /// (see `syscall`). Zero otherwise.
    pub const CHILD_SP: u32 = 68;
    /// Address of the thread's vector state, or zero before its first vector instruction
    /// (`vector`).
    pub const VSTATE: u32 = 69;

    pub const fn x_global(reg: u8) -> u32 {
        reg as u32
    }

    pub const fn f_global(reg: u8) -> u32 {
        32 | reg as u32
    }

    /// The source location recorded for the instruction at `pc`.
    ///
    /// Wasmtime keeps one 32-bit "offset in the Wasm file" per machine instruction and resolves
    /// it against the module's DWARF as `offset - code_section_offset`. Recording
    /// `code_section_offset + link-time address` therefore makes that lookup land on the
    /// address the RISC-V compiler wrote into the DWARF, which is carried over untouched.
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
    prog: &'l Program,
    layout: &'l Layout,
    func: &'l Function,
    xv: Vec<Variable>,
    fv: Vec<Variable>,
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
    /// Whether the function has an `sc`: see `drop_reservation`.
    has_sc: bool,
    /// The address of the instruction being lowered.
    at: u64,
    /// The registers changed since the register file was last written: what a fault in the
    /// instruction being lowered stores (`fault`).
    dirty: RegSet,
    /// The block every null-pointer fault in the function jumps to (`fault`).
    fault: Option<ir::Block>,
    /// The registers whose value an access in this block has already tested for the null
    /// page (`fault`).
    checked: RegSet,
    exits: exits::Exits,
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

    let xv = (0..32).map(|_| cx.builder.declare_var(I64)).collect();
    let fv = (0..32).map(|_| cx.builder.declare_var(F64)).collect();
    let tmp = cx.builder.declare_var(I64);
    let dispatch_pc = cx.builder.declare_var(I64);
    let dispatch = cx.builder.create_block();
    let ir_blocks = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, (i, cx.builder.create_block())))
        .collect();
    let polls = Vec::new();
    let has_sc = blocks.iter().flat_map(|block| &block.insts).any(|(_, inst)| matches!(inst.op, Op::Sc));
    let mut lower =
        Lower { cx, prog, layout, func, xv, fv, tmp, dispatch_pc, dispatch, ir_blocks, twin, polls, has_sc, at: 0, dirty: 0, fault: None, checked: 0, exits: exits::Exits::default() };
    lower.entry(index, &blocks, &flow)?;
    for (i, block) in blocks.iter().enumerate() {
        lower.block(i, block, &flow)?;
    }
    lower.polls()?;
    lower.fault_exit()?;
    lower.fill_exits()?;
    lower.cx.builder.seal_all_blocks();
    Ok(())
}

impl<'l, 'a, 'f, 'e> Lower<'l, 'a, 'f, 'e> {
    fn iconst(&mut self, value: u64) -> Value {
        self.cx.builder.ins().iconst(I64, value as i64)
    }

    fn x(&mut self, reg: u8) -> Value {
        if reg == 0 {
            self.iconst(0)
        } else {
            let var = self.var(false, reg);
            self.cx.builder.use_var(var)
        }
    }

    fn set_x(&mut self, reg: u8, value: Value) {
        self.checked &= !xbit(reg);
        if reg != 0 {
            let var = self.var(false, reg);
            self.cx.builder.def_var(var, value);
        }
    }

    fn f(&mut self, reg: u8) -> Value {
        let var = self.var(true, reg);
        self.cx.builder.use_var(var)
    }

    fn set_f(&mut self, reg: u8, value: Value) {
        let var = self.var(true, reg);
        self.cx.builder.def_var(var, value);
    }

    /// The SSA variable of a register. Register numbers come from five-bit fields, so the
    /// lookup always finds one.
    fn var(&self, float: bool, reg: u8) -> Variable {
        let vars = if float { &self.fv } else { &self.xv };
        vars.get(usize::from(reg)).copied().unwrap_or(self.tmp)
    }

    /// Stores the registers in `set` to the register file.
    fn flush(&mut self, set: RegSet) -> WasmResult<()> {
        for reg in 1..32u8 {
            if set & xbit(reg) != 0 {
                let value = self.x(reg);
                self.cx.global_set(Layout::x_global(reg), value)?;
            }
        }
        for reg in 0..32u8 {
            if set & fbit(reg) != 0 {
                let value = self.f(reg);
                self.cx.global_set(Layout::f_global(reg), value)?;
            }
        }
        Ok(())
    }

    /// Loads the registers in `set` from the register file.
    fn reload(&mut self, set: RegSet) -> WasmResult<()> {
        for reg in 1..32u8 {
            if set & xbit(reg) != 0 {
                let value = self.cx.global_get(Layout::x_global(reg))?;
                self.set_x(reg, value);
            }
        }
        for reg in 0..32u8 {
            if set & fbit(reg) != 0 {
                let value = self.cx.global_get(Layout::f_global(reg))?;
                self.set_f(reg, value);
            }
        }
        Ok(())
    }

    /// Forgets the reservation of the last `lr`, where another thread of the process may have
    /// run since: at the function's entry and its loop headers, where the engine can preempt
    /// it, after a call, and after an `ecall`.
    ///
    /// Linux drops the reservation on every switch to another thread, so an `sc` only succeeds
    /// if nothing else ran since its `lr`. Without this, a thread preempted between the two
    /// could come back to a word that was changed and changed back, and store over it. Only a
    /// function with an `sc` needs it: whatever happened before control last arrived in that
    /// function is forgotten on arrival. In the sequences compilers emit, nothing between the
    /// `lr` and the `sc` is such a place, so they are not slowed down and never fail for this.
    pub(super) fn drop_reservation(&mut self) -> WasmResult<()> {
        if !self.has_sc {
            return Ok(());
        }
        let none = self.iconst(u64::MAX);
        self.cx.global_set(Layout::RESERVED_ADDR, none)
    }

    /// Entry: the function's start is the fast path; any other address goes through the
    /// dispatch block, which also serves indirect jumps inside the function.
    fn entry(&mut self, index: usize, blocks: &[Block], flow: &Flow) -> WasmResult<()> {
        let Some(&pc) = self.cx.params().first() else {
            self.cx.trap_unreachable();
            return Ok(());
        };
        let Some(first) = self.ir_block(self.func.start) else {
            self.cx.trap_unreachable();
            return Ok(());
        };
        self.drop_reservation()?;
        let start = self.iconst(self.func.start);
        let at_start = self.cx.builder.ins().icmp(IntCC::Equal, pc, start);
        let fast = self.cx.builder.create_block();
        let slow = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(slow);
        self.cx.builder.ins().brif(at_start, fast, &[], slow, &[]);

        self.cx.builder.switch_to_block(fast);
        self.reload(flow.live_in(0))?;
        self.cx.builder.ins().jump(first, &[]);

        self.cx.builder.switch_to_block(slow);
        self.reload(flow.live_dispatch)?;
        self.cx.builder.def_var(self.dispatch_pc, pc);
        self.cx.builder.ins().jump(self.dispatch, &[]);

        // One jump-table slot per two bytes of the function, so reaching a block from its
        // address costs the same whatever the function's size.
        let unknown = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(unknown);
        self.cx.builder.switch_to_block(self.dispatch);
        let target = self.cx.builder.use_var(self.dispatch_pc);
        let start = self.iconst(self.func.start);
        let offset = self.cx.builder.ins().isub(target, start);
        let size = self.func.end.saturating_sub(self.func.start);
        let size_value = self.iconst(size);
        let inside = self.cx.builder.ins().icmp(IntCC::UnsignedLessThan, offset, size_value);
        let lookup = self.cx.builder.create_block();
        self.cx.builder.ins().brif(inside, lookup, &[], unknown, &[]);

        // Only the start of a block is a target, so the cases are the blocks, not the bytes: a
        // jump table with a slot per two bytes put an edge, and with it a stub of register
        // moves, on every slot, and made the code several times the size of the guest's.
        // `Switch` compares its way to sparse cases and keeps a jump table for dense runs.
        self.cx.builder.switch_to_block(lookup);
        let mut switch = Switch::new();
        for block in blocks {
            if let Some(ir_block) = self.ir_block(block.start) {
                switch.set_entry(u128::from(block.start.saturating_sub(self.func.start)), ir_block);
            }
        }
        switch.emit(self.cx.builder, offset, unknown);

        // An address that starts no block. The register file is up to date on every path here
        // (the entry has changed nothing, and an indirect jump stores before it dispatches),
        // so the function's enter-anywhere copy can take over if it has one. Otherwise, and in
        // that copy itself, the address is not an instruction this translator has seen: the
        // point where an interpreter would have to take over.
        self.cx.builder.switch_to_block(unknown);
        let target = self.cx.builder.use_var(self.dispatch_pc);
        match self.prog.twins.binary_search(&index) {
            Ok(ordinal) if !self.twin => {
                self.cx.return_call(self.layout.first_twin_func.saturating_add(ordinal as u32), &[target])
            }
            _ => {
                self.cx.global_set(Layout::PC, target)?;
                self.cx.trap_unreachable();
                Ok(())
            }
        }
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
        let dirty = flow.dirty_at_end(index);
        self.dirty = flow.dirty_in(index);
        self.checked = 0;
        let mut insts = block.insts.iter().peekable();
        while let Some(&(pc, inst)) = insts.next() {
            self.at = pc;
            // A twin reports no source locations: its function-level range in the debug
            // address space is not the original function's.
            if !self.twin {
                self.cx.set_srcloc(self.layout.srcloc(pc));
            }
            if insts.peek().is_none() && !matches!(block.term, Term::Fall { .. }) {
                return self.terminator(pc, &inst, block.term, dirty, flow);
            }
            if let Some((base, imm)) = flow::fault_base(&inst) {
                self.null_check(base, imm, flow.syncs_at(pc))?;
            }
            self.inst(pc, &inst)?;
            self.dirty |= inst.uses_defs().1;
        }
        match block.term {
            Term::Fall { next } => self.goto(next, dirty),
            _ => Ok(()),
        }
    }

    fn ir_block(&self, start: u64) -> Option<ir::Block> {
        self.ir_blocks.get(&start).map(|&(_, block)| block)
    }
}
