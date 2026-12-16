//! What a region of generated code does differently from a function of an executable
//! (`crate::region`): its registers are a hart in host memory, and every way out of it is a
//! return to the loop that also runs the interpreter.

use std::collections::BTreeMap;

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{I32, I64, I8X16};
use cranelift_codegen::ir::{AliasRegionData, InstBuilder, MemFlagsData, Type, Value};
use cranelift_frontend::{Switch, Variable};
use wasmos_aarch64::HartLayout;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::thread::ThreadLayout;
use super::{exits, flags, Layout, Lower, SignalLayout};
use crate::decode::{vbit, xbit, Inst, Reg, RegSet, FLAGS, INST_BYTES, LR, SP};
use crate::flow::{self, Flow};
use crate::program::Term;
use crate::region::{Region, Target, POLL, SRCLOC_BASE};

/// The table of regions, which the module imports.
const REGIONS_TABLE: u32 = 0;
/// The type of a region: `(hart, pc) -> pc`.
const REGION_TYPE: u32 = 0;

/// The alias region of the hart's fields. The engine numbers its own regions by a hash; were
/// one of them this number, the hart would share its region, which only costs the optimizer
/// something. The hart is in host memory that no other access of the function reaches.
const HART_REGION: u32 = 0x4841_5254;

/// The hart a region runs on.
#[derive(Clone, Copy)]
pub(super) struct Hart {
    /// Its address in host memory: the region's first parameter.
    cpu: Value,
    layout: HartLayout,
    /// Instructions of the blocks entered since the region was: added to the hart's count on
    /// the way out.
    ticks: Variable,
    /// One less than the number of slots in the table of regions, a power of two.
    slot_mask: u32,
    /// How the hart is loaded from and stored to: without a check, and as memory nothing else
    /// in the function touches.
    flags: MemFlagsData,
}

impl Layout {
    /// The layout of a module that has nothing but one region: no system calls, no signal
    /// glue, no tables. What the lowering asks it for, it does without.
    fn detached() -> Self {
        Self {
            typed_svcs: BTreeMap::new(),
            fallback_func: None,
            enter_func: 0,
            unknown_func: 0,
            first_guest_func: 0,
            first_twin_func: 0,
            guest_type: 0,
            tables: Vec::new(),
            first_table: 0,
            directory: None,
            route_func: 0,
            svc_addr: 0,
            bias_global: None,
            interp: false,
            entry: 0,
            srcloc_bias: None,
            load_bias: 0,
            phdr: None,
            stack_guard: 0,
            mprotect: None,
            clock_gettime: None,
            signals: SignalLayout {
                sigdeliver: None,
                sigfault: None,
                rt_sigreturn: None,
                deliver_func: 0,
                return_func: 0,
                return_addr: 0,
                return_addr_global: None,
            },
            threads: ThreadLayout { thread_clone: None, mmap: None, munmap: None, madvise: None, clone_func: 0 },
            exec_func: 0,
            resume_import: 0,
            generated_import: 0,
            resume_func: 0,
            state_func: 0,
            native: None,
        }
    }
}

/// Builds the function of `region`: `(hart, pc) -> pc`.
pub fn region_function(cx: &mut ForeignCx<'_, '_, '_>, region: &Region, target: &Target) -> WasmResult<()> {
    let (Some(&cpu), Some(&pc)) = (cx.params().first(), cx.params().get(1)) else {
        cx.trap_unreachable();
        return Ok(());
    };
    let layout = Layout::detached();
    let flow = flow::analyze_region(&region.blocks, region.local_call, &region.local_returns);

    let xv = (0..=SP).map(|_| cx.builder.declare_var(I64)).collect();
    let vv = (0..32).map(|_| cx.builder.declare_var(I8X16)).collect();
    let flags = flags::Flags::new(cx.builder.declare_var(I64));
    let tmp = cx.builder.declare_var(I64);
    let dispatch_pc = cx.builder.declare_var(I64);
    let ticks = cx.builder.declare_var(I64);
    let dispatch = cx.builder.create_block();
    let ir_blocks =
        region.blocks.iter().enumerate().map(|(i, b)| (b.start, (i, cx.builder.create_block()))).collect();
    let hart_region = cx
        .builder
        .func
        .dfg
        .alias_regions
        .insert(AliasRegionData { user_id: HART_REGION, description: "hart".into() });
    let hart = Hart {
        flags: MemFlagsData::trusted().with_alias_region(Some(hart_region)),
        cpu,
        layout: target.hart,
        ticks,
        slot_mask: target.table_slots.saturating_sub(1),
    };
    let mut lower = Lower {
        cx,
        prog: None,
        layout: &layout,
        func: &region.func,
        xv,
        vv,
        flags,
        tmp,
        dispatch_pc,
        dispatch,
        ir_blocks,
        twin: true,
        polls: Vec::new(),
        // A region has no exclusive store (`region::translates`).
        has_store_exclusive: false,
        at: 0,
        dirty: 0,
        sync: false,
        fault: None,
        checked: 0,
        scalars: [None; 32],
        exits: exits::Exits::default(),
        bias: None,
        hart: Some(hart),
        local_call: region.local_call,
        local_returns: region.local_returns.clone(),
        region_loc: SRCLOC_BASE.saturating_add(1),
    };
    lower.region_entry(region, &flow, pc)?;
    for (i, block) in region.blocks.iter().enumerate() {
        lower.block(i, block, &flow)?;
    }
    lower.region_polls(pc)?;
    lower.fill_exits()?;
    // Nothing jumps to the dispatch block of a region; it has to hold something.
    lower.cx.builder.switch_to_block(dispatch);
    lower.cx.trap_unreachable();
    lower.cx.builder.seal_all_blocks();
    Ok(())
}

impl Hart {
    fn load(self, cx: &mut ForeignCx<'_, '_, '_>, ty: Type, offset: usize) -> Value {
        cx.builder.ins().load(ty, self.flags, self.cpu, i32::try_from(offset).unwrap_or(0))
    }

    fn store(self, cx: &mut ForeignCx<'_, '_, '_>, value: Value, offset: usize) {
        cx.builder.ins().store(self.flags, value, self.cpu, i32::try_from(offset).unwrap_or(0));
    }

    /// Where general register `reg` is: `x0`..`x30`, or the stack pointer.
    const fn x(self, reg: Reg) -> usize {
        if reg == SP { self.layout.sp } else { self.layout.x.saturating_add((reg as usize).saturating_mul(8)) }
    }

    const fn v(self, reg: u8) -> usize {
        self.layout.v.saturating_add((reg as usize & 31).saturating_mul(16))
    }

    /// Where the register that is global `global` of an executable is in the hart: `FPCR`
    /// and `FPSR`, which are four bytes there, or the thread pointer.
    const fn thread_field(self, global: u32) -> (usize, bool) {
        match global {
            Layout::FPCR => (self.layout.fpcr, true),
            Layout::FPSR => (self.layout.fpsr, true),
            _ => (self.layout.tpidr, false),
        }
    }

    pub(super) fn thread_register(self, cx: &mut ForeignCx<'_, '_, '_>, global: u32) -> Value {
        match self.thread_field(global) {
            (offset, true) => {
                let narrow = self.load(cx, I32, offset);
                cx.builder.ins().uextend(I64, narrow)
            }
            (offset, false) => self.load(cx, I64, offset),
        }
    }

    pub(super) fn set_thread_register(self, cx: &mut ForeignCx<'_, '_, '_>, global: u32, value: Value) {
        match self.thread_field(global) {
            (offset, true) => {
                let narrow = cx.builder.ins().ireduce(I32, value);
                self.store(cx, narrow, offset);
            }
            (offset, false) => self.store(cx, value, offset),
        }
    }
}

impl Lower<'_, '_, '_, '_> {
    /// Stores the registers in `set` to the hart.
    pub(super) fn region_flush(&mut self, hart: Hart, set: RegSet) {
        for reg in (0..=SP).filter(|&reg| set & xbit(reg) != 0) {
            let value = self.x(reg);
            hart.store(self.cx, value, hart.x(reg));
        }
        if set & FLAGS != 0 {
            let value = self.flags_value();
            let narrow = self.cx.builder.ins().ireduce(I32, value);
            hart.store(self.cx, narrow, hart.layout.nzcv);
        }
        for reg in (0..32u8).filter(|&reg| set & vbit(reg) != 0) {
            let value = self.v(reg);
            hart.store(self.cx, value, hart.v(reg));
        }
    }

    /// Loads the registers in `set` from the hart.
    pub(super) fn region_reload(&mut self, hart: Hart, set: RegSet) {
        for reg in (0..=SP).filter(|&reg| set & xbit(reg) != 0) {
            let value = hart.load(self.cx, I64, hart.x(reg));
            self.set_x(reg, value);
        }
        if set & FLAGS != 0 {
            let narrow = hart.load(self.cx, I32, hart.layout.nzcv);
            let value = self.cx.builder.ins().uextend(I64, narrow);
            self.set_flags_value(value);
        }
        for reg in (0..32u8).filter(|&reg| set & vbit(reg) != 0) {
            let value = hart.load(self.cx, I8X16, hart.v(reg));
            self.set_v(reg, value);
        }
    }

    /// Entry: at the region's head, at another of its entries, or somewhere else, which is
    /// refused before anything runs: the table of regions holds one function per slot, and
    /// two addresses can share a slot.
    fn region_entry(&mut self, region: &Region, flow: &Flow, pc: Value) -> WasmResult<()> {
        let Some(hart) = self.hart else { return Ok(()) };
        let Some(&(head_index, head_block)) = self.ir_blocks.get(&region.head) else {
            self.cx.trap_unreachable();
            return Ok(());
        };
        let zero = self.iconst(0);
        self.cx.builder.def_var(hart.ticks, zero);
        let at_head = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, pc, region.head as i64);
        let fast = self.cx.builder.create_block();
        let slow = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(slow);
        self.cx.builder.ins().brif(at_head, fast, &[], slow, &[]);

        self.cx.builder.switch_to_block(fast);
        self.reload(flow.live_in(head_index))?;
        self.cx.builder.ins().jump(head_block, &[]);

        self.cx.builder.switch_to_block(slow);
        let others: Vec<(u64, usize, cranelift_codegen::ir::Block)> = region
            .entries
            .iter()
            .filter(|&&entry| entry != region.head)
            .filter_map(|&entry| self.ir_blocks.get(&entry).map(|&(index, block)| (entry, index, block)))
            .collect();
        if others.is_empty() {
            self.stop(pc);
            return Ok(());
        }
        let refused = self.cx.builder.create_block();
        let inside = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(refused);
        self.cx.builder.set_cold_block(inside);
        let offset = self.cx.builder.ins().iadd_imm_s(pc, (self.func.start as i64).wrapping_neg());
        let size = self.func.end.saturating_sub(self.func.start) as i64;
        let within = self.cx.builder.ins().icmp_imm_u(IntCC::UnsignedLessThan, offset, size);
        self.cx.builder.ins().brif(within, inside, &[], refused, &[]);

        self.cx.builder.switch_to_block(inside);
        let mut switch = Switch::new();
        let mut steps = Vec::new();
        for (entry, index, block) in others {
            let step = self.cx.builder.create_block();
            self.cx.builder.set_cold_block(step);
            switch.set_entry(u128::from(entry.saturating_sub(self.func.start)), step);
            steps.push((step, index, block));
        }
        switch.emit(self.cx.builder, offset, refused);
        for (step, index, block) in steps {
            self.cx.builder.switch_to_block(step);
            self.reload(flow.live_in(index))?;
            self.cx.builder.ins().jump(block, &[]);
        }

        // The address goes back as it came, nothing having run.
        self.cx.builder.switch_to_block(refused);
        self.stop(pc);
        Ok(())
    }

    /// Fills the blocks the engine's preemption checks branch to when a signal poll is
    /// requested. Each stores what the region changed and where it is, and returns [`POLL`].
    fn region_polls(&mut self, pc: Value) -> WasmResult<()> {
        let Some(hart) = self.hart else { return Ok(()) };
        if let Some(poll) = self.cx.entry_poll() {
            self.cx.builder.set_cold_block(poll);
            self.cx.builder.switch_to_block(poll);
            // Before the entry block: nothing was loaded, nothing ran.
            let zero = self.iconst(0);
            self.cx.builder.def_var(hart.ticks, zero);
            hart.store(self.cx, pc, hart.layout.pc);
            let code = self.iconst(POLL);
            self.stop(code);
        }
        for (poll, start, dirty) in std::mem::take(&mut self.polls) {
            self.cx.builder.switch_to_block(poll);
            self.flush(dirty)?;
            let at = self.iconst(start);
            hart.store(self.cx, at, hart.layout.pc);
            let code = self.iconst(POLL);
            self.stop(code);
        }
        Ok(())
    }

    /// Counts the instructions of a block being entered.
    pub(super) fn region_tick(&mut self, insts: usize) {
        let Some(hart) = self.hart else { return };
        let so_far = self.cx.builder.use_var(hart.ticks);
        let now = self.cx.builder.ins().iadd_imm_s(so_far, i64::try_from(insts).unwrap_or(0));
        self.cx.builder.def_var(hart.ticks, now);
    }

    /// Before a load or store: stores the registers changed since the last one, so that the
    /// hart is the state before the instruction if the access faults. Its address is
    /// recovered from the module's address map.
    pub(super) fn region_sync(&mut self) {
        if let Some(hart) = self.hart.filter(|_| self.dirty != 0) {
            self.region_flush(hart, self.dirty);
            self.dirty = 0;
        }
    }

    /// A `br`, a `blr` or a `ret`: leaves with the address in its register, a `blr` after
    /// writing the link register. A `blr` to the region's head and a `ret` to where one of
    /// its calls returns stay in the region instead, when it tests for them
    /// (`Region::local_call`, `Region::local_returns`).
    ///
    /// The address is left in the hart's `pc` too: it may be the value that stands for a stop
    /// ([`POLL`]), which no instruction is at, and whoever gets that looks there.
    pub(super) fn region_leave(&mut self, pc: u64, inst: &Inst, term: Term, dirty: RegSet) -> WasmResult<()> {
        let Some(hart) = self.hart else { return Ok(()) };
        let target = self.x(inst.rn);
        let local: Vec<u64> = match term {
            Term::Call { .. } => {
                let link = self.iconst(pc.wrapping_add(INST_BYTES));
                self.set_x(LR, link);
                self.local_call.into_iter().collect()
            }
            Term::Ret => self.local_returns.clone(),
            _ => Vec::new(),
        };
        for addr in local {
            let Some(block) = self.ir_block(addr) else { continue };
            let hit = self.cx.builder.ins().icmp_imm_u(IntCC::Equal, target, addr as i64);
            let miss = self.cx.builder.create_block();
            self.cx.builder.ins().brif(hit, block, &[], miss, &[]);
            self.cx.builder.switch_to_block(miss);
        }
        self.flush(dirty)?;
        hart.store(self.cx, target, hart.layout.pc);
        self.exit(target);
        Ok(())
    }

    /// Adds the instructions the region ran to the hart's count.
    fn region_count(&mut self, hart: Hart) {
        let ticks = self.cx.builder.use_var(hart.ticks);
        let before = hart.load(self.cx, I64, hart.layout.instret);
        let after = self.cx.builder.ins().iadd(before, ticks);
        hart.store(self.cx, after, hart.layout.instret);
    }

    /// Returns `value` to the loop that runs regions.
    pub(super) fn region_return(&mut self, value: Value) {
        let Some(hart) = self.hart else { return };
        self.region_count(hart);
        self.cx.return_(&[value]);
    }

    /// Goes on at `pc`, in whatever the table of regions holds for it: the region that starts
    /// there, another whose address shares the slot, or the function that only returns its
    /// argument. Each returns, in the end, the address to continue at to the loop that called
    /// the first region. A tail call, so a chain of regions is as deep as one.
    pub(super) fn region_continue(&mut self, pc: Value) -> WasmResult<()> {
        let Some(hart) = self.hart else { return Ok(()) };
        self.region_count(hart);
        // `region::slot`.
        let word = self.cx.builder.ins().ushr_imm_u(pc, 2);
        let high = self.cx.builder.ins().ushr_imm_u(word, 16);
        let mixed = self.cx.builder.ins().bxor(word, high);
        let masked = self.cx.builder.ins().band_imm_u(mixed, i64::from(hart.slot_mask));
        let slot = self.cx.builder.ins().ireduce(I32, masked);
        self.cx.return_call_indirect(REGIONS_TABLE, REGION_TYPE, slot, &[hart.cpu, pc])
    }
}
