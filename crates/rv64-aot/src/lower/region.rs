//! What a region of generated code does differently from a function of an executable
//! (`crate::region`): its registers are a hart in host memory, and every way out of it is a
//! return to the loop that also runs the interpreter.

use std::collections::BTreeMap;

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::types::{F64, I32, I64};
use cranelift_codegen::ir::{AliasRegionData, InstBuilder, MemFlagsData, Type, Value};
use cranelift_frontend::{Switch, Variable};
use wasmos_rv64::HartLayout;
use wasmtime_environ::WasmResult;
use wasmtime_internal_cranelift::ForeignCx;

use super::thread::ThreadLayout;
use super::{exits, Layout, Lower, SignalLayout};
use crate::decode::{Inst, RegSet};
use crate::flow::{self, Flow};
use crate::region::{Region, Target, POLL};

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
    code_base: u64,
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
            typed_ecalls: BTreeMap::new(),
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
                rt_sigaction: None,
                deliver_func: 0,
                return_func: 0,
                action_func: 0,
                return_addr: 0,
                return_addr_global: None,
            },
            threads: ThreadLayout { thread_clone: None, mmap: None, munmap: None, madvise: None, clone_func: 0 },
            vector_func: 0,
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

    let xv = (0..32).map(|_| cx.builder.declare_var(I64)).collect();
    let fv = (0..32).map(|_| cx.builder.declare_var(F64)).collect();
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
        code_base: target.code_base,
        ticks,
        slot_mask: target.table_slots.saturating_sub(1),
    };
    let mut lower = Lower {
        cx,
        prog: None,
        layout: &layout,
        func: &region.func,
        xv,
        fv,
        tmp,
        dispatch_pc,
        dispatch,
        ir_blocks,
        twin: true,
        polls: Vec::new(),
        has_sc: false,
        at: 0,
        dirty: 0,
        fault: None,
        checked: 0,
        exits: exits::Exits::default(),
        hart: Some(hart),
        local_call: region.local_call,
        local_returns: region.local_returns.clone(),
        region_loc: crate::region::SRCLOC_BASE.saturating_add(1),
        bias: None,
    };
    lower.region_entry(region, &flow, pc)?;
    for (i, block) in region.blocks.iter().enumerate() {
        lower.block(i, block, &flow)?;
    }
    lower.region_polls(pc)?;
    lower.fill_exits()?;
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

    const fn reg(base: usize, reg: u8) -> usize {
        base.saturating_add((reg as usize).saturating_mul(8))
    }

    pub(super) fn load_x(self, cx: &mut ForeignCx<'_, '_, '_>, reg: u8) -> Value {
        self.load(cx, I64, Self::reg(self.layout.x, reg))
    }

    pub(super) fn store_x(self, cx: &mut ForeignCx<'_, '_, '_>, reg: u8, value: Value) {
        self.store(cx, value, Self::reg(self.layout.x, reg));
    }

    pub(super) fn load_f(self, cx: &mut ForeignCx<'_, '_, '_>, reg: u8) -> Value {
        self.load(cx, F64, Self::reg(self.layout.f, reg))
    }

    pub(super) fn store_f(self, cx: &mut ForeignCx<'_, '_, '_>, reg: u8, value: Value) {
        self.store(cx, value, Self::reg(self.layout.f, reg));
    }
}

impl Lower<'_, '_, '_, '_> {
    /// Entry: at the region's head, at another of its entries, or (never, from a caller that
    /// keeps its map of entries right) somewhere else, which is refused before anything runs.
    fn region_entry(&mut self, region: &Region, flow: &Flow, pc: Value) -> WasmResult<()> {
        let Some(hart) = self.hart else { return Ok(()) };
        let Some(&(head_index, head_block)) = self.ir_blocks.get(&region.head) else {
            self.cx.trap_unreachable();
            return Ok(());
        };
        let zero = self.iconst(0);
        self.cx.builder.def_var(hart.ticks, zero);
        let head = self.iconst(region.head);
        let at_head = self.cx.builder.ins().icmp(IntCC::Equal, pc, head);
        let fast = self.cx.builder.create_block();
        let slow = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(slow);
        self.cx.builder.ins().brif(at_head, fast, &[], slow, &[]);

        self.cx.builder.switch_to_block(fast);
        self.reload(flow.live_in(head_index))?;
        self.cx.builder.ins().jump(head_block, &[]);

        if region.entries.len() <= 1 {
            self.cx.builder.switch_to_block(slow);
            self.stop(pc);
            return Ok(());
        }

        let refused = self.cx.builder.create_block();
        let in_func = self.cx.builder.create_block();
        self.cx.builder.set_cold_block(refused);
        self.cx.builder.set_cold_block(in_func);
        self.cx.builder.switch_to_block(slow);
        let offset = self.cx.builder.ins().iadd_imm_s(pc, (self.func.start as i64).wrapping_neg());
        let size = self.func.end.saturating_sub(self.func.start) as i64;
        let inside = self.cx.builder.ins().icmp_imm_u(IntCC::UnsignedLessThan, offset, size);
        self.cx.builder.ins().brif(inside, in_func, &[], refused, &[]);

        self.cx.builder.switch_to_block(in_func);
        let mut switch = Switch::new();
        let mut trampolines = Vec::new();
        for &entry in &region.entries {
            if entry == region.head {
                continue;
            }
            if let Some(&(entry_idx, block)) = self.ir_blocks.get(&entry) {
                let tramp = self.cx.builder.create_block();
                self.cx.builder.set_cold_block(tramp);
                switch.set_entry(u128::from(entry.saturating_sub(self.func.start)), tramp);
                trampolines.push((tramp, entry_idx, block));
            }
        }
        switch.emit(self.cx.builder, offset, refused);

        for (tramp, entry_idx, block) in trampolines {
            self.cx.builder.switch_to_block(tramp);
            self.reload(flow.live_in(entry_idx))?;
            self.cx.builder.ins().jump(block, &[]);
        }

        // Not an entry of this region: the table of regions holds one function per slot, and
        // two addresses can share a slot. The address goes back as it came, nothing having run.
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

    /// Before a load or store: flushes any registers dirtied since the last sync so the hart
    /// holds exact register state if the access faults (`pc` is recovered from the module's
    /// address map via `srcloc`).
    pub(super) fn region_sync(&mut self) -> WasmResult<()> {
        if self.hart.is_some() && self.dirty != 0 {
            self.flush(self.dirty)?;
            self.dirty = 0;
        }
        Ok(())
    }

    /// A `jalr`: leaves with the address it computed, after writing the link register. A
    /// target at or above the code base loses its low bit; one below it is a table index or
    /// the return sentinel and is used as computed (`docs/arch.md` §8.3).
    pub(super) fn region_jalr(&mut self, pc: u64, inst: &Inst, is_ret: bool, dirty: RegSet) -> WasmResult<()> {
        let Some(hart) = self.hart else { return Ok(()) };
        let base = self.x(inst.rs1);
        let sum = self.cx.builder.ins().iadd_imm_s(base, inst.imm);
        let even = self.cx.builder.ins().band_imm_s(sum, !1);
        let code_base = self.iconst(hart.code_base);
        let is_code = self.cx.builder.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, sum, code_base);
        let target = self.cx.builder.ins().select(is_code, even, sum);
        let link = self.iconst(pc.wrapping_add(u64::from(inst.len)));
        self.set_x(inst.rd, link);
        if !is_ret && crate::program::is_link(inst.rd) {
            if let Some(head_pc) = self.local_call {
                if let Some(block) = self.ir_block(head_pc) {
                    let leave = self.cx.builder.create_block();
                    let want = self.iconst(head_pc);
                    let hit = self.cx.builder.ins().icmp(IntCC::Equal, target, want);
                    self.cx.builder.ins().brif(hit, block, &[], leave, &[]);
                    self.cx.builder.switch_to_block(leave);
                }
            }
        } else if is_ret && !self.local_returns.is_empty() {
            for i in 0..self.local_returns.len() {
                if let Some(&ret_pc) = self.local_returns.get(i) {
                    if let Some(block) = self.ir_block(ret_pc) {
                        let next_check = self.cx.builder.create_block();
                        let want = self.iconst(ret_pc);
                        let hit = self.cx.builder.ins().icmp(IntCC::Equal, target, want);
                        self.cx.builder.ins().brif(hit, block, &[], next_check, &[]);
                        self.cx.builder.switch_to_block(next_check);
                    }
                }
            }
        }
        self.flush(dirty)?;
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
        let half = self.cx.builder.ins().ushr_imm_u(pc, 1);
        let high = self.cx.builder.ins().ushr_imm_u(half, 16);
        let mixed = self.cx.builder.ins().bxor(half, high);
        let masked = self.cx.builder.ins().band_imm_u(mixed, i64::from(hart.slot_mask));
        let slot = self.cx.builder.ins().ireduce(I32, masked);
        self.cx.return_call_indirect(REGIONS_TABLE, REGION_TYPE, slot, &[hart.cpu, pc])
    }
}
