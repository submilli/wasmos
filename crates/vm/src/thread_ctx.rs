//! Explicit static and dynamic VM thread-context models and `dylink.0` global swapping
//! (`docs/arch.md` §9.2, `docs/abi.md` §7.2, §13; `docs/arch-plan.md` M5-01).
//!
//! # Thread Context Models
//!
//! Threads of one guest process are cooperatively/preemptively scheduled fibers inside that
//! process's single `wasmtime::Store<StoreData>`. Because at most one vCPU owns a [`ProcessVm`] at
//! any instant, sibling threads never execute in parallel (`docs/arch.md` §4.2, §9.1), which makes
//! two distinct per-link-mode context representations sound:
//!
//! | Link mode | Representation | Context switch (`activate` / `save`) |
//! |---|---|---|
//! | [`ThreadLinkMode::Static`] | [`StaticThreadContext`]: each thread owns a dedicated `Instance` of the static module (recycled via [`PooledThreadInstance`] on exit) with private `__stack_pointer`, `__tls_base`, and `submilli.__kernel_block` globals | **No-op** — each fiber steps its own `Instance` directly |
//! | [`ThreadLinkMode::Dynamic`] | [`DynamicThreadContext`]: all threads run fibers over [`DynamicProcessVm`]'s single set of PIE + library `Instance`s | **Global swap** (see below) + lazy DTV growth for libraries loaded via `dlopen` |
//!
//! # Dynamic-Linking Global Swap Protocol
//!
//! In a `dylink.0` process, all modules import one shared `env.__stack_pointer`, one shared
//! `submilli.__kernel_block`, and shared `GOT.mem.*` / `GOT.func.*` globals, while each module
//! defines its own exported `__tls_base` global. Before stepping thread `tid`'s fiber
//! ([`activate_thread_before_step`]):
//!
//! 1. **Lazy dynamic TLS / DTV growth ([`ensure_thread_tls_allocated`]):** if another thread loaded
//!    new shared objects via `dlopen` since `tid` was created or last stepped
//!    (`dso_tls_bases.len() < dyn_state.modules.len()`), the VM allocates a zero-filled
//!    `KernelVmaKind::Dylink` VMA covering every new DSO with `tls_size > 0` (honoring `tls_align`,
//!    including alignments above `PAGE_SIZE`), runs each DSO's `__wasm_init_tls` (and
//!    `__wasm_apply_global_tls_relocs` if exported), appends the new addresses to `tid`'s
//!    `dso_tls_bases` (the per-thread DTV), and records the VMA on `ThreadEntry::tls_vmas` so
//!    thread exit and `fork` reclaim it.
//! 2. **Global swap-in ([`swap_in_dynamic_thread_globals`]):**
//!    - `env.__stack_pointer` ← `ctx.saved_sp`
//!    - `submilli.__kernel_block` ← `ctx.kb_addr`
//!    - For every loaded DSO `i`: if its exported `__tls_base` differs from `ctx.dso_tls_bases[i]`,
//!      writes `ctx.dso_tls_bases[i]` and calls `__wasm_apply_global_tls_relocs` (if present) so
//!      module-internal `$GOT.tls.internal.*` globals point at `tid`'s TLS block.
//!    - For every cross-DSO TLS `GOT.mem.<sym>` entry `(sym, got_g, def_idx, offset)` in
//!      `dyn_state.tls_got_relocs`: writes `ctx.dso_tls_bases[def_idx] + offset` to `got_g`.
//! 3. **Global save-out ([`save_thread_after_step`]):** once `step_task_fiber` yields, suspends, or
//!    completes, reads shared `env.__stack_pointer` back into `ctx.saved_sp`.

#![forbid(unsafe_code)]

use wasmos_kernel::mm::KernelVmaKind;
use wasmtime::{Global, Instance, Store, TypedFunc, Val};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_wasm_exec_error};
use crate::memory::{WASM_PAGE_SIZE, align_up_pow2, alloc_kernel_vma, free_kernel_vma};
use crate::os::Os;
use crate::process_vm::{PooledThreadInstance, ProcessVm};
use crate::state::{DynamicProcessVm, StoreData};

type DsoTlsAllocSpec = (
    Option<Global>,
    u64,
    u64,
    Option<TypedFunc<i64, ()>>,
    Option<TypedFunc<(), ()>>,
);
type DsoTlsSwapSpec = (Option<Global>, Option<TypedFunc<(), ()>>, i64);

/// Guest link mode governing how a [`ProcessVm`] represents and switches per-thread VM state
/// (`docs/arch.md` §9.2, `docs/abi.md` §7.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThreadLinkMode {
    /// Single statically linked Wasm (or ahead-of-time translated RV64) module: one `Instance`
    /// per live thread, zero global swaps on context switch, pooled instances on thread exit.
    Static,
    /// Position-independent `dylink.0` executable + shared libraries: one shared set of DSO
    /// `Instance`s per process, swapping SP, kernel-block, and TLS globals on context switch.
    Dynamic,
}

/// Per-thread VM handles for a statically linked process (`docs/arch.md` §9.2).
#[derive(Clone, Copy)]
pub(crate) struct StaticThreadContext {
    /// Dedicated module `Instance` owned by this thread while alive.
    pub(crate) instance: Instance,
    /// Instance-private exported `__stack_pointer` `(mut i64)` global.
    pub(crate) stack_pointer: Global,
    /// Instance-private exported `__tls_base` `(mut i64)` global.
    pub(crate) tls_base: Global,
    /// Instance-private imported `submilli.__kernel_block` `(mut i64)` global, if imported.
    pub(crate) kb_global: Option<Global>,
    /// Linear-memory address of this thread's 128-byte kernel block.
    pub(crate) kb_addr: u64,
}

impl StaticThreadContext {
    /// Reads this thread's live `__stack_pointer` directly from its private `Instance` global.
    pub(crate) fn read_sp(&self, store: &mut Store<StoreData>) -> i64 {
        self.stack_pointer.get(store).i64().unwrap_or(0)
    }

    /// Reads this thread's live `__tls_base` directly from its private `Instance` global.
    pub(crate) fn read_tls_base(&self, store: &mut Store<StoreData>) -> i64 {
        self.tls_base.get(store).i64().unwrap_or(0)
    }

    /// Converts an exited static thread's private `Instance` and globals into a reusable pool item.
    #[must_use]
    pub(crate) fn into_pooled(self) -> PooledThreadInstance {
        PooledThreadInstance {
            instance: self.instance,
            kb_global: self.kb_global,
            tls_base: self.tls_base,
            stack_pointer: self.stack_pointer,
        }
    }
}

/// Per-thread saved VM state for a dynamically linked (`dylink.0`) process (`docs/arch.md` §9.2).
pub(crate) struct DynamicThreadContext {
    /// Main PIE `Instance` (`_start`) for the initial thread, or libc `Instance`
    /// (`__submilli_thread_start`) for cloned threads.
    pub(crate) entry_instance: Instance,
    /// Saved `env.__stack_pointer` value restored before stepping and updated after stepping.
    pub(crate) saved_sp: i64,
    /// Linear-memory address of this thread's 128-byte kernel block (`submilli.__kernel_block`).
    pub(crate) kb_addr: u64,
    /// Per-DSO `__tls_base` addresses (the VM's per-thread DTV), indexed by
    /// `DynamicProcessVm::modules` index (`0` when `tls_size == 0`).
    pub(crate) dso_tls_bases: Vec<i64>,
}

/// Explicit static-vs-dynamic per-thread VM context (`docs/arch.md` §9.2; M5-01).
pub(crate) enum ThreadContext {
    Static(StaticThreadContext),
    Dynamic(DynamicThreadContext),
}

impl ThreadContext {
    #[must_use]
    pub(crate) const fn entry_instance(&self) -> Instance {
        match self {
            Self::Static(s) => s.instance,
            Self::Dynamic(d) => d.entry_instance,
        }
    }

    #[must_use]
    pub(crate) const fn kb_addr(&self) -> u64 {
        match self {
            Self::Static(s) => s.kb_addr,
            Self::Dynamic(d) => d.kb_addr,
        }
    }

    /// Returns the `Global` holding the active `__stack_pointer` while this thread executes on a
    /// fiber (its private global in static mode, or `dyn_state.stack_pointer` in dynamic mode).
    #[must_use]
    pub(crate) fn active_sp_global(&self, dyn_state: Option<&DynamicProcessVm>) -> Option<Global> {
        match self {
            Self::Static(s) => Some(s.stack_pointer),
            Self::Dynamic(_) => dyn_state.map(|ds| ds.stack_pointer),
        }
    }

    /// Returns this thread's current C stack pointer (`i64`).
    #[cfg(test)]
    pub(crate) fn current_sp(&self, store: &mut Store<StoreData>) -> i64 {
        match self {
            Self::Static(s) => s.read_sp(store),
            Self::Dynamic(d) => d.saved_sp,
        }
    }

    #[must_use]
    pub(crate) fn dso_tls_bases(&self) -> &[i64] {
        match self {
            Self::Static(_) => &[],
            Self::Dynamic(d) => &d.dso_tls_bases,
        }
    }

    pub(crate) fn as_dynamic_mut(&mut self) -> Option<&mut DynamicThreadContext> {
        match self {
            Self::Static(_) => None,
            Self::Dynamic(d) => Some(d),
        }
    }
}

/// Computes the byte reservation required inside a `WASM_PAGE_SIZE`-aligned VMA to pack a list of
/// `(tls_size, tls_align)` TLS blocks, accounting for extra head padding if any `tls_align`
/// exceeds `WASM_PAGE_SIZE`.
#[must_use]
pub(crate) fn compute_tls_slab_bytes(specs: impl IntoIterator<Item = (u64, u64)>) -> (u64, u64) {
    let mut total = 0_u64;
    let mut max_align = 16_u64;
    for (sz, al) in specs {
        if sz > 0 {
            let eff_al = al.max(16);
            max_align = max_align.max(eff_al);
            total = align_up_pow2(total, eff_al).saturating_add(sz);
        }
    }
    if total == 0 {
        return (0, 16);
    }
    let head_pad = max_align.saturating_sub(WASM_PAGE_SIZE);
    (total.saturating_add(head_pad), max_align)
}

/// Lazily allocates and initializes TLS blocks for any DSOs loaded via `dlopen` since `tid` last
/// ran, growing `tid`'s `dso_tls_bases` DTV to match `dyn_state.modules.len()` and recording any
/// newly mapped VMA on `ThreadEntry::tls_vmas`.
pub(crate) async fn ensure_thread_tls_allocated(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    let missing_tls = {
        let Some(ds) = &proc_vm.dyn_state else {
            return Ok(());
        };
        let Some(tv) = proc_vm.get_thread(tid) else {
            return Ok(());
        };
        let ThreadContext::Dynamic(dctx) = &tv.ctx else {
            return Ok(());
        };
        if dctx.dso_tls_bases.len() < ds.modules.len() {
            let old_len = dctx.dso_tls_bases.len();
            let tail: Vec<DsoTlsAllocSpec> = ds
                .modules
                .get(old_len..)
                .unwrap_or(&[])
                .iter()
                .map(|m| {
                    (
                        m.tls_base,
                        m.tls_size,
                        m.tls_align,
                        m.init_tls_fn.clone(),
                        m.apply_global_tls_relocs_fn.clone(),
                    )
                })
                .collect();
            Some((proc_vm.memory, tail))
        } else {
            None
        }
    };

    let Some((mem, tail_specs)) = missing_tls else {
        return Ok(());
    };
    let (total_bytes, max_align) =
        compute_tls_slab_bytes(tail_specs.iter().map(|&(_, sz, al, _, _)| (sz, al)));
    let (mut cursor, allocated_vma) = if total_bytes > 0 {
        let (base, alloc_bytes) = alloc_kernel_vma(
            os,
            &mut proc_vm.store,
            mem,
            proc_vm.pid,
            total_bytes,
            KernelVmaKind::Dylink,
        )?;
        (align_up_pow2(base, max_align), Some((base, alloc_bytes)))
    } else {
        (0, None)
    };

    let init_res: VmResult<Vec<i64>> = async {
        let mut new_bases = Vec::with_capacity(tail_specs.len());
        for (g_opt, sz, al, init_opt, reloc_opt) in tail_specs {
            if sz == 0 {
                new_bases.push(0);
                continue;
            }
            cursor = align_up_pow2(cursor, al.max(16));
            let ptr = cursor;
            cursor = cursor.saturating_add(sz);
            let ptr_i64 = i64::from_ne_bytes(ptr.to_ne_bytes());
            if let Some(g) = g_opt {
                g.set(&mut proc_vm.store, Val::I64(ptr_i64))
                    .map_err(KernelBug::Engine)?;
            }
            if let Some(init_fn) = init_opt {
                if let Err(e) = init_fn.call_async(&mut proc_vm.store, ptr_i64).await {
                    let sig = classify_wasm_exec_error(&mut proc_vm.store, e)?;
                    return Err(GuestFault::trap(sig, "__wasm_init_tls trapped").into());
                }
            }
            if let Some(reloc_fn) = reloc_opt {
                if let Err(e) = reloc_fn.call_async(&mut proc_vm.store, ()).await {
                    let sig = classify_wasm_exec_error(&mut proc_vm.store, e)?;
                    return Err(
                        GuestFault::trap(sig, "__wasm_apply_global_tls_relocs trapped").into(),
                    );
                }
            }
            new_bases.push(ptr_i64);
        }
        Ok(new_bases)
    }
    .await;

    let new_bases = match init_res {
        Ok(v) => v,
        Err(e) => {
            if let Some((vma_addr, vma_len)) = allocated_vma {
                free_kernel_vma(os, &mut proc_vm.store, mem, proc_vm.pid, vma_addr, vma_len)?;
            }
            return Err(e);
        }
    };

    if let Some(vma) = allocated_vma {
        let mut kernel = os.lock_kernel()?;
        if let Some(t) = kernel.threads.get_mut(&tid) {
            t.tls_vmas.push(vma);
        }
    }
    if let Some(dctx) = proc_vm
        .get_thread_mut(tid)
        .and_then(|tv| tv.ctx.as_dynamic_mut())
    {
        dctx.dso_tls_bases.extend_from_slice(&new_bases);
    }
    Ok(())
}

/// Swaps `dctx` (`saved_sp`, `kb_addr`, per-DSO `__tls_base` + global TLS relocs, and `GOT.mem`
/// TLS relocations) into `dyn_state`'s shared globals inside `store`.
pub(crate) async fn swap_in_dynamic_thread_globals(
    store: &mut Store<StoreData>,
    dyn_state: &DynamicProcessVm,
    dctx: &DynamicThreadContext,
) -> VmResult<()> {
    let dso_globals: Vec<DsoTlsSwapSpec> = dyn_state
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| {
            (
                m.tls_base,
                m.apply_global_tls_relocs_fn.clone(),
                dctx.dso_tls_bases.get(i).copied().unwrap_or(0),
            )
        })
        .collect();
    let tls_relocs: Vec<(Global, i64)> = dyn_state
        .tls_got_relocs
        .iter()
        .map(|&(_, _, g, idx, off)| {
            let base_i64 = dctx.dso_tls_bases.get(idx).copied().unwrap_or(0);
            let base_u64 = u64::from_ne_bytes(base_i64.to_ne_bytes());
            let val_u64 = base_u64.wrapping_add(off);
            (g, i64::from_ne_bytes(val_u64.to_ne_bytes()))
        })
        .collect();
    let kb_i64 = i64::from_ne_bytes(dctx.kb_addr.to_ne_bytes());

    dyn_state
        .stack_pointer
        .set(&mut *store, Val::I64(dctx.saved_sp))
        .map_err(KernelBug::Engine)?;
    dyn_state
        .kernel_block_ptr
        .set(&mut *store, Val::I64(kb_i64))
        .map_err(KernelBug::Engine)?;

    for (g_opt, reloc_fn_opt, tbase) in dso_globals {
        if let Some(g) = g_opt {
            if g.get(&mut *store).i64() != Some(tbase) {
                g.set(&mut *store, Val::I64(tbase))
                    .map_err(KernelBug::Engine)?;
                if let Some(reloc_fn) = reloc_fn_opt {
                    if let Err(e) = reloc_fn.call_async(&mut *store, ()).await {
                        let sig = classify_wasm_exec_error(store, e)?;
                        return Err(
                            GuestFault::trap(sig, "__wasm_apply_global_tls_relocs trapped").into(),
                        );
                    }
                }
            }
        }
    }
    for (got_g, val) in tls_relocs {
        got_g
            .set(&mut *store, Val::I64(val))
            .map_err(KernelBug::Engine)?;
    }
    Ok(())
}

/// Saves shared `env.__stack_pointer` back into `dctx.saved_sp` after a dynamic fiber step.
pub(crate) fn save_out_dynamic_thread_globals(
    store: &mut Store<StoreData>,
    dyn_state: &DynamicProcessVm,
    dctx: &mut DynamicThreadContext,
) {
    dctx.saved_sp = dyn_state.stack_pointer.get(store).i64().unwrap_or(0);
}

/// Activates `tid`'s [`ThreadContext`] on `proc_vm` right before stepping its fiber:
/// - [`ThreadContext::Static`]: structural no-op (each fiber owns its private `Instance`).
/// - [`ThreadContext::Dynamic`]: grows `dso_tls_bases` for any newly `dlopen`ed libraries and
///   swaps `tid`'s saved globals into `DynamicProcessVm`.
pub(crate) async fn activate_thread_before_step(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    if proc_vm.link_mode() == ThreadLinkMode::Static {
        // The threads of a linked RISC-V process share one register file (`rv64_link`).
        if let Some(linked) = proc_vm.rv64.as_mut() {
            linked.activate(&mut proc_vm.store, tid)?;
        }
        return Ok(());
    }
    ensure_thread_tls_allocated(os, proc_vm, tid).await?;
    let ProcessVm {
        store,
        dyn_state,
        threads,
        ..
    } = proc_vm;
    let Some(ds) = dyn_state.as_ref() else {
        return Ok(());
    };
    let Some(tv) = threads.get(&tid) else {
        return Ok(());
    };
    let ThreadContext::Dynamic(dctx) = &tv.ctx else {
        return Ok(());
    };
    swap_in_dynamic_thread_globals(store, ds, dctx).await
}

/// Saves `tid`'s [`ThreadContext`] after its fiber yields, suspends, or completes:
/// - [`ThreadContext::Static`]: structural no-op.
/// - [`ThreadContext::Dynamic`]: snapshots `env.__stack_pointer` into `dctx.saved_sp`.
pub(crate) fn save_thread_after_step(proc_vm: &mut ProcessVm, tid: i32) {
    let ProcessVm {
        store,
        dyn_state,
        threads,
        ..
    } = proc_vm;
    let Some(ds) = dyn_state.as_ref() else {
        return;
    };
    let Some(dctx) = threads.get_mut(&tid).and_then(|tv| tv.ctx.as_dynamic_mut()) else {
        return;
    };
    save_out_dynamic_thread_globals(store, ds, dctx);
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "thread_ctx_tests.rs"]
mod tests;
