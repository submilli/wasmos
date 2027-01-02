//! Explicit static and dynamic VM thread-context models (`docs/arch.md` §9.2, `docs/abi.md`
//! §7.2, §13; `docs/arch-plan.md` M5-01).
//!
//! # Thread Context Models
//!
//! A thread of a guest process is a thread of the engine in that process's store, and what
//! differs between the threads of a process is the engine's to keep: the globals that have a
//! value for each thread (`docs/wasm-engine.md` §3.8). A switch between threads writes nothing.
//!
//! | Link mode | What is a thread's own |
//! |---|---|
//! | [`ThreadLinkMode::Static`] | every mutable global the module defines (`__stack_pointer`, `__tls_base`) and the `submilli.__kernel_block` it imports; for a translated AArch64 executable, its register file. All threads run in the one `Instance` of the module. |
//! | [`ThreadLinkMode::Dynamic`] | `env.__stack_pointer`, `submilli.__kernel_block`, every mutable global a module defines (its `__tls_base` and what `__wasm_apply_global_tls_relocs` derives from it) and the `GOT.mem.*` globals, over [`DynamicProcessVm`]'s one set of PIE + library `Instance`s. |
//!
//! # What a dynamically linked process shares
//!
//! A `dylink.0` module keeps addresses in globals that are the same for every thread: its
//! `GOT.mem.*` entries and what its relocation functions compute. They are thread-scoped too,
//! because a module is compiled before anyone knows which of its `GOT.mem` imports name a
//! thread-local symbol, so the VM keeps them equal:
//!
//! - a new thread starts with a copy of its creator's globals ([`Thread::copy_globals_from`]),
//!   and is then given what is its own ([`apply_thread_tls`]): its stack pointer, its kernel
//!   block, a `__tls_base` for each module, and the cross-module TLS entries of the GOT;
//! - when a thread loads a library (`dlopen`), every other thread is given the loader's
//!   globals and then its own back ([`sync_thread_with`]), and a TLS block for each new
//!   module ([`ensure_thread_tls_allocated`], the per-thread DTV growing).
//!
//! A function that has to run for a thread that is suspended in a call of its own
//! (`__wasm_init_tls` for a library another thread loaded) runs on the store's own thread with
//! that thread's globals ([`Store::call_for`]). All of this rests on the threads of a process
//! running one at a time (`docs/arch.md` §4.2, §9.1).

#![forbid(unsafe_code)]

use wasmos_kernel::mm::KernelVmaKind;
use wasmos_wasm_engine::{Func, Global, Instance, Thread, Val};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_wasm_exec_error};
use crate::memory::{WASM_PAGE_SIZE, align_up_pow2, alloc_kernel_vma, free_kernel_vma};
use crate::os::Os;
use crate::process_vm::ProcessVm;
use crate::proc_store::Store;
use crate::state::DynamicProcessVm;

/// Guest link mode governing how a [`ProcessVm`] represents per-thread VM state
/// (`docs/arch.md` §9.2, `docs/abi.md` §7.2).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThreadLinkMode {
    /// Single statically linked Wasm (or ahead-of-time translated AArch64) module: one
    /// `Instance` for the process, whose mutable globals each thread has its own values of.
    Static,
    /// Position-independent `dylink.0` executable + shared libraries: one shared set of DSO
    /// `Instance`s per process, with SP, kernel-block, and TLS globals a thread's own.
    Dynamic,
}

/// Per-thread VM handles for a statically linked process (`docs/arch.md` §9.2). The handles
/// are the same for every thread of the process; the values are the thread's.
#[derive(Clone, Copy)]
pub(crate) struct StaticThreadContext {
    /// The module's `Instance`.
    pub(crate) instance: Instance,
    /// The exported `__stack_pointer` `(mut i64)` global.
    pub(crate) stack_pointer: Global,
    /// The exported `__tls_base` `(mut i64)` global.
    pub(crate) tls_base: Global,
    /// The imported `submilli.__kernel_block` `(mut i64)` global, if imported.
    pub(crate) kb_global: Option<Global>,
    /// Linear-memory address of this thread's 128-byte kernel block.
    pub(crate) kb_addr: u64,
}

impl StaticThreadContext {
    /// `thread`'s live `__stack_pointer`.
    pub(crate) fn read_sp(&self, thread: &Thread) -> i64 {
        thread.global(self.stack_pointer).ok().and_then(|sp| sp.i64()).unwrap_or(0)
    }

    /// `thread`'s live `__tls_base`.
    pub(crate) fn read_tls_base(&self, thread: &Thread) -> i64 {
        thread.global(self.tls_base).ok().and_then(|tls| tls.i64()).unwrap_or(0)
    }
}

/// Per-thread VM state for a dynamically linked (`dylink.0`) process (`docs/arch.md` §9.2).
pub(crate) struct DynamicThreadContext {
    /// Main PIE `Instance` (`_start`) for the initial thread, or libc `Instance`
    /// (`__submilli_thread_start`) for cloned threads.
    pub(crate) entry_instance: Instance,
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

    /// Returns the `Global` holding `__stack_pointer`, which each thread has its own value of
    /// (the module's in static mode, `dyn_state.stack_pointer` in dynamic mode).
    #[must_use]
    pub(crate) fn active_sp_global(&self, dyn_state: Option<&DynamicProcessVm>) -> Option<Global> {
        match self {
            Self::Static(s) => Some(s.stack_pointer),
            Self::Dynamic(_) => dyn_state.map(|ds| ds.stack_pointer),
        }
    }

    /// Returns `thread`'s current C stack pointer (`i64`).
    pub(crate) fn current_sp(&self, thread: &Thread, dyn_state: Option<&DynamicProcessVm>) -> i64 {
        let sp = self.active_sp_global(dyn_state).and_then(|global| thread.global(global).ok());
        sp.and_then(|sp| sp.i64()).unwrap_or(0)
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

/// `value` as the `i64` of a global.
const fn word(value: u64) -> Val {
    Val::I64(value.cast_signed())
}

/// Runs a TLS function of a module for `thread`, which may be suspended in a call of its own.
pub(crate) fn call_tls_fn(store: &mut Store, thread: &Thread, func: Func, args: &[Val], what: &'static str) -> VmResult<()> {
    match store.call_for(thread, func, args) {
        Ok(_) => Ok(()),
        Err(e) => Err(GuestFault::trap(classify_wasm_exec_error(e)?, what).into()),
    }
}

/// Gives `thread` what is its own of a dynamically linked process, for the modules from
/// `first` on: each module's `__tls_base` from `dctx.dso_tls_bases`, with
/// `__wasm_apply_global_tls_relocs` run for it (if exported) so the module's internal TLS
/// globals point at the thread's block; and every cross-DSO TLS `GOT.mem.<sym>` entry of
/// `dyn_state.tls_got_relocs`, which is the defining module's base plus the symbol's offset.
pub(crate) fn apply_thread_tls(
    store: &mut Store,
    dyn_state: &DynamicProcessVm,
    thread: &Thread,
    dctx: &DynamicThreadContext,
    first: usize,
) -> VmResult<()> {
    for (i, module) in dyn_state.modules.iter().enumerate().skip(first) {
        let (Some(global), Some(&base)) = (module.tls_base, dctx.dso_tls_bases.get(i)) else { continue };
        thread.set_global(global, Val::I64(base)).map_err(KernelBug::Engine)?;
        if let Some(reloc_fn) = module.apply_global_tls_relocs_fn {
            call_tls_fn(store, thread, reloc_fn, &[], "__wasm_apply_global_tls_relocs trapped")?;
        }
    }
    for &(_, _, got, idx, off) in &dyn_state.tls_got_relocs {
        let base = dctx.dso_tls_bases.get(idx).copied().unwrap_or(0);
        thread.set_global(got, word(base.cast_unsigned().wrapping_add(off))).map_err(KernelBug::Engine)?;
    }
    Ok(())
}

/// Gives `thread` the globals of `from`, which has loaded a library or bound a symbol since,
/// and then its own back: its stack pointer, its kernel block and its TLS.
pub(crate) fn sync_thread_with(
    store: &mut Store,
    dyn_state: &DynamicProcessVm,
    thread: &Thread,
    dctx: &DynamicThreadContext,
    from: &Thread,
) -> VmResult<()> {
    let sp = thread.global(dyn_state.stack_pointer).map_err(KernelBug::Engine)?;
    thread.copy_globals_from(from).map_err(KernelBug::Engine)?;
    thread.set_global(dyn_state.stack_pointer, sp).map_err(KernelBug::Engine)?;
    thread.set_global(dyn_state.kernel_block_ptr, word(dctx.kb_addr)).map_err(KernelBug::Engine)?;
    apply_thread_tls(store, dyn_state, thread, dctx, 0)
}

/// [`sync_thread_with`] for every thread of `proc_vm` but `loader`, after `loader` changed
/// what the process shares.
pub(crate) fn sync_threads_after_load(proc_vm: &mut ProcessVm, loader: i32) -> VmResult<()> {
    let ProcessVm { store, dyn_state, threads, .. } = proc_vm;
    let Some(ds) = dyn_state.as_ref() else { return Ok(()) };
    let Some(from) = threads.get(&loader).and_then(|tv| tv.fiber.as_ref()).map(|fiber| fiber.thread()) else {
        return Ok(());
    };
    for (&tid, tv) in threads.iter() {
        let (Some(fiber), ThreadContext::Dynamic(dctx)) = (tv.fiber.as_ref(), &tv.ctx) else { continue };
        if tid != loader {
            sync_thread_with(store, ds, fiber.thread(), dctx, from)?;
        }
    }
    Ok(())
}

/// Gives the store's own thread the globals of thread `tid`, which is suspended: what is
/// done on the store from here on is done as that thread ([`return_thread_globals`]).
pub(crate) fn lend_thread_globals(proc_vm: &mut ProcessVm, tid: i32) -> VmResult<()> {
    let ProcessVm { store, threads, .. } = proc_vm;
    let thread = threads.get(&tid).and_then(|tv| tv.fiber.as_ref()).map(|fiber| fiber.thread());
    let thread = thread.ok_or(KernelBug::Invariant("a thread that loads a library has no engine thread"))?;
    Ok(store.copy_own_globals_from(thread).map_err(KernelBug::Engine)?)
}

/// Ends [`lend_thread_globals`] after modules were loaded: thread `tid` gets what the
/// store's own thread has now, and every other thread what the process shares of it.
pub(crate) fn return_thread_globals(proc_vm: &mut ProcessVm, tid: i32) -> VmResult<()> {
    {
        let ProcessVm { store, threads, .. } = &mut *proc_vm;
        let thread = threads.get(&tid).and_then(|tv| tv.fiber.as_ref()).map(|fiber| fiber.thread());
        let thread = thread.ok_or(KernelBug::Invariant("a thread that loads a library has no engine thread"))?;
        store.copy_own_globals_to(thread).map_err(KernelBug::Engine)?;
    }
    sync_threads_after_load(proc_vm, tid)
}

/// Lazily allocates and initializes TLS blocks for any DSOs loaded via `dlopen` since `tid` last
/// ran, growing `tid`'s `dso_tls_bases` DTV to match `dyn_state.modules.len()` and recording any
/// newly mapped VMA on `ThreadEntry::tls_vmas`.
pub(crate) fn ensure_thread_tls_allocated(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    let (mem, pid) = (proc_vm.memory, proc_vm.pid);
    let (old_len, specs) = {
        let (Some(ds), Some(tv)) = (&proc_vm.dyn_state, proc_vm.threads.get(&tid)) else { return Ok(()) };
        let ThreadContext::Dynamic(dctx) = &tv.ctx else { return Ok(()) };
        let old_len = dctx.dso_tls_bases.len();
        if old_len >= ds.modules.len() {
            return Ok(());
        }
        let tail = ds.modules.get(old_len..).unwrap_or(&[]);
        (old_len, tail.iter().map(|m| (m.tls_size, m.tls_align, m.init_tls_fn)).collect::<Vec<_>>())
    };
    let (total_bytes, max_align) = compute_tls_slab_bytes(specs.iter().map(|&(sz, al, _)| (sz, al)));
    let (mut cursor, allocated_vma) = if total_bytes > 0 {
        let (base, alloc_bytes) = alloc_kernel_vma(os, &proc_vm.store, mem, pid, total_bytes, KernelVmaKind::Dylink)?;
        (align_up_pow2(base, max_align), Some((base, alloc_bytes)))
    } else {
        (0, None)
    };

    // Where each new module's block is, then the block's contents and what points at it.
    let mut new_bases = Vec::with_capacity(specs.len());
    let mut inits = Vec::new();
    for (sz, al, init_fn) in specs {
        if sz == 0 {
            new_bases.push(0);
            continue;
        }
        cursor = align_up_pow2(cursor, al.max(16));
        let ptr = cursor.cast_signed();
        cursor = cursor.saturating_add(sz);
        inits.extend(init_fn.map(|init_fn| (new_bases.len().saturating_add(old_len), init_fn, ptr)));
        new_bases.push(ptr);
    }
    let init_res: VmResult<()> = (|| {
        let ProcessVm { store, dyn_state, threads, .. } = &mut *proc_vm;
        let (Some(ds), Some(tv)) = (dyn_state.as_ref(), threads.get_mut(&tid)) else { return Ok(()) };
        let (Some(fiber), ThreadContext::Dynamic(dctx)) = (tv.fiber.as_ref(), &mut tv.ctx) else { return Ok(()) };
        let thread = fiber.thread();
        for (index, init_fn, ptr) in inits {
            // `__wasm_init_tls` writes the block and sets the module's `__tls_base` to it.
            if let Some(global) = ds.modules.get(index).and_then(|m| m.tls_base) {
                thread.set_global(global, Val::I64(ptr)).map_err(KernelBug::Engine)?;
            }
            call_tls_fn(store, thread, init_fn, &[Val::I64(ptr)], "__wasm_init_tls trapped")?;
        }
        dctx.dso_tls_bases.extend_from_slice(&new_bases);
        apply_thread_tls(store, ds, thread, dctx, old_len)
    })();
    if let Err(e) = init_res {
        if let Some(dctx) = proc_vm.get_thread_mut(tid).and_then(|tv| tv.ctx.as_dynamic_mut()) {
            dctx.dso_tls_bases.truncate(old_len);
        }
        if let Some((vma_addr, vma_len)) = allocated_vma {
            free_kernel_vma(os, &proc_vm.store, mem, pid, vma_addr, vma_len)?;
        }
        return Err(e);
    }
    if let Some(vma) = allocated_vma {
        let mut kernel = os.lock_kernel()?;
        if let Some(t) = kernel.threads.get_mut(&tid) {
            t.tls_vmas.push(vma);
        }
    }
    Ok(())
}

/// Readies `tid` on `proc_vm` right before its thread is stepped:
/// - [`ThreadContext::Static`]: nothing to do, the thread's globals are its own.
/// - [`ThreadContext::Dynamic`]: grows `dso_tls_bases` for any newly `dlopen`ed libraries.
pub(crate) fn activate_thread_before_step(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    if proc_vm.link_mode() == ThreadLinkMode::Static {
        return Ok(());
    }
    ensure_thread_tls_allocated(os, proc_vm, tid)
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "thread_ctx_tests.rs"]
mod tests;
