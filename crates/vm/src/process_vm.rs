//! Per-process VM (`ProcessVm`) and thread fiber handles (`ThreadVm`)
//! (`docs/arch.md` §3.1–§3.3, §4.2, §4.7; `docs/arch-plan.md` M1-08, M2-01, M2-02).
//!
//! Every live guest process owns exactly one `wasmtime::Store<StoreData>` inside its [`ProcessVm`].
//! Exiting a process or replacing its image via `execve` drops its [`ProcessVm`] and `Store`,
//! returning all linear memory, instances, tables, fiber stacks, and budget reservations at once.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use wasmos_kernel::budget::BudgetGuard;
use wasmos_kernel::event::{NetWakeQueue, WaitQueue};
use wasmos_kernel::state::{KernelState, ProcessEntry, ThreadEntry};
use wasmos_kernel::vfs::OpDoneSignal;
use wasmtime::{Caller, Extern, Global, Instance, Memory, Module, Store};

use crate::backtrace::ProcessModuleEntry;
use crate::epoch::{ActiveSliceState, IDLE_EPOCH_DEADLINE};
use crate::fault::{VmResult, classify_instantiation_error};
use crate::host::Host;
use crate::loader::PreparedProcessVm;
use crate::memory::charge_to_vm_error;
use crate::os::Os;
use crate::elf_link::ElfLink;
use crate::safepoint::{ActiveSafepoint, SafepointStepGuard};
use crate::state::{DynamicProcessVm, LoadedDso, StoreBudgetLimiter, StoreData};
use crate::thread_ctx::{
    DynamicThreadContext, StaticThreadContext, ThreadContext, ThreadLinkMode,
};
use crate::vm_handles::ProcessVmHandles;

const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send::<Store<StoreData>>();
    assert_send::<StoreData>();
    assert_send::<StoreBudgetLimiter>();
    assert_send::<ProcessVm>();
    assert_send::<ProcessVmParts>();
    assert_send::<PreparedProcessVm>();
    assert_send::<ChargedFiber>();
    assert_send::<ThreadVm>();
    assert_send::<StaticThreadContext>();
    assert_send::<DynamicThreadContext>();
    assert_send::<ThreadContext>();
    assert_send::<PooledThreadInstance>();
    assert_send::<DynamicProcessVm>();
    assert_send::<LoadedDso>();
    assert_send::<PostStep>();
    assert_send::<KernelState>();
    assert_send::<ProcessEntry>();
    assert_send::<ThreadEntry>();

    assert_send_sync::<Host>();
    assert_send_sync::<Os>();
    assert_send_sync::<WaitQueue>();
    assert_send_sync::<NetWakeQueue>();
};

pub(crate) const MAX_HOST_TO_WASM_ENTRY_DEPTH: usize = 128;

/// Creates and configures a fresh per-process `wasmtime::Store<StoreData>` (`docs/arch.md` §3.2,
/// §3.7; `docs/arch-plan.md` M1-11).
pub(crate) fn new_process_store(
    os: &Arc<Os>,
    pid: i32,
    initial_tid: i32,
) -> (Store<StoreData>, u64) {
    let store_id = os.alloc_store_id();
    let limiter = StoreBudgetLimiter::new(store_id, Arc::clone(&os.budget), os.store_limits());
    let mut store = Store::new(
        os.engine(),
        StoreData::new(Arc::clone(os), pid, initial_tid, limiter),
    );
    store.limiter(|s| s.limiter_mut());
    store.set_max_wasm_entry_depth(Some(MAX_HOST_TO_WASM_ENTRY_DEPTH));
    store.set_epoch_deadline(IDLE_EPOCH_DEADLINE);
    store.epoch_deadline_release_task_fiber(os.slice_ticks());
    (store, store_id)
}

/// Sole Wasm module instantiation entry point into a `Store<StoreData>` (with
/// [`instantiate_from_host`], its form for a host call), recording per-`Store`
/// `Instance` accounting on [`Os`] (`docs/arch.md` §3.4, §3.7; `docs/arch-plan.md` M1-09).
pub(crate) async fn instantiate_in_store(
    store: &mut Store<StoreData>,
    module: &Module,
    imports: &[Extern],
) -> VmResult<Instance> {
    let instance = Instance::new_async(&mut *store, module, imports)
        .await
        .map_err(|e| classify_instantiation_error(store, e))?;
    let store_id = store.data().limiter().store_id();
    store.data().os().note_instance_created(store_id);
    Ok(instance)
}

/// Returns the [`Host`] owning `store` so `dylink` trampoline compilation can use its cache
/// without reading `StoreData` outside VM glue.
pub(crate) fn store_host(store: &Store<StoreData>) -> Arc<Host> {
    Arc::clone(&store.data().os().host)
}

/// Instantiates an internal pure-Wasm GOT trampoline module without counting it against the
/// guest's `StoreResourceLimits::instances` budget or `Os::process_instance_count`.
pub(crate) async fn instantiate_trampoline_in_store(
    store: &mut Store<StoreData>,
    module: &Module,
    imports: &[Extern],
) -> VmResult<Instance> {
    store.data_mut().limiter_mut().add_trampoline_instance();
    match Instance::new_async(&mut *store, module, imports).await {
        Ok(instance) => Ok(instance),
        Err(err) => {
            store.data_mut().limiter_mut().sub_trampoline_instance();
            Err(classify_instantiation_error(store, err))
        }
    }
}

/// [`instantiate_in_store`] from a host call on a task fiber, for a module whose instantiation
/// cannot wait: it has no start function, and the limiter of a process Store is synchronous.
/// `None` when the engine refuses the module (a limit of the Store, an import of the wrong
/// type) or it would have waited after all.
pub(crate) fn instantiate_from_host(
    caller: &mut Caller<'_, StoreData>,
    module: &Module,
    imports: &[Extern],
) -> Option<Instance> {
    let polled = {
        let instantiating = pin!(Instance::new_async(&mut *caller, module, imports));
        instantiating.poll(&mut Context::from_waker(Waker::noop()))
    };
    let Poll::Ready(Ok(instance)) = polled else { return None };
    let store_id = caller.data().limiter().store_id();
    caller.data().os().note_instance_created(store_id);
    Some(instance)
}

/// Reusable static thread `Instance` and its per-thread mutable globals (`docs/arch.md` §3.7,
/// §9.2; `docs/arch-plan.md` M1-11).
pub(crate) struct PooledThreadInstance {
    pub(crate) instance: Instance,
    pub(crate) kb_global: Option<Global>,
    pub(crate) tls_base: Global,
    pub(crate) stack_pointer: Global,
}

/// Live Wasmtime task fiber paired with its per-OS host fiber-stack [`BudgetGuard`]
/// (`docs/arch.md` §6.3, §9.5; `docs/arch-plan.md` M5-07).
///
/// Dropping a [`ChargedFiber`] automatically releases its fiber-stack budget charge.
pub(crate) struct ChargedFiber {
    id: u64,
    stack_guard: BudgetGuard,
}

impl ChargedFiber {
    #[must_use]
    pub(crate) const fn with_guard(id: u64, stack_guard: BudgetGuard) -> Self {
        Self { id, stack_guard }
    }

    #[must_use]
    pub(crate) const fn id(&self) -> u64 {
        self.id
    }

    #[must_use]
    pub(crate) fn into_guard(self) -> BudgetGuard {
        self.stack_guard
    }
}

/// Reserves one host fiber stack charge (`fiber_stack_charge(os.fiber_stack_size())`) against
/// `os.budget`.
pub(crate) fn reserve_fiber_stack(os: &Os, pid: i32, op: &str) -> VmResult<BudgetGuard> {
    let bytes = os.fiber_stack_charge_bytes();
    os.budget
        .try_charge_commit(bytes, bytes)
        .map_err(|err| charge_to_vm_error(os, pid, op, err))
}

/// VM-side per-thread handle state owned inside its process's [`ProcessVm`] (`docs/arch.md` §9.2;
/// `docs/arch-plan.md` M5-01).
pub(crate) struct ThreadVm {
    pub(crate) fiber: Option<ChargedFiber>,
    pub(crate) entry_boot_ptr: Option<i64>,
    pub(crate) ctx: ThreadContext,
}

/// Initial handles used to assemble a [`ProcessVm`].
pub(crate) struct ProcessVmParts {
    pub(crate) pid: i32,
    pub(crate) store_id: u64,
    pub(crate) store: Store<StoreData>,
    pub(crate) module: Module,
    pub(crate) memory: Memory,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
    pub(crate) elf: Option<ElfLink>,
}

/// Outcome of stepping a checked-out [`ProcessVm`] on a vCPU (`docs/arch.md` §4.2).
pub(crate) enum PostStep {
    /// The process remains alive; return its [`ProcessVm`] to [`crate::run_queue::OsRunQueue`].
    Keep(Box<ProcessVm>),
    /// [`ProcessVm`] was handed off to an off-vCPU teardown task (or parked awaiting old-VM flush).
    Detached,
    /// The process terminated and its [`ProcessVm`] (and `Store`) has been dropped. `main_exited`:
    /// it was the main process, or the run ended otherwise (OOM kill, shutdown), so the run stops.
    ProcessExited { main_exited: bool },
}

/// VM-side half of a guest process (`docs/arch.md` §1, §3.2, §3.3): owns the process's dedicated
/// `wasmtime::Store<StoreData>`, linear `Memory`, module instances, `dylink.0` state, and thread
/// fibers.
pub(crate) struct ProcessVm {
    os: Arc<Os>,
    pub(crate) pid: i32,
    pub(crate) store_id: u64,
    pub(crate) store: Store<StoreData>,
    pub(crate) module: Module,
    pub(crate) memory: Memory,
    pub(crate) slice_state: Arc<ActiveSliceState>,
    safepoint: Option<Arc<ActiveSafepoint>>,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
    /// Set for a dynamically linked `linux/riscv64` process: what makes its modules one
    /// program, and its threads share one set of instances (`elf_link`).
    pub(crate) elf: Option<ElfLink>,
    pub(crate) threads: BTreeMap<i32, ThreadVm>,
    free_thread_instances: Vec<PooledThreadInstance>,
    exec_teardown_barrier: Option<(WaitQueue, Arc<AtomicBool>, OpDoneSignal)>,
}

fn collect_process_modules(
    main_module: &Module,
    dyn_state: Option<&DynamicProcessVm>,
    elf: Option<&ElfLink>,
) -> Vec<ProcessModuleEntry> {
    let mut out = Vec::new();
    for (object, id) in elf.map_or(&[][..], ElfLink::objects).iter().zip(1_u16..) {
        out.push(ProcessModuleEntry { id, path: object.path.clone(), module: object.module.clone() });
    }
    if let Some(ds) = dyn_state {
        for (idx, dso) in ds.modules.iter().enumerate() {
            let id = if dso.handle == 1 {
                0
            } else {
                u16::try_from(idx.saturating_add(1)).unwrap_or(u16::MAX)
            };
            let path = if dso.path.is_empty() {
                dso.soname.clone()
            } else {
                dso.path.clone()
            };
            out.push(ProcessModuleEntry {
                id,
                path,
                module: dso.module.clone(),
            });
        }
    }
    if !out.iter().any(|e| Module::same(&e.module, main_module)) {
        out.insert(
            0,
            ProcessModuleEntry {
                id: 0,
                path: String::new(),
                module: main_module.clone(),
            },
        );
    }
    out
}

impl ProcessVm {
    #[must_use]
    pub(crate) fn new(os: Arc<Os>, mut parts: ProcessVmParts) -> Self {
        parts.store.data_mut().set_active_task(parts.pid, parts.pid);
        let slice_state = Arc::new(ActiveSliceState::new());
        let modules =
            collect_process_modules(&parts.module, parts.dyn_state.as_ref(), parts.elf.as_ref());
        let reservation = os
            .host
            .address_spaces()
            .lookup(parts.memory.data_ptr(&parts.store));
        let safepoint = reservation.as_ref().map(|res| Arc::new(ActiveSafepoint::new(Arc::clone(res))));
        if let Some(sp) = safepoint.as_ref() {
            let sp_hook = Arc::clone(sp);
            let ticker = os.host.ticker_inner();
            parts.store.set_epoch_deadline_hook(move |new_deadline| {
                sp_hook.on_deadline_updated(new_deadline, ticker.epoch_counter());
            });
        }
        os.set_process_vm(
            parts.pid,
            ProcessVmHandles {
                store_id: parts.store_id,
                memory: parts.memory,
                reservation,
                slice_state: Arc::clone(&slice_state),
                modules,
                signal_poll: parts.dyn_state.as_ref().and_then(DynamicProcessVm::signal_poll),
                table: parts.dyn_state.as_ref().map(|ds| ds.indirect_table),
            },
        );
        Self {
            os,
            pid: parts.pid,
            store_id: parts.store_id,
            store: parts.store,
            module: parts.module,
            memory: parts.memory,
            slice_state,
            safepoint,
            dyn_state: parts.dyn_state,
            elf: parts.elf,
            threads: BTreeMap::new(),
            free_thread_instances: Vec::new(),
            exec_teardown_barrier: None,
        }
    }

    pub(crate) fn enter_safepoint_step(
        &self,
        os: &Os,
        deadline: u64,
        want_poll: bool,
    ) -> Option<SafepointStepGuard> {
        if !self.module.has_trap_redirects() && self.elf.is_none() {
            return None;
        }
        let sp = self.safepoint.as_ref()?;
        Some(os.host.enter_safepoint_step(sp, deadline, want_poll))
    }

    #[must_use]
    pub(crate) const fn link_mode(&self) -> ThreadLinkMode {
        if self.dyn_state.is_some() {
            ThreadLinkMode::Dynamic
        } else {
            ThreadLinkMode::Static
        }
    }

    pub(crate) fn sync_modules_to_os(&self) {
        let modules =
            collect_process_modules(&self.module, self.dyn_state.as_ref(), self.elf.as_ref());
        self.os.set_process_modules(self.pid, modules);
    }

    pub(crate) fn set_exec_teardown_barrier(
        &mut self,
        wq: WaitQueue,
        done: Arc<AtomicBool>,
        sig: OpDoneSignal,
    ) {
        self.exec_teardown_barrier = Some((wq, done, sig));
    }

    pub(crate) fn poll_exec_teardown_barrier(&mut self) -> Option<(WaitQueue, Arc<AtomicBool>)> {
        let (wq, done, _) = self.exec_teardown_barrier.as_ref()?;
        if done.load(Ordering::Acquire) {
            self.exec_teardown_barrier = None;
            None
        } else {
            Some((wq.clone(), Arc::clone(done)))
        }
    }

    pub(crate) fn take_pending_exec_teardown_done(&mut self) -> Option<OpDoneSignal> {
        let (_, done, sig) = self.exec_teardown_barrier.take()?;
        (!done.load(Ordering::Acquire) && !sig.is_done()).then_some(sig)
    }

    pub(crate) fn pop_pooled_thread_instance(&mut self) -> Option<PooledThreadInstance> {
        self.free_thread_instances.pop()
    }

    pub(crate) fn push_pooled_thread_instance(&mut self, pooled: PooledThreadInstance) {
        // The threads of a linked RISC-V process share their instances: there is none to reuse.
        if self.elf.is_none() {
            self.free_thread_instances.push(pooled);
        }
    }

    #[must_use]
    pub(crate) fn get_thread(&self, tid: i32) -> Option<&ThreadVm> {
        self.threads.get(&tid)
    }

    pub(crate) fn get_thread_mut(&mut self, tid: i32) -> Option<&mut ThreadVm> {
        self.threads.get_mut(&tid)
    }

    pub(crate) fn insert_thread(&mut self, tid: i32, thread_vm: ThreadVm) {
        if let Some(sp) = thread_vm.ctx.active_sp_global(self.dyn_state.as_ref()) {
            self.os.set_thread_stack_pointer(tid, sp);
        }
        if let Some(linked) = self.elf.as_mut() {
            linked.adopt_thread(tid);
        }
        self.threads.insert(tid, thread_vm);
    }

    pub(crate) fn update_thread_rewind(&mut self, tid: i32, fiber: ChargedFiber, saved_sp: i64) {
        if let Some(tv) = self.threads.get_mut(&tid) {
            if let Some(dctx) = tv.ctx.as_dynamic_mut() {
                dctx.saved_sp = saved_sp;
            }
            tv.fiber = Some(fiber);
        }
    }

    pub(crate) fn abort_and_remove_thread(&mut self, tid: i32) {
        self.os.forget_thread(tid);
        if let Some(mut tv) = self.threads.remove(&tid) {
            if let Some(fiber) = tv.fiber.take() {
                self.store.abort_task_fiber(fiber.id());
                drop(fiber);
            }
            if let Some(linked) = self.elf.as_mut() {
                linked.forget_thread(&mut self.store, tid);
            } else if let ThreadContext::Static(sctx) = tv.ctx {
                self.free_thread_instances.push(sctx.into_pooled());
            }
        }
    }
    #[must_use]
    pub(crate) fn os_arc(&self) -> &Arc<Os> {
        &self.os
    }

    pub(crate) fn detach_from_os(&mut self) {
        let tids: Vec<i32> = self.threads.keys().copied().collect();
        for tid in tids {
            self.os.forget_thread(tid);
            if let Some(fiber) = self.threads.get_mut(&tid).and_then(|tv| tv.fiber.take()) {
                self.store.abort_task_fiber(fiber.id());
                drop(fiber);
            }
        }
        self.threads.clear();
        self.os.remove_process_vm(self.pid, self.store_id);
    }
}

impl Drop for ProcessVm {
    fn drop(&mut self) {
        self.detach_from_os();
        // Release every other `Arc<Reservation>` clone before `self.store` drops so
        // `ReservedMemory::drop` sees `strong_count == 1` and can recycle the reservation.
        self.safepoint = None;
        self.store.set_epoch_deadline_hook(|_| {});
        self.store.data_mut().clear_address_space();
    }
}
