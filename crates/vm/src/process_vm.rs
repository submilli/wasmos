//! Per-process VM (`ProcessVm`) and thread fiber handles (`ThreadVm`)
//! (`docs/arch.md` §3.1–§3.3, §4.2, §4.7; `docs/arch-plan.md` M1-08, M2-01, M2-02).
//!
//! Every live guest process owns exactly one store of the engine inside its [`ProcessVm`], and
//! each of its threads is a thread of that store. Exiting a process or replacing its image via
//! `execve` drops its [`ProcessVm`] and store, returning all linear memory, instances, tables,
//! thread stacks, and budget reservations at once.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use wasmos_kernel::budget::BudgetGuard;
use wasmos_kernel::event::{NetWakeQueue, WaitQueue};
use wasmos_kernel::state::{KernelState, ProcessEntry, ThreadEntry};
use wasmos_kernel::vfs::OpDoneSignal;
use wasmos_wasm_engine::{Extern, Func, Instance, Memory, Module, Progress, Thread, Val};

use crate::backtrace::ProcessModuleEntry;
use crate::epoch::ActiveSliceState;
use crate::fault::{ExecResult, VmResult, classify_instantiation_error};
use crate::host::Host;
use crate::loader::PreparedProcessVm;
use crate::memory::charge_to_vm_error;
use crate::os::Os;
use crate::elf_link::ElfLink;
use crate::safepoint::{ActiveSafepoint, SafepointStepGuard};
use crate::proc_store::{Caller, Store};
use crate::state::{DynamicProcessVm, LoadedDso, StoreBudgetLimiter, StoreData};
use crate::thread_ctx::{
    DynamicThreadContext, StaticThreadContext, ThreadContext, ThreadLinkMode,
};
use crate::vm_handles::ProcessVmHandles;

const _: fn() = || {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send::<Store>();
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

/// Creates a fresh per-process store (`docs/arch.md` §3.2, §3.7; `docs/arch-plan.md` M1-11).
pub(crate) fn new_process_store(os: &Arc<Os>, pid: i32, initial_tid: i32) -> (Store, u64) {
    let store_id = os.alloc_store_id();
    let limiter = StoreBudgetLimiter::new(store_id, Arc::clone(&os.budget), os.store_limits());
    (Store::new(os, pid, initial_tid, limiter), store_id)
}

/// Sole Wasm module instantiation entry point into a process's store (with
/// [`instantiate_from_host`], its form for a host call), recording per-`Store`
/// `Instance` accounting on [`Os`] (`docs/arch.md` §3.4, §3.7; `docs/arch-plan.md` M1-09).
/// A start function runs on the store's own thread.
pub(crate) fn instantiate_in_store(store: &mut Store, module: &Module, imports: &[Extern]) -> VmResult<Instance> {
    let instance = store
        .instantiate(module, imports)
        .map_err(|e| classify_instantiation_error(store, e))?;
    let store_id = store.data().limiter().store_id();
    store.data().os().note_instance_created(store_id);
    Ok(instance)
}

/// The Host of a process's store, for what is kept once for every process of it.
pub(crate) fn store_host(store: &Store) -> Arc<Host> {
    Arc::clone(&store.data().os().host)
}

/// Instantiates a module of the kernel's own in a process's store: one the guest did not
/// load, so it is not among the instances the guest may have (`StoreBudgetLimiter`), and
/// what it takes is still charged to the store.
pub(crate) fn instantiate_own_in_store(store: &mut Store, module: &Module, imports: &[Extern]) -> VmResult<Instance> {
    store.data().limiter().add_own_instance();
    let made = store.instantiate(module, imports);
    if made.is_err() {
        store.data().limiter().sub_own_instance();
    }
    made.map_err(|e| classify_instantiation_error(store, e))
}

/// [`instantiate_in_store`] from a host call on a guest thread, which the start function then
/// runs on. `None` when the engine refuses the module (a limit of the Store, an import of the
/// wrong type) or its start function did not return.
pub(crate) fn instantiate_from_host(
    caller: &mut Caller<'_, '_>,
    module: &Module,
    imports: &[Extern],
) -> Option<Instance> {
    let instance = caller.instantiate(module, imports).ok()?;
    let store_id = caller.data().limiter().store_id();
    caller.data().os().note_instance_created(store_id);
    Some(instance)
}

/// A thread of the engine with what it starts at, paired with its per-OS stack
/// [`BudgetGuard`] (`docs/arch.md` §6.3, §9.5; `docs/arch-plan.md` M5-07).
///
/// Dropping a [`ChargedFiber`] ends the thread's call, if it is in one, and releases its
/// stack's budget charge.
pub(crate) struct ChargedFiber {
    /// First, so that the thread is gone before what was charged for its stack is released.
    thread: Thread,
    /// The call the thread has not started yet.
    entry: Option<(Func, Vec<Val>)>,
    /// Held for as long as the thread has its stack.
    _stack_guard: BudgetGuard,
}

impl ChargedFiber {
    /// `thread`, to be started at `func` with `args` by its first step.
    #[must_use]
    pub(crate) fn spawn(thread: Thread, func: Func, args: Vec<Val>, stack_guard: BudgetGuard) -> Self {
        Self { thread, entry: Some((func, args)), _stack_guard: stack_guard }
    }

    /// The engine's thread: what its thread-scoped globals are read from and written to.
    #[must_use]
    pub(crate) const fn thread(&self) -> &Thread {
        &self.thread
    }

    /// Runs the thread until its call returns, a host import suspends it, or it yields at a
    /// safepoint.
    pub(crate) fn step(&mut self) -> ExecResult<Progress> {
        let progress = match self.entry.take() {
            Some((func, args)) => self.thread.start(func, &args),
            None => self.thread.resume(),
        };
        Ok(progress?)
    }

    /// The thread, whose call has ended, to be started again at `func` with `args`: with the
    /// globals it has, which is how a thread goes on after `fork` or into a signal handler.
    #[must_use]
    pub(crate) fn restart(mut self, func: Func, args: Vec<Val>) -> Self {
        self.entry = Some((func, args));
        self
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
    /// The thread. `None` once its call has ended.
    pub(crate) fiber: Option<ChargedFiber>,
    pub(crate) entry_boot_ptr: Option<i64>,
    pub(crate) ctx: ThreadContext,
}

/// Initial handles used to assemble a [`ProcessVm`].
pub(crate) struct ProcessVmParts {
    pub(crate) pid: i32,
    pub(crate) store_id: u64,
    pub(crate) store: Store,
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
/// store, linear `Memory`, module instances, `dylink.0` state, and threads.
pub(crate) struct ProcessVm {
    os: Arc<Os>,
    pub(crate) pid: i32,
    pub(crate) store_id: u64,
    /// Before the store: a thread is dropped while its store is there.
    pub(crate) threads: BTreeMap<i32, ThreadVm>,
    /// These two before the store as well: they hold the reservation of the process's
    /// memory, which goes to the next process only if the memory is the last to hold it
    /// when the store frees it (`proc_store::ProcessMemories`).
    pub(crate) slice_state: Arc<ActiveSliceState>,
    safepoint: Option<Arc<ActiveSafepoint>>,
    pub(crate) store: Store,
    pub(crate) module: Module,
    pub(crate) memory: Memory,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
    /// Set for a dynamically linked `linux/riscv64` process: what makes its modules one
    /// program, and its threads share one set of instances (`elf_link`).
    pub(crate) elf: Option<ElfLink>,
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
    if !out.iter().any(|e| e.module.id() == main_module.id()) {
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
    pub(crate) fn new(os: Arc<Os>, parts: ProcessVmParts) -> Self {
        parts.store.data().set_active_task(parts.pid, parts.pid);
        let modules =
            collect_process_modules(&parts.module, parts.dyn_state.as_ref(), parts.elf.as_ref());
        let reservation = parts.store.data().address_space_arc(parts.memory);
        let safepoint = reservation.as_ref().map(|res| Arc::new(ActiveSafepoint::new(Arc::clone(res))));
        let slice_state = Arc::new(ActiveSliceState::new(safepoint.clone()));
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
            exec_teardown_barrier: None,
        }
    }

    pub(crate) fn enter_safepoint_step(
        &self,
        os: &Os,
        deadline: u64,
        want_poll: bool,
    ) -> Option<SafepointStepGuard> {
        if !crate::aarch64::has_own_code(&self.module) && self.elf.is_none() {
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
        self.threads.insert(tid, thread_vm);
    }

    /// The engine's thread of `tid`, which its thread-scoped globals are read from.
    #[must_use]
    pub(crate) fn engine_thread(&self, tid: i32) -> Option<&Thread> {
        self.threads.get(&tid)?.fiber.as_ref().map(ChargedFiber::thread)
    }

    pub(crate) fn update_thread_rewind(&mut self, tid: i32, fiber: ChargedFiber) {
        if let Some(tv) = self.threads.get_mut(&tid) {
            tv.fiber = Some(fiber);
        }
    }

    pub(crate) fn abort_and_remove_thread(&mut self, tid: i32) {
        self.os.forget_thread(tid);
        let gone = self.threads.remove(&tid);
        let thread = gone.as_ref().and_then(|tv| tv.fiber.as_ref()).map(ChargedFiber::thread);
        if let (Some(linked), Some(thread)) = (self.elf.as_mut(), thread) {
            linked.forget_thread(thread);
        }
        // Dropping the thread ends whatever call it was suspended in.
        drop(gone);
    }
    #[must_use]
    pub(crate) fn os_arc(&self) -> &Arc<Os> {
        &self.os
    }

    pub(crate) fn detach_from_os(&mut self) {
        let tids: Vec<i32> = self.threads.keys().copied().collect();
        for tid in tids {
            self.os.forget_thread(tid);
        }
        self.threads.clear();
        self.os.remove_process_vm(self.pid, self.store_id);
    }
}

impl Drop for ProcessVm {
    fn drop(&mut self) {
        self.detach_from_os();
    }
}
