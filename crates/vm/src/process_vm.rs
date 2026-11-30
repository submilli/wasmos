//! Per-process VM (`ProcessVm`), thread fiber handles (`ThreadVm`), and `ProcessVm` run-queue
//! table (`VmState`) (`docs/arch.md` §3.1–§3.3, §4.2, §4.7; `docs/arch-plan.md` M1-08).
//!
//! Every live guest process owns exactly one `wasmtime::Store<StoreData>` inside its [`ProcessVm`].
//! Exiting a process or replacing its image via `execve` drops its [`ProcessVm`] and `Store`,
//! returning all linear memory, instances, tables, fiber stacks, and budget reservations at once.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_kernel::state::KernelState;
use wasmtime::{Extern, Global, Instance, Memory, Module, Store};

use crate::fault::{VmResult, classify_instantiation_error};
use crate::os::Os;
use crate::state::{DynamicProcessVm, StoreBudgetLimiter, StoreData};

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
    store.set_epoch_deadline(1_000_000);
    store.epoch_deadline_release_task_fiber(1);
    (store, store_id)
}

/// Sole Wasm module instantiation entry point into a `Store<StoreData>`, recording per-`Store`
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

/// Reusable static thread `Instance` and its per-thread mutable globals (`docs/arch.md` §3.7,
/// §9.2; `docs/arch-plan.md` M1-11).
pub(crate) struct PooledThreadInstance {
    pub(crate) instance: Instance,
    pub(crate) kb_global: Option<Global>,
    pub(crate) tls_base: Global,
    pub(crate) stack_pointer: Global,
}

/// VM-side per-thread handle state owned inside its process's [`ProcessVm`].
pub(crate) struct ThreadVm {
    pub(crate) fiber_id: Option<u64>,
    pub(crate) entry_instance: Instance,
    pub(crate) kb_global: Option<Global>,
    pub(crate) entry_boot_ptr: Option<i64>,
    pub(crate) tls_base: Option<Global>,
    pub(crate) stack_pointer: Global,
    pub(crate) saved_sp: i64,
    pub(crate) dso_tls_bases: Vec<i64>,
}

/// Initial handles used to assemble a [`ProcessVm`].
pub(crate) struct ProcessVmParts {
    pub(crate) pid: i32,
    pub(crate) store_id: u64,
    pub(crate) store: Store<StoreData>,
    pub(crate) module: Module,
    pub(crate) memory: Memory,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
}

/// Outcome of stepping a checked-out [`ProcessVm`] on a vCPU (`docs/arch.md` §4.2).
pub(crate) enum PostStep {
    /// The process remains alive; return its [`ProcessVm`] to [`VmState`].
    Keep(Box<ProcessVm>),
    /// The process terminated and its [`ProcessVm`] (and `Store`) has been dropped.
    ProcessExited { pid1_exited: bool },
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
    pub(crate) dyn_state: Option<DynamicProcessVm>,
    threads: BTreeMap<i32, ThreadVm>,
    runnable_threads: VecDeque<i32>,
    free_thread_instances: Vec<PooledThreadInstance>,
}

impl ProcessVm {
    #[must_use]
    pub(crate) fn new(os: Arc<Os>, mut parts: ProcessVmParts) -> Self {
        parts.store.data_mut().set_active_task(parts.pid, parts.pid);
        os.set_process_vm(parts.pid, parts.store_id, parts.memory);
        Self {
            os,
            pid: parts.pid,
            store_id: parts.store_id,
            store: parts.store,
            module: parts.module,
            memory: parts.memory,
            dyn_state: parts.dyn_state,
            threads: BTreeMap::new(),
            runnable_threads: VecDeque::new(),
            free_thread_instances: Vec::new(),
        }
    }

    pub(crate) fn pop_pooled_thread_instance(&mut self) -> Option<PooledThreadInstance> {
        self.free_thread_instances.pop()
    }

    pub(crate) fn push_pooled_thread_instance(&mut self, pooled: PooledThreadInstance) {
        self.free_thread_instances.push(pooled);
    }

    #[must_use]
    pub(crate) fn get_thread(&self, tid: i32) -> Option<&ThreadVm> {
        self.threads.get(&tid)
    }

    pub(crate) fn get_thread_mut(&mut self, tid: i32) -> Option<&mut ThreadVm> {
        self.threads.get_mut(&tid)
    }

    pub(crate) fn insert_thread(&mut self, tid: i32, thread_vm: ThreadVm) {
        self.os
            .set_thread_stack_pointer(tid, thread_vm.stack_pointer);
        self.threads.insert(tid, thread_vm);
    }

    pub(crate) fn update_thread_rewind(&mut self, tid: i32, fiber_id: u64, saved_sp: i64) {
        if let Some(tv) = self.threads.get_mut(&tid) {
            tv.saved_sp = saved_sp;
            tv.fiber_id = Some(fiber_id);
        }
    }

    pub(crate) fn abort_and_remove_thread(&mut self, tid: i32) {
        self.runnable_threads.retain(|&t| t != tid);
        self.os.forget_thread(tid);
        if let Some(mut tv) = self.threads.remove(&tid) {
            if let Some(fid) = tv.fiber_id.take() {
                self.store.abort_task_fiber(fid);
            }
            if self.dyn_state.is_none() {
                if let Some(tls_base) = tv.tls_base {
                    self.free_thread_instances.push(PooledThreadInstance {
                        instance: tv.entry_instance,
                        kb_global: tv.kb_global,
                        tls_base,
                        stack_pointer: tv.stack_pointer,
                    });
                }
            }
        }
    }

    pub(crate) fn enqueue_thread(&mut self, tid: i32) {
        if self.threads.contains_key(&tid) && !self.runnable_threads.contains(&tid) {
            self.runnable_threads.push_back(tid);
        }
    }

    pub(crate) fn pick_thread(&mut self) -> Option<i32> {
        self.runnable_threads.pop_front()
    }

    pub(crate) fn clear_runnable_threads(&mut self) {
        self.runnable_threads.clear();
    }

    #[must_use]
    pub(crate) fn has_runnable_threads(&self) -> bool {
        !self.runnable_threads.is_empty()
    }
}

impl Drop for ProcessVm {
    fn drop(&mut self) {
        let tids: Vec<i32> = self.threads.keys().copied().collect();
        for tid in tids {
            self.os.forget_thread(tid);
            if let Some(fid) = self.threads.get_mut(&tid).and_then(|tv| tv.fiber_id.take()) {
                self.store.abort_task_fiber(fid);
            }
        }
        self.os.remove_process_vm(self.pid, self.store_id);
    }
}

/// Per-OS collection of live [`ProcessVm`]s and the round-robin process run queue (`M1-08`).
#[derive(Default)]
pub(crate) struct VmState {
    processes: BTreeMap<i32, Box<ProcessVm>>,
    run_queue: VecDeque<i32>,
}

impl VmState {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert_process(&mut self, proc_vm: Box<ProcessVm>) {
        let pid = proc_vm.pid;
        let has_runnable = proc_vm.has_runnable_threads();
        self.processes.insert(pid, proc_vm);
        if has_runnable && !self.run_queue.contains(&pid) {
            self.run_queue.push_back(pid);
        }
    }

    pub(crate) fn checkin_process(&mut self, proc_vm: Box<ProcessVm>) {
        self.insert_process(proc_vm);
    }

    pub(crate) fn checkout_process(&mut self, pid: i32) -> Option<Box<ProcessVm>> {
        self.processes.remove(&pid)
    }

    pub(crate) fn get_proc_mut(&mut self, pid: i32) -> Option<&mut ProcessVm> {
        self.processes.get_mut(&pid).map(Box::as_mut)
    }

    pub(crate) fn pop_next_pid(&mut self) -> Option<i32> {
        self.run_queue.pop_front()
    }

    /// Routes newly runnable `tid`s from [`KernelState::run_queue`] into their owning
    /// [`ProcessVm`]s and enqueues each runnable `pid` in FIFO round-robin order (`arch.md` §4.7).
    pub(crate) fn sync_from_kernel(&mut self, k: &mut KernelState) {
        while let Some(tid) = k.run_queue.pop_front() {
            let Some((pid, wait_none)) = k
                .threads
                .get(&tid)
                .map(|t| (t.pid, t.wait_reason.is_none()))
            else {
                continue;
            };
            if !wait_none || !k.processes.get(&pid).is_some_and(|p| !p.stopped) {
                continue;
            }
            if let Some(proc_vm) = self.processes.get_mut(&pid) {
                proc_vm.enqueue_thread(tid);
                if !self.run_queue.contains(&pid) {
                    self.run_queue.push_back(pid);
                }
            }
        }
    }

    /// Drops every remaining [`ProcessVm`] and its `Store` on OS shutdown.
    pub(crate) fn shutdown_all(&mut self) {
        self.run_queue.clear();
        self.processes.clear();
    }
}
