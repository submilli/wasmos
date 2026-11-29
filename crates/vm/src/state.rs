//! VM-side structures (`StoreData`, `StoreBudgetLimiter`, `VmState`, `ProcessVm`, `ThreadVm`).
//!
//! Upholds `docs/arch.md` §3.2 and `docs/arch-plan.md` M1-06:
//! - [`StoreData`] holds **only** the [`Os`] handle, active `pid`, `current_tid`, and
//!   [`StoreBudgetLimiter`] — zero kernel state or process/thread tables live inside a `Store`.
//! - [`VmState`] owns the VM-side process/thread handle tables outside the `Store` and keeps
//!   [`Os`]'s leaf step-handle map synchronized on every insertion, rewind, and removal.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

use wasmos_abi::DYN_BASE;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::dylink::DylinkMetadata;
use wasmtime::{
    Func, Global, Instance, Memory, Module, ResourceLimiterAsync, Table, Tag, TypedFunc,
};

use crate::os::Os;

/// Bridges Wasmtime's `ResourceLimiterAsync` into the per-OS [`MemoryBudget`].
pub(crate) struct StoreBudgetLimiter {
    budget: Arc<MemoryBudget>,
    held_bytes: u64,
    pub(crate) allow_memory_grow: bool,
}

impl StoreBudgetLimiter {
    pub(crate) fn new(budget: Arc<MemoryBudget>) -> Self {
        Self {
            budget,
            held_bytes: 0,
            allow_memory_grow: false,
        }
    }

    pub(crate) fn release_shrunk_bytes(&mut self, bytes: u64) {
        let actual = bytes.min(self.held_bytes);
        if actual > 0 {
            self.held_bytes = self.held_bytes.saturating_sub(actual);
            self.budget.release_raw(actual);
        }
    }
}

impl Drop for StoreBudgetLimiter {
    fn drop(&mut self) {
        if self.held_bytes > 0 {
            self.budget.release_raw(self.held_bytes);
            self.held_bytes = 0;
        }
    }
}

#[async_trait::async_trait]
impl ResourceLimiterAsync for StoreBudgetLimiter {
    async fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let is_guest_linear_memory = maximum.is_none_or(|m| m > (1_usize << 32));
        if !self.allow_memory_grow && is_guest_linear_memory {
            return Ok(false);
        }
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        let cur_u64 = u64::try_from(current).unwrap_or(u64::MAX);
        let des_u64 = u64::try_from(desired).unwrap_or(u64::MAX);
        let Some(delta) = des_u64.checked_sub(cur_u64) else {
            return Ok(true);
        };
        if let Ok(guard) = self.budget.try_reserve(delta) {
            std::mem::forget(guard);
            self.held_bytes = self.held_bytes.saturating_add(delta);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        let cur_u64 = u64::try_from(current).unwrap_or(u64::MAX);
        let des_u64 = u64::try_from(desired).unwrap_or(u64::MAX);
        if des_u64 >= DYN_BASE {
            return Ok(false);
        }
        let delta_elems = des_u64.saturating_sub(cur_u64);
        let Some(delta_bytes) = delta_elems.checked_mul(8) else {
            return Ok(false);
        };
        if let Ok(guard) = self.budget.try_reserve(delta_bytes) {
            std::mem::forget(guard);
            self.held_bytes = self.held_bytes.saturating_add(delta_bytes);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Per-`Store` data (`docs/arch.md` §3.2, `docs/arch-plan.md` M1-06).
///
/// Contains only the [`Os`] handle, the active process `pid`, the currently running `tid`,
/// and the Store's resource limiter. No kernel state is stored in a `Store`.
pub(crate) struct StoreData {
    os: Arc<Os>,
    pid: i32,
    current_tid: i32,
    limiter: StoreBudgetLimiter,
}

impl StoreData {
    #[must_use]
    pub(crate) fn new(os: Arc<Os>, pid: i32, current_tid: i32, limiter: StoreBudgetLimiter) -> Self {
        Self {
            os,
            pid,
            current_tid,
            limiter,
        }
    }

    #[must_use]
    pub(crate) fn os(&self) -> &Arc<Os> {
        &self.os
    }

    #[must_use]
    pub(crate) const fn pid(&self) -> i32 {
        self.pid
    }

    #[must_use]
    pub(crate) const fn current_tid(&self) -> i32 {
        self.current_tid
    }

    pub(crate) fn set_active_task(&mut self, pid: i32, current_tid: i32) {
        self.pid = pid;
        self.current_tid = current_tid;
    }

    pub(crate) fn limiter_mut(&mut self) -> &mut StoreBudgetLimiter {
        &mut self.limiter
    }
}

pub(crate) struct LoadedDso {
    pub(crate) handle: u64,
    pub(crate) path: String,
    pub(crate) soname: String,
    pub(crate) wasm_bytes: Arc<[u8]>,
    pub(crate) module: Module,
    pub(crate) dylink: DylinkMetadata,
    pub(crate) instance: Instance,
    pub(crate) mem_base: u64,
    pub(crate) mem_size: u64,
    pub(crate) table_base: u64,
    pub(crate) table_size: u64,
    pub(crate) global_scope: bool,
    pub(crate) ctors_ran: bool,
    pub(crate) ctor_slot: Option<u64>,
    pub(crate) deps: Vec<usize>,
    pub(crate) tls_base: Option<Global>,
    pub(crate) tls_size: u64,
    pub(crate) tls_align: u64,
    pub(crate) init_tls_fn: Option<TypedFunc<i64, ()>>,
    pub(crate) apply_global_tls_relocs_fn: Option<TypedFunc<(), ()>>,
    pub(crate) exported_funcs: BTreeMap<String, (Func, bool)>,
    pub(crate) exported_data: BTreeMap<String, (u64, bool, bool)>,
    pub(crate) func_slots: BTreeMap<String, u64>,
}

pub(crate) struct DynamicProcessVm {
    pub(crate) stack_pointer: Global,
    pub(crate) kernel_block_ptr: Global,
    pub(crate) indirect_table: Table,
    pub(crate) tags: BTreeMap<String, Tag>,
    pub(crate) modules: Vec<LoadedDso>,
    pub(crate) global_order: Vec<usize>,
    pub(crate) next_handle: u64,
    pub(crate) ld_library_path: String,
    pub(crate) exe_dir: String,
    pub(crate) got_mem: BTreeMap<String, Global>,
    pub(crate) got_func: BTreeMap<String, Global>,
    pub(crate) tls_got_relocs: Vec<(String, Global, usize, u64)>,
    pub(crate) dladdr_strings: BTreeMap<String, u64>,
    pub(crate) extra_table_slots: Vec<(u64, usize, String)>,
}

impl DynamicProcessVm {
    #[must_use]
    pub(crate) fn find_loaded(&self, path: &str, soname: &str) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.path == path || (!soname.is_empty() && m.soname == soname))
    }

    #[must_use]
    pub(crate) fn find_by_handle(&self, handle: u64) -> Option<usize> {
        self.modules.iter().position(|m| m.handle == handle)
    }

    #[must_use]
    pub(crate) fn find_thread_entry_dso(&self) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.exported_funcs.contains_key("__submilli_thread_start"))
    }

    #[must_use]
    pub(crate) fn resolve_func_in_order(
        &self,
        name: &str,
        search_order: &[usize],
    ) -> Option<(usize, Func)> {
        let mut weak_fallback: Option<(usize, Func)> = None;
        for &idx in search_order {
            let Some(dso) = self.modules.get(idx) else {
                continue;
            };
            if let Some((func, is_weak)) = dso.exported_funcs.get(name) {
                if !*is_weak {
                    return Some((idx, *func));
                }
                if weak_fallback.is_none() {
                    weak_fallback = Some((idx, *func));
                }
            }
        }
        weak_fallback
    }

    #[must_use]
    pub(crate) fn resolve_data_in_order(
        &self,
        name: &str,
        search_order: &[usize],
    ) -> Option<(usize, u64, bool)> {
        let mut weak_fallback: Option<(usize, u64, bool)> = None;
        for &idx in search_order {
            let Some(dso) = self.modules.get(idx) else {
                continue;
            };
            if let Some(&(offset, is_weak, is_tls)) = dso.exported_data.get(name) {
                if !is_weak {
                    return Some((idx, offset, is_tls));
                }
                if weak_fallback.is_none() {
                    weak_fallback = Some((idx, offset, is_tls));
                }
            }
        }
        weak_fallback
    }

    #[must_use]
    pub(crate) fn build_local_search_order(&self, root_idx: usize) -> Vec<usize> {
        let mut order = Vec::new();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(root_idx);
        visited.insert(root_idx);
        while let Some(cur) = queue.pop_front() {
            order.push(cur);
            if let Some(dso) = self.modules.get(cur) {
                for &dep in &dso.deps {
                    if visited.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }
        order
    }
}

pub(crate) struct ThreadVm {
    pub(crate) fiber_id: Option<u64>,
    pub(crate) entry_boot_ptr: Option<i64>,
    pub(crate) tls_base: Option<Global>,
    pub(crate) stack_pointer: Global,
    pub(crate) saved_sp: i64,
    pub(crate) dso_tls_bases: Vec<i64>,
}

pub(crate) struct ProcessVm {
    pub(crate) module: Module,
    pub(crate) memory: Memory,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
}

#[derive(Default)]
pub(crate) struct VmState {
    pub(crate) free_memories: Vec<Memory>,
    processes: BTreeMap<i32, ProcessVm>,
    threads: BTreeMap<i32, ThreadVm>,
}

impl VmState {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub(crate) fn get_proc(&self, pid: i32) -> Option<&ProcessVm> {
        self.processes.get(&pid)
    }

    pub(crate) fn get_proc_mut(&mut self, pid: i32) -> Option<&mut ProcessVm> {
        self.processes.get_mut(&pid)
    }

    pub(crate) fn insert_process(&mut self, os: &Os, pid: i32, proc_vm: ProcessVm) {
        os.set_process_memory(pid, proc_vm.memory);
        self.processes.insert(pid, proc_vm);
    }

    pub(crate) fn remove_process(&mut self, os: &Os, pid: i32) -> Option<ProcessVm> {
        os.remove_process_memory(pid);
        self.processes.remove(&pid)
    }

    #[must_use]
    pub(crate) fn get_thread(&self, tid: i32) -> Option<&ThreadVm> {
        self.threads.get(&tid)
    }

    pub(crate) fn get_thread_mut(&mut self, tid: i32) -> Option<&mut ThreadVm> {
        self.threads.get_mut(&tid)
    }

    pub(crate) fn insert_thread(&mut self, os: &Os, tid: i32, thread_vm: ThreadVm) {
        os.set_thread_stack_pointer(tid, thread_vm.stack_pointer);
        self.threads.insert(tid, thread_vm);
    }

    pub(crate) fn update_thread_rewind(
        &mut self,
        os: &Os,
        tid: i32,
        fiber_id: u64,
        static_globals: Option<(Global, Global)>,
        saved_sp: i64,
    ) {
        if let Some(tv) = self.threads.get_mut(&tid) {
            if let Some((p_tls, p_sp)) = static_globals {
                tv.tls_base = Some(p_tls);
                tv.stack_pointer = p_sp;
                tv.saved_sp = saved_sp;
                os.set_thread_stack_pointer(tid, p_sp);
            }
            tv.fiber_id = Some(fiber_id);
        }
    }

    pub(crate) fn remove_thread(&mut self, os: &Os, tid: i32) -> Option<ThreadVm> {
        os.forget_thread(tid);
        self.threads.remove(&tid)
    }

    pub(crate) fn take_all_fibers(&mut self, os: &Os) -> Vec<u64> {
        let tids: Vec<i32> = self.threads.keys().copied().collect();
        for tid in tids {
            os.forget_thread(tid);
        }
        let pids: Vec<i32> = self.processes.keys().copied().collect();
        for pid in pids {
            os.remove_process_memory(pid);
        }
        self.threads
            .values_mut()
            .filter_map(|tv| tv.fiber_id.take())
            .collect()
    }
}

pub(crate) struct EpochTickerInner {
    pub(crate) state: Mutex<EpochTickerState>,
    pub(crate) cvar: Condvar,
}

pub(crate) struct EpochTickerState {
    pub(crate) active_runs: usize,
    pub(crate) shutdown: bool,
}

pub(crate) struct EpochRunGuard {
    ticker: Arc<EpochTickerInner>,
}

impl EpochRunGuard {
    pub(crate) fn enter(ticker: Arc<EpochTickerInner>) -> Self {
        if let Ok(mut st) = ticker.state.lock() {
            st.active_runs = st.active_runs.saturating_add(1);
            ticker.cvar.notify_one();
        }
        Self { ticker }
    }
}

impl Drop for EpochRunGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.ticker.state.lock() {
            st.active_runs = st.active_runs.saturating_sub(1);
        }
    }
}
