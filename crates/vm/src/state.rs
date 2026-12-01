//! Per-`Store` data, budget limiter, dynamic-linker process state, and epoch ticker structures
//! (`docs/arch.md` §3.2; `docs/arch-plan.md` M1-06, M1-08).
//!
//! [`StoreData`] holds **only** the [`Os`] handle, active `pid`, `current_tid`, and
//! [`StoreBudgetLimiter`] — zero kernel state or process/thread tables live inside a `Store`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

use wasmos_abi::DYN_BASE;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::dylink::DylinkMetadata;
use wasmtime::{Func, Global, Instance, Module, ResourceLimiter, Table, Tag, TypedFunc};

use crate::os::Os;

/// Explicit per-process `wasmtime::Store` count caps (`docs/arch.md` §3.7; `docs/arch-plan.md`
/// M1-11), replacing Wasmtime's default 10,000 caps.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StoreResourceLimits {
    /// Maximum Wasm module instances allowed inside one process `Store` (concurrent static thread
    /// instances or loaded `dylink.0` shared libraries).
    pub instances: usize,
    /// Maximum defined Wasm tables allowed inside one process `Store`.
    pub tables: usize,
    /// Maximum defined Wasm linear memories allowed inside one process `Store`.
    pub memories: usize,
}

/// Default per-process `Store` limits (`docs/arch.md` §3.7).
pub const DEFAULT_PROCESS_STORE_LIMITS: StoreResourceLimits = StoreResourceLimits {
    instances: 1_024,
    tables: 1_024,
    memories: 1,
};

impl Default for StoreResourceLimits {
    fn default() -> Self {
        DEFAULT_PROCESS_STORE_LIMITS
    }
}

/// Bridges Wasmtime's synchronous [`ResourceLimiter`] into the per-OS [`MemoryBudget`] and
/// enforces explicit per-process `Store` limits (`docs/arch.md` §3.7; `docs/arch-plan.md` M1-11).
///
/// Each [`crate::process_vm::ProcessVm`] owns its own `Store<StoreData>`, so dropping a
/// `ProcessVm` drops its `StoreBudgetLimiter` and immediately releases all linear-memory and
/// table bytes held by that process back to [`MemoryBudget`] (Invariant I8).
pub(crate) struct StoreBudgetLimiter {
    store_id: u64,
    budget: Arc<MemoryBudget>,
    limits: StoreResourceLimits,
    held_bytes: u64,
    pub(crate) allow_memory_grow: bool,
}

impl StoreBudgetLimiter {
    pub(crate) fn new(
        store_id: u64,
        budget: Arc<MemoryBudget>,
        limits: StoreResourceLimits,
    ) -> Self {
        Self {
            store_id,
            budget,
            limits,
            held_bytes: 0,
            allow_memory_grow: false,
        }
    }

    #[must_use]
    pub(crate) const fn store_id(&self) -> u64 {
        self.store_id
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

impl ResourceLimiter for StoreBudgetLimiter {
    fn memory_growing(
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

    fn table_growing(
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

    fn instances(&self) -> usize {
        self.limits.instances
    }

    fn tables(&self) -> usize {
        self.limits.tables
    }

    fn memories(&self) -> usize {
        self.limits.memories
    }
}

/// Per-`Store` data (`docs/arch.md` §3.2, `docs/arch-plan.md` M1-06, M1-08).
///
/// Contains only the [`Os`] handle, the owning process `pid`, the currently running `tid`,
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
        os.note_store_created(limiter.store_id());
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

    #[must_use]
    pub(crate) const fn limiter(&self) -> &StoreBudgetLimiter {
        &self.limiter
    }

    pub(crate) fn limiter_mut(&mut self) -> &mut StoreBudgetLimiter {
        &mut self.limiter
    }
}

impl Drop for StoreData {
    fn drop(&mut self) {
        self.os.note_store_dropped(self.limiter.store_id());
    }
}

pub(crate) struct LoadedDso {
    pub(crate) handle: u64,
    pub(crate) path: String,
    pub(crate) soname: String,
    pub(crate) wasm_bytes: Arc<[u8]>,
    pub(crate) wasm_budget: Option<wasmos_kernel::budget::SharedBudgetGuard>,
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
