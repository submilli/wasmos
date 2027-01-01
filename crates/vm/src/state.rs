//! Per-`Store` data, budget limiter, dynamic-linker process state, and epoch ticker structures
//! (`docs/arch.md` §3.2; `docs/arch-plan.md` M1-06, M1-08).
//!
//! [`StoreData`] holds **only** the [`Os`] handle, active `pid`, `current_tid`, the
//! [`StoreBudgetLimiter`], the reservation behind the process memory, and the decode cache of
//! the generated AArch64 code in it — zero kernel state or process/thread tables live inside a `Store`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use wasmos_abi::{DYN_BASE, EXPORT_SIGNAL_POLL, TargetHeader};
use wasmos_hostmem::Reservation;
use wasmos_kernel::budget::{ChargeError, MemoryBudget};
use wasmos_kernel::dylink::DylinkMetadata;
use wasmos_kernel::fork_policy::{LoadedModuleForkInfo, ProcessForkInfo};
use wasmos_kernel::oom::OomDiagnosis;

use crate::dyn_code::DynCode;
use wasmtime::{
    Caller, Func, Global, Instance, Module, ResourceLimiter, Store, Table, Tag, TypedFunc,
};

use crate::os::Os;
pub use crate::store_limits::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};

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
    trampoline_instances: usize,
    pub(crate) allow_memory_grow: bool,
    pending_oom_kill: Option<(u64, u64, u64, &'static str)>,
}

impl StoreBudgetLimiter {
    pub(crate) const fn limits(&self) -> &StoreResourceLimits {
        &self.limits
    }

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
            trampoline_instances: 0,
            allow_memory_grow: false,
            pending_oom_kill: None,
        }
    }

    #[must_use]
    pub(crate) const fn store_id(&self) -> u64 {
        self.store_id
    }

    /// Holds `bytes` more of the budget until the store is dropped, as the growth of a table
    /// does; `op` names what for, should the OS be out of memory. `false`: the budget refuses.
    pub(crate) fn hold(&mut self, bytes: u64, op: &'static str) -> bool {
        match self.budget.try_charge_commit(bytes, bytes) {
            Ok(guard) => {
                std::mem::forget(guard);
                self.held_bytes = self.held_bytes.saturating_add(bytes);
                true
            }
            Err(ChargeError::KillOs { requested, used, limit }) => {
                self.pending_oom_kill = Some((requested, used, limit, op));
                false
            }
            Err(ChargeError::ExceedsLimit | ChargeError::FailedLimit) => false,
        }
    }

    pub(crate) fn add_trampoline_instance(&mut self) {
        self.trampoline_instances = self.trampoline_instances.saturating_add(1);
    }

    pub(crate) fn sub_trampoline_instance(&mut self) {
        self.trampoline_instances = self.trampoline_instances.saturating_sub(1);
    }

    /// Takes any `KillOs` OOM trigger recorded by the last denied GC-heap or table growth.
    pub(crate) fn take_oom_kill(&mut self) -> Option<(u64, u64, u64, &'static str)> {
        self.pending_oom_kill.take()
    }
}

/// Checks if `store`'s [`StoreBudgetLimiter`] recorded a `KillOs` OOM event during the last
/// GC-heap or table growth, building an [`OomDiagnosis`] snapshot if so.
pub(crate) fn take_store_oom_kill(store: &mut Store<StoreData>) -> Option<OomDiagnosis> {
    let (requested, used, limit, op) = store.data_mut().limiter_mut().take_oom_kill()?;
    let pid = store.data().pid();
    let os = store.data().os();
    let diag = match os.lock_kernel() {
        Ok(k) => k.build_oom_diagnosis(pid, op, requested, used, limit),
        Err(_) => OomDiagnosis {
            pid,
            process_name: String::from("<unknown>"),
            operation: op.to_string(),
            requested_bytes: requested,
            used_bytes: used,
            limit_bytes: limit,
            largest_consumers: Vec::new(),
        },
    };
    Some(diag)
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
        if is_guest_linear_memory {
            // Guest `memory.grow` is always disabled; kernel-managed `memory64` size is
            // `TASK_SIZE` (only an address-space bound), and committed pages are charged by
            // `AddressSpace` (`docs/arch.md` §6.2, §6.3; `docs/arch-plan.md` M3-05).
            if !self.allow_memory_grow {
                return Ok(false);
            }
            if let Some(max) = maximum {
                if desired > max {
                    return Ok(false);
                }
            }
            return Ok(true);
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
        Ok(self.hold(delta, "gc_heap_grow"))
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
        Ok(self.hold(delta_bytes, "table_grow"))
    }

    /// With the translating tier, also one for each region and one for what the regions
    /// share, which has their table (`docs/arch.md` §8.16).
    fn instances(&self) -> usize {
        let tier = self.limits.regions.saturating_add(usize::from(self.limits.regions > 0));
        self.limits
            .instances
            .saturating_add(tier)
            .saturating_add(self.trampoline_instances)
    }

    fn tables(&self) -> usize {
        self.limits.tables.saturating_add(usize::from(self.limits.regions > 0))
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
    /// The `hostmem` reservation behind the process memory of this `Store`, whose permission
    /// table every kernel access to that memory is checked against (`docs/arch.md` §6.2). It is
    /// dropped with the `Store`, like the memory itself.
    address_space: Option<Arc<Reservation>>,
    /// What is kept of the code the process generated: decoded instructions and translated
    /// regions (`docs/arch.md` §8.8, §8.13).
    code: DynCode,
}

impl StoreData {
    #[must_use]
    pub(crate) fn new(os: Arc<Os>, pid: i32, current_tid: i32, limiter: StoreBudgetLimiter) -> Self {
        os.note_store_created(limiter.store_id());
        let code = DynCode::new(limiter.limits());
        Self {
            code,
            os,
            pid,
            current_tid,
            limiter,
            address_space: None,
        }
    }

    /// The reservation behind this `Store`'s process memory, once it has been allocated.
    #[must_use]
    pub(crate) fn address_space(&self) -> Option<&Reservation> {
        self.address_space.as_deref()
    }

    pub(crate) fn set_address_space(&mut self, reservation: Arc<Reservation>) {
        self.address_space = Some(reservation);
    }

    pub(crate) fn clear_address_space(&mut self) {
        self.address_space = None;
    }

    pub(crate) const fn code(&self) -> &DynCode {
        &self.code
    }

    pub(crate) fn code_mut(&mut self) -> &mut DynCode {
        &mut self.code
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

/// The kernel object and the `(pid, tid)` of the task a host import was called by, for host
/// code outside the store glue.
pub(crate) fn caller_task(caller: &Caller<'_, StoreData>) -> (Arc<Os>, i32, i32) {
    let data = caller.data();
    (Arc::clone(data.os()), data.pid(), data.current_tid())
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
    pub(crate) target_header: TargetHeader,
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
    pub(crate) local_got_mem: BTreeMap<String, Global>,
    pub(crate) local_got_func: BTreeMap<String, Global>,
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
    pub(crate) linux_funcs: BTreeMap<String, Func>,
    pub(crate) tls_got_relocs: Vec<(Option<usize>, String, Global, usize, u64)>,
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

    /// libc's `__submilli_signal_poll`: the import every other module binds to it, found in
    /// any loaded module (`docs/abi.md` §10.2).
    #[must_use]
    pub(crate) fn signal_poll(&self) -> Option<Func> {
        let all: Vec<usize> = (0..self.modules.len()).collect();
        self.resolve_func_in_order(EXPORT_SIGNAL_POLL, &all).map(|(_, poll)| poll)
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

    /// Combines every loaded DSO's target-header flags with the indirect-function-table slots
    /// assigned by the dynamic linker (`docs/arch.md` §8.7; M3-08).
    #[must_use]
    pub(crate) fn compute_fork_info(&self) -> ProcessForkInfo {
        let mut ordered: Vec<&LoadedDso> = Vec::with_capacity(self.modules.len());
        if let Some(main_idx) = self.find_by_handle(1) {
            if let Some(m) = self.modules.get(main_idx) {
                ordered.push(m);
            }
        }
        for m in &self.modules {
            if m.handle != 1 {
                ordered.push(m);
            }
        }
        let mods = ordered
            .into_iter()
            .map(|m| LoadedModuleForkInfo {
                path: m.path.clone(),
                soname: (!m.soname.is_empty()).then(|| m.soname.clone()),
                flags: m.target_header.flags,
                is_aarch64_aot: false,
                dylink_table_slots: m.func_slots.keys().cloned().collect(),
            })
            .collect();
        ProcessForkInfo::from_modules(mods, true)
    }
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
