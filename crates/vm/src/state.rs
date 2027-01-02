//! Per-`Store` data, budget limiter and dynamic-linker process state (`docs/arch.md` §3.2;
//! `docs/arch-plan.md` M1-06, M1-08).
//!
//! [`StoreData`] holds **only** the [`Os`] handle, active `pid`, `current_tid`, the
//! [`StoreBudgetLimiter`], the reservation behind the process memory, and the decode cache of
//! the generated AArch64 code in it — zero kernel state or process/thread tables live inside a
//! `Store`. The engine's store is not an exclusive borrow, so everything in it that changes
//! is an atomic or behind a lock of its own, and no lock here is held while guest code runs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockWriteGuard};

use wasmos_abi::{DYN_BASE, EXPORT_SIGNAL_POLL, TargetHeader};
use wasmos_hostmem::Reservation;
use wasmos_kernel::budget::{ChargeError, MemoryBudget};
use wasmos_kernel::dylink::DylinkMetadata;
use wasmos_kernel::fork_policy::{LoadedModuleForkInfo, ProcessForkInfo};
use wasmos_kernel::oom::OomDiagnosis;
use wasmos_wasm_engine::{Allocation, Func, Global, Instance, Limiter, Memory, Module, Table, Tag};

use crate::dyn_code::DynCode;
use crate::os::Os;
pub use crate::store_limits::{DEFAULT_PROCESS_STORE_LIMITS, StoreResourceLimits};

/// Bridges the engine's [`Limiter`] into the per-OS [`MemoryBudget`] and enforces explicit
/// per-process `Store` limits (`docs/arch.md` §3.7; `docs/arch-plan.md` M1-11).
///
/// Each [`crate::process_vm::ProcessVm`] owns its own store, so dropping a `ProcessVm` drops
/// its `StoreBudgetLimiter` and immediately releases all table bytes held by that process back
/// to [`MemoryBudget`] (Invariant I8). Linear memory is not the limiter's: the process memory
/// is a reservation the kernel maps pages in, charged by `AddressSpace`, and how many
/// memories a store has is bounded where they are provided (`proc_store::ProcessMemories`).
pub(crate) struct StoreBudgetLimiter {
    store_id: u64,
    budget: Arc<MemoryBudget>,
    limits: StoreResourceLimits,
    held_bytes: AtomicU64,
    instances: AtomicUsize,
    /// Instances the kernel made for its own use, which a process is not charged for: the
    /// modules of `GOT.func` trampolines (`dylink/trampoline.rs`).
    own_instances: AtomicUsize,
    tables: AtomicUsize,
    /// Elements every table of the store grew by, together.
    grown: AtomicU64,
    pending_oom_kill: Mutex<Option<(u64, u64, u64, &'static str)>>,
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
            held_bytes: AtomicU64::new(0),
            instances: AtomicUsize::new(0),
            own_instances: AtomicUsize::new(0),
            tables: AtomicUsize::new(0),
            grown: AtomicU64::new(0),
            pending_oom_kill: Mutex::new(None),
        }
    }

    #[must_use]
    pub(crate) const fn store_id(&self) -> u64 {
        self.store_id
    }

    /// Holds `bytes` more of the budget until the store is dropped, as the growth of a table
    /// does; `op` names what for, should the OS be out of memory. `false`: the budget refuses.
    pub(crate) fn hold(&self, bytes: u64, op: &'static str) -> bool {
        match self.budget.try_charge_commit(bytes, bytes) {
            Ok(guard) => {
                std::mem::forget(guard);
                self.held_bytes.fetch_add(bytes, Ordering::AcqRel);
                true
            }
            Err(ChargeError::KillOs { requested, used, limit }) => {
                *self.pending_oom_kill.lock().unwrap_or_else(PoisonError::into_inner) = Some((requested, used, limit, op));
                false
            }
            Err(ChargeError::ExceedsLimit | ChargeError::FailedLimit) => false,
        }
    }

    /// Takes any `KillOs` OOM trigger recorded by the last denied table growth.
    pub(crate) fn take_oom_kill(&self) -> Option<(u64, u64, u64, &'static str)> {
        self.pending_oom_kill.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    /// With the translating tier, also one instance for each region and one for what the
    /// regions share, which has their table (`docs/arch.md` §8.16).
    fn most_instances(&self) -> usize {
        let tier = self.limits.regions.saturating_add(usize::from(self.limits.regions > 0));
        self.limits.instances.saturating_add(tier).saturating_add(self.own_instances.load(Ordering::Acquire))
    }

    /// Room for one instance more that is the kernel's own, before it is made.
    pub(crate) fn add_own_instance(&self) {
        let _ = self.own_instances.try_update(Ordering::AcqRel, Ordering::Acquire, |now| now.checked_add(1));
    }

    /// Takes that room back, for an instance that was not made after all.
    pub(crate) fn sub_own_instance(&self) {
        let _ = self.own_instances.try_update(Ordering::AcqRel, Ordering::Acquire, |now| now.checked_sub(1));
    }

    fn most_tables(&self) -> usize {
        self.limits.tables.saturating_add(usize::from(self.limits.regions > 0))
    }
}

/// One more of `count`, unless that is more than `most`.
fn count_one(count: &AtomicUsize, most: usize) -> bool {
    count.try_update(Ordering::AcqRel, Ordering::Acquire, |now| (now < most).then(|| now.saturating_add(1))).is_ok()
}

/// Checks if `data`'s [`StoreBudgetLimiter`] recorded a `KillOs` OOM event during the last
/// table growth, building an [`OomDiagnosis`] snapshot if so.
pub(crate) fn take_store_oom_kill(data: &StoreData) -> Option<OomDiagnosis> {
    let (requested, used, limit, op) = data.limiter().take_oom_kill()?;
    let pid = data.pid();
    let os = data.os();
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
        let held = self.held_bytes.swap(0, Ordering::AcqRel);
        if held > 0 {
            self.budget.release_raw(held);
        }
    }
}

impl Limiter for StoreBudgetLimiter {
    fn allow(&self, what: Allocation, bytes: u64) -> bool {
        match what {
            Allocation::Instance => count_one(&self.instances, self.most_instances()),
            Allocation::Table => count_one(&self.tables, self.most_tables()),
            Allocation::TableGrowth => {
                // No table of a process reaches the addresses of generated code's slots.
                let elements = bytes / 8;
                let grown = self.grown.load(Ordering::Acquire).saturating_add(elements);
                if grown >= DYN_BASE || !self.hold(bytes, "table_grow") {
                    return false;
                }
                self.grown.store(grown, Ordering::Release);
                true
            }
            // A thread's stack is charged where the thread is made (`reserve_fiber_stack`).
            Allocation::Stack => true,
        }
    }

    fn release(&self, what: Allocation, _bytes: u64) {
        // What the engine then did not make; everything else is given back with the store.
        match what {
            Allocation::Instance => {
                let _ = self.instances.try_update(Ordering::AcqRel, Ordering::Acquire, |now| now.checked_sub(1));
            }
            Allocation::Table => {
                let _ = self.tables.try_update(Ordering::AcqRel, Ordering::Acquire, |now| now.checked_sub(1));
            }
            Allocation::TableGrowth | Allocation::Stack => {}
        }
    }
}

/// Per-`Store` data (`docs/arch.md` §3.2, `docs/arch-plan.md` M1-06, M1-08).
///
/// Contains only the [`Os`] handle, the owning process `pid`, the currently running `tid`,
/// and the Store's resource limiter. No kernel state is stored in a `Store`.
pub(crate) struct StoreData {
    os: Arc<Os>,
    pid: AtomicI32,
    current_tid: AtomicI32,
    limiter: Arc<StoreBudgetLimiter>,
    /// The process memory of this `Store` and the `hostmem` reservation behind it, whose
    /// permission table every kernel access to that memory is checked against
    /// (`docs/arch.md` §6.2). It is dropped with the `Store`, like the memory itself.
    address_space: OnceLock<(Memory, Arc<Reservation>)>,
    /// The instance of a process that is one module (a statically linked Wasm program, or
    /// the executable of a translated one): what a host import finds its caller's exports
    /// in. A dynamically linked Wasm process has none.
    main_instance: OnceLock<Instance>,
    /// Whether the process memory may grow now: only while the kernel grows it.
    memory_may_grow: Arc<AtomicBool>,
    /// What is kept of the code the process generated: decoded instructions and translated
    /// regions (`docs/arch.md` §8.8, §8.13).
    code: RwLock<DynCode>,
}

impl StoreData {
    #[must_use]
    pub(crate) fn new(os: Arc<Os>, pid: i32, current_tid: i32, limiter: Arc<StoreBudgetLimiter>) -> Self {
        os.note_store_created(limiter.store_id());
        let code = RwLock::new(DynCode::new(limiter.limits()));
        Self {
            code,
            os,
            pid: AtomicI32::new(pid),
            current_tid: AtomicI32::new(current_tid),
            limiter,
            address_space: OnceLock::new(),
            main_instance: OnceLock::new(),
            memory_may_grow: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The reservation behind this `Store`'s process memory, once it has been allocated.
    #[must_use]
    pub(crate) fn address_space(&self) -> Option<&Reservation> {
        self.address_space.get().map(|(_, pages)| &**pages)
    }

    /// The reservation behind `mem`, if `mem` is this `Store`'s process memory: the
    /// permission table that is asked must be the one that guards the bytes.
    #[must_use]
    pub(crate) fn address_space_of(&self, mem: Memory) -> Option<&Reservation> {
        self.address_space.get().filter(|(own, _)| *own == mem).map(|(_, pages)| &**pages)
    }

    /// The reservation behind `mem` as its owner holds it, for the handles of the process.
    #[must_use]
    pub(crate) fn address_space_arc(&self, mem: Memory) -> Option<Arc<Reservation>> {
        self.address_space.get().filter(|(own, _)| *own == mem).map(|(_, pages)| Arc::clone(pages))
    }

    /// Records the process memory and its reservation. A store has one, for good.
    pub(crate) fn set_address_space(&self, mem: Memory, reservation: Arc<Reservation>) -> bool {
        self.address_space.set((mem, reservation)).is_ok()
    }

    /// Records the instance of a process that is one module. The first one stays.
    pub(crate) fn set_main_instance(&self, instance: Instance) {
        let _ = self.main_instance.set(instance);
    }

    /// The instance of a process that is one module, if it is.
    pub(crate) fn main_instance(&self) -> Option<Instance> {
        self.main_instance.get().copied()
    }

    /// The switch the process memory grows under (`proc_store::ProcessMemories`).
    pub(crate) fn memory_may_grow(&self) -> &Arc<AtomicBool> {
        &self.memory_may_grow
    }

    /// The generated code of the process. The guard is not to be held across a call of guest
    /// code or a suspension.
    pub(crate) fn code(&self) -> RwLockWriteGuard<'_, DynCode> {
        self.code.write().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub(crate) fn os(&self) -> &Arc<Os> {
        &self.os
    }

    #[must_use]
    pub(crate) fn pid(&self) -> i32 {
        self.pid.load(Ordering::Relaxed)
    }

    #[must_use]
    pub(crate) fn current_tid(&self) -> i32 {
        self.current_tid.load(Ordering::Relaxed)
    }

    /// Which thread of which process the store runs from now on: threads of a process run
    /// one at a time (`docs/arch.md` §4.2), and whoever steps one says which.
    pub(crate) fn set_active_task(&self, pid: i32, current_tid: i32) {
        self.pid.store(pid, Ordering::Relaxed);
        self.current_tid.store(current_tid, Ordering::Relaxed);
    }

    #[must_use]
    pub(crate) fn limiter(&self) -> &Arc<StoreBudgetLimiter> {
        &self.limiter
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
    pub(crate) init_tls_fn: Option<Func>,
    pub(crate) apply_global_tls_relocs_fn: Option<Func>,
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
