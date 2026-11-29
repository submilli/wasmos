//! VM-side structures holding Wasmtime handles (`VmState`, `ProcessVm`, `ThreadVm`, `StoreState`).
//!
//! Keeps all `wasmtime::*` objects (`Engine`, `Module`, `Memory`, `Instance`, `Global`,
//! `Table`, `Tag`, `Func`, `TypedFunc`, `ResourceLimiterAsync`) separate from the
//! engine-free kernel structures in [`crate::state`] (`docs/arch.md` §3.2, §5.1).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

use sha2::{Digest, Sha256};
use wasmos_abi::{DYN_BASE, Errno};
use wasmtime::{
    Engine, Func, Global, Instance, Memory, Module, ResourceLimiterAsync, Table, Tag, TypedFunc,
};

use crate::budget::MemoryBudget;
use crate::dylink::DylinkMetadata;
use crate::os::{extract_target_header, validate_v2_module};
use crate::state::KernelState;

/// Bridges Wasmtime's `ResourceLimiterAsync` into our unified per-OS [`MemoryBudget`],
/// supporting exact reclamation when recycled `Memory` slots shrink via `reset_and_decommit`.
pub(crate) struct StoreBudgetLimiter {
    budget: Arc<MemoryBudget>,
    held_bytes: u64,
    /// Only kernel-initiated memory creation and growth may grow linear memory;
    /// guest `memory.grow` instructions fail and return `-1` (`docs/abi.md` §2.1).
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
        // Guest linear memories (`submilli.memory`) are 64-bit (`maximum` is `None` or > 4 GiB),
        // whereas Wasmtime's internal GC heap (backing `exnref` for `setjmp`/exceptions) is a
        // 32-bit memory (`maximum <= 4 GiB`). Reject guest `memory.grow` while still allowing
        // kernel-initiated growth and Wasmtime's budgeted GC heap (`docs/abi.md` §2.1).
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
            // Transfer ownership into `self.held_bytes` so shrinking recycled slots can release slices.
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
        // Function-table indices must stay strictly below `DYN_BASE` (`docs/abi.md` §1, §2.2, §13.2).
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

/// A single instantiated PIC module (`-pie` main executable or `-shared` `.so` library)
/// inside a dynamic process's VM state.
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

/// Per-process VM dynamic linker runtime state for `dylink.0` (`-pie` + `.so`) processes.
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
    /// Finds an already-loaded DSO matching either canonical `path` or `soname`.
    #[must_use]
    pub(crate) fn find_loaded(&self, path: &str, soname: &str) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.path == path || (!soname.is_empty() && m.soname == soname))
    }

    /// Finds the loaded DSO index for a `dlopen` handle (`1..`).
    #[must_use]
    pub(crate) fn find_by_handle(&self, handle: u64) -> Option<usize> {
        self.modules.iter().position(|m| m.handle == handle)
    }

    /// Returns the index of `libc.so` (or whichever loaded DSO exports `__submilli_thread_start`).
    #[must_use]
    pub(crate) fn find_thread_entry_dso(&self) -> Option<usize> {
        self.modules
            .iter()
            .position(|m| m.exported_funcs.contains_key("__submilli_thread_start"))
    }

    /// Resolves an exported function across `search_order` respecting ELF strong-over-weak rules.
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

    /// Resolves an exported data/TLS symbol across `search_order` respecting ELF strong-over-weak rules.
    /// Returns `(dso_idx, offset, is_tls)`.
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

    /// Builds the local BFS dependency search order starting at `root_idx`.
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

/// VM-side thread handles and Wasm execution context (`docs/arch.md` §3.2, §9.2).
pub(crate) struct ThreadVm {
    pub(crate) fiber_id: Option<u64>,
    pub(crate) entry_boot_ptr: Option<i64>,
    pub(crate) tls_base: Option<Global>,
    pub(crate) stack_pointer: Global,
    pub(crate) saved_sp: i64,
    pub(crate) dso_tls_bases: Vec<i64>,
}

/// VM-side process handles (`docs/arch.md` §3.2): compiled root module, linear memory,
/// and dynamic-linker instances/tables/globals.
pub(crate) struct ProcessVm {
    pub(crate) module: Module,
    pub(crate) memory: Memory,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
}

/// All Wasmtime handles inside the current single Store, indexed alongside [`KernelState`].
pub(crate) struct VmState {
    pub(crate) engine: Engine,
    pub(crate) limiter: StoreBudgetLimiter,
    pub(crate) bins: BTreeMap<String, Module>,
    pub(crate) module_cache: BTreeMap<[u8; 32], Module>,
    pub(crate) free_memories: Vec<Memory>,
    pub(crate) processes: BTreeMap<i32, ProcessVm>,
    pub(crate) threads: BTreeMap<i32, ThreadVm>,
}

impl VmState {
    pub(crate) fn proc(&self, pid: i32) -> Result<&ProcessVm, Errno> {
        self.processes.get(&pid).ok_or(Errno::Esrch)
    }

    pub(crate) fn thread(&self, tid: i32) -> Result<&ThreadVm, Errno> {
        self.threads.get(&tid).ok_or(Errno::Esrch)
    }

    pub(crate) fn cache_module(&mut self, wasm_bytes: &[u8], module: Module) {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        let mut key = [0_u8; 32];
        key.copy_from_slice(&hasher.finalize());
        self.module_cache.insert(key, module);
    }

    pub(crate) fn compile_cached(&mut self, wasm_bytes: &[u8]) -> Result<Module, Errno> {
        let _hdr = extract_target_header(wasm_bytes).map_err(|_| Errno::Enoexec)?;
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        let mut key = [0_u8; 32];
        key.copy_from_slice(&hasher.finalize());
        if let Some(m) = self.module_cache.get(&key) {
            return Ok(m.clone());
        }
        let compiled = Module::new(&self.engine, wasm_bytes).map_err(|_| Errno::Enoexec)?;
        validate_v2_module(wasm_bytes, &compiled).map_err(|_| Errno::Enoexec)?;
        self.module_cache.insert(key, compiled.clone());
        Ok(compiled)
    }

    pub(crate) fn resolve_compiled_module(
        &mut self,
        bin_bytes: &BTreeMap<String, Arc<[u8]>>,
        exe_path: &str,
        wasm_bytes: &Arc<[u8]>,
    ) -> Result<Module, Errno> {
        if bin_bytes
            .get(exe_path)
            .is_some_and(|registered| Arc::ptr_eq(registered, wasm_bytes))
        {
            if let Some(m) = self.bins.get(exe_path) {
                return Ok(m.clone());
            }
        }
        self.compile_cached(wasm_bytes)
    }
}

/// Top-level `wasmtime::Store` data pairing engine-free [`KernelState`] with [`VmState`].
pub(crate) struct StoreState {
    pub(crate) kernel: KernelState,
    pub(crate) vm: VmState,
}

impl StoreState {
    pub(crate) fn active_memory(&self) -> Result<Memory, Errno> {
        self.vm
            .proc(self.kernel.current_pid)
            .map(|p| p.memory)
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
