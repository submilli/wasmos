//! Guest operating-system object (`Os`) owning [`KernelState`] behind the kernel lock
//! (`docs/arch.md` §3.2, §4.4, §12.1; `docs/arch-plan.md` M1-06).
//!
//! Upholds Invariant I5: [`KernelState`] is private to [`Os`] and reachable only through
//! [`Os::lock_kernel`], ensuring handlers run under the single per-OS lock and release it
//! before any fiber suspension, Wasm execution, or async wait.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sha2::{Digest, Sha256};
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::state::KernelState;
use wasmtime::{Engine, Global, Memory, Module};

use crate::error::KernelBug;
use crate::fault::{VmResult, classify_compile_error};
use crate::loader::{extract_target_header, validate_v2_module};

/// Pending `dlsym` / `dlclose` / `dladdr` control operation queued from a guest fiber for the
/// scheduler's post-step handler (`docs/arch.md` §5.2).
#[derive(Clone, Debug)]
pub(crate) enum PendingDlfcn {
    Sym {
        handle: i64,
        name: String,
        out_addr: u64,
        err_buf: u64,
        err_cap: u64,
    },
    Close {
        handle: i64,
    },
    Addr {
        addr: u64,
        info_ptr: u64,
    },
}

/// Leaf VM step-handle index synchronized with `VmState` so synchronous host callbacks
/// (`Caller<'_, StoreData>`) can resolve a process's `Memory` or thread's `__stack_pointer`
/// without storing VM tables inside `StoreData` or acquiring the kernel lock.
///
/// Lock-ordering rule: `vm_handles` is strictly a leaf lock — never acquire `kernel` (or any
/// other lock) while holding `vm_handles`.
#[derive(Default)]
struct OsVmHandles {
    memories: BTreeMap<i32, Memory>,
    stack_pointers: BTreeMap<i32, Global>,
    pending_dlfcn: BTreeMap<i32, PendingDlfcn>,
    dlfcn_results: BTreeMap<i32, i64>,
}

/// One isolated guest operating-system instance (`docs/arch.md` §1, §3.2, §4.4, §12.1).
///
/// Holds [`KernelState`] behind the single per-OS kernel lock (`Mutex<KernelState>`), the
/// per-OS [`MemoryBudget`], capability providers, and compiled-module cache.
pub struct Os {
    kernel: Mutex<KernelState>,
    pub(crate) budget: Arc<MemoryBudget>,
    pub(crate) engine: Engine,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    bins: BTreeMap<String, Module>,
    bin_bytes: BTreeMap<String, Arc<[u8]>>,
    module_cache: Mutex<BTreeMap<[u8; 32], Module>>,
    vm_handles: Mutex<OsVmHandles>,
}

impl Os {
    pub(crate) fn new(
        kernel: KernelState,
        engine: Engine,
        bins: BTreeMap<String, Module>,
        bin_bytes: BTreeMap<String, Arc<[u8]>>,
    ) -> Self {
        let budget = Arc::clone(&kernel.budget);
        let clock = Arc::clone(&kernel.clock);
        let entropy = Arc::clone(&kernel.entropy);
        Self {
            kernel: Mutex::new(kernel),
            budget,
            engine,
            clock,
            entropy,
            bins,
            bin_bytes,
            module_cache: Mutex::new(BTreeMap::new()),
            vm_handles: Mutex::new(OsVmHandles::default()),
        }
    }

    /// Acquires the single per-OS kernel lock (`docs/arch.md` §4.4).
    ///
    /// Callers must drop the returned [`MutexGuard`] before suspending a fiber, entering guest
    /// Wasm, or awaiting an async future (Invariant I5).
    pub fn lock_kernel(&self) -> Result<MutexGuard<'_, KernelState>, KernelBug> {
        self.kernel
            .lock()
            .map_err(|_| KernelBug::Invariant("OS kernel lock poisoned"))
    }

    /// Returns `true` if the per-OS kernel lock is currently held.
    #[must_use]
    pub fn is_kernel_locked(&self) -> bool {
        self.kernel.try_lock().is_err()
    }

    /// Returns this OS instance's [`MemoryBudget`].
    #[must_use]
    pub fn budget(&self) -> &Arc<MemoryBudget> {
        &self.budget
    }

    #[must_use]
    pub(crate) fn is_registered_bin(&self, exe_path: &str) -> bool {
        self.bin_bytes.contains_key(exe_path)
    }

    pub(crate) fn cache_module(&self, wasm_bytes: &[u8], module: Module) {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        let mut key = [0_u8; 32];
        key.copy_from_slice(&hasher.finalize());
        let mut cache = self
            .module_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.insert(key, module);
    }

    pub(crate) fn compile_cached(&self, wasm_bytes: &[u8]) -> VmResult<Module> {
        let _hdr = extract_target_header(wasm_bytes)?;
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        let mut key = [0_u8; 32];
        key.copy_from_slice(&hasher.finalize());
        {
            let cache = self
                .module_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(m) = cache.get(&key) {
                return Ok(m.clone());
            }
        }
        let compiled = Module::new(&self.engine, wasm_bytes).map_err(classify_compile_error)?;
        validate_v2_module(wasm_bytes, &compiled)?;
        let mut cache = self
            .module_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.insert(key, compiled.clone());
        Ok(compiled)
    }

    pub(crate) fn resolve_compiled_module(
        &self,
        exe_path: &str,
        wasm_bytes: &Arc<[u8]>,
    ) -> VmResult<Module> {
        if self
            .bin_bytes
            .get(exe_path)
            .is_some_and(|registered| Arc::ptr_eq(registered, wasm_bytes))
        {
            if let Some(m) = self.bins.get(exe_path) {
                return Ok(m.clone());
            }
        }
        self.compile_cached(wasm_bytes)
    }

    pub(crate) fn set_process_memory(&self, pid: i32, mem: Memory) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.memories.insert(pid, mem);
    }

    pub(crate) fn remove_process_memory(&self, pid: i32) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.memories.remove(&pid);
    }

    #[must_use]
    pub(crate) fn process_memory(&self, pid: i32) -> Option<Memory> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.memories.get(&pid).copied()
    }

    pub(crate) fn set_thread_stack_pointer(&self, tid: i32, sp: Global) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.stack_pointers.insert(tid, sp);
    }

    pub(crate) fn forget_thread(&self, tid: i32) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.stack_pointers.remove(&tid);
        h.pending_dlfcn.remove(&tid);
        h.dlfcn_results.remove(&tid);
    }

    #[must_use]
    pub(crate) fn thread_stack_pointer(&self, tid: i32) -> Option<Global> {
        let h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.stack_pointers.get(&tid).copied()
    }

    pub(crate) fn set_pending_dlfcn(&self, tid: i32, req: PendingDlfcn) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.pending_dlfcn.insert(tid, req);
    }

    pub(crate) fn take_pending_dlfcn(&self, tid: i32) -> Option<PendingDlfcn> {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.pending_dlfcn.remove(&tid)
    }

    pub(crate) fn set_dlfcn_result(&self, tid: i32, res: i64) {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.dlfcn_results.insert(tid, res);
    }

    pub(crate) fn take_dlfcn_result(&self, tid: i32) -> Option<i64> {
        let mut h = self
            .vm_handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        h.dlfcn_results.remove(&tid)
    }
}
