//! Leaf VM step-handle index synchronized with `ProcessVm` lifecycles (`OsVmHandles`).
//!
//! Lock-ordering rule: `vm_handles` is strictly a leaf lock — never acquire `Os::kernel` (or any
//! other lock) while holding `vm_handles`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_kernel::crash::CrashFrame;
use wasmtime::{Global, Memory};

use crate::backtrace::{ProcessBacktraceCache, ProcessModuleEntry};
use crate::epoch::ActiveSliceState;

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

/// Leaf VM step-handle index synchronized with `ProcessVm` lifecycles so synchronous host
/// callbacks (`Caller<'_, StoreData>`) can resolve a process's `Memory`, loaded `Module` list,
/// symbolized backtrace cache, or thread's `__stack_pointer` without storing VM tables inside
/// `StoreData` or acquiring the kernel lock.
#[derive(Default)]
pub(crate) struct OsVmHandles {
    pub(crate) process_stores: BTreeMap<i32, u64>,
    pub(crate) store_instances: BTreeMap<u64, usize>,
    pub(crate) memories: BTreeMap<i32, Memory>,
    pub(crate) process_slices: BTreeMap<i32, Arc<ActiveSliceState>>,
    pub(crate) process_modules: BTreeMap<i32, Vec<ProcessModuleEntry>>,
    pub(crate) backtrace_caches: BTreeMap<i32, ProcessBacktraceCache>,
    pub(crate) stack_pointers: BTreeMap<i32, Global>,
    pub(crate) pending_dlfcn: BTreeMap<i32, PendingDlfcn>,
    pub(crate) dlfcn_results: BTreeMap<i32, i64>,
}

impl OsVmHandles {
    pub(crate) fn set_process_vm(
        &mut self,
        pid: i32,
        store_id: u64,
        mem: Memory,
        slice_state: Arc<ActiveSliceState>,
        modules: Vec<ProcessModuleEntry>,
    ) {
        self.process_stores.insert(pid, store_id);
        self.memories.insert(pid, mem);
        self.process_slices.insert(pid, slice_state);
        self.process_modules.insert(pid, modules);
        self.backtrace_caches.remove(&pid);
    }

    pub(crate) fn remove_process_vm(&mut self, pid: i32, store_id: u64) {
        if self.process_stores.get(&pid) == Some(&store_id) {
            self.process_stores.remove(&pid);
            self.memories.remove(&pid);
            self.process_slices.remove(&pid);
            self.process_modules.remove(&pid);
            self.backtrace_caches.remove(&pid);
        }
    }

    pub(crate) fn set_process_modules(&mut self, pid: i32, modules: Vec<ProcessModuleEntry>) {
        self.process_modules.insert(pid, modules);
    }

    #[must_use]
    pub(crate) fn process_modules(&self, pid: i32) -> Vec<ProcessModuleEntry> {
        self.process_modules.get(&pid).cloned().unwrap_or_default()
    }

    pub(crate) fn cache_backtrace_frames(&mut self, pid: i32, pairs: &[(u64, CrashFrame)]) {
        let cache = self.backtrace_caches.entry(pid).or_default();
        for (pc, frame) in pairs {
            cache.insert(*pc, frame.clone());
        }
    }

    #[must_use]
    pub(crate) fn lookup_backtrace_frame(&self, pid: i32, pc: u64) -> Option<CrashFrame> {
        self.backtrace_caches
            .get(&pid)
            .and_then(|cache| cache.get(pc))
            .cloned()
    }
}
