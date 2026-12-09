//! Leaf VM step-handle index synchronized with `ProcessVm` lifecycles (`OsVmHandles`).
//!
//! Lock-ordering rule: `vm_handles` is strictly a leaf lock — never acquire `Os::kernel` (or any
//! other lock) while holding `vm_handles`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use wasmos_hostmem::Reservation;
use wasmos_kernel::crash::CrashFrame;
use wasmtime::{Func, Global, Memory, Module, Table};

use crate::backtrace::{ProcessBacktraceCache, ProcessModuleEntry};
use crate::epoch::ActiveSliceState;
use crate::os::Os;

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
        caller_modules: Vec<Module>,
    },
    Close {
        handle: i64,
    },
    Addr {
        addr: u64,
        info_ptr: u64,
    },
    /// Not a `dl*` call but served the same way: the dynamic linker of a RISC-V process
    /// mapped a file's code (`SyscallControl::MapCode`), and the call returns `result`.
    MapCode {
        result: i64,
        addr: u64,
        offset: u64,
        path: String,
    },
}

/// The handles a new `ProcessVm` registers for its process.
pub(crate) struct ProcessVmHandles {
    pub(crate) store_id: u64,
    pub(crate) memory: Memory,
    /// The `hostmem` reservation backing `memory` (`docs/arch.md` §6.2).
    pub(crate) reservation: Option<Arc<Reservation>>,
    pub(crate) slice_state: Arc<ActiveSliceState>,
    pub(crate) modules: Vec<ProcessModuleEntry>,
    /// libc's `__submilli_signal_poll` in a dynamically linked process, which the kernel calls
    /// for RV64 code (`docs/arch.md` §8.6). A static module exports its own.
    pub(crate) signal_poll: Option<Func>,
    /// The function table every module of a dynamically linked process imports. A static
    /// module exports its own (`docs/abi.md` §2.5).
    pub(crate) table: Option<Table>,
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
    /// Weak, so a process's `Store` stays the only owner of its host mapping (Invariant I8).
    pub(crate) reservations: BTreeMap<i32, Weak<Reservation>>,
    pub(crate) process_slices: BTreeMap<i32, Arc<ActiveSliceState>>,
    pub(crate) process_modules: BTreeMap<i32, Vec<ProcessModuleEntry>>,
    pub(crate) backtrace_caches: BTreeMap<i32, ProcessBacktraceCache>,
    pub(crate) stack_pointers: BTreeMap<i32, Global>,
    pub(crate) signal_polls: BTreeMap<i32, Func>,
    pub(crate) tables: BTreeMap<i32, Table>,
    pub(crate) pending_dlfcn: BTreeMap<i32, PendingDlfcn>,
    pub(crate) dlfcn_results: BTreeMap<i32, i64>,
}

impl OsVmHandles {
    pub(crate) fn set_process_vm(&mut self, pid: i32, handles: ProcessVmHandles) {
        self.process_stores.insert(pid, handles.store_id);
        self.memories.insert(pid, handles.memory);
        match handles.reservation {
            Some(reservation) => self.reservations.insert(pid, Arc::downgrade(&reservation)),
            None => self.reservations.remove(&pid),
        };
        self.process_slices.insert(pid, handles.slice_state);
        self.process_modules.insert(pid, handles.modules);
        match handles.signal_poll {
            Some(poll) => self.signal_polls.insert(pid, poll),
            None => self.signal_polls.remove(&pid),
        };
        match handles.table {
            Some(table) => self.tables.insert(pid, table),
            None => self.tables.remove(&pid),
        };
        self.backtrace_caches.remove(&pid);
    }

    pub(crate) fn remove_process_vm(&mut self, pid: i32, store_id: u64) {
        if self.process_stores.get(&pid) == Some(&store_id) {
            self.process_stores.remove(&pid);
            self.memories.remove(&pid);
            self.reservations.remove(&pid);
            self.process_slices.remove(&pid);
            self.process_modules.remove(&pid);
            self.signal_polls.remove(&pid);
            self.tables.remove(&pid);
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

impl Os {
    /// libc's `__submilli_signal_poll` in `pid`, if it is dynamically linked.
    #[must_use]
    pub(crate) fn process_signal_poll(&self, pid: i32) -> Option<Func> {
        self.lock_handles().signal_polls.get(&pid).copied()
    }

    /// The function table of `pid`, if it is dynamically linked.
    #[must_use]
    pub(crate) fn process_table(&self, pid: i32) -> Option<Table> {
        self.lock_handles().tables.get(&pid).copied()
    }
}
