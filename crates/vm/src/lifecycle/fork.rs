//! Cooperative Asyncify-style `fork` rewind cloning into a dedicated child [`ProcessVm`] `Store`
//! (`docs/abi.md` §8; `docs/arch.md` §3.3, §7.1; `docs/arch-plan.md` M1-08).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_kernel::fd::FdEntry;
use wasmos_kernel::mem::{GuestMemory, SliceGuestMem};
use wasmos_kernel::mm::SharedMmap;
use wasmos_kernel::signal::{SIGSEGV, SignalActions};
use wasmos_kernel::state::{ForkRequest, ProcessEntry};
use wasmtime::{Global, Linker, Memory, Module, Store, Val};

use super::{build_thread_entry, finish_process};
use crate::dylink::fork::clone_dynamic_state_for_fork;
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult};
use crate::lifecycle::threads::{spawn_dynamic_entry_fiber, spawn_entry_fiber};
use crate::loader::{extract_process_globals, instantiate_with_memory};
use crate::memory::{WASM_PAGE_SIZE, allocate_process_memory, set_rewind_result};
use crate::os::Os;
use crate::process_vm::{
    PostStep, ProcessVm, ProcessVmParts, ThreadVm, VmState, new_process_store,
};
use crate::state::{DynamicProcessVm, StoreData};

struct ParentForkSnapshot {
    wasm_bytes: Arc<[u8]>,
    module: Module,
    sp_i64: i64,
    tls_i64: Option<i64>,
    kb_addr: u64,
    dso_tls_bases: Vec<i64>,
    extra_tls_vma: Option<(u64, u64)>,
    entry_boot_ptr: Option<i64>,
    frame_buf_addr: Option<u64>,
    brk_pos: u64,
    free_vmas: BTreeMap<u64, u64>,
    mmap_tails: BTreeMap<u64, (u64, u64)>,
    shared_mmaps: BTreeMap<u64, SharedMmap>,
    fds: BTreeMap<i32, FdEntry>,
    pgid: i32,
    sid: i32,
    cwd: String,
    umask: u32,
    sig_actions: SignalActions,
    sig_blocked: u64,
    exe_path: String,
    argv: Vec<String>,
    env: Vec<String>,
    is_dynamic: bool,
}

fn snapshot_parent_for_fork(
    os: &Os,
    parent_vm: &mut ProcessVm,
    calling_tid: i32,
) -> Result<ParentForkSnapshot, KernelBug> {
    let parent_pid = parent_vm.pid;
    let is_dynamic = parent_vm.dyn_state.is_some();
    let (sp_global, saved_sp, tls_opt, dso_tls_bases, entry_boot_ptr) = {
        let tv = parent_vm
            .get_thread(calling_tid)
            .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
        (
            tv.stack_pointer,
            tv.saved_sp,
            tv.tls_base,
            tv.dso_tls_bases.clone(),
            tv.entry_boot_ptr,
        )
    };
    let sp_i64 = if is_dynamic {
        saved_sp
    } else {
        sp_global.get(&mut parent_vm.store).i64().unwrap_or(0)
    };
    let tls_i64 = tls_opt.map(|g| g.get(&mut parent_vm.store).i64().unwrap_or(0));

    let k = os.lock_kernel()?;
    let p = k
        .processes
        .get(&parent_pid)
        .ok_or(KernelBug::Invariant("missing parent process on fork"))?;
    let t = k
        .threads
        .get(&calling_tid)
        .ok_or(KernelBug::Invariant("missing calling thread on fork"))?;
    Ok(ParentForkSnapshot {
        wasm_bytes: Arc::clone(&p.wasm_bytes),
        module: parent_vm.module.clone(),
        sp_i64,
        tls_i64,
        kb_addr: t.kb_addr,
        dso_tls_bases,
        extra_tls_vma: t.extra_tls_vma,
        entry_boot_ptr,
        frame_buf_addr: t.frame_buf_addr,
        brk_pos: p.brk_pos,
        free_vmas: p.free_vmas.clone(),
        mmap_tails: p.mmap_tails.clone(),
        shared_mmaps: p.shared_mmaps.clone(),
        fds: p.fds.clone(),
        pgid: p.pgid,
        sid: p.sid,
        cwd: p.cwd.clone(),
        umask: p.umask,
        sig_actions: p.sig_actions.clone(),
        sig_blocked: t.sig_blocked,
        exe_path: p.exe_path.clone(),
        argv: p.argv.clone(),
        env: p.env.clone(),
        is_dynamic,
    })
}

/// Copies 64 KiB pages from `parent_mem` (`parent_store`) into `child_mem` (`child_store`),
/// skipping all-zero pages so untouched thread stacks and sparse regions stay uncommitted.
fn copy_nonzero_pages(
    parent_store: &Store<StoreData>,
    parent_mem: Memory,
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    pages: u64,
) -> Result<(), GuestFault> {
    let page_len = usize::try_from(WASM_PAGE_SIZE).unwrap_or(65_536);
    let parent_data = parent_mem.data(parent_store);
    for page_idx in 0..pages {
        let byte_off_u64 = page_idx.saturating_mul(WASM_PAGE_SIZE);
        let Ok(byte_off) = usize::try_from(byte_off_u64) else {
            break;
        };
        let Some(src) = parent_data.get(byte_off..byte_off.saturating_add(page_len)) else {
            break;
        };
        if src.iter().any(|&b| b != 0) {
            child_mem
                .write(&mut *child_store, byte_off, src)
                .map_err(|_| GuestFault::invalid_binary(Errno::Efault, "fork page copy failed"))?;
        }
    }
    Ok(())
}

struct ParentRewindHandles {
    fiber_id: u64,
    static_globals: Option<(Global, Global)>,
}

struct ChildForkHandles {
    store_id: u64,
    child_store: Store<StoreData>,
    child_mem: Memory,
    child_fiber: u64,
    child_tls_base: Option<Global>,
    child_sp: Global,
    child_dso_tls_bases: Vec<i64>,
    child_extra_tls_vma: Option<(u64, u64)>,
    child_dyn_state: Option<DynamicProcessVm>,
}

async fn prepare_parent_rewind(
    linker: &Linker<StoreData>,
    parent_vm: &mut ProcessVm,
    snap: &ParentForkSnapshot,
) -> VmResult<ParentRewindHandles> {
    if snap.is_dynamic {
        let parent_entry_inst = {
            let p_dyn = parent_vm
                .dyn_state
                .as_ref()
                .ok_or(KernelBug::Invariant("missing parent dyn_state on fork"))?;
            if snap.entry_boot_ptr.is_some() {
                let idx = p_dyn
                    .find_thread_entry_dso()
                    .ok_or_else(|| GuestFault::missing_export("__submilli_thread_start"))?;
                p_dyn
                    .modules
                    .get(idx)
                    .map(|m| m.instance)
                    .ok_or_else(|| GuestFault::missing_export("__submilli_thread_start"))?
            } else {
                let idx = p_dyn
                    .find_by_handle(1)
                    .ok_or_else(|| GuestFault::missing_export("_start"))?;
                p_dyn
                    .modules
                    .get(idx)
                    .map(|m| m.instance)
                    .ok_or_else(|| GuestFault::missing_export("_start"))?
            }
        };
        let fiber_id =
            spawn_entry_fiber(&mut parent_vm.store, &parent_entry_inst, snap.entry_boot_ptr)?;
        Ok(ParentRewindHandles {
            fiber_id,
            static_globals: None,
        })
    } else {
        let tls_i64 = snap
            .tls_i64
            .ok_or_else(|| GuestFault::missing_export("__tls_base"))?;
        let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));
        let parent_mem = parent_vm.memory;
        let (parent_instance, parent_kb_global) =
            instantiate_with_memory(linker, &mut parent_vm.store, &snap.module, parent_mem).await?;
        if let Some(g) = parent_kb_global {
            g.set(&mut parent_vm.store, kb_value)
                .map_err(KernelBug::Engine)?;
        }
        let (p_tls, p_sp) = extract_process_globals(&mut parent_vm.store, &parent_instance)?;
        p_sp.set(&mut parent_vm.store, Val::I64(snap.sp_i64))
            .map_err(KernelBug::Engine)?;
        p_tls
            .set(&mut parent_vm.store, Val::I64(tls_i64))
            .map_err(KernelBug::Engine)?;
        let fiber_id =
            spawn_entry_fiber(&mut parent_vm.store, &parent_instance, snap.entry_boot_ptr)?;
        Ok(ParentRewindHandles {
            fiber_id,
            static_globals: Some((p_tls, p_sp)),
        })
    }
}

async fn build_fork_child(
    os: &Arc<Os>,
    parent_vm: &mut ProcessVm,
    snap: &ParentForkSnapshot,
) -> VmResult<ChildForkHandles> {
    let linker = os.linker();
    let (mut child_store, store_id) = new_process_store(os, 0, 0);
    let pages = parent_vm.memory.size(&parent_vm.store);
    let child_mem = allocate_process_memory(&mut child_store, pages).await?;
    copy_nonzero_pages(
        &parent_vm.store,
        parent_vm.memory,
        &mut child_store,
        child_mem,
        pages,
    )?;

    if snap.is_dynamic {
        let child_dyn = clone_dynamic_state_for_fork(
            parent_vm,
            linker,
            &mut child_store,
            child_mem,
            snap.sp_i64,
            snap.kb_addr,
            &snap.dso_tls_bases,
        )
        .await?;
        let child_sp = child_dyn.stack_pointer;
        let child_fiber =
            spawn_dynamic_entry_fiber(&mut child_store, &child_dyn, snap.entry_boot_ptr)?;
        Ok(ChildForkHandles {
            store_id,
            child_store,
            child_mem,
            child_fiber,
            child_tls_base: None,
            child_sp,
            child_dso_tls_bases: snap.dso_tls_bases.clone(),
            child_extra_tls_vma: snap.extra_tls_vma,
            child_dyn_state: Some(child_dyn),
        })
    } else {
        let tls_i64 = snap
            .tls_i64
            .ok_or_else(|| GuestFault::missing_export("__tls_base"))?;
        let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));
        let (child_instance, child_kb_global) =
            instantiate_with_memory(linker, &mut child_store, &snap.module, child_mem).await?;
        if let Some(g) = child_kb_global {
            g.set(&mut child_store, kb_value)
                .map_err(KernelBug::Engine)?;
        }
        let (child_tls, child_sp) = extract_process_globals(&mut child_store, &child_instance)?;
        child_sp
            .set(&mut child_store, Val::I64(snap.sp_i64))
            .map_err(KernelBug::Engine)?;
        child_tls
            .set(&mut child_store, Val::I64(tls_i64))
            .map_err(KernelBug::Engine)?;
        let child_fiber = spawn_entry_fiber(&mut child_store, &child_instance, snap.entry_boot_ptr)?;
        Ok(ChildForkHandles {
            store_id,
            child_store,
            child_mem,
            child_fiber,
            child_tls_base: Some(child_tls),
            child_sp,
            child_dso_tls_bases: Vec::new(),
            child_extra_tls_vma: None,
            child_dyn_state: None,
        })
    }
}

/// Clones `parent_vm`'s memory, descriptors, and calling thread into a brand-new child
/// [`ProcessVm`] owning its own `wasmtime::Store`, then arms `STATE_REWINDING` in both.
pub(crate) async fn clone_forked_process(
    os: &Arc<Os>,
    vm: &mut VmState,
    mut parent_vm: Box<ProcessVm>,
    parent_tid: i32,
    req: ForkRequest,
) -> Result<PostStep, KernelBug> {
    let parent_pid = parent_vm.pid;
    let snap = snapshot_parent_for_fork(os, &mut parent_vm, parent_tid)?;

    let parent_rewind = match prepare_parent_rewind(os.linker(), &mut parent_vm, &snap).await {
        Ok(p) => p,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            return finish_process(os, parent_vm, i32::from(fault.termination_signal()));
        }
    };

    let child = match build_fork_child(os, &mut parent_vm, &snap).await {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            parent_vm.store.abort_task_fiber(parent_rewind.fiber_id);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            parent_vm.update_thread_rewind(
                parent_tid,
                parent_rewind.fiber_id,
                parent_rewind.static_globals,
                snap.sp_i64,
            );
            let parent_mem = parent_vm.memory;
            if set_rewind_result(
                &mut parent_vm.store,
                parent_mem,
                snap.kb_addr,
                fault.errno().to_syscall_ret(),
            )
            .is_err()
            {
                return finish_process(os, parent_vm, i32::from(SIGSEGV));
            }
            os.lock_kernel()?.enqueue_runnable(parent_tid);
            return Ok(PostStep::Keep(parent_vm));
        }
    };

    parent_vm.update_thread_rewind(
        parent_tid,
        parent_rewind.fiber_id,
        parent_rewind.static_globals,
        snap.sp_i64,
    );
    let kb_addr = snap.kb_addr;
    let sp_i64 = snap.sp_i64;
    let entry_boot_ptr = snap.entry_boot_ptr;
    let child_module = snap.module.clone();

    let child_pid = {
        let mut k = os.lock_kernel()?;
        let id = k.alloc_task_id();
        let child_mem_id = k.alloc_mem_id();
        for entry in snap.fds.values() {
            k.retain_ofd(entry.ofd_id);
        }
        k.threads.insert(
            id,
            build_thread_entry(
                id,
                id,
                kb_addr,
                snap.frame_buf_addr,
                child.child_extra_tls_vma,
                snap.sig_blocked,
                req.clear_child_tid,
            ),
        );
        k.processes.insert(
            id,
            ProcessEntry {
                pid: id,
                ppid: parent_pid,
                pgid: snap.pgid,
                sid: snap.sid,
                exe_path: snap.exe_path,
                argv: snap.argv,
                env: snap.env,
                wasm_bytes: snap.wasm_bytes,
                is_dynamic: snap.is_dynamic,
                mem_id: child_mem_id,
                brk_pos: snap.brk_pos,
                free_vmas: snap.free_vmas,
                mmap_tails: snap.mmap_tails,
                shared_mmaps: snap.shared_mmaps,
                fds: snap.fds,
                cwd: snap.cwd,
                umask: snap.umask,
                sig_actions: snap.sig_actions,
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![id],
                group_exit_status: None,
                exec_requested: None,
            },
        );
        k.enqueue_runnable(id);
        k.enqueue_runnable(parent_tid);
        id
    };

    let mut child_vm = Box::new(ProcessVm::new(
        Arc::clone(os),
        ProcessVmParts {
            pid: child_pid,
            store_id: child.store_id,
            store: child.child_store,
            module: child_module,
            memory: child.child_mem,
            dyn_state: child.child_dyn_state,
        },
    ));
    child_vm.insert_thread(
        child_pid,
        ThreadVm {
            fiber_id: Some(child.child_fiber),
            entry_boot_ptr,
            tls_base: child.child_tls_base,
            stack_pointer: child.child_sp,
            saved_sp: sp_i64,
            dso_tls_bases: child.child_dso_tls_bases,
        },
    );

    let parent_mem = parent_vm.memory;
    let child_mem = child_vm.memory;
    if let Some(ptid_ptr) = req.parent_tid_ptr {
        let _ = SliceGuestMem(parent_mem.data_mut(&mut parent_vm.store))
            .write_i32(ptid_ptr, child_pid);
    }
    if let Some(ctid_ptr) = req.child_tid_ptr {
        let _ = SliceGuestMem(child_mem.data_mut(&mut child_vm.store))
            .write_i32(ctid_ptr, child_pid);
    }

    if set_rewind_result(&mut child_vm.store, child_mem, kb_addr, 0).is_err() {
        let _ = finish_process(os, child_vm, i32::from(SIGSEGV))?;
    } else {
        vm.insert_process(child_vm);
    }

    if set_rewind_result(&mut parent_vm.store, parent_mem, kb_addr, i64::from(child_pid)).is_err()
    {
        return finish_process(os, parent_vm, i32::from(SIGSEGV));
    }
    Ok(PostStep::Keep(parent_vm))
}
