//! Cooperative Asyncify-style `fork` rewind cloning (`docs/abi.md` §8).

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
use crate::fault::{StepControl, VmError, VmResult};
use crate::lifecycle::threads::{spawn_dynamic_entry_fiber, spawn_entry_fiber};
use crate::loader::{extract_process_globals, instantiate_with_memory};
use crate::memory::{
    WASM_PAGE_SIZE, allocate_or_reuse_memory, recycle_memory_slot, set_rewind_result,
};
use crate::os::Os;
use crate::state::{DynamicProcessVm, ProcessVm, StoreData, ThreadVm, VmState};

struct ParentForkSnapshot {
    wasm_bytes: Arc<[u8]>,
    module: Module,
    parent_mem: Memory,
    sp_global: Global,
    saved_sp: i64,
    tls_opt: Option<Global>,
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
    vm: &VmState,
    parent_pid: i32,
    calling_tid: i32,
) -> Result<ParentForkSnapshot, KernelBug> {
    let vp = vm
        .get_proc(parent_pid)
        .ok_or(KernelBug::Invariant("missing parent process VM on fork"))?;
    let tv = vm
        .get_thread(calling_tid)
        .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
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
        module: vp.module.clone(),
        parent_mem: vp.memory,
        sp_global: tv.stack_pointer,
        saved_sp: tv.saved_sp,
        tls_opt: tv.tls_base,
        kb_addr: t.kb_addr,
        dso_tls_bases: tv.dso_tls_bases.clone(),
        extra_tls_vma: t.extra_tls_vma,
        entry_boot_ptr: tv.entry_boot_ptr,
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
        is_dynamic: vp.dyn_state.is_some(),
    })
}

/// Copies 64 KiB pages from `parent_mem` to `child_mem`, skipping all-zero pages so untouched
/// thread stacks and sparse regions stay uncommitted on the host OS.
fn copy_nonzero_pages(
    store: &mut Store<StoreData>,
    parent_mem: Memory,
    child_mem: Memory,
    pages: u64,
) -> Result<(), GuestFault> {
    let page_len = usize::try_from(WASM_PAGE_SIZE).unwrap_or(65_536);
    let mut page_buf = vec![0_u8; page_len];
    for page_idx in 0..pages {
        let byte_off_u64 = page_idx.saturating_mul(WASM_PAGE_SIZE);
        let Ok(byte_off) = usize::try_from(byte_off_u64) else {
            break;
        };
        let has_nonzero = {
            let data = parent_mem.data(&*store);
            let Some(src) = data.get(byte_off..byte_off.saturating_add(page_len)) else {
                break;
            };
            if src.iter().any(|&b| b != 0) {
                page_buf.copy_from_slice(src);
                true
            } else {
                false
            }
        };
        if has_nonzero {
            child_mem
                .write(&mut *store, byte_off, &page_buf)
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
    child_fiber: u64,
    child_tls_base: Option<Global>,
    child_sp: Global,
    child_dso_tls_bases: Vec<i64>,
    child_extra_tls_vma: Option<(u64, u64)>,
    child_dyn_state: Option<DynamicProcessVm>,
}

async fn prepare_parent_rewind(
    vm: &VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    parent_pid: i32,
    sp_i64: i64,
    snap: &ParentForkSnapshot,
) -> VmResult<ParentRewindHandles> {
    if snap.is_dynamic {
        let p_dyn = vm
            .get_proc(parent_pid)
            .and_then(|vp| vp.dyn_state.as_ref())
            .ok_or(KernelBug::Invariant("missing parent dyn_state on fork"))?;
        let parent_entry_inst = if snap.entry_boot_ptr.is_some() {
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
        };
        let fiber_id = spawn_entry_fiber(store, &parent_entry_inst, snap.entry_boot_ptr)?;
        Ok(ParentRewindHandles {
            fiber_id,
            static_globals: None,
        })
    } else {
        let parent_tls_val = snap
            .tls_opt
            .ok_or_else(|| GuestFault::missing_export("__tls_base"))?;
        let tls_i64 = parent_tls_val.get(&mut *store).i64().unwrap_or(0);
        let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));
        let (parent_instance, parent_kb_global) =
            instantiate_with_memory(linker, &mut *store, &snap.module, snap.parent_mem).await?;
        if let Some(g) = parent_kb_global {
            g.set(&mut *store, kb_value).map_err(KernelBug::Engine)?;
        }
        let (p_tls, p_sp) = extract_process_globals(&mut *store, &parent_instance)?;
        p_sp.set(&mut *store, Val::I64(sp_i64))
            .map_err(KernelBug::Engine)?;
        p_tls
            .set(&mut *store, Val::I64(tls_i64))
            .map_err(KernelBug::Engine)?;
        let fiber_id = spawn_entry_fiber(store, &parent_instance, snap.entry_boot_ptr)?;
        Ok(ParentRewindHandles {
            fiber_id,
            static_globals: Some((p_tls, p_sp)),
        })
    }
}

async fn instantiate_fork_child(
    vm: &VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    parent_pid: i32,
    child_mem: Memory,
    sp_i64: i64,
    snap: &ParentForkSnapshot,
) -> VmResult<ChildForkHandles> {
    if snap.is_dynamic {
        let child_dyn = clone_dynamic_state_for_fork(
            vm,
            linker,
            store,
            parent_pid,
            child_mem,
            sp_i64,
            snap.kb_addr,
            &snap.dso_tls_bases,
        )
        .await?;
        let child_sp = child_dyn.stack_pointer;
        let child_fiber = spawn_dynamic_entry_fiber(store, &child_dyn, snap.entry_boot_ptr)?;
        Ok(ChildForkHandles {
            child_fiber,
            child_tls_base: None,
            child_sp,
            child_dso_tls_bases: snap.dso_tls_bases.clone(),
            child_extra_tls_vma: snap.extra_tls_vma,
            child_dyn_state: Some(child_dyn),
        })
    } else {
        let parent_tls_val = snap
            .tls_opt
            .ok_or_else(|| GuestFault::missing_export("__tls_base"))?;
        let tls_i64 = parent_tls_val.get(&mut *store).i64().unwrap_or(0);
        let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));
        let (child_instance, child_kb_global) =
            instantiate_with_memory(linker, &mut *store, &snap.module, child_mem).await?;
        if let Some(g) = child_kb_global {
            g.set(&mut *store, kb_value).map_err(KernelBug::Engine)?;
        }
        let (child_tls, child_sp) = extract_process_globals(&mut *store, &child_instance)?;
        child_sp
            .set(&mut *store, Val::I64(sp_i64))
            .map_err(KernelBug::Engine)?;
        child_tls
            .set(&mut *store, Val::I64(tls_i64))
            .map_err(KernelBug::Engine)?;
        let child_fiber = spawn_entry_fiber(store, &child_instance, snap.entry_boot_ptr)?;
        Ok(ChildForkHandles {
            child_fiber,
            child_tls_base: Some(child_tls),
            child_sp,
            child_dso_tls_bases: Vec::new(),
            child_extra_tls_vma: None,
            child_dyn_state: None,
        })
    }
}

async fn build_fork_child(
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    parent_pid: i32,
    sp_i64: i64,
    snap: &ParentForkSnapshot,
) -> VmResult<(Memory, ChildForkHandles)> {
    let pages = snap.parent_mem.size(&*store);
    let child_mem = allocate_or_reuse_memory(vm, store, pages).await?;
    let init_res: VmResult<ChildForkHandles> = async {
        copy_nonzero_pages(store, snap.parent_mem, child_mem, pages)?;
        instantiate_fork_child(vm, linker, store, parent_pid, child_mem, sp_i64, snap).await
    }
    .await;
    match init_res {
        Ok(handles) => Ok((child_mem, handles)),
        Err(err) => {
            recycle_memory_slot(vm, store, child_mem).await?;
            Err(err)
        }
    }
}

/// Clones `parent_pid`'s memory, descriptors, and calling thread after unwinding to the top
/// of its entry fiber (`SYS_fork` / `SYS_clone` without `CLONE_VM`), then arms `STATE_REWINDING`.
pub(crate) async fn clone_forked_process(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    parent_pid: i32,
    parent_tid: i32,
    req: ForkRequest,
) -> Result<StepControl, KernelBug> {
    let snap = snapshot_parent_for_fork(os, vm, parent_pid, parent_tid)?;
    let sp_i64 = if snap.is_dynamic {
        snap.saved_sp
    } else {
        snap.sp_global.get(&mut *store).i64().unwrap_or(0)
    };

    let parent_rewind =
        match prepare_parent_rewind(vm, linker, store, parent_pid, sp_i64, &snap).await {
            Ok(p) => p,
            Err(VmError::Bug(bug)) => return Err(bug),
            Err(VmError::Guest(fault)) => {
                finish_process(os, vm, store, parent_pid, i32::from(fault.termination_signal()))
                    .await?;
                return Ok(if parent_pid == 1 {
                    StepControl::ExitPid1
                } else {
                    StepControl::Continue
                });
            }
        };

    let (child_mem, child) =
        match build_fork_child(vm, linker, store, parent_pid, sp_i64, &snap).await {
            Ok(v) => v,
            Err(VmError::Bug(bug)) => {
                store.abort_task_fiber(parent_rewind.fiber_id);
                return Err(bug);
            }
            Err(VmError::Guest(fault)) => {
                vm.update_thread_rewind(
                    os,
                    parent_tid,
                    parent_rewind.fiber_id,
                    parent_rewind.static_globals,
                    sp_i64,
                );
                if set_rewind_result(
                    store,
                    snap.parent_mem,
                    snap.kb_addr,
                    fault.errno().to_syscall_ret(),
                )
                .is_err()
                {
                    finish_process(os, vm, store, parent_pid, i32::from(SIGSEGV)).await?;
                    return Ok(if parent_pid == 1 {
                        StepControl::ExitPid1
                    } else {
                        StepControl::Continue
                    });
                }
                os.lock_kernel()?.enqueue_runnable(parent_tid);
                return Ok(StepControl::Continue);
            }
        };

    vm.update_thread_rewind(
        os,
        parent_tid,
        parent_rewind.fiber_id,
        parent_rewind.static_globals,
        sp_i64,
    );
    let parent_mem = snap.parent_mem;
    let kb_addr = snap.kb_addr;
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
    vm.insert_thread(
        os,
        child_pid,
        ThreadVm {
            fiber_id: Some(child.child_fiber),
            entry_boot_ptr: snap.entry_boot_ptr,
            tls_base: child.child_tls_base,
            stack_pointer: child.child_sp,
            saved_sp: sp_i64,
            dso_tls_bases: child.child_dso_tls_bases,
        },
    );
    vm.insert_process(
        os,
        child_pid,
        ProcessVm {
            module: snap.module,
            memory: child_mem,
            dyn_state: child.child_dyn_state,
        },
    );

    if let Some(ptid_ptr) = req.parent_tid_ptr {
        let _ = SliceGuestMem(parent_mem.data_mut(&mut *store)).write_i32(ptid_ptr, child_pid);
    }
    if let Some(ctid_ptr) = req.child_tid_ptr {
        let _ = SliceGuestMem(child_mem.data_mut(&mut *store)).write_i32(ctid_ptr, child_pid);
    }

    if set_rewind_result(store, parent_mem, kb_addr, i64::from(child_pid)).is_err() {
        finish_process(os, vm, store, parent_pid, i32::from(SIGSEGV)).await?;
        if parent_pid == 1 {
            return Ok(StepControl::ExitPid1);
        }
    }
    if set_rewind_result(store, child_mem, kb_addr, 0).is_err() {
        finish_process(os, vm, store, child_pid, i32::from(SIGSEGV)).await?;
    }
    Ok(StepControl::Continue)
}
