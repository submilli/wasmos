//! Cooperative Asyncify-style `fork` rewind cloning (`docs/abi.md` §8).

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_kernel::fd::FdEntry;
use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::mm::SharedMmap;
use wasmos_kernel::signal::SignalActions;
use wasmos_kernel::state::{ForkRequest, ProcessEntry};
use wasmtime::{Global, Linker, Memory, Module, Store, Val};

use super::build_thread_entry;
use crate::dylink::fork::clone_dynamic_state_for_fork;
use crate::error::KernelError;
use crate::lifecycle::threads::{spawn_dynamic_entry_fiber, spawn_entry_fiber};
use crate::loader::{extract_process_globals, instantiate_with_memory};
use crate::memory::{
    WASM_PAGE_SIZE, allocate_or_reuse_memory, set_rewind_result, with_store_kernel_and_mem,
};
use crate::state::{DynamicProcessVm, ProcessVm, StoreState, ThreadVm};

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
    store: &Store<StoreState>,
    parent_pid: i32,
    calling_tid: i32,
) -> Result<ParentForkSnapshot, KernelError> {
    let s = store.data();
    let p = s
        .kernel
        .processes
        .get(&parent_pid)
        .ok_or_else(|| KernelError::ProcessFault("missing parent process on fork".into()))?;
    let vp = s
        .vm
        .processes
        .get(&parent_pid)
        .ok_or_else(|| KernelError::ProcessFault("missing parent process VM on fork".into()))?;
    let t = s
        .kernel
        .threads
        .get(&calling_tid)
        .ok_or_else(|| KernelError::ProcessFault("missing calling thread on fork".into()))?;
    let tv = s
        .vm
        .threads
        .get(&calling_tid)
        .ok_or_else(|| KernelError::ProcessFault("missing calling thread VM on fork".into()))?;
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
    store: &mut Store<StoreState>,
    parent_mem: Memory,
    child_mem: Memory,
    pages: u64,
) -> Result<(), KernelError> {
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
            child_mem.write(&mut *store, byte_off, &page_buf)?;
        }
    }
    Ok(())
}

struct ForkedHandles {
    parent_fiber: u64,
    parent_static_globals: Option<(Global, Global)>,
    child_fiber: u64,
    child_tls_base: Option<Global>,
    child_sp: Global,
    child_dso_tls_bases: Vec<i64>,
    child_extra_tls_vma: Option<(u64, u64)>,
    child_dyn_state: Option<DynamicProcessVm>,
}

async fn instantiate_dynamic_fork(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    parent_pid: i32,
    child_mem: Memory,
    sp_i64: i64,
    snap: &ParentForkSnapshot,
) -> Result<ForkedHandles, KernelError> {
    let parent_entry_inst = {
        let p_dyn = store
            .data()
            .vm
            .processes
            .get(&parent_pid)
            .and_then(|vp| vp.dyn_state.as_ref())
            .ok_or_else(|| KernelError::ProcessFault("missing parent dyn_state".into()))?;
        if snap.entry_boot_ptr.is_some() {
            let idx = p_dyn
                .find_thread_entry_dso()
                .ok_or(KernelError::MissingExport("__submilli_thread_start"))?;
            p_dyn
                .modules
                .get(idx)
                .map(|m| m.instance)
                .ok_or(KernelError::MissingExport("__submilli_thread_start"))?
        } else {
            let idx = p_dyn
                .find_by_handle(1)
                .ok_or(KernelError::MissingExport("_start"))?;
            p_dyn
                .modules
                .get(idx)
                .map(|m| m.instance)
                .ok_or(KernelError::MissingExport("_start"))?
        }
    };
    let parent_fiber = spawn_entry_fiber(store, &parent_entry_inst, snap.entry_boot_ptr)?;

    let child_dyn = clone_dynamic_state_for_fork(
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

    Ok(ForkedHandles {
        parent_fiber,
        parent_static_globals: None,
        child_fiber,
        child_tls_base: None,
        child_sp,
        child_dso_tls_bases: snap.dso_tls_bases.clone(),
        child_extra_tls_vma: snap.extra_tls_vma,
        child_dyn_state: Some(child_dyn),
    })
}

async fn instantiate_static_fork(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    child_mem: Memory,
    sp_i64: i64,
    snap: &ParentForkSnapshot,
) -> Result<ForkedHandles, KernelError> {
    let parent_tls_val = snap.tls_opt.ok_or(KernelError::MissingExport("__tls_base"))?;
    let tls_i64 = parent_tls_val.get(&mut *store).i64().unwrap_or(0);
    let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));

    // Re-instantiate ONLY the calling thread on `parent_mem` (sibling threads stay untouched!),
    // and instantiate the single cloned thread in the child process on `child_mem`.
    let (parent_instance, parent_kb_global) =
        instantiate_with_memory(linker, &mut *store, &snap.module, snap.parent_mem).await?;
    if let Some(g) = parent_kb_global {
        g.set(&mut *store, kb_value)?;
    }
    let (p_tls, p_sp) = extract_process_globals(&mut *store, &parent_instance)?;
    p_sp.set(&mut *store, Val::I64(sp_i64))?;
    p_tls.set(&mut *store, Val::I64(tls_i64))?;
    let parent_fiber = spawn_entry_fiber(store, &parent_instance, snap.entry_boot_ptr)?;

    let (child_instance, child_kb_global) =
        instantiate_with_memory(linker, &mut *store, &snap.module, child_mem).await?;
    if let Some(g) = child_kb_global {
        g.set(&mut *store, kb_value)?;
    }
    let (child_tls, child_sp) = extract_process_globals(&mut *store, &child_instance)?;
    child_sp.set(&mut *store, Val::I64(sp_i64))?;
    child_tls.set(&mut *store, Val::I64(tls_i64))?;
    let child_fiber = spawn_entry_fiber(store, &child_instance, snap.entry_boot_ptr)?;

    Ok(ForkedHandles {
        parent_fiber,
        parent_static_globals: Some((p_tls, p_sp)),
        child_fiber,
        child_tls_base: Some(child_tls),
        child_sp,
        child_dso_tls_bases: Vec::new(),
        child_extra_tls_vma: None,
        child_dyn_state: None,
    })
}

/// Clones `parent_pid`'s memory, descriptors, and calling thread after unwinding to the top
/// of its entry fiber (`SYS_fork` / `SYS_clone` without `CLONE_VM`), then arms `STATE_REWINDING`.
pub(crate) async fn clone_forked_process(
    linker: &mut Linker<StoreState>,
    store: &mut Store<StoreState>,
    parent_pid: i32,
    parent_tid: i32,
    req: ForkRequest,
) -> Result<(), KernelError> {
    let snap = snapshot_parent_for_fork(store, parent_pid, parent_tid)?;
    let sp_i64 = if snap.is_dynamic {
        snap.saved_sp
    } else {
        snap.sp_global.get(&mut *store).i64().unwrap_or(0)
    };
    let pages = snap.parent_mem.size(&*store);
    let child_mem = allocate_or_reuse_memory(store, pages).await?;
    copy_nonzero_pages(store, snap.parent_mem, child_mem, pages)?;

    let handles = if snap.is_dynamic {
        instantiate_dynamic_fork(linker, store, parent_pid, child_mem, sp_i64, &snap).await?
    } else {
        instantiate_static_fork(linker, store, child_mem, sp_i64, &snap).await?
    };

    let parent_mem = snap.parent_mem;
    let kb_addr = snap.kb_addr;
    let child_pid = {
        let s = store.data_mut();
        let id = s.kernel.alloc_task_id();
        let child_mem_id = s.kernel.alloc_mem_id();
        for entry in snap.fds.values() {
            s.kernel.retain_ofd(entry.ofd_id);
        }
        if let Some(parent_thread_vm) = s.vm.threads.get_mut(&parent_tid) {
            if let Some((p_tls, p_sp)) = handles.parent_static_globals {
                parent_thread_vm.tls_base = Some(p_tls);
                parent_thread_vm.stack_pointer = p_sp;
                parent_thread_vm.saved_sp = sp_i64;
            }
            parent_thread_vm.fiber_id = Some(handles.parent_fiber);
        }
        s.kernel.threads.insert(
            id,
            build_thread_entry(
                id,
                id,
                kb_addr,
                snap.frame_buf_addr,
                handles.child_extra_tls_vma,
                snap.sig_blocked,
                req.clear_child_tid,
            ),
        );
        s.vm.threads.insert(
            id,
            ThreadVm {
                fiber_id: Some(handles.child_fiber),
                entry_boot_ptr: snap.entry_boot_ptr,
                tls_base: handles.child_tls_base,
                stack_pointer: handles.child_sp,
                saved_sp: sp_i64,
                dso_tls_bases: handles.child_dso_tls_bases,
            },
        );
        s.kernel.processes.insert(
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
        s.vm.processes.insert(
            id,
            ProcessVm {
                module: snap.module,
                memory: child_mem,
                dyn_state: handles.child_dyn_state,
            },
        );
        s.kernel.enqueue_runnable(id);
        s.kernel.enqueue_runnable(parent_tid);
        id
    };

    if let Some(ptid_ptr) = req.parent_tid_ptr {
        with_store_kernel_and_mem(store, parent_mem, |_kernel, slice_mem| {
            let _ = slice_mem.write_i32(ptid_ptr, child_pid);
        });
    }
    if let Some(ctid_ptr) = req.child_tid_ptr {
        with_store_kernel_and_mem(store, child_mem, |_kernel, slice_mem| {
            let _ = slice_mem.write_i32(ctid_ptr, child_pid);
        });
    }

    set_rewind_result(store, parent_mem, kb_addr, i64::from(child_pid))?;
    set_rewind_result(store, child_mem, kb_addr, 0)?;
    Ok(())
}
