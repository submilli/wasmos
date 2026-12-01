//! Cooperative Asyncify-style `fork` into a dedicated child [`ProcessVm`] `Store` while the
//! parent re-enters its existing `Instance` (`docs/abi.md` §8; `docs/arch.md` §3.3, §3.7, §7.1;
//! `docs/arch-plan.md` M1-09).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::signal::StackT;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::fd::FdEntry;
use wasmos_kernel::mem::{GuestMemory, SliceGuestMem};
use wasmos_kernel::mm::{SharedMmap, insert_free_vma, split_out_shared_mmaps};
use wasmos_kernel::signal::{SIGSEGV, SignalActions};
use wasmos_kernel::state::{ForkRequest, ProcRunState, ProcessEntry, ZombieChild};
use wasmtime::{Global, Instance, Memory, Module, Store, Val};

use super::{
    SavedGlobalVal, build_thread_entry, finish_process, restore_mutable_globals,
    snapshot_mutable_globals,
};
use crate::dylink::fork::{
    ParentDynSnapshot, finalize_dynamic_child_tls, instantiate_dynamic_child_for_fork,
    snapshot_parent_dyn_state,
};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult};
use crate::lifecycle::threads::{spawn_dynamic_entry_fiber, spawn_entry_fiber};
use crate::loader::{extract_process_globals, find_imported_memory_min, instantiate_with_memory};
use crate::memory::{
    FORK_FRAME_BUF_BYTES, WASM_PAGE_SIZE, allocate_process_memory, bytes_to_pages,
    set_rewind_result,
};
use crate::os::Os;
use crate::process_vm::{PostStep, ProcessVm, ProcessVmParts, ThreadVm, new_process_store};
use crate::state::{DynamicProcessVm, StoreData};

static ZERO_PAGE: [u8; 65_536] = [0_u8; 65_536];

struct ParentForkSnapshot {
    wasm_bytes: Arc<[u8]>,
    wasm_budget: Option<wasmos_kernel::budget::SharedBudgetGuard>,
    module: Module,
    sp_i64: i64,
    tls_i64: Option<i64>,
    extra_globals: Vec<(String, SavedGlobalVal)>,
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
    rlim_nofile: (u64, u64),
    pgid: i32,
    sid: i32,
    cwd: String,
    umask: u32,
    sig_actions: SignalActions,
    sig_blocked: u64,
    alt_stack: Option<StackT>,
    exe_path: String,
    argv: Vec<String>,
    env: Vec<String>,
    is_dynamic: bool,
    loaded_dsos: Vec<(String, String)>,
    dyn_snap: Option<ParentDynSnapshot>,
}

fn snapshot_parent_for_fork(
    os: &Os,
    parent_vm: &mut ProcessVm,
    calling_tid: i32,
) -> Result<ParentForkSnapshot, KernelBug> {
    let parent_pid = parent_vm.pid;
    let is_dynamic = parent_vm.dyn_state.is_some();
    let (entry_instance, sp_global, saved_sp, tls_opt, dso_tls_bases, entry_boot_ptr) = {
        let tv = parent_vm
            .get_thread(calling_tid)
            .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
        (tv.entry_instance, tv.stack_pointer, tv.saved_sp, tv.tls_base, tv.dso_tls_bases.clone(), tv.entry_boot_ptr)
    };
    let sp_i64 = if is_dynamic {
        saved_sp
    } else {
        sp_global.get(&mut parent_vm.store).i64().unwrap_or(0)
    };
    let tls_i64 = tls_opt.map(|g| g.get(&mut parent_vm.store).i64().unwrap_or(0));
    let extra_globals = if is_dynamic {
        Vec::new()
    } else {
        snapshot_mutable_globals(&mut parent_vm.store, &parent_vm.module, &entry_instance)
    };
    let dyn_snap = if is_dynamic {
        Some(snapshot_parent_dyn_state(parent_vm)?)
    } else {
        None
    };

    let k = os.lock_kernel()?;
    let p = k
        .processes
        .get(&parent_pid)
        .ok_or(KernelBug::Invariant("missing parent process on fork"))?;
    let t = k
        .threads
        .get(&calling_tid)
        .ok_or(KernelBug::Invariant("missing calling thread on fork"))?;

    let mut child_free_vmas = p.free_vmas.clone();
    let mut child_shared_mmaps = p.shared_mmaps.clone();
    for (&u_addr, &u_len) in &p.unmapping_vmas {
        insert_free_vma(&mut child_free_vmas, u_addr, u_len);
        split_out_shared_mmaps(&mut child_shared_mmaps, u_addr, u_addr.saturating_add(u_len));
    }
    for &sib_tid in &p.threads {
        if sib_tid == calling_tid {
            continue;
        }
        if let Some(sib) = k.threads.get(&sib_tid) {
            if let Some(fb_addr) = sib.frame_buf_addr {
                insert_free_vma(&mut child_free_vmas, fb_addr, FORK_FRAME_BUF_BYTES);
            }
            if let Some((vma_addr, vma_len)) = sib.extra_tls_vma {
                insert_free_vma(&mut child_free_vmas, vma_addr, vma_len);
            }
        }
    }

    Ok(ParentForkSnapshot {
        wasm_bytes: Arc::clone(&p.wasm_bytes),
        wasm_budget: p.wasm_budget.clone(),
        module: parent_vm.module.clone(),
        sp_i64,
        tls_i64,
        extra_globals,
        kb_addr: t.kb_addr,
        dso_tls_bases,
        extra_tls_vma: t.extra_tls_vma,
        entry_boot_ptr,
        frame_buf_addr: t.frame_buf_addr,
        brk_pos: p.brk_pos,
        free_vmas: child_free_vmas,
        mmap_tails: p.mmap_tails.clone(),
        shared_mmaps: child_shared_mmaps,
        fds: p.fds.clone(),
        rlim_nofile: p.rlim_nofile,
        pgid: p.pgid,
        sid: p.sid,
        cwd: p.cwd.clone(),
        umask: p.umask,
        sig_actions: p.sig_actions.clone(),
        sig_blocked: t.sig_blocked,
        alt_stack: k.sig2.alt_stacks.get(&calling_tid).copied(),
        exe_path: p.exe_path.clone(),
        argv: p.argv.clone(),
        env: p.env.clone(),
        is_dynamic,
        loaded_dsos: p.loaded_dsos.clone(),
        dyn_snap,
    })
}

/// Spawns the parent's rewind fiber directly on `calling_tid`'s existing `entry_instance`
/// without creating any Wasm `Instance` or touching `parent_vm.memory` (`docs/arch.md` §3.7).
fn spawn_parent_rewind_fiber(parent_vm: &mut ProcessVm, calling_tid: i32) -> VmResult<u64> {
    let (entry_instance, entry_boot_ptr) = {
        let tv = parent_vm
            .get_thread(calling_tid)
            .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
        (tv.entry_instance, tv.entry_boot_ptr)
    };
    spawn_entry_fiber(&mut parent_vm.store, &entry_instance, entry_boot_ptr)
}

/// Copies 64 KiB pages from `parent_mem` (`parent_store`) over `child_mem` (`child_store`) after
/// child module instantiation, leaving untouched demand-zero regions uncommitted while zeroing any
/// candidate page dirtied by instantiation if the parent had zeroed that page at runtime.
fn copy_parent_memory(
    parent_store: &Store<StoreData>,
    parent_mem: Memory,
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    pages: u64,
    may_be_touched_by_instantiation: impl Fn(u64) -> bool,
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
        } else if may_be_touched_by_instantiation(page_idx) {
            let child_dirty = child_mem
                .data(&*child_store)
                .get(byte_off..byte_off.saturating_add(page_len))
                .is_some_and(|dst| dst.iter().any(|&b| b != 0));
            if child_dirty {
                child_mem
                    .write(&mut *child_store, byte_off, &ZERO_PAGE)
                    .map_err(|_| {
                        GuestFault::invalid_binary(Errno::Efault, "fork zero page write failed")
                    })?;
            }
        }
    }
    Ok(())
}

struct ChildForkHandles {
    store_id: u64,
    child_store: Store<StoreData>,
    child_mem: Memory,
    child_fiber: u64,
    child_entry_instance: Instance,
    child_kb_global: Option<Global>,
    child_tls_base: Option<Global>,
    child_sp: Global,
    child_dso_tls_bases: Vec<i64>,
    child_extra_tls_vma: Option<(u64, u64)>,
    child_dyn_state: Option<DynamicProcessVm>,
}

async fn build_fork_child(
    os: &Arc<Os>,
    parent_store: &Store<StoreData>,
    parent_mem: Memory,
    snap: &mut ParentForkSnapshot,
) -> VmResult<ChildForkHandles> {
    let linker = os.linker();
    let (mut child_store, store_id) = new_process_store(os, 0, 0);
    let pages = parent_mem.size(parent_store);
    let child_mem = allocate_process_memory(&mut child_store, pages)?;

    if let Some(dyn_snap) = snap.dyn_snap.take() {
        let mut touched_pages = Vec::new();
        for p_idx in 0..pages {
            if dyn_snap.page_may_be_touched_by_instantiation(p_idx) {
                touched_pages.push(p_idx);
            }
        }
        let child_dyn = instantiate_dynamic_child_for_fork(
            linker,
            &mut child_store,
            child_mem,
            dyn_snap,
            snap.sp_i64,
            snap.kb_addr,
        )
        .await?;
        copy_parent_memory(
            parent_store,
            parent_mem,
            &mut child_store,
            child_mem,
            pages,
            |page_idx| touched_pages.binary_search(&page_idx).is_ok(),
        )?;
        finalize_dynamic_child_tls(&mut child_store, &child_dyn, &snap.dso_tls_bases).await?;
        let child_sp = child_dyn.stack_pointer;
        let (child_entry_instance, child_fiber) =
            spawn_dynamic_entry_fiber(&mut child_store, &child_dyn, snap.entry_boot_ptr)?;
        Ok(ChildForkHandles {
            store_id,
            child_store,
            child_mem,
            child_fiber,
            child_entry_instance,
            child_kb_global: None,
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
        let min_pages = find_imported_memory_min(&snap.module)?;
        let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
        let static_init_pages = min_pages.saturating_add(1_u64.saturating_add(fb_pages));
        let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));
        let (child_instance, child_kb_global) =
            instantiate_with_memory(linker, &mut child_store, &snap.module, child_mem).await?;
        copy_parent_memory(
            parent_store,
            parent_mem,
            &mut child_store,
            child_mem,
            pages,
            |page_idx| page_idx < static_init_pages,
        )?;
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
        restore_mutable_globals(&mut child_store, &child_instance, &snap.extra_globals)?;
        let child_fiber = spawn_entry_fiber(&mut child_store, &child_instance, snap.entry_boot_ptr)?;
        Ok(ChildForkHandles {
            store_id,
            child_store,
            child_mem,
            child_fiber,
            child_entry_instance: child_instance,
            child_kb_global,
            child_tls_base: Some(child_tls),
            child_sp,
            child_dso_tls_bases: Vec::new(),
            child_extra_tls_vma: None,
            child_dyn_state: None,
        })
    }
}

/// Clones `parent_vm`'s memory, descriptors, and calling thread into a brand-new child
/// [`ProcessVm`] owning its own `wasmtime::Store`, registering the initialized child in
/// [`crate::run_queue::OsRunQueue`] before queueing it under the kernel lock, while the parent
/// re-enters its existing `Instance` with zero instantiations in `parent_vm.store`.
pub(crate) async fn clone_forked_process(
    os: &Arc<Os>,
    mut parent_vm: Box<ProcessVm>,
    parent_tid: i32,
    req: ForkRequest,
) -> Result<PostStep, KernelBug> {
    let parent_pid = parent_vm.pid;
    let mut snap = snapshot_parent_for_fork(os, &mut parent_vm, parent_tid)?;

    let parent_fiber_id = match spawn_parent_rewind_fiber(&mut parent_vm, parent_tid) {
        Ok(fid) => fid,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            return finish_process(os, parent_vm, i32::from(fault.termination_signal())).await;
        }
    };

    let parent_mem = parent_vm.memory;
    let child = match build_fork_child(os, &parent_vm.store, parent_mem, &mut snap).await {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            parent_vm.store.abort_task_fiber(parent_fiber_id);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            parent_vm.update_thread_rewind(parent_tid, parent_fiber_id, snap.sp_i64);
            if set_rewind_result(
                &mut parent_vm.store,
                parent_mem,
                snap.kb_addr,
                fault.errno().to_syscall_ret(),
            )
            .is_err()
            {
                return finish_process(os, parent_vm, i32::from(SIGSEGV)).await;
            }
            os.lock_kernel()?.enqueue_runnable(parent_tid);
            return Ok(PostStep::Keep(parent_vm));
        }
    };

    parent_vm.update_thread_rewind(parent_tid, parent_fiber_id, snap.sp_i64);
    let (kb_addr, sp_i64, entry_boot_ptr) = (snap.kb_addr, snap.sp_i64, snap.entry_boot_ptr);
    let child_module = snap.module.clone();
    let (child_pid, child_mem_id) = {
        let mut k = os.lock_kernel()?;
        (k.alloc_task_id(), k.alloc_mem_id())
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
            entry_instance: child.child_entry_instance,
            kb_global: child.child_kb_global,
            entry_boot_ptr,
            tls_base: child.child_tls_base,
            stack_pointer: child.child_sp,
            saved_sp: sp_i64,
            dso_tls_bases: child.child_dso_tls_bases,
        },
    );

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
        drop(child_vm);
        let mut k = os.lock_kernel()?;
        let wait_status = i32::from(SIGSEGV);
        let z = ZombieChild { ppid: parent_pid, pgid: snap.pgid, wait_status };
        k.zombies.insert(child_pid, z);
        k.wake_wait4_parent(parent_pid);
        k.enqueue_runnable(parent_tid);
    } else {
        let displaced = {
            let mut k = os.lock_kernel()?;
            let displaced = os.sched.insert_parked(child_vm);
            for entry in snap.fds.values() {
                k.retain_ofd(entry.ofd_id);
            }
            if let Some(alt_stack) = snap.alt_stack {
                k.sig2.alt_stacks.insert(child_pid, alt_stack);
            }
            let c_entry = build_thread_entry(
                child_pid, child_pid, kb_addr, snap.frame_buf_addr,
                child.child_extra_tls_vma, snap.sig_blocked, req.clear_child_tid,
            );
            k.threads.insert(child_pid, c_entry);
            k.processes.insert(
                child_pid,
                ProcessEntry {
                    pid: child_pid,
                    ppid: parent_pid,
                    pgid: snap.pgid,
                    sid: snap.sid,
                    exe_path: snap.exe_path,
                    argv: snap.argv,
                    env: snap.env,
                    wasm_bytes: snap.wasm_bytes,
                    wasm_budget: snap.wasm_budget,
                    is_dynamic: snap.is_dynamic,
                    loaded_dsos: snap.loaded_dsos,
                    mem_id: child_mem_id,
                    brk_pos: snap.brk_pos,
                    free_vmas: snap.free_vmas,
                    mmap_tails: snap.mmap_tails,
                    shared_mmaps: snap.shared_mmaps,
                    unmapping_vmas: std::collections::BTreeMap::new(),
                    fds: snap.fds,
                    rlim_nofile: snap.rlim_nofile,
                    cwd: snap.cwd,
                    umask: snap.umask,
                    sig_actions: snap.sig_actions,
                    sig_pending: 0,
                    stopped: false,
                    stop_report: None,
                    continue_report: false,
                    threads: vec![child_pid],
                    run_state: ProcRunState::Parked,
                    runnable_threads: VecDeque::new(),
                    child_wq: WaitQueue::new(),
                    group_exit_status: None,
                },
            );
            k.enqueue_runnable(child_pid);
            k.enqueue_runnable(parent_tid);
            displaced
        };
        drop(displaced);
    }

    if set_rewind_result(&mut parent_vm.store, parent_mem, kb_addr, i64::from(child_pid)).is_err()
    {
        return finish_process(os, parent_vm, i32::from(SIGSEGV)).await;
    }
    Ok(PostStep::Keep(parent_vm))
}
