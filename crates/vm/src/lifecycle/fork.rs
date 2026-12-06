//! Cooperative Asyncify-style `fork` into a dedicated child [`ProcessVm`] `Store` while the
//! parent re-enters its existing `Instance` (`docs/abi.md` §8; `docs/arch.md` §3.3, §3.7, §7.1;
//! `docs/arch-plan.md` M1-09).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::signal::StackT;
use wasmos_kernel::budget::BudgetGuard;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::fd::FdEntry;
use wasmos_kernel::fork_policy::ProcessForkInfo;
use wasmos_kernel::mm::{
    AddressSpace, ForkCopyVma, ForkSharedObjectVma, ForkZeroVma, KernelVmaKind,
    VmaBacking,
};
use wasmos_kernel::signal::{SIGSEGV, SignalActions};
use wasmos_kernel::state::{ForkRequest, ProcRunState, ProcessEntry};
use wasmtime::{Memory, Module, Store, Val};

use super::fork_mem::{
    back_child_private_vmas, copy_private_vmas, finish_child_memory, parent_view,
};
use super::{
    SavedGlobalVal, build_thread_entry, finish_process, restore_mutable_globals,
    snapshot_mutable_globals,
};
use crate::dylink::fork::{
    ParentDynSnapshot, finalize_dynamic_child_tls, instantiate_dynamic_child_for_fork,
    page_overlaps_dso_data, snapshot_parent_dyn_state,
};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult};
use crate::lifecycle::threads::{
    spawn_dynamic_entry_fiber, spawn_entry_fiber, spawn_entry_fiber_with_guard,
};
use crate::loader::{extract_process_globals, instantiate_with_memory};
use crate::memory::{
    FORK_FRAME_BUF_BYTES, allocate_process_memory, bytes_to_pages, mm_charge_to_vm_error,
    set_rewind_result, write_guest,
};
use crate::os::Os;
use crate::process_vm::{
    ChargedFiber, PostStep, ProcessVm, ProcessVmParts, ThreadVm, new_process_store,
    reserve_fiber_stack,
};
use crate::state::{DynamicProcessVm, StoreData};
use crate::thread_ctx::{DynamicThreadContext, StaticThreadContext, ThreadContext};

struct ParentForkSnapshot {
    wasm_bytes: Arc<[u8]>,
    wasm_budget: Option<wasmos_kernel::budget::SharedBudgetGuard>,
    module: Module,
    sp_i64: i64,
    tls_i64: Option<i64>,
    extra_globals: Vec<(String, SavedGlobalVal)>,
    kb_addr: u64,
    dso_tls_bases: Vec<i64>,
    tls_vmas: Vec<(u64, u64)>,
    entry_boot_ptr: Option<i64>,
    frame_buf_addr: Option<u64>,
    child_mm: AddressSpace,
    copy_vmas: Vec<ForkCopyVma>,
    zero_vmas: Vec<ForkZeroVma>,
    shared_objects: Vec<ForkSharedObjectVma>,
    fds: BTreeMap<i32, FdEntry>,
    rlim_nofile: (u64, u64),
    rlim_nproc: (u64, u64),
    rlim_sigpending: (u64, u64),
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
    fork_info: ProcessForkInfo,
    dyn_snap: Option<ParentDynSnapshot>,
}

fn snapshot_parent_for_fork(
    os: &Os,
    parent_vm: &mut ProcessVm,
    calling_tid: i32,
) -> Result<ParentForkSnapshot, KernelBug> {
    let parent_pid = parent_vm.pid;
    let (sp_i64, tls_i64, extra_globals, dso_tls_bases, entry_boot_ptr, is_dynamic) = {
        let ProcessVm {
            store,
            module,
            threads,
            ..
        } = parent_vm;
        let tv = threads
            .get(&calling_tid)
            .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
        match &tv.ctx {
            ThreadContext::Static(sctx) => {
                let sp = sctx.read_sp(store);
                let tls = sctx.read_tls_base(store);
                let extra = snapshot_mutable_globals(store, module, &sctx.instance);
                (sp, Some(tls), extra, Vec::new(), tv.entry_boot_ptr, false)
            }
            ThreadContext::Dynamic(dctx) => (
                dctx.saved_sp,
                None,
                Vec::new(),
                dctx.dso_tls_bases.clone(),
                tv.entry_boot_ptr,
                true,
            ),
        }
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

    let calling_kb_addr = t.kb_addr;
    let mut dead_sibling_regions = Vec::new();
    for &sib_tid in &p.threads {
        if sib_tid == calling_tid {
            continue;
        }
        if let Some(sib) = k.threads.get(&sib_tid) {
            if sib.kb_addr != 0 && sib.kb_addr != calling_kb_addr {
                if let Some(kb_vma) = p.mm.vma_at(sib.kb_addr) {
                    if kb_vma.backing == VmaBacking::Kernel(KernelVmaKind::KernelBlock)
                        && (calling_kb_addr < kb_vma.start || calling_kb_addr >= kb_vma.end())
                    {
                        dead_sibling_regions.push((kb_vma.start, kb_vma.len));
                    }
                }
            }
            if let Some(fb_addr) = sib.frame_buf_addr {
                dead_sibling_regions.push((fb_addr, FORK_FRAME_BUF_BYTES));
            }
            for &(vma_addr, vma_len) in &sib.tls_vmas {
                dead_sibling_regions.push((vma_addr, vma_len));
            }
        }
    }
    let fork_mm = p.mm.clone_for_fork(&dead_sibling_regions);

    Ok(ParentForkSnapshot {
        wasm_bytes: Arc::clone(&p.wasm_bytes),
        wasm_budget: p.wasm_budget.clone(),
        module: parent_vm.module.clone(),
        sp_i64,
        tls_i64,
        extra_globals,
        kb_addr: calling_kb_addr,
        dso_tls_bases,
        tls_vmas: t.tls_vmas.clone(),
        entry_boot_ptr,
        frame_buf_addr: t.frame_buf_addr,
        child_mm: fork_mm.child_mm,
        copy_vmas: fork_mm.copy_vmas,
        zero_vmas: fork_mm.zero_vmas,
        shared_objects: fork_mm.shared_objects,
        fds: p.fds.clone(),
        rlim_nofile: p.rlim_nofile,
        rlim_nproc: p.rlim_nproc,
        rlim_sigpending: p.rlim_sigpending,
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
        fork_info: p.fork_info.clone(),
        dyn_snap,
    })
}

/// Spawns the parent's rewind fiber directly on `calling_tid`'s existing `entry_instance`
/// without creating any Wasm `Instance` or touching `parent_vm.memory` (`docs/arch.md` §3.7).
fn spawn_parent_rewind_fiber(
    os: &Os,
    parent_vm: &mut ProcessVm,
    calling_tid: i32,
    preserved_guard: Option<BudgetGuard>,
) -> VmResult<ChargedFiber> {
    let pid = parent_vm.pid;
    let (entry_instance, entry_boot_ptr) = {
        let tv = parent_vm
            .get_thread(calling_tid)
            .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
        (tv.ctx.entry_instance(), tv.entry_boot_ptr)
    };
    let guard = match preserved_guard {
        Some(g) => g,
        None => reserve_fiber_stack(os, pid, "fork")?,
    };
    spawn_entry_fiber_with_guard(&mut parent_vm.store, &entry_instance, entry_boot_ptr, guard)
}

struct ChildForkHandles {
    store_id: u64,
    child_store: Store<StoreData>,
    child_mem: Memory,
    child_fiber: ChargedFiber,
    child_ctx: ThreadContext,
    child_tls_vmas: Vec<(u64, u64)>,
    child_dyn_state: Option<DynamicProcessVm>,
}

async fn build_fork_child(
    os: &Arc<Os>,
    parent_pid: i32,
    parent_tid: i32,
    parent_store: &Store<StoreData>,
    parent_mem: Memory,
    snap: &mut ParentForkSnapshot,
) -> VmResult<ChildForkHandles> {
    if !snap.shared_objects.is_empty() {
        return Err(GuestFault::invalid_binary(
            Errno::Enosys,
            "shared-object remap on fork is not yet implemented",
        )
        .into());
    }
    snap.child_mm
        .charge_initial(&os.budget, true)
        .map_err(|err| mm_charge_to_vm_error(os, parent_pid, "fork", err))?;
    let linker = os.linker();
    let (mut child_store, store_id) = new_process_store(os, parent_pid, parent_tid);
    let pages = parent_mem.size(parent_store);
    let child_mem = allocate_process_memory(&mut child_store, pages)?;
    let parent = parent_view(parent_store, parent_mem)?;
    back_child_private_vmas(&snap.copy_vmas, &mut child_store, child_mem)?;

    if let Some(dyn_snap) = snap.dyn_snap.take() {
        let dso_ranges = dyn_snap.dso_data_ranges();
        let child_dyn = instantiate_dynamic_child_for_fork(
            linker,
            &mut child_store,
            child_mem,
            dyn_snap,
            snap.sp_i64,
            snap.kb_addr,
        )
        .await?;
        copy_private_vmas(&parent, &snap.copy_vmas, &mut child_store, child_mem, |page_idx| {
            page_overlaps_dso_data(&dso_ranges, page_idx)
        })?;
        finalize_dynamic_child_tls(&mut child_store, &child_dyn, &snap.dso_tls_bases).await?;
        finish_child_memory(&mut child_store, child_mem, snap.child_mm.null_page(), &snap.copy_vmas, &snap.zero_vmas)?;
        let (child_entry_instance, child_fiber) = spawn_dynamic_entry_fiber(
            os,
            &mut child_store,
            parent_pid,
            "fork",
            &child_dyn,
            snap.entry_boot_ptr,
        )?;
        set_rewind_result(&mut child_store, child_mem, snap.kb_addr, 0)?;
        Ok(ChildForkHandles {
            store_id,
            child_store,
            child_mem,
            child_fiber,
            child_ctx: ThreadContext::Dynamic(DynamicThreadContext {
                entry_instance: child_entry_instance,
                saved_sp: snap.sp_i64,
                kb_addr: snap.kb_addr,
                dso_tls_bases: snap.dso_tls_bases.clone(),
            }),
            child_tls_vmas: snap.tls_vmas.clone(),
            child_dyn_state: Some(child_dyn),
        })
    } else {
        let tls_i64 = snap
            .tls_i64
            .ok_or_else(|| GuestFault::missing_export("__tls_base"))?;
        let static_init_pages = bytes_to_pages(snap.child_mm.brk_start());
        let kb_value = Val::I64(i64::from_ne_bytes(snap.kb_addr.to_ne_bytes()));
        let (child_instance, child_kb_global) =
            instantiate_with_memory(linker, &mut child_store, &snap.module, child_mem).await?;
        copy_private_vmas(&parent, &snap.copy_vmas, &mut child_store, child_mem, |page_idx| {
            page_idx < static_init_pages
        })?;
        finish_child_memory(&mut child_store, child_mem, snap.child_mm.null_page(), &snap.copy_vmas, &snap.zero_vmas)?;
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
        let child_fiber = spawn_entry_fiber(
            os,
            &mut child_store,
            parent_pid,
            "fork",
            &child_instance,
            snap.entry_boot_ptr,
        )?;
        set_rewind_result(&mut child_store, child_mem, snap.kb_addr, 0)?;
        Ok(ChildForkHandles {
            store_id,
            child_store,
            child_mem,
            child_fiber,
            child_ctx: ThreadContext::Static(StaticThreadContext {
                instance: child_instance,
                stack_pointer: child_sp,
                tls_base: child_tls,
                kb_global: child_kb_global,
                kb_addr: snap.kb_addr,
            }),
            child_tls_vmas: Vec::new(),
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
    parent_fiber_guard: Option<BudgetGuard>,
) -> Result<PostStep, KernelBug> {
    let parent_pid = parent_vm.pid;
    let mut snap = snapshot_parent_for_fork(os, &mut parent_vm, parent_tid)?;

    let parent_fiber =
        match spawn_parent_rewind_fiber(os, &mut parent_vm, parent_tid, parent_fiber_guard) {
            Ok(f) => f,
            Err(VmError::Bug(bug)) => return Err(bug),
            Err(VmError::OomKill(diag)) => {
                os.trigger_oom_kill(*diag);
                drop(parent_vm);
                return Ok(PostStep::ProcessExited { pid1_exited: true });
            }
            Err(VmError::Guest(fault)) => {
                return finish_process(os, parent_vm, i32::from(fault.termination_signal())).await;
            }
        };

    let parent_mem = parent_vm.memory;
    let child = match build_fork_child(
        os,
        parent_pid,
        parent_tid,
        &parent_vm.store,
        parent_mem,
        &mut snap,
    )
    .await
    {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => {
            parent_vm.store.abort_task_fiber(parent_fiber.id());
            drop(parent_fiber);
            return Err(bug);
        }
        Err(VmError::OomKill(diag)) => {
            parent_vm.store.abort_task_fiber(parent_fiber.id());
            drop(parent_fiber);
            os.trigger_oom_kill(*diag);
            drop(parent_vm);
            return Ok(PostStep::ProcessExited { pid1_exited: true });
        }
        Err(VmError::Guest(fault)) => {
            parent_vm.update_thread_rewind(parent_tid, parent_fiber, snap.sp_i64);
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

    parent_vm.update_thread_rewind(parent_tid, parent_fiber, snap.sp_i64);
    let (kb_addr, entry_boot_ptr) = (snap.kb_addr, snap.entry_boot_ptr);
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
            fiber: Some(child.child_fiber),
            entry_boot_ptr,
            ctx: child.child_ctx,
        },
    );

    let child_mem = child_vm.memory;
    if let Some(ctid_ptr) = req.child_tid_ptr {
        let _ = write_guest(&mut child_vm.store, child_mem, ctid_ptr, &child_pid.to_le_bytes());
    }

    let commit_res = {
        let mut k = os.lock_kernel()?;
        match k.check_task_limits(parent_pid) {
            Err(errno) => Err((errno, child_vm)),
            Ok(()) => {
                let displaced = os.sched.insert_parked(child_vm);
                for entry in snap.fds.values() {
                    k.retain_ofd(entry.ofd_id);
                }
                if let Some(alt_stack) = snap.alt_stack {
                    k.sig2.alt_stacks.insert(child_pid, alt_stack);
                }
                let c_entry = build_thread_entry(
                    child_pid,
                    child_pid,
                    kb_addr,
                    snap.frame_buf_addr,
                    child.child_tls_vmas,
                    snap.sig_blocked,
                    req.clear_child_tid,
                );
                k.threads.insert(child_pid, c_entry);
                let (started, oom_score_adj) = (k.clock.monotonic_elapsed(), k.processes.get(&parent_pid).map_or(0, |p| p.oom_score_adj));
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
                        fork_info: snap.fork_info,
                        mem_id: child_mem_id,
                        mm: snap.child_mm,
                        fds: snap.fds,
                        rlim_nofile: snap.rlim_nofile,
                        rlim_nproc: snap.rlim_nproc,
                        rlim_sigpending: snap.rlim_sigpending,
                        cwd: snap.cwd,
                        umask: snap.umask,
                        sig_actions: snap.sig_actions,
                        sig_pending: wasmos_kernel::signal::SigPending::default(),
                        stopped: false,
                        stop_report: None,
                        continue_report: false,
                        threads: vec![child_pid],
                        run_state: ProcRunState::Parked,
                        runnable_threads: VecDeque::new(),
                        child_wq: WaitQueue::new(),
                        group_exit_status: None,
                        // Linux clears `is_child_subreaper` in a forked child.
                        child_subreaper: false,
                        dyncall_counts: wasmos_kernel::dyncall_counts::DyncallCounts::default(),
                        cpu: wasmos_kernel::cputime::ProcessCpuTime::started_at(started),
                        oom_score_adj,
                    },
                );
                k.enqueue_runnable(child_pid);
                k.enqueue_runnable(parent_tid);
                Ok(displaced)
            }
        }
    };
    let displaced = match commit_res {
        Ok(d) => d,
        Err((errno, rejected_child)) => {
            drop(rejected_child);
            if set_rewind_result(
                &mut parent_vm.store,
                parent_mem,
                kb_addr,
                errno.to_syscall_ret(),
            )
            .is_err()
            {
                return finish_process(os, parent_vm, i32::from(SIGSEGV)).await;
            }
            os.lock_kernel()?.enqueue_runnable(parent_tid);
            return Ok(PostStep::Keep(parent_vm));
        }
    };
    drop(displaced);

    if let Some(ptid_ptr) = req.parent_tid_ptr {
        let _ = write_guest(&mut parent_vm.store, parent_mem, ptid_ptr, &child_pid.to_le_bytes());
    }
    if set_rewind_result(&mut parent_vm.store, parent_mem, kb_addr, i64::from(child_pid)).is_err()
    {
        return finish_process(os, parent_vm, i32::from(SIGSEGV)).await;
    }
    Ok(PostStep::Keep(parent_vm))
}
