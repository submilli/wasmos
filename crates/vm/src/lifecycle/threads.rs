//! Thread creation (`SYS_thread_clone`) and entry-fiber spawning inside a [`ProcessVm`]'s `Store`.

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, kernel_block};
use wasmos_kernel::budget::BudgetGuard;
use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::mm::KernelVmaKind;
use wasmos_kernel::state::ThreadCloneRequest;
use wasmtime::{Global, Instance, Linker, Store, TypedFunc, Val};

use super::{build_thread_entry, finish_process};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    VmError, VmResult, classify_resource_error, classify_wasm_exec_error,
};
use crate::loader::{extract_process_globals, instantiate_with_memory};
use crate::guest_mem::ProcMem;
use crate::memory::{
    WASM_PAGE_SIZE, align_up_pow2, alloc_kernel_vma, free_kernel_vma, init_kernel_block_at,
};
use crate::os::Os;
use crate::process_vm::{
    ChargedFiber, PooledThreadInstance, PostStep, ProcessVm, ThreadVm, reserve_fiber_stack,
};
use crate::state::{DynamicProcessVm, StoreData};
use crate::thread_ctx::{
    DynamicThreadContext, StaticThreadContext, ThreadContext, ThreadLinkMode,
    compute_tls_slab_bytes,
};

type DsoTlsInitSpec = (
    Option<Global>,
    u64,
    u64,
    Option<TypedFunc<i64, ()>>,
    Option<TypedFunc<(), ()>>,
);

struct ClonedThreadVmInit {
    tls_vmas: Vec<(u64, u64)>,
    child_fiber: ChargedFiber,
    ctx: ThreadContext,
}

async fn init_dynamic_cloned_thread(
    os: &Os,
    proc_vm: &mut ProcessVm,
    wasm_tls: u64,
    kb_addr: u64,
    sp_i64: i64,
    boot_ptr: i64,
) -> VmResult<ClonedThreadVmInit> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    init_kernel_block_at(&mut proc_vm.store, mem, kb_addr)?;

    let (stack_pointer, kernel_block_ptr, thread_entry_idx, dso_tls_specs, libc_instance) = {
        let ds = proc_vm
            .dyn_state
            .as_ref()
            .ok_or(KernelBug::Invariant("missing dynamic state on thread clone"))?;
        let entry_idx = ds
            .find_thread_entry_dso()
            .ok_or_else(|| GuestFault::missing_export("__submilli_thread_start"))?;
        let libc_inst = ds
            .modules
            .get(entry_idx)
            .map(|m| m.instance)
            .ok_or_else(|| GuestFault::missing_export("__submilli_thread_start"))?;
        let specs: Vec<DsoTlsInitSpec> = ds
            .modules
            .iter()
            .map(|m| {
                (
                    m.tls_base,
                    m.tls_size,
                    m.tls_align,
                    m.init_tls_fn.clone(),
                    m.apply_global_tls_relocs_fn.clone(),
                )
            })
            .collect();
        (ds.stack_pointer, ds.kernel_block_ptr, entry_idx, specs, libc_inst)
    };

    let (total_extra_tls, max_align) = compute_tls_slab_bytes(
        dso_tls_specs
            .iter()
            .enumerate()
            .filter(|&(idx, &(_, tls_sz, _, _, _))| {
                tls_sz > 0 && (idx != thread_entry_idx || wasm_tls == 0)
            })
            .map(|(_, &(_, tls_sz, tls_al, _, _))| (tls_sz, tls_al)),
    );

    let (mut extra_cursor, extra_tls_vma) = if total_extra_tls > 0 {
        let (base, alloc_bytes) = alloc_kernel_vma(
            os,
            &mut proc_vm.store,
            mem,
            pid,
            total_extra_tls,
            KernelVmaKind::Dylink,
        )?;
        (align_up_pow2(base, max_align), Some((base, alloc_bytes)))
    } else {
        (0, None)
    };

    let store = &mut proc_vm.store;
    let init_res: VmResult<(Vec<i64>, ChargedFiber)> = async {
        let mut dso_tls_bases = Vec::with_capacity(dso_tls_specs.len());
        for (idx, (tls_global_opt, tls_sz, tls_al, init_fn_opt, reloc_fn_opt)) in
            dso_tls_specs.into_iter().enumerate()
        {
            if tls_sz == 0 {
                dso_tls_bases.push(0);
                continue;
            }
            let target_u64 = if idx == thread_entry_idx && wasm_tls != 0 {
                wasm_tls
            } else {
                extra_cursor = align_up_pow2(extra_cursor, tls_al.max(16));
                let cur = extra_cursor;
                extra_cursor = extra_cursor.saturating_add(tls_sz);
                cur
            };
            let target_i64 = i64::from_ne_bytes(target_u64.to_ne_bytes());
            if let Some(g) = tls_global_opt {
                g.set(&mut *store, Val::I64(target_i64))
                    .map_err(KernelBug::Engine)?;
            }
            if let Some(init_fn) = init_fn_opt {
                if let Err(e) = init_fn.call_async(&mut *store, target_i64).await {
                    let sig = classify_wasm_exec_error(store, e)?;
                    return Err(GuestFault::trap(sig, "__wasm_init_tls trapped").into());
                }
            }
            if let Some(reloc_fn) = reloc_fn_opt {
                if let Err(e) = reloc_fn.call_async(&mut *store, ()).await {
                    let sig = classify_wasm_exec_error(store, e)?;
                    return Err(
                        GuestFault::trap(sig, "__wasm_apply_global_tls_relocs trapped").into(),
                    );
                }
            }
            dso_tls_bases.push(target_i64);
        }

        stack_pointer
            .set(&mut *store, Val::I64(sp_i64))
            .map_err(KernelBug::Engine)?;
        kernel_block_ptr
            .set(&mut *store, Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())))
            .map_err(KernelBug::Engine)?;

        let child_fiber =
            spawn_entry_fiber(os, store, pid, "thread_clone", &libc_instance, Some(boot_ptr))?;
        Ok((dso_tls_bases, child_fiber))
    }
    .await;

    let (dso_tls_bases, child_fiber) = match init_res {
        Ok(v) => v,
        Err(e) => {
            if let Some((vma_addr, vma_len)) = extra_tls_vma {
                free_kernel_vma(os, &mut proc_vm.store, mem, pid, vma_addr, vma_len)?;
            }
            return Err(e);
        }
    };

    Ok(ClonedThreadVmInit {
        tls_vmas: extra_tls_vma.into_iter().collect(),
        child_fiber,
        ctx: ThreadContext::Dynamic(DynamicThreadContext {
            entry_instance: libc_instance,
            saved_sp: sp_i64,
            kb_addr,
            dso_tls_bases,
        }),
    })
}

async fn init_static_cloned_thread(
    os: &Os,
    linker: &Linker<StoreData>,
    proc_vm: &mut ProcessVm,
    wasm_tls: u64,
    kb_addr: u64,
    sp_i64: i64,
    boot_ptr: i64,
) -> VmResult<ClonedThreadVmInit> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    if let (Some(linked), Some(parent)) = (proc_vm.elf.as_mut(), proc_vm.threads.values().next()) {
        // Another fiber over the instances the process has: its registers are swapped in
        // when it runs.
        let ThreadContext::Static(shared) = &parent.ctx else {
            return Err(KernelBug::Invariant("a linked RISC-V process with a dynamic thread").into());
        };
        let ctx = StaticThreadContext { kb_addr, ..*shared };
        linked.prepare_thread(sp_i64.cast_unsigned(), kb_addr);
        init_kernel_block_at(&mut proc_vm.store, mem, kb_addr)?;
        let exe = linked.exe();
        let child_fiber = spawn_entry_fiber(os, &mut proc_vm.store, pid, "thread_clone", &exe, Some(boot_ptr))?;
        return Ok(ClonedThreadVmInit { tls_vmas: Vec::new(), child_fiber, ctx: ThreadContext::Static(ctx) });
    }
    let pooled = match proc_vm.pop_pooled_thread_instance() {
        Some(reused) => reused,
        None => {
            let module = proc_vm.module.clone();
            let (instance, kb_global) =
                instantiate_with_memory(linker, &mut proc_vm.store, &module, mem).await?;
            let (tls_base, stack_pointer) =
                extract_process_globals(&mut proc_vm.store, &instance)?;
            PooledThreadInstance {
                instance,
                kb_global,
                tls_base,
                stack_pointer,
            }
        }
    };

    let setup_res: VmResult<ChargedFiber> = async {
        pooled
            .stack_pointer
            .set(&mut proc_vm.store, Val::I64(sp_i64))
            .map_err(KernelBug::Engine)?;
        init_kernel_block_at(&mut proc_vm.store, mem, kb_addr)?;
        if let Some(g) = pooled.kb_global {
            g.set(
                &mut proc_vm.store,
                Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())),
            )
            .map_err(KernelBug::Engine)?;
        }

        if wasm_tls != 0 {
            let init_tls_fn = pooled
                .instance
                .get_typed_func::<i64, ()>(&mut proc_vm.store, "__wasm_init_tls")
                .map_err(|_| GuestFault::missing_export("__wasm_init_tls"))?;
            let wasm_tls_i64 = i64::from_ne_bytes(wasm_tls.to_ne_bytes());
            if let Err(e) = init_tls_fn.call_async(&mut proc_vm.store, wasm_tls_i64).await {
                let sig = classify_wasm_exec_error(&mut proc_vm.store, e)?;
                return Err(GuestFault::trap(sig, "__wasm_init_tls trapped").into());
            }
        } else {
            pooled
                .tls_base
                .set(&mut proc_vm.store, Val::I64(0))
                .map_err(KernelBug::Engine)?;
        }

        spawn_entry_fiber(
            os,
            &mut proc_vm.store,
            pid,
            "thread_clone",
            &pooled.instance,
            Some(boot_ptr),
        )
    }
    .await;

    let child_fiber = match setup_res {
        Ok(fid) => fid,
        Err(e) => {
            proc_vm.push_pooled_thread_instance(pooled);
            return Err(e);
        }
    };

    Ok(ClonedThreadVmInit {
        tls_vmas: Vec::new(),
        child_fiber,
        ctx: ThreadContext::Static(StaticThreadContext {
            instance: pooled.instance,
            stack_pointer: pooled.stack_pointer,
            tls_base: pooled.tls_base,
            kb_global: pooled.kb_global,
            kb_addr,
        }),
    })
}

fn fail_thread_clone(
    os: &Os,
    proc_vm: &mut ProcessVm,
    parent_tid: i32,
    req: &ThreadCloneRequest,
    reclaim_kb: Option<u64>,
    fault: &GuestFault,
) -> Result<(), KernelBug> {
    if let Some(kb_addr) = reclaim_kb {
        let (pid, mem) = (proc_vm.pid, proc_vm.memory);
        free_kernel_vma(os, &mut proc_vm.store, mem, pid, kb_addr, WASM_PAGE_SIZE)?;
    }
    if req.rollback_ctid.is_some() || req.rollback_ptid.is_some() {
        if let Ok(mut slice_mem) = ProcMem::new(&mut proc_vm.store, proc_vm.memory) {
            if let Some((ptr, prev)) = req.rollback_ctid {
                let _ = slice_mem.write_i32(ptr, prev);
            }
            if let Some((ptr, prev)) = req.rollback_ptid {
                let _ = slice_mem.write_i32(ptr, prev);
            }
        }
    }
    let mut k = os.lock_kernel()?;
    if let Some(t) = k.threads.get_mut(&parent_tid) {
        t.clone_result = Some(fault.errno().to_syscall_ret());
    }
    k.enqueue_runnable(parent_tid);
    Ok(())
}

/// Spawns a new OS thread inside `proc_vm`'s linear memory and `Store` (`SYS_thread_clone`).
pub(crate) async fn spawn_cloned_thread(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    parent_tid: i32,
    req: ThreadCloneRequest,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    let link_mode = proc_vm.link_mode();
    let (parent_blocked, parent_kb) = os
        .lock_kernel()?
        .threads
        .get(&parent_tid)
        .map_or((0, 0), |t| (t.sig_blocked, t.kb_addr));

    let boot_u64 = u64::from_ne_bytes(req.boot_ptr.to_ne_bytes());
    let is_kb_boot = parent_kb != 0
        && boot_u64 == parent_kb.saturating_add(kernel_block::THREAD_BOOT_OFFSET);
    let wasm_tls = if is_kb_boot {
        0
    } else {
        let mut slice_mem = ProcMem::new(&mut proc_vm.store, mem)?;
        let tls = slice_mem.read_u64(boot_u64.saturating_add(16)).unwrap_or(0);
        if tls != 0 {
            let _ = slice_mem.write_u64(boot_u64.saturating_add(16), 0);
        }
        tls
    };

    let kb_addr = match alloc_kernel_vma(
        os,
        &mut proc_vm.store,
        mem,
        pid,
        WASM_PAGE_SIZE,
        KernelVmaKind::KernelBlock,
    ) {
        Ok((addr, _)) => addr,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            drop(proc_vm);
            return Ok(PostStep::ProcessExited { main_exited: true });
        }
        Err(VmError::Guest(fault)) => {
            fail_thread_clone(os, &mut proc_vm, parent_tid, &req, None, &fault)?;
            return Ok(PostStep::Keep(proc_vm));
        }
    };
    let child_boot_ptr = if is_kb_boot {
        let dst = kb_addr.saturating_add(kernel_block::THREAD_BOOT_OFFSET);
        let mut buf = [0_u8; kernel_block::THREAD_BOOT_BYTES];
        let mut slice_mem = ProcMem::new(&mut proc_vm.store, mem)?;
        if slice_mem.read_into(boot_u64, &mut buf).is_err()
            || slice_mem.write_bytes(dst, &buf).is_err()
        {
            let fault = GuestFault::invalid_binary(Errno::Efault, "thread boot snapshot fault");
            fail_thread_clone(os, &mut proc_vm, parent_tid, &req, Some(kb_addr), &fault)?;
            return Ok(PostStep::Keep(proc_vm));
        }
        i64::from_ne_bytes(dst.to_ne_bytes())
    } else {
        req.boot_ptr
    };
    let sp_i64 = i64::from_ne_bytes(req.sp.to_ne_bytes());

    let init_res = match link_mode {
        ThreadLinkMode::Dynamic => {
            init_dynamic_cloned_thread(os, &mut proc_vm, wasm_tls, kb_addr, sp_i64, child_boot_ptr)
                .await
        }
        ThreadLinkMode::Static => {
            init_static_cloned_thread(
                os, os.linker(), &mut proc_vm, wasm_tls, kb_addr, sp_i64, child_boot_ptr,
            )
            .await
        }
    };

    let init = match init_res {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            drop(proc_vm);
            return Ok(PostStep::ProcessExited { main_exited: true });
        }
        Err(VmError::Guest(GuestFault::TrapSignal { signal, .. })) => {
            return finish_process(os, proc_vm, i32::from(signal)).await;
        }
        Err(VmError::Guest(fault)) => {
            fail_thread_clone(os, &mut proc_vm, parent_tid, &req, Some(kb_addr), &fault)?;
            return Ok(PostStep::Keep(proc_vm));
        }
    };

    let limit_err = {
        let mut k = os.lock_kernel()?;
        let admitted = k.admit_task(pid).and_then(|thread_charge| {
            let fd_table = if req.share_files {
                k.share_thread_fd_table(parent_tid)?
            } else {
                k.clone_thread_fd_table(parent_tid)?
            };
            Ok((thread_charge, fd_table))
        });
        match admitted {
            Ok((thread_charge, fd_table)) => {
                let init_kb_addr = init.ctx.kb_addr();
                let mut thread = build_thread_entry(
                    req.child_tid,
                    pid,
                    init_kb_addr,
                    None,
                    init.tls_vmas,
                    parent_blocked,
                    req.clear_child_tid,
                );
                thread.fd_table = fd_table;
                thread.charge = Some(thread_charge);
                k.threads.insert(req.child_tid, thread);
                k.sig2.start_thread(req.child_tid);
                if let Some(p) = k.processes.get_mut(&pid) {
                    p.threads.push(req.child_tid);
                }
                if let Some(pt) = k.threads.get_mut(&parent_tid) {
                    pt.clone_result = Some(i64::from(req.child_tid));
                }
                proc_vm.insert_thread(
                    req.child_tid,
                    ThreadVm {
                        fiber: Some(init.child_fiber),
                        entry_boot_ptr: Some(child_boot_ptr),
                        ctx: init.ctx,
                    },
                );
                k.enqueue_runnable(req.child_tid);
                k.enqueue_runnable(parent_tid);
                return Ok(PostStep::Keep(proc_vm));
            }
            Err(e) => e,
        }
    };
    proc_vm.store.abort_task_fiber(init.child_fiber.id());
    drop(init.child_fiber);
    if let ThreadContext::Static(sctx) = init.ctx {
        proc_vm.push_pooled_thread_instance(sctx.into_pooled());
    }
    for (vma_addr, vma_len) in init.tls_vmas {
        free_kernel_vma(os, &mut proc_vm.store, mem, pid, vma_addr, vma_len)?;
    }
    let fault = GuestFault::invalid_binary(limit_err, "task limit reached on thread_clone");
    fail_thread_clone(os, &mut proc_vm, parent_tid, &req, Some(kb_addr), &fault)?;
    Ok(PostStep::Keep(proc_vm))
}

/// Spawns a task fiber invoking `_start()` or `__submilli_thread_start(boot_ptr)` on `instance`,
/// backed by an already-reserved fiber-stack [`BudgetGuard`].
pub(crate) fn spawn_entry_fiber_with_guard(
    store: &mut Store<StoreData>,
    instance: &Instance,
    entry_boot_ptr: Option<i64>,
    stack_guard: BudgetGuard,
) -> VmResult<ChargedFiber> {
    let fiber_id = if let Some(boot_ptr) = entry_boot_ptr {
        let f = instance
            .get_typed_func::<i64, ()>(&mut *store, "__submilli_thread_start")
            .map_err(|_| GuestFault::missing_export("__submilli_thread_start"))?;
        store
            .spawn_task_fiber(f, boot_ptr)
            .map_err(classify_resource_error)?
    } else {
        let f = instance
            .get_typed_func::<(), ()>(&mut *store, "_start")
            .map_err(|_| GuestFault::missing_export("_start"))?;
        store
            .spawn_task_fiber(f, ())
            .map_err(classify_resource_error)?
    };
    Ok(ChargedFiber::with_guard(fiber_id, stack_guard))
}

/// Reserves one fiber stack charge against `os.budget` and spawns a task fiber invoking
/// `_start()` or `__submilli_thread_start(boot_ptr)` on `instance`.
pub(crate) fn spawn_entry_fiber(
    os: &Os,
    store: &mut Store<StoreData>,
    pid: i32,
    op: &str,
    instance: &Instance,
    entry_boot_ptr: Option<i64>,
) -> VmResult<ChargedFiber> {
    let stack_guard = reserve_fiber_stack(os, pid, op)?;
    spawn_entry_fiber_with_guard(store, instance, entry_boot_ptr, stack_guard)
}

/// Resolves and spawns a charged task fiber on the main executable or libc thread-entry DSO.
pub(crate) fn spawn_dynamic_entry_fiber(
    os: &Os,
    store: &mut Store<StoreData>,
    pid: i32,
    op: &str,
    dyn_state: &DynamicProcessVm,
    entry_boot_ptr: Option<i64>,
) -> VmResult<(Instance, ChargedFiber)> {
    let inst = if entry_boot_ptr.is_some() {
        let idx = dyn_state
            .find_thread_entry_dso()
            .ok_or_else(|| GuestFault::missing_export("__submilli_thread_start"))?;
        dyn_state
            .modules
            .get(idx)
            .map(|m| m.instance)
            .ok_or_else(|| GuestFault::missing_export("__submilli_thread_start"))?
    } else {
        let main_idx = dyn_state
            .find_by_handle(1)
            .ok_or_else(|| GuestFault::missing_export("_start"))?;
        dyn_state
            .modules
            .get(main_idx)
            .map(|m| m.instance)
            .ok_or_else(|| GuestFault::missing_export("_start"))?
    };
    let fiber = spawn_entry_fiber(os, store, pid, op, &inst, entry_boot_ptr)?;
    Ok((inst, fiber))
}
