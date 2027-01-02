//! Thread creation (`SYS_thread_clone`) and the starting of a thread inside a [`ProcessVm`]'s
//! `Store`.

#![forbid(unsafe_code)]

use wasmos_abi::{Errno, kernel_block};
use wasmos_kernel::budget::BudgetGuard;
use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::mm::KernelVmaKind;
use wasmos_kernel::state::ThreadCloneRequest;
use wasmos_wasm_engine::{Func, Instance, Thread, Val};

use super::{build_thread_entry, finish_process};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult, classify_resource_error};
use crate::guest_mem::ProcMem;
use crate::memory::{
    WASM_PAGE_SIZE, align_up_pow2, alloc_kernel_vma, free_kernel_vma, init_kernel_block_at,
};
use crate::os::Os;
use crate::process_vm::{ChargedFiber, PostStep, ProcessVm, ThreadVm, reserve_fiber_stack};
use crate::proc_store::Store;
use crate::state::DynamicProcessVm;
use crate::thread_ctx::{
    DynamicThreadContext, StaticThreadContext, ThreadContext, ThreadLinkMode, apply_thread_tls,
    call_tls_fn, compute_tls_slab_bytes,
};

struct ClonedThreadVmInit {
    tls_vmas: Vec<(u64, u64)>,
    child_fiber: ChargedFiber,
    ctx: ThreadContext,
}

/// `value` as the `i64` of a global.
const fn word(value: u64) -> Val {
    Val::I64(value.cast_signed())
}

fn init_dynamic_cloned_thread(
    os: &Os,
    proc_vm: &mut ProcessVm,
    parent_tid: i32,
    wasm_tls: u64,
    kb_addr: u64,
    sp_i64: i64,
    boot_ptr: i64,
) -> VmResult<ClonedThreadVmInit> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    init_kernel_block_at(&proc_vm.store, mem, kb_addr)?;

    let (thread_entry_idx, dso_tls_specs, libc_instance) = {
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
        let specs: Vec<_> = ds.modules.iter().map(|m| (m.tls_size, m.tls_align, m.init_tls_fn)).collect();
        (entry_idx, specs, libc_inst)
    };

    let (total_extra_tls, max_align) = compute_tls_slab_bytes(
        dso_tls_specs
            .iter()
            .enumerate()
            .filter(|&(idx, &(tls_sz, _, _))| tls_sz > 0 && (idx != thread_entry_idx || wasm_tls == 0))
            .map(|(_, &(tls_sz, tls_al, _))| (tls_sz, tls_al)),
    );

    let (mut extra_cursor, extra_tls_vma) = if total_extra_tls > 0 {
        let (base, alloc_bytes) =
            alloc_kernel_vma(os, &proc_vm.store, mem, pid, total_extra_tls, KernelVmaKind::Dylink)?;
        (align_up_pow2(base, max_align), Some((base, alloc_bytes)))
    } else {
        (0, None)
    };

    let init_res: VmResult<(DynamicThreadContext, ChargedFiber)> = (|| {
        let (thread, stack_guard) = new_guest_thread(os, &proc_vm.store, pid, "thread_clone")?;
        let ProcessVm { store, dyn_state, threads, .. } = &mut *proc_vm;
        let ds = dyn_state.as_ref().ok_or(KernelBug::Invariant("missing dynamic state on thread clone"))?;
        // What the process shares, as its creator has it; then what is the thread's own.
        if let Some(parent) = threads.get(&parent_tid).and_then(|tv| tv.fiber.as_ref()) {
            thread.copy_globals_from(parent.thread()).map_err(KernelBug::Engine)?;
        }
        thread.set_global(ds.stack_pointer, Val::I64(sp_i64)).map_err(KernelBug::Engine)?;
        thread.set_global(ds.kernel_block_ptr, word(kb_addr)).map_err(KernelBug::Engine)?;

        let mut dctx = DynamicThreadContext {
            entry_instance: libc_instance,
            kb_addr,
            dso_tls_bases: Vec::with_capacity(dso_tls_specs.len()),
        };
        for (idx, (tls_sz, tls_al, init_fn)) in dso_tls_specs.into_iter().enumerate() {
            if tls_sz == 0 {
                dctx.dso_tls_bases.push(0);
                continue;
            }
            let target = if idx == thread_entry_idx && wasm_tls != 0 {
                wasm_tls
            } else {
                extra_cursor = align_up_pow2(extra_cursor, tls_al.max(16));
                let cur = extra_cursor;
                extra_cursor = extra_cursor.saturating_add(tls_sz);
                cur
            };
            if let Some(global) = ds.modules.get(idx).and_then(|m| m.tls_base) {
                thread.set_global(global, word(target)).map_err(KernelBug::Engine)?;
            }
            if let Some(init_fn) = init_fn {
                call_tls_fn(store, &thread, init_fn, &[word(target)], "__wasm_init_tls trapped")?;
            }
            dctx.dso_tls_bases.push(target.cast_signed());
        }
        apply_thread_tls(store, ds, &thread, &dctx, 0)?;
        let child_fiber = entry_fiber(store, thread, stack_guard, &libc_instance, Some(boot_ptr))?;
        Ok((dctx, child_fiber))
    })();

    let (dctx, child_fiber) = match init_res {
        Ok(v) => v,
        Err(e) => {
            if let Some((vma_addr, vma_len)) = extra_tls_vma {
                free_kernel_vma(os, &proc_vm.store, mem, pid, vma_addr, vma_len)?;
            }
            return Err(e);
        }
    };

    Ok(ClonedThreadVmInit {
        tls_vmas: extra_tls_vma.into_iter().collect(),
        child_fiber,
        ctx: ThreadContext::Dynamic(dctx),
    })
}

/// A thread of a statically linked process runs in the process's one instance, with values
/// of its own for the module's mutable globals: what a new thread starts with is what the
/// module's initialisers say, as a new instance's would be.
fn init_static_cloned_thread(
    os: &Os,
    proc_vm: &mut ProcessVm,
    wasm_tls: u64,
    kb_addr: u64,
    sp_i64: i64,
    boot_ptr: i64,
) -> VmResult<ClonedThreadVmInit> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    let Some(ThreadContext::Static(shared)) = proc_vm.threads.values().next().map(|parent| &parent.ctx) else {
        return Err(KernelBug::Invariant("a statically linked process without a static thread").into());
    };
    let ctx = StaticThreadContext { kb_addr, ..*shared };
    init_kernel_block_at(&proc_vm.store, mem, kb_addr)?;
    let (thread, stack_guard) = new_guest_thread(os, &proc_vm.store, pid, "thread_clone")?;
    if let Some(linked) = proc_vm.elf.as_mut() {
        // The module starts the thread from its creator's registers, which it finds at
        // `boot_ptr`; the thread's stack pointer and kernel block are set here.
        linked.prepare_thread(&thread, sp_i64.cast_unsigned(), kb_addr)?;
        let exe = linked.exe();
        let child_fiber = entry_fiber(&proc_vm.store, thread, stack_guard, &exe, Some(boot_ptr))?;
        return Ok(ClonedThreadVmInit { tls_vmas: Vec::new(), child_fiber, ctx: ThreadContext::Static(ctx) });
    }

    thread.set_global(ctx.stack_pointer, Val::I64(sp_i64)).map_err(KernelBug::Engine)?;
    if let Some(global) = ctx.kb_global {
        thread.set_global(global, word(kb_addr)).map_err(KernelBug::Engine)?;
    }
    if wasm_tls != 0 {
        let init_tls_fn = ctx
            .instance
            .func(&proc_vm.store, "__wasm_init_tls")
            .ok()
            .flatten()
            .ok_or_else(|| GuestFault::missing_export("__wasm_init_tls"))?;
        call_tls_fn(&mut proc_vm.store, &thread, init_tls_fn, &[word(wasm_tls)], "__wasm_init_tls trapped")?;
    } else {
        thread.set_global(ctx.tls_base, Val::I64(0)).map_err(KernelBug::Engine)?;
    }
    let child_fiber = entry_fiber(&proc_vm.store, thread, stack_guard, &ctx.instance, Some(boot_ptr))?;
    Ok(ClonedThreadVmInit { tls_vmas: Vec::new(), child_fiber, ctx: ThreadContext::Static(ctx) })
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
        free_kernel_vma(os, &proc_vm.store, mem, pid, kb_addr, WASM_PAGE_SIZE)?;
    }
    if req.rollback_ctid.is_some() || req.rollback_ptid.is_some() {
        if let Ok(mut slice_mem) = ProcMem::new(&proc_vm.store, proc_vm.memory) {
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
        let mut slice_mem = ProcMem::new(&proc_vm.store, mem)?;
        let tls = slice_mem.read_u64(boot_u64.saturating_add(16)).unwrap_or(0);
        if tls != 0 {
            let _ = slice_mem.write_u64(boot_u64.saturating_add(16), 0);
        }
        tls
    };

    let kb_addr = match alloc_kernel_vma(
        os,
        &proc_vm.store,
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
        let mut slice_mem = ProcMem::new(&proc_vm.store, mem)?;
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
            init_dynamic_cloned_thread(os, &mut proc_vm, parent_tid, wasm_tls, kb_addr, sp_i64, child_boot_ptr)
        }
        ThreadLinkMode::Static => {
            init_static_cloned_thread(os, &mut proc_vm, wasm_tls, kb_addr, sp_i64, child_boot_ptr)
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
    drop(init.child_fiber);
    for (vma_addr, vma_len) in init.tls_vmas {
        free_kernel_vma(os, &proc_vm.store, mem, pid, vma_addr, vma_len)?;
    }
    let fault = GuestFault::invalid_binary(limit_err, "task limit reached on thread_clone");
    fail_thread_clone(os, &mut proc_vm, parent_tid, &req, Some(kb_addr), &fault)?;
    Ok(PostStep::Keep(proc_vm))
}

/// A new thread of `store`, with its stack charged to `os.budget`.
pub(crate) fn new_guest_thread(os: &Os, store: &Store, pid: i32, op: &str) -> VmResult<(Thread, BudgetGuard)> {
    let stack_guard = reserve_fiber_stack(os, pid, op)?;
    let thread = store.new_thread().map_err(classify_resource_error)?;
    Ok((thread, stack_guard))
}

/// `thread`, to be started at `_start()` or `__submilli_thread_start(boot_ptr)` of `instance`,
/// which the kernel finds by name among its exports.
pub(crate) fn entry_fiber(
    store: &Store,
    thread: Thread,
    stack_guard: BudgetGuard,
    instance: &Instance,
    entry_boot_ptr: Option<i64>,
) -> VmResult<ChargedFiber> {
    let (entry, args) = entry_of(store, instance, entry_boot_ptr)?;
    Ok(ChargedFiber::spawn(thread, entry, args, stack_guard))
}

/// What a thread of `instance` starts at, and with what.
pub(crate) fn entry_of(store: &Store, instance: &Instance, entry_boot_ptr: Option<i64>) -> VmResult<(Func, Vec<Val>)> {
    let (name, args) = match entry_boot_ptr {
        Some(boot_ptr) => ("__submilli_thread_start", vec![Val::I64(boot_ptr)]),
        None => ("_start", Vec::new()),
    };
    let entry = instance.func(store, name).ok().flatten().ok_or_else(|| GuestFault::missing_export(name))?;
    let wanted = entry.ty(store).map_err(KernelBug::Engine)?;
    let params: Vec<_> = args.iter().map(Val::ty).collect();
    if wanted.params() != params.as_slice() || !wanted.results().is_empty() {
        return Err(GuestFault::missing_export(name).into());
    }
    Ok((entry, args))
}

/// The first thread of a process, to be started at `instance`'s entry: the store's own
/// thread, with the globals that instantiating the process's modules left there
/// ([`Store::first_thread`]). `stack_guard` is what was reserved for its stack.
pub(crate) fn spawn_entry_fiber_with_guard(
    store: &mut Store,
    instance: &Instance,
    entry_boot_ptr: Option<i64>,
    stack_guard: BudgetGuard,
) -> VmResult<ChargedFiber> {
    let thread = store.first_thread().map_err(classify_resource_error)?;
    entry_fiber(store, thread, stack_guard, instance, entry_boot_ptr)
}

/// Reserves one stack charge against `os.budget` and makes the first thread of a process
/// ([`spawn_entry_fiber_with_guard`]).
pub(crate) fn spawn_entry_fiber(
    os: &Os,
    store: &mut Store,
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
    store: &mut Store,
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
