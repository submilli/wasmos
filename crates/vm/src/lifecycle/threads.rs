//! Thread creation (`SYS_thread_clone`) and entry-fiber spawning for static and dynamic processes.

#![forbid(unsafe_code)]

use wasmos_abi::{GuestAddr, kernel_block};
use wasmos_kernel::mem::{GuestMemory, SliceGuestMem};
use wasmos_kernel::mm::{insert_free_vma, take_free_vma};
use wasmos_kernel::state::ThreadCloneRequest;
use wasmtime::{Global, Instance, Linker, Memory, Module, Store, TypedFunc, Val};

use super::{build_thread_entry, finish_process};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    StepControl, VmError, VmResult, classify_resource_error, classify_wasm_exec_error,
};
use crate::loader::{extract_process_globals, instantiate_with_memory};
use crate::memory::{
    FORK_FRAME_BUF_BYTES, WASM_PAGE_SIZE, align_up_pow2, bytes_to_pages, init_kernel_block_at,
    kernel_memory_grow_async,
};
use crate::os::Os;
use crate::state::{DynamicProcessVm, StoreData, ThreadVm, VmState};

type DsoTlsInitSpec = (Option<Global>, u64, u64, Option<TypedFunc<i64, ()>>);

static ZERO_PAGE: [u8; 65_536] = [0_u8; 65_536];

fn zero_dirty_range(store: &mut Store<StoreData>, mem: Memory, start: u64, len: u64) {
    if len == 0 {
        return;
    }
    let total_bytes = u64::try_from(mem.data(&*store).len()).unwrap_or(0);
    let Ok(end) = GuestAddr::new(start).validate_range(len, total_bytes) else {
        return;
    };
    let mut pos = start;
    while pos < end {
        let page_rem = WASM_PAGE_SIZE.saturating_sub(pos & WASM_PAGE_SIZE.saturating_sub(1));
        let chunk_u64 = end.saturating_sub(pos).min(page_rem);
        let (Ok(chunk_len), Ok(off)) = (usize::try_from(chunk_u64), usize::try_from(pos)) else {
            return;
        };
        let is_dirty = mem
            .data(&*store)
            .get(off..off.saturating_add(chunk_len))
            .is_some_and(|s| s.iter().any(|&b| b != 0));
        if is_dirty {
            if let Some(zeros) = ZERO_PAGE.get(..chunk_len) {
                let _ = mem.write(&mut *store, off, zeros);
            }
        }
        pos = pos.saturating_add(chunk_u64);
    }
}

struct ClonedThreadVmInit {
    kb_addr: u64,
    extra_tls_vma: Option<(u64, u64)>,
    child_fiber: u64,
    tls_base: Option<Global>,
    stack_pointer: Global,
    dso_tls_bases: Vec<i64>,
}

#[allow(clippy::too_many_arguments)]
async fn init_dynamic_cloned_thread(
    os: &Os,
    vm: &VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    mem: Memory,
    wasm_tls: u64,
    frame_buf_start: u64,
    sp_i64: i64,
    boot_ptr: i64,
) -> VmResult<ClonedThreadVmInit> {
    let kb_addr = frame_buf_start;
    init_kernel_block_at(
        &mut *store,
        mem,
        kb_addr,
        frame_buf_start.saturating_add(kernel_block::BYTES),
        frame_buf_start.saturating_add(FORK_FRAME_BUF_BYTES),
    )?;

    let (stack_pointer, kernel_block_ptr, thread_entry_idx, dso_tls_specs, libc_instance) = {
        let vp = vm
            .get_proc(pid)
            .ok_or(KernelBug::Invariant("missing process VM on thread clone"))?;
        let ds = vp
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
            .map(|m| (m.tls_base, m.tls_size, m.tls_align, m.init_tls_fn.clone()))
            .collect();
        (ds.stack_pointer, ds.kernel_block_ptr, entry_idx, specs, libc_inst)
    };

    let mut total_extra_tls = 0_u64;
    for (idx, &(_, tls_sz, tls_al, _)) in dso_tls_specs.iter().enumerate() {
        if tls_sz > 0 && (idx != thread_entry_idx || wasm_tls == 0) {
            total_extra_tls = align_up_pow2(total_extra_tls, tls_al.max(16)).saturating_add(tls_sz);
        }
    }

    let (mut extra_cursor, extra_tls_vma) = if total_extra_tls > 0 {
        let pages = bytes_to_pages(total_extra_tls).max(1);
        let alloc_bytes = pages.saturating_mul(WASM_PAGE_SIZE);
        let reused = {
            let mut k = os.lock_kernel()?;
            k.processes
                .get_mut(&pid)
                .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes))
        };
        let base = if let Some(addr) = reused {
            zero_dirty_range(&mut *store, mem, addr, alloc_bytes);
            addr
        } else {
            let old_pages = kernel_memory_grow_async(store, mem, pages)
                .await
                .map_err(classify_resource_error)?;
            old_pages.saturating_mul(WASM_PAGE_SIZE)
        };
        (base, Some((base, alloc_bytes)))
    } else {
        (0, None)
    };

    let init_res: VmResult<(Vec<i64>, u64)> = async {
        let mut dso_tls_bases = Vec::with_capacity(dso_tls_specs.len());
        for (idx, (tls_global_opt, tls_sz, tls_al, init_fn_opt)) in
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
            dso_tls_bases.push(target_i64);
        }

        stack_pointer
            .set(&mut *store, Val::I64(sp_i64))
            .map_err(KernelBug::Engine)?;
        kernel_block_ptr
            .set(&mut *store, Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())))
            .map_err(KernelBug::Engine)?;

        let child_fiber = spawn_entry_fiber(store, &libc_instance, Some(boot_ptr))?;
        Ok((dso_tls_bases, child_fiber))
    }
    .await;

    let (dso_tls_bases, child_fiber) = match init_res {
        Ok(v) => v,
        Err(e) => {
            if let Some((vma_addr, vma_len)) = extra_tls_vma {
                let mut k = os.lock_kernel()?;
                if let Some(p) = k.processes.get_mut(&pid) {
                    insert_free_vma(&mut p.free_vmas, vma_addr, vma_len);
                }
            }
            return Err(e);
        }
    };

    Ok(ClonedThreadVmInit {
        kb_addr,
        extra_tls_vma,
        child_fiber,
        tls_base: None,
        stack_pointer,
        dso_tls_bases,
    })
}

#[allow(clippy::too_many_arguments)]
async fn init_static_cloned_thread(
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    module: Module,
    mem: Memory,
    wasm_tls: u64,
    frame_buf_start: u64,
    sp_i64: i64,
    boot_ptr: i64,
) -> VmResult<ClonedThreadVmInit> {
    let (instance, kb_global) = instantiate_with_memory(linker, &mut *store, &module, mem).await?;
    let (tls_base, stack_pointer) = extract_process_globals(&mut *store, &instance)?;
    stack_pointer
        .set(&mut *store, Val::I64(sp_i64))
        .map_err(KernelBug::Engine)?;
    let static_kb_addr = frame_buf_start;
    init_kernel_block_at(
        &mut *store,
        mem,
        static_kb_addr,
        frame_buf_start.saturating_add(kernel_block::BYTES),
        frame_buf_start.saturating_add(FORK_FRAME_BUF_BYTES),
    )?;
    if let Some(g) = kb_global {
        g.set(
            &mut *store,
            Val::I64(i64::from_ne_bytes(static_kb_addr.to_ne_bytes())),
        )
        .map_err(KernelBug::Engine)?;
    }

    if wasm_tls != 0 {
        let init_tls_fn = instance
            .get_typed_func::<i64, ()>(&mut *store, "__wasm_init_tls")
            .map_err(|_| GuestFault::missing_export("__wasm_init_tls"))?;
        let wasm_tls_i64 = i64::from_ne_bytes(wasm_tls.to_ne_bytes());
        if let Err(e) = init_tls_fn.call_async(&mut *store, wasm_tls_i64).await {
            let sig = classify_wasm_exec_error(store, e)?;
            return Err(GuestFault::trap(sig, "__wasm_init_tls trapped").into());
        }
    }

    let child_fiber = spawn_entry_fiber(store, &instance, Some(boot_ptr))?;
    Ok(ClonedThreadVmInit {
        kb_addr: static_kb_addr,
        extra_tls_vma: None,
        child_fiber,
        tls_base: Some(tls_base),
        stack_pointer,
        dso_tls_bases: Vec::new(),
    })
}

fn fail_thread_clone(
    os: &Os,
    pid: i32,
    parent_tid: i32,
    reclaim_fb: Option<u64>,
    fault: &GuestFault,
) -> Result<(), KernelBug> {
    let mut k = os.lock_kernel()?;
    if let Some(fb_addr) = reclaim_fb {
        if let Some(p) = k.processes.get_mut(&pid) {
            insert_free_vma(&mut p.free_vmas, fb_addr, FORK_FRAME_BUF_BYTES);
        }
    }
    if let Some(t) = k.threads.get_mut(&parent_tid) {
        t.clone_result = Some(fault.errno().to_syscall_ret());
    }
    k.enqueue_runnable(parent_tid);
    Ok(())
}

/// Spawns a new OS thread inside `pid`'s shared linear memory (`SYS_thread_clone`).
pub(crate) async fn spawn_cloned_thread(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    pid: i32,
    parent_tid: i32,
    req: ThreadCloneRequest,
) -> Result<StepControl, KernelBug> {
    let (module, mem, is_dynamic) = {
        let vp = vm
            .get_proc(pid)
            .ok_or(KernelBug::Invariant("missing process VM on thread clone"))?;
        (vp.module.clone(), vp.memory, vp.dyn_state.is_some())
    };
    let parent_blocked = os
        .lock_kernel()?
        .threads
        .get(&parent_tid)
        .map_or(0, |t| t.sig_blocked);

    let boot_u64 = u64::from_ne_bytes(req.boot_ptr.to_ne_bytes());
    let wasm_tls = {
        let mut slice_mem = SliceGuestMem(mem.data_mut(&mut *store));
        let tls = slice_mem.read_u64(boot_u64.saturating_add(16)).unwrap_or(0);
        if tls != 0 {
            let _ = slice_mem.write_u64(boot_u64.saturating_add(16), 0);
        }
        tls
    };

    let reused_fb = {
        let mut k = os.lock_kernel()?;
        k.processes
            .get_mut(&pid)
            .and_then(|p| take_free_vma(&mut p.free_vmas, FORK_FRAME_BUF_BYTES))
    };
    let frame_buf_start = if let Some(addr) = reused_fb {
        zero_dirty_range(&mut *store, mem, addr, FORK_FRAME_BUF_BYTES);
        addr
    } else {
        let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
        match kernel_memory_grow_async(store, mem, fb_pages).await {
            Ok(old_pages) => old_pages.saturating_mul(WASM_PAGE_SIZE),
            Err(e) => {
                return match classify_resource_error(e) {
                    VmError::Bug(bug) => Err(bug),
                    VmError::Guest(fault) => {
                        fail_thread_clone(os, pid, parent_tid, None, &fault)?;
                        Ok(StepControl::Continue)
                    }
                };
            }
        }
    };
    let sp_i64 = i64::from_ne_bytes(req.sp.to_ne_bytes());

    let init_res = if is_dynamic {
        init_dynamic_cloned_thread(
            os,
            vm,
            store,
            pid,
            mem,
            wasm_tls,
            frame_buf_start,
            sp_i64,
            req.boot_ptr,
        )
        .await
    } else {
        init_static_cloned_thread(
            linker,
            store,
            module,
            mem,
            wasm_tls,
            frame_buf_start,
            sp_i64,
            req.boot_ptr,
        )
        .await
    };

    let init = match init_res {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(GuestFault::TrapSignal { signal, .. })) => {
            finish_process(os, vm, store, pid, i32::from(signal)).await?;
            return Ok(if pid == 1 {
                StepControl::ExitPid1
            } else {
                StepControl::Continue
            });
        }
        Err(VmError::Guest(fault)) => {
            fail_thread_clone(os, pid, parent_tid, Some(frame_buf_start), &fault)?;
            return Ok(StepControl::Continue);
        }
    };

    vm.insert_thread(
        os,
        req.child_tid,
        ThreadVm {
            fiber_id: Some(init.child_fiber),
            entry_boot_ptr: Some(req.boot_ptr),
            tls_base: init.tls_base,
            stack_pointer: init.stack_pointer,
            saved_sp: sp_i64,
            dso_tls_bases: init.dso_tls_bases,
        },
    );
    let mut k = os.lock_kernel()?;
    k.threads.insert(
        req.child_tid,
        build_thread_entry(
            req.child_tid,
            pid,
            init.kb_addr,
            Some(frame_buf_start),
            init.extra_tls_vma,
            parent_blocked,
            req.clear_child_tid,
        ),
    );
    if let Some(p) = k.processes.get_mut(&pid) {
        p.threads.push(req.child_tid);
    }
    if let Some(pt) = k.threads.get_mut(&parent_tid) {
        pt.clone_result = Some(i64::from(req.child_tid));
    }
    k.enqueue_runnable(req.child_tid);
    k.enqueue_runnable(parent_tid);
    Ok(StepControl::Continue)
}

/// Spawns a task fiber invoking `_start()` or `__submilli_thread_start(boot_ptr)` on `instance`.
pub(crate) fn spawn_entry_fiber(
    store: &mut Store<StoreData>,
    instance: &Instance,
    entry_boot_ptr: Option<i64>,
) -> VmResult<u64> {
    if let Some(boot_ptr) = entry_boot_ptr {
        let f = instance
            .get_typed_func::<i64, ()>(&mut *store, "__submilli_thread_start")
            .map_err(|_| GuestFault::missing_export("__submilli_thread_start"))?;
        store
            .spawn_task_fiber(f, boot_ptr)
            .map_err(classify_resource_error)
    } else {
        let f = instance
            .get_typed_func::<(), ()>(&mut *store, "_start")
            .map_err(|_| GuestFault::missing_export("_start"))?;
        store
            .spawn_task_fiber(f, ())
            .map_err(classify_resource_error)
    }
}

/// Spawns a task fiber on the main executable or libc thread-entry DSO in `dyn_state`.
pub(crate) fn spawn_dynamic_entry_fiber(
    store: &mut Store<StoreData>,
    dyn_state: &DynamicProcessVm,
    entry_boot_ptr: Option<i64>,
) -> VmResult<u64> {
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
    spawn_entry_fiber(store, &inst, entry_boot_ptr)
}
