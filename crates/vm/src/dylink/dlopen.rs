//! Async `dlopen` handler: existing-DSO lookup, `RTLD_GLOBAL` promotion, VMA allocation,
//! transactional batch instantiation, and rollback on link failure.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_kernel::dylink::{
    DlopenRequest, RTLD_GLOBAL, RTLD_NOLOAD, RTLD_NOW, basename_of, parent_dir_of, parse_dylink0,
    resolve_shared_library,
};
use wasmos_kernel::mm::{insert_free_vma, take_free_vma};
use wasmtime::{Linker, Memory, Store};

use super::batch::{BatchLinkConfig, DsoBatchItem, instantiate_and_link_dso_batch};
use super::dlfcn::{write_ctors_out, write_dl_err};
use super::reloc::zero_dirty_range;
use super::topo::{DiscoveredDso, TopoRoot, collect_needed_topological};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{StepControl, VmError, VmResult, classify_resource_error};
use crate::lifecycle::finish_process;
use crate::memory::{WASM_PAGE_SIZE, align_up_pow2, bytes_to_pages, kernel_memory_grow_async};
use crate::os::Os;
use crate::state::{DynamicProcessVm, StoreData, VmState};

type DiscoveredDlopen = (Vec<DiscoveredDso>, DynamicProcessVm, Vec<i64>);

fn finish_dlopen(os: &Os, tid: i32, res: i64) -> Result<(), KernelBug> {
    let mut kernel = os.lock_kernel()?;
    if let Some(t) = kernel.threads.get_mut(&tid) {
        t.dlopen_result = Some(res);
    }
    kernel.enqueue_runnable(tid);
    Ok(())
}

pub(crate) async fn handle_dlopen_request(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    pid: i32,
    tid: i32,
    req: DlopenRequest,
) -> Result<StepControl, KernelBug> {
    let Some(mem) = vm.get_proc(pid).map(|vp| vp.memory) else {
        finish_dlopen(os, tid, -1)?;
        return Ok(StepControl::Continue);
    };

    // Case 1: `dlopen(NULL, flags)` -> return handle `1` (main program) and any un-run initial ctors.
    let Some(raw_path) = req.path.clone() else {
        handle_dlopen_null(os, vm, store, pid, tid, mem, &req)?;
        return Ok(StepControl::Continue);
    };

    let is_global = (req.flags & RTLD_GLOBAL) != 0;
    let is_noload = (req.flags & RTLD_NOLOAD) != 0;

    if let Some((idx, handle)) = find_already_loaded(os, vm, pid, &raw_path)? {
        if is_global {
            promote_dso_global_scope(vm, pid, idx);
        }
        write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &[]);
        finish_dlopen(os, tid, i64::try_from(handle).unwrap_or(1))?;
        return Ok(StepControl::Continue);
    }

    if is_noload {
        write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &[]);
        finish_dlopen(os, tid, 0)?;
        return Ok(StepControl::Continue);
    }

    let Some(discovered_res) = discover_dlopen_batch(os, vm, pid, tid, &raw_path)? else {
        return Ok(StepControl::Continue);
    };
    let (discovered, dyn_state, cur_tls_bases) = match discovered_res {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => {
            write_dl_err(store, mem, req.err_buf, req.err_cap, fault.message());
            finish_dlopen(os, tid, 0)?;
            return Ok(StepControl::Continue);
        }
    };

    load_discovered_dlopen(
        os,
        vm,
        linker,
        store,
        (pid, tid, mem),
        &raw_path,
        &req,
        (discovered, dyn_state, cur_tls_bases),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn load_discovered_dlopen(
    os: &Os,
    vm: &mut VmState,
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    (pid, tid, mem): (i32, i32, Memory),
    raw_path: &str,
    req: &DlopenRequest,
    (discovered, mut dyn_state, mut cur_tls_bases): DiscoveredDlopen,
) -> Result<StepControl, KernelBug> {
    let is_global = (req.flags & RTLD_GLOBAL) != 0;
    let strict_now = (req.flags & RTLD_NOW) != 0;
    let (rel_offsets, needed_pages, alloc_bytes) = compute_dlopen_vma_layout(&discovered);
    let region_base =
        match alloc_dlopen_region(os, store, pid, mem, needed_pages, alloc_bytes).await {
            Ok(base) => base,
            Err(VmError::Bug(bug)) => {
                if let Some(vp) = vm.get_proc_mut(pid) {
                    vp.dyn_state = Some(dyn_state);
                }
                return Err(bug);
            }
            Err(VmError::Guest(fault)) => {
                if let Some(vp) = vm.get_proc_mut(pid) {
                    vp.dyn_state = Some(dyn_state);
                }
                let msg = format!("Out of memory loading {raw_path}: {}", fault.message());
                write_dl_err(store, mem, req.err_buf, req.err_cap, &msg);
                finish_dlopen(os, tid, 0)?;
                return Ok(StepControl::Continue);
            }
        };

    let prev = (
        dyn_state.modules.len(),
        dyn_state.extra_table_slots.len(),
        dyn_state.next_handle,
    );
    let mut batch = Vec::with_capacity(discovered.len());
    let mut root_handle = 0_u64;
    for (disc, (rel_off, sz)) in discovered.into_iter().zip(rel_offsets) {
        let h = dyn_state.next_handle;
        dyn_state.next_handle = dyn_state.next_handle.saturating_add(1);
        root_handle = h;
        batch.push(DsoBatchItem {
            disc,
            handle: h,
            mem_base: region_base.saturating_add(rel_off),
            mem_size: sz,
            global_scope: is_global,
        });
    }

    let cfg = BatchLinkConfig {
        mem,
        main_is_in_batch: false,
        strict_now,
    };
    match instantiate_and_link_dso_batch(
        linker,
        store,
        &mut dyn_state,
        batch,
        cfg,
        &mut cur_tls_bases,
    )
    .await
    {
        Err(VmError::Bug(bug)) => {
            rollback_dlopen_batch(os, vm, pid, dyn_state, prev, (region_base, alloc_bytes))?;
            Err(bug)
        }
        Err(VmError::Guest(GuestFault::TrapSignal { signal, .. })) => {
            rollback_dlopen_batch(os, vm, pid, dyn_state, prev, (region_base, alloc_bytes))?;
            finish_process(os, vm, store, pid, i32::from(signal)).await?;
            Ok(if pid == 1 {
                StepControl::ExitPid1
            } else {
                StepControl::Continue
            })
        }
        Err(VmError::Guest(fault)) => {
            rollback_dlopen_batch(os, vm, pid, dyn_state, prev, (region_base, alloc_bytes))?;
            write_dl_err(store, mem, req.err_buf, req.err_cap, fault.message());
            finish_dlopen(os, tid, 0)?;
            Ok(StepControl::Continue)
        }
        Ok(new_indices) => {
            let ctor_slots = commit_dlopen_batch(vm, pid, tid, dyn_state, cur_tls_bases, &new_indices);
            write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &ctor_slots);
            finish_dlopen(os, tid, i64::try_from(root_handle).unwrap_or(1))?;
            Ok(StepControl::Continue)
        }
    }
}

fn handle_dlopen_null(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    tid: i32,
    mem: Memory,
    req: &DlopenRequest,
) -> Result<(), KernelBug> {
    let mut pending_ctors = Vec::new();
    if let Some(vp) = vm.get_proc_mut(pid) {
        let Some(ds) = &mut vp.dyn_state else {
            write_dl_err(
                store,
                mem,
                req.err_buf,
                req.err_cap,
                "Dynamic loading not supported in static binary",
            );
            return finish_dlopen(os, tid, -1);
        };
        for m in &mut ds.modules {
            if !m.ctors_ran {
                m.ctors_ran = true;
                if let Some(slot) = m.ctor_slot {
                    pending_ctors.push(slot);
                }
            }
        }
    }
    write_ctors_out(store, mem, req.ctors_buf, req.ctors_cap, &pending_ctors);
    finish_dlopen(os, tid, 1)
}

fn find_already_loaded(
    os: &Os,
    vm: &VmState,
    pid: i32,
    raw_path: &str,
) -> Result<Option<(usize, u64)>, KernelBug> {
    let Some(ds) = vm.get_proc(pid).and_then(|vp| vp.dyn_state.as_ref()) else {
        return Ok(None);
    };
    let resolved_opt = {
        let kernel = os.lock_kernel()?;
        let Some(p) = kernel.processes.get(&pid) else {
            return Ok(None);
        };
        let view = kernel.build_proc_view_for(pid);
        resolve_shared_library(
            &kernel.vfs,
            &p.cwd,
            &ds.exe_dir,
            &[],
            &ds.ld_library_path,
            raw_path,
            &view,
        )
        .ok()
        .map(|(norm, _)| norm)
    };
    let probe_path = resolved_opt.as_deref().unwrap_or(raw_path);
    let base = basename_of(raw_path);
    let Some(idx) = ds.find_loaded(probe_path, base) else {
        return Ok(None);
    };
    Ok(ds.modules.get(idx).map(|m| (idx, m.handle)))
}

fn promote_dso_global_scope(vm: &mut VmState, pid: i32, idx: usize) {
    if let Some(ds) = vm.get_proc_mut(pid).and_then(|vp| vp.dyn_state.as_mut()) {
        for dep_i in ds.build_local_search_order(idx) {
            if let Some(m) = ds.modules.get_mut(dep_i) {
                m.global_scope = true;
            }
            if !ds.global_order.contains(&dep_i) {
                ds.global_order.push(dep_i);
            }
        }
    }
}

struct DlopenSearchEnv {
    cwd: String,
    exe_dir: String,
    ld_lib: String,
    main_rpaths: Vec<String>,
    loaded_pairs: Vec<(String, String)>,
}

fn discover_dlopen_batch(
    os: &Os,
    vm: &mut VmState,
    pid: i32,
    tid: i32,
    raw_path: &str,
) -> Result<Option<VmResult<DiscoveredDlopen>>, KernelBug> {
    let Some(ds) = vm.get_proc(pid).and_then(|vp| vp.dyn_state.as_ref()) else {
        return Ok(None);
    };
    let cwd_opt = {
        let kernel = os.lock_kernel()?;
        kernel.processes.get(&pid).map(|p| p.cwd.clone())
    };
    let Some(cwd) = cwd_opt else {
        return Ok(None);
    };
    let main_rpaths = ds
        .find_by_handle(1)
        .and_then(|i| ds.modules.get(i))
        .map_or_else(Vec::new, |m| m.dylink.rpaths.clone());
    let loaded_pairs = ds
        .modules
        .iter()
        .map(|m| (m.path.clone(), m.soname.clone()))
        .collect();
    let env = DlopenSearchEnv {
        cwd,
        exe_dir: ds.exe_dir.clone(),
        ld_lib: ds.ld_library_path.clone(),
        main_rpaths,
        loaded_pairs,
    };
    Ok(Some(discover_dlopen_inner(os, vm, pid, tid, raw_path, &env)))
}

fn discover_dlopen_inner(
    os: &Os,
    vm: &mut VmState,
    pid: i32,
    tid: i32,
    raw_path: &str,
    env: &DlopenSearchEnv,
) -> VmResult<DiscoveredDlopen> {
    let (norm_path, root_vec) = {
        let kernel = os.lock_kernel()?;
        let view = kernel.build_proc_view_for(pid);
        resolve_shared_library(
            &kernel.vfs,
            &env.cwd,
            &env.exe_dir,
            &env.main_rpaths,
            &env.ld_lib,
            raw_path,
            &view,
        )
        .map_err(GuestFault::enoexec)?
    };
    let root_dylink = parse_dylink0(&root_vec)
        .map_err(|_| GuestFault::enoexec(format!("Invalid dylink.0 section in {norm_path}")))?;
    let root_mod = match os.compile_cached(&root_vec) {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => return Err(VmError::Bug(bug)),
        Err(VmError::Guest(_)) => {
            return Err(
                GuestFault::enoexec(format!("Failed to compile shared object {norm_path}")).into(),
            );
        }
    };
    let root_dir = parent_dir_of(&norm_path);
    let list = collect_needed_topological(
        os,
        pid,
        TopoRoot {
            cwd: &env.cwd,
            exe_dir: &root_dir,
            ld_library_path: &env.ld_lib,
            path: &norm_path,
            bytes: Arc::from(root_vec),
            module: root_mod,
            dylink: root_dylink,
        },
        |cand_path, cand_so| {
            env.loaded_pairs
                .iter()
                .any(|(lp, ls)| lp == cand_path || (!cand_so.is_empty() && ls == cand_so))
        },
    )?;
    let ds = vm
        .get_proc_mut(pid)
        .and_then(|vp| vp.dyn_state.take())
        .ok_or(KernelBug::Invariant("missing dynamic state on dlopen"))?;
    let t_bases = vm
        .get_thread(tid)
        .map_or_else(Vec::new, |tv| tv.dso_tls_bases.clone());
    Ok((list, ds, t_bases))
}

fn compute_dlopen_vma_layout(discovered: &[DiscoveredDso]) -> (Vec<(u64, u64)>, u64, u64) {
    let mut rel_cursor = 0_u64;
    let mut rel_offsets = Vec::with_capacity(discovered.len());
    for disc in discovered {
        let align = disc.dylink.mem_align_bytes().max(4096);
        rel_cursor = align_up_pow2(rel_cursor, align);
        let sz = disc.dylink.mem_size.max(16);
        rel_offsets.push((rel_cursor, sz));
        rel_cursor = rel_cursor.saturating_add(sz);
    }
    let needed_pages = bytes_to_pages(rel_cursor).max(1);
    let alloc_bytes = needed_pages.saturating_mul(WASM_PAGE_SIZE);
    (rel_offsets, needed_pages, alloc_bytes)
}

async fn alloc_dlopen_region(
    os: &Os,
    store: &mut Store<StoreData>,
    pid: i32,
    mem: Memory,
    needed_pages: u64,
    alloc_bytes: u64,
) -> VmResult<u64> {
    let reused_vma = {
        let mut kernel = os.lock_kernel()?;
        kernel
            .processes
            .get_mut(&pid)
            .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes))
    };
    if let Some(addr) = reused_vma {
        let _ = zero_dirty_range(&mut *store, mem, addr, alloc_bytes);
        Ok(addr)
    } else {
        let old_pages = kernel_memory_grow_async(store, mem, needed_pages)
            .await
            .map_err(classify_resource_error)?;
        Ok(old_pages.saturating_mul(WASM_PAGE_SIZE))
    }
}

fn rollback_dlopen_batch(
    os: &Os,
    vm: &mut VmState,
    pid: i32,
    mut dyn_state: DynamicProcessVm,
    (prev_mod_len, prev_extra_len, prev_next_handle): (usize, usize, u64),
    (region_base, alloc_bytes): (u64, u64),
) -> Result<(), KernelBug> {
    dyn_state.modules.truncate(prev_mod_len);
    dyn_state.global_order.retain(|&idx| idx < prev_mod_len);
    dyn_state.extra_table_slots.truncate(prev_extra_len);
    dyn_state.next_handle = prev_next_handle;
    if let Some(vp) = vm.get_proc_mut(pid) {
        vp.dyn_state = Some(dyn_state);
    }
    let mut kernel = os.lock_kernel()?;
    if let Some(p) = kernel.processes.get_mut(&pid) {
        insert_free_vma(&mut p.free_vmas, region_base, alloc_bytes);
    }
    Ok(())
}

fn commit_dlopen_batch(
    vm: &mut VmState,
    pid: i32,
    tid: i32,
    mut dyn_state: DynamicProcessVm,
    cur_tls_bases: Vec<i64>,
    new_indices: &[usize],
) -> Vec<u64> {
    let mut ctor_slots = Vec::new();
    for &idx in new_indices {
        if let Some(m) = dyn_state.modules.get_mut(idx) {
            if !m.ctors_ran {
                m.ctors_ran = true;
                if let Some(slot) = m.ctor_slot {
                    ctor_slots.push(slot);
                }
            }
        }
    }
    if let Some(tv) = vm.get_thread_mut(tid) {
        tv.dso_tls_bases = cur_tls_bases;
    }
    if let Some(vp) = vm.get_proc_mut(pid) {
        vp.dyn_state = Some(dyn_state);
    }
    ctor_slots
}
