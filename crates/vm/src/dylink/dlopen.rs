//! Async `dlopen` handler on a [`ProcessVm`]: existing-DSO lookup, `RTLD_GLOBAL` promotion,
//! VMA allocation, transactional batch instantiation, and rollback on link failure.

#![forbid(unsafe_code)]

use wasmos_kernel::dylink::{
    DlopenRequest, PreloadedDsoCache, RTLD_GLOBAL, RTLD_NOLOAD, RTLD_NOW, basename_of,
    parent_dir_of, parse_dylink0,
};
use wasmos_kernel::mm::KernelVmaKind;
use wasmos_wasm_engine::Memory;

use super::batch::{BatchLinkConfig, DsoBatchItem, instantiate_and_link_dso_batch};
use super::dlfcn::{write_ctors_out, write_dl_err};
use super::topo::{
    DiscoveredDso, PreloadedDso, TopoRoot, collect_needed_topological,
    resolve_shared_library_async,
};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult};
use crate::lifecycle::finish_process;
use crate::memory::{
    align_up_pow2, alloc_kernel_vma, free_kernel_vma,
};
use crate::os::Os;
use crate::process_vm::{PostStep, ProcessVm};
use crate::state::DynamicProcessVm;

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
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
    req: DlopenRequest,
) -> Result<PostStep, KernelBug> {
    let mem = proc_vm.memory;

    // Case 1: `dlopen(NULL, flags)` -> return handle `1` (main program) and any un-run initial ctors.
    let Some(raw_path) = req.path.clone() else {
        handle_dlopen_null(os, &mut proc_vm, tid, mem, &req)?;
        return Ok(PostStep::Keep(proc_vm));
    };

    let is_global = (req.flags & RTLD_GLOBAL) != 0;
    let is_noload = (req.flags & RTLD_NOLOAD) != 0;

    let preloaded =
        match probe_loaded_or_preload(os, &proc_vm, &raw_path, is_noload, &req).await? {
            DlopenProbe::AlreadyLoaded { idx, handle } => {
                if is_global {
                    promote_dso_global_scope(&mut proc_vm, idx);
                }
                write_ctors_out(&mut proc_vm.store, mem, req.ctors_buf, req.ctors_cap, &[]);
                finish_dlopen(os, tid, i64::try_from(handle).unwrap_or(1))?;
                return Ok(PostStep::Keep(proc_vm));
            }
            DlopenProbe::NotDynamic => None,
            DlopenProbe::Unloaded(res) => Some(res),
        };

    if is_noload {
        write_ctors_out(&mut proc_vm.store, mem, req.ctors_buf, req.ctors_cap, &[]);
        finish_dlopen(os, tid, 0)?;
        return Ok(PostStep::Keep(proc_vm));
    }

    let Some(preloaded_res) = preloaded else {
        return reject_static_dlopen(os, proc_vm, mem, tid, &req);
    };
    let Some(discovered_res) =
        discover_dlopen_batch(os, &mut proc_vm, tid, preloaded_res, &req).await?
    else {
        return reject_static_dlopen(os, proc_vm, mem, tid, &req);
    };
    let (discovered, dyn_state, cur_tls_bases) = match discovered_res {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            drop(proc_vm);
            return Ok(PostStep::ProcessExited { main_exited: true });
        }
        Err(VmError::Guest(fault)) => {
            write_dl_err(&mut proc_vm.store, mem, req.err_buf, req.err_cap, fault.message());
            finish_dlopen(os, tid, 0)?;
            return Ok(PostStep::Keep(proc_vm));
        }
    };

    load_discovered_dlopen(
        os,
        proc_vm,
        tid,
        &raw_path,
        &req,
        (discovered, dyn_state, cur_tls_bases),
    )
    .await
}

fn reject_static_dlopen(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    mem: Memory,
    tid: i32,
    req: &DlopenRequest,
) -> Result<PostStep, KernelBug> {
    write_dl_err(&mut proc_vm.store, mem, req.err_buf, req.err_cap, "Dynamic loading not supported in static binary");
    finish_dlopen(os, tid, -1)?;
    Ok(PostStep::Keep(proc_vm))
}

async fn load_discovered_dlopen(
    os: &Os,
    mut proc_vm: Box<ProcessVm>,
    tid: i32,
    raw_path: &str,
    req: &DlopenRequest,
    (discovered, mut dyn_state, mut cur_tls_bases): DiscoveredDlopen,
) -> Result<PostStep, KernelBug> {
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    let is_global = (req.flags & RTLD_GLOBAL) != 0;
    let strict_now = (req.flags & RTLD_NOW) != 0;
    let (rel_offsets, max_align, alloc_bytes) = super::topo::dlopen_vma_layout(&discovered);
    let region_base =
        match alloc_kernel_vma(os, &proc_vm.store, mem, pid, alloc_bytes, KernelVmaKind::Dylink)
        {
            Ok((base, _)) => base,
            Err(VmError::Bug(bug)) => {
                proc_vm.dyn_state = Some(dyn_state);
                return Err(bug);
            }
            Err(VmError::OomKill(diag)) => {
                proc_vm.dyn_state = Some(dyn_state);
                os.trigger_oom_kill(*diag);
                drop(proc_vm);
                return Ok(PostStep::ProcessExited { main_exited: true });
            }
            Err(VmError::Guest(fault)) => {
                proc_vm.dyn_state = Some(dyn_state);
                let msg = format!("Out of memory loading {raw_path}: {}", fault.message());
                write_dl_err(&mut proc_vm.store, mem, req.err_buf, req.err_cap, &msg);
                finish_dlopen(os, tid, 0)?;
                return Ok(PostStep::Keep(proc_vm));
            }
        };
    let aligned_base = align_up_pow2(region_base, max_align);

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
            mem_base: aligned_base.saturating_add(rel_off),
            mem_size: sz,
            global_scope: is_global,
        });
    }

    let cfg = BatchLinkConfig {
        mem,
        main_is_in_batch: false,
        strict_now,
    };
    // The modules are loaded as the thread that asked: on the store's own thread, with
    // that thread's globals, which it is given back with what loading made of them.
    let loaded = crate::thread_ctx::lend_thread_globals(&mut proc_vm, tid).and_then(|()| {
        instantiate_and_link_dso_batch(os.linker(), &mut proc_vm.store, &mut dyn_state, batch, cfg, &mut cur_tls_bases)
    });
    match loaded {
        Err(VmError::Bug(bug)) => {
            rollback_dlopen_batch(os, &mut proc_vm, dyn_state, prev, (region_base, alloc_bytes))?;
            Err(bug)
        }
        Err(VmError::OomKill(diag)) => {
            rollback_dlopen_batch(os, &mut proc_vm, dyn_state, prev, (region_base, alloc_bytes))?;
            os.trigger_oom_kill(*diag);
            drop(proc_vm);
            Ok(PostStep::ProcessExited { main_exited: true })
        }
        Err(VmError::Guest(GuestFault::TrapSignal { signal, detail })) => {
            rollback_dlopen_batch(os, &mut proc_vm, dyn_state, prev, (region_base, alloc_bytes))?;
            if let Ok(mut k) = os.lock_kernel() {
                let exe_path = k.processes.get(&pid).map(|p| p.exe_path.clone()).unwrap_or_default();
                k.crashes.push(wasmos_kernel::crash::CrashReport {
                    pid, tid, exe_path, signal,
                    signal_name: wasmos_kernel::crash::signal_name(signal),
                    reason: wasmos_kernel::crash::CrashReason::Other(detail),
                    fault_address: None, frames: Vec::new(), truncated_frames: false,
                });
            }
            finish_process(os, proc_vm, i32::from(signal)).await
        }
        Err(VmError::Guest(fault)) => {
            rollback_dlopen_batch(os, &mut proc_vm, dyn_state, prev, (region_base, alloc_bytes))?;
            write_dl_err(&mut proc_vm.store, mem, req.err_buf, req.err_cap, fault.message());
            finish_dlopen(os, tid, 0)?;
            Ok(PostStep::Keep(proc_vm))
        }
        Ok(new_indices) => {
            let (ctor_slots, all_loaded) =
                commit_dlopen_batch(&mut proc_vm, tid, dyn_state, cur_tls_bases, &new_indices);
            // What the process shares changed: every thread is told.
            match crate::thread_ctx::return_thread_globals(&mut proc_vm, tid) {
                Ok(()) => {}
                Err(VmError::Bug(bug)) => return Err(bug),
                Err(VmError::OomKill(diag)) => {
                    os.trigger_oom_kill(*diag);
                    drop(proc_vm);
                    return Ok(PostStep::ProcessExited { main_exited: true });
                }
                Err(VmError::Guest(fault)) => {
                    let signal = match fault {
                        GuestFault::TrapSignal { signal, .. } => signal,
                        _ => wasmos_kernel::signal::SIGSEGV,
                    };
                    return finish_process(os, proc_vm, i32::from(signal)).await;
                }
            }
            proc_vm.sync_modules_to_os();
            let fork_info = proc_vm.dyn_state.as_ref().map(DynamicProcessVm::compute_fork_info);
            if let Some(fi) = fork_info.as_ref() {
                os.note_fork_info(pid, fi);
            }
            if let Some(p) = os.lock_kernel()?.processes.get_mut(&pid) {
                p.loaded_dsos = all_loaded;
                if let Some(fi) = fork_info {
                    p.fork_info = fi;
                }
            }
            write_ctors_out(&mut proc_vm.store, mem, req.ctors_buf, req.ctors_cap, &ctor_slots);
            finish_dlopen(os, tid, i64::try_from(root_handle).unwrap_or(1))?;
            Ok(PostStep::Keep(proc_vm))
        }
    }
}

fn handle_dlopen_null(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
    mem: Memory,
    req: &DlopenRequest,
) -> Result<(), KernelBug> {
    let Some(ds) = &mut proc_vm.dyn_state else {
        write_dl_err(&mut proc_vm.store, mem, req.err_buf, req.err_cap, "Dynamic loading not supported in static binary");
        return finish_dlopen(os, tid, -1);
    };
    let mut pending_ctors = Vec::new();
    for m in &mut ds.modules {
        if !m.ctors_ran {
            m.ctors_ran = true;
            if let Some(slot) = m.ctor_slot {
                pending_ctors.push(slot);
            }
        }
    }
    write_ctors_out(&mut proc_vm.store, mem, req.ctors_buf, req.ctors_cap, &pending_ctors);
    finish_dlopen(os, tid, 1)
}

enum DlopenProbe {
    NotDynamic,
    AlreadyLoaded { idx: usize, handle: u64 },
    Unloaded(Result<PreloadedDso, GuestFault>),
}

async fn probe_loaded_or_preload(
    os: &Os,
    proc_vm: &ProcessVm,
    raw_path: &str,
    is_noload: bool,
    req: &DlopenRequest,
) -> Result<DlopenProbe, KernelBug> {
    let Some(ds) = proc_vm.dyn_state.as_ref() else {
        return Ok(DlopenProbe::NotDynamic);
    };
    let (has_slash, base) = (raw_path.contains('/'), basename_of(raw_path));
    if !has_slash {
        if let Some((idx, m)) = ds.find_loaded(raw_path, base).and_then(|i| Some((i, ds.modules.get(i)?))) {
            return Ok(DlopenProbe::AlreadyLoaded { idx, handle: m.handle });
        }
    } else if is_noload {
        if let Some((idx, m)) = ds.modules.iter().enumerate().find(|(_, m)| m.path == raw_path) {
            return Ok(DlopenProbe::AlreadyLoaded { idx, handle: m.handle });
        }
    }
    let pid = proc_vm.pid;
    let view_opt = {
        let kernel = os.lock_kernel()?;
        kernel
            .processes
            .contains_key(&pid)
            .then(|| kernel.build_proc_view_for(pid))
    };
    let Some(view) = view_opt else {
        return Ok(DlopenProbe::NotDynamic);
    };
    let main_rpaths = ds
        .find_by_handle(1)
        .and_then(|i| ds.modules.get(i))
        .map_or_else(Vec::new, |m| m.dylink.rpaths.clone());
    let resolved = resolve_shared_library_async(
        os,
        pid,
        &req.cwd,
        &ds.exe_dir,
        &main_rpaths,
        &ds.ld_library_path,
        raw_path,
        &view,
        !is_noload,
        &req.preloaded_dsos,
    )
    .await?;
    let loaded_idx = if has_slash {
        resolved
            .as_ref()
            .ok()
            .and_then(|(norm, _, _)| ds.modules.iter().position(|m| m.path == *norm))
    } else {
        let probe_path = resolved
            .as_ref()
            .map_or(raw_path, |(norm, _, _)| norm.as_str());
        ds.find_loaded(probe_path, base)
    };
    if let Some(idx) = loaded_idx {
        if let Some(m) = ds.modules.get(idx) {
            return Ok(DlopenProbe::AlreadyLoaded { idx, handle: m.handle });
        }
    }
    Ok(DlopenProbe::Unloaded(resolved))
}

fn promote_dso_global_scope(proc_vm: &mut ProcessVm, idx: usize) {
    if let Some(ds) = proc_vm.dyn_state.as_mut() {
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

struct DlopenSearchEnv<'a> {
    cwd: &'a str,
    ld_lib: String,
    loaded_pairs: Vec<(String, String)>,
    preloaded_dsos: &'a PreloadedDsoCache,
}

async fn discover_dlopen_batch(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
    preloaded: Result<PreloadedDso, GuestFault>,
    req: &DlopenRequest,
) -> Result<Option<VmResult<DiscoveredDlopen>>, KernelBug> {
    let Some(ds) = proc_vm.dyn_state.as_ref() else {
        return Ok(None);
    };
    let env = DlopenSearchEnv {
        cwd: &req.cwd,
        ld_lib: ds.ld_library_path.clone(),
        loaded_pairs: ds.modules.iter().map(|m| (m.path.clone(), m.soname.clone())).collect(),
        preloaded_dsos: &req.preloaded_dsos,
    };
    Ok(Some(discover_dlopen_inner(os, proc_vm, tid, preloaded, &env).await))
}

async fn discover_dlopen_inner(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
    preloaded: Result<PreloadedDso, GuestFault>,
    env: &DlopenSearchEnv<'_>,
) -> VmResult<DiscoveredDlopen> {
    let pid = proc_vm.pid;
    let (norm_path, root_vec, root_budget) = preloaded?;
    let root_dylink = parse_dylink0(&root_vec)
        .map_err(|_| GuestFault::enoexec(format!("Invalid dylink.0 section in {norm_path}")))?;
    let (root_mod, root_header) = match os.compile_cached_arc(&root_vec, Some(&norm_path)) {
        Ok(v) => v,
        Err(VmError::Bug(bug)) => return Err(VmError::Bug(bug)),
        Err(VmError::OomKill(diag)) => return Err(VmError::OomKill(diag)),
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
            cwd: env.cwd,
            exe_dir: &root_dir,
            ld_library_path: &env.ld_lib,
            path: &norm_path,
            bytes: root_vec,
            wasm_budget: root_budget,
            module: root_mod,
            target_header: root_header,
            dylink: root_dylink,
        },
        env.preloaded_dsos,
        |cand_path, cand_so| {
            env.loaded_pairs
                .iter()
                .any(|(lp, ls)| lp == cand_path || (!cand_so.is_empty() && ls == cand_so))
        },
    )
    .await?;
    crate::thread_ctx::ensure_thread_tls_allocated(os, proc_vm, tid)?;
    let ds = proc_vm
        .dyn_state
        .take()
        .ok_or(KernelBug::Invariant("missing dynamic state on dlopen"))?;
    let t_bases = proc_vm
        .get_thread(tid)
        .map_or_else(Vec::new, |tv| tv.ctx.dso_tls_bases().to_vec());
    Ok((list, ds, t_bases))
}

fn rollback_dlopen_batch(
    os: &Os,
    proc_vm: &mut ProcessVm,
    mut dyn_state: DynamicProcessVm,
    (prev_mod_len, prev_extra_len, prev_next_handle): (usize, usize, u64),
    (region_base, alloc_bytes): (u64, u64),
) -> Result<(), KernelBug> {
    let pid = proc_vm.pid;
    dyn_state.modules.truncate(prev_mod_len);
    dyn_state.global_order.retain(|&idx| idx < prev_mod_len);
    dyn_state.extra_table_slots.truncate(prev_extra_len);
    dyn_state.next_handle = prev_next_handle;
    proc_vm.dyn_state = Some(dyn_state);
    let mem = proc_vm.memory;
    free_kernel_vma(os, &proc_vm.store, mem, pid, region_base, alloc_bytes)
}

fn commit_dlopen_batch(
    proc_vm: &mut ProcessVm,
    tid: i32,
    mut dyn_state: DynamicProcessVm,
    cur_tls_bases: Vec<i64>,
    new_indices: &[usize],
) -> (Vec<u64>, Vec<(String, String)>) {
    let mut ctor_slots = Vec::new();
    for &idx in new_indices {
        if let Some(m) = dyn_state.modules.get_mut(idx).filter(|m| !m.ctors_ran) {
            m.ctors_ran = true;
            ctor_slots.extend(m.ctor_slot);
        }
    }
    let all_loaded = dyn_state.modules.iter().map(|m| (m.path.clone(), m.soname.clone())).collect();
    if let Some(dctx) = proc_vm.get_thread_mut(tid).and_then(|tv| tv.ctx.as_dynamic_mut()) {
        dctx.dso_tls_bases = cur_tls_bases;
    }
    proc_vm.dyn_state = Some(dyn_state);
    (ctor_slots, all_loaded)
}
