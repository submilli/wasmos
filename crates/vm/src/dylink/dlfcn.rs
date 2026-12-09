//! Runtime dynamic loader post-step handlers: `dlsym`, `dlclose`, `dladdr`, and `dlopen` re-export.

#![forbid(unsafe_code)]

use wasmos_abi::{DYN_BASE, Errno};
use wasmos_kernel::dylink::{RTLD_DEFAULT_HANDLE, RTLD_NEXT_HANDLE};
use wasmtime::{Func, Memory, Module, Ref, Store, Table};

use super::dladdr::exec_dladdr;
pub(crate) use super::dlopen::handle_dlopen_request;
use super::reloc::{find_elem_table_slot, store_write_bytes};
use crate::error::KernelBug;
use crate::fault::VmError;
use crate::memory::write_guest;
use crate::os::Os;
use crate::os_instance::PendingDlfcn;
use crate::process_vm::ProcessVm;
use crate::state::{DynamicProcessVm, LoadedDso, StoreData};
use crate::thread_ctx::ensure_thread_tls_allocated;

fn format_dl_err_bytes(err_buf: u64, err_cap: u64, msg: &str) -> Option<Vec<u8>> {
    if err_buf == 0 || err_cap == 0 {
        return None;
    }
    let max_bytes = usize::try_from(err_cap.saturating_sub(1))
        .unwrap_or(0)
        .min(512);
    let raw = msg.as_bytes();
    let take = raw.len().min(max_bytes);
    let mut buf = Vec::with_capacity(take.saturating_add(1));
    if let Some(slice) = raw.get(..take) {
        buf.extend_from_slice(slice);
    }
    buf.push(0);
    Some(buf)
}

pub(super) fn write_dl_err(
    store: &mut Store<StoreData>,
    mem: Memory,
    err_buf: u64,
    err_cap: u64,
    msg: &str,
) {
    if let Some(buf) = format_dl_err_bytes(err_buf, err_cap, msg) {
        let _ = store_write_bytes(store, mem, err_buf, &buf);
    }
}

pub(super) fn write_ctors_out(
    store: &mut Store<StoreData>,
    mem: Memory,
    ctors_buf: u64,
    ctors_cap: u64,
    slots: &[u64],
) {
    if ctors_buf == 0 || ctors_cap == 0 {
        return;
    }
    let max_slots = usize::try_from(ctors_cap.saturating_sub(1)).unwrap_or(0);
    let take = slots.len().min(max_slots);
    let mut raw = Vec::with_capacity(take.saturating_add(1).saturating_mul(8));
    raw.extend_from_slice(&(u64::try_from(take).unwrap_or(0)).to_le_bytes());
    for &slot in slots.iter().take(take) {
        raw.extend_from_slice(&slot.to_le_bytes());
    }
    let _ = store_write_bytes(store, mem, ctors_buf, &raw);
}

enum SymMatch {
    Func {
        dso_idx: usize,
        export_key: String,
        func: Func,
        existing_slot: Option<u64>,
        table: Table,
    },
    Addr(u64),
}

enum DlsymErr {
    Esrch,
    Msg(String),
}

fn resolve_rtld_next_order(ds: &DynamicProcessVm, caller_modules: &[Module]) -> Vec<usize> {
    let libc_idx = ds.modules.iter().position(|m| {
        m.soname.starts_with("libc.so")
            || m.path.ends_with("/libc.so")
            || m.exported_funcs.contains_key("__submilli_thread_start")
    });
    let frame_indices: Vec<usize> = caller_modules
        .iter()
        .filter_map(|cm| ds.modules.iter().position(|d| Module::same(&d.module, cm)))
        .collect();
    let caller_idx = match libc_idx {
        Some(li) => frame_indices
            .iter()
            .copied()
            .find(|&idx| idx != li)
            .or_else(|| frame_indices.first().copied()),
        None => frame_indices.first().copied(),
    };
    let Some(ci) = caller_idx else {
        return ds.global_order.get(1..).unwrap_or(&[]).to_vec();
    };
    if let Some(pos) = ds.global_order.iter().position(|&i| i == ci) {
        return ds
            .global_order
            .get(pos.saturating_add(1)..)
            .unwrap_or(&[])
            .to_vec();
    }
    let mut out: Vec<usize> = ds
        .global_order
        .iter()
        .copied()
        .filter(|&i| i != ci)
        .collect();
    for dep_i in ds.build_local_search_order(ci) {
        if dep_i != ci && !out.contains(&dep_i) {
            out.push(dep_i);
        }
    }
    out
}

fn lookup_dso_symbol(
    dso: &LoadedDso,
    idx: usize,
    sym_name: &str,
    t_bases: &[i64],
    table: Table,
) -> Option<(SymMatch, bool)> {
    if dso.handle == 1 && sym_name == "main" {
        for cand in ["__original_main", "main", "__main_argc_argv", "__main_void"] {
            if let Some(&(func, is_weak)) = dso.exported_funcs.get(cand) {
                return Some((
                    SymMatch::Func {
                        dso_idx: idx,
                        export_key: cand.to_string(),
                        func,
                        existing_slot: dso.func_slots.get(cand).copied(),
                        table,
                    },
                    is_weak,
                ));
            }
            if cand == "main" {
                if let Some(&(offset, is_weak, is_tls)) = dso.exported_data.get("main") {
                    let addr = if is_tls {
                        let tb_i64 = t_bases.get(idx).copied().unwrap_or(0);
                        u64::from_ne_bytes(tb_i64.to_ne_bytes()).wrapping_add(offset)
                    } else {
                        dso.mem_base.wrapping_add(offset)
                    };
                    return Some((SymMatch::Addr(addr), is_weak));
                }
            }
        }
        return None;
    }
    if let Some(&(func, is_weak)) = dso.exported_funcs.get(sym_name) {
        return Some((
            SymMatch::Func {
                dso_idx: idx,
                export_key: sym_name.to_string(),
                func,
                existing_slot: dso.func_slots.get(sym_name).copied(),
                table,
            },
            is_weak,
        ));
    }
    if let Some(&(offset, is_weak, is_tls)) = dso.exported_data.get(sym_name) {
        let addr = if is_tls {
            let tb_i64 = t_bases.get(idx).copied().unwrap_or(0);
            u64::from_ne_bytes(tb_i64.to_ne_bytes()).wrapping_add(offset)
        } else {
            dso.mem_base.wrapping_add(offset)
        };
        return Some((SymMatch::Addr(addr), is_weak));
    }
    None
}

fn lookup_dlsym_symbol(
    os: &Os,
    proc_vm: &ProcessVm,
    tid: i32,
    handle: i64,
    sym_name: &str,
    caller_modules: &[Module],
) -> Result<Result<SymMatch, DlsymErr>, KernelBug> {
    let pid = proc_vm.pid;
    let proc_exists = {
        let kernel = os.lock_kernel()?;
        kernel.processes.contains_key(&pid)
    };
    if !proc_exists {
        return Ok(Err(DlsymErr::Esrch));
    }
    let Some(ds) = proc_vm.dyn_state.as_ref() else {
        return Ok(Err(DlsymErr::Msg(
            "Dynamic loading not supported in static binary".to_string(),
        )));
    };
    let t_bases: &[i64] = proc_vm
        .get_thread(tid)
        .map_or(&[], |tv| tv.ctx.dso_tls_bases());

    // Handle `0` (`RTLD_DEFAULT`) and handle `1` (`dlopen(NULL, ...)` — the global symbol object)
    // both search `ds.global_order`, including libraries later promoted with `RTLD_GLOBAL`.
    let search_order: Vec<usize> = if handle == RTLD_DEFAULT_HANDLE || handle == 1 {
        if handle == 1 && ds.find_by_handle(1).is_none() {
            return Ok(Err(DlsymErr::Msg("Invalid dlsym library handle".to_string())));
        }
        ds.global_order.clone()
    } else if handle == RTLD_NEXT_HANDLE {
        resolve_rtld_next_order(ds, caller_modules)
    } else if handle > 1 {
        let h_u64 = u64::try_from(handle).unwrap_or(0);
        let Some(root_idx) = ds.find_by_handle(h_u64) else {
            return Ok(Err(DlsymErr::Msg("Invalid dlsym library handle".to_string())));
        };
        ds.build_local_search_order(root_idx)
    } else {
        return Ok(Err(DlsymErr::Msg("Invalid dlsym library handle".to_string())));
    };

    let mut weak_hit: Option<SymMatch> = None;
    for &idx in &search_order {
        let Some(dso) = ds.modules.get(idx) else {
            continue;
        };
        if let Some((m, is_weak)) = lookup_dso_symbol(dso, idx, sym_name, t_bases, ds.indirect_table)
        {
            if !is_weak {
                return Ok(Ok(m));
            }
            if weak_hit.is_none() {
                weak_hit = Some(m);
            }
        }
    }
    Ok(weak_hit.ok_or_else(|| DlsymErr::Msg(format!("Symbol not found: {sym_name}"))))
}

#[allow(clippy::too_many_arguments)]
async fn exec_dlsym(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
    handle: i64,
    sym_name: &str,
    caller_modules: &[Module],
    out_addr: u64,
    err_buf: u64,
    err_cap: u64,
) -> Result<i64, KernelBug> {
    let mem = proc_vm.memory;
    match ensure_thread_tls_allocated(os, proc_vm, tid).await {
        Ok(()) => {}
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            return Ok(Errno::Enomem.to_syscall_ret());
        }
        Err(VmError::Guest(fault)) => {
            write_dl_err(&mut proc_vm.store, mem, err_buf, err_cap, fault.message());
            return Ok(-1);
        }
    }
    let sym_match = match lookup_dlsym_symbol(os, proc_vm, tid, handle, sym_name, caller_modules)? {
        Ok(m) => m,
        Err(DlsymErr::Esrch) => return Ok(Errno::Esrch.to_syscall_ret()),
        Err(DlsymErr::Msg(msg)) => {
            write_dl_err(&mut proc_vm.store, mem, err_buf, err_cap, &msg);
            return Ok(-1);
        }
    };

    let resolved_addr = match sym_match {
        SymMatch::Addr(a) => a,
        SymMatch::Func {
            existing_slot: Some(slot),
            ..
        } => slot,
        SymMatch::Func {
            dso_idx,
            export_key,
            func,
            existing_slot: None,
            table,
        } => {
            let elem_slot = proc_vm
                .dyn_state
                .as_ref()
                .and_then(|ds| ds.modules.get(dso_idx))
                .and_then(|dso| find_elem_table_slot(&mut proc_vm.store, table, dso, func));
            if let Some(slot) = elem_slot {
                slot
            } else {
                if table.size(&proc_vm.store) >= DYN_BASE {
                    write_dl_err(&mut proc_vm.store, mem, err_buf, err_cap, "Out of table space in dlsym");
                    return Ok(-1);
                }
                let Ok(slot) = table.grow(&mut proc_vm.store, 1, Ref::Func(Some(func))) else {
                    write_dl_err(&mut proc_vm.store, mem, err_buf, err_cap, "Out of table space in dlsym");
                    return Ok(-1);
                };
                if let Some(ds) = proc_vm.dyn_state.as_mut() {
                    if let Some(dso) = ds.modules.get_mut(dso_idx) {
                        dso.func_slots.insert(export_key.clone(), slot);
                    }
                    ds.extra_table_slots.push((slot, dso_idx, export_key));
                    let fi = ds.compute_fork_info();
                    os.note_fork_info(proc_vm.pid, &fi);
                    if let Some(p) = os.lock_kernel()?.processes.get_mut(&proc_vm.pid) {
                        p.fork_info = fi;
                    }
                }
                slot
            }
        }
    };

    if write_guest(&mut proc_vm.store, mem, out_addr, &resolved_addr.to_le_bytes()).is_err() {
        return Ok(Errno::Efault.to_syscall_ret());
    }
    Ok(0)
}

fn exec_dlclose(proc_vm: &ProcessVm, handle: i64) -> i64 {
    if handle <= 0 {
        return -1;
    }
    let h_u64 = u64::try_from(handle).unwrap_or(0);
    let exists = proc_vm
        .dyn_state
        .as_ref()
        .and_then(|ds| ds.find_by_handle(h_u64))
        .is_some();
    if exists { 0 } else { -1 }
}

pub(crate) async fn handle_dlfcn_request(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
    req: PendingDlfcn,
) -> Result<(), KernelBug> {
    let res = match req {
        PendingDlfcn::Sym {
            handle,
            name,
            out_addr,
            err_buf,
            err_cap,
            caller_modules,
        } => {
            exec_dlsym(
                os,
                proc_vm,
                tid,
                handle,
                &name,
                &caller_modules,
                out_addr,
                err_buf,
                err_cap,
            )
            .await?
        }
        PendingDlfcn::Close { handle } => exec_dlclose(proc_vm, handle),
        PendingDlfcn::Addr { addr, info_ptr } => exec_dladdr(os, proc_vm, addr, info_ptr).await?,
        PendingDlfcn::MapCode { result, addr, offset, path } => {
            crate::rv64_link::load::map_code(os, proc_vm, addr, offset, &path).await?;
            result
        }
    };
    os.set_dlfcn_result(tid, res);
    let mut kernel = os.lock_kernel()?;
    kernel.enqueue_runnable(tid);
    Ok(())
}
