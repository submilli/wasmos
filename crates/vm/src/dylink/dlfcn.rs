//! Runtime dynamic loader post-step handlers: `dlsym`, `dlclose`, `dladdr`, and `dlopen` re-export.

#![forbid(unsafe_code)]

use wasmos_abi::wire::DlInfo;
use wasmos_abi::{DYN_BASE, Errno};
use wasmos_kernel::dylink::{RTLD_DEFAULT_HANDLE, RTLD_NEXT_HANDLE};
use wasmos_kernel::mem::{GuestMem, SliceGuestMem};
use wasmos_kernel::mm::{insert_free_vma, take_free_vma};
use wasmtime::{Func, Memory, Ref, Store, Table};

pub(crate) use super::dlopen::handle_dlopen_request;
use super::reloc::{store_write_bytes, zero_dirty_range};
use crate::error::KernelBug;
use crate::fault::StepControl;
use crate::memory::{WASM_PAGE_SIZE, align_up_pow2, bytes_to_pages, kernel_memory_grow_async};
use crate::os::Os;
use crate::os_instance::PendingDlfcn;
use crate::state::{StoreData, VmState};

type DladdrMatch = (Memory, String, u64, Option<(String, u64)>);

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

fn lookup_dlsym_symbol(
    os: &Os,
    vm: &VmState,
    pid: i32,
    tid: i32,
    handle: i64,
    sym_name: &str,
) -> Result<Result<SymMatch, DlsymErr>, KernelBug> {
    let proc_exists = {
        let kernel = os.lock_kernel()?;
        kernel.processes.contains_key(&pid)
    };
    if !proc_exists {
        return Ok(Err(DlsymErr::Esrch));
    }
    let Some(ds) = vm.get_proc(pid).and_then(|vp| vp.dyn_state.as_ref()) else {
        return Ok(Err(DlsymErr::Msg(
            "Dynamic loading not supported in static binary".to_string(),
        )));
    };
    let t_bases: &[i64] = vm
        .get_thread(tid)
        .map_or(&[], |tv| tv.dso_tls_bases.as_slice());

    let search_order: Vec<usize> = if handle == RTLD_DEFAULT_HANDLE {
        ds.global_order.clone()
    } else if handle == RTLD_NEXT_HANDLE {
        ds.global_order.get(1..).unwrap_or(&[]).to_vec()
    } else if handle > 0 {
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
        if let Some(&(func, is_weak)) = dso.exported_funcs.get(sym_name) {
            let m = SymMatch::Func {
                dso_idx: idx,
                func,
                existing_slot: dso.func_slots.get(sym_name).copied(),
                table: ds.indirect_table,
            };
            if !is_weak {
                return Ok(Ok(m));
            }
            if weak_hit.is_none() {
                weak_hit = Some(m);
            }
        } else if let Some(&(offset, is_weak, is_tls)) = dso.exported_data.get(sym_name) {
            let addr = if is_tls {
                let tb_i64 = t_bases.get(idx).copied().unwrap_or(0);
                u64::from_ne_bytes(tb_i64.to_ne_bytes()).wrapping_add(offset)
            } else {
                dso.mem_base.wrapping_add(offset)
            };
            let m = SymMatch::Addr(addr);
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
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    tid: i32,
    handle: i64,
    sym_name: &str,
    out_addr: u64,
    err_buf: u64,
    err_cap: u64,
) -> Result<i64, KernelBug> {
    let Some(mem) = vm.get_proc(pid).map(|vp| vp.memory) else {
        return Ok(Errno::Esrch.to_syscall_ret());
    };

    let sym_match = match lookup_dlsym_symbol(os, vm, pid, tid, handle, sym_name)? {
        Ok(m) => m,
        Err(DlsymErr::Esrch) => return Ok(Errno::Esrch.to_syscall_ret()),
        Err(DlsymErr::Msg(msg)) => {
            write_dl_err(store, mem, err_buf, err_cap, &msg);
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
            func,
            existing_slot: None,
            table,
        } => {
            if table.size(&*store) >= DYN_BASE {
                write_dl_err(store, mem, err_buf, err_cap, "Out of table space in dlsym");
                return Ok(-1);
            }
            let Ok(slot) = table
                .grow_async(&mut *store, 1, Ref::Func(Some(func)))
                .await
            else {
                write_dl_err(store, mem, err_buf, err_cap, "Out of table space in dlsym");
                return Ok(-1);
            };
            if let Some(ds) = vm.get_proc_mut(pid).and_then(|vp| vp.dyn_state.as_mut()) {
                if let Some(dso) = ds.modules.get_mut(dso_idx) {
                    dso.func_slots.insert(sym_name.to_string(), slot);
                }
                ds.extra_table_slots.push((slot, dso_idx, sym_name.to_string()));
            }
            slot
        }
    };

    if SliceGuestMem(mem.data_mut(&mut *store))
        .copy_out(out_addr, &resolved_addr.to_le_bytes())
        .is_err()
    {
        return Ok(Errno::Efault.to_syscall_ret());
    }
    Ok(0)
}

fn exec_dlclose(vm: &VmState, pid: i32, handle: i64) -> i64 {
    if handle <= 0 {
        return -1;
    }
    let h_u64 = u64::try_from(handle).unwrap_or(0);
    let exists = vm
        .get_proc(pid)
        .and_then(|vp| vp.dyn_state.as_ref())
        .and_then(|ds| ds.find_by_handle(h_u64))
        .is_some();
    if exists { 0 } else { -1 }
}

async fn intern_dladdr_string(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    mem: Memory,
    s: &str,
) -> Result<Result<u64, Errno>, KernelBug> {
    if let Some(existing) = vm
        .get_proc(pid)
        .and_then(|vp| vp.dyn_state.as_ref())
        .and_then(|ds| ds.dladdr_strings.get(s).copied())
    {
        return Ok(Ok(existing));
    }
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    let Ok(len_u64) = u64::try_from(bytes.len()) else {
        return Ok(Err(Errno::Enomem));
    };
    let pages = bytes_to_pages(len_u64).max(1);
    let alloc_bytes = pages.saturating_mul(WASM_PAGE_SIZE);
    let reused = {
        let mut kernel = os.lock_kernel()?;
        kernel
            .processes
            .get_mut(&pid)
            .and_then(|p| take_free_vma(&mut p.free_vmas, alloc_bytes))
    };
    let addr = if let Some(a) = reused {
        if let Err(e) = zero_dirty_range(&mut *store, mem, a, alloc_bytes) {
            return Ok(Err(e));
        }
        a
    } else {
        let Ok(old) = kernel_memory_grow_async(store, mem, pages).await else {
            return Ok(Err(Errno::Enomem));
        };
        old.saturating_mul(WASM_PAGE_SIZE)
    };
    if let Err(e) = SliceGuestMem(mem.data_mut(&mut *store)).copy_out(addr, &bytes) {
        return Ok(Err(e));
    }
    let rem = alloc_bytes.saturating_sub(align_up_pow2(len_u64, 64));
    if rem >= 4096 {
        let mut kernel = os.lock_kernel()?;
        if let Some(p) = kernel.processes.get_mut(&pid) {
            insert_free_vma(
                &mut p.free_vmas,
                addr.saturating_add(align_up_pow2(len_u64, 64)),
                rem,
            );
        }
    }
    if let Some(ds) = vm.get_proc_mut(pid).and_then(|vp| vp.dyn_state.as_mut()) {
        ds.dladdr_strings.insert(s.to_string(), addr);
    }
    Ok(Ok(addr))
}

fn find_dladdr_match(vm: &VmState, pid: i32, addr: u64) -> Option<DladdrMatch> {
    let vp = vm.get_proc(pid)?;
    let ds = vp.dyn_state.as_ref()?;
    let mem = vp.memory;

    for dso in &ds.modules {
        if let Some((sname, &slot)) = dso.func_slots.iter().find(|(_, &sl)| sl == addr) {
            return Some((
                mem,
                dso.path.clone(),
                dso.mem_base,
                Some((sname.clone(), slot)),
            ));
        }
        if dso.table_size > 0
            && addr >= dso.table_base
            && addr < dso.table_base.saturating_add(dso.table_size)
        {
            return Some((mem, dso.path.clone(), dso.mem_base, None));
        }
    }

    for dso in &ds.modules {
        if addr >= dso.mem_base && addr < dso.mem_base.saturating_add(dso.mem_size) {
            let rel = addr.saturating_sub(dso.mem_base);
            let mut best: Option<(String, u64)> = None;
            for (sname, &(off, _, is_tls)) in &dso.exported_data {
                if !is_tls && off <= rel && best.as_ref().is_none_or(|(_, bo)| off >= *bo) {
                    best = Some((sname.clone(), dso.mem_base.wrapping_add(off)));
                }
            }
            return Some((mem, dso.path.clone(), dso.mem_base, best));
        }
    }
    None
}

async fn exec_dladdr(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    addr: u64,
    info_ptr: u64,
) -> Result<i64, KernelBug> {
    if addr == 0 || info_ptr == 0 {
        return Ok(0);
    }
    let Some((mem, fname, fbase, sym_opt)) = find_dladdr_match(vm, pid, addr) else {
        return Ok(0);
    };
    let Ok(fname_ptr) = intern_dladdr_string(os, vm, store, pid, mem, &fname).await? else {
        return Ok(0);
    };
    let (sname_ptr, saddr) = if let Some((sname, sa)) = sym_opt {
        match intern_dladdr_string(os, vm, store, pid, mem, &sname).await? {
            Ok(sp) => (sp, sa),
            Err(_) => (0, 0),
        }
    } else {
        (0, 0)
    };

    let info = DlInfo {
        dli_fname: fname_ptr,
        dli_fbase: fbase,
        dli_sname: sname_ptr,
        dli_saddr: saddr,
    };
    if SliceGuestMem(mem.data_mut(&mut *store))
        .copy_out(info_ptr, &info.encode())
        .is_err()
    {
        return Ok(0);
    }
    Ok(1)
}

pub(crate) async fn handle_dlfcn_request(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    tid: i32,
    req: PendingDlfcn,
) -> Result<StepControl, KernelBug> {
    let res = match req {
        PendingDlfcn::Sym {
            handle,
            name,
            out_addr,
            err_buf,
            err_cap,
        } => {
            exec_dlsym(
                os, vm, store, pid, tid, handle, &name, out_addr, err_buf, err_cap,
            )
            .await?
        }
        PendingDlfcn::Close { handle } => exec_dlclose(vm, pid, handle),
        PendingDlfcn::Addr { addr, info_ptr } => {
            exec_dladdr(os, vm, store, pid, addr, info_ptr).await?
        }
    };
    os.set_dlfcn_result(tid, res);
    let mut kernel = os.lock_kernel()?;
    kernel.enqueue_runnable(tid);
    Ok(StepControl::Continue)
}
