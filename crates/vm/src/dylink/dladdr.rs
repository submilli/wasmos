//! `dladdr` resolution for `dylink.0` shared objects and canonical function-table slots.

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::wire::DlInfo;
use wasmos_kernel::mm::KernelVmaKind;
use wasmtime::Ref;

use crate::error::KernelBug;
use crate::fault::VmError;
use crate::memory::{alloc_kernel_vma, write_guest};
use crate::os::Os;
use crate::process_vm::ProcessVm;

type DladdrMatch = (String, u64, Option<(String, u64)>);

async fn intern_dladdr_string(
    os: &Os,
    proc_vm: &mut ProcessVm,
    s: &str,
) -> Result<Result<u64, Errno>, KernelBug> {
    if let Some(existing) = proc_vm
        .dyn_state
        .as_ref()
        .and_then(|ds| ds.dladdr_strings.get(s).copied())
    {
        return Ok(Ok(existing));
    }
    let pid = proc_vm.pid;
    let mem = proc_vm.memory;
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    let Ok(len_u64) = u64::try_from(bytes.len()) else {
        return Ok(Err(Errno::Enomem));
    };
    let addr = match alloc_kernel_vma(
        os,
        &mut proc_vm.store,
        mem,
        pid,
        len_u64,
        KernelVmaKind::Dylink,
    ) {
        Ok((a, _)) => a,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::OomKill(diag)) => {
            os.trigger_oom_kill(*diag);
            return Ok(Err(Errno::Enomem));
        }
        Err(VmError::Guest(fault)) => return Ok(Err(fault.errno())),
    };
    if let Err(e) = write_guest(&mut proc_vm.store, mem, addr, &bytes) {
        return Ok(Err(e));
    }
    if let Some(ds) = proc_vm.dyn_state.as_mut() {
        ds.dladdr_strings.insert(s.to_string(), addr);
    }
    Ok(Ok(addr))
}

fn normalize_dladdr_func_name(handle: u64, raw: &str) -> String {
    if handle == 1
        && matches!(
            raw,
            "__original_main" | "__main_argc_argv" | "__main_void"
        )
    {
        "main".to_string()
    } else {
        raw.to_string()
    }
}

fn find_dladdr_match(proc_vm: &mut ProcessVm, addr: u64) -> Option<DladdrMatch> {
    let ProcessVm {
        store, dyn_state, ..
    } = proc_vm;
    let ds = dyn_state.as_ref()?;
    let table = ds.indirect_table;

    for dso in &ds.modules {
        if let Some((sname, &slot)) = dso.func_slots.iter().find(|(_, &sl)| sl == addr) {
            let sym = normalize_dladdr_func_name(dso.handle, sname);
            return Some((dso.path.clone(), dso.mem_base, Some((sym, slot))));
        }
        if dso.table_size > 0
            && addr >= dso.table_base
            && addr < dso.table_base.saturating_add(dso.table_size)
        {
            let matched = table.get(&mut *store, addr).and_then(|r| match r {
                Ref::Func(Some(target)) => {
                    let want = target.to_raw(&mut *store);
                    dso.exported_funcs.iter().find_map(|(sname, &(f, _))| {
                        (f.to_raw(&mut *store) == want)
                            .then(|| (normalize_dladdr_func_name(dso.handle, sname), addr))
                    })
                }
                _ => None,
            });
            return Some((dso.path.clone(), dso.mem_base, matched));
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
            return Some((dso.path.clone(), dso.mem_base, best));
        }
    }
    None
}

pub(super) async fn exec_dladdr(
    os: &Os,
    proc_vm: &mut ProcessVm,
    addr: u64,
    info_ptr: u64,
) -> Result<i64, KernelBug> {
    if addr == 0 || info_ptr == 0 {
        return Ok(0);
    }
    let Some((fname, fbase, sym_opt)) = find_dladdr_match(proc_vm, addr) else {
        return Ok(0);
    };
    let Ok(fname_ptr) = intern_dladdr_string(os, proc_vm, &fname).await? else {
        return Ok(0);
    };
    let (sname_ptr, saddr) = if let Some((sname, sa)) = sym_opt {
        match intern_dladdr_string(os, proc_vm, &sname).await? {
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
    let mem = proc_vm.memory;
    if write_guest(&mut proc_vm.store, mem, info_ptr, &info.encode()).is_err() {
        return Ok(0);
    }
    Ok(1)
}
