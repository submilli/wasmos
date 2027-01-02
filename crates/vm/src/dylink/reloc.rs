//! `GOT.mem` / `GOT.func` / TLS relocation helpers, indirect-table slot allocation,
//! DSO export extraction, and demand-page-preserving guest memory zeroing.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::DYN_BASE;
use wasmos_abi::syscalls::LINUX_MODULE;
use wasmos_kernel::dylink::DylinkMetadata;
use wasmos_kernel::signal::SIGSEGV;
use wasmos_wasm_engine::{Extern, Func, FuncType, Global, GlobalType, Instance, Memory, Module, Table, Val, ValType};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    HostTrap, VmResult, classify_instantiation_error, classify_resource_error,
};
use crate::memory::write_guest;
use crate::proc_store::{Store, host_func};
use crate::state::{DynamicProcessVm, LoadedDso};

pub(super) fn is_synthetic_linker_export(name: &str) -> bool {
    matches!(
        name,
        "__wasm_apply_data_relocs"
            | "__wasm_call_ctors"
            | "__wasm_init_tls"
            | "__wasm_apply_global_tls_relocs"
            | "__tls_base"
            | "__tls_size"
            | "__tls_align"
            | "__stack_pointer"
            | "__heap_base"
            | "__heap_end"
            | "__data_end"
            | "__dso_handle"
            | "__global_base"
            | "__table_base"
            | "__memory_base"
            | "memory"
            | "__indirect_function_table"
    ) || name.starts_with("__start_")
        || name.starts_with("__stop_")
}

pub(super) struct DsoTlsExports {
    pub(super) tls_base: Option<Global>,
    pub(super) tls_size: u64,
    pub(super) tls_align: u64,
    pub(super) init_tls_fn: Option<Func>,
    pub(super) apply_global_tls_relocs_fn: Option<Func>,
}

pub(super) fn func_types_equal(a: &FuncType, b: &FuncType) -> bool {
    a == b
}

pub(super) fn get_or_insert_got_global(
    store: &Store,
    map: &mut BTreeMap<String, Global>,
    sym_name: &str,
    per_thread: bool,
) -> VmResult<Global> {
    if let Some(&existing) = map.get(sym_name) {
        return Ok(existing);
    }
    let ty = GlobalType { content: ValType::I64, mutable: true };
    let created = match per_thread {
        true => Global::new_thread_scoped(store, ty, Val::I64(0)),
        false => Global::new(store, ty, Val::I64(0)),
    }
    .map_err(classify_resource_error)?;
    map.insert(sym_name.to_string(), created);
    Ok(created)
}

pub(super) fn make_got_func_trampoline(
    store: &Store,
    fty: FuncType,
    got_g: Global,
    tab: Table,
) -> VmResult<Func> {
    let expected_ty = fty.clone();
    host_func(store, fty, move |caller, args, results| {
        // A `GOT.func` entry is one value for the whole process.
        let slot = got_g.get(caller.store())?.i64().unwrap_or(0).cast_unsigned();
        if slot == 0 {
            return Err(HostTrap::FaultSignal(SIGSEGV).into());
        }
        let Ok(Val::FuncRef(Some(target))) = tab.get(caller.store(), slot) else {
            return Err(HostTrap::FaultSignal(SIGSEGV).into());
        };
        if target.ty(caller.store())? != expected_ty {
            return Err(HostTrap::FaultSignal(SIGSEGV).into());
        }
        for (slot, value) in results.iter_mut().zip(caller.call(target, args)?) {
            *slot = value;
        }
        Ok(())
    })
    .map_err(classify_resource_error)
}

pub(super) fn extract_dso_tls_exports(
    store: &mut Store,
    instance: &Instance,
) -> DsoTlsExports {
    let global = |store: &Store, name: &str| match instance.export(store, name) {
        Ok(Some(Extern::Global(g))) => Some(g),
        _ => None,
    };
    let tls_base =
        global(store, "__tls_base").filter(|g| g.ty(store).is_ok_and(|ty| ty.mutable && ty.content == ValType::I64));
    // The size and the alignment of a module's TLS block are constants of the module.
    let word = |store: &Store, name: &str| global(store, name).and_then(|g| g.get(store).ok()?.i64());
    let tls_size = word(store, "__tls_size").unwrap_or(0).cast_unsigned();
    let tls_align = word(store, "__tls_align").unwrap_or(16).cast_unsigned().max(16);
    let func = |store: &Store, name: &str, params: &[ValType]| {
        let func = instance.func(store, name).ok()??;
        func.ty(store).is_ok_and(|ty| ty.params() == params && ty.results().is_empty()).then_some(func)
    };
    DsoTlsExports {
        tls_base,
        tls_size,
        tls_align,
        init_tls_fn: func(store, "__wasm_init_tls", &[ValType::I64]),
        apply_global_tls_relocs_fn: func(store, "__wasm_apply_global_tls_relocs", &[]),
    }
}

pub(super) type ExportMaps = (
    BTreeMap<String, (Func, bool)>,
    BTreeMap<String, (u64, bool, bool)>,
);

pub(super) fn collect_dso_exports(
    store: &mut Store,
    module: &Module,
    dylink: &DylinkMetadata,
    instance: &Instance,
) -> ExportMaps {
    let mut exported_funcs = BTreeMap::new();
    let mut exported_data = BTreeMap::new();
    let export_names: Vec<String> = module.exports().iter().map(|e| e.name.clone()).collect();
    for name in export_names {
        if is_synthetic_linker_export(&name) {
            continue;
        }
        let is_weak = dylink.is_weak_export(&name);
        let is_tls = dylink.is_tls_export(&name);
        match instance.export(store, &name).ok().flatten() {
            Some(Extern::Func(f)) => {
                exported_funcs.insert(name, (f, is_weak));
            }
            Some(Extern::Global(g)) if g.ty(store).is_ok_and(|ty| !ty.mutable) => {
                if let Some(off) = g.get(store).ok().and_then(|off| off.i64()) {
                    exported_data.insert(name, (off.cast_unsigned(), is_weak, is_tls));
                }
            }
            _ => {}
        }
    }
    let has_sys_dlclose = module
        .imports()
        .iter()
        .any(|imp| imp.module == LINUX_MODULE && imp.name == "SYS_dlclose");
    if !has_sys_dlclose && exported_funcs.contains_key("__submilli_thread_start") {
        if let Some((orig_fn, is_weak)) = exported_funcs.get("dlclose").copied() {
            let shim = super::dlclose_shim::make_libc_dlclose_shim(store, orig_fn);
            exported_funcs.insert("dlclose".to_string(), (shim, is_weak));
        }
    }
    (exported_funcs, exported_data)
}

/// Scans `dso`'s static `elem` segment (`[table_base, table_base + table_size)`) inside `table`
/// for an existing entry referencing the exact same Wasm function `func`, so `GOT.func` and
/// `dlsym` preserve canonical C function-pointer identity (`(void*)fn == dlsym(h, "fn")`).
pub(super) fn find_elem_table_slot(
    store: &mut Store,
    table: Table,
    dso: &LoadedDso,
    func: Func,
) -> Option<u64> {
    if dso.table_size == 0 {
        return None;
    }
    // A function of a store has one handle, whatever it was read from.
    let end = dso.table_base.saturating_add(dso.table_size);
    (dso.table_base..end).find(|&slot| matches!(table.get(store, slot), Ok(Val::FuncRef(Some(existing))) if existing == func))
}

pub(super) fn ensure_func_table_slot(
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    def_idx: usize,
    sym_name: &str,
    func: Func,
) -> VmResult<u64> {
    let table = dyn_state.indirect_table;
    if let Some(dso) = dyn_state.modules.get(def_idx) {
        if let Some(&existing_slot) = dso.func_slots.get(sym_name) {
            return Ok(existing_slot);
        }
        if let Some(elem_slot) = find_elem_table_slot(store, table, dso, func) {
            return Ok(elem_slot);
        }
    }
    let slot = grow_table(store, table, 1, Some(func))?;
    if let Some(dso) = dyn_state.modules.get_mut(def_idx) {
        dso.func_slots.insert(sym_name.to_string(), slot);
    }
    dyn_state
        .extra_table_slots
        .push((slot, def_idx, sym_name.to_string()));
    Ok(slot)
}

/// Grows the process's function table by `more` elements of `init` and returns where they
/// start. The table ends below `DYN_BASE`, where addresses of generated code begin.
pub(super) fn grow_table(store: &Store, table: Table, more: u64, init: Option<Func>) -> VmResult<u64> {
    let full = || GuestFault::enoexec("Indirect function table reached DYN_BASE");
    let size = table.size(store).map_err(KernelBug::Engine)?;
    if size.checked_add(more).is_none_or(|end| end >= DYN_BASE) {
        return Err(full().into());
    }
    let old = table.grow(store, more, Val::FuncRef(init)).map_err(classify_resource_error)?;
    // The store's limiter refuses a table that the budget has no room for.
    old.ok_or_else(|| crate::fault::classify_store_resource_refusal(store))
}

pub(super) fn wire_deps_and_build_search_order(
    dyn_state: &mut DynamicProcessVm,
    pending_needed: Vec<(usize, Vec<(String, String)>)>,
    batch_indices: &[usize],
    main_is_in_batch: bool,
) -> Vec<usize> {
    for (dso_idx, resolved_deps) in pending_needed {
        let mut dep_indices = Vec::new();
        for (dep_path, dep_so) in &resolved_deps {
            if let Some(found) = dyn_state.find_loaded(dep_path, dep_so) {
                if !dep_indices.contains(&found) {
                    dep_indices.push(found);
                }
            }
        }
        if let Some(dso) = dyn_state.modules.get_mut(dso_idx) {
            dso.deps = dep_indices;
        }
    }

    if main_is_in_batch {
        if let Some(main_idx) = dyn_state.find_by_handle(1) {
            for idx in dyn_state.build_local_search_order(main_idx) {
                if !dyn_state.global_order.contains(&idx) {
                    dyn_state.global_order.push(idx);
                }
            }
        }
    }
    for &idx in batch_indices {
        let is_global = dyn_state.modules.get(idx).is_some_and(|m| m.global_scope);
        if is_global && !dyn_state.global_order.contains(&idx) {
            dyn_state.global_order.push(idx);
        }
    }

    // Build combined symbol search order (`global_order` + full local `DT_NEEDED` BFS subtree,
    // including already-loaded `RTLD_LOCAL` dependencies resolved across symlinks).
    let mut combined_order = dyn_state.global_order.clone();
    for &idx in batch_indices.iter().rev() {
        for dep_i in dyn_state.build_local_search_order(idx) {
            if !combined_order.contains(&dep_i) {
                combined_order.push(dep_i);
            }
        }
    }
    combined_order
}

pub(super) fn patch_got_globals_and_apply_relocs(
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    combined_order: &[usize],
    cur_thread_tls_bases: &[i64],
    start_idx: usize,
) -> VmResult<()> {
    let any_global_added = dyn_state
        .modules
        .get(start_idx..)
        .is_some_and(|slice| slice.iter().any(|m| m.global_scope));
    if any_global_added {
        let global_order = dyn_state.global_order.clone();
        let got_mem_keys: Vec<(String, Global)> = dyn_state
            .got_mem
            .iter()
            .map(|(k, &g)| (k.clone(), g))
            .collect();
        for (sym_name, got_g) in got_mem_keys {
            patch_single_got_mem(
                store,
                dyn_state,
                &global_order,
                cur_thread_tls_bases,
                None,
                sym_name,
                got_g,
            )?;
        }
        let got_func_keys: Vec<(String, Global)> = dyn_state
            .got_func
            .iter()
            .map(|(k, &g)| (k.clone(), g))
            .collect();
        patch_got_func_entries(store, dyn_state, &global_order, got_func_keys)?;
    }

    // Patch per-DSO local GOTs for newly loaded `RTLD_LOCAL` DSOs only, using `combined_order`
    // (`global_order` + this batch's local `DT_NEEDED` subtree), without perturbing previously
    // loaded `RTLD_LOCAL` libraries or the process-wide global GOT.
    for owner_idx in start_idx..dyn_state.modules.len() {
        let (local_mem, local_func) = match dyn_state.modules.get(owner_idx) {
            Some(m) if !m.global_scope => (
                m.local_got_mem
                    .iter()
                    .map(|(k, &g)| (k.clone(), g))
                    .collect::<Vec<_>>(),
                m.local_got_func
                    .iter()
                    .map(|(k, &g)| (k.clone(), g))
                    .collect::<Vec<_>>(),
            ),
            _ => continue,
        };
        for (sym_name, got_g) in local_mem {
            patch_single_got_mem(
                store,
                dyn_state,
                combined_order,
                cur_thread_tls_bases,
                Some(owner_idx),
                sym_name,
                got_g,
            )?;
        }
        patch_got_func_entries(store, dyn_state, combined_order, local_func)?;
    }

    for idx in start_idx..dyn_state.modules.len() {
        let inst_opt = dyn_state.modules.get(idx).map(|m| m.instance);
        if let Some(inst) = inst_opt {
            if let Ok(Some(reloc_fn)) = inst.func(store, "__wasm_apply_data_relocs") {
                store.call(reloc_fn, &[]).map_err(|e| classify_instantiation_error(store, e))?;
            }
        }
    }
    Ok(())
}

fn patch_got_func_entries(
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    search_order: &[usize],
    entries: Vec<(String, Global)>,
) -> VmResult<()> {
    for (sym_name, got_g) in entries {
        if let Some((def_idx, func)) = dyn_state.resolve_func_in_order(&sym_name, search_order) {
            let slot = ensure_func_table_slot(store, dyn_state, def_idx, &sym_name, func)?;
            store.set_global(got_g, Val::I64(slot.cast_signed())).map_err(KernelBug::Engine)?;
        }
    }
    Ok(())
}

fn patch_single_got_mem(
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    search_order: &[usize],
    cur_thread_tls_bases: &[i64],
    owner_dso: Option<usize>,
    sym_name: String,
    got_g: Global,
) -> VmResult<()> {
    if let Some((def_idx, offset, is_tls)) =
        dyn_state.resolve_data_in_order(&sym_name, search_order)
    {
        if is_tls {
            let tbase_i64 = cur_thread_tls_bases.get(def_idx).copied().unwrap_or(0);
            let tbase_u64 = u64::from_ne_bytes(tbase_i64.to_ne_bytes());
            let addr = tbase_u64.wrapping_add(offset);
            store.set_global(got_g, Val::I64(addr.cast_signed())).map_err(KernelBug::Engine)?;
            let already_tracked = dyn_state
                .tls_got_relocs
                .iter()
                .any(|(o, name, _, i, off)| {
                    *o == owner_dso && name == &sym_name && *i == def_idx && *off == offset
                });
            if !already_tracked {
                dyn_state
                    .tls_got_relocs
                    .push((owner_dso, sym_name, got_g, def_idx, offset));
            }
        } else if let Some(def_dso) = dyn_state.modules.get(def_idx) {
            let addr = def_dso.mem_base.wrapping_add(offset);
            store.set_global(got_g, Val::I64(addr.cast_signed())).map_err(KernelBug::Engine)?;
        }
    } else if let Some((def_idx, func)) = dyn_state.resolve_func_in_order(&sym_name, search_order) {
        // Rarely, a C symbol imported as data (`GOT.mem`) is actually a function pointer.
        let slot = ensure_func_table_slot(store, dyn_state, def_idx, &sym_name, func)?;
        store.set_global(got_g, Val::I64(slot.cast_signed())).map_err(KernelBug::Engine)?;
    }
    Ok(())
}

pub(super) fn store_write_bytes(
    store: &mut Store,
    mem: Memory,
    addr: u64,
    bytes: &[u8],
) -> bool {
    write_guest(store, mem, addr, bytes).is_ok()
}
