//! `GOT.mem` / `GOT.func` / TLS relocation helpers, indirect-table slot allocation,
//! DSO export extraction, and demand-page-preserving guest memory zeroing.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use wasmos_abi::{DYN_BASE, Errno, GuestAddr};
use wasmos_kernel::dylink::DylinkMetadata;
use wasmos_kernel::signal::SIGSEGV;
use wasmtime::{
    AsContextMut, Extern, Func, FuncType, Global, GlobalType, Instance, Memory, Module, Mutability,
    Ref, Store, Table, TypedFunc, Val, ValType,
};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    HostTrap, VmResult, classify_instantiation_error, classify_resource_error,
};
use crate::memory::WASM_PAGE_SIZE;
use crate::state::{DynamicProcessVm, StoreState};

static ZERO_PAGE: [u8; 65_536] = [0_u8; 65_536];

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
    pub(super) init_tls_fn: Option<TypedFunc<i64, ()>>,
    pub(super) apply_global_tls_relocs_fn: Option<TypedFunc<(), ()>>,
}

pub(super) fn func_types_equal(a: &FuncType, b: &FuncType) -> bool {
    a.params().len() == b.params().len()
        && a.results().len() == b.results().len()
        && a.params().zip(b.params()).all(|(x, y)| ValType::eq(&x, &y))
        && a.results()
            .zip(b.results())
            .all(|(x, y)| ValType::eq(&x, &y))
}

pub(super) fn get_or_insert_got_global(
    store: &mut Store<StoreState>,
    map: &mut BTreeMap<String, Global>,
    sym_name: &str,
) -> VmResult<Global> {
    if let Some(&existing) = map.get(sym_name) {
        return Ok(existing);
    }
    let created = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(0),
    )
    .map_err(classify_resource_error)?;
    map.insert(sym_name.to_string(), created);
    Ok(created)
}

pub(super) fn make_got_func_trampoline(
    store: &mut Store<StoreState>,
    fty: FuncType,
    got_g: Global,
    tab: Table,
    _sym_name: &str,
) -> Func {
    let expected_ty = fty.clone();
    Func::new(&mut *store, fty, move |mut caller, args, results| {
        let slot_i64 = got_g.get(&mut caller).i64().unwrap_or(0);
        let slot = u64::from_ne_bytes(slot_i64.to_ne_bytes());
        if slot == 0 {
            return Err(HostTrap::FaultSignal(SIGSEGV).into());
        }
        let Some(Ref::Func(Some(target))) = tab.get(&mut caller, slot) else {
            return Err(HostTrap::FaultSignal(SIGSEGV).into());
        };
        if !func_types_equal(&target.ty(&caller), &expected_ty) {
            return Err(HostTrap::FaultSignal(SIGSEGV).into());
        }
        target.call_on_fiber(&mut caller, args, results)
    })
}

pub(super) fn extract_dso_tls_exports(
    store: &mut Store<StoreState>,
    instance: &Instance,
) -> DsoTlsExports {
    let tls_base = match instance.get_export(&mut *store, "__tls_base") {
        Some(Extern::Global(g)) => {
            let ty = g.ty(&*store);
            (ty.mutability() == Mutability::Var && matches!(ty.content(), ValType::I64))
                .then_some(g)
        }
        _ => None,
    };
    let tls_size = match instance.get_export(&mut *store, "__tls_size") {
        Some(Extern::Global(g)) => {
            u64::from_ne_bytes(g.get(&mut *store).i64().unwrap_or(0).to_ne_bytes())
        }
        _ => 0,
    };
    let tls_align = match instance.get_export(&mut *store, "__tls_align") {
        Some(Extern::Global(g)) => {
            u64::from_ne_bytes(g.get(&mut *store).i64().unwrap_or(16).to_ne_bytes()).max(16)
        }
        _ => 16,
    };
    let init_tls_fn = instance
        .get_typed_func::<i64, ()>(&mut *store, "__wasm_init_tls")
        .ok();
    let apply_global_tls_relocs_fn = instance
        .get_typed_func::<(), ()>(&mut *store, "__wasm_apply_global_tls_relocs")
        .ok();
    DsoTlsExports {
        tls_base,
        tls_size,
        tls_align,
        init_tls_fn,
        apply_global_tls_relocs_fn,
    }
}

pub(super) type ExportMaps = (
    BTreeMap<String, (Func, bool)>,
    BTreeMap<String, (u64, bool, bool)>,
);

pub(super) fn collect_dso_exports(
    store: &mut Store<StoreState>,
    module: &Module,
    dylink: &DylinkMetadata,
    instance: &Instance,
) -> ExportMaps {
    let mut exported_funcs = BTreeMap::new();
    let mut exported_data = BTreeMap::new();
    let export_names: Vec<String> = module.exports().map(|e| e.name().to_string()).collect();
    for name in export_names {
        if is_synthetic_linker_export(&name) {
            continue;
        }
        let is_weak = dylink.is_weak_export(&name);
        let is_tls = dylink.is_tls_export(&name);
        match instance.get_export(&mut *store, &name) {
            Some(Extern::Func(f)) => {
                exported_funcs.insert(name, (f, is_weak));
            }
            Some(Extern::Global(g)) if g.ty(&*store).mutability() == Mutability::Const => {
                if let Some(off_i64) = g.get(&mut *store).i64() {
                    let off_u64 = u64::from_ne_bytes(off_i64.to_ne_bytes());
                    exported_data.insert(name, (off_u64, is_weak, is_tls));
                }
            }
            _ => {}
        }
    }
    (exported_funcs, exported_data)
}

pub(super) async fn ensure_func_table_slot(
    store: &mut Store<StoreState>,
    dyn_state: &mut DynamicProcessVm,
    def_idx: usize,
    sym_name: &str,
    func: Func,
) -> VmResult<u64> {
    if let Some(&existing_slot) = dyn_state
        .modules
        .get(def_idx)
        .and_then(|m| m.func_slots.get(sym_name))
    {
        return Ok(existing_slot);
    }
    if dyn_state.indirect_table.size(&*store) >= DYN_BASE {
        return Err(GuestFault::enoexec("Indirect function table reached DYN_BASE").into());
    }
    let slot = dyn_state
        .indirect_table
        .grow_async(&mut *store, 1, Ref::Func(Some(func)))
        .await
        .map_err(classify_resource_error)?;
    if let Some(dso) = dyn_state.modules.get_mut(def_idx) {
        dso.func_slots.insert(sym_name.to_string(), slot);
    }
    dyn_state
        .extra_table_slots
        .push((slot, def_idx, sym_name.to_string()));
    Ok(slot)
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

pub(super) async fn patch_got_globals_and_apply_relocs(
    store: &mut Store<StoreState>,
    dyn_state: &mut DynamicProcessVm,
    combined_order: &[usize],
    cur_thread_tls_bases: &[i64],
    start_idx: usize,
) -> VmResult<()> {
    let got_mem_keys: Vec<(String, Global)> = dyn_state
        .got_mem
        .iter()
        .map(|(k, &g)| (k.clone(), g))
        .collect();
    for (sym_name, got_g) in got_mem_keys {
        patch_single_got_mem(
            store,
            dyn_state,
            combined_order,
            cur_thread_tls_bases,
            sym_name,
            got_g,
        )
        .await?;
    }

    let got_func_keys: Vec<(String, Global)> = dyn_state
        .got_func
        .iter()
        .map(|(k, &g)| (k.clone(), g))
        .collect();
    for (sym_name, got_g) in got_func_keys {
        if let Some((def_idx, func)) = dyn_state.resolve_func_in_order(&sym_name, combined_order) {
            let slot = ensure_func_table_slot(store, dyn_state, def_idx, &sym_name, func).await?;
            got_g
                .set(
                    &mut *store,
                    Val::I64(i64::from_ne_bytes(slot.to_ne_bytes())),
                )
                .map_err(KernelBug::Engine)?;
        }
    }

    for idx in start_idx..dyn_state.modules.len() {
        let inst_opt = dyn_state.modules.get(idx).map(|m| m.instance);
        if let Some(inst) = inst_opt {
            if let Ok(reloc_fn) =
                inst.get_typed_func::<(), ()>(&mut *store, "__wasm_apply_data_relocs")
            {
                reloc_fn
                    .call_async(&mut *store, ())
                    .await
                    .map_err(|e| classify_instantiation_error(store, e))?;
            }
        }
    }
    Ok(())
}

async fn patch_single_got_mem(
    store: &mut Store<StoreState>,
    dyn_state: &mut DynamicProcessVm,
    combined_order: &[usize],
    cur_thread_tls_bases: &[i64],
    sym_name: String,
    got_g: Global,
) -> VmResult<()> {
    if let Some((def_idx, offset, is_tls)) =
        dyn_state.resolve_data_in_order(&sym_name, combined_order)
    {
        if is_tls {
            let tbase_i64 = cur_thread_tls_bases.get(def_idx).copied().unwrap_or(0);
            let tbase_u64 = u64::from_ne_bytes(tbase_i64.to_ne_bytes());
            let addr = tbase_u64.wrapping_add(offset);
            got_g
                .set(
                    &mut *store,
                    Val::I64(i64::from_ne_bytes(addr.to_ne_bytes())),
                )
                .map_err(KernelBug::Engine)?;
            let already_tracked = dyn_state
                .tls_got_relocs
                .iter()
                .any(|(_, _, i, o)| *i == def_idx && *o == offset);
            if !already_tracked {
                dyn_state
                    .tls_got_relocs
                    .push((sym_name, got_g, def_idx, offset));
            }
        } else if let Some(def_dso) = dyn_state.modules.get(def_idx) {
            let addr = def_dso.mem_base.wrapping_add(offset);
            got_g
                .set(
                    &mut *store,
                    Val::I64(i64::from_ne_bytes(addr.to_ne_bytes())),
                )
                .map_err(KernelBug::Engine)?;
        }
    } else if let Some((def_idx, func)) = dyn_state.resolve_func_in_order(&sym_name, combined_order)
    {
        // Rarely, a C symbol imported as data (`GOT.mem`) is actually a function pointer.
        let slot = ensure_func_table_slot(store, dyn_state, def_idx, &sym_name, func).await?;
        got_g
            .set(
                &mut *store,
                Val::I64(i64::from_ne_bytes(slot.to_ne_bytes())),
            )
            .map_err(KernelBug::Engine)?;
    }
    Ok(())
}

pub(super) fn zero_dirty_range<C: AsContextMut>(
    mut ctx: C,
    mem: Memory,
    start: u64,
    len: u64,
) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    let total_bytes = u64::try_from(mem.data(&ctx).len()).map_err(|_| Errno::Efault)?;
    let end = GuestAddr::new(start).validate_range(len, total_bytes)?;
    let mut pos = start;
    while pos < end {
        let page_rem = WASM_PAGE_SIZE.saturating_sub(pos & WASM_PAGE_SIZE.saturating_sub(1));
        let chunk_u64 = end.saturating_sub(pos).min(page_rem);
        let chunk_len = usize::try_from(chunk_u64).map_err(|_| Errno::Efault)?;
        let off = usize::try_from(pos).map_err(|_| Errno::Efault)?;
        let is_dirty = mem
            .data(&ctx)
            .get(off..off.saturating_add(chunk_len))
            .is_some_and(|s| s.iter().any(|&b| b != 0));
        if is_dirty {
            let zeros = ZERO_PAGE.get(..chunk_len).ok_or(Errno::Efault)?;
            mem.write(&mut ctx, off, zeros).map_err(|_| Errno::Efault)?;
        }
        pos = pos.saturating_add(chunk_u64);
    }
    Ok(())
}

pub(super) fn store_write_bytes(
    store: &mut Store<StoreState>,
    mem: Memory,
    addr: u64,
    bytes: &[u8],
) -> bool {
    let Ok(len_u64) = u64::try_from(bytes.len()) else {
        return false;
    };
    let limit = u64::try_from(mem.data(&*store).len()).unwrap_or(0);
    if GuestAddr::new(addr).validate_range(len_u64, limit).is_err() {
        return false;
    }
    let Ok(off) = usize::try_from(addr) else {
        return false;
    };
    mem.write(store, off, bytes).is_ok()
}
