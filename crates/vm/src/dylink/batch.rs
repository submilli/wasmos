//! Batch instantiation, `RTLD_NOW` strong-import validation, and linking of `dylink.0` DSOs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use wasmos_abi::syscalls::LINUX_MODULE;
use wasmos_abi::{DYN_BASE, EXPORT_SIGNAL_POLL};
use wasmtime::{
    Extern, ExternType, FuncType, Global, GlobalType, ImportType, Linker, Memory, Mutability, Ref,
    Store, Tag, Val, ValType,
};

use super::reloc::{
    collect_dso_exports, extract_dso_tls_exports, func_types_equal, get_or_insert_got_global,
    is_synthetic_linker_export, patch_got_globals_and_apply_relocs,
    wire_deps_and_build_search_order,
};
use super::topo::DiscoveredDso;
use super::trampoline::{
    PendingGotTrampoline, finish_imports, materialize_got_trampolines,
    resolve_deferred_host_imports,
};
use super::validate::{collect_batch_export_counts, validate_strict_now};
use crate::dyncall::GateModule;
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_instantiation_error, classify_resource_error};
use crate::loader::is_dyncall_import;
use crate::process_vm::instantiate_in_store;
use crate::state::{DynamicProcessVm, LoadedDso, StoreData};

pub(super) struct DsoBatchItem {
    pub(super) disc: DiscoveredDso,
    pub(super) handle: u64,
    pub(super) mem_base: u64,
    pub(super) mem_size: u64,
    pub(super) global_scope: bool,
}

pub(super) struct BatchLinkConfig {
    pub(super) mem: Memory,
    pub(super) main_is_in_batch: bool,
    pub(super) strict_now: bool,
}

pub(super) async fn instantiate_and_link_dso_batch(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    batch: Vec<DsoBatchItem>,
    cfg: BatchLinkConfig,
    cur_thread_tls_bases: &mut Vec<i64>,
) -> VmResult<Vec<usize>> {
    let mut batch_exports = collect_batch_export_counts(&batch);

    if cfg.strict_now {
        validate_strict_now(linker, store, dyn_state, &batch, &batch_exports)?;
    }

    let start_idx = dyn_state.modules.len();
    let mut pending_needed: Vec<(usize, Vec<(String, String)>)> = Vec::with_capacity(batch.len());
    let mut batch_indices = Vec::with_capacity(batch.len());

    for item in batch {
        let (dso_idx, resolved_deps) = instantiate_batch_item(
            linker,
            store,
            dyn_state,
            item,
            &cfg,
            &batch_exports,
            cur_thread_tls_bases,
        )
        .await?;
        if let Some(dso) = dyn_state.modules.get(dso_idx) {
            for exp in dso.module.exports() {
                let name = exp.name();
                if !is_synthetic_linker_export(name) {
                    if let Some(cnt) = batch_exports.get_mut(name) {
                        *cnt = cnt.saturating_sub(1);
                    }
                }
            }
        }
        pending_needed.push((dso_idx, resolved_deps));
        batch_indices.push(dso_idx);
    }

    let combined_order = wire_deps_and_build_search_order(
        dyn_state,
        pending_needed,
        &batch_indices,
        cfg.main_is_in_batch,
    );
    patch_got_globals_and_apply_relocs(
        store,
        dyn_state,
        &combined_order,
        cur_thread_tls_bases,
        start_idx,
    )
    .await?;

    Ok(batch_indices)
}

async fn reserve_dso_table_and_bases(
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    mem_base: u64,
    table_size: u64,
) -> VmResult<(u64, Global, Global)> {
    let table_base = dyn_state.indirect_table.size(&*store);
    if table_base
        .checked_add(table_size)
        .is_none_or(|end| end >= DYN_BASE)
    {
        return Err(GuestFault::enoexec("Indirect function table reached DYN_BASE").into());
    }
    if table_size > 0 {
        dyn_state
            .indirect_table
            .grow(&mut *store, table_size, Ref::Func(None))
            .map_err(classify_resource_error)?;
    }
    let mem_base_g = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Const),
        Val::I64(i64::from_ne_bytes(mem_base.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;
    let table_base_g = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Const),
        Val::I64(i64::from_ne_bytes(table_base.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;
    Ok((table_base, mem_base_g, table_base_g))
}

#[allow(clippy::too_many_arguments)]
async fn instantiate_batch_item(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    item: DsoBatchItem,
    cfg: &BatchLinkConfig,
    batch_exports: &BTreeMap<String, usize>,
    cur_thread_tls_bases: &mut Vec<i64>,
) -> VmResult<(usize, Vec<(String, String)>)> {
    let DsoBatchItem {
        disc,
        handle,
        mem_base,
        mem_size,
        global_scope,
    } = item;
    let table_size = disc.dylink.table_size;
    let (table_base, mem_base_g, table_base_g) =
        reserve_dso_table_and_bases(store, dyn_state, mem_base, table_size).await?;

    let is_main_module = handle == 1;
    let main_exports: BTreeSet<&str> = if is_main_module {
        disc.module.exports().map(|e| e.name()).collect()
    } else {
        BTreeSet::new()
    };
    let gates = GateModule::loaded(disc.target_header.flags);
    let mut local_got_mem = BTreeMap::new();
    let mut local_got_func = BTreeMap::new();
    let mut imports: Vec<Option<Extern>> = Vec::with_capacity(disc.module.imports().len());
    let mut pending_trampolines = Vec::new();
    let mut deferred_host_slots = Vec::new();
    let bases = DsoBaseGlobals {
        mem: cfg.mem,
        mem_base_g,
        table_base_g,
        is_main_module,
        main_is_in_batch: cfg.main_is_in_batch,
        main_exports: &main_exports,
    };
    for imp in disc.module.imports() {
        let ext = resolve_dso_import(
            store,
            dyn_state,
            &mut local_got_mem,
            &mut local_got_func,
            global_scope,
            &imp,
            &bases,
            batch_exports,
            imports.len(),
            &mut pending_trampolines,
            &mut deferred_host_slots,
        )?;
        imports.push(ext);
    }
    materialize_got_trampolines(
        store,
        &mut imports,
        pending_trampolines,
        dyn_state.indirect_table,
    )
    .await?;
    resolve_deferred_host_imports(
        linker,
        store,
        &disc.module,
        dyn_state.indirect_table,
        gates,
        &mut dyn_state.linux_funcs,
        &deferred_host_slots,
        &mut imports,
    )?;
    let imports = finish_imports(&mut imports)?;

    let instance = instantiate_in_store(store, &disc.module, &imports).await?;

    let tls = extract_dso_tls_exports(store, &instance);
    let mut initial_tbase = tls
        .tls_base
        .and_then(|g| g.get(&mut *store).i64())
        .unwrap_or(0);
    if tls.tls_size > 0 && initial_tbase == 0 {
        initial_tbase = i64::from_ne_bytes(mem_base.to_ne_bytes());
        if let Some(g) = tls.tls_base {
            g.set(&mut *store, Val::I64(initial_tbase))
                .map_err(KernelBug::Engine)?;
        }
        if let Some(init_fn) = &tls.init_tls_fn {
            init_fn
                .call_async(&mut *store, initial_tbase)
                .await
                .map_err(|e| classify_instantiation_error(store, e))?;
        }
    }
    if tls.tls_size > 0 {
        if let Some(reloc_fn) = &tls.apply_global_tls_relocs_fn {
            reloc_fn
                .call_async(&mut *store, ())
                .await
                .map_err(|e| classify_instantiation_error(store, e))?;
        }
    }
    cur_thread_tls_bases.push(initial_tbase);

    let dso_idx = dyn_state.modules.len();
    let ctor_slot =
        if let Some(Extern::Func(ctor_f)) = instance.get_export(&mut *store, "__wasm_call_ctors") {
            if dyn_state.indirect_table.size(&*store) >= DYN_BASE {
                return Err(GuestFault::enoexec("Indirect function table reached DYN_BASE").into());
            }
            let slot = dyn_state
                .indirect_table
                .grow(&mut *store, 1, Ref::Func(Some(ctor_f)))
                .map_err(classify_resource_error)?;
            dyn_state
                .extra_table_slots
                .push((slot, dso_idx, "__wasm_call_ctors".to_string()));
            Some(slot)
        } else {
            None
        };

    let (exported_funcs, exported_data) =
        collect_dso_exports(store, &disc.module, &disc.dylink, &instance);
    let resolved_deps = disc.resolved_deps;
    dyn_state.modules.push(LoadedDso {
        handle,
        path: disc.path,
        soname: disc.soname,
        wasm_bytes: disc.wasm_bytes,
        wasm_budget: disc.wasm_budget,
        module: disc.module,
        target_header: disc.target_header,
        dylink: disc.dylink,
        instance,
        mem_base,
        mem_size,
        table_base,
        table_size,
        global_scope,
        ctors_ran: false,
        ctor_slot,
        deps: Vec::new(),
        tls_base: tls.tls_base,
        tls_size: tls.tls_size,
        tls_align: tls.tls_align,
        init_tls_fn: tls.init_tls_fn,
        apply_global_tls_relocs_fn: tls.apply_global_tls_relocs_fn,
        exported_funcs,
        exported_data,
        func_slots: BTreeMap::new(),
        local_got_mem,
        local_got_func,
    });
    Ok((dso_idx, resolved_deps))
}

struct DsoBaseGlobals<'a> {
    mem: Memory,
    mem_base_g: Global,
    table_base_g: Global,
    is_main_module: bool,
    main_is_in_batch: bool,
    main_exports: &'a BTreeSet<&'a str>,
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_import(
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    local_got_mem: &mut BTreeMap<String, Global>,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    imp: &ImportType<'_>,
    bases: &DsoBaseGlobals<'_>,
    batch_exports: &BTreeMap<String, usize>,
    import_slot: usize,
    pending_trampolines: &mut Vec<PendingGotTrampoline>,
    deferred_host_slots: &mut Vec<usize>,
) -> VmResult<Option<Extern>> {
    let mod_name = imp.module();
    let sym_name = imp.name();
    match imp.ty() {
        ExternType::Memory(_) => Ok(Some(Extern::Memory(bases.mem))),
        ExternType::Table(_) => Ok(Some(Extern::Table(dyn_state.indirect_table))),
        ExternType::Tag(tag_ty) => {
            let tag = if let Some(&existing) = dyn_state.tags.get(sym_name) {
                existing
            } else {
                let created = Tag::new(&mut *store, &tag_ty).map_err(classify_resource_error)?;
                dyn_state.tags.insert(sym_name.to_string(), created);
                created
            };
            Ok(Some(Extern::Tag(tag)))
        }
        ExternType::Global(gty) => resolve_dso_global_import(
            store,
            dyn_state,
            local_got_mem,
            local_got_func,
            global_scope,
            mod_name,
            sym_name,
            gty,
            bases,
        )
        .map(Some),
        ExternType::Func(fty) => resolve_dso_func_import(
            store,
            dyn_state,
            local_got_func,
            global_scope,
            imp,
            fty,
            bases,
            batch_exports,
            import_slot,
            pending_trampolines,
            deferred_host_slots,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_global_import(
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    local_got_mem: &mut BTreeMap<String, Global>,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    mod_name: &str,
    sym_name: &str,
    gty: GlobalType,
    bases: &DsoBaseGlobals<'_>,
) -> VmResult<Extern> {
    if mod_name == "env" && sym_name == "__stack_pointer" {
        Ok(Extern::Global(dyn_state.stack_pointer))
    } else if mod_name == "submilli" && sym_name == "__kernel_block" {
        Ok(Extern::Global(dyn_state.kernel_block_ptr))
    } else if mod_name == "env" && sym_name == "__memory_base" {
        Ok(Extern::Global(bases.mem_base_g))
    } else if mod_name == "env" && sym_name == "__table_base" {
        Ok(Extern::Global(bases.table_base_g))
    } else if mod_name == "GOT.mem" {
        let map = if global_scope {
            &mut dyn_state.got_mem
        } else {
            local_got_mem
        };
        Ok(Extern::Global(get_or_insert_got_global(
            store, map, sym_name,
        )?))
    } else if mod_name == "GOT.func" {
        let map = if global_scope {
            &mut dyn_state.got_func
        } else {
            local_got_func
        };
        Ok(Extern::Global(get_or_insert_got_global(
            store, map, sym_name,
        )?))
    } else {
        let zero_val = match gty.content() {
            ValType::I32 => Val::I32(0),
            ValType::I64 => Val::I64(0),
            _ => {
                return Err(GuestFault::enoexec(format!(
                    "Unsupported global import {mod_name}.{sym_name}"
                ))
                .into());
            }
        };
        let fallback = Global::new(&mut *store, gty, zero_val).map_err(classify_resource_error)?;
        Ok(Extern::Global(fallback))
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_func_import(
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    imp: &ImportType<'_>,
    fty: FuncType,
    bases: &DsoBaseGlobals<'_>,
    batch_exports: &BTreeMap<String, usize>,
    import_slot: usize,
    pending_trampolines: &mut Vec<PendingGotTrampoline>,
    deferred_host_slots: &mut Vec<usize>,
) -> VmResult<Option<Extern>> {
    let (mod_name, sym_name) = (imp.module(), imp.name());
    if is_dyncall_import(mod_name, sym_name) || mod_name == LINUX_MODULE {
        deferred_host_slots.push(import_slot);
        return Ok(None);
    }
    let no_remaining_export = batch_exports.get(sym_name).copied().unwrap_or(0) == 0;
    let unique_strong_loaded = bases.main_is_in_batch
        && no_remaining_export
        && dyn_state
            .modules
            .iter()
            .filter(|m| matches!(m.exported_funcs.get(sym_name), Some((_, false))))
            .count()
            == 1;
    let unambiguous_main_bind = bases.is_main_module
        && !bases.main_exports.contains(sym_name)
        && dyn_state
            .modules
            .iter()
            .filter(|m| m.exported_funcs.contains_key(sym_name))
            .count()
            == 1;
    let can_bind_direct = sym_name == EXPORT_SIGNAL_POLL
        || unique_strong_loaded
        || unambiguous_main_bind
        || (!bases.main_is_in_batch && !batch_exports.contains_key(sym_name));
    if can_bind_direct {
        let search =
            if bases.is_main_module || unique_strong_loaded || sym_name == EXPORT_SIGNAL_POLL {
                let all_prev: Vec<usize> = (0..dyn_state.modules.len()).collect();
                dyn_state.resolve_func_in_order(sym_name, &all_prev)
            } else {
                dyn_state.resolve_func_in_order(sym_name, &dyn_state.global_order)
            };
        if let Some((_, existing_func)) = search {
            if func_types_equal(&existing_func.ty(&*store), &fty) {
                return Ok(Some(Extern::Func(existing_func)));
            }
        }
    }

    let got_map = if global_scope {
        &mut dyn_state.got_func
    } else {
        local_got_func
    };
    let got_g = get_or_insert_got_global(store, got_map, sym_name)?;
    pending_trampolines.push(PendingGotTrampoline {
        import_slot,
        fty,
        got_g,
    });
    Ok(None)
}
