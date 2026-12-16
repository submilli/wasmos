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
    is_synthetic_linker_export, make_got_func_trampoline, patch_got_globals_and_apply_relocs,
    wire_deps_and_build_search_order,
};
use super::topo::DiscoveredDso;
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
    let batch_exported_names = collect_batch_export_names(&batch);

    if cfg.strict_now {
        validate_strict_now(linker, store, dyn_state, &batch, &batch_exported_names)?;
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
            &batch_exported_names,
            cur_thread_tls_bases,
        )
        .await?;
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

fn collect_batch_export_names(batch: &[DsoBatchItem]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for item in batch {
        for exp in item.disc.module.exports() {
            if !is_synthetic_linker_export(exp.name()) {
                names.insert(exp.name().to_string());
            }
        }
    }
    names
}

fn validate_strict_now(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    dyn_state: &DynamicProcessVm,
    batch: &[DsoBatchItem],
    batch_exported_names: &BTreeSet<String>,
) -> Result<(), GuestFault> {
    let mut reachable_existing: BTreeSet<usize> = dyn_state.global_order.iter().copied().collect();
    for item in batch {
        for (dep_path, dep_so) in &item.disc.resolved_deps {
            if let Some(found) = dyn_state.find_loaded(dep_path, dep_so) {
                for trans_idx in dyn_state.build_local_search_order(found) {
                    reachable_existing.insert(trans_idx);
                }
            }
        }
    }

    for item in batch {
        for imp in item.disc.module.imports() {
            let m = imp.module();
            let s = imp.name();
            if item.disc.dylink.is_weak_import(m, s) {
                continue;
            }
            if m == "GOT.mem" {
                let in_batch = batch_exported_names.contains(s);
                let in_existing = reachable_existing.iter().any(|&i| {
                    dyn_state.modules.get(i).is_some_and(|d| {
                        d.exported_data.contains_key(s) || d.exported_funcs.contains_key(s)
                    })
                });
                if !in_batch && !in_existing {
                    return Err(GuestFault::enoexec(format!(
                        "Error relocating {}: {}: symbol not found",
                        item.disc.path, s
                    )));
                }
            } else if (m == "GOT.func" || (m == "env" && matches!(imp.ty(), ExternType::Func(_))))
                && linker
                    .try_get_by_import(&mut *store, &imp)
                    .ok()
                    .flatten()
                    .is_none()
            {
                let in_batch = batch_exported_names.contains(s);
                let in_existing = reachable_existing.iter().any(|&i| {
                    dyn_state
                        .modules
                        .get(i)
                        .is_some_and(|d| d.exported_funcs.contains_key(s))
                });
                if !in_batch && !in_existing {
                    return Err(GuestFault::enoexec(format!(
                        "Error relocating {}: {}: symbol not found",
                        item.disc.path, s
                    )));
                }
            }
        }
    }
    Ok(())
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

async fn instantiate_batch_item(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    item: DsoBatchItem,
    cfg: &BatchLinkConfig,
    batch_exported_names: &BTreeSet<String>,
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
    let mut local_got_mem = BTreeMap::new();
    let mut local_got_func = BTreeMap::new();
    let mut imports = Vec::with_capacity(disc.module.imports().len());
    for imp in disc.module.imports() {
        let ext = resolve_dso_import(
            linker,
            store,
            dyn_state,
            &mut local_got_mem,
            &mut local_got_func,
            global_scope,
            &imp,
            &DsoBaseGlobals {
                mem: cfg.mem,
                mem_base_g,
                table_base_g,
                is_main_module,
                main_is_in_batch: cfg.main_is_in_batch,
                main_exports: &main_exports,
                gates: GateModule::loaded(disc.target_header.flags),
            },
            batch_exported_names,
        )?;
        imports.push(ext);
    }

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
    /// What the module's gates are bound with: whether it has `DYNCALL_MAY_FORK`.
    gates: GateModule,
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_import(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    local_got_mem: &mut BTreeMap<String, Global>,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    imp: &ImportType<'_>,
    bases: &DsoBaseGlobals<'_>,
    batch_exported_names: &BTreeSet<String>,
) -> VmResult<Extern> {
    let mod_name = imp.module();
    let sym_name = imp.name();
    match imp.ty() {
        ExternType::Memory(_) => Ok(Extern::Memory(bases.mem)),
        ExternType::Table(_) => Ok(Extern::Table(dyn_state.indirect_table)),
        ExternType::Tag(tag_ty) => {
            let tag = if let Some(&existing) = dyn_state.tags.get(sym_name) {
                existing
            } else {
                let created = Tag::new(&mut *store, &tag_ty).map_err(classify_resource_error)?;
                dyn_state.tags.insert(sym_name.to_string(), created);
                created
            };
            Ok(Extern::Tag(tag))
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
        ),
        ExternType::Func(fty) => resolve_dso_func_import(
            linker,
            store,
            dyn_state,
            local_got_func,
            global_scope,
            imp,
            fty,
            bases,
            batch_exported_names,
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
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    dyn_state: &mut DynamicProcessVm,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    imp: &ImportType<'_>,
    fty: FuncType,
    bases: &DsoBaseGlobals<'_>,
    batch_exported_names: &BTreeSet<String>,
) -> VmResult<Extern> {
    let (mod_name, sym_name) = (imp.module(), imp.name());
    if is_dyncall_import(mod_name, sym_name) {
        return Ok(Extern::Func(crate::dyncall::bind(&mut *store, fty, Some(dyn_state.indirect_table), bases.gates)));
    }
    if mod_name == LINUX_MODULE {
        return linker
            .try_get_by_import(&mut *store, imp)
            .map_err(classify_resource_error)?
            .ok_or_else(|| {
                GuestFault::enoexec(format!("unknown linux import `{mod_name}.{sym_name}`")).into()
            });
    }
    let unambiguous_main_bind = bases.is_main_module
        && !bases.main_exports.contains(sym_name)
        && dyn_state
            .modules
            .iter()
            .filter(|m| m.exported_funcs.contains_key(sym_name))
            .count()
            == 1;
    let can_bind_direct = sym_name == EXPORT_SIGNAL_POLL
        || unambiguous_main_bind
        || (!bases.main_is_in_batch && !batch_exported_names.contains(sym_name));
    if can_bind_direct {
        let search = if bases.is_main_module || sym_name == EXPORT_SIGNAL_POLL {
            let all_prev: Vec<usize> = (0..dyn_state.modules.len()).collect();
            dyn_state.resolve_func_in_order(sym_name, &all_prev)
        } else {
            dyn_state.resolve_func_in_order(sym_name, &dyn_state.global_order)
        };
        if let Some((_, existing_func)) = search {
            if func_types_equal(&existing_func.ty(&*store), &fty) {
                return Ok(Extern::Func(existing_func));
            }
        }
    }

    let got_map = if global_scope {
        &mut dyn_state.got_func
    } else {
        local_got_func
    };
    let got_g = get_or_insert_got_global(store, got_map, sym_name)?;
    let stub = make_got_func_trampoline(store, fty, got_g, dyn_state.indirect_table, sym_name);
    Ok(Extern::Func(stub))
}
