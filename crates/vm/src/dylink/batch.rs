//! Batch instantiation, `RTLD_NOW` strong-import validation, and linking of `dylink.0` DSOs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use wasmos_abi::syscalls::LINUX_MODULE;
use wasmos_abi::EXPORT_SIGNAL_POLL;
use wasmos_wasm_engine::{Extern, ExternType, FuncType, Global, GlobalType, ImportType, Memory, Tag, Val, ValType};

use super::reloc::{
    collect_dso_exports, extract_dso_tls_exports, func_types_equal, get_or_insert_got_global, grow_table,
    patch_got_globals_and_apply_relocs, wire_deps_and_build_search_order,
};
use super::topo::DiscoveredDso;
use super::trampoline::{Import, bind_imports};
use super::validate::{collect_batch_export_counts, note_instantiated, validate_strict_now};
use crate::dyncall::GateModule;
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_instantiation_error, classify_resource_error};
use crate::linker::Linker;
use crate::loader::is_dyncall_import;
use crate::proc_store::Store;
use crate::process_vm::instantiate_in_store;
use crate::state::{DynamicProcessVm, LoadedDso};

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

pub(super) fn instantiate_and_link_dso_batch(
    linker: &Linker,
    store: &mut Store,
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
        )?;
        if let Some(dso) = dyn_state.modules.get(dso_idx) {
            note_instantiated(&mut batch_exports, dso);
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
    )?;

    Ok(batch_indices)
}

fn reserve_dso_table_and_bases(
    store: &Store,
    dyn_state: &DynamicProcessVm,
    mem_base: u64,
    table_size: u64,
) -> VmResult<(u64, Global, Global)> {
    let table_base = grow_table(store, dyn_state.indirect_table, table_size, None)?;
    // Where a module's data and its functions are is the same for every thread.
    let fixed = GlobalType { content: ValType::I64, mutable: false };
    let mem_base_g = Global::new(store, fixed, Val::I64(mem_base.cast_signed())).map_err(classify_resource_error)?;
    let table_base_g =
        Global::new(store, fixed, Val::I64(table_base.cast_signed())).map_err(classify_resource_error)?;
    Ok((table_base, mem_base_g, table_base_g))
}

fn instantiate_batch_item(
    linker: &Linker,
    store: &mut Store,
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
        reserve_dso_table_and_bases(store, dyn_state, mem_base, table_size)?;

    let is_main_module = handle == 1;
    let main_exports: BTreeSet<String> = if is_main_module {
        disc.module.exports().iter().map(|e| e.name.clone()).collect()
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
            imp,
            &DsoBaseGlobals {
                mem: cfg.mem,
                mem_base_g,
                table_base_g,
                is_main_module,
                main_is_in_batch: cfg.main_is_in_batch,
                main_exports: &main_exports,
                gates: GateModule::loaded(disc.target_header.flags),
            },
            batch_exports,
        )?;
        imports.push(ext);
    }
    // The imports that go through a `GOT.func` entry get their trampolines together.
    let imports = bind_imports(store, imports, dyn_state.indirect_table)?;

    let instance = instantiate_in_store(store, &disc.module, &imports)?;

    // The module's TLS block for the thread that loads it, which the store's own thread
    // stands for here (`thread_ctx`): the other threads get theirs when they next run.
    let tls = extract_dso_tls_exports(store, &instance);
    let mut initial_tbase = tls.tls_base.and_then(|g| store.global(g).ok()?.i64()).unwrap_or(0);
    if tls.tls_size > 0 && initial_tbase == 0 {
        initial_tbase = mem_base.cast_signed();
        if let Some(g) = tls.tls_base {
            store.set_global(g, Val::I64(initial_tbase)).map_err(KernelBug::Engine)?;
        }
        if let Some(init_fn) = tls.init_tls_fn {
            store.call(init_fn, &[Val::I64(initial_tbase)]).map_err(|e| classify_instantiation_error(store, e))?;
        }
    }
    if tls.tls_size > 0 {
        if let Some(reloc_fn) = tls.apply_global_tls_relocs_fn {
            store.call(reloc_fn, &[]).map_err(|e| classify_instantiation_error(store, e))?;
        }
    }
    cur_thread_tls_bases.push(initial_tbase);

    let dso_idx = dyn_state.modules.len();
    let ctor_slot =
        if let Ok(Some(ctor_f)) = instance.func(store, "__wasm_call_ctors") {
            let slot = grow_table(store, dyn_state.indirect_table, 1, Some(ctor_f))?;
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
    main_exports: &'a BTreeSet<String>,
    /// What the module's gates are bound with: whether it has `DYNCALL_MAY_FORK`.
    gates: GateModule,
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_import(
    linker: &Linker,
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    local_got_mem: &mut BTreeMap<String, Global>,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    imp: &ImportType,
    bases: &DsoBaseGlobals<'_>,
    batch_exports: &BTreeMap<String, usize>,
) -> VmResult<Import> {
    let mod_name = imp.module.as_str();
    let sym_name = imp.name.as_str();
    match &imp.ty {
        ExternType::Memory(_) => Ok(Import::Bound(Extern::Memory(bases.mem))),
        ExternType::Table(_) => Ok(Import::Bound(Extern::Table(dyn_state.indirect_table))),
        ExternType::Tag(tag_ty) => {
            let tag = if let Some(&existing) = dyn_state.tags.get(sym_name) {
                existing
            } else {
                let created = Tag::new(store, tag_ty.clone()).map_err(classify_resource_error)?;
                dyn_state.tags.insert(sym_name.to_string(), created);
                created
            };
            Ok(Import::Bound(Extern::Tag(tag)))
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
        .map(Import::Bound),
        ExternType::Func(fty) => resolve_dso_func_import(
            linker,
            store,
            dyn_state,
            local_got_func,
            global_scope,
            imp,
            fty,
            bases,
            batch_exports,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_global_import(
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    local_got_mem: &mut BTreeMap<String, Global>,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    mod_name: &str,
    sym_name: &str,
    gty: &GlobalType,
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
        // The address of a symbol, which for a thread-local one is the thread's own
        // (`thread_ctx`): `GOT_MEM_MODULE` says so to the engine for every module.
        Ok(Extern::Global(get_or_insert_got_global(store, map, sym_name, true)?))
    } else if mod_name == "GOT.func" {
        let map = if global_scope {
            &mut dyn_state.got_func
        } else {
            local_got_func
        };
        Ok(Extern::Global(get_or_insert_got_global(store, map, sym_name, false)?))
    } else {
        let zero_val = match gty.content {
            ValType::I32 => Val::I32(0),
            ValType::I64 => Val::I64(0),
            _ => {
                return Err(GuestFault::enoexec(format!(
                    "Unsupported global import {mod_name}.{sym_name}"
                ))
                .into());
            }
        };
        let fallback = Global::new(store, *gty, zero_val).map_err(classify_resource_error)?;
        Ok(Extern::Global(fallback))
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_dso_func_import(
    linker: &Linker,
    store: &mut Store,
    dyn_state: &mut DynamicProcessVm,
    local_got_func: &mut BTreeMap<String, Global>,
    global_scope: bool,
    imp: &ImportType,
    fty: &FuncType,
    bases: &DsoBaseGlobals<'_>,
    batch_exports: &BTreeMap<String, usize>,
) -> VmResult<Import> {
    let (mod_name, sym_name) = (imp.module.as_str(), imp.name.as_str());
    if is_dyncall_import(mod_name, sym_name) {
        let gate = crate::dyncall::bind(store, fty, Some(dyn_state.indirect_table), bases.gates)?;
        return Ok(Import::Bound(Extern::Func(gate)));
    }
    if mod_name == LINUX_MODULE {
        return linker.try_get_by_import(store, imp).map(Import::Bound).ok_or_else(|| {
            GuestFault::enoexec(format!("unknown linux import `{mod_name}.{sym_name}`")).into()
        });
    }
    // A name one module that is loaded defines strongly, and none that is still to come in
    // this batch: nothing can interpose it, so the import is the function itself.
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
        let search = if bases.is_main_module || unique_strong_loaded || sym_name == EXPORT_SIGNAL_POLL {
            let all_prev: Vec<usize> = (0..dyn_state.modules.len()).collect();
            dyn_state.resolve_func_in_order(sym_name, &all_prev)
        } else {
            dyn_state.resolve_func_in_order(sym_name, &dyn_state.global_order)
        };
        if let Some((_, existing_func)) = search {
            if existing_func.ty(store).is_ok_and(|ty| func_types_equal(&ty, fty)) {
                return Ok(Import::Bound(Extern::Func(existing_func)));
            }
        }
    }

    let got_map = if global_scope {
        &mut dyn_state.got_func
    } else {
        local_got_func
    };
    let got_g = get_or_insert_got_global(store, got_map, sym_name, false)?;
    Ok(Import::Through(fty.clone(), got_g))
}
