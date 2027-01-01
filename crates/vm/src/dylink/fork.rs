//! `fork()` reconstruction of a `DynamicProcessVm` inside a fresh `child_store`
//! (`docs/abi.md` §8, §13; `docs/arch.md` §3.3, §3.4, §7.1; `docs/arch-plan.md` M1-09).
//!
//! Child DSO instantiation (`instantiate_dynamic_child_for_fork`) runs **before** the parent's
//! live memory pages are copied into `child_mem`, and [`finalize_dynamic_child_tls`] runs
//! **after**, so the data that PIE/shared-library modules copy into place from their start
//! functions never clobbers runtime `.data` mutations or `__wasm_apply_data_relocs` pointer
//! relocations.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use wasmos_abi::syscalls::LINUX_MODULE;
use wasmtime::{
    Extern, ExternType, Global, GlobalType, ImportType, Linker, Memory, Mutability, Ref, RefType,
    Store, Table, TableType, Tag, Val, ValType,
};

pub(crate) use super::fork_snap::{
    ParentDynSnapshot, page_overlaps_dso_data, snapshot_parent_dyn_state,
};
use super::fork_snap::{DsoCloneSpec, build_spec_search_order, resolve_spec_winner};
use super::reloc::{
    collect_dso_exports, ensure_func_table_slot, extract_dso_tls_exports, func_types_equal,
    get_or_insert_got_global,
};
use super::trampoline::{
    PendingGotTrampoline, finish_imports, materialize_got_trampolines,
    resolve_deferred_host_imports,
};
use crate::dyncall::GateModule;
use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    VmError, VmResult, classify_instantiation_error, classify_resource_error,
    classify_store_resource_error,
};
use crate::loader::is_dyncall_import;
use crate::process_vm::instantiate_in_store;
use crate::state::{DynamicProcessVm, LoadedDso, StoreData};

struct ChildForkCtx<'a> {
    dso_specs: &'a [DsoCloneSpec],
    parent_got_func_keys: BTreeSet<String>,
    deferred_got_funcs: Vec<(Option<usize>, String, Vec<usize>)>,
    child_mem: Memory,
    child_sp: Global,
    child_kb: Global,
    child_table: Table,
    child_tags: BTreeMap<String, Tag>,
    child_got_mem: BTreeMap<String, Global>,
    child_got_func: BTreeMap<String, Global>,
    child_linux_funcs: BTreeMap<String, wasmtime::Func>,
    child_modules: Vec<LoadedDso>,
    global_order: &'a [usize],
}

/// Instantiates every loaded DSO from `snap` into `child_store` and rebuilds `child_table` and GOT
/// globals before the parent's live memory is copied over `child_mem`.
pub(crate) async fn instantiate_dynamic_child_for_fork(
    linker: &Linker<StoreData>,
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    snap: ParentDynSnapshot,
    sp_i64: i64,
    kb_addr: u64,
) -> VmResult<DynamicProcessVm> {
    let child_sp = Global::new(
        &mut *child_store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(sp_i64),
    )
    .map_err(classify_resource_error)?;
    let child_kb = Global::new(
        &mut *child_store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;
    let child_table = Table::new(
        &mut *child_store,
        TableType::new64(RefType::FUNCREF, snap.table_size, None),
        Ref::Func(None),
    )
    .map_err(|e| classify_store_resource_error(child_store, e))?;

    let parent_got_func_keys: BTreeSet<String> =
        snap.got_func_vals.iter().map(|(k, _)| k.clone()).collect();
    let child_got_mem = clone_got_map(child_store, snap.got_mem_vals)?;
    let child_got_func = clone_got_map(child_store, snap.got_func_vals)?;

    let (child_modules, child_tags, child_got_mem, child_got_func, child_linux_funcs, deferred) = {
        let mut ctx = ChildForkCtx {
            dso_specs: &snap.dso_specs,
            parent_got_func_keys,
            deferred_got_funcs: Vec::new(),
            child_mem,
            child_sp,
            child_kb,
            child_table,
            child_tags: BTreeMap::new(),
            child_got_mem,
            child_got_func,
            child_linux_funcs: BTreeMap::new(),
            child_modules: Vec::with_capacity(snap.dso_specs.len()),
            global_order: &snap.global_order,
        };
        for idx in 0..snap.dso_specs.len() {
            instantiate_forked_dso(linker, child_store, &mut ctx, idx).await?;
        }
        (
            ctx.child_modules,
            ctx.child_tags,
            ctx.child_got_mem,
            ctx.child_got_func,
            ctx.child_linux_funcs,
            ctx.deferred_got_funcs,
        )
    };

    for &(slot, dso_idx, ref exp_name) in &snap.extra_table_slots {
        let cm = child_modules
            .get(dso_idx)
            .ok_or(KernelBug::Invariant("fork extra_table_slot DSO index out of bounds"))?;
        let resolved_fn = cm
            .exported_funcs
            .get(exp_name)
            .map(|&(f, _)| f)
            .or_else(|| match cm.instance.get_export(&mut *child_store, exp_name) {
                Some(Extern::Func(f)) => Some(f),
                _ => None,
            });
        let Some(f) = resolved_fn else {
            return Err(KernelBug::Invariant("fork extra_table_slot missing DSO export").into());
        };
        child_table
            .set(&mut *child_store, slot, Ref::Func(Some(f)))
            .map_err(KernelBug::Engine)?;
    }

    let mut child_tls_relocs = Vec::with_capacity(snap.tls_reloc_specs.len());
    for (owner, k, dso_idx, off) in snap.tls_reloc_specs {
        let got_g = match owner {
            None => child_got_mem.get(&k).copied(),
            Some(owner_idx) => child_modules
                .get(owner_idx)
                .and_then(|m| m.local_got_mem.get(&k).copied()),
        };
        if let Some(cg) = got_g {
            child_tls_relocs.push((owner, k, cg, dso_idx, off));
        }
    }

    let mut child_dyn = DynamicProcessVm {
        stack_pointer: child_sp,
        kernel_block_ptr: child_kb,
        indirect_table: child_table,
        tags: child_tags,
        modules: child_modules,
        global_order: snap.global_order,
        next_handle: snap.next_handle,
        ld_library_path: snap.ld_library_path,
        exe_dir: snap.exe_dir,
        got_mem: child_got_mem,
        got_func: child_got_func,
        linux_funcs: child_linux_funcs,
        tls_got_relocs: child_tls_relocs,
        dladdr_strings: snap.dladdr_strings,
        extra_table_slots: snap.extra_table_slots,
    };

    resolve_deferred_got_funcs(child_store, &mut child_dyn, deferred).await?;
    Ok(child_dyn)
}

/// Restores the calling thread's per-DSO `__tls_base` globals and applies global TLS relocations
/// in `child_store` **after** `parent_vm.memory` has been copied into `child_mem`.
pub(crate) async fn finalize_dynamic_child_tls(
    child_store: &mut Store<StoreData>,
    child_dyn: &DynamicProcessVm,
    calling_dso_tls_bases: &[i64],
) -> VmResult<()> {
    for (idx, dso) in child_dyn.modules.iter().enumerate() {
        let Some(g) = dso.tls_base else {
            continue;
        };
        let saved_tbase = calling_dso_tls_bases.get(idx).copied().unwrap_or(0);
        g.set(&mut *child_store, Val::I64(saved_tbase))
            .map_err(KernelBug::Engine)?;
        if let Some(reloc_fn) = &dso.apply_global_tls_relocs_fn {
            reloc_fn
                .call_async(&mut *child_store, ())
                .await
                .map_err(|e| classify_instantiation_error(child_store, e))?;
        }
    }
    Ok(())
}

fn clone_got_map(
    child_store: &mut Store<StoreData>,
    vals: Vec<(String, i64)>,
) -> VmResult<BTreeMap<String, Global>> {
    let mut out = BTreeMap::new();
    for (k, val) in vals {
        let cg = Global::new(
            &mut *child_store,
            GlobalType::new(ValType::I64, Mutability::Var),
            Val::I64(val),
        )
        .map_err(classify_resource_error)?;
        out.insert(k, cg);
    }
    Ok(out)
}

async fn instantiate_forked_dso(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    ctx: &mut ChildForkCtx<'_>,
    dso_idx: usize,
) -> VmResult<()> {
    let spec = ctx
        .dso_specs
        .get(dso_idx)
        .ok_or(KernelBug::Invariant("fork DSO index out of bounds"))?;
    let mem_base_g = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Const),
        Val::I64(i64::from_ne_bytes(spec.mem_base.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;
    let table_base_g = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Const),
        Val::I64(i64::from_ne_bytes(spec.table_base.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;

    let use_local_got = !spec.global_scope
        || !spec.local_got_mem_vals.is_empty()
        || !spec.local_got_func_vals.is_empty();
    let mut local_got_mem = clone_got_map(store, spec.local_got_mem_vals.clone())?;
    let mut local_got_func = clone_got_map(store, spec.local_got_func_vals.clone())?;
    let parent_local_func_keys: BTreeSet<String> = local_got_func.keys().cloned().collect();

    let module = spec.module.clone();
    let mut imports: Vec<Option<Extern>> = Vec::with_capacity(module.imports().len());
    let mut pending_trampolines = Vec::new();
    let mut deferred_host_slots: Vec<usize> = Vec::new();
    for imp in module.imports() {
        let ext = resolve_fork_import(
            store,
            ctx,
            &mut local_got_mem,
            &mut local_got_func,
            &parent_local_func_keys,
            use_local_got,
            &imp,
            (dso_idx, mem_base_g, table_base_g),
            imports.len(),
            &mut pending_trampolines,
            &mut deferred_host_slots,
        )?;
        imports.push(ext);
    }
    materialize_got_trampolines(store, &mut imports, pending_trampolines, ctx.child_table).await?;
    let flags = ctx.dso_specs.get(dso_idx).map_or(0, |s| s.target_header.flags);
    resolve_deferred_host_imports(
        linker,
        store,
        &module,
        ctx.child_table,
        GateModule::loaded(flags),
        &mut ctx.child_linux_funcs,
        &deferred_host_slots,
        &mut imports,
    )?;
    let imports = finish_imports(&mut imports)?;

    let instance = instantiate_in_store(store, &module, &imports).await?;
    let tls = extract_dso_tls_exports(store, &instance);
    let spec = ctx
        .dso_specs
        .get(dso_idx)
        .ok_or(KernelBug::Invariant("fork DSO index out of bounds"))?;
    let (exported_funcs, exported_data) =
        collect_dso_exports(store, &module, &spec.dylink, &instance);
    ctx.child_modules.push(LoadedDso {
        handle: spec.handle,
        path: spec.path.clone(),
        soname: spec.soname.clone(),
        wasm_bytes: Arc::clone(&spec.wasm_bytes),
        wasm_budget: spec.wasm_budget.clone(),
        module,
        target_header: spec.target_header,
        dylink: spec.dylink.clone(),
        instance,
        mem_base: spec.mem_base,
        mem_size: spec.mem_size,
        table_base: spec.table_base,
        table_size: spec.table_size,
        global_scope: spec.global_scope,
        ctors_ran: spec.ctors_ran,
        ctor_slot: spec.ctor_slot,
        deps: spec.deps.clone(),
        tls_base: tls.tls_base,
        tls_size: spec.tls_size,
        tls_align: spec.tls_align,
        init_tls_fn: tls.init_tls_fn,
        apply_global_tls_relocs_fn: tls.apply_global_tls_relocs_fn,
        exported_funcs,
        exported_data,
        func_slots: spec.func_slots.clone(),
        local_got_mem,
        local_got_func,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resolve_fork_import(
    store: &mut Store<StoreData>,
    ctx: &mut ChildForkCtx<'_>,
    local_got_mem: &mut BTreeMap<String, Global>,
    local_got_func: &mut BTreeMap<String, Global>,
    parent_local_func_keys: &BTreeSet<String>,
    use_local_got: bool,
    imp: &ImportType<'_>,
    (dso_idx, mem_base_g, table_base_g): (usize, Global, Global),
    import_slot: usize,
    pending_trampolines: &mut Vec<PendingGotTrampoline>,
    deferred_host_slots: &mut Vec<usize>,
) -> VmResult<Option<Extern>> {
    let mod_name = imp.module();
    let sym_name = imp.name();
    match imp.ty() {
        ExternType::Memory(_) => Ok(Some(Extern::Memory(ctx.child_mem))),
        ExternType::Table(_) => Ok(Some(Extern::Table(ctx.child_table))),
        ExternType::Tag(tag_ty) => {
            let tag = if let Some(&existing) = ctx.child_tags.get(sym_name) {
                existing
            } else {
                let created = Tag::new(&mut *store, &tag_ty).map_err(classify_resource_error)?;
                ctx.child_tags.insert(sym_name.to_string(), created);
                created
            };
            Ok(Some(Extern::Tag(tag)))
        }
        ExternType::Global(gty) => {
            if mod_name == "env" && sym_name == "__stack_pointer" {
                Ok(Some(Extern::Global(ctx.child_sp)))
            } else if mod_name == "submilli" && sym_name == "__kernel_block" {
                Ok(Some(Extern::Global(ctx.child_kb)))
            } else if mod_name == "env" && sym_name == "__memory_base" {
                Ok(Some(Extern::Global(mem_base_g)))
            } else if mod_name == "env" && sym_name == "__table_base" {
                Ok(Some(Extern::Global(table_base_g)))
            } else if mod_name == "GOT.mem" {
                let map = if use_local_got {
                    local_got_mem
                } else {
                    &mut ctx.child_got_mem
                };
                Ok(Some(Extern::Global(get_or_insert_got_global(
                    store, map, sym_name,
                )?)))
            } else if mod_name == "GOT.func" {
                let map = if use_local_got {
                    local_got_func
                } else {
                    &mut ctx.child_got_func
                };
                Ok(Some(Extern::Global(get_or_insert_got_global(
                    store, map, sym_name,
                )?)))
            } else {
                let zv = match gty.content() {
                    ValType::I32 => Val::I32(0),
                    ValType::I64 => Val::I64(0),
                    _ => {
                        return Err(GuestFault::enoexec(format!(
                            "Unsupported global import {mod_name}.{sym_name}"
                        ))
                        .into());
                    }
                };
                let g = Global::new(&mut *store, gty, zv).map_err(classify_resource_error)?;
                Ok(Some(Extern::Global(g)))
            }
        }
        ExternType::Func(fty) => {
            if is_dyncall_import(mod_name, sym_name) || mod_name == LINUX_MODULE {
                deferred_host_slots.push(import_slot);
                return Ok(None);
            }
            let search_order =
                build_spec_search_order(ctx.dso_specs, ctx.global_order, dso_idx, sym_name);
            if let Some(def_idx) = resolve_spec_winner(ctx.dso_specs, sym_name, &search_order) {
                if let Some(cm) = ctx.child_modules.get(def_idx) {
                    if let Some(&(f, _)) = cm.exported_funcs.get(sym_name) {
                        if func_types_equal(&f.ty(&*store), &fty) {
                            return Ok(Some(Extern::Func(f)));
                        }
                    }
                }
                let had_parent_key = if use_local_got {
                    parent_local_func_keys.contains(sym_name)
                } else {
                    ctx.parent_got_func_keys.contains(sym_name)
                };
                if !had_parent_key {
                    let owner = use_local_got.then_some(dso_idx);
                    ctx.deferred_got_funcs
                        .push((owner, sym_name.to_string(), search_order));
                }
            }
            let map = if use_local_got {
                local_got_func
            } else {
                &mut ctx.child_got_func
            };
            let got_g = get_or_insert_got_global(store, map, sym_name)?;
            pending_trampolines.push(PendingGotTrampoline {
                import_slot,
                fty,
                got_g,
            });
            Ok(None)
        }
    }
}

async fn resolve_deferred_got_funcs(
    store: &mut Store<StoreData>,
    child_dyn: &mut DynamicProcessVm,
    deferred: Vec<(Option<usize>, String, Vec<usize>)>,
) -> VmResult<()> {
    for (owner, sym_name, search_order) in deferred {
        let got_g = match owner {
            None => child_dyn.got_func.get(&sym_name).copied(),
            Some(owner_idx) => child_dyn
                .modules
                .get(owner_idx)
                .and_then(|m| m.local_got_func.get(&sym_name).copied()),
        };
        let Some(got_g) = got_g else {
            continue;
        };
        if got_g.get(&mut *store).i64() != Some(0) {
            continue;
        }
        if let Some((def_idx, func)) = child_dyn.resolve_func_in_order(&sym_name, &search_order) {
            match ensure_func_table_slot(store, child_dyn, def_idx, &sym_name, func).await {
                Ok(slot) => {
                    got_g
                        .set(
                            &mut *store,
                            Val::I64(i64::from_ne_bytes(slot.to_ne_bytes())),
                        )
                        .map_err(KernelBug::Engine)?;
                }
                Err(VmError::Bug(bug)) => return Err(VmError::Bug(bug)),
                Err(VmError::OomKill(diag)) => return Err(VmError::OomKill(diag)),
                Err(VmError::Guest(_)) => {}
            }
        }
    }
    Ok(())
}
