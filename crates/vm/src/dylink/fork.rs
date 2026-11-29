//! `fork()` cloning of a `DynamicProcessVm` from `parent_vm.store` into a fresh `child_store`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::EXPORT_SIGNAL_POLL;
use wasmos_abi::syscalls::LINUX_MODULE;
use wasmos_kernel::dylink::DylinkMetadata;
use wasmtime::{
    Extern, ExternType, Func, FuncType, Global, GlobalType, ImportType, Instance, Linker, Memory,
    Module, Mutability, Ref, RefType, Store, Table, TableType, Tag, Val, ValType,
};

use super::reloc::{
    collect_dso_exports, ensure_func_table_slot, extract_dso_tls_exports, func_types_equal,
    get_or_insert_got_global, make_got_func_trampoline,
};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    VmError, VmResult, classify_instantiation_error, classify_resource_error,
};
use crate::loader::{dyncall_stub, is_dyncall_import};
use crate::process_vm::ProcessVm;
use crate::state::{DynamicProcessVm, LoadedDso, StoreData};

struct DsoCloneSpec {
    handle: u64,
    path: String,
    soname: String,
    wasm_bytes: Arc<[u8]>,
    module: Module,
    dylink: DylinkMetadata,
    mem_base: u64,
    mem_size: u64,
    table_base: u64,
    table_size: u64,
    global_scope: bool,
    ctors_ran: bool,
    ctor_slot: Option<u64>,
    deps: Vec<usize>,
    tls_size: u64,
    tls_align: u64,
    func_slots: BTreeMap<String, u64>,
}

struct ParentDynSnapshot {
    table_size: u64,
    global_order: Vec<usize>,
    next_handle: u64,
    ld_library_path: String,
    exe_dir: String,
    dladdr_strings: BTreeMap<String, u64>,
    extra_table_slots: Vec<(u64, usize, String)>,
    got_mem_vals: Vec<(String, i64)>,
    got_func_vals: Vec<(String, i64)>,
    tls_reloc_specs: Vec<(String, usize, u64)>,
    dso_specs: Vec<DsoCloneSpec>,
}

struct ChildForkCtx {
    child_mem: Memory,
    child_sp: Global,
    child_kb: Global,
    child_table: Table,
    child_tags: BTreeMap<String, Tag>,
    child_got_mem: BTreeMap<String, Global>,
    child_got_func: BTreeMap<String, Global>,
    child_modules: Vec<LoadedDso>,
    global_order: Vec<usize>,
}

pub(crate) async fn clone_dynamic_state_for_fork(
    parent_vm: &mut ProcessVm,
    linker: &Linker<StoreData>,
    child_store: &mut Store<StoreData>,
    child_mem: Memory,
    sp_i64: i64,
    kb_addr: u64,
    calling_dso_tls_bases: &[i64],
) -> VmResult<DynamicProcessVm> {
    let snap = snapshot_parent_dyn_state(parent_vm)?;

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
    let child_table = Table::new_async(
        &mut *child_store,
        TableType::new64(RefType::FUNCREF, snap.table_size, None),
        Ref::Func(None),
    )
    .await
    .map_err(classify_resource_error)?;

    let child_got_mem = clone_got_map(child_store, snap.got_mem_vals)?;
    let child_got_func = clone_got_map(child_store, snap.got_func_vals)?;

    let mut ctx = ChildForkCtx {
        child_mem,
        child_sp,
        child_kb,
        child_table,
        child_tags: BTreeMap::new(),
        child_got_mem,
        child_got_func,
        child_modules: Vec::with_capacity(snap.dso_specs.len()),
        global_order: snap.global_order,
    };

    for (idx, spec) in snap.dso_specs.into_iter().enumerate() {
        let saved_tbase = calling_dso_tls_bases.get(idx).copied().unwrap_or(0);
        instantiate_forked_dso(linker, child_store, &mut ctx, spec, saved_tbase).await?;
    }

    // Replay every dynamic `ctor` / `GOT.func` / `dlsym` table slot into `child_table`.
    for &(slot, dso_idx, ref exp_name) in &snap.extra_table_slots {
        if let Some(cm) = ctx.child_modules.get(dso_idx) {
            if let Some(Extern::Func(f)) = cm.instance.get_export(&mut *child_store, exp_name) {
                ctx.child_table
                    .set(&mut *child_store, slot, Ref::Func(Some(f)))
                    .map_err(KernelBug::Engine)?;
            }
        }
    }

    let mut child_tls_relocs = Vec::new();
    for (k, dso_idx, off) in snap.tls_reloc_specs {
        if let Some(&cg) = ctx.child_got_mem.get(&k) {
            child_tls_relocs.push((k, cg, dso_idx, off));
        }
    }

    let mut child_dyn = DynamicProcessVm {
        stack_pointer: ctx.child_sp,
        kernel_block_ptr: ctx.child_kb,
        indirect_table: ctx.child_table,
        tags: ctx.child_tags,
        modules: ctx.child_modules,
        global_order: ctx.global_order,
        next_handle: snap.next_handle,
        ld_library_path: snap.ld_library_path,
        exe_dir: snap.exe_dir,
        got_mem: ctx.child_got_mem,
        got_func: ctx.child_got_func,
        tls_got_relocs: child_tls_relocs,
        dladdr_strings: snap.dladdr_strings,
        extra_table_slots: snap.extra_table_slots,
    };

    resolve_unresolved_got_funcs(child_store, &mut child_dyn).await?;
    Ok(child_dyn)
}

fn snapshot_parent_dyn_state(parent_vm: &mut ProcessVm) -> Result<ParentDynSnapshot, KernelBug> {
    let ProcessVm {
        store: parent_store,
        dyn_state,
        ..
    } = parent_vm;
    let ds = dyn_state
        .as_ref()
        .ok_or(KernelBug::Invariant("missing parent dyn_state on fork"))?;
    let table_size = ds.indirect_table.size(&*parent_store);
    let got_mem_vals = ds
        .got_mem
        .iter()
        .map(|(k, &g)| (k.clone(), g.get(&mut *parent_store).i64().unwrap_or(0)))
        .collect();
    let got_func_vals = ds
        .got_func
        .iter()
        .map(|(k, &g)| (k.clone(), g.get(&mut *parent_store).i64().unwrap_or(0)))
        .collect();
    let tls_reloc_specs = ds
        .tls_got_relocs
        .iter()
        .map(|(k, _, idx, off)| (k.clone(), *idx, *off))
        .collect();
    let dso_specs = ds
        .modules
        .iter()
        .map(|m| DsoCloneSpec {
            handle: m.handle,
            path: m.path.clone(),
            soname: m.soname.clone(),
            wasm_bytes: Arc::clone(&m.wasm_bytes),
            module: m.module.clone(),
            dylink: m.dylink.clone(),
            mem_base: m.mem_base,
            mem_size: m.mem_size,
            table_base: m.table_base,
            table_size: m.table_size,
            global_scope: m.global_scope,
            ctors_ran: m.ctors_ran,
            ctor_slot: m.ctor_slot,
            deps: m.deps.clone(),
            tls_size: m.tls_size,
            tls_align: m.tls_align,
            func_slots: m.func_slots.clone(),
        })
        .collect();

    Ok(ParentDynSnapshot {
        table_size,
        global_order: ds.global_order.clone(),
        next_handle: ds.next_handle,
        ld_library_path: ds.ld_library_path.clone(),
        exe_dir: ds.exe_dir.clone(),
        dladdr_strings: ds.dladdr_strings.clone(),
        extra_table_slots: ds.extra_table_slots.clone(),
        got_mem_vals,
        got_func_vals,
        tls_reloc_specs,
        dso_specs,
    })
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
    ctx: &mut ChildForkCtx,
    spec: DsoCloneSpec,
    saved_tbase: i64,
) -> VmResult<()> {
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

    let mut imports = Vec::with_capacity(spec.module.imports().len());
    for imp in spec.module.imports() {
        let ext = resolve_fork_import(
            linker,
            store,
            ctx,
            &imp,
            (mem_base_g, table_base_g, spec.handle),
        )?;
        imports.push(ext);
    }

    let instance = Instance::new_async(&mut *store, &spec.module, &imports)
        .await
        .map_err(|e| classify_instantiation_error(store, e))?;
    let tls = extract_dso_tls_exports(store, &instance);
    if let Some(g) = tls.tls_base {
        g.set(&mut *store, Val::I64(saved_tbase))
            .map_err(KernelBug::Engine)?;
        if let Some(reloc_fn) = &tls.apply_global_tls_relocs_fn {
            reloc_fn
                .call_async(&mut *store, ())
                .await
                .map_err(|e| classify_instantiation_error(store, e))?;
        }
    }

    let (exported_funcs, exported_data) =
        collect_dso_exports(store, &spec.module, &spec.dylink, &instance);
    ctx.child_modules.push(LoadedDso {
        handle: spec.handle,
        path: spec.path,
        soname: spec.soname,
        wasm_bytes: spec.wasm_bytes,
        module: spec.module,
        dylink: spec.dylink,
        instance,
        mem_base: spec.mem_base,
        mem_size: spec.mem_size,
        table_base: spec.table_base,
        table_size: spec.table_size,
        global_scope: spec.global_scope,
        ctors_ran: spec.ctors_ran,
        ctor_slot: spec.ctor_slot,
        deps: spec.deps,
        tls_base: tls.tls_base,
        tls_size: spec.tls_size,
        tls_align: spec.tls_align,
        init_tls_fn: tls.init_tls_fn,
        apply_global_tls_relocs_fn: tls.apply_global_tls_relocs_fn,
        exported_funcs,
        exported_data,
        func_slots: spec.func_slots,
    });
    Ok(())
}

fn resolve_fork_import(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    ctx: &mut ChildForkCtx,
    imp: &ImportType<'_>,
    (mem_base_g, table_base_g, handle): (Global, Global, u64),
) -> VmResult<Extern> {
    let mod_name = imp.module();
    let sym_name = imp.name();
    match imp.ty() {
        ExternType::Memory(_) => Ok(Extern::Memory(ctx.child_mem)),
        ExternType::Table(_) => Ok(Extern::Table(ctx.child_table)),
        ExternType::Tag(tag_ty) => {
            let tag = if let Some(&existing) = ctx.child_tags.get(sym_name) {
                existing
            } else {
                let created = Tag::new(&mut *store, &tag_ty).map_err(classify_resource_error)?;
                ctx.child_tags.insert(sym_name.to_string(), created);
                created
            };
            Ok(Extern::Tag(tag))
        }
        ExternType::Global(gty) => {
            if mod_name == "env" && sym_name == "__stack_pointer" {
                Ok(Extern::Global(ctx.child_sp))
            } else if mod_name == "submilli" && sym_name == "__kernel_block" {
                Ok(Extern::Global(ctx.child_kb))
            } else if mod_name == "env" && sym_name == "__memory_base" {
                Ok(Extern::Global(mem_base_g))
            } else if mod_name == "env" && sym_name == "__table_base" {
                Ok(Extern::Global(table_base_g))
            } else if mod_name == "GOT.mem" {
                Ok(Extern::Global(get_or_insert_got_global(
                    store,
                    &mut ctx.child_got_mem,
                    sym_name,
                )?))
            } else if mod_name == "GOT.func" {
                Ok(Extern::Global(get_or_insert_got_global(
                    store,
                    &mut ctx.child_got_func,
                    sym_name,
                )?))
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
                Ok(Extern::Global(g))
            }
        }
        ExternType::Func(fty) => {
            if is_dyncall_import(mod_name, sym_name) {
                return Ok(Extern::Func(dyncall_stub(&mut *store, fty)));
            }
            if mod_name == LINUX_MODULE {
                if let Some(host_ext) = linker
                    .try_get_by_import(&mut *store, imp)
                    .map_err(classify_resource_error)?
                {
                    return Ok(host_ext);
                }
            }
            if let Some(f) = find_direct_child_func(store, ctx, sym_name, &fty, handle) {
                return Ok(Extern::Func(f));
            }
            let got_g = get_or_insert_got_global(store, &mut ctx.child_got_func, sym_name)?;
            let stub = make_got_func_trampoline(store, fty, got_g, ctx.child_table, sym_name);
            Ok(Extern::Func(stub))
        }
    }
}

fn find_direct_child_func(
    store: &Store<StoreData>,
    ctx: &ChildForkCtx,
    sym_name: &str,
    fty: &FuncType,
    handle: u64,
) -> Option<Func> {
    let main_ready = sym_name == EXPORT_SIGNAL_POLL
        || handle == 1
        || ctx.child_modules.iter().any(|m| m.handle == 1);
    if !main_ready {
        return None;
    }

    let mut direct_hit: Option<Func> = None;
    for &g_idx in &ctx.global_order {
        if let Some(cm) = ctx.child_modules.get(g_idx) {
            if let Some(&(f, is_weak)) = cm.exported_funcs.get(sym_name) {
                if !is_weak && func_types_equal(&f.ty(store), fty) {
                    return Some(f);
                }
                if direct_hit.is_none() && func_types_equal(&f.ty(store), fty) {
                    direct_hit = Some(f);
                }
            }
        }
    }
    if direct_hit.is_none() && (handle == 1 || sym_name == EXPORT_SIGNAL_POLL) {
        for cm in &ctx.child_modules {
            if let Some(&(f, is_weak)) = cm.exported_funcs.get(sym_name) {
                if !is_weak && func_types_equal(&f.ty(store), fty) {
                    return Some(f);
                }
                if direct_hit.is_none() && func_types_equal(&f.ty(store), fty) {
                    direct_hit = Some(f);
                }
            }
        }
    }
    direct_hit
}

async fn resolve_unresolved_got_funcs(
    store: &mut Store<StoreData>,
    child_dyn: &mut DynamicProcessVm,
) -> VmResult<()> {
    let mut full_order = child_dyn.global_order.clone();
    for i in (0..child_dyn.modules.len()).rev() {
        if !full_order.contains(&i) {
            full_order.push(i);
        }
    }
    let unresolved_funcs: Vec<(String, Global)> = child_dyn
        .got_func
        .iter()
        .filter_map(|(k, &g)| (g.get(&mut *store).i64() == Some(0)).then_some((k.clone(), g)))
        .collect();
    for (sym_name, got_g) in unresolved_funcs {
        if let Some((def_idx, func)) = child_dyn.resolve_func_in_order(&sym_name, &full_order) {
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
                Err(VmError::Guest(_)) => {}
            }
        }
    }
    Ok(())
}
