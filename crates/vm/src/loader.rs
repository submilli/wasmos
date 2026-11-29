//! Static & `dylink.0` binary header validation, Wasm instantiation, and initial stack layout.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::linux::{
    AT_EGID, AT_EUID, AT_GID, AT_HWCAP, AT_NULL, AT_PAGESZ, AT_RANDOM, AT_SECURE, AT_UID,
};
use wasmos_abi::syscalls::{LINUX_MODULE, WasmScalar, lookup_by_import_name};
use wasmos_abi::{
    AT_HWCAP_RV64GC, DYN_BASE, Errno, SUBMILLI_DYNCALL_PREFIX, SUBMILLI_KERNEL_BLOCK_IMPORT,
    SUBMILLI_MEMORY_IMPORT, SUBMILLI_MODULE, TARGET_SECTION_NAME, TargetHeader, kernel_block,
};
use wasmos_kernel::dylink::has_dylink_section;
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::signal::SIGILL;
use wasmtime::{
    Extern, ExternType, Func, FuncType, Global, GlobalType, Instance, Linker, Memory, Module,
    Mutability, Store, Val, ValType,
};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{
    HostTrap, VmResult, classify_instantiation_error, classify_resource_error,
};
use crate::memory::{
    FORK_FRAME_BUF_BYTES, WASM_PAGE_SIZE, allocate_or_reuse_memory, bytes_to_pages,
    init_kernel_block_at, recycle_memory_slot,
};
use crate::os::Os;
use crate::state::{DynamicProcessVm, StoreData, VmState};

pub(crate) const INITIAL_STACK_RESERVE: u64 = 16_384;

pub(crate) struct SpawnedImage {
    pub(crate) memory: Memory,
    pub(crate) instance: Instance,
    pub(crate) tls_base: Option<Global>,
    pub(crate) stack_pointer: Global,
    pub(crate) saved_sp: i64,
    pub(crate) kb_addr: u64,
    pub(crate) dso_tls_bases: Vec<i64>,
    pub(crate) brk_start: u64,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
}

/// Parses and validates the `submilli.target` v2 custom section and rejects modules defining memory.
pub fn extract_target_header(wasm: &[u8]) -> Result<TargetHeader, GuestFault> {
    let enoexec = |msg: &'static str| GuestFault::invalid_binary(Errno::Enoexec, msg);
    if wasm.get(..8).ok_or_else(|| enoexec("truncated Wasm header"))? != b"\0asm\x01\0\0\0" {
        return Err(enoexec("invalid Wasm magic or version"));
    }
    let mut pos = 8_usize;
    let mut header: Option<TargetHeader> = None;
    while let Some(&sec_id) = wasm.get(pos) {
        pos = pos.saturating_add(1);
        let (sec_len_u64, next_pos) = read_uleb128(wasm, pos)?;
        let sec_len = usize::try_from(sec_len_u64).map_err(|_| enoexec("section length overflow"))?;
        let sec_end = next_pos
            .checked_add(sec_len)
            .ok_or_else(|| enoexec("section end overflow"))?;
        if sec_end > wasm.len() {
            return Err(enoexec("truncated Wasm section"));
        }
        if sec_id == 0 {
            let (name_len_u64, name_start) = read_uleb128(wasm, next_pos)?;
            let name_len = usize::try_from(name_len_u64).map_err(|_| enoexec("custom name overflow"))?;
            let name_end = name_start
                .checked_add(name_len)
                .ok_or_else(|| enoexec("custom name end overflow"))?;
            if name_end <= sec_end {
                let name_bytes = wasm
                    .get(name_start..name_end)
                    .ok_or_else(|| enoexec("custom name out of bounds"))?;
                if name_bytes == TARGET_SECTION_NAME.as_bytes() {
                    let payload = wasm
                        .get(name_end..sec_end)
                        .ok_or_else(|| enoexec("target payload out of bounds"))?;
                    let decoded = TargetHeader::decode(payload)
                        .map_err(|e| GuestFault::invalid_binary(e, "invalid submilli.target header"))?;
                    header = Some(decoded);
                }
            }
        } else if sec_id == 5 {
            let (mem_count, _) = read_uleb128(wasm, next_pos)?;
            if mem_count > 0 {
                return Err(enoexec("module defines its own memory instead of importing submilli.memory"));
            }
        }
        pos = sec_end;
    }
    header.ok_or_else(|| enoexec("missing submilli.target custom section"))
}

/// Validates ABI v2 module imports (`submilli.*`, `linux.SYS_*`) and function-table bounds.
pub fn validate_v2_module(wasm: &[u8], module: &Module) -> Result<(), GuestFault> {
    let _ = wasm;
    let enoexec = |msg: &'static str| GuestFault::invalid_binary(Errno::Enoexec, msg);
    for imp in module.imports() {
        let (mod_name, sym_name) = (imp.module(), imp.name());
        match imp.ty() {
            ExternType::Memory(mty) => {
                if !mty.is_64()
                    || mty.is_shared()
                    || (mod_name == SUBMILLI_MODULE && sym_name != SUBMILLI_MEMORY_IMPORT)
                {
                    return Err(enoexec("invalid imported memory type or name"));
                }
            }
            ExternType::Table(tty) => {
                if tty.minimum() >= DYN_BASE
                    || mod_name == SUBMILLI_MODULE
                    || mod_name == LINUX_MODULE
                {
                    return Err(enoexec("invalid imported table bounds or namespace"));
                }
            }
            ExternType::Global(gty) => {
                if mod_name == SUBMILLI_MODULE {
                    if sym_name != SUBMILLI_KERNEL_BLOCK_IMPORT
                        || !matches!(gty.content(), ValType::I64)
                        || gty.mutability() != Mutability::Var
                    {
                        return Err(enoexec("invalid submilli.__kernel_block global import"));
                    }
                } else if mod_name == LINUX_MODULE {
                    return Err(enoexec("unexpected global import from linux module"));
                }
            }
            ExternType::Func(fty) => {
                if mod_name == SUBMILLI_MODULE {
                    if !is_dyncall_import(mod_name, sym_name) {
                        return Err(enoexec("unknown submilli.* function import"));
                    }
                } else if mod_name == LINUX_MODULE {
                    let spec = lookup_by_import_name(sym_name)
                        .ok_or_else(|| enoexec("unknown linux.SYS_* import"))?;
                    let params_ok = fty.params().len() == spec.params.len()
                        && fty.params().zip(spec.params.iter()).all(|(actual, expected)| {
                            matches!(
                                (actual, expected),
                                (ValType::I32, WasmScalar::I32) | (ValType::I64, WasmScalar::I64)
                            )
                        });
                    let results_ok =
                        fty.results().len() == 1 && matches!(fty.results().next(), Some(ValType::I64));
                    if !params_ok || !results_ok {
                        return Err(enoexec("mismatched linux.SYS_* signature"));
                    }
                }
            }
            ExternType::Tag(_) => {
                if mod_name == SUBMILLI_MODULE || mod_name == LINUX_MODULE {
                    return Err(enoexec("unexpected tag import from reserved namespace"));
                }
            }
        }
    }
    for exp in module.exports() {
        if let ExternType::Table(tty) = exp.ty() {
            if tty.minimum() >= DYN_BASE {
                return Err(enoexec("exported function table minimum >= DYN_BASE"));
            }
        }
    }
    Ok(())
}

fn read_uleb128(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), GuestFault> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    loop {
        if shift >= 64 {
            return Err(GuestFault::enoexec("ULEB128 overflow"));
        }
        let &byte = bytes
            .get(pos)
            .ok_or_else(|| GuestFault::enoexec("truncated ULEB128"))?;
        pos = pos.saturating_add(1);
        val |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift = shift.saturating_add(7);
    }
}

pub(crate) fn find_imported_memory_min(module: &Module) -> Result<u64, GuestFault> {
    for imp in module.imports() {
        if imp.module() == SUBMILLI_MODULE && imp.name() == SUBMILLI_MEMORY_IMPORT {
            if let ExternType::Memory(mty) = imp.ty() {
                if !mty.is_64() || mty.is_shared() {
                    return Err(GuestFault::enoexec("submilli.memory must be unshared memory64"));
                }
                return Ok(mty.minimum());
            }
        }
    }
    Err(GuestFault::missing_export("submilli.memory"))
}

fn extract_mut_i64_export(
    store: &mut Store<StoreData>,
    instance: &Instance,
    name: &'static str,
) -> Result<Global, GuestFault> {
    match instance.get_export(&mut *store, name) {
        Some(Extern::Global(g)) => {
            let ty = g.ty(&*store);
            if ty.mutability() == Mutability::Var && matches!(ty.content(), ValType::I64) {
                Ok(g)
            } else {
                Err(GuestFault::enoexec(format!(
                    "exported global `{name}` must be mutable i64"
                )))
            }
        }
        _ => Err(GuestFault::missing_export(name)),
    }
}

pub(crate) fn extract_process_globals(
    store: &mut Store<StoreData>,
    instance: &Instance,
) -> Result<(Global, Global), GuestFault> {
    let tls_base = extract_mut_i64_export(store, instance, "__tls_base")?;
    let stack_pointer = extract_mut_i64_export(store, instance, "__stack_pointer")?;
    Ok((tls_base, stack_pointer))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_initial_stack(
    entropy: &dyn Entropy,
    store: &mut Store<StoreData>,
    mem: Memory,
    stack_pointer: &Global,
    argv: &[&str],
    env: &[&str],
    str_area_base: u64,
) -> VmResult<u64> {
    let efault = || GuestFault::invalid_binary(Errno::Efault, "initial stack write out of bounds");
    let mut str_cursor = str_area_base;
    let mut push_cstr = |s: &str, store: &mut Store<StoreData>| -> Result<u64, GuestFault> {
        let ptr = str_cursor;
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        let off = usize::try_from(ptr).map_err(|_| efault())?;
        mem.write(&mut *store, off, &bytes).map_err(|_| efault())?;
        str_cursor = str_cursor.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        Ok(ptr)
    };

    let mut argv_ptrs = Vec::with_capacity(argv.len());
    for &arg in argv {
        argv_ptrs.push(push_cstr(arg, store)?);
    }
    let mut env_ptrs = Vec::with_capacity(env.len());
    for &var in env {
        env_ptrs.push(push_cstr(var, store)?);
    }

    let random_ptr = str_cursor.saturating_add(15) & !15_u64;
    let mut rand_seed = [0_u8; 16];
    entropy
        .fill_bytes(&mut rand_seed)
        .map_err(|e| KernelBug::Host(format!("entropy provider failed: {e:?}")))?;
    let rand_off = usize::try_from(random_ptr).map_err(|_| efault())?;
    mem.write(&mut *store, rand_off, &rand_seed)
        .map_err(|_| efault())?;
    if str_cursor.saturating_sub(str_area_base) > INITIAL_STACK_RESERVE {
        return Err(GuestFault::invalid_binary(
            Errno::E2big,
            "argv/env strings exceed initial stack reserve",
        )
        .into());
    }

    let mut words: Vec<u64> = Vec::new();
    words.push(u64::try_from(argv_ptrs.len()).unwrap_or(0));
    words.extend_from_slice(&argv_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    for (k, v) in [
        (AT_PAGESZ, WASM_PAGE_SIZE),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_HWCAP, AT_HWCAP_RV64GC),
        (AT_SECURE, 0),
        (AT_RANDOM, random_ptr),
        (AT_NULL, 0),
    ] {
        words.push(k);
        words.push(v);
    }

    let sp_high =
        u64::from_ne_bytes(stack_pointer.get(&mut *store).i64().unwrap_or(0).to_ne_bytes());
    let vec_bytes_len = u64::try_from(words.len()).unwrap_or(0).saturating_mul(8);
    let sp_aligned = sp_high.saturating_sub(vec_bytes_len) & !15_u64;

    let mut raw_vec = Vec::with_capacity(words.len().saturating_mul(8));
    for w in words {
        raw_vec.extend_from_slice(&w.to_le_bytes());
    }
    let sp_off = usize::try_from(sp_aligned).map_err(|_| efault())?;
    mem.write(&mut *store, sp_off, &raw_vec)
        .map_err(|_| efault())?;
    Ok(sp_aligned)
}

/// Stub for `submilli.dyncall_<sig>` (`docs/abi.md` §12.1): terminates the faulting process
/// with `SIGILL` until the M4 RV64 interpreter is attached.
pub(crate) fn dyncall_stub(store: &mut Store<StoreData>, ty: FuncType) -> Func {
    Func::new(store, ty, |_caller, _args, _results| {
        Err(HostTrap::FaultSignal(SIGILL).into())
    })
}

#[must_use]
pub(crate) fn is_dyncall_import(module: &str, name: &str) -> bool {
    module == SUBMILLI_MODULE && name.starts_with(SUBMILLI_DYNCALL_PREFIX)
}

/// Resolves a single static-module import against the shared immutable `linker` and per-process
/// handles (`docs/arch.md` §3.4; `docs/arch-plan.md` M1-07).
fn resolve_static_import(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    imp: &wasmtime::ImportType<'_>,
    memory: Memory,
    kb_global: &mut Option<Global>,
) -> VmResult<Extern> {
    let mod_name = imp.module();
    let sym_name = imp.name();
    match imp.ty() {
        ExternType::Memory(_)
            if mod_name == SUBMILLI_MODULE && sym_name == SUBMILLI_MEMORY_IMPORT =>
        {
            Ok(Extern::Memory(memory))
        }
        ExternType::Global(_)
            if mod_name == SUBMILLI_MODULE && sym_name == SUBMILLI_KERNEL_BLOCK_IMPORT =>
        {
            let g = match *kb_global {
                Some(existing) => existing,
                None => {
                    let created = Global::new(
                        &mut *store,
                        GlobalType::new(ValType::I64, Mutability::Var),
                        Val::I64(0),
                    )
                    .map_err(classify_resource_error)?;
                    *kb_global = Some(created);
                    created
                }
            };
            Ok(Extern::Global(g))
        }
        ExternType::Func(ty) if is_dyncall_import(mod_name, sym_name) => {
            Ok(Extern::Func(dyncall_stub(&mut *store, ty)))
        }
        _ => match linker
            .try_get_by_import(&mut *store, imp)
            .map_err(classify_resource_error)?
        {
            Some(host_ext) => Ok(host_ext),
            None => Err(GuestFault::enoexec(format!(
                "unknown import `{mod_name}.{sym_name}`"
            ))
            .into()),
        },
    }
}

pub(crate) async fn instantiate_with_memory(
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    module: &Module,
    memory: Memory,
) -> VmResult<(Instance, Option<Global>)> {
    let mut kb_global: Option<Global> = None;
    let mut imports = Vec::with_capacity(module.imports().len());
    for imp in module.imports() {
        let ext = resolve_static_import(linker, store, &imp, memory, &mut kb_global)?;
        imports.push(ext);
    }
    let instance = Instance::new_async(&mut *store, module, &imports)
        .await
        .map_err(|e| classify_instantiation_error(store, e))?;
    Ok((instance, kb_global))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_fresh_image(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    exe_path: &str,
    cwd: &str,
    wasm_bytes: Arc<[u8]>,
    module: &Module,
    argv: &[&str],
    env: &[&str],
) -> VmResult<SpawnedImage> {
    if has_dylink_section(&wasm_bytes) {
        return crate::dylink::spawn_dynamic_image(
            os, vm, store, pid, exe_path, cwd, wasm_bytes, module, argv, env,
        )
        .await;
    }

    let min_pages = find_imported_memory_min(module)?;
    let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
    let init_pages = min_pages.saturating_add(1_u64.saturating_add(fb_pages));
    let mem = allocate_or_reuse_memory(vm, store, init_pages).await?;
    let loaded = load_static_image(
        &*os.entropy,
        os.linker(),
        store,
        module,
        mem,
        min_pages,
        init_pages,
        argv,
        env,
    )
    .await;
    if loaded.is_err() {
        recycle_memory_slot(vm, store, mem).await?;
    }
    loaded
}

#[allow(clippy::too_many_arguments)]
async fn load_static_image(
    entropy: &dyn Entropy,
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    module: &Module,
    mem: Memory,
    min_pages: u64,
    init_pages: u64,
    argv: &[&str],
    env: &[&str],
) -> VmResult<SpawnedImage> {
    let (instance, kb_global) = instantiate_with_memory(linker, &mut *store, module, mem).await?;
    let (tls_base, stack_pointer) = extract_process_globals(&mut *store, &instance)?;

    let aux_page_base = min_pages.saturating_mul(WASM_PAGE_SIZE);
    let frame_buf_start = aux_page_base.saturating_add(WASM_PAGE_SIZE);
    let frame_buf_end = frame_buf_start.saturating_add(FORK_FRAME_BUF_BYTES);
    let brk_start = init_pages.saturating_mul(WASM_PAGE_SIZE);

    let sp_val = write_initial_stack(
        entropy,
        &mut *store,
        mem,
        &stack_pointer,
        argv,
        env,
        aux_page_base,
    )?;
    let sp_i64 = i64::try_from(sp_val).unwrap_or(0);
    stack_pointer
        .set(&mut *store, Val::I64(sp_i64))
        .map_err(KernelBug::Engine)?;

    let kb_addr = frame_buf_start;
    init_kernel_block_at(
        &mut *store,
        mem,
        kb_addr,
        frame_buf_start.saturating_add(kernel_block::BYTES),
        frame_buf_end,
    )?;
    if let Some(kb_global) = kb_global {
        kb_global
            .set(&mut *store, Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())))
            .map_err(KernelBug::Engine)?;
    }
    Ok(SpawnedImage {
        memory: mem,
        instance,
        tls_base: Some(tls_base),
        stack_pointer,
        saved_sp: sp_i64,
        kb_addr,
        dso_tls_bases: Vec::new(),
        brk_start,
        dyn_state: None,
    })
}
