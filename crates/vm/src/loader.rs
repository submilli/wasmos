//! Static & `dylink.0` per-process `Store` instantiation and initial stack layout.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::linux::{
    AT_EGID, AT_EUID, AT_GID, AT_HWCAP, AT_NULL, AT_PAGESZ, AT_RANDOM, AT_SECURE, AT_UID,
};
use wasmos_abi::{
    ARG_MAX_BYTES, ARG_SINGLE_MAX_BYTES, Errno, SUBMILLI_A64_EXEC_IMPORT,
    SUBMILLI_A64_GENERATED_IMPORT, SUBMILLI_A64_RESUME_IMPORT, SUBMILLI_KERNEL_BLOCK_IMPORT, SUBMILLI_MEMORY_IMPORT,
    SUBMILLI_MODULE, TargetHeader,
};
use wasmos_kernel::dylink::{PreloadedDsoCache, has_dylink_section};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::fork_policy::ProcessForkInfo;
use wasmos_kernel::mm::{AddressSpace, AddressSpaceMode};
use wasmtime::{
    Extern, ExternType, Global, GlobalType, Instance, Linker, Memory, Module,
    Mutability, Store, Val, ValType,
};

use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_resource_error};
use crate::memory::{
    WASM_PAGE_SIZE, align_up_pow2, allocate_image_memory, build_initial_image_regions,
    bytes_to_pages, init_kernel_block_at, mm_charge_to_vm_error, protect_image, write_guest,
};
use crate::os::Os;
use crate::elf_image::{ElfArch, ElfLayout};
use crate::elf_link::{ElfLink, load::Interp};
use crate::process_vm::{
    ChargedFiber, ProcessVm, ProcessVmParts, ThreadVm, instantiate_in_store, new_process_store,
    reserve_fiber_stack,
};
use crate::state::{DynamicProcessVm, StoreData};
use crate::thread_ctx::{StaticThreadContext, ThreadContext};
pub use crate::validate::{extract_target_header, validate_v2_module};
pub(crate) use crate::validate::is_dyncall_import;

/// Validates `argv` and `env` against Linux's 128 KiB per-argument and 2 MiB combined `ARG_MAX`
/// limits (`docs/abi.md` §4, `docs/arch.md` §7.3), returning the byte size needed in linear memory
/// for the string table plus 16-byte-aligned `AT_RANDOM`.
pub(crate) fn compute_arg_area_bytes(argv: &[&str], env: &[&str]) -> Result<u64, GuestFault> {
    let mut str_bytes = 0_usize;
    let mut total_budget = 0_usize;
    for &s in argv.iter().chain(env.iter()) {
        let cstr_len = s
            .len()
            .checked_add(1)
            .ok_or_else(|| GuestFault::invalid_binary(Errno::E2big, "argument length overflow"))?;
        if cstr_len > ARG_SINGLE_MAX_BYTES {
            return Err(GuestFault::invalid_binary(
                Errno::E2big,
                "single argument exceeds 128 KiB limit",
            ));
        }
        let entry_bytes = cstr_len
            .checked_add(8)
            .ok_or_else(|| GuestFault::invalid_binary(Errno::E2big, "argument list overflow"))?;
        total_budget = total_budget
            .checked_add(entry_bytes)
            .ok_or_else(|| GuestFault::invalid_binary(Errno::E2big, "argument list overflow"))?;
        if total_budget > ARG_MAX_BYTES {
            return Err(GuestFault::invalid_binary(
                Errno::E2big,
                "argv/env exceeds 2 MiB ARG_MAX limit",
            ));
        }
        str_bytes = str_bytes
            .checked_add(cstr_len)
            .ok_or_else(|| GuestFault::invalid_binary(Errno::E2big, "argument list overflow"))?;
    }
    let str_u64 = u64::try_from(str_bytes)
        .map_err(|_| GuestFault::invalid_binary(Errno::E2big, "argument list overflow"))?;
    Ok(align_up_pow2(str_u64, 16).saturating_add(16))
}

pub(crate) struct SpawnedImage {
    pub(crate) memory: Memory,
    pub(crate) thread_ctx: ThreadContext,
    pub(crate) mm: AddressSpace,
    pub(crate) fork_info: ProcessForkInfo,
    pub(crate) dyn_state: Option<DynamicProcessVm>,
    pub(crate) elf: Option<ElfLink>,
}

/// Newly constructed `Store<StoreData>`, instantiated image, and `_start` fiber ready to become
/// a [`ProcessVm`] (`docs/arch.md` §3.3; `docs/arch-plan.md` M1-08).
pub(crate) struct PreparedProcessVm {
    pub(crate) store_id: u64,
    pub(crate) store: Store<StoreData>,
    pub(crate) spawned: SpawnedImage,
    pub(crate) entry_fiber: ChargedFiber,
}

impl PreparedProcessVm {
    #[must_use]
    pub(crate) fn loaded_dso_pairs(&self) -> Vec<(String, String)> {
        self.spawned
            .dyn_state
            .as_ref()
            .map_or_else(Vec::new, |ds| {
                ds.modules
                    .iter()
                    .map(|m| (m.path.clone(), m.soname.clone()))
                    .collect()
            })
    }

    #[must_use]
    pub(crate) fn into_process_vm(
        self,
        os: &Arc<Os>,
        pid: i32,
        module: Module,
    ) -> (Box<ProcessVm>, AddressSpace) {
        let Self {
            store_id,
            store,
            spawned,
            entry_fiber,
        } = self;
        let SpawnedImage {
            memory,
            thread_ctx,
            mm,
            dyn_state,
            elf,
            ..
        } = spawned;
        let mut proc_vm = Box::new(ProcessVm::new(
            Arc::clone(os),
            ProcessVmParts {
                pid,
                store_id,
                store,
                module,
                memory,
                dyn_state,
                elf,
            },
        ));
        proc_vm.insert_thread(
            pid,
            ThreadVm {
                fiber: Some(entry_fiber),
                entry_boot_ptr: None,
                ctx: thread_ctx,
            },
        );
        (proc_vm, mm)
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
    str_area_cap: u64,
    described: &[(u64, u64)],
) -> VmResult<u64> {
    let efault = || GuestFault::invalid_binary(Errno::Efault, "initial stack write out of bounds");
    let mut str_cursor = str_area_base;
    let str_area_end = str_area_base.saturating_add(str_area_cap);
    let mut push_cstr = |s: &str, store: &mut Store<StoreData>| -> Result<u64, GuestFault> {
        let ptr = str_cursor;
        let len_u64 = u64::try_from(s.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| GuestFault::invalid_binary(Errno::E2big, "argument length overflow"))?;
        let next = ptr.checked_add(len_u64).ok_or_else(|| {
            GuestFault::invalid_binary(Errno::E2big, "argv/env strings exceed initial stack reserve")
        })?;
        if next > str_area_end {
            return Err(GuestFault::invalid_binary(
                Errno::E2big,
                "argv/env strings exceed initial stack reserve",
            ));
        }
        let mut bytes = Vec::with_capacity(s.len().saturating_add(1));
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        write_guest(&mut *store, mem, ptr, &bytes).map_err(|_| efault())?;
        str_cursor = next;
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

    let random_ptr = align_up_pow2(str_cursor, 16);
    if random_ptr.saturating_add(16) > str_area_end {
        return Err(GuestFault::invalid_binary(Errno::E2big, "argv/env strings exceed initial stack reserve").into());
    }
    let mut rand_seed = [0_u8; 16];
    entropy
        .fill_bytes(&mut rand_seed)
        .map_err(|e| KernelBug::Host(format!("entropy provider failed: {e:?}")))?;
    write_guest(&mut *store, mem, random_ptr, &rand_seed).map_err(|_| efault())?;

    let mut words: Vec<u64> = Vec::new();
    words.push(u64::try_from(argv_ptrs.len()).unwrap_or(0));
    words.extend_from_slice(&argv_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    let hwcap = crate::aarch64::a64_hwcap();
    #[rustfmt::skip]
    let auxv = [
        (AT_PAGESZ, WASM_PAGE_SIZE), (AT_UID, 0), (AT_EUID, 0), (AT_GID, 0), (AT_EGID, 0),
        (AT_HWCAP, hwcap), (AT_SECURE, 0), (AT_RANDOM, random_ptr),
    ];
    // What the loader knows about this image (an AArch64 executable's `AT_HWCAP`) goes first, and replaces what is said of any.
    let general = auxv.iter().filter(|(key, _)| !described.iter().any(|(given, _)| given == key));
    for &(k, v) in described.iter().chain(general).chain(&[(AT_NULL, 0)]) {
        words.push(k);
        words.push(v);
    }

    let sp_high =
        u64::from_ne_bytes(stack_pointer.get(&mut *store).i64().unwrap_or(0).to_ne_bytes());
    let vec_bytes_len = u64::try_from(words.len()).unwrap_or(0).saturating_mul(8);
    let sp_aligned = sp_high
        .checked_sub(vec_bytes_len)
        .map(|v| v & !15_u64)
        .ok_or_else(|| GuestFault::invalid_binary(Errno::E2big, "argv/env pointer vector exceeds initial stack"))?;
    if sp_high >= WASM_PAGE_SIZE && sp_aligned < WASM_PAGE_SIZE {
        return Err(GuestFault::invalid_binary(
            Errno::E2big,
            "argv/env pointer vector overflows initial stack",
        )
        .into());
    }

    let mut raw_vec = Vec::with_capacity(words.len().saturating_mul(8));
    for w in words {
        raw_vec.extend_from_slice(&w.to_le_bytes());
    }
    write_guest(&mut *store, mem, sp_aligned, &raw_vec).map_err(|_| efault())?;
    Ok(sp_aligned)
}

/// Resolves a single static-module import against the shared immutable `linker` and per-process
/// handles (`docs/arch.md` §3.4; `docs/arch-plan.md` M1-07).
pub(crate) fn resolve_static_import(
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
            Ok(Extern::Func(crate::dyncall::bind(&mut *store, ty, None, crate::dyncall::GateModule::Only)))
        }
        ExternType::Func(_) if mod_name == SUBMILLI_MODULE && sym_name == SUBMILLI_A64_EXEC_IMPORT => {
            Ok(Extern::Func(crate::dyncall::bind_a64_exec(&mut *store)))
        }
        ExternType::Func(_) if mod_name == SUBMILLI_MODULE && sym_name == SUBMILLI_A64_RESUME_IMPORT => {
            Ok(Extern::Func(crate::dyncall::bind_a64_resume(&mut *store)))
        }
        // What the directory holds for generated code (`elf_dyn`), for an address a module's
        // tables do not have.
        ExternType::Func(_) if mod_name == SUBMILLI_MODULE && sym_name == SUBMILLI_A64_GENERATED_IMPORT => {
            Ok(Extern::Func(crate::dyncall::bind_a64_elf(&mut *store)))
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
    let instance = instantiate_in_store(store, module, &imports).await?;
    Ok((instance, kb_global))
}

/// Creates a dedicated `Store<StoreData>`, allocates linear memory, instantiates `module` (static
/// or `dylink.0`), and spawns the initial `_start` fiber (`docs/arch.md` §3.3).
///
/// Any failure drops the new `Store` automatically, reclaiming all memory and budget reservations.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_image_into_new_store(
    os: &Arc<Os>,
    lookup_pid: i32,
    exe_path: &str,
    cwd: &str,
    wasm_bytes: Arc<[u8]>,
    module: &Module,
    target_header: TargetHeader,
    argv: &[&str],
    env: &[&str],
    preloaded_dsos: &PreloadedDsoCache,
) -> VmResult<PreparedProcessVm> {
    let arg_area_bytes = compute_arg_area_bytes(argv, env)?;
    let aux_pages = bytes_to_pages(arg_area_bytes).max(1);
    let (mut store, store_id) = new_process_store(os, 0, 0);
    let spawned = if has_dylink_section(&wasm_bytes) {
        crate::dylink::spawn_dynamic_image(
            os, &mut store, lookup_pid, exe_path, cwd, wasm_bytes, module, target_header,
            aux_pages, argv, env, preloaded_dsos,
        )
        .await?
    } else {
        let arch = ElfArch::of(&wasm_bytes);
        let interp = Interp::read(os, lookup_pid, arch, &wasm_bytes, preloaded_dsos).await?;
        // A static translated executable runs what it generates outside its code (`elf_dyn`).
        let static_code =
            arch.filter(|_| interp.is_none()).and_then(|arch| arch.layout(&wasm_bytes, false).ok());
        let fork_info = ProcessForkInfo::static_module(exe_path.to_string(), target_header.flags)
            .translated_from_aarch64(arch == Some(ElfArch::Aarch64));
        let min_pages = find_imported_memory_min(module)?;
        let kb_pages = 1_u64;
        let init_pages = min_pages.saturating_add(aux_pages).saturating_add(kb_pages);
        let aux_page_base = min_pages.saturating_mul(WASM_PAGE_SIZE);
        let aux_bytes = aux_pages.saturating_mul(WASM_PAGE_SIZE);
        let kb_addr = aux_page_base.saturating_add(aux_bytes);
        let brk_start = init_pages.saturating_mul(WASM_PAGE_SIZE);
        let initial_regions = build_initial_image_regions(
            aux_page_base,
            None,
            (aux_page_base, aux_bytes),
            kb_addr,
            brk_start,
        );
        let mut initial_mm = AddressSpace::from_initial_regions(
            AddressSpaceMode::Sparse,
            &initial_regions,
            brk_start,
            os.task_size(),
        );
        if arch.is_some() {
            initial_mm.forbid_null_page_reads();
        }
        let interp = interp.map(|interp| interp.map(&mut initial_mm)).transpose()?;
        initial_mm
            .charge_initial(&os.budget, true)
            .map_err(|err| mm_charge_to_vm_error(os, lookup_pid, "exec", err))?;
        let mem = allocate_image_memory(&mut store, init_pages)?;
        load_static_image(
            os,
            interp,
            static_code,
            &mut store,
            module,
            mem,
            (aux_page_base, aux_bytes, kb_addr),
            initial_mm,
            fork_info,
            argv,
            env,
        )
        .await?
    };
    // The image is laid out: from here on its pages have the protection of their mappings.
    protect_image(&mut store, spawned.memory, &spawned.mm)?;
    let start_fn = spawned
        .thread_ctx
        .entry_instance()
        .get_typed_func::<(), ()>(&mut store, "_start")
        .map_err(|_| GuestFault::missing_export("_start"))?;
    let stack_guard = reserve_fiber_stack(os, lookup_pid, "fiber_stack")?;
    let entry_fiber_id = store.spawn_task_fiber(start_fn, ()).map_err(classify_resource_error)?;
    let entry_fiber = ChargedFiber::with_guard(entry_fiber_id, stack_guard);
    Ok(PreparedProcessVm { store_id, store, spawned, entry_fiber })
}

#[allow(clippy::too_many_arguments)]
async fn load_static_image(
    os: &Os,
    interp: Option<(u64, Interp)>,
    static_code: Option<ElfLayout>,
    store: &mut Store<StoreData>,
    module: &Module,
    mem: Memory,
    (aux_page_base, aux_bytes, kb_addr): (u64, u64, u64),
    mm: AddressSpace,
    fork_info: ProcessForkInfo,
    argv: &[&str],
    env: &[&str],
) -> VmResult<SpawnedImage> {
    let (instance, kb_global) = instantiate_with_memory(os.linker(), &mut *store, module, mem).await?;
    let (tls_base, stack_pointer) = extract_process_globals(&mut *store, &instance)?;
    let (elf, mut described) = Interp::start(interp, os, &mut *store, mem, (instance, kb_global)).await?;
    if let Some(layout) = static_code {
        crate::elf_dyn::run_static(store, module, &layout.code);
    }
    if fork_info.is_aarch64_aot {
        described.push((AT_HWCAP, crate::aarch64::a64_hwcap()));
    }
    let sp_val = write_initial_stack(
        &*os.entropy, &mut *store, mem, &stack_pointer, argv, env, aux_page_base, aux_bytes, &described,
    )?;
    let sp_i64 = i64::try_from(sp_val).unwrap_or(0);
    stack_pointer.set(&mut *store, Val::I64(sp_i64)).map_err(KernelBug::Engine)?;
    init_kernel_block_at(&mut *store, mem, kb_addr)?;
    if let Some(kb_global) = kb_global {
        kb_global
            .set(&mut *store, Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())))
            .map_err(KernelBug::Engine)?;
    }
    Ok(SpawnedImage {
        memory: mem,
        thread_ctx: ThreadContext::Static(StaticThreadContext {
            instance, stack_pointer, tls_base, kb_global, kb_addr,
        }),
        mm,
        fork_info,
        dyn_state: None,
        elf,
    })
}
