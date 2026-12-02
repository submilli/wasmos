//! WebAssembly `dylink.0` dynamic linker runtime: initial PIE/dynamic image boot
//! and per-thread TLS / `__stack_pointer` context switching on a [`ProcessVm`].

#![forbid(unsafe_code)]

mod batch;
pub(crate) mod dlfcn;
mod dlopen;
pub(crate) mod fork;
mod fork_snap;
mod reloc;
mod topo;

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::kernel_block;
use wasmos_kernel::dylink::{PreloadedDsoCache, parent_dir_of, parse_dylink0};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::mem::PagePerm;
use wasmos_kernel::mm::{AddressSpace, AddressSpaceMode, KernelVmaKind, NULL_PAGE_PERM};
use wasmtime::{
    Global, GlobalType, Linker, Memory, Module, Mutability, Ref, RefType, Store, Table, TableType,
    TypedFunc, Val, ValType,
};

use self::batch::{BatchLinkConfig, DsoBatchItem, instantiate_and_link_dso_batch};
use self::topo::{DiscoveredDso, TopoRoot, collect_needed_topological};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmResult, classify_resource_error, classify_wasm_exec_error};
use crate::loader::{SpawnedImage, write_initial_stack};
use crate::memory::{
    FORK_FRAME_BUF_BYTES, WASM_PAGE_SIZE, align_up_pow2, alloc_kernel_vma, allocate_image_memory,
    build_initial_image_regions, bytes_to_pages, init_kernel_block_at, mm_charge_to_vm_error,
};
use crate::os::Os;
use crate::process_vm::ProcessVm;
use crate::state::{DynamicProcessVm, StoreData};

const DYNAMIC_MAIN_STACK_BYTES: u64 = 8 << 20;
const DYNAMIC_KB_BYTES: u64 = kernel_block::BYTES;

type DsoTlsInitSpec = (Option<Global>, u64, u64, Option<TypedFunc<i64, ()>>);
type DsoTlsStepSpec = (Option<Global>, Option<TypedFunc<(), ()>>, i64);

pub(crate) async fn activate_thread_before_step(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    allocate_missing_thread_tls(os, proc_vm, tid).await?;
    restore_thread_globals_and_tls(os, proc_vm, tid).await
}

async fn allocate_missing_thread_tls(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    let missing_tls = {
        let Some(ds) = &proc_vm.dyn_state else {
            return Ok(());
        };
        let Some(tv) = proc_vm.get_thread(tid) else {
            return Ok(());
        };
        if tv.dso_tls_bases.len() < ds.modules.len() {
            let old_len = tv.dso_tls_bases.len();
            let tail: Vec<DsoTlsInitSpec> = ds
                .modules
                .get(old_len..)
                .unwrap_or(&[])
                .iter()
                .map(|m| (m.tls_base, m.tls_size, m.tls_align, m.init_tls_fn.clone()))
                .collect();
            Some((proc_vm.memory, tail))
        } else {
            None
        }
    };

    let Some((mem, tail_specs)) = missing_tls else {
        return Ok(());
    };
    let mut total_bytes = 0_u64;
    for &(_, sz, al, _) in &tail_specs {
        if sz > 0 {
            total_bytes = align_up_pow2(total_bytes, al.max(16)).saturating_add(sz);
        }
    }
    let mut cursor = if total_bytes > 0 {
        let (base, _) = alloc_kernel_vma(
            os,
            &mut proc_vm.store,
            mem,
            proc_vm.pid,
            total_bytes,
            KernelVmaKind::Dylink,
        )?;
        base
    } else {
        0
    };
    let mut new_bases = Vec::with_capacity(tail_specs.len());
    for (g_opt, sz, al, init_opt) in tail_specs {
        if sz == 0 {
            new_bases.push(0);
            continue;
        }
        cursor = align_up_pow2(cursor, al.max(16));
        let ptr = cursor;
        cursor = cursor.saturating_add(sz);
        let ptr_i64 = i64::from_ne_bytes(ptr.to_ne_bytes());
        if let Some(g) = g_opt {
            g.set(&mut proc_vm.store, Val::I64(ptr_i64))
                .map_err(KernelBug::Engine)?;
        }
        if let Some(init_fn) = init_opt {
            if let Err(e) = init_fn.call_async(&mut proc_vm.store, ptr_i64).await {
                let sig = classify_wasm_exec_error(&mut proc_vm.store, e)?;
                return Err(GuestFault::trap(sig, "__wasm_init_tls trapped").into());
            }
        }
        new_bases.push(ptr_i64);
    }
    if let Some(tv) = proc_vm.get_thread_mut(tid) {
        tv.dso_tls_bases.extend_from_slice(&new_bases);
    }
    Ok(())
}

async fn restore_thread_globals_and_tls(
    os: &Os,
    proc_vm: &mut ProcessVm,
    tid: i32,
) -> VmResult<()> {
    let Some(ds) = &proc_vm.dyn_state else {
        return Ok(());
    };
    let Some(tv) = proc_vm.get_thread(tid) else {
        return Ok(());
    };
    let kb_addr = {
        let kernel = os.lock_kernel()?;
        let Some(t) = kernel.threads.get(&tid) else {
            return Ok(());
        };
        t.kb_addr
    };
    let dso_globals: Vec<DsoTlsStepSpec> = ds
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| {
            (
                m.tls_base,
                m.apply_global_tls_relocs_fn.clone(),
                tv.dso_tls_bases.get(i).copied().unwrap_or(0),
            )
        })
        .collect();
    let tls_relocs: Vec<(Global, i64)> = ds
        .tls_got_relocs
        .iter()
        .map(|&(_, g, idx, off)| {
            let base_i64 = tv.dso_tls_bases.get(idx).copied().unwrap_or(0);
            let base_u64 = u64::from_ne_bytes(base_i64.to_ne_bytes());
            let val_u64 = base_u64.wrapping_add(off);
            (g, i64::from_ne_bytes(val_u64.to_ne_bytes()))
        })
        .collect();
    let (sp_g, saved_sp, kb_g) = (ds.stack_pointer, tv.saved_sp, ds.kernel_block_ptr);
    let kb_i64 = i64::from_ne_bytes(kb_addr.to_ne_bytes());

    let store = &mut proc_vm.store;
    sp_g.set(&mut *store, Val::I64(saved_sp))
        .map_err(KernelBug::Engine)?;
    kb_g.set(&mut *store, Val::I64(kb_i64))
        .map_err(KernelBug::Engine)?;
    for (g_opt, reloc_fn_opt, tbase) in dso_globals {
        if let Some(g) = g_opt {
            if g.get(&mut *store).i64() != Some(tbase) {
                g.set(&mut *store, Val::I64(tbase))
                    .map_err(KernelBug::Engine)?;
                if let Some(reloc_fn) = reloc_fn_opt {
                    if let Err(e) = reloc_fn.call_async(&mut *store, ()).await {
                        let sig = classify_wasm_exec_error(store, e)?;
                        return Err(
                            GuestFault::trap(sig, "__wasm_apply_global_tls_relocs trapped").into(),
                        );
                    }
                }
            }
        }
    }
    for (got_g, val) in tls_relocs {
        got_g
            .set(&mut *store, Val::I64(val))
            .map_err(KernelBug::Engine)?;
    }
    Ok(())
}

pub(crate) fn save_thread_after_step(proc_vm: &mut ProcessVm, tid: i32) {
    let Some(sp_global) = proc_vm.dyn_state.as_ref().map(|ds| ds.stack_pointer) else {
        return;
    };
    let cur_sp = sp_global.get(&mut proc_vm.store).i64().unwrap_or(0);
    if let Some(tv) = proc_vm.get_thread_mut(tid) {
        tv.saved_sp = cur_sp;
    }
}

struct DynamicImageLayout {
    batch: Vec<DsoBatchItem>,
    next_dep_handle: u64,
    stack_guard: u64,
    stack_high: u64,
    aux_page_base: u64,
    aux_bytes: u64,
    frame_buf_page: u64,
    brk_start: u64,
    init_pages: u64,
}

fn plan_dynamic_image_layout(discovered: Vec<DiscoveredDso>, aux_pages: u64) -> DynamicImageLayout {
    // Reserve page 0 (`65_536`) as a null-guard page, then place each DSO's static data/TLS region.
    let mut cursor = WASM_PAGE_SIZE;
    let total_dsos = discovered.len();
    let mut next_dep_handle = 2_u64;
    let mut batch = Vec::with_capacity(total_dsos);
    for (i, disc) in discovered.into_iter().enumerate() {
        let is_main = i.saturating_add(1) == total_dsos;
        let handle = if is_main {
            1
        } else {
            let h = next_dep_handle;
            next_dep_handle = next_dep_handle.saturating_add(1);
            h
        };
        let align = disc.dylink.mem_align_bytes().max(4096);
        cursor = align_up_pow2(cursor, align);
        let mem_base = cursor;
        let mem_size = disc.dylink.mem_size.max(16);
        cursor = cursor.saturating_add(mem_size);
        batch.push(DsoBatchItem {
            disc,
            handle,
            mem_base,
            mem_size,
            global_scope: true,
        });
    }

    // One page below the main stack stays unmapped, so a stack overflow faults instead of
    // running into the data of the module below it (`docs/arch.md` §6.2).
    let stack_guard = align_up_pow2(cursor, WASM_PAGE_SIZE);
    let stack_high = stack_guard
        .saturating_add(WASM_PAGE_SIZE)
        .saturating_add(DYNAMIC_MAIN_STACK_BYTES);
    let aux_page_base = stack_high;
    let aux_bytes = aux_pages.max(1).saturating_mul(WASM_PAGE_SIZE);
    let frame_buf_page = aux_page_base.saturating_add(aux_bytes);
    let fb_pages = bytes_to_pages(FORK_FRAME_BUF_BYTES).max(1);
    let brk_start = frame_buf_page.saturating_add(fb_pages.saturating_mul(WASM_PAGE_SIZE));
    let init_pages = bytes_to_pages(brk_start);
    DynamicImageLayout {
        batch,
        next_dep_handle,
        stack_guard,
        stack_high,
        aux_page_base,
        aux_bytes,
        frame_buf_page,
        brk_start,
        init_pages,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_dynamic_image(
    os: &Os,
    store: &mut Store<StoreData>,
    lookup_pid: i32,
    exe_path: &str,
    cwd: &str,
    main_bytes: Arc<[u8]>,
    main_module: &Module,
    aux_pages: u64,
    argv: &[&str],
    env: &[&str],
    preloaded_dsos: &PreloadedDsoCache,
) -> VmResult<SpawnedImage> {
    let main_dylink = parse_dylink0(&main_bytes)
        .map_err(|e| GuestFault::invalid_binary(e, "invalid dylink.0 custom section"))?;
    let ld_library_path = env
        .iter()
        .find_map(|s| s.strip_prefix("LD_LIBRARY_PATH="))
        .unwrap_or("")
        .to_string();
    let exe_dir = parent_dir_of(exe_path);

    let discovered = collect_needed_topological(
        os,
        lookup_pid,
        TopoRoot {
            cwd,
            exe_dir: &exe_dir,
            ld_library_path: &ld_library_path,
            path: exe_path,
            bytes: main_bytes,
            wasm_budget: None,
            module: main_module.clone(),
            dylink: main_dylink,
        },
        preloaded_dsos,
        |_, _| false,
    )
    .await?;

    let layout = plan_dynamic_image_layout(discovered, aux_pages);
    let initial_regions = build_initial_image_regions(
        layout.stack_high,
        Some(layout.stack_guard),
        (layout.aux_page_base, layout.aux_bytes),
        layout.frame_buf_page,
        layout.brk_start,
    );
    let mut initial_mm = AddressSpace::from_initial_regions(
        AddressSpaceMode::Sparse,
        &initial_regions,
        layout.brk_start,
        os.task_size(),
    );
    initial_mm
        .charge_initial(&os.budget, NULL_PAGE_PERM != PagePerm::NONE)
        .map_err(|err| mm_charge_to_vm_error(os, lookup_pid, "exec", err))?;
    let mem = allocate_image_memory(store, layout.init_pages)?;
    instantiate_dynamic_image(
        &*os.entropy,
        os.linker(),
        store,
        mem,
        layout,
        initial_mm,
        (ld_library_path, exe_dir),
        argv,
        env,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn instantiate_dynamic_image(
    entropy: &dyn Entropy,
    linker: &Linker<StoreData>,
    store: &mut Store<StoreData>,
    mem: Memory,
    layout: DynamicImageLayout,
    mm: AddressSpace,
    (ld_library_path, exe_dir): (String, String),
    argv: &[&str],
    env: &[&str],
) -> VmResult<SpawnedImage> {
    let kb_addr = layout.frame_buf_page;
    let kb_buf_start = layout.frame_buf_page.saturating_add(DYNAMIC_KB_BYTES);
    let kb_buf_end = layout.frame_buf_page.saturating_add(FORK_FRAME_BUF_BYTES);
    init_kernel_block_at(&mut *store, mem, kb_addr, kb_buf_start, kb_buf_end)?;

    let stack_pointer = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(i64::from_ne_bytes(layout.stack_high.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;
    let kernel_block_ptr = Global::new(
        &mut *store,
        GlobalType::new(ValType::I64, Mutability::Var),
        Val::I64(i64::from_ne_bytes(kb_addr.to_ne_bytes())),
    )
    .map_err(classify_resource_error)?;
    let indirect_table = Table::new(
        &mut *store,
        TableType::new64(RefType::FUNCREF, 2, None),
        Ref::Func(None),
    )
    .map_err(classify_resource_error)?;

    let mut dyn_state = DynamicProcessVm {
        stack_pointer,
        kernel_block_ptr,
        indirect_table,
        tags: BTreeMap::new(),
        modules: Vec::new(),
        global_order: Vec::new(),
        next_handle: layout.next_dep_handle,
        ld_library_path,
        exe_dir,
        got_mem: BTreeMap::new(),
        got_func: BTreeMap::new(),
        tls_got_relocs: Vec::new(),
        dladdr_strings: BTreeMap::new(),
        extra_table_slots: Vec::new(),
    };

    let mut dso_tls_bases = Vec::new();
    let _ = instantiate_and_link_dso_batch(
        linker,
        store,
        &mut dyn_state,
        layout.batch,
        BatchLinkConfig {
            mem,
            main_is_in_batch: true,
            strict_now: false,
        },
        &mut dso_tls_bases,
    )
    .await?;

    let sp_val = write_initial_stack(
        entropy,
        &mut *store,
        mem,
        &stack_pointer,
        argv,
        env,
        layout.aux_page_base,
        layout.aux_bytes,
    )?;
    let sp_i64 = i64::try_from(sp_val).unwrap_or(0);
    stack_pointer
        .set(&mut *store, Val::I64(sp_i64))
        .map_err(KernelBug::Engine)?;

    let main_idx = dyn_state
        .find_by_handle(1)
        .ok_or_else(|| GuestFault::missing_export("_start"))?;
    let main_instance = dyn_state
        .modules
        .get(main_idx)
        .map(|m| m.instance)
        .ok_or_else(|| GuestFault::missing_export("_start"))?;

    Ok(SpawnedImage {
        memory: mem,
        instance: main_instance,
        kb_global: None,
        tls_base: None,
        stack_pointer,
        saved_sp: sp_i64,
        kb_addr,
        dso_tls_bases,
        mm,
        dyn_state: Some(dyn_state),
    })
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::DEFAULT_TASK_SIZE;
    use wasmos_kernel::mm::{AddressSpace, AddressSpaceMode};

    use super::*;

    /// M3-04: the main stack of a dynamic image has an unmapped page below it, so an overflow
    /// faults instead of writing into the data of the last module (`docs/arch.md` §6.2).
    #[test]
    fn the_main_stack_of_a_dynamic_image_sits_above_an_unmapped_guard_page() {
        let layout = plan_dynamic_image_layout(Vec::new(), 1);
        let stack_low = layout.stack_guard.saturating_add(WASM_PAGE_SIZE);
        assert_eq!(layout.stack_guard % WASM_PAGE_SIZE, 0);
        assert!(layout.stack_guard >= WASM_PAGE_SIZE, "the null page is not the guard");
        assert_eq!(layout.stack_high, stack_low.saturating_add(DYNAMIC_MAIN_STACK_BYTES));
        assert_eq!(layout.aux_page_base, layout.stack_high);

        let regions = build_initial_image_regions(
            layout.stack_high,
            Some(layout.stack_guard),
            (layout.aux_page_base, layout.aux_bytes),
            layout.frame_buf_page,
            layout.brk_start,
        );
        let mm = AddressSpace::from_initial_regions(
            AddressSpaceMode::Flat,
            &regions,
            layout.brk_start,
            DEFAULT_TASK_SIZE,
        );
        for addr in [layout.stack_guard, stack_low.saturating_sub(1)] {
            assert!(mm.vma_at(addr).is_none(), "{addr:#x} is in the guard page");
        }
        for addr in [stack_low, layout.stack_high.saturating_sub(8), layout.frame_buf_page] {
            assert!(mm.vma_at(addr).is_some_and(|v| v.prot.contains_write()), "{addr:#x}");
        }
        // Everything from the stack to the end of the image is mapped, and nothing else is
        // left out: one page separates the image's mapped bytes from its extent.
        let extent = layout.brk_start.saturating_sub(WASM_PAGE_SIZE);
        assert_eq!(mm.mapped_bytes(), extent.saturating_sub(WASM_PAGE_SIZE));
    }
}
