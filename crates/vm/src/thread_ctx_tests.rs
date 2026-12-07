use std::future::Future;
use std::sync::Arc;

use wasmos_abi::TargetHeader;
use wasmos_kernel::dylink::PreloadedDsoCache;
use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::state::ThreadEntry;
use wasmos_kernel::vfs::BaseImage;
use wasmtime::{Extern, Val};

use super::*;
use crate::guest_mem::ProcMem;
use crate::lifecycle::finish_process;
use crate::loader::{instantiate_with_memory, spawn_image_into_new_store};
use crate::memory::free_kernel_vma;
use crate::os::WasmOs;
use crate::process_vm::ThreadVm;
use crate::session::{SessionInit, build_os, register_main};

fn run_async<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"))
        .block_on(fut)
}

fn thread_sp(proc_vm: &mut ProcessVm, tid: i32) -> i64 {
    let ProcessVm { store, threads, .. } = proc_vm;
    threads.get(&tid).map_or(0, |tv| tv.ctx.current_sp(store))
}

fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let mut b = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, u64::try_from(s.len()).unwrap_or(0));
    out.extend_from_slice(s.as_bytes());
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, u64::try_from(payload.len()).unwrap_or(0));
    out.extend_from_slice(payload);
}

fn push_target_section(out: &mut Vec<u8>) {
    let mut sec = Vec::new();
    push_str(&mut sec, "submilli.target");
    sec.extend_from_slice(&(TargetHeader { major: 2, minor: 0, profile: 0, flags: 0 }).encode());
    push_section(out, 0, &sec);
}

fn push_dylink_base_imports(imps: &mut Vec<u8>, extra_globals: &[(&str, &str)]) {
    push_uleb(imps, u64::try_from(6_usize.saturating_add(extra_globals.len())).unwrap_or(0));
    push_str(imps, "submilli");
    push_str(imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x00]);
    push_str(imps, "env");
    push_str(imps, "__indirect_function_table");
    imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for (m, n, mutab) in [
        ("env", "__memory_base", 0x00_u8),
        ("env", "__table_base", 0x00),
        ("env", "__stack_pointer", 0x01),
        ("submilli", "__kernel_block", 0x01),
    ] {
        push_str(imps, m);
        push_str(imps, n);
        imps.extend_from_slice(&[0x03, 0x7e, mutab]);
    }
    for &(m, n) in extra_globals {
        push_str(imps, m);
        push_str(imps, n);
        imps.extend_from_slice(&[0x03, 0x7e, 0x01]);
    }
}

/// Minimal valid static v2 Wasm binary importing `submilli.memory` + `submilli.__kernel_block`
/// and exporting `_start`, `__stack_pointer`, and `__tls_base`.
fn build_minimal_static_wasm() -> Arc<[u8]> {
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    push_target_section(&mut w);
    push_section(&mut w, 1, &[0x01, 0x60, 0x00, 0x00]);
    let mut imps = Vec::new();
    push_uleb(&mut imps, 2);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x04]);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "__kernel_block");
    imps.extend_from_slice(&[0x03, 0x7e, 0x01]);
    push_section(&mut w, 2, &imps);
    push_section(&mut w, 3, &[0x01, 0x00]);
    let mut globs = Vec::new();
    push_uleb(&mut globs, 2);
    for init in [0x3_0000_i64, 0x1_0000_i64] {
        globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
        push_sleb(&mut globs, init);
        globs.push(0x0b);
    }
    push_section(&mut w, 6, &globs);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 3);
    for (n, k, idx) in [("_start", 0x00_u8, 0_u8), ("__stack_pointer", 0x03, 1), ("__tls_base", 0x03, 2)] {
        push_str(&mut exps, n);
        exps.extend_from_slice(&[k, idx]);
    }
    push_section(&mut w, 7, &exps);
    push_section(&mut w, 10, &[0x01, 0x02, 0x00, 0x0b]);
    Arc::from(w)
}

/// Builds a TLS-bearing `dylink.0` shared object exporting `__tls_base`, `__tls_size`,
/// `__tls_align`, `__wasm_init_tls`, `__wasm_apply_global_tls_relocs` (updating `tls_mirror` and
/// counting invocations at `__memory_base + 128`), `reloc_calls`, and `WASM_SYM_TLS` `tls_var`.
fn build_tls_test_dso(tls_size: u64, tls_align_p2: u64, seed: i64) -> Arc<[u8]> {
    let tls_align = 1_u64.checked_shl(u32::try_from(tls_align_p2).unwrap_or(4)).unwrap_or(16);
    let mem_size = tls_size.saturating_add(256);
    let mut w = b"\0asm\x01\0\0\0".to_vec();

    let mut dy = Vec::new();
    push_str(&mut dy, "dylink.0");
    let mut mem_sub = Vec::new();
    for v in [mem_size, tls_align_p2.max(4), 0, 0] {
        push_uleb(&mut mem_sub, v);
    }
    push_section(&mut dy, 1, &mem_sub);
    let mut exp_sub = Vec::new();
    push_uleb(&mut exp_sub, 1);
    push_str(&mut exp_sub, "tls_var");
    push_uleb(&mut exp_sub, 0x100); // WASM_SYM_TLS
    push_section(&mut dy, 3, &exp_sub);
    push_section(&mut w, 0, &dy);
    push_target_section(&mut w);

    push_section(&mut w, 1, &[0x03, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7e, 0x00, 0x60, 0x00, 0x01, 0x7f]);
    let mut imps = Vec::new();
    push_dylink_base_imports(&mut imps, &[]);
    push_section(&mut w, 2, &imps);
    push_section(&mut w, 3, &[0x03, 0x01, 0x00, 0x02]);

    let mut globs = Vec::new();
    push_uleb(&mut globs, 5);
    for (mutab, val) in [
        (0x01_u8, 0_i64),
        (0x00, i64::try_from(tls_size).unwrap_or(0)),
        (0x00, i64::try_from(tls_align).unwrap_or(16)),
        (0x01, 0),
        (0x00, 16),
    ] {
        globs.extend_from_slice(&[0x7e, mutab, 0x42]);
        push_sleb(&mut globs, val);
        globs.push(0x0b);
    }
    push_section(&mut w, 6, &globs);

    let mut exps = Vec::new();
    push_uleb(&mut exps, 8);
    for (name, kind, idx) in [
        ("__wasm_init_tls", 0x00_u8, 0_u8),
        ("__wasm_apply_global_tls_relocs", 0x00, 1),
        ("reloc_calls", 0x00, 2),
        ("__tls_base", 0x03, 4),
        ("__tls_size", 0x03, 5),
        ("__tls_align", 0x03, 6),
        ("tls_mirror", 0x03, 7),
        ("tls_var", 0x03, 8),
    ] {
        push_str(&mut exps, name);
        exps.extend_from_slice(&[kind, idx]);
    }
    push_section(&mut w, 7, &exps);

    let mut f0 = vec![0x00, 0x20, 0x00, 0x24, 0x04, 0x20, 0x00, 0x42];
    push_sleb(&mut f0, seed);
    f0.extend_from_slice(&[0x37, 0x03, 0x00, 0x0b]);

    let mut f1 = vec![0x00, 0x23, 0x04, 0x42, 0x08, 0x7c, 0x24, 0x07, 0x23, 0x00, 0x23, 0x00, 0x28, 0x02];
    push_uleb(&mut f1, 128);
    f1.extend_from_slice(&[0x41, 0x01, 0x6a, 0x36, 0x02]);
    push_uleb(&mut f1, 128);
    f1.push(0x0b);

    let mut f2 = vec![0x00, 0x23, 0x00, 0x28, 0x02];
    push_uleb(&mut f2, 128);
    f2.push(0x0b);

    let mut code = Vec::new();
    push_uleb(&mut code, 3);
    for fb in [f0, f1, f2] {
        push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
        code.extend_from_slice(&fb);
    }
    push_section(&mut w, 10, &code);
    Arc::from(w)
}

fn build_tls_test_pie(needed: &[&str]) -> Arc<[u8]> {
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    let mut dy = Vec::new();
    push_str(&mut dy, "dylink.0");
    dy.extend_from_slice(&[1, 4, 64, 4, 0, 0]);
    if !needed.is_empty() {
        let mut need_sub = Vec::new();
        push_uleb(&mut need_sub, u64::try_from(needed.len()).unwrap_or(0));
        for dep in needed {
            push_str(&mut need_sub, dep);
        }
        push_section(&mut dy, 2, &need_sub);
    }
    push_section(&mut w, 0, &dy);
    push_target_section(&mut w);

    push_section(&mut w, 1, &[0x01, 0x60, 0x00, 0x00]);
    let mut imps = Vec::new();
    push_dylink_base_imports(&mut imps, &[("GOT.mem", "tls_var")]);
    push_section(&mut w, 2, &imps);
    push_section(&mut w, 3, &[0x01, 0x00]);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 1);
    push_str(&mut exps, "_start");
    exps.extend_from_slice(&[0x00, 0x00]);
    push_section(&mut w, 7, &exps);
    push_section(&mut w, 10, &[0x01, 0x02, 0x00, 0x0b]);
    Arc::from(w)
}

async fn boot_pid1(
    wasm_os: &WasmOs,
    exe_path: &str,
    wasm_bytes: Arc<[u8]>,
    base_image: BaseImage,
) -> (Arc<Os>, Box<ProcessVm>) {
    let (module, hdr) = wasm_os
        .host
        .compile_cached_arc(&wasm_bytes)
        .unwrap_or_else(|e| panic!("compile failed: {e:?}"));
    let argv = [exe_path];
    let mut init = SessionInit::batch(exe_path, Arc::clone(&wasm_bytes), module.clone(), hdr, &argv, &[], b"");
    init.base_image = base_image;
    let boot = build_os(wasm_os, &mut init).unwrap_or_else(|e| panic!("build_os failed: {e:?}"));
    let prepared = spawn_image_into_new_store(
        &boot.os, 1, exe_path, "/", wasm_bytes, &module, hdr, &argv, &[], &PreloadedDsoCache::new(),
    )
    .await
    .unwrap_or_else(|e| panic!("spawn failed: {e:?}"));
    register_main(&boot.os, &init, boot.root_fds, prepared)
        .unwrap_or_else(|e| panic!("register_main failed: {e:?}"));
    let proc_vm = {
        let mut k = boot.os.lock_kernel().unwrap_or_else(|e| panic!("{e:?}"));
        boot.os
            .sched
            .try_pop_next(&mut k)
            .map(|(vm, _)| vm)
            .unwrap_or_else(|| panic!("pid 1 must be runnable"))
    };
    (boot.os, proc_vm)
}

#[test]
fn compute_tls_slab_bytes_handles_zero_standard_and_over_page_alignments() {
    assert_eq!(compute_tls_slab_bytes([]), (0, 16));
    assert_eq!(compute_tls_slab_bytes([(0, 64), (0, 128)]), (0, 16));
    assert_eq!(compute_tls_slab_bytes([(24, 8), (32, 32)]), (64, 32));
    let (bytes, max_al) = compute_tls_slab_bytes([(96, 131_072)]);
    assert_eq!((bytes, max_al), (96_u64.saturating_add(WASM_PAGE_SIZE), 131_072));
}

#[test]
fn static_thread_context_isolates_per_thread_globals_and_pools_exited_instances() {
    run_async(async {
        let wasm_os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs: {e:?}"));
        let (os, mut proc_vm) =
            boot_pid1(&wasm_os, "/bin/static_ctx", build_minimal_static_wasm(), BaseImage::new())
                .await;
        assert_eq!(proc_vm.link_mode(), ThreadLinkMode::Static);

        let (mem, module) = (proc_vm.memory, proc_vm.module.clone());
        let (inst2, kb2) = instantiate_with_memory(os.linker(), &mut proc_vm.store, &module, mem)
            .await
            .unwrap_or_else(|e| panic!("instantiate tid 2: {e:?}"));
        let Some(Extern::Global(sp2)) = inst2.get_export(&mut proc_vm.store, "__stack_pointer") else {
            panic!("missing __stack_pointer");
        };
        let Some(Extern::Global(tls2)) = inst2.get_export(&mut proc_vm.store, "__tls_base") else {
            panic!("missing __tls_base");
        };
        sp2.set(&mut proc_vm.store, Val::I64(0x2_8000)).unwrap_or_else(|e| panic!("{e}"));
        tls2.set(&mut proc_vm.store, Val::I64(0x1_9000)).unwrap_or_else(|e| panic!("{e}"));
        if let Some(g) = kb2 {
            g.set(&mut proc_vm.store, Val::I64(0x2_f000)).unwrap_or_else(|e| panic!("{e}"));
        }
        proc_vm.insert_thread(
            2,
            ThreadVm {
                fiber: None,
                entry_boot_ptr: None,
                ctx: ThreadContext::Static(StaticThreadContext {
                    instance: inst2,
                    stack_pointer: sp2,
                    tls_base: tls2,
                    kb_global: kb2,
                    kb_addr: 0x2_f000,
                }),
            },
        );

        let sp1_before = thread_sp(&mut proc_vm, 1);
        assert_ne!(sp1_before, 0x2_8000);
        activate_thread_before_step(&os, &mut proc_vm, 2)
            .await
            .unwrap_or_else(|e| panic!("activate static tid 2: {e:?}"));
        save_thread_after_step(&mut proc_vm, 2);
        assert_eq!(thread_sp(&mut proc_vm, 1), sp1_before);
        assert_eq!(thread_sp(&mut proc_vm, 2), 0x2_8000);

        assert!(proc_vm.pop_pooled_thread_instance().is_none());
        proc_vm.abort_and_remove_thread(2);
        assert!(proc_vm.pop_pooled_thread_instance().is_some());

        let _ = finish_process(&os, proc_vm, 0).await;
        assert_eq!(wasm_os.budget().used(), 0);
    });
}

#[test]
fn dynamic_thread_context_swaps_globals_and_lazily_grows_over_aligned_dtv() {
    run_async(async {
        let wasm_os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs: {e:?}"));
        let mut base = BaseImage::new();
        base.insert_file("/lib/libtls.so", 0o755, build_tls_test_dso(64, 17, 0x55aa_1122_3344_7788));
        let (os, mut proc_vm) =
            boot_pid1(&wasm_os, "/bin/dyn_ctx", build_tls_test_pie(&["libtls.so"]), base).await;
        assert_eq!(proc_vm.link_mode(), ThreadLinkMode::Dynamic);

        let (entry_inst, t1_sp, t1_kb, t1_tbase, dso_inst, got_tls_var) = {
            let ds = proc_vm.dyn_state.as_ref().unwrap_or_else(|| panic!("expected dyn_state"));
            let Some(ThreadContext::Dynamic(d1)) = proc_vm.get_thread(1).map(|tv| &tv.ctx) else {
                panic!("expected dynamic ctx");
            };
            assert_eq!(d1.dso_tls_bases.len(), 2);
            let t1_tb = d1.dso_tls_bases.first().copied().unwrap_or(0);
            assert_ne!(t1_tb, 0);
            let inst0 = ds.modules.first().map(|m| m.instance).unwrap_or(d1.entry_instance);
            let got_g = *ds.got_mem.get("tls_var").unwrap_or_else(|| panic!("missing GOT.mem.tls_var"));
            (d1.entry_instance, d1.saved_sp, d1.kb_addr, t1_tb, inst0, got_g)
        };
        let Some(Extern::Global(tls_mirror)) = dso_inst.get_export(&mut proc_vm.store, "tls_mirror") else {
            panic!("missing tls_mirror");
        };
        let reloc_calls_fn = dso_inst
            .get_typed_func::<(), i32>(&mut proc_vm.store, "reloc_calls")
            .unwrap_or_else(|e| panic!("missing reloc_calls: {e}"));

        // Register `tid = 2` with an empty `dso_tls_bases` (`0 < 2`) to exercise lazy DTV growth.
        let t2_kb = t1_kb.saturating_add(256);
        {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e:?}"));
            k.threads.insert(2, ThreadEntry::new(1, 2, t2_kb));
            if let Some(p) = k.processes.get_mut(&1) {
                p.threads.push(2);
            }
        }
        proc_vm.insert_thread(
            2,
            ThreadVm {
                fiber: None,
                entry_boot_ptr: None,
                ctx: ThreadContext::Dynamic(DynamicThreadContext {
                    entry_instance: entry_inst,
                    saved_sp: 0x44_0000,
                    kb_addr: t2_kb,
                    dso_tls_bases: Vec::new(),
                }),
            },
        );

        activate_thread_before_step(&os, &mut proc_vm, 2)
            .await
            .unwrap_or_else(|e| panic!("activate tid 2: {e:?}"));
        let t2_tbase = proc_vm.get_thread(2).and_then(|tv| tv.ctx.dso_tls_bases().first().copied()).unwrap_or(0);
        let t2_tbase_u64 = u64::from_ne_bytes(t2_tbase.to_ne_bytes());
        assert!(t2_tbase != 0 && t2_tbase != t1_tbase);
        assert_eq!(t2_tbase_u64 % 131_072, 0, "must honor 128 KiB TLS alignment");

        let mem = proc_vm.memory;
        let seed_bytes = ProcMem::new(&mut proc_vm.store, mem)
            .unwrap_or_else(|e| panic!("ProcMem: {e:?}"))
            .read_bytes(t2_tbase_u64, 8)
            .unwrap_or_else(|e| panic!("read seed: {e:?}"));
        assert_eq!(seed_bytes.as_slice(), 0x55aa_1122_3344_7788_i64.to_le_bytes().as_slice());

        {
            let ds = proc_vm.dyn_state.as_ref().unwrap_or_else(|| panic!("ds"));
            assert_eq!(ds.stack_pointer.get(&mut proc_vm.store).i64(), Some(0x44_0000));
            assert_eq!(ds.kernel_block_ptr.get(&mut proc_vm.store).i64(), Some(i64::try_from(t2_kb).unwrap_or(0)));
        }
        assert_eq!(tls_mirror.get(&mut proc_vm.store).i64(), Some(t2_tbase.saturating_add(8)));
        assert_eq!(got_tls_var.get(&mut proc_vm.store).i64(), Some(t2_tbase.saturating_add(16)));

        // Consecutive activation of `tid = 2` skips `__wasm_apply_global_tls_relocs`.
        let calls_before = reloc_calls_fn.call_async(&mut proc_vm.store, ()).await.unwrap_or(0);
        activate_thread_before_step(&os, &mut proc_vm, 2).await.unwrap_or_else(|e| panic!("{e:?}"));
        let calls_after = reloc_calls_fn.call_async(&mut proc_vm.store, ()).await.unwrap_or(0);
        assert_eq!(calls_after, calls_before);

        // Mutate shared SP, save `tid = 2`, then switch back to `tid = 1`.
        if let Some(ds) = proc_vm.dyn_state.as_ref() {
            ds.stack_pointer.set(&mut proc_vm.store, Val::I64(0x43_ff80)).unwrap_or_else(|e| panic!("{e}"));
        }
        save_thread_after_step(&mut proc_vm, 2);
        assert_eq!((thread_sp(&mut proc_vm, 2), thread_sp(&mut proc_vm, 1)), (0x43_ff80, t1_sp));

        activate_thread_before_step(&os, &mut proc_vm, 1)
            .await
            .unwrap_or_else(|e| panic!("activate tid 1: {e:?}"));
        {
            let ds = proc_vm.dyn_state.as_ref().unwrap_or_else(|| panic!("ds"));
            assert_eq!(ds.stack_pointer.get(&mut proc_vm.store).i64(), Some(t1_sp));
            assert_eq!(ds.kernel_block_ptr.get(&mut proc_vm.store).i64(), Some(i64::try_from(t1_kb).unwrap_or(0)));
        }
        assert_eq!(tls_mirror.get(&mut proc_vm.store).i64(), Some(t1_tbase.saturating_add(8)));
        assert_eq!(got_tls_var.get(&mut proc_vm.store).i64(), Some(t1_tbase.saturating_add(16)));
        assert_eq!(reloc_calls_fn.call_async(&mut proc_vm.store, ()).await.unwrap_or(0), calls_after.saturating_add(1));

        let vmas = {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e:?}"));
            let v = k.threads.remove(&2).map(|t| t.tls_vmas).unwrap_or_default();
            if let Some(p) = k.processes.get_mut(&1) {
                p.threads.retain(|&id| id != 2);
            }
            v
        };
        assert_eq!(vmas.len(), 1);
        proc_vm.abort_and_remove_thread(2);
        for (addr, len) in vmas {
            free_kernel_vma(&os, &mut proc_vm.store, mem, 1, addr, len).unwrap_or_else(|e| panic!("{e:?}"));
        }
        let _ = finish_process(&os, proc_vm, 0).await;
        assert_eq!(wasm_os.budget().used(), 0);
    });
}
