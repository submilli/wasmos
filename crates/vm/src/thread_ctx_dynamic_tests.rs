//! The per-thread context of a dynamically linked process: a thread's own globals over one set
//! of instances, and its TLS blocks for the libraries loaded since it last ran.

use wasmos_kernel::mem::GuestMemory;
use wasmos_kernel::state::ThreadEntry;
use wasmos_wasm_engine::Extern;

use super::*;
use crate::guest_mem::ProcMem;
use crate::memory::free_kernel_vma;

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

#[test]
fn dynamic_thread_context_keeps_each_threads_globals_and_lazily_grows_over_aligned_dtv() {
    run_async(async {
        let mut base = BaseImage::new();
        base.insert_file("/lib/libtls.so", 0o755, build_tls_test_dso(64, 17, 0x55aa_1122_3344_7788));
        let (handle, mut proc_vm) =
            boot_pid1("/bin/dyn_ctx", build_tls_test_pie(&["libtls.so"]), base).await;
        let os = Arc::clone(handle.os());
        assert_eq!(proc_vm.link_mode(), ThreadLinkMode::Dynamic);

        let (entry_inst, t1_kb, t1_tbase, dso_inst, got_tls_var, sp, kb) = {
            let ds = proc_vm.dyn_state.as_ref().unwrap_or_else(|| panic!("expected dyn_state"));
            let Some(ThreadContext::Dynamic(d1)) = proc_vm.get_thread(1).map(|tv| &tv.ctx) else {
                panic!("expected dynamic ctx");
            };
            assert_eq!(d1.dso_tls_bases.len(), 2);
            let t1_tb = d1.dso_tls_bases.first().copied().unwrap_or(0);
            assert_ne!(t1_tb, 0);
            let inst0 = ds.modules.first().map(|m| m.instance).unwrap_or(d1.entry_instance);
            let got_g = *ds.got_mem.get("tls_var").unwrap_or_else(|| panic!("missing GOT.mem.tls_var"));
            (d1.entry_instance, d1.kb_addr, t1_tb, inst0, got_g, ds.stack_pointer, ds.kernel_block_ptr)
        };
        let t1_sp = thread_sp(&proc_vm, 1);
        let Ok(Some(Extern::Global(tls_mirror))) = dso_inst.export(&proc_vm.store, "tls_mirror") else {
            panic!("missing tls_mirror");
        };
        let reloc_calls_fn = dso_inst
            .func(&proc_vm.store, "reloc_calls")
            .unwrap_or_else(|e| panic!("reloc_calls: {e}"))
            .unwrap_or_else(|| panic!("missing reloc_calls"));
        let reloc_calls = |proc_vm: &mut ProcessVm| {
            let out = proc_vm.store.call(reloc_calls_fn, &[]).unwrap_or_else(|e| panic!("reloc_calls: {e:?}"));
            out.first().and_then(Val::i32).unwrap_or_else(|| panic!("reloc_calls returned {out:?}"))
        };
        // What thread 1 has for the library's TLS, which nothing below may change.
        let t1_own = [
            (kb, Some(t1_kb.cast_signed())),
            (tls_mirror, Some(t1_tbase.saturating_add(8))),
            (got_tls_var, Some(t1_tbase.saturating_add(16))),
        ];
        for (global, want) in t1_own {
            assert_eq!(thread_i64(&proc_vm, 1, global), want);
        }

        // Register `tid = 2` as a thread is made (its creator's globals, then its own stack
        // pointer and kernel block), with an empty `dso_tls_bases` (`0 < 2`) to exercise
        // lazy DTV growth.
        let t2_kb = t1_kb.saturating_add(256);
        {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e:?}"));
            k.threads.insert(2, ThreadEntry::new(1, 2, t2_kb));
            if let Some(p) = k.processes.get_mut(&1) {
                p.threads.push(2);
            }
        }
        let (thread2, stack_guard) = unstarted_thread(&os, &proc_vm);
        let thread1 = proc_vm.engine_thread(1).unwrap_or_else(|| panic!("tid 1 has no engine thread"));
        thread2.copy_globals_from(thread1).unwrap_or_else(|e| panic!("{e}"));
        thread2.set_global(sp, Val::I64(0x44_0000)).unwrap_or_else(|e| panic!("{e}"));
        thread2.set_global(kb, Val::I64(t2_kb.cast_signed())).unwrap_or_else(|e| panic!("{e}"));
        let fiber = entry_fiber(&proc_vm.store, thread2, stack_guard, &entry_inst, None)
            .unwrap_or_else(|e| panic!("entry fiber tid 2: {e:?}"));
        proc_vm.insert_thread(
            2,
            ThreadVm {
                fiber: Some(fiber),
                entry_boot_ptr: None,
                ctx: ThreadContext::Dynamic(DynamicThreadContext {
                    entry_instance: entry_inst,
                    kb_addr: t2_kb,
                    dso_tls_bases: Vec::new(),
                }),
            },
        );

        activate_thread_before_step(&os, &mut proc_vm, 2)
            .unwrap_or_else(|e| panic!("activate tid 2: {e:?}"));
        let t2_tbase = proc_vm.get_thread(2).and_then(|tv| tv.ctx.dso_tls_bases().first().copied()).unwrap_or(0);
        let t2_tbase_u64 = t2_tbase.cast_unsigned();
        assert!(t2_tbase != 0 && t2_tbase != t1_tbase);
        assert_eq!(t2_tbase_u64 % 131_072, 0, "must honor 128 KiB TLS alignment");

        let mem = proc_vm.memory;
        let seed_bytes = ProcMem::new(&proc_vm.store, mem)
            .unwrap_or_else(|e| panic!("ProcMem: {e:?}"))
            .read_bytes(t2_tbase_u64, 8)
            .unwrap_or_else(|e| panic!("read seed: {e:?}"));
        assert_eq!(seed_bytes.as_slice(), 0x55aa_1122_3344_7788_i64.to_le_bytes().as_slice());

        // Thread 2 has its own, and thread 1 still has what it had.
        let t2_own = [
            (sp, Some(0x44_0000)),
            (kb, Some(t2_kb.cast_signed())),
            (tls_mirror, Some(t2_tbase.saturating_add(8))),
            (got_tls_var, Some(t2_tbase.saturating_add(16))),
        ];
        for (global, want) in t2_own {
            assert_eq!(thread_i64(&proc_vm, 2, global), want);
        }
        for (global, want) in t1_own {
            assert_eq!(thread_i64(&proc_vm, 1, global), want);
        }
        assert_eq!(thread_sp(&proc_vm, 1), t1_sp);

        // A switch between threads writes nothing: readying either thread again runs no
        // `__wasm_apply_global_tls_relocs`.
        let calls_before = reloc_calls(&mut proc_vm);
        activate_thread_before_step(&os, &mut proc_vm, 2).unwrap_or_else(|e| panic!("{e:?}"));
        activate_thread_before_step(&os, &mut proc_vm, 1).unwrap_or_else(|e| panic!("activate tid 1: {e:?}"));
        let calls_after = reloc_calls(&mut proc_vm);
        assert_eq!(calls_after, calls_before);

        // What is done on the store for thread 2 (loading a library) is done with thread 2's
        // globals, which it gets back changed; thread 1 gets what the process shares of them
        // and then its own back, its TLS relocations run once more.
        lend_thread_globals(&mut proc_vm, 2).unwrap_or_else(|e| panic!("lend: {e:?}"));
        assert_eq!(proc_vm.store.global(sp).ok().and_then(|v| v.i64()), Some(0x44_0000));
        assert_eq!(proc_vm.store.global(kb).ok().and_then(|v| v.i64()), Some(t2_kb.cast_signed()));
        proc_vm.store.set_global(sp, Val::I64(0x43_ff80)).unwrap_or_else(|e| panic!("{e}"));
        return_thread_globals(&mut proc_vm, 2).unwrap_or_else(|e| panic!("return: {e:?}"));
        assert_eq!((thread_sp(&proc_vm, 2), thread_sp(&proc_vm, 1)), (0x43_ff80, t1_sp));
        for (global, want) in t2_own.into_iter().skip(1) {
            assert_eq!(thread_i64(&proc_vm, 2, global), want);
        }
        for (global, want) in t1_own {
            assert_eq!(thread_i64(&proc_vm, 1, global), want);
        }
        assert_eq!(reloc_calls(&mut proc_vm), calls_after.saturating_add(1));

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
            free_kernel_vma(&os, &proc_vm.store, mem, 1, addr, len).unwrap_or_else(|e| panic!("{e:?}"));
        }
        let _ = finish_process(&os, proc_vm, 0).await;
        assert_eq!(handle.budget().used(), 0);
    });
}
