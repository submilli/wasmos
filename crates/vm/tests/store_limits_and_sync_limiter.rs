//! The limits of one process's store (`docs/arch.md` §3.7; `docs/arch-plan.md` M1-11): what
//! counts against `StoreResourceLimits::instances` (a module, so a library `dlopen` loads) and
//! what does not (a thread, which runs in the instances the process has), and the process
//! memory, which only the kernel grows.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, OsConfig, TargetHeader, WasmProg, decode_i64s, linux,
    lookup_by_import_name, new_host, passive_data, push_section, push_sleb, push_str, push_uleb,
    run_wasm, strs, test_runtime, wasm_config,
};
use wasmos_abi::syscalls::WasmScalar;
use wasmos_vm::StoreResourceLimits;

const THREAD_CLONE_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn emit_i32(b: &mut Vec<u8>, v: i32) {
    b.push(0x41);
    push_sleb(b, i64::from(v));
}

fn emit_i64(b: &mut Vec<u8>, v: i64) {
    b.push(0x42);
    push_sleb(b, v);
}

fn emit_call(b: &mut Vec<u8>, idx: u32) {
    b.push(0x10);
    push_uleb(b, u64::from(idx));
}

fn emit_futex_wait_zero(p: &mut WasmProg, addr: i64, tmp_i32: u32) {
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(tmp_i32);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(addr),
            Arg::I32(0),
            Arg::LocalI32(tmp_i32),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

#[test]
fn threads_of_a_static_process_take_none_of_the_stores_instances() {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let boot = p.scratch(32 * 3);
    let ctids = p.scratch(8 * 3);
    let gate = p.scratch(8 * 3);
    let stacks = p.scratch(4096 * 3);

    let f_futex = p.import_sys("SYS_futex");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");

    // Worker waits on its own gate address (`boot_ptr[0]`) becoming 1, then exits.
    let mut th = Vec::new();
    th.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    th.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x00, 0x28, 0x02, 0x00, 0x45, 0x04, 0x40]);
    th.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x00]);
    emit_i32(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.extend_from_slice(&[0x1a, 0x0c, 0x01, 0x05, 0x0c, 0x02, 0x0b, 0x0b, 0x0b]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    let ctid_tmp = p.local_i32();
    let clone_slot = |p: &mut WasmProg, slot: i64| {
        let b = boot.saturating_add(slot.saturating_mul(32));
        let c = ctids.saturating_add(slot.saturating_mul(8));
        let g = gate.saturating_add(slot.saturating_mul(8));
        let sp = stacks.saturating_add(slot.saturating_add(1).saturating_mul(4096)) & !15;
        p.store_i32_at(g, 0);
        p.store_i64_at(b, g);
        p.store_i32_at(c, 1);
        p.record_sys(
            "SYS_thread_clone",
            &[
                Arg::U64(THREAD_CLONE_FLAGS),
                Arg::I64(sp),
                Arg::I64(0),
                Arg::I64(b),
                Arg::I64(c),
            ],
        );
    };
    let wake_slot = |p: &mut WasmProg, slot: i64| {
        let g = gate.saturating_add(slot.saturating_mul(8));
        p.store_i32_at(g, 1);
        p.sys(
            "SYS_futex",
            &[Arg::I64(g), Arg::I32(1), Arg::I32(1), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
        );
        p.drop_top();
    };

    // The store may hold one instance, and the program is it. A thread is a thread of the
    // engine in that instance with globals of its own, so three at once are all admitted:
    // what bounds the threads of an OS is `pids.max` and the budget (`thread_limits.rs`).
    clone_slot(&mut p, 0);
    clone_slot(&mut p, 1);
    clone_slot(&mut p, 2);

    // Release and join slot 0, then make a thread in its place.
    wake_slot(&mut p, 0);
    emit_futex_wait_zero(&mut p, ctids, ctid_tmp);
    clone_slot(&mut p, 0);

    for slot in 0..3_i64 {
        wake_slot(&mut p, slot);
    }
    for slot in 0..3_i64 {
        emit_futex_wait_zero(&mut p, ctids.saturating_add(slot.saturating_mul(8)), ctid_tmp);
    }

    let wasm = p.finish();
    let limits = StoreResourceLimits {
        instances: 1,
        tables: 1,
        memories: 1,
        regions: 0,
        region_heat: 0,
    };
    let cfg = OsConfig {
        memory_max: 32 << 20,
        store_limits: limits,
        ..wasm_config(&wasm, &["/bin/cap_test"], &[], b"")
    };
    let os = new_host().create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e:?}"));
    assert_eq!(os.store_limits(), limits);

    let (out, budget) = test_runtime().block_on(async {
        let handle = os.start().await.unwrap_or_else(|e| panic!("cap_test start: {e:?}"));
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("cap_test failed: {e:?}"));
        (out, budget)
    });
    assert_eq!(out.exit_code, 0);
    let tids = decode_i64s(&out.stdout);
    assert_eq!(tids.len(), 4, "four clone results: {tids:?}");
    assert!(
        tids.iter().all(|&tid| tid > 1),
        "every thread is admitted by a store that may hold one instance: {tids:?}"
    );
    let mut distinct = tids.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 4, "each thread has a tid of its own: {tids:?}");
    assert_eq!(budget.used(), 0);
}

fn build_min_dso(name: &str, is_pie: bool, needed: &[&str], dlopen_path: Option<&str>) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut tgt = Vec::new();
    push_str(&mut tgt, "submilli.target");
    tgt.extend_from_slice(&TargetHeader { major: 2, minor: 0, profile: 0, flags: 0 }.encode());
    push_section(&mut wasm, 0, &tgt);

    let mut dl = Vec::new();
    push_str(&mut dl, "dylink.0");
    dl.push(1);
    let mut mem_info = Vec::new();
    push_uleb(&mut mem_info, 128);
    push_uleb(&mut mem_info, 4);
    push_uleb(&mut mem_info, 0);
    push_uleb(&mut mem_info, 0);
    push_uleb(&mut dl, u64::try_from(mem_info.len()).unwrap_or(0));
    dl.extend_from_slice(&mem_info);
    if !needed.is_empty() {
        dl.push(2);
        let mut need = Vec::new();
        push_uleb(&mut need, u64::try_from(needed.len()).unwrap_or(0));
        for n in needed {
            push_str(&mut need, n);
        }
        push_uleb(&mut dl, u64::try_from(need.len()).unwrap_or(0));
        dl.extend_from_slice(&need);
    }
    push_section(&mut wasm, 0, &dl);

    let syscalls: &[&str] = if is_pie { &["SYS_dlopen", "SYS_write", "SYS_exit_group"] } else { &[] };
    let mut types = Vec::new();
    push_uleb(&mut types, u64::try_from(syscalls.len().saturating_add(1)).unwrap_or(1));
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    for &s in syscalls {
        let spec = lookup_by_import_name(s).unwrap_or_else(|| panic!("missing {s}"));
        types.push(0x60);
        push_uleb(&mut types, u64::try_from(spec.params.len()).unwrap_or(0));
        for p in spec.params {
            types.push(match p { WasmScalar::I32 => 0x7f, WasmScalar::I64 => 0x7e });
        }
        types.extend_from_slice(&[0x01, 0x7e]);
    }
    push_section(&mut wasm, 1, &types);

    let mut imps = Vec::new();
    push_uleb(&mut imps, u64::try_from(6_usize.saturating_add(syscalls.len())).unwrap_or(6));
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x01]);
    push_str(&mut imps, "env");
    push_str(&mut imps, "__indirect_function_table");
    imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    for (m, n, mutab) in [
        ("env", "__memory_base", 0x00_u8),
        ("env", "__table_base", 0x00),
        ("env", "__stack_pointer", 0x01),
        ("submilli", "__kernel_block", 0x01),
    ] {
        push_str(&mut imps, m);
        push_str(&mut imps, n);
        imps.extend_from_slice(&[0x03, 0x7e, mutab]);
    }
    for (i, &s) in syscalls.iter().enumerate() {
        push_str(&mut imps, "linux");
        push_str(&mut imps, s);
        imps.push(0x00);
        push_uleb(&mut imps, u64::try_from(i.saturating_add(1)).unwrap_or(1));
    }
    push_section(&mut wasm, 2, &imps);

    push_section(&mut wasm, 3, &[0x01, 0x00]);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 1);
    push_str(&mut exps, if is_pie { "_start" } else { name });
    exps.push(0x00);
    push_uleb(&mut exps, u64::try_from(syscalls.len()).unwrap_or(0));
    push_section(&mut wasm, 7, &exps);

    let mut body = Vec::new();
    if is_pie {
        body.extend_from_slice(&[0x01, 0x01, 0x7e]); // 1 i64 local
        body.extend_from_slice(&[0x23, 0x00]);
        emit_i32(&mut body, 2);
        body.extend_from_slice(&[0x23, 0x00, 0x42, 0x20, 0x7c]);
        emit_i64(&mut body, 8);
        body.extend_from_slice(&[0x23, 0x00, 0x42, 0x40, 0x7c]);
        emit_i64(&mut body, 64);
        emit_call(&mut body, 0);
        body.extend_from_slice(&[0x21, 0x00]);
        body.extend_from_slice(&[0x23, 0x00, 0x42, 0x18, 0x7c, 0x20, 0x00, 0x37, 0x03, 0x00]);
        emit_i32(&mut body, 1);
        body.extend_from_slice(&[0x23, 0x00, 0x42, 0x18, 0x7c]);
        emit_i64(&mut body, 8);
        emit_call(&mut body, 1);
        body.push(0x1a);
        emit_i32(&mut body, 0);
        emit_call(&mut body, 2);
        body.push(0x1a);
    } else {
        body.push(0x00);
    }
    body.push(0x0b);
    let mut code = vec![0x01];
    push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
    code.extend_from_slice(&body);
    push_section(&mut wasm, 10, &code);

    if let Some(path) = dlopen_path {
        let mut bytes = path.as_bytes().to_vec();
        bytes.push(0);
        let mut data = vec![0x01, 0x00, 0x23, 0x00, 0x0b];
        push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
        data.extend_from_slice(&bytes);
        push_section(&mut wasm, 11, &data);
    }
    passive_data(&wasm)
}

#[test]
fn sync_limiter_handles_on_fiber_mmap_growth_rejects_guest_grow_and_caps_dlopen_instances() {
    // Part A: synchronous `Memory::grow` inside a syscall on a fiber + guest `memory.grow` denied.
    let mut p = WasmProg::new().with_mem_pages(4);
    let mmap_ptr = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(256 * 1024),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.local_set(mmap_ptr);
    p.local_get(mmap_ptr);
    p.i64_const(0x1234_5678_9abc_def0);
    p.raw(&[0x37, 0x03, 0x00]);
    p.local_get(mmap_ptr);
    p.raw(&[0x29, 0x03, 0x00]);
    let read_back = p.local_i64();
    p.local_set(read_back);
    p.record_local_i64(read_back);
    p.i64_const(1);
    p.raw(&[0x40, 0x00]); // memory.grow 0
    let grow_res = p.local_i64();
    p.local_set(grow_res);
    p.record_local_i64(grow_res);
    let out = run_wasm(&p.finish(), &["/bin/sync_grow"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![0x1234_5678_9abc_def0, -1]);

    // Part B: `dylink.0` `dlopen` hitting explicit per-Store instance cap fails cleanly (`0`).
    let pie = build_min_dso("main", true, &["liba.so"], Some("/lib/libb.so"));
    let liba = build_min_dso("liba_fn", false, &[], None);
    let libb = build_min_dso("libb_fn", false, &[], None);
    let mut base = BaseImage::new();
    base.insert_file("/bin/pie_cap", 0o755, pie);
    base.insert_file("/lib/liba.so", 0o755, liba);
    base.insert_file("/lib/libb.so", 0o755, libb);

    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/pie_cap"]),
        env: strs(&["LD_LIBRARY_PATH=/lib"]),
        memory_max: 32 << 20,
        store_limits: StoreResourceLimits {
            instances: 2, // PIE (1) + liba.so (2); dlopen(libb.so) would be 3 -> rejected cleanly
            tables: 2,
            memories: 1,
            regions: 0,
            region_heat: 0,
        },
        ..OsConfig::default()
    };
    let (out, budget) = test_runtime().block_on(async {
        let os = new_host().create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e:?}"));
        let handle = os.start().await.unwrap_or_else(|e| panic!("pie_cap start: {e:?}"));
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("pie_cap failed: {e:?}"));
        (out, budget)
    });
    assert_eq!(out.exit_code, 0, "exceeding Store instance cap in dlopen must not crash the process");
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![0],
        "dlopen must return NULL (0) when per-Store instance limit is reached"
    );
    assert_eq!(budget.used(), 0);
}
