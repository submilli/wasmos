//! Tests for configurable `TASK_SIZE` (`256 GiB` default), immovable `memory64` reservation
//! enforcement, and guard-zone index clamping in Cranelift (`docs/arch.md` §6.1, §15).

#![allow(clippy::panic)]

mod support;
mod wasm_builders;

use std::sync::Arc;

use support::{Arg, OsConfig, WasmProg, decode_i64s, new_host, run_os_blocking, wasm_config};
use wasm_builders::{WasmMod, op_mem};
use wasmos_abi::linux::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};
use wasmos_abi::{DEFAULT_TASK_SIZE, Errno};
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, GuestFault, Host, KernelError};
use wasmtime::{Config, Engine, Extern, Instance, Memory, MemoryTypeBuilder, Module, Store, Trap};

fn immovable_engine(reservation: u64, guard_size: u64) -> Engine {
    let mut cfg = Config::new();
    cfg.wasm_memory64(true);
    cfg.wasm_threads(true);
    cfg.memory_reservation(reservation);
    cfg.memory_guard_size(guard_size);
    cfg.memory_may_move(false);
    Engine::new(&cfg).unwrap_or_else(|e| panic!("Engine::new: {e:#}"))
}

fn build_mem64_probe_wasm() -> Vec<u8> {
    let mut m = WasmMod {
        import_mem64_min: Some(1),
        exports: vec![
            ("load_off0", 0x00, 0),
            ("load_off64", 0x00, 1),
            ("load_off256m", 0x00, 2),
            ("load_off3g", 0x00, 3),
            ("store_off0", 0x00, 4),
            ("struct16_sum", 0x00, 5),
        ],
        ..WasmMod::default()
    };
    let ty_load = m.add_type(&[0x7e], &[0x7e]);
    let ty_store = m.add_type(&[0x7e, 0x7e], &[]);

    for &off in &[0_u64, 64, 256 << 20, 3 << 30] {
        let mut body = vec![0x20, 0x00]; // local.get 0
        op_mem(&mut body, 0x29, 3, off); // i64.load align=8 offset=off
        m.defined_funcs.push((ty_load, Vec::new(), body));
    }

    let mut st_body = vec![0x20, 0x00, 0x20, 0x01]; // local.get 0, local.get 1
    op_mem(&mut st_body, 0x37, 3, 0); // i64.store align=8 offset=0
    m.defined_funcs.push((ty_store, Vec::new(), st_body));

    // Sum 16 consecutive i64 fields `[ptr + 0] .. [ptr + 120]` off a single base pointer.
    let mut sum_body = Vec::new();
    for field_idx in 0_u64..16 {
        sum_body.extend_from_slice(&[0x20, 0x00]); // local.get 0
        op_mem(&mut sum_body, 0x29, 3, field_idx.saturating_mul(8));
        if field_idx > 0 {
            sum_body.push(0x7c); // i64.add
        }
    }
    m.defined_funcs.push((ty_load, Vec::new(), sum_body));

    m.encode()
}

fn assert_oob_trap<T: std::fmt::Debug>(res: wasmtime::Result<T>, ctx: &str) {
    let Err(err) = res else {
        panic!("{ctx}: expected MemoryOutOfBounds trap, got: {res:?}");
    };
    let trap = err
        .downcast_ref::<Trap>()
        .copied()
        .unwrap_or_else(|| panic!("{ctx}: expected Wasm Trap, got: {err:#}"));
    assert_eq!(
        trap,
        Trap::MemoryOutOfBounds,
        "{ctx}: expected MemoryOutOfBounds"
    );
}

#[test]
fn default_task_size_is_256_gib_and_exceeding_task_size_returns_enomem() {
    assert_eq!(DEFAULT_TASK_SIZE, 256 << 30);

    let default_host = Host::new().unwrap_or_else(|e| panic!("Host::new: {e:?}"));
    assert_eq!(default_host.task_size(), 256 << 30);

    let default_os = new_host()
        .create_os(OsConfig { memory_max: 64 << 20, ..OsConfig::default() })
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    assert_eq!(default_os.task_size(), 256 << 30);

    for bad_task_size in [0_u64, 4096, 100_000] {
        let res = Host::with_task_size(None, DEFAULT_MODULE_CACHE_BYTES, bad_task_size);
        assert!(matches!(
            res,
            Err(KernelError::Guest(GuestFault::InvalidBinary {
                errno: Errno::Einval,
                ..
            }))
        ));
    }

    // Configure a 4 MiB per-process `TASK_SIZE` with a 64 MiB OS budget: `mmap` asking for 8 MiB
    // must fail cleanly with `-ENOMEM` (never crashing the guest or host).
    let small_ts_host = Arc::new(
        Host::with_task_size(None, DEFAULT_MODULE_CACHE_BYTES, 4 << 20)
            .unwrap_or_else(|e| panic!("Host::with_task_size: {e:?}")),
    );
    let small_ts_os = small_ts_host
        .create_os(OsConfig { memory_max: 64 << 20, ..OsConfig::default() })
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    assert_eq!(small_ts_os.task_size(), 4 << 20);
    drop(small_ts_os);

    let mut p = WasmProg::new().with_kernel_block();
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(8 << 20),
            Arg::I32(PROT_READ | PROT_WRITE),
            Arg::I32(MAP_PRIVATE | MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let wasm = p.finish();
    let cfg = OsConfig {
        memory_max: 64 << 20,
        ..wasm_config(&wasm, &["/bin/mmap-over-ts"], &[], b"")
    };
    let out = run_os_blocking(&small_ts_host, cfg).unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![Errno::Enomem.to_syscall_ret()]);

}

#[test]
fn immovable_engine_rejects_memory_minimum_exceeding_reservation() {
    let engine = immovable_engine(2 << 20, 2 << 30);
    let mut store = Store::new(&engine, ());

    // 32 pages = 2 MiB == reservation: succeeds.
    let mut ok_ty = MemoryTypeBuilder::default();
    ok_ty.memory64(true);
    ok_ty.min(32);
    let ok_built = ok_ty.build().unwrap_or_else(|e| panic!("build: {e:#}"));
    assert!(Memory::new(&mut store, ok_built).is_ok());

    // 33 pages = 2 MiB + 64 KiB > reservation: rejected so `[reservation, reservation + guard)`
    // can never become accessible via an imported memory.
    let mut over_ty = MemoryTypeBuilder::default();
    over_ty.memory64(true);
    over_ty.min(33);
    let over_built = over_ty.build().unwrap_or_else(|e| panic!("build: {e:#}"));
    assert!(
        Memory::new(&mut store, over_built).is_err(),
        "immovable engine must reject Memory::new with minimum > memory_reservation"
    );
}

#[test]
fn guard_zone_clamping_preserves_exact_oob_traps_across_all_boundaries() {
    let reservation = 16_u64 << 20; // 16 MiB
    let engine = immovable_engine(reservation, 2 << 30);
    let wasm = build_mem64_probe_wasm();
    let module = Module::new(&engine, &wasm).unwrap_or_else(|e| panic!("Module::new: {e:#}"));

    let mut store = Store::new(&engine, ());
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(2); // 128 KiB = 0x2_0000 bytes accessible
    let mem = Memory::new(
        &mut store,
        mem_ty.build().unwrap_or_else(|e| panic!("build: {e:#}")),
    )
    .unwrap_or_else(|e| panic!("Memory::new: {e:#}"));

    let inst = Instance::new(&mut store, &module, &[Extern::Memory(mem)])
        .unwrap_or_else(|e| panic!("Instance::new: {e:#}"));
    let load_off0 = inst
        .get_typed_func::<i64, i64>(&mut store, "load_off0")
        .unwrap_or_else(|e| panic!("load_off0: {e:#}"));
    let load_off64 = inst
        .get_typed_func::<i64, i64>(&mut store, "load_off64")
        .unwrap_or_else(|e| panic!("load_off64: {e:#}"));
    let load_off256m = inst
        .get_typed_func::<i64, i64>(&mut store, "load_off256m")
        .unwrap_or_else(|e| panic!("load_off256m: {e:#}"));
    let load_off3g = inst
        .get_typed_func::<i64, i64>(&mut store, "load_off3g")
        .unwrap_or_else(|e| panic!("load_off3g: {e:#}"));
    let store_off0 = inst
        .get_typed_func::<(i64, i64), ()>(&mut store, "store_off0")
        .unwrap_or_else(|e| panic!("store_off0: {e:#}"));

    // Last valid 8-byte slot in 128 KiB (`0x1_fff8 .. 0x2_0000`).
    store_off0
        .call(&mut store, (0x1_fff8, 0x1122_3344_5566_7788_i64))
        .unwrap_or_else(|e| panic!("in-bounds store failed: {e:#}"));
    assert_eq!(
        load_off0
            .call(&mut store, 0x1_fff8)
            .unwrap_or_else(|e| panic!("in-bounds load_off0: {e:#}")),
        0x1122_3344_5566_7788_i64
    );
    assert_eq!(
        load_off64
            .call(&mut store, 0x1_ffb8)
            .unwrap_or_else(|e| panic!("in-bounds load_off64: {e:#}")),
        0x1122_3344_5566_7788_i64
    );

    // Every OOB boundary — page straddle, unmapped reservation interior, exact reservation,
    // reservation + 1, high-bit pointers, and u64::MAX (-1) — must trap with MemoryOutOfBounds.
    let res_i64 = i64::try_from(reservation).unwrap_or(0);
    for &(label, addr) in &[
        ("straddle 1 byte past len", 0x1_fff9_i64),
        ("exact len", 0x2_0000_i64),
        ("unmapped inside reservation", 0x80_0000_i64),
        ("reservation - 4", res_i64.saturating_sub(4)),
        ("exact reservation", res_i64),
        ("reservation + 1", res_i64.saturating_add(1)),
        ("1 TiB high bits", 1_i64 << 40),
        ("u64::MAX (-1)", -1_i64),
    ] {
        assert_oob_trap(load_off0.call(&mut store, addr), label);
        assert_oob_trap(load_off64.call(&mut store, addr), label);
        assert_oob_trap(load_off256m.call(&mut store, addr), label);
        assert_oob_trap(load_off3g.call(&mut store, addr), label);
        assert_oob_trap(store_off0.call(&mut store, (addr, 0xdead_beef)), label);
    }

    // Store remains healthy and prior valid data at the boundary is intact.
    assert_eq!(
        load_off0
            .call(&mut store, 0x1_fff8)
            .unwrap_or_else(|e| panic!("post-trap load_off0: {e:#}")),
        0x1122_3344_5566_7788_i64
    );
}

#[test]
fn guard_zone_clamping_shrinks_multi_field_struct_codegen_via_gvn_and_offset_folding() {
    let wasm = build_mem64_probe_wasm();
    let fast_engine = immovable_engine(16 << 30, 2 << 30);
    let unguarded_engine = immovable_engine(16 << 30, 0);

    let fast_mod = Module::new(&fast_engine, &wasm).unwrap_or_else(|e| panic!("fast: {e:#}"));
    let unguarded_mod =
        Module::new(&unguarded_engine, &wasm).unwrap_or_else(|e| panic!("unguarded: {e:#}"));

    let fast_len = fast_mod
        .functions()
        .last()
        .map_or(0, |f| f.len);
    let unguarded_len = unguarded_mod
        .functions()
        .last()
        .map_or(0, |f| f.len);

    assert!(
        fast_len > 0 && fast_len.saturating_mul(2) < unguarded_len,
        "guard-zone clamping (`struct16_sum` = {fast_len} B) must be < 50% of per-field adjusted-bound codegen ({unguarded_len} B)",
    );

    let mut store = Store::new(&fast_engine, ());
    let mut mem_ty = MemoryTypeBuilder::default();
    mem_ty.memory64(true);
    mem_ty.min(1);
    let mem = Memory::new(
        &mut store,
        mem_ty.build().unwrap_or_else(|e| panic!("build: {e:#}")),
    )
    .unwrap_or_else(|e| panic!("Memory::new: {e:#}"));
    let inst = Instance::new(&mut store, &fast_mod, &[Extern::Memory(mem)])
        .unwrap_or_else(|e| panic!("Instance::new: {e:#}"));
    let store_off0 = inst
        .get_typed_func::<(i64, i64), ()>(&mut store, "store_off0")
        .unwrap_or_else(|e| panic!("store_off0: {e:#}"));
    for i in 0_usize..16 {
        let off = i64::try_from(0x100_usize.saturating_add(i.saturating_mul(8))).unwrap_or(0);
        let val = i64::try_from(i.saturating_add(1)).unwrap_or(0);
        store_off0
            .call(&mut store, (off, val))
            .unwrap_or_else(|e| panic!("store_off0: {e:#}"));
    }
    let struct16_sum = inst
        .get_typed_func::<i64, i64>(&mut store, "struct16_sum")
        .unwrap_or_else(|e| panic!("struct16_sum: {e:#}"));

    assert_eq!(
        struct16_sum
            .call(&mut store, 0x100)
            .unwrap_or_else(|e| panic!("struct16_sum: {e:#}")),
        136
    );
    assert_oob_trap(struct16_sum.call(&mut store, -1), "struct16_sum(-1)");
    assert_oob_trap(
        struct16_sum.call(&mut store, 0xfff0),
        "struct16_sum straddling 64 KiB",
    );
}
