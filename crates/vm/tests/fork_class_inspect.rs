//! Load-time `ForkClass` inspection tests: static binaries, dynamically linked `dylink.0`
//! combinations (`FORK_FROM_TABLE` + dynamic-linker table slots + runtime `dlsym` promotion),
//! and translated `linux/riscv64` ELF executables (`docs/arch.md` §8.7, §8.12; M3-08).

#![allow(clippy::panic)]

mod support;

use std::path::PathBuf;

use support::{
    BaseImage, DynMod, NetworkConfig, TargetHeader, VmRunConfig, WasmOs, WasmProg, WinSize,
    push_sleb, push_uleb,
};
use wasmos_vm::ForkClass;

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
const DMF: u32 = TargetHeader::FLAG_DYNCALL_MAY_FORK;
const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;

fn fixture(rel: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn empty_static(flags: u32) -> Vec<u8> {
    WasmProg::new().with_flags(flags).finish()
}

fn build_dylink_pair(
    pie_flags: u32,
    lib_flags: u32,
    take_lib_addr_via_got: bool,
) -> BaseImage {
    let mut lib = DynMod {
        target_flags: lib_flags,
        ..DynMod::default()
    };
    let t_void = lib.add_ty(&[], &[]);
    lib.add_fn(t_void, &[], "lib_entry", Vec::new());

    let mut pie = DynMod {
        needed: vec!["libsub.so"],
        target_flags: pie_flags,
        extra_global_imports: if take_lib_addr_via_got {
            vec![("GOT.func", "lib_entry")]
        } else {
            Vec::new()
        },
        ..DynMod::default()
    };
    let f_exit = pie.import_sys("SYS_exit_group");
    let t_start = pie.add_ty(&[], &[]);
    let mut b = vec![0x41, 0x00, 0x10];
    push_uleb(&mut b, u64::from(f_exit));
    b.push(0x1a);
    pie.add_fn(t_start, &[], "_start", b);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libsub.so", 0o755, lib.encode());
    base.insert_file("/bin/app", 0o755, pie.encode());
    base
}

#[test]
fn static_binaries_classify_into_all_four_fork_classes_without_leaking_resources() {
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));

    for (flags, expected, label) in [
        (0, ForkClass::CannotFork, "cannot fork"),
        (FI, ForkClass::NotReachableFromDynamic, "fork not reachable from dynamic code"),
        (FI | FFT, ForkClass::ReachableNotInstrumented, "reachable, not instrumented"),
        (FI | FFT | DMF, ForkClass::ReachableInstrumented, "reachable, instrumented"),
    ] {
        let wasm = empty_static(flags);
        let direct = os
            .inspect_binary("/bin/prog", &wasm)
            .unwrap_or_else(|e| panic!("inspect_binary({flags:#x}): {e:?}"));
        assert_eq!(direct.class, expected);
        assert_eq!(direct.class.as_str(), label);
        assert!(!direct.is_dynamic);
        assert!(!direct.is_riscv_aot);

        let mut base = BaseImage::new();
        base.insert_file("/bin/prog", 0o755, wasm);
        let loaded = rt
            .block_on(os.inspect_image_executable(base, "/bin/prog", &[], "/"))
            .unwrap_or_else(|e| panic!("inspect_image_executable({flags:#x}): {e:?}"));
        assert_eq!(loaded, direct);
    }

    assert_eq!(os.budget().used(), 0);
    assert_eq!(os.host().live_address_spaces(), 0);
}

#[test]
fn dynamic_load_combines_fork_from_table_with_dylink_assigned_table_slots() {
    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));

    // 1. PIE has FORK_INSTRUMENTED (no FORK_FROM_TABLE); libsub has flags = 0 and gets a
    //    GOT.func table slot. Non-forking lib must NOT promote the process to reachable.
    let info_non_fork_lib = rt
        .block_on(os.inspect_image_executable(
            build_dylink_pair(FI, 0, true),
            "/bin/app",
            &["LD_LIBRARY_PATH=/lib"],
            "/",
        ))
        .unwrap_or_else(|e| panic!("inspect 1: {e:?}"));
    assert_eq!(info_non_fork_lib.class, ForkClass::NotReachableFromDynamic);
    assert!(info_non_fork_lib.is_dynamic);
    assert_eq!(info_non_fork_lib.modules.len(), 2);
    assert!(info_non_fork_lib.fork_from_table_modules().is_empty());

    // 2. PIE has FORK_INSTRUMENTED; libsub has FORK_INSTRUMENTED (FORK_FROM_TABLE = 0) and
    //    no GOT.func slot -> still NotReachableFromDynamic.
    let info_no_slot = rt
        .block_on(os.inspect_image_executable(
            build_dylink_pair(FI, FI, false),
            "/bin/app",
            &["LD_LIBRARY_PATH=/lib"],
            "/",
        ))
        .unwrap_or_else(|e| panic!("inspect 2: {e:?}"));
    assert_eq!(info_no_slot.class, ForkClass::NotReachableFromDynamic);

    // 3. Same pair, now PIE imports `GOT.func.lib_entry` so the dynamic linker assigns a table
    //    slot to `libsub.so` -> promoted at load time (before `_start` runs) to
    //    `ReachableNotInstrumented`.
    let info_promoted = rt
        .block_on(os.inspect_image_executable(
            build_dylink_pair(FI, FI, true),
            "/bin/app",
            &["LD_LIBRARY_PATH=/lib"],
            "/",
        ))
        .unwrap_or_else(|e| panic!("inspect 3: {e:?}"));
    assert_eq!(info_promoted.class, ForkClass::ReachableNotInstrumented);
    assert_eq!(info_promoted.fork_from_table_modules(), vec!["/lib/libsub.so"]);
    let sub = info_promoted
        .modules
        .iter()
        .find(|m| m.path == "/lib/libsub.so")
        .unwrap_or_else(|| panic!("missing /lib/libsub.so in {info_promoted:?}"));
    assert_eq!(sub.dylink_table_slots, vec!["lib_entry".to_string()]);

    // 4. Same pair with `DYNCALL_MAY_FORK` on every loaded module -> `ReachableInstrumented`.
    let info_all_dmf = rt
        .block_on(os.inspect_image_executable(
            build_dylink_pair(FI | DMF, FI | DMF, true),
            "/bin/app",
            &["LD_LIBRARY_PATH=/lib"],
            "/",
        ))
        .unwrap_or_else(|e| panic!("inspect 4: {e:?}"));
    assert_eq!(info_all_dmf.class, ForkClass::ReachableInstrumented);
    assert!(info_all_dmf.all_dyncall_may_fork);

    // 5. Missing `DYNCALL_MAY_FORK` on only one module keeps it `ReachableNotInstrumented`.
    let info_partial_dmf = rt
        .block_on(os.inspect_image_executable(
            build_dylink_pair(FI | DMF, FI, true),
            "/bin/app",
            &["LD_LIBRARY_PATH=/lib"],
            "/",
        ))
        .unwrap_or_else(|e| panic!("inspect 5: {e:?}"));
    assert_eq!(info_partial_dmf.class, ForkClass::ReachableNotInstrumented);
    assert_eq!(info_partial_dmf.modules_without_dyncall_flag(), vec!["/lib/libsub.so"]);

    assert_eq!(os.budget().used(), 0);
    assert_eq!(os.host().live_address_spaces(), 0);
}

#[test]
fn runtime_dlsym_assigning_table_slot_updates_live_process_fork_class() {
    let mut lib = DynMod {
        target_flags: FI,
        ..DynMod::default()
    };
    let t_void = lib.add_ty(&[], &[]);
    lib.add_fn(t_void, &[], "target_fn", Vec::new());

    let mut pie = DynMod {
        mem_size: 4096,
        needed: vec!["libdyn.so"],
        target_flags: FI,
        ..DynMod::default()
    };
    let f_dlsym = pie.import_sys("SYS_dlsym");
    let f_exit = pie.import_sys("SYS_exit_group");
    let t_start = pie.add_ty(&[], &[]);
    // Write "target_fn\0" at __memory_base (global 0), then call SYS_dlsym(RTLD_DEFAULT=0, name, out, 0, 0).
    let mut b = Vec::new();
    for (i, &ch) in b"target_fn\0".iter().enumerate() {
        b.extend_from_slice(&[0x23, 0x00, 0x42]);
        push_sleb(&mut b, i64::try_from(i).unwrap_or(0));
        b.extend_from_slice(&[0x7c, 0x41]);
        push_sleb(&mut b, i64::from(ch));
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
    }
    b.extend_from_slice(&[0x42, 0x00]); // RTLD_DEFAULT
    b.extend_from_slice(&[0x23, 0x00]); // name ptr = __memory_base
    b.extend_from_slice(&[0x23, 0x00, 0x42, 0x40, 0x7c]); // out ptr = __memory_base + 64
    b.extend_from_slice(&[0x42, 0x00, 0x42, 0x00]); // err_buf, err_cap
    b.push(0x10);
    push_uleb(&mut b, u64::from(f_dlsym));
    b.push(0x1a);
    b.extend_from_slice(&[0x41, 0x00, 0x10]);
    push_uleb(&mut b, u64::from(f_exit));
    b.push(0x1a);
    pie.add_fn(t_start, &[], "_start", b);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libdyn.so", 0o755, lib.encode());
    base.insert_file("/bin/dlsym_app", 0o755, pie.encode());

    let os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));

    // Before `_start` runs, no table slot is assigned yet -> NotReachableFromDynamic.
    let pre = rt
        .block_on(os.inspect_image_executable(
            base.clone(),
            "/bin/dlsym_app",
            &["LD_LIBRARY_PATH=/lib"],
            "/",
        ))
        .unwrap_or_else(|e| panic!("pre-inspect: {e:?}"));
    assert_eq!(pre.class, ForkClass::NotReachableFromDynamic);

    // After `_start` calls `dlsym("target_fn")`, the slot is assigned -> ReachableNotInstrumented!
    let out = rt
        .block_on(os.run_vm(
            VmRunConfig {
                base_image: base,
                binds: Vec::new(),
                argv: vec!["/bin/dlsym_app".to_string()],
                env: vec!["LD_LIBRARY_PATH=/lib".to_string()],
                workdir: "/".to_string(),
                interactive_tty: false,
                raw_host_tty: false,
                initial_winsize: WinSize::default(),
                initial_stdin: Vec::new(),
                network: NetworkConfig::default(),
            },
            None,
            None,
        ))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(out.exit_code, 0);
    let post = out
        .pid1_fork_info
        .as_ref()
        .unwrap_or_else(|| panic!("expected pid1_fork_info"));
    assert_eq!(post.class, ForkClass::ReachableNotInstrumented);
    assert_eq!(post.fork_from_table_modules(), vec!["/lib/libdyn.so"]);
}

#[test]
fn translated_riscv_and_committed_wasm_fixtures_inspect_accurately() {
    let os = WasmOs::new(256 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"));

    // Translated RISC-V executable: FORK_INSTRUMENTED only, no gates, no frame buffer,
    // class is "fork not reachable from dynamic code".
    let rv64_elf = fixture("rv64/process.elf");
    let rv_info = os
        .inspect_binary("/bin/rv64_process", &rv64_elf)
        .unwrap_or_else(|e| panic!("inspect rv64/process.elf: {e:?}"));
    assert!(rv_info.is_riscv_aot);
    assert!(!rv_info.is_dynamic);
    assert_eq!(rv_info.class, ForkClass::NotReachableFromDynamic);
    assert_eq!(rv_info.class.as_str(), "fork not reachable from dynamic code");
    assert_eq!(
        rv_info.modules.first().map(|m| m.flags),
        Some(TargetHeader::FLAG_FORK_INSTRUMENTED)
    );

    let mut rv_base = BaseImage::new();
    rv_base.insert_file("/bin/rv64_process", 0o755, rv64_elf.clone());
    let rv_loaded = rt
        .block_on(os.inspect_image_executable(rv_base, "/bin/rv64_process", &[], "/"))
        .unwrap_or_else(|e| panic!("inspect_image_executable rv64: {e:?}"));
    assert_eq!(rv_loaded, rv_info);

    // Running rv64/process.elf confirms forks succeed without frame buffers and pid1_fork_info matches.
    let mut run_os = WasmOs::new(256 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    run_os
        .register_multicall_binary(
            "/bin/busybox",
            &["/bin/sh", "/bin/echo", "/bin/head"],
            &fixture("dyncall/busybox-v2.wasm"),
        )
        .unwrap_or_else(|e| panic!("register busybox: {e:?}"));
    run_os
        .register_binary("/bin/process", &rv64_elf)
        .unwrap_or_else(|e| panic!("register process: {e:?}"));
    let run_out = rt
        .block_on(run_os.run_registered("/bin/process", &["/bin/process"], &["PATH=/bin"], b""))
        .unwrap_or_else(|e| panic!("run rv64/process: {e:?}"));
    // `rv64/process.elf` ends by exec'ing itself with `echo after execv`, which exits 3.
    assert_eq!(run_out.exit_code, 3);
    assert!(run_out.fork_refusals.is_empty());
    let pid1_rv = run_out
        .pid1_fork_info
        .as_ref()
        .unwrap_or_else(|| panic!("missing pid1_fork_info"));
    assert!(pid1_rv.is_riscv_aot);
    assert_eq!(pid1_rv.class, ForkClass::NotReachableFromDynamic);
    assert_eq!(run_os.budget().used(), 0);
    assert_eq!(run_os.host().live_address_spaces(), 0);

    // Committed Wasm fixtures: spawn.wasm cannot fork; busybox-v2.wasm is reachable, not instrumented.
    let spawn_info = os
        .inspect_binary("/bin/spawn", &fixture("spawn/spawn.wasm"))
        .unwrap_or_else(|e| panic!("inspect spawn.wasm: {e:?}"));
    assert_eq!(spawn_info.class, ForkClass::CannotFork);

    let bb_info = os
        .inspect_binary("/bin/busybox", &fixture("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("inspect busybox-v2.wasm: {e:?}"));
    assert_eq!(bb_info.class, ForkClass::ReachableNotInstrumented);

    assert_eq!(os.budget().used(), 0);
    assert_eq!(os.host().live_address_spaces(), 0);
}
