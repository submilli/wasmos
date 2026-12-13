#![allow(clippy::panic)]

mod wasm_builders;

use std::fs;
use std::sync::Arc;

use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::entropy::{DeterministicEntropy, Entropy};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, KernelError, OsConfig, RunOutput};

use wasm_builders::{op_call, op_i32, op_i64, op_mem, run_async, WasmMod};

/// Runs `wasm`, installed at `exe`, as the command of a new OS with a 64 MiB limit on `host`,
/// with `entropy` when given; returns what the run produced and the budget it ran under.
fn run_exe(
    host: &Arc<Host>,
    wasm: &[u8],
    exe: &str,
    entropy: Option<Arc<dyn Entropy>>,
) -> (Result<RunOutput, KernelError>, Arc<MemoryBudget>) {
    let mut rootfs = BaseImage::new();
    rootfs.insert_file(exe, 0o755, Arc::<[u8]>::from(wasm));
    let mut cfg =
        OsConfig { rootfs, argv: vec![exe.to_string()], memory_max: 64 << 20, ..OsConfig::default() };
    if let Some(entropy) = entropy {
        cfg.entropy = entropy;
    }
    let os = host.create_os(cfg).unwrap_or_else(|e| panic!("create_os({exe}): {e:?}"));
    let budget = Arc::clone(os.budget());
    (run_async(os.run()), budget)
}

/// A new Host with the default configuration and no disk cache.
fn new_host() -> Arc<Host> {
    Arc::new(Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}")))
}

fn build_preemptive_thread_test_wasm() -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        import_kb_global: true,
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        exports: vec![
            ("_start", 0x00, 7),
            ("__submilli_thread_start", 0x00, 8),
            ("__wasm_init_tls", 0x00, 9),
            ("__stack_pointer", 0x03, 1),
            ("__tls_base", 0x03, 2),
        ],
        ..WasmMod::default()
    };
    let ty_clone = m.add_type(&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]);
    let ty_futex = m.add_type(&[0x7e, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f], &[0x7e]);
    let ty_robust = m.add_type(&[0x7e, 0x7e], &[0x7e]);
    let ty_gettid = m.add_type(&[], &[0x7e]);
    let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
    let ty_exit = m.add_type(&[0x7f], &[0x7e]);
    let ty_start = m.add_type(&[], &[]);
    let ty_tstart = m.add_type(&[0x7e], &[]);

    m.import_funcs = vec![
        ("linux", "SYS_thread_clone", ty_clone),
        ("linux", "SYS_futex", ty_futex),
        ("linux", "SYS_set_robust_list", ty_robust),
        ("linux", "SYS_gettid", ty_gettid),
        ("linux", "SYS_write", ty_write),
        ("linux", "SYS_exit", ty_exit),
        ("linux", "SYS_exit_group", ty_exit),
    ];

    // Func 7: `_start` (local 0 = i32)
    let mut f7 = Vec::new();
    // boot.wasm_tls (0x1_1010) = 0x1_2000
    op_i64(&mut f7, 0x1_1010);
    op_i64(&mut f7, 0x1_2000);
    op_mem(&mut f7, 0x37, 3, 0);
    // SYS_thread_clone(flags=0x0121_0f00, sp=0x2_0000, ptid=0, boot=0x1_1000, ctid=0x1_1100)
    op_i64(&mut f7, 0x0121_0f00);
    op_i64(&mut f7, 0x2_0000);
    op_i64(&mut f7, 0);
    op_i64(&mut f7, 0x1_1000);
    op_i64(&mut f7, 0x1_1100);
    op_call(&mut f7, 0);
    f7.push(0x1a);
    // Zero-syscall tight spinloop waiting on `spin_flag` (0x1_1104) == 1 via 2ms epoch preemption!
    f7.extend_from_slice(&[0x03, 0x40]);
    op_i64(&mut f7, 0x1_1104);
    op_mem(&mut f7, 0x28, 2, 0);
    f7.extend_from_slice(&[0x45, 0x0d, 0x00, 0x0b]);
    // Wait for child thread exit via `futex(&ctid)` (`CLONE_CHILD_CLEARTID`)
    f7.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    op_i64(&mut f7, 0x1_1100);
    op_mem(&mut f7, 0x28, 2, 0);
    f7.extend_from_slice(&[0x22, 0x00, 0x45, 0x0d, 0x01]);
    op_i64(&mut f7, 0x1_1100);
    op_i32(&mut f7, 0);
    f7.extend_from_slice(&[0x20, 0x00]);
    op_i64(&mut f7, 0);
    op_i64(&mut f7, 0);
    op_i32(&mut f7, 0);
    op_call(&mut f7, 1);
    f7.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b, 0x0b]);
    // Verify `(robust_mutex @ 0x1_1228) & FUTEX_OWNER_DIED (0x4000_0000) != 0`
    op_i64(&mut f7, 0x1_1228);
    op_mem(&mut f7, 0x28, 2, 0);
    op_i32(&mut f7, 0x4000_0000);
    f7.extend_from_slice(&[0x71, 0x45, 0x04, 0x40]);
    op_i32(&mut f7, 1);
    op_call(&mut f7, 6);
    f7.extend_from_slice(&[0x1a, 0x0b]);
    // Write "OK\n" (0x0a4b4f) to 0x1_1300 and call SYS_write(1, 0x1_1300, 3) + SYS_exit_group(0)
    op_i64(&mut f7, 0x1_1300);
    op_i32(&mut f7, 0x0a4b4f);
    op_mem(&mut f7, 0x36, 2, 0);
    op_i32(&mut f7, 1);
    op_i64(&mut f7, 0x1_1300);
    op_i64(&mut f7, 3);
    op_call(&mut f7, 4);
    f7.push(0x1a);
    op_i32(&mut f7, 0);
    op_call(&mut f7, 6);
    f7.push(0x1a);

    // Func 8: `__submilli_thread_start(boot_ptr: i64)` (param 0 = i64, local 1 = i32 tid)
    let mut f8 = Vec::new();
    op_call(&mut f8, 3); // SYS_gettid
    f8.extend_from_slice(&[0xa7, 0x21, 0x01]);
    // Set up robust_list_head @ 0x1_1200 -> node @ 0x1_1220, futex_offset = 8
    op_i64(&mut f8, 0x1_1200);
    op_i64(&mut f8, 0x1_1220);
    op_mem(&mut f8, 0x37, 3, 0);
    op_i64(&mut f8, 0x1_1208);
    op_i64(&mut f8, 8);
    op_mem(&mut f8, 0x37, 3, 0);
    op_i64(&mut f8, 0x1_1220);
    op_i64(&mut f8, 0x1_1200);
    op_mem(&mut f8, 0x37, 3, 0);
    // Lock robust mutex word @ 0x1_1228 = tid | FUTEX_WAITERS (-2147483648i32)
    op_i64(&mut f8, 0x1_1228);
    f8.extend_from_slice(&[0x20, 0x01]);
    op_i32(&mut f8, i32::MIN);
    f8.push(0x72);
    op_mem(&mut f8, 0x36, 2, 0);
    // SYS_set_robust_list(0x1_1200, 24)
    op_i64(&mut f8, 0x1_1200);
    op_i64(&mut f8, 24);
    op_call(&mut f8, 2);
    f8.push(0x1a);
    // Release main thread's spinloop: spin_flag (0x1_1104) = 1, then SYS_exit(0)
    op_i64(&mut f8, 0x1_1104);
    op_i32(&mut f8, 1);
    op_mem(&mut f8, 0x36, 2, 0);
    op_i32(&mut f8, 0);
    op_call(&mut f8, 5);
    f8.push(0x1a);

    m.defined_funcs = vec![
        (ty_start, vec![(1, 0x7f)], f7),
        (ty_tstart, vec![(1, 0x7f)], f8),
        (ty_tstart, Vec::new(), vec![0x20, 0x00, 0x24, 0x02]),
    ];
    m.encode()
}

#[test]
fn executes_preemptive_threads_futex_and_robust_list_in_one_store() {
    let wasm = build_preemptive_thread_test_wasm();
    let (res, budget) = run_exe(&new_host(), &wasm, "/bin/thread_test", None);
    assert!(res.is_ok(), "thread_test failed: {res:?}");
    let Ok(out) = res else { return };
    assert_eq!(out.exit_code, 0, "unexpected exit code: {}", out.exit_code);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "OK\n");
    assert_eq!(budget.used(), 0, "all thread + Store memory released");
}

#[test]
fn persists_compiled_modules_in_on_disk_cache_across_instances() {
    let wasm = build_preemptive_thread_test_wasm();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let cache_dir =
        std::env::temp_dir().join(format!("wasmos-cache-test-{}-{nanos}", std::process::id()));

    // 1. Cold engine: compiles module and populates on-disk cache.
    {
        let host = Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() });
        assert!(host.is_ok(), "cold Host::new failed: {:?}", host.err());
        let Ok(host) = host else { return };
        let host = Arc::new(host);
        let (res, _budget) = run_exe(&host, &wasm, "/bin/thread_test", None);
        assert!(res.is_ok(), "cold run failed: {res:?}");
        let Ok(out) = res else { return };
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "OK\n");
        let stats = host.cache_stats();
        assert_eq!(
            stats,
            Some((0, 1)),
            "expected 0 hits and 1 miss on cold run"
        );
    }

    // 2. Warm engine in a brand-new `Host`: hits on-disk cache.
    {
        let host = Host::new(HostConfig { cache_dir: Some(&cache_dir), ..HostConfig::default() });
        assert!(host.is_ok(), "warm Host::new failed: {:?}", host.err());
        let Ok(host) = host else { return };
        let host = Arc::new(host);
        let (res, _budget) = run_exe(&host, &wasm, "/bin/thread_test", None);
        assert!(res.is_ok(), "warm run failed: {res:?}");
        let Ok(out) = res else { return };
        assert_eq!(out.exit_code, 0);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "OK\n");
        let stats = host.cache_stats();
        assert_eq!(
            stats,
            Some((1, 0)),
            "expected 1 hit and 0 misses on warm run"
        );
    }

    let _ = fs::remove_dir_all(&cache_dir);
}

fn build_entropy_test_wasm() -> Vec<u8> {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        exports: vec![
            ("_start", 0x00, 6),
            ("__stack_pointer", 0x03, 0),
            ("__tls_base", 0x03, 1),
        ],
        data_segs: vec![
            (0x1_0100, b"/dev/urandom\0".to_vec()),
            (0x1_0110, b"/dev/random\0".to_vec()),
        ],
        ..WasmMod::default()
    };
    let ty_openat = m.add_type(&[0x7f, 0x7e, 0x7f, 0x7f], &[0x7e]);
    let ty_close = m.add_type(&[0x7f], &[0x7e]);
    let ty_rw = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
    let ty_getrandom = m.add_type(&[0x7e, 0x7e, 0x7f], &[0x7e]);
    let ty_start = m.add_type(&[], &[]);

    m.import_funcs = vec![
        ("linux", "SYS_openat", ty_openat),
        ("linux", "SYS_close", ty_close),
        ("linux", "SYS_read", ty_rw),
        ("linux", "SYS_write", ty_rw),
        ("linux", "SYS_getrandom", ty_getrandom),
        ("linux", "SYS_exit_group", ty_close),
    ];

    // Func 6: `_start` (locals: 0=cursor i64, 1=at_random_ptr i64, 2=fd i32)
    let mut f6 = Vec::new();
    // 1. Walk initial stack to find AT_RANDOM (key == 25) and write its 16 bytes to stdout.
    f6.extend_from_slice(&[0x23, 0x00, 0x22, 0x00]);
    op_mem(&mut f6, 0x29, 3, 0);
    op_i64(&mut f6, 2);
    f6.push(0x7c);
    op_i64(&mut f6, 8);
    f6.extend_from_slice(&[0x7e, 0x20, 0x00, 0x7c, 0x21, 0x00]);

    // Skip envp until NULL, then advance past NULL terminator
    f6.extend_from_slice(&[0x02, 0x40, 0x03, 0x40, 0x20, 0x00]);
    op_mem(&mut f6, 0x29, 3, 0);
    f6.extend_from_slice(&[0x50, 0x0d, 0x01, 0x20, 0x00]);
    op_i64(&mut f6, 8);
    f6.extend_from_slice(&[0x7c, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x00]);
    op_i64(&mut f6, 8);
    f6.extend_from_slice(&[0x7c, 0x21, 0x00]);

    // Scan auxv pairs (key, val) until key == 0 or key == 25 (AT_RANDOM)
    f6.extend_from_slice(&[0x02, 0x40, 0x03, 0x40, 0x20, 0x00]);
    op_mem(&mut f6, 0x29, 3, 0);
    f6.extend_from_slice(&[0x50, 0x04, 0x40]);
    op_i32(&mut f6, 2);
    op_call(&mut f6, 5);
    f6.extend_from_slice(&[0x1a, 0x0b, 0x20, 0x00]);
    op_mem(&mut f6, 0x29, 3, 0);
    op_i64(&mut f6, 25);
    f6.extend_from_slice(&[0x51, 0x04, 0x40, 0x20, 0x00]);
    op_mem(&mut f6, 0x29, 3, 8);
    f6.extend_from_slice(&[0x21, 0x01, 0x0c, 0x02, 0x0b, 0x20, 0x00]);
    op_i64(&mut f6, 16);
    f6.extend_from_slice(&[0x7c, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b]);

    // SYS_write(1, at_random_ptr, 16)
    op_i32(&mut f6, 1);
    f6.extend_from_slice(&[0x20, 0x01]);
    op_i64(&mut f6, 16);
    op_call(&mut f6, 3);
    f6.push(0x1a);

    // 2. SYS_getrandom(0x1_0000, 16, 0) -> SYS_write(1, 0x1_0000, 16)
    op_i64(&mut f6, 0x1_0000);
    op_i64(&mut f6, 16);
    op_i32(&mut f6, 0);
    op_call(&mut f6, 4);
    op_i64(&mut f6, 16);
    f6.extend_from_slice(&[0x52, 0x04, 0x40]);
    op_i32(&mut f6, 3);
    op_call(&mut f6, 5);
    f6.extend_from_slice(&[0x1a, 0x0b]);

    op_i32(&mut f6, 1);
    op_i64(&mut f6, 0x1_0000);
    op_i64(&mut f6, 16);
    op_call(&mut f6, 3);
    f6.push(0x1a);

    // 3. `/dev/urandom` (0x1_0100) and 4. `/dev/random` (0x1_0110)
    for (path_addr, buf_addr, err_code) in [
        (0x1_0100_i64, 0x1_0020_i64, 4_i32),
        (0x1_0110_i64, 0x1_0040_i64, 6_i32),
    ] {
        op_i32(&mut f6, -100);
        op_i64(&mut f6, path_addr);
        op_i32(&mut f6, 0);
        op_i32(&mut f6, 0);
        op_call(&mut f6, 0);
        f6.extend_from_slice(&[0xa7, 0x22, 0x02]);
        op_i32(&mut f6, 0);
        f6.extend_from_slice(&[0x48, 0x04, 0x40]);
        op_i32(&mut f6, err_code);
        op_call(&mut f6, 5);
        f6.extend_from_slice(&[0x1a, 0x0b, 0x20, 0x02]);

        op_i64(&mut f6, buf_addr);
        op_i64(&mut f6, 16);
        op_call(&mut f6, 2);
        op_i64(&mut f6, 16);
        f6.extend_from_slice(&[0x52, 0x04, 0x40]);
        op_i32(&mut f6, err_code.saturating_add(1));
        op_call(&mut f6, 5);
        f6.extend_from_slice(&[0x1a, 0x0b, 0x20, 0x02]);

        op_call(&mut f6, 1);
        f6.push(0x1a);
        op_i32(&mut f6, 1);
        op_i64(&mut f6, buf_addr);
        op_i64(&mut f6, 16);
        op_call(&mut f6, 3);
        f6.push(0x1a);
    }

    op_i32(&mut f6, 0);
    op_call(&mut f6, 5);
    f6.push(0x1a);

    m.defined_funcs
        .push((ty_start, vec![(2, 0x7e), (1, 0x7f)], f6));
    m.encode()
}

#[test]
fn two_boots_return_different_entropy_bytes() {
    let wasm = build_entropy_test_wasm();

    let host1 = new_host();
    let (res1, budget1) = run_exe(&host1, &wasm, "/bin/entropy_test", None);
    assert!(res1.is_ok(), "boot 1 failed: {res1:?}");
    let Ok(out1) = res1 else { return };
    assert_eq!(out1.exit_code, 0, "boot 1 exited {}", out1.exit_code);
    assert_eq!(out1.stdout.len(), 64, "expected 64 bytes of entropy output");

    let (res2, budget2) = run_exe(&new_host(), &wasm, "/bin/entropy_test", None);
    assert!(res2.is_ok(), "boot 2 failed: {res2:?}");
    let Ok(out2) = res2 else { return };
    assert_eq!(out2.exit_code, 0, "boot 2 exited {}", out2.exit_code);
    assert_eq!(out2.stdout.len(), 64, "expected 64 bytes of entropy output");

    assert_ne!(
        out1.stdout.get(0..16),
        out2.stdout.get(0..16),
        "AT_RANDOM must differ across boots"
    );
    assert_ne!(
        out1.stdout.get(16..32),
        out2.stdout.get(16..32),
        "getrandom must differ across boots"
    );
    assert_ne!(
        out1.stdout.get(32..48),
        out2.stdout.get(32..48),
        "/dev/urandom must differ across boots"
    );
    assert_ne!(
        out1.stdout.get(48..64),
        out2.stdout.get(48..64),
        "/dev/random must differ across boots"
    );

    // Two consecutive boots on the same Host must also differ.
    let (res3, budget3) = run_exe(&host1, &wasm, "/bin/entropy_test", None);
    assert!(res3.is_ok(), "second boot on host1 failed: {res3:?}");
    let Ok(out3) = res3 else { return };
    assert_eq!(out3.exit_code, 0);
    assert_eq!(out3.stdout.len(), 64);
    assert_ne!(out1.stdout.get(0..16), out3.stdout.get(0..16));
    assert_ne!(out1.stdout.get(16..32), out3.stdout.get(16..32));
    assert_ne!(out1.stdout.get(32..48), out3.stdout.get(32..48));
    assert_ne!(out1.stdout.get(48..64), out3.stdout.get(48..64));
    assert_eq!(budget1.used(), 0);
    assert_eq!(budget2.used(), 0);
    assert_eq!(budget3.used(), 0);
}

#[test]
fn deterministic_entropy_provider_pins_guest_randomness() {
    let wasm = build_entropy_test_wasm();
    let seed: u64 = 0;

    // Compute the expected 64-byte stream from the deterministic provider.
    let reference = DeterministicEntropy::new(seed);
    let mut expected = [0_u8; 64];
    assert_eq!(reference.fill_bytes(&mut expected), Ok(()));

    // Pin exact SplitMix64(0) bytes for AT_RANDOM (0..16) and getrandom (16..32).
    assert_eq!(
        expected.get(0..16),
        Some(
            [
                0xaf, 0xcd, 0x1d, 0x7b, 0x39, 0xa8, 0x20, 0xe2, 0xf4, 0x65, 0xb9, 0xa1, 0x6a, 0x9e,
                0x78, 0x6e,
            ]
            .as_slice()
        )
    );

    let seeded = || Some(Arc::new(DeterministicEntropy::new(seed)) as Arc<dyn Entropy>);
    let (res1, budget1) = run_exe(&new_host(), &wasm, "/bin/entropy_test", seeded());
    assert!(res1.is_ok(), "deterministic boot 1 failed: {res1:?}");
    let Ok(out1) = res1 else { return };
    assert_eq!(out1.exit_code, 0, "boot 1 exited {}", out1.exit_code);
    assert_eq!(
        out1.stdout.as_slice(),
        expected.as_slice(),
        "AT_RANDOM, getrandom, /dev/urandom, and /dev/random must consume the deterministic stream in order"
    );

    let (res2, budget2) = run_exe(&new_host(), &wasm, "/bin/entropy_test", seeded());
    assert!(res2.is_ok(), "deterministic boot 2 failed: {res2:?}");
    let Ok(out2) = res2 else { return };
    assert_eq!(out2.exit_code, 0);
    assert_eq!(
        out2.stdout, out1.stdout,
        "two boots with the same deterministic seed must produce identical bytes"
    );
    assert_eq!(budget1.used(), 0);
    assert_eq!(budget2.used(), 0);
}
