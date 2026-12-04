#![allow(clippy::panic)]

mod wasm_builders;

use wasmos_abi::{Errno, AT_HWCAP_RV64GCV, DYN_BASE};
use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{GuestFault, KernelError, VmRunConfig, WasmOs};

use wasm_builders::{
    push_dylink0_section, push_section, push_sleb, push_str, push_target_v2_section, push_uleb,
    run_async, WasmMod,
};

fn assert_enoexec(os: &WasmOs, wasm: &[u8]) {
    assert!(matches!(
        os.compile(wasm),
        Err(KernelError::Guest(GuestFault::InvalidBinary {
            errno: Errno::Enoexec,
            ..
        }))
    ));
}

#[derive(Default)]
struct MinV2Mod<'a> {
    flags: u32,
    extra_funcs: &'a [(&'static str, &'static str, u32)],
    table_min: Option<u64>,
    start_locals: &'a [(u32, u8)],
    start_body: &'a [u8],
    data_segs: &'a [(i64, &'a [u8])],
    types_extra: &'a [(&'a [u8], &'a [u8])],
}

impl MinV2Mod<'_> {
    fn encode(&self) -> Vec<u8> {
        let mut m = WasmMod {
            target_flags: Some(self.flags),
            import_mem64_min: Some(4),
            table64_min: self.table_min,
            globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
            data_segs: self
                .data_segs
                .iter()
                .map(|&(addr, bytes)| (addr, bytes.to_vec()))
                .collect(),
            ..WasmMod::default()
        };
        m.add_type(&[], &[]); // 0: _start () -> ()
        m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]); // 1: SYS_write
        m.add_type(&[0x7f], &[0x7e]); // 2: SYS_exit_group
        for &(params, results) in self.types_extra {
            m.add_type(params, results);
        }
        m.import_funcs.push(("linux", "SYS_write", 1));
        m.import_funcs.push(("linux", "SYS_exit_group", 2));
        m.import_funcs.extend_from_slice(self.extra_funcs);

        let start_idx = u32::try_from(m.import_funcs.len()).unwrap_or(2);
        m.defined_funcs
            .push((0, self.start_locals.to_vec(), self.start_body.to_vec()));
        m.exports = vec![
            ("_start", 0x00, start_idx),
            ("__stack_pointer", 0x03, 0),
            ("__tls_base", 0x03, 1),
        ];
        if self.table_min.is_some() {
            m.exports.push(("__indirect_function_table", 0x01, 0));
        }
        m.encode()
    }
}

#[test]
fn rejects_v1_header_legacy_imports_and_invalid_v2_modules() {
    let os = WasmOs::new(64 << 20);
    assert!(os.is_ok());
    let Ok(os) = os else { return };

    // 1. ABI v1 target header is rejected with ENOEXEC.
    let mut v1_mod = b"\0asm\x01\0\0\0".to_vec();
    let mut v1_custom = Vec::new();
    push_str(&mut v1_custom, "submilli.target");
    v1_custom.extend_from_slice(b"smli\x01\0\0\0\0\0\0\0\0\0\0\0");
    push_section(&mut v1_mod, 0, &v1_custom);
    push_section(&mut v1_mod, 1, &[1, 0x60, 0, 0]);
    push_section(&mut v1_mod, 3, &[1, 0]);
    push_section(&mut v1_mod, 10, &[1, 2, 0, 0x0b]);
    assert_enoexec(&os, &v1_mod);

    // 2. Retired flag bit 1 (SIGNAL_POLLS) and unknown flag bit 4 are rejected.
    for bad_flag in [1_u32 << 1, 1_u32 << 4] {
        let bad = MinV2Mod {
            flags: bad_flag,
            ..MinV2Mod::default()
        };
        assert_enoexec(&os, &bad.encode());
    }

    // 3. Removed `submilli.yield` import is rejected.
    let yield_mod = MinV2Mod {
        extra_funcs: &[("submilli", "yield", 0)],
        ..MinV2Mod::default()
    };
    assert_enoexec(&os, &yield_mod.encode());

    // 4. Unknown `linux.SYS_vfork` import is rejected.
    let vfork_mod = MinV2Mod {
        extra_funcs: &[("linux", "SYS_vfork", 3)],
        types_extra: &[(&[], &[0x7e])],
        ..MinV2Mod::default()
    };
    assert_enoexec(&os, &vfork_mod.encode());

    // 5. Module defining its own memory (Section 5) is rejected.
    let mut own_mem_mod = b"\0asm\x01\0\0\0".to_vec();
    push_target_v2_section(&mut own_mem_mod, 0);
    push_section(&mut own_mem_mod, 1, &[1, 0x60, 0, 0]);
    push_section(&mut own_mem_mod, 3, &[1, 0]);
    push_section(&mut own_mem_mod, 5, &[1, 0x04, 4]);
    push_section(&mut own_mem_mod, 10, &[1, 2, 0, 0x0b]);
    assert_enoexec(&os, &own_mem_mod);

    // 6. Module importing a shared memory is rejected (`0x07` = memory64 + max + shared).
    let mut shared_wasm = b"\0asm\x01\0\0\0".to_vec();
    push_target_v2_section(&mut shared_wasm, 0);
    push_section(&mut shared_wasm, 1, &[1, 0x60, 0, 0]);
    let mut imps = Vec::new();
    push_uleb(&mut imps, 1);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x07, 4, 8]);
    push_section(&mut shared_wasm, 2, &imps);
    push_section(&mut shared_wasm, 3, &[1, 0]);
    push_section(&mut shared_wasm, 10, &[1, 2, 0, 0x0b]);
    assert_enoexec(&os, &shared_wasm);

    // 7. A module with an active data segment is rejected, wherever the segment points, and
    //    never reaches the engine. The same bytes as a passive segment are accepted.
    for addr in [0x1_2000, 0, i64::MAX] {
        let mut active = WasmMod {
            target_flags: Some(0),
            import_mem64_min: Some(4),
            data_segs: vec![(0x1_2000, b"passive".to_vec()), (addr, b"active".to_vec())],
            keep_active_data: true,
            ..WasmMod::default()
        };
        assert_enoexec(&os, &active.encode());
        active.keep_active_data = false;
        assert!(os.compile(&active.encode()).is_ok(), "passive data at {addr:#x} must load");
    }
    let mut explicit_memory = b"\0asm\x01\0\0\0".to_vec();
    push_target_v2_section(&mut explicit_memory, 0);
    // `(data (memory 0) (i64.const 0) "x")`
    push_section(&mut explicit_memory, 11, &[1, 0x02, 0x00, 0x42, 0x00, 0x0b, 1, b'x']);
    assert_enoexec(&os, &explicit_memory);

    // 8. Legacy `wali.SYS_getpid` cannot link.
    let wali_mod = MinV2Mod {
        extra_funcs: &[("wali", "SYS_getpid", 3)],
        types_extra: &[(&[], &[0x7e])],
        ..MinV2Mod::default()
    };
    assert!(run_async(os.run_command(&wali_mod.encode(), &["/bin/wali"], &[], b"")).is_err());
}

#[test]
fn wasm_atomics_validate_and_execute_on_unshared_memory() {
    let mut body = Vec::new();
    body.push(0x42);
    push_sleb(&mut body, 0x1_1000);
    body.extend_from_slice(&[0x41, 40, 0xfe, 0x17, 2, 0, 0x42]);
    push_sleb(&mut body, 0x1_1000);
    body.extend_from_slice(&[0x41, 2, 0xfe, 0x1e, 2, 0]);
    body.extend_from_slice(&[0x41, 40, 0x47, 0x04, 0x40, 0x41, 1, 0x10, 1, 0x1a, 0x0b]);
    body.extend_from_slice(&[0xfe, 0x03, 0x00, 0x42]);
    push_sleb(&mut body, 0x1_1000);
    body.extend_from_slice(&[
        0xfe, 0x10, 2, 0, 0x41, 42, 0x47, 0x04, 0x40, 0x41, 2, 0x10, 1, 0x1a, 0x0b, 0x42,
    ]);
    push_sleb(&mut body, 0x1_1008);
    body.extend_from_slice(&[0x42, 0, 0x42]);
    push_sleb(&mut body, 99);
    body.extend_from_slice(&[
        0xfe, 0x49, 3, 0, 0x42, 0, 0x52, 0x04, 0x40, 0x41, 3, 0x10, 1, 0x1a, 0x0b, 0x42,
    ]);
    push_sleb(&mut body, 0x1_1008);
    body.extend_from_slice(&[0xfe, 0x11, 3, 0, 0x42]);
    push_sleb(&mut body, 99);
    body.extend_from_slice(&[
        0x52, 0x04, 0x40, 0x41, 4, 0x10, 1, 0x1a, 0x0b, 0x41, 1, 0x42,
    ]);
    push_sleb(&mut body, 0x1_2000);
    body.extend_from_slice(&[0x42, 11, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

    let wasm = MinV2Mod {
        start_body: &body,
        data_segs: &[(0x1_2000, b"ATOMICS_OK\n")],
        ..MinV2Mod::default()
    }
    .encode();
    let os = WasmOs::new(64 << 20);
    assert!(os.is_ok());
    let Ok(os) = os else { return };
    let out = run_async(os.run_command(&wasm, &["/bin/atomics"], &[], b""));
    assert!(out.is_ok(), "atomics module failed: {out:?}");
    let Ok(out) = out else { return };
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"ATOMICS_OK\n");
    assert_eq!(os.budget().used(), 0);
}

#[test]
fn guest_memory_grow_fails_while_kernel_mmap_succeeds() {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x3f, 0x00, 0x21, 0x00]); // memory.size 0; local.set 0
    body.extend_from_slice(&[
        0x42, 1, 0x40, 0x00, 0x42, 0x7f, 0x52, 0x04, 0x40, 0x41, 1, 0x10, 1, 0x1a, 0x0b,
    ]);
    body.extend_from_slice(&[
        0x3f, 0x00, 0x20, 0x00, 0x52, 0x04, 0x40, 0x41, 2, 0x10, 1, 0x1a, 0x0b,
    ]);
    body.extend_from_slice(&[0x42, 0, 0x42]);
    push_sleb(&mut body, 65_536);
    body.extend_from_slice(&[
        0x41, 3, 0x41, 0x22, 0x41, 0x7f, 0x42, 0, 0x10, 2, 0x22, 0x01,
    ]);
    body.extend_from_slice(&[
        0x42, 0, 0x57, 0x04, 0x40, 0x41, 3, 0x10, 1, 0x1a, 0x0b, 0x20, 0x01, 0x41,
    ]);
    push_sleb(&mut body, 0x1234_5678);
    body.extend_from_slice(&[0x36, 2, 0, 0x20, 0x01, 0x28, 2, 0, 0x41]);
    push_sleb(&mut body, 0x1234_5678);
    body.extend_from_slice(&[0x47, 0x04, 0x40, 0x41, 4, 0x10, 1, 0x1a, 0x0b]);
    body.extend_from_slice(&[
        0x42, 1, 0x40, 0x00, 0x42, 0x7f, 0x52, 0x04, 0x40, 0x41, 5, 0x10, 1, 0x1a, 0x0b, 0x41, 1,
        0x42,
    ]);
    push_sleb(&mut body, 0x1_2000);
    body.extend_from_slice(&[0x42, 15, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

    let wasm = MinV2Mod {
        extra_funcs: &[("linux", "SYS_mmap", 3)],
        start_locals: &[(2, 0x7e)],
        start_body: &body,
        data_segs: &[(0x1_2000, b"GROW_DENIED_OK\n")],
        types_extra: &[(&[0x7e, 0x7e, 0x7f, 0x7f, 0x7f, 0x7e], &[0x7e])],
        ..MinV2Mod::default()
    }
    .encode();
    let os = WasmOs::new(64 << 20);
    assert!(os.is_ok());
    let Ok(os) = os else { return };
    let out = run_async(os.run_command(&wasm, &["/bin/memgrow"], &[], b""));
    assert!(out.is_ok(), "memgrow module failed: {out:?}");
    let Ok(out) = out else { return };
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"GROW_DENIED_OK\n");
    assert_eq!(os.budget().used(), 0);
}

#[test]
fn function_table_is_capped_below_dyn_base() {
    let os = WasmOs::new(256 << 20);
    assert!(os.is_ok());
    let Ok(os) = os else { return };

    // 1. Static module declaring table min == DYN_BASE is rejected at compile time.
    let oversized = MinV2Mod {
        table_min: Some(DYN_BASE),
        ..MinV2Mod::default()
    }
    .encode();
    assert_enoexec(&os, &oversized);

    // 2. Runtime `table.grow` past `DYN_BASE` returns -1, while growing within bounds succeeds.
    let mut body = Vec::new();
    body.extend_from_slice(&[0xd0, 0x70, 0x42, 1, 0xfc, 0x0f, 0x00]);
    body.extend_from_slice(&[
        0x42, 4, 0x52, 0x04, 0x40, 0x41, 1, 0x10, 1, 0x1a, 0x0b, 0xd0, 0x70, 0x42,
    ]);
    push_sleb(
        &mut body,
        i64::try_from(DYN_BASE.saturating_sub(5)).unwrap_or(0),
    );
    body.extend_from_slice(&[0xfc, 0x0f, 0x00, 0x42, 0x7f, 0x52]);
    body.extend_from_slice(&[
        0x04, 0x40, 0x41, 2, 0x10, 1, 0x1a, 0x0b, 0xfc, 0x10, 0x00, 0x42, 5, 0x52,
    ]);
    body.extend_from_slice(&[0x04, 0x40, 0x41, 3, 0x10, 1, 0x1a, 0x0b, 0x41, 1, 0x42]);
    push_sleb(&mut body, 0x1_2000);
    body.extend_from_slice(&[0x42, 13, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

    let wasm = MinV2Mod {
        table_min: Some(4),
        start_body: &body,
        data_segs: &[(0x1_2000, b"TABLE_CAP_OK\n")],
        ..MinV2Mod::default()
    }
    .encode();
    let out = run_async(os.run_command(&wasm, &["/bin/tablecap"], &[], b""));
    assert!(out.is_ok(), "tablecap module failed: {out:?}");
    let Ok(out) = out else { return };
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"TABLE_CAP_OK\n");

    // 3. Dynamic `dylink.0` module asking for `table_size >= DYN_BASE` fails to load.
    let mut dyn_big = b"\0asm\x01\0\0\0".to_vec();
    push_dylink0_section(&mut dyn_big, 64, DYN_BASE, &[]);
    push_target_v2_section(&mut dyn_big, 0);
    push_section(&mut dyn_big, 1, &[1, 0x60, 0, 0]);
    let mut imps = Vec::new();
    push_uleb(&mut imps, 2);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0]);
    push_str(&mut imps, "env");
    push_str(&mut imps, "__indirect_function_table");
    imps.extend_from_slice(&[0x01, 0x70, 0x04, 0]);
    push_section(&mut dyn_big, 2, &imps);
    push_section(&mut dyn_big, 3, &[1, 0]);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 1);
    push_str(&mut exps, "_start");
    exps.extend_from_slice(&[0x00, 0x00]);
    push_section(&mut dyn_big, 7, &exps);
    push_section(&mut dyn_big, 10, &[1, 2, 0, 0x0b]);

    let mut base = BaseImage::new();
    base.insert_file("/usr/bin/bigtab", 0o755, dyn_big);
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/usr/bin/bigtab".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else { return };
    assert!(rt.block_on(os.run_vm(cfg, None, None)).is_err());
    assert_eq!(os.budget().used(), 0);
}

#[test]
fn riscv_syscalls_and_at_hwcap_follow_abi_v2() {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x23, 0x00, 0x22, 0x00]);
    body.extend_from_slice(&[
        0x29, 3, 0, 0x42, 2, 0x7c, 0x42, 8, 0x7e, 0x20, 0x00, 0x7c, 0x21, 0x00,
    ]);
    body.extend_from_slice(&[
        0x02, 0x40, 0x03, 0x40, 0x20, 0x00, 0x29, 3, 0, 0x50, 0x0d, 0x01,
    ]);
    body.extend_from_slice(&[
        0x20, 0x00, 0x42, 8, 0x7c, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x00, 0x42, 8, 0x7c,
        0x21, 0x00,
    ]);
    body.extend_from_slice(&[
        0x02, 0x40, 0x03, 0x40, 0x20, 0x00, 0x29, 3, 0, 0x50, 0x04, 0x40, 0x41, 10, 0x10, 1, 0x1a,
        0x0b,
    ]);
    body.extend_from_slice(&[
        0x20, 0x00, 0x29, 3, 0, 0x42, 16, 0x51, 0x04, 0x40, 0x20, 0x00, 0x29, 3, 8, 0x21, 0x01,
        0x0c, 0x02, 0x0b,
    ]);
    body.extend_from_slice(&[
        0x20, 0x00, 0x42, 16, 0x7c, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x01, 0x42,
    ]);
    push_sleb(&mut body, i64::try_from(AT_HWCAP_RV64GCV).unwrap_or(0));
    body.extend_from_slice(&[0x52, 0x04, 0x40, 0x41, 11, 0x10, 1, 0x1a, 0x0b]);
    body.extend_from_slice(&[0x42, 0, 0x42, 0, 0x42, 0, 0x42, 0, 0x41, 0, 0x10, 2, 0x42]);
    push_sleb(&mut body, 0); // `riscv_hwprobe` with no pairs
    body.extend_from_slice(&[0x52, 0x04, 0x40, 0x41, 12, 0x10, 1, 0x1a, 0x0b]);
    body.extend_from_slice(&[
        0x42, 0, 0x42, 0, 0x42, 0, 0x10, 3, 0x42, 0, 0x52, 0x04, 0x40, 0x41, 13, 0x10, 1, 0x1a,
        0x0b,
    ]);
    body.extend_from_slice(&[
        0x42, 0, 0x42, 0, 0x42, 1, 0x10, 3, 0x42, 0, 0x52, 0x04, 0x40, 0x41, 14, 0x10, 1, 0x1a,
        0x0b,
    ]);
    body.extend_from_slice(&[0x42, 0, 0x42, 0, 0x42, 2, 0x10, 3, 0x42]);
    push_sleb(&mut body, Errno::Einval.to_syscall_ret());
    body.extend_from_slice(&[
        0x52, 0x04, 0x40, 0x41, 15, 0x10, 1, 0x1a, 0x0b, 0x41, 1, 0x42,
    ]);
    push_sleb(&mut body, 0x1_2000);
    body.extend_from_slice(&[0x42, 9, 0x10, 0, 0x1a, 0x41, 0, 0x10, 1, 0x1a]);

    let wasm = MinV2Mod {
        extra_funcs: &[
            ("linux", "SYS_riscv_hwprobe", 3),
            ("linux", "SYS_riscv_flush_icache", 4),
        ],
        start_locals: &[(2, 0x7e)],
        start_body: &body,
        data_segs: &[(0x1_2000, b"RISCV_OK\n")],
        types_extra: &[
            (&[0x7e, 0x7e, 0x7e, 0x7e, 0x7f], &[0x7e]),
            (&[0x7e, 0x7e, 0x7e], &[0x7e]),
        ],
        ..MinV2Mod::default()
    }
    .encode();
    let os = WasmOs::new(64 << 20);
    assert!(os.is_ok());
    let Ok(os) = os else { return };
    let out = run_async(os.run_command(&wasm, &["/bin/riscv"], &[], b""));
    assert!(out.is_ok(), "riscv module failed: {out:?}");
    let Ok(out) = out else { return };
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"RISCV_OK\n");
    assert_eq!(os.budget().used(), 0);
}
