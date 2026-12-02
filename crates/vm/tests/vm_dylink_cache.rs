#![allow(clippy::panic)]

mod wasm_builders;

use wasmos_kernel::dylink::has_dylink_section;
use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{VmRunConfig, WasmOs};

use wasm_builders::{
    passive_data, push_dylink0_section, push_section, push_sleb, push_str, push_target_v2_section,
    push_uleb,
};

#[test]
fn executes_v2_dynamic_pie_shared_library_and_dlopen() {
    // Build two ABI v2 `dylink.0` modules:
    // 1. `/usr/lib/libmathx.so`: exports `add_ten(i32) -> i32`
    // 2. `/opt/plugins/libplugin.so`: loaded via `linux.SYS_dlopen` + `linux.SYS_dlsym`, exports `mul_three(i32) -> i32`
    // 3. `/usr/bin/app_pie`: `-pie` main executable with `DT_NEEDED: libmathx.so`, calls
    //    `add_ten(4)` (14), `dlopen("libplugin.so")` + `dlsym("mul_three")` -> `call_indirect(14)` = 42,
    //    verifies `submilli.__kernel_block != 0`, and prints "DYLINK_V2_OK\n" (exiting 0).
    let build_lib = |export_name: &str, body_ops: &[u8]| -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        push_dylink0_section(&mut wasm, 64, 0, &[]);
        push_target_v2_section(&mut wasm, 0);

        // Type 0: (i32) -> (i32)
        let mut types = Vec::new();
        push_uleb(&mut types, 1);
        types.extend_from_slice(&[0x60, 0x01, 0x7f, 0x01, 0x7f]);
        push_section(&mut wasm, 1, &types);

        // Imports: submilli.memory, env.__indirect_function_table, env.__memory_base, env.__table_base,
        //          env.__stack_pointer, submilli.__kernel_block
        let mut imps = Vec::new();
        push_uleb(&mut imps, 6);
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "memory");
        imps.extend_from_slice(&[0x02, 0x04, 0x00]);
        push_str(&mut imps, "env");
        push_str(&mut imps, "__indirect_function_table");
        imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
        for (m, n, mutable) in [
            ("env", "__memory_base", 0x00_u8),
            ("env", "__table_base", 0x00),
            ("env", "__stack_pointer", 0x01),
            ("submilli", "__kernel_block", 0x01),
        ] {
            push_str(&mut imps, m);
            push_str(&mut imps, n);
            imps.extend_from_slice(&[0x03, 0x7e, mutable]);
        }
        push_section(&mut wasm, 2, &imps);

        // Func 0: export_name
        push_section(&mut wasm, 3, &[1, 0]);
        let mut exps = Vec::new();
        push_uleb(&mut exps, 1);
        push_str(&mut exps, export_name);
        exps.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 7, &exps);

        let mut body = vec![0x00];
        body.extend_from_slice(body_ops);
        body.push(0x0b);
        let mut code = Vec::new();
        push_uleb(&mut code, 1);
        push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code);
        wasm
    };

    // local.get 0; i32.const 10; i32.add
    let mathx_so = build_lib("add_ten", &[0x20, 0x00, 0x41, 10, 0x6a]);
    // local.get 0; i32.const 3; i32.mul
    let plugin_so = build_lib("mul_three", &[0x20, 0x00, 0x41, 3, 0x6c]);

    // Main PIE executable
    let mut app_pie = b"\0asm\x01\0\0\0".to_vec();
    push_dylink0_section(&mut app_pie, 256, 0, &["libmathx.so"]);
    push_target_v2_section(&mut app_pie, 0);

    let sigs: &[(&[u8], &[u8])] = &[
        (&[0x7f], &[0x7f]),                               // 0: (i32) -> (i32)
        (&[0x7e, 0x7f, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]), // 1: SYS_dlopen
        (&[0x7e, 0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]),       // 2: SYS_dlsym
        (&[0x7f, 0x7e, 0x7e], &[0x7e]),                   // 3: SYS_write
        (&[0x7f], &[0x7e]),                               // 4: SYS_exit_group
        (&[], &[]),                                       // 5: _start
    ];
    let mut types = Vec::new();
    push_uleb(&mut types, u64::try_from(sigs.len()).unwrap_or(0));
    for (params, results) in sigs {
        types.push(0x60);
        push_uleb(&mut types, u64::try_from(params.len()).unwrap_or(0));
        types.extend_from_slice(params);
        push_uleb(&mut types, u64::try_from(results.len()).unwrap_or(0));
        types.extend_from_slice(results);
    }
    push_section(&mut app_pie, 1, &types);

    let mut imps = Vec::new();
    push_uleb(&mut imps, 11);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x00]);
    push_str(&mut imps, "env");
    push_str(&mut imps, "__indirect_function_table");
    imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
    // Globals: 0=__memory_base, 1=__table_base, 2=__stack_pointer, 3=submilli.__kernel_block
    for (m, n, mutable) in [
        ("env", "__memory_base", 0x00_u8),
        ("env", "__table_base", 0x00),
        ("env", "__stack_pointer", 0x01),
        ("submilli", "__kernel_block", 0x01),
    ] {
        push_str(&mut imps, m);
        push_str(&mut imps, n);
        imps.extend_from_slice(&[0x03, 0x7e, mutable]);
    }
    // Funcs: 0=env.add_ten, 1=linux.SYS_dlopen, 2=linux.SYS_dlsym, 3=linux.SYS_write, 4=linux.SYS_exit_group
    for (m, n, ty) in [
        ("env", "add_ten", 0_u64),
        ("linux", "SYS_dlopen", 1),
        ("linux", "SYS_dlsym", 2),
        ("linux", "SYS_write", 3),
        ("linux", "SYS_exit_group", 4),
    ] {
        push_str(&mut imps, m);
        push_str(&mut imps, n);
        imps.push(0x00);
        push_uleb(&mut imps, ty);
    }
    push_section(&mut app_pie, 2, &imps);

    // Func 5 = _start
    push_section(&mut app_pie, 3, &[1, 5]);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 1);
    push_str(&mut exps, "_start");
    exps.extend_from_slice(&[0x00, 0x05]);
    push_section(&mut app_pie, 7, &exps);

    // Data layout at `__memory_base`:
    // +0:   "libplugin.so\0" (13 bytes)
    // +32:  "mul_three\0" (10 bytes)
    // +64:  "DYLINK_V2_OK\n" (13 bytes)
    // +96:  dlsym out slot (8 bytes)
    // +128: ctors buf (64 bytes)
    // +192: err buf (64 bytes)
    let mut body = Vec::new();
    // Locals: 0=handle(i64), 1=slot(i64), 2=res(i32)
    push_uleb(&mut body, 2);
    push_uleb(&mut body, 2);
    body.push(0x7e);
    push_uleb(&mut body, 1);
    body.push(0x7f);
    // Check `submilli.__kernel_block` (global 3) != 0
    body.extend_from_slice(&[0x23, 0x03, 0x50, 0x04, 0x40, 0x41, 10, 0x10, 4, 0x1a, 0x0b]);
    // handle = SYS_dlopen(mem_base + 0, RTLD_NOW=2, mem_base + 128, 8, mem_base + 192, 64)
    body.extend_from_slice(&[0x23, 0x00, 0x41, 2, 0x23, 0x00, 0x42]);
    push_sleb(&mut body, 128);
    body.extend_from_slice(&[0x7c, 0x42, 8, 0x23, 0x00, 0x42]);
    push_sleb(&mut body, 192);
    body.extend_from_slice(&[0x7c, 0x42]);
    push_sleb(&mut body, 64);
    body.extend_from_slice(&[0x10, 1, 0x22, 0x00]);
    body.extend_from_slice(&[0x42, 0, 0x57, 0x04, 0x40, 0x41, 11, 0x10, 4, 0x1a, 0x0b]);
    // SYS_dlsym(handle, mem_base + 32, mem_base + 96, mem_base + 192, 64)
    body.extend_from_slice(&[0x20, 0x00, 0x23, 0x00, 0x42, 32, 0x7c, 0x23, 0x00, 0x42]);
    push_sleb(&mut body, 96);
    body.extend_from_slice(&[0x7c, 0x23, 0x00, 0x42]);
    push_sleb(&mut body, 192);
    body.extend_from_slice(&[0x7c, 0x42]);
    push_sleb(&mut body, 64);
    body.extend_from_slice(&[
        0x10, 2, 0x42, 0, 0x52, 0x04, 0x40, 0x41, 12, 0x10, 4, 0x1a, 0x0b,
    ]);
    // slot = i64.load(mem_base + 96)
    body.extend_from_slice(&[0x23, 0x00, 0x29, 3]);
    push_uleb(&mut body, 96);
    body.extend_from_slice(&[0x21, 0x01]);
    // res = call_indirect[type 0](add_ten(4), slot) -> (4 + 10) * 3 = 42
    body.extend_from_slice(&[0x41, 4, 0x10, 0, 0x20, 0x01, 0x11, 0x00, 0x00, 0x22, 0x02]);
    body.extend_from_slice(&[0x41, 42, 0x47, 0x04, 0x40, 0x41, 13, 0x10, 4, 0x1a, 0x0b]);
    // SYS_write(1, mem_base + 64, 13) + SYS_exit_group(0)
    body.extend_from_slice(&[0x41, 1, 0x23, 0x00, 0x42]);
    push_sleb(&mut body, 64);
    body.extend_from_slice(&[0x7c, 0x42, 13, 0x10, 3, 0x1a, 0x41, 0, 0x10, 4, 0x1a, 0x0b]);

    let mut code = Vec::new();
    push_uleb(&mut code, 1);
    push_uleb(&mut code, u64::try_from(body.len()).unwrap_or(0));
    code.extend_from_slice(&body);
    push_section(&mut app_pie, 10, &code);

    // Data relative to `__memory_base` (global 0), written as active segments and made passive
    // below, because the loader refuses active ones.
    let mut data = Vec::new();
    push_uleb(&mut data, 3);
    for (off, bytes) in [
        (0_i64, b"libplugin.so\0".as_slice()),
        (32, b"mul_three\0".as_slice()),
        (64, b"DYLINK_V2_OK\n".as_slice()),
    ] {
        data.push(0x00); // active memory 0
        data.extend_from_slice(&[0x23, 0x00]); // global.get __memory_base
        if off != 0 {
            data.push(0x42);
            push_sleb(&mut data, off);
            data.push(0x7c); // i64.add (extended-const)
        }
        data.push(0x0b);
        push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
        data.extend_from_slice(bytes);
    }
    push_section(&mut app_pie, 11, &data);
    let app_pie = passive_data(&app_pie);

    assert!(has_dylink_section(&mathx_so));
    assert!(has_dylink_section(&plugin_so));
    assert!(has_dylink_section(&app_pie));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else { return };

    let os_res = WasmOs::new(256 << 20);
    assert!(os_res.is_ok());
    let Ok(os) = os_res else { return };

    let mut base = BaseImage::new();
    base.insert_file("/usr/lib/libmathx.so", 0o755, mathx_so);
    base.insert_file("/opt/plugins/libplugin.so", 0o755, plugin_so);
    base.insert_file("/usr/bin/app_pie", 0o755, app_pie);

    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/usr/bin/app_pie".to_string()],
        env: vec![
            "PATH=/usr/bin:/bin".to_string(),
            "LD_LIBRARY_PATH=/opt/plugins".to_string(),
        ],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let res = rt.block_on(os.run_vm(cfg, None, None));
    assert!(res.is_ok(), "dynamic app_pie failed: {res:?}");
    let Ok(out) = res else { return };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.exit_code, 0,
        "app_pie exited {}!\nstdout: {stdout}\nstderr: {stderr}",
        out.exit_code
    );
    assert_eq!(stdout, "DYLINK_V2_OK\n");
    assert_eq!(
        os.budget().used(),
        0,
        "all dynamic DSO + table + Store memory released"
    );
}
