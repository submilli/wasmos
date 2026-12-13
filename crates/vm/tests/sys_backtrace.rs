//! End-to-end tests for guest-callable `linux.SYS_backtrace` and `linux.SYS_backtrace_symbolize`
//! (`SUB-2567`; `docs/abi.md` §15).

#![allow(clippy::panic)]

#[path = "support/dwarf.rs"]
mod dwarf;
mod wasm_builders;

use wasmos_abi::Errno;
use wasmos_abi::backtrace::{
    BACKTRACE_SYM_FLAG_HAS_DWARF, BACKTRACE_SYM_FLAG_INLINED, BacktraceSym, WasmFramePc,
};
use std::sync::Arc;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig};

use dwarf::{
    DwarfSubprogramSpec, append_dwarf_v4_sections, find_defined_func_code_ranges, push_name_section,
};
use wasm_builders::{WasmMod, op_call, op_i32, op_i64, run_async};

#[test]
fn guest_sys_backtrace_and_symbolize_capture_live_dwarf_frames() {
    let mut m = WasmMod {
        target_flags: Some(0),
        import_mem64_min: Some(4),
        globals: vec![(0x7e, true, 0x3_0000), (0x7e, true, 0x1_0000)],
        ..WasmMod::default()
    };
    let ty_void = m.add_type(&[], &[]);
    let ty_bt = m.add_type(&[0x7e, 0x7f, 0x7f], &[0x7e]);
    let ty_sym = m.add_type(&[0x7e, 0x7e, 0x7e], &[0x7e]);
    let ty_write = m.add_type(&[0x7f, 0x7e, 0x7e], &[0x7e]);
    let ty_exit = m.add_type(&[0x7f], &[0x7e]);

    m.import_funcs = vec![
        ("linux", "SYS_backtrace", ty_bt),            // 0
        ("linux", "SYS_backtrace_symbolize", ty_sym), // 1
        ("linux", "SYS_write", ty_write),             // 2
        ("linux", "SYS_exit_group", ty_exit),         // 3
    ];

    let mut f_start = Vec::new();
    op_call(&mut f_start, 5);
    op_i32(&mut f_start, 0);
    op_call(&mut f_start, 3);
    f_start.push(0x1a);

    let mut f_outer = Vec::new();
    op_call(&mut f_outer, 6);

    // Memory layout:
    //   0x1_2000: u64[5] (depth_query, count, skip_count, sym_len0, bad_ret)
    //   0x1_2100: u64[16] pcs
    //   0x1_2200: u8[256] sym_buf for pc[0]
    let mut f_cap = Vec::new();
    op_i64(&mut f_cap, 0x1_2000);
    op_i64(&mut f_cap, 0);
    op_i32(&mut f_cap, 0);
    op_i32(&mut f_cap, 0);
    op_call(&mut f_cap, 0);
    f_cap.extend_from_slice(&[0x37, 0x03, 0x00]);

    op_i64(&mut f_cap, 0x1_2008);
    op_i64(&mut f_cap, 0x1_2100);
    op_i32(&mut f_cap, 16);
    op_i32(&mut f_cap, 0);
    op_call(&mut f_cap, 0);
    f_cap.extend_from_slice(&[0x37, 0x03, 0x00]);

    op_i64(&mut f_cap, 0x1_2010);
    op_i64(&mut f_cap, 0x1_2180);
    op_i32(&mut f_cap, 16);
    op_i32(&mut f_cap, 1);
    op_call(&mut f_cap, 0);
    f_cap.extend_from_slice(&[0x37, 0x03, 0x00]);

    op_i64(&mut f_cap, 0x1_2018);
    op_i64(&mut f_cap, 0x1_2100);
    f_cap.extend_from_slice(&[0x29, 0x03, 0x00]);
    op_i64(&mut f_cap, 0x1_2200);
    op_i64(&mut f_cap, 256);
    op_call(&mut f_cap, 1);
    f_cap.extend_from_slice(&[0x37, 0x03, 0x00]);

    op_i64(&mut f_cap, 0x1_2020);
    op_i64(&mut f_cap, 0xdead_beef);
    op_i64(&mut f_cap, 0x1_2300);
    op_i64(&mut f_cap, 256);
    op_call(&mut f_cap, 1);
    f_cap.extend_from_slice(&[0x37, 0x03, 0x00]);

    op_i32(&mut f_cap, 1);
    op_i64(&mut f_cap, 0x1_2000);
    op_i64(&mut f_cap, 40);
    op_call(&mut f_cap, 2);
    f_cap.push(0x1a);

    op_i32(&mut f_cap, 1);
    op_i64(&mut f_cap, 0x1_2100);
    op_i64(&mut f_cap, 8);
    op_call(&mut f_cap, 2);
    f_cap.push(0x1a);

    op_i32(&mut f_cap, 1);
    op_i64(&mut f_cap, 0x1_2200);
    op_i64(&mut f_cap, 0x1_2018);
    f_cap.extend_from_slice(&[0x29, 0x03, 0x00]);
    op_call(&mut f_cap, 2);
    f_cap.push(0x1a);

    m.defined_funcs.push((ty_void, Vec::new(), f_start)); // 4
    m.defined_funcs.push((ty_void, Vec::new(), f_outer)); // 5
    m.defined_funcs.push((ty_void, Vec::new(), f_cap)); // 6
    m.exports = vec![
        ("_start", 0x00, 4),
        ("__stack_pointer", 0x03, 0),
        ("__tls_base", 0x03, 1),
    ];

    let mut wasm = m.encode();
    let ranges = find_defined_func_code_ranges(&wasm);
    let (r0, r1, r2) = (
        ranges.first().copied().unwrap_or((0, 1)),
        ranges.get(1).copied().unwrap_or((0, 1)),
        ranges.get(2).copied().unwrap_or((0, 1)),
    );
    push_name_section(
        &mut wasm,
        &[
            (4, "_start"),
            (5, "_ZN4demo5outerEv"),
            (6, "_ZN4demo12capture_here17h1122334455667788E"),
        ],
    );
    append_dwarf_v4_sections(
        &mut wasm,
        &["src/trace.rs"],
        &[
            DwarfSubprogramSpec {
                name: "_start",
                low_pc: r0.0,
                high_pc: r0.1,
                file_idx: 1,
                line: 1,
                col: 1,
                inlined: None,
            },
            DwarfSubprogramSpec {
                name: "_ZN4demo5outerEv",
                low_pc: r1.0,
                high_pc: r1.1,
                file_idx: 1,
                line: 10,
                col: 2,
                inlined: None,
            },
            DwarfSubprogramSpec {
                name: "_ZN4demo12capture_here17h1122334455667788E",
                low_pc: r2.0,
                high_pc: r2.1,
                file_idx: 1,
                line: 25,
                col: 7,
                inlined: Some(("_ZN4demo13inline_helper17haabbccddeeff0011E", 1, 20, 4)),
            },
        ],
    );

    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host::new: {e:?}")),
    );
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/bt_guest", 0o755, wasm);
    let os = host
        .create_os(OsConfig {
            rootfs,
            argv: vec!["/bin/bt_guest".to_string()],
            memory_max: 64 << 20,
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e:?}"));
    let out = run_async(os.run())
        .unwrap_or_else(|e| panic!("bt_guest: {e:?}"));
    assert_eq!(out.exit_code, 0);
    assert!(out.crashes.is_empty());

    let read_i64 = |off: usize| -> i64 {
        let arr: [u8; 8] = out
            .stdout
            .get(off..off.saturating_add(8))
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0; 8]);
        i64::from_le_bytes(arr)
    };
    let depth_query = read_i64(0);
    let count = read_i64(8);
    let skip_count = read_i64(16);
    let sym_len = read_i64(24);
    let bad_ret = read_i64(32);
    let pc0 = u64::from_ne_bytes(read_i64(40).to_ne_bytes());

    assert!(
        depth_query >= 4,
        "expected >= 4 frames (inlined + capture + outer + _start), got {depth_query}"
    );
    assert_eq!(count, depth_query);
    assert_eq!(skip_count, count.saturating_sub(1));
    assert!(sym_len >= 48);
    assert_eq!(bad_ret, Errno::Enoent.to_syscall_ret());
    assert!(
        WasmFramePc::is_wasm_pc(pc0),
        "pc0 must carry WASM_PC_TAG_BIT: {pc0:#x}"
    );

    let sym_bytes = out.stdout.get(48..).unwrap_or(&[]);
    let sym = BacktraceSym::decode(sym_bytes).unwrap_or_else(|e| panic!("decode sym: {e:?}"));
    assert_eq!(sym.size, 48);
    assert_eq!(
        sym.flags,
        BACKTRACE_SYM_FLAG_HAS_DWARF | BACKTRACE_SYM_FLAG_INLINED
    );
    assert_eq!(sym.line, 25);
    assert_eq!(sym.column, 7);

    let read_z = |off: u32| -> String {
        let start = usize::try_from(off).unwrap_or(0);
        let tail = sym_bytes.get(start..).unwrap_or(&[]);
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        String::from_utf8_lossy(tail.get(..end).unwrap_or(&[])).into_owned()
    };
    assert_eq!(read_z(sym.module_off), "/bin/bt_guest");
    assert_eq!(read_z(sym.symbol_off), "demo::inline_helper");
    assert_eq!(read_z(sym.file_off), "src/trace.rs");
}
