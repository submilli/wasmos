//! Dynamic linker (`dylink.0`) `DT_NEEDED`, `GOT.mem`/`GOT.func`, `dlopen`/`dlsym`/`dladdr`/`dlclose`,
//! and dynamically-linked `SYS_fork` (`clone_dynamic_state_for_fork`) characterization tests.

#![allow(clippy::panic)]

mod support;

use support::{
    decode_i64s, kernel_block, linux, lookup_by_import_name, passive_data, push_section, push_sleb,
    push_str, push_uleb, run_wasm, run_wasm_with_env, Arg, BaseImage, Errno, NetworkConfig, TargetHeader,
    WasmProg, WasmScalar,
};

struct Ops(Vec<u8>);

#[rustfmt::skip]
impl Ops {
    fn new() -> Self { Self(Vec::new()) }
    fn op_u(&mut self, op: u8, v: u64) { self.0.push(op); push_uleb(&mut self.0, v); }
    fn mem_op(&mut self, op: u8, align: u8, off: u64) { self.0.extend_from_slice(&[op, align]); push_uleb(&mut self.0, off); }
    fn i32c(&mut self, v: i32) { self.0.push(0x41); push_sleb(&mut self.0, i64::from(v)); }
    fn i64c(&mut self, v: i64) { self.0.push(0x42); push_sleb(&mut self.0, v); }
    fn gget(&mut self, idx: u32) { self.op_u(0x23, u64::from(idx)); }
    fn lget(&mut self, idx: u32) { self.op_u(0x20, u64::from(idx)); }
    fn lset(&mut self, idx: u32) { self.op_u(0x21, u64::from(idx)); }
    fn ltee(&mut self, idx: u32) { self.op_u(0x22, u64::from(idx)); }
    fn call(&mut self, idx: u32) { self.op_u(0x10, u64::from(idx)); }
    fn call_drop(&mut self, idx: u32) { self.call(idx); self.0.push(0x1a); }
    fn call_indirect(&mut self, ty: u32) { self.op_u(0x11, u64::from(ty)); self.0.push(0x00); }
    fn i32_load(&mut self, off: u64) { self.mem_op(0x28, 2, off); }
    fn i64_load(&mut self, off: u64) { self.mem_op(0x29, 3, off); }
    fn i64_load32_s(&mut self, off: u64) { self.mem_op(0x34, 2, off); }
    fn i32_store(&mut self, off: u64) { self.mem_op(0x36, 2, off); }
    fn i64_store(&mut self, off: u64) { self.mem_op(0x37, 3, off); }
    fn raw(&mut self, b: &[u8]) { self.0.extend_from_slice(b); }
    fn mem_addr(&mut self, off: i64) { self.gget(0); if off != 0 { self.i64c(off); self.0.push(0x7c); } }
    fn store_at(&mut self, base: i64, off: u64, f: impl FnOnce(&mut Self)) { self.mem_addr(base); f(self); self.i64_store(off); }
    fn exit_group(&mut self, fn_idx: u32, code: i32) { self.i32c(code); self.call_drop(fn_idx); }

    fn dlopen(&mut self, fn_idx: u32, path_off: i64, flags: i32, ctors_off: i64, err_off: i64) {
        self.mem_addr(path_off); self.i32c(flags);
        self.mem_addr(ctors_off); self.i64c(8);
        self.mem_addr(err_off); self.i64c(64);
        self.call(fn_idx);
    }
    fn dlsym(&mut self, fn_idx: u32, sym_off: i64, out_off: i64, err_off: i64) {
        self.mem_addr(sym_off); self.mem_addr(out_off); self.mem_addr(err_off);
        self.i64c(64); self.call(fn_idx);
    }
    fn fd_io_mem(&mut self, fn_idx: u32, fd_mem_off: Option<i64>, buf_off: i64, len: i64) {
        if let Some(fd_off) = fd_mem_off { self.mem_addr(fd_off); self.i32_load(0); } else { self.i32c(1); }
        self.mem_addr(buf_off); self.i64c(len); self.call_drop(fn_idx);
    }
    fn fork_unwind_rewind(&mut self, f_fork: u32, fork_pid_local: u32, pre_fork: impl FnOnce(&mut Self)) {
        self.gget(3); self.i32_load(kernel_block::STATE_OFFSET); self.i32c(2); self.raw(&[0x46, 0x04, 0x40]);
        self.gget(3); self.i64_load(kernel_block::FORK_RESULT_OFFSET); self.lset(fork_pid_local);
        self.gget(3); self.i32c(0); self.i32_store(kernel_block::STATE_OFFSET);
        self.raw(&[0x05]);
        pre_fork(self);
        self.call_drop(f_fork);
        self.gget(3); self.i32_load(kernel_block::STATE_OFFSET); self.i32c(1);
        self.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);
    }
}

struct DynFunc {
    ty: u32,
    locals: Vec<(u32, u8)>,
    body: Vec<u8>,
    export: &'static str,
}

#[derive(Default)]
struct DylinkMod {
    mem_size: u64,
    needed: Vec<&'static str>,
    target_flags: u32,
    types: Vec<(Vec<u8>, Vec<u8>)>,
    extra_global_imports: Vec<(&'static str, &'static str)>,
    func_imports: Vec<(&'static str, &'static str, u32)>,
    data_exports: Vec<(i64, &'static str)>,
    funcs: Vec<DynFunc>,
    rodata: Vec<(i64, Vec<u8>)>,
}

#[rustfmt::skip]
impl DylinkMod {
    fn add_type(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let idx = u32::try_from(self.types.len()).unwrap_or(0);
        self.types.push((params.to_vec(), results.to_vec())); idx
    }
    fn import_fn(&mut self, module: &'static str, name: &'static str, ty: u32) -> u32 {
        let idx = u32::try_from(self.func_imports.len()).unwrap_or(0);
        self.func_imports.push((module, name, ty)); idx
    }
    fn import_sys(&mut self, name: &'static str) -> u32 {
        let spec = lookup_by_import_name(name).unwrap_or_else(|| panic!("unknown syscall `{name}`"));
        let params: Vec<u8> = spec.params.iter().map(|p| if *p == WasmScalar::I32 { 0x7f } else { 0x7e }).collect();
        let ty = self.add_type(&params, &[0x7e]);
        self.import_fn("linux", name, ty)
    }
    fn add_ops(&mut self, ty: u32, locals: &[(u32, u8)], export: &'static str, f: impl FnOnce(&mut Ops)) {
        let mut ops = Ops::new(); f(&mut ops);
        self.funcs.push(DynFunc { ty, locals: locals.to_vec(), body: ops.0, export });
    }

    fn encode(self) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        // Section 0: `dylink.0` (must precede all non-custom sections) and `submilli.target`
        let mut dy_sec = Vec::new();
        push_str(&mut dy_sec, "dylink.0");
        let mut mem_sub = Vec::new();
        for v in [self.mem_size, 4, 0, 0] { push_uleb(&mut mem_sub, v); }
        dy_sec.push(1);
        push_uleb(&mut dy_sec, u64::try_from(mem_sub.len()).unwrap_or(0));
        dy_sec.extend_from_slice(&mem_sub);
        if !self.needed.is_empty() {
            let mut need_sub = Vec::new();
            push_uleb(&mut need_sub, u64::try_from(self.needed.len()).unwrap_or(0));
            for dep in &self.needed { push_str(&mut need_sub, dep); }
            dy_sec.push(2);
            push_uleb(&mut dy_sec, u64::try_from(need_sub.len()).unwrap_or(0));
            dy_sec.extend_from_slice(&need_sub);
        }
        push_section(&mut wasm, 0, &dy_sec);

        let mut tgt_sec = Vec::new();
        push_str(&mut tgt_sec, "submilli.target");
        tgt_sec.extend_from_slice(&(TargetHeader { major: 2, minor: 0, profile: 0, flags: self.target_flags }).encode());
        push_section(&mut wasm, 0, &tgt_sec);

        // Section 1: Types
        let mut ty_sec = Vec::new();
        push_uleb(&mut ty_sec, u64::try_from(self.types.len()).unwrap_or(0));
        for (params, results) in &self.types {
            ty_sec.push(0x60);
            push_uleb(&mut ty_sec, u64::try_from(params.len()).unwrap_or(0)); ty_sec.extend_from_slice(params);
            push_uleb(&mut ty_sec, u64::try_from(results.len()).unwrap_or(0)); ty_sec.extend_from_slice(results);
        }
        push_section(&mut wasm, 1, &ty_sec);

        // Section 2: Imports (memory64 + table64 + 4 base globals + GOT globals + func imports)
        let imp_count = 6_usize.saturating_add(self.extra_global_imports.len()).saturating_add(self.func_imports.len());
        let mut imps = Vec::new();
        push_uleb(&mut imps, u64::try_from(imp_count).unwrap_or(0));
        push_str(&mut imps, "submilli"); push_str(&mut imps, "memory"); imps.extend_from_slice(&[0x02, 0x04, 0x00]);
        push_str(&mut imps, "env"); push_str(&mut imps, "__indirect_function_table"); imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
        let push_glob = |out: &mut Vec<u8>, m: &str, n: &str, mutab: u8| {
            push_str(out, m); push_str(out, n); out.extend_from_slice(&[0x03, 0x7e, mutab]);
        };
        for (m, n, mutab) in [("env", "__memory_base", 0x00_u8), ("env", "__table_base", 0x00), ("env", "__stack_pointer", 0x01), ("submilli", "__kernel_block", 0x01)] {
            push_glob(&mut imps, m, n, mutab);
        }
        for &(m, n) in &self.extra_global_imports { push_glob(&mut imps, m, n, 0x01); }
        for &(m, n, ty_idx) in &self.func_imports {
            push_str(&mut imps, m); push_str(&mut imps, n); imps.push(0x00); push_uleb(&mut imps, u64::from(ty_idx));
        }
        push_section(&mut wasm, 2, &imps);

        // Section 3: Functions & Section 6: Defined const i64 globals for exported data symbols
        let mut fn_sec = Vec::new();
        push_uleb(&mut fn_sec, u64::try_from(self.funcs.len()).unwrap_or(0));
        for f in &self.funcs { push_uleb(&mut fn_sec, u64::from(f.ty)); }
        push_section(&mut wasm, 3, &fn_sec);

        if !self.data_exports.is_empty() {
            let mut globs = Vec::new();
            push_uleb(&mut globs, u64::try_from(self.data_exports.len()).unwrap_or(0));
            for &(off, _) in &self.data_exports {
                globs.extend_from_slice(&[0x7e, 0x00, 0x42]); push_sleb(&mut globs, off); globs.push(0x0b);
            }
            push_section(&mut wasm, 6, &globs);
        }

        // Section 7: Exports, Section 10: Code, Section 11: Active `.rodata` (leaving `.bss` untouched!)
        let fn_base = u64::try_from(self.func_imports.len()).unwrap_or(0);
        let glob_base = u64::try_from(4_usize.saturating_add(self.extra_global_imports.len())).unwrap_or(4);
        let mut exps = Vec::new();
        push_uleb(&mut exps, u64::try_from(self.funcs.len().saturating_add(self.data_exports.len())).unwrap_or(0));
        for (i, f) in self.funcs.iter().enumerate() {
            push_str(&mut exps, f.export); exps.push(0x00);
            push_uleb(&mut exps, fn_base.saturating_add(u64::try_from(i).unwrap_or(0)));
        }
        for (i, &(_, name)) in self.data_exports.iter().enumerate() {
            push_str(&mut exps, name); exps.push(0x03);
            push_uleb(&mut exps, glob_base.saturating_add(u64::try_from(i).unwrap_or(0)));
        }
        push_section(&mut wasm, 7, &exps);

        let mut code = Vec::new();
        push_uleb(&mut code, u64::try_from(self.funcs.len()).unwrap_or(0));
        for f in &self.funcs {
            let mut fb = Vec::new();
            push_uleb(&mut fb, u64::try_from(f.locals.len()).unwrap_or(0));
            for &(cnt, lty) in &f.locals { push_uleb(&mut fb, u64::from(cnt)); fb.push(lty); }
            fb.extend_from_slice(&f.body); fb.push(0x0b);
            push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0)); code.extend_from_slice(&fb);
        }
        push_section(&mut wasm, 10, &code);

        if !self.rodata.is_empty() {
            let mut data = Vec::new();
            push_uleb(&mut data, u64::try_from(self.rodata.len()).unwrap_or(0));
            for (off, bytes) in &self.rodata {
                data.extend_from_slice(&[0x00, 0x23, 0x00]);
                if *off != 0 { data.push(0x42); push_sleb(&mut data, *off); data.push(0x7c); }
                data.push(0x0b);
                push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0)); data.extend_from_slice(bytes);
            }
            push_section(&mut wasm, 11, &data);
        }
        passive_data(&wasm)
    }
}

fn run_pie(pie: DylinkMod, exe: &str, libs: Vec<(&str, DylinkMod)>) -> Vec<u8> {
    let mut base = BaseImage::new();
    for (path, dso) in libs {
        base.insert_file(path, 0o755, dso.encode());
    }
    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec![exe.to_string()],
        vec!["LD_LIBRARY_PATH=/opt/plugins".to_string()],
    );
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

#[test]
fn static_binary_rejects_dlopen_dlsym_dlclose_and_dladdr() {
    let mut p = WasmProg::new();
    let (lib, sym) = (p.cstr("libany.so"), p.cstr("sym"));
    let (ctors, out_slot, info, err1, err2) =
        (p.scratch(32), p.scratch(8), p.scratch(32), p.scratch(64), p.scratch(64));

    let _ = p.record_sys(
        "SYS_dlopen",
        &[Arg::I64(lib), Arg::I32(linux::RTLD_NOW), Arg::I64(ctors), Arg::I64(4), Arg::I64(err1), Arg::I64(64)],
    );
    let _ = p.record_sys(
        "SYS_dlsym",
        &[Arg::I64(linux::RTLD_DEFAULT_HANDLE), Arg::I64(sym), Arg::I64(out_slot), Arg::I64(err2), Arg::I64(64)],
    );
    let _ = p.record_sys("SYS_dladdr", &[Arg::I64(2), Arg::I64(info)]);
    let _ = p.record_sys("SYS_dlclose", &[Arg::I64(1)]);
    p.write_stdout(err1, 46);
    p.write_stdout(err2, 46);

    let out = run_wasm(&p.finish(), &["/bin/static_dl"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(out.stdout.get(..32).unwrap_or(&[])),
        vec![Errno::Enosys.to_syscall_ret(), -1, 0, -1]
    );
    let expected = b"Dynamic loading not supported in static binary".as_slice();
    assert_eq!((out.stdout.get(32..78), out.stdout.get(78..124)), (Some(expected), Some(expected)));
}

#[test]
fn dylink_needed_got_dlopen_dlsym_dladdr_and_dlclose() {
    let mut base_so = DylinkMod {
        mem_size: 64,
        data_exports: vec![(0, "base_counter")],
        rodata: vec![(0, 10_i64.to_le_bytes().to_vec())],
        ..DylinkMod::default()
    };
    let t_base = base_so.add_type(&[0x7f], &[0x7f]);
    base_so.add_ops(t_base, &[], "base_add", |b| { b.lget(0); b.gget(0); b.i32_load(0); b.raw(&[0x6a]); });

    let mut mid_so = DylinkMod { mem_size: 64, needed: vec!["libbase.so"], ..DylinkMod::default() };
    let t_mid = mid_so.add_type(&[0x7f], &[0x7f]);
    let fn_base_add = mid_so.import_fn("env", "base_add", t_mid);
    mid_so.add_ops(t_mid, &[], "mid_double_add", |m| { m.lget(0); m.call(fn_base_add); m.i32c(2); m.raw(&[0x6c]); });

    let mut plug_so = DylinkMod { mem_size: 64, ..DylinkMod::default() };
    let t_plug = plug_so.add_type(&[0x7f], &[0x7f]);
    plug_so.add_ops(t_plug, &[], "plug_mul3", |p| { p.lget(0); p.i32c(3); p.raw(&[0x6c]); });

    let mut pie = DylinkMod {
        mem_size: 512,
        needed: vec!["libmid.so"],
        extra_global_imports: vec![("GOT.mem", "base_counter"), ("GOT.func", "base_add")],
        rodata: vec![
            (0, b"libplug.so\0".to_vec()),
            (16, b"mid_double_add\0".to_vec()),
            (32, b"plug_mul3\0".to_vec()),
            (48, b"missing_sym\0".to_vec()),
        ],
        ..DylinkMod::default()
    };
    let (ty_i32_i32, ty_start) = (pie.add_type(&[0x7f], &[0x7f]), pie.add_type(&[], &[]));
    let f_mid = pie.import_fn("env", "mid_double_add", ty_i32_i32);
    let (f_dlopen, f_dlsym) = (pie.import_sys("SYS_dlopen"), pie.import_sys("SYS_dlsym"));
    let (f_dladdr, f_dlclose) = (pie.import_sys("SYS_dladdr"), pie.import_sys("SYS_dlclose"));
    let (f_write, f_exit) = (pie.import_sys("SYS_write"), pie.import_sys("SYS_exit_group"));

    let noload = linux::RTLD_NOW | linux::RTLD_NOLOAD;
    pie.add_ops(ty_start, &[(2, 0x7e)], "_start", |o| {
        o.store_at(64, 0, |x| { x.i32c(4); x.call(f_mid); x.raw(&[0xac]); });
        o.store_at(64, 8, |x| { x.gget(4); x.i64_load(0); });
        o.gget(4);
        o.i64c(20);
        o.i64_store(0);
        o.store_at(64, 16, |x| { x.i32c(4); x.call(f_mid); x.raw(&[0xac]); });
        o.store_at(64, 24, |x| { x.i32c(7); x.gget(5); x.call_indirect(ty_i32_i32); x.raw(&[0xac]); });
        o.store_at(64, 32, |x| x.dlopen(f_dlopen, 0, noload, 256, 320));
        o.store_at(64, 40, |x| { x.dlopen(f_dlopen, 0, linux::RTLD_NOW, 256, 320); x.ltee(0); });
        o.store_at(64, 48, |x| x.dlopen(f_dlopen, 0, noload, 256, 320));
        o.store_at(64, 56, |x| { x.i64c(linux::RTLD_DEFAULT_HANDLE); x.dlsym(f_dlsym, 16, 192, 320); });
        o.store_at(64, 64, |x| { x.i32c(1); x.mem_addr(192); x.i64_load(0); x.call_indirect(ty_i32_i32); x.raw(&[0xac]); });
        o.store_at(64, 72, |x| { x.lget(0); x.dlsym(f_dlsym, 32, 192, 320); });
        o.mem_addr(192);
        o.i64_load(0);
        o.lset(1); // plug_slot
        o.store_at(64, 80, |x| { x.i32c(14); x.lget(1); x.call_indirect(ty_i32_i32); x.raw(&[0xac]); });
        o.store_at(64, 88, |x| { x.lget(0); x.dlsym(f_dlsym, 48, 192, 320); });
        o.store_at(64, 96, |x| { x.i64c(0); x.mem_addr(200); x.call(f_dladdr); });
        o.store_at(64, 104, |x| { x.lget(1); x.mem_addr(200); x.call(f_dladdr); });
        o.store_at(64, 112, |x| { x.lget(0); x.call(f_dlclose); });
        o.store_at(64, 120, |x| { x.i64c(9999); x.call(f_dlclose); });

        o.fd_io_mem(f_write, None, 64, 128);
        o.fd_io_mem(f_write, None, 320, 29);
        for (ptr_off, len) in [(0_u64, 23_i64), (16, 9)] {
            o.i32c(1);
            o.mem_addr(200);
            o.i64_load(ptr_off);
            o.i64c(len);
            o.call_drop(f_write);
        }
        o.fd_io_mem(f_write, None, 224, 8);
        o.fd_io_mem(f_write, None, 192, 8);
        o.exit_group(f_exit, 0);
    });

    let stdout = run_pie(
        pie,
        "/usr/bin/app_pie",
        vec![
            ("/usr/lib/libbase.so", base_so),
            ("/usr/lib/libmid.so", mid_so),
            ("/opt/plugins/libplug.so", plug_so),
        ],
    );
    assert_eq!(stdout.len(), 205);
    let rets = decode_i64s(stdout.get(..128).unwrap_or(&[]));
    let handle = rets.get(5).copied().unwrap_or(0);
    assert!(handle > 1, "expected dynamic handle > 1, got {handle}");
    assert_eq!(rets, vec![28, 10, 48, 27, 0, handle, handle, 0, 42, 0, 42, -1, 0, 1, 0, -1]);
    assert_eq!(stdout.get(128..157), Some(b"Symbol not found: missing_sym".as_slice()));
    assert_eq!(stdout.get(157..180), Some(b"/opt/plugins/libplug.so".as_slice()));
    assert_eq!(stdout.get(180..189), Some(b"plug_mul3".as_slice()));
    let addrs = decode_i64s(stdout.get(189..205).unwrap_or(&[]));
    assert!(addrs.first().copied().unwrap_or(0) >= 2);
    assert_eq!(addrs.first(), addrs.get(1), "dli_saddr must equal plug_slot");
}

#[test]
fn dynamic_pie_fork_clones_dso_state_and_isolates_memory() {
    let mut state_so = DylinkMod {
        mem_size: 64,
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        data_exports: vec![(8, "shared_slot")],
        ..DylinkMod::default()
    };
    let (ty_get, ty_add) = (state_so.add_type(&[], &[0x7e]), state_so.add_type(&[0x7e], &[0x7e]));
    state_so.add_ops(ty_get, &[], "lib_get", |g| { g.gget(0); g.i64_load(8); });
    state_so.add_ops(ty_add, &[(1, 0x7e)], "lib_add", |a| {
        a.store_at(0, 8, |x| { x.gget(0); x.i64_load(8); x.lget(0); x.raw(&[0x7c]); x.ltee(1); });
        a.lget(1);
    });

    let mut fplug_so = DylinkMod {
        mem_size: 64,
        needed: vec!["libstate.so"],
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        extra_global_imports: vec![("GOT.mem", "shared_slot")],
        ..DylinkMod::default()
    };
    let ty_pread = fplug_so.add_type(&[], &[0x7e]);
    fplug_so.add_ops(ty_pread, &[], "plug_read_shared", |p| { p.gget(4); p.i64_load(0); });

    let mut fork_pie = DylinkMod {
        mem_size: 512,
        needed: vec!["libstate.so"],
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        extra_global_imports: vec![("GOT.mem", "shared_slot"), ("GOT.func", "lib_get")],
        rodata: vec![(0, b"libforkplug.so\0".to_vec()), (32, b"plug_read_shared\0".to_vec())],
        ..DylinkMod::default()
    };
    let (t_add, t_nullary, t_start) =
        (fork_pie.add_type(&[0x7e], &[0x7e]), fork_pie.add_type(&[], &[0x7e]), fork_pie.add_type(&[], &[]));
    let (f_add, f_get) = (fork_pie.import_fn("env", "lib_add", t_add), fork_pie.import_fn("env", "lib_get", t_nullary));
    let (f_dlopen, f_dlsym) = (fork_pie.import_sys("SYS_dlopen"), fork_pie.import_sys("SYS_dlsym"));
    let (f_pipe2, f_fork, f_getpid) =
        (fork_pie.import_sys("SYS_pipe2"), fork_pie.import_sys("SYS_fork"), fork_pie.import_sys("SYS_getpid"));
    let (f_wait4, f_read) = (fork_pie.import_sys("SYS_wait4"), fork_pie.import_sys("SYS_read"));
    let (f_write, f_exit) = (fork_pie.import_sys("SYS_write"), fork_pie.import_sys("SYS_exit_group"));

    fork_pie.add_ops(t_start, &[(1, 0x7e)], "_start", |f| {
        f.fork_unwind_rewind(f_fork, 0, |pre| {
            pre.i64c(115);
            pre.call_drop(f_add);
            pre.dlopen(f_dlopen, 0, linux::RTLD_NOW, 256, 320);
            pre.dlsym(f_dlsym, 32, 64, 320);
            pre.raw(&[0x1a]);
            pre.mem_addr(72);
            pre.i32c(0);
            pre.call_drop(f_pipe2);
        });

        // Child (fork_pid == 0): mutate .so via lib_add(500) + GOT.mem (+10) -> 625, send over pipe, exit(37)
        f.lget(0);
        f.raw(&[0x50, 0x04, 0x40]);
        f.i64c(500);
        f.call_drop(f_add);
        f.gget(4);
        f.gget(4);
        f.i64_load(0);
        f.i64c(10);
        f.raw(&[0x7c]);
        f.i64_store(0);
        f.store_at(128, 0, |x| x.call(f_getpid));
        f.store_at(128, 8, |x| x.call(f_get));
        f.store_at(128, 16, |x| { x.mem_addr(64); x.i64_load(0); x.call_indirect(t_nullary); });
        f.fd_io_mem(f_write, Some(76), 128, 24);
        f.exit_group(f_exit, 37);
        f.raw(&[0x05]); // Parent: wait4 child, verify isolation (115), mutate independently (+2000 -> 2115)
        f.store_at(152, 0, |x| x.lget(0));
        f.store_at(152, 8, |x| { x.lget(0); x.raw(&[0xa7]); x.mem_addr(80); x.i32c(0); x.i64c(0); x.call(f_wait4); });
        f.fd_io_mem(f_read, Some(72), 128, 24);
        f.store_at(152, 16, |x| { x.mem_addr(80); x.i64_load32_s(0); });
        f.store_at(152, 24, |x| { x.mem_addr(64); x.i64_load(0); x.call_indirect(t_nullary); });
        f.i64c(2000);
        f.call_drop(f_add);
        f.store_at(152, 32, |x| { x.gget(5); x.call_indirect(t_nullary); });
        f.store_at(152, 40, |x| { x.i32c(-1); x.mem_addr(80); x.i32c(linux::WNOHANG); x.i64c(0); x.call(f_wait4); });
        f.fd_io_mem(f_write, None, 128, 72);
        f.exit_group(f_exit, 0);
        f.raw(&[0x0b]);
    });

    let stdout = run_pie(
        fork_pie,
        "/usr/bin/fork_pie",
        vec![("/usr/lib/libstate.so", state_so), ("/opt/plugins/libforkplug.so", fplug_so)],
    );
    let vals = decode_i64s(&stdout);
    let child_pid = vals.first().copied().unwrap_or(0);
    assert!(child_pid > 1, "expected forked child pid > 1, got {child_pid}");
    assert_eq!(
        vals,
        vec![child_pid, 625, 625, child_pid, child_pid, 37 << 8, 115, 2115, Errno::Echild.to_syscall_ret()]
    );
}
