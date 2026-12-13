//! Regression test for `RTLD_LOCAL` per-DSO `GOT.func` / `GOT.mem` isolation (SUB-2570).
//!
//! When a process `dlopen(..., RTLD_LOCAL)`s multiple shared objects that independently define
//! identically named symbols (such as multiple Rust proc-macro `.so` crates all statically
//! linking `syn` / `proc_macro2` / `libstd`), each `RTLD_LOCAL` DSO must retain its own private
//! `GOT.func` and `GOT.mem` bindings instead of sharing or overwriting a process-wide GOT map.

#![allow(clippy::panic)]

mod support;

use support::{
    BaseImage, NetworkConfig, TargetHeader, WasmScalar, decode_i64s, kernel_block, linux,
    lookup_by_import_name, passive_data, push_section, push_sleb, push_str, push_uleb,
    run_wasm_with_env,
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
    fn call(&mut self, idx: u32) { self.op_u(0x10, u64::from(idx)); }
    fn call_drop(&mut self, idx: u32) { self.call(idx); self.0.push(0x1a); }
    fn call_indirect(&mut self, ty: u32) { self.op_u(0x11, u64::from(ty)); self.0.push(0x00); }
    fn i32_load(&mut self, off: u64) { self.mem_op(0x28, 2, off); }
    fn i64_load(&mut self, off: u64) { self.mem_op(0x29, 3, off); }
    fn i32_store(&mut self, off: u64) { self.mem_op(0x36, 2, off); }
    fn i64_store(&mut self, off: u64) { self.mem_op(0x37, 3, off); }
    fn raw(&mut self, b: &[u8]) { self.0.extend_from_slice(b); }
    fn mem_addr(&mut self, off: i64) { self.gget(0); if off != 0 { self.i64c(off); self.0.push(0x7c); } }
    fn store_at(&mut self, base: i64, off: u64, f: impl FnOnce(&mut Self)) { self.mem_addr(base); f(self); self.i64_store(off); }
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
    fn import_sys(&mut self, name: &'static str) -> u32 {
        let spec = lookup_by_import_name(name).unwrap_or_else(|| panic!("unknown syscall `{name}`"));
        let params: Vec<u8> = spec.params.iter().map(|p| if *p == WasmScalar::I32 { 0x7f } else { 0x7e }).collect();
        let ty = self.add_type(&params, &[0x7e]);
        let idx = u32::try_from(self.func_imports.len()).unwrap_or(0);
        self.func_imports.push(("linux", name, ty));
        idx
    }
    fn add_ops(&mut self, ty: u32, locals: &[(u32, u8)], export: &'static str, f: impl FnOnce(&mut Ops)) {
        let mut ops = Ops::new(); f(&mut ops);
        self.funcs.push(DynFunc { ty, locals: locals.to_vec(), body: ops.0, export });
    }
    fn encode(self) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        let mut dy_sec = Vec::new();
        push_str(&mut dy_sec, "dylink.0");
        let mut mem_sub = Vec::new();
        for v in [self.mem_size, 4, 0, 0] { push_uleb(&mut mem_sub, v); }
        dy_sec.push(1);
        push_uleb(&mut dy_sec, u64::try_from(mem_sub.len()).unwrap_or(0));
        dy_sec.extend_from_slice(&mem_sub);
        push_section(&mut wasm, 0, &dy_sec);

        let mut tgt_sec = Vec::new();
        push_str(&mut tgt_sec, "submilli.target");
        tgt_sec.extend_from_slice(&(TargetHeader { major: 2, minor: 0, profile: 0, flags: self.target_flags }).encode());
        push_section(&mut wasm, 0, &tgt_sec);

        let mut ty_sec = Vec::new();
        push_uleb(&mut ty_sec, u64::try_from(self.types.len()).unwrap_or(0));
        for (params, results) in &self.types {
            ty_sec.push(0x60);
            push_uleb(&mut ty_sec, u64::try_from(params.len()).unwrap_or(0)); ty_sec.extend_from_slice(params);
            push_uleb(&mut ty_sec, u64::try_from(results.len()).unwrap_or(0)); ty_sec.extend_from_slice(results);
        }
        push_section(&mut wasm, 1, &ty_sec);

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

/// Builds a shared library exporting `shared_helper` (returns `fn_val`), `shared_data` (i64
/// initialized to `data_val`), and `eval` (calls its own `GOT.func.shared_helper` + loads its own
/// `GOT.mem.shared_data`).
fn build_conflicting_plugin(fn_val: i64, data_val: i64) -> DylinkMod {
    let mut m = DylinkMod {
        mem_size: 64,
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        extra_global_imports: vec![("GOT.func", "shared_helper"), ("GOT.mem", "shared_data")],
        data_exports: vec![(0, "shared_data")],
        rodata: vec![(0, data_val.to_le_bytes().to_vec())],
        ..DylinkMod::default()
    };
    let t_nullary = m.add_type(&[], &[0x7e]);
    m.add_ops(t_nullary, &[], "shared_helper", |p| {
        p.i64c(fn_val);
    });
    m.add_ops(t_nullary, &[], "eval", |p| {
        // global 4 = GOT.func.shared_helper, global 5 = GOT.mem.shared_data
        p.gget(4);
        p.call_indirect(t_nullary);
        p.gget(5);
        p.i64_load(0);
        p.raw(&[0x7c]); // i64.add
    });
    m
}

#[test]
fn rtld_local_dsos_isolate_got_func_and_got_mem_across_dlopen_and_fork() {
    let plug_a = build_conflicting_plugin(100, 11);
    let plug_b = build_conflicting_plugin(200, 22);

    let mut pie = DylinkMod {
        mem_size: 512,
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        rodata: vec![
            (0, b"libplug_a.so\0".to_vec()),
            (32, b"libplug_b.so\0".to_vec()),
            (64, b"eval\0".to_vec()),
        ],
        ..DylinkMod::default()
    };
    let t_nullary = pie.add_type(&[], &[0x7e]);
    let t_start = pie.add_type(&[], &[]);
    let f_dlopen = pie.import_sys("SYS_dlopen");
    let f_dlsym = pie.import_sys("SYS_dlsym");
    let f_pipe2 = pie.import_sys("SYS_pipe2");
    let f_fork = pie.import_sys("SYS_fork");
    let f_wait4 = pie.import_sys("SYS_wait4");
    let f_read = pie.import_sys("SYS_read");
    let f_write = pie.import_sys("SYS_write");
    let f_exit = pie.import_sys("SYS_exit_group");

    // Locals: 0 = fork_pid, 1 = h_a, 2 = h_b
    pie.add_ops(t_start, &[(3, 0x7e)], "_start", |f| {
        // Fork unwind/rewind around pre-fork setup: dlopen both RTLD_LOCAL plugins, dlsym `eval`
        // on each, and create a pipe for child -> parent verification.
        f.gget(3);
        f.i32_load(kernel_block::STATE_OFFSET);
        f.i32c(2);
        f.raw(&[0x46, 0x04, 0x40]);
        f.gget(3);
        f.i64_load(kernel_block::FORK_RESULT_OFFSET);
        f.lset(0);
        f.gget(3);
        f.i32c(0);
        f.i32_store(kernel_block::STATE_OFFSET);
        f.raw(&[0x05]);

        // Load plugin A with RTLD_LOCAL | RTLD_NOW (flags = RTLD_NOW = 2, no RTLD_GLOBAL).
        f.mem_addr(0);
        f.i32c(linux::RTLD_NOW);
        f.mem_addr(256);
        f.i64c(8);
        f.mem_addr(320);
        f.i64c(64);
        f.call(f_dlopen);
        f.lset(1);

        // dlsym(h_a, "eval") -> mem[96]
        f.lget(1);
        f.mem_addr(64);
        f.mem_addr(96);
        f.mem_addr(320);
        f.i64c(64);
        f.call_drop(f_dlsym);

        // Load plugin B with RTLD_LOCAL | RTLD_NOW. Must NOT clobber plugin A's GOT!
        f.mem_addr(32);
        f.i32c(linux::RTLD_NOW);
        f.mem_addr(256);
        f.i64c(8);
        f.mem_addr(320);
        f.i64c(64);
        f.call(f_dlopen);
        f.lset(2);

        // dlsym(h_b, "eval") -> mem[104]
        f.lget(2);
        f.mem_addr(64);
        f.mem_addr(104);
        f.mem_addr(320);
        f.i64c(64);
        f.call_drop(f_dlsym);

        // pipe2(&mem[112], 0)
        f.mem_addr(112);
        f.i32c(0);
        f.call_drop(f_pipe2);

        // fork()
        f.call_drop(f_fork);
        f.gget(3);
        f.i32_load(kernel_block::STATE_OFFSET);
        f.i32c(1);
        f.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

        // Child: call eval_a() and eval_b() after fork, write both i64s to pipe, exit(0).
        f.lget(0);
        f.raw(&[0x50, 0x04, 0x40]);
        f.store_at(160, 0, |x| {
            x.mem_addr(96);
            x.i64_load(0);
            x.call_indirect(t_nullary);
        });
        f.store_at(160, 8, |x| {
            x.mem_addr(104);
            x.i64_load(0);
            x.call_indirect(t_nullary);
        });
        f.mem_addr(116);
        f.i32_load(0);
        f.mem_addr(160);
        f.i64c(16);
        f.call_drop(f_write);
        f.i32c(0);
        f.call_drop(f_exit);

        // Parent: wait4 child, read child's 2 i64s, call parent's eval_a() & eval_b(), write all 4.
        f.raw(&[0x05]);
        f.lget(0);
        f.raw(&[0xa7]); // i32.wrap_i64
        f.mem_addr(120);
        f.i32c(0);
        f.i64c(0);
        f.call_drop(f_wait4);

        f.mem_addr(112);
        f.i32_load(0);
        f.mem_addr(160);
        f.i64c(16);
        f.call_drop(f_read);

        f.store_at(176, 0, |x| {
            x.mem_addr(96);
            x.i64_load(0);
            x.call_indirect(t_nullary);
        });
        f.store_at(176, 8, |x| {
            x.mem_addr(104);
            x.i64_load(0);
            x.call_indirect(t_nullary);
        });
        f.i32c(1);
        f.mem_addr(160);
        f.i64c(32);
        f.call_drop(f_write);
        f.i32c(0);
        f.call_drop(f_exit);
        f.raw(&[0x0b]);
    });

    let mut base = BaseImage::new();
    base.insert_file("/opt/plugins/libplug_a.so", 0o755, plug_a.encode());
    base.insert_file("/opt/plugins/libplug_b.so", 0o755, plug_b.encode());

    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/usr/bin/rtld_local_pie".to_string()],
        vec!["LD_LIBRARY_PATH=/opt/plugins".to_string()],
    );
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let vals = decode_i64s(&out.stdout);
    assert_eq!(
        vals,
        vec![111, 222, 111, 222],
        "expected [child_a=111, child_b=222, parent_a=111, parent_b=222], got {vals:?}"
    );
}
