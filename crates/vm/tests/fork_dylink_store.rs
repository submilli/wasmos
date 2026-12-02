//! M1-09 dynamic-linking (`dylink.0`) `fork` Store, `Instance`, relocation, active-data,
//! `RTLD_LOCAL`, and multi-threaded TLS tests (`docs/abi.md` §8, §13; `docs/arch.md` §3.3, §3.7,
//! §7.1; `docs/arch-plan.md` M1-09).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    BaseImage, NetworkConfig, TargetHeader, VmInputEvent, VmRunConfig, WasmOs, WasmScalar, WinSize,
    decode_i64s, kernel_block, linux, lookup_by_import_name, passive_data, push_section, push_sleb,
    push_str, push_uleb, run_wasm_with_env,
};
use tokio::sync::mpsc;

struct DynFn {
    ty: u32,
    locals: Vec<(u32, u8)>,
    body: Vec<u8>,
    export: &'static str,
}

#[derive(Default)]
struct DynMod {
    mem_size: u64,
    needed: Vec<&'static str>,
    import_flags: Vec<(&'static str, &'static str, u32)>,
    target_flags: u32,
    types: Vec<(Vec<u8>, Vec<u8>)>,
    extra_global_imports: Vec<(&'static str, &'static str)>,
    defined_globals: Vec<(bool, i64, &'static str)>,
    func_imports: Vec<(&'static str, &'static str, u32)>,
    funcs: Vec<DynFn>,
    active_data: Vec<(i64, Vec<u8>)>,
}

#[rustfmt::skip]
impl DynMod {
    fn add_ty(&mut self, params: &[u8], results: &[u8]) -> u32 {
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
        let ty = self.add_ty(&params, &[0x7e]);
        self.import_fn("linux", name, ty)
    }
    fn add_fn(&mut self, ty: u32, locals: &[(u32, u8)], export: &'static str, body: Vec<u8>) {
        self.funcs.push(DynFn { ty, locals: locals.to_vec(), body, export });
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
        if !self.needed.is_empty() {
            let mut need_sub = Vec::new();
            push_uleb(&mut need_sub, u64::try_from(self.needed.len()).unwrap_or(0));
            for dep in &self.needed { push_str(&mut need_sub, dep); }
            dy_sec.push(2);
            push_uleb(&mut dy_sec, u64::try_from(need_sub.len()).unwrap_or(0));
            dy_sec.extend_from_slice(&need_sub);
        }
        if !self.import_flags.is_empty() {
            let mut imp_sub = Vec::new();
            push_uleb(&mut imp_sub, u64::try_from(self.import_flags.len()).unwrap_or(0));
            for &(m, n, fl) in &self.import_flags {
                push_str(&mut imp_sub, m); push_str(&mut imp_sub, n); push_uleb(&mut imp_sub, u64::from(fl));
            }
            dy_sec.push(4);
            push_uleb(&mut dy_sec, u64::try_from(imp_sub.len()).unwrap_or(0));
            dy_sec.extend_from_slice(&imp_sub);
        }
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

        if !self.defined_globals.is_empty() {
            let mut globs = Vec::new();
            push_uleb(&mut globs, u64::try_from(self.defined_globals.len()).unwrap_or(0));
            for &(is_mut, init_v, _) in &self.defined_globals {
                globs.extend_from_slice(&[0x7e, u8::from(is_mut), 0x42]); push_sleb(&mut globs, init_v); globs.push(0x0b);
            }
            push_section(&mut wasm, 6, &globs);
        }

        let fn_base = u64::try_from(self.func_imports.len()).unwrap_or(0);
        let glob_base = u64::try_from(4_usize.saturating_add(self.extra_global_imports.len())).unwrap_or(4);
        let mut exps = Vec::new();
        push_uleb(&mut exps, u64::try_from(self.funcs.len().saturating_add(self.defined_globals.len())).unwrap_or(0));
        for (i, f) in self.funcs.iter().enumerate() {
            push_str(&mut exps, f.export); exps.push(0x00);
            push_uleb(&mut exps, fn_base.saturating_add(u64::try_from(i).unwrap_or(0)));
        }
        for (i, &(_, _, name)) in self.defined_globals.iter().enumerate() {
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

        if !self.active_data.is_empty() {
            let mut data = Vec::new();
            push_uleb(&mut data, u64::try_from(self.active_data.len()).unwrap_or(0));
            for (off, bytes) in &self.active_data {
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

fn emit_i32(b: &mut Vec<u8>, v: i32) { b.push(0x41); push_sleb(b, i64::from(v)); }
fn emit_i64(b: &mut Vec<u8>, v: i64) { b.push(0x42); push_sleb(b, v); }
fn emit_u(b: &mut Vec<u8>, op: u8, v: u64) { b.push(op); push_uleb(b, v); }

#[test]
fn dynamic_fork_creates_one_new_store_zero_parent_instances_and_preserves_relocs_active_data_and_rtld_local() {
    let mut state_so = DynMod {
        mem_size: 0x1_0100,
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        active_data: vec![
            (0, 100_i64.to_le_bytes().to_vec()),
            (16, 0_i64.to_le_bytes().to_vec()),
            (65_536, 999_i64.to_le_bytes().to_vec()),
        ],
        ..DynMod::default()
    };
    let (ty_void, ty_get, ty_set) = (
        state_so.add_ty(&[], &[]),
        state_so.add_ty(&[], &[0x7e]),
        state_so.add_ty(&[0x7e, 0x7e], &[]),
    );
    state_so.add_fn(ty_void, &[], "__wasm_apply_data_relocs", vec![0x23, 0x00, 0x23, 0x00, 0x37, 0x03, 16]);
    state_so.add_fn(ty_get, &[], "read_via_reloc", vec![0x23, 0x00, 0x29, 0x03, 16, 0x29, 0x03, 0]);
    let mut rp2 = vec![0x23, 0x00, 0x29, 0x03]; push_uleb(&mut rp2, 65_536);
    state_so.add_fn(ty_get, &[], "read_page2", rp2);
    let mut mb = vec![0x23, 0x00, 0x20, 0x00, 0x37, 0x03, 0, 0x23, 0x00, 0x20, 0x01, 0x37, 0x03];
    push_uleb(&mut mb, 65_536);
    state_so.add_fn(ty_set, &[], "mutate_both", mb);

    let mut localdep_so = DynMod { mem_size: 64, ..DynMod::default() };
    let t_ld = localdep_so.add_ty(&[], &[0x7e]);
    let mut ld_body = Vec::new(); emit_i64(&mut ld_body, 321);
    localdep_so.add_fn(t_ld, &[], "local_dep_val", ld_body);

    let mut local_so = DynMod { mem_size: 64, needed: vec!["liblocaldep.so"], ..DynMod::default() };
    let t_ln = local_so.add_ty(&[], &[0x7e]);
    let f_ldep = local_so.import_fn("env", "local_dep_val", t_ln);
    let mut le_body = Vec::new(); emit_u(&mut le_body, 0x10, u64::from(f_ldep)); emit_i64(&mut le_body, 100); le_body.push(0x7c);
    local_so.add_fn(t_ln, &[], "local_entry", le_body);
    let mut wh_body = Vec::new(); emit_i64(&mut wh_body, 9999);
    local_so.add_fn(t_ln, &[], "weak_opt_hook", wh_body);

    let mut post_so = DynMod { mem_size: 64, ..DynMod::default() };
    let t_pn = post_so.add_ty(&[], &[0x7e]);
    let mut pn_body = Vec::new(); emit_i64(&mut pn_body, 5432);
    post_so.add_fn(t_pn, &[], "post_fork_fn", pn_body);

    let mut pie = DynMod {
        mem_size: 512,
        needed: vec!["libstate.so"],
        import_flags: vec![("env", "undef_weak_hook", linux::WASM_SYM_BINDING_WEAK)],
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        extra_global_imports: vec![("GOT.func", "undef_weak_hook")],
        active_data: vec![
            (0, b"liblocal.so\0".to_vec()),
            (16, b"local_entry\0".to_vec()),
            (32, b"libpost.so\0".to_vec()),
            (48, b"post_fork_fn\0".to_vec()),
        ],
        ..DynMod::default()
    };
    let (t_nullary, t_mut2, t_start) = (pie.add_ty(&[], &[0x7e]), pie.add_ty(&[0x7e, 0x7e], &[]), pie.add_ty(&[], &[]));
    let (f_rrel, f_rp2, f_mut) = (
        pie.import_fn("env", "read_via_reloc", t_nullary),
        pie.import_fn("env", "read_page2", t_nullary),
        pie.import_fn("env", "mutate_both", t_mut2),
    );
    let (f_dlopen, f_dlsym) = (pie.import_sys("SYS_dlopen"), pie.import_sys("SYS_dlsym"));
    let (f_pipe2, f_fork, f_wait4) = (pie.import_sys("SYS_pipe2"), pie.import_sys("SYS_fork"), pie.import_sys("SYS_wait4"));
    let (f_read, f_write, f_close, f_exit) = (
        pie.import_sys("SYS_read"),
        pie.import_sys("SYS_write"),
        pie.import_sys("SYS_close"),
        pie.import_sys("SYS_exit_group"),
    );

    // Offsets from `__memory_base`:
    // +64: local_entry slot, +72: pipe_report (fds 3,4), +80: tty_buf, +88: wstatus,
    // +96: post_slot, +104: pipe_gate (fds 5,6), +128..168: child report, +168..192: parent report
    let mut b = Vec::new();
    let mem_off = |b: &mut Vec<u8>, off: i64| { b.extend_from_slice(&[0x23, 0x00]); if off != 0 { emit_i64(b, off); b.push(0x7c); } };
    b.extend_from_slice(&[0x23, 0x03, 0x28, 0x02, 0x00]); emit_i32(&mut b, 2);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, 0x03, 0x29, 0x03]);
    push_uleb(&mut b, kernel_block::FORK_RESULT_OFFSET);
    b.extend_from_slice(&[0x21, 0x00, 0x23, 0x03]); emit_i32(&mut b, 0); b.extend_from_slice(&[0x36, 0x02, 0x00, 0x05]);

    emit_i64(&mut b, 777); emit_i64(&mut b, 0); emit_u(&mut b, 0x10, u64::from(f_mut));
    mem_off(&mut b, 0); emit_i32(&mut b, linux::RTLD_NOW); mem_off(&mut b, 256); emit_i64(&mut b, 8); mem_off(&mut b, 320); emit_i64(&mut b, 64);
    emit_u(&mut b, 0x10, u64::from(f_dlopen));
    mem_off(&mut b, 16); mem_off(&mut b, 64); mem_off(&mut b, 320); emit_i64(&mut b, 64); emit_u(&mut b, 0x10, u64::from(f_dlsym)); b.push(0x1a);
    mem_off(&mut b, 72); emit_i32(&mut b, 0); emit_u(&mut b, 0x10, u64::from(f_pipe2)); b.push(0x1a);
    mem_off(&mut b, 104); emit_i32(&mut b, 0); emit_u(&mut b, 0x10, u64::from(f_pipe2)); b.push(0x1a);
    emit_i32(&mut b, 0); mem_off(&mut b, 80); emit_i64(&mut b, 2); emit_u(&mut b, 0x10, u64::from(f_read)); b.push(0x1a);
    emit_u(&mut b, 0x10, u64::from(f_fork)); b.extend_from_slice(&[0x1a, 0x23, 0x03, 0x28, 0x02, 0x00]);
    emit_i32(&mut b, 1); b.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    // Child (`local 0 == 0`): close unused `pipe_report[0]` (+72) & `pipe_gate[1]` (+108), run checks + dlopen("libpost.so"), send 40B to `pipe_report[1]` (+76), block on `pipe_gate[0]` (+104)!
    b.extend_from_slice(&[0x20, 0x00, 0x50, 0x04, 0x40]);
    mem_off(&mut b, 72); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    mem_off(&mut b, 108); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    mem_off(&mut b, 128); emit_u(&mut b, 0x10, u64::from(f_rrel)); b.extend_from_slice(&[0x37, 0x03, 0]);
    mem_off(&mut b, 128); emit_u(&mut b, 0x10, u64::from(f_rp2)); b.extend_from_slice(&[0x37, 0x03, 8]);
    mem_off(&mut b, 128); b.extend_from_slice(&[0x23, 0x04, 0x37, 0x03, 16]);
    mem_off(&mut b, 128); mem_off(&mut b, 64); b.extend_from_slice(&[0x29, 0x03, 0]); emit_u(&mut b, 0x11, u64::from(t_nullary)); b.extend_from_slice(&[0x00, 0x37, 0x03, 24]);
    mem_off(&mut b, 32); emit_i32(&mut b, linux::RTLD_NOW); mem_off(&mut b, 256); emit_i64(&mut b, 8); mem_off(&mut b, 320); emit_i64(&mut b, 64);
    emit_u(&mut b, 0x10, u64::from(f_dlopen));
    mem_off(&mut b, 48); mem_off(&mut b, 96); mem_off(&mut b, 320); emit_i64(&mut b, 64); emit_u(&mut b, 0x10, u64::from(f_dlsym)); b.push(0x1a);
    mem_off(&mut b, 128); mem_off(&mut b, 96); b.extend_from_slice(&[0x29, 0x03, 0]); emit_u(&mut b, 0x11, u64::from(t_nullary)); b.extend_from_slice(&[0x00, 0x37, 0x03, 32]);
    emit_i64(&mut b, 1777); emit_i64(&mut b, 1888); emit_u(&mut b, 0x10, u64::from(f_mut));
    mem_off(&mut b, 76); b.extend_from_slice(&[0x28, 0x02, 0]); mem_off(&mut b, 128); emit_i64(&mut b, 40); emit_u(&mut b, 0x10, u64::from(f_write)); b.push(0x1a);
    mem_off(&mut b, 76); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    mem_off(&mut b, 104); b.extend_from_slice(&[0x28, 0x02, 0]); mem_off(&mut b, 80); emit_i64(&mut b, 1); emit_u(&mut b, 0x10, u64::from(f_read)); b.push(0x1a);
    emit_i32(&mut b, 0); emit_u(&mut b, 0x10, u64::from(f_exit)); b.extend_from_slice(&[0x1a, 0x05]);

    // Parent (`local 0 > 0`): close unused `pipe_report[1]` (+76) & `pipe_gate[0]` (+104), read 40B from `pipe_report[0]` (+72), Gate 2 TTY read, close `pipe_gate[1]` (+108) -> zombie, Gate 3 TTY read, wait4!
    mem_off(&mut b, 76); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    mem_off(&mut b, 104); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    mem_off(&mut b, 72); b.extend_from_slice(&[0x28, 0x02, 0]); mem_off(&mut b, 128); emit_i64(&mut b, 40); emit_u(&mut b, 0x10, u64::from(f_read)); b.push(0x1a);
    emit_i32(&mut b, 0); mem_off(&mut b, 80); emit_i64(&mut b, 2); emit_u(&mut b, 0x10, u64::from(f_read)); b.push(0x1a);
    mem_off(&mut b, 108); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    mem_off(&mut b, 72); b.extend_from_slice(&[0x28, 0x02, 0]); emit_u(&mut b, 0x10, u64::from(f_close)); b.push(0x1a);
    emit_i32(&mut b, 0); mem_off(&mut b, 80); emit_i64(&mut b, 2); emit_u(&mut b, 0x10, u64::from(f_read)); b.push(0x1a);
    b.extend_from_slice(&[0x20, 0x00, 0xa7]); mem_off(&mut b, 88); emit_i32(&mut b, 0); emit_i64(&mut b, 0); emit_u(&mut b, 0x10, u64::from(f_wait4)); b.push(0x1a);
    mem_off(&mut b, 168); emit_u(&mut b, 0x10, u64::from(f_rrel)); b.extend_from_slice(&[0x37, 0x03, 0]);
    mem_off(&mut b, 168); emit_u(&mut b, 0x10, u64::from(f_rp2)); b.extend_from_slice(&[0x37, 0x03, 8]);
    mem_off(&mut b, 168); b.extend_from_slice(&[0x23, 0x04, 0x37, 0x03, 16]);
    emit_i32(&mut b, 1); mem_off(&mut b, 128); emit_i64(&mut b, 64); emit_u(&mut b, 0x10, u64::from(f_write)); b.push(0x1a);
    emit_i32(&mut b, 0); emit_u(&mut b, 0x10, u64::from(f_exit)); b.extend_from_slice(&[0x1a, 0x0b]);

    pie.add_fn(t_start, &[(1, 0x7e)], "_start", b);

    let mut base = BaseImage::new();
    base.insert_file("/usr/lib/libstate.so", 0o755, state_so.encode());
    base.insert_file("/opt/plugins/liblocaldep.so", 0o755, localdep_so.encode());
    base.insert_file("/opt/plugins/liblocal.so", 0o755, local_so.encode());
    base.insert_file("/opt/plugins/libpost.so", 0o755, post_so.encode());
    base.insert_file("/usr/bin/dyn_fork", 0o755, pie.encode());

    let wasm_os = Arc::new(WasmOs::new(256 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/usr/bin/dyn_fork".to_string()],
        env: vec!["LD_LIBRARY_PATH=/opt/plugins".to_string()],
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| panic!("{e}"));
    let driver_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let observer = tokio::spawn(async move {
                let (os, s1) = loop {
                    if let Some(os) = driver_os.active_os() {
                        let g1 = {
                            let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                            k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq))
                        };
                        if g1 {
                            assert_eq!((os.live_store_count(), os.process_instance_count(1), os.total_live_instances()), (1, Some(4), 4));
                            break (os.clone(), os.process_store_id(1).unwrap_or_else(|| panic!("missing PID 1 Store")));
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                };

                let _ = in_tx.send(VmInputEvent::Input(b"1\n".to_vec()));
                let child_pid = loop {
                    let st = {
                        let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                        let cpid = k.processes.keys().copied().find(|&pid| pid != 1);
                        let p_tty = k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq));
                        let c_pipe = cpid.is_some_and(|cp| {
                            k.threads.get(&cp).is_some_and(|t| k.pipes.values().any(|p| t.is_waiting_on(&p.read_wq)))
                        });
                        (cpid, p_tty && c_pipe)
                    };
                    if let (Some(cpid), true) = st {
                        assert_eq!(os.live_store_count(), 2);
                        assert_eq!(os.process_store_id(1), Some(s1));
                        assert_ne!(os.process_store_id(cpid), Some(s1));
                        assert_eq!(os.process_instance_count(1), Some(4), "dynamic fork must create ZERO instances in parent Store");
                        assert_eq!(os.process_instance_count(cpid), Some(5), "child Store must hold 4 forked DSOs + 1 post-fork dlopen DSO");
                        assert_eq!(os.total_live_instances(), 9);
                        break cpid;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                };

                let _ = in_tx.send(VmInputEvent::Input(b"2\n".to_vec()));
                loop {
                    let ready = {
                        let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                        k.zombies.contains_key(&child_pid) && k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq))
                    };
                    if ready {
                        assert_eq!((os.live_store_count(), os.process_instance_count(child_pid), os.process_instance_count(1), os.total_live_instances()), (1, None, Some(4), 4));
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let _ = in_tx.send(VmInputEvent::Input(b"3\n".to_vec()));
                let _ = in_tx.send(VmInputEvent::Eof);
            });

            let res = wasm_os.run_vm(cfg, Some(in_rx), None).await.unwrap_or_else(|e| panic!("run_vm: {e:?}"));
            observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
            res
        })
        .await
        .unwrap_or_else(|_| panic!("dynamic_fork test timed out"))
    });

    assert_eq!(out.exit_code, 0);
    let tail = out.stdout.get(out.stdout.len().saturating_sub(64)..).unwrap_or(&[]);
    assert_eq!(
        decode_i64s(tail),
        vec![777, 0, 0, 421, 5432, 777, 0, 0],
        "child & parent must preserve relocated pointers, mutated/zeroed active `.data`, weak NULL GOT, and RTLD_LOCAL"
    );
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn dynamic_multithreaded_tls_fork_from_worker_thread_into_new_store() {
    let mut tls_so = DynMod {
        mem_size: 128, // placed first, at 64 KiB; the main thread's TLS block is at +64 (0 would be the null page)
        target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        defined_globals: vec![(true, 65_600, "__tls_base"), (false, 16, "__tls_size"), (false, 16, "__tls_align")],
        ..DynMod::default()
    };
    let (t_init, t_get, t_set) = (
        tls_so.add_ty(&[0x7e], &[]),
        tls_so.add_ty(&[], &[0x7e]),
        tls_so.add_ty(&[0x7e], &[]),
    );
    let (f_fork, f_getpid, f_gettid, f_write, f_exit, f_exit_grp) = (
        tls_so.import_sys("SYS_fork"),
        tls_so.import_sys("SYS_getpid"),
        tls_so.import_sys("SYS_gettid"),
        tls_so.import_sys("SYS_write"),
        tls_so.import_sys("SYS_exit"),
        tls_so.import_sys("SYS_exit_group"),
    );
    let mut init_b = vec![0x20, 0x00, 0x24, 0x04, 0x20, 0x00]; emit_i64(&mut init_b, 55); init_b.extend_from_slice(&[0x37, 0x03, 0]);
    tls_so.add_fn(t_init, &[], "__wasm_init_tls", init_b);
    tls_so.add_fn(t_get, &[], "tls_get", vec![0x23, 0x04, 0x29, 0x03, 0]);
    tls_so.add_fn(t_set, &[], "tls_set", vec![0x23, 0x04, 0x20, 0x00, 0x37, 0x03, 0]);

    let mut ts = Vec::new();
    ts.extend_from_slice(&[0x23, 0x03, 0x28, 0x02, 0x00]); emit_i32(&mut ts, 2);
    ts.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, 0x03, 0x29, 0x03]);
    push_uleb(&mut ts, kernel_block::FORK_RESULT_OFFSET);
    ts.extend_from_slice(&[0x21, 0x01, 0x23, 0x03]); emit_i32(&mut ts, 0); ts.extend_from_slice(&[0x36, 0x02, 0x00, 0x05]);
    ts.push(0x23); ts.push(0x04); emit_i64(&mut ts, 222); ts.extend_from_slice(&[0x37, 0x03, 0]);
    emit_u(&mut ts, 0x10, u64::from(f_fork)); ts.extend_from_slice(&[0x1a, 0x23, 0x03, 0x28, 0x02, 0x00]);
    emit_i32(&mut ts, 1); ts.extend_from_slice(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);
    ts.extend_from_slice(&[0x20, 0x01, 0x50, 0x04, 0x40]);
    ts.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 8]); emit_u(&mut ts, 0x10, u64::from(f_getpid)); ts.extend_from_slice(&[0x37, 0x03, 0]);
    ts.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 8]); emit_u(&mut ts, 0x10, u64::from(f_gettid)); ts.extend_from_slice(&[0x37, 0x03, 8]);
    ts.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 8, 0x23, 0x04, 0x29, 0x03, 0, 0x37, 0x03, 16]);
    ts.push(0x23); ts.push(0x04); emit_i64(&mut ts, 999); ts.extend_from_slice(&[0x37, 0x03, 0]);
    ts.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0, 0x20, 0x00, 0x29, 0x03, 8]); emit_i64(&mut ts, 24);
    emit_u(&mut ts, 0x10, u64::from(f_write)); ts.push(0x1a);
    emit_i32(&mut ts, 0); emit_u(&mut ts, 0x10, u64::from(f_exit_grp)); ts.extend_from_slice(&[0x1a, 0x05]);
    ts.extend_from_slice(&[0x23, 0x00, 0x23, 0x04, 0x29, 0x03, 0, 0x37, 0x03, 32]);
    emit_i32(&mut ts, 0); emit_u(&mut ts, 0x10, u64::from(f_exit)); ts.extend_from_slice(&[0x1a, 0x0b]);
    tls_so.add_fn(t_init, &[(1, 0x7e)], "__submilli_thread_start", ts);

    let mut pie = DynMod { mem_size: 20_480, needed: vec!["libtls.so"], target_flags: TargetHeader::FLAG_FORK_INSTRUMENTED, ..DynMod::default() };
    let (tp_get, tp_set, tp_start) = (pie.add_ty(&[], &[0x7e]), pie.add_ty(&[0x7e], &[]), pie.add_ty(&[], &[]));
    let (fn_tget, fn_tset) = (pie.import_fn("env", "tls_get", tp_get), pie.import_fn("env", "tls_set", tp_set));
    let (fn_pipe, fn_clone, fn_futex, fn_read, fn_wait4, fn_wr, fn_eg) = (
        pie.import_sys("SYS_pipe2"),
        pie.import_sys("SYS_thread_clone"),
        pie.import_sys("SYS_futex"),
        pie.import_sys("SYS_read"),
        pie.import_sys("SYS_wait4"),
        pie.import_sys("SYS_write"),
        pie.import_sys("SYS_exit_group"),
    );

    let mut mb = Vec::new();
    let moff = |b: &mut Vec<u8>, off: i64| { b.extend_from_slice(&[0x23, 0x00]); if off != 0 { emit_i64(b, off); b.push(0x7c); } };
    emit_i64(&mut mb, 111); emit_u(&mut mb, 0x10, u64::from(fn_tset));
    moff(&mut mb, 0); emit_i32(&mut mb, 0); emit_u(&mut mb, 0x10, u64::from(fn_pipe)); mb.push(0x1a);
    moff(&mut mb, 16); moff(&mut mb, 4); mb.extend_from_slice(&[0x28, 0x02, 0, 0x36, 0x02, 0]);
    moff(&mut mb, 24); moff(&mut mb, 64); mb.extend_from_slice(&[0x37, 0x03, 0]);
    moff(&mut mb, 48); emit_i32(&mut mb, 1); mb.extend_from_slice(&[0x36, 0x02, 0]);
    let cflags = linux::CLONE_VM | linux::CLONE_FS | linux::CLONE_FILES | linux::CLONE_SIGHAND | linux::CLONE_THREAD | linux::CLONE_CHILD_SETTID | linux::CLONE_CHILD_CLEARTID;
    emit_i64(&mut mb, i64::from_ne_bytes(cflags.to_ne_bytes()));
    moff(&mut mb, 20_480); emit_i64(&mut mb, 0); moff(&mut mb, 16); moff(&mut mb, 48);
    emit_u(&mut mb, 0x10, u64::from(fn_clone)); mb.push(0x1a);

    mb.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    moff(&mut mb, 48); mb.extend_from_slice(&[0x28, 0x02, 0, 0x22, 0x00, 0x45, 0x0d, 0x01]);
    moff(&mut mb, 48); emit_i32(&mut mb, 0); mb.extend_from_slice(&[0x20, 0x00]); emit_i64(&mut mb, 0); emit_i64(&mut mb, 0); emit_i32(&mut mb, 0);
    emit_u(&mut mb, 0x10, u64::from(fn_futex)); mb.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b, 0x0b]);

    moff(&mut mb, 0); mb.extend_from_slice(&[0x28, 0x02, 0]); moff(&mut mb, 96); emit_i64(&mut mb, 24); emit_u(&mut mb, 0x10, u64::from(fn_read)); mb.push(0x1a);
    emit_i32(&mut mb, -1); moff(&mut mb, 56); emit_i32(&mut mb, 0); emit_i64(&mut mb, 0); emit_u(&mut mb, 0x10, u64::from(fn_wait4)); mb.push(0x1a);
    moff(&mut mb, 120); emit_u(&mut mb, 0x10, u64::from(fn_tget)); mb.extend_from_slice(&[0x37, 0x03, 0]);
    emit_i32(&mut mb, 1); moff(&mut mb, 96); emit_i64(&mut mb, 32); emit_u(&mut mb, 0x10, u64::from(fn_wr)); mb.push(0x1a);
    emit_i32(&mut mb, 0); emit_u(&mut mb, 0x10, u64::from(fn_eg)); mb.push(0x1a);
    pie.add_fn(tp_start, &[(1, 0x7f)], "_start", mb);

    let mut base = BaseImage::new();
    base.insert_file("/usr/lib/libtls.so", 0o755, tls_so.encode());
    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/usr/bin/dyn_tls_fork".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0);
    let vals = decode_i64s(&out.stdout);
    let &[v_pid, v_tid, v_ctls, v_mtls] = vals.as_slice() else {
        panic!("expected 4 TLS report words, got {vals:?}");
    };
    assert!(v_pid > 1, "expected forked child pid > 1, got {v_pid}");
    assert_eq!(v_pid, v_tid, "forked child has only the calling thread (tid == pid)");
    assert_eq!(v_ctls, 222, "forked child must inherit calling worker thread's DSO TLS");
    assert_eq!(v_mtls, 111, "parent main thread's DSO TLS must stay isolated at 111");
}
