//! M3-06 dynamic-linking (`dylink.0`) `fork` OOM failure rewind & recovery test
//! (`docs/arch.md` §6.4, §7.1; `docs/arch-plan.md` M3-06).

#![allow(clippy::panic)]

mod support;

use support::{
    BaseImage, Errno, NetworkConfig, TargetHeader, VmRunConfig, WasmOs, WasmScalar, WinSize,
    decode_i64s, kernel_block, linux, lookup_by_import_name, passive_data, push_section, push_sleb,
    push_str, push_uleb,
};
use wasmos_vm::{OomPolicy, OsOutcome};

const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;

type DynFuncDef = (u32, Vec<(u32, u8)>, &'static str, Vec<u8>);

#[derive(Default)]
struct MiniDynMod {
    mem_size: u64,
    needed: Vec<&'static str>,
    types: Vec<(Vec<u8>, Vec<u8>)>,
    func_imps: Vec<(&'static str, &'static str, u32)>,
    funcs: Vec<DynFuncDef>,
    data: Vec<(i64, Vec<u8>)>,
}

impl MiniDynMod {
    fn add_ty(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let idx = u32::try_from(self.types.len()).unwrap_or(0);
        self.types.push((params.to_vec(), results.to_vec()));
        idx
    }

    fn import_fn(&mut self, module: &'static str, name: &'static str, ty: u32) -> u32 {
        let idx = u32::try_from(self.func_imps.len()).unwrap_or(0);
        self.func_imps.push((module, name, ty));
        idx
    }

    fn import_sys(&mut self, name: &'static str) -> u32 {
        let spec = lookup_by_import_name(name).unwrap_or_else(|| panic!("unknown sys `{name}`"));
        let ps: Vec<u8> = spec
            .params
            .iter()
            .map(|s| if *s == WasmScalar::I32 { 0x7f } else { 0x7e })
            .collect();
        let ty = self.add_ty(&ps, &[0x7e]);
        self.import_fn("linux", name, ty)
    }

    fn encode(self) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        let mut dy = Vec::new();
        push_str(&mut dy, "dylink.0");
        let mut mem_sub = Vec::new();
        for v in [self.mem_size, 4, 0, 0] {
            push_uleb(&mut mem_sub, v);
        }
        dy.push(1);
        push_uleb(&mut dy, u64::try_from(mem_sub.len()).unwrap_or(0));
        dy.extend_from_slice(&mem_sub);
        if !self.needed.is_empty() {
            let mut need_sub = Vec::new();
            push_uleb(&mut need_sub, u64::try_from(self.needed.len()).unwrap_or(0));
            for dep in &self.needed {
                push_str(&mut need_sub, dep);
            }
            dy.push(2);
            push_uleb(&mut dy, u64::try_from(need_sub.len()).unwrap_or(0));
            dy.extend_from_slice(&need_sub);
        }
        push_section(&mut wasm, 0, &dy);

        let mut tgt = Vec::new();
        push_str(&mut tgt, "submilli.target");
        tgt.extend_from_slice(
            &(TargetHeader {
                major: 2,
                minor: 0,
                profile: 0,
                flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
            })
            .encode(),
        );
        push_section(&mut wasm, 0, &tgt);

        let mut ty_sec = Vec::new();
        push_uleb(&mut ty_sec, u64::try_from(self.types.len()).unwrap_or(0));
        for (ps, rs) in &self.types {
            ty_sec.push(0x60);
            push_uleb(&mut ty_sec, u64::try_from(ps.len()).unwrap_or(0));
            ty_sec.extend_from_slice(ps);
            push_uleb(&mut ty_sec, u64::try_from(rs.len()).unwrap_or(0));
            ty_sec.extend_from_slice(rs);
        }
        push_section(&mut wasm, 1, &ty_sec);

        let mut imps = Vec::new();
        push_uleb(
            &mut imps,
            u64::try_from(6_usize.saturating_add(self.func_imps.len())).unwrap_or(0),
        );
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "memory");
        imps.extend_from_slice(&[0x02, 0x04, 0x00]);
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
        for &(m, n, ti) in &self.func_imps {
            push_str(&mut imps, m);
            push_str(&mut imps, n);
            imps.push(0x00);
            push_uleb(&mut imps, u64::from(ti));
        }
        push_section(&mut wasm, 2, &imps);

        let mut fn_sec = Vec::new();
        push_uleb(&mut fn_sec, u64::try_from(self.funcs.len()).unwrap_or(0));
        for (ti, _, _, _) in &self.funcs {
            push_uleb(&mut fn_sec, u64::from(*ti));
        }
        push_section(&mut wasm, 3, &fn_sec);

        let fn_base = u64::try_from(self.func_imps.len()).unwrap_or(0);
        let mut exps = Vec::new();
        push_uleb(&mut exps, u64::try_from(self.funcs.len()).unwrap_or(0));
        for (i, (_, _, name, _)) in self.funcs.iter().enumerate() {
            push_str(&mut exps, name);
            exps.push(0x00);
            push_uleb(&mut exps, fn_base.saturating_add(u64::try_from(i).unwrap_or(0)));
        }
        push_section(&mut wasm, 7, &exps);

        let mut code = Vec::new();
        push_uleb(&mut code, u64::try_from(self.funcs.len()).unwrap_or(0));
        for (_, locs, _, body) in &self.funcs {
            let mut fb = Vec::new();
            push_uleb(&mut fb, u64::try_from(locs.len()).unwrap_or(0));
            for &(cnt, lty) in locs {
                push_uleb(&mut fb, u64::from(cnt));
                fb.push(lty);
            }
            fb.extend_from_slice(body);
            fb.push(0x0b);
            push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
            code.extend_from_slice(&fb);
        }
        push_section(&mut wasm, 10, &code);

        if !self.data.is_empty() {
            let mut ds = Vec::new();
            push_uleb(&mut ds, u64::try_from(self.data.len()).unwrap_or(0));
            for (off, bytes) in &self.data {
                ds.extend_from_slice(&[0x00, 0x23, 0x00]);
                if *off != 0 {
                    ds.push(0x42);
                    push_sleb(&mut ds, *off);
                    ds.push(0x7c);
                }
                ds.push(0x0b);
                push_uleb(&mut ds, u64::try_from(bytes.len()).unwrap_or(0));
                ds.extend_from_slice(bytes);
            }
            push_section(&mut wasm, 11, &ds);
        }
        passive_data(&wasm)
    }
}

fn i32c(out: &mut Vec<u8>, v: i32) {
    out.push(0x41);
    push_sleb(out, i64::from(v));
}

fn i64c(out: &mut Vec<u8>, v: i64) {
    out.push(0x42);
    push_sleb(out, v);
}

fn call(out: &mut Vec<u8>, f: u32) {
    out.push(0x10);
    push_uleb(out, u64::from(f));
}

fn moff(out: &mut Vec<u8>, off: i64) {
    out.extend_from_slice(&[0x23, 0x00]);
    if off != 0 {
        i64c(out, off);
        out.push(0x7c);
    }
}

#[test]
fn dynamic_fork_enomem_rewinds_parent_and_subsequent_fork_succeeds() {
    let mut lib = MiniDynMod {
        mem_size: 64,
        data: vec![(0, 100_i64.to_le_bytes().to_vec())],
        ..MiniDynMod::default()
    };
    let (t_get, t_set) = (lib.add_ty(&[], &[0x7e]), lib.add_ty(&[0x7e], &[]));
    lib.funcs.push((t_get, vec![], "get_val", vec![0x23, 0x00, 0x29, 0x03, 0]));
    lib.funcs.push((t_set, vec![], "set_val", vec![0x23, 0x00, 0x20, 0x00, 0x37, 0x03, 0]));

    let mut pie = MiniDynMod {
        mem_size: 128,
        needed: vec!["libstate.so"],
        ..MiniDynMod::default()
    };
    let (pt_get, pt_set, pt_start) =
        (pie.add_ty(&[], &[0x7e]), pie.add_ty(&[0x7e], &[]), pie.add_ty(&[], &[]));
    let f_get = pie.import_fn("env", "get_val", pt_get);
    let f_set = pie.import_fn("env", "set_val", pt_set);
    let (f_mmap, f_munmap, f_fork) =
        (pie.import_sys("SYS_mmap"), pie.import_sys("SYS_munmap"), pie.import_sys("SYS_fork"));
    let (f_wait4, f_write, f_exit) =
        (pie.import_sys("SYS_wait4"), pie.import_sys("SYS_write"), pie.import_sys("SYS_exit_group"));

    // Scratch off __memory_base: +0 phase, +8 big_addr, +16 wstatus, +24 out[32]
    let mut b = Vec::new();
    b.extend_from_slice(&[0x23, 0x03, 0x28, 0x02, 0]);
    i32c(&mut b, 2);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x23, 0x03, 0x29, 0x03]);
    push_uleb(&mut b, kernel_block::FORK_RESULT_OFFSET);
    b.extend_from_slice(&[0x21, 0x00, 0x23, 0x03]);
    i32c(&mut b, 0);
    b.extend_from_slice(&[0x36, 0x02, 0]);

    // Phase 1 rewind: record -ENOMEM at +24, munmap 4 MiB, set phase=2, fork again!
    moff(&mut b, 0);
    b.extend_from_slice(&[0x29, 0x03, 0]);
    i64c(&mut b, 1);
    b.extend_from_slice(&[0x51, 0x04, 0x40]);
    moff(&mut b, 24);
    b.extend_from_slice(&[0x20, 0x00, 0x37, 0x03, 0]);
    moff(&mut b, 8);
    b.extend_from_slice(&[0x29, 0x03, 0]);
    i64c(&mut b, 4 << 20);
    call(&mut b, f_munmap);
    b.push(0x1a);
    moff(&mut b, 0);
    i64c(&mut b, 2);
    b.extend_from_slice(&[0x37, 0x03, 0]);
    call(&mut b, f_fork);
    b.extend_from_slice(&[0x1a, 0x0f, 0x05]);

    // Phase 2 rewind: child checks get_val() == 777; parent waits and writes 32B report.
    b.extend_from_slice(&[0x20, 0x00, 0x50, 0x04, 0x40]);
    call(&mut b, f_get);
    i64c(&mut b, 777);
    b.extend_from_slice(&[0x52, 0x04, 0x40]);
    i32c(&mut b, 42);
    call(&mut b, f_exit);
    b.extend_from_slice(&[0x1a, 0x0b]);
    i32c(&mut b, 0);
    call(&mut b, f_exit);
    b.extend_from_slice(&[0x1a, 0x0b]);

    b.extend_from_slice(&[0x20, 0x00, 0xa7]);
    moff(&mut b, 16);
    i32c(&mut b, 0);
    i64c(&mut b, 0);
    call(&mut b, f_wait4);
    b.push(0x1a);
    moff(&mut b, 32);
    b.extend_from_slice(&[0x20, 0x00]);
    i64c(&mut b, 1);
    b.extend_from_slice(&[0x56, 0xad, 0x37, 0x03, 0]);
    moff(&mut b, 40);
    moff(&mut b, 16);
    b.extend_from_slice(&[0x28, 0x02, 0, 0xac, 0x37, 0x03, 0]);
    moff(&mut b, 48);
    call(&mut b, f_get);
    b.extend_from_slice(&[0x37, 0x03, 0]);
    i32c(&mut b, 1);
    moff(&mut b, 24);
    i64c(&mut b, 32);
    call(&mut b, f_write);
    b.push(0x1a);
    i32c(&mut b, 0);
    call(&mut b, f_exit);
    b.extend_from_slice(&[0x1a, 0x0b, 0x05]);

    // Initial run: set_val(777), mmap 4 MiB RW, set phase=1, fork!
    i64c(&mut b, 777);
    call(&mut b, f_set);
    moff(&mut b, 8);
    i64c(&mut b, 0);
    i64c(&mut b, 4 << 20);
    i32c(&mut b, RW);
    i32c(&mut b, ANON);
    i32c(&mut b, -1);
    i64c(&mut b, 0);
    call(&mut b, f_mmap);
    b.extend_from_slice(&[0x37, 0x03, 0]);
    moff(&mut b, 0);
    i64c(&mut b, 1);
    b.extend_from_slice(&[0x37, 0x03, 0]);
    call(&mut b, f_fork);
    b.extend_from_slice(&[0x1a, 0x0f, 0x0b]);
    pie.funcs.push((pt_start, vec![(1, 0x7e)], "_start", b));

    let mut base = BaseImage::new();
    base.insert_file("/usr/lib/libstate.so", 0o755, lib.encode());
    base.insert_file("/usr/bin/dyn_oom_fork", 0o755, pie.encode());

    let os = WasmOs::new(12 << 20)
        .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
        .with_oom_policy(OomPolicy::Fail);
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/usr/bin/dyn_oom_fork".to_string()],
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
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![Errno::Enomem.to_syscall_ret(), 1, 0, 777],
        "dynamic parent must rewind with -ENOMEM, preserve DSO state (777), and succeed after munmap"
    );
    assert_eq!(os.budget().used(), 0);
    assert_eq!(os.budget().vma_count(), 0);
    assert_eq!(os.host().live_address_spaces(), 0);
    assert_eq!(os.host().committed_address_space_bytes(), 0);
}
