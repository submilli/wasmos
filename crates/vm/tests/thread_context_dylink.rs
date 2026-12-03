//! End-to-end M5-01 tests: `dylink.0` multi-thread context switching, lazy post-`dlopen` DTV
//! growth + VMA reclamation, `dlopen(NULL)` / `"main"` mangling / canonical `elem` table slots,
//! `RTLD_LOCAL` -> `RTLD_GLOBAL` reopen, caller-aware `RTLD_NEXT`, `dlclose` shim, and `'/'` paths.

#![allow(clippy::panic)]

mod support;

use support::{
    decode_i64s, linux, push_sleb, push_uleb, run_wasm_with_env, BaseImage, DynMod, NetworkConfig,
    VmRunConfig, WasmOs, WinSize,
};

struct Code(Vec<u8>);

#[rustfmt::skip]
impl Code {
    fn new() -> Self { Self(Vec::new()) }
    fn u(&mut self, op: u8, v: u64) { self.0.push(op); push_uleb(&mut self.0, v); }
    fn mem(&mut self, op: u8, al: u8, off: u64) { self.0.extend_from_slice(&[op, al]); push_uleb(&mut self.0, off); }
    fn i32c(&mut self, v: i32) { self.0.push(0x41); push_sleb(&mut self.0, i64::from(v)); }
    fn i64c(&mut self, v: i64) { self.0.push(0x42); push_sleb(&mut self.0, v); }
    fn gget(&mut self, i: u32) { self.u(0x23, u64::from(i)); }
    fn gset(&mut self, i: u32) { self.u(0x24, u64::from(i)); }
    fn lget(&mut self, i: u32) { self.u(0x20, u64::from(i)); }
    fn lset(&mut self, i: u32) { self.u(0x21, u64::from(i)); }
    fn ltee(&mut self, i: u32) { self.u(0x22, u64::from(i)); }
    fn call(&mut self, i: u32) { self.u(0x10, u64::from(i)); }
    fn call_drop(&mut self, i: u32) { self.call(i); self.0.push(0x1a); }
    fn call_ind(&mut self, ty: u32) { self.u(0x11, u64::from(ty)); self.0.push(0x00); }
    fn i32_load(&mut self, off: u64) { self.mem(0x28, 2, off); }
    fn i64_load(&mut self, off: u64) { self.mem(0x29, 3, off); }
    fn i32_store(&mut self, off: u64) { self.mem(0x36, 2, off); }
    fn i64_store(&mut self, off: u64) { self.mem(0x37, 3, off); }
    fn raw(&mut self, b: &[u8]) { self.0.extend_from_slice(b); }
    fn maddr(&mut self, off: i64) { self.gget(0); if off != 0 { self.i64c(off); self.0.push(0x7c); } }
    fn store64(&mut self, off: i64, f: impl FnOnce(&mut Self)) { self.maddr(off); f(self); self.i64_store(0); }

    fn run_ctors(&mut self, ctors_off: i64, ty_void: u32) {
        // If `*(u64*)(maddr(ctors_off)) > 0`, call the first ctor slot at `ctors_off + 8`.
        self.maddr(ctors_off); self.i64_load(0); self.i64c(0); self.raw(&[0x55, 0x04, 0x40]);
        self.maddr(ctors_off.saturating_add(8)); self.i64_load(0); self.call_ind(ty_void);
        self.raw(&[0x0b]);
    }

    fn spin_until_i32(&mut self, off: i64, want: i32, f_yield: u32) {
        self.raw(&[0x02, 0x40, 0x03, 0x40]);
        self.maddr(off); self.i32_load(0); self.i32c(want); self.raw(&[0x46, 0x0d, 0x01]);
        self.call_drop(f_yield);
        self.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    }
}

fn build_boot_tls_so() -> Vec<u8> {
    let mut m = DynMod {
        mem_size: 128,
        export_info: vec![("boot_tls_sym", 0x100)],
        defined_globals: vec![
            (true, 0, "__tls_base"),
            (false, 32, "__tls_size"),
            (false, 16, "__tls_align"),
            (true, 0, ""),
            (false, 16, "boot_tls_sym"),
        ],
        ..DynMod::default()
    };
    let (t_void, t_init, t_get) = (m.add_ty(&[], &[]), m.add_ty(&[0x7e], &[]), m.add_ty(&[], &[0x7e]));

    let mut init = Code::new();
    init.lget(0); init.gset(4);
    init.lget(0); init.i64c(0x1111_0000); init.i64_store(8);
    init.lget(0); init.i64c(0x2222_0000); init.i64_store(16);
    m.add_fn(t_init, &[], "__wasm_init_tls", init.0);

    let mut reloc = Code::new();
    reloc.gget(4); reloc.i64c(8); reloc.raw(&[0x7c]); reloc.gset(7);
    m.add_fn(t_void, &[], "__wasm_apply_global_tls_relocs", reloc.0);

    let mut get = Code::new();
    get.gget(7); get.i64_load(0);
    m.add_fn(t_get, &[], "boot_tls_get", get.0);

    let mut set = Code::new();
    set.gget(7); set.lget(0); set.i64_store(0);
    m.add_fn(t_init, &[], "boot_tls_set", set.0);
    m.encode()
}

fn build_plug_tls_so() -> Vec<u8> {
    let mut m = DynMod {
        mem_size: 256,
        mem_align_p2: 17, // 128 KiB > 64 KiB page
        export_info: vec![("plug_tls_sym", 0x100)],
        defined_globals: vec![
            (true, 0, "__tls_base"),
            (false, 32, "__tls_size"),
            (false, 131_072, "__tls_align"),
            (false, 0, "plug_tls_sym"),
        ],
        ..DynMod::default()
    };
    let (t_init, t_add) = (m.add_ty(&[0x7e], &[]), m.add_ty(&[0x7e], &[0x7e]));

    let mut init = Code::new();
    init.lget(0); init.gset(4);
    init.lget(0); init.i64c(0x7777_0000); init.i64_store(0);
    m.add_fn(t_init, &[], "__wasm_init_tls", init.0);

    let mut add = Code::new();
    add.gget(4); add.gget(4); add.i64_load(0); add.lget(0); add.raw(&[0x7c]); add.ltee(1); add.i64_store(0);
    add.lget(1);
    m.add_fn(t_add, &[(1, 0x7e)], "plug_tls_add", add.0);
    m.encode()
}

fn build_libc_stub_so() -> Vec<u8> {
    let mut m = DynMod { mem_size: 64, ..DynMod::default() };
    let (t_tstart, t_dlclose) = (m.add_ty(&[0x7e], &[]), m.add_ty(&[0x7e], &[0x7f]));
    let f_worker = m.import_fn("env", "worker_main", t_tstart);
    let f_exit = m.import_sys("SYS_exit");

    let mut ts = Code::new();
    ts.lget(0); ts.call(f_worker);
    ts.i32c(0); ts.call_drop(f_exit);
    m.add_fn(t_tstart, &[], "__submilli_thread_start", ts.0);

    // Stub `dlclose` without `SYS_dlclose` import: `make_libc_dlclose_shim` returns `0` on valid
    // handles and delegates invalid handles here (`77`).
    let mut dc = Code::new();
    dc.i32c(77);
    m.add_fn(t_dlclose, &[], "dlclose", dc.0);
    m.encode()
}

#[test]
fn dynamic_threads_isolate_sp_kb_tls_and_lazy_dlopen_dtv_without_vma_leak() {
    let mut pie = DynMod {
        mem_size: 2048,
        needed: vec!["libc.so", "libboot_tls.so"],
        extra_global_imports: vec![("GOT.mem", "boot_tls_sym")],
        rodata: vec![
            (0, b"/opt/libplug_tls.so\0".to_vec()),
            (32, b"plug_tls_sym\0".to_vec()),
            (64, b"plug_tls_add\0".to_vec()),
        ],
        ..DynMod::default()
    };
    let (t_start, t_worker) = (pie.add_ty(&[], &[]), pie.add_ty(&[0x7e], &[]));
    let (t_get, t_set) = (pie.add_ty(&[], &[0x7e]), pie.add_ty(&[0x7e], &[]));
    let (t_add, t_dlclose) = (pie.add_ty(&[0x7e], &[0x7e]), pie.add_ty(&[0x7e], &[0x7f]));

    let f_bget = pie.import_fn("env", "boot_tls_get", t_get);
    let f_bset = pie.import_fn("env", "boot_tls_set", t_set);
    let f_dlclose = pie.import_fn("env", "dlclose", t_dlclose);
    let f_clone = pie.import_sys("SYS_thread_clone");
    let f_yield = pie.import_sys("SYS_sched_yield");
    let f_futex = pie.import_sys("SYS_futex");
    let f_mmap = pie.import_sys("SYS_mmap");
    let f_dlopen = pie.import_sys("SYS_dlopen");
    let f_dlsym = pie.import_sys("SYS_dlsym");
    let f_write = pie.import_sys("SYS_write");
    let f_exit_grp = pie.import_sys("SYS_exit_group");

    // `_start`: spawn worker BEFORE `dlopen("/opt/libplug_tls.so")`, then verify full isolation.
    let mut s = Code::new();
    s.store64(512, |c| c.call(f_bget));
    s.store64(520, |c| { c.gget(4); c.i64_load(0); });
    s.store64(144, |c| c.gget(2)); // main SP
    s.store64(152, |c| c.gget(3)); // main KB

    // Allocate 2 pages via `SYS_mmap` for worker stack + worker static TLS.
    s.i64c(0); s.i64c(0x2_0000); s.i32c(3); s.i32c(0x22); s.i32c(-1); s.i64c(0);
    s.call(f_mmap); s.lset(0); // mmap_base
    // boot.wasm_tls (`maddr(176)`) = mmap_base
    s.maddr(176); s.lget(0); s.i64_store(0);
    // ctid (`maddr(200)`) = 1
    s.maddr(200); s.i32c(1); s.i32_store(0);
    // SYS_thread_clone(flags=0x0121_0f00, sp=mmap_base+0x20000, ptid=0, boot=maddr(160), ctid=maddr(200))
    s.i64c(0x0121_0f00);
    s.lget(0); s.i64c(0x2_0000); s.raw(&[0x7c]);
    s.i64c(0); s.maddr(160); s.maddr(200);
    s.call_drop(f_clone);

    // Wait until worker reaches `phase == 1` (parked before `dlopen`).
    s.spin_until_i32(128, 1, f_yield);

    // Mutate main's `libboot_tls` TLS slots BEFORE waking worker.
    s.i64c(0xaaaa_1111); s.call(f_bset);
    s.gget(4); s.i64c(0xbbbb_2222); s.i64_store(0);

    // Load `/opt/libplug_tls.so` with `RTLD_NOW | RTLD_GLOBAL`, resolve `plug_tls_sym` & `plug_tls_add`.
    s.maddr(0); s.i32c(linux::RTLD_NOW | linux::RTLD_GLOBAL); s.maddr(256); s.i64c(8); s.maddr(320); s.i64c(64);
    s.call(f_dlopen); s.lset(1); // plug_handle
    s.lget(1); s.maddr(32); s.maddr(136); s.maddr(320); s.i64c(64); s.call_drop(f_dlsym); // main plug_tls_sym addr @ 136
    s.lget(1); s.maddr(64); s.maddr(184); s.maddr(320); s.i64c(64); s.call_drop(f_dlsym); // plug_tls_add slot @ 184
    // Mutate main's `plug_tls` value (`0x7777_0000 + 0x99`).
    s.i64c(0x99); s.maddr(184); s.i64_load(0); s.call_ind(t_add); s.raw(&[0x1a]);

    // Advance `phase = 2` so worker resumes, triggers lazy DTV growth, and mutates its own TLS.
    s.maddr(128); s.i32c(2); s.i32_store(0);
    // Wait for worker exit via `CLONE_CHILD_CLEARTID` on `ctid` (`maddr(200)`).
    s.raw(&[0x02, 0x40, 0x03, 0x40]);
    s.maddr(200); s.i32_load(0); s.ltee(2); s.raw(&[0x45, 0x0d, 0x01]);
    s.maddr(200); s.i32c(0); s.lget(2); s.i64c(0); s.i64c(0); s.i32c(0); s.call_drop(f_futex);
    s.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Verify main's TLS and `dlclose` behavior after worker exit.
    s.store64(568, |c| c.call(f_bget));
    s.store64(576, |c| { c.gget(4); c.i64_load(0); });
    s.store64(584, |c| { c.i64c(0); c.maddr(184); c.i64_load(0); c.call_ind(t_add); });
    s.store64(592, |c| { c.i64c(1); c.call(f_dlclose); c.raw(&[0xac]); });
    s.store64(600, |c| { c.lget(1); c.call(f_dlclose); c.raw(&[0xac]); });
    s.store64(608, |c| { c.i64c(9999); c.call(f_dlclose); c.raw(&[0xac]); });

    s.i32c(1); s.maddr(512); s.i64c(104); s.call_drop(f_write);
    s.i32c(0); s.call_drop(f_exit_grp);
    pie.add_fn(t_start, &[(2, 0x7e), (1, 0x7f)], "_start", s.0);

    // `worker_main`: signals `phase = 1`, waits for `phase == 2`, verifies SP/KB/TLS + lazy DTV!
    let mut w = Code::new();
    w.maddr(128); w.i32c(1); w.i32_store(0);
    w.spin_until_i32(128, 2, f_yield);
    w.store64(528, |c| c.call(f_bget));
    w.store64(536, |c| { c.gget(4); c.i64_load(0); });
    w.store64(544, |c| { c.i64c(5); c.maddr(184); c.i64_load(0); c.call_ind(t_add); });
    // `SYS_dlsym(RTLD_DEFAULT, "plug_tls_sym")` on worker returns worker's 128 KiB-aligned TLS addr!
    w.i64c(linux::RTLD_DEFAULT_HANDLE); w.maddr(32); w.maddr(208); w.maddr(384); w.i64c(64); w.call_drop(f_dlsym);
    w.store64(552, |c| {
        c.maddr(208); c.i64_load(0); c.i64c(131_071); c.raw(&[0x83, 0x50]); // (w_addr & 131071) == 0
        c.maddr(208); c.i64_load(0); c.maddr(136); c.i64_load(0); c.raw(&[0x52, 0x71, 0xad]);
    });
    w.store64(560, |c| {
        c.gget(2); c.maddr(144); c.i64_load(0); c.raw(&[0x52]);
        c.gget(3); c.maddr(152); c.i64_load(0); c.raw(&[0x52, 0x71, 0xad]);
    });
    // Mutate worker's TLS before exiting to prove main's TLS is unaffected.
    w.i64c(0xcccc_3333); w.call(f_bset);
    w.gget(4); w.i64c(0xdddd_4444); w.i64_store(0);
    w.call_drop(f_yield);
    pie.add_fn(t_worker, &[], "worker_main", w.0);

    let mut base = BaseImage::new();
    base.insert_file("/lib/libc.so", 0o755, build_libc_stub_so());
    base.insert_file("/lib/libboot_tls.so", 0o755, build_boot_tls_so());
    base.insert_file("/opt/libplug_tls.so", 0o755, build_plug_tls_so());

    let os = WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs: {e:?}"));
    base.insert_file("/bin/dyn_threads", 0o755, pie.encode());
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/dyn_threads".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| panic!("{e}"));
    let out = rt.block_on(os.run_vm(cfg, None, None)).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        out.exit_code,
        0,
        "stderr: {}, crashes: {:?}",
        String::from_utf8_lossy(&out.stderr),
        out.crashes
    );
    assert_eq!(os.budget().used(), 0, "lazy DTV VMAs must be reclaimed on thread/process exit");

    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            0x1111_0000,
            0x2222_0000,
            0x1111_0000,
            0x2222_0000,
            0x7777_0005,
            1,
            1,
            0xaaaa_1111,
            0xbbbb_2222,
            0x7777_0099,
            0,
            0,
            77,
        ]
    );
}

#[test]
fn dylink_dlopen_null_main_mangling_elem_slot_reopen_rtld_next_and_path_isolation() {
    let mut base_so = DynMod { mem_size: 64, ..DynMod::default() };
    let t_i32 = base_so.add_ty(&[0x7f], &[0x7f]);
    let mut bf = Code::new();
    bf.lget(0); bf.i32c(23); bf.raw(&[0x6a]);
    base_so.add_fn(t_i32, &[], "chain_fn", bf.0);

    let mut inter_so = DynMod {
        mem_size: 256,
        needed: vec!["libbase.so"],
        rodata: vec![(0, b"chain_fn\0".to_vec())],
        ..DynMod::default()
    };
    let ti_i32 = inter_so.add_ty(&[0x7f], &[0x7f]);
    let f_idlsym = inter_so.import_sys("SYS_dlsym");
    let mut inf = Code::new();
    inf.i64c(linux::RTLD_NEXT_HANDLE); inf.maddr(0); inf.maddr(16); inf.maddr(32); inf.i64c(64);
    inf.call_drop(f_idlsym);
    inf.lget(0); inf.i32c(100); inf.raw(&[0x6a]);
    inf.maddr(16); inf.i64_load(0); inf.call_ind(ti_i32);
    inter_so.add_fn(ti_i32, &[], "chain_fn", inf.0);

    let make_plug = |init_val: i64, align_p2: u64, with_ctor: bool| -> Vec<u8> {
        let mut p = DynMod {
            mem_size: 128,
            mem_align_p2: align_p2,
            defined_globals: vec![(false, 0, "plug_val")],
            rodata: vec![(0, init_val.to_le_bytes().to_vec())],
            ..DynMod::default()
        };
        if with_ctor {
            let tv = p.add_ty(&[], &[]);
            let mut ct = Code::new();
            ct.maddr(0); ct.maddr(0); ct.i64_load(0); ct.i64c(1); ct.raw(&[0x7c]); ct.i64_store(0);
            p.add_fn(tv, &[], "__wasm_call_ctors", ct.0);
        }
        p.encode()
    };

    let mut pie = DynMod {
        mem_size: 1024,
        needed: vec!["libinterpose.so"],
        elem_funcs: vec![0, 1],
        rodata: vec![
            (0, b"main\0".to_vec()),
            (16, b"/dir1/plug.so\0".to_vec()),
            (48, b"/dir2/plug.so\0".to_vec()),
            (80, b"plug_val\0".to_vec()),
            (96, b"/nonexistent/libbase.so\0".to_vec()),
        ],
        ..DynMod::default()
    };
    let (t_void, t_main, t_chain) = (pie.add_ty(&[], &[]), pie.add_ty(&[0x7f, 0x7e], &[0x7f]), pie.add_ty(&[0x7f], &[0x7f]));
    let f_chain = pie.import_fn("env", "chain_fn", t_chain);
    let f_dlopen = pie.import_sys("SYS_dlopen");
    let f_dlsym = pie.import_sys("SYS_dlsym");
    let f_dladdr = pie.import_sys("SYS_dladdr");
    let f_write = pie.import_sys("SYS_write");
    let f_exit = pie.import_sys("SYS_exit_group");

    let mut st = Code::new();
    // 0: `g = SYS_dlopen(NULL, RTLD_LAZY)` -> `1`
    st.i64c(0); st.i32c(linux::RTLD_LAZY); st.maddr(256); st.i64c(8); st.maddr(320); st.i64c(64);
    st.call(f_dlopen); st.lset(0);
    st.store64(512, |c| c.lget(0));
    // 1: `SYS_dlsym(g, "main")` == `__table_base + 1` (canonical static `elem` slot!)
    st.store64(520, |c| { c.lget(0); c.maddr(0); c.maddr(128); c.maddr(320); c.i64c(64); c.call(f_dlsym); });
    st.store64(528, |c| { c.maddr(128); c.i64_load(0); c.gget(1); c.i64c(1); c.raw(&[0x7c, 0x51, 0xad]); });
    // 2: `SYS_dladdr(main_slot, &info)` -> `dli_saddr == main_slot` & `dli_sname` == `"main"`
    st.store64(536, |c| { c.maddr(128); c.i64_load(0); c.maddr(160); c.call(f_dladdr); });
    st.store64(544, |c| { c.maddr(184); c.i64_load(0); c.maddr(128); c.i64_load(0); c.raw(&[0x51, 0xad]); });
    // 3: `h1 = SYS_dlopen("/dir1/plug.so", RTLD_NOW)` (`RTLD_LOCAL`), run ctor (`41 -> 42`)
    st.maddr(16); st.i32c(linux::RTLD_NOW); st.maddr(256); st.i64c(8); st.maddr(320); st.i64c(64);
    st.call(f_dlopen); st.lset(1);
    st.run_ctors(256, t_void);
    st.lget(1); st.maddr(80); st.maddr(136); st.maddr(320); st.i64c(64); st.call_drop(f_dlsym);
    st.store64(552, |c| { c.maddr(136); c.i64_load(0); c.i64c(131_071); c.raw(&[0x83, 0x50, 0xad]); }); // 128 KiB aligned
    st.store64(560, |c| { c.maddr(136); c.i64_load(0); c.i64_load(0); }); // 42
    // `dlsym(g /* 1 */, "plug_val")` MUST fail (`-1`) while `RTLD_LOCAL`!
    st.store64(568, |c| { c.lget(0); c.maddr(80); c.maddr(144); c.maddr(320); c.i64c(64); c.call(f_dlsym); });
    // 4: Reopen `/dir1/plug.so` with `RTLD_NOW | RTLD_GLOBAL`: same handle, 0 ctors, `dlsym(g, "plug_val")` == `plug_addr`!
    st.maddr(16); st.i32c(linux::RTLD_NOW | linux::RTLD_GLOBAL); st.maddr(256); st.i64c(8); st.maddr(320); st.i64c(64);
    st.call(f_dlopen); st.lset(2);
    st.run_ctors(256, t_void);
    st.store64(576, |c| { c.lget(2); c.lget(1); c.raw(&[0x51, 0xad]); });
    st.store64(584, |c| { c.lget(0); c.maddr(80); c.maddr(144); c.maddr(320); c.i64c(64); c.call(f_dlsym); });
    st.store64(592, |c| { c.maddr(144); c.i64_load(0); c.maddr(136); c.i64_load(0); c.raw(&[0x51, 0xad]); });
    st.store64(600, |c| { c.maddr(144); c.i64_load(0); c.i64_load(0); }); // still 42 (ctor ran once)
    // 5: `/dir2/plug.so` loads as a distinct handle (`h2 != h1`, value `99`), `/nonexistent/libbase.so` -> `0`, `RTLD_NEXT` -> `130`
    st.maddr(48); st.i32c(linux::RTLD_NOW); st.maddr(256); st.i64c(8); st.maddr(320); st.i64c(64);
    st.call(f_dlopen); st.lset(3);
    st.lget(3); st.maddr(80); st.maddr(152); st.maddr(320); st.i64c(64); st.call_drop(f_dlsym);
    st.store64(608, |c| { c.lget(3); c.i64c(1); c.raw(&[0x55]); c.lget(3); c.lget(1); c.raw(&[0x52, 0x71, 0xad]); });
    st.store64(616, |c| { c.maddr(152); c.i64_load(0); c.i64_load(0); }); // 99
    st.store64(624, |c| {
        c.maddr(96); c.i32c(linux::RTLD_NOW); c.maddr(256); c.i64c(8); c.maddr(320); c.i64c(64); c.call(f_dlopen);
    });
    st.store64(632, |c| { c.i32c(7); c.call(f_chain); c.raw(&[0xac]); }); // 7 + 100 + 23 = 130

    st.i32c(1); st.maddr(512); st.i64c(128); st.call_drop(f_write);
    st.i32c(1); st.maddr(176); st.i64_load(0); st.i64c(4); st.call_drop(f_write);
    st.i32c(0); st.call_drop(f_exit);
    pie.add_fn(t_void, &[(4, 0x7e)], "_start", st.0);

    let mut mn = Code::new();
    mn.i32c(0);
    pie.add_fn(t_main, &[], "__main_argc_argv", mn.0);

    let mut base = BaseImage::new();
    base.insert_file("/usr/lib/libbase.so", 0o755, base_so.encode());
    base.insert_file("/usr/lib/libinterpose.so", 0o755, inter_so.encode());
    base.insert_file("/dir1/plug.so", 0o755, make_plug(41, 17, true));
    base.insert_file("/dir2/plug.so", 0o755, make_plug(99, 4, false));

    let out = run_wasm_with_env(
        &pie.encode(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/usr/bin/app".to_string()],
        Vec::new(),
    );
    assert_eq!(
        out.exit_code,
        0,
        "stderr: {}, crashes: {:?}",
        String::from_utf8_lossy(&out.stderr),
        out.crashes
    );
    assert_eq!(out.stdout.len(), 132);
    assert_eq!(
        decode_i64s(out.stdout.get(..128).unwrap_or(&[])),
        vec![1, 0, 1, 1, 1, 1, 42, -1, 1, 0, 1, 42, 1, 99, 0, 130]
    );
    assert_eq!(out.stdout.get(128..132), Some(b"main".as_slice()));
}
