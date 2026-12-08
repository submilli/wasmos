//! Shared ABI v2 Wasm test builder and facade re-exports for refactoring-invariant tests.
//!
//! Test suites import kernel/VM types exclusively through `support::*` so crate splits in
//! Stage 2 require zero edits to individual test files.

#![allow(dead_code, unused_imports, clippy::panic)]

mod dylink_enc;
mod fork_prog;
mod passive_data;
mod wasm_enc;

use std::sync::Arc;

pub use dylink_enc::DynMod;
pub use passive_data::passive_data;
pub use wasm_enc::{push_section, push_sleb, push_str, push_uleb};
pub use wasmos_abi::linux;
pub use wasmos_abi::syscalls::{lookup_by_import_name, nr, WasmScalar};
pub use wasmos_abi::{kernel_block, Errno, TargetHeader, DYN_BASE, PAGE_SIZE};
pub use wasmos_kernel::entropy::DeterministicEntropy;
pub use wasmos_kernel::net::{NetworkConfig, NetworkMode, PortMapping};
pub use wasmos_kernel::tty::WinSize;
pub use wasmos_kernel::vfs::{BaseImage, BindMount};
pub use wasmos_vm::{KernelError, RunOutput, VmInputEvent, VmRunConfig, WasmOs};

use wasm_enc::{encode_wasm_module, HelperFunc, ImportFunc};

/// Operand passed to `WasmProg::sys` or `WasmProg::record_sys`.
#[derive(Clone, Copy, Debug)]
pub enum Arg {
    I32(i32),
    I64(i64),
    U64(u64),
    LocalI32(u32),
    LocalI64(u32),
    /// Wrap a stored `i64` local (such as a returned fd) down to `i32`.
    WrapLocalI64(u32),
}

/// Ergonomic builder for ABI v2 static Wasm modules that invoke `linux.SYS_*` directly.
pub struct WasmProg {
    flags: u32,
    mem_min_pages: u64,
    import_kernel_block: bool,
    syscalls: Vec<ImportFunc>,
    extra_funcs: Vec<HelperFunc>,
    table_funcs: Vec<u32>,
    tags: u32,
    locals: Vec<u8>,
    body: Vec<u8>,
    data_cursor: i64,
    data_segs: Vec<(i64, Vec<u8>)>,
    record_slot: i64,
}

impl Default for WasmProg {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmProg {
    #[must_use]
    pub fn new() -> Self {
        let mut p = Self {
            flags: 0,
            mem_min_pages: 8,
            import_kernel_block: false,
            syscalls: Vec::new(),
            extra_funcs: Vec::new(),
            table_funcs: Vec::new(),
            tags: 0,
            locals: Vec::new(),
            body: Vec::new(),
            data_cursor: 0x2_0000,
            data_segs: Vec::new(),
            record_slot: 0,
        };
        p.record_slot = p.scratch(8);
        let _ = p.import_sys("SYS_write");
        let _ = p.import_sys("SYS_exit_group");
        p
    }

    pub fn with_flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }

    pub fn with_kernel_block(mut self) -> Self {
        self.import_kernel_block = true;
        self
    }

    pub fn with_mem_pages(mut self, pages: u64) -> Self {
        self.mem_min_pages = pages;
        self
    }

    /// Allocates 16-byte-aligned zeroed scratch space in guest memory.
    pub fn scratch(&mut self, len: usize) -> i64 {
        let aligned = self.data_cursor.saturating_add(15) & !15;
        let step = i64::try_from(len.max(1)).unwrap_or(16);
        self.data_cursor = aligned.saturating_add(step);
        aligned
    }

    /// Places `bytes` in an active data segment and returns its 16-byte-aligned guest address.
    pub fn data(&mut self, bytes: &[u8]) -> i64 {
        let addr = self.scratch(bytes.len());
        self.data_segs.push((addr, bytes.to_vec()));
        addr
    }

    /// Places a NUL-terminated string in guest memory and returns its address.
    pub fn cstr(&mut self, s: &str) -> i64 {
        let mut buf = Vec::with_capacity(s.len().saturating_add(1));
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
        self.data(&buf)
    }

    /// Places a NULL-terminated `char*[]` pointer array (`argv`/`envp`) in guest memory.
    pub fn str_vec(&mut self, items: &[&str]) -> i64 {
        let ptrs: Vec<i64> = items.iter().map(|s| self.cstr(s)).collect();
        let mut raw = Vec::with_capacity(ptrs.len().saturating_add(1).saturating_mul(8));
        for p in ptrs {
            raw.extend_from_slice(&p.to_le_bytes());
        }
        raw.extend_from_slice(&0_i64.to_le_bytes());
        self.data(&raw)
    }

    pub fn local_i64(&mut self) -> u32 {
        let idx = u32::try_from(self.locals.len()).unwrap_or(0);
        self.locals.push(0x7e);
        idx
    }

    pub fn local_i32(&mut self) -> u32 {
        let idx = u32::try_from(self.locals.len()).unwrap_or(0);
        self.locals.push(0x7f);
        idx
    }

    pub fn import_sys(&mut self, import_name: &'static str) -> u32 {
        let known = |imp: &ImportFunc| imp.module == "linux" && imp.name == import_name;
        if let Some(pos) = self.syscalls.iter().position(known) {
            return u32::try_from(pos).unwrap_or(0);
        }
        let spec = lookup_by_import_name(import_name)
            .unwrap_or_else(|| panic!("unknown syscall import `{import_name}`"));
        let params: Vec<u8> = spec
            .params
            .iter()
            .map(|p| match p {
                WasmScalar::I32 => 0x7f,
                WasmScalar::I64 => 0x7e,
            })
            .collect();
        self.import_func("linux", import_name, &params, &[0x7e])
    }

    /// Imports `module.name` with the given value types and returns its function index, for
    /// [`Self::call`]. A function already imported under that name keeps its index.
    pub fn import_func(&mut self, module: &'static str, name: &str, params: &[u8], results: &[u8]) -> u32 {
        let known = |imp: &ImportFunc| imp.module == module && imp.name == name;
        if let Some(pos) = self.syscalls.iter().position(known) {
            return u32::try_from(pos).unwrap_or(0);
        }
        let idx = u32::try_from(self.syscalls.len()).unwrap_or(0);
        self.syscalls.push(ImportFunc {
            module,
            name: name.to_string(),
            params: params.to_vec(),
            results: results.to_vec(),
        });
        idx
    }

    /// Emits a call of the imported function `fn_idx`, whose arguments are on the Wasm stack.
    pub fn call(&mut self, fn_idx: u32) {
        self.body.push(0x10);
        push_uleb(&mut self.body, u64::from(fn_idx));
    }

    /// Adds a helper function to the module and returns its defined-function offset (`0..`).
    pub fn add_helper_func(
        &mut self,
        params: &[u8],
        results: &[u8],
        locals: &[(u32, u8)],
        body: Vec<u8>,
        put_in_table: bool,
    ) -> u32 {
        let def_offset = u32::try_from(self.extra_funcs.len().saturating_add(1)).unwrap_or(1);
        self.extra_funcs.push(HelperFunc {
            export_name: None,
            params: params.to_vec(),
            results: results.to_vec(),
            locals: locals.to_vec(),
            body,
        });
        if put_in_table {
            self.table_funcs.push(def_offset);
        }
        def_offset
    }

    /// Adds a helper function to the function table and returns its table index, which is
    /// its function pointer. The first is 2: slot 0 is null and slot 1 the return sentinel.
    pub fn add_table_func(&mut self, params: &[u8], results: &[u8], locals: &[(u32, u8)], body: Vec<u8>) -> u64 {
        let _ = self.add_helper_func(params, results, locals, body, true);
        u64::try_from(self.table_funcs.len().saturating_add(1)).unwrap_or(2)
    }

    pub fn add_exported_func(
        &mut self,
        export_name: &'static str,
        params: &[u8],
        results: &[u8],
        locals: &[(u32, u8)],
        body: Vec<u8>,
    ) -> u32 {
        let def_offset = u32::try_from(self.extra_funcs.len().saturating_add(1)).unwrap_or(1);
        self.extra_funcs.push(HelperFunc {
            export_name: Some(export_name),
            params: params.to_vec(),
            results: results.to_vec(),
            locals: locals.to_vec(),
            body,
        });
        def_offset
    }

    /// Returns the Wasm function index of a helper returned by `add_exported_func` /
    /// `add_helper_func`, assuming all imports have already been registered.
    #[must_use]
    pub fn defined_func_index(&self, def_offset: u32) -> u32 {
        u32::try_from(self.syscalls.len())
            .unwrap_or(0)
            .saturating_add(def_offset)
    }

    /// Adds an exception tag with one `i64`, as `__c_longjmp` and `__cpp_exception` have
    /// (`docs/abi.md` §11), and returns its index for `throw` and `try_table`.
    pub fn add_tag(&mut self) -> u32 {
        let idx = self.tags;
        self.tags = idx.saturating_add(1);
        idx
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.body.extend_from_slice(bytes);
    }

    pub fn i32_const(&mut self, v: i32) {
        self.body.push(0x41);
        push_sleb(&mut self.body, i64::from(v));
    }

    pub fn i64_const(&mut self, v: i64) {
        self.body.push(0x42);
        push_sleb(&mut self.body, v);
    }

    pub fn u64_const(&mut self, v: u64) {
        self.i64_const(i64::from_ne_bytes(v.to_ne_bytes()));
    }

    pub fn local_get(&mut self, idx: u32) {
        self.body.push(0x20);
        push_uleb(&mut self.body, u64::from(idx));
    }

    pub fn local_set(&mut self, idx: u32) {
        self.body.push(0x21);
        push_uleb(&mut self.body, u64::from(idx));
    }

    pub fn local_tee(&mut self, idx: u32) {
        self.body.push(0x22);
        push_uleb(&mut self.body, u64::from(idx));
    }

    pub fn drop_top(&mut self) {
        self.body.push(0x1a);
    }

    pub fn store_i32_at(&mut self, addr: i64, val: i32) {
        self.i64_const(addr);
        self.i32_const(val);
        self.body.extend_from_slice(&[0x36, 0x02, 0x00]);
    }

    pub fn store_i64_at(&mut self, addr: i64, val: i64) {
        self.i64_const(addr);
        self.i64_const(val);
        self.body.extend_from_slice(&[0x37, 0x03, 0x00]);
    }

    pub fn store_local_i32_at(&mut self, addr: i64, local_i64: u32) {
        self.i64_const(addr);
        self.local_get(local_i64);
        self.body.push(0xa7);
        self.body.extend_from_slice(&[0x36, 0x02, 0x00]);
    }

    pub fn store_local_i64_at(&mut self, addr: i64, local_i64: u32) {
        self.i64_const(addr);
        self.local_get(local_i64);
        self.body.extend_from_slice(&[0x37, 0x03, 0x00]);
    }

    pub fn load_i64_at(&mut self, addr: i64) {
        self.i64_const(addr);
        self.body.extend_from_slice(&[0x29, 0x03, 0x00]);
    }

    pub fn load_i32_sext_at(&mut self, addr: i64) {
        self.i64_const(addr);
        self.body.extend_from_slice(&[0x34, 0x02, 0x00]);
    }

    fn emit_arg(&mut self, arg: Arg) {
        match arg {
            Arg::I32(v) => self.i32_const(v),
            Arg::I64(v) => self.i64_const(v),
            Arg::U64(v) => self.u64_const(v),
            Arg::LocalI32(l) | Arg::LocalI64(l) => self.local_get(l),
            Arg::WrapLocalI64(l) => {
                self.local_get(l);
                self.body.push(0xa7);
            }
        }
    }

    /// Emits a call to `linux.<import_name>`, leaving the `i64` return value on the Wasm stack.
    pub fn sys(&mut self, import_name: &'static str, args: &[Arg]) {
        let fn_idx = self.import_sys(import_name);
        for &a in args {
            self.emit_arg(a);
        }
        self.body.push(0x10);
        push_uleb(&mut self.body, u64::from(fn_idx));
    }

    /// Calls `linux.<import_name>`, stores its `i64` result in a new local, writes the 8-byte
    /// little-endian result to `stdout` (fd 1), and returns the local index for subsequent calls.
    pub fn record_sys(&mut self, import_name: &'static str, args: &[Arg]) -> u32 {
        let loc = self.local_i64();
        self.sys(import_name, args);
        self.local_set(loc);
        self.record_local_i64(loc);
        loc
    }

    /// Writes the 8-byte `i64` value in `loc` to `stdout` (fd 1).
    pub fn record_local_i64(&mut self, loc: u32) {
        let slot = self.record_slot;
        self.store_local_i64_at(slot, loc);
        self.write_stdout(slot, 8);
    }

    /// Writes `len` bytes from guest `addr` to `stdout` (fd 1).
    pub fn write_stdout(&mut self, addr: i64, len: i64) {
        self.sys("SYS_write", &[Arg::I32(1), Arg::I64(addr), Arg::I64(len)]);
        self.drop_top();
    }

    /// Calls `SYS_exit_group(code)`.
    pub fn exit_group(&mut self, code: i32) {
        self.sys("SYS_exit_group", &[Arg::I32(code)]);
        self.drop_top();
    }

    /// Finishes `_start` with `SYS_exit_group(0)` and encodes a valid ABI v2 Wasm binary.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        self.exit_group(0);
        self.finish_raw()
    }

    /// Encodes the ABI v2 Wasm binary without appending an implicit `SYS_exit_group(0)`.
    #[must_use]
    pub fn finish_raw(self) -> Vec<u8> {
        encode_wasm_module(
            self.flags,
            self.mem_min_pages,
            self.import_kernel_block,
            &self.syscalls,
            &self.extra_funcs,
            &self.table_funcs,
            self.tags,
            &self.locals,
            &self.body,
            &self.data_segs,
        )
    }
}

/// Decodes consecutive 8-byte little-endian `i64` values from `bytes`.
#[must_use]
pub fn decode_i64s(bytes: &[u8]) -> Vec<i64> {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(i64::from_le_bytes)
        .collect()
}

/// Runs `wasm` on a fresh `WasmOs` with a 128 MiB budget and asserts zero budget leak on drop.
pub fn run_wasm(wasm: &[u8], argv: &[&str], env: &[&str], stdin: &[u8]) -> RunOutput {
    run_wasm_in(WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")), wasm, argv, env, stdin)
}

/// [`run_wasm`] with `limits` on each process's Store.
pub fn run_wasm_with_limits(wasm: &[u8], limits: wasmos_vm::StoreResourceLimits) -> RunOutput {
    let os = WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    run_wasm_in(os.with_store_limits(limits), wasm, &["/bin/test"], &[], b"")
}

fn run_wasm_in(os: WasmOs, wasm: &[u8], argv: &[&str], env: &[&str], stdin: &[u8]) -> RunOutput {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_command(wasm, argv, env, stdin))
        .unwrap_or_else(|e| panic!("run_command failed: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked after run");
    out
}

/// Runs `wasm` installed at `/bin/test` with a custom `BaseImage`, `binds`, and `NetworkConfig`.
pub fn run_wasm_with_env(
    wasm: &[u8],
    mut base: BaseImage,
    binds: Vec<BindMount>,
    network: NetworkConfig,
    argv: Vec<String>,
    env: Vec<String>,
) -> RunOutput {
    let os = WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let exe = argv.first().cloned().unwrap_or_else(|| "/bin/test".to_string());
    base.insert_file(&exe, 0o755, Arc::<[u8]>::from(wasm));
    let cfg = VmRunConfig {
        base_image: base,
        binds,
        argv,
        env,
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked after run_vm");
    out
}
