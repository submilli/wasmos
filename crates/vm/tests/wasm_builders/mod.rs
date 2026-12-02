#![allow(dead_code, clippy::panic)]

// A test that uses both this builder and `support` loads the file through each of them.
#[allow(clippy::duplicate_mod)]
#[path = "../support/passive_data.rs"]
mod passive_data;

use std::path::PathBuf;

use wasmos_abi::TargetHeader;
use wasmtime::{Config, Engine};

pub use passive_data::passive_data;

pub type TestResult = wasmtime::Result<()>;
pub type DefinedFunc = (u32, Vec<(u32, u8)>, Vec<u8>);

pub fn fixture_bin(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(name)
}

pub fn run_async<F: std::future::Future>(fut: F) -> F::Output {
    futures::executor::block_on(fut)
}

pub fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

pub fn push_sleb(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let mut b = u8::try_from(val & 0x7f).unwrap_or(0);
        val >>= 7;
        let done = (val == 0 && (b & 0x40) == 0) || (val == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

pub fn push_section(wasm: &mut Vec<u8>, id: u8, payload: &[u8]) {
    wasm.push(id);
    push_uleb(wasm, u64::try_from(payload.len()).unwrap_or(0));
    wasm.extend_from_slice(payload);
}

pub fn push_str(buf: &mut Vec<u8>, s: &str) {
    push_uleb(buf, u64::try_from(s.len()).unwrap_or(0));
    buf.extend_from_slice(s.as_bytes());
}

pub fn push_dylink0_section(wasm: &mut Vec<u8>, mem_size: u64, table_size: u64, needed: &[&str]) {
    let mut payload = Vec::new();
    let mut mem_sub = Vec::new();
    push_uleb(&mut mem_sub, mem_size);
    push_uleb(&mut mem_sub, 4); // align 16
    push_uleb(&mut mem_sub, table_size);
    push_uleb(&mut mem_sub, 0);
    payload.push(1); // WASM_DYLINK_MEM_INFO
    push_uleb(&mut payload, u64::try_from(mem_sub.len()).unwrap_or(0));
    payload.extend_from_slice(&mem_sub);

    if !needed.is_empty() {
        let mut need_sub = Vec::new();
        push_uleb(&mut need_sub, u64::try_from(needed.len()).unwrap_or(0));
        for &dep in needed {
            push_str(&mut need_sub, dep);
        }
        payload.push(2); // WASM_DYLINK_NEEDED
        push_uleb(&mut payload, u64::try_from(need_sub.len()).unwrap_or(0));
        payload.extend_from_slice(&need_sub);
    }

    let mut custom = Vec::new();
    push_str(&mut custom, "dylink.0");
    custom.extend_from_slice(&payload);
    push_section(wasm, 0, &custom);
}

pub fn push_target_v2_section(wasm: &mut Vec<u8>, flags: u32) {
    let mut custom = Vec::new();
    push_str(&mut custom, "submilli.target");
    custom.extend_from_slice(
        &TargetHeader {
            major: 2,
            minor: 0,
            profile: 0,
            flags,
        }
        .encode(),
    );
    push_section(wasm, 0, &custom);
}

#[derive(Default)]
pub struct WasmMod {
    pub target_flags: Option<u32>,
    pub types: Vec<(Vec<u8>, Vec<u8>)>,
    pub import_mem64_min: Option<u64>,
    pub import_kb_global: bool,
    pub import_funcs: Vec<(&'static str, &'static str, u32)>,
    pub import_tags: Vec<(&'static str, &'static str, u32)>,
    pub defined_funcs: Vec<DefinedFunc>,
    pub table64_min: Option<u64>,
    pub tags: Vec<u32>,
    pub globals: Vec<(u8, bool, i64)>,
    pub exports: Vec<(&'static str, u8, u32)>,
    pub elem_at_2: Vec<u32>,
    /// Bytes placed at an address before `_start` runs. Encoded as passive segments copied by
    /// a start function, because the loader refuses active ones (`docs/abi.md` §2.2).
    pub data_segs: Vec<(i64, Vec<u8>)>,
    /// Leaves `data_segs` as the active segments they are written as, for tests of that refusal.
    pub keep_active_data: bool,
}

impl WasmMod {
    pub fn add_type(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let idx = u32::try_from(self.types.len()).unwrap_or(0);
        self.types.push((params.to_vec(), results.to_vec()));
        idx
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();

        if let Some(flags) = self.target_flags {
            push_target_v2_section(&mut wasm, flags);
        }

        if !self.types.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, u64::try_from(self.types.len()).unwrap_or(0));
            for (params, results) in &self.types {
                sec.push(0x60);
                push_uleb(&mut sec, u64::try_from(params.len()).unwrap_or(0));
                sec.extend_from_slice(params);
                push_uleb(&mut sec, u64::try_from(results.len()).unwrap_or(0));
                sec.extend_from_slice(results);
            }
            push_section(&mut wasm, 1, &sec);
        }

        let imp_count = usize::from(self.import_mem64_min.is_some())
            .saturating_add(usize::from(self.import_kb_global))
            .saturating_add(self.import_funcs.len())
            .saturating_add(self.import_tags.len());
        if imp_count > 0 {
            let mut sec = Vec::new();
            push_uleb(&mut sec, u64::try_from(imp_count).unwrap_or(0));
            if let Some(min_pages) = self.import_mem64_min {
                push_str(&mut sec, "submilli");
                push_str(&mut sec, "memory");
                sec.extend_from_slice(&[0x02, 0x04]);
                push_uleb(&mut sec, min_pages);
            }
            if self.import_kb_global {
                push_str(&mut sec, "submilli");
                push_str(&mut sec, "__kernel_block");
                sec.extend_from_slice(&[0x03, 0x7e, 0x01]);
            }
            for &(m, name, ty_idx) in &self.import_funcs {
                push_str(&mut sec, m);
                push_str(&mut sec, name);
                sec.push(0x00);
                push_uleb(&mut sec, u64::from(ty_idx));
            }
            for &(m, name, ty_idx) in &self.import_tags {
                push_str(&mut sec, m);
                push_str(&mut sec, name);
                sec.extend_from_slice(&[0x04, 0x00]);
                push_uleb(&mut sec, u64::from(ty_idx));
            }
            push_section(&mut wasm, 2, &sec);
        }

        if !self.defined_funcs.is_empty() {
            let mut sec = Vec::new();
            push_uleb(
                &mut sec,
                u64::try_from(self.defined_funcs.len()).unwrap_or(0),
            );
            for (ty_idx, _, _) in &self.defined_funcs {
                push_uleb(&mut sec, u64::from(*ty_idx));
            }
            push_section(&mut wasm, 3, &sec);
        }

        if let Some(min_elems) = self.table64_min {
            let mut sec = vec![1, 0x70, 0x04];
            push_uleb(&mut sec, min_elems);
            push_section(&mut wasm, 4, &sec);
        }

        if !self.tags.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, u64::try_from(self.tags.len()).unwrap_or(0));
            for &ty_idx in &self.tags {
                sec.push(0x00);
                push_uleb(&mut sec, u64::from(ty_idx));
            }
            push_section(&mut wasm, 13, &sec);
        }

        if !self.globals.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, u64::try_from(self.globals.len()).unwrap_or(0));
            for &(vty, mutable, init) in &self.globals {
                sec.extend_from_slice(&[
                    vty,
                    u8::from(mutable),
                    if vty == 0x7e { 0x42 } else { 0x41 },
                ]);
                push_sleb(&mut sec, init);
                sec.push(0x0b);
            }
            push_section(&mut wasm, 6, &sec);
        }

        if !self.exports.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, u64::try_from(self.exports.len()).unwrap_or(0));
            for &(name, kind, idx) in &self.exports {
                push_str(&mut sec, name);
                sec.push(kind);
                push_uleb(&mut sec, u64::from(idx));
            }
            push_section(&mut wasm, 7, &sec);
        }

        if !self.elem_at_2.is_empty() {
            let mut sec = vec![1, 0x02, 0x00, 0x42, 0x02, 0x0b, 0x00];
            push_uleb(&mut sec, u64::try_from(self.elem_at_2.len()).unwrap_or(0));
            for &fidx in &self.elem_at_2 {
                push_uleb(&mut sec, u64::from(fidx));
            }
            push_section(&mut wasm, 9, &sec);
        }

        if !self.defined_funcs.is_empty() {
            let mut sec = Vec::new();
            push_uleb(
                &mut sec,
                u64::try_from(self.defined_funcs.len()).unwrap_or(0),
            );
            for (_, locals, ops) in &self.defined_funcs {
                let mut body = Vec::new();
                push_uleb(&mut body, u64::try_from(locals.len()).unwrap_or(0));
                for &(count, vty) in locals {
                    push_uleb(&mut body, u64::from(count));
                    body.push(vty);
                }
                body.extend_from_slice(ops);
                body.push(0x0b);
                push_uleb(&mut sec, u64::try_from(body.len()).unwrap_or(0));
                sec.extend_from_slice(&body);
            }
            push_section(&mut wasm, 10, &sec);
        }

        if !self.data_segs.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, u64::try_from(self.data_segs.len()).unwrap_or(0));
            for (addr, payload) in &self.data_segs {
                sec.extend_from_slice(&[0x00, 0x42]);
                push_sleb(&mut sec, *addr);
                sec.push(0x0b);
                push_uleb(&mut sec, u64::try_from(payload.len()).unwrap_or(0));
                sec.extend_from_slice(payload);
            }
            push_section(&mut wasm, 11, &sec);
        }

        if self.keep_active_data {
            wasm
        } else {
            passive_data(&wasm)
        }
    }
}

pub fn op_i32(b: &mut Vec<u8>, v: i32) {
    b.push(0x41);
    push_sleb(b, i64::from(v));
}

pub fn op_i64(b: &mut Vec<u8>, v: i64) {
    b.push(0x42);
    push_sleb(b, v);
}

pub fn op_mem(b: &mut Vec<u8>, opcode: u8, align: u8, off: u64) {
    b.extend_from_slice(&[opcode, align]);
    push_uleb(b, off);
}

pub fn op_call(b: &mut Vec<u8>, func_idx: u32) {
    b.push(0x10);
    push_uleb(b, u64::from(func_idx));
}

pub fn safepoint_engine() -> wasmtime::Result<Engine> {
    let mut cfg = Config::new();
    cfg.epoch_interruption(true);
    cfg.wasm_memory64(true);
    cfg.wasm_exceptions(true);
    cfg.wasm_tail_call(true);
    Engine::new(&cfg)
}
