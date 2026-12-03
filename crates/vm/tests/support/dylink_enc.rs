//! Compact ABI v2 `dylink.0` module encoder for dynamic-linking tests.

#![allow(dead_code, clippy::panic)]

use wasmos_abi::TargetHeader;
use wasmos_abi::syscalls::{WasmScalar, lookup_by_import_name};

use super::passive_data::passive_data;
use super::wasm_enc::{push_section, push_sleb, push_str, push_uleb};

pub struct DynFn {
    pub ty: u32,
    pub locals: Vec<(u32, u8)>,
    pub body: Vec<u8>,
    pub export: &'static str,
}

#[derive(Default)]
pub struct DynMod {
    pub mem_size: u64,
    pub mem_align_p2: u64,
    pub needed: Vec<&'static str>,
    pub export_info: Vec<(&'static str, u64)>,
    pub target_flags: u32,
    pub types: Vec<(Vec<u8>, Vec<u8>)>,
    pub extra_global_imports: Vec<(&'static str, &'static str)>,
    pub defined_globals: Vec<(bool, i64, &'static str)>,
    pub func_imports: Vec<(&'static str, &'static str, u32)>,
    /// Imported exception tags, each with the index of its function type.
    pub tag_imports: Vec<(&'static str, &'static str, u32)>,
    pub funcs: Vec<DynFn>,
    pub elem_funcs: Vec<u32>,
    pub rodata: Vec<(i64, Vec<u8>)>,
}

impl DynMod {
    pub fn add_ty(&mut self, params: &[u8], results: &[u8]) -> u32 {
        let idx = u32::try_from(self.types.len()).unwrap_or(0);
        self.types.push((params.to_vec(), results.to_vec()));
        idx
    }

    pub fn import_fn(&mut self, module: &'static str, name: &'static str, ty: u32) -> u32 {
        let idx = u32::try_from(self.func_imports.len()).unwrap_or(0);
        self.func_imports.push((module, name, ty));
        idx
    }

    pub fn import_sys(&mut self, name: &'static str) -> u32 {
        let spec =
            lookup_by_import_name(name).unwrap_or_else(|| panic!("unknown syscall `{name}`"));
        let params: Vec<u8> = spec
            .params
            .iter()
            .map(|p| if *p == WasmScalar::I32 { 0x7f } else { 0x7e })
            .collect();
        let ty = self.add_ty(&params, &[0x7e]);
        self.import_fn("linux", name, ty)
    }

    pub fn add_fn(&mut self, ty: u32, locals: &[(u32, u8)], export: &'static str, body: Vec<u8>) {
        self.funcs.push(DynFn {
            ty,
            locals: locals.to_vec(),
            body,
            export,
        });
    }

    pub fn encode(self) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\0\0\0".to_vec();
        let mut dy_sec = Vec::new();
        push_str(&mut dy_sec, "dylink.0");
        let mut mem_sub = Vec::new();
        let align_p2 = if self.mem_align_p2 == 0 { 4 } else { self.mem_align_p2 };
        let tbl_sz = u64::try_from(self.elem_funcs.len()).unwrap_or(0);
        for v in [self.mem_size.max(64), align_p2, tbl_sz, 0] {
            push_uleb(&mut mem_sub, v);
        }
        dy_sec.push(1);
        push_uleb(&mut dy_sec, u64::try_from(mem_sub.len()).unwrap_or(0));
        dy_sec.extend_from_slice(&mem_sub);
        if !self.needed.is_empty() {
            let mut need_sub = Vec::new();
            push_uleb(&mut need_sub, u64::try_from(self.needed.len()).unwrap_or(0));
            for dep in &self.needed {
                push_str(&mut need_sub, dep);
            }
            dy_sec.push(2);
            push_uleb(&mut dy_sec, u64::try_from(need_sub.len()).unwrap_or(0));
            dy_sec.extend_from_slice(&need_sub);
        }
        if !self.export_info.is_empty() {
            let mut exp_sub = Vec::new();
            push_uleb(&mut exp_sub, u64::try_from(self.export_info.len()).unwrap_or(0));
            for &(sym, flags) in &self.export_info {
                push_str(&mut exp_sub, sym);
                push_uleb(&mut exp_sub, flags);
            }
            dy_sec.push(3);
            push_uleb(&mut dy_sec, u64::try_from(exp_sub.len()).unwrap_or(0));
            dy_sec.extend_from_slice(&exp_sub);
        }
        push_section(&mut wasm, 0, &dy_sec);

        let mut tgt_sec = Vec::new();
        push_str(&mut tgt_sec, "submilli.target");
        tgt_sec.extend_from_slice(
            &(TargetHeader {
                major: 2,
                minor: 0,
                profile: 0,
                flags: self.target_flags,
            })
            .encode(),
        );
        push_section(&mut wasm, 0, &tgt_sec);

        let mut ty_sec = Vec::new();
        push_uleb(&mut ty_sec, u64::try_from(self.types.len()).unwrap_or(0));
        for (params, results) in &self.types {
            ty_sec.push(0x60);
            push_uleb(&mut ty_sec, u64::try_from(params.len()).unwrap_or(0));
            ty_sec.extend_from_slice(params);
            push_uleb(&mut ty_sec, u64::try_from(results.len()).unwrap_or(0));
            ty_sec.extend_from_slice(results);
        }
        push_section(&mut wasm, 1, &ty_sec);

        let imp_count = 6_usize
            .saturating_add(self.extra_global_imports.len())
            .saturating_add(self.func_imports.len())
            .saturating_add(self.tag_imports.len());
        let mut imps = Vec::new();
        push_uleb(&mut imps, u64::try_from(imp_count).unwrap_or(0));
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "memory");
        imps.extend_from_slice(&[0x02, 0x04, 0x00]);
        push_str(&mut imps, "env");
        push_str(&mut imps, "__indirect_function_table");
        imps.extend_from_slice(&[0x01, 0x70, 0x04, 0x00]);
        let push_glob = |out: &mut Vec<u8>, m: &str, n: &str, mutab: u8| {
            push_str(out, m);
            push_str(out, n);
            out.extend_from_slice(&[0x03, 0x7e, mutab]);
        };
        for (m, n, mutab) in [
            ("env", "__memory_base", 0x00_u8),
            ("env", "__table_base", 0x00),
            ("env", "__stack_pointer", 0x01),
            ("submilli", "__kernel_block", 0x01),
        ] {
            push_glob(&mut imps, m, n, mutab);
        }
        for &(m, n) in &self.extra_global_imports {
            push_glob(&mut imps, m, n, 0x01);
        }
        for &(m, n, ty_idx) in &self.func_imports {
            push_str(&mut imps, m);
            push_str(&mut imps, n);
            imps.push(0x00);
            push_uleb(&mut imps, u64::from(ty_idx));
        }
        for &(m, n, ty_idx) in &self.tag_imports {
            push_str(&mut imps, m);
            push_str(&mut imps, n);
            imps.extend_from_slice(&[0x04, 0x00]);
            push_uleb(&mut imps, u64::from(ty_idx));
        }
        push_section(&mut wasm, 2, &imps);

        let mut fn_sec = Vec::new();
        push_uleb(&mut fn_sec, u64::try_from(self.funcs.len()).unwrap_or(0));
        for f in &self.funcs {
            push_uleb(&mut fn_sec, u64::from(f.ty));
        }
        push_section(&mut wasm, 3, &fn_sec);

        if !self.defined_globals.is_empty() {
            let mut globs = Vec::new();
            push_uleb(&mut globs, u64::try_from(self.defined_globals.len()).unwrap_or(0));
            for &(is_mut, init_v, _) in &self.defined_globals {
                globs.extend_from_slice(&[0x7e, u8::from(is_mut), 0x42]);
                push_sleb(&mut globs, init_v);
                globs.push(0x0b);
            }
            push_section(&mut wasm, 6, &globs);
        }

        let fn_base = u64::try_from(self.func_imports.len()).unwrap_or(0);
        let glob_base = u64::try_from(4_usize.saturating_add(self.extra_global_imports.len()))
            .unwrap_or(4);
        let exported_fn_cnt = self.funcs.iter().filter(|f| !f.export.is_empty()).count();
        let exported_glob_cnt = self.defined_globals.iter().filter(|g| !g.2.is_empty()).count();
        let mut exps = Vec::new();
        push_uleb(&mut exps, u64::try_from(exported_fn_cnt.saturating_add(exported_glob_cnt)).unwrap_or(0));
        for (i, f) in self.funcs.iter().enumerate() {
            if !f.export.is_empty() {
                push_str(&mut exps, f.export);
                exps.push(0x00);
                push_uleb(&mut exps, fn_base.saturating_add(u64::try_from(i).unwrap_or(0)));
            }
        }
        for (i, &(_, _, exp_name)) in self.defined_globals.iter().enumerate() {
            if !exp_name.is_empty() {
                push_str(&mut exps, exp_name);
                exps.push(0x03);
                push_uleb(&mut exps, glob_base.saturating_add(u64::try_from(i).unwrap_or(0)));
            }
        }
        push_section(&mut wasm, 7, &exps);

        if !self.elem_funcs.is_empty() {
            let mut elem = vec![0x01, 0x00, 0x23, 0x01, 0x0b];
            push_uleb(&mut elem, u64::try_from(self.elem_funcs.len()).unwrap_or(0));
            for &def_idx in &self.elem_funcs {
                push_uleb(&mut elem, fn_base.saturating_add(u64::from(def_idx)));
            }
            push_section(&mut wasm, 9, &elem);
        }

        let mut code = Vec::new();
        push_uleb(&mut code, u64::try_from(self.funcs.len()).unwrap_or(0));
        for f in &self.funcs {
            let mut fb = Vec::new();
            push_uleb(&mut fb, u64::try_from(f.locals.len()).unwrap_or(0));
            for &(cnt, ty) in &f.locals {
                push_uleb(&mut fb, u64::from(cnt));
                fb.push(ty);
            }
            fb.extend_from_slice(&f.body);
            fb.push(0x0b);
            push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
            code.extend_from_slice(&fb);
        }
        push_section(&mut wasm, 10, &code);
        if self.rodata.is_empty() {
            wasm
        } else {
            let mut data = Vec::new();
            push_uleb(&mut data, u64::try_from(self.rodata.len()).unwrap_or(0));
            for (off, bytes) in &self.rodata {
                data.extend_from_slice(&[0x00, 0x23, 0x00]);
                if *off != 0 {
                    data.push(0x42);
                    push_sleb(&mut data, *off);
                    data.push(0x7c);
                }
                data.push(0x0b);
                push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
                data.extend_from_slice(bytes);
            }
            push_section(&mut wasm, 11, &data);
            passive_data(&wasm)
        }
    }
}
