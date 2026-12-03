//! Binary Wasm section and ABI v2 module encoding helpers for `WasmProg`.

#![allow(dead_code, clippy::panic)]

use wasmos_abi::TargetHeader;

use super::passive_data::passive_data;

/// An imported function: `linux.SYS_*`, or any other the program names.
pub(crate) struct ImportFunc {
    pub(crate) module: &'static str,
    pub(crate) name: String,
    pub(crate) params: Vec<u8>,
    pub(crate) results: Vec<u8>,
}

pub(crate) struct HelperFunc {
    pub(crate) export_name: Option<&'static str>,
    pub(crate) params: Vec<u8>,
    pub(crate) results: Vec<u8>,
    pub(crate) locals: Vec<(u32, u8)>,
    pub(crate) body: Vec<u8>,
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_wasm_module(
    flags: u32,
    mem_min_pages: u64,
    import_kernel_block: bool,
    syscalls: &[ImportFunc],
    extra_funcs: &[HelperFunc],
    table_funcs: &[u32],
    tags: u32,
    locals: &[u8],
    body: &[u8],
    data_segs: &[(i64, Vec<u8>)],
) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    // Section 0: `submilli.target`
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
    push_section(&mut wasm, 0, &custom);

    // Section 1: Types
    let mut types = Vec::new();
    // The last type is that of every tag: one `i64`, as `__c_longjmp` has (`docs/abi.md` §11).
    let tag_type = 1_usize.saturating_add(syscalls.len()).saturating_add(extra_funcs.len());
    let total_types = tag_type.saturating_add(usize::from(tags > 0));
    push_uleb(&mut types, u64::try_from(total_types).unwrap_or(0));
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    for imp in syscalls {
        types.push(0x60);
        push_uleb(&mut types, u64::try_from(imp.params.len()).unwrap_or(0));
        types.extend_from_slice(&imp.params);
        push_uleb(&mut types, u64::try_from(imp.results.len()).unwrap_or(0));
        types.extend_from_slice(&imp.results);
    }
    for hf in extra_funcs {
        types.push(0x60);
        push_uleb(&mut types, u64::try_from(hf.params.len()).unwrap_or(0));
        types.extend_from_slice(&hf.params);
        push_uleb(&mut types, u64::try_from(hf.results.len()).unwrap_or(0));
        types.extend_from_slice(&hf.results);
    }
    if tags > 0 {
        types.extend_from_slice(&[0x60, 0x01, 0x7e, 0x00]);
    }
    push_section(&mut wasm, 1, &types);

    // Section 2: Imports
    let imp_count = 1_usize
        .saturating_add(usize::from(import_kernel_block))
        .saturating_add(syscalls.len());
    let mut imps = Vec::new();
    push_uleb(&mut imps, u64::try_from(imp_count).unwrap_or(0));
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04]);
    push_uleb(&mut imps, mem_min_pages);

    if import_kernel_block {
        push_str(&mut imps, "submilli");
        push_str(&mut imps, "__kernel_block");
        imps.extend_from_slice(&[0x03, 0x7e, 0x01]);
    }

    for (i, imp) in syscalls.iter().enumerate() {
        push_str(&mut imps, imp.module);
        push_str(&mut imps, &imp.name);
        imps.push(0x00);
        push_uleb(&mut imps, u64::try_from(i.saturating_add(1)).unwrap_or(1));
    }
    push_section(&mut wasm, 2, &imps);

    // Section 3: Functions (`_start` + `extra_funcs`)
    let def_count = 1_usize.saturating_add(extra_funcs.len());
    let mut funcs = Vec::new();
    push_uleb(&mut funcs, u64::try_from(def_count).unwrap_or(1));
    push_uleb(&mut funcs, 0);
    for i in 0..extra_funcs.len() {
        let ty_idx = 1_usize.saturating_add(syscalls.len()).saturating_add(i);
        push_uleb(&mut funcs, u64::try_from(ty_idx).unwrap_or(0));
    }
    push_section(&mut wasm, 3, &funcs);

    // Section 4: Optional table (slot 1 = sentinel/unused, slot 2.. = table_funcs)
    if !table_funcs.is_empty() {
        let min_slots = u64::try_from(table_funcs.len().saturating_add(4)).unwrap_or(8);
        let mut tab = Vec::new();
        push_uleb(&mut tab, 1);
        tab.extend_from_slice(&[0x70, 0x04]);
        push_uleb(&mut tab, min_slots);
        push_section(&mut wasm, 4, &tab);
    }

    // Section 13: Tags, which come before the globals
    if tags > 0 {
        let mut sec = Vec::new();
        push_uleb(&mut sec, u64::from(tags));
        for _ in 0..tags {
            sec.push(0x00);
            push_uleb(&mut sec, u64::try_from(tag_type).unwrap_or(0));
        }
        push_section(&mut wasm, 13, &sec);
    }

    // Section 6: Globals (`__stack_pointer`, `__tls_base`)
    let glob_base = u64::from(import_kernel_block);
    let init_sp =
        i64::try_from(mem_min_pages.clamp(2, 6).saturating_mul(0x1_0000)).unwrap_or(0x2_0000);
    let mut globs = Vec::new();
    push_uleb(&mut globs, 2);
    for init_val in [init_sp, 0x1_0000_i64] {
        globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
        push_sleb(&mut globs, init_val);
        globs.push(0x0b);
    }
    push_section(&mut wasm, 6, &globs);

    // Section 7: Exports
    let start_fn_idx = u64::try_from(syscalls.len()).unwrap_or(0);
    let named_helpers: Vec<(u64, &'static str)> = extra_funcs
        .iter()
        .enumerate()
        .filter_map(|(i, hf)| {
            hf.export_name
                .map(|n| (start_fn_idx.saturating_add(u64::try_from(i).unwrap_or(0)).saturating_add(1), n))
        })
        .collect();
    let mut exps = Vec::new();
    let exp_count = 3_u64
        .saturating_add(u64::from(!table_funcs.is_empty()))
        .saturating_add(u64::try_from(named_helpers.len()).unwrap_or(0));
    push_uleb(&mut exps, exp_count);
    for (name, kind, idx) in [
        ("_start", 0x00_u8, start_fn_idx),
        ("__stack_pointer", 0x03, glob_base),
        ("__tls_base", 0x03, glob_base.saturating_add(1)),
    ] {
        push_str(&mut exps, name);
        exps.push(kind);
        push_uleb(&mut exps, idx);
    }
    for (fn_idx, name) in named_helpers {
        push_str(&mut exps, name);
        exps.push(0x00);
        push_uleb(&mut exps, fn_idx);
    }
    if !table_funcs.is_empty() {
        push_str(&mut exps, "__indirect_function_table");
        exps.extend_from_slice(&[0x01, 0x00]);
    }
    push_section(&mut wasm, 7, &exps);

    // Section 9: Elements (populate table starting at index 2 so 0=null, 1=sentinel)
    if !table_funcs.is_empty() {
        let mut elem = Vec::new();
        push_uleb(&mut elem, 1);
        elem.push(0x00);
        elem.push(0x42);
        push_sleb(&mut elem, 2);
        elem.push(0x0b);
        push_uleb(&mut elem, u64::try_from(table_funcs.len()).unwrap_or(0));
        for &def_off in table_funcs {
            push_uleb(&mut elem, start_fn_idx.saturating_add(u64::from(def_off)));
        }
        push_section(&mut wasm, 9, &elem);
    }

    // Section 10: Code
    let mut code = Vec::new();
    push_uleb(&mut code, u64::try_from(def_count).unwrap_or(1));

    let mut f0 = Vec::new();
    push_uleb(&mut f0, u64::try_from(locals.len()).unwrap_or(0));
    for &lty in locals {
        push_uleb(&mut f0, 1);
        f0.push(lty);
    }
    f0.extend_from_slice(body);
    f0.push(0x0b);
    push_uleb(&mut code, u64::try_from(f0.len()).unwrap_or(0));
    code.extend_from_slice(&f0);

    for hf in extra_funcs {
        let mut fb = Vec::new();
        push_uleb(&mut fb, u64::try_from(hf.locals.len()).unwrap_or(0));
        for &(cnt, lty) in &hf.locals {
            push_uleb(&mut fb, u64::from(cnt));
            fb.push(lty);
        }
        fb.extend_from_slice(&hf.body);
        fb.push(0x0b);
        push_uleb(&mut code, u64::try_from(fb.len()).unwrap_or(0));
        code.extend_from_slice(&fb);
    }
    push_section(&mut wasm, 10, &code);

    // Section 11: Data
    if !data_segs.is_empty() {
        let mut data = Vec::new();
        push_uleb(&mut data, u64::try_from(data_segs.len()).unwrap_or(0));
        for (addr, bytes) in data_segs {
            data.push(0x00);
            data.push(0x42);
            push_sleb(&mut data, *addr);
            data.push(0x0b);
            push_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
            data.extend_from_slice(bytes);
        }
        push_section(&mut wasm, 11, &data);
    }

    // The loader refuses active data segments (`docs/abi.md` §2.2).
    passive_data(&wasm)
}
