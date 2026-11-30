//! Minimal valid Wasm `name` section and DWARF v4 `.debug_abbrev`/`.debug_info`/`.debug_line`
//! builders for crash-backtrace and `SYS_backtrace` integration tests (`SUB-2567`).

#![allow(dead_code, clippy::panic)]

use crate::wasm_builders::{push_section, push_sleb, push_str, push_uleb};

pub fn push_custom_section(wasm: &mut Vec<u8>, name: &str, payload: &[u8]) {
    let mut custom = Vec::with_capacity(name.len().saturating_add(payload.len()).saturating_add(8));
    push_str(&mut custom, name);
    custom.extend_from_slice(payload);
    push_section(wasm, 0, &custom);
}

pub fn push_name_section(wasm: &mut Vec<u8>, func_names: &[(u32, &str)]) {
    let mut sub = Vec::new();
    push_uleb(&mut sub, u64::try_from(func_names.len()).unwrap_or(0));
    for &(idx, name) in func_names {
        push_uleb(&mut sub, u64::from(idx));
        push_str(&mut sub, name);
    }
    let mut payload = Vec::new();
    payload.push(1); // subsection 1: function names
    push_uleb(&mut payload, u64::try_from(sub.len()).unwrap_or(0));
    payload.extend_from_slice(&sub);
    push_custom_section(wasm, "name", &payload);
}

fn read_uleb(bytes: &[u8], pos: &mut usize) -> u64 {
    let mut out = 0_u64;
    let mut shift = 0_u32;
    while let Some(&b) = bytes.get(*pos) {
        *pos = pos.saturating_add(1);
        out |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift = shift.saturating_add(7);
    }
    out
}

/// Returns `(code_rel_start, code_rel_end)` for each defined function in `wasm`.
pub fn find_defined_func_code_ranges(wasm: &[u8]) -> Vec<(u32, u32)> {
    let mut pos = 8_usize; // skip magic + version
    while pos < wasm.len() {
        let sec_id = wasm.get(pos).copied().unwrap_or(0);
        pos = pos.saturating_add(1);
        let sec_len = usize::try_from(read_uleb(wasm, &mut pos)).unwrap_or(0);
        let sec_start = pos;
        let sec_end = sec_start.saturating_add(sec_len);
        if sec_id == 10 {
            let mut p = sec_start;
            let count = usize::try_from(read_uleb(wasm, &mut p)).unwrap_or(0);
            let mut ranges = Vec::with_capacity(count);
            for _ in 0..count {
                let body_len = usize::try_from(read_uleb(wasm, &mut p)).unwrap_or(0);
                let body_start = p.saturating_sub(sec_start);
                let body_end = body_start.saturating_add(body_len);
                ranges.push((
                    u32::try_from(body_start).unwrap_or(0),
                    u32::try_from(body_end).unwrap_or(0),
                ));
                p = p.saturating_add(body_len);
            }
            return ranges;
        }
        pos = sec_end;
    }
    Vec::new()
}

pub struct DwarfSubprogramSpec<'a> {
    pub name: &'a str,
    pub low_pc: u32,
    pub high_pc: u32,
    pub file_idx: u64,
    pub line: u64,
    pub col: u64,
    pub inlined: Option<(&'a str, u64, u64, u64)>,
}

/// Appends minimal valid DWARF v4 `.debug_abbrev`, `.debug_info`, and `.debug_line` sections.
pub fn append_dwarf_v4_sections(
    wasm: &mut Vec<u8>,
    files: &[&str],
    subs: &[DwarfSubprogramSpec<'_>],
) {
    let cu_low = subs.iter().map(|s| s.low_pc).min().unwrap_or(0);
    let cu_high = subs
        .iter()
        .map(|s| s.high_pc)
        .max()
        .unwrap_or(cu_low.saturating_add(1));

    let mut abbrev = Vec::new();
    // 1: DW_TAG_compile_unit (0x11), has children
    abbrev.extend_from_slice(&[1, 0x11, 1, 0x10, 0x17, 0x11, 0x01, 0x12, 0x06, 0, 0]);
    // 2: DW_TAG_subprogram (0x2e), has children
    abbrev.extend_from_slice(&[2, 0x2e, 1, 0x03, 0x08, 0x11, 0x01, 0x12, 0x06, 0, 0]);
    // 3: DW_TAG_subprogram (0x2e), no children (abstract origin)
    abbrev.extend_from_slice(&[3, 0x2e, 0, 0x03, 0x08, 0, 0]);
    // 4: DW_TAG_inlined_subroutine (0x1d), no children
    abbrev.extend_from_slice(&[
        4, 0x1d, 0, 0x31, 0x13, 0x11, 0x01, 0x12, 0x06, 0x58, 0x0b, 0x59, 0x0b, 0x57, 0x0b, 0, 0,
    ]);
    abbrev.push(0);

    let mut info_body = Vec::new();
    info_body.extend_from_slice(&4_u16.to_le_bytes()); // version
    info_body.extend_from_slice(&0_u32.to_le_bytes()); // abbrev offset
    info_body.push(4); // address_size

    info_body.push(1);
    info_body.extend_from_slice(&0_u32.to_le_bytes()); // DW_AT_stmt_list
    info_body.extend_from_slice(&cu_low.to_le_bytes());
    info_body.extend_from_slice(&cu_high.saturating_sub(cu_low).to_le_bytes());

    let mut abstract_offs = Vec::with_capacity(subs.len());
    for spec in subs {
        if let Some((inl_name, _, _, _)) = spec.inlined {
            let die_off = u32::try_from(info_body.len().saturating_add(4)).unwrap_or(0);
            info_body.push(3);
            info_body.extend_from_slice(inl_name.as_bytes());
            info_body.push(0);
            abstract_offs.push(Some(die_off));
        } else {
            abstract_offs.push(None);
        }
    }

    for (spec, abs_off) in subs.iter().zip(abstract_offs.iter()) {
        let len = spec.high_pc.saturating_sub(spec.low_pc);
        info_body.push(2);
        info_body.extend_from_slice(spec.name.as_bytes());
        info_body.push(0);
        info_body.extend_from_slice(&spec.low_pc.to_le_bytes());
        info_body.extend_from_slice(&len.to_le_bytes());
        if let (Some(&origin_off), Some((_, call_file, call_line, call_col))) =
            (abs_off.as_ref(), spec.inlined)
        {
            info_body.push(4);
            info_body.extend_from_slice(&origin_off.to_le_bytes());
            info_body.extend_from_slice(&spec.low_pc.to_le_bytes());
            info_body.extend_from_slice(&len.to_le_bytes());
            push_uleb(&mut info_body, call_file);
            push_uleb(&mut info_body, call_line);
            push_uleb(&mut info_body, call_col);
        }
        info_body.push(0);
    }
    info_body.push(0);

    let mut info = Vec::new();
    info.extend_from_slice(&u32::try_from(info_body.len()).unwrap_or(0).to_le_bytes());
    info.extend_from_slice(&info_body);

    let mut hdr = vec![1, 1, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];
    hdr.push(0);
    for &f in files {
        hdr.extend_from_slice(f.as_bytes());
        hdr.extend_from_slice(&[0, 0, 0, 0]);
    }
    hdr.push(0);

    let mut prog = Vec::new();
    for spec in subs {
        let len = spec.high_pc.saturating_sub(spec.low_pc);
        prog.extend_from_slice(&[0x00, 0x05, 0x02]);
        prog.extend_from_slice(&spec.low_pc.to_le_bytes());
        prog.push(0x04);
        push_uleb(&mut prog, spec.file_idx);
        prog.push(0x03);
        push_sleb(
            &mut prog,
            i64::try_from(spec.line).unwrap_or(1).saturating_sub(1),
        );
        prog.push(0x05);
        push_uleb(&mut prog, spec.col);
        prog.push(0x01);
        prog.push(0x02);
        push_uleb(&mut prog, u64::from(len));
        prog.extend_from_slice(&[0x00, 0x01, 0x01]);
    }

    let mut line_body = Vec::new();
    line_body.extend_from_slice(&4_u16.to_le_bytes());
    line_body.extend_from_slice(&u32::try_from(hdr.len()).unwrap_or(0).to_le_bytes());
    line_body.extend_from_slice(&hdr);
    line_body.extend_from_slice(&prog);

    let mut line = Vec::new();
    line.extend_from_slice(&u32::try_from(line_body.len()).unwrap_or(0).to_le_bytes());
    line.extend_from_slice(&line_body);

    push_custom_section(wasm, ".debug_abbrev", &abbrev);
    push_custom_section(wasm, ".debug_info", &info);
    push_custom_section(wasm, ".debug_line", &line);
}
