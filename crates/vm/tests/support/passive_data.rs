//! Turns the active data segments of a hand-encoded test module into passive ones.
//!
//! ABI v2 modules carry no active data segments (`docs/abi.md` §2.2), and the loader refuses
//! one that does. The test builders are easier to read when they say "these bytes at this
//! address", so they keep encoding active segments and pass the module through
//! [`passive_data`] last. It makes every segment passive and appends a start function that
//! copies each one to its address with `memory.init`, which is how the toolchain's
//! `__wasm_init_memory` does it. The bytes land at the same point of instantiation as before.

#![allow(dead_code, clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

struct Section {
    id: u8,
    body: Vec<u8>,
}

/// One data segment: the offset expression of an active one (without its `end`) and the
/// memory it names, and the bytes.
struct Segment {
    active: Option<(Vec<u8>, u64)>,
    bytes: Vec<u8>,
}

fn uleb(bytes: &[u8], pos: &mut usize) -> u64 {
    let (mut val, mut shift) = (0_u64, 0_u32);
    loop {
        let byte = *bytes.get(*pos).unwrap_or_else(|| panic!("truncated LEB128"));
        *pos += 1;
        val |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return val;
        }
        shift += 7;
    }
}

fn push_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        out.push(if val == 0 { byte } else { byte | 0x80 });
        if val == 0 {
            return;
        }
    }
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: u64) -> &'a [u8] {
    let start = *pos;
    *pos += usize::try_from(len).unwrap_or_else(|_| panic!("length overflows usize"));
    bytes.get(start..*pos).unwrap_or_else(|| panic!("truncated module"))
}

fn split(wasm: &[u8]) -> Vec<Section> {
    assert_eq!(wasm.get(..8), Some(&b"\0asm\x01\0\0\0"[..]), "not a Wasm module");
    let mut pos = 8;
    let mut sections = Vec::new();
    while pos < wasm.len() {
        let id = wasm[pos];
        pos += 1;
        let len = uleb(wasm, &mut pos);
        sections.push(Section { id, body: take(wasm, &mut pos, len).to_vec() });
    }
    sections
}

fn join(sections: &[Section]) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    for section in sections {
        wasm.push(section.id);
        push_uleb(&mut wasm, section.body.len() as u64);
        wasm.extend_from_slice(&section.body);
    }
    wasm
}

/// Where a section sits in the order the binary format requires. Custom sections have none.
fn rank(id: u8) -> usize {
    const ORDER: [u8; 13] = [1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11];
    ORDER.iter().position(|&known| known == id).unwrap_or(usize::MAX)
}

/// The body of section `id`, created empty in its place when the module has none.
fn section_mut(sections: &mut Vec<Section>, id: u8) -> &mut Vec<u8> {
    let at = match sections.iter().position(|s| s.id == id) {
        Some(at) => at,
        None => {
            let at = sections
                .iter()
                .position(|s| s.id != 0 && rank(s.id) > rank(id))
                .unwrap_or(sections.len());
            sections.insert(at, Section { id, body: Vec::new() });
            at
        }
    };
    &mut sections[at].body
}

/// Appends `item` to a section that is a vector, and returns the number of items before it.
fn push_item(sections: &mut Vec<Section>, id: u8, item: &[u8]) -> u64 {
    let body = section_mut(sections, id);
    let mut pos = 0;
    let count = if body.is_empty() { 0 } else { uleb(body, &mut pos) };
    let mut grown = Vec::new();
    push_uleb(&mut grown, count + 1);
    grown.extend_from_slice(&body[pos..]);
    grown.extend_from_slice(item);
    *body = grown;
    count
}

fn skip_limits(body: &[u8], pos: &mut usize) {
    let flags = uleb(body, pos);
    uleb(body, pos);
    if flags & 1 != 0 {
        uleb(body, pos);
    }
}

/// Number of functions the import section brings in. The test modules import only what the
/// builders emit: functions, `funcref` tables, memories, numeric globals and tags.
fn imported_funcs(sections: &[Section]) -> u64 {
    let Some(section) = sections.iter().find(|s| s.id == 2) else {
        return 0;
    };
    let body = &section.body;
    let mut pos = 0;
    let mut funcs = 0;
    for _ in 0..uleb(body, &mut pos) {
        for _ in 0..2 {
            let len = uleb(body, &mut pos);
            take(body, &mut pos, len);
        }
        let kind = body[pos];
        pos += 1;
        match kind {
            0x00 => {
                uleb(body, &mut pos);
                funcs += 1;
            }
            0x01 => {
                assert!(matches!(body[pos], 0x6f | 0x70), "unsupported table element type");
                pos += 1;
                skip_limits(body, &mut pos);
            }
            0x02 => skip_limits(body, &mut pos),
            0x03 => {
                assert!(matches!(body[pos], 0x7b..=0x7f), "unsupported global type");
                pos += 2;
            }
            0x04 => {
                pos += 1;
                uleb(body, &mut pos);
            }
            other => panic!("unknown import kind {other:#x}"),
        }
    }
    funcs
}

/// Reads an offset expression up to its `end` and returns it without the `end`.
fn offset_expr(body: &[u8], pos: &mut usize) -> Vec<u8> {
    let start = *pos;
    loop {
        let op = body[*pos];
        *pos += 1;
        match op {
            0x0b => return body[start..*pos - 1].to_vec(),
            // i32.const, i64.const and global.get take one LEB128, whose length does not
            // depend on its signedness.
            0x41 | 0x42 | 0x23 => {
                uleb(body, pos);
            }
            // i32 and i64 add, sub and mul (extended constant expressions).
            0x6a..=0x6c | 0x7c..=0x7e => {}
            other => panic!("unsupported instruction {other:#x} in a data segment offset"),
        }
    }
}

fn segments(body: &[u8]) -> Vec<Segment> {
    let mut pos = 0;
    (0..uleb(body, &mut pos))
        .map(|_| {
            let active = match uleb(body, &mut pos) {
                0 => Some((offset_expr(body, &mut pos), 0)),
                1 => None,
                2 => {
                    let memory = uleb(body, &mut pos);
                    Some((offset_expr(body, &mut pos), memory))
                }
                other => panic!("unknown data segment flag {other}"),
            };
            let len = uleb(body, &mut pos);
            Segment { active, bytes: take(body, &mut pos, len).to_vec() }
        })
        .collect()
}

/// Returns `wasm` with every active data segment made passive and copied to its address by
/// a start function. A module without active segments is returned unchanged.
pub fn passive_data(wasm: &[u8]) -> Vec<u8> {
    let mut sections = split(wasm);
    let Some(data) = sections.iter().find(|s| s.id == 11) else {
        return wasm.to_vec();
    };
    let segments = segments(&data.body);
    if segments.iter().all(|s| s.active.is_none()) {
        return wasm.to_vec();
    }
    assert!(
        sections.iter().all(|s| s.id != 8),
        "passive_data adds the start function, the module must not have one"
    );

    // `(func)`: for each active segment, `<offset> i32.const 0 i32.const <len> memory.init`.
    let mut init = vec![0x00];
    let mut data_body = Vec::new();
    push_uleb(&mut data_body, segments.len() as u64);
    for (index, segment) in segments.iter().enumerate() {
        if let Some((offset, memory)) = &segment.active {
            init.extend_from_slice(offset);
            init.extend_from_slice(&[0x41, 0x00, 0x41]);
            // A segment length is far below 2^31, so its unsigned and signed LEB128 agree
            // once a clear sign bit is ensured.
            let mut len = Vec::new();
            push_uleb(&mut len, segment.bytes.len() as u64);
            if len.last().is_some_and(|last| last & 0x40 != 0) {
                *len.last_mut().unwrap_or_else(|| panic!("empty LEB128")) |= 0x80;
                len.push(0x00);
            }
            init.extend_from_slice(&len);
            init.extend_from_slice(&[0xfc, 0x08]);
            push_uleb(&mut init, index as u64);
            push_uleb(&mut init, *memory);
        }
        data_body.push(0x01);
        push_uleb(&mut data_body, segment.bytes.len() as u64);
        data_body.extend_from_slice(&segment.bytes);
    }
    init.push(0x0b);

    let mut ty = Vec::new();
    push_uleb(&mut ty, push_item(&mut sections, 1, &[0x60, 0x00, 0x00]));
    let func = imported_funcs(&sections) + push_item(&mut sections, 3, &ty);
    push_uleb(section_mut(&mut sections, 8), func);
    let data_count = section_mut(&mut sections, 12);
    data_count.clear();
    push_uleb(data_count, segments.len() as u64);
    let mut code = Vec::new();
    push_uleb(&mut code, init.len() as u64);
    code.extend_from_slice(&init);
    push_item(&mut sections, 10, &code);
    *section_mut(&mut sections, 11) = data_body;
    join(&sections)
}
