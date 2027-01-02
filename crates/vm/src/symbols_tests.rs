//! Tests of [`super::ModuleSymbols`].

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use wasmos_wasm_engine::{Config, Engine, Module};

use super::ModuleSymbols;

/// The body of the first function the module defines: `i32.const 42; drop; end`.
const FIRST: &[u8] = &[0x00, 0x41, 0x2a, 0x1a, 0x0b];
/// The body of the second: `nop; i32.const 43; drop; end`.
const SECOND: &[u8] = &[0x00, 0x01, 0x41, 0x2b, 0x1a, 0x0b];

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    out.push(u8::try_from(payload.len()).unwrap_or_else(|_| panic!("a section of one length byte")));
    out.extend_from_slice(payload);
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    out.push(u8::try_from(name.len()).unwrap_or_else(|_| panic!("a short name")));
    out.extend_from_slice(name.as_bytes());
}

/// A module that imports `env.host` and defines two functions, with a `name` section that
/// names all three (`host`, `first`, `second`).
fn named_wasm() -> Vec<u8> {
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    push_section(&mut out, 1, &[0x01, 0x60, 0x00, 0x00]);
    let mut imports = vec![0x01];
    push_name(&mut imports, "env");
    push_name(&mut imports, "host");
    imports.extend_from_slice(&[0x00, 0x00]);
    push_section(&mut out, 2, &imports);
    push_section(&mut out, 3, &[0x02, 0x00, 0x00]);
    let mut code = vec![0x02];
    for body in [FIRST, SECOND] {
        code.push(u8::try_from(body.len()).unwrap_or(0));
        code.extend_from_slice(body);
    }
    push_section(&mut out, 10, &code);
    let mut funcs = vec![0x03];
    for (index, name) in [(0_u8, "host"), (1, "first"), (2, "second")] {
        funcs.push(index);
        push_name(&mut funcs, name);
    }
    let mut names = Vec::new();
    push_name(&mut names, "name");
    // A subsection this reader skips (the module's name), then the functions'.
    push_section(&mut names, 0, &[0x01, b'm']);
    push_section(&mut names, 1, &funcs);
    push_section(&mut out, 0, &names);
    out
}

fn compiled(wasm: &[u8]) -> Module {
    let engine = Engine::new(&Config::default()).unwrap_or_else(|e| panic!("engine: {e}"));
    Module::new(&engine, wasm).unwrap_or_else(|e| panic!("module: {e}"))
}

/// Where `body` is in `wasm`.
fn offset_of(wasm: &[u8], body: &[u8]) -> u64 {
    let at = wasm.windows(body.len()).position(|window| window == body);
    at.unwrap_or_else(|| panic!("the body is in the binary")) as u64
}

/// Asks `symbols` everything it answers, for the functions there are and some there are not.
fn ask_everything(symbols: &ModuleSymbols) {
    for func in [0, 1, 2, 3, u32::MAX] {
        let _ = symbols.func_name(func);
        let _ = symbols.func_start(func);
        for location in [None, Some(0), Some(30), Some(u32::MAX)] {
            let _ = symbols.func_offset(func, location);
        }
    }
    let _ = symbols.first_start();
    let _ = symbols.funcs().count();
    let _ = symbols.encode();
    if let Some(lines) = symbols.lines() {
        let _ = lines.at(0);
        let _ = lines.at(u32::MAX);
    }
}

#[test]
fn a_wasm_module_gives_the_names_the_starts_and_the_offsets_of_its_functions() {
    let wasm = named_wasm();
    let module = compiled(&wasm);
    let (first, second) = (offset_of(&wasm, FIRST), offset_of(&wasm, SECOND));
    let symbols = ModuleSymbols::of_wasm(&wasm, &module);

    // A function is counted as the module counts it: the imported one is function 0.
    assert_eq!(symbols.func_name(0), Some("host"));
    assert_eq!(symbols.func_name(1), Some("first"));
    assert_eq!(symbols.func_name(2), Some("second"));
    assert_eq!(symbols.func_name(3), None);

    // A function starts where its body does, after the body's size; an imported function
    // has no body in the file.
    assert_eq!(symbols.func_start(0), None);
    assert_eq!(symbols.func_start(1), Some(first));
    assert_eq!(symbols.func_start(2), Some(second));
    assert_eq!(symbols.func_start(3), None);
    assert_eq!(symbols.first_start(), Some(first));
    assert_eq!(second, first + FIRST.len() as u64 + 1, "one byte of size between the bodies");

    let location = |at: u64| Some(u32::try_from(at).unwrap_or(u32::MAX));
    assert_eq!(symbols.func_offset(1, location(first)), Some(0));
    assert_eq!(symbols.func_offset(1, location(first + 3)), Some(3));
    assert_eq!(symbols.func_offset(2, location(second + 2)), Some(2));
    assert_eq!(symbols.func_offset(2, location(second - 1)), None, "a location before the function");
    assert_eq!(symbols.func_offset(1, None), None, "a frame without a location");
    assert_eq!(symbols.func_offset(0, location(first)), None, "a function without a start");

    let funcs: Vec<_> = symbols.funcs().collect();
    assert_eq!(funcs, vec![(1, "first", first), (2, "second", second)]);
    assert!(!symbols.own_code());
    assert!(!symbols.has_lines());
    assert!(symbols.lines().is_none());

    // Kept with the module, the symbols are found from it.
    assert!(ModuleSymbols::of(&module).is_none());
    symbols.attach(&module);
    let kept = ModuleSymbols::of(&module).unwrap_or_else(|| panic!("the symbols are kept with the module"));
    assert_eq!((kept.func_name(2), kept.func_start(2)), (Some("second"), Some(second)));
}

#[test]
fn a_binary_cut_short_anywhere_does_not_panic_and_says_nothing_wrong() {
    let wasm = named_wasm();
    let module = compiled(&wasm);
    let (first, second) = (offset_of(&wasm, FIRST), offset_of(&wasm, SECOND));
    for len in 0..=wasm.len() {
        let cut = wasm.get(..len).unwrap_or(&[]);
        let symbols = ModuleSymbols::of_wasm(cut, &module);
        ask_everything(&symbols);
        // What cannot be read is missing, and what is there is what the whole file says.
        assert!(symbols.func_start(1).is_none_or(|start| start == first), "cut at {len}");
        assert!(symbols.func_start(2).is_none_or(|start| start == second), "cut at {len}");
        assert!(symbols.func_name(1).is_none_or(|name| name == "first"), "cut at {len}");
        assert_eq!(symbols.func_start(0), None);
    }
    // The same for a file with one byte that says something else: a length that reaches past
    // the end, a count of more than there is, a name that is not text.
    for at in 8..wasm.len() {
        for byte in [0x00, 0x7f, 0x80, 0xff] {
            let mut bent = wasm.clone();
            if let Some(slot) = bent.get_mut(at) {
                *slot = byte;
            }
            ask_everything(&ModuleSymbols::of_wasm(&bent, &module));
        }
    }
}

fn of_a_translated_file(own_code: bool) -> ModuleSymbols {
    ModuleSymbols::of_elf(
        vec!["_start".to_string(), String::new(), "helper".to_string()],
        vec![Some(0x40_0000), None, Some(0x40_0040)],
        own_code,
        if own_code { vec![7, 0, 9] } else { Vec::new() },
        vec![(".debug_info".to_string(), vec![1, 2, 3]), (".debug_line".to_string(), Vec::new())],
    )
}

#[test]
fn the_symbols_of_a_translated_file_are_the_same_after_encode_and_decode() {
    for own_code in [true, false] {
        let symbols = of_a_translated_file(own_code);
        let bytes = symbols.encode().unwrap_or_else(|| panic!("a translated file's symbols are encoded"));
        let back = ModuleSymbols::decode(&bytes).unwrap_or_else(|| panic!("what encode wrote is decoded"));
        assert_eq!(back.encode(), Some(bytes));
        assert_eq!(back.own_code(), own_code);
        assert_eq!(back.register_map(), symbols.register_map());
        assert_eq!(back.register_map().is_empty(), !own_code);
        for both in [&symbols, &back] {
            assert_eq!(both.func_name(0), Some("_start"));
            assert_eq!(both.func_name(1), None, "a function of the module's own has no name");
            assert_eq!(both.func_name(2), Some("helper"));
            assert_eq!(both.func_name(3), None);
            assert_eq!(both.func_start(0), Some(0x40_0000));
            assert_eq!(both.func_start(1), None);
            assert_eq!(both.func_start(2), Some(0x40_0040));
            assert_eq!(both.first_start(), Some(0x40_0000));
            assert_eq!(both.func_offset(2, Some(0x40_0048)), Some(8));
            assert_eq!(both.func_offset(2, Some(0x40_0000)), None, "a location before the function");
            // A frame in a function without instructions of the file is at its start.
            assert_eq!(both.func_offset(1, Some(0x40_0048)), Some(0));
            assert_eq!(both.func_offset(0, None), Some(0));
            assert_eq!(both.funcs().collect::<Vec<_>>(), vec![(0, "_start", 0x40_0000), (2, "helper", 0x40_0040)]);
            assert!(both.has_lines());
            // Debugging information that is not that gives no lines, and no panic.
            ask_everything(both);
        }
    }
    let bare = ModuleSymbols::of_elf(Vec::new(), Vec::new(), false, Vec::new(), Vec::new());
    let back = bare.encode().and_then(|bytes| ModuleSymbols::decode(&bytes));
    let back = back.unwrap_or_else(|| panic!("the symbols of a file without any round trip"));
    assert_eq!((back.first_start(), back.has_lines(), back.funcs().count()), (None, false, 0));
}

#[test]
fn decode_of_what_encode_did_not_write_is_none() {
    assert!(ModuleSymbols::decode(&[]).is_none());
    assert!(ModuleSymbols::decode(b"\0asm\x01\0\0\0").is_none());
    assert!(ModuleSymbols::decode(&[0xff; 64]).is_none());
    let bytes = of_a_translated_file(true).encode().unwrap_or_default();
    assert!(!bytes.is_empty());
    // Every part of it is needed, and nothing may follow it.
    for len in 0..bytes.len() {
        assert!(ModuleSymbols::decode(bytes.get(..len).unwrap_or(&[])).is_none(), "cut at {len}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(ModuleSymbols::decode(&longer).is_none());
    // Another version of the format is not this one.
    let mut other = bytes.clone();
    if let Some(slot) = other.get_mut(0) {
        *slot ^= 1;
    }
    assert!(ModuleSymbols::decode(&other).is_none());
    // A count or a length of more than there is reads nothing and allocates nothing for it.
    for at in 0..bytes.len() {
        let mut huge = bytes.clone();
        for slot in huge.iter_mut().skip(at).take(8) {
            *slot = 0xff;
        }
        if let Some(symbols) = ModuleSymbols::decode(&huge) {
            ask_everything(&symbols);
        }
    }
    // A name that is not text.
    let mut not_text = bytes;
    let name_at = not_text.windows(6).position(|w| w == b"_start").unwrap_or_else(|| panic!("the name is there"));
    if let Some(slot) = not_text.get_mut(name_at) {
        *slot = 0xff;
    }
    assert!(ModuleSymbols::decode(&not_text).is_none());
}

#[test]
fn the_symbols_of_a_wasm_module_are_not_encoded() {
    let wasm = named_wasm();
    let module = compiled(&wasm);
    assert!(ModuleSymbols::of_wasm(&wasm, &module).encode().is_none());
}
