//! Dynamically linked programs and the objects their linker maps (`docs/abi.md` §18.10,
//! `docs/arch.md` §8.14): the modules they translate to, and what the loader is told about
//! each file.
//!
//! `fixtures/aarch64/dyn/` is a program, a library it is linked against and one it opens, built
//! by `build.sh` there. `fixtures/aarch64/alpine/` has a dynamic linker and a program from a
//! distribution, as shipped.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use wasmos_aarch64_aot::{link, object_layout, translate, translate_object, Error, Kind};
use wasmtime_environ::wasmparser::{Parser, Payload, TypeRef, Validator, WasmFeatures};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/aarch64").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[derive(Default)]
struct Shape {
    /// Imports, as `module.name`, each with whether it is a table.
    imports: BTreeSet<String>,
    exports: BTreeSet<String>,
    imported_tables: u32,
    tables: u32,
    data_segments: u32,
}

fn shape(wasm: &[u8]) -> Shape {
    Validator::new_with_features(WasmFeatures::all())
        .validate_all(wasm)
        .unwrap_or_else(|e| panic!("the envelope is not valid WebAssembly: {e}"));
    let mut shape = Shape::default();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.unwrap_or_else(|e| panic!("parse: {e}")) {
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import = import.unwrap_or_else(|e| panic!("import: {e}"));
                    shape.imported_tables += u32::from(matches!(import.ty, TypeRef::Table(_)));
                    shape.imports.insert(format!("{}.{}", import.module, import.name));
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    shape.exports.insert(export.unwrap_or_else(|e| panic!("export: {e}")).name.to_string());
                }
            }
            Payload::TableSection(reader) => shape.tables = reader.count(),
            Payload::DataSection(reader) => shape.data_segments = reader.count(),
            _ => {}
        }
    }
    shape
}

fn linked(name: &str) -> String {
    format!("{}.{name}", link::MODULE)
}

fn register_file() -> impl Iterator<Item = String> {
    link::REGISTERS.map(|global| linked(&link::register_name(global)))
}

#[test]
fn an_executable_with_a_dynamic_linker_exports_what_objects_are_bound_to() {
    for name in ["dyn/dynamic.elf", "dyn/dynamicfixed.elf", "alpine/busybox.elf"] {
        let elf = fixture(name);
        let shape = shape(&translate(&elf).unwrap_or_else(|e| panic!("{name}: {e}")).envelope);
        for export in register_file().chain([link::DIRECTORY, link::ARRIVE, link::SIGRETURN].map(linked)) {
            assert!(shape.exports.contains(&export), "{name}: no export {export}");
        }
        assert!(shape.exports.contains("_start"), "{name}");
        // It is the program: it has the memory's contents, and imports nothing of another
        // module.
        assert!(shape.data_segments > 0, "{name}");
        assert!(!shape.imports.iter().any(|import| import.starts_with("a64.")), "{name}: {:?}", shape.imports);
        // Its own tables and then the directory.
        assert_eq!((shape.imported_tables, shape.tables), (0, 2), "{name}");

        let layout = object_layout(&elf, Kind::Executable).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(layout.interp.as_deref(), Some("/lib/ld-musl-aarch64.so.1"), "{name}");
    }
    // A dynamic linker run as a command maps other files' code too, without naming a linker.
    let linker = fixture("alpine/ld-musl-aarch64.elf");
    let layout = object_layout(&linker, Kind::Executable).unwrap_or_else(|e| panic!("{e}"));
    assert!(layout.linker && layout.interp.is_none());
    let exports = shape(&translate(&linker).unwrap_or_else(|e| panic!("the linker: {e}")).envelope).exports;
    assert!(exports.contains(&linked(link::DIRECTORY)) && exports.contains("_start"));
    // A statically linked executable has none of it, position-independent or not.
    let layout = object_layout(&fixture("process.elf"), Kind::Executable).unwrap_or_else(|e| panic!("{e}"));
    assert!(!layout.linker && layout.interp.is_none());
    let shape = shape(&translate(&fixture("torture.elf")).unwrap_or_else(|e| panic!("torture: {e}")).envelope);
    assert!(!shape.exports.contains(&linked(link::DIRECTORY)) && !shape.exports.contains(&linked(link::ARRIVE)));
    assert_eq!(shape.tables, 1);
}

#[test]
fn an_object_has_code_and_takes_everything_else_from_the_executable() {
    for name in ["dyn/libgreet.elf", "dyn/plugin.elf", "alpine/ld-musl-aarch64.elf"] {
        let elf = fixture(name);
        let translation = translate_object(&elf).unwrap_or_else(|e| panic!("{name}: {e}"));
        let shape = shape(&translation.envelope);
        for import in register_file().chain([link::DIRECTORY, link::SIGRETURN].map(linked)) {
            assert!(shape.imports.contains(&import), "{name}: no import {import}");
        }
        for import in ["submilli.memory", "submilli.__kernel_block"] {
            assert!(shape.imports.contains(import), "{name}: no import {import}");
        }
        assert_eq!(
            shape.exports.iter().filter(|export| export.starts_with("a64.")).collect::<Vec<_>>(),
            [&linked(link::ARRIVE), &linked(link::BASE_PC), &linked(link::BIAS)],
            "{name}"
        );
        // The linker writes the file's bytes to memory; the module has none of them.
        assert_eq!(shape.data_segments, 0, "{name}");
        assert_eq!((shape.imported_tables, shape.tables), (1, 1), "{name}");
    }
}

#[test]
fn an_object_is_the_same_module_wherever_it_is_loaded() {
    // Nothing about a process goes into the translation: the bytes are the cache key.
    let elf = fixture("dyn/libgreet.elf");
    let (a, b) = (translate_object(&elf), translate_object(&elf));
    assert_eq!(a.map(|t| t.envelope).ok(), b.map(|t| t.envelope).ok());
    // A dynamic linker can also be run as a program. That is another module of the same file.
    let linker = fixture("alpine/ld-musl-aarch64.elf");
    let as_program = translate(&linker).unwrap_or_else(|e| panic!("as a program: {e}")).envelope;
    let as_object = translate_object(&linker).unwrap_or_else(|e| panic!("as an object: {e}")).envelope;
    assert_ne!(as_program, as_object);
}

#[test]
fn the_layout_says_where_a_mapping_puts_the_file() {
    // lld starts the code in the middle of a page of the file: the linker maps it from the
    // start of that page, one page below the code's own.
    let layout = object_layout(&fixture("dyn/libgreet.elf"), Kind::Object).unwrap_or_else(|e| panic!("{e}"));
    let text = layout.loads.iter().find(|load| load.exec).copied().unwrap_or_else(|| panic!("no code"));
    assert!(text.offset % 4096 != 0 && text.vaddr % 4096 == text.offset % 4096, "{text:?}");
    let page = text.offset & !4095;
    let base = 0x7000_0000_u64;
    let mapped_at = base + (text.vaddr & !4095);
    assert_eq!(layout.load_base(mapped_at, page), Some(base));
    // The bytes of another segment, mapped as code, are not this file's code.
    let data = layout.loads.iter().find(|load| load.write).copied().unwrap_or_else(|| panic!("no data"));
    assert_eq!(layout.load_base(base, (data.offset + 4096) & !4095), None);
    // The code as loaded is the code as translated, moved by the bias.
    let bias = layout.bias(base);
    let (start, end) = layout.code.first().copied().unwrap_or_else(|| panic!("no code range"));
    // A table slot is sixteen bytes, so the range starts on one.
    assert!(start.wrapping_add(bias) >= (base + text.vaddr) & !15 && start < end, "{:?}", layout.code);
    // And it ends at most two slots after the code: where a handler returns to and where an
    // `svc` of generated code is made (`docs/abi.md` §18.10).
    assert!(end.wrapping_add(bias) <= base + text.vaddr + text.file_size + 32, "{:?}", layout.code);

    // GNU ld starts the file with its code: Alpine's linker is mapped from offset 0.
    let musl = object_layout(&fixture("alpine/ld-musl-aarch64.elf"), Kind::Object).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(musl.load_base(base, 0), Some(base));
    assert!(musl.entry != 0 && musl.interp.is_none());
}

#[test]
fn a_file_that_is_no_object_is_refused() {
    assert_eq!(translate_object(b"\0asm\x01\0\0\0").err(), Some(Error::NotAarch64));
    assert_eq!(object_layout(b"#!/bin/sh\n", Kind::Object).err(), Some(Error::NotAarch64));
    // An executable linked for one address cannot be mapped at another.
    let fixed = fixture("dyn/dynamicfixed.elf");
    assert!(matches!(translate_object(&fixed), Err(Error::Unsupported(_))));
    assert!(matches!(object_layout(&fixed, Kind::Object), Err(Error::Unsupported(_))));
    // Cut short anywhere, it is refused or translated, and never panics.
    let whole = fixture("dyn/plugin.elf");
    for len in (0..whole.len()).step_by(97) {
        let _ = translate_object(whole.get(..len).unwrap_or_default());
        let _ = object_layout(whole.get(..len).unwrap_or_default(), Kind::Object);
    }
}
