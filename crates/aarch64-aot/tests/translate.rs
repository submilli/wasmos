//! The translator's output and its handling of bad input, without an engine.
//!
//! Running translated code is tested where there is an engine to run it:
//! `crates/vm/tests/aarch64_elf.rs`.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use wasmos_abi::syscalls::{lookup_by_import_name, LINUX_MODULE};
use wasmos_abi::{TargetHeader, EXPORT_THREAD_START, TARGET_SECTION_NAME};
use wasmos_aarch64_aot::{translate, translate_object, Error, FINGERPRINT, TARGET_HEADER};
use wasmtime_environ::wasmparser::{Parser, Payload, TypeRef, Validator, WasmFeatures};

const FIXTURES: [&str; 8] = ["crash", "exceptions", "process", "signals", "tables", "tablesfar", "threads", "torture"];

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/aarch64")
        .join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn envelope(name: &str) -> Vec<u8> {
    translate(&fixture(name)).unwrap_or_else(|e| panic!("translate {name}: {e}")).envelope
}

/// What a module imports and exports, and its target header.
#[derive(Default)]
struct Shape {
    imports: Vec<(String, String)>,
    exports: BTreeSet<String>,
    header: Option<TargetHeader>,
    memory64: bool,
    functions: u32,
}

fn shape(wasm: &[u8]) -> Shape {
    let mut shape = Shape::default();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.unwrap_or_else(|e| panic!("parse: {e}")) {
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import = import.unwrap_or_else(|e| panic!("import: {e}"));
                    if let TypeRef::Memory(memory) = import.ty {
                        shape.memory64 = memory.memory64 && !memory.shared;
                    }
                    shape.imports.push((import.module.to_string(), import.name.to_string()));
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    shape.exports.insert(export.unwrap_or_else(|e| panic!("export: {e}")).name.to_string());
                }
            }
            Payload::FunctionSection(reader) => shape.functions = reader.count(),
            Payload::CustomSection(section) if section.name() == TARGET_SECTION_NAME => {
                shape.header = TargetHeader::decode(section.data()).ok();
            }
            _ => {}
        }
    }
    shape
}

#[test]
fn every_fixture_translates_to_a_valid_abi_v2_module_description() {
    for name in FIXTURES {
        let wasm = envelope(name);
        Validator::new_with_features(WasmFeatures::all())
            .validate_all(&wasm)
            .unwrap_or_else(|e| panic!("{name}: the envelope is not valid WebAssembly: {e}"));

        let shape = shape(&wasm);
        assert_eq!(shape.header, Some(TARGET_HEADER), "{name}");
        assert!(shape.memory64, "{name}: memory");
        assert!(shape.imports.contains(&("submilli".into(), "memory".into())), "{name}");
        assert!(shape.imports.contains(&("submilli".into(), "__kernel_block".into())), "{name}");
        // Everything else is a system call the kernel knows, imported once.
        let mut seen = BTreeSet::new();
        for (module, import) in shape.imports.iter().filter(|(module, _)| module != "submilli") {
            assert_eq!(module, LINUX_MODULE, "{name}: {module}.{import}");
            assert!(lookup_by_import_name(import).is_some(), "{name}: unknown {import}");
            assert!(seen.insert(import), "{name}: {import} is imported twice");
        }
        for export in ["_start", "__stack_pointer", "__tls_base", "a64.x1", "a64.sp", "a64.nzcv", "a64.v0", "a64.pc"] {
            assert!(shape.exports.contains(export), "{name}: no export {export}");
        }
        // The module's own ten and at least `_start`, `main` and something they call.
        assert!(shape.functions > 12, "{name}: {} functions", shape.functions);
    }
}

#[test]
fn a_system_call_with_a_constant_number_is_a_typed_import() {
    let shape = shape(&envelope("process"));
    let linux: BTreeSet<&str> = shape.imports.iter().map(|(_, name)| name.as_str()).collect();
    // libc's own wrappers load the number right before the `svc`, and so does the fixture's
    // `clone3`.
    for typed in ["SYS_clone", "SYS_clone3", "SYS_execve", "SYS_exit_group", "SYS_pipe2", "SYS_writev", "SYS_mprotect"] {
        assert!(linux.contains(typed), "no {typed} in {linux:?}");
    }
    // `syscall()` and libc's cancellation-point wrapper take the number as an argument, which
    // only the generic import can serve.
    assert!(linux.contains("SYS__syscall"), "{linux:?}");
}

/// An AArch64 libc has no `__submilli_signal_poll`, so the module does what that function does
/// for a WebAssembly program (`docs/abi.md` section 18.6).
#[test]
fn every_module_delivers_signals_itself() {
    for name in FIXTURES {
        let shape = shape(&envelope(name));
        let linux: BTreeSet<&str> = shape.imports.iter().map(|(_, import)| import.as_str()).collect();
        // Taking a signal and leaving its handler, whatever the program itself calls. An
        // `svc` can be entered with any number in `x8` (a restarted call re-enters there), so
        // the generic import is always present.
        for import in ["SYS_sigdeliver", "SYS_rt_sigreturn", "SYS__syscall"] {
            assert!(linux.contains(import), "{name}: no {import} in {linux:?}");
        }
        // Guest code takes a requested poll where it can store its registers. A function of
        // this name would be called by the engine instead, from the middle of guest code.
        assert!(!shape.exports.contains("__submilli_signal_poll"), "{name}");
    }
}

/// An AArch64 libc makes a thread with `clone` and expects it to start with its creator's
/// registers. The module turns that into `SYS_thread_clone` and is where the new thread
/// starts (`docs/abi.md` section 18.8).
#[test]
fn every_module_makes_and_starts_threads_itself() {
    for name in FIXTURES {
        let shape = shape(&envelope(name));
        let linux: BTreeSet<&str> = shape.imports.iter().map(|(_, import)| import.as_str()).collect();
        // The call that makes a thread, and the page its registers travel in. A program that
        // never names `clone` can still issue it through `syscall()`.
        for import in ["SYS_thread_clone", "SYS_mmap", "SYS_munmap"] {
            assert!(linux.contains(import), "{name}: no {import} in {linux:?}");
        }
        assert!(shape.exports.contains(EXPORT_THREAD_START), "{name}");
    }
    // The fixture that uses threads calls `clone` with a constant number, as libc does.
    let shape = shape(&envelope("threads"));
    assert!(shape.imports.iter().any(|(_, import)| import == "SYS_clone"));
}

/// The slots of each function table of a module.
fn table_slots(wasm: &[u8]) -> Vec<u64> {
    let mut slots = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        if let Payload::TableSection(reader) = payload.unwrap_or_else(|e| panic!("parse: {e}")) {
            for table in reader {
                let ty = table.unwrap_or_else(|e| panic!("table: {e}")).ty;
                assert_eq!(ty.maximum, Some(ty.initial), "a table never grows");
                slots.push(ty.initial);
            }
        }
    }
    slots
}

/// Bytes of code in an ELF file: its executable sections.
fn code_bytes(elf: &[u8]) -> u64 {
    use object::{Object, ObjectSection, SectionKind};
    let file = object::File::parse(elf).unwrap_or_else(|e| panic!("parse: {e}"));
    file.sections().filter(|section| section.kind() == SectionKind::Text).map(|section| section.size()).sum()
}

/// A process pays eight bytes for every table slot, in each of its threads
/// (`docs/arch.md` section 8.12).
#[test]
fn a_table_has_a_slot_for_every_sixteen_bytes_of_code() {
    for name in FIXTURES {
        let elf = fixture(name);
        let slots = table_slots(&translate(&elf).unwrap_or_else(|e| panic!("translate {name}: {e}")).envelope);
        let code = code_bytes(&elf);
        assert!(code > 1024, "{name}: {code} bytes of code");
        let total: u64 = slots.iter().sum();
        // A slot more at each end of the code, one for the address a handler returns to, and
        // one where an `svc` of generated code is made.
        let tables = slots.len() as u64;
        assert!(total <= code / 16 + 4 * tables, "{name}: {total} slots for {code} bytes of code");
        // Code in one place is one table; the far code of `tablesfar` has its own.
        assert_eq!(slots.len(), if name == "tablesfar" { 2 } else { 1 }, "{name}: {slots:?}");
    }
}

/// The code of `tablesfar` spans 64 MiB, and the gap between its two parts has no slots.
#[test]
fn code_may_span_more_than_32_mib() {
    use object::{Object, ObjectSection, SectionKind};
    let elf = fixture("tablesfar");
    let file = object::File::parse(&*elf).unwrap_or_else(|e| panic!("parse: {e}"));
    let text = || file.sections().filter(|section| section.kind() == SectionKind::Text);
    let start = text().map(|section| section.address()).min().unwrap_or(0);
    let end = text().map(|section| section.address() + section.size()).max().unwrap_or(0);
    assert!(end - start > 32 << 20, "{start:#x}..{end:#x}");
    // What the gap would cost in slots is not in either table.
    let slots = table_slots(&translate(&elf).unwrap_or_else(|e| panic!("translate: {e}")).envelope);
    assert!(slots.iter().sum::<u64>() < 4096, "{slots:?}");
}

#[test]
fn translation_is_deterministic() {
    for name in FIXTURES {
        assert_eq!(envelope(name), envelope(name), "{name}");
    }
    assert_eq!(FINGERPRINT.len(), 32);
    assert!(FINGERPRINT.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn files_that_are_not_aarch64_executables_are_told_apart() {
    for bytes in [&b""[..], b"\0asm\x01\0\0\0", b"#!/bin/sh\n", b"\x7fELF"] {
        assert_eq!(translate(bytes).err(), Some(Error::NotAarch64));
    }
    // Only a file that can be loaded anywhere is an object for a dynamic linker to map.
    let refused = translate_object(&fixture("crash")).err().unwrap_or_else(|| panic!("an `ET_EXEC` object"));
    assert!(matches!(refused, Error::Unsupported(_)), "{refused}");
}

/// A static aarch64 `ET_EXEC` file made of one header, `loads` executable `PT_LOAD` segments
/// that all name the whole file, 64 KiB apart from 64 KiB up, and then `code`.
fn synthetic_elf(loads: u16, code: &[u8]) -> Vec<u8> {
    let headers = 64 + 56 * usize::from(loads);
    let len = (headers + code.len()) as u64;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend((0x1_0000 + headers as u64).to_le_bytes()); // entry: the first byte of `code`
    elf.extend(64_u64.to_le_bytes()); // e_phoff
    elf.extend(0_u64.to_le_bytes()); // no section headers
    elf.extend(0_u32.to_le_bytes());
    elf.extend(64_u16.to_le_bytes());
    elf.extend(56_u16.to_le_bytes());
    elf.extend(loads.to_le_bytes());
    elf.extend([0; 6]);
    for index in 0..u64::from(loads) {
        elf.extend(1_u32.to_le_bytes()); // PT_LOAD
        elf.extend(5_u32.to_le_bytes()); // PF_R | PF_X
        elf.extend(0_u64.to_le_bytes());
        let vaddr = 0x1_0000 + index * len.next_multiple_of(0x1_0000);
        elf.extend(vaddr.to_le_bytes());
        elf.extend(vaddr.to_le_bytes());
        elf.extend(len.to_le_bytes());
        elf.extend(len.to_le_bytes());
        elf.extend(0x1_0000_u64.to_le_bytes());
    }
    elf.extend(code);
    elf
}

/// A static `ET_EXEC` file whose one segment is `code`, loaded at 0x10078.
fn code_elf(code: &[u32]) -> Vec<u8> {
    let mut elf = synthetic_elf(1, &code.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<u8>>());
    // The segment starts after the headers instead of with them: offset, both addresses, both sizes.
    let (headers, len) = (120_u64, 4 * code.len() as u64);
    for (at, value) in [(72, headers), (80, 0x1_0000 + headers), (88, 0x1_0000 + headers), (96, len), (104, len)] {
        elf.get_mut(at..at + 8).unwrap_or(&mut []).copy_from_slice(&value.to_le_bytes());
    }
    elf
}

/// A number a program computes may be the address of code, and is then taken for a
/// function's start (`adrp` and `add`). Not when it is no multiple of four: no instruction
/// is there.
#[test]
fn a_constant_that_is_no_instruction_address_starts_no_function() {
    const ADRP_X0: u32 = 0x9000_0000;
    let add_x0 = |imm: u32| 0x9100_0000 | (imm << 10);
    // 0x10078: adrp; add; mov x1, #1; mov x2, #2 (at 0x10084); ret (at 0x10088).
    let program = |imm: u32| [ADRP_X0, add_x0(imm), 0xd280_0021, 0xd280_0042, 0xd65f_03c0];
    let functions = |imm: u32| {
        let translation = translate(&code_elf(&program(imm))).unwrap_or_else(|e| panic!("{imm:#x}: {e}"));
        shape(&translation.envelope).functions
    };
    let alone = functions(0);
    assert_eq!(functions(0x88), alone + 1, "the address of the `ret` starts a function");
    assert_eq!(functions(0x86), alone, "an address between two instructions does not");
}

/// GCC may keep the address of a `switch` table on the stack. The table cannot be read then,
/// but the label its entries count from is still known, and it starts no function: the
/// targets on either side of it belong to the function the jump is in.
#[test]
fn the_label_of_a_jump_table_that_cannot_be_read_starts_no_function() {
    // ldr x1, [sp, #48]; ldrh w0, [x1, w0, uxtw #1]; <base in x1>; add x0, x1, w0, sxth #2;
    // br x0; then the label: mov x1, #1; mov x2, #2; ret.
    let program = |base: u32| [0xf940_1be1, 0x7860_5820, base, 0x8b20_a820, 0xd61f_0000, 0xd280_0021, 0xd280_0042, 0xd65f_03c0];
    let functions = |base: u32| {
        let translation = translate(&code_elf(&program(base))).unwrap_or_else(|e| panic!("{base:#x}: {e}"));
        shape(&translation.envelope).functions
    };
    const ADR_X1_LABEL: u32 = 0x1000_0061; // adr x1, . + 12
    const MOV_X1_ZERO: u32 = 0xd280_0001;
    assert_eq!(functions(ADR_X1_LABEL), functions(MOV_X1_ZERO));
}

/// What the translator builds is sized by the code, and segments can name the same bytes of
/// a file many times over. The code is held to the size of the file.
#[test]
fn a_file_cannot_have_more_code_than_bytes() {
    let ret = 0xd65f_03c0_u32.to_le_bytes();
    translate(&synthetic_elf(1, &ret)).unwrap_or_else(|e| panic!("one segment: {e}"));
    let refused = translate(&synthetic_elf(3, &ret)).err().unwrap_or_else(|| panic!("three segments translated"));
    assert_eq!(refused, Error::Unsupported("more code than the file has bytes"));
}

/// The engine allows a module a million functions. A file that is nothing but calls of the
/// next instruction has one in every four bytes, and is refused before one is built.
#[test]
fn a_file_cannot_have_more_functions_than_a_module() {
    let call_next = 0x9400_0001_u32.to_le_bytes(); // bl +4
    let few: Vec<u8> = call_next.iter().copied().cycle().take(4 * 1000).collect();
    translate(&synthetic_elf(1, &few)).unwrap_or_else(|e| panic!("a thousand functions: {e}"));
    let many: Vec<u8> = call_next.iter().copied().cycle().take(4 << 20).collect();
    let refused = translate(&synthetic_elf(1, &many)).err().unwrap_or_else(|| panic!("a million functions translated"));
    assert_eq!(refused, Error::Unsupported("more functions than a module can have"));
}

/// The file comes from a guest filesystem. Whatever is in it, translating it returns.
#[test]
fn a_damaged_executable_is_refused_or_translated_and_never_panics() {
    let good = fixture("crash");
    let (mut refused, mut translated) = (0_u32, 0_u32);
    let mut attempt = |bytes: &[u8]| match translate(bytes) {
        Ok(_) => translated = translated.saturating_add(1),
        Err(_) => refused = refused.saturating_add(1),
    };

    for len in (0..good.len()).step_by(5) {
        attempt(good.get(..len).unwrap_or(&[]));
    }
    // Damage concentrated where the structure is (the headers), then spread over the file.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..3000_u32 {
        let mut bytes = good.clone();
        let span = if round % 2 == 0 { 0x400 } else { bytes.len() as u64 };
        for _ in 0..=(round % 4) {
            let at = usize::try_from(next() % span.max(1)).unwrap_or(0);
            if let Some(byte) = bytes.get_mut(at) {
                *byte = next().to_le_bytes().first().copied().unwrap_or(0);
            }
        }
        attempt(&bytes);
    }
    // Both outcomes occur: damage to the headers is caught, damage to code or data is not
    // the translator's to judge.
    assert!(refused > 100, "refused {refused}, translated {translated}");
    assert!(translated > 100, "refused {refused}, translated {translated}");
}
