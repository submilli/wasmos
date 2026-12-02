//! The translator's output and its handling of bad input, without an engine.
//!
//! Running translated code is tested where there is an engine to run it:
//! `crates/vm/tests/rv64_elf.rs`.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use wasmos_abi::syscalls::{lookup_by_import_name, LINUX_MODULE};
use wasmos_abi::{TargetHeader, EXPORT_THREAD_START, TARGET_SECTION_NAME};
use wasmos_rv64_aot::{translate, Error, FINGERPRINT, TARGET_HEADER};
use wasmtime_environ::wasmparser::{Parser, Payload, TypeRef, Validator, WasmFeatures};

const FIXTURES: [&str; 6] = ["crash", "exceptions", "process", "signals", "threads", "torture"];

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/rv64")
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
        for export in ["_start", "__stack_pointer", "__tls_base", "rv64.x1", "rv64.f0", "rv64.pc"] {
            assert!(shape.exports.contains(export), "{name}: no export {export}");
        }
        // The entry glue and at least `_start`, `main` and something they call.
        assert!(shape.functions > 8, "{name}: {} functions", shape.functions);
    }
}

#[test]
fn a_system_call_with_a_constant_number_is_a_typed_import() {
    let shape = shape(&envelope("process"));
    let linux: BTreeSet<&str> = shape.imports.iter().map(|(_, name)| name.as_str()).collect();
    // libc's own wrappers load the number right before the `ecall`, and so does the fixture's
    // `clone3`.
    for typed in ["SYS_clone", "SYS_clone3", "SYS_execve", "SYS_exit_group", "SYS_pipe2", "SYS_writev", "SYS_mprotect"] {
        assert!(linux.contains(typed), "no {typed} in {linux:?}");
    }
    // `syscall()` and libc's cancellation-point wrapper (behind `waitpid`) take the number as
    // an argument, which only the generic import can serve.
    assert!(linux.contains("SYS__syscall"), "{linux:?}");
    assert!(!linux.contains("SYS_wait4"), "{linux:?}");
}

/// A RISC-V libc has no `__submilli_signal_poll`, so the module does what that function does
/// for a WebAssembly program (`docs/abi.md` section 16.6).
#[test]
fn every_module_delivers_signals_itself() {
    for name in FIXTURES {
        let shape = shape(&envelope(name));
        let linux: BTreeSet<&str> = shape.imports.iter().map(|(_, import)| import.as_str()).collect();
        // Taking a signal, leaving its handler, and `rt_sigaction` in the kernel's layout,
        // whatever the program itself calls. An `ecall` can be entered with any number in
        // `a7` (a restarted call re-enters there), so the generic import is always present.
        for import in ["SYS_sigdeliver", "SYS_rt_sigreturn", "SYS_rt_sigaction", "SYS__syscall"] {
            assert!(linux.contains(import), "{name}: no {import} in {linux:?}");
        }
        // Guest code takes a requested poll where it can store its registers. A function of
        // this name would be called by the engine instead, from the middle of guest code.
        assert!(!shape.exports.contains("__submilli_signal_poll"), "{name}");
    }
}

/// A RISC-V libc makes a thread with `clone` and expects it to start with its creator's
/// registers. The module turns that into `SYS_thread_clone` and is where the new thread
/// starts (`docs/abi.md` section 16.8).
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

#[test]
fn translation_is_deterministic() {
    for name in FIXTURES {
        assert_eq!(envelope(name), envelope(name), "{name}");
    }
    assert_eq!(FINGERPRINT.len(), 32);
    assert!(FINGERPRINT.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn files_that_are_not_riscv64_executables_are_told_apart() {
    for bytes in [&b""[..], b"\0asm\x01\0\0\0", b"#!/bin/sh\n", b"\x7fELF"] {
        assert_eq!(translate(bytes).err(), Some(Error::NotRiscv64));
    }
    let mut dynamic = fixture("crash");
    let phoff = dynamic.get(32..40).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes);
    let p_type = usize::try_from(phoff).ok().and_then(|at| dynamic.get_mut(at..at.saturating_add(4)));
    p_type.unwrap_or(&mut []).copy_from_slice(&3_u32.to_le_bytes());
    let refused = translate(&dynamic).err().unwrap_or_else(|| panic!("a PT_INTERP file translated"));
    assert!(matches!(refused, Error::Unsupported(_)), "{refused}");
    assert!(refused.to_string().contains("dynamically linked"), "{refused}");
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
