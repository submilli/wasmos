//! Architecture guards for `wasmos-hostmem` (`docs/arch.md` I9, §6.2, §11.2, §15;
//! `docs/arch-plan.md` M3-02): where `unsafe` may appear, the lints behind the crate's `unsafe`
//! policy, and the single path by which a process memory is created.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// The only files in the workspace that may contain `unsafe` code.
const UNSAFE_ALLOWED: &[&str] = &[
    "crates/cwasm/src/lib.rs",
    "crates/hostmem/src/backing.rs",
    "crates/hostmem/src/creator.rs",
    "crates/hostmem/src/sys/mod.rs",
    "crates/hostmem/src/sys/probe.rs",
    "crates/hostmem/src/sys/unix.rs",
    "crates/hostmem/src/sys/windows.rs",
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) != Some("target") {
                collect_rs_files(&path, out);
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Lines of `src` that use `unsafe` as code: comments are skipped.
fn unsafe_code_lines(src: &str) -> Vec<&str> {
    let keyword = "unsafe";
    src.lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("//"))
        .filter(|line| {
            ["{", "fn", "impl", "extern"]
                .iter()
                .any(|what| line.contains(&format!("{keyword} {what}")))
        })
        .collect()
}

#[test]
fn unsafe_code_exists_only_in_the_listed_hostmem_modules_and_the_cwasm_block() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut files);
    files.sort();

    let mut seen = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        // The guards quote the keyword in string literals.
        if rel.contains("/tests/architecture_guards") {
            continue;
        }
        let src = read_text(file);
        let lines = unsafe_code_lines(&src);
        if lines.is_empty() {
            continue;
        }
        assert!(
            UNSAFE_ALLOWED.contains(&rel.as_str()),
            "`unsafe` is not allowed in {rel} (docs/arch.md I9): {lines:?}"
        );
        seen.push(rel);
    }
    // Every listed file still needs its place on the list.
    for allowed in UNSAFE_ALLOWED {
        assert!(
            seen.iter().any(|rel| rel == allowed),
            "{allowed} no longer contains `unsafe`; remove it from UNSAFE_ALLOWED"
        );
    }
}

#[test]
fn hostmem_denies_unsafe_crate_wide_and_reallows_it_module_by_module() {
    let root = workspace_root();
    let hostmem = root.join("crates/hostmem");
    let lib = read_text(&hostmem.join("src/lib.rs"));
    assert!(lib.contains("#![deny(unsafe_code)]"), "hostmem must deny unsafe_code crate-wide");
    for module in ["mod backing;", "mod creator;", "mod sys;"] {
        let allowed = lib
            .find(module)
            .and_then(|at| lib.get(..at))
            .is_some_and(|before| before.trim_end().ends_with("#[allow(unsafe_code)]"));
        assert!(allowed, "`{module}` must be the item `#[allow(unsafe_code)]` applies to");
    }

    let mut files = Vec::new();
    collect_rs_files(&hostmem, &mut files);
    let allows: usize = files
        .iter()
        .map(|f| read_text(f).matches("allow(unsafe_code)").count())
        .sum();
    assert_eq!(allows, 3, "hostmem re-allows unsafe_code on exactly `backing`, `creator` and `sys`");

    let manifest = read_text(&hostmem.join("Cargo.toml"));
    for lint in [
        "unsafe_code = \"deny\"",
        "unsafe_op_in_unsafe_fn = \"deny\"",
        "undocumented_unsafe_blocks = \"deny\"",
        "multiple_unsafe_ops_per_block = \"deny\"",
        "missing_safety_doc = \"deny\"",
        "indexing_slicing = \"deny\"",
        "arithmetic_side_effects = \"deny\"",
    ] {
        assert!(manifest.contains(lint), "crates/hostmem/Cargo.toml must set `{lint}`");
    }
}

#[test]
fn hostmem_knows_no_kernel_and_takes_the_engine_only_as_an_optional_feature() {
    let root = workspace_root();
    let manifest = read_text(&root.join("crates/hostmem/Cargo.toml"));
    assert!(
        !manifest.lines().any(|l| l.trim_start().starts_with("wasmos-")),
        "hostmem must not depend on another workspace crate"
    );
    let wasmtime_dep = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("wasmtime = {"))
        .unwrap_or_else(|| panic!("hostmem must declare its optional wasmtime dependency"));
    assert!(wasmtime_dep.contains("optional = true"), "hostmem's engine glue must stay optional");
    assert!(manifest.contains("wasmtime = [\"dep:wasmtime\"]"));

    // Nothing but `creator` names the engine, and nothing in the crate forms a slice of guest
    // bytes: the only slice it builds is the table of atomics in `backing`.
    let mut files = Vec::new();
    collect_rs_files(&root.join("crates/hostmem/src"), &mut files);
    for file in files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let src = read_text(&file);
        if !rel.ends_with("/creator.rs") {
            assert!(!src.contains("wasmtime::"), "{rel} must not use the engine");
        }
        if !rel.ends_with("/backing.rs") {
            assert!(!src.contains("from_raw_parts"), "{rel} must not build a slice from raw memory");
        }
    }
}

#[test]
fn process_memories_are_created_only_through_the_hostmem_creator() {
    let root = workspace_root();
    let host_rs = read_text(&root.join("crates/vm/src/host.rs"));
    assert!(
        host_rs.contains("HostMemoryCreator::new()") && host_rs.contains("cfg.with_host_memory("),
        "Host must install the hostmem memory creator on its engine"
    );

    // `Memory::new` appears once, in `kernel_memory_new`, and the process allocator checks what
    // came back against the registry.
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    let ctor = "Memory::new(";
    let sites: Vec<String> = vm_files
        .iter()
        .filter(|f| read_text(f).contains(ctor))
        .map(|f| f.strip_prefix(&root).unwrap_or(f).to_string_lossy().replace('\\', "/"))
        .collect();
    assert_eq!(sites, ["crates/vm/src/memory.rs"], "only `kernel_memory_new` may create a Memory");
    let memory_rs = read_text(&root.join("crates/vm/src/memory.rs"));
    assert_eq!(memory_rs.matches(ctor).count(), 1);
    let alloc = memory_rs
        .find("pub(crate) fn allocate_process_memory(")
        .and_then(|at| memory_rs.get(at..))
        .unwrap_or_else(|| panic!("allocate_process_memory is missing"));
    assert!(
        alloc.contains("address_spaces()") && alloc.contains(".lookup(mem.data_ptr("),
        "allocate_process_memory must verify the memory is a hostmem reservation"
    );
    assert!(alloc.contains("size == task_size"), "the reservation must span TASK_SIZE");

    // The fork change that makes `Memory::new` honour the creator ships with the patch.
    let patch = read_text(&root.join("patches/wasmtime-49.0.6-submilli.patch"));
    assert!(
        patch.contains("+++ b/src/runtime/trampoline/memory.rs")
            && patch.contains("store.engine().config().mem_creator.clone()"),
        "the Wasmtime patch must route host-created memories through the memory creator"
    );
}

#[test]
fn ci_runs_hostmem_on_every_host_family_it_has_a_backend_for() {
    let ci = read_text(&workspace_root().join(".github/workflows/ci.yml"));
    assert!(ci.contains("cargo test --workspace --all-targets"), "Unix hosts run the workspace tests");
    assert!(
        ci.contains("windows-latest") && ci.contains("cargo test -p wasmos-hostmem --features wasmtime"),
        "CI must run the hostmem tests on Windows, where no other job exercises its backend"
    );
}
