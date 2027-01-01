//! Architecture guards for the Wasm engine (`docs/wasm-engine.md` §8 and §10): the two
//! crates `wasmos-wasm-compile` and `wasmos-wasm-engine` depend on nothing else of this
//! workspace and on no part of Wasmtime, the compile half has no `unsafe` code, the runtime
//! half has it only in the modules listed here, and guest memory is addressed in one place.

#![allow(clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const COMPILE: &str = "wasmos-wasm-compile";
const ENGINE: &str = "wasmos-wasm-engine";

/// The only files of the engine that may contain `unsafe` code. `sys` is the host's
/// virtual memory, fault handler and instruction cache, `stack` a stack of the engine's
/// own and the switch to it, and `entry` the calls into and out of compiled code.
const UNSAFE_ALLOWED: &[&str] = &[
    "crates/wasm-engine/src/entry.rs",
    "crates/wasm-engine/src/stack/aarch64.rs",
    "crates/wasm-engine/src/stack/jump.rs",
    "crates/wasm-engine/src/stack/unix.rs",
    "crates/wasm-engine/src/stack/windows.rs",
    "crates/wasm-engine/src/stack/x86_64.rs",
    "crates/wasm-engine/src/sys/icache.rs",
    "crates/wasm-engine/src/sys/mod.rs",
    "crates/wasm-engine/src/sys/signals.rs",
    "crates/wasm-engine/src/sys/ucontext.rs",
    "crates/wasm-engine/src/sys/unix.rs",
    "crates/wasm-engine/src/sys/veh.rs",
    "crates/wasm-engine/src/sys/windows.rs",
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

/// Every `.rs` file under `dir`, as a path from the workspace root with `/` between parts.
fn rust_files(root: &Path, dir: &str) -> Vec<String> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&root.join(dir), &mut files);
    let mut files: Vec<String> = files
        .iter()
        .map(|f| f.strip_prefix(root).unwrap_or(f).to_string_lossy().replace('\\', "/"))
        .collect();
    files.sort();
    files
}

/// Whether `src` uses `unsafe` as code: comments are skipped.
fn has_unsafe_code(src: &str) -> bool {
    let keyword = "unsafe";
    src.lines().map(str::trim_start).filter(|line| !line.starts_with("//")).any(|line| {
        ["{", "fn", "impl", "extern"].iter().any(|what| line.contains(&format!("{keyword} {what}")))
    })
}

/// Every package `name` depends on, directly or not, in the resolved graph: its name, and
/// where it comes from (`None` for a path, which is a crate of this repository or a patch).
fn dependencies_of(name: &str) -> BTreeMap<String, Option<String>> {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(workspace_root())
        .output()
        .unwrap_or_else(|e| panic!("run cargo metadata: {e}"));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let meta: Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("cargo metadata: {e}"));
    let list = |value: Option<&Value>| value.and_then(Value::as_array).cloned().unwrap_or_default();
    let text = |value: &Value, key: &str| {
        value.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("no {key}")).to_string()
    };

    let packages: BTreeMap<String, (String, Option<String>)> = list(meta.get("packages"))
        .iter()
        .map(|pkg| {
            let source = pkg.get("source").and_then(Value::as_str).map(String::from);
            (text(pkg, "id"), (text(pkg, "name"), source))
        })
        .collect();
    let edges: BTreeMap<String, Vec<String>> = list(meta.get("resolve").and_then(|r| r.get("nodes")))
        .iter()
        .map(|node| {
            let deps = list(node.get("dependencies"));
            (text(node, "id"), deps.iter().filter_map(Value::as_str).map(String::from).collect())
        })
        .collect();
    let start = list(meta.get("workspace_members"))
        .iter()
        .filter_map(Value::as_str)
        .find(|id| packages.get(*id).is_some_and(|(n, _)| n == name))
        .unwrap_or_else(|| panic!("missing workspace member {name}"))
        .to_string();

    let mut seen = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        for dep in edges.get(&id).into_iter().flatten() {
            if seen.insert(dep.clone()) {
                stack.push(dep.clone());
            }
        }
    }
    seen.iter().filter_map(|id| packages.get(id).cloned()).collect()
}

#[test]
fn the_engine_depends_on_nothing_of_this_workspace_and_on_no_part_of_wasmtime() {
    // Cranelift is itself built on this one crate of support code (arithmetic and
    // allocation helpers without `std`). It is not the runtime and not the compiler's glue.
    let clifs_own = "wasmtime-internal-core";
    // Development dependencies are in the graph too: nothing of Wasmtime is compared with in
    // these crates. The harness that does so is `fuzz/`, outside the workspace.
    for (name, own) in [(COMPILE, None), (ENGINE, Some(COMPILE))] {
        for (dep, source) in dependencies_of(name) {
            let wasmtime = dep.starts_with("wasmtime") && dep != clifs_own;
            assert!(!wasmtime, "{name} must not depend on `{dep}`");
            let ours = Some(dep.as_str()) == own;
            assert!(ours || !dep.starts_with("wasmos-"), "{name} must not depend on `{dep}`");
            // Everything else is a published crate as published: no patch, no fork.
            let published = source.is_some_and(|s| s.starts_with("registry+"));
            assert!(ours || published, "{name} depends on `{dep}`, which is not from the registry");
        }
    }
    assert!(dependencies_of(ENGINE).contains_key(COMPILE));
}

#[test]
fn the_compile_half_has_no_unsafe_code() {
    let root = workspace_root();
    let manifest = read_text(&root.join("crates/wasm-compile/Cargo.toml"));
    // The workspace's lints forbid `unsafe_code`.
    assert!(manifest.contains("[lints]\nworkspace = true"), "{COMPILE} must take the workspace's lints");
    for file in rust_files(&root, "crates/wasm-compile") {
        let src = read_text(&root.join(&file));
        assert!(!has_unsafe_code(&src), "`unsafe` is not allowed in {file}");
        assert!(!src.contains("allow(unsafe_code)"), "{file} must not allow unsafe code");
    }
}

#[test]
fn unsafe_in_the_runtime_half_is_only_in_the_listed_modules() {
    let root = workspace_root();
    let files = rust_files(&root, "crates/wasm-engine");
    let with_unsafe: Vec<&str> = files
        .iter()
        .filter(|file| has_unsafe_code(&read_text(&root.join(file))))
        .map(String::as_str)
        .collect();
    assert_eq!(with_unsafe, UNSAFE_ALLOWED, "the files with `unsafe` and the list differ");

    // Denied for the crate, and allowed for three modules by name.
    let lib = read_text(&root.join("crates/wasm-engine/src/lib.rs"));
    for module in ["mod entry;", "mod stack;", "mod sys;"] {
        let allowed = lib
            .find(module)
            .and_then(|at| lib.get(..at))
            .is_some_and(|before| before.trim_end().ends_with("#[allow(unsafe_code)]"));
        assert!(allowed, "`{module}` must be the item `#[allow(unsafe_code)]` applies to");
    }
    let allows: usize =
        files.iter().map(|f| read_text(&root.join(f)).matches("allow(unsafe_code)").count()).sum();
    assert_eq!(allows, 3, "{ENGINE} allows unsafe code on exactly `entry`, `stack` and `sys`");

    let manifest = read_text(&root.join("crates/wasm-engine/Cargo.toml"));
    for lint in [
        "unsafe_code = \"deny\"",
        "unsafe_op_in_unsafe_fn = \"deny\"",
        "undocumented_unsafe_blocks = \"deny\"",
        "multiple_unsafe_ops_per_block = \"deny\"",
        "missing_safety_doc = \"deny\"",
        "unwrap_used = \"deny\"",
        "expect_used = \"deny\"",
        "panic = \"deny\"",
        "indexing_slicing = \"deny\"",
        "arithmetic_side_effects = \"deny\"",
    ] {
        assert!(manifest.contains(lint), "crates/wasm-engine/Cargo.toml must set `{lint}`");
    }
}

/// The sandbox is one function: `FuncEnv::address` turns an index into a memory and an
/// offset into an address that is inside the memory's reservation or its guard, and
/// nothing else in the compiler makes an address of guest memory
/// (`docs/wasm-engine.md` §3.4). A body an embedder builds is handed the address of the
/// same function (`BodyCx::heap_addr`, §4.4).
#[test]
fn guest_memory_is_addressed_by_one_function() {
    let root = workspace_root();
    let (access, atomic, facade) = ("translate/memory.rs", "translate/atomics.rs", "src/body.rs");
    let accesses = |src: &str| -> Vec<String> {
        let uses = src.lines().filter(|line| line.contains("guest()") && !line.contains("fn guest()"));
        uses.map(|line| line.trim().to_string()).collect()
    };
    for file in rust_files(&root, "crates/wasm-compile/src") {
        let src = read_text(&root.join(&file));
        if file.ends_with(access) {
            // Every load and store takes the address that function gave, with no offset
            // of its own.
            let accesses = accesses(&src);
            assert_eq!(accesses.len(), 17, "thirteen loads and four stores in {file}");
            for line in accesses {
                assert!(line.ends_with("address, 0),"), "{file}: `{line}`");
            }
            assert_eq!(src.matches("= cx.env.address(").count(), 2, "one for loads, one for stores");
        } else if file.ends_with(atomic) {
            // Every atomic operation takes the address of `atomic_address`, which is that
            // function's after a test of alignment, and no atomic operation has an offset.
            let accesses = accesses(&src);
            assert_eq!(accesses.len(), 5, "load, store, rmw, cmpxchg and the probe in {file}");
            for line in &accesses {
                let word = |c: char| c.is_alphanumeric() || c == '_';
                assert!(line.split(|c| !word(c)).any(|name| name == "address"), "{file}: `{line}`");
            }
            let made = "let address = atomic_address(cx, memarg, index, access)?;";
            assert_eq!(src.matches(made).count(), accesses.len(), "one address for each in {file}");
            assert_eq!(src.matches(".address(").count(), 1, "{file}: only `atomic_address` asks");
            let asks = "cx.env.address(&mut cx.b, memarg.memory, index, memarg.offset, size)";
            assert!(src.contains(&format!("\n    {asks}\n}}")), "{file}: `atomic_address` ends so");
        } else if file.ends_with(facade) {
            // What a body of the embedder's is given is that function's address, and the
            // flags of an access to guest memory with it.
            let asks = "let address = self.env.address(self.builder, memory, index, offset, size)?;";
            assert_eq!(src.matches(".address(").count(), 1, "{file}: only `heap_addr` asks");
            assert!(src.contains(&format!("{asks}\n        Ok((address, guest()))")), "{file}");
            assert_eq!(accesses(&src).len(), 1, "{file}: the flags go with that address only");
        } else {
            assert!(!src.contains(".address("), "{file} must not make an address of guest memory");
            assert!(!src.contains("guest()"), "{file} must not access guest memory");
        }
    }
    let env = read_text(&root.join("crates/wasm-compile/src/translate/env.rs"));
    assert_eq!(env.matches("fn address(").count(), 1);
}

/// The specification's suite is a copy that is never edited, so git must not touch its
/// line endings either, and each copy's manifest names the commit it is
/// (`docs/wasm-engine.md` §9).
#[test]
fn the_specification_suite_is_kept_byte_for_byte_at_a_recorded_commit() {
    let root = workspace_root();
    let attributes = read_text(&root.join(".gitattributes"));
    for (suite, manifest) in [("testsuite", "manifest.txt"), ("testsuite-1.0", "manifest-1.0.txt")] {
        let rule = format!("crates/wasm-engine/tests/{suite}/** -text");
        assert!(attributes.lines().any(|line| line == rule), ".gitattributes must have `{rule}`");
        let manifest = read_text(&root.join("crates/wasm-engine/tests/spec").join(manifest));
        let commit = manifest
            .lines()
            .find_map(|line| line.strip_prefix("suite "))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .unwrap_or_else(|| panic!("{suite}: the manifest names no commit"));
        let is_commit = commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit());
        assert!(is_commit, "{suite}: `{commit}` is not a commit");
        // Nothing of ours is in the copy.
        let stray = rust_files(&root, &format!("crates/wasm-engine/tests/{suite}"));
        assert!(stray.is_empty(), "{suite} holds files that are not the suite's: {stray:?}");
    }
}
