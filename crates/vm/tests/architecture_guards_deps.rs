//! Who depends on whom (`AGENTS.md`, Crate Boundaries; `docs/arch.md` §15).
//!
//! WasmOS runs on its own WebAssembly engine, so nothing of the workspace depends on Wasmtime:
//! no manifest names a `wasmtime*` crate, none is patched or vendored, and the lockfile holds
//! none but the one Cranelift itself depends on. The fuzzing crate, a workspace of its own,
//! alone names upstream Wasmtime, to compare the engine against it. Inside the workspace the
//! engine's two halves have three users and no others: `wasmos-vm` runs code on the runtime
//! half, `wasmos-hostmem` provides its memories behind a feature, and `wasmos-aarch64-aot`
//! hands function bodies to the compile half and never runs any.

#![allow(clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// The one crate of Wasmtime's repository that Cranelift depends on.
const CRANELIFTS_OWN: &str = "wasmtime-internal-core";

/// The two halves of the engine.
const ENGINE: [&str; 2] = ["wasmos-wasm-engine", "wasmos-wasm-compile"];

/// Every member of the workspace with the members it may depend on directly, in tests too.
const MAY_DEPEND_ON: [(&str, &[&str]); 12] = [
    ("wasmos-abi", &[]),
    ("wasmos-aarch64", &[]),
    ("wasmos-wasm-compile", &[]),
    ("wasmos-wasm-engine", &["wasmos-wasm-compile"]),
    ("wasmos-kernel", &["wasmos-abi"]),
    ("wasmos-hostmem", &["wasmos-wasm-engine"]),
    ("wasmos-aarch64-aot", &["wasmos-abi", "wasmos-aarch64", "wasmos-wasm-compile"]),
    ("wasmos-oci", &["wasmos-abi", "wasmos-kernel"]),
    (
        "wasmos-vm",
        &["wasmos-abi", "wasmos-kernel", "wasmos-hostmem", "wasmos-aarch64", "wasmos-aarch64-aot", "wasmos-wasm-engine"],
    ),
    ("wasmos-daemon", &["wasmos-abi", "wasmos-kernel", "wasmos-oci", "wasmos-vm"]),
    ("wasmos-ffi", &["wasmos-abi", "wasmos-kernel", "wasmos-oci", "wasmos-vm", "wasmos-daemon"]),
    ("wasmos-cli", &["wasmos-abi", "wasmos-kernel", "wasmos-oci", "wasmos-vm", "wasmos-daemon"]),
];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn read(path: &Path) -> String {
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

/// The lines of a manifest or a lockfile that are not comments.
fn toml_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.starts_with('#'))
}

/// The names of the packages a lockfile holds.
fn locked_packages(lock: &str) -> BTreeSet<&str> {
    toml_lines(lock)
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect()
}

/// The manifest of the workspace and of every crate under `crates/`, `wpkg` included.
fn our_manifests(root: &Path) -> Vec<PathBuf> {
    let mut manifests = vec![root.join("Cargo.toml")];
    let crates = fs::read_dir(root.join("crates")).unwrap_or_else(|e| panic!("crates/: {e}"));
    for entry in crates {
        let manifest = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path().join("Cargo.toml");
        if manifest.is_file() {
            manifests.push(manifest);
        }
    }
    manifests.sort();
    manifests
}

#[test]
fn nothing_of_ours_depends_on_wasmtime_and_nothing_is_patched_or_vendored() {
    let root = workspace_root();
    let manifests = our_manifests(&root);
    assert!(manifests.len() > MAY_DEPEND_ON.len(), "the crates' manifests were not found");
    for manifest in &manifests {
        let text = read(manifest);
        for line in toml_lines(&text) {
            assert!(
                !line.to_ascii_lowercase().contains("wasmtime"),
                "{} names Wasmtime (`{line}`): WasmOS runs on its own engine",
                manifest.display()
            );
            // A dependency is what the registry has, or a crate of this repository.
            assert!(
                !line.starts_with("[patch") && !line.starts_with("[replace") && !line.contains("git = "),
                "{} patches or replaces a dependency (`{line}`)",
                manifest.display()
            );
        }
    }
    for gone in ["vendor", "patches", "crates/cwasm", "scripts/apply-wasmtime-patch.py"] {
        assert!(!root.join(gone).exists(), "`{gone}` is back: no dependency is vendored or patched");
    }
    for config in [".cargo/config.toml", ".cargo/config"] {
        let path = root.join(config);
        if path.is_file() {
            let text = read(&path);
            assert!(
                !toml_lines(&text).any(|line| line.starts_with("[patch") || line.starts_with("[source")),
                "{config} redirects a dependency"
            );
        }
    }

    // The lockfiles: Cranelift depends on one crate of Wasmtime's repository, and that is all.
    for lock in ["Cargo.lock", "crates/wpkg/Cargo.lock"] {
        let text = read(&root.join(lock));
        let wasmtime: Vec<&str> =
            locked_packages(&text).into_iter().filter(|name| name.starts_with("wasmtime")).collect();
        let expected: &[&str] = if lock == "Cargo.lock" { &[CRANELIFTS_OWN] } else { &[] };
        assert_eq!(wasmtime, expected, "{lock} holds a crate of Wasmtime's beyond what Cranelift depends on");
    }
}

#[test]
fn only_the_fuzz_crate_names_upstream_wasmtime_and_only_to_compare_the_engine_with_it() {
    let root = workspace_root();
    let manifest = read(&root.join("fuzz/Cargo.toml"));
    let naming: Vec<&str> = toml_lines(&manifest)
        .filter(|line| line.contains("wasmtime") && !line.starts_with("description"))
        .collect();
    let &[dependency] = naming.as_slice() else {
        panic!("fuzz/Cargo.toml names Wasmtime in one line, its dependency on upstream: {naming:?}");
    };
    // Upstream as the registry has it: a fork or a copy would compare the engine with nothing.
    assert!(
        dependency.starts_with("wasmtime = { version = \"")
            && !dependency.contains("path")
            && !dependency.contains("git")
            && !dependency.contains("package"),
        "the fuzz crate's Wasmtime must be upstream's, from the registry: `{dependency}`"
    );
    assert!(
        !toml_lines(&manifest).any(|line| line.starts_with("[patch") || line.starts_with("[replace")),
        "fuzz/Cargo.toml patches a dependency"
    );
    // It is a workspace of its own, so that dependency is in no build of WasmOS.
    let workspace = read(&root.join("Cargo.toml"));
    assert!(
        toml_lines(&workspace).any(|line| line.starts_with("exclude = [") && line.contains("\"fuzz\""))
            && toml_lines(&manifest).any(|line| line == "[workspace]"),
        "the fuzz crate must stay a workspace of its own, excluded from WasmOS's"
    );

    let mut files = Vec::new();
    collect_rs_files(&root.join("fuzz"), &mut files);
    files.sort();
    assert!(!files.is_empty(), "no source of the fuzz crate was found");
    let mut users = 0_usize;
    for file in &files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        let src = read(file);
        let uses = src.lines().map(str::trim).any(|line| !line.starts_with("//") && line.contains("wasmtime"));
        if uses {
            users = users.saturating_add(1);
            assert!(
                rel.starts_with("fuzz/src/wasm_diff/"),
                "{rel} uses Wasmtime; only the comparison with the engine (`fuzz/src/wasm_diff/`) may"
            );
        }
    }
    assert!(users > 0, "the comparison of the engine with upstream Wasmtime is gone");
}

/// `cargo metadata` of the workspace, as the lockfile resolves it.
fn metadata(root: &Path) -> Value {
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(root)
        .output()
        .unwrap_or_else(|e| panic!("run cargo metadata: {e}"));
    assert!(output.status.success(), "cargo metadata failed: {}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("parse cargo metadata JSON: {e}"))
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value.get(key).and_then(Value::as_array).map_or_else(|| panic!("missing `{key}`"), Vec::as_slice)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("missing `{key}`"))
}

/// The names of everything `root_id` depends on, directly or not, in a build of it.
fn transitive_deps(
    root_id: &str,
    deps_by_id: &BTreeMap<String, Vec<String>>,
    name_by_id: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![root_id.to_string()];
    let mut names = BTreeSet::new();
    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if cur != root_id {
            if let Some(name) = name_by_id.get(&cur) {
                names.insert(name.clone());
            }
        }
        stack.extend(deps_by_id.get(&cur).into_iter().flatten().cloned());
    }
    names
}

#[test]
fn resolved_dependency_graph_enforces_crate_boundaries() {
    let root = workspace_root();
    let meta = metadata(&root);
    let members: BTreeSet<&str> = array(&meta, "workspace_members").iter().filter_map(Value::as_str).collect();
    let allowed: BTreeMap<&str, &[&str]> = MAY_DEPEND_ON.into_iter().collect();

    let mut name_by_id = BTreeMap::new();
    let mut id_by_member = BTreeMap::new();
    for pkg in array(&meta, "packages") {
        let (id, name) = (text(pkg, "id"), text(pkg, "name"));
        name_by_id.insert(id.to_string(), name.to_string());
        // Nothing in any build of the workspace is Wasmtime's but what Cranelift brings.
        assert!(
            !name.starts_with("wasmtime") || name == CRANELIFTS_OWN,
            "`{name}` is in the workspace's dependency graph: nothing of ours depends on Wasmtime"
        );
        if !members.contains(id) {
            continue;
        }
        id_by_member.insert(name.to_string(), id.to_string());
        let may = allowed
            .get(name)
            .unwrap_or_else(|| panic!("`{name}` is a member of the workspace this guard does not know: say what it may depend on"));
        for dep in array(pkg, "dependencies") {
            let dep_name = text(dep, "name");
            assert!(
                !dep_name.starts_with("wasmtime"),
                "`{name}` depends on `{dep_name}`: only the fuzz crate names Wasmtime"
            );
            assert!(
                !dep_name.starts_with("wasmos-") || may.contains(&dep_name),
                "`{name}` depends on `{dep_name}`; of the workspace it may depend on {may:?} only"
            );
            // Memory for a kernel needs no engine: `wasmos-hostmem` takes it as a feature.
            if name == "wasmos-hostmem" && ENGINE.contains(&dep_name) {
                assert_eq!(dep.get("optional").and_then(Value::as_bool), Some(true), "`{name}` must take `{dep_name}` as an optional dependency");
            }
        }
    }
    assert_eq!(
        id_by_member.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        allowed.keys().copied().collect::<BTreeSet<_>>(),
        "the members of the workspace are not the crates this guard lists"
    );

    let mut deps_by_id = BTreeMap::new();
    let resolve = meta.get("resolve").unwrap_or_else(|| panic!("missing resolve"));
    for node in array(resolve, "nodes") {
        let deps: Vec<String> = array(node, "dependencies").iter().filter_map(Value::as_str).map(String::from).collect();
        deps_by_id.insert(text(node, "id").to_string(), deps);
    }
    let deps_of = |member: &str| {
        let id = id_by_member.get(member).unwrap_or_else(|| panic!("missing workspace member {member}"));
        transitive_deps(id, &deps_by_id, &name_by_id)
    };

    // The ABI, and an instruction set shared by its translator and its interpreter: nothing
    // under either.
    for leaf in ["wasmos-abi", "wasmos-aarch64"] {
        let deps = deps_of(leaf);
        assert!(deps.is_empty(), "{leaf} must have zero dependencies, found: {deps:?}");
    }

    // The kernel: no engine, no compiler, and no HTTP, TLS, archive or compression crate
    // (images are `wasmos-oci`'s, M8-05).
    let kernel_deps = deps_of("wasmos-kernel");
    let not_in_kernel = ["ureq", "reqwest", "hyper", "http", "rustls", "native-tls", "tar", "flate2", "miniz_oxide",
        "zstd", "zstd-sys", "xz2", "bzip2", "lz4_flex", "brotli", "wasmparser", "wasmos-vm", "wasmos-oci", "wasmos-hostmem"];
    for dep in &kernel_deps {
        assert!(
            !dep.starts_with("wasmtime")
                && !dep.starts_with("cranelift")
                && !ENGINE.contains(&dep.as_str())
                && !not_in_kernel.contains(&dep.as_str()),
            "wasmos-kernel must not transitively depend on `{dep}` (tree: {kernel_deps:?})"
        );
    }

    // The translator hands function bodies to the engine's compile half. It never runs code,
    // so the runtime half is not under it.
    for dep in &deps_of("wasmos-aarch64-aot") {
        assert!(
            !dep.starts_with("wasmos-") || ["wasmos-abi", "wasmos-aarch64", "wasmos-wasm-compile"].contains(&dep.as_str()),
            "wasmos-aarch64-aot must depend on no workspace crate but wasmos-abi, wasmos-aarch64 and the \
             engine's compile half, and not on its runtime (found `{dep}`)"
        );
    }

    // Host memory knows no kernel, and images know no engine.
    for dep in &deps_of("wasmos-hostmem") {
        assert!(
            !dep.starts_with("wasmos-") || ENGINE.contains(&dep.as_str()),
            "wasmos-hostmem must depend on no workspace crate but the engine (found `{dep}`)"
        );
    }
    for dep in &deps_of("wasmos-oci") {
        assert!(
            !ENGINE.contains(&dep.as_str()) && !dep.starts_with("cranelift") && dep != "wasmos-vm" && dep != "wasmos-hostmem",
            "wasmos-oci must not transitively depend on `{dep}`"
        );
    }

    // The engine's two halves stand on nothing of WasmOS's (`architecture_guards_engine.rs`
    // has the rest of what they may not depend on).
    for half in ENGINE {
        for dep in &deps_of(half) {
            assert!(
                !dep.starts_with("wasmos-") || dep == "wasmos-wasm-compile",
                "{half} must depend on no crate of WasmOS's but the compile half (found `{dep}`)"
            );
        }
    }
}
