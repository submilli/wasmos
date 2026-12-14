//! Workspace-wide SOLID architecture and file-size guardrails enforced in CI.

#![allow(clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const MAX_RUST_FILE_LINES: usize = 550;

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
        let entry = entry.unwrap_or_else(|e| panic!("dir entry: {e}"));
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_handwritten_rust_file_in_workspace_stays_within_loc_cap() {
    let root = workspace_root();
    let crates_dir = root.join("crates");
    let generated_syscalls = crates_dir.join("abi/src/syscalls.rs");

    let mut files = Vec::new();
    collect_rs_files(&crates_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected Rust source files under crates/");

    let mut violations = Vec::new();
    for file in files {
        if file == generated_syscalls {
            continue;
        }
        let raw = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let lines = raw.lines().count();
        if lines > MAX_RUST_FILE_LINES {
            let rel = file.strip_prefix(&root).unwrap_or(&file).display();
            violations.push(format!("{rel}: {lines} lines (max {MAX_RUST_FILE_LINES})"));
        }
    }
    assert!(
        violations.is_empty(),
        "Rust files exceeding {MAX_RUST_FILE_LINES} LOC:\n{}",
        violations.join("\n")
    );
}

#[test]
fn kernel_crate_remains_strictly_engine_http_and_archive_free() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("crates/kernel/Cargo.toml"))
        .unwrap_or_else(|e| panic!("read crates/kernel/Cargo.toml: {e}"));
    for forbidden in ["wasmtime", "ureq", "flate2", "zstd", "tar", "wasmos-oci", "wasmos-vm"] {
        assert!(
            !manifest.contains(forbidden),
            "crates/kernel/Cargo.toml must not depend on `{forbidden}`"
        );
    }

    let mut kernel_files = Vec::new();
    collect_rs_files(&root.join("crates/kernel/src"), &mut kernel_files);
    let kernel_tests = root.join("crates/kernel/tests");
    if kernel_tests.is_dir() {
        collect_rs_files(&kernel_tests, &mut kernel_files);
    }
    for file in kernel_files {
        let raw = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in ["wasmtime", "ureq::", "flate2::", "zstd::"] {
                assert!(
                    !trimmed.contains(forbidden),
                    "{}:{} references forbidden dependency `{forbidden}`",
                    file.display(),
                    idx.saturating_add(1)
                );
            }
        }
    }
}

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
        if let Some(children) = deps_by_id.get(&cur) {
            for child in children {
                stack.push(child.clone());
            }
        }
    }
    names
}

#[test]
fn resolved_dependency_graph_enforces_crate_boundaries() {
    let root = workspace_root();
    let cargo = option_env!("CARGO").unwrap_or("cargo");
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(&root)
        .output()
        .unwrap_or_else(|e| panic!("run cargo metadata: {e}"));
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let meta: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("parse cargo metadata JSON: {e}"));

    let mut name_by_id = BTreeMap::new();
    let mut id_by_workspace_name = BTreeMap::new();
    let workspace_members: BTreeSet<String> = meta
        .get("workspace_members")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing workspace_members"))
        .iter()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();

    let packages = meta
        .get("packages")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing packages"));
    for pkg in packages {
        let id = pkg
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("package missing id"));
        let name = pkg
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("package missing name"));
        name_by_id.insert(id.to_string(), name.to_string());
        if workspace_members.contains(id) {
            id_by_workspace_name.insert(name.to_string(), id.to_string());
            let direct_wasmtime: BTreeSet<&str> = pkg
                .get("dependencies")
                .and_then(Value::as_array)
                .map(|deps| deps.iter().filter_map(|d| d.get("name").and_then(Value::as_str)).collect())
                .unwrap_or_default();
            let direct_wasmtime: BTreeSet<&str> =
                direct_wasmtime.into_iter().filter(|n| n.starts_with("wasmtime")).collect();
            // The translator hands Cranelift IR to the engine's compiler. It never runs code,
            // so it gets the compiler-side crates and not the runtime.
            let compiler_side = BTreeSet::from(["wasmtime-environ", "wasmtime-internal-cranelift"]);
            let allowed = match name {
                "wasmos-vm" | "wasmos-cwasm" | "wasmos-hostmem" => !direct_wasmtime.is_empty(),
                "wasmos-rv64-aot" | "wasmos-aarch64-aot" => direct_wasmtime == compiler_side,
                _ => direct_wasmtime.is_empty(),
            };
            assert!(
                allowed,
                "only `wasmos-vm`, `wasmos-cwasm` and `wasmos-hostmem` may directly depend on `wasmtime*`, and the translators on {compiler_side:?} (found {direct_wasmtime:?} on `{name}`)"
            );
        }
    }

    let cwasm_src = read_text(&root.join("crates/cwasm/src/lib.rs"));
    let unsafe_count = cwasm_src.matches("unsafe {").count();
    assert_eq!(
        unsafe_count, 1,
        "wasmos-cwasm must contain exactly one audited `unsafe` block (`Module::deserialize_file`), found {unsafe_count}"
    );
    assert!(
        cwasm_src.contains("Module::deserialize_file(") && cwasm_src.contains("#![deny(unsafe_code)]"),
        "wasmos-cwasm must deny unsafe_code crate-wide and wrap only Module::deserialize_file"
    );

    let mut deps_by_id = BTreeMap::new();
    let nodes = meta
        .get("resolve")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("missing resolve.nodes"));
    for node in nodes {
        let id = node
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("resolve node missing id"));
        let deps: Vec<String> = node
            .get("dependencies")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("resolve node missing dependencies"))
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        deps_by_id.insert(id.to_string(), deps);
    }

    let abi_id = id_by_workspace_name
        .get("wasmos-abi")
        .unwrap_or_else(|| panic!("missing workspace member wasmos-abi"));
    let abi_deps = transitive_deps(abi_id, &deps_by_id, &name_by_id);
    assert!(
        abi_deps.is_empty(),
        "wasmos-abi must have zero dependencies, found: {abi_deps:?}"
    );

    // An instruction set, shared by its translator and its interpreter: nothing under it.
    for core in ["wasmos-rv64", "wasmos-aarch64"] {
        let id = id_by_workspace_name.get(core).unwrap_or_else(|| panic!("missing workspace member {core}"));
        let deps = transitive_deps(id, &deps_by_id, &name_by_id);
        assert!(deps.is_empty(), "{core} must have zero dependencies, found: {deps:?}");
    }

    let kernel_id = id_by_workspace_name
        .get("wasmos-kernel")
        .unwrap_or_else(|| panic!("missing workspace member wasmos-kernel"));
    let kernel_deps = transitive_deps(kernel_id, &deps_by_id, &name_by_id);
    // No engine, and no HTTP, TLS, archive or compression crate: images are `wasmos-oci`'s (M8-05).
    let not_in_kernel = ["ureq", "reqwest", "hyper", "http", "rustls", "native-tls", "tar", "flate2", "miniz_oxide",
        "zstd", "zstd-sys", "xz2", "bzip2", "lz4_flex", "brotli", "wasmos-vm", "wasmos-oci", "wasmos-hostmem"];
    for dep in &kernel_deps {
        assert!(
            !dep.starts_with("wasmtime") && !not_in_kernel.contains(&dep.as_str()),
            "wasmos-kernel must not transitively depend on `{dep}` (tree: {kernel_deps:?})"
        );
    }

    for (aot, core) in [("wasmos-rv64-aot", "wasmos-rv64"), ("wasmos-aarch64-aot", "wasmos-aarch64")] {
        let id = id_by_workspace_name.get(aot).unwrap_or_else(|| panic!("missing workspace member {aot}"));
        for dep in &transitive_deps(id, &deps_by_id, &name_by_id) {
            assert!(
                dep != "wasmtime" && (!dep.starts_with("wasmos-") || dep == "wasmos-abi" || dep == core),
                "{aot} must depend on no workspace crate but wasmos-abi and {core}, and not on the engine's runtime (found `{dep}`)"
            );
        }
    }

    let oci_id = id_by_workspace_name
        .get("wasmos-oci")
        .unwrap_or_else(|| panic!("missing workspace member wasmos-oci"));
    let oci_deps = transitive_deps(oci_id, &deps_by_id, &name_by_id);
    for dep in &oci_deps {
        assert!(
            !dep.starts_with("wasmtime") && dep != "wasmos-vm",
            "wasmos-oci must not transitively depend on `{dep}`"
        );
    }
}

#[test]
fn ci_workflow_runs_workspace_and_wpkg_all_targets_tests() {
    let root = workspace_root();
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .unwrap_or_else(|e| panic!("read .github/workflows/ci.yml: {e}"));
    assert!(
        ci_yml.contains("cargo test -p wasmos-kernel --all-targets"),
        "CI must verify standalone `wasmos-kernel` build & tests (`cargo test -p wasmos-kernel --all-targets`)"
    );
    assert!(
        ci_yml.contains("cargo test --workspace --all-targets"),
        "CI must run `cargo test --workspace --all-targets`"
    );
    assert!(
        ci_yml.contains("cargo test --manifest-path crates/wpkg/Cargo.toml --all-targets"),
        "CI must run `cargo test --manifest-path crates/wpkg/Cargo.toml --all-targets`"
    );
    // The workspace tests cover linux-x86_64 and darwin-arm64. Translated RISC-V code is
    // compiled differently on every host, so the other release hosts run its tests too.
    for needed in ["ubuntu-24.04-arm", "windows-latest", "cargo test -p wasmos-rv64 -p wasmos-rv64-aot", "cargo test -p wasmos-vm --test rv64_elf", "--test rv64_riscv_tests",
        "cargo test -p wasmos-aarch64 -p wasmos-aarch64-aot", "cargo test -p wasmos-vm --test aarch64_elf --test aarch64_dynamic",
        "--test a64_dyncall_calls", "--test a64_tier", "--test a64_differential", "--test aarch64_generated"] {
        assert!(ci_yml.contains(needed), "CI must run the translated executables' tests on every release host (`{needed}`)");
    }
}

#[test]
fn every_syscall_module_uses_syscall_ctx_without_suspending_or_engine_types() {
    let root = workspace_root();
    let mut syscall_files = Vec::new();
    collect_rs_files(&root.join("crates/kernel/src/syscall"), &mut syscall_files);
    syscall_files.sort();
    assert!(!syscall_files.is_empty(), "expected syscall modules under crates/kernel/src/syscall");

    for file in syscall_files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).display().to_string();
        let raw = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in ["SyscallEnv", "TestSyscallEnv", "SuspendError", ".suspend(", "wasmtime"] {
                assert!(
                    !trimmed.contains(forbidden),
                    "{rel}:{} uses forbidden `{forbidden}` instead of `SyscallCtx` / `SyscallOutcome`",
                    idx.saturating_add(1)
                );
            }
        }
    }
}

#[test]
fn fault_boundary_prevents_guest_faults_and_raw_wasmtime_errors_from_escaping_scheduler() {
    let root = workspace_root();
    let error_rs = fs::read_to_string(root.join("crates/vm/src/error.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/error.rs: {e}"));
    for (idx, line) in error_rs.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        for forbidden in [
            "From<wasmtime::Error>",
            "From<wasmtime::MemoryAccessError>",
            "From<GuestFault> for KernelBug",
        ] {
            assert!(
                !trimmed.contains(forbidden),
                "crates/vm/src/error.rs:{} must not define blanket `{forbidden}`",
                idx.saturating_add(1)
            );
        }
    }

    let scheduler_rs = fs::read_to_string(root.join("crates/vm/src/scheduler.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/scheduler.rs: {e}"));
    assert!(
        scheduler_rs.contains("async fn step_process_vm(")
            && scheduler_rs.contains("-> Result<StepControl, KernelBug>"),
        "scheduler step functions must return `Result<StepControl, KernelBug>` so guest faults cannot escape"
    );
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack.get(start..).and_then(|s| s.find(ident)) {
        let pos = start.saturating_add(rel);
        let end = pos.saturating_add(ident.len());
        let before_ok = pos == 0 || !bytes.get(pos.saturating_sub(1)).copied().is_some_and(is_id);
        let after_ok = !bytes.get(end).copied().is_some_and(is_id);
        if before_ok && after_ok {
            return true;
        }
        start = pos.saturating_add(1);
    }
    false
}

#[test]
fn os_object_owns_kernel_lock_and_store_data_is_minimal_and_vm_private() {
    let root = workspace_root();

    // 1. `crates/vm/src/lib.rs` must deny holding `MutexGuard` across `.await` (Invariant I5).
    let vm_lib = fs::read_to_string(root.join("crates/vm/src/lib.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/lib.rs: {e}"));
    assert!(
        vm_lib.contains("#![deny(clippy::await_holding_lock)]"),
        "crates/vm/src/lib.rs must enforce `#![deny(clippy::await_holding_lock)]`"
    );

    // 2. `Os` must hold `KernelState` behind a private `Mutex<KernelState>`.
    let os_inst = fs::read_to_string(root.join("crates/vm/src/os_instance.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/os_instance.rs: {e}"));
    assert!(
        os_inst.contains("pub struct Os {") && os_inst.contains("\n    kernel: Mutex<KernelState>,"),
        "Os must hold `KernelState` behind a private `kernel: Mutex<KernelState>` lock"
    );

    // 3. `StoreData` must contain ONLY `(os, pid, current_tid, limiter)` (`docs/arch.md` §3.2),
    //    and what belongs to the process memory: its reservation, and in `DynCode` the code
    //    the process generated, decoded and translated, for each instruction set.
    let fields_of = |file: &str, header: &str| -> Vec<String> {
        let text = fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("read {file}: {e}"));
        let (_, after_hdr) = text.split_once(header).unwrap_or_else(|| panic!("missing `{header}` in {file}"));
        let (body, _) = after_hdr.split_once("\n}").unwrap_or_else(|| panic!("unterminated `{header}`"));
        body.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .map(|l| {
                let before_colon = l.split(':').next().unwrap_or("").trim();
                before_colon.rsplit_once(' ').map_or(before_colon, |(_, n)| n).to_string()
            })
            .collect()
    };
    assert_eq!(
        fields_of("crates/vm/src/state.rs", "pub(crate) struct StoreData {"),
        ["os", "pid", "current_tid", "limiter", "address_space", "code"],
        "StoreData is `(os, pid, current_tid, limiter)` plus the reservation behind the process memory, whose permission table every kernel access asks (M3-04), and the code in that memory that the process generated (`DynCode`): no kernel state"
    );
    assert_eq!(
        fields_of("crates/vm/src/dyn_code.rs", "pub(crate) struct DynCode {"),
        ["rv64_cache", "rv64_tier", "a64_cache", "a64_tier", "elf"],
        "DynCode is, for RV64 and for AArch64 code, the decode cache of the process memory (M4-12) and the translated regions of its code, which are instances of the process's Store (M4-16), and what a translated AArch64 process enters generated code through (`docs/arch.md` §8.16): no kernel state"
    );

    // 4. Legacy `StoreState` and `data_and_store_mut` must not exist anywhere, and nothing
    //    outside `wasmos-vm`'s store/caller glue may read `Store::data` or `Caller::data`.
    let allowed_store_data_readers: BTreeSet<&str> = BTreeSet::from([
        "crates/vm/src/dyn_code.rs",
        "crates/vm/src/guest_mem.rs",
        "crates/vm/src/linker.rs",
        "crates/vm/src/memory.rs",
        "crates/vm/src/process_vm.rs",
        "crates/vm/src/scheduler.rs",
        "crates/vm/src/state.rs",
    ]);
    let mut all_src_files = Vec::new();
    for crate_name in ["abi", "kernel", "vm", "oci", "daemon", "cli", "wpkg"] {
        let src_dir = root.join("crates").join(crate_name).join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, &mut all_src_files);
        }
    }
    all_src_files.sort();

    for file in all_src_files {
        let rel = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !contains_ident(code, "StoreState") && !code.contains("data_and_store_mut"),
                "{rel}:{} references removed `StoreState` or `data_and_store_mut`",
                idx.saturating_add(1)
            );
            if !rel.starts_with("crates/vm/") {
                assert!(
                    !contains_ident(code, "StoreData"),
                    "{rel}:{} outside `wasmos-vm` must not reference `StoreData`",
                    idx.saturating_add(1)
                );
            }
            if !allowed_store_data_readers.contains(rel.as_str()) {
                for pat in ["store.data(", "store.data_mut(", "caller.data(", "caller.data_mut("] {
                    assert!(
                        !code.contains(pat),
                        "{rel}:{} reads Store/Caller data (`{pat}`); only VM store/caller glue may read StoreData",
                        idx.saturating_add(1)
                    );
                }
            }
        }
    }
}

#[test]
fn shared_linker_is_immutable_after_startup_and_module_cache_lives_on_host() {
    let root = workspace_root();
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();

    let forbidden_linker_mutations = [
        "Linker::new(", "&mut Linker", ".allow_shadowing(", ".define(", ".func_new(",
        ".func_new_async(", ".func_wrap(", ".func_wrap_async(", ".alias(", ".alias_module(",
        ".instantiate(", ".instantiate_async(",
    ];
    for file in vm_files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let raw = read_text(&file);
        let is_linker_rs = rel == "crates/vm/src/linker.rs";
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in forbidden_linker_mutations {
                if is_linker_rs && matches!(pat, "Linker::new(" | "&mut Linker" | ".func_new(") {
                    continue;
                }
                assert!(
                    !code.contains(pat),
                    "{rel}:{} mutates or instantiates via Linker (`{pat}`); Linker must be immutable after start-up (M1-07)",
                    idx.saturating_add(1)
                );
            }
        }
    }

    let linker_rs = read_text(&root.join("crates/vm/src/linker.rs"));
    assert!(
        linker_rs.contains("pub(crate) fn build_shared_linker(")
            && !linker_rs.contains("pub(crate) fn register_syscalls(")
            && !linker_rs.contains("pub fn register_syscalls("),
        "only startup-only `build_shared_linker` may populate a Linker"
    );

    let host_rs = read_text(&root.join("crates/vm/src/host.rs"));
    assert!(
        host_rs.contains("linker: Linker<StoreData>,")
            && host_rs.contains("module_cache: ModuleCache,"),
        "Host must own the immutable shared Linker and budgeted ModuleCache"
    );

    let os_inst = read_text(&root.join("crates/vm/src/os_instance.rs"));
    assert!(
        !os_inst.contains("module_cache:"),
        "Os must not own a per-OS module_cache; caching belongs at the Host level (M1-07)"
    );
}
