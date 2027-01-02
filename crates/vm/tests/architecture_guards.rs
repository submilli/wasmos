//! Workspace-wide SOLID architecture and file-size guardrails enforced in CI.

#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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
    let not_the_kernels =
        ["wasmtime", "wasmos-wasm", "cranelift", "wasmparser", "ureq", "flate2", "zstd", "tar", "wasmos-oci", "wasmos-vm"];
    for forbidden in not_the_kernels {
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
            for forbidden in ["wasmtime", "wasmos_wasm_", "cranelift", "ureq::", "flate2::", "zstd::"] {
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
    // The workspace tests cover linux-x86_64 and darwin-arm64. Translated AArch64 code is
    // compiled differently on every host, so the other release hosts run its tests too.
    for needed in [
        "ubuntu-24.04-arm",
        "windows-latest",
        "cargo test -p wasmos-aarch64 -p wasmos-aarch64-aot",
        "cargo test -p wasmos-vm --test aarch64_elf --test aarch64_dynamic",
        "--test a64_dyncall_calls",
        "--test a64_tier",
        "--test a64_differential",
        "--test aarch64_generated",
    ] {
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
            for forbidden in ["SyscallEnv", "TestSyscallEnv", "SuspendError", ".suspend(", "wasmtime", "wasmos_wasm_"] {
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
fn fault_boundary_prevents_guest_faults_and_raw_engine_errors_from_escaping_scheduler() {
    let root = workspace_root();
    // An error of the engine's says nothing of whose fault it is: a trap is the guest's, a
    // limit is the process's, anything else a bug. So it is classified where it is returned
    // and never converted wholesale, and a guest's fault never becomes a kernel bug. The one
    // conversion is into `ExecError`, which still holds the engine's error to classify.
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();
    let mut from_engine = Vec::new();
    for file in &vm_files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        let raw = read_text(file);
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || !trimmed.starts_with("impl From<") {
                continue;
            }
            assert!(
                !trimmed.contains("From<GuestFault> for KernelBug"),
                "{rel}:{} turns a guest's fault into a kernel bug",
                idx.saturating_add(1)
            );
            let engines = ["From<EngineError>", "Error>", "From<Trap>", "From<CompileError>"];
            let of_engine = trimmed.contains("wasmos_wasm_") || trimmed.contains("engine::");
            if of_engine || engines.iter().any(|from| trimmed.contains(from)) {
                from_engine.push(format!("{rel}: {trimmed}"));
            }
        }
    }
    assert_eq!(
        from_engine,
        [
            "crates/vm/src/fault.rs: impl From<VmError> for KernelError {",
            "crates/vm/src/fault.rs: impl From<EngineError> for ExecError {",
            "crates/vm/src/fault.rs: impl From<ExecError> for EngineError {",
        ],
        "an error of the engine's is converted without being classified (`docs/arch.md` §3.5)"
    );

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
    //    what belongs to the process memory (its reservation, whether it may grow now, and
    //    in `DynCode` the code the process generated, decoded and translated, for each
    //    instruction set) and the one handle a host import finds its caller's exports in.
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
        ["os", "pid", "current_tid", "limiter", "address_space", "main_instance", "memory_may_grow", "code"],
        "StoreData is `(os, pid, current_tid, limiter)` plus the reservation behind the process memory, whose \
         permission table every kernel access asks (M3-04), the instance of a process that is one module, which \
         the engine's `Caller` does not carry, the flag that lets the memory grow only while the kernel grows \
         it, and the code in that memory that the process generated (`DynCode`): no kernel state"
    );
    assert_eq!(
        fields_of("crates/vm/src/dyn_code.rs", "pub(crate) struct DynCode {"),
        ["a64_cache", "a64_tier", "elf"],
        "DynCode is, for AArch64 code, the decode cache of the process memory (M4-12) and the translated regions of its code, which are instances of the process's Store (M4-16), and what a translated AArch64 process enters generated code through (`docs/arch.md` §8.16): no kernel state"
    );

    // 4. Legacy `StoreState` and `data_and_store_mut` must not exist anywhere, and nothing
    //    outside `wasmos-vm`'s store/caller glue may read `Store::data` or `Caller::data`.
    let allowed_store_data_readers: BTreeSet<&str> = BTreeSet::from([
        "crates/vm/src/dyn_code.rs",
        // The instance of the executable, for the code directory of a translated process.
        "crates/vm/src/elf_dyn.rs",
        // Whether a store's failure was its OOM kill.
        "crates/vm/src/fault.rs",
        "crates/vm/src/guest_mem.rs",
        "crates/vm/src/linker.rs",
        // Records the instance of a process that is one module.
        "crates/vm/src/loader.rs",
        "crates/vm/src/memory.rs",
        // The store and the caller themselves, and `caller_task` for host code outside the glue.
        "crates/vm/src/proc_store.rs",
        "crates/vm/src/process_vm.rs",
        "crates/vm/src/scheduler.rs",
        "crates/vm/src/state.rs",
    ]);
    let mut all_src_files = Vec::new();
    for crate_name in ["abi", "kernel", "vm", "oci", "daemon", "ffi", "cli", "wpkg"] {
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

    // The kernel's host functions are made once for the engine (`SharedFunc`), by
    // `build_shared_linker`, which only the Host calls. A store gets a function of its own
    // only in `proc_store.rs`, for what one process needs bound.
    for file in vm_files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let raw = read_text(&file);
        let file_name = rel.strip_prefix("crates/vm/src/").unwrap_or(&rel);
        for (idx, line) in raw.lines().enumerate() {
            // `SharedFunc::new_raw` is not a `Func::new_raw`.
            let code = line.split("//").next().unwrap_or("").replace("SharedFunc::", "Shared::");
            for (pat, only_in) in [
                ("Shared::new", &["linker.rs"][..]),
                ("Linker { syscalls", &["linker.rs"][..]),
                ("build_shared_linker(", &["linker.rs", "host.rs"][..]),
                ("Func::new(", &["proc_store.rs"][..]),
                ("Func::new_raw(", &["proc_store.rs"][..]),
                ("Func::wrap(", &[][..]),
                ("&mut Linker", &[][..]),
            ] {
                assert!(
                    only_in.contains(&file_name) || rel.ends_with("_tests.rs") || !code.contains(pat),
                    "{rel}:{} has `{pat}`: the shared host functions are made once at start-up and a \
                     store's own in `proc_store.rs` (M1-07)",
                    idx.saturating_add(1)
                );
            }
        }
    }

    let linker_rs = read_text(&root.join("crates/vm/src/linker.rs"));
    let (_, methods) = linker_rs.split_once("\nimpl Linker {").unwrap_or_else(|| panic!("missing `impl Linker`"));
    let methods = methods.split_once("\n}\n").map_or(methods, |(methods, _)| methods);
    assert!(
        linker_rs.contains("pub(crate) struct Linker {\n    syscalls: HashMap<&'static str, SharedFunc>,\n}")
            && linker_rs.contains("pub(crate) fn build_shared_linker(engine: &Engine) -> Result<Linker, KernelBug> {")
            && linker_rs.matches("Linker { syscalls").count() == 1
            && !methods.contains("&mut self")
            && !methods.contains("instantiate")
            && !linker_rs.contains("fn register_syscalls("),
        "the shared linker is a private map of the engine's shared host functions that only \
         `build_shared_linker` fills and nothing changes or instantiates through"
    );

    let host_rs = read_text(&root.join("crates/vm/src/host.rs"));
    assert!(
        host_rs.contains("\n    linker: Linker,")
            && host_rs.contains("\n    module_cache: ModuleCache,")
            && host_rs.matches("build_shared_linker(").count() == 1
            && host_rs.contains("pub(crate) fn linker(&self) -> &Linker {"),
        "Host must own the immutable shared Linker, built once, and the budgeted ModuleCache"
    );

    let os_inst = read_text(&root.join("crates/vm/src/os_instance.rs"));
    assert!(
        !os_inst.contains("module_cache:"),
        "Os must not own a per-OS module_cache; caching belongs at the Host level (M1-07)"
    );
}
