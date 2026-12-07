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
        host_rs.contains("HostMemoryCreator::kernel_managed()")
            && host_rs.contains("cfg.with_host_memory("),
        "Host must install the kernel-managed hostmem memory creator on its engine"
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

/// M3-03: the engine never touches a protected page from host code, and a module cannot make
/// it write to memory while it instantiates (`docs/arch.md` §6.2, §15).
#[test]
fn bulk_memory_operations_are_fault_safe_and_active_data_is_refused() {
    let root = workspace_root();
    let added = |patch: &str| -> String {
        read_text(&root.join("patches").join(patch))
            .lines()
            .filter(|l| l.starts_with('+'))
            .collect::<Vec<_>>()
            .join("\n")
    };

    // Host calls: both builtins can fail, and both ask the memory before they touch it. The
    // third vendored crate changes only for that, for the foreign-code hook's trait method, and
    // for the size up to which a table is computed at compile time (`docs/arch.md` §15).
    let environ_patch = read_text(&root.join("patches/wasmtime-environ-49.0.6-submilli.patch"));
    let environ_files: Vec<&str> =
        environ_patch.lines().filter_map(|l| l.strip_prefix("diff --git a/")).collect();
    assert_eq!(
        environ_files,
        [
            "src/builtin.rs b/src/builtin.rs",
            "src/compile/mod.rs b/src/compile/mod.rs",
            "src/compile/module_environ.rs b/src/compile/module_environ.rs",
            "src/tunables.rs b/src/tunables.rs",
        ]
    );
    let environ = added("wasmtime-environ-49.0.6-submilli.patch");
    // The table limit is a setting with Wasmtime's default, raised only by the VM.
    assert!(environ.contains("pub precomputed_table_limit: u64,") && environ.contains("precomputed_table_limit: 1 << 20,"));
    assert!(added("wasmtime-49.0.6-submilli.patch").contains("pub fn precomputed_table_limit(&mut self, elements: u64)"));
    assert!(read_text(&root.join("crates/vm/src/host.rs")).contains("cfg.precomputed_table_limit(wasmos_abi::DYN_BASE);"));
    for builtin in [
        "memory_copy(vmctx: vmctx, dst: pointer, src: pointer, len: size) -> bool;",
        "memory_fill(vmctx: vmctx, dst: pointer, val: u32, len: size) -> bool;",
    ] {
        assert!(environ.contains(builtin), "the builtin must return a trap flag: `{builtin}`");
    }
    let runtime = added("wasmtime-49.0.6-submilli.patch");
    assert_eq!(
        runtime.matches(".host_access_allowed(").count(),
        3,
        "memory_copy checks its source and its destination, memory_fill its destination"
    );
    assert_eq!(runtime.matches("return Err(Trap::MemoryOutOfBounds.into());").count(), 2);
    assert!(runtime.contains("fn is_accessible(&self, offset: usize, len: usize, write: bool) -> bool {"));
    assert!(runtime.contains("return memory.is_accessible(offset, len, write);"));

    // Inlined copies: an access to a linear memory keeps the heap trap code.
    let cranelift = added("wasmtime-internal-cranelift-49.0.6-submilli.patch");
    assert!(
        cranelift.contains("CheckedEntity::Memory(_) if self.clif_memory_traps_enabled() =>")
            && cranelift.contains("ir::MemFlagsData::new()")
            && cranelift.contains("let load_flags = self.inline_copy_memflags(builder.func, src_entity);")
            && cranelift.contains("let store_flags = self.inline_copy_memflags(builder.func, dst_entity);"),
        "an inlined copy must be able to trap on a linear memory"
    );

    // The answer comes from the permission table.
    let creator = read_text(&root.join("crates/hostmem/src/creator.rs"));
    assert!(
        creator.contains("fn is_accessible(&self, offset: usize, len: usize, write: bool) -> bool {")
            && creator.contains("self.reservation.check_access(offset, len, required).is_ok()"),
        "FlatMemory must answer the engine from the reservation's permission table"
    );

    // The loader refuses active data segments before the engine sees the module, and all three
    // vendored crates are the patched ones.
    let validate = read_text(&root.join("crates/vm/src/validate.rs"));
    assert!(validate.contains("reject_active_data_segments(section, next_pos)?;"));
    let cache = read_text(&root.join("crates/vm/src/module_cache.rs"));
    let (check, compile) = (cache.find("extract_target_header(wasm_bytes)?"), cache.find("Module::new("));
    assert!(matches!((check, compile), (Some(check), Some(compile)) if check < compile));
    let manifest = read_text(&root.join("Cargo.toml"));
    let script = read_text(&root.join("scripts/apply-wasmtime-patch.py"));
    for krate in ["wasmtime", "wasmtime-internal-cranelift", "wasmtime-environ"] {
        assert!(
            manifest.contains(&format!("{krate} = {{ path = \"vendor/{krate}-49.0.6\" }}")),
            "Cargo.toml must patch in the vendored `{krate}`"
        );
        assert!(
            script.contains(&format!("patches/{krate}-49.0.6-submilli.patch")),
            "the vendoring script must apply the `{krate}` patch"
        );
    }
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

/// M3-04: a process memory has pages host code cannot touch, so guest memory is reached only
/// through `guest_mem.rs`, which asks the permission table before every copy
/// (`docs/arch.md` §5.3, §6.2).
#[test]
fn guest_memory_is_touched_only_through_the_permission_checked_view() {
    let root = workspace_root();
    let host_rs = read_text(&root.join("crates/vm/src/host.rs"));
    assert!(
        !host_rs.contains("HostMemoryCreator::new()"),
        "the engine must not commit process memories: the kernel maps every page"
    );

    // The engine's accessors that read or write linear memory, or hand out a slice of it.
    let accessors = [".data(", ".data_mut(", ".read(&", ".write(&mut", "data_and_store_mut"];
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();
    for file in &vm_files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        if rel == "crates/vm/src/guest_mem.rs" {
            continue;
        }
        for (idx, line) in read_text(file).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in accessors {
                // `store.data()` and `caller.data()` return the `StoreData`, not memory.
                let hit = code
                    .match_indices(pat)
                    .any(|(at, _)| !code.get(at.saturating_add(pat.len())..).is_some_and(|rest| rest.starts_with(')')));
                assert!(
                    !hit,
                    "{rel}:{}: `{pat}` touches guest memory without asking the permission table; use `ProcMem`",
                    idx.saturating_add(1)
                );
            }
        }
    }

    // `ProcMem` asks the table in the one function every copy goes through, never follows a
    // pointer into the null page, and maps pages only by way of the reservation.
    let guest_mem = read_text(&root.join("crates/vm/src/guest_mem.rs"));
    let check = guest_mem
        .find("fn check_access(")
        .and_then(|at| guest_mem.get(at..))
        .unwrap_or_else(|| panic!("ProcMem::check_access is missing"));
    assert!(check.contains(".check_access(offset, len, required)"));
    assert!(check.contains("addr < PAGE_SIZE"), "the kernel must refuse addresses in the null page");
    for copy in ["fn read_into(", "fn write_bytes(", "pub(crate) fn is_zero(", "pub(crate) fn bytes("] {
        let body = guest_mem
            .find(copy)
            .and_then(|at| guest_mem.get(at..))
            .and_then(|rest| rest.split_once("\n    }\n").map(|(body, _)| body))
            .unwrap_or_else(|| panic!("`{copy}` is missing from guest_mem.rs"));
        let checked = body.find("checked_range(").or_else(|| body.find(".check_access("));
        let touched = body.find(".data(").or_else(|| body.find(".data_mut("));
        assert!(
            matches!((checked, touched), (Some(c), Some(t)) if c < t),
            "`{copy}` must ask the permission table before it touches the memory"
        );
    }

    // The kernel crate reaches pages only through the two `GuestMem` operations, and the
    // syscalls that change the address space all mirror the change.
    let mem_rs = read_text(&root.join("crates/kernel/src/mem.rs"));
    assert!(mem_rs.contains("fn protect_pages(") && mem_rs.contains("fn discard_pages("));
    let mm = [
        read_text(&root.join("crates/kernel/src/syscall/mm.rs")),
        read_text(&root.join("crates/kernel/src/syscall/mm_ops.rs")),
    ]
    .concat();
    assert!(!mm.contains("zero_range("), "an unmapped page holds nothing: mappings are never zeroed by hand");
    for handler in ["pub fn sys_brk(", "pub fn sys_munmap(", "pub fn sys_mmap(", "pub fn sys_mprotect(", "pub fn sys_madvise(", "pub fn sys_mremap("] {
        let body = mm
            .find(handler)
            .and_then(|at| mm.get(at..))
            .and_then(|rest| rest.split_once("\n}\n").map(|(body, _)| body))
            .unwrap_or_else(|| panic!("`{handler}` is missing"));
        assert!(
            ["mirror(ctx", "back_new_mapping(", "finish_munmap(ctx"].iter().any(|m| body.contains(m)),
            "`{handler}` must carry its change into page protection"
        );
    }
}

/// M6-01: shared objects enforce the never-shrink rule at both the public and `sys` layers, and
/// unmapping inside a reservation replaces pages via `MAP_FIXED` rather than punching holes with
/// `munmap` (`docs/arch.md` I10, §11.2, §11.4, §11.6).
#[test]
fn shared_objects_enforce_never_shrink_and_alias_without_punching_reservation_holes() {
    let root = workspace_root();
    let shared_rs = read_text(&root.join("crates/hostmem/src/shared.rs"));
    assert!(
        shared_rs.contains("if new_size < current {")
            && shared_rs.contains("HostMemError::CannotShrink"),
        "SharedObject::grow must enforce the never-shrink rule before any host call"
    );

    let sys_mod = read_text(&root.join("crates/hostmem/src/sys/mod.rs"));
    assert!(
        sys_mod.contains("if new_len < self.len {")
            && sys_mod.contains("file_offset.checked_add(len)")
            && sys_mod.contains("end <= file.len()"),
        "sys::SharedFile and Mapping::map_shared must re-check never-shrink and object bounds"
    );

    let unix_rs = read_text(&root.join("crates/hostmem/src/sys/unix.rs"));
    assert!(
        unix_rs.contains("libc::memfd_create(") && unix_rs.contains("create_unlinked_shm_file_in("),
        "Unix backend must use memfd_create on Linux and an unlinked private-dir file on macOS"
    );
    assert_eq!(
        unix_rs.matches("libc::munmap(").count(),
        1,
        "only whole-reservation `release` may call `munmap`; sub-range unmaps must use `MAP_FIXED`"
    );

    let ci = read_text(&root.join(".github/workflows/ci.yml"));
    assert!(
        ci.contains("--test shared_aliasing_wasm"),
        "TSan CI job must run `shared_aliasing_wasm`"
    );
}
