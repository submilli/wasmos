//! Architecture guards for `wasmos-hostmem` (`docs/arch.md` I9, §6.2, §11.2;
//! `docs/arch-plan.md` M3-02): where `unsafe` may appear on the kernel's side, the lints behind
//! the crate's `unsafe` policy, the single path by which a process memory is created, and how
//! the engine's own accesses to such a memory are answered. Who reads and writes guest memory
//! is `architecture_guards_guest_mem.rs`; the engine's `unsafe` is `architecture_guards_engine.rs`.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// The only files of the workspace, outside the engine, that may contain `unsafe` code.
const UNSAFE_ALLOWED: &[&str] = &[
    "crates/ffi/src/c_api.rs",
    "crates/ffi/src/napi_api.rs",
    "crates/hostmem/src/backing.rs",
    "crates/hostmem/src/sys/fault.rs",
    "crates/hostmem/src/sys/fault_none.rs",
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
fn unsafe_code_exists_only_in_the_listed_hostmem_and_ffi_modules() {
    let root = workspace_root();
    let mut files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut files);
    files.sort();

    let mut seen = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        // The guards quote the keyword. The engine has its list in `architecture_guards_engine.rs`.
        if rel.contains("/tests/architecture_guards") || rel.starts_with("crates/wasm-engine/") {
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
    for module in ["mod backing;", "mod sys;"] {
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
    assert_eq!(allows, 2, "hostmem re-allows unsafe_code on exactly `backing` and `sys`");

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
    let ours: Vec<&str> = manifest.lines().map(str::trim).filter(|l| l.starts_with("wasmos-")).collect();
    assert_eq!(
        ours,
        ["wasmos-wasm-engine = { path = \"../wasm-engine\", optional = true }"],
        "hostmem depends on no workspace crate but the engine, and on that only as a feature"
    );
    assert!(manifest.contains("engine = [\"dep:wasmos-wasm-engine\"]") && !manifest.contains("default = ["));

    // Nothing but `provider` names the engine, and that module has no `unsafe`: it answers
    // the engine through the reservation's checked accessors. Nothing in the crate forms a
    // slice of guest bytes: the only slice it builds is the table of atomics in `backing`.
    let lib = read_text(&root.join("crates/hostmem/src/lib.rs"));
    assert!(
        lib.contains("#[cfg(feature = \"engine\")]\nmod provider;"),
        "the engine's memory provider is built only with the `engine` feature"
    );
    let mut files = Vec::new();
    collect_rs_files(&root.join("crates/hostmem/src"), &mut files);
    for file in files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let src = read_text(&file);
        if !rel.ends_with("/provider.rs") && !rel.ends_with("/provider_tests.rs") {
            assert!(!src.contains("wasmos_wasm_") && !src.contains("wasmtime"), "{rel} must not use an engine");
        }
        if !rel.ends_with("/backing.rs") {
            assert!(!src.contains("from_raw_parts"), "{rel} must not build a slice from raw memory");
        } else {
            assert!(
                !src.contains("from_raw_parts_mut") && src.matches("from_raw_parts(").count() == 1,
                "backing.rs may form a slice only once, for the AtomicU8 permission table (never the data range)"
            );
        }
    }
}

#[test]
fn process_memories_are_created_only_through_the_hostmem_provider() {
    let root = workspace_root();
    // The store of a process is given a provider of kernel-managed reservations, in which
    // the engine commits nothing, with a guard before each as well as the engine's after it,
    // and the Host's pool, which a reservation leaves only as a new object.
    let store_rs = read_text(&root.join("crates/vm/src/proc_store.rs"));
    assert!(
        store_rs.contains("HostMemoryProvider::kernel_managed_in(Arc::clone(host.address_spaces()))")
            && store_rs.contains(".with_guard_before(before)")
            && store_rs.contains(".with_pool(Arc::clone(host.address_space_pool()));")
            && store_rs.contains("memory: Some(Arc::clone(&memories) as Arc<dyn MemoryProvider>),")
            && store_rs.contains("let inner = self.host.new_memory(ty, layout)?;"),
        "a process's store must take its memories from the kernel-managed hostmem provider"
    );
    // What leaves the pool is a reservation nothing else holds, as a new object: a handle from
    // the process it was (`Weak<Reservation>` in `vm_handles.rs`) cannot be upgraded to it.
    let pool_rs = read_text(&root.join("crates/hostmem/src/pool.rs"));
    assert!(
        pool_rs.contains("if let Ok(reservation) = Arc::try_unwrap(pooled) {")
            && pool_rs.contains("return Some(Arc::new(reservation));")
            && pool_rs.matches("idle.swap_remove(").count().saturating_add(pool_rs.matches("idle.remove(").count()) == 1,
        "a pooled reservation is handed out in one place, `ReservationPool::take`, as a new `Arc`"
    );
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();
    let rel_of = |f: &PathBuf| f.strip_prefix(&root).unwrap_or(f).to_string_lossy().replace('\\', "/");
    for file in &vm_files {
        let src = read_text(file);
        // The engine must not commit a process memory: the kernel maps every page.
        assert!(
            !src.contains("HostMemoryProvider::new()") && !src.contains("HostMemoryProvider::kernel_managed()"),
            "{}: a process memory comes from the Host's registry, kernel-managed",
            rel_of(file)
        );
        // A store without a provider would get a memory of the engine's own, all of it
        // accessible: every store of the VM is made with one.
        assert!(
            rel_of(file) == "crates/vm/src/proc_store.rs" || rel_of(file).ends_with("_tests.rs")
                || (!src.contains("Store::with(") && !src.contains("engine::Store::new(") && !src.contains("StoreOptions {")),
            "{}: a store of the engine is made only by `proc_store::Store::new`, with the provider",
            rel_of(file)
        );
    }

    // `Memory::new` appears once, in `kernel_memory_new`, and the process allocator checks what
    // came back: one reservation of `TASK_SIZE`, nothing committed, guarded below.
    let ctor = "Memory::new(";
    let sites: Vec<String> =
        vm_files.iter().filter(|f| read_text(f).contains(ctor)).map(rel_of).collect();
    assert_eq!(sites, ["crates/vm/src/memory.rs"], "only `kernel_memory_new` may create a Memory");
    let memory_rs = read_text(&root.join("crates/vm/src/memory.rs"));
    assert_eq!(memory_rs.matches(ctor).count(), 1);
    let alloc = memory_rs
        .find("pub(crate) fn allocate_process_memory(")
        .and_then(|at| memory_rs.get(at..))
        .and_then(|rest| rest.split_once("\n}\n").map(|(body, _)| body))
        .unwrap_or_else(|| panic!("allocate_process_memory is missing"));
    for check in [
        "let reservations = store.reservations();",
        "let [reservation] = reservations.as_slice() else {",
        "size == task_size",
        "if reservation.committed_bytes() != 0 {",
        "reservation.guard_before()",
    ] {
        assert!(alloc.contains(check), "allocate_process_memory must verify the reservation (`{check}`)");
    }
}

/// M3-03: the engine never touches a protected page from host code, and a module cannot make
/// it write to memory while it instantiates (`docs/arch.md` §6.2; `docs/wasm-engine.md` §3.4).
#[test]
fn the_engines_own_accesses_are_answered_from_the_permission_table_and_active_data_is_refused() {
    let root = workspace_root();

    // The engine: what it does itself to a memory it was given (`memory.copy`, `memory.fill`,
    // `memory.init`, `Memory::read` and `write`) it asks of the provider, and the memory's
    // address goes to compiled code and nowhere else.
    let engine_memory = read_text(&root.join("crates/wasm-engine/src/memory.rs"));
    for through in [
        "Backing::Given(given) => given.read(offset, bytes).then_some(()),",
        "Backing::Given(given) => given.write(offset, bytes).then_some(()),",
        "return given.copy_within(dst, src, len);",
        "Backing::Given(given) => given.fill(dst, byte, len),",
        "self.write(dst, slice).is_some()",
    ] {
        assert!(engine_memory.contains(through), "the engine must ask the provider: `{through}`");
    }
    let mut engine_files = Vec::new();
    collect_rs_files(&root.join("crates/wasm-engine/src"), &mut engine_files);
    let given: usize = engine_files.iter().map(|f| read_text(f).matches("given.base()").count()).sum();
    let outside: Vec<&PathBuf> = engine_files
        .iter()
        .filter(|f| !f.ends_with("memory.rs") && read_text(f).contains("Backing::Given"))
        .collect();
    assert!(given == 1 && outside.is_empty(), "a provider's memory is handled in `memory.rs`, its address read once");

    // The provider: every access is the reservation's, after the permission table said yes,
    // and for a page of a host file after the file did.
    let provider = read_text(&root.join("crates/hostmem/src/provider.rs"));
    let heal = read_text(&root.join("crates/hostmem/src/heal.rs"));
    let (_, accessors) = provider
        .split_once("impl LinearMemory for ReservedMemory {")
        .unwrap_or_else(|| panic!("provider.rs must implement `LinearMemory` for `ReservedMemory`"));
    let accessors = accessors.split_once("\n}\n").map_or(accessors, |(accessors, _)| accessors);
    assert!(
        provider.contains("self.reservation.host_may_touch(offset, len, required).then_some((offset, len))")
            && accessors.matches("self.may_touch(").count() == 2
            && unsafe_code_lines(&provider).is_empty()
            && heal.matches("if self.check_access(offset, len, required).is_err() {").count() == 2,
        "ReservedMemory must answer the engine from the reservation's permission table: `read` and `write` ask once"
    );
    let body_of = |text: &str, accessor: &str| {
        text.find(accessor)
            .and_then(|at| text.get(at..))
            .and_then(|rest| rest.split_once("\n    }").map(|(body, _)| body.to_string()))
            .unwrap_or_else(|| panic!("`{accessor}` is missing"))
    };
    for accessor in ["fn read(", "fn write("] {
        let body = body_of(accessors, accessor);
        let (asks, touches) = (body.find("self.may_touch("), body.find("self.reservation."));
        assert!(
            matches!((asks, touches), (Some(asks), Some(touches)) if asks < touches),
            "`{accessor}` of `ReservedMemory` must ask the permission table before it touches a byte"
        );
    }
    // A fill and a copy are the reservation's own, which ask the table once for the whole
    // range under the lock they write under, and the host file first if one is mapped.
    let copy = read_text(&root.join("crates/hostmem/src/copy.rs"));
    for (accessor, through, inner, asks) in [
        ("fn fill(", "self.reservation.host_fill(offset, byte, len)", "pub fn fill_with(", 1),
        ("fn copy_within(", "self.reservation.host_move(dst, src, len)", "pub fn move_within(", 2),
    ] {
        let body = body_of(accessors, accessor);
        assert!(
            body.contains(through) && body.matches("self.reservation.").count() == 1,
            "`{accessor}` of `ReservedMemory` must go through `{through}` and touch nothing else"
        );
        let code = body_of(&copy, inner);
        let (lock, first, touches) = (code.find("self.lock_data()"), code.find("self.check_access("), code.find("self.backing()"));
        assert!(
            code.matches("self.check_access(").count() == asks
                && matches!((lock, first, touches), (Some(lock), Some(first), Some(touches)) if lock < first && first < touches),
            "`{inner}` must take the lock and ask the permission table before it touches a byte"
        );
    }
    for (outer, inner) in [("pub fn host_fill(", "self.fill_with("), ("pub fn host_move(", "self.move_within(")] {
        let body = body_of(&heal, outer);
        let (asks, touches) = (body.find("self.host_may_touch("), body.find(inner));
        assert!(
            body.contains("self.backing().faults().is_none()")
                && matches!((asks, touches), (Some(asks), Some(touches)) if asks < touches),
            "`{outer}` must ask whether the host may touch the range, unless no host file is mapped, before `{inner}`"
        );
    }

    // The loader refuses active data segments before the engine sees the module.
    let validate = read_text(&root.join("crates/vm/src/validate.rs"));
    assert!(validate.contains("reject_active_data_segments(section, next_pos)?;"));
    let cache = read_text(&root.join("crates/vm/src/module_cache.rs"));
    let (check, compile) = (cache.find("extract_target_header(wasm_bytes)?"), cache.find("Module::with_options("));
    assert!(matches!((check, compile), (Some(check), Some(compile)) if check < compile));
    assert!(!cache.contains("Module::new("), "a program is compiled once, after its header was checked");
}

#[test]
fn ci_runs_hostmem_on_every_host_family_it_has_a_backend_for() {
    let ci = read_text(&workspace_root().join(".github/workflows/ci.yml"));
    assert!(ci.contains("cargo test --workspace --all-targets"), "Unix hosts run the workspace tests");
    assert!(
        ci.contains("windows-latest")
            && ci.contains("cargo test -p wasmos-hostmem --features engine")
            && ci.contains("cargo clippy -p wasmos-hostmem --all-targets --features engine -- -D warnings"),
        "CI must lint and run hostmem with its provider on Windows, where no other job exercises its backend"
    );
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

#[test]
fn ffi_denies_unsafe_crate_wide_and_reallows_it_only_on_foreign_abis() {
    let root = workspace_root();
    let ffi = root.join("crates/ffi");
    let lib = read_text(&ffi.join("src/lib.rs"));
    assert!(lib.contains("#![deny(unsafe_code)]"), "wasmos-ffi must deny unsafe_code crate-wide");
    for module in ["pub mod c_api;", "pub mod napi_api;"] {
        let allowed = lib
            .find(module)
            .and_then(|at| lib.get(..at))
            .is_some_and(|before| before.trim_end().ends_with("#[allow(unsafe_code)]"));
        assert!(allowed, "`{module}` must be the item `#[allow(unsafe_code)]` applies to");
    }

    let mut files = Vec::new();
    collect_rs_files(&ffi, &mut files);
    let allows: usize = files
        .iter()
        .map(|f| read_text(f).matches("allow(unsafe_code)").count())
        .sum();
    assert_eq!(allows, 2, "wasmos-ffi re-allows unsafe_code on `c_api` and `napi_api` alone");

    let manifest = read_text(&ffi.join("Cargo.toml"));
    for lint in [
        "unsafe_code = \"deny\"",
        "unsafe_op_in_unsafe_fn = \"deny\"",
        "undocumented_unsafe_blocks = \"deny\"",
        "multiple_unsafe_ops_per_block = \"deny\"",
        "missing_safety_doc = \"deny\"",
        "indexing_slicing = \"deny\"",
        "arithmetic_side_effects = \"deny\"",
    ] {
        assert!(manifest.contains(lint), "crates/ffi/Cargo.toml must set `{lint}`");
    }
}
