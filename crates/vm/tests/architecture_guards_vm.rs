//! VM-level Store & Instance lifecycle architecture guards (`docs/arch.md` §3.4, §3.7;
//! `docs/arch-plan.md` M1-09).

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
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

/// `file` as a path from the workspace's root, with `/` between its parts.
fn rel_of(root: &Path, file: &Path) -> String {
    file.strip_prefix(root).unwrap_or(file).to_string_lossy().replace('\\', "/")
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

/// `src`, a file of `crates/vm/src`, as lines of code without their comments, numbered from 1.
fn code_lines(src: &str) -> impl Iterator<Item = (usize, &str)> {
    src.lines().enumerate().map(|(idx, line)| (idx.saturating_add(1), line.split("//").next().unwrap_or("")))
}

/// The fields of `strukt`, a struct `src` declares with one field a line.
fn fields_of<'a>(src: &'a str, strukt: &str) -> &'a str {
    let (_, tail) = src
        .split_once(&format!("struct {strukt} {{"))
        .unwrap_or_else(|| panic!("missing `struct {strukt}`"));
    tail.split_once("\n}\n").map_or(tail, |(fields, _)| fields)
}

#[test]
fn instantiate_in_store_is_sole_wasm_instantiation_site_and_fork_never_instantiates_in_parent() {
    let root = workspace_root();
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();

    // The engine's `Instance::new` is called once, by the store of a process
    // (`proc_store::Store::instantiate`), and that and its form for a host call
    // (`Caller::instantiate`) only by `process_vm.rs`, which counts every instance.
    let mut engine_sites = Vec::new();
    for file in vm_files {
        let rel = rel_of(&root, &file);
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let prod_part = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
        if rel.ends_with("_tests.rs") {
            continue;
        }
        for (line_no, code) in code_lines(prod_part) {
            if code.contains("Instance::new(") || code.contains("Instance::new_async(") {
                engine_sites.push(format!("{rel}:{}", code.trim()));
            }
            let owner = matches!(rel.as_str(), "crates/vm/src/proc_store.rs" | "crates/vm/src/process_vm.rs");
            assert!(
                owner || !code.contains(".instantiate("),
                "{rel}:{line_no} instantiates a module itself; every instantiation goes through \
                 `process_vm::instantiate_in_store` or `instantiate_from_host` (M1-09)"
            );
        }
    }
    assert_eq!(
        engine_sites,
        ["crates/vm/src/proc_store.rs:Instance::new(&store, module, imports, self.aux()?)"],
        "the engine is asked for an instance in one place, `proc_store::Store::instantiate` (M1-09)"
    );
    let pvm_rs = fs::read_to_string(root.join("crates/vm/src/process_vm.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/process_vm.rs: {e}"));
    let pvm_prod = pvm_rs.split("#[cfg(test)]").next().unwrap_or(&pvm_rs);
    assert_eq!(
        (pvm_prod.matches(".instantiate(").count(), pvm_prod.matches("note_instance_created(store_id);").count()),
        (3, 2),
        "process_vm.rs instantiates in `instantiate_in_store` and `instantiate_from_host`, which count the \
         instance, and in `instantiate_own_in_store`, whose instance is the kernel's own"
    );

    // A fork leaves the parent's store as it is: the parent is restarted on the thread it
    // has, and the child is built from a store that is only read.
    let fork_rs = fs::read_to_string(root.join("crates/vm/src/lifecycle/fork.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/lifecycle/fork.rs: {e}"));
    assert!(
        fork_rs.contains("fn restart_parent(parent_vm: &ProcessVm,")
            && fork_rs.contains("parent_store: &Store,")
            && !fork_rs.contains("&mut parent_vm.store")
            && !fork_rs.contains("parent_store: &mut Store"),
        "lifecycle/fork.rs must restart the parent on its own thread and pass its store immutably to `build_fork_child`"
    );

    // What a fork keeps of the parent holds no handle of the parent's store, so none can
    // reach the child's. (A `Module` belongs to the engine, not to a store.)
    let fork_snap_rs = fs::read_to_string(root.join("crates/vm/src/dylink/fork_snap.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/dylink/fork_snap.rs: {e}"));
    for strukt in ["DsoCloneSpec", "ParentDynSnapshot"] {
        let fields = fields_of(&fork_snap_rs, strukt);
        for (line_no, code) in code_lines(fields) {
            for handle_ty in ["Instance", "Memory", "Global", "Table", "Func", "Tag", "Thread", "Extern", "Store"] {
                assert!(
                    !contains_ident(code, handle_ty),
                    "dylink/fork_snap.rs: field {line_no} of `{strukt}` holds `{handle_ty}`, a handle of the \
                     parent's store; a fork's snapshot holds none (M1-09)"
                );
            }
        }
    }
}

#[test]
fn execve_builds_new_vm_before_destroying_old_vm_and_never_unwinds_caller_fiber() {
    let root = workspace_root();
    let exec_rs = fs::read_to_string(root.join("crates/vm/src/lifecycle/exec_spawn.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/lifecycle/exec_spawn.rs: {e}"));
    assert!(
        !exec_rs.contains("kill_faulted_exec"),
        "exec_spawn.rs must return errno to the caller on guest fault instead of killing it (M1-10)"
    );
    let (_, exec_fn) = exec_rs
        .split_once("pub(crate) async fn exec_replace_process(")
        .unwrap_or_else(|| panic!("missing exec_replace_process"));
    let spawn_pos = exec_fn
        .find("spawn_image_into_new_store(")
        .unwrap_or_else(|| panic!("missing spawn_image_into_new_store in exec_replace_process"));
    let drop_pos = exec_fn
        .find("drop(old_proc_vm);")
        .unwrap_or_else(|| panic!("missing drop(old_proc_vm) in exec_replace_process"));
    let into_pos = exec_fn
        .find("prepared.into_process_vm(")
        .unwrap_or_else(|| panic!("missing prepared.into_process_vm in exec_replace_process"));
    assert!(
        spawn_pos < drop_pos && drop_pos < into_pos,
        "exec_replace_process must construct the new VM before dropping old_proc_vm, and drop old_proc_vm before registering the new VM's handles (M1-10)"
    );

    let linker_rs = fs::read_to_string(root.join("crates/vm/src/linker.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/linker.rs: {e}"));
    let (_, exec_arm) = linker_rs
        .split_once("SyscallControl::Exec(req) =>")
        .unwrap_or_else(|| panic!("missing SyscallControl::Exec arm in linker.rs"));
    let (exec_body, _) = exec_arm
        .split_once("SyscallControl::ExitThread")
        .unwrap_or_else(|| panic!("missing SyscallControl::ExitThread arm in linker.rs"));
    assert!(
        exec_body.contains("suspend_caller_fiber(") && !exec_body.contains("ControlUnwind"),
        "SyscallControl::Exec must suspend the caller fiber instead of unwinding so failures return errno (M1-10)"
    );
}

#[test]
fn a_store_has_a_synchronous_limiter_and_a_thread_is_no_instance() {
    let root = workspace_root();

    // 1. The limiter of a store is the engine's synchronous `Limiter`: nothing waits in it,
    //    and nothing of the single-store design or of a pool of thread instances is left.
    let vm_cargo = fs::read_to_string(root.join("crates/vm/Cargo.toml"))
        .unwrap_or_else(|e| panic!("read crates/vm/Cargo.toml: {e}"));
    assert!(
        !vm_cargo.contains("async-trait"),
        "crates/vm/Cargo.toml must not depend on `async-trait`: the store's limiter is synchronous (M1-11)"
    );

    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();
    for file in vm_files {
        let rel = rel_of(&root, &file);
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (line_no, code) in code_lines(&raw) {
            for forbidden in [
                "ResourceLimiterAsync",
                "limiter_async",
                "grow_on_fiber",
                "reset_and_decommit",
                "async_trait",
                "free_memories",
                "recycle_memory_slot",
                "free_thread_instances",
                "PooledThreadInstance",
            ] {
                assert!(
                    !code.contains(forbidden),
                    "{rel}:{line_no} references `{forbidden}`, of the single store, an asynchronous limiter or a \
                     pool of thread instances (M1-11)"
                );
            }
            // A unit test of what a module does on the engine alone has a store and a
            // thread of the engine's of its own.
            assert!(
                rel == "crates/vm/src/proc_store.rs" || rel.ends_with("_tests.rs") || !code.contains("Thread::new("),
                "{rel}:{line_no} makes a thread of the engine outside `proc_store::Store`"
            );
        }
    }

    // 2. The limits are explicit and reach the engine with the store: instances and tables
    //    are counted by the limiter, memories where they are provided.
    let state_rs = fs::read_to_string(root.join("crates/vm/src/state.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/state.rs: {e}"));
    for required in [
        "impl Limiter for StoreBudgetLimiter {",
        "fn allow(&self, what: Allocation, bytes: u64) -> bool {",
        "Allocation::Instance => count_one(&self.instances, self.most_instances()),",
        "Allocation::Table => count_one(&self.tables, self.most_tables()),",
    ] {
        assert!(state_rs.contains(required), "state.rs must have `{required}` (M1-11)");
    }
    let store_rs = fs::read_to_string(root.join("crates/vm/src/proc_store.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/proc_store.rs: {e}"));
    for required in [
        "limiter: Some(limiter as Arc<dyn engine::Limiter>),",
        "let most = limiter.limits().memories;",
        "(made < self.most).then(|| made.saturating_add(1))",
    ] {
        assert!(store_rs.contains(required), "proc_store.rs must have `{required}` (M1-11)");
    }

    // 3. A thread of a process is a thread of the engine in the instances the process has,
    //    with its own value of each thread-scoped global: making one instantiates nothing.
    assert!(
        store_rs.contains("pub(crate) fn new_thread(&self) -> Result<Thread, EngineError> {")
            && store_rs.matches("Thread::new(&self.engine)").count() == 2,
        "a thread of the engine is made by `Store::new_thread` and for the store's own thread"
    );
    let threads_rs = fs::read_to_string(root.join("crates/vm/src/lifecycle/threads.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/lifecycle/threads.rs: {e}"));
    // The first thread of a process is the store's own thread, handed over: a process that
    // asks for no other has one stack and one block of thread-scoped globals, not two.
    assert!(
        store_rs.contains("match self.aux.take() {") && threads_rs.contains("let thread = store.first_thread()"),
        "the first thread of a process is the store's own thread (`Store::first_thread`)"
    );
    assert!(
        threads_rs.contains("store.new_thread()") && !threads_rs.contains("instantiate"),
        "lifecycle/threads.rs makes a thread with `Store::new_thread` and instantiates nothing (M1-11)"
    );
}

#[test]
fn no_wake_path_iterates_over_all_threads_and_wait_reason_is_gone() {
    let root = workspace_root();

    // 1. Neither `WaitReason` nor `wake_matching` exists anywhere under `crates/`.
    let mut all_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut all_files);
    all_files.sort();
    for file in &all_files {
        let rel = rel_of(&root, file);
        if rel == "crates/vm/tests/architecture_guards_vm.rs" {
            continue;
        }
        let raw = fs::read_to_string(file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for forbidden in ["WaitReason", "wake_matching"] {
                assert!(
                    !contains_ident(code, forbidden),
                    "{rel}:{} still references removed `{forbidden}` (M2-01)",
                    idx.saturating_add(1)
                );
            }
        }
    }

    // 2. No production module in `crates/kernel/src` or `crates/vm/src` iterates over
    //    `KernelState::threads` (`.threads.iter`, `.threads.values`, `.threads.keys`,
    //    `.threads.retain`, or `for ... in &...threads`) (`docs/arch-plan.md` M2-01).
    let mut prod_files = Vec::new();
    collect_rs_files(&root.join("crates/kernel/src"), &mut prod_files);
    collect_rs_files(&root.join("crates/vm/src"), &mut prod_files);
    prod_files.sort();
    let forbidden_scans = [
        "self.threads.iter",
        "self.threads.values",
        "self.threads.keys",
        "self.threads.retain",
        "self.threads.into_iter",
        "k.threads.iter",
        "k.threads.values",
        "k.threads.keys",
        "k.threads.retain",
        "k.threads.into_iter",
        "kernel.threads.iter",
        "kernel.threads.values",
        "kernel.threads.keys",
        "kernel.threads.retain",
        "kernel.threads.into_iter",
        "in &self.threads",
        "in &mut self.threads",
        "in &k.threads",
        "in &mut k.threads",
        "in &kernel.threads",
        "in &mut kernel.threads",
        "in &ctx.kernel.threads",
        "in &mut ctx.kernel.threads",
    ];
    for file in prod_files {
        let rel = rel_of(&root, &file);
        // `ProcessVm` owns per-process `threads: BTreeMap<i32, ThreadVm>` (not `KernelState`).
        if rel == "crates/vm/src/process_vm.rs" {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let prod_part = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
        for (idx, line) in prod_part.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in forbidden_scans {
                assert!(
                    !code.contains(pat),
                    "{rel}:{} scans all kernel threads via `{pat}` instead of per-object wait queues (M2-01)",
                    idx.saturating_add(1)
                );
            }
        }
    }
}

#[test]
fn os_owns_run_queue_vm_state_is_removed_and_scheduler_is_vcpu_loop() {
    let root = workspace_root();

    // 1. Legacy stack-local `VmState` must not exist anywhere under `crates/`.
    let mut all_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut all_files);
    all_files.sort();
    for file in &all_files {
        let rel = rel_of(&root, file);
        if rel == "crates/vm/tests/architecture_guards_vm.rs" {
            continue;
        }
        let raw = fs::read_to_string(file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !contains_ident(code, "VmState"),
                "{rel}:{} still references stack-local `VmState` instead of `OsRunQueue` (M2-02)",
                idx.saturating_add(1)
            );
        }
    }

    // 2. `Os` owns `sched: Arc<OsRunQueue>`, and `run_queue.rs` defines the three `VmRunState`
    //    variants (`Parked`, `Queued`, `Running`).
    let os_inst = fs::read_to_string(root.join("crates/vm/src/os_instance.rs"))
        .unwrap_or_else(|e| panic!("read os_instance.rs: {e}"));
    assert!(
        os_inst.contains("pub(crate) sched: Arc<OsRunQueue>,")
            && os_inst.contains("pub fn vm_run_state(&self, pid: i32) -> Option<VmRunState>"),
        "Os must own `sched: Arc<OsRunQueue>` and expose `VmRunState` inspection (M2-02)"
    );
    let rq_rs = fs::read_to_string(root.join("crates/vm/src/run_queue.rs"))
        .unwrap_or_else(|e| panic!("read run_queue.rs: {e}"));
    for required in ["pub enum VmRunState {", "Parked,", "Queued,", "Running,", "struct OsRunQueue {"] {
        assert!(
            rq_rs.contains(required),
            "crates/vm/src/run_queue.rs must define `{required}` (M2-02)"
        );
    }

    // 3. `scheduler.rs` expresses execution as `vcpu_loop(os: Arc<Os>)` over `os.sched.next`,
    //    and the supervisor of a run (`os_handle.rs`) delegates to it without a loop of its own
    //    (it runs the loops under the shutdown's grace period, `os_shutdown.rs`, M7-08).
    let sched_rs = fs::read_to_string(root.join("crates/vm/src/scheduler.rs"))
        .unwrap_or_else(|e| panic!("read scheduler.rs: {e}"));
    assert!(
        sched_rs.contains("pub(crate) async fn vcpu_loop(os: Arc<Os>) -> Result<(), KernelBug>")
            && sched_rs.contains("os.sched.next(&os).await?"),
        "scheduler.rs must define `vcpu_loop(os: Arc<Os>)` over `os.sched.next(&os)` (M2-02)"
    );
    let handle_rs = fs::read_to_string(root.join("crates/vm/src/os_handle.rs"))
        .unwrap_or_else(|e| panic!("read os_handle.rs: {e}"));
    let (_, tail) = handle_rs
        .split_once("async fn supervise(")
        .unwrap_or_else(|| panic!("missing supervise in os_handle.rs"));
    let body = tail.split_once("\n}\n").map_or(tail, |(body, _)| body);
    assert!(
        body.contains("run_vcpu_loops(&os, &tracker)") && !body.contains("loop {"),
        "the supervisor must delegate scheduling to `run_vcpu_loops` with no inline loop (M2-02, M2-03)"
    );
}

#[test]
fn host_worker_pool_spawns_n_vcpu_loops_and_workspace_denies_await_holding_lock() {
    let root = workspace_root();

    // 1. Workspace and standalone `wpkg` lints must deny `await_holding_lock` and
    //    `await_holding_refcell_ref`, and no crate may suppress `await_holding_lock` (M2-03).
    for manifest_rel in ["Cargo.toml", "crates/wpkg/Cargo.toml"] {
        let manifest = fs::read_to_string(root.join(manifest_rel))
            .unwrap_or_else(|e| panic!("read {manifest_rel}: {e}"));
        assert!(
            manifest.contains("await_holding_lock = \"deny\"")
                && manifest.contains("await_holding_refcell_ref = \"deny\""),
            "{manifest_rel} must deny `await_holding_lock` and `await_holding_refcell_ref` (M2-03)"
        );
    }
    for crate_lib in ["crates/vm/src/lib.rs", "crates/kernel/src/lib.rs"] {
        let lib_src = fs::read_to_string(root.join(crate_lib))
            .unwrap_or_else(|e| panic!("read {crate_lib}: {e}"));
        assert!(
            lib_src.contains("#![deny(clippy::await_holding_lock)]"),
            "{crate_lib} must enforce `#![deny(clippy::await_holding_lock)]` (M2-03)"
        );
    }

    let mut all_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut all_files);
    all_files.sort();
    for file in &all_files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        if rel == "crates/vm/tests/architecture_guards_vm.rs" {
            continue;
        }
        let raw = fs::read_to_string(file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains("await_holding_lock") || code.contains("deny("),
                "{rel}:{} must not suppress `clippy::await_holding_lock` (M2-03)",
                idx.saturating_add(1)
            );
        }
    }

    // 2. Production `kernel` and `vm` sources must carry zero `!Send` interior mutability.
    let mut prod_files = Vec::new();
    collect_rs_files(&root.join("crates/kernel/src"), &mut prod_files);
    collect_rs_files(&root.join("crates/vm/src"), &mut prod_files);
    prod_files.sort();
    for file in prod_files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let prod_part = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
        for (idx, line) in prod_part.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for non_send in ["Rc", "RefCell", "Cell"] {
                assert!(
                    !contains_ident(code, non_send),
                    "{rel}:{} uses `!Send` type `{non_send}` in VM/kernel code (M2-03)",
                    idx.saturating_add(1)
                );
            }
        }
    }

    // 3. `Host` owns the multi-thread worker pool and `run_vcpu_loops` spawns `0..os.vcpu_count()`
    //    `vcpu_loop` tasks onto `os.host.worker_pool()`.
    let host_rs = fs::read_to_string(root.join("crates/vm/src/host.rs"))
        .unwrap_or_else(|e| panic!("read host.rs: {e}"));
    assert!(
        host_rs.contains("Builder::new_multi_thread()")
            && host_rs.contains("pub(crate) fn worker_pool(&self) -> &Handle"),
        "Host must own the shared multi-threaded Tokio worker pool (M2-03)"
    );
    let sched_rs = fs::read_to_string(root.join("crates/vm/src/scheduler.rs"))
        .unwrap_or_else(|e| panic!("read scheduler.rs: {e}"));
    assert!(
        sched_rs.contains("for _ in 0..os.vcpu_count()")
            && sched_rs.contains("join_set.spawn_on(")
            && sched_rs.contains("os.host.worker_pool()"),
        "run_vcpu_loops must spawn one `vcpu_loop` per vCPU onto `os.host.worker_pool()` (M2-03)"
    );
}
