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
fn instantiate_in_store_is_sole_wasm_instantiation_site_and_fork_never_instantiates_in_parent() {
    let root = workspace_root();
    let mut vm_files = Vec::new();
    collect_rs_files(&root.join("crates/vm/src"), &mut vm_files);
    vm_files.sort();

    for file in vm_files {
        let rel = file
            .strip_prefix(&root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "crates/vm/src/process_vm.rs" {
            continue;
        }
        let raw = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in ["Instance::new(", "Instance::new_async("] {
                assert!(
                    !code.contains(pat),
                    "{rel}:{} calls `{pat}` directly; all module instantiations must go through `process_vm::instantiate_in_store` (M1-09)",
                    idx.saturating_add(1)
                );
            }
        }
    }

    let fork_rs = fs::read_to_string(root.join("crates/vm/src/lifecycle/fork.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/lifecycle/fork.rs: {e}"));
    assert!(
        fork_rs.contains("fn spawn_parent_rewind_fiber(")
            && fork_rs.contains("parent_store: &Store<StoreData>"),
        "lifecycle/fork.rs must re-enter parent's existing instance and pass `&Store<StoreData>` immutably to `build_fork_child`"
    );

    let fork_snap_rs = fs::read_to_string(root.join("crates/vm/src/dylink/fork_snap.rs"))
        .unwrap_or_else(|e| panic!("read crates/vm/src/dylink/fork_snap.rs: {e}"));
    let prod_part = fork_snap_rs
        .split("#[cfg(test)]")
        .next()
        .unwrap_or(&fork_snap_rs);
    for (idx, line) in prod_part.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        for handle_ty in ["Instance", "Memory", "Global", "Table", "Func", "Tag", "TypedFunc"] {
            assert!(
                !contains_ident(code, handle_ty),
                "dylink/fork_snap.rs:{} references Store-owned Wasmtime handle `{handle_ty}`; parent fork snapshots must hold zero Store handles (M1-09)",
                idx.saturating_add(1)
            );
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
