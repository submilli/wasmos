//! Process image replacement (`SYS_execve`) and direct process creation (`SYS_spawn`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_kernel::state::{
    ExecRequest, KernelState, ProcessEntry, SpawnPgid, SpawnRequest, SpawnSid,
};
use wasmos_kernel::syscall::mm::flush_shared_mmaps_range_mem;
use wasmtime::{Linker, Module, Store, TypedFunc};

use super::{abort_and_remove_threads, build_thread_entry, finish_process};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{StepControl, VmError, VmResult, classify_resource_error};
use crate::loader::{SpawnedImage, spawn_fresh_image};
use crate::memory::{recycle_memory_slot, with_os_kernel_and_mem};
use crate::os::Os;
use crate::state::{ProcessVm, StoreData, ThreadVm, VmState};

#[allow(clippy::too_many_arguments)]
async fn load_and_lookup_start(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    pid: i32,
    image: &ExecRequest,
    cwd: &str,
    module: &Module,
) -> VmResult<(SpawnedImage, TypedFunc<(), ()>)> {
    let argv_refs: Vec<&str> = image.argv.iter().map(String::as_str).collect();
    let env_refs: Vec<&str> = image.env.iter().map(String::as_str).collect();
    let spawned = spawn_fresh_image(
        os,
        vm,
        linker,
        store,
        pid,
        &image.exe_path,
        cwd,
        Arc::clone(&image.wasm_bytes),
        module,
        &argv_refs,
        &env_refs,
    )
    .await?;
    match spawned.instance.get_typed_func::<(), ()>(&mut *store, "_start") {
        Ok(start_fn) => Ok((spawned, start_fn)),
        Err(_) => {
            recycle_memory_slot(vm, store, spawned.memory).await?;
            Err(GuestFault::missing_export("_start").into())
        }
    }
}

async fn kill_faulted_exec(
    os: &Os,
    vm: &mut VmState,
    store: &mut Store<StoreData>,
    pid: i32,
    fault: &GuestFault,
) -> Result<StepControl, KernelBug> {
    let sig = fault.termination_signal();
    finish_process(os, vm, store, pid, i32::from(sig)).await?;
    Ok(if pid == 1 {
        StepControl::ExitPid1
    } else {
        StepControl::Continue
    })
}

/// Replaces `pid`'s address space, threads, and Wasm instance(s) with `req` (`SYS_execve`).
pub(crate) async fn exec_replace_process(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    pid: i32,
    req: ExecRequest,
) -> Result<StepControl, KernelBug> {
    let old_mem = vm
        .remove_process(os, pid)
        .map(|vp| vp.memory)
        .ok_or(KernelBug::Invariant("missing process VM on execve"))?;
    let (old_tids, cur_cwd) = {
        let k = os.lock_kernel()?;
        let p = k
            .processes
            .get(&pid)
            .ok_or(KernelBug::Invariant("missing process on execve"))?;
        (p.threads.clone(), p.cwd.clone())
    };
    let mod_res = os.resolve_compiled_module(&req.exe_path, &req.wasm_bytes);

    with_os_kernel_and_mem(os, store, old_mem, |kernel, slice_mem| {
        let _ = flush_shared_mmaps_range_mem(kernel, slice_mem, pid, None);
    })?;
    abort_and_remove_threads(os, vm, store, pid, &old_tids)?;
    recycle_memory_slot(vm, store, old_mem).await?;

    let new_module = match mod_res {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => return Err(bug),
        Err(VmError::Guest(fault)) => return kill_faulted_exec(os, vm, store, pid, &fault).await,
    };

    let (spawned, start_fn) =
        match load_and_lookup_start(os, vm, linker, store, pid, &req, &cur_cwd, &new_module).await {
            Ok(v) => v,
            Err(VmError::Bug(bug)) => return Err(bug),
            Err(VmError::Guest(fault)) => {
                return kill_faulted_exec(os, vm, store, pid, &fault).await;
            }
        };
    let new_fiber = match store.spawn_task_fiber(start_fn, ()) {
        Ok(fid) => fid,
        Err(e) => {
            recycle_memory_slot(vm, store, spawned.memory).await?;
            return match classify_resource_error(e) {
                VmError::Bug(bug) => Err(bug),
                VmError::Guest(fault) => kill_faulted_exec(os, vm, store, pid, &fault).await,
            };
        }
    };

    let is_dynamic = spawned.dyn_state.is_some();
    let (kb_addr, brk_start) = (spawned.kb_addr, spawned.brk_start);
    vm.insert_thread(
        os,
        pid,
        ThreadVm {
            fiber_id: Some(new_fiber),
            entry_boot_ptr: None,
            tls_base: spawned.tls_base,
            stack_pointer: spawned.stack_pointer,
            saved_sp: spawned.saved_sp,
            dso_tls_bases: spawned.dso_tls_bases,
        },
    );
    vm.insert_process(
        os,
        pid,
        ProcessVm {
            module: new_module,
            memory: spawned.memory,
            dyn_state: spawned.dyn_state,
        },
    );

    let mut k = os.lock_kernel()?;
    let new_mem_id = k.alloc_mem_id();
    let cloexec_fds: Vec<(i32, u64)> = k
        .processes
        .get(&pid)
        .ok_or(KernelBug::Invariant("missing process on execve commit"))?
        .fds
        .iter()
        .filter(|(_, e)| e.cloexec)
        .map(|(&fd, e)| (fd, e.ofd_id))
        .collect();
    for &(_, ofd_id) in &cloexec_fds {
        k.release_ofd(ofd_id);
    }
    k.threads
        .insert(pid, build_thread_entry(pid, pid, kb_addr, None, None, 0, 0));
    let p = k
        .processes
        .get_mut(&pid)
        .ok_or(KernelBug::Invariant("missing process on execve commit"))?;
    for (fd, _) in cloexec_fds {
        p.fds.remove(&fd);
    }
    p.exe_path = req.exe_path;
    p.argv = req.argv;
    p.env = req.env;
    p.wasm_bytes = req.wasm_bytes;
    p.is_dynamic = is_dynamic;
    p.mem_id = new_mem_id;
    p.brk_pos = brk_start;
    p.free_vmas.clear();
    p.mmap_tails.clear();
    p.shared_mmaps.clear();
    p.sig_actions.reset_on_exec();
    p.threads = vec![pid];
    p.group_exit_status = None;
    p.exec_requested = None;
    k.enqueue_runnable(pid);
    Ok(StepControl::Continue)
}

fn finish_spawn_caller(k: &mut KernelState, parent_tid: i32, ret: i64) {
    if let Some(t) = k.threads.get_mut(&parent_tid) {
        t.spawn_result = Some(ret);
    }
    k.enqueue_runnable(parent_tid);
}

/// Finishes a `SYS_spawn` (`docs/abi.md` §9): loads the image prepared by `sys_spawn` into a
/// new process, and resumes `parent_tid` with the child's PID or a negative errno.
pub(crate) async fn spawn_new_process(
    os: &Os,
    vm: &mut VmState,
    linker: &mut Linker<StoreData>,
    store: &mut Store<StoreData>,
    parent_pid: i32,
    parent_tid: i32,
    req: SpawnRequest,
) -> Result<(), KernelBug> {
    let SpawnRequest {
        image,
        fds,
        cwd,
        umask,
        sig_actions,
        sig_blocked,
        pgid,
        sid,
    } = req;

    let module = match os.resolve_compiled_module(&image.exe_path, &image.wasm_bytes) {
        Ok(m) => m,
        Err(VmError::Bug(bug)) => {
            os.lock_kernel()?.release_fd_table(fds);
            return Err(bug);
        }
        Err(VmError::Guest(fault)) => {
            let mut k = os.lock_kernel()?;
            k.release_fd_table(fds);
            finish_spawn_caller(&mut k, parent_tid, fault.errno().to_syscall_ret());
            return Ok(());
        }
    };

    let (spawned, start_fn) =
        match load_and_lookup_start(os, vm, linker, store, parent_pid, &image, &cwd, &module).await
        {
            Ok(v) => v,
            Err(VmError::Bug(bug)) => {
                os.lock_kernel()?.release_fd_table(fds);
                return Err(bug);
            }
            Err(VmError::Guest(fault)) => {
                let mut k = os.lock_kernel()?;
                k.release_fd_table(fds);
                finish_spawn_caller(&mut k, parent_tid, fault.errno().to_syscall_ret());
                return Ok(());
            }
        };
    let fiber = match store.spawn_task_fiber(start_fn, ()) {
        Ok(fid) => fid,
        Err(e) => {
            recycle_memory_slot(vm, store, spawned.memory).await?;
            return match classify_resource_error(e) {
                VmError::Bug(bug) => {
                    os.lock_kernel()?.release_fd_table(fds);
                    Err(bug)
                }
                VmError::Guest(fault) => {
                    let mut k = os.lock_kernel()?;
                    k.release_fd_table(fds);
                    finish_spawn_caller(&mut k, parent_tid, fault.errno().to_syscall_ret());
                    Ok(())
                }
            };
        }
    };

    let is_dynamic = spawned.dyn_state.is_some();
    let (kb_addr, brk_start) = (spawned.kb_addr, spawned.brk_start);
    let child = {
        let mut k = os.lock_kernel()?;
        let child = k.alloc_task_id();
        let mem_id = k.alloc_mem_id();
        k.threads.insert(
            child,
            build_thread_entry(child, child, kb_addr, None, None, sig_blocked, 0),
        );
        k.processes.insert(
            child,
            ProcessEntry {
                pid: child,
                ppid: parent_pid,
                pgid: match pgid {
                    SpawnPgid::Group(g) => g,
                    SpawnPgid::Own => child,
                },
                sid: match sid {
                    SpawnSid::Session(id) => id,
                    SpawnSid::New => child,
                },
                exe_path: image.exe_path,
                argv: image.argv,
                env: image.env,
                wasm_bytes: image.wasm_bytes,
                is_dynamic,
                mem_id,
                brk_pos: brk_start,
                free_vmas: BTreeMap::new(),
                mmap_tails: BTreeMap::new(),
                shared_mmaps: BTreeMap::new(),
                fds,
                cwd,
                umask,
                sig_actions,
                sig_pending: 0,
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: vec![child],
                group_exit_status: None,
                exec_requested: None,
            },
        );
        finish_spawn_caller(&mut k, parent_tid, i64::from(child));
        k.enqueue_runnable(child);
        child
    };
    vm.insert_thread(
        os,
        child,
        ThreadVm {
            fiber_id: Some(fiber),
            entry_boot_ptr: None,
            tls_base: spawned.tls_base,
            stack_pointer: spawned.stack_pointer,
            saved_sp: spawned.saved_sp,
            dso_tls_bases: spawned.dso_tls_bases,
        },
    );
    vm.insert_process(
        os,
        child,
        ProcessVm {
            module,
            memory: spawned.memory,
            dyn_state: spawned.dyn_state,
        },
    );
    Ok(())
}
