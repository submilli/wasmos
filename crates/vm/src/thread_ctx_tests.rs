use std::future::Future;
use std::sync::Arc;

use wasmos_abi::TargetHeader;
use wasmos_kernel::vfs::BaseImage;
use wasmos_wasm_engine::{Global, Val};

use super::*;
use crate::host::{Host, HostConfig};
use crate::lifecycle::finish_process;
use crate::lifecycle::threads::{entry_fiber, new_guest_thread};
use crate::os_config::OsConfig;
use crate::os_handle::OsHandle;
use crate::proc_store::thread_global;
use crate::process_vm::ThreadVm;

fn run_async<F: Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"))
        .block_on(fut)
}

fn thread_sp(proc_vm: &ProcessVm, tid: i32) -> i64 {
    let (Some(tv), Some(thread)) = (proc_vm.get_thread(tid), proc_vm.engine_thread(tid)) else {
        panic!("tid {tid} has no engine thread");
    };
    tv.ctx.current_sp(thread, proc_vm.dyn_state.as_ref())
}

/// Thread `tid`'s value of `global`.
fn thread_i64(proc_vm: &ProcessVm, tid: i32, global: Global) -> Option<i64> {
    let thread = proc_vm.engine_thread(tid).unwrap_or_else(|| panic!("tid {tid} has no engine thread"));
    thread_global(&proc_vm.store, thread, global).unwrap_or_else(|e| panic!("global of tid {tid}: {e}")).i64()
}

/// A second thread of `proc_vm`'s store, not started, with its stack charged.
fn unstarted_thread(os: &Os, proc_vm: &ProcessVm) -> (Thread, wasmos_kernel::budget::BudgetGuard) {
    new_guest_thread(os, &proc_vm.store, proc_vm.pid, "test").unwrap_or_else(|e| panic!("new thread: {e:?}"))
}

fn push_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let mut b = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, u64::try_from(s.len()).unwrap_or(0));
    out.extend_from_slice(s.as_bytes());
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, u64::try_from(payload.len()).unwrap_or(0));
    out.extend_from_slice(payload);
}

fn push_target_section(out: &mut Vec<u8>) {
    let mut sec = Vec::new();
    push_str(&mut sec, "submilli.target");
    sec.extend_from_slice(&(TargetHeader { major: 2, minor: 0, profile: 0, flags: 0 }).encode());
    push_section(out, 0, &sec);
}

/// Minimal valid static v2 Wasm binary importing `submilli.memory` + `submilli.__kernel_block`
/// and exporting `_start`, `__stack_pointer`, and `__tls_base`.
fn build_minimal_static_wasm() -> Arc<[u8]> {
    let mut w = b"\0asm\x01\0\0\0".to_vec();
    push_target_section(&mut w);
    push_section(&mut w, 1, &[0x01, 0x60, 0x00, 0x00]);
    let mut imps = Vec::new();
    push_uleb(&mut imps, 2);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x04]);
    push_str(&mut imps, "submilli");
    push_str(&mut imps, "__kernel_block");
    imps.extend_from_slice(&[0x03, 0x7e, 0x01]);
    push_section(&mut w, 2, &imps);
    push_section(&mut w, 3, &[0x01, 0x00]);
    let mut globs = Vec::new();
    push_uleb(&mut globs, 2);
    for init in [0x3_0000_i64, 0x1_0000_i64] {
        globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
        push_sleb(&mut globs, init);
        globs.push(0x0b);
    }
    push_section(&mut w, 6, &globs);
    let mut exps = Vec::new();
    push_uleb(&mut exps, 3);
    for (n, k, idx) in [("_start", 0x00_u8, 0_u8), ("__stack_pointer", 0x03, 1), ("__tls_base", 0x03, 2)] {
        push_str(&mut exps, n);
        exps.extend_from_slice(&[k, idx]);
    }
    push_section(&mut w, 7, &exps);
    push_section(&mut w, 10, &[0x01, 0x02, 0x00, 0x0b]);
    Arc::from(w)
}

/// Boots `wasm_bytes` as PID 1 of a new OS that nothing runs, and checks its VM out.
async fn boot_pid1(
    exe_path: &str,
    wasm_bytes: Arc<[u8]>,
    mut rootfs: BaseImage,
) -> (OsHandle, Box<ProcessVm>) {
    rootfs.insert_file(exe_path, 0o755, wasm_bytes);
    let host = Arc::new(Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("Host: {e:?}")));
    let config = OsConfig {
        rootfs,
        argv: vec![exe_path.to_string()],
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    let os = host.create_os(config).unwrap_or_else(|e| panic!("create_os failed: {e:?}"));
    let (handle, booted, _epoch_run) = os.boot().await.unwrap_or_else(|e| panic!("boot failed: {e:?}"));
    assert!(booted);
    let proc_vm = {
        let mut k = handle.lock_kernel().unwrap_or_else(|e| panic!("{e:?}"));
        handle
            .sched
            .try_pop_next(&mut k)
            .map(|(vm, _)| vm)
            .unwrap_or_else(|| panic!("pid 1 must be runnable"))
    };
    (handle, proc_vm)
}

#[test]
fn compute_tls_slab_bytes_handles_zero_standard_and_over_page_alignments() {
    assert_eq!(compute_tls_slab_bytes([]), (0, 16));
    assert_eq!(compute_tls_slab_bytes([(0, 64), (0, 128)]), (0, 16));
    assert_eq!(compute_tls_slab_bytes([(24, 8), (32, 32)]), (64, 32));
    let (bytes, max_al) = compute_tls_slab_bytes([(96, 131_072)]);
    assert_eq!((bytes, max_al), (96_u64.saturating_add(WASM_PAGE_SIZE), 131_072));
}

#[test]
fn static_thread_context_isolates_per_thread_globals_in_one_instance() {
    run_async(async {
        let (handle, mut proc_vm) =
            boot_pid1("/bin/static_ctx", build_minimal_static_wasm(), BaseImage::new()).await;
        let os = Arc::clone(handle.os());
        assert_eq!(proc_vm.link_mode(), ThreadLinkMode::Static);

        let Some(ThreadContext::Static(shared)) = proc_vm.get_thread(1).map(|tv| &tv.ctx) else {
            panic!("expected static ctx");
        };
        let shared = *shared;
        let sp1_before = thread_sp(&proc_vm, 1);
        let tls1_before = thread_i64(&proc_vm, 1, shared.tls_base);
        assert_ne!(sp1_before, 0x2_8000);

        // A second thread runs in the same instance: the handles are the process's, the
        // values are its own, and it starts with what the module's initialisers say.
        let (thread2, stack_guard) = unstarted_thread(&os, &proc_vm);
        assert_eq!((shared.read_sp(&thread2), shared.read_tls_base(&thread2)), (0x3_0000, 0x1_0000));
        thread2.set_global(shared.stack_pointer, Val::I64(0x2_8000)).unwrap_or_else(|e| panic!("{e}"));
        thread2.set_global(shared.tls_base, Val::I64(0x1_9000)).unwrap_or_else(|e| panic!("{e}"));
        if let Some(g) = shared.kb_global {
            thread2.set_global(g, Val::I64(0x2_f000)).unwrap_or_else(|e| panic!("{e}"));
        }
        let fiber = entry_fiber(&proc_vm.store, thread2, stack_guard, &shared.instance, None)
            .unwrap_or_else(|e| panic!("entry fiber tid 2: {e:?}"));
        proc_vm.insert_thread(
            2,
            ThreadVm {
                fiber: Some(fiber),
                entry_boot_ptr: None,
                ctx: ThreadContext::Static(StaticThreadContext { kb_addr: 0x2_f000, ..shared }),
            },
        );
        assert!(os.budget.used() > 0, "the thread's stack is charged");

        // Readying a thread of a statically linked process writes nothing.
        activate_thread_before_step(&os, &mut proc_vm, 2)
            .unwrap_or_else(|e| panic!("activate static tid 2: {e:?}"));
        activate_thread_before_step(&os, &mut proc_vm, 1)
            .unwrap_or_else(|e| panic!("activate static tid 1: {e:?}"));
        assert_eq!(thread_sp(&proc_vm, 1), sp1_before);
        assert_eq!(thread_sp(&proc_vm, 2), 0x2_8000);
        assert_eq!(thread_i64(&proc_vm, 1, shared.tls_base), tls1_before);
        assert_eq!(thread_i64(&proc_vm, 2, shared.tls_base), Some(0x1_9000));
        if let Some(g) = shared.kb_global {
            assert_eq!(thread_i64(&proc_vm, 1, g), Some(shared.kb_addr.cast_signed()));
            assert_eq!(thread_i64(&proc_vm, 2, g), Some(0x2_f000));
        }

        // A thread that ends takes its values and its stack's charge with it, and leaves
        // the other thread's alone.
        proc_vm.abort_and_remove_thread(2);
        assert!(proc_vm.engine_thread(2).is_none());
        assert_eq!(thread_sp(&proc_vm, 1), sp1_before);

        let _ = finish_process(&os, proc_vm, 0).await;
        assert_eq!(handle.budget().used(), 0);
    });
}

#[path = "thread_ctx_dynamic_tests.rs"]
mod dynamic;
