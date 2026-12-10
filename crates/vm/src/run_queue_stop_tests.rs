//! A `ProcessVm` checked in after `OsRunQueue::shutdown_all` is handed back to be dropped, not
//! stranded in a drained map where its `Store -> Arc<Os>` cycle would leak the whole `Os`.

use std::sync::Arc;
use std::time::Duration;

use wasmos_abi::linux::POLLIN;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::vfs::BaseImage;

use super::{build_min_abi_v2_module, encode_sleb};
use crate::error::VmInputEvent;
use crate::host::Host;
use crate::os_config::{Console, OsConfig};

#[test]
fn checkin_after_shutdown_all_hands_the_vm_back_so_the_os_drops() {
    // PID 1: read(0, 0x20100, 1), then exit_group(0). It parks on the TTY read.
    let mut body = vec![0x41, 0x00, 0x42];
    encode_sleb(&mut body, 0x2_0100);
    body.extend_from_slice(&[0x42, 0x01, 0x10, 0x00, 0x1a]);
    body.extend_from_slice(&[0x41, 0x00, 0x10, 0x01, 0x1a]);
    let wasm = build_min_abi_v2_module(
        &[
            ("SYS_read", &[0x7f, 0x7e, 0x7e], &[0x7e]),
            ("SYS_exit_group", &[0x7f], &[0x7e]),
        ],
        &[],
        &body,
        None,
    );
    let mut base = BaseImage::new();
    base.insert_file("/bin/r", 0o755, wasm);
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("{e}")));
    let (_in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = OsConfig {
        rootfs: base,
        argv: vec!["/bin/r".to_string()],
        memory_max: 64 << 20,
        console: Console { tty: true, raw: true, input: Some(in_rx), ..Console::default() },
        ..OsConfig::default()
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let (run, os, budget) = rt.block_on(async {
        let handle = host
            .create_os(cfg)
            .unwrap_or_else(|e| panic!("create_os: {e}"))
            .start()
            .await
            .unwrap_or_else(|e| panic!("start: {e}"));
        let os = Arc::clone(handle.os());
        let budget = Arc::clone(handle.budget());
        let exerciser = std::thread::spawn(move || {
            while !(os.parked_vcpu_count() == 1 && os.parked_vm_pids() == vec![1]) {
                std::thread::sleep(Duration::from_millis(2));
            }
            // Check PID 1 out as a vCPU would: move it onto a private queue, wake it, pop it.
            let (vm, tid) = {
                let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                let wq = WaitQueue::new();
                k.block_thread(1, &[(wq.clone(), POLLIN)], None);
                let _ = k.notify_wq(&wq, POLLIN);
                os.sched
                    .try_pop_next(&mut k)
                    .unwrap_or_else(|| panic!("PID 1 not runnable"))
            };
            assert_eq!(tid, 1);
            // The step ends after the OS shut down; the check-in must not keep the VM.
            os.sched.shutdown_all();
            let back = os.sched.checkin_after_step(vm, ProcRunState::Parked);
            assert!(back.is_some(), "a stopped queue must hand the VM back");
            assert!(os.parked_vm_pids().is_empty());
            Arc::downgrade(&os)
        });
        let run = tokio::time::timeout(Duration::from_secs(60), handle.wait()).await;
        let os = exerciser.join().unwrap_or_else(|_| panic!("exerciser panicked"));
        (run, os, budget)
    });
    assert!(run.is_ok(), "the run must end once the queue is shut down");
    assert!(os.upgrade().is_none(), "the Os must drop: no VM left holding it");
    assert_eq!(budget.used(), 0);
}
