//! Signals sent to `wasmos run` reach the guest, as `docker run` proxies them (`--sig-proxy`):
//! `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1` and `SIGUSR2` become
//! [`VmInputEvent::Signal`] with the Linux number, which the kernel routes to the main process,
//! or for the terminal signals to the controlling TTY's foreground process group
//! (`docs/arch.md` §12.4). Without this the host's default action killed `wasmos` itself, so a
//! guest never saw the `SIGTERM` that asks it to shut down, and its handlers never ran.
//!
//! The signal goes straight to the running OS, not through the console channel: that channel
//! closing is what tells the OS no more input can come, which deadlock detection relies on.
//! Before the OS is running (pulling or compiling the image) or after it has ended, a signal
//! ends `wasmos` with `128 + signal`, as the host's default action did.
//!
//! A guest that ignores the signal keeps running, as under Docker; `SIGKILL` still ends
//! `wasmos`. On a raw host TTY, Ctrl-C is a byte of input, not a host `SIGINT`, so it reaches
//! the guest through the line discipline as before.

#![forbid(unsafe_code)]

use std::sync::Arc;

use tokio::task::JoinHandle;
use wasmos_vm::{VmInputEvent, WasmOs};

/// Starts one task per proxied signal; each forwards every delivery for as long as it runs.
/// Abort the returned tasks when the run ends.
#[cfg(unix)]
pub(crate) fn spawn_signal_proxy(wasm_os: &Arc<WasmOs>) -> Vec<JoinHandle<()>> {
    use tokio::signal::unix::{signal, SignalKind};
    use wasmos_kernel::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2};

    let proxied = [
        (SignalKind::hangup(), SIGHUP),
        (SignalKind::interrupt(), SIGINT),
        (SignalKind::quit(), SIGQUIT),
        (SignalKind::terminate(), SIGTERM),
        (SignalKind::user_defined1(), SIGUSR1),
        (SignalKind::user_defined2(), SIGUSR2),
    ];
    let mut tasks = Vec::new();
    for (kind, sig) in proxied {
        let Ok(mut stream) = signal(kind) else {
            continue;
        };
        let wasm_os = Arc::clone(wasm_os);
        tasks.push(tokio::spawn(async move {
            while stream.recv().await.is_some() {
                let delivered = wasm_os
                    .active_os()
                    .is_some_and(|os| os.send_event(VmInputEvent::Signal(sig)).is_ok());
                if !delivered {
                    std::process::exit(128_i32.saturating_add(i32::from(sig)));
                }
            }
        }));
    }
    tasks
}

/// Host signals are not proxied on this platform.
#[cfg(not(unix))]
pub(crate) fn spawn_signal_proxy(_wasm_os: &Arc<WasmOs>) -> Vec<JoinHandle<()>> {
    Vec::new()
}
