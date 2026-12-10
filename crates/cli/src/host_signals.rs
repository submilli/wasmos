//! Signals sent to `wasmos run` reach the guest, as `docker run` proxies them (`--sig-proxy`):
//! `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1` and `SIGUSR2` become
//! [`VmInputEvent::Signal`] with the Linux number, which the kernel routes to the main process,
//! or for the terminal signals to the controlling TTY's foreground process group
//! (`docs/arch.md` §12.4). Without this the host's default action killed `wasmos` itself, so a
//! guest never saw the `SIGTERM` that asks it to shut down, and its handlers never ran.
//!
//! The signal goes straight to the running OS, not through the console channel: that channel
//! closing is what tells the OS no more input can come, which deadlock detection relies on.
//! Before the OS is running (compiling and loading the command) or after it has ended, a
//! signal ends `wasmos` with `128 + signal`, as the host's default action did.
//!
//! A guest that ignores the signal keeps running, as under Docker; `SIGKILL` still ends
//! `wasmos`. On a raw host TTY, Ctrl-C is a byte of input, not a host `SIGINT`, so it reaches
//! the guest through the line discipline as before.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::task::JoinHandle;
use wasmos_vm::Os;
#[cfg(unix)]
use wasmos_vm::VmInputEvent;

/// The tasks that forward host signals, and the OS they forward to once it runs. Dropping it
/// stops the forwarding.
pub(crate) struct SignalProxy {
    os: Arc<Mutex<Weak<Os>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl SignalProxy {
    /// Starts one task per proxied signal; each forwards every delivery for as long as it runs.
    #[cfg(unix)]
    pub(crate) fn spawn() -> Self {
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
        let os = Arc::new(Mutex::new(Weak::new()));
        let mut tasks = Vec::new();
        for (kind, sig) in proxied {
            let Ok(mut stream) = signal(kind) else {
                continue;
            };
            let os = Arc::clone(&os);
            tasks.push(tokio::spawn(async move {
                while stream.recv().await.is_some() {
                    let running: Option<Arc<Os>> =
                        os.lock().unwrap_or_else(PoisonError::into_inner).upgrade();
                    let delivered = running
                        .is_some_and(|os| os.send_event(VmInputEvent::Signal(sig)).is_ok());
                    if !delivered {
                        std::process::exit(128_i32.saturating_add(i32::from(sig)));
                    }
                }
            }));
        }
        Self { os, tasks }
    }

    /// Host signals are not proxied on this platform.
    #[cfg(not(unix))]
    pub(crate) fn spawn() -> Self {
        Self { os: Arc::new(Mutex::new(Weak::new())), tasks: Vec::new() }
    }

    /// Makes `os` the OS signals go to, for as long as it exists.
    pub(crate) fn attach(&self, os: &Arc<Os>) {
        *self.os.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(os);
    }
}

impl Drop for SignalProxy {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
