//! The shutdown sequence of an [`Os`] (`docs/arch.md` §12.2; `docs/arch-plan.md` M7-08):
//! `SIGTERM` to the main process, a grace period, then [`Os::kill`].
//!
//! The grace period belongs to the run's supervisor task, not to the caller: [`Os::shutdown`]
//! records it and returns, and the supervisor, which already waits for the vCPU loops, waits
//! for whichever comes first, the end of the run or the end of the grace period. So nothing
//! outlives the OS, and a caller that only holds an [`Os`] can stop it as well as the
//! [`OsHandle`]'s owner can. The period is host time, the embedder's own bookkeeping, as
//! `docker stop -t` counts it: no guest sees it, and the OS's clock (which may be a test's
//! fake one) does not measure it.

#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::Notify;
use wasmos_kernel::signal::SIGTERM;

use crate::error::{KernelBug, RunOutput};
use crate::os::Os;
use crate::os_handle::{OsHandle, OsState};

/// A shutdown the embedder asked for: the grace period of the first request, once there is one.
#[derive(Debug, Default)]
pub(crate) struct ShutdownRequest {
    grace: OnceLock<Duration>,
    requested: Notify,
}

impl ShutdownRequest {
    /// Whether a shutdown has begun.
    pub(crate) fn is_requested(&self) -> bool {
        self.grace.get().is_some()
    }

    /// Records `grace` and wakes the supervisor. Returns `false`, changing nothing, when a
    /// shutdown has already begun.
    fn request(&self, grace: Duration) -> bool {
        if self.grace.set(grace).is_err() {
            return false;
        }
        self.requested.notify_one();
        true
    }

    /// Returns once a shutdown has been asked for and its grace period has passed.
    async fn expired(&self) {
        let grace = loop {
            // Take the permit `notify_one` leaves, so a request made before this is polled,
            // or between the check and the wait, is seen.
            let notified = self.requested.notified();
            if let Some(grace) = self.grace.get() {
                break *grace;
            }
            notified.await;
        };
        tokio::time::sleep(grace).await;
    }
}

impl Os {
    /// Begins the shutdown sequence (`docs/arch.md` §12.2): sends `SIGTERM` to the main process
    /// and, if the OS has not ended when `grace` has passed, kills every process, as
    /// [`Self::kill`] does. Returns at once; [`OsHandle::wait`] returns when the OS has ended.
    ///
    /// The outcome is the main process's when it ends within the grace period, by the signal
    /// or by its handler's exit, and [`crate::OsOutcome::Shutdown`] when it had to be killed.
    /// The OS is [`OsState::ShuttingDown`] from this call on. A later call changes nothing:
    /// [`Self::kill`] ends the sequence early. An OS that has not started has no process to
    /// signal, so it is killed, and ends as soon as it starts.
    pub fn shutdown(&self, grace: Duration) {
        if self.state() == OsState::Created {
            self.kill();
            return;
        }
        if !self.life.shutdown.request(grace) {
            return;
        }
        self.record_event(crate::observability::OsEventKind::ShutdownRequested {
            grace: Some(grace),
        });
        // A main process that is gone needs no signal; a poisoned kernel lock is a fault the
        // run reports itself, so the OS is killed rather than left to its grace period.
        if self.send_signal(SIGTERM).is_err() {
            self.kill();
        }
    }
}

impl OsHandle {
    /// Shuts the OS down with `grace` ([`Os::shutdown`]) and waits until it has ended, as
    /// `docker stop -t` does.
    pub async fn stop(self, grace: Duration) -> RunOutput {
        self.os().shutdown(grace);
        self.wait().await
    }
}

/// Runs `loops`, the vCPU loops of `os`, until they finish, killing the OS when a shutdown's
/// grace period passes first.
pub(crate) async fn until_ended(
    os: &Os,
    loops: impl Future<Output = Result<(), KernelBug>>,
) -> Result<(), KernelBug> {
    tokio::pin!(loops);
    tokio::select! {
        biased;
        ran = &mut loops => return ran,
        () = os.life.shutdown.expired() => os.kill(),
    }
    loops.await
}
