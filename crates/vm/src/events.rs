//! Per-OS timer task, host-event routing tasks (console, socket/async-FS readiness), and direct
//! embedder event methods on [`Os`] (`docs/arch.md` §4.6, §12.4; `docs/arch-plan.md` M2-04).
//!
//! Upholds `docs/arch.md` §4.4, §4.6 & Invariant I5:
//! - One [`timer_task`] per [`Os`] sleeps until [`KernelState::earliest_deadline`] from the per-OS
//!   [`wasmos_kernel::sched::TimerHeap`] and wakes expired threads under [`Os::lock_kernel`].
//! - One [`net_wake_task`] per [`Os`] drains asynchronous socket and `FsAsyncQueue` readiness
//!   notifications from [`wasmos_kernel::event::NetWakeQueue`] through [`Os::lock_kernel`] onto
//!   per-object wait queues.
//! - One [`console_input_task`] per [`Os`] whose console is a terminal fed by a
//!   [`crate::ConsoleWriter`] passes what the embedder writes through the line discipline under
//!   [`Os::lock_kernel`] as it comes, without occupying or waking any vCPU until work is queued.
//!   Console bytes are a bounded stream (`docs/arch-plan.md` M7-06); a console that is not a
//!   terminal needs no task, as its readers take the bytes from the stream themselves.
//! - Direct embedder methods on [`Os`] (`resize_console`, `send_signal`, `send_signal_to_pid`,
//!   `send_event`) take [`Os::lock_kernel`] briefly, update kernel state, wake wait queues, and
//!   release the lock. They are events: none of them waits behind console input.

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::sync::Notify;
use tokio::task::JoinSet;
use wasmos_kernel::sched::ThreadState;
use wasmos_kernel::state::KernelState;
use wasmos_kernel::tty::WinSize;

use crate::error::{KernelBug, VmInputEvent};
use crate::os::Os;
use crate::run_queue::{VcpuTaskGuard, VcpuTracker};

/// Applies a single host/embedder [`VmInputEvent`] under the per-OS kernel lock.
pub(crate) fn apply_host_event(kernel: &mut KernelState, ev: VmInputEvent) {
    match ev {
        VmInputEvent::Resize(ws) => kernel.apply_tty_resize(ws),
        VmInputEvent::Signal(sig) => {
            let _ = kernel.apply_embedder_signal(sig);
        }
    }
}

impl Os {
    /// Routes a host/embedder [`VmInputEvent`] through the per-OS kernel lock to wait queues
    /// (`docs/arch.md` §4.6; M2-04).
    pub fn send_event(&self, event: VmInputEvent) -> Result<(), KernelBug> {
        {
            let mut kernel = self.lock_kernel()?;
            apply_host_event(&mut kernel, event);
        }
        self.sched.notify_if_idle();
        Ok(())
    }

    /// Updates the controlling TTY window size under the kernel lock and delivers `SIGWINCH` to
    /// the foreground process group if the dimensions changed (`docs/arch.md` §4.6).
    pub fn resize_console(&self, winsize: WinSize) -> Result<(), KernelBug> {
        let mut kernel = self.lock_kernel()?;
        kernel.apply_tty_resize(winsize);
        Ok(())
    }

    /// Delivers a signal from the embedder through the kernel lock (`docs/arch.md` §4.6, §12.4):
    /// terminal signals (`SIGINT`, `SIGQUIT`, `SIGTSTP`, `SIGWINCH`) target the foreground process
    /// group when a controlling TTY is enabled, and all other signals target the main process
    /// (PID 1, or PID 2 under the built-in init).
    ///
    /// Returns `true` if at least one live process received the signal.
    pub fn send_signal(&self, sig: u8) -> Result<bool, KernelBug> {
        let delivered = {
            let mut kernel = self.lock_kernel()?;
            kernel.apply_embedder_signal(sig)
        };
        self.sched.notify_if_idle();
        Ok(delivered)
    }

    /// Delivers a signal from the embedder directly to `pid` through the kernel lock, returning
    /// `true` if `pid` is live.
    pub fn send_signal_to_pid(&self, pid: i32, sig: u8) -> Result<bool, KernelBug> {
        let delivered = {
            let mut kernel = self.lock_kernel()?;
            kernel.apply_embedder_signal_to_pid(pid, sig)
        };
        self.sched.notify_if_idle();
        Ok(delivered)
    }
}

/// Per-OS timer task (`docs/arch.md` §4.6; M2-04): sleeps until the earliest active deadline in
/// [`KernelState::timers`] (or awaits virtual clock advancement for [`wasmos_kernel::clock::FakeClock`])
/// and wakes expired threads under [`Os::lock_kernel`].
pub(crate) async fn timer_task(os: Arc<Os>) -> Result<(), KernelBug> {
    let timer_notify = Arc::clone(os.timer_notify());
    let clock_notify = os.clock.advance_notify().cloned();

    loop {
        if os.sched.is_stopped() {
            return Ok(());
        }

        // Enable notifications BEFORE locking the kernel so no earlier `TimerHeap::insert`,
        // `SIGCONT`, `FakeClock::advance`, or shutdown between unlock and await can be missed.
        let notified = timer_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let clk_notified = clock_notify.as_ref().map(|n| n.notified());
        tokio::pin!(clk_notified);
        if let Some(cn) = clk_notified.as_mut().as_pin_mut() {
            cn.enable();
        }

        let (now, next_deadline, notify_idle) = {
            let mut k = os.lock_kernel()?;
            if os.sched.is_stopped() {
                return Ok(());
            }
            let now = os.clock.now_instant();
            let had_timers = !k.timers.is_empty();
            let woken = if had_timers {
                k.wake_expired_timers(now)
            } else {
                0
            };
            let next = k.earliest_deadline();
            k.timers.set_armed_deadline(next);
            let notify_idle = had_timers && next.is_none() && woken == 0;
            (now, next, notify_idle)
        };

        if notify_idle {
            os.sched.notify_all();
        }
        if os.sched.is_stopped() {
            return Ok(());
        }

        match (next_deadline, clk_notified.as_pin_mut()) {
            (Some(_dl), Some(cn)) => {
                tokio::select! {
                    () = notified => {}
                    () = cn => {}
                }
            }
            (Some(dl), None) => {
                let wait = dl.saturating_duration_since(now);
                if wait.is_zero() {
                    continue;
                }
                tokio::select! {
                    () = notified => {}
                    () = tokio::time::sleep(wait) => {}
                }
            }
            (None, _) => {
                notified.await;
            }
        }
    }
}

/// Per-OS socket and async-FS readiness routing task (`docs/arch.md` §4.6; M2-04): awaits
/// [`wasmos_kernel::event::NetWakeQueue`] notifications and dispatches them through
/// [`Os::lock_kernel`] onto the affected per-object wait queues.
pub(crate) async fn net_wake_task(os: Arc<Os>) -> Result<(), KernelBug> {
    let net_notify = Arc::clone(os.net_wakes().notify_handle());

    loop {
        if os.sched.is_stopped() {
            return Ok(());
        }

        let notified = net_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let notify_idle = {
            let mut k = os.lock_kernel()?;
            if os.sched.is_stopped() {
                return Ok(());
            }
            let (drained, woken) = k.flush_net_wakes_count();
            if drained > 0 && woken == 0 {
                let has_net_or_fs = k.net.has_active_waiters(|tid| {
                    k.threads
                        .get(&tid)
                        .and_then(|t| k.processes.get(&t.pid))
                        .is_some_and(|p| !p.stopped)
                }) || k.fs_async.has_active_waiters(|tid| {
                    k.threads
                        .get(&tid)
                        .is_some_and(|t| t.state != ThreadState::Dead)
                });
                !has_net_or_fs
            } else {
                false
            }
        };

        if notify_idle {
            os.sched.notify_all();
        }
        if os.sched.is_stopped() {
            return Ok(());
        }

        notified.await;
    }
}

/// Per-OS console input task (`docs/arch.md` §4.6, §5.5; M2-04, M7-06): when the console is a
/// terminal fed by a [`crate::ConsoleWriter`], passes what the embedder writes through the line
/// discipline under one brief [`Os::lock_kernel`] critical section as it comes, so `^C` reaches
/// the foreground group whether or not anything reads, and gives it the end of input once the
/// writer closes and its bytes are in. The terminal holds a bounded amount; a guest's read
/// takes the rest in as it frees room.
pub(crate) async fn console_input_task(os: Arc<Os>, input: Arc<Notify>) -> Result<(), KernelBug> {
    let shutdown = os.sched.shutdown_notify();
    loop {
        if os.sched.is_stopped() {
            return Ok(());
        }
        let shut = shutdown.notified();
        tokio::pin!(shut);
        shut.as_mut().enable();
        if os.sched.is_stopped() {
            return Ok(());
        }
        let ended = {
            let mut k = os.lock_kernel()?;
            k.pump_console_input();
            k.tty.host_eof
        };
        if ended {
            os.sched.notify_all();
            return Ok(());
        }
        os.sched.notify_if_idle();
        tokio::select! {
            biased;
            () = shut => return Ok(()),
            () = input.notified() => {}
        }
    }
}

type BoxedEventFuture = Pin<Box<dyn Future<Output = Result<(), KernelBug>> + Send>>;

struct TrackedEventFuture {
    // Field drop order is load-bearing (RFC 1857): `inner` drops FIRST (releasing its `Arc<Os>`
    // and any channel receiver), and `_tracker` drops LAST (signalling `VcpuTracker`).
    inner: Option<BoxedEventFuture>,
    _tracker: VcpuTaskGuard,
}

impl Future for TrackedEventFuture {
    type Output = Result<(), KernelBug>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _worker_scope = crate::host::HostWorkerScope::enter();
        let me = self.as_mut().get_mut();
        let Some(fut) = me.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(out) => {
                me.inner = None;
                Poll::Ready(out)
            }
        }
    }
}

fn assert_event_future_send<F: Future<Output = Result<(), KernelBug>> + Send + 'static>(_: &F) {}

const _: fn(Arc<Os>, Arc<VcpuTracker>, Arc<Notify>) = |os, tracker, input| {
    let tf = timer_task(Arc::clone(&os));
    let nf = net_wake_task(Arc::clone(&os));
    let cf = console_input_task(os, input);
    assert_event_future_send(&tf);
    assert_event_future_send(&nf);
    assert_event_future_send(&cf);
    let tracked = TrackedEventFuture {
        inner: Some(Box::pin(tf)),
        _tracker: tracker.enter(),
    };
    assert_event_future_send(&tracked);
};

/// Spawns the per-OS timer task, socket/async-FS wake task, and optional console input task onto
/// [`crate::Host`]'s worker pool, tracked by `tracker` for deterministic reclamation on exit or
/// cancellation.
pub(crate) fn spawn_os_event_tasks(
    os: &Arc<Os>,
    tracker: &Arc<VcpuTracker>,
    join_set: &mut JoinSet<Result<(), KernelBug>>,
) {
    let handle = os.host.worker_pool();
    join_set.spawn_on(
        TrackedEventFuture {
            inner: Some(Box::pin(timer_task(Arc::clone(os)))),
            _tracker: tracker.enter(),
        },
        handle,
    );
    join_set.spawn_on(
        TrackedEventFuture {
            inner: Some(Box::pin(net_wake_task(Arc::clone(os)))),
            _tracker: tracker.enter(),
        },
        handle,
    );
    let tty_input = os
        .lock_kernel()
        .ok()
        .and_then(|k| k.tty.enabled.then(|| k.console.input_notify()).flatten());
    if let Some(input) = tty_input {
        join_set.spawn_on(
            TrackedEventFuture {
                inner: Some(Box::pin(console_input_task(Arc::clone(os), input))),
                _tracker: tracker.enter(),
            },
            handle,
        );
    }
}
