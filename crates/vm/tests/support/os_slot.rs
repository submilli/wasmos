//! [`OsSlot`]: how a test double that an OS owns (its entropy, clock or host filesystem) reaches
//! that OS.

#![allow(dead_code)]

use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

use wasmos_vm::Os;

/// How long [`OsSlot::get`] waits for [`OsSlot::bind`].
const BIND_WAIT: Duration = Duration::from_secs(60);

/// The OS a test double belongs to.
///
/// The double is part of the `OsConfig`, so it exists before its OS does: the test binds the OS
/// once `start` has returned, and the guest may already be running by then. [`Self::get`]
/// therefore waits for the binding. The reference is weak, because the OS owns the double.
#[derive(Default)]
pub struct OsSlot {
    os: Mutex<Option<Weak<Os>>>,
    bound: Condvar,
}

impl OsSlot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Call it right after `start`, before anything else.
    pub fn bind(&self, os: &Arc<Os>) {
        let mut slot = self.os.lock().unwrap_or_else(|e| panic!("os slot: {e}"));
        *slot = Some(Arc::downgrade(os));
        self.bound.notify_all();
    }

    /// The OS, once the test has bound it. `None` when that OS is already gone.
    ///
    /// Not for a call the OS makes while it starts (mounting, loading the main process): the
    /// test cannot bind before `start` returns.
    pub fn get(&self) -> Option<Arc<Os>> {
        let slot = self.os.lock().unwrap_or_else(|e| panic!("os slot: {e}"));
        let (slot, timeout) = self
            .bound
            .wait_timeout_while(slot, BIND_WAIT, |s| s.is_none())
            .unwrap_or_else(|e| panic!("os slot: {e}"));
        assert!(!timeout.timed_out(), "the test never bound its OS to the slot");
        slot.as_ref().and_then(Weak::upgrade)
    }

    /// The OS if it is bound by now, without waiting.
    pub fn try_get(&self) -> Option<Arc<Os>> {
        self.os.lock().ok().and_then(|slot| slot.as_ref().and_then(Weak::upgrade))
    }
}
