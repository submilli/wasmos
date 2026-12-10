//! How an [`super::Os`] ends: the one [`OsOutcome`] its run queue records (`docs/arch.md` §12.3;
//! `docs/arch-plan.md` M7-02).

#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;

use super::{OsRunQueue, OsRunQueueInner};
use crate::error::OsOutcome;

impl OsRunQueueInner {
    /// Records how the OS ended. The first outcome stays, except that `OomKilled` replaces any
    /// other (`docs/arch.md` §6.4).
    pub(super) fn record(&mut self, outcome: OsOutcome) {
        let replace = match &self.outcome {
            None => true,
            Some(OsOutcome::OomKilled(_)) => false,
            Some(_) => matches!(outcome, OsOutcome::OomKilled(_)),
        };
        if replace {
            self.outcome = Some(outcome);
        }
    }
}

impl OsRunQueue {
    /// Ends the OS with `outcome`, unless [`OsRunQueueInner::record`] keeps the one it has, and
    /// wakes every vCPU and OS event task.
    pub(crate) fn end_with(&self, outcome: OsOutcome) {
        {
            let mut g = self.lock_inner();
            g.stopped = true;
            g.record(outcome);
            self.stopped.store(true, Ordering::Release);
        }
        self.wake_all_tasks();
    }
}
