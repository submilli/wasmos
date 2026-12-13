//! The Host's registry of its OSes (`docs/arch.md` §3.2, §13.1; `docs/arch-plan.md` M8-01).
//!
//! Every [`Os`] a Host makes is in its registry from [`Host::create_os`] until the `Os` itself
//! is gone, which is after its kernel state and what that charged: so the registry is the set
//! of OSes that hold something of the Host's. Each has an [`OsId`] that the Host never gives
//! again. The registry holds what an embedder asks about an OS without holding the OS (its
//! state, vCPUs and memory), not the OS: an entry does not keep an `Os` alive, and listing the
//! OSes takes no kernel lock.
//!
//! [`Os`]: crate::Os
//! [`Host::create_os`]: crate::Host::create_os

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wasmos_kernel::budget::MemoryBudget;

use crate::os_handle::OsState;
use crate::os_shutdown::ShutdownRequest;
use crate::run_queue::OsRunQueue;

/// The name of an OS on its Host (`docs/arch.md` §13.1): given by [`crate::Host::create_os`]
/// in increasing order, and never given again by that Host, after the OS is gone as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsId(u64);

impl OsId {
    /// The number behind the id: `1` for the first OS of a Host, and so on.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for OsId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// What a Host knows of one of its OSes ([`crate::Host::oses`]), as of the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsInfo {
    pub id: OsId,
    pub state: OsState,
    /// The vCPUs the OS was configured with (`OsConfig::vcpus`).
    pub vcpus: usize,
    /// The OS's memory limit (`OsConfig::memory_max`).
    pub memory_max: u64,
    /// What the OS's budget charges now.
    pub memory_used: u64,
}

/// What the registry and the [`crate::Os`] both read: the OS's lifecycle and its budget.
pub(crate) struct OsLife {
    id: OsId,
    vcpus: usize,
    budget: Arc<MemoryBudget>,
    sched: Arc<OsRunQueue>,
    started: AtomicBool,
    ended: AtomicBool,
    /// The embedder's shutdown, once it asked for one (`crate::os_shutdown`).
    pub(crate) shutdown: ShutdownRequest,
}

impl OsLife {
    pub(crate) const fn id(&self) -> OsId {
        self.id
    }

    /// Where the OS is in its life (`docs/arch.md` §12.2).
    pub(crate) fn state(&self) -> OsState {
        if self.ended.load(Ordering::Acquire) {
            OsState::Ended
        } else if !self.started.load(Ordering::Acquire) {
            OsState::Created
        } else if self.sched.is_stopped() || self.shutdown.is_requested() {
            OsState::ShuttingDown
        } else {
            OsState::Running
        }
    }

    pub(crate) fn mark_started(&self) {
        self.started.store(true, Ordering::Release);
    }

    pub(crate) fn mark_ended(&self) {
        self.ended.store(true, Ordering::Release);
    }

    fn info(&self) -> OsInfo {
        OsInfo {
            id: self.id,
            state: self.state(),
            vcpus: self.vcpus,
            memory_max: self.budget.limit(),
            memory_used: self.budget.used(),
        }
    }
}

/// The OSes of one Host, by id.
#[derive(Default)]
pub(crate) struct OsRegistry {
    /// The id of the last OS registered; `0` before the first.
    last_id: AtomicU64,
    oses: Mutex<BTreeMap<OsId, Arc<OsLife>>>,
}

impl OsRegistry {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<OsId, Arc<OsLife>>> {
        // Every change to the map is one insert or one remove: a panic cannot leave it half done.
        self.oses.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives a new OS its id and its entry, which leaves the registry when the returned
    /// [`Registration`] is dropped.
    pub(crate) fn register(
        self: &Arc<Self>,
        vcpus: usize,
        budget: Arc<MemoryBudget>,
        sched: Arc<OsRunQueue>,
    ) -> Registration {
        // Ids run out after 2^64 OSes; until then each is new.
        let id = OsId(self.last_id.fetch_add(1, Ordering::Relaxed).saturating_add(1));
        let life = Arc::new(OsLife {
            id,
            vcpus,
            budget,
            sched,
            started: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            shutdown: ShutdownRequest::default(),
        });
        self.lock().insert(id, Arc::clone(&life));
        Registration { registry: Arc::clone(self), life }
    }

    pub(crate) fn list(&self) -> Vec<OsInfo> {
        self.lock().values().map(|life| life.info()).collect()
    }

    pub(crate) fn get(&self, id: OsId) -> Option<OsInfo> {
        self.lock().get(&id).map(|life| life.info())
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

/// An OS's place in its Host's registry, held by the [`crate::Os`]; dropping it takes the OS out.
pub(crate) struct Registration {
    registry: Arc<OsRegistry>,
    life: Arc<OsLife>,
}

impl std::ops::Deref for Registration {
    type Target = OsLife;

    fn deref(&self) -> &OsLife {
        &self.life
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry.lock().remove(&self.life.id);
    }
}

#[cfg(test)]
mod tests {
    use wasmos_kernel::oom::OomPolicy;

    use super::*;

    fn register(registry: &Arc<OsRegistry>, limit: u64) -> Registration {
        let budget = MemoryBudget::with_config(limit, OomPolicy::KillOs, 16);
        let sched = OsRunQueue::new(Default::default(), Default::default());
        registry.register(1, budget, sched)
    }

    #[test]
    fn ids_increase_and_are_not_reused_after_an_os_is_gone() {
        let registry = Arc::new(OsRegistry::default());
        let a = register(&registry, 1 << 20);
        let b = register(&registry, 2 << 20);
        assert_eq!((a.id().get(), b.id().get()), (1, 2));
        drop(b);
        let c = register(&registry, 3 << 20);
        assert_eq!(c.id().get(), 3);
        let ids: Vec<u64> = registry.list().iter().map(|info| info.id.get()).collect();
        assert_eq!(ids, vec![1, 3]);
    }

    #[test]
    fn an_entry_reports_the_lifecycle_and_leaves_with_its_registration() {
        let registry = Arc::new(OsRegistry::default());
        let os = register(&registry, 4 << 20);
        let id = os.id();
        let created = OsInfo {
            id,
            state: OsState::Created,
            vcpus: 1,
            memory_max: 4 << 20,
            memory_used: 0,
        };
        assert_eq!(registry.get(id), Some(created));
        os.mark_started();
        assert_eq!(registry.get(id).map(|i| i.state), Some(OsState::Running));
        os.mark_ended();
        assert_eq!(registry.get(id).map(|i| i.state), Some(OsState::Ended));
        assert_eq!(registry.len(), 1);
        drop(os);
        assert_eq!(registry.len(), 0);
        assert_eq!(registry.get(id), None);
    }
}
