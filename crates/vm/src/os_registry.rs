//! The Host's registry of its OSes (`docs/arch.md` §3.2, §13.1; `docs/arch-plan.md` M8-01).
//!
//! Every [`Os`] a Host makes is in its registry from [`Host::create_os`] until the `Os` itself
//! is gone, which is after its kernel state and what that charged: so the registry is the set
//! of OSes that hold something of the Host's. Each has an [`OsId`] that the Host never gives
//! again. The registry holds what an embedder asks about an OS without holding the OS (its
//! state, vCPUs and memory), not the OS: an entry does not keep an `Os` alive, and listing the
//! OSes takes no kernel lock.
//!
//! It also counts what its OSes hold for admission (`docs/arch.md` §13.4; `crate::admission`):
//! [`OsRegistry::admit`] takes an OS's share before its kernel state is built, under the same
//! lock as the list, and the share goes with the OS's entry.
//!
//! [`Os`]: crate::Os
//! [`Host::create_os`]: crate::Host::create_os

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use wasmos_kernel::budget::MemoryBudget;

use crate::admission::{AdmissionResource, Oversubscribed, admission_cost};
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

/// What the registry and the [`crate::Os`] both read: the OS's lifecycle, live process count,
/// and budget.
pub(crate) struct OsLife {
    id: OsId,
    vcpus: usize,
    budget: Arc<MemoryBudget>,
    sched: Arc<OsRunQueue>,
    started: AtomicBool,
    ended: AtomicBool,
    live_stores: AtomicUsize,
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

    pub(crate) fn note_store_created(&self) {
        self.live_stores.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn note_store_dropped(&self) {
        self.live_stores.fetch_sub(1, Ordering::AcqRel);
    }

    /// Virtual address-space reservation slots held by this OS: at least 1 (PID 1, reserved
    /// from `create_os` until drop), or the number of live process stores once forked.
    fn va_slots(&self) -> u64 {
        u64::try_from(self.live_stores.load(Ordering::Acquire).max(1)).unwrap_or(u64::MAX)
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

/// What the registry's lock guards: the OSes, and what they and the OSes being made hold.
#[derive(Default)]
struct Entries {
    oses: BTreeMap<OsId, Arc<OsLife>>,
    /// The admission cost of every OS listed and of every [`Admission`] not yet registered.
    admitted: u64,
    /// Number of [`Admission`] guards not yet registered (each holds 1 VA slot for PID 1).
    pending_oses: u64,
}

/// The OSes of one Host, by id.
#[derive(Default)]
pub(crate) struct OsRegistry {
    /// The id of the last OS registered; `0` before the first.
    last_id: AtomicU64,
    /// What the Host admits in memory; `None` for no limit (`HostConfig::memory_admission`).
    capacity: Option<u64>,
    /// What the Host admits in virtual address space; `None` when unknown.
    va_capacity: Option<u64>,
    /// Virtual address space reserved by one guest process (`reservation_va_cost(task_size)`).
    va_slot_bytes: u64,
    entries: Mutex<Entries>,
    /// Optional hook invoked outside the registry lock when the last OS leaves the Host.
    on_empty: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl OsRegistry {
    /// An empty registry that admits OSes up to `capacity` memory bytes (`None`: no limit) and
    /// `va_capacity` host virtual address-space bytes (`None`: no VA limit), where each guest
    /// process takes `va_slot_bytes` of host VA.
    #[cfg(test)]
    pub(crate) fn new(
        capacity: Option<u64>,
        va_capacity: Option<u64>,
        va_slot_bytes: u64,
    ) -> Self {
        Self { capacity, va_capacity, va_slot_bytes, ..Self::default() }
    }

    /// Like [`Self::new`], invoking `on_empty` whenever the last live or pending OS leaves.
    pub(crate) fn with_on_empty(
        capacity: Option<u64>,
        va_capacity: Option<u64>,
        va_slot_bytes: u64,
        on_empty: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            capacity,
            va_capacity,
            va_slot_bytes,
            on_empty: Some(on_empty),
            ..Self::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, Entries> {
        // Every change is one insert or one remove and one sum: a panic cannot leave it half
        // done, and none of them can panic.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn held_va_bytes(&self, entries: &Entries) -> u64 {
        let slots = entries
            .oses
            .values()
            .fold(entries.pending_oses, |acc, life| acc.saturating_add(life.va_slots()));
        slots.saturating_mul(self.va_slot_bytes)
    }

    /// Takes the memory and address-space share of an OS of memory limit `memory_max`
    /// (`docs/arch.md` §13.4), or refuses it if the OSes would then hold more than the Host
    /// admits. The share is given back when the returned [`Admission`] is dropped, or else
    /// when the registration made of it is.
    pub(crate) fn admit(self: &Arc<Self>, memory_max: u64) -> Result<Admission, Oversubscribed> {
        let cost = admission_cost(memory_max);
        let mut entries = self.lock();
        let admitted = entries.admitted;
        let total = admitted.saturating_add(cost);
        if let Some(capacity) = self.capacity.filter(|&capacity| total > capacity) {
            return Err(Oversubscribed {
                resource: AdmissionResource::Memory,
                requested: cost,
                admitted,
                capacity,
            });
        }
        let admitted_va = self.held_va_bytes(&entries);
        let total_va = admitted_va.saturating_add(self.va_slot_bytes);
        if let Some(capacity) = self.va_capacity.filter(|&capacity| total_va > capacity) {
            return Err(Oversubscribed {
                resource: AdmissionResource::AddressSpace,
                requested: self.va_slot_bytes,
                admitted: admitted_va,
                capacity,
            });
        }
        entries.admitted = total;
        entries.pending_oses = entries.pending_oses.saturating_add(1);
        Ok(Admission { registry: Arc::clone(self), cost, pending: true })
    }

    /// What the Host's OSes hold for memory admission, the ones being made included.
    pub(crate) fn admitted(&self) -> u64 {
        self.lock().admitted
    }

    /// What the Host's OSes hold in host virtual address space, including pending creations and
    /// live forked processes.
    pub(crate) fn admitted_va(&self) -> u64 {
        let entries = self.lock();
        self.held_va_bytes(&entries)
    }

    fn release_pending(&self, cost: u64) {
        let now_empty = {
            let mut entries = self.lock();
            entries.admitted = entries.admitted.saturating_sub(cost);
            entries.pending_oses = entries.pending_oses.saturating_sub(1);
            entries.oses.is_empty() && entries.pending_oses == 0
        };
        if now_empty {
            if let Some(on_empty) = &self.on_empty {
                on_empty();
            }
        }
    }

    /// Gives a new OS, admitted by `admission`, its id and its entry, which leaves the registry
    /// with the admission's share when the returned [`Registration`] is dropped.
    pub(crate) fn register(
        self: &Arc<Self>,
        mut admission: Admission,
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
            live_stores: AtomicUsize::new(0),
            shutdown: ShutdownRequest::default(),
        });
        // The share moves to the registration, which gives it back.
        let cost = std::mem::take(&mut admission.cost);
        let was_pending = std::mem::replace(&mut admission.pending, false);
        let mut entries = self.lock();
        if was_pending {
            entries.pending_oses = entries.pending_oses.saturating_sub(1);
        }
        entries.oses.insert(id, Arc::clone(&life));
        Registration { registry: Arc::clone(self), life, cost }
    }

    pub(crate) fn list(&self) -> Vec<OsInfo> {
        self.lock().oses.values().map(|life| life.info()).collect()
    }

    pub(crate) fn get(&self, id: OsId) -> Option<OsInfo> {
        self.lock().oses.get(&id).map(|life| life.info())
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().oses.len()
    }
}

/// The share of an OS that is being made (`OsRegistry::admit`): given back when dropped, unless
/// the OS was registered with it.
pub(crate) struct Admission {
    registry: Arc<OsRegistry>,
    cost: u64,
    pending: bool,
}

impl Drop for Admission {
    fn drop(&mut self) {
        if self.pending {
            self.registry.release_pending(self.cost);
        }
    }
}

/// An OS's place in its Host's registry, held by the [`crate::Os`]; dropping it takes the OS out
/// and gives back its admission's share.
pub(crate) struct Registration {
    registry: Arc<OsRegistry>,
    life: Arc<OsLife>,
    cost: u64,
}

impl std::ops::Deref for Registration {
    type Target = OsLife;

    fn deref(&self) -> &OsLife {
        &self.life
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let now_empty = {
            let mut entries = self.registry.lock();
            entries.oses.remove(&self.life.id);
            entries.admitted = entries.admitted.saturating_sub(self.cost);
            entries.oses.is_empty() && entries.pending_oses == 0
        };
        if now_empty {
            if let Some(on_empty) = &self.registry.on_empty {
                on_empty();
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_kernel::oom::OomPolicy;

    use crate::admission::OS_OVERHEAD;

    use super::*;

    fn register(registry: &Arc<OsRegistry>, limit: u64) -> Registration {
        let admission = registry.admit(limit).unwrap_or_else(|e| panic!("admit: {e}"));
        let budget = MemoryBudget::with_config(limit, OomPolicy::KillOs, 16);
        let sched = OsRunQueue::new(Default::default(), Default::default());
        registry.register(admission, 1, budget, sched)
    }

    #[test]
    fn ids_increase_and_are_not_reused_after_an_os_is_gone() {
        let registry = Arc::new(OsRegistry::new(None, None, 0));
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
        let registry = Arc::new(OsRegistry::new(None, None, 0));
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

    #[test]
    fn an_os_past_the_capacity_is_refused_and_takes_no_id() {
        let cost = 8 << 20;
        let limit = cost - OS_OVERHEAD;
        let registry = Arc::new(OsRegistry::new(Some(2 * cost), None, 0));
        let a = register(&registry, limit);
        let b = register(&registry, limit);
        assert_eq!(registry.admitted(), 2 * cost);
        let refused = registry.admit(1).err();
        assert_eq!(
            refused,
            Some(Oversubscribed {
                resource: AdmissionResource::Memory,
                requested: 1 + OS_OVERHEAD,
                admitted: 2 * cost,
                capacity: 2 * cost,
            })
        );
        assert_eq!(registry.admitted(), 2 * cost, "a refusal holds nothing");
        drop(a);
        assert_eq!(registry.admitted(), cost, "a dropped OS gives its share back");
        let c = register(&registry, limit);
        assert_eq!(c.id().get(), 3, "the refusal took no id");
        drop((b, c));
        assert_eq!(registry.admitted(), 0);
    }

    #[test]
    fn an_admission_holds_its_share_until_it_is_registered_or_dropped() {
        let registry = Arc::new(OsRegistry::new(Some(OS_OVERHEAD), None, 0));
        let pending = registry.admit(0).unwrap_or_else(|e| panic!("admit: {e}"));
        assert_eq!(registry.len(), 0, "an admitted OS is not listed before it is made");
        assert!(registry.admit(0).is_err(), "the room is taken while the first OS is made");
        drop(pending);
        assert_eq!(registry.admitted(), 0, "an OS that was never made gives its share back");
        let os = register(&registry, 0);
        assert_eq!((registry.len(), registry.admitted()), (1, OS_OVERHEAD));
        drop(os);
        assert_eq!((registry.len(), registry.admitted()), (0, 0));
    }

    #[test]
    fn oses_admitted_at_once_from_many_threads_never_pass_the_capacity() {
        let cost = 4 << 20;
        let registry = Arc::new(OsRegistry::new(Some(10 * cost), None, 0));
        let held: Vec<_> = std::thread::scope(|scope| {
            let tries: Vec<_> = (0..32)
                .map(|_| scope.spawn(|| registry.admit(cost - OS_OVERHEAD).ok()))
                .collect();
            tries.into_iter().filter_map(|t| t.join().ok().flatten()).collect()
        });
        assert_eq!(held.len(), 10, "exactly as many as fit");
        assert_eq!(registry.admitted(), 10 * cost);
        drop(held);
        assert_eq!(registry.admitted(), 0);
    }

    #[test]
    fn address_space_admission_counts_pending_oses_and_forked_stores_without_double_counting_pid1() {
        let slot = 32 << 30;
        let registry = Arc::new(OsRegistry::new(None, Some(3 * slot), slot));
        let a = register(&registry, 1 << 20);
        assert_eq!(registry.admitted_va(), slot);
        // PID 1 starting does not double-count the OS's initial slot.
        a.note_store_created();
        assert_eq!(registry.admitted_va(), slot);
        // Two forked children take the remaining two slots.
        a.note_store_created();
        a.note_store_created();
        assert_eq!(registry.admitted_va(), 3 * slot);
        let refused = registry.admit(1 << 20).err();
        assert_eq!(
            refused,
            Some(Oversubscribed {
                resource: AdmissionResource::AddressSpace,
                requested: slot,
                admitted: 3 * slot,
                capacity: 3 * slot,
            })
        );
        assert_eq!(registry.admitted(), admission_cost(1 << 20));
        // Once one child exits, room opens for a second OS.
        a.note_store_dropped();
        assert_eq!(registry.admitted_va(), 2 * slot);
        let pending = registry.admit(1 << 20).unwrap_or_else(|e| panic!("admit: {e}"));
        assert_eq!(registry.admitted_va(), 3 * slot);
        assert!(registry.admit(1 << 20).is_err());
        drop(pending);
        assert_eq!(registry.admitted_va(), 2 * slot);
        drop(a);
        assert_eq!(registry.admitted_va(), 0);
    }
}
