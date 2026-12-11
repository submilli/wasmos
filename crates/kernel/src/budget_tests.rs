//! Tests of the OS memory budget and its reservations.

use super::{ChargeError, MemoryBudget, OomPolicy};
use wasmos_abi::Errno;

#[test]
fn budget_enforces_limit_and_releases_on_drop() {
    let budget = MemoryBudget::new(4096);
    let first = budget.try_reserve(3072);
    assert!(first.is_ok());
    assert_eq!(budget.used(), 3072);

    assert_eq!(budget.try_reserve(2048).err(), Some(Errno::Enomem));
    assert_eq!(budget.try_reserve(u64::MAX).err(), Some(Errno::Enomem));

    drop(first);
    assert_eq!(budget.used(), 0);
    assert!(budget.alloc_zeroed_vec(4096).is_ok());
}

#[test]
fn commit_charge_applies_oom_policy_counters_and_vma_cap() {
    let kill_budget = MemoryBudget::with_config(4096, OomPolicy::KillOs, 3);
    assert_eq!(
        kill_budget.try_charge_commit(8192, 8192).err(),
        Some(ChargeError::ExceedsLimit)
    );
    assert_eq!(kill_budget.oom_count(), 0);
    assert_eq!(kill_budget.oom_kill_count(), 0);

    let g1 = kill_budget.try_charge_commit(3072, 3072);
    assert!(g1.is_ok());
    assert_eq!(
        kill_budget.try_charge_commit(2048, 2048).err(),
        Some(ChargeError::KillOs {
            requested: 2048,
            used: 3072,
            limit: 4096,
        })
    );
    assert_eq!(kill_budget.oom_count(), 1);
    assert_eq!(kill_budget.oom_kill_count(), 1);
    drop(g1);
    assert_eq!(kill_budget.used(), 0);

    let fail_budget = MemoryBudget::with_config(4096, OomPolicy::Fail, 2);
    let g2 = fail_budget.try_charge_commit(3072, 3072);
    assert!(g2.is_ok());
    assert_eq!(
        fail_budget.try_charge_commit(2048, 2048).err(),
        Some(ChargeError::FailedLimit)
    );
    assert_eq!(fail_budget.oom_count(), 1);
    assert_eq!(fail_budget.oom_kill_count(), 0);

    let v1 = fail_budget.try_reserve_vmas(2);
    assert!(v1.is_ok());
    assert_eq!(fail_budget.vma_count(), 2);
    assert_eq!(fail_budget.try_reserve_vmas(1).err(), Some(Errno::Enomem));
    drop(v1);
    assert_eq!(fail_budget.vma_count(), 0);
    drop(g2);
    assert_eq!(fail_budget.used(), 0);
}

#[test]
fn a_reservation_grows_and_shrinks_in_place() {
    let budget = MemoryBudget::new(4096);
    let mut r = budget.reservation();
    assert_eq!((r.bytes(), budget.used()), (0, 0));

    assert_eq!(r.try_grow(3000), Ok(()));
    assert_eq!((r.bytes(), budget.used()), (3000, 3000));
    // A refused growth changes nothing.
    assert_eq!(r.try_grow(2000), Err(Errno::Enomem));
    assert_eq!(r.try_grow(u64::MAX), Err(Errno::Enomem));
    assert_eq!((r.bytes(), budget.used()), (3000, 3000));

    r.shrink(1000);
    assert_eq!((r.bytes(), budget.used()), (2000, 2000));
    assert_eq!(r.try_resize(4096), Ok(()));
    assert_eq!(budget.used(), 4096);
    assert_eq!(r.try_resize(4097), Err(Errno::Enomem));
    assert_eq!(r.try_resize(10), Ok(()));
    assert_eq!(budget.used(), 10);
    // Shrinking by more than it holds gives back what it holds.
    r.shrink(u64::MAX);
    assert_eq!((r.bytes(), budget.used()), (0, 0));

    assert_eq!(r.try_grow(64), Ok(()));
    drop(r);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_buffer_holds_one_reservation_whatever_its_size() {
    let budget = MemoryBudget::new(1024);
    let mut v = crate::budget::BudgetedVec::new(std::sync::Arc::clone(&budget));
    for _ in 0..10 {
        assert_eq!(v.try_extend_from_slice(&[7; 100]), Ok(()));
    }
    assert_eq!((v.len(), v.charged_bytes(), budget.used()), (1000, 1000, 1000));
    assert_eq!(v.try_extend_from_slice(&[7; 100]), Err(Errno::Enomem));
    assert_eq!((v.len(), budget.used()), (1000, 1000));
    assert_eq!(v.try_resize_zeroed(200), Ok(()));
    assert_eq!((v.charged_bytes(), budget.used()), (200, 200));
    assert_eq!(v.try_resize_zeroed(2000), Err(Errno::Enomem));
    assert_eq!(budget.used(), 200);
    drop(v);
    assert_eq!(budget.used(), 0);
}
