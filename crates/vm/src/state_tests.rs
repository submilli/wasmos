//! What a process's `Store` holds of the OS's memory budget.

use std::sync::Arc;

use wasmos_kernel::budget::MemoryBudget;

use super::{DEFAULT_PROCESS_STORE_LIMITS, StoreBudgetLimiter};

/// What the store holds (a table's growth, or a slot a statically linked executable may run
/// generated code in, `elf_dyn`) is charged, kept until the store goes, and refused past the
/// budget without changing it.
#[test]
fn a_hold_is_charged_until_the_store_goes_and_refused_past_the_budget() {
    let budget = MemoryBudget::new(64);
    let mut limiter = StoreBudgetLimiter::new(1, Arc::clone(&budget), DEFAULT_PROCESS_STORE_LIMITS);
    assert!(limiter.hold(8, "test"));
    assert!(limiter.hold(8, "test"));
    assert_eq!(budget.used(), 16);
    assert!(!limiter.hold(64, "test"));
    assert_eq!(budget.used(), 16);
    drop(limiter);
    assert_eq!(budget.used(), 0);
}
