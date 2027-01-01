//! Safe permission-table queries and updates over `[AtomicU8]` (`crate::backing`).

use std::ops::Range;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::access::PageState;

pub(crate) fn slice(entries: &[AtomicU8], pages: Range<usize>) -> &[AtomicU8] {
    entries.get(pages).unwrap_or(&[])
}

pub(crate) fn entry(entries: &[AtomicU8], page: usize) -> Option<u8> {
    entries.get(page).map(|e| e.load(Ordering::Relaxed))
}

pub(crate) fn find(entries: &[AtomicU8], pages: Range<usize>, pred: impl Fn(u8) -> bool) -> Option<usize> {
    let start = pages.start;
    slice(entries, pages)
        .iter()
        .position(|e| pred(e.load(Ordering::Relaxed)))
        .map(|i| start.saturating_add(i))
}

pub(crate) fn for_each_run<E>(
    entries: &[AtomicU8],
    pages: Range<usize>,
    mut f: impl FnMut(usize, usize, PageState) -> Result<(), E>,
) -> Result<(), E> {
    let base = pages.start;
    let slice = slice(entries, pages);
    let mut run_start = 0_usize;
    let mut run_state: Option<PageState> = None;
    for (idx, cell) in slice.iter().enumerate() {
        let state = PageState::from_entry(cell.load(Ordering::Relaxed));
        match run_state {
            Some(prev) if prev == state => {}
            Some(prev) => {
                f(base.saturating_add(run_start), base.saturating_add(idx), prev)?;
                run_start = idx;
                run_state = Some(state);
            }
            None => run_state = Some(state),
        }
    }
    if let Some(state) = run_state {
        f(base.saturating_add(run_start), base.saturating_add(slice.len()), state)?;
    }
    Ok(())
}

pub(crate) fn update(entries: &[AtomicU8], pages: Range<usize>, f: impl Fn(u8) -> u8) {
    for e in slice(entries, pages) {
        let old = e.load(Ordering::Relaxed);
        let new = f(old);
        if new != old {
            e.store(new, Ordering::Relaxed);
        }
    }
}

pub(crate) fn count_and_clear(
    entries: &[AtomicU8],
    pages: Range<usize>,
    bit_a: u8,
    bit_b: u8,
    clear_mask: u8,
) -> (usize, usize) {
    let mut count_a = 0_usize;
    let mut count_b = 0_usize;
    for e in slice(entries, pages) {
        let old = e.load(Ordering::Relaxed);
        if old & bit_a != 0 {
            count_a = count_a.saturating_add(1);
        }
        if old & bit_b != 0 {
            count_b = count_b.saturating_add(1);
        }
        let new = old & !clear_mask;
        if new != old {
            e.store(new, Ordering::Relaxed);
        }
    }
    (count_a, count_b)
}
