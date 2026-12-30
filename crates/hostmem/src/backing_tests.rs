//! Unit tests for [`super::Backing`]: permission table bounds and race-tolerant raw copies /
//! atomic word operations.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use std::io;

use super::*;
use crate::sys::host_page_size;
use crate::sys::probe::host_access;

fn backing(table_len: usize) -> Backing {
    let page = host_page_size();
    Backing::new(4 * page, table_len, page).unwrap_or_else(|e| panic!("backing: {e}"))
}

fn count(b: &Backing, pages: Range<usize>, pred: impl Fn(u8) -> bool) -> usize {
    b.slice(pages).iter().filter(|e| pred(e.load(Ordering::Relaxed))).count()
}

#[test]
fn new_rejects_a_table_that_does_not_fit() {
    let page = host_page_size();
    for (total, len, bytes) in [(4 * page, page + 1, page), (page, 1, 2 * page)] {
        let kind = Backing::new(total, len, bytes).err().map(|e| e.kind());
        assert_eq!(kind, Some(io::ErrorKind::InvalidInput));
    }
}

#[test]
fn only_the_table_is_accessible_and_it_starts_zeroed() {
    let page = host_page_size();
    let b = backing(8);
    assert_eq!(host_access(b.ptr_at(0)), Access::ReadWrite);
    for i in 1..4 {
        assert_eq!(host_access(b.ptr_at(i * page)), Access::None);
    }
    assert_eq!(b.entry(0), Some(0));
    assert_eq!(b.entry(7), Some(0));
    assert_eq!(b.entry(8), None);
    assert_eq!(b.entry(usize::MAX), None);
    assert_eq!(b.find(0..8, |e| e != 0), None);
    assert_eq!(count(&b, 0..8, |e| e == 0), 8);
}

#[test]
fn table_ranges_past_the_end_select_nothing() {
    let b = backing(8);
    assert_eq!(count(&b, 4..9, |_| true), 0);
    assert_eq!(b.find(8..9, |_| true), None);
    b.update(6..10, |_| 0xFF);
    assert_eq!(count(&b, 0..8, |e| e == 0), 8);
}

#[test]
fn update_find_and_count_address_exactly_the_given_pages() {
    let b = backing(8);
    b.update(2..5, |e| e | 0x81);
    assert_eq!(b.entry(1), Some(0));
    assert_eq!(b.entry(2), Some(0x81));
    assert_eq!(b.entry(4), Some(0x81));
    assert_eq!(b.entry(5), Some(0));
    assert_eq!(b.find(0..8, |e| e != 0), Some(2));
    assert_eq!(b.find(3..8, |e| e == 0), Some(5));
    assert_eq!(count(&b, 0..8, |e| e == 0x81), 3);
    assert_eq!(b.count_and_clear(2..5, 0x80, 0x40, 0x01), (3, 0));
    assert_eq!(count(&b, 2..5, |e| e == 0x80), 3);
    b.update(2..5, |e| e | 0x01);
    b.update(3..4, |e| e & 0x80);
    assert_eq!(b.entry(3), Some(0x80));
    b.update(4..4, |_| 0xFF);
    assert_eq!(b.entry(4), Some(0x81));
}

#[test]
fn host_and_copy_operations_never_reach_the_table_or_leave_the_mapping() {
    let page = host_page_size();
    let b = Backing::new(4 * page, 8, 2 * page).unwrap_or_else(|e| panic!("backing: {e}"));
    b.update(0..8, |_| 0x83);
    #[cfg(unix)]
    let shm = SharedFile::new(page).unwrap_or_else(|e| panic!("shm: {e}"));
    let mut dst = [0_u8; 8];
    for offset in [0, page, 2 * page - 1] {
        let kinds = [
            b.commit(offset, page, Access::ReadWrite).err().map(|e| e.kind()),
            b.protect(offset, page, Access::None).err().map(|e| e.kind()),
            b.decommit(offset, page).err().map(|e| e.kind()),
            b.decommit(offset, 4 * page).err().map(|e| e.kind()),
            b.copy_in(offset, &mut dst).err().map(|e| e.kind()),
            b.copy_out(offset, &[1, 2, 3, 4]).err().map(|e| e.kind()),
            b.is_zero(offset, 4).err().map(|e| e.kind()),
            b.atomic_load_u32(offset & !3).err().map(|e| e.kind()),
            b.atomic_store_u32(offset & !3, 7).err().map(|e| e.kind()),
            b.atomic_cmpxchg_u32(offset & !3, 0, 7).err().map(|e| e.kind()),
            b.atomic_load_u64(offset & !7).err().map(|e| e.kind()),
            b.atomic_store_u64(offset & !7, 7).err().map(|e| e.kind()),
            b.atomic_cmpxchg_u64(offset & !7, 0, 7).err().map(|e| e.kind()),
        ];
        assert_eq!(kinds, [Some(io::ErrorKind::InvalidInput); 13]);
        #[cfg(unix)]
        assert_eq!(
            b.map_shared(offset, page, &shm, 0, Access::ReadWrite).err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
    assert_eq!(host_access(b.ptr_at(0)), Access::ReadWrite);
    assert_eq!(host_access(b.ptr_at(page)), Access::ReadWrite);
    assert_eq!(count(&b, 0..8, |e| e == 0x83), 8);

    // Out-of-bounds and misaligned accesses above the table are refused too.
    let end = 4 * page;
    assert_eq!(b.copy_in(end - 3, &mut dst).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
    assert_eq!(b.copy_out(end, &[1]).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
    assert_eq!(b.copy_in(end, &mut []).ok(), Some(()));
    assert_eq!(b.copy_in(end + 1, &mut []).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));

    let data = 2 * page;
    b.commit(data, page, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(host_access(b.ptr_at(data)), Access::ReadWrite);
    assert_eq!(b.atomic_load_u32(data + 2).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));
    assert_eq!(b.atomic_load_u64(data + 4).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidInput));

    b.protect(data, page, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
    assert_eq!(host_access(b.ptr_at(data)), Access::Read);
    b.decommit(data, page).unwrap_or_else(|e| panic!("decommit: {e}"));
    assert_eq!(host_access(b.ptr_at(data)), Access::None);
}
