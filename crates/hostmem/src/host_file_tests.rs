//! Host files as shared objects (`docs/arch.md` §11.5): aliasing, and what a mapping does when
//! the file ends under it. Every test here truncates a file that is mapped; none may take a
//! host fault that ends the test process.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::access::{Access, PERM_FILE, PageState};
use crate::error::HostMemError;
use crate::layout::ReservationSpec;
use crate::reservation::Reservation;
use crate::shared::SharedObject;

const PAGE: usize = 65_536;

fn reservation(pages: usize) -> Reservation {
    let spec = ReservationSpec { size: pages * PAGE, page_size: PAGE, guard_before: 0, guard_after: 0 };
    Reservation::new(spec).unwrap_or_else(|e| panic!("reserve: {e}"))
}

/// A host file of `len` bytes, each byte the low byte of its offset plus one, already unlinked.
fn host_file(len: usize) -> File {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = format!("wasmos-hostfile-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let path = std::env::temp_dir().join(name);
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("create {}: {e}", path.display()));
    std::fs::remove_file(&path).unwrap_or_else(|e| panic!("unlink: {e}"));
    let bytes: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(1)).collect();
    file.write_all(&bytes).unwrap_or_else(|e| panic!("write: {e}"));
    file
}

fn object(file: &File) -> SharedObject {
    let clone = file.try_clone().unwrap_or_else(|e| panic!("clone: {e}"));
    SharedObject::from_file(clone).unwrap_or_else(|e| panic!("from_file: {e}"))
}

fn read(r: &Reservation, offset: usize, len: usize) -> Vec<u8> {
    let mut buf = vec![0xEE_u8; len];
    r.read_into(offset, &mut buf).unwrap_or_else(|e| panic!("read_into {offset:#x}: {e}"));
    buf
}

#[test]
fn two_reservations_and_the_file_itself_share_the_pages() {
    let mut file = host_file(2 * PAGE);
    let obj = object(&file);
    assert!(obj.is_host_file());
    let (a, b) = (reservation(4), reservation(4));
    a.map_shared(PAGE, 2 * PAGE, &obj, 0, Access::ReadWrite).unwrap_or_else(|e| panic!("map a: {e}"));
    b.map_shared(0, PAGE, &obj, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("map b: {e}"));
    assert_eq!(a.page_state(PAGE).ok(), Some(PageState::Shared(Access::ReadWrite)));
    assert_eq!(a.backing().entry(1).map(|e| e & PERM_FILE), Some(PERM_FILE));
    assert_eq!(obj.mapped_bytes(), 3 * PAGE);

    assert_eq!(read(&a, PAGE, 4), [1, 2, 3, 4], "the mapping shows the file's bytes");
    a.write_from(2 * PAGE + 8, b"from a").unwrap_or_else(|e| panic!("write a: {e}"));
    assert_eq!(read(&b, 8, 6), b"from a", "a store through one mapping is seen through the other");
    let mut seen = [0_u8; 6];
    file.read_exact_at(&mut seen, (PAGE + 8) as u64).unwrap_or_else(|e| panic!("pread: {e}"));
    assert_eq!(&seen, b"from a", "and by a read of the file");
    file.write_all_at(b"from the host", 16).unwrap_or_else(|e| panic!("pwrite: {e}"));
    assert_eq!(read(&a, PAGE + 16, 13), b"from the host", "a write to the file is seen through the mapping");

    assert_eq!(b.atomic_cmpxchg_u32(64, u32::from_le_bytes([65, 66, 67, 68]), 7).ok(), Some(Ok(0x4443_4241)));
    assert_eq!(a.atomic_load_u32(2 * PAGE + 64).ok(), Some(7));

    a.unmap_shared(PAGE, 2 * PAGE).unwrap_or_else(|e| panic!("unmap: {e}"));
    drop(b);
    assert_eq!(obj.mapped_bytes(), 0);
    let mut all = Vec::new();
    file.seek(SeekFrom::Start(0)).unwrap_or_else(|e| panic!("seek: {e}"));
    file.read_to_end(&mut all).unwrap_or_else(|e| panic!("read: {e}"));
    assert_eq!(all.len(), 2 * PAGE, "mapping a file never changes its length");
}

#[test]
fn a_mapping_past_the_end_of_the_file_reads_zeros_and_follows_the_file_when_it_grows() {
    let file = host_file(100);
    let obj = object(&file);
    let r = reservation(4);
    r.map_shared(0, 3 * PAGE, &obj, 0, Access::ReadWrite).unwrap_or_else(|e| panic!("map: {e}"));
    assert_eq!(read(&r, 96, 8), [97, 98, 99, 100, 0, 0, 0, 0], "the page the file ends in is zero after it");
    assert_eq!(read(&r, PAGE - 16, 32), [0_u8; 32], "a page past the end reads zeros");
    assert_eq!(r.is_zero(PAGE, 2 * PAGE).ok(), Some(true));
    r.write_from(2 * PAGE, b"lost").unwrap_or_else(|e| panic!("write past the end: {e}"));
    assert_eq!(read(&r, 2 * PAGE, 4), [0; 4]);
    assert_eq!(file.metadata().map(|m| m.len()).ok(), Some(100), "nothing past the end reaches the file");

    file.set_len(3 * PAGE as u64).unwrap_or_else(|e| panic!("grow: {e}"));
    file.write_all_at(b"grown", (2 * PAGE) as u64).unwrap_or_else(|e| panic!("pwrite: {e}"));
    assert_eq!(read(&r, 2 * PAGE, 5), b"grown", "the mapping is the file again once it reaches that far");
    r.write_from(PAGE, b"kept").unwrap_or_else(|e| panic!("write: {e}"));
    let mut seen = [0_u8; 4];
    file.read_exact_at(&mut seen, PAGE as u64).unwrap_or_else(|e| panic!("pread: {e}"));
    assert_eq!(&seen, b"kept");
}

#[test]
fn truncating_a_mapped_file_leaves_zeros_and_no_fault() {
    let file = host_file(3 * PAGE);
    let obj = object(&file);
    let (a, b) = (reservation(4), reservation(4));
    a.map_shared(0, 3 * PAGE, &obj, 0, Access::ReadWrite).unwrap_or_else(|e| panic!("map a: {e}"));
    b.map_shared(PAGE, 3 * PAGE, &obj, 0, Access::Read).unwrap_or_else(|e| panic!("map b: {e}"));
    assert_eq!(read(&a, 2 * PAGE, 2), [1, 2]);
    assert_eq!(read(&b, 3 * PAGE, 2), [1, 2]);

    file.set_len(PAGE as u64 + 10).unwrap_or_else(|e| panic!("truncate: {e}"));
    assert_eq!(read(&a, PAGE, 12), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0]);
    assert_eq!(read(&a, 2 * PAGE, 2), [0, 0], "the truncated tail reads zeros");
    assert_eq!(read(&b, 3 * PAGE, 2), [0, 0], "in a read-only mapping too");
    assert!(matches!(b.write_from(3 * PAGE, b"x"), Err(HostMemError::AccessDenied { .. })));

    file.set_len(0).unwrap_or_else(|e| panic!("truncate: {e}"));
    assert_eq!(read(&a, 0, 4), [0; 4]);
    assert_eq!(a.page_state(0).ok(), Some(PageState::Shared(Access::ReadWrite)), "the pages stay mapped");
}

/// The ThreadSanitizer job skips this test by name. The sanitizer does an instrumented atomic
/// operation inside its runtime, holding a lock of the thread; the fault is taken there, and
/// the first atomic the handler loads waits for that lock for ever. Without the sanitizer the
/// operation is one instruction of ours.
#[test]
fn atomic_operations_past_the_end_of_the_file_read_zeros_and_store_nothing() {
    let file = host_file(100);
    let obj = object(&file);
    let r = reservation(4);
    r.map_shared(0, 3 * PAGE, &obj, 0, Access::ReadWrite).unwrap_or_else(|e| panic!("map: {e}"));
    assert_eq!(r.atomic_load_u32(2 * PAGE + 4).ok(), Some(0));
    assert_eq!(r.atomic_cmpxchg_u64(2 * PAGE, 0, 9).ok(), Some(Ok(0)));
    assert_eq!(r.atomic_load_u64(2 * PAGE).ok(), Some(0), "a store past the end is lost");
    assert!(r.atomic_store_u32(PAGE, 7).is_ok());
    assert_eq!(r.atomic_cmpxchg_u32(PAGE, 0, 1).ok(), Some(Ok(0)));
    assert_eq!(file.metadata().map(|m| m.len()).ok(), Some(100), "nothing past the end reaches the file");
}

#[test]
fn a_change_of_access_keeps_a_page_of_a_host_file_what_it_is() {
    let file = host_file(PAGE);
    let obj = object(&file);
    let r = reservation(2);
    r.map_shared(0, PAGE, &obj, 0, Access::ReadWrite).unwrap_or_else(|e| panic!("map: {e}"));
    r.protect(0, PAGE, Access::Read).unwrap_or_else(|e| panic!("protect: {e}"));
    assert_eq!(r.backing().entry(0).map(|e| e & PERM_FILE), Some(PERM_FILE));
    file.set_len(0).unwrap_or_else(|e| panic!("truncate: {e}"));
    assert_eq!(read(&r, 0, 4), [0; 4], "a read-only page past the end is repaired read-only");
    r.protect(0, PAGE, Access::None).unwrap_or_else(|e| panic!("protect: {e}"));
    assert!(matches!(r.read_into(0, &mut [0_u8; 1]), Err(HostMemError::AccessDenied { .. })));
    r.protect(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("protect: {e}"));
    file.set_len(PAGE as u64).unwrap_or_else(|e| panic!("grow: {e}"));
    r.write_from(0, b"back").unwrap_or_else(|e| panic!("write: {e}"));
    let mut seen = [0_u8; 4];
    file.read_exact_at(&mut seen, 0).unwrap_or_else(|e| panic!("pread: {e}"));
    assert_eq!(&seen, b"back", "after the repair the page is the file's again");
    r.decommit(0, PAGE).unwrap_or_else(|e| panic!("decommit: {e}"));
    assert_eq!(r.backing().entry(0), Some(0));
    r.commit(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    assert_eq!(read(&r, 0, 4), [0; 4], "a private page in its place holds nothing of the file");
}

#[test]
fn host_code_outside_the_crate_is_told_which_pages_of_a_file_are_there() {
    let file = host_file(PAGE + 100);
    let obj = object(&file);
    let r = reservation(8);
    r.commit(0, PAGE, Access::ReadWrite).unwrap_or_else(|e| panic!("commit: {e}"));
    assert!(r.host_may_touch(0, PAGE, Access::ReadWrite), "no host file: the table's answer");
    assert!(!r.host_may_touch(0, PAGE + 1, Access::Read));
    r.map_shared(PAGE, 3 * PAGE, &obj, 0, Access::ReadWrite).unwrap_or_else(|e| panic!("map: {e}"));
    r.map_shared(4 * PAGE, PAGE, &obj, 0, Access::Read).unwrap_or_else(|e| panic!("map: {e}"));

    let host = crate::host_page_size();
    let last = PAGE + (PAGE + 100).next_multiple_of(host); // the first byte no page of the file holds
    assert!(r.host_may_touch(100, PAGE, Access::ReadWrite), "a private page and the file's first");
    assert!(r.host_may_touch(PAGE, last - PAGE, Access::ReadWrite), "all of the file");
    assert!(!r.host_may_touch(PAGE, last - PAGE + 1, Access::Read), "one byte past it");
    assert!(!r.host_may_touch(3 * PAGE + 5, 1, Access::Read), "a page wholly past the end");
    assert!(r.host_may_touch(4 * PAGE, PAGE, Access::Read));
    assert!(!r.host_may_touch(4 * PAGE, 8, Access::ReadWrite), "the table still decides the access");
    assert!(r.host_may_touch(3 * PAGE, 0, Access::Read), "an empty range touches nothing");

    // Asking leaves no repair behind: once the file reaches the page, the page is the file's.
    file.set_len(3 * PAGE as u64).unwrap_or_else(|e| panic!("grow: {e}"));
    assert!(r.host_may_touch(PAGE, 3 * PAGE, Access::ReadWrite));
    r.write_from(3 * PAGE + 5, b"there").unwrap_or_else(|e| panic!("write: {e}"));
    let mut seen = [0_u8; 5];
    file.read_exact_at(&mut seen, (2 * PAGE + 5) as u64).unwrap_or_else(|e| panic!("pread: {e}"));
    assert_eq!(&seen, b"there");
    file.set_len(PAGE as u64).unwrap_or_else(|e| panic!("truncate: {e}"));
    assert!(!r.host_may_touch(PAGE, 3 * PAGE, Access::Read));
    assert!(r.host_may_touch(PAGE, PAGE, Access::ReadWrite));
}

#[test]
fn what_is_for_objects_of_our_own_refuses_a_host_file() {
    let file = host_file(PAGE);
    let obj = object(&file);
    let page = crate::host_page_size();
    assert!(obj.size() > 1 << 40, "any offset can be mapped");
    assert!(matches!(obj.grow(obj.size()), Err(HostMemError::InvalidSpec(_))));
    assert!(matches!(obj.read_at(0, &mut [0_u8; 4]), Err(HostMemError::InvalidSpec(_))));
    assert!(matches!(obj.write_at(0, b"x"), Err(HostMemError::InvalidSpec(_))));
    assert!(matches!(obj.zero_range(0, page), Err(HostMemError::InvalidSpec(_))));
    assert_eq!(file.metadata().map(|m| m.len()).ok(), Some(PAGE as u64));
    assert!(!SharedObject::new(page).is_ok_and(|o| o.is_host_file()));
}

#[test]
fn a_reservation_gives_its_fault_slot_back() {
    let file = host_file(PAGE);
    let obj = object(&file);
    // More reservations, one after the other, than there are slots.
    for round in 0..5000 {
        let r = reservation(1);
        r.map_shared(0, PAGE, &obj, 0, Access::Read).unwrap_or_else(|e| panic!("map {round}: {e}"));
    }
    assert_eq!(obj.mapped_bytes(), 0);
}

/// Linux only: on macOS a file that shrinks while one thread stores to a mapping of it and
/// another faults on the part cut off can leave the process stuck in the host kernel, which is
/// why the kernel refuses to shrink a file it has mapped (`docs/arch.md` §11.5).
#[cfg(target_os = "linux")]
#[test]
fn a_file_truncated_and_grown_under_concurrent_accesses_never_faults() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    let file = Arc::new(host_file(0));
    file.set_len(4 * PAGE as u64).unwrap_or_else(|e| panic!("grow: {e}"));
    let obj = Arc::new(object(&file));
    let stop = Arc::new(AtomicBool::new(false));
    let resizer = {
        let (file, stop) = (Arc::clone(&file), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut rounds = 0_u64;
            while !stop.load(Ordering::Relaxed) {
                file.set_len(0).unwrap_or_else(|e| panic!("truncate: {e}"));
                file.set_len(4 * PAGE as u64).unwrap_or_else(|e| panic!("grow: {e}"));
                file.write_all_at(&[7_u8; 64], 3 * PAGE as u64).unwrap_or_else(|e| panic!("pwrite: {e}"));
                rounds += 1;
            }
            rounds
        })
    };
    let readers: Vec<_> = (0..3)
        .map(|t| {
            let obj = Arc::clone(&obj);
            std::thread::spawn(move || {
                let r = reservation(8);
                r.map_shared(PAGE, 4 * PAGE, &obj, 0, Access::ReadWrite)
                    .unwrap_or_else(|e| panic!("map: {e}"));
                let mut buf = vec![0_u8; PAGE + 123];
                for i in 0..400_usize {
                    let at = PAGE + ((i * 7919 + t * 4099) % (3 * PAGE - 200));
                    r.read_into(at, &mut buf).unwrap_or_else(|e| panic!("read: {e}"));
                    assert!(buf.iter().all(|&b| b == 0 || b == 7), "only what the file held or zeros");
                    r.write_from(at, &[0_u8; 32]).unwrap_or_else(|e| panic!("write: {e}"));
                    let word = PAGE + ((i * 64) % (4 * PAGE));
                    let _ = r.atomic_load_u32(word).unwrap_or_else(|e| panic!("load: {e}"));
                }
            })
        })
        .collect();
    for reader in readers {
        reader.join().unwrap_or_else(|_| panic!("reader panicked"));
    }
    stop.store(true, Ordering::Relaxed);
    let rounds = resizer.join().unwrap_or_else(|_| panic!("resizer panicked"));
    assert!(rounds > 0);
}
