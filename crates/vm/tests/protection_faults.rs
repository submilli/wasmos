//! M3-04: protection is enforced (`docs/arch.md` §6.2, `docs/abi.md` section 3).
//!
//! A load or store that a page's protection does not allow ends the process with `SIGSEGV`, and
//! only that process: every case below runs the access in a forked child and has the parent
//! report the child's wait status and exit normally. The same pages are refused to the kernel
//! with `EFAULT` instead (`docs/arch.md` §5.3).

#![allow(clippy::panic)]

mod support;

use support::{Arg, Errno, PAGE_SIZE, TargetHeader, WasmProg, decode_i64s, linux, run_wasm};
use wasmos_abi::signal::SIGSEGV;

const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
const PAGE: i64 = 65_536;

/// Maps `pages` anonymous pages with `prot` and stores the address in the memory slot `slot`.
fn map_into(p: &mut WasmProg, slot: i64, pages: u64, prot: i32) {
    let len = Arg::U64(pages.saturating_mul(PAGE_SIZE));
    let args = [Arg::I64(0), len, Arg::I32(prot), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)];
    p.sys("SYS_mmap", &args);
    let addr = p.local_i64();
    p.local_set(addr);
    p.store_local_i64_at(slot, addr);
}

/// Pushes `*slot + off`.
fn push_addr(p: &mut WasmProg, slot: i64, off: i64) {
    p.load_i64_at(slot);
    p.i64_const(off);
    p.raw(&[0x7c]);
}

/// `*slot + off` in a new local, for use as a syscall argument.
fn addr_local(p: &mut WasmProg, slot: i64, off: i64) -> u32 {
    let loc = p.local_i64();
    push_addr(p, slot, off);
    p.local_set(loc);
    loc
}

fn store_at(p: &mut WasmProg, slot: i64, off: i64, val: i64) {
    push_addr(p, slot, off);
    p.i64_const(val);
    p.raw(&[0x37, 0x03, 0x00]);
}

/// Loads the `i64` at `*slot + off` and drops it.
fn touch_at(p: &mut WasmProg, slot: i64, off: i64) {
    push_addr(p, slot, off);
    p.raw(&[0x29, 0x03, 0x00, 0x1a]);
}

fn mprotect_at(p: &mut WasmProg, slot: i64, off: i64, pages: u64, prot: i32) {
    let addr = addr_local(p, slot, off);
    let len = Arg::U64(pages.saturating_mul(PAGE_SIZE));
    p.sys("SYS_mprotect", &[Arg::LocalI64(addr), len, Arg::I32(prot)]);
    p.drop_top();
}

fn forking_prog() -> WasmProg {
    WasmProg::new()
        .with_mem_pages(8)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block()
}

/// Runs `setup` in PID 1, forks, runs `child` in the child, and returns the child's wait status
/// as the parent saw it. The parent, and with it the OS, must end normally.
fn child_status(
    mut p: WasmProg,
    setup: impl FnOnce(&mut WasmProg),
    child: impl FnOnce(&mut WasmProg),
) -> i64 {
    let wstatus = p.scratch(8);
    let fork_res = p.fork_after(setup);
    p.in_child(fork_res, child);
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    let status = p.local_i64();
    p.load_i32_sext_at(wstatus);
    p.local_set(status);
    p.record_local_i64(status);
    let out = run_wasm(&p.finish(), &["/bin/prot"], &[], b"");
    assert_eq!(out.exit_code, 0, "the parent and the OS go on after the child's fault");
    let recorded = decode_i64s(&out.stdout);
    let &[status] = recorded.as_slice() else {
        panic!("expected the child's wait status, got {recorded:?}");
    };
    status
}

const KILLED_BY_SIGSEGV: i64 = SIGSEGV as i64;
const EXITED_0: i64 = 0;

#[test]
fn a_null_pointer_write_ends_only_that_process_with_sigsegv() {
    for addr in [0, 8, PAGE - 8] {
        let status = child_status(forking_prog(), |_| {}, |p| p.store_i64_at(addr, 1));
        assert_eq!(status, KILLED_BY_SIGSEGV, "store to {addr:#x}");
    }
    // A store that starts in the image and ends in it, just above the null page, is fine.
    let status = child_status(forking_prog(), |_| {}, |p| p.store_i64_at(PAGE, 1));
    assert_eq!(status, EXITED_0);
    // A store that straddles the boundary is not.
    let status = child_status(forking_prog(), |_| {}, |p| p.store_i64_at(PAGE - 4, 1));
    assert_eq!(status, KILLED_BY_SIGSEGV);
}

#[test]
fn a_null_pointer_write_in_pid_1_ends_the_os_as_signaled_with_a_crash_report() {
    let mut p = WasmProg::new();
    p.store_i64_at(16, 1);
    let out = run_wasm(&p.finish(), &["/bin/null"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.crashes.first().unwrap_or_else(|| panic!("a crash report"));
    assert_eq!((crash.pid, crash.signal), (1, SIGSEGV));
    assert_eq!(crash.fault_address, Some(16));
}

/// Page 0 is never mapped (`NULL_PAGE_PERM == PagePerm::NONE`, M3-10): any load from `[0, 64 KiB)`
/// ends only that process with `SIGSEGV`, while loads starting at `64 KiB` succeed.
#[test]
fn a_null_pointer_read_ends_only_that_process_with_sigsegv() {
    for addr in [0, 8, PAGE - 8, PAGE - 4] {
        let status = child_status(
            forking_prog(),
            |_| {},
            |p| {
                p.load_i64_at(addr);
                p.drop_top();
            },
        );
        assert_eq!(status, KILLED_BY_SIGSEGV, "load from {addr:#x}");
    }
    // A load starting at the image base, just above the null page, succeeds.
    let status = child_status(
        forking_prog(),
        |_| {},
        |p| {
            p.load_i64_at(PAGE);
            p.drop_top();
        },
    );
    assert_eq!(status, EXITED_0);
}

#[test]
fn a_null_pointer_read_in_pid_1_ends_the_os_as_signaled_with_a_crash_report() {
    let mut p = WasmProg::new();
    p.load_i64_at(0);
    p.drop_top();
    let out = run_wasm(&p.finish(), &["/bin/null-read"], &[], b"");
    assert_eq!(out.exit_code, 128 + i32::from(SIGSEGV));
    let crash = out.crashes.first().unwrap_or_else(|| panic!("a crash report"));
    assert_eq!((crash.pid, crash.signal), (1, SIGSEGV));
    assert_eq!(crash.fault_address, Some(0));
}

#[test]
fn a_store_to_a_read_only_mapping_faults_and_a_load_does_not() {
    let mut p = forking_prog();
    let slot = p.scratch(8);
    let status = child_status(
        p,
        |p| map_into(p, slot, 1, linux::PROT_READ),
        |p| store_at(p, slot, 0, 1),
    );
    assert_eq!(status, KILLED_BY_SIGSEGV);

    let mut p = forking_prog();
    let slot = p.scratch(8);
    let status = child_status(
        p,
        |p| map_into(p, slot, 1, linux::PROT_READ),
        |p| touch_at(p, slot, PAGE - 8),
    );
    assert_eq!(status, EXITED_0);
}

#[test]
fn a_mapping_made_read_only_faults_on_the_next_store_and_keeps_its_content() {
    let mut p = forking_prog();
    let slot = p.scratch(8);
    let status = child_status(
        p,
        |p| {
            map_into(p, slot, 2, RW);
            store_at(p, slot, PAGE, 0x1234);
            mprotect_at(p, slot, PAGE, 1, linux::PROT_READ);
        },
        |p| {
            // The first page is still writable, and the second still holds what was stored.
            store_at(p, slot, PAGE - 8, 1);
            push_addr(p, slot, PAGE);
            p.raw(&[0x29, 0x03, 0x00]);
            p.i64_const(0x1234);
            p.raw(&[0x52, 0x04, 0x40]);
            p.exit_group(7);
            p.raw(&[0x0b]);
            store_at(p, slot, PAGE, 2);
        },
    );
    assert_eq!(status, KILLED_BY_SIGSEGV);
}

#[test]
fn any_access_to_a_prot_none_mapping_faults() {
    for write in [false, true] {
        let mut p = forking_prog();
        let slot = p.scratch(8);
        let status = child_status(
            p,
            |p| map_into(p, slot, 1, linux::PROT_NONE),
            |p| {
                if write {
                    store_at(p, slot, 0, 1);
                } else {
                    touch_at(p, slot, 0);
                }
            },
        );
        assert_eq!(status, KILLED_BY_SIGSEGV, "write: {write}");
    }
}

/// A thread stack as libc lays it out: a mapping whose lowest page is a `PROT_NONE` guard.
#[test]
fn running_off_a_stack_into_its_guard_page_faults() {
    for (off, expected) in [(PAGE, EXITED_0), (PAGE - 8, KILLED_BY_SIGSEGV), (0, KILLED_BY_SIGSEGV)]
    {
        let mut p = forking_prog();
        let slot = p.scratch(8);
        let status = child_status(
            p,
            |p| {
                map_into(p, slot, 3, linux::PROT_NONE);
                mprotect_at(p, slot, PAGE, 2, RW);
            },
            |p| store_at(p, slot, off, 1),
        );
        assert_eq!(status, expected, "store at guard + {off:#x}");
    }
}

#[test]
fn an_unmapped_range_faults_whether_it_was_ever_mapped_or_not() {
    // Unmapped again.
    let mut p = forking_prog();
    let slot = p.scratch(8);
    let status = child_status(
        p,
        |p| {
            map_into(p, slot, 2, RW);
            store_at(p, slot, 0, 9);
            let addr = addr_local(p, slot, 0);
            p.sys("SYS_munmap", &[Arg::LocalI64(addr), Arg::U64(2 * PAGE_SIZE)]);
            p.drop_top();
        },
        |p| touch_at(p, slot, 0),
    );
    assert_eq!(status, KILLED_BY_SIGSEGV);

    // The middle of a mapping, unmapped: its neighbours stay usable.
    for (off, expected) in [(0, EXITED_0), (PAGE, KILLED_BY_SIGSEGV), (2 * PAGE, EXITED_0)] {
        let mut p = forking_prog();
        let slot = p.scratch(8);
        let status = child_status(
            p,
            |p| {
                map_into(p, slot, 3, RW);
                let hole = addr_local(p, slot, PAGE);
                p.sys("SYS_munmap", &[Arg::LocalI64(hole), Arg::U64(PAGE_SIZE)]);
                p.drop_top();
            },
            |p| store_at(p, slot, off, 1),
        );
        assert_eq!(status, expected, "store at mapping + {off:#x}");
    }

    // Inside the memory's bounds but never mapped: the page after the last mapping.
    let mut p = forking_prog();
    let slot = p.scratch(8);
    let status = child_status(
        p,
        |p| {
            map_into(p, slot, 2, RW);
            let tail = addr_local(p, slot, PAGE);
            p.sys("SYS_munmap", &[Arg::LocalI64(tail), Arg::U64(PAGE_SIZE)]);
            p.drop_top();
        },
        |p| touch_at(p, slot, PAGE + 8),
    );
    assert_eq!(status, KILLED_BY_SIGSEGV);
}

/// `memory.fill` and `memory.copy` reach the host, which asks the permission table (M3-03).
#[test]
fn bulk_memory_instructions_fault_on_a_protected_page_of_a_process_memory() {
    for copy in [false, true] {
        let mut p = forking_prog();
        let slot = p.scratch(8);
        let status = child_status(
            p,
            |p| {
                map_into(p, slot, 2, RW);
                mprotect_at(p, slot, PAGE, 1, linux::PROT_READ);
            },
            |p| {
                // 4 KiB that end 8 bytes inside the read-only page.
                push_addr(p, slot, PAGE - 4088);
                if copy {
                    push_addr(p, slot, 0);
                    p.i64_const(4096);
                    p.raw(&[0xfc, 0x0a, 0x00, 0x00]);
                } else {
                    p.i32_const(0x5a);
                    p.i64_const(4096);
                    p.raw(&[0xfc, 0x0b, 0x00]);
                }
            },
        );
        assert_eq!(status, KILLED_BY_SIGSEGV, "copy: {copy}");
    }
}

/// The kernel checks the same pages before every copy and answers `EFAULT` (`docs/arch.md`
/// §5.3). A protected buffer is a wrong argument, not a fault: the process goes on.
#[test]
fn the_kernel_refuses_protected_pages_with_efault() {
    let mut p = WasmProg::new();
    let (ro, none, rw, fds) = (p.scratch(8), p.scratch(8), p.scratch(8), p.scratch(8));
    map_into(&mut p, ro, 1, linux::PROT_READ);
    map_into(&mut p, none, 1, linux::PROT_NONE);
    // Two writable pages followed by one without access.
    map_into(&mut p, rw, 3, RW);
    mprotect_at(&mut p, rw, 2 * PAGE, 1, linux::PROT_NONE);
    p.sys("SYS_pipe2", &[Arg::I64(fds), Arg::I32(0)]);
    p.drop_top();
    let (rfd, wfd) = (p.local_i64(), p.local_i64());
    p.load_i32_sext_at(fds);
    p.local_set(rfd);
    p.load_i32_sext_at(fds + 4);
    p.local_set(wfd);

    let (ro_a, none_a, rw_a) = (addr_local(&mut p, ro, 0), addr_local(&mut p, none, 0), addr_local(&mut p, rw, 0));
    let straddle = addr_local(&mut p, rw, 2 * PAGE - 4);
    let w = Arg::WrapLocalI64(wfd);
    let r = Arg::WrapLocalI64(rfd);
    let eight = Arg::I64(8);
    // The kernel reads the buffer of a write: readable pages only. The first write leaves
    // enough in the pipe that no read below can block, whatever a refused read consumes.
    let _ = p.record_sys("SYS_write", &[w, Arg::LocalI64(rw_a), Arg::I64(64)]);
    let _ = p.record_sys("SYS_write", &[w, Arg::LocalI64(ro_a), eight]);
    let _ = p.record_sys("SYS_write", &[w, Arg::LocalI64(none_a), eight]);
    let _ = p.record_sys("SYS_write", &[w, Arg::LocalI64(straddle), eight]);
    let _ = p.record_sys("SYS_write", &[w, Arg::I64(8), eight]);
    let _ = p.record_sys("SYS_write", &[w, Arg::I64(PAGE - 4), eight]);
    // The kernel writes the buffer of a read: writable pages only.
    let _ = p.record_sys("SYS_read", &[r, Arg::LocalI64(ro_a), eight]);
    let _ = p.record_sys("SYS_read", &[r, Arg::LocalI64(none_a), eight]);
    let _ = p.record_sys("SYS_read", &[r, Arg::LocalI64(straddle), eight]);
    let _ = p.record_sys("SYS_read", &[r, Arg::LocalI64(rw_a), eight]);
    let ts = [Arg::I32(1), Arg::LocalI64(ro_a)]; // CLOCK_MONOTONIC
    let _ = p.record_sys("SYS_clock_gettime", &ts);

    // A path that ends in the last bytes before a page the kernel cannot read is still read
    // in full; one that runs into that page is `EFAULT`.
    let tail = addr_local(&mut p, rw, 2 * PAGE - 2);
    let open = [Arg::I32(linux::AT_FDCWD), Arg::LocalI64(tail), Arg::I32(linux::O_RDONLY), Arg::I32(0)];
    p.local_get(tail);
    p.i64_const(0x002f); // "/\0"
    p.raw(&[0x3d, 0x00, 0x00]);
    let _ = p.record_sys("SYS_openat", &open);
    p.local_get(tail);
    p.i64_const(0x2f2f); // "//", unterminated
    p.raw(&[0x3d, 0x00, 0x00]);
    let _ = p.record_sys("SYS_openat", &open);

    let out = run_wasm(&p.finish(), &["/bin/efault"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let efault = Errno::Efault.to_syscall_ret();
    let rets = decode_i64s(&out.stdout);
    let (open_ok, rest) = match rets.as_slice() {
        [head @ .., open_ok, open_bad] => (*open_ok, [head, &[*open_bad]].concat()),
        _ => panic!("no results"),
    };
    assert!(open_ok >= 3, "a path ending at a page boundary opens (got {open_ok})");
    assert_eq!(
        rest,
        vec![64, 8, efault, efault, efault, efault, efault, efault, efault, 8, efault, efault]
    );
}
