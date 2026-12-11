//! The resource limits a process sets on itself (`docs/arch.md` §6.5; `docs/arch-plan.md`
//! M7-07): `RLIMIT_FSIZE` on writes and truncation, `RLIMIT_CPU` on CPU time, and
//! `RLIMIT_AS` / `RLIMIT_DATA` on mappings and the heap.

#![allow(clippy::panic)]

use std::time::Duration;

use wasmos_abi::linux::{
    AT_FDCWD, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, MREMAP_MAYMOVE, O_APPEND, O_CREAT,
    O_RDWR, PROT_NONE, PROT_READ, PROT_WRITE, RLIMIT_AS, RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE,
};
use wasmos_abi::signal::{SIGKILL, SIGXCPU, SIGXFSZ};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::IoVec;
use wasmos_abi::{Errno, PAGE_SIZE};

use crate::mm::{Vma, VmaBacking, VmaSharing};
use crate::mem::{GuestMem, GuestMemExt};
use crate::rlimit::RLIM_INFINITY;
use crate::signal::sig_bit;
use crate::syscall::harness::SyscallHarness;
use crate::syscall::seam::SyscallOutcome;
use crate::vfs::MemHostFs;

fn arg(v: i32) -> u64 {
    u64::from_ne_bytes(i64::from(v).to_ne_bytes())
}

fn limit(h: &mut SyscallHarness, resource: i32, soft: u64, hard: u64) {
    let set = h.kernel.active_proc_mut().and_then(|p| p.rlimits.set(resource, (soft, hard)));
    assert_eq!(set, Ok(()));
}

/// The signals pending for the harness's thread or its process.
fn pending(h: &SyscallHarness) -> u64 {
    let thread = h.kernel.threads.get(&h.tid).map_or(0, |t| t.sig_pending.mask());
    thread | h.kernel.active_proc().map_or(0, |p| p.sig_pending.mask())
}

/// Blocks `sig` in the harness's thread, so that it stays pending where a test can see it.
fn hold(h: &mut SyscallHarness, sig: u8) {
    if let Some(t) = h.kernel.threads.get_mut(&h.tid) {
        t.sig_blocked |= sig_bit(sig);
    }
}

fn open(h: &mut SyscallHarness, path: &str, flags: i32) -> i32 {
    let p = h.alloc_cstr(path);
    match h.step_nr(nr::OPENAT, &[arg(AT_FDCWD), p, arg(flags), 0o644]) {
        SyscallOutcome::Done(fd) if fd >= 0 => i32::try_from(fd).unwrap_or(-1),
        other => panic!("open {path}: {other:?}"),
    }
}

/// The checks every kind of regular file passes: a write is cut at the limit, a write at or
/// past it is `EFBIG` with `SIGXFSZ`, and so is making the file longer than the limit.
fn file_size_limit_holds(h: &mut SyscallHarness, path: &str) {
    hold(h, SIGXFSZ);
    limit(h, RLIMIT_FSIZE, 100, RLIM_INFINITY);
    let fd = open(h, path, O_CREAT | O_RDWR);
    let buf = h.alloc(256);

    assert_eq!(h.step_nr(nr::WRITE, &[arg(fd), buf, 60]), SyscallOutcome::ok(60));
    assert_eq!(h.step_nr(nr::WRITE, &[arg(fd), buf, 60]), SyscallOutcome::ok(40), "cut at the limit");
    assert_eq!(pending(h) & sig_bit(SIGXFSZ), 0, "a short write is not a signal");

    assert_eq!(h.step_nr(nr::WRITE, &[arg(fd), buf, 1]), SyscallOutcome::err(Errno::Efbig));
    assert_ne!(pending(h) & sig_bit(SIGXFSZ), 0);
    assert_eq!(h.step_nr(nr::PWRITE64, &[arg(fd), buf, 10, 500]), SyscallOutcome::err(Errno::Efbig));
    assert_eq!(h.step_nr(nr::PWRITE64, &[arg(fd), buf, 10, 95]), SyscallOutcome::ok(5));
    assert_eq!(h.step_nr(nr::PWRITE64, &[arg(fd), buf, 10, 0]), SyscallOutcome::ok(10), "below it, as ever");

    assert_eq!(h.step_nr(nr::FTRUNCATE, &[arg(fd), 101]), SyscallOutcome::err(Errno::Efbig));
    assert_eq!(h.step_nr(nr::FTRUNCATE, &[arg(fd), 100]), SyscallOutcome::ok(0));
    assert_eq!(h.step_nr(nr::FTRUNCATE, &[arg(fd), 10]), SyscallOutcome::ok(0));

    // Raising the limit lets the file grow again.
    limit(h, RLIMIT_FSIZE, RLIM_INFINITY, RLIM_INFINITY);
    assert_eq!(h.step_nr(nr::PWRITE64, &[arg(fd), buf, 10, 500]), SyscallOutcome::ok(10));
    assert_eq!(h.step_nr(nr::CLOSE, &[arg(fd)]), SyscallOutcome::ok(0));
}

#[test]
fn a_file_of_the_overlay_does_not_grow_past_rlimit_fsize() {
    let mut h = SyscallHarness::new();
    file_size_limit_holds(&mut h, "/tmp/limited");

    // An appending write is measured from the end of the file, wherever the offset is.
    limit(&mut h, RLIMIT_FSIZE, 520, RLIM_INFINITY);
    let fd = open(&mut h, "/tmp/limited", O_RDWR | O_APPEND);
    let buf = h.alloc(64);
    assert_eq!(h.step_nr(nr::WRITE, &[arg(fd), buf, 64]), SyscallOutcome::ok(10), "510 bytes were there");
    assert_eq!(h.step_nr(nr::WRITE, &[arg(fd), buf, 64]), SyscallOutcome::err(Errno::Efbig));
    assert_eq!(h.step_nr(nr::FALLOCATE, &[arg(fd), 0, 0, 521]), SyscallOutcome::err(Errno::Efbig));
    assert_eq!(h.step_nr(nr::FALLOCATE, &[arg(fd), 0, 0, 520]), SyscallOutcome::ok(0));
}

#[test]
fn a_bind_mounted_file_does_not_grow_past_rlimit_fsize() {
    let host = MemHostFs::new();
    let mut h = SyscallHarness::new();
    h.kernel.vfs.add_bind_dir("/mnt", host.root(), false);
    file_size_limit_holds(&mut h, "/mnt/limited");
    assert_eq!(host.metadata("limited").map(|m| m.len), Some(510));

    // Every other way into a host file: an appending vector write, and a copy from a file.
    limit(&mut h, RLIMIT_FSIZE, 520, RLIM_INFINITY);
    let fd = open(&mut h, "/mnt/limited", O_RDWR | O_APPEND);
    let (buf, iov) = (h.alloc(64), h.alloc(16));
    assert_eq!(h.mem.write_struct(iov, &IoVec { iov_base: buf, iov_len: 64 }), Ok(()));
    assert_eq!(h.step_nr(nr::LSEEK, &[arg(fd), 510, 0]), SyscallOutcome::ok(510));
    assert_eq!(h.step_nr(nr::WRITEV, &[arg(fd), iov, 1]), SyscallOutcome::ok(10));
    assert_eq!(h.step_nr(nr::WRITEV, &[arg(fd), iov, 1]), SyscallOutcome::err(Errno::Efbig));
    assert_eq!(h.step_nr(nr::CLOSE, &[arg(fd)]), SyscallOutcome::ok(0));

    limit(&mut h, RLIMIT_FSIZE, 530, RLIM_INFINITY);
    let src = open(&mut h, "/mnt/limited", O_RDWR);
    let dst = open(&mut h, "/mnt/copy", O_CREAT | O_RDWR);
    let off = h.alloc(8);
    assert_eq!(h.mem.write_u64(off, 500), Ok(()));
    let copy = [arg(src), 0, arg(dst), off, 64, 0];
    assert_eq!(h.step_nr(nr::COPY_FILE_RANGE, &copy), SyscallOutcome::ok(30), "500 + 30 is the limit");
    assert_eq!(h.mem.write_u64(off, 530), Ok(()));
    assert_eq!(h.step_nr(nr::COPY_FILE_RANGE, &copy), SyscallOutcome::err(Errno::Efbig));
    let from_overlay = open(&mut h, "/tmp/src", O_CREAT | O_RDWR);
    assert_eq!(h.step_nr(nr::WRITE, &[arg(from_overlay), buf, 64]), SyscallOutcome::ok(64));
    assert_eq!(h.mem.write_u64(off, 0), Ok(()));
    assert_eq!(h.step_nr(nr::LSEEK, &[arg(dst), 525, 0]), SyscallOutcome::ok(525));
    assert_eq!(h.step_nr(nr::SENDFILE, &[arg(dst), arg(from_overlay), off, 64]), SyscallOutcome::ok(5));
    assert_eq!(host.metadata("copy").map(|m| m.len), Some(530));
}

#[test]
fn sigxfsz_ends_a_process_that_does_not_handle_it() {
    let mut h = SyscallHarness::new();
    limit(&mut h, RLIMIT_FSIZE, 0, RLIM_INFINITY);
    let fd = open(&mut h, "/tmp/none", O_CREAT | O_RDWR);
    let buf = h.alloc(16);
    let out = h.step_nr(nr::WRITE, &[arg(fd), buf, 1]);
    assert!(matches!(out, SyscallOutcome::Control(_)), "the default action is to end it: {out:?}");
}

/// Runs the harness's thread on a vCPU for `secs` seconds, then lets the kernel look.
fn burn(h: &mut SyscallHarness, secs: u64) {
    h.kernel.begin_thread_cpu_slice(h.tid);
    h.fake_clock.advance(Duration::from_secs(secs));
    h.kernel.end_thread_cpu_slice(h.tid);
    h.kernel.enforce_cpu_rlimit(h.pid);
}

#[test]
fn cpu_time_past_rlimit_cpu_is_sigxcpu_every_second_and_sigkill_at_the_hard_limit() {
    let mut h = SyscallHarness::new();
    hold(&mut h, SIGXCPU);
    limit(&mut h, RLIMIT_CPU, 2, 4);
    let soft = |h: &SyscallHarness| h.kernel.active_proc().map(|p| p.rlimits.soft(RLIMIT_CPU));

    burn(&mut h, 1);
    assert_eq!(pending(&h), 0, "one second of two");
    // Time asleep is not CPU time.
    h.fake_clock.advance(Duration::from_secs(60));
    h.kernel.enforce_cpu_rlimit(h.pid);
    assert_eq!(pending(&h), 0);

    burn(&mut h, 1);
    assert_ne!(pending(&h) & sig_bit(SIGXCPU), 0, "the soft limit");
    assert_eq!(soft(&h), Ok(3), "the next one comes a second later, as on Linux");
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.sig_pending.clear();
    }
    if let Some(t) = h.kernel.threads.get_mut(&h.tid) {
        t.sig_pending.clear();
    }
    h.kernel.enforce_cpu_rlimit(h.pid);
    assert_eq!(pending(&h), 0, "not before");
    burn(&mut h, 1);
    assert_ne!(pending(&h) & sig_bit(SIGXCPU), 0);
    assert_eq!(pending(&h) & sig_bit(SIGKILL), 0);

    burn(&mut h, 1);
    let killed = h.kernel.active_proc().map_or(true, |p| p.group_exit_status.is_some())
        || pending(&h) & sig_bit(SIGKILL) != 0;
    assert!(killed, "the hard limit is SIGKILL");
}

#[test]
fn a_process_without_rlimit_cpu_runs_as_long_as_it_likes() {
    let mut h = SyscallHarness::new();
    burn(&mut h, 100_000);
    assert_eq!(pending(&h), 0);
}

fn mmap(h: &mut SyscallHarness, addr: u64, len: u64, prot: i32, flags: i32) -> SyscallOutcome {
    h.step_nr(nr::MMAP, &[addr, len, arg(prot), arg(flags), arg(-1), 0])
}

fn mapped(h: &SyscallHarness) -> u64 {
    h.kernel.active_proc().map_or(0, |p| p.mm.mapped_bytes())
}

const RW: i32 = PROT_READ | PROT_WRITE;
const ANON: i32 = MAP_PRIVATE | MAP_ANONYMOUS;

#[test]
fn rlimit_as_bounds_everything_a_process_maps() {
    let mut h = SyscallHarness::new();
    let room = 4 * PAGE_SIZE;
    let now = mapped(&h);
    limit(&mut h, RLIMIT_AS, now + room, RLIM_INFINITY);

    // Reservations count: address space, not memory.
    let SyscallOutcome::Done(at) = mmap(&mut h, 0, 3 * PAGE_SIZE, PROT_NONE, ANON) else {
        panic!("three pages fit");
    };
    let at = u64::try_from(at).unwrap_or(0);
    assert_eq!(mmap(&mut h, 0, 2 * PAGE_SIZE, PROT_NONE, ANON), SyscallOutcome::err(Errno::Enomem));
    assert_eq!(mmap(&mut h, 0, 2 * PAGE_SIZE, RW, MAP_SHARED | MAP_ANONYMOUS), SyscallOutcome::err(Errno::Enomem));

    // Mapping over what is already mapped adds nothing, so it is allowed at the limit.
    assert!(matches!(mmap(&mut h, 0, PAGE_SIZE, RW, ANON), SyscallOutcome::Done(a) if a > 0));
    assert_eq!(mmap(&mut h, at, 3 * PAGE_SIZE, RW, ANON | MAP_FIXED), SyscallOutcome::ok(i64::try_from(at).unwrap_or(0)));

    // Growing a mapping or the heap is more address space too.
    let grow = [at, 3 * PAGE_SIZE, 5 * PAGE_SIZE, u64::from(MREMAP_MAYMOVE.unsigned_abs()), 0];
    assert_eq!(h.step_nr(nr::MREMAP, &grow), SyscallOutcome::err(Errno::Enomem));
    let brk = match h.step_nr(nr::BRK, &[0]) {
        SyscallOutcome::Done(b) => u64::try_from(b).unwrap_or(0),
        other => panic!("brk: {other:?}"),
    };
    let asked = brk + PAGE_SIZE;
    assert_eq!(h.step_nr(nr::BRK, &[asked]), SyscallOutcome::ok(i64::try_from(brk).unwrap_or(0)), "brk stays");

    // Unmapping makes room.
    assert_eq!(h.step_nr(nr::MUNMAP, &[at, 3 * PAGE_SIZE]), SyscallOutcome::ok(0));
    assert!(matches!(mmap(&mut h, 0, 2 * PAGE_SIZE, PROT_NONE, ANON), SyscallOutcome::Done(a) if a > 0));
}

#[test]
fn rlimit_data_bounds_private_writable_memory_only() {
    let mut h = SyscallHarness::new();
    let data = |h: &SyscallHarness| {
        h.kernel.active_proc().map_or(0, |p| {
            let mine = |v: &&Vma| {
                v.prot.contains_write()
                    && v.sharing == VmaSharing::Private
                    && !matches!(v.backing, VmaBacking::Kernel(_))
            };
            p.mm.vmas.values().filter(mine).map(|v| v.len).sum::<u64>()
        })
    };
    let now = data(&h);
    limit(&mut h, RLIMIT_DATA, now + 2 * PAGE_SIZE, RLIM_INFINITY);

    assert!(matches!(mmap(&mut h, 0, 2 * PAGE_SIZE, RW, ANON), SyscallOutcome::Done(a) if a > 0));
    assert_eq!(mmap(&mut h, 0, PAGE_SIZE, RW, ANON), SyscallOutcome::err(Errno::Enomem));
    let brk = match h.step_nr(nr::BRK, &[0]) {
        SyscallOutcome::Done(b) => u64::try_from(b).unwrap_or(0),
        other => panic!("brk: {other:?}"),
    };
    let asked = brk + PAGE_SIZE;
    assert_eq!(h.step_nr(nr::BRK, &[asked]), SyscallOutcome::ok(i64::try_from(brk).unwrap_or(0)), "the heap is data");

    // What is not data is not counted: read-only, reserved, or shared.
    assert!(matches!(mmap(&mut h, 0, 8 * PAGE_SIZE, PROT_READ, ANON), SyscallOutcome::Done(a) if a > 0));
    assert!(matches!(mmap(&mut h, 0, 8 * PAGE_SIZE, PROT_NONE, ANON), SyscallOutcome::Done(a) if a > 0));
    assert!(matches!(mmap(&mut h, 0, PAGE_SIZE, RW, MAP_SHARED | MAP_ANONYMOUS), SyscallOutcome::Done(a) if a > 0));
}
