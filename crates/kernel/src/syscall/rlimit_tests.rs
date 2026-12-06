//! Engine-free tests for resource limits the kernel only keeps (`RLIMIT_CORE` and the like):
//! they round-trip through `setrlimit` / `getrlimit` / `prlimit64`, a spawned child takes them,
//! and `/proc/<pid>/limits` shows them.

#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{RLIMIT_CORE, RLIMIT_CPU, RLIMIT_NOFILE};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::Rlimit64;

use super::SyscallHarness;
use super::seam::{SyscallControl, SyscallOutcome, begin_syscall, run_handler_step};
use super::spawn_async::sys_spawn_async;
use crate::mem::GuestMemExt;
use crate::vfs::{BaseImage, Vfs};

fn res(resource: i32) -> u64 {
    u64::try_from(resource).unwrap_or(u64::MAX)
}

fn set(h: &mut SyscallHarness, ptr: u64, resource: i32, cur: u64, max: u64) -> SyscallOutcome {
    assert_eq!(h.mem.write_struct(ptr, &Rlimit64 { cur, max }), Ok(()));
    h.step_nr(nr::SETRLIMIT, &[res(resource), ptr])
}

fn get(h: &mut SyscallHarness, ptr: u64, resource: i32) -> Result<Rlimit64, Errno> {
    assert_eq!(h.step_nr(nr::GETRLIMIT, &[res(resource), ptr]), SyscallOutcome::ok(0));
    h.mem.read_struct::<Rlimit64>(ptr)
}

#[test]
fn a_limit_the_kernel_does_not_enforce_round_trips() {
    let mut h = SyscallHarness::new();
    let new_lim = h.alloc(16);
    let old_lim = h.alloc(16);

    assert_eq!(get(&mut h, old_lim, RLIMIT_CORE), Ok(Rlimit64 { cur: u64::MAX, max: u64::MAX }));
    assert_eq!(set(&mut h, new_lim, RLIMIT_CORE, 1_048_576, 1_048_576), SyscallOutcome::ok(0));
    assert_eq!(get(&mut h, old_lim, RLIMIT_CORE), Ok(Rlimit64 { cur: 1_048_576, max: 1_048_576 }));

    // Every process runs as root: a hard limit can go back up.
    assert_eq!(h.mem.write_struct(new_lim, &Rlimit64 { cur: 0, max: u64::MAX }), Ok(()));
    assert_eq!(h.step_nr(nr::PRLIMIT64, &[0, res(RLIMIT_CORE), new_lim, old_lim]), SyscallOutcome::ok(0));
    assert_eq!(h.mem.read_struct::<Rlimit64>(old_lim), Ok(Rlimit64 { cur: 1_048_576, max: 1_048_576 }));
    assert_eq!(get(&mut h, old_lim, RLIMIT_CORE), Ok(Rlimit64 { cur: 0, max: u64::MAX }));

    // A soft limit above the hard one, or a resource past RLIMIT_RTTIME, is refused.
    assert_eq!(set(&mut h, new_lim, RLIMIT_CPU, 10, 5), SyscallOutcome::err(Errno::Einval));
    assert_eq!(get(&mut h, old_lim, RLIMIT_CPU), Ok(Rlimit64 { cur: u64::MAX, max: u64::MAX }));
    assert_eq!(set(&mut h, new_lim, 16, 1, 1), SyscallOutcome::err(Errno::Einval));
    assert_eq!(h.step_nr(nr::PRLIMIT64, &[0, 16, 0, old_lim]), SyscallOutcome::err(Errno::Einval));

    // `/proc/self/limits` shows the process's values.
    assert_eq!(set(&mut h, new_lim, RLIMIT_CORE, 4096, 8192), SyscallOutcome::ok(0));
    let view = h.kernel.build_proc_view();
    let limits = h.kernel.vfs.read_all("/proc/1/limits", &view).map(|b| String::from_utf8_lossy(&b).into_owned());
    let core = limits.as_deref().unwrap_or_default().lines().find(|l| l.starts_with("Max core file size"));
    assert_eq!(core, Some("Max core file size        4096                 8192                 bytes     "));
}

#[tokio::test]
async fn a_spawned_child_takes_its_parent_s_limits() {
    let mut base = BaseImage::new();
    base.insert_file("/bin/noop", 0o755, b"\0asm\x01\0\0\0".to_vec());
    let mut h = SyscallHarness::new();
    h.kernel.vfs = Vfs::from_base_image(&base, Arc::clone(&h.kernel.budget));
    let new_lim = h.alloc(16);
    assert_eq!(set(&mut h, new_lim, RLIMIT_CORE, 1_048_576, 1_048_576), SyscallOutcome::ok(0));
    assert_eq!(set(&mut h, new_lim, RLIMIT_NOFILE, 256, 512), SyscallOutcome::ok(0));
    let parent = h.kernel.processes.get(&1).map(|p| p.rlimits);

    let exe = h.alloc_cstr("/bin/noop");
    begin_syscall(&mut h.kernel, 1);
    let out = loop {
        let notify = Arc::clone(h.kernel.fs_async.wake_queue().notify_handle());
        let mut ctx = super::seam::SyscallCtx::new(&mut h.kernel, 1, 1, h.sp, &mut h.mem);
        let out = run_handler_step(&mut ctx, |c| sys_spawn_async(c, exe, 0, 0, 0));
        if out != SyscallOutcome::Block {
            break out;
        }
        if !h.kernel.is_thread_runnable(1) {
            notify.notified().await;
        }
    };
    let SyscallOutcome::Control(SyscallControl::Spawn(mut req)) = out else {
        panic!("expected a spawn: {out:?}");
    };
    assert_eq!(Some(req.rlimits), parent);
    assert_eq!(req.rlimits.get(RLIMIT_CORE), Ok((1_048_576, 1_048_576)));
    h.kernel.release_fd_table(std::mem::take(&mut req.fds));
}
