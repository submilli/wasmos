//! Readiness multiplexing (`ppoll`, `pselect6`, `epoll_*`) and `eventfd2` syscalls.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`],
//! caching relative deadlines in [`SyscallBlockState::Deadline`] across wakeups.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EFD_SEMAPHORE, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLET, EPOLLONESHOT, O_CLOEXEC,
    O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, POLLIN, POLLOUT,
};
use wasmos_abi::wire::{EpollEvent, PollFd, Timespec};

use super::seam::{SyscallBlockState, SyscallCtx, SyscallOutcome};
use crate::event::EpollReg;
use crate::fd::{
    FdEntry, MAX_FD_TABLE_SIZE, OpenFileKind, alloc_lowest_fd, poll_fd_revents, poll_ofd_events,
};
use crate::state::WaitReason;

fn read_opt_timespec_deadline(ctx: &SyscallCtx<'_>, ts_ptr: u64) -> Result<Option<Instant>, Errno> {
    if ts_ptr == 0 {
        return Ok(None);
    }
    let dur = ctx.read_struct::<Timespec>(ts_ptr)?.to_duration()?;
    Ok(Some(ctx.kernel.clock.deadline_after(dur)))
}

fn cached_deadline(
    ctx: &mut SyscallCtx<'_>,
    compute: impl FnOnce(&SyscallCtx<'_>) -> Result<Option<Instant>, Errno>,
) -> Result<Option<Instant>, Errno> {
    if let SyscallBlockState::Deadline(dl) = ctx.block_state() {
        return Ok(dl);
    }
    let dl = compute(ctx)?;
    ctx.set_block_state(SyscallBlockState::Deadline(dl));
    Ok(dl)
}

pub fn sys_ppoll(
    ctx: &mut SyscallCtx<'_>,
    fds_ptr: u64,
    nfds: u64,
    tmo_ptr: u64,
) -> SyscallOutcome {
    if nfds > u64::try_from(MAX_FD_TABLE_SIZE).unwrap_or(1024) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let deadline = match cached_deadline(ctx, |c| read_opt_timespec_deadline(c, tmo_ptr)) {
        Ok(dl) => dl,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }

    let stride = u64::try_from(PollFd::BYTES).unwrap_or(8);
    let count_usize = usize::try_from(nfds).unwrap_or(0);
    let mut pfds = Vec::with_capacity(count_usize);
    let mut ready_count = 0_i64;
    for idx in 0..count_usize {
        let Some(addr) = fds_ptr.checked_add(u64::try_from(idx).unwrap_or(0).saturating_mul(stride)) else {
            return SyscallOutcome::err(Errno::Efault);
        };
        let mut pfd = match ctx.read_struct::<PollFd>(addr) {
            Ok(p) => p,
            Err(e) => return SyscallOutcome::err(e),
        };
        pfd.revents = poll_fd_revents(ctx.kernel, pfd.fd, pfd.events);
        if pfd.revents != 0 {
            ready_count = ready_count.saturating_add(1);
        }
        pfds.push((addr, pfd));
    }

    if ready_count > 0 || deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
        for (addr, pfd) in pfds {
            if let Err(e) = ctx.write_struct(addr, &pfd) {
                return SyscallOutcome::err(e);
            }
        }
        return SyscallOutcome::ok(ready_count);
    }
    ctx.block_on(WaitReason::Poll { deadline })
}

pub fn sys_pselect6(
    ctx: &mut SyscallCtx<'_>,
    nfds: i32,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    tmo_ptr: u64,
) -> SyscallOutcome {
    if !(0..=MAX_FD_TABLE_SIZE).contains(&nfds) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let deadline = match cached_deadline(ctx, |c| read_opt_timespec_deadline(c, tmo_ptr)) {
        Ok(dl) => dl,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }

    let n_usize = usize::try_from(nfds).unwrap_or(0);
    let set_bytes = (n_usize.saturating_add(63) >> 6).saturating_mul(8);
    let set_u64 = u64::try_from(set_bytes).unwrap_or(0);
    let orig_r = if readfds_ptr != 0 && set_u64 > 0 {
        match ctx.mem.read_bytes(readfds_ptr, set_u64) {
            Ok(b) => b,
            Err(e) => return SyscallOutcome::err(e),
        }
    } else {
        Vec::new()
    };
    let orig_w = if writefds_ptr != 0 && set_u64 > 0 {
        match ctx.mem.read_bytes(writefds_ptr, set_u64) {
            Ok(b) => b,
            Err(e) => return SyscallOutcome::err(e),
        }
    } else {
        Vec::new()
    };

    let pollin_i16 = i16::try_from(POLLIN).unwrap_or(1);
    let pollout_i16 = i16::try_from(POLLOUT).unwrap_or(4);
    let mut out_r = vec![0_u8; set_bytes];
    let mut out_w = vec![0_u8; set_bytes];
    let out_e = vec![0_u8; set_bytes];
    let mut ready = 0_i64;

    for fd in 0..nfds {
        let fd_u = usize::try_from(fd).unwrap_or(0);
        let byte_idx = fd_u >> 3;
        let bit_mask = 1_u8.wrapping_shl(u32::try_from(fd_u & 7).unwrap_or(0));
        if orig_r.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0)
            && poll_fd_revents(ctx.kernel, fd, pollin_i16) != 0
        {
            if let Some(dst) = out_r.get_mut(byte_idx) {
                *dst |= bit_mask;
            }
            ready = ready.saturating_add(1);
        }
        if orig_w.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0)
            && poll_fd_revents(ctx.kernel, fd, pollout_i16) != 0
        {
            if let Some(dst) = out_w.get_mut(byte_idx) {
                *dst |= bit_mask;
            }
            ready = ready.saturating_add(1);
        }
    }

    if ready > 0 || deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
        if readfds_ptr != 0 && !out_r.is_empty() {
            if let Err(e) = ctx.mem.copy_out(readfds_ptr, &out_r) {
                return SyscallOutcome::err(e);
            }
        }
        if writefds_ptr != 0 && !out_w.is_empty() {
            if let Err(e) = ctx.mem.copy_out(writefds_ptr, &out_w) {
                return SyscallOutcome::err(e);
            }
        }
        if exceptfds_ptr != 0 && !out_e.is_empty() {
            if let Err(e) = ctx.mem.copy_out(exceptfds_ptr, &out_e) {
                return SyscallOutcome::err(e);
            }
        }
        return SyscallOutcome::ok(ready);
    }
    ctx.block_on(WaitReason::Poll { deadline })
}

pub fn sys_eventfd2(ctx: &mut SyscallCtx<'_>, initval: i32, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let init_u32 = u32::try_from(initval.max(0)).unwrap_or(0);
        let cloexec = (flags & O_CLOEXEC) != 0;
        let status = if (flags & O_NONBLOCK) != 0 { O_RDWR | O_NONBLOCK } else { O_RDWR };
        let fd = alloc_lowest_fd(&ctx.kernel.active_proc()?.fds, 0)?;
        let efd_id = ctx.kernel.net.create_eventfd(init_u32, (flags & EFD_SEMAPHORE) != 0);
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::EventFd(efd_id), status);
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

pub fn sys_epoll_create1(ctx: &mut SyscallCtx<'_>, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        let cloexec = (flags & O_CLOEXEC) != 0;
        let fd = alloc_lowest_fd(&ctx.kernel.active_proc()?.fds, 0)?;
        let ep_id = ctx.kernel.net.create_epoll();
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::Epoll(ep_id), O_RDWR);
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

pub fn sys_epoll_ctl(
    ctx: &mut SyscallCtx<'_>,
    epfd: i32,
    op: i32,
    fd: i32,
    event_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if epfd == fd {
            return Err(Errno::Einval);
        }
        let (ep_id, target_ofd_id, target_wq, target_kind) = {
            let p = ctx.kernel.active_proc()?;
            let ep_entry = p.fds.get(&epfd).ok_or(Errno::Ebadf)?;
            let ep_ofd = ctx.kernel.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf)?;
            let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
                return Err(Errno::Einval);
            };
            let t_entry = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
            let t_ofd = ctx.kernel.open_files.get(&t_entry.ofd_id).ok_or(Errno::Ebadf)?;
            if matches!(t_ofd.kind, OpenFileKind::VfsFile { .. }) {
                return Err(Errno::Eperm);
            }
            (ep_id, t_entry.ofd_id, t_ofd.wq.clone(), t_ofd.kind.clone())
        };

        let key = (fd, target_ofd_id);
        if op == EPOLL_CTL_DEL {
            let ep = ctx.kernel.net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
            let removed = ep.regs.remove(&key).ok_or(Errno::Enoent)?;
            removed.wait_queue.unsubscribe(ep_id, key);
            return Ok(0);
        }
        if op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD {
            return Err(Errno::Einval);
        }
        let ev = ctx.read_struct::<EpollEvent>(event_ptr)?;

        if let OpenFileKind::Socket(sid) = target_kind {
            ctx.kernel.net.arm_socket_notifiers(sid);
        }
        let ep = ctx.kernel.net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
        if op == EPOLL_CTL_ADD && ep.regs.contains_key(&key) {
            return Err(Errno::Eexist);
        }
        if op == EPOLL_CTL_MOD && !ep.regs.contains_key(&key) {
            return Err(Errno::Enoent);
        }
        let reg = EpollReg {
            events: ev.events & !(EPOLLET | EPOLLONESHOT),
            data: ev.data,
            edge_triggered: (ev.events & EPOLLET) != 0,
            oneshot: (ev.events & EPOLLONESHOT) != 0,
            disabled: false,
            wait_queue: target_wq.clone(),
        };
        target_wq.subscribe(ep_id, key, reg.events, Arc::clone(&ep.ready_state));
        ep.regs.insert(key, reg);
        ep.enqueue_key(key);
        Ok(0)
    })();
    res.into()
}

pub fn sys_epoll_pwait(
    ctx: &mut SyscallCtx<'_>,
    epfd: i32,
    events_ptr: u64,
    maxevents: i32,
    timeout_ms_opt: Option<i32>,
    timeout_ts_opt: Option<u64>,
) -> SyscallOutcome {
    if maxevents <= 0 || maxevents > (1 << 20) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let max_usize = usize::try_from(maxevents).unwrap_or(0);
    let ep_id = match (|| -> Result<u64, Errno> {
        let p = ctx.kernel.active_proc()?;
        let ep_entry = p.fds.get(&epfd).ok_or(Errno::Ebadf)?;
        let ep_ofd = ctx.kernel.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf)?;
        let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
            return Err(Errno::Einval);
        };
        Ok(ep_id)
    })() {
        Ok(id) => id,
        Err(e) => return SyscallOutcome::err(e),
    };

    let deadline = match cached_deadline(ctx, |c| {
        if let Some(ms) = timeout_ms_opt {
            Ok((ms >= 0).then(|| {
                let dur = Duration::from_millis(u64::try_from(ms).unwrap_or(0));
                c.kernel.clock.deadline_after(dur)
            }))
        } else if let Some(ts_ptr) = timeout_ts_opt {
            read_opt_timespec_deadline(c, ts_ptr)
        } else {
            Ok(None)
        }
    }) {
        Ok(dl) => dl,
        Err(e) => return SyscallOutcome::err(e),
    };

    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return sig_out;
    }

    let Some(ready_state_arc) = ctx.kernel.net.epolls.get(&ep_id).map(|ep| Arc::clone(&ep.ready_state)) else {
        return SyscallOutcome::err(Errno::Ebadf);
    };
    let batch_keys: Vec<(i32, u64)> = {
        let Ok(mut rs) = ready_state_arc.lock() else {
            return SyscallOutcome::err(Errno::Eio);
        };
        let n = rs.queue.len();
        let mut popped = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(k) = rs.queue.pop_front() {
                rs.queued_set.insert(k, false);
                popped.push(k);
            }
        }
        popped
    };

    let mut out_events = Vec::new();
    let mut requeue_keys = Vec::new();
    for (idx, &key) in batch_keys.iter().enumerate() {
        if out_events.len() >= max_usize {
            if let Some(rest) = batch_keys.get(idx..) {
                requeue_keys.extend_from_slice(rest);
            }
            break;
        }
        let live_ev = poll_ofd_events(ctx.kernel, key.1);
        if let Some(ep) = ctx.kernel.net.epolls.get_mut(&ep_id) {
            if let Some(reg) = ep.regs.get_mut(&key) {
                if reg.disabled {
                    continue;
                }
                let rev = live_ev & (reg.events | POLLERR | POLLHUP);
                if rev != 0 {
                    out_events.push(EpollEvent { events: rev, data: reg.data });
                    if reg.oneshot {
                        reg.disabled = true;
                    } else if !reg.edge_triggered {
                        requeue_keys.push(key);
                    }
                }
            }
        }
    }

    if !requeue_keys.is_empty() {
        if let Ok(mut rs) = ready_state_arc.lock() {
            for k in requeue_keys {
                if !rs.queued_set.get(&k).copied().unwrap_or(false) {
                    rs.queued_set.insert(k, true);
                    rs.queue.push_back(k);
                }
            }
        }
    }

    if !out_events.is_empty() || deadline.is_some_and(|dl| ctx.kernel.clock.now_instant() >= dl) {
        let stride = u64::try_from(EpollEvent::BYTES).unwrap_or(16);
        for (idx, ev) in out_events.iter().enumerate() {
            let Some(addr) = events_ptr.checked_add(u64::try_from(idx).unwrap_or(0).saturating_mul(stride)) else {
                return SyscallOutcome::err(Errno::Efault);
            };
            if let Err(e) = ctx.write_struct(addr, ev) {
                return SyscallOutcome::err(e);
            }
        }
        return SyscallOutcome::ok(i64::try_from(out_events.len()).unwrap_or(0));
    }
    ctx.block_on(WaitReason::Poll { deadline })
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use crate::mem::{GuestMem, GuestMemExt};
    use crate::syscall::SyscallHarness;
    use crate::syscall::io::{sys_pipe2, sys_read, sys_write};

    #[test]
    fn eventfd2_counter_and_semaphore_modes_work() {
        let mut h = SyscallHarness::new();
        let SyscallOutcome::Done(efd_i64) = h.call(|c| sys_eventfd2(c, 2, O_NONBLOCK)) else {
            panic!("eventfd2 failed");
        };
        let efd = i32::try_from(efd_i64).unwrap_or(-1);
        assert!(efd >= 3);

        let wbuf = h.alloc(16);
        let rbuf = h.alloc(16);
        assert_eq!(h.mem.write_u64(wbuf, 5), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, efd, wbuf, 8)), SyscallOutcome::ok(8));
        assert_eq!(h.call(|c| sys_read(c, efd, rbuf, 8)), SyscallOutcome::ok(8));
        assert_eq!(h.mem.read_u64(rbuf), Ok(7));
        assert_eq!(h.call(|c| sys_read(c, efd, rbuf, 8)), SyscallOutcome::err(Errno::Eagain));

        let SyscallOutcome::Done(sem_i64) = h.call(|c| sys_eventfd2(c, 2, O_NONBLOCK | EFD_SEMAPHORE)) else {
            panic!("eventfd2 semaphore failed");
        };
        let sem = i32::try_from(sem_i64).unwrap_or(-1);
        assert_eq!(h.call(|c| sys_read(c, sem, rbuf, 8)), SyscallOutcome::ok(8));
        assert_eq!(h.mem.read_u64(rbuf), Ok(1));
        assert_eq!(h.call(|c| sys_read(c, sem, rbuf, 8)), SyscallOutcome::ok(8));
        assert_eq!(h.mem.read_u64(rbuf), Ok(1));
        assert_eq!(h.call(|c| sys_read(c, sem, rbuf, 8)), SyscallOutcome::err(Errno::Eagain));
    }

    #[test]
    fn epoll_supports_level_epollet_and_epolloneshot() {
        let mut h = SyscallHarness::new();
        let SyscallOutcome::Done(epfd_i64) = h.call(|c| sys_epoll_create1(c, O_CLOEXEC)) else {
            panic!("epoll_create1 failed");
        };
        let epfd = i32::try_from(epfd_i64).unwrap_or(-1);
        let pair_ptr = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
        let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

        let data_ptr = h.alloc(16);
        let ev_in = h.alloc(16);
        let ev_out = h.alloc(64);
        assert_eq!(h.mem.write_bytes(data_ptr, b"ping"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, wfd, data_ptr, 4)), SyscallOutcome::ok(4));
        assert_eq!(h.mem.write_struct(ev_in, &EpollEvent { events: POLLIN | EPOLLET, data: 0xaa }), Ok(()));
        assert_eq!(h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_ADD, rfd, ev_in)), SyscallOutcome::ok(0));

        assert_eq!(h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, Some(0), None)), SyscallOutcome::ok(1));
        assert_eq!(h.mem.read_struct::<EpollEvent>(ev_out).map(|e| e.data), Ok(0xaa));
        h.begin();
        assert_eq!(h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, Some(0), None)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_write(c, wfd, data_ptr, 4)), SyscallOutcome::ok(4));
        h.begin();
        assert_eq!(h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, Some(0), None)), SyscallOutcome::ok(1));

        assert_eq!(h.mem.write_struct(ev_in, &EpollEvent { events: POLLIN | EPOLLONESHOT, data: 0xbb }), Ok(()));
        assert_eq!(h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_MOD, rfd, ev_in)), SyscallOutcome::ok(0));
        h.begin();
        assert_eq!(h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, Some(0), None)), SyscallOutcome::ok(1));
        assert_eq!(h.call(|c| sys_write(c, wfd, data_ptr, 4)), SyscallOutcome::ok(4));
        h.begin();
        assert_eq!(h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, Some(0), None)), SyscallOutcome::ok(0));
        assert_eq!(h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_MOD, rfd, ev_in)), SyscallOutcome::ok(0));
        h.begin();
        assert_eq!(h.call(|c| sys_epoll_pwait(c, epfd, ev_out, 4, Some(0), None)), SyscallOutcome::ok(1));
        assert_eq!(h.call(|c| sys_epoll_ctl(c, epfd, EPOLL_CTL_DEL, rfd, 0)), SyscallOutcome::ok(0));
    }

    #[test]
    fn ppoll_and_pselect6_honor_fake_clock_deadlines_and_readiness() {
        let mut h = SyscallHarness::new();
        let pair_ptr = h.alloc(16);
        assert_eq!(h.call(|c| sys_pipe2(c, pair_ptr, O_NONBLOCK)), SyscallOutcome::ok(0));
        let rfd = h.mem.read_i32(pair_ptr).unwrap_or(-1);
        let wfd = h.mem.read_i32(pair_ptr.saturating_add(4)).unwrap_or(-1);

        let pfd_ptr = h.alloc(16);
        let ts_ptr = h.alloc(16);
        assert_eq!(h.mem.write_struct(pfd_ptr, &PollFd { fd: rfd, events: 1, revents: 0 }), Ok(()));
        assert_eq!(h.mem.write_struct(ts_ptr, &Timespec { secs: 0, nsecs: 25_000_000 }), Ok(()));

        let clk = Arc::clone(&h.fake_clock);
        let out = h.run_fn_with_wakeup(
            |c| sys_ppoll(c, pfd_ptr, 1, ts_ptr),
            move |_k, _m| clk.advance(Duration::from_millis(30)),
        );
        assert_eq!(out, SyscallOutcome::ok(0));

        let byte_ptr = h.alloc(16);
        assert_eq!(h.mem.write_bytes(byte_ptr, b"!"), Ok(()));
        assert_eq!(h.call(|c| sys_write(c, wfd, byte_ptr, 1)), SyscallOutcome::ok(1));
        let r_mask = 1_u64.wrapping_shl(u32::try_from(rfd).unwrap_or(0));
        let w_mask = 1_u64.wrapping_shl(u32::try_from(wfd).unwrap_or(0));
        let rset_ptr = h.alloc(16);
        let wset_ptr = h.alloc(16);
        assert_eq!(h.mem.write_u64(rset_ptr, r_mask), Ok(()));
        assert_eq!(h.mem.write_u64(wset_ptr, w_mask), Ok(()));
        h.begin();
        assert_eq!(h.call(|c| sys_pselect6(c, 8, rset_ptr, wset_ptr, 0, 0)), SyscallOutcome::ok(2));
        assert_eq!(h.mem.read_u64(rset_ptr), Ok(r_mask));
        assert_eq!(h.mem.read_u64(wset_ptr), Ok(w_mask));
    }
}
