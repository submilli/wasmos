//! Readiness multiplexing (`ppoll`, `pselect6`, `epoll_*`) and `eventfd2` syscalls.

use std::sync::Arc;
use std::time::{Duration, Instant};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EFD_SEMAPHORE, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLET, EPOLLONESHOT, O_CLOEXEC,
    O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, POLLIN, POLLOUT,
};
use wasmos_abi::wire::{EpollEvent, PollFd, Timespec};

use super::{SuspendError, SyscallEnv, check_and_deliver_signals};
use crate::event::EpollReg;
use crate::fd::{
    FdEntry, MAX_FD_TABLE_SIZE, OpenFileKind, alloc_lowest_fd, poll_fd_revents, poll_ofd_events,
};
use crate::state::WaitReason;

type BlockingRet = Result<Result<i64, Errno>, SuspendError>;

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        }
    };
}

fn read_timespec_deadline(env: &dyn SyscallEnv, ts_ptr: u64) -> Result<Option<Instant>, Errno> {
    if ts_ptr == 0 {
        return Ok(None);
    }
    let mut raw = [0_u8; Timespec::BYTES];
    env.read_into(ts_ptr, &mut raw)?;
    let dur = Timespec::decode(&raw)?.to_duration()?;
    Ok(Some(env.kernel().clock.deadline_after(dur)))
}

pub fn sys_ppoll(env: &mut dyn SyscallEnv, fds_ptr: u64, nfds: u64, tmo_ptr: u64) -> BlockingRet {
    if nfds > u64::try_from(MAX_FD_TABLE_SIZE).unwrap_or(1024) {
        return Ok(Err(Errno::Einval));
    }
    let deadline = tri!(read_timespec_deadline(env, tmo_ptr));
    let stride = u64::try_from(PollFd::BYTES).unwrap_or(8);

    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let byte_len = nfds.saturating_mul(stride);
        let mut raw = if byte_len > 0 { tri!(env.read_bytes(fds_ptr, byte_len)) } else { Vec::new() };

        let mut ready_count = 0_i64;
        let count_usize = usize::try_from(nfds).unwrap_or(0);
        for idx in 0..count_usize {
            let base = idx.saturating_mul(PollFd::BYTES);
            let Some(slot) = raw.get_mut(base..base.saturating_add(PollFd::BYTES)) else {
                break;
            };
            let Ok(mut pfd) = PollFd::decode(slot) else {
                break;
            };
            pfd.revents = poll_fd_revents(env.kernel(), pfd.fd, pfd.events);
            slot.copy_from_slice(&pfd.encode());
            if pfd.revents != 0 {
                ready_count = ready_count.saturating_add(1);
            }
        }

        if ready_count > 0 || deadline.is_some_and(|dl| env.kernel().clock.now_instant() >= dl) {
            if byte_len > 0 {
                tri!(env.write_bytes(fds_ptr, &raw));
            }
            return Ok(Ok(ready_count));
        }
        env.kernel_mut().set_active_wait(WaitReason::Poll { deadline });
        env.suspend()?;
    }
}

pub fn sys_pselect6(
    env: &mut dyn SyscallEnv,
    nfds: i32,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    tmo_ptr: u64,
) -> BlockingRet {
    if !(0..=MAX_FD_TABLE_SIZE).contains(&nfds) {
        return Ok(Err(Errno::Einval));
    }
    let deadline = tri!(read_timespec_deadline(env, tmo_ptr));
    let n_usize = usize::try_from(nfds).unwrap_or(0);
    let set_bytes = (n_usize.saturating_add(63) >> 6).saturating_mul(8);
    let set_u64 = u64::try_from(set_bytes).unwrap_or(0);

    let orig_r = if readfds_ptr != 0 && set_u64 > 0 { tri!(env.read_bytes(readfds_ptr, set_u64)) } else { Vec::new() };
    let orig_w = if writefds_ptr != 0 && set_u64 > 0 { tri!(env.read_bytes(writefds_ptr, set_u64)) } else { Vec::new() };
    let pollin_i16 = i16::try_from(POLLIN).unwrap_or(1);
    let pollout_i16 = i16::try_from(POLLOUT).unwrap_or(4);

    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let mut out_r = vec![0_u8; set_bytes];
        let mut out_w = vec![0_u8; set_bytes];
        let out_e = vec![0_u8; set_bytes];
        let mut ready = 0_i64;

        for fd in 0..nfds {
            let fd_u = usize::try_from(fd).unwrap_or(0);
            let byte_idx = fd_u >> 3;
            let bit_mask = 1_u8.wrapping_shl(u32::try_from(fd_u & 7).unwrap_or(0));
            if orig_r.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0)
                && poll_fd_revents(env.kernel(), fd, pollin_i16) != 0
            {
                if let Some(dst) = out_r.get_mut(byte_idx) {
                    *dst |= bit_mask;
                }
                ready = ready.saturating_add(1);
            }
            if orig_w.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0)
                && poll_fd_revents(env.kernel(), fd, pollout_i16) != 0
            {
                if let Some(dst) = out_w.get_mut(byte_idx) {
                    *dst |= bit_mask;
                }
                ready = ready.saturating_add(1);
            }
        }

        if ready > 0 || deadline.is_some_and(|dl| env.kernel().clock.now_instant() >= dl) {
            if readfds_ptr != 0 && !out_r.is_empty() {
                tri!(env.write_bytes(readfds_ptr, &out_r));
            }
            if writefds_ptr != 0 && !out_w.is_empty() {
                tri!(env.write_bytes(writefds_ptr, &out_w));
            }
            if exceptfds_ptr != 0 && !out_e.is_empty() {
                tri!(env.write_bytes(exceptfds_ptr, &out_e));
            }
            return Ok(Ok(ready));
        }
        env.kernel_mut().set_active_wait(WaitReason::Poll { deadline });
        env.suspend()?;
    }
}

pub fn sys_eventfd2(env: &mut dyn SyscallEnv, initval: i32, flags: i32) -> Result<i64, Errno> {
    let init_u32 = u32::try_from(initval.max(0)).unwrap_or(0);
    let cloexec = (flags & O_CLOEXEC) != 0;
    let status = if (flags & O_NONBLOCK) != 0 { O_RDWR | O_NONBLOCK } else { O_RDWR };
    let kernel = env.kernel_mut();
    let fd = alloc_lowest_fd(&kernel.active_proc()?.fds, 0)?;
    let efd_id = kernel.net.create_eventfd(init_u32, (flags & EFD_SEMAPHORE) != 0);
    let ofd_id = kernel.alloc_ofd(OpenFileKind::EventFd(efd_id), status);
    kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

pub fn sys_epoll_create1(env: &mut dyn SyscallEnv, flags: i32) -> Result<i64, Errno> {
    if (flags & !O_CLOEXEC) != 0 {
        return Err(Errno::Einval);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    let kernel = env.kernel_mut();
    let fd = alloc_lowest_fd(&kernel.active_proc()?.fds, 0)?;
    let ep_id = kernel.net.create_epoll();
    let ofd_id = kernel.alloc_ofd(OpenFileKind::Epoll(ep_id), O_RDWR);
    kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(fd))
}

pub fn sys_epoll_ctl(env: &mut dyn SyscallEnv, epfd: i32, op: i32, fd: i32, event_ptr: u64) -> Result<i64, Errno> {
    if epfd == fd {
        return Err(Errno::Einval);
    }
    let (ep_id, target_ofd_id, target_wq, target_kind) = {
        let k = env.kernel();
        let p = k.active_proc()?;
        let ep_entry = p.fds.get(&epfd).ok_or(Errno::Ebadf)?;
        let ep_ofd = k.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf)?;
        let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
            return Err(Errno::Einval);
        };
        let t_entry = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
        let t_ofd = k.open_files.get(&t_entry.ofd_id).ok_or(Errno::Ebadf)?;
        if matches!(t_ofd.kind, OpenFileKind::VfsFile { .. }) {
            return Err(Errno::Eperm);
        }
        (ep_id, t_entry.ofd_id, t_ofd.wq.clone(), t_ofd.kind.clone())
    };

    let key = (fd, target_ofd_id);
    if op == EPOLL_CTL_DEL {
        let ep = env.kernel_mut().net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
        let removed = ep.regs.remove(&key).ok_or(Errno::Enoent)?;
        removed.wait_queue.unsubscribe(ep_id, key);
        return Ok(0);
    }
    if op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD {
        return Err(Errno::Einval);
    }
    let mut raw = [0_u8; EpollEvent::BYTES];
    env.read_into(event_ptr, &mut raw)?;
    let ev = EpollEvent::decode(&raw)?;

    if let OpenFileKind::Socket(sid) = target_kind {
        env.kernel().net.arm_socket_notifiers(sid);
    }
    let ep = env.kernel_mut().net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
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
}

pub fn sys_epoll_pwait(
    env: &mut dyn SyscallEnv,
    epfd: i32,
    events_ptr: u64,
    maxevents: i32,
    timeout_ms_opt: Option<i32>,
    timeout_ts_opt: Option<u64>,
) -> BlockingRet {
    if maxevents <= 0 || maxevents > (1 << 20) {
        return Ok(Err(Errno::Einval));
    }
    let max_usize = usize::try_from(maxevents).unwrap_or(0);
    let ep_id = {
        let k = env.kernel();
        let p = tri!(k.active_proc());
        let ep_entry = tri!(p.fds.get(&epfd).ok_or(Errno::Ebadf));
        let ep_ofd = tri!(k.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf));
        let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
            return Ok(Err(Errno::Einval));
        };
        ep_id
    };

    let deadline = if let Some(ms) = timeout_ms_opt {
        (ms >= 0).then(|| {
            let dur = Duration::from_millis(u64::try_from(ms).unwrap_or(0));
            env.kernel().clock.deadline_after(dur)
        })
    } else if let Some(ts_ptr) = timeout_ts_opt {
        tri!(read_timespec_deadline(env, ts_ptr))
    } else {
        None
    };

    loop {
        if check_and_deliver_signals(env, true, false)? {
            return Ok(Err(Errno::Eintr));
        }
        let ready_state_arc = tri!(
            env.kernel().net.epolls.get(&ep_id).map(|ep| Arc::clone(&ep.ready_state)).ok_or(Errno::Ebadf)
        );
        let batch_keys: Vec<(i32, u64)> = {
            let mut rs = tri!(ready_state_arc.lock().map_err(|_| Errno::Eio));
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

        let mut out_bytes = Vec::new();
        let mut emitted = 0_usize;
        let mut requeue_keys = Vec::new();

        for (idx, &key) in batch_keys.iter().enumerate() {
            if emitted >= max_usize {
                if let Some(rest) = batch_keys.get(idx..) {
                    requeue_keys.extend_from_slice(rest);
                }
                break;
            }
            let live_ev = poll_ofd_events(env.kernel(), key.1);
            if let Some(ep) = env.kernel_mut().net.epolls.get_mut(&ep_id) {
                if let Some(reg) = ep.regs.get_mut(&key) {
                    if reg.disabled {
                        continue;
                    }
                    let rev = live_ev & (reg.events | POLLERR | POLLHUP);
                    if rev != 0 {
                        out_bytes.extend_from_slice(&EpollEvent { events: rev, data: reg.data }.encode());
                        emitted = emitted.saturating_add(1);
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

        if emitted > 0 || deadline.is_some_and(|dl| env.kernel().clock.now_instant() >= dl) {
            if !out_bytes.is_empty() {
                tri!(env.write_bytes(events_ptr, &out_bytes));
            }
            return Ok(Ok(i64::try_from(emitted).unwrap_or(0)));
        }
        env.kernel_mut().set_active_wait(WaitReason::Poll { deadline });
        env.suspend()?;
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::mem::GuestMemory;
    use crate::syscall::TestSyscallEnv;
    use crate::syscall::io::{sys_pipe2, sys_read, sys_write};

    #[test]
    fn eventfd2_counter_and_semaphore_modes_work() {
        let mut env = TestSyscallEnv::new();
        let efd = i32::try_from(sys_eventfd2(&mut env, 2, O_NONBLOCK).unwrap_or(-1)).unwrap_or(-1);
        assert!(efd >= 3);

        assert_eq!(env.write_u64(0x2000, 5), Ok(()));
        assert_eq!(sys_write(&mut env, efd, 0x2000, 8), Ok(Ok(8)));
        assert_eq!(sys_read(&mut env, efd, 0x2010, 8), Ok(Ok(8)));
        assert_eq!(env.read_u64(0x2010), Ok(7));
        assert_eq!(sys_read(&mut env, efd, 0x2010, 8), Ok(Err(Errno::Eagain)));

        let sem = i32::try_from(sys_eventfd2(&mut env, 2, O_NONBLOCK | EFD_SEMAPHORE).unwrap_or(-1)).unwrap_or(-1);
        assert_eq!(sys_read(&mut env, sem, 0x2010, 8), Ok(Ok(8)));
        assert_eq!(env.read_u64(0x2010), Ok(1));
        assert_eq!(sys_read(&mut env, sem, 0x2010, 8), Ok(Ok(8)));
        assert_eq!(env.read_u64(0x2010), Ok(1));
        assert_eq!(sys_read(&mut env, sem, 0x2010, 8), Ok(Err(Errno::Eagain)));
    }

    #[test]
    fn epoll_supports_level_epollet_and_epolloneshot() {
        let mut env = TestSyscallEnv::new();
        let epfd = i32::try_from(sys_epoll_create1(&mut env, O_CLOEXEC).unwrap_or(-1)).unwrap_or(-1);
        assert_eq!(sys_pipe2(&mut env, 0x2000, O_NONBLOCK), Ok(0));
        let rfd = env.read_i32(0x2000).unwrap_or(-1);
        let wfd = env.read_i32(0x2004).unwrap_or(-1);

        assert_eq!(env.write_bytes(0x2100, b"ping"), Ok(()));
        assert_eq!(sys_write(&mut env, wfd, 0x2100, 4), Ok(Ok(4)));
        assert_eq!(env.write_bytes(0x2200, &EpollEvent { events: POLLIN | EPOLLET, data: 0xaa }.encode()), Ok(()));
        assert_eq!(sys_epoll_ctl(&mut env, epfd, EPOLL_CTL_ADD, rfd, 0x2200), Ok(0));

        assert_eq!(sys_epoll_pwait(&mut env, epfd, 0x2300, 4, Some(0), None), Ok(Ok(1)));
        let mut out_raw = [0_u8; EpollEvent::BYTES];
        assert_eq!(env.read_into(0x2300, &mut out_raw), Ok(()));
        assert_eq!(EpollEvent::decode(&out_raw).map(|e| e.data), Ok(0xaa));
        assert_eq!(sys_epoll_pwait(&mut env, epfd, 0x2300, 4, Some(0), None), Ok(Ok(0)));
        assert_eq!(sys_write(&mut env, wfd, 0x2100, 4), Ok(Ok(4)));
        assert_eq!(sys_epoll_pwait(&mut env, epfd, 0x2300, 4, Some(0), None), Ok(Ok(1)));

        assert_eq!(env.write_bytes(0x2200, &EpollEvent { events: POLLIN | EPOLLONESHOT, data: 0xbb }.encode()), Ok(()));
        assert_eq!(sys_epoll_ctl(&mut env, epfd, EPOLL_CTL_MOD, rfd, 0x2200), Ok(0));
        assert_eq!(sys_epoll_pwait(&mut env, epfd, 0x2300, 4, Some(0), None), Ok(Ok(1)));
        assert_eq!(sys_write(&mut env, wfd, 0x2100, 4), Ok(Ok(4)));
        assert_eq!(sys_epoll_pwait(&mut env, epfd, 0x2300, 4, Some(0), None), Ok(Ok(0)));
        assert_eq!(sys_epoll_ctl(&mut env, epfd, EPOLL_CTL_MOD, rfd, 0x2200), Ok(0));
        assert_eq!(sys_epoll_pwait(&mut env, epfd, 0x2300, 4, Some(0), None), Ok(Ok(1)));
        assert_eq!(sys_epoll_ctl(&mut env, epfd, EPOLL_CTL_DEL, rfd, 0), Ok(0));
    }

    #[test]
    fn ppoll_and_pselect6_honor_fake_clock_deadlines_and_readiness() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_pipe2(&mut env, 0x2000, O_NONBLOCK), Ok(0));
        let rfd = env.read_i32(0x2000).unwrap_or(-1);
        let wfd = env.read_i32(0x2004).unwrap_or(-1);

        assert_eq!(env.write_bytes(0x3000, &PollFd { fd: rfd, events: 1, revents: 0 }.encode()), Ok(()));
        assert_eq!(env.write_bytes(0x3020, &Timespec { secs: 0, nsecs: 25_000_000 }.encode()), Ok(()));

        let clk = Arc::clone(&env.fake_clock);
        env.set_on_suspend(move |kernel, _mem| {
            clk.advance(Duration::from_millis(30));
            if let Ok(t) = kernel.active_thread_mut() {
                t.wait_reason = None;
            }
            Ok(())
        });
        assert_eq!(sys_ppoll(&mut env, 0x3000, 1, 0x3020), Ok(Ok(0)));

        assert_eq!(env.write_bytes(0x3100, b"!"), Ok(()));
        assert_eq!(sys_write(&mut env, wfd, 0x3100, 1), Ok(Ok(1)));
        let r_mask = 1_u64.wrapping_shl(u32::try_from(rfd).unwrap_or(0));
        let w_mask = 1_u64.wrapping_shl(u32::try_from(wfd).unwrap_or(0));
        assert_eq!(env.write_u64(0x3200, r_mask), Ok(()));
        assert_eq!(env.write_u64(0x3210, w_mask), Ok(()));
        assert_eq!(sys_pselect6(&mut env, 8, 0x3200, 0x3210, 0, 0), Ok(Ok(2)));
        assert_eq!(env.read_u64(0x3200), Ok(r_mask));
        assert_eq!(env.read_u64(0x3210), Ok(w_mask));
    }
}
