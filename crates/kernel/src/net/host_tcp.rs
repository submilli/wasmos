//! A guest TCP socket that is a socket of the host: a [`HostTcpStream`] the OS's
//! [`HostNet`] connected or accepted, read and written without waiting, with a task that
//! reports its readiness.
//!
//! All background tasks (connect, readiness notifier) are owned via [`SocketTaskHandle`] in
//! the OS's [`SocketTaskRegistry`] and aborted on socket close or `Os`/`NetSubsystem` drop
//! (`docs/arch-plan.md` M2-05). The socket is charged to the OS's budget for as long as it
//! exists (`host_notify::HOST_SOCKET_CHARGE`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, SHUT_RD,
    SHUT_RDWR, SHUT_WR,
};

use crate::budget::BudgetGuard;
use crate::event::WaitQueue;

use super::host_net::{HostNet, HostTcpStream};
use super::host_notify::spawn_tcp_notifier;
use super::tasks::{ARM_READ, ARM_WRITE, NotifierArm, SocketTaskHandle, SocketTaskRegistry};

struct HostTcpInner {
    stream: Arc<dyn HostTcpStream>,
    local: SocketAddr,
    peer: SocketAddr,
    arm: Arc<NotifierArm>,
    cached_ready: Arc<Mutex<u32>>,
    read_eof: AtomicBool,
    _notifier_task: SocketTaskHandle,
}

enum HostConnectPhase {
    Connecting {
        task: Option<SocketTaskHandle>,
        pending_arm: u8,
    },
    Connected(HostTcpInner),
    Failed(Errno),
    Closed,
}

pub(super) struct HostTcpSocket {
    phase: Arc<Mutex<HostConnectPhase>>,
    so_error: Arc<Mutex<Option<Errno>>>,
    linger_zero: Arc<AtomicBool>,
    wq: WaitQueue,
    _charge: BudgetGuard,
}

impl Drop for HostTcpSocket {
    fn drop(&mut self) {
        self.close();
    }
}

impl HostTcpSocket {
    pub(super) fn spawn_connect(
        provider: &dyn HostNet,
        target: SocketAddr,
        wq: WaitQueue,
        tasks: &SocketTaskRegistry,
        charge: BudgetGuard,
        linger_zero: bool,
    ) -> Result<Self, Errno> {
        let connect_fut = provider.connect_tcp(target)?;
        let phase = Arc::new(Mutex::new(HostConnectPhase::Connecting {
            task: None,
            pending_arm: 0,
        }));
        let so_error = Arc::new(Mutex::new(None));
        let linger_zero = Arc::new(AtomicBool::new(linger_zero));
        let phase_task = Arc::clone(&phase);
        let err_task = Arc::clone(&so_error);
        let linger_task = Arc::clone(&linger_zero);
        let wq_task = wq.clone();
        let tasks_clone = tasks.clone();

        let mut p_guard = phase.lock().map_err(|_| Errno::Eio)?;
        let handle = tasks
            .spawn(async move {
                let res = connect_fut.await;
                let (notify_bits, old_phase) = match res {
                    Ok(stream) => {
                        let local = stream.local_addr().unwrap_or_else(|| {
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                        });
                        let peer = stream.peer_addr().unwrap_or(target);
                        let Ok(mut p) = phase_task.lock() else {
                            return;
                        };
                        let pending_arm = match &*p {
                            HostConnectPhase::Connecting { pending_arm, .. } => *pending_arm,
                            _ => return,
                        };
                        if linger_task.load(Ordering::Acquire) {
                            stream.set_linger_zero(true);
                        }
                        match build_host_tcp_inner(
                            stream,
                            local,
                            peer,
                            wq_task.clone(),
                            pending_arm & ARM_READ,
                            &tasks_clone,
                        ) {
                            Ok(inner) => {
                                let old =
                                    std::mem::replace(&mut *p, HostConnectPhase::Connected(inner));
                                (POLLOUT | EPOLLWRNORM, old)
                            }
                            Err(errno) => {
                                let old =
                                    std::mem::replace(&mut *p, HostConnectPhase::Failed(errno));
                                if let Ok(mut e) = err_task.lock() {
                                    *e = Some(errno);
                                }
                                (POLLIN | POLLOUT | POLLERR | POLLHUP, old)
                            }
                        }
                    }
                    Err(errno) => {
                        let Ok(mut p) = phase_task.lock() else {
                            return;
                        };
                        if !matches!(*p, HostConnectPhase::Connecting { .. }) {
                            return;
                        }
                        let old = std::mem::replace(&mut *p, HostConnectPhase::Failed(errno));
                        if let Ok(mut e) = err_task.lock() {
                            *e = Some(errno);
                        }
                        (POLLIN | POLLOUT | POLLERR | POLLHUP, old)
                    }
                };
                if let HostConnectPhase::Connecting { task: Some(h), .. } = old_phase {
                    h.finish_self();
                }
                wq_task.notify(notify_bits);
            })
            .ok_or(Errno::Eio)?;
        if let HostConnectPhase::Connecting { task, .. } = &mut *p_guard {
            *task = Some(handle);
        }
        drop(p_guard);

        Ok(Self {
            phase,
            so_error,
            linger_zero,
            wq,
            _charge: charge,
        })
    }

    pub(super) fn from_accepted(
        stream: Arc<dyn HostTcpStream>,
        local: SocketAddr,
        peer: SocketAddr,
        wq: WaitQueue,
        tasks: &SocketTaskRegistry,
        charge: BudgetGuard,
    ) -> Result<Self, Errno> {
        let inner = build_host_tcp_inner(stream, local, peer, wq.clone(), 0, tasks)?;
        Ok(Self {
            phase: Arc::new(Mutex::new(HostConnectPhase::Connected(inner))),
            so_error: Arc::new(Mutex::new(None)),
            linger_zero: Arc::new(AtomicBool::new(false)),
            wq,
            _charge: charge,
        })
    }

    pub(super) fn poll_connect(&self) -> Result<bool, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connecting { .. } => Ok(false),
            HostConnectPhase::Connected(_) => Ok(true),
            HostConnectPhase::Failed(errno) => {
                let code = *errno;
                drop(p);
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(code)
            }
            HostConnectPhase::Closed => Err(Errno::Ebadf),
        }
    }

    pub(super) fn local_addr(&self) -> Option<SocketAddr> {
        let p = self.phase.lock().ok()?;
        match &*p {
            HostConnectPhase::Connected(inner) => Some(inner.local),
            _ => None,
        }
    }

    pub(super) fn peer_addr(&self) -> Result<SocketAddr, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connected(inner) => Ok(inner.peer),
            _ => Err(Errno::Enotconn),
        }
    }

    /// Arms only the host readiness directions requested by `mask` that are not already satisfied.
    pub(super) fn arm_interest(&self, mask: u32) {
        let want_read =
            (mask & (POLLIN | EPOLLRDNORM | EPOLLRDHUP | POLLPRI)) != 0 || mask == 0;
        let want_write = (mask & (POLLOUT | EPOLLWRNORM)) != 0;
        if let Ok(mut p) = self.phase.lock() {
            match &mut *p {
                HostConnectPhase::Connecting { pending_arm, .. } => {
                    if want_read {
                        *pending_arm |= ARM_READ;
                    }
                    if want_write {
                        *pending_arm |= ARM_WRITE;
                    }
                }
                HostConnectPhase::Connected(inner) => {
                    let mut bits = 0_u8;
                    if want_read && !inner.read_eof.load(Ordering::Acquire) {
                        bits |= ARM_READ;
                    }
                    if want_write {
                        let writable = inner
                            .cached_ready
                            .lock()
                            .is_ok_and(|c| (*c & POLLOUT) != 0);
                        if !writable {
                            bits |= ARM_WRITE;
                        }
                    }
                    if bits != 0 {
                        inner.arm.arm(bits);
                    }
                }
                HostConnectPhase::Failed(_) | HostConnectPhase::Closed => {}
            }
        }
    }

    pub(super) fn poll_events(&self) -> u32 {
        let Ok(p) = self.phase.lock() else {
            return POLLERR;
        };
        match &*p {
            HostConnectPhase::Connecting { .. } => 0,
            HostConnectPhase::Failed(_) => POLLIN | POLLOUT | POLLERR | POLLHUP,
            HostConnectPhase::Closed => POLLHUP,
            HostConnectPhase::Connected(inner) => {
                let mut probe = [0_u8; 1];
                let mut ev = inner.cached_ready.lock().map_or(POLLOUT, |c| *c);
                match inner.stream.try_read(&mut probe, true) {
                    Ok(0) => {
                        inner.read_eof.store(true, Ordering::Release);
                        ev |= POLLIN | EPOLLRDHUP;
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c |= POLLIN | EPOLLRDHUP;
                        }
                    }
                    Ok(_) => ev |= POLLIN | EPOLLRDNORM,
                    Err(Errno::Eagain) => {
                        ev &= !(POLLIN | EPOLLRDNORM);
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c &= !(POLLIN | EPOLLRDNORM);
                        }
                    }
                    Err(_) => {
                        inner.read_eof.store(true, Ordering::Release);
                        ev |= POLLIN | POLLERR | POLLHUP;
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c |= POLLIN | POLLERR | POLLHUP;
                        }
                    }
                }
                if self.so_error.lock().is_ok_and(|e| e.is_some()) {
                    ev |= POLLERR;
                }
                ev
            }
        }
    }

    pub(super) fn readable_len(&self) -> usize {
        let Ok(p) = self.phase.lock() else {
            return 0;
        };
        if let HostConnectPhase::Connected(inner) = &*p {
            let mut buf = [0_u8; 8192];
            if let Ok(n) = inner.stream.try_read(&mut buf, true) {
                return n;
            }
        }
        0
    }

    pub(super) fn take_so_error(&self) -> i32 {
        if let Ok(mut e) = self.so_error.lock() {
            if let Some(errno) = e.take() {
                return errno as i32;
            }
        }
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                if let Some(errno) = inner.stream.take_error() {
                    return errno as i32;
                }
            }
        }
        0
    }

    /// Reads from the host socket's buffer without waiting, at most 64 KiB a call.
    pub(super) fn try_read(&self, max_len: usize, peek: bool) -> Result<Option<Vec<u8>>, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connecting { .. } => Err(Errno::Eagain),
            HostConnectPhase::Closed => Err(Errno::Ebadf),
            HostConnectPhase::Failed(errno) => {
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(*errno)
            }
            HostConnectPhase::Connected(inner) => {
                let mut buf = vec![0_u8; max_len.min(65_536)];
                let buf_cap = buf.len();
                match inner.stream.try_read(&mut buf, peek) {
                    Ok(n) => {
                        buf.truncate(n);
                        if n == 0 {
                            inner.read_eof.store(true, Ordering::Release);
                            if let Ok(mut c) = inner.cached_ready.lock() {
                                *c |= POLLIN | EPOLLRDHUP;
                            }
                        } else if !peek
                            && self
                                .wq
                                .has_epoll_interest(POLLIN | EPOLLRDNORM | EPOLLRDHUP | POLLPRI)
                        {
                            let mut probe = [0_u8; 1];
                            match inner.stream.try_read(&mut probe, true) {
                                Ok(0) => {
                                    inner.read_eof.store(true, Ordering::Release);
                                    if let Ok(mut c) = inner.cached_ready.lock() {
                                        *c |= POLLIN | EPOLLRDHUP;
                                    }
                                    self.wq.notify(POLLIN | EPOLLRDHUP);
                                }
                                Ok(_) => {
                                    if n < buf_cap {
                                        self.wq.notify(POLLIN | EPOLLRDNORM);
                                    }
                                }
                                Err(Errno::Eagain) => {
                                    if let Ok(mut c) = inner.cached_ready.lock() {
                                        *c &= !(POLLIN | EPOLLRDNORM);
                                    }
                                    inner.arm.arm(ARM_READ);
                                }
                                Err(_) => {
                                    inner.read_eof.store(true, Ordering::Release);
                                    if let Ok(mut c) = inner.cached_ready.lock() {
                                        *c |= POLLIN | POLLERR | POLLHUP;
                                    }
                                    self.wq.notify(POLLIN | POLLERR | POLLHUP);
                                }
                            }
                        }
                        Ok(Some(buf))
                    }
                    Err(Errno::Eagain) => {
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c &= !(POLLIN | EPOLLRDNORM);
                        }
                        inner.arm.arm(ARM_READ);
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    /// Writes to the host socket's buffer without waiting.
    pub(super) fn try_write(&self, data: &[u8]) -> Result<Option<usize>, Errno> {
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        match &*p {
            HostConnectPhase::Connecting { .. } => Ok(None),
            HostConnectPhase::Closed => Err(Errno::Ebadf),
            HostConnectPhase::Failed(errno) => {
                if let Ok(mut e) = self.so_error.lock() {
                    *e = None;
                }
                Err(*errno)
            }
            HostConnectPhase::Connected(inner) => {
                match inner.stream.try_write(data) {
                    Ok(n) => Ok(Some(n)),
                    Err(Errno::Eagain) => {
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c &= !(POLLOUT | EPOLLWRNORM);
                        }
                        inner.arm.arm(ARM_WRITE);
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    pub(super) fn shutdown(&self, how: i32) -> Result<(), Errno> {
        let (read, write) = match how {
            SHUT_RD => (true, false),
            SHUT_WR => (false, true),
            SHUT_RDWR => (true, true),
            _ => return Err(Errno::Einval),
        };
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        if let HostConnectPhase::Connected(inner) = &*p {
            inner.stream.shutdown(read, write)?;
            if matches!(how, SHUT_RD | SHUT_RDWR) {
                inner.read_eof.store(true, Ordering::Release);
                if let Ok(mut c) = inner.cached_ready.lock() {
                    *c |= POLLIN | EPOLLRDHUP;
                }
            }
            self.wq.notify(POLLIN | EPOLLRDHUP);
            return Ok(());
        }
        Err(Errno::Enotconn)
    }

    pub(super) fn set_nodelay(&self, nodelay: bool) {
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                inner.stream.set_nodelay(nodelay);
            }
        }
    }

    pub(super) fn set_linger_zero(&self, abort: bool) {
        self.linger_zero.store(abort, Ordering::Release);
        if let Ok(p) = self.phase.lock() {
            if let HostConnectPhase::Connected(inner) = &*p {
                inner.stream.set_linger_zero(abort);
            }
        }
    }

    pub(super) fn close(&self) {
        let old = self
            .phase
            .lock()
            .ok()
            .map(|mut p| std::mem::replace(&mut *p, HostConnectPhase::Closed));
        drop(old);
    }
}

fn build_host_tcp_inner(
    stream: Arc<dyn HostTcpStream>,
    local: SocketAddr,
    peer: SocketAddr,
    wq: WaitQueue,
    initial_arm: u8,
    tasks: &SocketTaskRegistry,
) -> Result<HostTcpInner, Errno> {
    stream.set_nodelay(true);

    let arm = Arc::new(NotifierArm::new(initial_arm));
    let cached_ready = Arc::new(Mutex::new(POLLOUT | EPOLLWRNORM));
    let notifier_task = spawn_tcp_notifier(
        Arc::clone(&stream),
        Arc::clone(&arm),
        Arc::clone(&cached_ready),
        wq,
        tasks,
    )?;

    Ok(HostTcpInner {
        stream,
        local,
        peer,
        arm,
        cached_ready,
        read_eof: AtomicBool::new(false),
        _notifier_task: notifier_task,
    })
}
