//! Readiness-only host TCP socket (`fdnotifier` + direct non-blocking OS buffer I/O)
//! and pluggable [`HostNetProvider`] trait (`TokioHostNet` default).
//!
//! All background Tokio tasks (connect, readiness notifier, listener accept loop) are owned
//! via [`SocketTaskHandle`] in the OS's [`SocketTaskRegistry`] and aborted on socket close
//! or `Os`/`NetSubsystem` drop (`docs/arch-plan.md` M2-05).

use std::io;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::TcpStream;
use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EPOLLRDHUP, EPOLLRDNORM, EPOLLWRNORM, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI, SHUT_RD,
    SHUT_RDWR, SHUT_WR,
};

use crate::event::WaitQueue;

use super::addr::io_err_to_errno;
use super::provider::{
    HostNetProvider, spawn_tcp_notifier, try_io_peek, try_io_read, try_io_write,
};
use super::tasks::{ARM_READ, ARM_WRITE, NotifierArm, SocketTaskHandle, SocketTaskRegistry};

struct HostTcpInner {
    stream: Arc<TcpStream>,
    /// Cloned non-blocking `std::net::TcpStream` handle for safe `peek()`, `shutdown()`,
    /// `take_error()`, and `set_nodelay()` with zero `unsafe` code.
    ctrl: std::net::TcpStream,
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
    wq: WaitQueue,
}

impl Drop for HostTcpSocket {
    fn drop(&mut self) {
        self.close();
    }
}

impl HostTcpSocket {
    pub(super) fn spawn_connect(
        provider: &dyn HostNetProvider,
        target: SocketAddr,
        wq: WaitQueue,
        tasks: &SocketTaskRegistry,
    ) -> Result<Self, Errno> {
        let connect_fut = provider.connect_tcp(target)?;
        let phase = Arc::new(Mutex::new(HostConnectPhase::Connecting {
            task: None,
            pending_arm: 0,
        }));
        let so_error = Arc::new(Mutex::new(None));
        let phase_task = Arc::clone(&phase);
        let err_task = Arc::clone(&so_error);
        let wq_task = wq.clone();
        let tasks_clone = tasks.clone();

        let mut p_guard = phase.lock().map_err(|_| Errno::Eio)?;
        let handle = tasks
            .spawn(async move {
                let res = connect_fut.await;
                let (notify_bits, old_phase) = match res {
                    Ok(tokio_stream) => {
                        let local = tokio_stream.local_addr().unwrap_or_else(|_| {
                            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
                        });
                        let peer = tokio_stream.peer_addr().unwrap_or(target);
                        let Ok(mut p) = phase_task.lock() else {
                            return;
                        };
                        let pending_arm = match &*p {
                            HostConnectPhase::Connecting { pending_arm, .. } => *pending_arm,
                            _ => return,
                        };
                        match build_host_tcp_inner(
                            tokio_stream,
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
            wq,
        })
    }

    pub(super) fn from_accepted(
        tokio_stream: TcpStream,
        local: SocketAddr,
        peer: SocketAddr,
        wq: WaitQueue,
        tasks: &SocketTaskRegistry,
    ) -> Result<Self, Errno> {
        let inner = build_host_tcp_inner(tokio_stream, local, peer, wq.clone(), 0, tasks)?;
        Ok(Self {
            phase: Arc::new(Mutex::new(HostConnectPhase::Connected(inner))),
            so_error: Arc::new(Mutex::new(None)),
            wq,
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
                match try_io_peek(&inner.stream, &inner.ctrl, &mut probe) {
                    Ok(0) => {
                        inner.read_eof.store(true, Ordering::Release);
                        ev |= POLLIN | EPOLLRDHUP;
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c |= POLLIN | EPOLLRDHUP;
                        }
                    }
                    Ok(_) => ev |= POLLIN | EPOLLRDNORM,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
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
            if let Ok(n) = inner.ctrl.peek(&mut buf) {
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
                if let Ok(Some(os_err)) = inner.ctrl.take_error() {
                    return io_err_to_errno(&os_err) as i32;
                }
            }
        }
        0
    }

    /// Direct non-blocking read from the OS kernel socket buffer — zero intermediate copy.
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
                let io_res = if peek {
                    try_io_peek(&inner.stream, &inner.ctrl, &mut buf)
                } else {
                    try_io_read(&inner.stream, &inner.ctrl, &mut buf)
                };
                match io_res {
                    Ok(n) => {
                        buf.truncate(n);
                        if n == 0 {
                            inner.read_eof.store(true, Ordering::Release);
                            if let Ok(mut c) = inner.cached_ready.lock() {
                                *c |= POLLIN | EPOLLRDHUP;
                            }
                        }
                        Ok(Some(buf))
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c &= !(POLLIN | EPOLLRDNORM);
                        }
                        inner.arm.arm(ARM_READ);
                        Ok(None)
                    }
                    Err(e) => Err(io_err_to_errno(&e)),
                }
            }
        }
    }

    /// Direct non-blocking write to the OS kernel socket buffer — zero intermediate copy.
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
                match try_io_write(&inner.stream, &inner.ctrl, data) {
                    Ok(n) => Ok(Some(n)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Ok(mut c) = inner.cached_ready.lock() {
                            *c &= !(POLLOUT | EPOLLWRNORM);
                        }
                        inner.arm.arm(ARM_WRITE);
                        Ok(None)
                    }
                    Err(e) => Err(io_err_to_errno(&e)),
                }
            }
        }
    }

    pub(super) fn shutdown(&self, how: i32) -> Result<(), Errno> {
        let mode = match how {
            SHUT_RD => Shutdown::Read,
            SHUT_WR => Shutdown::Write,
            SHUT_RDWR => Shutdown::Both,
            _ => return Err(Errno::Einval),
        };
        let p = self.phase.lock().map_err(|_| Errno::Eio)?;
        if let HostConnectPhase::Connected(inner) = &*p {
            inner.ctrl.shutdown(mode).map_err(|e| io_err_to_errno(&e))?;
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
                let _ = inner.ctrl.set_nodelay(nodelay);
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
    tokio_stream: TcpStream,
    local: SocketAddr,
    peer: SocketAddr,
    wq: WaitQueue,
    initial_arm: u8,
    tasks: &SocketTaskRegistry,
) -> Result<HostTcpInner, Errno> {
    let std_stream = tokio_stream.into_std().map_err(|e| io_err_to_errno(&e))?;
    let _ = std_stream.set_nodelay(true);
    let ctrl = std_stream.try_clone().map_err(|e| io_err_to_errno(&e))?;
    let stream = Arc::new(TcpStream::from_std(std_stream).map_err(|e| io_err_to_errno(&e))?);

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
        ctrl,
        local,
        peer,
        arm,
        cached_ready,
        read_eof: AtomicBool::new(false),
        _notifier_task: notifier_task,
    })
}
