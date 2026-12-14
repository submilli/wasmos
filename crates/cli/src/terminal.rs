//! Host terminal raw-mode RAII guard, emergency restoration, and window-size queries.

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::sync::{Mutex, OnceLock, PoisonError};

#[cfg(unix)]
use rustix::termios::{isatty, tcgetattr, tcgetwinsize, tcsetattr, OptionalActions, Termios};
use wasmos_kernel::tty::WinSize;

#[cfg(unix)]
static SAVED_TERMIOS: OnceLock<Mutex<Option<Termios>>> = OnceLock::new();

#[cfg(unix)]
fn saved_termios_slot() -> &'static Mutex<Option<Termios>> {
    SAVED_TERMIOS.get_or_init(|| Mutex::new(None))
}

/// Restores the host terminal to its saved `Termios` state if raw mode is currently active.
/// Safe to call idempotently from both [`RawTerminalGuard::drop`] and signal-exit paths before
/// `std::process::exit`.
#[cfg(unix)]
pub(crate) fn restore_host_terminal() {
    let saved = saved_termios_slot()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(orig) = saved {
        let _ = tcsetattr(io::stdin(), OptionalActions::Now, &orig);
    }
}

#[cfg(not(unix))]
pub(crate) fn restore_host_terminal() {}

/// RAII guard restoring host terminal `Termios` on drop.
#[cfg(unix)]
pub(crate) struct RawTerminalGuard {
    active: bool,
}

#[cfg(unix)]
impl RawTerminalGuard {
    pub(crate) fn enter_if_tty(enable: bool) -> Self {
        if !enable || !isatty(io::stdin()) {
            return Self { active: false };
        }
        let Ok(orig) = tcgetattr(io::stdin()) else {
            return Self { active: false };
        };
        let mut raw = orig.clone();
        raw.make_raw();
        if tcsetattr(io::stdin(), OptionalActions::Now, &raw).is_err() {
            return Self { active: false };
        }
        *saved_termios_slot()
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(orig);
        Self { active: true }
    }

    pub(crate) const fn is_raw(&self) -> bool {
        self.active
    }
}

#[cfg(unix)]
impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if self.active {
            restore_host_terminal();
        }
    }
}

#[cfg(not(unix))]
pub(crate) struct RawTerminalGuard;

#[cfg(not(unix))]
impl RawTerminalGuard {
    pub(crate) const fn enter_if_tty(_enable: bool) -> Self {
        Self
    }

    pub(crate) const fn is_raw(&self) -> bool {
        false
    }
}

#[cfg(unix)]
pub(crate) fn query_host_winsize() -> WinSize {
    if let Ok(ws) = tcgetwinsize(io::stdout()) {
        if ws.ws_row > 0 && ws.ws_col > 0 {
            return WinSize {
                rows: ws.ws_row,
                cols: ws.ws_col,
                xpixel: ws.ws_xpixel,
                ypixel: ws.ws_ypixel,
            };
        }
    }
    WinSize::default()
}

#[cfg(not(unix))]
pub(crate) fn query_host_winsize() -> WinSize {
    WinSize::default()
}

/// A guest descriptor of a bind-mounted file holds a descriptor of the host
/// (`docs/arch.md` §12.5), so the host's soft limit on open files (256 on macOS, 1024 on most
/// Linux systems) would be a limit on the guest. Raises it as far as the hard limit allows.
#[cfg(unix)]
pub(crate) fn raise_descriptor_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let now = getrlimit(Resource::Nofile);
    // Some hosts refuse a soft limit above a ceiling of their own while reporting no hard one.
    for want in [1_u64 << 16, 10_240] {
        let target = now.maximum.map_or(want, |max| max.min(want));
        if now.current.is_none_or(|current| current >= target) {
            return;
        }
        let raised = Rlimit { current: Some(target), maximum: now.maximum };
        if setrlimit(Resource::Nofile, raised).is_ok() {
            return;
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn raise_descriptor_limit() {}
