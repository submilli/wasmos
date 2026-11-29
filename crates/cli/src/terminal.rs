//! Host terminal raw-mode RAII guard and window-size queries.

#[cfg(unix)]
use std::io;

#[cfg(unix)]
use rustix::termios::{isatty, tcgetattr, tcgetwinsize, tcsetattr, OptionalActions, Termios};
use wasmos_kernel::tty::WinSize;

/// RAII guard restoring host terminal `Termios` on drop.
#[cfg(unix)]
pub(crate) struct RawTerminalGuard {
    orig: Option<Termios>,
}

#[cfg(unix)]
impl RawTerminalGuard {
    pub(crate) fn enter_if_tty(enable: bool) -> Self {
        if !enable || !isatty(io::stdin()) {
            return Self { orig: None };
        }
        let Ok(orig) = tcgetattr(io::stdin()) else {
            return Self { orig: None };
        };
        let mut raw = orig.clone();
        raw.make_raw();
        if tcsetattr(io::stdin(), OptionalActions::Now, &raw).is_err() {
            return Self { orig: None };
        }
        Self { orig: Some(orig) }
    }

    pub(crate) const fn is_raw(&self) -> bool {
        self.orig.is_some()
    }
}

#[cfg(unix)]
impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(orig) = &self.orig {
            let _ = tcsetattr(io::stdin(), OptionalActions::Now, orig);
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
