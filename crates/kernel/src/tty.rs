//! Linux PTY/TTY line discipline (`termios`, `winsize`, canonical + raw input,
//! `ISIG` Ctrl-C / Ctrl-Z / Ctrl-\ signals, and foreground process-group job control).

use std::collections::VecDeque;

use wasmos_abi::Errno;

use crate::signal::{SIGINT, SIGQUIT, SIGTSTP, SIGWINCH};

pub use wasmos_abi::linux::{
    B38400, CREAD, CS8, ECHO, ECHOCTL, ECHOE, ECHOK, ECHOKE, ECHONL, FIONREAD, ICANON, ICRNL,
    IEXTEN, IGNCR, INLCR, ISIG, IUTF8, IXON, NOFLSH, ONLCR, OPOST, TCGETS, TCSETS, TCSETSF,
    TCSETSW, TIOCGPGRP, TIOCGSID, TIOCGWINSZ, TIOCOUTQ, TIOCSCTTY, TIOCSPGRP, TIOCSWINSZ, TOSTOP,
    VEOF, VEOL, VERASE, VINTR, VKILL, VLNEXT, VMIN, VQUIT, VSTART, VSTOP, VSUSP, VTIME, VWERASE,
};

/// Linux kernel `ktermios` state (`TCGETS` / `TCSETS`, 36 bytes).
#[derive(Clone, Debug)]
pub struct Termios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 19],
}

impl Default for Termios {
    fn default() -> Self {
        let mut c_cc = [0_u8; 19];
        c_cc[VINTR] = 3; // ^C
        c_cc[VQUIT] = 28; // ^\
        c_cc[VERASE] = 127; // DEL
        c_cc[VKILL] = 21; // ^U
        c_cc[VEOF] = 4; // ^D
        c_cc[VTIME] = 0;
        c_cc[VMIN] = 1;
        c_cc[VSTART] = 17; // ^Q
        c_cc[VSTOP] = 19; // ^S
        c_cc[VSUSP] = 26; // ^Z
        c_cc[VWERASE] = 23; // ^W
        c_cc[VLNEXT] = 22; // ^V
        Self {
            c_iflag: ICRNL | IXON | IUTF8,
            c_oflag: OPOST | ONLCR,
            c_cflag: B38400 | CS8 | CREAD,
            c_lflag: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            c_line: 0,
            c_cc,
        }
    }
}

impl Termios {
    #[must_use]
    pub fn encode_ktermios(&self) -> [u8; 36] {
        let mut out = [0_u8; 36];
        if let Some(s) = out.get_mut(0..4) {
            s.copy_from_slice(&self.c_iflag.to_le_bytes());
        }
        if let Some(s) = out.get_mut(4..8) {
            s.copy_from_slice(&self.c_oflag.to_le_bytes());
        }
        if let Some(s) = out.get_mut(8..12) {
            s.copy_from_slice(&self.c_cflag.to_le_bytes());
        }
        if let Some(s) = out.get_mut(12..16) {
            s.copy_from_slice(&self.c_lflag.to_le_bytes());
        }
        if let Some(slot) = out.get_mut(16) {
            *slot = self.c_line;
        }
        if let Some(s) = out.get_mut(17..36) {
            s.copy_from_slice(&self.c_cc);
        }
        out
    }

    pub fn decode_ktermios(raw: &[u8]) -> Result<Self, Errno> {
        if raw.len() < 36 {
            return Err(Errno::Efault);
        }
        let read_u32 = |off: usize| -> Result<u32, Errno> {
            let b: [u8; 4] = raw
                .get(off..off.saturating_add(4))
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?;
            Ok(u32::from_le_bytes(b))
        };
        let mut c_cc = [0_u8; 19];
        c_cc.copy_from_slice(raw.get(17..36).ok_or(Errno::Efault)?);
        Ok(Self {
            c_iflag: read_u32(0)?,
            c_oflag: read_u32(4)?,
            c_cflag: read_u32(8)?,
            c_lflag: read_u32(12)?,
            c_line: *raw.get(16).ok_or(Errno::Efault)?,
            c_cc,
        })
    }
}

/// Terminal window dimensions (`TIOCGWINSZ` / `TIOCSWINSZ`, 8 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinSize {
    pub rows: u16,
    pub cols: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            rows: 24,
            cols: 80,
            xpixel: 0,
            ypixel: 0,
        }
    }
}

impl WinSize {
    #[must_use]
    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0_u8; 8];
        if let Some(s) = out.get_mut(0..2) {
            s.copy_from_slice(&self.rows.to_le_bytes());
        }
        if let Some(s) = out.get_mut(2..4) {
            s.copy_from_slice(&self.cols.to_le_bytes());
        }
        if let Some(s) = out.get_mut(4..6) {
            s.copy_from_slice(&self.xpixel.to_le_bytes());
        }
        if let Some(s) = out.get_mut(6..8) {
            s.copy_from_slice(&self.ypixel.to_le_bytes());
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, Errno> {
        let r = u16::from_le_bytes(
            raw.get(0..2)
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?,
        );
        let c = u16::from_le_bytes(
            raw.get(2..4)
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?,
        );
        let xp = u16::from_le_bytes(
            raw.get(4..6)
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?,
        );
        let yp = u16::from_le_bytes(
            raw.get(6..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(Errno::Efault)?,
        );
        Ok(Self {
            rows: r,
            cols: c,
            xpixel: xp,
            ypixel: yp,
        })
    }
}

/// Side-effects produced by feeding host bytes or resizing the TTY.
#[derive(Default)]
pub struct TtyFeedResult {
    /// Echoed bytes to write out to the host terminal immediately.
    pub echo_bytes: Vec<u8>,
    /// Signals `(pgid, signo)` generated by `ISIG` (`^C`, `^Z`, `^\`) or `SIGWINCH`.
    pub pgid_signals: Vec<(i32, u8)>,
}

/// Virtual controlling TTY / PTY state for a VM session.
pub struct Tty {
    pub enabled: bool,
    pub translate_crlf_output: bool,
    pub termios: Termios,
    pub winsize: WinSize,
    pub session_sid: i32,
    pub fg_pgid: i32,
    /// Partially edited line in `ICANON` mode.
    edit_buf: Vec<u8>,
    /// Ready chunks for `SYS_read` (empty `Vec<u8>` item represents `^D` / EOF).
    ready_chunks: VecDeque<Vec<u8>>,
    /// True once host stdin closes permanently.
    pub host_eof: bool,
}

impl Tty {
    #[must_use]
    pub fn new(enabled: bool, translate_crlf_output: bool) -> Self {
        Self {
            enabled,
            translate_crlf_output,
            termios: Termios::default(),
            winsize: WinSize::default(),
            session_sid: 1,
            fg_pgid: 1,
            edit_buf: Vec::new(),
            ready_chunks: VecDeque::new(),
            host_eof: false,
        }
    }

    pub fn set_winsize(&mut self, ws: WinSize) -> Option<(i32, u8)> {
        if self.winsize != ws {
            self.winsize = ws;
            if self.fg_pgid > 0 {
                return Some((self.fg_pgid, SIGWINCH));
            }
        }
        None
    }

    /// Updates `termios` (if `flush_input`, drops unread input; if leaving `ICANON`,
    /// flushes `edit_buf` into `ready_chunks`).
    pub fn apply_termios(&mut self, next: Termios, flush_input: bool) {
        if flush_input {
            self.edit_buf.clear();
            self.ready_chunks.clear();
        } else if (self.termios.c_lflag & ICANON) != 0
            && (next.c_lflag & ICANON) == 0
            && !self.edit_buf.is_empty()
        {
            let pending = std::mem::take(&mut self.edit_buf);
            self.ready_chunks.push_back(pending);
        }
        self.termios = next;
    }

    /// Number of immediately readable bytes (`FIONREAD`).
    #[must_use]
    pub fn readable_len(&self) -> usize {
        self.ready_chunks.iter().map(Vec::len).sum()
    }

    #[must_use]
    pub fn can_read_immediately(&self) -> bool {
        !self.ready_chunks.is_empty() || self.host_eof
    }

    /// Consumes up to `max_len` bytes for `SYS_read`. Returns `None` if the caller
    /// should block waiting for more TTY input.
    pub fn try_read(&mut self, max_len: usize) -> Option<Vec<u8>> {
        if max_len == 0 {
            return Some(Vec::new());
        }
        if let Some(mut front) = self.ready_chunks.pop_front() {
            if front.is_empty() {
                // Explicit EOF (`^D` on empty canonical line).
                return Some(Vec::new());
            }
            if front.len() <= max_len {
                // In raw mode (`!ICANON`), coalesce contiguous non-empty chunks up to `max_len`.
                if (self.termios.c_lflag & ICANON) == 0 {
                    while let Some(peek) = self.ready_chunks.front() {
                        if peek.is_empty() || front.len().saturating_add(peek.len()) > max_len {
                            break;
                        }
                        if let Some(more) = self.ready_chunks.pop_front() {
                            front.extend_from_slice(&more);
                        }
                    }
                }
                return Some(front);
            }
            let tail = front.split_off(max_len);
            self.ready_chunks.push_front(tail);
            return Some(front);
        }
        if self.host_eof {
            if !self.edit_buf.is_empty() {
                let rem = std::mem::take(&mut self.edit_buf);
                if rem.len() <= max_len {
                    return Some(rem);
                }
                let (head, tail) = rem.split_at(max_len);
                let out = head.to_vec();
                self.ready_chunks.push_front(tail.to_vec());
                return Some(out);
            }
            return Some(Vec::new());
        }
        None
    }

    /// Feeds raw bytes from the host terminal (or piped stdin) through the TTY line discipline.
    pub fn feed_input(&mut self, raw: &[u8]) -> TtyFeedResult {
        let mut res = TtyFeedResult::default();
        if !self.enabled {
            if !raw.is_empty() {
                self.ready_chunks.push_back(raw.to_vec());
            }
            return res;
        }

        let isig = (self.termios.c_lflag & ISIG) != 0;
        let icanon = (self.termios.c_lflag & ICANON) != 0;
        let echo = (self.termios.c_lflag & ECHO) != 0;
        let echoe = (self.termios.c_lflag & ECHOE) != 0;
        let echoctl = (self.termios.c_lflag & ECHOCTL) != 0;
        let noflsh = (self.termios.c_lflag & NOFLSH) != 0;

        let vintr = self.termios.c_cc[VINTR];
        let vquit = self.termios.c_cc[VQUIT];
        let vsusp = self.termios.c_cc[VSUSP];
        let verase = self.termios.c_cc[VERASE];
        let vkill = self.termios.c_cc[VKILL];
        let veof = self.termios.c_cc[VEOF];
        let veol = self.termios.c_cc[VEOL];

        let mut raw_accum = Vec::new();

        for &orig_b in raw {
            // 1. Signal characters (`ISIG`)
            if isig {
                let sig_opt = if vintr != 0 && orig_b == vintr {
                    Some((SIGINT, b"^C\r\n".as_slice()))
                } else if vquit != 0 && orig_b == vquit {
                    Some((SIGQUIT, b"^\\\r\n".as_slice()))
                } else if vsusp != 0 && orig_b == vsusp {
                    Some((SIGTSTP, b"^Z\r\n".as_slice()))
                } else {
                    None
                };
                if let Some((sig, caret)) = sig_opt {
                    if echo && echoctl {
                        res.echo_bytes.extend_from_slice(caret);
                    }
                    if !noflsh {
                        self.edit_buf.clear();
                        self.ready_chunks.clear();
                        raw_accum.clear();
                    }
                    if self.fg_pgid > 0 {
                        res.pgid_signals.push((self.fg_pgid, sig));
                    }
                    continue;
                }
            }

            // 2. Input CR/NL translation
            if orig_b == b'\r' && (self.termios.c_iflag & IGNCR) != 0 {
                continue;
            }
            let b = if orig_b == b'\r' && (self.termios.c_iflag & ICRNL) != 0 {
                b'\n'
            } else if orig_b == b'\n' && (self.termios.c_iflag & INLCR) != 0 {
                b'\r'
            } else {
                orig_b
            };

            // 3. Non-canonical (`!ICANON`) mode — deliver straight to reader (`ash` line edit, `vi`, etc.)
            if !icanon {
                if echo {
                    self.push_echo_byte(&mut res.echo_bytes, b, echoctl);
                }
                raw_accum.push(b);
                continue;
            }

            // 4. Canonical (`ICANON`) line editing
            if (verase != 0 && b == verase) || b == 0x08 {
                if pop_utf8_char(&mut self.edit_buf) && echo && echoe {
                    res.echo_bytes.extend_from_slice(b"\x08 \x08");
                }
                continue;
            }
            if vkill != 0 && b == vkill {
                while pop_utf8_char(&mut self.edit_buf) {
                    if echo && echoe {
                        res.echo_bytes.extend_from_slice(b"\x08 \x08");
                    }
                }
                continue;
            }
            if veof != 0 && b == veof {
                // Flush current `edit_buf` (even if empty -> 0-byte EOF read!).
                let flushed = std::mem::take(&mut self.edit_buf);
                self.ready_chunks.push_back(flushed);
                continue;
            }

            self.edit_buf.push(b);
            if echo {
                self.push_echo_byte(&mut res.echo_bytes, b, echoctl);
            } else if b == b'\n' && (self.termios.c_lflag & ECHONL) != 0 {
                res.echo_bytes.extend_from_slice(b"\r\n");
            }

            if b == b'\n' || (veol != 0 && b == veol) {
                let line = std::mem::take(&mut self.edit_buf);
                self.ready_chunks.push_back(line);
            }
        }

        if !raw_accum.is_empty() {
            self.ready_chunks.push_back(raw_accum);
        }
        res
    }

    fn push_echo_byte(&self, out: &mut Vec<u8>, b: u8, echoctl: bool) {
        if b == b'\n' {
            if self.translate_crlf_output
                && (self.termios.c_oflag & OPOST) != 0
                && (self.termios.c_oflag & ONLCR) != 0
            {
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(b'\n');
            }
        } else if echoctl && b < 0x20 && b != b'\t' {
            out.push(b'^');
            out.push(b.saturating_add(b'@'));
        } else {
            out.push(b);
        }
    }

    /// Formats guest output written to the TTY (`OPOST` / `ONLCR` `\n` -> `\r\n` when attached to raw host TTY).
    #[must_use]
    pub fn format_output(&self, bytes: &[u8]) -> Vec<u8> {
        if !self.enabled
            || !self.translate_crlf_output
            || (self.termios.c_oflag & OPOST) == 0
            || (self.termios.c_oflag & ONLCR) == 0
        {
            return bytes.to_vec();
        }
        let mut out = Vec::with_capacity(bytes.len().saturating_add(16));
        for &b in bytes {
            if b == b'\n' {
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(b);
            }
        }
        out
    }
}

fn pop_utf8_char(buf: &mut Vec<u8>) -> bool {
    let Some(mut last) = buf.pop() else {
        return false;
    };
    // Pop UTF-8 continuation bytes (`0b10xx_xxxx`).
    while (last & 0b1100_0000) == 0b1000_0000 {
        let Some(prev) = buf.pop() else {
            break;
        };
        last = prev;
    }
    true
}
