#![allow(clippy::panic)]

use wasmos_abi::Errno;

use super::{
    ECHO, ECHOCTL, ICANON, ICRNL, ISIG, NOFLSH, ONLCR, OPOST, Termios, Tty, VEOF, VERASE, VINTR,
    VKILL, VLNEXT, VQUIT, VSUSP, VWERASE, WinSize,
};
use crate::signal::{SIGINT, SIGQUIT, SIGTSTP, SIGWINCH};

#[test]
fn termios_encode_decode_roundtrip_and_short_buffer_efault() {
    let def = Termios::default();
    assert_eq!(def.c_cc.get(VINTR).copied(), Some(3));
    assert_eq!(def.c_cc.get(VQUIT).copied(), Some(28));
    assert_eq!(def.c_cc.get(VERASE).copied(), Some(127));
    assert_eq!(def.c_cc.get(VKILL).copied(), Some(21));
    assert_eq!(def.c_cc.get(VEOF).copied(), Some(4));
    assert_eq!(def.c_cc.get(VSUSP).copied(), Some(26));
    assert_eq!(def.c_cc.get(VWERASE).copied(), Some(23));
    assert_eq!(def.c_cc.get(VLNEXT).copied(), Some(22));

    let mut custom_cc = [0_u8; 19];
    for (idx, slot) in custom_cc.iter_mut().enumerate() {
        *slot = u8::try_from(idx.saturating_add(10)).unwrap_or(0);
    }
    let orig = Termios {
        c_iflag: 0x1122_3344,
        c_oflag: 0x5566_7788,
        c_cflag: 0x99aa_bbcc,
        c_lflag: 0xddee_ff01,
        c_line: 7,
        c_cc: custom_cc,
    };

    let raw = orig.encode_ktermios();
    assert_eq!(raw.len(), 36);

    let decoded_res = Termios::decode_ktermios(&raw);
    assert!(decoded_res.is_ok());
    let Ok(decoded) = decoded_res else { return };
    assert_eq!(decoded.c_iflag, orig.c_iflag);
    assert_eq!(decoded.c_oflag, orig.c_oflag);
    assert_eq!(decoded.c_cflag, orig.c_cflag);
    assert_eq!(decoded.c_lflag, orig.c_lflag);
    assert_eq!(decoded.c_line, orig.c_line);
    assert_eq!(decoded.c_cc, orig.c_cc);

    // Trailing bytes past 36 are ignored.
    let mut padded = raw.to_vec();
    padded.extend_from_slice(&[0xff, 0xee]);
    assert!(Termios::decode_ktermios(&padded).is_ok());

    // Short buffers must fail with EFAULT.
    assert_eq!(Termios::decode_ktermios(&[]).map(|_| ()), Err(Errno::Efault));
    if let Some(short) = raw.get(..35) {
        assert_eq!(
            Termios::decode_ktermios(short).map(|_| ()),
            Err(Errno::Efault)
        );
    }
}

#[test]
fn winsize_encode_decode_and_sigwinch_notification() {
    let def = WinSize::default();
    assert_eq!(def.rows, 24);
    assert_eq!(def.cols, 80);
    assert_eq!(WinSize::decode(&def.encode()), Ok(def));

    let custom = WinSize {
        rows: 52,
        cols: 160,
        xpixel: 1280,
        ypixel: 832,
    };
    let encoded = custom.encode();
    assert_eq!(encoded.len(), 8);
    assert_eq!(WinSize::decode(&encoded), Ok(custom));

    assert_eq!(WinSize::decode(&[]), Err(Errno::Efault));
    if let Some(short) = encoded.get(..7) {
        assert_eq!(WinSize::decode(short), Err(Errno::Efault));
    }

    let mut tty = Tty::new(true, true);
    tty.fg_pgid = 314;
    assert_eq!(tty.set_winsize(custom), Some((314, SIGWINCH)));
    assert_eq!(tty.winsize, custom);
    // Unchanged dimensions do not re-emit SIGWINCH.
    assert_eq!(tty.set_winsize(custom), None);
}

#[test]
fn canonical_mode_line_buffering_editing_control_chars_and_eof() {
    let mut tty = Tty::new(true, true);
    assert!((tty.termios.c_lflag & (ICANON | ECHO | ECHOCTL)) == (ICANON | ECHO | ECHOCTL));
    assert!((tty.termios.c_iflag & ICRNL) != 0);

    // Partial line without newline stays buffered in canonical edit buffer.
    let feed1 = tty.feed_input(b"hel");
    assert_eq!(feed1.echo_bytes, b"hel");
    assert!(!tty.can_read_immediately());
    assert_eq!(tty.readable_len(), 0);
    assert_eq!(tty.try_read(64), None);

    // CR maps to NL via ICRNL, echoes CRLF, and releases the line to readers.
    let feed2 = tty.feed_input(b"lo\r");
    assert_eq!(feed2.echo_bytes, b"lo\r\n");
    assert!(tty.can_read_immediately());
    assert_eq!(tty.readable_len(), 6);
    assert_eq!(tty.try_read(64), Some(b"hello\n".to_vec()));
    assert_eq!(tty.try_read(64), None);

    // VERASE (127 DEL and 0x08 BS) erases ASCII and multi-byte UTF-8 codepoints;
    // backspace on an empty buffer is a no-op without rubout echo.
    let empty_bs = tty.feed_input(&[127]);
    assert!(empty_bs.echo_bytes.is_empty());

    let mut utf8_edit = Vec::new();
    utf8_edit.extend_from_slice("abé".as_bytes());
    utf8_edit.push(127); // pops multi-byte 'é'
    utf8_edit.push(0x08); // pops 'b'
    utf8_edit.extend_from_slice(b"z\n");
    let feed_bs = tty.feed_input(&utf8_edit);
    assert_eq!(feed_bs.echo_bytes, "abé\x08 \x08\x08 \x08z\r\n".as_bytes());
    assert_eq!(tty.try_read(64), Some(b"az\n".to_vec()));

    // VKILL (^U = 21) erases the entire current canonical line.
    let feed_kill = tty.feed_input(b"wrong\x15right\n");
    assert_eq!(
        feed_kill.echo_bytes,
        b"wrong\x08 \x08\x08 \x08\x08 \x08\x08 \x08\x08 \x08right\r\n"
    );
    assert_eq!(tty.try_read(64), Some(b"right\n".to_vec()));

    // VWERASE (^W = 23) and VLNEXT (^V = 22) c_cc control characters echo as ^W / ^V
    // under ECHOCTL and pass through into the canonical buffer.
    let feed_wv = tty.feed_input(b"x\x17\x16\n");
    assert_eq!(feed_wv.echo_bytes, b"x^W^V\r\n");
    assert_eq!(tty.try_read(64), Some(b"x\x17\x16\n".to_vec()));

    // VEOF (^D = 4) on a non-empty buffer flushes immediately without trailing newline.
    let feed_eof_mid = tty.feed_input(b"part\x04");
    assert_eq!(feed_eof_mid.echo_bytes, b"part");
    assert!(tty.can_read_immediately());
    assert_eq!(tty.try_read(64), Some(b"part".to_vec()));
    assert_eq!(tty.try_read(64), None);

    // VEOF (^D = 4) on an empty buffer produces a 0-byte EOF read once.
    let feed_eof_empty = tty.feed_input(b"\x04");
    assert!(feed_eof_empty.echo_bytes.is_empty());
    assert!(tty.can_read_immediately());
    assert_eq!(tty.readable_len(), 0);
    assert_eq!(tty.try_read(64), Some(Vec::new()));
    assert!(!tty.can_read_immediately());
    assert_eq!(tty.try_read(64), None);
}

#[test]
fn raw_mode_delivers_immediately_and_flushes_pending_canonical_bytes() {
    let mut tty = Tty::new(true, true);
    let _ = tty.feed_input(b"pend");
    assert!(!tty.can_read_immediately());

    // Leaving ICANON without flush_input promotes pending canonical bytes to readable.
    let mut raw_termios = tty.termios;
    raw_termios.c_lflag &= !(ICANON | ECHO);
    tty.apply_termios(raw_termios, false);
    assert!(tty.can_read_immediately());

    // Subsequent non-canonical bytes are immediately readable and coalesced on read.
    let feed = tty.feed_input(b"xy");
    assert!(feed.echo_bytes.is_empty());
    assert_eq!(tty.readable_len(), 6);
    assert_eq!(tty.try_read(4), Some(b"pend".to_vec()));
    assert_eq!(tty.try_read(4), Some(b"xy".to_vec()));
    assert_eq!(tty.try_read(4), None);

    // apply_termios with flush_input = true discards unread input.
    let _ = tty.feed_input(b"discard");
    assert_eq!(tty.readable_len(), 7);
    let next = tty.termios;
    tty.apply_termios(next, true);
    assert_eq!(tty.readable_len(), 0);
    assert_eq!(tty.try_read(16), None);
}

#[test]
fn isig_generates_sigint_sigquit_sigtstp_and_flushes_unless_noflsh() {
    let mut tty = Tty::new(true, true);
    tty.fg_pgid = 77;

    // ^C (0x03) flushes buffered input and signals SIGINT to foreground pgid.
    let _ = tty.feed_input(b"uncommitted");
    let res_int = tty.feed_input(&[3]);
    assert_eq!(res_int.pgid_signals, vec![(77, SIGINT)]);
    assert_eq!(res_int.echo_bytes, b"^C\r\n");
    let _ = tty.feed_input(b"\n");
    assert_eq!(tty.try_read(64), Some(b"\n".to_vec()));

    // ^\ (0x1c) emits SIGQUIT.
    let res_quit = tty.feed_input(&[28]);
    assert_eq!(res_quit.pgid_signals, vec![(77, SIGQUIT)]);
    assert_eq!(res_quit.echo_bytes, b"^\\\r\n");

    // ^Z (0x1a) emits SIGTSTP.
    let res_tstp = tty.feed_input(&[26]);
    assert_eq!(res_tstp.pgid_signals, vec![(77, SIGTSTP)]);
    assert_eq!(res_tstp.echo_bytes, b"^Z\r\n");

    // With NOFLSH set, signal generation preserves previously queued input.
    tty.termios.c_lflag |= NOFLSH;
    let _ = tty.feed_input(b"keep\n");
    let res_noflsh = tty.feed_input(&[3]);
    assert_eq!(res_noflsh.pgid_signals, vec![(77, SIGINT)]);
    assert_eq!(tty.try_read(64), Some(b"keep\n".to_vec()));

    // With ISIG disabled, ^C is not treated as a signal character.
    tty.termios.c_lflag &= !ISIG;
    let res_noisig = tty.feed_input(b"\x03\n");
    assert!(res_noisig.pgid_signals.is_empty());
    assert_eq!(tty.try_read(64), Some(b"\x03\n".to_vec()));
}

#[test]
fn onlcr_output_newline_translation_respects_flags_and_tty_mode() {
    let mut tty = Tty::new(true, true);
    assert!((tty.termios.c_oflag & (OPOST | ONLCR)) == (OPOST | ONLCR));
    assert_eq!(tty.format_output(b"a\nb\n"), b"a\r\nb\r\n");

    // Clearing ONLCR disables LF -> CRLF expansion.
    tty.termios.c_oflag &= !ONLCR;
    assert_eq!(tty.format_output(b"a\nb\n"), b"a\nb\n");

    // Clearing OPOST also disables post-processing even if ONLCR is set.
    tty.termios.c_oflag = ONLCR;
    assert_eq!(tty.format_output(b"a\nb\n"), b"a\nb\n");

    // Disabled TTY or non-translating output leaves bytes untouched.
    let non_crlf_tty = Tty::new(true, false);
    assert_eq!(non_crlf_tty.format_output(b"a\n"), b"a\n");
    let disabled_tty = Tty::new(false, true);
    assert_eq!(disabled_tty.format_output(b"a\n"), b"a\n");
}
