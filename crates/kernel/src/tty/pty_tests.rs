#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLRDNORM, EPOLLWRNORM, POLLHUP, POLLIN, POLLOUT};

use super::pty::{PTY_FIRST_INDEX, PTY_HUNG_UP_EVENTS, PTY_INPUT_CAP, PTY_OUTPUT_CAP, PtyPair, PtyTable};
use super::{ECHO, ICANON, ONLCR, OPOST, Tty};
use crate::budget::MemoryBudget;
use crate::signal::SIGINT;

fn open_pair(table: &mut PtyTable) -> u32 {
    let budget = MemoryBudget::new(1 << 30);
    let Ok(idx) = table.alloc(&budget) else { panic!("alloc") };
    let Some(pair) = table.get_mut(idx) else { panic!("pair") };
    pair.attach(true);
    pair.attach(false);
    idx
}

fn pair(table: &mut PtyTable, idx: u32) -> &mut PtyPair {
    let Some(p) = table.get_mut(idx) else { panic!("pair {idx}") };
    p
}

fn raw(p: &mut PtyPair) {
    let mut t = p.term.termios;
    t.c_lflag &= !(ICANON | ECHO);
    p.term.apply_termios(t, false);
}

#[test]
fn pairs_take_the_lowest_free_index_from_one_and_charge_the_budget() {
    let budget = MemoryBudget::new(1 << 30);
    let mut table = PtyTable::default();
    assert_eq!(table.alloc(&budget), Ok(PTY_FIRST_INDEX));
    assert_eq!(table.alloc(&budget), Ok(2));
    assert_eq!(table.alloc(&budget), Ok(3));
    let per_pair = u64::try_from(PTY_INPUT_CAP.saturating_add(PTY_OUTPUT_CAP)).unwrap_or(0);
    assert_eq!(budget.used(), per_pair.saturating_mul(3));
    assert!(table.get(2).is_some_and(|p| p.locked && p.hung_up()));
    assert!(table.remove_if_unused(2));
    assert_eq!(table.alloc(&budget), Ok(2));
    assert_eq!(table.len(), 3);

    pair(&mut table, 3).attach(false);
    assert!(!table.remove_if_unused(3));

    let tiny = MemoryBudget::new(1024);
    assert!(PtyTable::default().alloc(&tiny).is_err());
    assert_eq!(tiny.used(), 0);
}

#[test]
fn master_input_runs_the_canonical_line_discipline_and_echoes_to_the_master() {
    let mut table = PtyTable::default();
    let idx = open_pair(&mut table);
    let p = pair(&mut table, idx);
    let w = p.master_write(b"hel");
    assert_eq!((w.written, w.echoed), (3, true));
    assert_eq!(p.slave_read(64), None);
    assert_eq!(p.master_write(b"lo\r").written, 3);
    assert_eq!(p.slave_read(64), Some(b"hello\n".to_vec()));
    assert_eq!(p.master_read(64), Ok(Some(b"hello\r\n".to_vec())));
    assert_eq!(p.master_read(64), Ok(None));

    // Erase and EOF work as on the console.
    let _ = p.master_write(b"ab\x7fc\x04");
    assert_eq!(p.slave_read(64), Some(b"ac".to_vec()));
    let _ = p.master_write(b"\x04");
    assert_eq!(p.slave_read(64), Some(Vec::new()));
}

#[test]
fn slave_output_gets_onlcr_unless_opost_is_off() {
    let mut table = PtyTable::default();
    let idx = open_pair(&mut table);
    let p = pair(&mut table, idx);
    assert_eq!(p.slave_write(b"a\nb"), 3);
    assert_eq!(p.master_readable_len(), 4);
    assert_eq!(p.master_read(2), Ok(Some(b"a\r".to_vec())));
    assert_eq!(p.master_read(64), Ok(Some(b"\nb".to_vec())));
    p.term.termios.c_oflag &= !OPOST;
    assert_eq!(p.slave_write(b"x\n"), 2);
    assert_eq!(p.master_read(64), Ok(Some(b"x\n".to_vec())));
}

#[test]
fn isig_signals_the_foreground_group_and_echoes() {
    let mut table = PtyTable::default();
    let idx = open_pair(&mut table);
    let p = pair(&mut table, idx);
    // No foreground group yet: nothing to signal.
    assert!(p.master_write(b"\x03").signals.is_empty());
    let _ = p.master_read(64);
    p.term.session_sid = 5;
    p.term.fg_pgid = 7;
    let w = p.master_write(b"typed\x03");
    assert_eq!(w.signals, vec![(7, SIGINT)]);
    assert_eq!(p.master_read(64), Ok(Some(b"typed^C\r\n".to_vec())));
    assert_eq!(p.slave_read(64), None);
}

#[test]
fn input_is_bounded_and_a_full_canonical_line_still_takes_its_newline() {
    let mut table = PtyTable::default();
    let idx = open_pair(&mut table);
    let p = pair(&mut table, idx);
    raw(p);
    assert_eq!(p.master_write(&[b'r'; 5000]).written, PTY_INPUT_CAP);
    assert_eq!(p.master_write(b"more").written, 0);
    assert_eq!(p.master_poll() & POLLOUT, 0);
    assert_eq!(p.slave_read(100).map(|b| b.len()), Some(100));
    assert_ne!(p.master_poll() & POLLOUT, 0);
    assert_eq!(p.master_write(&[b'r'; 500]).written, 100);

    let idx2 = open_pair(&mut table);
    let p = pair(&mut table, idx2);
    p.term.termios.c_lflag &= !ECHO;
    // Past the limit ordinary bytes are dropped, but the write completes.
    assert_eq!(p.master_write(&[b'x'; 5000]).written, 5000);
    assert_eq!(p.term.pending_input_len(), PTY_INPUT_CAP.saturating_sub(1));
    assert_eq!(p.master_write(b"\n").written, 1);
    let line = p.slave_read(PTY_INPUT_CAP.saturating_mul(2)).unwrap_or_default();
    assert_eq!(line.len(), PTY_INPUT_CAP);
    assert_eq!(line.last(), Some(&b'\n'));
}

#[test]
fn output_is_bounded_and_a_crlf_is_never_split() {
    let mut table = PtyTable::default();
    let idx = open_pair(&mut table);
    let p = pair(&mut table, idx);
    let almost = PTY_OUTPUT_CAP.saturating_sub(1);
    assert_eq!(p.slave_write(&vec![b'o'; almost]), almost);
    assert_ne!(p.slave_poll() & POLLOUT, 0);
    // "\n" would need two bytes as "\r\n"; one is left.
    assert_eq!(p.slave_write(b"\n"), 0);
    assert_eq!(p.slave_write(b"z\n"), 1);
    assert_eq!(p.slave_poll() & POLLOUT, 0);
    assert_eq!(p.master_read(10).map(|b| b.map(|v| v.len())), Ok(Some(10)));
    assert_eq!(p.slave_write(b"\n"), 1);
}

#[test]
fn hangup_ends_slave_reads_and_slave_close_makes_master_reads_fail() {
    let mut table = PtyTable::default();
    let idx = open_pair(&mut table);
    let p = pair(&mut table, idx);
    let _ = p.slave_write(b"left");
    p.slave_refs = 0;
    assert!(p.slave_closed());
    assert_eq!(p.master_poll() & (POLLIN | POLLHUP), POLLIN | POLLHUP);
    assert_eq!(p.master_read(64), Ok(Some(b"left".to_vec())));
    assert_eq!(p.master_read(64), Err(Errno::Eio));

    let idx2 = open_pair(&mut table);
    let p = pair(&mut table, idx2);
    let _ = p.master_write(b"pending");
    p.master_refs = 0;
    p.hang_up();
    assert_eq!(p.slave_poll(), PTY_HUNG_UP_EVENTS);
    assert_eq!(p.slave_read(64), Some(Vec::new()));
    assert_eq!(p.term.pending_input_len(), 0);
}

#[test]
fn a_never_opened_slave_is_not_closed_and_master_reads_wait() {
    let budget = MemoryBudget::new(1 << 30);
    let mut table = PtyTable::default();
    let Ok(idx) = table.alloc(&budget) else { panic!("alloc") };
    let p = pair(&mut table, idx);
    p.attach(true);
    assert!(!p.slave_closed());
    assert_eq!(p.master_read(64), Ok(None));
    assert_eq!(p.master_poll() & POLLHUP, 0);
    assert_eq!(p.slave_poll() & (POLLOUT | EPOLLWRNORM | EPOLLRDNORM), POLLOUT | EPOLLWRNORM);
}

#[test]
fn ctty_of_finds_the_session_and_skips_hung_up_pairs() {
    let mut table = PtyTable::default();
    let a = open_pair(&mut table);
    let b = open_pair(&mut table);
    pair(&mut table, b).term.session_sid = 9;
    assert_eq!(table.ctty_of(9), Some(b));
    assert_eq!(table.ctty_of(0), None);
    assert_eq!(table.ctty_of(4), None);
    pair(&mut table, b).master_refs = 0;
    assert_eq!(table.ctty_of(9), None);
    assert!(table.get(a).is_some());
}

#[test]
fn console_line_discipline_is_unbounded_and_format_output_bounded_matches() {
    let mut tty = Tty::new(true, true);
    assert_eq!(tty.input_limit, usize::MAX);
    let _ = tty.feed_input(&[b'k'; 10_000]);
    assert_eq!(tty.pending_input_len(), 10_000);
    assert_eq!(tty.format_output_bounded(b"a\nb\n", usize::MAX), (4, b"a\r\nb\r\n".to_vec()));
    assert_eq!(tty.format_output_bounded(b"a\nb\n", 3), (2, b"a\r\n".to_vec()));
    assert_eq!(tty.format_output_bounded(b"a\nb\n", 2), (1, b"a".to_vec()));
    tty.termios.c_oflag &= !ONLCR;
    assert_eq!(tty.format_output_bounded(b"a\nb\n", 3), (3, b"a\nb".to_vec()));
}
