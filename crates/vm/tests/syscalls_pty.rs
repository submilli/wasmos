//! A pseudo-terminal pair end to end, as musl's `openpty` drives it: `open("/dev/ptmx")`,
//! `TIOCSPTLCK`, `TIOCGPTN` (whose request musl's `int` parameter sign-extends), the slave
//! opened by name, and data through the line discipline in both directions.

#![allow(clippy::panic)]

mod support;

use support::{decode_i64s, linux, run_wasm, Arg, Errno, WasmProg};

fn record_mem_i32(p: &mut WasmProg, addr: i64) {
    let loc = p.local_i64();
    p.load_i32_sext_at(addr);
    p.local_set(loc);
    p.record_local_i64(loc);
}

#[test]
fn openpty_and_data_through_both_sides() {
    let mut p = WasmProg::new();
    let ptmx = p.cstr("/dev/ptmx");
    let pts1 = p.cstr("/dev/pts/1");
    let zero = p.scratch(8);
    let ptn = p.scratch(8);
    let typed = p.data(b"hi\r");
    let said = p.data(b"ok\n");
    let (slave_in, echo, out, spare) = (p.scratch(16), p.scratch(16), p.scratch(16), p.scratch(16));
    let tiocgptn_sext = i64::from_ne_bytes((0xffff_ffff_0000_0000 | linux::TIOCGPTN).to_ne_bytes());
    let rdwr_noctty = linux::O_RDWR | linux::O_NOCTTY;

    let m = p.record_sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(ptmx), Arg::I32(rdwr_noctty), Arg::I32(0)]);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(m), Arg::U64(linux::TIOCSPTLCK), Arg::I64(zero)]);
    let _ = p.record_sys("SYS_ioctl", &[Arg::WrapLocalI64(m), Arg::I64(tiocgptn_sext), Arg::I64(ptn)]);
    record_mem_i32(&mut p, ptn);
    let s = p.record_sys("SYS_openat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(pts1), Arg::I32(rdwr_noctty), Arg::I32(0)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(m), Arg::I64(typed), Arg::I64(3)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(s), Arg::I64(slave_in), Arg::I64(16)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(m), Arg::I64(echo), Arg::I64(16)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(s), Arg::I64(said), Arg::I64(3)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(m), Arg::I64(out), Arg::I64(16)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(s)]);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(m), Arg::I64(spare), Arg::I64(16)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(m)]);
    p.write_stdout(slave_in, 3);
    p.write_stdout(echo, 4);
    p.write_stdout(out, 4);

    let run = run_wasm(&p.finish(), &["/bin/openpty"], &[], b"");
    assert_eq!(run.exit_code, 0);
    let recorded = decode_i64s(run.stdout.get(..104).unwrap_or(&[]));
    let eio = Errno::Eio.to_syscall_ret();
    assert_eq!(recorded, vec![3, 0, 0, 1, 4, 3, 3, 4, 3, 4, 0, eio, 0]);
    assert_eq!(run.stdout.get(104..), Some(b"hi\nhi\r\nok\r\n".as_slice()));
}
