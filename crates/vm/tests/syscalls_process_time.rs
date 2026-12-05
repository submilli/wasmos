//! Process identity, credentials, groups/sessions, wait4, sysinfo/uname/rlimit,
//! clocks/timers/sleep, futex, and robust-list syscall characterization tests.

#![allow(clippy::panic)]

mod support;

use support::{decode_i64s, linux, run_wasm, Arg, Errno, WasmProg};

fn read_i64_le(bytes: &[u8], off: usize) -> Option<i64> {
    bytes
        .get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(i64::from_le_bytes)
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    bytes
        .get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    bytes
        .get(off..off.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(u32::from_le_bytes)
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    bytes
        .get(off..off.saturating_add(2))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
}

fn cstr_field(bytes: &[u8], off: usize, cap: usize) -> Option<&[u8]> {
    let slot = bytes.get(off..off.saturating_add(cap))?;
    let nul = slot.iter().position(|&b| b == 0)?;
    slot.get(..nul)
}

fn timespec_bytes(sec: i64, nsec: i64) -> [u8; 16] {
    let mut out = [0_u8; 16];
    if let Some(s) = out.get_mut(0..8) {
        s.copy_from_slice(&sec.to_le_bytes());
    }
    if let Some(s) = out.get_mut(8..16) {
        s.copy_from_slice(&nsec.to_le_bytes());
    }
    out
}

fn i32_from_u32_bits(v: u32) -> i32 {
    i32::from_ne_bytes(v.to_ne_bytes())
}

#[test]
fn identity_credentials_and_umask() {
    let mut p = WasmProg::new();
    let ids_buf = p.data(&[0xff_u8; 24]);
    let tid_slot = p.scratch(8);

    for name in [
        "SYS_getpid",
        "SYS_getppid",
        "SYS_gettid",
        "SYS_getuid",
        "SYS_geteuid",
        "SYS_getgid",
        "SYS_getegid",
    ] {
        let _ = p.record_sys(name, &[]);
    }
    let _ = p.record_sys(
        "SYS_getresuid",
        &[Arg::I64(ids_buf), Arg::I64(ids_buf.saturating_add(4)), Arg::I64(ids_buf.saturating_add(8))],
    );
    let _ = p.record_sys(
        "SYS_getresgid",
        &[
            Arg::I64(ids_buf.saturating_add(12)),
            Arg::I64(ids_buf.saturating_add(16)),
            Arg::I64(ids_buf.saturating_add(20)),
        ],
    );
    let _ = p.record_sys("SYS_getresuid", &[Arg::U64(u64::MAX), Arg::I64(0), Arg::I64(0)]);
    let _ = p.record_sys("SYS_umask", &[Arg::I32(0o077)]);
    let _ = p.record_sys("SYS_umask", &[Arg::I32(0o7777)]);
    let _ = p.record_sys("SYS_umask", &[Arg::I32(0o022)]);
    let _ = p.record_sys("SYS_set_tid_address", &[Arg::I64(tid_slot)]);
    p.write_stdout(ids_buf, 24);

    let out = run_wasm(&p.finish(), &["/bin/id_test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 136);
    let rets = decode_i64s(out.stdout.get(..112).unwrap_or(&[]));
    assert_eq!(
        rets,
        vec![1, 0, 1, 0, 0, 0, 0, 0, 0, Errno::Efault.to_syscall_ret(), 0o022, 0o077, 0o777, 1]
    );
    assert_eq!(out.stdout.get(112..136), Some([0_u8; 24].as_slice()));
}

#[test]
fn process_groups_sessions_and_wait4_no_children() {
    let mut p = WasmProg::new();
    let status_buf = p.scratch(8);

    let _ = p.record_sys("SYS_getpgid", &[Arg::I32(0)]);
    let _ = p.record_sys("SYS_getpgid", &[Arg::I32(1)]);
    let _ = p.record_sys("SYS_getpgid", &[Arg::I32(999)]);
    let _ = p.record_sys("SYS_getsid", &[Arg::I32(0)]);
    let _ = p.record_sys("SYS_getsid", &[Arg::I32(1)]);
    let _ = p.record_sys("SYS_getsid", &[Arg::I32(999)]);
    let _ = p.record_sys("SYS_setpgid", &[Arg::I32(0), Arg::I32(-1)]);
    let _ = p.record_sys("SYS_setpgid", &[Arg::I32(999), Arg::I32(1)]);
    let _ = p.record_sys("SYS_setpgid", &[Arg::I32(0), Arg::I32(77)]);
    let _ = p.record_sys("SYS_getpgid", &[Arg::I32(0)]);
    let _ = p.record_sys("SYS_setpgid", &[Arg::I32(0), Arg::I32(0)]);
    let _ = p.record_sys("SYS_getpgid", &[Arg::I32(0)]);
    let _ = p.record_sys("SYS_setpgid", &[Arg::I32(1), Arg::I32(88)]);
    let _ = p.record_sys("SYS_setsid", &[]);
    let _ = p.record_sys("SYS_getpgid", &[Arg::I32(0)]);
    let _ = p.record_sys(
        "SYS_wait4",
        &[Arg::I32(-1), Arg::I64(status_buf), Arg::I32(linux::WNOHANG), Arg::I64(0)],
    );
    let _ = p.record_sys(
        "SYS_wait4",
        &[Arg::I32(-1), Arg::I64(status_buf), Arg::I32(0), Arg::I64(0)],
    );

    let out = run_wasm(&p.finish(), &["/bin/pgid_test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let esrch = Errno::Esrch.to_syscall_ret();
    let einval = Errno::Einval.to_syscall_ret();
    let echild = Errno::Echild.to_syscall_ret();
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![1, 1, esrch, 1, 1, esrch, einval, esrch, 0, 77, 0, 1, 0, 1, 1, echild, echild]
    );
}

#[test]
fn system_info_limits_times_rusage_and_affinity() {
    const EXPECTED_BUDGET: u64 = 128 << 20;

    let mut p = WasmProg::new();
    let uts_buf = p.scratch(390);
    let info_buf = p.scratch(112);
    let rlim_nofile = p.scratch(16);
    let rlim_stack = p.scratch(16);
    let rlim_as = p.scratch(16);
    let tms_buf = p.scratch(32);
    let rusage_buf = p.scratch(144);
    let mask_buf = p.scratch(16);
    let cpu_node = p.data(&[0xff_u8; 8]);

    let _ = p.record_sys("SYS_uname", &[Arg::I64(uts_buf)]);
    let _ = p.record_sys("SYS_uname", &[Arg::U64(u64::MAX)]);
    let _ = p.record_sys("SYS_sysinfo", &[Arg::I64(info_buf)]);
    for (res, dst) in [(7, rlim_nofile), (3, rlim_stack), (9, rlim_as)] {
        let _ = p.record_sys("SYS_prlimit64", &[Arg::I32(0), Arg::I32(res), Arg::I64(0), Arg::I64(dst)]);
    }
    let _ = p.record_sys("SYS_times", &[Arg::I64(tms_buf)]);
    let _ = p.record_sys("SYS_getrusage", &[Arg::I32(0), Arg::I64(rusage_buf)]);
    for (pid, sz) in [(0, 4_i64), (-1, 8), (999, 8), (0, 8)] {
        let _ = p.record_sys("SYS_sched_getaffinity", &[Arg::I32(pid), Arg::I64(sz), Arg::I64(mask_buf)]);
    }
    let _ = p.record_sys(
        "SYS_getcpu",
        &[Arg::I64(cpu_node), Arg::I64(cpu_node.saturating_add(4)), Arg::I64(0)],
    );

    for (addr, len) in [
        (uts_buf, 390),
        (info_buf, 112),
        (rlim_nofile, 16),
        (rlim_stack, 16),
        (rlim_as, 16),
        (rusage_buf, 16),
        (mask_buf, 8),
        (cpu_node, 8),
    ] {
        p.write_stdout(addr, len);
    }

    let out = run_wasm(&p.finish(), &["/bin/sysinfo_test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 686);

    let rets = decode_i64s(out.stdout.get(..104).unwrap_or(&[]));
    assert_eq!(rets.get(0..6), Some([0, Errno::Efault.to_syscall_ret(), 0, 0, 0, 0].as_slice()));
    assert!(rets.get(6).copied().unwrap_or(0) >= 100_000);
    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(
        rets.get(7..13),
        Some([0, einval, einval, Errno::Esrch.to_syscall_ret(), 8, 0].as_slice())
    );

    let uts = out.stdout.get(104..494).unwrap_or(&[]);
    assert_eq!(cstr_field(uts, 0, 65), Some(b"Linux".as_slice()));
    assert_eq!(cstr_field(uts, 65, 65), Some(b"wasmos".as_slice()));
    assert_eq!(cstr_field(uts, 130, 65), Some(b"6.12.0-submilli".as_slice()));
    assert_eq!(cstr_field(uts, 260, 65), Some(b"wasm64".as_slice()));

    let info = out.stdout.get(494..606).unwrap_or(&[]);
    let freeram = read_u64_le(info, 40).unwrap_or(0);
    assert_eq!(read_u64_le(info, 32), Some(EXPECTED_BUDGET));
    assert!(freeram > 0 && freeram <= EXPECTED_BUDGET);
    assert_eq!(read_u16_le(info, 80), Some(1));
    assert_eq!(read_u32_le(info, 104), Some(1));

    let lims = out.stdout.get(606..654).unwrap_or(&[]);
    assert_eq!((read_u64_le(lims, 0), read_u64_le(lims, 8)), (Some(1024), Some(524_288)));
    assert_eq!((read_u64_le(lims, 16), read_u64_le(lims, 24)), (Some(8 << 20), Some(16 << 20)));
    // RLIMIT_AS is unlimited: the budget is `memory.max`, not an address-space limit.
    assert_eq!((read_u64_le(lims, 32), read_u64_le(lims, 40)), (Some(u64::MAX), Some(u64::MAX)));

    let ru = out.stdout.get(654..670).unwrap_or(&[]);
    assert!(read_i64_le(ru, 0).is_some_and(|s| s >= 0));
    assert!(read_i64_le(ru, 8).is_some_and(|u| (0..1_000_000).contains(&u)));
    assert_eq!(read_u64_le(out.stdout.get(670..678).unwrap_or(&[]), 0), Some(1));
    let cn = out.stdout.get(678..686).unwrap_or(&[]);
    assert_eq!((read_u32_le(cn, 0), read_u32_le(cn, 4)), (Some(0), Some(0)));
}

#[test]
fn clocks_gettimeofday_nanosleep_and_clock_nanosleep() {
    let mut p = WasmProg::new();
    let tp_real = p.scratch(16);
    let tp_mono0 = p.scratch(16);
    let tp_mono1 = p.scratch(16);
    let tp_mono2 = p.scratch(16);
    let tp_other = p.scratch(16);
    let res_buf = p.scratch(16);
    let tv_buf = p.scratch(16);
    let abs_target = p.scratch(16);
    let req_1ms = p.data(&timespec_bytes(0, 1_000_000));
    let req_bad_nsec = p.data(&timespec_bytes(0, 1_000_000_000));
    let req_bad_sec = p.data(&timespec_bytes(-1, 0));

    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(0), Arg::I64(tp_real)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(1), Arg::I64(tp_mono0)]);
    // Invalid clock ID (-1 has FD_CLOCK bits 0b11) returns EINVAL.
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(-1), Arg::I64(tp_other)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(0), Arg::U64(u64::MAX)]);
    let _ = p.record_sys("SYS_clock_getres", &[Arg::I32(1), Arg::I64(res_buf)]);
    let _ = p.record_sys("SYS_gettimeofday", &[Arg::I64(tv_buf), Arg::I64(0)]);
    let _ = p.record_sys("SYS_nanosleep", &[Arg::I64(req_bad_nsec), Arg::I64(0)]);
    let _ = p.record_sys("SYS_nanosleep", &[Arg::I64(req_bad_sec), Arg::I64(0)]);
    let _ = p.record_sys("SYS_nanosleep", &[Arg::I64(req_1ms), Arg::I64(0)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(1), Arg::I64(tp_mono1)]);
    let _ = p.record_sys(
        "SYS_clock_nanosleep",
        &[Arg::I32(1), Arg::I32(0), Arg::I64(req_1ms), Arg::I64(0)],
    );

    // Compute `abs_target = tp_mono1 + 2ms` with 1_000_000_000 ns carry so tv_nsec stays valid.
    let sec_loc = p.local_i64();
    let nsec_loc = p.local_i64();
    p.load_i64_at(tp_mono1);
    p.local_set(sec_loc);
    p.load_i64_at(tp_mono1.saturating_add(8));
    p.i64_const(2_000_000);
    p.raw(&[0x7c]); // i64.add
    p.local_tee(nsec_loc);
    p.i64_const(1_000_000_000);
    p.raw(&[0x59, 0x04, 0x40]); // i64.ge_s; if
    p.local_get(sec_loc);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(sec_loc);
    p.local_get(nsec_loc);
    p.i64_const(1_000_000_000);
    p.raw(&[0x7d]);
    p.local_set(nsec_loc);
    p.raw(&[0x0b]);
    p.store_local_i64_at(abs_target, sec_loc);
    p.store_local_i64_at(abs_target.saturating_add(8), nsec_loc);

    let _ = p.record_sys(
        "SYS_clock_nanosleep",
        &[Arg::I32(1), Arg::I32(linux::TIMER_ABSTIME), Arg::I64(abs_target), Arg::I64(0)],
    );
    let _ = p.record_sys(
        "SYS_clock_nanosleep",
        &[Arg::I32(1), Arg::I32(linux::TIMER_ABSTIME), Arg::I64(req_bad_nsec), Arg::I64(0)],
    );
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(1), Arg::I64(tp_mono2)]);

    for buf in [tp_real, tp_mono0, tp_mono1, tp_mono2, res_buf, tv_buf] {
        p.write_stdout(buf, 16);
    }

    let out = run_wasm(&p.finish(), &["/bin/clock_test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 208);

    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(
        decode_i64s(out.stdout.get(..112).unwrap_or(&[])),
        vec![0, 0, einval, Errno::Efault.to_syscall_ret(), 0, 0, einval, einval, 0, 0, 0, 0, einval, 0]
    );

    let tail = out.stdout.get(112..208).unwrap_or(&[]);
    assert!(read_i64_le(tail, 0).is_some_and(|s| s >= 1_700_000_000));
    assert!(read_i64_le(tail, 8).is_some_and(|n| (0..1_000_000_000).contains(&n)));

    let to_ns = |off: usize| -> i64 {
        read_i64_le(tail, off)
            .unwrap_or(0)
            .saturating_mul(1_000_000_000)
            .saturating_add(read_i64_le(tail, off.saturating_add(8)).unwrap_or(0))
    };
    let (mono0, mono1, mono2) = (to_ns(16), to_ns(32), to_ns(48));
    assert!(mono0 >= 0);
    assert!(mono1 >= mono0.saturating_add(1_000_000));
    assert!(mono2 >= mono1.saturating_add(2_000_000));

    assert_eq!((read_i64_le(tail, 64), read_i64_le(tail, 72)), (Some(0), Some(1)));
    assert!(read_i64_le(tail, 80).is_some_and(|s| s >= 1_700_000_000));
    assert!(read_i64_le(tail, 88).is_some_and(|u| (0..1_000_000).contains(&u)));
}

#[test]
fn futex_and_robust_list_roundtrip() {
    let mut p = WasmProg::new();
    let fword = p.data(&42_u32.to_le_bytes());
    let fword2 = p.data(&7_u32.to_le_bytes());
    let zero_ts = p.scratch(16);
    let robust_head = p.scratch(24);
    let out_ptrs = p.scratch(32);

    let wait_priv = i32_from_u32_bits(linux::FUTEX_WAIT | linux::FUTEX_PRIVATE_FLAG);
    let wake_priv = i32_from_u32_bits(linux::FUTEX_WAKE | linux::FUTEX_PRIVATE_FLAG);
    let cmp_req = i32_from_u32_bits(linux::FUTEX_CMP_REQUEUE | linux::FUTEX_PRIVATE_FLAG);

    for (uaddr, op, val, tmo, uaddr2, val3) in [
        (fword.saturating_add(1), wait_priv, 42, 0, 0, 0),
        (fword, wait_priv, 99, 0, 0, 0),
        (fword, wait_priv, 42, zero_ts, 0, 0),
        (fword, wake_priv, 1, 0, 0, 0),
        (fword, cmp_req, 1, 1, fword2, 99),
        (fword, cmp_req, 1, 1, fword2, 42),
    ] {
        let _ = p.record_sys(
            "SYS_futex",
            &[Arg::I64(uaddr), Arg::I32(op), Arg::I32(val), Arg::I64(tmo), Arg::I64(uaddr2), Arg::I32(val3)],
        );
    }

    for len in [16_i64, 0, 24] {
        let _ = p.record_sys("SYS_set_robust_list", &[Arg::I64(robust_head), Arg::I64(len)]);
    }
    for (pid, off) in [(-1, 0_i64), (999, 0), (0, 0), (1, 16)] {
        let base = out_ptrs.saturating_add(off);
        let _ = p.record_sys(
            "SYS_get_robust_list",
            &[Arg::I32(pid), Arg::I64(base), Arg::I64(base.saturating_add(8))],
        );
    }
    p.write_stdout(out_ptrs, 32);

    let out = run_wasm(&p.finish(), &["/bin/futex_test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 136);
    let einval = Errno::Einval.to_syscall_ret();
    let eagain = Errno::Eagain.to_syscall_ret();
    assert_eq!(
        decode_i64s(out.stdout.get(..104).unwrap_or(&[])),
        vec![
            einval,
            eagain,
            Errno::Etimedout.to_syscall_ret(),
            0,
            eagain,
            0,
            einval,
            einval,
            0,
            einval,
            Errno::Esrch.to_syscall_ret(),
            0,
            0,
        ]
    );
    assert_eq!(
        decode_i64s(out.stdout.get(104..136).unwrap_or(&[])),
        vec![robust_head, 24, robust_head, 24]
    );
}
