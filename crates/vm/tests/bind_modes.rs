//! Permission bits on a host bind mount end to end, on a real temporary host directory: a
//! guest's `mkdirat`, `openat(O_CREAT)`, `fchmodat` and `fchmod` on a directory descriptor
//! set the host mode (the guest's umask applied, setuid dropped), and `stat` in the guest and
//! `std::fs::metadata` on the host agree (`docs/arch.md` §12.5).

#![allow(clippy::panic)]

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use support::{Arg, BaseImage, BindMount, NetworkConfig, WasmProg, decode_i64s, linux};

const AT_FDCWD: i32 = linux::AT_FDCWD;

fn open_fd(p: &mut WasmProg, path: i64, flags: i32, mode: i32) -> u32 {
    let fd = p.local_i64();
    p.sys("SYS_openat", &[Arg::I32(AT_FDCWD), Arg::I64(path), Arg::I32(flags), Arg::I32(mode)]);
    p.local_set(fd);
    fd
}

/// Records `st_mode` from the `struct stat` at `st` (the low half of the word at offset 16).
fn record_mode(p: &mut WasmProg, st: i64) {
    p.load_i64_at(st.saturating_add(16));
    let v = p.local_i64();
    p.local_set(v);
    p.record_local_i64(v);
}

fn host_mode(p: &Path) -> u32 {
    std::fs::metadata(p).map_or(0, |m| m.permissions().mode() & 0o7777)
}

#[test]
fn guest_modes_reach_the_host_and_stat_agrees_on_both_sides() {
    let dir = std::env::temp_dir().join(format!("wasmos-e2e-modes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());

    let mut p = WasmProg::new().with_mem_pages(4);
    let st = p.scratch(128);
    let (d, f, g) = (p.cstr("/m/d"), p.cstr("/m/f"), p.cstr("/m/g"));
    // mkdtemp's 0700, whatever the umask.
    let _ = p.record_sys("SYS_mkdirat", &[Arg::I32(AT_FDCWD), Arg::I64(d), Arg::I32(0o700)]);
    let _ = p.record_sys("SYS_newfstatat", &[Arg::I32(AT_FDCWD), Arg::I64(d), Arg::I64(st), Arg::I32(0)]);
    record_mode(&mut p, st);
    // A file asked for 0666 under the default umask 022, then chmod 0640.
    let fd = open_fd(&mut p, f, linux::O_CREAT | linux::O_EXCL | linux::O_WRONLY, 0o666);
    let _ = p.record_sys("SYS_fstat", &[Arg::WrapLocalI64(fd), Arg::I64(st)]);
    record_mode(&mut p, st);
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
    let _ = p.record_sys("SYS_fchmodat", &[Arg::I32(AT_FDCWD), Arg::I64(f), Arg::I32(0o640), Arg::I32(0)]);
    let _ = p.record_sys("SYS_newfstatat", &[Arg::I32(AT_FDCWD), Arg::I64(f), Arg::I64(st), Arg::I32(0)]);
    record_mode(&mut p, st);
    // fchmod through an open directory descriptor, and fstat on it.
    let dfd = open_fd(&mut p, d, linux::O_RDONLY | linux::O_DIRECTORY, 0);
    let _ = p.record_sys("SYS_fchmod", &[Arg::WrapLocalI64(dfd), Arg::I32(0o711)]);
    let _ = p.record_sys("SYS_fstat", &[Arg::WrapLocalI64(dfd), Arg::I64(st)]);
    record_mode(&mut p, st);
    // Setuid never reaches the host.
    let gfd = open_fd(&mut p, g, linux::O_CREAT | linux::O_WRONLY, 0o644);
    p.sys("SYS_close", &[Arg::WrapLocalI64(gfd)]);
    p.drop_top();
    let _ = p.record_sys("SYS_fchmodat", &[Arg::I32(AT_FDCWD), Arg::I64(g), Arg::I32(0o4755), Arg::I32(0)]);
    let _ = p.record_sys("SYS_newfstatat", &[Arg::I32(AT_FDCWD), Arg::I64(g), Arg::I64(st), Arg::I32(0)]);
    record_mode(&mut p, st);

    let binds = vec![BindMount { guest_prefix: "/m".into(), host_root: dir.clone(), read_only: false }];
    let out = support::run_wasm_with_env(
        &p.finish(),
        BaseImage::new(),
        binds,
        NetworkConfig::default(),
        vec!["/bin/test".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let rec: Vec<i64> = decode_i64s(&out.stdout).into_iter().map(|v| v & 0xffff_ffff).collect();
    let (dir_t, reg) = (i64::from(linux::S_IFDIR), i64::from(linux::S_IFREG));
    assert_eq!(
        rec,
        vec![0, 0, dir_t | 0o700, 0, reg | 0o644, 0, 0, reg | 0o640, 0, 0, dir_t | 0o711, 0, 0, reg | 0o755]
    );
    assert_eq!(host_mode(&dir.join("d")), 0o711);
    assert_eq!(host_mode(&dir.join("f")), 0o640);
    assert_eq!(host_mode(&dir.join("g")), 0o755);
    let _ = std::fs::remove_dir_all(&dir);
}
