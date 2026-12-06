//! Filesystem syscalls end to end with hand-written programs: `renameat2` flags on the overlay
//! and on a host bind mount, whose operations run off the kernel lock (`docs/arch.md` §12.5).

#![allow(clippy::panic)]

mod support;

use support::{Arg, BaseImage, BindMount, Errno, NetworkConfig, WasmProg, decode_i64s, linux};

const AT_FDCWD: i32 = linux::AT_FDCWD;

fn rename2(p: &mut WasmProg, old: i64, new: i64, flags: u32) -> u32 {
    let flags = i32::from_ne_bytes(flags.to_ne_bytes());
    p.record_sys(
        "SYS_renameat2",
        &[Arg::I32(AT_FDCWD), Arg::I64(old), Arg::I32(AT_FDCWD), Arg::I64(new), Arg::I32(flags)],
    )
}

/// Creates `path` holding `len` bytes, recording nothing.
fn create(p: &mut WasmProg, path: i64, buf: i64, len: i64) {
    let fd = p.local_i64();
    p.sys("SYS_openat", &[Arg::I32(AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_CREAT | linux::O_WRONLY), Arg::I32(0o644)]);
    p.local_set(fd);
    p.sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(len)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
}

/// Records how many bytes `path` holds (up to 64).
fn record_len(p: &mut WasmProg, path: i64, buf: i64) {
    let fd = p.local_i64();
    p.sys("SYS_openat", &[Arg::I32(AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)]);
    p.local_set(fd);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(64)]);
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
}

#[test]
fn renameat2_noreplace_and_exchange_on_the_overlay_and_a_bind_mount() {
    let dir = std::env::temp_dir().join(format!("wasmos-e2e-rename2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    assert!(std::fs::write(dir.join("x"), b"x").is_ok());
    assert!(std::fs::write(dir.join("y"), b"yyyy").is_ok());

    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(64);
    let (a, b) = (p.cstr("/tmp/a"), p.cstr("/tmp/b"));
    let (x, y, z) = (p.cstr("/m/x"), p.cstr("/m/y"), p.cstr("/m/z"));
    create(&mut p, a, buf, 1);
    create(&mut p, b, buf, 2);
    rename2(&mut p, a, b, linux::RENAME_NOREPLACE);
    rename2(&mut p, a, b, linux::RENAME_NOREPLACE | linux::RENAME_EXCHANGE);
    rename2(&mut p, a, b, linux::RENAME_EXCHANGE);
    record_len(&mut p, a, buf);
    record_len(&mut p, b, buf);
    rename2(&mut p, x, y, linux::RENAME_NOREPLACE);
    rename2(&mut p, x, y, linux::RENAME_EXCHANGE);
    rename2(&mut p, y, z, linux::RENAME_NOREPLACE);
    rename2(&mut p, a, x, linux::RENAME_EXCHANGE);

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
    let (eexist, einval, exdev) =
        (Errno::Eexist.to_syscall_ret(), Errno::Einval.to_syscall_ret(), Errno::Exdev.to_syscall_ret());
    assert_eq!(decode_i64s(&out.stdout), vec![eexist, einval, 0, 2, 1, eexist, 0, 0, exdev]);
    assert_eq!(std::fs::read(dir.join("x")).ok(), Some(b"yyyy".to_vec()));
    assert_eq!(std::fs::read(dir.join("z")).ok(), Some(b"x".to_vec()));
    assert!(!dir.join("y").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
