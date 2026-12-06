//! Filesystem syscalls end to end with hand-written programs, on the overlay and on a host bind
//! mount, whose operations run off the kernel lock: `renameat2` flags (`docs/arch.md` §12.5) and
//! `sendfile` / `copy_file_range`, `/proc/self/fdinfo` against `/proc/self/mountinfo`, and
//! `openat2`'s `RESOLVE_*` flags.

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

fn open_fd(p: &mut WasmProg, path: i64, flags: i32) -> u32 {
    let fd = p.local_i64();
    p.sys("SYS_openat", &[Arg::I32(AT_FDCWD), Arg::I64(path), Arg::I32(flags), Arg::I32(0o644)]);
    p.local_set(fd);
    fd
}

#[test]
fn sendfile_and_copy_file_range_across_a_bind_mount_in_chunks() {
    let dir = std::env::temp_dir().join(format!("wasmos-e2e-copy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let data: Vec<u8> = (0..(3_u32 << 19)).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect();
    assert!(std::fs::write(dir.join("src"), &data).is_ok());

    let mut p = WasmProg::new().with_mem_pages(4);
    let (src, dst, ov, out) = (p.cstr("/m/src"), p.cstr("/m/dst"), p.cstr("/tmp/ov"), p.cstr("/m/out"));
    let off = p.scratch(8);
    let s = open_fd(&mut p, src, linux::O_RDONLY);
    let d = open_fd(&mut p, dst, linux::O_CREAT | linux::O_WRONLY);
    let o = open_fd(&mut p, ov, linux::O_CREAT | linux::O_RDWR);
    let w = open_fd(&mut p, out, linux::O_CREAT | linux::O_WRONLY);
    for _ in 0..3 {
        let _ = p.record_sys(
            "SYS_copy_file_range",
            &[Arg::WrapLocalI64(s), Arg::I64(off), Arg::WrapLocalI64(d), Arg::I64(0), Arg::I64(4 << 20), Arg::I32(0)],
        );
    }
    p.load_i64_at(off);
    let v = p.local_i64();
    p.local_set(v);
    p.record_local_i64(v);
    // bind -> overlay through the source position, then overlay -> bind from an offset.
    let _ = p.record_sys("SYS_sendfile", &[Arg::WrapLocalI64(o), Arg::WrapLocalI64(s), Arg::I64(0), Arg::I64(100)]);
    p.store_i64_at(off, 1);
    let _ = p.record_sys("SYS_sendfile", &[Arg::WrapLocalI64(w), Arg::WrapLocalI64(o), Arg::I64(off), Arg::I64(10)]);
    let _ = p.record_sys(
        "SYS_copy_file_range",
        &[Arg::WrapLocalI64(s), Arg::I64(0), Arg::WrapLocalI64(d), Arg::I64(0), Arg::I64(1), Arg::I32(1)],
    );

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
    let len = i64::try_from(data.len()).unwrap_or(0);
    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(decode_i64s(&out.stdout), vec![1 << 20, len - (1 << 20), 0, len, 100, 10, einval]);
    assert_eq!(std::fs::read(dir.join("dst")).ok(), Some(data.clone()));
    assert_eq!(std::fs::read(dir.join("out")).ok(), data.get(1..11).map(<[u8]>::to_vec));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Opens `path`, reads up to 4 KiB of it into `buf`, writes what it read to stdout, closes it.
fn cat(p: &mut WasmProg, path: i64, buf: i64) {
    let fd = open_fd(p, path, linux::O_RDONLY);
    let n = p.local_i64();
    p.sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(4096)]);
    p.local_set(n);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::LocalI64(n)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.drop_top();
}

#[test]
fn fdinfo_of_an_open_proc_directory_names_the_proc_mount_in_mountinfo() {
    let dir = std::env::temp_dir().join(format!("wasmos-e2e-fdinfo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(4096);
    let (proc_dir, info, mounts) = (p.cstr("/proc"), p.cstr("/proc/self/fdinfo/3"), p.cstr("/proc/self/mountinfo"));
    let _ = open_fd(&mut p, proc_dir, linux::O_RDONLY | linux::O_DIRECTORY | linux::O_CLOEXEC);
    cat(&mut p, info, buf);
    cat(&mut p, mounts, buf);

    let binds = vec![BindMount { guest_prefix: "/w".into(), host_root: dir.clone(), read_only: false }];
    let out = support::run_wasm_with_env(
        &p.finish(),
        BaseImage::new(),
        binds,
        NetworkConfig::default(),
        vec!["/bin/test".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mnt_id = text
        .lines()
        .find_map(|l| l.strip_prefix("mnt_id:\t"))
        .unwrap_or_else(|| panic!("no mnt_id in {text}"));
    let line = text
        .lines()
        .find(|l| l.split_whitespace().next() == Some(mnt_id) && l.contains(" - "))
        .unwrap_or_else(|| panic!("mount {mnt_id} not in mountinfo: {text}"));
    let f: Vec<&str> = line.split_whitespace().collect();
    assert_eq!((f.get(4).copied(), f.get(7).copied()), (Some("/proc"), Some("proc")), "{line}");
    assert!(!line.contains("hidepid"), "{line}");
    assert!(text.lines().any(|l| l.contains(" /w rw - hostfs ")), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn open_how(p: &mut WasmProg, flags: i32, resolve: u64) -> i64 {
    let mut raw = Vec::with_capacity(24);
    raw.extend_from_slice(&u64::try_from(flags).unwrap_or(0).to_le_bytes());
    raw.extend_from_slice(&0_u64.to_le_bytes());
    raw.extend_from_slice(&resolve.to_le_bytes());
    p.data(&raw)
}

#[test]
fn openat2_keeps_a_walk_beneath_its_directory_on_a_bind_mount() {
    let dir = std::env::temp_dir().join(format!("wasmos-e2e-openat2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(dir.join("w/actual")).is_ok());
    assert!(std::fs::write(dir.join("w/actual/file"), b"payload").is_ok());
    assert!(std::fs::write(dir.join("outside"), b"secret").is_ok());
    #[cfg(unix)]
    {
        assert!(std::os::unix::fs::symlink("../outside", dir.join("w/escape")).is_ok());
        assert!(std::os::unix::fs::symlink("actual", dir.join("w/alias")).is_ok());
    }
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(64);
    let beneath = linux::RESOLVE_BENEATH | linux::RESOLVE_NO_MAGICLINKS;
    let how_b = open_how(&mut p, linux::O_RDONLY, beneath);
    let how_ns = open_how(&mut p, linux::O_RDONLY, linux::RESOLVE_BENEATH | linux::RESOLVE_NO_SYMLINKS);
    let how_probe = open_how(&mut p, linux::O_PATH | linux::O_DIRECTORY | linux::O_CLOEXEC, beneath);
    let (w, file, escape, alias, abs, dot) =
        (p.cstr("/w"), p.cstr("actual/file"), p.cstr("escape"), p.cstr("alias/file"), p.cstr("/w/actual/file"), p.cstr("."));
    let at2 = |p: &mut WasmProg, dirfd: i32, path: i64, how: i64, size: i64| {
        let _ = p.record_sys("SYS_openat2", &[Arg::I32(dirfd), Arg::I64(path), Arg::I64(how), Arg::I64(size)]);
    };
    let _ = p.record_sys("SYS_openat", &[Arg::I32(AT_FDCWD), Arg::I64(w), Arg::I32(linux::O_RDONLY | linux::O_DIRECTORY), Arg::I32(0)]);
    at2(&mut p, 3, file, how_b, 24);
    let _ = p.record_sys("SYS_read", &[Arg::I32(4), Arg::I64(buf), Arg::I64(64)]);
    at2(&mut p, 3, escape, how_b, 24);
    at2(&mut p, 3, alias, how_ns, 24);
    at2(&mut p, 3, abs, how_b, 24);
    at2(&mut p, AT_FDCWD, dot, how_probe, 24);
    at2(&mut p, 3, file, how_b, 16);

    let binds = vec![BindMount { guest_prefix: "/w".into(), host_root: dir.join("w"), read_only: false }];
    let out = support::run_wasm_with_env(
        &p.finish(),
        BaseImage::new(),
        binds,
        NetworkConfig::default(),
        vec!["/bin/test".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let (exdev, eloop, einval) =
        (Errno::Exdev.to_syscall_ret(), Errno::Eloop.to_syscall_ret(), Errno::Einval.to_syscall_ret());
    assert_eq!(decode_i64s(&out.stdout), vec![3, 4, 7, exdev, eloop, exdev, 5, einval]);
    let _ = std::fs::remove_dir_all(&dir);
}
