//! Parse tests for the `wasmos` CLI arguments and configuration helpers (`args.rs`).

use std::fs;

use super::*;

#[test]
fn parses_memory_limits_and_rejects_invalid_specs() {
    assert_eq!(parse_memory_bytes("512"), Ok(512));
    assert_eq!(parse_memory_bytes("128b"), Ok(128));
    assert_eq!(parse_memory_bytes("64k"), Ok(64 << 10));
    assert_eq!(parse_memory_bytes("64kb"), Ok(64 << 10));
    assert_eq!(parse_memory_bytes("256m"), Ok(256 << 20));
    assert_eq!(parse_memory_bytes("256MB"), Ok(256 << 20));
    assert_eq!(parse_memory_bytes("2g"), Ok(2 << 30));
    assert_eq!(parse_memory_bytes("2GB"), Ok(2 << 30));
    assert_eq!(parse_memory_bytes("1t"), Ok(1 << 40));
    for bad in ["", "abc", "-10m"] {
        assert!(parse_memory_bytes(bad).is_err());
    }
    assert_eq!(parse_task_size_bytes("16g"), Ok(16 << 30));
    assert_eq!(parse_task_size_bytes("64GB"), Ok(64 << 30));
    for bad_ts in ["0", "4k", "100000", "192k", "3g", "abc"] {
        assert!(parse_task_size_bytes(bad_ts).is_err());
    }
    assert_eq!(parse_cpus("1"), Ok(1));
    assert_eq!(parse_cpus(" 4 "), Ok(4));
    assert_eq!(parse_cpus(&MAX_OS_VCPUS.to_string()), Ok(MAX_OS_VCPUS));
    for bad_cpus in ["", "0", "-1", "1.5", "abc", "1025"] {
        assert!(parse_cpus(bad_cpus).is_err(), "expected error for --cpus `{bad_cpus}`");
    }
}

#[test]
fn parses_bind_mounts_and_formats_sizes() {
    let dir = env::temp_dir().join(format!("wasmos-cli-test-{}", std::process::id()));
    assert!(fs::create_dir_all(&dir).is_ok());
    let host_s = dir.to_string_lossy().into_owned();

    let rw = parse_bind_mount(&format!("{host_s}:/work"));
    assert!(matches!(rw, Ok(bm) if bm.guest_path == "/work" && !bm.read_only));
    let ro = parse_bind_mount(&format!("{host_s}:/mnt/ro:ro"));
    assert!(matches!(ro, Ok(bm) if bm.guest_path == "/mnt/ro" && bm.read_only));

    assert!(parse_bind_mount("/definitely_nonexistent_wasmos_dir_xyz:/work").is_err());
    assert!(parse_bind_mount("only_one_part").is_err());
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(format_size(512), "512B");
    assert_eq!(format_size(2048), "2KB");
    assert_eq!(format_size(5 << 20), "5.0MB");
}

#[test]
fn merges_env_and_resolves_image_aliases_and_cli_args() {
    let base = ["A=1".to_string(), "B=2".to_string()];
    let over = ["B=override".to_string(), "C=3".to_string()];
    assert_eq!(merge_env(&base, &over), ["A=1", "B=override", "C=3"]);
    let dir = env::temp_dir().join(format!("wasmos-s-{}", std::process::id()));
    let store = ImageStore::new(dir);
    let res = |r| resolve_image_ref(&store, r);
    assert_eq!(res("wasmos"), DEFAULT_BASE_IMAGE);
    assert_eq!(res("wasmos/base"), DEFAULT_BASE_IMAGE);
    assert_eq!(res("wasmos-python"), DEFAULT_PYTHON_IMAGE);
    assert_eq!(res("wasmos:v2"), "ghcr.io/wasmos-pkgs/wasmos:v2");
    assert_eq!(
        res("wasmos-python:3.13"),
        "ghcr.io/wasmos-pkgs/wasmos-python:3.13"
    );
    assert_eq!(res("custom.io/org/img:tag"), "custom.io/org/img:tag");

    let explicit = resolve_store_dir(Some(PathBuf::from("/tmp/explicit-store")));
    assert_eq!(explicit, PathBuf::from("/tmp/explicit-store"));
    if env::var_os("WASMOS_HOME").is_none() {
        let default_dir = resolve_store_dir(None);
        assert!(
            !default_dir.starts_with(env!("CARGO_MANIFEST_DIR")),
            "default store dir must not bake CARGO_MANIFEST_DIR: {}",
            default_dir.display()
        );
    }

    let args = "wasmos --store-dir /tmp/s run -it --rm -m 256m --network none -e FOO=BAR -w /app wasmos /bin/sh -c"
        .split_whitespace()
        .chain(std::iter::once("echo hi"));
    let parsed = Cli::try_parse_from(args);
    assert!(parsed.is_ok());
    if let Ok(cli) = parsed {
        assert_eq!(cli.store_dir, Some(PathBuf::from("/tmp/s")));
        if let Commands::Run(r) = cli.command {
            assert!(r.interactive && r.tty && r.rm);
            assert_eq!(r.memory, "256m");
            assert_eq!(r.cpus, "1");
            assert_eq!(r.task_size, "32g");
            assert_eq!(r.max_vmas, 16_384);
            assert_eq!((r.pids_limit, r.hostname.as_str(), r.arch.as_str()), (4096, "wasmos", "wasm64"));
            assert!(!r.init, "no built-in init unless asked for");
            assert_eq!(r.network, "none");
            assert_eq!(r.command, vec!["/bin/sh", "-c", "echo hi"]);
        } else {
            panic!("expected Run subcommand");
        }
    }

    let custom_ts = Cli::try_parse_from([
        "wasmos",
        "run",
        "--cpus",
        "4",
        "--task-size",
        "64g",
        "--max-vmas",
        "65530",
        "--pids-limit",
        "77",
        "--hostname",
        "edge-7",
        "--arch",
        "arm64",
        "--cache-dir",
        "/tmp/custom-wasmos-cache",
        "wasmos",
        "/bin/true",
    ]);
    assert!(matches!(
        custom_ts,
        Ok(Cli { command: Commands::Run(r), .. })
            if r.cpus == "4"
                && r.task_size == "64g"
                && r.max_vmas == 65_530
                && r.pids_limit == 77
                && r.hostname == "edge-7"
                && r.arch == "arm64"
                && r.cache_dir == Some(PathBuf::from("/tmp/custom-wasmos-cache"))
                && !r.no_cache
    ));

    let init = Cli::try_parse_from(["wasmos", "run", "--init", "--rm", "wasmos", "/bin/sh", "--init"]);
    assert!(matches!(
        init,
        Ok(Cli { command: Commands::Run(r), .. })
            if r.init && r.rm && r.command == ["/bin/sh", "--init"]
    ));

    assert_eq!(
        resolve_cache_dir(Some(Path::new("/tmp/custom-wasmos-cache")), true),
        None
    );
    if env::var("WASMOS_NO_CACHE").is_err() {
        assert_eq!(
            resolve_cache_dir(Some(Path::new("/tmp/custom-wasmos-cache")), false),
            Some(PathBuf::from("/tmp/custom-wasmos-cache"))
        );
    }

    assert_eq!(parse_crash_log_mode("pid1"), Ok(CrashLogMode::Pid1));
    assert_eq!(parse_crash_log_mode("all"), Ok(CrashLogMode::All));
    assert_eq!(parse_crash_log_mode("off"), Ok(CrashLogMode::Off));
    assert_eq!(parse_crash_log_mode("0"), Ok(CrashLogMode::Off));
    assert!(parse_crash_log_mode("bogus").is_err());

    assert_eq!(parse_oom_policy("kill-os"), Ok(OomPolicy::KillOs));
    assert_eq!(parse_oom_policy("fail"), Ok(OomPolicy::Fail));
    assert!(parse_oom_policy("bogus").is_err());

    let inspect_parsed = Cli::try_parse_from([
        "wasmos",
        "inspect",
        "wasmos:v2",
        "--exe",
        "/bin/busybox",
    ]);
    assert!(matches!(
        inspect_parsed,
        Ok(Cli { command: Commands::Inspect { image, exe }, .. })
            if image == "wasmos:v2" && exe.as_deref() == Some("/bin/busybox")
    ));
}

#[test]
fn resolves_daemon_mode_routing_and_management_subcommands() {
    use crate::client::resolve_run_target;
    use crate::manage::parse_signal_spec;

    let parse_run = |argv: &[&str]| match Cli::try_parse_from(argv) {
        Ok(Cli {
            command: Commands::Run(r),
            ..
        }) => *r,
        _ => panic!("expected Run subcommand for {argv:?}"),
    };

    // Under default `--daemon=auto`, ephemeral foreground `--rm` runs in-process.
    let eph = parse_run(&["wasmos", "run", "--rm", "wasmos", "/bin/true"]);
    assert_eq!(resolve_run_target(&eph), Ok(RunTarget::InProcess));

    // `--daemon=yes` always routes to the daemon, even with `--rm`.
    let forced = parse_run(&[
        "wasmos",
        "run",
        "--daemon=yes",
        "--rm",
        "wasmos",
        "/bin/true",
    ]);
    assert_eq!(resolve_run_target(&forced), Ok(RunTarget::Daemon));

    // `--no-daemon` and `--daemon=no` force in-process and reject `-d` or named networks.
    let no_daemon = parse_run(&["wasmos", "run", "--no-daemon", "wasmos", "/bin/true"]);
    assert_eq!(resolve_run_target(&no_daemon), Ok(RunTarget::InProcess));
    let no_daemon_d = parse_run(&["wasmos", "run", "--no-daemon", "-d", "wasmos", "/bin/true"]);
    assert!(resolve_run_target(&no_daemon_d).is_err());
    let no_daemon_net = parse_run(&[
        "wasmos",
        "run",
        "--daemon=no",
        "--rm",
        "--network",
        "appnet",
        "wasmos",
        "/bin/true",
    ]);
    assert!(resolve_run_target(&no_daemon_net).is_err());

    // `--daemon` and `--no-daemon` conflict.
    assert!(
        Cli::try_parse_from(["wasmos", "run", "--daemon=yes", "--no-daemon", "wasmos"]).is_err()
    );

    // `--network-alias` is rejected on built-in network modes.
    let bad_alias = parse_run(&[
        "wasmos",
        "run",
        "--rm",
        "--network",
        "bridge",
        "--network-alias",
        "web",
        "wasmos",
    ]);
    assert!(resolve_run_target(&bad_alias).is_err());

    #[cfg(unix)]
    {
        // Under `auto`, retained (no `--rm`), `-d`, and named virtual networks use the daemon.
        let retained = parse_run(&["wasmos", "run", "wasmos", "/bin/true"]);
        assert_eq!(resolve_run_target(&retained), Ok(RunTarget::Daemon));
        let detached = parse_run(&["wasmos", "run", "-d", "--rm", "wasmos", "/bin/true"]);
        assert_eq!(resolve_run_target(&detached), Ok(RunTarget::Daemon));
        let vnet = parse_run(&[
            "wasmos",
            "run",
            "--rm",
            "--network",
            "appnet",
            "--network-alias",
            "api",
            "wasmos",
            "/bin/true",
        ]);
        assert_eq!(resolve_run_target(&vnet), Ok(RunTarget::Daemon));
    }

    // Global `--socket` works before and after subcommands.
    let ps = Cli::try_parse_from(["wasmos", "ps", "-a", "--json", "--socket", "/tmp/w.sock"]);
    assert!(matches!(
        ps,
        Ok(Cli {
            socket: Some(ref s),
            command: Commands::Ps(ref a),
            ..
        }) if s == Path::new("/tmp/w.sock") && a.all && a.json
    ));
    let net_create = Cli::try_parse_from([
        "wasmos",
        "--socket",
        "/tmp/w.sock",
        "network",
        "create",
        "appnet",
    ]);
    assert!(matches!(
        net_create,
        Ok(Cli {
            socket: Some(ref s),
            command: Commands::Network(NetworkArgs {
                action: NetworkAction::Create { ref name }
            }),
            ..
        }) if s == Path::new("/tmp/w.sock") && name == "appnet"
    ));

    // Signal specs.
    assert_eq!(parse_signal_spec("KILL"), Ok(9));
    assert_eq!(parse_signal_spec("SIGTERM"), Ok(15));
    assert_eq!(parse_signal_spec("usr1"), Ok(10));
    assert_eq!(parse_signal_spec("15"), Ok(15));
    assert!(parse_signal_spec("0").is_err());
    assert!(parse_signal_spec("65").is_err());
    assert!(parse_signal_spec("BOGUS").is_err());
}
