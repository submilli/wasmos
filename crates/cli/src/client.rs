//! Daemon-backed `wasmos run` execution and `--daemon=auto|yes|no` routing
//! (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-07).

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use wasmos_daemon::{
    Client, CreateSpec, DaemonPaths, MountSpec, NetModeSpec, PullPolicy, RootfsSpec, SpawnConfig,
    WaitResult,
};
use wasmos_kernel::tty::WinSize;
use wasmos_oci::ImageStore;

use crate::args::{
    CrashLogMode, DaemonMode, RunArgs, RunTarget, parse_cpus, parse_memory_bytes, parse_oom_policy,
    parse_volume_spec, resolve_crash_log_mode, resolve_image_ref,
};
#[cfg(unix)]
use crate::attach::{AttachOutcome, pump_attached_console};
use crate::commands::ensure_env_base_image;
#[cfg(unix)]
use crate::host_signals::SignalProxy;
#[cfg(unix)]
use crate::terminal::{RawTerminalGuard, query_host_winsize};

/// Returns `true` for the built-in `--network` modes (`bridge`, `none`, `host`, and aliases).
pub(crate) fn is_builtin_network(mode: &str) -> bool {
    matches!(mode, "bridge" | "default" | "none" | "isolated" | "host")
}

/// Decides whether `wasmos run` executes in-process or via the on-demand background daemon.
pub(crate) fn resolve_run_target(args: &RunArgs) -> Result<RunTarget, String> {
    let mode = if args.no_daemon {
        DaemonMode::No
    } else {
        args.daemon.unwrap_or(DaemonMode::Auto)
    };
    let named_net = !is_builtin_network(&args.network);
    if !args.network_alias.is_empty() && !named_net {
        return Err(
            "`--network-alias` is only valid with a named virtual network (`--network <name>`)"
                .to_string(),
        );
    }
    match mode {
        DaemonMode::No => {
            if args.detach {
                return Err(
                    "`--detach` requires the background daemon; remove `--no-daemon` / `--daemon=no`"
                        .to_string(),
                );
            }
            if named_net {
                return Err(format!(
                    "named virtual network `{}` requires the background daemon; remove `--no-daemon` / `--daemon=no`",
                    args.network
                ));
            }
            Ok(RunTarget::InProcess)
        }
        DaemonMode::Yes => Ok(RunTarget::Daemon),
        DaemonMode::Auto => {
            #[cfg(unix)]
            {
                if args.detach || named_net || !args.rm {
                    Ok(RunTarget::Daemon)
                } else {
                    Ok(RunTarget::InProcess)
                }
            }
            #[cfg(not(unix))]
            {
                if args.detach || named_net {
                    Err(
                        "detached containers and named virtual networks require the Unix background daemon"
                            .to_string(),
                    )
                } else {
                    Ok(RunTarget::InProcess)
                }
            }
        }
    }
}

fn parse_pull_policy(spec: &str) -> Result<PullPolicy, String> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "missing" => Ok(PullPolicy::Missing),
        "always" => Ok(PullPolicy::Always),
        "never" => Ok(PullPolicy::Never),
        other => Err(format!(
            "unsupported --pull policy `{other}` (expected `missing`, `always`, or `never`)"
        )),
    }
}

fn absolutize_host_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

fn resolve_client_env(overrides: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(overrides.len());
    for item in overrides {
        if item.contains('=') {
            out.push(item.clone());
        } else if let Ok(val) = env::var(item) {
            out.push(format!("{item}={val}"));
        }
    }
    out
}

fn build_create_spec(
    store: &ImageStore,
    args: &RunArgs,
    raw_tty: bool,
    winsize: WinSize,
) -> Result<CreateSpec, String> {
    let mem_limit = parse_memory_bytes(&args.memory)?;
    let oom_policy = parse_oom_policy(&args.oom_policy)?;
    let cpus = parse_cpus(&args.cpus)?;
    let pull_policy = parse_pull_policy(&args.pull_policy)?;

    let mut image_ref = resolve_image_ref(store, &args.image);
    if Path::new(&image_ref).is_file() {
        image_ref = absolutize_host_path(Path::new(&image_ref))
            .to_string_lossy()
            .into_owned();
    }

    let mut mounts = Vec::with_capacity(args.volumes.len());
    for v in &args.volumes {
        let (host_path, guest_path, read_only) = parse_volume_spec(v)?;
        mounts.push(MountSpec {
            host_path: absolutize_host_path(&host_path),
            guest_path,
            read_only,
        });
    }

    let net_mode = match args.network.as_str() {
        "bridge" | "default" => NetModeSpec::Bridge,
        "none" | "isolated" => NetModeSpec::None,
        "host" => NetModeSpec::Host,
        named => NetModeSpec::Named {
            network: named.to_string(),
            aliases: args.network_alias.clone(),
        },
    };

    Ok(CreateSpec {
        name: args.name.clone(),
        rm: args.rm,
        rootfs: RootfsSpec::Image {
            reference: image_ref,
            pull_policy,
        },
        files: Vec::new(),
        symlinks: Vec::new(),
        mounts,
        argv: args.command.clone(),
        entrypoint: args.entrypoint.clone(),
        env: resolve_client_env(&args.env),
        cwd: args.workdir.clone(),
        init: args.init,
        vcpus: cpus,
        memory_max: mem_limit,
        oom_policy: oom_policy.into(),
        max_vmas: args.max_vmas,
        pids_max: args.pids_limit,
        hostname: args.hostname.clone(),
        machine: args.arch.clone(),
        net_mode,
        net_allow: args.net_allow.clone(),
        net_deny: args.net_deny.clone(),
        publish: args.publish.clone(),
        dns: args.dns.clone(),
        tty: args.tty,
        raw_tty,
        open_stdin: args.interactive,
        winsize: winsize.into(),
        stdin: Vec::new(),
    })
}

fn print_wait_diagnostics(res: &WaitResult, mode: CrashLogMode) {
    match mode {
        CrashLogMode::Pid1 => {
            if let Some(crash) = &res.main_crash {
                let _ = writeln!(io::stderr(), "{crash}");
            }
        }
        CrashLogMode::All => {
            for crash in &res.crashes {
                let _ = writeln!(io::stderr(), "{crash}");
            }
        }
        CrashLogMode::Off => {}
    }
    for refusal in &res.fork_refusals {
        let _ = writeln!(io::stderr(), "{refusal}");
    }
    if let Some(note) = res.outcome.note() {
        let _ = writeln!(io::stderr(), "wasmos: {note}");
    }
    let _ = io::stderr().flush();
}

/// Runs an OS via the on-demand background daemon (foreground or `-d` detached).
pub(crate) async fn run_via_daemon(
    store: &ImageStore,
    store_dir: &Path,
    socket: Option<&Path>,
    args: RunArgs,
) -> Result<u8, String> {
    ensure_env_base_image(store);
    let crash_log_mode = resolve_crash_log_mode(args.crash_log.as_deref())?;

    let paths = DaemonPaths::resolve(socket, store_dir);
    let mut spawn_cfg = SpawnConfig::new(paths, store_dir.to_path_buf());
    spawn_cfg.cache_dir.clone_from(&args.cache_dir);
    spawn_cfg.no_cache = args.no_cache;

    let mut client = Client::connect_or_start(&spawn_cfg)
        .await
        .map_err(|e| e.to_string())?;

    if args.detach {
        let spec = build_create_spec(store, &args, false, WinSize::default())?;
        let created = client.create(spec).await.map_err(|e| e.to_string())?;
        let target = created.id.to_string();
        if let Err(e) = client.start(&target).await {
            if args.rm {
                let _ = client.delete(&target, true).await;
            }
            return Err(e.to_string());
        }
        println!("{}", created.id);
        return Ok(0);
    }

    #[cfg(unix)]
    {
        let raw_guard = RawTerminalGuard::enter_if_tty(args.tty);
        let raw_tty = raw_guard.is_raw();
        let initial_winsize = if args.tty {
            query_host_winsize()
        } else {
            WinSize::default()
        };
        let spec = build_create_spec(store, &args, raw_tty, initial_winsize)?;
        let signals = SignalProxy::spawn();

        let created = client.create(spec).await.map_err(|e| e.to_string())?;
        let target = created.id.to_string();
        let attached = match client.attach(&target, false).await {
            Ok(a) => a,
            Err(e) => {
                if args.rm {
                    let _ = client.delete(&target, true).await;
                }
                return Err(e.to_string());
            }
        };
        if let Err(e) = client.start(&target).await {
            drop(attached);
            if args.rm {
                let _ = client.delete(&target, true).await;
            }
            return Err(e.to_string());
        }

        let pump = pump_attached_console(
            attached,
            &signals,
            args.interactive,
            raw_tty,
            initial_winsize,
            raw_tty,
        )
        .await;
        drop(signals);
        drop(raw_guard);

        match pump? {
            AttachOutcome::Detached => Ok(0),
            AttachOutcome::Exited(ex) => {
                if let Ok(wait_res) = client.wait(&target).await {
                    print_wait_diagnostics(&wait_res, crash_log_mode);
                    Ok(u8::try_from(wait_res.exit_code).unwrap_or(1))
                } else {
                    if let Some(note) = ex.outcome.note() {
                        let _ = writeln!(io::stderr(), "wasmos: {note}");
                    }
                    Ok(u8::try_from(ex.exit_code).unwrap_or(1))
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (crash_log_mode, client);
        Err("foreground daemon attach requires a Unix host".to_string())
    }
}
