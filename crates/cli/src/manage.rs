//! Daemon management CLI subcommands (`ps`, `attach`, `start`, `stop`, `kill`, `rm`, `wait`,
//! `network`) (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-07).

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use wasmos_daemon::{Client, DaemonPaths, OsLifecycleState, OsSummary, SpawnConfig};
#[cfg(unix)]
use wasmos_kernel::tty::WinSize;

use crate::args::{
    AttachArgs, KillArgs, NetworkAction, NetworkArgs, PsArgs, RmArgs, StopArgs, format_size,
};
#[cfg(unix)]
use crate::attach::{AttachOutcome, pump_attached_console};
#[cfg(unix)]
use crate::host_signals::SignalProxy;
#[cfg(unix)]
use crate::terminal::{RawTerminalGuard, query_host_winsize};

/// Parses a Linux signal name (e.g. `TERM`, `SIGTERM`, `KILL`) or numeric signal (`1..=64`).
pub(crate) fn parse_signal_spec(spec: &str) -> Result<u8, String> {
    let trimmed = spec.trim();
    if let Ok(num) = trimmed.parse::<u8>() {
        if (1..=64).contains(&num) {
            return Ok(num);
        }
        return Err(format!(
            "signal number `{num}` out of range (expected 1..=64)"
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    let sig = match name {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" | "IOT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "CONT" => 18,
        "STOP" => 19,
        "TSTP" => 20,
        "WINCH" => 28,
        _ => return Err(format!("unsupported signal `{spec}`")),
    };
    Ok(sig)
}

async fn connect_existing(store_dir: &Path, socket: Option<&Path>) -> Result<Client, String> {
    let paths = DaemonPaths::resolve(socket, store_dir);
    Client::connect(&paths.socket).await.map_err(|e| {
        format!(
            "cannot connect to daemon at `{}`: {e} (is `wasmosd` running?)",
            paths.socket.display()
        )
    })
}

fn state_label(state: OsLifecycleState) -> &'static str {
    match state {
        OsLifecycleState::Created => "created",
        OsLifecycleState::Starting => "starting",
        OsLifecycleState::Running => "running",
        OsLifecycleState::ShuttingDown => "stopping",
        OsLifecycleState::Ended => "ended",
    }
}

fn print_ps_table(oses: &[OsSummary]) {
    println!(
        "{:<6} {:<18} {:<10} {:<5} {:<16} {:<6} COMMAND",
        "ID", "NAME", "STATE", "CPUS", "MEMORY", "EXIT"
    );
    for os in oses {
        let name = os.name.as_deref().unwrap_or("-");
        let mem = format!(
            "{}/{}",
            format_size(os.memory_used),
            format_size(os.memory_max)
        );
        let exit = os
            .exit_code
            .map_or_else(|| "-".to_string(), |c| c.to_string());
        let cmd = os.argv.join(" ");
        println!(
            "{:<6} {:<18} {:<10} {:<5} {:<16} {:<6} {}",
            os.id,
            name,
            state_label(os.state),
            os.vcpus,
            mem,
            exit,
            cmd
        );
    }
}

pub(crate) async fn cmd_ps(
    store_dir: &Path,
    socket: Option<&Path>,
    args: PsArgs,
) -> Result<u8, String> {
    let paths = DaemonPaths::resolve(socket, store_dir);
    let mut oses = match Client::connect(&paths.socket).await {
        Ok(mut client) => client.list().await.map_err(|e| e.to_string())?,
        Err(_) => Vec::new(),
    };
    if !args.all {
        oses.retain(|os| os.state != OsLifecycleState::Ended);
    }
    if args.json {
        let text = serde_json::to_string_pretty(&oses).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        print_ps_table(&oses);
    }
    Ok(0)
}

pub(crate) async fn cmd_attach(
    store_dir: &Path,
    socket: Option<&Path>,
    args: AttachArgs,
) -> Result<u8, String> {
    #[cfg(unix)]
    {
        let client = connect_existing(store_dir, socket).await?;
        let mut attached = client
            .attach(&args.target, !args.no_replay)
            .await
            .map_err(|e| e.to_string())?;
        let raw_guard = RawTerminalGuard::enter_if_tty(attached.tty);
        let raw_tty = raw_guard.is_raw();
        let initial_winsize = if raw_tty {
            let ws = query_host_winsize();
            let _ = attached.send_resize(ws.into()).await;
            ws
        } else {
            WinSize::default()
        };
        let signals = SignalProxy::spawn();
        let pump = pump_attached_console(
            attached,
            &signals,
            !args.no_stdin,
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
                if let Some(note) = ex.outcome.note() {
                    let _ = writeln!(io::stderr(), "wasmos: {note}");
                }
                Ok(u8::try_from(ex.exit_code).unwrap_or(1))
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (store_dir, socket, args);
        Err("`wasmos attach` requires a Unix host".to_string())
    }
}

pub(crate) async fn cmd_start(
    store_dir: &Path,
    socket: Option<&Path>,
    target: &str,
) -> Result<u8, String> {
    let mut client = connect_existing(store_dir, socket).await?;
    let os = client.start(target).await.map_err(|e| e.to_string())?;
    println!("{}", os.id);
    Ok(0)
}

pub(crate) async fn cmd_stop(
    store_dir: &Path,
    socket: Option<&Path>,
    args: StopArgs,
) -> Result<u8, String> {
    let mut client = connect_existing(store_dir, socket).await?;
    let grace = (args.time > 0).then(|| Duration::from_secs(args.time));
    for target in &args.targets {
        client.stop(target, grace).await.map_err(|e| e.to_string())?;
        println!("{target}");
    }
    Ok(0)
}

pub(crate) async fn cmd_kill(
    store_dir: &Path,
    socket: Option<&Path>,
    args: KillArgs,
) -> Result<u8, String> {
    let sig = parse_signal_spec(&args.signal)?;
    let mut client = connect_existing(store_dir, socket).await?;
    for target in &args.targets {
        client
            .signal(target, sig, args.pid)
            .await
            .map_err(|e| e.to_string())?;
        println!("{target}");
    }
    Ok(0)
}

pub(crate) async fn cmd_rm(
    store_dir: &Path,
    socket: Option<&Path>,
    args: RmArgs,
) -> Result<u8, String> {
    let mut client = connect_existing(store_dir, socket).await?;
    for target in &args.targets {
        client
            .delete(target, args.force)
            .await
            .map_err(|e| e.to_string())?;
        println!("{target}");
    }
    Ok(0)
}

pub(crate) async fn cmd_wait(
    store_dir: &Path,
    socket: Option<&Path>,
    targets: &[String],
) -> Result<u8, String> {
    let mut client = connect_existing(store_dir, socket).await?;
    for target in targets {
        let res = client.wait(target).await.map_err(|e| e.to_string())?;
        println!("{}", res.exit_code);
    }
    Ok(0)
}

pub(crate) async fn cmd_network(
    store_dir: &Path,
    socket: Option<&Path>,
    args: NetworkArgs,
) -> Result<u8, String> {
    match args.action {
        NetworkAction::Create { name } => {
            let paths = DaemonPaths::resolve(socket, store_dir);
            let spawn_cfg = SpawnConfig::new(paths, store_dir.to_path_buf());
            let mut client = Client::connect_or_start(&spawn_cfg)
                .await
                .map_err(|e| e.to_string())?;
            client
                .create_network(&name)
                .await
                .map_err(|e| e.to_string())?;
            println!("{name}");
            Ok(0)
        }
        NetworkAction::Rm { name } => {
            let mut client = connect_existing(store_dir, socket).await?;
            client
                .delete_network(&name)
                .await
                .map_err(|e| e.to_string())?;
            println!("{name}");
            Ok(0)
        }
        NetworkAction::Ls { json } => {
            let paths = DaemonPaths::resolve(socket, store_dir);
            let networks = match Client::connect(&paths.socket).await {
                Ok(mut client) => client.list_networks().await.map_err(|e| e.to_string())?,
                Err(_) => Vec::new(),
            };
            if json {
                let text = serde_json::to_string_pretty(&networks).map_err(|e| e.to_string())?;
                println!("{text}");
            } else {
                println!("NAME");
                for name in networks {
                    println!("{name}");
                }
            }
            Ok(0)
        }
    }
}
