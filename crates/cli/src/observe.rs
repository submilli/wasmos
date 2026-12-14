//! `wasmos stats` and `wasmos events` CLI subcommands (`docs/arch.md` §13.5;
//! `docs/arch-plan.md` M8-08).

#![forbid(unsafe_code)]

use std::path::Path;

use clap::Args;
use wasmos_daemon::{
    Client, DaemonPaths, OsEventInfo, OsEventKindInfo, OsLifecycleState, OsStatsInfo,
};

use crate::args::format_size;

#[derive(Args)]
pub(crate) struct StatsArgs {
    /// OS ID or name (omit to show stats for all active OSes).
    pub(crate) target: Option<String>,
    /// Output full JSON statistics (CPU, memory, OOM, scheduler, kernel lock).
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct EventsArgs {
    /// OS ID or name.
    pub(crate) target: String,
    /// Only return events with sequence number greater than `SINCE`.
    #[arg(long)]
    pub(crate) since: Option<u64>,
    /// Output events as JSON.
    #[arg(long)]
    pub(crate) json: bool,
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

fn format_duration_ms(ns: u64) -> String {
    let ms = ns / 1_000_000;
    if ms >= 1_000 {
        let secs = ms / 1_000;
        let rem = (ms % 1_000) / 10;
        format!("{secs}.{rem:02}s")
    } else {
        format!("{ms}ms")
    }
}

fn print_stats_table(list: &[OsStatsInfo]) {
    println!(
        "{:<6} {:<16} {:<9} {:<9} {:<26} {:<6} {:<8} RUNQ",
        "ID", "NAME", "STATE", "CPU", "MEM (USED/LIMIT PEAK)", "OOM", "CTXSW"
    );
    for s in list {
        let name = s.name.as_deref().unwrap_or("-");
        let mem = format!(
            "{}/{} ({})",
            format_size(s.memory_used),
            format_size(s.memory_limit),
            format_size(s.memory_peak)
        );
        println!(
            "{:<6} {:<16} {:<9} {:<9} {:<26} {:<6} {:<8} {}/{}",
            s.id,
            name,
            state_label(s.state),
            format_duration_ms(s.cpu_time_ns),
            mem,
            s.oom_count,
            s.scheduler.context_switches,
            s.scheduler.run_queue_len,
            s.scheduler.run_queue_max_len
        );
    }
}

fn format_event_kind(kind: &OsEventKindInfo) -> String {
    match kind {
        OsEventKindInfo::Created {
            vcpus,
            memory_limit,
        } => format!("created vcpus={vcpus} memory_limit={}", format_size(*memory_limit)),
        OsEventKindInfo::Started { main_pid } => format!("started main_pid={main_pid}"),
        OsEventKindInfo::Signal { signal, pid } => match pid {
            Some(p) => format!("signal sig={signal} pid={p}"),
            None => format!("signal sig={signal}"),
        },
        OsEventKindInfo::Oom {
            used,
            limit,
            count,
            kill,
            detail,
        } => {
            let mut s = format!(
                "oom count={count} kill={kill} used={} limit={}",
                format_size(*used),
                format_size(*limit)
            );
            if let Some(d) = detail {
                s.push_str(" detail=");
                s.push_str(d);
            }
            s
        }
        OsEventKindInfo::ShutdownRequested { grace_ms } => match grace_ms {
            Some(ms) => format!("shutdown_requested grace={ms}ms"),
            None => "shutdown_requested immediate".to_string(),
        },
        OsEventKindInfo::Ended { outcome } => match outcome {
            Some(o) => format!("ended outcome={o:?}"),
            None => "ended".to_string(),
        },
    }
}

fn print_events(events: &[OsEventInfo]) {
    for ev in events {
        println!(
            "#{:<4} {:>8}  {}",
            ev.seq,
            format_duration_ms(ev.elapsed_ns),
            format_event_kind(&ev.kind)
        );
    }
}

pub(crate) async fn cmd_stats(
    store_dir: &Path,
    socket: Option<&Path>,
    args: StatsArgs,
) -> Result<u8, String> {
    let paths = DaemonPaths::resolve(socket, store_dir);
    if let Some(target) = &args.target {
        let mut client = Client::connect(&paths.socket).await.map_err(|e| {
            format!(
                "cannot connect to daemon at `{}`: {e} (is `wasmosd` running?)",
                paths.socket.display()
            )
        })?;
        let stats = client.stats(target).await.map_err(|e| e.to_string())?;
        if args.json {
            let text = serde_json::to_string_pretty(&stats).map_err(|e| e.to_string())?;
            println!("{text}");
        } else {
            print_stats_table(&[stats]);
        }
        return Ok(0);
    }

    let list = match Client::connect(&paths.socket).await {
        Ok(mut client) => {
            let oses = client.list().await.map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for os in oses {
                if os.state != OsLifecycleState::Ended {
                    if let Ok(s) = client.stats(&os.id.to_string()).await {
                        out.push(s);
                    }
                }
            }
            out
        }
        Err(_) => Vec::new(),
    };
    if args.json {
        let text = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        print_stats_table(&list);
    }
    Ok(0)
}

pub(crate) async fn cmd_events(
    store_dir: &Path,
    socket: Option<&Path>,
    args: EventsArgs,
) -> Result<u8, String> {
    let paths = DaemonPaths::resolve(socket, store_dir);
    let mut client = Client::connect(&paths.socket).await.map_err(|e| {
        format!(
            "cannot connect to daemon at `{}`: {e} (is `wasmosd` running?)",
            paths.socket.display()
        )
    })?;
    let events = client
        .events(&args.target, args.since)
        .await
        .map_err(|e| e.to_string())?;
    if args.json {
        let text = serde_json::to_string_pretty(&events).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        print_events(&events);
    }
    Ok(0)
}
