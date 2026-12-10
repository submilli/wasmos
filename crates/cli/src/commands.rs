//! Subcommand handlers (`pull`, `run`, `images`, `load`, `import`, `tag`, `inspect`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_kernel::net::{NetworkConfig, NetworkMode, PortMapping};
use wasmos_kernel::tty::WinSize;
use wasmos_oci::{ImageStore, OciRuntimeConfig};
use wasmos_vm::{
    host_mapping_shortfall, Console, Host, OsConfig, OsOutcome, VmInputEvent,
    DEFAULT_MODULE_CACHE_BYTES,
};

use crate::args::{
    format_size, merge_env, parse_bind_mount, parse_cpus, parse_memory_bytes, parse_oom_policy,
    parse_task_size_bytes, resolve_cache_dir, resolve_crash_log_mode, resolve_image_ref,
    CrashLogMode, RunArgs, DEFAULT_BASE_IMAGE,
};
use crate::host_signals::SignalProxy;
use crate::terminal::{query_host_winsize, raise_descriptor_limit, RawTerminalGuard};

pub(crate) fn ensure_env_base_image(store: &ImageStore) {
    let Ok(raw_path) = env::var("WASMOS_BASE_IMAGE_TAR") else {
        return;
    };
    let path = PathBuf::from(raw_path);
    if !path.is_file() {
        return;
    }
    if let Ok(bytes) = fs::read(&path) {
        if store.load_oci_or_docker_archive(&bytes).is_err() {
            let _ = store.import_rootfs_archive(
                DEFAULT_BASE_IMAGE,
                &bytes,
                OciRuntimeConfig::default(),
            );
        }
    }
}

pub(crate) fn cmd_pull(store: &ImageStore, image: &str) -> Result<u8, String> {
    let resolved = resolve_image_ref(store, image);
    let info = store.pull(&resolved, &mut |line| {
        let _ = writeln!(io::stderr(), "{line}");
    })?;
    println!("Status: Downloaded image for {}", info.reference.display());
    Ok(0)
}

pub(crate) async fn cmd_run(store: &ImageStore, args: RunArgs) -> Result<u8, String> {
    let _ = (args.rm, &args.name);

    ensure_env_base_image(store);
    let image_ref = resolve_image_ref(store, args.image.as_str());
    let image_ref = image_ref.as_str();

    if !Path::new(image_ref).is_file() {
        let should_pull = match args.pull_policy.as_str() {
            "always" => true,
            "never" => false,
            _ => !store.has_reference(image_ref),
        };
        if should_pull {
            if args.pull_policy != "always" {
                let _ = writeln!(io::stderr(), "Unable to find image '{image_ref}' locally");
            }
            store.pull(image_ref, &mut |line| {
                let _ = writeln!(io::stderr(), "{line}");
            })?;
        }
    }

    let mem_limit = parse_memory_bytes(&args.memory)?;
    let oom_policy = parse_oom_policy(&args.oom_policy)?;
    let cpus = parse_cpus(&args.cpus)?;
    let task_size = parse_task_size_bytes(&args.task_size)?;
    let crash_log_mode = resolve_crash_log_mode(args.crash_log.as_deref())?;
    let mut binds = Vec::with_capacity(args.volumes.len());
    for v in &args.volumes {
        binds.push(parse_bind_mount(v)?);
    }
    if !binds.is_empty() {
        raise_descriptor_limit();
    }

    let net_mode = match args.network.as_str() {
        "bridge" | "default" => NetworkMode::Bridge,
        "host" => NetworkMode::Host,
        "none" | "isolated" => NetworkMode::None,
        other => {
            return Err(format!(
                "unsupported --network mode `{other}` (expected `bridge`, `host`, or `none`)"
            ))
        }
    };
    let mut published_ports = Vec::with_capacity(args.publish.len());
    for p in &args.publish {
        published_ports.push(PortMapping::parse(p)?);
    }
    let mut dns_servers = Vec::new();
    for d in &args.dns {
        let ip = d
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid --dns IP `{d}`"))?;
        dns_servers.push(ip);
    }
    if dns_servers.is_empty() && net_mode.allows_external() {
        // Discover usable upstream DNS servers from host `/etc/resolv.conf`, plus public fallbacks.
        if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                if let Some(rest) = line.trim().strip_prefix("nameserver") {
                    if let Some(tok) = rest.split_whitespace().next() {
                        if let Ok(ip) = tok.parse::<IpAddr>() {
                            if !ip.is_loopback() || net_mode == NetworkMode::Host {
                                dns_servers.push(ip);
                            }
                        }
                    }
                }
            }
        }
        if dns_servers.is_empty() {
            dns_servers.push(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
            dns_servers.push(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        }
    }
    let network = NetworkConfig {
        mode: net_mode,
        published_ports,
        dns_servers,
    };

    let (base_image, oci_cfg, _) = store.load(image_ref)?;

    let mut argv = Vec::new();
    if let Some(ep) = &args.entrypoint {
        if !ep.is_empty() {
            argv.push(ep.clone());
        }
    } else {
        argv.extend_from_slice(&oci_cfg.entrypoint);
    }
    if !args.command.is_empty() {
        argv.extend_from_slice(&args.command);
    } else if argv.is_empty() {
        argv.extend_from_slice(&oci_cfg.cmd);
    }
    if argv.is_empty() {
        argv.push("/bin/bash".to_string());
    }

    let env = merge_env(&oci_cfg.env, &args.env);
    let workdir = args.workdir.unwrap_or_else(|| oci_cfg.working_dir.clone());

    let cache_dir = resolve_cache_dir(args.cache_dir.as_deref(), args.no_cache);
    let host = Arc::new(
        Host::with_task_size(cache_dir.as_deref(), DEFAULT_MODULE_CACHE_BYTES, task_size)
            .map_err(|e| e.to_string())?,
    );
    if let Some(short) = host_mapping_shortfall(mem_limit, args.max_vmas) {
        let _ = writeln!(
            io::stderr(),
            "wasmos: warning: the host allows {} mappings (vm.max_map_count), but an OS with this \
             memory limit can need {}; a guest that fragments its address space may get ENOMEM. \
             Raise it with `sysctl -w vm.max_map_count={}`, or lower --memory or --max-vmas.",
            short.host_limit, short.worst_case, short.worst_case
        );
    }

    let raw_guard = RawTerminalGuard::enter_if_tty(args.tty);
    let raw_host_tty = raw_guard.is_raw();
    let initial_winsize = if args.tty {
        query_host_winsize()
    } else {
        WinSize::default()
    };

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    if args.interactive {
        let tx_stdin = in_tx.clone();
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0_u8; 1024];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx_stdin.send(VmInputEvent::Eof);
                        break;
                    }
                    Ok(n) => {
                        let chunk = buf.get(..n).unwrap_or(&[]).to_vec();
                        if tx_stdin.send(VmInputEvent::Input(chunk)).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => {
                        let _ = tx_stdin.send(VmInputEvent::Eof);
                        break;
                    }
                }
            }
        });
    } else {
        let _ = in_tx.send(VmInputEvent::Eof);
    }

    let resize_handle = if raw_host_tty {
        let tx_resize = in_tx.clone();
        Some(tokio::spawn(async move {
            let mut prev = initial_winsize;
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let cur = query_host_winsize();
                if cur != prev {
                    prev = cur;
                    if tx_resize.send(VmInputEvent::Resize(cur)).is_err() {
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };
    drop(in_tx);

    let out_writer = tokio::spawn(async move {
        let mut stdout = io::stdout();
        while let Some(chunk) = out_rx.recv().await {
            let _ = stdout.write_all(&chunk);
            let _ = stdout.flush();
        }
    });

    let os = host
        .create_os(OsConfig {
            rootfs: base_image,
            mounts: binds,
            argv,
            env,
            cwd: workdir,
            init: args.init,
            vcpus: cpus,
            memory_max: mem_limit,
            oom_policy,
            max_vmas: args.max_vmas,
            net: network,
            console: Console {
                tty: args.tty,
                raw: raw_host_tty,
                winsize: initial_winsize,
                stdin: Vec::new(),
                input: Some(in_rx),
                output: Some(out_tx),
            },
            ..OsConfig::default()
        })
        .map_err(|e| e.to_string())?;
    let signals = SignalProxy::spawn();
    let result = match os.start().await {
        Ok(handle) => {
            signals.attach(handle.os());
            Ok(handle.wait().await)
        }
        Err(e) => Err(e),
    };
    if let Some(h) = resize_handle {
        h.abort();
    }
    drop(signals);
    let _ = out_writer.await;
    drop(raw_guard);

    let out = result.map_err(|e| e.to_string())?;
    match crash_log_mode {
        CrashLogMode::Pid1 => {
            if let Some(crash) = out.main_crash() {
                let _ = writeln!(io::stderr(), "{crash}");
            }
        }
        CrashLogMode::All => {
            for crash in &out.crashes {
                let _ = writeln!(io::stderr(), "{crash}");
            }
        }
        CrashLogMode::Off => {}
    }
    for refusal in &out.fork_refusals {
        let _ = writeln!(io::stderr(), "{refusal}");
    }
    if let Some(note) = outcome_note(&out.outcome) {
        let _ = writeln!(io::stderr(), "wasmos: {note}");
    }
    Ok(exit_status(&out.outcome))
}

/// What `wasmos run` says on stderr about how the OS ended, when the command's own exit status
/// does not tell it (`docs/arch.md` §12.3).
pub(crate) fn outcome_note(outcome: &OsOutcome) -> Option<String> {
    match outcome {
        OsOutcome::Exited(_) | OsOutcome::Signaled(_) | OsOutcome::Shutdown => None,
        OsOutcome::Deadlocked => Some("OS deadlocked".to_string()),
        OsOutcome::OomKilled(diag) => Some(diag.to_string()),
        OsOutcome::Faulted(reason) => Some(format!("OS faulted: {reason}")),
    }
}

/// The exit status of `wasmos run` for an OS that ended with `outcome` (`docs/arch.md` §12.3).
/// A host exit status is one byte; an outcome's code outside it is a failure of `wasmos`.
pub(crate) fn exit_status(outcome: &OsOutcome) -> u8 {
    u8::try_from(outcome.exit_code()).unwrap_or(1)
}

pub(crate) fn cmd_images(store: &ImageStore) -> Result<u8, String> {
    ensure_env_base_image(store);
    let list = store.list()?;
    println!(
        "{:<34} {:<14} {:<16} {:<8} {:<10}",
        "REPOSITORY", "TAG", "IMAGE ID", "LAYERS", "SIZE"
    );
    for item in list {
        let (repo, tag) = item.reference.display_short();
        let short_id = item
            .manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&item.manifest_digest);
        let id12 = short_id.get(..12).unwrap_or(short_id);
        println!(
            "{:<34} {:<14} {:<16} {:<8} {:<10}",
            repo,
            tag,
            id12,
            item.layer_count,
            format_size(item.total_layer_bytes)
        );
    }
    Ok(0)
}

pub(crate) fn cmd_load(store: &ImageStore, input: &Path) -> Result<u8, String> {
    let bytes = fs::read(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let loaded = store.load_oci_or_docker_archive(&bytes)?;
    for item in loaded {
        println!("Loaded image: {item}");
    }
    Ok(0)
}

pub(crate) fn cmd_import(
    store: &ImageStore,
    file: &Path,
    reference: &str,
    workdir: String,
    cmd: String,
) -> Result<u8, String> {
    let bytes = fs::read(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let cfg = OciRuntimeConfig {
        working_dir: workdir,
        cmd: vec![cmd],
        ..OciRuntimeConfig::default()
    };
    let info = store.import_rootfs_archive(reference, &bytes, cfg)?;
    println!("{}", info.manifest_digest);
    Ok(0)
}

pub(crate) fn cmd_tag(store: &ImageStore, src: &str, dst: &str) -> Result<u8, String> {
    store.tag(src, dst)?;
    Ok(0)
}

#[cfg(test)]
#[path = "commands_tests.rs"]
mod tests;
