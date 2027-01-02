//! Subcommand handlers (`pull`, `run`, `images`, `load`, `import`, `tag`, `inspect`).

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_kernel::tty::WinSize;
use wasmos_oci::{ImageStore, OciRuntimeConfig};
use wasmos_vm::{host_mapping_shortfall, Host, HostConfig, OsConfig, OsOutcome, TokioHostNet};

use crate::args::{
    format_size, merge_env, parse_bind_mount, parse_cpus, parse_memory_bytes, parse_oom_policy,
    parse_task_size_bytes, resolve_cache_dir, resolve_crash_log_mode, resolve_image_ref,
    CrashLogMode, RunArgs, RunTarget, DEFAULT_BASE_IMAGE,
};
use crate::client::{resolve_run_target, run_via_daemon};
use crate::console::HostConsole;
use crate::host_signals::SignalProxy;
use crate::network::network_config;
use crate::terminal::{query_host_winsize, raise_descriptor_limit, RawTerminalGuard};

pub(crate) fn ensure_env_base_image(store: &ImageStore) {
    let Ok(raw_path) = env::var("WASMOS_BASE_IMAGE_TAR") else {
        return;
    };
    let path = PathBuf::from(raw_path);
    if !path.is_file() {
        return;
    }
    let loaded = fs::File::open(&path).map(|file| store.load_oci_or_docker_archive(file));
    if !matches!(loaded, Ok(Ok(_))) {
        if let Ok(file) = fs::File::open(&path) {
            let _ = store.import_rootfs_archive(DEFAULT_BASE_IMAGE, file, OciRuntimeConfig::default());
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

pub(crate) async fn cmd_run(
    store: &ImageStore,
    store_dir: &Path,
    socket: Option<&Path>,
    args: RunArgs,
) -> Result<u8, String> {
    if resolve_run_target(&args)? == RunTarget::Daemon {
        return run_via_daemon(store, store_dir, socket, args).await;
    }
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

    let host_net = Arc::new(TokioHostNet::new());
    let mut network = network_config(&args, host_net.as_ref())?;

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
        Host::new(HostConfig {
            cache_dir: cache_dir.as_deref(),
            task_size,
            ..HostConfig::default()
        })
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

    let (console, mut host_console) =
        HostConsole::new(args.tty, args.interactive, raw_host_tty, initial_winsize);

    let attachment = network.attach(&host, host_net.clone(), &args.hostname)?;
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
            pids_max: args.pids_limit,
            hostname: args.hostname,
            machine: args.arch,
            net: network.config,
            host_net,
            network: attachment,
            console,
            ..OsConfig::default()
        })
        .map_err(|e| e.to_string())?;
    let signals = SignalProxy::spawn();
    let result = match os.start().await {
        Ok(handle) => {
            signals.attach(handle.os());
            host_console.attach(handle.os());
            Ok(handle.wait().await)
        }
        Err(e) => Err(e),
    };
    drop(signals);
    host_console.finish().await;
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
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    // Skip tearing down the in-memory `ModuleCache` right before the CLI process exits: the
    // process gives everything back at once, and unmapping large compiled modules (`rustc`,
    // `clang`, `clippy-driver`) one by one is work nobody waits for. (On Wasmtime it was
    // slow on macOS, in Apple `libunwind`'s O(N^2) `__deregister_frame`; the engine registers
    // no unwind tables.)
    std::mem::forget(host);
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
    let file = fs::File::open(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let loaded = store.load_oci_or_docker_archive(file)?;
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
    let archive = fs::File::open(file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let cfg = OciRuntimeConfig {
        working_dir: workdir,
        cmd: vec![cmd],
        ..OciRuntimeConfig::default()
    };
    let info = store.import_rootfs_archive(reference, archive, cfg)?;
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
