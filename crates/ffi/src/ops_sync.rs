//! Synchronous non-blocking FFI operations (`wasmos_ffi_call_sync`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{Mutex as AsyncMutex, watch};
use wasmos_daemon::{
    OomPolicySpec, OsEventInfo, OsLifecycleState, OsStatsInfo, OutcomeInfo, SchedulerStatsInfo,
};
use wasmos_vm::{
    Console, Host, HostConfig, NetworkSpec, OsConfig, console_input, console_output,
};

use crate::envelope::{DecodedEnvelope, decode_envelope, encode_envelope};
use crate::error::FfiError;
use crate::net::prepare_ffi_network;
use crate::protocol::{
    FfiOsSpec, FfiResponse, FfiRunResult, HostCreateSpec, SyncRequest,
};
use crate::registry::{
    CompletedRun, EmbeddedHost, EmbeddedOs, EmbeddedOsPhase, FfiRegistry,
};
use crate::rootfs::{default_store_dir, resolve_os_boot};

fn validate_network_name(name: &str) -> Result<(), FfiError> {
    if name.is_empty() || name.len() > 64 {
        return Err(FfiError::invalid_config(
            "network name must be 1 to 64 characters",
        ));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(FfiError::invalid_config(
            "network name may contain only ASCII letters, digits, `-`, `_`, and `.`",
        ));
    }
    Ok(())
}

fn handle_host_create(reg: &FfiRegistry, spec: HostCreateSpec) -> Result<FfiResponse, FfiError> {
    let store_dir = spec.store_dir.unwrap_or_else(default_store_dir);
    let cache_dir = if spec.no_cache {
        None
    } else {
        spec.cache_dir
            .or_else(|| wasmos_vm::resolve_disk_cache_dir(None, false))
    };
    let vm_host = Arc::new(
        Host::new(HostConfig {
            cache_dir: cache_dir.as_deref(),
            disk_cache_max_bytes: spec.disk_cache_max_bytes,
            module_cache_bytes: spec.module_cache_bytes,
            task_size: spec.task_size,
            workers: spec.workers,
            fiber_stack_size: spec.fiber_stack_size,
            memory_admission: spec.memory_admission.into(),
            ..HostConfig::default()
        })
        .map_err(|e| FfiError::from_kernel_error(&e))?,
    );
    let host_id = reg.alloc_id();
    let embedded = Arc::new(EmbeddedHost {
        id: host_id,
        vm_host,
        store_dir,
        cache_dir,
        networks: Mutex::new(BTreeMap::new()),
    });
    let info = embedded.status_info();
    reg.insert_host(embedded);
    Ok(FfiResponse::Host {
        info: Box::new(info),
    })
}

fn extract_overlay_files(
    spec: &FfiOsSpec,
    env: &DecodedEnvelope<'_>,
) -> Result<Vec<(String, u32, Vec<u8>)>, FfiError> {
    let mut out = Vec::with_capacity(spec.files.len());
    for f in &spec.files {
        let bytes = env.blob(f.blob_index)?.to_vec();
        out.push((f.guest_path.clone(), f.mode, bytes));
    }
    Ok(out)
}

pub(crate) fn build_embedded_os(
    reg: &FfiRegistry,
    spec: &FfiOsSpec,
    overlay_files: &[(String, u32, Vec<u8>)],
    initial_stdin: Vec<u8>,
) -> Result<(Arc<EmbeddedHost>, Arc<EmbeddedOs>), FfiError> {
    let host = reg.get_host(spec.host_id)?;
    let boot = resolve_os_boot(reg, &host, spec, overlay_files)?;
    let net = {
        let nets = host.lock_networks();
        prepare_ffi_network(&host.vm_host, &nets, spec)?
    };

    let (stdin_writer, stdin_input) = if spec.open_stdin {
        let (w, i) = console_input();
        (Some(Arc::new(w)), Some(i))
    } else {
        (None, None)
    };
    let (stdout_out, stdout_reader) = if spec.stream_output {
        let (o, r) = console_output();
        (Some(o), Some(Arc::new(AsyncMutex::new(r))))
    } else {
        (None, None)
    };
    let (stderr_out, stderr_reader) = if spec.stream_output && !spec.tty {
        let (o, r) = console_output();
        (Some(o), Some(Arc::new(AsyncMutex::new(r))))
    } else {
        (None, None)
    };

    let console = Console {
        tty: spec.tty,
        raw: spec.raw_tty,
        winsize: spec.winsize.into(),
        stdin: initial_stdin,
        input: stdin_input,
        stdout: stdout_out,
        stderr: stderr_out,
    };

    let os = host
        .vm_host
        .create_os(OsConfig {
            rootfs: boot.base_image,
            mounts: boot.mounts,
            argv: boot.argv.clone(),
            env: boot.env,
            cwd: boot.cwd,
            init: spec.init,
            vcpus: spec.vcpus,
            memory_max: spec.memory_max,
            oom_policy: spec.oom_policy.into(),
            max_vmas: spec.max_vmas,
            pids_max: spec.pids_max,
            hostname: spec.hostname.clone(),
            machine: spec.machine.clone(),
            net: net.config,
            host_net: net.host_net,
            network: net.attachment,
            console,
            ..OsConfig::default()
        })
        .map_err(|e| FfiError::from_kernel_error(&e))?;

    let os_id = reg.alloc_id();
    let vm_id = os.id().get();
    let (done_tx, done_rx) = watch::channel(None);
    let entry = Arc::new(EmbeddedOs {
        id: os_id,
        host_id: host.id,
        vm_id,
        name: spec.name.clone(),
        vcpus: spec.vcpus,
        memory_max: spec.memory_max,
        hostname: spec.hostname.clone(),
        argv: boot.argv,
        phase: Mutex::new(EmbeddedOsPhase::Created(Box::new(os))),
        stdin: stdin_writer,
        stdout_stream: stdout_reader,
        stderr_stream: stderr_reader,
        done_tx,
        done_rx,
    });
    Ok((host, entry))
}

pub(crate) fn close_embedded_os_now(entry: &EmbeddedOs) {
    if let Some(w) = &entry.stdin {
        w.close();
    }
    let mut phase = entry.lock_phase();
    match &*phase {
        EmbeddedOsPhase::Running(os) => {
            os.kill();
        }
        EmbeddedOsPhase::Created(_) => {
            let done = Arc::new(CompletedRun {
                result: FfiRunResult {
                    os_id: entry.id,
                    exit_code: 143,
                    outcome: OutcomeInfo::Shutdown,
                    main_pid: 0,
                    crashes: Vec::new(),
                    main_crash: None,
                    fork_refusals: Vec::new(),
                    oom_count: 0,
                },
                stdout: Vec::new(),
                stderr: Vec::new(),
                stats: None,
                events: Vec::new(),
            });
            *phase = EmbeddedOsPhase::Ended(Arc::clone(&done));
            let _ = entry.done_tx.send(Some(done));
        }
        EmbeddedOsPhase::Starting | EmbeddedOsPhase::Ended(_) => {}
    }
}

/// Dispatches a synchronous FFI request envelope and returns `(status_code, response_envelope)`.
pub fn dispatch_sync_envelope(reg: &FfiRegistry, raw_req: &[u8]) -> (i32, Vec<u8>) {
    match handle_sync_inner(reg, raw_req) {
        Ok(resp) => match encode_envelope(&resp, &[]) {
            Ok(bytes) => (0, bytes),
            Err(err) => encode_error_fallback(err),
        },
        Err(err) => encode_error_fallback(err),
    }
}

pub(crate) fn encode_error_fallback(err: FfiError) -> (i32, Vec<u8>) {
    let payload = FfiResponse::Error { error: err };
    let bytes = encode_envelope(&payload, &[]).unwrap_or_default();
    (1, bytes)
}

fn handle_sync_inner(reg: &FfiRegistry, raw_req: &[u8]) -> Result<FfiResponse, FfiError> {
    let env = decode_envelope(raw_req)?;
    let req: SyncRequest = env.parse_json()?;
    match req {
        SyncRequest::HostCreate { spec } => handle_host_create(reg, *spec),
        SyncRequest::HostInfo { host_id } => {
            let host = reg.get_host(host_id)?;
            Ok(FfiResponse::Host {
                info: Box::new(host.status_info()),
            })
        }
        SyncRequest::HostDrop { host_id } => {
            for os in reg.take_host_oses(host_id) {
                close_embedded_os_now(&os);
            }
            if let Some(host) = reg.remove_host(host_id) {
                host.lock_networks().clear();
            }
            Ok(FfiResponse::Ok)
        }
        SyncRequest::NetworkCreate { host_id, name } => {
            validate_network_name(&name)?;
            let host = reg.get_host(host_id)?;
            let mut nets = host.lock_networks();
            if nets.contains_key(&name) {
                return Err(FfiError::conflict(format!(
                    "virtual network `{name}` already exists"
                )));
            }
            let net = host
                .vm_host
                .create_network(NetworkSpec::default())
                .map_err(|e| FfiError::from_kernel_error(&e))?;
            nets.insert(name, net);
            Ok(FfiResponse::Ok)
        }
        SyncRequest::NetworkDelete { host_id, name } => {
            let host = reg.get_host(host_id)?;
            let mut nets = host.lock_networks();
            let Some(net) = nets.get(&name) else {
                return Err(FfiError::not_found(format!(
                    "virtual network `{name}` does not exist"
                )));
            };
            if !net.members().is_empty() {
                return Err(FfiError::conflict(format!(
                    "virtual network `{name}` still has active members"
                )));
            }
            nets.remove(&name);
            Ok(FfiResponse::Ok)
        }
        SyncRequest::NetworkList { host_id } => {
            let host = reg.get_host(host_id)?;
            let networks = host.lock_networks().keys().cloned().collect();
            Ok(FfiResponse::Networks { networks })
        }
        SyncRequest::ImageClose { image_id } => {
            let _ = reg.remove_image(image_id);
            Ok(FfiResponse::Ok)
        }
        SyncRequest::OsCreate { spec } => {
            let overlay = extract_overlay_files(&spec, &env)?;
            let initial_stdin = match spec.stdin_blob {
                Some(idx) => env.blob(idx)?.to_vec(),
                None => Vec::new(),
            };
            let (host, entry) = build_embedded_os(reg, &spec, &overlay, initial_stdin)?;
            let summary = entry.summarize(&host.vm_host);
            let os_id = entry.id;
            reg.insert_os(entry);
            Ok(FfiResponse::Os {
                os_id,
                summary: Box::new(summary),
            })
        }
        SyncRequest::OsGet { os_id } => {
            let entry = reg.get_os(os_id)?;
            let host = reg.get_host(entry.host_id)?;
            Ok(FfiResponse::Os {
                os_id,
                summary: Box::new(entry.summarize(&host.vm_host)),
            })
        }
        SyncRequest::OsList { host_id } => {
            let host = reg.get_host(host_id)?;
            let oses = reg
                .list_host_oses(host_id)
                .into_iter()
                .map(|e| e.summarize(&host.vm_host))
                .collect();
            Ok(FfiResponse::OsList { oses })
        }
        SyncRequest::OsSignal { os_id, signal, pid } => {
            let entry = reg.get_os(os_id)?;
            let os_arc = match &*entry.lock_phase() {
                EmbeddedOsPhase::Running(os) => Arc::clone(os),
                _ => return Err(FfiError::conflict(format!("OS {os_id} is not running"))),
            };
            let delivered = match pid {
                Some(p) => os_arc.send_signal_to_pid(p, signal),
                None => os_arc.send_signal(signal),
            }
            .map_err(|e| FfiError::host_fault(e.to_string()))?;
            Ok(FfiResponse::SignalDelivered { delivered })
        }
        SyncRequest::OsResize { os_id, winsize } => {
            let entry = reg.get_os(os_id)?;
            let os_arc = match &*entry.lock_phase() {
                EmbeddedOsPhase::Running(os) => Arc::clone(os),
                _ => return Err(FfiError::conflict(format!("OS {os_id} is not running"))),
            };
            os_arc
                .resize_console(winsize.into())
                .map_err(|e| FfiError::host_fault(e.to_string()))?;
            Ok(FfiResponse::Ok)
        }
        SyncRequest::OsStats { os_id } => {
            let entry = reg.get_os(os_id)?;
            let phase = entry.lock_phase();
            let stats = match &*phase {
                EmbeddedOsPhase::Created(os) => {
                    OsStatsInfo::from_vm(&os.stats(), entry.name.clone())
                }
                EmbeddedOsPhase::Running(os) => {
                    OsStatsInfo::from_vm(&os.stats(), entry.name.clone())
                }
                EmbeddedOsPhase::Starting => OsStatsInfo {
                    id: entry.vm_id,
                    name: entry.name.clone(),
                    state: OsLifecycleState::Starting,
                    uptime_ns: 0,
                    vcpus: entry.vcpus,
                    cpu_time_ns: 0,
                    memory_used: 0,
                    memory_peak: 0,
                    memory_limit: entry.memory_max,
                    vma_count: 0,
                    max_vmas: 0,
                    oom_count: 0,
                    oom_kill_count: 0,
                    oom_policy: OomPolicySpec::KillOs,
                    live_stores: 0,
                    live_instances: 0,
                    active_host_socket_tasks: 0,
                    scheduler: SchedulerStatsInfo::default(),
                },
                EmbeddedOsPhase::Ended(done) => done.stats.clone().unwrap_or(OsStatsInfo {
                    id: entry.vm_id,
                    name: entry.name.clone(),
                    state: OsLifecycleState::Ended,
                    uptime_ns: 0,
                    vcpus: entry.vcpus,
                    cpu_time_ns: 0,
                    memory_used: 0,
                    memory_peak: 0,
                    memory_limit: entry.memory_max,
                    vma_count: 0,
                    max_vmas: 0,
                    oom_count: done.result.oom_count,
                    oom_kill_count: 0,
                    oom_policy: OomPolicySpec::KillOs,
                    live_stores: 0,
                    live_instances: 0,
                    active_host_socket_tasks: 0,
                    scheduler: SchedulerStatsInfo::default(),
                }),
            };
            Ok(FfiResponse::Stats {
                stats: Box::new(stats),
            })
        }
        SyncRequest::OsEvents { os_id, since_seq } => {
            let entry = reg.get_os(os_id)?;
            let phase = entry.lock_phase();
            let events = match &*phase {
                EmbeddedOsPhase::Created(os) => match since_seq {
                    Some(s) => os.events_since(s).iter().map(OsEventInfo::from).collect(),
                    None => os.events().iter().map(OsEventInfo::from).collect(),
                },
                EmbeddedOsPhase::Running(os) => match since_seq {
                    Some(s) => os.events_since(s).iter().map(OsEventInfo::from).collect(),
                    None => os.events().iter().map(OsEventInfo::from).collect(),
                },
                EmbeddedOsPhase::Starting => Vec::new(),
                EmbeddedOsPhase::Ended(done) => match since_seq {
                    Some(s) => done
                        .events
                        .iter()
                        .filter(|e| e.seq > s)
                        .cloned()
                        .collect(),
                    None => done.events.clone(),
                },
            };
            Ok(FfiResponse::Events { events })
        }
        SyncRequest::OsStdinClose { os_id } => {
            let entry = reg.get_os(os_id)?;
            if let Some(w) = &entry.stdin {
                w.close();
            }
            Ok(FfiResponse::Ok)
        }
        SyncRequest::OsKill { os_id } => {
            let entry = reg.get_os(os_id)?;
            close_embedded_os_now(&entry);
            Ok(FfiResponse::Ok)
        }
        SyncRequest::OsClose { os_id } => {
            if let Some(entry) = reg.remove_os(os_id) {
                close_embedded_os_now(&entry);
            }
            Ok(FfiResponse::Ok)
        }
    }
}
