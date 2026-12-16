//! Asynchronous FFI operations (`wasmos_ffi_call_async`) with cancellation and full resource
//! reclamation guarantees.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use wasmos_daemon::{OsEventInfo, OsStatsInfo, OutcomeInfo};
use wasmos_vm::{Console, OsConfig};

use crate::envelope::{decode_envelope, encode_envelope};
use crate::error::FfiError;
use crate::net::prepare_ffi_network;
use crate::ops_sync::{close_embedded_os_now, encode_error_fallback};
use crate::protocol::{
    AsyncRequest, FfiOsSpec, FfiPreparedImageInfo, FfiResponse, FfiRootfsRef, FfiRunResult,
    ImageSourceSpec,
};
use crate::registry::{CompletedRun, EmbeddedOsPhase, FfiRegistry};
use crate::rootfs::{build_prepared_image_blocking, resolve_os_boot};

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Spawns an async FFI operation under caller-allocated `req_id` and invokes `on_complete(req_id)`
/// once its result envelope is stored in `reg.completions`.
pub fn spawn_async_envelope(
    reg: &'static FfiRegistry,
    req_id: u64,
    raw_req: Vec<u8>,
    on_complete: Option<extern "C" fn(u64)>,
) -> Result<(), FfiError> {
    let mut cancel_rx = reg.completions.register(req_id)?;
    let rt = match reg.runtime() {
        Ok(rt) => rt,
        Err(err) => {
            let _ = reg.completions.cancel(req_id, true);
            return Err(err);
        }
    };

    rt.spawn(async move {
        let (status, bytes) = match run_async_request(reg, raw_req, &mut cancel_rx).await {
            Ok(encoded) => (0, encoded),
            Err(err) => encode_error_fallback(err),
        };
        if reg
            .completions
            .finish(req_id, status, bytes.into_boxed_slice())
        {
            if let Some(cb) = on_complete {
                cb(req_id);
            }
        }
    });
    Ok(())
}

async fn run_async_request(
    reg: &'static FfiRegistry,
    raw_req: Vec<u8>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<u8>, FfiError> {
    let env = decode_envelope(&raw_req)?;
    let req: AsyncRequest = env.parse_json()?;

    match req {
        AsyncRequest::HostClose { host_id, grace_ms } => {
            let oses = reg.take_host_oses(host_id);
            let grace = grace_ms.map(Duration::from_millis);
            let mut watchers = Vec::with_capacity(oses.len());
            for entry in &oses {
                if let Some(w) = &entry.stdin {
                    w.close();
                }
                let running_os = {
                    let phase = entry.lock_phase();
                    match &*phase {
                        EmbeddedOsPhase::Running(os) => Some(Arc::clone(os)),
                        _ => None,
                    }
                };
                if let Some(os) = running_os {
                    match grace {
                        Some(d) if !d.is_zero() => os.shutdown(d),
                        _ => os.kill(),
                    }
                    drop(os);
                    watchers.push(entry.done_rx.clone());
                } else {
                    close_embedded_os_now(entry);
                }
            }
            for mut rx in watchers {
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            }
            drop(oses);
            if let Some(host) = reg.remove_host(host_id) {
                host.lock_networks().clear();
            }
            encode_envelope(&FfiResponse::Ok, &[])
        }

        AsyncRequest::ImagePrepare {
            host_id,
            source,
            precompile_entrypoint,
        } => {
            let host = reg.get_host(host_id)?;
            let mut seed_blobs = Vec::new();
            if let ImageSourceSpec::Files { files, .. } = &source {
                seed_blobs.reserve(files.len());
                for f in files {
                    let bytes = env.blob(f.blob_index)?.to_vec();
                    seed_blobs.push((f.guest_path.clone(), f.mode, bytes));
                }
            }
            drop(env);
            let built = tokio::task::spawn_blocking(move || {
                build_prepared_image_blocking(
                    host_id,
                    &host,
                    source,
                    seed_blobs,
                    precompile_entrypoint,
                )
            })
            .await
            .map_err(|e| FfiError::host_fault(format!("image prepare worker failed: {e}")))??;

            let image_id = reg.alloc_id();
            let info = FfiPreparedImageInfo {
                image_id,
                host_id,
                reference: built.reference.clone(),
                entrypoint: built.oci_cfg.entrypoint.clone(),
                cmd: built.oci_cfg.cmd.clone(),
                env: built.oci_cfg.env.clone(),
                working_dir: built.oci_cfg.working_dir.clone(),
            };
            reg.insert_image(image_id, Arc::new(built));
            encode_envelope(
                &FfiResponse::Image {
                    image: Box::new(info),
                },
                &[],
            )
        }

        AsyncRequest::OsRun { spec } => {
            let mut overlay = Vec::with_capacity(spec.files.len());
            for f in &spec.files {
                overlay.push((f.guest_path.clone(), f.mode, env.blob(f.blob_index)?.to_vec()));
            }
            let stdin_bytes = match spec.stdin_blob {
                Some(idx) => env.blob(idx)?.to_vec(),
                None => Vec::new(),
            };
            drop(env);
            run_one_shot_os(reg, *spec, overlay, stdin_bytes, cancel_rx).await
        }

        AsyncRequest::OsStart { os_id } => {
            drop(env);
            start_existing_os(reg, os_id).await
        }

        AsyncRequest::OsWait { os_id } => {
            drop(env);
            let entry = reg.get_os(os_id)?;
            let mut done_rx = entry.done_rx.clone();
            drop(entry);
            while done_rx.borrow().is_none() {
                tokio::select! {
                    res = done_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                    }
                    () = wait_cancelled(cancel_rx) => {
                        return Err(FfiError::cancelled("wait cancelled"));
                    }
                }
            }
            let done = done_rx
                .borrow()
                .clone()
                .ok_or_else(|| FfiError::not_found("OS closed before completing"))?;
            encode_envelope(
                &FfiResponse::Completed {
                    result: Box::new(done.result.clone()),
                },
                &[&done.stdout, &done.stderr],
            )
        }

        AsyncRequest::OsStop { os_id, grace_ms } => {
            drop(env);
            let entry = reg.get_os(os_id)?;
            let host = reg.get_host(entry.host_id)?;
            let running = {
                let phase = entry.lock_phase();
                match &*phase {
                    EmbeddedOsPhase::Running(os) => Some((Arc::clone(os), entry.done_rx.clone())),
                    EmbeddedOsPhase::Starting => {
                        return Err(FfiError::conflict("OS is currently starting"));
                    }
                    EmbeddedOsPhase::Created(_) | EmbeddedOsPhase::Ended(_) => None,
                }
            };
            if let Some((os, mut done_rx)) = running {
                match grace_ms.map(Duration::from_millis) {
                    Some(d) if !d.is_zero() => os.shutdown(d),
                    _ => os.kill(),
                }
                drop(os);
                while done_rx.borrow().is_none() {
                    if done_rx.changed().await.is_err() {
                        break;
                    }
                }
            } else {
                close_embedded_os_now(&entry);
            }
            let summary = entry.summarize(&host.vm_host);
            encode_envelope(
                &FfiResponse::Os {
                    os_id,
                    summary: Box::new(summary),
                },
                &[],
            )
        }

        AsyncRequest::OsStdinWrite { os_id, blob_index } => {
            let data = env.blob(blob_index)?.to_vec();
            drop(env);
            let entry = reg.get_os(os_id)?;
            let Some(writer) = entry.stdin.clone() else {
                return Err(FfiError::conflict("OS stdin stream is not open"));
            };
            drop(entry);
            tokio::select! {
                res = writer.write_all(&data) => {
                    res.map_err(|_| FfiError::conflict("OS stdin closed"))?;
                    encode_envelope(&FfiResponse::Ok, &[])
                }
                () = wait_cancelled(cancel_rx) => Err(FfiError::cancelled("stdin write cancelled")),
            }
        }

        AsyncRequest::OsStdoutRead { os_id } => {
            drop(env);
            let entry = reg.get_os(os_id)?;
            let Some(reader_lock) = entry.stdout_stream.clone() else {
                return Err(FfiError::conflict("OS stdout streaming was not enabled"));
            };
            drop(entry);
            let mut reader = reader_lock.lock().await;
            tokio::select! {
                chunk = reader.recv() => match chunk {
                    Some(bytes) => encode_envelope(&FfiResponse::Chunk { eof: false }, &[&bytes]),
                    None => encode_envelope(&FfiResponse::Chunk { eof: true }, &[&[]]),
                },
                () = wait_cancelled(cancel_rx) => Err(FfiError::cancelled("stdout read cancelled")),
            }
        }

        AsyncRequest::OsStderrRead { os_id } => {
            drop(env);
            let entry = reg.get_os(os_id)?;
            let Some(reader_lock) = entry.stderr_stream.clone() else {
                return Err(FfiError::conflict("OS stderr streaming was not enabled"));
            };
            drop(entry);
            let mut reader = reader_lock.lock().await;
            tokio::select! {
                chunk = reader.recv() => match chunk {
                    Some(bytes) => encode_envelope(&FfiResponse::Chunk { eof: false }, &[&bytes]),
                    None => encode_envelope(&FfiResponse::Chunk { eof: true }, &[&[]]),
                },
                () = wait_cancelled(cancel_rx) => Err(FfiError::cancelled("stderr read cancelled")),
            }
        }
    }
}

async fn run_one_shot_os(
    reg: &'static FfiRegistry,
    spec: FfiOsSpec,
    overlay: Vec<(String, u32, Vec<u8>)>,
    stdin_bytes: Vec<u8>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<u8>, FfiError> {
    if *cancel_rx.borrow() {
        return Err(FfiError::cancelled("OS run cancelled"));
    }
    let host = reg.get_host(spec.host_id)?;
    let needs_blocking = matches!(spec.rootfs, FfiRootfsRef::Image { .. }) || !spec.mounts.is_empty();
    let (spec, boot) = if needs_blocking {
        let host_clone = Arc::clone(&host);
        tokio::task::spawn_blocking(move || {
            let b = resolve_os_boot(reg, &host_clone, &spec, &overlay)?;
            Ok::<_, FfiError>((spec, b))
        })
        .await
        .map_err(|e| FfiError::host_fault(format!("boot resolver failed: {e}")))??
    } else {
        let b = resolve_os_boot(reg, &host, &spec, &overlay)?;
        (spec, b)
    };

    let net = {
        let nets = host.lock_networks();
        prepare_ffi_network(&host.vm_host, &nets, &spec)?
    };
    let console = Console {
        tty: spec.tty,
        raw: spec.raw_tty,
        winsize: spec.winsize.into(),
        stdin: stdin_bytes,
        ..Console::default()
    };
    let os = host
        .vm_host
        .create_os(OsConfig {
            rootfs: boot.base_image,
            mounts: boot.mounts,
            argv: boot.argv,
            env: boot.env,
            cwd: boot.cwd,
            init: spec.init,
            vcpus: spec.vcpus,
            memory_max: spec.memory_max,
            oom_policy: spec.oom_policy.into(),
            max_vmas: spec.max_vmas,
            pids_max: spec.pids_max,
            hostname: spec.hostname,
            machine: spec.machine,
            net: net.config,
            host_net: net.host_net,
            network: net.attachment,
            console,
            ..OsConfig::default()
        })
        .map_err(|e| FfiError::from_kernel_error(&e))?;

    if *cancel_rx.borrow() {
        drop(os);
        return Err(FfiError::cancelled("OS run cancelled before start"));
    }

    let os_id = reg.alloc_id();
    let handle = os.start().await.map_err(|e| FfiError::from_kernel_error(&e))?;
    let os_arc = Arc::clone(handle.os());
    let mut wait_fut = Box::pin(handle.wait());
    let mut cancelled = false;
    let out = tokio::select! {
        out = &mut wait_fut => {
            drop(os_arc);
            out
        }
        () = wait_cancelled(cancel_rx) => {
            cancelled = true;
            os_arc.kill();
            drop(os_arc);
            wait_fut.await
        }
    };

    if cancelled {
        drop(out);
        return Err(FfiError::cancelled("OS run cancelled"));
    }

    let completed = CompletedRun::from_output(os_id, out, None, Vec::new());
    encode_envelope(
        &FfiResponse::Completed {
            result: Box::new(completed.result),
        },
        &[&completed.stdout, &completed.stderr],
    )
}

async fn start_existing_os(reg: &'static FfiRegistry, os_id: u64) -> Result<Vec<u8>, FfiError> {
    let entry = reg.get_os(os_id)?;
    let host = reg.get_host(entry.host_id)?;
    let os = {
        let mut phase = entry.lock_phase();
        let prev = std::mem::replace(&mut *phase, EmbeddedOsPhase::Starting);
        let EmbeddedOsPhase::Created(os) = prev else {
            *phase = prev;
            return Err(FfiError::conflict(format!("OS {os_id} has already started")));
        };
        *os
    };

    let handle = match os.start().await {
        Ok(h) => h,
        Err(err) => {
            let fail = Arc::new(CompletedRun {
                result: FfiRunResult {
                    os_id,
                    exit_code: 125,
                    outcome: OutcomeInfo::Faulted {
                        reason: err.to_string(),
                    },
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
            *entry.lock_phase() = EmbeddedOsPhase::Ended(Arc::clone(&fail));
            let _ = entry.done_tx.send(Some(fail));
            return Err(FfiError::from_kernel_error(&err));
        }
    };

    let os_arc = Arc::clone(handle.os());
    *entry.lock_phase() = EmbeddedOsPhase::Running(Arc::clone(&os_arc));
    let summary = entry.summarize(&host.vm_host);

    let entry_bg = Arc::clone(&entry);
    if let Ok(rt) = reg.runtime() {
        rt.spawn(async move {
            let out = handle.wait().await;
            let final_stats = OsStatsInfo::from_vm(&os_arc.stats(), entry_bg.name.clone());
            let final_events: Vec<OsEventInfo> =
                os_arc.events().iter().map(OsEventInfo::from).collect();
            drop(os_arc);
            let completed = Arc::new(CompletedRun::from_output(
                os_id,
                out,
                Some(final_stats),
                final_events,
            ));
            let old_phase = std::mem::replace(
                &mut *entry_bg.lock_phase(),
                EmbeddedOsPhase::Ended(Arc::clone(&completed)),
            );
            drop(old_phase);
            if let Some(w) = &entry_bg.stdin {
                w.close();
            }
            let _ = entry_bg.done_tx.send(Some(completed));
        });
    }

    encode_envelope(
        &FfiResponse::Os {
            os_id,
            summary: Box::new(summary),
        },
        &[],
    )
}
