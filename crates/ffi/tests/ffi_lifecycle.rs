//! End-to-end `#![forbid(unsafe_code)]` integration tests for `wasmos-ffi`: Host and PreparedImage
//! reuse, concurrent OSes, independent overlay files, denied network access, OOM resource limits,
//! interactive streaming stdin/stdout/stderr, cancellation, and 100% resource reclamation.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use wasmos_daemon::{NetModeSpec, OutcomeInfo};
use wasmos::ops_async::spawn_async_envelope;
use wasmos::ops_sync::dispatch_sync_envelope;
use wasmos::{
    AsyncRequest, ErrorCategory, FfiError, FfiOsSpec, FfiPreparedImageInfo, FfiResponse,
    FfiRootfsRef, FfiSeedFile, HostCreateSpec, HostStatusInfo, ImageSourceSpec,
    MemoryAdmissionSpec, SyncRequest, decode_envelope, encode_envelope, global_registry,
};

static NEXT_REQ: AtomicU64 = AtomicU64::new(10_000);
static DONE_MAP: OnceLock<std::sync::Mutex<std::collections::BTreeMap<u64, Sender<()>>>> =
    OnceLock::new();

extern "C" fn on_async_done(req_id: u64) {
    if let Some(map) = DONE_MAP.get() {
        if let Ok(mut guard) = map.lock() {
            if let Some(tx) = guard.remove(&req_id) {
                let _ = tx.send(());
            }
        }
    }
}

fn call_sync(req: &SyncRequest, blobs: &[&[u8]]) -> Result<FfiResponse, FfiError> {
    let raw = encode_envelope(req, blobs).unwrap_or_else(|e| panic!("encode: {e}"));
    let (status, out) = dispatch_sync_envelope(global_registry(), &raw);
    let env = decode_envelope(&out).unwrap_or_else(|e| panic!("decode: {e}"));
    let resp: FfiResponse = env.parse_json().unwrap_or_else(|e| panic!("json: {e}"));
    if status == 0 {
        Ok(resp)
    } else if let FfiResponse::Error { error } = resp {
        Err(error)
    } else {
        panic!("expected Error response for status {status}, got {resp:?}");
    }
}

fn submit_async(req: &AsyncRequest, blobs: &[&[u8]]) -> (u64, Receiver<()>) {
    let req_id = NEXT_REQ.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = channel();
    let map = DONE_MAP.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));
    map.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(req_id, tx);
    let raw = encode_envelope(req, blobs).unwrap_or_else(|e| panic!("encode: {e}"));
    spawn_async_envelope(global_registry(), req_id, raw, Some(on_async_done))
        .unwrap_or_else(|e| panic!("spawn_async: {e}"));
    (req_id, rx)
}

fn take_async(req_id: u64, rx: &Receiver<()>) -> Result<(FfiResponse, Vec<Vec<u8>>), FfiError> {
    rx.recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("async req {req_id} timed out: {e}"));
    let (status, boxed) = global_registry()
        .completions
        .take(req_id)
        .unwrap_or_else(|| panic!("missing completion {req_id}"));
    let env = decode_envelope(&boxed).unwrap_or_else(|e| panic!("decode: {e}"));
    let resp: FfiResponse = env.parse_json().unwrap_or_else(|e| panic!("json: {e}"));
    let blobs: Vec<Vec<u8>> = env.blobs.iter().map(|b| (*b).to_vec()).collect();
    if status == 0 {
        Ok((resp, blobs))
    } else if let FfiResponse::Error { error } = resp {
        Err(error)
    } else {
        panic!("expected Error for status {status}, got {resp:?}");
    }
}

fn call_async(req: &AsyncRequest, blobs: &[&[u8]]) -> Result<(FfiResponse, Vec<Vec<u8>>), FfiError> {
    let (req_id, rx) = submit_async(req, blobs);
    take_async(req_id, &rx)
}

fn busybox_bytes() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn prepare_busybox_image(host_id: u64, bb: &[u8]) -> FfiPreparedImageInfo {
    let applets = ["cat", "echo", "head", "nc", "sh", "sleep", "tr", "usleep", "wc"];
    let symlinks: Vec<(String, String)> = applets
        .iter()
        .map(|a| (format!("/bin/{a}"), "/bin/busybox".to_string()))
        .collect();
    let (resp, _) = call_async(
        &AsyncRequest::ImagePrepare {
            host_id,
            source: ImageSourceSpec::Files {
                files: vec![FfiSeedFile {
                    guest_path: "/bin/busybox".into(),
                    blob_index: 0,
                    mode: 0o755,
                }],
                symlinks,
                entrypoint: Vec::new(),
                cmd: vec!["/bin/sh".into()],
                env: vec!["PATH=/bin".into()],
                working_dir: "/".into(),
            },
            precompile_entrypoint: true,
        },
        &[bb],
    )
    .unwrap_or_else(|e| panic!("prepare busybox: {e}"));
    let FfiResponse::Image { image } = resp else {
        panic!("expected Image, got {resp:?}");
    };
    *image
}

fn host_status(host_id: u64) -> HostStatusInfo {
    let resp = call_sync(&SyncRequest::HostInfo { host_id }, &[])
        .unwrap_or_else(|e| panic!("host_info: {e}"));
    let FfiResponse::Host { info } = resp else {
        panic!("expected Host, got {resp:?}");
    };
    *info
}

#[test]
fn embedded_ffi_reuses_image_runs_concurrent_oses_enforces_limits_and_reclaims_resources() {
    let bb = busybox_bytes();
    let host_resp = call_sync(
        &SyncRequest::HostCreate {
            spec: Box::new(HostCreateSpec {
                no_cache: true,
                workers: 4,
                memory_admission: MemoryAdmissionSpec::Bytes { bytes: 300 << 20 },
                ..HostCreateSpec::default()
            }),
        },
        &[],
    )
    .unwrap_or_else(|e| panic!("host_create: {e}"));
    let FfiResponse::Host { info } = host_resp else {
        panic!("expected Host");
    };
    let host_id = info.host_id;
    let img = prepare_busybox_image(host_id, &bb);

    // 1. Concurrent OSes sharing one Host and PreparedImage with isolated input files.
    let mut pending = Vec::new();
    for idx in 0..4_usize {
        let input = format!("worker-{idx}\n").into_bytes();
        let (req_id, rx) = submit_async(
            &AsyncRequest::OsRun {
                spec: Box::new(FfiOsSpec {
                    host_id,
                    rootfs: FfiRootfsRef::Prepared {
                        image_id: img.image_id,
                    },
                    files: vec![FfiSeedFile {
                        guest_path: "/work/input.txt".into(),
                        blob_index: 0,
                        mode: 0o644,
                    }],
                    argv: vec![
                        "/bin/sh".into(),
                        "-c".into(),
                        format!(
                            "echo {idx} > /tmp/isolation && tr a-z A-Z < /work/input.txt && echo err-{idx} >&2"
                        ),
                    ],
                    memory_max: 64 << 20,
                    ..FfiOsSpec::default()
                }),
            },
            &[&input],
        );
        pending.push((idx, req_id, rx));
    }
    for (idx, req_id, rx) in pending {
        let (resp, blobs) = take_async(req_id, &rx).unwrap_or_else(|e| panic!("run {idx}: {e}"));
        let FfiResponse::Completed { result } = resp else {
            panic!("expected Completed");
        };
        assert_eq!(result.outcome, OutcomeInfo::Exited { code: 0 });
        assert_eq!(
            blobs.first().map(Vec::as_slice),
            Some(format!("WORKER-{idx}\n").as_bytes())
        );
        assert_eq!(
            blobs.get(1).map(Vec::as_slice),
            Some(format!("err-{idx}\n").as_bytes())
        );
    }

    // Verify busybox was compiled once and reused across all 4 concurrent OSes.
    let after_concurrent = host_status(host_id);
    assert_eq!(after_concurrent.admitted_memory, 0);
    assert_eq!(after_concurrent.live_address_spaces, 0);
    assert_eq!(after_concurrent.module_cache_entries, 1);
    assert!(after_concurrent.module_cache_hits >= 4);

    // 2. Admission oversubscription distinguished as `ResourceLimit` (`oversubscribed`).
    let Err(over_err) = call_async(
        &AsyncRequest::OsRun {
            spec: Box::new(FfiOsSpec {
                host_id,
                rootfs: FfiRootfsRef::Prepared {
                    image_id: img.image_id,
                },
                argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
                memory_max: 400 << 20,
                ..FfiOsSpec::default()
            }),
        },
        &[],
    ) else {
        panic!("400 MiB OS must exceed 300 MiB Host admission");
    };
    assert_eq!(over_err.category, ErrorCategory::ResourceLimit);
    assert_eq!(over_err.code, "oversubscribed");

    // 3. Runtime OOM limit distinguished as `OutcomeInfo::OomKilled`.
    let (oom_resp, _) = call_async(
        &AsyncRequest::OsRun {
            spec: Box::new(FfiOsSpec {
                host_id,
                rootfs: FfiRootfsRef::Prepared {
                    image_id: img.image_id,
                },
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "x=aaaaaaaaaaaaaaaa; while true; do x=\"$x$x\"; done".into(),
                ],
                memory_max: 24 << 20,
                ..FfiOsSpec::default()
            }),
        },
        &[],
    )
    .unwrap_or_else(|e| panic!("oom run: {e}"));
    let FfiResponse::Completed { result: oom_res } = oom_resp else {
        panic!("expected Completed");
    };
    assert!(
        matches!(oom_res.outcome, OutcomeInfo::OomKilled { .. }),
        "expected OomKilled, got {:?}",
        oom_res.outcome
    );
    assert_eq!(oom_res.exit_code, 137);

    // 4. Denied network access (`NetModeSpec::None` blocks outbound TCP).
    let (net_resp, _) = call_async(
        &AsyncRequest::OsRun {
            spec: Box::new(FfiOsSpec {
                host_id,
                rootfs: FfiRootfsRef::Prepared {
                    image_id: img.image_id,
                },
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "nc -w 1 1.1.1.1 80 >/dev/null 2>&1".into(),
                ],
                net_mode: NetModeSpec::None,
                memory_max: 64 << 20,
                ..FfiOsSpec::default()
            }),
        },
        &[],
    )
    .unwrap_or_else(|e| panic!("net run: {e}"));
    let FfiResponse::Completed { result: net_res } = net_resp else {
        panic!("expected Completed");
    };
    assert_ne!(net_res.exit_code, 0, "outbound connect must fail under NetModeSpec::None");

    // 5. Cancellation of a long-running OS tears down and reclaims 100% of admission & memory.
    let (cancel_req_id, cancel_rx) = submit_async(
        &AsyncRequest::OsRun {
            spec: Box::new(FfiOsSpec {
                host_id,
                rootfs: FfiRootfsRef::Prepared {
                    image_id: img.image_id,
                },
                argv: vec!["/bin/sh".into(), "-c".into(), "sleep 60".into()],
                memory_max: 64 << 20,
                ..FfiOsSpec::default()
            }),
        },
        &[],
    );
    std::thread::sleep(Duration::from_millis(80));
    let _ = wasmos::wasmos_ffi_cancel(cancel_req_id, 0);
    let Err(cancel_err) = take_async(cancel_req_id, &cancel_rx) else {
        panic!("cancelled OS run must return Cancelled");
    };
    assert_eq!(cancel_err.category, ErrorCategory::Cancelled);

    // 6. Interactive streaming OS lifecycle (`OsCreate` -> `OsStart` -> `OsStdinWrite` -> `OsStdoutRead` -> `OsWait` -> `OsClose`).
    let created = call_sync(
        &SyncRequest::OsCreate {
            spec: Box::new(FfiOsSpec {
                host_id,
                rootfs: FfiRootfsRef::Prepared {
                    image_id: img.image_id,
                },
                argv: vec!["/bin/sh".into(), "-c".into(), "tr a-z A-Z".into()],
                open_stdin: true,
                stream_output: true,
                memory_max: 64 << 20,
                ..FfiOsSpec::default()
            }),
        },
        &[],
    )
    .unwrap_or_else(|e| panic!("os_create: {e}"));
    let FfiResponse::Os { os_id, .. } = created else {
        panic!("expected Os");
    };
    let _ = call_async(&AsyncRequest::OsStart { os_id }, &[])
        .unwrap_or_else(|e| panic!("os_start: {e}"));
    let _ = call_async(
        &AsyncRequest::OsStdinWrite {
            os_id,
            blob_index: 0,
        },
        &[b"streamed\n"],
    )
    .unwrap_or_else(|e| panic!("stdin_write: {e}"));
    let _ = call_sync(&SyncRequest::OsStdinClose { os_id }, &[])
        .unwrap_or_else(|e| panic!("stdin_close: {e}"));

    let mut streamed = Vec::new();
    loop {
        let (chunk_resp, chunk_blobs) = call_async(&AsyncRequest::OsStdoutRead { os_id }, &[])
            .unwrap_or_else(|e| panic!("stdout_read: {e}"));
        let FfiResponse::Chunk { eof } = chunk_resp else {
            panic!("expected Chunk");
        };
        if eof {
            break;
        }
        if let Some(first) = chunk_blobs.first() {
            streamed.extend_from_slice(first);
        }
    }
    assert_eq!(streamed, b"STREAMED\n");
    let (waited, _) =
        call_async(&AsyncRequest::OsWait { os_id }, &[]).unwrap_or_else(|e| panic!("wait: {e}"));
    let FfiResponse::Completed { result } = waited else {
        panic!("expected Completed");
    };
    assert_eq!(result.exit_code, 0);
    let _ = call_sync(&SyncRequest::OsClose { os_id }, &[])
        .unwrap_or_else(|e| panic!("os_close: {e}"));

    let final_status = host_status(host_id);
    assert_eq!(final_status.admitted_memory, 0);
    assert_eq!(final_status.os_count, 0);
    assert_eq!(final_status.live_address_spaces, 0);

    let _ = call_sync(
        &SyncRequest::ImageClose {
            image_id: img.image_id,
        },
        &[],
    )
    .unwrap_or_else(|e| panic!("image_close: {e}"));
    let _ = call_async(
        &AsyncRequest::HostClose {
            host_id,
            grace_ms: Some(0),
        },
        &[],
    )
    .unwrap_or_else(|e| panic!("host_close: {e}"));
}
