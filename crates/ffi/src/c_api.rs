//! Minimal audited `unsafe` C ABI shim (`libwasmos`) wrapping the `#![forbid(unsafe_code)]`
//! FFI dispatcher and handle registry.
//!
//! Every `extern "C"` entrypoint catches Rust panics before the foreign boundary (`docs/arch.md`
//! §13.3: `panic = "abort"` is never used), validates null pointers, and follows the single-op
//! `// SAFETY:` discipline enforced by clippy and `architecture_guards_hostmem.rs`.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use crate::error::FfiError;
use crate::ops_async::spawn_async_envelope;
use crate::ops_sync::{dispatch_sync_envelope, encode_error_fallback};
use crate::registry::global_registry;

/// Current binary envelope & C ABI version exported by `libwasmos`.
pub const FFI_ABI_VERSION: u32 = 1;

/// Returns the `libwasmos` C ABI version (`1`).
#[no_mangle]
pub extern "C" fn wasmos_ffi_abi_version() -> u32 {
    FFI_ABI_VERSION
}

fn leak_boxed_slice(bytes: Box<[u8]>) -> (*mut u8, usize) {
    let len = bytes.len();
    if len == 0 {
        return (ptr::null_mut(), 0);
    }
    let raw: *mut [u8] = Box::into_raw(bytes);
    (raw.cast::<u8>(), len)
}

/// Executes a synchronous non-blocking FFI command (`req_ptr..req_ptr+req_len`) and writes a
/// newly allocated response envelope into `(*out_ptr, *out_len)` (free with [`wasmos_ffi_buf_free`]).
///
/// Returns:
/// - `0` on `Ok` response envelope,
/// - `1` on structured `FfiResponse::Error` envelope,
/// - `-1` if `out_ptr`, `out_len`, or non-empty `req_ptr` is null.
///
/// # Safety
/// - If `req_len > 0`, `req_ptr` must point to `req_len` initialized readable bytes for the
///   duration of this call.
/// - `out_ptr` and `out_len` must be valid aligned writable pointers.
#[no_mangle]
pub unsafe extern "C" fn wasmos_ffi_call_sync(
    req_ptr: *const u8,
    req_len: usize,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out_ptr.is_null() || out_len.is_null() || (req_len > 0 && req_ptr.is_null()) {
        return -1;
    }
    let req_slice: &[u8] = if req_len == 0 {
        &[]
    } else {
        // SAFETY: Caller guarantees `req_ptr` is valid for reading `req_len` initialized bytes
        // for the duration of this synchronous call, and `req_ptr` was checked non-null above.
        unsafe { slice::from_raw_parts(req_ptr, req_len) }
    };

    let (status, vec) = match catch_unwind(AssertUnwindSafe(|| {
        dispatch_sync_envelope(global_registry(), req_slice)
    })) {
        Ok(pair) => pair,
        Err(payload) => encode_error_fallback(FfiError::from_panic_payload(&*payload)),
    };

    let (buf_ptr, buf_len) = leak_boxed_slice(vec.into_boxed_slice());
    // SAFETY: Caller guarantees `out_ptr` is a valid aligned writable pointer, checked non-null.
    unsafe { out_ptr.write(buf_ptr) };
    // SAFETY: Caller guarantees `out_len` is a valid aligned writable pointer, checked non-null.
    unsafe { out_len.write(buf_len) };
    status
}

/// Submits an asynchronous FFI command under caller-chosen `req_id`.
///
/// Copies `req_ptr..req_ptr+req_len` synchronously before returning, runs the operation on the
/// background Tokio runtime, stores the resulting envelope under `req_id`, and invokes
/// `on_complete(req_id)` (if non-null) from the completion thread. Retrieve the stored result with
/// [`wasmos_ffi_take_completion`].
///
/// Returns:
/// - `0` when queued (completion will arrive via `on_complete(req_id)`),
/// - `1` when rejected synchronously (error envelope immediately stored under `req_id` and
///   retrievable via [`wasmos_ffi_take_completion`]; `on_complete` is NOT called),
/// - `-1` if `req_len > 0 && req_ptr.is_null()`.
///
/// # Safety
/// - If `req_len > 0`, `req_ptr` must point to `req_len` initialized readable bytes for the
///   duration of this call.
/// - If `on_complete` is `Some`, the function pointer must remain valid to invoke from any
///   background thread until `req_id` completes or is cancelled with `discard != 0`.
#[no_mangle]
pub unsafe extern "C" fn wasmos_ffi_call_async(
    req_id: u64,
    req_ptr: *const u8,
    req_len: usize,
    on_complete: Option<extern "C" fn(u64)>,
) -> i32 {
    if req_len > 0 && req_ptr.is_null() {
        return -1;
    }
    let req_vec: Vec<u8> = if req_len == 0 {
        Vec::new()
    } else {
        // SAFETY: Caller guarantees `req_ptr` is valid for reading `req_len` initialized bytes
        // during this call, and we copy into an owned `Vec<u8>` before returning.
        unsafe { slice::from_raw_parts(req_ptr, req_len) }.to_vec()
    };

    let reg = global_registry();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        spawn_async_envelope(reg, req_id, req_vec, on_complete)
    }));
    match outcome {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            let (status, bytes) = encode_error_fallback(err);
            let _ = reg
                .completions
                .finish(req_id, status, bytes.into_boxed_slice());
            1
        }
        Err(payload) => {
            let (status, bytes) =
                encode_error_fallback(FfiError::from_panic_payload(&*payload));
            let _ = reg
                .completions
                .finish(req_id, status, bytes.into_boxed_slice());
            1
        }
    }
}

/// Retrieves and removes a completed async result stored under `req_id`.
///
/// Returns:
/// - `0` when found (`*out_status` is `0` for `Ok` or `1` for `FfiResponse::Error`, and
///   `(*out_ptr, *out_len)` must be freed with [`wasmos_ffi_buf_free`]),
/// - `-2` when `req_id` is not ready or unknown,
/// - `-1` if any output pointer is null.
///
/// # Safety
/// - `out_status`, `out_ptr`, and `out_len` must be valid aligned writable pointers.
#[no_mangle]
pub unsafe extern "C" fn wasmos_ffi_take_completion(
    req_id: u64,
    out_status: *mut i32,
    out_ptr: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if out_status.is_null() || out_ptr.is_null() || out_len.is_null() {
        return -1;
    }
    let taken = catch_unwind(AssertUnwindSafe(|| {
        global_registry().completions.take(req_id)
    }))
    .ok()
    .flatten();

    let Some((status, boxed)) = taken else {
        return -2;
    };
    let (buf_ptr, buf_len) = leak_boxed_slice(boxed);
    // SAFETY: Caller guarantees `out_status` is a valid aligned writable pointer, checked non-null.
    unsafe { out_status.write(status) };
    // SAFETY: Caller guarantees `out_ptr` is a valid aligned writable pointer, checked non-null.
    unsafe { out_ptr.write(buf_ptr) };
    // SAFETY: Caller guarantees `out_len` is a valid aligned writable pointer, checked non-null.
    unsafe { out_len.write(buf_len) };
    0
}

/// Cancels an in-flight async operation `req_id`.
///
/// When `discard == 0`, the cancelled operation tears down any owned resources cleanly and still
/// delivers its cancelled result to `on_complete(req_id)`. When `discard != 0`, any pending or
/// ready completion is discarded without invoking `on_complete`.
///
/// Returns `1` if `req_id` was actively in-flight, `0` otherwise.
#[no_mangle]
pub extern "C" fn wasmos_ffi_cancel(req_id: u64, discard: u8) -> i32 {
    let hit = catch_unwind(AssertUnwindSafe(|| {
        global_registry().completions.cancel(req_id, discard != 0)
    }))
    .unwrap_or(false);
    i32::from(hit)
}

/// Frees a byte buffer previously returned by [`wasmos_ffi_call_sync`] or
/// [`wasmos_ffi_take_completion`]. Passing `(null, 0)` is a no-op.
///
/// # Safety
/// - `(ptr, len)` must either be `(null, 0)` or have been returned once by
///   [`wasmos_ffi_call_sync`] or [`wasmos_ffi_take_completion`] and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn wasmos_ffi_buf_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let raw_slice: *mut [u8] = ptr::slice_from_raw_parts_mut(ptr, len);
    // SAFETY: `(ptr, len)` came from `Box::<[u8]>::into_raw` in `leak_boxed_slice` with `len > 0`
    // and is freed at most once per the function safety contract.
    let boxed = unsafe { Box::from_raw(raw_slice) };
    drop(boxed);
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::sync::OnceLock;
    use std::sync::mpsc::{Sender, channel};

    use super::*;
    use crate::envelope::{decode_envelope, encode_envelope};
    use crate::protocol::{AsyncRequest, FfiResponse, HostCreateSpec, SyncRequest};

    static NOTIFY_TX: OnceLock<std::sync::Mutex<Option<Sender<u64>>>> = OnceLock::new();

    extern "C" fn test_on_complete(req_id: u64) {
        if let Some(lock) = NOTIFY_TX.get() {
            if let Ok(guard) = lock.lock() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.send(req_id);
                }
            }
        }
    }

    fn copy_and_free(ptr: *mut u8, len: usize) -> Vec<u8> {
        if ptr.is_null() || len == 0 {
            return Vec::new();
        }
        // SAFETY: `(ptr, len)` was just returned by `wasmos_ffi_call_sync` or
        // `wasmos_ffi_take_completion` and has non-zero length.
        let data = unsafe { slice::from_raw_parts(ptr, len) }.to_vec();
        // SAFETY: `(ptr, len)` is freed once immediately after copying.
        unsafe { wasmos_ffi_buf_free(ptr, len) };
        data
    }

    #[test]
    fn c_abi_validates_nulls_and_round_trips_sync_and_async_host_lifecycle() {
        assert_eq!(wasmos_ffi_abi_version(), FFI_ABI_VERSION);
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;

        // SAFETY: Passing null request pointer with non-zero length to verify `-1` guard.
        let bad = unsafe {
            wasmos_ffi_call_sync(ptr::null(), 4, &raw mut out_ptr, &raw mut out_len)
        };
        assert_eq!(bad, -1);

        let create_req = encode_envelope(
            &SyncRequest::HostCreate {
                spec: Box::new(HostCreateSpec {
                    no_cache: true,
                    workers: 2,
                    ..HostCreateSpec::default()
                }),
            },
            &[],
        )
        .unwrap_or_else(|e| panic!("encode: {e}"));

        // SAFETY: `create_req` is a live byte slice and output pointers are valid stack locals.
        let rc = unsafe {
            wasmos_ffi_call_sync(
                create_req.as_ptr(),
                create_req.len(),
                &raw mut out_ptr,
                &raw mut out_len,
            )
        };
        assert_eq!(rc, 0);
        let raw_resp = copy_and_free(out_ptr, out_len);
        let env = decode_envelope(&raw_resp).unwrap_or_else(|e| panic!("decode: {e}"));
        let parsed: FfiResponse = env.parse_json().unwrap_or_else(|e| panic!("json: {e}"));
        let FfiResponse::Host { info } = parsed else {
            panic!("expected Host response, got {parsed:?}");
        };
        let host_id = info.host_id;

        let (tx, rx) = channel();
        let lock = NOTIFY_TX.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(mut g) = lock.lock() {
            *g = Some(tx);
        }

        let close_req = encode_envelope(
            &AsyncRequest::HostClose {
                host_id,
                grace_ms: Some(0),
            },
            &[],
        )
        .unwrap_or_else(|e| panic!("encode close: {e}"));
        let req_id = 900_001_u64;
        // SAFETY: `close_req` is valid for the duration of this call, and `test_on_complete` is a
        // static `extern "C"` function.
        let async_rc = unsafe {
            wasmos_ffi_call_async(
                req_id,
                close_req.as_ptr(),
                close_req.len(),
                Some(test_on_complete),
            )
        };
        assert_eq!(async_rc, 0);
        let got_id = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("wait callback: {e}"));
        assert_eq!(got_id, req_id);

        let mut status: i32 = -99;
        let mut comp_ptr: *mut u8 = ptr::null_mut();
        let mut comp_len: usize = 0;
        // SAFETY: Output pointers are valid stack locals.
        let take_rc = unsafe {
            wasmos_ffi_take_completion(
                req_id,
                &raw mut status,
                &raw mut comp_ptr,
                &raw mut comp_len,
            )
        };
        assert_eq!(take_rc, 0);
        assert_eq!(status, 0);
        let comp_bytes = copy_and_free(comp_ptr, comp_len);
        let comp_env = decode_envelope(&comp_bytes).unwrap_or_else(|e| panic!("decode: {e}"));
        let comp_resp: FfiResponse = comp_env.parse_json().unwrap_or_else(|e| panic!("json: {e}"));
        assert_eq!(comp_resp, FfiResponse::Ok);
    }
}
