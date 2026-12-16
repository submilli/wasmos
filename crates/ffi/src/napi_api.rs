//! Zero-dependency dynamic Node-API (N-API) entrypoint (`napi_register_module_v1`) allowing
//! Node.js (v18–v26+), Bun, and Deno to load `libwasmos` directly via `process.dlopen` without
//! `node-gyp`, `koffi`, or unresolved link-time symbols when loaded by Python `ctypes`.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, Ordering};

use crate::c_api::{FFI_ABI_VERSION, wasmos_ffi_cancel};
use crate::error::FfiError;
use crate::ops_async::spawn_async_envelope;
use crate::ops_sync::{dispatch_sync_envelope, encode_error_fallback};
use crate::registry::global_registry;

type NapiEnv = *mut c_void;
type NapiValue = *mut c_void;
type NapiCallbackInfo = *mut c_void;
type NapiTsfn = *mut c_void;
type NapiStatus = c_int;
type NapiCallback = unsafe extern "C" fn(NapiEnv, NapiCallbackInfo) -> NapiValue;
type NapiFinalize = Option<unsafe extern "C" fn(NapiEnv, *mut c_void, *mut c_void)>;
type NapiTsfnCallJs =
    Option<unsafe extern "C" fn(NapiEnv, NapiValue, *mut c_void, *mut c_void)>;

const NAPI_OK: NapiStatus = 0;
const NAPI_TSFN_NONBLOCKING: c_int = 0;

struct NapiSyms {
    create_function:
        unsafe extern "C" fn(NapiEnv, *const c_char, usize, NapiCallback, *mut c_void, *mut NapiValue) -> NapiStatus,
    set_named_property:
        unsafe extern "C" fn(NapiEnv, NapiValue, *const c_char, NapiValue) -> NapiStatus,
    get_cb_info: unsafe extern "C" fn(
        NapiEnv,
        NapiCallbackInfo,
        *mut usize,
        *mut NapiValue,
        *mut NapiValue,
        *mut *mut c_void,
    ) -> NapiStatus,
    get_buffer_info:
        unsafe extern "C" fn(NapiEnv, NapiValue, *mut *mut c_void, *mut usize) -> NapiStatus,
    create_buffer_copy: unsafe extern "C" fn(
        NapiEnv,
        usize,
        *const c_void,
        *mut *mut c_void,
        *mut NapiValue,
    ) -> NapiStatus,
    get_value_uint32: unsafe extern "C" fn(NapiEnv, NapiValue, *mut u32) -> NapiStatus,
    get_value_bool: unsafe extern "C" fn(NapiEnv, NapiValue, *mut bool) -> NapiStatus,
    create_uint32: unsafe extern "C" fn(NapiEnv, u32, *mut NapiValue) -> NapiStatus,
    create_int32: unsafe extern "C" fn(NapiEnv, i32, *mut NapiValue) -> NapiStatus,
    create_string_utf8:
        unsafe extern "C" fn(NapiEnv, *const c_char, usize, *mut NapiValue) -> NapiStatus,
    get_null: unsafe extern "C" fn(NapiEnv, *mut NapiValue) -> NapiStatus,
    get_undefined: unsafe extern "C" fn(NapiEnv, *mut NapiValue) -> NapiStatus,
    call_function: unsafe extern "C" fn(
        NapiEnv,
        NapiValue,
        NapiValue,
        usize,
        *const NapiValue,
        *mut NapiValue,
    ) -> NapiStatus,
    create_tsfn: unsafe extern "C" fn(
        NapiEnv,
        NapiValue,
        NapiValue,
        NapiValue,
        usize,
        usize,
        *mut c_void,
        NapiFinalize,
        *mut c_void,
        NapiTsfnCallJs,
        *mut NapiTsfn,
    ) -> NapiStatus,
    call_tsfn: unsafe extern "C" fn(NapiTsfn, *mut c_void, c_int) -> NapiStatus,
    unref_tsfn: unsafe extern "C" fn(NapiEnv, NapiTsfn) -> NapiStatus,
    release_tsfn: unsafe extern "C" fn(NapiTsfn, c_int) -> NapiStatus,
    throw_error: unsafe extern "C" fn(NapiEnv, *const c_char, *const c_char) -> NapiStatus,
}

static SYMS: OnceLock<Option<NapiSyms>> = OnceLock::new();
static ACTIVE_TSFN: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

#[cfg(unix)]
fn lookup_raw(name: &CStr) -> Option<*mut c_void> {
    // SAFETY: `name` is a valid NUL-terminated C string and `RTLD_DEFAULT` searches loaded symbols
    // in the host process (such as the `node` binary).
    let addr = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    (!addr.is_null()).then_some(addr)
}

#[cfg(windows)]
fn lookup_raw(name: &CStr) -> Option<*mut c_void> {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    // SAFETY: Passing null returns the base module handle of the current host executable (`node.exe`).
    let module = unsafe { GetModuleHandleA(ptr::null()) };
    if module.is_null() {
        return None;
    }
    // SAFETY: `module` is valid and `name` is a NUL-terminated ASCII symbol name.
    let proc = unsafe { GetProcAddress(module, name.as_ptr().cast::<u8>()) };
    proc.map(|f| f as *const () as *mut c_void)
}

#[cfg(not(any(unix, windows)))]
fn lookup_raw(_name: &CStr) -> Option<*mut c_void> {
    None
}

macro_rules! load_fn {
    ($cstr:literal) => {{
        let raw = lookup_raw($cstr)?;
        // SAFETY: The named N-API symbol is guaranteed by Node-API's stable C ABI to have the
        // exact `extern "C"` function signature of the target struct field.
        unsafe { std::mem::transmute(raw) }
    }};
}

#[allow(clippy::missing_transmute_annotations)]
fn load_napi_syms() -> Option<&'static NapiSyms> {
    SYMS.get_or_init(|| {
        Some(NapiSyms {
            create_function: load_fn!(c"napi_create_function"),
            set_named_property: load_fn!(c"napi_set_named_property"),
            get_cb_info: load_fn!(c"napi_get_cb_info"),
            get_buffer_info: load_fn!(c"napi_get_buffer_info"),
            create_buffer_copy: load_fn!(c"napi_create_buffer_copy"),
            get_value_uint32: load_fn!(c"napi_get_value_uint32"),
            get_value_bool: load_fn!(c"napi_get_value_bool"),
            create_uint32: load_fn!(c"napi_create_uint32"),
            create_int32: load_fn!(c"napi_create_int32"),
            create_string_utf8: load_fn!(c"napi_create_string_utf8"),
            get_null: load_fn!(c"napi_get_null"),
            get_undefined: load_fn!(c"napi_get_undefined"),
            call_function: load_fn!(c"napi_call_function"),
            create_tsfn: load_fn!(c"napi_create_threadsafe_function"),
            call_tsfn: load_fn!(c"napi_call_threadsafe_function"),
            unref_tsfn: load_fn!(c"napi_unref_threadsafe_function"),
            release_tsfn: load_fn!(c"napi_release_threadsafe_function"),
            throw_error: load_fn!(c"napi_throw_error"),
        })
    })
    .as_ref()
}

fn make_buffer(syms: &NapiSyms, env: NapiEnv, bytes: &[u8]) -> NapiValue {
    let mut out: NapiValue = ptr::null_mut();
    let src_ptr = if bytes.is_empty() {
        ptr::null()
    } else {
        bytes.as_ptr().cast::<c_void>()
    };
    // SAFETY: `env` is the active N-API environment on the JS thread and `src_ptr` covers `bytes.len()`.
    let rc = unsafe {
        (syms.create_buffer_copy)(env, bytes.len(), src_ptr, ptr::null_mut(), &raw mut out)
    };
    if rc == NAPI_OK { out } else { ptr::null_mut() }
}

fn throw_js(syms: &NapiSyms, env: NapiEnv, msg: &CStr) -> NapiValue {
    // SAFETY: `env` is valid and `msg` is a NUL-terminated C string.
    let _ = unsafe { (syms.throw_error)(env, ptr::null(), msg.as_ptr()) };
    ptr::null_mut()
}

unsafe extern "C" fn js_abi_version(env: NapiEnv, _info: NapiCallbackInfo) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return ptr::null_mut();
    };
    let mut out: NapiValue = ptr::null_mut();
    // SAFETY: `env` and `out` are valid on this JS callback invocation.
    let _ = unsafe { (syms.create_uint32)(env, FFI_ABI_VERSION, &raw mut out) };
    out
}

unsafe extern "C" fn js_call_sync(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return ptr::null_mut();
    };
    let mut argc: usize = 1;
    let mut arg0: NapiValue = ptr::null_mut();
    // SAFETY: Extracting 1 argument from `info` on the JS thread.
    let _ = unsafe {
        (syms.get_cb_info)(env, info, &raw mut argc, &raw mut arg0, ptr::null_mut(), ptr::null_mut())
    };
    let mut data_ptr: *mut c_void = ptr::null_mut();
    let mut data_len: usize = 0;
    // SAFETY: `arg0` is queried as a Node `Buffer` / `Uint8Array`.
    let rc = unsafe { (syms.get_buffer_info)(env, arg0, &raw mut data_ptr, &raw mut data_len) };
    if rc != NAPI_OK {
        return throw_js(syms, env, c"callSync expected a Buffer argument");
    }
    let req_slice: &[u8] = if data_len == 0 || data_ptr.is_null() {
        &[]
    } else {
        // SAFETY: `get_buffer_info` succeeded, so `data_ptr` is readable for `data_len` bytes during this call.
        unsafe { slice::from_raw_parts(data_ptr.cast::<u8>(), data_len) }
    };
    let (_, vec) = match catch_unwind(AssertUnwindSafe(|| {
        dispatch_sync_envelope(global_registry(), req_slice)
    })) {
        Ok(pair) => pair,
        Err(payload) => encode_error_fallback(FfiError::from_panic_payload(&*payload)),
    };
    make_buffer(syms, env, &vec)
}

unsafe extern "C" fn tsfn_call_js(
    env: NapiEnv,
    js_cb: NapiValue,
    _ctx: *mut c_void,
    data: *mut c_void,
) {
    if env.is_null() || js_cb.is_null() {
        return;
    }
    let Some(syms) = load_napi_syms() else {
        return;
    };
    let req_id = u32::try_from(data.addr()).unwrap_or(0);
    let mut undef: NapiValue = ptr::null_mut();
    // SAFETY: `env` was checked non-null above.
    let _ = unsafe { (syms.get_undefined)(env, &raw mut undef) };
    let mut js_id: NapiValue = ptr::null_mut();
    // SAFETY: `env` is valid on the main JS thread.
    let _ = unsafe { (syms.create_uint32)(env, req_id, &raw mut js_id) };
    let mut ignored: NapiValue = ptr::null_mut();
    // SAFETY: Invoking the registered JS callback with 1 `uint32` argument (`req_id`).
    let _ = unsafe { (syms.call_function)(env, undef, js_cb, 1, &raw const js_id, &raw mut ignored) };
}

extern "C" fn napi_on_complete(req_id: u64) {
    let tsfn = ACTIVE_TSFN.load(Ordering::Acquire);
    if tsfn.is_null() {
        return;
    }
    let Some(syms) = load_napi_syms() else {
        return;
    };
    let encoded_id = ptr::without_provenance_mut::<c_void>(usize::try_from(req_id).unwrap_or(0));
    // SAFETY: `tsfn` is an active N-API thread-safe function handle, and `encoded_id` carries an
    // integer scalar requiring no heap cleanup.
    let _ = unsafe { (syms.call_tsfn)(tsfn, encoded_id, NAPI_TSFN_NONBLOCKING) };
}

unsafe extern "C" fn js_init_notifier(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return ptr::null_mut();
    };
    let mut argc: usize = 1;
    let mut cb_val: NapiValue = ptr::null_mut();
    // SAFETY: Extracting 1 JS function argument from `info`.
    let _ = unsafe {
        (syms.get_cb_info)(env, info, &raw mut argc, &raw mut cb_val, ptr::null_mut(), ptr::null_mut())
    };
    let res_name_bytes = b"wasmos_ffi_complete";
    let mut res_name: NapiValue = ptr::null_mut();
    // SAFETY: Creating a UTF-8 JS string resource name for `napi_create_threadsafe_function`.
    let _ = unsafe {
        (syms.create_string_utf8)(
            env,
            res_name_bytes.as_ptr().cast::<c_char>(),
            res_name_bytes.len(),
            &raw mut res_name,
        )
    };
    let mut tsfn: NapiTsfn = ptr::null_mut();
    // SAFETY: `cb_val` is the caller's JS callback and `res_name` is a valid JS string.
    let rc = unsafe {
        (syms.create_tsfn)(
            env,
            cb_val,
            ptr::null_mut(),
            res_name,
            0,
            1,
            ptr::null_mut(),
            None,
            ptr::null_mut(),
            Some(tsfn_call_js),
            &raw mut tsfn,
        )
    };
    if rc != NAPI_OK || tsfn.is_null() {
        return throw_js(syms, env, c"failed to create N-API threadsafe completion notifier");
    }
    // Unref so an idle SDK never prevents the Node.js process from exiting naturally.
    // SAFETY: `tsfn` was just created on `env`.
    let _ = unsafe { (syms.unref_tsfn)(env, tsfn) };
    let old = ACTIVE_TSFN.swap(tsfn, Ordering::AcqRel);
    if !old.is_null() {
        // SAFETY: Releasing any previously registered TSFN (closing mode = 0 `napi_tsfn_release`).
        let _ = unsafe { (syms.release_tsfn)(old, 0) };
    }
    let mut undef: NapiValue = ptr::null_mut();
    // SAFETY: `env` is valid.
    let _ = unsafe { (syms.get_undefined)(env, &raw mut undef) };
    undef
}

unsafe extern "C" fn js_call_async(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return ptr::null_mut();
    };
    let mut argc: usize = 2;
    let mut args: [NapiValue; 2] = [ptr::null_mut(), ptr::null_mut()];
    // SAFETY: Extracting 2 arguments (`reqId`, `reqBuf`) from `info`.
    let _ = unsafe {
        (syms.get_cb_info)(
            env,
            info,
            &raw mut argc,
            args.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let mut req_id_u32: u32 = 0;
    // SAFETY: Reading `args[0]` as a `uint32`.
    if unsafe { (syms.get_value_uint32)(env, args[0], &raw mut req_id_u32) } != NAPI_OK {
        return throw_js(syms, env, c"callAsync expected uint32 reqId");
    }
    let mut data_ptr: *mut c_void = ptr::null_mut();
    let mut data_len: usize = 0;
    // SAFETY: Reading `args[1]` as a `Buffer`.
    if unsafe { (syms.get_buffer_info)(env, args[1], &raw mut data_ptr, &raw mut data_len) } != NAPI_OK {
        return throw_js(syms, env, c"callAsync expected Buffer payload");
    }
    let req_vec: Vec<u8> = if data_len == 0 || data_ptr.is_null() {
        Vec::new()
    } else {
        // SAFETY: `data_ptr` is readable for `data_len` bytes during this synchronous call.
        unsafe { slice::from_raw_parts(data_ptr.cast::<u8>(), data_len) }.to_vec()
    };

    let req_id = u64::from(req_id_u32);
    let reg = global_registry();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        spawn_async_envelope(reg, req_id, req_vec, Some(napi_on_complete))
    }));
    let rc_code: i32 = match outcome {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            let (st, bytes) = encode_error_fallback(err);
            let _ = reg.completions.finish(req_id, st, bytes.into_boxed_slice());
            1
        }
        Err(payload) => {
            let (st, bytes) = encode_error_fallback(FfiError::from_panic_payload(&*payload));
            let _ = reg.completions.finish(req_id, st, bytes.into_boxed_slice());
            1
        }
    };
    let mut out: NapiValue = ptr::null_mut();
    // SAFETY: Creating `int32` return value on `env`.
    let _ = unsafe { (syms.create_int32)(env, rc_code, &raw mut out) };
    out
}

unsafe extern "C" fn js_take_completion(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return ptr::null_mut();
    };
    let mut argc: usize = 1;
    let mut arg0: NapiValue = ptr::null_mut();
    // SAFETY: Extracting 1 argument (`reqId`) from `info`.
    let _ = unsafe {
        (syms.get_cb_info)(env, info, &raw mut argc, &raw mut arg0, ptr::null_mut(), ptr::null_mut())
    };
    let mut req_id_u32: u32 = 0;
    // SAFETY: Reading `arg0` as `uint32`.
    if unsafe { (syms.get_value_uint32)(env, arg0, &raw mut req_id_u32) } != NAPI_OK {
        return throw_js(syms, env, c"takeCompletion expected uint32 reqId");
    }
    let taken = catch_unwind(AssertUnwindSafe(|| {
        global_registry().completions.take(u64::from(req_id_u32))
    }))
    .ok()
    .flatten();
    match taken {
        Some((_, boxed)) => make_buffer(syms, env, &boxed),
        None => {
            let mut null_val: NapiValue = ptr::null_mut();
            // SAFETY: Fetching JS `null` value on `env`.
            let _ = unsafe { (syms.get_null)(env, &raw mut null_val) };
            null_val
        }
    }
}

unsafe extern "C" fn js_cancel(env: NapiEnv, info: NapiCallbackInfo) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return ptr::null_mut();
    };
    let mut argc: usize = 2;
    let mut args: [NapiValue; 2] = [ptr::null_mut(), ptr::null_mut()];
    // SAFETY: Extracting 2 arguments (`reqId`, `discard`) from `info`.
    let _ = unsafe {
        (syms.get_cb_info)(
            env,
            info,
            &raw mut argc,
            args.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let mut req_id_u32: u32 = 0;
    let mut discard = false;
    // SAFETY: Reading `args[0]` as `uint32`.
    let _ = unsafe { (syms.get_value_uint32)(env, args[0], &raw mut req_id_u32) };
    // SAFETY: Reading `args[1]` as `bool`.
    let _ = unsafe { (syms.get_value_bool)(env, args[1], &raw mut discard) };
    let rc = wasmos_ffi_cancel(u64::from(req_id_u32), u8::from(discard));
    let mut out: NapiValue = ptr::null_mut();
    // SAFETY: Creating `int32` return value on `env`.
    let _ = unsafe { (syms.create_int32)(env, rc, &raw mut out) };
    out
}

fn export_fn(syms: &NapiSyms, env: NapiEnv, exports: NapiValue, name: &CStr, cb: NapiCallback) {
    let mut func: NapiValue = ptr::null_mut();
    let len = name.to_bytes().len();
    // SAFETY: `env` is valid and `name` is a NUL-terminated UTF-8 string of `len` bytes.
    if unsafe { (syms.create_function)(env, name.as_ptr(), len, cb, ptr::null_mut(), &raw mut func) }
        == NAPI_OK
    {
        // SAFETY: Attaching `func` onto `exports` under `name`.
        let _ = unsafe { (syms.set_named_property)(env, exports, name.as_ptr(), func) };
    }
}

/// Node-API module initializer invoked automatically by `process.dlopen(module, libPath)`.
///
/// # Safety
/// Must be called by a Node-API runtime (`node`, `bun`, `deno`) with valid `env` and `exports`.
#[no_mangle]
pub unsafe extern "C" fn napi_register_module_v1(env: NapiEnv, exports: NapiValue) -> NapiValue {
    let Some(syms) = load_napi_syms() else {
        return exports;
    };
    export_fn(syms, env, exports, c"abiVersion", js_abi_version);
    export_fn(syms, env, exports, c"initNotifier", js_init_notifier);
    export_fn(syms, env, exports, c"callSync", js_call_sync);
    export_fn(syms, env, exports, c"callAsync", js_call_async);
    export_fn(syms, env, exports, c"takeCompletion", js_take_completion);
    export_fn(syms, env, exports, c"cancel", js_cancel);
    exports
}
