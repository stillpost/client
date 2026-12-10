//! The C ABI the native clients bind (`@_silgen_name` in Swift, JNI later).
//! Every result comes back as a [`SptcBuf`] on the Rust heap and is
//! released by [`sptc_free_buf`]; a failure returns null and never a
//! partial image.

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_void};
use std::panic::catch_unwind;
use std::ptr;
use std::sync::atomic::Ordering;

/// A heap buffer: `data` holds `len` bytes. Freed only by [`sptc_free_buf`].
#[repr(C)]
pub struct SptcBuf {
    pub data: *mut u8,
    pub len: usize,
}

fn pack(bytes: Vec<u8>) -> *mut SptcBuf {
    let mut v = bytes.into_boxed_slice().into_vec();
    let buf = Box::new(SptcBuf {
        data: v.as_mut_ptr(),
        len: v.len(),
    });
    let out = Box::leak(buf) as *mut SptcBuf;
    std::mem::forget(v);
    out
}

/// Runs an FFI body and swallows any panic: a panic crossing this boundary
/// aborts the host process, and these entry points take attacker-shaped
/// input (QR payloads, remote SDP, peer PCM).
fn guarded<T>(f: impl FnOnce() -> T + std::panic::UnwindSafe) -> Option<T> {
    catch_unwind(f).ok()
}

/// SVG (UTF-8, no NUL) for a payload, or null.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_qr_svg(payload: *const c_char) -> *mut SptcBuf {
    let Some(payload) = guarded(|| {
        unsafe { CStr::from_ptr(payload) }
            .to_str()
            .ok()
            .map(str::to_string)
    })
    .flatten() else {
        return ptr::null_mut();
    };
    guarded(|| match crate::qr::svg(&payload) {
        Ok(svg) => Some(pack(svg.into_bytes())),
        Err(_) => None,
    })
    .flatten()
    .unwrap_or(ptr::null_mut())
}

/// `size × size` RGBA PNG for a payload, or null.
///
/// # Safety
///
/// `payload` must point to a valid NUL-terminated UTF-8 string, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_qr_png(payload: *const c_char, size: u32) -> *mut SptcBuf {
    let Some(payload) = guarded(|| {
        unsafe { CStr::from_ptr(payload) }
            .to_str()
            .ok()
            .map(str::to_string)
    })
    .flatten() else {
        return ptr::null_mut();
    };
    guarded(|| match crate::qr::png(&payload, size) {
        Ok(bytes) => Some(pack(bytes)),
        Err(_) => None,
    })
    .flatten()
    .unwrap_or(ptr::null_mut())
}

// ---------------------------------------------------------------- calls

/// Creates a call leg and returns its handle (0 on failure). `ice` is
/// the relay's ICE_SERVERS body, or an empty string for host candidates.
///
/// # Safety
///
/// `ice` must point to a valid NUL-terminated UTF-8 string, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_create(ice: *const c_char) -> u64 {
    let Some(ice) = guarded(|| {
        unsafe { CStr::from_ptr(ice) }
            .to_str()
            .ok()
            .map(str::to_string)
    })
    .flatten() else {
        return 0;
    };
    guarded(|| match crate::call::CallEngine::new(&ice) {
        Ok(engine) => {
            let id = NEXT_CALL.fetch_add(1, Ordering::SeqCst);
            CALLS.lock().unwrap().insert(id, engine);
            Some(id)
        }
        Err(_) => None,
    })
    .flatten()
    .unwrap_or(0)
}

/// The gathered offer SDP (ICE inside the SDP, §16.7), or null.
///
/// # Safety
///
/// `handle` must be a handle returned by `sptc_call_create` and not yet closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_offer(handle: u64) -> *mut SptcBuf {
    guarded(|| with_call(handle, |e| e.offer().map(|s| pack(s.into_bytes()))))
        .flatten()
        .unwrap_or(std::ptr::null_mut())
}

/// Answers a received offer; returns the gathered answer SDP, or null.
///
/// # Safety
///
/// `handle` must be live; `remote_sdp` must point to a valid NUL-terminated UTF-8 string, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_answer(handle: u64, remote_sdp: *const c_char) -> *mut SptcBuf {
    let Some(sdp) = guarded(|| {
        unsafe { CStr::from_ptr(remote_sdp) }
            .to_str()
            .ok()
            .map(str::to_string)
    })
    .flatten() else {
        return std::ptr::null_mut();
    };
    guarded(|| with_call(handle, |e| e.answer(&sdp).map(|s| pack(s.into_bytes()))))
        .flatten()
        .unwrap_or(std::ptr::null_mut())
}

/// The offerer consumes the peer's answer.
///
/// # Safety
///
/// `handle` must be live; `remote_sdp` must point to a valid NUL-terminated UTF-8 string, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_set_answer(handle: u64, remote_sdp: *const c_char) -> i32 {
    let Some(sdp) = guarded(|| {
        unsafe { CStr::from_ptr(remote_sdp) }
            .to_str()
            .ok()
            .map(str::to_string)
    })
    .flatten() else {
        return -1;
    };
    let ok = guarded(|| {
        with_call(handle, |e| e.set_answer(&sdp).map(|_| std::ptr::null_mut())).is_some()
    })
    .unwrap_or(false);
    if ok { 0 } else { -1 }
}

/// Media keys (§16.4): `my_kid` encrypts, `peer_kid` decrypts; the
/// secret is the call secret from the offer (32 octets, hex).
///
/// # Safety
///
/// `handle` must be live; `secret_hex` must point to a valid NUL-terminated UTF-8 string, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_set_keys(
    handle: u64,
    my_kid: u64,
    peer_kid: u64,
    secret_hex: *const c_char,
) -> i32 {
    let Some(hex) = guarded(|| {
        unsafe { CStr::from_ptr(secret_hex) }
            .to_str()
            .ok()
            .map(str::to_string)
    })
    .flatten() else {
        return -1;
    };
    let ok = guarded(|| {
        let mut secret = Vec::new();
        let b = hex.as_bytes();
        if b.len() != 64 {
            return false;
        }
        for i in (0..64).step_by(2) {
            match u8::from_str_radix(&hex[i..i + 2], 16) {
                Ok(v) => secret.push(v),
                Err(_) => return false,
            }
        }
        with_call(handle, |e| {
            e.set_keys(my_kid, peer_kid, &secret)
                .map(|_| std::ptr::null_mut())
        })
        .is_some()
    })
    .unwrap_or(false);
    if ok { 0 } else { -1 }
}

/// Microphone PCM in (mono 48 kHz little-endian i16).
///
/// # Safety
///
/// `pcm` must point to `samples` readable Int16 values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_push_mic(handle: u64, pcm: *const i16, samples: usize) -> i32 {
    if pcm.is_null() {
        return -1;
    }
    let ok = guarded(|| {
        let slice = unsafe { std::slice::from_raw_parts(pcm, samples) };
        with_call(handle, |e| {
            e.push_mic(slice);
            Ok(std::ptr::null_mut())
        })
        .is_some()
    })
    .unwrap_or(false);
    if ok { 0 } else { -1 }
}

/// Decoded peer PCM out; returns samples written, -1 on a bad handle.
///
/// # Safety
///
/// `out` must be writable for `max_samples` Int16 values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_pull_speaker(
    handle: u64,
    out: *mut i16,
    max_samples: usize,
) -> isize {
    if out.is_null() {
        return -1;
    }
    guarded(|| {
        let slice = unsafe { std::slice::from_raw_parts_mut(out, max_samples) };
        CALLS
            .lock()
            .ok()
            .and_then(|mut c| c.get_mut(&handle).map(|e| e.pull_speaker(slice) as isize))
    })
    .flatten()
    .unwrap_or(-1)
}

/// The connection state: 0 new, 1 connecting, 2 connected, 3 failed,
/// 4 closed; -1 on a bad handle.
#[unsafe(no_mangle)]
pub extern "C" fn sptc_call_state(handle: u64) -> i32 {
    match CALLS.lock().ok().map(|c| {
        c.get(&handle).map(|e| match e.state() {
            crate::call::CallState::New => 0,
            crate::call::CallState::Connecting => 1,
            crate::call::CallState::Connected => 2,
            crate::call::CallState::Failed => 3,
            crate::call::CallState::Closed => 4,
        })
    }) {
        Some(Some(n)) => n,
        _ => -1,
    }
}

/// Closes the leg and drops it from the registry.
///
/// # Safety
///
/// `handle` must be a handle returned by `sptc_call_create` and not yet closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_call_close(handle: u64) {
    if let Ok(mut calls) = CALLS.lock() {
        if let Some(e) = calls.remove(&handle) {
            e.close();
        }
    }
}

fn with_call(
    handle: u64,
    f: impl FnOnce(&crate::call::CallEngine) -> Result<*mut SptcBuf, String>,
) -> Option<*mut SptcBuf> {
    CALLS.lock().ok()?.get(&handle).and_then(|e| f(e).ok())
}

static NEXT_CALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static CALLS: std::sync::LazyLock<std::sync::Mutex<HashMap<u64, crate::call::CallEngine>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// Releases a buffer any QR function returned. Null is fine.
///
/// # Safety
///
/// `buf` must be a pointer returned by this library, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_free_buf(buf: *mut SptcBuf) {
    if buf.is_null() {
        return;
    }
    unsafe {
        let b = Box::from_raw(buf);
        if !b.data.is_null() && b.len > 0 {
            drop(Vec::from_raw_parts(b.data, b.len, b.len));
        }
    }
}

/// Kept for callers that hold an opaque handle they no longer need.
///
/// # Safety
///
/// `p` must be a pointer this library returned, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sptc_free(_p: *mut c_void) {}
