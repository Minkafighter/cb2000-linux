//! C ABI staticlib bridge exposing the clean-room Rust CB2000 SDCP driver
//! (`cb2000-sdcp` + `cb2000-proto`) to a thin `libfprint-2-tod-1` C plugin.
//!
//! All `unsafe` code in this workspace is isolated to this FFI boundary crate.

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cb2000_proto::transport::{BoxFuture, TransportError, UsbTransport};
use cb2000_proto::types::{
    CaptureEvent, CapturePurpose, IdentifyOutcome, ProtoError, ProtocolVersion,
};
use cb2000_proto::{derive_linux_host_uuid, Cb2000Device};
use cb2000_sdcp::{AttestationPolicy, SDCP_DIGEST_LEN};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::runtime::{Builder, Runtime};
use tracing::{error, info};
use zeroize::Zeroize;

const DEFAULT_TOD_PIN_FILE: &str = "/var/lib/fprint/cb2000-sdcp-pin.json";
const ENV_TOD_PIN_FILE: &str = "CB2000_TOD_PIN_FILE";
const ENV_TOD_TRUSTED_CA_DIR: &str = "CB2000_TOD_TRUSTED_CA_DIR";

const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

static PIN_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TodPinFile {
    version: u32,
    model_cert_sha256: String,
    device_pubkey_sha256: String,
    #[serde(default)]
    protocol_version: Option<u8>,
}

struct LoadedTodPolicy {
    policy: AttestationPolicy,
    pinned_protocol_version: Option<u8>,
    has_cert_and_key_pins: bool,
}

fn tod_pin_path() -> PathBuf {
    std::env::var_os(ENV_TOD_PIN_FILE)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_TOD_PIN_FILE))
}

fn parse_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

fn load_tod_attestation_policy(pin_path: &Path) -> Result<LoadedTodPolicy, String> {
    let mut policy = AttestationPolicy::default();

    if let Some(ca_dir) = std::env::var_os(ENV_TOD_TRUSTED_CA_DIR).filter(|v| !v.is_empty()) {
        let ca_path = PathBuf::from(ca_dir);
        let ca_meta = fs::symlink_metadata(&ca_path)
            .map_err(|e| format!("failed to stat {ENV_TOD_TRUSTED_CA_DIR}: {e}"))?;
        if ca_meta.file_type().is_symlink() || !ca_meta.is_dir() {
            return Err(format!(
                "{ENV_TOD_TRUSTED_CA_DIR} must be a real directory (not a symlink)"
            ));
        }
        let entries = fs::read_dir(&ca_path)
            .map_err(|e| format!("failed to read {ENV_TOD_TRUSTED_CA_DIR}: {e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("read_dir entry failed: {e}"))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("failed to stat CA cert {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink inside {ENV_TOD_TRUSTED_CA_DIR}: {}",
                    path.display()
                ));
            }
            if meta.is_file() {
                let mut f = OpenOptions::new()
                    .read(true)
                    .custom_flags(O_NOFOLLOW)
                    .open(&path)
                    .map_err(|e| format!("failed to open CA cert {}: {e}", path.display()))?;
                let mut der = Vec::new();
                f.read_to_end(&mut der)
                    .map_err(|e| format!("failed to read CA cert {}: {e}", path.display()))?;
                policy.trusted_issuer_certs_der.push(der);
            }
        }
        if policy.trusted_issuer_certs_der.is_empty() {
            return Err(format!(
                "{ENV_TOD_TRUSTED_CA_DIR} ({}) contains no certificate files",
                ca_path.display()
            ));
        }
    }

    let my_uid = fs::metadata("/proc/self")
        .map_err(|e| format!("failed to read /proc/self metadata: {e}"))?
        .uid();

    match fs::symlink_metadata(pin_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink TOFU pin file: {}", pin_path.display()));
            }
            if !meta.is_file() {
                return Err(format!("TOFU pin path is not a regular file: {}", pin_path.display()));
            }
            let mode = meta.permissions().mode() & 0o777;
            if meta.uid() != my_uid || (mode & 0o077) != 0 {
                return Err(format!(
                    "insecure ownership or permissions on TOFU pin file: {}",
                    pin_path.display()
                ));
            }
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(pin_path)
                .map_err(|e| format!("failed to open TOFU pin file: {e}"))?;
            let mut raw = String::new();
            f.read_to_string(&mut raw)
                .map_err(|e| format!("failed to read TOFU pin file: {e}"))?;
            let parsed: TodPinFile = serde_json::from_str(&raw)
                .map_err(|e| format!("corrupted TOFU pin JSON: {e}"))?;
            let cert_pin = parse_hex_32(&parsed.model_cert_sha256)
                .ok_or_else(|| "corrupted model_cert_sha256 in TOFU pin file".to_string())?;
            let pk_pin = parse_hex_32(&parsed.device_pubkey_sha256)
                .ok_or_else(|| "corrupted device_pubkey_sha256 in TOFU pin file".to_string())?;
            if let Some(proto) = parsed.protocol_version {
                if !matches!(proto, 1 | 2) {
                    return Err("corrupted protocol_version in TOFU pin file".to_string());
                }
            }
            policy.pinned_model_cert_sha256.push(cert_pin);
            policy.pinned_device_pubkey_sha256.push(pk_pin);
            Ok(LoadedTodPolicy {
                policy,
                pinned_protocol_version: parsed.protocol_version,
                has_cert_and_key_pins: true,
            })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(LoadedTodPolicy {
            policy,
            pinned_protocol_version: None,
            has_cert_and_key_pins: false,
        }),
        Err(e) => Err(format!("failed to stat TOFU pin file: {e}")),
    }
}

fn save_tod_tofu_pin(
    pin_path: &Path,
    model_cert_sha256: [u8; 32],
    device_pubkey_sha256: [u8; 32],
    protocol_version: u8,
) -> Result<(), String> {
    if !matches!(protocol_version, 1 | 2) {
        return Err("invalid protocol_version for TOFU pin".to_string());
    }
    let parent = pin_path
        .parent()
        .ok_or_else(|| "TOFU pin path has no parent directory".to_string())?;
    let my_uid = fs::metadata("/proc/self")
        .map_err(|e| format!("failed to read /proc/self metadata: {e}"))?
        .uid();

    let dir_meta = match fs::symlink_metadata(parent) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create TOFU pin parent directory: {e}"))?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("failed to set TOFU pin parent directory permissions: {e}"))?;
            fs::symlink_metadata(parent)
                .map_err(|e| format!("failed to stat created TOFU pin parent directory: {e}"))?
        }
        Err(e) => return Err(format!("TOFU pin parent directory unavailable: {e}")),
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err("TOFU pin parent path is not a safe directory".to_string());
    }
    let dir_mode = dir_meta.permissions().mode() & 0o777;
    if dir_meta.uid() != my_uid || (dir_mode & 0o022) != 0 {
        return Err("TOFU pin parent directory has insecure ownership or permissions".to_string());
    }
    if let Ok(dst_meta) = fs::symlink_metadata(pin_path) {
        if dst_meta.file_type().is_symlink() {
            return Err("refusing to overwrite symlink at TOFU pin path".to_string());
        }
    }

    let data = TodPinFile {
        version: 1,
        model_cert_sha256: hex::encode(model_cert_sha256),
        device_pubkey_sha256: hex::encode(device_pubkey_sha256),
        protocol_version: Some(protocol_version),
    };
    let payload = serde_json::to_vec_pretty(&data)
        .map_err(|e| format!("failed to serialize TOFU pin: {e}"))?;

    let seq = PIN_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".cb2000-sdcp-pin.tmp.{}.{seq}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("failed to create TOFU pin temp file: {e}"))?;
    if let Err(e) = f.write_all(&payload).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write TOFU pin temp file: {e}"));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp, pin_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to atomically persist TOFU pin: {e}"));
    }
    if let Ok(dir_fd) = File::open(parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

pub const CB2000_TOD_OK: i32 = 0;
pub const CB2000_TOD_ERR_INVALID_ARG: i32 = -1;
pub const CB2000_TOD_ERR_TRANSPORT: i32 = -2;
pub const CB2000_TOD_ERR_SDCP: i32 = -3;
pub const CB2000_TOD_ERR_PROTOCOL: i32 = -4;
pub const CB2000_TOD_ERR_CANCELLED: i32 = -5;
pub const CB2000_TOD_ERR_TIMEOUT: i32 = -6;
pub const CB2000_TOD_ERR_SLOTS_FULL: i32 = -7;
pub const CB2000_TOD_ERR_DUPLICATE: i32 = -8;
pub const CB2000_TOD_ERR_NOT_FOUND: i32 = -9;
pub const CB2000_TOD_ERR_NO_MATCH: i32 = -10;
pub const CB2000_TOD_ERR_BAD_CAPTURE: i32 = -11;
pub const CB2000_TOD_ERR_INTERNAL: i32 = -12;

pub const CB2000_TOD_EVENT_FINGER_NEEDED: u32 = 1;
pub const CB2000_TOD_EVENT_FINGER_PRESENT: u32 = 2;
pub const CB2000_TOD_EVENT_FINGER_REMOVED: u32 = 3;
pub const CB2000_TOD_EVENT_STAGE_PASSED: u32 = 4;
pub const CB2000_TOD_EVENT_RETRY_SCAN: u32 = 5;

const CAPTURE_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const FINGER_UP_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

type ControlInFn = unsafe extern "C" fn(*mut c_void, u8, u16, u16, *mut u8, usize) -> i32;
type BulkOutFn = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> i32;
type BulkInFn = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> i32;
pub type Cb2000ProgressCb = Option<unsafe extern "C" fn(u32, u32, *mut c_void)>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Cb2000UsbVtable {
    pub control_in: Option<ControlInFn>,
    pub bulk_out: Option<BulkOutFn>,
    pub bulk_in: Option<BulkInFn>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cb2000TodCaps {
    pub protocol_version: u8,
    pub partition_id: u8,
    pub supports_finger_up_poll: u8,
    pub _reserved: u8,
    pub enroll_stages: u32,
    pub max_slots: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cb2000TodSlot {
    pub slot_index: u8,
    pub sub_factor: u8,
    pub enrollment_id: [u8; SDCP_DIGEST_LEN],
}

#[derive(Clone, Copy)]
struct SendPtr(*mut c_void);

// SAFETY: `libfprint` serializes device actions on a single opened `FpDevice`
// and `Cb2000TodHandle` holds `op_lock` across all USB operations using `usb_ctx`.
unsafe impl Send for SendPtr {}
// SAFETY: Same synchronization guarantee as `Send` via `op_lock`.
unsafe impl Sync for SendPtr {}

struct FfiUsbTransport {
    control_in: ControlInFn,
    bulk_out: BulkOutFn,
    bulk_in: BulkInFn,
    usb_ctx: SendPtr,
}

impl UsbTransport for FfiUsbTransport {
    fn control_in<'a>(
        &'a self,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; usize::from(length)];
            // SAFETY: `buf` is valid for `buf.len()` writable bytes and `control_in`
            // is invoked synchronously under `op_lock`.
            let rc = unsafe {
                (self.control_in)(
                    self.usb_ctx.0,
                    request,
                    value,
                    index,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if rc < 0 {
                return Err(TransportError::Io(format!("GUsb control_in failed ({rc})")));
            }
            let actual = usize::try_from(rc).unwrap_or(0).min(buf.len());
            buf.truncate(actual);
            Ok(buf)
        })
    }

    fn bulk_out<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            // SAFETY: `data` is valid for `data.len()` readable bytes and `bulk_out`
            // does not retain the pointer past return.
            let rc = unsafe { (self.bulk_out)(self.usb_ctx.0, data.as_ptr(), data.len()) };
            if rc < 0 {
                return Err(TransportError::Io(format!("GUsb bulk_out failed ({rc})")));
            }
            Ok(())
        })
    }

    fn bulk_in<'a>(&'a self, length: usize) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let mut buf = vec![0u8; length];
            // SAFETY: `buf` is valid for `buf.len()` writable bytes and `bulk_in`
            // is invoked synchronously under `op_lock`.
            let rc = unsafe { (self.bulk_in)(self.usb_ctx.0, buf.as_mut_ptr(), buf.len()) };
            if rc < 0 {
                return Err(TransportError::Io(format!("GUsb bulk_in failed ({rc})")));
            }
            let actual = usize::try_from(rc).unwrap_or(0).min(length);
            if actual < length {
                return Err(TransportError::ShortTransfer {
                    expected: length,
                    actual,
                });
            }
            Ok(buf)
        })
    }
}

/// Opaque handle exposed across the C FFI boundary.
pub struct Cb2000TodHandle {
    rt: Runtime,
    dev: Mutex<Option<Cb2000Device<FfiUsbTransport>>>,
    cancel: Arc<AtomicBool>,
    closed: AtomicBool,
    op_lock: Mutex<()>,
    last_error: Mutex<String>,
}

impl Cb2000TodHandle {
    fn set_error(&self, msg: String) {
        let mut guard = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        *guard = msg;
    }

    fn clear_error(&self) {
        let mut guard = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

fn map_proto_error(err: &ProtoError) -> i32 {
    match err {
        ProtoError::Cancelled => CB2000_TOD_ERR_CANCELLED,
        ProtoError::CaptureTimeout => CB2000_TOD_ERR_TIMEOUT,
        ProtoError::Sdcp(_) => CB2000_TOD_ERR_SDCP,
        ProtoError::Transport(TransportError::Timeout(_)) => CB2000_TOD_ERR_TIMEOUT,
        ProtoError::Transport(_) => CB2000_TOD_ERR_TRANSPORT,
        ProtoError::SlotsFull(_) => CB2000_TOD_ERR_SLOTS_FULL,
        _ => CB2000_TOD_ERR_PROTOCOL,
    }
}

fn record_proto_error(handle: &Cb2000TodHandle, err: ProtoError) -> i32 {
    if matches!(err, ProtoError::Sdcp(_)) {
        // Tear down and zeroize the suspect SDCP session so subsequent operations fail closed
        // until libfprint closes and re-opens the device with fresh attestation.
        *handle.dev.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    let code = map_proto_error(&err);
    handle.set_error(err.to_string());
    code
}

fn emit_progress(cb: Cb2000ProgressCb, ctx: SendPtr, kind: u32, value: u32) {
    if let Some(func) = cb {
        // SAFETY: `func` and `ctx` are guaranteed valid by the C caller for the
        // duration of the synchronous FFI operation.
        unsafe {
            func(kind, value, ctx.0);
        }
    }
}

fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// # Safety
/// Caller must ensure `handle` is either null or a live pointer returned by `cb2000_tod_open`
/// that has not yet been freed by `cb2000_tod_close`.
unsafe fn borrow_handle(handle: *const Cb2000TodHandle) -> Result<Arc<Cb2000TodHandle>, i32> {
    if handle.is_null() || !handle.is_aligned() {
        return Err(CB2000_TOD_ERR_INVALID_ARG);
    }
    // SAFETY: `handle` was produced via `Arc::into_raw` in `cb2000_tod_open`. Incrementing
    // the strong count avoids forming a `Unique` Box alias and defers deallocation if a
    // reentrant/concurrent `cb2000_tod_close` executes while an FFI frame is still active.
    let arc = unsafe {
        Arc::increment_strong_count(handle);
        Arc::from_raw(handle)
    };
    if arc.closed.load(Ordering::SeqCst) {
        return Err(CB2000_TOD_ERR_INVALID_ARG);
    }
    Ok(arc)
}

fn guard_ffi(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(CB2000_TOD_ERR_INTERNAL)
}

/// Open the CB2000 sensor over the caller-supplied USB vtable, verify full SDCP attestation,
/// and return an initialized `Cb2000TodHandle` plus discovered capabilities.
///
/// # Safety
/// `vtable`, `out_handle`, and `out_caps` must be valid aligned pointers. `usb_ctx` is passed
/// verbatim to `vtable` callbacks.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_open(
    vtable: *const Cb2000UsbVtable,
    usb_ctx: *mut c_void,
    out_handle: *mut *mut Cb2000TodHandle,
    out_caps: *mut Cb2000TodCaps,
) -> i32 {
    guard_ffi(|| {
        if vtable.is_null()
            || out_handle.is_null()
            || out_caps.is_null()
            || !vtable.is_aligned()
            || !out_handle.is_aligned()
            || !out_caps.is_aligned()
        {
            return CB2000_TOD_ERR_INVALID_ARG;
        }
        // SAFETY: `out_handle` was verified non-null and aligned above.
        unsafe {
            *out_handle = ptr::null_mut();
        }

        // SAFETY: `vtable` is verified non-null, aligned, and points to a valid `Cb2000UsbVtable`.
        let vt = unsafe { ptr::read(vtable) };
        let (Some(control_in), Some(bulk_out), Some(bulk_in)) =
            (vt.control_in, vt.bulk_out, vt.bulk_in)
        else {
            return CB2000_TOD_ERR_INVALID_ARG;
        };

        let rt = match Builder::new_current_thread().enable_time().build() {
            Ok(rt) => rt,
            Err(e) => {
                error!(error = %e, "Failed to construct Tokio runtime for cb2000-tod");
                return CB2000_TOD_ERR_INTERNAL;
            }
        };

        let transport = FfiUsbTransport {
            control_in,
            bulk_out,
            bulk_in,
            usb_ctx: SendPtr(usb_ctx),
        };
        let host_uuid = derive_linux_host_uuid();
        let pin_path = tod_pin_path();
        let loaded = match load_tod_attestation_policy(&pin_path) {
            Ok(p) => p,
            Err(e) => {
                error!(error = %e, pin_file = %pin_path.display(), "cb2000_tod_open attestation policy error");
                return CB2000_TOD_ERR_SDCP;
            }
        };

        let dev = match rt.block_on(Cb2000Device::open(transport, &loaded.policy, host_uuid)) {
            Ok(dev) => dev,
            Err(e) => {
                error!(error = %e, "cb2000_tod_open failed");
                return map_proto_error(&e);
            }
        };

        let observed_proto = match dev.capabilities().protocol {
            ProtocolVersion::V1 => 1u8,
            ProtocolVersion::V2 => 2u8,
        };
        if loaded.pinned_protocol_version == Some(2) && observed_proto != 2 {
            error!(
                pin_file = %pin_path.display(),
                observed_proto,
                "Refusing SDCP session: sensor downgraded from pinned Protocol V2 to V1"
            );
            return CB2000_TOD_ERR_SDCP;
        }

        if !loaded.has_cert_and_key_pins || loaded.pinned_protocol_version.is_none() {
            let att = dev.attestation();
            let cert_sha = loaded
                .policy
                .pinned_model_cert_sha256
                .first()
                .copied()
                .unwrap_or(att.model_cert_sha256);
            let pk_sha = loaded
                .policy
                .pinned_device_pubkey_sha256
                .first()
                .copied()
                .unwrap_or(att.device_pubkey_sha256);
            let pinned_proto = loaded.pinned_protocol_version.unwrap_or(observed_proto);
            match save_tod_tofu_pin(&pin_path, cert_sha, pk_sha, pinned_proto) {
                Ok(()) => info!(
                    pin_file = %pin_path.display(),
                    cert_sha256 = %hex::encode(cert_sha),
                    device_pubkey_sha256 = %hex::encode(pk_sha),
                    protocol_version = pinned_proto,
                    "Recorded TOFU SDCP attestation pins for libfprint TOD"
                ),
                Err(e) => {
                    error!(
                        error = %e,
                        pin_file = %pin_path.display(),
                        "Refusing fail-open SDCP session: could not persist TOFU pin file"
                    );
                    return CB2000_TOD_ERR_SDCP;
                }
            }
        }

        let caps = dev.capabilities();
        let c_caps = Cb2000TodCaps {
            protocol_version: match caps.protocol {
                ProtocolVersion::V1 => 1,
                ProtocolVersion::V2 => 2,
            },
            partition_id: dev.partition_id(),
            supports_finger_up_poll: u8::from(caps.supports_finger_up_poll),
            _reserved: 0,
            enroll_stages: caps.enroll_stages,
            max_slots: u32::try_from(caps.max_slots).unwrap_or(10),
        };

        let arc = Arc::new(Cb2000TodHandle {
            rt,
            dev: Mutex::new(Some(dev)),
            cancel: Arc::new(AtomicBool::new(false)),
            closed: AtomicBool::new(false),
            op_lock: Mutex::new(()),
            last_error: Mutex::new(String::new()),
        });

        // SAFETY: `out_caps` and `out_handle` were verified non-null and aligned above.
        unsafe {
            *out_caps = c_caps;
            *out_handle = Arc::into_raw(arc).cast_mut();
        }
        CB2000_TOD_OK
    })
}

/// Close and free a `Cb2000TodHandle`. Safe to call with `NULL`.
///
/// # Safety
/// `handle` must be null or a valid live pointer from `cb2000_tod_open` not previously closed.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_close(handle: *mut Cb2000TodHandle) {
    if handle.is_null() || !handle.is_aligned() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Reclaims the owner's `Arc` reference created by `Arc::into_raw` in `cb2000_tod_open`.
        // If another frame holds a cloned `Arc`, deallocation is safely deferred until it exits.
        let arc = unsafe { Arc::from_raw(handle.cast_const()) };
        arc.closed.store(true, Ordering::SeqCst);
        arc.cancel.store(true, Ordering::SeqCst);
        drop(arc);
    }));
}

/// Signal an active `cb2000_tod_enroll` or `cb2000_tod_identify` call to cancel cleanly.
///
/// # Safety
/// `handle` must be null or a valid live pointer from `cb2000_tod_open`.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_cancel(handle: *const Cb2000TodHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Only sets an atomic flag while `handle` is live.
        if let Ok(h) = unsafe { borrow_handle(handle) } {
            h.cancel.store(true, Ordering::SeqCst);
        }
    }));
}

enum EnrollOutcome {
    Committed([u8; SDCP_DIGEST_LEN]),
    Duplicate,
}

/// Execute a full SDCP-authenticated enrollment on the chip.
///
/// # Safety
/// `handle` must be valid; `out_enrollment_id` must point to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_enroll(
    handle: *const Cb2000TodHandle,
    sub_factor: u8,
    progress_cb: Cb2000ProgressCb,
    progress_ctx: *mut c_void,
    out_enrollment_id: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_enrollment_id.is_null() {
            return CB2000_TOD_ERR_INVALID_ARG;
        }
        // SAFETY: Caller guarantees `handle` is live until `cb2000_tod_close`.
        let h = match unsafe { borrow_handle(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };

        let _op_guard = h.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        h.clear_error();
        h.cancel.store(false, Ordering::SeqCst);
        let pctx = SendPtr(progress_ctx);

        let res: Result<EnrollOutcome, ProtoError> = {
            let dev_guard = h.dev.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dev) = dev_guard.as_ref() else {
                h.set_error("SDCP session invalidated; reopen device".to_string());
                return CB2000_TOD_ERR_SDCP;
            };
            h.rt.block_on(async {
                let nonce = dev.enroll_begin().await?;
                let total_stages = dev.capabilities().enroll_stages;
                let mut completed = 0u32;

                while completed < total_stages {
                    emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_FINGER_NEEDED, completed);
                    dev.wait_for_capture(
                        CapturePurpose::Enroll,
                        h.cancel.clone(),
                        Some(CAPTURE_WAIT_TIMEOUT),
                        |ev| {
                            if ev == CaptureEvent::RetryNeeded {
                                emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_RETRY_SCAN, 0);
                            }
                        },
                    )
                    .await?;

                    emit_progress(
                        progress_cb,
                        pctx,
                        CB2000_TOD_EVENT_FINGER_PRESENT,
                        completed,
                    );
                    let outcome = dev.enroll_accept_sample().await?;
                    if outcome.accepted {
                        completed += 1;
                        emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_STAGE_PASSED, completed);
                        if completed < total_stages {
                            dev.wait_for_finger_up(
                                CapturePurpose::Enroll,
                                h.cancel.clone(),
                                Some(FINGER_UP_WAIT_TIMEOUT),
                            )
                            .await?;
                            emit_progress(
                                progress_cb,
                                pctx,
                                CB2000_TOD_EVENT_FINGER_REMOVED,
                                completed,
                            );
                        }
                    } else {
                        emit_progress(
                            progress_cb,
                            pctx,
                            CB2000_TOD_EVENT_RETRY_SCAN,
                            u32::from(outcome.status_code),
                        );
                        dev.wait_for_finger_up(
                            CapturePurpose::Enroll,
                            h.cancel.clone(),
                            Some(FINGER_UP_WAIT_TIMEOUT),
                        )
                        .await?;
                        emit_progress(
                            progress_cb,
                            pctx,
                            CB2000_TOD_EVENT_FINGER_REMOVED,
                            completed,
                        );
                    }
                }

                if dev.check_duplicate().await?.is_some() {
                    emit_progress(
                        progress_cb,
                        pctx,
                        CB2000_TOD_EVENT_FINGER_REMOVED,
                        completed,
                    );
                    return Ok(EnrollOutcome::Duplicate);
                }

                let enrollment_id = dev.enroll_commit(sub_factor, &nonce).await?;
                emit_progress(
                    progress_cb,
                    pctx,
                    CB2000_TOD_EVENT_FINGER_REMOVED,
                    completed,
                );
                Ok(EnrollOutcome::Committed(enrollment_id))
            })
        };

        match res {
            Ok(EnrollOutcome::Committed(mut id)) => {
                // SAFETY: `out_enrollment_id` was verified non-null and writable for 32 bytes.
                unsafe {
                    ptr::copy_nonoverlapping(id.as_ptr(), out_enrollment_id, SDCP_DIGEST_LEN);
                }
                id.zeroize();
                CB2000_TOD_OK
            }
            Ok(EnrollOutcome::Duplicate) => {
                h.set_error("enrolled finger duplicates an existing template".to_string());
                CB2000_TOD_ERR_DUPLICATE
            }
            Err(e) => record_proto_error(&h, e),
        }
    })
}

/// Capture and match a finger with mandatory constant-time SDCP `AuthorizedIdentity`
/// MAC verification.
///
/// # Safety
/// `handle` must be valid; `out_enrollment_id` must point to 32 writable bytes.
/// `out_sub_factor` and `out_bad_capture_code` may be null if not needed.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_identify(
    handle: *const Cb2000TodHandle,
    progress_cb: Cb2000ProgressCb,
    progress_ctx: *mut c_void,
    out_sub_factor: *mut u8,
    out_enrollment_id: *mut u8,
    out_bad_capture_code: *mut u8,
) -> i32 {
    guard_ffi(|| {
        if out_enrollment_id.is_null() {
            return CB2000_TOD_ERR_INVALID_ARG;
        }
        // SAFETY: Caller guarantees `handle` is live until `cb2000_tod_close`.
        let h = match unsafe { borrow_handle(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };

        let _op_guard = h.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        h.clear_error();
        h.cancel.store(false, Ordering::SeqCst);
        let pctx = SendPtr(progress_ctx);

        let res: Result<IdentifyOutcome, ProtoError> = {
            let dev_guard = h.dev.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dev) = dev_guard.as_ref() else {
                h.set_error("SDCP session invalidated; reopen device".to_string());
                return CB2000_TOD_ERR_SDCP;
            };
            h.rt.block_on(async {
                emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_FINGER_NEEDED, 0);
                dev.wait_for_capture(
                    CapturePurpose::Identify,
                    h.cancel.clone(),
                    Some(CAPTURE_WAIT_TIMEOUT),
                    |ev| {
                        if ev == CaptureEvent::RetryNeeded {
                            emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_RETRY_SCAN, 0);
                        }
                    },
                )
                .await?;

                emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_FINGER_PRESENT, 0);
                let outcome = dev.identify_captured().await;
                emit_progress(progress_cb, pctx, CB2000_TOD_EVENT_FINGER_REMOVED, 0);
                outcome
            })
        };

        match res {
            Ok(IdentifyOutcome::Match {
                sub_factor,
                mut enrollment_id,
                ..
            }) => {
                if !out_sub_factor.is_null() {
                    // SAFETY: Verified non-null above.
                    unsafe {
                        ptr::write(out_sub_factor, sub_factor);
                    }
                }
                // SAFETY: `out_enrollment_id` was verified non-null and writable for 32 bytes.
                unsafe {
                    ptr::copy_nonoverlapping(
                        enrollment_id.as_ptr(),
                        out_enrollment_id,
                        SDCP_DIGEST_LEN,
                    );
                }
                enrollment_id.zeroize();
                CB2000_TOD_OK
            }
            Ok(IdentifyOutcome::NoMatch) => {
                h.set_error("no matching template found on sensor".to_string());
                CB2000_TOD_ERR_NO_MATCH
            }
            Ok(IdentifyOutcome::BadCapture { code }) => {
                if !out_bad_capture_code.is_null() {
                    // SAFETY: Verified non-null above.
                    unsafe {
                        ptr::write(out_bad_capture_code, code);
                    }
                }
                h.set_error(format!("bad capture quality (code=0x{code:02x})"));
                CB2000_TOD_ERR_BAD_CAPTURE
            }
            Err(e) => record_proto_error(&h, e),
        }
    })
}

/// Enumerate occupied template slots owned by this Linux host partition.
///
/// # Safety
/// `handle` and `out_count` must be non-null; if `max_slots > 0`, `out_slots` must be writable
/// for at least `max_slots` elements.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_list_slots(
    handle: *const Cb2000TodHandle,
    out_slots: *mut Cb2000TodSlot,
    max_slots: usize,
    out_count: *mut usize,
) -> i32 {
    guard_ffi(|| {
        let max_bytes = max_slots.checked_mul(std::mem::size_of::<Cb2000TodSlot>());
        if out_count.is_null()
            || !out_count.is_aligned()
            || max_bytes.is_none_or(|b| b > isize::MAX as usize)
            || (max_slots > 0 && (out_slots.is_null() || !out_slots.is_aligned()))
        {
            return CB2000_TOD_ERR_INVALID_ARG;
        }
        // SAFETY: Caller guarantees `handle` is live until `cb2000_tod_close`.
        let h = match unsafe { borrow_handle(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };

        let _op_guard = h.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        h.clear_error();

        let owned_res = {
            let dev_guard = h.dev.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dev) = dev_guard.as_ref() else {
                h.set_error("SDCP session invalidated; reopen device".to_string());
                return CB2000_TOD_ERR_SDCP;
            };
            h.rt.block_on(dev.list_owned_slots())
        };
        let mut owned = match owned_res {
            Ok(slots) => slots,
            Err(e) => return record_proto_error(&h, e),
        };

        let copy_len = owned.len().min(max_slots);
        for (idx, s) in owned.iter().take(copy_len).enumerate() {
            let slot = Cb2000TodSlot {
                slot_index: s.slot_index,
                sub_factor: s.sub_factor,
                enrollment_id: s.enrollment_id,
            };
            // SAFETY: `out_slots` was checked non-null, aligned, and bounded above.
            unsafe {
                ptr::write(out_slots.add(idx), slot);
            }
        }
        for s in owned.iter_mut() {
            s.enrollment_id.zeroize();
        }
        // SAFETY: `out_count` was checked non-null and aligned above.
        unsafe {
            ptr::write(out_count, copy_len);
        }
        CB2000_TOD_OK
    })
}

/// Delete the Linux-owned sensor slot(s) whose 32-byte `enrollment_id` matches in constant time.
///
/// # Safety
/// `handle` must be valid and `enrollment_id` must point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_delete_by_id(
    handle: *const Cb2000TodHandle,
    enrollment_id: *const u8,
) -> i32 {
    guard_ffi(|| {
        if enrollment_id.is_null() {
            return CB2000_TOD_ERR_INVALID_ARG;
        }
        // SAFETY: `enrollment_id` is non-null and readable for 32 bytes.
        let mut target: [u8; SDCP_DIGEST_LEN] = match unsafe {
            slice::from_raw_parts(enrollment_id, SDCP_DIGEST_LEN)
        }
        .try_into()
        {
            Ok(arr) => arr,
            Err(_) => return CB2000_TOD_ERR_INVALID_ARG,
        };

        // SAFETY: Caller guarantees `handle` is live until `cb2000_tod_close`.
        let h = match unsafe { borrow_handle(handle) } {
            Ok(h) => h,
            Err(code) => {
                target.zeroize();
                return code;
            }
        };

        let _op_guard = h.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        h.clear_error();

        let deleted_res = {
            let dev_guard = h.dev.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dev) = dev_guard.as_ref() else {
                target.zeroize();
                h.set_error("SDCP session invalidated; reopen device".to_string());
                return CB2000_TOD_ERR_SDCP;
            };
            h.rt.block_on(async {
                let mut owned = dev.list_owned_slots().await?;
                let mut count = 0usize;
                for slot in owned.iter_mut() {
                    if bool::from(slot.enrollment_id.ct_eq(&target)) {
                        dev.delete_owned_slot(slot.slot_index).await?;
                        count += 1;
                    }
                    slot.enrollment_id.zeroize();
                }
                Ok::<usize, ProtoError>(count)
            })
        };
        target.zeroize();

        let deleted = match deleted_res {
            Ok(n) => n,
            Err(e) => return record_proto_error(&h, e),
        };

        if deleted == 0 {
            h.set_error("no matching enrollment_id on sensor".to_string());
            return CB2000_TOD_ERR_NOT_FOUND;
        }
        CB2000_TOD_OK
    })
}

/// Delete all template slots owned by this Linux host's partition (preserving other OS slots).
///
/// # Safety
/// `handle` must be valid; `out_deleted` may be null.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_clear_storage(
    handle: *const Cb2000TodHandle,
    out_deleted: *mut usize,
) -> i32 {
    guard_ffi(|| {
        if !out_deleted.is_null() && !out_deleted.is_aligned() {
            return CB2000_TOD_ERR_INVALID_ARG;
        }
        // SAFETY: Caller guarantees `handle` is live until `cb2000_tod_close`.
        let h = match unsafe { borrow_handle(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };

        let _op_guard = h.op_lock.lock().unwrap_or_else(|e| e.into_inner());
        h.clear_error();

        let deleted_res = {
            let dev_guard = h.dev.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dev) = dev_guard.as_ref() else {
                h.set_error("SDCP session invalidated; reopen device".to_string());
                return CB2000_TOD_ERR_SDCP;
            };
            h.rt.block_on(dev.delete_all_owned_slots())
        };
        let deleted = match deleted_res {
            Ok(n) => n,
            Err(e) => return record_proto_error(&h, e),
        };

        if !out_deleted.is_null() {
            // SAFETY: `out_deleted` was verified non-null and aligned above.
            unsafe {
                ptr::write(out_deleted, deleted);
            }
        }
        CB2000_TOD_OK
    })
}

/// Constant-time comparison of two 32-byte enrollment IDs.
///
/// # Safety
/// `a` and `b` must be null or point to 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_ct_eq_id(a: *const u8, b: *const u8) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Both pointers are verified non-null and readable for 32 bytes.
        let sa = unsafe { slice::from_raw_parts(a, SDCP_DIGEST_LEN) };
        // SAFETY: Both pointers are verified non-null and readable for 32 bytes.
        let sb = unsafe { slice::from_raw_parts(b, SDCP_DIGEST_LEN) };
        bool::from(sa.ct_eq(sb))
    }))
    .unwrap_or(false)
}

/// Copy the last recorded error message as a valid NUL-terminated UTF-8 string into `buf`.
///
/// Truncates cleanly on a UTF-8 codepoint boundary and returns the number of bytes written
/// excluding the NUL terminator.
///
/// # Safety
/// `handle` and `buf` may be null; if `buf` is non-null and `buf_len > 0`, `buf` must be
/// writable for `buf_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn cb2000_tod_last_error(
    handle: *const Cb2000TodHandle,
    buf: *mut u8,
    buf_len: usize,
) -> usize {
    if handle.is_null() || !handle.is_aligned() || buf.is_null() || buf_len == 0 {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` is verified non-null, aligned, and guaranteed live by caller.
        let Ok(h) = (unsafe { borrow_handle(handle) }) else {
            return 0;
        };
        let msg = h
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let copy_len = floor_utf8_boundary(&msg, buf_len - 1);
        // SAFETY: `buf` is writable for `buf_len` bytes and `copy_len < buf_len`.
        unsafe {
            ptr::copy_nonoverlapping(msg.as_ptr(), buf, copy_len);
            ptr::write(buf.add(copy_len), 0);
        }
        copy_len
    }))
    .unwrap_or(0)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cb2000_proto::types::{
        CmdDirection, ACCEPT_SAMPLE_RESULT_LEN, CHECK_DUP_RESULT_LEN, IDENTIFY_RESULT_LEN,
        MAX_SLOTS, SDCP_CONNECT_RESP_LEN, SLOT_ENTRY_V2_LEN,
    };
    use cb2000_sdcp::{kbkdf_counter_hmac_sha256, sdcp_mac, SDCP_FW_BINDING_PREFIX};
    use p256::ecdh::EphemeralSecret;
    use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::elliptic_curve::Generate;
    use p256::PublicKey;
    use sha2::{Digest, Sha256};
    use std::collections::VecDeque;

    #[derive(der::Sequence)]
    struct TestTbsCertificate {
        #[asn1(context_specific = "0", default = "Default::default")]
        version: x509_cert::Version,
        serial_number: x509_cert::serial_number::SerialNumber,
        signature: spki::AlgorithmIdentifierOwned,
        issuer: x509_cert::name::Name,
        validity: x509_cert::time::Validity,
        subject: x509_cert::name::Name,
        subject_public_key_info: spki::SubjectPublicKeyInfoOwned,
    }

    #[derive(der::Sequence)]
    struct TestCertificateDer {
        tbs_certificate: TestTbsCertificate,
        signature_algorithm: spki::AlgorithmIdentifierOwned,
        signature: der::asn1::BitString,
    }

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct MockSlot {
        valid: bool,
        sub_factor: u8,
        id: [u8; 32],
        pid: u8,
        uuid: [u8; 16],
    }

    struct MockUsbState {
        model_sk: SigningKey,
        model_cert_der: Vec<u8>,
        device_sk: SigningKey,
        pending_hdr: Option<[u8; 12]>,
        in_queue: VecDeque<Vec<u8>>,
        mac_key: [u8; 32],
        enroll_nonce: [u8; 32],
        identify_nonce: [u8; 32],
        slots: Vec<MockSlot>,
        poll_count: u8,
        protocol_v2: bool,
    }

    fn test_cert(sk: &SigningKey) -> Vec<u8> {
        use der::asn1::BitString;
        use der::Encode;
        use spki::{AlgorithmIdentifierOwned, ObjectIdentifier, SubjectPublicKeyInfoOwned};
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::time::{Time, Validity};

        let sig_alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let spki_alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
            parameters: Some(
                der::Any::encode_from(&ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")).unwrap(),
            ),
        };
        let pub_bytes = sk.verifying_key().to_sec1_point(false);
        let tbs = TestTbsCertificate {
            version: x509_cert::Version::V3,
            serial_number: SerialNumber::new(&[1]).unwrap(),
            signature: sig_alg.clone(),
            issuer: "CN=Mock CB2000".parse::<Name>().unwrap(),
            validity: Validity::new(
                Time::UtcTime(
                    der::asn1::UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000))
                        .unwrap(),
                ),
                Time::UtcTime(
                    der::asn1::UtcTime::from_unix_duration(Duration::from_secs(1_900_000_000))
                        .unwrap(),
                ),
            ),
            subject: "CN=Mock CB2000".parse::<Name>().unwrap(),
            subject_public_key_info: SubjectPublicKeyInfoOwned {
                algorithm: spki_alg,
                subject_public_key: BitString::from_bytes(pub_bytes.as_bytes()).unwrap(),
            },
        };
        let tbs_der = tbs.to_der().unwrap();
        let sig: Signature = sk.sign_prehash(&Sha256::digest(&tbs_der)).unwrap();
        let cert = TestCertificateDer {
            tbs_certificate: tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
        };
        cert.to_der().unwrap()
    }

    impl MockUsbState {
        fn new() -> Self {
            let model_sk = SigningKey::generate();
            let model_cert_der = test_cert(&model_sk);
            let mut slots: Vec<MockSlot> = (0..MAX_SLOTS)
                .map(|_| MockSlot {
                    valid: false,
                    sub_factor: 0,
                    id: [0u8; 32],
                    pid: 0,
                    uuid: [0u8; 16],
                })
                .collect();
            slots[0] = MockSlot {
                valid: true,
                sub_factor: 1,
                id: [0xEE; 32],
                pid: 0,
                uuid: [0x11; 16], // Windows dual-boot slot
            };
            Self {
                model_sk,
                model_cert_der,
                device_sk: SigningKey::generate(),
                pending_hdr: None,
                in_queue: VecDeque::new(),
                mac_key: [0u8; 32],
                enroll_nonce: [0x44; 32],
                identify_nonce: [0u8; 32],
                slots,
                poll_count: 0,
                protocol_v2: true,
            }
        }

        fn handle_command(&mut self, hdr: [u8; 12], payload: Option<&[u8]>) {
            let op = hdr[1];
            let ok_status = vec![0u8; 5];
            let nonzero_status = vec![0x01, 0xef, 0xff, 0xff, 0xff];

            match op {
                0x01 => {
                    let req = payload.unwrap();
                    let r_h = &req[2..34];
                    let pk_h = PublicKey::from_sec1_bytes(&req[36..101]).unwrap();
                    let pk_d: [u8; 65] = self
                        .device_sk
                        .verifying_key()
                        .to_sec1_point(false)
                        .as_bytes()
                        .try_into()
                        .unwrap();
                    let fw_sk = EphemeralSecret::generate();
                    let pk_f: [u8; 65] = PublicKey::from(&fw_sk)
                        .to_sec1_point(false)
                        .as_bytes()
                        .try_into()
                        .unwrap();
                    let h_f = [0x33u8; 32];
                    let s_m: Signature = self.model_sk.sign_prehash(&Sha256::digest(pk_d)).unwrap();
                    let mut h = Sha256::new();
                    h.update(SDCP_FW_BINDING_PREFIX);
                    h.update(h_f);
                    h.update(pk_f);
                    let s_d: Signature = self.device_sk.sign_prehash(&h.finalize()).unwrap();

                    let mut claim = Vec::new();
                    claim.extend_from_slice(&self.model_cert_der);
                    claim.extend_from_slice(&pk_d);
                    claim.extend_from_slice(&pk_f);
                    claim.extend_from_slice(&h_f);
                    claim.extend_from_slice(&s_m.to_bytes());
                    claim.extend_from_slice(&s_d.to_bytes());

                    let r_d = [0x77u8; 32];
                    let shared = fw_sk.diffie_hellman(&pk_h);
                    let mut ctx = [0u8; 64];
                    ctx[..32].copy_from_slice(r_h);
                    ctx[32..].copy_from_slice(&r_d);
                    let mut ms = [0u8; 32];
                    kbkdf_counter_hmac_sha256(
                        &shared.raw_secret_bytes()[..],
                        b"master secret",
                        &ctx,
                        &mut ms,
                    )
                    .unwrap();
                    let mut app = [0u8; 64];
                    kbkdf_counter_hmac_sha256(&ms, b"application keys", &[], &mut app).unwrap();
                    self.mac_key.copy_from_slice(&app[..32]);

                    let claim_hash: [u8; 32] = Sha256::digest(&claim).into();
                    let mac = sdcp_mac(&self.mac_key, b"connect", &[&claim_hash]).unwrap();

                    let mut resp = vec![0u8; SDCP_CONNECT_RESP_LEN];
                    let mut c = 0usize;
                    resp[c..c + 2].copy_from_slice(&32u16.to_le_bytes());
                    c += 2;
                    resp[c..c + 32].copy_from_slice(&r_d);
                    c += 32;
                    resp[c..c + 2].copy_from_slice(&(claim.len() as u16).to_le_bytes());
                    c += 2;
                    resp[c..c + claim.len()].copy_from_slice(&claim);
                    c += claim.len();
                    resp[c..c + 2].copy_from_slice(&32u16.to_le_bytes());
                    c += 2;
                    resp[c..c + 32].copy_from_slice(&mac);

                    self.in_queue.push_back(ok_status);
                    self.in_queue.push_back(resp);
                }
                0x02 => {
                    self.in_queue.push_back(ok_status);
                }
                0x05 => {
                    self.poll_count = 0;
                    self.in_queue.push_back(ok_status);
                }
                0x06 => {
                    self.poll_count += 1;
                    let code = if self.poll_count < 2 { 0x01 } else { 0x00 };
                    self.in_queue.push_back(vec![code, 0, 0, 0, 0]);
                    self.in_queue.push_back(ok_status);
                }
                0x08 => {
                    self.in_queue.push_back(vec![0u8; ACCEPT_SAMPLE_RESULT_LEN]);
                    self.in_queue.push_back(ok_status);
                }
                0x09 => {
                    self.in_queue.push_back(self.enroll_nonce.to_vec());
                    self.in_queue.push_back(ok_status);
                }
                0x0A => {
                    let data = payload.unwrap();
                    let m_a: [u8; 32] = data[0..32].try_into().unwrap();
                    let pid = data[32];
                    let uuid: [u8; 16] = data[33..49].try_into().unwrap();
                    let free = self.slots.iter_mut().find(|s| !s.valid).unwrap();
                    free.valid = true;
                    free.sub_factor = hdr[2];
                    free.id = m_a;
                    free.pid = pid;
                    free.uuid = uuid;
                    self.in_queue.push_back(ok_status);
                }
                0x0B => {
                    self.identify_nonce.copy_from_slice(payload.unwrap());
                    self.in_queue.push_back(ok_status);
                }
                0x0C => {
                    let pid = hdr[2];
                    let mut resp = vec![0u8; IDENTIFY_RESULT_LEN];
                    let trailer = if let Some(slot) =
                        self.slots.iter().find(|s| s.valid && s.pid == pid)
                    {
                        resp[0] = 0x00;
                        resp[1] = slot.sub_factor;
                        resp[2..34].copy_from_slice(&slot.id);
                        let mac = sdcp_mac(
                            &self.mac_key,
                            b"identify",
                            &[&self.identify_nonce, &slot.id],
                        )
                        .unwrap();
                        resp[34..66].copy_from_slice(&mac);
                        ok_status
                    } else {
                        resp[0] = 0x0b;
                        nonzero_status
                    };
                    self.in_queue.push_back(resp);
                    self.in_queue.push_back(trailer);
                }
                0x0D => {
                    // 4 enroll stages (resp[0] = 5), 10 slots
                    self.in_queue.push_back(vec![5, MAX_SLOTS as u8]);
                    self.in_queue.push_back(ok_status);
                }
                0x0E => {
                    let mut out = Vec::with_capacity(MAX_SLOTS * SLOT_ENTRY_V2_LEN);
                    for (i, s) in self.slots.iter().enumerate() {
                        out.push(u8::from(s.valid));
                        out.push(i as u8);
                        out.push(s.sub_factor);
                        out.extend_from_slice(&s.id);
                        out.push(s.pid);
                        out.extend_from_slice(&s.uuid);
                    }
                    self.in_queue.push_back(out);
                    self.in_queue.push_back(ok_status);
                }
                0x0F => {
                    let idx = usize::from(hdr[2]);
                    self.slots[idx].valid = false;
                    self.in_queue.push_back(ok_status);
                }
                0x10 => {
                    let mut resp = vec![0u8; CHECK_DUP_RESULT_LEN];
                    resp[0] = 0x0b;
                    self.in_queue.push_back(resp);
                    self.in_queue.push_back(nonzero_status);
                }
                0x15 | 0x07 => {
                    self.in_queue.push_back(ok_status);
                }
                _ => panic!("unexpected mock opcode 0x{op:02x}"),
            }
        }
    }

    unsafe extern "C" fn mock_control_in(
        ctx: *mut c_void,
        _req: u8,
        value: u16,
        _index: u16,
        buf: *mut u8,
        len: usize,
    ) -> i32 {
        let st = unsafe { &*(ctx as *const MockUsbState) };
        let out = unsafe { slice::from_raw_parts_mut(buf, len) };
        out.fill(0);
        if value == 0x000d && len >= 1 && st.protocol_v2 {
            out[0] = 0x01; // Protocol V2 enabled
        }
        len.min(8) as i32
    }

    unsafe extern "C" fn mock_bulk_out(ctx: *mut c_void, buf: *const u8, len: usize) -> i32 {
        let st = unsafe { &mut *(ctx as *mut MockUsbState) };
        let data = unsafe { slice::from_raw_parts(buf, len) };
        if let Some(hdr) = st.pending_hdr.take() {
            st.handle_command(hdr, Some(data));
        } else {
            let hdr: [u8; 12] = data.try_into().unwrap();
            if hdr[0] == CmdDirection::DataOut as u8 {
                st.pending_hdr = Some(hdr);
            } else {
                st.handle_command(hdr, None);
            }
        }
        0
    }

    unsafe extern "C" fn mock_bulk_in(ctx: *mut c_void, buf: *mut u8, len: usize) -> i32 {
        let st = unsafe { &mut *(ctx as *mut MockUsbState) };
        let pkt = st.in_queue.pop_front().unwrap();
        let copy = pkt.len().min(len);
        let out = unsafe { slice::from_raw_parts_mut(buf, len) };
        out[..copy].copy_from_slice(&pkt[..copy]);
        copy as i32
    }

    unsafe extern "C" fn record_progress(kind: u32, value: u32, ctx: *mut c_void) {
        let events = unsafe { &mut *(ctx as *mut Vec<(u32, u32)>) };
        events.push((kind, value));
    }

    #[test]
    fn ffi_roundtrip_open_enroll_list_identify_delete_and_clear() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp_dir = std::env::temp_dir().join(format!("cb2000-tod-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin_file = tmp_dir.join("cb2000-sdcp-pin.json");
        std::env::set_var(ENV_TOD_PIN_FILE, &pin_file);

        let mut mock = MockUsbState::new();
        let vtable = Cb2000UsbVtable {
            control_in: Some(mock_control_in),
            bulk_out: Some(mock_bulk_out),
            bulk_in: Some(mock_bulk_in),
        };
        let mut handle: *mut Cb2000TodHandle = ptr::null_mut();
        let mut caps = Cb2000TodCaps {
            protocol_version: 0,
            partition_id: 0,
            supports_finger_up_poll: 0,
            _reserved: 0,
            enroll_stages: 0,
            max_slots: 0,
        };

        let rc = unsafe {
            cb2000_tod_open(
                &vtable,
                (&mut mock as *mut MockUsbState).cast(),
                &mut handle,
                &mut caps,
            )
        };
        assert_eq!(rc, CB2000_TOD_OK);
        assert!(pin_file.exists());
        assert!(!handle.is_null());
        assert_eq!(caps.protocol_version, 2);
        assert_eq!(caps.partition_id, 1);
        assert_eq!(caps.enroll_stages, 4);
        assert_eq!(caps.max_slots, 10);

        // Enroll right-index-finger (sub_factor=7) across 4 stages into an UNINITIALIZED buffer
        // to verify the FFI writes without assuming prior initialization.
        let mut events: Vec<(u32, u32)> = Vec::new();
        let mut enrolled_id_uninit = std::mem::MaybeUninit::<[u8; 32]>::uninit();
        let rc = unsafe {
            cb2000_tod_enroll(
                handle,
                7,
                Some(record_progress),
                (&mut events as *mut Vec<(u32, u32)>).cast(),
                enrolled_id_uninit.as_mut_ptr().cast::<u8>(),
            )
        };
        assert_eq!(rc, CB2000_TOD_OK);
        let enrolled_id = unsafe { enrolled_id_uninit.assume_init() };
        assert!(events.contains(&(CB2000_TOD_EVENT_STAGE_PASSED, 1)));
        assert!(events.contains(&(CB2000_TOD_EVENT_STAGE_PASSED, 2)));
        assert!(events.contains(&(CB2000_TOD_EVENT_STAGE_PASSED, 3)));
        assert!(events.contains(&(CB2000_TOD_EVENT_STAGE_PASSED, 4)));

        // List Linux-owned slots (must exclude Windows slot 0) into uninitialized slot memory
        let mut slots_uninit: [std::mem::MaybeUninit<Cb2000TodSlot>; 10] =
            [const { std::mem::MaybeUninit::uninit() }; 10];
        let mut count_uninit = std::mem::MaybeUninit::<usize>::uninit();
        let rc = unsafe {
            cb2000_tod_list_slots(
                handle,
                slots_uninit.as_mut_ptr().cast::<Cb2000TodSlot>(),
                10,
                count_uninit.as_mut_ptr(),
            )
        };
        assert_eq!(rc, CB2000_TOD_OK);
        let count = unsafe { count_uninit.assume_init() };
        assert_eq!(count, 1);
        let slot0 = unsafe { slots_uninit[0].assume_init() };
        assert_eq!(slot0.slot_index, 1);
        assert_eq!(slot0.sub_factor, 7);
        assert!(unsafe {
            cb2000_tod_ct_eq_id(slot0.enrollment_id.as_ptr(), enrolled_id.as_ptr())
        });

        // Identify matches & verifies SDCP MAC into uninitialized output buffers
        let mut matched_sub = std::mem::MaybeUninit::<u8>::uninit();
        let mut matched_id_uninit = std::mem::MaybeUninit::<[u8; 32]>::uninit();
        let mut bad_code = 0u8;
        let rc = unsafe {
            cb2000_tod_identify(
                handle,
                None,
                ptr::null_mut(),
                matched_sub.as_mut_ptr(),
                matched_id_uninit.as_mut_ptr().cast::<u8>(),
                &mut bad_code,
            )
        };
        assert_eq!(rc, CB2000_TOD_OK);
        let matched_id = unsafe { matched_id_uninit.assume_init() };
        assert_eq!(unsafe { matched_sub.assume_init() }, 7);
        assert!(unsafe { cb2000_tod_ct_eq_id(matched_id.as_ptr(), enrolled_id.as_ptr()) });

        // Deleting a non-existent ID returns NOT_FOUND and populates last_error into uninit buffer
        let missing_id = [0x99u8; 32];
        let rc = unsafe { cb2000_tod_delete_by_id(handle, missing_id.as_ptr()) };
        assert_eq!(rc, CB2000_TOD_ERR_NOT_FOUND);
        let mut err_buf = [std::mem::MaybeUninit::<u8>::uninit(); 64];
        let err_len = unsafe {
            cb2000_tod_last_error(handle, err_buf.as_mut_ptr().cast::<u8>(), err_buf.len())
        };
        assert!(err_len > 0);
        assert_eq!(unsafe { err_buf[err_len].assume_init() }, 0);

        // Deleting our enrolled ID succeeds and identify now returns NO_MATCH
        let rc = unsafe { cb2000_tod_delete_by_id(handle, enrolled_id.as_ptr()) };
        assert_eq!(rc, CB2000_TOD_OK);

        let mut matched_sub2 = 0u8;
        let mut matched_id2 = [0u8; 32];
        let rc = unsafe {
            cb2000_tod_identify(
                handle,
                None,
                ptr::null_mut(),
                &mut matched_sub2,
                matched_id2.as_mut_ptr(),
                &mut bad_code,
            )
        };
        assert_eq!(rc, CB2000_TOD_ERR_NO_MATCH);

        // Windows slot 0 remains untouched; clear_storage returns 0 after delete_by_id
        let mut deleted = 99usize;
        let rc = unsafe { cb2000_tod_clear_storage(handle, &mut deleted) };
        assert_eq!(rc, CB2000_TOD_OK);
        assert_eq!(deleted, 0);
        assert!(mock.slots[0].valid);

        unsafe {
            cb2000_tod_close(handle);
        }

        // Re-opening the same sensor must pass TOFU verification.
        let mut handle2: *mut Cb2000TodHandle = ptr::null_mut();
        let rc = unsafe {
            cb2000_tod_open(
                &vtable,
                (&mut mock as *mut MockUsbState).cast(),
                &mut handle2,
                &mut caps,
            )
        };
        assert_eq!(rc, CB2000_TOD_OK);
        unsafe {
            cb2000_tod_close(handle2);
        }

        // A rogue/swapped USB device MUST be rejected against the persisted TOFU pins.
        let mut rogue = MockUsbState::new();
        let mut rogue_handle: *mut Cb2000TodHandle = ptr::null_mut();
        let rc = unsafe {
            cb2000_tod_open(
                &vtable,
                (&mut rogue as *mut MockUsbState).cast(),
                &mut rogue_handle,
                &mut caps,
            )
        };
        assert_eq!(rc, CB2000_TOD_ERR_SDCP);
        assert!(rogue_handle.is_null());

        std::env::remove_var(ENV_TOD_PIN_FILE);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn tofu_creates_missing_parent_rejects_v2_downgrade_and_fails_closed_on_save_error() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base_dir = std::env::temp_dir().join(format!("cb2000-tod-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);

        // 1. Missing parent directory is created (0700) and TOFU pin persisted.
        let nested_pin = base_dir.join("nested").join("cb2000-sdcp-pin.json");
        std::env::set_var(ENV_TOD_PIN_FILE, &nested_pin);

        let mut mock = MockUsbState::new();
        let vtable = Cb2000UsbVtable {
            control_in: Some(mock_control_in),
            bulk_out: Some(mock_bulk_out),
            bulk_in: Some(mock_bulk_in),
        };
        let mut handle: *mut Cb2000TodHandle = ptr::null_mut();
        let mut caps = Cb2000TodCaps {
            protocol_version: 0,
            partition_id: 0,
            supports_finger_up_poll: 0,
            _reserved: 0,
            enroll_stages: 0,
            max_slots: 0,
        };
        let rc = unsafe {
            cb2000_tod_open(
                &vtable,
                (&mut mock as *mut MockUsbState).cast(),
                &mut handle,
                &mut caps,
            )
        };
        assert_eq!(rc, CB2000_TOD_OK);
        assert!(nested_pin.exists());
        assert_eq!(caps.protocol_version, 2);
        unsafe {
            cb2000_tod_close(handle);
        }

        // 2. Downgrading the pinned V2 sensor to V1 MUST fail closed with CB2000_TOD_ERR_SDCP.
        mock.protocol_v2 = false;
        let mut downgraded_handle: *mut Cb2000TodHandle = ptr::null_mut();
        let rc = unsafe {
            cb2000_tod_open(
                &vtable,
                (&mut mock as *mut MockUsbState).cast(),
                &mut downgraded_handle,
                &mut caps,
            )
        };
        assert_eq!(rc, CB2000_TOD_ERR_SDCP);
        assert!(downgraded_handle.is_null());

        // 3. If TOFU pin persistence fails (e.g., symlinked parent directory), cb2000_tod_open
        // MUST fail closed instead of silently running unpinned.
        mock.protocol_v2 = true;
        let real_dir = base_dir.join("real");
        fs::create_dir_all(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let link_dir = base_dir.join("link");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        let unsafe_pin = link_dir.join("cb2000-sdcp-pin.json");
        std::env::set_var(ENV_TOD_PIN_FILE, &unsafe_pin);

        let mut fail_handle: *mut Cb2000TodHandle = ptr::null_mut();
        let rc = unsafe {
            cb2000_tod_open(
                &vtable,
                (&mut mock as *mut MockUsbState).cast(),
                &mut fail_handle,
                &mut caps,
            )
        };
        assert_eq!(rc, CB2000_TOD_ERR_SDCP);
        assert!(fail_handle.is_null());

        std::env::remove_var(ENV_TOD_PIN_FILE);
        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn ffi_utf8_truncation_alignment_and_bounds_safety() {
        let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp_dir =
            std::env::temp_dir().join(format!("cb2000-tod-ffi-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let pin_file = tmp_dir.join("cb2000-sdcp-pin.json");
        std::env::set_var(ENV_TOD_PIN_FILE, &pin_file);

        // Verify floor_utf8_boundary never splits a multi-byte UTF-8 sequence.
        let multi = "err: 日本語テスト";
        for cap in 0..=multi.len() {
            let cut = floor_utf8_boundary(multi, cap);
            assert!(cut <= cap);
            assert!(multi.is_char_boundary(cut));
            assert!(std::str::from_utf8(&multi.as_bytes()[..cut]).is_ok());
        }

        let mut mock = MockUsbState::new();
        let vtable = Cb2000UsbVtable {
            control_in: Some(mock_control_in),
            bulk_out: Some(mock_bulk_out),
            bulk_in: Some(mock_bulk_in),
        };
        let mut handle: *mut Cb2000TodHandle = ptr::null_mut();
        let mut caps = Cb2000TodCaps {
            protocol_version: 0,
            partition_id: 0,
            supports_finger_up_poll: 0,
            _reserved: 0,
            enroll_stages: 0,
            max_slots: 0,
        };
        assert_eq!(
            unsafe {
                cb2000_tod_open(
                    &vtable,
                    (&mut mock as *mut MockUsbState).cast(),
                    &mut handle,
                    &mut caps,
                )
            },
            CB2000_TOD_OK
        );

        // Set a multi-byte UTF-8 error message and verify cb2000_tod_last_error truncates cleanly.
        unsafe { &*handle }.set_error("err: 日本語テスト".to_string());
        let mut small_buf = [0xAAu8; 8]; // 7 payload bytes would split '日' (bytes 5..8)
        let written = unsafe { cb2000_tod_last_error(handle, small_buf.as_mut_ptr(), small_buf.len()) };
        assert_eq!(written, 5);
        assert_eq!(small_buf[written], 0);
        assert_eq!(std::str::from_utf8(&small_buf[..written]).unwrap(), "err: ");

        // Overflowing max_slots MUST be rejected cleanly before pointer arithmetic.
        let mut slot_dummy = Cb2000TodSlot {
            slot_index: 0,
            sub_factor: 0,
            enrollment_id: [0u8; 32],
        };
        let mut count = 0usize;
        assert_eq!(
            unsafe { cb2000_tod_list_slots(handle, &mut slot_dummy, usize::MAX, &mut count) },
            CB2000_TOD_ERR_INVALID_ARG
        );

        // Unaligned handle / out_count MUST be rejected without UB.
        let unaligned_count = (core::ptr::addr_of_mut!(count) as usize + 1) as *mut usize;
        assert_eq!(
            unsafe { cb2000_tod_list_slots(handle, &mut slot_dummy, 1, unaligned_count) },
            CB2000_TOD_ERR_INVALID_ARG
        );

        unsafe {
            cb2000_tod_close(handle);
        }
        std::env::remove_var(ENV_TOD_PIN_FILE);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
