//! Unix backend: the system GSSAPI library (MIT krb5 or Heimdal) loaded at run time.
//!
//! Rather than linking `libgssapi` (bindgen + krb5 headers at build time, a hard link-time
//! dependency at run time) this loads `libgssapi_krb5.so.2` / `libgssapi.so.3` with `dlopen`
//! and binds the handful of RFC 2744 functions needed. A host without the library, without a
//! credential cache or without a KDC simply reports "not applicable". Credentials come from
//! the krb5 credential cache via `gss_acquire_cred`; tokens and MICs are produced by the
//! library, so no ticket bytes pass through this crate.
//!
//! This is `unsafe` FFI: the library handle, function pointers and GSSAPI handles are wrapped
//! in types that own and release them, buffers cross the boundary only as `gss_buffer_desc`
//! views over live memory, and every `unsafe` block states its invariants. Apple platforms
//! are excluded (their GSS.framework packs `gss_buffer_desc` differently).
#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};
use std::ptr;
use std::sync::{Arc, OnceLock};

use libloading::Library;

use super::{ContextRequest, GssError, GssPlatform, SecContext, SecStep};

/// Library names tried in order: MIT krb5, then Heimdal.
const LIBRARY_NAMES: [&str; 3] = ["libgssapi_krb5.so.2", "libgssapi.so.3", "libgssapi_krb5.so"];

type OmUint32 = u32;
type Name = *mut c_void;
type Cred = *mut c_void;
type Ctx = *mut c_void;

/// `gss_buffer_desc`.
#[repr(C)]
struct Buffer {
    length: usize,
    value: *mut c_void,
}

impl Buffer {
    fn empty() -> Self {
        Self {
            length: 0,
            value: ptr::null_mut(),
        }
    }

    fn view(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len(),
            value: bytes.as_ptr().cast_mut().cast::<c_void>(),
        }
    }
}

/// `gss_OID_desc`.
#[repr(C)]
struct Oid {
    length: OmUint32,
    elements: *mut c_void,
}

/// `gss_OID_set_desc`.
#[repr(C)]
struct OidSet {
    count: usize,
    elements: *mut Oid,
}

/// Contents of `1.2.840.113554.1.2.2` (Kerberos 5), without tag and length.
static KRB5_MECH: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
/// Contents of `1.2.840.113554.1.2.1.4` (`GSS_C_NT_HOSTBASED_SERVICE`).
static HOSTBASED_SERVICE: [u8; 10] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x01, 0x04];

fn oid(contents: &'static [u8]) -> Oid {
    Oid {
        length: u32::try_from(contents.len()).unwrap_or(u32::MAX),
        elements: contents.as_ptr().cast_mut().cast::<c_void>(),
    }
}

const GSS_C_DELEG_FLAG: OmUint32 = 1;
const GSS_C_MUTUAL_FLAG: OmUint32 = 2;
const GSS_C_INTEG_FLAG: OmUint32 = 32;
const GSS_C_INITIATE: c_int = 1;
const GSS_C_INDEFINITE: OmUint32 = 0xffff_ffff;
const GSS_C_GSS_CODE: c_int = 1;
const GSS_C_MECH_CODE: c_int = 2;
const GSS_S_CONTINUE_NEEDED: OmUint32 = 1;
/// Calling-error (bits 24-31) and routine-error (bits 16-23) fields of a major status.
const GSS_ERROR_MASK: OmUint32 = 0xffff_0000;

fn is_error(major: OmUint32) -> bool {
    major & GSS_ERROR_MASK != 0
}

/// The `req_flags` for `gss_init_sec_context`: mutual and integrity always (RFC 4462
/// section 3.4), delegation only when asked for.
pub(super) fn request_flags(delegate: bool) -> OmUint32 {
    let mut flags = GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG;
    if delegate {
        flags |= GSS_C_DELEG_FLAG;
    }
    flags
}

type ImportNameFn =
    unsafe extern "C" fn(*mut OmUint32, *const Buffer, *const Oid, *mut Name) -> OmUint32;
type ReleaseNameFn = unsafe extern "C" fn(*mut OmUint32, *mut Name) -> OmUint32;
type AcquireCredFn = unsafe extern "C" fn(
    *mut OmUint32,
    Name,
    OmUint32,
    *const OidSet,
    c_int,
    *mut Cred,
    *mut *mut OidSet,
    *mut OmUint32,
) -> OmUint32;
type ReleaseCredFn = unsafe extern "C" fn(*mut OmUint32, *mut Cred) -> OmUint32;
type InitSecContextFn = unsafe extern "C" fn(
    *mut OmUint32,
    Cred,
    *mut Ctx,
    Name,
    *const Oid,
    OmUint32,
    OmUint32,
    *const c_void,
    *const Buffer,
    *mut *mut Oid,
    *mut Buffer,
    *mut OmUint32,
    *mut OmUint32,
) -> OmUint32;
type DeleteSecContextFn = unsafe extern "C" fn(*mut OmUint32, *mut Ctx, *mut Buffer) -> OmUint32;
type ReleaseBufferFn = unsafe extern "C" fn(*mut OmUint32, *mut Buffer) -> OmUint32;
type GetMicFn =
    unsafe extern "C" fn(*mut OmUint32, Ctx, OmUint32, *const Buffer, *mut Buffer) -> OmUint32;
type DisplayStatusFn = unsafe extern "C" fn(
    *mut OmUint32,
    OmUint32,
    c_int,
    *const Oid,
    *mut OmUint32,
    *mut Buffer,
) -> OmUint32;

/// The loaded library and its bound entry points. The function pointers are only valid while
/// `_library` is loaded, which this struct guarantees by owning it; it is shared through an
/// `Arc` by everything that holds a GSSAPI handle.
struct GssLib {
    import_name: ImportNameFn,
    release_name: ReleaseNameFn,
    acquire_cred: AcquireCredFn,
    release_cred: ReleaseCredFn,
    init_sec_context: InitSecContextFn,
    delete_sec_context: DeleteSecContextFn,
    release_buffer: ReleaseBufferFn,
    get_mic: GetMicFn,
    display_status: DisplayStatusFn,
    _library: Library,
}

impl GssLib {
    fn load() -> Result<Self, GssError> {
        let mut last = String::new();
        for name in LIBRARY_NAMES {
            // SAFETY: loading the system GSSAPI runs its initialisers, which are the ones
            // every GSSAPI-linked program (ssh, curl) runs at startup.
            match unsafe { Library::new(name) } {
                Ok(library) => return Self::bind(library),
                Err(err) => last = err.to_string(),
            }
        }
        Err(GssError::new(format!(
            "no system GSSAPI library found ({last})"
        )))
    }

    fn bind(library: Library) -> Result<Self, GssError> {
        macro_rules! symbol {
            ($name:literal) => {
                // SAFETY: the symbol has the RFC 2744 C signature of the field type it is
                // assigned to; the copied function pointer stays valid because `_library`
                // (moved into the struct below) is never unloaded while `GssLib` lives.
                *unsafe { library.get(concat!($name, "\0").as_bytes()) }
                    .map_err(|err| GssError::new(format!("{}: {err}", $name)))?
            };
        }
        Ok(Self {
            import_name: symbol!("gss_import_name"),
            release_name: symbol!("gss_release_name"),
            acquire_cred: symbol!("gss_acquire_cred"),
            release_cred: symbol!("gss_release_cred"),
            init_sec_context: symbol!("gss_init_sec_context"),
            delete_sec_context: symbol!("gss_delete_sec_context"),
            release_buffer: symbol!("gss_release_buffer"),
            get_mic: symbol!("gss_get_mic"),
            display_status: symbol!("gss_display_status"),
            _library: library,
        })
    }

    /// The shared library, loaded once per process; `None` when unavailable.
    fn shared() -> Result<Arc<Self>, GssError> {
        static LIB: OnceLock<Result<Arc<GssLib>, GssError>> = OnceLock::new();
        LIB.get_or_init(|| Self::load().map(Arc::new)).clone()
    }

    /// Copies a library-owned buffer and releases it.
    fn take_buffer(&self, buffer: &mut Buffer) -> Vec<u8> {
        let bytes = if buffer.value.is_null() {
            Vec::new()
        } else {
            // SAFETY: the library filled `buffer` with `length` readable bytes at `value`.
            unsafe {
                std::slice::from_raw_parts(buffer.value.cast::<u8>().cast_const(), buffer.length)
            }
            .to_vec()
        };
        let mut minor = 0;
        // SAFETY: `buffer` was produced by this library and is released once.
        unsafe { (self.release_buffer)(&mut minor, buffer) };
        bytes
    }

    /// Renders a GSSAPI major/minor status pair for diagnostics.
    fn describe(&self, function: &str, major: OmUint32, minor: OmUint32) -> GssError {
        let mut parts = vec![format!("{function} failed")];
        for (status, kind) in [(major, GSS_C_GSS_CODE), (minor, GSS_C_MECH_CODE)] {
            let mut context = 0;
            // A bounded loop: some libraries never reset the message context.
            for _ in 0..8 {
                let mut message = Buffer::empty();
                let mut ignored = 0;
                let mech = oid(&KRB5_MECH);
                // SAFETY: all pointers are live locals; the mech OID points at a static.
                let result = unsafe {
                    (self.display_status)(
                        &mut ignored,
                        status,
                        kind,
                        &mech,
                        &mut context,
                        &mut message,
                    )
                };
                if is_error(result) {
                    break;
                }
                let text = self.take_buffer(&mut message);
                parts.push(String::from_utf8_lossy(&text).into_owned());
                if context == 0 {
                    break;
                }
            }
        }
        GssError::new(parts.join(": "))
    }
}

/// The dlopen'ed system GSSAPI platform.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemGssPlatform;

impl GssPlatform for SystemGssPlatform {
    fn label(&self) -> String {
        "Kerberos (GSSAPI)".into()
    }

    fn open(&self, request: &ContextRequest) -> Result<Box<dyn SecContext>, GssError> {
        let lib = GssLib::shared()?;
        let mut context = GssContext {
            lib: Arc::clone(&lib),
            name: ptr::null_mut(),
            cred: ptr::null_mut(),
            ctx: ptr::null_mut(),
            flags: request_flags(request.delegate),
        };

        let hostbased = request.hostbased_name();
        let name_buffer = Buffer::view(hostbased.as_bytes());
        let name_type = oid(&HOSTBASED_SERVICE);
        let mut minor = 0;
        // SAFETY: the buffer views `hostbased` (alive for the call), the OID a static, and the
        // out pointer is a field of `context`, which releases it on drop.
        let major =
            unsafe { (lib.import_name)(&mut minor, &name_buffer, &name_type, &mut context.name) };
        if is_error(major) {
            return Err(lib.describe("gss_import_name", major, minor));
        }

        // Acquire the current user's initiator credential from the krb5 ccache; this fails
        // when there is no ticket cache or the TGT expired.
        let mut mech = oid(&KRB5_MECH);
        let mechs = OidSet {
            count: 1,
            elements: &mut mech,
        };
        // SAFETY: `mechs` points at one valid OID for the duration of the call; the credential
        // out pointer is a field of `context`; the optional outputs are null.
        let major = unsafe {
            (lib.acquire_cred)(
                &mut minor,
                ptr::null_mut(),
                GSS_C_INDEFINITE,
                &mechs,
                GSS_C_INITIATE,
                &mut context.cred,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if is_error(major) {
            return Err(lib.describe("gss_acquire_cred", major, minor));
        }
        Ok(Box::new(context))
    }
}

struct GssContext {
    lib: Arc<GssLib>,
    name: Name,
    cred: Cred,
    ctx: Ctx,
    flags: OmUint32,
}

// SAFETY: the GSSAPI handles are plain heap objects owned exclusively by this struct; GSSAPI
// permits using a context from different threads as long as calls are not concurrent, and the
// `&mut self` methods guarantee that.
unsafe impl Send for GssContext {}

impl SecContext for GssContext {
    fn step(&mut self, input: Option<&[u8]>) -> Result<SecStep, GssError> {
        let lib = Arc::clone(&self.lib);
        let input_buffer = input.map(Buffer::view);
        let mech = oid(&KRB5_MECH);
        let mut output = Buffer::empty();
        let mut minor = 0;
        let mut flags_out = 0;
        // SAFETY: the credential and name handles are live (owned by `self`); `self.ctx` is
        // null on the first call and the library-created handle afterwards; the input buffer
        // views caller memory that outlives the call and the mech OID a static; the optional
        // outputs are null; `output` receives a library-owned buffer released below.
        let major = unsafe {
            (lib.init_sec_context)(
                &mut minor,
                self.cred,
                &mut self.ctx,
                self.name,
                &mech,
                self.flags,
                GSS_C_INDEFINITE,
                ptr::null(),
                input_buffer.as_ref().map_or(ptr::null(), ptr::from_ref),
                ptr::null_mut(),
                &mut output,
                &mut flags_out,
                ptr::null_mut(),
            )
        };
        let token = lib.take_buffer(&mut output);
        if is_error(major) {
            return Err(lib.describe("gss_init_sec_context", major, minor));
        }
        let established = major & GSS_S_CONTINUE_NEEDED == 0;
        if established {
            let required = GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG;
            if flags_out & required != required {
                return Err(GssError::new(
                    "GSSAPI context lacks mutual authentication or integrity",
                ));
            }
        }
        Ok(SecStep {
            token: (!token.is_empty()).then_some(token),
            established,
        })
    }

    fn mic(&mut self, data: &[u8]) -> Result<Vec<u8>, GssError> {
        if self.ctx.is_null() {
            return Err(GssError::new("no GSSAPI security context"));
        }
        let lib = Arc::clone(&self.lib);
        let message = Buffer::view(data);
        let mut token = Buffer::empty();
        let mut minor = 0;
        // SAFETY: `self.ctx` is an established context owned by `self`; the message buffer
        // views `data` for the call; `token` receives a library-owned buffer released by
        // `take_buffer`. QOP 0 is `GSS_C_QOP_DEFAULT`.
        let major = unsafe { (lib.get_mic)(&mut minor, self.ctx, 0, &message, &mut token) };
        if is_error(major) {
            return Err(lib.describe("gss_get_mic", major, minor));
        }
        Ok(lib.take_buffer(&mut token))
    }
}

impl Drop for GssContext {
    fn drop(&mut self) {
        let mut minor = 0;
        // SAFETY: each handle is released exactly once and only when non-null; passing a null
        // output token to `gss_delete_sec_context` is allowed (no close token is emitted).
        unsafe {
            if !self.ctx.is_null() {
                (self.lib.delete_sec_context)(&mut minor, &mut self.ctx, ptr::null_mut());
            }
            if !self.cred.is_null() {
                (self.lib.release_cred)(&mut minor, &mut self.cred);
            }
            if !self.name.is_null() {
                (self.lib.release_name)(&mut minor, &mut self.name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegation_flag_is_absent_unless_requested() {
        assert_eq!(request_flags(false) & GSS_C_DELEG_FLAG, 0);
        assert_eq!(
            request_flags(false),
            GSS_C_MUTUAL_FLAG | GSS_C_INTEG_FLAG,
            "mutual and integrity are always requested"
        );
        assert_ne!(request_flags(true) & GSS_C_DELEG_FLAG, 0);
    }

    #[test]
    fn major_status_error_fields_are_detected() {
        assert!(!is_error(0));
        assert!(!is_error(GSS_S_CONTINUE_NEEDED));
        assert!(is_error(13 << 16)); // GSS_S_NO_CRED
        assert!(is_error(1 << 24)); // GSS_S_CALL_INACCESSIBLE_READ
    }

    #[test]
    fn mechanism_oid_constants_match_the_wire_oid() {
        assert_eq!(&super::super::KERBEROS_V5_OID[2..], &KRB5_MECH);
    }
}
