//! Windows backend: the native SSPI `Kerberos` package through the `windows` bindings.
//!
//! The credential handle is the current logon session's (LSA ticket cache); tokens and MICs
//! are produced by the OS, so no ticket bytes ever pass through this crate. This is the only
//! place in the crate besides `system_gss.rs` that needs `unsafe`, because the Win32 SSPI
//! functions are raw-pointer FFI; every block carries a SAFETY comment and the buffers involved
//! are plain owned `Vec`s or OS allocations released with `FreeContextBuffer`.
#![allow(unsafe_code)]

use std::ffi::c_void;

use windows::Win32::Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED};
use windows::Win32::Security::Authentication::Identity::{
    AcquireCredentialsHandleW, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
    ISC_REQ_ALLOCATE_MEMORY, ISC_REQ_DELEGATE, ISC_REQ_FLAGS, ISC_REQ_INTEGRITY,
    ISC_REQ_MUTUAL_AUTH, InitializeSecurityContextW, MakeSignature, QueryContextAttributesW,
    SECBUFFER_DATA, SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_SIZES, SECPKG_CRED_OUTBOUND,
    SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc, SecPkgContext_Sizes,
};
use windows::Win32::Security::Credentials::SecHandle;
use windows::core::{Error, PCWSTR, w};

use super::{ContextRequest, GssError, GssPlatform, SecContext, SecStep};

/// `ISC_RET_MUTUAL_AUTH` / `ISC_RET_INTEGRITY` share the bit values of their `ISC_REQ_*`
/// counterparts.
const REQUIRED_RESULT_ATTRIBUTES: u32 = ISC_REQ_MUTUAL_AUTH.0 | ISC_REQ_INTEGRITY.0;

/// SSPI `Kerberos` package platform.
#[derive(Clone, Copy, Debug, Default)]
pub struct SspiPlatform;

/// The `InitializeSecurityContext` request flags. Mutual authentication and integrity are
/// mandatory for RFC 4462; delegation only when `delegate` is set.
pub(super) fn request_flags(delegate: bool) -> ISC_REQ_FLAGS {
    let mut flags = ISC_REQ_MUTUAL_AUTH | ISC_REQ_INTEGRITY | ISC_REQ_ALLOCATE_MEMORY;
    if delegate {
        flags |= ISC_REQ_DELEGATE;
    }
    flags
}

impl GssPlatform for SspiPlatform {
    fn label(&self) -> String {
        "Kerberos (SSPI)".into()
    }

    fn open(&self, request: &ContextRequest) -> Result<Box<dyn SecContext>, GssError> {
        let mut credential = SecHandle::default();
        // SAFETY: `credential` is a valid out pointer; the package name is a static
        // NUL-terminated wide string; null principal/logon id/auth data select the current
        // user's default credentials; no key callback is used.
        unsafe {
            AcquireCredentialsHandleW(
                PCWSTR::null(),
                w!("Kerberos"),
                SECPKG_CRED_OUTBOUND,
                None,
                None,
                None,
                None,
                &mut credential,
                None,
            )
        }
        .map_err(|err| GssError::new(format!("SSPI AcquireCredentialsHandle failed: {err}")))?;
        let target = request
            .spn()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        Ok(Box::new(SspiContext {
            credential,
            context: SecHandle::default(),
            has_context: false,
            target,
            flags: request_flags(request.delegate),
        }))
    }
}

struct SspiContext {
    credential: SecHandle,
    context: SecHandle,
    has_context: bool,
    /// NUL-terminated UTF-16 SPN.
    target: Vec<u16>,
    flags: ISC_REQ_FLAGS,
}

impl SecContext for SspiContext {
    fn step(&mut self, input: Option<&[u8]>) -> Result<SecStep, GssError> {
        let mut input = input.map(<[u8]>::to_vec);
        let mut input_buffer = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: std::ptr::null_mut(),
        };
        if let Some(token) = input.as_mut() {
            input_buffer.cbBuffer = u32::try_from(token.len())
                .map_err(|_| GssError::new("the server token is too large"))?;
            input_buffer.pvBuffer = token.as_mut_ptr().cast::<c_void>();
        }
        let input_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut input_buffer,
        };
        let mut output_buffer = SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: std::ptr::null_mut(),
        };
        let mut output_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output_buffer,
        };
        let mut attributes = 0u32;
        let context: *mut SecHandle = &mut self.context;
        // SAFETY: every pointer refers to a live local or field of `self` for the whole call;
        // `input_desc`/`output_desc` each point at exactly one initialised `SecBuffer`; the
        // input buffer aliases `input` (kept alive above) and is only read; with
        // `ISC_REQ_ALLOCATE_MEMORY` the OS allocates the output token, released below. The
        // context handle is passed as both the existing and new handle once it exists, as
        // SSPI requires for multi-leg exchanges.
        let status = unsafe {
            InitializeSecurityContextW(
                Some(std::ptr::from_ref(&self.credential)),
                self.has_context.then_some(context.cast_const()),
                Some(self.target.as_ptr()),
                self.flags,
                0,
                SECURITY_NATIVE_DREP,
                input.is_some().then_some(std::ptr::from_ref(&input_desc)),
                0,
                Some(context),
                Some(std::ptr::from_mut(&mut output_desc)),
                &mut attributes,
                None,
            )
        };
        let token = take_output(&mut output_buffer);
        if status.is_err() {
            return Err(GssError::new(format!(
                "SSPI InitializeSecurityContext failed: {}",
                Error::from(status)
            )));
        }
        // The OS created (or advanced) the context.
        self.has_context = true;
        let established = if status == SEC_E_OK {
            if attributes & REQUIRED_RESULT_ATTRIBUTES != REQUIRED_RESULT_ATTRIBUTES {
                return Err(GssError::new(
                    "SSPI context lacks mutual authentication or integrity",
                ));
            }
            true
        } else if status == SEC_I_CONTINUE_NEEDED {
            false
        } else {
            return Err(GssError::new(format!(
                "unsupported SSPI status {:#010x}",
                status.0
            )));
        };
        Ok(SecStep { token, established })
    }

    fn mic(&mut self, data: &[u8]) -> Result<Vec<u8>, GssError> {
        if !self.has_context {
            return Err(GssError::new("no SSPI security context"));
        }
        let mut sizes = SecPkgContext_Sizes {
            cbMaxToken: 0,
            cbMaxSignature: 0,
            cbBlockSize: 0,
            cbSecurityTrailer: 0,
        };
        // SAFETY: `SECPKG_ATTR_SIZES` writes a `SecPkgContext_Sizes` to the buffer, which is
        // a valid, exclusively borrowed local of exactly that type.
        unsafe {
            QueryContextAttributesW(
                &self.context,
                SECPKG_ATTR_SIZES,
                (&mut sizes as *mut SecPkgContext_Sizes).cast::<c_void>(),
            )
        }
        .map_err(|err| GssError::new(format!("SSPI QueryContextAttributes failed: {err}")))?;

        let mut message = data.to_vec();
        let mut signature = vec![0u8; sizes.cbMaxSignature as usize];
        let mut buffers = [
            SecBuffer {
                cbBuffer: u32::try_from(message.len())
                    .map_err(|_| GssError::new("the MIC data is too large"))?,
                BufferType: SECBUFFER_DATA,
                pvBuffer: message.as_mut_ptr().cast::<c_void>(),
            },
            SecBuffer {
                cbBuffer: sizes.cbMaxSignature,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: signature.as_mut_ptr().cast::<c_void>(),
            },
        ];
        let desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 2,
            pBuffers: buffers.as_mut_ptr(),
        };
        // SAFETY: `desc` describes the two initialised buffers above, whose backing `Vec`s
        // outlive the call and are at least `cbBuffer` bytes long; the context is live.
        unsafe { MakeSignature(&self.context, 0, &desc, 0) }
            .map_err(|err| GssError::new(format!("SSPI MakeSignature failed: {err}")))?;
        signature.truncate(buffers[1].cbBuffer as usize);
        Ok(signature)
    }
}

impl Drop for SspiContext {
    fn drop(&mut self) {
        // SAFETY: the handles are owned by this struct, released exactly once, and the
        // context only when SSPI created one. Failures on teardown are not actionable.
        unsafe {
            if self.has_context {
                let _ = DeleteSecurityContext(&self.context);
            }
            let _ = FreeCredentialsHandle(&self.credential);
        }
    }
}

/// Copies an OS-allocated output token and frees the OS buffer.
fn take_output(buffer: &mut SecBuffer) -> Option<Vec<u8>> {
    if buffer.pvBuffer.is_null() {
        return None;
    }
    // SAFETY: with `ISC_REQ_ALLOCATE_MEMORY` SSPI set `pvBuffer` to an allocation of
    // `cbBuffer` readable bytes; it is freed exactly once here and cleared.
    let token = unsafe {
        let bytes = std::slice::from_raw_parts(
            buffer.pvBuffer.cast::<u8>().cast_const(),
            buffer.cbBuffer as usize,
        )
        .to_vec();
        let _ = FreeContextBuffer(buffer.pvBuffer);
        bytes
    };
    buffer.pvBuffer = std::ptr::null_mut();
    buffer.cbBuffer = 0;
    (!token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegation_flag_is_absent_unless_requested() {
        let default = request_flags(false);
        assert_eq!(default.0 & ISC_REQ_DELEGATE.0, 0);
        assert_ne!(default.0 & ISC_REQ_MUTUAL_AUTH.0, 0);
        assert_ne!(default.0 & ISC_REQ_INTEGRITY.0, 0);
        assert_ne!(request_flags(true).0 & ISC_REQ_DELEGATE.0, 0);
    }
}
