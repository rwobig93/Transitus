//! Named pipe transport: `\\.\pipe\transitus-api-<user SID>`, created with a protected DACL
//! that allows only the current user's SID, remote clients rejected, and the first instance
//! flag so a pipe someone else created first makes start fail instead of being joined.
//!
//! The only unsafe code in this crate: Win32 calls for the security descriptor and the SIDs.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HLOCAL, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::RpcError;

/// How long a client retries while every pipe instance is momentarily taken.
const BUSY_RETRY: Duration = Duration::from_millis(20);
const BUSY_ATTEMPTS: u32 = 50;

/// How long shutdown waits for the pipe name to be released.
const CLOSE_RETRY: Duration = Duration::from_millis(10);
const CLOSE_ATTEMPTS: u32 = 100;

/// Where the local API listens: a named pipe path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    path: PathBuf,
}

impl Endpoint {
    /// The current user's endpoint, `\\.\pipe\transitus-api-<SID>`.
    pub fn for_current_user() -> Result<Self, RpcError> {
        Ok(Self::pipe(format!(
            r"\\.\pipe\transitus-api-{}",
            current_user_sid()?
        )))
    }

    /// A pipe at an explicit path (tests, separate instances); it gets the same protection.
    pub fn pipe(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path.display().fmt(f)
    }
}

pub(crate) struct Listener {
    path: PathBuf,
    security: OwnerOnly,
    next: NamedPipeServer,
}

impl Listener {
    pub(crate) fn bind(endpoint: &Endpoint) -> Result<Self, RpcError> {
        let security = OwnerOnly::new(&current_user_sid()?)?;
        let next =
            security
                .create(&endpoint.path, true)
                .map_err(|err| match err.raw_os_error() {
                    Some(code) if code == ERROR_ACCESS_DENIED as i32 => {
                        RpcError::AlreadyRunning(endpoint.to_string())
                    }
                    _ => err.into(),
                })?;
        Ok(Self {
            path: endpoint.path.clone(),
            security,
            next,
        })
    }

    /// Waits for a client, then puts a fresh instance in place for the next one.
    pub(crate) async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        let connected = self.next.connect().await;
        let next = self.security.create(&self.path, false)?;
        let current = std::mem::replace(&mut self.next, next);
        connected.map(|()| current)
    }

    /// Closes the listening instance and waits (up to a second) until the pipe name is free:
    /// an instance with cancelled I/O closes only once the reactor has seen the cancellation,
    /// and a restart before that would fail as [`RpcError::AlreadyRunning`].
    pub(crate) async fn close(self) {
        let Self {
            path,
            security,
            next,
        } = self;
        drop(next);
        for _ in 0..CLOSE_ATTEMPTS {
            if security.create(&path, true).is_ok() {
                return;
            }
            tokio::time::sleep(CLOSE_RETRY).await;
        }
        tracing::warn!("local API: the pipe name is still taken after shutdown");
    }
}

/// A security descriptor whose protected DACL allows only one SID.
struct OwnerOnly {
    descriptor: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is an immutable heap block owned by this value alone and only read
// by CreateNamedPipeW.
unsafe impl Send for OwnerOnly {}

impl OwnerOnly {
    fn new(sid: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; on success `descriptor` owns a LocalAlloc'ed block
        // freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { descriptor })
    }

    fn create(&self, path: &Path, first: bool) -> io::Result<NamedPipeServer> {
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES whose descriptor outlives the call.
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(path, (&raw mut attributes).cast::<c_void>())
        }
    }
}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        // SAFETY: the block came from ConvertStringSecurityDescriptorToSecurityDescriptorW and is
        // freed once.
        unsafe { LocalFree(self.descriptor as HLOCAL) };
    }
}

/// Opens the pipe and checks the serving process runs as the current user.
pub(crate) async fn connect(endpoint: &Endpoint) -> Result<NamedPipeClient, RpcError> {
    let mut attempts = 0;
    let client = loop {
        match ClientOptions::new().open(&endpoint.path) {
            Ok(client) => break client,
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                attempts += 1;
                if attempts >= BUSY_ATTEMPTS {
                    return Err(err.into());
                }
                tokio::time::sleep(BUSY_RETRY).await;
            }
            Err(err) if err.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                return Err(RpcError::NotRunning(endpoint.to_string()));
            }
            Err(err) => return Err(err.into()),
        }
    };
    let untrusted = || RpcError::UntrustedServer(endpoint.to_string());
    let server = server_user_sid(client.as_raw_handle()).map_err(|_| untrusted())?;
    if server != current_user_sid()? {
        return Err(untrusted());
    }
    Ok(client)
}

fn server_user_sid(pipe: RawHandle) -> io::Result<String> {
    let mut pid = 0;
    // SAFETY: `pipe` is a live pipe handle owned by the caller.
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain query; a null result is handled below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `process` is a fresh handle this function owns.
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    process_user_sid(process.as_raw_handle())
}

/// The current process's user SID in string form (`S-1-5-21-...`).
pub(crate) fn current_user_sid() -> io::Result<String> {
    // SAFETY: returns a pseudo handle that needs no closing.
    process_user_sid(unsafe { GetCurrentProcess() })
}

fn process_user_sid(process: RawHandle) -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: `process` is a valid process handle; `token` receives a handle owned below.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `token` is a fresh handle this function owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0u32;
    // SAFETY: a size query with no buffer; failure with the needed size is expected.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    // u64 elements keep the buffer aligned for TOKEN_USER.
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: `buffer` holds at least `size` writable bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points into the buffer.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut text = ptr::null_mut();
    // SAFETY: the SID is valid while `buffer` lives; `text` receives a LocalAlloc'ed string.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `text` is NUL-terminated and freed once, after it is copied.
    let sid = unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as HLOCAL);
        sid
    };
    Ok(sid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_endpoint_is_named_after_the_user_sid() {
        let sid = current_user_sid().expect("sid");

        let endpoint = Endpoint::for_current_user().expect("endpoint");

        assert!(sid.starts_with("S-1-"));
        assert_eq!(
            endpoint.path(),
            Path::new(&format!(r"\\.\pipe\transitus-api-{sid}"))
        );
    }
}
