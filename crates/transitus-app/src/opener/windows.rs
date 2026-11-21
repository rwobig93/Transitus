//! The Windows "Open with" dialog and the attachment policy (see `opener`). `unsafe`: the COM
//! apartment of the calling thread, one shell call that takes a pointer to the file name and the
//! `IAttachmentExecute` interface, which `windows-sys` has no bindings for.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows_sys::Win32::UI::Shell::{
    OAIF_ALLOW_REGISTRATION, OAIF_EXEC, OPENASINFO, SHOpenWithDialog,
};
use windows_sys::core::{GUID, HRESULT, PCWSTR};

/// The HRESULT of `ERROR_CANCELLED`, which the dialog reports when the user closes it.
const CANCELLED: i32 = 0x8007_04C7_u32 as i32;
/// The HRESULT `E_ABORT`, which the attachment prompt reports when the user declines.
const ABORTED: i32 = 0x8000_4004_u32 as i32;
/// The HRESULT facility of Win32 error codes.
const FACILITY_WIN32: i32 = 0x8007_0000_u32 as i32;

/// `CLSID_AttachmentServices`.
const CLSID_ATTACHMENT_SERVICES: GUID = GUID::from_u128(0x4125dd96_e03a_4103_8f70_e0597d803b9c);
/// `IID_IAttachmentExecute`.
const IID_ATTACHMENT_EXECUTE: GUID = GUID::from_u128(0x73db1241_1e85_4581_8e4f_a81e1d0f8c57);

type Method = unsafe extern "system" fn(*mut c_void) -> HRESULT;
type PathMethod = unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT;

/// The methods of `IAttachmentExecute` in declaration order; the ones this module does not call
/// are placeholders that keep the layout.
#[repr(C)]
struct AttachmentExecuteVtbl {
    query_interface: usize,
    add_ref: usize,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    set_client_title: usize,
    set_client_guid: usize,
    set_local_path: PathMethod,
    set_file_name: usize,
    set_source: usize,
    set_referrer: usize,
    check_policy: Method,
    prompt: usize,
    save: usize,
    execute: unsafe extern "system" fn(*mut c_void, HWND, PCWSTR, *mut *mut c_void) -> HRESULT,
    save_with_ui: usize,
    clear_client_state: usize,
}

#[repr(C)]
struct AttachmentExecute {
    vtbl: *const AttachmentExecuteVtbl,
}

/// An `IAttachmentExecute` instance, released when dropped.
struct Attachment(*mut AttachmentExecute);

impl Attachment {
    fn create() -> io::Result<Self> {
        let mut object: *mut c_void = null_mut();
        let (class, interface) = (CLSID_ATTACHMENT_SERVICES, IID_ATTACHMENT_EXECUTE);
        // SAFETY: the class and interface ids are locals that outlive the call, there is no
        // outer object, and `object` is a valid place for the interface pointer.
        let code = unsafe {
            CoCreateInstance(
                &raw const class,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &raw const interface,
                &raw mut object,
            )
        };
        check(code)?;
        Ok(Self(object.cast()))
    }

    fn vtbl(&self) -> &AttachmentExecuteVtbl {
        // SAFETY: `create` stored a live IAttachmentExecute, whose first field is its vtable
        // pointer; the object lives until `drop`.
        unsafe { &*(*self.0).vtbl }
    }

    fn set_local_path(&self, path: &[u16]) -> io::Result<()> {
        // SAFETY: `path` is a NUL-terminated wide string that outlives the call.
        check(unsafe { (self.vtbl().set_local_path)(self.0.cast(), path.as_ptr()) })
    }

    /// Whether the policy blocks the file outright; a file that needs a prompt passes.
    fn check_policy(&self) -> io::Result<()> {
        // SAFETY: the method takes no argument but the object.
        check(unsafe { (self.vtbl().check_policy)(self.0.cast()) })
    }

    /// Opens the file with its handler after the policy's prompt, when it has one.
    fn execute(&self) -> io::Result<()> {
        // SAFETY: a null owner window, the default verb and no process handle are all accepted.
        let code = unsafe { (self.vtbl().execute)(self.0.cast(), null_mut(), null(), null_mut()) };
        if code == ABORTED || code == CANCELLED {
            return Ok(());
        }
        check(code)
    }
}

impl Drop for Attachment {
    fn drop(&mut self) {
        // SAFETY: balances the reference `create` received.
        unsafe { (self.vtbl().release)(self.0.cast()) };
    }
}

/// Opens `path` the way the system opens a download: the attachment policy decides from the
/// file's zone (the Mark of the Web) whether to open it, ask first or refuse. A refusal is an
/// error; a prompt the user declines is not. Blocks while a prompt is open, so call it from a
/// thread that may block.
pub fn open_attachment(path: &Path) -> io::Result<()> {
    let name = wide(path);
    // SAFETY: CoInitializeEx takes no pointer but the reserved one, which must be null. The
    // apartment is left again below when this call made it.
    let init = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
    let entered = init >= 0;
    let result = Attachment::create().and_then(|attachment| {
        attachment.set_local_path(&name)?;
        attachment.check_policy()?;
        attachment.execute()
    });
    if entered {
        // SAFETY: balances the successful CoInitializeEx above on this thread.
        unsafe { CoUninitialize() };
    }
    result
}

/// Shows the dialog for `path` and starts the chosen application with it. Blocks until the
/// dialog closes, so call it from a thread of its own. A dialog the user cancels is not an error.
pub fn choose_application(path: &Path) -> io::Result<()> {
    let name = wide(path);
    let info = OPENASINFO {
        pcszFile: name.as_ptr(),
        pcszClass: null(),
        oaifInFlags: OAIF_EXEC | OAIF_ALLOW_REGISTRATION,
    };
    // SAFETY: CoInitializeEx takes no pointer but the reserved one, which must be null. The
    // apartment is left again below when this call made it.
    let init = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
    // S_OK and S_FALSE both count the call; a thread already in another mode keeps its own.
    let entered = init >= 0;
    // SAFETY: `info` is an OPENASINFO whose `pcszFile` points at `name`, a NUL-terminated wide
    // string that outlives the call, and whose `pcszClass` is null (the file's own type). The
    // owner window is null, which the function accepts.
    let result = unsafe { SHOpenWithDialog(null_mut(), &raw const info) };
    if entered {
        // SAFETY: balances the successful CoInitializeEx above on this thread.
        unsafe { CoUninitialize() };
    }
    match result {
        CANCELLED => Ok(()),
        code => check(code),
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// A success code as `Ok`, an error code as the error it stands for.
fn check(code: HRESULT) -> io::Result<()> {
    match code {
        code if code >= 0 => Ok(()),
        code if code & 0xFFFF_0000_u32 as i32 == FACILITY_WIN32 => {
            Err(io::Error::from_raw_os_error(code & 0xFFFF))
        }
        code => Err(io::Error::other(format!("Windows error {code:#010x}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_with_commas_reaches_the_shell_as_one_terminated_string() {
        let wide = wide(Path::new(r"C:\cache\a,/select,b.txt"));
        assert_eq!(wide.last(), Some(&0));
        let text = String::from_utf16(&wide[..wide.len() - 1]).expect("utf16");
        assert_eq!(text, r"C:\cache\a,/select,b.txt");
    }
}
