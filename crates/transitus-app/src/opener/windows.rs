//! The Windows "Open with" dialog (see `opener`). `unsafe`: the COM apartment of the calling
//! thread and one shell call that takes a pointer to the file name.
#![allow(unsafe_code)]

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::UI::Shell::{
    OAIF_ALLOW_REGISTRATION, OAIF_EXEC, OPENASINFO, SHOpenWithDialog,
};

/// The HRESULT of `ERROR_CANCELLED`, which the dialog reports when the user closes it.
const CANCELLED: i32 = 0x8007_04C7_u32 as i32;
/// The HRESULT facility of Win32 error codes.
const FACILITY_WIN32: i32 = 0x8007_0000_u32 as i32;

/// Shows the dialog for `path` and starts the chosen application with it. Blocks until the
/// dialog closes, so call it from a thread of its own. A dialog the user cancels is not an error.
pub fn choose_application(path: &Path) -> io::Result<()> {
    let name: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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
        code if code >= 0 || code == CANCELLED => Ok(()),
        code if code & 0xFFFF_0000_u32 as i32 == FACILITY_WIN32 => {
            Err(io::Error::from_raw_os_error(code & 0xFFFF))
        }
        code => Err(io::Error::other(format!("Windows error {code:#010x}"))),
    }
}
