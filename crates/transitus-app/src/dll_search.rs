//! Where Windows looks for the libraries this process loads by name.
//!
//! The default search order includes the working folder, which is the folder of the opened
//! file when Transitus starts from a file association, so a library planted next to a
//! downloaded file could be loaded in place of a dependency of, for example, a PKCS#11 module.
//! Removing that folder is the hardening Microsoft recommends (KB2389418). The stricter
//! `SetDefaultDllDirectories` is not used: it also drops `PATH`, where smart card middleware
//! often keeps the libraries its module depends on. Child processes inherit the shorter order.

/// The library search order of this process.
pub struct DllSearch;

impl DllSearch {
    /// Takes the working folder out of the search order; call once, first thing at start-up.
    pub fn harden() {
        #[cfg(windows)]
        win::remove_working_folder();
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use windows_sys::Win32::System::LibraryLoader::SetDllDirectoryW;

    pub fn remove_working_folder() {
        let empty: [u16; 1] = [0];
        // SAFETY: `empty` is a valid NUL-terminated UTF-16 string that outlives the call; an
        // empty string removes the working folder from the search order.
        if unsafe { SetDllDirectoryW(empty.as_ptr()) } == 0 {
            tracing::warn!(
                error = %std::io::Error::last_os_error(),
                "could not remove the working folder from the library search order"
            );
        }
    }
}
