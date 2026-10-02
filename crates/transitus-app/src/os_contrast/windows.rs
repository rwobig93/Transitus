//! Windows high-contrast detection (see `os_contrast`). `unsafe`: two Win32 calls that fill a
//! stack struct and read a system color.
#![allow(unsafe_code)]

use std::mem::size_of;

use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, GetSysColor};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::WindowsAndMessaging::{SPI_GETHIGHCONTRAST, SystemParametersInfoW};

use super::{SystemContrast, from_windows};

/// Asks the OS whether a high-contrast scheme is on; a failed call counts as off.
pub fn detect() -> SystemContrast {
    let Ok(size) = u32::try_from(size_of::<HIGHCONTRASTW>()) else {
        return SystemContrast::Normal;
    };
    // Receives the name of the default scheme; unused, but the call is documented to write it.
    let mut scheme = [0u16; 260];
    let mut info = HIGHCONTRASTW {
        cbSize: size,
        dwFlags: 0,
        lpszDefaultScheme: scheme.as_mut_ptr(),
    };
    // SAFETY: `info` is a HIGHCONTRASTW with `cbSize` set, the struct SPI_GETHIGHCONTRAST fills,
    // and `lpszDefaultScheme` points at `scheme`, a MAX_PATH-sized buffer that outlives the call.
    let ok = unsafe { SystemParametersInfoW(SPI_GETHIGHCONTRAST, size, (&raw mut info).cast(), 0) };
    if ok == 0 {
        return SystemContrast::Normal;
    }
    // SAFETY: GetSysColor takes a system color index and returns a COLORREF, no pointers.
    let window = unsafe { GetSysColor(COLOR_WINDOW) };
    from_windows(info.dwFlags & HCF_HIGHCONTRASTON != 0, window)
}
