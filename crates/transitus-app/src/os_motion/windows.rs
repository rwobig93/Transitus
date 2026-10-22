//! Windows reduced-motion detection (see `os_motion`). `unsafe`: one Win32 call that fills a
//! stack `BOOL`.
#![allow(unsafe_code)]

use windows_sys::Win32::UI::WindowsAndMessaging::{
    SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
};

use super::{SystemMotion, from_windows};

/// Asks the OS whether client area animations are on; they are what Settings > Accessibility >
/// Visual effects > Animation effects switches. A failed call counts as motion allowed.
pub fn detect() -> SystemMotion {
    let mut animations: i32 = 1;
    // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL (an i32) through `pvParam`, which
    // points at `animations`, alive for the whole call; `uiParam` is unused and 0.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&raw mut animations).cast(),
            0,
        )
    };
    from_windows(ok != 0, animations != 0)
}
