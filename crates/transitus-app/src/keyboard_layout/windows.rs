//! Windows keyboard layout detection (see `keyboard_layout`). `unsafe`: two Win32 calls that
//! read the calling thread's active input locale.
#![allow(unsafe_code)]

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardLayout, GetKeyboardLayoutNameW};

use super::{KeyboardLayoutChoice, Source, klid_from_windows_name};

/// `KL_NAMELENGTH`: eight hex digits and the terminating NUL.
const NAME_LENGTH: usize = 9;

pub fn detect() -> Option<KeyboardLayoutChoice> {
    let klid = layout_name()
        .and_then(|name| klid_from_windows_name(&name))
        .or_else(language)?;
    Some(KeyboardLayoutChoice {
        klid,
        source: Source::Windows,
    })
}

/// The KLID of the active layout, as the OS spells it.
fn layout_name() -> Option<String> {
    let mut name = [0u16; NAME_LENGTH];
    // SAFETY: GetKeyboardLayoutNameW writes at most KL_NAMELENGTH (9) UTF-16 units, the NUL
    // included, into the buffer, which is exactly that long and outlives the call.
    let ok = unsafe { GetKeyboardLayoutNameW(name.as_mut_ptr()) };
    if ok == 0 {
        return None;
    }
    let len = name.iter().position(|unit| *unit == 0)?;
    String::from_utf16(&name[..len]).ok()
}

/// The language of the active layout: the low word of its handle.
fn language() -> Option<u32> {
    // SAFETY: GetKeyboardLayout takes a thread id (0 is the calling thread) and returns a handle
    // value that is only read as a number, never dereferenced.
    let handle = unsafe { GetKeyboardLayout(0) };
    let language = (handle as usize & 0xFFFF) as u32;
    (language != 0).then_some(language)
}
