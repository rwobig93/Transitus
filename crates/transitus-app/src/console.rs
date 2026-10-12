//! Console behaviour of the Windows GUI-subsystem binary.
//!
//! `transitus.exe` is a GUI program on Windows, so starting it from Explorer or a shortcut opens
//! no console window. The command-line flags that print (`--version`, `--run-script`,
//! `--check-for-updates`, `--rollback-update`) re-attach to the console of the program that
//! started it, so their output shows up there. Output that was redirected (`> file`, a pipe) is
//! left alone. Without a console a fatal start-up error and a panic are shown in a message box.
//! On other platforms the binary is a console program and nothing here changes.

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::strings;
use crate::updates::check_cli;

/// Whether the process attached to the console of its parent.
#[cfg(windows)]
static CONSOLE_ATTACHED: AtomicBool = AtomicBool::new(false);

/// The flags that print; each is only recognised as the first argument.
const PRINTING: &[&str] = &[
    "--version",
    "-V",
    "--run-script",
    check_cli::FLAG,
    transitus_update::health::ROLLBACK_FLAG,
    #[cfg(feature = "e2e-update-hooks")]
    crate::updates::headless::FLAG,
];

/// Tells which command lines print to a console.
pub struct ConsoleFlags;

impl ConsoleFlags {
    /// Whether the first argument after the program name is a flag that prints. The detached
    /// installer helper is not one: it has no output.
    pub fn needed(args: impl IntoIterator<Item = OsString>) -> bool {
        let Some(first) = args.into_iter().nth(1) else {
            return false;
        };
        PRINTING.iter().any(|flag| first == *flag)
    }
}

/// The console of the program that started this one.
pub struct ParentConsole;

impl ParentConsole {
    /// Attaches to the parent's console and points every standard handle that is not already
    /// redirected at it. No parent console (Explorer, a service) leaves the handles as they are.
    pub fn attach() {
        #[cfg(windows)]
        if win::attach_parent() {
            CONSOLE_ATTACHED.store(true, Ordering::Relaxed);
        }
    }
}

/// A fatal start-up error the user has to see.
pub struct StartupFailure;

impl StartupFailure {
    /// Logs `message` and shows it: on the console when there is one, in a message box on
    /// Windows without one.
    pub fn report(message: &str) {
        tracing::error!("{message}");
        Notice::show(message);
    }
}

/// Reports a panic the same way as a fatal start-up error, once.
pub struct PanicReport;

impl PanicReport {
    /// Installs the hook; the previous (default) hook still runs first.
    pub fn install() {
        static SHOWN: AtomicBool = AtomicBool::new(false);
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            previous(info);
            tracing::error!("panic: {info}");
            if !SHOWN.swap(true, Ordering::Relaxed) {
                Notice::show(&strings::startup_panic(&info.to_string()));
            }
        }));
    }
}

/// Where a message for the user goes.
struct Notice;

impl Notice {
    #[cfg(windows)]
    fn show(message: &str) {
        if CONSOLE_ATTACHED.load(Ordering::Relaxed) {
            eprintln!("transitus: {message}");
        } else {
            win::message_box(message);
        }
    }

    #[cfg(not(windows))]
    fn show(message: &str) {
        eprintln!("transitus: {message}");
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE, SetStdHandle,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MB_TOPMOST, MessageBoxW,
    };

    use crate::strings;

    fn wide(text: &str) -> Vec<u16> {
        OsStr::new(text).encode_wide().chain(Some(0)).collect()
    }

    /// Attaches to the parent's console and gives every unset standard handle to it; `false`
    /// when there is no parent console.
    pub(super) fn attach_parent() -> bool {
        // SAFETY: no pointers; failure (no parent console) is reported by the return value.
        if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } == 0 {
            return false;
        }
        let handles = [
            (STD_INPUT_HANDLE, "CONIN$", GENERIC_READ),
            (STD_OUTPUT_HANDLE, "CONOUT$", GENERIC_WRITE),
            (STD_ERROR_HANDLE, "CONOUT$", GENERIC_WRITE),
        ];
        for (standard, device, access) in handles {
            // SAFETY: plain query of this process's standard handle.
            let current = unsafe { GetStdHandle(standard) };
            if !current.is_null() && current != INVALID_HANDLE_VALUE {
                continue;
            }
            if let Some(console) = open_console(device, access) {
                // SAFETY: `console` is a live handle; it is never closed, so it stays valid for
                // the life of the process.
                unsafe { SetStdHandle(standard, console) };
            }
        }
        true
    }

    fn open_console(device: &str, access: u32) -> Option<HANDLE> {
        let name = wide(device);
        // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call; no security
        // attributes and no template file.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        (handle != INVALID_HANDLE_VALUE).then_some(handle)
    }

    pub(super) fn message_box(message: &str) {
        let (text, title) = (wide(message), wide(strings::STARTUP_TITLE));
        // SAFETY: both strings are NUL-terminated UTF-16 that outlive the call; no owner window.
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn printing_flags_need_the_console() {
        for args in [
            &["transitus", "--version"][..],
            &["transitus", "-V"],
            &["transitus", "--run-script", "x"],
            &["transitus", "--check-for-updates", "--json"],
            &["transitus", "--rollback-update"],
        ] {
            assert!(ConsoleFlags::needed(line(args)), "{args:?}");
        }
    }

    #[test]
    fn other_command_lines_do_not() {
        for args in [
            &["transitus"][..],
            &[],
            &["transitus", "--relaunch-after-installer"],
            &["transitus", "--json", "--check-for-updates"],
            &["transitus", "--data-dir", "--version"],
        ] {
            assert!(!ConsoleFlags::needed(line(args)), "{args:?}");
        }
    }

    #[cfg(feature = "e2e-update-hooks")]
    #[test]
    fn the_e2e_driver_needs_the_console() {
        assert!(ConsoleFlags::needed(line(&[
            "transitus",
            "--e2e-update",
            "check"
        ])));
    }
}
