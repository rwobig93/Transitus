//! Console behaviour of the Windows GUI-subsystem binary.
//!
//! `transitus.exe` is a GUI program on Windows, so starting it from Explorer or a shortcut opens
//! no console window. The command-line flags that print (`--version`, `--run-script`,
//! `--check-for-updates`, `--rollback-update`) re-attach to the console of the program that
//! started it, so their output shows up there. Output that was redirected (`> file`, a pipe) is
//! left alone. Without a console a fatal start-up error and a panic are shown in a message box.
//! On other platforms the binary is a console program and nothing here changes.

use std::ffi::OsString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use transitus_core::sync::MutexExt;

use crate::gpu_relaunch::GpuRelaunch;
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

/// What a panic was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanicKind {
    /// The graphics device was lost while a frame was being drawn.
    GpuDeviceLost,
    Other,
}

/// wgpu 27 panics on the UI thread when the device is lost after a surface texture was acquired:
/// `SurfaceTexture::present` and its discard report `Error in Surface::present` or
/// `Error in Surface::discard_texture`, caused by wgpu-core's `Parent device is lost`.
const GPU_LOSS_CAUSE: &str = "Parent device is lost";
const GPU_LOSS_SURFACE_CALL: &str = "Error in Surface::";
const GPU_LOSS_TEXT: &str = "Device lost";

impl PanicKind {
    pub fn of(message: &str) -> Self {
        let lost = message.contains(GPU_LOSS_CAUSE)
            || message.contains(GPU_LOSS_TEXT)
            || (message.contains(GPU_LOSS_SURFACE_CALL) && message.contains("lost"));
        if lost {
            Self::GpuDeviceLost
        } else {
            Self::Other
        }
    }
}

/// Set by the panic hook when the panic was a lost graphics device.
static GPU_LOSS_SEEN: AtomicBool = AtomicBool::new(false);

/// The RD Gateway library asserts on some gateway packets, on tasks the app cannot wrap, so
/// its panics are told apart by the library's source path (`.../ironrdp-mstsgu-<version>/...`).
const GATEWAY_LIBRARY: &str = "ironrdp-mstsgu";

/// The first panic text the user has not been told about yet.
static PENDING_PANIC: Mutex<Option<String>> = Mutex::new(None);

/// Reports a panic the same way as a fatal start-up error, once, after it has unwound: the
/// hook only records it.
pub struct PanicReport;

impl PanicReport {
    /// Installs the hook; the previous (default) hook still runs first.
    pub fn install() {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            previous(info);
            let file = info.location().map(std::panic::Location::file);
            Self::record(
                &info.to_string(),
                file,
                std::thread::current().name(),
                &PENDING_PANIC,
                &GPU_LOSS_SEEN,
            );
        }));
    }

    /// Logs the panic and keeps its text for [`PanicReport::show_pending`]. A lost graphics
    /// device is only noted, as is a panic inside the RD Gateway library, which fails that
    /// connection and nothing else. A panic of the KeePass parser is contained on its own
    /// thread, so it is noted without its text, which can derive from the file's content.
    fn record(
        text: &str,
        file: Option<&str>,
        #[cfg_attr(not(feature = "keepass"), allow(unused_variables))] thread: Option<&str>,
        pending: &Mutex<Option<String>>,
        gpu_loss: &AtomicBool,
    ) {
        #[cfg(feature = "keepass")]
        if thread == Some(transitus_vault_keepass::PARSER_THREAD) {
            tracing::warn!(target: "transitus::vault", "KeePass parser panic contained");
            return;
        }
        if PanicKind::of(text) == PanicKind::GpuDeviceLost {
            tracing::error!(target: "transitus::graphics", "graphics device lost during drawing: {text}");
            gpu_loss.store(true, Ordering::Relaxed);
            return;
        }
        if file.is_some_and(|file| file.contains(GATEWAY_LIBRARY)) {
            tracing::warn!(target: "transitus::rdp", "RD Gateway library panic: {text}");
            return;
        }
        tracing::error!("panic: {text}");
        pending
            .lock_recover()
            .get_or_insert_with(|| text.to_owned());
    }

    /// Tells the user about the recorded panic, once. Called after the stack has unwound, never
    /// from inside the hook: a modal box there would block the panicking thread.
    pub fn show_pending() {
        Self::show_recorded(&PENDING_PANIC, Notice::show);
    }

    fn show_recorded(pending: &Mutex<Option<String>>, show: fn(&str)) {
        let text = pending.lock_recover().take();
        if let Some(text) = text {
            show(&strings::startup_panic(&text));
        }
    }
}

/// Exit code after a lost graphics device unwound out of the event loop.
pub const EXIT_GPU_LOST: u8 = 76;

/// Exit code of the watchdog restarting Transitus after the UI thread stopped running.
pub const EXIT_UI_STALLED: u8 = 77;

/// Runs the GUI so that a lost graphics device ends in [`after_gpu_loss_exit`] instead of a
/// panic.
pub struct GpuLossGuard;

impl GpuLossGuard {
    /// `None` when the run ended in a lost graphics device; every other panic continues
    /// unwinding.
    pub fn run<T>(run: impl FnOnce() -> T) -> Option<T> {
        Self::run_with(&GPU_LOSS_SEEN, run, after_gpu_loss_exit)
    }

    fn run_with<T>(
        gpu_loss: &AtomicBool,
        run: impl FnOnce() -> T,
        after_loss: impl FnOnce(),
    ) -> Option<T> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
            Ok(value) => Some(value),
            Err(payload) if gpu_loss.load(Ordering::Relaxed) => {
                drop(payload);
                after_loss();
                None
            }
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }
}

/// Forgets a lost graphics device that was recovered from, so a later unrelated panic is reported
/// as what it is.
pub fn forget_gpu_loss() {
    GPU_LOSS_SEEN.store(false, Ordering::Relaxed);
}

/// What happens once the event loop is gone after a lost graphics device: Transitus starts
/// again (the loop guard allows that once in a row), else the user is told.
pub fn after_gpu_loss_exit() {
    match GpuRelaunch::relaunch_this_process() {
        Ok(()) => tracing::info!("restarting after the graphics device loss"),
        Err(reason) => {
            tracing::error!("not restarting after the graphics device loss: {reason}");
            Notice::show(strings::GPU_LOST_EXIT);
        }
    }
}

/// Asks the user a yes/no question natively, from any thread. `false` where no box can be shown.
pub fn ask_yes_no(question: &str) -> bool {
    #[cfg(windows)]
    {
        win::yes_no_box(question)
    }
    #[cfg(not(windows))]
    {
        tracing::warn!("{question}");
        false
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
        IDYES, MB_ICONERROR, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
        MessageBoxW,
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

    pub(super) fn yes_no_box(question: &str) -> bool {
        let (text, title) = (wide(question), wide(strings::STARTUP_TITLE));
        // SAFETY: both strings are NUL-terminated UTF-16 that outlive the call; no owner window.
        let answer = unsafe {
            MessageBoxW(
                ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST,
            )
        };
        answer == IDYES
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

    const LOST_PRESENT: &str =
        "Error in Surface::present: Validation Error\n\nCaused by:\n  Parent device is lost\n";
    const LOST_DISCARD: &str = "Error in Surface::discard_texture: Validation Error\n\nCaused by:\n  Parent device is lost\n";

    #[test]
    fn the_wgpu_loss_messages_are_a_lost_device() {
        for message in [LOST_PRESENT, LOST_DISCARD] {
            assert_eq!(
                PanicKind::of(message),
                PanicKind::GpuDeviceLost,
                "{message}"
            );
        }
    }

    #[test]
    fn other_panics_are_not_a_lost_device() {
        for message in [
            "index out of bounds: the len is 3 but the index is 5",
            "Error in Surface::configure: Validation Error\n\nCaused by:\n  Invalid surface\n",
        ] {
            assert_eq!(PanicKind::of(message), PanicKind::Other, "{message}");
        }
    }

    #[test]
    fn a_lost_device_panic_is_logged_but_records_nothing_to_show() {
        let capture = crate::session_lock::tests::Capture::global();
        let (pending, seen) = (Mutex::new(None), AtomicBool::new(false));

        PanicReport::record(
            &format!("hook-gpu-probe {LOST_PRESENT}"),
            Some("wgpu/src/lib.rs"),
            None,
            &pending,
            &seen,
        );

        assert!(seen.load(Ordering::Relaxed));
        assert!(pending.lock().expect("lock").is_none());
        let logged = capture.logged();
        let line = logged
            .lines()
            .find(|line| line.contains("hook-gpu-probe"))
            .expect("the loss is logged");
        assert!(line.contains("ERROR"), "{line}");
        assert!(line.contains("transitus::graphics"), "{line}");
        assert!(
            line.contains("graphics device lost during drawing"),
            "{line}"
        );
    }

    #[test]
    fn the_hook_only_records_and_the_box_is_shown_once_afterwards() {
        static SHOWN_BOXES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fn sink(message: &str) {
            assert!(message.contains("first panic"), "{message}");
            SHOWN_BOXES.fetch_add(1, Ordering::Relaxed);
        }
        let (pending, seen) = (Mutex::new(None), AtomicBool::new(false));

        PanicReport::record("first panic", Some("src/main.rs"), None, &pending, &seen);
        PanicReport::record("second panic", Some("src/main.rs"), None, &pending, &seen);
        assert_eq!(SHOWN_BOXES.load(Ordering::Relaxed), 0, "nothing shown yet");
        assert!(!seen.load(Ordering::Relaxed));

        PanicReport::show_recorded(&pending, sink);
        PanicReport::show_recorded(&pending, sink);

        assert_eq!(SHOWN_BOXES.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_panic_inside_the_gateway_library_is_logged_without_a_notice() {
        let capture = crate::session_lock::tests::Capture::global();
        let (pending, seen) = (Mutex::new(None), AtomicBool::new(false));

        PanicReport::record(
            "gateway-panic-probe assertion failed",
            Some("C:\\cargo\\registry\\src\\ironrdp-mstsgu-0.1.0\\src\\client.rs"),
            None,
            &pending,
            &seen,
        );
        PanicReport::record(
            "gateway-panic-probe unix",
            Some("/home/u/.cargo/registry/src/ironrdp-mstsgu-0.1.0/src/client.rs"),
            None,
            &pending,
            &seen,
        );

        assert!(pending.lock().expect("lock").is_none());
        assert!(!seen.load(Ordering::Relaxed));
        let logged = capture.logged();
        assert_eq!(
            logged
                .lines()
                .filter(|line| line.contains("gateway-panic-probe"))
                .count(),
            2
        );
    }

    #[cfg(feature = "keepass")]
    #[test]
    fn only_a_panic_on_the_keepass_parser_thread_is_logged_without_a_notice() {
        let capture = crate::session_lock::tests::Capture::global();
        let (pending, seen) = (Mutex::new(None), AtomicBool::new(false));
        let record = |thread| {
            PanicReport::record(
                "parser-panic-probe range end index 8 out of range",
                Some("byteorder-1.5.0/src/lib.rs"),
                Some(thread),
                &pending,
                &seen,
            );
        };

        record(transitus_vault_keepass::PARSER_THREAD);
        assert!(pending.lock().expect("lock").is_none());
        assert!(!capture.logged().contains("parser-panic-probe"));

        record("main");
        assert!(pending.lock().expect("lock").is_some());
    }

    #[test]
    fn a_lost_device_unwind_takes_the_exit_path() {
        let seen = AtomicBool::new(true);
        let mut exited = false;

        let outcome = GpuLossGuard::run_with(
            &seen,
            || -> u8 { panic!("{LOST_PRESENT}") },
            || {
                exited = true;
            },
        );

        assert_eq!(outcome, None);
        assert!(exited);
    }

    #[test]
    fn a_finished_run_returns_its_value() {
        let seen = AtomicBool::new(false);

        assert_eq!(
            GpuLossGuard::run_with(&seen, || 7, || panic!("not a loss")),
            Some(7)
        );
    }

    #[test]
    fn another_panic_keeps_unwinding() {
        let seen = AtomicBool::new(false);
        let mut exited = false;

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            GpuLossGuard::run_with(
                &seen,
                || -> u8 { panic!("plain failure") },
                || exited = true,
            )
        }));

        let payload = unwound.expect_err("the panic is resumed");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"plain failure"));
        assert!(!exited);
    }
}
