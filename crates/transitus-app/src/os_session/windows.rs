//! Windows screen lock and suspend events (see `os_session`). `unsafe`: the Win32 calls of one
//! message-only window, each on the thread that owns the window. The window procedure finds the
//! event channel in a thread-local of that thread, so no pointer is handed to Windows.
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::io;
use std::sync::OnceLock;
use std::thread::JoinHandle;

use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    HPOWERNOTIFY, RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetMessageW, HWND_MESSAGE, MSG, PBT_APMSUSPEND, PostMessageW, PostQuitMessage,
    RegisterClassExW, WM_CLOSE, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSEXW,
    WTS_SESSION_LOCK,
};
use windows_sys::w;

use super::{SessionEvent, SessionEventSource};

/// The window class of every source's window, registered once per process.
const CLASS_NAME: *const u16 = w!("TransitusSessionEvents");

thread_local! {
    /// Where the window of this thread sends its events; one window per thread.
    static SENDER: RefCell<Option<mpsc::UnboundedSender<SessionEvent>>> = const { RefCell::new(None) };
}

/// The event a window message reports: a session lock or the start of a suspend. Unlock,
/// resume and every other message report nothing.
pub(super) fn event_for(message: u32, wparam: WPARAM) -> Option<SessionEvent> {
    let code = u32::try_from(wparam).ok()?;
    match (message, code) {
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => Some(SessionEvent::ScreenLocked),
        (WM_POWERBROADCAST, PBT_APMSUSPEND) => Some(SessionEvent::Suspending),
        _ => None,
    }
}

/// Session lock and suspend notifications through a hidden message-only window on a thread of
/// its own. Dropping the source closes the window and ends the thread.
#[derive(Default)]
pub struct WindowsSource {
    running: Option<Running>,
}

/// The window thread of a started source.
struct Running {
    /// The window, as a number: a window handle is not `Send`, and posting to it is allowed
    /// from any thread.
    window: usize,
    thread: JoinHandle<()>,
}

impl Running {
    fn stop(self) {
        // SAFETY: posting takes the handle by value and fails harmlessly for a window that is
        // gone; no pointer is passed.
        let posted = unsafe { PostMessageW(self.window as HWND, WM_CLOSE, 0, 0) } != 0;
        if posted {
            let _ = self.thread.join();
        } else {
            tracing::debug!(
                error = %io::Error::last_os_error(),
                "the session event window could not be closed"
            );
        }
    }
}

impl SessionEventSource for WindowsSource {
    fn start(&mut self) -> Option<mpsc::UnboundedReceiver<SessionEvent>> {
        if let Some(running) = self.running.take() {
            running.stop();
        }
        let (sender, receiver) = mpsc::unbounded_channel();
        let (ready, opened) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("session-events".to_owned())
            .spawn(move || match MessageWindow::open(sender) {
                Ok(window) => {
                    let _ = ready.send(Ok(window.hwnd as usize));
                    window.pump();
                }
                Err(err) => {
                    let _ = ready.send(Err(err));
                }
            });
        let thread = match thread {
            Ok(thread) => thread,
            Err(err) => {
                tracing::debug!(error = %err, "the session event thread could not start");
                return None;
            }
        };
        match opened.recv() {
            Ok(Ok(window)) => {
                self.running = Some(Running { window, thread });
                Some(receiver)
            }
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "Windows session events are not available");
                let _ = thread.join();
                None
            }
            Err(_) => None,
        }
    }
}

impl Drop for WindowsSource {
    fn drop(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop();
        }
    }
}

/// The window class, registered on first use.
fn class() -> io::Result<*const u16> {
    static REGISTERED: OnceLock<Result<(), i32>> = OnceLock::new();
    let registered = REGISTERED.get_or_init(|| {
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(procedure),
            // SAFETY: a null name asks for the handle of the running executable; nothing is
            // freed or kept.
            hInstance: unsafe { GetModuleHandleW(std::ptr::null()) },
            lpszClassName: CLASS_NAME,
            ..WNDCLASSEXW::default()
        };
        // SAFETY: `class` is a complete WNDCLASSEXW with its size set, its procedure has the
        // WNDPROC signature and the class name is a static NUL-terminated string.
        if unsafe { RegisterClassExW(&class) } == 0 {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(())
        }
    });
    (*registered)
        .map(|()| CLASS_NAME)
        .map_err(io::Error::from_raw_os_error)
}

/// A message-only window registered for session lock and suspend notifications. Created, pumped
/// and dropped on one thread.
struct MessageWindow {
    hwnd: HWND,
    session: bool,
    power: HPOWERNOTIFY,
}

impl MessageWindow {
    fn open(sender: mpsc::UnboundedSender<SessionEvent>) -> io::Result<Self> {
        let class = class()?;
        // SAFETY: the class is registered with this module's handle, every string is static or
        // null, and a message-only window (parent HWND_MESSAGE) has no size, menu or creation
        // data.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class,
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null(),
            )
        };
        if hwnd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut window = Self {
            hwnd,
            session: false,
            power: 0,
        };
        // SAFETY: `hwnd` is a live window of this thread; dropping `window` unregisters it.
        window.session =
            unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0;
        if !window.session {
            return Err(io::Error::last_os_error());
        }
        // A message-only window gets no broadcast, so the suspend notification is asked for by
        // handle. SAFETY: `hwnd` is a live window of this thread; dropping `window` unregisters
        // the returned handle.
        window.power =
            unsafe { RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) };
        if window.power == 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = SENDER.try_with(|slot| slot.replace(Some(sender)));
        Ok(window)
    }

    /// Dispatches this thread's messages until the window is closed.
    fn pump(&self) {
        let mut message = MSG::default();
        loop {
            // SAFETY: `message` is a valid MSG to fill; a null window reads every message of
            // this thread, the quit message included.
            let got = unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) };
            if got <= 0 {
                break;
            }
            // SAFETY: `message` was filled by GetMessageW just now.
            unsafe { DispatchMessageW(&message) };
        }
    }
}

impl Drop for MessageWindow {
    fn drop(&mut self) {
        let _ = SENDER.try_with(|slot| slot.take());
        // SAFETY: `hwnd` is this thread's window and `power` the registration made for it; each
        // is released once, the window last.
        unsafe {
            if self.power != 0 {
                UnregisterSuspendResumeNotification(self.power);
            }
            if self.session {
                WTSUnRegisterSessionNotification(self.hwnd);
            }
            DestroyWindow(self.hwnd);
        }
    }
}

/// The window procedure: forwards the events and ends the pump on close. Never panics.
extern "system" fn procedure(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if let Some(event) = event_for(message, wparam) {
        let _ = SENDER.try_with(|slot| {
            if let Ok(slot) = slot.try_borrow()
                && let Some(sender) = slot.as_ref()
            {
                let _ = sender.send(event);
            }
        });
    }
    if message == WM_CLOSE {
        // SAFETY: ends this thread's message loop; the pump's owner destroys the window.
        unsafe { PostQuitMessage(0) };
        return 0;
    }
    // SAFETY: the arguments are the ones Windows passed to this procedure.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use windows_sys::Win32::UI::WindowsAndMessaging::{PBT_APMRESUMEAUTOMATIC, WTS_SESSION_UNLOCK};

    use super::*;

    #[test]
    fn only_a_session_lock_and_a_suspend_are_events() {
        assert_eq!(
            event_for(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as WPARAM),
            Some(SessionEvent::ScreenLocked)
        );
        assert_eq!(
            event_for(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK as WPARAM),
            None
        );
        assert_eq!(
            event_for(WM_POWERBROADCAST, PBT_APMSUSPEND as WPARAM),
            Some(SessionEvent::Suspending)
        );
        assert_eq!(
            event_for(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC as WPARAM),
            None
        );
        assert_eq!(event_for(WM_CLOSE, WTS_SESSION_LOCK as WPARAM), None);
        assert_eq!(event_for(WM_POWERBROADCAST, WPARAM::MAX), None);
    }

    fn post(source: &WindowsSource, message: u32, wparam: u32) {
        let window = source.running.as_ref().expect("started").window;
        // SAFETY: posts a plain message with no pointer arguments to the source's window.
        let posted = unsafe { PostMessageW(window as HWND, message, wparam as WPARAM, 0) };
        assert_ne!(posted, 0, "{}", io::Error::last_os_error());
    }

    /// The next event, or `None` once the channel ended; fails after 10 s.
    async fn next(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> Option<SessionEvent> {
        tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("in time")
    }

    #[tokio::test]
    async fn the_window_reports_posted_lock_and_suspend_messages_and_drop_ends_its_thread() {
        let mut source = WindowsSource::default();
        let mut events = source.start().expect("the window opens");

        post(&source, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
        post(&source, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        post(&source, WM_POWERBROADCAST, PBT_APMSUSPEND);
        assert_eq!(next(&mut events).await, Some(SessionEvent::ScreenLocked));
        assert_eq!(next(&mut events).await, Some(SessionEvent::Suspending));

        let (done, dropped) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(source);
            let _ = done.send(());
        });
        dropped
            .recv_timeout(Duration::from_secs(10))
            .expect("dropping the source ends the window thread");
        assert_eq!(next(&mut events).await, None);
    }

    #[tokio::test]
    async fn two_sources_run_side_by_side_and_a_restart_replaces_the_window() {
        let mut first = WindowsSource::default();
        let mut second = WindowsSource::default();
        let mut old = first.start().expect("first");
        let mut other = second.start().expect("second");
        let mut restarted = first.start().expect("restart");
        assert_eq!(
            next(&mut old).await,
            None,
            "the replaced window's channel ends"
        );

        post(&first, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        post(&second, WM_POWERBROADCAST, PBT_APMSUSPEND);
        assert_eq!(next(&mut restarted).await, Some(SessionEvent::ScreenLocked));
        assert_eq!(next(&mut other).await, Some(SessionEvent::Suspending));
    }
}
