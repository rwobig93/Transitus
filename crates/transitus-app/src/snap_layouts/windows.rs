//! The Windows subclass behind `snap_layouts`. `unsafe`: one Win32 call per helper below, all on
//! the UI thread. The subclass takes no reference data: what it knows of a window lives in a
//! thread-local map keyed by the window handle, so no pointer is handed to Windows and none can
//! outlive its window.
#![allow(unsafe_code)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::mem::size_of;

use iced::window::Window;
use iced::window::raw_window_handle::RawWindowHandle;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT, TRACKMOUSEEVENT_FLAGS, TrackMouseEvent,
};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GWL_STYLE, GetClientRect, GetMessagePos, GetWindowLongW, HTCLIENT, HTMAXBUTTON, IsZoomed,
    PostMessageW, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_NCHITTEST,
    WM_NCLBUTTONDBLCLK, WM_NCLBUTTONDOWN, WM_NCLBUTTONUP, WM_NCMBUTTONDBLCLK, WM_NCMBUTTONDOWN,
    WM_NCMBUTTONUP, WM_NCMOUSELEAVE, WM_NCMOUSEMOVE, WM_NCRBUTTONDBLCLK, WM_NCRBUTTONDOWN,
    WM_NCRBUTTONUP, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SETCURSOR, WM_SYSCOMMAND, WS_MAXIMIZEBOX,
};

use super::{HitArea, LeaveFilter, MaximizeClick, NcClick};

/// Names this subclass among others on the same window.
const SUBCLASS_ID: usize = 1;

/// What the subclass knows of one window.
struct Subclass {
    area: HitArea,
    leave: LeaveFilter,
    click: MaximizeClick,
}

thread_local! {
    /// The subclassed windows; the UI thread creates every window and runs their procedures.
    static WINDOWS: RefCell<HashMap<HWND, Subclass>> = RefCell::new(HashMap::new());
}

/// Runs `f` on the map; `None` while the thread is tearing down or the map is borrowed, so the
/// window procedure never panics.
fn windows<R>(f: impl FnOnce(&mut HashMap<HWND, Subclass>) -> R) -> Option<R> {
    WINDOWS
        .try_with(|windows| {
            windows
                .try_borrow_mut()
                .ok()
                .map(|mut windows| f(&mut windows))
        })
        .ok()
        .flatten()
}

fn with<R>(hwnd: HWND, f: impl FnOnce(&mut Subclass) -> R) -> Option<R> {
    windows(|windows| windows.get_mut(&hwnd).map(f)).flatten()
}

/// Subclasses `window`, or moves the button of a window subclassed already.
pub fn attach(window: &dyn Window, area: HitArea) {
    let Some(hwnd) = hwnd(window) else {
        return;
    };
    if with(hwnd, |subclass| subclass.area = area).is_some() {
        return;
    }
    // SAFETY: `hwnd` is a window of this thread (iced runs `window::run` callbacks on the UI
    // thread while the window exists) and `subclass` has the SUBCLASSPROC signature; no
    // reference data is passed.
    if unsafe { SetWindowSubclass(hwnd, Some(subclass), SUBCLASS_ID, 0) } == 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "the maximize button cannot offer Snap Layouts"
        );
        return;
    }
    windows(|windows| {
        windows.insert(
            hwnd,
            Subclass {
                area,
                leave: LeaveFilter::default(),
                click: MaximizeClick::default(),
            },
        )
    });
}

pub fn detach(window: &dyn Window) {
    if let Some(hwnd) = hwnd(window) {
        remove(hwnd);
    }
}

fn hwnd(window: &dyn Window) -> Option<HWND> {
    match window.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get() as HWND),
        _ => None,
    }
}

/// Removes the subclass of `hwnd`, if this module installed one.
fn remove(hwnd: HWND) {
    if windows(|windows| windows.remove(&hwnd)).flatten().is_some() {
        // SAFETY: on the window's thread, for the subclass installed with this procedure and id.
        unsafe { RemoveWindowSubclass(hwnd, Some(subclass), SUBCLASS_ID) };
    }
}

/// The subclass procedure (see `snap_layouts`). It reads the map before handing a message on and
/// never holds it across a call into winit, which may reach this procedure again.
extern "system" fn subclass(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    let on_button = wparam == HTMAXBUTTON as WPARAM;
    match message {
        WM_NCHITTEST => {
            let result = forward(hwnd, message, wparam, lparam);
            if result == HTCLIENT as LRESULT && on_button_at(hwnd, point(lparam)) {
                HTMAXBUTTON as LRESULT
            } else {
                result
            }
        }
        WM_NCMOUSEMOVE if on_button => {
            let result = forward(hwnd, message, wparam, lparam);
            forward(hwnd, WM_MOUSEMOVE, 0, client_lparam(hwnd, lparam));
            // After winit's own client-area request, which a move into the client area makes.
            track_leave(hwnd, TME_NONCLIENT);
            result
        }
        WM_NCMOUSEMOVE | WM_NCMOUSELEAVE => {
            if with(hwnd, |subclass| subclass.leave.button_left()) == Some(true) {
                forward(hwnd, WM_MOUSELEAVE, 0, 0);
            }
            forward(hwnd, message, wparam, lparam)
        }
        WM_MOUSELEAVE => {
            let on_button = on_button_at(hwnd, message_point());
            if with(hwnd, |subclass| subclass.leave.client_left(on_button)) == Some(false) {
                0
            } else {
                forward(hwnd, message, wparam, lparam)
            }
        }
        WM_MOUSEMOVE => {
            if with(hwnd, |subclass| subclass.leave.client_moved()) == Some(true) {
                track_leave(hwnd, 0);
            }
            forward(hwnd, message, wparam, lparam)
        }
        // winit sets its cursor (the button's) over client area only.
        WM_SETCURSOR if lparam & 0xFFFF == HTMAXBUTTON as LPARAM => forward(
            hwnd,
            message,
            wparam,
            (lparam & !0xFFFF) | HTCLIENT as LPARAM,
        ),
        WM_NCDESTROY => {
            remove(hwnd);
            forward(hwnd, message, wparam, lparam)
        }
        WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK | WM_NCLBUTTONUP => {
            let zoomed = is_zoomed(hwnd);
            match with(hwnd, |subclass| {
                subclass.click.handle(message, wparam, zoomed)
            }) {
                Some(NcClick::Swallow) => 0,
                Some(NcClick::SysCommand(command)) => {
                    post_system_command(hwnd, command);
                    0
                }
                Some(NcClick::Pass) | None => forward(hwnd, message, wparam, lparam),
            }
        }
        _ => match client_button(message) {
            // Never to the default procedure, which would draw and track a classic button.
            Some(client) if on_button => {
                forward(hwnd, client, 0, client_lparam(hwnd, lparam));
                0
            }
            _ => forward(hwnd, message, wparam, lparam),
        },
    }
}

/// The client-area message winit handles for a non-client right or middle button message; a
/// double click is a press, as winit's window class asks for no double clicks.
fn client_button(message: u32) -> Option<u32> {
    match message {
        WM_NCRBUTTONDOWN | WM_NCRBUTTONDBLCLK => Some(WM_RBUTTONDOWN),
        WM_NCRBUTTONUP => Some(WM_RBUTTONUP),
        WM_NCMBUTTONDOWN | WM_NCMBUTTONDBLCLK => Some(WM_MBUTTONDOWN),
        WM_NCMBUTTONUP => Some(WM_MBUTTONUP),
        _ => None,
    }
}

/// Whether the screen point `screen` is on the maximize button of `hwnd`. A window without a
/// maximize box (borderless fullscreen) has none.
fn on_button_at(hwnd: HWND, screen: POINT) -> bool {
    let Some(area) = with(hwnd, |subclass| subclass.area) else {
        return false;
    };
    if style(hwnd) & WS_MAXIMIZEBOX == 0 {
        return false;
    }
    match (to_client(hwnd, screen), client_width(hwnd)) {
        (Some(client), Some(width)) => area.contains(width, (client.x, client.y), is_zoomed(hwnd)),
        _ => false,
    }
}

/// The signed point packed in a mouse message's `lparam` (`GET_X_LPARAM`, `GET_Y_LPARAM`).
fn point(lparam: LPARAM) -> POINT {
    POINT {
        x: i32::from(lparam as u16 as i16),
        y: i32::from((lparam >> 16) as u16 as i16),
    }
}

/// `point` packed as a client mouse message's `lparam` (`MAKELPARAM`).
fn lparam_of(point: POINT) -> LPARAM {
    ((u32::from(point.y as u16) << 16) | u32::from(point.x as u16)) as LPARAM
}

/// The screen point in `lparam` in `hwnd`'s client coordinates, packed again.
fn client_lparam(hwnd: HWND, lparam: LPARAM) -> LPARAM {
    to_client(hwnd, point(lparam)).map_or(lparam, lparam_of)
}

fn forward(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: called from the subclass procedure with its own window; the parameters are plain
    // values (a forwarded message carries the same kind of `lparam` as its original).
    unsafe { DefSubclassProc(hwnd, message, wparam, lparam) }
}

/// Sends `hwnd` the system `command` after the message being handled, as the OS caption buttons
/// do, so the default procedure maximizes or restores it.
fn post_system_command(hwnd: HWND, command: u32) {
    // SAFETY: takes a window handle and plain values; an invalid handle only fails the call.
    unsafe { PostMessageW(hwnd, WM_SYSCOMMAND, command as WPARAM, 0) };
}

/// Asks for a leave message when the pointer leaves the client area, or with `TME_NONCLIENT`
/// the non-client area.
fn track_leave(hwnd: HWND, area: TRACKMOUSEEVENT_FLAGS) {
    let mut request = TRACKMOUSEEVENT {
        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE | area,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    // SAFETY: `request` is a TRACKMOUSEEVENT with its size set, on the stack for the call.
    unsafe { TrackMouseEvent(&mut request) };
}

fn to_client(hwnd: HWND, mut screen: POINT) -> Option<POINT> {
    // SAFETY: `screen` is a POINT on the stack; an invalid handle only fails the call.
    (unsafe { ScreenToClient(hwnd, &mut screen) } != 0).then_some(screen)
}

fn client_width(hwnd: HWND) -> Option<i32> {
    let mut rect = RECT::default();
    // SAFETY: `rect` is a RECT on the stack; an invalid handle only fails the call.
    (unsafe { GetClientRect(hwnd, &mut rect) } != 0).then_some(rect.right - rect.left)
}

fn is_zoomed(hwnd: HWND) -> bool {
    // SAFETY: takes a window handle by value; an invalid one answers false.
    unsafe { IsZoomed(hwnd) != 0 }
}

fn style(hwnd: HWND) -> u32 {
    // SAFETY: reads a value of the window; an invalid handle answers 0.
    (unsafe { GetWindowLongW(hwnd, GWL_STYLE) }) as u32
}

/// The screen position of the pointer when the message being handled was sent.
fn message_point() -> POINT {
    // SAFETY: no arguments; reads the calling thread's message state.
    point(unsafe { GetMessagePos() } as LPARAM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mouse_points_unpack_signed_and_pack_back() {
        let packed = lparam_of(POINT { x: -5, y: 300 });
        let unpacked = point(packed);
        assert_eq!((unpacked.x, unpacked.y), (-5, 300));
        let screen = point(0x0010_FFF0);
        assert_eq!(
            (screen.x, screen.y),
            (-16, 16),
            "negative x on a left monitor"
        );
        let low = point(i32::from_le_bytes([0x34, 0x12, 0x78, 0x56]) as LPARAM);
        assert_eq!((low.x, low.y), (0x1234, 0x5678));
    }

    #[test]
    fn button_messages_become_their_client_kind() {
        let pairs = [
            (WM_NCRBUTTONDOWN, WM_RBUTTONDOWN),
            (WM_NCRBUTTONDBLCLK, WM_RBUTTONDOWN),
            (WM_NCRBUTTONUP, WM_RBUTTONUP),
            (WM_NCMBUTTONDOWN, WM_MBUTTONDOWN),
            (WM_NCMBUTTONDBLCLK, WM_MBUTTONDOWN),
            (WM_NCMBUTTONUP, WM_MBUTTONUP),
        ];
        for (non_client, client) in pairs {
            assert_eq!(client_button(non_client), Some(client), "{non_client:#x}");
        }
        // The left button is the window's own (`MaximizeClick`), never replayed to winit.
        let left = [WM_NCLBUTTONDOWN, WM_NCLBUTTONDBLCLK, WM_NCLBUTTONUP];
        for other in left
            .into_iter()
            .chain([WM_NCMOUSEMOVE, WM_NCHITTEST, WM_MOUSEMOVE])
        {
            assert_eq!(client_button(other), None, "{other:#x}");
        }
    }

    #[test]
    fn the_click_decision_uses_the_win32_values() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{SC_MAXIMIZE, SC_RESTORE};
        assert_eq!(super::super::WM_NCLBUTTONDOWN, WM_NCLBUTTONDOWN);
        assert_eq!(super::super::WM_NCLBUTTONUP, WM_NCLBUTTONUP);
        assert_eq!(super::super::WM_NCLBUTTONDBLCLK, WM_NCLBUTTONDBLCLK);
        assert_eq!(super::super::HTMAXBUTTON, HTMAXBUTTON as usize);
        assert_eq!(super::super::SC_MAXIMIZE, SC_MAXIMIZE);
        assert_eq!(super::super::SC_RESTORE, SC_RESTORE);
    }

    #[test]
    fn a_window_this_module_does_not_know_is_never_on_the_button() {
        assert!(!on_button_at(std::ptr::null_mut(), POINT { x: 0, y: 0 }));
    }
}
