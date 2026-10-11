//! Windows 11 Snap Layouts on the maximize button of the app's own title bar (`title_bar`).
//!
//! Windows shows the Snap Layouts flyout while the pointer rests on a window's maximize button,
//! which it learns only from `WM_NCHITTEST` answering `HTMAXBUTTON`. winit answers every point
//! of an undecorated window as client area and has no hook for that answer, so each window with
//! the app's title bar gets a window subclass on Windows (`windows.rs`, the only `unsafe` code
//! here) that answers `HTMAXBUTTON` over the [`MaximizeButton`].
//!
//! Windows then sends that area non-client mouse messages, which winit ignores. The subclass hands
//! them to winit as client messages (moves, presses and releases at the same point), so the iced
//! button hovers, presses, maximizes and restores as before, and holds back the client-area
//! leave Windows reports when the pointer moves onto the button ([`LeaveFilter`]).
//!
//! # Use
//!
//! `WindowRegistry` hands out a [`Hookup`] per window: attached while the app draws the window's
//! title bar and its scale factor is known (the button rectangle is in logical pixels, measured
//! from the top right corner, so it follows the window's width without the app tracking it),
//! detached when the title bar becomes the native one. A closing window drops its subclass
//! itself (`WM_NCDESTROY`). No subclass answers for a borderless fullscreen window, which has no
//! maximize box. Other platforms have no flyout; their [`Hookup::task`] does nothing.
#![cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows subclass hit-tests the button")
)]

use iced::Task;
use iced::window;

#[cfg(windows)]
mod windows;

/// A rectangle in a window's client area, in logical pixels from the area's top right corner.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Inset {
    /// From the client area's right edge to the rectangle's right side.
    pub right: f32,
    pub width: f32,
    pub top: f32,
    pub bottom: f32,
}

impl Inset {
    /// Left, top, right and bottom in physical pixels for a client area `client_width` physical
    /// pixels wide at `scale`; the right and bottom ends are exclusive.
    fn physical(self, client_width: i32, scale: f32) -> [i32; 4] {
        let px = |logical: f32| (logical * scale).round() as i32;
        [
            client_width.saturating_sub(px(self.right + self.width)),
            px(self.top),
            client_width.saturating_sub(px(self.right)),
            px(self.bottom),
        ]
    }
}

/// Where the title bar draws its maximize button, with the window restored and maximized.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaximizeButton {
    pub restored: Inset,
    pub maximized: Inset,
}

/// A window's [`MaximizeButton`] at the window's scale factor.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HitArea {
    button: MaximizeButton,
    scale: f32,
}

impl HitArea {
    pub fn new(button: MaximizeButton, scale: f32) -> Self {
        Self { button, scale }
    }

    /// Whether the physical client point `(x, y)` of a client area `client_width` physical
    /// pixels wide is on the button.
    pub fn contains(&self, client_width: i32, (x, y): (i32, i32), maximized: bool) -> bool {
        let inset = if maximized {
            self.button.maximized
        } else {
            self.button.restored
        };
        let [left, top, right, bottom] = inset.physical(client_width, self.scale);
        (left..right).contains(&x) && (top..bottom).contains(&y)
    }
}

/// Windows reports a client-area leave when the pointer moves from the client area onto the
/// button, which is non-client area to it; winit would tell iced the pointer is gone and the
/// button would lose its hover. The leave is held back while the pointer is on the button, and
/// winit hears one only when the pointer really leaves.
#[derive(Debug, Default)]
pub struct LeaveFilter {
    held: bool,
}

impl LeaveFilter {
    /// A client-area leave arrived with the pointer `on_button` or not; whether to pass it on.
    pub fn client_left(&mut self, on_button: bool) -> bool {
        self.held = on_button;
        !on_button
    }

    /// The pointer moved in the client area; whether the client-area leave tracking, which a
    /// held-back leave ended, must be asked for again (winit asks only when the pointer enters).
    pub fn client_moved(&mut self) -> bool {
        std::mem::take(&mut self.held)
    }

    /// The pointer left the button for another non-client part or outside the window; whether
    /// winit must now hear the leave it was spared.
    pub fn button_left(&mut self) -> bool {
        std::mem::take(&mut self.held)
    }
}

/// What a window's Snap Layouts subclass should become.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Hookup {
    /// Subclass the window, or move the button of its subclass.
    Attach(HitArea),
    /// Remove the window's subclass, if it has one.
    Detach,
}

impl Hookup {
    /// The window task carrying this out on window `id`.
    pub fn task<M: Send + 'static>(self, id: window::Id) -> Task<M> {
        #[cfg(windows)]
        {
            window::run(id, move |handle| match self {
                Self::Attach(area) => windows::attach(handle, area),
                Self::Detach => windows::detach(handle),
            })
            .discard()
        }
        #[cfg(not(windows))]
        {
            let _ = id;
            Task::none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 40 x 32 button 1 px from the right edge, starting 4 px down.
    const RESTORED: Inset = Inset {
        right: 1.0,
        width: 40.0,
        top: 4.0,
        bottom: 33.0,
    };
    const MAXIMIZED: Inset = Inset {
        right: 0.0,
        width: 40.0,
        top: 0.0,
        bottom: 32.0,
    };

    fn area(scale: f32) -> HitArea {
        HitArea::new(
            MaximizeButton {
                restored: RESTORED,
                maximized: MAXIMIZED,
            },
            scale,
        )
    }

    #[test]
    fn the_button_is_measured_from_the_right_edge_in_physical_pixels() {
        assert_eq!(RESTORED.physical(1000, 1.0), [959, 4, 999, 33]);
        assert_eq!(RESTORED.physical(1000, 1.5), [938, 6, 998, 50]);
        assert_eq!(RESTORED.physical(2000, 2.0), [1918, 8, 1998, 66]);
        assert_eq!(
            RESTORED.physical(10, 1.0)[0],
            -31,
            "a narrow window keeps the width"
        );
    }

    #[test]
    fn a_point_is_on_the_button_inside_its_ends_only() {
        let area = area(1.0);
        for point in [(959, 4), (998, 32), (980, 20)] {
            assert!(area.contains(1000, point, false), "{point:?}");
        }
        for point in [(958, 20), (999, 20), (980, 3), (980, 33), (980, 0)] {
            assert!(!area.contains(1000, point, false), "{point:?}");
        }
    }

    #[test]
    fn the_scale_factor_and_the_maximized_state_move_the_button() {
        let area = area(2.0);
        assert!(area.contains(2000, (1920, 10), false));
        assert!(
            !area.contains(2000, (1920, 7), false),
            "the top resize zone at 200 %"
        );
        assert!(
            !area.contains(2000, (1999, 10), false),
            "the border at 200 %"
        );
        assert!(area.contains(2000, (1920, 0), true), "top edge, maximized");
        assert!(
            area.contains(2000, (1999, 10), true),
            "no border, maximized"
        );
        assert!(
            !area.contains(2000, (1920, 64), true),
            "below the maximized bar"
        );
    }

    #[test]
    fn a_leave_onto_the_button_is_held_until_the_pointer_really_leaves() {
        let mut filter = LeaveFilter::default();
        assert!(filter.client_left(false), "a real leave passes");
        assert!(!filter.button_left(), "nothing was held");

        // Client area -> button -> outside the window.
        assert!(!filter.client_left(true));
        assert!(filter.button_left(), "winit hears the leave now");
        assert!(!filter.button_left(), "once");

        // Client area -> button -> client area: tracking is asked for again, no leave.
        assert!(!filter.client_left(true));
        assert!(filter.client_moved());
        assert!(!filter.client_moved());
        assert!(
            !filter.button_left(),
            "the pointer is back, nothing to report"
        );
    }

    #[test]
    fn hookups_build_one_task_on_windows_only() {
        let id = window::Id::unique();
        let expected = usize::from(cfg!(windows));
        assert_eq!(Hookup::Attach(area(1.0)).task::<()>(id).units(), expected);
        assert_eq!(Hookup::Detach.task::<()>(id).units(), expected);
    }
}
