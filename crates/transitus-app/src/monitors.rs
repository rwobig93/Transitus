//! Local monitor enumeration (7-3, reused by 7-6 VNC): iced 0.14 cannot list monitors (only
//! the size of the one a window is on, see `windows`), so this asks the platform directly.
//!
//! - **Windows:** `EnumDisplayMonitors` + `GetMonitorInfoW` + `GetDpiForMonitor` (effective
//!   DPI). The app is per-monitor DPI aware (winit sets it), so rectangles are physical pixels.
//! - **Linux/BSD X11** (and XWayland): RandR `GetMonitors`; the scale is `Xft.dpi` / 96 for
//!   every monitor (X11 has no per-monitor scale), 1.0 without it.
//! - **Anything else** (macOS, a Wayland session without XWayland): no monitors, so the UI
//!   offers no multi-monitor mode. Wayland also ignores window positions: per-output
//!   placement of the monitor windows is unverified there (see the human-review checklist).

use iced::Point;
use transitus_display::Monitor;

#[cfg(windows)]
#[path = "monitors/windows.rs"]
mod platform;

#[cfg(all(unix, not(target_os = "macos")))]
#[path = "monitors/x11.rs"]
mod platform;

#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
mod platform {
    pub fn monitors() -> Vec<transitus_display::Monitor> {
        Vec::new()
    }
}

/// The local monitors in OS order; empty when the platform cannot tell (see the module docs).
pub fn local_monitors() -> Vec<Monitor> {
    let monitors = platform::monitors();
    tracing::debug!(count = monitors.len(), "local monitors");
    monitors
}

/// The scale factor the OS converts a new window's logical position with: the OS primary
/// monitor's, where new windows start (1.0 when unknown).
pub fn placement_scale(monitors: &[Monitor]) -> f32 {
    monitors
        .iter()
        .find(|monitor| monitor.primary)
        .map(|monitor| monitor.scale)
        .filter(|scale| scale.is_finite() && *scale > 0.0)
        .unwrap_or(1.0)
}

/// The logical point to open a window at so that it lands on `monitor`: the monitor's centre,
/// converted with `placement_scale`. The centre leaves room for rounding with mixed scales.
pub fn window_point(monitor: &Monitor, placement_scale: f32) -> Point {
    let (x, y) = monitor.center();
    let scale = f64::from(placement_scale);
    Point::new((x / scale) as f32, (y / scale) as f32)
}

/// Where the local monitors were when a VNC tab was split: the position and size of each in
/// OS order (the scale is left out, it changes with a setting while the monitors stay). Saved
/// with the tab so a restore splits it again only over the same monitors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MonitorSignature(Vec<[i32; 4]>);

impl MonitorSignature {
    pub fn of(monitors: &[Monitor]) -> Self {
        let clamp = |value: u32| i32::try_from(value).unwrap_or(i32::MAX);
        Self(
            monitors
                .iter()
                .map(|m| [m.x, m.y, clamp(m.width), clamp(m.height)])
                .collect(),
        )
    }

    /// The signature read back from a saved layout.
    pub fn from_saved(saved: &[[i32; 4]]) -> Self {
        Self(saved.to_vec())
    }

    /// The form a saved layout holds; empty when the tab is not split.
    pub fn to_saved(&self) -> Vec<[i32; 4]> {
        self.0.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `monitors` are the monitors of this signature; an empty one (not split) never
    /// matches.
    pub fn matches(&self, monitors: &[Monitor]) -> bool {
        !self.0.is_empty() && *self == Self::of(monitors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn monitor(x: i32, y: i32, width: u32, height: u32, scale: f32, primary: bool) -> Monitor {
        Monitor {
            name: String::new(),
            x,
            y,
            width,
            height,
            scale,
            primary,
        }
    }

    #[test]
    fn window_points_land_inside_their_monitor_with_mixed_scales() {
        // A 150 % primary; a 100 % monitor to its left, lower; a 200 % one to its right.
        let monitors = [
            monitor(0, 0, 2880, 1800, 1.5, true),
            monitor(-1920, 400, 1920, 1080, 1.0, false),
            monitor(2880, -600, 3840, 2160, 2.0, false),
        ];
        let scale = placement_scale(&monitors);
        assert_eq!(scale, 1.5);
        for m in &monitors {
            let point = window_point(m, scale);
            // What the OS does with it: logical x primary scale = physical.
            let (px, py) = (f64::from(point.x) * 1.5, f64::from(point.y) * 1.5);
            assert!(
                px >= f64::from(m.x)
                    && px < f64::from(m.x) + f64::from(m.width)
                    && py >= f64::from(m.y)
                    && py < f64::from(m.y) + f64::from(m.height),
                "{m:?} -> {point:?}"
            );
        }
        let left = window_point(&monitors[1], scale);
        assert_eq!(left.x, -640.0);
        assert!((left.y - 940.0 / 1.5).abs() < 1e-3, "{left:?}");
    }

    #[test]
    fn without_a_primary_new_windows_are_placed_at_100_percent() {
        assert_eq!(placement_scale(&[]), 1.0);
        assert_eq!(
            placement_scale(&[monitor(0, 0, 10, 10, f32::NAN, true)]),
            1.0
        );
    }

    #[test]
    fn a_signature_matches_the_same_monitors_and_nothing_else() {
        let two = [
            monitor(0, 0, 1920, 1080, 1.0, true),
            monitor(1920, 0, 2560, 1440, 1.0, false),
        ];
        let signature = MonitorSignature::of(&two);

        assert!(signature.matches(&two));
        let rescaled = [
            monitor(0, 0, 1920, 1080, 1.5, true),
            monitor(1920, 0, 2560, 1440, 2.0, false),
        ];
        assert!(signature.matches(&rescaled), "the scale is not compared");
        assert!(!signature.matches(&two[..1]), "another count");
        assert!(!signature.matches(&[two[0].clone(), monitor(1920, 10, 2560, 1440, 1.0, false)]));
        assert!(!signature.matches(&[two[0].clone(), monitor(1920, 0, 2560, 1080, 1.0, false)]));
        assert!(
            !signature.matches(&[two[1].clone(), two[0].clone()]),
            "another order"
        );
    }

    #[test]
    fn an_empty_signature_never_matches() {
        let signature = MonitorSignature::default();
        assert!(signature.is_empty());
        assert!(!signature.matches(&[]));
        assert!(!signature.matches(&[monitor(0, 0, 10, 10, 1.0, true)]));
        assert_eq!(
            MonitorSignature::from_saved(&[[0, 0, 4, 5]]).to_saved(),
            [[0, 0, 4, 5]]
        );
    }
}
