//! X11 (and XWayland) monitor enumeration through RandR (see `monitors`).

use transitus_display::Monitor;
use x11rb::connection::Connection as _;
use x11rb::protocol::randr::ConnectionExt as _;
use x11rb::protocol::xproto::ConnectionExt as _;

/// The DPI of a 100 % monitor.
const BASE_DPI: f32 = 96.0;

pub fn monitors() -> Vec<Monitor> {
    if std::env::var_os("DISPLAY").is_none() {
        return Vec::new();
    }
    query().unwrap_or_else(|err| {
        tracing::warn!(error = %err, "X11 monitors could not be listed");
        Vec::new()
    })
}

fn query() -> Result<Vec<Monitor>, Box<dyn std::error::Error>> {
    let (conn, screen) = x11rb::connect(None)?;
    let screen = conn.setup().roots.get(screen).ok_or("no X screen")?;
    let root = screen.root;
    let (screen_width, screen_height) = (screen.width_in_pixels, screen.height_in_pixels);
    let scale = x11rb::resource_manager::new_from_default(&conn)
        .ok()
        .and_then(|db| db.get_value::<u32>("Xft.dpi", "").ok().flatten())
        .filter(|dpi| *dpi > 0)
        .map_or(1.0, |dpi| dpi as f32 / BASE_DPI);
    let reply = conn.randr_get_monitors(root, true)?.reply()?;
    let mut monitors = Vec::with_capacity(reply.monitors.len());
    for info in reply.monitors {
        let name = conn
            .get_atom_name(info.name)?
            .reply()
            .map(|reply| String::from_utf8_lossy(&reply.name).into_owned())
            .unwrap_or_default();
        monitors.push(Monitor {
            name,
            x: i32::from(info.x),
            y: i32::from(info.y),
            width: u32::from(info.width),
            height: u32::from(info.height),
            scale,
            primary: info.primary,
        });
    }
    if monitors.is_empty() {
        monitors.push(whole_screen(screen_width, screen_height, scale));
    }
    Ok(monitors)
}

/// The monitor to assume when RandR lists none: the whole X screen, so a saved window position
/// is still checked and kept rather than dropped for want of monitors.
fn whole_screen(width: u16, height: u16, scale: f32) -> Monitor {
    Monitor {
        name: String::new(),
        x: 0,
        y: 0,
        width: u32::from(width),
        height: u32::from(height),
        scale,
        primary: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_whole_screen_stands_in_for_a_server_without_randr_monitors() {
        let monitor = whole_screen(2560, 1440, 1.25);
        assert_eq!((monitor.x, monitor.y), (0, 0));
        assert_eq!((monitor.width, monitor.height), (2560, 1440));
        assert!(monitor.primary);
        assert!((monitor.scale - 1.25).abs() < f32::EPSILON);
    }
}
