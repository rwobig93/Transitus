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
    let root = conn.setup().roots.get(screen).ok_or("no X screen")?.root;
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
    Ok(monitors)
}
