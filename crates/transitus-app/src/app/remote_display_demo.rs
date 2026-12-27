//! A loopback "remote" for the remote display widget until RDP/VNC sessions exist.
//!
//! Development aid only, never a product feature: with `TRANSITUS_DEV_REMOTE_DISPLAY_DEMO=1` in
//! a debug build, a bottom panel shows a fake remote that behaves like an ideal server. It
//! follows every resize request at the requested desktop scale (so the image stays 1:1 and the
//! pointer shape grows with the scale), paints the pointer trail and clicks into the
//! framebuffer (dirty-rectangle uploads), and lights one lamp per modifier the remote side
//! holds (Shift, Ctrl, Alt, logo from the left). That makes the focus re-sync checkable by
//! hand: hold Ctrl, click another window, release Ctrl there, come back - no lamp may stay lit.

use iced::Element;
use transitus_display::{
    CursorImage, Framebuffer, Modifiers, Rect, RemoteInputEvent, SharedFramebuffer,
};

use crate::app;
use crate::panels::{PanelHost, PanelId, Panels, Slot};
use crate::strings;
use crate::widgets::remote_display::{Event, Message, RemoteDisplay};

/// Environment variable that enables the demo panel in debug builds.
pub const ENV_VAR: &str = "TRANSITUS_DEV_REMOTE_DISPLAY_DEMO";

const LAMP: u32 = 24;

/// Registers the demo panel when requested (debug builds only).
pub fn register(panels: &mut Panels<app::Message>) {
    if !cfg!(debug_assertions) || std::env::var_os(ENV_VAR).is_none_or(|value| value != "1") {
        return;
    }
    if let Err(err) = panels.register(DemoPanel::new(), Slot::Bottom) {
        tracing::error!(error = %err, "the remote display demo panel could not be registered");
    }
}

/// Hands a widget message to the demo panel when it is registered and the message is its
/// display's (the routing every display host does: match [`Message::id`] to the display).
pub fn route(panels: &mut Panels<app::Message>, message: Message) {
    let panel = panels.host_mut::<DemoPanel>(&DemoPanel::panel_id());
    if let Some(panel) = panel.filter(|panel| panel.display.id() == message.id()) {
        panel.update(message);
    }
}

struct DemoPanel {
    display: RemoteDisplay,
}

impl DemoPanel {
    fn panel_id() -> PanelId {
        PanelId::new("remote-display-demo")
    }

    fn new() -> Self {
        let framebuffer = Framebuffer::new(640, 360).expect("a valid size");
        let mut display = RemoteDisplay::new(SharedFramebuffer::new(framebuffer));
        pattern(&mut display.framebuffer().lock());
        display.set_cursor(arrow(1.0));
        Self { display }
    }

    fn update(&mut self, message: Message) {
        match self.display.update(message) {
            Some(Event::Input(events)) => {
                let mut framebuffer = self.display.framebuffer().lock();
                for event in events {
                    match event {
                        RemoteInputEvent::PointerMove { x, y } => {
                            fill(
                                &mut framebuffer,
                                Rect::new(x, y, 2, 2),
                                [255, 255, 255, 255],
                            );
                        }
                        RemoteInputEvent::PointerButton {
                            pressed: true,
                            x,
                            y,
                            ..
                        } => fill(&mut framebuffer, Rect::new(x, y, 8, 8), [255, 220, 0, 255]),
                        _ => {}
                    }
                }
                lamps(&mut framebuffer, self.display.input().remote_modifiers());
            }
            Some(Event::Resize(request)) => {
                {
                    let mut framebuffer = self.display.framebuffer().lock();
                    if framebuffer.resize(request.width, request.height).is_ok() {
                        pattern(&mut framebuffer);
                        lamps(&mut framebuffer, self.display.input().remote_modifiers());
                    }
                }
                self.display.set_negotiated_scale(request.scale);
                self.display.set_cursor(arrow(request.scale));
            }
            Some(Event::ToggleFullscreen) => {
                tracing::info!("remote display demo: full-screen toggle requested");
            }
            None => {}
        }
    }
}

impl PanelHost<app::Message> for DemoPanel {
    fn id(&self) -> PanelId {
        Self::panel_id()
    }

    fn title(&self) -> &str {
        strings::REMOTE_DISPLAY_DEMO_TITLE
    }

    fn icon(&self) -> &str {
        strings::REMOTE_DISPLAY_DEMO_ICON
    }

    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom]
    }

    fn view(&self) -> Element<'_, app::Message> {
        self.display.view().map(app::Message::RemoteDisplay)
    }
}

/// Fills `rect`, clipped to the framebuffer.
fn fill(framebuffer: &mut Framebuffer, rect: Rect, rgba: [u8; 4]) {
    if let Some(rect) = rect.intersection(&framebuffer.bounds()) {
        let pixels = rgba.repeat(rect.width as usize * rect.height as usize);
        // Clipped to the bounds and sized to match, so it cannot fail.
        let _ = framebuffer.apply_update(rect, &pixels);
    }
}

/// A gradient with a one-pixel grid every 32 pixels, which shows any resampling blur.
fn pattern(framebuffer: &mut Framebuffer) {
    let (w, h) = (framebuffer.width(), framebuffer.height());
    let pixels: Vec<u8> = (0..h)
        .flat_map(|y| {
            (0..w).flat_map(move |x| {
                if x % 32 == 0 || y % 32 == 0 {
                    [255, 255, 255, 255]
                } else {
                    [(x * 255 / w) as u8, (y * 255 / h) as u8, 96, 255]
                }
            })
        })
        .collect();
    let _ = framebuffer.apply_update(framebuffer.bounds(), &pixels);
}

/// One lamp per modifier the remote side holds.
fn lamps(framebuffer: &mut Framebuffer, held: Modifiers) {
    let lit = [held.shift, held.control, held.alt, held.logo];
    for (i, on) in (0_u32..).zip(lit) {
        let color = if on {
            [0, 220, 0, 255]
        } else {
            [60, 60, 60, 255]
        };
        fill(
            framebuffer,
            Rect::new(8 + i * (LAMP + 8), 8, LAMP, LAMP),
            color,
        );
    }
}

/// An arrow pointer the way a server at desktop scale `scale` would send it: 16 px at 100 %.
fn arrow(scale: f32) -> CursorImage {
    let side = ((16.0 * scale).round() as u32).clamp(4, 128);
    let pixels = (0..side)
        .flat_map(|y| {
            (0..side).flat_map(move |x| {
                if x > y || x + y / 2 >= side {
                    [0, 0, 0, 0]
                } else if x == 0 || x == y || x + y / 2 + 1 == side {
                    [0, 0, 0, 255]
                } else {
                    [255, 255, 255, 255]
                }
            })
        })
        .collect();
    CursorImage::new(side, side, (0, 0), pixels).unwrap_or_else(|_| CursorImage::hidden())
}
