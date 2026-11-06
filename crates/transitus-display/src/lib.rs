//! Protocol-neutral remote display model shared by RDP and VNC: the framebuffer
//! with dirty tracking, scaling, the pointer shape, input mapping and the clipboard bridge.
//! No UI toolkit here; the iced widget is `transitus-app`'s `widgets::remote_display`.
//!
//! # Contract for protocol crates
//!
//! - **Pixels.** Decode into a [`SharedFramebuffer`] (RGBA8, opaque): [`Framebuffer::apply_update`]
//!   per rectangle, [`Framebuffer::copy_rect`] for CopyRect/ScrBlt and
//!   [`Framebuffer::resize`] when the desktop size changes. Invalid rectangles are errors, never
//!   panics - treat one as a protocol error. Hold the lock per update, not per frame. After a
//!   batch, deliver any app message (the GUI redraws after every message); the renderer
//!   uploads only [`Framebuffer::take_dirty`]'s rectangles, each changed pixel exactly once.
//! - **Size and scale.** The widget asks for [`DisplayRequest`]s (physical size plus desktop
//!   scale = OS scale) when its size or monitor changes; request that from the server (RDP
//!   display control, VNC SetDesktopSize), debounced, rounded to what the protocol allows, and
//!   report the desktop scale actually in effect back to the widget (1.0 when the protocol has
//!   none). [`ScaleMode`] and [`Placement`] handle servers that do not follow.
//! - **Pointer shape.** Hand over [`CursorImage`]s in framebuffer pixels (they are drawn with
//!   the framebuffer's scale, never the OS scale); a hidden cursor is [`CursorImage::hidden`].
//! - **Input.** The widget emits [`RemoteInputEvent`]s already mapped by an [`InputMapper`]
//!   (focus re-sync, released keys, desktop coordinates). Send each key by scancode or by its
//!   text as the protocol prefers (see [`input`]), and report the negotiated keyboard layout
//!   with [`InputMapper::set_keyboard_layout`].
//! - **Clipboard.** Run transfers through a [`ClipboardBridge`] (timeout, abort, supersede).
//!   Direction policy (deny by default) stays in the protocol crate.
//! - **Monitors.** One framebuffer and display per monitor window; each display's
//!   [`InputMapper::set_desktop_origin`] offsets its pointer positions into the remote desktop.
//!   Decode into [`DesktopSurfaces`] (one whole-desktop framebuffer, or one per monitor of a
//!   [`MonitorLayout`]); see [`monitors`].
//!
//! # Frame rate
//!
//! [`TARGET_FRAME_RATE`] is an initial target, not a measured guarantee: it must be validated
//! against real RDP/VNC update throughput once RDP support and the VNC session layer land.

pub mod clipboard;
pub mod cursor;
pub mod framebuffer;
pub mod input;
pub mod monitors;
pub mod rect;
pub mod scale;

pub use clipboard::{ClipboardBridge, ClipboardContent, ClipboardError, Direction};
pub use cursor::{CursorError, CursorImage, CursorQuad};
pub use framebuffer::{Framebuffer, FramebufferError, SharedFramebuffer};
pub use input::{
    InputMapper, KeyCombo, KeyEvent, KeyboardLayout, LocalInput, Modifiers, PointerButton,
    RemoteInputEvent, Scancode, WheelDelta,
};
pub use monitors::{DesktopSurfaces, MAX_MONITORS, Monitor, MonitorLayout};
pub use rect::{DirtyRegion, Rect};
pub use scale::{DisplayRequest, Placement, ScaleMode};

/// Initial frames per second a remote display aims to present (unverified, see the crate docs):
/// protocol pumps coalesce updates to at most this rate.
pub const TARGET_FRAME_RATE: u32 = 60;
