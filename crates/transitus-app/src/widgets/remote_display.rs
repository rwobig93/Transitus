//! The remote display widget (RDP, VNC): [`RemoteDisplay`] (one session's display
//! state) and the iced `shader::Program` that draws it and turns input into
//! `transitus_display` events.
//!
//! # Using it
//!
//! - Own one [`RemoteDisplay`] per remote session (per monitor with RDP and VNC multi-monitor) and give the
//!   protocol task a clone of its [`SharedFramebuffer`] to decode into. After writing, deliver
//!   any message to the app: iced redraws after every update, and the renderer then uploads
//!   only the dirty rectangles (see `pipeline`).
//! - Render with [`RemoteDisplay::view`] and route every [`Message`] whose [`Message::id`]
//!   matches back through [`RemoteDisplay::update`]. The [`Event`]s it returns are the
//!   protocol's work: [`Event::Input`] to send, [`Event::Resize`] to request (debounced; report
//!   the resulting desktop scale with [`RemoteDisplay::set_negotiated_scale`]),
//!   [`Event::ToggleFullscreen`] for the window (Ctrl+Alt+Enter, never sent to the remote;
//!   `WindowModes` acts on it for a tab's display, `monitor_windows` for its own).
//! - Pointer shapes go to [`RemoteDisplay::set_cursor`]; the widget hides the OS pointer over
//!   the image and draws the shape at the display's scale (never the OS scale, FreeRDP #9687).
//!   Until a shape arrives the OS pointer stays.
//! - Keyboard layout and per-monitor desktop origin are [`RemoteDisplay::input_mut`] hooks.
//!
//! # Focus
//!
//! The display takes the keyboard when clicked or when the host claims it
//! ([`RemoteDisplay::claim_message`], the Ctrl+Shift+K chord of the workspace) and loses
//! it on a click elsewhere, a focus change of its tile or panel, or when its window loses
//! focus; either way the mapper releases what the remote side holds and re-syncs modifiers on
//! return (see `transitus_display::input`). A click or the claim chord also restores the
//! window-active half when the display missed its window's focus return while it was not drawn. [`RemoteDisplay::has_keyboard`] is the captured
//! state a tab's bar shows with [`cue`].
//!
//! Without the keyboard no pointer input reaches the remote side, so pointer moves over the
//! display publish nothing (no app update, no rebuild or redraw of the other windows): the widget
//! only redraws its pointer shape and keeps the last position for the next focus change, which
//! moves the remote pointer there before a focusing click lands.
//!
//! While it holds the keyboard it sends every key to the remote side except the chords the app
//! reserves for itself (`chords::Reserved`: the workspace, chrome and panel shortcuts,
//! F6 and Ctrl+Tab among them) and Ctrl+Alt+Enter (full screen). Those act in the app exactly
//! as with a terminal and are not sent, so the way out of the display (Ctrl+Shift+K, F6,
//! Ctrl+Tab, Alt+Shift+Arrows) always works. The remote side still sees the chord's modifier
//! keys, and key releases are always sent so nothing stays held. A display with no app around
//! it (the per-monitor windows) opts out with [`RemoteDisplay::pass_app_chords`] and sends
//! every key but Ctrl+Alt+Enter.
//!
//! # Scale factor
//!
//! iced reports the scale factor only to the renderer, so `prepare` records it and the next
//! redraw event compares it and the widget size with what the display last saw; on a change the
//! widget publishes a sync message and the display asks for a matching remote size.

pub mod cue;
pub mod demo;
mod keys;
mod pipeline;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iced::keyboard::key::Code;
use iced::widget::Stack;
use iced::widget::shader::{self, Shader};
use iced::{Element, Length, Rectangle, Size, keyboard, mouse, window};
use transitus_display::{
    CursorImage, DisplayRequest, Framebuffer, InputMapper, LocalInput, Modifiers, Placement,
    RemoteInputEvent, ScaleMode, SharedFramebuffer,
};

use pipeline::{Area, CursorLayer, DisplayPrimitive, ObservedScale};

use crate::chords::Reserved;
use crate::render_health::RenderHealth;
use crate::widgets::shader_placeholder;

/// Redraws requested while waiting for the renderer to report its scale factor.
const SCALE_PROBES: u8 = 3;

/// The smallest width or height, in logical pixels, the widget reports to the remote side. A
/// tile collapsed by a drag or a layout pass without room is not a size to resize the desktop to.
const MIN_SYNC_SIDE: f32 = 64.0;

/// How long after the display lost the keyboard a copy on the server still counts as the
/// user's: one copies and switches away before the server announces the copy.
pub const CLIPBOARD_GRACE: Duration = Duration::from_secs(2);

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// One remote session's display: framebuffer, pointer shape, scaling and input state.
pub struct RemoteDisplay {
    id: u64,
    /// Its GPU resources live while this does (see `pipeline`).
    token: Arc<()>,
    framebuffer: SharedFramebuffer,
    observed_scale: ObservedScale,
    cursor: Option<Arc<CursorImage>>,
    cursor_generation: u64,
    mode: ScaleMode,
    negotiated_scale: f32,
    /// Scale and logical size last synced from the widget.
    window_scale: Option<f32>,
    size: Size,
    input: InputMapper,
    focused: bool,
    window_active: bool,
    /// Whether the app's reserved chords stay out of the remote input (see the module docs).
    reserve_app_chords: bool,
    /// Input is withheld from the remote side ([`RemoteDisplay::set_suspended`]).
    suspended: bool,
    /// When the display last lost the keyboard.
    keyboard_lost_at: Option<Instant>,
    hover: Hover,
}

/// The remote pixel the pointer last hovered while the display did not hold the keyboard.
///
/// The widget keeps those moves out of the app, since every published message updates the app,
/// rebuilds the view of every window and redraws them all, while the mapper would only note the
/// position. It leaves the position here instead, and the next focus change hands it to the
/// mapper, so gaining the keyboard still moves the remote pointer under the local one.
#[derive(Debug)]
struct Hover(AtomicU64);

impl Hover {
    const NONE: u64 = u64::MAX;

    fn set(&self, (x, y): (u32, u32)) {
        self.0
            .store((u64::from(x) << 32) | u64::from(y), Ordering::Relaxed);
    }

    fn take(&self) -> Option<(u32, u32)> {
        let packed = self.0.swap(Self::NONE, Ordering::Relaxed);
        // The truncating casts unpack the two halves `set` packed.
        (packed != Self::NONE).then_some(((packed >> 32) as u32, packed as u32))
    }
}

impl Default for Hover {
    fn default() -> Self {
        Self(AtomicU64::new(Self::NONE))
    }
}

/// A widget message for the display with [`id`](Message::id).
#[derive(Clone, Debug)]
pub struct Message {
    id: u64,
    kind: Kind,
}

impl Message {
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Whether this message gives the display the keyboard (a click into it), so the host can
    /// take it from everything else.
    pub fn claims_keyboard(&self) -> bool {
        matches!(self.kind, Kind::Focus { focused: true, .. })
    }

    /// Whether this message only moves the pointer over the display, which changes nothing the
    /// app shows outside the display.
    pub fn is_pointer_move(&self) -> bool {
        matches!(self.kind, Kind::Input(LocalInput::PointerMoved { .. }))
    }

    /// What Ctrl+Alt+Enter in display `display` sends, for a full-screen button of its host
    /// (the action bar's Exit full screen), so both reach the window the same way.
    pub fn toggle_fullscreen(display: u64) -> Self {
        Self {
            id: display,
            kind: Kind::ToggleFullscreen,
        }
    }
}

#[derive(Clone, Debug)]
enum Kind {
    Input(LocalInput),
    /// Widget or window focus changed; `then` is the click that focused it and `pointer` the
    /// remote pixel under the pointer when the widget saw the change.
    Focus {
        focused: bool,
        window_active: bool,
        modifiers: Modifiers,
        then: Option<LocalInput>,
        pointer: Option<(u32, u32)>,
    },
    Sync {
        scale: f32,
        size: Size,
    },
    ToggleFullscreen,
}

/// What the display asks of its protocol and window.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Input(Vec<RemoteInputEvent>),
    Resize(DisplayRequest),
    ToggleFullscreen,
}

/// The three answers that decide whether a display holds the keyboard, for tracing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyboardState {
    /// A click or the claim chord gave the display the keyboard.
    pub focused: bool,
    /// The window showing the display has focus.
    pub window_active: bool,
    /// Input is withheld ([`RemoteDisplay::set_suspended`]).
    pub suspended: bool,
}

impl KeyboardState {
    /// The display has the keyboard but thinks its window lost focus: the state a missed window
    /// focus return leaves behind.
    pub fn focused_in_an_inactive_window(self) -> bool {
        self.focused && !self.window_active && !self.suspended
    }
}

impl RemoteDisplay {
    pub fn new(framebuffer: SharedFramebuffer) -> Self {
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            token: Arc::new(()),
            framebuffer,
            observed_scale: ObservedScale::default(),
            cursor: None,
            cursor_generation: 0,
            mode: ScaleMode::default(),
            negotiated_scale: 1.0,
            window_scale: None,
            size: Size::ZERO,
            input: InputMapper::default(),
            focused: false,
            window_active: true,
            reserve_app_chords: true,
            suspended: false,
            keyboard_lost_at: None,
            hover: Hover::default(),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// Sends the app's reserved chords to the remote side too: for a display whose window has
    /// no workspace or panels to act on them (the per-monitor windows).
    pub fn pass_app_chords(&mut self) {
        self.reserve_app_chords = false;
    }

    /// Whether the app's reserved chords stay out of the remote input (the default).
    pub fn reserves_app_chords(&self) -> bool {
        self.reserve_app_chords
    }

    /// The message that gives the display the keyboard without a click (the workspace's
    /// Ctrl+Shift+K): the same focus change a click makes, so the host takes the keyboard from
    /// everything else (`Message::claims_keyboard`) and the tab's chrome hears
    /// `keyboard_gained`. `modifiers` are the modifiers to press on the remote side at once;
    /// pass none for a chord whose own modifiers must not reach it (the first modifier change
    /// after the claim re-syncs the rest, as after a click).
    ///
    /// The window state stays as the display last saw it, since the claim can run while the app
    /// is in the background; the typed chord uses
    /// [`chord_claim_message`](Self::chord_claim_message).
    pub fn claim_message(&self, modifiers: Modifiers) -> Message {
        self.message(Kind::Focus {
            focused: true,
            window_active: self.window_active,
            modifiers,
            then: None,
            pointer: None,
        })
    }

    /// The message that gives the display the keyboard when the user typed the claim chord into
    /// this window (the workspace's Ctrl+Shift+K). Unlike [`claim_message`](Self::claim_message)
    /// it also marks the window active: the chord was delivered to the focused window, and the
    /// display may have missed that window's focus return while it was not drawn.
    pub fn chord_claim_message(&self, modifiers: Modifiers) -> Message {
        self.message(Kind::Focus {
            focused: true,
            window_active: true,
            modifiers,
            then: None,
            pointer: None,
        })
    }

    /// The message a click into the display produces (tests of the hosts' focus handling).
    #[cfg(test)]
    pub fn click_message(&self) -> Message {
        self.message(Kind::Focus {
            focused: true,
            window_active: true,
            modifiers: Modifiers::default(),
            then: None,
            pointer: None,
        })
    }

    /// The message the widget publishes when its window gains (`true`) or loses focus.
    pub fn window_focus_message(&self, active: bool) -> Message {
        self.message(Kind::Focus {
            focused: self.focused,
            window_active: active,
            modifiers: Modifiers::default(),
            then: None,
            pointer: None,
        })
    }

    /// The message local input `input` produces (tests of the hosts' focus handling).
    #[cfg(test)]
    pub fn input_message(&self, input: LocalInput) -> Message {
        self.message(Kind::Input(input))
    }

    /// A black display to connect a session into later (a restored tab).
    pub fn blank() -> Self {
        let framebuffer =
            Framebuffer::new(1024, 768).expect("1024x768 is within the framebuffer limits");
        Self::new(SharedFramebuffer::new(framebuffer))
    }

    pub fn framebuffer(&self) -> &SharedFramebuffer {
        &self.framebuffer
    }

    pub fn set_cursor(&mut self, cursor: CursorImage) {
        self.cursor = Some(Arc::new(cursor));
        self.cursor_generation += 1;
    }

    #[cfg(test)]
    pub fn cursor_image(&self) -> Option<&CursorImage> {
        self.cursor.as_deref()
    }

    /// Back to the OS pointer (the remote side asked for its default pointer).
    pub fn clear_cursor(&mut self) {
        self.cursor = None;
        self.cursor_generation += 1;
    }

    /// Takes the keyboard away (another tile or a panel got it): releases whatever the
    /// remote side holds, as losing focus by a click elsewhere does.
    pub fn release_keyboard(&mut self) -> Option<Event> {
        if !self.focused {
            return None;
        }
        self.update(self.message(Kind::Focus {
            focused: false,
            window_active: self.window_active,
            modifiers: Modifiers::default(),
            then: None,
            pointer: None,
        }))
    }

    /// Records whether the window showing this display has focus, for the host to call from the
    /// window registry: the widget hears its window's focus events only while it is drawn, and a
    /// display that is hidden (a reconnect panel, an inactive tab) would otherwise keep a stale
    /// answer and refuse the keyboard after the window came back. Losing focus returns the release
    /// of what the remote side holds, once; the widget's own handling reaches the same state.
    pub fn set_window_active(&mut self, active: bool) -> Option<Event> {
        if self.window_active == active {
            return None;
        }
        self.update(self.window_focus_message(active))
    }

    /// Withholds all input from the remote side (`true`) or lets it flow again (`false`): while
    /// suspended, pointer, key and wheel input is dropped and a click does not take the
    /// keyboard. Suspending releases the keys and buttons the remote side holds, returning that
    /// release once. Resuming does not claim the keyboard back; the user clicks the display.
    pub fn set_suspended(&mut self, suspended: bool) -> Option<Event> {
        self.suspended = suspended;
        suspended.then(|| self.release_keyboard()).flatten()
    }

    pub fn set_scale_mode(&mut self, mode: ScaleMode) {
        self.mode = mode;
    }

    /// The desktop scale the remote side reports (1.0 = 100 %, also when it has none).
    pub fn set_negotiated_scale(&mut self, scale: f32) {
        self.negotiated_scale = scale;
    }

    pub fn input(&self) -> &InputMapper {
        &self.input
    }

    pub fn input_mut(&mut self) -> &mut InputMapper {
        &mut self.input
    }

    /// Whether key presses go to the remote side.
    pub fn has_keyboard(&self) -> bool {
        self.focused && self.window_active
    }

    /// Whether the display holds the keyboard at `now` or lost it at most `grace` before.
    pub fn had_keyboard_within(&self, now: Instant, grace: Duration) -> bool {
        self.has_keyboard()
            || self
                .keyboard_lost_at
                .is_some_and(|lost| now.saturating_duration_since(lost) <= grace)
    }

    /// Why [`has_keyboard`](Self::has_keyboard) is what it is.
    pub fn keyboard_state(&self) -> KeyboardState {
        KeyboardState {
            focused: self.focused,
            window_active: self.window_active,
            suspended: self.suspended,
        }
    }

    /// Whether `size` is a real area of the tab: finite and at least [`MIN_SYNC_SIDE`] each way.
    fn reportable(size: Size) -> bool {
        size.width.is_finite()
            && size.height.is_finite()
            && size.width >= MIN_SYNC_SIDE
            && size.height >= MIN_SYNC_SIDE
    }

    pub fn update(&mut self, message: Message) -> Option<Event> {
        if message.id != self.id {
            return None;
        }
        let events = match message.kind {
            Kind::Input(_) if self.suspended => return None,
            Kind::Input(input) => self.input.map(input),
            Kind::Focus {
                focused,
                window_active,
                modifiers,
                then,
                pointer,
            } => {
                let (focused, then) = if self.suspended {
                    (false, None)
                } else {
                    (focused, then)
                };
                let state = self.keyboard_state();
                let click = then.is_some();
                let before = self.has_keyboard();
                let hovered = self.hover.take();
                // Without the keyboard the mapper only notes the position (see `Hover`), for the
                // focus gain below to move the remote pointer there.
                let mut events = match pointer.or(hovered) {
                    Some((x, y)) if !before => self.input.map(LocalInput::PointerMoved { x, y }),
                    _ => Vec::new(),
                };
                self.focused = focused;
                self.window_active = window_active;
                if self.keyboard_state() != state {
                    tracing::debug!(
                        ?state,
                        now = ?self.keyboard_state(),
                        click,
                        held = self.has_keyboard(),
                        display = self.id,
                        "remote display keyboard state"
                    );
                }
                events.extend(match (before, self.has_keyboard()) {
                    (false, true) => self.input.map(LocalInput::FocusGained(modifiers)),
                    (true, false) => {
                        self.keyboard_lost_at = Some(Instant::now());
                        self.input.map(LocalInput::FocusLost)
                    }
                    _ => Vec::new(),
                });
                if let Some(input) = then {
                    events.extend(self.input.map(input));
                }
                events
            }
            Kind::Sync { scale, size } => {
                if !Self::reportable(size)
                    || (self.window_scale == Some(scale) && self.size == size)
                {
                    return None;
                }
                tracing::debug!(old = ?self.size, new = ?size, scale, "remote display sync");
                self.window_scale = Some(scale);
                self.size = size;
                return Some(Event::Resize(DisplayRequest::for_area(
                    (size.width, size.height),
                    scale,
                )));
            }
            Kind::ToggleFullscreen => return Some(Event::ToggleFullscreen),
        };
        (!events.is_empty()).then_some(Event::Input(events))
    }

    pub fn view(&self) -> Element<'_, Message> {
        self.view_with(RenderHealth::shaders_available())
    }

    /// [`Self::view`] for a renderer that can (`shaders`) or cannot draw shader primitives. The
    /// shader stays either way, so the area and the size reported to the session do not change.
    fn view_with(&self, shaders: bool) -> Element<'_, Message> {
        let display = Shader::new(RemoteDisplayWidget { display: self })
            .width(Length::Fill)
            .height(Length::Fill);
        Stack::new()
            .push(display)
            .push(shader_placeholder::layer(shaders))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn message(&self, kind: Kind) -> Message {
        Message { id: self.id, kind }
    }

    fn primitive(&self, pointer: Option<iced::Point>) -> DisplayPrimitive {
        DisplayPrimitive {
            id: self.id,
            token: Arc::downgrade(&self.token),
            framebuffer: self.framebuffer.clone(),
            observed_scale: self.observed_scale.clone(),
            mode: self.mode,
            negotiated_scale: self.negotiated_scale,
            cursor: self
                .cursor
                .clone()
                .zip(pointer)
                .map(|(image, pointer)| CursorLayer {
                    image,
                    generation: self.cursor_generation,
                    pointer,
                }),
        }
    }
}

/// Widget-tree state: what the display does not need to keep across rebuilds.
#[derive(Debug, Default)]
pub struct WidgetState {
    /// The local modifiers last reported, focused or not (for the focus re-sync).
    modifiers: Modifiers,
    scale_probes: u8,
    /// The warning about a key press in a window the display believes inactive was logged for
    /// this episode.
    stale_window_warned: bool,
}

impl WidgetState {
    /// Logs once per episode that a key press arrived while the display believed its window
    /// inactive. Counts only: no key data.
    fn warn_stale_window(&mut self, id: u64) {
        if !std::mem::replace(&mut self.stale_window_warned, true) {
            tracing::warn!(
                display = id,
                "remote display: key press in an active window while the display believes the window inactive"
            );
        }
    }
}

/// The iced shader program drawing one [`RemoteDisplay`].
struct RemoteDisplayWidget<'a> {
    display: &'a RemoteDisplay,
}

impl RemoteDisplayWidget<'_> {
    fn publish(&self, kind: Kind) -> Option<shader::Action<Message>> {
        Some(shader::Action::publish(self.display.message(kind)))
    }

    fn capture(&self, kind: Kind) -> Option<shader::Action<Message>> {
        self.publish(kind).map(shader::Action::and_capture)
    }

    /// The remote framebuffer pixel under the pointer.
    fn remote(&self, bounds: Rectangle, cursor: mouse::Cursor) -> Option<(u32, u32)> {
        let display = self.display;
        let scale = display.observed_scale.get().unwrap_or(1.0);
        let area = Area::new(bounds, scale);
        let size = {
            let framebuffer = display.framebuffer.lock();
            (framebuffer.width(), framebuffer.height())
        };
        let placement = Placement::new(
            display.mode,
            area.size,
            size,
            scale,
            display.negotiated_scale,
        );
        let (x, y) = area.point(cursor.position_in(bounds)?, scale);
        placement.to_remote(x, y)
    }

    fn focus(
        &self,
        state: &WidgetState,
        focused: bool,
        window_active: bool,
        then: Option<LocalInput>,
        pointer: Option<(u32, u32)>,
    ) -> Option<shader::Action<Message>> {
        self.publish(Kind::Focus {
            focused,
            window_active,
            modifiers: state.modifiers,
            then,
            pointer,
        })
    }

    fn on_redraw(
        &self,
        state: &mut WidgetState,
        bounds: Rectangle,
    ) -> Option<shader::Action<Message>> {
        let display = self.display;
        match display.observed_scale.get() {
            Some(scale)
                if RemoteDisplay::reportable(bounds.size())
                    && (display.window_scale != Some(scale) || display.size != bounds.size()) =>
            {
                self.publish(Kind::Sync {
                    scale,
                    size: bounds.size(),
                })
            }
            Some(_) => None,
            None if state.scale_probes < SCALE_PROBES => {
                state.scale_probes += 1;
                Some(shader::Action::request_redraw())
            }
            None => None,
        }
    }

    fn on_key(&self, event: &keyboard::Event) -> Option<shader::Action<Message>> {
        let kind = self.key_kind(event)?;
        if matches!(event, keyboard::Event::ModifiersChanged(_)) {
            self.publish(kind)
        } else {
            self.capture(kind)
        }
    }

    /// What a key event does while the display holds the keyboard: nothing for a press of a
    /// chord the app reserves (it acts there and is not sent, see the module docs). Releases
    /// are always sent, so a key pressed before its modifiers changed never stays held.
    fn key_kind(&self, event: &keyboard::Event) -> Option<Kind> {
        match event {
            keyboard::Event::KeyPressed {
                key,
                modified_key,
                physical_key,
                modifiers,
                text,
                repeat,
                ..
            } => {
                if modifiers.control() && modifiers.alt() && *physical_key == Code::Enter {
                    return Some(Kind::ToggleFullscreen);
                }
                if self.display.reserves_app_chords() && Reserved::of(key, *modifiers).is_some() {
                    return None;
                }
                Some(Kind::Input(LocalInput::KeyPressed {
                    scancode: keys::scancode(physical_key),
                    text: keys::text(modified_key, text.as_deref()),
                    altgraph: keys::is_altgraph(key),
                    repeat: *repeat,
                }))
            }
            keyboard::Event::KeyReleased { physical_key, .. } => {
                Some(Kind::Input(LocalInput::KeyReleased {
                    scancode: keys::scancode(physical_key),
                }))
            }
            keyboard::Event::ModifiersChanged(modifiers) => Some(Kind::Input(
                LocalInput::Modifiers(keys::modifiers(*modifiers)),
            )),
        }
    }

    fn on_mouse(
        &self,
        state: &WidgetState,
        event: &mouse::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<shader::Action<Message>> {
        let display = self.display;
        let remote = self.remote(bounds, cursor);
        match event {
            mouse::Event::CursorMoved { .. } => match remote {
                Some((x, y)) if display.has_keyboard() => {
                    self.publish(Kind::Input(LocalInput::PointerMoved { x, y }))
                }
                // Not sent without the keyboard: only this window redraws the drawn pointer
                // shape, and the position waits for the focus change (see `Hover`).
                Some(point) => {
                    display.hover.set(point);
                    Some(shader::Action::request_redraw())
                }
                // Off the image: redraw so the drawn pointer shape goes away.
                None => Some(shader::Action::request_redraw()),
            },
            mouse::Event::CursorLeft => Some(shader::Action::request_redraw()),
            mouse::Event::ButtonPressed(button) if cursor.is_over(bounds) => {
                let click = remote
                    .and(keys::button(*button))
                    .map(|button| LocalInput::Button {
                        button,
                        pressed: true,
                    });
                if display.has_keyboard() {
                    click.and_then(|click| self.capture(Kind::Input(click)))
                } else {
                    // A press is delivered to the window that has focus, so the window is active
                    // even when its focus return was missed while this display was not drawn.
                    self.focus(state, true, true, click, remote)
                        .map(shader::Action::and_capture)
                }
            }
            mouse::Event::ButtonPressed(_) if display.focused => {
                self.focus(state, false, display.window_active, None, None)
            }
            mouse::Event::ButtonReleased(button) if display.focused || remote.is_some() => {
                let button = keys::button(*button)?;
                self.publish(Kind::Input(LocalInput::Button {
                    button,
                    pressed: false,
                }))
            }
            mouse::Event::WheelScrolled { delta } if remote.is_some() => {
                self.capture(Kind::Input(LocalInput::Wheel(keys::wheel(*delta))))
            }
            _ => None,
        }
    }
}

impl shader::Program<Message> for RemoteDisplayWidget<'_> {
    type State = WidgetState;
    type Primitive = DisplayPrimitive;

    fn update(
        &self,
        state: &mut WidgetState,
        event: &iced::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<shader::Action<Message>> {
        let display = self.display;
        if display.has_keyboard() {
            state.stale_window_warned = false;
        }
        match event {
            iced::Event::Window(window::Event::RedrawRequested(_)) => self.on_redraw(state, bounds),
            iced::Event::Window(window::Event::Rescaled(scale)) => self.publish(Kind::Sync {
                scale: *scale,
                size: bounds.size(),
            }),
            iced::Event::Window(window::Event::Focused) if !display.window_active => self.focus(
                state,
                display.focused,
                true,
                None,
                self.remote(bounds, cursor),
            ),
            iced::Event::Window(window::Event::Unfocused) if display.window_active => {
                self.focus(state, display.focused, false, None, None)
            }
            iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = keys::modifiers(*modifiers);
                display
                    .has_keyboard()
                    .then(|| self.on_key(&keyboard::Event::ModifiersChanged(*modifiers)))
                    .flatten()
            }
            // A key reaching a window the display thinks inactive proves its belief stale.
            iced::Event::Keyboard(keyboard::Event::KeyPressed { .. })
                if display.keyboard_state().focused_in_an_inactive_window() =>
            {
                state.warn_stale_window(display.id);
                None
            }
            iced::Event::Keyboard(key) if display.has_keyboard() => self.on_key(key),
            iced::Event::Mouse(mouse) => self.on_mouse(state, mouse, bounds, cursor),
            _ => None,
        }
    }

    fn draw(
        &self,
        _state: &WidgetState,
        cursor: mouse::Cursor,
        bounds: Rectangle,
    ) -> DisplayPrimitive {
        self.display.primitive(cursor.position_in(bounds))
    }

    fn mouse_interaction(
        &self,
        _state: &WidgetState,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        // The remote pointer shape is drawn instead of the OS pointer.
        if self.display.cursor.is_some() && self.remote(bounds, cursor).is_some() {
            mouse::Interaction::Hidden
        } else {
            mouse::Interaction::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use iced::Point;
    use transitus_display::{Framebuffer, KeyEvent, Scancode};

    use super::*;

    fn display(width: u32, height: u32) -> RemoteDisplay {
        RemoteDisplay::new(SharedFramebuffer::new(
            Framebuffer::new(width, height).expect("size"),
        ))
    }

    #[test]
    fn a_display_that_never_had_the_keyboard_does_not_admit_a_copy() {
        let mut display = display(8, 8);
        assert!(!display.had_keyboard_within(Instant::now(), CLIPBOARD_GRACE));
        // Losing a window it had no keyboard in starts no grace.
        display.set_window_active(false);
        assert!(!display.had_keyboard_within(Instant::now(), CLIPBOARD_GRACE));
    }

    #[test]
    fn a_copy_just_after_leaving_is_admitted_and_later_is_not() {
        let mut display = display(8, 8);
        display.update(display.click_message());
        let later = Instant::now() + Duration::from_secs(60);
        assert!(display.had_keyboard_within(later, CLIPBOARD_GRACE));

        display.release_keyboard();
        let now = Instant::now();
        assert!(display.had_keyboard_within(now, CLIPBOARD_GRACE));
        assert!(!display.had_keyboard_within(now + Duration::from_secs(3), CLIPBOARD_GRACE));
    }

    fn focus(
        display: &RemoteDisplay,
        focused: bool,
        window: bool,
        modifiers: Modifiers,
    ) -> Message {
        display.message(Kind::Focus {
            focused,
            window_active: window,
            modifiers,
            then: None,
            pointer: None,
        })
    }

    fn key(display: &RemoteDisplay, scancode: Scancode, pressed: bool) -> Message {
        display.message(Kind::Input(if pressed {
            LocalInput::KeyPressed {
                scancode: Some(scancode),
                text: None,
                altgraph: false,
                repeat: false,
            }
        } else {
            LocalInput::KeyReleased {
                scancode: Some(scancode),
            }
        }))
    }

    fn released(scancode: Scancode) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent::new(Some(scancode), None, false))
    }

    #[test]
    fn without_shaders_the_display_says_it_waits_for_the_graphics_device() {
        use crate::widgets::test_support::focus_probe::Probe;

        let display = display(8, 8);
        let waiting = |shaders| {
            Probe::new(display.view_with(shaders))
                .texts()
                .contains(&crate::strings::WAITING_FOR_GRAPHICS_DEVICE.to_owned())
        };
        assert!(waiting(false));
        assert!(!waiting(true), "with shaders the view is unchanged");
    }

    /// The "Alt+Tab away and back" sequence through the display: the window loses focus with
    /// Alt held remotely, Alt is released elsewhere, and on return nothing is held.
    #[test]
    fn window_focus_loss_releases_and_return_starts_clean() {
        let mut display = display(8, 8);
        let none = Modifiers::default();
        assert_eq!(display.update(focus(&display, true, true, none)), None);
        display.update(key(&display, Scancode::ALT_LEFT, true));
        assert!(display.input().remote_modifiers().alt);

        let lost = display.update(focus(&display, true, false, none));
        assert_eq!(lost, Some(Event::Input(vec![released(Scancode::ALT_LEFT)])));
        assert!(!display.has_keyboard());
        // Keys while the window is inactive never reach the mapper's remote state.
        assert_eq!(display.update(focus(&display, true, true, none)), None);
        assert_eq!(display.input().remote_modifiers(), none);
        assert!(display.has_keyboard());
    }

    #[test]
    fn set_window_active_matches_the_widget_focus_events() {
        let mut display = display(8, 8);
        let none = Modifiers::default();
        display.update(focus(&display, true, true, none));
        display.update(key(&display, Scancode::ALT_LEFT, true));

        let lost = display.set_window_active(false);
        assert_eq!(lost, Some(Event::Input(vec![released(Scancode::ALT_LEFT)])));
        assert!(!display.has_keyboard());
        assert_eq!(display.set_window_active(false), None, "only once");

        assert_eq!(display.set_window_active(true), None);
        assert!(display.has_keyboard());
        assert_eq!(display.input().remote_modifiers(), none);
    }

    #[test]
    fn set_window_active_on_an_unfocused_display_changes_only_the_flag() {
        let mut display = display(8, 8);

        assert_eq!(display.set_window_active(false), None);
        assert!(!display.has_keyboard());
        assert_eq!(display.set_window_active(true), None);
        assert!(!display.has_keyboard(), "a window return is no claim");
    }

    /// The logged lines that end in display id `id` (the field the display lines end with).
    fn lines_of_display(id: u64) -> Vec<String> {
        crate::widgets::test_support::log_capture::Capture::global()
            .logged()
            .lines()
            .filter(|line| {
                line.trim_end().rsplit(|c: char| !c.is_ascii_digit()).next()
                    == Some(&id.to_string())
            })
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn a_key_press_in_a_window_the_display_thinks_inactive_is_warned_about_once_without_key_data() {
        use iced::widget::shader::Program;

        crate::widgets::test_support::log_capture::Capture::global();
        let mut display = display_that_missed_its_window_focus_return();
        let id = display.id();
        let bounds = Rectangle::new(Point::ORIGIN, Size::new(8.0, 8.0));
        let cursor = mouse::Cursor::Available(Point::new(4.0, 4.0));
        let event = iced::Event::Keyboard(press(
            character("q"),
            Code::KeyQ,
            keyboard::Modifiers::empty(),
            false,
        ));
        let mut state = WidgetState::default();
        let warnings = |id| {
            lines_of_display(id)
                .into_iter()
                .filter(|line| line.contains("key press in an active window"))
                .collect::<Vec<_>>()
        };

        for _ in 0..2 {
            let widget = RemoteDisplayWidget { display: &display };
            assert!(widget.update(&mut state, &event, bounds, cursor).is_none());
        }
        let logged = warnings(id);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("WARN"));
        assert!(
            !logged[0].contains("KeyQ") && !logged[0].to_lowercase().contains("scancode"),
            "no key data: {}",
            logged[0]
        );

        // A claim ends the episode; keys flow and nothing more is logged.
        display.update(display.chord_claim_message(Modifiers::default()));
        let widget = RemoteDisplayWidget { display: &display };
        assert!(widget.update(&mut state, &event, bounds, cursor).is_some());
        assert_eq!(warnings(id).len(), 1);
    }

    #[test]
    fn every_keyboard_state_change_of_a_display_is_one_debug_line_and_no_change_logs_nothing() {
        crate::widgets::test_support::log_capture::Capture::global();
        let mut display = display(8, 8);
        let id = display.id();
        let changes = |id| {
            lines_of_display(id)
                .into_iter()
                .filter(|line| line.contains("remote display keyboard state"))
                .count()
        };

        display.update(focus(&display, true, true, Modifiers::default()));
        assert_eq!(changes(id), 1);
        display.update(focus(&display, true, true, Modifiers::default()));
        assert_eq!(changes(id), 1, "nothing changed");
        display.set_window_active(false);
        assert_eq!(changes(id), 2);
    }

    #[test]
    fn releasing_the_keyboard_lets_go_of_held_keys_and_claims_are_recognised() {
        let mut display = display(8, 8);
        let none = Modifiers::default();
        let claim = focus(&display, true, true, none);
        assert!(claim.claims_keyboard());
        assert!(!focus(&display, false, true, none).claims_keyboard());
        assert!(!key(&display, Scancode::ALT_LEFT, true).claims_keyboard());
        display.update(claim);
        display.update(key(&display, Scancode::CONTROL_LEFT, true));

        let released_all = display.release_keyboard();

        assert_eq!(
            released_all,
            Some(Event::Input(vec![released(Scancode::CONTROL_LEFT)]))
        );
        assert!(!display.has_keyboard());
        assert_eq!(display.release_keyboard(), None, "only once");
    }

    #[test]
    fn a_suspended_display_sends_nothing_and_resuming_leaves_the_keyboard_to_a_click() {
        let mut display = display(8, 8);
        let none = Modifiers::default();
        display.update(focus(&display, true, true, none));
        display.update(key(&display, Scancode::CONTROL_LEFT, true));

        let released_all = display.set_suspended(true);
        assert_eq!(
            released_all,
            Some(Event::Input(vec![released(Scancode::CONTROL_LEFT)])),
            "what the remote side holds is let go once"
        );
        assert_eq!(display.set_suspended(true), None, "only once");
        assert!(!display.has_keyboard());

        assert_eq!(
            display.update(key(&display, Scancode::SHIFT_LEFT, true)),
            None
        );
        let moved = display.input_message(LocalInput::PointerMoved { x: 1, y: 1 });
        assert_eq!(display.update(moved), None);
        let click = display.update(focus(&display, true, true, none));
        assert_eq!(click, None);
        assert!(
            !display.has_keyboard(),
            "a click does not take the keyboard"
        );

        assert_eq!(display.set_suspended(false), None);
        assert!(!display.has_keyboard(), "the keyboard is not given back");
        display.update(focus(&display, true, true, none));
        assert!(display.has_keyboard(), "a click after the dialog does");
        assert!(matches!(
            display.update(key(&display, Scancode::SHIFT_LEFT, true)),
            Some(Event::Input(_))
        ));
    }

    /// The message the widget publishes for `event` with the pointer at `at`, over 8x8 bounds.
    fn published(display: &RemoteDisplay, event: iced::Event, at: Point) -> Option<Message> {
        use iced::widget::shader::Program;

        let bounds = Rectangle::new(Point::ORIGIN, Size::new(8.0, 8.0));
        RemoteDisplayWidget { display }
            .update(
                &mut WidgetState::default(),
                &event,
                bounds,
                mouse::Cursor::Available(at),
            )?
            .into_inner()
            .0
    }

    fn left_press() -> iced::Event {
        iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
    }

    /// The window loses focus while the display is held, then the display is back in the tree
    /// only after the window regained focus (the widget never saw `Focused`): the stuck state.
    fn display_that_missed_its_window_focus_return() -> RemoteDisplay {
        let mut display = display(8, 8);
        display.update(focus(&display, true, true, Modifiers::default()));
        let lost = published(
            &display,
            iced::Event::Window(window::Event::Unfocused),
            Point::new(4.0, 4.0),
        )
        .expect("the widget reports the focus loss");
        display.update(lost);
        assert!(!display.has_keyboard());
        display
    }

    #[test]
    fn a_click_after_a_missed_window_focus_return_takes_the_keyboard() {
        let mut display = display_that_missed_its_window_focus_return();

        let click = published(&display, left_press(), Point::new(4.0, 4.0)).expect("a message");
        let sent = display.update(click);

        assert!(display.has_keyboard());
        let Some(Event::Input(events)) = sent else {
            panic!("the click is still sent, got {sent:?}");
        };
        assert!(events.iter().any(|event| matches!(
            event,
            RemoteInputEvent::PointerButton {
                button: transitus_display::PointerButton::Left,
                pressed: true,
                ..
            }
        )));
    }

    #[test]
    fn a_click_into_a_captured_display_only_clicks() {
        let mut display = display(8, 8);
        display.update(focus(&display, true, true, Modifiers::default()));

        let click = published(&display, left_press(), Point::new(4.0, 4.0)).expect("a message");

        assert!(!click.claims_keyboard(), "no focus change, just the button");
        assert!(matches!(display.update(click), Some(Event::Input(_))));
        assert!(display.has_keyboard());
    }

    #[test]
    fn a_click_into_a_suspended_display_through_the_widget_leaves_it_without_the_keyboard() {
        let mut display = display(8, 8);
        display.set_suspended(true);

        let click = published(&display, left_press(), Point::new(4.0, 4.0)).expect("a message");

        assert_eq!(display.update(click), None);
        assert!(!display.has_keyboard());
    }

    #[test]
    fn the_claim_chord_message_restores_the_window_half_and_the_plain_claim_keeps_it() {
        let mut display = display_that_missed_its_window_focus_return();

        display.update(display.claim_message(Modifiers::default()));
        assert!(
            !display.has_keyboard(),
            "the connect time claim may run in the background"
        );

        display.update(display.chord_claim_message(Modifiers::default()));
        assert!(display.has_keyboard());
    }

    /// A key press as the widget sees it while the display holds the keyboard.
    fn press(
        key: keyboard::Key,
        physical: Code,
        modifiers: keyboard::Modifiers,
        repeat: bool,
    ) -> keyboard::Event {
        keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: keyboard::key::Physical::Code(physical),
            location: keyboard::Location::Standard,
            modifiers,
            text: None,
            repeat,
        }
    }

    fn character(text: &str) -> keyboard::Key {
        keyboard::Key::Character(text.into())
    }

    /// What the widget makes of `event`: the input it sends, or `None` when it keeps the key.
    fn sent(display: &RemoteDisplay, event: &keyboard::Event) -> Option<LocalInput> {
        let widget = RemoteDisplayWidget { display };
        match widget.key_kind(event)? {
            Kind::Input(input) => Some(input),
            other => panic!("not an input: {other:?}"),
        }
    }

    /// For displays: a chord the app acts on (it is also listened for by a subscription
    /// that sees the same event) is not typed into the remote desktop, whichever family it
    /// belongs to, and neither is its repeat. Every other key is sent.
    #[test]
    fn a_captured_display_keeps_the_apps_reserved_chords_to_itself() {
        use keyboard::Modifiers as Mods;
        use keyboard::key::Named;

        let display = display(8, 8);
        let ctrl_shift = Mods::CTRL | Mods::SHIFT;
        let mut chords: Vec<(keyboard::Key, Code, Mods)> = [
            ("t", Code::KeyT),
            ("w", Code::KeyW),
            ("e", Code::KeyE),
            ("o", Code::KeyO),
            ("x", Code::KeyX),
            ("p", Code::KeyP),
            ("b", Code::KeyB),
            ("a", Code::KeyA),
            ("r", Code::KeyR),
            ("d", Code::KeyD),
            ("f", Code::KeyF),
            // The chord that takes the keyboard and gives it back.
            ("k", Code::KeyK),
        ]
        .into_iter()
        .map(|(c, code)| (character(c), code, ctrl_shift))
        .collect();
        chords.extend([
            (keyboard::Key::Named(Named::Tab), Code::Tab, Mods::CTRL),
            (keyboard::Key::Named(Named::Tab), Code::Tab, ctrl_shift),
            (keyboard::Key::Named(Named::F6), Code::F6, Mods::empty()),
            (keyboard::Key::Named(Named::F6), Code::F6, Mods::SHIFT),
            (
                keyboard::Key::Named(Named::ArrowLeft),
                Code::ArrowLeft,
                Mods::ALT | Mods::SHIFT,
            ),
            (
                keyboard::Key::Named(Named::ArrowDown),
                Code::ArrowDown,
                Mods::CTRL | Mods::ALT,
            ),
            (
                keyboard::Key::Named(Named::ArrowRight),
                Code::ArrowRight,
                Mods::CTRL | Mods::ALT | Mods::SHIFT,
            ),
        ]);
        for (key, code, modifiers) in chords {
            for repeat in [false, true] {
                assert_eq!(
                    sent(&display, &press(key.clone(), code, modifiers, repeat)),
                    None,
                    "{key:?} with {modifiers:?} (repeat: {repeat}) must stay in the app"
                );
            }
        }

        // Keys the app does not reserve are typed into the remote desktop, Ctrl+C and the
        // terminal's copy chord included (a display has no selection to copy).
        for (key, code, modifiers) in [
            (character("t"), Code::KeyT, Mods::empty()),
            (character("t"), Code::KeyT, Mods::CTRL),
            (character("c"), Code::KeyC, Mods::CTRL),
            (character("c"), Code::KeyC, ctrl_shift),
            // Once the tile name chord, now the remote side's.
            (character("l"), Code::KeyL, ctrl_shift),
            (keyboard::Key::Named(Named::Tab), Code::Tab, Mods::empty()),
            (
                keyboard::Key::Named(Named::Escape),
                Code::Escape,
                Mods::empty(),
            ),
            (keyboard::Key::Named(Named::F5), Code::F5, Mods::empty()),
        ] {
            let sent = sent(&display, &press(key.clone(), code, modifiers, false));
            assert!(
                matches!(
                    sent,
                    Some(LocalInput::KeyPressed {
                        scancode: Some(_),
                        ..
                    })
                ),
                "{key:?} with {modifiers:?} is sent, got {sent:?}"
            );
        }
    }

    /// Linux reports AltGr as the physical Right Alt with the logical key AltGraph; only the
    /// logical key tells it from a plain Right Alt.
    #[test]
    fn the_altgraph_logical_key_is_flagged_and_a_plain_right_alt_is_not() {
        use keyboard::key::Named;

        let display = display(8, 8);
        let flag = |key: keyboard::Key| match sent(
            &display,
            &press(key, Code::AltRight, keyboard::Modifiers::empty(), false),
        ) {
            Some(LocalInput::KeyPressed {
                scancode, altgraph, ..
            }) => {
                assert_eq!(scancode, Some(Scancode::ALT_RIGHT));
                altgraph
            }
            other => panic!("not a key press: {other:?}"),
        };
        assert!(flag(keyboard::Key::Named(Named::AltGraph)));
        assert!(!flag(keyboard::Key::Named(Named::Alt)));
    }

    /// Releases and modifier changes always reach the remote side, so the key of a dropped
    /// chord (or a key pressed before the chord's modifiers) never stays held there.
    #[test]
    fn releases_and_modifier_changes_are_always_sent_and_the_fullscreen_chord_is_kept() {
        let display = display(8, 8);
        let release = keyboard::Event::KeyReleased {
            key: character("t"),
            modified_key: character("t"),
            physical_key: keyboard::key::Physical::Code(Code::KeyT),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::CTRL | keyboard::Modifiers::SHIFT,
        };
        assert!(matches!(
            sent(&display, &release),
            Some(LocalInput::KeyReleased { scancode: Some(_) })
        ));
        assert!(matches!(
            sent(
                &display,
                &keyboard::Event::ModifiersChanged(keyboard::Modifiers::SHIFT)
            ),
            Some(LocalInput::Modifiers(m)) if m.shift && !m.control
        ));

        let fullscreen = press(
            keyboard::Key::Named(keyboard::key::Named::Enter),
            Code::Enter,
            keyboard::Modifiers::CTRL | keyboard::Modifiers::ALT,
            false,
        );
        assert!(matches!(
            RemoteDisplayWidget { display: &display }.key_kind(&fullscreen),
            Some(Kind::ToggleFullscreen)
        ));
    }

    /// A display without a workspace around it (a per-monitor window) has nobody to act on
    /// the chords, so it sends them.
    #[test]
    fn a_display_that_passes_app_chords_sends_them() {
        let mut display = display(8, 8);
        let chord = press(
            character("t"),
            Code::KeyT,
            keyboard::Modifiers::CTRL | keyboard::Modifiers::SHIFT,
            false,
        );
        assert_eq!(sent(&display, &chord), None);
        display.pass_app_chords();
        assert!(matches!(
            sent(&display, &chord),
            Some(LocalInput::KeyPressed { .. })
        ));
    }

    /// The claim is the click's focus change without the click: it gives the keyboard,
    /// re-syncs the modifiers it is given, sends nothing before it, and a release lets go of
    /// whatever the remote side then holds.
    #[test]
    fn a_claim_gives_the_keyboard_resyncs_modifiers_and_sends_nothing_before_it() {
        let mut display = display(8, 8);
        let shift = Modifiers {
            shift: true,
            ..Modifiers::default()
        };
        // No keys reach the remote side before the claim.
        assert_eq!(
            display.update(key(&display, Scancode::ALT_LEFT, true)),
            None
        );
        assert!(!display.has_keyboard());

        let claim = display.claim_message(shift);
        assert!(
            claim.claims_keyboard(),
            "the host takes it from everything else"
        );
        assert_eq!(
            display.update(claim),
            Some(Event::Input(vec![RemoteInputEvent::Key(KeyEvent::new(
                Some(Scancode::SHIFT_LEFT),
                None,
                true
            ))])),
            "the held modifiers are pressed on the remote side"
        );
        assert!(display.has_keyboard());

        display.update(key(&display, Scancode::CONTROL_LEFT, true));
        assert_eq!(
            display.release_keyboard(),
            Some(Event::Input(vec![
                released(Scancode::CONTROL_LEFT),
                released(Scancode::SHIFT_LEFT)
            ])),
            "everything held remotely is let go"
        );
        assert!(!display.has_keyboard());
    }

    /// The chord's own modifiers (Ctrl+Shift) stay local: a claim with none sends nothing, and
    /// the first modifier report afterwards re-syncs what is still held.
    #[test]
    fn a_claim_without_modifiers_sends_nothing_and_the_next_report_resyncs() {
        let mut display = display(8, 8);
        assert_eq!(
            display.update(display.claim_message(Modifiers::default())),
            None
        );
        assert!(display.has_keyboard());
        assert_eq!(
            display.update(
                display.message(Kind::Input(LocalInput::Modifiers(Modifiers {
                    shift: true,
                    ..Modifiers::default()
                })))
            ),
            Some(Event::Input(vec![RemoteInputEvent::Key(KeyEvent::new(
                Some(Scancode::SHIFT_LEFT),
                None,
                true
            ))]))
        );
    }

    #[test]
    fn a_click_that_focuses_also_clicks() {
        let mut display = display(8, 8);
        display.update(display.message(Kind::Input(LocalInput::PointerMoved { x: 3, y: 4 })));
        let click = display.message(Kind::Focus {
            focused: true,
            window_active: true,
            modifiers: Modifiers::default(),
            then: Some(LocalInput::Button {
                button: transitus_display::PointerButton::Left,
                pressed: true,
            }),
            pointer: None,
        });
        assert_eq!(
            display.update(click),
            Some(Event::Input(vec![
                RemoteInputEvent::PointerMove { x: 3, y: 4 },
                RemoteInputEvent::PointerButton {
                    button: transitus_display::PointerButton::Left,
                    pressed: true,
                    x: 3,
                    y: 4
                }
            ]))
        );
    }

    #[test]
    fn hovering_a_display_that_does_not_hold_the_keyboard_sends_nothing() {
        let mut display = display(8, 8);
        let moved = display.message(Kind::Input(LocalInput::PointerMoved { x: 3, y: 4 }));
        assert_eq!(display.update(moved), None);
        let wheel = display.message(Kind::Input(LocalInput::Wheel(
            transitus_display::WheelDelta::Lines { x: 0.0, y: 1.0 },
        )));
        assert_eq!(display.update(wheel), None);
    }

    /// Hover steps over the 8x8 image: step `n` is at remote pixel (1 + n % 6, 2).
    fn hover_point(step: u8) -> Point {
        Point::new(1.5 + f32::from(step % 6), 2.5)
    }

    /// Runs `moves` pointer moves over the image through the widget: how many messages it
    /// published (each one an app update, a rebuild of every window's view and a redraw of
    /// every window) and how many redraws it asked for without a message.
    fn hover(display: &RemoteDisplay, moves: u8) -> (usize, usize) {
        use iced::widget::shader::Program;

        let bounds = Rectangle::new(Point::ORIGIN, Size::new(8.0, 8.0));
        let widget = RemoteDisplayWidget { display };
        let mut state = WidgetState::default();
        let (mut published, mut redraws) = (0, 0);
        for step in 0..moves {
            let at = hover_point(step);
            let moved = iced::Event::Mouse(mouse::Event::CursorMoved { position: at });
            let action = widget.update(&mut state, &moved, bounds, mouse::Cursor::Available(at));
            match action.map(shader::Action::into_inner) {
                Some((Some(_), ..)) => published += 1,
                Some((None, window::RedrawRequest::NextFrame, _)) => redraws += 1,
                _ => {}
            }
        }
        (published, redraws)
    }

    #[test]
    fn pointer_moves_over_a_display_without_the_keyboard_only_redraw_it() {
        let unfocused = display(8, 8);
        assert_eq!(hover(&unfocused, 60), (0, 60), "no app update per move");

        let mut inactive_window = display(8, 8);
        inactive_window.update(focus(&inactive_window, true, false, Modifiers::default()));
        assert_eq!(
            hover(&inactive_window, 60),
            (0, 60),
            "another window has focus"
        );

        let mut captured = display(8, 8);
        captured.update(focus(&captured, true, true, Modifiers::default()));
        assert_eq!(
            hover(&captured, 60),
            (60, 0),
            "every move goes to the remote side"
        );
    }

    #[test]
    fn a_claim_after_unsent_moves_puts_the_remote_pointer_under_the_local_one() {
        let mut display = display(8, 8);
        hover(&display, 5);

        assert_eq!(
            display.update(display.claim_message(Modifiers::default())),
            Some(Event::Input(vec![RemoteInputEvent::PointerMove {
                x: 5,
                y: 2
            }]))
        );
        // Nothing left over for the next focus change.
        display.release_keyboard();
        assert_eq!(
            display.update(display.claim_message(Modifiers::default())),
            Some(Event::Input(vec![RemoteInputEvent::PointerMove {
                x: 5,
                y: 2
            }])),
            "the mapper keeps the position it was given"
        );
    }

    #[test]
    fn a_window_focus_return_puts_the_remote_pointer_where_the_pointer_is() {
        let mut display = display_that_missed_its_window_focus_return();
        hover(&display, 3);
        let back = published(
            &display,
            iced::Event::Window(window::Event::Focused),
            Point::new(6.5, 6.5),
        )
        .expect("the widget reports the return");

        assert_eq!(
            display.update(back),
            Some(Event::Input(vec![RemoteInputEvent::PointerMove {
                x: 6,
                y: 6
            }]))
        );
        assert!(display.has_keyboard());
    }

    #[test]
    fn a_focusing_click_lands_where_it_was_made_even_after_later_unsent_moves() {
        let mut display = display(8, 8);
        hover(&display, 4);
        let click = published(&display, left_press(), Point::new(3.5, 4.5)).expect("a message");
        // Moves the widget handled before the app applied the click.
        hover(&display, 2);

        let left = transitus_display::PointerButton::Left;
        assert_eq!(
            display.update(click),
            Some(Event::Input(vec![
                RemoteInputEvent::PointerMove { x: 3, y: 4 },
                RemoteInputEvent::PointerButton {
                    button: left,
                    pressed: true,
                    x: 3,
                    y: 4
                }
            ]))
        );
        assert_eq!(
            hover(&display, 1),
            (1, 0),
            "the display holds the keyboard now"
        );
    }

    #[test]
    fn sync_asks_for_the_physical_size_once_per_change() {
        let mut display = display(8, 8);
        let sync = |display: &RemoteDisplay, scale| {
            display.message(Kind::Sync {
                scale,
                size: Size::new(400.0, 300.0),
            })
        };
        let request = display.update(sync(&display, 1.5));
        assert_eq!(
            request,
            Some(Event::Resize(DisplayRequest {
                width: 600,
                height: 450,
                scale: 1.5
            }))
        );
        assert_eq!(display.update(sync(&display, 1.5)), None);
        assert!(display.update(sync(&display, 2.0)).is_some());
    }

    #[test]
    fn sync_below_the_minimum_or_non_finite_asks_for_nothing() {
        let mut display = display(8, 8);
        let sync = |display: &RemoteDisplay, width, height| {
            display.message(Kind::Sync {
                scale: 1.0,
                size: Size::new(width, height),
            })
        };
        for (width, height) in [
            (0.0, 0.0),
            (1.0, 1.0),
            (63.0, 400.0),
            (400.0, 63.0),
            (f32::NAN, 300.0),
            (400.0, f32::INFINITY),
        ] {
            let message = sync(&display, width, height);
            assert_eq!(display.update(message), None, "{width}x{height}");
        }
        let real = sync(&display, 400.0, 300.0);
        assert_eq!(
            display.update(real),
            Some(Event::Resize(DisplayRequest {
                width: 400,
                height: 300,
                scale: 1.0
            })),
            "the rejected sizes were not remembered"
        );
    }

    #[test]
    fn messages_for_other_displays_are_ignored() {
        let mut a = display(8, 8);
        let b = display(8, 8);
        assert_eq!(a.update(b.message(Kind::ToggleFullscreen)), None);
        assert_eq!(
            a.update(a.message(Kind::ToggleFullscreen)),
            Some(Event::ToggleFullscreen)
        );
    }

    /// Widget-level check of the FreeRDP #9687 pattern: on a 1.5x window with the remote
    /// drawn 1:1, the primitive's pointer layer is sized by the display scale (1.0).
    #[test]
    fn pointer_layer_uses_the_display_scale_not_the_window_scale() {
        let mut display = display(400, 300);
        display.set_scale_mode(ScaleMode::Actual);
        display.set_cursor(CursorImage::new(32, 32, (0, 0), vec![255; 32 * 32 * 4]).expect("ok"));
        let primitive = display.primitive(Some(Point::new(10.0, 10.0)));
        let layer = primitive.cursor.expect("pointer over the widget");
        let bounds = Rectangle::new(Point::ORIGIN, Size::new(400.0, 300.0));
        let scale = 1.5;
        let area = Area::new(bounds, scale);
        let placement = Placement::new(primitive.mode, area.size, (400, 300), scale, 1.0);
        let quad = layer
            .image
            .quad(area.point(layer.pointer, scale), &placement)
            .expect("visible");
        assert_eq!((quad.scale, quad.width, quad.height), (1.0, 32.0, 32.0));
    }

    /// Renders through the real wgpu pipeline into an offscreen texture the way iced does
    /// (viewport = bounds times scale at a fractional position) and checks that the image is
    /// pixel-exact at 1:1, that a later dirty rectangle reaches the texture, and that the
    /// pointer shape covers exactly its bitmap size in physical pixels on a 1.5x window.
    ///
    /// Needs a wgpu adapter (WARP or llvmpipe is fine); run with
    /// `cargo test -p transitus-app -- --ignored gpu_render`.
    #[test]
    #[ignore = "needs a GPU adapter"]
    fn gpu_render_remote_display_is_pixel_exact_with_display_scaled_cursor() {
        use iced::wgpu;
        use iced::widget::shader::{Pipeline as _, Primitive as _, Viewport};
        use transitus_display::Rect;

        const W: u32 = 256;
        const H: u32 = 192;
        let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
        let Ok(adapter) =
            block_on(instance.request_adapter(&wgpu::RequestAdapterOptions::default()))
        else {
            eprintln!("no wgpu adapter available; skipped");
            return;
        };
        eprintln!("adapter: {:?}", adapter.get_info());
        let (device, queue) =
            block_on(adapter.request_device(&wgpu::DeviceDescriptor::default())).expect("device");
        let format = wgpu::TextureFormat::Rgba8Unorm;
        let mut pipeline = pipeline::Pipeline::new(&device, &queue, format);

        // A 60x40 remote with a distinct color per pixel.
        let (fw, fh) = (60_u32, 40_u32);
        let color = |x: u32, y: u32| [(x * 4) as u8, (y * 6) as u8, 200, 255];
        let mut display = display(fw, fh);
        display.set_scale_mode(ScaleMode::Actual);
        {
            let mut fb = display.framebuffer().lock();
            let pixels: Vec<u8> = (0..fh)
                .flat_map(|y| (0..fw).flat_map(move |x| color(x, y)))
                .collect();
            let all = fb.bounds();
            fb.apply_update(all, &pixels).expect("fill");
        }
        let scale = 1.5_f32;
        let bounds = Rectangle::new(Point::new(3.3, 2.7), Size::new(100.0, 60.0));
        let viewport = Viewport::with_physical_size(Size::new(W, H), scale);
        let physical = bounds * scale;
        let clip = physical.snap().expect("visible");
        let area = Area::new(bounds, scale);
        let placement = Placement::new(ScaleMode::Actual, area.size, (fw, fh), scale, 1.0);
        let origin = (
            (physical.x + area.shift.0 + placement.x).round() as u32,
            (physical.y + area.shift.1 + placement.y).round() as u32,
        );

        let render = |primitive: &DisplayPrimitive, pipeline: &mut pipeline::Pipeline| {
            primitive.prepare(pipeline, &device, &queue, &bounds, &viewport);
            let target = device.create_texture(&wgpu::TextureDescriptor {
                label: None,
                size: wgpu::Extent3d {
                    width: W,
                    height: H,
                    depth_or_array_layers: 1,
                },
                mip_level_count: 1,
                sample_count: 1,
                dimension: wgpu::TextureDimension::D2,
                format,
                usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
                view_formats: &[],
            });
            let view = target.create_view(&wgpu::TextureViewDescriptor::default());
            let mut encoder =
                device.create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
            {
                let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: None,
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &view,
                        resolve_target: None,
                        depth_slice: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color {
                                r: 1.0,
                                g: 0.0,
                                b: 1.0,
                                a: 1.0,
                            }),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    depth_stencil_attachment: None,
                    timestamp_writes: None,
                    occlusion_query_set: None,
                });
                // What iced does before `Primitive::draw`.
                pass.set_viewport(
                    physical.x,
                    physical.y,
                    physical.width,
                    physical.height,
                    0.0,
                    1.0,
                );
                pass.set_scissor_rect(clip.x, clip.y, clip.width, clip.height);
                assert!(primitive.draw(pipeline, &mut pass));
            }
            let readback = device.create_buffer(&wgpu::BufferDescriptor {
                label: None,
                size: u64::from(W * H * 4),
                usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
            encoder.copy_texture_to_buffer(
                wgpu::TexelCopyTextureInfo {
                    texture: &target,
                    mip_level: 0,
                    origin: wgpu::Origin3d::ZERO,
                    aspect: wgpu::TextureAspect::All,
                },
                wgpu::TexelCopyBufferInfo {
                    buffer: &readback,
                    layout: wgpu::TexelCopyBufferLayout {
                        offset: 0,
                        bytes_per_row: Some(W * 4),
                        rows_per_image: Some(H),
                    },
                },
                wgpu::Extent3d {
                    width: W,
                    height: H,
                    depth_or_array_layers: 1,
                },
            );
            queue.submit([encoder.finish()]);
            readback
                .slice(..)
                .map_async(wgpu::MapMode::Read, |result| result.expect("map"));
            device
                .poll(wgpu::PollType::wait_indefinitely())
                .expect("poll");
            let pixels = readback.slice(..).get_mapped_range().to_vec();
            move |x: u32, y: u32| {
                let i = ((y * W + x) * 4) as usize;
                [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
            }
        };

        // 1:1 on a 1.5x window: every remote pixel lands on exactly one target pixel.
        let at = render(&display.primitive(None), &mut pipeline);
        assert_eq!(at(0, 0), [255, 0, 255, 255], "outside the widget untouched");
        for y in 0..fh {
            for x in 0..fw {
                assert_eq!(
                    at(origin.0 + x, origin.1 + y),
                    color(x, y),
                    "pixel ({x},{y})"
                );
            }
        }

        // A dirty rectangle reaches the texture; the rest is unchanged.
        let dirty = Rect::new(10, 5, 3, 2);
        display
            .framebuffer()
            .lock()
            .apply_update(dirty, &[9; 3 * 2 * 4])
            .expect("update");
        let at = render(&display.primitive(None), &mut pipeline);
        assert_eq!(at(origin.0 + 11, origin.1 + 6), [9, 9, 9, 255]);
        assert_eq!(at(origin.0 + 13, origin.1 + 6), color(13, 6));
        assert!(!display.framebuffer().lock().is_dirty(), "uploaded once");

        // An opaque green 8x6 pointer shape: exactly 48 green pixels (8x6 at the display's
        // 1.0), not 12x9 = 108 (the window's 1.5).
        let green = [0, 255, 0, 255];
        display.set_cursor(CursorImage::new(8, 6, (0, 0), green.repeat(48)).expect("shape"));
        // Over the image (it starts at logical ~(29, 17) inside the widget).
        let pointer = Point::new(40.0, 25.0);
        let at = render(&display.primitive(Some(pointer)), &mut pipeline);
        let mut count = 0;
        for y in 0..H {
            for x in 0..W {
                count += usize::from(at(x, y) == green);
            }
        }
        assert_eq!(count, 48);
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        loop {
            if let std::task::Poll::Ready(value) = future.as_mut().poll(&mut context) {
                return value;
            }
            std::thread::yield_now();
        }
    }
}
