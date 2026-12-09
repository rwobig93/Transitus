use std::time::{Duration, Instant};

use super::super::clipboard::{ClipboardKind, PromptId, PromptKey, PromptKeys, PromptOutcome};
use super::super::ime::{ImeEvent, ImeKind, ImeTrace, TraceKind};
use super::super::{Kind, Message, Terminal};
use super::*;
use iced::advanced::clipboard::{self as iced_clipboard, Clipboard};
use iced::advanced::input_method::{InputMethod, Purpose};
use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, operation, tree};
use iced::advanced::{Shell, overlay};
use iced::keyboard;
use iced::keyboard::key::Named;
use iced::{Element, Length, Point, Rectangle, Size, Vector, mouse, window};

/// Per-widget input state kept in iced's widget tree.
#[derive(Debug, Default)]
struct LayerState {
    held: Option<MouseButton>,
    last_cell: Option<PointerCell>,
    clicks: ClickTracker,
    wheel: WheelAccumulator,
    side_wheel: WheelAccumulator,
    zoom_wheel: WheelAccumulator,
    /// When the next autoscroll tick is due while a selection drag is held past an edge.
    next_autoscroll: Option<Instant>,
    modifiers: keyboard::Modifiers,
    /// Mirror of the terminal's focus for iced's focus operations.
    focused: bool,
    /// A focus change requested by an iced operation, published on the next event.
    focus_request: Option<bool>,
    /// The IME is composing (key presses belong to it until it commits).
    composing: bool,
    next_paste_tick: Option<Instant>,
    /// Keyboard answers to the prompt on screen (see `clipboard`).
    prompt_keys: PromptKeys,
}

impl operation::Focusable for LayerState {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focus_request = Some(true);
    }

    fn unfocus(&mut self) {
        self.focus_request = Some(false);
    }
}

/// Paste chunks go out at most this often.
const PASTE_TICK: Duration = Duration::from_millis(8);

impl Message {
    /// Whether this message carries what the user typed for the remote side: encoded keys, an
    /// IME event or a paste. A host that has taken the keyboard away (a modal dialog)
    /// drops these instead of handing them to the terminal. A paste already running keeps
    /// going (its chunks are not typed input).
    pub fn carries_user_input(&self) -> bool {
        matches!(self.kind, Kind::Input(_) | Kind::Ime(_) | Kind::Paste(_))
    }
}

/// What one pointer event is resolved against: the layer's bounds, the cursor, the terminal's
/// cell geometry and the modifiers held.
struct MouseContext {
    bounds: Rectangle,
    cursor: mouse::Cursor,
    geometry: CellGeometry,
    mods: Mods,
}

impl MouseContext {
    /// The cell under the cursor in layer coordinates, clamped to the grid when `clamp`.
    fn cell_at(&self, clamp: bool) -> Option<PointerCell> {
        let point = self.cursor.position()?;
        let local = Point::new(point.x - self.bounds.x, point.y - self.bounds.y);
        self.geometry.pointer_cell(local, clamp)
    }
}

/// Wraps a terminal's view and turns iced input into terminal messages. See the module docs.
pub struct InputLayer<'a> {
    terminal: &'a Terminal,
    content: Element<'a, Message>,
}

impl<'a> InputLayer<'a> {
    pub fn new(terminal: &'a Terminal, content: impl Into<Element<'a, Message>>) -> Self {
        Self {
            terminal,
            content: content.into(),
        }
    }

    fn publish(&self, shell: &mut Shell<'_, Message>, kind: Kind) {
        shell.publish(Message {
            id: self.terminal.id,
            kind,
        });
    }

    /// Records `kind` in the IME trace when it is on.
    fn trace(&self, kind: TraceKind) {
        ImeTrace::trace(self.terminal.id.0, kind);
    }

    fn on_key(
        &self,
        state: &mut LayerState,
        event: &keyboard::Event,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        if let keyboard::Event::ModifiersChanged(modifiers) = event {
            state.modifiers = *modifiers;
            return;
        }
        if let keyboard::Event::KeyPressed { key, modifiers, .. } = event
            && ImeTrace::is_dump_key(key, *modifiers)
            && ImeTrace::global().is_some()
        {
            ImeTrace::dump_global();
            shell.capture_event();
            return;
        }
        let terminal = self.terminal;
        if !terminal.prompts.is_empty() {
            // Escape declines, an armed Ctrl+Shift+Enter accepts on release (see `clipboard`);
            // no other key reaches the prompt or the host while it is open.
            match prompt_key_event(&mut state.prompt_keys, event, Instant::now()) {
                PromptOutcome::Ignored => {}
                PromptOutcome::Captured => shell.capture_event(),
                PromptOutcome::Answer(accept) => {
                    self.publish(shell, Kind::Prompt(accept));
                    shell.capture_event();
                }
            }
            return;
        }
        if !matches!(event, keyboard::Event::KeyPressed { .. }) || state.composing {
            return;
        }
        // Ctrl+0 returns a zoomed terminal to its configured size, unless the setting leaves the
        // key to the host.
        if terminal.zoom_reset_shortcut() && is_zoom_reset(event) {
            self.publish(shell, Kind::ZoomReset);
            shell.capture_event();
            return;
        }
        // The Menu key is not a key the host ever receives (it has no encoding), so it opens
        // the context menu; Shift+F10 is sent to the host as F10 and stays the host's.
        if let keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::ContextMenu),
            modifiers,
            repeat: false,
            ..
        } = event
            && modifiers.is_empty()
        {
            self.publish(shell, Kind::MenuOpenAtCursor);
            shell.capture_event();
            return;
        }
        let ctx = KeyContext {
            alt_screen: terminal.parser.grid().is_alt(),
            pasting: terminal.paste.is_some(),
            keys: &terminal.input_config.key_map,
        };
        let modes = KeyModes::from_modes(terminal.parser.modes());
        let Some(action) = event_action(event, modes, ctx) else {
            return;
        };
        let kind = match action {
            KeyAction::Send(bytes) => Kind::Input(bytes),
            KeyAction::Copy => Kind::Copy,
            // Reading the clipboard here, in the key handler, is the user gesture.
            KeyAction::Paste => match clipboard.read(iced_clipboard::Kind::Standard) {
                Some(text) => Kind::Paste(text),
                None => return shell.capture_event(),
            },
            KeyAction::ScrollPage(pages) => Kind::ScrollPage(pages),
            KeyAction::CancelPaste => Kind::CancelPaste,
            KeyAction::Swallow => return shell.capture_event(),
            KeyAction::Ignore => return,
        };
        self.publish(shell, kind);
        shell.capture_event();
    }

    fn on_mouse(
        &self,
        state: &mut LayerState,
        event: &mouse::Event,
        ctx: &MouseContext,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        match event {
            mouse::Event::ButtonPressed(button) => {
                self.on_press(state, *button, ctx, clipboard, shell);
            }
            mouse::Event::ButtonReleased(button) => self.on_release(state, *button, ctx, shell),
            mouse::Event::CursorMoved { .. } => self.on_move(state, ctx, shell),
            mouse::Event::WheelScrolled { delta } => self.on_wheel(state, *delta, ctx, shell),
            _ => {}
        }
    }

    fn on_press(
        &self,
        state: &mut LayerState,
        button: mouse::Button,
        ctx: &MouseContext,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let terminal = self.terminal;
        let mods = ctx.mods;
        if ctx.cursor.position_over(ctx.bounds).is_none() {
            if terminal.focused {
                self.publish(shell, Kind::Focus(false));
            }
            return;
        }
        if !terminal.focused {
            self.publish(shell, Kind::Focus(true));
        }
        let Some(button) = pointer_button(button) else {
            return;
        };
        if button == MouseButton::Right && !terminal.mouse_reporting(mods) {
            // Not the host's press: left uncaptured, the context menu around this
            // layer opens on it.
            return;
        }
        let Some(cell) = ctx.cell_at(true) else {
            return;
        };
        if button == MouseButton::Middle && !terminal.mouse_reporting(mods) {
            // Middle click pastes the primary selection (X11/Wayland; iced returns
            // nothing on Windows and macOS).
            if let Some(text) = clipboard.read(iced_clipboard::Kind::Primary) {
                self.publish(shell, Kind::Paste(text));
            }
            shell.capture_event();
            return;
        }
        let clicks = if button == MouseButton::Left {
            state.clicks.press(Instant::now(), cell.row, cell.col)
        } else {
            1
        };
        state.held = Some(button);
        state.last_cell = Some(cell);
        self.publish(
            shell,
            Kind::Pointer(PointerInput {
                action: MouseAction::Press(button),
                clicks,
                cell,
                mods,
            }),
        );
        shell.capture_event();
    }

    fn on_release(
        &self,
        state: &mut LayerState,
        button: mouse::Button,
        ctx: &MouseContext,
        shell: &mut Shell<'_, Message>,
    ) {
        let Some(button) = pointer_button(button) else {
            return;
        };
        if state.held != Some(button) {
            return;
        }
        state.held = None;
        let Some(cell) = ctx.cell_at(true).or(state.last_cell) else {
            return;
        };
        self.publish(
            shell,
            Kind::Pointer(PointerInput {
                action: MouseAction::Release(button),
                clicks: 1,
                cell,
                mods: ctx.mods,
            }),
        );
        shell.capture_event();
    }

    fn on_move(&self, state: &mut LayerState, ctx: &MouseContext, shell: &mut Shell<'_, Message>) {
        let dragging = state.held.is_some();
        if self.selecting(state)
            && ctx
                .cursor
                .position()
                .is_some_and(|p| !ctx.bounds.contains(p))
        {
            // Past an edge the pointer may rest; the redraws drive the autoscroll.
            shell.request_redraw();
        }
        if !dragging && !self.terminal.wants_hover_motion(ctx.mods) {
            return;
        }
        let Some(cell) = ctx.cell_at(dragging) else {
            return;
        };
        if state.last_cell == Some(cell) {
            return;
        }
        state.last_cell = Some(cell);
        self.publish(
            shell,
            Kind::Pointer(PointerInput {
                action: MouseAction::Motion(state.held),
                clicks: 1,
                cell,
                mods: ctx.mods,
            }),
        );
    }

    fn on_wheel(
        &self,
        state: &mut LayerState,
        delta: mouse::ScrollDelta,
        ctx: &MouseContext,
        shell: &mut Shell<'_, Message>,
    ) {
        let mods = ctx.mods;
        let geometry = ctx.geometry;
        let Some(cell) = ctx
            .cursor
            .position_over(ctx.bounds)
            .and_then(|_| ctx.cell_at(false))
        else {
            return;
        };
        let (side, vertical) = match delta {
            mouse::ScrollDelta::Lines { x, y } => (WheelDelta::Lines(x), WheelDelta::Lines(y)),
            mouse::ScrollDelta::Pixels { x, y } => (WheelDelta::Pixels(x), WheelDelta::Pixels(y)),
        };
        let scale = geometry.scale.max(f32::EPSILON);
        if mods.ctrl && !mods.shift && !mods.alt {
            let steps = state
                .zoom_wheel
                .notches(vertical, geometry.cell_height / scale);
            if steps != 0 {
                self.publish(shell, Kind::Zoom { steps });
            }
            shell.capture_event();
            return;
        }
        let rows = state.wheel.rows(vertical, geometry.cell_height / scale);
        if rows != 0 {
            self.publish(shell, Kind::Wheel { rows, cell, mods });
        }
        let columns = state.side_wheel.rows(side, geometry.cell_width / scale);
        if columns != 0 {
            self.publish(
                shell,
                Kind::SideWheel {
                    columns,
                    cell,
                    mods,
                },
            );
        }
        shell.capture_event();
    }

    /// Keeps the prompt's keyboard rules on the prompt on screen: the arming delay runs from
    /// the first frame drawn while the terminal and its window have focus and restarts while
    /// they do not (see `clipboard`).
    fn track_prompt(
        &self,
        state: &mut LayerState,
        event: &iced::Event,
        shell: &mut Shell<'_, Message>,
    ) {
        let terminal = self.terminal;
        let keys = &mut state.prompt_keys;
        keys.follow(terminal.prompts.serial().map(|serial| PromptId {
            terminal: terminal.id.0,
            serial,
        }));
        if !terminal.has_focus() {
            keys.restart();
        } else if let iced::Event::Window(window::Event::RedrawRequested(now)) = event {
            keys.shown(*now);
        } else if keys.needs_frame() {
            // Start the delay with the next frame rather than the next unrelated redraw.
            shell.request_redraw();
        }
    }

    /// Asks for the IME in the redraw stamped `now`, at the cursor area in window coordinates.
    fn request_ime(&self, now: Instant, bounds: Rectangle, shell: &mut Shell<'_, Message>) {
        let terminal = self.terminal;
        // iced keeps the first request of a frame, so an unfocused terminal (a panel or a modal
        // dialog has the keyboard) must not ask, or it would hold the IME for the session.
        if !(terminal.focused && terminal.window_focused && terminal.prompts.is_empty()) {
            self.trace(TraceKind::Release);
            return;
        }
        if !terminal.ime_redraw(now) {
            // Resetting the platform IME after a focus move (see `ime`): asking for
            // nothing in this redraw makes iced turn the IME off, the next redraw turns it on.
            self.trace(TraceKind::ResetSkip);
            shell.request_redraw();
            return;
        }
        let area = terminal
            .cursor_rect()
            .unwrap_or_else(|| Rectangle::new(Point::ORIGIN, Size::new(1.0, 1.0)))
            + Vector::new(bounds.x, bounds.y);
        self.trace(TraceKind::Request(area));
        shell.request_input_method(&InputMethod::<&str>::Enabled {
            cursor: area,
            purpose: Purpose::Terminal,
            // Drawn by the terminal itself, on the spot (see `ime`).
            preedit: None,
        });
    }

    /// Whether the left button is held on a local selection (not a report to the host).
    fn selecting(&self, state: &LayerState) -> bool {
        state.held == Some(MouseButton::Left) && self.terminal.gesture.is_some()
    }

    /// Rows to scroll and the clamped edge cell while a selection drag is held past the top or
    /// bottom edge (positive rows are toward newer lines).
    fn autoscroll_step(
        &self,
        state: &LayerState,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<(i32, PointerCell)> {
        if !self.selecting(state) {
            return None;
        }
        let geometry = self.terminal.geometry()?;
        let point = cursor.position()?;
        let distance = if point.y < bounds.y {
            point.y - bounds.y
        } else {
            (point.y - (bounds.y + bounds.height)).max(0.0)
        };
        let cell_height = geometry.cell_height / geometry.scale.max(f32::EPSILON);
        let rows = autoscroll_rows(distance, cell_height);
        let local = Point::new(point.x - bounds.x, point.y - bounds.y);
        let cell = geometry.pointer_cell(local, true)?;
        (rows != 0).then_some((rows, cell))
    }

    fn on_redraw(
        &self,
        state: &mut LayerState,
        now: Instant,
        bounds: Rectangle,
        cursor: mouse::Cursor,
        shell: &mut Shell<'_, Message>,
    ) {
        self.request_ime(now, bounds, shell);
        match self.autoscroll_step(state, bounds, cursor) {
            Some((rows, cell)) => {
                let due = *state.next_autoscroll.get_or_insert(now);
                if now >= due {
                    state.next_autoscroll = Some(now + AUTOSCROLL_TICK);
                    self.publish(shell, Kind::Autoscroll { rows, cell });
                    shell.request_redraw_at(window::RedrawRequest::At(now + AUTOSCROLL_TICK));
                } else {
                    shell.request_redraw_at(window::RedrawRequest::At(due));
                }
            }
            None => state.next_autoscroll = None,
        }
        // A paste paused behind a modal neither ticks nor asks for frames; closing the modal
        // is a message, after which iced redraws and the tick starts again.
        if self.terminal.paste.is_some() && !self.terminal.paste_paused() {
            let due = *state.next_paste_tick.get_or_insert(now);
            if now >= due {
                state.next_paste_tick = Some(now + PASTE_TICK);
                self.publish(shell, Kind::PasteTick);
            } else {
                shell.request_redraw_at(window::RedrawRequest::At(due));
            }
        } else {
            state.next_paste_tick = None;
        }
    }
}

/// The prompt key of a logical key: Escape, or Enter (main or keypad) marked as the accept
/// chord when exactly Ctrl and Shift are held (AltGr reports Ctrl+Alt, so it never counts).
pub(super) fn prompt_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<PromptKey> {
    match key {
        keyboard::Key::Named(Named::Escape) => Some(PromptKey::Escape),
        keyboard::Key::Named(Named::Enter) => Some(PromptKey::Enter {
            chord: modifiers.control()
                && modifiers.shift()
                && !modifiers.alt()
                && !modifiers.logo(),
        }),
        _ => None,
    }
}

/// Feeds a key event that arrived at `now`, while a prompt is open, to its keyboard rules.
fn prompt_key_event(keys: &mut PromptKeys, event: &keyboard::Event, now: Instant) -> PromptOutcome {
    match event {
        keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat,
            ..
        } => prompt_key(key, *modifiers).map_or(PromptOutcome::Ignored, |key| {
            keys.pressed(key, *repeat, now)
        }),
        keyboard::Event::KeyReleased { key, modifiers, .. } => {
            prompt_key(key, *modifiers).map_or(PromptOutcome::Ignored, |key| keys.released(key))
        }
        _ => PromptOutcome::Ignored,
    }
}

fn pointer_button(button: mouse::Button) -> Option<MouseButton> {
    match button {
        mouse::Button::Left => Some(MouseButton::Left),
        mouse::Button::Middle => Some(MouseButton::Middle),
        mouse::Button::Right => Some(MouseButton::Right),
        _ => None,
    }
}

fn clipboard_kind(kind: ClipboardKind) -> iced_clipboard::Kind {
    match kind {
        ClipboardKind::Standard => iced_clipboard::Kind::Standard,
        ClipboardKind::Primary => iced_clipboard::Kind::Primary,
    }
}

impl Widget<Message, iced::Theme, iced::Renderer> for InputLayer<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<LayerState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(LayerState {
            focused: self.terminal.focused,
            ..LayerState::default()
        })
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let child = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits);
        layout::Node::with_children(child.size(), vec![child])
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        if let Some(child) = layout.children().next() {
            self.content.as_widget().draw(
                &tree.children[0],
                renderer,
                theme,
                style,
                child,
                cursor,
                viewport,
            );
        }
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        let state = tree.state.downcast_mut::<LayerState>();
        state.focused = self.terminal.focused;
        // A locked terminal takes no focus, so Tab moves on to what lies over it (the card of
        // the script holding the tab) instead of stopping at a terminal that drops it.
        if !self.terminal.input_locked {
            operation.focusable(None, layout.bounds(), state);
        }
        let Some(child) = layout.children().next() else {
            return;
        };
        operation.traverse(&mut |operation| {
            self.content
                .as_widget_mut()
                .operate(&mut tree.children[0], child, renderer, operation);
        });
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &iced::Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        // Writes the terminal queued (copy, selection, confirmed or allowed OSC 52).
        for write in self.terminal.take_clipboard_writes() {
            clipboard.write(clipboard_kind(write.kind), write.text);
        }
        // Paste chosen in the context menu: the clipboard is read here, as for the paste key.
        if self.terminal.take_paste_request()
            && let Some(text) = clipboard.read(iced_clipboard::Kind::Standard)
        {
            self.publish(shell, Kind::Paste(text));
        }
        if let Some(child) = layout.children().next() {
            self.content.as_widget_mut().update(
                &mut tree.children[0],
                event,
                child,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            );
        }
        let state = tree.state.downcast_mut::<LayerState>();
        state.focused = self.terminal.focused;
        if !self.terminal.focused || self.terminal.ime_resetting() {
            // A composition ends with the terminal's focus; otherwise keys would stay
            // swallowed when it comes back, or in another terminal reusing this tree slot.
            state.composing = false;
        }
        if let Some(focus) = state.focus_request.take()
            && focus != self.terminal.focused
        {
            self.publish(shell, Kind::Focus(focus));
        }
        self.track_prompt(state, event, shell);
        if shell.is_event_captured() {
            return;
        }
        let bounds = layout.bounds();
        match event {
            iced::Event::Keyboard(event) if self.terminal.focused => {
                self.on_key(state, event, clipboard, shell);
            }
            iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = *modifiers;
            }
            iced::Event::InputMethod(event)
                if self.terminal.focused && self.terminal.ime_resetting() =>
            {
                // The tail of a composition abandoned in another terminal (a platform may
                // commit it when the IME turns off): discarded, never typed here.
                self.trace(TraceKind::Ime {
                    event: ImeKind::of(event),
                    dropped: true,
                });
                shell.capture_event();
            }
            iced::Event::InputMethod(event) if self.terminal.focused => {
                self.trace(TraceKind::Ime {
                    event: ImeKind::of(event),
                    dropped: false,
                });
                let ime = match event {
                    iced::advanced::input_method::Event::Opened => return,
                    iced::advanced::input_method::Event::Preedit(text, caret) => {
                        state.composing = !text.is_empty();
                        ImeEvent::Preedit(text.clone(), caret.clone())
                    }
                    iced::advanced::input_method::Event::Commit(text) => {
                        state.composing = false;
                        ImeEvent::Commit(text.clone())
                    }
                    iced::advanced::input_method::Event::Closed => {
                        state.composing = false;
                        ImeEvent::Closed
                    }
                };
                self.publish(shell, Kind::Ime(ime));
                shell.capture_event();
            }
            iced::Event::Mouse(event) if self.terminal.prompts.is_empty() => {
                if let Some(geometry) = self.terminal.geometry() {
                    let ctx = MouseContext {
                        bounds,
                        cursor,
                        geometry,
                        mods: Mods::from_iced(state.modifiers),
                    };
                    self.on_mouse(state, event, &ctx, clipboard, shell);
                }
            }
            iced::Event::Window(window::Event::Focused) => {
                if self.terminal.focused {
                    self.trace(TraceKind::WindowFocused);
                }
                self.publish(shell, Kind::WindowFocus(true));
            }
            iced::Event::Window(window::Event::Unfocused) => {
                if self.terminal.focused {
                    self.trace(TraceKind::WindowUnfocused);
                }
                state.held = None;
                state.composing = false;
                state.prompt_keys.restart();
                self.publish(shell, Kind::WindowFocus(false));
            }
            iced::Event::Window(window::Event::RedrawRequested(now)) => {
                self.on_redraw(state, *now, bounds, cursor, shell);
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        let Some(child) = layout.children().next() else {
            return mouse::Interaction::None;
        };
        let inner = self.content.as_widget().mouse_interaction(
            &tree.children[0],
            child,
            cursor,
            viewport,
            renderer,
        );
        let state = tree.state.downcast_ref::<LayerState>();
        let reporting = self
            .terminal
            .mouse_reporting(Mods::from_iced(state.modifiers));
        if reporting && inner == mouse::Interaction::Text && cursor.is_over(layout.bounds()) {
            // The application owns the mouse: show the arrow, as xterm does.
            mouse::Interaction::Idle
        } else {
            inner
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, iced::Theme, iced::Renderer>> {
        let child = layout.children().next()?;
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            child,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a> From<InputLayer<'a>> for Element<'a, Message> {
    fn from(layer: InputLayer<'a>) -> Self {
        Element::new(layer)
    }
}
