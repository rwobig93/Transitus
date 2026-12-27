//! The GPU terminal widget: [`Terminal`] (one session's terminal state and render cache) and
//! [`TerminalWidget`] (the iced `shader::Program` that draws it).
//!
//! # Using it (input, tiling, sessions)
//!
//! - Own one [`Terminal`] per terminal session; dropping it frees everything, including its
//!   GPU buffers and atlas texture at the end of the next frame (see `cell_pipeline`).
//! - Feed remote output with [`Terminal::feed`] and then drain the remaining `TermEvent`s
//!   (bell, title) with [`Terminal::drain_events`]: `feed` handles OSC 52 clipboard events
//!   itself (see `clipboard`) and drops clipboard reads. Any mutable parser access counts as a
//!   change and is rendered on the next frame; nothing else triggers a rebuild ("render only on
//!   change").
//! - User input (keys, IME commits, mouse reports, pastes, focus reports) goes to the
//!   [`InputSink`] set with [`Terminal::set_input_sink`] (the transport's write side);
//!   other senders (broadcast) use [`Terminal::send_input`] or [`Terminal::paste`].
//! - Render with [`Terminal::view`], and route every [`Message`] back to the terminal whose
//!   [`Message::id`] matches via [`Terminal::update`]. The widget reports its own size, scale
//!   factor, theme and all input through these messages; [`Event::Resized`] tells the host to
//!   resize the remote PTY.
//! - Selection is the grid's (`parser_mut().grid_mut().set_selection(..)`), made with the
//!   mouse by `input`; focus is [`Terminal::set_focused`] (the widget also sets it on clicks);
//!   scrolling back is [`Terminal::scroll_display`] (not on the alternate screen; the view stays
//!   anchored to its history row while output arrives and snaps back on input).
//!
//! # Input
//!
//! [`Terminal::view`] wraps the shader in `input::InputLayer`, which turns iced events into
//! messages: keys and mouse encoded per the host's modes (`input`), IME preedit and commit
//! (`ime`), copy and paste (`clipboard`). A context menu (`menu`) wraps the layer: a right press
//! opens it unless the host tracks the mouse (then Shift+right press does), and so does the Menu
//! key. Confirmations (OSC 52 writes the policy wants confirmed, OSC 8 links) and the progress
//! of a large paste are drawn over the terminal and answered through the same messages. A
//! multi-line paste is held as the pending paste instead ([`Terminal::pending_paste`]): the app
//! reviews it in a popup over the window and answers with [`Terminal::resolve_paste`]. A
//! scrollbar in the reserved right gutter (`scrollbar`) shows where the view sits in the history
//! and scrolls it by drag or by a click on the track, without touching selection or mouse
//! reports.
//!
//! While a script's run holds the tab ([`Terminal::set_input_locked`]) nothing the user does
//! reaches the host: keys, IME, pastes (the gesture, the menu, a middle click), mouse and wheel
//! reports, the wheel's cursor keys and focus reports are dropped, and the context menu does not
//! open. Locking stops a paste in flight (its end marker still goes out) and drops the input
//! typed behind it and the paste waiting for review. Selecting, copying, scrolling back and the
//! terminal's own confirmations keep working; the pointer selects even where the host tracks
//! the mouse. [`Terminal::send_input`] and [`Terminal::paste`] called by code are not affected,
//! and neither are the script's own writes, which reach the session without the terminal.
//!
//! # Frame flow
//!
//! `update` (messages) mutates the terminal and bumps a generation counter. `draw` (called by
//! iced only when a redraw was requested) rebuilds the cell instances lazily, only when the
//! generation moved, diffing per row ([`frame`]). `prepare` uploads only what changed
//! ([`cell_pipeline::SyncState`]). Cursor blink redraws on a timer and re-uploads only the
//! overlay; blinking text (cells with the blink attribute) shares that rhythm and re-uploads
//! only the uniforms. A static screen with a steady cursor and no visible blinking text
//! requests no redraws at all. The cursor of a disconnected session ([`Terminal::set_session_ended`])
//! is the hollow, steady one of an unfocused terminal.
//!
//! # Scale factor
//!
//! iced reports the scale factor only to the renderer, so `prepare` records the one it drew
//! with and the widget's next redraw event compares it with the terminal's; on a mismatch
//! (first frame, monitor change, `Rescaled` event) the widget publishes a sync message, and
//! the terminal re-measures its cells and resets its atlas for the new scale.

mod cell_pipeline;
mod clipboard;
#[cfg(any(test, debug_assertions))]
mod demo;
mod frame;
mod glyph_atlas;
mod ime;
mod input;
mod menu;
mod overlay;
mod scrollbar;
pub use transitus_term::stored_rules as rules;

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iced::widget::shader::{self, Shader};
use iced::widget::{Stack, container, space, text};
use iced::{Element, Length, Point, Rectangle, Size, mouse, window};
use transitus_core::settings::MouseSettings;
use transitus_core::sync::MutexExt;
use transitus_term::csi::{CursorShape, CursorStyle, MouseTracking};
use transitus_term::gate::{self, SecurityGate, Verdict};
use transitus_term::grid::{Grid, clamp_dims};
use transitus_term::highlight::{
    DEFAULT_FRAME_BUDGET, FrameBudget, HighlightEngine, ProfileSelection,
};
use transitus_term::osc::{ColorSlot, Hyperlink, Rgb};
use transitus_term::parser::{MAX_PENDING_EVENTS, TermEvent, TermParser};
use transitus_term::reflow::REFLOW_STEP_ROWS;
use transitus_term::reply::{NullReply, ReplyChannel};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};
use transitus_term::security_gate::SharedEscapePolicy;
use transitus_term::selection::Selection;

use crate::render_health::RenderHealth;
use crate::strings;
use crate::style;
use crate::widgets::context_menu::context_menu;
use crate::widgets::shader_placeholder;
use cell_pipeline::{PackedOverlay, TerminalPrimitive};
use clipboard::{
    ClipboardKind, PasteJob, PasteRefusal, PendingWrite, Prompt, Prompts, osc52_kinds,
};
pub use clipboard::{
    PREVIEW_LINES, PreparedPaste, count_invisible, is_invisible, preview, remove_invisible,
};
use frame::{BoldOptions, FrameBuilder, FrameInputs, SharedFrame, rgba, underlay_color};
use glyph_atlas::{ATLAS_INITIAL_SIZE, ATLAS_MAX_SIZE, AtlasFull, CellMetrics, GlyphAtlas};
pub use glyph_atlas::{Fonts, TerminalFont};
use ime::{ImeEvent, ImeReset, ImeState, ImeTrace, PreeditGlyph, PreeditOverlay, TraceKind};
use input::{
    CellGeometry, Gesture, HistoryPoint, InputLayer, Key, KeyInput, KeyModes, Mods, MouseAction,
    MouseButton, MouseReport, NamedKey, NullInput, PointerCell, PointerInput, SelectMode, Span,
    SystemOpener, block_text, encode_mouse, is_openable, select_mode, span,
};
/// What the app's tests ask the terminal's key handling.
#[cfg(test)]
pub(crate) mod key_probe {
    pub(crate) use super::input::{KeyAction, KeyContext, KeyModes, event_action};
}
pub use input::{InputConfig, InputSink, KeyMap, LEGACY_WORD_DELIMITERS, LinkOpener};
use menu::{MenuFacts, TerminalMenu};
use overlay::{CursorOverlay, OverlayInputs, SelectionRange};
use scrollbar::Scrollbar;

/// Logical pixels between the widget edge and the grid.
const PADDING: f32 = 4.0;
/// Half-period of a blinking cursor.
const BLINK_INTERVAL: Duration = Duration::from_millis(530);
/// Longest a synchronized update (DECSET 2026) may hold the previous frame.
const SYNC_HOLD_LIMIT: Duration = Duration::from_millis(150);
/// Wall-clock limits on frame building. They are fields, not bare constants, so tests can take the
/// clock out of the picture (a loaded machine must not change what a test observes).
#[derive(Clone, Copy, Debug)]
struct FrameTiming {
    /// Highlighting time per frame; `None` is unlimited. Rows over budget wait for the next frame.
    highlight_budget: Option<Duration>,
    /// Longest a synchronized update may hold the previous frame.
    sync_hold: Duration,
}

impl Default for FrameTiming {
    fn default() -> Self {
        Self {
            highlight_budget: Some(DEFAULT_FRAME_BUDGET),
            sync_hold: SYNC_HOLD_LIMIT,
        }
    }
}

impl FrameTiming {
    fn highlight_budget(&self) -> FrameBudget {
        self.highlight_budget
            .map_or_else(FrameBudget::unlimited, FrameBudget::new)
    }
}

/// Redraws requested while waiting for the renderer to report its scale factor.
const SCALE_PROBES: u8 = 3;
/// Cursor a terminal starts with and the host returns to (DECSCUSR 0); a session sets the
/// blink ([`Terminal::set_default_cursor_blink`]).
const DEFAULT_CURSOR: CursorStyle = CursorStyle {
    shape: CursorShape::Block,
    blinking: false,
};
/// Input typed while a paste is being sent is held back (up to this much) until it ends.
const MAX_QUEUED_INPUT: usize = 64 * 1024;
/// Clipboard writes waiting for the widget; the oldest is dropped beyond this.
const MAX_PENDING_WRITES: usize = 16;
/// Wheel reports or alternate-scroll arrow keys sent for one wheel event, at most.
const MAX_WHEEL_REPEAT: usize = 50;
/// Focus in and out reports (DECSET 1004).
const FOCUS_IN: &[u8] = b"\x1b[I";
const FOCUS_OUT: &[u8] = b"\x1b[O";

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Identifies one terminal; messages carry it so a host with many terminals can route them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TerminalId(u64);

/// Colors from the app theme. Host overrides (OSC 10/11/12) still layer on top.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TerminalTheme {
    pub background: Rgb,
    pub foreground: Rgb,
    pub cursor: Rgb,
    /// Straight RGBA drawn over selected cells.
    pub selection: [u8; 4],
    /// The 16 ANSI colors a theme sets, as every built-in theme does; `None` keeps xterm's.
    pub ansi: Option<[Rgb; 16]>,
    /// Set by a high-contrast app theme, which wins over a terminal's color profile.
    pub high_contrast: bool,
}

impl TerminalTheme {
    /// Alpha of the selection color over the cells it covers.
    pub const SELECTION_ALPHA: u8 = 96;

    /// Derives terminal colors from the app palette (xterm's ANSI colors).
    pub fn from_palette(palette: &iced::theme::Palette) -> Self {
        let rgb = |color: iced::Color| {
            let [r, g, b, _] = color.into_rgba8();
            Rgb::new(r, g, b)
        };
        let [r, g, b, _] = palette.primary.into_rgba8();
        Self {
            background: rgb(palette.background),
            foreground: rgb(palette.text),
            cursor: rgb(palette.text),
            selection: [r, g, b, Self::SELECTION_ALPHA],
            ansi: None,
            high_contrast: false,
        }
    }
}

impl Default for TerminalTheme {
    fn default() -> Self {
        Self {
            background: Rgb::new(0, 0, 0),
            foreground: Rgb::new(229, 229, 229),
            cursor: Rgb::new(229, 229, 229),
            selection: [79, 140, 255, Self::SELECTION_ALPHA],
            ansi: None,
            high_contrast: false,
        }
    }
}

/// Something the terminal's host must act on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Event {
    /// The grid now has this size; resize the remote PTY.
    Resized { rows: usize, cols: usize },
    /// The user zoomed the text; `None` is back at the configured size.
    Zoomed(Option<f32>),
}

/// A message from a [`TerminalWidget`] to its [`Terminal`].
#[derive(Clone, Debug)]
pub struct Message {
    id: TerminalId,
    kind: Kind,
}

impl Message {
    /// The terminal this message is for.
    pub fn id(&self) -> TerminalId {
        self.id
    }

    /// Whether the user clicked into the terminal to give it keyboard focus, so the host can
    /// take focus away from wherever it was (a panel).
    pub fn is_focus_request(&self) -> bool {
        matches!(self.kind, Kind::Focus(true))
    }

    /// Whether this is the Enter key on its own (no Alt or Ctrl, not part of a paste).
    pub fn is_plain_enter(&self) -> bool {
        matches!(&self.kind, Kind::Input(bytes) if bytes == b"\r" || bytes == b"\r\n")
    }
}

#[derive(Clone)]
enum Kind {
    /// Widget-observed state the terminal must adopt.
    Sync(SyncRequest),
    /// The pointer moved onto a different hyperlink (or off all links).
    Hover(Option<Hyperlink>),
    /// Encoded key presses for the host.
    Input(Vec<u8>),
    /// Copy the selection to the clipboard.
    Copy,
    /// Text the user pasted (read by the widget in the paste gesture).
    Paste(String),
    /// Scroll the view by pages.
    ScrollPage(isize),
    /// Move the viewport top to this many rows below the oldest history row.
    ScrollTo(u64),
    /// Stop the paste in flight.
    CancelPaste,
    /// Time to send the next paste chunk.
    PasteTick,
    /// A mouse button or motion over the grid.
    Pointer(PointerInput),
    /// Whole rows of wheel movement; positive is up (back into history).
    Wheel {
        rows: i32,
        cell: PointerCell,
        mods: Mods,
    },
    /// Ctrl + wheel: whole notches of zoom; positive is larger text.
    Zoom {
        steps: i32,
    },
    /// Ctrl+0: back to the configured size.
    ZoomReset,
    /// Whole columns of horizontal wheel movement; positive is left. Only a host tracking the
    /// mouse hears it.
    SideWheel {
        columns: i32,
        cell: PointerCell,
        mods: Mods,
    },
    /// A selection drag with the pointer past the top (negative `rows`) or bottom edge:
    /// scroll that many rows (positive is toward newer lines) and extend the selection to
    /// `cell`, the clamped cell under the pointer.
    Autoscroll {
        rows: i32,
        cell: PointerCell,
    },
    Ime(ImeEvent),
    /// Keyboard focus moved to (or away from) this terminal.
    Focus(bool),
    /// The window gained or lost focus.
    WindowFocus(bool),
    /// The user answered the prompt on screen.
    Prompt(bool),
    /// A right press the host does not own: open the context menu at this point (relative to
    /// the widget).
    MenuOpen(Point),
    /// The Menu key: open the context menu at the cursor cell.
    MenuOpenAtCursor,
    /// The context menu closed.
    MenuClose,
    /// Paste was chosen in the menu: the widget reads the clipboard and sends [`Kind::Paste`].
    MenuPaste,
    /// Open link was chosen in the menu: ask the gate about the link the menu opened over.
    MenuOpenLink,
    SelectAll,
    ClearScrollback,
}

/// Payloads of user input are never printed (message debug logs must not leak keystrokes or
/// pasted secrets).
impl std::fmt::Debug for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sync(request) => f.debug_tuple("Sync").field(request).finish(),
            Self::Hover(link) => f.debug_tuple("Hover").field(link).finish(),
            Self::Input(bytes) => write!(f, "Input({} bytes)", bytes.len()),
            Self::Copy => f.write_str("Copy"),
            Self::Paste(text) => write!(f, "Paste({} bytes)", text.len()),
            Self::ScrollPage(pages) => f.debug_tuple("ScrollPage").field(pages).finish(),
            Self::ScrollTo(top) => f.debug_tuple("ScrollTo").field(top).finish(),
            Self::CancelPaste => f.write_str("CancelPaste"),
            Self::PasteTick => f.write_str("PasteTick"),
            Self::Pointer(input) => f.debug_tuple("Pointer").field(input).finish(),
            Self::Wheel { rows, .. } => f.debug_struct("Wheel").field("rows", rows).finish(),
            Self::Zoom { steps } => f.debug_struct("Zoom").field("steps", steps).finish(),
            Self::ZoomReset => f.write_str("ZoomReset"),
            Self::SideWheel { columns, .. } => f
                .debug_struct("SideWheel")
                .field("columns", columns)
                .finish(),
            Self::Autoscroll { rows, .. } => {
                f.debug_struct("Autoscroll").field("rows", rows).finish()
            }
            Self::Ime(ImeEvent::Preedit(..)) => f.write_str("Ime(Preedit)"),
            Self::Ime(ImeEvent::Commit(text)) => write!(f, "Ime(Commit({} bytes))", text.len()),
            Self::Ime(ImeEvent::Closed) => f.write_str("Ime(Closed)"),
            Self::Focus(focused) => f.debug_tuple("Focus").field(focused).finish(),
            Self::WindowFocus(focused) => f.debug_tuple("WindowFocus").field(focused).finish(),
            Self::Prompt(accept) => f.debug_tuple("Prompt").field(accept).finish(),
            Self::MenuOpen(at) => f.debug_tuple("MenuOpen").field(at).finish(),
            Self::MenuOpenAtCursor => f.write_str("MenuOpenAtCursor"),
            Self::MenuClose => f.write_str("MenuClose"),
            Self::MenuPaste => f.write_str("MenuPaste"),
            Self::MenuOpenLink => f.write_str("MenuOpenLink"),
            Self::SelectAll => f.write_str("SelectAll"),
            Self::ClearScrollback => f.write_str("ClearScrollback"),
        }
    }
}

impl Kind {
    /// Whether a terminal whose input is locked drops the message: it is the user's input for
    /// the host, or opens a way to it. Pointer and wheel input stay local there instead (see
    /// [`Terminal::mouse_reporting`]); every variant is decided here on purpose.
    fn locked_out(&self) -> bool {
        match self {
            Self::Input(_)
            | Self::Paste(_)
            | Self::MenuPaste
            | Self::MenuOpen(_)
            | Self::MenuOpenAtCursor
            | Self::Focus(true)
            | Self::Ime(ImeEvent::Preedit(..) | ImeEvent::Commit(_)) => true,
            Self::Sync(_)
            | Self::Hover(_)
            | Self::Copy
            | Self::ScrollPage(_)
            | Self::ScrollTo(_)
            | Self::CancelPaste
            | Self::PasteTick
            | Self::Pointer(_)
            | Self::Wheel { .. }
            | Self::Zoom { .. }
            | Self::ZoomReset
            | Self::SideWheel { .. }
            | Self::Autoscroll { .. }
            | Self::Ime(ImeEvent::Closed)
            | Self::Focus(false)
            | Self::WindowFocus(_)
            | Self::Prompt(_)
            | Self::MenuClose
            | Self::MenuOpenLink
            | Self::SelectAll
            | Self::ClearScrollback => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct SyncRequest {
    grid: Option<(usize, usize)>,
    scale: Option<f32>,
    theme: Option<TerminalTheme>,
    reflow: bool,
}

impl SyncRequest {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Size and history settings for a new terminal.
#[derive(Clone, Debug)]
pub struct TerminalConfig {
    pub rows: usize,
    pub cols: usize,
    pub scrollback: ScrollbackConfig,
    /// How the text is drawn.
    pub font: TerminalFont,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            rows: 24,
            cols: 80,
            scrollback: ScrollbackConfig::default(),
            font: TerminalFont::default(),
        }
    }
}

/// Render bookkeeping counters (tests and diagnostics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenderStats {
    /// Frame rebuilds (grid to instances).
    pub builds: u64,
    /// Rows whose instances changed across all builds.
    pub rows_changed: u64,
    /// Builds that found the atlas full even after eviction: each grows it, or at the maximum
    /// size resets it (a new GPU texture) and rebuilds.
    pub atlas_overflows: u64,
    /// Atlas pages reclaimed for new glyphs without a reset.
    pub atlas_evictions: u64,
    /// Glyphs dropped because one frame needed more than the largest atlas holds.
    pub glyphs_dropped: u64,
}

/// Lazily rebuilt render state (mutated from `draw`, which only has `&self`).
#[derive(Debug, Default)]
struct RenderState {
    builder: FrameBuilder,
    atlas: GlyphAtlas,
    /// Metrics the atlas and frame were built for.
    metrics: Option<CellMetrics>,
    /// Last measurement for layout queries, valid for its scale until the font changes.
    measured: Option<CellMetrics>,
    /// Generation the shared frame reflects.
    built: Option<u64>,
    /// When the current synchronized update started holding the frame.
    held_since: Option<Instant>,
    /// Another frame is needed (deferred highlighting or a held synchronized update).
    wants_redraw: bool,
    stats: RenderStats,
    /// The IME preedit's glyphs, rasterized with the frame.
    preedit: Vec<PreeditGlyph>,
}

/// Where the viewport sits in the scrollback, in rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrollMetrics {
    /// Rows of history above the live screen.
    pub history: u64,
    /// Rows the viewport shows.
    pub rows: u64,
    /// Rows between the oldest history row and the viewport top; `history` follows output.
    pub top: u64,
}

impl ScrollMetrics {
    /// The thumb inside a track `track` px long, as (offset, length) in px: the length is the
    /// share of all rows the viewport shows, never below `min_thumb` or above the track; the
    /// offset runs from 0 at the oldest row to `track - length` at the live position.
    pub fn thumb(self, track: f32, min_thumb: f32) -> (f32, f32) {
        let track = f64::from(track.max(0.0));
        let total = self.history.saturating_add(self.rows).max(1) as f64;
        let len = (track * self.rows as f64 / total).clamp(f64::from(min_thumb).min(track), track);
        let travel = track - len;
        let offset = if self.history == 0 {
            0.0
        } else {
            travel * self.top.min(self.history) as f64 / self.history as f64
        };
        (offset as f32, len as f32)
    }

    /// The `top` for a thumb whose offset is `offset` px in the same track, the inverse of
    /// [`thumb`](Self::thumb), clamped to the history.
    pub fn top_for(self, offset: f32, track: f32, min_thumb: f32) -> u64 {
        let travel = f64::from(track) - f64::from(self.thumb(track, min_thumb).1);
        if !travel.is_finite() || travel <= 0.0 {
            return 0;
        }
        let share = (f64::from(offset) / travel).clamp(0.0, 1.0);
        (share * self.history as f64).round() as u64
    }
}

/// Logical pixels at the right edge reserved for the scrollbar.
pub(crate) const SCROLLBAR_GUTTER: f32 = 10.0;

/// One terminal: parser state plus its render cache. See the module docs.
pub struct Terminal {
    id: TerminalId,
    parser: TermParser,
    highlight: RefCell<HighlightEngine>,
    fonts: Fonts,
    font: TerminalFont,
    /// The size the font has before any zoom: what Ctrl+0 returns to.
    base_size: f32,
    /// The size the user zoomed to; it replaces the font size until reset.
    zoom: Option<f32>,
    mouse: MouseSettings,
    /// Scale factor the frame is built for (updated from what the renderer reports).
    scale: f32,
    theme: Option<TerminalTheme>,
    /// The colors of this terminal's color profile; they win over the app theme.
    theme_override: Option<TerminalTheme>,
    focused: bool,
    /// The session behind the terminal is disconnected: the cursor is drawn hollow and steady
    /// while keyboard focus stays as it is.
    session_ended: bool,
    /// The cursor shown while the host has set none.
    default_cursor: CursorStyle,
    /// Blinking text (SGR 5, 6 and highlight rules) blinks; off draws it steadily.
    text_blink: bool,
    /// The operating system asks for reduced motion: blinking text is drawn steadily.
    reduced_motion: bool,
    /// Absolute history row at the top of a scrolled-back viewport; `None` follows output.
    scroll_anchor: Option<u64>,
    hovered: Option<Hyperlink>,
    /// Bumped by every change that can alter the rendered frame.
    generation: u64,
    render: RefCell<RenderState>,
    timing: FrameTiming,
    shared: Arc<Mutex<SharedFrame>>,
    /// GPU resources hold a `Weak` to this; dropping the terminal releases them.
    token: Arc<()>,
    // Input, IME and clipboard.
    sink: Box<dyn InputSink>,
    input_config: InputConfig,
    window_focused: bool,
    ime: ImeState,
    /// Lost keyboard focus mid-composition; the host hands the reset on.
    ime_abandoned: bool,
    /// The platform IME reset this terminal runs after taking focus (advanced by the widget's
    /// redraws, hence the cell).
    ime_reset: Cell<ImeReset>,
    gesture: Option<Gesture>,
    /// The grid selection the terminal made a block, with its columns.
    block: Option<(Selection, (usize, usize))>,
    paste: Option<PasteJob>,
    /// A modal dialog is open ([`Terminal::set_modal`]): the paste in flight sends nothing.
    modal: bool,
    /// A script's run holds the tab ([`Terminal::set_input_locked`]): no user input goes out.
    input_locked: bool,
    /// Input typed while a paste is being sent.
    queued_input: Vec<u8>,
    prompts: Prompts,
    /// A multi-line paste waiting for the host app's review ([`Terminal::pending_paste`]).
    paste_review: Option<PreparedPaste>,
    /// Clipboard writes for the widget to perform (it holds the clipboard).
    clipboard_out: RefCell<Vec<PendingWrite>>,
    /// The menu asked for a paste: the widget reads the clipboard on its next update.
    paste_wanted: Cell<bool>,
    menu: TerminalMenu,
    link_opener: Box<dyn LinkOpener>,
    /// Parser events for the host (everything but clipboard events).
    host_events: Vec<TermEvent>,
}

impl std::fmt::Debug for Terminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Terminal")
            .field("id", &self.id)
            .field("parser", &self.parser)
            .finish_non_exhaustive()
    }
}

impl Terminal {
    /// A terminal using the shared system font context.
    pub fn new(
        config: TerminalConfig,
        gate: Box<dyn SecurityGate>,
        reply: Box<dyn ReplyChannel>,
    ) -> Self {
        Self::with_fonts(config, gate, reply, Fonts::shared())
    }

    /// A terminal rendering with `fonts`.
    pub fn with_fonts(
        config: TerminalConfig,
        gate: Box<dyn SecurityGate>,
        reply: Box<dyn ReplyChannel>,
        fonts: Fonts,
    ) -> Self {
        let parser = TermParser::new(
            Grid::new(config.rows, config.cols),
            Scrollback::new(config.scrollback),
            gate,
            reply,
        );
        Self {
            id: TerminalId(NEXT_ID.fetch_add(1, Ordering::Relaxed)),
            parser,
            highlight: RefCell::new(HighlightEngine::new(ProfileSelection::new(None))),
            fonts,
            base_size: config.font.size,
            font: config.font,
            zoom: None,
            mouse: MouseSettings::default(),
            scale: 1.0,
            theme: None,
            theme_override: None,
            focused: true,
            session_ended: false,
            default_cursor: DEFAULT_CURSOR,
            text_blink: true,
            reduced_motion: false,
            scroll_anchor: None,
            hovered: None,
            generation: 0,
            render: RefCell::new(RenderState::default()),
            timing: FrameTiming::default(),
            shared: Arc::new(Mutex::new(SharedFrame::default())),
            token: Arc::new(()),
            sink: Box::new(NullInput),
            input_config: InputConfig::default(),
            window_focused: true,
            ime: ImeState::default(),
            ime_abandoned: false,
            ime_reset: Cell::new(ImeReset::Idle),
            gesture: None,
            block: None,
            paste: None,
            modal: false,
            input_locked: false,
            queued_input: Vec::new(),
            prompts: Prompts::default(),
            paste_review: None,
            clipboard_out: RefCell::new(Vec::new()),
            paste_wanted: Cell::new(false),
            menu: TerminalMenu::new(),
            link_opener: Box::new(SystemOpener),
            host_events: Vec::new(),
        }
    }

    /// The single terminal shown in the workspace until tabs and tiling host real
    /// sessions. It has no transport; debug builds fill it with a canned demo stream when
    /// `TRANSITUS_DEV_TERMINAL_DEMO=1` is set.
    pub fn interim(policy: SharedEscapePolicy) -> Self {
        #[cfg_attr(not(debug_assertions), allow(unused_mut))]
        let mut terminal = Self::new(
            TerminalConfig::default(),
            Box::new(policy),
            Box::new(NullReply),
        );
        #[cfg(debug_assertions)]
        if demo::enabled() {
            tracing::info!("terminal demo feed enabled ({})", demo::ENV_VAR);
            terminal.feed(&demo::stream());
        }
        terminal
    }

    pub fn id(&self) -> TerminalId {
        self.id
    }

    pub fn parser(&self) -> &TermParser {
        &self.parser
    }

    /// Mutable parser access; the frame is rebuilt on the next draw.
    pub fn parser_mut(&mut self) -> &mut TermParser {
        self.changed();
        &mut self.parser
    }

    /// The highlight engine (profile changes); the frame is rebuilt on the next draw.
    pub fn highlight_mut(&mut self) -> &mut HighlightEngine {
        self.changed();
        self.highlight.get_mut()
    }

    /// Parses all of `bytes` (in the parser's bounded chunks). Remote output goes through
    /// [`Self::feed_step`] instead, so it cannot hold the UI thread.
    pub fn feed(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            let consumed = self.parser.feed(rest);
            rest = &rest[consumed..];
        }
        self.after_feed();
    }

    /// Parses the start of `bytes` with one bounded parser call (at most
    /// `FEED_CHUNK_BYTES` and `FEED_WORK_BUDGET` of work, one frame or less) and returns the
    /// bytes consumed; the caller passes the rest on a later UI message.
    pub fn feed_step(&mut self, bytes: &[u8]) -> usize {
        let consumed = self.parser.feed(bytes);
        self.after_feed();
        consumed
    }

    fn after_feed(&mut self) {
        // The parser does not track dirty rows: rescan the visible screen for highlights.
        self.highlight.get_mut().mark_screen_dirty();
        self.changed();
        self.absorb_events();
    }

    /// Current grid size as (rows, cols).
    pub fn grid_size(&self) -> (usize, usize) {
        let grid = self.parser.grid();
        (grid.rows(), grid.cols())
    }

    /// Keyboard focus. Unfocused terminals (or terminals in an unfocused window) draw a hollow,
    /// non-blinking cursor, take no keys, and send a focus-out report when the host asked for
    /// them (DECSET 1004).
    pub fn set_focused(&mut self, focused: bool) {
        if self.focused != focused {
            let before = self.has_focus();
            self.focused = focused;
            self.focus_changed(before);
        }
    }

    /// Whether the host gave this terminal keyboard focus ([`set_focused`](Self::set_focused));
    /// the window's own focus is not part of it.
    pub fn is_focused(&self) -> bool {
        self.focused
    }

    /// Marks the session behind the terminal as disconnected (or live again after a reconnect).
    /// A disconnected terminal draws the hollow cursor of an unfocused one and does not blink it;
    /// keyboard focus, IME and focus reports are not touched.
    pub fn set_session_ended(&mut self, ended: bool) {
        if self.session_ended != ended {
            self.session_ended = ended;
            self.changed();
        }
    }

    /// Whether the session behind the terminal is disconnected
    /// ([`set_session_ended`](Self::set_session_ended)).
    #[cfg(test)]
    pub(crate) fn is_session_ended(&self) -> bool {
        self.session_ended
    }

    /// After a focus change, makes the terminal that has keyboard focus reset the platform IME
    /// when any of `terminals` lost focus mid-composition, so the abandoned composition cannot
    /// continue or commit there (see `ime`). Hosts pass every terminal of one window
    /// after each focus change. With no terminal focused nothing else is needed (no terminal
    /// asks for the IME, so iced turns it off unless a text field takes it).
    pub fn hand_over_ime<'a>(terminals: impl IntoIterator<Item = &'a mut Terminal>) {
        let mut focused = None;
        let mut abandoned = false;
        for terminal in terminals {
            abandoned |= std::mem::take(&mut terminal.ime_abandoned);
            if terminal.focused && focused.is_none() {
                focused = Some(terminal);
            }
        }
        if abandoned && let Some(terminal) = focused {
            terminal.reset_ime();
        }
    }

    /// Starts a platform IME reset: the next redraw asks for no IME and IME events are dropped
    /// until the one after it.
    fn reset_ime(&mut self) {
        if self.ime.clear() {
            self.changed();
        }
        self.ime_reset.get_mut().arm();
        ImeTrace::trace(self.id.0, TraceKind::ResetArmed);
    }

    /// Whether the widget may ask for the IME in the redraw stamped `now`; advances a reset.
    fn ime_redraw(&self, now: Instant) -> bool {
        let mut reset = self.ime_reset.get();
        let ask = reset.redraw(now);
        self.ime_reset.set(reset);
        ask
    }

    /// Whether a platform IME reset is running (IME events are the abandoned composition's).
    fn ime_resetting(&self) -> bool {
        self.ime_reset.get().is_running()
    }

    /// The message the widget sends for an uncommitted composition of `text`.
    #[cfg(test)]
    pub(crate) fn preedit_message(&self, text: &str) -> Message {
        Message {
            id: self.id,
            kind: Kind::Ime(ImeEvent::Preedit(text.to_owned(), None)),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_ime_reset_armed(&self) -> bool {
        self.ime_reset.get() == ImeReset::Armed
    }

    /// Whether a composition is shown or was given up without the platform IME having heard.
    #[cfg(test)]
    pub(crate) fn holds_composition(&self) -> bool {
        self.ime.is_composing() || self.ime_abandoned
    }

    /// Scrolls the viewport `delta` rows (negative = back into history); 0 rows back follows
    /// the output again. The alternate screen has no history to scroll.
    pub fn scroll_display(&mut self, delta: isize) {
        if self.parser.grid().is_alt() {
            return;
        }
        let sb = self.parser.scrollback();
        let live = self.parser.grid().abs_row(sb, 0);
        let top = self.top_abs();
        let target = top
            .saturating_add_signed(delta as i64)
            .clamp(sb.first_abs(), live);
        self.scroll_anchor = (target < live).then_some(target);
        if target != top {
            let rows = self.parser.grid().rows() as u64;
            let highlight = self.highlight.get_mut();
            for abs in target..target + rows {
                highlight.mark_dirty(abs);
            }
            self.changed();
        }
    }

    /// Where the viewport sits in the history, for a scrollbar; `None` on the alternate screen
    /// and while there is no history.
    pub fn scroll_metrics(&self) -> Option<ScrollMetrics> {
        let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
        let history = sb.len() as u64;
        (!grid.is_alt() && history > 0).then(|| ScrollMetrics {
            history,
            rows: grid.rows() as u64,
            top: self.top_abs() - sb.first_abs(),
        })
    }

    /// Moves the viewport top to `top` rows below the oldest history row
    /// ([`ScrollMetrics::top`]); the live position follows output again.
    pub fn scroll_to(&mut self, top: u64) {
        let target = self.parser.scrollback().first_abs().saturating_add(top);
        let delta = i128::from(target) - i128::from(self.top_abs());
        self.scroll_display(delta.clamp(isize::MIN as i128, isize::MAX as i128) as isize);
    }

    /// The hyperlink under the pointer, as stored by the parser (show `uri`, never cell text).
    pub fn hovered_link(&self) -> Option<&Hyperlink> {
        self.hovered.as_ref()
    }

    /// Render counters since creation.
    pub fn render_stats(&self) -> RenderStats {
        self.render.borrow().stats
    }

    /// Applies a widget message. Messages for another terminal are ignored.
    pub fn update(&mut self, message: Message) -> Option<Event> {
        if message.id != self.id {
            tracing::debug!(?message, "terminal message for another terminal ignored");
            return None;
        }
        if self.input_locked && message.kind.locked_out() {
            tracing::debug!(?message, "user input dropped: a script holds the tab");
            return None;
        }
        match message.kind {
            Kind::Hover(link) => {
                self.hovered = link;
                None
            }
            Kind::Sync(request) => {
                if let Some(theme) = request.theme {
                    self.apply_theme(theme);
                }
                if let Some(scale) = request.scale.filter(|s| s.is_finite() && *s > 0.0) {
                    self.scale = scale;
                    self.changed();
                }
                if request.reflow {
                    self.parser.reflow_step(REFLOW_STEP_ROWS);
                    self.changed();
                }
                let (rows, cols) = request.grid?;
                self.resize(rows, cols);
                let (rows, cols) = self.grid_size();
                Some(Event::Resized { rows, cols })
            }
            Kind::Input(bytes) => {
                self.send_input(&bytes);
                None
            }
            Kind::Copy => {
                self.copy_selection();
                None
            }
            Kind::Paste(text) => {
                self.paste(&text);
                None
            }
            Kind::ScrollPage(pages) => {
                let rows = isize::try_from(self.grid_size().0).unwrap_or(isize::MAX);
                self.scroll_display(pages.saturating_mul(rows));
                None
            }
            Kind::ScrollTo(top) => {
                self.scroll_to(top);
                None
            }
            Kind::CancelPaste => {
                self.cancel_paste();
                None
            }
            Kind::PasteTick => {
                self.pump_paste();
                None
            }
            Kind::Pointer(input) => {
                self.on_pointer(input);
                None
            }
            Kind::Wheel { rows, cell, mods } => {
                self.on_wheel(rows, cell, mods);
                None
            }
            Kind::Zoom { steps } => {
                self.zoom_by(steps);
                Some(Event::Zoomed(self.zoom))
            }
            Kind::ZoomReset => {
                self.set_zoom(None);
                Some(Event::Zoomed(None))
            }
            Kind::SideWheel {
                columns,
                cell,
                mods,
            } => {
                self.on_side_wheel(columns, cell, mods);
                None
            }
            Kind::Autoscroll { rows, cell } => {
                self.on_autoscroll(rows, cell);
                None
            }
            Kind::Ime(event) => {
                self.on_ime(event);
                None
            }
            Kind::Focus(focused) => {
                self.set_focused(focused);
                None
            }
            Kind::WindowFocus(focused) => {
                if self.window_focused != focused {
                    let before = self.has_focus();
                    self.window_focused = focused;
                    self.focus_changed(before);
                }
                None
            }
            Kind::Prompt(accept) => {
                self.answer_prompt(accept);
                None
            }
            Kind::MenuOpen(at) => {
                self.open_menu_at(at);
                None
            }
            Kind::MenuOpenAtCursor => {
                self.open_menu_at_cursor();
                None
            }
            Kind::MenuClose => {
                self.menu.close();
                None
            }
            Kind::MenuPaste => {
                self.paste_wanted.set(true);
                None
            }
            Kind::MenuOpenLink => {
                if let Some((abs, col)) = self.menu.link() {
                    self.activate_link(abs, col);
                }
                None
            }
            Kind::SelectAll => {
                self.select_all();
                None
            }
            Kind::ClearScrollback => {
                self.clear_scrollback();
                None
            }
        }
    }

    /// Draws and sets the palette base from `theme` instead of the app theme (a color profile),
    /// or back to the app theme with `None`. Host color changes (OSC 4/10/11/12) still layer on
    /// top and a reset restores these colors. A high-contrast app theme wins over it.
    pub fn set_theme_override(&mut self, theme: Option<TerminalTheme>) {
        self.theme_override = theme;
        if let Some(theme) = theme {
            self.apply_theme(theme);
        }
    }

    /// The colors drawn for the app theme `app`.
    pub fn effective_theme(&self, app: TerminalTheme) -> TerminalTheme {
        match self.theme_override {
            Some(profile) if !app.high_contrast => profile,
            _ => app,
        }
    }

    /// The widget, with the hovered link's real target shown in its bottom-left corner.
    pub fn view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        self.view_with(theme, RenderHealth::shaders_available())
    }

    /// [`Self::view`] for a renderer that can (`shaders`) or cannot draw shader primitives. The
    /// shader stays either way, so the layout and the sizes reported to the session do not change.
    fn view_with(&self, theme: TerminalTheme, shaders: bool) -> Element<'_, Message> {
        let theme = self.effective_theme(theme);
        let widget = Shader::new(TerminalWidget {
            terminal: self,
            theme,
        })
        .width(Length::Fill)
        .height(Length::Fill);
        // Always two layers, so the shader keeps its widget state when hover toggles.
        let label: Element<'_, Message> = match &self.hovered {
            Some(link) => container(
                container(
                    text(strings::terminal_link_target(&overlay::display_uri(
                        &link.uri,
                    )))
                    .size(12),
                )
                .padding([2, 6])
                .style(style::chip),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .align_left(Length::Fill)
            .align_bottom(Length::Fill)
            .padding(PADDING)
            .into(),
            None => space::horizontal().into(),
        };
        let message = |kind| Message { id: self.id, kind };
        // Always six layers, so the shader keeps its widget state as the others toggle.
        let progress: Element<'_, Message> = match &self.paste {
            Some(job) => clipboard::paste_banner(job, self.modal, message(Kind::CancelPaste)),
            None => space::horizontal().into(),
        };
        let prompt: Element<'_, Message> = match self.prompts.current() {
            Some(prompt) => clipboard::prompt_view(prompt, self.prompts.len() - 1, move |a| {
                message(Kind::Prompt(a))
            }),
            None => space::horizontal().into(),
        };
        let layers = Stack::new()
            .push(widget)
            .push(label)
            .push(Scrollbar::new(self.id, self.scroll_metrics(), &theme))
            .push(progress)
            .push(prompt)
            .push(shader_placeholder::layer(shaders))
            .width(Length::Fill)
            .height(Length::Fill);
        let layer: Element<'_, Message> = InputLayer::new(self, layers).into();
        let facts = MenuFacts {
            selection: self.parser.grid().selection().is_some(),
            scrollback: !self.parser.scrollback().is_empty(),
        };
        context_menu(layer, self.menu.entries(self.id, facts), self.menu.state())
            .on_open(move |at| message(Kind::MenuOpen(at)))
            .on_close(message(Kind::MenuClose))
            .into()
    }

    fn changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    fn apply_theme(&mut self, theme: TerminalTheme) {
        let palette = self.parser.palette_mut();
        palette.set_base(ColorSlot::Background, theme.background);
        palette.set_base(ColorSlot::Foreground, theme.foreground);
        palette.set_base(ColorSlot::Cursor, theme.cursor);
        // The ANSI colors are touched only when a theme sets them or one did before (then the
        // xterm defaults come back); other themes leave the palette, and host OSC 4 edits, alone.
        if theme.ansi.is_some() || self.theme.is_some_and(|previous| previous.ansi.is_some()) {
            let xterm = transitus_term::osc::Palette::default();
            for n in 0u8..16 {
                let color = theme.ansi.map_or_else(
                    || xterm.get(ColorSlot::Indexed(n)),
                    |ansi| ansi[usize::from(n)],
                );
                palette.set_base(ColorSlot::Indexed(n), color);
            }
        }
        self.theme = Some(theme);
        self.changed();
    }

    /// Draws the text with `font`. A changed family, size, line height or letter spacing gives
    /// the cells another size: the atlas is rebuilt on the next frame and the grid refits on
    /// the next layout, which reflows the scrollback.
    ///
    /// The size of `font` is the configured one; a zoom the user made stays in force over it.
    pub fn set_font(&mut self, mut font: TerminalFont) {
        self.base_size = font.size;
        if let Some(zoom) = self.zoom {
            font.size = zoom;
        }
        self.apply_font(font);
    }

    /// The font the text is drawn with, the zoom included.
    pub fn font(&self) -> &TerminalFont {
        &self.font
    }

    fn apply_font(&mut self, font: TerminalFont) {
        if self.font == font {
            return;
        }
        self.font = font;
        self.render.get_mut().measured = None;
        self.changed();
    }

    /// The limits and step of the zoom and whether Ctrl+0 resets it.
    pub fn set_mouse_settings(&mut self, mouse: &MouseSettings) {
        self.mouse = mouse.clamped();
    }

    /// Whether Ctrl+0 resets the zoom instead of reaching the host.
    pub fn zoom_reset_shortcut(&self) -> bool {
        self.mouse.zoom_reset_shortcut
    }

    /// The size the user zoomed this terminal to; `None` while it draws the configured size.
    pub fn zoom(&self) -> Option<f32> {
        self.zoom
    }

    /// Zooms by `steps` wheel notches (positive is larger), each one the configured percent of
    /// the current size and at least a pixel, within the configured limits.
    pub fn zoom_by(&mut self, steps: i32) {
        let mut size = self.font.size;
        for _ in 0..steps.unsigned_abs() {
            let step = self.mouse.zoom_step_px(size);
            size = if steps > 0 { size + step } else { size - step };
            size = size.clamp(self.mouse.zoom_min_px, self.mouse.zoom_max_px);
        }
        self.set_zoom(Some(size));
    }

    /// Draws at `size` until reset; `None` returns to the configured size. A size equal to the
    /// configured one is no zoom.
    pub fn set_zoom(&mut self, size: Option<f32>) {
        self.zoom = size.filter(|size| *size != self.base_size);
        self.apply_font(TerminalFont {
            size: self.zoom.unwrap_or(self.base_size),
            ..self.font.clone()
        });
    }

    fn resize(&mut self, rows: usize, cols: usize) {
        self.parser.resize(rows, cols);
        // Resize/reflow renumbers absolute rows.
        self.highlight
            .get_mut()
            .invalidate_layout(self.parser.scrollback());
        self.scroll_anchor = None;
        self.hovered = None;
        // A block's columns mean nothing at another width; linear selections were reflowed.
        self.gesture = None;
        if self.block.take().is_some() {
            self.parser.grid_mut().set_selection(None);
        }
        self.changed();
    }

    fn top_abs(&self) -> u64 {
        let sb = self.parser.scrollback();
        let live = self.parser.grid().abs_row(sb, 0);
        if self.parser.grid().is_alt() {
            return live;
        }
        self.scroll_anchor
            .map_or(live, |anchor| anchor.clamp(sb.first_abs(), live))
    }

    fn cursor_style(&self) -> CursorStyle {
        self.parser
            .modes()
            .cursor_style
            .unwrap_or(self.default_cursor)
    }

    fn cursor_blinks(&self) -> bool {
        self.has_focus()
            && !self.session_ended
            && self.parser.modes().cursor_visible
            && self.cursor_style().blinking
    }

    /// A blinking cell is on screen and nothing asks for steady text, so the text phase needs
    /// redraws. Reads the frame as it will be drawn (building it when it is stale), so the
    /// first frame with blinking text already schedules its timer; with the switch off or
    /// reduced motion on the frame is not touched at all.
    fn text_blinks(&self) -> bool {
        if !self.text_blink || self.reduced_motion {
            return false;
        }
        self.ensure_frame();
        self.lock_shared().frame.has_blink
    }

    fn lock_shared(&self) -> MutexGuard<'_, SharedFrame> {
        self.shared.lock_recover()
    }

    fn observed_scale(&self) -> Option<f32> {
        self.lock_shared().observed_scale
    }

    /// Another frame is needed without a new change: deferred highlighting, a held
    /// synchronized update, or a renderer that asked for a fresh atlas.
    fn wants_redraw(&self) -> bool {
        self.render.borrow().wants_redraw || self.lock_shared().atlas.reset_requested
    }

    fn reflow_pending(&self) -> bool {
        self.parser.scrollback().is_reflow_pending()
    }

    /// Cell metrics at `scale` (cached for the last scale asked for, until the font changes).
    fn measure(&self, scale: f32) -> CellMetrics {
        let mut render = self.render.borrow_mut();
        match render.measured {
            Some(m) if m.scale == scale => m,
            _ => {
                let m = self.fonts.with(|f| f.metrics(&self.font, scale));
                render.measured = Some(m);
                m
            }
        }
    }

    /// Grid size that fits `size` (logical) at `scale`; `None` when too small to matter.
    fn fit(&self, size: Size, scale: f32) -> Option<(usize, usize)> {
        fit_grid(
            size,
            scale,
            &self.measure(scale),
            padding_px(scale),
            gutter_px(scale),
        )
    }

    /// Rebuilds the shared frame if anything changed since the last build.
    fn ensure_frame(&self) {
        let metrics = self.measure(self.scale);
        let mut render = self.render.borrow_mut();
        let render = &mut *render;
        let mut shared = self.lock_shared();

        let mut forced = false;
        if render.metrics != Some(metrics) {
            // New scale or font size: glyphs must be rasterized again at the new size.
            render.atlas.reset(ATLAS_INITIAL_SIZE);
            render.metrics = Some(metrics);
            forced = true;
        }
        if shared.atlas.reset_requested {
            let (size, _) = render.atlas.size();
            render.atlas.reset(size);
            forced = true;
        }
        if !forced && render.built == Some(self.generation) {
            return;
        }
        if !forced && render.built.is_some() && self.parser.modes().synchronized_output {
            let since = *render.held_since.get_or_insert_with(Instant::now);
            if since.elapsed() < self.timing.sync_hold {
                render.wants_redraw = true;
                return;
            }
        }
        render.held_since = None;

        let mut highlight = self.highlight.borrow_mut();
        let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
        let budget = self.timing.highlight_budget();
        let committed = highlight.apply_committed(sb, &budget);
        let dirty = highlight.apply_to_dirty(grid, sb, &budget);
        let deferred = committed.deferred + dirty.deferred > 0;

        let inputs = FrameInputs {
            parser: &self.parser,
            highlight: &highlight,
            top_abs: self.top_abs(),
            bold: BoldOptions::of(&self.font),
        };
        let preedit = self.ime.cells();
        let stats = self.fonts.with(|fonts| {
            let mut reset_at_max = false;
            loop {
                let allow_overflow = reset_at_max;
                match render.builder.build(
                    &inputs,
                    &mut render.atlas,
                    fonts,
                    &metrics,
                    &mut shared.frame,
                    allow_overflow,
                ) {
                    Ok(stats) => {
                        render.preedit =
                            ime::rasterize(&preedit, &mut render.atlas, fonts, &metrics);
                        break stats;
                    }
                    Err(AtlasFull) => {
                        render.stats.atlas_overflows += 1;
                        // At the maximum size eviction already failed: a fresh atlas packs
                        // only this frame's glyphs, and drops what still does not fit.
                        if !render.atlas.grow() {
                            render.atlas.reset(ATLAS_MAX_SIZE);
                            reset_at_max = true;
                        }
                    }
                }
            }
        });
        if stats.glyphs_dropped > 0 {
            tracing::warn!(
                dropped = stats.glyphs_dropped,
                "terminal glyph atlas is full"
            );
        }

        shared.atlas.absorb(&mut render.atlas);
        shared.metrics = Some(metrics);
        shared.padding = padding_px(metrics.scale);
        let reverse = self.parser.modes().reverse_video;
        shared.underlay = rgba(underlay_color(self.parser.palette(), reverse), 255);

        render.stats.builds += 1;
        render.stats.rows_changed += stats.rows_changed as u64;
        render.stats.glyphs_dropped += stats.glyphs_dropped as u64;
        render.stats.atlas_evictions = render.atlas.evictions();
        // Deferred highlighting needs another pass even without a new change.
        render.built = (!deferred).then_some(self.generation);
        render.wants_redraw = deferred;
    }

    /// Overlay quads for the current frame.
    fn overlay(&self, cursor_on: bool) -> PackedOverlay {
        let shared = self.lock_shared();
        let Some(metrics) = shared.metrics else {
            return PackedOverlay::default();
        };
        let frame = &shared.frame;
        let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
        let modes = self.parser.modes();
        let composing = self.ime.is_composing();

        let cursor = (cursor_on && modes.cursor_visible && !composing)
            .then(|| {
                let position = grid.cursor();
                let abs = grid.abs_row(sb, position.row);
                let row = usize::try_from(abs.checked_sub(frame.top_abs)?).ok()?;
                (row < frame.rows).then(|| CursorOverlay {
                    row,
                    col: position.col.min(frame.cols.saturating_sub(1)),
                    shape: self.cursor_style().shape,
                    focused: self.has_focus() && !self.session_ended,
                    color: rgba(self.parser.palette().get(ColorSlot::Cursor), 255),
                })
            })
            .flatten();
        let render = self.render.borrow();
        let preedit = composing
            .then(|| self.preedit_position())
            .flatten()
            .filter(|(row, _, _)| *row < frame.rows)
            .map(|(row, col, width)| {
                let fg = if modes.reverse_video {
                    ColorSlot::Background
                } else {
                    ColorSlot::Foreground
                };
                PreeditOverlay {
                    row,
                    col,
                    width,
                    glyphs: &render.preedit,
                    caret: self.ime.caret_col(),
                    fg: rgba(self.parser.palette().get(fg), 255),
                    bg: shared.underlay,
                }
            });
        let hovered_link = self.hovered.as_ref().and_then(|link| {
            let index = frame.link_table.iter().position(|known| known == link)?;
            u16::try_from(index + 1).ok()
        });
        let theme = self.theme.unwrap_or_default();
        PackedOverlay::new(&overlay::build(&OverlayInputs {
            frame,
            metrics: &metrics,
            underlay: shared.underlay,
            selection: SelectionRange::from_grid(grid, sb, self.block_cols()),
            selection_color: theme.selection,
            cursor,
            hovered_link,
            preedit,
        }))
    }

    /// The link under `point` (logical, relative to the widget).
    fn link_at(&self, point: Point) -> Option<Hyperlink> {
        let shared = self.lock_shared();
        let metrics = shared.metrics?;
        let pad = f32::from(shared.padding);
        let x = point.x * metrics.scale - pad;
        let y = point.y * metrics.scale - pad;
        if x < 0.0 || y < 0.0 {
            return None;
        }
        let col = (x / f32::from(metrics.width)) as usize;
        let row = (y / f32::from(metrics.height)) as usize;
        shared.frame.link(row, col).map(|(_, link)| link.clone())
    }

    /// The frame with the blinking text shown.
    #[cfg(test)]
    fn primitive(&self, cursor_on: bool) -> TerminalPrimitive {
        self.primitive_at(cursor_on, true)
    }

    fn primitive_at(&self, cursor_on: bool, text_on: bool) -> TerminalPrimitive {
        self.ensure_frame();
        TerminalPrimitive {
            id: self.id.0,
            token: Arc::downgrade(&self.token),
            shared: Arc::clone(&self.shared),
            overlay: self.overlay(cursor_on),
            blink_off: !text_on,
        }
    }
}

/// Input, IME and clipboard. See `input`, `ime` and `clipboard`.
impl Terminal {
    /// Where user input goes (the session's transport).
    pub fn set_input_sink(&mut self, sink: Box<dyn InputSink>) {
        self.sink = sink;
    }

    /// Replaces the link opener (tests, or a host with its own browser policy).
    pub fn set_link_opener(&mut self, opener: Box<dyn LinkOpener>) {
        self.link_opener = opener;
    }

    pub fn input_config(&self) -> InputConfig {
        self.input_config.clone()
    }

    /// Gives this terminal its input behaviour: the resolved units of its session, set again
    /// when a profile change reaches the open tab.
    pub fn set_input_config(&mut self, config: InputConfig) {
        self.input_config = config;
    }

    /// Parser events the terminal does not handle itself (bell, title changes), oldest first.
    pub fn drain_events(&mut self) -> std::vec::Drain<'_, TermEvent> {
        self.host_events.drain(..)
    }

    /// Sends user input to the host and returns the view to the live screen. While a paste is
    /// being sent the bytes wait (up to 64 KiB) until it ends, so they cannot land inside it.
    pub fn send_input(&mut self, bytes: &[u8]) {
        self.follow_output();
        self.send_to_host(bytes);
    }

    /// Starts a paste of `text` as the user's paste gesture would: sanitised, bracketed when the
    /// host asked for it, held for review first when it has a line break (see [`InputConfig`]
    /// and [`Terminal::pending_paste`]).
    pub fn paste(&mut self, text: &str) {
        match PreparedPaste::new(text, self.parser.modes().bracketed_paste) {
            Err(PasteRefusal::Empty) => {}
            Err(PasteRefusal::TooLarge { bytes }) => {
                self.push_prompt(Prompt::PasteTooLarge { bytes });
            }
            Ok(paste) if paste.is_multiline() && self.input_config.confirm_multiline_paste => {
                if self.paste_review.is_some() {
                    tracing::info!("paste ignored: another is waiting for review");
                } else {
                    self.paste_review = Some(paste);
                }
            }
            Ok(paste) => self.start_paste(paste),
        }
    }

    /// The multi-line paste waiting for the user's review: nothing is sent until
    /// [`Terminal::resolve_paste`]. The host app shows it in a popup over the window.
    pub fn pending_paste(&self) -> Option<&PreparedPaste> {
        self.paste_review.as_ref()
    }

    /// Ends the review: `None` drops the paste, `Some(text)` sends `text` (the pasted text, as
    /// edited), sanitised again like a fresh paste and wrapped for the host's bracketed-paste
    /// mode as it is now.
    pub fn resolve_paste(&mut self, text: Option<String>) {
        let reviewed = self.paste_review.take();
        let (Some(_), Some(text)) = (reviewed, text) else {
            return;
        };
        match PreparedPaste::new(&text, self.parser.modes().bracketed_paste) {
            Err(PasteRefusal::Empty) => {}
            Err(PasteRefusal::TooLarge { bytes }) => {
                self.push_prompt(Prompt::PasteTooLarge { bytes });
            }
            Ok(paste) => self.start_paste(paste),
        }
    }

    /// A modal dialog opened (`true`) or the last one closed. The paste in flight stops
    /// sending bytes behind the dialog and carries on from where it paused when it closes; a
    /// paste started meanwhile waits too. The terminal's own confirmations are not modals.
    pub fn set_modal(&mut self, modal: bool) {
        if self.modal != modal {
            self.modal = modal;
            self.changed();
            self.pump_paste();
        }
    }

    /// A script's run holds the tab (`true`) or let it go: while locked no user input reaches
    /// the host (see the module docs). Locking stops the paste in flight (the end marker of a
    /// bracketed one still goes out) and drops the input typed behind it, the paste waiting for
    /// review and an open context menu.
    pub fn set_input_locked(&mut self, locked: bool) {
        if self.input_locked == locked {
            return;
        }
        self.input_locked = locked;
        if locked {
            self.queued_input.clear();
            self.cancel_paste();
            self.resolve_paste(None);
            self.menu.close();
            self.paste_wanted.set(false);
        }
        self.changed();
    }

    /// Whether user input is locked out ([`set_input_locked`](Self::set_input_locked)).
    #[cfg(test)]
    pub fn input_locked(&self) -> bool {
        self.input_locked
    }

    /// Whether a paste is in flight but held behind a modal dialog.
    fn paste_paused(&self) -> bool {
        self.modal && self.paste.is_some()
    }

    /// (bytes sent, total) of the paste in flight.
    pub fn paste_progress(&self) -> Option<(usize, usize)> {
        self.paste.as_ref().map(PasteJob::progress)
    }

    /// Stops the paste in flight. In bracketed mode the end marker is still sent, so the host
    /// leaves paste mode; input typed meanwhile follows.
    pub fn cancel_paste(&mut self) {
        if let Some(job) = self.paste.take() {
            let tail = job.cancel();
            if !tail.is_empty() {
                self.sink.send(&tail);
            }
            self.flush_queued_input();
        }
    }

    /// The confirmation on screen, if any.
    pub fn prompt(&self) -> Option<&Prompt> {
        self.prompts.current()
    }

    /// Answers the confirmation on screen; only `true` acts on it.
    pub fn answer_prompt(&mut self, accept: bool) {
        let Some(prompt) = self.prompts.take() else {
            return;
        };
        if !accept {
            return;
        }
        match prompt {
            Prompt::ClipboardWrite { kinds, text, .. } => {
                for kind in kinds {
                    self.queue_clipboard(kind, text.clone());
                }
            }
            Prompt::OpenLink { uri } => self.open_link(&uri),
            Prompt::PasteTooLarge { .. } | Prompt::LinkRefused { .. } => {}
        }
    }

    /// Text of the selection (a block's rows joined with line breaks).
    pub fn selection_text(&self) -> Option<String> {
        let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
        if let Some(range) = SelectionRange::from_grid(grid, sb, self.block_cols())
            && range.block
        {
            let span = Span {
                start: range.start,
                end: range.end,
                block: true,
            };
            return Some(block_text(grid, sb, &span));
        }
        grid.selection_text(sb).filter(|text| !text.is_empty())
    }

    /// Copies the selection to the clipboard (on the widget's next update).
    pub fn copy_selection(&mut self) {
        if let Some(text) = self.selection_text() {
            self.queue_clipboard(ClipboardKind::Standard, text);
        }
    }

    /// Selects the whole history and screen, up to the last row with text.
    fn select_all(&mut self) {
        let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
        let live = grid.abs_row(sb, 0);
        let first = if grid.is_alt() { live } else { sb.first_abs() };
        let has_text = |abs: &u64| {
            grid.history_row(sb, *abs)
                .is_some_and(|row| !row.text().trim().is_empty())
        };
        let bottom = live + grid.rows() as u64 - 1;
        let Some(last) = (live..=bottom)
            .rev()
            .find(has_text)
            .or_else(|| live.checked_sub(1).filter(|abs| *abs >= first))
        else {
            return;
        };
        let at = |abs| HistoryPoint {
            abs,
            col: 0,
            boundary: 0,
        };
        let delimiters = &self.input_config.word_delimiters;
        let selected = span(grid, sb, SelectMode::Line, at(first), at(last), delimiters);
        self.gesture = None;
        self.set_span(selected);
    }

    /// Drops the history, keeping the screen. The view follows the output again and the
    /// selection goes, as its rows may have been history.
    pub fn clear_scrollback(&mut self) {
        self.parser.scrollback_mut().clear();
        self.drop_history_views();
    }

    /// Forgets what pointed into history rows after they were removed or renumbered.
    fn drop_history_views(&mut self) {
        self.highlight
            .get_mut()
            .invalidate_layout(self.parser.scrollback());
        self.scroll_anchor = None;
        self.hovered = None;
        self.gesture = None;
        self.block = None;
        self.parser.grid_mut().set_selection(None);
        self.changed();
    }

    /// Whether the cursor blinks while the host has set no shape of its own; a program's
    /// DECSCUSR wins while it is active.
    pub fn set_default_cursor_blink(&mut self, blinking: bool) {
        if self.default_cursor.blinking != blinking {
            self.default_cursor.blinking = blinking;
            self.changed();
        }
    }

    /// Whether blinking text (SGR 5 and 6, highlight rules that blink) blinks or stays drawn.
    pub fn set_text_blink(&mut self, blinking: bool) {
        if self.text_blink != blinking {
            self.text_blink = blinking;
            self.changed();
        }
    }

    /// The operating system asks for reduced motion: blinking text stays drawn. The cursor
    /// blink is a separate setting and is not touched.
    pub fn set_reduced_motion(&mut self, reduced: bool) {
        if self.reduced_motion != reduced {
            self.reduced_motion = reduced;
            self.changed();
        }
    }

    /// Sets the history limits. A smaller limit evicts the oldest history at once, which
    /// renumbers rows, so the view follows the output again and the selection goes.
    pub fn set_scrollback(&mut self, config: ScrollbackConfig) {
        if self.parser.scrollback().config() == config {
            return;
        }
        self.parser.scrollback_mut().set_config(config);
        self.drop_history_views();
    }

    /// Whether the cursor blinks while the host has set no shape of its own.
    #[cfg(test)]
    pub(crate) fn default_cursor_blink(&self) -> bool {
        self.default_cursor.blinking
    }

    /// Whether blinking text blinks, and whether the OS asked for it to stay steady.
    #[cfg(test)]
    pub(crate) fn text_motion(&self) -> (bool, bool) {
        (self.text_blink, self.reduced_motion)
    }

    /// Logical lines of history kept.
    #[cfg(test)]
    pub(crate) fn history_lines(&self) -> usize {
        self.parser.scrollback().line_count()
    }

    /// The history limits in force.
    #[cfg(test)]
    pub(crate) fn scrollback_config(&self) -> ScrollbackConfig {
        self.parser.scrollback().config()
    }

    /// The link at visible cell (`row`, `col`) as (absolute row, column).
    fn link_cell(&self, row: usize, col: usize) -> Option<(u64, usize)> {
        let abs = self.top_abs() + row as u64;
        self.parser.hyperlink_at(abs, col).map(|_| (abs, col))
    }

    /// Opens the context menu at `at` (relative to the widget), unless a confirmation is waiting
    /// for its answer.
    fn open_menu_at(&mut self, at: Point) {
        if !self.prompts.is_empty() {
            return;
        }
        let link = self
            .geometry()
            .and_then(|geometry| geometry.pointer_cell(at, false))
            .and_then(|cell| self.link_cell(cell.row, cell.col));
        self.menu.open_at(at, link);
    }

    /// Opens the context menu below the cursor cell.
    fn open_menu_at_cursor(&mut self) {
        if !self.prompts.is_empty() {
            return;
        }
        let Some((row, col, width)) = self.preedit_position() else {
            return;
        };
        let Some(geometry) = self.geometry() else {
            return;
        };
        let link = self.link_cell(row, col);
        self.menu
            .open_anchored(geometry.cell_rect(row, col, width), link);
    }

    /// Whether the menu asked for a paste since the last call.
    fn take_paste_request(&self) -> bool {
        self.paste_wanted.take()
    }

    /// Logical rectangle, relative to the widget, of the cursor cell (or of the preedit while
    /// composing): where the IME places its candidate window. `None` before the first frame.
    pub fn cursor_rect(&self) -> Option<Rectangle> {
        let (row, col, width) = self.preedit_position()?;
        Some(self.geometry()?.cell_rect(row, col, width))
    }

    fn has_focus(&self) -> bool {
        self.focused && self.window_focused
    }

    /// Applies a change of [`has_focus`](Self::has_focus) from `before`; returns whether it
    /// abandoned a composition. The composition is discarded, never committed (see `ime`).
    fn focus_changed(&mut self, before: bool) -> bool {
        self.changed();
        let now = self.has_focus();
        if now == before {
            return false;
        }
        let mut abandoned = false;
        if !now {
            self.gesture = None;
            abandoned = self.ime.clear();
            if !self.focused {
                // Keyboard focus moved to another terminal or a panel, in a window that keeps
                // the IME: the terminal taking focus must reset it (`hand_over_ime`), and so
                // must one taking focus from this terminal before it finished its own reset.
                // A window losing focus needs no hand-over: no terminal of it asks for the IME.
                let resetting = self.ime_reset.replace(ImeReset::Idle).is_running();
                self.ime_abandoned |= abandoned || resetting;
            }
        }
        ImeTrace::trace(
            self.id.0,
            if now {
                TraceKind::FocusIn
            } else {
                TraceKind::FocusOut { abandoned }
            },
        );
        if self.parser.modes().focus_events && !self.input_locked {
            self.send_to_host(if now { FOCUS_IN } else { FOCUS_OUT });
        }
        abandoned
    }

    /// Back to the live screen (typing, pasting and composing do this).
    fn follow_output(&mut self) {
        if self.top_abs() != self.live_abs() {
            self.scroll_display(isize::MAX);
        }
    }

    fn live_abs(&self) -> u64 {
        self.parser.grid().abs_row(self.parser.scrollback(), 0)
    }

    fn send_to_host(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.paste.is_some() {
            let room = MAX_QUEUED_INPUT.saturating_sub(self.queued_input.len());
            if bytes.len() > room {
                tracing::warn!("input typed during a paste was dropped (queue full)");
            }
            self.queued_input
                .extend_from_slice(&bytes[..bytes.len().min(room)]);
            return;
        }
        self.sink.send(bytes);
    }

    fn flush_queued_input(&mut self) {
        let queued = std::mem::take(&mut self.queued_input);
        if !queued.is_empty() {
            self.sink.send(&queued);
        }
    }

    fn start_paste(&mut self, paste: PreparedPaste) {
        if self.paste.is_some() {
            tracing::info!("paste ignored: another paste is still being sent");
            return;
        }
        self.follow_output();
        // Bracketing follows the host's mode when the bytes go out, not when the user pasted.
        let paste = paste.with_mode(self.parser.modes().bracketed_paste);
        self.paste = Some(paste.into_job());
        self.pump_paste();
    }

    /// Sends the next chunk of the paste in flight, as much as the sink has room for. Nothing
    /// goes out while a modal dialog is open.
    fn pump_paste(&mut self) {
        if self.modal {
            return;
        }
        let Some(job) = self.paste.as_mut() else {
            return;
        };
        let chunk = job.next_chunk(self.sink.room());
        if !chunk.is_empty() {
            self.sink.send(chunk);
        }
        if job.is_done() {
            self.paste = None;
            self.flush_queued_input();
        }
    }

    fn push_prompt(&mut self, prompt: Prompt) {
        if !self.prompts.push(prompt) {
            tracing::warn!("terminal confirmation dropped: too many are waiting");
        }
    }

    fn queue_clipboard(&self, kind: ClipboardKind, text: String) {
        let mut out = self.clipboard_out.borrow_mut();
        if out.len() >= MAX_PENDING_WRITES {
            out.remove(0);
        }
        out.push(PendingWrite { kind, text });
    }

    fn take_clipboard_writes(&self) -> Vec<PendingWrite> {
        std::mem::take(&mut *self.clipboard_out.borrow_mut())
    }

    /// Handles the parser's events: OSC 52 writes become clipboard writes or prompts, reads
    /// are dropped unanswered, the rest wait for [`Self::drain_events`].
    fn absorb_events(&mut self) {
        let events: Vec<TermEvent> = self.parser.drain_events().collect();
        for event in events {
            match event {
                TermEvent::ClipboardWrite { request, confirm } => {
                    self.remote_clipboard_write(request, confirm);
                }
                TermEvent::ClipboardRead { .. } => {
                    // The policy never allows this; should a custom gate, the local clipboard
                    // still is not readable by the host.
                    tracing::warn!("OSC 52 clipboard read dropped unanswered");
                }
                other => {
                    if self.host_events.len() < MAX_PENDING_EVENTS {
                        self.host_events.push(other);
                    }
                }
            }
        }
    }

    fn remote_clipboard_write(&mut self, request: gate::ClipboardWrite, confirm: bool) {
        let kinds = osc52_kinds(&request.targets);
        let text = String::from_utf8_lossy(&request.data).into_owned();
        // An empty payload (xterm: clear the selection) is ignored: the host cannot wipe the
        // user's clipboard.
        if kinds.is_empty() || text.is_empty() {
            return;
        }
        // A background tab (or one a panel, dialog or script run holds the keys from) cannot
        // replace what the user copied elsewhere, silently or behind a prompt they did not
        // cause. Window focus is not part of it: a hidden tab misses window focus events.
        if !self.focused {
            tracing::debug!("OSC 52 clipboard write dropped: the terminal is not focused");
            return;
        }
        if confirm {
            self.push_prompt(Prompt::ClipboardWrite {
                kinds,
                targets: request.targets,
                text,
            });
        } else {
            for kind in kinds {
                self.queue_clipboard(kind, text.clone());
            }
        }
    }

    /// Whether the pointer goes to the host: mouse tracking on, Shift not held (Shift keeps
    /// local selection available), the view on the live screen and the input not locked.
    fn mouse_reporting(&self, mods: Mods) -> bool {
        !self.input_locked
            && self.parser.modes().mouse_tracking != MouseTracking::Off
            && !mods.shift
            && self.top_abs() == self.live_abs()
    }

    /// Whether plain pointer motion is reported (any-event tracking, 1003).
    fn wants_hover_motion(&self, mods: Mods) -> bool {
        self.parser.modes().mouse_tracking == MouseTracking::AnyEvent && self.mouse_reporting(mods)
    }

    fn geometry(&self) -> Option<CellGeometry> {
        let shared = self.lock_shared();
        let m = shared.metrics?;
        Some(CellGeometry {
            cell_width: f32::from(m.width),
            cell_height: f32::from(m.height),
            padding: f32::from(shared.padding),
            scale: m.scale,
            rows: shared.frame.rows,
            cols: shared.frame.cols,
        })
    }

    /// Visible row, first column and width in cells of the preedit (the cursor cell when not
    /// composing). A cursor below a scrolled-back view is pinned to the bottom row.
    fn preedit_position(&self) -> Option<(usize, usize, usize)> {
        let grid = self.parser.grid();
        let (rows, cols) = (grid.rows(), grid.cols());
        let cursor = grid.cursor();
        let abs = grid.abs_row(self.parser.scrollback(), cursor.row);
        let offset = abs.checked_sub(self.top_abs())?;
        let row = usize::try_from(offset).map_or(rows - 1, |r| r.min(rows - 1));
        let width = ime::width(&self.ime.cells());
        let col = ime::fit_start(cursor.col.min(cols - 1), width, cols);
        Some((row, col, width.max(1)))
    }

    fn block_cols(&self) -> Option<(usize, usize)> {
        let (selection, cols) = self.block?;
        (self.parser.grid().selection() == Some(selection)).then_some(cols)
    }

    fn on_pointer(&mut self, input: PointerInput) {
        let abs = self.top_abs() + input.cell.row as u64;
        let owned = self.gesture.is_some()
            && matches!(
                input.action,
                MouseAction::Motion(Some(MouseButton::Left))
                    | MouseAction::Release(MouseButton::Left)
            );
        if !owned && self.gesture.is_some() {
            // Anything but the drag's own motion and release means its release was lost.
            self.end_gesture();
        }
        if !owned && self.mouse_reporting(input.mods) {
            let modes = self.parser.modes();
            let report = MouseReport {
                action: input.action,
                row: input.cell.row,
                col: input.cell.col,
                mods: input.mods,
            };
            if let Some(bytes) = encode_mouse(&report, modes.mouse_tracking, modes.mouse_encoding) {
                self.send_to_host(&bytes);
            }
            return;
        }
        let point = HistoryPoint {
            abs,
            col: input.cell.col,
            boundary: input.cell.boundary,
        };
        match input.action {
            MouseAction::Press(MouseButton::Left) => {
                let link_click = input.mods.ctrl && !input.mods.shift && input.clicks == 1;
                if link_click && self.activate_link(abs, input.cell.col) {
                    return;
                }
                let mode = select_mode(input.clicks, input.mods);
                self.gesture = Some(Gesture {
                    mode,
                    origin: point,
                });
                let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
                let delimiters = &self.input_config.word_delimiters;
                let selected = span(grid, sb, mode, point, point, delimiters);
                self.set_span(selected);
            }
            MouseAction::Motion(Some(MouseButton::Left)) => self.extend_selection(point),
            MouseAction::Release(MouseButton::Left) => self.end_gesture(),
            _ => {}
        }
    }

    /// Ends the active selection gesture, handing a selection it made to the clipboards.
    fn end_gesture(&mut self) {
        if self.gesture.take().is_some() {
            self.selection_finished();
        }
    }

    /// Drags the active selection gesture to `point`.
    fn extend_selection(&mut self, point: HistoryPoint) {
        if let Some(gesture) = self.gesture {
            let (grid, sb) = (self.parser.grid(), self.parser.scrollback());
            let delimiters = &self.input_config.word_delimiters;
            let selected = span(grid, sb, gesture.mode, gesture.origin, point, delimiters);
            self.set_span(selected);
        }
    }

    fn on_autoscroll(&mut self, rows: i32, cell: PointerCell) {
        if self.gesture.is_none() {
            return;
        }
        self.scroll_display(rows as isize);
        self.extend_selection(HistoryPoint {
            abs: self.top_abs() + cell.row as u64,
            col: cell.col,
            boundary: cell.boundary,
        });
    }

    /// Makes `span` the grid's selection (reflow-aware anchors); a block also remembers its
    /// columns.
    fn set_span(&mut self, selected: Option<Span>) {
        let (grid, sb) = self.parser.grid_and_scrollback();
        let selection = selected.and_then(|s| {
            let (from, to) = if s.block {
                ((s.start.0, 0), (s.end.0, 0))
            } else {
                (s.start, s.end)
            };
            Some(Selection::new(
                grid.anchor_at(sb, from.0, from.1)?,
                grid.anchor_at(sb, to.0, to.1)?,
            ))
        });
        grid.set_selection(selection);
        self.block = selection
            .zip(selected.filter(|s| s.block))
            .map(|(sel, s)| (sel, (s.start.1, s.end.1)));
        self.changed();
    }

    /// A drag or multi-click ended: the selection becomes the primary selection (X11/Wayland)
    /// and, with copy-on-select, the clipboard.
    fn selection_finished(&mut self) {
        let Some(text) = self.selection_text() else {
            return;
        };
        if self.input_config.copy_on_select {
            self.queue_clipboard(ClipboardKind::Standard, text.clone());
        }
        self.queue_clipboard(ClipboardKind::Primary, text);
    }

    /// Ctrl+click on an OSC 8 link: the gate decides; a confirmation shows the stored URI.
    /// Returns false when there is no link at the cell.
    fn activate_link(&mut self, abs: u64, col: usize) -> bool {
        let Some((link, verdict)) = self.parser.activate_hyperlink(abs, col) else {
            return false;
        };
        let uri = link.uri;
        match verdict {
            Verdict::Deny => {}
            _ if !is_openable(&uri) => self.push_prompt(Prompt::LinkRefused { uri }),
            Verdict::Allow => self.open_link(&uri),
            Verdict::Confirm => self.push_prompt(Prompt::OpenLink { uri }),
        }
        true
    }

    fn open_link(&mut self, uri: &str) {
        if !is_openable(uri) {
            return;
        }
        if let Err(err) = self.link_opener.open(uri) {
            tracing::warn!(%err, "the link could not be opened");
        }
    }

    fn on_wheel(&mut self, rows: i32, cell: PointerCell, mods: Mods) {
        if rows == 0 {
            return;
        }
        let up = rows > 0;
        if self.mouse_reporting(mods) {
            let button = if up {
                MouseButton::WheelUp
            } else {
                MouseButton::WheelDown
            };
            self.report_wheel(button, rows, cell, mods);
            return;
        }
        if self.parser.grid().is_alt() {
            if !self.input_locked
                && self
                    .input_config
                    .wheel_sends_keys(self.parser.modes().alternate_scroll)
            {
                let key = KeyInput {
                    key: Key::Named(if up { NamedKey::Up } else { NamedKey::Down }),
                    mods: Mods::NONE,
                    text: None,
                };
                let count = (rows.unsigned_abs() as usize).min(MAX_WHEEL_REPEAT);
                let modes = KeyModes::from_modes(self.parser.modes());
                if let Some(bytes) = self.input_config.key_map.encode(&key, modes) {
                    self.send_to_host(&bytes.repeat(count));
                }
            }
            return;
        }
        self.scroll_display(-(rows as isize));
    }

    /// Horizontal wheel: reported to a host tracking the mouse, otherwise ignored (there is no
    /// sideways scrollback).
    fn on_side_wheel(&mut self, columns: i32, cell: PointerCell, mods: Mods) {
        if columns == 0 || !self.mouse_reporting(mods) {
            return;
        }
        let button = if columns > 0 {
            MouseButton::WheelLeft
        } else {
            MouseButton::WheelRight
        };
        self.report_wheel(button, columns, cell, mods);
    }

    /// Sends one wheel report per notch (three units of `amount`), at least one.
    fn report_wheel(&mut self, button: MouseButton, amount: i32, cell: PointerCell, mods: Mods) {
        let count = (amount.unsigned_abs() as usize / 3).clamp(1, MAX_WHEEL_REPEAT);
        let modes = self.parser.modes();
        let report = MouseReport {
            action: MouseAction::Press(button),
            row: cell.row,
            col: cell.col,
            mods,
        };
        if let Some(bytes) = encode_mouse(&report, modes.mouse_tracking, modes.mouse_encoding) {
            self.send_to_host(&bytes.repeat(count));
        }
    }

    fn on_ime(&mut self, event: ImeEvent) {
        match event {
            ImeEvent::Preedit(text, caret) => {
                if self.ime.set(&text, caret) {
                    if self.ime.is_composing() {
                        self.follow_output();
                    }
                    self.changed();
                }
            }
            ImeEvent::Commit(text) => {
                if self.ime.clear() {
                    self.changed();
                }
                self.send_input(text.as_bytes());
            }
            ImeEvent::Closed => {
                if self.ime.clear() {
                    self.changed();
                }
            }
        }
    }
}

/// Padding in physical pixels at `scale`.
fn padding_px(scale: f32) -> u16 {
    (PADDING * scale).round().clamp(0.0, f32::from(u16::MAX)) as u16
}

/// The scrollbar gutter in physical pixels at `scale`.
fn gutter_px(scale: f32) -> u16 {
    (SCROLLBAR_GUTTER * scale)
        .round()
        .clamp(0.0, f32::from(u16::MAX)) as u16
}

/// Rows and columns of `metrics` cells fitting `size` (logical) at `scale` inside `padding` and
/// beside the scrollbar `gutter` (physical, taken from the width only); `None` when not even one
/// cell fits (a minimized or collapsed widget), so the grid is left alone instead of being
/// re-wrapped to its minimum.
fn fit_grid(
    size: Size,
    scale: f32,
    metrics: &CellMetrics,
    padding: u16,
    gutter: u16,
) -> Option<(usize, usize)> {
    let pad = 2.0 * f32::from(padding);
    let width = size.width * scale - pad - f32::from(gutter);
    let height = size.height * scale - pad;
    let (cw, ch) = (f32::from(metrics.width), f32::from(metrics.height));
    if !(width >= cw && height >= ch) {
        return None;
    }
    let cols = (width / cw).floor() as usize;
    let rows = (height / ch).floor() as usize;
    Some(clamp_dims(rows, cols))
}

/// Per-widget state kept in iced's widget tree.
#[derive(Debug, Default)]
pub struct WidgetState {
    blink_epoch: Option<Instant>,
    blink_generation: u64,
    cursor_hidden: bool,
    text_hidden: bool,
    scale_probes: u8,
}

/// The iced shader program drawing one [`Terminal`].
pub struct TerminalWidget<'a> {
    terminal: &'a Terminal,
    theme: TerminalTheme,
}

impl TerminalWidget<'_> {
    fn message(&self, kind: Kind) -> Message {
        Message {
            id: self.terminal.id,
            kind,
        }
    }

    /// State the terminal must adopt to match what the widget sees.
    fn sync_request(&self, bounds: Rectangle, scale: Option<f32>) -> SyncRequest {
        let terminal = self.terminal;
        let scale = scale.filter(|s| (s - terminal.scale).abs() > f32::EPSILON);
        let effective = scale.unwrap_or(terminal.scale);
        SyncRequest {
            grid: terminal
                .fit(bounds.size(), effective)
                .filter(|dims| *dims != terminal.grid_size()),
            scale,
            theme: (terminal.theme != Some(self.theme)).then_some(self.theme),
            reflow: terminal.reflow_pending(),
        }
    }

    fn on_redraw(
        &self,
        state: &mut WidgetState,
        now: Instant,
        bounds: Rectangle,
    ) -> Option<shader::Action<Message>> {
        let terminal = self.terminal;
        let observed = terminal.observed_scale();
        let sync = self.sync_request(bounds, observed);
        if !sync.is_empty() {
            return Some(shader::Action::publish(self.message(Kind::Sync(sync))));
        }

        // The cursor and blinking text share one epoch and rhythm; the timer runs only while
        // one of them blinks, and what does not blink stays shown.
        let cursor_blinks = terminal.cursor_blinks();
        let text_blinks = terminal.text_blinks();
        let mut next_blink = None;
        if cursor_blinks || text_blinks {
            if state.blink_epoch.is_none() || state.blink_generation != terminal.generation {
                // Output (or any change) restarts the blink with everything shown.
                state.blink_epoch = Some(now);
                state.blink_generation = terminal.generation;
            }
            let epoch = state.blink_epoch.unwrap_or(now);
            let phases =
                now.saturating_duration_since(epoch).as_millis() / BLINK_INTERVAL.as_millis();
            let off = phases % 2 == 1;
            state.cursor_hidden = cursor_blinks && off;
            state.text_hidden = text_blinks && off;
            let next = u32::try_from(phases + 1).unwrap_or(u32::MAX);
            next_blink = Some(epoch + BLINK_INTERVAL * next);
        } else {
            state.cursor_hidden = false;
            state.text_hidden = false;
        }

        if observed.is_none() && state.scale_probes < SCALE_PROBES {
            state.scale_probes += 1;
            return Some(shader::Action::request_redraw());
        }
        if terminal.wants_redraw() {
            return Some(shader::Action::request_redraw());
        }
        next_blink.map(shader::Action::request_redraw_at)
    }

    fn on_pointer(
        &self,
        cursor: mouse::Cursor,
        bounds: Rectangle,
    ) -> Option<shader::Action<Message>> {
        let hovered = cursor
            .position_in(bounds)
            .and_then(|point| self.terminal.link_at(point));
        (hovered != self.terminal.hovered)
            .then(|| shader::Action::publish(self.message(Kind::Hover(hovered))))
    }
}

impl shader::Program<Message> for TerminalWidget<'_> {
    type State = WidgetState;
    type Primitive = TerminalPrimitive;

    fn update(
        &self,
        state: &mut WidgetState,
        event: &iced::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<shader::Action<Message>> {
        match event {
            iced::Event::Window(window::Event::RedrawRequested(now)) => {
                self.on_redraw(state, *now, bounds)
            }
            iced::Event::Window(window::Event::Rescaled(scale)) => {
                let sync = self.sync_request(bounds, Some(*scale));
                (!sync.is_empty()).then(|| shader::Action::publish(self.message(Kind::Sync(sync))))
            }
            iced::Event::Mouse(mouse::Event::CursorMoved { .. } | mouse::Event::CursorLeft) => {
                self.on_pointer(cursor, bounds)
            }
            _ => None,
        }
    }

    fn draw(
        &self,
        state: &WidgetState,
        _cursor: mouse::Cursor,
        _bounds: Rectangle,
    ) -> TerminalPrimitive {
        self.terminal
            .primitive_at(!state.cursor_hidden, !state.text_hidden)
    }

    fn mouse_interaction(
        &self,
        _state: &WidgetState,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> mouse::Interaction {
        if !cursor.is_over(bounds) {
            mouse::Interaction::default()
        } else if self.terminal.hovered.is_some() {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::Text
        }
    }
}

#[cfg(test)]
mod tests;
