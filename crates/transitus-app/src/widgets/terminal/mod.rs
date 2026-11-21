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
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use iced::widget::shader::{self, Shader};
use iced::widget::{Stack, container, space, text};
use iced::{Element, Length, Point, Rectangle, Size, mouse, window};
use transitus_core::settings::MouseSettings;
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
    SystemOpener, block_text, encode_key, encode_mouse, is_openable, select_mode, span,
};
pub use input::{InputConfig, InputSink, LEGACY_WORD_DELIMITERS, LinkOpener};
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
    /// The 16 ANSI colors a theme sets (high-contrast themes); `None` keeps xterm's.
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

#[allow(
    dead_code,
    reason = "routing key for tiling, which hosts many terminals"
)]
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
#[allow(
    dead_code,
    reason = "diagnostics read by tests and later profiling (11-2)"
)]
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

// The host API is consumed by input, tiling and sessions; until they land
// the interim workspace terminal uses only part of it.
#[allow(
    dead_code,
    reason = "host API for terminal input, tiling and the session layer"
)]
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
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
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
#[allow(
    dead_code,
    reason = "host API for 5-11 (sink, events) and 6-1 (send, paste)"
)]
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
    fn clear_scrollback(&mut self) {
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
                if let Some(bytes) = encode_key(&key, modes) {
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
mod tests {
    use std::sync::Arc;

    use transitus_term::cell::Color;
    use transitus_term::grid::Grapheme;
    use transitus_term::highlight::HighlightProfile;
    use transitus_term::security_gate::EscapePolicy;
    use transitus_term::selection::{Anchor, Selection};

    use super::cell_pipeline::{CellUpload, Globals, SyncState};
    use super::frame::CellInstance;
    use super::*;

    /// Takes the wall clock out of frame building: unlimited highlighting and a synchronized
    /// update that never times out, so a stalled test thread cannot change what a test sees.
    fn deterministic(mut terminal: Terminal) -> Terminal {
        terminal.timing = FrameTiming {
            highlight_budget: None,
            sync_hold: Duration::from_secs(3600),
        };
        terminal
    }

    fn terminal(rows: usize, cols: usize) -> Terminal {
        deterministic(Terminal::with_fonts(
            TerminalConfig {
                rows,
                cols,
                ..TerminalConfig::default()
            },
            Box::new(EscapePolicy::default()),
            Box::new(NullReply),
            Fonts::embedded(),
        ))
    }

    fn globals(terminal: &Terminal) -> Globals {
        let shared = terminal.lock_shared();
        Globals::new(
            Rectangle::new(Point::ORIGIN, Size::new(800.0, 600.0)),
            terminal.scale,
            &shared.metrics.expect("built"),
            shared.padding,
            shared.atlas.size,
            false,
        )
    }

    /// Stands in for iced's `prepare`: plans the GPU writes for `primitive`.
    fn plan(
        sync: &mut SyncState,
        terminal: &Terminal,
        primitive: &TerminalPrimitive,
    ) -> cell_pipeline::UploadPlan {
        let globals = Globals {
            blink_off: primitive.blink_off,
            ..globals(terminal)
        };
        let mut shared = primitive.shared.lock().expect("lock");
        sync.plan(&mut shared, primitive.overlay.key, globals)
    }

    #[test]
    fn a_rep_flood_is_parsed_in_bounded_steps() {
        use transitus_term::parser::FEED_WORK_BUDGET;
        let mut flood = b"X".to_vec();
        while flood.len() < 24 * 1024 {
            flood.extend_from_slice(b"\x1b[65535b");
        }
        flood.extend_from_slice(b"\r\nend");
        let mut whole = terminal(50, 200);
        whole.feed(&flood);

        let mut stepped = terminal(50, 200);
        let mut rest = &flood[..];
        let mut steps = 0;
        while !rest.is_empty() {
            let consumed = stepped.feed_step(rest);
            assert!(consumed > 0, "every step makes progress");
            let work = stepped.parser().feed_work();
            assert!(
                work <= FEED_WORK_BUDGET + 200 * 4,
                "step {steps} spent {work} units"
            );
            rest = &rest[consumed..];
            steps += 1;
        }
        assert!(steps > 1, "the flood is split over several UI messages");
        let text = |t: &Terminal| -> Vec<String> {
            (0..50)
                .map(|r| t.parser().grid().row(r).expect("row").text())
                .collect()
        };
        assert_eq!(text(&whole), text(&stepped));
        assert_eq!(
            whole.parser().scrollback().len(),
            stepped.parser().scrollback().len()
        );
        assert_eq!(stepped.parser().grid().row(49).expect("row").text(), "end");
    }

    #[test]
    fn a_static_frame_triggers_zero_rebuilds_and_zero_uploads() {
        let mut terminal = terminal(4, 20);
        terminal.feed(b"hello\r\nworld");
        let mut sync = SyncState::default();

        let first = terminal.primitive(true);
        assert_eq!(terminal.render_stats().builds, 1);
        let initial = plan(&mut sync, &terminal, &first);
        assert_eq!(initial.cells, CellUpload::Full);
        assert!(!initial.atlas_uploads.is_empty());

        // Ten redraws with no grid change: no rebuild, no rasterization, no upload of any kind.
        let rasterized = terminal.render.borrow().atlas.rasterized();
        for _ in 0..10 {
            let again = terminal.primitive(true);
            let writes = plan(&mut sync, &terminal, &again);
            assert!(writes.is_empty(), "static frame planned {writes:?}");
        }
        assert_eq!(terminal.render_stats().builds, 1);
        assert_eq!(terminal.render.borrow().atlas.rasterized(), rasterized);

        // One changed row uploads one row.
        terminal.feed(b"\x1b[1;1HJ");
        let changed = terminal.primitive(true);
        let writes = plan(&mut sync, &terminal, &changed);
        assert_eq!(
            writes.cells,
            CellUpload::Rows(std::iter::once(0..1).collect())
        );
        assert_eq!(terminal.render_stats().builds, 2);

        // A blinking cursor's hidden phase changes only the overlay.
        let blink = terminal.primitive(false);
        let writes = plan(&mut sync, &terminal, &blink);
        assert!(writes.overlay);
        assert_eq!(writes.cells, CellUpload::None);
        assert!(writes.atlas_uploads.is_empty());
        assert_eq!(terminal.render_stats().builds, 2);
    }

    /// The mechanism behind the flake this module's timing fields prevent: a spent highlight
    /// budget defers rows, leaves the frame unmarked as built, and the next draw rebuilds.
    #[test]
    fn a_spent_highlight_budget_defers_rows_and_forces_a_rebuild() {
        let mut terminal = terminal(4, 20);
        terminal.timing.highlight_budget = Some(Duration::ZERO);
        terminal.feed(b"hello\r\nworld");

        let _ = terminal.primitive(true);
        assert!(terminal.wants_redraw(), "rows were deferred");
        let _ = terminal.primitive(true);
        assert!(
            terminal.render_stats().builds > 1,
            "a deferred frame is rebuilt on the next draw"
        );

        terminal.timing.highlight_budget = None;
        while terminal.wants_redraw() {
            let _ = terminal.primitive(true);
        }
        let builds = terminal.render_stats().builds;
        let _ = terminal.primitive(true);
        assert_eq!(terminal.render_stats().builds, builds, "settled");
    }

    /// Clusters from transitus-term's width corpus (tests/width_corpus.rs) plus plain text.
    const CORPUS: &[(&str, usize)] = &[
        ("a", 1),
        ("W", 1),
        ("中", 2),
        ("가", 2),
        ("あ", 2),
        ("Ａ", 2),
        ("ｱ", 1),
        ("e\u{301}", 1),
        ("a\u{308}\u{304}", 1),
        ("中\u{301}", 2),
        ("😀", 2),
        ("\u{2764}", 1),
        ("\u{2764}\u{FE0F}", 2),
        ("👍🏽", 2),
        ("👨\u{200D}👩\u{200D}👧\u{200D}👦", 2),
        ("🇺🇸", 2),
        ("#\u{FE0F}\u{20E3}", 2),
        ("\u{915}\u{93F}", 2),
    ];

    #[test]
    fn corpus_glyphs_stay_aligned_to_their_cells() {
        assert_corpus_aligned(&Fonts::embedded());
    }

    /// The same corpus with this host's fallback fonts (CJK, color emoji). Host dependent, so
    /// run explicitly: `cargo test -p transitus-app -- --ignored host_fonts`.
    #[test]
    #[ignore = "depends on the host's installed fonts"]
    fn corpus_glyphs_stay_aligned_with_host_fonts() {
        assert_corpus_aligned(&Fonts::shared());
    }

    fn assert_corpus_aligned(fonts: &Fonts) {
        for scale in [1.0, 1.25, 1.5] {
            let mut terminal = deterministic(Terminal::with_fonts(
                TerminalConfig {
                    rows: CORPUS.len(),
                    cols: 12,
                    ..TerminalConfig::default()
                },
                Box::new(EscapePolicy::default()),
                Box::new(NullReply),
                fonts.clone(),
            ));
            terminal.scale = scale;
            for (i, (text, _)) in CORPUS.iter().enumerate() {
                terminal.feed(format!("\x1b[{};1H<{text}>", i + 1).as_bytes());
            }
            terminal.ensure_frame();
            let shared = terminal.lock_shared();
            let m = shared.metrics.expect("built");
            let (cw, ch) = (i32::from(m.width), i32::from(m.height));
            let frame = &shared.frame;

            for (r, (text, width)) in CORPUS.iter().enumerate() {
                let row = terminal.parser.grid().row(r).expect("row");
                assert_eq!(
                    row.grapheme(1),
                    Some(to_grapheme(text)),
                    "{text:?} in column 1"
                );
                let closing = 1 + width;
                assert_eq!(
                    row.grapheme(closing),
                    Some(Grapheme::Char('>')),
                    "{text:?} width"
                );

                for col in 0..frame.cols {
                    let cell = frame.cell(r, col).expect("cell");
                    assert_eq!((usize::from(cell.row), usize::from(cell.col)), (r, col));
                    if cell.glyph.is_empty() {
                        continue;
                    }
                    let span = if cell.flags & CellInstance::WIDE != 0 {
                        2
                    } else {
                        1
                    };
                    let left = i32::from(cell.glyph.left);
                    let right = left + i32::from(cell.glyph.width);
                    let top = i32::from(cell.glyph.top);
                    let bottom = top + i32::from(cell.glyph.height);
                    // Glyphs may overhang by a pixel (antialiasing), never into the next cell.
                    assert!(
                        left >= -1 && right <= span * cw + 1,
                        "{text:?} col {col} at {scale}: {left}..{right}"
                    );
                    assert!(
                        top >= -1 && bottom <= ch + 1,
                        "{text:?} col {col} at {scale}: {top}..{bottom}"
                    );
                }
                assert_eq!(
                    frame.cell(r, 1).expect("cluster").flags & CellInstance::WIDE != 0,
                    *width == 2
                );
                if *width == 2 {
                    assert!(frame.cell(r, 2).expect("spacer").glyph.is_empty());
                }
            }
        }
    }

    fn to_grapheme(text: &str) -> Grapheme<'_> {
        let mut chars = text.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => Grapheme::Char(c),
            _ => Grapheme::Cluster(text),
        }
    }

    #[test]
    fn stored_rules_color_the_matching_cells_of_the_built_frame() {
        use super::rules::CompiledRules;
        use transitus_core::model::{HighlightColor, HighlightRule, Rgb, TextStyle};

        let rule = |regex: &str, fg: Option<HighlightColor>| HighlightRule {
            regex: regex.to_owned(),
            enabled: true,
            fg,
            bg: None,
            style: TextStyle::empty(),
            group: None,
        };
        let red = Some(Rgb { r: 255, g: 0, b: 0 }.into());
        let rules = [rule("(unclosed", red), rule("ERROR", red)];
        let compiled = CompiledRules::new("t", &rules)
            .compiled
            .expect("valid rule kept");
        let mut terminal = terminal(2, 16);
        terminal
            .highlight_mut()
            .set_session_override(Some(Arc::new(compiled)));
        terminal.feed(b"ok ERROR here");

        terminal.primitive(false);
        let shared = terminal.lock_shared();
        let fg = |col| shared.frame.cell(0, col).expect("cell").fg;

        assert_eq!(
            fg(0),
            [0xe5, 0xe5, 0xe5, 0xff],
            "plain text keeps the theme color"
        );
        assert!(
            (3..8).all(|col| fg(col) == [0xff, 0, 0, 0xff]),
            "ERROR is red"
        );
        assert_eq!(fg(8), [0xe5, 0xe5, 0xe5, 0xff]);
    }

    #[test]
    fn a_role_colour_follows_the_colour_profile_and_the_high_contrast_palette() {
        use super::rules::CompiledRules;
        use transitus_core::model::{HighlightColor, HighlightRole, HighlightRule, TextStyle};

        let danger = HighlightRule {
            regex: "ERROR".to_owned(),
            enabled: true,
            fg: Some(HighlightColor::Role(HighlightRole::Danger)),
            bg: Some(HighlightColor::Palette(4)),
            style: TextStyle::empty(),
            group: None,
        };
        let compiled = CompiledRules::new("t", &[danger])
            .compiled
            .expect("compiles");
        let mut terminal = terminal(2, 16);
        terminal
            .highlight_mut()
            .set_session_override(Some(Arc::new(compiled)));
        terminal.feed(b"ok ERROR");
        let mut ansi = [Rgb::new(9, 8, 7); 16];
        ansi[1] = Rgb::new(200, 10, 20);
        ansi[4] = Rgb::new(1, 2, 250);
        let profile = TerminalTheme {
            ansi: Some(ansi),
            ..TerminalTheme::default()
        };
        let high = TerminalTheme {
            ansi: Some([Rgb::new(255, 255, 0); 16]),
            high_contrast: true,
            ..TerminalTheme::default()
        };
        let painted = |terminal: &mut Terminal| {
            terminal.primitive(false);
            let shared = terminal.lock_shared();
            let cell = shared.frame.cell(0, 3).expect("E");
            (cell.fg, cell.bg)
        };

        let xterm = transitus_term::osc::Palette::default();
        let rgba = |slot| {
            let Rgb { r, g, b } = xterm.get(ColorSlot::Indexed(slot));
            [r, g, b, 0xff]
        };
        assert_eq!(
            painted(&mut terminal),
            (rgba(1), rgba(4)),
            "xterm red on blue"
        );

        terminal.set_theme_override(Some(profile));
        assert_eq!(
            painted(&mut terminal),
            ([200, 10, 20, 0xff], [1, 2, 250, 0xff]),
            "the colour profile's slots, with no change to the rule"
        );

        // A high-contrast app theme wins over the colour profile.
        let theme = terminal.effective_theme(high);
        let widget = TerminalWidget {
            terminal: &terminal,
            theme,
        };
        let message = widget.message(Kind::Sync(
            widget.sync_request(Rectangle::with_size(Size::ZERO), None),
        ));
        terminal.update(message);
        assert_eq!(
            painted(&mut terminal),
            ([255, 255, 0, 0xff], [255, 255, 0, 0xff])
        );
    }

    #[test]
    fn highlight_and_selection_composite_over_unchanged_cells() {
        let mut terminal = terminal(2, 16);
        let profile = HighlightProfile::from_toml(
            "name = \"t\"\n[[rules]]\nname = \"err\"\npattern = 'ERROR'\nfg = \"#ff0000\"\nbg = \"#202020\"\n",
        )
        .expect("toml")
        .compile()
        .expect("compiles");
        terminal
            .highlight_mut()
            .set_default_profile(Some(Arc::new(profile)));
        terminal.feed(b"ok ERROR here");
        let before_text = terminal.parser.grid().row(0).expect("row").text();
        let before_attrs: Vec<_> = (0..16)
            .map(|c| terminal.parser.grid().row(0).expect("row").cell(c).attr())
            .collect();
        // Select "ERROR h" (columns 3..10), overlapping the highlight.
        terminal
            .parser_mut()
            .grid_mut()
            .set_selection(Some(Selection::new(Anchor::new(0, 3), Anchor::new(0, 10))));

        let primitive = terminal.primitive(false);
        let shared = terminal.lock_shared();
        let frame = &shared.frame;
        let m = shared.metrics.expect("built");
        let hex = |c: [u8; 4]| format!("{:02x}{:02x}{:02x}{:02x}", c[0], c[1], c[2], c[3]);
        let snapshot: Vec<String> = (0..9)
            .map(|col| {
                let cell = frame.cell(0, col).expect("cell");
                let ch = terminal.parser.grid().row(0).expect("row").grapheme(col);
                format!(
                    "{}:{}/{}",
                    ch.map_or(String::new(), |g| g.to_string()),
                    hex(cell.fg),
                    hex(cell.bg)
                )
            })
            .collect();
        assert_eq!(
            snapshot,
            [
                "o:e5e5e5ff/00000000",
                "k:e5e5e5ff/00000000",
                " :e5e5e5ff/00000000",
                "E:ff0000ff/202020ff",
                "R:ff0000ff/202020ff",
                "R:ff0000ff/202020ff",
                "O:ff0000ff/202020ff",
                "R:ff0000ff/202020ff",
                " :e5e5e5ff/00000000",
            ]
        );
        // The selection is one translucent quad over columns 3..10 of row 0, drawn after the
        // (highlighted) cells, then its opaque outline (left, right, top and bottom edges);
        // with the cursor hidden these are the only top quads.
        let (x, w) = (3.0 * f32::from(m.width), 7.0 * f32::from(m.width));
        let (h, t) = (
            f32::from(m.height),
            f32::from(m.underline_thickness).max(1.0),
        );
        let outline =
            overlay::selection_outline_color([0, 0, 0, 255], TerminalTheme::default().selection);
        let expected = [
            overlay::OverlayInstance::solid(x, 0.0, w, h, TerminalTheme::default().selection),
            overlay::OverlayInstance::solid(x, 0.0, t, h, outline),
            overlay::OverlayInstance::solid(x + w - t, 0.0, t, h, outline),
            overlay::OverlayInstance::solid(x, 0.0, w, t, outline),
            overlay::OverlayInstance::solid(x, h - t, w, t, outline),
        ];
        let mut packed = Vec::new();
        for quad in expected {
            quad.pack(&mut packed);
        }
        let underlay_bytes = overlay::OverlayInstance::STRIDE;
        assert_eq!(primitive.overlay.top, 5);
        assert_eq!(&primitive.overlay.bytes[underlay_bytes..], &packed[..]);

        // Neither overlay touched the grid.
        let row = terminal.parser.grid().row(0).expect("row");
        assert_eq!(row.text(), before_text);
        let after_attrs: Vec<_> = (0..16).map(|c| row.cell(c).attr()).collect();
        assert_eq!(after_attrs, before_attrs);
        assert_eq!(
            terminal.parser.grid().attrs().get(before_attrs[3]).fg,
            Color::Default
        );
    }

    #[test]
    fn widget_sync_resizes_the_grid_and_reports_it() {
        let mut terminal = terminal(24, 80);
        let widget = TerminalWidget {
            terminal: &terminal,
            theme: TerminalTheme::default(),
        };
        let bounds = Rectangle::new(Point::new(10.0, 20.0), Size::new(400.0, 300.0));
        let request = widget.sync_request(bounds, Some(1.5));
        assert_eq!(request.scale, Some(1.5));
        assert_eq!(request.theme, Some(TerminalTheme::default()));
        let (rows, cols) = request.grid.expect("a new size");
        let message = widget.message(Kind::Sync(request));

        let event = terminal.update(message);
        assert_eq!(event, Some(Event::Resized { rows, cols }));
        assert_eq!(terminal.grid_size(), (rows, cols));
        assert_eq!(terminal.scale, 1.5);

        // Once adopted, the same bounds ask for nothing.
        let widget = TerminalWidget {
            terminal: &terminal,
            theme: TerminalTheme::default(),
        };
        assert!(widget.sync_request(bounds, Some(1.5)).is_empty());
    }

    #[test]
    fn messages_for_another_terminal_are_ignored() {
        let mut a = terminal(4, 10);
        let b = terminal(4, 10);
        let widget = TerminalWidget {
            terminal: &b,
            theme: TerminalTheme::default(),
        };
        let message = widget.message(Kind::Sync(SyncRequest {
            grid: Some((2, 2)),
            ..SyncRequest::default()
        }));
        assert_eq!(a.update(message), None);
        assert_eq!(a.grid_size(), (4, 10));
    }

    #[test]
    fn grid_fit_uses_whole_physical_cells_and_skips_minimized_widgets() {
        let fonts = Fonts::embedded();
        for scale in [1.0, 1.25, 1.5] {
            let m = fonts.with(|f| f.metrics(&TerminalFont::default(), scale));
            let pad = padding_px(scale);
            let gutter = gutter_px(scale);
            let (rows, cols) =
                fit_grid(Size::new(801.0, 403.0), scale, &m, pad, gutter).expect("fits");
            let used_w =
                cols as f32 * f32::from(m.width) + 2.0 * f32::from(pad) + f32::from(gutter);
            let used_h = rows as f32 * f32::from(m.height) + 2.0 * f32::from(pad);
            assert!(used_w <= 801.0 * scale && used_w + f32::from(m.width) > 801.0 * scale);
            assert!(used_h <= 403.0 * scale && used_h + f32::from(m.height) > 403.0 * scale);
        }
        let m = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.0));
        assert_eq!(fit_grid(Size::new(0.0, 0.0), 1.0, &m, 4, 10), None);
        assert_eq!(fit_grid(Size::new(800.0, 5.0), 1.0, &m, 4, 10), None);
        assert_eq!(fit_grid(Size::new(f32::NAN, 100.0), 1.0, &m, 4, 10), None);
        // One cell wide still clamps to the grid minimum instead of looping on resize.
        let one_cell = Size::new(18.0 + f32::from(m.width) + 1.0, 100.0);
        let narrow = fit_grid(one_cell, 1.0, &m, 4, 10).expect("one column");
        assert_eq!(narrow.1, transitus_term::grid::MIN_COLS);
    }

    fn lines(count: usize) -> Vec<u8> {
        (0..count)
            .flat_map(|n| format!("line {n}\r\n").into_bytes())
            .collect()
    }

    #[test]
    fn scroll_metrics_follow_the_viewport_and_hide_without_history() {
        let mut terminal = terminal(10, 20);
        assert_eq!(terminal.scroll_metrics(), None, "no history yet");

        terminal.feed(&lines(50));
        let history = terminal.parser.scrollback().len() as u64;
        assert!(history > 0);
        assert_eq!(
            terminal.scroll_metrics(),
            Some(ScrollMetrics {
                history,
                rows: 10,
                top: history
            }),
            "following output the top is the live row"
        );

        terminal.scroll_display(-5);
        assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(history - 5));
        terminal.scroll_display(isize::MIN / 2);
        assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));

        terminal.feed(b"\x1b[?1049h");
        assert_eq!(terminal.scroll_metrics(), None, "hidden on the alt screen");
        terminal.feed(b"\x1b[?1049l");
        assert!(terminal.scroll_metrics().is_some());
    }

    #[test]
    fn scroll_metrics_keep_the_top_inside_the_history_while_old_rows_are_evicted() {
        let mut terminal = terminal(10, 20);
        terminal.set_scrollback(ScrollbackConfig::for_lines(20));
        terminal.feed(&lines(100));
        let metrics = terminal.scroll_metrics().expect("history");
        assert_eq!(metrics.history, 20);
        assert_eq!(metrics.top, 20);

        terminal.scroll_display(-8);
        let first = terminal.parser.scrollback().first_abs();
        let before = terminal.scroll_metrics().expect("history");
        assert_eq!(before.top, 12);

        terminal.feed(&lines(3));
        let evicted = terminal.parser.scrollback().first_abs() - first;
        assert_eq!(evicted, 3);
        let after = terminal.scroll_metrics().expect("history");
        assert!(after.top <= after.history);
        assert_eq!(after.top, before.top - evicted, "the anchored row moves up");

        terminal.feed(&lines(500));
        let evicted_all = terminal.scroll_metrics().expect("history");
        assert_eq!(
            evicted_all.top, 0,
            "an evicted anchor stays at the oldest row"
        );
    }

    #[test]
    fn the_thumb_is_proportional_never_tiny_and_runs_the_whole_track() {
        let at = |top| ScrollMetrics {
            history: 90,
            rows: 10,
            top,
        };
        let (offset, len) = at(0).thumb(200.0, 24.0);
        assert_eq!(
            (offset, len),
            (0.0, 24.0),
            "10% of 200 is below the minimum"
        );
        let (offset, len) = at(90).thumb(1000.0, 24.0);
        assert_eq!((offset, len), (900.0, 100.0), "live sits at the end");
        assert_eq!(at(45).thumb(1000.0, 24.0), (450.0, 100.0));
        assert_eq!(at(0).thumb(1000.0, 24.0).0, 0.0);
        let (offset, len) = at(90).thumb(200.0, 24.0);
        assert_eq!(
            offset + len,
            200.0,
            "the minimum thumb still ends at the track end"
        );

        let tiny = at(45);
        assert_eq!(
            tiny.thumb(0.0, 24.0),
            (0.0, 0.0),
            "no track, no divide by zero"
        );
        assert_eq!(
            tiny.thumb(10.0, 24.0),
            (0.0, 10.0),
            "a thumb never exceeds the track"
        );
        assert_eq!(tiny.top_for(5.0, 0.0, 24.0), 0);
        assert_eq!(tiny.top_for(5.0, 10.0, 24.0), 0, "no room to travel");
    }

    #[test]
    fn the_thumb_offset_maps_back_to_the_row_and_clamps_past_the_ends() {
        for (history, track) in [(1, 300.0), (90, 600.0), (100_000, 600.0), (3, 100.0)] {
            let metrics = |top| ScrollMetrics {
                history,
                rows: 10,
                top,
            };
            for top in [0, history / 3, history / 2, history - history / 7, history] {
                let (offset, _) = metrics(top).thumb(track, 24.0);
                let back = metrics(top).top_for(offset, track, 24.0);
                assert!(
                    back.abs_diff(top) <= 1,
                    "{history}: {top} came back as {back}"
                );
            }
            let any = metrics(0);
            assert_eq!(any.top_for(-50.0, track, 24.0), 0);
            assert_eq!(any.top_for(track * 2.0, track, 24.0), history);
        }

        let huge = ScrollMetrics {
            history: u64::from(u32::MAX),
            rows: u64::from(u32::MAX),
            top: u64::from(u32::MAX),
        };
        let (offset, len) = huge.thumb(600.0, 24.0);
        assert!(offset >= 0.0 && offset + len <= 600.0 + 1e-3);
        assert_eq!(huge.top_for(f32::MAX, 600.0, 24.0), u64::from(u32::MAX));
        let enormous = ScrollMetrics {
            history: u64::MAX,
            rows: u64::MAX,
            top: u64::MAX,
        };
        assert!(enormous.thumb(600.0, 24.0).1 <= 600.0);
    }

    #[test]
    fn scroll_to_sets_the_anchor_follows_at_the_end_and_clamps() {
        let mut terminal = terminal(10, 20);
        terminal.feed(&lines(100));
        let history = terminal.parser.scrollback().len() as u64;
        let first = terminal.parser.scrollback().first_abs();

        terminal.scroll_to(0);
        assert_eq!(terminal.top_abs(), first);
        assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));
        terminal.scroll_to(7);
        assert_eq!(terminal.scroll_anchor, Some(first + 7));

        terminal.scroll_to(history);
        assert_eq!(terminal.scroll_anchor, None, "the live row follows output");
        terminal.scroll_to(3);
        terminal.scroll_to(u64::MAX);
        assert_eq!(terminal.scroll_anchor, None, "out of range clamps to live");
        terminal.scroll_to(0);
        terminal.scroll_to(history + 10);
        assert_eq!(terminal.top_abs(), terminal.live_abs());

        terminal.feed(b"\x1b[?1049h");
        let generation = terminal.generation;
        terminal.scroll_to(0);
        assert_eq!(
            terminal.generation, generation,
            "no history on the alt screen"
        );
    }

    #[test]
    fn a_scroll_to_message_moves_the_viewport_and_redraws() {
        let mut terminal = terminal(10, 20);
        terminal.feed(&lines(100));
        let generation = terminal.generation;

        send(&mut terminal, Kind::ScrollTo(0));
        assert!(terminal.generation > generation);
        assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));
        let generation = terminal.generation;
        send(&mut terminal, Kind::ScrollTo(0));
        assert_eq!(terminal.generation, generation, "already there");
    }

    #[test]
    fn scroll_to_shows_the_first_history_row_follows_live_and_clearing_hides_the_bar() {
        let mut terminal = terminal(10, 20);
        terminal.feed(&lines(100));
        let history = terminal.parser.scrollback().len() as u64;
        let first = terminal.parser.scrollback().first_abs();

        send(&mut terminal, Kind::ScrollTo(0));
        terminal.ensure_frame();
        assert_eq!(terminal.lock_shared().frame.top_abs, first);
        assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));

        send(&mut terminal, Kind::ScrollTo(history));
        terminal.ensure_frame();
        assert_eq!(terminal.lock_shared().frame.top_abs, terminal.live_abs());
        assert_eq!(terminal.scroll_anchor, None);

        send(&mut terminal, Kind::ScrollTo(3));
        send(&mut terminal, Kind::ClearScrollback);
        assert_eq!(terminal.scroll_metrics(), None);
    }

    #[test]
    fn the_scrollbar_gutter_is_taken_from_the_width_before_whole_cells_are_counted() {
        let fonts = Fonts::embedded();
        for scale in [1.0, 1.25, 1.5] {
            let m = fonts.with(|f| f.metrics(&TerminalFont::default(), scale));
            let (pad, gutter) = (padding_px(scale), gutter_px(scale));
            assert_eq!(gutter, (SCROLLBAR_GUTTER * scale).round() as u16);
            let cells = 40.0 * f32::from(m.width);
            let exact = (cells + 2.0 * f32::from(pad) + f32::from(gutter)) / scale;
            let cols = |width: f32| fit_grid(Size::new(width, 400.0), scale, &m, pad, gutter);
            assert_eq!(cols(exact).map(|dims| dims.1), Some(40), "{scale}");
            assert_eq!(
                cols(exact - 1.0 / scale).map(|dims| dims.1),
                Some(39),
                "one pixel less loses a column at {scale}"
            );
            let without = fit_grid(Size::new(exact, 400.0), scale, &m, pad, 0).expect("fits");
            assert!(without.1 >= 40, "{scale}");
        }
    }

    #[test]
    fn hover_reports_the_stored_uri_not_the_link_text() {
        let mut terminal = terminal(2, 40);
        terminal.feed(b"\x1b]8;;https://evil.example/\x1b\\https://good.example\x1b]8;;\x1b\\");
        terminal.ensure_frame();
        let m = terminal.lock_shared().metrics.expect("built");
        let pad = f32::from(padding_px(1.0));
        let inside = Point::new(
            pad + 3.5 * f32::from(m.width),
            pad + 0.5 * f32::from(m.height),
        );

        let link = terminal.link_at(inside).expect("a link");
        assert_eq!(link.uri, "https://evil.example/");
        let outside = Point::new(
            pad + 30.5 * f32::from(m.width),
            pad + 0.5 * f32::from(m.height),
        );
        assert_eq!(terminal.link_at(outside), None);

        let widget = TerminalWidget {
            terminal: &terminal,
            theme: TerminalTheme::default(),
        };
        let message = widget.message(Kind::Hover(Some(link)));
        terminal.update(message);
        assert_eq!(
            terminal.hovered_link().map(|l| l.uri.as_str()),
            Some("https://evil.example/")
        );
        let label = strings::terminal_link_target(&overlay::display_uri(
            &terminal.hovered_link().expect("hovered").uri,
        ));
        assert!(label.contains("https://evil.example/") && !label.contains("good"));
        drop(terminal.view(TerminalTheme::default()));
    }

    #[test]
    fn hidden_cursor_draws_no_cursor_quads() {
        let mut terminal = terminal(2, 10);
        terminal.feed(b"ab");
        let visible = terminal.primitive(true);
        assert_eq!(
            visible.overlay.top, 1,
            "steady block cursor over an empty cell"
        );
        terminal.feed(b"\x1b[?25l");
        let hidden = terminal.primitive(true);
        assert_eq!(hidden.overlay.top, 0);
    }

    #[test]
    fn synchronized_output_holds_the_previous_frame() {
        let mut terminal = terminal(2, 10);
        terminal.feed(b"one");
        terminal.ensure_frame();
        terminal.feed(b"\x1b[?2026h two");
        terminal.ensure_frame();
        assert_eq!(
            terminal.render_stats().builds,
            1,
            "held while the host is mid-update"
        );
        assert!(terminal.wants_redraw());
        terminal.feed(b"\x1b[?2026l");
        terminal.ensure_frame();
        assert_eq!(terminal.render_stats().builds, 2);
    }

    #[test]
    fn scrolling_back_renders_history_rows() {
        let mut terminal = terminal(2, 10);
        terminal.feed(b"l1\r\nl2\r\nl3\r\nl4");
        terminal.scroll_display(-2);
        terminal.ensure_frame();
        {
            let shared = terminal.lock_shared();
            assert!(!shared.frame.cell(0, 1).expect("cell").glyph.is_empty());
            assert_eq!(shared.frame.top_abs, 0);
        }
        terminal.scroll_display(5);
        assert_eq!(
            terminal.top_abs(),
            2,
            "scrolling past the end follows the output again"
        );
    }

    #[test]
    fn a_scale_change_resets_the_atlas_and_rebuilds() {
        let mut terminal = terminal(2, 10);
        terminal.feed(b"abc");
        terminal.ensure_frame();
        let epoch = terminal.render.borrow().atlas.epoch();
        let before = terminal.lock_shared().metrics.expect("built");

        terminal.scale = 1.5;
        terminal.ensure_frame();
        let after = terminal.lock_shared().metrics.expect("rebuilt");
        assert!(after.height > before.height);
        assert!(terminal.render.borrow().atlas.epoch() > epoch);
        assert_eq!(
            terminal.lock_shared().atlas.epoch,
            terminal.render.borrow().atlas.epoch()
        );
    }

    #[test]
    fn a_family_change_resets_the_atlas_and_rebuilds() {
        let mut terminal = terminal(2, 10);
        terminal
            .fonts
            .with(|f| f.add_alias_family("Test Mono", true));
        terminal.feed(b"abc");
        terminal.ensure_frame();
        let epoch = terminal.render.borrow().atlas.epoch();
        let before = terminal.lock_shared().metrics.expect("built");

        terminal.set_font(TerminalFont {
            family: "Test Mono".to_owned(),
            ..TerminalFont::default()
        });
        terminal.ensure_frame();
        let after = terminal.lock_shared().metrics.expect("rebuilt");
        assert_ne!(after.family, before.family);
        assert_eq!((after.width, after.height), (before.width, before.height));
        assert!(terminal.render.borrow().atlas.epoch() > epoch);
        assert_eq!(
            terminal.lock_shared().atlas.epoch,
            terminal.render.borrow().atlas.epoch()
        );
    }

    #[test]
    fn set_font_changes_the_cell_size_and_the_grid_refits_without_losing_scrollback() {
        let mut terminal = terminal(10, 40);
        for n in 0..30 {
            terminal.feed(format!("line {n}\r\n").as_bytes());
        }
        let window = Size::new(400.0, 300.0);
        let (rows, cols) = terminal.fit(window, 1.0).expect("fits");
        terminal.resize(rows, cols);
        let history = terminal.scroll_metrics().expect("history").history;
        let before = terminal.measure(1.0);

        terminal.set_font(TerminalFont {
            size: 20.0,
            line_height: 1.2,
            letter_spacing: 1.0,
            ..TerminalFont::default()
        });
        let after = terminal.measure(1.0);
        assert!(after.width > before.width && after.height > before.height);
        let (new_rows, new_cols) = terminal.fit(window, 1.0).expect("fits");
        assert!(new_rows < rows && new_cols < cols, "fewer, larger cells");
        terminal.resize(new_rows, new_cols);
        assert_eq!(terminal.grid_size(), (new_rows, new_cols));
        let kept = terminal.scroll_metrics().map_or(0, |m| m.history);
        assert!(
            kept + new_rows as u64 >= history + rows as u64,
            "every row is still held, as history or on screen"
        );
    }

    fn zooming(percent: f32, min: f32, max: f32) -> Terminal {
        let mut terminal = terminal(10, 40);
        terminal.set_mouse_settings(&MouseSettings {
            zoom_percent_per_notch: percent,
            zoom_min_px: min,
            zoom_max_px: max,
            ..MouseSettings::default()
        });
        terminal
    }

    #[test]
    fn a_zoom_notch_is_the_configured_percent_of_the_size_and_at_least_a_pixel() {
        let mut terminal = zooming(50.0, 6.0, 72.0);
        assert_eq!(terminal.font().size, 14.0);
        send(&mut terminal, Kind::Zoom { steps: 1 });
        assert_eq!(terminal.font().size, 21.0);
        send(&mut terminal, Kind::Zoom { steps: -2 });
        assert_eq!(
            terminal.font().size,
            6.0,
            "21 - 11, then 10 - 5 held at the minimum"
        );

        let mut small = zooming(1.0, 6.0, 72.0);
        send(&mut small, Kind::Zoom { steps: 1 });
        assert_eq!(
            small.font().size,
            15.0,
            "one percent of 14 px is still a pixel"
        );
    }

    #[test]
    fn the_zoom_stops_at_the_configured_limits() {
        let mut terminal = zooming(10.0, 10.0, 18.0);
        send(&mut terminal, Kind::Zoom { steps: 50 });
        assert_eq!(terminal.font().size, 18.0);
        send(&mut terminal, Kind::Zoom { steps: -50 });
        assert_eq!(terminal.font().size, 10.0);
    }

    #[test]
    fn a_zoom_changes_the_cell_size_and_the_grid_refits() {
        let mut terminal = zooming(10.0, 6.0, 72.0);
        let window = Size::new(400.0, 300.0);
        let (rows, cols) = terminal.fit(window, 1.0).expect("fits");
        send(&mut terminal, Kind::Zoom { steps: 3 });
        let (zoomed_rows, zoomed_cols) = terminal.fit(window, 1.0).expect("fits");
        assert!(
            zoomed_rows < rows && zoomed_cols < cols,
            "fewer, larger cells"
        );
    }

    #[test]
    fn a_zoom_reset_returns_to_the_configured_size_and_a_new_configured_size_keeps_the_zoom() {
        let mut terminal = zooming(10.0, 6.0, 72.0);
        send(&mut terminal, Kind::Zoom { steps: 2 });
        assert_eq!(terminal.zoom(), Some(terminal.font().size));

        terminal.set_font(TerminalFont {
            size: 20.0,
            ..TerminalFont::default()
        });
        assert_eq!(
            terminal.font().size,
            17.0,
            "the zoom stays over a new configured size"
        );

        send(&mut terminal, Kind::ZoomReset);
        assert_eq!((terminal.font().size, terminal.zoom()), (20.0, None));
    }

    #[test]
    fn a_font_equal_to_the_current_one_changes_nothing() {
        let mut terminal = terminal(2, 10);
        terminal.ensure_frame();
        let generation = terminal.generation;
        terminal.set_font(TerminalFont::default());
        assert_eq!(terminal.generation, generation);
    }

    #[test]
    fn bold_is_bright_maps_ansi_colors_and_the_weight_switch_drops_the_bold_glyphs() {
        let build = |font: TerminalFont| {
            let mut terminal = terminal(1, 10);
            terminal.set_font(font);
            terminal.feed(b"\x1b[1;31mA\x1b[0m\x1b[1;38;5;1mB\x1b[0m\x1b[1;91mC");
            terminal.ensure_frame();
            let shared = terminal.lock_shared();
            shared.frame.cells[..3].to_vec()
        };
        let plain = build(TerminalFont::default());
        let bright = build(TerminalFont {
            bold_is_bright: true,
            ..TerminalFont::default()
        });
        assert_ne!(plain[0].fg, bright[0].fg, "bold red takes bright red");
        assert_eq!(bright[0].fg, bright[2].fg, "and equals SGR 91");
        assert_eq!(bright[1].fg, bright[2].fg, "also through an indexed color");
        assert_eq!(plain[2].fg, bright[2].fg, "already bright colors stay");

        let glyphs = |font: TerminalFont| {
            let mut terminal = terminal(1, 10);
            terminal.set_font(font);
            terminal.feed(b"A\x1b[1mA");
            terminal.ensure_frame();
            let shared = terminal.lock_shared();
            (shared.frame.cells[0].glyph, shared.frame.cells[1].glyph)
        };
        let (regular, bold) = glyphs(TerminalFont::default());
        assert_ne!(regular, bold, "bold text has its own glyph");
        let (regular, bold) = glyphs(TerminalFont {
            bold_uses_bold_weight: false,
            ..TerminalFont::default()
        });
        assert_eq!(regular, bold, "bold text shares the regular glyph");
    }

    #[test]
    fn dropping_a_terminal_releases_its_gpu_token() {
        let terminal = terminal(2, 10);
        let primitive = terminal.primitive(true);
        assert!(primitive.token.upgrade().is_some());
        drop(terminal);
        assert!(
            primitive.token.upgrade().is_none(),
            "pipeline trim frees its GPU resources"
        );
    }

    #[test]
    fn theme_changes_reach_the_palette_base() {
        let mut terminal = terminal(2, 10);
        let theme = TerminalTheme {
            background: Rgb::new(1, 2, 3),
            ..TerminalTheme::default()
        };
        let widget = TerminalWidget {
            terminal: &terminal,
            theme,
        };
        let message = widget.message(Kind::Sync(SyncRequest {
            theme: Some(theme),
            ..SyncRequest::default()
        }));
        terminal.update(message);
        assert_eq!(
            terminal.parser.palette().get(ColorSlot::Background),
            Rgb::new(1, 2, 3)
        );
        terminal.ensure_frame();
        assert_eq!(terminal.lock_shared().underlay, [1, 2, 3, 255]);
    }

    #[test]
    fn a_theme_override_survives_app_theme_syncs_except_a_high_contrast_one() {
        let mut terminal = terminal(2, 10);
        let profile = TerminalTheme {
            background: Rgb::new(1, 2, 3),
            ansi: Some([Rgb::new(9, 8, 7); 16]),
            ..TerminalTheme::default()
        };
        let app = TerminalTheme {
            background: Rgb::new(40, 40, 40),
            ..TerminalTheme::default()
        };
        let high = TerminalTheme {
            background: Rgb::new(0, 0, 0),
            ansi: Some([Rgb::new(255, 255, 255); 16]),
            high_contrast: true,
            ..TerminalTheme::default()
        };
        terminal.set_theme_override(Some(profile));
        let sync = |terminal: &mut Terminal, app: TerminalTheme| {
            let theme = terminal.effective_theme(app);
            let widget = TerminalWidget {
                terminal: &*terminal,
                theme,
            };
            let request = widget.sync_request(Rectangle::with_size(Size::ZERO), None);
            let message = widget.message(Kind::Sync(request));
            terminal.update(message);
        };
        let seen = |terminal: &Terminal| {
            let palette = terminal.parser.palette();
            (
                palette.get(ColorSlot::Background),
                palette.get(ColorSlot::Indexed(1)),
            )
        };

        sync(&mut terminal, app);
        assert_eq!(seen(&terminal), (Rgb::new(1, 2, 3), Rgb::new(9, 8, 7)));

        sync(&mut terminal, high);
        assert_eq!(
            seen(&terminal),
            (Rgb::new(0, 0, 0), Rgb::new(255, 255, 255))
        );

        sync(&mut terminal, app);
        assert_eq!(seen(&terminal), (Rgb::new(1, 2, 3), Rgb::new(9, 8, 7)));

        terminal.set_theme_override(None);
        sync(&mut terminal, app);
        assert_eq!(seen(&terminal).0, Rgb::new(40, 40, 40));
    }

    #[test]
    fn a_theme_with_ansi_colors_reaches_the_palette_and_leaving_it_restores_xterm() {
        let mut terminal = terminal(2, 10);
        let sync = |terminal: &mut Terminal, theme: TerminalTheme| {
            let widget = TerminalWidget {
                terminal: &*terminal,
                theme,
            };
            let message = widget.message(Kind::Sync(SyncRequest {
                theme: Some(theme),
                ..SyncRequest::default()
            }));
            terminal.update(message);
        };
        let ansi =
            |terminal: &Terminal, n: u8| terminal.parser.palette().get(ColorSlot::Indexed(n));
        let xterm_red = ansi(&terminal, 1);
        let custom = TerminalTheme {
            ansi: Some([Rgb::new(9, 8, 7); 16]),
            ..TerminalTheme::default()
        };

        sync(&mut terminal, custom);
        assert!((0..16).all(|n| ansi(&terminal, n) == Rgb::new(9, 8, 7)));
        assert_eq!(
            ansi(&terminal, 16),
            Rgb::new(0, 0, 0),
            "the cube is not touched"
        );

        sync(&mut terminal, TerminalTheme::default());
        assert_eq!(ansi(&terminal, 1), xterm_red);
        assert_eq!(ansi(&terminal, 15), Rgb::new(255, 255, 255));
    }

    #[test]
    fn the_shader_is_valid_wgsl() {
        use iced::wgpu::naga;
        let module = naga::front::wgsl::parse_str(include_str!("shader.wgsl")).expect("parses");
        naga::valid::Validator::new(
            naga::valid::ValidationFlags::all(),
            naga::valid::Capabilities::empty(),
        )
        .validate(&module)
        .expect("validates");
    }

    #[test]
    fn the_demo_stream_renders() {
        let mut terminal = terminal(24, 80);
        terminal.feed(&demo::stream());
        terminal.ensure_frame();
        assert!(!terminal.lock_shared().frame.link_table.is_empty());
        assert_eq!(terminal.render_stats().glyphs_dropped, 0);
    }

    // --- Input, IME and clipboard ---

    use super::clipboard::{PASTE_CHUNK_BYTES, PASTE_END, PASTE_START};
    use super::input::PointerInput;
    use transitus_term::gate::{ClipboardRead, ClipboardWrite, Query};
    use transitus_term::osc::Hyperlink as Link;

    /// Records what the terminal sends to the host; `room` caps what one chunk may take.
    #[derive(Clone, Default)]
    struct Recorder {
        bytes: Arc<Mutex<Vec<u8>>>,
        room: Option<usize>,
    }

    impl Recorder {
        fn take(&self) -> Vec<u8> {
            std::mem::take(&mut *self.bytes.lock().expect("lock"))
        }
    }

    impl InputSink for Recorder {
        fn send(&mut self, bytes: &[u8]) {
            self.bytes.lock().expect("lock").extend_from_slice(bytes);
        }

        fn room(&self) -> usize {
            self.room.unwrap_or(usize::MAX)
        }
    }

    impl ReplyChannel for Recorder {
        fn send(&mut self, bytes: &[u8]) {
            self.bytes.lock().expect("lock").extend_from_slice(bytes);
        }
    }

    #[derive(Clone, Default)]
    struct Opened(Arc<Mutex<Vec<String>>>);

    impl LinkOpener for Opened {
        fn open(&mut self, uri: &str) -> std::io::Result<()> {
            self.0.lock().expect("lock").push(uri.to_owned());
            Ok(())
        }
    }

    fn wired(rows: usize, cols: usize, gate: Box<dyn SecurityGate>) -> (Terminal, Recorder) {
        let mut terminal = deterministic(Terminal::with_fonts(
            TerminalConfig {
                rows,
                cols,
                ..TerminalConfig::default()
            },
            gate,
            Box::new(NullReply),
            Fonts::embedded(),
        ));
        let sink = Recorder::default();
        terminal.set_input_sink(Box::new(sink.clone()));
        (terminal, sink)
    }

    fn send(terminal: &mut Terminal, kind: Kind) -> Option<Event> {
        let message = Message {
            id: terminal.id,
            kind,
        };
        terminal.update(message)
    }

    fn click(terminal: &mut Terminal, action: MouseAction, row: usize, col: usize, clicks: u8) {
        click_with(terminal, action, row, col, clicks, Mods::NONE);
    }

    fn click_with(
        terminal: &mut Terminal,
        action: MouseAction,
        row: usize,
        col: usize,
        clicks: u8,
        mods: Mods,
    ) {
        let input = PointerInput {
            action,
            clicks,
            cell: PointerCell {
                row,
                col,
                boundary: col,
            },
            mods,
        };
        send(terminal, Kind::Pointer(input));
    }

    #[test]
    fn a_word_selection_survives_resize_and_reflow() {
        let (mut terminal, _) = wired(4, 20, Box::new(EscapePolicy::default()));
        // "target" wraps across rows 0 and 1 at 20 columns.
        terminal.feed(b"alpha beta gamma tar");
        terminal.feed(b"get delta");

        // A triple click takes the whole soft-wrapped line; copy-on-select also fills the
        // clipboard.
        terminal.set_input_config(InputConfig {
            copy_on_select: true,
            ..InputConfig::default()
        });
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            1,
            1,
            3,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            1,
            1,
            1,
        );
        let kinds: Vec<_> = terminal
            .take_clipboard_writes()
            .into_iter()
            .map(|w| (w.kind, w.text))
            .collect();
        let line = "alpha beta gamma target delta".to_owned();
        assert_eq!(
            kinds,
            [
                (ClipboardKind::Standard, line.clone()),
                (ClipboardKind::Primary, line)
            ]
        );
        terminal.set_input_config(InputConfig {
            copy_on_select: false,
            ..InputConfig::default()
        });

        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            18,
            2,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            0,
            18,
            1,
        );
        assert_eq!(terminal.selection_text().as_deref(), Some("target"));
        let writes = terminal.take_clipboard_writes();
        assert_eq!(
            writes,
            [PendingWrite {
                kind: ClipboardKind::Primary,
                text: "target".to_owned()
            }],
            "a finished selection becomes the primary selection only"
        );

        // Narrower, then wider: the anchors follow the text through both reflows.
        for cols in [7, 33] {
            send(
                &mut terminal,
                Kind::Sync(SyncRequest {
                    grid: Some((4, cols)),
                    ..SyncRequest::default()
                }),
            );
            while terminal.reflow_pending() {
                terminal.parser.reflow_step(REFLOW_STEP_ROWS);
            }
            assert_eq!(
                terminal.selection_text().as_deref(),
                Some("target"),
                "at {cols} columns"
            );
        }
    }

    #[test]
    fn a_block_selection_copies_columns_and_is_cleared_by_a_resize() {
        let (mut terminal, _) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"abcdef\r\n123456\r\nABCDEF");
        let alt = Mods {
            alt: true,
            ..Mods::NONE
        };
        click_with(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            1,
            1,
            alt,
        );
        click_with(
            &mut terminal,
            MouseAction::Motion(Some(MouseButton::Left)),
            2,
            4,
            1,
            alt,
        );
        click_with(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            2,
            4,
            1,
            alt,
        );
        assert_eq!(terminal.selection_text().as_deref(), Some("bcd\n234\nBCD"));
        send(&mut terminal, Kind::Copy);
        let texts: Vec<_> = terminal
            .take_clipboard_writes()
            .into_iter()
            .map(|w| (w.kind, w.text))
            .collect();
        assert_eq!(
            texts.last(),
            Some(&(ClipboardKind::Standard, "bcd\n234\nBCD".to_owned()))
        );
        send(
            &mut terminal,
            Kind::Sync(SyncRequest {
                grid: Some((4, 10)),
                ..SyncRequest::default()
            }),
        );
        assert_eq!(terminal.selection_text(), None);
    }

    const REVIEWED: &str = "echo a\necho b\x1b[201~; rm -rf ~\n";

    #[test]
    fn a_multiline_paste_waits_for_review_and_sends_nothing() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?2004h");
        send(&mut terminal, Kind::Paste(REVIEWED.to_owned()));

        assert!(sink.take().is_empty(), "nothing is sent before the review");
        let paste = terminal.pending_paste().expect("waiting for review");
        assert!(paste.is_bracketed());
        assert_eq!(paste.lines(), 2);
        assert!(
            terminal.prompt().is_none(),
            "the app asks, not the terminal"
        );

        // One review at a time: a second paste does not replace the first.
        send(&mut terminal, Kind::Paste("other\nlines".to_owned()));
        assert_eq!(
            terminal.pending_paste().map(PreparedPaste::text),
            Some("echo a\recho b[201~; rm -rf ~\r")
        );
        assert!(sink.take().is_empty());
    }

    #[test]
    fn resolving_with_the_original_text_sends_exactly_what_was_pasted() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?2004h");
        send(&mut terminal, Kind::Paste(REVIEWED.to_owned()));
        let original = terminal
            .pending_paste()
            .map(|paste| paste.text().to_owned());

        terminal.resolve_paste(original);

        assert_eq!(
            sink.take(),
            b"\x1b[200~echo a\recho b[201~; rm -rf ~\r\x1b[201~".to_vec()
        );
        assert!(terminal.pending_paste().is_none());
    }

    #[test]
    fn resolving_with_edited_text_sends_the_edit_sanitised() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?2004h");
        send(&mut terminal, Kind::Paste("one\ntwo\n".to_owned()));

        terminal.resolve_paste(Some("ls\r\n\x1b[201~echo\t\u{7}ok\x1b".to_owned()));

        assert_eq!(
            sink.take(),
            b"\x1b[200~ls\r[201~echo\tok\x1b[201~".to_vec(),
            "line breaks are CR, ESC and controls are gone, the markers are ours"
        );

        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
        terminal.resolve_paste(Some(String::new()));
        assert!(sink.take().is_empty(), "an emptied edit sends nothing");
        assert!(terminal.pending_paste().is_none());
    }

    #[test]
    fn an_edit_over_the_size_limit_is_refused_with_a_notice() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));

        terminal.resolve_paste(Some("x".repeat(clipboard::MAX_PASTE_BYTES + 1)));

        assert!(sink.take().is_empty());
        assert!(matches!(
            terminal.prompt(),
            Some(Prompt::PasteTooLarge { .. })
        ));
    }

    #[test]
    fn resolving_none_sends_nothing() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));

        terminal.resolve_paste(None);

        assert!(sink.take().is_empty());
        assert!(terminal.pending_paste().is_none());
        terminal.resolve_paste(Some("late".to_owned()));
        assert!(sink.take().is_empty(), "nothing is waiting any more");
    }

    #[test]
    fn a_single_line_paste_and_a_disabled_setting_send_at_once() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));

        // A single line goes straight out; without DECSET 2004 it is not wrapped.
        send(&mut terminal, Kind::Paste("uname -a".to_owned()));
        assert_eq!(sink.take(), b"uname -a".to_vec());
        assert!(terminal.pending_paste().is_none());

        terminal.set_input_config(InputConfig {
            confirm_multiline_paste: false,
            ..InputConfig::default()
        });
        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
        assert_eq!(sink.take(), b"one\rtwo".to_vec());
        assert!(terminal.pending_paste().is_none());
    }

    #[test]
    fn a_review_resolved_after_bracketed_mode_changed_uses_the_mode_now() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?2004h");
        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
        assert!(
            terminal
                .pending_paste()
                .is_some_and(PreparedPaste::is_bracketed)
        );

        terminal.feed(b"\x1b[?2004l");
        terminal.resolve_paste(Some("one\ntwo".to_owned()));
        assert_eq!(sink.take(), b"one\rtwo".to_vec(), "not wrapped any more");

        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
        assert!(
            terminal
                .pending_paste()
                .is_some_and(|paste| !paste.is_bracketed())
        );
        terminal.feed(b"\x1b[?2004h");
        terminal.resolve_paste(Some("one\ntwo".to_owned()));
        assert_eq!(sink.take(), b"\x1b[200~one\rtwo\x1b[201~".to_vec());
    }

    #[test]
    fn cancelling_a_large_paste_stops_it_and_ends_bracketed_mode() {
        let (mut terminal, mut sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        sink.room = Some(PASTE_CHUNK_BYTES);
        terminal.set_input_sink(Box::new(sink.clone()));
        terminal.feed(b"\x1b[?2004h");
        let text = "x".repeat(20 * PASTE_CHUNK_BYTES);
        send(&mut terminal, Kind::Paste(text.clone()));
        let first = sink.take();
        assert_eq!(first.len(), PASTE_CHUNK_BYTES, "one chunk right away");
        assert!(first.starts_with(PASTE_START));
        send(&mut terminal, Kind::PasteTick);
        assert_eq!(sink.take().len(), PASTE_CHUNK_BYTES);
        assert_eq!(
            terminal.paste_progress(),
            Some((2 * PASTE_CHUNK_BYTES, text.len() + 12))
        );
        drop(terminal.view(TerminalTheme::default()));

        // Typed during the paste: held back, not interleaved.
        send(&mut terminal, Kind::Input(b"q".to_vec()));
        assert!(sink.take().is_empty());

        send(&mut terminal, Kind::CancelPaste);
        assert_eq!(
            sink.take(),
            [PASTE_END, b"q"].concat(),
            "the end marker, then the held-back key"
        );
        assert_eq!(terminal.paste_progress(), None);
        send(&mut terminal, Kind::PasteTick);
        assert!(sink.take().is_empty(), "no bytes after the cancel");
        send(&mut terminal, Kind::Input(b"ls\r".to_vec()));
        assert_eq!(sink.take(), b"ls\r".to_vec(), "the session is usable again");

        // A paste that runs to the end sends every byte exactly once.
        send(&mut terminal, Kind::Paste(text.clone()));
        let mut all = sink.take();
        while terminal.paste_progress().is_some() {
            send(&mut terminal, Kind::PasteTick);
            all.extend(sink.take());
        }
        assert_eq!(all, [PASTE_START, text.as_bytes(), PASTE_END].concat());
    }

    #[test]
    fn a_paste_pauses_behind_a_modal_dialog_and_resumes_with_identical_bytes() {
        let (mut terminal, mut sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        sink.room = Some(PASTE_CHUNK_BYTES);
        terminal.set_input_sink(Box::new(sink.clone()));
        terminal.feed(b"\x1b[?2004h");
        let text = "x".repeat(5 * PASTE_CHUNK_BYTES);
        send(&mut terminal, Kind::Paste(text.clone()));
        let mut all = sink.take();
        assert_eq!(all.len(), PASTE_CHUNK_BYTES);

        terminal.set_modal(true);
        for _ in 0..3 {
            send(&mut terminal, Kind::PasteTick);
        }
        assert!(sink.take().is_empty(), "nothing is typed behind the dialog");
        assert_eq!(
            terminal.paste_progress().map(|(sent, _)| sent),
            Some(PASTE_CHUNK_BYTES)
        );
        drop(terminal.view(TerminalTheme::default()));
        // Typed meanwhile (by a sender, not the keyboard) still waits behind the paste.
        send(&mut terminal, Kind::Input(b"q".to_vec()));
        assert!(sink.take().is_empty());

        terminal.set_modal(false);
        all.extend(sink.take());
        while terminal.paste_progress().is_some() {
            send(&mut terminal, Kind::PasteTick);
            all.extend(sink.take());
        }
        assert_eq!(
            all,
            [PASTE_START, text.as_bytes(), PASTE_END, b"q"].concat(),
            "every byte once, in order, the held key last"
        );
    }

    #[test]
    fn a_paste_started_under_a_modal_dialog_waits_for_it() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.set_input_sink(Box::new(sink.clone()));
        terminal.set_modal(true);
        terminal.paste("one line");
        assert!(sink.take().is_empty());
        assert!(terminal.paste_progress().is_some());

        terminal.set_modal(false);
        assert_eq!(sink.take(), b"one line".to_vec());
        assert_eq!(terminal.paste_progress(), None);
    }

    #[test]
    fn osc52_writes_follow_the_gate_verdict_and_confirm_shows_the_data() {
        use transitus_core::settings::Osc52Policy;

        let (mut prompt, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Prompt)));
        // "hello" in base64, clipboard and primary targets.
        prompt.feed(b"\x1b]52;cp;aGVsbG8=\x07");
        assert!(
            prompt.take_clipboard_writes().is_empty(),
            "not before the user accepts"
        );
        assert_eq!(
            prompt.prompt(),
            Some(&Prompt::ClipboardWrite {
                kinds: vec![ClipboardKind::Standard, ClipboardKind::Primary],
                targets: "cp".to_owned(),
                text: "hello".to_owned(),
            })
        );
        drop(prompt.view(TerminalTheme::default()));
        send(&mut prompt, Kind::Prompt(true));
        let written: Vec<_> = prompt
            .take_clipboard_writes()
            .into_iter()
            .map(|w| (w.kind, w.text))
            .collect();
        assert_eq!(
            written,
            [
                (ClipboardKind::Standard, "hello".to_owned()),
                (ClipboardKind::Primary, "hello".to_owned())
            ]
        );
        prompt.feed(b"\x1b]52;c;aGVsbG8=\x07");
        send(&mut prompt, Kind::Prompt(false));
        assert!(prompt.take_clipboard_writes().is_empty(), "declined");

        let (mut allow, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Allow)));
        allow.feed(b"\x1b]52;c;aGVsbG8=\x07\x07");
        assert!(allow.prompt().is_none());
        assert_eq!(
            allow.take_clipboard_writes(),
            [PendingWrite {
                kind: ClipboardKind::Standard,
                text: "hello".to_owned()
            }]
        );
        assert_eq!(allow.drain_events().collect::<Vec<_>>(), [TermEvent::Bell]);

        let (mut deny, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Deny)));
        deny.feed(b"\x1b]52;c;aGVsbG8=\x07");
        assert!(deny.prompt().is_none() && deny.take_clipboard_writes().is_empty());
    }

    #[test]
    fn osc52_allow_confirms_a_multi_line_write() {
        use transitus_core::settings::Osc52Policy;

        let (mut terminal, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Allow)));
        // "a\nb" in base64.
        terminal.feed(b"\x1b]52;c;YQpi\x07");
        assert!(terminal.take_clipboard_writes().is_empty());
        assert!(matches!(
            terminal.prompt(),
            Some(Prompt::ClipboardWrite { text, .. }) if text == "a\nb"
        ));
    }

    #[test]
    fn osc52_writes_from_an_unfocused_terminal_are_dropped() {
        use transitus_core::settings::Osc52Policy;

        for policy in [Osc52Policy::Allow, Osc52Policy::Prompt] {
            let (mut terminal, _) = wired(2, 20, Box::new(EscapePolicy::new(policy)));
            terminal.set_focused(false);
            terminal.feed(b"\x1b]52;c;aGVsbG8=\x07");
            assert!(terminal.prompt().is_none(), "{policy:?}");
            assert!(terminal.take_clipboard_writes().is_empty(), "{policy:?}");

            terminal.set_focused(true);
            terminal.feed(b"\x1b]52;c;aGVsbG8=\x07");
            assert!(
                terminal.prompt().is_some() || !terminal.take_clipboard_writes().is_empty(),
                "{policy:?}: focused again"
            );
        }
    }

    /// A gate that allows everything, to prove the terminal itself never answers a clipboard
    /// read (the real policy already denies them).
    struct AllowAll;

    impl SecurityGate for AllowAll {
        fn clipboard_write(&mut self, _: &ClipboardWrite) -> Verdict {
            Verdict::Allow
        }
        fn clipboard_read(&mut self, _: &ClipboardRead) -> Verdict {
            Verdict::Allow
        }
        fn reply(&mut self, _: &Query<'_>, _: &[u8]) -> bool {
            true
        }
        fn hyperlink_activate(&mut self, _: &Link) -> Verdict {
            Verdict::Allow
        }
    }

    #[test]
    fn clipboard_reads_are_never_answered() {
        let replies = Recorder::default();
        let mut terminal = Terminal::with_fonts(
            TerminalConfig::default(),
            Box::new(AllowAll),
            Box::new(replies.clone()),
            Fonts::embedded(),
        );
        let sink = Recorder::default();
        terminal.set_input_sink(Box::new(sink.clone()));
        terminal.feed(b"\x1b]52;c;?\x07");
        assert!(replies.take().is_empty(), "no reply to the host");
        assert!(sink.take().is_empty());
        assert!(terminal.prompt().is_none() && terminal.take_clipboard_writes().is_empty());
        assert_eq!(terminal.drain_events().count(), 0);
    }

    #[test]
    fn ctrl_click_on_a_link_confirms_with_the_stored_uri() {
        let (mut terminal, _) = wired(2, 40, Box::new(EscapePolicy::default()));
        let opened = Opened::default();
        terminal.set_link_opener(Box::new(opened.clone()));
        terminal.feed(b"\x1b]8;;https://evil.example/\x1b\\https://good.example\x1b]8;;\x1b\\ ");
        terminal.feed(b"\x1b]8;;file:///etc/passwd\x1b\\notes\x1b]8;;\x1b\\");
        let ctrl = Mods {
            ctrl: true,
            ..Mods::NONE
        };
        // A plain click selects; only Ctrl+click activates.
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            3,
            1,
        );
        assert!(terminal.prompt().is_none());
        click_with(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            3,
            1,
            ctrl,
        );
        assert_eq!(
            terminal.prompt(),
            Some(&Prompt::OpenLink {
                uri: "https://evil.example/".to_owned()
            })
        );
        assert!(
            opened.0.lock().expect("lock").is_empty(),
            "not before the user accepts"
        );
        send(&mut terminal, Kind::Prompt(true));
        assert_eq!(*opened.0.lock().expect("lock"), ["https://evil.example/"]);

        click_with(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            22,
            1,
            ctrl,
        );
        assert_eq!(
            terminal.prompt(),
            Some(&Prompt::LinkRefused {
                uri: "file:///etc/passwd".to_owned()
            })
        );
        drop(terminal.view(TerminalTheme::default()));
        send(&mut terminal, Kind::Prompt(true));
        assert_eq!(opened.0.lock().expect("lock").len(), 1, "never opened");
    }

    // --- Renderer without shaders ---

    #[test]
    fn without_shaders_the_terminal_says_it_waits_for_the_graphics_device() {
        use crate::panels::focus_probe::Probe;

        let terminal = terminal(3, 20);
        let waiting = |shaders| {
            Probe::new(terminal.view_with(TerminalTheme::default(), shaders))
                .texts()
                .contains(&strings::WAITING_FOR_GRAPHICS_DEVICE.to_owned())
        };
        assert!(waiting(false));
        assert!(!waiting(true), "with shaders the view is unchanged");
    }

    // --- Context menu ---

    use crate::widgets::annotated::probe::collect;
    use crate::widgets::context_menu::MenuNode;

    /// The open menu's items as its view reports them: label, enabled and the reason.
    fn menu_items(terminal: &Terminal) -> Vec<(String, bool, Option<String>)> {
        collect::<MenuNode, Message>(terminal.view(TerminalTheme::default()))
            .into_iter()
            .filter_map(|node| match node {
                MenuNode::Item {
                    label,
                    enabled,
                    reason,
                    ..
                } => Some((label, enabled, reason)),
                MenuNode::Menu { .. } => None,
            })
            .collect()
    }

    fn labels(items: &[(String, bool, Option<String>)]) -> Vec<&str> {
        items.iter().map(|(label, ..)| label.as_str()).collect()
    }

    /// The middle of the cell at (`row`, `col`), relative to the widget.
    fn cell_point(terminal: &Terminal, row: usize, col: usize) -> Point {
        terminal.ensure_frame();
        let geometry = terminal.geometry().expect("the frame is built");
        geometry.cell_rect(row, col, 1).center()
    }

    #[test]
    fn the_menu_enables_copy_with_a_selection_and_clear_with_history() {
        let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"one two\r\n");
        send(&mut terminal, Kind::MenuOpen(Point::new(10.0, 10.0)));

        let reason = |text: &str| Some(text.to_owned());
        assert_eq!(
            menu_items(&terminal),
            [
                (
                    "Copy".to_owned(),
                    false,
                    reason(strings::TERMINAL_MENU_NO_SELECTION)
                ),
                ("Paste".to_owned(), true, None),
                ("Select all".to_owned(), true, None),
                (
                    "Clear scrollback".to_owned(),
                    false,
                    reason(strings::TERMINAL_MENU_NO_SCROLLBACK)
                ),
            ]
        );

        send(&mut terminal, Kind::MenuClose);
        assert!(menu_items(&terminal).is_empty(), "closed: no items");
        terminal.feed(b"three\r\nfour\r\nfive\r\n");
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            1,
            2,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            0,
            1,
            1,
        );
        send(&mut terminal, Kind::MenuOpen(Point::new(10.0, 10.0)));
        let items = menu_items(&terminal);
        assert!(items[0].1, "Copy has a selection to copy: {items:?}");
        assert!(items[3].1, "Clear scrollback has history to clear");
    }

    #[test]
    fn open_link_is_offered_over_a_link_only_and_asks_the_gate() {
        let (mut terminal, _) = wired(2, 40, Box::new(EscapePolicy::default()));
        let opened = Opened::default();
        terminal.set_link_opener(Box::new(opened.clone()));
        terminal
            .feed(b"\x1b]8;;https://evil.example/\x1b\\https://good.example\x1b]8;;\x1b\\ plain");

        let beside = cell_point(&terminal, 0, 30);
        send(&mut terminal, Kind::MenuOpen(beside));
        assert_eq!(
            labels(&menu_items(&terminal)),
            ["Copy", "Paste", "Select all", "Clear scrollback"]
        );
        send(&mut terminal, Kind::MenuClose);

        let on_link = cell_point(&terminal, 0, 3);
        send(&mut terminal, Kind::MenuOpen(on_link));
        let items = menu_items(&terminal);
        assert_eq!(labels(&items).last(), Some(&"Open link"));
        assert!(items.last().is_some_and(|item| item.1));

        send(&mut terminal, Kind::MenuOpenLink);
        send(&mut terminal, Kind::MenuClose);
        assert_eq!(
            terminal.prompt(),
            Some(&Prompt::OpenLink {
                uri: "https://evil.example/".to_owned()
            }),
            "the gate's confirmation shows the stored uri"
        );
        assert!(opened.0.lock().expect("lock").is_empty());
        assert_eq!(terminal.menu.link(), None, "closing forgets the link");
    }

    #[test]
    fn the_menu_opens_at_the_cursor_cell_and_not_over_a_confirmation() {
        let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b]8;;https://example.org/\x1b\\ab\x1b]8;;\x1b\\");
        terminal.ensure_frame();
        terminal.feed(b"\x1b[1;2H");
        send(&mut terminal, Kind::MenuOpenAtCursor);
        assert!(terminal.menu.is_open());
        assert!(
            terminal.menu.link().is_some(),
            "the cursor is on the link's cell"
        );
        send(&mut terminal, Kind::MenuClose);

        terminal.push_prompt(Prompt::PasteTooLarge { bytes: 1 });
        send(&mut terminal, Kind::MenuOpenAtCursor);
        send(&mut terminal, Kind::MenuOpen(Point::new(10.0, 10.0)));
        assert!(
            !terminal.menu.is_open(),
            "a confirmation waits for its answer"
        );
    }

    #[test]
    fn select_all_covers_history_and_screen_up_to_the_last_text() {
        let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
        send(&mut terminal, Kind::SelectAll);
        assert_eq!(terminal.selection_text(), None, "nothing to select");

        terminal.feed(b"one\r\ntwo\r\nthree\r\nfour\r\nfive");
        assert!(!terminal.parser.scrollback().is_empty());
        send(&mut terminal, Kind::SelectAll);
        assert_eq!(
            terminal.selection_text().as_deref(),
            Some("one\ntwo\nthree\nfour\nfive")
        );

        send(&mut terminal, Kind::Copy);
        let writes = terminal.take_clipboard_writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].text, "one\ntwo\nthree\nfour\nfive");
    }

    #[test]
    fn clear_scrollback_keeps_the_screen_and_returns_to_the_live_view() {
        let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"one\r\ntwo\r\nthree\r\nfour\r\nfive");
        terminal.scroll_display(-2);
        assert_ne!(terminal.top_abs(), terminal.live_abs());
        send(&mut terminal, Kind::SelectAll);

        send(&mut terminal, Kind::ClearScrollback);

        assert!(terminal.parser.scrollback().is_empty());
        assert_eq!(
            terminal.top_abs(),
            terminal.live_abs(),
            "follows the output"
        );
        assert_eq!(terminal.selection_text(), None);
        let screen: Vec<String> = terminal
            .parser
            .grid()
            .visible_rows()
            .map(|row| row.text().trim_end().to_owned())
            .collect();
        assert_eq!(screen, ["three", "four", "five"]);
        send(&mut terminal, Kind::SelectAll);
        assert_eq!(
            terminal.selection_text().as_deref(),
            Some("three\nfour\nfive"),
            "history gone, abs rows still consistent"
        );
    }

    /// Runs the widget's redraw handling at `now` and returns the time it asked to be redrawn
    /// at, if it asked for a timer.
    fn blink_timer(
        terminal: &mut Terminal,
        state: &mut WidgetState,
        now: Instant,
    ) -> Option<Instant> {
        if terminal.theme.is_none() {
            terminal.apply_theme(TerminalTheme::default());
        }
        terminal.ensure_frame();
        let size = {
            let mut shared = terminal.lock_shared();
            shared.observed_scale = Some(terminal.scale);
            let metrics = shared.metrics.expect("built");
            let pad = 2.0 * f32::from(shared.padding);
            let (rows, cols) = terminal.grid_size();
            Size::new(
                cols as f32 * f32::from(metrics.width) + pad + f32::from(gutter_px(terminal.scale)),
                rows as f32 * f32::from(metrics.height) + pad,
            )
        };
        let widget = TerminalWidget {
            terminal,
            theme: TerminalTheme::default(),
        };
        let action = widget.on_redraw(state, now, Rectangle::new(Point::ORIGIN, size));
        match action.map(shader::Action::into_inner) {
            Some((None, window::RedrawRequest::At(at), _)) => Some(at),
            Some((message, request, _)) => panic!("unexpected {message:?} {request:?}"),
            None => None,
        }
    }

    #[test]
    fn blink_redraws_run_only_while_a_blinking_cell_is_visible() {
        let mut terminal = terminal(4, 20);
        let mut state = WidgetState::default();
        let start = Instant::now();

        terminal.feed(b"plain text");
        assert_eq!(
            blink_timer(&mut terminal, &mut state, start),
            None,
            "nothing blinks: no timer"
        );

        terminal.feed(b"\r\n\x1b[5mblink\x1b[0m");
        assert_eq!(
            blink_timer(&mut terminal, &mut state, start),
            Some(start + BLINK_INTERVAL)
        );
        assert!(!state.text_hidden, "output restarts the blink shown");

        let off = start + BLINK_INTERVAL;
        assert_eq!(
            blink_timer(&mut terminal, &mut state, off),
            Some(off + BLINK_INTERVAL)
        );
        assert!(state.text_hidden);
        let on = off + BLINK_INTERVAL;
        assert_eq!(
            blink_timer(&mut terminal, &mut state, on),
            Some(on + BLINK_INTERVAL)
        );
        assert!(!state.text_hidden);

        terminal.feed(b"\x1b[2J\x1b[Hplain");
        assert_eq!(
            blink_timer(&mut terminal, &mut state, on),
            None,
            "the blinking cell was erased: the timer stops"
        );
    }

    #[test]
    fn blinking_text_stays_drawn_when_the_unit_is_off_or_the_os_asks_for_reduced_motion() {
        let mut terminal = terminal(4, 20);
        terminal.feed(b"\x1b[5mblink");
        let mut state = WidgetState::default();
        let start = Instant::now();
        let off = start + BLINK_INTERVAL;
        blink_timer(&mut terminal, &mut state, start);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
        assert!(state.text_hidden);

        terminal.set_text_blink(false);
        assert_eq!(blink_timer(&mut terminal, &mut state, off), None);
        assert!(!state.text_hidden, "steady");
        terminal.set_text_blink(true);

        terminal.set_reduced_motion(true);
        let mut state = WidgetState::default();
        assert_eq!(blink_timer(&mut terminal, &mut state, off), None);
        assert!(!state.text_hidden);
        let widget = TerminalWidget {
            terminal: &terminal,
            theme: TerminalTheme::default(),
        };
        let drawn = shader::Program::draw(
            &widget,
            &state,
            mouse::Cursor::Unavailable,
            Rectangle::default(),
        );
        assert!(!drawn.blink_off);

        terminal.set_reduced_motion(false);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    }

    #[test]
    fn the_cursor_and_the_text_blink_together_and_independently() {
        let mut terminal = terminal(4, 20);
        terminal.set_focused(true);
        terminal.set_default_cursor_blink(true);
        terminal.feed(b"plain");
        let mut state = WidgetState::default();
        let start = Instant::now();
        let off = start + BLINK_INTERVAL;

        blink_timer(&mut terminal, &mut state, start);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
        assert!(state.cursor_hidden, "the cursor blinks");
        assert!(!state.text_hidden, "no blinking text on screen");

        terminal.set_reduced_motion(true);
        terminal.feed(b" \x1b[5mblink");
        let mut state = WidgetState::default();
        blink_timer(&mut terminal, &mut state, start);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
        assert!(
            state.cursor_hidden,
            "reduced motion leaves the cursor blink alone"
        );
        assert!(!state.text_hidden);

        terminal.set_reduced_motion(false);
        terminal.set_default_cursor_blink(false);
        let mut state = WidgetState::default();
        blink_timer(&mut terminal, &mut state, start);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
        assert!(!state.cursor_hidden, "the cursor stays steady");
        assert!(state.text_hidden);
    }

    #[test]
    fn a_disconnected_session_stops_the_cursor_blink_until_it_reconnects() {
        let mut terminal = terminal(4, 20);
        terminal.set_focused(true);
        terminal.set_default_cursor_blink(true);
        terminal.feed(b"plain");
        let start = Instant::now();
        let off = start + BLINK_INTERVAL;

        let mut state = WidgetState::default();
        blink_timer(&mut terminal, &mut state, start);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
        assert!(state.cursor_hidden);

        let before = terminal.generation;
        terminal.set_session_ended(true);
        assert_eq!(terminal.generation, before + 1, "the look changes");
        terminal.set_session_ended(true);
        assert_eq!(terminal.generation, before + 1, "no change, no redraw");
        assert!(terminal.is_session_ended());

        let mut state = WidgetState::default();
        blink_timer(&mut terminal, &mut state, start);
        assert_eq!(blink_timer(&mut terminal, &mut state, off), None);
        assert!(!state.cursor_hidden, "a disconnected cursor stays shown");

        terminal.feed(b"\x1b[1 q");
        let mut state = WidgetState::default();
        blink_timer(&mut terminal, &mut state, start);
        assert_eq!(
            blink_timer(&mut terminal, &mut state, off),
            None,
            "a host-set blinking shape stays steady too"
        );
        assert!(!state.cursor_hidden);

        terminal.set_session_ended(false);
        let mut state = WidgetState::default();
        blink_timer(&mut terminal, &mut state, start);
        assert!(blink_timer(&mut terminal, &mut state, off).is_some());
        assert!(state.cursor_hidden, "a reconnect restores the blink");
    }

    #[test]
    fn a_disconnected_session_draws_the_hollow_cursor_and_keeps_keyboard_focus() {
        let mut terminal = terminal(4, 20);
        terminal.set_focused(true);
        for shape in [&b"\x1b[2 q"[..], b"\x1b[4 q", b"\x1b[6 q"] {
            terminal.feed(shape);
            terminal.set_session_ended(false);
            assert_eq!(terminal.primitive(true).overlay.top, 1, "{shape:?} solid");

            terminal.set_session_ended(true);
            assert_eq!(terminal.primitive(true).overlay.top, 4, "{shape:?} hollow");
            assert!(terminal.is_focused(), "the tab keeps keyboard focus");
            assert!(terminal.has_focus());

            terminal.set_session_ended(false);
            assert_eq!(terminal.primitive(true).overlay.top, 1, "{shape:?} again");
        }
    }

    #[test]
    fn output_restarts_the_text_phase_at_the_next_boundary() {
        let mut terminal = terminal(4, 20);
        terminal.feed(b"\x1b[5mblink");
        let mut state = WidgetState::default();
        let start = Instant::now();
        blink_timer(&mut terminal, &mut state, start);
        let off = start + BLINK_INTERVAL;
        blink_timer(&mut terminal, &mut state, off);
        assert!(state.text_hidden);

        terminal.feed(b"!");
        let later = off + Duration::from_millis(100);
        assert_eq!(
            blink_timer(&mut terminal, &mut state, later),
            Some(later + BLINK_INTERVAL),
            "the next redraw is a full interval after the output"
        );
        assert!(!state.text_hidden, "output shows the text again");
    }

    #[test]
    fn the_off_phase_changes_only_the_uniforms() {
        let mut terminal = terminal(4, 20);
        terminal.feed(b"a\x1b[5mb");
        let mut sync = SyncState::default();

        let shown = terminal.primitive_at(true, true);
        let first = plan(&mut sync, &terminal, &shown);
        assert_eq!(first.cells, CellUpload::Full);
        assert!(!shown.blink_off);
        assert!(
            terminal.lock_shared().frame.cell(0, 1).is_some_and(
                |cell| cell.flags & CellInstance::BLINK != 0 && !cell.glyph.is_empty()
            ),
            "the instance keeps its glyph; the shader skips it"
        );

        let hidden = terminal.primitive_at(true, false);
        assert!(hidden.blink_off);
        let writes = plan(&mut sync, &terminal, &hidden);
        assert_eq!(writes.cells, CellUpload::None);
        assert!(!writes.overlay && writes.atlas_uploads.is_empty());
        let globals = writes.globals.expect("the phase is a uniform");
        assert!(globals.blink_off);
        assert_eq!(&globals.pack()[52..56], &1_u32.to_le_bytes());
        assert_eq!(terminal.render_stats().builds, 1, "no rebuild");

        let shown_again = terminal.primitive_at(true, true);
        let again = plan(&mut sync, &terminal, &shown_again);
        assert!(again.globals.is_some_and(|g| !g.blink_off));
        assert_eq!(again.cells, CellUpload::None);
    }

    #[test]
    fn a_highlight_rule_with_the_blink_style_blinks_and_follows_the_switch() {
        let mut terminal = terminal(2, 20);
        let profile = HighlightProfile::from_toml(
            "name = \"t\"\n[[rules]]\nname = \"warn\"\npattern = 'WARN'\nblink = true\n",
        )
        .expect("toml")
        .compile()
        .expect("compiles");
        terminal
            .highlight_mut()
            .set_default_profile(Some(Arc::new(profile)));
        terminal.feed(b"ok WARN ok");
        let mut state = WidgetState::default();
        let start = Instant::now();

        assert!(blink_timer(&mut terminal, &mut state, start).is_some());
        {
            let shared = terminal.lock_shared();
            let flagged: Vec<usize> = (0..10)
                .filter(|&col| {
                    shared
                        .frame
                        .cell(0, col)
                        .is_some_and(|cell| cell.flags & CellInstance::BLINK != 0)
                })
                .collect();
            assert_eq!(flagged, [3, 4, 5, 6], "only the matched text blinks");
        }

        terminal.set_text_blink(false);
        assert_eq!(blink_timer(&mut terminal, &mut state, start), None);
    }

    #[test]
    fn a_default_blink_makes_the_focused_cursor_blink_until_the_host_sets_a_shape() {
        let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
        assert!(!terminal.cursor_blinks(), "a plain terminal stays steady");

        terminal.set_default_cursor_blink(true);
        assert!(terminal.cursor_blinks());
        terminal.set_focused(false);
        assert!(
            !terminal.cursor_blinks(),
            "only the focused terminal blinks"
        );
        terminal.set_focused(true);

        terminal.feed(b"\x1b[2 q");
        assert!(!terminal.cursor_blinks(), "a program's steady shape wins");
        terminal.feed(b"\x1b[5 q");
        assert!(terminal.cursor_blinks());
        terminal.feed(b"\x1b[2 q");

        terminal.feed(b"\x1b[0 q");
        assert!(
            terminal.parser.modes().cursor_style.is_none(),
            "DECRQSS reports 0"
        );
        assert!(terminal.cursor_blinks(), "back to the setting");
        terminal.set_default_cursor_blink(false);
        assert!(!terminal.cursor_blinks());
    }

    #[test]
    fn a_scrollback_limit_caps_the_history_and_a_smaller_one_evicts_at_once() {
        let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
        terminal.set_scrollback(ScrollbackConfig::for_lines(50));
        let lines: String = (0..500).map(|n| format!("line {n}\r\n")).collect();
        terminal.feed(lines.as_bytes());
        assert_eq!(terminal.parser.scrollback().line_count(), 50);

        terminal.scroll_display(-10);
        send(&mut terminal, Kind::SelectAll);
        terminal.set_scrollback(ScrollbackConfig::for_lines(20));

        assert_eq!(terminal.parser.scrollback().line_count(), 20);
        assert_eq!(
            terminal.top_abs(),
            terminal.live_abs(),
            "follows the output"
        );
        assert_eq!(terminal.selection_text(), None);
        let first = terminal.parser.scrollback().first_abs();
        assert!(terminal.top_abs() >= first);
        let screen: Vec<String> = terminal
            .parser
            .grid()
            .visible_rows()
            .map(|row| row.text().trim_end().to_owned())
            .collect();
        assert_eq!(
            screen,
            ["line 498", "line 499", ""],
            "the screen is untouched"
        );
        terminal.feed(b"more\r\n");
        assert_eq!(terminal.parser.scrollback().line_count(), 20);

        terminal.set_scrollback(ScrollbackConfig::for_lines(200));
        assert_eq!(
            terminal.parser.scrollback().line_count(),
            20,
            "growing keeps it"
        );
    }

    #[test]
    fn paste_in_the_menu_asks_the_widget_to_read_the_clipboard_once() {
        let (mut terminal, sink) = wired(3, 20, Box::new(EscapePolicy::default()));
        assert!(!terminal.take_paste_request());
        send(&mut terminal, Kind::MenuPaste);
        assert!(terminal.take_paste_request());
        assert!(!terminal.take_paste_request(), "once per choice");
        assert!(
            sink.take().is_empty(),
            "nothing is sent before the text arrives"
        );
        assert!(
            !Message {
                id: terminal.id,
                kind: Kind::MenuPaste
            }
            .carries_user_input()
        );
    }

    const SHIFT: Mods = Mods {
        shift: true,
        ..Mods::NONE
    };

    fn scrolled_back_with_tracking() -> (Terminal, Recorder) {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?1000h\x1b[?1006h");
        terminal.feed(b"aaaa\r\nbbbb\r\ncccc\r\ndddd\r\neeee\r\nffff\r\nllll");
        terminal.scroll_display(-2);
        assert_ne!(terminal.top_abs(), terminal.live_abs());
        (terminal, sink)
    }

    fn autoscroll_to_live(terminal: &mut Terminal, row: usize, col: usize) {
        let cell = PointerCell {
            row,
            col,
            boundary: col,
        };
        send(terminal, Kind::Autoscroll { rows: 2, cell });
        assert_eq!(terminal.top_abs(), terminal.live_abs());
    }

    #[test]
    fn a_shift_drag_autoscrolled_to_the_live_screen_stays_a_local_selection() {
        let (mut terminal, sink) = scrolled_back_with_tracking();
        click_with(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            0,
            1,
            SHIFT,
        );
        autoscroll_to_live(&mut terminal, 0, 2);
        click(
            &mut terminal,
            MouseAction::Motion(Some(MouseButton::Left)),
            1,
            2,
            1,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            1,
            2,
            1,
        );
        assert!(sink.take().is_empty(), "the drag never reached the host");
        assert_eq!(
            terminal.selection_text().as_deref(),
            Some("bbbb\ncccc\ndddd\nee")
        );
        assert!(terminal.gesture.is_none());
    }

    #[test]
    fn a_right_release_after_a_lost_left_release_ends_the_gesture() {
        let (mut terminal, _) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"abcdef\r\nghijkl");
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            1,
            1,
        );
        click(
            &mut terminal,
            MouseAction::Motion(Some(MouseButton::Left)),
            0,
            3,
            1,
        );
        let held = terminal.selection_text();
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Right),
            0,
            3,
            1,
        );
        assert!(terminal.gesture.is_none());
        click(
            &mut terminal,
            MouseAction::Motion(Some(MouseButton::Left)),
            1,
            4,
            1,
        );
        assert_eq!(terminal.selection_text(), held, "the old drag is over");
    }

    #[test]
    fn a_press_ends_the_gesture_whose_release_was_lost() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"abcdef\r\nghijkl");
        terminal.set_input_config(InputConfig {
            copy_on_select: true,
            ..InputConfig::default()
        });
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            1,
            1,
        );
        click(
            &mut terminal,
            MouseAction::Motion(Some(MouseButton::Left)),
            0,
            3,
            1,
        );
        terminal.take_clipboard_writes();
        terminal.feed(b"\x1b[?1000h\x1b[?1006h");
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            1,
            0,
            1,
        );
        let writes: Vec<_> = terminal
            .take_clipboard_writes()
            .into_iter()
            .map(|w| (w.kind, w.text))
            .collect();
        assert_eq!(
            writes,
            [
                (ClipboardKind::Standard, "bc".to_owned()),
                (ClipboardKind::Primary, "bc".to_owned()),
            ]
        );
        assert!(terminal.gesture.is_none());
        assert_eq!(
            sink.take(),
            b"\x1b[<0;1;2M".to_vec(),
            "the press is the host's"
        );
    }

    #[test]
    fn a_motion_without_a_button_ends_the_gesture_and_reaches_the_host() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"abcdef\r\nghijkl\x1b[?1003h\x1b[?1006h");
        click_with(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            1,
            1,
            SHIFT,
        );
        assert!(terminal.gesture.is_some());
        click(&mut terminal, MouseAction::Motion(None), 1, 2, 1);
        assert!(terminal.gesture.is_none());
        assert_eq!(sink.take(), b"\x1b[<35;3;2M".to_vec());
    }

    fn at(row: usize, col: usize) -> PointerCell {
        PointerCell {
            row,
            col,
            boundary: col,
        }
    }

    /// Every user input message a terminal can get, each of which would reach the host of an
    /// unlocked one tracking the mouse (`menu` opens the menu, whose paste is then chosen).
    fn user_inputs(terminal: &mut Terminal) {
        send(terminal, Kind::Input(b"x".to_vec()));
        send(terminal, Kind::Paste("pasted".to_owned()));
        send(terminal, Kind::Ime(ImeEvent::Preedit("k".to_owned(), None)));
        send(terminal, Kind::Ime(ImeEvent::Commit("ime".to_owned())));
        click(terminal, MouseAction::Press(MouseButton::Left), 1, 2, 1);
        click(terminal, MouseAction::Release(MouseButton::Left), 1, 2, 1);
        click(terminal, MouseAction::Press(MouseButton::Right), 1, 2, 1);
        send(
            terminal,
            Kind::Wheel {
                rows: 3,
                cell: at(0, 0),
                mods: Mods::NONE,
            },
        );
        send(
            terminal,
            Kind::SideWheel {
                columns: 3,
                cell: at(0, 0),
                mods: Mods::NONE,
            },
        );
        send(terminal, Kind::MenuOpen(Point::new(4.0, 4.0)));
        send(terminal, Kind::MenuOpenAtCursor);
        send(terminal, Kind::MenuPaste);
    }

    #[test]
    fn a_locked_terminal_sends_no_user_input_and_code_still_reaches_the_host() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        // Mouse tracking (SGR), focus reports and bracketed paste, as vim or htop ask.
        terminal.feed(b"\x1b[?1002h\x1b[?1006h\x1b[?1004h\x1b[?2004h");
        user_inputs(&mut terminal);
        send(&mut terminal, Kind::MenuClose);
        terminal.set_focused(false);
        assert!(!sink.take().is_empty(), "the inputs reach an unlocked host");

        terminal.set_input_locked(true);
        assert!(terminal.input_locked());
        user_inputs(&mut terminal);
        send(&mut terminal, Kind::Focus(true));
        assert!(!terminal.is_focused(), "a click does not focus it");
        assert!(!terminal.menu.is_open(), "the menu does not open");
        assert!(
            !terminal.take_paste_request(),
            "the menu's paste is not asked for"
        );
        assert!(!terminal.ime.is_composing(), "no composition shows");
        // The alternate screen's wheel keys too.
        terminal.feed(b"\x1b[?1002l\x1b[?1049h");
        send(
            &mut terminal,
            Kind::Wheel {
                rows: -3,
                cell: at(0, 0),
                mods: Mods::NONE,
            },
        );
        terminal.feed(b"\x1b[?1049l\x1b[?1002h");
        assert_eq!(sink.take(), b"", "nothing the user did reached the host");

        terminal.send_input(b"run\r");
        assert_eq!(sink.take(), b"run\r", "code still writes");

        terminal.set_input_locked(false);
        send(&mut terminal, Kind::Input(b"x".to_vec()));
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            0,
            1,
        );
        assert_eq!(sink.take(), b"x\x1b[<0;1;1M", "input flows again");
    }

    #[test]
    fn a_locked_terminal_still_selects_copies_and_scrolls_back() {
        let (mut terminal, sink) = wired(3, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"1\r\n2\r\n3\r\n4\r\n5\r\nalpha beta");
        terminal.feed(b"\x1b[?1000h\x1b[?1006h");
        terminal.set_input_locked(true);

        // The host tracks the mouse, but a locked terminal's pointer selects locally.
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            2,
            1,
            2,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            2,
            1,
            2,
        );
        assert_eq!(terminal.selection_text().as_deref(), Some("alpha"));
        send(&mut terminal, Kind::Copy);
        assert!(
            terminal
                .take_clipboard_writes()
                .iter()
                .any(|write| write.kind == ClipboardKind::Standard && write.text == "alpha")
        );

        let live = terminal.top_abs();
        send(
            &mut terminal,
            Kind::Wheel {
                rows: 2,
                cell: at(0, 0),
                mods: Mods::NONE,
            },
        );
        assert_eq!(terminal.top_abs(), live - 2, "the wheel scrolls history");
        send(&mut terminal, Kind::ScrollPage(1));
        assert_eq!(terminal.top_abs(), live);
        assert_eq!(sink.take(), b"");
    }

    #[test]
    fn locking_stops_a_paste_in_flight_and_drops_what_waits_behind_it() {
        let (mut terminal, mut sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        sink.room = Some(PASTE_CHUNK_BYTES);
        terminal.set_input_sink(Box::new(sink.clone()));
        terminal.feed(b"\x1b[?2004h");
        send(
            &mut terminal,
            Kind::Paste("x".repeat(10 * PASTE_CHUNK_BYTES)),
        );
        assert_eq!(sink.take().len(), PASTE_CHUNK_BYTES);
        send(&mut terminal, Kind::Input(b"q".to_vec()));

        terminal.set_input_locked(true);
        assert_eq!(
            sink.take(),
            PASTE_END,
            "the end marker leaves paste mode; the key typed behind the paste is dropped"
        );
        assert_eq!(terminal.paste_progress(), None);
        send(&mut terminal, Kind::PasteTick);
        terminal.set_input_locked(false);
        send(&mut terminal, Kind::PasteTick);
        assert_eq!(sink.take(), b"", "neither the paste nor the key comes back");

        // A multi-line paste waiting for review is dropped, so a late answer sends nothing.
        send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
        assert!(terminal.pending_paste().is_some());
        terminal.set_input_locked(true);
        assert!(terminal.pending_paste().is_none());
        terminal.resolve_paste(Some("one\ntwo".to_owned()));
        assert_eq!(sink.take(), b"");
    }

    #[test]
    fn a_locked_terminal_sends_no_focus_reports() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?1004h");
        terminal.set_focused(false);
        terminal.set_focused(true);
        assert_eq!(sink.take(), [FOCUS_OUT, FOCUS_IN].concat());

        terminal.set_input_locked(true);
        terminal.set_focused(false);
        send(&mut terminal, Kind::WindowFocus(false));
        send(&mut terminal, Kind::WindowFocus(true));
        assert_eq!(sink.take(), b"");

        terminal.set_input_locked(false);
        terminal.set_focused(true);
        assert_eq!(sink.take(), FOCUS_IN, "focus comes back with the lock gone");
    }

    #[test]
    fn mouse_reports_and_wheel_follow_the_host_modes() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?1002h\x1b[?1006h");
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            1,
            4,
            1,
        );
        click(
            &mut terminal,
            MouseAction::Motion(Some(MouseButton::Left)),
            1,
            5,
            1,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            1,
            5,
            1,
        );
        assert_eq!(
            sink.take(),
            b"\x1b[<0;5;2M\x1b[<32;6;2M\x1b[<0;6;2m".to_vec()
        );
        let wheel = |terminal: &mut Terminal, rows, mods| {
            send(
                terminal,
                Kind::Wheel {
                    rows,
                    cell: PointerCell {
                        row: 0,
                        col: 0,
                        boundary: 0,
                    },
                    mods,
                },
            )
        };
        wheel(&mut terminal, 3, Mods::NONE);
        assert_eq!(
            sink.take(),
            b"\x1b[<64;1;1M".to_vec(),
            "one report per notch"
        );

        // Shift keeps selection local even while the application tracks the mouse.
        let shift = Mods {
            shift: true,
            ..Mods::NONE
        };
        click_with(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            0,
            1,
            shift,
        );
        assert!(sink.take().is_empty());

        // Alternate screen without tracking: the wheel sends cursor keys (DECCKM aware).
        terminal.feed(b"\x1b[?1002l\x1b[?1049h\x1b[?1h");
        wheel(&mut terminal, -2, Mods::NONE);
        assert_eq!(sink.take(), b"\x1bOB\x1bOB".to_vec());

        // Primary screen: the wheel scrolls history and sends nothing.
        terminal.feed(b"\x1b[?1049l");
        terminal.feed(b"1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n8");
        let live = terminal.top_abs();
        wheel(&mut terminal, 3, Mods::NONE);
        assert_eq!(terminal.top_abs(), live - 3);
        assert!(sink.take().is_empty());
        // Typing returns to the live screen.
        send(&mut terminal, Kind::Input(b"x".to_vec()));
        assert_eq!(terminal.top_abs(), live);
    }

    fn wheel_at_origin(terminal: &mut Terminal, rows: i32) {
        send(
            terminal,
            Kind::Wheel {
                rows,
                cell: PointerCell {
                    row: 0,
                    col: 0,
                    boundary: 0,
                },
                mods: Mods::NONE,
            },
        );
    }

    #[test]
    fn the_host_decides_alternate_scroll_and_the_config_is_the_default() {
        let down = b"\x1b[B".to_vec();
        for (config, host, sends) in [
            (true, "", true),
            (false, "", false),
            (true, "\x1b[?1007l", false),
            (false, "\x1b[?1007h", true),
        ] {
            let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
            terminal.set_input_config(InputConfig {
                alternate_scroll: config,
                ..InputConfig::default()
            });
            terminal.feed(format!("\x1b[?1049h{host}").as_bytes());
            wheel_at_origin(&mut terminal, -1);
            let expected = if sends { down.clone() } else { Vec::new() };
            assert_eq!(sink.take(), expected, "config {config}, host {host:?}");
        }
    }

    #[test]
    fn an_input_config_change_reaches_a_terminal_that_is_already_open() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.feed(b"\x1b[?1049h");
        terminal.feed(b"hello");

        wheel_at_origin(&mut terminal, -1);
        assert_eq!(
            sink.take(),
            b"\x1b[B".to_vec(),
            "alternate scroll is on by default"
        );
        terminal.set_input_config(InputConfig {
            alternate_scroll: false,
            ..InputConfig::default()
        });
        wheel_at_origin(&mut terminal, -1);
        assert!(sink.take().is_empty(), "alternate scroll switched off");

        terminal.paste("a\nb");
        assert!(
            terminal.pending_paste().is_some(),
            "several lines ask first"
        );
        terminal.resolve_paste(None);
        assert!(sink.take().is_empty());
        terminal.set_input_config(InputConfig {
            confirm_multiline_paste: false,
            ..InputConfig::default()
        });
        terminal.paste("a\nb");
        assert!(
            terminal.pending_paste().is_none(),
            "no question once it is switched off"
        );
        assert_eq!(sink.take(), b"a\rb".to_vec());

        terminal.set_input_config(InputConfig {
            copy_on_select: false,
            confirm_multiline_paste: false,
            ..InputConfig::default()
        });
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            0,
            2,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            0,
            4,
            1,
        );
        let kinds: Vec<_> = terminal
            .take_clipboard_writes()
            .into_iter()
            .map(|write| write.kind)
            .collect();
        assert_eq!(kinds, [ClipboardKind::Primary], "no copy on select yet");
        terminal.set_input_config(InputConfig {
            copy_on_select: true,
            ..InputConfig::default()
        });
        click(
            &mut terminal,
            MouseAction::Press(MouseButton::Left),
            0,
            0,
            2,
        );
        click(
            &mut terminal,
            MouseAction::Release(MouseButton::Left),
            0,
            4,
            1,
        );
        let kinds: Vec<_> = terminal
            .take_clipboard_writes()
            .into_iter()
            .map(|write| write.kind)
            .collect();
        assert_eq!(kinds, [ClipboardKind::Standard, ClipboardKind::Primary]);
    }

    #[test]
    fn the_horizontal_wheel_reaches_only_a_host_tracking_the_mouse() {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        let side = |terminal: &mut Terminal, columns| {
            send(
                terminal,
                Kind::SideWheel {
                    columns,
                    cell: PointerCell {
                        row: 1,
                        col: 2,
                        boundary: 2,
                    },
                    mods: Mods::NONE,
                },
            )
        };
        side(&mut terminal, 3);
        assert!(sink.take().is_empty(), "no tracking, no local scrollback");

        terminal.feed(b"\x1b[?1000h\x1b[?1006h");
        side(&mut terminal, 3);
        side(&mut terminal, -3);
        assert_eq!(sink.take(), b"\x1b[<66;3;2M\x1b[<67;3;2M".to_vec());

        terminal.feed(b"\x1b[?1006l");
        side(&mut terminal, 3);
        assert_eq!(sink.take(), b"\x1b[Mb#\"".to_vec(), "legacy encoding");

        terminal.feed(b"\x1b[?1000l");
        side(&mut terminal, 3);
        assert!(sink.take().is_empty());
    }

    #[test]
    fn focus_changes_are_reported_when_asked_for() {
        let (mut terminal, sink) = wired(2, 20, Box::new(EscapePolicy::default()));
        send(&mut terminal, Kind::Focus(false));
        assert!(sink.take().is_empty(), "not reported without DECSET 1004");
        terminal.feed(b"\x1b[?1004h");
        send(&mut terminal, Kind::Focus(true));
        send(&mut terminal, Kind::WindowFocus(false));
        send(&mut terminal, Kind::WindowFocus(false));
        send(&mut terminal, Kind::WindowFocus(true));
        assert_eq!(sink.take(), b"\x1b[I\x1b[O\x1b[I".to_vec());
    }

    fn compose(terminal: &mut Terminal, text: &str) {
        send(
            terminal,
            Kind::Ime(ImeEvent::Preedit(text.to_owned(), None)),
        );
        assert!(terminal.ime.is_composing());
    }

    #[test]
    fn a_focus_move_mid_composition_discards_it_and_hands_the_ime_reset_on() {
        let (mut a, sink_a) = wired(2, 20, Box::new(EscapePolicy::default()));
        let (mut b, sink_b) = wired(2, 20, Box::new(EscapePolicy::default()));
        b.set_focused(false);
        compose(&mut a, "\u{65e5}\u{672c}");

        // What the workspace does when the user clicks pane B (settle()).
        a.set_focused(false);
        b.set_focused(true);
        assert!(!a.ime.is_composing(), "the composition is discarded");
        assert!(a.ime_abandoned);
        Terminal::hand_over_ime([&mut a, &mut b]);
        assert!(!a.ime_abandoned, "handed over once");
        assert_eq!(
            b.ime_reset.get(),
            ImeReset::Armed,
            "B resets the platform IME"
        );
        assert_eq!(a.ime_reset.get(), ImeReset::Idle);
        assert!(
            sink_a.take().is_empty() && sink_b.take().is_empty(),
            "nothing committed"
        );

        // The reset survives a further move before B ever redrew: C takes it over.
        let (mut c, _) = wired(2, 20, Box::new(EscapePolicy::default()));
        c.set_focused(false);
        b.set_focused(false);
        c.set_focused(true);
        Terminal::hand_over_ime([&mut a, &mut b, &mut c]);
        assert_eq!(b.ime_reset.get(), ImeReset::Idle);
        assert_eq!(c.ime_reset.get(), ImeReset::Armed);
    }

    #[test]
    fn only_a_composition_abandoned_by_a_focus_move_resets_the_ime() {
        let (mut a, _) = wired(2, 20, Box::new(EscapePolicy::default()));
        let (mut b, _) = wired(2, 20, Box::new(EscapePolicy::default()));
        b.set_focused(false);

        // Moving focus without a composition: no reset.
        a.set_focused(false);
        b.set_focused(true);
        Terminal::hand_over_ime([&mut a, &mut b]);
        assert_eq!(b.ime_reset.get(), ImeReset::Idle);

        // The window losing focus mid-composition clears the preedit but hands nothing over:
        // single-pane focus out and back in keeps working as before.
        compose(&mut b, "\u{3042}");
        send(&mut b, Kind::WindowFocus(false));
        assert!(!b.ime.is_composing());
        send(&mut b, Kind::WindowFocus(true));
        Terminal::hand_over_ime([&mut a, &mut b]);
        assert!(!b.ime_abandoned);
        assert_eq!(b.ime_reset.get(), ImeReset::Idle);

        // Focus going to a panel (no terminal focused): nothing to hand over to, and the flag
        // does not linger to reset a later, unrelated focus change.
        compose(&mut b, "\u{3042}");
        b.set_focused(false);
        Terminal::hand_over_ime([&mut a, &mut b]);
        assert_eq!(
            (a.ime_reset.get(), b.ime_reset.get()),
            (ImeReset::Idle, ImeReset::Idle)
        );
        a.set_focused(true);
        Terminal::hand_over_ime([&mut a, &mut b]);
        assert_eq!(a.ime_reset.get(), ImeReset::Idle);
    }

    #[test]
    fn the_workspace_hands_the_ime_reset_to_the_tab_it_switches_to() {
        use crate::workspace::{self, Action, Workspace};

        let policy = SharedEscapePolicy::new(EscapePolicy::default());
        let mut workspace = Workspace::new(policy.clone());
        let a = workspace.open_terminal("a", None, Terminal::interim(policy.clone()));
        let b = workspace.open_terminal("b", None, Terminal::interim(policy));
        let _ = workspace.update(workspace::Message::Action(Action::PreviousTab));
        let terminal = workspace.terminal_mut(a).expect("terminal a");
        assert!(terminal.is_focused());
        let message = Message {
            id: terminal.id,
            kind: Kind::Ime(ImeEvent::Preedit("\u{65e5}".to_owned(), None)),
        };
        let _ = workspace.update(workspace::Message::Terminal(message));

        let _ = workspace.update(workspace::Message::Action(Action::NextTab));
        let b = workspace.terminal_mut(b).expect("terminal b");
        assert!(b.is_focused());
        assert_eq!(b.ime_reset.get(), ImeReset::Armed);
        let a = workspace.terminal_mut(a).expect("terminal a");
        assert!(!a.ime.is_composing() && !a.ime_abandoned);
    }

    #[test]
    fn the_ime_candidate_area_follows_the_cursor_in_a_scrolled_offset_pane() {
        let (mut terminal, sink) = wired(5, 30, Box::new(EscapePolicy::default()));
        terminal.scale = 1.25;
        for i in 0..20 {
            terminal.feed(format!("line {i}\r\n").as_bytes());
        }
        terminal.feed(b"$ ");
        terminal.ensure_frame();
        terminal.scroll_display(-6);
        assert_ne!(terminal.top_abs(), terminal.live_abs());

        send(
            &mut terminal,
            Kind::Ime(ImeEvent::Preedit("\u{65e5}\u{672c}".to_owned(), Some(3..3))),
        );
        // Composing snaps the view back so the preedit is at the real cursor.
        assert_eq!(terminal.top_abs(), terminal.live_abs());
        let primitive = terminal.primitive(true);
        let geometry = terminal.geometry().expect("drawn");
        let cursor = terminal.parser.grid().cursor();
        let area = terminal.cursor_rect().expect("area");
        assert_eq!(area, geometry.cell_rect(cursor.row, cursor.col, 4));
        assert_eq!((cursor.row, cursor.col), (4, 2));
        // In a pane at (300, 200) the IME gets window coordinates.
        let pane = Rectangle::new(Point::new(300.0, 200.0), Size::new(400.0, 200.0));
        let on_screen = area + iced::Vector::new(pane.x, pane.y);
        let pad = f32::from(padding_px(1.25)) / 1.25;
        let cw = geometry.cell_width / 1.25;
        let ch = geometry.cell_height / 1.25;
        let close = |a: f32, b: f32| (a - b).abs() < 1e-3;
        assert!(close(on_screen.x, 300.0 + pad + 2.0 * cw), "{on_screen:?}");
        assert!(close(on_screen.y, 200.0 + pad + 4.0 * ch), "{on_screen:?}");
        assert!(close(on_screen.width, 4.0 * cw) && close(on_screen.height, ch));

        // Drawn on the spot: background, the glyphs the font has, underline and caret; no
        // cursor block.
        let glyphs = terminal.render.borrow().preedit.clone();
        assert_eq!(
            glyphs
                .iter()
                .map(|g| (g.offset, g.wide))
                .collect::<Vec<_>>(),
            [(0, true), (2, true)]
        );
        let inked = glyphs.iter().filter(|g| !g.slot.is_empty()).count() as u32;
        assert_eq!(primitive.overlay.top, 3 + inked);
        assert!(sink.take().is_empty(), "a preedit is not input");

        send(
            &mut terminal,
            Kind::Ime(ImeEvent::Commit("\u{65e5}\u{672c}".to_owned())),
        );
        assert_eq!(sink.take(), "\u{65e5}\u{672c}".as_bytes().to_vec());
        assert!(!terminal.ime.is_composing());
        assert_eq!(
            terminal.primitive(true).overlay.top,
            1,
            "the cursor is back"
        );
    }

    #[test]
    fn the_alternate_screen_has_no_scrollback_view() {
        let (mut terminal, _) = wired(2, 10, Box::new(EscapePolicy::default()));
        terminal.feed(b"1\r\n2\r\n3\r\n4");
        terminal.scroll_display(-2);
        terminal.feed(b"\x1b[?1049h");
        assert_eq!(terminal.top_abs(), terminal.live_abs());
        terminal.scroll_display(-1);
        assert_eq!(terminal.top_abs(), terminal.live_abs());
    }

    #[test]
    fn message_debug_output_hides_typed_and_pasted_text() {
        let kinds = [
            Kind::Input(b"hunter2".to_vec()),
            Kind::Paste("hunter2".to_owned()),
            Kind::Ime(ImeEvent::Commit("hunter2".to_owned())),
            Kind::Ime(ImeEvent::Preedit("hunter2".to_owned(), None)),
        ];
        for kind in kinds {
            let shown = format!("{kind:?}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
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

    /// Renders through the real wgpu pipeline into an offscreen texture, the way iced does
    /// (viewport = widget bounds times scale, at a fractional position), and checks that every
    /// pixel of a glyph equals its atlas bitmap tinted by the cell color: texels map 1:1 to
    /// framebuffer pixels at 1x, 1.25x and 1.5x, so nothing is resampled or blurred.
    ///
    /// Needs a wgpu adapter (a software one such as WARP or llvmpipe is fine); run with
    /// `cargo test -p transitus-app -- --ignored gpu_render`.
    #[test]
    #[ignore = "needs a GPU adapter"]
    fn gpu_render_is_pixel_exact_at_fractional_scales() {
        use iced::wgpu;
        use iced::widget::shader::{Pipeline as _, Primitive as _, Viewport};

        use super::glyph_atlas::{GlyphStyle, Rasterizer as _};

        const W: u32 = 256;
        const H: u32 = 128;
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
        let mut pipeline = cell_pipeline::Pipeline::new(&device, &queue, format);

        for scale in [1.0_f32, 1.25, 1.5] {
            let fonts = Fonts::embedded();
            let mut terminal = terminal(2, 8);
            terminal.scale = scale;
            terminal.feed(b"\x1b[31mH\x1b[0mx");
            let primitive = terminal.primitive(false);
            let bounds = Rectangle::new(Point::new(3.3, 2.7), Size::new(100.0, 60.0));
            let viewport = Viewport::with_physical_size(Size::new(W, H), scale);
            primitive.prepare(&mut pipeline, &device, &queue, &bounds, &viewport);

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
            let physical = bounds * scale;
            let clip = physical.snap().expect("visible");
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
                assert!(primitive.draw(&pipeline, &mut pass));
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
            let at = |x: u32, y: u32| {
                let i = ((y * W + x) * 4) as usize;
                [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
            };

            // Outside the widget: untouched. Inside the padding: the terminal background.
            assert_eq!(at(0, 0), [255, 0, 255, 255], "scale {scale}");
            assert_eq!(at(clip.x + 1, clip.y + 1), [0, 0, 0, 255], "scale {scale}");

            // The red `H`: every framebuffer pixel equals the atlas coverage times red.
            let (metrics, glyph) = {
                let shared = terminal.lock_shared();
                (
                    shared.metrics.expect("built"),
                    shared.frame.cell(0, 0).expect("H").glyph,
                )
            };
            let bitmap = fonts
                .with(|f| f.rasterize("H", GlyphStyle::default(), &metrics))
                .expect("ink");
            let globals = Globals::new(
                bounds,
                scale,
                &metrics,
                padding_px(scale),
                (512, 512),
                false,
            );
            let x0 = physical.x + globals.origin[0] + f32::from(glyph.left);
            let y0 = physical.y + globals.origin[1] + f32::from(glyph.top);
            assert_eq!(
                (x0.fract(), y0.fract()),
                (0.0, 0.0),
                "glyph on whole pixels at {scale}"
            );
            let red = f32::from(terminal.parser.palette().get(ColorSlot::Indexed(1)).r);
            let mut inked = 0;
            for gy in 0..u32::from(bitmap.height) {
                for gx in 0..u32::from(bitmap.width) {
                    let coverage =
                        bitmap.pixels[((gy * u32::from(bitmap.width) + gx) * 4 + 3) as usize];
                    let expected = (red * f32::from(coverage) / 255.0).round() as i32;
                    let actual = at(x0 as u32 + gx, y0 as u32 + gy);
                    assert!(
                        (i32::from(actual[0]) - expected).abs() <= 1
                            && actual[1] == 0
                            && actual[2] == 0,
                        "scale {scale}: pixel ({gx},{gy}) is {actual:?}, expected red {expected}"
                    );
                    inked += usize::from(coverage > 0);
                }
            }
            assert!(inked > 10, "the glyph has ink at {scale}");
        }
    }
}
