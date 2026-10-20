//! IME composition (preedit) for the terminal.
//!
//! The terminal draws the preedit itself, on the spot: at the cursor cell, over the grid, in
//! the terminal's own font and cells (4-2's overlay pass, see `overlay::push_preedit`), with the
//! terminal cursor hidden while composing. iced is asked for the IME with `preedit: None` so it
//! does not draw its own over-the-spot copy, and with a cursor area covering the preedit so the
//! candidate window sits next to it (`Terminal::cursor_rect`).
//!
//! # Placement
//!
//! The cursor area is computed from the cell geometry of the last drawn frame and offset by the
//! widget's layout bounds, so it follows the pane when tiled (4-6) and the view when scrolled:
//! any preedit snaps a scrolled-back view to the live screen first, as typing does, so the
//! composition is always visible. A preedit wider than the space right of the cursor is shifted
//! left to stay inside the grid ([`fit_start`]).
//!
//! # What iced 0.14 / winit 0.30 do per platform
//!
//! - **Windows (IMM32):** preedit, commit and the cursor area (candidate window exclusion
//!   rectangle) are supported.
//! - **Wayland (text-input-v3):** preedit, commit, cursor rectangle and the `Terminal` content
//!   purpose are supported; behaviour depends on the compositor and input method.
//! - **X11 (XIM, which IBus and fcitx bridge):** preedit and commit are supported; only the
//!   *position* of the area is used (winit ignores its size), so the candidate window is placed
//!   at the preedit's top-left corner.
//! - While composing, winit sends no key presses (they belong to the IME); the input layer also
//!   drops any that arrive between a preedit and its commit.
//!
//! # Focus moving to another terminal mid-composition (12-57)
//!
//! A composition belongs to the terminal it started in. When that terminal loses keyboard
//! focus, the composition is **discarded**, never committed: the local preedit is cleared and
//! the terminal records that it abandoned one (`Terminal::focus_changed`).
//!
//! The platform input method must be told too. iced keeps one IME state per window and asks
//! for it anew on every redraw; the first `Enabled` request of a redraw wins and `Disabled` is
//! only the absence of a request (`InputMethod::merge`). So when another terminal takes focus
//! and asks for the IME at once, iced only moves the cursor area (`iced_winit` `enable_ime`)
//! and the engine keeps composing into the new pane, which may belong to another host. iced
//! has no cancel call, and the terminal losing focus cannot cancel either (its `Disabled` is a
//! no-op next to the new terminal's `Enabled`). The terminal *gaining* focus therefore runs an
//! [`ImeReset`], handed to it by its host (`Terminal::hand_over_ime`): it asks for nothing in
//! one redraw, so iced calls `set_ime_allowed(false)`, and asks again in the next one, so iced
//! calls `set_ime_allowed(true)` on a fresh state. What winit 0.30 does with that toggle:
//!
//! - **Windows:** the window's input context is detached and reattached
//!   (`ImmAssociateContextEx`); the IME ends the composition, and winit may report its text as
//!   a `Commit` on `WM_IME_ENDCOMPOSITION`.
//! - **X11:** the input context is destroyed and a new one created.
//! - **Wayland:** `zwp_text_input_v3` is disabled and enabled again.
//!
//! IME events that arrive while the reset runs are the abandoned composition's tail (such as
//! that Windows commit) and are dropped. Focus moving to a panel or dialog text field is not
//! covered: iced's own text input asks for the IME at once and nothing toggles it.
//!
//! # Trace (12-58)
//!
//! [`ImeTrace`] records the IME traffic for manual review on real desktops
//! (`docs/dev/ime-review.md`, `scripts/ime-review/`) when `TRANSITUS_DEBUG_IME=1`: kinds,
//! areas, terminal ids and lengths, never text. Without the variable nothing is recorded or
//! logged and the dump key is an ordinary key.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use iced::Rectangle;
use iced::advanced::input_method;
use iced::keyboard;
use transitus_core::paths::{AppPaths, PathsError};
use transitus_core::storage::ensure_private_dir;
use transitus_term::cell::{cluster_width, is_single_grapheme};
use transitus_term::grid::Grapheme;

use super::glyph_atlas::{AtlasSlot, CellMetrics, GlyphAtlas, GlyphStyle, Rasterizer};

/// Longest preedit drawn, in characters (a runaway IME cannot flood the overlay).
pub const MAX_PREEDIT_CHARS: usize = 256;

/// An IME event for the terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImeEvent {
    /// The composition changed; `caret` is a byte range into the text (`None` hides the caret).
    Preedit(String, Option<Range<usize>>),
    /// Final text, sent to the host as typed input.
    Commit(String),
    /// The IME was turned off; any composition is abandoned.
    Closed,
}

/// The composition in progress.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImeState {
    preedit: String,
    caret: Option<Range<usize>>,
}

impl ImeState {
    /// Replaces the composition; returns whether anything changed.
    pub fn set(&mut self, text: &str, caret: Option<Range<usize>>) -> bool {
        let end = text
            .char_indices()
            .nth(MAX_PREEDIT_CHARS)
            .map_or(text.len(), |(i, _)| i);
        let text = &text[..end];
        let caret = caret.filter(|r| r.start <= r.end && r.end <= text.len());
        if self.preedit == text && self.caret == caret {
            return false;
        }
        self.preedit.clear();
        self.preedit.push_str(text);
        self.caret = caret;
        true
    }

    /// Ends the composition; returns whether there was one.
    pub fn clear(&mut self) -> bool {
        self.set("", None)
    }

    pub fn is_composing(&self) -> bool {
        !self.preedit.is_empty()
    }

    /// The preedit split into cells.
    pub fn cells(&self) -> Vec<PreeditCell> {
        segment(&self.preedit)
    }

    /// Column offset of the caret within the preedit (`None` when hidden).
    pub fn caret_col(&self) -> Option<usize> {
        let caret = self.caret.as_ref()?;
        Some(
            self.cells()
                .iter()
                .take_while(|cell| cell.byte_start < caret.start)
                .map(|cell| cell.width)
                .sum(),
        )
    }
}

/// The one-redraw IME reset a terminal runs when it takes focus from a terminal that was
/// composing (see the module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImeReset {
    /// No reset; the terminal asks for the IME on every redraw it may.
    #[default]
    Idle,
    /// The next redraw asks for nothing.
    Armed,
    /// Asking for nothing in the redraw stamped with this instant. iced runs a redraw again,
    /// with the same instant, when it publishes messages, and only the last run's request
    /// counts, so every run of that redraw must skip.
    Skipping(Instant),
}

impl ImeReset {
    /// Starts a reset (again, if one is running).
    pub fn arm(&mut self) {
        *self = Self::Armed;
    }

    /// Advances at a redraw stamped `now` in which the terminal could ask for the IME; returns
    /// whether it may. A `false` needs another redraw to finish the reset.
    pub fn redraw(&mut self, now: Instant) -> bool {
        match *self {
            Self::Idle => true,
            Self::Armed => {
                *self = Self::Skipping(now);
                false
            }
            Self::Skipping(at) if at == now => false,
            Self::Skipping(_) => {
                *self = Self::Idle;
                true
            }
        }
    }

    /// Whether a reset is running; IME events are dropped meanwhile.
    pub fn is_running(self) -> bool {
        self != Self::Idle
    }
}

/// One grapheme cluster of the preedit and the cells it takes (1 or 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreeditCell {
    pub text: String,
    pub width: usize,
    pub byte_start: usize,
}

/// Splits `text` into grapheme clusters with the grid's width rule (`cluster_width`, at least
/// one cell so zero-width clusters stay visible).
pub fn segment(text: &str) -> Vec<PreeditCell> {
    let mut cells: Vec<PreeditCell> = Vec::new();
    for (i, c) in text.char_indices() {
        if let Some(last) = cells.last_mut() {
            let mut joined = last.text.clone();
            joined.push(c);
            if is_single_grapheme(&joined) {
                last.text = joined;
                continue;
            }
        }
        cells.push(PreeditCell {
            text: c.to_string(),
            width: 0,
            byte_start: i,
        });
    }
    for cell in &mut cells {
        cell.width = cluster_width(&cell.text).clamp(1, 2);
    }
    cells
}

/// Total cells of `cells`.
pub fn width(cells: &[PreeditCell]) -> usize {
    cells.iter().map(|cell| cell.width).sum()
}

/// First column of a preedit `width` cells wide typed at `cursor_col` in a grid `cols` wide:
/// the cursor column, moved left as needed so the preedit ends inside the grid.
pub fn fit_start(cursor_col: usize, width: usize, cols: usize) -> usize {
    cursor_col.min(cols.saturating_sub(width))
}

/// A rasterized preedit cluster at a column offset from the preedit start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreeditGlyph {
    pub offset: usize,
    pub wide: bool,
    pub slot: AtlasSlot,
}

/// Rasterizes the preedit's clusters into `atlas` right after a frame build, as part of it: the
/// atlas may evict pages the build did not use, never the frame's glyphs. Clusters that still
/// do not fit are dropped (drawn as blank cells).
pub fn rasterize(
    cells: &[PreeditCell],
    atlas: &mut GlyphAtlas,
    rasterizer: &mut dyn Rasterizer,
    metrics: &CellMetrics,
) -> Vec<PreeditGlyph> {
    let mut glyphs = Vec::with_capacity(cells.len());
    let mut offset = 0;
    for cell in cells {
        let wide = cell.width == 2;
        let mut chars = cell.text.chars();
        let grapheme = match (chars.next(), chars.next()) {
            (Some(c), None) => Grapheme::Char(c),
            _ => Grapheme::Cluster(&cell.text),
        };
        let style = GlyphStyle::new(false, false, wide);
        let slot = atlas
            .glyph(grapheme, style, rasterizer, metrics)
            .unwrap_or(AtlasSlot::EMPTY);
        glyphs.push(PreeditGlyph { offset, wide, slot });
        offset += cell.width;
    }
    glyphs
}

/// What the overlay pass draws for a preedit, in visible-grid coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PreeditOverlay<'a> {
    pub row: usize,
    pub col: usize,
    /// Cells covered.
    pub width: usize,
    pub glyphs: &'a [PreeditGlyph],
    /// Caret column offset from `col`.
    pub caret: Option<usize>,
    /// Straight RGBA.
    pub fg: [u8; 4],
    /// Opaque background hiding the cells under the preedit.
    pub bg: [u8; 4],
}

// ---------------------------------------------------------------------------------------------
// IME trace (12-58)
// ---------------------------------------------------------------------------------------------

/// Set to `1` to turn the IME trace on (any build); read once, at the first traced event.
pub const TRACE_ENV_VAR: &str = "TRANSITUS_DEBUG_IME";
/// The file a dump is appended to; [`ImeTrace::out_path`] has the default.
pub const TRACE_OUT_ENV_VAR: &str = "TRANSITUS_DEBUG_IME_OUT";
/// The default dump file, in the per-user log directory.
pub const TRACE_FILE_NAME: &str = "transitus-ime-trace.txt";
/// Entries kept between dumps; older ones are dropped and counted.
pub const TRACE_CAPACITY: usize = 4096;

/// A platform IME event, reduced to its kind and length. Composition text never gets past
/// [`ImeKind::of`]: an IME can be used on a password prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImeKind {
    Opened,
    /// Preedit length in characters (0 ends the composition).
    Preedit(usize),
    /// Commit length in characters.
    Commit(usize),
    Closed,
}

impl ImeKind {
    pub fn of(event: &input_method::Event) -> Self {
        match event {
            input_method::Event::Opened => Self::Opened,
            input_method::Event::Preedit(text, _) => Self::Preedit(text.chars().count()),
            input_method::Event::Commit(text) => Self::Commit(text.chars().count()),
            input_method::Event::Closed => Self::Closed,
        }
    }
}

/// What one trace entry records: kinds, areas and lengths only.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TraceKind {
    /// The terminal asked for the IME at this area, in window coordinates.
    Request(Rectangle),
    /// The terminal stopped asking (it, or its window, lost focus, or a prompt opened).
    Release,
    /// The terminal took focus from a composing one and will reset the IME (12-57).
    ResetArmed,
    /// The terminal asked for nothing in one redraw to reset the IME (12-57).
    ResetSkip,
    /// A platform event the focused terminal received; `dropped` while a reset ran.
    Ime {
        event: ImeKind,
        dropped: bool,
    },
    /// The terminal (in a focused window) gained focus.
    FocusIn,
    /// The terminal lost focus; `abandoned` when that discarded a composition.
    FocusOut {
        abandoned: bool,
    },
    WindowFocused,
    WindowUnfocused,
}

impl std::fmt::Display for TraceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Request(area) => write!(
                f,
                "request area={:.1},{:.1} {:.1}x{:.1}",
                area.x, area.y, area.width, area.height
            ),
            Self::Release => f.write_str("release"),
            Self::ResetArmed => f.write_str("reset-armed"),
            Self::ResetSkip => f.write_str("reset-skip"),
            Self::Ime { event, dropped } => {
                match event {
                    ImeKind::Opened => f.write_str("opened")?,
                    ImeKind::Preedit(len) => write!(f, "preedit len={len}")?,
                    ImeKind::Commit(len) => write!(f, "commit len={len}")?,
                    ImeKind::Closed => f.write_str("closed")?,
                }
                if dropped {
                    f.write_str(" dropped")?;
                }
                Ok(())
            }
            Self::FocusIn => f.write_str("focus-in"),
            Self::FocusOut { abandoned: false } => f.write_str("focus-out"),
            Self::FocusOut { abandoned: true } => f.write_str("focus-out abandoned"),
            Self::WindowFocused => f.write_str("window-focused"),
            Self::WindowUnfocused => f.write_str("window-unfocused"),
        }
    }
}

/// One traced event. `Copy`, so it cannot own text.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TraceEntry {
    /// Since the trace started.
    pub at: Duration,
    /// The terminal's id (one per tab).
    pub terminal: u64,
    pub kind: TraceKind,
}

/// A bounded, text-free record of the IME traffic, for filling the IME matrix on real desktops
/// (`docs/dev/ime-review.md`). Off unless [`TRACE_ENV_VAR`] is `1`; then the terminal records
/// its IME requests, the platform events, focus changes and resets, and Ctrl+Shift+F12 in a
/// terminal appends the buffer to [`ImeTrace::out_path`] and starts it over. Window ids are not
/// recorded: a widget does not know its window.
#[derive(Debug)]
pub struct ImeTrace {
    start: Instant,
    capacity: usize,
    entries: VecDeque<TraceEntry>,
    /// Entries pushed out since the last dump.
    overflow: u64,
    dumps: u32,
    /// The area each terminal last asked for: unchanged requests are recorded once, not on
    /// every redraw.
    asking: HashMap<u64, Rectangle>,
}

impl ImeTrace {
    pub fn new(start: Instant, capacity: usize) -> Self {
        Self {
            start,
            capacity: capacity.max(1),
            entries: VecDeque::new(),
            overflow: 0,
            dumps: 0,
            asking: HashMap::new(),
        }
    }

    /// Whether `value` of [`TRACE_ENV_VAR`] turns the trace on.
    pub fn is_on(value: Option<&str>) -> bool {
        value == Some("1")
    }

    /// The process-wide trace, when [`TRACE_ENV_VAR`] was `1` at the first use.
    pub fn global() -> Option<&'static Mutex<ImeTrace>> {
        static TRACE: OnceLock<Option<Mutex<ImeTrace>>> = OnceLock::new();
        TRACE
            .get_or_init(|| {
                let value = std::env::var(TRACE_ENV_VAR).ok();
                Self::is_on(value.as_deref())
                    .then(|| Mutex::new(Self::new(Instant::now(), TRACE_CAPACITY)))
            })
            .as_ref()
    }

    /// Records `kind` for `terminal` in the global trace, if it is on.
    pub fn trace(terminal: u64, kind: TraceKind) {
        if let Some(trace) = Self::global() {
            let mut trace = trace.lock().unwrap_or_else(PoisonError::into_inner);
            trace.record(Instant::now(), terminal, kind);
        }
    }

    /// Where dumps go: [`TRACE_OUT_ENV_VAR`], else [`TRACE_FILE_NAME`] in the per-user log
    /// directory (`AppPaths::log_dir`), never a shared temp folder where another local user
    /// could pre-create the name as a link. Fails when that directory cannot be resolved.
    pub fn out_path() -> Result<PathBuf, PathsError> {
        Self::out_path_from(std::env::var_os(TRACE_OUT_ENV_VAR), || {
            AppPaths::resolve().map(|paths| paths.log_dir().to_path_buf())
        })
    }

    /// [`out_path`](Self::out_path) with the override and the log directory passed in; `log_dir`
    /// is only called when there is no override.
    fn out_path_from(
        out_env: Option<OsString>,
        log_dir: impl FnOnce() -> Result<PathBuf, PathsError>,
    ) -> Result<PathBuf, PathsError> {
        match out_env.filter(|path| !path.is_empty()) {
            Some(path) => Ok(PathBuf::from(path)),
            None => log_dir().map(|dir| dir.join(TRACE_FILE_NAME)),
        }
    }

    /// Whether a key press is the dump key, Ctrl+Shift+F12.
    pub fn is_dump_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> bool {
        matches!(key, keyboard::Key::Named(keyboard::key::Named::F12))
            && modifiers.control()
            && modifiers.shift()
            && !modifiers.alt()
            && !modifiers.logo()
    }

    pub fn record(&mut self, now: Instant, terminal: u64, kind: TraceKind) {
        match kind {
            TraceKind::Request(area) => {
                if self.asking.insert(terminal, area) == Some(area) {
                    return;
                }
            }
            TraceKind::Release => {
                if self.asking.remove(&terminal).is_none() {
                    return;
                }
            }
            // The request after a skip is a new one even at the same area.
            TraceKind::ResetSkip => {
                self.asking.remove(&terminal);
            }
            _ => {}
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
            self.overflow += 1;
        }
        self.entries.push_back(TraceEntry {
            at: now.saturating_duration_since(self.start),
            terminal,
            kind,
        });
    }

    #[cfg(test)]
    pub fn entries(&self) -> impl Iterator<Item = &TraceEntry> {
        self.entries.iter()
    }

    /// The buffered entries as text, oldest first, under a numbered header; empties the buffer.
    pub fn take_dump(&mut self) -> String {
        use std::fmt::Write as _;

        self.dumps += 1;
        let mut text = format!(
            "# dump {}: {} entries, {} older entries dropped\n",
            self.dumps,
            self.entries.len(),
            self.overflow
        );
        for entry in self.entries.drain(..) {
            let _ = writeln!(
                text,
                "{:>12.3} t{} {}",
                entry.at.as_secs_f64() * 1000.0,
                entry.terminal,
                entry.kind
            );
        }
        self.overflow = 0;
        text
    }

    /// Appends a dump to `path`; returns how many entries it held.
    pub fn dump_to(&mut self, path: &Path) -> io::Result<usize> {
        let count = self.entries.len();
        let text = self.take_dump();
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(text.as_bytes())?;
        Ok(count)
    }

    /// Appends the global trace to [`out_path`](Self::out_path) and logs where (Ctrl+Shift+F12).
    pub fn dump_global() {
        let Some(trace) = Self::global() else {
            return;
        };
        let path = match Self::out_path() {
            Ok(path) => path,
            Err(err) => {
                tracing::error!(%err, "IME trace dump skipped: no per-user log directory");
                return;
            }
        };
        if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty())
            && let Err(err) = ensure_private_dir(dir)
        {
            tracing::warn!(%err, path = %path.display(), "IME trace dump failed");
            return;
        }
        let written = trace
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dump_to(&path);
        match written {
            Ok(entries) => tracing::info!(entries, path = %path.display(), "IME trace dumped"),
            Err(err) => tracing::warn!(%err, path = %path.display(), "IME trace dump failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_follow_the_grid_width_rule() {
        let cells = segment("a\u{4e2d}e\u{301}\u{1f44d}\u{1f3fd}");
        let summary: Vec<(&str, usize, usize)> = cells
            .iter()
            .map(|c| (c.text.as_str(), c.width, c.byte_start))
            .collect();
        assert_eq!(
            summary,
            [
                ("a", 1, 0),
                ("\u{4e2d}", 2, 1),
                ("e\u{301}", 1, 4),
                ("\u{1f44d}\u{1f3fd}", 2, 7),
            ]
        );
        assert_eq!(width(&cells), 6);
        assert_eq!(segment(""), []);
        assert_eq!(segment("\u{200b}")[0].width, 1, "zero-width stays visible");
    }

    #[test]
    fn the_caret_maps_bytes_to_columns() {
        let mut ime = ImeState::default();
        // "にほん" with the caret after the second character (byte 6).
        assert!(ime.set("\u{306b}\u{307b}\u{3093}", Some(6..6)));
        assert_eq!(ime.caret_col(), Some(4));
        assert!(
            !ime.set("\u{306b}\u{307b}\u{3093}", Some(6..6)),
            "unchanged"
        );
        assert!(ime.set("\u{306b}\u{307b}\u{3093}", None));
        assert_eq!(ime.caret_col(), None);
        assert!(
            ime.set("ab", Some(9..9)),
            "an out-of-range caret is dropped"
        );
        assert_eq!(ime.caret_col(), None);
        assert!(ime.clear());
        assert!(!ime.is_composing());
        assert!(!ime.clear());
    }

    #[test]
    fn long_preedits_are_bounded() {
        let mut ime = ImeState::default();
        ime.set(&"\u{3042}".repeat(MAX_PREEDIT_CHARS + 10), None);
        assert_eq!(ime.cells().len(), MAX_PREEDIT_CHARS);
    }

    #[test]
    fn a_reset_skips_exactly_one_redraw_and_all_its_reruns() {
        let start = Instant::now();
        let at = |ms| start + std::time::Duration::from_millis(ms);
        let mut reset = ImeReset::default();
        assert!(reset.redraw(at(0)), "idle asks every redraw");
        assert!(!reset.is_running());

        reset.arm();
        assert!(reset.is_running());
        assert!(!reset.redraw(at(16)), "the first redraw skips");
        assert!(!reset.redraw(at(16)), "so does iced's rerun of it");
        assert!(reset.is_running(), "events are still fenced");
        assert!(reset.redraw(at(32)), "the next redraw asks again");
        assert!(!reset.is_running());
        assert!(reset.redraw(at(32)), "and keeps asking");

        // Armed again mid-reset: the skip starts over.
        reset.arm();
        assert!(!reset.redraw(at(48)));
        reset.arm();
        assert!(!reset.redraw(at(64)));
        assert!(reset.redraw(at(80)));
    }

    fn ime(event: input_method::Event, dropped: bool) -> TraceKind {
        TraceKind::Ime {
            event: ImeKind::of(&event),
            dropped,
        }
    }

    #[test]
    fn the_trace_never_holds_composition_text() {
        // A `Copy` entry cannot own a string, so no text can be stored, only lengths.
        fn copy<T: Copy>() {}
        copy::<TraceEntry>();

        let secret = "hunter2\u{79d8}\u{5bc6}";
        let start = Instant::now();
        let mut trace = ImeTrace::new(start, 16);
        for event in [
            input_method::Event::Opened,
            input_method::Event::Preedit(secret.to_owned(), Some(3..3)),
            input_method::Event::Commit(secret.to_owned()),
            input_method::Event::Closed,
        ] {
            trace.record(start, 1, ime(event, false));
        }
        trace.record(
            start,
            1,
            ime(input_method::Event::Commit(secret.to_owned()), true),
        );
        let shown = format!("{:?}", trace.entries().collect::<Vec<_>>());
        let dump = trace.take_dump();
        for text in [&shown, &dump] {
            assert!(
                !text.contains("hunter2") && !text.contains('\u{79d8}'),
                "{text}"
            );
        }
        assert!(dump.contains("preedit len=9") && dump.contains("commit len=9 dropped"));
    }

    #[test]
    fn the_dump_lists_entries_in_order_and_starts_over() {
        let start = Instant::now();
        let ms = |n| start + Duration::from_millis(n);
        let mut trace = ImeTrace::new(start, 16);
        let area = Rectangle::new(iced::Point::new(14.0, 40.0), iced::Size::new(8.0, 18.0));
        trace.record(ms(5), 3, TraceKind::Request(area));
        trace.record(
            ms(7),
            3,
            ime(input_method::Event::Preedit("ab".into(), None), false),
        );
        trace.record(ms(9), 3, TraceKind::FocusOut { abandoned: true });
        trace.record(ms(9), 4, TraceKind::ResetArmed);
        trace.record(ms(12), 4, TraceKind::ResetSkip);
        assert_eq!(
            trace.take_dump(),
            "# dump 1: 5 entries, 0 older entries dropped\n\
             \x20      5.000 t3 request area=14.0,40.0 8.0x18.0\n\
             \x20      7.000 t3 preedit len=2\n\
             \x20      9.000 t3 focus-out abandoned\n\
             \x20      9.000 t4 reset-armed\n\
             \x20     12.000 t4 reset-skip\n"
        );
        assert_eq!(
            trace.take_dump(),
            "# dump 2: 0 entries, 0 older entries dropped\n"
        );
    }

    #[test]
    fn unchanged_requests_are_recorded_once() {
        let start = Instant::now();
        let mut trace = ImeTrace::new(start, 16);
        let at = |x| Rectangle::new(iced::Point::new(x, 0.0), iced::Size::new(8.0, 18.0));
        trace.record(start, 1, TraceKind::Release);
        trace.record(start, 1, TraceKind::Request(at(0.0)));
        trace.record(start, 1, TraceKind::Request(at(0.0)));
        trace.record(start, 1, TraceKind::Request(at(8.0)));
        trace.record(start, 1, TraceKind::ResetSkip);
        trace.record(start, 1, TraceKind::Request(at(8.0)));
        trace.record(start, 1, TraceKind::Release);
        trace.record(start, 1, TraceKind::Release);
        let kinds: Vec<String> = trace.entries().map(|e| e.kind.to_string()).collect();
        assert_eq!(
            kinds,
            [
                "request area=0.0,0.0 8.0x18.0",
                "request area=8.0,0.0 8.0x18.0",
                "reset-skip",
                "request area=8.0,0.0 8.0x18.0",
                "release",
            ]
        );
    }

    #[test]
    fn the_trace_is_bounded_and_counts_what_it_dropped() {
        let start = Instant::now();
        let mut trace = ImeTrace::new(start, 3);
        for terminal in 0..5 {
            trace.record(start, terminal, TraceKind::FocusIn);
        }
        let kept: Vec<u64> = trace.entries().map(|e| e.terminal).collect();
        assert_eq!(kept, [2, 3, 4]);
        assert!(
            trace
                .take_dump()
                .starts_with("# dump 1: 3 entries, 2 older entries dropped\n")
        );
    }

    #[test]
    fn dumps_append_to_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("trace.txt");
        let start = Instant::now();
        let mut trace = ImeTrace::new(start, 16);
        trace.record(start, 1, TraceKind::WindowUnfocused);
        assert_eq!(trace.dump_to(&path).expect("dump"), 1);
        trace.record(start, 1, TraceKind::WindowFocused);
        assert_eq!(trace.dump_to(&path).expect("dump"), 1);
        let text = std::fs::read_to_string(&path).expect("read");
        assert_eq!(text.matches("# dump ").count(), 2);
        assert!(text.contains("window-unfocused") && text.contains("window-focused"));
    }

    #[test]
    fn the_default_dump_file_is_in_the_log_directory_never_the_temp_folder() {
        let log_dir = PathBuf::from("log-dir-sentinel");
        for out_env in [None, Some(OsString::new())] {
            let path = ImeTrace::out_path_from(out_env, || Ok(log_dir.clone())).expect("path");
            assert_eq!(path, log_dir.join(TRACE_FILE_NAME));
            assert!(!path.starts_with(std::env::temp_dir()));
        }
    }

    #[test]
    fn the_out_env_var_overrides_the_default_without_resolving_the_log_directory() {
        let path = ImeTrace::out_path_from(Some(OsString::from("custom.txt")), || {
            panic!("the log directory is not needed")
        })
        .expect("path");
        assert_eq!(path, PathBuf::from("custom.txt"));
    }

    #[test]
    fn an_unresolvable_log_directory_is_an_error_not_a_temp_fallback() {
        let result = ImeTrace::out_path_from(None, || Err(PathsError::NoUserDirectories));
        assert!(matches!(result, Err(PathsError::NoUserDirectories)));
    }

    #[test]
    fn only_one_turns_the_trace_on_and_only_ctrl_shift_f12_dumps() {
        assert!(ImeTrace::is_on(Some("1")));
        for value in [None, Some(""), Some("0"), Some("true"), Some("yes")] {
            assert!(!ImeTrace::is_on(value), "{value:?}");
        }
        let f12 = keyboard::Key::Named(keyboard::key::Named::F12);
        let ctrl_shift = keyboard::Modifiers::CTRL | keyboard::Modifiers::SHIFT;
        assert!(ImeTrace::is_dump_key(&f12, ctrl_shift));
        assert!(!ImeTrace::is_dump_key(&f12, keyboard::Modifiers::CTRL));
        assert!(!ImeTrace::is_dump_key(
            &f12,
            ctrl_shift | keyboard::Modifiers::ALT
        ));
        let f11 = keyboard::Key::Named(keyboard::key::Named::F11);
        assert!(!ImeTrace::is_dump_key(&f11, ctrl_shift));
    }

    #[test]
    fn preedits_shift_left_to_fit() {
        assert_eq!(fit_start(10, 4, 80), 10);
        assert_eq!(fit_start(78, 4, 80), 76);
        assert_eq!(fit_start(5, 100, 80), 0, "wider than the grid starts at 0");
    }
}
