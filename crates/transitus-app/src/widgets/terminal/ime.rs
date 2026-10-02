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

use std::ops::Range;
use std::time::Instant;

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

/// Rasterizes the preedit's clusters into `atlas`. Clusters that no longer fit are dropped
/// (drawn as blank cells); the next grid rebuild resets a full atlas anyway.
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

    #[test]
    fn preedits_shift_left_to_fit() {
        assert_eq!(fit_start(10, 4, 80), 10);
        assert_eq!(fit_start(78, 4, 80), 76);
        assert_eq!(fit_start(5, 100, 80), 0, "wider than the grid starts at 0");
    }
}
