//! What is drawn over (and under) the cells without touching them: selection (linear or
//! block), IME preedit (4-3, see `ime`), cursor, hovered-hyperlink underline, the terminal
//! background, and the attribute composition for 3-4's highlight spans.
//!
//! Highlight spans change a cell's *rendered* attributes, so they are composed into the cell
//! instances ([`apply_highlight`], called by the frame builder) rather than drawn as quads;
//! `Overlay::apply_to` produces a copy and the grid's interned attributes stay untouched.
//! Selection, cursor and hover are [`OverlayInstance`] quads drawn after the cells.
//!
//! # Security
//!
//! A hovered link is shown by its real target ([`display_uri`] of `Hyperlink::uri`, from the
//! parser's gate-mediated store), never by the text printed in the cells, and with invisible
//! and bidirectional control characters made visible so a URI cannot be visually spoofed.

use std::ops::Range;

use transitus_term::cell::Attrs;
use transitus_term::csi::CursorShape;
use transitus_term::grid::Grid;
use transitus_term::highlight::HighlightSpan;
use transitus_term::scrollback::Scrollback;

use super::frame::{CellFrame, CellInstance};
use super::glyph_atlas::CellMetrics;
use super::ime::PreeditOverlay;

/// Longest URI shown on hover, in characters; the rest is elided.
pub const MAX_DISPLAY_URI_CHARS: usize = 512;

/// Composes highlight spans onto a row's attributes (cells outside every span are unchanged).
pub fn apply_highlight(attrs: &mut [Attrs], spans: &[HighlightSpan]) {
    for span in spans {
        let end = span.cols.end.min(attrs.len());
        let start = span.cols.start.min(end);
        for slot in &mut attrs[start..end] {
            *slot = span.overlay.apply_to(*slot);
        }
    }
}

/// `uri` made safe to display: control, bidirectional-override and invisible formatting
/// characters are shown as `\u{..}` escapes, and very long values are elided at the end.
pub fn display_uri(uri: &str) -> String {
    let mut out = String::with_capacity(uri.len().min(MAX_DISPLAY_URI_CHARS * 4));
    for (count, c) in uri.chars().enumerate() {
        if count == MAX_DISPLAY_URI_CHARS {
            out.push('\u{2026}');
            break;
        }
        if is_invisible_or_control(c) {
            out.push_str(&format!("\\u{{{:04x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

fn is_invisible_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
        )
}

/// One overlay quad. Rectangles are physical pixels relative to the grid origin.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OverlayInstance {
    pub rect: [f32; 4],
    /// Atlas rectangle (x, y, width, height) for glyph kinds.
    pub glyph: [u16; 4],
    /// Straight RGBA.
    pub color: [u8; 4],
    pub kind: u32,
}

impl OverlayInstance {
    pub const SOLID: u32 = 0;
    /// Atlas coverage tinted with `color`.
    pub const MASK_GLYPH: u32 = 1;
    /// Atlas color glyph drawn as-is.
    pub const COLOR_GLYPH: u32 = 2;
    /// Solid color over the whole widget (ignores `rect`).
    pub const FILL_VIEWPORT: u32 = 3;

    /// Bytes per packed instance (matches the vertex layout in `cell_pipeline`).
    pub const STRIDE: usize = 32;

    pub fn solid(x: f32, y: f32, width: f32, height: f32, color: [u8; 4]) -> Self {
        Self {
            rect: [x, y, width, height],
            glyph: [0; 4],
            color,
            kind: Self::SOLID,
        }
    }

    pub fn pack(&self, out: &mut Vec<u8>) {
        for v in self.rect {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in self.glyph {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.color);
        out.extend_from_slice(&self.kind.to_le_bytes());
    }
}

/// Where and how to draw the cursor, in visible-grid coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CursorOverlay {
    pub row: usize,
    pub col: usize,
    pub shape: CursorShape,
    /// Unfocused terminals show a hollow block whatever the shape.
    pub focused: bool,
    pub color: [u8; 4],
}

/// A normalized selection: `start` inclusive, `end` exclusive, as (absolute row, column). A
/// block selection covers columns `start.1..end.1` of every row from `start.0` to `end.0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionRange {
    pub start: (u64, usize),
    pub end: (u64, usize),
    pub block: bool,
}

impl SelectionRange {
    /// The grid's current selection resolved against reflow-aware anchors; `block` is the
    /// column range when the terminal made it a block selection.
    pub fn from_grid(grid: &Grid, sb: &Scrollback, block: Option<(usize, usize)>) -> Option<Self> {
        let selection = grid.selection()?;
        let a = grid.resolve_anchor(sb, selection.start)?;
        let b = grid.resolve_anchor(sb, selection.end)?;
        let (start, end) = if a <= b { (a, b) } else { (b, a) };
        if let Some((from, to)) = block {
            return (from < to).then_some(Self {
                start: (start.0, from),
                end: (end.0, to),
                block: true,
            });
        }
        (start != end).then_some(Self {
            start,
            end,
            block: false,
        })
    }

    /// Selected columns of absolute row `abs` in a grid `cols` wide.
    pub fn columns(&self, abs: u64, cols: usize) -> Option<Range<usize>> {
        if abs < self.start.0 || abs > self.end.0 {
            return None;
        }
        if self.block {
            let range = self.start.1.min(cols)..self.end.1.min(cols);
            return (!range.is_empty()).then_some(range);
        }
        let from = if abs == self.start.0 { self.start.1 } else { 0 };
        let to = if abs == self.end.0 { self.end.1 } else { cols };
        let range = from.min(cols)..to.min(cols);
        (!range.is_empty()).then_some(range)
    }
}

/// Everything the overlay is built from.
pub struct OverlayInputs<'a> {
    pub frame: &'a CellFrame,
    pub metrics: &'a CellMetrics,
    /// Terminal background (drawn under the cells).
    pub underlay: [u8; 4],
    pub selection: Option<SelectionRange>,
    /// The tint of the selected cells; the selection outline derives its color from it.
    pub selection_color: [u8; 4],
    pub cursor: Option<CursorOverlay>,
    /// Frame-local id of the hovered hyperlink.
    pub hovered_link: Option<u16>,
    /// IME composition drawn at the cursor (the cursor itself is hidden meanwhile).
    pub preedit: Option<PreeditOverlay<'a>>,
}

/// Quads drawn before the cells (`underlay`) and after them (`top`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Overlay {
    pub underlay: Vec<OverlayInstance>,
    pub top: Vec<OverlayInstance>,
}

/// Builds the overlay quads for one frame.
pub fn build(inputs: &OverlayInputs<'_>) -> Overlay {
    let m = inputs.metrics;
    let (cw, ch) = (f32::from(m.width), f32::from(m.height));
    let frame = inputs.frame;
    let mut top = Vec::new();

    if let Some(selection) = inputs.selection {
        for r in 0..frame.rows {
            if let Some(cols) = selection.columns(frame.top_abs + r as u64, frame.cols) {
                top.push(OverlayInstance::solid(
                    cols.start as f32 * cw,
                    r as f32 * ch,
                    cols.len() as f32 * cw,
                    ch,
                    inputs.selection_color,
                ));
            }
        }
        push_selection_outline(
            &mut top,
            frame,
            m,
            &selection,
            inputs.underlay,
            inputs.selection_color,
        );
    }

    if let Some(link) = inputs.hovered_link {
        push_link_underline(&mut top, frame, m, link);
    }

    if let Some(preedit) = &inputs.preedit {
        push_preedit(&mut top, frame, m, preedit);
    }

    if let Some(cursor) = inputs.cursor {
        push_cursor(&mut top, frame, m, &cursor, inputs.underlay);
    }

    Overlay {
        underlay: vec![OverlayInstance {
            kind: OverlayInstance::FILL_VIEWPORT,
            ..OverlayInstance::solid(0.0, 0.0, 0.0, 0.0, inputs.underlay)
        }],
        top,
    }
}

/// Relative luminance of an sRGB color (alpha ignored).
fn luminance(color: [u8; 4]) -> f32 {
    let channel = |v: u8| {
        let v = f32::from(v) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(color[0]) + 0.7152 * channel(color[1]) + 0.0722 * channel(color[2])
}

/// WCAG contrast ratio between two colors.
fn contrast(a: [u8; 4], b: [u8; 4]) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// The color of the selection outline: the selection color made opaque, so the border reads as
/// a stronger version of the fill. Where that is closer to the terminal background than
/// [`crate::theme::floor::SELECTION`] (a background near the tint, or a monochrome profile), it
/// moves toward white or black, whichever contrasts more with the background, until it clears
/// the floor, so the selection stays visible where its translucent tint does not.
pub fn selection_outline_color(underlay: [u8; 4], selection: [u8; 4]) -> [u8; 4] {
    // Headroom above the floor so rounding in the renderer cannot dip below it.
    const MARGIN: f32 = 0.05;
    const STEPS: u16 = 50;
    let wanted = crate::theme::floor::SELECTION + MARGIN;
    let start = [selection[0], selection[1], selection[2], 255];
    let extreme = if contrast([255, 255, 255, 255], underlay) >= contrast([0, 0, 0, 255], underlay)
    {
        [255, 255, 255, 255]
    } else {
        [0, 0, 0, 255]
    };
    (0..=STEPS)
        .map(|step| {
            let t = f32::from(step) / f32::from(STEPS);
            let mix = |from: u8, to: u8| {
                (f32::from(from) + (f32::from(to) - f32::from(from)) * t).round() as u8
            };
            [
                mix(start[0], extreme[0]),
                mix(start[1], extreme[1]),
                mix(start[2], extreme[2]),
                255,
            ]
        })
        .find(|&color| contrast(color, underlay) >= wanted)
        .unwrap_or(extreme)
}

/// A thin opaque outline around the selected cells, beside the tint: a vertical edge at each
/// end of every selected row's range, a horizontal edge on the cells whose neighbor above or
/// below is not selected. It is one underline thick (at least one pixel).
fn push_selection_outline(
    out: &mut Vec<OverlayInstance>,
    frame: &CellFrame,
    m: &CellMetrics,
    selection: &SelectionRange,
    underlay: [u8; 4],
    selection_color: [u8; 4],
) {
    let (cw, ch) = (f32::from(m.width), f32::from(m.height));
    let t = f32::from(m.underline_thickness).max(1.0);
    let color = selection_outline_color(underlay, selection_color);
    // By absolute row, so the rows just above and below the view still count as neighbors.
    let abs_range = |abs: Option<u64>| abs.and_then(|abs| selection.columns(abs, frame.cols));
    // The part of `cols` that `other` does not cover (at most two runs).
    let uncovered = |cols: &Range<usize>, other: Option<Range<usize>>| -> Vec<Range<usize>> {
        let Some(other) = other else {
            return vec![cols.clone()];
        };
        let mut runs = Vec::new();
        let left = cols.start..cols.end.min(other.start);
        if !left.is_empty() {
            runs.push(left);
        }
        let right = cols.start.max(other.end)..cols.end;
        if !right.is_empty() {
            runs.push(right);
        }
        runs
    };
    for r in 0..frame.rows {
        let abs = frame.top_abs + r as u64;
        let Some(cols) = abs_range(Some(abs)) else {
            continue;
        };
        let y = r as f32 * ch;
        let left = cols.start as f32 * cw;
        let right = cols.end as f32 * cw;
        out.push(OverlayInstance::solid(left, y, t, ch, color));
        out.push(OverlayInstance::solid(right - t, y, t, ch, color));
        for run in uncovered(&cols, abs_range(abs.checked_sub(1))) {
            let x = run.start as f32 * cw;
            out.push(OverlayInstance::solid(
                x,
                y,
                run.len() as f32 * cw,
                t,
                color,
            ));
        }
        for run in uncovered(&cols, abs_range(Some(abs + 1))) {
            let x = run.start as f32 * cw;
            out.push(OverlayInstance::solid(
                x,
                y + ch - t,
                run.len() as f32 * cw,
                t,
                color,
            ));
        }
    }
}

/// A solid underline under every run of cells belonging to the hovered link.
fn push_link_underline(
    out: &mut Vec<OverlayInstance>,
    frame: &CellFrame,
    m: &CellMetrics,
    id: u16,
) {
    let (cw, ch) = (f32::from(m.width), f32::from(m.height));
    for r in 0..frame.rows {
        let row_links = &frame.links[r * frame.cols..(r + 1) * frame.cols];
        let mut c = 0;
        while c < frame.cols {
            if row_links[c] != id {
                c += 1;
                continue;
            }
            let start = c;
            while c < frame.cols && row_links[c] == id {
                c += 1;
            }
            // A wide cell at the end of the run covers its spacer too.
            let end = if frame
                .cell(r, c - 1)
                .is_some_and(|i| i.flags & CellInstance::WIDE != 0)
            {
                (c + 1).min(frame.cols)
            } else {
                c
            };
            let color = frame
                .cell(r, start)
                .map_or([255; 4], |i| [i.fg[0], i.fg[1], i.fg[2], 255]);
            out.push(OverlayInstance::solid(
                start as f32 * cw,
                r as f32 * ch + f32::from(m.underline_y),
                (end - start) as f32 * cw,
                f32::from(m.underline_thickness),
                color,
            ));
        }
    }
}

/// The IME preedit: an opaque background over its cells, its glyphs, an underline marking it
/// as uncommitted, and a bar caret. Cells past the right edge are clipped.
fn push_preedit(
    out: &mut Vec<OverlayInstance>,
    frame: &CellFrame,
    m: &CellMetrics,
    preedit: &PreeditOverlay<'_>,
) {
    if preedit.row >= frame.rows || preedit.col >= frame.cols {
        return;
    }
    let (cw, ch) = (f32::from(m.width), f32::from(m.height));
    let visible = preedit.width.min(frame.cols - preedit.col);
    let x = preedit.col as f32 * cw;
    let y = preedit.row as f32 * ch;
    out.push(OverlayInstance::solid(
        x,
        y,
        visible.max(1) as f32 * cw,
        ch,
        preedit.bg,
    ));
    for glyph in preedit.glyphs {
        let span = if glyph.wide { 2 } else { 1 };
        let slot = glyph.slot;
        if slot.is_empty() || glyph.offset + span > visible {
            continue;
        }
        let gx = x + glyph.offset as f32 * cw;
        out.push(OverlayInstance {
            rect: [
                gx + f32::from(slot.left),
                y + f32::from(slot.top),
                f32::from(slot.width),
                f32::from(slot.height),
            ],
            glyph: [slot.x, slot.y, slot.width, slot.height],
            color: preedit.fg,
            kind: if slot.color {
                OverlayInstance::COLOR_GLYPH
            } else {
                OverlayInstance::MASK_GLYPH
            },
        });
    }
    out.push(OverlayInstance::solid(
        x,
        y + f32::from(m.underline_y),
        visible as f32 * cw,
        f32::from(m.underline_thickness).max(1.0),
        preedit.fg,
    ));
    if let Some(caret) = preedit.caret.filter(|c| *c <= visible) {
        let stroke = m.scale.round().max(1.0);
        out.push(OverlayInstance::solid(
            x + caret as f32 * cw,
            y,
            stroke,
            ch,
            preedit.fg,
        ));
    }
}

fn push_cursor(
    out: &mut Vec<OverlayInstance>,
    frame: &CellFrame,
    m: &CellMetrics,
    cursor: &CursorOverlay,
    underlay: [u8; 4],
) {
    let Some(cell) = frame.cell(cursor.row, cursor.col) else {
        return;
    };
    let (cw, ch) = (f32::from(m.width), f32::from(m.height));
    let x = cursor.col as f32 * cw;
    let y = cursor.row as f32 * ch;
    let width = if cell.flags & CellInstance::WIDE != 0 {
        cw * 2.0
    } else {
        cw
    };
    // About 2 logical pixels, never thinner than one physical pixel.
    let stroke = (2.0 * m.scale).round().max(1.0);
    let color = cursor.color;

    if !cursor.focused {
        let t = f32::from(m.underline_thickness).max(1.0);
        out.push(OverlayInstance::solid(x, y, width, t, color));
        out.push(OverlayInstance::solid(x, y + ch - t, width, t, color));
        out.push(OverlayInstance::solid(x, y, t, ch, color));
        out.push(OverlayInstance::solid(x + width - t, y, t, ch, color));
        return;
    }
    match cursor.shape {
        CursorShape::Block => {
            out.push(OverlayInstance::solid(x, y, width, ch, color));
            let glyph = cell.glyph;
            if !glyph.is_empty() {
                // Redraw the glyph on top of the block in the background color.
                let text = if cell.bg[3] == 0 { underlay } else { cell.bg };
                out.push(OverlayInstance {
                    rect: [
                        x + f32::from(glyph.left),
                        y + f32::from(glyph.top),
                        f32::from(glyph.width),
                        f32::from(glyph.height),
                    ],
                    glyph: [glyph.x, glyph.y, glyph.width, glyph.height],
                    color: [text[0], text[1], text[2], 255],
                    kind: if glyph.color {
                        OverlayInstance::COLOR_GLYPH
                    } else {
                        OverlayInstance::MASK_GLYPH
                    },
                });
            }
        }
        CursorShape::Underline => {
            out.push(OverlayInstance::solid(
                x,
                y + ch - stroke,
                width,
                stroke,
                color,
            ));
        }
        CursorShape::Bar => {
            out.push(OverlayInstance::solid(x, y, stroke, ch, color));
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_term::cell::{AttrFlags, Color};
    use transitus_term::highlight::Overlay as HighlightOverlay;

    use super::super::glyph_atlas::tests::test_metrics;
    use super::*;

    #[test]
    fn highlight_spans_compose_without_touching_other_cells() {
        let base = Attrs {
            fg: Color::Indexed(2),
            ..Attrs::default()
        };
        let mut attrs = vec![base; 6];
        let spans = [HighlightSpan {
            cols: 1..3,
            rule: 0,
            overlay: HighlightOverlay {
                fg: Some(Color::Rgb(255, 0, 0)),
                bold: true,
                ..HighlightOverlay::default()
            },
        }];

        apply_highlight(&mut attrs, &spans);

        assert_eq!(attrs[0], base);
        assert_eq!(attrs[1].fg, Color::Rgb(255, 0, 0));
        assert!(attrs[2].flags.contains(AttrFlags::BOLD));
        assert_eq!(attrs[3..], [base; 3]);
    }

    #[test]
    fn out_of_range_spans_are_clamped() {
        let mut attrs = vec![Attrs::default(); 2];
        let spans = [HighlightSpan {
            cols: 1..10,
            rule: 0,
            overlay: HighlightOverlay {
                underline: true,
                ..HighlightOverlay::default()
            },
        }];
        apply_highlight(&mut attrs, &spans);
        assert!(!attrs[0].flags.contains(AttrFlags::UNDERLINE));
        assert!(attrs[1].flags.contains(AttrFlags::UNDERLINE));
    }

    #[test]
    fn display_uri_exposes_spoofing_characters() {
        assert_eq!(
            display_uri("https://example.com/a"),
            "https://example.com/a"
        );
        // A right-to-left override would visually reverse the tail of the URI.
        assert_eq!(
            display_uri("https://evil.test/\u{202e}moc.elgoog"),
            "https://evil.test/\\u{202e}moc.elgoog"
        );
        assert_eq!(display_uri("a\u{200b}b\u{7}c"), "a\\u{200b}b\\u{0007}c");

        let long = "x".repeat(MAX_DISPLAY_URI_CHARS + 10);
        let shown = display_uri(&long);
        assert_eq!(shown.chars().count(), MAX_DISPLAY_URI_CHARS + 1);
        assert!(shown.ends_with('\u{2026}'));
    }

    #[test]
    fn selection_columns_cover_multi_row_ranges() {
        let sel = SelectionRange {
            start: (10, 3),
            end: (12, 2),
            block: false,
        };
        assert_eq!(sel.columns(9, 8), None);
        assert_eq!(sel.columns(10, 8), Some(3..8));
        assert_eq!(sel.columns(11, 8), Some(0..8));
        assert_eq!(sel.columns(12, 8), Some(0..2));
        assert_eq!(sel.columns(13, 8), None);
        let empty_tail = SelectionRange {
            start: (1, 0),
            end: (2, 0),
            block: false,
        };
        assert_eq!(empty_tail.columns(2, 8), None);
        let block = SelectionRange {
            start: (10, 2),
            end: (12, 5),
            block: true,
        };
        assert_eq!(block.columns(9, 8), None);
        for abs in 10..=12 {
            assert_eq!(block.columns(abs, 8), Some(2..5));
        }
        assert_eq!(block.columns(11, 4), Some(2..4), "clipped to the grid");
    }

    fn frame_with(cols: usize, rows: usize) -> CellFrame {
        let mut frame = CellFrame {
            cols,
            rows,
            ..CellFrame::default()
        };
        for i in 0..cols * rows {
            frame.cells.push(CellInstance {
                col: (i % cols) as u16,
                row: (i / cols) as u16,
                glyph: super::super::glyph_atlas::AtlasSlot::EMPTY,
                fg: [200, 200, 200, 255],
                bg: [0; 4],
                flags: 0,
            });
        }
        frame.links = vec![0; cols * rows];
        frame
    }

    #[test]
    fn cursor_shapes_produce_the_expected_quads() {
        let metrics = test_metrics(1.5);
        let mut frame = frame_with(4, 2);
        frame.cells[5].glyph = super::super::glyph_atlas::AtlasSlot {
            x: 10,
            y: 20,
            width: 8,
            height: 12,
            left: 1,
            top: 3,
            color: false,
        };
        let (cw, ch) = (f32::from(metrics.width), f32::from(metrics.height));
        let cursor = |shape, focused| CursorOverlay {
            row: 1,
            col: 1,
            shape,
            focused,
            color: [1, 2, 3, 255],
        };
        let build_with = |c| {
            build(&OverlayInputs {
                frame: &frame,
                metrics: &metrics,
                underlay: [9, 9, 9, 255],
                selection: None,
                selection_color: [0; 4],
                cursor: Some(c),
                hovered_link: None,
                preedit: None,
            })
        };

        let block = build_with(cursor(CursorShape::Block, true));
        assert_eq!(block.underlay.len(), 1);
        assert_eq!(block.top.len(), 2, "block plus the glyph redrawn over it");
        assert_eq!(block.top[0].rect, [cw, ch, cw, ch]);
        assert_eq!(block.top[1].kind, OverlayInstance::MASK_GLYPH);
        assert_eq!(block.top[1].rect, [cw + 1.0, ch + 3.0, 8.0, 12.0]);
        assert_eq!(
            block.top[1].color,
            [9, 9, 9, 255],
            "glyph in the background color"
        );

        let bar = build_with(cursor(CursorShape::Bar, true));
        assert_eq!(
            bar.top,
            vec![OverlayInstance::solid(cw, ch, 3.0, ch, [1, 2, 3, 255])]
        );

        let underline = build_with(cursor(CursorShape::Underline, true));
        assert_eq!(underline.top[0].rect, [cw, 2.0 * ch - 3.0, cw, 3.0]);

        let hollow = build_with(cursor(CursorShape::Bar, false));
        assert_eq!(hollow.top.len(), 4, "unfocused cursors are hollow blocks");
    }

    #[test]
    fn hovered_link_gets_a_solid_underline_per_run() {
        let metrics = test_metrics(1.0);
        let mut frame = frame_with(6, 2);
        for i in [1, 2, 3, 6] {
            frame.links[i] = 1;
        }
        frame.links[4] = 2;
        let overlay = build(&OverlayInputs {
            frame: &frame,
            metrics: &metrics,
            underlay: [0; 4],
            selection: None,
            selection_color: [0; 4],
            cursor: None,
            hovered_link: Some(1),
            preedit: None,
        });
        let (cw, ch) = (f32::from(metrics.width), f32::from(metrics.height));
        let y = f32::from(metrics.underline_y);
        let t = f32::from(metrics.underline_thickness);
        assert_eq!(
            overlay.top,
            vec![
                OverlayInstance::solid(cw, y, 3.0 * cw, t, [200, 200, 200, 255]),
                OverlayInstance::solid(0.0, ch + y, cw, t, [200, 200, 200, 255]),
            ]
        );
    }

    #[test]
    fn preedit_draws_background_glyphs_underline_and_caret() {
        use super::super::glyph_atlas::AtlasSlot;
        use super::super::ime::PreeditGlyph;

        let metrics = test_metrics(1.0);
        let frame = frame_with(6, 2);
        let slot = AtlasSlot {
            x: 1,
            y: 2,
            width: 5,
            height: 7,
            left: 1,
            top: 2,
            color: false,
        };
        let glyphs = [
            PreeditGlyph {
                offset: 0,
                wide: true,
                slot,
            },
            PreeditGlyph {
                offset: 2,
                wide: true,
                slot,
            },
        ];
        let overlay = build(&OverlayInputs {
            frame: &frame,
            metrics: &metrics,
            underlay: [0; 4],
            selection: None,
            selection_color: [0; 4],
            cursor: None,
            hovered_link: None,
            preedit: Some(PreeditOverlay {
                row: 1,
                col: 3,
                width: 4,
                glyphs: &glyphs,
                caret: Some(2),
                fg: [9, 8, 7, 255],
                bg: [1, 1, 1, 255],
            }),
        });
        let (cw, ch) = (f32::from(metrics.width), f32::from(metrics.height));
        // Starting at column 3 of 6, only three cells (the first wide glyph) are visible.
        assert_eq!(overlay.top.len(), 4, "{:?}", overlay.top);
        assert_eq!(
            overlay.top[0],
            OverlayInstance::solid(3.0 * cw, ch, 3.0 * cw, ch, [1, 1, 1, 255])
        );
        assert_eq!(overlay.top[1].kind, OverlayInstance::MASK_GLYPH);
        assert_eq!(overlay.top[1].rect, [3.0 * cw + 1.0, ch + 2.0, 5.0, 7.0]);
        assert_eq!(overlay.top[1].color, [9, 8, 7, 255]);
        assert_eq!(
            overlay.top[2].rect[2],
            3.0 * cw,
            "underline over the visible cells"
        );
        assert_eq!(
            overlay.top[3].rect[0],
            5.0 * cw,
            "caret after the first glyph"
        );
    }

    fn selection_overlay(
        frame: &CellFrame,
        metrics: &CellMetrics,
        selection: Option<SelectionRange>,
        underlay: [u8; 4],
    ) -> Overlay {
        build(&OverlayInputs {
            frame,
            metrics,
            underlay,
            selection,
            selection_color: [79, 140, 255, 96],
            cursor: None,
            hovered_link: None,
            preedit: None,
        })
    }

    #[test]
    fn a_selection_is_outlined_as_well_as_tinted() {
        let metrics = test_metrics(1.0);
        let frame = frame_with(6, 3);
        let (cw, ch) = (f32::from(metrics.width), f32::from(metrics.height));
        let t = f32::from(metrics.underline_thickness).max(1.0);
        let border = [79, 140, 255, 255];
        // Row 0 cols 2..6, row 1 all, row 2 cols 0..3.
        let selection = SelectionRange {
            start: (0, 2),
            end: (2, 3),
            block: false,
        };
        let overlay = selection_overlay(&frame, &metrics, Some(selection), [0, 0, 0, 255]);
        let tint = overlay.top.iter().filter(|q| q.color[3] == 96).count();
        assert_eq!(tint, 3, "one tint quad per selected row");
        let outline: Vec<_> = overlay
            .top
            .iter()
            .filter(|q| q.color == border)
            .map(|q| q.rect)
            .collect();
        let has = |rect: [f32; 4]| outline.contains(&rect);
        // Vertical edges at both ends of every row.
        for (row, from, to) in [(0, 2.0, 6.0), (1, 0.0, 6.0), (2, 0.0, 3.0)] {
            let y = row as f32 * ch;
            assert!(has([from * cw, y, t, ch]), "left edge of row {row}");
            assert!(has([to * cw - t, y, t, ch]), "right edge of row {row}");
        }
        // Top of the selection and the notch where row 1 is wider than row 0.
        assert!(has([2.0 * cw, 0.0, 4.0 * cw, t]));
        assert!(has([0.0, ch, 2.0 * cw, t]));
        // Bottom of row 1 where row 2 is shorter, and of the last row.
        assert!(has([3.0 * cw, 2.0 * ch - t, 3.0 * cw, t]));
        assert!(has([0.0, 3.0 * ch - t, 3.0 * cw, t]));
        // No edge across the join of two selected rows.
        assert!(!has([2.0 * cw, ch - t, 4.0 * cw, t]));
        assert!(!has([2.0 * cw, ch, 4.0 * cw, t]));

        let none = selection_overlay(&frame, &metrics, None, [0, 0, 0, 255]);
        assert!(none.top.is_empty(), "no selection, no outline");
    }

    #[test]
    fn a_selection_continuing_off_screen_has_no_edge_at_the_view_border() {
        let metrics = test_metrics(1.0);
        let mut frame = frame_with(4, 2);
        frame.top_abs = 10;
        let (cw, ch) = (f32::from(metrics.width), f32::from(metrics.height));
        let t = f32::from(metrics.underline_thickness).max(1.0);
        let selection = SelectionRange {
            start: (5, 0),
            end: (20, 4),
            block: false,
        };
        let overlay = selection_overlay(&frame, &metrics, Some(selection), [0, 0, 0, 255]);
        let rects: Vec<_> = overlay.top.iter().map(|q| q.rect).collect();
        assert!(!rects.contains(&[0.0, 0.0, 4.0 * cw, t]), "no top edge");
        assert!(
            !rects.contains(&[0.0, 2.0 * ch - t, 4.0 * cw, t]),
            "no bottom edge"
        );
    }

    #[test]
    fn the_outline_stays_visible_over_a_background_equal_to_the_tint() {
        let contrast = |a: [u8; 4], b: [u8; 4]| {
            let lum = |c: [u8; 4]| {
                let f = |v: u8| {
                    let v = f32::from(v) / 255.0;
                    if v <= 0.04045 {
                        v / 12.92
                    } else {
                        ((v + 0.055) / 1.055).powf(2.4)
                    }
                };
                0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2])
            };
            let (hi, lo) = (lum(a).max(lum(b)), lum(a).min(lum(b)));
            (hi + 0.05) / (lo + 0.05)
        };
        let floor = crate::theme::floor::SELECTION;
        // The tint colour itself, both built-in themes' backgrounds, and the extremes.
        for underlay in [
            [79, 140, 255, 255],
            [0, 0, 0, 255],
            [255, 255, 255, 255],
            [30, 30, 30, 255],
            [250, 250, 250, 255],
            [128, 128, 128, 255],
        ] {
            for selection in [[79, 140, 255, 96], [250, 240, 200, 96], [30, 30, 30, 96]] {
                let outline = selection_outline_color(underlay, selection);
                assert_eq!(outline[3], 255, "opaque");
                let ratio = contrast(outline, underlay);
                assert!(
                    ratio >= floor,
                    "{selection:?} on {underlay:?}: outline contrast {ratio:.2}"
                );
            }
        }
    }

    #[test]
    fn the_outline_is_the_selection_color_where_it_already_stands_out() {
        let blue = [79, 140, 255, 96];
        // Default dark theme background, a black terminal and the light theme background.
        for underlay in [[30, 30, 30, 255], [0, 0, 0, 255], [250, 250, 250, 255]] {
            assert_eq!(
                selection_outline_color(underlay, blue),
                [79, 140, 255, 255],
                "{underlay:?}"
            );
        }
    }

    #[test]
    fn a_selection_color_lost_on_the_background_moves_toward_the_stronger_extreme() {
        let blue = [79, 140, 255, 96];
        let near = selection_outline_color([79, 140, 255, 255], blue);
        assert_ne!(near, [79, 140, 255, 255]);
        // A mid-blue background contrasts more with black than with white.
        assert!(near[0] < 79 && near[1] < 140 && near[2] < 255, "{near:?}");

        let light = selection_outline_color([250, 250, 250, 255], [250, 240, 200, 96]);
        assert!(light[0] < 250 && light[2] < 200, "{light:?}");
        assert_ne!(light, [0, 0, 0, 255], "stops at the floor, not at black");
    }

    #[test]
    fn packing_matches_the_stride() {
        let mut out = Vec::new();
        OverlayInstance::solid(1.0, 2.0, 3.0, 4.0, [5, 6, 7, 8]).pack(&mut out);
        assert_eq!(out.len(), OverlayInstance::STRIDE);
        assert_eq!(&out[..4], &1.0_f32.to_le_bytes());
        assert_eq!(&out[24..28], &[5, 6, 7, 8]);
    }
}
