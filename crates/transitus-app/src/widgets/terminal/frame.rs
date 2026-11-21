//! Grid to GPU instances: one [`CellInstance`] per visible cell, diffed per row.
//!
//! [`FrameBuilder::build`] turns the visible rows (screen or a viewport scrolled into history)
//! into a fixed-stride instance array: row `r` always occupies instances
//! `r * cols .. (r + 1) * cols`. Each rebuilt row is compared with what the frame already
//! holds, and only rows whose instances actually changed get a new revision, so the GPU side
//! re-uploads exactly those byte ranges. A frame with no grid change is never rebuilt at all
//! (see `Terminal::ensure_frame`), and a rebuilt-but-identical row uploads nothing.
//!
//! Highlight spans and hyperlink ranges are read here and composed into the
//! instances' colors and decoration flags; the grid's cells and interned attributes are only
//! ever read.

use transitus_term::cell::{AttrFlags, Attrs, Cell, Color};
use transitus_term::grid::{Grapheme, Row};
use transitus_term::highlight::HighlightEngine;
use transitus_term::osc::{ColorSlot, Hyperlink, Palette, Rgb};
use transitus_term::parser::TermParser;

use super::glyph_atlas::{
    AtlasFull, AtlasSlot, CellMetrics, GlyphAtlas, GlyphStyle, GlyphUpload, Rasterizer,
    TerminalFont,
};
use super::overlay;

/// Alpha applied to the foreground of SGR 2 (faint) text.
const DIM_ALPHA: u8 = 160;

/// One visible cell as the GPU sees it. Packed by [`CellInstance::pack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellInstance {
    pub col: u16,
    pub row: u16,
    pub glyph: AtlasSlot,
    /// Straight RGBA.
    pub fg: [u8; 4],
    /// Straight RGBA; alpha 0 where the cell shows the terminal background.
    pub bg: [u8; 4],
    pub flags: u32,
}

impl CellInstance {
    /// The glyph spans two cells (its decorations do too).
    pub const WIDE: u32 = 1;
    /// Draw the glyph's own colors instead of tinting it with `fg`.
    pub const COLOR_GLYPH: u32 = 1 << 1;
    pub const UNDERLINE: u32 = 1 << 2;
    pub const STRIKE: u32 = 1 << 3;
    /// Part of an OSC 8 hyperlink: dotted underline.
    pub const LINK: u32 = 1 << 4;
    /// Blinking text (SGR 5 or 6, or a highlight rule): the glyph is skipped while the blink
    /// phase is off; the background and the decorations stay.
    pub const BLINK: u32 = 1 << 5;

    /// Bytes per packed instance (matches the vertex layout in `cell_pipeline`).
    pub const STRIDE: usize = 28;

    fn blank(col: usize, row: usize) -> Self {
        Self {
            col: clamp_u16(col),
            row: clamp_u16(row),
            glyph: AtlasSlot::EMPTY,
            fg: [0; 4],
            bg: [0; 4],
            flags: 0,
        }
    }

    /// Appends the little-endian vertex representation to `out`.
    pub fn pack(&self, out: &mut Vec<u8>) {
        let g = &self.glyph;
        for v in [self.col, self.row, g.x, g.y, g.width, g.height] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&g.left.to_le_bytes());
        out.extend_from_slice(&g.top.to_le_bytes());
        out.extend_from_slice(&self.fg);
        out.extend_from_slice(&self.bg);
        out.extend_from_slice(&self.flags.to_le_bytes());
    }
}

fn clamp_u16(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

/// RGBA from a palette color.
pub fn rgba(rgb: Rgb, alpha: u8) -> [u8; 4] {
    [rgb.r, rgb.g, rgb.b, alpha]
}

/// The visible cells of one terminal and the bookkeeping the GPU sync needs.
#[derive(Clone, Debug, Default)]
pub struct CellFrame {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<CellInstance>,
    /// Revision at which each row's instances last changed.
    pub row_revision: Vec<u64>,
    /// Bumped by every build that changed at least one row.
    pub revision: u64,
    /// Per cell: 0 for none, else `index + 1` into [`Self::link_table`].
    pub links: Vec<u16>,
    pub link_table: Vec<Hyperlink>,
    /// Absolute history row of visible row 0.
    pub top_abs: u64,
    /// Some visible cell blinks (carries [`CellInstance::BLINK`]); decides whether blink
    /// redraws are needed at all.
    pub has_blink: bool,
}

impl CellFrame {
    fn reshape(&mut self, rows: usize, cols: usize) {
        self.rows = rows;
        self.cols = cols;
        self.cells.clear();
        self.cells
            .extend((0..rows * cols).map(|i| CellInstance::blank(i % cols, i / cols)));
        self.links.clear();
        self.links.resize(rows * cols, 0);
        self.row_revision.clear();
        self.row_revision.resize(rows, 0);
    }

    /// The instance at visible (`row`, `col`).
    pub fn cell(&self, row: usize, col: usize) -> Option<&CellInstance> {
        if col >= self.cols {
            return None;
        }
        self.cells.get(row * self.cols + col)
    }

    /// The hyperlink at visible (`row`, `col`), with its frame-local id.
    pub fn link(&self, row: usize, col: usize) -> Option<(u16, &Hyperlink)> {
        if col >= self.cols {
            return None;
        }
        let id = *self.links.get(row * self.cols + col)?;
        let link = self.link_table.get(usize::from(id).checked_sub(1)?)?;
        Some((id, link))
    }
}

/// CPU state of the atlas texture the GPU must mirror.
#[derive(Clone, Debug, Default)]
pub struct AtlasSync {
    pub epoch: u64,
    pub size: (u16, u16),
    /// Glyph uploads of this epoch not yet taken by a GPU entry.
    pub pending: Vec<GlyphUpload>,
    /// A GPU entry already took uploads of this epoch (a second, fresh entry cannot catch up
    /// and asks for a reset instead).
    pub consumed: bool,
    /// Set by the GPU side when it could not mirror this epoch; the next build resets.
    pub reset_requested: bool,
}

impl AtlasSync {
    /// Moves new uploads from `atlas`, starting over when its epoch changed.
    pub fn absorb(&mut self, atlas: &mut GlyphAtlas) {
        if atlas.epoch() != self.epoch || self.size != atlas.size() {
            *self = Self {
                epoch: atlas.epoch(),
                size: atlas.size(),
                ..Self::default()
            };
        }
        self.pending.extend(atlas.take_pending());
    }
}

/// Everything the renderer thread of control (iced's `prepare`) reads from a terminal, behind
/// one lock. Written by `Terminal::ensure_frame`, read by the GPU sync.
#[derive(Clone, Debug, Default)]
pub struct SharedFrame {
    pub frame: CellFrame,
    pub metrics: Option<CellMetrics>,
    /// Physical pixels between the widget edge and the grid.
    pub padding: u16,
    /// Terminal background, painted under every cell.
    pub underlay: [u8; 4],
    pub atlas: AtlasSync,
    /// Scale factor iced rendered the widget with last (written by `prepare`).
    pub observed_scale: Option<f32>,
}

/// How bold text is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoldOptions {
    /// Bold text in ANSI colors 0-7 takes the colors 8-15.
    pub is_bright: bool,
    /// Bold text uses the bold glyphs.
    pub uses_weight: bool,
}

impl BoldOptions {
    pub fn of(font: &TerminalFont) -> Self {
        Self {
            is_bright: font.bold_is_bright,
            uses_weight: font.bold_uses_bold_weight,
        }
    }
}

impl Default for BoldOptions {
    fn default() -> Self {
        Self::of(&TerminalFont::default())
    }
}

/// Read-only view of the terminal state a frame is built from.
pub struct FrameInputs<'a> {
    pub parser: &'a TermParser,
    pub highlight: &'a HighlightEngine,
    /// Absolute history row shown at the top (the live screen or a scrolled-back viewport).
    pub top_abs: u64,
    pub bold: BoldOptions,
}

/// Counters from one build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuildStats {
    pub rows_changed: usize,
    /// Glyphs dropped because this frame needed more than a maximum-size atlas holds.
    pub glyphs_dropped: usize,
}

/// Default-colored cell colors resolve against these palette slots.
#[derive(Clone, Copy, Debug)]
struct ColorContext<'a> {
    palette: &'a Palette,
    reverse_video: bool,
    underlay: Rgb,
    bold_is_bright: bool,
}

impl ColorContext<'_> {
    fn resolve(&self, attrs: Attrs) -> ([u8; 4], [u8; 4]) {
        let (fg_slot, bg_slot) = if self.reverse_video {
            (ColorSlot::Background, ColorSlot::Foreground)
        } else {
            (ColorSlot::Foreground, ColorSlot::Background)
        };
        let fg_color = match attrs.fg {
            Color::Indexed(n @ 0..=7)
                if self.bold_is_bright && attrs.flags.contains(AttrFlags::BOLD) =>
            {
                Color::Indexed(n + 8)
            }
            other => other,
        };
        let mut fg = self.palette.resolve(fg_color, fg_slot);
        let mut bg = self.palette.resolve(attrs.bg, bg_slot);
        if attrs.flags.contains(AttrFlags::INVERSE) {
            std::mem::swap(&mut fg, &mut bg);
        }
        let fg_alpha = if attrs.flags.contains(AttrFlags::DIM) {
            DIM_ALPHA
        } else {
            255
        };
        let bg_alpha = if bg == self.underlay { 0 } else { 255 };
        (rgba(fg, fg_alpha), rgba(bg, bg_alpha))
    }
}

/// The terminal background: the palette background, or the foreground under DECSCNM.
pub fn underlay_color(palette: &Palette, reverse_video: bool) -> Rgb {
    palette.get(if reverse_video {
        ColorSlot::Foreground
    } else {
        ColorSlot::Background
    })
}

/// Reusable scratch buffers for building rows.
#[derive(Debug, Default)]
pub struct FrameBuilder {
    row: Vec<CellInstance>,
    attrs: Vec<Attrs>,
    links: Vec<u16>,
}

impl FrameBuilder {
    /// Rebuilds every visible row into `frame`, bumping the revision of rows that changed.
    /// Every row is looked up again, so a glyph the atlas evicted since the last build never
    /// lingers in `frame`, and the atlas never evicts a glyph of this build. `AtlasFull` means
    /// the frame does not fit even after eviction; with `allow_overflow` the excess glyphs are
    /// dropped instead.
    pub fn build(
        &mut self,
        inputs: &FrameInputs<'_>,
        atlas: &mut GlyphAtlas,
        rasterizer: &mut dyn Rasterizer,
        metrics: &CellMetrics,
        frame: &mut CellFrame,
        allow_overflow: bool,
    ) -> Result<BuildStats, AtlasFull> {
        let parser = inputs.parser;
        let grid = parser.grid();
        let sb = parser.scrollback();
        let (rows, cols) = (grid.rows(), grid.cols());
        let reverse_video = parser.modes().reverse_video;
        let colors = ColorContext {
            palette: parser.palette(),
            reverse_video,
            underlay: underlay_color(parser.palette(), reverse_video),
            bold_is_bright: inputs.bold.is_bright,
        };
        let reshaped = frame.rows != rows || frame.cols != cols;
        if reshaped {
            frame.reshape(rows, cols);
        }
        let revision = frame.revision + 1;
        atlas.begin_build();
        frame.top_abs = inputs.top_abs;
        frame.link_table.clear();

        let mut stats = BuildStats::default();
        let mut has_blink = false;
        for r in 0..rows {
            let abs = inputs.top_abs + r as u64;
            let row = grid.history_row(sb, abs);
            self.build_row(
                inputs,
                &colors,
                RowSource { row, abs, r, cols },
                RowTargets {
                    atlas,
                    rasterizer,
                    metrics,
                    link_table: &mut frame.link_table,
                },
                allow_overflow,
                &mut stats,
            )?;
            let range = r * cols..(r + 1) * cols;
            if reshaped || frame.cells[range.clone()] != self.row[..] {
                frame.cells[range.clone()].copy_from_slice(&self.row);
                frame.row_revision[r] = revision;
                stats.rows_changed += 1;
            }
            frame.links[range].copy_from_slice(&self.links);
            has_blink |= self.row.iter().any(|c| c.flags & CellInstance::BLINK != 0);
        }
        frame.has_blink = has_blink;
        if stats.rows_changed > 0 {
            frame.revision = revision;
        }
        Ok(stats)
    }

    fn build_row(
        &mut self,
        inputs: &FrameInputs<'_>,
        colors: &ColorContext<'_>,
        source: RowSource<'_>,
        targets: RowTargets<'_>,
        allow_overflow: bool,
        stats: &mut BuildStats,
    ) -> Result<(), AtlasFull> {
        let RowSource { row, abs, r, cols } = source;
        let RowTargets {
            atlas,
            rasterizer,
            metrics,
            link_table,
        } = targets;
        let table = inputs.parser.grid().attrs();
        let cell_at = |c: usize| row.map_or(Cell::BLANK, |row| row.cell(c));

        self.attrs.clear();
        self.attrs
            .extend((0..cols).map(|c| table.get(cell_at(c).attr())));
        overlay::apply_highlight(&mut self.attrs, inputs.highlight.spans(abs));

        self.row.clear();
        self.links.clear();
        for c in 0..cols {
            let cell = cell_at(c);
            let attrs = self.attrs[c];
            let (fg, bg) = colors.resolve(attrs);
            let mut instance = CellInstance {
                fg,
                bg,
                ..CellInstance::blank(c, r)
            };
            let mut link = 0;
            if !cell.is_spacer() {
                if cell.is_wide() {
                    instance.flags |= CellInstance::WIDE;
                }
                if attrs.flags.contains(AttrFlags::UNDERLINE) {
                    instance.flags |= CellInstance::UNDERLINE;
                }
                if attrs.flags.contains(AttrFlags::STRIKETHROUGH) {
                    instance.flags |= CellInstance::STRIKE;
                }
                let hidden = attrs.flags.contains(AttrFlags::HIDDEN);
                let grapheme = row.and_then(|row| row.grapheme(c));
                if let Some(g) = grapheme.filter(|g| !hidden && *g != Grapheme::Char(' ')) {
                    let style = GlyphStyle::new(
                        inputs.bold.uses_weight && attrs.flags.contains(AttrFlags::BOLD),
                        attrs.flags.contains(AttrFlags::ITALIC),
                        cell.is_wide(),
                    );
                    instance.glyph = match atlas.glyph(g, style, rasterizer, metrics) {
                        Ok(slot) => slot,
                        Err(full) if !allow_overflow => return Err(full),
                        Err(_) => {
                            stats.glyphs_dropped += 1;
                            AtlasSlot::EMPTY
                        }
                    };
                    if instance.glyph.color {
                        instance.flags |= CellInstance::COLOR_GLYPH;
                    }
                    if !instance.glyph.is_empty() && attrs.flags.contains(AttrFlags::BLINK) {
                        instance.flags |= CellInstance::BLINK;
                    }
                }
                if !cell.is_blank()
                    && let Some(found) = inputs.parser.hyperlink_at(abs, c)
                {
                    link = intern_link(link_table, found);
                    instance.flags |= CellInstance::LINK;
                }
            }
            self.row.push(instance);
            self.links.push(link);
        }
        Ok(())
    }
}

/// The grid row one build reads: its content, absolute line, screen row and width.
struct RowSource<'a> {
    row: Option<&'a Row>,
    abs: u64,
    r: usize,
    cols: usize,
}

/// Mutable targets of one row build, bundled to keep the argument list readable.
struct RowTargets<'a> {
    atlas: &'a mut GlyphAtlas,
    rasterizer: &'a mut dyn Rasterizer,
    metrics: &'a CellMetrics,
    link_table: &'a mut Vec<Hyperlink>,
}

/// Frame-local id (`index + 1`) of `link`, adding it to `table` if new.
fn intern_link(table: &mut Vec<Hyperlink>, link: &Hyperlink) -> u16 {
    let index = match table.iter().position(|known| known == link) {
        Some(index) => index,
        None => {
            table.push(link.clone());
            table.len() - 1
        }
    };
    u16::try_from(index + 1).unwrap_or(u16::MAX)
}

#[cfg(test)]
pub(crate) mod tests {
    use transitus_term::grid::Grid;
    use transitus_term::highlight::ProfileSelection;
    use transitus_term::reply::NullReply;
    use transitus_term::scrollback::Scrollback;
    use transitus_term::security_gate::EscapePolicy;

    use super::super::glyph_atlas::tests::{BoxRasterizer, test_metrics};
    use super::*;

    pub(crate) fn parser(rows: usize, cols: usize, bytes: &[u8]) -> TermParser {
        let mut parser = TermParser::new(
            Grid::new(rows, cols),
            Scrollback::default(),
            Box::new(EscapePolicy::default()),
            Box::new(NullReply),
        );
        let mut rest = bytes;
        while !rest.is_empty() {
            let n = parser.feed(rest);
            rest = &rest[n..];
        }
        parser
    }

    fn build(parser: &TermParser, frame: &mut CellFrame, atlas: &mut GlyphAtlas) -> BuildStats {
        let highlight = HighlightEngine::new(ProfileSelection::new(None));
        let top_abs = parser.grid().abs_row(parser.scrollback(), 0);
        FrameBuilder::default()
            .build(
                &FrameInputs {
                    parser,
                    highlight: &highlight,
                    top_abs,
                    bold: BoldOptions::default(),
                },
                atlas,
                &mut BoxRasterizer::default(),
                &test_metrics(1.0),
                frame,
                false,
            )
            .expect("atlas fits")
    }

    #[test]
    fn instances_are_fixed_stride_per_row() {
        let parser = parser(3, 5, b"ab\r\ncd");
        let mut frame = CellFrame::default();
        let stats = build(&parser, &mut frame, &mut GlyphAtlas::new(256));

        assert_eq!(stats.rows_changed, 3);
        assert_eq!(frame.cells.len(), 15);
        for (i, cell) in frame.cells.iter().enumerate() {
            assert_eq!(
                (usize::from(cell.row), usize::from(cell.col)),
                (i / 5, i % 5)
            );
        }
        assert!(!frame.cell(0, 0).expect("a").glyph.is_empty());
        assert!(!frame.cell(1, 1).expect("d").glyph.is_empty());
        assert!(frame.cell(0, 2).expect("blank").glyph.is_empty());
        assert!(frame.cell(2, 0).expect("empty row").glyph.is_empty());
    }

    #[test]
    fn only_changed_rows_get_a_new_revision() {
        let mut parser = parser(3, 5, b"ab\r\ncd");
        let mut frame = CellFrame::default();
        let mut atlas = GlyphAtlas::new(256);
        build(&parser, &mut frame, &mut atlas);
        let before = frame.row_revision.clone();

        let unchanged = build(&parser, &mut frame, &mut atlas);
        assert_eq!(unchanged.rows_changed, 0);
        assert_eq!(frame.row_revision, before);

        parser.feed(b"\x1b[3;1Hz");
        let changed = build(&parser, &mut frame, &mut atlas);
        assert_eq!(changed.rows_changed, 1);
        assert_eq!(frame.row_revision[..2], before[..2]);
        assert!(frame.row_revision[2] > before[2]);
    }

    #[test]
    fn colors_follow_sgr_palette_and_inverse() {
        let parser = parser(
            1,
            6,
            b"\x1b[31ma\x1b[0m\x1b[7mb\x1b[0m\x1b[2mc\x1b[0m\x1b[44m ",
        );
        let mut frame = CellFrame::default();
        build(&parser, &mut frame, &mut GlyphAtlas::new(256));
        let palette = parser.palette();
        let fg = rgba(palette.get(ColorSlot::Foreground), 255);
        let bg = rgba(palette.get(ColorSlot::Background), 255);

        let red = frame.cell(0, 0).expect("a");
        assert_eq!(red.fg, rgba(palette.get(ColorSlot::Indexed(1)), 255));
        assert_eq!(
            red.bg[3], 0,
            "default background is transparent over the underlay"
        );

        let inverse = frame.cell(0, 1).expect("b");
        assert_eq!((inverse.fg, inverse.bg), (bg, fg));

        let dim = frame.cell(0, 2).expect("c");
        assert_eq!(dim.fg[3], DIM_ALPHA);

        let blue_bg = frame.cell(0, 3).expect("space");
        assert_eq!(blue_bg.bg, rgba(palette.get(ColorSlot::Indexed(4)), 255));
        assert!(blue_bg.glyph.is_empty());
    }

    #[test]
    fn decorations_and_hyperlinks_become_flags() {
        let parser = parser(
            1,
            12,
            b"\x1b[4mu\x1b[24m\x1b[9ms\x1b[29m\x1b]8;;https://example.com/\x1b\\link\x1b]8;;\x1b\\x",
        );
        let mut frame = CellFrame::default();
        build(&parser, &mut frame, &mut GlyphAtlas::new(256));

        assert_ne!(
            frame.cell(0, 0).expect("u").flags & CellInstance::UNDERLINE,
            0
        );
        assert_ne!(frame.cell(0, 1).expect("s").flags & CellInstance::STRIKE, 0);
        for col in 2..6 {
            assert_ne!(
                frame.cell(0, col).expect("link").flags & CellInstance::LINK,
                0
            );
            let (id, link) = frame.link(0, col).expect("link");
            assert_eq!(id, 1);
            assert_eq!(link.uri, "https://example.com/");
        }
        assert_eq!(frame.cell(0, 6).expect("x").flags & CellInstance::LINK, 0);
        assert!(frame.link(0, 6).is_none());
        assert_eq!(frame.link_table.len(), 1);
    }

    #[test]
    fn only_cells_with_the_blink_attribute_and_a_glyph_carry_the_blink_flag() {
        // SGR 5 and SGR 6 both blink; a blinking space has no glyph to hide.
        let parser = parser(1, 8, b"a\x1b[5mb\x1b[25mc\x1b[6md\x1b[0m\x1b[5m \x1b[0me");
        let mut frame = CellFrame::default();
        build(&parser, &mut frame, &mut GlyphAtlas::new(256));

        let blinks: Vec<bool> = (0..6)
            .map(|col| frame.cell(0, col).expect("cell").flags & CellInstance::BLINK != 0)
            .collect();
        assert_eq!(blinks, [false, true, false, true, false, false]);
        assert!(frame.has_blink);
    }

    #[test]
    fn a_blinking_cell_keeps_its_background_and_decorations_next_to_the_flag() {
        let parser = parser(1, 4, b"\x1b[5;4;44mx");
        let mut frame = CellFrame::default();
        build(&parser, &mut frame, &mut GlyphAtlas::new(256));

        let cell = frame.cell(0, 0).expect("x");
        assert_ne!(cell.flags & CellInstance::BLINK, 0);
        assert_ne!(cell.flags & CellInstance::UNDERLINE, 0);
        assert!(!cell.glyph.is_empty());
        assert_ne!(cell.bg[3], 0, "the blue background is drawn in both phases");
    }

    #[test]
    fn a_frame_without_blinking_glyphs_reports_none_and_clears_when_they_go() {
        let mut frame = CellFrame::default();
        let plain = parser(1, 6, b"abc \x1b[5m ");
        build(&plain, &mut frame, &mut GlyphAtlas::new(256));
        assert!(!frame.has_blink);

        let blinking = parser(1, 6, b"abc\x1b[5md");
        build(&blinking, &mut frame, &mut GlyphAtlas::new(256));
        assert!(frame.has_blink);

        let erased = parser(1, 6, b"abc\x1b[5md\x1b[1;4H\x1b[0m!");
        build(&erased, &mut frame, &mut GlyphAtlas::new(256));
        assert!(!frame.has_blink, "the blinking glyph was overwritten");
    }

    #[test]
    fn wide_cells_carry_the_glyph_and_spacers_only_background() {
        let parser = parser(1, 6, "a漢b".as_bytes());
        let mut frame = CellFrame::default();
        let metrics = test_metrics(1.0);
        build(&parser, &mut frame, &mut GlyphAtlas::new(256));

        let wide = frame.cell(0, 1).expect("wide");
        assert_ne!(wide.flags & CellInstance::WIDE, 0);
        assert_eq!(wide.glyph.width, metrics.width * 2);
        let spacer = frame.cell(0, 2).expect("spacer");
        assert!(spacer.glyph.is_empty());
        assert_eq!(spacer.flags, 0);
        assert!(!frame.cell(0, 3).expect("b").glyph.is_empty());
    }

    #[test]
    fn reverse_video_swaps_the_default_colors() {
        let parser = parser(1, 4, b"\x1b[?5ha");
        let mut frame = CellFrame::default();
        build(&parser, &mut frame, &mut GlyphAtlas::new(256));
        let palette = parser.palette();
        let a = frame.cell(0, 0).expect("a");
        assert_eq!(a.fg, rgba(palette.get(ColorSlot::Background), 255));
        assert_eq!(a.bg[3], 0, "the swapped background is the underlay");
        assert_eq!(
            underlay_color(palette, true),
            palette.get(ColorSlot::Foreground)
        );
    }

    #[test]
    fn packing_matches_the_stride() {
        let mut out = Vec::new();
        let instance = CellInstance {
            glyph: AtlasSlot {
                x: 1,
                y: 2,
                width: 3,
                height: 4,
                left: -5,
                top: 6,
                color: false,
            },
            fg: [1, 2, 3, 4],
            bg: [5, 6, 7, 8],
            flags: CellInstance::LINK,
            ..CellInstance::blank(9, 10)
        };
        instance.pack(&mut out);
        assert_eq!(out.len(), CellInstance::STRIDE);
        assert_eq!(&out[..4], &[9, 0, 10, 0]);
        assert_eq!(&out[12..14], &(-5_i16).to_le_bytes());
        assert_eq!(&out[16..24], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&out[24..], &CellInstance::LINK.to_le_bytes());
    }

    #[test]
    fn a_full_atlas_fails_the_build_unless_overflow_is_allowed() {
        let text: String = ('A'..='Z').chain('a'..='z').collect();
        let parser = parser(1, 60, text.as_bytes());
        let highlight = HighlightEngine::new(ProfileSelection::new(None));
        let inputs = FrameInputs {
            parser: &parser,
            highlight: &highlight,
            top_abs: 0,
            bold: BoldOptions::default(),
        };
        let metrics = test_metrics(1.0);
        let mut frame = CellFrame::default();
        let mut builder = FrameBuilder::default();
        let mut raster = BoxRasterizer::default();

        let mut tiny = GlyphAtlas::new(40);
        let strict = builder.build(&inputs, &mut tiny, &mut raster, &metrics, &mut frame, false);
        assert_eq!(strict, Err(AtlasFull));

        let lenient = builder
            .build(&inputs, &mut tiny, &mut raster, &metrics, &mut frame, true)
            .expect("overflow allowed");
        assert!(lenient.glyphs_dropped > 0);

        // At its maximum size eviction cannot make room for a frame of 52 distinct glyphs
        // when the whole atlas holds 12.
        let mut max = GlyphAtlas::with_limits(64, 64, 32);
        let strict = builder.build(&inputs, &mut max, &mut raster, &metrics, &mut frame, false);
        assert_eq!(strict, Err(AtlasFull));
        let lenient = builder
            .build(&inputs, &mut max, &mut raster, &metrics, &mut frame, true)
            .expect("overflow allowed");
        assert!(lenient.glyphs_dropped >= 40);
    }

    #[test]
    fn a_corpus_larger_than_the_atlas_draws_every_frame_without_drops() {
        use super::super::glyph_atlas::tests::{InkRasterizer, SimTexture};

        // 128x128 at its maximum in 64x64 pages: at most 84 narrow glyphs at a time, while the
        // frames below show 146 distinct ones, 30 per frame.
        let mut atlas = GlyphAtlas::with_limits(128, 128, 64);
        let mut texture = SimTexture::new(128);
        let metrics = test_metrics(1.0);
        let highlight = HighlightEngine::new(ProfileSelection::new(None));
        let mut frame = CellFrame::default();
        let mut builder = FrameBuilder::default();
        let mut narrow = '\u{100}'..='\u{17f}';
        let mut wide = '\u{4e00}'..;
        let epoch = atlas.epoch();

        for _ in 0..5 {
            // `A` on every frame, 23 new narrow glyphs and 6 new wide ones.
            let rows: [Vec<char>; 3] = [
                std::iter::once('A')
                    .chain(narrow.by_ref().take(11))
                    .collect(),
                narrow.by_ref().take(12).collect(),
                wide.by_ref().take(6).collect(),
            ];
            let text = rows
                .iter()
                .map(|row| row.iter().collect::<String>())
                .collect::<Vec<_>>()
                .join("\r\n");
            let parser = parser(3, 12, text.as_bytes());
            let inputs = FrameInputs {
                parser: &parser,
                highlight: &highlight,
                top_abs: 0,
                bold: BoldOptions::default(),
            };
            let stats = builder
                .build(
                    &inputs,
                    &mut atlas,
                    &mut InkRasterizer,
                    &metrics,
                    &mut frame,
                    false,
                )
                .expect("each frame fits");
            assert_eq!(stats.glyphs_dropped, 0);
            texture.apply(&atlas.take_pending());

            for (r, row) in rows.iter().enumerate() {
                let is_wide = r == 2;
                let step = if is_wide { 2 } else { 1 };
                for (i, c) in row.iter().enumerate() {
                    let cell = frame.cell(r, i * step).expect("cell");
                    let style = GlyphStyle::new(false, false, is_wide);
                    let ink = InkRasterizer::ink(&c.to_string(), style);
                    assert!(!cell.glyph.is_empty(), "{c} has a glyph");
                    assert!(texture.holds(&cell.glyph, ink), "{c} shows its own pixels");
                }
            }
        }
        assert_eq!(atlas.epoch(), epoch, "no reset, no texture recreation");
        assert!(atlas.evictions() > 0);
    }
}
