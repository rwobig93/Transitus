//! Cell metrics, glyph rasterization (cosmic-text shaping + swash) and the glyph atlas.
//!
//! # Pixel alignment and scale
//!
//! Everything here is in physical pixels. [`CellMetrics`] are derived for one (font size, scale
//! factor) pair, with integer cell width/height and an integer baseline, so every cell origin
//! lands on the pixel grid. Glyphs are shaped and rasterized at the physical size
//! (`font_size * scale`), never rasterized at 1x and scaled, which is what keeps text crisp at
//! 1.25x and 1.5x (the WezTerm #6686/#2232 blur class). The atlas is keyed per metrics: a scale
//! or font size change resets it ([`GlyphAtlas::reset`]), so the cache bucket is the exact
//! effective scale.
//!
//! # One atlas entry per grapheme cluster
//!
//! A terminal cell holds one grapheme cluster. Each cluster is shaped on its own (no ligatures
//! across cells, which would break the grid) and all of its glyphs are composited into one
//! bitmap, so a cell needs exactly one instance on the GPU regardless of how many glyphs the
//! font used. Wide clusters are centered in their two cells.
//!
//! # Fonts
//!
//! The primary font is the bundled JetBrains Mono ([`crate::theme::FONT_FILES`]) unless a
//! [`TerminalFont`] names an installed monospaced family; anything it lacks (CJK, emoji) comes
//! from cosmic-text's fallback over the system fonts.
//! [`Fonts::shared`] scans the system fonts once, on first use; [`Fonts::prewarm`] runs that scan
//! on a background thread at start-up so the UI thread does not pay for it. Tests use
//! [`Fonts::embedded`], which loads only the bundled fonts, so their metrics are identical on
//! every host.
//!
//! # Pages and eviction
//!
//! The atlas is tiled into square pages ([`ATLAS_PAGE_SIZE`]), each packed on its own. Every
//! frame build starts with [`GlyphAtlas::begin_build`], and each glyph lookup stamps its page
//! with that build. Below the maximum size a full atlas asks the caller to grow it (a reset).
//! At the maximum size the least recently used page that the current build has not touched is
//! cleared and reused instead: its glyphs are forgotten, the epoch stays, and the uploads of
//! new glyphs overwrite the page's texels on the GPU (nearest sampling of exact glyph
//! rectangles never reads the stale texels around them). Only when every page holds a glyph
//! of the current build does the atlas report [`AtlasFull`]. A bitmap larger than one page can
//! never be stored and is reported as [`AtlasFull`] too; [`CellMetrics::from_font_units`]
//! reduces the font size so a cell and a two-cell glyph stay below a page.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Once, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::Instant;

use cosmic_text::{
    Attrs, AttrsList, CacheKey, CacheKeyFlags, Family, FontSystem, ShapeLine, Shaping, SwashCache,
    SwashContent, Weight,
};
use transitus_core::model::{TerminalSettings, TypographyGroupSettings};
use transitus_term::grid::Grapheme;

use crate::theme;

/// Family name of the bundled terminal font.
const PRIMARY_FAMILY: &str = "JetBrains Mono";

/// Default terminal font size in logical pixels.
pub const DEFAULT_FONT_SIZE: f32 = 14.0;

/// Largest glyph extent a cell may need, in pixels. Below [`ATLAS_PAGE_SIZE`] so the ink that
/// overshoots a cell and the letter spacing still fit one page.
const MAX_GLYPH_PX: f32 = (ATLAS_PAGE_SIZE / 8 * 7) as f32;

/// Largest letter spacing a cell takes, in physical pixels either way.
const MAX_TRACKING: f32 = 64.0;

/// How a terminal draws its text.
#[derive(Clone, Debug, PartialEq)]
pub struct TerminalFont {
    /// Family name; empty or a family that is not installed or not monospaced draws the bundled
    /// JetBrains Mono.
    pub family: String,
    /// Logical pixels.
    pub size: f32,
    /// A multiple of the font's natural line height.
    pub line_height: f32,
    /// Extra logical pixels after each cell's glyph.
    pub letter_spacing: f32,
    /// Bold text takes the bright variant of its ANSI colour.
    pub bold_is_bright: bool,
    /// Bold text is drawn with the font's bold weight.
    pub bold_uses_bold_weight: bool,
}

impl Default for TerminalFont {
    fn default() -> Self {
        Self {
            family: String::new(),
            size: DEFAULT_FONT_SIZE,
            line_height: 1.0,
            letter_spacing: 0.0,
            bold_is_bright: false,
            bold_uses_bold_weight: true,
        }
    }
}

impl TerminalFont {
    /// The font `settings` resolve to; a unit they leave unset is the built-in typography.
    pub fn of(settings: &TerminalSettings) -> Self {
        let builtin = TypographyGroupSettings::builtin();
        Self {
            family: if settings.font_family.as_str().is_empty() {
                builtin.font_family.as_str().to_owned()
            } else {
                settings.font_family.as_str().to_owned()
            },
            size: settings.font_size.unwrap_or(builtin.font_size),
            line_height: settings.line_height.unwrap_or(builtin.line_height),
            letter_spacing: settings.letter_spacing.unwrap_or(builtin.letter_spacing),
            bold_is_bright: settings.bold_is_bright.unwrap_or(builtin.bold_is_bright),
            bold_uses_bold_weight: settings
                .bold_uses_bold_weight
                .unwrap_or(builtin.bold_uses_bold_weight),
        }
    }
}

/// A font family a [`FontContext`] resolved, small enough to live in [`CellMetrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FamilyId(u16);

impl FamilyId {
    /// The bundled JetBrains Mono.
    pub const BUNDLED: Self = Self(0);
}

/// Tab width handed to the shaper; cells never contain tabs, so the value is irrelevant.
const TAB_WIDTH: u16 = 8;

/// Side length the atlas starts at.
pub const ATLAS_INITIAL_SIZE: u16 = 512;

/// Largest atlas side. 2048 is the `max_texture_dimension_2d` every wgpu backend iced may pick
/// guarantees (`Limits::downlevel_defaults`).
pub const ATLAS_MAX_SIZE: u16 = 2048;

/// Side of one eviction page: sixteen pages at the maximum size. A page holds about 300 wide
/// CJK glyphs at 1.5x, so one eviction re-rasterizes at most that many.
pub const ATLAS_PAGE_SIZE: u16 = 512;

/// Empty pixels kept between packed glyphs.
const ATLAS_GUTTER: u16 = 1;

// Glyph style bits used in atlas keys.
const STYLE_BOLD: u8 = 1;
const STYLE_ITALIC: u8 = 1 << 1;
const STYLE_WIDE: u8 = 1 << 2;
const STYLE_COUNT: usize = 8;

/// How a cluster is drawn: weight, slant and whether it spans two cells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct GlyphStyle(u8);

impl GlyphStyle {
    pub const fn new(bold: bool, italic: bool, wide: bool) -> Self {
        let mut bits = 0;
        if bold {
            bits |= STYLE_BOLD;
        }
        if italic {
            bits |= STYLE_ITALIC;
        }
        if wide {
            bits |= STYLE_WIDE;
        }
        Self(bits)
    }

    pub const fn bold(self) -> bool {
        self.0 & STYLE_BOLD != 0
    }

    pub const fn italic(self) -> bool {
        self.0 & STYLE_ITALIC != 0
    }

    pub const fn wide(self) -> bool {
        self.0 & STYLE_WIDE != 0
    }

    const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Font measurements in font units, the input to [`CellMetrics::from_font_units`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FontUnits {
    pub units_per_em: f32,
    /// Horizontal advance of the cell reference glyph (`0`).
    pub advance: f32,
    /// Above the baseline, positive.
    pub ascent: f32,
    /// Below the baseline, positive.
    pub descent: f32,
    pub leading: f32,
    /// Top of the underline relative to the baseline (negative = below).
    pub underline_offset: f32,
    pub underline_thickness: f32,
    /// Top of the strikeout line relative to the baseline (positive = above).
    pub strikeout_offset: f32,
    pub strikeout_thickness: f32,
}

/// Pixel geometry of one cell at one scale factor. All values are physical pixels measured
/// from the cell's top-left corner.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellMetrics {
    /// Logical font size these metrics were derived for.
    pub font_size: f32,
    pub scale: f32,
    /// `font_size * scale` (reduced when a cell would outgrow an atlas page), the size glyphs
    /// are shaped and rasterized at.
    pub font_px: f32,
    /// The family glyphs are drawn in.
    pub family: FamilyId,
    /// Pixels added to the glyph advance by the letter spacing; negative tightens the cells.
    pub tracking: i16,
    pub width: u16,
    pub height: u16,
    pub baseline: u16,
    pub underline_y: u16,
    pub underline_thickness: u16,
    pub strike_y: u16,
    pub strike_thickness: u16,
}

impl CellMetrics {
    /// Derives integer cell metrics for `font` drawn in `family`; every edge lands on a whole
    /// physical pixel.
    pub fn from_font_units(
        units: FontUnits,
        font: &TerminalFont,
        family: FamilyId,
        scale: f32,
    ) -> Self {
        let upem = units.units_per_em.max(1.0);
        let line_height = if font.line_height.is_finite() {
            font.line_height.max(0.1)
        } else {
            1.0
        };
        let spacing = if font.letter_spacing.is_finite() {
            font.letter_spacing
        } else {
            0.0
        };
        // The widest glyph is two cells wide and the tallest as high as a cell: keep both under
        // one atlas page.
        let natural_em = (units.ascent + units.descent + units.leading.max(0.0)) / upem;
        let largest_em = (natural_em * line_height).max(2.0 * units.advance / upem);
        let font_px = (font.size * scale)
            .min(MAX_GLYPH_PX / largest_em.max(f32::EPSILON))
            .max(1.0);
        let per_unit = font_px / upem;
        let px = |value: f32| value * per_unit;

        let tracking = (spacing * scale).round().clamp(-MAX_TRACKING, MAX_TRACKING);
        let width = (px(units.advance).round() + tracking).max(1.0);
        let natural = px(units.ascent + units.descent + units.leading.max(0.0)) * line_height;
        let height = natural.ceil().max(1.0);
        // Centre the ascent+descent box vertically, splitting leading and rounding slack.
        let baseline = (px(units.ascent) + (height - px(units.ascent + units.descent)) / 2.0)
            .round()
            .clamp(0.0, height);

        let line = |offset: f32, thickness: f32| {
            let thickness = px(thickness).round().clamp(1.0, height);
            let top = (baseline - px(offset))
                .round()
                .clamp(0.0, height - thickness);
            (to_u16(top), to_u16(thickness))
        };
        let (underline_y, underline_thickness) =
            line(units.underline_offset, units.underline_thickness);
        let (strike_y, strike_thickness) = line(units.strikeout_offset, units.strikeout_thickness);

        Self {
            font_size: font.size,
            scale,
            font_px,
            family,
            tracking: tracking as i16,
            width: to_u16(width),
            height: to_u16(height),
            baseline: to_u16(baseline),
            underline_y,
            underline_thickness,
            strike_y,
            strike_thickness,
        }
    }

    /// Width in pixels of a span of `cells` cells.
    pub fn span_width(&self, cells: u16) -> u16 {
        self.width.saturating_mul(cells)
    }
}

/// Saturating float to `u16` for already rounded, clamped pixel values.
fn to_u16(value: f32) -> u16 {
    // Values are rounded and clamped by the callers; `as` saturates on overflow and NaN.
    value as u16
}

/// A rasterized cluster ready for the atlas: RGBA pixels (mask glyphs as white with coverage
/// in alpha, color glyphs as straight RGBA) and the placement relative to the cell's top-left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlyphBitmap {
    pub width: u16,
    pub height: u16,
    pub left: i16,
    pub top: i16,
    /// Color glyph (emoji): drawn as-is instead of tinted with the cell's foreground.
    pub color: bool,
    pub pixels: Vec<u8>,
}

/// Turns a cluster into a bitmap. Implemented by [`FontContext`]; tests substitute fakes.
pub trait Rasterizer {
    /// Rasterizes `text` for `style` at `metrics`; `None` for clusters with no ink (spaces).
    fn rasterize(
        &mut self,
        text: &str,
        style: GlyphStyle,
        metrics: &CellMetrics,
    ) -> Option<GlyphBitmap>;
}

/// cosmic-text font system plus the swash rasterizer cache.
pub struct FontContext {
    system: FontSystem,
    swash: SwashCache,
    /// Family names behind the [`FamilyId`]s handed out, id `n` being entry `n - 1`.
    families: Vec<String>,
}

impl std::fmt::Debug for FontContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FontContext").finish_non_exhaustive()
    }
}

impl FontContext {
    /// Bundled fonts plus every system font (for fallback). Scanning the system fonts takes up
    /// to a second, so this runs once per process via [`Fonts::shared`].
    pub fn with_system_fonts() -> Self {
        let sources = theme::FONT_FILES.map(|bytes| {
            let data: Arc<dyn AsRef<[u8]> + Send + Sync> = Arc::new(bytes);
            fontdb::Source::Binary(data)
        });
        Self::from_system(FontSystem::new_with_fonts(sources))
    }

    /// Bundled fonts only: deterministic metrics and glyphs on every host.
    #[cfg(test)]
    pub fn embedded_only() -> Self {
        let mut db = fontdb::Database::new();
        for bytes in theme::FONT_FILES {
            db.load_font_data(bytes.to_vec());
        }
        Self::from_system(FontSystem::new_with_locale_and_db("en-US".to_owned(), db))
    }

    /// Registers a second family `name` that shares the bundled regular face's outlines, flagged
    /// monospaced or not, so tests can switch families without extra font files.
    #[cfg(test)]
    pub fn add_alias_family(&mut self, name: &str, monospaced: bool) {
        let db = self.system.db_mut();
        let Some(mut info) = db
            .faces()
            .find(|face| {
                face.families
                    .iter()
                    .any(|(family, _)| family == PRIMARY_FAMILY)
            })
            .cloned()
        else {
            return;
        };
        info.families = vec![(name.to_owned(), fontdb::Language::English_UnitedStates)];
        info.monospaced = monospaced;
        db.push_face_info(info);
    }

    fn from_system(mut system: FontSystem) -> Self {
        system.db_mut().set_monospace_family(PRIMARY_FAMILY);
        Self {
            system,
            swash: SwashCache::new(),
            families: Vec::new(),
        }
    }

    /// The family drawing `requested`: the installed monospaced family of that name (case
    /// ignored), or the bundled one when `requested` is empty, names the bundled family, is not
    /// installed or is not monospaced.
    pub fn resolve_family(&mut self, requested: &str) -> FamilyId {
        let requested = requested.trim();
        if requested.is_empty() || requested.eq_ignore_ascii_case(PRIMARY_FAMILY) {
            return FamilyId::BUNDLED;
        }
        let found = self
            .system
            .db()
            .faces()
            .filter(|face| face.monospaced)
            .find(|face| {
                face.families
                    .iter()
                    .any(|(family, _)| family.eq_ignore_ascii_case(requested))
            })
            .and_then(|face| face.families.first().map(|(family, _)| family.clone()));
        let Some(name) = found else {
            tracing::warn!(
                family = requested,
                "terminal font is not an installed monospaced family; using the bundled font"
            );
            return FamilyId::BUNDLED;
        };
        let index = match self.families.iter().position(|known| *known == name) {
            Some(index) => index,
            None => {
                self.families.push(name);
                self.families.len() - 1
            }
        };
        u16::try_from(index + 1).map_or(FamilyId::BUNDLED, FamilyId)
    }

    fn family_name(&self, family: FamilyId) -> String {
        usize::from(family.0)
            .checked_sub(1)
            .and_then(|index| self.families.get(index))
            .map_or_else(|| PRIMARY_FAMILY.to_owned(), Clone::clone)
    }

    /// Whether a face of family `name` is installed or bundled; the case of the name does not
    /// matter.
    pub fn has_family(&self, name: &str) -> bool {
        self.system.db().faces().any(|face| {
            face.families
                .iter()
                .any(|(family, _)| family.eq_ignore_ascii_case(name))
        })
    }

    /// The installed and bundled family names, sorted and without repeats; only the monospaced
    /// families when `monospace_only`.
    pub fn family_names(&self, monospace_only: bool) -> Vec<String> {
        let names: std::collections::BTreeSet<String> = self
            .system
            .db()
            .faces()
            .filter(|face| face.monospaced || !monospace_only)
            .filter_map(|face| face.families.first().map(|(family, _)| family.clone()))
            .collect();
        names.into_iter().collect()
    }

    fn attrs(family: &str, style: GlyphStyle) -> Attrs<'_> {
        let weight = if style.bold() {
            Weight::BOLD
        } else {
            Weight::NORMAL
        };
        Attrs::new().family(Family::Name(family)).weight(weight)
    }

    fn shape(&mut self, text: &str, style: GlyphStyle, family: FamilyId) -> ShapeLine {
        let name = self.family_name(family);
        ShapeLine::new(
            &mut self.system,
            text,
            &AttrsList::new(&Self::attrs(&name, style)),
            Shaping::Advanced,
            TAB_WIDTH,
        )
    }

    /// Font-unit measurements of `family` (regular weight).
    pub fn font_units(&mut self, family: FamilyId) -> FontUnits {
        let line = self.shape("0", GlyphStyle::default(), family);
        let first = line
            .spans
            .iter()
            .flat_map(|span| &span.words)
            .flat_map(|word| &word.glyphs)
            .next();
        let fallback = FontUnits {
            units_per_em: 1000.0,
            advance: 600.0,
            ascent: 1020.0,
            descent: 300.0,
            leading: 0.0,
            underline_offset: -100.0,
            underline_thickness: 50.0,
            strikeout_offset: 300.0,
            strikeout_thickness: 50.0,
        };
        let Some(glyph) = first else {
            tracing::warn!("terminal font has no glyph for `0`; using default metrics");
            return fallback;
        };
        let (font_id, weight, advance_em) = (glyph.font_id, glyph.font_weight, glyph.x_advance);
        let Some(font) = self.system.get_font(font_id, weight) else {
            return fallback;
        };
        let m = font.metrics();
        let upem = f32::from(m.units_per_em.max(1));
        let underline = m.underline.map_or(
            (fallback.underline_offset, fallback.underline_thickness),
            |d| (d.offset, d.thickness),
        );
        let strikeout = m
            .strikeout
            .map_or((upem * 0.3, upem * 0.05), |d| (d.offset, d.thickness));
        FontUnits {
            units_per_em: upem,
            advance: advance_em * upem,
            ascent: m.ascent.abs(),
            descent: m.descent.abs(),
            leading: m.leading,
            underline_offset: underline.0,
            underline_thickness: underline.1,
            strikeout_offset: strikeout.0,
            strikeout_thickness: strikeout.1,
        }
    }

    /// Cell metrics for `font` at `scale`.
    pub fn metrics(&mut self, font: &TerminalFont, scale: f32) -> CellMetrics {
        let family = self.resolve_family(&font.family);
        CellMetrics::from_font_units(self.font_units(family), font, family, scale)
    }
}

/// One glyph image placed relative to the cluster origin (on the baseline).
struct Part {
    left: i32,
    top: i32,
    width: u32,
    height: u32,
    content: SwashContent,
    data: Vec<u8>,
}

impl Rasterizer for FontContext {
    fn rasterize(
        &mut self,
        text: &str,
        style: GlyphStyle,
        metrics: &CellMetrics,
    ) -> Option<GlyphBitmap> {
        if text.chars().all(char::is_whitespace) {
            return None;
        }
        let line = self.shape(text, style, metrics.family);
        let flags = if style.italic() {
            // The bundled family has no italic face; slant the regular one.
            CacheKeyFlags::FAKE_ITALIC
        } else {
            CacheKeyFlags::empty()
        };
        let glyphs = || {
            line.spans
                .iter()
                .flat_map(|span| &span.words)
                .flat_map(|word| &word.glyphs)
        };
        let cells = if style.wide() { 2 } else { 1 };
        let span = f32::from(metrics.span_width(cells));
        // Tighter letter spacing overlaps neighbours instead of shrinking the glyphs.
        let natural = span + f32::from(cells) * f32::from(metrics.tracking.min(0).unsigned_abs());
        let font_px = fit_size(
            metrics.font_px,
            glyphs().map(|g| g.x_advance).sum(),
            natural,
        );
        let mut pen = 0.0_f32;
        let mut parts = Vec::new();
        for glyph in glyphs() {
            let x = pen + glyph.x_offset * font_px;
            let y = -(glyph.y_offset * font_px);
            let (key, ix, iy) = CacheKey::new(
                glyph.font_id,
                glyph.glyph_id,
                font_px,
                (x, y.trunc()),
                glyph.font_weight,
                glyph.cache_key_flags | flags,
            );
            pen += glyph.x_advance * font_px;
            let Some(image) = self.swash.get_image_uncached(&mut self.system, key) else {
                continue;
            };
            if image.placement.width == 0 || image.placement.height == 0 {
                continue;
            }
            parts.push(Part {
                left: ix + image.placement.left,
                top: iy - image.placement.top,
                width: image.placement.width,
                height: image.placement.height,
                content: image.content,
                data: image.data,
            });
        }
        // Centre the cluster's advance in its cell span: spacing widens or narrows the cell around it.
        let shift = ((span - pen) / 2.0).round() as i32;
        compose(&parts, shift, i32::from(metrics.baseline))
    }
}

/// Font size at which a cluster advancing `advance_em` ems fits `span` pixels: `font_px`
/// unless the cluster is wider (a fallback font's wide glyph, or a sequence the fonts cannot
/// ligate, such as a ZWJ emoji without an emoji font), which is shrunk rather than allowed to
/// spill into neighbouring cells.
fn fit_size(font_px: f32, advance_em: f32, span: f32) -> f32 {
    let advance = advance_em * font_px;
    if advance > span + 0.5 {
        (font_px * span / advance).max(1.0)
    } else {
        font_px
    }
}

/// Composites glyph parts into one RGBA bitmap placed relative to the cell's top-left.
fn compose(parts: &[Part], shift: i32, baseline: i32) -> Option<GlyphBitmap> {
    let x0 = parts.iter().map(|p| p.left).min()?;
    let y0 = parts.iter().map(|p| p.top).min()?;
    let x1 = parts.iter().map(|p| p.left + p.width as i32).max()?;
    let y1 = parts.iter().map(|p| p.top + p.height as i32).max()?;
    let width = usize::try_from(x1 - x0).ok()?;
    let height = usize::try_from(y1 - y0).ok()?;
    // A glyph can never legitimately exceed the atlas.
    let max = usize::from(ATLAS_MAX_SIZE);
    if width == 0 || height == 0 || width > max || height > max {
        return None;
    }
    let color = parts
        .iter()
        .any(|p| matches!(p.content, SwashContent::Color));
    let mut pixels = vec![0_u8; width * height * 4];
    for part in parts {
        let (pw, ph) = (part.width as usize, part.height as usize);
        let ox = (part.left - x0) as usize;
        let oy = (part.top - y0) as usize;
        for row in 0..ph {
            for col in 0..pw {
                let dst = ((oy + row) * width + ox + col) * 4;
                let src_index = row * pw + col;
                let src = match part.content {
                    SwashContent::Mask => {
                        let a = part.data.get(src_index).copied().unwrap_or(0);
                        [255, 255, 255, a]
                    }
                    SwashContent::Color | SwashContent::SubpixelMask => {
                        let i = src_index * 4;
                        match part.data.get(i..i + 4) {
                            Some(&[r, g, b, a]) => [r, g, b, a],
                            _ => [0, 0, 0, 0],
                        }
                    }
                };
                blend_over(&mut pixels[dst..dst + 4], src);
            }
        }
    }
    Some(GlyphBitmap {
        width: u16::try_from(width).ok()?,
        height: u16::try_from(height).ok()?,
        left: i16::try_from(x0 + shift).ok()?,
        top: i16::try_from(baseline + y0).ok()?,
        color,
        pixels,
    })
}

/// Straight-alpha "over" of `src` onto `dst` (both RGBA8).
fn blend_over(dst: &mut [u8], src: [u8; 4]) {
    let sa = u32::from(src[3]);
    if sa == 0 {
        return;
    }
    let da = u32::from(dst[3]);
    let out_a = sa + da * (255 - sa) / 255;
    if out_a == 0 {
        return;
    }
    for i in 0..3 {
        let sc = u32::from(src[i]) * sa;
        let dc = u32::from(dst[i]) * da * (255 - sa) / 255;
        dst[i] = ((sc + dc) / out_a).min(255) as u8;
    }
    dst[3] = out_a.min(255) as u8;
}

/// The font context shared by every terminal, created on first use.
#[derive(Clone)]
pub struct Fonts {
    inner: Arc<Mutex<Option<FontContext>>>,
    init: fn() -> FontContext,
}

impl std::fmt::Debug for Fonts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fonts").finish_non_exhaustive()
    }
}

impl Fonts {
    /// The process-wide context with system font fallback (scanned lazily, once).
    pub fn shared() -> Self {
        static SHARED: OnceLock<Fonts> = OnceLock::new();
        SHARED
            .get_or_init(|| Self::lazy(FontContext::with_system_fonts))
            .clone()
    }

    /// A private context with only the bundled fonts (deterministic; used by tests).
    #[cfg(test)]
    pub fn embedded() -> Self {
        Self::lazy(FontContext::embedded_only)
    }

    fn lazy(init: fn() -> FontContext) -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            init,
        }
    }

    /// Starts the system font scan of [`Fonts::shared`] on a background thread, once per process.
    /// A UI-thread request that arrives mid-scan waits on the same lock instead of scanning again.
    pub fn prewarm() {
        static STARTED: Once = Once::new();
        STARTED.call_once(|| {
            Self::shared().prewarm_in_background();
        });
    }

    fn prewarm_in_background(&self) -> Option<JoinHandle<()>> {
        let fonts = self.clone();
        std::thread::Builder::new()
            .name("font-scan".into())
            .spawn(move || {
                let started = Instant::now();
                fonts.with(|_| ());
                tracing::debug!(elapsed = ?started.elapsed(), "font context ready");
            })
            .inspect_err(|err| tracing::warn!(error = %err, "font scan thread did not start"))
            .ok()
    }

    /// The family names of the context, or `None` while it is not built yet or another thread
    /// holds it (the system font scan runs in the background): the caller shows what it has and
    /// asks again later instead of waiting.
    pub fn installed_families(&self, monospace_only: bool) -> Option<Vec<String>> {
        let guard = self.inner.try_lock().ok()?;
        guard
            .as_ref()
            .map(|context| context.family_names(monospace_only))
    }

    /// Runs `f` with the context, creating it on first use.
    pub fn with<R>(&self, f: impl FnOnce(&mut FontContext) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let context = guard.get_or_insert_with(self.init);
        f(context)
    }
}

/// Where a glyph lives in the atlas and how it sits in its cell. `width == 0` means the cluster
/// has no ink (nothing to draw).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AtlasSlot {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub left: i16,
    pub top: i16,
    pub color: bool,
}

impl AtlasSlot {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        left: 0,
        top: 0,
        color: false,
    };

    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }
}

/// Shelf packer: rows ("shelves") of glyphs of similar height, filled left to right. Terminal
/// glyphs are nearly uniform in height, which is the best case for shelves.
#[derive(Clone, Debug)]
pub struct ShelfPacker {
    width: u16,
    height: u16,
    shelves: Vec<Shelf>,
    next_y: u16,
}

#[derive(Clone, Copy, Debug)]
struct Shelf {
    y: u16,
    height: u16,
    next_x: u16,
}

impl ShelfPacker {
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            shelves: Vec::new(),
            next_y: 0,
        }
    }

    pub fn size(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// Whether a `width` x `height` rectangle (plus gutter) fits an empty packer of this size.
    pub fn fits(&self, width: u16, height: u16) -> bool {
        match (
            width.checked_add(ATLAS_GUTTER),
            height.checked_add(ATLAS_GUTTER),
        ) {
            (Some(w), Some(h)) => w <= self.width && h <= self.height,
            _ => false,
        }
    }

    /// Reserves a `width` x `height` rectangle (plus gutter); `None` when full.
    pub fn allocate(&mut self, width: u16, height: u16) -> Option<(u16, u16)> {
        if !self.fits(width, height) {
            return None;
        }
        let (w, h) = (width + ATLAS_GUTTER, height + ATLAS_GUTTER);
        // Tightest existing shelf that fits, wasting at most a third of its height.
        let best = self
            .shelves
            .iter_mut()
            .filter(|s| s.height >= h && s.height <= h + h / 3 + 1 && self.width - s.next_x >= w)
            .min_by_key(|s| s.height);
        if let Some(shelf) = best {
            let at = (shelf.next_x, shelf.y);
            shelf.next_x += w;
            return Some(at);
        }
        if self.height - self.next_y < h {
            return None;
        }
        let shelf = Shelf {
            y: self.next_y,
            height: h,
            next_x: w,
        };
        self.next_y += h;
        self.shelves.push(shelf);
        Some((0, shelf.y))
    }
}

/// One page of the atlas: its own packer and the last build that used one of its glyphs.
#[derive(Clone, Debug)]
struct Page {
    x: u16,
    y: u16,
    packer: ShelfPacker,
    used: u64,
}

impl Page {
    /// Reserves space in this page, in atlas coordinates.
    fn allocate(&mut self, width: u16, height: u16) -> Option<(u16, u16)> {
        let (x, y) = self.packer.allocate(width, height)?;
        Some((self.x + x, self.y + y))
    }

    fn clear(&mut self) {
        let (width, height) = self.packer.size();
        self.packer = ShelfPacker::new(width, height);
    }
}

/// How an atlas of one size is tiled into pages (edge pages are cut to the atlas size).
#[derive(Clone, Copy, Debug)]
struct PageGrid {
    side: u16,
    per_row: u16,
}

impl PageGrid {
    fn new(size: u16, page: u16) -> Self {
        let side = page.clamp(1, size.max(1));
        Self {
            side,
            per_row: size.div_ceil(side),
        }
    }

    /// Page holding the top-left texel of `slot`.
    fn index(self, slot: &AtlasSlot) -> usize {
        usize::from(slot.y / self.side) * usize::from(self.per_row)
            + usize::from(slot.x / self.side)
    }

    fn pages(self, size: u16) -> Vec<Page> {
        (0..self.per_row)
            .flat_map(|row| (0..self.per_row).map(move |col| (col, row)))
            .map(|(col, row)| {
                let (x, y) = (col * self.side, row * self.side);
                Page {
                    x,
                    y,
                    packer: ShelfPacker::new(self.side.min(size - x), self.side.min(size - y)),
                    used: 0,
                }
            })
            .collect()
    }
}

/// Pixels to copy into the atlas texture at (`x`, `y`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlyphUpload {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u8>,
}

/// The atlas ran out of room and no page could be evicted; the caller grows or resets it and
/// rebuilds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtlasFull;

type StyleSlots = [Option<AtlasSlot>; STYLE_COUNT];

/// CPU side of one terminal's glyph atlas: packing, the cluster cache and the uploads the GPU
/// has not received yet. The texture itself is created by the pipeline from [`Self::size`].
#[derive(Debug)]
pub struct GlyphAtlas {
    size: u16,
    max: u16,
    page: u16,
    pages: Vec<Page>,
    /// Bumped by every reset; the GPU recreates its texture when it sees a new epoch.
    epoch: u64,
    ascii: Box<[StyleSlots; 128]>,
    chars: HashMap<char, StyleSlots>,
    clusters: HashMap<Box<str>, StyleSlots>,
    pending: Vec<GlyphUpload>,
    rasterized: u64,
    /// Stamp of the build in progress; pages it touched are never evicted.
    build: u64,
    evictions: u64,
}

impl Default for GlyphAtlas {
    fn default() -> Self {
        Self::new(ATLAS_INITIAL_SIZE)
    }
}

impl GlyphAtlas {
    pub fn new(size: u16) -> Self {
        Self::with_limits(size, ATLAS_MAX_SIZE, ATLAS_PAGE_SIZE)
    }

    /// An atlas of `size` that grows up to `max` and, once there, evicts `page`-sided pages.
    pub(crate) fn with_limits(size: u16, max: u16, page: u16) -> Self {
        Self {
            size,
            max,
            page,
            pages: PageGrid::new(size, page).pages(size),
            epoch: 0,
            ascii: Box::new([[None; STYLE_COUNT]; 128]),
            chars: HashMap::new(),
            clusters: HashMap::new(),
            pending: Vec::new(),
            rasterized: 0,
            build: 0,
            evictions: 0,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn size(&self) -> (u16, u16) {
        (self.size, self.size)
    }

    /// Pages reclaimed since creation (resets do not count).
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Starts a frame build: glyphs looked up from now on are not evicted until the next call.
    pub fn begin_build(&mut self) {
        self.build += 1;
    }

    /// Clusters rasterized since creation (a cache-miss counter for tests and diagnostics).
    #[cfg(test)]
    pub fn rasterized(&self) -> u64 {
        self.rasterized
    }

    /// Forgets every glyph and starts a new epoch with a `size` x `size` texture.
    pub fn reset(&mut self, size: u16) {
        let size = size.clamp(1, self.max);
        self.size = size;
        self.pages = PageGrid::new(size, self.page).pages(size);
        self.epoch += 1;
        *self.ascii = [[None; STYLE_COUNT]; 128];
        self.chars.clear();
        self.clusters.clear();
        self.pending.clear();
    }

    /// Grows (resetting) when possible; returns false when already at the maximum size.
    pub fn grow(&mut self) -> bool {
        if self.size >= self.max {
            return false;
        }
        self.reset(self.size.saturating_mul(2).min(self.max));
        true
    }

    /// Marks the page of `slot` as used by the current build.
    fn touch(&mut self, slot: &AtlasSlot) {
        if slot.is_empty() {
            return;
        }
        let index = PageGrid::new(self.size, self.page).index(slot);
        if let Some(page) = self.pages.get_mut(index) {
            page.used = self.build;
        }
    }

    /// Space for a `width` x `height` bitmap; a full maximum-size atlas first evicts the least
    /// recently used page the current build has not touched.
    fn allocate(&mut self, width: u16, height: u16) -> Result<(u16, u16), AtlasFull> {
        if let Some(at) = self
            .pages
            .iter_mut()
            .find_map(|page| page.allocate(width, height))
        {
            return Ok(at);
        }
        if self.size < self.max {
            return Err(AtlasFull);
        }
        let victim = self
            .pages
            .iter()
            .enumerate()
            .filter(|(_, page)| page.used < self.build && page.packer.fits(width, height))
            .min_by_key(|(_, page)| page.used)
            .map(|(index, _)| index)
            .ok_or(AtlasFull)?;
        self.evict(victim);
        self.pages[victim].allocate(width, height).ok_or(AtlasFull)
    }

    /// Forgets every glyph on page `index` and empties the page for reuse.
    fn evict(&mut self, index: usize) {
        let grid = PageGrid::new(self.size, self.page);
        let on_page = |slot: &Option<AtlasSlot>| {
            slot.is_some_and(|slot| !slot.is_empty() && grid.index(&slot) == index)
        };
        let cached = self
            .ascii
            .iter_mut()
            .chain(self.chars.values_mut())
            .chain(self.clusters.values_mut());
        for slots in cached {
            for slot in slots.iter_mut().filter(|slot| on_page(slot)) {
                *slot = None;
            }
        }
        self.chars
            .retain(|_, slots| slots.iter().any(Option::is_some));
        self.clusters
            .retain(|_, slots| slots.iter().any(Option::is_some));
        self.pages[index].clear();
        self.evictions += 1;
        tracing::debug!(page = index, "glyph atlas page evicted");
    }

    /// Uploads not yet taken by the GPU.
    pub fn take_pending(&mut self) -> Vec<GlyphUpload> {
        std::mem::take(&mut self.pending)
    }

    fn cached(&self, grapheme: Grapheme<'_>) -> Option<&StyleSlots> {
        match grapheme {
            Grapheme::Char(c) if c.is_ascii() => Some(&self.ascii[c as usize]),
            Grapheme::Char(c) => self.chars.get(&c),
            Grapheme::Cluster(s) => self.clusters.get(s),
        }
    }

    fn store(&mut self, grapheme: Grapheme<'_>, style: GlyphStyle, slot: AtlasSlot) {
        let slots = match grapheme {
            Grapheme::Char(c) if c.is_ascii() => &mut self.ascii[c as usize],
            Grapheme::Char(c) => self.chars.entry(c).or_insert([None; STYLE_COUNT]),
            Grapheme::Cluster(s) => self.clusters.entry(s.into()).or_insert([None; STYLE_COUNT]),
        };
        slots[style.index()] = Some(slot);
    }

    /// The slot for `grapheme` in `style`, rasterizing and packing it on a cache miss.
    pub fn glyph(
        &mut self,
        grapheme: Grapheme<'_>,
        style: GlyphStyle,
        rasterizer: &mut dyn Rasterizer,
        metrics: &CellMetrics,
    ) -> Result<AtlasSlot, AtlasFull> {
        if let Some(slot) = self.cached(grapheme).and_then(|s| s[style.index()]) {
            self.touch(&slot);
            return Ok(slot);
        }
        let mut buf = [0_u8; 4];
        let text = match grapheme {
            Grapheme::Char(c) => &*c.encode_utf8(&mut buf),
            Grapheme::Cluster(s) => s,
        };
        self.rasterized += 1;
        let slot = match rasterizer.rasterize(text, style, metrics) {
            None => AtlasSlot::EMPTY,
            Some(bitmap) => {
                let (x, y) = self.allocate(bitmap.width, bitmap.height)?;
                self.pending.push(GlyphUpload {
                    x,
                    y,
                    width: bitmap.width,
                    height: bitmap.height,
                    pixels: bitmap.pixels,
                });
                AtlasSlot {
                    x,
                    y,
                    width: bitmap.width,
                    height: bitmap.height,
                    left: bitmap.left,
                    top: bitmap.top,
                    color: bitmap.color,
                }
            }
        };
        self.touch(&slot);
        self.store(grapheme, style, slot);
        Ok(slot)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A rasterizer that draws every non-blank cluster as a solid box filling its cell span.
    #[derive(Default)]
    pub(crate) struct BoxRasterizer {
        pub calls: usize,
    }

    impl Rasterizer for BoxRasterizer {
        fn rasterize(
            &mut self,
            text: &str,
            style: GlyphStyle,
            metrics: &CellMetrics,
        ) -> Option<GlyphBitmap> {
            self.calls += 1;
            if text.trim().is_empty() {
                return None;
            }
            let width = metrics.span_width(if style.wide() { 2 } else { 1 });
            let height = metrics.height;
            Some(GlyphBitmap {
                width,
                height,
                left: 0,
                top: 0,
                color: false,
                pixels: vec![255; usize::from(width) * usize::from(height) * 4],
            })
        }
    }

    /// A rasterizer whose pixels identify the cluster and style, so a texel mix-up shows.
    #[derive(Default)]
    pub(crate) struct InkRasterizer;

    impl InkRasterizer {
        pub(crate) fn ink(text: &str, style: GlyphStyle) -> [u8; 4] {
            let hash = text.bytes().chain([style.0]).fold(0x811c_9dc5_u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
            });
            let [r, g, b, _] = hash.to_le_bytes();
            [r, g, b, 255]
        }
    }

    impl Rasterizer for InkRasterizer {
        fn rasterize(
            &mut self,
            text: &str,
            style: GlyphStyle,
            metrics: &CellMetrics,
        ) -> Option<GlyphBitmap> {
            let mut boxed = BoxRasterizer::default().rasterize(text, style, metrics)?;
            let ink = Self::ink(text, style);
            for pixel in boxed.pixels.chunks_mut(4) {
                pixel.copy_from_slice(&ink);
            }
            Some(boxed)
        }
    }

    /// The GPU atlas texture as a CPU buffer: uploads applied in order, as `write_glyph` does.
    pub(crate) struct SimTexture {
        side: usize,
        pixels: Vec<u8>,
    }

    impl SimTexture {
        pub(crate) fn new(side: u16) -> Self {
            let side = usize::from(side);
            Self {
                side,
                pixels: vec![0; side * side * 4],
            }
        }

        pub(crate) fn apply(&mut self, uploads: &[GlyphUpload]) {
            for upload in uploads {
                let row_bytes = usize::from(upload.width) * 4;
                for row in 0..usize::from(upload.height) {
                    let dst =
                        ((usize::from(upload.y) + row) * self.side + usize::from(upload.x)) * 4;
                    let src = row * row_bytes;
                    self.pixels[dst..dst + row_bytes]
                        .copy_from_slice(&upload.pixels[src..src + row_bytes]);
                }
            }
        }

        /// Whether every texel of `slot` is `ink`.
        pub(crate) fn holds(&self, slot: &AtlasSlot, ink: [u8; 4]) -> bool {
            (0..usize::from(slot.height)).all(|row| {
                (0..usize::from(slot.width)).all(|col| {
                    let at =
                        ((usize::from(slot.y) + row) * self.side + usize::from(slot.x) + col) * 4;
                    self.pixels[at..at + 4] == ink
                })
            })
        }
    }

    pub(crate) fn test_metrics(scale: f32) -> CellMetrics {
        CellMetrics::from_font_units(
            FontUnits {
                units_per_em: 1000.0,
                advance: 600.0,
                ascent: 1020.0,
                descent: 300.0,
                leading: 0.0,
                underline_offset: -150.0,
                underline_thickness: 50.0,
                strikeout_offset: 300.0,
                strikeout_thickness: 50.0,
            },
            &TerminalFont::default(),
            FamilyId::BUNDLED,
            scale,
        )
    }

    #[test]
    fn a_family_is_installed_when_the_font_database_has_a_face_of_it() {
        Fonts::embedded().with(|context| {
            assert!(context.has_family("JetBrains Mono"));
            assert!(context.has_family("jetbrains mono"));
            assert!(!context.has_family("No Such Family"));
        });
    }

    #[test]
    fn family_names_list_the_bundled_monospace_family_once_and_only_once_built() {
        let fonts = Fonts::embedded();
        assert_eq!(
            fonts.installed_families(false),
            None,
            "not asked for before it is built"
        );
        fonts.with(|_| ());
        assert_eq!(
            fonts.installed_families(true),
            Some(vec!["JetBrains Mono".to_owned()])
        );
        assert_eq!(
            fonts.installed_families(false),
            Some(vec!["JetBrains Mono".to_owned()])
        );
    }

    #[test]
    fn metrics_are_whole_pixels_at_fractional_scales() {
        for scale in [1.0, 1.25, 1.5, 1.75, 2.0] {
            let m = test_metrics(scale);
            assert_eq!(m.font_px, DEFAULT_FONT_SIZE * scale);
            // 0.6em advance and 1.32em line height, rounded to whole pixels.
            assert_eq!(m.width, (m.font_px * 0.6).round() as u16, "scale {scale}");
            assert_eq!(m.height, (m.font_px * 1.32).ceil() as u16, "scale {scale}");
            assert!(m.baseline < m.height);
            assert!(
                m.underline_y > m.baseline,
                "underline sits below the baseline"
            );
            assert!(m.underline_y + m.underline_thickness <= m.height);
            assert!(m.strike_y < m.baseline, "strikeout sits above the baseline");
            assert!(m.underline_thickness >= 1 && m.strike_thickness >= 1);
        }
    }

    static PREWARM_INITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static PREWARM_THREAD: Mutex<Option<std::thread::ThreadId>> = Mutex::new(None);

    fn counting_init() -> FontContext {
        PREWARM_INITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *PREWARM_THREAD.lock().unwrap() = Some(std::thread::current().id());
        FontContext::embedded_only()
    }

    #[test]
    fn prewarm_builds_the_context_once_on_another_thread() {
        let fonts = Fonts::lazy(counting_init);
        fonts
            .prewarm_in_background()
            .expect("thread starts")
            .join()
            .expect("scan thread finishes");
        assert_eq!(PREWARM_INITS.load(std::sync::atomic::Ordering::SeqCst), 1);
        let scanned_on = PREWARM_THREAD.lock().unwrap().expect("init ran");
        assert_ne!(scanned_on, std::thread::current().id());
        fonts.with(|_| ());
        assert_eq!(
            PREWARM_INITS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a later request reuses the prewarmed context"
        );
    }

    #[test]
    fn bundled_font_metrics_match_jetbrains_mono() {
        let fonts = Fonts::embedded();
        let units = fonts.with(|f| f.font_units(FamilyId::BUNDLED));
        // JetBrains Mono v2.304: 1000 upem, 600 advance, 1020 ascent, 300 descent.
        assert_eq!(units.units_per_em, 1000.0);
        assert_eq!(units.advance, 600.0);
        assert_eq!(units.ascent, 1020.0);
        assert_eq!(units.descent, 300.0);

        let at_125 = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.25));
        assert_eq!((at_125.width, at_125.height), (11, 24)); // 10.5 -> 11, 23.1 -> 24
        let at_150 = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.5));
        assert_eq!((at_150.width, at_150.height), (13, 28)); // 12.6 -> 13, 27.72 -> 28
    }

    fn spaced(line_height: f32, letter_spacing: f32) -> TerminalFont {
        TerminalFont {
            line_height,
            letter_spacing,
            ..TerminalFont::default()
        }
    }

    #[test]
    fn line_height_and_letter_spacing_resize_the_cell_in_whole_pixels() {
        let fonts = Fonts::embedded();
        // Natural height at 14 px is 1.32 em; 1.5x that, and the width plus the spacing.
        for (scale, width, height) in [(1.0, 10, 28), (1.25, 14, 35), (1.5, 16, 42)] {
            let m = fonts.with(|f| f.metrics(&spaced(1.5, 2.0), scale));
            assert_eq!((m.width, m.height), (width, height), "scale {scale}");
            assert!(m.baseline <= m.height);
        }
        let plain = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.0));
        let tight = fonts.with(|f| f.metrics(&spaced(1.0, -1.0), 1.0));
        assert_eq!(tight.width, plain.width - 1);
        assert_eq!(tight.height, plain.height);
    }

    #[test]
    fn a_glyph_is_centred_in_a_wider_cell() {
        let fonts = Fonts::embedded();
        let ink = |font: &TerminalFont| {
            fonts.with(|f| {
                let m = f.metrics(font, 1.0);
                f.rasterize("H", GlyphStyle::default(), &m).expect("ink")
            })
        };
        let plain = ink(&TerminalFont::default());
        let wide = ink(&spaced(1.0, 4.0));
        assert_eq!(wide.left, plain.left + 2);
        assert_eq!(
            wide.pixels, plain.pixels,
            "spacing does not rescale the glyph"
        );
    }

    #[test]
    fn a_missing_or_proportional_family_draws_the_bundled_font() {
        let fonts = Fonts::embedded();
        let bundled = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.0));
        for family in ["No Such Family", "  ", "jetbrains mono"] {
            let font = TerminalFont {
                family: family.to_owned(),
                ..TerminalFont::default()
            };
            assert_eq!(fonts.with(|f| f.metrics(&font, 1.0)), bundled, "{family:?}");
        }
        let proportional = fonts.with(|f| {
            f.add_alias_family("Test Sans", false);
            f.resolve_family("Test Sans")
        });
        assert_eq!(proportional, FamilyId::BUNDLED);
    }

    #[test]
    fn an_installed_monospaced_family_gets_its_own_metrics_identity() {
        let fonts = Fonts::embedded();
        let alias = fonts.with(|f| {
            f.add_alias_family("Test Mono", true);
            f.resolve_family("test mono")
        });
        assert_ne!(alias, FamilyId::BUNDLED);
        assert_eq!(
            fonts.with(|f| f.resolve_family("Test Mono")),
            alias,
            "stable id"
        );
        let font = TerminalFont {
            family: "Test Mono".to_owned(),
            ..TerminalFont::default()
        };
        let metrics = fonts.with(|f| f.metrics(&font, 1.0));
        let bundled = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.0));
        assert_eq!(metrics.family, alias);
        assert_ne!(
            metrics, bundled,
            "the atlas key differs although the cell does not"
        );
        assert_eq!(
            (metrics.width, metrics.height),
            (bundled.width, bundled.height)
        );
        let ink = fonts.with(|f| f.rasterize("H", GlyphStyle::default(), &metrics));
        assert!(ink.is_some_and(|bitmap| bitmap.pixels.chunks(4).any(|p| p[3] > 0)));
    }

    #[test]
    fn an_oversized_font_is_reduced_so_a_glyph_fits_an_atlas_page() {
        let fonts = Fonts::embedded();
        let huge = TerminalFont {
            size: 72.0,
            line_height: 2.0,
            letter_spacing: 8.0,
            ..TerminalFont::default()
        };
        let m = fonts.with(|f| f.metrics(&huge, 3.0));
        assert!(m.font_px < 72.0 * 3.0);
        assert!(m.height < ATLAS_PAGE_SIZE && m.span_width(2) < ATLAS_PAGE_SIZE);
        let bitmap = fonts
            .with(|f| f.rasterize("W", GlyphStyle::new(false, false, true), &m))
            .expect("ink");
        assert!(bitmap.width < ATLAS_PAGE_SIZE && bitmap.height < ATLAS_PAGE_SIZE);
    }

    #[test]
    fn shelf_packer_never_overlaps_and_reports_full() {
        let mut packer = ShelfPacker::new(64, 64);
        let mut placed: Vec<(u16, u16, u16, u16)> = Vec::new();
        let sizes = [
            (7, 12),
            (7, 12),
            (9, 14),
            (3, 5),
            (20, 12),
            (7, 13),
            (30, 30),
        ];
        let mut full = false;
        for round in 0..20 {
            let (w, h) = sizes[round % sizes.len()];
            match packer.allocate(w, h) {
                Some((x, y)) => {
                    assert!(x + w <= 64 && y + h <= 64, "in bounds");
                    for &(px, py, pw, ph) in &placed {
                        let disjoint = x >= px + pw || px >= x + w || y >= py + ph || py >= y + h;
                        assert!(disjoint, "({x},{y},{w},{h}) overlaps ({px},{py},{pw},{ph})");
                    }
                    placed.push((x, y, w, h));
                }
                None => full = true,
            }
        }
        assert!(full, "a 64x64 atlas cannot hold all of these");
        assert!(packer.allocate(65, 1).is_none());
    }

    #[test]
    fn atlas_caches_per_grapheme_and_style() {
        let metrics = test_metrics(1.0);
        let mut atlas = GlyphAtlas::new(256);
        let mut raster = BoxRasterizer::default();

        let a = atlas
            .glyph(
                Grapheme::Char('a'),
                GlyphStyle::default(),
                &mut raster,
                &metrics,
            )
            .expect("fits");
        let again = atlas
            .glyph(
                Grapheme::Char('a'),
                GlyphStyle::default(),
                &mut raster,
                &metrics,
            )
            .expect("cached");
        assert_eq!(a, again);
        assert_eq!(raster.calls, 1);

        let bold = GlyphStyle::new(true, false, false);
        let a_bold = atlas
            .glyph(Grapheme::Char('a'), bold, &mut raster, &metrics)
            .expect("fits");
        assert_ne!((a.x, a.y), (a_bold.x, a_bold.y), "bold is its own entry");

        let cluster = atlas
            .glyph(
                Grapheme::Cluster("e\u{301}"),
                GlyphStyle::default(),
                &mut raster,
                &metrics,
            )
            .expect("fits");
        let wide = atlas
            .glyph(
                Grapheme::Char('漢'),
                GlyphStyle::new(false, false, true),
                &mut raster,
                &metrics,
            )
            .expect("fits");
        assert_eq!(wide.width, metrics.width * 2);
        assert_ne!((cluster.x, cluster.y), (wide.x, wide.y));

        let space = atlas
            .glyph(
                Grapheme::Char(' '),
                GlyphStyle::default(),
                &mut raster,
                &metrics,
            )
            .expect("blank");
        assert!(space.is_empty());
        assert_eq!(raster.calls, 5);
        assert_eq!(atlas.take_pending().len(), 4, "the space uploads nothing");
        assert!(atlas.take_pending().is_empty());
    }

    #[test]
    fn a_full_atlas_says_so_and_grow_resets_to_a_new_epoch() {
        let metrics = test_metrics(1.0);
        let mut atlas = GlyphAtlas::new(32);
        let mut raster = BoxRasterizer::default();
        let mut result = Ok(AtlasSlot::EMPTY);
        for c in 'A'..='Z' {
            result = atlas.glyph(
                Grapheme::Char(c),
                GlyphStyle::default(),
                &mut raster,
                &metrics,
            );
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(AtlasFull));

        let epoch = atlas.epoch();
        assert!(atlas.grow());
        assert_eq!(atlas.size(), (64, 64));
        assert_eq!(atlas.epoch(), epoch + 1);
        assert!(
            atlas.take_pending().is_empty(),
            "a reset drops stale uploads"
        );

        let mut max = GlyphAtlas::new(ATLAS_MAX_SIZE);
        assert!(!max.grow());
    }

    fn cached_slot(atlas: &GlyphAtlas, c: char) -> Option<AtlasSlot> {
        atlas
            .cached(Grapheme::Char(c))
            .and_then(|slots| slots[GlyphStyle::default().index()])
    }

    /// Looks up each of `chars` as one build would, panicking on a full atlas.
    fn lookup_all(
        atlas: &mut GlyphAtlas,
        chars: impl IntoIterator<Item = char>,
    ) -> Vec<(char, AtlasSlot)> {
        let metrics = test_metrics(1.0);
        chars
            .into_iter()
            .map(|c| {
                let slot = atlas
                    .glyph(
                        Grapheme::Char(c),
                        GlyphStyle::default(),
                        &mut InkRasterizer,
                        &metrics,
                    )
                    .unwrap_or_else(|_| panic!("{c} fits"));
                (c, slot)
            })
            .collect()
    }

    #[test]
    fn a_full_max_size_atlas_evicts_the_least_recently_used_page_without_a_new_epoch() {
        // 64x64 at its maximum, in 32x32 pages: four pages of three 8x19 glyphs each.
        let mut atlas = GlyphAtlas::with_limits(64, 64, 32);
        let mut texture = SimTexture::new(64);
        atlas.begin_build();
        let first = lookup_all(&mut atlas, 'A'..='L');
        texture.apply(&atlas.take_pending());
        let epoch = atlas.epoch();

        atlas.begin_build();
        let kept = lookup_all(&mut atlas, ['A']);
        let second = lookup_all(&mut atlas, 'M'..='R');
        texture.apply(&atlas.take_pending());

        assert_eq!(atlas.epoch(), epoch, "eviction keeps the GPU texture");
        assert_eq!(atlas.evictions(), 2);
        assert_eq!(kept[0], first[0], "a glyph of this build keeps its slot");
        assert_eq!(atlas.rasterized(), 18, "`A` was not rasterized again");
        assert_eq!(cached_slot(&atlas, 'D'), None, "unused page 1 was evicted");
        assert_eq!(cached_slot(&atlas, 'G'), None, "unused page 2 was evicted");
        assert_eq!(
            cached_slot(&atlas, 'J'),
            Some(first[9].1),
            "page 3 survives"
        );
        for (c, slot) in kept.iter().chain(&second) {
            let ink = InkRasterizer::ink(&c.to_string(), GlyphStyle::default());
            assert!(texture.holds(slot, ink), "{c} reads its own texels");
        }
    }

    #[test]
    fn glyphs_of_the_current_build_are_never_evicted() {
        let metrics = test_metrics(1.0);
        let style = GlyphStyle::default();
        let mut atlas = GlyphAtlas::with_limits(64, 64, 32);
        atlas.begin_build();
        let first = lookup_all(&mut atlas, 'A'..='L');
        let full = atlas.glyph(Grapheme::Char('M'), style, &mut InkRasterizer, &metrics);
        assert_eq!(full, Err(AtlasFull));
        assert_eq!(atlas.evictions(), 0);
        for (c, slot) in &first {
            assert_eq!(cached_slot(&atlas, *c), Some(*slot));
        }

        atlas.begin_build();
        let next = atlas.glyph(Grapheme::Char('M'), style, &mut InkRasterizer, &metrics);
        assert!(next.is_ok(), "a later build may evict them");
        assert_eq!(atlas.evictions(), 1);

        // Below its maximum size the atlas grows instead of evicting.
        let mut small = GlyphAtlas::with_limits(32, 64, 32);
        small.begin_build();
        lookup_all(&mut small, 'A'..='C');
        small.begin_build();
        let grow = small.glyph(Grapheme::Char('D'), style, &mut InkRasterizer, &metrics);
        assert_eq!(grow, Err(AtlasFull));
        assert_eq!(small.evictions(), 0);
    }

    #[test]
    fn rasterized_ascii_sits_inside_its_cell_at_every_scale() {
        let fonts = Fonts::embedded();
        for scale in [1.0, 1.25, 1.5] {
            let metrics = fonts.with(|f| f.metrics(&TerminalFont::default(), scale));
            for c in ['M', 'g', 'j', '|', '_', 'W', '@'] {
                let bitmap = fonts
                    .with(|f| f.rasterize(&c.to_string(), GlyphStyle::default(), &metrics))
                    .expect("ink");
                let right = i32::from(bitmap.left) + i32::from(bitmap.width);
                let bottom = i32::from(bitmap.top) + i32::from(bitmap.height);
                assert!(bitmap.left >= -1, "{c} at {scale}: left {}", bitmap.left);
                assert!(
                    right <= i32::from(metrics.width) + 1,
                    "{c} at {scale}: right {right}"
                );
                assert!(bitmap.top >= 0, "{c} at {scale}: top {}", bitmap.top);
                assert!(
                    bottom <= i32::from(metrics.height),
                    "{c} at {scale}: bottom {bottom}"
                );
                assert!(!bitmap.color);
                assert!(
                    bitmap.pixels.chunks(4).any(|p| p[3] > 0),
                    "{c} has coverage"
                );
            }
        }
    }

    #[test]
    fn glyphs_are_rasterized_at_the_physical_size_not_scaled() {
        let fonts = Fonts::embedded();
        let at_1 = fonts.with(|f| {
            let m = f.metrics(&TerminalFont::default(), 1.0);
            f.rasterize("H", GlyphStyle::default(), &m).expect("ink")
        });
        let at_15 = fonts.with(|f| {
            let m = f.metrics(&TerminalFont::default(), 1.5);
            f.rasterize("H", GlyphStyle::default(), &m).expect("ink")
        });
        // A 1.5x rasterization has ~1.5x the height; a scaled 1x bitmap would be identical in
        // pixel count, so this also proves the atlas holds per-scale entries.
        let ratio = f32::from(at_15.height) / f32::from(at_1.height);
        assert!((1.3..=1.7).contains(&ratio), "height ratio {ratio}");
    }

    #[test]
    fn clusters_wider_than_their_span_are_shrunk_to_fit() {
        // Monospace glyphs keep their size (within the half-pixel rounding of the cell width).
        assert_eq!(fit_size(14.0, 0.6, 8.0), 14.0);
        assert_eq!(fit_size(14.0, 1.2, 17.0), 14.0);
        // Four unligated emoji (4 x 0.6 em) in a two-cell span shrink to half size.
        assert!((fit_size(14.0, 2.4, 16.8) - 7.0).abs() < 1e-4);
        assert_eq!(fit_size(14.0, 1000.0, 1.0), 1.0, "never below one pixel");
    }

    #[test]
    fn blend_over_composites_straight_alpha() {
        let mut dst = [0, 0, 0, 0];
        blend_over(&mut dst, [255, 0, 0, 255]);
        assert_eq!(dst, [255, 0, 0, 255]);
        blend_over(&mut dst, [0, 0, 255, 0]);
        assert_eq!(dst, [255, 0, 0, 255], "transparent source is a no-op");
        let mut half = [0, 0, 0, 0];
        blend_over(&mut half, [255, 255, 255, 128]);
        assert_eq!(half, [255, 255, 255, 128]);
    }
}
