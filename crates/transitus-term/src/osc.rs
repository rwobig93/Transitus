//! OSC dispatch: titles (0/1/2), palette (4/10/11/12 and resets
//! 104/110/111/112), hyperlinks (8) and clipboard (52).
//!
//! Queries (`?`) and OSC 52 are handed to the [`crate::gate::SecurityGate`];
//! OSC 8 links are stored as ranges and never opened here. Payload size is
//! already bounded by [`crate::parser::MAX_SEQUENCE_BYTES`] before any
//! handler in this module runs; titles are further cut to
//! [`crate::security_gate::MAX_TITLE_BYTES`].

use std::collections::BTreeMap;
use std::ops::RangeBounds;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_PAD_INDIFFERENT};

use crate::cell::Color;
use crate::gate::{ClipboardRead, ClipboardWrite, Query};
use crate::grid::Grid;
use crate::parser::{Performer, TermEvent};
use crate::scrollback::Scrollback;
use crate::work::LinkCost;

/// A 24-bit color.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// A palette entry addressable by OSC 4/10/11/12.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorSlot {
    Indexed(u8),
    Foreground,
    Background,
    Cursor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Colors {
    indexed: [Rgb; 256],
    foreground: Rgb,
    background: Rgb,
    cursor: Rgb,
}

impl Colors {
    fn slot_mut(&mut self, slot: ColorSlot) -> &mut Rgb {
        match slot {
            ColorSlot::Indexed(i) => &mut self.indexed[usize::from(i)],
            ColorSlot::Foreground => &mut self.foreground,
            ColorSlot::Background => &mut self.background,
            ColorSlot::Cursor => &mut self.cursor,
        }
    }

    fn slot(&self, slot: ColorSlot) -> Rgb {
        match slot {
            ColorSlot::Indexed(i) => self.indexed[usize::from(i)],
            ColorSlot::Foreground => self.foreground,
            ColorSlot::Background => self.background,
            ColorSlot::Cursor => self.cursor,
        }
    }
}

/// Theme colors ([`Palette::set_base`]) with host overrides layered on top.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Palette {
    base: Colors,
    current: Colors,
}

impl Default for Palette {
    /// xterm's default 256-color palette, light grey on black.
    fn default() -> Self {
        const ANSI: [u32; 16] = [
            0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5,
            0x7f7f7f, 0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff,
        ];
        const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let mut indexed = [Rgb::default(); 256];
        for (i, rgb) in indexed.iter_mut().enumerate() {
            *rgb = match i {
                0..16 => {
                    let [_, r, g, b] = ANSI[i].to_be_bytes();
                    Rgb::new(r, g, b)
                }
                16..232 => {
                    let n = i - 16;
                    Rgb::new(CUBE[n / 36], CUBE[(n / 6) % 6], CUBE[n % 6])
                }
                _ => {
                    let level = u8::try_from(8 + (i - 232) * 10).unwrap_or(u8::MAX);
                    Rgb::new(level, level, level)
                }
            };
        }
        let fg = indexed[7];
        let colors = Colors {
            indexed,
            foreground: fg,
            background: indexed[0],
            cursor: fg,
        };
        Self {
            base: colors,
            current: colors,
        }
    }
}

impl Palette {
    /// Effective color of `slot`.
    pub fn get(&self, slot: ColorSlot) -> Rgb {
        self.current.slot(slot)
    }

    /// Resolves a cell color; [`Color::Default`] becomes `default_slot`
    /// (foreground or background).
    pub fn resolve(&self, color: Color, default_slot: ColorSlot) -> Rgb {
        match color {
            Color::Default => self.get(default_slot),
            Color::Indexed(i) => self.get(ColorSlot::Indexed(i)),
            Color::Rgb(r, g, b) => Rgb::new(r, g, b),
        }
    }

    /// Sets a theme color, replacing any host override of it.
    pub fn set_base(&mut self, slot: ColorSlot, rgb: Rgb) {
        *self.base.slot_mut(slot) = rgb;
        *self.current.slot_mut(slot) = rgb;
    }

    fn set(&mut self, slot: ColorSlot, rgb: Rgb) {
        *self.current.slot_mut(slot) = rgb;
    }

    fn reset(&mut self, slot: ColorSlot) {
        *self.current.slot_mut(slot) = self.base.slot(slot);
    }

    pub(crate) fn reset_all(&mut self) {
        self.current = self.base;
    }
}

/// Parses an X11 color spec: `rgb:R/G/B` (1-4 hex digits per channel,
/// scaled) or `#RGB`, `#RRGGBB`, `#RRRGGGBBB`, `#RRRRGGGGBBBB` (high bits).
fn parse_color(spec: &[u8]) -> Option<Rgb> {
    let spec = std::str::from_utf8(spec).ok()?;
    let hex = |s: &str| -> Option<u32> {
        if (1..=4).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            u32::from_str_radix(s, 16).ok()
        } else {
            None
        }
    };
    let (r, g, b) = if let Some(rest) = spec.strip_prefix("rgb:") {
        let mut parts = rest.split('/');
        let mut scaled = || -> Option<u8> {
            let part = parts.next()?;
            // `hex` bounds the length to 1-4 digits, so the shift cannot overflow.
            let value = hex(part)?;
            let max = (1u32 << (4 * part.len())) - 1;
            u8::try_from(value * 255 / max).ok()
        };
        let rgb = (scaled()?, scaled()?, scaled()?);
        if parts.next().is_some() {
            return None;
        }
        rgb
    } else {
        let digits = spec.strip_prefix('#')?;
        if digits.is_empty() || digits.len() % 3 != 0 || digits.len() > 12 {
            return None;
        }
        let n = digits.len() / 3;
        let high = |i: usize| -> Option<u8> {
            let v = hex(digits.get(i * n..(i + 1) * n)?)?;
            let v = if n == 1 { v << 4 } else { v >> (4 * n - 8) };
            u8::try_from(v).ok()
        };
        (high(0)?, high(1)?, high(2)?)
    };
    Some(Rgb::new(r, g, b))
}

/// An OSC 8 hyperlink target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hyperlink {
    /// The `id=` parameter, which groups ranges of one logical link.
    pub id: Option<String>,
    /// The real target; UIs must show this, never the linked text.
    pub uri: String,
}

#[derive(Clone, Debug)]
struct LinkSpan {
    start: usize,
    end: usize,
    link: Arc<Hyperlink>,
}

/// Rows (keyed by alternate-screen flag and absolute row) that may hold
/// hyperlink ranges before the oldest row is dropped.
const MAX_LINK_ROWS: usize = 4096;

/// Printed ranges of OSC 8 links, keyed by (alternate screen, absolute row).
#[derive(Clone, Debug, Default)]
pub(crate) struct HyperlinkStore {
    active: Option<Arc<Hyperlink>>,
    rows: BTreeMap<(bool, u64), Vec<LinkSpan>>,
}

impl HyperlinkStore {
    fn set_active(&mut self, link: Option<Hyperlink>) {
        self.active = link.map(Arc::new);
    }

    /// What [`Self::on_print`] costs per printed cell in the current state.
    pub(crate) fn print_cost(&self) -> LinkCost {
        if self.active.is_some() {
            LinkCost::Open
        } else if self.rows.is_empty() {
            LinkCost::None
        } else {
            LinkCost::Ranges
        }
    }

    /// Records (or, without an active link, clears) the range of the cell
    /// just printed, and marks the cell itself with the active link.
    pub(crate) fn on_print(&mut self, grid: &mut Grid, sb: &Scrollback) {
        if self.active.is_none() && self.rows.is_empty() {
            return;
        }
        let Some((r, col)) = grid.last_printed() else {
            return;
        };
        let width = grid.row(r).map_or(1, |row| row.cell(col).width().max(1));
        let key = (grid.is_alt(), grid.abs_row(sb, r));
        let end = col + width;
        self.remove(key, col, end);
        let Some(link) = self.active.clone() else {
            return;
        };
        grid.link_last_printed(&link);
        let spans = self.rows.entry(key).or_default();
        match spans.last_mut() {
            Some(last) if Arc::ptr_eq(&last.link, &link) && last.end == col => last.end = end,
            _ => spans.push(LinkSpan {
                start: col,
                end,
                link,
            }),
        }
        if self.rows.len() > MAX_LINK_ROWS {
            self.rows.pop_first();
        }
    }

    /// Cuts `start..end` out of every range on row `key`.
    fn remove(&mut self, key: (bool, u64), start: usize, end: usize) {
        let Some(spans) = self.rows.get_mut(&key) else {
            return;
        };
        if !spans.iter().any(|s| s.start < end && start < s.end) {
            return;
        }
        let mut kept = Vec::with_capacity(spans.len() + 1);
        for span in spans.drain(..) {
            if span.end <= start || end <= span.start {
                kept.push(span);
                continue;
            }
            if span.start < start {
                kept.push(LinkSpan {
                    end: start,
                    ..span.clone()
                });
            }
            if end < span.end {
                kept.push(LinkSpan { start: end, ..span });
            }
        }
        if kept.is_empty() {
            self.rows.remove(&key);
        } else {
            *spans = kept;
        }
    }

    pub(crate) fn get(&self, alt: bool, abs_row: u64, col: usize) -> Option<&Hyperlink> {
        self.rows
            .get(&(alt, abs_row))?
            .iter()
            .find(|s| s.start <= col && col < s.end)
            .map(|s| &*s.link)
    }

    pub(crate) fn clear(&mut self) {
        self.rows.clear();
        self.active = None;
    }

    pub(crate) fn clear_alt(&mut self) {
        self.rows.retain(|&(alt, _), _| !alt);
    }

    pub(crate) fn clear_rows(&mut self, alt: bool, rows: impl RangeBounds<u64>) {
        self.rows
            .retain(|&(a, row), _| a != alt || !rows.contains(&row));
    }

    /// Drops every stored range but keeps the active link open.
    pub(crate) fn clear_ranges(&mut self) {
        self.rows.clear();
    }
}

/// Entries kept by the title stack (XTWINOPS 22/23).
const MAX_TITLE_STACK: usize = 16;

/// Window title and icon label with the push/pop stack.
#[derive(Clone, Debug, Default)]
pub(crate) struct Titles {
    window: String,
    icon: String,
    stack: Vec<(String, String)>,
}

impl Titles {
    pub(crate) fn window(&self) -> &str {
        &self.window
    }

    pub(crate) fn icon(&self) -> &str {
        &self.icon
    }

    pub(crate) fn push(&mut self) {
        if self.stack.len() == MAX_TITLE_STACK {
            self.stack.remove(0);
        }
        self.stack.push((self.window.clone(), self.icon.clone()));
    }

    /// Pops the stack; returns whether anything changed.
    pub(crate) fn pop(&mut self) -> bool {
        let Some((window, icon)) = self.stack.pop() else {
            return false;
        };
        let changed = window != self.window || icon != self.icon;
        self.window = window;
        self.icon = icon;
        changed
    }

    /// Clears titles and stack; returns whether a title was set.
    pub(crate) fn reset(&mut self) -> bool {
        let changed = !self.window.is_empty() || !self.icon.is_empty();
        *self = Self::default();
        changed
    }
}

/// Host text with control characters removed (titles, link ids).
fn clean_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// OSC 52 selection targets: the recognized subset of `Pc`, or `s0`.
fn clipboard_targets(pc: &[u8]) -> String {
    let targets: String = pc
        .iter()
        .filter(|b| b"cpqs01234567".contains(b))
        .map(|&b| char::from(b))
        .collect();
    if targets.is_empty() {
        String::from("s0")
    } else {
        targets
    }
}

/// The OSC 52 reply carrying `data` for a read request.
pub(crate) fn clipboard_reply(request: &ClipboardRead, data: &[u8]) -> Vec<u8> {
    format!(
        "\x1b]52;{};{}\x1b\\",
        request.targets,
        STANDARD.encode(data)
    )
    .into_bytes()
}

/// `?` requests a query instead of setting a value.
fn is_query(param: &[u8]) -> bool {
    param == b"?"
}

impl Performer {
    pub(crate) fn osc(&mut self, params: &[&[u8]], bell_terminated: bool) {
        let Some(&command) = params.first() else {
            return;
        };
        let Some(command) = std::str::from_utf8(command)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
        else {
            return;
        };
        let rest = &params[1..];
        let terminator = if bell_terminated { "\x07" } else { "\x1b\\" };
        match command {
            0..=2 => self.set_title(command, rest),
            4 => {
                for [index, spec] in rest.as_chunks::<2>().0 {
                    let Some(index) = std::str::from_utf8(index)
                        .ok()
                        .and_then(|s| s.parse::<u8>().ok())
                    else {
                        break;
                    };
                    self.color(ColorSlot::Indexed(index), spec, terminator);
                }
            }
            8 => self.hyperlink(rest),
            10..=12 => {
                const DYNAMIC: [ColorSlot; 3] = [
                    ColorSlot::Foreground,
                    ColorSlot::Background,
                    ColorSlot::Cursor,
                ];
                let first = usize::from(command - 10);
                for (slot, spec) in DYNAMIC[first..].iter().zip(rest) {
                    self.color(*slot, spec, terminator);
                }
            }
            52 => self.clipboard(rest),
            104 if rest.iter().all(|p| p.is_empty()) => self.palette.reset_all(),
            104 => {
                for param in rest {
                    if let Some(i) = std::str::from_utf8(param)
                        .ok()
                        .and_then(|s| s.parse::<u8>().ok())
                    {
                        self.palette.reset(ColorSlot::Indexed(i));
                    }
                }
            }
            110 => self.palette.reset(ColorSlot::Foreground),
            111 => self.palette.reset(ColorSlot::Background),
            112 => self.palette.reset(ColorSlot::Cursor),
            _ => {}
        }
    }

    /// OSC 0 (both), 1 (icon) or 2 (window); `;` inside the title is kept.
    fn set_title(&mut self, command: u16, rest: &[&[u8]]) {
        let mut title = clean_text(&rest.join(&b';'));
        crate::security_gate::truncate_title(&mut title);
        if command != 2 {
            self.titles.icon.clone_from(&title);
        }
        if command != 1 {
            self.titles.window = title;
        }
        self.push_event(TermEvent::TitleChanged);
    }

    /// Sets `slot` from `spec`, or answers a `?` query through the gate.
    fn color(&mut self, slot: ColorSlot, spec: &[u8], terminator: &str) {
        if !is_query(spec) {
            if let Some(rgb) = parse_color(spec) {
                self.palette.set(slot, rgb);
            }
            return;
        }
        let rgb = self.palette.get(slot);
        let prefix = match slot {
            ColorSlot::Indexed(i) => format!("4;{i}"),
            ColorSlot::Foreground => String::from("10"),
            ColorSlot::Background => String::from("11"),
            ColorSlot::Cursor => String::from("12"),
        };
        let reply = format!(
            "\x1b]{prefix};rgb:{r:02x}{r:02x}/{g:02x}{g:02x}/{b:02x}{b:02x}{terminator}",
            r = rgb.r,
            g = rgb.g,
            b = rgb.b
        );
        self.gated_reply(&Query::Color(slot), reply.as_bytes());
    }

    /// OSC 8 `; params ; uri`: an empty URI ends the active link.
    fn hyperlink(&mut self, rest: &[&[u8]]) {
        let Some((link_params, uri)) = rest.split_first() else {
            self.links.set_active(None);
            return;
        };
        let uri = uri.join(&b';');
        let valid = !uri.is_empty()
            && std::str::from_utf8(&uri).is_ok_and(|s| !s.chars().any(char::is_control));
        if !valid {
            self.links.set_active(None);
            return;
        }
        let id = link_params
            .split(|&b| b == b':')
            .find_map(|kv| kv.strip_prefix(b"id="))
            .map(clean_text);
        self.links.set_active(Some(Hyperlink {
            id,
            uri: String::from_utf8_lossy(&uri).into_owned(),
        }));
    }

    /// OSC 52 `; Pc ; Pd`: parsed here, decided by the gate.
    fn clipboard(&mut self, rest: &[&[u8]]) {
        let [pc, pd, ..] = rest else {
            return;
        };
        let targets = clipboard_targets(pc);
        if is_query(pd) {
            self.request_clipboard_read(ClipboardRead { targets });
        } else {
            let data = STANDARD_PAD_INDIFFERENT.decode(pd).unwrap_or_default();
            self.request_clipboard_write(ClipboardWrite { targets, data });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_x11_color_specs() {
        assert_eq!(parse_color(b"rgb:ff/80/00"), Some(Rgb::new(255, 128, 0)));
        assert_eq!(parse_color(b"rgb:f/8/0"), Some(Rgb::new(255, 136, 0)));
        assert_eq!(
            parse_color(b"rgb:ffff/0000/8080"),
            Some(Rgb::new(255, 0, 128))
        );
        assert_eq!(parse_color(b"#f80"), Some(Rgb::new(0xf0, 0x80, 0)));
        assert_eq!(parse_color(b"#ff8000"), Some(Rgb::new(255, 128, 0)));
        assert_eq!(parse_color(b"#ffff80000000"), Some(Rgb::new(255, 128, 0)));
        for bad in [
            &b"rgb:ff/80"[..],
            b"rgb:ff/80/00/11",
            b"rgb:fffff/0/0",
            b"rgb:ffrgb 00/0/0",
            b"rgb:ffffffff/0/0",
            b"rgb:0/0/ffffffffffffffffffff",
            b"rgb://0/0",
            b"rgb:gg/00/00",
            b"#ff80",
            b"#",
            b"red",
            b"\xff",
        ] {
            assert_eq!(parse_color(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn default_palette_matches_xterm() {
        let p = Palette::default();
        assert_eq!(p.get(ColorSlot::Indexed(1)), Rgb::new(0xcd, 0, 0));
        assert_eq!(p.get(ColorSlot::Indexed(16)), Rgb::new(0, 0, 0));
        assert_eq!(p.get(ColorSlot::Indexed(196)), Rgb::new(255, 0, 0));
        assert_eq!(p.get(ColorSlot::Indexed(232)), Rgb::new(8, 8, 8));
        assert_eq!(p.get(ColorSlot::Indexed(255)), Rgb::new(238, 238, 238));
    }

    #[test]
    fn host_overrides_reset_to_theme() {
        let mut p = Palette::default();
        p.set_base(ColorSlot::Background, Rgb::new(1, 2, 3));
        p.set(ColorSlot::Background, Rgb::new(9, 9, 9));
        assert_eq!(p.get(ColorSlot::Background), Rgb::new(9, 9, 9));
        p.reset(ColorSlot::Background);
        assert_eq!(p.get(ColorSlot::Background), Rgb::new(1, 2, 3));
        assert_eq!(
            p.resolve(Color::Default, ColorSlot::Background),
            Rgb::new(1, 2, 3)
        );
    }

    #[test]
    fn clipboard_targets_filter_and_default() {
        assert_eq!(clipboard_targets(b""), "s0");
        assert_eq!(clipboard_targets(b"c"), "c");
        assert_eq!(clipboard_targets(b"x;c\x1bp"), "cp");
    }

    #[test]
    fn title_stack_is_bounded() {
        let mut t = Titles::default();
        for i in 0..100 {
            t.window = i.to_string();
            t.push();
        }
        assert_eq!(t.stack.len(), MAX_TITLE_STACK);
        t.window.clear();
        assert!(t.pop());
        assert_eq!(t.window(), "99");
    }
}
