use std::time::{Duration, Instant};

use super::*;
use crate::widgets::hide_console::HideConsole;
use iced::{Point, Rectangle};
use std::io;
use std::process::{Command, Stdio};
use transitus_term::csi::{MouseEncoding, MouseTracking};
use transitus_term::grid::{Grapheme, Grid};
use transitus_term::scrollback::Scrollback;

/// A mouse button as the reporting protocol knows it (wheel directions are buttons 4-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
}

impl MouseButton {
    fn code(self) -> u32 {
        match self {
            Self::Left => 0,
            Self::Middle => 1,
            Self::Right => 2,
            Self::WheelUp => 64,
            Self::WheelDown => 65,
            Self::WheelLeft => 66,
            Self::WheelRight => 67,
        }
    }

    fn is_wheel(self) -> bool {
        matches!(
            self,
            Self::WheelUp | Self::WheelDown | Self::WheelLeft | Self::WheelRight
        )
    }
}

/// What the pointer did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseAction {
    Press(MouseButton),
    Release(MouseButton),
    /// Moved to another cell, with the button held (if any).
    Motion(Option<MouseButton>),
}

/// One mouse event at a visible cell (0-based).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseReport {
    pub action: MouseAction,
    pub row: usize,
    pub col: usize,
    pub mods: Mods,
}

/// Largest coordinate the UTF-8 encoding (1005) can carry.
const UTF8_MAX_COORD: u32 = 2015;

/// The report xterm sends for `report`; `None` when the tracking mode does not report it or
/// the legacy encodings cannot carry the coordinates.
pub fn encode_mouse(
    report: &MouseReport,
    tracking: MouseTracking,
    encoding: MouseEncoding,
) -> Option<Vec<u8>> {
    let reported = match (tracking, report.action) {
        (MouseTracking::Off, _) => false,
        (MouseTracking::X10, MouseAction::Press(b)) => !b.is_wheel(),
        (MouseTracking::X10, _) => false,
        (_, MouseAction::Press(_)) => true,
        (_, MouseAction::Release(b)) => !b.is_wheel(),
        (MouseTracking::Normal, MouseAction::Motion(_)) => false,
        (MouseTracking::ButtonEvent, MouseAction::Motion(held)) => held.is_some(),
        (MouseTracking::AnyEvent, MouseAction::Motion(_)) => true,
    };
    if !reported {
        return None;
    }
    let sgr = encoding == MouseEncoding::Sgr;
    let (mut cb, release) = match report.action {
        MouseAction::Press(b) => (b.code(), false),
        MouseAction::Release(b) => (if sgr { b.code() } else { 3 }, true),
        MouseAction::Motion(held) => (32 + held.map_or(3, MouseButton::code), false),
    };
    if tracking != MouseTracking::X10 {
        let m = report.mods;
        cb += 4 * u32::from(m.shift) + 8 * u32::from(m.alt) + 16 * u32::from(m.ctrl);
    }
    let x = u32::try_from(report.col).ok()?.checked_add(1)?;
    let y = u32::try_from(report.row).ok()?.checked_add(1)?;
    match encoding {
        MouseEncoding::Sgr => {
            Some(format!("\x1b[<{cb};{x};{y}{}", if release { 'm' } else { 'M' }).into_bytes())
        }
        MouseEncoding::Urxvt => Some(format!("\x1b[{};{x};{y}M", cb + 32).into_bytes()),
        MouseEncoding::Utf8 => {
            if x > UTF8_MAX_COORD || y > UTF8_MAX_COORD {
                return None;
            }
            let mut out = b"\x1b[M".to_vec();
            for value in [cb + 32, x + 32, y + 32] {
                let c = char::from_u32(value)?;
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            Some(out)
        }
        MouseEncoding::Default => {
            let bytes = [cb + 32, x + 32, y + 32]
                .map(|v| u8::try_from(v).ok())
                .into_iter()
                .collect::<Option<Vec<u8>>>()?;
            let mut out = b"\x1b[M".to_vec();
            out.extend_from_slice(&bytes);
            Some(out)
        }
    }
}

/// A wheel movement: positive `y` scrolls up (back into history), positive `x` left.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WheelDelta {
    Lines(f32),
    Pixels(f32),
}

/// Rows scrolled per wheel notch.
pub const WHEEL_ROWS_PER_LINE: f32 = 3.0;

impl WheelDelta {
    fn in_rows(self, cell_height: f32) -> f32 {
        match self {
            Self::Lines(y) => y * WHEEL_ROWS_PER_LINE,
            Self::Pixels(y) if cell_height > 0.0 => y / cell_height,
            Self::Pixels(_) => 0.0,
        }
    }
}

/// Turns wheel deltas into whole rows, carrying fractions (touchpads) between events.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WheelAccumulator {
    rows: f32,
}

impl WheelAccumulator {
    /// Whole rows to scroll for `delta`; `cell_height` is logical pixels per row.
    pub fn rows(&mut self, delta: WheelDelta, cell_height: f32) -> i32 {
        self.accumulate(delta.in_rows(cell_height))
    }

    /// Whole zoom notches for `delta`: [`WHEEL_ROWS_PER_LINE`] rows of movement are one notch.
    pub fn notches(&mut self, delta: WheelDelta, cell_height: f32) -> i32 {
        self.accumulate(delta.in_rows(cell_height) / WHEEL_ROWS_PER_LINE)
    }

    fn accumulate(&mut self, rows: f32) -> i32 {
        if !rows.is_finite() {
            return 0;
        }
        if rows.signum() != self.rows.signum() {
            self.rows = 0.0;
        }
        self.rows += rows;
        let whole = self.rows.trunc();
        self.rows -= whole;
        whole.clamp(-1000.0, 1000.0) as i32
    }
}

/// The most rows one autoscroll tick moves.
pub const AUTOSCROLL_MAX_ROWS: i32 = 10;

/// Time between autoscroll ticks while a selection drag is held past an edge.
pub const AUTOSCROLL_TICK: Duration = Duration::from_millis(50);

/// Rows one autoscroll tick moves for a pointer `distance_px` (logical) past the widget's top
/// (negative) or bottom (positive) edge: one row at the edge plus one per cell of distance,
/// up to `AUTOSCROLL_MAX_ROWS`. The sign follows `distance_px`; positive is toward newer lines.
pub fn autoscroll_rows(distance_px: f32, cell_height: f32) -> i32 {
    if !(distance_px.is_finite() && cell_height.is_finite() && cell_height > 0.0)
        || distance_px == 0.0
    {
        return 0;
    }
    let rows = (1.0 + (distance_px.abs() / cell_height).floor()).min(AUTOSCROLL_MAX_ROWS as f32);
    (rows as i32) * if distance_px < 0.0 { -1 } else { 1 }
}

/// Clicks within this interval on the same cell count as a double or triple click.
pub const MULTI_CLICK: Duration = Duration::from_millis(400);

/// Counts consecutive clicks: 1, 2, 3, then 1 again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClickTracker {
    last: Option<(Instant, usize, usize, u8)>,
}

impl ClickTracker {
    pub fn press(&mut self, now: Instant, row: usize, col: usize) -> u8 {
        let count = match self.last {
            Some((at, r, c, n))
                if (r, c) == (row, col) && now.saturating_duration_since(at) <= MULTI_CLICK =>
            {
                n % 3 + 1
            }
            _ => 1,
        };
        self.last = Some((now, row, col, count));
        count
    }
}

/// Where the grid sits in the widget: physical cell size and padding, the scale factor and
/// the grid size. Converts between pointer positions and cells.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellGeometry {
    pub cell_width: f32,
    pub cell_height: f32,
    pub padding: f32,
    pub scale: f32,
    pub rows: usize,
    pub cols: usize,
}

/// The cell under the pointer: `col` is the cell, `boundary` the nearest cell edge (where a
/// character selection starts or ends).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PointerCell {
    pub row: usize,
    pub col: usize,
    pub boundary: usize,
}

impl CellGeometry {
    /// The cell at `point` (logical, relative to the widget). Outside the grid it is `None`,
    /// or the nearest cell with `clamp` (drags that leave the widget).
    pub fn pointer_cell(&self, point: Point, clamp: bool) -> Option<PointerCell> {
        if self.rows == 0 || self.cols == 0 || self.cell_width <= 0.0 || self.cell_height <= 0.0 {
            return None;
        }
        let fx = (point.x * self.scale - self.padding) / self.cell_width;
        let fy = (point.y * self.scale - self.padding) / self.cell_height;
        if !fx.is_finite() || !fy.is_finite() {
            return None;
        }
        let (rows, cols) = (self.rows as f32, self.cols as f32);
        if !clamp && !(fx >= 0.0 && fy >= 0.0 && fx < cols && fy < rows) {
            return None;
        }
        Some(PointerCell {
            row: fy.floor().clamp(0.0, rows - 1.0) as usize,
            col: fx.floor().clamp(0.0, cols - 1.0) as usize,
            boundary: fx.round().clamp(0.0, cols) as usize,
        })
    }

    /// Logical rectangle (relative to the widget) of `cells` cells starting at (`row`, `col`).
    pub fn cell_rect(&self, row: usize, col: usize, cells: usize) -> Rectangle {
        let scale = if self.scale > 0.0 { self.scale } else { 1.0 };
        Rectangle {
            x: (self.padding + col as f32 * self.cell_width) / scale,
            y: (self.padding + row as f32 * self.cell_height) / scale,
            width: cells.max(1) as f32 * self.cell_width / scale,
            height: self.cell_height / scale,
        }
    }
}

/// How a drag selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SelectMode {
    Cell,
    Word,
    Line,
    /// Rectangular (Alt+drag).
    Block,
}

/// The selection mode for a press with `clicks` consecutive clicks.
pub fn select_mode(clicks: u8, mods: Mods) -> SelectMode {
    match clicks {
        2 => SelectMode::Word,
        3 => SelectMode::Line,
        _ if mods.alt => SelectMode::Block,
        _ => SelectMode::Cell,
    }
}

/// A pointer position in history coordinates: absolute row, cell and nearest cell edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HistoryPoint {
    pub abs: u64,
    pub col: usize,
    pub boundary: usize,
}

/// A selected region: `start` inclusive, `end` exclusive, as (absolute row, column). For a
/// block both rows are inclusive and the columns `start.1..end.1` apply to every row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    pub start: (u64, usize),
    pub end: (u64, usize),
    pub block: bool,
}

/// An active drag: how it selects and where it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gesture {
    pub mode: SelectMode,
    pub origin: HistoryPoint,
}

/// The word delimiters of serial and local shell terminals, whose sessions have no setting for
/// them. `:` is a word character so `host:port` and URLs select whole.
pub const LEGACY_WORD_DELIMITERS: &str = ",\u{2502}`|\"'()[]{}<>";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CharClass {
    Space,
    Delimiter,
    Word,
}

/// The class of the cell at (`abs`, `col`); whitespace is always a space, whatever `delimiters`
/// holds.
fn class_at(
    grid: &Grid,
    sb: &Scrollback,
    (abs, col): (u64, usize),
    delimiters: &str,
) -> Option<CharClass> {
    let row = grid.history_row(sb, abs)?;
    Some(match row.grapheme(col) {
        // The spacer half of a wide character belongs to it.
        None | Some(Grapheme::Cluster(_)) => CharClass::Word,
        Some(Grapheme::Char(c)) if c.is_whitespace() => CharClass::Space,
        Some(Grapheme::Char(c)) if delimiters.contains(c) => CharClass::Delimiter,
        Some(Grapheme::Char(_)) => CharClass::Word,
    })
}

/// The previous cell of the same logical line (crossing soft wraps).
fn prev_cell(grid: &Grid, sb: &Scrollback, (abs, col): (u64, usize)) -> Option<(u64, usize)> {
    if col > 0 {
        return Some((abs, col - 1));
    }
    let prev = grid.history_row(sb, abs.checked_sub(1)?)?;
    (prev.is_wrapped() && prev.width() > 0).then(|| (abs - 1, prev.width() - 1))
}

/// The next cell of the same logical line (crossing soft wraps).
fn next_cell(grid: &Grid, sb: &Scrollback, (abs, col): (u64, usize)) -> Option<(u64, usize)> {
    let row = grid.history_row(sb, abs)?;
    if col + 1 < row.width() {
        return Some((abs, col + 1));
    }
    (row.is_wrapped() && grid.history_row(sb, abs + 1).is_some()).then_some((abs + 1, 0))
}

/// The run of same-class cells around (`abs`, `col`): a word, a run of blanks, or a single
/// delimiter (one of `delimiters`). Words continue across soft-wrapped rows.
pub fn word_span(
    grid: &Grid,
    sb: &Scrollback,
    abs: u64,
    col: usize,
    delimiters: &str,
) -> Option<((u64, usize), (u64, usize))> {
    let at = (abs, col);
    let class = class_at(grid, sb, at, delimiters)?;
    if class == CharClass::Delimiter {
        return Some((at, (abs, col + 1)));
    }
    let mut start = at;
    while let Some(prev) = prev_cell(grid, sb, start) {
        if class_at(grid, sb, prev, delimiters) != Some(class) {
            break;
        }
        start = prev;
    }
    let mut end = at;
    while let Some(next) = next_cell(grid, sb, end) {
        if class_at(grid, sb, next, delimiters) != Some(class) {
            break;
        }
        end = next;
    }
    Some((start, (end.0, end.1 + 1)))
}

/// The whole logical line (all soft-wrapped rows) containing `abs`.
pub fn line_span(grid: &Grid, sb: &Scrollback, abs: u64) -> Option<((u64, usize), (u64, usize))> {
    let mut first = abs;
    while let Some(prev) = first.checked_sub(1).and_then(|a| grid.history_row(sb, a)) {
        if !prev.is_wrapped() {
            break;
        }
        first -= 1;
    }
    let mut last = abs;
    let mut row = grid.history_row(sb, last)?;
    while row.is_wrapped() {
        match grid.history_row(sb, last + 1) {
            Some(next) => {
                last += 1;
                row = next;
            }
            None => break,
        }
    }
    Some(((first, 0), (last, row.width())))
}

/// The region a drag from `origin` to `current` selects in `mode`; `None` for an empty one (a
/// plain click). Words end at whitespace and at `delimiters`.
pub fn span(
    grid: &Grid,
    sb: &Scrollback,
    mode: SelectMode,
    origin: HistoryPoint,
    current: HistoryPoint,
    delimiters: &str,
) -> Option<Span> {
    let ordered = |a: (u64, usize), b: (u64, usize)| if a <= b { (a, b) } else { (b, a) };
    match mode {
        SelectMode::Cell => {
            let (start, end) = ordered(
                (origin.abs, origin.boundary),
                (current.abs, current.boundary),
            );
            (start != end).then_some(Span {
                start,
                end,
                block: false,
            })
        }
        SelectMode::Block => {
            let rows = (origin.abs.min(current.abs), origin.abs.max(current.abs));
            let cols = (
                origin.boundary.min(current.boundary),
                origin.boundary.max(current.boundary),
            );
            (cols.0 != cols.1).then_some(Span {
                start: (rows.0, cols.0),
                end: (rows.1, cols.1),
                block: true,
            })
        }
        SelectMode::Word | SelectMode::Line => {
            let unit = |p: HistoryPoint| match mode {
                SelectMode::Word => word_span(grid, sb, p.abs, p.col, delimiters),
                _ => line_span(grid, sb, p.abs),
            };
            let (a0, a1) = unit(origin)?;
            let (b0, b1) = unit(current).unwrap_or((a0, a1));
            Some(Span {
                start: a0.min(b0),
                end: a1.max(b1),
                block: false,
            })
        }
    }
}

/// Text of a block selection: each row's columns, trailing blanks trimmed, joined with `\n`.
pub fn block_text(grid: &Grid, sb: &Scrollback, span: &Span) -> String {
    let mut out = String::new();
    for abs in span.start.0..=span.end.0 {
        let mut line = String::new();
        if let Some(row) = grid.history_row(sb, abs) {
            row.push_text(span.start.1, span.end.1, &mut line);
        }
        out.push_str(line.trim_end_matches(' '));
        if abs != span.end.0 {
            out.push('\n');
        }
    }
    out
}

/// Link schemes Transitus hands to the system; anything else (`file:`, custom protocol
/// handlers) is refused even after the user confirms.
pub const OPENABLE_SCHEMES: &[&str] = &["http", "https", "mailto"];

/// Longest web host accepted, in characters (the DNS name limit). A longer host could push its
/// real end out of sight in the confirmation.
pub(super) const MAX_LINK_HOST_CHARS: usize = 253;

/// Whether `uri` may be opened: only printable ASCII without quotes, so it passes to the opener
/// as one plain argument, and a [`LinkTarget`] (an allowed scheme, no user name in front of a
/// web host).
pub fn is_openable(uri: &str) -> bool {
    uri.chars().all(|c| c.is_ascii_graphic() && c != '"') && LinkTarget::parse(uri).is_some()
}

/// Where a link leads, read the way a browser reads it: the scheme with, for web links, the
/// host and port, or for `mailto:` the recipients. The confirmation shows it on its own line,
/// so a long or disguised address cannot hide the real destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkTarget<'a> {
    scheme: &'a str,
    /// Web host (an IPv6 address keeps its brackets), or the `mailto:` recipients.
    host: &'a str,
    port: Option<u16>,
}

impl<'a> LinkTarget<'a> {
    /// The target of `uri` when its scheme is one of [`OPENABLE_SCHEMES`]. A web link is
    /// refused when it carries a user name or password before the host (`user@host`, which
    /// lets a long fake host prefix sit in front of the real one), when its host is empty,
    /// longer than [`MAX_LINK_HOST_CHARS`] or has characters a browser would rewrite (such as
    /// percent escapes), or when its port is not a number up to 65535.
    pub fn parse(uri: &'a str) -> Option<Self> {
        let (scheme, rest) = uri.split_once(':')?;
        let scheme = *OPENABLE_SCHEMES
            .iter()
            .find(|s| scheme.eq_ignore_ascii_case(s))?;
        if scheme == "mailto" {
            let recipients = rest.split(['?', '#']).next().unwrap_or_default();
            return (!rest.is_empty()).then_some(Self {
                scheme,
                host: recipients,
                port: None,
            });
        }
        // Browsers skip every slash and backslash after a web scheme and end the host part at
        // the next one, so `https:\\a` and `https:a` both lead to `a`.
        let authority = rest
            .trim_start_matches(['/', '\\'])
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return None;
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (address, port) = bracketed.split_once(']')?;
                let valid = !address.is_empty()
                    && address
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
                (valid.then_some(&authority[..address.len() + 2])?, port)
            }
            None => {
                let (host, port) =
                    authority.split_at(authority.find(':').unwrap_or(authority.len()));
                let valid = !host.is_empty()
                    && host.len() <= MAX_LINK_HOST_CHARS
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
                (valid.then_some(host)?, port)
            }
        };
        let port = match port {
            "" | ":" => None,
            port => {
                let digits = port.strip_prefix(':')?;
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                Some(digits.parse().ok()?)
            }
        };
        Some(Self { scheme, host, port })
    }

    /// `https://host:port` (scheme and host in lower case, as the browser uses them) or
    /// `mailto:recipients`.
    pub fn label(&self) -> String {
        if self.scheme == "mailto" {
            return format!("mailto:{}", self.host);
        }
        let port = self.port.map(|port| format!(":{port}")).unwrap_or_default();
        format!("{}://{}{port}", self.scheme, self.host.to_ascii_lowercase())
    }
}

/// Opens a confirmed link. Tests substitute a recorder.
pub trait LinkOpener: Send {
    fn open(&mut self, uri: &str) -> io::Result<()>;
}

/// Opens links with the desktop's handler, without a shell: `rundll32 url.dll,
/// FileProtocolHandler` on Windows, `open` on macOS, `xdg-open` elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemOpener;

impl LinkOpener for SystemOpener {
    fn open(&mut self, uri: &str) -> io::Result<()> {
        if !is_openable(uri) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "link scheme not allowed",
            ));
        }
        #[cfg(windows)]
        let mut command = {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let mut command =
                Command::new(std::path::Path::new(&root).join("System32\\rundll32.exe"));
            command.arg("url.dll,FileProtocolHandler");
            command
        };
        #[cfg(target_os = "macos")]
        let mut command = Command::new("open");
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = Command::new("xdg-open");
        let mut child = command
            .arg(uri)
            .hide_console()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        // Reap the helper so it does not linger as a zombie.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

/// A pointer event at a visible cell, sent to the terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerInput {
    pub action: MouseAction,
    /// Consecutive clicks of a press.
    pub clicks: u8,
    pub cell: PointerCell,
    pub mods: Mods,
}
