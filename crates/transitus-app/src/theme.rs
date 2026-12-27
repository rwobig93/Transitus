//! Theme system: a dark built-in default, a light built-in, two high-contrast built-ins and user
//! theme files.
//!
//! A theme is a small TOML file (`themes/dark.toml` is the reference shape):
//!
//! ```toml
//! id = "dark"          # lowercase ascii letters, digits, `-` and `_`
//! name = "Dark"        # shown in the UI
//!
//! [palette]            # the first six keys are required, `#rrggbb` only
//! background = "#0a0a0b"
//! text = "#e4e4e7"
//! primary = "#4f8cff"
//! success = "#3fb97a"
//! warning = "#e0a030"
//! danger = "#f0616d"
//! inactive = "#3f3f46" # optional: fill of inactive pills; default: the page toward the text
//! running = "#6b46c1"  # optional: fill of running pills; default: primary halfway to danger
//!
//! [terminal]           # optional: the terminal's 16 ANSI colors, black to bright white
//! ansi = ["#000000", ...]   # exactly 16 entries; without it the terminal keeps xterm's
//! ```
//!
//! Unknown keys are rejected so a typo cannot silently fall back to a default color. All four
//! built-ins set the 16 ANSI colors.
//!
//! # Loading and errors
//!
//! [`ThemeCatalog::load`] starts from the four built-ins (embedded at build time from the
//! repository's `themes/` directory) and adds every `*.toml` file in the user themes directory
//! (`<config dir>/themes`). A file that fails to read or validate is never applied and never
//! replaced by a silent fallback: it is recorded in [`ThemeCatalog::errors`] so the settings
//! screen can show it. A user theme whose `id` equals a built-in's replaces that built-in. Any
//! loaded user theme can be selected through `UserSettings::custom_theme`, which names a theme by
//! `id` and wins over `UserSettings::theme` ([`ThemeCatalog::resolve`]).
//!
//! # High contrast
//!
//! `high-contrast-dark` and `high-contrast-light` are selectable choices, and
//! `ThemeChoice::SystemHighContrast` switches to them while the OS high-contrast setting is on
//! (`crate::os_contrast`). A theme whose body text reaches [`floor::HIGH_BODY_RATIO`] on its page
//! is held to the stricter `floor::HIGH_*` levels by [`Derived`], whatever its origin.
//!
//! # Font
//!
//! The bundled monospace font is JetBrains Mono v2.304 (SIL Open Font License 1.1, text in
//! `assets/fonts/OFL.txt`), used as the default UI and terminal font ([`MONO_FONT`]).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use iced::theme::{Mode, Palette, palette};
use iced::{Color, Font};
use serde::{Deserialize, Serialize};
use transitus_core::model::{ColorProfile, Rgb as ProfileRgb, SessionAccent};
use transitus_core::settings::{DEFAULT_UI_FONT_SIZE, ThemeChoice};
use transitus_core::sync::MutexExt;
use transitus_term::osc::Rgb;

use crate::os_contrast::SystemContrast;
use crate::widgets::terminal::TerminalTheme;

/// Id of the built-in dark theme, the default.
pub const DARK_ID: &str = "dark";
/// Id of the built-in light theme.
pub const LIGHT_ID: &str = "light";
/// Id of the built-in high-contrast dark theme.
pub const HIGH_CONTRAST_DARK_ID: &str = "high-contrast-dark";
/// Id of the built-in high-contrast light theme.
pub const HIGH_CONTRAST_LIGHT_ID: &str = "high-contrast-light";

const DARK_TOML: &str = include_str!("../../../themes/dark.toml");
const LIGHT_TOML: &str = include_str!("../../../themes/light.toml");
const HIGH_CONTRAST_DARK_TOML: &str = include_str!("../../../themes/high-contrast-dark.toml");
const HIGH_CONTRAST_LIGHT_TOML: &str = include_str!("../../../themes/high-contrast-light.toml");

/// Number of colors in a theme's `[terminal] ansi` list.
const ANSI_COLORS: usize = 16;

/// The bundled monospace font, used as the default UI and terminal font.
pub const MONO_FONT: Font = Font::with_name("JetBrains Mono");

/// The interface font and size chosen in the typography settings, resolved once at start: iced
/// takes its default font at start and has no call to change it later.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UiTypography {
    pub font: Font,
    /// The factor the interface is drawn at, so text and what is sized with it follow the
    /// chosen size; `1.0` at the size the layout is written for.
    pub scale: f32,
}

impl UiTypography {
    /// The font of family `family` when `installed` says it is, else [`MONO_FONT`]; an empty
    /// family is [`MONO_FONT`] too. Scales by `size` against
    /// [`DEFAULT_UI_FONT_SIZE`].
    pub fn resolve(family: &str, size: f32, installed: impl FnOnce(&str) -> bool) -> Self {
        let family = family.trim();
        let font = if family.is_empty() || !installed(family) {
            MONO_FONT
        } else {
            Font::with_name(FontNames::intern(family))
        };
        Self {
            font,
            scale: size / DEFAULT_UI_FONT_SIZE,
        }
    }
}

/// Family names kept for the life of the process: [`Font::with_name`] takes a `&'static str`.
struct FontNames;

impl FontNames {
    /// The one copy of `name`; a name given again returns the same string.
    fn intern(name: &str) -> &'static str {
        static NAMES: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
        let mut names = NAMES.lock_recover();
        if let Some(known) = names.get(name) {
            return known;
        }
        let kept: &'static str = Box::leak(name.to_owned().into_boxed_str());
        names.insert(kept);
        kept
    }
}

/// Font files handed to iced at startup so [`MONO_FONT`] resolves without a system install.
pub const FONT_FILES: [&[u8]; 2] = [
    include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf"),
    include_bytes!("../assets/fonts/JetBrainsMono-Bold.ttf"),
];

/// Why a theme could not be loaded. Deliberately has no `Display`: the wording shown to the user
/// lives in `strings::theme_error`.
#[derive(Debug)]
pub enum ThemeError {
    Read(std::io::Error),
    Parse(toml::de::Error),
    InvalidColor {
        field: &'static str,
        value: String,
    },
    InvalidId(String),
    EmptyName,
    DuplicateId(String),
    /// `[terminal] ansi` does not list exactly 16 colors.
    AnsiCount(usize),
}

impl From<toml::de::Error> for ThemeError {
    fn from(err: toml::de::Error) -> Self {
        Self::Parse(err)
    }
}

/// A user theme file that was rejected, kept so the UI can surface it.
#[derive(Debug)]
pub struct ThemeLoadError {
    pub path: PathBuf,
    pub error: ThemeError,
}

/// The contents of a theme file as plain text: what the file holds, and what the theme editor
/// edits. Colors stay `#rrggbb` strings until [`Self::validate`] checks them with the same rules
/// the loader applies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeSpec {
    pub id: String,
    pub name: String,
    pub palette: PaletteSpec,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalSpec>,
}

/// The `[terminal]` table of a theme file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalSpec {
    pub ansi: Vec<String>,
}

/// The `[palette]` table of a theme file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteSpec {
    pub background: String,
    pub text: String,
    pub primary: String,
    pub success: String,
    pub warning: String,
    pub danger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<String>,
}

impl PaletteSpec {
    /// The inactive color as `#rrggbb`: the declared one, else the derived default. Blank when
    /// the colors it derives from are not colors.
    pub fn inactive_hex(&self) -> String {
        self.inactive.clone().unwrap_or_else(|| {
            let colors = (
                parse_color("background", &self.background),
                parse_color("text", &self.text),
            );
            match colors {
                (Ok(background), Ok(text)) => hex(Derived::default_inactive(background, text)),
                _ => String::new(),
            }
        })
    }

    /// The running color as `#rrggbb`: the declared one, else the derived default. Blank when
    /// the colors it derives from are not colors.
    pub fn running_hex(&self) -> String {
        self.running.clone().unwrap_or_else(|| {
            let colors = (
                parse_color("primary", &self.primary),
                parse_color("danger", &self.danger),
            );
            match colors {
                (Ok(primary), Ok(danger)) => hex(Derived::default_running(primary, danger)),
                _ => String::new(),
            }
        })
    }
}

fn hex(color: Color) -> String {
    let [r, g, b, _] = color.into_rgba8();
    format!("#{r:02x}{g:02x}{b:02x}")
}

impl ThemeSpec {
    /// The text of the theme file.
    pub fn to_toml(&self) -> String {
        toml::to_string(self).expect("a theme spec of plain strings serializes")
    }

    /// The theme this spec describes, or the reason the loader would reject it.
    pub fn validate(&self) -> Result<AppTheme, ThemeError> {
        AppTheme::parse(&self.to_toml())
    }
}

/// A validated theme, ready to hand to iced.
#[derive(Clone, Debug)]
pub struct AppTheme {
    pub id: String,
    pub name: String,
    /// The user theme file this theme was loaded from; `None` for a built-in.
    pub path: Option<PathBuf>,
    iced: iced::Theme,
    /// The `inactive` and `running` colors as declared, for [`Self::spec`]; the theme itself
    /// carries the derived default when they are absent.
    inactive: Option<Color>,
    running: Option<Color>,
    /// The terminal's ANSI colors when the theme sets them (`[terminal] ansi`).
    ansi: Option<[Rgb; ANSI_COLORS]>,
}

impl AppTheme {
    /// Parses and validates the contents of a theme file.
    pub fn parse(source: &str) -> Result<Self, ThemeError> {
        let file: ThemeSpec = toml::from_str(source)?;
        if !is_valid_id(&file.id) {
            return Err(ThemeError::InvalidId(file.id));
        }
        if file.name.trim().is_empty() {
            return Err(ThemeError::EmptyName);
        }
        let p = &file.palette;
        let palette = Palette {
            background: parse_color("background", &p.background)?,
            text: parse_color("text", &p.text)?,
            primary: parse_color("primary", &p.primary)?,
            success: parse_color("success", &p.success)?,
            warning: parse_color("warning", &p.warning)?,
            danger: parse_color("danger", &p.danger)?,
        };
        let inactive = p
            .inactive
            .as_deref()
            .map(|value| parse_color("inactive", value))
            .transpose()?;
        let running = p
            .running
            .as_deref()
            .map(|value| parse_color("running", value))
            .transpose()?;
        let ansi = file
            .terminal
            .as_ref()
            .map(|terminal| parse_ansi(&terminal.ansi))
            .transpose()?;
        let iced = iced::Theme::custom_with_fn(file.name.clone(), palette, |palette| {
            Self::extended(palette, inactive, running)
        });
        Ok(Self {
            id: file.id,
            name: file.name,
            path: None,
            iced,
            inactive,
            running,
            ansi,
        })
    }

    /// iced's extended palette with `secondary` carrying the pill fills (see [`Derived::inactive`]
    /// and [`Derived::running`]): base is the inactive fill, weak the running fill, strong the
    /// hovered inactive fill.
    fn extended(
        palette: Palette,
        inactive: Option<Color>,
        running: Option<Color>,
    ) -> palette::Extended {
        let inactive =
            inactive.unwrap_or_else(|| Derived::default_inactive(palette.background, palette.text));
        let running =
            running.unwrap_or_else(|| Derived::default_running(palette.primary, palette.danger));
        let text = palette.text;
        palette::Extended {
            secondary: palette::Secondary {
                base: palette::Pair::new(inactive, text),
                weak: palette::Pair::new(running, text),
                strong: palette::Pair::new(Derived::pill_hover(inactive, text), text),
            },
            ..palette::Extended::generate(palette)
        }
    }

    /// The theme as file contents, with every color as lowercase `#rrggbb`.
    pub fn spec(&self) -> ThemeSpec {
        let palette = self.iced.palette();
        ThemeSpec {
            id: self.id.clone(),
            name: self.name.clone(),
            palette: PaletteSpec {
                background: hex(palette.background),
                text: hex(palette.text),
                primary: hex(palette.primary),
                success: hex(palette.success),
                warning: hex(palette.warning),
                danger: hex(palette.danger),
                inactive: self.inactive.map(hex),
                running: self.running.map(hex),
            },
            terminal: self.ansi.map(|ansi| TerminalSpec {
                ansi: ansi
                    .iter()
                    .map(|c| format!("#{:02x}{:02x}{:02x}", c.r, c.g, c.b))
                    .collect(),
            }),
        }
    }

    /// The theme in the form iced renders with.
    pub fn iced(&self) -> iced::Theme {
        self.iced.clone()
    }

    /// The terminal colors of this theme: the palette's background, text and primary, plus the
    /// theme's own ANSI colors when it has any.
    pub fn terminal_theme(&self) -> TerminalTheme {
        TerminalTheme {
            ansi: self.ansi,
            high_contrast: Level::of(&self.iced).high,
            ..TerminalTheme::from_palette(&self.iced.palette())
        }
    }

    /// The 16 ANSI colors the theme sets, if any.
    pub fn ansi(&self) -> Option<&[Rgb; ANSI_COLORS]> {
        self.ansi.as_ref()
    }
}

fn parse_ansi(values: &[String]) -> Result<[Rgb; ANSI_COLORS], ThemeError> {
    if values.len() != ANSI_COLORS {
        return Err(ThemeError::AnsiCount(values.len()));
    }
    let mut ansi = [Rgb::default(); ANSI_COLORS];
    for (slot, value) in ansi.iter_mut().zip(values) {
        let [r, g, b, _] = parse_color("terminal.ansi", value)?.into_rgba8();
        *slot = Rgb::new(r, g, b);
    }
    Ok(ansi)
}

fn is_valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn parse_color(field: &'static str, value: &str) -> Result<Color, ThemeError> {
    let invalid = || ThemeError::InvalidColor {
        field,
        value: value.to_owned(),
    };
    let hex = value.strip_prefix('#').ok_or_else(invalid)?;
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let channel = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| invalid());
    Ok(Color::from_rgb8(channel(0)?, channel(2)?, channel(4)?))
}

/// Contrast floors (WCAG 2.1 ratios) the app holds its derived colors to; `crate::contrast`
/// checks them for every built-in theme.
pub mod floor {
    /// Text that carries meaning: body, secondary, success, warning and danger text.
    pub const TEXT: f32 = 4.5;
    /// Fills that mark state, such as the selected row, against the page.
    pub const SELECTION: f32 = 3.0;
    /// Active against inactive tab fill (the active tab also has a non-color cue).
    pub const TAB: f32 = 1.5;

    /// Body text against the page from which a theme counts as high contrast. The built-in
    /// themes sit near 12 (dark) and 15 (light); black on white is 21.
    pub const HIGH_BODY_RATIO: f32 = 18.0;
    /// [`TEXT`] for a high-contrast theme (WCAG AAA).
    pub const HIGH_TEXT: f32 = 7.0;
    /// [`TAB`] for a high-contrast theme; its active tab is inverted, far above this.
    pub const HIGH_TAB: f32 = 3.0;

    /// A plain 1 px divider against the page. Decorative, so no WCAG floor, but it must show in a
    /// monochrome rendering.
    pub const BORDER: f32 = 1.2;
    /// Disabled text on the disabled surface. WCAG exempts it; it stays legible.
    pub const DISABLED: f32 = 3.0;
}

/// The floors [`Derived`] works to for one theme: the normal ones, or the high-contrast ones for
/// a theme whose body text reaches [`floor::HIGH_BODY_RATIO`] on its page. The selection floor is
/// the same for both: text stays the body color on the selected fill, which caps the fill at
/// about 3:1 against a black or white page while keeping that text above 4.5:1.
#[derive(Clone, Copy)]
struct Level {
    text: f32,
    tab: f32,
    border: f32,
    disabled: f32,
    high: bool,
}

impl Level {
    fn of(theme: &iced::Theme) -> Self {
        let palette = theme.palette();
        if palette.text.relative_contrast(palette.background) >= floor::HIGH_BODY_RATIO {
            Self {
                text: floor::HIGH_TEXT,
                tab: floor::HIGH_TAB,
                border: floor::SELECTION,
                disabled: floor::DISABLED,
                high: true,
            }
        } else {
            Self {
                text: floor::TEXT,
                tab: floor::TAB,
                border: floor::BORDER,
                disabled: floor::DISABLED,
                high: false,
            }
        }
    }
}

/// The glass of a section title bar: two translucent colors that [`Derived::section_title`]
/// scales until `text` reads on them, and the opaque color they are drawn over.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SectionTitle {
    pub under: Color,
    pub start: Color,
    pub end: Color,
    pub text: Color,
}

impl SectionTitle {
    /// The start, the midpoint and the end of the gradient as they appear over `under`.
    pub fn effective(&self) -> [Color; 3] {
        let start = Derived::over(self.start, self.under);
        let end = Derived::over(self.end, self.under);
        [start, Derived::blend(start, end, 0.5), end]
    }

    /// The lowest contrast `text` has on any of [`Self::effective`].
    pub fn weakest_ratio(&self) -> f32 {
        self.effective()
            .iter()
            .map(|color| self.text.relative_contrast(*color))
            .fold(f32::INFINITY, f32::min)
    }
}

/// The state a tab's status mark shows; [`Derived::tab_status`] gives the color of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabStatus {
    Closed,
    Active,
    Changed,
    Waiting,
    Neutral,
}

/// Colors the app derives on top of iced's extended palette where iced's own derivation falls
/// short of [`floor`]. Each search starts at iced's value and moves only as far as needed, so a
/// palette that already clears its floor keeps iced's look.
///
/// iced derives `secondary`, `background.weak/strong` and `primary.weak` from the page color
/// alone, so the six palette colors cannot lift them independently. The theme's own `secondary`
/// is replaced by the pill fills (`base` inactive, `weak` running, `strong` hovered inactive),
/// which [`Self::inactive`] and [`Self::running`] read; iced's stock secondary styles are unused.
pub struct Derived;

impl Derived {
    /// Steps of the search from the start color to its target.
    const STEPS: u8 = 50;
    /// Headroom above a floor so rounding in the renderer cannot dip below it.
    const MARGIN: f32 = 0.05;
    /// How far the page moves toward the body text for the panel, raised, hover and border colors.
    const PANEL_MIX: f32 = 0.04;
    const RAISED_MIX: f32 = 0.08;
    const HOVER_MIX: f32 = 0.14;
    const BORDER_MIX: f32 = 0.16;
    /// How far the page moves toward the body text for the default inactive pill fill.
    const INACTIVE_MIX: f32 = 0.22;
    /// How far primary moves toward danger for the default running pill fill.
    const RUNNING_MIX: f32 = 0.5;
    /// How far a pill fill moves toward the body text while hovered.
    const PILL_HOVER_MIX: f32 = 0.12;
    /// Starting alphas of the section title glass: the text-colored frost at the top and the
    /// accent tint at the bottom.
    const GLASS_FROST: f32 = 0.22;
    const GLASS_TINT: f32 = 0.14;
    /// The same for a high-contrast theme, stronger so the bar reads as a separate band.
    const GLASS_FROST_HIGH: f32 = 0.40;
    const GLASS_TINT_HIGH: f32 = 0.30;

    /// The first color on the line from `start` to `target` that satisfies `ok`, else `target`.
    fn toward(start: Color, target: Color, ok: impl Fn(Color) -> bool) -> Color {
        (0..=Self::STEPS)
            .map(|step| Self::blend(start, target, f32::from(step) / f32::from(Self::STEPS)))
            .find(|&color| ok(color))
            .unwrap_or(target)
    }

    /// Whether the body text reaches [`floor::HIGH_BODY_RATIO`] on the page, which holds the
    /// theme to the stricter `floor::HIGH_*` levels.
    pub fn high_contrast(theme: &iced::Theme) -> bool {
        Level::of(theme).high
    }

    /// The terminal colors of a color profile. Its background, foreground and ANSI colors are the
    /// user's choice and are drawn as they are. The cursor and selection follow the profile too,
    /// unless its foreground falls below [`floor::TEXT`] on its background: then the selection
    /// is black or white, whichever stands out more from the background, and the cursor moves
    /// toward that color until it reaches [`floor::SELECTION`] on the background.
    pub fn profile_terminal_theme(profile: &ColorProfile) -> TerminalTheme {
        let color = |rgb: ProfileRgb| Color::from_rgb8(rgb.r, rgb.g, rgb.b);
        let term = |color: Color| {
            let [r, g, b, _] = color.into_rgba8();
            Rgb::new(r, g, b)
        };
        let background = color(profile.background);
        let foreground = color(profile.foreground);
        let mut cursor = color(profile.cursor);
        let mut selection = foreground;
        if foreground.relative_contrast(background) < floor::TEXT {
            let extreme = if Color::WHITE.relative_contrast(background)
                >= Color::BLACK.relative_contrast(background)
            {
                Color::WHITE
            } else {
                Color::BLACK
            };
            selection = extreme;
            cursor = Self::toward(cursor, extreme, |color| {
                color.relative_contrast(background) >= floor::SELECTION + Self::MARGIN
            });
        }
        let [r, g, b, _] = selection.into_rgba8();
        TerminalTheme {
            background: term(background),
            foreground: term(foreground),
            cursor: term(cursor),
            selection: [r, g, b, TerminalTheme::SELECTION_ALPHA],
            ansi: Some(profile.palette.map(|rgb| term(color(rgb)))),
            high_contrast: false,
        }
    }

    /// Secondary text (hints, notes, column headings): `secondary.base` moved toward the body
    /// text color until it reaches [`floor::TEXT`] ([`floor::HIGH_TEXT`] in a high-contrast
    /// theme) on the page and on the panel, raised and hover fills it is drawn over.
    pub fn secondary_text(theme: &iced::Theme) -> Color {
        let palette = theme.palette();
        let min = Level::of(theme).text + Self::MARGIN;
        let fills = [
            palette.background,
            Self::panel_fill(theme),
            Self::raised_fill(theme),
            Self::hover_fill(theme),
        ];
        Self::toward(
            palette::Secondary::generate(palette.background, palette.text)
                .base
                .color,
            palette.text,
            |color| {
                fills
                    .iter()
                    .all(|fill| color.relative_contrast(*fill) >= min)
            },
        )
    }

    /// The fill of a selected list row: `primary.weak` moved toward `primary` until it reaches
    /// [`floor::SELECTION`] on the page, paired with the body text color.
    pub fn selected_row(theme: &iced::Theme) -> palette::Pair {
        let palette = theme.palette();
        let fill = Self::toward(
            theme.extended_palette().primary.weak.color,
            palette.primary,
            |color| color.relative_contrast(palette.background) >= floor::SELECTION + Self::MARGIN,
        );
        palette::Pair::new(fill, palette.text)
    }

    /// The fill behind selected text: the page moved toward `primary` just until it is
    /// [`floor::SELECTION`] from the page. The text keeps its own color on it, so the fill stays
    /// as close to the page as that floor allows; [`Self::selected_row`] starts from `primary.weak`
    /// and can sit further out.
    pub fn text_selection(theme: &iced::Theme) -> Color {
        let palette = theme.palette();
        Self::toward(palette.background, palette.primary, |color| {
            color.relative_contrast(palette.background) >= floor::SELECTION + Self::MARGIN
        })
    }

    /// The color that marks a session on `accent`'s tabs and tree row: the palette color of the
    /// name, or the custom color, moved toward the body text just until it is [`floor::SELECTION`] from the page, so
    /// it shows on a light, dark or custom page alike.
    pub fn session_accent(theme: &iced::Theme, accent: SessionAccent) -> Color {
        let palette = theme.palette();
        let (r, g, b) = match accent {
            SessionAccent::Red => (0xE5, 0x48, 0x4D),
            SessionAccent::Orange => (0xF7, 0x6B, 0x15),
            SessionAccent::Yellow => (0xE0, 0xB0, 0x00),
            SessionAccent::Green => (0x30, 0xA4, 0x6C),
            SessionAccent::Teal => (0x12, 0xA5, 0x94),
            SessionAccent::Blue => (0x3E, 0x63, 0xDD),
            SessionAccent::Purple => (0x8E, 0x4E, 0xC6),
            SessionAccent::Pink => (0xD6, 0x40, 0x9F),
            SessionAccent::Gray => (0x8B, 0x8D, 0x98),
            SessionAccent::Custom(rgb) => (rgb.r, rgb.g, rgb.b),
        };
        Self::toward(Color::from_rgb8(r, g, b), palette.text, |color| {
            color.relative_contrast(palette.background) >= floor::SELECTION + Self::MARGIN
        })
    }

    /// The color a session's tab bar and tree dot are drawn in. A high-contrast theme draws them
    /// in the body text color instead of the palette: the shape and the color name carry the
    /// meaning there, and no palette color can be held to the higher floors.
    pub fn accent_mark(theme: &iced::Theme, accent: SessionAccent) -> Color {
        if Self::high_contrast(theme) {
            theme.palette().text
        } else {
            Self::session_accent(theme, accent)
        }
    }

    /// The fill of a row or pane that a drag would drop into (`accepted`) or be refused by:
    /// `success.weak` or `danger.weak` moved toward the page until the body text reaches the
    /// text floor on it. iced's weak fills leave the body text near 3:1 in the dark themes.
    pub fn drop_fill(theme: &iced::Theme, accepted: bool) -> Color {
        let palette = theme.palette();
        let extended = theme.extended_palette();
        let weak = if accepted {
            extended.success.weak.color
        } else {
            extended.danger.weak.color
        };
        let min = Level::of(theme).text + Self::MARGIN;
        Self::toward(weak, palette.background, |color| {
            palette.text.relative_contrast(color) >= min
        })
    }

    /// The fill of a danger card, paired with the body text color: the palette danger color moved
    /// toward the raised fill until the body text reaches the text floor on it. The card keeps
    /// as strong a danger tint as that floor allows.
    pub fn danger_card(theme: &iced::Theme) -> palette::Pair {
        let palette = theme.palette();
        let min = Level::of(theme).text + Self::MARGIN;
        let fill = Self::toward(palette.danger, Self::raised_fill(theme), |color| {
            palette.text.relative_contrast(color) >= min
        });
        palette::Pair::new(fill, palette.text)
    }

    /// The outline of a danger card: the palette danger color moved toward the body text, or
    /// failing that toward the page, until it is [`floor::SELECTION`] from the page.
    pub fn danger_border(theme: &iced::Theme) -> Color {
        let page = theme.palette().background;
        Self::clear_of(theme.palette().danger, theme, &[page])
    }

    /// The glass behind a settings section title bar: a frost of the body text color fading to a
    /// faint tint of `primary`, drawn over the raised fill the card sits on. Both alphas start at
    /// [`Self::GLASS_FROST`] and [`Self::GLASS_TINT`] ([`Self::GLASS_FROST_HIGH`] and
    /// [`Self::GLASS_TINT_HIGH`] in a high-contrast theme) and scale down until the body text
    /// reaches the text floor on both ends and their midpoint, so a theme whose text barely
    /// clears the floor ends with a bar close to the plain card fill.
    pub fn section_title(theme: &iced::Theme) -> SectionTitle {
        let palette = theme.palette();
        let level = Level::of(theme);
        let (frost, tint) = if level.high {
            (Self::GLASS_FROST_HIGH, Self::GLASS_TINT_HIGH)
        } else {
            (Self::GLASS_FROST, Self::GLASS_TINT)
        };
        let under = Self::raised_fill(theme);
        let min = level.text + Self::MARGIN;
        let bar = |scale: f32| SectionTitle {
            under,
            start: Color {
                a: frost * scale,
                ..palette.text
            },
            end: Color {
                a: tint * scale,
                ..palette.primary
            },
            text: palette.text,
        };
        (0..Self::STEPS)
            .map(|step| bar(1.0 - f32::from(step) / f32::from(Self::STEPS)))
            .find(|title| title.weakest_ratio() >= min)
            .unwrap_or_else(|| bar(0.0))
    }

    /// The fill of a tab: `background.weak` when inactive, and when active `background.strong`
    /// moved toward `background.strongest`, and on past it toward the text color, until it is
    /// [`floor::TAB`] apart from the inactive fill. In a high-contrast theme the active tab is
    /// inverted instead: the body text color as the fill, the page color as its text.
    pub fn tab_fill(theme: &iced::Theme, active: bool) -> palette::Pair {
        let background = &theme.extended_palette().background;
        if !active {
            return background.weak;
        }
        let level = Level::of(theme);
        if level.high {
            let palette = theme.palette();
            return palette::Pair::new(palette.text, palette.background);
        }
        let inactive = background.weak.color;
        let apart = |color: Color| color.relative_contrast(inactive) >= level.tab + Self::MARGIN;
        let strongest = background.strongest.color;
        let fill = Self::toward(background.strong.color, strongest, apart);
        let fill = if apart(fill) {
            fill
        } else {
            Self::toward(strongest, theme.palette().text, apart)
        };
        palette::Pair::new(fill, background.strong.text)
    }

    /// The fill of an active tab told apart by an accent tint: `background.weak` moved toward
    /// `primary` by the smallest amount that puts it [`floor::TAB`] apart from the inactive fill,
    /// held back so the body text keeps the text floor on it. A high-contrast theme keeps the
    /// inverted [`Self::tab_fill`].
    pub fn tab_tint(theme: &iced::Theme) -> palette::Pair {
        let level = Level::of(theme);
        if level.high {
            return Self::tab_fill(theme, true);
        }
        let palette = theme.palette();
        let weak = theme.extended_palette().background.weak.color;
        let primary = theme.extended_palette().primary.base.color;
        let min = level.text + Self::MARGIN;
        let readable = |color: Color| palette.text.relative_contrast(color) >= min;
        let apart = |color: Color| color.relative_contrast(weak) >= level.tab + Self::MARGIN;
        let mut fill = weak;
        for step in 0..=Self::STEPS {
            let color = Self::blend(weak, primary, f32::from(step) / f32::from(Self::STEPS));
            if !readable(color) {
                break;
            }
            fill = color;
            if apart(color) {
                break;
            }
        }
        palette::Pair::new(fill, palette.text)
    }

    /// The fill of an inactive pill (a drawer tab that is not selected), hovered or not:
    /// `secondary.base` (`secondary.strong` when hovered) moved toward the page until the body
    /// text reaches the text floor on it.
    pub fn inactive(theme: &iced::Theme, hovered: bool) -> palette::Pair {
        let secondary = &theme.extended_palette().secondary;
        Self::pill_fill(
            theme,
            if hovered {
                secondary.strong
            } else {
                secondary.base
            },
        )
    }

    /// The fill of a running pill (work in progress), hovered or not: `secondary.weak` (blended
    /// toward the text when hovered) moved toward the page until the body text reaches the text
    /// floor on it.
    pub fn running(theme: &iced::Theme, hovered: bool) -> palette::Pair {
        let running = theme.extended_palette().secondary.weak;
        let start = if hovered {
            Self::pill_hover(running.color, theme.palette().text)
        } else {
            running.color
        };
        Self::pill_fill(theme, palette::Pair::new(start, running.text))
    }

    fn pill_fill(theme: &iced::Theme, start: palette::Pair) -> palette::Pair {
        let palette = theme.palette();
        let min = Level::of(theme).text + Self::MARGIN;
        let fill = Self::toward(start.color, palette.background, |color| {
            palette.text.relative_contrast(color) >= min
        });
        palette::Pair::new(fill, palette.text)
    }

    /// The default inactive fill: the page moved toward the text.
    fn default_inactive(background: Color, text: Color) -> Color {
        Self::blend(background, text, Self::INACTIVE_MIX)
    }

    /// The default running fill: primary moved toward danger, a hue none of the four status
    /// colors has.
    fn default_running(primary: Color, danger: Color) -> Color {
        Self::blend(primary, danger, Self::RUNNING_MIX)
    }

    fn pill_hover(fill: Color, text: Color) -> Color {
        Self::blend(fill, text, Self::PILL_HOVER_MIX)
    }

    /// `pair` with its fill moved away from its text, toward black or white, until the text
    /// reaches [`floor::TEXT`] plus the margin on it; `pair` itself when it already does. iced
    /// picks the text of a palette pair but not the fill, so a status color's hovered pair can
    /// fall short.
    pub fn readable_pill(pair: palette::Pair) -> palette::Pair {
        let min = floor::TEXT + Self::MARGIN;
        let away = if pair.text.relative_luminance() > pair.color.relative_luminance() {
            Color::BLACK
        } else {
            Color::WHITE
        };
        let fill = Self::toward(pair.color, away, |color| {
            pair.text.relative_contrast(color) >= min
        });
        palette::Pair {
            color: fill,
            text: pair.text,
        }
    }

    /// `from` moved toward `to` by `amount` (0 to 1), mixed in sRGB so a small amount is a small
    /// step on a near-black page (`palette::mix` blends in linear light, which jumps far at the
    /// dark end).
    fn blend(from: Color, to: Color, amount: f32) -> Color {
        let lerp = |a: f32, b: f32| a + (b - a) * amount;
        Color::from_rgb(lerp(from.r, to.r), lerp(from.g, to.g), lerp(from.b, to.b))
    }

    /// `top` drawn over the opaque `under`.
    fn over(top: Color, under: Color) -> Color {
        let mix = |t: f32, u: f32| t * top.a + u * (1.0 - top.a);
        Color::from_rgb(
            mix(top.r, under.r),
            mix(top.g, under.g),
            mix(top.b, under.b),
        )
    }

    /// The page color moved toward the body text by `amount` (0 to 1).
    fn lifted(theme: &iced::Theme, amount: f32) -> Color {
        let palette = theme.palette();
        Self::blend(palette.background, palette.text, amount)
    }

    /// The flat fill of a panel body.
    pub fn panel_fill(theme: &iced::Theme) -> Color {
        Self::lifted(theme, Self::PANEL_MIX)
    }

    /// The fill of a control or card that sits on a panel.
    pub fn raised_fill(theme: &iced::Theme) -> Color {
        Self::lifted(theme, Self::RAISED_MIX)
    }

    /// The fill of a control the pointer is over.
    pub fn hover_fill(theme: &iced::Theme) -> Color {
        Self::lifted(theme, Self::HOVER_MIX)
    }

    /// The 1 px divider and control outline: the page moved toward the body text until it is
    /// [`floor::BORDER`] from the page ([`floor::SELECTION`] in a high-contrast theme).
    pub fn border(theme: &iced::Theme) -> Color {
        let palette = theme.palette();
        let min = Level::of(theme).border + Self::MARGIN;
        Self::toward(
            Self::lifted(theme, Self::BORDER_MIX),
            palette.text,
            |color| color.relative_contrast(palette.background) >= min,
        )
    }

    /// The fill of a disabled control: the panel fill moved halfway to the page.
    pub fn disabled_surface(theme: &iced::Theme) -> Color {
        Self::blend(Self::panel_fill(theme), theme.palette().background, 0.5)
    }

    /// The text of a disabled control: the body text moved toward the page until it is just
    /// above [`floor::DISABLED`] on [`Self::disabled_surface`].
    pub fn disabled_text(theme: &iced::Theme) -> Color {
        let palette = theme.palette();
        let surface = Self::disabled_surface(theme);
        let min = Level::of(theme).disabled + Self::MARGIN;
        Self::toward(palette.background, palette.text, |color| {
            color.relative_contrast(surface) >= min
        })
    }

    /// The color of a tab's status mark: the palette color of `status` (secondary text for
    /// `Neutral`) moved toward the body text, or failing that toward the page, until it is
    /// [`floor::SELECTION`] from both the inactive and the active tab fill.
    pub fn tab_status(theme: &iced::Theme, status: TabStatus) -> Color {
        let palette = theme.palette();
        let base = match status {
            TabStatus::Closed => palette.danger,
            TabStatus::Active => palette.success,
            TabStatus::Changed => palette.primary,
            TabStatus::Waiting => palette.warning,
            TabStatus::Neutral => Self::secondary_text(theme),
        };
        Self::clear_of(
            base,
            theme,
            &[
                Self::tab_fill(theme, false).color,
                Self::tab_fill(theme, true).color,
            ],
        )
    }

    /// The color of the warning mark of a settings section list entry: the palette warning color
    /// moved toward the body text, or failing that toward the page, until it is
    /// [`floor::SELECTION`] from the page, the hover fill and the selected fill it can sit on.
    pub fn nav_warning(theme: &iced::Theme) -> Color {
        Self::clear_of(
            theme.palette().warning,
            theme,
            &[
                theme.palette().background,
                Self::hover_fill(theme),
                Self::tab_fill(theme, true).color,
            ],
        )
    }

    /// The color of the application name's glow while an update is on offer: the palette accent
    /// (like the "changed" tab mark) moved until it is [`floor::SELECTION`] from the bar and
    /// hover fills the name can sit on.
    pub fn update_glow(theme: &iced::Theme) -> Color {
        Self::clear_of(
            theme.palette().primary,
            theme,
            &[Self::panel_fill(theme), Self::hover_fill(theme)],
        )
    }

    /// The text of a link: the palette accent moved toward the body text until it reaches
    /// [`floor::TEXT`] ([`floor::HIGH_TEXT`] in a high-contrast theme) on the page and on the
    /// panel, raised and hover fills it is drawn over.
    pub fn link_text(theme: &iced::Theme) -> Color {
        let palette = theme.palette();
        let min = Level::of(theme).text + Self::MARGIN;
        let fills = [
            palette.background,
            Self::panel_fill(theme),
            Self::raised_fill(theme),
            Self::hover_fill(theme),
        ];
        Self::toward(palette.primary, palette.text, |color| {
            fills
                .iter()
                .all(|fill| color.relative_contrast(*fill) >= min)
        })
    }

    /// `base` moved toward the body text, or failing that toward the page, until it is
    /// [`floor::SELECTION`] from every one of `fills`.
    fn clear_of(base: Color, theme: &iced::Theme, fills: &[Color]) -> Color {
        let palette = theme.palette();
        let min = floor::SELECTION + Self::MARGIN;
        let clear = |color: Color| {
            fills
                .iter()
                .all(|fill| color.relative_contrast(*fill) >= min)
        };
        let lighter = Self::toward(base, palette.text, clear);
        if clear(lighter) {
            lighter
        } else {
            Self::toward(base, palette.background, clear)
        }
    }
}

/// `text::secondary` with the contrast floor applied; use it for every secondary text.
pub fn secondary_text(theme: &iced::Theme) -> iced::widget::text::Style {
    iced::widget::text::Style {
        color: Some(Derived::secondary_text(theme)),
    }
}

/// Every theme available to the app plus the user theme files that were rejected.
#[derive(Debug)]
pub struct ThemeCatalog {
    themes: Vec<AppTheme>,
    pub errors: Vec<ThemeLoadError>,
}

impl ThemeCatalog {
    /// The four built-in themes only.
    pub fn builtin() -> Self {
        let parse = |source| AppTheme::parse(source).expect("built-in theme is valid");
        Self {
            themes: vec![
                parse(DARK_TOML),
                parse(LIGHT_TOML),
                parse(HIGH_CONTRAST_DARK_TOML),
                parse(HIGH_CONTRAST_LIGHT_TOML),
            ],
            errors: Vec::new(),
        }
    }

    /// The built-ins plus every `*.toml` file under `<config_dir>/themes`. A missing directory
    /// is normal (no user themes); every other failure is recorded in [`Self::errors`].
    pub fn load(config_dir: &Path) -> Self {
        let mut catalog = Self::builtin();
        let dir = Self::user_dir(config_dir);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return catalog,
            Err(err) => {
                catalog.errors.push(ThemeLoadError {
                    path: dir,
                    error: ThemeError::Read(err),
                });
                return catalog;
            }
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
            .collect();
        paths.sort();

        let mut seen_user_ids: Vec<String> = Vec::new();
        for path in paths {
            let loaded = fs::read_to_string(&path)
                .map_err(ThemeError::Read)
                .and_then(|source| AppTheme::parse(&source))
                .and_then(|theme| {
                    if seen_user_ids.contains(&theme.id) {
                        Err(ThemeError::DuplicateId(theme.id))
                    } else {
                        Ok(AppTheme {
                            path: Some(path.clone()),
                            ..theme
                        })
                    }
                });
            match loaded {
                Ok(theme) => {
                    seen_user_ids.push(theme.id.clone());
                    catalog.insert(theme);
                }
                Err(error) => {
                    tracing::warn!(path = %path.display(), ?error, "rejected user theme file");
                    catalog.errors.push(ThemeLoadError { path, error });
                }
            }
        }
        catalog
    }

    /// The directory user theme files are read from and written to.
    pub fn user_dir(config_dir: &Path) -> PathBuf {
        config_dir.join(transitus_core::paths::THEMES_DIR_NAME)
    }

    /// Loads the catalog again, picking up theme files written or removed since.
    pub fn reload(&mut self, config_dir: &Path) {
        *self = Self::load(config_dir);
    }

    /// The themes that came from a user file, including those replacing a built-in.
    pub fn custom(&self) -> impl Iterator<Item = &AppTheme> {
        self.themes.iter().filter(|theme| theme.path.is_some())
    }

    /// The (id, name) of each custom theme, in catalog order.
    pub fn custom_names(&self) -> Vec<(String, String)> {
        self.custom()
            .map(|theme| (theme.id.clone(), theme.name.clone()))
            .collect()
    }

    /// The path of each user theme file that failed to load, in catalog order.
    pub fn error_paths(&self) -> Vec<PathBuf> {
        self.errors
            .iter()
            .map(|failure| failure.path.clone())
            .collect()
    }

    /// The theme with this id.
    pub fn get(&self, id: &str) -> Option<&AppTheme> {
        self.themes.iter().find(|theme| theme.id == id)
    }

    /// Adds `theme`, replacing any existing theme with the same id.
    fn insert(&mut self, theme: AppTheme) {
        match self.themes.iter_mut().find(|t| t.id == theme.id) {
            Some(slot) => *slot = theme,
            None => self.themes.push(theme),
        }
    }

    /// Every available theme, built-ins first.
    #[cfg(test)]
    pub fn themes(&self) -> &[AppTheme] {
        &self.themes
    }

    /// The theme to render with: the user theme `custom` names when it is loaded, else the one
    /// for `choice`. `system` is the OS light/dark mode, used by the two system choices (unknown
    /// counts as dark, the default); `contrast` is the OS high-contrast setting, used only by
    /// [`ThemeChoice::SystemHighContrast`].
    pub fn resolve(
        &self,
        choice: ThemeChoice,
        system: Mode,
        contrast: SystemContrast,
        custom: Option<&str>,
    ) -> &AppTheme {
        if let Some(theme) = custom
            .and_then(|id| self.get(id))
            .filter(|theme| theme.path.is_some())
        {
            return theme;
        }
        let by_mode = |mode| {
            if mode == Mode::Light {
                LIGHT_ID
            } else {
                DARK_ID
            }
        };
        let id = match choice {
            ThemeChoice::Dark => DARK_ID,
            ThemeChoice::Light => LIGHT_ID,
            ThemeChoice::HighContrastDark => HIGH_CONTRAST_DARK_ID,
            ThemeChoice::HighContrastLight => HIGH_CONTRAST_LIGHT_ID,
            ThemeChoice::System => by_mode(system),
            ThemeChoice::SystemHighContrast => match contrast {
                SystemContrast::Normal => by_mode(system),
                SystemContrast::HighDark => HIGH_CONTRAST_DARK_ID,
                SystemContrast::HighLight => HIGH_CONTRAST_LIGHT_ID,
                SystemContrast::High if system == Mode::Light => HIGH_CONTRAST_LIGHT_ID,
                SystemContrast::High => HIGH_CONTRAST_DARK_ID,
            },
        };
        self.themes
            .iter()
            .find(|t| t.id == id)
            .unwrap_or(&self.themes[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ui_font_is_the_bundled_one_unless_an_installed_family_is_chosen() {
        let installed = |name: &str| name == "Inter";

        assert_eq!(UiTypography::resolve("", 13.0, installed).font, MONO_FONT);
        assert_eq!(UiTypography::resolve("  ", 13.0, installed).font, MONO_FONT);
        assert_eq!(
            UiTypography::resolve("Not Installed", 13.0, installed).font,
            MONO_FONT
        );
        assert_eq!(
            UiTypography::resolve(" Inter ", 13.0, installed).font,
            Font::with_name("Inter")
        );
    }

    #[test]
    fn the_ui_scale_is_the_size_against_the_size_the_layout_is_written_for() {
        let none = |_: &str| false;

        assert_eq!(
            UiTypography::resolve("", DEFAULT_UI_FONT_SIZE, none).scale,
            1.0
        );
        assert_eq!(
            UiTypography::resolve("", DEFAULT_UI_FONT_SIZE * 1.5, none).scale,
            1.5
        );
    }

    #[test]
    fn a_family_name_is_kept_once() {
        let first = FontNames::intern("Interner Test Family");
        let again = FontNames::intern(&String::from("Interner Test Family"));

        assert!(std::ptr::eq(first, again));
        assert!(!std::ptr::eq(first, FontNames::intern("Another Family")));
    }

    #[test]
    fn the_user_theme_folder_is_the_app_paths_themes_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("portable"), b"").expect("marker");
        let paths =
            transitus_core::paths::AppPaths::resolve_from(dir.path()).expect("portable paths");
        assert_eq!(
            ThemeCatalog::user_dir(paths.config_dir()),
            paths.themes_dir()
        );
    }

    fn theme_toml(id: &str, background: &str) -> String {
        format!(
            "id = \"{id}\"\nname = \"Custom\"\n[palette]\nbackground = \"{background}\"\n\
             text = \"#ffffff\"\nprimary = \"#0000ff\"\nsuccess = \"#00ff00\"\n\
             warning = \"#ffff00\"\ndanger = \"#ff0000\"\n"
        )
    }

    #[test]
    fn builtin_dark_and_light_render_different_colors() {
        let catalog = ThemeCatalog::builtin();

        let dark = catalog.resolve(ThemeChoice::Dark, Mode::None, SystemContrast::Normal, None);
        let light = catalog.resolve(ThemeChoice::Light, Mode::None, SystemContrast::Normal, None);

        assert_eq!(dark.id, DARK_ID);
        assert_eq!(light.id, LIGHT_ID);
        let (dark, light) = (dark.iced().palette(), light.iced().palette());
        assert_ne!(dark.background, light.background);
        assert_ne!(dark.text, light.text);
        // Dark means a dark background with light text; light is the reverse.
        let luma = |c: Color| c.r + c.g + c.b;
        assert!(luma(dark.background) < luma(dark.text));
        assert!(luma(light.background) > luma(light.text));
    }

    #[test]
    fn system_choice_follows_the_os_mode_and_defaults_to_dark() {
        let catalog = ThemeCatalog::builtin();

        assert_eq!(
            catalog
                .resolve(
                    ThemeChoice::System,
                    Mode::Light,
                    SystemContrast::Normal,
                    None
                )
                .id,
            LIGHT_ID
        );
        assert_eq!(
            catalog
                .resolve(
                    ThemeChoice::System,
                    Mode::Dark,
                    SystemContrast::Normal,
                    None
                )
                .id,
            DARK_ID
        );
        assert_eq!(
            catalog
                .resolve(
                    ThemeChoice::System,
                    Mode::None,
                    SystemContrast::Normal,
                    None
                )
                .id,
            DARK_ID
        );
        // An explicit choice ignores the OS mode.
        assert_eq!(
            catalog
                .resolve(ThemeChoice::Dark, Mode::Light, SystemContrast::Normal, None)
                .id,
            DARK_ID
        );
        assert_eq!(
            catalog
                .resolve(ThemeChoice::Light, Mode::Dark, SystemContrast::Normal, None)
                .id,
            LIGHT_ID
        );
    }

    #[test]
    fn the_high_contrast_choices_resolve_to_their_themes_whatever_the_os_says() {
        let catalog = ThemeCatalog::builtin();
        let modes = [Mode::None, Mode::Light, Mode::Dark];
        let contrasts = [
            SystemContrast::Normal,
            SystemContrast::HighDark,
            SystemContrast::HighLight,
            SystemContrast::High,
        ];
        for mode in modes {
            for contrast in contrasts {
                let dark = catalog.resolve(ThemeChoice::HighContrastDark, mode, contrast, None);
                let light = catalog.resolve(ThemeChoice::HighContrastLight, mode, contrast, None);
                assert_eq!(dark.id, HIGH_CONTRAST_DARK_ID);
                assert_eq!(light.id, HIGH_CONTRAST_LIGHT_ID);
                // The plain choices ignore the contrast setting.
                assert_eq!(
                    catalog.resolve(ThemeChoice::Dark, mode, contrast, None).id,
                    DARK_ID
                );
                assert_eq!(
                    catalog.resolve(ThemeChoice::Light, mode, contrast, None).id,
                    LIGHT_ID
                );
                let follows_light_dark = catalog.resolve(ThemeChoice::System, mode, contrast, None);
                assert!(follows_light_dark.id == DARK_ID || follows_light_dark.id == LIGHT_ID);
            }
        }
    }

    #[test]
    fn follow_system_with_high_contrast_switches_only_while_the_os_is_in_high_contrast() {
        let catalog = ThemeCatalog::builtin();
        let choice = ThemeChoice::SystemHighContrast;
        let id = |mode, contrast| catalog.resolve(choice, mode, contrast, None).id.as_str();

        // Off: behaves like `System`.
        assert_eq!(id(Mode::Light, SystemContrast::Normal), LIGHT_ID);
        assert_eq!(id(Mode::Dark, SystemContrast::Normal), DARK_ID);
        assert_eq!(id(Mode::None, SystemContrast::Normal), DARK_ID);
        // On with a known brightness: that flavour, whatever the light/dark mode.
        assert_eq!(
            id(Mode::Light, SystemContrast::HighDark),
            HIGH_CONTRAST_DARK_ID
        );
        assert_eq!(
            id(Mode::Dark, SystemContrast::HighLight),
            HIGH_CONTRAST_LIGHT_ID
        );
        // On with an unknown brightness: the light/dark mode picks, unknown counts as dark.
        assert_eq!(
            id(Mode::Light, SystemContrast::High),
            HIGH_CONTRAST_LIGHT_ID
        );
        assert_eq!(id(Mode::Dark, SystemContrast::High), HIGH_CONTRAST_DARK_ID);
        assert_eq!(id(Mode::None, SystemContrast::High), HIGH_CONTRAST_DARK_ID);
    }

    #[test]
    fn the_high_contrast_files_are_high_contrast_themes_with_their_own_terminal_colors() {
        let catalog = ThemeCatalog::builtin();

        for (choice, dark) in [
            (ThemeChoice::HighContrastDark, true),
            (ThemeChoice::HighContrastLight, false),
        ] {
            let theme = catalog.resolve(choice, Mode::None, SystemContrast::Normal, None);
            let palette = theme.iced().palette();
            let (page, text) = if dark {
                (Color::BLACK, Color::WHITE)
            } else {
                (Color::WHITE, Color::BLACK)
            };
            assert_eq!(palette.background, page, "{}", theme.id);
            assert_eq!(palette.text, text, "{}", theme.id);
            assert!(Level::of(&theme.iced()).high, "{}", theme.id);
            assert_eq!(theme.terminal_theme().ansi.as_ref(), theme.ansi());
            assert!(
                theme.ansi().is_some(),
                "{} has a terminal profile",
                theme.id
            );
        }
        for choice in [ThemeChoice::Dark, ThemeChoice::Light] {
            let theme = catalog.resolve(choice, Mode::None, SystemContrast::Normal, None);
            assert!(!Level::of(&theme.iced()).high, "{}", theme.id);
            assert!(theme.ansi().is_some(), "{} has its own table", theme.id);
            assert_eq!(theme.terminal_theme().ansi.as_ref(), theme.ansi());
            assert!(!theme.terminal_theme().high_contrast, "{}", theme.id);
        }
    }

    #[test]
    fn a_terminal_table_must_list_exactly_sixteen_valid_colors() {
        let with = |colors: &str| {
            format!(
                "{}[terminal]\nansi = [{colors}]\n",
                theme_toml("mine", "#102030")
            )
        };
        let sixteen = vec!["\"#112233\""; 16].join(", ");

        let theme = AppTheme::parse(&with(&sixteen)).expect("sixteen colors");
        assert_eq!(theme.ansi().expect("ansi")[0], Rgb::new(0x11, 0x22, 0x33));
        assert!(
            AppTheme::parse(&theme_toml("mine", "#102030"))
                .expect("no table")
                .ansi()
                .is_none()
        );

        let fifteen = vec!["\"#112233\""; 15].join(", ");
        assert!(matches!(
            AppTheme::parse(&with(&fifteen)),
            Err(ThemeError::AnsiCount(15))
        ));
        let bad = sixteen.replacen("#112233", "teal", 1);
        assert!(matches!(
            AppTheme::parse(&with(&bad)),
            Err(ThemeError::InvalidColor {
                field: "terminal.ansi",
                ..
            })
        ));
        let unknown = format!("{}extra = 1\n", with(&sixteen));
        assert!(matches!(
            AppTheme::parse(&unknown),
            Err(ThemeError::Parse(_))
        ));
    }

    #[test]
    fn parsed_palette_matches_the_file() {
        let theme = AppTheme::parse(&theme_toml("mine", "#102030")).expect("valid theme");

        let palette = theme.iced().palette();
        assert_eq!(palette.background, Color::from_rgb8(0x10, 0x20, 0x30));
        assert_eq!(palette.text, Color::WHITE);
        assert_eq!(palette.primary, Color::from_rgb8(0, 0, 0xff));
        assert_eq!(theme.name, "Custom");
    }

    #[test]
    fn malformed_theme_sources_are_rejected_with_a_reason() {
        let color = |source: &str, field: &str| {
            matches!(
                AppTheme::parse(source),
                Err(ThemeError::InvalidColor { field: f, .. }) if f == field
            )
        };
        assert!(color(&theme_toml("mine", "red"), "background"));
        assert!(color(&theme_toml("mine", "#12345"), "background"));
        assert!(color(&theme_toml("mine", "#12345g"), "background"));
        assert!(color(&theme_toml("mine", "#1234567"), "background"));

        assert!(matches!(
            AppTheme::parse(&theme_toml("Mine!", "#102030")),
            Err(ThemeError::InvalidId(_))
        ));
        assert!(matches!(
            AppTheme::parse(&theme_toml("", "#102030")),
            Err(ThemeError::InvalidId(_))
        ));
        let blank_name = theme_toml("mine", "#102030").replace("name = \"Custom\"", "name = \" \"");
        assert!(matches!(
            AppTheme::parse(&blank_name),
            Err(ThemeError::EmptyName)
        ));

        // Not TOML, a misspelled key (missing `danger`), and an unknown key.
        let misspelled = theme_toml("mine", "#102030").replace("danger", "dangr");
        let unknown_key = format!("{}extra = 1\n", theme_toml("mine", "#102030"));
        for source in [
            "not toml at all = = =",
            misspelled.as_str(),
            unknown_key.as_str(),
        ] {
            assert!(
                matches!(AppTheme::parse(source), Err(ThemeError::Parse(_))),
                "{source}"
            );
        }
    }

    #[test]
    fn missing_user_theme_directory_is_not_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");

        let catalog = ThemeCatalog::load(dir.path());

        assert!(catalog.errors.is_empty());
        assert_eq!(catalog.themes().len(), 4);
    }

    #[test]
    fn malformed_user_theme_is_surfaced_and_never_applied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let themes = dir.path().join(transitus_core::paths::THEMES_DIR_NAME);
        fs::create_dir_all(&themes).expect("mkdir");
        fs::write(themes.join("broken.toml"), "id = \"dark\"\nname = ").expect("write");
        fs::write(themes.join("notes.txt"), "ignored, not a theme file").expect("write");

        let catalog = ThemeCatalog::load(dir.path());

        assert_eq!(catalog.errors.len(), 1);
        assert!(catalog.errors[0].path.ends_with("broken.toml"));
        assert!(matches!(catalog.errors[0].error, ThemeError::Parse(_)));
        // The built-in dark theme this file tried to replace is untouched.
        let builtin = ThemeCatalog::builtin();
        assert_eq!(
            catalog
                .resolve(ThemeChoice::Dark, Mode::None, SystemContrast::Normal, None)
                .iced()
                .palette(),
            builtin
                .resolve(ThemeChoice::Dark, Mode::None, SystemContrast::Normal, None)
                .iced()
                .palette()
        );
    }

    #[test]
    fn user_theme_with_a_builtin_id_replaces_it_and_others_are_added() {
        let dir = tempfile::tempdir().expect("tempdir");
        let themes = dir.path().join(transitus_core::paths::THEMES_DIR_NAME);
        fs::create_dir_all(&themes).expect("mkdir");
        fs::write(themes.join("a.toml"), theme_toml("dark", "#010203")).expect("write");
        fs::write(themes.join("b.toml"), theme_toml("solar", "#040506")).expect("write");
        fs::write(themes.join("c.toml"), theme_toml("solar", "#070809")).expect("write");

        let catalog = ThemeCatalog::load(dir.path());

        let dark = catalog.resolve(ThemeChoice::Dark, Mode::None, SystemContrast::Normal, None);
        assert_eq!(dark.iced().palette().background, Color::from_rgb8(1, 2, 3));
        assert_eq!(
            catalog.themes().len(),
            5,
            "the four built-ins and the first `solar`"
        );
        let solar = catalog
            .themes()
            .iter()
            .find(|t| t.id == "solar")
            .expect("solar");
        assert_eq!(solar.iced().palette().background, Color::from_rgb8(4, 5, 6));
        assert_eq!(catalog.errors.len(), 1);
        assert!(matches!(
            catalog.errors[0].error,
            ThemeError::DuplicateId(_)
        ));
    }

    fn spec(id: &str, ansi: Option<Vec<String>>) -> ThemeSpec {
        ThemeSpec {
            id: id.to_owned(),
            name: "Sunset".to_owned(),
            palette: PaletteSpec {
                background: "#102030".to_owned(),
                text: "#f0e0d0".to_owned(),
                primary: "#ff8800".to_owned(),
                success: "#00cc66".to_owned(),
                warning: "#ffcc00".to_owned(),
                danger: "#ee2244".to_owned(),
                inactive: Some("#405060".to_owned()),
                running: Some("#7040c0".to_owned()),
            },
            terminal: ansi.map(|ansi| TerminalSpec { ansi }),
        }
    }

    fn without_pill_colors(mut spec: ThemeSpec) -> ThemeSpec {
        spec.palette.inactive = None;
        spec.palette.running = None;
        spec
    }

    fn built_in(id: &str) -> iced::Theme {
        ThemeCatalog::builtin()
            .get(id)
            .expect("built-in theme")
            .iced()
    }

    const BUILT_IN_IDS: [&str; 4] = [
        DARK_ID,
        LIGHT_ID,
        HIGH_CONTRAST_DARK_ID,
        HIGH_CONTRAST_LIGHT_ID,
    ];

    #[test]
    fn a_theme_without_pill_colors_loads_and_gets_the_derived_defaults() {
        let original = without_pill_colors(spec("sunset", None));
        let text = original.to_toml();
        assert!(!text.contains("inactive") && !text.contains("running"));

        let parsed = AppTheme::parse(&text).expect("the file loads");

        assert_eq!(parsed.spec(), original, "absent colors stay absent");
        let theme = parsed.iced();
        let palette = theme.palette();
        let secondary = theme.extended_palette().secondary;
        assert_eq!(
            secondary.base.color,
            Derived::default_inactive(palette.background, palette.text)
        );
        assert_eq!(
            secondary.weak.color,
            Derived::default_running(palette.primary, palette.danger)
        );
        let declared = spec("sunset", None).validate().expect("valid").iced();
        assert_eq!(
            declared.extended_palette().secondary.base.color,
            Color::from_rgb8(0x40, 0x50, 0x60)
        );
        assert_eq!(
            declared.extended_palette().secondary.weak.color,
            Color::from_rgb8(0x70, 0x40, 0xc0)
        );
    }

    #[test]
    fn an_invalid_pill_color_is_rejected_by_name() {
        for field in ["inactive", "running"] {
            let mut bad = spec("sunset", None);
            match field {
                "inactive" => bad.palette.inactive = Some("nope".to_owned()),
                _ => bad.palette.running = Some("nope".to_owned()),
            }
            assert!(
                matches!(
                    bad.validate(),
                    Err(ThemeError::InvalidColor { field: f, ref value }) if f == field && value == "nope"
                ),
                "{field}"
            );
        }
        let unknown = format!("{}glow = \"#ffffff\"\n", spec("sunset", None).to_toml());
        assert!(matches!(
            AppTheme::parse(&unknown),
            Err(ThemeError::Parse(_))
        ));
    }

    fn custom_accents() -> [SessionAccent; 4] {
        [(0, 0, 0), (255, 255, 255), (128, 128, 128), (0, 0, 255)]
            .map(|(r, g, b)| SessionAccent::Custom(ProfileRgb { r, g, b }))
    }

    #[test]
    fn every_session_accent_shows_against_the_page_of_every_built_in_theme() {
        for id in BUILT_IN_IDS {
            let theme = built_in(id);
            let page = theme.palette().background;
            for accent in SessionAccent::ALL.into_iter().chain(custom_accents()) {
                let ratio = Derived::session_accent(&theme, accent).relative_contrast(page);
                assert!(ratio >= floor::SELECTION, "{accent:?} on {id}: {ratio:.2}");
            }
        }
    }

    #[test]
    fn a_custom_accent_that_already_shows_is_drawn_as_typed_and_one_that_does_not_is_moved() {
        let theme = built_in(DARK_ID);
        let page = theme.palette().background;
        let black = SessionAccent::Custom(ProfileRgb { r: 0, g: 0, b: 0 });
        assert_ne!(Derived::session_accent(&theme, black), Color::BLACK);
        let white = SessionAccent::Custom(ProfileRgb {
            r: 255,
            g: 255,
            b: 255,
        });
        assert!(Color::WHITE.relative_contrast(page) >= floor::SELECTION);
        assert_eq!(Derived::session_accent(&theme, white), Color::WHITE);
    }

    #[test]
    fn the_session_accents_stay_apart_from_each_other_on_every_built_in_theme() {
        for id in BUILT_IN_IDS {
            let theme = built_in(id);
            let colors: Vec<_> = SessionAccent::ALL
                .iter()
                .map(|&accent| Derived::session_accent(&theme, accent))
                .collect();
            for (n, a) in colors.iter().enumerate() {
                for b in &colors[n + 1..] {
                    assert_ne!(a, b, "{id}");
                }
            }
        }
    }

    #[test]
    fn a_high_contrast_theme_marks_sessions_in_the_body_text_color_and_others_in_the_palette() {
        for id in BUILT_IN_IDS {
            let theme = built_in(id);
            let high = Derived::high_contrast(&theme);
            for accent in SessionAccent::ALL.into_iter().chain(custom_accents()) {
                let mark = Derived::accent_mark(&theme, accent);
                if high {
                    assert_eq!(mark, theme.palette().text, "{accent:?} on {id}");
                } else {
                    assert_eq!(mark, Derived::session_accent(&theme, accent), "{id}");
                }
            }
        }
        assert!(Derived::high_contrast(&built_in(HIGH_CONTRAST_DARK_ID)));
        assert!(!Derived::high_contrast(&built_in(DARK_ID)));
    }

    #[test]
    fn built_in_themes_declare_both_pill_colors_and_the_floor_leaves_them_alone() {
        for id in BUILT_IN_IDS {
            let theme = built_in(id);
            let spec = ThemeCatalog::builtin().get(id).expect("built in").spec();
            let color = |value: Option<String>| {
                parse_color("pill", &value.expect("declared in the theme file")).expect("a color")
            };
            let (inactive, running) = (color(spec.palette.inactive), color(spec.palette.running));

            assert_eq!(Derived::inactive(&theme, false).color, inactive, "{id}");
            assert_eq!(Derived::running(&theme, false).color, running, "{id}");
            assert_ne!(
                Derived::inactive(&theme, true).color,
                Derived::inactive(&theme, false).color,
                "{id}"
            );
            assert_ne!(
                Derived::running(&theme, true).color,
                Derived::running(&theme, false).color,
                "{id}"
            );
        }
    }

    #[test]
    fn the_running_fill_is_none_of_the_accent_or_status_colors() {
        for id in BUILT_IN_IDS {
            let theme = built_in(id);
            let palette = theme.palette();
            let running = Derived::running(&theme, false).color;
            for other in [
                palette.primary,
                palette.success,
                palette.warning,
                palette.danger,
            ] {
                assert_ne!(running, other, "{id}");
            }
        }
    }

    #[test]
    fn secondary_text_and_the_two_pill_fills_do_not_depend_on_each_other() {
        let themed = |inactive: &str, running: &str| {
            let mut spec = spec("sunset", None);
            spec.palette.inactive = Some(inactive.to_owned());
            spec.palette.running = Some(running.to_owned());
            spec.validate().expect("valid").iced()
        };
        let (a, b) = (themed("#ff00ff", "#202020"), themed("#00ff00", "#cccccc"));

        assert_eq!(Derived::secondary_text(&a), Derived::secondary_text(&b));
        let same_running = (themed("#ff00ff", "#123456"), themed("#00ff00", "#123456"));
        assert_eq!(
            Derived::running(&same_running.0, false),
            Derived::running(&same_running.1, false)
        );
        assert_eq!(
            Derived::running(&same_running.0, true),
            Derived::running(&same_running.1, true)
        );
        let same_inactive = (themed("#336699", "#ff00ff"), themed("#336699", "#00ff00"));
        assert_eq!(
            Derived::inactive(&same_inactive.0, false),
            Derived::inactive(&same_inactive.1, false)
        );
        assert_eq!(
            Derived::inactive(&same_inactive.0, true),
            Derived::inactive(&same_inactive.1, true)
        );
    }

    #[test]
    fn a_missing_running_color_is_primary_halfway_to_danger_and_still_meets_the_floor() {
        let mut spec = without_pill_colors(spec("sunset", None));
        // Primary and danger blend to a mid grey; the body text barely reads on it.
        spec.palette.primary = "#808080".to_owned();
        spec.palette.danger = "#808080".to_owned();
        spec.palette.text = "#c0c0c0".to_owned();
        spec.palette.background = "#000000".to_owned();
        let theme = spec.validate().expect("valid").iced();
        let palette = theme.palette();
        let blend = Derived::default_running(palette.primary, palette.danger);

        assert_eq!(theme.extended_palette().secondary.weak.color, blend);
        assert!(palette.text.relative_contrast(blend) < floor::TEXT);
        let moved = Derived::running(&theme, false);
        assert_ne!(moved.color, blend);
        assert!(moved.text.relative_contrast(moved.color) >= floor::TEXT);
    }

    fn sixteen_colors() -> Vec<String> {
        (0..16)
            .map(|i| format!("#{i:02x}{0:02x}ff", 255 - i))
            .collect()
    }

    #[test]
    fn a_theme_spec_round_trips_through_toml_and_the_loader() {
        for original in [
            spec("sunset", None),
            spec("sunset", Some(sixteen_colors())),
            without_pill_colors(spec("sunset", None)),
        ] {
            let text = original.to_toml();
            assert_eq!(text.contains("[terminal]"), original.terminal.is_some());

            let parsed = AppTheme::parse(&text).expect("the file loads");

            assert_eq!(parsed.spec(), original);
            assert_eq!(original.validate().expect("valid").spec(), original);
        }
        for builtin in ThemeCatalog::builtin().themes() {
            let spec = builtin.spec();
            assert_eq!(
                spec.validate().expect("valid").spec(),
                spec,
                "{}",
                builtin.id
            );
        }
    }

    #[test]
    fn a_spec_with_a_bad_color_or_16_ansi_mismatch_is_rejected_with_the_loader_error() {
        let mut bad_color = spec("sunset", None);
        bad_color.palette.primary = "orange".to_owned();
        assert!(matches!(
            bad_color.validate(),
            Err(ThemeError::InvalidColor { field: "primary", ref value }) if value == "orange"
        ));

        let mut few = sixteen_colors();
        few.pop();
        assert!(matches!(
            spec("sunset", Some(few)).validate(),
            Err(ThemeError::AnsiCount(15))
        ));

        let mut bad_ansi = sixteen_colors();
        bad_ansi[3] = "#12".to_owned();
        assert!(matches!(
            spec("sunset", Some(bad_ansi)).validate(),
            Err(ThemeError::InvalidColor {
                field: "terminal.ansi",
                ..
            })
        ));

        assert!(matches!(
            spec("Not An Id", None).validate(),
            Err(ThemeError::InvalidId(_))
        ));
        let mut unnamed = spec("sunset", None);
        unnamed.name = "  ".to_owned();
        assert!(matches!(unnamed.validate(), Err(ThemeError::EmptyName)));
    }

    #[test]
    fn custom_lists_user_files_and_reload_picks_up_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let themes = dir.path().join(transitus_core::paths::THEMES_DIR_NAME);
        fs::create_dir_all(&themes).expect("mkdir");
        fs::write(themes.join("a.toml"), theme_toml("dark", "#010203")).expect("write");
        fs::write(themes.join("b.toml"), theme_toml("solar", "#040506")).expect("write");
        let mut catalog = ThemeCatalog::load(dir.path());

        let ids: Vec<_> = catalog.custom().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["dark", "solar"], "a replaced built-in counts too");
        assert_eq!(
            catalog.get("solar").and_then(|t| t.path.as_deref()),
            Some(themes.join("b.toml").as_path())
        );
        assert!(catalog.get("light").is_some_and(|t| t.path.is_none()));
        assert!(catalog.get("missing").is_none());

        fs::remove_file(themes.join("b.toml")).expect("remove");
        fs::write(themes.join("c.toml"), theme_toml("dusk", "#070809")).expect("write");
        catalog.reload(dir.path());

        let ids: Vec<_> = catalog.custom().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["dark", "dusk"]);
    }

    #[test]
    fn a_loaded_custom_theme_wins_over_the_choice_and_anything_else_falls_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let themes = dir.path().join(transitus_core::paths::THEMES_DIR_NAME);
        fs::create_dir_all(&themes).expect("mkdir");
        fs::write(themes.join("solar.toml"), theme_toml("solar", "#040506")).expect("write");
        let catalog = ThemeCatalog::load(dir.path());
        let id = |choice, custom| {
            catalog
                .resolve(choice, Mode::None, SystemContrast::Normal, custom)
                .id
                .as_str()
        };

        assert_eq!(id(ThemeChoice::Light, Some("solar")), "solar");
        assert_eq!(id(ThemeChoice::Light, None), LIGHT_ID);
        assert_eq!(id(ThemeChoice::Light, Some("gone")), LIGHT_ID);
        assert_eq!(
            id(ThemeChoice::Light, Some("dark")),
            LIGHT_ID,
            "a built-in is not custom"
        );
    }

    fn profile(background: u8, foreground: u8, cursor: u8) -> ColorProfile {
        let grey = |level: u8| ProfileRgb {
            r: level,
            g: level,
            b: level,
        };
        ColorProfile {
            id: transitus_core::model::ColorProfileId::random(),
            name: "test".to_owned(),
            palette: [grey(7); 16],
            background: grey(background),
            foreground: grey(foreground),
            cursor: grey(cursor),
            schema_version: ColorProfile::SCHEMA_VERSION,
        }
    }

    #[test]
    fn a_readable_profile_is_drawn_as_chosen() {
        let theme = Derived::profile_terminal_theme(&profile(10, 240, 30));

        assert_eq!(theme.background, Rgb::new(10, 10, 10));
        assert_eq!(theme.foreground, Rgb::new(240, 240, 240));
        assert_eq!(theme.cursor, Rgb::new(30, 30, 30), "the user's cursor");
        assert_eq!(
            theme.selection,
            [240, 240, 240, TerminalTheme::SELECTION_ALPHA]
        );
        assert_eq!(theme.ansi, Some([Rgb::new(7, 7, 7); 16]));
        assert!(!theme.high_contrast);
    }

    #[test]
    fn a_profile_below_the_text_floor_still_draws_its_text_but_gets_floored_cursor_and_selection() {
        let theme = Derived::profile_terminal_theme(&profile(40, 50, 45));

        assert_eq!(theme.background, Rgb::new(40, 40, 40));
        assert_eq!(theme.foreground, Rgb::new(50, 50, 50), "the user's choice");
        let on_page = |rgb: Rgb| {
            Color::from_rgb8(rgb.r, rgb.g, rgb.b).relative_contrast(Color::from_rgb8(40, 40, 40))
        };
        assert!(on_page(theme.cursor) >= floor::SELECTION);
        assert_eq!(
            theme.selection[..3],
            [255, 255, 255],
            "white stands out from a dark page"
        );
    }

    #[test]
    fn only_a_high_contrast_theme_marks_its_terminal_theme_high_contrast() {
        let catalog = ThemeCatalog::builtin();

        let marked: Vec<_> = catalog
            .themes()
            .iter()
            .filter(|theme| theme.terminal_theme().high_contrast)
            .map(|theme| theme.id.as_str())
            .collect();

        assert_eq!(marked, [HIGH_CONTRAST_DARK_ID, HIGH_CONTRAST_LIGHT_ID]);
    }

    #[test]
    fn bundled_fonts_are_present_and_the_license_ships_with_them() {
        for font in FONT_FILES {
            // TrueType (0x00010000) or OpenType/CFF ("OTTO") magic.
            assert!(font.starts_with(&[0, 1, 0, 0]) || font.starts_with(b"OTTO"));
        }
        let license =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts/OFL.txt"))
                .expect("OFL license text next to the fonts");
        assert!(license.contains("SIL OPEN FONT LICENSE Version 1.1"));
    }

    fn builtin(id: &str) -> iced::Theme {
        ThemeCatalog::builtin()
            .themes()
            .iter()
            .find(|theme| theme.id == id)
            .expect("built-in theme")
            .iced()
    }

    #[test]
    fn the_dark_background_is_neutral_and_near_black() {
        let page = builtin(DARK_ID).palette().background;

        let [r, g, b, _] = page.into_rgba8();
        let spread = r.max(g).max(b) - r.min(g).min(b);

        assert!(spread <= 3, "channel spread {spread} gives the page a tint");
        assert!(page.relative_luminance() < 0.01);
    }

    #[test]
    fn surfaces_step_up_from_the_page_in_every_theme() {
        for theme in ThemeCatalog::builtin().themes() {
            let iced = theme.iced();
            let page = iced.palette().background;
            let steps = [
                page,
                Derived::panel_fill(&iced),
                Derived::raised_fill(&iced),
                Derived::hover_fill(&iced),
            ];
            let distance = |color: Color| color.relative_contrast(page);
            assert!(
                steps
                    .windows(2)
                    .all(|pair| distance(pair[0]) < distance(pair[1])),
                "{}: panel, raised and hover must each be farther from the page than the last",
                theme.id
            );
        }
    }

    #[test]
    fn the_border_shows_against_the_page_and_a_high_contrast_one_shows_more() {
        let ratio = |id: &str| {
            let iced = builtin(id);
            Derived::border(&iced).relative_contrast(iced.palette().background)
        };

        assert!(ratio(DARK_ID) >= floor::BORDER);
        assert!(ratio(LIGHT_ID) >= floor::BORDER);
        assert!(ratio(HIGH_CONTRAST_DARK_ID) >= floor::SELECTION);
        assert!(ratio(HIGH_CONTRAST_LIGHT_ID) >= floor::SELECTION);
    }

    #[test]
    fn disabled_text_is_dimmer_than_body_text_and_still_above_its_floor() {
        for theme in ThemeCatalog::builtin().themes() {
            let iced = theme.iced();
            let surface = Derived::disabled_surface(&iced);
            let disabled = Derived::disabled_text(&iced).relative_contrast(surface);

            assert!(disabled >= floor::DISABLED, "{}", theme.id);
            assert!(
                disabled < iced.palette().text.relative_contrast(surface),
                "{}",
                theme.id
            );
        }
    }

    #[test]
    fn the_nav_warning_mark_clears_the_selection_floor_on_every_fill_it_can_sit_on() {
        for theme in ThemeCatalog::builtin().themes() {
            let iced = theme.iced();
            let mark = Derived::nav_warning(&iced);
            for (what, fill) in [
                ("page", iced.palette().background),
                ("hover", Derived::hover_fill(&iced)),
                ("selected", Derived::tab_fill(&iced, true).color),
            ] {
                let ratio = mark.relative_contrast(fill);
                assert!(
                    ratio >= floor::SELECTION,
                    "{} on {what}: {ratio:.2}",
                    theme.id
                );
            }
        }
    }

    #[test]
    fn link_text_reads_on_the_page_and_every_fill_it_can_sit_on() {
        for theme in ThemeCatalog::builtin().themes() {
            let iced = theme.iced();
            let link = Derived::link_text(&iced);
            let min = Level::of(&iced).text;
            for (what, fill) in [
                ("page", iced.palette().background),
                ("panel", Derived::panel_fill(&iced)),
                ("raised", Derived::raised_fill(&iced)),
                ("hover", Derived::hover_fill(&iced)),
            ] {
                let ratio = link.relative_contrast(fill);
                assert!(ratio >= min, "{} on {what}: {ratio:.2}", theme.id);
            }
        }
    }

    #[test]
    fn the_update_glow_clears_the_selection_floor_on_the_bar_and_hover_fills() {
        for theme in ThemeCatalog::builtin().themes() {
            let iced = theme.iced();
            let glow = Derived::update_glow(&iced);
            for (what, fill) in [
                ("bar", Derived::panel_fill(&iced)),
                ("hover", Derived::hover_fill(&iced)),
            ] {
                let ratio = glow.relative_contrast(fill);
                assert!(
                    ratio >= floor::SELECTION,
                    "{} on {what}: {ratio:.2}",
                    theme.id
                );
            }
        }
    }

    #[test]
    fn each_tab_status_has_its_own_color_in_every_theme() {
        let all = [
            TabStatus::Closed,
            TabStatus::Active,
            TabStatus::Changed,
            TabStatus::Waiting,
            TabStatus::Neutral,
        ];
        for theme in ThemeCatalog::builtin().themes() {
            let iced = theme.iced();
            let colors: Vec<Color> = all
                .iter()
                .map(|&status| Derived::tab_status(&iced, status))
                .collect();
            for (i, a) in colors.iter().enumerate() {
                assert!(
                    colors[i + 1..].iter().all(|b| a != b),
                    "{}: two tab statuses share a color",
                    theme.id
                );
            }
        }
    }

    fn glass_theme(background: Color, text: Color, primary: Color) -> iced::Theme {
        iced::Theme::custom(
            "glass".to_owned(),
            Palette {
                background,
                text,
                primary,
                success: Color::from_rgb8(0, 200, 0),
                warning: Color::from_rgb8(230, 200, 0),
                danger: Color::from_rgb8(220, 0, 0),
            },
        )
    }

    fn assert_glass_readable(title: &SectionTitle, floor: f32, name: &str) {
        for (position, color) in title.effective().iter().enumerate() {
            let ratio = title.text.relative_contrast(*color);
            assert!(
                ratio >= floor + Derived::MARGIN,
                "{name}: text on glass stop {position} is {ratio:.2}"
            );
        }
    }

    #[test]
    fn the_section_title_glass_keeps_the_text_floor_in_every_theme() {
        let synthetic = [
            (
                "light primary",
                Color::BLACK,
                Color::WHITE,
                Color::from_rgb8(250, 250, 200),
            ),
            (
                "dark primary",
                Color::WHITE,
                Color::BLACK,
                Color::from_rgb8(5, 5, 40),
            ),
            (
                "saturated yellow",
                Color::from_rgb8(20, 20, 20),
                Color::WHITE,
                Color::from_rgb8(255, 230, 0),
            ),
        ];
        let catalog = ThemeCatalog::builtin();
        let themes = catalog
            .themes()
            .iter()
            .map(|theme| (theme.id.clone(), theme.iced()))
            .chain(synthetic.map(|(name, page, text, primary)| {
                (name.to_owned(), glass_theme(page, text, primary))
            }));
        for (name, theme) in themes {
            let floor = Level::of(&theme).text;
            assert_glass_readable(&Derived::section_title(&theme), floor, &name);
        }
    }

    #[test]
    fn the_section_title_glass_is_translucent_and_stronger_in_high_contrast() {
        let alpha = |id: &str| {
            let title = Derived::section_title(&builtin(id));
            assert_ne!(title.start, title.end, "{id}");
            for color in [title.start, title.end] {
                assert!(color.a > 0.0 && color.a < 1.0, "{id}: alpha {}", color.a);
            }
            assert_eq!(title.under, Derived::raised_fill(&builtin(id)), "{id}");
            (title.start.a, title.end.a)
        };
        for id in [HIGH_CONTRAST_DARK_ID, HIGH_CONTRAST_LIGHT_ID] {
            let theme = builtin(id);
            assert!(Level::of(&theme).high, "{id}");
            alpha(id);
            assert_glass_readable(&Derived::section_title(&theme), floor::HIGH_TEXT, id);
        }
        const { assert!(Derived::GLASS_FROST_HIGH > Derived::GLASS_FROST) };
        const { assert!(Derived::GLASS_TINT_HIGH > Derived::GLASS_TINT) };
        let (frost, tint) = alpha(DARK_ID);
        assert_eq!((frost, tint), (Derived::GLASS_FROST, Derived::GLASS_TINT));
        alpha(LIGHT_ID);
    }

    #[test]
    fn a_text_color_that_barely_clears_the_floor_gets_a_nearly_flat_section_title() {
        let page = Color::BLACK;
        let theme = (0..=255u8)
            .map(|gray| {
                glass_theme(
                    page,
                    Color::from_rgb8(gray, gray, gray),
                    Color::from_rgb8(79, 140, 255),
                )
            })
            .find(|theme| {
                let text = theme.palette().text;
                text.relative_contrast(Derived::raised_fill(theme)) >= floor::TEXT + Derived::MARGIN
            })
            .expect("a gray that clears the floor");
        let title = Derived::section_title(&theme);

        assert!(
            title.start.a < Derived::GLASS_FROST / 2.0,
            "alpha {}",
            title.start.a
        );
        assert_glass_readable(&title, floor::TEXT, "barely");
    }

    #[test]
    fn toward_steps_in_srgb_so_the_first_steps_off_a_black_page_are_small() {
        let black = Color::BLACK;

        let first = Derived::toward(black, Color::WHITE, |color| color != black);
        let faint = Derived::toward(black, Color::WHITE, |color| {
            color.relative_contrast(black) >= 1.2
        });

        // One step of 1/50 is 0.02 in sRGB; linear-light mixing would land near 0.15.
        assert!((first.r - 0.02).abs() < 1e-4 && first.r == first.g && first.g == first.b);
        assert!(faint.r < 0.12, "faint threshold landed at {}", faint.r);
        assert!(faint.relative_contrast(black) >= 1.2);
    }
}
