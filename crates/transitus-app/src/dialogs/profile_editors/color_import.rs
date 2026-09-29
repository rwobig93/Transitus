//! Importing a color scheme from another terminal's file.
//!
//! # Supported formats
//!
//! The format is recognised from the content, not the file name:
//!
//! - **iTerm2** `.itermcolors` (XML property list): `Ansi 0 Color` to `Ansi 15 Color`,
//!   `Background Color`, `Foreground Color` and, when present, `Cursor Color`. The red, green
//!   and blue components (0 to 1) are used as they are, whatever the file's color space says;
//!   `Alpha Component` is ignored.
//! - **Windows Terminal** JSON: one scheme object, or a `settings.json`-style object whose
//!   `schemes` array is used for its first scheme. `black` to `white`, `brightBlack` to
//!   `brightWhite`, `background`, `foreground` and (optional) `cursorColor`, as `#rgb` or
//!   `#rrggbb`.
//! - **base16** YAML: `base00` to `base0F` (a `scheme:` or `name:` line is used as the name),
//!   in the flat form of the classic base16 repositories or nested under `palette:`. The 16 ANSI
//!   colors follow the base16-shell convention; background is `base00`, foreground and cursor
//!   `base05`.
//!
//! A scheme must define all 16 ANSI colors, the background and the foreground; anything less is
//! refused rather than half applied.
//!
//! # Untrusted input
//!
//! A scheme file comes from the internet. [`read_file`] refuses anything that is not a regular
//! file or is larger than [`MAX_IMPORT_BYTES`] before parsing, the parsers are linear scans (no
//! recursion of their own, `serde_json` limits its own depth), and nothing here panics on any
//! byte sequence: every failure is an [`ImportError`].

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;
use transitus_core::model::Rgb;

/// The largest file [`read_file`] accepts. Real schemes are a few KiB.
pub const MAX_IMPORT_BYTES: u64 = 256 * 1024;
/// The longest scheme name kept.
const MAX_NAME_CHARS: usize = 80;

/// A color scheme read from a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheme {
    pub name: Option<String>,
    pub palette: [Rgb; 16],
    pub background: Rgb,
    pub foreground: Rgb,
    pub cursor: Rgb,
}

/// Which format the content was read as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    ITerm2,
    WindowsTerminal,
    Base16,
}

/// Why a file could not be imported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// The path is not a regular file.
    NotAFile,
    TooLarge,
    /// The file could not be opened or read.
    Unreadable(String),
    NotText,
    /// The content looks like none of the supported formats, or is damaged.
    Unrecognized(Format),
    /// A required color is not in the file.
    Missing(&'static str),
    /// A color value is not valid.
    InvalidColor(&'static str),
}

/// The scheme in the file at `path`.
pub fn read_file(path: &Path) -> Result<Scheme, ImportError> {
    let unreadable = |err: std::io::Error| ImportError::Unreadable(err.kind().to_string());
    // Checked before opening: opening a pipe or device could block, and a directory cannot be
    // opened as a file on every platform.
    if !std::fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(ImportError::NotAFile);
    }
    let file = File::open(path).map_err(unreadable)?;
    let metadata = file.metadata().map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(ImportError::NotAFile);
    }
    if metadata.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    // The length was checked, but the file may grow: read at most one byte more than allowed.
    let mut bytes = Vec::new();
    file.take(MAX_IMPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    parse(&bytes)
}

/// The scheme in `bytes`, in whichever supported format they are.
pub fn parse(bytes: &[u8]) -> Result<Scheme, ImportError> {
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::NotText)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    match text.trim_start().chars().next() {
        Some('<') => parse_iterm2(text),
        Some('{') => parse_windows_terminal(text),
        _ => parse_base16(text),
    }
}

/// `#rrggbb`, `rrggbb` or `#rgb` (each digit doubled).
pub fn parse_hex(text: &str) -> Option<Rgb> {
    let hex = text.trim();
    let hex = hex.strip_prefix('#').unwrap_or(hex);
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let channel = |range: std::ops::Range<usize>| u8::from_str_radix(&hex[range], 16).ok();
    match hex.len() {
        6 => Some(Rgb {
            r: channel(0..2)?,
            g: channel(2..4)?,
            b: channel(4..6)?,
        }),
        3 => {
            let double = |i: usize| channel(i..i + 1).map(|n| n * 17);
            Some(Rgb {
                r: double(0)?,
                g: double(1)?,
                b: double(2)?,
            })
        }
        _ => None,
    }
}

/// `#rrggbb`.
pub fn format_hex(color: Rgb) -> String {
    format!("#{:02x}{:02x}{:02x}", color.r, color.g, color.b)
}

fn clean_name(name: &str) -> Option<String> {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Collects the colors of a scheme while a parser finds them.
#[derive(Default)]
struct Builder {
    name: Option<String>,
    palette: [Option<Rgb>; 16],
    background: Option<Rgb>,
    foreground: Option<Rgb>,
    cursor: Option<Rgb>,
}

impl Builder {
    fn finish(self) -> Result<Scheme, ImportError> {
        let mut palette = [Rgb::default(); 16];
        for (slot, found) in palette.iter_mut().zip(self.palette) {
            *slot = found.ok_or(ImportError::Missing("ansi"))?;
        }
        let background = self.background.ok_or(ImportError::Missing("background"))?;
        let foreground = self.foreground.ok_or(ImportError::Missing("foreground"))?;
        Ok(Scheme {
            name: self.name,
            palette,
            background,
            foreground,
            cursor: self.cursor.unwrap_or(foreground),
        })
    }
}

// --- iTerm2 -----------------------------------------------------------------------------

/// A piece of an XML document that matters to a property list.
enum Piece<'a> {
    Start(&'a str),
    End(&'a str),
    Text(&'a str),
}

/// A forgiving, linear scan of XML: element starts and ends and the text between, skipping
/// declarations, comments, doctypes and self-closed elements.
fn xml_pieces(text: &str) -> impl Iterator<Item = Piece<'_>> {
    let mut rest = text;
    std::iter::from_fn(move || {
        loop {
            if rest.is_empty() {
                return None;
            }
            let Some(after) = rest.strip_prefix('<') else {
                let end = rest.find('<').unwrap_or(rest.len());
                let (chunk, tail) = rest.split_at(end);
                rest = tail;
                if chunk.trim().is_empty() {
                    continue;
                }
                return Some(Piece::Text(chunk.trim()));
            };
            if let Some(tail) = after.strip_prefix("!--") {
                rest = tail.find("-->").map_or("", |i| &tail[i + 3..]);
                continue;
            }
            let Some(close) = after.find('>') else {
                rest = "";
                return None;
            };
            let tag = &after[..close];
            rest = &after[close + 1..];
            if tag.starts_with('?') || tag.starts_with('!') || tag.ends_with('/') {
                continue;
            }
            if let Some(name) = tag.strip_prefix('/') {
                return Some(Piece::End(name.trim()));
            }
            let name = tag.split_whitespace().next().unwrap_or_default();
            return Some(Piece::Start(name));
        }
    })
}

/// What an `Ansi n Color`, `Background Color`, ... key names.
fn iterm_slot(key: &str) -> Option<Slot> {
    match key {
        "Background Color" => Some(Slot::Background),
        "Foreground Color" => Some(Slot::Foreground),
        "Cursor Color" => Some(Slot::Cursor),
        _ => {
            let index = key.strip_prefix("Ansi ")?.strip_suffix(" Color")?;
            let index: usize = index.parse().ok().filter(|n| *n < 16)?;
            Some(Slot::Ansi(index))
        }
    }
}

#[derive(Clone, Copy)]
enum Slot {
    Ansi(usize),
    Background,
    Foreground,
    Cursor,
}

impl Builder {
    fn set(&mut self, slot: Slot, color: Rgb) {
        match slot {
            Slot::Ansi(i) => self.palette[i] = Some(color),
            Slot::Background => self.background = Some(color),
            Slot::Foreground => self.foreground = Some(color),
            Slot::Cursor => self.cursor = Some(color),
        }
    }
}

fn component(text: &str) -> Result<u8, ImportError> {
    let value: f64 = text
        .trim()
        .parse()
        .map_err(|_| ImportError::InvalidColor("component"))?;
    if !value.is_finite() {
        return Err(ImportError::InvalidColor("component"));
    }
    // In range after the clamp, so the cast cannot overflow.
    Ok((value.clamp(0.0, 1.0) * 255.0).round() as u8)
}

fn parse_iterm2(text: &str) -> Result<Scheme, ImportError> {
    let mut builder = Builder::default();
    // 0 outside the plist, 1 in the root dict, 2 in a color's dict, deeper elsewhere.
    let mut depth = 0usize;
    let mut slot: Option<Slot> = None;
    let mut rgb: [Option<u8>; 3] = [None; 3];
    let mut last_key: Option<&str> = None;
    let mut reading_key = false;
    let mut reading_value = false;
    let mut saw_plist = false;
    for piece in xml_pieces(text) {
        match piece {
            Piece::Start("plist") => saw_plist = true,
            Piece::Start("dict") => {
                depth += 1;
                if depth == 2 {
                    rgb = [None; 3];
                }
            }
            Piece::End("dict") => {
                if depth == 2
                    && let Some(slot) = slot.take()
                {
                    if let [Some(r), Some(g), Some(b)] = rgb {
                        builder.set(slot, Rgb { r, g, b });
                    } else {
                        return Err(ImportError::InvalidColor("component"));
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Piece::Start("key") => reading_key = true,
            Piece::End("key") => reading_key = false,
            Piece::Start("real" | "integer") => reading_value = true,
            Piece::End("real" | "integer") => reading_value = false,
            Piece::Text(content) if reading_key => {
                last_key = Some(content);
                if depth == 1 {
                    slot = iterm_slot(content);
                }
            }
            Piece::Text(content) if reading_value && depth == 2 && slot.is_some() => {
                let index = match last_key {
                    Some("Red Component") => Some(0),
                    Some("Green Component") => Some(1),
                    Some("Blue Component") => Some(2),
                    _ => None,
                };
                if let Some(index) = index {
                    rgb[index] = Some(component(content)?);
                }
            }
            _ => {}
        }
    }
    if !saw_plist {
        return Err(ImportError::Unrecognized(Format::ITerm2));
    }
    builder.finish()
}

// --- Windows Terminal -------------------------------------------------------------------

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct WindowsTerminalScheme {
    name: Option<String>,
    background: Option<String>,
    foreground: Option<String>,
    cursor_color: Option<String>,
    black: Option<String>,
    red: Option<String>,
    green: Option<String>,
    yellow: Option<String>,
    blue: Option<String>,
    purple: Option<String>,
    cyan: Option<String>,
    white: Option<String>,
    bright_black: Option<String>,
    bright_red: Option<String>,
    bright_green: Option<String>,
    bright_yellow: Option<String>,
    bright_blue: Option<String>,
    bright_purple: Option<String>,
    bright_cyan: Option<String>,
    bright_white: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WindowsTerminalDocument {
    Settings { schemes: Vec<WindowsTerminalScheme> },
    Scheme(Box<WindowsTerminalScheme>),
}

fn parse_windows_terminal(text: &str) -> Result<Scheme, ImportError> {
    let scheme = match serde_json::from_str::<WindowsTerminalDocument>(text)
        .map_err(|_| ImportError::Unrecognized(Format::WindowsTerminal))?
    {
        WindowsTerminalDocument::Settings { schemes } => schemes
            .into_iter()
            .next()
            .ok_or(ImportError::Unrecognized(Format::WindowsTerminal))?,
        WindowsTerminalDocument::Scheme(scheme) => *scheme,
    };
    let mut builder = Builder {
        name: scheme.name.as_deref().and_then(clean_name),
        ..Builder::default()
    };
    let ansi = [
        scheme.black,
        scheme.red,
        scheme.green,
        scheme.yellow,
        scheme.blue,
        scheme.purple,
        scheme.cyan,
        scheme.white,
        scheme.bright_black,
        scheme.bright_red,
        scheme.bright_green,
        scheme.bright_yellow,
        scheme.bright_blue,
        scheme.bright_purple,
        scheme.bright_cyan,
        scheme.bright_white,
    ];
    let color = |value: &Option<String>, what: &'static str| match value {
        Some(text) => parse_hex(text)
            .map(Some)
            .ok_or(ImportError::InvalidColor(what)),
        None => Ok(None),
    };
    for (i, value) in ansi.iter().enumerate() {
        builder.palette[i] = color(value, "ansi")?;
    }
    builder.background = color(&scheme.background, "background")?;
    builder.foreground = color(&scheme.foreground, "foreground")?;
    builder.cursor = color(&scheme.cursor_color, "cursor")?;
    builder.finish()
}

// --- base16 -----------------------------------------------------------------------------

/// Which `base0X` each ANSI color takes (base16-shell's convention).
const BASE16_ANSI: [usize; 16] = [
    0x00, 0x08, 0x0b, 0x0a, 0x0d, 0x0e, 0x0c, 0x05, 0x03, 0x08, 0x0b, 0x0a, 0x0d, 0x0e, 0x0c, 0x07,
];

fn parse_base16(text: &str) -> Result<Scheme, ImportError> {
    let mut name = None;
    let mut bases: [Option<Rgb>; 16] = [None; 16];
    let mut lines = 0usize;
    for line in text.lines() {
        lines += 1;
        // A scheme file is a few dozen lines; anything much longer is not one.
        if lines > 4096 {
            return Err(ImportError::Unrecognized(Format::Base16));
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if key == "scheme" || key == "name" {
            let unquoted = value.trim_matches(['"', '\'']);
            name = name.or_else(|| clean_name(unquoted));
            continue;
        }
        let Some(index) = key
            .strip_prefix("base")
            .filter(|digits| digits.len() == 2)
            .and_then(|digits| usize::from_str_radix(digits, 16).ok())
            .filter(|n| *n < 16)
        else {
            continue;
        };
        let word = value
            .trim_matches(['"', '\''])
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_matches(['"', '\'']);
        bases[index] = Some(parse_hex(word).ok_or(ImportError::InvalidColor("base"))?);
    }
    if bases.iter().all(Option::is_none) {
        return Err(ImportError::Unrecognized(Format::Base16));
    }
    let base = |n: usize| bases[n].ok_or(ImportError::Missing("base"));
    let mut palette = [Rgb::default(); 16];
    for (slot, n) in palette.iter_mut().zip(BASE16_ANSI) {
        *slot = base(n)?;
    }
    Ok(Scheme {
        name,
        palette,
        background: base(0x00)?,
        foreground: base(0x05)?,
        cursor: base(0x05)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgb(r: u8, g: u8, b: u8) -> Rgb {
        Rgb { r, g, b }
    }

    fn iterm_color(name: &str, r: &str, g: &str, b: &str) -> String {
        format!(
            "<key>{name}</key><dict>\
             <key>Alpha Component</key><real>1</real>\
             <key>Blue Component</key><real>{b}</real>\
             <key>Color Space</key><string>sRGB</string>\
             <key>Green Component</key><real>{g}</real>\
             <key>Red Component</key><real>{r}</real></dict>"
        )
    }

    fn iterm_file(with_cursor: bool) -> String {
        let mut body = String::new();
        for i in 0..16 {
            let level = format!("{}", f64::from(i) / 15.0);
            body.push_str(&iterm_color(&format!("Ansi {i} Color"), &level, "0", "0"));
        }
        body.push_str(&iterm_color("Background Color", "0", "0", "1"));
        body.push_str(&iterm_color("Foreground Color", "1", "1", "1"));
        if with_cursor {
            body.push_str(&iterm_color("Cursor Color", "1", "0.5", "0"));
        }
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"x\">\n\
             <plist version=\"1.0\"><dict>{body}</dict></plist>"
        )
    }

    #[test]
    fn an_itermcolors_file_is_read() {
        let scheme = parse(iterm_file(true).as_bytes()).expect("parse");

        assert_eq!(scheme.palette[0], rgb(0, 0, 0));
        assert_eq!(scheme.palette[15], rgb(255, 0, 0));
        assert_eq!(scheme.background, rgb(0, 0, 255));
        assert_eq!(scheme.foreground, rgb(255, 255, 255));
        assert_eq!(scheme.cursor, rgb(255, 128, 0));
    }

    #[test]
    fn a_missing_cursor_color_falls_back_to_the_foreground() {
        let scheme = parse(iterm_file(false).as_bytes()).expect("parse");

        assert_eq!(scheme.cursor, scheme.foreground);
    }

    #[test]
    fn an_itermcolors_file_without_a_required_color_is_refused() {
        let file = iterm_file(true).replace("Ansi 7 Color", "Ansi 7 Colour");

        assert_eq!(parse(file.as_bytes()), Err(ImportError::Missing("ansi")));
    }

    #[test]
    fn itermcolors_components_out_of_range_or_not_numbers_never_panic() {
        let base = iterm_file(true);
        let huge = base.replace("<real>0.5</real>", "<real>1e999</real>");
        let clamped = base.replace("<real>0.5</real>", "<real>7</real>");
        let nan = base.replace("<real>0.5</real>", "<real>NaN</real>");
        let text = base.replace("<real>0.5</real>", "<real>half</real>");

        assert_eq!(
            parse(huge.as_bytes()),
            Err(ImportError::InvalidColor("component"))
        );
        assert_eq!(parse(clamped.as_bytes()).expect("clamped").cursor.g, 255);
        assert!(parse(nan.as_bytes()).is_err());
        assert!(parse(text.as_bytes()).is_err());
    }

    const WINDOWS_TERMINAL_JSON: &str = r##"{
        "name": "One Half Dark",
        "background": "#282C34", "foreground": "#DCDFE4", "cursorColor": "#FFFFFF",
        "black": "#282C34", "red": "#E06C75", "green": "#98C379", "yellow": "#E5C07B",
        "blue": "#61AFEF", "purple": "#C678DD", "cyan": "#56B6C2", "white": "#DCDFE4",
        "brightBlack": "#000", "brightRed": "#E06C75", "brightGreen": "#98C379",
        "brightYellow": "#E5C07B", "brightBlue": "#61AFEF", "brightPurple": "#C678DD",
        "brightCyan": "#56B6C2", "brightWhite": "#DCDFE4"
    }"##;

    #[test]
    fn a_windows_terminal_scheme_is_read() {
        let scheme = parse(WINDOWS_TERMINAL_JSON.as_bytes()).expect("parse");

        assert_eq!(scheme.name.as_deref(), Some("One Half Dark"));
        assert_eq!(scheme.palette[1], rgb(0xe0, 0x6c, 0x75));
        assert_eq!(scheme.palette[8], rgb(0, 0, 0), "a three digit color");
        assert_eq!(scheme.background, rgb(0x28, 0x2c, 0x34));
        assert_eq!(scheme.cursor, rgb(255, 255, 255));
    }

    #[test]
    fn the_first_scheme_of_a_settings_document_is_used() {
        let document = format!("{{\"schemes\": [{WINDOWS_TERMINAL_JSON}, {{}}]}}");

        let scheme = parse(document.as_bytes()).expect("parse");

        assert_eq!(scheme.name.as_deref(), Some("One Half Dark"));
    }

    #[test]
    fn a_windows_terminal_scheme_with_a_bad_color_or_a_gap_is_refused() {
        let bad = r##"{"background":"blue","foreground":"#fff"}"##;
        assert_eq!(
            parse(bad.as_bytes()),
            Err(ImportError::InvalidColor("background"))
        );
        let gap = r##"{"background":"#000","foreground":"#fff","black":"#000"}"##;
        assert_eq!(parse(gap.as_bytes()), Err(ImportError::Missing("ansi")));
        assert_eq!(
            parse(b"{\"schemes\": []}"),
            Err(ImportError::Unrecognized(Format::WindowsTerminal))
        );
        assert_eq!(
            parse(b"{ not json"),
            Err(ImportError::Unrecognized(Format::WindowsTerminal))
        );
    }

    fn base16_yaml() -> String {
        let mut text = String::from("scheme: \"Eighties\"\nauthor: \"Chris Kempson\"\n");
        for n in 0..16 {
            text.push_str(&format!("base{n:02X}: \"{n:02x}{n:02x}{n:02x}\"\n"));
        }
        text
    }

    #[test]
    fn a_base16_scheme_maps_onto_the_ansi_colors() {
        let scheme = parse(base16_yaml().as_bytes()).expect("parse");

        assert_eq!(scheme.name.as_deref(), Some("Eighties"));
        assert_eq!(scheme.palette[0], rgb(0, 0, 0), "base00");
        assert_eq!(scheme.palette[1], rgb(8, 8, 8), "red is base08");
        assert_eq!(scheme.palette[7], rgb(5, 5, 5), "white is base05");
        assert_eq!(scheme.palette[8], rgb(3, 3, 3), "bright black is base03");
        assert_eq!(scheme.palette[15], rgb(7, 7, 7), "bright white is base07");
        assert_eq!(scheme.background, rgb(0, 0, 0));
        assert_eq!(scheme.foreground, rgb(5, 5, 5));
    }

    #[test]
    fn the_nested_palette_form_of_base16_is_read_too() {
        let mut text = String::from("system: \"base16\"\nname: \"Nested\"\npalette:\n");
        for n in 0..16 {
            text.push_str(&format!(
                "  base{n:02x}: \"#{n:02x}{n:02x}{n:02x}\" # note\n"
            ));
        }

        let scheme = parse(text.as_bytes()).expect("parse");

        assert_eq!(scheme.name.as_deref(), Some("Nested"));
        assert_eq!(scheme.palette[1], rgb(8, 8, 8));
    }

    #[test]
    fn a_base16_file_missing_a_base_or_with_a_bad_value_is_refused() {
        let missing = base16_yaml().replace("base0D", "base9D");
        assert_eq!(parse(missing.as_bytes()), Err(ImportError::Missing("base")));
        let bad = base16_yaml().replace("\"080808\"", "\"zzzzzz\"");
        assert_eq!(
            parse(bad.as_bytes()),
            Err(ImportError::InvalidColor("base"))
        );
        assert_eq!(
            parse(b"just some notes\nnothing here"),
            Err(ImportError::Unrecognized(Format::Base16))
        );
    }

    #[test]
    fn hostile_input_is_refused_without_panicking() {
        let deep_xml = format!("<plist>{}</plist>", "<dict>".repeat(50_000));
        let unclosed = "<plist><dict><key>Ansi 0 Color</key><dict><key>Red Component</key><real>";
        let deep_json = format!(
            "{{\"schemes\": {}{}}}",
            "[".repeat(50_000),
            "]".repeat(50_000)
        );
        let inputs: Vec<Vec<u8>> = vec![
            deep_xml.into_bytes(),
            unclosed.as_bytes().to_vec(),
            deep_json.into_bytes(),
            vec![0xff, 0xfe, 0x00],
            b"<".to_vec(),
            b"<!--".to_vec(),
            b"{".to_vec(),
            b":".to_vec(),
            b"\n".repeat(10_000),
            Vec::new(),
        ];

        for input in inputs {
            assert!(parse(&input).is_err(), "{} bytes", input.len());
        }
    }

    #[test]
    fn input_over_the_limit_is_refused_before_parsing() {
        let big = vec![b' '; usize::try_from(MAX_IMPORT_BYTES).expect("fits") + 1];

        assert_eq!(parse(&big), Err(ImportError::TooLarge));
    }

    #[test]
    fn files_are_read_only_when_regular_and_small() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = dir.path().join("good.itermcolors");
        std::fs::write(&good, iterm_file(true)).expect("write");
        let big = dir.path().join("big.yaml");
        std::fs::write(&big, vec![b'#'; 300 * 1024]).expect("write");

        assert!(read_file(&good).is_ok());
        assert_eq!(read_file(&big), Err(ImportError::TooLarge));
        assert_eq!(read_file(dir.path()), Err(ImportError::NotAFile));
        assert!(matches!(
            read_file(&dir.path().join("missing")),
            Err(ImportError::Unreadable(_))
        ));
    }

    #[test]
    fn hex_colors_parse_and_format() {
        assert_eq!(parse_hex("#1a2B3c"), Some(rgb(0x1a, 0x2b, 0x3c)));
        assert_eq!(parse_hex("1a2b3c"), Some(rgb(0x1a, 0x2b, 0x3c)));
        assert_eq!(parse_hex(" #fa0 "), Some(rgb(0xff, 0xaa, 0)));
        for bad in [
            "",
            "#",
            "#12",
            "#1234",
            "#12345g",
            "red",
            "#1234567",
            "é1é2é3",
        ] {
            assert_eq!(parse_hex(bad), None, "{bad:?}");
        }
        assert_eq!(format_hex(rgb(1, 2, 255)), "#0102ff");
    }
}
