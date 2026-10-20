//! Guards on the fixed colours of the built-in highlight palette.
//!
//! The roles keep their RGB under every theme, so each one must stay legible on all four
//! shipped terminal backgrounds, and the severity roles must stay apart for a reader with red
//! or green colour blindness. Editing a colour in `transitus_core::profiles::builtin` below a
//! floor, or dropping a style cue, fails here and names the role.
//!
//! Known limit, not tested: a colour profile with a mid-tone background (for example Solarized
//! dark, `#002b36`) lands below 4:1; users duplicate a built-in and recolour it.

use iced::Color;
use transitus_core::model::{Rgb, TextStyle};
use transitus_core::profiles::builtin::Role;

use crate::theme::ThemeCatalog;

/// Foreground-only roles on any terminal background.
const TEXT_FLOOR: f32 = 4.0;
/// Timestamps and debug lines are meant to recede.
const MUTED_FLOOR: f32 = 3.5;
/// The white text of the crit chip on its own red fill.
const CHIP_FLOOR: f32 = 4.5;
/// Two severity colours count as apart at this CIE76 distance.
const APART: f64 = 20.0;

/// Viénot, Brettel and Mollon (1999) dichromacy matrices in linear sRGB, as precomputed by
/// libDaltonLens: https://github.com/DaltonLens/libDaltonLens/blob/master/libDaltonLens.c
/// (background: https://daltonlens.org/understanding-cvd-simulation/). Each row sums to 1, so
/// a grey maps to itself.
const PROTANOPIA: [[f64; 3]; 3] = [
    [0.11238, 0.88762, 0.0],
    [0.11238, 0.88762, 0.0],
    [0.00401, -0.00401, 1.0],
];
const DEUTERANOPIA: [[f64; 3]; 3] = [
    [0.29275, 0.70725, 0.0],
    [0.29275, 0.70725, 0.0],
    [-0.02234, 0.02234, 1.0],
];
const NORMAL: [[f64; 3]; 3] = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];

/// The three ways of seeing the palette that are compared.
const VISIONS: [(&str, [[f64; 3]; 3]); 3] = [
    ("normal", NORMAL),
    ("protanopia", PROTANOPIA),
    ("deuteranopia", DEUTERANOPIA),
];

/// sRGB (D65) to XYZ, linear.
const XYZ_FROM_LINEAR: [[f64; 3]; 3] = [
    [0.4124564, 0.3575761, 0.1804375],
    [0.2126729, 0.7151522, 0.0721750],
    [0.0193339, 0.1191920, 0.9503041],
];
const WHITE: [f64; 3] = [0.95047, 1.0, 1.08883];

/// A colour in CIE L*a*b*, built from sRGB the way a viewer with `vision` would see it.
#[derive(Clone, Copy, Debug)]
struct Lab([f64; 3]);

impl Lab {
    fn of(rgb: Rgb, vision: &[[f64; 3]; 3]) -> Self {
        let linear = [rgb.r, rgb.g, rgb.b].map(|c| {
            let c = f64::from(c) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        });
        let seen = vision.map(|row| row.iter().zip(linear).map(|(m, c)| m * c).sum::<f64>());
        let f = |t: f64| {
            if t > 216.0 / 24389.0 {
                t.cbrt()
            } else {
                (24389.0 / 27.0 * t + 16.0) / 116.0
            }
        };
        let [fx, fy, fz]: [f64; 3] = std::array::from_fn(|i| {
            let xyz: f64 = XYZ_FROM_LINEAR[i]
                .iter()
                .zip(seen)
                .map(|(m, c)| m * c)
                .sum();
            f(xyz / WHITE[i])
        });
        Self([116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)])
    }

    fn distance(self, other: Self) -> f64 {
        self.0
            .iter()
            .zip(other.0)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f64>()
            .sqrt()
    }
}

/// What tells two looks apart.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cue {
    /// CIE76 distance in the named vision.
    Colour(&'static str, f64),
    Style,
    Background,
}

/// How a rule draws its match: what the pair check compares.
#[derive(Clone, Copy, Debug)]
struct Look {
    fg: Rgb,
    bg: Option<Rgb>,
    style: TextStyle,
}

impl Look {
    fn of(role: Role) -> Self {
        Self {
            fg: role.fg(),
            bg: role.bg(),
            style: role.style(),
        }
    }

    /// The first cue that separates the two looks, if any.
    fn cue_against(&self, other: &Self) -> Option<Cue> {
        if let Some(cue) = self.colour_cue(other) {
            return Some(cue);
        }
        if self.style != other.style {
            return Some(Cue::Style);
        }
        (self.bg.is_some() != other.bg.is_some()).then_some(Cue::Background)
    }

    /// The vision with the largest foreground distance, when it reaches [`APART`].
    fn colour_cue(&self, other: &Self) -> Option<Cue> {
        let (name, distance) = self.best_distance(other);
        (distance >= APART).then_some(Cue::Colour(name, distance))
    }

    fn best_distance(&self, other: &Self) -> (&'static str, f64) {
        VISIONS
            .iter()
            .map(|(name, matrix)| {
                (
                    *name,
                    Lab::of(self.fg, matrix).distance(Lab::of(other.fg, matrix)),
                )
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .expect("there are vision models")
    }
}

fn contrast(fg: Rgb, bg: Rgb) -> f32 {
    let color = |c: Rgb| Color::from_rgb8(c.r, c.g, c.b);
    color(fg).relative_contrast(color(bg))
}

/// The terminal background of each shipped theme, with the theme id.
fn backgrounds() -> Vec<(String, Rgb)> {
    ThemeCatalog::builtin()
        .themes()
        .iter()
        .map(|theme| {
            let bg = theme.terminal_theme().background;
            let rgb = Rgb {
                r: bg.r,
                g: bg.g,
                b: bg.b,
            };
            (theme.id.clone(), rgb)
        })
        .collect()
}

fn hex(value: u32) -> Rgb {
    Rgb {
        r: (value >> 16) as u8,
        g: (value >> 8) as u8,
        b: value as u8,
    }
}

const SEVERITY: [Role; 5] = [Role::Crit, Role::Err, Role::Warn, Role::Ok, Role::Sec];

#[test]
fn the_four_terminal_backgrounds_are_the_ones_the_floors_were_chosen_for() {
    let actual: Vec<_> = backgrounds().into_iter().map(|(_, bg)| bg).collect();
    let expected = [0x0a0a0b, 0xfafafa, 0x000000, 0xffffff].map(hex);
    assert_eq!(
        actual, expected,
        "a built-in theme background changed: re-check every role against the new colour \
         (themes/{{dark,light,high-contrast-dark,high-contrast-light}}.toml)"
    );
}

#[test]
fn every_role_keeps_its_contrast_floor_on_every_terminal_background() {
    let mut failures = Vec::new();
    for role in Role::ALL {
        if role == Role::Crit {
            continue;
        }
        let floor = if role == Role::Muted {
            MUTED_FLOOR
        } else {
            TEXT_FLOOR
        };
        for (theme, bg) in backgrounds() {
            let ratio = contrast(role.fg(), bg);
            if ratio < floor {
                failures.push(format!(
                    "{} on the {theme} terminal background: {ratio:.2}:1 is below {floor}:1",
                    role.name()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_crit_chip_reads_on_its_own_fill() {
    let bg = Role::Crit.bg().expect("crit has a fill");
    let ratio = contrast(Role::Crit.fg(), bg);
    assert!(
        ratio >= CHIP_FLOOR,
        "crit chip text on its fill: {ratio:.2}:1 is below {CHIP_FLOOR}:1"
    );
}

#[test]
fn every_pair_of_severity_roles_keeps_a_cue() {
    let mut failures = Vec::new();
    for (i, a) in SEVERITY.iter().enumerate() {
        for b in &SEVERITY[i + 1..] {
            if Look::of(*a).cue_against(&Look::of(*b)).is_none() {
                failures.push(format!(
                    "{} and {} have no cue: colours within {APART} in every vision, same \
                     style, same background presence",
                    a.name(),
                    b.name()
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn err_and_sec_share_style_and_fill_so_their_colours_must_be_apart() {
    let (err, sec) = (Look::of(Role::Err), Look::of(Role::Sec));
    assert_eq!(
        err.style, sec.style,
        "err and sec were meant to share a style"
    );
    assert_eq!(err.bg.is_some(), sec.bg.is_some());
    let (vision, distance) = err.best_distance(&sec);
    assert!(
        matches!(err.colour_cue(&sec), Some(Cue::Colour(..))),
        "err and sec share style and fill, but their colours are only {distance:.1} apart \
         at best (under {vision}), below {APART}"
    );
}

#[test]
fn a_grey_maps_to_itself_in_every_vision() {
    for (name, matrix) in VISIONS {
        for value in [0x00_u32, 0x40, 0x80, 0xc0, 0xff] {
            let grey = hex(value * 0x01_01_01);
            let distance = Lab::of(grey, &NORMAL).distance(Lab::of(grey, &matrix));
            assert!(
                distance < 0.1,
                "{name}: grey {value:#x} moved by {distance}"
            );
        }
    }
}

#[test]
fn lab_matches_known_reference_values() {
    let Lab([l, a, b]) = Lab::of(hex(0xffffff), &NORMAL);
    assert!(
        (l - 100.0).abs() < 0.05 && a.abs() < 0.05 && b.abs() < 0.05,
        "{l} {a} {b}"
    );
    let Lab([l, ..]) = Lab::of(hex(0x000000), &NORMAL);
    assert!(l.abs() < 0.001);
    let Lab([l, a, b]) = Lab::of(hex(0xff0000), &NORMAL);
    assert!((l - 53.24).abs() < 0.1, "{l}");
    assert!((a - 80.09).abs() < 0.2, "{a}");
    assert!((b - 67.20).abs() < 0.2, "{b}");
}

#[test]
fn a_weak_colour_fails_the_floor() {
    let ratio = contrast(hex(0x808080), hex(0xfafafa));
    assert!(ratio < TEXT_FLOOR, "{ratio}");
    let ratio = contrast(hex(0x808080), hex(0x0a0a0b));
    assert!(ratio >= TEXT_FLOOR, "{ratio}");
}

#[test]
fn near_identical_looks_with_the_same_style_fail_the_pair_check() {
    let a = Look {
        fg: hex(0xdc3d43),
        bg: None,
        style: TextStyle::BOLD,
    };
    let b = Look {
        fg: hex(0xde3f45),
        ..a
    };
    assert_eq!(a.cue_against(&b), None);
    let styled = Look {
        style: TextStyle::UNDERLINE,
        ..b
    };
    assert_eq!(a.cue_against(&styled), Some(Cue::Style));
    let filled = Look {
        bg: Some(hex(0xb3261e)),
        ..b
    };
    assert_eq!(a.cue_against(&filled), Some(Cue::Background));
}
