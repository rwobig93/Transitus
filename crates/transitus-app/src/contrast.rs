//! Test-only contrast checks shared by every theme test (plan items 12-55 and 12-54).
//!
//! [`checks`] measures the pairs the UI actually draws (body, secondary, state text; selected
//! row, tab and disabled fills) for one theme; [`assert_floors`] fails, naming every pair that
//! is below its floor. A high-contrast theme reuses both with its own [`Floors`].
//!
//! Ratios are WCAG 2.1 (`iced::Color::relative_contrast`) computed from iced's extended palette
//! plus [`Derived`], not measured from pixels.

use iced::{Color, Theme};

use crate::theme::{Derived, floor};

/// The minimum ratio each kind of pair must reach.
#[derive(Clone, Copy, Debug)]
pub struct Floors {
    pub text: f32,
    pub selection: f32,
    pub tab: f32,
    pub disabled: f32,
}

impl Floors {
    /// The floors the built-in themes are held to (WCAG 2.1 AA).
    pub const BUILT_IN: Self = Self {
        text: floor::TEXT,
        selection: floor::SELECTION,
        tab: floor::TAB,
        // Disabled text is exempt from WCAG but should stay legible.
        disabled: 3.0,
    };
}

/// One measured pair: what it is, its ratio and the lowest ratio it may have.
#[derive(Clone, Debug)]
pub struct Check {
    pub name: &'static str,
    pub ratio: f32,
    pub min: f32,
}

impl Check {
    pub fn passes(&self) -> bool {
        self.ratio >= self.min
    }
}

/// Every pair of `theme`, measured against `floors`.
pub fn checks(theme: &Theme, floors: &Floors) -> Vec<Check> {
    let palette = theme.palette();
    let page = palette.background;
    let on_page = |name, color: Color, min| Check {
        name,
        ratio: color.relative_contrast(page),
        min,
    };
    let selected = Derived::selected_row(theme);
    let (inactive, active) = (
        Derived::tab_fill(theme, false),
        Derived::tab_fill(theme, true),
    );
    // Disabled text is the text color at half alpha over the page; iced blends in gamma space.
    let half = |page: f32, text: f32| (page + text) / 2.0;
    let disabled = Color::from_rgb(
        half(page.r, palette.text.r),
        half(page.g, palette.text.g),
        half(page.b, palette.text.b),
    );
    vec![
        on_page("body text", palette.text, floors.text),
        on_page("primary text", palette.primary, floors.text),
        on_page(
            "secondary text",
            Derived::secondary_text(theme),
            floors.text,
        ),
        on_page("success text", palette.success, floors.text),
        on_page("warning text", palette.warning, floors.text),
        on_page("danger text", palette.danger, floors.text),
        on_page("disabled text", disabled, floors.disabled),
        on_page(
            "focus ring",
            theme.extended_palette().primary.strong.color,
            floors.selection,
        ),
        on_page("selected row fill", selected.color, floors.selection),
        Check {
            name: "text on selected row",
            ratio: selected.text.relative_contrast(selected.color),
            min: floors.selection,
        },
        Check {
            name: "active vs inactive tab fill",
            ratio: active.color.relative_contrast(inactive.color),
            min: floors.tab,
        },
        Check {
            name: "text on active tab",
            ratio: active.text.relative_contrast(active.color),
            min: floors.text,
        },
    ]
}

/// The pairs of `theme` that are below their floor, as `name: ratio < min` lines.
pub fn failures(theme: &Theme, floors: &Floors) -> Vec<String> {
    checks(theme, floors)
        .iter()
        .filter(|check| !check.passes())
        .map(|check| format!("{}: {:.2} < {:.2}", check.name, check.ratio, check.min))
        .collect()
}

/// Panics, naming `label` and every pair below its floor, unless `theme` meets `floors`.
pub fn assert_floors(label: &str, theme: &Theme, floors: &Floors) {
    let failures = failures(theme, floors);
    assert!(
        failures.is_empty(),
        "{label} is below its contrast floors:\n  {}",
        failures.join("\n  ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeCatalog;

    #[test]
    fn built_in_themes_meet_the_contrast_floors() {
        let catalog = ThemeCatalog::builtin();
        assert_eq!(catalog.themes().len(), 2, "dark and light");
        for app_theme in catalog.themes() {
            assert_floors(&app_theme.id, &app_theme.iced(), &Floors::BUILT_IN);
        }
    }

    #[test]
    fn a_pair_below_its_floor_is_reported_by_name() {
        // A palette whose text barely differs from its background cannot meet any floor.
        let palette = iced::theme::Palette {
            background: Color::from_rgb8(0x80, 0x80, 0x80),
            text: Color::from_rgb8(0x88, 0x88, 0x88),
            ..iced::theme::Palette::DARK
        };
        let theme = Theme::custom("flat", palette);

        let failures = failures(&theme, &Floors::BUILT_IN);

        assert!(
            failures.iter().any(|f| f.starts_with("body text")),
            "{failures:?}"
        );
    }

    #[test]
    fn raising_a_floor_fails_a_theme_that_met_the_lower_one() {
        let catalog = ThemeCatalog::builtin();
        let strict = Floors {
            text: 21.0,
            ..Floors::BUILT_IN
        };

        for app_theme in catalog.themes() {
            assert!(!failures(&app_theme.iced(), &strict).is_empty());
        }
    }
}
