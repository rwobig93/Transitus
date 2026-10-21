//! Which color profile a terminal session uses, read from the data directory when its tab opens
//! and again when it reconnects.
//!
//! The choice comes resolved with the connect (the session's own, else its protocol profile's,
//! else the default color profile, see `spec`); a choice that no longer exists falls back to the
//! default color profile, and without one the terminal keeps following the app theme. A choice
//! of no profile follows the app theme whatever the default is. A profile saved later
//! reaches the tabs opened afterwards and a tab when it reconnects; the profile editors also
//! recolour the open tabs on a save (`Sessions::reapply_color_profiles`).

use std::path::Path;

use transitus_core::model::{ColorProfile, ColorProfileId, ProfileChoice, TerminalSettings};
use transitus_core::profiles::Profiles;
use transitus_core::storage::LoadError;

use crate::theme::Derived;
use crate::widgets::terminal::Terminal;

/// The color profiles stored under a data directory.
pub struct ColorProfiles<'a> {
    data_dir: Option<&'a Path>,
}

impl<'a> ColorProfiles<'a> {
    pub fn new(data_dir: Option<&'a Path>) -> Self {
        Self { data_dir }
    }

    /// The profile `settings` selects, else the default one when it is gone; none when it
    /// selects no profile or none is resolved.
    pub fn for_session(&self, settings: &TerminalSettings) -> Option<ColorProfile> {
        let dir = self.data_dir?;
        let Some(ProfileChoice::Use(chosen)) = settings.color_profile else {
            return None;
        };
        if let Some(profile) = Self::load(dir, chosen) {
            return Some(profile);
        }
        tracing::debug!(
            id = ?chosen,
            "the session's color profile is gone, using the default"
        );
        let default = Profiles::<ColorProfile>::open(dir)
            .ok()?
            .default_id()
            .filter(|id| *id != chosen)?;
        Self::load(dir, default)
    }

    fn load(dir: &Path, id: ColorProfileId) -> Option<ColorProfile> {
        match Profiles::<ColorProfile>::open(dir).ok()?.store.load(id) {
            Ok(profile) => Some(profile),
            Err(LoadError::NotFound(_)) => None,
            Err(err) => {
                tracing::warn!(?id, error = %err, "color profile unreadable");
                None
            }
        }
    }

    /// Gives `terminal` the colors of the profile `settings` selects; with none, the terminal
    /// follows the app theme again.
    pub fn apply(&self, terminal: &mut Terminal, settings: &TerminalSettings) {
        terminal.set_theme_override(
            self.for_session(settings)
                .map(|profile| Derived::profile_terminal_theme(&profile)),
        );
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::Rgb;
    use transitus_term::gate::DenyAll;
    use transitus_term::osc::{ColorSlot, Rgb as TermRgb};
    use transitus_term::reply::NullReply;

    use super::*;
    use crate::theme::{self, ThemeCatalog};
    use crate::widgets::terminal::{TerminalConfig, TerminalTheme};

    fn profile(red: u8, background: u8) -> ColorProfile {
        let mut palette = [Rgb::default(); 16];
        palette[1] = Rgb { r: red, g: 0, b: 0 };
        ColorProfile {
            id: ColorProfileId::random(),
            name: "test".to_owned(),
            palette,
            background: Rgb {
                r: background,
                g: background,
                b: background,
            },
            foreground: Rgb {
                r: 250,
                g: 250,
                b: 250,
            },
            cursor: Rgb { r: 200, g: 0, b: 0 },
            schema_version: ColorProfile::SCHEMA_VERSION,
        }
    }

    fn store(dir: &Path, profile: &ColorProfile) {
        Profiles::<ColorProfile>::open(dir)
            .expect("open")
            .store
            .save(profile)
            .expect("save");
    }

    fn make_default(dir: &Path, id: ColorProfileId) {
        Profiles::<ColorProfile>::open(dir)
            .expect("open")
            .set_default(Some(id))
            .expect("set");
    }

    fn choosing(id: Option<ColorProfileId>) -> TerminalSettings {
        TerminalSettings {
            color_profile: id.map(ProfileChoice::Use),
            ..TerminalSettings::default()
        }
    }

    fn terminal() -> Terminal {
        Terminal::new(
            TerminalConfig::default(),
            Box::new(DenyAll),
            Box::new(NullReply),
        )
    }

    fn color(terminal: &Terminal, slot: ColorSlot) -> TermRgb {
        terminal.parser().palette().get(slot)
    }

    fn applied(dir: &Path, settings: &TerminalSettings) -> Terminal {
        let mut terminal = terminal();
        ColorProfiles::new(Some(dir)).apply(&mut terminal, settings);
        terminal
    }

    #[test]
    fn a_session_profile_sets_the_palette_and_the_drawn_theme() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chosen = profile(77, 20);
        store(dir.path(), &chosen);

        let terminal = applied(dir.path(), &choosing(Some(chosen.id)));

        assert_eq!(
            color(&terminal, ColorSlot::Indexed(1)),
            TermRgb::new(77, 0, 0)
        );
        assert_eq!(
            color(&terminal, ColorSlot::Background),
            TermRgb::new(20, 20, 20)
        );
        let drawn = terminal.effective_theme(TerminalTheme::default());
        assert_eq!(drawn.background, TermRgb::new(20, 20, 20));
        assert_eq!(drawn.ansi.map(|ansi| ansi[1]), Some(TermRgb::new(77, 0, 0)));
    }

    #[test]
    fn no_profile_and_no_default_leave_the_terminal_on_the_app_theme() {
        let dir = tempfile::tempdir().expect("tempdir");
        let untouched = terminal();

        let terminal = applied(dir.path(), &choosing(None));

        for slot in [
            ColorSlot::Indexed(1),
            ColorSlot::Background,
            ColorSlot::Foreground,
            ColorSlot::Cursor,
        ] {
            assert_eq!(color(&terminal, slot), color(&untouched, slot));
        }
        let app = TerminalTheme::default();
        assert_eq!(terminal.effective_theme(app), app);
    }

    #[test]
    fn a_session_that_chose_no_profile_ignores_the_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile(33, 10);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);
        let off = TerminalSettings {
            color_profile: Some(ProfileChoice::Off),
            ..TerminalSettings::default()
        };

        assert_eq!(ColorProfiles::new(Some(dir.path())).for_session(&off), None);
        assert_eq!(
            ColorProfiles::new(Some(dir.path())).for_session(&choosing(None)),
            None,
            "an unresolved choice gets no default here: the resolver supplies it"
        );
    }

    /// The terminal settings of a quick Telnet connect resolved over the profiles in `dir`: a
    /// session that chooses nothing itself.
    fn resolved_with_nothing_chosen(dir: &Path) -> TerminalSettings {
        use crate::panels::session_tree::{QuickConnect, QuickProtocol};
        use crate::session::spec::{ConnectSpec, profiles_in};

        let request = QuickConnect {
            protocol: QuickProtocol::Telnet,
            username: None,
            host: "switch.lan".into(),
            port: 23,
            port_typed: false,
        };
        let profiles = profiles_in(dir);
        let proxy = transitus_core::settings::ProxyMode::System;
        ConnectSpec::quick(&request, &profiles, &proxy)
            .expect("spec")
            .terminal
    }

    #[test]
    fn the_default_profile_applies_when_the_session_chose_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile(33, 10);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);

        let terminal = applied(dir.path(), &resolved_with_nothing_chosen(dir.path()));

        assert_eq!(
            color(&terminal, ColorSlot::Indexed(1)),
            TermRgb::new(33, 0, 0)
        );
    }

    #[test]
    fn a_session_choice_wins_over_the_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (chosen, default) = (profile(77, 20), profile(33, 10));
        store(dir.path(), &chosen);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);

        let terminal = applied(dir.path(), &choosing(Some(chosen.id)));

        assert_eq!(
            color(&terminal, ColorSlot::Indexed(1)),
            TermRgb::new(77, 0, 0)
        );
    }

    #[test]
    fn a_deleted_profile_falls_back_to_the_default_and_then_to_the_app_theme() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gone = choosing(Some(ColorProfileId::random()));
        assert_eq!(
            ColorProfiles::new(Some(dir.path())).for_session(&gone),
            None
        );
        let default = profile(33, 10);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);

        let found = ColorProfiles::new(Some(dir.path())).for_session(&gone);

        assert_eq!(found.map(|p| p.id), Some(default.id));
    }

    #[test]
    fn without_a_data_directory_the_app_theme_is_kept() {
        let mut terminal = terminal();

        ColorProfiles::new(None).apply(&mut terminal, &choosing(Some(ColorProfileId::random())));

        let app = TerminalTheme::default();
        assert_eq!(terminal.effective_theme(app), app);
    }

    #[test]
    fn a_high_contrast_app_theme_ignores_the_profile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chosen = profile(77, 20);
        store(dir.path(), &chosen);
        let terminal = applied(dir.path(), &choosing(Some(chosen.id)));
        let catalog = ThemeCatalog::builtin();
        let find = |id: &str| {
            catalog
                .themes()
                .iter()
                .find(|theme| theme.id == id)
                .expect("built in")
                .terminal_theme()
        };
        let (dark, high) = (find(theme::DARK_ID), find(theme::HIGH_CONTRAST_DARK_ID));
        assert!(high.high_contrast && !dark.high_contrast);

        assert_eq!(terminal.effective_theme(high), high);
        assert_eq!(
            terminal.effective_theme(dark).background,
            TermRgb::new(20, 20, 20),
            "an ordinary theme does not"
        );
    }

    #[test]
    fn host_color_changes_layer_on_the_profile_and_a_reset_restores_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chosen = profile(77, 20);
        store(dir.path(), &chosen);
        let mut terminal = applied(dir.path(), &choosing(Some(chosen.id)));

        terminal.feed(b"\x1b]4;1;rgb:00/ff/00\x07");
        assert_eq!(
            color(&terminal, ColorSlot::Indexed(1)),
            TermRgb::new(0, 255, 0)
        );

        terminal.feed(b"\x1bc");
        assert_eq!(
            color(&terminal, ColorSlot::Indexed(1)),
            TermRgb::new(77, 0, 0),
            "RIS restores the profile, not the app theme"
        );
    }
}
