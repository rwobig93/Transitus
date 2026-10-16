//! Which highlight profile a terminal session uses, read from the data directory when its tab
//! opens and again when it reconnects.
//!
//! A session's own choice wins; a choice that no longer exists falls back to the default
//! highlight profile, and with neither the terminal highlights nothing. A profile saved later
//! reaches the tabs opened afterwards and a tab when it reconnects, not a connected one. Rules
//! that do not compile are left out (and logged by position, never by pattern) and the others
//! still apply.

use std::path::Path;
use std::sync::Arc;

use transitus_core::model::{HighlightProfile, TerminalSettings};
use transitus_core::profiles::Profiles;
use transitus_core::storage::LoadError;

use crate::widgets::terminal::Terminal;
use crate::widgets::terminal::rules::{CompiledRules, ProfileFailure};

/// The highlight profiles stored under a data directory.
pub struct HighlightProfiles<'a> {
    data_dir: Option<&'a Path>,
}

impl<'a> HighlightProfiles<'a> {
    pub fn new(data_dir: Option<&'a Path>) -> Self {
        Self { data_dir }
    }

    /// The profile `settings` selects, else the default one, else none.
    pub fn for_session(&self, settings: &TerminalSettings) -> Option<HighlightProfile> {
        let profiles = Profiles::<HighlightProfile>::open(self.data_dir?).ok()?;
        if let Some(id) = settings.highlight_profile {
            match profiles.store.load(id) {
                Ok(profile) => return Some(profile),
                Err(LoadError::NotFound(_)) => tracing::debug!(
                    ?id,
                    "the session's highlight profile is gone, using the default"
                ),
                Err(err) => tracing::warn!(?id, error = %err, "highlight profile unreadable"),
            }
        }
        let default = profiles
            .default_id()
            .filter(|id| Some(*id) != settings.highlight_profile)?;
        profiles.store.load(default).ok()
    }

    /// Gives `terminal` the highlight rules of the profile `settings` selects; with none, the
    /// terminal highlights nothing.
    pub fn apply(&self, terminal: &mut Terminal, settings: &TerminalSettings) {
        let rules = self
            .for_session(settings)
            .map(|profile| CompiledRules::new(&profile.name, &profile.rules));
        if let Some(rules) = &rules {
            match &rules.failure {
                Some(ProfileFailure::TooManyRules { count }) => {
                    tracing::warn!(count, "highlight profile has too many rules, not applied");
                }
                Some(ProfileFailure::Engine(_)) => {
                    tracing::warn!("highlight profile is too large for the engine, not applied");
                }
                None => {}
            }
            let skipped: Vec<usize> = rules.skipped().into_iter().map(|at| at + 1).collect();
            if !skipped.is_empty() {
                tracing::warn!(rules = ?skipped, "highlight rules that do not compile are skipped");
            }
        }
        terminal
            .highlight_mut()
            .set_session_override(rules.and_then(|rules| rules.compiled).map(Arc::new));
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{HighlightProfileId, HighlightRule, Rgb, TextStyle};
    use transitus_core::profiles::ProfileKind;
    use transitus_term::gate::DenyAll;
    use transitus_term::reply::NullReply;

    use super::*;
    use crate::widgets::terminal::TerminalConfig;

    fn rule(regex: &str) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled: true,
            fg: Some(Rgb { r: 255, g: 0, b: 0 }),
            bg: None,
            style: TextStyle::BOLD,
        }
    }

    fn profile(name: &str, rules: Vec<HighlightRule>) -> HighlightProfile {
        let mut profile = HighlightProfile::blank(name.to_owned());
        profile.rules = rules;
        profile
    }

    fn store(dir: &Path, profile: &HighlightProfile) {
        Profiles::<HighlightProfile>::open(dir)
            .expect("open")
            .store
            .save(profile)
            .expect("save");
    }

    fn make_default(dir: &Path, id: HighlightProfileId) {
        Profiles::<HighlightProfile>::open(dir)
            .expect("open")
            .set_default(Some(id))
            .expect("set");
    }

    fn choosing(id: Option<HighlightProfileId>) -> TerminalSettings {
        TerminalSettings {
            highlight_profile: id,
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

    fn applied(dir: &Path, settings: &TerminalSettings) -> Terminal {
        let mut terminal = terminal();
        HighlightProfiles::new(Some(dir)).apply(&mut terminal, settings);
        terminal
    }

    /// The name and rule count of the profile the terminal highlights with.
    fn active(terminal: &mut Terminal) -> Option<(String, usize)> {
        terminal
            .highlight_mut()
            .active_profile()
            .map(|p| (p.name().to_owned(), p.rule_count()))
    }

    #[test]
    fn a_session_profile_sets_the_terminals_rules() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chosen = profile("errors", vec![rule("ERROR"), rule("WARN")]);
        store(dir.path(), &chosen);

        let mut terminal = applied(dir.path(), &choosing(Some(chosen.id)));

        assert_eq!(active(&mut terminal), Some(("errors".to_owned(), 2)));
    }

    #[test]
    fn no_profile_and_no_default_highlight_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        store(dir.path(), &profile("unused", vec![rule("ERROR")]));

        let mut terminal = applied(dir.path(), &choosing(None));

        assert_eq!(active(&mut terminal), None);
    }

    #[test]
    fn the_default_profile_applies_when_the_session_chose_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile("default", vec![rule("ERROR")]);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);

        let mut terminal = applied(dir.path(), &choosing(None));

        assert_eq!(active(&mut terminal), Some(("default".to_owned(), 1)));
    }

    #[test]
    fn a_session_choice_wins_over_the_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (chosen, default) = (
            profile("chosen", vec![rule("a")]),
            profile("default", vec![rule("b")]),
        );
        store(dir.path(), &chosen);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);

        let mut terminal = applied(dir.path(), &choosing(Some(chosen.id)));

        assert_eq!(active(&mut terminal), Some(("chosen".to_owned(), 1)));
    }

    #[test]
    fn a_deleted_profile_falls_back_to_the_default_and_then_to_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gone = choosing(Some(HighlightProfileId::random()));
        assert_eq!(
            HighlightProfiles::new(Some(dir.path())).for_session(&gone),
            None
        );
        let default = profile("default", vec![rule("b")]);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);

        let mut terminal = applied(dir.path(), &gone);

        assert_eq!(active(&mut terminal), Some(("default".to_owned(), 1)));
    }

    #[test]
    fn without_a_data_directory_nothing_is_highlighted() {
        let mut terminal = terminal();

        HighlightProfiles::new(None)
            .apply(&mut terminal, &choosing(Some(HighlightProfileId::random())));

        assert_eq!(active(&mut terminal), None);
    }

    #[test]
    fn a_rule_that_does_not_compile_is_skipped_and_the_others_still_apply() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut off = rule("OFF");
        off.enabled = false;
        let mixed = profile("mixed", vec![rule("(unclosed"), off, rule("ERROR")]);
        store(dir.path(), &mixed);

        let mut terminal = applied(dir.path(), &choosing(Some(mixed.id)));

        assert_eq!(active(&mut terminal), Some(("mixed".to_owned(), 1)));
        let compiled = terminal.highlight_mut().active_profile().expect("applied");
        assert_eq!(compiled.spans_in("an ERROR here").len(), 1);
    }

    #[test]
    fn two_sessions_with_different_profiles_do_not_share_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (first, second) = (
            profile("first", vec![rule("a")]),
            profile("second", vec![rule("a"), rule("b")]),
        );
        store(dir.path(), &first);
        store(dir.path(), &second);

        let mut one = applied(dir.path(), &choosing(Some(first.id)));
        let mut two = applied(dir.path(), &choosing(Some(second.id)));

        assert_eq!(active(&mut one), Some(("first".to_owned(), 1)));
        assert_eq!(active(&mut two), Some(("second".to_owned(), 2)));
    }

    #[test]
    fn a_profile_saved_later_does_not_reach_a_terminal_already_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut stored = profile("live", vec![rule("a")]);
        store(dir.path(), &stored);
        let mut open = applied(dir.path(), &choosing(Some(stored.id)));

        stored.rules.push(rule("b"));
        store(dir.path(), &stored);
        let mut next = applied(dir.path(), &choosing(Some(stored.id)));

        assert_eq!(active(&mut open), Some(("live".to_owned(), 1)));
        assert_eq!(active(&mut next), Some(("live".to_owned(), 2)));
    }
}
