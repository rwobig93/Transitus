//! Which highlight profile a terminal session uses, read from the data directory when its tab
//! opens and again when it reconnects.
//!
//! The choice comes resolved with the connect (the session's own, else its protocol profile's,
//! see `spec`); with no profile the terminal highlights nothing, and a profile that no
//! longer exists is replaced by the one the protocol default's choice names (`DefaultChoices`;
//! nothing when that is gone too). A profile saved later reaches the tabs opened afterwards, a tab
//! when it reconnects, and the open tabs on a save in the profile editors, a profile write by a
//! script or the local API and an import that wrote profiles (`Sessions::reapply_profiles`); files
//! edited on disk need a reconnect or a restart. Rules that do not compile are left out
//! (and logged by position, never by pattern) and the others still apply.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use transitus_core::model::{
    HighlightProfile, HighlightProfileId, ProfileChoice, TerminalSettings,
};
use transitus_core::profiles::{Profiles, builtin};
use transitus_core::storage::LoadError;
use transitus_term::highlight::CompiledProfile;

use super::default_choices::fallback_id;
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

    /// The profile `settings` selects; none when it selects no profile or none is resolved. When
    /// the one it names is gone, the profile the protocol default's `fallback` names instead
    /// (once: that one being gone too gives none).
    pub fn for_session(
        &self,
        settings: &TerminalSettings,
        fallback: Option<ProfileChoice<HighlightProfileId>>,
    ) -> Option<HighlightProfile> {
        let Some(ProfileChoice::Use(id)) = settings.highlight_profile else {
            return None;
        };
        let profiles = Profiles::<HighlightProfile>::open(self.data_dir?).ok()?;
        match profiles.store.load(id) {
            Ok(profile) => Some(profile),
            Err(LoadError::NotFound(_)) => {
                let other = fallback_id(id, fallback);
                tracing::warn!(chosen = ?id, ?other, "the session's highlight profile is gone");
                profiles
                    .store
                    .load(other?)
                    .inspect_err(|err| tracing::warn!(error = %err, "highlight profile unreadable"))
                    .ok()
            }
            Err(err) => {
                tracing::warn!(?id, error = %err, "highlight profile unreadable");
                None
            }
        }
    }

    /// Gives `terminal` the highlight rules of the profile `settings` selects; with none, the
    /// terminal highlights nothing. A built-in profile is compiled once per process, any other
    /// profile at each call.
    pub fn apply(
        &self,
        terminal: &mut Terminal,
        settings: &TerminalSettings,
        fallback: Option<ProfileChoice<HighlightProfileId>>,
    ) {
        let compiled = self
            .for_session(settings, fallback)
            .and_then(|profile| BuiltinCompileCache::shared().get_or_compile(&profile));
        terminal.highlight_mut().set_session_override(compiled);
    }
}

/// The compiled form of each built-in highlight profile, kept for the life of the process so a
/// tab open or a reconnect does not compile it again.
pub struct BuiltinCompileCache {
    entries: Mutex<HashMap<HighlightProfileId, Arc<CompiledProfile>>>,
}

impl BuiltinCompileCache {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn shared() -> &'static Self {
        static SHARED: OnceLock<BuiltinCompileCache> = OnceLock::new();
        SHARED.get_or_init(Self::new)
    }

    /// The compiled `profile`. The cache serves a profile that is the built-in of its id with
    /// the built-in's own rules; any other profile (a file shadowing a built-in id included)
    /// is compiled on every call. A compile with failures is not cached.
    pub fn get_or_compile(&self, profile: &HighlightProfile) -> Option<Arc<CompiledProfile>> {
        let is_builtin = builtin::get(profile.id).is_some_and(|b| b.profile.rules == profile.rules);
        if !is_builtin {
            return Self::compile(profile).0;
        }
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = entries.get(&profile.id) {
            return Some(Arc::clone(cached));
        }
        let (compiled, clean) = Self::compile(profile);
        if let (Some(compiled), true) = (&compiled, clean) {
            entries.insert(profile.id, Arc::clone(compiled));
        }
        compiled
    }

    /// Compiles `profile` and logs what did not compile; the flag tells whether all of it did.
    fn compile(profile: &HighlightProfile) -> (Option<Arc<CompiledProfile>>, bool) {
        let rules = CompiledRules::new(&profile.name, &profile.rules);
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
        let clean = rules.failure.is_none() && skipped.is_empty();
        (rules.compiled.map(Arc::new), clean)
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{HighlightProfileId, HighlightRule, Rgb, TextStyle};
    use transitus_core::profiles::ProfileKind;
    use transitus_core::storage::TypedStore;
    use transitus_term::gate::DenyAll;
    use transitus_term::reply::NullReply;

    use super::*;
    use crate::widgets::terminal::TerminalConfig;

    fn rule(regex: &str) -> HighlightRule {
        HighlightRule {
            regex: regex.to_owned(),
            enabled: true,
            fg: Some(Rgb { r: 255, g: 0, b: 0 }.into()),
            bg: None,
            style: TextStyle::BOLD,
            group: None,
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

    /// Makes `id` the highlight profile of the SSH default profile, where the default lives.
    fn make_default(dir: &Path, id: HighlightProfileId) {
        use transitus_core::model::SshProtocolProfile;

        let mut ssh = SshProtocolProfile::empty("Default".to_owned());
        ssh.terminal.highlight_profile = Some(ProfileChoice::Use(id));
        let mut profiles = Profiles::<SshProtocolProfile>::open(dir).expect("open");
        profiles.store.save(&ssh).expect("save");
        profiles.set_default(Some(ssh.id)).expect("set");
    }

    fn choosing(id: Option<HighlightProfileId>) -> TerminalSettings {
        TerminalSettings {
            highlight_profile: id.map(ProfileChoice::Use),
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
        applied_over(dir, settings, None)
    }

    fn applied_over(
        dir: &Path,
        settings: &TerminalSettings,
        fallback: Option<ProfileChoice<HighlightProfileId>>,
    ) -> Terminal {
        let mut terminal = terminal();
        HighlightProfiles::new(Some(dir)).apply(&mut terminal, settings, fallback);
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
        use crate::panels::session_tree::{QuickConnect, QuickProtocol};
        use crate::session::spec::{ConnectSpec, profiles_in};

        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile("default", vec![rule("ERROR")]);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);
        let request = QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: None,
            host: "router.lan".into(),
            port: 22,
            port_typed: false,
        };
        let proxy = transitus_core::settings::ProxyMode::System;
        let resolved = ConnectSpec::quick(&request, &profiles_in(dir.path()), &proxy)
            .expect("spec")
            .terminal;

        let mut terminal = applied(dir.path(), &resolved);
        assert_eq!(active(&mut terminal), Some(("default".to_owned(), 1)));
        let mut unresolved = applied(dir.path(), &choosing(None));
        assert_eq!(
            active(&mut unresolved),
            None,
            "an unresolved choice gets no default here: the resolver supplies it"
        );
    }

    #[test]
    fn a_session_that_chose_no_profile_highlights_nothing_whatever_the_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile("default", vec![rule("ERROR")]);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);
        let off = TerminalSettings {
            highlight_profile: Some(ProfileChoice::Off),
            ..TerminalSettings::default()
        };

        let mut terminal = applied(dir.path(), &off);

        assert_eq!(active(&mut terminal), None);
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
    fn a_deleted_profile_highlights_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile("default", vec![rule("b")]);
        store(dir.path(), &default);
        make_default(dir.path(), default.id);
        let gone = choosing(Some(HighlightProfileId::random()));

        let mut terminal = applied(dir.path(), &gone);

        assert_eq!(active(&mut terminal), None);
    }

    #[test]
    fn a_deleted_profile_takes_the_rules_of_the_protocol_defaults_choice() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile("default", vec![rule("b")]);
        store(dir.path(), &default);
        let gone = choosing(Some(HighlightProfileId::random()));

        let mut terminal = applied_over(dir.path(), &gone, Some(ProfileChoice::Use(default.id)));

        assert_eq!(active(&mut terminal), Some(("default".to_owned(), 1)));
    }

    #[test]
    fn the_fall_back_stops_at_the_default_and_never_overrides_off_or_an_unreadable_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = profile("default", vec![rule("b")]);
        store(dir.path(), &default);
        let fallback = Some(ProfileChoice::Use(default.id));
        let gone = choosing(Some(HighlightProfileId::random()));
        let off = TerminalSettings {
            highlight_profile: Some(ProfileChoice::Off),
            ..TerminalSettings::default()
        };
        let broken = HighlightProfileId::random();
        let path = TypedStore::<HighlightProfile>::open(dir.path(), 1)
            .expect("store")
            .dir()
            .join(format!("{}.toml", broken.0));
        std::fs::write(path, "not toml at all {{{").expect("write");

        let cases = [
            applied_over(dir.path(), &gone, Some(ProfileChoice::Off)),
            applied_over(
                dir.path(),
                &gone,
                Some(ProfileChoice::Use(HighlightProfileId::random())),
            ),
            applied_over(dir.path(), &gone, None),
            applied_over(dir.path(), &off, fallback),
            applied_over(dir.path(), &choosing(Some(broken)), fallback),
        ];

        for mut terminal in cases {
            assert_eq!(active(&mut terminal), None);
        }
    }

    #[test]
    fn without_a_data_directory_nothing_is_highlighted() {
        let mut terminal = terminal();

        HighlightProfiles::new(None).apply(
            &mut terminal,
            &choosing(Some(HighlightProfileId::random())),
            None,
        );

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

    fn shared_profile(terminal: &mut Terminal) -> Arc<CompiledProfile> {
        Arc::clone(terminal.highlight_mut().active_profile().expect("applied"))
    }

    #[test]
    fn a_built_in_is_compiled_once_and_shared_by_every_tab_and_reconnect() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = choosing(Some(builtin::all()[0].profile.id));

        let mut one = applied(dir.path(), &settings);
        let mut two = applied(dir.path(), &settings);
        let first = shared_profile(&mut one);
        assert!(Arc::ptr_eq(&first, &shared_profile(&mut two)));

        HighlightProfiles::new(Some(dir.path())).apply(&mut one, &settings, None);
        assert!(Arc::ptr_eq(&first, &shared_profile(&mut one)));
    }

    #[test]
    fn a_user_profile_with_a_built_ins_rules_gets_its_own_compile_each_time() {
        let dir = tempfile::tempdir().expect("tempdir");
        let built_in = &builtin::all()[0].profile;
        let copy = profile("copy", built_in.rules.clone());
        store(dir.path(), &copy);
        let settings = choosing(Some(copy.id));

        let mut one = applied(dir.path(), &settings);
        let mut two = applied(dir.path(), &settings);
        let mut shipped = applied(dir.path(), &choosing(Some(built_in.id)));

        let (one, two) = (shared_profile(&mut one), shared_profile(&mut two));
        assert!(!Arc::ptr_eq(&one, &two));
        assert!(!Arc::ptr_eq(&one, &shared_profile(&mut shipped)));
    }

    #[test]
    fn a_profile_reusing_a_built_in_id_with_other_rules_is_compiled_from_its_own_rules() {
        let built_in = &builtin::all()[0].profile;
        let mut shadow = profile(&built_in.name, vec![rule("only-this")]);
        shadow.id = built_in.id;

        let cache = BuiltinCompileCache::shared();
        let compiled = cache.get_or_compile(&shadow).expect("compiles");
        let shipped = cache.get_or_compile(built_in).expect("compiles");

        assert_eq!(compiled.rule_count(), 1);
        assert!(shipped.rule_count() > 1);
        assert!(!Arc::ptr_eq(&compiled, &shipped));
    }
}
