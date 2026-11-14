//! `--tab`: the tab of the running Transitus a run is bound to, named by its id or by the
//! exact name of the saved session it shows, resolved once when the run starts.

use std::fmt;

use transitus_core::model::RunScope;
use transitus_script::api::{Session, TabId, TabInfo};

use crate::exit::Failure;

/// What `--tab` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabChoice {
    /// A tab id, as `tabs.list` reports it.
    Id(u64),
    /// The exact name of a saved session that has exactly one open tab.
    Session(String),
}

impl TabChoice {
    /// A decimal number is a tab id; any other text is a session name.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.trim().is_empty() {
            return Err("the tab is empty; give a tab id or a session name".to_owned());
        }
        Ok(match text.parse() {
            Ok(id) => Self::Id(id),
            Err(_) => Self::Session(text.to_owned()),
        })
    }

    /// The open tab this names among `tabs`, with `sessions` the saved sessions. A tab id that
    /// is not open, a session name no open tab shows or one several tabs show is a usage error
    /// naming what matched.
    pub fn resolve(&self, tabs: &[TabInfo], sessions: &[Session]) -> Result<TabId, Failure> {
        let matches: Vec<TabId> = match self {
            Self::Id(id) => tabs
                .iter()
                .filter(|tab| tab.id.0 == *id)
                .map(|tab| tab.id)
                .collect(),
            Self::Session(name) => {
                let ids: Vec<_> = sessions
                    .iter()
                    .filter(|session| session.name == *name)
                    .map(|session| session.id)
                    .collect();
                tabs.iter()
                    .filter(|tab| tab.session.is_some_and(|id| ids.contains(&id)))
                    .map(|tab| tab.id)
                    .collect()
            }
        };
        match matches.as_slice() {
            [tab] => Ok(*tab),
            [] => Err(Failure::usage(format!(
                "--tab {self}: no open tab matches; `tabs.list` shows the open tabs"
            ))),
            several => {
                let ids: Vec<String> = several.iter().map(|tab| tab.0.to_string()).collect();
                Err(Failure::usage(format!(
                    "--tab {self}: {} open tabs match (tabs {}); pass one tab id instead",
                    several.len(),
                    ids.join(", ")
                )))
            }
        }
    }
}

/// The scope of a run bound to `tab`: the saved session the tab shows and that session's
/// protocol profile. Empty for a quick connect or a session that is no longer saved.
pub fn scope_of(tab: TabId, tabs: &[TabInfo], sessions: &[Session]) -> RunScope {
    tabs.iter()
        .find(|open| open.id == tab)
        .and_then(|open| open.session)
        .and_then(|id| sessions.iter().find(|session| session.id == id))
        .map(|session| RunScope {
            session: Some(session.id),
            profile: session.protocol_profile,
        })
        .unwrap_or_default()
}

impl fmt::Display for TabChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(id) => write!(f, "{id}"),
            Self::Session(name) => write!(f, "\"{name}\""),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use transitus_core::model::{ProtocolProfileId, SessionId};

    use super::*;
    use crate::exit::Exit;

    fn tab(id: u64, session: Option<SessionId>) -> TabInfo {
        serde_json::from_value(json!({
            "id": id, "session": session.map(|s| s.0), "title": "t", "kind": "terminal",
            "state": { "state": "connected" },
        }))
        .expect("tab")
    }

    fn session(id: SessionId, name: &str) -> Session {
        serde_json::from_value(json!({
            "id": id.0, "name": name, "folder": null, "tags": [],
            "protocol": { "protocol": "Telnet", "host": "10.0.0.1", "port": 23,
                          "terminal_type": "xterm" },
        }))
        .expect("session")
    }

    #[test]
    fn a_number_is_a_tab_id_and_other_text_a_session_name() {
        assert_eq!(TabChoice::parse("12"), Ok(TabChoice::Id(12)));
        assert_eq!(
            TabChoice::parse("core-sw1"),
            Ok(TabChoice::Session("core-sw1".to_owned()))
        );
        assert_eq!(
            TabChoice::parse("12 a"),
            Ok(TabChoice::Session("12 a".to_owned()))
        );
        assert!(TabChoice::parse(" ").is_err());
    }

    #[test]
    fn an_id_or_a_name_binds_only_when_exactly_one_open_tab_matches() {
        let (core, edge, twin) = (
            SessionId::random(),
            SessionId::random(),
            SessionId::random(),
        );
        let sessions = [
            session(core, "core-sw1"),
            session(edge, "edge"),
            session(twin, "edge"),
        ];
        let tabs = [
            tab(3, Some(core)),
            tab(7, Some(edge)),
            tab(9, Some(twin)),
            tab(12, None),
        ];
        let resolve = |text: &str| {
            TabChoice::parse(text)
                .expect("parse")
                .resolve(&tabs, &sessions)
        };

        assert_eq!(resolve("12").expect("id"), TabId(12));
        assert_eq!(resolve("core-sw1").expect("name"), TabId(3));
        let missing = resolve("4").expect_err("not open");
        let ambiguous = resolve("edge").expect_err("two tabs");
        let unknown = resolve("Core-SW1").expect_err("names are exact");

        assert_eq!(missing.exit, Exit::Usage);
        assert!(missing.message.contains("--tab 4"), "{}", missing.message);
        assert_eq!(ambiguous.exit, Exit::Usage);
        assert!(
            ambiguous.message.contains("tabs 7, 9"),
            "{}",
            ambiguous.message
        );
        assert_eq!(unknown.exit, Exit::Usage);
    }

    #[test]
    fn a_tab_scope_is_its_session_and_profile_and_empty_without_a_saved_session() {
        let (known, gone) = (SessionId::random(), SessionId::random());
        let profile = ProtocolProfileId::random();
        let mut saved = session(known, "core");
        saved.protocol_profile = Some(profile);
        let tabs = [tab(1, Some(known)), tab(2, None), tab(3, Some(gone))];
        let sessions = [saved];

        assert_eq!(
            scope_of(TabId(1), &tabs, &sessions),
            RunScope {
                session: Some(known),
                profile: Some(profile),
            }
        );
        assert_eq!(scope_of(TabId(2), &tabs, &sessions), RunScope::default());
        assert_eq!(scope_of(TabId(3), &tabs, &sessions), RunScope::default());
        assert_eq!(scope_of(TabId(9), &tabs, &sessions), RunScope::default());
    }
}
