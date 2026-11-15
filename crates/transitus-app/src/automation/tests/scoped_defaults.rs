//! Scoped parameter defaults on the runs that have a target session: a button press or a panel
//! run on a session's tab and a trigger about a session pick the session's and its protocol
//! profile's defaults, and a run elsewhere keeps the user's.

use transitus_core::model::{
    DefaultValue, ParamOverride, ProtocolProfileId, RunScope, ScopeTarget, ScriptEntry, Session,
    SessionId, TelnetSessionConfig, TerminalSettings, TriggerKind,
};

use super::parameters::{FOLDER, Rig, lua, no_tab, pressed};
use super::triggered_runs::due;
use super::*;
use crate::panels::Slot;
use crate::session::spec::SessionKey;

const SCRIPT: &str = "find.lua";

fn literal(value: &str) -> Option<DefaultValue> {
    Some(DefaultValue::Text(value.into()))
}

fn saved_session(profile: Option<ProtocolProfileId>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "switch".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch.lan".into(),
            port: Some(23),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: profile,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

impl Rig {
    /// A rig whose script prints its `folder`, with the user's default `user` and the defaults
    /// `scoped` keeps for each target.
    fn scoped(scoped: &[(ScopeTarget, &str)]) -> Self {
        let rig = Rig::new(no_tab());
        rig.write(SCRIPT, &lua("", FOLDER, "print(transitus.args.folder)"));
        rig.settings_for(SCRIPT, |entry: &mut ScriptEntry| {
            entry.parameter_mut("folder").default = literal("user");
            for (target, value) in scoped {
                entry.scope_mut(*target).parameters.push(ParamOverride {
                    name: "folder".into(),
                    default: literal(value),
                    secret: None,
                    vault: None,
                });
            }
        });
        rig
    }

    /// Shows `session` as saved and opens a tab of it.
    fn open_tab_of(&mut self, session: &Session) -> TabId {
        self.panels
            .register(SessionTree::new(), Slot::Left)
            .expect("register");
        self.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
            .show_sessions(Vec::new(), vec![session.clone()]);
        let key = SessionKey::Saved(session.id).to_string();
        let _ = self.h.windows.open_session(
            "tab",
            Some(key),
            Content::Placeholder { kind: "x".into() },
        );
        let main = self.h.windows.main_window();
        self.h
            .windows
            .workspace(main)
            .expect("workspace")
            .tabs()
            .last()
            .expect("tab")
            .id()
    }

    async fn printed(&mut self, task: Task<Message>) -> Vec<String> {
        drop(task);
        let (succeeded, lines) = self.finished().await;
        assert!(succeeded, "{lines:?}");
        lines
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_on_a_sessions_tab_takes_the_sessions_default_over_the_profiles_and_the_users() {
    let profile = ProtocolProfileId::random();
    let session = saved_session(Some(profile));
    let mut rig = Rig::scoped(&[
        (ScopeTarget::Session(session.id), "session"),
        (ScopeTarget::Profile(profile), "profile"),
    ]);
    let tab = rig.open_tab_of(&session);

    let task = rig.update(pressed(SCRIPT, &[], false, Some(tab)));

    assert!(
        !rig.automation.has_prompt(),
        "the scoped default is a value"
    );
    assert_eq!(rig.printed(task).await, ["session"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_on_a_tab_takes_the_profile_default_when_the_session_has_none() {
    let profile = ProtocolProfileId::random();
    let session = saved_session(Some(profile));
    let mut rig = Rig::scoped(&[(ScopeTarget::Profile(profile), "profile")]);
    let tab = rig.open_tab_of(&session);

    let task = rig.update(pressed(SCRIPT, &[], false, Some(tab)));

    assert_eq!(rig.printed(task).await, ["profile"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_script_on_another_session_or_without_a_tab_takes_the_users_default() {
    let session = saved_session(None);
    let other = saved_session(None);
    let mut rig = Rig::scoped(&[(ScopeTarget::Session(session.id), "session")]);
    let tab = rig.open_tab_of(&other);

    let on_other = rig.update(pressed(SCRIPT, &[], false, Some(tab)));
    assert_eq!(rig.printed(on_other).await, ["user"]);

    let without_tab = rig.update(pressed(SCRIPT, &[], false, None));
    drop(without_tab);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["user"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_form_of_a_run_on_a_sessions_tab_is_prefilled_from_the_sessions_default() {
    let session = saved_session(None);
    let mut rig = Rig::scoped(&[(ScopeTarget::Session(session.id), "session")]);
    let tab = rig.open_tab_of(&session);

    let task = rig.update(pressed(SCRIPT, &[], true, Some(tab)));

    assert!(rig.automation.has_prompt(), "the button asks");
    rig.answer([prompt::Message::Submit]);
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["session"], "submitted as it was pre-filled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trigger_about_a_session_takes_that_sessions_default() {
    let session = SessionId::random();
    let mut rig = Rig::scoped(&[(ScopeTarget::Session(session), "session")]);
    let mut about = due(SCRIPT, TriggerKind::SessionConnected);
    about.scope = RunScope {
        session: Some(session),
        profile: None,
    };
    let elsewhere = due(SCRIPT, TriggerKind::SessionConnected);

    let panel = rig
        .panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    let _ = rig.automation.launch_triggered(about, panel);
    let (_, scoped) = rig.finished().await;
    let panel = rig
        .panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    let _ = rig.automation.launch_triggered(elsewhere, panel);
    let (_, plain) = rig.finished().await;

    assert_eq!(scoped, ["session"]);
    assert_eq!(plain, ["user"]);
}
