//! An RDP or VNC connect of a script, a trigger or the local API before the vault's first unlock:
//! refused while the credential the tags of the session, or of its jump host, choose is not known.

use transitus_core::model::{ProxyChoice, ProxyRef, SshSessionConfig};

use super::*;

/// Where the tag of a case is.
#[derive(Clone, Copy, Debug)]
enum Tagged {
    Session,
    JumpHost,
}

#[derive(Clone, Copy, Debug)]
enum Remote {
    Rdp,
    Vnc,
}

const CASES: [(Remote, Tagged); 4] = [
    (Remote::Rdp, Tagged::Session),
    (Remote::Rdp, Tagged::JumpHost),
    (Remote::Vnc, Tagged::Session),
    (Remote::Vnc, Tagged::JumpHost),
];

/// An app over a vault nobody unlocked since the app started, with one saved session.
struct Case {
    app: App,
    session: SessionId,
    /// The tabs open before the connect.
    tabs_before: usize,
    _dir: tempfile::TempDir,
    _closed: ClosedPort,
}

impl Case {
    fn new(remote: Remote, tagged: Tagged) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let closed = ClosedPort::reserve();
        let (mut app, credential) = app_with_locked_vault(&dir);
        // Opened again: a vault that was unlocked before knows its tags.
        let vault_dir = dir.path().join("vault");
        app.session_lock = SessionLock::new(None);
        let vault = Vault::open(&vault_dir).expect("open");
        app.session_lock = SessionLock::new(Some(vault));
        app.session_lock.set_dirs(
            dir.path(),
            dir.path(),
            dir.path().join("scripts"),
            vault_dir,
        );
        app.rdp
            .open_system(dir.path(), app.session_lock.vault_slot(), false);

        let store = TypedStore::<Session>::open(dir.path(), 5).expect("store");
        let session = match remote {
            Remote::Rdp => rdp_session(dir.path(), credential),
            Remote::Vnc => vnc_session(dir.path(), credential, closed.port()),
        };
        let hop = save_session(
            dir.path(),
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "127.0.0.1".into(),
                port: Some(closed.port()),
                ..Default::default()
            }),
        );
        let edit = |id: SessionId, change: &dyn Fn(&mut Session)| {
            let mut saved = store.load(id).expect("load").value().clone();
            change(&mut saved);
            store.save(&saved).expect("save");
        };
        let via_hop = Some(ProxyChoice::Via(ProxyRef::Session(hop)));
        match tagged {
            Tagged::Session => edit(session, &|session| {
                session.tags = vec!["lab".to_owned()];
                match &mut session.protocol {
                    ProtocolConfig::Rdp(config) => config.credential = None,
                    ProtocolConfig::Vnc(config) => config.credential = None,
                    other => panic!("not a remote desktop: {other:?}"),
                }
            }),
            Tagged::JumpHost => {
                edit(hop, &|hop| hop.tags = vec!["lab".to_owned()]);
                edit(session, &|session| match &mut session.protocol {
                    ProtocolConfig::Rdp(config) => config.proxy = via_hop.clone(),
                    ProtocolConfig::Vnc(config) => config.proxy = via_hop.clone(),
                    other => panic!("not a remote desktop: {other:?}"),
                });
            }
        }
        Self {
            tabs_before: tabs(&app),
            app,
            session,
            _dir: dir,
            _closed: closed,
        }
    }

    fn connect(&mut self, initiator: Initiator) {
        let _ = self
            .app
            .session_tree_action_from(session_tree::Action::Connect(self.session), initiator);
    }

    /// Whether the window says that the connect was refused for the unknown tag credential.
    fn is_refused(&self) -> bool {
        let main = self.app.windows.main_window();
        crate::credential_origin::probe::texts(self.app.view(main))
            .iter()
            .any(|text| text.contains("A script or the local API does not connect such a session"))
    }

    fn has_new_tab(&self) -> bool {
        tabs(&self.app) > self.tabs_before
    }

    /// Whether the connect goes on: its tab is open or the account dialog asks for a password.
    fn goes_on(&self) -> bool {
        !self.is_refused() && (self.has_new_tab() || self.app.rdp.has_prompt())
    }
}

fn tabs(app: &App) -> usize {
    app.windows
        .workspace(app.windows.main_window())
        .expect("main workspace")
        .tabs()
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unattended_connect_is_refused_until_the_vault_was_unlocked_once() {
    for (remote, tagged) in CASES {
        let mut case = Case::new(remote, tagged);
        case.connect(Initiator::Automation);
        assert!(case.is_refused(), "{remote:?} {tagged:?}");
        assert!(!case.has_new_tab(), "{remote:?} {tagged:?}");
        assert!(!case.app.session_lock.is_dialog_open());

        let mut case = Case::new(remote, tagged);
        unlock(&mut case.app);
        let vault = case.app.session_lock.vault().expect("vault");
        vault.lock().expect("vault lock").lock();
        case.connect(Initiator::Automation);
        assert!(case.goes_on(), "{remote:?} {tagged:?} after one unlock");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connect_the_user_starts_goes_on_without_the_tag_credential() {
    for (remote, tagged) in CASES {
        let mut case = Case::new(remote, tagged);
        case.connect(Initiator::User);
        assert!(case.goes_on(), "{remote:?} {tagged:?}");
    }
}
