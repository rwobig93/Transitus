//! The automatic reconnect of a saved RDP tab reads its saved session again (`retry`): edits of
//! the endpoint follow, edits that need the user stop the retries with the Retry offer.

use tokio::net::TcpListener;
use transitus_core::model::{ClipboardSharing, CredentialRef};
use transitus_rdp::{Refreshed, RetryRefresh as _};

use super::*;
use crate::session::spec::SavedStop;

/// A saved RDP session, its open tab, and the store it can be edited in.
struct Fixture {
    _dir: tempfile::TempDir,
    session: Session,
    store: TypedStore<Session>,
    rdp: RdpSessions,
    windows: WindowModes,
    tab: TabId,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let (session, store, mut rdp) = stored_session(dir.path());
        let mut windows = windows();
        let target = resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable");
        let tab = connect(&mut rdp, &mut windows, target);
        Self {
            _dir: dir,
            session,
            store,
            rdp,
            windows,
            tab,
        }
    }

    /// Saves the session with `change` made to its RDP settings.
    fn edit(&mut self, change: impl FnOnce(&mut RdpSessionConfig)) {
        if let ProtocolConfig::Rdp(config) = &mut self.session.protocol {
            change(config);
        }
        self.store.save(&self.session).expect("edit");
    }

    /// The hook the tab's session starts with, as `launch` makes it.
    fn hook(&mut self) -> SavedRetry {
        self.rdp
            .saved_retry(self.tab, RdpChannelSettings::default())
            .expect("a saved tab retries with the saved session")
    }

    fn send(&mut self, event: RdpEvent) {
        send(&mut self.rdp, &mut self.windows, self.tab, event);
    }

    fn entry(&self) -> &Entry {
        &self.rdp.entries[&self.tab]
    }
}

/// A change to the RDP settings of a saved session.
type Edit = fn(&mut RdpSessionConfig);

fn update(answer: Refreshed) -> transitus_rdp::RetryTarget {
    match answer {
        Refreshed::Update(target) => target,
        other => panic!("expected an update, got {other:?}"),
    }
}

fn stop(answer: Refreshed) -> String {
    match answer {
        Refreshed::Stop(reason) => reason,
        other => panic!("expected a stop, got {other:?}"),
    }
}

#[tokio::test]
async fn a_retry_dials_the_edited_host_and_the_tab_shows_where_it_went() {
    let server = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    let mut f = Fixture::new();
    let mut hook = f.hook();
    assert!(matches!(hook.refresh(), Refreshed::Keep), "nothing edited");

    f.edit(|config| {
        config.host = "127.0.0.1".into();
        config.port = Some(port);
        config.reconnect_attempts = Some(7);
    });
    let target = update(hook.refresh());

    assert_eq!((target.host.as_str(), target.port), ("127.0.0.1", port));
    assert_eq!(target.reconnect.max_attempts, 7);
    let dialed = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(target.dialer.dial(), server.accept())
    })
    .await
    .expect("dialed in time");
    assert!(
        dialed.0.is_ok() && dialed.1.is_ok(),
        "the edited host took the call"
    );
    assert!(
        matches!(hook.refresh(), Refreshed::Keep),
        "an applied edit is not applied twice"
    );

    assert_eq!(f.entry().target.endpoint(), "win.example:3390");
    f.send(RdpEvent::State(TransportState::Connecting));
    assert_eq!(f.entry().target.endpoint(), format!("127.0.0.1:{port}"));
    assert_eq!(f.entry().target.title, "win-desk", "the tab keeps its name");
}

#[test]
fn a_security_mode_the_policy_allows_follows_and_shows_its_warning() {
    let mut f = Fixture::new();
    let mut hook = f.hook();
    f.edit(|config| config.security = Some(RdpSecurity::TlsOnly));

    let target = update(hook.refresh());
    f.send(RdpEvent::State(TransportState::Connecting));

    assert_eq!(target.security, RdpSecurity::TlsOnly);
    assert!(f.entry().warnings().contains(&strings::RDP_NLA_OFF_WARNING));
}

#[test]
fn a_security_mode_the_policy_forbids_stops_the_retries_with_the_policy_text() {
    let mut f = Fixture::new();
    f.rdp.gate = tls_only_forbidden();
    let mut hook = f.hook();
    f.edit(|config| config.security = Some(RdpSecurity::TlsOnly));

    assert_eq!(stop(hook.refresh()), strings::RDP_TLS_ONLY_FORBIDDEN);
}

#[test]
fn edits_that_need_the_user_stop_the_retries() {
    let changes: [(Edit, &str); 2] = [
        (
            |config| config.credential = Some(CredentialRef::random().into()),
            strings::RDP_RETRY_STOP_CREDENTIAL,
        ),
        (
            |config| config.channels.clipboard = Some(ClipboardSharing::Off),
            strings::RDP_RETRY_STOP_CHANNELS,
        ),
    ];
    for (change, reason) in changes {
        let mut f = Fixture::new();
        let mut hook = f.hook();
        f.edit(|config| {
            config.host = "elsewhere.example".into();
            change(config);
        });

        assert_eq!(stop(hook.refresh()), reason);
    }
}

#[test]
fn a_deleted_or_retyped_session_stops_the_retries() {
    let mut f = Fixture::new();
    let mut hook = f.hook();
    f.session.protocol = jump_host("bastion", 22, None).protocol;
    f.store.save(&f.session).expect("retype");
    assert_eq!(
        stop(hook.refresh()),
        strings::saved_stop(&SavedStop::ProtocolChanged("SSH"))
    );

    f.store.delete(f.session.id).expect("delete");
    assert_eq!(stop(hook.refresh()), strings::saved_stop(&SavedStop::Gone));
}

/// The session thread reports a stop as an error and `Failed`: the tab offers Retry (a manual
/// reconnect, which reads the saved session again) with the reason.
#[test]
fn a_stopped_retry_leaves_the_reason_and_the_retry_offer() {
    let mut f = Fixture::new();
    let entry = f.rdp.entries.get_mut(&f.tab).expect("the tab");
    entry.target = local(entry.target.clone());
    report_size(&mut f.rdp, &mut f.windows, f.tab);
    f.send(RdpEvent::State(TransportState::Connected));
    f.send(RdpEvent::State(TransportState::Reconnecting));
    let reason = strings::RDP_RETRY_STOP_CREDENTIAL;
    f.send(RdpEvent::Error(reason.to_owned()));
    f.send(RdpEvent::State(TransportState::Failed(ErrorKind::Connect)));

    let snapshot = f.entry().snapshot();
    assert_eq!(snapshot.body(), Body::Failure);
    assert!(snapshot.actions().contains(&TabAction::Retry));
    assert_eq!(snapshot.reason.as_deref(), Some(reason));
    assert!(
        snapshot
            .failure()
            .is_some_and(|report| report.detail.contains(reason)),
        "the failure says why"
    );
}

#[test]
fn a_quick_tab_has_no_hook_and_keeps_its_target() {
    let mut f = Fixture::new();
    let quick = RdpTarget::quick(
        &QuickConnect {
            protocol: QuickProtocol::Rdp,
            username: None,
            host: "quick.example".into(),
            port: 3389,
            port_typed: true,
        },
        &QuickProfile::builtin(ProfileProtocol::Rdp),
        &ProxyMode::System,
    )
    .expect("RDP")
    .expect("connectable");
    let tab = connect(&mut f.rdp, &mut f.windows, quick);

    assert!(
        f.rdp
            .saved_retry(tab, RdpChannelSettings::default())
            .is_none()
    );
}
