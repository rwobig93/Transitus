use transitus_core::model::{
    CredentialChoice, CredentialRef, FolderId, PortForwardSpec, ProfileProtocol, ProtocolConfig,
    ProxyRef, Session, SessionId, SshSessionConfig, SshSessionOptions, TerminalSettings,
};
use transitus_core::profiles::PolicyBaseline;
use transitus_core::profiles::ProtocolProfileSet;
use transitus_core::settings::ProxyMode;
use transitus_core::storage::TypedStore;
use zeroize::Zeroizing;

use super::*;
use crate::session::spec::{ConnectSpec, SessionKey, Target};

const SECRET: &str = "hunter2-one-time";

fn profiles() -> ProtocolProfileSet {
    ProtocolProfileSet::new(&PolicyBaseline::default())
}

fn forward() -> PortForwardSpec {
    PortForwardSpec::Local {
        bind_addr: "127.0.0.1".into(),
        bind_port: 8080,
        remote_host: "intranet".into(),
        remote_port: 80,
        allow_non_loopback_bind: false,
    }
}

fn ssh_session(credential: Option<CredentialChoice>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "core".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "core.lan".into(),
            port: Some(2222),
            username: Some("admin".into()),
            credential,
            proxy: Some(ProxyRef::Session(SessionId::random()).into()),
            options: SshSessionOptions {
                forwards: Some(vec![forward()]),
                ..Default::default()
            },
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

/// `session` saved in a new data directory.
fn saved(session: &Session) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    TypedStore::<Session>::open(dir.path(), 5)
        .expect("store")
        .save(session)
        .expect("save");
    dir
}

fn one_time(
    session: &Session,
    protocol: ProfileProtocol,
    credential: Option<EnteredCredential>,
) -> OneTimeConnect {
    OneTimeConnect {
        origin: OneTimeOrigin::Saved(session.id),
        with: ConnectOverride {
            protocol: Some(protocol),
            credential,
        },
    }
}

fn typed(username: &str) -> EnteredCredential {
    EnteredCredential::Password {
        username: username.into(),
        password: Zeroizing::new(SECRET.into()),
    }
}

fn quick(protocol: QuickProtocol, port: u16) -> QuickConnect {
    QuickConnect {
        protocol,
        username: Some("ops".into()),
        host: "edge.lan".into(),
        port,
        port_typed: true,
    }
}

#[test]
fn another_ssh_family_protocol_connects_a_clone_of_the_session_with_its_jump_hosts_and_forwards() {
    let session = ssh_session(None);
    let dir = saved(&session);
    for (protocol, expect_scp) in [(ProfileProtocol::Sftp, false), (ProfileProtocol::Scp, true)] {
        let plan = one_time(&session, protocol, None)
            .plan(Some(dir.path()), &profiles())
            .expect("a plan");

        let PlanTarget::Session(clone) = &plan.target else {
            panic!("a session plan for {protocol:?}, got {:?}", plan.target);
        };
        assert_eq!(
            clone.id, session.id,
            "the id stays, so the tree marks it open"
        );
        assert_eq!(plan.protocol(), protocol);
        let (ProtocolConfig::Sftp(ssh) | ProtocolConfig::Scp(ssh)) = &clone.protocol else {
            panic!("{protocol:?} swapped in, got {:?}", clone.protocol);
        };
        assert_eq!(matches!(clone.protocol, ProtocolConfig::Scp(_)), expect_scp);
        let ProtocolConfig::Ssh(original) = &session.protocol else {
            unreachable!()
        };
        assert_eq!(ssh.host, "core.lan");
        assert_eq!(
            ssh.port,
            Some(2222),
            "the session's own port stays in the family"
        );
        assert_eq!(ssh.proxy, original.proxy, "the jump host stays");
        assert_eq!(ssh.options.forwards, Some(vec![forward()]));
        assert_eq!(ssh.username.as_deref(), Some("admin"));
        assert!(plan.login.transient);
    }
}

#[test]
fn the_sessions_own_protocol_connects_it_as_stored() {
    let session = ssh_session(None);
    let dir = saved(&session);
    let plan = one_time(&session, ProfileProtocol::Ssh, None)
        .plan(Some(dir.path()), &profiles())
        .expect("a plan");
    assert_eq!(plan.target, PlanTarget::Session(Box::new(session)));
}

#[test]
fn another_family_connects_like_a_quick_connect_on_its_standard_port() {
    let session = ssh_session(None);
    let dir = saved(&session);
    for (protocol, quick_protocol, port) in [
        (ProfileProtocol::Rdp, QuickProtocol::Rdp, 3389),
        (ProfileProtocol::Vnc, QuickProtocol::Vnc, 5900),
        (ProfileProtocol::Ftp, QuickProtocol::Ftp, 21),
        (ProfileProtocol::Telnet, QuickProtocol::Telnet, 23),
    ] {
        let plan = one_time(&session, protocol, None)
            .plan(Some(dir.path()), &profiles())
            .expect("a plan");

        assert_eq!(
            plan.target,
            PlanTarget::Quick {
                request: QuickConnect {
                    protocol: quick_protocol,
                    username: Some("admin".into()),
                    host: "core.lan".into(),
                    port,
                    port_typed: false,
                },
                scp: false,
            },
            "{protocol:?} leaves the session's port 2222, jump host and forwards"
        );
        assert_eq!(plan.protocol(), protocol);
        assert_eq!(plan.saved_id(), None);
        assert!(
            plan.login.transient,
            "a saved session's one-time tab is never restored"
        );
    }
}

#[test]
fn a_quick_connect_given_another_protocol_takes_its_standard_port() {
    let request = quick(QuickProtocol::Ssh, 2222);
    let with = |protocol| OneTimeConnect {
        origin: OneTimeOrigin::Quick(request.clone()),
        with: ConnectOverride {
            protocol,
            credential: Some(typed("ops")),
        },
    };

    let plan = with(Some(ProfileProtocol::Vnc))
        .plan(None, &profiles())
        .expect("a plan");
    let PlanTarget::Quick { request: vnc, .. } = &plan.target else {
        panic!("a quick plan");
    };
    assert_eq!(
        (vnc.protocol, vnc.port, vnc.port_typed),
        (QuickProtocol::Vnc, 5900, false)
    );
    assert_eq!(vnc.username.as_deref(), Some("ops"));

    for protocol in [None, Some(ProfileProtocol::Ssh)] {
        let plan = with(protocol).plan(None, &profiles()).expect("a plan");
        assert_eq!(
            plan.target,
            PlanTarget::Quick {
                request: request.clone(),
                scp: false
            },
            "its own protocol keeps the typed port"
        );
        assert!(
            !plan.login.transient,
            "a quick tab is restored like any other"
        );
    }
}

#[test]
fn serial_and_the_local_shell_are_never_targets() {
    let session = ssh_session(None);
    let dir = saved(&session);
    for protocol in [ProfileProtocol::Serial, ProfileProtocol::LocalShell] {
        assert!(!ConnectOverride::is_target(protocol));
        assert!(matches!(
            one_time(&session, protocol, None).plan(Some(dir.path()), &profiles()),
            Err(SpecError::Unsupported(_))
        ));
    }
}

#[test]
fn planning_leaves_the_saved_session_file_as_it_was() {
    let session = ssh_session(Some(CredentialChoice::Use(CredentialRef::random())));
    let dir = saved(&session);
    let files = || {
        let mut files: Vec<_> = walkdir(dir.path())
            .into_iter()
            .map(|path| {
                let bytes = std::fs::read(&path).expect("read");
                (path, bytes)
            })
            .collect();
        files.sort();
        files
    };
    let before = files();

    for protocol in [ProfileProtocol::Sftp, ProfileProtocol::Rdp] {
        let plan = one_time(&session, protocol, Some(typed("root")))
            .plan(Some(dir.path()), &profiles())
            .expect("a plan");
        if let PlanTarget::Session(clone) = plan.target {
            let _ = ConnectSpec::from_session(
                &clone,
                &profiles(),
                &std::collections::HashMap::<SessionId, Session>::new(),
                &ProxyMode::System,
                false,
            )
            .map(|spec| spec.with_one_time(plan.login));
        }
    }

    assert_eq!(files(), before);
}

fn walkdir(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walkdir(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn ssh_spec(session: &Session, login: OneTimeLogin) -> ConnectSpec {
    let mut session = session.clone();
    if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
        ssh.proxy = None;
    }
    ConnectSpec::from_session(
        &session,
        &profiles(),
        &std::collections::HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("a spec")
    .with_one_time(login)
}

fn login(credential: Option<EnteredCredential>) -> OneTimeLogin {
    OneTimeLogin {
        credential,
        transient: true,
        unsaved: None,
        source: None,
    }
}

#[test]
fn the_chosen_credential_wins_over_the_sessions() {
    let own = CredentialRef::random();
    let chosen = CredentialRef::random();
    let session = ssh_session(Some(CredentialChoice::Use(own)));

    let spec = ssh_spec(&session, login(Some(EnteredCredential::Saved(chosen))));
    let Target::Ssh(ssh) = &spec.target else {
        panic!("an SSH spec")
    };
    assert_eq!(ssh.credential, Some(chosen));
    assert!(spec.typed_sign_in().is_none());

    let spec = ssh_spec(&session, login(Some(typed("root"))));
    let Target::Ssh(ssh) = &spec.target else {
        panic!("an SSH spec")
    };
    assert_eq!(ssh.credential, None, "the typed password signs in instead");
    assert_eq!(spec.username(), Some("root"), "as the typed user");
    assert!(matches!(
        spec.typed_sign_in(),
        Some(EnteredCredential::Password { .. })
    ));

    let spec = ssh_spec(&session, login(None));
    let Target::Ssh(ssh) = &spec.target else {
        panic!("an SSH spec")
    };
    assert_eq!(
        ssh.credential,
        Some(own),
        "no override signs in as the session does"
    );
    assert_eq!(spec.username(), Some("admin"));
}

#[test]
fn no_key_title_or_debug_names_the_typed_secret() {
    let session = ssh_session(None);
    let dir = saved(&session);
    for protocol in [ProfileProtocol::Ssh, ProfileProtocol::Rdp] {
        let plan = one_time(&session, protocol, Some(typed("root")))
            .plan(Some(dir.path()), &profiles())
            .expect("a plan");
        assert!(!format!("{plan:?}").contains(SECRET));
        let saved = plan.login.to_saved_session().expect("a session to save");
        assert!(!format!("{saved:?}").contains(SECRET));
        assert_eq!(
            saved.protocol.credential_unit(),
            &Some(CredentialChoice::None),
            "a typed secret is never saved"
        );
    }
    let spec = ssh_spec(&session, login(Some(typed("root"))));
    for text in [
        spec.key.to_string(),
        spec.title.clone(),
        format!("{spec:?}"),
    ] {
        assert!(!text.contains(SECRET), "{text}");
    }
    assert_eq!(spec.key, SessionKey::Saved(session.id));
}

#[test]
fn a_held_one_time_connect_is_taken_back_once() {
    let session = ssh_session(None);
    let mut queue = OneTimeQueue::default();
    let first = queue.hold(one_time(&session, ProfileProtocol::Rdp, None));
    let second = queue.hold(one_time(&session, ProfileProtocol::Vnc, None));
    assert_ne!(first, second);
    assert_eq!(
        queue.take(second).map(|request| request.with.protocol),
        Some(Some(ProfileProtocol::Vnc))
    );
    assert!(queue.take(second).is_none());
    assert!(queue.take(first).is_some());
}
