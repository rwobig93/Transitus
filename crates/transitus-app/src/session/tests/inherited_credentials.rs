//! A credential or user name a session inherits from a protocol profile is used only where the
//! server is checked before anything is sent: always over SSH (named in the host key question),
//! over FTPS, and over plain FTP only with the cleartext opt-in of the session or its profile;
//! Telnet never reads one. What the session sets itself is used as before. Quick connects take
//! a profile's login only over Telnet or FTP with the profile's opt-in.

use std::sync::Arc;

use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialChoice, CredentialRef, FtpProtocolProfile, FtpSecurity, ProtocolConfig,
    SshAuthMethod, SshProtocolProfile, SshSessionConfig, TelnetProtocolProfile,
};
use transitus_core::profiles::protocol::FieldSource;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::hostkey::KnownHostsVerifier;
use transitus_ssh::known_hosts::KnownHostsStore;
use transitus_ssh::verifier::HostKeyVerifier;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::protocol_profiles::{
    bare_ftp, bare_ssh, bare_telnet, quick_in, spec_of, ssh_target, store_profile, store_unpinned,
};
use super::{
    ConnectSpec, Harness, PromptHub, QuickProtocol, Recording, RecordingTransport, SSH_PASSWORD,
    SshServer, TabId, Target, close_tab, is_connected, saved, states_until, system,
};
use crate::credential_origin::{InheritedLogin, InheritedUse, Verdict};
use crate::session::Resolution;
use crate::session::test_support::wait_until;
use crate::session_lock::SessionLock;
use crate::strings;

fn default_profile(name: &str) -> FieldSource {
    FieldSource::DefaultProfile {
        id: transitus_core::model::ProtocolProfileId::random(),
        name: name.into(),
    }
}

/// `inherited` with the profile id left out, to compare against what a test expects.
fn shape(inherited: Option<&InheritedUse>) -> Option<(bool, bool, String, Verdict)> {
    let inherited = inherited?;
    let name = match &inherited.login.from {
        FieldSource::Profile { name, .. } | FieldSource::DefaultProfile { name, .. } => {
            name.clone()
        }
        other => panic!("not a profile: {other:?}"),
    };
    Some((
        inherited.login.credential,
        inherited.login.user_name,
        name,
        inherited.verdict.clone(),
    ))
}

/// Compares two verdicts, the profile ids aside.
fn same_verdict(got: &Verdict, expected: &Verdict) -> bool {
    match (got, expected) {
        (
            Verdict::UseUnencrypted {
                allowed_by: FieldSource::DefaultProfile { name: a, .. },
            },
            Verdict::UseUnencrypted {
                allowed_by: FieldSource::DefaultProfile { name: b, .. },
            },
        ) => a == b,
        (got, expected) => got == expected,
    }
}

#[test]
fn an_ssh_session_uses_its_inherited_login_and_marks_only_what_the_profile_gave() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let mut profile = SshProtocolProfile::empty("Servers".into());
    profile.login.credential = Some(CredentialChoice::Use(credential));
    profile.login.user_name = Some("ops".into());
    store_profile(dir.path(), &profile, true);

    let inheriting = saved("a", ProtocolConfig::Ssh(bare_ssh("a")));
    let spec = spec_of(dir.path(), &inheriting);
    let target = ssh_target(&spec);
    assert_eq!(
        target.credential,
        Some(credential),
        "used: the host key comes first"
    );
    assert_eq!(target.username.as_deref(), Some("ops"));
    let (got_credential, got_name, from, verdict) =
        shape(target.inherited_login.as_ref()).expect("inherited");
    assert!(got_credential && got_name);
    assert_eq!(from, "Servers");
    assert_eq!(verdict, Verdict::Use);

    let own_credential = CredentialRef::random();
    let own = saved(
        "b",
        ProtocolConfig::Ssh(SshSessionConfig {
            credential: Some(CredentialChoice::Use(own_credential)),
            username: Some("me".into()),
            ..bare_ssh("b")
        }),
    );
    let spec = spec_of(dir.path(), &own);
    assert_eq!(ssh_target(&spec).credential, Some(own_credential));
    assert_eq!(ssh_target(&spec).inherited_login, None, "the session's own");

    let own_credential_only = saved(
        "c",
        ProtocolConfig::Ssh(SshSessionConfig {
            credential: Some(CredentialChoice::Use(own_credential)),
            ..bare_ssh("c")
        }),
    );
    let spec = spec_of(dir.path(), &own_credential_only);
    let (got_credential, got_name, _, _) =
        shape(ssh_target(&spec).inherited_login.as_ref()).expect("the user name is inherited");
    assert!(!got_credential && got_name);
}

#[test]
fn plain_ftp_withholds_an_inherited_login_unless_the_session_or_its_profile_opts_in() {
    let credential = CredentialRef::random();
    for profile_opt_in in [None, Some(false), Some(true)] {
        for session_opt_in in [None, Some(false), Some(true)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut profile = FtpProtocolProfile::empty("Uploads".into());
            profile.login.credential = Some(CredentialChoice::Use(credential));
            profile.login.user_name = Some("uploader".into());
            profile.cleartext.allow_cleartext_credential = profile_opt_in;
            store_profile(dir.path(), &profile, true);
            let session = saved(
                "files",
                ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
                    security: Some(FtpSecurity::Plain),
                    allow_cleartext_credential: session_opt_in,
                    ..bare_ftp("files.lan")
                }),
            );
            let case = format!("profile {profile_opt_in:?}, session {session_opt_in:?}");

            let spec = spec_of(dir.path(), &session);
            let Target::Ftp(target) = &spec.target else {
                panic!("{spec:?}");
            };
            let allowed_by = match (session_opt_in, profile_opt_in) {
                (Some(true), _) => Some(FieldSource::Session),
                (None, Some(true)) => Some(default_profile("Uploads")),
                _ => None,
            };
            let login = (
                target.config.credential.and_then(CredentialChoice::id),
                target.config.username.clone(),
            );
            let (_, _, from, verdict) = shape(target.inherited_login.as_ref()).expect("inherited");
            assert_eq!(from, "Uploads", "{case}");
            match allowed_by {
                Some(allowed_by) => {
                    assert_eq!(
                        login,
                        (Some(credential), Some("uploader".to_owned())),
                        "{case}"
                    );
                    assert!(
                        same_verdict(&verdict, &Verdict::UseUnencrypted { allowed_by }),
                        "{case}: {verdict:?}"
                    );
                    let notice =
                        InheritedUse::notice_of(target.inherited_login.as_ref()).expect("a notice");
                    assert!(notice.contains("unencrypted"), "{case}: {notice}");
                }
                None => {
                    assert_eq!(login, (None, None), "{case}: neither is sent");
                    assert_eq!(verdict, Verdict::Withhold, "{case}");
                    assert_eq!(
                        InheritedUse::notice_of(target.inherited_login.as_ref()),
                        Some(strings::inherited_login_withheld("Default (Uploads)")),
                        "{case}"
                    );
                    assert_eq!(
                        InheritedUse::note_of(target.inherited_login.as_ref()),
                        None,
                        "{case}: nothing to name"
                    );
                }
            }
            assert_eq!(spec.credential(), login.0, "{case}");
        }
    }
}

#[test]
fn ftps_uses_an_inherited_login_and_the_opt_in_changes_nothing_there() {
    let credential = CredentialRef::random();
    for security in [FtpSecurity::ExplicitTls, FtpSecurity::ImplicitTls] {
        for opt_in in [None, Some(false), Some(true)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut profile = FtpProtocolProfile::empty("Uploads".into());
            profile.login.credential = Some(CredentialChoice::Use(credential));
            profile.cleartext.allow_cleartext_credential = opt_in;
            store_profile(dir.path(), &profile, true);
            let session = saved(
                "files",
                ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
                    security: Some(security),
                    ..bare_ftp("files.lan")
                }),
            );
            let spec = spec_of(dir.path(), &session);
            let Target::Ftp(target) = &spec.target else {
                panic!("{spec:?}");
            };
            assert_eq!(
                spec.credential(),
                Some(credential),
                "{security:?} {opt_in:?}"
            );
            let inherited = target.inherited_login.as_ref().expect("inherited");
            assert_eq!(inherited.verdict, Verdict::Use, "{security:?} {opt_in:?}");
            assert_eq!(inherited.notice(), None);
            assert_eq!(
                inherited.sign_in_note(),
                Some(strings::inherited_sign_in_note(true, "Default (Uploads)"))
            );
        }
    }
}

#[test]
fn a_session_set_credential_over_plain_ftp_is_sent_as_before() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let session = saved(
        "files",
        ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
            security: Some(FtpSecurity::Plain),
            credential: Some(CredentialChoice::Use(credential)),
            username: Some("me".into()),
            ..bare_ftp("files.lan")
        }),
    );
    let spec = spec_of(dir.path(), &session);
    let Target::Ftp(target) = &spec.target else {
        panic!("{spec:?}");
    };
    assert_eq!(spec.credential(), Some(credential));
    assert_eq!(target.config.username.as_deref(), Some("me"));
    assert_eq!(target.inherited_login, None);
}

/// A vault with one password credential, locked, behind the unlock dialog: reading the
/// credential would ask to unlock it.
fn locked_vault() -> (tempfile::TempDir, SessionLock, CredentialRef) {
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("create vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("secret".to_owned())))
        .with_username("device")
        .expect("username");
    vault.put_entry(&entry).expect("store the credential");
    vault.lock();
    (dir, SessionLock::new(Some(vault)), entry.id)
}

#[test]
fn a_telnet_connect_never_reads_its_inherited_credential() {
    let data = tempfile::tempdir().expect("tempdir");
    let (_vault_dir, lock, credential) = locked_vault();
    let mut telnet = TelnetProtocolProfile::empty("Devices".into());
    telnet.login.credential = Some(CredentialChoice::Use(credential));
    store_profile(data.path(), &telnet, true);
    let mut ssh = SshProtocolProfile::empty("Servers".into());
    ssh.login.credential = Some(CredentialChoice::Use(credential));
    store_profile(data.path(), &ssh, true);
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions.vault = lock.vault_slot();
    h.sessions.unlock = Some(lock.unlock_hub());

    let device = spec_of(
        data.path(),
        &saved("switch", ProtocolConfig::Telnet(bare_telnet("sw.lan"))),
    );
    assert_eq!(
        device.credential(),
        None,
        "the login happens in the terminal"
    );
    assert!(matches!(
        h.sessions.resolve_username(device, false),
        Resolution::Ready(_)
    ));

    // The same credential on an SSH session is read (here: asks to unlock the vault first).
    let server = spec_of(
        data.path(),
        &saved("db", ProtocolConfig::Ssh(bare_ssh("db"))),
    );
    assert!(matches!(
        h.sessions.resolve_username(server, false),
        Resolution::AskUnlock(..)
    ));
}

#[test]
fn a_quick_connect_inherits_a_login_only_over_telnet_or_ftp_with_the_profile_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let credential = CredentialRef::random();
    let mut ssh = SshProtocolProfile::empty("Servers".into());
    ssh.login.credential = Some(CredentialChoice::Use(credential));
    store_profile(dir.path(), &ssh, true);
    let mut telnet = TelnetProtocolProfile::empty("Devices".into());
    telnet.login.credential = Some(CredentialChoice::Use(credential));
    let mut ftp = FtpProtocolProfile::empty("Uploads".into());
    ftp.login.credential = Some(CredentialChoice::Use(credential));
    ftp.ftp.security = Some(FtpSecurity::Plain);
    let ftp_inherited = |spec: &ConnectSpec| match &spec.target {
        Target::Ftp(target) => shape(target.inherited_login.as_ref()),
        other => panic!("{other:?}"),
    };

    store_profile(dir.path(), &telnet, true);
    store_profile(dir.path(), &ftp, true);
    assert_eq!(
        ftp_inherited(&quick_in(dir.path(), QuickProtocol::Ftp, "files.lan")),
        None,
        "no opt-in: origin none, no credential"
    );
    assert_eq!(
        ssh_target(&quick_in(dir.path(), QuickProtocol::Ssh, "db.lan")).inherited_login,
        None
    );

    telnet.cleartext.allow_cleartext_credential = Some(true);
    ftp.cleartext.allow_cleartext_credential = Some(true);
    store_profile(dir.path(), &telnet, true);
    store_profile(dir.path(), &ftp, true);
    let quick_ftp = quick_in(dir.path(), QuickProtocol::Ftp, "files.lan");
    let (got_credential, _, from, verdict) = ftp_inherited(&quick_ftp).expect("inherited");
    assert!(got_credential);
    assert_eq!(from, "Uploads");
    assert!(same_verdict(
        &verdict,
        &Verdict::UseUnencrypted {
            allowed_by: default_profile("Uploads")
        }
    ));
    assert_eq!(quick_ftp.credential(), Some(credential));
    let quick_ssh = quick_in(dir.path(), QuickProtocol::Ssh, "db.lan");
    assert_eq!(
        (
            ssh_target(&quick_ssh).credential,
            &ssh_target(&quick_ssh).inherited_login
        ),
        (None, &None),
        "an SSH default profile never gives a quick connect its credential"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_session_names_its_inherited_user_in_the_host_key_question_before_signing_in() {
    let server = SshServer::start().await;
    let port = server.addr.port();
    let (hub, rx) = PromptHub::new();
    let known = tempfile::tempdir().expect("known hosts");
    let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
        known.path(),
    )));
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(KnownHostsVerifier::new(store, Arc::new(hub.clone())));
    let mut h =
        Harness::new(system(verifier, hub, FakeBackend::new())).answering(rx, Some(SSH_PASSWORD));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    let mut profile = SshProtocolProfile::empty("Lab".into());
    profile.endpoint.port = Some(port);
    profile.login.user_name = Some("alice".into());
    profile.ssh.auth_method = Some(SshAuthMethod::Password);
    store_profile(&dir, &profile, true);
    let session = saved(
        "lab",
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            ..bare_ssh("lab")
        }),
    );
    store_unpinned(&dir, &session, &["port"]);

    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a tab");
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(
        h.host_keys_asked,
        [Some(strings::inherited_sign_in_note(
            false,
            "Default (Lab)"
        ))],
        "the question names the inherited user name"
    );
    assert!(server.log().contains(&"auth:alice".to_owned()));
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[test]
fn the_login_a_profile_gives_is_read_from_the_session_as_stored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("Servers".into());
    profile.login.user_name = Some("ops".into());
    store_profile(dir.path(), &profile, true);
    let profiles = crate::session::spec::profiles_in(dir.path());
    let session = saved("a", ProtocolConfig::Ssh(bare_ssh("a")));

    let stored = InheritedLogin::of(&profiles.resolve(&session)).expect("inherited");
    assert!(stored.user_name && !stored.credential);
    assert_eq!(
        InheritedLogin::of(&profiles.resolve(&profiles.materialise(&session))),
        None,
        "a materialised session looks like it set everything itself"
    );
}

#[test]
fn each_jump_host_that_inherits_its_login_is_marked_for_its_host_key_question() {
    use std::collections::HashMap;

    use transitus_core::model::{ProxyChoice, ProxyRef, Session, SessionId};
    use transitus_core::settings::ProxyMode;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("Servers".into());
    profile.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
    store_profile(dir.path(), &profile, true);
    let via = |session: &Session| Some(ProxyChoice::Via(ProxyRef::Session(session.id)));
    let own = saved(
        "own",
        ProtocolConfig::Ssh(SshSessionConfig {
            credential: Some(CredentialChoice::Use(CredentialRef::random())),
            username: Some("me".into()),
            ..bare_ssh("own")
        }),
    );
    let inheriting = saved(
        "inheriting",
        ProtocolConfig::Ssh(SshSessionConfig {
            proxy: via(&own),
            ..bare_ssh("inheriting")
        }),
    );
    let destination = saved(
        "dest",
        ProtocolConfig::Ssh(SshSessionConfig {
            proxy: via(&inheriting),
            ..bare_ssh("dest")
        }),
    );
    let lookup: HashMap<SessionId, Session> = [&own, &inheriting, &destination]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();

    let spec = ConnectSpec::from_session(
        &destination,
        &crate::session::spec::profiles_in(dir.path()),
        &lookup,
        &ProxyMode::System,
        false,
    )
    .expect("spec");

    let target = ssh_target(&spec);
    assert_eq!(
        target
            .chain
            .as_ref()
            .expect("a chain")
            .hops()
            .iter()
            .map(|hop| hop.host().to_owned())
            .collect::<Vec<_>>(),
        ["own.lan", "inheriting.lan"]
    );
    let marked: Vec<_> = target
        .hop_logins
        .iter()
        .map(|hop| (hop.host.as_str(), hop.port, shape(Some(&hop.login))))
        .collect();
    assert_eq!(marked.len(), 1, "only the inheriting hop: {marked:?}");
    assert_eq!((marked[0].0, marked[0].1), ("inheriting.lan", 22));
    let (credential, user_name, from, verdict) = marked[0].2.clone().expect("inherited");
    assert!(credential && !user_name);
    assert_eq!(from, "Servers");
    assert_eq!(verdict, Verdict::Use);
    assert!(
        target.inherited_login.is_some(),
        "the destination inherits its own"
    );
}
