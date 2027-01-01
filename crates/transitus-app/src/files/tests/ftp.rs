//! FTP and FTPS file-manager tabs against transitus-ftp's scripted test server: sign-in from
//! the vault, the password prompt and a refused sign-in, the plain-FTP warning, the certificate
//! question (reject, trust once, remember, changed), a quick connect that never signs in
//! unencrypted, a transfer that resumes after its data connection dropped, and a credential
//! inherited from a profile that waits for the certificate or the cleartext opt-in.

use std::collections::VecDeque;
use std::sync::Mutex;

use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, FtpProtocolProfile, FtpSecurity, FtpSessionConfig};
use transitus_core::profiles::Profiles;
use transitus_ftp::{
    CertificateTrust, Fingerprint, MemoryPinStore, PinStore, TrustDecision, UNENCRYPTED_WARNING,
};
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use self::server::{CutAfter, FtpServer, Options, PASSWORD, Security, TestCert, USER, noise};
use super::*;
use crate::session::spec::Target;

#[path = "../../../../transitus-ftp/tests/common/mod.rs"]
pub(super) mod server;

/// A harness that asks FTP questions through the dialogs it answers: `password` for a password
/// prompt (cancel without one), the certificate as `certificate_answer` says.
fn ftp_harness(password: Option<&str>) -> Harness {
    ftp_harness_verifying(password, Arc::new(PinnedHostKeys::new(None)))
}

/// [`ftp_harness`] that checks the host keys of jump hosts with `verifier`.
fn ftp_harness_verifying(password: Option<&str>, verifier: Arc<dyn HostKeyVerifier>) -> Harness {
    let (hub, rx) = PromptHub::new();
    let connector = SystemConnector {
        env: ConnectEnv {
            data_dir: None,
            verifier,
            prompter: Arc::new(hub.clone()),
            auth: AuthFactory {
                sources: AuthSources::prompts_only(),
                vault: VaultSlot::default(),
                unlock: None,
                counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
                pkcs11_module: Shared::default(),
            },
            serial_ports: SerialPorts::Fake(FakeBackend::new()),
            local_shells: crate::session::transports::LocalShells::System,
            chain_probe: ResourceProbe::new(),
            rules: AlgorithmRules::default().into(),
            knock_forbidden: Shared::default(),
            x11_prompt_timeout: TRUSTED_PROMPT_TIMEOUT,
            tunnel_warnings: Default::default(),
        },
    };
    let mut h = Harness::new(connector).answering(rx, password);
    h.sessions.set_prompt_hub(hub);
    h
}

/// A rig whose FTP tabs trust only the certificates pinned in `pins`.
pub(super) fn ftp_rig(password: Option<&str>, pins: &Arc<MemoryPinStore>) -> Rig {
    let mut rig = Rig::with(ftp_harness(password));
    let pins: Arc<dyn PinStore> = pins.clone();
    rig.files
        .use_ftp_trust(Arc::new(CertificateTrust::pins_only(pins)));
    rig
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ftp_file_tab_builds_its_queue_with_the_session_limit() {
    let server = FtpServer::start(Options::plain()).await;
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
    let config = FtpSessionConfig {
        transfer_limit: transitus_core::model::TransferLimit::limited(3),
        ..saved_config(&server, FtpSecurity::Plain, Some(USER), None)
    };

    let tab = rig.open(saved_from(config), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.queue(tab).max_concurrent().map(|n| n.get()), Some(3));
}

/// A saved FTP session of `server`.
pub(super) fn saved(
    server: &FtpServer,
    security: FtpSecurity,
    username: Option<&str>,
    credential: Option<CredentialRef>,
) -> ConnectSpec {
    saved_from(saved_config(server, security, username, credential))
}

fn saved_config(
    server: &FtpServer,
    security: FtpSecurity,
    username: Option<&str>,
    credential: Option<CredentialRef>,
) -> FtpSessionConfig {
    FtpSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(server.addr.port()),
        security: Some(security),
        username: username.map(str::to_owned),
        credential: credential.map(Into::into),
        ..Default::default()
    }
}

fn saved_from(config: FtpSessionConfig) -> ConnectSpec {
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "files".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ftp(config),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("ftp spec")
}

fn endpoint(server: &FtpServer) -> String {
    format!("127.0.0.1:{}", server.addr.port())
}

impl Rig {
    fn queue(&self, tab: TabId) -> TransferQueue {
        self.tab(tab)
            .and_then(FilesTab::queue)
            .expect("queue")
            .clone()
    }

    fn reconnect(&mut self, tab: TabId) {
        let _ = self.files.reconnect(
            tab,
            &mut self.h.sessions,
            &self.h.effective,
            &self.h.locked,
            &mut self.h.windows,
        );
    }

    /// Delivers the connection reports that are already waiting.
    fn deliver(&mut self) {
        while let Ok(message) = self.hub.try_recv() {
            drop(self.files.update(message, &mut self.h.windows));
        }
    }

    /// The reason `tab` is down, once it is.
    async fn down_reason(&mut self, tab: TabId) -> LinkFailure {
        self.until(tab, |status| matches!(status, Status::Down(Some(_))))
            .await;
        match self.tab(tab).map(FilesTab::status) {
            Some(Status::Down(Some(failure))) => failure.clone(),
            other => panic!("not down: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_ftp_tab_asks_for_its_password_warns_lists_and_downloads() {
    let server = FtpServer::start(Options::plain()).await;
    server.fs.add_file("/hello.txt", b"hello over ftp");
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
    let spec = saved(&server, FtpSecurity::Plain, Some(USER), None);
    assert_eq!(spec.files, Some(FileProtocol::Ftp));

    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;
    let files = rig.tab(tab).expect("tab");
    assert_eq!(files.warnings(), [UNENCRYPTED_WARNING.message.to_owned()]);
    assert_eq!(files.identity(), None, "plain FTP has no certificate");
    let details = files.details();
    let security = details
        .lines_of(strings::SESSION_DETAILS_SECURITY)
        .expect("security rows");
    assert_eq!(
        security,
        [strings::session_detail_row(
            strings::SESSION_DETAIL_TRANSPORT,
            strings::SESSION_DETAIL_UNENCRYPTED
        )]
    );
    assert!(
        !crate::credential_origin::probe::texts(files.view())
            .iter()
            .any(|text| text.contains(UNENCRYPTED_WARNING.message)),
        "the warning is the status bar pill's, not a line of the tab"
    );
    assert!(
        files.status_words().starts_with("FTP - alice@"),
        "{}",
        files.status_words()
    );
    assert_eq!(rig.h.prompts_answered, 1, "the password was asked for");
    assert_eq!(rig.h.certificates_answered, 0);

    rig.load(tab).await;
    assert!(
        rig.names(tab, Side::Remote)
            .contains(&"hello.txt".to_owned())
    );
    rig.download(tab, "hello.txt").await;
    let id = rig.jobs(tab)[0].id;
    assert_eq!(rig.jobs(tab)[0].protocol, TransferProtocol::Ftp);
    assert_eq!(
        bounded(rig.queue(tab).wait(id)).await.map(|job| job.state),
        Some(TransferState::Completed)
    );
    assert_eq!(
        std::fs::read(rig.local.path().join("hello.txt")).unwrap(),
        b"hello over ftp"
    );
    assert!(server.log().contains(&format!("USER {USER}")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_download_cut_off_mid_way_resumes_from_its_part() {
    let server = FtpServer::start(Options::plain()).await;
    let data = noise(300_000, 7);
    server.fs.add_file("/big.bin", &data);
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
    let tab = rig.open(saved(&server, FtpSecurity::Plain, Some(USER), None), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    rig.load(tab).await;

    server.cut_next_transfer(CutAfter(100_000));
    rig.download(tab, "big.bin").await;
    bounded(async {
        while !rig.jobs(tab).first().is_some_and(TransferJob::resumable) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let job = rig.jobs(tab)[0].clone();
    assert!(!rig.local.path().join("big.bin").exists());

    rig.send(tab, Browser::Resume(job.id)).await;
    assert_eq!(
        bounded(rig.queue(tab).wait(job.id))
            .await
            .map(|job| job.state),
        Some(TransferState::Completed)
    );
    assert!(std::fs::read(rig.local.path().join("big.bin")).unwrap() == data);
    let rest = format!("REST {}", job.bytes_done);
    assert!(server.log().contains(&rest), "{:?}", server.log());
    rig.deliver();
    assert_eq!(
        rig.tab(tab).map(FilesTab::status),
        Some(&Status::Connected),
        "a failed data connection is not a lost session"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_sign_in_asks_again_and_a_reconnect_asks_for_the_login_again() {
    let server = FtpServer::start(Options::plain()).await;
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.auth_answers = VecDeque::from([
        vec!["wrong".to_owned()],
        vec![USER.to_owned(), PASSWORD.to_owned()],
    ]);
    let tab = rig.open(saved(&server, FtpSecurity::Plain, Some("bob"), None), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(
        rig.h.prompts_answered, 2,
        "password, then user name and password"
    );
    assert_eq!(rig.h.auth_asked.len(), 2);
    assert_eq!(rig.h.auth_asked[0].name, strings::FTP_SIGN_IN);
    assert_eq!(rig.h.auth_asked[0].instructions, "");
    assert_eq!(rig.h.auth_asked[1].name, strings::FTP_RETRY_TITLE);
    assert_eq!(
        rig.h.auth_asked[1].instructions,
        strings::ftp_retry_instructions("bob")
    );
    assert_eq!(server.count("PASS"), 2);
    assert!(server.log().contains(&"USER bob".to_owned()));
    assert!(server.log().contains(&format!("USER {USER}")));

    // The login typed for that connect is not kept: the reconnect asks again, and nobody answers.
    rig.files.disconnect(tab, &mut rig.h.windows);
    rig.reconnect(tab);
    assert_eq!(
        rig.down_reason(tab).await.detail(),
        strings::FTP_SIGN_IN_CANCELLED
    );
    assert_eq!(rig.h.auth_asked.len(), 3, "the reconnect asks to sign in");
    assert_eq!(rig.h.auth_asked[2].name, strings::FTP_SIGN_IN);
    assert_eq!(
        server.count("PASS"),
        2,
        "the typed login was not sent again"
    );

    // Without an answer the sign-in is cancelled and the tab says so.
    let other = rig.open(saved(&server, FtpSecurity::Plain, Some(USER), None), None);
    assert_eq!(
        rig.down_reason(other).await.detail(),
        strings::FTP_SIGN_IN_CANCELLED
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_vault_credential_signs_in_without_a_prompt() {
    let server = FtpServer::start(Options::plain()).await;
    let dir = tempfile::tempdir().expect("vault folder");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())))
        .with_username(USER)
        .expect("username");
    vault.put_entry(&entry).expect("credential");
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.sessions.set_vault(Arc::new(Mutex::new(vault)), None);

    let tab = rig.open(
        saved(&server, FtpSecurity::Plain, None, Some(entry.id)),
        None,
    );
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(rig.h.prompts_answered, 0);
    assert!(server.log().contains(&format!("USER {USER}")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_certificate_is_asked_about_rejected_or_trusted_for_the_session() {
    let cert = TestCert::generate();
    let server = FtpServer::start(Options::tls(Security::Explicit, &cert)).await;
    let pins = Arc::new(MemoryPinStore::default());
    let mut rig = ftp_rig(Some(PASSWORD), &pins);
    let spec = saved(&server, FtpSecurity::ExplicitTls, Some(USER), None);

    // The password is answered at once; the certificate question stays open and marks the
    // connecting tab as waiting.
    let tab = rig.open(spec, None);
    bounded(async {
        loop {
            rig.h.pump();
            let waiting = rig
                .files
                .connecting(&rig.h.windows)
                .any(|(connecting, spec)| connecting == tab && rig.h.sessions.waits_on(spec));
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    rig.h.certificate_answer = Some(TrustDecision::Reject);
    let failure = rig.down_reason(tab).await;
    assert!(failure.detail().contains("rejected"), "{failure:?}");
    assert_eq!(
        failure.sentence(),
        FailureCause::CertificateUntrusted.sentence(),
        "a certificate wording, not the SSH host key one"
    );
    assert_eq!(rig.h.certificates_answered, 1);
    assert_eq!(
        server.count("USER"),
        0,
        "nothing signs in over an untrusted TLS"
    );

    rig.h.certificate_answer = Some(TrustDecision::AcceptOnce);
    rig.reconnect(tab);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(rig.h.certificates_answered, 2);
    let files = rig.tab(tab).expect("tab");
    assert!(files.warnings().is_empty(), "FTPS has no warning");
    assert!(files.status_words().starts_with("FTPS - "));
    let certificate = format!("{:?}", Fingerprint::of(&cert.der));
    assert_eq!(files.identity(), Some(certificate.as_str()));
    assert!(
        files
            .details()
            .lines_of(strings::SESSION_DETAILS_SECURITY)
            .expect("security rows")
            .contains(&strings::session_detail_row(
                strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT,
                &certificate
            ))
    );
    assert_eq!(pins.pinned(&endpoint(&server)).expect("pins"), None);

    rig.files.disconnect(tab, &mut rig.h.windows);
    rig.reconnect(tab);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(rig.h.certificates_answered, 2, "trusted for the session");
    let certificate = format!("{:?}", Fingerprint::of(&cert.der));
    assert_eq!(
        rig.tab(tab).expect("tab").identity(),
        Some(certificate.as_str()),
        "the identity is replaced by the reconnect, not lost"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_certificate_is_never_trusted_once_and_an_update_pins_it() {
    let cert = TestCert::generate();
    let server = FtpServer::start(Options::tls(Security::Implicit, &cert)).await;
    let pins = Arc::new(MemoryPinStore::default());
    pins.pin(&endpoint(&server), Fingerprint::of(b"the old certificate"))
        .expect("pin");
    let mut rig = ftp_rig(Some(PASSWORD), &pins);
    rig.h.certificate_answer = Some(TrustDecision::AcceptOnce);

    let tab = rig.open(
        saved(&server, FtpSecurity::ImplicitTls, Some(USER), None),
        None,
    );
    assert!(rig.down_reason(tab).await.detail().contains("rejected"));
    assert_eq!(rig.h.certificates_answered, 1);

    rig.h.certificate_answer = Some(TrustDecision::AcceptAndStore);
    rig.reconnect(tab);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(
        pins.pinned(&endpoint(&server)).expect("pins"),
        Some(cert.fingerprint())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_ftp_connect_requires_tls_and_never_sends_the_password_in_clear() {
    let server = FtpServer::start(Options::plain()).await;
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
    let spec = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Ftp,
            username: Some(USER.into()),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("quick ftp");

    let tab = rig.open(spec, None);
    assert!(rig.down_reason(tab).await.detail().contains("refused TLS"));
    assert_eq!(server.count("AUTH"), 1);
    assert_eq!(server.count("USER"), 0);
    assert_eq!(server.count("PASS"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_vanishes_takes_the_tab_down_with_a_reconnect() {
    let server = FtpServer::start(Options::plain()).await;
    server.fs.add_file("/hello.txt", b"hello over ftp");
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
    let tab = rig.open(saved(&server, FtpSecurity::Plain, Some(USER), None), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    rig.load(tab).await;

    server.stop().await;
    // The first refresh finds the pooled connection dead, which alone loses nothing; the
    // second needs a new connection and the server is not there.
    rig.send(tab, Browser::Refresh(Side::Remote)).await;
    rig.deliver();
    assert_eq!(rig.tab(tab).map(FilesTab::status), Some(&Status::Connected));
    rig.send(tab, Browser::Refresh(Side::Remote)).await;
    let failure = rig.down_reason(tab).await;
    assert!(failure.detail().contains("cannot connect"), "{failure:?}");
    assert_eq!(failure.sentence(), FailureCause::Refused.sentence());
    let files = rig.tab(tab).expect("tab");
    let words = files.status_words();
    assert!(words.contains(failure.sentence()), "{words}");
    assert!(!words.contains(failure.detail()), "{words}");

    // Reconnect is offered (the status line shows it for every down tab) and tries again.
    rig.reconnect(tab);
    assert_eq!(
        rig.tab(tab).map(FilesTab::status),
        Some(&Status::Connecting)
    );
    assert!(
        rig.down_reason(tab)
            .await
            .detail()
            .contains("cannot connect"),
        "the server is still gone"
    );
}

/// A vault holding the test server's login as one credential (user name and password).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ftp_connect_names_the_port_nothing_answered_on() {
    let server = FtpServer::start(Options::plain()).await;
    let spec = saved(&server, FtpSecurity::Plain, Some(USER), None);
    let at = Endpoint {
        host: "127.0.0.1".into(),
        port: server.addr.port(),
    };
    server.stop().await;
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());

    let tab = rig.open(spec, None);
    let failure = rig.down_reason(tab).await;

    assert_eq!(
        failure.sentence(),
        FailureCause::Refused.sentence_at(Some(&at))
    );
    assert!(failure.detail().contains("cannot connect"), "{failure:?}");
}

fn stored_login() -> (tempfile::TempDir, Arc<Mutex<Vault>>, CredentialRef) {
    let dir = tempfile::tempdir().expect("vault folder");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(PASSWORD.to_owned())))
        .with_username(USER)
        .expect("username");
    vault.put_entry(&entry).expect("credential");
    (dir, Arc::new(Mutex::new(vault)), entry.id)
}

/// The default FTP profile "Uploads", giving `credential` to the sessions that set none.
fn uploads(credential: CredentialRef, opt_in: Option<bool>) -> FtpProtocolProfile {
    let mut profile = FtpProtocolProfile::empty("Uploads".into());
    profile.login.credential = Some(credential.into());
    profile.cleartext.allow_cleartext_credential = opt_in;
    profile
}

/// A saved FTP session of `server` that sets only its `security`, over `profile` stored as the
/// default FTP profile under `dir`.
fn inheriting(
    dir: &std::path::Path,
    server: &FtpServer,
    security: FtpSecurity,
    profile: &FtpProtocolProfile,
) -> ConnectSpec {
    let mut profiles = Profiles::<FtpProtocolProfile>::open(dir).expect("profiles");
    profiles.store.save(profile).expect("save the profile");
    profiles.set_default(Some(profile.id)).expect("default");
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "files".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ftp(FtpSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(server.addr.port()),
            security: Some(security),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    ConnectSpec::from_session(
        &session,
        &crate::session::spec::profiles_in(dir),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("ftp spec")
}

/// The user names the server was sent, in order.
fn users(server: &FtpServer) -> Vec<String> {
    server
        .log()
        .into_iter()
        .filter(|line| line.starts_with("USER"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inherited_credential_is_not_sent_over_plain_ftp_until_the_user_types_one() {
    let server = FtpServer::start(Options::plain()).await;
    let (_vault_dir, vault, credential) = stored_login();
    let data = tempfile::tempdir().expect("data");
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.sessions.set_vault(vault, None);
    rig.h.auth_answers = VecDeque::from([vec![USER.to_owned(), PASSWORD.to_owned()]]);

    let spec = inheriting(
        data.path(),
        &server,
        FtpSecurity::Plain,
        &uploads(credential, None),
    );
    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.h.prompts_answered, 1, "the sign-in was typed");
    assert_eq!(
        users(&server),
        ["USER anonymous", "USER alice"],
        "neither the stored user name nor its password left before the prompt"
    );
    assert_eq!(
        rig.h.notices,
        [strings::inherited_login_withheld("Default (Uploads)")]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_opt_in_sends_an_inherited_credential_over_plain_ftp_and_says_so() {
    let server = FtpServer::start(Options::plain()).await;
    let (_vault_dir, vault, credential) = stored_login();
    let data = tempfile::tempdir().expect("data");
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.sessions.set_vault(vault, None);

    let spec = inheriting(
        data.path(),
        &server,
        FtpSecurity::Plain,
        &uploads(credential, Some(true)),
    );
    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.h.prompts_answered, 0);
    assert_eq!(users(&server), ["USER alice"]);
    assert_eq!(server.count("PASS"), 1);
    assert_eq!(
        rig.h.notices,
        [strings::inherited_login_unencrypted(
            "Default (Uploads)",
            "Default (Uploads)"
        )]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inherited_credential_waits_for_the_certificate_and_the_question_names_it() {
    for (security, tls) in [
        (Security::Explicit, FtpSecurity::ExplicitTls),
        (Security::Implicit, FtpSecurity::ImplicitTls),
    ] {
        let cert = TestCert::generate();
        let server = FtpServer::start(Options::tls(security, &cert)).await;
        let (_vault_dir, vault, credential) = stored_login();
        let data = tempfile::tempdir().expect("data");
        let mut rig = ftp_rig(None, &Arc::default());
        rig.h.sessions.set_vault(vault, None);
        rig.h.certificate_answer = Some(TrustDecision::Reject);

        let tab = rig.open(
            inheriting(data.path(), &server, tls, &uploads(credential, None)),
            None,
        );
        assert!(rig.down_reason(tab).await.detail().contains("rejected"));
        assert_eq!(
            server.count("USER") + server.count("PASS"),
            0,
            "{tls:?}: nothing signs in before the certificate is trusted"
        );
        let asked = rig.h.certificates_asked.first().expect("asked");
        assert_eq!(
            asked.sign_in.as_deref(),
            Some(strings::inherited_sign_in_note(true, "Default (Uploads)").as_str())
        );
        assert!(rig.h.notices.is_empty(), "{tls:?}: FTPS needs no opt-in");

        rig.h.certificate_answer = Some(TrustDecision::AcceptOnce);
        rig.reconnect(tab);
        rig.until(tab, |status| *status == Status::Connected).await;
        assert_eq!(users(&server), ["USER alice"], "{tls:?}");
        assert_eq!(rig.h.prompts_answered, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_certificate_question_of_a_session_set_credential_names_nothing() {
    let cert = TestCert::generate();
    let server = FtpServer::start(Options::tls(Security::Explicit, &cert)).await;
    let mut rig = ftp_rig(Some(PASSWORD), &Arc::default());
    rig.h.certificate_answer = Some(TrustDecision::Reject);

    let tab = rig.open(
        saved(&server, FtpSecurity::ExplicitTls, Some(USER), None),
        None,
    );
    assert!(rig.down_reason(tab).await.detail().contains("rejected"));
    assert_eq!(rig.h.certificates_asked.len(), 1);
    assert_eq!(rig.h.certificates_asked[0].sign_in, None);
}

impl FileSessions {
    /// Tests: FTP tabs trust certificates with `trust`.
    pub fn use_ftp_trust(&mut self, trust: Arc<CertificateTrust>) {
        self.ftp_trust = Some(trust);
    }
}

/// A vault holding a key-file reference and a password, in that order.
fn mixed_vault() -> (
    tempfile::TempDir,
    Arc<Mutex<Vault>>,
    CredentialRef,
    CredentialRef,
) {
    let (dir, vault, password) = stored_login();
    let key = VaultEntry::new(EntryKind::KeyFileRef("/keys/id".into()));
    vault.lock().expect("vault").put_entry(&key).expect("key");
    (dir, vault, key.id, password)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_credential_chosen_at_the_sign_in_prompt_signs_in_with_its_login() {
    let server = FtpServer::start(Options::plain()).await;
    let (_dir, vault, _key, password) = mixed_vault();
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.sessions.set_vault(vault, None);
    rig.h.credential_answer = Some(password);

    let tab = rig.open(saved(&server, FtpSecurity::Plain, Some("bob"), None), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.h.prompts_answered, 1);
    assert!(
        server.log().contains(&format!("USER {USER}")),
        "the credential's user name replaces the typed one"
    );
    assert_eq!(server.count("PASS"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_credential_that_is_not_a_password_fails_the_connect_without_a_login() {
    let server = FtpServer::start(Options::plain()).await;
    let (_dir, vault, key, _password) = mixed_vault();
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.sessions.set_vault(vault, None);
    rig.h.credential_answer = Some(key);

    let tab = rig.open(saved(&server, FtpSecurity::Plain, Some("bob"), None), None);

    assert_eq!(
        rig.down_reason(tab).await.detail(),
        strings::FTP_CREDENTIAL_NOT_PASSWORD
    );
    assert_eq!(rig.h.auth_asked.len(), 1, "it does not ask again");
    assert_eq!(server.count("PASS"), 0, "nothing was sent");
}

/// A quick connect to `server` as `username`, over plain FTP.
fn quick(server: &FtpServer, username: Option<&str>) -> ConnectSpec {
    let mut spec = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Ftp,
            username: username.map(str::to_owned),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("quick ftp");
    let Target::Ftp(target) = &mut spec.target else {
        panic!("an FTP target");
    };
    target.config.security = Some(FtpSecurity::Plain);
    spec
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_connect_without_a_user_offers_the_sign_in_choice() {
    let server = FtpServer::start(Options::plain()).await;
    let mut rig = ftp_rig(None, &Arc::default());
    // The dialog is confirmed as it opens; the refused sign-in after it is cancelled.
    rig.h.auth_answers = VecDeque::from([vec![String::new()]]);

    let tab = rig.open(quick(&server, None), None);
    rig.down_reason(tab).await;

    assert_eq!(rig.h.auth_asked[0].name, strings::FTP_SIGN_IN);
    assert_eq!(rig.h.auth_asked[0].username, "anonymous");
    assert_eq!(users(&server), ["USER anonymous"]);

    let cancelled = rig.open(quick(&server, None), None);
    assert_eq!(
        rig.down_reason(cancelled).await.detail(),
        strings::FTP_SIGN_IN_CANCELLED
    );
    assert_eq!(users(&server).len(), 1, "Cancel signs in as nobody");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn choosing_a_saved_credential_signs_in_with_it() {
    let server = FtpServer::start(Options::plain()).await;
    let (_dir, vault, _key, password) = mixed_vault();
    let mut rig = ftp_rig(None, &Arc::default());
    rig.h.sessions.set_vault(vault, None);
    rig.h.credential_answer = Some(password);

    let tab = rig.open(quick(&server, None), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.h.prompts_answered, 1);
    assert_eq!(users(&server), [format!("USER {USER}")]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_anonymous_session_is_not_asked() {
    let server = FtpServer::start(Options::plain()).await;
    let mut unattended = quick(&server, None);
    unattended.unattended = true;
    for spec in [
        saved(&server, FtpSecurity::Plain, None, None),
        quick(&server, Some("anonymous")),
        unattended,
    ] {
        let mut rig = ftp_rig(None, &Arc::default());
        let before = users(&server).len();
        let tab = rig.open(spec, None);
        rig.down_reason(tab).await;
        assert_eq!(users(&server)[before..], ["USER anonymous"]);
        assert_eq!(
            rig.h.auth_asked[0].name,
            strings::FTP_RETRY_TITLE,
            "only the refusal is asked about"
        );
    }
}

/// A saved plain FTP session of `server` for [`USER`] that goes through the SSH jump host
/// `bastion`.
fn saved_through(server: &FtpServer, bastion: &SshServer) -> ConnectSpec {
    let session = |name: &str, protocol| Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: None,
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let jump = session(
        "bastion",
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(bastion.addr.port()),
            auth_method: Some(SshAuthMethod::Password),
            ..Default::default()
        }),
    );
    let mut config = saved_config(server, FtpSecurity::Plain, Some(USER), None);
    config.proxy = Some(ProxyRef::Session(jump.id).into());
    let target = session("files", ProtocolConfig::Ftp(config));
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();
    ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("chain")
}

/// Opens an FTP tab through a jump host whose host key check warns, answering the sign-in
/// prompts with `answers` and every later prompt with the jump host's password.
async fn open_through_jump_host(answers: &[&[&str]]) -> (Rig, TabId, FtpServer, SshServer) {
    let bastion = SshServer::start().await;
    let server = FtpServer::start(Options::plain()).await;
    let mut h = ftp_harness_verifying(Some(SSH_PASSWORD), Arc::new(WarningVerifier));
    h.auth_answers = answers
        .iter()
        .map(|fields| fields.iter().map(|field| (*field).to_owned()).collect())
        .collect();
    let mut rig = Rig::with(h);
    let tab = rig.open(saved_through(&server, &bastion), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    (rig, tab, server, bastion)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ftp_tab_through_a_jump_host_shows_its_warning_once_after_the_ftp_warning() {
    let (rig, tab, _server, _bastion) = open_through_jump_host(&[&[USER, PASSWORD]]).await;

    assert_eq!(
        rig.tab(tab).expect("tab").warnings(),
        [UNENCRYPTED_WARNING.message.to_owned(), warning_line()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_ftp_sign_in_does_not_repeat_the_jump_host_warning() {
    let (rig, tab, _server, _bastion) =
        open_through_jump_host(&[&[USER, "wrong"], &[SSH_PASSWORD], &[USER, PASSWORD]]).await;

    assert!(
        rig.h
            .auth_asked
            .iter()
            .any(|asked| asked.name == strings::FTP_RETRY_TITLE),
        "the first password was refused"
    );
    assert_eq!(
        rig.tab(tab).expect("tab").warnings(),
        [UNENCRYPTED_WARNING.message.to_owned(), warning_line()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_ftp_tab_shows_no_ssh_warning() {
    let server = FtpServer::start(Options::plain()).await;
    let h = ftp_harness_verifying(Some(PASSWORD), Arc::new(WarningVerifier));
    let mut rig = Rig::with(h);

    let tab = rig.open(saved(&server, FtpSecurity::Plain, Some(USER), None), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(
        rig.tab(tab).expect("tab").warnings(),
        [UNENCRYPTED_WARNING.message.to_owned()]
    );
}
