//! Host key verification end to end: TOFU, changed keys and the override flow, hashed
//! foreign known_hosts, host CAs and strict KEX, against an in-process russh server.

mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64ct::Encoding;
use common::{
    Behavior, TestServer, bounded, drain, ecdsa_p256_key, ed25519_key, password_behavior,
    password_registry,
};
use hmac::{KeyInit, Mac};
use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::{Certificate, PrivateKey, PublicKeyOrCertificate};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_ssh::BoxFuture;
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::SshError;
use transitus_ssh::events::{SshEvent, SshWarning};
use transitus_ssh::hostkey::{
    ChangedHostKey, HostKeyFingerprint, HostKeyPolicy, HostKeyPolicyOverlay, HostKeyPromptRequest,
    HostKeyPromptResponse, HostKeyPrompter, KnownHostsVerifier, NoHostKeyPrompter, OverrideError,
};
use transitus_ssh::known_hosts::{
    HostName, KnownHostsStore, Marker, ReadOnlyKnownHosts, parse_known_hosts,
};
use transitus_ssh::profile::AlgorithmProfile;
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::pty::{PtyRequest, SessionRequest};
use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, PinnedHostKeys};

struct NoopServer;

impl russh::server::Handler for NoopServer {
    type Error = russh::Error;
}

#[derive(Default)]
struct ServerOptions {
    certificates: Vec<Certificate>,
    without_strict_kex: bool,
}

/// A russh server that only completes key exchange with the given host keys.
struct HostServer {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl HostServer {
    async fn start(keys: Vec<PrivateKey>, options: ServerOptions) -> Self {
        let mut preferred = russh::Preferred::default();
        if options.without_strict_kex {
            preferred.kex = preferred
                .kex
                .iter()
                .copied()
                .filter(|k| *k != russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER)
                .collect::<Vec<_>>()
                .into();
        }
        let mut config = russh::server::Config::default();
        config.keys = keys;
        config.certificates = options.certificates;
        config.preferred = preferred;
        config.inactivity_timeout = None;
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(session) = russh::server::run_stream(config, tcp, NoopServer).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self { addr, task }
    }

    fn config(&self) -> SshConnectConfig {
        let mut config = SshConnectConfig::new("127.0.0.1", self.addr.port(), "alice");
        config.connect_timeout = Duration::from_secs(10);
        config
    }

    fn name(&self) -> HostName {
        HostName::new("127.0.0.1", self.addr.port()).unwrap()
    }

    async fn connect(&self, verifier: Arc<dyn HostKeyVerifier>) -> Result<SshClient, SshError> {
        self.connect_with(self.config(), verifier).await
    }

    async fn connect_with(
        &self,
        config: SshConnectConfig,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<SshClient, SshError> {
        let client = bounded(SshClient::connect(config, verifier)).await?;
        let _ = client.disconnect().await;
        Ok(client)
    }
}

impl Drop for HostServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Prompter answering every TOFU prompt the same way (or never) and recording what it saw.
struct RecordingPrompter {
    answer: Option<HostKeyPromptResponse>,
    delay: Duration,
    requests: Mutex<Vec<HostKeyPromptRequest>>,
    changes: Mutex<Vec<ChangedHostKey>>,
}

impl RecordingPrompter {
    fn new(answer: HostKeyPromptResponse) -> Arc<Self> {
        Self::with(Some(answer), Duration::ZERO)
    }

    fn with(answer: Option<HostKeyPromptResponse>, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            answer,
            delay,
            requests: Mutex::default(),
            changes: Mutex::default(),
        })
    }

    fn requests(&self) -> Vec<HostKeyPromptRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn changes(&self) -> Vec<ChangedHostKey> {
        self.changes.lock().unwrap().clone()
    }
}

impl HostKeyPrompter for RecordingPrompter {
    fn confirm_new_host_key<'a>(
        &'a self,
        request: &'a HostKeyPromptRequest,
    ) -> BoxFuture<'a, HostKeyPromptResponse> {
        self.requests.lock().unwrap().push(request.clone());
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            match self.answer {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        })
    }

    fn host_key_changed(&self, change: &ChangedHostKey) {
        self.changes.lock().unwrap().push(change.clone());
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    store: Arc<KnownHostsStore>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
            dir.path(),
        )));
        Self { dir, store }
    }

    fn verifier(&self, prompter: Arc<dyn HostKeyPrompter>) -> KnownHostsVerifier {
        KnownHostsVerifier::new(self.store.clone(), prompter)
    }

    fn store_text(&self) -> String {
        std::fs::read_to_string(self.store.path()).unwrap_or_default()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
}

fn fingerprint(key: &PrivateKey) -> HostKeyFingerprint {
    HostKeyFingerprint::from_key(key.public_key())
}

fn host_key_line(name: &HostName, key: &PrivateKey) -> String {
    transitus_ssh::known_hosts::format_entry(None, name, key.public_key().key_data()).unwrap()
}

fn hashed_line(lookup: &str, key: &PrivateKey) -> String {
    let salt: [u8; 20] = rand::random();
    let mut mac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&salt).unwrap();
    mac.update(lookup.as_bytes());
    let key = transitus_ssh::known_hosts::format_key(key.public_key().key_data()).unwrap();
    format!(
        "|1|{}|{} {key}",
        base64ct::Base64::encode_string(&salt),
        base64ct::Base64::encode_string(&mac.finalize().into_bytes())
    )
}

fn file_state(path: &Path) -> (Vec<u8>, std::time::SystemTime) {
    (
        std::fs::read(path).unwrap(),
        std::fs::metadata(path).unwrap().modified().unwrap(),
    )
}

fn rejection(result: Result<SshClient, SshError>) -> String {
    match result {
        Err(SshError::HostKeyRejected(refusal)) => refusal.reason,
        other => panic!("expected a host key rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn first_seen_key_prompts_exactly_once_and_is_persisted() {
    let host = ed25519_key();
    let server = HostServer::start(vec![host.clone()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));

    server
        .connect(verifier.clone())
        .await
        .expect("first connect");
    let requests = prompter.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(
        (request.host.as_str(), request.port),
        ("127.0.0.1", server.addr.port())
    );
    assert_eq!(request.key_type, "ssh-ed25519");
    assert_eq!(request.fingerprint, fingerprint(&host));
    assert!(request.fingerprint.to_string().starts_with("SHA256:"));
    assert!(request.randomart.starts_with("+--[ED25519 256]--+"));
    assert!(!request.presented_as_certificate);
    assert_eq!(
        fixture.store_text(),
        format!("{}\n", host_key_line(&server.name(), &host))
    );

    // Known now: no second prompt, also for a fresh verifier reading the persisted file.
    server.connect(verifier).await.expect("second connect");
    let fresh = Arc::new(fixture.verifier(prompter.clone()));
    server.connect(fresh).await.expect("fresh verifier");
    assert_eq!(prompter.requests().len(), 1);
}

fn host_key_warnings(events: &mut tokio::sync::broadcast::Receiver<SshEvent>) -> Vec<SshWarning> {
    drain(events)
        .into_iter()
        .filter_map(|event| match event {
            SshEvent::Warning(
                warning @ (SshWarning::HostKeyNotStored(_) | SshWarning::KnownHostsUnreadable(_)),
            ) => Some(warning),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_failed_store_or_an_unreadable_source_warns_but_still_connects() {
    let host = ed25519_key();
    let server = HostServer::start(vec![host.clone()], ServerOptions::default()).await;
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);

    // The store's lock file is a directory: reads work, every write fails.
    let fixture = Fixture::new();
    let store_dir = fixture.store.path().parent().unwrap();
    std::fs::create_dir_all(store_dir.join(".lock")).unwrap();
    let config = server.config();
    let mut events = config.events.subscribe();
    server
        .connect_with(config, Arc::new(fixture.verifier(prompter.clone())))
        .await
        .expect("connects although the accepted key was not stored");
    let warnings = host_key_warnings(&mut events);
    assert!(
        matches!(warnings.as_slice(), [SshWarning::HostKeyNotStored(_)]),
        "{warnings:?}"
    );
    assert_eq!(fixture.store_text(), "");
    assert_eq!(prompter.requests().len(), 1);

    // A key listed in the store is accepted although another source is unreadable.
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&server.name(), host.public_key().key_data())
        .unwrap();
    let unreadable = fixture.path("unreadable_known_hosts");
    std::fs::create_dir(&unreadable).unwrap();
    let verifier = fixture
        .verifier(prompter.clone())
        .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&unreadable)));
    let config = server.config();
    let mut events = config.events.subscribe();
    server
        .connect_with(config, Arc::new(verifier))
        .await
        .expect("a positively listed key still connects");
    let warnings = host_key_warnings(&mut events);
    assert!(
        matches!(warnings.as_slice(), [SshWarning::KnownHostsUnreadable(_)]),
        "{warnings:?}"
    );
    assert_eq!(prompter.requests().len(), 1);
}

#[tokio::test]
async fn declined_once_only_or_headless_prompts_do_not_persist() {
    let server = HostServer::start(vec![ed25519_key()], ServerOptions::default()).await;
    let fixture = Fixture::new();

    let once = RecordingPrompter::new(HostKeyPromptResponse::AcceptOnce);
    server
        .connect(Arc::new(fixture.verifier(once.clone())))
        .await
        .expect("accept once");
    assert_eq!(fixture.store_text(), "");

    let reject = RecordingPrompter::new(HostKeyPromptResponse::Reject);
    let reason = rejection(server.connect(Arc::new(fixture.verifier(reject))).await);
    assert!(reason.contains("was not accepted"), "{reason}");

    let reason = rejection(
        server
            .connect(Arc::new(fixture.verifier(Arc::new(NoHostKeyPrompter))))
            .await,
    );
    assert!(reason.contains("no interactive user"), "{reason}");

    let tofu_off = HostKeyPolicyOverlay {
        tofu: Some(false),
        ..HostKeyPolicyOverlay::default()
    };
    let none = HostKeyPolicyOverlay::default();
    let confirm = RestrictedSetting::ConfirmNewHosts;
    for (policy, by, names) in [
        (
            HostKeyPolicy::resolve(&tofu_off, &none),
            Restriction::user(confirm),
            "the global setting Confirm new hosts does not allow new hosts",
        ),
        (
            HostKeyPolicy::resolve(&none, &tofu_off),
            Restriction::admin(confirm),
            "the administrator policy (Confirm new hosts) does not allow new hosts",
        ),
    ] {
        let strict = fixture
            .verifier(RecordingPrompter::new(
                HostKeyPromptResponse::AcceptAndStore,
            ))
            .with_policy(policy);
        match server.connect(Arc::new(strict)).await {
            Err(SshError::HostKeyRejected(refusal)) => {
                assert!(refusal.reason.contains(names), "{refusal}");
                assert_eq!(refusal.by, Some(by));
            }
            other => panic!("expected a host key rejection, got {other:?}"),
        }
    }
    assert_eq!(fixture.store_text(), "");
}

#[tokio::test]
async fn an_unanswered_prompt_times_out_even_though_the_connect_timeout_is_paused() {
    let server = HostServer::start(vec![ed25519_key()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    let prompter = RecordingPrompter::with(None, Duration::ZERO);
    // The prompt outlasts the connect timeout, so only a paused connect timeout lets the
    // prompt run out first.
    let prompt_timeout = Duration::from_secs(4);
    let mut config = server.config();
    config.connect_timeout = Duration::from_secs(3);
    let verifier = fixture
        .verifier(prompter.clone())
        .with_prompt_timeout(prompt_timeout);
    let started = std::time::Instant::now();
    let reason = rejection(server.connect_with(config, Arc::new(verifier)).await);
    assert!(reason.contains("no answer"), "{reason}");
    assert!(started.elapsed() >= prompt_timeout);
    assert_eq!(prompter.requests().len(), 1);
}

#[tokio::test]
async fn concurrent_first_connections_share_one_prompt() {
    let host = ed25519_key();
    let server = HostServer::start(vec![host], ServerOptions::default()).await;
    let fixture = Fixture::new();
    let prompter = RecordingPrompter::with(
        Some(HostKeyPromptResponse::AcceptAndStore),
        Duration::from_millis(200),
    );
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(fixture.verifier(prompter.clone()));
    let (a, b) = tokio::join!(
        server.connect(verifier.clone()),
        server.connect(verifier.clone())
    );
    a.expect("first");
    b.expect("second");
    assert_eq!(prompter.requests().len(), 1);
    assert_eq!(fixture.store_text().lines().count(), 1);
}

#[tokio::test]
async fn a_malformed_entry_for_the_host_blocks_tofu() {
    let server = HostServer::start(vec![ed25519_key()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    std::fs::create_dir_all(fixture.store.path().parent().unwrap()).unwrap();
    std::fs::write(
        fixture.store.path(),
        format!("{} ssh-ed25519 AAAAtruncated\n", server.name().lookup()),
    )
    .unwrap();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let reason = rejection(
        server
            .connect(Arc::new(fixture.verifier(prompter.clone())))
            .await,
    );
    assert!(reason.contains("malformed"), "{reason}");
    assert!(prompter.requests().is_empty());
}

#[tokio::test]
async fn a_changed_key_is_refused_and_only_the_override_flow_reconnects() {
    let (old, new) = (ed25519_key(), ed25519_key());
    let server = HostServer::start(vec![new.clone()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&server.name(), old.public_key().key_data())
        .unwrap();
    // Even a prompter that accepts everything is never asked about a changed key.
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));

    let reason = rejection(server.connect(verifier.clone()).await);
    assert!(reason.contains("CHANGED"), "{reason}");
    assert!(reason.contains(&fingerprint(&new).to_string()), "{reason}");
    assert!(reason.contains(&fingerprint(&old).to_string()), "{reason}");
    assert!(
        prompter.requests().is_empty(),
        "no TOFU prompt for a change"
    );
    let changes = prompter.changes();
    assert_eq!(changes.len(), 1);
    let change = verifier
        .pending_change("127.0.0.1", server.addr.port())
        .expect("pending change");
    assert_eq!(change, changes[0]);
    assert_eq!(change.presented_fingerprint(), fingerprint(&new));
    assert!(change.same_key_type());
    assert_eq!(change.known().len(), 1);
    assert_eq!(change.known()[0].fingerprint, fingerprint(&old));

    // Retrying without the override is still refused, whatever the policy.
    let permissive = Arc::new(
        fixture
            .verifier(prompter.clone())
            .with_policy(HostKeyPolicy {
                tofu: true,
                strict_kex_required: false,
                allow_legacy_hostkey_algos: true,
                ..HostKeyPolicy::default()
            }),
    );
    rejection(server.connect(permissive).await);

    // Override with the wrong fingerprint (the old key's) changes nothing.
    let before = fixture.store_text();
    let err = verifier
        .override_changed_key(&change, &fingerprint(&old).to_string())
        .await
        .unwrap_err();
    assert!(matches!(err, OverrideError::FingerprintMismatch), "{err}");
    assert_eq!(fixture.store_text(), before);
    rejection(server.connect(verifier.clone()).await);

    // The explicit flow with the independently verified fingerprint replaces the key.
    let outcome = verifier
        .override_changed_key(&change, &fingerprint(&new).to_string())
        .await
        .expect("override");
    assert_eq!(outcome.store.removed, 1);
    assert!(outcome.store.appended);
    assert!(outcome.still_trusted_elsewhere.is_empty());
    assert_eq!(
        fixture.store_text(),
        format!("{}\n", host_key_line(&server.name(), &new))
    );
    assert!(
        verifier
            .pending_change("127.0.0.1", server.addr.port())
            .is_none()
    );
    server.connect(verifier.clone()).await.expect("reconnect");
    assert!(prompter.requests().is_empty());

    // A consumed change cannot be replayed.
    let err = verifier
        .override_changed_key(&change, &fingerprint(&new).to_string())
        .await
        .unwrap_err();
    assert!(matches!(err, OverrideError::NotPending(_)), "{err}");
}

#[tokio::test]
async fn the_admin_policy_refuses_the_override_of_a_changed_key_and_keeps_the_old_entry() {
    let (old, new) = (ed25519_key(), ed25519_key());
    let server = HostServer::start(vec![new.clone()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&server.name(), old.public_key().key_data())
        .unwrap();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(
        fixture
            .verifier(prompter.clone())
            .with_forbid_changed_key_override(true),
    );

    rejection(server.connect(verifier.clone()).await);
    let change = verifier
        .pending_change("127.0.0.1", server.addr.port())
        .expect("pending change");
    let before = fixture.store_text();

    // The correct, independently verified fingerprint is refused all the same.
    let err = verifier
        .override_changed_key(&change, &fingerprint(&new).to_string())
        .await
        .unwrap_err();

    assert!(matches!(err, OverrideError::Forbidden), "{err}");
    assert_eq!(fixture.store_text(), before, "the old entry is kept");
    rejection(server.connect(verifier.clone()).await);
    assert!(verifier.forbids_changed_key_override());

    // Unknown hosts are unaffected.
    let other = HostServer::start(vec![ed25519_key()], ServerOptions::default()).await;
    other
        .connect(verifier.clone())
        .await
        .expect("an unknown host still prompts and is accepted");
}

#[tokio::test]
async fn a_new_key_type_for_a_known_host_is_a_change_not_a_prompt() {
    let known = ecdsa_p256_key();
    let presented = ed25519_key();
    let server = HostServer::start(vec![presented], ServerOptions::default()).await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&server.name(), known.public_key().key_data())
        .unwrap();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let reason = rejection(
        server
            .connect(Arc::new(fixture.verifier(prompter.clone())))
            .await,
    );
    assert!(reason.contains("CHANGED"), "{reason}");
    assert!(prompter.requests().is_empty());
    assert!(!prompter.changes()[0].same_key_type());
}

#[tokio::test]
async fn host_key_types_known_for_the_host_are_negotiated_first() {
    let (ed, ecdsa) = (ed25519_key(), ecdsa_p256_key());
    let server = HostServer::start(vec![ed, ecdsa.clone()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&server.name(), ecdsa.public_key().key_data())
        .unwrap();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::Reject);
    let client = server
        .connect(Arc::new(fixture.verifier(prompter.clone())))
        .await
        .expect("known ecdsa key is negotiated although ed25519 is preferred by default");
    assert_eq!(client.negotiated().unwrap().host_key, "ecdsa-sha2-nistp256");
    assert!(prompter.requests().is_empty());
}

#[test]
fn ssh_keygen_hashed_fixture_resolves_lookups() {
    // `tests/fixtures/known_hosts_hashed` was hashed by OpenSSH 10.3 `ssh-keygen -H` from
    // `example.com <ed25519>` and `[example.org]:2222 <rsa>` (see the randomart_* keys).
    let file = parse_known_hosts(include_bytes!("fixtures/known_hosts_hashed"));
    assert!(file.issues().is_empty(), "{:?}", file.issues());
    let ed =
        russh::keys::PublicKey::from_openssh(include_str!("fixtures/randomart_ed25519.pub").trim())
            .unwrap();
    let rsa =
        russh::keys::PublicKey::from_openssh(include_str!("fixtures/randomart_rsa3072.pub").trim())
            .unwrap();
    let lookup = |host: &str, port: u16| -> Vec<russh::keys::PublicKey> {
        file.matching(&HostName::new(host, port).unwrap())
            .map(|entry| entry.key.clone())
            .collect()
    };
    assert_eq!(lookup("example.com", 22), vec![ed.clone()]);
    assert_eq!(lookup("EXAMPLE.COM", 22), vec![ed]);
    assert_eq!(lookup("example.org", 2222), vec![rsa]);
    assert!(lookup("example.org", 22).is_empty());
    assert!(lookup("example.com", 2222).is_empty());
}

#[tokio::test]
async fn hashed_foreign_entries_are_trusted_but_the_foreign_file_is_never_written() {
    let (known, other_host) = (ed25519_key(), ed25519_key());
    let known_server = HostServer::start(vec![known.clone()], ServerOptions::default()).await;
    let new_server = HostServer::start(vec![other_host], ServerOptions::default()).await;
    let fixture = Fixture::new();
    let foreign_path = fixture.path("openssh_known_hosts");
    std::fs::write(
        &foreign_path,
        format!(
            "# user's own file\n{}\n",
            hashed_line(known_server.name().lookup(), &known)
        ),
    )
    .unwrap();
    let before = file_state(&foreign_path);
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(
        fixture
            .verifier(prompter.clone())
            .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&foreign_path))),
    );

    known_server
        .connect(verifier.clone())
        .await
        .expect("hashed foreign entry trusted");
    assert!(prompter.requests().is_empty());

    // TOFU for another host is stored in the Transitus store only.
    new_server.connect(verifier.clone()).await.expect("tofu");
    assert_eq!(prompter.requests().len(), 1);
    assert_eq!(fixture.store_text().lines().count(), 1);
    assert_eq!(file_state(&foreign_path), before);
}

#[tokio::test]
async fn overriding_a_key_known_from_the_foreign_file_leaves_that_file_alone() {
    let (old, new) = (ed25519_key(), ed25519_key());
    let server = HostServer::start(vec![new.clone()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    let foreign_path = fixture.path("openssh_known_hosts");
    std::fs::write(
        &foreign_path,
        format!("{}\n", hashed_line(server.name().lookup(), &old)),
    )
    .unwrap();
    let before = file_state(&foreign_path);
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(
        fixture
            .verifier(prompter.clone())
            .with_read_only(Arc::new(ReadOnlyKnownHosts::new(&foreign_path))),
    );
    rejection(server.connect(verifier.clone()).await);
    let change = prompter.changes().pop().expect("change reported");
    let outcome = verifier
        .override_changed_key(&change, &fingerprint(&new).to_string())
        .await
        .expect("override");
    assert_eq!(outcome.store.removed, 0);
    assert_eq!(outcome.still_trusted_elsewhere.len(), 1);
    assert_eq!(outcome.still_trusted_elsewhere[0].path, foreign_path);
    server
        .connect(verifier)
        .await
        .expect("reconnect after override");
    assert_eq!(file_state(&foreign_path), before);
}

fn host_certificate(ca: &PrivateKey, host: &PrivateKey, principal: &str) -> Certificate {
    let now = transitus_ssh::cert::unix_now();
    let mut builder = Builder::new_with_random_nonce(
        &mut rand::rng(),
        host.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .valid_principal(principal)
        .unwrap();
    builder.sign(ca).unwrap()
}

#[tokio::test]
async fn a_certificate_from_a_trusted_ca_is_accepted_without_a_tofu_entry() {
    let (ca, host) = (ed25519_key(), ed25519_key());
    let server = HostServer::start(
        vec![host.clone()],
        ServerOptions {
            certificates: vec![host_certificate(&ca, &host, "127.0.0.1")],
            ..ServerOptions::default()
        },
    )
    .await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_marker(
            Marker::CertAuthority,
            "127.0.0.1,[127.0.0.1]:*",
            ca.public_key().key_data(),
        )
        .unwrap();
    let before = fixture.store_text();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::Reject);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));

    // prepare_algorithms advertises certificate types because a CA covers the host.
    let prepared = verifier
        .prepare_algorithms(
            &HostKeyContext {
                host: "127.0.0.1".into(),
                port: server.addr.port(),
            },
            russh::Preferred::default(),
        )
        .await;
    assert!(!prepared.host_key_certificates.is_empty());

    server
        .connect(verifier.clone())
        .await
        .expect("certificate accepted");
    assert!(prompter.requests().is_empty(), "no TOFU prompt");
    assert_eq!(fixture.store_text(), before, "nothing stored per host");
}

impl HostServer {
    /// The connect config with the Modern profile's algorithms, which offer certificates.
    fn modern_config(&self) -> SshConnectConfig {
        let mut config = self.config();
        config.algorithms = AlgorithmProfile::modern().to_preferred().expect("valid");
        config
    }
}

#[tokio::test]
async fn the_modern_profile_accepts_a_certificate_from_a_trusted_ca() {
    let (ca, host) = (ed25519_key(), ed25519_key());
    let server = HostServer::start(
        vec![host.clone()],
        ServerOptions {
            certificates: vec![host_certificate(&ca, &host, "127.0.0.1")],
            ..ServerOptions::default()
        },
    )
    .await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_marker(Marker::CertAuthority, "*", ca.public_key().key_data())
        .unwrap();
    let before = fixture.store_text();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::Reject);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));

    server
        .connect_with(server.modern_config(), verifier)
        .await
        .expect("certificate accepted under the Modern profile");
    assert!(prompter.requests().is_empty(), "no TOFU prompt");
    assert_eq!(fixture.store_text(), before);
}

#[tokio::test]
async fn the_modern_profile_falls_back_to_the_plain_key_prompt_for_a_certificate_without_a_ca_line()
{
    let (ca, host) = (ed25519_key(), ed25519_key());
    let server = HostServer::start(
        vec![host.clone()],
        ServerOptions {
            certificates: vec![host_certificate(&ca, &host, "127.0.0.1")],
            ..ServerOptions::default()
        },
    )
    .await;
    let fixture = Fixture::new();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));

    server
        .connect_with(server.modern_config(), verifier)
        .await
        .expect("connects through the prompt");
    let requests = prompter.requests();
    assert_eq!(requests.len(), 1, "the certified key is asked about once");
    assert!(
        requests[0].presented_as_certificate,
        "the server presented its certificate"
    );
    assert_eq!(requests[0].fingerprint, fingerprint(&host));
    assert_eq!(
        fixture.store_text(),
        format!("{}\n", host_key_line(&server.name(), &host)),
        "the plain key is stored"
    );
}

#[tokio::test]
async fn a_certificate_for_another_host_or_with_a_revoked_ca_is_refused() {
    let (ca, host) = (ed25519_key(), ed25519_key());
    let wrong_principal = HostServer::start(
        vec![host.clone()],
        ServerOptions {
            certificates: vec![host_certificate(&ca, &host, "db.example.com")],
            ..ServerOptions::default()
        },
    )
    .await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_marker(Marker::CertAuthority, "*", ca.public_key().key_data())
        .unwrap();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));
    let reason = rejection(wrong_principal.connect(verifier.clone()).await);
    assert!(reason.contains("not issued"), "{reason}");
    assert!(prompter.requests().is_empty());

    let good = HostServer::start(
        vec![host.clone()],
        ServerOptions {
            certificates: vec![host_certificate(&ca, &host, "127.0.0.1")],
            ..ServerOptions::default()
        },
    )
    .await;
    good.connect(verifier.clone())
        .await
        .expect("valid certificate");
    fixture
        .store
        .add_marker(Marker::Revoked, "*", ca.public_key().key_data())
        .unwrap();
    let reason = rejection(good.connect(verifier).await);
    assert!(reason.contains("revoked"), "{reason}");
    assert!(prompter.requests().is_empty());
}

#[tokio::test]
async fn a_revoked_plain_key_is_refused_even_when_listed_as_known() {
    let host = ed25519_key();
    let server = HostServer::start(vec![host.clone()], ServerOptions::default()).await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&server.name(), host.public_key().key_data())
        .unwrap();
    fixture
        .store
        .add_marker(Marker::Revoked, "*", host.public_key().key_data())
        .unwrap();
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let verifier = Arc::new(fixture.verifier(prompter.clone()));
    let reason = rejection(server.connect(verifier.clone()).await);
    assert!(reason.contains("revoked"), "{reason}");
    assert!(prompter.requests().is_empty());
    assert!(prompter.changes().is_empty());
}

#[tokio::test]
async fn a_server_without_strict_kex_warns_and_policy_can_refuse_it() {
    let host = ed25519_key();
    let legacy = HostServer::start(
        vec![host.clone()],
        ServerOptions {
            without_strict_kex: true,
            ..ServerOptions::default()
        },
    )
    .await;
    let fixture = Fixture::new();
    fixture
        .store
        .add_host_key(&legacy.name(), host.public_key().key_data())
        .unwrap();

    // Default policy: connect, with a warning event.
    let prompter = RecordingPrompter::new(HostKeyPromptResponse::AcceptAndStore);
    let config = legacy.config();
    let mut events = config.events.subscribe();
    let client = legacy
        .connect_with(config, Arc::new(fixture.verifier(prompter.clone())))
        .await
        .expect("connects despite missing strict kex");
    assert!(!client.negotiated().unwrap().strict_kex);
    let seen = drain(&mut events);
    assert!(
        seen.contains(&SshEvent::Warning(SshWarning::StrictKexNotNegotiated)),
        "{seen:?}"
    );

    // Policy requires strict KEX: refused. russh reports the key exchange only after the host key
    // was accepted, so a new host is prompted for first; a known host is refused without a prompt.
    let unknown = HostServer::start(
        vec![ed25519_key()],
        ServerOptions {
            without_strict_kex: true,
            ..ServerOptions::default()
        },
    )
    .await;
    let strict = || {
        Arc::new(
            fixture
                .verifier(prompter.clone())
                .with_policy(HostKeyPolicy {
                    strict_kex_required: true,
                    ..HostKeyPolicy::default()
                }),
        )
    };
    for server in [&legacy, &unknown] {
        match server.connect(strict()).await {
            Err(SshError::KexRefused(refusal)) => {
                assert!(refusal.reason.contains("strict key exchange"), "{refusal}");
                assert_eq!(
                    refusal.by,
                    Some(Restriction::user(RestrictedSetting::StrictKex))
                );
            }
            other => panic!("expected KexRefused, got {other:?}"),
        }
    }
    assert_eq!(
        prompter.requests().len(),
        1,
        "only the new host is prompted"
    );

    // A strict-KEX server passes the same policy without a warning.
    let modern = HostServer::start(vec![host.clone()], ServerOptions::default()).await;
    fixture
        .store
        .add_host_key(&modern.name(), host.public_key().key_data())
        .unwrap();
    let config = modern.config();
    let mut events = config.events.subscribe();
    let client = modern
        .connect_with(config, strict())
        .await
        .expect("strict kex server");
    assert!(client.negotiated().unwrap().strict_kex);
    assert!(!drain(&mut events).contains(&SshEvent::Warning(SshWarning::StrictKexNotNegotiated)));
}

/// Accepts one key and counts how often it was asked.
struct CountingVerifier {
    inner: PinnedHostKeys,
    calls: AtomicUsize,
}

impl HostKeyVerifier for CountingVerifier {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.verify(context, key)
    }
}

#[tokio::test]
async fn a_server_rekey_with_the_same_host_key_keeps_the_session() {
    let server = TestServer::start(Behavior {
        rekey_write_limit: Some(64 * 1024),
        ..password_behavior()
    })
    .await;
    let verifier = Arc::new(CountingVerifier {
        inner: PinnedHostKeys::new([server.host_key.clone()]),
        calls: AtomicUsize::new(0),
    });
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let mut client = bounded(SshClient::connect(config, verifier.clone()))
        .await
        .expect("connect");
    bounded(client.authenticate(&password_registry("hunter2"), Arc::new(NoPrompter)))
        .await
        .expect("authenticate");
    let mut session = bounded(client.open_session(&SessionRequest::shell(PtyRequest::default())))
        .await
        .expect("shell");
    let (mut reader, mut writer) = session.take_io().expect("streams");
    let mut welcome = [0u8; "welcome\r\n".len()];
    bounded(reader.read_exact(&mut welcome))
        .await
        .expect("greeting");

    let line = vec![b'x'; 32 * 1024];
    let mut echoed = vec![0u8; line.len()];
    for _ in 0..8 {
        bounded(async {
            writer.write_all(&line).await.expect("write");
            writer.flush().await.expect("flush");
            reader.read_exact(&mut echoed).await.expect("read");
        })
        .await;
        assert!(echoed == line);
    }

    let exchanges = drain(&mut events)
        .iter()
        .filter(|event| matches!(event, SshEvent::Negotiated(_)))
        .count();
    assert!(exchanges >= 2, "the server started a new key exchange");
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
}
