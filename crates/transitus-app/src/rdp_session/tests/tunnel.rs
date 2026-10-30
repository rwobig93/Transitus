//! The tunnel dialer against the in-process SSH server as the jump host and a loopback listener
//! as the RDP server.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::prompt::{AuthPrompter, PromptRequest, PromptResponse};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::verifier::PinnedHostKeys;

use super::*;
use crate::session::test_support::{PasswordDesk, SSH_PASSWORD, SshServer, bounded};
use crate::session::transports::{
    AuthFactory, AuthSources, ConnectEnv as SshEnv, Connector, SerialPorts, Shared, SystemConnector,
};

const GREETING: &[u8] = b"rdp-server-bytes";

/// Answers the jump host's password prompt.
struct Password;

impl AuthPrompter for Password {
    fn prompt<'a>(
        &'a self,
        _request: &'a PromptRequest,
    ) -> transitus_ssh::BoxFuture<'a, PromptResponse> {
        Box::pin(async { PromptResponse::Answers(vec![Secret::new(SSH_PASSWORD.to_owned())]) })
    }
}

/// The terminal sessions' real chain connector, trusting only `ssh`'s host key.
fn chains(ssh: &SshServer) -> ChainSource {
    chains_asking(ssh, Arc::new(Password))
}

/// [`chains`] asking the jump host's prompts through `prompter`.
fn chains_asking(ssh: &SshServer, prompter: Arc<dyn AuthPrompter>) -> ChainSource {
    let env = SshEnv {
        data_dir: None,
        verifier: Arc::new(PinnedHostKeys::new([ssh.host_key.clone()])),
        prompter,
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
        rules: Default::default(),
        knock_forbidden: Shared::default(),
        x11_prompt_timeout: transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT,
    };
    Arc::new(move |username: &str, tab| {
        SystemConnector { env: env.clone() }.chain_connector(username, tab)
    })
}

/// A server that greets every connection and counts them.
async fn greeter() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = io.write_all(GREETING).await;
                let mut sink = [0u8; 64];
                while io.read(&mut sink).await.is_ok_and(|read| read > 0) {}
            });
        }
    });
    (port, accepted)
}

/// A saved RDP session on `127.0.0.1:rdp_port` behind a jump session on `ssh`.
fn through(ssh: &SshServer, rdp_port: u16) -> RdpTarget {
    let jump = jump_host("bastion", ssh.addr.port(), None);
    let mut session = saved(rdp(RdpSecurity::Nla, Some(ProxyRef::Session(jump.id))));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(rdp_port);
    }
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump), (session.id, session.clone())].into();
    RdpTarget::from_session(&session, &store, &ProxyMode::System, false)
        .expect("RDP")
        .expect("resolves")
}

async fn greeting(dialer: &Dialer) -> std::io::Result<Vec<u8>> {
    let mut connection = dialer.dial().await?;
    let mut bytes = vec![0; GREETING.len()];
    connection.stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dialer_reads_the_server_through_the_jump_host_and_dials_anew_to_reconnect() {
    let ssh = SshServer::start().await;
    let (port, accepted) = greeter().await;
    let dialer = through(&ssh, port)
        .dialer(Some(&chains(&ssh)), TabId::test(1), None)
        .expect("a dialer");

    assert_eq!(bounded(greeting(&dialer)).await.expect("first"), GREETING);
    assert_eq!(bounded(greeting(&dialer)).await.expect("second"), GREETING);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    let tunnels = ssh
        .log()
        .iter()
        .filter(|entry| **entry == format!("direct-tcpip:127.0.0.1:{port}"))
        .count();
    assert_eq!(
        tunnels,
        2,
        "both streams went through the jump host: {:?}",
        ssh.log()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirected_dialer_opens_the_same_jump_chain_to_the_new_destination() {
    let ssh = SshServer::start().await;
    let (first, first_accepted) = greeter().await;
    let (second, second_accepted) = greeter().await;
    let dialer = through(&ssh, first)
        .dialer(Some(&chains(&ssh)), TabId::test(1), None)
        .expect("a dialer");

    let redirected = dialer
        .redirected("127.0.0.1", second)
        .expect("a chain follows a redirect");

    assert_eq!(
        bounded(greeting(&redirected)).await.expect("dialed"),
        GREETING
    );
    assert_eq!(second_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(first_accepted.load(Ordering::SeqCst), 0);
    let log = ssh.log();
    assert!(
        log.contains(&format!("direct-tcpip:127.0.0.1:{second}")),
        "through the jump host: {log:?}"
    );
    assert!(
        !log.contains(&format!("direct-tcpip:127.0.0.1:{first}")),
        "the original destination is left alone: {log:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_jump_host_fails_the_dial_with_an_error() {
    let ssh = SshServer::start().await;
    let (port, accepted) = greeter().await;
    let dialer = through(&ssh, port)
        .dialer(Some(&chains(&ssh)), TabId::test(1), None)
        .expect("a dialer");
    assert_eq!(bounded(greeting(&dialer)).await.expect("up"), GREETING);

    ssh.kill();
    let error = bounded(dialer.dial()).await.err().expect("the hop is gone");
    assert!(!error.to_string().is_empty());
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "nothing reached the server directly"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_jump_hosts_prompts_are_asked_for_the_rdp_tab_and_without_one_for_the_host() {
    let ssh = SshServer::start().await;
    let (port, _) = greeter().await;
    let desk = PasswordDesk::start();
    let chains = chains_asking(&ssh, Arc::new(desk.hub.clone()));
    let tab = TabId::test(41);
    let target = through(&ssh, port);

    let dialer = target.dialer(Some(&chains), tab, None).expect("a dialer");
    assert_eq!(bounded(greeting(&dialer)).await.expect("dialed"), GREETING);
    let asked = desk.asked();
    assert!(!asked.is_empty(), "the jump host asked for its password");
    assert!(asked.iter().all(|asker| *asker == Some(tab)), "{asked:?}");

    // A chain opened for no tab (an FTP file session's) leaves the host to stand in.
    let connector = chains("alice", None).expect("a connector");
    let chain = target.chain.as_deref().expect("a chain").clone();
    let untagged = RdpTarget::chain_dialer(connector, chain);
    assert_eq!(
        bounded(greeting(&untagged)).await.expect("dialed"),
        GREETING
    );
    let asked = desk.asked();
    assert_eq!(asked.last(), Some(&None), "{asked:?}");
}

/// Accepts and remembers every certificate.
struct Accept;

impl TrustPrompter for Accept {
    fn ask(&self, _certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::AcceptAndRemember })
    }
}

/// A whole RDP session over the jump host to the xrdp container of `scripts/rdp-e2e.sh`, which
/// publishes it on the host the SSH server runs on. The certificate pin must be keyed by the RDP
/// endpoint, never by the tunnel's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_a_session_connects_and_draws_through_a_jump_host() {
    use transitus_display::{Framebuffer, SharedFramebuffer};
    use transitus_proto::lifecycle::ReconnectPolicy;
    use transitus_rdp::{MemoryPinStore, PinStore as _};

    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/rdp-e2e.sh does) to run the RDP interop tests"
    );
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let host = var("TRANSITUS_RDP_HOST");
    let port: u16 = var("TRANSITUS_RDP_TLS_PORT").parse().expect("a port");

    let ssh = SshServer::start().await;
    let mut target = through(&ssh, port);
    target.host = host.clone();
    target.security = RdpSecurity::TlsOnly;
    let dialer = target
        .dialer(Some(&chains(&ssh)), TabId::test(1), None)
        .expect("a dialer");

    let pins = Arc::new(MemoryPinStore::default());
    let credentials = Credentials::new(
        &var("TRANSITUS_RDP_USERNAME"),
        Secret::new(var("TRANSITUS_RDP_PASSWORD")),
    );
    let mut config = RdpConfig::new(host.clone(), port, credentials);
    config.security = target.security;
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    let env = SessionEnv {
        dialer,
        trust: Arc::new(CertificateTrust::new(pins.clone())),
        gateway_trust: None,
        prompter: Arc::new(Accept),
        reconnect: ReconnectPolicy {
            enabled: false,
            ..ReconnectPolicy::default()
        },
        scale_override: None,
    };
    let (session, mut events) = RdpSession::spawn(config, env, framebuffer).expect("spawn");

    bounded(async {
        while let Some(event) = events.recv().await {
            if matches!(event, RdpEvent::Frame) {
                return;
            }
            assert!(!matches!(event, RdpEvent::Error(_)), "{event:?}");
        }
        panic!("the session ended before it drew");
    })
    .await;

    assert!(
        ssh.log().contains(&format!("direct-tcpip:{host}:{port}")),
        "went through the jump host: {:?}",
        ssh.log()
    );
    assert!(
        pins.pinned(&format!("{host}:{port}"))
            .expect("pins")
            .is_some(),
        "the pin belongs to the RDP endpoint"
    );
    assert!(
        pins.pinned(&format!("127.0.0.1:{}", ssh.addr.port()))
            .expect("pins")
            .is_none(),
        "not to the tunnel's"
    );
    drop(session);
}
