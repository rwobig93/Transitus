//! A stored credential is read and sent only after the server's host key is trusted: a rejected
//! host key ends the connection before the server sees a user name, a password or a signature,
//! and before the credential is even read; through a jump chain each hop's credential waits for
//! that hop's host key and the destination's for the whole chain.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use transitus_core::model::CredentialRef;
use transitus_proto::transport::{ConnectTarget, Transport};
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AuthOrder, AuthRegistry, PasswordSource};
use transitus_ssh::client::SshClient;
use transitus_ssh::credentials::{CredentialError, CredentialProvider};
use transitus_ssh::jump::{
    ChainConnector, ChainEnvironment, HopSetupError, JumpHop, ProxyChain, ProxyHop, SshHop,
    SshHopSetup,
};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::proxy::ProxyCredentials;
use transitus_ssh::pty::{PtyRequest, SessionRequest};
use transitus_ssh::transport::SshTransport;
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys, RejectAllHostKeys};
use transitus_vault::EntryKind;

/// A stored password whose reads are counted.
struct Counted {
    inner: Arc<MemoryCredentials>,
    credential: CredentialRef,
    reads: AtomicUsize,
}

impl Counted {
    fn password(value: &'static str) -> Arc<Self> {
        let (inner, credential) = MemoryCredentials::password(value);
        Arc::new(Self {
            inner,
            credential,
            reads: AtomicUsize::new(0),
        })
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    /// `none`, `keyboard-interactive` and this stored password.
    fn registry(self: &Arc<Self>) -> AuthRegistry {
        let mut registry = AuthRegistry::standard(AuthOrder::default());
        registry.register_password(PasswordSource::Credential {
            provider: self.clone(),
            credential: self.credential,
        });
        registry
    }
}

impl CredentialProvider for Counted {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.resolve(credential)
    }
}

fn server_with_password(password: &str) -> Behavior {
    Behavior {
        password: Some(password.into()),
        ..Behavior::default()
    }
}

#[tokio::test]
async fn a_rejected_host_key_sends_no_user_name_and_reads_no_credential() {
    let server = TestServer::start(server_with_password("hunter2")).await;
    let stored = Counted::password("hunter2");

    let mut rejected = SshTransport::new(
        server.config("alice"),
        Arc::new(RejectAllHostKeys),
        stored.registry(),
        Arc::new(NoPrompter),
        SessionRequest::shell(PtyRequest::default()),
    );
    let refused = bounded(rejected.connect(ConnectTarget::new(""))).await;
    assert!(refused.is_err(), "the host key is not trusted");
    assert!(
        server.log_with("auth:").is_empty(),
        "no authentication request: {:?}",
        server.log()
    );
    assert_eq!(stored.reads(), 0, "the credential was not read");

    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .expect("a trusted host key connects");
    bounded(client.authenticate(&stored.registry(), Arc::new(NoPrompter)))
        .await
        .expect("then signs in");
    assert_eq!(server.log_with("auth:password").len(), 1);
    assert_eq!(stored.reads(), 1);
}

/// Each hop (by port) gets its stored password and verifier; the destination's comes with the
/// call.
#[derive(Default)]
struct Hops(HashMap<u16, (Arc<Counted>, Arc<dyn HostKeyVerifier>)>);

impl ChainEnvironment for Hops {
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>> {
        let setup = self
            .0
            .get(&hop.port)
            .map(|(stored, verifier)| {
                let mut config = transitus_ssh::client::SshConnectConfig::new(
                    hop.host.clone(),
                    hop.port,
                    "alice",
                );
                config.connect_timeout = std::time::Duration::from_secs(10);
                SshHopSetup::new(
                    config,
                    verifier.clone(),
                    stored.registry(),
                    Arc::new(NoPrompter),
                )
            })
            .ok_or_else(|| HopSetupError(format!("no settings for {}", hop.label())));
        Box::pin(async move { setup })
    }

    fn proxy_credentials<'a>(
        &'a self,
        _hop: &'a ProxyHop,
    ) -> BoxFuture<'a, Result<Option<ProxyCredentials>, CredentialError>> {
        Box::pin(async { Ok(None) })
    }
}

#[tokio::test]
async fn through_a_chain_no_credential_is_read_before_its_hop_is_trusted() {
    let first = TestServer::start(server_with_password("alpha")).await;
    let second = TestServer::start(server_with_password("bravo")).await;
    let target = TestServer::start(server_with_password("charlie")).await;
    let (alpha, bravo, charlie) = (
        Counted::password("alpha"),
        Counted::password("bravo"),
        Counted::password("charlie"),
    );
    // The second hop presents a key nobody trusts.
    let untrusted: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new([ed25519_key().public_key().clone()]));
    let mut hops = Hops::default();
    hops.0
        .insert(first.addr.port(), (alpha.clone(), first.verifier()));
    hops.0
        .insert(second.addr.port(), (bravo.clone(), untrusted));
    let connector = ChainConnector::new(Arc::new(hops));
    let chain = ProxyChain::new(
        vec![
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", first.addr.port())),
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", second.addr.port())),
        ],
        "127.0.0.1",
        target.addr.port(),
    )
    .expect("chain");
    let mut destination = target.config("alice");
    destination.connect_timeout = std::time::Duration::from_secs(10);
    let setup = SshHopSetup::new(
        destination,
        target.verifier(),
        charlie.registry(),
        Arc::new(NoPrompter),
    );

    let failed = bounded(connector.open_ssh(&chain, setup)).await;

    assert!(failed.is_err(), "the second hop is not trusted");
    assert_eq!(
        (alpha.reads(), first.log_with("auth:password").len()),
        (1, 1),
        "the first hop signs in after its own host key"
    );
    assert_eq!(
        bravo.reads(),
        0,
        "the second hop's credential waits for its key"
    );
    assert!(second.log_with("auth:").is_empty());
    assert_eq!(charlie.reads(), 0, "the destination's waits for the chain");
    assert!(target.log().is_empty(), "the destination was never reached");
}
