//! A signer that fails part-way through publickey authentication (wrong PIN, token removed)
//! must not wedge the connection: russh's client session waits for a signature once it has
//! requested one, so `RusshSignerAdapter` completes the exchange with a placeholder and
//! reports the failure afterwards. The negotiator then moves on to the next key on the same
//! connection.

mod common;

use std::sync::Arc;

use common::*;
use russh::MethodKind;
use russh::keys::{HashAlg, PrivateKey};
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AuthMethodKind, AuthRegistry};
use transitus_ssh::client::SshClient;
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::signer::{
    SignerContext, SignerError, SignerIdentity, SshSigner, sign_with_private_key,
};

/// Offers every key but can sign only with the last one.
struct LastKeySigns(Vec<PrivateKey>);

impl SshSigner for LastKeySigns {
    fn name(&self) -> &str {
        "last-key-signs"
    }

    fn identities<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        Box::pin(async move {
            Ok(self
                .0
                .iter()
                .map(|key| SignerIdentity::from_key(key.public_key().clone(), "key"))
                .collect())
        })
    }

    fn sign<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let last = self.0.last().unwrap();
            if identity.public_key.key_data() == last.public_key().key_data() {
                sign_with_private_key(last, hash_alg, data)
            } else {
                Err(SignerError::Backend("refused to sign".into()))
            }
        })
    }
}

fn server_for(keys: &[PrivateKey]) -> Behavior {
    Behavior {
        methods: vec![MethodKind::PublicKey],
        keys: keys.iter().map(|key| key.public_key().clone()).collect(),
        ..Behavior::default()
    }
}

#[tokio::test]
async fn a_key_that_fails_to_sign_is_skipped_and_the_next_key_signs_on_the_same_connection() {
    let keys = vec![ecdsa_p256_key(), ecdsa_p256_key(), ed25519_key()];
    let server = TestServer::start(server_for(&keys)).await;
    let mut registry = AuthRegistry::standard(Default::default());
    registry.register_signer(Arc::new(LastKeySigns(keys)));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();

    let success = bounded(client.authenticate(&registry, Arc::new(NoPrompter)))
        .await
        .unwrap_or_else(|err| panic!("{err}; server log: {:?}", server.log()));

    assert_eq!(success.method, AuthMethodKind::PublicKey);
}

#[tokio::test]
async fn every_key_failing_to_sign_ends_publickey_without_hanging() {
    let keys = vec![ecdsa_p256_key(), ecdsa_p256_key()];
    let server = TestServer::start(server_for(&keys)).await;
    // The signer holds different keys than the server accepts for signing: both fail.
    let mut registry = AuthRegistry::standard(Default::default());
    registry.register_signer(Arc::new(LastKeySigns(vec![
        keys[0].clone(),
        keys[1].clone(),
        ed25519_key(),
    ])));
    let mut client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();

    // The third key signs but the server does not know it; the first two fail to sign.
    let result = bounded(client.authenticate(&registry, Arc::new(NoPrompter))).await;

    assert!(result.is_err());
}
