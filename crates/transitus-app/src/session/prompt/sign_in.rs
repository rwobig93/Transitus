//! The sign-in line of a host key question. A connection that signs in with a login inherited
//! from a protocol profile verifies its destination's host key through a [`NotedVerifier`],
//! which runs each call with the line as the [`SignInNote`]; the `PromptHub` puts it on the
//! question, so the user sees what will be sent before trusting the server. Jump hosts verify
//! through the same verifier and get no line: they sign in with their own logins.

use std::future::Future;
use std::sync::Arc;

use transitus_ssh::BoxFuture;
use transitus_ssh::events::{NegotiatedAlgorithms, SshWarning};
use transitus_ssh::russh;
use transitus_ssh::russh::keys::PublicKeyOrCertificate;
use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, KexVerdict};

tokio::task_local! {
    static NOTE: String;
}

/// The sign-in line of the host key call running now.
pub struct SignInNote;

impl SignInNote {
    /// The line of the innermost enclosing scope; `None` outside any.
    pub fn current() -> Option<String> {
        NOTE.try_with(Clone::clone).ok()
    }

    fn scope<F: Future>(note: String, call: impl FnOnce() -> F) -> impl Future<Output = F::Output> {
        NOTE.scope(note, async move { call().await })
    }
}

/// Verifies with `inner` and asks the host key question of `host`:`port` with `note`;
/// everything else goes to `inner` unchanged.
pub struct NotedVerifier {
    inner: Arc<dyn HostKeyVerifier>,
    host: String,
    port: u16,
    note: String,
}

impl NotedVerifier {
    /// `inner` with `note` on the questions about `host`:`port`; `inner` itself without a note.
    pub fn wrap(
        inner: Arc<dyn HostKeyVerifier>,
        host: &str,
        port: u16,
        note: Option<String>,
    ) -> Arc<dyn HostKeyVerifier> {
        match note {
            Some(note) => Arc::new(Self {
                inner,
                host: host.to_owned(),
                port,
                note,
            }),
            None => inner,
        }
    }

    /// The note for `context`: only the destination's questions carry it.
    fn note_for(&self, context: &HostKeyContext) -> Option<String> {
        (context.port == self.port && context.host.eq_ignore_ascii_case(&self.host))
            .then(|| self.note.clone())
    }
}

impl HostKeyVerifier for NotedVerifier {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        match self.note_for(context) {
            Some(note) => Box::pin(SignInNote::scope(note, || self.inner.verify(context, key))),
            None => self.inner.verify(context, key),
        }
    }

    fn verify_noted<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, (HostKeyDecision, Vec<SshWarning>)> {
        match self.note_for(context) {
            Some(note) => Box::pin(SignInNote::scope(note, || {
                self.inner.verify_noted(context, key)
            })),
            None => self.inner.verify_noted(context, key),
        }
    }

    fn prepare_algorithms<'a>(
        &'a self,
        context: &'a HostKeyContext,
        preferred: russh::Preferred,
    ) -> BoxFuture<'a, russh::Preferred> {
        self.inner.prepare_algorithms(context, preferred)
    }

    fn review_kex(
        &self,
        context: &HostKeyContext,
        negotiated: &NegotiatedAlgorithms,
    ) -> KexVerdict {
        self.inner.review_kex(context, negotiated)
    }
}

#[cfg(test)]
mod tests {
    use transitus_ssh::hostkey::{HostKeyPromptResponse, KnownHostsVerifier};
    use transitus_ssh::known_hosts::KnownHostsStore;
    use transitus_ssh::russh::keys::PrivateKey;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;

    use super::super::{HubEvent, PromptHub};
    use super::*;
    use crate::session::test_support::{WarningVerifier, bounded};

    /// The host key question `verifier` asks about `host`:`port`, answered with Reject, and
    /// the decision the connection got.
    async fn asked(
        verifier: Arc<dyn HostKeyVerifier>,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<HubEvent>,
        host: &str,
        port: u16,
    ) -> (Option<String>, HostKeyDecision) {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let key = PublicKeyOrCertificate::from(key.public_key().clone());
        let context = HostKeyContext {
            host: host.to_owned(),
            port,
        };
        // Like russh, poll the check on a task the caller's task-locals do not reach.
        let verifying = tokio::spawn(async move { verifier.verify_noted(&context, &key).await.0 });
        let event = bounded(rx.recv()).await.expect("a host key question");
        let HubEvent::HostKey { sign_in, reply, .. } = event else {
            panic!("not a host key question: {event:?}");
        };
        reply.send(HostKeyPromptResponse::Reject);
        (sign_in, bounded(verifying).await.expect("verify"))
    }

    fn known_hosts(hub: &PromptHub) -> (tempfile::TempDir, Arc<dyn HostKeyVerifier>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
            dir.path(),
        )));
        let verifier: Arc<dyn HostKeyVerifier> =
            Arc::new(KnownHostsVerifier::new(store, Arc::new(hub.clone())));
        (dir, verifier)
    }

    #[tokio::test]
    async fn the_destinations_question_carries_the_note_and_a_jump_hosts_does_not() {
        let (hub, rx) = PromptHub::new();
        let (_dir, inner) = known_hosts(&hub);
        let noted = NotedVerifier::wrap(inner, "dest.lan", 22, Some("sign in note".into()));
        let (note, decision) = asked(noted.clone(), rx, "dest.lan", 22).await;
        assert_eq!(note.as_deref(), Some("sign in note"));
        assert!(matches!(decision, HostKeyDecision::Reject { .. }));

        let (hub, rx) = PromptHub::new();
        let (_dir, inner) = known_hosts(&hub);
        let noted = NotedVerifier::wrap(inner, "dest.lan", 22, Some("sign in note".into()));
        let (note, _) = asked(noted, rx, "jump.lan", 22).await;
        assert_eq!(note, None, "a jump host signs in with its own login");
    }

    #[tokio::test]
    async fn without_a_note_the_question_has_none() {
        let (hub, rx) = PromptHub::new();
        let (_dir, inner) = known_hosts(&hub);
        let plain = NotedVerifier::wrap(inner, "dest.lan", 22, None);
        let (note, _) = asked(plain, rx, "dest.lan", 22).await;
        assert_eq!(note, None);
    }

    #[tokio::test]
    async fn a_noted_verifier_forwards_the_warnings_of_its_verifier() {
        let noted = NotedVerifier::wrap(
            Arc::new(WarningVerifier),
            "dest.lan",
            22,
            Some("sign in note".into()),
        );
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let presented = PublicKeyOrCertificate::from(key.public_key().clone());

        for host in ["dest.lan", "jump.lan"] {
            let context = HostKeyContext {
                host: host.into(),
                port: 22,
            };
            let (decision, warnings) = noted.verify_noted(&context, &presented).await;
            assert!(matches!(decision, HostKeyDecision::Accept), "{host}");
            assert_eq!(warnings, [WarningVerifier::warning()], "{host}");
        }
    }
}
