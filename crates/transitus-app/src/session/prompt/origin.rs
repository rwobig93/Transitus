//! Which tab a prompt is for. A terminal tab's connection asks through a [`TabPrompter`] and
//! verifies host keys through a [`TabVerifier`]; each runs the inner call with the tab as the
//! [`PromptOrigin`], which the `PromptHub` stamps on the event so only that tab waits and its
//! dialog opens in that tab's window. The wrappers scope each call rather than the whole
//! connect future because russh calls the verifier from a task of its own, which does not
//! inherit task-locals. A prompt asked outside any scope (file-session dials, FTP) carries no
//! tab and falls back to the host.

use std::future::Future;
use std::sync::Arc;

use transitus_ssh::BoxFuture;
use transitus_ssh::events::{NegotiatedAlgorithms, SshWarning};
use transitus_ssh::prompt::{AuthPrompter, PromptRequest, PromptResponse, TrustedX11Request};
use transitus_ssh::russh;
use transitus_ssh::russh::keys::PublicKeyOrCertificate;
use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, KexVerdict};

use crate::workspace::TabId;

tokio::task_local! {
    static ORIGIN: TabId;
}

/// The tab the running prompt call was made for.
pub struct PromptOrigin;

impl PromptOrigin {
    /// The tab of the innermost enclosing scope; `None` outside any.
    pub fn current() -> Option<TabId> {
        ORIGIN.try_with(|tab| *tab).ok()
    }

    /// Makes the call `call` and runs the future it returns with `tab` as the origin of the
    /// prompts they ask; the call itself runs inside the scope too.
    fn scope<F: Future>(tab: TabId, call: impl FnOnce() -> F) -> impl Future<Output = F::Output> {
        ORIGIN.scope(tab, async move { call().await })
    }
}

/// Asks `inner`'s prompts for `tab`.
pub struct TabPrompter {
    tab: TabId,
    inner: Arc<dyn AuthPrompter>,
}

impl TabPrompter {
    pub fn new(tab: TabId, inner: Arc<dyn AuthPrompter>) -> Self {
        Self { tab, inner }
    }
}

impl AuthPrompter for TabPrompter {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(PromptOrigin::scope(self.tab, || self.inner.prompt(request)))
    }

    fn confirm_trusted_x11<'a>(&'a self, request: &'a TrustedX11Request) -> BoxFuture<'a, bool> {
        Box::pin(PromptOrigin::scope(self.tab, || {
            self.inner.confirm_trusted_x11(request)
        }))
    }
}

/// Verifies with `inner` (shared by every connection) and asks its host key questions for
/// `tab`; everything else goes to `inner` unchanged.
pub struct TabVerifier {
    tab: TabId,
    inner: Arc<dyn HostKeyVerifier>,
}

impl TabVerifier {
    pub fn new(tab: TabId, inner: Arc<dyn HostKeyVerifier>) -> Self {
        Self { tab, inner }
    }
}

impl HostKeyVerifier for TabVerifier {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        Box::pin(PromptOrigin::scope(self.tab, || {
            self.inner.verify(context, key)
        }))
    }

    fn verify_noted<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, (HostKeyDecision, Vec<SshWarning>)> {
        Box::pin(PromptOrigin::scope(self.tab, || {
            self.inner.verify_noted(context, key)
        }))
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
    use transitus_ssh::prompt::{PromptField, PromptKind};
    use transitus_ssh::russh::keys::PrivateKey;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;

    use super::super::{Asker, HubEvent, PromptHub, PromptQueue};
    use super::*;
    use crate::session::test_support::{WarningVerifier, bounded};

    fn password_request() -> PromptRequest {
        PromptRequest {
            kind: PromptKind::Password,
            host: "router".into(),
            username: "alice".into(),
            name: "Password".into(),
            instructions: String::new(),
            fields: vec![PromptField {
                text: "Password: ".into(),
                echo: false,
            }],
            attempt: 1,
        }
    }

    /// The tab `event` was stamped with.
    fn tab_of(event: &HubEvent) -> Option<TabId> {
        match event {
            HubEvent::Auth { tab, .. }
            | HubEvent::HostKey { tab, .. }
            | HubEvent::TrustedX11 { tab, .. } => *tab,
            other => panic!("not a tab prompt: {other:?}"),
        }
    }

    /// The queue holding `event` says `expected` waits for it; the prompt is then dropped
    /// unanswered.
    fn assert_asker(event: HubEvent, expected: Asker<'_>) {
        let mut queue = PromptQueue::default();
        queue.on_hub(event);
        assert_eq!(queue.askers().collect::<Vec<_>>(), [expected]);
    }

    #[tokio::test]
    async fn a_tab_prompter_stamps_its_tab_and_a_bare_hub_none() {
        let tab = TabId::test(7);
        let (hub, mut rx) = PromptHub::new();
        let prompter = Arc::new(TabPrompter::new(tab, Arc::new(hub.clone())));

        let asking = tokio::spawn({
            let prompter = prompter.clone();
            async move { prompter.prompt(&password_request()).await }
        });
        let event = bounded(rx.recv()).await.expect("auth prompt");
        assert_eq!(tab_of(&event), Some(tab));
        assert_asker(event, Asker::Tab(tab));
        assert!(matches!(
            bounded(asking).await.expect("task"),
            PromptResponse::Cancelled
        ));

        let x11 = TrustedX11Request {
            host: "router".into(),
            port: 22,
            warning: "trusted",
        };
        let asking = tokio::spawn({
            let x11 = x11.clone();
            async move { prompter.confirm_trusted_x11(&x11).await }
        });
        let event = bounded(rx.recv()).await.expect("x11 question");
        assert_eq!(tab_of(&event), Some(tab));
        drop(event);
        assert!(!bounded(asking).await.expect("task"), "unanswered denies");

        let bare = tokio::spawn(async move { hub.confirm_trusted_x11(&x11).await });
        let event = bounded(rx.recv()).await.expect("bare question");
        assert_eq!(tab_of(&event), None);
        assert_asker(
            event,
            Asker::Host {
                host: "router",
                port: Some(22),
            },
        );
        let _ = bounded(bare).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tab_verifier_stamps_the_host_key_question_asked_on_another_task() {
        let tab = TabId::test(9);
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
            dir.path(),
        )));
        let (hub, mut rx) = PromptHub::new();
        let shared: Arc<dyn HostKeyVerifier> =
            Arc::new(KnownHostsVerifier::new(store, Arc::new(hub)));
        let verifier = Arc::new(TabVerifier::new(tab, shared));
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let presented = PublicKeyOrCertificate::from(key.public_key().clone());

        // Like russh, poll the check on a task the caller's task-locals do not reach.
        let checking = tokio::spawn(async move {
            let context = HostKeyContext {
                host: "router".into(),
                port: 2222,
            };
            verifier.verify_noted(&context, &presented).await.0
        });
        let event = bounded(rx.recv()).await.expect("host key question");
        assert_eq!(tab_of(&event), Some(tab));
        let HubEvent::HostKey { reply, .. } = event else {
            panic!("not a host key question");
        };
        assert!(reply.send(HostKeyPromptResponse::Reject));
        assert!(matches!(
            bounded(checking).await.expect("task"),
            HostKeyDecision::Reject { .. }
        ));
    }

    #[tokio::test]
    async fn a_tab_verifier_forwards_the_warnings_of_its_verifier() {
        let verifier = TabVerifier::new(TabId::test(9), Arc::new(WarningVerifier));
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let presented = PublicKeyOrCertificate::from(key.public_key().clone());
        let context = HostKeyContext {
            host: "router".into(),
            port: 22,
        };

        let (decision, warnings) = verifier.verify_noted(&context, &presented).await;

        assert!(matches!(decision, HostKeyDecision::Accept));
        assert_eq!(warnings, [WarningVerifier::warning()]);
    }
}
