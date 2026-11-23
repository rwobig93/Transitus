//! The session's state machine over a [`Driver`]: connect, ask about certificates, reconnect.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use transitus_proto::transport::{ErrorKind, TransportState};

use super::{Context, Driver, Ended, RdpEvent};
use crate::error::{RdpError, RdpFailure};
use crate::reconnect::{Next, Reconnector, Refreshed, RetryRefresh};
use crate::tls::{CertificateRole, CertificateTrust, TrustPrompter};

/// Connect, prompt, reconnect: the session's state machine (see [`crate::session`]).
pub(super) struct Supervisor {
    pub(super) trust: Arc<CertificateTrust>,
    pub(super) gateway_trust: Option<Arc<CertificateTrust>>,
    pub(super) prompter: Arc<dyn TrustPrompter>,
    /// How long a certificate question may stay unanswered before it counts as rejected.
    pub(super) prompt_timeout: Duration,
    /// Owns the bound on one connect (certificate questions excluded) and the attempt counts.
    pub(super) reconnector: Reconnector,
    /// Asked before every automatic reconnect.
    pub(super) refresh: Option<Box<dyn RetryRefresh>>,
}

impl Supervisor {
    pub(super) async fn run<D: Driver>(mut self, mut driver: D, cx: &mut Context) {
        cx.emit(RdpEvent::State(TransportState::Connecting)).await;
        cx.emit(RdpEvent::ConnectAttempt {
            attempt: 1,
            of: self.reconnector.connect_attempts(),
        })
        .await;
        let close = cx.close.clone();
        // Connect time of the current connect so far; an accepted certificate carries it over.
        let mut spent = Duration::ZERO;
        loop {
            cx.shown = false;
            let timeout = self.reconnector.timeout();
            let budget = timeout.saturating_sub(spent);
            let started = Instant::now();
            let attempt = tokio::select! {
                () = close.cancelled() => Err(None),
                result = tokio::time::timeout(budget, driver.connect(cx)) => match result {
                    Ok(result) => result.map_err(Some),
                    Err(_) => Err(Some(RdpError::ConnectTimedOut(timeout))),
                },
            };
            spent += started.elapsed();
            if !matches!(attempt, Err(Some(RdpError::Untrusted(_)))) {
                spent = Duration::ZERO;
            }
            // Whether the connect came up: a loss after that is not a failed connect attempt.
            let mut ran = false;
            let failure = match attempt {
                Err(None) => return cx.emit(RdpEvent::State(TransportState::Closed)).await,
                Ok(()) => {
                    ran = true;
                    cx.emit(RdpEvent::State(TransportState::Connected)).await;
                    let up_since = Instant::now();
                    let ended = driver.run(cx).await;
                    // Established only once drawn: a dropped bad sign-in is never retried.
                    if cx.shown {
                        self.reconnector.connected(up_since.elapsed());
                    }
                    match ended {
                        Ended::Closed => {
                            return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        }
                        Ended::Terminated(reason) => {
                            let denial = RdpError::denial_from_reason(&reason);
                            let kind = denial.as_ref().map_or(ErrorKind::Io, RdpError::kind);
                            cx.emit(RdpEvent::Error(RdpFailure::message(kind, reason)))
                                .await;
                            let state = match denial {
                                Some(denial) => TransportState::Failed(denial.kind()),
                                None => TransportState::Closed,
                            };
                            return cx.emit(RdpEvent::State(state)).await;
                        }
                        Ended::Lost(error) => error,
                        Ended::Redirected(hop) => {
                            // Not a failure: straight to the target, no backoff.
                            tracing::info!(endpoint = %hop.endpoint(), "RDP server redirected the session");
                            cx.emit(RdpEvent::Redirecting {
                                endpoint: hop.endpoint(),
                            })
                            .await;
                            driver.redirect(*hop);
                            cx.emit(RdpEvent::State(TransportState::Connecting)).await;
                            continue;
                        }
                    }
                }
                Err(Some(RdpError::Untrusted(certificate))) => {
                    match self.trust_for(certificate.role) {
                        // Nowhere to keep a decision: never ask, never accept.
                        None => RdpError::CertificateRejected(certificate.role),
                        Some(trust) => {
                            let decision = tokio::select! {
                                () = cx.close.cancelled() => {
                                    return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                                }
                                decision = tokio::time::timeout(
                                    self.prompt_timeout,
                                    self.prompter.ask((*certificate).clone()),
                                ) => decision,
                            };
                            match decision {
                                Ok(decision) => match trust.decide(&certificate, decision).await {
                                    // Accepted: try again right away.
                                    Ok(()) => continue,
                                    Err(error) => error,
                                },
                                // The dropped question withdraws its dialog.
                                Err(_) => RdpError::CertificatePromptTimedOut,
                            }
                        }
                    }
                }
                Err(Some(error)) => error,
            };
            let next = if ran {
                self.reconnector.on_failure(&failure)
            } else {
                self.reconnector.on_connect_failure(&failure)
            };
            match next {
                Next::Retry { attempt, delay } => {
                    tracing::info!(attempt, ?delay, error = %failure, "RDP connection lost, reconnecting");
                    cx.emit_failure(&failure).await;
                    cx.emit(RdpEvent::State(TransportState::Reconnecting)).await;
                    cx.emit(RdpEvent::Reconnecting {
                        attempt,
                        max_attempts: self.reconnector.max_attempts(),
                        delay,
                    })
                    .await;
                    tokio::select! {
                        () = cx.close.cancelled() => {
                            return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                    if let Some(reason) = self.refresh(&mut driver) {
                        tracing::info!(%reason, "RDP reconnect stopped");
                        cx.emit(RdpEvent::Error(RdpFailure::message(
                            ErrorKind::Connect,
                            reason,
                        )))
                        .await;
                        return cx
                            .emit(RdpEvent::State(TransportState::Failed(ErrorKind::Connect)))
                            .await;
                    }
                    cx.emit(RdpEvent::State(TransportState::Connecting)).await;
                }
                Next::Again { attempt, of, delay } => {
                    tracing::info!(attempt, of, ?delay, error = %failure, "RDP connect failed, trying again");
                    cx.emit_failure(&failure).await;
                    cx.emit(RdpEvent::ConnectRetrying {
                        failed: attempt - 1,
                        of,
                        delay,
                        reason: (&failure).into(),
                    })
                    .await;
                    tokio::select! {
                        () = cx.close.cancelled() => {
                            return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                    cx.emit(RdpEvent::ConnectAttempt { attempt, of }).await;
                }
                Next::GiveUp => {
                    let failure = self.reconnector.give_up_reason(failure);
                    tracing::info!(error = %failure, "RDP session failed");
                    if matches!(failure, RdpError::GatewayAuthentication(_)) {
                        cx.emit(RdpEvent::GatewaySignInRefused).await;
                    }
                    cx.emit_failure(&failure).await;
                    return cx
                        .emit(RdpEvent::State(TransportState::Failed(failure.kind())))
                        .await;
                }
            }
        }
    }

    /// The trust that decides on a certificate of `role`.
    fn trust_for(&self, role: CertificateRole) -> Option<Arc<CertificateTrust>> {
        match role {
            CertificateRole::Server => Some(self.trust.clone()),
            CertificateRole::Gateway => self.gateway_trust.clone(),
        }
    }

    /// Asks the refresh hook where the coming reconnect goes and applies its answer; the
    /// reason when it stops the session instead. The hook runs on this session's own thread,
    /// so a short blocking read there holds up no other session.
    fn refresh<D: Driver>(&mut self, driver: &mut D) -> Option<String> {
        match self.refresh.as_mut()?.refresh() {
            Refreshed::Keep => None,
            Refreshed::Update(target) => {
                self.reconnector.set_connect(target.connect);
                driver.retarget(target);
                None
            }
            Refreshed::Stop(reason) => Some(reason),
        }
    }
}
