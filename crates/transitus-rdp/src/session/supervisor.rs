//! The session's state machine over a [`Driver`]: connect, ask about certificates, reconnect.
//!
//! The loop itself is `transitus_proto`'s [`supervise`]; this module is the RDP side of it.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transitus_proto::lifecycle::LadderStep;
use transitus_proto::supervisor::{Cycle, Supervised, supervise};
use transitus_proto::transport::{ErrorKind, TransportState};

use super::{Context, Driver, Ended, RdpEvent};
use crate::error::{RdpError, RdpFailure};
use crate::reconnect::{Next, Reconnector, Refreshed, RetryRefresh};
use crate::tls::{CertificateRole, CertificateTrust, TrustPrompter, UntrustedCertificate};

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
    pub(super) async fn run<D: Driver>(self, driver: D, cx: &mut Context) {
        let close = cx.close.clone();
        let mut run = Run {
            supervisor: self,
            driver,
            close,
            cx,
            spent: Duration::ZERO,
        };
        supervise(&mut run).await;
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

/// One run of a [`Supervisor`] over its driver and context.
struct Run<'a, D> {
    supervisor: Supervisor,
    driver: D,
    cx: &'a mut Context,
    /// The user disconnected; a clone, so it can be awaited while the driver borrows `cx`.
    close: CancellationToken,
    /// Connect time of the current connect so far; an accepted certificate carries it over.
    spent: Duration,
}

impl<D: Driver> Run<'_, D> {
    /// Waits `delay`; [`ControlFlow::Break`] once the session is closed when the user
    /// disconnects first.
    async fn pause(&mut self, delay: Duration) -> ControlFlow<()> {
        tokio::select! {
            () = self.cx.close.cancelled() => {
                self.cx.emit(RdpEvent::State(TransportState::Closed)).await;
                ControlFlow::Break(())
            }
            () = tokio::time::sleep(delay) => ControlFlow::Continue(()),
        }
    }

    /// Asks about an untrusted certificate: [`Cycle::Again`] when it was accepted, the error
    /// the attempt failed with otherwise.
    async fn decide(&mut self, certificate: &UntrustedCertificate) -> Cycle<RdpError> {
        let error = match self.supervisor.trust_for(certificate.role) {
            // Nowhere to keep a decision: never ask, never accept.
            None => RdpError::CertificateRejected(certificate.role),
            Some(trust) => {
                let decision = tokio::select! {
                    () = self.cx.close.cancelled() => {
                        self.cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        return Cycle::Done;
                    }
                    decision = tokio::time::timeout(
                        self.supervisor.prompt_timeout,
                        self.supervisor.prompter.ask(certificate.clone()),
                    ) => decision,
                };
                match decision {
                    Ok(decision) => match trust.decide(certificate, decision).await {
                        // Accepted: try again right away.
                        Ok(()) => return Cycle::Again,
                        Err(error) => error,
                    },
                    // The dropped question withdraws its dialog.
                    Err(_) => RdpError::CertificatePromptTimedOut,
                }
            }
        };
        Cycle::Failed { error, ran: false }
    }

    /// Runs a connection that came up until it ends.
    async fn run_connected(&mut self) -> Cycle<RdpError> {
        let cx = &mut *self.cx;
        cx.emit(RdpEvent::State(TransportState::Connected)).await;
        let up_since = Instant::now();
        let ended = self.driver.run(cx).await;
        // Established only once drawn: a dropped bad sign-in is never retried.
        if cx.shown {
            self.supervisor.reconnector.connected(up_since.elapsed());
        }
        match ended {
            Ended::Closed => {
                cx.emit(RdpEvent::State(TransportState::Closed)).await;
                Cycle::Done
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
                cx.emit(RdpEvent::State(state)).await;
                Cycle::Done
            }
            Ended::Lost(error) => Cycle::Failed { error, ran: true },
            Ended::Redirected(hop) => {
                // Not a failure: straight to the target, no backoff.
                tracing::info!(endpoint = %hop.endpoint(), "RDP server redirected the session");
                cx.emit(RdpEvent::Redirecting {
                    endpoint: hop.endpoint(),
                })
                .await;
                self.driver.redirect(*hop);
                cx.emit(RdpEvent::State(TransportState::Connecting)).await;
                Cycle::Again
            }
        }
    }
}

impl<D: Driver> Supervised for Run<'_, D> {
    type Error = RdpError;

    async fn begin(&mut self) -> ControlFlow<()> {
        self.cx
            .emit(RdpEvent::State(TransportState::Connecting))
            .await;
        self.cx
            .emit(RdpEvent::ConnectAttempt {
                attempt: 1,
                of: self.supervisor.reconnector.connect_attempts(),
            })
            .await;
        ControlFlow::Continue(())
    }

    async fn cycle(&mut self) -> Cycle<RdpError> {
        self.cx.shown = false;
        let timeout = self.supervisor.reconnector.timeout();
        let budget = timeout.saturating_sub(self.spent);
        let started = Instant::now();
        let attempt = tokio::select! {
            () = self.close.cancelled() => Err(None),
            result = tokio::time::timeout(budget, self.driver.connect(self.cx)) => match result {
                Ok(result) => result.map_err(Some),
                Err(_) => Err(Some(RdpError::ConnectTimedOut(timeout))),
            },
        };
        self.spent += started.elapsed();
        if !matches!(attempt, Err(Some(RdpError::Untrusted(_)))) {
            self.spent = Duration::ZERO;
        }
        match attempt {
            Err(None) => {
                self.cx.emit(RdpEvent::State(TransportState::Closed)).await;
                Cycle::Done
            }
            Ok(()) => self.run_connected().await,
            Err(Some(RdpError::Untrusted(certificate))) => self.decide(&certificate).await,
            Err(Some(error)) => Cycle::Failed { error, ran: false },
        }
    }

    fn step(&mut self, failure: &RdpError, ran: bool) -> LadderStep {
        // Whether the connect came up: a loss after that is not a failed connect attempt.
        let next = if ran {
            self.supervisor.reconnector.on_failure(failure)
        } else {
            self.supervisor.reconnector.on_connect_failure(failure)
        };
        match next {
            Next::Retry { attempt, delay } => LadderStep::Reconnect { attempt, delay },
            // `of` is always the reconnector's connect attempts, read again in `connect_again`.
            Next::Again { attempt, delay, .. } => LadderStep::Connect { attempt, delay },
            Next::GiveUp => LadderStep::GiveUp,
        }
    }

    async fn connect_again(
        &mut self,
        failure: RdpError,
        attempt: u32,
        delay: Duration,
    ) -> ControlFlow<()> {
        let of = self.supervisor.reconnector.connect_attempts();
        tracing::info!(attempt, of, ?delay, error = %failure, "RDP connect failed, trying again");
        self.cx.emit_failure(&failure).await;
        self.cx
            .emit(RdpEvent::ConnectRetrying {
                failed: attempt - 1,
                of,
                delay,
                reason: (&failure).into(),
            })
            .await;
        self.pause(delay).await?;
        self.cx.emit(RdpEvent::ConnectAttempt { attempt, of }).await;
        ControlFlow::Continue(())
    }

    async fn reconnect(
        &mut self,
        failure: RdpError,
        attempt: u32,
        delay: Duration,
    ) -> ControlFlow<()> {
        tracing::info!(attempt, ?delay, error = %failure, "RDP connection lost, reconnecting");
        self.cx.emit_failure(&failure).await;
        self.cx
            .emit(RdpEvent::State(TransportState::Reconnecting))
            .await;
        self.cx
            .emit(RdpEvent::Reconnecting {
                attempt,
                max_attempts: self.supervisor.reconnector.max_attempts(),
                delay,
            })
            .await;
        self.pause(delay).await?;
        if let Some(reason) = self.supervisor.refresh(&mut self.driver) {
            tracing::info!(%reason, "RDP reconnect stopped");
            self.cx
                .emit(RdpEvent::Error(RdpFailure::message(
                    ErrorKind::Connect,
                    reason,
                )))
                .await;
            self.cx
                .emit(RdpEvent::State(TransportState::Failed(ErrorKind::Connect)))
                .await;
            return ControlFlow::Break(());
        }
        self.cx
            .emit(RdpEvent::State(TransportState::Connecting))
            .await;
        ControlFlow::Continue(())
    }

    async fn give_up(&mut self, failure: RdpError) {
        let failure = self.supervisor.reconnector.give_up_reason(failure);
        tracing::info!(error = %failure, "RDP session failed");
        if matches!(failure, RdpError::GatewayAuthentication(_)) {
            self.cx.emit(RdpEvent::GatewaySignInRefused).await;
        }
        self.cx.emit_failure(&failure).await;
        self.cx
            .emit(RdpEvent::State(TransportState::Failed(failure.kind())))
            .await;
    }
}
