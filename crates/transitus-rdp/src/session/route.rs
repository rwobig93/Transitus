//! Where a connect goes: the saved server or a redirect target, following the Server
//! Redirection PDUs the servers answer with.

use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;

use super::{Context, RdpEvent};
use crate::config::Target;
use crate::error::RdpError;
use crate::redirect::{RedirectChain, RedirectHop};
use crate::stream::Dialer;

/// Where the next connect goes: the saved server, or the target of a redirect that is not
/// connected yet. It also counts the redirects of the current chain.
#[derive(Default)]
pub(super) struct Route {
    chain: RedirectChain,
    /// A redirect target not reached yet: a mid-session redirect, or a target whose
    /// certificate is being asked about.
    pub(super) pending: Option<RedirectHop>,
}

/// How one connection attempt ended when it did not fail.
pub(super) enum Attempted<T> {
    Connected(T),
    Redirected(Box<ServerRedirectionPdu>),
}

/// One connection attempt to a target, behind a seam so the redirect hops are testable
/// without a server.
pub(super) trait Attempt {
    type Connected;

    async fn attempt(
        &mut self,
        target: &Target,
        dialer: &Dialer,
        cx: &mut Context,
    ) -> Result<Attempted<Self::Connected>, RdpError>;
}

impl Route {
    /// Connects to `saved`, or to the pending redirect target, following the redirects the
    /// servers answer with. An untrusted certificate at a target keeps that target pending,
    /// so the retry after an accepted certificate goes straight to it; any other failure
    /// starts the next attempt at `saved`.
    pub(super) async fn connect<A: Attempt>(
        &mut self,
        attempts: &mut A,
        saved: Target,
        dialer: Dialer,
        cx: &mut Context,
    ) -> Result<(A::Connected, Target), RdpError> {
        let (mut target, mut dialer) = match self.pending.take() {
            Some(hop) => match dialer.redirected(&hop.host, hop.port) {
                Some(routed) => (saved.redirected(hop), routed),
                None => {
                    self.clear();
                    return Err(RdpError::redirect_not_routable());
                }
            },
            None => (saved, dialer),
        };
        loop {
            let pdu = match attempts.attempt(&target, &dialer, cx).await {
                Ok(Attempted::Connected(connected)) => return Ok((connected, target)),
                Ok(Attempted::Redirected(pdu)) => pdu,
                Err(error) => return Err(self.failed(&target, error)),
            };
            match self.follow(&pdu, &target, &dialer) {
                Ok((hop, routed)) => {
                    tracing::info!(endpoint = %hop.endpoint(), "RDP server redirected the connection");
                    cx.emit(RdpEvent::Redirecting {
                        endpoint: hop.endpoint(),
                    })
                    .await;
                    target = target.redirected(hop);
                    dialer = routed;
                }
                Err(error) => return Err(self.failed(&target, error)),
            }
        }
    }

    /// The hop a Server Redirection PDU from the connection to `current` asks for, counted,
    /// and `dialer` toward it.
    pub(super) fn follow(
        &mut self,
        pdu: &ServerRedirectionPdu,
        current: &Target,
        dialer: &Dialer,
    ) -> Result<(RedirectHop, Dialer), RdpError> {
        let hop = self.chain.follow(pdu, &current.host, current.port)?;
        let routed = dialer
            .redirected(&hop.host, hop.port)
            .ok_or_else(RdpError::redirect_not_routable)?;
        Ok((hop, routed))
    }

    fn failed(&mut self, target: &Target, error: RdpError) -> RdpError {
        if matches!(error, RdpError::Untrusted(_)) {
            self.pending.clone_from(&target.hop);
        } else {
            self.clear();
        }
        error
    }

    /// A connection drew the desktop: the redirects it took are behind it.
    pub(super) fn drew(&mut self) {
        self.chain.reset();
    }

    /// The next attempt starts at the saved server, with a new chain.
    pub(super) fn clear(&mut self) {
        self.pending = None;
        self.chain.reset();
    }
}

#[cfg(test)]
mod tests;
