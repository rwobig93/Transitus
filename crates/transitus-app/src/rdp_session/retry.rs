//! The automatic reconnect of a saved RDP tab follows its saved session ([`SavedRetry`]).
//!
//! Before each automatic reconnect the session thread reads the saved session again: an edited
//! security mode, route (jump hosts, proxy) or reconnect count applies to that retry. What only
//! a manual Reconnect may ask for stops the retries instead, with the reason as the tab's
//! failure: a deleted, retyped or unreadable session, another credential, other channel
//! settings, a security mode the admin policy forbids, another host or port, another RD Gateway
//! (or none, or another way to sign in to it), a route that cannot be opened.
//! The certificate trust, the typed account and the gateway account stay the session's; the
//! certificate is checked on the new endpoint as on any connect. The display scale, the monitors
//! and the tab title are fixed when the session starts (the resize negotiator, the channels and
//! the tab are wired then), so an edit of them takes effect on the next manual Reconnect.

use std::sync::{Arc, Mutex, PoisonError};

use transitus_core::model::{RdpChannelGate, RdpChannelSettings};
use transitus_core::settings::ProxyMode;
use transitus_rdp::{ConnectAttempts, Refreshed, RetryRefresh, RetryTarget};

use super::RdpTarget;
use super::gateway::GatewayLeg;
use crate::remote_profiles::ProfileInputs;
use crate::session::ChainSource;
use crate::session::spec::{SavedResolver, SavedStop};
use crate::strings;
use crate::workspace::TabId;

/// The target an automatic reconnect switched the session to, for the tab to show (endpoint,
/// route, security); taken by the tab with the next state event.
#[derive(Clone, Debug, Default)]
pub struct Retargeted(Arc<Mutex<Option<RdpTarget>>>);

impl Retargeted {
    fn set(&self, target: RdpTarget) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(target);
    }

    pub fn take(&self) -> Option<RdpTarget> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

/// What a saved tab's session started with, which a reconnect compares the saved session to.
pub struct SavedRetry {
    pub saved: SavedResolver,
    pub tab: TabId,
    /// What the session connects to now.
    pub running: RdpTarget,
    /// The channel settings the session's channels were planned from.
    pub channels: RdpChannelSettings,
    /// The admin policy and the proxy settings as of the session's start.
    pub gate: RdpChannelGate,
    pub proxy: ProxyMode,
    pub locked_proxy: bool,
    pub profiles: ProfileInputs,
    pub chains: Option<ChainSource>,
    pub retargeted: Retargeted,
    /// How the session dials through its RD Gateway, when it has one.
    pub gateway: Option<Arc<GatewayLeg>>,
}

impl SavedRetry {
    /// This hook, dialling through `gateway` when the session has one.
    pub fn with_gateway(self, gateway: Option<Arc<GatewayLeg>>) -> Self {
        Self { gateway, ..self }
    }

    /// The target of the coming reconnect: `None` keeps the current one, the error is why the
    /// retries stop.
    fn next(&mut self) -> Result<Option<RetryTarget>, String> {
        let stopped = |stop: SavedStop| strings::saved_stop(&stop);
        let saved = self.saved.read().map_err(stopped)?;
        let resolved = self.profiles.resolve(self.saved.dir(), saved);
        let saved = &resolved.saved;
        let rdp = saved.rdp().map_err(stopped)?;
        if saved.session.protocol.credential() != self.running.credential {
            return Err(strings::RDP_RETRY_STOP_CREDENTIAL.to_owned());
        }
        let settings = rdp.settings();
        if settings.channels() != self.channels {
            return Err(strings::RDP_RETRY_STOP_CHANNELS.to_owned());
        }
        if !self.gate.permits(settings.security) {
            return Err(strings::RDP_TLS_ONLY_FORBIDDEN.to_owned());
        }
        let target = RdpTarget::from_resolved(&resolved, &self.proxy, self.locked_proxy)
            .ok_or_else(|| {
                stopped(SavedStop::ProtocolChanged(
                    saved.session.protocol.kind_label(),
                ))
            })?
            .map_err(|reason| strings::rdp_retry_stop_route(&reason))?;
        let target = target
            .under(&self.gate)
            .map_err(|reason| reason.to_owned())?;
        if !target.host.eq_ignore_ascii_case(&self.running.host) || target.port != self.running.port
        {
            return Err(strings::RDP_RETRY_STOP_ENDPOINT.to_owned());
        }
        if !target.same_gateway(&self.running) {
            return Err(strings::RDP_RETRY_STOP_GATEWAY.to_owned());
        }
        if target.connects_like(&self.running) {
            return Ok(None);
        }
        let dialer = target
            .dialer(self.chains.as_ref(), self.tab, self.gateway.as_deref())
            .map_err(|reason| strings::rdp_retry_stop_route(&reason))?;
        self.running.follow(&target);
        self.retargeted.set(self.running.clone());
        Ok(Some(RetryTarget {
            host: target.host,
            port: target.port,
            security: target.security,
            dialer,
            connect: ConnectAttempts::from(&target.connect),
        }))
    }
}

impl RetryRefresh for SavedRetry {
    fn refresh(&mut self) -> Refreshed {
        match self.next() {
            Ok(None) => Refreshed::Keep,
            Ok(Some(target)) => Refreshed::Update(target),
            Err(reason) => {
                tracing::info!(%reason, "the saved RDP session stops the automatic reconnect");
                Refreshed::Stop(reason)
            }
        }
    }
}
