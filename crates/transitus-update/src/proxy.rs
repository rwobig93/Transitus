//! Which proxy the update check goes through.
//!
//! Resolution order (`docs/dev/security-model.md`, Admin policy and enterprise): the system default, unless the
//! user configured a custom proxy, unless an admin policy manages the setting, which wins over
//! both. The policy-over-user precedence itself is [`transitus_core::settings::resolve_settings`];
//! this module takes its result plus the lock flag, records where the choice came from, and turns
//! it into an HTTP client proxy.

use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};
use ureq::{Proxy, ProxyProtocol};

/// Where the proxy choice came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxySource {
    /// Nothing configured: the system proxy settings apply.
    System,
    /// The user's custom proxy.
    User,
    /// An admin policy manages the proxy (whether system or custom).
    Policy,
}

/// The resolved proxy choice for update traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPlan {
    mode: ProxyMode,
    source: ProxySource,
}

/// The configured proxy cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid proxy configuration: {0}")]
pub struct ProxyError(String);

impl ProxyPlan {
    /// `effective` and `policy_locked` are the effective proxy setting and its
    /// `LockedFields::proxy` flag from `resolve_settings`.
    pub fn from_settings(effective: &ProxyMode, policy_locked: bool) -> Self {
        let source = match (policy_locked, effective) {
            (true, _) => ProxySource::Policy,
            (false, ProxyMode::System) => ProxySource::System,
            (false, ProxyMode::Custom(_)) => ProxySource::User,
        };
        Self {
            mode: effective.clone(),
            source,
        }
    }

    pub fn mode(&self) -> &ProxyMode {
        &self.mode
    }

    pub fn source(&self) -> ProxySource {
        self.source
    }

    /// The explicit proxy to hand the HTTP client, or `None` to keep its default, which reads
    /// the system proxy (environment variables, plus the Internet Settings registry on Windows).
    pub(crate) fn explicit_proxy(&self) -> Result<Option<Proxy>, ProxyError> {
        let ProxyMode::Custom(config) = &self.mode else {
            return Ok(None);
        };
        if config.credential.is_some() {
            tracing::warn!("proxy credentials are not used for update checks");
        }
        build_proxy(config).map(Some)
    }
}

impl Default for ProxyPlan {
    fn default() -> Self {
        Self::from_settings(&ProxyMode::System, false)
    }
}

fn build_proxy(config: &ProxyConfig) -> Result<Proxy, ProxyError> {
    if config.host.trim().is_empty() {
        return Err(ProxyError("the proxy host is empty".into()));
    }
    let protocol = match config.kind {
        ProxyKind::Http => ProxyProtocol::Http,
        // `h` lets the proxy resolve the update server's name, so it is not looked up locally.
        ProxyKind::Socks => ProxyProtocol::Socks5h,
    };
    Proxy::builder(protocol)
        .host(&config.host)
        .port(config.port)
        .build()
        .map_err(|err| ProxyError(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};

    fn custom(kind: ProxyKind, host: &str, port: u16) -> ProxyMode {
        ProxyMode::Custom(ProxyConfig {
            kind,
            host: host.into(),
            port,
            credential: None,
        })
    }

    /// Resolves through the real settings precedence, as the app does.
    fn plan(user: ProxyMode, policy: Option<ProxyMode>) -> ProxyPlan {
        let user = UserSettings {
            proxy: user,
            ..UserSettings::default()
        };
        let policy = AdminPolicy {
            proxy: policy,
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, Some(&user), &UserSettings::default());
        ProxyPlan::from_settings(&effective.proxy, locked.proxy)
    }

    #[test]
    fn nothing_configured_uses_the_system_proxy() {
        let plan = plan(ProxyMode::System, None);

        assert_eq!(plan.source(), ProxySource::System);
        assert_eq!(plan.mode(), &ProxyMode::System);
        assert!(plan.explicit_proxy().expect("no error").is_none());
        assert_eq!(ProxyPlan::default(), plan);
    }

    #[test]
    fn a_custom_user_proxy_overrides_the_system_default() {
        let plan = plan(custom(ProxyKind::Http, "user-proxy.example", 3128), None);

        assert_eq!(plan.source(), ProxySource::User);
        let proxy = plan.explicit_proxy().expect("valid").expect("explicit");
        assert_eq!(proxy.protocol(), ProxyProtocol::Http);
        assert_eq!(proxy.host(), "user-proxy.example");
        assert_eq!(proxy.port(), 3128);
    }

    #[test]
    fn a_policy_proxy_wins_over_a_custom_user_proxy() {
        let plan = plan(
            custom(ProxyKind::Http, "user-proxy.example", 3128),
            Some(custom(ProxyKind::Socks, "policy-proxy.example", 1080)),
        );

        assert_eq!(plan.source(), ProxySource::Policy);
        let proxy = plan.explicit_proxy().expect("valid").expect("explicit");
        assert_eq!(proxy.protocol(), ProxyProtocol::Socks5h);
        assert_eq!(proxy.host(), "policy-proxy.example");
        assert_eq!(proxy.port(), 1080);
    }

    #[test]
    fn a_policy_requiring_the_system_proxy_wins_over_a_custom_user_proxy() {
        let plan = plan(
            custom(ProxyKind::Http, "user-proxy.example", 3128),
            Some(ProxyMode::System),
        );

        assert_eq!(plan.source(), ProxySource::Policy);
        assert!(plan.explicit_proxy().expect("no error").is_none());
    }

    #[test]
    fn an_unusable_custom_proxy_is_an_error_not_a_silent_direct_connection() {
        let plan = ProxyPlan::from_settings(&custom(ProxyKind::Http, "", 3128), false);

        assert!(plan.explicit_proxy().is_err());
    }
}
