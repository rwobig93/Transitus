//! Which proxy the update check goes through.
//!
//! Resolution order (`docs/dev/security-model.md`, Admin policy and enterprise): the system default, unless the
//! user configured a custom proxy, unless an admin policy manages the setting, which wins over
//! both. The policy-over-user precedence itself is [`transitus_core::settings::resolve_settings`];
//! this module takes its result plus the lock flag, records where the choice came from, and turns
//! it into an HTTP client proxy.
//!
//! A custom proxy's `credential` names a vault entry this crate cannot read: a
//! [`ProxyAuthSource`] the app supplies resolves it each time a client is built, so a vault
//! unlocked after start-up is used by the next request. Without one the proxy is used
//! unauthenticated.

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};
use ureq::{Proxy, ProxyProtocol};

/// The username and password an authenticating proxy asks for. `Debug` prints neither.
#[derive(Debug)]
pub struct ProxyAuth {
    username: Secret<String>,
    password: Secret<String>,
}

impl ProxyAuth {
    pub fn new(username: Secret<String>, password: Secret<String>) -> Self {
        Self { username, password }
    }

    pub fn username(&self) -> &Secret<String> {
        &self.username
    }

    pub fn password(&self) -> &Secret<String> {
        &self.password
    }

    /// Whether `proxy` (built with these credentials) reaches the same host and port as `plain`
    /// and sends exactly these credentials. The HTTP client keeps them in an unescaped proxy URI,
    /// so characters such as `/` or `#` would otherwise change where it connects or what it sends.
    fn carried_by(&self, proxy: &Proxy, plain: &Proxy) -> bool {
        let user = self.username.expose_secret().as_str();
        let pass = self.password.expose_secret().as_str();
        let sent_pass = proxy.password().unwrap_or_default();
        let same_credentials = match proxy.protocol() {
            // HTTP basic sends `user:pass` as one value, so only the joined form must match.
            ProxyProtocol::Http => {
                joined(proxy.username().unwrap_or_default(), sent_pass).eq(joined(user, pass))
            }
            _ => proxy.username() == Some(user) && sent_pass == pass,
        };
        same_credentials && proxy.host() == plain.host() && proxy.port() == plain.port()
    }
}

fn joined<'a>(user: &'a str, pass: &'a str) -> impl Iterator<Item = u8> + 'a {
    user.bytes()
        .chain(std::iter::once(b':'))
        .chain(pass.bytes())
}

/// Resolves a proxy credential reference to its username and password; the app implements it
/// over the vault.
pub trait ProxyAuthSource: Send + Sync {
    /// The credentials stored as `credential`, or `None` when they cannot be read right now
    /// (locked vault, missing or unusable entry). Holds no lock once it returns.
    fn resolve(&self, credential: CredentialRef) -> Option<ProxyAuth>;
}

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
    /// A custom proxy's credential is resolved through `auth` now; when it is unavailable the
    /// proxy is used without it.
    pub(crate) fn explicit_proxy(
        &self,
        auth: Option<&dyn ProxyAuthSource>,
    ) -> Result<Option<Proxy>, ProxyError> {
        let ProxyMode::Custom(config) = &self.mode else {
            return Ok(None);
        };
        let resolved = config
            .credential
            .and_then(|credential| auth?.resolve(credential));
        if config.credential.is_some() && resolved.is_none() {
            tracing::warn!(
                "the update proxy credential is unavailable (vault locked or entry unusable): \
                 using the proxy without it"
            );
        }
        build_proxy(config, resolved.as_ref()).map(Some)
    }
}

impl Default for ProxyPlan {
    fn default() -> Self {
        Self::from_settings(&ProxyMode::System, false)
    }
}

fn build_proxy(config: &ProxyConfig, auth: Option<&ProxyAuth>) -> Result<Proxy, ProxyError> {
    if config.host.trim().is_empty() {
        return Err(ProxyError("the proxy host is empty".into()));
    }
    let protocol = match config.kind {
        ProxyKind::Http => ProxyProtocol::Http,
        // `h` lets the proxy resolve the update server's name, so it is not looked up locally.
        ProxyKind::Socks => ProxyProtocol::Socks5h,
    };
    let builder = || {
        Proxy::builder(protocol)
            .host(&config.host)
            .port(config.port)
    };
    let plain = builder()
        .build()
        .map_err(|err| ProxyError(err.to_string()))?;
    let Some(auth) = auth else {
        return Ok(plain);
    };
    let with_auth = builder()
        .username(auth.username.expose_secret())
        .password(auth.password.expose_secret())
        .build();
    match with_auth {
        Ok(proxy) if auth.carried_by(&proxy, &plain) => Ok(proxy),
        _ => {
            tracing::warn!(
                "the update proxy credential has characters the update client cannot send: \
                 using the proxy without it"
            );
            Ok(plain)
        }
    }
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
        assert!(plan.explicit_proxy(None).expect("no error").is_none());
        assert_eq!(ProxyPlan::default(), plan);
    }

    #[test]
    fn a_custom_user_proxy_overrides_the_system_default() {
        let plan = plan(custom(ProxyKind::Http, "user-proxy.example", 3128), None);

        assert_eq!(plan.source(), ProxySource::User);
        let proxy = plan.explicit_proxy(None).expect("valid").expect("explicit");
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
        let proxy = plan.explicit_proxy(None).expect("valid").expect("explicit");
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
        assert!(plan.explicit_proxy(None).expect("no error").is_none());
    }

    #[test]
    fn an_unusable_custom_proxy_is_an_error_not_a_silent_direct_connection() {
        let plan = ProxyPlan::from_settings(&custom(ProxyKind::Http, "", 3128), false);

        assert!(plan.explicit_proxy(None).is_err());
    }

    fn with_credentials(kind: ProxyKind, user: &str, password: &str) -> Proxy {
        let config = ProxyConfig {
            kind,
            host: "proxy.example".into(),
            port: 3128,
            credential: Some(CredentialRef::random()),
        };
        let auth = ProxyAuth::new(
            Secret::new(user.to_owned()),
            Secret::new(password.to_owned()),
        );
        build_proxy(&config, Some(&auth)).expect("valid")
    }

    #[test]
    fn both_proxy_kinds_carry_the_credentials() {
        for kind in [ProxyKind::Http, ProxyKind::Socks] {
            let proxy = with_credentials(kind, "user@corp", "p@ss!");

            assert_eq!(proxy.username(), Some("user@corp"), "{kind:?}");
            assert_eq!(proxy.password(), Some("p@ss!"), "{kind:?}");
            assert_eq!((proxy.host(), proxy.port()), ("proxy.example", 3128));
        }
    }

    #[test]
    fn a_colon_in_the_password_is_kept_for_http_basic_but_not_for_socks() {
        // The client splits `user:pa:ss` at the last colon: HTTP basic joins it back unchanged,
        // SOCKS would send the wrong username and password.
        let http = with_credentials(ProxyKind::Http, "user", "pa:ss");
        let socks = with_credentials(ProxyKind::Socks, "user", "pa:ss");

        assert!(http.username().is_some());
        assert_eq!((socks.username(), socks.password()), (None, None));
        assert_eq!((socks.host(), socks.port()), ("proxy.example", 3128));
    }

    #[test]
    fn credentials_that_would_move_the_proxy_or_break_its_uri_are_left_out() {
        for password in ["a/b", "a#b", "a?b", "a b", "a[b", "pässword"] {
            let proxy = with_credentials(ProxyKind::Http, "user", password);

            assert_eq!((proxy.username(), proxy.password()), (None, None));
            assert_eq!((proxy.host(), proxy.port()), ("proxy.example", 3128));
        }
    }

    #[test]
    fn a_credential_without_a_source_leaves_the_proxy_unauthenticated() {
        let plan = ProxyPlan::from_settings(
            &ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.example".into(),
                port: 3128,
                credential: Some(CredentialRef::random()),
            }),
            false,
        );

        let proxy = plan.explicit_proxy(None).expect("valid").expect("explicit");

        assert_eq!(proxy.username(), None);
    }
}
