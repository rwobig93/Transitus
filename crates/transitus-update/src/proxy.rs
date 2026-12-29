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
//! unauthenticated. A custom proxy's `username` wins over the vault entry's user name. A SOCKS4 or
//! SOCKS4a proxy has no password: only the configured user id is handed to the HTTP client, and
//! [`crate::socks4`] sends it (the client's own SOCKS connector would send an empty one).

use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, SocksVersion};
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
}

/// What is sent to the proxy: a user name, and a password unless the proxy has none (SOCKS4).
struct Login<'a> {
    user: &'a str,
    password: Option<&'a str>,
}

impl Login<'_> {
    /// Whether `proxy` (built with this login) reaches the same host and port as `plain` and
    /// sends exactly it. The HTTP client keeps the login in an unescaped proxy URI, so
    /// characters such as `/` or `#` would otherwise change where it connects or what it sends.
    fn carried_by(&self, proxy: &Proxy, plain: &Proxy) -> bool {
        let user = self.user;
        let pass = self.password.unwrap_or_default();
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
    config
        .validate()
        .map_err(|err| ProxyError(err.to_string()))?;
    let protocol = match (config.kind, config.socks_version) {
        (ProxyKind::Http, _) => ProxyProtocol::Http,
        // `h` lets the proxy resolve the update server's name, so it is not looked up locally.
        (ProxyKind::Socks, SocksVersion::V5) => ProxyProtocol::Socks5h,
        (ProxyKind::Socks, SocksVersion::V4) => ProxyProtocol::Socks4,
        (ProxyKind::Socks, SocksVersion::V4a) => ProxyProtocol::Socks4A,
    };
    let builder = || {
        // Every request to the update server goes through a CONNECT tunnel, plain HTTP included.
        Proxy::builder(protocol)
            .host(&config.host)
            .port(config.port)
            .force_tunnel(true)
    };
    let plain = builder()
        .build()
        .map_err(|err| ProxyError(err.to_string()))?;
    // A configured user name wins over the vault entry's own; SOCKS4 has no password to send.
    let configured = config.username.as_deref().filter(|name| !name.is_empty());
    let login = match (protocol, auth) {
        (ProxyProtocol::Socks4 | ProxyProtocol::Socks4A, _) => configured.map(|user| Login {
            user,
            password: None,
        }),
        (_, auth) => auth.map(|auth| Login {
            user: configured.unwrap_or(auth.username.expose_secret()),
            password: Some(auth.password.expose_secret()),
        }),
    };
    let Some(login) = login else {
        return Ok(plain);
    };
    let mut with_login = builder().username(login.user);
    if let Some(password) = login.password {
        with_login = with_login.password(password);
    }
    match with_login.build() {
        Ok(proxy) if login.carried_by(&proxy, &plain) => Ok(proxy),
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
            username: None,
            socks_version: SocksVersion::V5,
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
            username: None,
            socks_version: SocksVersion::V5,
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
    fn a_colon_in_the_password_is_kept_for_both_proxy_kinds() {
        for kind in [ProxyKind::Http, ProxyKind::Socks] {
            let proxy = with_credentials(kind, "user", "pa:ss");

            assert_eq!(proxy.username(), Some("user"), "{kind:?}");
            assert_eq!(proxy.password(), Some("pa:ss"), "{kind:?}");
        }
    }

    #[test]
    fn characters_that_are_special_in_a_uri_are_sent_unchanged() {
        // The client percent-encodes the login when it builds the proxy URI and decodes it once
        // when it reads it back, so none of these move the proxy or change what is sent.
        for password in ["a/b", "a#b", "a?b", "a b", "a[b", "pässword"] {
            let proxy = with_credentials(ProxyKind::Http, "user", password);

            assert_eq!(proxy.username(), Some("user"), "{password}");
            assert_eq!(proxy.password(), Some(password), "{password}");
            assert_eq!((proxy.host(), proxy.port()), ("proxy.example", 3128));
        }
    }

    #[test]
    fn a_percent_sign_in_the_credentials_is_sent_literally() {
        // A literal `%` (or an existing escape such as `%41`) is not decoded a second time.
        for kind in [ProxyKind::Http, ProxyKind::Socks] {
            for (user, password) in [
                ("user", "50%off"),
                ("user", "a%41b"),
                ("us%er", "pw"),
                ("user", "100%"),
            ] {
                let proxy = with_credentials(kind, user, password);

                assert_eq!(proxy.username(), Some(user), "{kind:?} {user}");
                assert_eq!(proxy.password(), Some(password), "{kind:?} {password}");
                assert_eq!((proxy.host(), proxy.port()), ("proxy.example", 3128));
            }
        }
    }

    fn socks_config(version: SocksVersion, username: Option<&str>) -> ProxyConfig {
        ProxyConfig {
            kind: ProxyKind::Socks,
            host: "proxy.example".into(),
            port: 1080,
            credential: None,
            username: username.map(str::to_owned),
            socks_version: version,
        }
    }

    #[test]
    fn an_http_proxy_tunnels_every_request_with_and_without_credentials() {
        let mut config = socks_config(SocksVersion::V5, None);
        config.kind = ProxyKind::Http;
        let anonymous = build_proxy(&config, None).expect("valid");
        assert!(anonymous.force_tunnel());
        assert!(with_credentials(ProxyKind::Http, "user", "pw").force_tunnel());
    }

    #[test]
    fn each_socks_version_uses_its_client_protocol_and_sends_only_a_user_id_for_socks4() {
        for (version, protocol) in [
            (SocksVersion::V5, ProxyProtocol::Socks5h),
            (SocksVersion::V4, ProxyProtocol::Socks4),
            (SocksVersion::V4a, ProxyProtocol::Socks4A),
        ] {
            let proxy = build_proxy(&socks_config(version, Some("bob")), None).expect("valid");

            assert_eq!(proxy.protocol(), protocol, "{version:?}");
            assert_eq!((proxy.host(), proxy.port()), ("proxy.example", 1080));
            assert_eq!(proxy.password(), None, "{version:?}");
            let user_id = (version != SocksVersion::V5).then_some("bob");
            assert_eq!(proxy.username(), user_id, "{version:?}");
        }
        let anonymous = build_proxy(&socks_config(SocksVersion::V4a, None), None).expect("valid");
        assert_eq!(anonymous.username(), None);
    }

    #[test]
    fn the_configured_user_name_wins_over_the_vault_entry_name() {
        let auth = ProxyAuth::new(Secret::new("vault-user".into()), Secret::new("pw".into()));
        for kind in [ProxyKind::Http, ProxyKind::Socks] {
            let mut config = socks_config(SocksVersion::V5, Some("config-user"));
            config.kind = kind;
            config.credential = Some(CredentialRef::random());

            let proxy = build_proxy(&config, Some(&auth)).expect("valid");
            assert_eq!(proxy.username(), Some("config-user"), "{kind:?}");
            assert_eq!(proxy.password(), Some("pw"), "{kind:?}");

            config.username = None;
            let proxy = build_proxy(&config, Some(&auth)).expect("valid");
            assert_eq!(proxy.username(), Some("vault-user"), "{kind:?}");
        }
    }

    #[test]
    fn an_invalid_custom_proxy_is_refused() {
        let mut socks4_credential = socks_config(SocksVersion::V4, Some("bob"));
        socks4_credential.credential = Some(CredentialRef::random());
        let long_name = socks_config(SocksVersion::V5, Some(&"x".repeat(256)));
        let control = socks_config(
            SocksVersion::V4,
            Some(
                "bo
b",
            ),
        );

        for config in [socks4_credential, long_name, control] {
            assert!(build_proxy(&config, None).is_err(), "{config:?}");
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
                username: None,
                socks_version: SocksVersion::V5,
            }),
            false,
        );

        let proxy = plan.explicit_proxy(None).expect("valid").expect("explicit");

        assert_eq!(proxy.username(), None);
    }
}
