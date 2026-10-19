//! The operating system's proxy, for `ProxyMode::System`.
//!
//! [`SystemProxy::detect`] reads the proxy environment variables (`ALL_PROXY`, `HTTPS_PROXY`,
//! `HTTP_PROXY`, `SOCKS_PROXY`, `NO_PROXY`, lowercase first like curl) on every platform and, on
//! Windows with none of them set, the Internet Settings registry values `ProxyEnable`,
//! `ProxyServer` and `ProxyOverride`. [`SystemProxy::proxy_for`] then answers which proxy a
//! connection to `host:port` goes through, honouring the bypass list. These are the sources the
//! update check's HTTP client reads as well.
//!
//! Not supported: PAC and WPAD auto configuration (no script is fetched or run), the GNOME and
//! KDE desktop settings, TLS to the proxy (`https://` proxy URLs), and proxy credentials: a user
//! name or password in a proxy URL is ignored and never logged. `socks4://` and `socks4a://` are
//! supported (a SOCKS4 proxy gets an empty user id from the system settings).
//!
//! The environment and registry readers are thin shells over pure parsers, so every rule here is
//! tested without touching either.

use std::net::{IpAddr, Ipv6Addr};

use super::{ProxyConfig, ProxyKind};
use crate::model::SocksVersion;

const DEFAULT_HTTP_PORT: u16 = 80;
const DEFAULT_SOCKS_PORT: u16 = 1080;

/// Why a proxy setting was not used. Carries no part of the value: it may hold credentials.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyUrlError {
    #[error("the proxy value is empty")]
    Empty,
    #[error("the proxy scheme `{0}` is not supported")]
    UnsupportedScheme(String),
    #[error("the proxy value is not a host and port")]
    Invalid,
}

/// A proxy address parsed from an environment variable or a registry value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedProxy {
    config: ProxyConfig,
    /// The value carried a user name or password, which is dropped.
    credentials_ignored: bool,
}

impl ParsedProxy {
    /// `[scheme://][user[:password]@]host[:port][/...]`. A scheme decides the kind (and SOCKS
    /// version), else `default_kind` does; a missing port is the kind's default.
    fn parse(text: &str, default_kind: ProxyKind) -> Result<Self, ProxyUrlError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(ProxyUrlError::Empty);
        }
        let (kind, socks_version, rest) = match text.split_once("://") {
            Some((scheme, rest)) if is_scheme(scheme) => {
                let (kind, version) = kind_of_scheme(scheme)?;
                (kind, version, rest)
            }
            Some(_) => return Err(ProxyUrlError::Invalid),
            None => (default_kind, SocksVersion::default(), text),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (userinfo, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(userinfo), host_port),
            None => (None, authority),
        };
        let (host, port) = split_host_port(host_port)?;
        let port = port.unwrap_or(match kind {
            ProxyKind::Http => DEFAULT_HTTP_PORT,
            ProxyKind::Socks => DEFAULT_SOCKS_PORT,
        });
        Ok(Self {
            config: ProxyConfig {
                kind,
                host,
                port,
                credential: None,
                username: None,
                socks_version,
            },
            credentials_ignored: userinfo.is_some(),
        })
    }
}

fn is_scheme(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn kind_of_scheme(scheme: &str) -> Result<(ProxyKind, SocksVersion), ProxyUrlError> {
    match scheme.to_ascii_lowercase().as_str() {
        "http" => Ok((ProxyKind::Http, SocksVersion::default())),
        "socks" | "socks5" | "socks5h" => Ok((ProxyKind::Socks, SocksVersion::V5)),
        "socks4" => Ok((ProxyKind::Socks, SocksVersion::V4)),
        "socks4a" => Ok((ProxyKind::Socks, SocksVersion::V4a)),
        other => Err(ProxyUrlError::UnsupportedScheme(other.to_owned())),
    }
}

/// `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 literal; the host comes back without
/// brackets.
fn split_host_port(text: &str) -> Result<(String, Option<u16>), ProxyUrlError> {
    let (host, port) = if let Some(inner) = text.strip_prefix('[') {
        let (host, rest) = inner.split_once(']').ok_or(ProxyUrlError::Invalid)?;
        match rest {
            "" => (host, None),
            _ => (
                host,
                Some(rest.strip_prefix(':').ok_or(ProxyUrlError::Invalid)?),
            ),
        }
    } else if text.parse::<Ipv6Addr>().is_ok() {
        (text, None)
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    let bad_char = |c: char| c.is_whitespace() || c.is_control();
    // A colon in the host is only valid in an IPv6 literal.
    if host.is_empty()
        || host.chars().any(bad_char)
        || (host.contains(':') && host.parse::<Ipv6Addr>().is_err())
    {
        return Err(ProxyUrlError::Invalid);
    }
    let port = match port {
        None | Some("") => None,
        Some(port) => match port.parse::<u16>() {
            Ok(port) if port != 0 => Some(port),
            _ => return Err(ProxyUrlError::Invalid),
        },
    };
    Ok((host.to_owned(), port))
}

/// A connection target with its host normalized for matching: lowercase, no brackets, no
/// trailing dot.
struct Target {
    host: String,
    ip: Option<IpAddr>,
    port: u16,
}

impl Target {
    fn new(host: &str, port: u16) -> Self {
        let host = host.trim();
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        Self { host, ip, port }
    }

    fn is_loopback(&self) -> bool {
        match self.ip {
            Some(ip) => ip.is_loopback(),
            None => self.host == "localhost" || self.host.ends_with(".localhost"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pattern {
    /// `<local>`: a bare host name without dots.
    Local,
    Ip(IpAddr),
    Cidr {
        network: IpAddr,
        prefix: u8,
    },
    /// The name and its subdomains; only the subdomains for a `.name` rule.
    Domain {
        name: String,
        subdomains_only: bool,
    },
    /// A name with `*` wildcards, such as `*.corp.example` or `192.168.*`.
    Glob(String),
}

/// One entry of a bypass list (`NO_PROXY`, `ProxyOverride`): hosts matching it connect directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BypassRule {
    pattern: Pattern,
    port: Option<u16>,
}

impl BypassRule {
    /// One list entry: `*`, `<local>`, a host, `.suffix`, `*.suffix`, an IPv4 or IPv6 address,
    /// a CIDR range, any of them as `host:port` (`[v6]:port` for IPv6). `None` for an empty or
    /// malformed entry.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase();
        let text = match text.split_once("://") {
            Some((scheme, rest)) if is_scheme(scheme) => rest,
            _ => &text,
        };
        if text == "<local>" {
            return Some(Self {
                pattern: Pattern::Local,
                port: None,
            });
        }
        let (host, port) = Self::split_port(text)?;
        let host = host.trim_end_matches('.');
        let pattern = if let Some((network, prefix)) = host.split_once('/') {
            let network = network.parse::<IpAddr>().ok()?;
            let prefix = prefix.parse::<u8>().ok()?;
            let longest = if network.is_ipv4() { 32 } else { 128 };
            (prefix <= longest).then_some(Pattern::Cidr { network, prefix })?
        } else if let Ok(ip) = host.parse::<IpAddr>() {
            Pattern::Ip(ip.to_canonical())
        } else if host.contains('*') {
            Pattern::Glob(host.to_owned())
        } else {
            let (name, subdomains_only) = match host.strip_prefix('.') {
                Some(name) => (name, true),
                None => (host, false),
            };
            if name.is_empty() || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return None;
            }
            Pattern::Domain {
                name: name.to_owned(),
                subdomains_only,
            }
        };
        Some(Self { pattern, port })
    }

    /// Splits an optional port off `host`, `host:port`, `[v6]` or `[v6]:port`. Several colons
    /// without brackets are an IPv6 literal, not a port.
    fn split_port(text: &str) -> Option<(&str, Option<u16>)> {
        if let Some(inner) = text.strip_prefix('[') {
            let (host, rest) = inner.split_once(']')?;
            return match rest {
                "" => Some((host, None)),
                _ => Some((host, Some(rest.strip_prefix(':')?.parse().ok()?))),
            };
        }
        match text.split_once(':') {
            Some((host, port)) if !port.contains(':') => Some((host, Some(port.parse().ok()?))),
            _ => Some((text, None)),
        }
    }

    /// Whether a connection to `host:port` is exempt from the proxy by this rule.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_target(&Target::new(host, port))
    }

    fn matches_target(&self, target: &Target) -> bool {
        if self.port.is_some_and(|port| port != target.port) {
            return false;
        }
        match &self.pattern {
            Pattern::Local => target.ip.is_none() && !target.host.contains('.'),
            Pattern::Ip(ip) => target.ip == Some(*ip),
            Pattern::Cidr { network, prefix } => target
                .ip
                .is_some_and(|ip| cidr_contains(*network, *prefix, ip)),
            Pattern::Domain {
                name,
                subdomains_only,
            } => {
                target.ip.is_none()
                    && ((!subdomains_only && target.host == *name)
                        || target
                            .host
                            .strip_suffix(name.as_str())
                            .is_some_and(|rest| rest.ends_with('.')))
            }
            Pattern::Glob(glob) => wildcard_match(glob, &target.host),
        }
    }
}

fn cidr_contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(network) ^ u32::from(ip)) & mask == 0
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(network) ^ u128::from(ip)) & mask == 0
        }
        _ => false,
    }
}

/// `*` matches any run of characters, everything else matches itself.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let (pattern, text) = (pattern.as_bytes(), text.as_bytes());
    let (mut p, mut t) = (0, 0);
    let (mut star, mut resume) = (None, 0);
    while t < text.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            resume = t;
            p += 1;
        } else if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some(star) = star {
            p = star + 1;
            resume += 1;
            t = resume;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&byte| byte == b'*')
}

/// The hosts that connect directly, from `NO_PROXY` or the registry's `ProxyOverride`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassList {
    rules: Vec<BypassRule>,
}

impl BypassList {
    /// Entries separated by commas, semicolons or white space; entries that are empty or
    /// malformed are skipped.
    pub fn parse(text: &str) -> Self {
        let rules = text
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .filter_map(BypassRule::parse)
            .collect();
        Self { rules }
    }

    fn matches(&self, target: &Target) -> bool {
        self.rules.iter().any(|rule| rule.matches_target(target))
    }
}

/// A proxy and where it was read from, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    config: ProxyConfig,
    origin: String,
}

/// Which connections a registry `ProxyServer` entry covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    All,
    Http,
    Https,
    Socks,
}

impl Slot {
    fn default_kind(self) -> ProxyKind {
        match self {
            Slot::Socks => ProxyKind::Socks,
            _ => ProxyKind::Http,
        }
    }
}

/// The proxy settings of the operating system.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemProxy {
    all: Option<Entry>,
    http: Option<Entry>,
    https: Option<Entry>,
    socks: Option<Entry>,
    bypass: BypassList,
}

impl SystemProxy {
    /// Reads the current settings. Not cached: users change them while the app runs.
    pub fn detect() -> Self {
        let system = Self::from_env(|name| std::env::var(name).ok());
        #[cfg(windows)]
        {
            if system.is_empty() {
                return Self::from_internet_settings();
            }
        }
        system
    }

    /// The settings of the proxy environment variables, read through `var`.
    pub fn from_env(var: impl Fn(&str) -> Option<String>) -> Self {
        // Lowercase first, as curl does.
        let read = |name: &str| {
            [name.to_ascii_lowercase(), name.to_ascii_uppercase()]
                .into_iter()
                .find_map(|candidate| {
                    var(&candidate)
                        .filter(|value| !value.trim().is_empty())
                        .map(|value| (candidate, value))
                })
        };
        let entry = |name: &str, default_kind| {
            let (variable, value) = read(name)?;
            let origin = format!("environment variable {variable}");
            Self::entry(&value, default_kind, origin)
        };
        Self {
            all: entry("ALL_PROXY", ProxyKind::Http),
            http: entry("HTTP_PROXY", ProxyKind::Http),
            https: entry("HTTPS_PROXY", ProxyKind::Http),
            socks: entry("SOCKS_PROXY", ProxyKind::Socks),
            bypass: read("NO_PROXY")
                .map(|(_, value)| BypassList::parse(&value))
                .unwrap_or_default(),
        }
    }

    /// The settings of the Windows Internet Settings values: `ProxyEnable`, `ProxyServer`
    /// (`host:port` or `http=h:p;https=h:p;socks=h:p`) and `ProxyOverride`. A PAC script
    /// (`AutoConfigURL`) is not read.
    pub fn from_registry(enabled: bool, server: Option<&str>, over: Option<&str>) -> Self {
        let Some(server) = server.filter(|server| enabled && !server.trim().is_empty()) else {
            return Self::default();
        };
        let mut system = Self {
            bypass: over.map(BypassList::parse).unwrap_or_default(),
            ..Self::default()
        };
        for (slot, value) in Self::split_server_list(server) {
            let target = match slot {
                Slot::All => &mut system.all,
                Slot::Http => &mut system.http,
                Slot::Https => &mut system.https,
                Slot::Socks => &mut system.socks,
            };
            if target.is_none() {
                *target = Self::entry(
                    value,
                    slot.default_kind(),
                    "registry value ProxyServer".to_owned(),
                );
            }
        }
        system
    }

    /// `host:port` alone covers every protocol, `key=value` pairs (separated by `;`) name one;
    /// protocols without a use here (`ftp`) are dropped.
    fn split_server_list(value: &str) -> Vec<(Slot, &str)> {
        value
            .split(|c: char| c == ';' || c.is_whitespace())
            .filter(|part| !part.is_empty())
            .filter_map(|part| match part.split_once('=') {
                None => Some((Slot::All, part)),
                Some((key, value)) => {
                    let slot = match key.to_ascii_lowercase().as_str() {
                        "http" => Slot::Http,
                        "https" => Slot::Https,
                        "socks" => Slot::Socks,
                        _ => return None,
                    };
                    Some((slot, value))
                }
            })
            .collect()
    }

    #[cfg(windows)]
    fn from_internet_settings() -> Self {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        else {
            return Self::default();
        };
        let enabled = key.get_value::<u32, _>("ProxyEnable").unwrap_or(0) != 0;
        let server = key.get_value::<String, _>("ProxyServer").ok();
        let over = key.get_value::<String, _>("ProxyOverride").ok();
        if !enabled && key.get_value::<String, _>("AutoConfigURL").is_ok() {
            tracing::debug!("the system proxy is a PAC script, which is not supported");
        }
        Self::from_registry(enabled, server.as_deref(), over.as_deref())
    }

    /// Parses one setting; a value that cannot be used is logged (without its text) and skipped.
    fn entry(value: &str, default_kind: ProxyKind, origin: String) -> Option<Entry> {
        match ParsedProxy::parse(value, default_kind) {
            Ok(parsed) => {
                if parsed.credentials_ignored {
                    tracing::debug!(source = %origin, "proxy credentials in the value are ignored");
                }
                Some(Entry {
                    config: parsed.config,
                    origin,
                })
            }
            Err(err) => {
                tracing::warn!(source = %origin, %err, "the system proxy setting is not used");
                None
            }
        }
    }

    /// Whether no proxy is configured.
    pub fn is_empty(&self) -> bool {
        self.entries().next().is_none()
    }

    /// In order of preference for a raw TCP connection: a SOCKS proxy, the catch-all, the proxy
    /// for https (HTTP CONNECT), then the one for http.
    fn entries(&self) -> impl Iterator<Item = &Entry> {
        [&self.socks, &self.all, &self.https, &self.http]
            .into_iter()
            .flatten()
    }

    /// The proxy a connection to `host:port` goes through, or `None` to connect directly:
    /// nothing is configured, the target is on the bypass list, or it is the local machine
    /// (loopback is never proxied).
    pub fn proxy_for(&self, host: &str, port: u16) -> Option<ProxyConfig> {
        let target = Target::new(host, port);
        if target.host.is_empty() || target.is_loopback() {
            return None;
        }
        let entry = self.entries().next()?;
        if self.bypass.matches(&target) {
            tracing::debug!(target_host = %target.host, "the system proxy is bypassed for the target");
            return None;
        }
        tracing::debug!(
            source = %entry.origin,
            proxy_host = %entry.config.host,
            proxy_port = entry.config.port,
            target_host = %target.host,
            "connecting through the system proxy"
        );
        Some(entry.config.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> SystemProxy {
        let vars: HashMap<String, String> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        SystemProxy::from_env(|name| vars.get(name).cloned())
    }

    fn proxy(kind: ProxyKind, host: &str, port: u16) -> ProxyConfig {
        ProxyConfig {
            kind,
            host: host.into(),
            port,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        }
    }

    fn parsed(text: &str, kind: ProxyKind) -> Result<ProxyConfig, ProxyUrlError> {
        ParsedProxy::parse(text, kind).map(|parsed| parsed.config)
    }

    fn bypassed(list: &str, host: &str, port: u16) -> bool {
        BypassList::parse(list).matches(&Target::new(host, port))
    }

    #[test]
    fn a_proxy_url_gives_kind_host_and_port() {
        use ProxyKind::{Http, Socks};
        assert_eq!(
            parsed("http://proxy.corp:3128", Http),
            Ok(proxy(Http, "proxy.corp", 3128))
        );
        assert_eq!(
            parsed("socks5://10.0.0.1:1081", Http),
            Ok(proxy(Socks, "10.0.0.1", 1081))
        );
        assert_eq!(
            parsed("SOCKS5H://proxy:1080/", Http),
            Ok(proxy(Socks, "proxy", 1080))
        );
        assert_eq!(
            parsed("proxy.corp:8080", Http),
            Ok(proxy(Http, "proxy.corp", 8080))
        );
        assert_eq!(parsed("proxy:9", Socks), Ok(proxy(Socks, "proxy", 9)));
    }

    #[test]
    fn a_missing_port_is_the_default_of_the_kind() {
        use ProxyKind::{Http, Socks};
        assert_eq!(parsed("http://proxy", Http), Ok(proxy(Http, "proxy", 80)));
        assert_eq!(parsed("proxy:", Http), Ok(proxy(Http, "proxy", 80)));
        assert_eq!(
            parsed("socks5://proxy", Http),
            Ok(proxy(Socks, "proxy", 1080))
        );
    }

    #[test]
    fn socks4_and_socks4a_urls_give_their_version_and_the_socks_default_port() {
        for (url, version) in [
            ("socks4://p:1080", SocksVersion::V4),
            ("SOCKS4A://p:1080", SocksVersion::V4a),
            ("socks4://p", SocksVersion::V4),
        ] {
            let config = parsed(url, ProxyKind::Http).expect(url);
            assert_eq!(config.kind, ProxyKind::Socks, "{url}");
            assert_eq!(config.socks_version, version, "{url}");
            assert_eq!((config.host.as_str(), config.port), ("p", 1080), "{url}");
        }
        let v4 = ParsedProxy::parse("socks4://alice:s3cret@p:1", ProxyKind::Http).expect("parses");
        assert!(v4.credentials_ignored);
        assert_eq!(v4.config.username, None);
        assert_eq!(v4.config.credential, None);
    }

    #[test]
    fn ipv6_proxies_come_back_without_brackets() {
        use ProxyKind::{Http, Socks};
        assert_eq!(
            parsed("http://[fd00::1]:3128", Http),
            Ok(proxy(Http, "fd00::1", 3128))
        );
        assert_eq!(parsed("[::1]", Socks), Ok(proxy(Socks, "::1", 1080)));
        assert_eq!(parsed("fd00::2", Http), Ok(proxy(Http, "fd00::2", 80)));
        assert_eq!(parsed("[fd00::1", Http), Err(ProxyUrlError::Invalid));
        assert_eq!(parsed("[fd00::1]x", Http), Err(ProxyUrlError::Invalid));
    }

    #[test]
    fn credentials_in_a_proxy_url_are_dropped() {
        let parsed = ParsedProxy::parse("http://alice:s3cret@proxy.corp:3128", ProxyKind::Http)
            .expect("parses");

        assert!(parsed.credentials_ignored);
        assert_eq!(parsed.config, proxy(ProxyKind::Http, "proxy.corp", 3128));
        assert!(parsed.config.credential.is_none());
        assert!(
            !ParsedProxy::parse("proxy:1", ProxyKind::Http)
                .expect("parses")
                .credentials_ignored
        );
    }

    #[test]
    fn unsupported_and_malformed_proxy_values_are_refused() {
        use ProxyKind::Http;
        assert_eq!(parsed("", Http), Err(ProxyUrlError::Empty));
        assert_eq!(parsed("   ", Http), Err(ProxyUrlError::Empty));
        assert_eq!(
            parsed("socks6://proxy:1080", Http),
            Err(ProxyUrlError::UnsupportedScheme("socks6".into()))
        );
        assert_eq!(
            parsed("https://proxy:443", Http),
            Err(ProxyUrlError::UnsupportedScheme("https".into()))
        );
        for bad in [
            "http://",
            "proxy:0",
            "proxy:70000",
            "proxy:abc",
            ":80",
            "a b:80",
            "://x",
        ] {
            assert_eq!(parsed(bad, Http), Err(ProxyUrlError::Invalid), "{bad}");
        }
    }

    #[test]
    fn a_refusal_never_echoes_the_value() {
        let err = parsed("https://alice:s3cret@proxy:1", ProxyKind::Http).unwrap_err();
        assert!(!err.to_string().contains("s3cret"));
        let err = parsed("alice:s3cret@:0", ProxyKind::Http).unwrap_err();
        assert!(!err.to_string().contains("s3cret"));
    }

    #[test]
    fn the_environment_yields_each_variable_with_its_default_kind() {
        let system = env(&[
            ("HTTP_PROXY", "http-proxy:3128"),
            ("HTTPS_PROXY", "https-proxy:3129"),
            ("SOCKS_PROXY", "socks-proxy"),
            ("ALL_PROXY", "socks5://all-proxy:1"),
        ]);

        assert_eq!(
            system.http.map(|e| e.config),
            Some(proxy(ProxyKind::Http, "http-proxy", 3128))
        );
        assert_eq!(
            system.https.map(|e| e.config),
            Some(proxy(ProxyKind::Http, "https-proxy", 3129))
        );
        assert_eq!(
            system.socks.map(|e| e.config),
            Some(proxy(ProxyKind::Socks, "socks-proxy", 1080))
        );
        assert_eq!(
            system.all.map(|e| e.config),
            Some(proxy(ProxyKind::Socks, "all-proxy", 1))
        );
    }

    #[test]
    fn a_lowercase_variable_wins_over_an_uppercase_one() {
        let system = env(&[("HTTPS_PROXY", "upper:1"), ("https_proxy", "lower:2")]);
        let entry = system.https.expect("https proxy");

        assert_eq!(entry.config.host, "lower");
        assert_eq!(entry.origin, "environment variable https_proxy");
        let upper_only = env(&[("HTTPS_PROXY", "upper:1")])
            .https
            .expect("https proxy");
        assert_eq!(upper_only.origin, "environment variable HTTPS_PROXY");
    }

    #[test]
    fn empty_and_unusable_variables_are_ignored() {
        let system = env(&[
            ("HTTP_PROXY", ""),
            ("HTTPS_PROXY", "  "),
            ("ALL_PROXY", "https://proxy:1"),
            ("SOCKS_PROXY", "::::"),
        ]);

        assert!(system.is_empty());
        assert!(env(&[]).is_empty());
    }

    #[test]
    fn a_socks_proxy_is_preferred_then_the_catch_all_then_https_then_http() {
        let all = [
            ("HTTP_PROXY", "http:1"),
            ("HTTPS_PROXY", "https:1"),
            ("ALL_PROXY", "all:1"),
            ("SOCKS_PROXY", "socks:1"),
        ];
        let host_of = |pairs: &[(&str, &str)]| env(pairs).proxy_for("db.corp", 22).map(|p| p.host);

        assert_eq!(host_of(&all).as_deref(), Some("socks"));
        assert_eq!(host_of(&all[..3]).as_deref(), Some("all"));
        assert_eq!(host_of(&all[..2]).as_deref(), Some("https"));
        assert_eq!(host_of(&all[..1]).as_deref(), Some("http"));
        assert_eq!(host_of(&[]), None);
    }

    #[test]
    fn loopback_targets_are_never_proxied() {
        let system = env(&[("ALL_PROXY", "proxy:3128")]);

        for host in [
            "localhost",
            "LOCALHOST",
            "app.localhost",
            "127.0.0.1",
            "127.8.9.10",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
        ] {
            assert_eq!(system.proxy_for(host, 22), None, "{host}");
        }
        assert!(system.proxy_for("10.0.0.1", 22).is_some());
        assert!(system.proxy_for("localhost.example", 22).is_some());
        assert_eq!(system.proxy_for("", 22), None);
    }

    #[test]
    fn no_proxy_entries_match_hosts_suffixes_wildcards_and_ports() {
        let list = "example.com, .corp.test ,*.lan,db:5432,10.1.2.3";

        assert!(bypassed(list, "example.com", 22));
        assert!(bypassed(list, "EXAMPLE.com.", 22));
        assert!(bypassed(list, "www.example.com", 22));
        assert!(!bypassed(list, "notexample.com", 22));
        assert!(bypassed(list, "a.corp.test", 22));
        assert!(!bypassed(list, "corp.test", 22));
        assert!(bypassed(list, "printer.lan", 22));
        assert!(!bypassed(list, "lan", 22));
        assert!(bypassed(list, "db", 5432));
        assert!(!bypassed(list, "db", 22));
        assert!(bypassed(list, "10.1.2.3", 22));
        assert!(!bypassed(list, "10.1.2.4", 22));
    }

    #[test]
    fn a_star_bypasses_everything() {
        assert!(bypassed("*", "anything.example", 22));
        assert!(bypassed("*", "10.0.0.1", 22));
        assert!(!bypassed("*:8080", "anything.example", 22));
        assert!(bypassed("*:8080", "anything.example", 8080));
    }

    #[test]
    fn cidr_ranges_cover_ipv4_and_ipv6_addresses() {
        let list = "10.0.0.0/8,192.168.4.0/24,fd00::/8,2001:db8::/32,0.0.0.0/0";

        assert!(bypassed(list, "10.255.0.1", 22));
        assert!(bypassed(list, "192.168.4.77", 22));
        assert!(bypassed(list, "fd12::1", 22));
        assert!(bypassed(list, "[2001:db8::5]", 22));
        assert!(bypassed(list, "8.8.8.8", 22));
        assert!(!bypassed("192.168.4.0/24", "192.168.5.1", 22));
        assert!(!bypassed("10.0.0.0/8", "fd00::1", 22));
        assert!(!bypassed("fd00::/8", "10.0.0.1", 22));
        assert!(!bypassed("10.0.0.0/8", "host.example", 22));
        assert!(bypassed("10.0.0.5/32", "10.0.0.5", 22));
        assert!(!bypassed("10.0.0.5/32", "10.0.0.6", 22));
        assert!(bypassed("::/0", "fe80::1", 22));
    }

    #[test]
    fn ipv6_literals_match_in_any_notation() {
        assert!(bypassed("[fd00::1]:22", "fd00:0:0:0:0:0:0:1", 22));
        assert!(!bypassed("[fd00::1]:22", "fd00::1", 23));
        assert!(bypassed("fd00::1", "[fd00::1]", 22));
        assert!(bypassed("::ffff:10.0.0.1", "10.0.0.1", 22));
    }

    #[test]
    fn local_matches_bare_host_names_only() {
        assert!(bypassed("<local>", "intranet", 22));
        assert!(bypassed("<LOCAL>", "intranet", 22));
        assert!(!bypassed("<local>", "intranet.corp", 22));
        assert!(!bypassed("<local>", "10.0.0.1", 22));
        assert!(!bypassed("<local>", "fd00::1", 22));
    }

    #[test]
    fn registry_overrides_are_semicolon_lists_with_wildcards() {
        let list = "*.corp.example;192.168.*;<local>;http://legacy.test";

        assert!(bypassed(list, "a.corp.example", 22));
        assert!(!bypassed(list, "corp.example", 22));
        assert!(bypassed(list, "192.168.7.7", 22));
        assert!(!bypassed(list, "192.169.7.7", 22));
        assert!(bypassed(list, "nas", 22));
        assert!(bypassed(list, "legacy.test", 22));
        assert!(!bypassed(list, "public.example", 22));
    }

    #[test]
    fn wildcards_match_in_the_middle_and_at_both_ends() {
        assert!(wildcard_match("a*b*c", "a--b--c"));
        assert!(wildcard_match("a*b*c", "abc"));
        assert!(!wildcard_match("a*b*c", "a--c"));
        assert!(wildcard_match("*mid*", "a-mid-b"));
        assert!(wildcard_match("**", ""));
        assert!(!wildcard_match("a", ""));
        assert!(wildcard_match("*.x", "a.b.x"));
    }

    #[test]
    fn malformed_bypass_entries_are_skipped() {
        for bad in [
            "",
            " ",
            ":22",
            "host:abc",
            "10.0.0.0/33",
            "fd00::/129",
            "a/b",
            ".",
            "/8",
        ] {
            assert_eq!(BypassRule::parse(bad), None, "{bad}");
        }
        assert!(!bypassed(",;,  ; ,", "host", 22));
        assert!(bypassed("bad:x, good.example", "good.example", 22));
    }

    #[test]
    fn the_environment_bypass_list_applies() {
        let system = env(&[
            ("https_proxy", "proxy:3128"),
            ("no_proxy", "internal.example,10.0.0.0/8"),
        ]);

        assert_eq!(system.proxy_for("db.internal.example", 22), None);
        assert_eq!(system.proxy_for("10.3.3.3", 22), None);
        assert!(system.proxy_for("db.public.example", 22).is_some());
        let upper = env(&[("HTTPS_PROXY", "proxy:3128"), ("NO_PROXY", "*")]);
        assert_eq!(upper.proxy_for("db.public.example", 22), None);
    }

    #[test]
    fn a_single_registry_server_covers_every_protocol() {
        let system = SystemProxy::from_registry(true, Some("proxy.corp:8080"), Some("<local>"));

        let hop = system.proxy_for("db.corp.example", 22).expect("proxied");
        assert_eq!(hop, proxy(ProxyKind::Http, "proxy.corp", 8080));
        assert_eq!(system.proxy_for("nas", 22), None);
        assert_eq!(
            system.all.expect("all").origin,
            "registry value ProxyServer"
        );
    }

    #[test]
    fn registry_servers_per_protocol_prefer_socks_then_https() {
        let value = "http=h:80;https=s:443;ftp=f:21;socks=k:1080";
        let system = SystemProxy::from_registry(true, Some(value), None);

        assert_eq!(
            system.proxy_for("x.example", 22),
            Some(proxy(ProxyKind::Socks, "k", 1080))
        );
        let no_socks = SystemProxy::from_registry(true, Some("http=h:80;https=s:443"), None);
        assert_eq!(
            no_socks.proxy_for("x.example", 22),
            Some(proxy(ProxyKind::Http, "s", 443))
        );
        let http_only = SystemProxy::from_registry(true, Some("HTTP=h:80;ftp=f:21"), None);
        assert_eq!(
            http_only.proxy_for("x.example", 22),
            Some(proxy(ProxyKind::Http, "h", 80))
        );
    }

    #[test]
    fn registry_server_values_may_carry_a_scheme() {
        let system = SystemProxy::from_registry(
            true,
            Some("http=http://h:3128;socks=socks5://k:9050"),
            None,
        );

        assert_eq!(
            system.proxy_for("x.example", 22),
            Some(proxy(ProxyKind::Socks, "k", 9050))
        );
        assert_eq!(
            system.http.expect("http").config,
            proxy(ProxyKind::Http, "h", 3128)
        );
    }

    #[test]
    fn a_disabled_or_empty_registry_proxy_is_no_proxy() {
        assert!(SystemProxy::from_registry(false, Some("proxy:8080"), None).is_empty());
        assert!(SystemProxy::from_registry(true, None, None).is_empty());
        assert!(SystemProxy::from_registry(true, Some("  "), None).is_empty());
        assert!(SystemProxy::from_registry(true, Some("ftp=f:21"), None).is_empty());
        assert!(SystemProxy::from_registry(true, Some("=;;="), None).is_empty());
    }

    #[test]
    fn the_server_list_splits_on_semicolons_and_white_space() {
        assert_eq!(
            SystemProxy::split_server_list("http=a:1; https=b:2 socks=c:3"),
            [
                (Slot::Http, "a:1"),
                (Slot::Https, "b:2"),
                (Slot::Socks, "c:3")
            ]
        );
        assert_eq!(
            SystemProxy::split_server_list("proxy:1"),
            [(Slot::All, "proxy:1")]
        );
    }

    #[test]
    fn no_parser_panics_on_garbage() {
        let table = [
            "",
            " ",
            "\0",
            "\u{feff}",
            "://",
            "::",
            ":::::",
            "[",
            "]",
            "[]",
            "[]:",
            "[::",
            "@",
            "@@@",
            "a@b@c",
            "http://@",
            "http://:@:",
            "http:///",
            "http://[",
            "http://]/",
            "socks5://[::1",
            "%",
            "%zz",
            "=",
            ";",
            ";;",
            "<local",
            "<local>>",
            "*",
            "**",
            "*:*",
            "/",
            "//",
            "/-1",
            "1/",
            "1.2.3.4/",
            "1.2.3.4/x",
            "256.1.1.1",
            "1.2.3",
            "::/::",
            "[::1]:",
            "[::1]:99999",
            "host:-1",
            "ünï.cöde",
            "日本語.example",
            "a\tb",
            "a\nb",
            "http=",
            "=http",
            "http==",
            "http=;https=",
            "ftp=x;;socks=",
        ];
        for text in table {
            for kind in [ProxyKind::Http, ProxyKind::Socks] {
                let _ = ParsedProxy::parse(text, kind);
            }
            let _ = BypassRule::parse(text);
            let list = BypassList::parse(text);
            let _ = list.matches(&Target::new(text, 0));
            let _ = SystemProxy::split_server_list(text);
            let _ = SystemProxy::from_registry(true, Some(text), Some(text));
            let _ = env(&[("ALL_PROXY", text), ("NO_PROXY", text)]).proxy_for(text, 22);
            let _ = wildcard_match(text, text);
        }
    }

    #[test]
    fn generated_garbage_never_panics_and_loopback_stays_direct() {
        const ALPHABET: &[char] = &[
            'a', 'z', '0', '9', '.', ':', '/', '@', '[', ']', '*', ';', ',', ' ', '=', '<', '>',
            '-', '%', 'é',
        ];
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..4000 {
            let len = (next() % 24) as usize;
            let text: String = (0..len)
                .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
                .collect();
            let system = env(&[("ALL_PROXY", &text), ("NO_PROXY", &text)]);
            let _ = system.proxy_for(&text, (next() % 65536) as u16);
            let _ = SystemProxy::from_registry(true, Some(&text), Some(&text));
            assert_eq!(
                env(&[("ALL_PROXY", "p:1"), ("NO_PROXY", &text)]).proxy_for("127.0.0.1", 22),
                None
            );
        }
    }
}
