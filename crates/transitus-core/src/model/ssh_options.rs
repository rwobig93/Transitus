use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::credential_ref::CredentialRef;
use super::inherit::v1_wire;
use super::{KnockSequence, SmartCardKey, SshConnectionSettings, SshExtrasSettings};

/// Longest host name a forward endpoint may carry.
const MAX_HOST_LEN: usize = 255;

fn loopback() -> String {
    "127.0.0.1".into()
}

fn localhost() -> String {
    "localhost".into()
}

/// Everything an SSH session can ask of the engine beyond connecting: port forwards, agent
/// and X11 forwarding, an inline algorithm override, Kerberos delegation and a smart card key
/// choice. Every unit inherits while absent (forwards: none; agent and X11 forwarding and
/// delegation: off; smart card key: the signer chooses); a session that sets none of the
/// options does not write the table at all.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SshSessionOptions {
    /// The port forwards, one unit: a list set here (an empty one is "explicitly no forwards")
    /// replaces the inherited list entirely, an absent one takes the inherited whole list. There
    /// is no merge and no per-forward inheritance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwards: Option<Vec<PortForwardSpec>>,
    /// Forward the local SSH agent to the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_forwarding: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x11: Option<X11Settings>,
    /// Algorithm lists stored on the session itself. When set it wins over
    /// `SshSessionConfig::algorithm_profile`, which is then ignored.
    #[serde(default)]
    pub algorithm_override: Option<InlineAlgorithms>,
    /// Delegate the Kerberos credential to the server (GSSAPI delegation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate_credentials: Option<bool>,
    /// Which smart card key to sign with.
    #[serde(default, serialize_with = "v1_wire::smartcard_key")]
    pub smartcard_key: Option<SmartCardKey>,
    /// The port knock sent before the server is dialled; an empty one is "explicitly no
    /// knock".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knock: Option<KnockSequence>,
}

impl SshSessionOptions {
    /// Whether no option is set, so the table is not written (as sessions saved before the
    /// options existed). An option set to its off value is kept, so it reads back as set.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The options with every unset unit at its built-in baseline. The forwards are the
    /// session's whole list, or none while unset.
    pub fn effective(&self) -> SshOptionSettings {
        let extras = SshExtrasSettings::builtin();
        let connection = SshConnectionSettings::builtin();
        SshOptionSettings {
            forwards: self.forwards.clone().unwrap_or(extras.forwards),
            agent_forwarding: self.agent_forwarding.unwrap_or(extras.agent_forwarding),
            x11: self.x11.clone().unwrap_or(extras.x11),
            algorithm_override: self.algorithm_override.clone(),
            delegate_credentials: self
                .delegate_credentials
                .unwrap_or(connection.delegate_credentials),
            smartcard_key: self
                .smartcard_key
                .clone()
                .unwrap_or(connection.smartcard_key)
                .choice()
                .cloned(),
            knock: self.knock.clone().unwrap_or(connection.knock),
        }
    }
}

/// The resolved [`SshSessionOptions`] a connection uses: every value decided.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SshOptionSettings {
    pub forwards: Vec<PortForwardSpec>,
    pub agent_forwarding: bool,
    pub x11: X11Settings,
    pub algorithm_override: Option<InlineAlgorithms>,
    pub delegate_credentials: bool,
    pub smartcard_key: Option<SmartCardKeyChoice>,
    pub knock: KnockSequence,
}

/// A stored port forward, mirroring the engine's forward kinds with string addresses.
///
/// A bind beyond loopback needs `allow_non_loopback_bind`; the engine still checks the admin
/// policy before anything is bound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PortForwardSpec {
    /// `-L`: listen locally on `bind_addr:bind_port` (port 0 picks a free one) and tunnel each
    /// connection to `remote_host:remote_port` as seen from the server.
    Local {
        #[serde(default = "loopback")]
        bind_addr: String,
        #[serde(default)]
        bind_port: u16,
        remote_host: String,
        remote_port: u16,
        #[serde(default)]
        allow_non_loopback_bind: bool,
    },
    /// `-R`: ask the server to listen on `remote_bind_addr:remote_bind_port` (port 0 lets the
    /// server choose) and connect each incoming connection to `local_host:local_port`. An
    /// empty address means all interfaces, `localhost` loopback only.
    Remote {
        #[serde(default = "localhost")]
        remote_bind_addr: String,
        #[serde(default)]
        remote_bind_port: u16,
        local_host: String,
        local_port: u16,
        #[serde(default)]
        allow_non_loopback_bind: bool,
    },
    /// `-D`: a local SOCKS5 proxy on `bind_addr:bind_port` (port 0 picks a free one).
    Dynamic {
        #[serde(default = "loopback")]
        bind_addr: String,
        #[serde(default)]
        bind_port: u16,
        #[serde(default)]
        allow_non_loopback_bind: bool,
        /// Clients must present a SOCKS user name and password. They are never stored on the
        /// session: `credential` names the vault password entry they are read from when the
        /// forward starts.
        #[serde(default)]
        socks_auth_required: bool,
        /// The vault password entry holding the login clients must present; only used while
        /// `socks_auth_required` is set, and without one the forward cannot start.
        #[serde(default)]
        credential: Option<CredentialRef>,
    },
}

/// Why a [`PortForwardSpec`] cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SpecError {
    #[error("{0} is empty or malformed")]
    Host(&'static str),
    #[error("{0} must not be 0")]
    Port(&'static str),
    #[error("{0} is not an IP address")]
    Address(&'static str),
}

impl PortForwardSpec {
    /// The vault credential a SOCKS forward reads its login from: `None` for other forwards, for
    /// one that asks for no login (a stored reference is then ignored) and for one without a
    /// credential.
    pub fn socks_credential(&self) -> Option<CredentialRef> {
        match self {
            Self::Dynamic {
                socks_auth_required: true,
                credential,
                ..
            } => *credential,
            _ => None,
        }
    }

    /// The local bind address of a local or dynamic forward, `None` for a remote one or an
    /// address that does not parse.
    pub fn local_bind(&self) -> Option<IpAddr> {
        match self {
            Self::Local { bind_addr, .. } | Self::Dynamic { bind_addr, .. } => {
                bind_addr.parse().ok()
            }
            Self::Remote { .. } => None,
        }
    }

    /// Checks everything that needs no connection: required ports are non-zero, host names are
    /// non-empty and at most 255 bytes, local binds are IP addresses and a remote bind is an IP
    /// address, `localhost` or empty.
    pub fn validate(&self) -> Result<(), SpecError> {
        match self {
            Self::Local {
                bind_addr,
                remote_host,
                remote_port,
                ..
            } => {
                check_ip("bind address", bind_addr)?;
                check_host("remote host", remote_host)?;
                check_port("remote port", *remote_port)
            }
            Self::Remote {
                remote_bind_addr,
                local_host,
                local_port,
                ..
            } => {
                let named = remote_bind_addr.is_empty()
                    || remote_bind_addr.eq_ignore_ascii_case("localhost");
                if !named {
                    check_ip("remote bind address", remote_bind_addr)?;
                }
                check_host("local host", local_host)?;
                check_port("local port", *local_port)
            }
            Self::Dynamic { bind_addr, .. } => check_ip("bind address", bind_addr),
        }
    }
}

impl PortForwardSpec {
    /// Whether the forward listens beyond loopback (for a remote forward, beyond the server's
    /// loopback; an empty address is every interface). An address that does not parse counts as
    /// beyond loopback.
    pub fn is_exposed(&self) -> bool {
        match self {
            Self::Local { bind_addr, .. } | Self::Dynamic { bind_addr, .. } => {
                Self::bind_is_exposed(bind_addr, false)
            }
            Self::Remote {
                remote_bind_addr, ..
            } => Self::bind_is_exposed(remote_bind_addr, true),
        }
    }

    /// The rule behind [`Self::is_exposed`] for an address as typed: a parsed IP address is
    /// exposed unless it is loopback, anything else (an empty remote address is every
    /// interface) is exposed except the name `localhost` of a remote bind.
    pub fn bind_is_exposed(address: &str, remote: bool) -> bool {
        let address = address.trim();
        match address.parse::<IpAddr>() {
            Ok(ip) => !ip.is_loopback(),
            Err(_) => !(remote && address.eq_ignore_ascii_case("localhost")),
        }
    }
}

/// What the administrator lets SSH sessions forward: every switch is on unless an admin policy
/// turns it off, whatever the session asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SshForwardingGate {
    pub port_forwarding: bool,
    /// Forwards that listen beyond loopback; the forward's own opt-in is still needed.
    pub non_loopback_binds: bool,
    pub agent: bool,
    pub x11: bool,
}

impl Default for SshForwardingGate {
    fn default() -> Self {
        Self {
            port_forwarding: true,
            non_loopback_binds: true,
            agent: true,
            x11: true,
        }
    }
}

/// A forwarding feature a session asked for and the gate switched off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingFeature {
    PortForwarding,
    AgentForwarding,
    X11Forwarding,
}

impl SshForwardingGate {
    /// Removes what the gate turns off from `options` and returns what that took away, in a
    /// fixed order. Forwards beyond loopback are not removed here: the engine refuses each one
    /// under its forward policy.
    pub fn restrict(&self, options: &mut SshOptionSettings) -> Vec<ForwardingFeature> {
        let mut denied = Vec::new();
        if !self.port_forwarding && !options.forwards.is_empty() {
            options.forwards.clear();
            denied.push(ForwardingFeature::PortForwarding);
        }
        if !self.agent && options.agent_forwarding {
            options.agent_forwarding = false;
            denied.push(ForwardingFeature::AgentForwarding);
        }
        if !self.x11 && options.x11.mode != X11Mode::Off {
            options.x11.mode = X11Mode::Off;
            denied.push(ForwardingFeature::X11Forwarding);
        }
        denied
    }
}

fn check_ip(what: &'static str, address: &str) -> Result<(), SpecError> {
    address
        .parse::<IpAddr>()
        .map(|_| ())
        .map_err(|_| SpecError::Address(what))
}

fn check_host(what: &'static str, host: &str) -> Result<(), SpecError> {
    if host.is_empty()
        || host.len() > MAX_HOST_LEN
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SpecError::Host(what));
    }
    Ok(())
}

fn check_port(what: &'static str, port: u16) -> Result<(), SpecError> {
    if port == 0 {
        return Err(SpecError::Port(what));
    }
    Ok(())
}

/// How X11 is forwarded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum X11Mode {
    #[default]
    Off,
    /// Restricted access through an untrusted cookie (`ssh -X`).
    Untrusted,
    /// Full access to the local X server (`ssh -Y`). Each connection still needs the user to
    /// confirm the warning; storing the choice confirms nothing.
    Trusted,
}

/// X11 forwarding choice for a session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct X11Settings {
    #[serde(default)]
    pub mode: X11Mode,
    /// Screen number sent in the request (the remote `DISPLAY`'s `.N`).
    #[serde(default)]
    pub screen: u32,
    /// Local X server in `DISPLAY` syntax, overriding discovery.
    #[serde(default)]
    pub display_override: Option<String>,
}

/// Filters picking one smart card key. A filter left unset matches any value; all unset means
/// any key.
///
/// A choice with a `key_id` or `key_label` but no `fingerprint` (typed, not picked from a
/// listing) also names a key on a token that shows its keys only after PIN login: when no key
/// listed without the PIN matches, the token is logged in to and searched for exactly one
/// private key with that id and label.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SmartCardKeyChoice {
    #[serde(default)]
    pub token_label: Option<String>,
    #[serde(default)]
    pub key_label: Option<String>,
    /// PKCS#11 key id (`CKA_ID`) as hex digits in either case, two per byte (`01`, `A1B2`).
    #[serde(default)]
    pub key_id: Option<String>,
    /// OpenSSH SHA-256 fingerprint (`SHA256:...`).
    #[serde(default)]
    pub fingerprint: Option<String>,
}

impl SmartCardKeyChoice {
    /// Whether a token hiding its keys until login is searched for this key: it is named by
    /// id or label, and has no fingerprint (a fingerprint comes from a listing made without
    /// the PIN, so that key was visible without login).
    pub fn searched_after_login(&self) -> bool {
        (self.key_id.is_some() || self.key_label.is_some()) && self.fingerprint.is_none()
    }
}

/// A PKCS#11 key id (`CKA_ID`), typed as hex. Displays as lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmartCardKeyId(Vec<u8>);

/// Why a typed smart card key id is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SmartCardKeyIdError {
    #[error("the key id is empty")]
    Empty,
    #[error("the key id may contain only the hex digits 0-9 and a-f")]
    NotHex,
    #[error("the key id needs an even number of hex digits (two per byte)")]
    OddLength,
}

impl SmartCardKeyId {
    /// Parses hex digits in either case; surrounding whitespace is ignored.
    pub fn parse(text: &str) -> Result<Self, SmartCardKeyIdError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(SmartCardKeyIdError::Empty);
        }
        let digits: Option<Vec<u8>> = text
            .chars()
            .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect();
        let digits = digits.ok_or(SmartCardKeyIdError::NotHex)?;
        if digits.len() % 2 != 0 {
            return Err(SmartCardKeyIdError::OddLength);
        }
        Ok(Self(
            digits
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[high, low]| (high << 4) | low)
                .collect(),
        ))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Display for SmartCardKeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// Which compression algorithms a session's own algorithm set offers.
///
/// Stored as the flag older builds wrote (`false` is [`None`](Self::None), `true` is
/// [`Both`](Self::Both)) or the string `"zlib"`. A file holding `"zlib"` cannot be read by a
/// build that only knows the flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InlineCompression {
    /// No compression.
    #[default]
    None,
    /// Plain `zlib`.
    Zlib,
    /// `zlib@openssh.com` (after authentication) first, then `zlib`.
    Both,
}

impl InlineCompression {
    /// The ordered russh compression names; `none` always stays as the fallback.
    pub fn names(self) -> Vec<String> {
        let names: &[&str] = match self {
            Self::None => &["none"],
            Self::Zlib => &["zlib", "none"],
            Self::Both => &["zlib@openssh.com", "zlib", "none"],
        };
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// The state a stored compression list stands for.
    pub fn of_names(names: &[String]) -> Self {
        let has = |wanted: &str| names.iter().any(|name| name == wanted);
        if has("zlib@openssh.com") {
            Self::Both
        } else if has("zlib") {
            Self::Zlib
        } else {
            Self::None
        }
    }
}

impl Serialize for InlineCompression {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::None => serializer.serialize_bool(false),
            Self::Both => serializer.serialize_bool(true),
            Self::Zlib => serializer.serialize_str("zlib"),
        }
    }
}

impl<'de> Deserialize<'de> for InlineCompression {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Flag(bool),
            Name(String),
        }
        match Stored::deserialize(deserializer)? {
            Stored::Flag(false) => Ok(Self::None),
            Stored::Flag(true) => Ok(Self::Both),
            Stored::Name(name) if name == "zlib" => Ok(Self::Zlib),
            Stored::Name(name) => Err(serde::de::Error::custom(format!(
                "unknown compression `{name}`, expected a boolean or \"zlib\""
            ))),
        }
    }
}

#[cfg(feature = "jsonschema")]
impl schemars::JsonSchema for InlineCompression {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "InlineCompression".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "`false` offers none, `true` offers `zlib@openssh.com` and `zlib`, `\"zlib\"` offers `zlib` only.",
            "anyOf": [
                { "type": "boolean" },
                { "type": "string", "enum": ["zlib"] }
            ]
        })
    }
}

/// Algorithm preferences stored on a session, shaped like
/// [`SshConfigProfile`](crate::model::SshConfigProfile) without the identity. Order is the
/// negotiation preference.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct InlineAlgorithms {
    #[serde(default)]
    pub kex: Vec<String>,
    #[serde(default)]
    pub host_key_algorithms: Vec<String>,
    #[serde(default)]
    pub ciphers: Vec<String>,
    #[serde(default)]
    pub macs: Vec<String>,
    #[serde(default)]
    pub compression: InlineCompression,
    /// Explicit opt-in for legacy algorithms, as on a profile.
    #[serde(default)]
    pub allow_legacy: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_id_is_even_length_hex_in_either_case() {
        let id = SmartCardKeyId::parse(" 0aFf ").expect("hex");
        assert_eq!(id.as_bytes(), [0x0A, 0xFF]);
        assert_eq!(id.to_string(), "0aff");
        assert_eq!(
            SmartCardKeyId::parse("").unwrap_err(),
            SmartCardKeyIdError::Empty
        );
        assert_eq!(
            SmartCardKeyId::parse("  ").unwrap_err(),
            SmartCardKeyIdError::Empty
        );
        assert_eq!(
            SmartCardKeyId::parse("abc").unwrap_err(),
            SmartCardKeyIdError::OddLength
        );
        for bad in ["0g", "01 02", "0x01", "é1"] {
            assert_eq!(
                SmartCardKeyId::parse(bad).unwrap_err(),
                SmartCardKeyIdError::NotHex,
                "{bad}"
            );
        }
    }

    #[test]
    fn a_smart_card_choice_without_a_key_id_still_loads_and_round_trips_with_one() {
        let old: SmartCardKeyChoice =
            toml::from_str("token_label = \"card\"\nkey_label = \"PIV AUTH\"\n").expect("old");
        assert_eq!(old.key_id, None);
        assert!(old.searched_after_login());

        let typed = SmartCardKeyChoice {
            token_label: Some("card".into()),
            key_id: Some("A1b2".into()),
            ..SmartCardKeyChoice::default()
        };
        let text = toml::to_string(&typed).expect("serialize");
        assert!(text.contains("key_id = \"A1b2\""), "{text}");
        assert_eq!(typed, toml::from_str(&text).expect("read back"));
        assert!(typed.searched_after_login());

        let picked = SmartCardKeyChoice {
            token_label: Some("card".into()),
            key_label: Some("PIV AUTH".into()),
            key_id: None,
            fingerprint: Some("SHA256:x".into()),
        };
        assert!(!picked.searched_after_login(), "a picked key was listed");
        let token_only = SmartCardKeyChoice {
            token_label: Some("card".into()),
            ..SmartCardKeyChoice::default()
        };
        assert!(!token_only.searched_after_login());
    }

    fn local(bind_addr: &str, remote_host: &str, remote_port: u16) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: bind_addr.into(),
            bind_port: 0,
            remote_host: remote_host.into(),
            remote_port,
            allow_non_loopback_bind: false,
        }
    }

    fn remote(bind_addr: &str, local_host: &str, local_port: u16) -> PortForwardSpec {
        PortForwardSpec::Remote {
            remote_bind_addr: bind_addr.into(),
            remote_bind_port: 0,
            local_host: local_host.into(),
            local_port,
            allow_non_loopback_bind: false,
        }
    }

    #[test]
    fn a_forward_is_exposed_unless_it_listens_on_loopback() {
        assert!(!local("127.0.0.1", "db", 1).is_exposed());
        assert!(!local("::1", "db", 1).is_exposed());
        assert!(local("0.0.0.0", "db", 1).is_exposed());
        assert!(local("192.168.1.5", "db", 1).is_exposed());
        assert!(local("localhost", "db", 1).is_exposed(), "not an address");
        assert!(!remote("localhost", "db", 1).is_exposed());
        assert!(!remote("127.0.0.1", "db", 1).is_exposed());
        assert!(remote("", "db", 1).is_exposed(), "every interface");
        assert!(remote("10.0.0.1", "db", 1).is_exposed());
        let dynamic = |bind_addr: &str| PortForwardSpec::Dynamic {
            bind_addr: bind_addr.into(),
            bind_port: 0,
            allow_non_loopback_bind: true,
            socks_auth_required: false,
            credential: None,
        };
        assert!(!dynamic("127.0.0.1").is_exposed());
        assert!(dynamic("0.0.0.0").is_exposed());
    }

    #[test]
    fn the_gate_removes_only_what_it_turns_off_and_names_it() {
        let asked = || SshOptionSettings {
            forwards: vec![local("127.0.0.1", "db", 1)],
            agent_forwarding: true,
            x11: X11Settings {
                mode: X11Mode::Trusted,
                screen: 2,
                display_override: None,
            },
            ..SshOptionSettings::default()
        };

        let mut options = asked();
        assert!(
            SshForwardingGate::default()
                .restrict(&mut options)
                .is_empty()
        );
        assert_eq!(options, asked());

        let mut options = asked();
        let gate = SshForwardingGate {
            port_forwarding: false,
            agent: false,
            x11: false,
            ..SshForwardingGate::default()
        };
        assert_eq!(
            gate.restrict(&mut options),
            [
                ForwardingFeature::PortForwarding,
                ForwardingFeature::AgentForwarding,
                ForwardingFeature::X11Forwarding
            ]
        );
        assert!(options.forwards.is_empty() && !options.agent_forwarding);
        assert_eq!(options.x11.mode, X11Mode::Off);
        assert_eq!(options.x11.screen, 2, "only the mode goes");

        let mut plain = SshOptionSettings::default();
        assert!(
            gate.restrict(&mut plain).is_empty(),
            "nothing asked, nothing denied"
        );

        let mut options = asked();
        let only_agent = SshForwardingGate {
            agent: false,
            ..SshForwardingGate::default()
        };
        assert_eq!(
            only_agent.restrict(&mut options),
            [ForwardingFeature::AgentForwarding]
        );
        assert_eq!(options.forwards.len(), 1);
        assert_eq!(options.x11.mode, X11Mode::Trusted);
    }

    #[test]
    fn default_options_are_default() {
        assert!(SshSessionOptions::default().is_default());
        let changed = SshSessionOptions {
            agent_forwarding: Some(true),
            ..Default::default()
        };
        assert!(!changed.is_default());
    }

    #[test]
    fn an_option_set_to_its_off_value_is_kept_apart_from_an_unset_one() {
        let explicit = SshSessionOptions {
            agent_forwarding: Some(false),
            x11: Some(X11Settings::default()),
            delegate_credentials: Some(false),
            ..SshSessionOptions::default()
        };
        assert!(!explicit.is_default(), "the table is written");
        assert_eq!(
            explicit.effective(),
            SshSessionOptions::default().effective()
        );
    }

    #[test]
    fn unset_options_resolve_to_the_builtin_baseline() {
        let unset = SshSessionOptions::default().effective();
        assert_eq!(unset, SshOptionSettings::default());
        assert!(!unset.agent_forwarding && !unset.delegate_credentials);
        assert_eq!(unset.x11.mode, X11Mode::Off);
        let set = SshSessionOptions {
            agent_forwarding: Some(true),
            delegate_credentials: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Trusted,
                ..X11Settings::default()
            }),
            ..SshSessionOptions::default()
        }
        .effective();
        assert!(set.agent_forwarding && set.delegate_credentials);
        assert_eq!(set.x11.mode, X11Mode::Trusted);
    }

    #[test]
    fn valid_forwards_pass() {
        assert_eq!(local("127.0.0.1", "db.internal", 5432).validate(), Ok(()));
        assert_eq!(local("::1", "db.internal", 5432).validate(), Ok(()));
        assert_eq!(remote("", "localhost", 8080).validate(), Ok(()));
        assert_eq!(remote("LocalHost", "localhost", 8080).validate(), Ok(()));
        assert_eq!(remote("0.0.0.0", "localhost", 8080).validate(), Ok(()));
        let dynamic = PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
            allow_non_loopback_bind: false,
            socks_auth_required: true,
            credential: None,
        };
        assert_eq!(dynamic.validate(), Ok(()));
    }

    #[test]
    fn invalid_forwards_are_rejected() {
        assert_eq!(
            local("localhost", "db", 1).validate(),
            Err(SpecError::Address("bind address"))
        );
        assert_eq!(
            local("", "db", 1).validate(),
            Err(SpecError::Address("bind address"))
        );
        assert_eq!(
            local("127.0.0.1", "", 1).validate(),
            Err(SpecError::Host("remote host"))
        );
        assert_eq!(
            local("127.0.0.1", "a b", 1).validate(),
            Err(SpecError::Host("remote host"))
        );
        assert_eq!(
            local("127.0.0.1", &"h".repeat(256), 1).validate(),
            Err(SpecError::Host("remote host"))
        );
        assert_eq!(local("127.0.0.1", &"h".repeat(255), 1).validate(), Ok(()));
        assert_eq!(
            local("127.0.0.1", "db", 0).validate(),
            Err(SpecError::Port("remote port"))
        );
        assert_eq!(
            remote("example.com", "localhost", 1).validate(),
            Err(SpecError::Address("remote bind address"))
        );
        assert_eq!(
            remote("", "", 1).validate(),
            Err(SpecError::Host("local host"))
        );
        assert_eq!(
            remote("", "localhost", 0).validate(),
            Err(SpecError::Port("local port"))
        );
        let dynamic = PortForwardSpec::Dynamic {
            bind_addr: "not-an-ip".into(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required: false,
            credential: None,
        };
        assert_eq!(dynamic.validate(), Err(SpecError::Address("bind address")));
    }

    #[test]
    fn a_dynamic_forward_saved_before_credentials_loads_without_one() {
        let old: PortForwardSpec =
            toml::from_str("kind = \"dynamic\"\nbind_port = 1080\nsocks_auth_required = true\n")
                .expect("dynamic");
        assert!(matches!(
            old,
            PortForwardSpec::Dynamic {
                credential: None,
                socks_auth_required: true,
                ..
            }
        ));
        assert_eq!(old.socks_credential(), None);
    }

    #[test]
    fn a_dynamic_forward_keeps_its_credential_through_toml() {
        let credential = CredentialRef::random();
        let spec = PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required: true,
            credential: Some(credential),
        };
        let text = toml::to_string(&spec).expect("serialize");
        let back: PortForwardSpec = toml::from_str(&text).expect("load");
        assert_eq!(back, spec);
        assert_eq!(back.socks_credential(), Some(credential));
    }

    #[test]
    fn a_credential_counts_only_while_the_forward_asks_for_a_login() {
        let credential = CredentialRef::random();
        let dynamic = |socks_auth_required| PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
            allow_non_loopback_bind: false,
            socks_auth_required,
            credential: Some(credential),
        };
        assert_eq!(dynamic(true).socks_credential(), Some(credential));
        assert_eq!(dynamic(false).socks_credential(), None);
        assert_eq!(local("127.0.0.1", "db", 1).socks_credential(), None);
    }

    #[test]
    fn a_forward_stored_with_only_its_required_fields_gets_safe_defaults() {
        let local: PortForwardSpec = toml::from_str(
            "kind = \"local\"\nremote_host = \"db\"\nremote_port = 5432\nbind_port = 15432\n",
        )
        .expect("local");
        assert_eq!(local.local_bind(), Some(IpAddr::from([127, 0, 0, 1])));
        assert!(matches!(
            local,
            PortForwardSpec::Local {
                allow_non_loopback_bind: false,
                ..
            }
        ));

        let remote: PortForwardSpec =
            toml::from_str("kind = \"remote\"\nlocal_host = \"web\"\nlocal_port = 80\n")
                .expect("remote");
        assert!(matches!(
            remote,
            PortForwardSpec::Remote { ref remote_bind_addr, .. } if remote_bind_addr == "localhost"
        ));
    }

    fn stored(line: &str) -> Result<InlineAlgorithms, toml::de::Error> {
        toml::from_str(line)
    }

    #[test]
    fn the_flag_older_builds_wrote_loads_and_saves_unchanged() {
        for (text, state) in [
            ("compression = true\n", InlineCompression::Both),
            ("compression = false\n", InlineCompression::None),
        ] {
            let loaded = stored(&format!("{text}allow_legacy = false\n")).expect("flag");
            assert_eq!(loaded.compression, state);
            let saved = toml::to_string(&loaded).expect("save");
            assert!(saved.contains(text), "{saved}");
            assert_eq!(stored(&saved).expect("reload"), loaded);
        }
    }

    #[test]
    fn zlib_round_trips_as_a_string_and_a_missing_key_is_none() {
        let zlib = stored("compression = \"zlib\"\n").expect("zlib");
        assert_eq!(zlib.compression, InlineCompression::Zlib);
        let saved = toml::to_string(&zlib).expect("save");
        assert!(saved.contains("compression = \"zlib\""), "{saved}");
        assert_eq!(stored(&saved).expect("reload"), zlib);
        assert_eq!(
            stored("").expect("empty").compression,
            InlineCompression::None
        );
        assert!(stored("compression = \"lz4\"\n").is_err());
    }

    #[test]
    fn each_state_lists_its_names_and_maps_back() {
        let list = |state: InlineCompression| state.names();
        assert_eq!(list(InlineCompression::None), ["none"]);
        assert_eq!(list(InlineCompression::Zlib), ["zlib", "none"]);
        assert_eq!(
            list(InlineCompression::Both),
            ["zlib@openssh.com", "zlib", "none"]
        );
        for state in [
            InlineCompression::None,
            InlineCompression::Zlib,
            InlineCompression::Both,
        ] {
            assert_eq!(InlineCompression::of_names(&state.names()), state);
        }
        assert_eq!(
            InlineCompression::of_names(&["zlib@openssh.com".to_owned()]),
            InlineCompression::Both
        );
    }
}
