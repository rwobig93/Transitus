//! What to connect to and how: [`RdpConfig`], with the [`Credentials`] it logs on with.

use std::fmt;

use ironrdp_connector::{AudioPlaybackMode, BitmapConfig, ClientConnector, DesktopSize};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
use ironrdp_pdu::nego::NegoRequestData;
use ironrdp_pdu::rdp::capability_sets::{
    MajorPlatformType, RailSupportLevel, client_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use transitus_core::logging::Secret;
use transitus_core::model::RdpSecurity;

use crate::channels::ChannelConfig;
use crate::display::DesktopLayout;
use crate::error::RdpError;
use crate::multimonitor::MultiMonitor;
use crate::reconnect::ResumeCookie;
use crate::redirect::RedirectHop;

/// US English, the keyboard layout sent when the platform's is unknown. Keys go out as
/// scancodes, which the server maps with this layout.
pub const DEFAULT_KEYBOARD_LAYOUT: u32 = 0x0409;

/// Longest client name the server keeps (the GCC field holds 15 characters plus NUL).
const MAX_CLIENT_NAME: usize = 15;
/// The client build number announced to the server (see `connector_config`).
const CLIENT_BUILD: u32 = 18363;

/// The account an RDP session logs on with. The password never appears in `Debug` output.
pub struct Credentials {
    username: String,
    domain: Option<String>,
    password: Secret<String>,
}

impl Credentials {
    /// `account` as typed: `user`, `DOMAIN\user` or `user@domain` (the UPN form is passed on
    /// whole; CredSSP resolves it).
    pub fn new(account: &str, password: Secret<String>) -> Self {
        let account = account.trim();
        let (domain, username) = match account.split_once('\\') {
            Some((domain, user)) if !domain.is_empty() => (Some(domain.to_owned()), user),
            _ => (None, account),
        };
        Self {
            username: username.to_owned(),
            domain,
            password,
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    pub(crate) fn password(&self) -> &str {
        self.password.expose_secret()
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &self.password)
            .finish()
    }
}

/// What the routing cookie (`mstshash`) of the X.224 Connection Request carries. It is sent in
/// the clear, before the TLS handshake checks the server's certificate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RoutingCookie {
    /// The user name, as mstsc and FreeRDP send it (some load balancers route on it).
    #[default]
    UserName,
    /// An empty one: the user name leaves nothing before the server is checked.
    Empty,
}

/// `host:port`, the host bracketed when it is an IPv6 address.
pub(crate) fn endpoint_of(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The server one connection attempt goes to: the saved one, or the target of a server
/// redirection with what the redirect carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub host: String,
    pub port: u16,
    pub hop: Option<RedirectHop>,
}

impl Target {
    pub(crate) fn saved(config: &RdpConfig) -> Self {
        Self {
            host: config.host.clone(),
            port: config.port,
            hop: None,
        }
    }

    /// The target `hop` names.
    pub(crate) fn redirected(&self, hop: RedirectHop) -> Self {
        Self {
            host: hop.host.clone(),
            port: hop.port,
            hop: Some(hop),
        }
    }

    pub(crate) fn endpoint(&self) -> String {
        endpoint_of(&self.host, self.port)
    }

    /// `connector` with the Client Cluster Data (redirection is always supported, so a broker
    /// redirects instead of refusing) and, for a redirect target, its routing token, session
    /// and password cookie.
    pub(crate) fn connector(&self, connector: ClientConnector) -> ClientConnector {
        let mut connector =
            connector.with_cluster_data(RedirectHop::cluster_data(self.hop.as_ref()));
        if let Some(hop) = &self.hop {
            if let Some(token) = &hop.routing_token {
                connector = connector.with_load_balance_info(token.clone());
            }
            if let Some(cookie) = &hop.password_cookie {
                connector = connector.with_redirection_password_cookie(cookie.clone());
            }
        }
        connector
    }
}

/// One RDP connection's settings. Build per connection; nothing here is persisted.
#[derive(Debug)]
pub struct RdpConfig {
    /// The server, as the certificate and CredSSP know it (never the proxy or tunnel).
    pub host: String,
    pub port: u16,
    pub security: RdpSecurity,
    pub credentials: Credentials,
    /// The desktop to ask for at connect time; later changes go through display control.
    pub desktop: DesktopLayout,
    /// Windows keyboard layout identifier (KLID) announced to the server; the app sets the
    /// local layout, [`DEFAULT_KEYBOARD_LAYOUT`] stands when it is unknown.
    pub keyboard_layout: u32,
    /// This computer's name as the server shows it; cut to 15 characters.
    pub client_name: String,
    /// Show the desktop on these monitors (`desktop` and display requests are then
    /// ignored); `None` for one display following its widget.
    pub monitors: Option<MultiMonitor>,
    /// Clipboard and drive redirection; nothing is shared by default.
    pub channels: ChannelConfig,
    /// Offer the graphics pipeline (MS-RDPEGFX) even without H.264: the server may then draw
    /// with RemoteFX Progressive, ClearCodec and planar through it ([`crate::graphics`]). Off by
    /// default; H.264 brings the pipeline either way ([`ChannelConfig::h264`]).
    pub graphics_pipeline: bool,
    /// What the routing cookie sent before the TLS handshake carries.
    pub routing_cookie: RoutingCookie,
    /// The server's auto-reconnect cookie the connect sends, kept current by the session for
    /// its reconnects; a clone of the owner's carries it into the owner's next session.
    pub resume: ResumeCookie,
}

impl RdpConfig {
    pub fn new(host: impl Into<String>, port: u16, credentials: Credentials) -> Self {
        Self {
            host: host.into(),
            port,
            security: RdpSecurity::default(),
            credentials,
            desktop: DesktopLayout::default(),
            keyboard_layout: DEFAULT_KEYBOARD_LAYOUT,
            client_name: default_client_name(),
            monitors: None,
            channels: ChannelConfig::default(),
            graphics_pipeline: false,
            routing_cookie: RoutingCookie::default(),
            resume: ResumeCookie::default(),
        }
    }

    /// `host:port` for messages and the certificate pin.
    pub fn endpoint(&self) -> String {
        endpoint_of(&self.host, self.port)
    }

    /// The user name and domain a connection to `target` signs in with: the saved account, or
    /// the one a redirect names (the password is always the saved one).
    pub(crate) fn account<'a>(&'a self, target: &'a Target) -> (&'a str, Option<&'a str>) {
        let hop = target.hop.as_ref();
        (
            hop.and_then(|hop| hop.username.as_deref())
                .unwrap_or(&self.credentials.username),
            hop.and_then(|hop| hop.domain.as_deref())
                .or(self.credentials.domain()),
        )
    }

    /// Whether this session signs in with its redirected smart card at the server's sign-in
    /// screen, NLA off ([`crate::SmartCardShare::sign_in_without_nla`]).
    pub fn signs_in_with_card(&self) -> bool {
        self.channels
            .smartcard
            .as_ref()
            .is_some_and(crate::SmartCardShare::signs_in_without_nla)
    }

    /// The security this connection uses: [`Self::security`], or TLS only when the session
    /// signs in with its smart card. Nothing outside this one config is changed.
    pub fn security_in_use(&self) -> RdpSecurity {
        if self.signs_in_with_card() {
            RdpSecurity::TlsOnly
        } else {
            self.security
        }
    }

    /// Whether the saved password goes to the server inside the connect itself: TLS only with
    /// auto-logon, in the Client Info PDU after the TLS upgrade. With NLA the password stays in
    /// CredSSP; a smart card sign-in and an empty password leave it to the server's sign-in
    /// screen.
    pub fn sends_password_on_connect(&self) -> bool {
        self.security_in_use() == RdpSecurity::TlsOnly
            && !self.signs_in_with_card()
            && !self.credentials.password().is_empty()
    }

    /// Settles the monitor data of `config` once the server's RDP Negotiation Response is known
    /// (`extended_client_data`: it set EXTENDED_CLIENT_DATA_SUPPORTED). A server without it gets
    /// no monitor blocks (MS-RDPBCGR 2.2.1.3.6), so the monitors are dropped and the desktop
    /// shrinks to [`MultiMonitor::fallback_desktop`]: the display control layout follows once
    /// that channel opens. Returns whether the monitors are announced.
    pub(crate) fn settle_monitors(
        &self,
        config: &mut ironrdp_connector::Config,
        extended_client_data: bool,
        scale_override: Option<u32>,
    ) -> bool {
        if config.monitor_layout.is_none() {
            return false;
        }
        if extended_client_data {
            return true;
        }
        config.monitor_layout = None;
        config.monitor_extended_layout = None;
        if let Some(monitors) = &self.monitors {
            let desktop = monitors.fallback_desktop(scale_override);
            config.desktop_size = DesktopSize {
                width: desktop.width,
                height: desktop.height,
            };
            config.desktop_scale_factor = desktop.scale_percent;
        }
        false
    }

    /// [`Self::connector_config_for`] toward the saved server.
    #[cfg(test)]
    pub(crate) fn connector_config(
        &self,
        desktop: DesktopLayout,
        scale_override: Option<u32>,
    ) -> Result<ironrdp_connector::Config, RdpError> {
        self.connector_config_for(&Target::saved(self), desktop, scale_override)
    }

    /// The IronRDP connector settings. NLA offers only CredSSP (HYBRID/HYBRID_EX), so a
    /// server that picks plain TLS fails the negotiation instead of silently downgrading;
    /// the TLS-only opt-out offers only TLS and logs on through the server's own screen
    /// (with auto-logon when a password is known). Smart card sign-in is TLS only
    /// with neither auto-logon nor a password: the card signs in at the server's screen.
    /// Fails on a monitor list the client monitor data cannot carry ([`crate::multimonitor::ConnectMonitors::blocks`]).
    /// `target` decides the account: a redirect may name another user and domain.
    pub(crate) fn connector_config_for(
        &self,
        target: &Target,
        desktop: DesktopLayout,
        scale_override: Option<u32>,
    ) -> Result<ironrdp_connector::Config, RdpError> {
        let (username, domain) = self.account(target);
        let nla = self.security_in_use() == RdpSecurity::Nla;
        let card = self.signs_in_with_card();
        let password = if card {
            String::new()
        } else {
            self.credentials.password().to_owned()
        };
        let credentials = ironrdp_connector::Credentials::UsernamePassword {
            username: username.to_owned(),
            password,
        };
        let codecs = client_codecs_capabilities(&[]).unwrap_or_default();
        let monitors = self
            .monitors
            .as_ref()
            .map(|monitors| monitors.connect_monitors(scale_override))
            .unwrap_or_default();
        let (monitor_layout, monitor_extended_layout) = if monitors.is_empty() {
            (None, None)
        } else {
            let (layout, extended) = monitors.blocks()?;
            (Some(layout), Some(extended))
        };
        Ok(ironrdp_connector::Config {
            desktop_size: DesktopSize {
                width: desktop.width,
                height: desktop.height,
            },
            monitor_layout,
            monitor_extended_layout,
            desktop_scale_factor: desktop.scale_percent,
            desktop_physical_size: None,
            desktop_orientation: None,
            device_scale_factor: None,
            relative_mouse_input: false,
            enable_tls: !nla,
            enable_credssp: nla,
            enable_standard_rdp_security: false,
            credentials,
            domain: domain.map(str::to_owned),
            // A modern build number, as FreeRDP 3 sends: servers treat builds up to 419 as
            // clients that cannot be resized (xrdp then changes the size without the
            // Deactivate-Reactivate sequence). IronRDP's default is 0.
            client_build: CLIENT_BUILD,
            client_name: self.client_name.chars().take(MAX_CLIENT_NAME).collect(),
            keyboard_type: KeyboardType::IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            keyboard_layout: self.keyboard_layout,
            connection_type: ConnectionType::Lan,
            ime_file_name: String::new(),
            bitmap: Some(BitmapConfig {
                lossy_compression: true,
                color_depth: 32,
                codecs,
                drawing_orders: false,
            }),
            dig_product_id: String::new(),
            client_dir: String::new(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            remote_application_mode: false,
            rail_support_level: RailSupportLevel::empty(),
            platform: platform(),
            hardware_id: None,
            // Without request data IronRDP sends the user name as the cookie.
            request_data: match self.routing_cookie {
                RoutingCookie::UserName => None,
                RoutingCookie::Empty => Some(NegoRequestData::cookie(String::new())),
            },
            autologon: self.sends_password_on_connect(),
            // Superseded by `audio_playback_mode`, which wins when set.
            #[expect(deprecated)]
            enable_audio_playback: false,
            enable_audio_capture: false,
            audio_playback_mode: Some(AudioPlaybackMode::Disabled),
            performance_flags: PerformanceFlags::default(),
            license_cache: None,
            timezone_info: TimezoneInfo::default(),
            dynamic_time_zone: None,
            redirect_multiple_audio_devices: false,
            // Bulk compression stays off: a server compresses the Synchronize, Control and Font Map
            // PDUs of a Deactivate-Reactivate sequence, which the connector cannot decompress.
            compression_type: None,
            enable_server_pointer: true,
            pointer_software_rendering: false,
            multitransport_flags: None,
            support_dyn_vc_gfx_protocol: false,
            rdp_version: RdpVersion::V5_PLUS,
        })
    }
}

fn platform() -> MajorPlatformType {
    if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else {
        MajorPlatformType::UNIX
    }
}

/// The local computer name from the environment, `transitus` when there is none.
fn default_client_name() -> String {
    ["COMPUTERNAME", "HOSTNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .unwrap_or_else(|| "transitus".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Secret<String> {
        Secret::new(text.to_owned())
    }

    #[test]
    fn the_account_is_split_into_domain_and_user() {
        let c = Credentials::new(r"CORP\alice", secret("pw"));
        assert_eq!((c.domain(), c.username()), (Some("CORP"), "alice"));
        let c = Credentials::new("alice@corp.example", secret("pw"));
        assert_eq!((c.domain(), c.username()), (None, "alice@corp.example"));
        let c = Credentials::new(r" \bob ", secret("pw"));
        assert_eq!((c.domain(), c.username()), (None, r"\bob"));
    }

    #[test]
    fn debug_output_never_contains_the_password() {
        let config = RdpConfig::new("h", 3389, Credentials::new("u", secret("hunter2")));
        assert!(!format!("{config:?}").contains("hunter2"));
    }

    #[test]
    fn the_routing_cookie_carries_the_user_name_unless_it_is_kept_back() {
        let mut config = RdpConfig::new("h", 3389, Credentials::new("alice", secret("pw")));
        // The X.224 Connection Request, the first bytes on the wire.
        let sent = |config: &RdpConfig| {
            use ironrdp_connector::{ClientConnector, Sequence as _};
            let config = config
                .connector_config(DesktopLayout::default(), None)
                .expect("config");
            let mut connector =
                ClientConnector::new(config, "127.0.0.1:3389".parse().expect("addr"));
            let mut out = ironrdp_core::WriteBuf::new();
            connector
                .step(&[], None, &mut out)
                .expect("connection request");
            String::from_utf8_lossy(out.filled()).into_owned()
        };
        assert!(
            sent(&config).contains("mstshash=alice"),
            "as mstsc sends it"
        );
        config.routing_cookie = RoutingCookie::Empty;
        let request = sent(&config);
        assert!(!request.contains("alice"), "{request:?}");
        assert!(request.contains("mstshash=\r\n"), "{request:?}");
    }

    #[test]
    fn nla_offers_credssp_only_and_the_opt_out_tls_only() {
        let mut config = RdpConfig::new("h", 3389, Credentials::new("u", secret("pw")));
        let nla = config
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        assert!(nla.enable_credssp && !nla.enable_tls && !nla.autologon);
        assert!(!config.sends_password_on_connect(), "it stays in CredSSP");

        config.security = RdpSecurity::TlsOnly;
        let tls = config
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        assert!(!tls.enable_credssp && tls.enable_tls && tls.autologon);
        assert!(config.sends_password_on_connect());

        config.credentials = Credentials::new("u", secret(""));
        assert!(!config.sends_password_on_connect(), "the server asks");
    }

    /// Acceptance: smart card sign-in turns NLA off for the session holding the share
    /// and for no other, sends no password and never logs on by itself.
    #[test]
    fn smart_card_sign_in_turns_nla_off_for_this_session_only() {
        use crate::SmartCardShare;
        use crate::channels::ChannelConfig;

        let with_card = |share: SmartCardShare| {
            let mut config = RdpConfig::new("h", 3389, Credentials::new("u", secret("hunter2")));
            config.channels = ChannelConfig {
                smartcard: Some(share),
                ..ChannelConfig::default()
            };
            config
        };
        // The platform's PC/SC service is only asked once a server uses the reader.
        let share = || SmartCardShare::new("Reader 0");

        let signing_in = with_card(share().sign_in_without_nla());
        assert_eq!(signing_in.security, RdpSecurity::Nla, "the stored choice");
        assert!(signing_in.signs_in_with_card());
        assert_eq!(signing_in.security_in_use(), RdpSecurity::TlsOnly);
        let connector = signing_in
            .connector_config(DesktopLayout::default(), None)
            .expect("config");
        assert!(!connector.enable_credssp && connector.enable_tls);
        assert!(!connector.autologon, "the card signs in, not a password");
        assert!(!signing_in.sends_password_on_connect());
        let ironrdp_connector::Credentials::UsernamePassword { username, password } =
            &connector.credentials
        else {
            panic!("a user name and password");
        };
        assert_eq!(username, "u");
        assert!(password.is_empty(), "no password is sent");
        assert!(!format!("{signing_in:?}").contains("hunter2"));

        // A session redirecting the same reader without sign-in, and one without a reader,
        // keep NLA.
        for other in [
            with_card(share()),
            RdpConfig::new("h", 3389, Credentials::new("u", secret("pw"))),
        ] {
            assert!(!other.signs_in_with_card());
            assert_eq!(other.security_in_use(), RdpSecurity::Nla);
            let connector = other
                .connector_config(DesktopLayout::default(), None)
                .expect("config");
            assert!(connector.enable_credssp && !connector.enable_tls);
        }
    }

    #[test]
    fn the_connector_asks_for_the_requested_desktop_and_remotefx() {
        let config = RdpConfig::new("h", 3389, Credentials::new("u", secret("pw")));
        let desktop = DesktopLayout {
            width: 1920,
            height: 1080,
            scale_percent: 150,
        };
        let connector = config.connector_config(desktop, None).expect("config");
        assert_eq!(
            (
                connector.desktop_size.width,
                connector.desktop_size.height,
                connector.desktop_scale_factor
            ),
            (1920, 1080, 150)
        );
        let codecs = connector.bitmap.expect("bitmap settings").codecs;
        assert!(!codecs.0.is_empty(), "RemoteFX is offered");
    }

    #[test]
    fn the_connector_offers_no_bulk_compression() {
        let config = RdpConfig::new("h", 3389, Credentials::new("u", secret("pw")));
        let desktop = DesktopLayout {
            width: 1024,
            height: 768,
            scale_percent: 100,
        };
        let connector = config.connector_config(desktop, None).expect("config");
        assert_eq!(connector.compression_type, None);
    }

    #[test]
    fn endpoints_bracket_ipv6_hosts() {
        let c = || Credentials::new("u", secret("pw"));
        assert_eq!(RdpConfig::new("::1", 3389, c()).endpoint(), "[::1]:3389");
        assert_eq!(RdpConfig::new("h", 3390, c()).endpoint(), "h:3390");
    }

    fn tls_only() -> RdpConfig {
        let mut config = RdpConfig::new("farm", 3389, Credentials::new("u", secret("pw")));
        config.security = RdpSecurity::TlsOnly;
        config
    }

    fn hop() -> RedirectHop {
        RedirectHop {
            host: "host1".into(),
            port: 3389,
            routing_token: Some("Cookie: msts=11.22.0000".into()),
            session_id: 9,
            username: None,
            domain: None,
            password_cookie: None,
        }
    }

    fn connector_for(config: &RdpConfig, target: &Target) -> ClientConnector {
        target.connector(ClientConnector::new(
            config
                .connector_config_for(target, DesktopLayout::default(), None)
                .expect("config"),
            "127.0.0.1:3389".parse().expect("address"),
        ))
    }

    fn contains(bytes: &[u8], needle: &[u8]) -> bool {
        bytes.windows(needle.len()).any(|window| window == needle)
    }

    #[test]
    fn the_first_connection_request_carries_the_cookie_and_no_routing_token() {
        let mut config = tls_only();
        let target = Target::saved(&config);

        let user = crate::negotiation::connection_request(&mut connector_for(&config, &target));
        config.routing_cookie = RoutingCookie::Empty;
        let empty = crate::negotiation::connection_request(&mut connector_for(&config, &target));

        assert!(contains(&user, b"Cookie: mstshash=u\r\n"));
        assert!(contains(&empty, b"Cookie: mstshash=\r\n"));
        assert!(!contains(&user, b"msts="));
    }

    #[test]
    fn a_redirected_connection_request_carries_the_routing_token_and_no_cookie() {
        let config = tls_only();
        let target = Target::saved(&config).redirected(hop());

        let request = crate::negotiation::connection_request(&mut connector_for(&config, &target));

        assert!(contains(&request, b"Cookie: msts=11.22.0000\r\n"));
        assert!(!contains(&request, b"mstshash"));
    }

    #[test]
    fn a_redirect_without_a_token_keeps_the_routing_cookie_setting() {
        let mut config = tls_only();
        config.routing_cookie = RoutingCookie::Empty;
        let target = Target::saved(&config).redirected(RedirectHop {
            routing_token: None,
            ..hop()
        });

        let request = crate::negotiation::connection_request(&mut connector_for(&config, &target));

        assert!(contains(&request, b"Cookie: mstshash=\r\n"));
    }

    #[test]
    fn the_cluster_data_announces_redirection_and_carries_the_redirected_session() {
        use ironrdp_pdu::gcc::{RedirectionFlags, RedirectionVersion};

        let config = tls_only();
        let saved = Target::saved(&config);
        let redirected = saved.redirected(hop());

        let first = crate::negotiation::client_blocks(connector_for(&config, &saved), true)
            .expect("blocks")
            .cluster
            .expect("cluster data");
        let second = crate::negotiation::client_blocks(connector_for(&config, &redirected), true)
            .expect("blocks")
            .cluster
            .expect("cluster data");

        assert_eq!(first.flags, RedirectionFlags::REDIRECTION_SUPPORTED);
        assert_eq!(first.redirection_version, RedirectionVersion::V6);
        assert_eq!(
            second.flags,
            RedirectionFlags::REDIRECTION_SUPPORTED
                | RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID
        );
        assert_eq!(second.redirected_session_id, 9);
    }

    #[test]
    fn a_redirect_target_signs_in_as_the_account_it_names_with_the_saved_password() {
        let config = RdpConfig::new("farm", 3389, Credentials::new(r"OLD\u", secret("pw")));
        let named = Target::saved(&config).redirected(RedirectHop {
            username: Some("alice".into()),
            domain: Some("CORP".into()),
            ..hop()
        });
        let unnamed = Target::saved(&config).redirected(hop());

        let named = config
            .connector_config_for(&named, DesktopLayout::default(), None)
            .expect("config");
        let unnamed = config
            .connector_config_for(&unnamed, DesktopLayout::default(), None)
            .expect("config");

        assert_eq!(named.domain.as_deref(), Some("CORP"));
        assert!(matches!(
            &named.credentials,
            ironrdp_connector::Credentials::UsernamePassword { username, password }
                if username == "alice" && password == "pw"
        ));
        assert_eq!(unnamed.domain.as_deref(), Some("OLD"));
        assert!(matches!(
            &unnamed.credentials,
            ironrdp_connector::Credentials::UsernamePassword { username, .. } if username == "u"
        ));
    }
}
