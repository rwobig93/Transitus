//! Text for the session status bar, prompts, the connecting view and connection failures.

use std::fmt::Display;

use transitus_core::model::{ForwardingFeature, PortForwardSpec};
use transitus_core::seed::SeedText;
use transitus_core::settings::Tightened;
use transitus_proto::restriction::{RestrictedSetting, Restriction, RestrictionLayer};
use transitus_ssh::credentials::CredentialError;
use transitus_ssh::events::{NegotiatedAlgorithms, SshWarning};
use transitus_ssh::forward::ForwardKind as RunningForward;
use transitus_ssh::prompt::PromptKind;

use crate::session::connect::{ConnectionState, DisconnectReason};
use crate::session::spec::{SavedStop, SpecError};
use crate::session::status_bar::{Protocol as SessionProtocol, Warning as SessionWarning};

use super::chrome::APP_NAME;
use super::session_editor::{EDITOR_AGENT_FORWARDING_CHECK, editor_inherited_source};
use super::settings::{
    LABEL_HOST_KEY_LEGACY, LABEL_HOST_KEY_STRICT_KEX, LABEL_HOST_KEY_TOFU, LOCKED_BY_POLICY,
    SECTION_PATH_SSH_HOST_KEYS,
};

// Sessions: status bar
pub const STATUS_SEPARATOR: &str = "  |  ";
pub const SESSION_ENTER_RECONNECT: &str = "Press Enter to reconnect";
pub const SESSION_NOT_AVAILABLE: &str = "Connecting is not available in this window";
pub const SESSION_NO_RUNTIME: &str = "Connecting is not available: no async runtime";
pub const SESSION_SFTP_OPEN: &str = "Open SFTP";
pub const SESSION_SFTP_CLOSE: &str = "Close SFTP";
pub const SESSION_SFTP_NOT_CONNECTED: &str = "SFTP needs a connected SSH session";
/// The launcher tab: the session it acts on.
pub fn sftp_launcher_session(title: &str) -> String {
    format!("Session: {title}")
}
/// The launcher tab: the drawer tab of the open SFTP panel.
pub fn sftp_launcher_open_tab(tab: &str) -> String {
    format!("Open in the tab {tab}")
}
pub const SESSION_DETAILS: &str = "Details";
pub const SESSION_DETAILS_TITLE: &str = "Session details";
pub const SESSION_DETAILS_CLOSE: &str = "Close";
pub const SESSION_DETAILS_COPY: &str = "Copy";
pub const SESSION_DETAILS_COPIED: &str = "Copied";
pub const SESSION_DETAILS_SUMMARY: &str = "Summary";
pub const SESSION_DETAILS_WARNINGS: &str = "Warnings";
pub const SESSION_DETAILS_FORWARDS: &str = "Forwards";
pub const SESSION_DETAILS_BANNER: &str = "Banner";
pub const SESSION_DETAILS_CONNECTION: &str = "Connection";
pub const SESSION_DETAILS_SECURITY: &str = "Security";
pub const SESSION_DETAILS_SESSION: &str = "Session";
pub const SESSION_DETAIL_PROTOCOL: &str = "Protocol";
pub const SESSION_DETAIL_ENDPOINT: &str = "Endpoint";
pub const SESSION_DETAIL_ROUTE: &str = "Route";
pub const SESSION_DETAIL_STATE: &str = "State";
pub const SESSION_DETAIL_ENCRYPTION: &str = "Encryption";
pub const SESSION_DETAIL_UNENCRYPTED: &str = "None (unencrypted)";
pub const SESSION_DETAIL_KEX: &str = "Key exchange";
pub const SESSION_DETAIL_HOST_KEY_ALGORITHM: &str = "Host key algorithm";
pub const SESSION_DETAIL_HOST_KEY_FINGERPRINT: &str = "Host key fingerprint";
pub const SESSION_DETAIL_CERTIFICATE_FINGERPRINT: &str = "Certificate fingerprint";
pub const SESSION_DETAIL_CIPHER: &str = "Cipher";
pub const SESSION_DETAIL_MACS: &str = "MACs";
pub const SESSION_DETAIL_STRICT_KEX: &str = "Strict key exchange";
pub const SESSION_DETAIL_AUTH: &str = "Authentication";
pub const SESSION_DETAIL_REMOTE_ECHO: &str = "Server echo";
pub const SESSION_DETAIL_SECURITY_TYPE: &str = "Security type";
pub const SESSION_DETAIL_PROTECTION: &str = "Protection";
pub const SESSION_DETAIL_IDENTITY_KIND: &str = "Server identity";
pub const SESSION_DETAIL_IDENTITY_FINGERPRINT: &str = "Server identity fingerprint";
pub const SESSION_DETAIL_DESKTOP_SIZE: &str = "Desktop size";
pub const SESSION_DETAIL_DESKTOP_NAME: &str = "Desktop name";
pub const SESSION_DETAIL_EXIT_STATUS: &str = "Exit status";
pub const SESSION_DETAIL_TRANSPORT: &str = "Transport";
pub const SESSION_DETAIL_TRANSPORT_SSH: &str = "SSH";
pub const SESSION_DETAIL_TRANSPORT_TLS: &str = "TLS";
pub const SESSION_DETAIL_STATE_DISCONNECTED: &str = "Disconnected";

pub fn session_detail_row(label: &str, value: &str) -> String {
    format!("{label}: {value}")
}

pub const fn session_detail_flag(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

pub fn session_detail_size(width: u32, height: u32) -> String {
    format!("{width}x{height}")
}

/// An algorithm SSH negotiates per direction (cipher, MAC): one name when both agree.
pub fn session_directions(client: &str, server: &str) -> String {
    if client == server {
        client.to_owned()
    } else {
        format!("{client} (client), {server} (server)")
    }
}

/// What a VNC security negotiation protects.
pub fn vnc_protection(classification: transitus_rfb::security::Classification) -> String {
    use transitus_rfb::security::Confidentiality;
    let base = match classification.confidentiality {
        Confidentiality::Encrypted => "Encrypted",
        Confidentiality::CredentialsOnly => "Credentials only",
        Confidentiality::Unencrypted => "Unencrypted",
    };
    if classification.legacy_crypto {
        format!("{base}, legacy cryptography")
    } else {
        base.to_owned()
    }
}

pub const fn vnc_identity_kind_label(kind: transitus_rfb::security::IdentityKind) -> &'static str {
    match kind {
        transitus_rfb::security::IdentityKind::TlsCertificate => "TLS certificate",
        transitus_rfb::security::IdentityKind::Ra2PublicKey => "RA2 public key",
    }
}

pub const VNC_PROTOCOL_LABEL: &str = "VNC";

/// The warnings pill of the status bar: how many standing warnings the active session has.
pub fn session_warnings_pill(count: usize) -> String {
    if count == 1 {
        "1 Warning for this session".to_owned()
    } else {
        format!("{count} Warnings for this session")
    }
}
/// The status bar pill that counts the failed automatic script runs.
pub fn trigger_failures_pill(count: usize) -> String {
    if count == 1 {
        "1 script failure".to_owned()
    } else {
        format!("{count} script failures")
    }
}
pub const TRIGGER_FAILURES_TIP: &str = "Automatic script runs failed. Click to review";
pub const TRIGGER_FAILURES_TITLE: &str = "Failed automatic runs";
pub const TRIGGER_FAILURES_EMPTY: &str = "No failed automatic runs";
pub const TRIGGER_FAILURES_RUN_GONE: &str = "Run no longer available";
pub const TRIGGER_FAILURES_CLOSE: &str = "Close";

/// The title of the failed automatic runs window.
pub fn trigger_failures_window_title() -> String {
    format!("{TRIGGER_FAILURES_TITLE} - {APP_NAME}")
}
pub const SESSION_WARNINGS_TITLE: &str = "Warnings for this session";
pub const SESSION_WARNINGS_CLOSE: &str = "Close";
/// The title of the warnings window of the tab titled `tab`.
pub fn session_warnings_window_title(tab: &str) -> String {
    format!("Warnings - {tab}")
}

pub const LIVE_FORWARDS_TITLE: &str = "Forwards of this connection";
pub const LIVE_FORWARDS_NOTE: &str =
    "Changes apply to the current connection only and are not saved to the session";
pub const LIVE_FORWARDS_NONE: &str = "No forwards are running";
pub const LIVE_FORWARDS_STOP: &str = "Stop";
pub const LIVE_FORWARDS_ADD_HEADING: &str = "Add a forward";
pub const LIVE_FORWARDS_CLOSE: &str = "Close";
pub const SESSION_DETAILS_OPEN_FORWARDS: &str = "Forwards...";
/// The title of the details window of the tab titled `tab`.
pub fn session_details_window_title(tab: &str) -> String {
    format!("Details - {tab}")
}

pub fn live_forwards_window_title(tab: &str) -> String {
    format!("Forwards - {tab}")
}

/// The server refused or failed the `sftp` subsystem; the session itself stays up.
pub const SESSION_SFTP_UNAVAILABLE: &str = "SFTP is not available on this server";

/// The SCP client could not be set up for a session whose transfer mode uses it.
pub const SESSION_SCP_UNAVAILABLE: &str = "SCP is not available for this session";

pub fn session_sftp_panel_failed(reason: &str) -> String {
    format!("The SFTP panel could not be opened: {reason}")
}

pub const fn session_protocol_label(protocol: SessionProtocol) -> &'static str {
    match protocol {
        SessionProtocol::Ssh => "SSH",
        SessionProtocol::Telnet => "Telnet",
        SessionProtocol::Serial => "Serial",
        SessionProtocol::LocalShell => "Local shell",
        SessionProtocol::Ftp => "FTP",
    }
}

pub fn connection_state_label(state: &ConnectionState) -> String {
    match state {
        ConnectionState::Connecting => "Connecting...".to_owned(),
        ConnectionState::Connected => "Connected".to_owned(),
        ConnectionState::Reconnecting => "Reconnecting...".to_owned(),
        ConnectionState::Disconnected(reason) => format!("Disconnected: {}", reason.text()),
    }
}

pub fn disconnect_reason(reason: &DisconnectReason) -> String {
    let with = |text: &str, detail: &Option<String>| match detail {
        Some(detail) => format!("{text} ({detail})"),
        None => text.to_owned(),
    };
    match reason {
        DisconnectReason::ClosedByUser => "closed by you".to_owned(),
        DisconnectReason::Cancelled => "connection cancelled".to_owned(),
        DisconnectReason::Closed => "the connection was closed".to_owned(),
        DisconnectReason::ConnectFailed {
            detail,
            attempts: Some(attempts),
        } => with(
            &format!("could not connect {}", connect_attempts_made(attempts)),
            detail,
        ),
        DisconnectReason::ConnectFailed { detail, .. } => with("could not connect", detail),
        DisconnectReason::ConnectionLost { detail } => with("the connection was lost", detail),
        DisconnectReason::Protocol { detail } => with("protocol error", detail),
        DisconnectReason::KeepaliveFailed { detail } => {
            with("the server stopped answering keepalives", detail)
        }
        DisconnectReason::AuthFailed { detail } => with(AUTH_FAILED_REASON, detail),
        DisconnectReason::Untrusted { detail } => with("the server is not trusted", detail),
        DisconnectReason::NotStarted { detail } => format!("not started ({detail})"),
        DisconnectReason::ShellExited { exit } => match (exit.code, exit.signal) {
            (Some(code), _) => format!("the shell exited (code {code})"),
            (None, Some(signal)) => format!("the shell exited (signal {signal})"),
            (None, None) => "the shell exited".to_owned(),
        },
    }
}

pub fn session_route(route: &str) -> String {
    format!("via {route}")
}

pub fn session_algorithms(negotiated: &NegotiatedAlgorithms) -> String {
    format!(
        "KEX {}, host key {}, cipher {}, MAC {}",
        negotiated.kex, negotiated.host_key, negotiated.client_cipher, negotiated.client_mac
    )
}

pub fn session_auth(label: &str) -> String {
    format!("Auth: {label}")
}

pub const fn session_remote_echo(echo: bool) -> &'static str {
    if echo {
        "Server echo on"
    } else {
        "Server echo off"
    }
}

pub fn session_exit_status(status: u32) -> String {
    format!("Exit status {status}")
}

pub fn session_banner(banner: &str) -> String {
    format!("Server banner: {banner}")
}

/// `address:port`, bracketing IPv6 literals; an empty server-side address is `*`.
fn forward_listen(address: &str, port: impl Display) -> String {
    match address {
        "" => format!("*:{port}"),
        address if address.contains(':') => format!("[{address}]:{port}"),
        address => format!("{address}:{port}"),
    }
}

pub const SESSION_SOCKS_LOGIN_NO_VAULT: &str =
    "there is no credential vault to read the SOCKS login from";
pub const SESSION_SOCKS_LOGIN_NO_USERNAME: &str = "the SOCKS login credential has no user name";
pub const SESSION_SOCKS_LOGIN_NOT_A_PASSWORD: &str = "the SOCKS login credential is not a password";
pub const SESSION_SOCKS_LOGIN_LENGTH: &str =
    "the SOCKS login user name and password must each be 1 to 255 bytes";

pub const SESSION_FORWARD_NOT_CONNECTED: &str = "the session is not connected";
pub const SESSION_FORWARD_BUSY: &str = "forward changes are queued up; try again in a moment";

/// Why a forward cannot be added to a connection that carries the most it may.
pub fn session_forward_limit(max: usize) -> String {
    format!("a session can have at most {max} forwards")
}

/// Why a forward cannot be stopped: the connection has none by that key.
pub fn session_forward_unknown(key: impl std::fmt::Display) -> String {
    format!("no active forward {key}")
}

/// Why the credential behind a SOCKS forward's login could not be read when it started.
pub fn session_socks_login_unreadable(error: &CredentialError) -> String {
    match error {
        CredentialError::Locked => "the SOCKS login cannot be read while the credential vault \
            is locked; unlock it and reconnect"
            .to_owned(),
        CredentialError::NotFound => {
            "the SOCKS login credential is no longer in the vault".to_owned()
        }
        CredentialError::WrongKind { .. } => SESSION_SOCKS_LOGIN_NOT_A_PASSWORD.to_owned(),
        CredentialError::SourceLocked(_) => "the SOCKS login cannot be read while its \
            credential source is locked; unlock it and reconnect"
            .to_owned(),
        CredentialError::SourceBlocked => {
            "the SOCKS login credential's source is blocked by policy".to_owned()
        }
        CredentialError::Vault(_) => {
            "the SOCKS login credential could not be read from the vault".to_owned()
        }
    }
}

/// One forward in the words of the status bar: `L 127.0.0.1:8080 -> db:5432`,
/// `R localhost:9000 on the server -> web:80`, `D 127.0.0.1:1080`.
fn forward_line(kind: char, listen: String, target: Option<String>, remote: bool) -> String {
    let side = if remote { " on the server" } else { "" };
    match target {
        Some(target) => format!("{kind} {listen}{side} -> {target}"),
        None => format!("{kind} {listen}{side}"),
    }
}

/// A stored forward, for a warning about it (`auto` for a port the system picks).
pub fn session_forward_spec(spec: &PortForwardSpec) -> String {
    let port = |port: u16| {
        if port == 0 {
            "auto".to_owned()
        } else {
            port.to_string()
        }
    };
    match spec {
        PortForwardSpec::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
            ..
        } => forward_line(
            'L',
            forward_listen(bind_addr, port(*bind_port)),
            Some(session_endpoint(remote_host, *remote_port)),
            false,
        ),
        PortForwardSpec::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
            ..
        } => forward_line(
            'R',
            forward_listen(remote_bind_addr, port(*remote_bind_port)),
            Some(session_endpoint(local_host, *local_port)),
            true,
        ),
        PortForwardSpec::Dynamic {
            bind_addr,
            bind_port,
            ..
        } => forward_line(
            'D',
            forward_listen(bind_addr, port(*bind_port)),
            None,
            false,
        ),
    }
}

/// A running forward in full, for the hover list of the status bar.
pub fn session_forward_detail(kind: &RunningForward) -> String {
    match kind {
        RunningForward::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
        } => forward_line(
            'L',
            forward_listen(&bind_addr.to_string(), bind_port),
            Some(session_endpoint(remote_host, *remote_port)),
            false,
        ),
        RunningForward::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
        } => forward_line(
            'R',
            forward_listen(remote_bind_addr, remote_bind_port),
            Some(session_endpoint(local_host, *local_port)),
            true,
        ),
        RunningForward::Dynamic {
            bind_addr,
            bind_port,
        } => forward_line(
            'D',
            forward_listen(&bind_addr.to_string(), bind_port),
            None,
            false,
        ),
    }
}

fn session_endpoint(host: &str, port: u16) -> String {
    crate::session::spec::endpoint(host, port)
}

pub fn session_warning(warning: &SessionWarning) -> String {
    match warning {
        SessionWarning::Unencrypted { message } => format!("Warning: {message}"),
        SessionWarning::LegacyNegotiated { names } => format!(
            "Warning: this connection uses legacy SSH algorithms: {}",
            names.join(", ")
        ),
        SessionWarning::Ssh(warning) => ssh_warning(warning),
        SessionWarning::SessionLog { error } => {
            format!("Warning: the session log stopped: {error}")
        }
        SessionWarning::Forward { forward, error } => {
            format!("Warning: the port forward {forward} did not start: {error}")
        }
        SessionWarning::ForwardingDenied(feature) => forwarding_denied(*feature).to_owned(),
        SessionWarning::KnockNotSent => KNOCK_NOT_SENT.to_owned(),
        SessionWarning::KnockDenied => KNOCK_DENIED.to_owned(),
        SessionWarning::PolicyTightened(tightened) => policy_tightened(*tightened),
    }
}

/// The standing warning of an open tab that still has what a policy change just forbade.
pub fn policy_tightened(tightened: Tightened) -> String {
    let feature = match tightened {
        Tightened::RdpClipboard => "the RDP clipboard",
        Tightened::RdpDrive => "sharing a folder with the RDP server",
        Tightened::RdpSmartCard => "smart card redirection",
        Tightened::RdpSmartCardSignIn => "signing in with a redirected smart card",
        Tightened::RdpWebAuthn => "WebAuthn redirection",
        Tightened::RdpWebAuthnPrompt => "WebAuthn requests without asking first",
        Tightened::RdpAudioOutput => "remote audio",
        Tightened::RdpH264 => "H.264 graphics",
        Tightened::RdpGatewayRequired => "RDP sessions without an RD Gateway",
        Tightened::RdpTlsOnly => "RDP without network level authentication",
        Tightened::SshPortForwarding => "SSH port forwarding",
        Tightened::SshNonLoopbackBinds => "SSH forwards that listen beyond this computer",
        Tightened::SshAgentForwarding => "SSH agent forwarding",
        Tightened::SshX11Forwarding => "SSH X11 forwarding",
        Tightened::SshLegacyAlgorithms => "legacy SSH algorithms",
        Tightened::SshProfileNotAllowed => "this SSH algorithm profile",
        Tightened::RdpWebAuthnSites => "WebAuthn requests for some sites",
        Tightened::ScriptTriggers => "scripts running by themselves",
    };
    format!(
        "Your administrator's policy now forbids {feature}; this tab still has it. Reconnect to apply"
    )
}

pub const KNOCK_NOT_SENT: &str =
    "The port knock is not sent: only the first host this computer connects to is knocked";

pub const KNOCK_DENIED: &str = "Port knocking is turned off by your administrator";

/// Why a stored port knock cannot be sent; the reason names a step or a limit, never a port.
pub fn knock_invalid(reason: &transitus_core::model::KnockError) -> String {
    format!("The port knock is not valid: {reason}")
}

pub const fn forwarding_denied(feature: ForwardingFeature) -> &'static str {
    match feature {
        ForwardingFeature::PortForwarding => "Port forwarding is turned off by your administrator",
        ForwardingFeature::AgentForwarding => {
            "Agent forwarding is turned off by your administrator"
        }
        ForwardingFeature::X11Forwarding => "X11 forwarding is turned off by your administrator",
    }
}

fn ssh_warning(warning: &SshWarning) -> String {
    match warning {
        SshWarning::AgentForwardingEnabled => "Warning: agent forwarding is on; the remote host \
            can use your local agent's keys while this session is open"
            .to_owned(),
        SshWarning::AgentForwardingChannelRejected { off_by } => {
            agent_channel_refused(off_by.as_ref())
        }
        SshWarning::UnexpectedChannelRejected(kind) => {
            format!("Warning: the server tried to open an unrequested {kind} channel; refused")
        }
        SshWarning::StrictKexNotNegotiated => "Warning: the server does not support strict key \
            exchange; this session is exposed to the Terrapin attack (CVE-2023-48795)"
            .to_owned(),
        SshWarning::NonLoopbackForwardBind(address) => {
            format!("Warning: a port forward listens on {address}, reachable from other machines")
        }
        SshWarning::X11ForwardingUnavailable(reason) => {
            format!("Warning: X11 forwarding is not available: {reason}")
        }
        SshWarning::X11TrustedForwardingEnabled => format!(
            "Warning: {}",
            transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING
        ),
        SshWarning::X11TrustedNotAllowed => "Warning: X11 forwarding was not enabled; trusted \
            forwarding was not allowed for this connection"
            .to_owned(),
        SshWarning::X11ForwardingRefused => "Warning: the server refused X11 forwarding".to_owned(),
        SshWarning::X11ChannelRejected(reason) => {
            format!("Warning: an X11 connection was refused: {reason}")
        }
        SshWarning::HostKeyNotStored(reason) => format!(
            "Warning: the accepted host key could not be saved ({reason}); you will be asked \
             again next time"
        ),
        SshWarning::KnownHostsUnreadable(reason) => format!(
            "Warning: known_hosts could not be read completely ({reason}); a revoked key listed \
             there would not be noticed"
        ),
    }
}

pub fn spec_error(error: &SpecError) -> String {
    match error {
        SpecError::Unsupported(protocol) => {
            format!("{protocol} cannot be opened from here")
        }
        SpecError::NotFound => "The session no longer exists".to_owned(),
        SpecError::Chain(reason) => format!("The session cannot be connected: {reason}"),
        SpecError::LocalShellsOff => LOCAL_SHELLS_OFF.to_owned(),
    }
}

pub const LOCAL_SHELLS_OFF: &str = "Local shells are turned off by your administrator";

/// The name and description of the example session an empty store starts with.
pub const EXAMPLE_SESSION: SeedText<'static> = SeedText {
    name: "localhost",
    description: "A shell on this computer, added as an example",
};

/// Why a saved serial session cannot connect: it has no port.
pub const SAVED_STOP_NO_SERIAL_PORT: &str = "it has no serial port";

/// Why an automatic reconnect stopped after reading the saved session again (the tab's
/// disconnect reason).
pub fn saved_stop(stop: &SavedStop) -> String {
    match stop {
        SavedStop::Gone => {
            "The saved session was deleted, so the tab stopped reconnecting".to_owned()
        }
        SavedStop::ProtocolChanged(kind) => {
            format!("The saved session is now a {kind} session, so the tab stopped reconnecting")
        }
        SavedStop::Unreadable(reason) | SavedStop::Newer(reason) => format!(
            "The saved session could not be read, so the tab stopped reconnecting: {reason}"
        ),
        SavedStop::Invalid(reason) => format!(
            "The saved session cannot be connected because {reason}, so the tab stopped reconnecting"
        ),
    }
}

/// Why an RDP tab stopped reconnecting on its own: its saved session now signs in with another
/// credential, which only a manual reconnect asks for.
pub const RDP_RETRY_STOP_CREDENTIAL: &str =
    "The saved session now signs in with another credential, so the tab stopped reconnecting";
/// Why an RDP tab stopped reconnecting on its own: the clipboard, shared folder or smart card
/// settings of its saved session changed, which apply on a manual reconnect.
pub const RDP_RETRY_STOP_CHANNELS: &str = "The clipboard, shared folder or smart card settings of the saved session changed, so the tab stopped reconnecting";
/// Why an RDP tab stopped reconnecting on its own: its saved session now names another host or
/// port, which only a manual reconnect may move the tab to.
pub const RDP_RETRY_STOP_ENDPOINT: &str = VNC_RETRY_STOP_ENDPOINT;

/// Why an RDP tab stopped reconnecting on its own: the route of its saved session (jump hosts,
/// proxy) cannot be opened.
pub fn rdp_retry_stop_route(reason: &str) -> String {
    format!(
        "The jump host or proxy of the saved session cannot be used, so the tab stopped reconnecting: {reason}"
    )
}

/// Why a VNC tab stopped reconnecting on its own: its saved session now signs in with another
/// credential, which only a manual reconnect uses.
pub const VNC_RETRY_STOP_CREDENTIAL: &str = RDP_RETRY_STOP_CREDENTIAL;
/// Why a VNC tab stopped reconnecting on its own: its saved session changed how it connects and
/// the vault cannot give its password now.
pub const VNC_RETRY_STOP_VAULT: &str = "The saved session changed and its password cannot be read from the vault (locked or missing), so the tab stopped reconnecting";
/// Why a VNC tab stopped reconnecting on its own: its saved session now connects to another
/// server, which the password typed into the tab is not sent to.
pub const VNC_RETRY_STOP_TYPED: &str = "The saved session now connects to another server, which the password typed into the tab is not sent to, so the tab stopped reconnecting";
/// Why a VNC tab stopped reconnecting on its own: the jump hosts of its saved session need a
/// login the tab did not open, which a manual reconnect opens.
pub const VNC_RETRY_STOP_JUMP_LOGIN: &str = "The saved session now needs another jump host login, which Reconnect opens, so the tab stopped reconnecting";
/// Why a VNC tab stopped reconnecting on its own: its saved session now names another host or
/// port, which only a manual Reconnect may move the tab to.
pub const VNC_RETRY_STOP_ENDPOINT: &str = "The saved session now connects to another host or port, which Reconnect opens, so the tab stopped reconnecting";

/// Why a VNC tab stopped reconnecting on its own: the route of its saved session (jump hosts,
/// proxy) cannot be used.
pub fn vnc_retry_stop_route(reason: &str) -> String {
    format!(
        "The saved session's jump host or proxy cannot be used, so the tab stopped reconnecting: {reason}"
    )
}

// Sessions: prompts
pub const PROMPT_OK: &str = "OK";
pub const PROMPT_COPY: &str = "Copy";
pub const PROMPT_CANCEL: &str = "Cancel";
pub const PROMPT_SUBMIT: &str = "Continue";
pub const PROMPT_CLOSE: &str = "Close";
pub const PROMPT_CONNECT: &str = "Connect";
pub const PROMPT_ANSWER_PLACEHOLDER: &str = "";
pub const PROMPT_USERNAME_HINT: &str = "The login name on the server; remembered until Transitus \
    closes";
pub const PROMPT_USERNAME_PLACEHOLDER: &str = "Username";
pub const PROMPT_SIGN_IN_WITH: &str = "Sign in with";
pub const PROMPT_SIGN_IN_PASSWORD: &str = "Password";
pub const PROMPT_SIGN_IN_KEY_FILE: &str = "Key file";
pub const PROMPT_PASSWORD_LABEL: &str = "Password";
pub const PROMPT_KEY_FILE_LABEL: &str = "Private key file";
pub const PROMPT_KEY_FILE_PLACEHOLDER: &str = "Type a path or pick a key used before";
pub const PROMPT_KEY_FILE_NO_HISTORY: &str = "No key files used before";
pub const PROMPT_KEY_BROWSE: &str = "Browse...";
pub const PROMPT_KEY_PICK_TITLE: &str = "Choose a private key file";
pub const PROMPT_KEY_PASSPHRASE_LABEL: &str = "Passphrase, if the key has one";
pub const PROMPT_SIGN_IN_SAVED: &str = "Saved credential";
pub const PROMPT_USERNAME_LABEL: &str = "Username";
pub const PROMPT_SAVED_LABEL: &str = "Saved credential";
pub const PROMPT_SAVED_NONE: &str = "The vault holds no credentials";
pub const PROMPT_SAVED_LOCKED: &str = "The vault is locked";
pub const PROMPT_SAVED_UNLOCK: &str = "Unlock...";

pub fn prompt_more_waiting(count: usize) -> String {
    format!("{count} more waiting")
}

pub fn prompt_auth_title(kind: &PromptKind) -> String {
    match kind {
        PromptKind::KeyboardInteractive => "The server asks for input".to_owned(),
        PromptKind::Password => "Password".to_owned(),
        PromptKind::SignIn { .. } | PromptKind::Account => "Sign in".to_owned(),
        PromptKind::KeyPassphrase { key_label } => format!("Passphrase for key {key_label}"),
        PromptKind::Pin { device_label } => format!("PIN for {device_label}"),
        PromptKind::Touch { device_label } => format!("Touch your security key {device_label}"),
    }
}

pub fn prompt_for(username: &str, host: &str) -> String {
    format!("{username} on {host}")
}

pub fn prompt_attempt(attempt: u32) -> String {
    format!("Attempt {attempt}: the previous answer was not accepted")
}

pub fn prompt_username_title(session: &str) -> String {
    format!("Username for {session}")
}

pub const HOSTKEY_UNKNOWN_TITLE: &str = "Unknown host key";
pub const HOSTKEY_UNTRUSTED_CERTIFICATE: &str = "The server presented a certificate from an \
    authority that is not trusted for this host; the fingerprint is of the certified key.";
pub const HOSTKEY_VERIFY_ADVICE: &str = "Compare the fingerprint with one obtained from the \
    server's administrator before trusting it.";
pub const HOSTKEY_CA_EXPECTED_TITLE: &str = "Host certificate missing";
pub const HOSTKEY_CA_EXPECTED_CONFIRM: &str =
    "I checked this key with the server's administrator and trust it without a certificate";
pub const HOSTKEY_REJECT: &str = "Reject";
pub const HOSTKEY_ACCEPT_ONCE: &str = "Accept once";
pub const HOSTKEY_ACCEPT_STORE: &str = "Accept and remember";
pub const HOSTKEY_CHANGED_TITLE: &str = "HOST KEY CHANGED";
pub const HOSTKEY_OVERRIDE_ADVICE: &str = "The connection was refused. Someone may be \
    intercepting it, or the server was reinstalled. To trust the new key, verify it out of band \
    and type its SHA256 fingerprint below.";
pub const HOSTKEY_OVERRIDE_PLACEHOLDER: &str = "SHA256:...";
pub const HOSTKEY_OVERRIDE: &str = "Trust the new key";

pub const TRUSTED_X11_DENY: &str = "Do not forward";
pub const TRUSTED_X11_ALLOW: &str = "Forward (trusted)";

pub fn trusted_x11_title(host: &str, port: u16) -> String {
    format!("Allow trusted X11 forwarding to {host}:{port}?")
}

pub fn trusted_x11_timeout_note(seconds: u64) -> String {
    format!("Without an answer in {seconds} seconds forwarding is not enabled.")
}

pub fn hostkey_unknown_intro(host: &str, port: u16) -> String {
    format!("The authenticity of {host} port {port} cannot be established.")
}

pub fn hostkey_ca_expected_intro(host: &str, port: u16, authorities: &[String]) -> String {
    format!(
        "{host} port {port} should present a host certificate from {}, but it did not. Someone \
         may be intercepting the connection and hiding the certificate.",
        match authorities {
            [one] => format!("the trusted authority {one}"),
            many => format!("one of the trusted authorities {}", many.join(", ")),
        }
    )
}

pub fn hostkey_type(key_type: &str) -> String {
    format!("Key type: {key_type}")
}

pub fn hostkey_fingerprint(fingerprint: &str) -> String {
    format!("Fingerprint: {fingerprint}")
}

pub fn hostkey_changed_intro(host: &str, port: u16, same_type: bool) -> String {
    if same_type {
        format!("The host key of {host} port {port} is different from the one you trusted.")
    } else {
        format!(
            "{host} port {port} presented a key of a type never seen for it; this is treated as \
             a changed key."
        )
    }
}

pub fn hostkey_known(location: &str) -> String {
    format!("Trusted before: {location}")
}

pub fn hostkey_override_done(still_trusted_elsewhere: &[String]) -> String {
    if still_trusted_elsewhere.is_empty() {
        "The new key is trusted; reconnecting.".to_owned()
    } else {
        format!(
            "The new key is trusted; reconnecting. The old key is still listed in: {}",
            still_trusted_elsewhere.join("; ")
        )
    }
}

// RDP tab failure view
pub const AUTH_FAILED_REASON: &str = "the sign-in was refused";
pub const RDP_TAB_SIGN_IN_FAILED: &str = "Sign-in failed";
pub const RDP_TAB_DISCONNECTED: &str = "Disconnected";
pub const RDP_TAB_RECONNECTING: &str = "Connection lost, reconnecting";
pub const RDP_TAB_HINT_CREDENTIALS: &str =
    "Check the user name and password. The next try asks for the password again";
pub const RDP_TAB_HINT_GATEWAY_CREDENTIALS: &str = "Check the RD Gateway user name and password, \
     and that the gateway lets this account reach the server. The next try asks for them again";
pub const RDP_TAB_HINT_NO_DESKTOP: &str =
    "The server closed the connection before it showed a desktop. Check the user name and password";
pub const RDP_TAB_RETRY: &str = "Retry";
pub const RDP_TAB_EDIT_CREDENTIALS: &str = "Edit credentials";
pub const RDP_TAB_CANCEL: &str = "Cancel";

// Connecting view and failure panel of session tabs
pub const CONNECT_CONNECTING: &str = "Connecting";
pub const CONNECT_RECONNECTING: &str = "Reconnecting";
pub const CONNECT_CANCEL: &str = "Cancel";
pub const CONNECT_CANCELLED: &str = "Connection cancelled";
pub const CONNECT_WAITING_FOR_YOU: &str = "Waiting for your answer";
pub const FAILURE_RETRY: &str = "Retry";
pub const FAILURE_DETAILS: &str = "Details";

/// `0.8s / 30s`: the connect time in tenths (cut, never rounded up to the timeout) against the
/// timeout, or the connect time alone.
pub fn connect_elapsed(
    elapsed: std::time::Duration,
    timeout: Option<std::time::Duration>,
) -> String {
    let tenths = elapsed.as_millis() / 100;
    let elapsed = format!("{}.{}s", tenths / 10, tenths % 10);
    match timeout {
        Some(timeout) => format!("{elapsed} / {}s", timeout.as_secs()),
        None => elapsed,
    }
}

/// `Attempt 2 of 3 - 4.1s / 10s`; the attempt words only when there are several attempts.
pub fn connect_attempt(
    attempt: u32,
    of: u32,
    elapsed: std::time::Duration,
    limit: Option<std::time::Duration>,
) -> String {
    let clock = connect_elapsed(elapsed, limit);
    if of > 1 {
        format!("Attempt {attempt} of {of} - {clock}")
    } else {
        clock
    }
}

/// `Signing in - 3.2s / 20s`.
pub fn connect_signing_in(
    elapsed: std::time::Duration,
    limit: Option<std::time::Duration>,
) -> String {
    format!("Signing in - {}", connect_elapsed(elapsed, limit))
}

/// `Attempt 1 of 3 failed: <summary>`.
pub fn connect_attempt_failed(failed: u32, of: u32, summary: &str) -> String {
    format!("Attempt {failed} of {of} failed: {summary}")
}

/// `Attempt 1 of 3 failed: <reason> - retrying in 1.4s`: the time left in tenths, rounded up.
pub fn connect_retrying(
    failed: u32,
    of: u32,
    reason: &str,
    remaining: std::time::Duration,
) -> String {
    format!(
        "Attempt {failed} of {of} failed: {reason} - retrying in {}",
        retry_countdown(remaining)
    )
}

/// `1.4s`: the time left in tenths, rounded up.
pub(super) fn retry_countdown(remaining: std::time::Duration) -> String {
    let tenths = remaining.as_millis().div_ceil(100);
    format!("{}.{}s", tenths / 10, tenths % 10)
}

/// `after 3 attempts (10s each, 34s in total)` when an attempt ran into its limit, else `after
/// 3 attempts (4s in total)`: the whole seconds, rounded.
pub fn connect_attempts_made(summary: &transitus_proto::attempts::AttemptSummary) -> String {
    let secs = |duration: std::time::Duration| (duration.as_millis() + 500) / 1000;
    let total = secs(summary.total);
    match summary.per_attempt.filter(|_| summary.hit_limit()) {
        Some(each) => format!(
            "after {} attempts ({}s each, {total}s in total)",
            summary.made,
            secs(each)
        ),
        None => format!("after {} attempts ({total}s in total)", summary.made),
    }
}

/// Why a session ended when its keepalive probes went unanswered: `missed` is the limit that was
/// reached.
pub fn keepalive_limit_reached(missed: u32) -> String {
    format!("the limit of {missed} unanswered keepalive probes in a row was reached")
}

/// The panel line of a connect that gave up after several attempts: `Could not connect after 3
/// attempts (10s each, 34s in total)`, then `: <cause sentence>` when the cause is known.
pub fn connect_failed_after(
    summary: &transitus_proto::attempts::AttemptSummary,
    cause: Option<&str>,
) -> String {
    let made = connect_attempts_made(summary);
    match cause {
        Some(cause) => format!("Could not connect {made}: {cause}"),
        None => format!("Could not connect {made}"),
    }
}

/// [`connect_failed_after`] inside a sentence: `could not connect after 3 attempts (...): ...`.
pub fn connect_failed_after_reason(
    summary: &transitus_proto::attempts::AttemptSummary,
    error: &str,
) -> String {
    format!(
        "could not connect {}: {error}",
        connect_attempts_made(summary)
    )
}

pub fn failure_heading(reason: crate::widgets::failure_panel::FailureReason) -> &'static str {
    use crate::widgets::failure_panel::FailureReason;
    match reason {
        FailureReason::TimedOut => "Connection timed out",
        FailureReason::ConnectFailed => "Could not connect",
        FailureReason::SignInFailed => RDP_TAB_SIGN_IN_FAILED,
        FailureReason::Untrusted => "The server's identity is not trusted",
        FailureReason::ConnectionLost => "Connection lost",
        FailureReason::Protocol => "Protocol error",
        FailureReason::KeepaliveFailed => "The server stopped answering",
        FailureReason::NotStarted => "The session could not start",
        FailureReason::Closed => RDP_TAB_DISCONNECTED,
        FailureReason::Cancelled => CONNECT_CANCELLED,
    }
}

/// The sentence a failure panel shows when nothing more specific is known of why a session is
/// down; the error itself is only in the detail.
pub fn failure_generic(reason: crate::widgets::failure_panel::FailureReason) -> String {
    use crate::widgets::failure_panel::FailureReason;
    match reason {
        FailureReason::TimedOut => "The server did not answer in time",
        FailureReason::ConnectFailed => "The connection could not be made",
        FailureReason::SignInFailed => {
            "The server refused the sign-in. Check the user name and the credentials"
        }
        FailureReason::Untrusted => {
            "The server's identity could not be confirmed. Check that this is the right server"
        }
        FailureReason::ConnectionLost => "The connection to the server was lost",
        FailureReason::Protocol => "The server and this app could not agree on how to talk",
        FailureReason::KeepaliveFailed => "The server stopped answering, so the connection ended",
        FailureReason::NotStarted => "The session could not be started",
        FailureReason::Closed => "The session has ended",
        FailureReason::Cancelled => "You cancelled the connection before it finished",
    }
    .to_owned()
}

/// Longest reason a server gave for ending a session, in characters.
const FAILURE_SERVER_REASON_CHARS: usize = 200;

/// [`failure_cause`] naming the host and port the connect failed at, for the causes that are
/// about reaching it.
pub fn failure_cause_at(
    cause: &crate::session::failure_cause::FailureCause,
    endpoint: &crate::session::failure_cause::Endpoint,
) -> String {
    use crate::session::failure_cause::FailureCause;
    let (host, port) = (&endpoint.host, endpoint.port);
    match cause {
        FailureCause::Refused => format!(
            "Nothing answered on port {port} of {host}: the connection was refused. Check that \
             the service is running and the port is right"
        ),
        FailureCause::NameNotFound => format!(
            "The host name {host} could not be found. Check the spelling and your network or \
             DNS settings"
        ),
        FailureCause::Unreachable => format!(
            "{host} could not be reached. Check your network connection and that the address \
             is right"
        ),
        FailureCause::TimedOut => format!(
            "{host} did not answer on port {port} in time. It may be offline, or a firewall \
             may be blocking the connection"
        ),
        _ => failure_cause(cause),
    }
}

/// What a failure cause means and what to do about it, as one panel line.
pub fn failure_cause(cause: &crate::session::failure_cause::FailureCause) -> String {
    use crate::session::failure_cause::FailureCause;
    match cause {
        FailureCause::PeerClosed => {
            "The server closed the connection. It may have restarted or lost its network \
             connection"
                .to_owned()
        }
        FailureCause::Reset => {
            "The connection was reset. The server or something on the network dropped it".to_owned()
        }
        FailureCause::Refused => {
            "The server refused the connection. Check that the service is running and the port \
             is right"
                .to_owned()
        }
        FailureCause::NameNotFound => {
            "The host name could not be found. Check the spelling and your network or DNS \
             settings"
                .to_owned()
        }
        FailureCause::Unreachable => {
            "The server could not be reached. Check your network connection and that the address \
             is right"
                .to_owned()
        }
        FailureCause::TimedOut => {
            "The server did not answer in time. It may be offline, or a firewall may be blocking \
             the connection"
                .to_owned()
        }
        FailureCause::SignInFailed => {
            "The server refused the sign-in. Check the user name and the credentials".to_owned()
        }
        FailureCause::HostKeyRejected => {
            "The server's host key was not accepted. Check that this is the right server before \
             connecting again"
                .to_owned()
        }
        FailureCause::CertificateUntrusted => {
            "The server's certificate was not trusted. Check that this is the right server \
             before connecting again"
                .to_owned()
        }
        FailureCause::ServerDisconnected(reason) => {
            let reason =
                crate::session::status_bar::clean_remote_text(reason, FAILURE_SERVER_REASON_CHARS);
            if reason.is_empty() {
                "The server ended the session".to_owned()
            } else {
                format!("The server ended the session: {reason}")
            }
        }
        FailureCause::SignInDisconnected(reason) => {
            let reason =
                crate::session::status_bar::clean_remote_text(reason, FAILURE_SERVER_REASON_CHARS);
            if reason.is_empty() {
                "The server ended the connection while signing in".to_owned()
            } else {
                format!("The server ended the connection while signing in: {reason}")
            }
        }
        FailureCause::Unresponsive => {
            "The server stopped answering. Its network connection may have been lost".to_owned()
        }
        FailureCause::Lost => {
            "The connection to the server was lost. It may have closed it or lost its network \
             connection"
                .to_owned()
        }
        FailureCause::BlockedBy(restriction) => restriction_sentence(restriction),
        FailureCause::ProtocolError => {
            "The server sent something this app could not use. It may run a faulty or \
             incompatible version of the service"
                .to_owned()
        }
        FailureCause::NoCommonAlgorithm => {
            "The server only supports older algorithms than this app allows. Update the \
             server, or pick another algorithm profile in the session's settings"
                .to_owned()
        }
        FailureCause::KeepaliveLimit => {
            "The server missed too many keepalive checks, so the connection was closed. Check \
             the network between you and the server"
                .to_owned()
        }
        FailureCause::NotStarted => {
            "The session could not be started. Check the session's settings and try again"
                .to_owned()
        }
        FailureCause::TlsFailed => {
            "The secure (TLS) connection to the FTP server failed. Check that the server \
             supports TLS and that the encryption setting of the session matches"
                .to_owned()
        }
        FailureCause::SerialBusy => {
            "The serial port could not be opened. Another program may be using it, or your \
             account may lack permission"
                .to_owned()
        }
        FailureCause::SerialPermission => {
            "Your account may not use the serial port. Add your user to the `dialout` group \
             (`uucp` on Arch and Fedora), then log out and back in"
                .to_owned()
        }
        FailureCause::SerialMissing => {
            "The serial port was not found. Check the port name and that the device is plugged \
             in"
            .to_owned()
        }
        FailureCause::SftpUnavailable => SESSION_SFTP_UNAVAILABLE.to_owned(),
        FailureCause::ScpUnavailable => SESSION_SCP_UNAVAILABLE.to_owned(),
        FailureCause::ShellFailedToStart => {
            "The shell could not be started. Check the shell program in the session's settings"
                .to_owned()
        }
    }
}

// Failures a setting is behind: the sentence names the layer that refused, and a user setting
// gets the Open settings button
pub const FAILURE_OPEN_SETTINGS: &str = "Open settings";
pub const RESTRICTED_ALGORITHM_PROFILES: &str = "SSH algorithm profiles";

/// The label of the setting a restriction names, as its row or field shows it.
pub const fn restricted_setting_label(setting: RestrictedSetting) -> &'static str {
    match setting {
        RestrictedSetting::LegacyHostKeys => LABEL_HOST_KEY_LEGACY,
        RestrictedSetting::ConfirmNewHosts => LABEL_HOST_KEY_TOFU,
        RestrictedSetting::StrictKex => LABEL_HOST_KEY_STRICT_KEX,
        RestrictedSetting::AlgorithmProfiles => RESTRICTED_ALGORITHM_PROFILES,
        RestrictedSetting::AgentForwarding => EDITOR_AGENT_FORWARDING_CHECK,
    }
}

/// The Settings section that holds a global setting, when the Settings window shows it.
const fn restricted_setting_section(setting: RestrictedSetting) -> Option<&'static str> {
    match setting {
        RestrictedSetting::LegacyHostKeys
        | RestrictedSetting::ConfirmNewHosts
        | RestrictedSetting::StrictKex => Some(SECTION_PATH_SSH_HOST_KEYS),
        RestrictedSetting::AlgorithmProfiles | RestrictedSetting::AgentForwarding => None,
    }
}

/// Who refused, inside a sentence: `the global setting Accept legacy host keys (Settings > Protocols > SSH
/// host keys)`, `the administrator policy`.
fn restriction_source(restriction: &Restriction) -> String {
    let label = restricted_setting_label(restriction.setting);
    match restriction.layer {
        RestrictionLayer::Session => format!("this session's setting {label}"),
        RestrictionLayer::ProtocolProfile => format!("the protocol profile's setting {label}"),
        RestrictionLayer::UserSetting => match restricted_setting_section(restriction.setting) {
            Some(section) => format!("the global setting {label} (Settings > {section})"),
            None => format!("the global setting {label}"),
        },
        RestrictionLayer::AdminPolicy => "the administrator policy".to_owned(),
    }
}

/// The plain-words sentence for a connect `restriction` refused, naming who refused it; an
/// administrator's value also says it is locked, since the user cannot change it.
pub fn restriction_sentence(restriction: &Restriction) -> String {
    let by = restriction_source(restriction);
    let sentence = match restriction.setting {
        RestrictedSetting::LegacyHostKeys => {
            format!("The server only offers legacy host keys, which {by} blocks")
        }
        RestrictedSetting::ConfirmNewHosts => {
            format!("The server is not in the known hosts list, and {by} refuses new hosts")
        }
        RestrictedSetting::StrictKex => {
            format!("The server does not support strict key exchange, which {by} requires")
        }
        RestrictedSetting::AlgorithmProfiles => {
            format!("The session's SSH algorithm profile is not allowed by {by}")
        }
        RestrictedSetting::AgentForwarding => {
            format!("The server asked to use your SSH agent, which {by} turns off")
        }
    };
    if restriction.is_admin() {
        format!(
            "{sentence}. {}: {LOCKED_BY_POLICY}",
            restricted_setting_label(restriction.setting)
        )
    } else {
        sentence
    }
}

/// The warning about an agent channel the server opened while forwarding is off, naming the
/// setting that turned it off when it is known.
pub fn agent_channel_refused(off_by: Option<&Restriction>) -> String {
    match off_by {
        Some(off_by) => format!(
            "Warning: the server tried to use agent forwarding, which {} turns off; refused",
            restriction_source(off_by)
        ),
        None => {
            "Warning: the server tried to use agent forwarding, which is off; refused".to_owned()
        }
    }
}

// Failure detail window
pub const FAILURE_DETAIL_SUMMARY: &str = "Summary";
pub const FAILURE_DETAIL_COPY: &str = "Copy";
pub const FAILURE_DETAIL_COPIED: &str = "Copied";
pub const FAILURE_DETAIL_CLOSE: &str = "Close";
pub const FAILURE_DETAIL_SESSION: &str = "Session";
pub const FAILURE_DETAIL_PROTOCOL: &str = "Protocol";
pub const FAILURE_DETAIL_SERVER: &str = "Server";
pub const FAILURE_DETAIL_TIME: &str = "Shown at";
pub const FAILURE_DETAIL_REASON: &str = "Reason";
pub const FAILURE_DETAIL_ERROR: &str = "Error";

/// The title of a failure detail window: the session and why it is down.
pub fn failure_detail_title(
    session: &str,
    reason: crate::widgets::failure_panel::FailureReason,
) -> String {
    format!("{session}: {} - {APP_NAME}", failure_heading(reason))
}

// Inherited credentials at connect
pub const INHERITED_ALLOWED_BY_SESSION: &str = "this session";

/// The line a trust question adds when the connection signs in with what `from` (a profile)
/// gives: its stored credential, else its user name.
pub fn inherited_sign_in_note(credential: bool, from: &str) -> String {
    let what = if credential {
        "a stored credential"
    } else {
        "a user name"
    };
    format!("This connection will sign in with {what} inherited from {from}")
}

pub fn inherited_login_withheld(from: &str) -> String {
    format!(
        "The credential inherited from {from} was not used because this connection does not \
         verify the server. \"Allow sending this credential over an unencrypted connection\" is \
         off for this session and its profile"
    )
}

pub fn inherited_login_unencrypted(from: &str, allowed_by: &str) -> String {
    format!(
        "The credential inherited from {from} is sent over an unencrypted connection (allowed by \
         {allowed_by})"
    )
}

/// Who turned on sending an inherited credential unencrypted: the session or a profile.
pub fn inherited_login_allowed_by(
    source: &transitus_core::profiles::protocol::FieldSource,
) -> String {
    match source {
        transitus_core::profiles::protocol::FieldSource::Session => {
            INHERITED_ALLOWED_BY_SESSION.to_owned()
        }
        other => editor_inherited_source(other),
    }
}
