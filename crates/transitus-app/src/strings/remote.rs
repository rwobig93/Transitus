//! Text for the remote display of RDP and VNC sessions.

use std::fmt::Display;

use super::chrome::APP_NAME;
use super::scripts::scripts_elapsed;

// Remote display
pub const REMOTE_DISPLAY_DEMO_TITLE: &str = "Remote display demo";
pub const REMOTE_DISPLAY_DEMO_ICON: &str = "R";

/// The pill of a display that holds the keyboard.
pub const REMOTE_DISPLAY_INPUT_CAPTURED: &str = "Input Captured";
/// The pill of a display that does not hold the keyboard.
pub const REMOTE_DISPLAY_INPUT_IGNORED: &str = "Input Ignored";

/// The explanation of a display that holds the keyboard; `chord` releases it.
pub fn remote_display_input_captured_tip(chord: &str) -> String {
    format!(
        "Your keys go to the remote desktop. App shortcuts still work and are not sent to it. Click here or press {chord} to release the keyboard"
    )
}

/// The explanation of a display that does not hold the keyboard; `chord` takes it.
pub fn remote_display_input_ignored_tip(chord: &str) -> String {
    format!(
        "Your keys stay on this computer until you click the display. Click here or press {chord} to take the keyboard"
    )
}

// VNC
pub const VNC_VIEW_ONLY: &str = "View only";
pub const VNC_INTERACTIVE: &str = "Interactive";
pub const VNC_QEMU_KEYS: &str = "QEMU key events";
pub const VNC_WARNING_UNENCRYPTED: &str =
    "Warning: not encrypted, the screen, keystrokes and clipboard can be read on the network";
pub const VNC_WARNING_TUNNEL_HINT: &str = "Use VeNCrypt with TLS or an SSH jump host to protect it";
pub const VNC_WARNING_LEGACY_CRYPTO: &str =
    "Warning: legacy password exchange (DES or MD5), can be cracked offline from a capture";
pub const VNC_TRUST_STORE: &str = "Trust and remember";
pub const VNC_TRUST_ONCE: &str = "Trust once";
pub const VNC_TRUST_REJECT: &str = "Reject";
pub const VNC_IDENTITY_CHECK: &str =
    "Compare the fingerprint with the one the server shows before trusting it.";
pub const VNC_FORGET_IDENTITY: &str = "Forget saved server identity";

/// Notice after "Forget saved server identity": `removed` is how many saved identities of
/// `endpoint` (TLS certificate, RA2 key) were dropped.
pub fn vnc_identity_forgotten(endpoint: &str, removed: usize) -> String {
    match removed {
        0 => format!("No saved identity for {endpoint}"),
        1 => format!("Forgot 1 saved identity for {endpoint}; the next connection asks again"),
        n => format!("Forgot {n} saved identities for {endpoint}; the next connection asks again"),
    }
}

pub fn vnc_identity_forget_failed(endpoint: &str, error: &str) -> String {
    format!("Could not forget the saved identity for {endpoint}: {error}")
}

/// Title of the question before a VNC password goes to `endpoint`, which does not prove its
/// identity.
pub fn vnc_unverified_login_title(endpoint: &str) -> String {
    format!("Send the password to {endpoint}?")
}

/// Why the question asks: `security` (the negotiated security type) does not check the server.
pub fn vnc_unverified_login_warning(security: &str) -> String {
    format!(
        "The server signs in with {security}, which does not prove its identity: anyone on \
         the network path could pose as this server and capture the password."
    )
}
pub const VNC_UNVERIFIED_LOGIN_HINT: &str =
    "Choosing a security type in the session's settings stops this question.";
pub const VNC_LOGIN_REFUSE: &str = "Do not send";
pub const VNC_LOGIN_ONCE: &str = "Send this time";
pub const VNC_LOGIN_FOR_TAB: &str = "Send for this tab";

pub const VNC_NEEDS_PASSWORD: &str = "This server needs a password";

/// Title of the password dialog of a VNC tab connecting to `endpoint`.
pub fn vnc_password_title(endpoint: &str) -> String {
    format!("Password for {endpoint}")
}
pub const VNC_PASSWORD_LABEL: &str = "Password";
pub const VNC_PASSWORD_PLACEHOLDER: &str = "VNC password";
pub const VNC_CONNECT: &str = "Connect";
pub const VNC_NO_RUNTIME: &str = "VNC sessions need the async runtime, which is not running";

/// Notice for a restored VNC tab whose saved session is gone or is no longer a VNC session.
pub fn vnc_restore_missing(title: &str) -> String {
    format!(
        "The VNC tab \"{title}\" was not reconnected: its saved session no longer exists or is not a VNC session"
    )
}

/// Notice for a restored VNC tab whose connection could not be set up.
pub fn vnc_restore_failed(title: &str, reason: &str) -> String {
    format!("The VNC tab \"{title}\" was not reconnected: {reason}")
}

pub const EDITOR_LABEL_VNC_SECURITY: &str = "Security type";
pub const EDITOR_LABEL_VNC_USERNAME: &str = "Username";
pub const EDITOR_PLACEHOLDER_VNC_USERNAME: &str = "For VeNCrypt Plain, ARD, RA2 and jump hosts";
pub const EDITOR_LABEL_VNC_PLAINTEXT: &str = "VeNCrypt Plain (no TLS)";
pub const EDITOR_LABEL_VNC_VIEW_ONLY: &str = "Open view only";
pub const EDITOR_LABEL_VNC_SCALE: &str = "Scaling";
pub const EDITOR_LABEL_VNC_CLIPBOARD: &str = "Clipboard";
pub const EDITOR_VNC_WARNING: &str = "Classic VNC authentication and no-auth sessions are not \
     encrypted; prefer VeNCrypt or an SSH jump host (General tab).";

pub fn vnc_security_label(
    preference: transitus_core::model::VncSecurityPreference,
) -> &'static str {
    use transitus_core::model::VncSecurityPreference as P;
    match preference {
        P::Auto => "Strongest available",
        P::None => "None (no authentication)",
        P::VncAuth => "VNC password (DES)",
        P::VeNCrypt => "VeNCrypt (TLS)",
        P::Tight => "Tight",
        P::Ra2 => "RealVNC RA2",
        P::Ard => "Apple Remote Desktop",
        P::MsLogonIi => "UltraVNC MS-Logon II",
    }
}

pub fn vnc_scale_label(mode: transitus_core::model::VncScaleMode) -> &'static str {
    use transitus_core::model::VncScaleMode as S;
    match mode {
        S::Smart => "Sharp (whole factors)",
        S::Fit => "Fit to tab",
        S::Actual => "Actual size",
    }
}

pub fn vnc_clipboard_label(clipboard: transitus_core::model::VncClipboard) -> &'static str {
    use transitus_core::model::VncClipboard as C;
    match clipboard {
        C::Off => "Off",
        C::ToRemote => "Send to the server only",
        C::FromRemote => "Receive from the server only",
        C::Both => "Both directions",
    }
}

pub fn vnc_allow_label(allowed: bool) -> &'static str {
    if allowed { "Allowed" } else { "Refused" }
}

pub fn vnc_yes_no(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

/// The negotiated security, for the session bar.
pub fn vnc_negotiated(security: transitus_rfb::security::NegotiatedSecurity) -> String {
    use transitus_rfb::security::{NegotiatedSecurity as N, TightAuth, VencryptSubtype as V};
    match security {
        N::None => "no authentication".to_owned(),
        N::VncAuth => "VNC password".to_owned(),
        N::Tight(TightAuth::None) => "Tight, no authentication".to_owned(),
        N::Tight(TightAuth::VncAuth) => "Tight, VNC password".to_owned(),
        N::VeNCrypt(subtype) => {
            let name = match subtype {
                V::Plain => "Plain, no TLS",
                V::TlsNone => "anonymous TLS",
                V::TlsVnc => "anonymous TLS, VNC password",
                V::TlsPlain => "anonymous TLS, username and password",
                V::X509None => "TLS",
                V::X509Vnc => "TLS, VNC password",
                V::X509Plain => "TLS, username and password",
            };
            format!("VeNCrypt ({name})")
        }
        N::Ra2(variant) => format!("RealVNC {variant:?}"),
        N::Ard => "Apple Remote Desktop".to_owned(),
        N::MsLogonIi => "UltraVNC MS-Logon II".to_owned(),
    }
}

/// The summary line of a VNC tab: state, name and route, negotiated security.
pub fn vnc_summary(state: &str, route: &str, detail: Option<&str>) -> String {
    match detail {
        Some(detail) => format!("{state}  |  {route}  |  {detail}"),
        None => format!("{state}  |  {route}"),
    }
}

pub const VNC_STATE_CONNECTING: &str = "Connecting";
pub const VNC_STATE_CONNECTED: &str = "Connected";
pub const VNC_STATE_DISCONNECTED: &str = "Disconnected";

pub fn vnc_state_reconnecting(attempt: u32, max: u32, summary: &str) -> String {
    format!("{summary}; reconnect {attempt} of {max}")
}

pub fn vnc_state_failed(summary: &str) -> String {
    format!("Failed: {summary}")
}

pub fn vnc_identity_title(kind: transitus_rfb::security::IdentityKind, endpoint: &str) -> String {
    use transitus_rfb::security::IdentityKind;
    match kind {
        IdentityKind::TlsCertificate => {
            format!("The TLS certificate of {endpoint} is not trusted by this computer")
        }
        IdentityKind::Ra2PublicKey => format!("{endpoint} presented an unknown RA2 server key"),
    }
}

pub fn vnc_identity_fingerprint(fingerprint: &str) -> String {
    format!("Fingerprint: {fingerprint}")
}

pub fn vnc_identity_chain_error(error: &str) -> String {
    format!("Certificate check: {error}")
}

pub fn vnc_clipboard_failed(error: &dyn Display) -> String {
    format!("Clipboard transfer failed: {error}")
}

// RDP
pub const RDP_PROTOCOL_LABEL: &str = "RDP";
pub const RDP_ACCOUNT_TITLE: &str = "Sign in to the remote desktop";
pub const RDP_USERNAME_PLACEHOLDER: &str = "User name (user, DOMAIN\\user or user@domain)";
pub const RDP_PASSWORD_PLACEHOLDER: &str = "Password";
pub const RDP_PASSWORD_FROM_VAULT: &str = "The password comes from the vault.";
pub const RDP_CONNECT: &str = "Connect";
pub const RDP_CERT_UNKNOWN_TITLE: &str = "Unknown server certificate";
pub const RDP_CERT_VERIFY_ADVICE: &str = "Compare the fingerprint with the one the server or its \
     administrator shows before trusting it. Rejecting it does not connect.";
pub const RDP_CERT_REJECT: &str = "Reject";
pub const RDP_CERT_ACCEPT_ONCE: &str = "Trust for this session";
pub const RDP_CERT_REMEMBER: &str = "Trust and remember";
pub const RDP_NLA_OFF_WARNING: &str = "Network Level Authentication is off for this session: \
     the server shows its logon screen before anyone authenticates, which exposes it to \
     everyone who can reach it.";
/// Why a session with an RD Gateway and a jump host or proxy (its own, or the app-wide proxy
/// for the gateway's host) is not saved or connected: the session editor and the connect say
/// the same.
pub const RDP_GATEWAY_WITH_HOP: &str = "An RD Gateway cannot be combined with a jump host or \
     proxy, the session's own or the app-wide one: connect directly or use no gateway";
pub const RDP_GATEWAY_ACCOUNT_USERNAME: &str =
    "Gateway user name (user, DOMAIN\\user or user@domain)";
pub const RDP_GATEWAY_ACCOUNT_PASSWORD: &str = "Gateway password";
pub const RDP_GATEWAY_CERT_UNKNOWN_TITLE: &str = "Unknown RD Gateway certificate";
pub const RDP_GATEWAY_CLIPBOARD_OFF_WARNING: &str =
    "The RD Gateway turned off the clipboard for this connection";
pub const RDP_GATEWAY_DRIVE_OFF_WARNING: &str =
    "The RD Gateway turned off the shared folder for this connection";
/// Why an RDP tab stopped reconnecting on its own: the RD Gateway of its saved session changed
/// (another gateway, port or gateway credential, or none), which only a manual reconnect applies.
pub const RDP_RETRY_STOP_GATEWAY: &str =
    "The RD Gateway of the saved session changed, so the tab stopped reconnecting";

/// The route of a session through an RD Gateway, after "via".
pub fn rdp_gateway_route(gateway: &str, server: &str) -> String {
    format!("RD Gateway {gateway} -> {server}")
}

/// What the account dialog asks for besides the server's account.
pub fn rdp_gateway_account_intro(gateway: &str) -> String {
    format!("Account for the RD Gateway {gateway}")
}

/// How certificate questions name a gateway endpoint.
pub fn rdp_gateway_endpoint(endpoint: &str) -> String {
    format!("The RD Gateway {endpoint}")
}

pub fn rdp_gateway_cert_changed_title(endpoint: &str) -> String {
    format!("The TLS certificate of the RD Gateway {endpoint} has changed")
}

/// Why a session's saved RD Gateway cannot be dialled (a session file edited by hand).
pub fn rdp_gateway_invalid(reason: &dyn std::fmt::Display) -> String {
    format!("The RD Gateway of this session cannot be used: {reason}")
}
pub const EDITOR_RDP_NLA: &str = "Require Network Level Authentication (recommended)";
pub const EDITOR_RDP_NLA_OFF: &str = "Without NLA the server's logon screen is exposed before \
     authentication; the session shows a warning while connected.";
pub const EDITOR_RDP_SCALE: &str = "Desktop scale (%)";
pub const EDITOR_RDP_SCALE_PLACEHOLDER: &str = "Follow the screen";
pub const EDITOR_CONNECT_TIMEOUT: &str = "Connect timeout (seconds)";
pub const EDITOR_CONNECT_TIMEOUT_PLACEHOLDER: &str = "1 to 300";
pub const EDITOR_CONNECT_TIMEOUT_NOTE: &str =
    "Each attempt may take this long; attempts are tried with a 2 second pause between them";
pub const EDITOR_CONNECT_ATTEMPTS: &str = "Connect attempts";
pub const EDITOR_CONNECT_ATTEMPTS_PLACEHOLDER: &str = "1 to 20";
pub const EDITOR_CONNECT_ATTEMPTS_NOTE: &str =
    "The most times a connection is tried, the first included";
/// [`EDITOR_CONNECT_ATTEMPTS_NOTE`] for the protocols whose attempts also bound the reconnects.
pub const EDITOR_CONNECT_ATTEMPTS_RECONNECT_NOTE: &str = "The most times a connection is tried, the first included; also used to reconnect after a lost connection";

pub fn rdp_account_intro(endpoint: &str) -> String {
    format!("Account for {endpoint}")
}

pub fn rdp_cert_unknown_intro(endpoint: &str, reason: &str) -> String {
    format!(
        "{endpoint} presented a certificate that is not trusted by this computer and was not \
         accepted before ({reason})."
    )
}

pub fn rdp_cert_subject(subject: &str) -> String {
    format!("Issued to: {subject}")
}

pub fn rdp_cert_issuer(issuer: &str) -> String {
    format!("Issued by: {issuer}")
}

pub fn rdp_cert_expires(not_after: &str) -> String {
    format!("Valid until: {not_after}")
}

pub fn rdp_cert_fingerprint(fingerprint: &str) -> String {
    format!("SHA-256: {fingerprint}")
}

pub fn rdp_security_label(security: transitus_core::model::RdpSecurity) -> &'static str {
    match security {
        transitus_core::model::RdpSecurity::Nla => "NLA",
        transitus_core::model::RdpSecurity::TlsOnly => "TLS only (no NLA)",
    }
}

pub fn rdp_desktop(width: u32, height: u32, scale: f32) -> String {
    format!("{width}x{height} at {:.0} %", scale * 100.0)
}

pub fn rdp_reconnect_attempt(attempt: u32, max: u32) -> String {
    format!("reconnect attempt {attempt} of {max}")
}

/// The status bar part of a session the server redirected to another server.
pub fn rdp_redirected(endpoint: &str) -> String {
    format!("redirected to {endpoint}")
}

pub fn rdp_server_reason(reason: &str) -> String {
    format!("Last reason: {reason}")
}

pub fn rdp_not_started(error: &dyn Display) -> String {
    format!("the RDP session could not start ({error})")
}

// Changed identity
pub const IDENTITY_CHANGED_WARNING: &str = "Warning: this server presented a different identity \
     than the one you trusted before. The server may have been reinstalled or its certificate \
     renewed, but someone may also be intercepting the connection. Only update the trusted \
     identity if you expected this change.";
pub const IDENTITY_CHANGED_PREVIOUS: &str = "Previously trusted (SHA-256)";
pub const IDENTITY_CHANGED_CURRENT: &str = "Presented now (SHA-256)";
pub const IDENTITY_CHANGED_UPDATE: &str = "Update and connect";
pub const IDENTITY_CHANGED_CLOSE: &str = "Close";

pub fn vnc_changed_title(kind: transitus_rfb::security::IdentityKind, endpoint: &str) -> String {
    use transitus_rfb::security::IdentityKind;
    match kind {
        IdentityKind::TlsCertificate => {
            format!("The TLS certificate of {endpoint} has changed")
        }
        IdentityKind::Ra2PublicKey => format!("The RA2 server key of {endpoint} has changed"),
    }
}

pub fn vnc_changed_display_fingerprint(fingerprint: &str) -> String {
    format!("Fingerprint the server shows: {fingerprint}")
}

pub fn vnc_changed_previous_display(fingerprint: &str) -> String {
    format!("Previously shown by the server: {fingerprint}")
}

// RDP changed certificate
pub fn rdp_cert_changed_title(endpoint: &str) -> String {
    format!("The TLS certificate of {endpoint} has changed")
}

// RDP multi-monitor

pub const RDP_DISPLAY_IN_TAB: &str = "Show the desktop in a tab";
pub const RDP_DISPLAY_ON_MONITORS: &str = "Show the desktop full screen on monitors";
pub const RDP_SPAN_MONITORS: &str = "Span the selected monitors as one remote monitor";
pub const RDP_SELECT_A_MONITOR: &str = "Select at least one monitor.";

/// A monitor in the account dialog's picker.
pub fn rdp_monitor_label(number: usize, monitor: &transitus_display::Monitor) -> String {
    let primary = if monitor.primary { ", primary" } else { "" };
    format!(
        "Monitor {number}: {}x{} at {} %{primary}",
        monitor.width,
        monitor.height,
        monitor.scale_percent()
    )
}

/// A monitor the session leaves out that is not connected now (session editor).
pub fn rdp_monitor_absent(name: &str) -> String {
    format!("{name} (not connected)")
}

pub const EDITOR_RDP_DISPLAY: &str = "Display";

/// The status bar part of a multi-monitor session.
pub fn rdp_on_monitors(count: usize, span: bool) -> String {
    match (span, count) {
        (true, _) => format!("spanning {count} monitor(s)"),
        (false, 1) => "full screen on 1 monitor".to_owned(),
        (false, _) => format!("full screen on {count} monitors"),
    }
}

/// Over a monitor window's display while a dialog is open in the main window.
pub const MONITOR_WINDOW_MODAL_BANNER: &str = "A dialog is open in the main window";

/// The title of a monitor window: its session tab's title and the monitor's number.
pub fn remote_monitor_window_title(session: Option<&str>, index: usize) -> String {
    let number = index + 1;
    match session {
        Some(title) => format!("{title} - monitor {number} - {APP_NAME}"),
        None => format!("Monitor {number} - {APP_NAME}"),
    }
}

// RDP channels
pub const EDITOR_RDP_CLIPBOARD: &str = "Clipboard";
pub const EDITOR_RDP_DRIVE: &str = "Shared folder";
pub const EDITOR_RDP_DRIVE_PLACEHOLDER: &str = "Full path of one folder, empty shares none";
pub const EDITOR_RDP_DRIVE_NONE: &str = "None";
pub const EDITOR_RDP_DRIVE_WARNING: &str = "The server, and anyone signed in to it, can read, \
     change and delete every file in this folder and its subfolders while the session is \
     connected. Share only a folder made for this.";
pub const EDITOR_RDP_DRIVE_WARNING_READ_ONLY: &str = "The server, and anyone signed in to it, \
     can read every file in this folder and its subfolders while the session is connected. \
     Share only a folder made for this.";
pub const EDITOR_RDP_DRIVE_READ_ONLY: &str = "Read-only (the server cannot change files)";

pub const fn editor_rdp_drive_access(read_only: bool) -> &'static str {
    if read_only {
        "Read-only"
    } else {
        "Read and write"
    }
}
pub const EDITOR_RDP_DRIVE_ACCEPT: &str = "Share this folder with the server";
pub const EDITOR_RDP_DRIVE_NOT_ABSOLUTE: &str = "Enter the full path of the folder";
pub const EDITOR_RDP_DRIVE_WHOLE_DISK: &str = "A whole disk cannot be shared, only a folder on it";
pub const EDITOR_RDP_DRIVE_NOT_ACCEPTED: &str =
    "Confirm that the server may use this folder, or clear it";
pub const RDP_DRIVE_SHARED_WARNING: &str = "A local folder is shared with the server as a \
     drive: the server can read, change and delete the files in it.";
pub const RDP_DRIVE_SHARED_READ_ONLY_WARNING: &str = "A local folder is shared with the server as a \
     read-only drive: the server can read the files in it but not change them.";

pub fn rdp_drive_unavailable(error: &dyn Display) -> String {
    format!("The shared folder was not shared: {error}")
}

pub fn rdp_clipboard_failed(error: &dyn Display) -> String {
    format!("RDP clipboard transfer failed: {error}")
}

// VNC multi-monitor
pub const VNC_SPLIT: &str = "Split screens";
pub const VNC_SPAN: &str = "Span";
pub const VNC_FIT_MONITORS: &str = "Fit remote to monitors";
pub const VNC_LAYOUT_CHANGED: &str =
    "The remote screen layout changed, so the split ended; split again to follow it";
pub const VNC_LAYOUT_UNSUPPORTED: &str =
    "This server does not accept screen layout requests (or the session is view only)";

/// What a split VNC tab shows instead of the desktop.
pub fn vnc_split_summary(windows: usize, server_reported: bool) -> String {
    let source = if server_reported {
        "server-reported screens"
    } else {
        "inferred split"
    };
    format!(
        "Shown in {windows} screen windows ({source}). Close a window or press Ctrl+Alt+Enter \
         in one to return to this tab."
    )
}

/// The server answered a screen layout request with a refusal.
pub fn vnc_layout_refused(reason: &dyn Display) -> String {
    format!("Screen layout not applied: {reason}")
}

/// A screen layout request refused before sending it.
pub fn vnc_layout_not_sent(error: &dyn Display) -> String {
    format!("Screen layout not requested: {error}")
}

// Changed identity policy
/// Shown instead of the accept/update option of every changed-identity prompt (VNC, RDP, SSH)
/// when the admin policy forbids accepting a changed server identity.
pub const CHANGED_IDENTITY_FORBIDDEN: &str =
    "Your administrator does not allow accepting a changed server identity";

// RDP WebAuthn redirection
pub const EDITOR_RDP_WEBAUTHN: &str = "Security keys and Windows Hello (WebAuthn)";
pub const EDITOR_RDP_WEBAUTHN_HELP: &str = "Lets websites and apps in the remote session use this \
     computer's security keys and Windows Hello. The server picks the website, so turn this on \
     only for servers you trust";
pub const EDITOR_RDP_WEBAUTHN_LINUX: &str = "On Linux this works with security keys only";
pub const EDITOR_RDP_WEBAUTHN_LOCKED: &str =
    "Your administrator does not allow WebAuthn redirection";
pub const EDITOR_RDP_WEBAUTHN_PROMPT: &str = "Ask me before each request";
pub const EDITOR_RDP_WEBAUTHN_PROMPT_HELP: &str = "Shows the website and the remote computer and \
     waits for Allow before a request reaches your security key or Windows Hello. No answer \
     within the request timeout counts as Deny";
pub const EDITOR_RDP_WEBAUTHN_PROMPT_LOCKED: &str = "Your administrator requires the prompt";
pub const EDITOR_RDP_WEBAUTHN_PROMPT_OFF_WARNING: &str = "Without the prompt, requests from the \
     server reach your security key without Transitus asking you first.";

// RDP audio output
pub const EDITOR_RDP_AUDIO_OUTPUT: &str = "Play remote audio";
pub const EDITOR_RDP_AUDIO_OUTPUT_HELP: &str =
    "Plays the remote computer's sound on this computer's default output device";
pub const EDITOR_RDP_AUDIO_OUTPUT_LOCKED: &str = "Your administrator does not allow remote audio";

// RDP H.264 graphics
pub const EDITOR_RDP_H264: &str = "Use H.264 graphics";
pub const EDITOR_RDP_H264_HELP: &str = "Lets the server draw with H.264 video through Cisco's \
     OpenH264 library, which you download from Cisco; without the library the session draws as \
     before. See the remote desktop guide for where to put it";
pub const EDITOR_RDP_H264_LOCKED: &str = "Your administrator does not allow H.264 graphics";
/// Cisco's binary licence asks for this exact text where the user controls the library's use.
pub const EDITOR_RDP_H264_ATTRIBUTION: &str =
    "OpenH264 Video Codec provided by Cisco Systems, Inc.";

// RDP graphics pipeline
pub const EDITOR_RDP_GRAPHICS_PIPELINE: &str = "Use the graphics pipeline";
pub const EDITOR_RDP_GRAPHICS_PIPELINE_HELP: &str = "Draws with the codecs Windows prefers \
     (progressive and ClearCodec) even without H.264; servers without the graphics pipeline keep \
     drawing as before";

/// The standing warning of a session that asked for H.264 and draws without it.
pub fn rdp_h264_unavailable(reason: &transitus_rdp::H264Unavailable) -> String {
    format!("H.264 graphics are off for this connection: {reason}")
}

/// The standing warning of a session that reconnected with the classic codecs after its
/// graphics pipeline failed; it stays until the tab is reconnected by hand.
pub fn rdp_graphics_pipeline_failed(reason: &str) -> String {
    format!(
        "The graphics pipeline failed ({reason}); this session draws without it until you \
         reconnect"
    )
}

// RDP smart card
pub const EDITOR_RDP_SMARTCARD: &str = "Smart card reader";
pub const EDITOR_RDP_SMARTCARD_NONE: &str = "None";
/// Shown on the monitor and smart card reader rows until they are listed.
pub const EDITOR_RDP_HOSTS_LISTING: &str = "Listing...";
pub const EDITOR_RDP_SMARTCARD_REFRESH: &str = "Refresh readers";
pub const EDITOR_RDP_SMARTCARD_WARNING: &str = "The server can use the card in this reader \
     while the session is connected: it asks for the PIN itself, and a server that tries \
     wrong PINs can block the card. Redirect a reader only to a server you trust.";
pub const RDP_SMARTCARD_SHARED_WARNING: &str = "A local smart card reader is redirected: the \
     server can use the card in it.";

pub const RDP_WEBAUTHN_ALLOW_TITLE: &str = "Allow a security key request?";
pub const RDP_WEBAUTHN_ALLOW: &str = "Allow";
pub const RDP_WEBAUTHN_DENY: &str = "Deny";
pub const RDP_WEBAUTHN_PIN_TITLE: &str = "Security key PIN";
pub const RDP_WEBAUTHN_LISTING_PIN_TITLE: &str = "Security key PIN to list accounts";
pub const RDP_WEBAUTHN_PIN_PLACEHOLDER: &str = "PIN";
pub const RDP_WEBAUTHN_PIN_SUBMIT: &str = "Continue";
pub const RDP_WEBAUTHN_UNAVAILABLE_WARNING: &str = "WebAuthn redirection is on for this session, but this computer cannot use a security key \
     for it";
pub const RDP_WEBAUTHN_UNSUPPORTED_WARNING: &str =
    "The server sent a security key request that this Windows version cannot answer";
pub const RDP_GATEWAY_WEBAUTHN_OFF_WARNING: &str =
    "The RD Gateway turned off security key redirection for this connection";

pub fn rdp_webauthn_allow_intro(session: &str, host: &str) -> String {
    format!("The session {session} on {host} asks to use a security key or Windows Hello here")
}

pub fn rdp_webauthn_site(rp_id: &str) -> String {
    format!("Website: {rp_id}")
}

pub fn rdp_webauthn_operation(register: bool) -> &'static str {
    if register {
        "Request: register a new passkey"
    } else {
        "Request: sign in"
    }
}

pub fn rdp_webauthn_allow_timeout(seconds: u64) -> String {
    format!("No answer within {seconds} seconds counts as Deny")
}

pub fn rdp_webauthn_pin_intro(rp_id: &str, retries: u32) -> String {
    format!(
        "Enter the PIN of your security key for {rp_id}. {retries} attempts left before it locks"
    )
}

pub fn rdp_webauthn_listing_pin_intro(session: &str, rp_id: &str, retries: u32) -> String {
    format!(
        "The session {session} asks which accounts are saved on your security key for {rp_id}. \
         Entering the PIN lets the server see those account names. Cancel to share nothing. \
         {retries} attempts left before the key locks"
    )
}

pub fn rdp_webauthn_status(rp_id: &str) -> String {
    format!("Security key requested by {rp_id}")
}

pub fn rdp_webauthn_touch_status(rp_id: &str) -> String {
    format!("Touch your security key for {rp_id}")
}

pub const RDP_WEBAUTHN_TOUCH_TITLE: &str = "Security key";

/// The touch dialog's line; `left` is the time until the request runs out.
pub fn rdp_webauthn_touch_countdown(left: std::time::Duration) -> String {
    format!("Touch your security key - {} left", scripts_elapsed(left))
}

pub fn rdp_webauthn_site_blocked(rp_id: &str) -> String {
    format!("Blocked a sign-in request for {rp_id}: your administrator does not allow this site")
}

/// A stored reader that is not attached now.
pub fn editor_rdp_smartcard_missing(reader: &str) -> String {
    format!("{reader} (not attached)")
}

// Smart card NLA
pub const EDITOR_RDP_SMARTCARD_SIGN_IN: &str =
    "Sign in with this smart card at the server's sign-in screen (turns NLA off)";
pub const EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING: &str = "Smart card sign-in through Network \
     Level Authentication is not supported, so this session connects without NLA: the server \
     shows its sign-in screen before anyone authenticates, which exposes it to everyone who \
     can reach it. Sign in there with the card and its PIN; no password is sent. Other \
     sessions keep NLA.";
pub const RDP_SMARTCARD_SIGN_IN_WARNING: &str = "NLA is off so the redirected smart card can \
     sign in at the server's sign-in screen; no password is sent.";
pub const RDP_SMARTCARD_SIGN_IN_ACCOUNT: &str =
    "Sign in with the smart card at the server's sign-in screen; no password is needed.";

// RDP without NLA forbidden by the administrator
pub const EDITOR_RDP_NLA_REQUIRED: &str = "Locked by your administrator: NLA is required";
pub const EDITOR_RDP_NLA_STORED_OFF: &str = "This session is stored without NLA, which your \
     administrator does not allow: it will not connect until it is saved. Saving sets NLA.";
pub const RDP_TLS_ONLY_FORBIDDEN: &str = "This session's security is TLS only (no NLA), but the administrator policy requires NLA for RDP";

// Remote action bar on RDP and VNC displays
/// The name of the folded bar.
pub const ACTION_BAR_NAME: &str = "Remote actions";
/// The first button of the bar in a full-screen window, and its tip.
pub const ACTION_BAR_EXIT_FULLSCREEN: &str = "Exit full screen";
pub const ACTION_BAR_EXIT_FULLSCREEN_TIP: &str = "Leaves full screen, as Ctrl+Alt+Enter does";

/// The text of a key chord button and tab menu item.
pub const fn key_combo_label(combo: transitus_display::KeyCombo) -> &'static str {
    use transitus_display::KeyCombo;
    match combo {
        KeyCombo::CtrlAltDel => "Ctrl+Alt+Del",
        KeyCombo::CtrlAltEnd => "Ctrl+Alt+End",
        KeyCombo::CtrlShiftEsc => "Ctrl+Shift+Esc",
        KeyCombo::AltTab => "Alt+Tab",
        KeyCombo::Win => "Win",
        KeyCombo::WinL => "Win+L",
        KeyCombo::Esc => "Esc",
    }
}

/// The tip of a key chord button: what the chord does on a Windows desktop.
pub const fn key_combo_tip(combo: transitus_display::KeyCombo) -> &'static str {
    use transitus_display::KeyCombo;
    match combo {
        KeyCombo::CtrlAltDel => "Sends Ctrl+Alt+Del: sign in, lock or open the security screen",
        KeyCombo::CtrlAltEnd => {
            "Sends Ctrl+Alt+End: Ctrl+Alt+Del for a remote session opened inside this one"
        }
        KeyCombo::CtrlShiftEsc => "Sends Ctrl+Shift+Esc: opens Task Manager",
        KeyCombo::AltTab => "Sends Alt+Tab: switches to the previous window",
        KeyCombo::Win => "Sends the Windows key: opens the Start menu",
        KeyCombo::WinL => "Sends Win+L: locks the remote desktop",
        KeyCombo::Esc => "Sends Esc",
    }
}
