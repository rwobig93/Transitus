//! Text for the session editor, the profile editors and their built-in profiles.

use std::fmt::Display;

use transitus_core::model::{
    CredentialRef, DataBits, FlowControl, InlineCompression, Parity, ProfileProtocol, SocksVersion,
    SshAuthMethod, StopBits,
};
use transitus_core::settings::WindowMode;
use transitus_core::storage::LoadError;
use transitus_ssh::algorithms::{AlgorithmKind, IssueKind};
use transitus_term::highlight::{MAX_PATTERN_BYTES, MAX_RULES};

use crate::dialogs::profile_editors::ProfileType;
use crate::dialogs::profile_editors::color::Slot as ColorSlot;
use crate::dialogs::profile_editors::color_import::{Format as ImportFormat, ImportError};
use crate::dialogs::profile_editors::defaults::DefaultsError;
use crate::dialogs::profile_editors::highlight::{CostWarning, StyleFlag};
use crate::dialogs::profile_editors::keepalive::{
    PayloadKind as KeepalivePayload, Problem as KeepaliveProblem,
};
use crate::dialogs::profile_editors::key_mapping::ActionKind as KeyMappingAction;
use crate::dialogs::profile_editors::kind::DeleteError;
use crate::dialogs::profile_editors::protocol::RiskUnit;
use crate::dialogs::profile_editors::shell::{MAX_NAME_CHARS, Notice, Problem};
use crate::dialogs::session_editor::{
    EditorError, ErrorKind, ForwardKind, ForwardProblem, JumpKind, KnockMode, KnockProblem,
    ProtocolKind,
};

use super::chrome::APP_NAME;
use super::remote::{RDP_GATEWAY_WITH_HOP, editor_rdp_drive_access};
use super::scripts::{
    NOTE_FONT_SIZE_INVALID, NOTE_LETTER_SPACING_INVALID, NOTE_LINE_HEIGHT_INVALID,
};
use super::session_tree::{count_noun, name_error, tag_error};
use super::terminal::protocol_kind_label;

// Session editor: protocol tabs inherit
pub const EDITOR_INHERIT_NONE: &str = "None";
pub const EDITOR_INHERIT_FOLLOW_SCREEN: &str = "Follow the screen";
pub const EDITOR_INHERIT_SET_ABOVE: &str = "Set the row above first to change this";

/// An inherited shared folder as the caption of the shared folder row reads it.
pub fn editor_inherited_share(path: &str, read_only: bool) -> String {
    format!("{path} ({})", editor_rdp_drive_access(read_only))
}

// Session editor: FTP tab
pub const EDITOR_LABEL_FTP_SECURITY: &str = "Encryption";
pub const EDITOR_LABEL_FTP_USERNAME: &str = "Username";
pub const EDITOR_LABEL_SSH_USERNAME: &str = "Username";
pub const EDITOR_PLACEHOLDER_SSH_USERNAME: &str = "From the credential, else asked";
pub const EDITOR_PLACEHOLDER_FTP_USERNAME: &str = "From the credential";
pub const EDITOR_FTP_PASSIVE: &str = "Passive mode";
pub const EDITOR_FTP_PASSIVE_NOTE: &str =
    "Transitus opens the data connections, which works through NAT and most firewalls";
pub const EDITOR_FTP_PLAIN_WARNING: &str = "Plain FTP is not encrypted: the password and the files \
    can be read on the network";

pub const fn ftp_security_label(security: transitus_core::model::FtpSecurity) -> &'static str {
    use transitus_core::model::FtpSecurity;
    match security {
        FtpSecurity::ExplicitTls => "FTPS, explicit TLS (AUTH TLS)",
        FtpSecurity::ImplicitTls => "FTPS, implicit TLS",
        FtpSecurity::Plain => "None (plain FTP)",
    }
}

pub const fn ssh_auth_label(method: &SshAuthMethod) -> &'static str {
    match method {
        SshAuthMethod::Password => "Password",
        SshAuthMethod::PublicKey => "Public key",
        SshAuthMethod::Agent => "SSH agent",
        SshAuthMethod::KeyboardInteractive => "Keyboard interactive",
    }
}

pub const fn data_bits_label(bits: DataBits) -> &'static str {
    match bits {
        DataBits::Five => "5",
        DataBits::Six => "6",
        DataBits::Seven => "7",
        DataBits::Eight => "8",
    }
}

pub const fn parity_label(parity: Parity) -> &'static str {
    match parity {
        Parity::None => "None",
        Parity::Odd => "Odd",
        Parity::Even => "Even",
    }
}

pub const fn stop_bits_label(bits: StopBits) -> &'static str {
    match bits {
        StopBits::One => "1",
        StopBits::Two => "2",
    }
}

pub const fn flow_control_label(flow: FlowControl) -> &'static str {
    match flow {
        FlowControl::None => "None",
        FlowControl::Software => "Software (XON/XOFF)",
        FlowControl::Hardware => "Hardware (RTS/CTS)",
    }
}

/// The first characters of a credential id, shown for an entry without a label and while the
/// vault is locked (its labels are encrypted).
fn short_credential_id(id: CredentialRef) -> String {
    id.0.simple().to_string().chars().take(8).collect()
}

pub fn credential_label(id: CredentialRef) -> String {
    format!("Credential {}", short_credential_id(id))
}

pub fn credential_unavailable_label(id: CredentialRef) -> String {
    format!(
        "Credential {} (not in the vault, kept)",
        short_credential_id(id)
    )
}

pub fn session_option_label(name: &str, host: &str) -> String {
    format!("{name} ({host})")
}

pub const fn form_error(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Name(error) => name_error(error),
        ErrorKind::Tags(error) => tag_error(error),
        ErrorKind::FolderMissing => "That folder no longer exists",
        ErrorKind::AccentInvalid => "Enter the color as #rrggbb or #rgb",
        ErrorKind::NameTaken => "Another session in that folder already has this name",
        ErrorKind::HostEmpty => "Enter a host",
        ErrorKind::HostInvalid => "That is not a valid host name or address",
        ErrorKind::PortInvalid => "The port must be a number from 1 to 65535",
        ErrorKind::JumpSelf => "A session cannot jump through itself",
        ErrorKind::JumpMissing => "The jump host no longer exists",
        ErrorKind::ProxyHostEmpty => "Enter the proxy host",
        ErrorKind::ProxyHostInvalid => "That is not a valid proxy host name or address",
        ErrorKind::ProxyPortInvalid => "The proxy port must be a number from 1 to 65535",
        ErrorKind::ProxyUserInvalid => {
            "The proxy user name is at most 255 bytes and has no control characters"
        }
        ErrorKind::ProxyCredentialWithSocks4 => {
            "SOCKS 4 and 4a send a user name but no password; choose no credential or SOCKS 5"
        }
        ErrorKind::TerminalTypeInvalid => "Use 1 to 40 letters, digits or symbols, without spaces",
        ErrorKind::DeviceInvalid => "Enter the serial device",
        ErrorKind::BaudRateInvalid => "The baud rate must be a positive number",
        ErrorKind::ScrollbackInvalid => "Enter a number from 0 to 100,000",
        ErrorKind::ScrollbackAboveCap => "That is more lines than your administrator allows",
        ErrorKind::FontSizeInvalid => NOTE_FONT_SIZE_INVALID,
        ErrorKind::LineHeightInvalid => NOTE_LINE_HEIGHT_INVALID,
        ErrorKind::LetterSpacingInvalid => NOTE_LETTER_SPACING_INVALID,
        ErrorKind::RdpScaleInvalid => {
            "The desktop scale is a whole percentage from 100 to 500, or empty"
        }
        ErrorKind::ConnectTimeoutInvalid => {
            "The connect timeout is a whole number of seconds from 1 to 300"
        }
        ErrorKind::ConnectAttemptsInvalid => "Connect attempts are a whole number from 1 to 20",
        ErrorKind::RdpGatewayHostEmpty => "Enter the gateway host",
        ErrorKind::RdpGatewayHostInvalid => "That is not a valid gateway host name or address",
        ErrorKind::RdpGatewayPortInvalid => "The gateway port must be a number from 1 to 65535",
        ErrorKind::RdpGatewayCredentialMissing => {
            "Choose the vault entry that signs in to the gateway"
        }
        ErrorKind::RdpGatewayWithJump => RDP_GATEWAY_WITH_HOP,
        ErrorKind::RdpGatewayRpchSmartCard => RDP_GATEWAY_RPCH_SMART_CARD,
        ErrorKind::RdpDrive(problem) => problem.message(),
        ErrorKind::RdpMonitors(error) => {
            use transitus_core::model::RdpMonitorChoiceError as Error;
            match error {
                Error::TooManyMonitors => "At most 32 monitors can be left out",
                Error::NameTooLong => "A monitor name is longer than 128 characters",
                Error::NameControl => "A monitor name contains a control character",
            }
        }
        ErrorKind::Forward(error) => forward_problem(error.problem),
        ErrorKind::X11ScreenInvalid => EDITOR_X11_SCREEN_INVALID,
        ErrorKind::Knock(problem) => knock_problem(problem),
        ErrorKind::Algorithms(kind) => algorithm_list_error(kind),
        ErrorKind::TabTitleTemplate(problem) => tab_title_problem(problem),
        ErrorKind::SshUsernameInvalid | ErrorKind::FtpUsernameInvalid => {
            "The username is at most 255 bytes and has no control characters"
        }
        ErrorKind::SmartCardKeyId(error) => smartcard_key_id_error(error),
    }
}

pub fn editor_error(error: &EditorError) -> String {
    match error {
        EditorError::Gone => "The session no longer exists".to_owned(),
        EditorError::ProtocolChanged => {
            "The session's protocol was changed elsewhere; close this dialog and open it again"
                .to_owned()
        }
        EditorError::Invalid(found) => match found.kind {
            ErrorKind::Forward(error) => forward_row_error(error.row, error.problem),
            ErrorKind::Knock(problem) => knock_row_error(problem),
            kind => form_error(kind).to_owned(),
        },
        EditorError::Loop(found) => editor_connect_loop(found),
        EditorError::Locked(field) => editor_locked_change(*field),
        EditorError::Failed(reason) => format!("The session store reported an error: {reason}"),
    }
}

// Session editor: bulk properties
/// Shown in a field the bulk edit leaves as each session has it.
pub const BULK_UNCHANGED: &str = "<unchanged>";

pub fn bulk_title(count: usize) -> String {
    format!("Properties of {}", count_noun(count, "session"))
}

/// The notice of a bulk edit that came from selected folders.
pub fn bulk_scope(sessions: usize, folders: usize) -> String {
    format!(
        "{} from {}",
        count_noun(sessions, "session"),
        count_noun(folders, "folder")
    )
}

pub const BULK_INTRO: &str = "Only the fields you change are saved, in every selected session. A field left as <unchanged> keeps each session's own value.";
pub const BULK_PROTOCOL_NOTE: &str =
    "Protocol options appear when all selected sessions use the same protocol";
/// Starts a field that is edited as a whole (the port forwards, the display choice): it turns
/// the field from `<unchanged>` into a value to type.
pub const BULK_CHANGE: &str = "Change";
/// Puts a changed field back to `<unchanged>`.
pub const BULK_RESET: &str = "Leave unchanged";
pub const BULK_NOT_SAVED: &str = "These sessions were not saved:";

/// The settings a bulk edit is about to change.
pub fn bulk_summary(sessions: usize, settings: &[String]) -> String {
    format!(
        "Changes in {}: {}",
        count_noun(sessions, "session"),
        settings.join(", ")
    )
}

pub fn bulk_setting_reset(label: &str) -> String {
    format!("{label} (reset to inherited)")
}

pub fn bulk_setting_added(label: &str) -> String {
    format!("{label} (add)")
}

pub fn bulk_setting_removed(label: &str) -> String {
    format!("{label} (remove)")
}

/// The most session names a problem line lists.
const BULK_PROBLEM_NAMES: usize = 3;

/// One problem that blocks a bulk save, with the sessions it applies to.
pub fn bulk_problem_line(label: Option<&str>, problem: &str, sessions: &[String]) -> String {
    let mut names = sessions[..sessions.len().min(BULK_PROBLEM_NAMES)].join(", ");
    if sessions.len() > BULK_PROBLEM_NAMES {
        names = format!("{names} and {} more", sessions.len() - BULK_PROBLEM_NAMES);
    }
    match label {
        Some(label) => format!("{label}: {problem} - {names}"),
        None => format!("{problem} - {names}"),
    }
}

/// One session the bulk save could not write, and why.
pub fn bulk_failed_line(name: &str, error: &EditorError) -> String {
    format!("{name}: {}", editor_error(error))
}

/// Shown when a selected session was deleted while the window was open.
pub fn bulk_session_gone(name: &str) -> String {
    format!("\"{name}\" was deleted and left the selection")
}

/// Shown when sessions deleted while the bulk window loaded left the selection.
pub fn bulk_sessions_gone(count: usize) -> String {
    let verb = if count == 1 { "was" } else { "were" };
    format!(
        "{} {verb} deleted and left the selection",
        count_noun(count, "session")
    )
}

/// What a bulk save did; `failed` is the number not saved and the first reason. Each session is
/// written on its own, so the ones saved keep the change when another fails.
pub fn bulk_result(
    saved: usize,
    unchanged: usize,
    failed: Option<(usize, &EditorError)>,
) -> String {
    let mut parts = vec![format!("Saved {}", count_noun(saved, "session"))];
    if unchanged > 0 {
        parts.push(format!(
            "{} already had these values",
            count_noun(unchanged, "session")
        ));
    }
    if let Some((count, first)) = failed {
        parts.push(format!(
            "{} not saved: {}. The sessions saved keep the change",
            count_noun(count, "session"),
            editor_error(first)
        ));
    }
    parts.join(". ")
}

// Session editor: bulk editor inherit
/// Shown in place of the control of a bulk row that removes its value from every session, so each
/// one inherits it again.
pub const BULK_INHERITED: &str = "<reset to inherited>";
/// The remote action bar row of the RDP and VNC tabs.
pub const EDITOR_LABEL_REMOTE_ACTION_BAR: &str = "Remote action bar";
/// The edge of the display the remote action bar of an RDP session sits on.
pub const EDITOR_RDP_ACTION_BAR_POSITION: &str = "Remote action bar position";

pub fn rdp_bar_position_label(position: transitus_core::model::RdpBarPosition) -> &'static str {
    use transitus_core::model::RdpBarPosition as P;
    match position {
        P::Left => "Left",
        P::Top => "Top",
        P::Right => "Right",
        P::Bottom => "Bottom",
    }
}

// RD Gateway rows of the RDP tab

pub const EDITOR_RDP_GATEWAY: &str = "Gateway";
pub const EDITOR_RDP_GATEWAY_HOST: &str = "Gateway host";
pub const EDITOR_RDP_GATEWAY_PORT: &str = "Gateway port";
pub const EDITOR_RDP_GATEWAY_PORT_PLACEHOLDER: &str = "443";
pub const EDITOR_RDP_GATEWAY_SIGN_IN: &str = "Gateway sign-in";
pub const EDITOR_RDP_GATEWAY_VAULT: &str = "Gateway credential";

pub const EDITOR_RDP_GATEWAY_NONE: &str = "None";
pub const EDITOR_RDP_GATEWAY_CUSTOM: &str = "Custom";
pub const EDITOR_RDP_GATEWAY_SAME: &str = "Same as the session";
pub const EDITOR_RDP_GATEWAY_ASK: &str = "Ask at connect";
pub const EDITOR_RDP_GATEWAY_VAULT_ENTRY: &str = "Vault entry";
pub const EDITOR_RDP_GATEWAY_USAGE: &str = "Use the gateway";
pub const EDITOR_RDP_GATEWAY_USAGE_ALWAYS: &str = "Always";
pub const EDITOR_RDP_GATEWAY_USAGE_WHEN_DIRECT_FAILS: &str = "Only when a direct connection fails";
pub const EDITOR_RDP_GATEWAY_USAGE_BYPASS_LOCAL: &str = "Not for local addresses";
pub const EDITOR_RDP_GATEWAY_TRANSPORT: &str = "Gateway transport";
pub const EDITOR_RDP_GATEWAY_TRANSPORT_HTTP: &str = "HTTP";
pub const EDITOR_RDP_GATEWAY_TRANSPORT_RPC: &str = "RPC over HTTP (experimental, legacy gateways)";

/// A session that signs in with its smart card and lets "Same as the session" sign in to an RPC
/// over HTTP gateway: the editor and the connect say the same.
pub const RDP_GATEWAY_RPCH_SMART_CARD: &str = "RPC over HTTP cannot sign in to the RD Gateway \
     with a smart card: set the gateway sign-in to Ask at connect or a vault entry, or use the \
     HTTP transport";

/// The refusal of a session without an RD Gateway when the policy requires one.
pub const RDP_GATEWAY_REQUIRED: &str = "This session has no RD Gateway, but the administrator policy requires RDP sessions to connect through one";

/// What a gateway reads as in a caption: none, or `host:port`.
pub fn rdp_gateway_words(choice: &transitus_core::model::RdpGatewayChoice) -> String {
    match choice.via() {
        Some(gateway) => format!("{}:{}", gateway.host, gateway.dial_port()),
        None => EDITOR_RDP_GATEWAY_NONE.to_owned(),
    }
}

/// The locked feature a session's save would change, which the administrator policy forbids.
pub fn editor_locked_change(field: transitus_core::settings::LockedSessionField) -> String {
    use transitus_core::settings::LockedSessionField as Locked;
    let name = match field {
        Locked::Proxy => "the jump host or proxy",
        Locked::RdpClipboard => "RDP clipboard sharing",
        Locked::RdpDrive => "RDP drive redirection",
        Locked::RdpSmartCard => "RDP smart card redirection",
        Locked::RdpSmartCardSignIn => "RDP smart card sign-in without NLA",
        Locked::RdpWebAuthn => "RDP WebAuthn redirection",
        Locked::RdpWebAuthnPrompt => "RDP WebAuthn request prompt",
        Locked::RdpAudioOutput => "RDP audio output",
        Locked::RdpH264 => "RDP H.264 graphics",
        Locked::RdpGatewayHost => "RDP RD Gateway host",
        Locked::RdpTlsOnly => "RDP without NLA",
        Locked::SshPortForwarding => "SSH port forwarding",
        Locked::SshNonLoopbackBinds => "SSH forwards beyond loopback",
        Locked::SshAgentForwarding => "SSH agent forwarding",
        Locked::SshX11Forwarding => "SSH X11 forwarding",
        Locked::SshPortKnocking => "SSH port knocking",
    };
    format!("The change would alter {name}, which the administrator policy locks")
}

// Session editor: jump host filter
pub const EDITOR_JUMP_FILTER_PLACEHOLDER: &str = "Filter by name or host";

pub fn editor_jump_more(hidden: usize) -> String {
    format!("{hidden} more, refine the filter")
}

// Session editor: proxy hop
pub const EDITOR_LABEL_JUMP_SESSION: &str = "Session";
pub const EDITOR_LABEL_PROXY_HOST: &str = "Proxy host";
pub const EDITOR_LABEL_PROXY_PORT: &str = "Proxy port";
pub const EDITOR_LABEL_PROXY_USER: &str = "Proxy user name";
pub const EDITOR_LABEL_PROXY_CREDENTIAL: &str = "Proxy credential";
pub const EDITOR_LABEL_SOCKS_VERSION: &str = "SOCKS version";
pub const EDITOR_PLACEHOLDER_PROXY_USER: &str = "Optional";

pub const fn jump_kind_label(kind: JumpKind) -> &'static str {
    match kind {
        JumpKind::Direct => "Nothing (connect directly)",
        JumpKind::Session => "Another session",
        JumpKind::Http => "HTTP proxy",
        JumpKind::Socks => "SOCKS proxy",
    }
}

pub const fn socks_version_label(version: SocksVersion) -> &'static str {
    match version {
        SocksVersion::V5 => "SOCKS 5",
        SocksVersion::V4a => "SOCKS 4a",
        SocksVersion::V4 => "SOCKS 4",
    }
}

/// The one-line form of a locked "connect through" choice.
pub fn editor_jump_summary(kind: JumpKind, detail: &str) -> String {
    if detail.is_empty() {
        jump_kind_label(kind).to_owned()
    } else {
        format!("{}: {detail}", jump_kind_label(kind))
    }
}

// Session editor: forwarding
pub const EDITOR_LABEL_FORWARDS: &str = "Port forwards";
pub const EDITOR_LABEL_X11: &str = "X11 forwarding";
pub const EDITOR_LABEL_X11_SCREEN: &str = "X11 screen";
pub const EDITOR_LABEL_X11_DISPLAY: &str = "X server";
pub const EDITOR_FORWARD_ADD: &str = "Add forward";
pub const EDITOR_FORWARD_REMOVE: &str = "Remove";
pub const EDITOR_FORWARD_NONE: &str = "No port forwards";
pub const EDITOR_FORWARD_LISTEN_LOCAL: &str = "Listen on this machine";
pub const EDITOR_FORWARD_LISTEN_REMOTE: &str = "Listen on the server";
pub const EDITOR_FORWARD_TARGET_LOCAL: &str = "Connect from the server to";
pub const EDITOR_FORWARD_TARGET_REMOTE: &str = "Connect from this machine to";
pub const EDITOR_FORWARD_ADDRESS_PLACEHOLDER: &str = "Address";
pub const EDITOR_FORWARD_LISTEN_PORT_PLACEHOLDER: &str = "Port (empty for any)";
pub const EDITOR_FORWARD_HOST_PLACEHOLDER: &str = "Host";
pub const EDITOR_FORWARD_TARGET_PORT_PLACEHOLDER: &str = "Port";
pub const EDITOR_FORWARD_ALLOW_OTHERS: &str = "Allow connections from other machines";
pub const EDITOR_FORWARD_EXPOSED: &str =
    "Exposed to the network: other machines can use this forward";
pub const EDITOR_FORWARD_SOCKS_AUTH: &str = "Require a SOCKS user name and password";
pub const EDITOR_FORWARD_SOCKS_CREDENTIAL: &str = "SOCKS login credential";
pub const EDITOR_FORWARD_SOCKS_CREDENTIAL_NOTE: &str = "A vault password entry with a user name; the forward does not start without one, and the vault must be unlocked when it starts";
pub const EDITOR_AGENT_FORWARDING_CHECK: &str = "Forward the SSH agent";
pub const EDITOR_AGENT_FORWARDING_NOTE: &str = "The server can use your agent's keys for as long as the connection is open; turn this on only for hosts you trust";
pub const EDITOR_X11_SCREEN_PLACEHOLDER: &str = "0";
pub const EDITOR_X11_DISPLAY_PLACEHOLDER: &str = "Detected automatically";
pub const EDITOR_X11_DISPLAY_HINT: &str =
    "Required for a Windows X server such as VcXsrv, in host:display form, for example localhost:0";
/// The warning for trusted X11 forwarding, the same text the connection shows.
pub const EDITOR_X11_TRUSTED_WARNING: &str = transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING;
pub const EDITOR_X11_SCREEN_INVALID: &str = "The screen is a whole number, 0 or more";

pub fn editor_forward_limit(max: usize) -> String {
    format!("A session can have at most {max} forwards")
}

pub fn editor_forward_summary(count: usize) -> String {
    match count {
        0 => EDITOR_FORWARD_NONE.to_owned(),
        1 => "1 port forward".to_owned(),
        n => format!("{n} port forwards"),
    }
}

pub const fn forward_kind_label(kind: ForwardKind) -> &'static str {
    match kind {
        ForwardKind::Local => "Local (-L)",
        ForwardKind::Remote => "Remote (-R)",
        ForwardKind::Dynamic => "Dynamic SOCKS (-D)",
    }
}

pub const fn x11_mode_label(mode: transitus_core::model::X11Mode) -> &'static str {
    use transitus_core::model::X11Mode;
    match mode {
        X11Mode::Off => "Off",
        X11Mode::Untrusted => "Untrusted",
        X11Mode::Trusted => "Trusted",
    }
}

/// A forward's problem with the one-based number of its row.
pub fn forward_row_error(row: usize, problem: ForwardProblem) -> String {
    format!("Forward {}: {}", row + 1, forward_problem(problem))
}

pub const fn forward_problem(problem: ForwardProblem) -> &'static str {
    match problem {
        ForwardProblem::BindAddress => "The listen address must be an IP address",
        ForwardProblem::BindPort => "The listen port is a number from 0 to 65535, empty for any",
        ForwardProblem::TargetHost => "Enter the host to connect to, without spaces",
        ForwardProblem::TargetPort => "The target port is a number from 1 to 65535",
        ForwardProblem::NeedsAllow => {
            "Reachable from other machines: allow that below, or use a loopback address"
        }
        ForwardProblem::Duplicate => "Another forward already listens on this address and port",
        ForwardProblem::NonLoopbackForbidden => {
            "Your administrator does not allow forwards that listen beyond loopback: use a loopback address"
        }
    }
}

pub const EDITOR_FORWARD_BINDS_LOCKED: &str =
    "Locked by your administrator: forwards may only listen on a loopback address";

// SSH tab port knocking
pub const EDITOR_LABEL_KNOCK: &str = "Knock sequence";
pub const EDITOR_KNOCK_ADD: &str = "Add step";
pub const EDITOR_KNOCK_REMOVE: &str = "Remove";
pub const EDITOR_KNOCK_UP: &str = "Move up";
pub const EDITOR_KNOCK_DOWN: &str = "Move down";
pub const EDITOR_KNOCK_PORT_PLACEHOLDER: &str = "Port (1 to 65535)";
pub const EDITOR_KNOCK_DELAY_PLACEHOLDER: &str = "Pause after, in ms";
pub const EDITOR_KNOCK_NONE: &str = "No knock is sent";
pub const EDITOR_KNOCK_OFF_NOTE: &str = "No knock is sent, whatever the protocol profile sets";
pub const EDITOR_KNOCK_NOT_SENT_VIA_HOP: &str = "This session connects through a jump host or proxy, so the sequence is not sent to the server; only a jump host that is dialled directly is knocked, with its own sequence";

pub const fn knock_mode_label(mode: KnockMode) -> &'static str {
    match mode {
        KnockMode::Inherit => "Inherit",
        KnockMode::NoKnock => "No knock",
        KnockMode::Custom => "Custom sequence",
    }
}

pub const fn knock_protocol_label(protocol: transitus_core::model::KnockProtocol) -> &'static str {
    match protocol {
        transitus_core::model::KnockProtocol::Tcp => "TCP",
        transitus_core::model::KnockProtocol::Udp => "UDP",
    }
}

pub fn editor_knock_limit(max: usize) -> String {
    format!("A sequence has at most {max} steps")
}

/// How many steps a sequence has, for the caption of an inherited one.
pub fn knock_summary(steps: usize) -> String {
    match steps {
        0 => "No knock".to_owned(),
        1 => "1 step".to_owned(),
        n => format!("{n} steps"),
    }
}

pub fn knock_step_title(number: usize) -> String {
    format!("Step {number}")
}

/// One inherited step on a line: its number, how it is sent and the pause after it.
pub fn knock_step_line(number: usize, step: &transitus_core::model::KnockStep) -> String {
    format!(
        "{number}. {} {}, then wait {} ms",
        knock_protocol_label(step.protocol),
        step.port,
        step.delay_ms
    )
}

/// What is wrong with a sequence, without the step number a row shows it under.
pub const fn knock_problem(problem: KnockProblem) -> &'static str {
    use transitus_core::model::KnockError;
    match problem {
        KnockProblem::NoSteps => "Add a step, or choose No knock",
        KnockProblem::Port { .. } => "The port is a number from 1 to 65535",
        KnockProblem::Delay { .. } => "The pause is a whole number of milliseconds",
        KnockProblem::Sequence(KnockError::ZeroPort { .. }) => {
            "The port is a number from 1 to 65535"
        }
        KnockProblem::Sequence(KnockError::StepDelay { .. }) => "The pause is at most 10,000 ms",
        KnockProblem::Sequence(KnockError::TotalDelay { .. }) => {
            "The pauses add up to at most 60,000 ms"
        }
        KnockProblem::Sequence(KnockError::TooManySteps { .. }) => {
            "A sequence has at most 16 steps"
        }
    }
}

/// A sequence problem with the one-based number of its step, for the save.
pub fn knock_row_error(problem: KnockProblem) -> String {
    match problem.step() {
        Some(step) => format!("Port knock step {step}: {}", knock_problem(problem)),
        None => format!("Port knock: {}", knock_problem(problem)),
    }
}

// Session editor: connection rows inherit
pub const EDITOR_LABEL_CLEARTEXT_CREDENTIAL: &str =
    "Allow sending this credential over an unencrypted connection";
pub const EDITOR_CLEARTEXT_FTP_TLS_NOTE: &str =
    "Applies only while the connection uses plain FTP; this session is encrypted";
pub const EDITOR_CLEARTEXT_TITLE: &str = "Send the credential unencrypted?";
pub const EDITOR_CLEARTEXT_PROMPT: &str = "The credential can be read by anyone on the network path between this computer and the server. Send it unencrypted anyway?";
/// The same question in a protocol profile, whose opt-in is not for one server.
pub const PROFILE_CLEARTEXT_PROMPT: &str = "The credential can be read by anyone on the network path between this computer and the servers of the sessions that inherit this profile. While this is the default profile, a script that may save sessions can also send the profile's credential unencrypted to a server the script picks. Allow it anyway?";
pub const EDITOR_CLEARTEXT_ALLOW: &str = "Send unencrypted";
pub const EDITOR_PROTOCOL_SWITCH_TITLE: &str = "Change the protocol?";
pub const EDITOR_PROTOCOL_SWITCH_CONFIRM: &str = "Change protocol";

/// What changing a saved session to `kind` resets; `drops_credential` adds that its credential goes.
pub fn editor_protocol_switch_prompt(kind: ProtocolKind, drops_credential: bool) -> String {
    let label = protocol_kind_label(kind);
    let credential = if drops_credential {
        format!(" The credential is cleared, because {label} sessions have none.")
    } else {
        String::new()
    };
    format!(
        "The port, protocol profile, jump host or proxy, protocol settings and terminal settings go back to what a new {label} session starts with. The name, host, color, folder, tags and notes are kept.{credential} Nothing changes until you save, and open tabs of this session keep running as they are."
    )
}
pub const EDITOR_FORWARDS_OVERRIDE: &str = "Override";
pub const EDITOR_FORWARDS_OVERRIDDEN: &str = "overridden";
pub const EDITOR_FORWARDS_OVERRIDDEN_NONE: &str = "overridden - no forwards";
pub const EDITOR_ALGORITHMS_CUSTOM_SET: &str = "Custom set";
pub const EDITOR_ALGORITHMS_PROFILE: &str = "An algorithm profile";
/// An unset algorithm unit applies the built-in Modern profile.
pub const EDITOR_ALGORITHMS_BUILTIN: &str = "Built-in (Modern)";

/// The state of a forward list the session does not set: how many forwards it inherits.
pub fn editor_forwards_inherited(count: usize) -> String {
    format!("inherited ({count})")
}

/// One inherited forward on one line, as `ssh -L/-R/-D` would read it.
pub fn editor_forward_line(spec: &transitus_core::model::PortForwardSpec) -> String {
    use transitus_core::model::PortForwardSpec;
    let listen = |addr: &str, port: u16| {
        if addr.contains(':') {
            format!("[{addr}]:{port}")
        } else {
            format!("{addr}:{port}")
        }
    };
    match spec {
        PortForwardSpec::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
            ..
        } => format!(
            "{} {} -> {remote_host}:{remote_port}",
            forward_kind_label(ForwardKind::Local),
            listen(bind_addr, *bind_port)
        ),
        PortForwardSpec::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
            ..
        } => format!(
            "{} {} -> {local_host}:{local_port}",
            forward_kind_label(ForwardKind::Remote),
            listen(remote_bind_addr, *remote_bind_port)
        ),
        PortForwardSpec::Dynamic {
            bind_addr,
            bind_port,
            ..
        } => format!(
            "{} {}",
            forward_kind_label(ForwardKind::Dynamic),
            listen(bind_addr, *bind_port)
        ),
    }
}

/// What an inherited algorithm unit is: an inline set, a profile, or the built-in Modern set.
pub const fn editor_algorithms_value(
    choice: Option<&transitus_core::model::AlgorithmChoice>,
) -> &'static str {
    use transitus_core::model::AlgorithmChoice;
    match choice {
        Some(AlgorithmChoice::Inline(_)) => EDITOR_ALGORITHMS_CUSTOM_SET,
        Some(AlgorithmChoice::Profile(_)) => EDITOR_ALGORITHMS_PROFILE,
        None => EDITOR_ALGORITHMS_BUILTIN,
    }
}

/// Why a save that would make sessions connect through each other was refused, naming the path.
pub fn editor_connect_loop(found: &transitus_core::profiles::ConnectLoop) -> String {
    use transitus_core::profiles::ConnectLoop;
    let path = |steps: &[transitus_core::profiles::protocol::ChainStep]| {
        steps
            .iter()
            .map(|step| step.name.as_str())
            .collect::<Vec<_>>()
            .join(" -> ")
    };
    match found {
        ConnectLoop::Cycle { path: steps, .. } => {
            format!(
                "Saving would make sessions connect through each other: {}",
                path(steps)
            )
        }
        ConnectLoop::TooManyHops { path: steps, limit } => format!(
            "Saving would make a chain of more than {limit} jump hosts: {}",
            path(steps)
        ),
    }
}

/// The fix offered for a session that connects through itself by what it inherits.
pub fn editor_connect_directly(name: &str) -> String {
    format!("Set {name} to connect directly")
}

// Session editor: authentication while a credential is assigned
pub const EDITOR_SSH_AUTH_BY_CREDENTIAL: &str = "Set by the credential";

// Session editor: algorithms, Kerberos delegation and file transfer
pub const EDITOR_SSH_CUSTOM_CHECK: &str = "Protocol algorithm override";
pub const EDITOR_SSH_CUSTOM_NOTE: &str = "The lists start as a copy of the profile that applies to this session. Ticked algorithms are offered in the order shown; turning this off applies the profile again";
pub const EDITOR_SSH_DELEGATION_CHECK: &str = "Delegate Kerberos ticket";
pub const EDITOR_SSH_DELEGATION_NOTE: &str =
    "Lets the server use your Kerberos ticket; enable only for hosts you trust";
pub const EDITOR_LABEL_SSH_SMARTCARD_KEY: &str = "Smart card key (optional)";
pub const EDITOR_SSH_SMARTCARD_ANY: &str = "Any key";
pub const EDITOR_SSH_SMARTCARD_CHOOSE: &str = "Choose key...";
pub const EDITOR_SSH_SMARTCARD_REFRESH: &str = "Refresh keys";
pub const EDITOR_SSH_SMARTCARD_LISTING: &str = "Reading the smart cards...";
pub const EDITOR_SSH_SMARTCARD_EMPTY: &str = "No keys were found on the connected smart cards";
pub const EDITOR_SSH_SMARTCARD_NOTE: &str =
    "Signs in with this key only; with any key, every key on the cards is tried in turn";
pub const EDITOR_SSH_SMARTCARD_TYPED: &str = "Key id (hex) or label";
pub const EDITOR_SSH_SMARTCARD_ID_PLACEHOLDER: &str = "Key id, e.g. 01";
pub const EDITOR_SSH_SMARTCARD_LABEL_PLACEHOLDER: &str = "Key label";
pub const EDITOR_SSH_SMARTCARD_TOKEN_PLACEHOLDER: &str = "Card token (optional)";
pub const EDITOR_SSH_SMARTCARD_TYPED_NOTE: &str = "For a card that shows its keys only after the PIN: type the key id or label, and the card's token label when several cards are connected. The PIN is then asked for while connecting, and exactly one key must match";

/// A smart card key as the picker shows it: the token, the key label, the typed key id and the
/// start of the fingerprint, whichever of them are known.
pub fn editor_ssh_smartcard_key(
    token: Option<&str>,
    label: Option<&str>,
    id: Option<&str>,
    fingerprint: Option<&str>,
) -> String {
    let fingerprint = fingerprint.map(|fingerprint| {
        let start: String = fingerprint.chars().take(15).collect();
        format!("{start}...")
    });
    [
        token.map(str::to_owned),
        label.map(str::to_owned),
        id.map(|id| format!("id {}", id.trim())),
        fingerprint,
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" - ")
}

pub fn editor_ssh_smartcard_missing(key: &str) -> String {
    format!("{key} (not present)")
}

/// A typed key that the PIN-free listing does not show: it is looked up when connecting.
pub fn editor_ssh_smartcard_after_pin(key: &str) -> String {
    format!("{key} (looked up after the PIN)")
}

pub const fn smartcard_key_id_error(
    error: transitus_core::model::SmartCardKeyIdError,
) -> &'static str {
    use transitus_core::model::SmartCardKeyIdError as Error;
    match error {
        Error::Empty => "Enter the key id as hex digits, or clear it",
        Error::NotHex => "The key id may contain only the hex digits 0-9 and A-F",
        Error::OddLength => "The key id needs two hex digits per byte (an even count)",
    }
}

pub const EDITOR_LABEL_SSH_TRANSFER: &str = "File transfer";
pub const EDITOR_SSH_TRANSFER_SCP_NOTE: &str =
    "SCP cannot list folders, so the file browser works with typed paths";

pub const EDITOR_LABEL_TRANSFER_LIMIT: &str = "Transfers at once";
pub const EDITOR_TRANSFER_LIMIT_NOTE: &str =
    "Uploads and downloads share this limit; the rest of the queue waits";

pub fn transfer_limit_label(limit: &transitus_core::model::TransferLimit) -> String {
    limit
        .count()
        .map_or_else(|| "Unlimited".to_owned(), |count| count.to_string())
}

pub const fn transfer_mode_label(mode: transitus_core::model::TransferMode) -> &'static str {
    use transitus_core::model::TransferMode;
    match mode {
        TransferMode::Sftp => "SFTP",
        TransferMode::Scp => "SCP",
        TransferMode::SftpWithScpFallback => "SFTP, SCP when there is no SFTP",
    }
}

pub const fn transfer_mode_note(mode: transitus_core::model::TransferMode) -> &'static str {
    use transitus_core::model::TransferMode;
    match mode {
        TransferMode::Sftp => "Transfers use SFTP; a server without it fails instead of switching",
        TransferMode::Scp => "Transfers use legacy SCP, for devices that have no SFTP",
        TransferMode::SftpWithScpFallback => {
            "Transfers use SFTP, and SCP only when the server refuses the SFTP subsystem"
        }
    }
}

/// The text under the algorithm lists of `kind` that have unusable entries.
pub const fn algorithm_list_error(kind: AlgorithmKind) -> &'static str {
    match kind {
        AlgorithmKind::Kex => "Key exchange: fix the entries marked below",
        AlgorithmKind::HostKey => "Host key: fix the entries marked below",
        AlgorithmKind::Cipher => "Ciphers: fix the entries marked below",
        AlgorithmKind::Mac => "MACs: fix the entries marked below",
        AlgorithmKind::Compression => "Compression: fix the entries marked below",
    }
}

// Session editor: terminal settings
pub const EDITOR_LABEL_COLOR_PROFILE: &str = "Color profile";
pub const EDITOR_LABEL_HIGHLIGHT_PROFILE: &str = "Highlight profile";
pub const EDITOR_LABEL_KEEPALIVE_PROFILE: &str = "Keepalive profile";
pub const EDITOR_LABEL_KEY_MAPPING_PROFILE: &str = "Key mapping";
pub const EDITOR_LABEL_SESSION_LOGGING: &str = "Logging";
pub const EDITOR_LABEL_CURSOR_BLINK: &str = "Cursor blinks";
pub const EDITOR_NOTE_CURSOR_BLINK: &str = "A program in the terminal can still change this";
pub const EDITOR_LABEL_SCROLLBACK: &str = "Scrollback lines";
pub const EDITOR_NOTE_SCROLLBACK: &str = "0 keeps no history. Applies when the tab connects or reconnects. A smaller value removes the oldest history on Reconnect.";
pub const EDITOR_SCROLLBACK_PLACEHOLDER: &str = "Lines of history";

/// The note under the scrollback field while the administrator caps the history.
pub fn editor_scrollback_cap(cap: u32) -> String {
    format!("Limited to {cap} lines by your administrator")
}
pub const EDITOR_LABEL_TEXT_BLINK: &str = "Blinking text";
pub const EDITOR_NOTE_TEXT_BLINK: &str =
    "Text a program marks as blinking. Also off when the system asks for reduced motion";
pub const EDITOR_GROUP_TYPOGRAPHY: &str = "Typography";
pub const EDITOR_LABEL_FONT_FAMILY: &str = "Font";
pub const EDITOR_NOTE_FONT_FAMILY: &str =
    "The monospace font of the terminal. Open terminals follow at once";
pub const EDITOR_LABEL_FONT_SIZE: &str = "Font size";
pub const EDITOR_NOTE_FONT_SIZE: &str = "In pixels, from 6 to 72";
pub const EDITOR_LABEL_LINE_HEIGHT: &str = "Line height";
pub const EDITOR_NOTE_LINE_HEIGHT: &str =
    "A multiple of the font's natural line height, from 0.8 to 2";
pub const EDITOR_LABEL_LETTER_SPACING: &str = "Letter spacing";
pub const EDITOR_NOTE_LETTER_SPACING: &str = "Extra pixels after each character, from -2 to 8";
pub const EDITOR_LABEL_BOLD_IS_BRIGHT: &str = "Bold uses bright colors";
pub const EDITOR_NOTE_BOLD_IS_BRIGHT: &str =
    "Bold text in one of the eight normal ANSI colors is drawn in the matching bright color";
pub const EDITOR_LABEL_BOLD_WEIGHT: &str = "Bold weight";
pub const EDITOR_NOTE_BOLD_WEIGHT: &str =
    "Bold text uses the bold face of the font. Off draws it in the regular weight";
pub const EDITOR_LABEL_SCRIPTS_READ: &str = "Scripts may read this tab";
pub const EDITOR_NOTE_SCRIPTS_READ: &str = "While off, scripts, the command line and the automation API cannot read this session's screen or command output. Sending input and your own panels still work";

pub const fn session_logging_label(logging: transitus_core::model::SessionLogging) -> &'static str {
    use transitus_core::model::SessionLogging;
    match logging {
        SessionLogging::Inherit => "Inherited",
        SessionLogging::Off => "Off for this session",
        SessionLogging::On => "On for this session",
    }
}

// Session editor: inherited values
pub const EDITOR_NO_PROFILE: &str = "No profile";
pub const EDITOR_RESET_INHERITED: &str = "Reset to inherited";
pub const EDITOR_LABEL_PROTOCOL_PROFILE: &str = "Protocol profile";
pub const EDITOR_PROTOCOL_PROFILE_DEFAULT: &str = "Default";
pub const EDITOR_PROTOCOL_PROFILE_MISSING: &str =
    "The protocol profile was not found, using the default";
pub const EDITOR_LABEL_COPY_ON_SELECT: &str = "Copy on select";
pub const EDITOR_LABEL_CONFIRM_MULTILINE_PASTE: &str = "Confirm multiline paste";
pub const EDITOR_LABEL_ALTERNATE_SCROLL: &str = "Wheel as arrows";
pub const EDITOR_LABEL_WORD_DELIMITERS: &str = "Word delimiters";
pub const EDITOR_NOTE_WORD_DELIMITERS: &str = "Characters that end a word on double-click, besides whitespace. Blank inherits the profile or built-in default";
pub const EDITOR_WORD_DELIMITERS_PLACEHOLDER: &str = "Blank inherits";
pub const EDITOR_SOURCE_BUILTIN: &str = "Built-in";
pub const EDITOR_SOURCE_POLICY: &str = "Administrator policy";
pub const EDITOR_SOURCE_APP_SETTINGS: &str = "Settings";
pub const EDITOR_SOURCE_SESSION: &str = "This session";

/// The first entry of the protocol profile picker, naming the profile that is the default.
pub fn editor_protocol_profile_default_named(name: &str) -> String {
    format!("Default ({name})")
}

/// The source of a value the protocol profile `profile` gives because the session has tag `tag`.
pub fn editor_source_tag_profile(tag: &str, profile: &str) -> String {
    format!("tag {tag}, profile {profile}")
}

/// The source of a credential the session signs in with because it has tag `tag`.
pub fn editor_source_tag(tag: &str) -> String {
    format!("tag {tag}")
}

/// The notice of a session whose tag `tag` several vault credentials carry: `chosen` applies.
pub fn editor_several_tag_credentials(tag: &str, chosen: &str, passed_over: &[String]) -> String {
    format!(
        "Several credentials carry the tag {tag}: {chosen} is used, the first by name, and not {}",
        passed_over.join(", ")
    )
}

/// The note of a session that names no protocol profile while its tag `tag` applies `profile`.
pub fn editor_tag_applies_profile(tag: &str, profile: &str) -> String {
    format!("The tag {tag} applies the profile {profile}")
}

/// The notice of a session whose tag `tag` several protocol profiles carry: `chosen` applies.
pub fn editor_several_tag_profiles(tag: &str, chosen: &str, passed_over: &[String]) -> String {
    format!(
        "Several protocol profiles carry the tag {tag}: {chosen} is used, the first by name, and \
         not {}",
        passed_over.join(", ")
    )
}

/// Where an inherited value comes from: a profile by name, the default profile, or a baseline.
pub fn editor_inherited_source(source: &transitus_core::profiles::protocol::FieldSource) -> String {
    use transitus_core::profiles::protocol::FieldSource;
    match source {
        FieldSource::Session => EDITOR_SOURCE_SESSION.to_owned(),
        FieldSource::Profile { name, .. } => name.clone(),
        FieldSource::TagProfile { name, tag, .. } => editor_source_tag_profile(tag, name),
        FieldSource::TagCredential { tag, .. } => editor_source_tag(tag),
        FieldSource::DefaultProfile { name, .. } => editor_protocol_profile_default_named(name),
        FieldSource::Policy => EDITOR_SOURCE_POLICY.to_owned(),
        FieldSource::AppSettings => EDITOR_SOURCE_APP_SETTINGS.to_owned(),
        FieldSource::BuiltIn => EDITOR_SOURCE_BUILTIN.to_owned(),
    }
}

/// A tab label with the number of fields of the tab that match the search.
pub fn editor_tab_with_matches(label: &str, matches: usize) -> String {
    format!("{label} ({matches})")
}

pub fn editor_tab_with_errors(label: &str, errors: usize) -> String {
    format!("{label} ({})", count_noun(errors, "error"))
}

/// The line under a row whose value is not set here.
pub fn editor_inherited_caption(
    value: &str,
    source: &transitus_core::profiles::protocol::FieldSource,
) -> String {
    format!(
        "Inherited: {value} (from {})",
        editor_inherited_source(source)
    )
}

pub const fn editor_on_off(on: bool) -> &'static str {
    if on { "On" } else { "Off" }
}

/// A tab text choice as the caption of an inherited one names it: the mode, and the template
/// when that is the mode.
pub fn editor_tab_title_value(mode: transitus_core::model::TabTitleMode, template: &str) -> String {
    let label = tab_title_mode_label(mode);
    if mode == transitus_core::model::TabTitleMode::Template && !template.is_empty() {
        format!("{label} ({template})")
    } else {
        label.to_owned()
    }
}

// Tab title options
pub const EDITOR_GROUP_TAB_TITLE: &str = "Tab text";
pub const EDITOR_LABEL_TAB_TITLE: &str = "Show in tab";
pub const EDITOR_LABEL_TAB_TITLE_TEMPLATE: &str = "Template";
pub const TAB_TITLE_TEMPLATE_PLACEHOLDER: &str = "{user}@{host}:{port}";
pub const TAB_TITLE_TEMPLATE_HELP: &str = "Placeholders: {session} {host} {port} {user} {protocol} {folder} {title}. Write {{ or }} for a literal brace. An empty value is shown empty.";

pub const fn tab_title_mode_label(mode: transitus_core::model::TabTitleMode) -> &'static str {
    use transitus_core::model::TabTitleMode;
    match mode {
        TabTitleMode::Inherit => "Inherited",
        TabTitleMode::Name => "Session name",
        TabTitleMode::NameAndHost => "Name + host title",
        TabTitleMode::Host => "Host title",
        TabTitleMode::Template => "Template",
    }
}

pub const fn tab_title_problem(
    problem: transitus_core::tab_title::TemplateProblem,
) -> &'static str {
    use transitus_core::tab_title::TemplateProblem;
    match problem {
        TemplateProblem::Empty => "Enter a template",
        TemplateProblem::TooLong => "A template is at most 200 characters",
        TemplateProblem::Unknown => "The template uses a name that is not available in a tab title",
        TemplateProblem::Braces => "A { or } is not paired; write {{ or }} for a literal brace",
    }
}

/// Where and what is wrong in a template.
pub fn tab_title_template_error(error: &transitus_core::tab_title::TemplateError) -> String {
    use transitus_core::tab_title::TemplateError;
    match error {
        TemplateError::Unknown { name, position } => {
            format!("{{{name}}} at position {position} is not available in a tab title")
        }
        TemplateError::Unclosed { position } => {
            format!("The {{ at position {position} is never closed; write {{{{ for a literal brace")
        }
        TemplateError::Stray { position } => {
            format!("The }} at position {position} has no {{; write }}}} for a literal brace")
        }
        TemplateError::Empty | TemplateError::TooLong => {
            tab_title_problem(error.problem()).to_owned()
        }
    }
}

pub const LABEL_WINDOW_MODE: &str = "Window mode";

pub const fn window_mode_label(mode: WindowMode) -> &'static str {
    match mode {
        WindowMode::Central => "Central",
        WindowMode::SessionList => "Session list",
    }
}

/// Asks before switching to Session-list mode closes the main window's tabs.
pub fn window_mode_switch_confirm(tabs: usize) -> String {
    let tab_word = if tabs == 1 { "tab" } else { "tabs" };
    format!(
        "Switching to the session list closes the {tabs} open {tab_word} in the main window. \
         Tabs in other windows stay open."
    )
}

pub const WINDOW_MODE_SWITCH_TITLE: &str = "Switch window mode";
pub const WINDOW_MODE_SWITCH_ACCEPT: &str = "Close tabs and switch";

pub const EXIT_CONFIRM_TITLE: &str = "Close Transitus";
pub const EXIT_CONFIRM_ACCEPT: &str = "Close application";
pub const EXIT_SCRIPTS_TITLE: &str = "Closing Transitus";
pub const EXIT_SCRIPTS_BODY: &str = "Running exit scripts...

Transitus closes when they finish, after 10 seconds at the latest";
pub const EXIT_SCRIPTS_SKIP: &str = "Close now";

fn active_sessions(sessions: usize) -> String {
    match sessions {
        1 => "1 session is still active".to_owned(),
        n => format!("{n} sessions are still active"),
    }
}

pub const CLOSE_LIVE_TITLE: &str = "Close tabs?";
pub const CLOSE_LIVE_ACCEPT: &str = "Close tabs";

/// Asks before one action disconnects `sessions` live sessions.
pub fn close_live_confirm(sessions: usize) -> String {
    format!(
        "{}. Closing these tabs disconnects them.",
        active_sessions(sessions)
    )
}

/// Asks before closing the main window ends `sessions` connected or connecting sessions and
/// loses the changes of `unsaved` editor windows; names the parts that are not zero.
pub fn exit_confirm(sessions: usize, unsaved: usize) -> String {
    let active = active_sessions(sessions);
    let editors = match unsaved {
        1 => "1 properties window has unsaved changes".to_owned(),
        n => format!("{n} properties windows have unsaved changes"),
    };
    let disconnects = if sessions == 1 { "it" } else { "them" };
    match (sessions > 0, unsaved > 0) {
        (true, true) => format!(
            "{active} and {editors}. Closing Transitus disconnects {disconnects} and discards \
             the changes."
        ),
        (false, true) => format!("{editors}. Closing Transitus discards the changes."),
        _ => format!("{active}. Closing Transitus disconnects {disconnects}."),
    }
}

/// The title of a window holding its own tabs: its active tab's title, if it has one.
pub fn secondary_window_title(active_tab: Option<&str>) -> String {
    match active_tab {
        Some(title) => format!("{title} - {APP_NAME}"),
        None => APP_NAME.to_owned(),
    }
}

pub const PROFILES_TOOLBAR: &str = "Profiles";
pub const PROFILES_TITLE: &str = "Profiles";

/// The title of the profile editors window.
pub fn profiles_window_title() -> String {
    format!("{PROFILES_TITLE} - {APP_NAME}")
}

pub const PROFILES_STORE_UNAVAILABLE: &str = "The profile store is not available";
pub const PROFILES_LIST_EMPTY: &str = "No profiles yet";
pub const PROFILES_NEW: &str = "New profile";
pub const PROFILES_LIST_SPLIT_NAME: &str =
    "Resize the profile list (drag, or the arrow keys while it has focus)";
pub const PROFILES_SELECT_HINT: &str = "Choose a profile to edit, or create a new one";
pub const PROFILES_LABEL_NAME: &str = "Name";
pub const PROFILES_PLACEHOLDER_NAME: &str = "Name shown in profile pickers";
pub const PROFILES_DISCARD_PROMPT: &str = "Discard your changes?";
pub const PROFILES_SET_DEFAULT: &str = "Set as default";
pub const PROFILES_CLEAR_DEFAULT: &str = "Remove default";
pub const PROFILES_DELETE: &str = "Delete";
pub const PROFILES_DELETE_TITLE: &str = "Delete profile";
pub const PROFILES_DUPLICATE: &str = "Duplicate";
pub const PROFILES_ADD_ENTRIES: &str = "Add entries to...";
pub const PROFILES_ADD_ENTRIES_TITLE: &str = "Add entries";
pub const PROFILES_ADD_ENTRIES_NO_TARGET: &str =
    "There is no other profile of your own to add entries to. Create one first.";
pub const PROFILES_ADD_ENTRIES_UNSAVED: &str = "Save the profile first";
pub const PROFILES_ADD_ENTRIES_TARGET: &str = "Add to";
pub const PROFILES_ADD_ENTRIES_CONFIRM: &str = "Add";

pub fn profiles_add_entries_prompt(source: &str) -> String {
    format!(
        "Copy every entry of \"{source}\" into another profile. Entries the target already has are left out and the new ones go after its own."
    )
}

pub fn profiles_entries_added(added: usize, skipped: usize, target: &str) -> String {
    format!("Added {added} to \"{target}\", skipped {skipped} it already had")
}
pub const PROFILES_REASSIGN_AND_DELETE: &str = "Reassign and delete";
pub const PROFILES_REPLACE_WITH: &str = "Those sessions will use";

pub const COLOR_NEW_NAME: &str = "New color profile";
pub const COLOR_PLACEHOLDER_HEX: &str = "#rrggbb";
pub const COLOR_HEX_INVALID: &str = "Not a color";
pub const COLOR_PICKER_NAME: &str = "Color picker";
pub const COLOR_PICKER_CLOSE_HINT: &str = "Esc closes the color picker";
/// The keys of the open color picker, one line each under its controls.
pub const COLOR_PICKER_HINTS: [&str; 3] = [
    "Arrows: saturation and value",
    "Page Up and Page Down: hue",
    "Shift: larger steps, Enter or Esc: close",
];
pub const COLOR_IMPORT_TITLE: &str = "Import a color scheme";
pub const COLOR_IMPORT_PLACEHOLDER: &str = "Path to a scheme file";
pub const COLOR_IMPORT_BUTTON: &str = "Import";
pub const COLOR_IMPORT_BROWSE: &str = "Browse...";
pub const COLOR_IMPORT_PICK_TITLE: &str = "Choose a color scheme file";
pub const COLOR_IMPORT_FILTER_SCHEMES: &str = "Color schemes";
pub const COLOR_IMPORT_FILTER_ALL: &str = "All files";
pub const COLOR_IMPORT_FORMATS: &str =
    "Supported: iTerm2 .itermcolors, Windows Terminal JSON, base16 YAML (up to 256 KiB)";
/// Sample output for the color preview. It is terminal content, escape sequences included, not
/// interface text.
pub const COLOR_PREVIEW_SAMPLE: &str = "\x1b[1mColor preview\x1b[0m\r\n\
\x1b[30mblack \x1b[31mred \x1b[32mgreen \x1b[33myellow \x1b[34mblue \x1b[35mpurple \x1b[36mcyan \x1b[37mwhite\x1b[0m\r\n\
\x1b[90mblack \x1b[91mred \x1b[92mgreen \x1b[93myellow \x1b[94mblue \x1b[95mpurple \x1b[96mcyan \x1b[97mwhite\x1b[0m\r\n\
\x1b[40m  \x1b[41m  \x1b[42m  \x1b[43m  \x1b[44m  \x1b[45m  \x1b[46m  \x1b[47m  \x1b[0m \x1b[100m  \x1b[101m  \x1b[102m  \x1b[103m  \x1b[104m  \x1b[105m  \x1b[106m  \x1b[107m  \x1b[0m\r\n\
admin@core-sw:~$ show interfaces\r\n\
Gi0/1 is \x1b[32mup\x1b[0m, line protocol is \x1b[32mup\x1b[0m\r\n\
Gi0/2 is \x1b[31mdown\x1b[0m, \x1b[1;33mwarning: link flapping\x1b[0m\r\n\
admin@core-sw:~$ ";

pub const HIGHLIGHT_NEW_NAME: &str = "New highlight profile";
/// The test box's starting text, network gear output to try rules on.
pub const HIGHLIGHT_SAMPLE: &str = "GigabitEthernet0/1 is up, line protocol is up\nGigabitEthernet0/2 is down\n%LINK-3-UPDOWN: Interface Gi0/3, changed state to down\n%SYS-4-WARNING: temperature high\n%SYS-2-ERROR: fan failed at 10.0.0.1";
pub const HIGHLIGHT_ORDER_NOTE: &str =
    "Rules are tried in list order: where two rules match the same text, the earlier one wins";
pub const HIGHLIGHT_ADD_RULE: &str = "Add rule";
pub const HIGHLIGHT_ENABLED: &str = "On";
pub const HIGHLIGHT_PLACEHOLDER_PATTERN: &str = "Regular expression";
pub const HIGHLIGHT_MOVE_UP: &str = "Up";
pub const HIGHLIGHT_MOVE_DOWN: &str = "Down";
pub const HIGHLIGHT_REMOVE: &str = "Remove";
pub const HIGHLIGHT_PLACEHOLDER_COLOR: &str = "#rrggbb";
pub const HIGHLIGHT_FOREGROUND: &str = "Text";
pub const HIGHLIGHT_BACKGROUND: &str = "Background";
pub const HIGHLIGHT_COLOR_INVALID: &str = "A color is not valid: use #rrggbb, ansi:0 to ansi:15 or role:success, role:warning, role:danger or role:info, or leave it empty";
pub const HIGHLIGHT_COLOR_HINT: &str = "#rrggbb, an ANSI color ansi:0 to ansi:15, or role:success, role:warning, role:danger or role:info";
pub const HIGHLIGHT_GROUP: &str = "Group";
pub const HIGHLIGHT_PLACEHOLDER_GROUP: &str = "all";
pub const HIGHLIGHT_GROUP_TIP: &str = "Apply the colors to this capture group of the pattern only; leave it empty for the whole match";
pub const HIGHLIGHT_GROUP_INVALID: &str =
    "A group is not valid: use a capture group number from 1, or leave it empty";
pub const HIGHLIGHT_COLOR_FOLLOWS_PROFILE: &str =
    "Follows the color profile and high-contrast themes; shown here with the standard palette";
pub const HIGHLIGHT_SAMPLE_PLACEHOLDER: &str = "Paste sample output here";
pub const HIGHLIGHT_TEST_TITLE: &str = "Test the rules";

pub const KEEPALIVE_NEW_NAME: &str = "New keepalive profile";
pub const KEEPALIVE_PLACEHOLDER_SECONDS: &str = "seconds";
pub const KEEPALIVE_PLACEHOLDER_PROBES: &str = "Settings";
pub const KEEPALIVE_PLACEHOLDER_TEXT: &str = "Text to send";
pub const KEEPALIVE_PLACEHOLDER_KEYS: &str = "Key names, for example Enter";
pub const KEEPALIVE_PROTOCOL: &str = "Protocol keepalive";
pub const KEEPALIVE_PROTOCOL_NOTE: &str =
    "The connection's own probe, for example SSH keepalive requests";
pub const KEEPALIVE_INTERVAL: &str = "Probe every (seconds)";
pub const KEEPALIVE_PROBE_COUNT: &str = "End the session after missed probes (0 never)";
pub const KEEPALIVE_TCP: &str = "TCP keepalive";
pub const KEEPALIVE_TCP_NOTE: &str = "The operating system's probe on the TCP connection";
pub const KEEPALIVE_IDLE_TIME: &str = "Start after idle (seconds)";
pub const KEEPALIVE_CUSTOM: &str = "Custom keepalive";
pub const KEEPALIVE_CUSTOM_NOTE: &str = "Sends text or keys when the connection has been idle";
pub const KEEPALIVE_PAYLOAD_KIND: &str = "Send";
pub const KEEPALIVE_PAYLOAD: &str = "Payload";
pub const KEEPALIVE_SEND_EVERY: &str = "Repeat every (seconds)";
pub const KEEPALIVE_AFTER_IDLE: &str = "After idle (seconds)";

pub const KEY_MAPPING_NEW_NAME: &str = "New key mapping profile";
pub const KEY_MAPPING_NOTE: &str = "Each row replaces what one key sends. Choose the key that is pressed, then what the terminal gets instead; a key with no row keeps its usual encoding. Pick keys from Insert key or type text; the raw {key:ctrl-h} form works too";
pub const KEY_MAPPING_EMPTY: &str = "No keys are bound, so every key keeps its usual encoding";
pub const KEY_MAPPING_CTRL: &str = "Ctrl";
pub const KEY_MAPPING_ALT: &str = "Alt";
pub const KEY_MAPPING_SHIFT: &str = "Shift";
pub const KEY_MAPPING_PLACEHOLDER_SEND: &str = "Text to send, or use Insert key";
pub const KEY_MAPPING_WHEN_PRESSED: &str = "When pressed";
pub const KEY_MAPPING_SEND: &str = "Send";
pub const KEY_MAPPING_INSERT_KEY: &str = "Insert key";
pub const KEY_MAPPING_GROUP_CONTROL: &str = "Control letters";
pub const KEY_MAPPING_GROUP_NAVIGATION: &str = "Navigation";
pub const KEY_MAPPING_GROUP_EDITING: &str = "Editing";
pub const KEY_MAPPING_GROUP_FUNCTION: &str = "Function keys";
pub const KEY_MAPPING_GROUP_COMMON: &str = "Enter, Tab and Esc";
pub const KEY_MAPPING_BACKSPACE_DEL: &str = "Backspace (DEL)";
pub const KEY_MAPPING_BACKSPACE_CTRL_H: &str = "Backspace (^H)";
pub const KEY_MAPPING_IGNORED: &str = "Nothing is sent";

/// A binding as one line: the key pressed and what it sends instead.
pub fn key_mapping_line(chord: impl Display, sends: &str) -> String {
    format!("{chord} -> {sends}")
}

pub fn key_mapping_preview(sends: &str) -> String {
    format!("Sends: {sends}")
}
pub const KEY_MAPPING_ADD: &str = "Add a binding";
pub const KEY_MAPPING_REMOVE: &str = "Remove";

pub const fn key_mapping_action_label(kind: KeyMappingAction) -> &'static str {
    match kind {
        KeyMappingAction::Send => "Send",
        KeyMappingAction::Ignore => "Ignore",
    }
}

pub const SSH_NEW_NAME: &str = "New SSH algorithm profile";
pub const SSH_ORDER_NOTE: &str =
    "Algorithms are offered to the server in list order; the first one it supports is used";
pub const SSH_MOVE_UP: &str = "Up";
pub const SSH_MOVE_DOWN: &str = "Down";
pub const SSH_MOVE_UP_HINT: &str = "Move up";
pub const SSH_MOVE_DOWN_HINT: &str = "Move down";
pub const SSH_REMOVE: &str = "Remove";
pub const SSH_ADD_PLACEHOLDER: &str = "Add an algorithm";
pub const SSH_LIST_EMPTY: &str = "This list is empty; add at least one algorithm";
pub const SSH_REORDER_NOTE: &str = "Ticked algorithms come first, in the order they are offered: drag a row by its handle or use its move up and move down buttons to change it";
pub const SSH_NONE_TICKED: &str = "Nothing is ticked; tick at least one algorithm";
pub const SSH_LEGACY_TAG: &str = "legacy";
pub const SSH_COMPRESSION: &str = "Compression";
pub const SSH_COMPRESSION_LIST_NOTE: &str =
    "Compression is offered in list order; none means no compression and is usually listed last";
pub const SSH_ALLOW_LEGACY: &str = "Allow legacy algorithms";
pub const SSH_ALLOW_LEGACY_NOTE: &str = "Off by default. Legacy algorithms are weak or deprecated: turn this on only for old equipment that offers nothing better";
pub const SSH_STRICT_KEX_NOTE: &str =
    "Key exchange extensions (ext-info and strict key exchange) are always added automatically";

pub const fn profile_type_label(ty: ProfileType) -> &'static str {
    match ty {
        ProfileType::Color => "Color",
        ProfileType::Highlight => "Highlight",
        ProfileType::Keepalive => "Keepalive",
        ProfileType::KeyMapping => "Key mapping",
        ProfileType::SshConfig => "SSH algorithms",
        ProfileType::ButtonBar => "Button bar",
        ProfileType::Protocols => "Protocols",
    }
}

pub fn profile_store_unavailable(reason: &str) -> String {
    format!("The profile store could not be opened: {reason}")
}

pub fn profile_store_error(reason: &dyn Display) -> String {
    format!("The profile store reported an error: {reason}")
}

pub fn profile_load_error(error: &LoadError) -> String {
    match error {
        LoadError::NotFound(_) => "That profile no longer exists".to_owned(),
        LoadError::CorruptNoBackup { .. } => "That profile's file cannot be read".to_owned(),
        LoadError::NewerVersion { .. } => {
            "That profile was written by a newer version of Transitus; update Transitus to use it"
                .to_owned()
        }
    }
}

pub fn profile_defaults_error(error: &DefaultsError) -> String {
    format!("The default could not be saved: {}", error.0)
}

/// Shown when a save or delete names a built-in profile.
pub const PROFILE_BUILTIN_READ_ONLY: &str = "Built-in profiles cannot be changed or deleted";

// Profile editor, built-in profiles.
pub const PROFILES_BUILTIN_BANNER: &str = "Built-in profile. Duplicate it to change it";
/// The banner of a profile the admin policy provides, also why it cannot be saved or deleted.
pub const PROFILES_MANAGED_BANNER: &str =
    "Provided by your administrator. Duplicate it to change it";
pub const HIGHLIGHT_CHIP_TEXT: &str = "Sample";

/// A built-in profile's name in lists and pickers; the built-in protocol profiles already say so
/// in their names ("Built-in (SSH)").
pub fn profile_builtin_name(name: &str) -> String {
    let says_so = transitus_core::model::ProfileProtocol::ALL
        .iter()
        .any(|protocol| protocol.builtin_name() == name);
    if says_so {
        name.to_owned()
    } else {
        format!("{name} (built-in)")
    }
}

/// A profile the admin policy provides, as lists and pickers name it.
pub fn profile_managed_name(name: &str) -> String {
    format!("{name} (managed)")
}

/// The on/off marker of a rule that cannot be toggled.
pub fn highlight_enabled_marker(enabled: bool) -> &'static str {
    if enabled { "On" } else { "Off" }
}

/// The role a built-in rule plays (the word the sources use, for example `err`).
pub fn highlight_role_label(role: &str) -> String {
    format!("Role: {role}")
}

pub fn profile_delete_error(error: &DeleteError) -> String {
    match error {
        DeleteError::BuiltIn => PROFILE_BUILTIN_READ_ONLY.to_owned(),
        DeleteError::Managed => PROFILES_MANAGED_BANNER.to_owned(),
        DeleteError::Referenced(_) => "Sessions still use that profile".to_owned(),
        DeleteError::ReplacementInvalid => {
            "The replacement profile no longer exists; choose another".to_owned()
        }
        DeleteError::SessionsUnreadable => {
            "A session file cannot be read, so it is not known whether a session uses that profile"
                .to_owned()
        }
        DeleteError::Failed(reason) => format!("The profile could not be deleted: {reason}"),
    }
}

pub fn profile_default_entry(name: &str) -> String {
    format!("{name} (default)")
}

pub fn profile_problem(problem: &Problem) -> String {
    match problem {
        Problem::NameEmpty => "Enter a name".to_owned(),
        Problem::NameTooLong => format!("Use at most {MAX_NAME_CHARS} characters for the name"),
        Problem::NameTaken => "Another profile already has that name".to_owned(),
        Problem::Editor(text) => text.clone(),
    }
}

pub fn profile_notice(notice: &Notice) -> String {
    match notice {
        Notice::Saved => "Saved".to_owned(),
        Notice::DefaultSet => "This profile is now the default".to_owned(),
        Notice::DefaultCleared => "There is no default profile now".to_owned(),
        Notice::Deleted => "Deleted".to_owned(),
        Notice::EntriesAdded {
            added,
            skipped,
            target,
        } => profiles_entries_added(*added, *skipped, target),
        Notice::Error(text) => text.clone(),
    }
}

/// The name of the `n`th copy of `name` (the first is plain "copy").
pub fn profile_copy_name(name: &str, n: usize) -> String {
    if n == 1 {
        format!("{name} copy")
    } else {
        format!("{name} copy {n}")
    }
}

pub fn profile_delete_prompt(name: &str) -> String {
    format!("Delete \"{name}\"?")
}

pub fn profile_in_use(sessions: &[&str]) -> String {
    const SHOWN: usize = 5;
    let mut names = sessions
        .iter()
        .take(SHOWN)
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    if sessions.len() > SHOWN {
        names.push_str(&format!(" and {} more", sessions.len() - SHOWN));
    }
    let noun = if sessions.len() == 1 {
        "session uses"
    } else {
        "sessions use"
    };
    format!(
        "{} {noun} this profile: {names}. Choose what they use instead before deleting.",
        sessions.len()
    )
}

pub const PROTOCOL_PROFILE_SELECTOR: &str = "Protocol";
pub const PROTOCOL_PROFILE_NEW_NAME: &str = "New protocol profile";
pub const PROTOCOL_PROFILE_NEW_NOTE: &str =
    "A new profile starts from the built-in values: set only the rows that should differ";
pub const PROTOCOL_PROFILE_SAVE_TITLE: &str = "Save the profile?";
pub const PROTOCOL_PROFILE_DEFAULT_TITLE: &str = "Change the default profile?";

/// The name of a protocol in the selector and the banner.
pub const fn profile_protocol_label(protocol: ProfileProtocol) -> &'static str {
    match protocol {
        ProfileProtocol::Ssh => "SSH",
        ProfileProtocol::Sftp => "SFTP",
        ProfileProtocol::Scp => "SCP",
        ProfileProtocol::Telnet => "Telnet",
        ProfileProtocol::Serial => "Serial",
        ProfileProtocol::Rdp => "RDP",
        ProfileProtocol::Vnc => "VNC",
        ProfileProtocol::Ftp => "FTP/FTPS",
        ProfileProtocol::LocalShell => "Local shell",
    }
}

fn sessions_noun(count: usize) -> String {
    if count == 1 {
        "1 session".to_owned()
    } else {
        format!("{count} sessions")
    }
}

/// The first line of a default profile's banner.
pub fn protocol_profile_applies(protocol: ProfileProtocol) -> String {
    format!(
        "Default profile: applies to every {} session that does not override a setting",
        profile_protocol_label(protocol)
    )
}

/// Who uses the open profile.
pub fn protocol_profile_used_by(users: usize) -> String {
    format!("Used by {}", sessions_noun(users))
}

/// The warning of a default profile that sets `unit`, which `inheriting` sessions take.
pub fn protocol_profile_unit_warning(unit: RiskUnit, inheriting: usize) -> String {
    let sessions = sessions_noun(inheriting);
    match unit {
        RiskUnit::Port => format!(
            "Sets the port: {sessions} inherit this field, and their host keys and certificate \
             pins are checked again for the new port"
        ),
        RiskUnit::Credential => format!(
            "Sets a credential: {sessions} inherit this field and sign in with it. A password \
             goes to every server those sessions connect to"
        ),
        RiskUnit::Cleartext => format!(
            "Lets the credential cross unencrypted connections: {sessions} inherit this field"
        ),
        RiskUnit::ConnectThrough => format!(
            "Sets a connect through: {sessions} inherit this field and connect through that hop"
        ),
        RiskUnit::Forwards => format!(
            "Sets port forwards: {sessions} inherit this field. Sessions open at the same time \
             listen on the same ports, and only the first one gets them"
        ),
        RiskUnit::Knock => format!(
            "Sets a port knock: {sessions} inherit this field and knock before they connect"
        ),
    }
}

/// The banner line of a Telnet, FTP or VNC default profile with a credential that may cross an
/// unencrypted connection.
pub fn protocol_profile_quick_connect_warning(protocol: ProfileProtocol) -> String {
    format!(
        "Quick connects of {} also use this credential and may send it unencrypted",
        profile_protocol_label(protocol)
    )
}

const fn risk_unit_name(unit: RiskUnit) -> &'static str {
    match unit {
        RiskUnit::Port => "port",
        RiskUnit::Credential => "credential",
        RiskUnit::Cleartext => "cleartext opt-in",
        RiskUnit::ConnectThrough => "connect through",
        RiskUnit::Forwards => "port forwards",
        RiskUnit::Knock => "port knock",
    }
}

/// The question before a save changes `units` of a profile that `inheriting` sessions take.
pub fn protocol_profile_save_question(units: &[RiskUnit], inheriting: usize) -> String {
    let names: Vec<&str> = units.iter().map(|unit| risk_unit_name(*unit)).collect();
    let names = match names.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    let verb = if inheriting == 1 {
        "inherits"
    } else {
        "inherit"
    };
    format!(
        "The {names} of this profile change for {} that {verb} them. Save anyway?",
        sessions_noun(inheriting)
    )
}

/// The line of the delete question once the profile's `users` are to get the default.
pub fn protocol_profile_delete_note(users: usize, is_default: bool) -> String {
    let sessions = sessions_noun(users);
    if is_default {
        format!("{sessions} will then use the built-in values: no default profile is left")
    } else {
        format!("{sessions} will then use the default profile")
    }
}

/// A session could not be set to connect directly.
pub fn protocol_profile_fix_failed(reason: &dyn Display) -> String {
    format!("The session could not be changed: {reason}")
}

const COLOR_NAMES: [&str; 8] = [
    "black", "red", "green", "yellow", "blue", "purple", "cyan", "white",
];

pub fn color_slot_label(slot: ColorSlot) -> String {
    match slot {
        ColorSlot::Ansi(n) => {
            let name = COLOR_NAMES[usize::from(n % 8)];
            if n < 8 {
                format!("{n}  {name}")
            } else {
                format!("{n}  bright {name}")
            }
        }
        ColorSlot::Background => "Background".to_owned(),
        ColorSlot::Foreground => "Foreground".to_owned(),
        ColorSlot::Cursor => "Cursor".to_owned(),
    }
}

pub fn color_invalid_hex(slot: ColorSlot) -> String {
    format!(
        "{} is not a color (use #rrggbb)",
        color_slot_label(slot).trim()
    )
}

pub fn color_imported(name: Option<&str>) -> String {
    match name {
        Some(name) => format!("Imported \"{name}\". Save the profile to keep it."),
        None => "Imported the scheme. Save the profile to keep it.".to_owned(),
    }
}

pub fn color_import_error(error: &ImportError) -> String {
    match error {
        ImportError::NotAFile => "That is not a file".to_owned(),
        ImportError::TooLarge => "The file is larger than 256 KiB".to_owned(),
        ImportError::Unreadable(kind) => format!("The file could not be read ({kind})"),
        ImportError::NotText => "The file is not text".to_owned(),
        ImportError::Unrecognized(ImportFormat::ITerm2) => {
            "That is not a valid iTerm2 color scheme".to_owned()
        }
        ImportError::Unrecognized(ImportFormat::WindowsTerminal) => {
            "That is not a valid Windows Terminal color scheme".to_owned()
        }
        ImportError::Unrecognized(ImportFormat::Base16) => {
            "That is not a color scheme this app can read".to_owned()
        }
        ImportError::Missing(what) => {
            format!("The scheme does not define its {what} colors")
        }
        ImportError::InvalidColor(what) => format!("The scheme has an invalid {what} color"),
    }
}

pub fn highlight_rule_count(count: usize, limit: usize) -> String {
    format!("{count} of {limit} rules")
}

pub fn highlight_cost_warning(warning: CostWarning) -> String {
    match warning {
        CostWarning::NearRuleLimit { count } => format!(
            "{count} rules is close to the limit of {MAX_RULES}; every rule adds work for every line of output"
        ),
        CostWarning::LongPattern { rule, bytes } => format!(
            "Rule {} has a very long pattern ({bytes} of {MAX_PATTERN_BYTES} bytes)",
            rule + 1
        ),
    }
}

pub fn highlight_too_many_rules(count: usize) -> String {
    format!("{count} rules is more than the limit of {MAX_RULES}; remove some")
}

pub fn highlight_engine_error(message: &str) -> String {
    format!("The rules cannot be combined: {message}")
}

pub fn highlight_rule_error(index: usize, message: &str) -> String {
    format!("Rule {}: {message}", index + 1)
}

pub fn highlight_invalid_color(index: usize) -> String {
    format!(
        "Rule {} has a color that is not valid (use #rrggbb, ansi:N or role:name)",
        index + 1
    )
}

pub fn highlight_invalid_group(index: usize) -> String {
    format!(
        "Rule {} has a group that is not valid (use a number from 1)",
        index + 1
    )
}

pub const fn highlight_style_label(flag: StyleFlag) -> &'static str {
    match flag {
        StyleFlag::Bold => "Bold",
        StyleFlag::Italic => "Italic",
        StyleFlag::Underline => "Underline",
        StyleFlag::Blink => "Blink",
    }
}

pub fn highlight_hits(count: usize) -> String {
    let noun = if count == 1 { "match" } else { "matches" };
    format!("{count} {noun}")
}

pub fn highlight_matches(total: usize, lines: usize) -> String {
    let line_noun = if lines == 1 { "line" } else { "lines" };
    format!("{} in {lines} {line_noun}", highlight_hits(total))
}

pub const fn keepalive_payload_label(kind: KeepalivePayload) -> &'static str {
    match kind {
        KeepalivePayload::Text => "Text",
        KeepalivePayload::Keys => "Keys",
    }
}

pub const fn keepalive_problem(problem: KeepaliveProblem) -> &'static str {
    match problem {
        KeepaliveProblem::ProtocolInterval => {
            "The protocol probe interval must be 1 to 86400 seconds"
        }
        KeepaliveProblem::ProbeCount => "The missed probe count must be 0 to 100, or empty",
        KeepaliveProblem::TcpInterval => "The TCP idle time must be 1 to 86400 seconds",
        KeepaliveProblem::PayloadEmpty => "Enter what the custom keepalive sends",
        KeepaliveProblem::PayloadTooLong => "The text is too long (256 bytes at most)",
        KeepaliveProblem::TooManyKeys => "Use at most 16 keys",
        KeepaliveProblem::KeyInvalid => {
            "A key name may only use letters, digits, + - _ and 32 characters at most"
        }
        KeepaliveProblem::KeyUnknown => {
            "A key must be a button bar key name such as Enter, Up, F5 or Ctrl+C, or one character"
        }
        KeepaliveProblem::CustomInterval => "The custom repeat interval must be 1 to 86400 seconds",
        KeepaliveProblem::CustomIdle => "The custom idle time must be 0 to 86400 seconds",
    }
}

pub const fn ssh_compression_label(state: InlineCompression) -> &'static str {
    match state {
        InlineCompression::None => "None",
        InlineCompression::Zlib => "Zlib",
        InlineCompression::Both => "Both",
    }
}

/// What a state of the session's compression choice offers to the server.
pub const fn ssh_compression_note(state: InlineCompression) -> &'static str {
    match state {
        InlineCompression::None => "The connection is not compressed",
        InlineCompression::Zlib => {
            "Offers zlib compression from the start; uncompressed stays acceptable. A build that only knows the old on/off switch cannot read a session saved with this choice"
        }
        InlineCompression::Both => {
            "Offers zlib@openssh.com (compression after login) first, then zlib; uncompressed stays acceptable"
        }
    }
}

pub const fn ssh_list_title(kind: AlgorithmKind) -> &'static str {
    match kind {
        AlgorithmKind::Kex => "Key exchange",
        AlgorithmKind::HostKey => "Host key",
        AlgorithmKind::Cipher => "Ciphers",
        AlgorithmKind::Mac => "MACs",
        AlgorithmKind::Compression => "Compression",
    }
}

/// An entry of the add list.
pub fn ssh_add_option(name: &str, legacy: bool) -> String {
    if legacy {
        format!("{name} (legacy)")
    } else {
        name.to_owned()
    }
}

/// The note under a legacy entry, worded by whether the profile allows legacy algorithms.
pub fn ssh_legacy_entry(reason: &str, allowed: bool) -> String {
    if allowed {
        format!("Legacy: {reason}")
    } else {
        format!("Legacy: {reason}. It cannot be saved until legacy algorithms are allowed")
    }
}

/// Why a legacy algorithm cannot be ticked: what to turn on, for which `owner` (a profile or a
/// session), then why it counts as legacy.
pub fn ssh_legacy_locked_out(owner: &str, reason: &str) -> String {
    format!(
        "\"{SSH_ALLOW_LEGACY}\" is turned off. Turn it on for this {owner} to select this algorithm. Legacy: {reason}"
    )
}

/// What is wrong with one entry, short enough to sit under it.
pub fn ssh_issue_note(problem: &IssueKind) -> String {
    match problem {
        IssueKind::Unknown => "Not a supported algorithm; remove it".to_owned(),
        IssueKind::Unsupported { reason } => format!("Not available: {reason}"),
        IssueKind::AutoManaged => "Added automatically by the client; remove it".to_owned(),
        IssueKind::Duplicate => "Listed more than once".to_owned(),
        IssueKind::Empty => SSH_LIST_EMPTY.to_owned(),
        IssueKind::LegacyNotAllowed { reason } => ssh_legacy_entry(reason, false),
    }
}

/// A validation problem as the save step lists it.
pub fn ssh_problem(kind: AlgorithmKind, name: &str, problem: &IssueKind) -> String {
    let title = ssh_list_title(kind);
    if name.is_empty() {
        format!("{title}: {}", ssh_issue_note(problem))
    } else {
        format!("{title}: {name}: {}", ssh_issue_note(problem))
    }
}

/// Why a legacy algorithm stops the save while legacy algorithms are not allowed.
pub fn ssh_legacy_blocked(kind: AlgorithmKind, name: &str, reason: &str) -> String {
    format!(
        "{}: {name} is legacy ({reason}). Turn on \"{SSH_ALLOW_LEGACY}\" to save it, or remove it",
        ssh_list_title(kind)
    )
}

/// The standing warning while a profile allows legacy algorithms.
pub fn ssh_legacy_banner(listed: usize) -> String {
    let listing = match listed {
        0 => "none is listed now".to_owned(),
        1 => "1 is listed".to_owned(),
        n => format!("{n} are listed"),
    };
    format!(
        "Legacy algorithms are allowed for this profile ({listing}). Sessions that use it show a warning while they are open"
    )
}

// Upgrade notice: sessions moved to protocol profiles
pub fn protocol_profiles_upgraded(snapshot: &std::path::Path) -> String {
    format!(
        "Sessions now take the settings they do not set themselves from protocol profiles;          nothing they connect with has changed. A copy of the sessions, profiles and settings          from before is in {}",
        snapshot.display()
    )
}

pub fn protocol_profiles_upgrade_failed(
    reason: &str,
    snapshot: Option<&std::path::Path>,
) -> String {
    let copy = snapshot.map_or_else(String::new, |path| {
        format!(". A copy of the files from before is in {}", path.display())
    });
    format!(
        "Sessions could not be moved to protocol profiles and work as before; Transitus tries          again at the next start ({reason}){copy}"
    )
}

pub const EDITOR_SECTION_GENERAL: &str = "General";
pub const EDITOR_SECTION_JUMP: &str = "Connect through";
pub const EDITOR_SECTION_APPEARANCE: &str = "Appearance";
pub const EDITOR_SECTION_NOTES: &str = "Notes";
pub const EDITOR_SECTION_SCRIPTS: &str = "Scripts";
pub const EDITOR_SECTION_ATTEMPTS: &str = "Connection";
pub const EDITOR_SECTION_AUTHENTICATION: &str = "Authentication";
pub const EDITOR_SECTION_ALGORITHMS: &str = "Algorithms";
pub const EDITOR_SECTION_KERBEROS: &str = "Kerberos";
pub const EDITOR_SECTION_PORT_KNOCKING: &str = "Port knocking";
pub const EDITOR_SECTION_FORWARDING: &str = "Forwarding";
pub const EDITOR_SECTION_FILE_TRANSFER: &str = "File transfer";
pub const EDITOR_SECTION_TERMINAL: &str = "Terminal";
pub const EDITOR_SECTION_SECURITY: &str = "Security";
pub const EDITOR_SECTION_DISPLAY: &str = "Display";
pub const EDITOR_SECTION_REDIRECTION: &str = "Redirection";
pub const EDITOR_SECTION_SMART_CARD: &str = "Smart card and security keys";
pub const EDITOR_SECTION_PERFORMANCE: &str = "Performance";
pub const EDITOR_SECTION_ACTION_BAR: &str = "Action bar";
pub const EDITOR_SECTION_GATEWAY: &str = "RD Gateway";
pub const EDITOR_SECTION_CLIPBOARD: &str = "Clipboard";
pub const EDITOR_SECTION_PORT: &str = "Port";
pub const EDITOR_SECTION_SECURITY_TRANSFER: &str = "Security and transfer";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bulk_problem_line_names_three_sessions_and_counts_the_rest() {
        let names: Vec<String> = (1..=5).map(|n| format!("web0{n}")).collect();

        assert_eq!(
            bulk_problem_line(Some("Host"), "Enter a host", &names),
            "Host: Enter a host - web01, web02, web03 and 2 more"
        );
        assert_eq!(
            bulk_problem_line(None, "Enter a host", &names[..1]),
            "Enter a host - web01"
        );
    }
}
