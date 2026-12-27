//! The Windows policy source: named registry values mapped to an [`AdminPolicy`] through
//! [`PolicySource`], so the mapping is testable on any host, and the real registry reader.

use std::path::PathBuf;

use uuid::Uuid;

use super::validate::{
    absolute_library, absolute_paths, dedup_profile_ids, record_rejected_sites,
    validate_check_interval_hours, validate_connect_confirm_above, validate_port,
    validate_scrollback_cap, validate_vault_idle_lock_max,
};
use super::{AdminPolicy, PolicyIssue, admit_provided, with_new_paths};
use crate::model::{SocksVersion, SshConfigProfileId};
use crate::settings::provided_profiles::{ProvidedProfile, ProvidedProfiles};
use crate::settings::types::{
    GraphicsBackend, LogLevel, Osc52Policy, ProxyConfig, ProxyKind, ProxyMode, SshHostKeySettings,
    ThemeChoice, TimeWindow, UpdateMode, Weekdays, WindowMode,
};

/// Reads a single named value from an admin policy source, abstracted so
/// [`map_registry_policy`] is unit-testable with a mock source that never
/// touches the real registry.
pub(crate) trait PolicySource {
    fn kind(&self, name: &str) -> ValueKind;
    fn string(&self, name: &str) -> Option<String>;
    fn dword(&self, name: &str) -> Option<u32>;

    /// Every value of subkey `name`: its name and its text, or its kind when it is not a string.
    /// Empty when the subkey does not exist; `Err` (the reason) when it cannot be read.
    fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
        let _ = name;
        Ok(Vec::new())
    }
}

/// One value of a policy subkey: its name and its text, or its kind when it is not a string.
pub(crate) type SubkeyValue = (String, Result<String, ValueKind>);

/// The policy subkey whose values each hold one provided protocol profile.
pub(super) const PROTOCOL_PROFILES_SUBKEY: &str = "ProtocolProfiles";

/// The policy subkey whose values each name one more known_hosts file.
pub(super) const SSH_KNOWN_HOSTS_SUBKEY: &str = "SshKnownHostsFiles";

/// The registry type of a policy value, so a value of the wrong type is reported
/// instead of looking absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueKind {
    Missing,
    Dword,
    String,
    Other,
    /// Reading the value failed (for example access denied), so it may exist.
    Unreadable,
}

impl ValueKind {
    /// Maps a failed registry value read: only a genuinely absent value is `Missing`.
    pub(super) fn from_read_error(err: &std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::NotFound {
            Self::Missing
        } else {
            Self::Unreadable
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::Unreadable => "a value that could not be read",
            Self::Missing => "no value",
            Self::Dword => "REG_DWORD",
            Self::String => "REG_SZ",
            Self::Other => "an unsupported registry type",
        }
    }
}

/// Reads `name` when it exists with the `expected` type. A value of another type records
/// a [`PolicyIssue`] and yields `None`, as does a missing value (which is not a problem).
fn registry_typed<T>(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
    expected: ValueKind,
    read: impl Fn(&dyn PolicySource, &str) -> Option<T>,
) -> Option<T> {
    let found = source.kind(name);
    if found == ValueKind::Missing {
        return None;
    }
    if found == ValueKind::Unreadable {
        PolicyIssue::record(
            issues,
            "registry",
            name,
            String::new(),
            "could not be read (access denied or a read error); the setting is not managed",
        );
        return None;
    }
    if found != expected {
        PolicyIssue::record(
            issues,
            "registry",
            name,
            String::new(),
            format!(
                "expected {}, found {}",
                expected.describe(),
                found.describe()
            ),
        );
        return None;
    }
    read(source, name)
}

fn registry_string(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
) -> Option<String> {
    registry_typed(source, issues, name, ValueKind::String, |source, name| {
        source.string(name)
    })
}

fn registry_dword(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
) -> Option<u32> {
    registry_typed(source, issues, name, ValueKind::Dword, |source, name| {
        source.dword(name)
    })
}

/// Reads `name` as a string and maps it through `parse`, rejecting a
/// present-but-unrecognized value instead of silently returning `None`:
/// records a [`PolicyIssue`] and warns naming `name` and the raw value.
/// Shared by every plain-enum registry value (`Theme`, `WindowMode`,
/// `Osc52Policy`, `LogLevel`, `GraphicsBackend`); `UpdateMode` and `ProxyMode` have extra
/// dependent DWORDs/values so they're handled separately below.
fn registry_enum<T>(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    let raw = registry_string(source, issues, name)?;
    match parse(&raw) {
        Some(value) => Some(value),
        None => {
            PolicyIssue::record(
                issues,
                "registry",
                name,
                raw,
                "unrecognized value (accepted values are case-sensitive exact names)",
            );
            None
        }
    }
}

/// Reads a strict boolean DWORD: 0 or 1. Any other value is rejected with a [`PolicyIssue`]
/// and the field stays unmanaged.
fn registry_flag(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
) -> Option<bool> {
    match registry_dword(source, issues, name)? {
        0 => Some(false),
        1 => Some(true),
        other => {
            PolicyIssue::record(
                issues,
                "registry",
                name,
                other.to_string(),
                "expected a DWORD of 0 or 1",
            );
            None
        }
    }
}

/// Reads `name` as a comma-separated list of profile ids. A blank value is an empty list (no
/// profile allowed); one invalid id rejects the whole value and leaves the field unmanaged,
/// so the list is never applied in part.
fn registry_profile_list(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
) -> Option<Vec<SshConfigProfileId>> {
    let raw = registry_string(source, issues, name)?;
    if raw.trim().is_empty() {
        return Some(Vec::new());
    }
    let parsed: Result<Vec<_>, _> = raw
        .split(',')
        .map(|part| Uuid::parse_str(part.trim()).map(SshConfigProfileId))
        .collect();
    match parsed {
        Ok(ids) => Some(dedup_profile_ids(ids)),
        Err(err) => {
            PolicyIssue::record(
                issues,
                "registry",
                name,
                raw,
                format!("expected comma-separated profile ids: {err}"),
            );
            None
        }
    }
}

/// Reads a comma-separated list of sites. A blank value is an empty list, which allows no site.
fn registry_site_list(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
) -> Option<Vec<String>> {
    let raw = registry_string(source, issues, name)?;
    let entries: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    record_rejected_sites(issues, "registry", name, &entries);
    Some(entries)
}

/// Reads the absolute paths the values of `subkey` name, in value name order. A value that is
/// not a string, blank or relative is reported and left out; a subkey that cannot be read is
/// reported and adds nothing.
fn registry_path_list(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    subkey: &str,
) -> Vec<PathBuf> {
    let mut values = match source.subkey_strings(subkey) {
        Ok(values) => values,
        Err(reason) => {
            PolicyIssue::record(
                issues,
                "registry",
                subkey,
                String::new(),
                format!("{reason}; the setting is ignored"),
            );
            return Vec::new();
        }
    };
    values.sort_by_cached_key(|(name, _)| name.to_lowercase());
    let mut paths = Vec::with_capacity(values.len());
    for (name, value) in values {
        let key = format!(r"{subkey}\{name}");
        match value {
            Ok(text) if !text.trim().is_empty() => {
                paths.extend(absolute_paths(
                    vec![PathBuf::from(text.trim())],
                    issues,
                    "registry",
                    &key,
                ));
            }
            Ok(_) => {}
            Err(kind) => PolicyIssue::record(
                issues,
                "registry",
                &key,
                String::new(),
                format!(
                    "expected {}, found {}; the entry is ignored",
                    ValueKind::String.describe(),
                    kind.describe()
                ),
            ),
        }
    }
    with_new_paths(Vec::new(), paths)
}

/// Reads the provided protocol profiles from the values of the `ProtocolProfiles` subkey, in
/// value name order; each value is admitted or reported on its own.
fn registry_protocol_profiles(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
) -> ProvidedProfiles {
    let mut provided = ProvidedProfiles::default();
    let mut values = match source.subkey_strings(PROTOCOL_PROFILES_SUBKEY) {
        Ok(values) => values,
        Err(reason) => {
            PolicyIssue::record(
                issues,
                "registry",
                PROTOCOL_PROFILES_SUBKEY,
                String::new(),
                format!("{reason}; no protocol profile is provided"),
            );
            return provided;
        }
    };
    values.sort_by_cached_key(|(name, _)| name.to_lowercase());
    for (name, value) in values {
        let key = format!(r"{PROTOCOL_PROFILES_SUBKEY}\{name}");
        let parsed = value
            .map_err(|kind| {
                format!(
                    "expected {}, found {}",
                    ValueKind::String.describe(),
                    kind.describe()
                )
            })
            .and_then(|text| ProvidedProfile::from_text(&text));
        admit_provided(&mut provided, parsed, "registry", &key, "", issues);
    }
    provided
}

fn registry_update_mode(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
) -> Option<UpdateMode> {
    let raw = registry_string(source, issues, "UpdateMode")?;
    match raw.as_str() {
        "Notify" => Some(UpdateMode::Notify),
        "Auto" => {
            let reported = issues.len();
            let mut window = |name| registry_dword(source, issues, name).unwrap_or(0);
            let start_hour = window("UpdateInstallWindowStartHour");
            let start_minute = window("UpdateInstallWindowStartMinute");
            let end_hour = window("UpdateInstallWindowEndHour");
            let end_minute = window("UpdateInstallWindowEndMinute");
            let days = match registry_dword(source, issues, "UpdateInstallWindowDays") {
                Some(mask) => Weekdays::from_mask(mask).unwrap_or_else(|err| {
                    PolicyIssue::record(
                        issues,
                        "registry",
                        "UpdateInstallWindowDays",
                        mask.to_string(),
                        err.to_string(),
                    );
                    Weekdays::ALL
                }),
                None => Weekdays::ALL,
            };
            if issues.len() != reported {
                return None;
            }
            match TimeWindow::try_new(start_hour, start_minute, end_hour, end_minute) {
                Ok(install_window) => Some(UpdateMode::Auto {
                    install_window: install_window.with_days(days),
                }),
                Err(err) => {
                    PolicyIssue::record(
                        issues,
                        "registry",
                        "UpdateInstallWindow",
                        format!("{start_hour}:{start_minute}-{end_hour}:{end_minute}"),
                        err.to_string(),
                    );
                    None
                }
            }
        }
        _ => {
            PolicyIssue::record(
                issues,
                "registry",
                "UpdateMode",
                raw,
                "unrecognized value (accepted values are case-sensitive exact names)",
            );
            None
        }
    }
}

fn registry_custom_proxy(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
) -> Option<ProxyMode> {
    let host = match registry_string(source, issues, "ProxyHost") {
        Some(host) if !host.trim().is_empty() => host,
        _ => {
            PolicyIssue::record(
                issues,
                "registry",
                "ProxyHost",
                String::new(),
                "ProxyMode=Custom requires a non-empty ProxyHost",
            );
            return None;
        }
    };

    let port_raw = match registry_dword(source, issues, "ProxyPort") {
        Some(port_raw) => port_raw,
        None => {
            PolicyIssue::record(
                issues,
                "registry",
                "ProxyPort",
                String::new(),
                "ProxyMode=Custom requires a ProxyPort",
            );
            return None;
        }
    };
    let port = match validate_port(port_raw) {
        Ok(port) => port,
        Err(reason) => {
            PolicyIssue::record(
                issues,
                "registry",
                "ProxyPort",
                port_raw.to_string(),
                reason,
            );
            return None;
        }
    };

    let reported = issues.len();
    let kind = registry_string(source, issues, "ProxyKind");
    if issues.len() != reported {
        return None;
    }
    let kind = match kind.as_deref() {
        None => ProxyKind::Http,
        Some("Http") => ProxyKind::Http,
        Some("Socks") => ProxyKind::Socks,
        Some(other) => {
            PolicyIssue::record(
                issues,
                "registry",
                "ProxyKind",
                other.to_string(),
                "unrecognized value (accepted values are case-sensitive exact names)",
            );
            return None;
        }
    };

    let reported = issues.len();
    let username = registry_string(source, issues, "ProxyUser").filter(|name| !name.is_empty());
    let version = registry_string(source, issues, "ProxySocksVersion");
    if issues.len() != reported {
        return None;
    }
    let socks_version = match version.as_deref() {
        None | Some("V5") => SocksVersion::V5,
        Some("V4") => SocksVersion::V4,
        Some("V4a") => SocksVersion::V4a,
        Some(other) => {
            PolicyIssue::record(
                issues,
                "registry",
                "ProxySocksVersion",
                other.to_string(),
                "unrecognized value (accepted values are case-sensitive exact names)",
            );
            return None;
        }
    };

    let config = ProxyConfig {
        kind,
        host,
        port,
        credential: None,
        username,
        socks_version,
    };
    if let Err(err) = config.validate() {
        PolicyIssue::record(
            issues,
            "registry",
            "ProxyUser",
            String::new(),
            err.to_string(),
        );
        return None;
    }
    Some(ProxyMode::Custom(config))
}

fn registry_proxy(source: &dyn PolicySource, issues: &mut Vec<PolicyIssue>) -> Option<ProxyMode> {
    let raw = registry_string(source, issues, "ProxyMode")?;
    match raw.as_str() {
        "System" => Some(ProxyMode::System),
        "Custom" => registry_custom_proxy(source, issues),
        _ => {
            PolicyIssue::record(
                issues,
                "registry",
                "ProxyMode",
                raw,
                "unrecognized value (accepted values are case-sensitive exact names)",
            );
            None
        }
    }
}

/// Maps named registry values to [`AdminPolicy`] fields, plus every
/// [`PolicyIssue`] found along the way. Pure value-mapping, no registry
/// I/O, so it is unit-testable on any host OS via a mock [`PolicySource`].
///
/// Accepted values are case-sensitive exact names; a present-but-invalid
/// value (unrecognized enum string, DWORD out of range, unknown
/// `ProxyKind`, `ProxyMode=Custom` missing/invalid host or port) is
/// rejected rather than mapped to a default or truncated - the field stays
/// unmanaged (`None`) and the rejection is reported as a [`PolicyIssue`]
/// (and `tracing::warn!`), never a panic. A value of the wrong registry type
/// (a string where a DWORD is expected, or the reverse) is rejected the same way.
///
/// Value names: `Theme`, `WindowMode`, `UpdateMode` (+
/// `UpdateInstallWindowStart{Hour,Minute}` / `...End{Hour,Minute}` DWORDs and the
/// `UpdateInstallWindowDays` weekday mask, 1-127 with bit 0 = Monday, absent = every day, when
/// `Auto`), `SessionLoggingDefault` (DWORD), `Osc52Policy`,
/// `LocalApiEnabled` (DWORD, 0 turns the local API off, 1 locks it on; other values are
/// rejected), `ProxyMode` (+ `ProxyKind`/`ProxyHost`/
/// `ProxyPort`/`ProxyUser`/`ProxySocksVersion` when `Custom`), `LogLevel`, `Pkcs11ModulePath` (present but
/// empty locks to auto-discovery), `RdpClipboard` and `RdpDriveRedirection`
/// (DWORDs, 0 turns the channel off, 1 leaves it allowed; other values are rejected),
/// `RdpSmartCardRedirection` (DWORD, likewise),
/// `RdpSmartCardNlaFallback` (DWORD, 0 forbids smart card sign-in without NLA, smart card sign-in without NLA; likewise),
/// `RdpWebAuthnRedirection` (DWORD, 0 turns WebAuthn redirection off; likewise),
/// `RdpWebAuthnPrompt` (DWORD, 1 forces the WebAuthn request prompt, 0 leaves it to each session; likewise),
/// `RdpAudioOutput` (DWORD, 0 turns audio output off; likewise),
/// `RdpH264` (DWORD, 0 turns the graphics pipeline with H.264 off; likewise),
/// `RdpGatewayRequired` and `RdpGatewayHostLocked` (DWORDs, 1 requires an RD Gateway / locks its host, 0 leaves it to each session; likewise),
/// `RdpAllowTlsOnly` (DWORD, 0 forbids RDP sessions without NLA; likewise),
/// `SshPortForwarding`, `SshNonLoopbackBinds`, `SshAgentForwarding` and `SshX11Forwarding`
/// (DWORDs, 0 forbids that SSH forwarding, 1 leaves it allowed; other values are rejected),
/// `LocalShellSessions` (DWORD, 0 forbids local shell sessions, 1 allows them; likewise),
/// `SshPortKnocking` (DWORD, 0 forbids port knocking, 1 allows it; likewise),
/// `ForbidChangedIdentityUpdate` (DWORD, 1 forbids accepting a changed server identity, 0
/// allows it; other values are rejected), `ForbidUnattendedVaultUnlock` (DWORD, 1 forbids
/// unattended vault unlock for the CLI, 0 leaves it to the user; other values are rejected),
/// `VaultIdleLockMaxMinutes` (DWORD, 1-10080 minutes; other values are rejected),
/// `LockVaultOnScreenLock` (DWORD, 1 locks the vault on screen lock and suspend, 0 locks that
/// off; other values are rejected),
/// `ForbidScriptSecrets` (DWORD, 1 keeps scripts from reading or writing script secrets, 0
/// allows it; other values are rejected), `ForbidScriptTriggers` (DWORD, 1 stops scripts from
/// running on their own in the app, 0 leaves triggers to the user; other values are rejected),
/// `SshForbidLegacyAlgorithms` (DWORD, 1 refuses every SSH
/// algorithm profile that enables legacy algorithms, 0 allows them; other values are rejected),
/// `SshAllowedProfiles` (string of comma-separated profile ids; only those profiles may be used,
/// a blank value allows none, one invalid id rejects the whole value), `UpdatesEnabled` (DWORD, 0 stops update checks, 1
/// locks them on; other values are rejected), `UpdateCheckIntervalHours` (DWORD, 1-720; other
/// values are rejected), `EscapeStrictMode` (DWORD, 1 turns terminal strict mode on, 0 locks it
/// off; other values are rejected), `TerminalScrollbackMaxLines` (DWORD, 0-100000 lines; other
/// values are rejected), `ConnectConfirmAbove` (DWORD, 0-1000 sessions; other values are
/// rejected), `ConfirmCloseLiveSessions` (DWORD, 1 asks before one action disconnects two or more sessions, 0
/// locks that off; other values are rejected),
/// `CloseTabOnDisconnect` (DWORD, 1 closes session tabs once disconnected, 0 locks that
/// off; other values are rejected), `CollapseSessionListOnOpen` (DWORD, 1 slides an unpinned
/// session list away once a session opens, 0 locks that off; other values are rejected),
/// `EditorCollapseSections` (DWORD, 1 starts editor sections other than General collapsed, 0
/// locks that off; other values are rejected), `EditorExpandOnSearch` (DWORD, 1 expands the
/// sections matching an editor search, 0 locks that off; other values are rejected),
/// `ClearScrollbackOnReconnect` (DWORD, 1 clears a terminal tab's scrollback history on
/// reconnect, 0 locks that off; other values are rejected),
/// `SshHostKeyTofu` (DWORD, 0 refuses unknown SSH hosts, 1
/// locks the prompt on), `SshStrictKexRequired` (DWORD, 1 refuses servers without strict KEX)
/// and `SshAllowLegacyHostKeyAlgorithms` (DWORD, 0 forbids legacy host key algorithms, 1 allows
/// them); other values of the three are rejected.
pub(crate) fn map_registry_policy(source: &dyn PolicySource) -> (AdminPolicy, Vec<PolicyIssue>) {
    let mut issues = Vec::new();

    let theme = registry_enum(source, &mut issues, "Theme", |value| match value {
        "Dark" => Some(ThemeChoice::Dark),
        "Light" => Some(ThemeChoice::Light),
        "System" => Some(ThemeChoice::System),
        "HighContrastDark" => Some(ThemeChoice::HighContrastDark),
        "HighContrastLight" => Some(ThemeChoice::HighContrastLight),
        "SystemHighContrast" => Some(ThemeChoice::SystemHighContrast),
        _ => None,
    });

    let window_mode = registry_enum(source, &mut issues, "WindowMode", |value| match value {
        "Central" => Some(WindowMode::Central),
        "SessionList" => Some(WindowMode::SessionList),
        _ => None,
    });

    let update_mode = registry_update_mode(source, &mut issues);

    let session_logging_default =
        registry_dword(source, &mut issues, "SessionLoggingDefault").map(|value| value != 0);

    let osc52_policy = registry_enum(source, &mut issues, "Osc52Policy", |value| match value {
        "Deny" => Some(Osc52Policy::Deny),
        "Prompt" => Some(Osc52Policy::Prompt),
        "Allow" => Some(Osc52Policy::Allow),
        _ => None,
    });

    // A security switch, so only 0 or 1 is understood, as for ForbidChangedIdentityUpdate.
    let local_api_enabled = registry_flag(source, &mut issues, "LocalApiEnabled");

    let proxy = registry_proxy(source, &mut issues);

    let log_level = registry_enum(source, &mut issues, "LogLevel", |value| match value {
        "Error" => Some(LogLevel::Error),
        "Warn" => Some(LogLevel::Warn),
        "Info" => Some(LogLevel::Info),
        "Debug" => Some(LogLevel::Debug),
        "Trace" => Some(LogLevel::Trace),
        _ => None,
    });

    let graphics_backend = registry_enum(
        source,
        &mut issues,
        "GraphicsBackend",
        GraphicsBackend::from_policy_name,
    );

    // A present but empty value locks auto-discovery.
    let pkcs11_module_path =
        registry_string(source, &mut issues, "Pkcs11ModulePath").and_then(|value| {
            if value.is_empty() {
                Some(None)
            } else {
                absolute_library(
                    PathBuf::from(value),
                    &mut issues,
                    "registry",
                    "Pkcs11ModulePath",
                )
                .map(Some)
            }
        });

    // DWORD 0 turns the RDP channel off everywhere, 1 leaves it allowed; other values are
    // reported. RDP smart card redirection and smart card sign-in without NLA read smart card redirection and the NLA fallback the same way.
    let rdp_clipboard = registry_flag(source, &mut issues, "RdpClipboard");
    let rdp_drive_redirection = registry_flag(source, &mut issues, "RdpDriveRedirection");
    let rdp_smartcard_redirection = registry_flag(source, &mut issues, "RdpSmartCardRedirection");
    let rdp_smartcard_nla_fallback = registry_flag(source, &mut issues, "RdpSmartCardNlaFallback");
    let rdp_webauthn_redirection = registry_flag(source, &mut issues, "RdpWebAuthnRedirection");
    let rdp_webauthn_prompt = registry_flag(source, &mut issues, "RdpWebAuthnPrompt");
    let rdp_webauthn_allowed_sites =
        registry_site_list(source, &mut issues, "RdpWebAuthnAllowedSites");
    let rdp_audio_output = registry_flag(source, &mut issues, "RdpAudioOutput");
    let rdp_h264 = registry_flag(source, &mut issues, "RdpH264");
    let rdp_gateway_required = registry_flag(source, &mut issues, "RdpGatewayRequired");
    let rdp_gateway_host_locked = registry_flag(source, &mut issues, "RdpGatewayHostLocked");
    let rdp_allow_tls_only = registry_flag(source, &mut issues, "RdpAllowTlsOnly");
    let ssh_port_forwarding = registry_flag(source, &mut issues, "SshPortForwarding");
    let ssh_non_loopback_binds = registry_flag(source, &mut issues, "SshNonLoopbackBinds");
    let ssh_agent_forwarding = registry_flag(source, &mut issues, "SshAgentForwarding");
    let ssh_x11_forwarding = registry_flag(source, &mut issues, "SshX11Forwarding");
    let local_shell_sessions = registry_flag(source, &mut issues, "LocalShellSessions");
    let ssh_port_knocking = registry_flag(source, &mut issues, "SshPortKnocking");

    // A security switch, so only DWORD 0 or 1 is understood; anything else is reported
    // and the field stays unmanaged (a mistyped value must not silently pick a side).
    let forbid_changed_identity_update =
        registry_flag(source, &mut issues, "ForbidChangedIdentityUpdate");

    // Security switch: only DWORD 0 or 1 is understood.
    let forbid_unattended_vault_unlock =
        registry_flag(source, &mut issues, "ForbidUnattendedVaultUnlock");
    let vault_idle_lock_max_minutes =
        registry_dword(source, &mut issues, "VaultIdleLockMaxMinutes").and_then(|raw| {
            match validate_vault_idle_lock_max(raw) {
                Ok(minutes) => Some(minutes),
                Err(reason) => {
                    PolicyIssue::record(
                        &mut issues,
                        "registry",
                        "VaultIdleLockMaxMinutes",
                        raw.to_string(),
                        reason,
                    );
                    None
                }
            }
        });
    // Security switch: only DWORD 0 or 1 is understood.
    let lock_vault_on_screen_lock = registry_flag(source, &mut issues, "LockVaultOnScreenLock");
    // Security switch: only DWORD 0 or 1 is understood.
    let forbid_script_secrets = registry_flag(source, &mut issues, "ForbidScriptSecrets");
    // Security switch: only DWORD 0 or 1 is understood.
    let forbid_script_triggers = registry_flag(source, &mut issues, "ForbidScriptTriggers");
    // Security switches: only DWORD 0 or 1 is understood.
    let forbid_keepass_sources = registry_flag(source, &mut issues, "ForbidKeePassSources");
    let forbid_bitwarden_cli_source =
        registry_flag(source, &mut issues, "ForbidBitwardenCliSource");
    let bitwarden_cli_path = registry_string(source, &mut issues, "BitwardenCliPath")
        .filter(|value| !value.is_empty())
        .and_then(|value| {
            absolute_library(
                PathBuf::from(value),
                &mut issues,
                "registry",
                "BitwardenCliPath",
            )
        });
    let forbid_unattended_external_sources =
        registry_flag(source, &mut issues, "ForbidUnattendedExternalSources");

    // Security switch: only DWORD 0 or 1 is understood.
    let ssh_forbid_legacy_algorithms =
        registry_flag(source, &mut issues, "SshForbidLegacyAlgorithms");
    let ssh_allowed_profiles = registry_profile_list(source, &mut issues, "SshAllowedProfiles");

    // 0 stops update checks entirely, so only 0 or 1 is understood.
    let updates_enabled = registry_flag(source, &mut issues, "UpdatesEnabled");
    let update_check_interval_hours =
        registry_dword(source, &mut issues, "UpdateCheckIntervalHours").and_then(|raw| {
            match validate_check_interval_hours(raw) {
                Ok(hours) => Some(hours),
                Err(reason) => {
                    PolicyIssue::record(
                        &mut issues,
                        "registry",
                        "UpdateCheckIntervalHours",
                        raw.to_string(),
                        reason,
                    );
                    None
                }
            }
        });

    // Strict mode switches terminal behaviour off, so only DWORD 0 or 1 is understood.
    let escape_strict_mode = registry_flag(source, &mut issues, "EscapeStrictMode");
    let terminal_scrollback_max_lines =
        registry_dword(source, &mut issues, "TerminalScrollbackMaxLines").and_then(|raw| {
            match validate_scrollback_cap(raw) {
                Ok(lines) => Some(lines),
                Err(reason) => {
                    PolicyIssue::record(
                        &mut issues,
                        "registry",
                        "TerminalScrollbackMaxLines",
                        raw.to_string(),
                        reason,
                    );
                    None
                }
            }
        });

    let close_tab_on_disconnect = registry_flag(source, &mut issues, "CloseTabOnDisconnect");
    let confirm_close_live_sessions =
        registry_flag(source, &mut issues, "ConfirmCloseLiveSessions");
    let collapse_session_list_on_open =
        registry_flag(source, &mut issues, "CollapseSessionListOnOpen");
    let editor_collapse_sections = registry_flag(source, &mut issues, "EditorCollapseSections");
    let editor_expand_on_search = registry_flag(source, &mut issues, "EditorExpandOnSearch");
    let clear_scrollback_on_reconnect =
        registry_flag(source, &mut issues, "ClearScrollbackOnReconnect");
    let connect_confirm_above = registry_dword(source, &mut issues, "ConnectConfirmAbove")
        .and_then(|raw| match validate_connect_confirm_above(raw) {
            Ok(sessions) => Some(sessions),
            Err(reason) => {
                PolicyIssue::record(
                    &mut issues,
                    "registry",
                    "ConnectConfirmAbove",
                    raw.to_string(),
                    reason,
                );
                None
            }
        });

    // Host key checks are security switches too: only DWORD 0 or 1 is understood.
    let ssh_host_key = SshHostKeySettings {
        tofu: registry_flag(source, &mut issues, "SshHostKeyTofu"),
        strict_kex_required: registry_flag(source, &mut issues, "SshStrictKexRequired"),
        allow_legacy_hostkey_algos: registry_flag(
            source,
            &mut issues,
            "SshAllowLegacyHostKeyAlgorithms",
        ),
    };
    // Security switch: only DWORD 0 or 1 is understood.
    let ssh_ca_hosts_require_certificate =
        registry_flag(source, &mut issues, "SshCaHostsRequireCertificate");
    let ssh_known_hosts_files = registry_path_list(source, &mut issues, SSH_KNOWN_HOSTS_SUBKEY);
    let protocol_profiles = registry_protocol_profiles(source, &mut issues);

    (
        AdminPolicy {
            theme,
            window_mode,
            update_mode,
            session_logging_default,
            osc52_policy,
            local_api_enabled,
            proxy,
            log_level,
            graphics_backend,
            pkcs11_module_path,
            rdp_clipboard,
            rdp_drive_redirection,
            rdp_smartcard_redirection,
            rdp_smartcard_nla_fallback,
            rdp_webauthn_redirection,
            rdp_webauthn_prompt,
            rdp_webauthn_allowed_sites,
            rdp_audio_output,
            rdp_h264,
            rdp_gateway_required,
            rdp_gateway_host_locked,
            rdp_allow_tls_only,
            ssh_port_forwarding,
            ssh_non_loopback_binds,
            ssh_agent_forwarding,
            ssh_x11_forwarding,
            local_shell_sessions,
            ssh_port_knocking,

            forbid_changed_identity_update,
            forbid_unattended_vault_unlock,
            vault_idle_lock_max_minutes,
            lock_vault_on_screen_lock,
            forbid_script_secrets,
            forbid_script_triggers,
            forbid_keepass_sources,
            forbid_bitwarden_cli_source,
            bitwarden_cli_path,
            forbid_unattended_external_sources,
            ssh_forbid_legacy_algorithms,
            ssh_allowed_profiles,
            updates_enabled,
            update_check_interval_hours,
            escape_strict_mode,
            terminal_scrollback_max_lines,
            connect_confirm_above,
            close_tab_on_disconnect,
            confirm_close_live_sessions,
            collapse_session_list_on_open,
            editor_collapse_sections,
            editor_expand_on_search,
            clear_scrollback_on_reconnect,
            ssh_host_key,
            ssh_ca_hosts_require_certificate,
            ssh_known_hosts_files,
            protocol_profiles,
        },
        issues,
    )
}

/// The issues for a policy key that failed to open: a missing key is "no policy", any other
/// failure (for example access denied) is reported so it is not mistaken for one.
pub(super) fn registry_open_issues(key_path: &str, err: &std::io::Error) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    if err.kind() != std::io::ErrorKind::NotFound {
        PolicyIssue::record(
            &mut issues,
            "registry",
            key_path,
            String::new(),
            format!("policy key cannot be opened: {err}"),
        );
    }
    issues
}

#[cfg(windows)]
pub(super) mod windows_io {
    use super::{
        AdminPolicy, PolicyIssue, PolicySource, SubkeyValue, ValueKind, map_registry_policy,
        registry_open_issues,
    };
    use winreg::RegKey;
    use winreg::enums::{
        HKEY_LOCAL_MACHINE, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
    };
    use winreg::types::FromRegValue;

    impl PolicySource for RegKey {
        fn kind(&self, name: &str) -> ValueKind {
            match self.get_raw_value(name) {
                Err(err) => {
                    let kind = ValueKind::from_read_error(&err);
                    if kind == ValueKind::Unreadable {
                        tracing::warn!(value = name, error = %err, "admin policy: registry value unreadable");
                    }
                    kind
                }
                Ok(value) => match value.vtype {
                    REG_DWORD | REG_DWORD_BIG_ENDIAN => ValueKind::Dword,
                    REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => ValueKind::String,
                    _ => ValueKind::Other,
                },
            }
        }

        fn string(&self, name: &str) -> Option<String> {
            self.get_value(name).ok()
        }

        fn dword(&self, name: &str) -> Option<u32> {
            self.get_value(name).ok()
        }

        fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
            let subkey = match self.open_subkey(name) {
                Ok(subkey) => subkey,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(err) => return Err(format!("the subkey cannot be opened: {err}")),
            };
            subkey
                .enum_values()
                .map(|value| {
                    let (value_name, value) =
                        value.map_err(|err| format!("a value cannot be read: {err}"))?;
                    let text = match value.vtype {
                        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
                            String::from_reg_value(&value).map_err(|_| ValueKind::Unreadable)
                        }
                        REG_DWORD | REG_DWORD_BIG_ENDIAN => Err(ValueKind::Dword),
                        _ => Err(ValueKind::Other),
                    };
                    Ok((value_name, text))
                })
                .collect()
        }
    }

    /// Real registry I/O: opens `key_path` under `HKEY_LOCAL_MACHINE` and
    /// maps its values. A missing key/hive is "no policy", not an error.
    /// Never writes to the registry.
    pub fn load_from_registry(key_path: &str) -> (AdminPolicy, Vec<PolicyIssue>) {
        match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(key_path) {
            Ok(key) => map_registry_policy(&key),
            Err(err) => (AdminPolicy::default(), registry_open_issues(key_path, &err)),
        }
    }
}
