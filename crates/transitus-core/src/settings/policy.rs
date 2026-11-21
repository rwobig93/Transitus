//! Admin policy overlay: a separate, non-user-writable settings source the
//! app only ever reads - Windows `HKLM\Software\Policies\Transitus`
//! (machine-wide registry) and Linux `/etc/transitus/policy.d/*.toml`
//! (root-owned directory). Per `docs/dev/security-model.md` (Admin policy and enterprise),
//! "Policy overrides user config and locks UI": any field present here is
//! authoritative and marked locked by [`crate::settings::resolve_settings`].
//!
//! Value-mapping (registry values / TOML fields -> [`AdminPolicy`]) is kept
//! separate from I/O (`map_registry_policy`, [`parse_policy_toml`]) so it
//! is unit-testable on any host OS without touching the real registry or
//! filesystem locations; only the real I/O entry points
//! (`windows_io::load_from_registry`, [`load_from_directory`]) are
//! OS-specific.

use std::path::{Path, PathBuf};

use serde::Serialize;
#[cfg(any(windows, test))]
use uuid::Uuid;

use super::merge::{MAX_CONNECT_CONFIRM_ABOVE, VAULT_IDLE_LOCK_MINUTES};
use super::provided_profiles::{ParsedProfile, ProvidedProfile, ProvidedProfiles};
use super::site_allowlist::SiteAllowlist;
use super::user_settings::{
    GraphicsBackend, LogLevel, Osc52Policy, ProxyConfig, ProxyMode, SshHostKeySettings,
    ThemeChoice, TimeWindow, UpdateMode, WindowMode,
};
#[cfg(any(windows, test))]
use super::user_settings::{ProxyKind, Weekdays};
#[cfg(any(windows, test))]
use crate::model::SocksVersion;
use crate::model::{SCROLLBACK_MAX_LINES, SshConfigProfileId};

/// One admin policy value that was present but invalid: rejected (the
/// corresponding [`AdminPolicy`] field stays `None`/unmanaged), logged via
/// `tracing::warn!`, and recorded here so a caller (eventually the UI) can
/// surface it without scraping logs. `source` identifies where the value
/// came from - `"registry"` on Windows, or the policy TOML file's path on
/// Linux; `key` is the registry value name or TOML key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyIssue {
    pub source: String,
    pub key: String,
    pub value: String,
    pub reason: String,
}

impl PolicyIssue {
    fn record(
        issues: &mut Vec<Self>,
        source: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
        reason: impl Into<String>,
    ) {
        let issue = Self {
            source: source.into(),
            key: key.into(),
            value: value.into(),
            reason: reason.into(),
        };
        tracing::warn!(
            source = %issue.source,
            key = %issue.key,
            value = %issue.value,
            reason = %issue.reason,
            "admin policy: invalid value ignored"
        );
        issues.push(issue);
    }

    /// A value in the user's settings file that was not used; `source` is the file name.
    pub(super) fn user_setting(key: &str, reason: impl Into<String>) -> Self {
        let issue = Self {
            source: super::SETTINGS_FILE_NAME.to_owned(),
            key: key.to_owned(),
            value: String::new(),
            reason: reason.into(),
        };
        tracing::warn!(key = %issue.key, reason = %issue.reason, "user settings: invalid value ignored");
        issue
    }

    /// Whether this is a value of the user's settings file rather than of an administrator
    /// policy source (the registry or a policy file's path).
    pub fn is_user_setting(&self) -> bool {
        self.source == super::SETTINGS_FILE_NAME
    }

    /// Records that a policy file or directory was not honored because
    /// filesystem trust checks failed (owner or mode). `key` says what was
    /// skipped (`"policy directory"` or `"policy file"`), `source` is its path.
    fn record_untrusted(
        issues: &mut Vec<Self>,
        source: impl Into<String>,
        key: &str,
        reason: impl Into<String>,
    ) {
        let issue = Self {
            source: source.into(),
            key: key.to_string(),
            value: String::new(),
            reason: reason.into(),
        };
        tracing::warn!(
            source = %issue.source,
            reason = %issue.reason,
            "admin policy: untrusted {key} ignored"
        );
        issues.push(issue);
    }

    /// Records that a policy file was skipped because it could not be read or is not valid
    /// TOML. `key` says what was skipped, `source` is its path.
    fn record_unusable(
        issues: &mut Vec<Self>,
        source: impl Into<String>,
        key: &str,
        reason: impl Into<String>,
    ) {
        let issue = Self {
            source: source.into(),
            key: key.to_string(),
            value: String::new(),
            reason: reason.into(),
        };
        tracing::warn!(
            source = %issue.source,
            reason = %issue.reason,
            "admin policy: unusable {key} ignored"
        );
        issues.push(issue);
    }
}

/// Validates a port DWORD/integer without truncating it: `0` and anything
/// above `u16::MAX` are rejected rather than wrapped. Shared by the
/// registry (`ProxyPort` DWORD) and TOML (`proxy.port`) admin policy paths.
fn validate_port(raw: u32) -> Result<u16, String> {
    if raw == 0 {
        return Err("port must be 1-65535, got 0".to_string());
    }
    u16::try_from(raw).map_err(|_| format!("port must be 1-65535, got {raw}"))
}

/// Default Windows policy key, relative to `HKEY_LOCAL_MACHINE`.
pub const DEFAULT_WINDOWS_POLICY_KEY: &str = r"Software\Policies\Transitus";

/// Default Linux policy directory.
pub const DEFAULT_LINUX_POLICY_DIR: &str = "/etc/transitus/policy.d";

/// Mirrors [`super::UserSettings`]'s lockable fields. Every field is
/// `Option<T>`: absent means "not managed by policy" (editable by the
/// user); present means locked to that value regardless of what the user
/// settings file contains. `pkcs11_module_path` is `Option<Option<PathBuf>>`
/// because its own effective type is already `Option<PathBuf>` (see
/// [`super::UserSettings::pkcs11_module_path`]) - the outer `Option`
/// answers "does policy manage this field", the inner one is the managed
/// value itself (`None` locks it to auto-discovery, `Some` to a specific
/// module path).
///
/// Not serialisable: the TOML keys are defined only by `POLICY_KEYS` and
/// `build_admin_policy_from_toml` (for example the SSH host key settings are flat
/// `ssh_*` keys, not a nested table).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AdminPolicy {
    pub theme: Option<ThemeChoice>,
    pub window_mode: Option<WindowMode>,
    pub update_mode: Option<UpdateMode>,
    pub session_logging_default: Option<bool>,
    pub osc52_policy: Option<Osc52Policy>,
    /// The local automation API: `Some(false)` keeps its server from starting whatever the
    /// user chose and locks the toggle; `Some(true)` locks it on.
    pub local_api_enabled: Option<bool>,
    pub proxy: Option<ProxyMode>,
    pub log_level: Option<LogLevel>,
    /// The graphics backend the renderer tries first; applied at start-up.
    pub graphics_backend: Option<GraphicsBackend>,
    pub pkcs11_module_path: Option<Option<PathBuf>>,
    /// RDP clipboard: `Some(false)` turns it off in every session and locks the
    /// per-session choice; `Some(true)` or absent leaves it to each session.
    pub rdp_clipboard: Option<bool>,
    /// RDP drive redirection, with the same meaning as `rdp_clipboard`.
    pub rdp_drive_redirection: Option<bool>,
    /// RDP smart card redirection, with the same meaning as `rdp_clipboard`.
    pub rdp_smartcard_redirection: Option<bool>,
    /// RDP smart card sign-in without NLA (smart card sign-in without NLA fallback): `Some(false)` forbids it in every
    /// session (a session asking for it keeps NLA and its reader; a TLS-only session keeps its
    /// reader too) and locks the per-session choice; `Some(true)` or absent leaves it to each
    /// session.
    pub rdp_smartcard_nla_fallback: Option<bool>,
    /// RDP WebAuthn redirection: `Some(false)` turns it off in every session and locks the
    /// per-session choice; `Some(true)` or absent leaves it to each session.
    pub rdp_webauthn_redirection: Option<bool>,
    /// RDP WebAuthn request prompt: `Some(true)` asks the user before every redirected request
    /// whatever the session says and locks the per-session choice; `Some(false)` or absent
    /// leaves it to each session.
    pub rdp_webauthn_prompt: Option<bool>,
    /// RDP WebAuthn sites: when set, only these sites (exact host or `*.suffix`) may use
    /// WebAuthn through RDP; the entries are kept as written and validated by
    /// [`SiteAllowlist`]. An empty list or one with no valid entry allows none; absent leaves
    /// every site allowed.
    pub rdp_webauthn_allowed_sites: Option<Vec<String>>,
    /// RDP audio output (remote sound played on this computer), with the same meaning as
    /// `rdp_clipboard`. Each session has it off until the user turns it on.
    pub rdp_audio_output: Option<bool>,
    /// The RDP graphics pipeline with H.264, with the same meaning as `rdp_clipboard`. Each
    /// session has it off until the user turns it on.
    pub rdp_h264: Option<bool>,
    /// The OpenH264 library (Cisco's binary) RDP sessions load for H.264, instead of the one in
    /// the user's data folder; must be absolute.
    pub rdp_h264_library: Option<PathBuf>,
    /// RDP sessions must connect through an RD Gateway: `Some(true)` refuses a session without
    /// one at connect time and uses the gateway for every connection (the usage setting is
    /// ignored); `Some(false)` or absent leaves it to each session.
    pub rdp_gateway_required: Option<bool>,
    /// The RD Gateway host and port of a session cannot be changed in the editor or by the
    /// automation API: `Some(true)` locks them as stored (or as a protocol profile gives them);
    /// `Some(false)` or absent leaves them to each session.
    pub rdp_gateway_host_locked: Option<bool>,
    /// RDP sessions without NLA (TLS only): `Some(false)` forbids them - the editor locks the
    /// choice to NLA and a TLS-only session is refused at connect time; `Some(true)` or absent
    /// leaves it to each session.
    pub rdp_allow_tls_only: Option<bool>,
    /// SSH port forwarding: `Some(false)` forbids it - the editor locks the forwards, the
    /// automation API refuses new ones and a session connects without any; `Some(true)` or
    /// absent leaves it to each session.
    pub ssh_port_forwarding: Option<bool>,
    /// SSH forwards that listen beyond loopback: `Some(false)` forbids them, even with the
    /// forward's own opt-in; `Some(true)` or absent leaves it to each forward.
    pub ssh_non_loopback_binds: Option<bool>,
    /// SSH agent forwarding, with the same meaning as `ssh_port_forwarding`.
    pub ssh_agent_forwarding: Option<bool>,
    /// SSH X11 forwarding (untrusted and trusted), with the same meaning as `ssh_port_forwarding`.
    pub ssh_x11_forwarding: Option<bool>,
    /// Local shell sessions: `Some(false)` forbids them - no example session, bare `localhost`
    /// keeps its network meaning, a saved local shell refuses to open and the automation API
    /// refuses them; `Some(true)` or absent allows them.
    pub local_shell_sessions: Option<bool>,
    /// SSH port knocking: `Some(false)` forbids it - no knock is sent by SSH, SFTP, SCP or the
    /// file manager, the editors lock the knock field and the automation API refuses to add or
    /// change one; `Some(true)` or absent leaves it to each session.
    pub ssh_port_knocking: Option<bool>,

    /// Changed server identities: `Some(true)` removes the accept/update option from the
    /// changed-identity prompts (VNC, RDP, SSH host keys) and makes the protocol layers refuse
    /// to accept one; `Some(false)` or absent leaves the user free to update, as before.
    pub forbid_changed_identity_update: Option<bool>,

    /// Unattended vault unlock: `Some(true)` stops `transitus-cli vault unattended enable` and
    /// every headless use of an enabled unattended key (headless runs, `export
    /// --with-credentials`); turning it off stays possible. `Some(false)` or absent leaves it to
    /// the user.
    pub forbid_unattended_vault_unlock: Option<bool>,
    /// The longest vault idle lock, in minutes within 1..=10080 (7 days): a longer user value,
    /// or never, is held to it and the setting is locked. Absent leaves it to the user.
    pub vault_idle_lock_max_minutes: Option<u32>,
    /// Locking the vault on screen lock and suspend: `Some(true)` turns it on whatever the
    /// user chose, `Some(false)` turns it off; either locks the setting. Absent leaves it to the
    /// user.
    pub lock_vault_on_screen_lock: Option<bool>,

    /// Script secrets: `Some(true)` refuses every `secrets.get` and `secrets.set` a script
    /// makes; the credentials window still lists, edits and deletes them. `Some(false)` or
    /// absent lets scripts use the secrets that allow them.
    pub forbid_script_secrets: Option<bool>,
    /// Script triggers: `Some(true)` stops every script from running on its own in the app (on
    /// app start, vault unlock or lock, a schedule or an interval); manual runs, button bars
    /// and the command line are unaffected. `Some(false)` or absent leaves triggers to the user.
    pub forbid_script_triggers: Option<bool>,

    /// KeePass credential sources: `Some(true)` registers none and fails links to them as
    /// blocked by policy; `Some(false)` or absent leaves them to the user.
    pub forbid_keepass_sources: Option<bool>,
    /// The Bitwarden CLI credential source, with the same meaning as `forbid_keepass_sources`.
    pub forbid_bitwarden_cli_source: Option<bool>,
    /// The Bitwarden CLI (`bw`) executable every Bitwarden source runs, instead of the one each
    /// source names or finds on `PATH`; must be absolute.
    pub bitwarden_cli_path: Option<PathBuf>,
    /// Unattended use of external credential sources: `Some(true)` stops headless and script
    /// runs from unlocking a source from its vault entry; `Some(false)` or absent leaves it to
    /// the user.
    pub forbid_unattended_external_sources: Option<bool>,

    /// SSH algorithm profiles: `Some(true)` refuses every profile that enables legacy
    /// algorithms, in every session; `Some(false)` or absent leaves that to the user.
    pub ssh_forbid_legacy_algorithms: Option<bool>,
    /// SSH algorithm profiles: when set, only these profiles may be used. An empty list allows
    /// none, so every SSH connection is refused; absent leaves every profile available.
    pub ssh_allowed_profiles: Option<Vec<SshConfigProfileId>>,

    /// Update checks: `Some(false)` stops Transitus from contacting the update server at
    /// all and locks that state; `Some(true)` or absent leaves checks on (the default).
    pub updates_enabled: Option<bool>,
    /// Hours between background update checks, within
    /// [`MIN_UPDATE_CHECK_INTERVAL_HOURS`]..=[`MAX_UPDATE_CHECK_INTERVAL_HOURS`]; absent means
    /// [`DEFAULT_UPDATE_CHECK_INTERVAL_HOURS`](super::DEFAULT_UPDATE_CHECK_INTERVAL_HOURS).
    pub update_check_interval_hours: Option<u32>,

    /// Terminal escape-sequence strict mode: `Some(true)` denies every host-initiated reply and
    /// clipboard action in every terminal and locks the setting; `Some(false)` locks it off;
    /// absent leaves terminals on the validated defaults.
    pub escape_strict_mode: Option<bool>,

    /// The most history lines any terminal keeps, within 0..=[`SCROLLBACK_MAX_LINES`] (0 keeps
    /// none): a session's own or inherited value above it is used up to it. Absent leaves the
    /// history to each session.
    pub terminal_scrollback_max_lines: Option<u32>,

    /// Sessions a multi-connect may open before it asks first, within
    /// 0..=[`MAX_CONNECT_CONFIRM_ABOVE`] (0 never asks). Absent leaves it to the user.
    pub connect_confirm_above: Option<u32>,

    /// Whether session tabs close once their session was connected and then disconnected. Absent
    /// leaves it to the user.
    pub close_tab_on_disconnect: Option<bool>,

    /// SSH host key checking, each field managed on its own: `tofu = Some(false)` refuses unknown
    /// hosts instead of asking, `strict_kex_required = Some(true)` refuses servers without strict
    /// KEX, `allow_legacy_hostkey_algos = Some(false)` forbids legacy host key algorithms. A set
    /// field wins over the user's value and locks it; an unset one is left to the user.
    pub ssh_host_key: SshHostKeySettings,
    /// More known_hosts files (absolute paths) every SSH host key check reads, never writes,
    /// next to the user's and the system-wide OpenSSH files: host CAs (`@cert-authority`),
    /// revocations (`@revoked`) and pinned keys. Empty when unmanaged; policy files add to the
    /// list, each path once.
    /// SSH hosts a trusted host CA (`@cert-authority`) covers: `Some(true)` refuses such a host
    /// when it presents a plain key or a certificate from another CA, instead of asking with the
    /// danger prompt; `Some(false)` or absent keeps the prompt.
    pub ssh_ca_hosts_require_certificate: Option<bool>,
    pub ssh_known_hosts_files: Vec<PathBuf>,

    /// Protocol profiles the administrator provides, read-only for users; each was admitted by
    /// [`ProvidedProfiles::admit`]. Empty when unmanaged. Policy files add to the list instead of
    /// replacing it, and a repeated id keeps the first file's profile.
    pub protocol_profiles: ProvidedProfiles,
}

/// Shortest update check interval an admin policy may set (hours).
pub const MIN_UPDATE_CHECK_INTERVAL_HOURS: u32 = 1;
/// Longest update check interval an admin policy may set (hours; 30 days).
pub const MAX_UPDATE_CHECK_INTERVAL_HOURS: u32 = 720;

/// Validates an update check interval without clamping it: out-of-range values are rejected so
/// a typo cannot silently become a different schedule.
fn validate_check_interval_hours(raw: u32) -> Result<u32, String> {
    if (MIN_UPDATE_CHECK_INTERVAL_HOURS..=MAX_UPDATE_CHECK_INTERVAL_HOURS).contains(&raw) {
        Ok(raw)
    } else {
        Err(format!(
            "interval must be {MIN_UPDATE_CHECK_INTERVAL_HOURS}-{MAX_UPDATE_CHECK_INTERVAL_HOURS} hours, got {raw}"
        ))
    }
}

/// Validates a scrollback cap without clamping it: a value above [`SCROLLBACK_MAX_LINES`] is
/// rejected so a typo cannot silently become another limit.
fn validate_scrollback_cap(raw: u32) -> Result<u32, String> {
    if raw <= SCROLLBACK_MAX_LINES {
        Ok(raw)
    } else {
        Err(format!(
            "scrollback cap must be 0-{SCROLLBACK_MAX_LINES} lines, got {raw}"
        ))
    }
}

/// Validates a vault idle lock maximum without clamping it: a value outside the range the user
/// setting is held to is rejected so a typo cannot silently become another limit.
fn validate_vault_idle_lock_max(raw: u32) -> Result<u32, String> {
    let (min, max) = VAULT_IDLE_LOCK_MINUTES;
    if (min..=max).contains(&raw) {
        Ok(raw)
    } else {
        Err(format!("must be {min}-{max} minutes, got {raw}"))
    }
}

/// Validates a connect confirmation threshold without clamping it: a value above
/// [`MAX_CONNECT_CONFIRM_ABOVE`] is rejected so a typo cannot silently become another limit.
fn validate_connect_confirm_above(raw: u32) -> Result<u32, String> {
    if raw <= MAX_CONNECT_CONFIRM_ABOVE {
        Ok(raw)
    } else {
        Err(format!(
            "must be 0-{MAX_CONNECT_CONFIRM_ABOVE} sessions, got {raw}"
        ))
    }
}

impl AdminPolicy {
    /// Loads the platform admin policy: the registry on Windows, `/etc`
    /// policy files on unix. Never an error - a missing/unreadable source
    /// is "no policy", not a failure. Any present-but-invalid value is
    /// rejected (the field stays unmanaged) and reported in the returned
    /// [`PolicyIssue`] list rather than silently dropped.
    #[cfg(windows)]
    pub fn load() -> (Self, Vec<PolicyIssue>) {
        windows_io::load_from_registry(DEFAULT_WINDOWS_POLICY_KEY)
    }

    /// Loads the platform admin policy: the registry on Windows, `/etc`
    /// policy files on unix. Never an error - a missing/unreadable source
    /// is "no policy", not a failure. Any present-but-invalid value is
    /// rejected (the field stays unmanaged) and reported in the returned
    /// [`PolicyIssue`] list rather than silently dropped.
    #[cfg(unix)]
    pub fn load() -> (Self, Vec<PolicyIssue>) {
        load_from_directory(Path::new(DEFAULT_LINUX_POLICY_DIR))
    }
}

/// Merges one field, later (`overlay`) winning over `base` when both are
/// present - the single generic helper every field of [`merge_admin_policy`]
/// goes through.
fn merge_field<T>(base: Option<T>, overlay: Option<T>) -> Option<T> {
    overlay.or(base)
}

/// Merges two [`AdminPolicy`] values, `overlay` taking precedence per field. The provided
/// protocol profiles of `overlay` (read from `source`) are added after those of `base` instead;
/// one whose id or name `base` already has is reported in `issues` and left out.
fn merge_admin_policy(
    base: AdminPolicy,
    overlay: AdminPolicy,
    source: &str,
    issues: &mut Vec<PolicyIssue>,
) -> AdminPolicy {
    let mut protocol_profiles = base.protocol_profiles;
    for profile in overlay.protocol_profiles {
        admit_provided(
            &mut protocol_profiles,
            Ok((profile, Vec::new())),
            source,
            "protocol_profiles",
            "",
            issues,
        );
    }
    AdminPolicy {
        theme: merge_field(base.theme, overlay.theme),
        window_mode: merge_field(base.window_mode, overlay.window_mode),
        update_mode: merge_field(base.update_mode, overlay.update_mode),
        session_logging_default: merge_field(
            base.session_logging_default,
            overlay.session_logging_default,
        ),
        osc52_policy: merge_field(base.osc52_policy, overlay.osc52_policy),
        local_api_enabled: merge_field(base.local_api_enabled, overlay.local_api_enabled),
        proxy: merge_field(base.proxy, overlay.proxy),
        log_level: merge_field(base.log_level, overlay.log_level),
        graphics_backend: merge_field(base.graphics_backend, overlay.graphics_backend),
        pkcs11_module_path: merge_field(base.pkcs11_module_path, overlay.pkcs11_module_path),
        rdp_clipboard: merge_field(base.rdp_clipboard, overlay.rdp_clipboard),
        rdp_drive_redirection: merge_field(
            base.rdp_drive_redirection,
            overlay.rdp_drive_redirection,
        ),
        rdp_smartcard_redirection: merge_field(
            base.rdp_smartcard_redirection,
            overlay.rdp_smartcard_redirection,
        ),
        rdp_smartcard_nla_fallback: merge_field(
            base.rdp_smartcard_nla_fallback,
            overlay.rdp_smartcard_nla_fallback,
        ),
        rdp_webauthn_redirection: merge_field(
            base.rdp_webauthn_redirection,
            overlay.rdp_webauthn_redirection,
        ),
        rdp_webauthn_prompt: merge_field(base.rdp_webauthn_prompt, overlay.rdp_webauthn_prompt),
        rdp_webauthn_allowed_sites: merge_field(
            base.rdp_webauthn_allowed_sites,
            overlay.rdp_webauthn_allowed_sites,
        ),
        rdp_audio_output: merge_field(base.rdp_audio_output, overlay.rdp_audio_output),
        rdp_h264: merge_field(base.rdp_h264, overlay.rdp_h264),
        rdp_h264_library: merge_field(base.rdp_h264_library, overlay.rdp_h264_library),
        rdp_gateway_required: merge_field(base.rdp_gateway_required, overlay.rdp_gateway_required),
        rdp_gateway_host_locked: merge_field(
            base.rdp_gateway_host_locked,
            overlay.rdp_gateway_host_locked,
        ),
        rdp_allow_tls_only: merge_field(base.rdp_allow_tls_only, overlay.rdp_allow_tls_only),
        ssh_port_forwarding: merge_field(base.ssh_port_forwarding, overlay.ssh_port_forwarding),
        ssh_non_loopback_binds: merge_field(
            base.ssh_non_loopback_binds,
            overlay.ssh_non_loopback_binds,
        ),
        ssh_agent_forwarding: merge_field(base.ssh_agent_forwarding, overlay.ssh_agent_forwarding),
        ssh_x11_forwarding: merge_field(base.ssh_x11_forwarding, overlay.ssh_x11_forwarding),
        local_shell_sessions: merge_field(base.local_shell_sessions, overlay.local_shell_sessions),
        ssh_port_knocking: merge_field(base.ssh_port_knocking, overlay.ssh_port_knocking),

        forbid_changed_identity_update: merge_field(
            base.forbid_changed_identity_update,
            overlay.forbid_changed_identity_update,
        ),
        forbid_unattended_vault_unlock: merge_field(
            base.forbid_unattended_vault_unlock,
            overlay.forbid_unattended_vault_unlock,
        ),
        vault_idle_lock_max_minutes: merge_field(
            base.vault_idle_lock_max_minutes,
            overlay.vault_idle_lock_max_minutes,
        ),
        lock_vault_on_screen_lock: merge_field(
            base.lock_vault_on_screen_lock,
            overlay.lock_vault_on_screen_lock,
        ),
        forbid_script_secrets: merge_field(
            base.forbid_script_secrets,
            overlay.forbid_script_secrets,
        ),
        forbid_script_triggers: merge_field(
            base.forbid_script_triggers,
            overlay.forbid_script_triggers,
        ),
        forbid_keepass_sources: merge_field(
            base.forbid_keepass_sources,
            overlay.forbid_keepass_sources,
        ),
        forbid_bitwarden_cli_source: merge_field(
            base.forbid_bitwarden_cli_source,
            overlay.forbid_bitwarden_cli_source,
        ),
        bitwarden_cli_path: merge_field(base.bitwarden_cli_path, overlay.bitwarden_cli_path),
        forbid_unattended_external_sources: merge_field(
            base.forbid_unattended_external_sources,
            overlay.forbid_unattended_external_sources,
        ),
        ssh_forbid_legacy_algorithms: merge_field(
            base.ssh_forbid_legacy_algorithms,
            overlay.ssh_forbid_legacy_algorithms,
        ),
        ssh_allowed_profiles: merge_field(base.ssh_allowed_profiles, overlay.ssh_allowed_profiles),
        updates_enabled: merge_field(base.updates_enabled, overlay.updates_enabled),
        update_check_interval_hours: merge_field(
            base.update_check_interval_hours,
            overlay.update_check_interval_hours,
        ),
        escape_strict_mode: merge_field(base.escape_strict_mode, overlay.escape_strict_mode),
        terminal_scrollback_max_lines: merge_field(
            base.terminal_scrollback_max_lines,
            overlay.terminal_scrollback_max_lines,
        ),
        close_tab_on_disconnect: merge_field(
            base.close_tab_on_disconnect,
            overlay.close_tab_on_disconnect,
        ),
        connect_confirm_above: merge_field(
            base.connect_confirm_above,
            overlay.connect_confirm_above,
        ),
        ssh_host_key: SshHostKeySettings {
            tofu: merge_field(base.ssh_host_key.tofu, overlay.ssh_host_key.tofu),
            strict_kex_required: merge_field(
                base.ssh_host_key.strict_kex_required,
                overlay.ssh_host_key.strict_kex_required,
            ),
            allow_legacy_hostkey_algos: merge_field(
                base.ssh_host_key.allow_legacy_hostkey_algos,
                overlay.ssh_host_key.allow_legacy_hostkey_algos,
            ),
        },
        ssh_ca_hosts_require_certificate: merge_field(
            base.ssh_ca_hosts_require_certificate,
            overlay.ssh_ca_hosts_require_certificate,
        ),
        ssh_known_hosts_files: with_new_paths(
            base.ssh_known_hosts_files,
            overlay.ssh_known_hosts_files,
        ),
        protocol_profiles,
    }
}

/// Admits one provided protocol profile into `provided`, reporting under `key` of `source` a
/// profile that did not parse (`unparsed` describes it), each key no unit knows and a refusal.
fn admit_provided(
    provided: &mut ProvidedProfiles,
    parsed: Result<ParsedProfile, String>,
    source: &str,
    key: &str,
    unparsed: &str,
    issues: &mut Vec<PolicyIssue>,
) {
    let (profile, unknown) = match parsed {
        Ok(parsed) => parsed,
        Err(reason) => {
            PolicyIssue::record(
                issues,
                source,
                key,
                unparsed,
                format!("protocol profile not provided: {reason}"),
            );
            return;
        }
    };
    let value = format!("{} ({})", profile.name(), profile.id().0);
    for unknown in unknown {
        PolicyIssue::record(
            issues,
            source,
            key,
            value.as_str(),
            format!("unknown protocol profile key `{unknown}`"),
        );
    }
    if let Err(reason) = provided.admit(profile) {
        PolicyIssue::record(
            issues,
            source,
            key,
            value,
            format!("protocol profile not provided: {reason}"),
        );
    }
}

/// Reads the `[[protocol_profiles]]` tables of a policy file; each entry is admitted or reported
/// on its own.
fn toml_protocol_profiles(
    table: &mut toml::Table,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
) -> ProvidedProfiles {
    let mut provided = ProvidedProfiles::default();
    let Some(value) = table.remove("protocol_profiles") else {
        return provided;
    };
    let toml::Value::Array(entries) = value else {
        PolicyIssue::record(
            issues,
            source,
            "protocol_profiles",
            toml_value_display(&value),
            "expected an array of tables ([[protocol_profiles]])",
        );
        return provided;
    };
    for (index, entry) in entries.into_iter().enumerate() {
        let key = format!("protocol_profiles #{}", index + 1);
        let (parsed, unparsed) = match entry {
            toml::Value::Table(entry) => {
                let name = entry
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                (ProvidedProfile::from_table(entry), name)
            }
            other => (
                Err("expected a table".to_owned()),
                toml_value_display(&other),
            ),
        };
        admit_provided(&mut provided, parsed, source, &key, &unparsed, issues);
    }
    provided
}

/// [`AdminPolicy`] field names as they appear as TOML keys (the struct's
/// field names verbatim - no `#[serde(rename)]` on it). Any top-level key
/// in a policy TOML file outside this list is unknown (e.g. a typo) and
/// reported via [`PolicyIssue`] rather than silently ignored.
const KNOWN_TOML_KEYS: &[&str] = &[
    "theme",
    "window_mode",
    "update_mode",
    "session_logging_default",
    "osc52_policy",
    "local_api_enabled",
    "proxy",
    "log_level",
    "graphics_backend",
    "pkcs11_module_path",
    "rdp_clipboard",
    "rdp_drive_redirection",
    "rdp_smartcard_redirection",
    "rdp_smartcard_nla_fallback",
    "rdp_webauthn_redirection",
    "rdp_webauthn_prompt",
    "rdp_webauthn_allowed_sites",
    "rdp_audio_output",
    "rdp_h264",
    "rdp_h264_library",
    "rdp_gateway_required",
    "rdp_gateway_host_locked",
    "rdp_allow_tls_only",
    "ssh_port_forwarding",
    "ssh_non_loopback_binds",
    "ssh_agent_forwarding",
    "ssh_x11_forwarding",
    "local_shell_sessions",
    "ssh_port_knocking",
    "forbid_changed_identity_update",
    "forbid_unattended_vault_unlock",
    "vault_idle_lock_max_minutes",
    "lock_vault_on_screen_lock",
    "forbid_script_secrets",
    "forbid_script_triggers",
    "forbid_keepass_sources",
    "forbid_bitwarden_cli_source",
    "bitwarden_cli_path",
    "forbid_unattended_external_sources",
    "ssh_forbid_legacy_algorithms",
    "ssh_allowed_profiles",
    "updates_enabled",
    "update_check_interval_hours",
    "escape_strict_mode",
    "terminal_scrollback_max_lines",
    "connect_confirm_above",
    "close_tab_on_disconnect",
    "ssh_host_key_tofu",
    "ssh_strict_kex_required",
    "ssh_allow_legacy_host_key_algorithms",
    "ssh_known_hosts_files",
    "ssh_ca_hosts_require_certificate",
    "protocol_profiles",
];

fn toml_value_display(value: &toml::Value) -> String {
    value.to_string()
}

/// Removes `key` from `table` and deserializes it into `T`, recording a
/// [`PolicyIssue`] (and leaving the field `None`) rather than failing the
/// whole file when the value doesn't match `T`'s shape (e.g. an unknown
/// enum variant, or a `LogLevel` spelled in the wrong case).
fn toml_field<T>(
    table: &mut toml::Table,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
    key: &str,
) -> Option<T>
where
    T: serde::de::DeserializeOwned,
{
    let value = table.remove(key)?;
    let display = toml_value_display(&value);
    match value.try_into::<T>() {
        Ok(parsed) => Some(parsed),
        Err(err) => {
            PolicyIssue::record(issues, source, key, display, err.to_string());
            None
        }
    }
}

/// Decodes `graphics_backend` by its exact policy name. The user settings file reads an unknown
/// backend as automatic, but a policy value that is not understood must stay unmanaged and be
/// reported, so this does not go through the serde decoding.
fn toml_graphics_backend(
    table: &mut toml::Table,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
) -> Option<GraphicsBackend> {
    let name = toml_field::<String>(table, issues, source, "graphics_backend")?;
    let parsed = GraphicsBackend::from_policy_name(&name);
    if parsed.is_none() {
        PolicyIssue::record(
            issues,
            source,
            "graphics_backend",
            name,
            "unrecognized value (accepted values are Auto, Direct3D12, Vulkan, OpenGl, Software)",
        );
    }
    parsed
}

/// TOML counterpart of `map_registry_policy`'s `Auto` handling: decodes
/// `update_mode`, then re-validates any `Auto` variant's `install_window`
/// through the same [`TimeWindow::try_new`] range check the registry path
/// uses, since `start_hour`/`start_minute`/etc. deserializing as valid `u8`s
/// (0-255) does not mean they are valid wall-clock components (0-23/0-59).
fn toml_update_mode(
    table: &mut toml::Table,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
) -> Option<UpdateMode> {
    match toml_field::<UpdateMode>(table, issues, source, "update_mode")? {
        UpdateMode::Notify => Some(UpdateMode::Notify),
        UpdateMode::Auto { install_window } => match TimeWindow::try_new(
            install_window.start_hour as u32,
            install_window.start_minute as u32,
            install_window.end_hour as u32,
            install_window.end_minute as u32,
        ) {
            Ok(checked) => Some(UpdateMode::Auto {
                install_window: checked.with_days(install_window.days),
            }),
            Err(err) => {
                PolicyIssue::record(
                    issues,
                    source,
                    "update_mode.install_window",
                    format!("{install_window:?}"),
                    err.to_string(),
                );
                None
            }
        },
    }
}

/// TOML counterpart of `map_registry_policy`'s `Custom` proxy handling:
/// decodes `proxy`, then rejects a `Custom` variant with an empty host or an
/// invalid port (`0`, matching [`validate_port`]) instead of accepting it
/// as-is.
fn toml_proxy_mode(
    table: &mut toml::Table,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
) -> Option<ProxyMode> {
    match toml_field::<ProxyMode>(table, issues, source, "proxy")? {
        ProxyMode::System => Some(ProxyMode::System),
        ProxyMode::Custom(config) => {
            if config.host.trim().is_empty() {
                PolicyIssue::record(
                    issues,
                    source,
                    "proxy.host",
                    config.host.clone(),
                    "ProxyMode=Custom requires a non-empty host",
                );
                return None;
            }
            if let Err(err) = config.validate() {
                PolicyIssue::record(issues, source, "proxy", String::new(), err.to_string());
                return None;
            }
            match validate_port(config.port as u32) {
                Ok(port) => Some(ProxyMode::Custom(ProxyConfig { port, ..config })),
                Err(reason) => {
                    PolicyIssue::record(
                        issues,
                        source,
                        "proxy.port",
                        config.port.to_string(),
                        reason,
                    );
                    None
                }
            }
        }
    }
}

/// Builds an [`AdminPolicy`] from an already-parsed TOML table: unknown
/// top-level keys and per-field decode/validation failures are each
/// reported as a [`PolicyIssue`] and leave that field unmanaged, without
/// discarding the rest of the table's valid keys.
fn build_admin_policy_from_toml(
    mut table: toml::Table,
    source: &str,
) -> (AdminPolicy, Vec<PolicyIssue>) {
    let mut issues = Vec::new();

    let unknown_keys: Vec<String> = table
        .keys()
        .filter(|key| !KNOWN_TOML_KEYS.contains(&key.as_str()))
        .cloned()
        .collect();
    for key in unknown_keys {
        let value = table.get(&key).map(toml_value_display).unwrap_or_default();
        PolicyIssue::record(&mut issues, source, &key, value, "unknown admin policy key");
    }

    let theme = toml_field::<ThemeChoice>(&mut table, &mut issues, source, "theme");
    let window_mode = toml_field::<WindowMode>(&mut table, &mut issues, source, "window_mode");
    let update_mode = toml_update_mode(&mut table, &mut issues, source);
    let session_logging_default =
        toml_field::<bool>(&mut table, &mut issues, source, "session_logging_default");
    let osc52_policy = toml_field::<Osc52Policy>(&mut table, &mut issues, source, "osc52_policy");
    let local_api_enabled =
        toml_field::<bool>(&mut table, &mut issues, source, "local_api_enabled");
    let proxy = toml_proxy_mode(&mut table, &mut issues, source);
    let log_level = toml_field::<LogLevel>(&mut table, &mut issues, source, "log_level");
    let graphics_backend = toml_graphics_backend(&mut table, &mut issues, source);
    let pkcs11_module_path =
        toml_field::<PathBuf>(&mut table, &mut issues, source, "pkcs11_module_path")
            .and_then(|path| absolute_library(path, &mut issues, source, "pkcs11_module_path"))
            .map(Some);
    let rdp_clipboard = toml_field::<bool>(&mut table, &mut issues, source, "rdp_clipboard");
    let rdp_drive_redirection =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_drive_redirection");
    let rdp_smartcard_redirection =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_smartcard_redirection");
    let rdp_smartcard_nla_fallback = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "rdp_smartcard_nla_fallback",
    );
    let rdp_webauthn_redirection =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_webauthn_redirection");
    let rdp_webauthn_prompt =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_webauthn_prompt");
    let rdp_webauthn_allowed_sites = toml_field::<Vec<String>>(
        &mut table,
        &mut issues,
        source,
        "rdp_webauthn_allowed_sites",
    );
    if let Some(sites) = &rdp_webauthn_allowed_sites {
        record_rejected_sites(&mut issues, source, "rdp_webauthn_allowed_sites", sites);
    }
    let rdp_audio_output = toml_field::<bool>(&mut table, &mut issues, source, "rdp_audio_output");
    let rdp_h264 = toml_field::<bool>(&mut table, &mut issues, source, "rdp_h264");
    let rdp_h264_library =
        toml_field::<PathBuf>(&mut table, &mut issues, source, "rdp_h264_library")
            .and_then(|path| absolute_library(path, &mut issues, source, "rdp_h264_library"));
    let rdp_gateway_required =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_gateway_required");
    let rdp_gateway_host_locked =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_gateway_host_locked");
    let rdp_allow_tls_only =
        toml_field::<bool>(&mut table, &mut issues, source, "rdp_allow_tls_only");
    let ssh_port_forwarding =
        toml_field::<bool>(&mut table, &mut issues, source, "ssh_port_forwarding");
    let ssh_non_loopback_binds =
        toml_field::<bool>(&mut table, &mut issues, source, "ssh_non_loopback_binds");
    let ssh_agent_forwarding =
        toml_field::<bool>(&mut table, &mut issues, source, "ssh_agent_forwarding");
    let ssh_x11_forwarding =
        toml_field::<bool>(&mut table, &mut issues, source, "ssh_x11_forwarding");
    let local_shell_sessions =
        toml_field::<bool>(&mut table, &mut issues, source, "local_shell_sessions");
    let ssh_port_knocking =
        toml_field::<bool>(&mut table, &mut issues, source, "ssh_port_knocking");

    let forbid_changed_identity_update = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "forbid_changed_identity_update",
    );
    let forbid_unattended_vault_unlock = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "forbid_unattended_vault_unlock",
    );
    let vault_idle_lock_max_minutes = toml_field::<u32>(
        &mut table,
        &mut issues,
        source,
        "vault_idle_lock_max_minutes",
    )
    .and_then(|minutes| match validate_vault_idle_lock_max(minutes) {
        Ok(minutes) => Some(minutes),
        Err(reason) => {
            PolicyIssue::record(
                &mut issues,
                source,
                "vault_idle_lock_max_minutes",
                minutes.to_string(),
                reason,
            );
            None
        }
    });
    let lock_vault_on_screen_lock =
        toml_field::<bool>(&mut table, &mut issues, source, "lock_vault_on_screen_lock");
    let forbid_script_secrets =
        toml_field::<bool>(&mut table, &mut issues, source, "forbid_script_secrets");
    let forbid_script_triggers =
        toml_field::<bool>(&mut table, &mut issues, source, "forbid_script_triggers");
    let forbid_keepass_sources =
        toml_field::<bool>(&mut table, &mut issues, source, "forbid_keepass_sources");
    let forbid_bitwarden_cli_source = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "forbid_bitwarden_cli_source",
    );
    let bitwarden_cli_path =
        toml_field::<PathBuf>(&mut table, &mut issues, source, "bitwarden_cli_path")
            .and_then(|path| absolute_library(path, &mut issues, source, "bitwarden_cli_path"));
    let forbid_unattended_external_sources = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "forbid_unattended_external_sources",
    );
    let ssh_forbid_legacy_algorithms = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "ssh_forbid_legacy_algorithms",
    );
    let ssh_allowed_profiles = toml_field::<Vec<SshConfigProfileId>>(
        &mut table,
        &mut issues,
        source,
        "ssh_allowed_profiles",
    )
    .map(dedup_profile_ids);

    let updates_enabled = toml_field::<bool>(&mut table, &mut issues, source, "updates_enabled");
    let update_check_interval_hours = toml_field::<u32>(
        &mut table,
        &mut issues,
        source,
        "update_check_interval_hours",
    )
    .and_then(|hours| match validate_check_interval_hours(hours) {
        Ok(hours) => Some(hours),
        Err(reason) => {
            PolicyIssue::record(
                &mut issues,
                source,
                "update_check_interval_hours",
                hours.to_string(),
                reason,
            );
            None
        }
    });

    let escape_strict_mode =
        toml_field::<bool>(&mut table, &mut issues, source, "escape_strict_mode");
    let terminal_scrollback_max_lines = toml_field::<u32>(
        &mut table,
        &mut issues,
        source,
        "terminal_scrollback_max_lines",
    )
    .and_then(|lines| match validate_scrollback_cap(lines) {
        Ok(lines) => Some(lines),
        Err(reason) => {
            PolicyIssue::record(
                &mut issues,
                source,
                "terminal_scrollback_max_lines",
                lines.to_string(),
                reason,
            );
            None
        }
    });

    let close_tab_on_disconnect =
        toml_field::<bool>(&mut table, &mut issues, source, "close_tab_on_disconnect");
    let connect_confirm_above =
        toml_field::<u32>(&mut table, &mut issues, source, "connect_confirm_above").and_then(
            |sessions| match validate_connect_confirm_above(sessions) {
                Ok(sessions) => Some(sessions),
                Err(reason) => {
                    PolicyIssue::record(
                        &mut issues,
                        source,
                        "connect_confirm_above",
                        sessions.to_string(),
                        reason,
                    );
                    None
                }
            },
        );

    let ssh_host_key = SshHostKeySettings {
        tofu: toml_field::<bool>(&mut table, &mut issues, source, "ssh_host_key_tofu"),
        strict_kex_required: toml_field::<bool>(
            &mut table,
            &mut issues,
            source,
            "ssh_strict_kex_required",
        ),
        allow_legacy_hostkey_algos: toml_field::<bool>(
            &mut table,
            &mut issues,
            source,
            "ssh_allow_legacy_host_key_algorithms",
        ),
    };
    let ssh_ca_hosts_require_certificate = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "ssh_ca_hosts_require_certificate",
    );
    let ssh_known_hosts_files =
        toml_field::<Vec<PathBuf>>(&mut table, &mut issues, source, "ssh_known_hosts_files")
            .map(|paths| absolute_paths(paths, &mut issues, source, "ssh_known_hosts_files"))
            .unwrap_or_default();
    let protocol_profiles = toml_protocol_profiles(&mut table, &mut issues, source);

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
            rdp_h264_library,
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
            ssh_host_key,
            ssh_ca_hosts_require_certificate,
            ssh_known_hosts_files,
            protocol_profiles,
        },
        issues,
    )
}

/// Drops repeated ids, keeping the first occurrence of each.
fn dedup_profile_ids(ids: Vec<SshConfigProfileId>) -> Vec<SshConfigProfileId> {
    let mut seen = Vec::with_capacity(ids.len());
    for id in ids {
        if !seen.contains(&id) {
            seen.push(id);
        }
    }
    seen
}

/// Parses one policy TOML file's contents into an [`AdminPolicy`] plus any
/// [`PolicyIssue`]s found along the way. Every field is independently
/// optional (missing key -> `None`, not an error), matching the "absent
/// means unmanaged" convention. Only returns `Err` when `raw` is not valid
/// TOML at all (structural parse failure) - a present-but-invalid value for
/// a known key is instead reported as a [`PolicyIssue`] so the rest of the
/// file's valid keys still apply. `source` (the file path, as displayed)
/// identifies the file in each [`PolicyIssue`].
fn parse_policy_toml(
    raw: &str,
    source: &str,
) -> Result<(AdminPolicy, Vec<PolicyIssue>), toml::de::Error> {
    let table: toml::Table = toml::from_str(raw)?;
    Ok(build_admin_policy_from_toml(table, source))
}

/// Reads every `*.toml` file directly under `dir`, parses each with
/// [`parse_policy_toml`], and merges them in lexicographic filename order
/// (later files override earlier ones for any field both set) into one
/// [`AdminPolicy`], collecting every file's [`PolicyIssue`]s along the way.
/// A missing `dir` resolves to an empty (no-op) policy, not an error. A
/// file that cannot be read or fails to parse as TOML at all is skipped and
/// reported as a [`PolicyIssue`] rather than aborting the whole load; a file that parses but has
/// individual invalid/unknown keys still contributes its other valid keys.
/// No ownership or mode check is performed here - see
/// [`load_from_directory`] for the unix entry point that adds them. `pub`
/// (and not `cfg(unix)`-gated) so the Linux reader's I/O is unit-testable by
/// pointing it at a tempdir on any host OS, per this item's testability
/// requirement.
pub fn merge_policy_files(dir: &Path) -> (AdminPolicy, Vec<PolicyIssue>) {
    merge_policy_files_checked(dir, &|_| None)
}

/// [`merge_policy_files`] with a per-file trust gate: `untrusted` returns
/// `Some(reason)` for a file that must not be honored, which is then skipped
/// and reported as a [`PolicyIssue`] (and a warning) naming the file, while
/// the remaining files still apply.
fn merge_policy_files_checked(
    dir: &Path,
    untrusted: &dyn Fn(&Path) -> Option<String>,
) -> (AdminPolicy, Vec<PolicyIssue>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return (AdminPolicy::default(), Vec::new()),
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    let mut policy = AdminPolicy::default();
    let mut issues = Vec::new();

    for path in paths {
        let source = path.display().to_string();
        if let Some(reason) = untrusted(&path) {
            PolicyIssue::record_untrusted(&mut issues, source, "policy file", reason);
            continue;
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) => {
                PolicyIssue::record_unusable(
                    &mut issues,
                    source,
                    "policy file",
                    format!("cannot be read: {err}"),
                );
                continue;
            }
        };
        match parse_policy_toml(&raw, &source) {
            Ok((overlay, mut file_issues)) => {
                issues.append(&mut file_issues);
                policy = merge_admin_policy(policy, overlay, &source, &mut issues);
            }
            Err(err) => PolicyIssue::record_unusable(
                &mut issues,
                source,
                "policy file",
                format!("not valid TOML: {}", err.message()),
            ),
        }
    }

    (policy, issues)
}

/// Mode bits that let someone other than the owner change a path: group
/// write and world write. Any of them set makes a policy path untrusted.
#[cfg(unix)]
const GROUP_OR_WORLD_WRITABLE: u32 = 0o022;

/// Why `meta` cannot be trusted as a policy path, or `None` when it is of
/// the expected type (`type_ok`, described by `expected` for the message),
/// owned by root (uid 0) and not group- or world-writable. Unix-only - these
/// ownership and mode bits have no equivalent on Windows, which uses the
/// registry instead of a filesystem policy directory.
#[cfg(unix)]
fn untrusted_reason(meta: &std::fs::Metadata, type_ok: bool, expected: &str) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    if !type_ok {
        Some(format!("not {expected}"))
    } else if meta.uid() != 0 {
        Some(format!("not owned by root (uid {})", meta.uid()))
    } else if meta.mode() & GROUP_OR_WORLD_WRITABLE != 0 {
        Some(format!(
            "writable by group or others (mode {:04o})",
            meta.mode() & 0o7777
        ))
    } else {
        None
    }
}

/// unix entry point: honors `dir` only when it exists, is a directory owned
/// by root and is not group- or world-writable (best-effort - see module
/// docs and `docs/dev/security-model.md`). Within a trusted
/// directory each `*.toml` file must also be a regular file owned by root
/// and not group- or world-writable; a file that is not is skipped
/// individually, so one bad file does not drop the rest of the policy.
/// Anything ignored is logged and reported as a [`PolicyIssue`], never
/// silently treated as "no policy".
#[cfg(unix)]
pub fn load_from_directory(dir: &Path) -> (AdminPolicy, Vec<PolicyIssue>) {
    if !dir.exists() {
        return (AdminPolicy::default(), Vec::new());
    }
    // `metadata` follows symlinks, so this checks the directory that is
    // actually read, not a link to it.
    let dir_reason = match std::fs::metadata(dir) {
        Ok(meta) => untrusted_reason(&meta, meta.is_dir(), "a directory"),
        Err(err) => Some(format!("cannot read directory metadata: {err}")),
    };
    if let Some(reason) = dir_reason {
        let mut issues = Vec::new();
        PolicyIssue::record_untrusted(
            &mut issues,
            dir.display().to_string(),
            "policy directory",
            reason,
        );
        return (AdminPolicy::default(), issues);
    }
    merge_policy_files_checked(dir, &|path| match std::fs::symlink_metadata(path) {
        Ok(meta) => untrusted_reason(&meta, meta.is_file(), "a regular file"),
        Err(err) => Some(format!("cannot read file metadata: {err}")),
    })
}

/// Reads a single named value from an admin policy source, abstracted so
/// [`map_registry_policy`] is unit-testable with a mock source that never
/// touches the real registry.
#[cfg(any(windows, test))]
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
#[cfg(any(windows, test))]
pub(crate) type SubkeyValue = (String, Result<String, ValueKind>);

/// The policy subkey whose values each hold one provided protocol profile.
#[cfg(any(windows, test))]
const PROTOCOL_PROFILES_SUBKEY: &str = "ProtocolProfiles";

/// The policy subkey whose values each name one more known_hosts file.
#[cfg(any(windows, test))]
const SSH_KNOWN_HOSTS_SUBKEY: &str = "SshKnownHostsFiles";

/// The registry type of a policy value, so a value of the wrong type is reported
/// instead of looking absent.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueKind {
    Missing,
    Dword,
    String,
    Other,
    /// Reading the value failed (for example access denied), so it may exist.
    Unreadable,
}

#[cfg(any(windows, test))]
impl ValueKind {
    /// Maps a failed registry value read: only a genuinely absent value is `Missing`.
    fn from_read_error(err: &std::io::Error) -> Self {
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
#[cfg(any(windows, test))]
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

#[cfg(any(windows, test))]
fn registry_string(
    source: &dyn PolicySource,
    issues: &mut Vec<PolicyIssue>,
    name: &str,
) -> Option<String> {
    registry_typed(source, issues, name, ValueKind::String, |source, name| {
        source.string(name)
    })
}

#[cfg(any(windows, test))]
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
#[cfg(any(windows, test))]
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
#[cfg(any(windows, test))]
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
#[cfg(any(windows, test))]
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

/// Reports every entry of a site list that [`SiteAllowlist`] drops, so the administrator sees
/// why a site is refused. The list itself stays as written; the effective settings re-validate it.
/// `path` when it is absolute; a relative path would depend on the working directory of the
/// process loading the library, so it is reported and left unmanaged.
fn absolute_library(
    path: PathBuf,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
    key: &str,
) -> Option<PathBuf> {
    if path.is_absolute() {
        return Some(path);
    }
    PolicyIssue::record(
        issues,
        source,
        key,
        path.display().to_string(),
        "not an absolute path; the setting is ignored",
    );
    None
}

/// The absolute paths of `paths`, each once; every other entry is reported under `key` and
/// left out while the rest still apply.
fn absolute_paths(
    paths: Vec<PathBuf>,
    issues: &mut Vec<PolicyIssue>,
    source: &str,
    key: &str,
) -> Vec<PathBuf> {
    let mut kept = Vec::with_capacity(paths.len());
    for path in paths {
        if !path.is_absolute() {
            PolicyIssue::record(
                issues,
                source,
                key,
                path.display().to_string(),
                "not an absolute path; the entry is ignored",
            );
        } else if !kept.contains(&path) {
            kept.push(path);
        }
    }
    kept
}

/// `base` followed by the paths of `overlay` it does not list yet.
fn with_new_paths(mut base: Vec<PathBuf>, overlay: Vec<PathBuf>) -> Vec<PathBuf> {
    for path in overlay {
        if !base.contains(&path) {
            base.push(path);
        }
    }
    base
}

fn record_rejected_sites(
    issues: &mut Vec<PolicyIssue>,
    source: &str,
    key: &str,
    entries: &[String],
) {
    for rejected in SiteAllowlist::parse(entries).1 {
        PolicyIssue::record(
            issues,
            source,
            key,
            rejected.entry,
            format!("{}; the entry is ignored", rejected.reason),
        );
    }
}

/// Reads a comma-separated list of sites. A blank value is an empty list, which allows no site.
#[cfg(any(windows, test))]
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
#[cfg(any(windows, test))]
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
#[cfg(any(windows, test))]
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

#[cfg(any(windows, test))]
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

#[cfg(any(windows, test))]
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

#[cfg(any(windows, test))]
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
/// `RdpH264` (DWORD, 0 turns the graphics pipeline with H.264 off; likewise), `RdpH264Library`
/// (string, an absolute path to Cisco's OpenH264 library; empty leaves it unmanaged),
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
/// rejected), `CloseTabOnDisconnect` (DWORD, 1 closes session tabs once disconnected, 0 locks that
/// off; other values are rejected), `SshHostKeyTofu` (DWORD, 0 refuses unknown SSH hosts, 1
/// locks the prompt on), `SshStrictKexRequired` (DWORD, 1 refuses servers without strict KEX)
/// and `SshAllowLegacyHostKeyAlgorithms` (DWORD, 0 forbids legacy host key algorithms, 1 allows
/// them); other values of the three are rejected.
#[cfg(any(windows, test))]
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
    let rdp_h264_library = registry_string(source, &mut issues, "RdpH264Library")
        .filter(|value| !value.is_empty())
        .and_then(|value| {
            absolute_library(
                PathBuf::from(value),
                &mut issues,
                "registry",
                "RdpH264Library",
            )
        });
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
            rdp_h264_library,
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
#[cfg(any(windows, test))]
fn registry_open_issues(key_path: &str, err: &std::io::Error) -> Vec<PolicyIssue> {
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
mod windows_io {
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

#[cfg(test)]
mod tests {
    use super::super::user_settings::Weekday;
    use super::*;
    use crate::model::{ProfileProtocol, ProtocolProfileId};
    use std::collections::HashMap;

    struct MockSource {
        strings: HashMap<&'static str, String>,
        dwords: HashMap<&'static str, u32>,
    }

    impl PolicySource for MockSource {
        fn kind(&self, name: &str) -> ValueKind {
            if self.strings.contains_key(name) {
                ValueKind::String
            } else if self.dwords.contains_key(name) {
                ValueKind::Dword
            } else {
                ValueKind::Missing
            }
        }

        fn string(&self, name: &str) -> Option<String> {
            self.strings.get(name).cloned()
        }

        fn dword(&self, name: &str) -> Option<u32> {
            self.dwords.get(name).copied()
        }
    }

    #[test]
    fn unreadable_value_is_reported_and_not_mapped() {
        struct Denied;
        impl PolicySource for Denied {
            fn kind(&self, name: &str) -> ValueKind {
                match name {
                    "LocalApiEnabled" => ValueKind::Unreadable,
                    "Theme" => ValueKind::String,
                    _ => ValueKind::Missing,
                }
            }
            fn string(&self, _: &str) -> Option<String> {
                Some("Dark".to_string())
            }
            fn dword(&self, _: &str) -> Option<u32> {
                Some(1)
            }
        }

        let (policy, issues) = map_registry_policy(&Denied);

        assert_eq!(policy.theme, Some(ThemeChoice::Dark));
        assert_eq!(policy.local_api_enabled, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].source, "registry");
        assert_eq!(issues[0].key, "LocalApiEnabled");
        assert!(issues[0].reason.contains("could not be read"));
    }

    #[test]
    fn value_read_errors_classify_only_not_found_as_missing() {
        use std::io::{Error, ErrorKind};

        assert_eq!(
            ValueKind::from_read_error(&Error::from(ErrorKind::NotFound)),
            ValueKind::Missing
        );
        for kind in [ErrorKind::PermissionDenied, ErrorKind::Other] {
            assert_eq!(
                ValueKind::from_read_error(&Error::from(kind)),
                ValueKind::Unreadable
            );
        }
    }

    #[test]
    fn key_open_errors_report_everything_but_not_found() {
        use std::io::{Error, ErrorKind};

        let key = r"Software\Policies\Transitus";
        assert!(registry_open_issues(key, &Error::from(ErrorKind::NotFound)).is_empty());

        let issues = registry_open_issues(key, &Error::from(ErrorKind::PermissionDenied));
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].source, "registry");
        assert_eq!(issues[0].key, key);
        assert!(issues[0].reason.starts_with("policy key cannot be opened"));
    }

    #[test]
    fn map_registry_policy_reads_only_present_values() {
        let source = MockSource {
            strings: HashMap::from([("Theme", "Dark".to_string())]),
            dwords: HashMap::new(),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.theme, Some(ThemeChoice::Dark));
        assert_eq!(policy.window_mode, None);
        assert_eq!(policy.local_api_enabled, None);
        assert!(issues.is_empty());
    }

    #[test]
    fn map_registry_policy_maps_every_field() {
        let module = if cfg!(windows) {
            r"C:\OpenSC\opensc-pkcs11.dll"
        } else {
            "/usr/lib/opensc-pkcs11.so"
        };
        let source = MockSource {
            strings: HashMap::from([
                ("Theme", "Light".to_string()),
                ("WindowMode", "SessionList".to_string()),
                ("UpdateMode", "Auto".to_string()),
                ("Osc52Policy", "Allow".to_string()),
                ("ProxyMode", "Custom".to_string()),
                ("ProxyKind", "Socks".to_string()),
                ("ProxyHost", "proxy.example".to_string()),
                ("LogLevel", "Trace".to_string()),
                ("GraphicsBackend", "Vulkan".to_string()),
                ("Pkcs11ModulePath", module.to_string()),
            ]),
            dwords: HashMap::from([
                ("UpdateInstallWindowStartHour", 1),
                ("UpdateInstallWindowStartMinute", 30),
                ("UpdateInstallWindowEndHour", 3),
                ("UpdateInstallWindowEndMinute", 0),
                ("SessionLoggingDefault", 1),
                ("LocalApiEnabled", 1),
                ("ProxyPort", 1080),
            ]),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.theme, Some(ThemeChoice::Light));
        assert_eq!(policy.window_mode, Some(WindowMode::SessionList));
        assert_eq!(
            policy.update_mode,
            Some(UpdateMode::Auto {
                install_window: TimeWindow {
                    start_hour: 1,
                    start_minute: 30,
                    end_hour: 3,
                    end_minute: 0,
                    days: Weekdays::ALL,
                }
            })
        );
        assert_eq!(policy.session_logging_default, Some(true));
        assert_eq!(policy.osc52_policy, Some(Osc52Policy::Allow));
        assert_eq!(policy.local_api_enabled, Some(true));
        assert_eq!(
            policy.proxy,
            Some(ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "proxy.example".into(),
                port: 1080,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            }))
        );
        assert_eq!(policy.log_level, Some(LogLevel::Trace));
        assert_eq!(policy.graphics_backend, Some(GraphicsBackend::Vulkan));
        assert_eq!(policy.pkcs11_module_path, Some(Some(PathBuf::from(module))));
        assert!(issues.is_empty());
    }

    #[test]
    fn rdp_channel_switches_map_from_registry_dwords_and_toml_booleans() {
        let source = MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpClipboard", 0), ("RdpDriveRedirection", 1)]),
        };
        let (policy, issues) = map_registry_policy(&source);
        assert_eq!(policy.rdp_clipboard, Some(false));
        assert_eq!(policy.rdp_drive_redirection, Some(true));
        assert!(issues.is_empty());
        let (absent, _) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::new(),
        });
        assert_eq!(
            (absent.rdp_clipboard, absent.rdp_drive_redirection),
            (None, None)
        );

        let (policy, issues) = parse_policy_toml(
            "rdp_drive_redirection = false\nrdp_clipboard = \"no\"\n",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.rdp_drive_redirection, Some(false));
        assert_eq!(
            policy.rdp_clipboard, None,
            "an invalid value stays unmanaged"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "rdp_clipboard");
    }

    /// The smart card switch maps like the other RDP channel switches.
    #[test]
    fn rdp_smartcard_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpSmartCardRedirection", 0)]),
        });
        assert_eq!(policy.rdp_smartcard_redirection, Some(false));
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("rdp_smartcard_redirection = false\n", "test.toml").expect("toml");
        assert_eq!(policy.rdp_smartcard_redirection, Some(false));
        assert!(issues.is_empty(), "a known key");
        let merged = merge_admin_policy(
            policy,
            AdminPolicy {
                rdp_smartcard_redirection: Some(true),
                ..AdminPolicy::default()
            },
            "test.toml",
            &mut Vec::new(),
        );
        assert_eq!(merged.rdp_smartcard_redirection, Some(true));
    }

    #[test]
    fn rdp_webauthn_switches_map_from_a_registry_dword_and_a_toml_boolean() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpWebAuthnRedirection", 0), ("RdpWebAuthnPrompt", 1)]),
        });
        assert_eq!(policy.rdp_webauthn_redirection, Some(false));
        assert_eq!(policy.rdp_webauthn_prompt, Some(true));
        assert_eq!(policy.rdp_smartcard_redirection, None);
        assert!(issues.is_empty());
        let (policy, issues) = parse_policy_toml(
            "rdp_webauthn_redirection = false\nrdp_webauthn_prompt = true\n",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.rdp_webauthn_redirection, Some(false));
        assert_eq!(policy.rdp_webauthn_prompt, Some(true));
        assert!(issues.is_empty(), "known keys");
    }

    /// The smart card NLA fallback switch maps like the RDP channel switches and is its
    /// own field (turning it off leaves smart card redirection alone).
    #[test]
    fn rdp_smartcard_nla_fallback_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpSmartCardNlaFallback", 0)]),
        });
        assert_eq!(policy.rdp_smartcard_nla_fallback, Some(false));
        assert_eq!(policy.rdp_smartcard_redirection, None);
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("rdp_smartcard_nla_fallback = false\n", "test.toml").expect("toml");
        assert_eq!(policy.rdp_smartcard_nla_fallback, Some(false));
        assert!(issues.is_empty(), "a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(merged.rdp_smartcard_nla_fallback, Some(false));
    }

    #[test]
    fn rdp_audio_output_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpAudioOutput", 0)]),
        });
        assert_eq!(policy.rdp_audio_output, Some(false));
        assert_eq!(policy.rdp_clipboard, None);
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("rdp_audio_output = false\n", "test.toml").expect("toml");
        assert_eq!(policy.rdp_audio_output, Some(false));
        assert!(issues.is_empty(), "a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(merged.rdp_audio_output, Some(false));
        let merged = merge_admin_policy(
            merged,
            AdminPolicy {
                rdp_audio_output: Some(true),
                ..AdminPolicy::default()
            },
            "test.toml",
            &mut Vec::new(),
        );
        assert_eq!(merged.rdp_audio_output, Some(true), "the later file wins");

        let (policy, issues) =
            parse_policy_toml("rdp_audio_output = 0\n", "test.toml").expect("toml");
        assert_eq!(policy.rdp_audio_output, None, "an integer is not a boolean");
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn the_external_source_keys_map_from_the_registry_and_toml() {
        let absolute = if cfg!(windows) {
            r"C:\Tools\bw.exe"
        } else {
            "/usr/local/bin/bw"
        };
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("BitwardenCliPath", absolute.to_string())]),
            dwords: HashMap::from([
                ("ForbidKeePassSources", 1),
                ("ForbidBitwardenCliSource", 0),
                ("ForbidUnattendedExternalSources", 1),
            ]),
        });
        assert_eq!(policy.forbid_keepass_sources, Some(true));
        assert_eq!(policy.forbid_bitwarden_cli_source, Some(false));
        assert_eq!(policy.forbid_unattended_external_sources, Some(true));
        assert_eq!(policy.bitwarden_cli_path, Some(PathBuf::from(absolute)));
        assert!(issues.is_empty(), "{issues:?}");

        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("BitwardenCliPath", "bw".to_string())]),
            dwords: HashMap::from([("ForbidKeePassSources", 2)]),
        });
        assert_eq!(policy.forbid_keepass_sources, None);
        assert_eq!(policy.bitwarden_cli_path, None);
        assert_eq!(issues.len(), 2, "{issues:?}");

        let text = format!(
            "forbid_keepass_sources = true\nforbid_bitwarden_cli_source = false\n\
             forbid_unattended_external_sources = true\nbitwarden_cli_path = {absolute:?}\n"
        );
        let (policy, issues) = parse_policy_toml(&text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_keepass_sources, Some(true));
        assert_eq!(policy.forbid_bitwarden_cli_source, Some(false));
        assert_eq!(policy.forbid_unattended_external_sources, Some(true));
        assert_eq!(policy.bitwarden_cli_path, Some(PathBuf::from(absolute)));
        assert!(issues.is_empty(), "{issues:?}");

        let (policy, issues) = parse_policy_toml(
            "forbid_keepass_sources = 1\nbitwarden_cli_path = \"bw\"\n",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.forbid_keepass_sources, None);
        assert_eq!(policy.bitwarden_cli_path, None);
        assert_eq!(issues.len(), 2, "{issues:?}");
    }

    #[test]
    fn rdp_h264_switch_and_library_map_from_the_registry_and_toml_and_need_an_absolute_path() {
        let absolute = if cfg!(windows) {
            r"C:\Program Files\OpenH264\openh264-2.7.0-win64.dll"
        } else {
            "/opt/openh264/libopenh264-2.7.0-linux64.8.so"
        };
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("RdpH264Library", absolute.to_string())]),
            dwords: HashMap::from([("RdpH264", 0)]),
        });
        assert_eq!(policy.rdp_h264, Some(false));
        assert_eq!(policy.rdp_h264_library, Some(PathBuf::from(absolute)));
        assert_eq!(policy.rdp_audio_output, None);
        assert!(issues.is_empty(), "{issues:?}");

        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("RdpH264Library", "openh264.dll".to_string())]),
            dwords: HashMap::new(),
        });
        assert_eq!(policy.rdp_h264_library, None, "a relative path is ignored");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "RdpH264Library");
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("RdpH264Library", String::new())]),
            dwords: HashMap::new(),
        });
        assert_eq!(policy.rdp_h264_library, None, "empty is unmanaged");
        assert!(issues.is_empty());

        let text = format!("rdp_h264 = true\nrdp_h264_library = {absolute:?}\n");
        let (policy, issues) = parse_policy_toml(&text, "test.toml").expect("toml");
        assert_eq!(policy.rdp_h264, Some(true));
        assert_eq!(policy.rdp_h264_library, Some(PathBuf::from(absolute)));
        assert!(issues.is_empty(), "known keys: {issues:?}");
        let merged = merge_admin_policy(
            policy,
            AdminPolicy {
                rdp_h264: Some(false),
                ..AdminPolicy::default()
            },
            "test.toml",
            &mut Vec::new(),
        );
        assert_eq!(merged.rdp_h264, Some(false), "the later file wins");
        assert_eq!(merged.rdp_h264_library, Some(PathBuf::from(absolute)));

        let (policy, issues) =
            parse_policy_toml("rdp_h264_library = \"lib/openh264.so\"\n", "test.toml")
                .expect("toml");
        assert_eq!(policy.rdp_h264_library, None);
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn rdp_gateway_switches_map_from_registry_dwords_and_toml_booleans_and_merge_by_file() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpGatewayRequired", 1), ("RdpGatewayHostLocked", 0)]),
        });
        assert_eq!(policy.rdp_gateway_required, Some(true));
        assert_eq!(policy.rdp_gateway_host_locked, Some(false));
        assert!(issues.is_empty());
        let (policy, issues) = parse_policy_toml(
            "rdp_gateway_required = true
rdp_gateway_host_locked = true
",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.rdp_gateway_required, Some(true));
        assert_eq!(policy.rdp_gateway_host_locked, Some(true));
        assert!(issues.is_empty(), "known keys");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        let merged = merge_admin_policy(
            merged,
            AdminPolicy {
                rdp_gateway_required: Some(false),
                ..AdminPolicy::default()
            },
            "test.toml",
            &mut Vec::new(),
        );
        assert_eq!(
            merged.rdp_gateway_required,
            Some(false),
            "the later file wins"
        );
        assert_eq!(merged.rdp_gateway_host_locked, Some(true));

        let (policy, issues) = parse_policy_toml(
            "rdp_gateway_required = 1
",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(
            policy.rdp_gateway_required, None,
            "an integer is not a boolean"
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn rdp_allow_tls_only_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpAllowTlsOnly", 0)]),
        });
        assert_eq!(policy.rdp_allow_tls_only, Some(false));
        assert_eq!(policy.rdp_smartcard_nla_fallback, None);
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("rdp_allow_tls_only = false\n", "test.toml").expect("toml");
        assert_eq!(policy.rdp_allow_tls_only, Some(false));
        assert!(issues.is_empty(), "a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(merged.rdp_allow_tls_only, Some(false));

        let (policy, issues) =
            parse_policy_toml("rdp_allow_tls_only = 0\n", "test.toml").expect("toml");
        assert_eq!(
            policy.rdp_allow_tls_only, None,
            "an integer is not a boolean"
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn local_shell_sessions_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
        for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("LocalShellSessions", value)]),
            });
            assert_eq!(policy.local_shell_sessions, expected, "DWORD {value}");
            assert_eq!(issues.len(), usize::from(expected.is_none()));
        }
        let (policy, issues) =
            parse_policy_toml("local_shell_sessions = false\n", "test.toml").expect("toml");
        assert_eq!(policy.local_shell_sessions, Some(false));
        assert!(issues.is_empty(), "a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(merged.local_shell_sessions, Some(false));

        let (policy, issues) =
            parse_policy_toml("local_shell_sessions = 0\n", "test.toml").expect("toml");
        assert_eq!(
            policy.local_shell_sessions, None,
            "an integer is not a boolean"
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn ca_hosts_require_certificate_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("SshCaHostsRequireCertificate", value)]),
            });
            assert_eq!(
                policy.ssh_ca_hosts_require_certificate, expected,
                "DWORD {value}"
            );
            assert_eq!(issues.len(), usize::from(expected.is_none()));
        }
        let (policy, issues) =
            parse_policy_toml("ssh_ca_hosts_require_certificate = true\n", "test.toml")
                .expect("toml");
        assert_eq!(policy.ssh_ca_hosts_require_certificate, Some(true));
        assert!(issues.is_empty(), "a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(merged.ssh_ca_hosts_require_certificate, Some(true));
    }

    #[test]
    fn ssh_port_knocking_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
        for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("SshPortKnocking", value)]),
            });
            assert_eq!(policy.ssh_port_knocking, expected, "DWORD {value}");
            assert_eq!(issues.len(), usize::from(expected.is_none()));
            assert_eq!(policy.ssh_port_forwarding, None, "its own field");
        }
        let (policy, issues) =
            parse_policy_toml("ssh_port_knocking = false\n", "test.toml").expect("toml");
        assert_eq!(policy.ssh_port_knocking, Some(false));
        assert!(issues.is_empty(), "a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(merged.ssh_port_knocking, Some(false));

        let (policy, issues) =
            parse_policy_toml("ssh_port_knocking = 0\n", "test.toml").expect("toml");
        assert_eq!(
            policy.ssh_port_knocking, None,
            "an integer is not a boolean"
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn each_ssh_forwarding_switch_is_its_own_field_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        type Field = fn(&AdminPolicy) -> Option<bool>;
        let switches: [(&str, &str, Field); 4] = [
            ("SshPortForwarding", "ssh_port_forwarding", |policy| {
                policy.ssh_port_forwarding
            }),
            ("SshNonLoopbackBinds", "ssh_non_loopback_binds", |policy| {
                policy.ssh_non_loopback_binds
            }),
            ("SshAgentForwarding", "ssh_agent_forwarding", |policy| {
                policy.ssh_agent_forwarding
            }),
            ("SshX11Forwarding", "ssh_x11_forwarding", |policy| {
                policy.ssh_x11_forwarding
            }),
        ];
        for (name, key, field) in switches {
            for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
                let (policy, issues) = map_registry_policy(&MockSource {
                    strings: HashMap::new(),
                    dwords: HashMap::from([(name, value)]),
                });
                assert_eq!(field(&policy), expected, "{name} = {value}");
                assert_eq!(issues.len(), usize::from(expected.is_none()), "{name}");
                for (other, _, other_field) in switches {
                    if other != name {
                        assert_eq!(other_field(&policy), None, "{name} leaves {other} alone");
                    }
                }
            }

            let (policy, issues) =
                parse_policy_toml(&format!("{key} = false\n"), "test.toml").expect("toml");
            assert_eq!(field(&policy), Some(false), "{key}");
            assert!(issues.is_empty(), "{key} is a known key");
            let merged =
                merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
            assert_eq!(field(&merged), Some(false), "{key} survives the merge");

            let (policy, issues) =
                parse_policy_toml(&format!("{key} = 0\n"), "test.toml").expect("toml");
            assert_eq!(field(&policy), None, "{key}: an integer is not a boolean");
            assert_eq!(issues.len(), 1);
        }
    }

    #[test]
    fn rdp_switches_accept_only_0_or_1_from_the_registry() {
        type Field = fn(&AdminPolicy) -> Option<bool>;
        let switches: [(&str, Field); 11] = [
            ("RdpClipboard", |policy| policy.rdp_clipboard),
            ("RdpDriveRedirection", |policy| policy.rdp_drive_redirection),
            ("RdpSmartCardRedirection", |policy| {
                policy.rdp_smartcard_redirection
            }),
            ("RdpSmartCardNlaFallback", |policy| {
                policy.rdp_smartcard_nla_fallback
            }),
            ("RdpWebAuthnRedirection", |policy| {
                policy.rdp_webauthn_redirection
            }),
            ("RdpWebAuthnPrompt", |policy| policy.rdp_webauthn_prompt),
            ("RdpAudioOutput", |policy| policy.rdp_audio_output),
            ("RdpH264", |policy| policy.rdp_h264),
            ("RdpGatewayRequired", |policy| policy.rdp_gateway_required),
            ("RdpGatewayHostLocked", |policy| {
                policy.rdp_gateway_host_locked
            }),
            ("RdpAllowTlsOnly", |policy| policy.rdp_allow_tls_only),
        ];
        for (name, field) in switches {
            for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
                let (policy, issues) = map_registry_policy(&MockSource {
                    strings: HashMap::new(),
                    dwords: HashMap::from([(name, value)]),
                });
                assert_eq!(field(&policy), expected, "{name} = {value}");
                assert_eq!(issues.len(), usize::from(expected.is_none()), "{name}");
                if expected.is_none() {
                    assert_eq!(issues[0].key, name);
                    assert_eq!(issues[0].value, value.to_string());
                }
            }
        }
    }

    #[test]
    fn a_value_of_the_wrong_registry_type_is_reported_and_leaves_the_field_unmanaged() {
        let wrong_dword = |name: &'static str| MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([(name, 1)]),
        };
        let wrong_string = |name: &'static str| MockSource {
            strings: HashMap::from([(name, "1".to_string())]),
            dwords: HashMap::new(),
        };
        let expect_one_issue = |source: MockSource, key: &str, reason: &str| {
            let (policy, issues) = map_registry_policy(&source);
            assert_eq!(policy, AdminPolicy::default(), "{key} stays unmanaged");
            assert_eq!(issues.len(), 1, "{key}: {issues:?}");
            assert_eq!(issues[0].key, key);
            assert_eq!(issues[0].reason, reason);
        };

        for key in [
            "Theme",
            "WindowMode",
            "Osc52Policy",
            "LogLevel",
            "GraphicsBackend",
            "Pkcs11ModulePath",
            "RdpH264Library",
            "ProxyMode",
            "UpdateMode",
        ] {
            expect_one_issue(wrong_dword(key), key, "expected REG_SZ, found REG_DWORD");
        }
        for key in [
            "SessionLoggingDefault",
            "LocalApiEnabled",
            "RdpClipboard",
            "RdpDriveRedirection",
            "RdpSmartCardRedirection",
            "RdpSmartCardNlaFallback",
            "RdpWebAuthnRedirection",
            "RdpWebAuthnPrompt",
            "RdpAudioOutput",
            "RdpH264",
            "RdpGatewayRequired",
            "RdpGatewayHostLocked",
            "RdpAllowTlsOnly",
            "SshPortForwarding",
            "SshNonLoopbackBinds",
            "SshAgentForwarding",
            "SshX11Forwarding",
            "LocalShellSessions",
            "SshPortKnocking",
            "ForbidChangedIdentityUpdate",
            "ForbidUnattendedVaultUnlock",
            "VaultIdleLockMaxMinutes",
            "LockVaultOnScreenLock",
            "ForbidScriptSecrets",
            "ForbidScriptTriggers",
            "ForbidKeePassSources",
            "ForbidBitwardenCliSource",
            "ForbidUnattendedExternalSources",
            "UpdatesEnabled",
            "UpdateCheckIntervalHours",
            "TerminalScrollbackMaxLines",
            "ConnectConfirmAbove",
            "CloseTabOnDisconnect",
        ] {
            expect_one_issue(wrong_string(key), key, "expected REG_DWORD, found REG_SZ");
        }
    }

    #[test]
    fn a_wrong_typed_dependent_value_rejects_the_proxy_and_the_update_window() {
        let proxy = |extra_strings: &[(&'static str, &str)],
                     extra_dwords: &[(&'static str, u32)]| {
            let mut strings = HashMap::from([
                ("ProxyMode", "Custom".to_string()),
                ("ProxyHost", "proxy.example".to_string()),
            ]);
            strings.extend(extra_strings.iter().map(|(k, v)| (*k, v.to_string())));
            let mut dwords = HashMap::from([("ProxyPort", 3128)]);
            dwords.extend(extra_dwords.iter().copied());
            map_registry_policy(&MockSource { strings, dwords })
        };
        let (policy, issues) = proxy(&[], &[]);
        assert!(policy.proxy.is_some());
        assert!(issues.is_empty());

        let (policy, issues) = proxy(&[], &[("ProxyKind", 1)]);
        assert_eq!(
            policy.proxy, None,
            "a mistyped ProxyKind must not default to Http"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ProxyKind");
        let (policy, _) = proxy(&[("ProxyPort", "3128")], &[]);
        assert_eq!(policy.proxy, None);

        let window = |extra_strings: &[(&'static str, &str)]| {
            let mut strings = HashMap::from([("UpdateMode", "Auto".to_string())]);
            strings.extend(extra_strings.iter().map(|(k, v)| (*k, v.to_string())));
            map_registry_policy(&MockSource {
                strings,
                dwords: HashMap::from([("UpdateInstallWindowEndHour", 3)]),
            })
        };
        assert!(window(&[]).0.update_mode.is_some());
        let (policy, issues) = window(&[("UpdateInstallWindowStartHour", "1")]);
        assert_eq!(
            policy.update_mode, None,
            "a mistyped window value must not widen the window"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "UpdateInstallWindowStartHour");
    }

    #[test]
    fn a_value_of_an_unsupported_registry_type_is_reported() {
        struct Binary;
        impl PolicySource for Binary {
            fn kind(&self, name: &str) -> ValueKind {
                if name == "Theme" {
                    ValueKind::Other
                } else {
                    ValueKind::Missing
                }
            }
            fn string(&self, _name: &str) -> Option<String> {
                None
            }
            fn dword(&self, _name: &str) -> Option<u32> {
                None
            }
        }

        let (policy, issues) = map_registry_policy(&Binary);
        assert_eq!(policy.theme, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(
            issues[0].reason,
            "expected REG_SZ, found an unsupported registry type"
        );
    }

    #[test]
    fn forbid_changed_identity_update_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("ForbidChangedIdentityUpdate", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(
            registry(Some(1)).0.forbid_changed_identity_update,
            Some(true)
        );
        assert_eq!(
            registry(Some(0)).0.forbid_changed_identity_update,
            Some(false)
        );
        let (absent, issues) = registry(None);
        assert_eq!(absent.forbid_changed_identity_update, None);
        assert!(issues.is_empty());
        let (policy, issues) = registry(Some(2));
        assert_eq!(
            policy.forbid_changed_identity_update, None,
            "an invalid value stays unmanaged"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ForbidChangedIdentityUpdate");

        let (policy, issues) =
            parse_policy_toml("forbid_changed_identity_update = true\n", "test.toml")
                .expect("toml");
        assert_eq!(policy.forbid_changed_identity_update, Some(true));
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("forbid_changed_identity_update = 1\n", "test.toml").expect("toml");
        assert_eq!(policy.forbid_changed_identity_update, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "forbid_changed_identity_update");
    }

    #[test]
    fn forbid_unattended_vault_unlock_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("ForbidUnattendedVaultUnlock", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(
            registry(Some(1)).0.forbid_unattended_vault_unlock,
            Some(true)
        );
        assert_eq!(
            registry(Some(0)).0.forbid_unattended_vault_unlock,
            Some(false)
        );
        let (absent, issues) = registry(None);
        assert_eq!(absent.forbid_unattended_vault_unlock, None);
        assert!(issues.is_empty());
        for invalid in [2, 3, u32::MAX] {
            let (policy, issues) = registry(Some(invalid));
            assert_eq!(
                policy.forbid_unattended_vault_unlock, None,
                "an invalid value stays unmanaged"
            );
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "ForbidUnattendedVaultUnlock");
        }

        for (text, expected) in [
            ("forbid_unattended_vault_unlock = true\n", true),
            ("forbid_unattended_vault_unlock = false\n", false),
        ] {
            let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
            assert_eq!(policy.forbid_unattended_vault_unlock, Some(expected));
            assert!(issues.is_empty());
        }
        for text in [
            "forbid_unattended_vault_unlock = 1\n",
            "forbid_unattended_vault_unlock = \"true\"\n",
        ] {
            let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
            assert_eq!(policy.forbid_unattended_vault_unlock, None);
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "forbid_unattended_vault_unlock");
        }
    }

    /// The maximum is accepted within 1-10080 minutes, never clamped; 0 (never) is no maximum.
    #[test]
    fn vault_idle_lock_max_minutes_is_range_checked_in_registry_and_toml() {
        let registry = |value: u32| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("VaultIdleLockMaxMinutes", value)]),
            })
        };
        for good in [1, 30, 10_080] {
            let (policy, issues) = registry(good);
            assert_eq!(policy.vault_idle_lock_max_minutes, Some(good));
            assert!(issues.is_empty(), "{good}");
        }
        for bad in [0, 10_081, u32::MAX] {
            let (policy, issues) = registry(bad);
            assert_eq!(policy.vault_idle_lock_max_minutes, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "VaultIdleLockMaxMinutes");
            assert_eq!(
                issues[0].reason,
                format!("must be 1-10080 minutes, got {bad}")
            );
        }

        let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
        let (policy, issues) = toml("vault_idle_lock_max_minutes = 60\n");
        assert_eq!(policy.vault_idle_lock_max_minutes, Some(60));
        assert!(issues.is_empty());
        for bad in ["0", "10081", "-1", "true", "\"60\""] {
            let (policy, issues) = toml(&format!("vault_idle_lock_max_minutes = {bad}\n"));
            assert_eq!(policy.vault_idle_lock_max_minutes, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "vault_idle_lock_max_minutes");
        }
        let merged = merge_admin_policy(
            toml("vault_idle_lock_max_minutes = 120\n").0,
            toml("vault_idle_lock_max_minutes = 15\n").0,
            "test.toml",
            &mut Vec::new(),
        );
        assert_eq!(
            merged.vault_idle_lock_max_minutes,
            Some(15),
            "a later file wins"
        );
    }

    #[test]
    fn lock_vault_on_screen_lock_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("LockVaultOnScreenLock", value)]),
            });
            assert_eq!(policy.lock_vault_on_screen_lock, expected, "DWORD {value}");
            assert_eq!(issues.len(), usize::from(expected.is_none()));
        }
        let (policy, issues) =
            parse_policy_toml("lock_vault_on_screen_lock = true\n", "test.toml").expect("toml");
        assert_eq!(policy.lock_vault_on_screen_lock, Some(true));
        assert!(issues.is_empty(), "a known key");
        let (policy, issues) =
            parse_policy_toml("lock_vault_on_screen_lock = 1\n", "test.toml").expect("toml");
        assert_eq!(policy.lock_vault_on_screen_lock, None);
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn forbid_script_secrets_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("ForbidScriptSecrets", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(registry(Some(1)).0.forbid_script_secrets, Some(true));
        assert_eq!(registry(Some(0)).0.forbid_script_secrets, Some(false));
        let (absent, issues) = registry(None);
        assert_eq!(absent.forbid_script_secrets, None);
        assert!(issues.is_empty());
        for invalid in [2, 3, u32::MAX] {
            let (policy, issues) = registry(Some(invalid));
            assert_eq!(
                policy.forbid_script_secrets, None,
                "an invalid value stays unmanaged"
            );
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "ForbidScriptSecrets");
        }

        for (text, expected) in [
            ("forbid_script_secrets = true\n", true),
            ("forbid_script_secrets = false\n", false),
        ] {
            let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
            assert_eq!(policy.forbid_script_secrets, Some(expected));
            assert!(issues.is_empty());
        }
        for text in [
            "forbid_script_secrets = 1\n",
            "forbid_script_secrets = \"true\"\n",
        ] {
            let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
            assert_eq!(policy.forbid_script_secrets, None);
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "forbid_script_secrets");
        }
    }

    #[test]
    fn forbid_script_triggers_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("ForbidScriptTriggers", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(registry(Some(1)).0.forbid_script_triggers, Some(true));
        assert_eq!(registry(Some(0)).0.forbid_script_triggers, Some(false));
        let (absent, issues) = registry(None);
        assert_eq!(absent.forbid_script_triggers, None);
        assert!(issues.is_empty());
        for invalid in [2, 3, u32::MAX] {
            let (policy, issues) = registry(Some(invalid));
            assert_eq!(
                policy.forbid_script_triggers, None,
                "an invalid value stays unmanaged"
            );
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "ForbidScriptTriggers");
        }

        for (text, expected) in [
            ("forbid_script_triggers = true\n", true),
            ("forbid_script_triggers = false\n", false),
        ] {
            let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
            assert_eq!(policy.forbid_script_triggers, Some(expected));
            assert!(issues.is_empty());
        }
        for text in [
            "forbid_script_triggers = 1\n",
            "forbid_script_triggers = \"true\"\n",
        ] {
            let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
            assert_eq!(policy.forbid_script_triggers, None);
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, "forbid_script_triggers");
        }
    }

    #[test]
    fn ssh_forbid_legacy_algorithms_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("SshForbidLegacyAlgorithms", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(registry(Some(1)).0.ssh_forbid_legacy_algorithms, Some(true));
        assert_eq!(
            registry(Some(0)).0.ssh_forbid_legacy_algorithms,
            Some(false)
        );
        assert_eq!(registry(None).0.ssh_forbid_legacy_algorithms, None);
        let (policy, issues) = registry(Some(2));
        assert_eq!(policy.ssh_forbid_legacy_algorithms, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "SshForbidLegacyAlgorithms");

        let (policy, issues) =
            parse_policy_toml("ssh_forbid_legacy_algorithms = true\n", "test.toml").expect("toml");
        assert_eq!(policy.ssh_forbid_legacy_algorithms, Some(true));
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("ssh_forbid_legacy_algorithms = 1\n", "test.toml").expect("toml");
        assert_eq!(policy.ssh_forbid_legacy_algorithms, None);
        assert_eq!(issues[0].key, "ssh_forbid_legacy_algorithms");
    }

    const PROFILE_A: &str = "7f2da8c1-5b3e-4c6a-9d10-000000000001";
    const PROFILE_B: &str = "7f2da8c1-5b3e-4c6a-9d10-000000000002";

    fn profile_id(raw: &str) -> SshConfigProfileId {
        SshConfigProfileId(Uuid::parse_str(raw).expect("uuid"))
    }

    fn allowed_from_registry(value: &str) -> (Option<Vec<SshConfigProfileId>>, Vec<PolicyIssue>) {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("SshAllowedProfiles", value.to_string())]),
            dwords: HashMap::new(),
        });
        (policy.ssh_allowed_profiles, issues)
    }

    fn allowed_from_toml(body: &str) -> (Option<Vec<SshConfigProfileId>>, Vec<PolicyIssue>) {
        let (policy, issues) = parse_policy_toml(body, "test.toml").expect("toml");
        (policy.ssh_allowed_profiles, issues)
    }

    #[test]
    fn ssh_allowed_profiles_parse_from_a_registry_string_and_a_toml_array() {
        let (ids, issues) = allowed_from_registry(&format!("{PROFILE_A}, {PROFILE_B}"));
        assert_eq!(
            ids,
            Some(vec![profile_id(PROFILE_A), profile_id(PROFILE_B)])
        );
        assert!(issues.is_empty());

        let (ids, issues) =
            allowed_from_toml(&format!("ssh_allowed_profiles = [\"{PROFILE_B}\"]\n"));
        assert_eq!(ids, Some(vec![profile_id(PROFILE_B)]));
        assert!(issues.is_empty());

        let (absent, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::new(),
        });
        assert_eq!(absent.ssh_allowed_profiles, None);
        assert!(issues.is_empty());
    }

    #[test]
    fn one_invalid_profile_id_leaves_the_allowed_list_unmanaged() {
        let (ids, issues) = allowed_from_registry(&format!("{PROFILE_A},not-an-id"));
        assert_eq!(ids, None, "no partial list");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "SshAllowedProfiles");

        let (ids, issues) = allowed_from_registry(&format!("{PROFILE_A},,{PROFILE_B}"));
        assert_eq!(ids, None, "an empty entry is invalid");
        assert_eq!(issues.len(), 1);

        let (ids, issues) = allowed_from_toml(&format!(
            "ssh_allowed_profiles = [\"{PROFILE_A}\", \"not-an-id\"]\n"
        ));
        assert_eq!(ids, None, "no partial list");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ssh_allowed_profiles");

        let (_, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("SshAllowedProfiles", 1)]),
        });
        assert_eq!(issues.len(), 1, "a DWORD is the wrong registry type");
    }

    #[test]
    fn an_empty_allowed_list_is_managed_and_allows_no_profile() {
        assert_eq!(allowed_from_registry("").0, Some(Vec::new()));
        assert_eq!(allowed_from_registry("  ").0, Some(Vec::new()));
        assert_eq!(
            allowed_from_toml("ssh_allowed_profiles = []\n").0,
            Some(Vec::new())
        );
    }

    #[test]
    fn duplicate_allowed_profile_ids_collapse_keeping_the_first() {
        let doubled = format!("{PROFILE_B},{PROFILE_A},{PROFILE_B}");
        let expected = Some(vec![profile_id(PROFILE_B), profile_id(PROFILE_A)]);
        assert_eq!(allowed_from_registry(&doubled).0, expected);
        let array =
            format!("ssh_allowed_profiles = [\"{PROFILE_B}\", \"{PROFILE_A}\", \"{PROFILE_B}\"]\n");
        assert_eq!(allowed_from_toml(&array).0, expected);
    }

    fn sites_from_registry(value: &str) -> (Option<Vec<String>>, Vec<PolicyIssue>) {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("RdpWebAuthnAllowedSites", value.to_string())]),
            dwords: HashMap::new(),
        });
        (policy.rdp_webauthn_allowed_sites, issues)
    }

    #[test]
    fn webauthn_sites_read_the_same_from_a_registry_string_and_a_toml_array() {
        let expected = Some(vec![
            "login.example.com".to_owned(),
            "*.corp.example".to_owned(),
        ]);
        let (from_registry, issues) = sites_from_registry(" login.example.com, ,*.corp.example ");
        assert_eq!(from_registry, expected);
        assert!(issues.is_empty());

        let (policy, issues) = parse_policy_toml(
            "rdp_webauthn_allowed_sites = [\"login.example.com\", \"*.corp.example\"]\n",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.rdp_webauthn_allowed_sites, expected);
        assert!(issues.is_empty());

        let (absent, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::new(),
        });
        assert_eq!(absent.rdp_webauthn_allowed_sites, None);
        assert!(issues.is_empty());
        assert_eq!(sites_from_registry("").0, Some(Vec::new()));
    }

    #[test]
    fn invalid_webauthn_sites_are_reported_and_a_wrong_registry_type_is_too() {
        let (sites, issues) = sites_from_registry("https://a.example.com,ok.example.com,*.com");
        assert_eq!(
            sites.map(|sites| sites.len()),
            Some(3),
            "entries are kept as written"
        );
        assert_eq!(issues.len(), 2);
        assert!(
            issues
                .iter()
                .all(|issue| issue.key == "RdpWebAuthnAllowedSites")
        );

        let (_, issues) = parse_policy_toml(
            "rdp_webauthn_allowed_sites = [\"ok.example.com\", \"*\"]\n",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "rdp_webauthn_allowed_sites");
        assert_eq!(issues[0].value, "*");

        let (policy, issues) = parse_policy_toml(
            "rdp_webauthn_allowed_sites = \"a.example.com\"\n",
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.rdp_webauthn_allowed_sites, None);
        assert_eq!(issues.len(), 1, "a string is not an array");

        let (_, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("RdpWebAuthnAllowedSites", 1)]),
        });
        assert_eq!(issues.len(), 1, "a DWORD is the wrong registry type");
    }
    #[test]
    fn escape_strict_mode_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("EscapeStrictMode", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(registry(Some(1)).0.escape_strict_mode, Some(true));
        assert_eq!(registry(Some(0)).0.escape_strict_mode, Some(false));
        let (absent, issues) = registry(None);
        assert_eq!(absent.escape_strict_mode, None);
        assert!(issues.is_empty());
        let (policy, issues) = registry(Some(2));
        assert_eq!(
            policy.escape_strict_mode, None,
            "an invalid value stays unmanaged"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "EscapeStrictMode");

        let (policy, issues) =
            parse_policy_toml("escape_strict_mode = true\n", "test.toml").expect("toml");
        assert_eq!(policy.escape_strict_mode, Some(true));
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("escape_strict_mode = 1\n", "test.toml").expect("toml");
        assert_eq!(policy.escape_strict_mode, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "escape_strict_mode");
    }

    #[test]
    fn a_registry_string_for_escape_strict_mode_is_rejected() {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("EscapeStrictMode", "1".to_string())]),
            dwords: HashMap::new(),
        });
        assert_eq!(policy.escape_strict_mode, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "EscapeStrictMode");
    }

    #[test]
    fn a_later_policy_file_overrides_escape_strict_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-base.toml"),
            "escape_strict_mode = true\n",
        )
        .expect("write base");
        let (policy, _) = merge_policy_files(dir.path());
        assert_eq!(policy.escape_strict_mode, Some(true));

        std::fs::write(
            dir.path().join("20-override.toml"),
            "escape_strict_mode = false\n",
        )
        .expect("write override");
        let (policy, issues) = merge_policy_files(dir.path());
        assert_eq!(policy.escape_strict_mode, Some(false));
        assert!(issues.is_empty());

        std::fs::write(dir.path().join("30-other.toml"), "theme = \"Dark\"\n").expect("write");
        let (policy, _) = merge_policy_files(dir.path());
        assert_eq!(
            policy.escape_strict_mode,
            Some(false),
            "a file that leaves the key out does not unset it"
        );
    }

    #[test]
    fn close_tab_on_disconnect_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: Option<u32>| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: value
                    .map(|v| HashMap::from([("CloseTabOnDisconnect", v)]))
                    .unwrap_or_default(),
            })
        };
        assert_eq!(registry(Some(1)).0.close_tab_on_disconnect, Some(true));
        assert_eq!(registry(Some(0)).0.close_tab_on_disconnect, Some(false));
        let (absent, issues) = registry(None);
        assert_eq!(absent.close_tab_on_disconnect, None);
        assert!(issues.is_empty());
        let (policy, issues) = registry(Some(2));
        assert_eq!(policy.close_tab_on_disconnect, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "CloseTabOnDisconnect");

        let (policy, issues) =
            parse_policy_toml("close_tab_on_disconnect = true\n", "test.toml").expect("toml");
        assert_eq!(policy.close_tab_on_disconnect, Some(true));
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("close_tab_on_disconnect = 1\n", "test.toml").expect("toml");
        assert_eq!(policy.close_tab_on_disconnect, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "close_tab_on_disconnect");
    }

    #[test]
    fn a_later_policy_file_overrides_close_tab_on_disconnect() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-base.toml"),
            "close_tab_on_disconnect = true\n",
        )
        .expect("write base");
        let (policy, _) = merge_policy_files(dir.path());
        assert_eq!(policy.close_tab_on_disconnect, Some(true));

        std::fs::write(
            dir.path().join("20-override.toml"),
            "close_tab_on_disconnect = false\n",
        )
        .expect("write override");
        let (policy, issues) = merge_policy_files(dir.path());
        assert_eq!(policy.close_tab_on_disconnect, Some(false));
        assert!(issues.is_empty());
    }

    const SSH_HOST_KEY_KEYS: [(&str, &str); 3] = [
        ("SshHostKeyTofu", "ssh_host_key_tofu"),
        ("SshStrictKexRequired", "ssh_strict_kex_required"),
        (
            "SshAllowLegacyHostKeyAlgorithms",
            "ssh_allow_legacy_host_key_algorithms",
        ),
    ];

    fn host_key_fields(policy: &AdminPolicy) -> [Option<bool>; 3] {
        [
            policy.ssh_host_key.tofu,
            policy.ssh_host_key.strict_kex_required,
            policy.ssh_host_key.allow_legacy_hostkey_algos,
        ]
    }

    /// Each host key switch maps from its own DWORD of 0 or 1 and its own TOML boolean, and
    /// setting one leaves the other two unmanaged.
    #[test]
    fn ssh_host_key_switches_map_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        for (position, (value, key)) in SSH_HOST_KEY_KEYS.into_iter().enumerate() {
            for (dword, expected) in [(0, Some(false)), (1, Some(true))] {
                let (policy, issues) = map_registry_policy(&MockSource {
                    strings: HashMap::new(),
                    dwords: HashMap::from([(value, dword)]),
                });
                let mut want = [None; 3];
                want[position] = expected;
                assert_eq!(host_key_fields(&policy), want, "{value}={dword}");
                assert!(issues.is_empty());
            }
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([(value, 2)]),
            });
            assert_eq!(host_key_fields(&policy), [None; 3], "{value}=2 is rejected");
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, value);

            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::from([(value, "1".to_string())]),
                dwords: HashMap::new(),
            });
            assert_eq!(host_key_fields(&policy), [None; 3]);
            assert_eq!(issues[0].key, value);

            let (policy, issues) =
                parse_policy_toml(&format!("{key} = false\n"), "test.toml").expect("toml");
            let mut want = [None; 3];
            want[position] = Some(false);
            assert_eq!(host_key_fields(&policy), want, "{key}");
            assert!(issues.is_empty(), "a known key");
            let (policy, issues) =
                parse_policy_toml(&format!("{key} = 1\n"), "test.toml").expect("toml");
            assert_eq!(host_key_fields(&policy), [None; 3]);
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].key, key);
        }
    }

    /// A later policy file overrides a host key key it sets, per key, and never unsets one it
    /// leaves out.
    #[test]
    fn a_later_policy_file_overrides_the_ssh_host_key_keys_one_by_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-base.toml"),
            "ssh_host_key_tofu = false\nssh_strict_kex_required = true\n",
        )
        .expect("write base");
        std::fs::write(
            dir.path().join("20-override.toml"),
            "ssh_host_key_tofu = true\nssh_allow_legacy_host_key_algorithms = false\n",
        )
        .expect("write override");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(
            policy.ssh_host_key,
            SshHostKeySettings {
                tofu: Some(true),
                strict_kex_required: Some(true),
                allow_legacy_hostkey_algos: Some(false),
            }
        );
        assert!(issues.is_empty());
    }

    /// `UpdatesEnabled` is a strict 0/1 DWORD and a TOML boolean, like `LocalApiEnabled`.
    #[test]
    fn updates_enabled_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
        let registry = |value: u32| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("UpdatesEnabled", value)]),
            })
        };
        assert_eq!(registry(0).0.updates_enabled, Some(false));
        assert_eq!(registry(1).0.updates_enabled, Some(true));
        let (policy, issues) = registry(2);
        assert_eq!(policy.updates_enabled, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "UpdatesEnabled");

        let (policy, issues) =
            parse_policy_toml("updates_enabled = false\n", "test.toml").expect("toml");
        assert_eq!(policy.updates_enabled, Some(false));
        assert!(issues.is_empty());
        let (policy, issues) =
            parse_policy_toml("updates_enabled = 0\n", "test.toml").expect("toml");
        assert_eq!(policy.updates_enabled, None);
        assert_eq!(issues[0].key, "updates_enabled");
    }

    /// The interval is accepted only within 1-720 hours, never clamped.
    #[test]
    fn update_check_interval_is_range_checked_in_registry_and_toml() {
        let registry = |value: u32| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("UpdateCheckIntervalHours", value)]),
            })
        };
        assert_eq!(registry(1).0.update_check_interval_hours, Some(1));
        assert_eq!(registry(720).0.update_check_interval_hours, Some(720));
        for bad in [0, 721, u32::MAX] {
            let (policy, issues) = registry(bad);
            assert_eq!(policy.update_check_interval_hours, None, "{bad}");
            assert_eq!(issues[0].key, "UpdateCheckIntervalHours");
        }

        let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
        assert_eq!(
            toml("update_check_interval_hours = 6\n")
                .0
                .update_check_interval_hours,
            Some(6)
        );
        for bad in ["0", "721", "-3", "\"daily\""] {
            let (policy, issues) = toml(&format!("update_check_interval_hours = {bad}\n"));
            assert_eq!(policy.update_check_interval_hours, None, "{bad}");
            assert_eq!(issues[0].key, "update_check_interval_hours");
        }
    }

    /// The cap is accepted within 0-100000 lines (0 keeps no history), never clamped.
    #[test]
    fn terminal_scrollback_cap_is_range_checked_in_registry_and_toml() {
        let registry = |value: u32| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("TerminalScrollbackMaxLines", value)]),
            })
        };
        for good in [0, 20_000, SCROLLBACK_MAX_LINES] {
            let (policy, issues) = registry(good);
            assert_eq!(policy.terminal_scrollback_max_lines, Some(good));
            assert!(issues.is_empty(), "{good}");
        }
        for bad in [SCROLLBACK_MAX_LINES + 1, u32::MAX] {
            let (policy, issues) = registry(bad);
            assert_eq!(policy.terminal_scrollback_max_lines, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "TerminalScrollbackMaxLines");
            assert_eq!(issues[0].value, bad.to_string());
        }
        let (unmanaged, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::new(),
        });
        assert_eq!(unmanaged.terminal_scrollback_max_lines, None);
        assert!(issues.is_empty());

        let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
        for (raw, expected) in [("0", 0), ("20000", 20_000), ("100000", 100_000)] {
            let (policy, issues) = toml(&format!("terminal_scrollback_max_lines = {raw}\n"));
            assert_eq!(policy.terminal_scrollback_max_lines, Some(expected));
            assert!(issues.is_empty(), "{raw}");
        }
        for bad in ["100001", "-1", "\"many\"", "true", "1.5"] {
            let (policy, issues) = toml(&format!("terminal_scrollback_max_lines = {bad}\n"));
            assert_eq!(policy.terminal_scrollback_max_lines, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "terminal_scrollback_max_lines");
        }
        let merged = merge_admin_policy(
            toml("terminal_scrollback_max_lines = 5000\n").0,
            toml("terminal_scrollback_max_lines = 0\n").0,
            "second.toml",
            &mut Vec::new(),
        );
        assert_eq!(
            merged.terminal_scrollback_max_lines,
            Some(0),
            "a later file wins, 0 included"
        );
    }

    #[test]
    fn graphics_backend_maps_from_exact_names_in_registry_and_toml() {
        for (name, expected) in [
            ("Auto", GraphicsBackend::Auto),
            ("Direct3D12", GraphicsBackend::Direct3D12),
            ("Vulkan", GraphicsBackend::Vulkan),
            ("OpenGl", GraphicsBackend::OpenGl),
            ("Software", GraphicsBackend::Software),
        ] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::from([("GraphicsBackend", name.to_string())]),
                dwords: HashMap::new(),
            });
            assert_eq!(policy.graphics_backend, Some(expected), "{name}");
            assert!(issues.is_empty(), "{name}");

            let (policy, issues) = parse_policy_toml(
                &format!(
                    "graphics_backend = \"{name}\"
"
                ),
                "test.toml",
            )
            .expect("toml");
            assert_eq!(policy.graphics_backend, Some(expected), "{name}");
            assert!(issues.is_empty(), "{name}");
        }

        for bad in ["vulkan", "Metal", ""] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::from([("GraphicsBackend", bad.to_string())]),
                dwords: HashMap::new(),
            });
            assert_eq!(policy.graphics_backend, None, "{bad:?}");
            assert_eq!(issues.len(), 1, "{bad:?}");

            let (policy, issues) = parse_policy_toml(
                &format!(
                    "graphics_backend = \"{bad}\"
"
                ),
                "test.toml",
            )
            .expect("toml");
            assert_eq!(policy.graphics_backend, None, "{bad:?}");
            assert_eq!(issues.len(), 1, "{bad:?}");
            assert_eq!(issues[0].key, "graphics_backend");
            assert_eq!(issues[0].value, bad);
        }
    }

    /// The threshold is accepted within 0-1000 sessions (0 never asks), never clamped.
    #[test]
    fn connect_confirm_above_is_range_checked_in_registry_and_toml() {
        let registry = |value: u32| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("ConnectConfirmAbove", value)]),
            })
        };
        for good in [0, 5, 1000] {
            let (policy, issues) = registry(good);
            assert_eq!(policy.connect_confirm_above, Some(good));
            assert!(issues.is_empty(), "{good}");
        }
        for bad in [1001, u32::MAX] {
            let (policy, issues) = registry(bad);
            assert_eq!(policy.connect_confirm_above, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "ConnectConfirmAbove");
            assert_eq!(issues[0].value, bad.to_string());
            assert_eq!(
                issues[0].reason,
                format!("must be 0-1000 sessions, got {bad}")
            );
        }
        let (unmanaged, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::new(),
        });
        assert_eq!(unmanaged.connect_confirm_above, None);
        assert!(issues.is_empty());

        let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
        for (raw, expected) in [("0", 0), ("5", 5), ("1000", 1000)] {
            let (policy, issues) = toml(&format!(
                "connect_confirm_above = {raw}
"
            ));
            assert_eq!(policy.connect_confirm_above, Some(expected));
            assert!(issues.is_empty(), "{raw}");
        }
        for bad in ["1001", "-1", "\"many\"", "true", "1.5"] {
            let (policy, issues) = toml(&format!(
                "connect_confirm_above = {bad}
"
            ));
            assert_eq!(policy.connect_confirm_above, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "connect_confirm_above");
        }
        let merged = merge_admin_policy(
            toml(
                "connect_confirm_above = 20
",
            )
            .0,
            toml(
                "connect_confirm_above = 0
",
            )
            .0,
            "second.toml",
            &mut Vec::new(),
        );
        assert_eq!(
            merged.connect_confirm_above,
            Some(0),
            "a later file wins, 0 included"
        );
    }

    /// DWORD 0 turns the local API off; a mistyped value is reported and stays unmanaged.
    #[test]
    fn local_api_enabled_maps_from_a_dword_of_0_or_1_only() {
        let registry = |value: u32| {
            map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([("LocalApiEnabled", value)]),
            })
        };

        assert_eq!(registry(0).0.local_api_enabled, Some(false));
        assert_eq!(registry(1).0.local_api_enabled, Some(true));
        let (policy, issues) = registry(2);
        assert_eq!(policy.local_api_enabled, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "LocalApiEnabled");
    }

    #[test]
    fn map_registry_policy_empty_pkcs11_path_locks_to_auto_discovery() {
        let source = MockSource {
            strings: HashMap::from([("Pkcs11ModulePath", String::new())]),
            dwords: HashMap::new(),
        };

        let (policy, _issues) = map_registry_policy(&source);

        assert_eq!(policy.pkcs11_module_path, Some(None));
    }

    #[test]
    fn a_policy_pkcs11_module_path_must_be_absolute_and_may_be_a_network_path() {
        let registry = |value: &str| {
            map_registry_policy(&MockSource {
                strings: HashMap::from([("Pkcs11ModulePath", value.to_string())]),
                dwords: HashMap::new(),
            })
        };
        for relative in ["opensc-pkcs11.dll", "lib/x.so"] {
            let (policy, issues) = registry(relative);
            assert_eq!(policy.pkcs11_module_path, None, "{relative}");
            assert_eq!(issues.len(), 1, "{relative}");
            let (policy, issues) =
                parse_policy_toml(&format!("pkcs11_module_path = {relative:?}\n"), "test.toml")
                    .expect("toml");
            assert_eq!(policy.pkcs11_module_path, None, "{relative}");
            assert_eq!(issues.len(), 1, "{relative}");
        }
        let network = if cfg!(windows) {
            r"\\files\pkcs11\module.dll"
        } else {
            "/mnt/files/pkcs11/module.so"
        };
        let (policy, issues) = registry(network);
        assert_eq!(
            policy.pkcs11_module_path,
            Some(Some(PathBuf::from(network)))
        );
        assert!(issues.is_empty(), "{issues:?}");
    }

    /// Acceptance criterion: an unrecognized (including merely lowercase)
    /// enum string is rejected rather than silently mapped to `None` - the
    /// field stays unmanaged *and* a `PolicyIssue` naming the registry value
    /// and the bad value is recorded. Covers problem 1 (`Osc52Policy =
    /// "deny"`, a lowercase variant of a valid name).
    #[test]
    fn map_registry_policy_rejects_unrecognized_enum_string_and_records_an_issue() {
        let source = MockSource {
            strings: HashMap::from([("Osc52Policy", "deny".to_string())]),
            dwords: HashMap::new(),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.osc52_policy, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].source, "registry");
        assert_eq!(issues[0].key, "Osc52Policy");
        assert_eq!(issues[0].value, "deny");
    }

    /// The high-contrast theme names are accepted from both admin sources, and a name this build
    /// does not know is still reported rather than falling back to a theme (policy is strict,
    /// unlike the user settings file).
    #[test]
    fn admin_policy_accepts_the_high_contrast_themes_and_still_rejects_unknown_names() {
        let cases = [
            ("HighContrastDark", ThemeChoice::HighContrastDark),
            ("HighContrastLight", ThemeChoice::HighContrastLight),
            ("SystemHighContrast", ThemeChoice::SystemHighContrast),
        ];
        for (name, expected) in cases {
            let source = MockSource {
                strings: HashMap::from([("Theme", name.to_string())]),
                dwords: HashMap::new(),
            };
            let (policy, issues) = map_registry_policy(&source);
            assert_eq!(policy.theme, Some(expected), "registry {name}");
            assert!(issues.is_empty());

            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                dir.path().join("10-theme.toml"),
                format!("theme = \"{name}\"\n"),
            )
            .expect("write");
            let (policy, issues) = merge_policy_files(dir.path());
            assert_eq!(policy.theme, Some(expected), "toml {name}");
            assert!(issues.is_empty(), "{issues:?}");
        }

        let source = MockSource {
            strings: HashMap::from([("Theme", "HighContrast".to_string())]),
            dwords: HashMap::new(),
        };
        let (policy, issues) = map_registry_policy(&source);
        assert_eq!(policy.theme, None);
        assert_eq!(issues.len(), 1);
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-theme.toml"),
            "theme = \"HighContrast\"\n",
        )
        .expect("write");
        let (policy, issues) = merge_policy_files(dir.path());
        assert_eq!(policy.theme, None);
        assert_eq!(issues.len(), 1);
    }

    /// Acceptance criterion: an out-of-range install-window DWORD (hour
    /// `300`) is rejected outright, not truncated (`300 as u8 == 44`).
    /// Covers problem 2's install-window truncation.
    #[test]
    fn map_registry_policy_rejects_out_of_range_install_window_hour_instead_of_truncating() {
        let source = MockSource {
            strings: HashMap::from([("UpdateMode", "Auto".to_string())]),
            dwords: HashMap::from([("UpdateInstallWindowStartHour", 300)]),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.update_mode, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].reason, "hour 300 is out of range 0-23");
    }

    /// `UpdateInstallWindowDays` is a mask (bit 0 = Monday ... bit 6 = Sunday): absent means every
    /// day, `0` and bits above 6 are rejected and reported, and a wrong registry type is too.
    #[test]
    fn map_registry_policy_reads_the_install_window_weekday_mask() {
        let days = |mask: Option<u32>| {
            let mut dwords = HashMap::new();
            dwords.extend(mask.map(|mask| ("UpdateInstallWindowDays", mask)));
            map_registry_policy(&MockSource {
                strings: HashMap::from([("UpdateMode", "Auto".to_string())]),
                dwords,
            })
        };
        let window_days = |policy: AdminPolicy| match policy.update_mode {
            Some(UpdateMode::Auto { install_window }) => Some(install_window.days),
            _ => None,
        };

        let (policy, issues) = days(None);
        assert_eq!(window_days(policy), Some(Weekdays::ALL));
        assert!(issues.is_empty());

        let (policy, issues) = days(Some(0x7F));
        assert_eq!(window_days(policy), Some(Weekdays::ALL));
        assert!(issues.is_empty());

        let (policy, issues) = days(Some(0b001_0001));
        let weekdays = window_days(policy).expect("Auto");
        assert!(weekdays.contains(Weekday::Monday) && weekdays.contains(Weekday::Friday));
        assert_eq!(weekdays.iter().count(), 2);
        assert!(issues.is_empty());

        for bad in [0, 0x80, 0xFF] {
            let (policy, issues) = days(Some(bad));
            assert_eq!(policy.update_mode, None, "mask {bad}");
            assert_eq!(issues.len(), 1, "mask {bad}");
            assert_eq!(issues[0].key, "UpdateInstallWindowDays");
            assert_eq!(issues[0].value, bad.to_string());
        }

        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([
                ("UpdateMode", "Auto".to_string()),
                ("UpdateInstallWindowDays", "mon".to_string()),
            ]),
            dwords: HashMap::new(),
        });
        assert_eq!(policy.update_mode, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "UpdateInstallWindowDays");
    }

    /// Acceptance criterion: an out-of-range `ProxyPort` DWORD (`70000`,
    /// above `u16::MAX`) is rejected outright, not truncated
    /// (`70000 as u16 == 4464`). Covers problem 2's port truncation.
    #[test]
    fn map_registry_policy_rejects_out_of_range_proxy_port_instead_of_truncating() {
        let source = MockSource {
            strings: HashMap::from([
                ("ProxyMode", "Custom".to_string()),
                ("ProxyHost", "proxy.example".to_string()),
            ]),
            dwords: HashMap::from([("ProxyPort", 70_000)]),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.proxy, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ProxyPort");
        assert_eq!(issues[0].value, "70000");
    }

    /// Acceptance criterion: an unknown `ProxyKind` is rejected, not
    /// defaulted to `Http`. Covers problem 2's silent `ProxyKind` fallback.
    #[test]
    fn map_registry_policy_rejects_unknown_proxy_kind_instead_of_defaulting_to_http() {
        let source = MockSource {
            strings: HashMap::from([
                ("ProxyMode", "Custom".to_string()),
                ("ProxyHost", "proxy.example".to_string()),
                ("ProxyKind", "Wireguard".to_string()),
            ]),
            dwords: HashMap::from([("ProxyPort", 1080)]),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.proxy, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ProxyKind");
        assert_eq!(issues[0].value, "Wireguard");
    }

    /// Acceptance criterion: `ProxyMode = Custom` with no `ProxyHost` is
    /// rejected with a recorded issue, not silently mapped to `None`.
    #[test]
    fn map_registry_policy_rejects_custom_proxy_missing_host() {
        let source = MockSource {
            strings: HashMap::from([("ProxyMode", "Custom".to_string())]),
            dwords: HashMap::from([("ProxyPort", 1080)]),
        };

        let (policy, issues) = map_registry_policy(&source);

        assert_eq!(policy.proxy, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ProxyHost");
    }

    /// Acceptance criterion: the Windows policy reader returns an
    /// empty/no-op `AdminPolicy` (not an error) when the registry key does
    /// not exist. Runs for real against `HKEY_LOCAL_MACHINE` with a bogus
    /// subkey path - no write, no dependency on an actual policy key.
    #[test]
    #[cfg(windows)]
    fn windows_reader_returns_empty_policy_when_key_is_missing() {
        let (policy, issues) =
            windows_io::load_from_registry(r"Software\Policies\TransitusDoesNotExist-2-3-test");

        assert_eq!(policy, AdminPolicy::default());
        assert!(issues.is_empty());
    }

    /// Acceptance criterion: the Linux reader returns an empty/no-op
    /// `AdminPolicy` (not an error) when `/etc/transitus/policy.d/` (or any
    /// directory) does not exist. Cross-platform: this exercises the pure
    /// I/O helper directly, not the unix-gated ownership-checked entry
    /// point, so it runs on this Windows host too.
    #[test]
    fn merge_policy_files_returns_empty_policy_when_directory_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("does-not-exist");

        let (policy, issues) = merge_policy_files(&missing);

        assert_eq!(policy, AdminPolicy::default());
        assert!(issues.is_empty());
    }

    #[test]
    fn merge_policy_files_merges_files_in_lexicographic_order_later_wins() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-base.toml"),
            "theme = \"Dark\"\nlocal_api_enabled = false\n",
        )
        .expect("write base");
        std::fs::write(dir.path().join("20-override.toml"), "theme = \"Light\"\n")
            .expect("write override");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(policy.theme, Some(ThemeChoice::Light));
        assert_eq!(policy.local_api_enabled, Some(false));
        assert!(issues.is_empty());
    }

    #[test]
    fn merge_policy_files_skips_unparsable_files_without_failing() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("10-bad.toml"), "not = = valid toml").expect("write bad");
        std::fs::write(
            dir.path().join("20-good.toml"),
            "local_api_enabled = true\n",
        )
        .expect("write good");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(policy.local_api_enabled, Some(true));
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].key, "policy file");
        assert!(issues[0].source.ends_with("10-bad.toml"), "{issues:?}");
        assert!(issues[0].reason.starts_with("not valid TOML"), "{issues:?}");
    }

    #[test]
    fn merge_policy_files_reports_an_unreadable_policy_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("x.toml")).expect("mkdir");
        std::fs::write(dir.path().join("y.toml"), "local_api_enabled = true\n")
            .expect("write good");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(policy.local_api_enabled, Some(true));
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert_eq!(issues[0].key, "policy file");
        assert!(issues[0].source.ends_with("x.toml"), "{issues:?}");
        assert!(issues[0].reason.starts_with("cannot be read"), "{issues:?}");
    }

    #[test]
    fn merge_policy_files_issue_never_contains_file_content() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-bad.toml"),
            "theme = \"Light\"\nsecret_marker_value = = oops\n",
        )
        .expect("write bad");

        let (_, issues) = merge_policy_files(dir.path());

        assert_eq!(issues.len(), 1, "{issues:?}");
        let issue = &issues[0];
        for text in [&issue.key, &issue.value, &issue.reason] {
            assert!(!text.contains("secret_marker_value"), "{issue:?}");
            assert!(!text.contains("oops"), "{issue:?}");
        }
    }

    /// Acceptance criterion: a misspelled top-level TOML key (`osc52_polcy`)
    /// is reported as an issue rather than silently ignored by serde, while
    /// the file's other, correctly-spelled keys still apply. Covers problem
    /// 3's unknown-key check.
    #[test]
    fn merge_policy_files_warns_on_misspelled_key_but_still_applies_other_keys_in_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-policy.toml"),
            "osc52_polcy = \"Deny\"\ntheme = \"Dark\"\n",
        )
        .expect("write policy file");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(policy.osc52_policy, None);
        assert_eq!(policy.theme, Some(ThemeChoice::Dark));
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "osc52_polcy");
        assert_eq!(issues[0].reason, "unknown admin policy key");
    }

    /// Acceptance criterion: an in-range-for-`u8` but semantically invalid
    /// hour (`30`) in a TOML `update_mode.install_window` is rejected
    /// rather than accepted as-is. Covers problem 3's range check.
    #[test]
    fn merge_policy_files_rejects_toml_install_window_hour_out_of_range() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-policy.toml"),
            concat!(
                "[update_mode]\n",
                "mode = \"Auto\"\n",
                "[update_mode.install_window]\n",
                "start_hour = 30\n",
                "start_minute = 0\n",
                "end_hour = 3\n",
                "end_minute = 0\n",
            ),
        )
        .expect("write policy file");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(policy.update_mode, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "update_mode.install_window");
        assert_eq!(issues[0].reason, "hour 30 is out of range 0-23");
    }

    /// `days` in a TOML `install_window` lists weekday names; none means every day, and an empty
    /// list or an unknown name is reported and leaves the update mode unmanaged.
    #[test]
    fn merge_policy_files_reads_the_install_window_weekday_names() {
        let window = |days: &str| {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(
                dir.path().join("10-policy.toml"),
                format!(
                    "[update_mode]\nmode = \"Auto\"\n[update_mode.install_window]\nstart_hour = 22\nstart_minute = 0\nend_hour = 2\nend_minute = 0\n{days}"
                ),
            )
            .expect("write policy file");
            merge_policy_files(dir.path())
        };

        let (policy, issues) = window("");
        assert!(issues.is_empty(), "{issues:?}");
        let Some(UpdateMode::Auto { install_window }) = policy.update_mode else {
            panic!("Auto expected");
        };
        assert_eq!(install_window.days, Weekdays::ALL);

        let (policy, issues) = window("days = [\"sat\", \"sun\"]\n");
        assert!(issues.is_empty(), "{issues:?}");
        let Some(UpdateMode::Auto { install_window }) = policy.update_mode else {
            panic!("Auto expected");
        };
        assert_eq!(
            install_window.days.iter().collect::<Vec<_>>(),
            [Weekday::Saturday, Weekday::Sunday]
        );

        for bad in ["days = []\n", "days = [\"saturday\"]\n", "days = \"sat\"\n"] {
            let (policy, issues) = window(bad);
            assert_eq!(policy.update_mode, None, "{bad}");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].key, "update_mode", "{bad}");
        }
    }

    /// Acceptance criterion: a TOML `proxy.port` of `0` is rejected the same
    /// way an out-of-range registry `ProxyPort` DWORD is.
    #[test]
    fn merge_policy_files_rejects_toml_proxy_port_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-policy.toml"),
            concat!(
                "[proxy]\n",
                "Custom = { kind = \"Http\", host = \"proxy.example\", port = 0 }\n",
            ),
        )
        .expect("write policy file");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(policy.proxy, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "proxy.port");
    }

    fn toml_proxy(custom: &str) -> (Option<ProxyMode>, Vec<PolicyIssue>) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-policy.toml"),
            format!("[proxy]\nCustom = {custom}\n"),
        )
        .expect("write policy file");
        let (policy, issues) = merge_policy_files(dir.path());
        (policy.proxy, issues)
    }

    #[test]
    fn a_toml_policy_proxy_carries_a_user_name_and_socks_version() {
        let (proxy, issues) = toml_proxy(
            r#"{ kind = "Socks", host = "p", port = 1080, username = "bob", socks_version = "v4a" }"#,
        );

        assert!(issues.is_empty(), "{issues:?}");
        let Some(ProxyMode::Custom(config)) = proxy else {
            panic!("custom proxy expected: {proxy:?}");
        };
        assert_eq!(config.username.as_deref(), Some("bob"));
        assert_eq!(config.socks_version, SocksVersion::V4a);
    }

    #[test]
    fn an_invalid_toml_policy_proxy_is_reported_not_applied() {
        let with_credential = format!(
            r#"{{ kind = "Socks", host = "p", port = 1, socks_version = "v4", credential = {} }}"#,
            serde_json::to_string(&crate::model::CredentialRef::random()).expect("json")
        );
        for custom in [
            with_credential.as_str(),
            r#"{ kind = "Socks", host = "p", port = 1, username = "a\nb" }"#,
        ] {
            let (proxy, issues) = toml_proxy(custom);

            assert_eq!(proxy, None, "{custom}");
            assert_eq!(issues.len(), 1, "{custom}: {issues:?}");
            assert_eq!(issues[0].key, "proxy", "{custom}");
        }
    }

    fn registry_proxy_with(
        strings: &[(&'static str, &str)],
    ) -> (Option<ProxyMode>, Vec<PolicyIssue>) {
        let mut all = HashMap::from([
            ("ProxyMode", "Custom".to_string()),
            ("ProxyHost", "proxy.example".to_string()),
            ("ProxyKind", "Socks".to_string()),
        ]);
        all.extend(strings.iter().map(|(k, v)| (*k, v.to_string())));
        let source = MockSource {
            strings: all,
            dwords: HashMap::from([("ProxyPort", 1080)]),
        };
        let (policy, issues) = map_registry_policy(&source);
        (policy.proxy, issues)
    }

    #[test]
    fn the_registry_reads_the_proxy_user_and_socks_version() {
        for (name, version) in [
            ("V5", SocksVersion::V5),
            ("V4", SocksVersion::V4),
            ("V4a", SocksVersion::V4a),
        ] {
            let (proxy, issues) =
                registry_proxy_with(&[("ProxyUser", "bob"), ("ProxySocksVersion", name)]);

            assert!(issues.is_empty(), "{issues:?}");
            let Some(ProxyMode::Custom(config)) = proxy else {
                panic!("custom proxy expected for {name}");
            };
            assert_eq!(config.username.as_deref(), Some("bob"), "{name}");
            assert_eq!(config.socks_version, version, "{name}");
        }
        let Some(ProxyMode::Custom(plain)) = registry_proxy_with(&[]).0 else {
            panic!("custom proxy expected");
        };
        assert_eq!(
            (plain.username, plain.socks_version),
            (None, SocksVersion::V5)
        );
    }

    #[test]
    fn a_bad_registry_proxy_user_or_socks_version_rejects_the_proxy() {
        for (key, value) in [
            ("ProxySocksVersion", "v4"),
            ("ProxySocksVersion", "Socks4"),
            ("ProxyUser", "bo\nb"),
        ] {
            let (proxy, issues) = registry_proxy_with(&[(key, value)]);

            assert_eq!(proxy, None, "{key}={value}");
            assert_eq!(issues.len(), 1, "{key}={value}");
            assert_eq!(issues[0].key, key);
        }
    }

    /// Acceptance criterion: a Linux policy directory owned by a non-root
    /// user is ignored (logged and skipped) rather than honored. unix-only:
    /// the root-ownership check has no meaning on Windows, and a tempdir on
    /// this Windows host has no unix uid to assert against. When the test
    /// process itself runs as root (e.g. CI containers), `tempfile` hands
    /// back a root-owned directory, which the check under test would honor,
    /// so this reassigns ownership to a non-root uid first, proving the
    /// check regardless of the running uid. Outside root this reassignment
    /// is a no-op path: the tempdir is already non-root-owned.
    #[test]
    #[cfg(unix)]
    fn non_root_owned_policy_directory_is_ignored() {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let policy_file = dir.path().join("10-policy.toml");
        std::fs::write(&policy_file, "session_logging_default = true\n")
            .expect("write policy file");

        let running_as_root = std::fs::metadata(dir.path())
            .expect("tempdir metadata")
            .uid()
            == 0;
        if running_as_root {
            const NON_ROOT_UID: u32 = 65534;
            std::os::unix::fs::chown(dir.path(), Some(NON_ROOT_UID), Some(NON_ROOT_UID))
                .expect("chown tempdir to non-root uid");
            std::os::unix::fs::chown(&policy_file, Some(NON_ROOT_UID), Some(NON_ROOT_UID))
                .expect("chown policy file to non-root uid");
        }

        let (policy, issues) = load_from_directory(dir.path());

        assert_eq!(policy, AdminPolicy::default());
        assert_eq!(
            issues.len(),
            1,
            "an ignored directory is reported: {issues:?}"
        );
        assert_eq!(issues[0].key, "policy directory");
        assert!(issues[0].reason.contains("not owned by root"));
    }

    /// uid used to stand in for an unprivileged user when the tests run as root.
    #[cfg(unix)]
    const NON_ROOT_UID: u32 = 65534;

    /// Makes a tempdir for the trust-check tests, or `None` (after saying so)
    /// when the process is not root: those tests need a root-owned directory,
    /// which an unprivileged user cannot create. CI Linux jobs run as root.
    #[cfg(unix)]
    fn root_owned_tempdir(test: &str) -> Option<tempfile::TempDir> {
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().expect("tempdir");
        if std::fs::metadata(dir.path())
            .expect("tempdir metadata")
            .uid()
            != 0
        {
            eprintln!("SKIPPED {test}: needs root to create a root-owned directory");
            return None;
        }
        Some(dir)
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .expect("set permissions");
    }

    /// A root-owned directory that other users can write to lets them add or
    /// replace policy files, so it is ignored and reported, whether the extra
    /// write bit is group or world. The same directory at 0755 is honored.
    #[test]
    #[cfg(unix)]
    fn writable_policy_directory_is_ignored() {
        let Some(dir) = root_owned_tempdir("writable_policy_directory_is_ignored") else {
            return;
        };
        std::fs::write(
            dir.path().join("10-policy.toml"),
            "session_logging_default = true\n",
        )
        .expect("write policy file");

        set_mode(dir.path(), 0o755);
        let (policy, issues) = load_from_directory(dir.path());
        assert_eq!(policy.session_logging_default, Some(true));
        assert!(issues.is_empty(), "{issues:?}");

        for mode in [0o777, 0o775, 0o757] {
            set_mode(dir.path(), mode);
            let (policy, issues) = load_from_directory(dir.path());
            assert_eq!(policy, AdminPolicy::default(), "mode {mode:o}");
            assert_eq!(issues.len(), 1, "mode {mode:o}: {issues:?}");
            assert_eq!(issues[0].key, "policy directory");
            assert!(
                issues[0].reason.contains("writable by group or others"),
                "mode {mode:o}: {issues:?}"
            );
        }
    }

    /// One untrusted file is skipped and reported by name while its
    /// root-owned siblings still apply: a file owned by another user, a
    /// group-writable and a world-writable file, and a symlink to a good file.
    #[test]
    #[cfg(unix)]
    fn untrusted_policy_files_are_skipped_while_trusted_siblings_apply() {
        let Some(dir) = root_owned_tempdir("untrusted_policy_files_are_skipped") else {
            return;
        };
        set_mode(dir.path(), 0o755);
        let write = |name: &str, body: &str, mode: u32| {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("write policy file");
            set_mode(&path, mode);
            path
        };

        write("10-good.toml", "session_logging_default = true\n", 0o644);
        let foreign = write("20-foreign-owner.toml", "theme = \"Light\"\n", 0o644);
        std::os::unix::fs::chown(&foreign, Some(NON_ROOT_UID), Some(NON_ROOT_UID))
            .expect("chown policy file to non-root uid");
        write(
            "30-group-writable.toml",
            &format!(
                "window_mode = \"SessionList\"\n{}",
                provided_entry("ssh", PROVIDED_A, "Jump")
            ),
            0o664,
        );
        write(
            "40-world-writable.toml",
            "osc52_policy = \"Allow\"\n",
            0o666,
        );
        let target = write("target.txt", "updates_enabled = false\n", 0o644);
        std::os::unix::fs::symlink(&target, dir.path().join("50-symlink.toml"))
            .expect("symlink policy file");
        write("60-good-too.toml", "local_api_enabled = false\n", 0o640);

        let (policy, issues) = load_from_directory(dir.path());

        assert_eq!(policy.session_logging_default, Some(true));
        assert_eq!(policy.local_api_enabled, Some(false));
        assert_eq!(policy.theme, None, "foreign-owned file must be ignored");
        assert_eq!(
            policy.window_mode, None,
            "group-writable file must be ignored"
        );
        assert!(
            policy.protocol_profiles.is_empty(),
            "a profile in a group-writable file must be ignored"
        );
        assert_eq!(
            policy.osc52_policy, None,
            "world-writable file must be ignored"
        );
        assert_eq!(
            policy.updates_enabled, None,
            "symlinked file must be ignored"
        );

        let mut skipped: Vec<(String, &str)> = issues
            .iter()
            .map(|issue| {
                let name = Path::new(&issue.source)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .expect("issue source is a file path")
                    .to_string();
                (name, issue.key.as_str())
            })
            .collect();
        skipped.sort();
        assert_eq!(
            skipped,
            [
                ("20-foreign-owner.toml".to_string(), "policy file"),
                ("30-group-writable.toml".to_string(), "policy file"),
                ("40-world-writable.toml".to_string(), "policy file"),
                ("50-symlink.toml".to_string(), "policy file"),
            ]
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.reason.contains("not owned by root"))
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.reason.contains("not a regular file"))
        );
    }

    const PROVIDED_A: &str = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01";
    const PROVIDED_B: &str = "5d2f0c11-8c0a-4f55-8a43-7d6e3c2b1a00";
    const PROVIDED_C: &str = "9e3a7b55-1c2d-4e6f-8a9b-0c1d2e3f4a5b";

    /// One `[[protocol_profiles]]` table of `protocol` with `id` and `name` that sets nothing.
    fn provided_entry(protocol: &str, id: &str, name: &str) -> String {
        format!(
            "[[protocol_profiles]]\nprotocol = \"{protocol}\"\nid = \"{id}\"\nname = \"{name}\"\n"
        )
    }

    fn provided_names(policy: &AdminPolicy) -> Vec<&str> {
        policy
            .protocol_profiles
            .iter()
            .map(ProvidedProfile::name)
            .collect()
    }

    /// The issue reasons, sorted, of the provided profile issues.
    fn provided_reasons(issues: &[PolicyIssue]) -> Vec<String> {
        let mut reasons: Vec<String> = issues
            .iter()
            .filter(|issue| {
                issue.key.starts_with("protocol_profiles")
                    || issue.key.starts_with("ProtocolProfiles")
            })
            .map(|issue| issue.reason.clone())
            .collect();
        reasons.sort();
        reasons
    }

    /// The five refused entries of the plan, each the only problem of its entry.
    fn refused_entries() -> [(&'static str, String, &'static str); 5] {
        [
            (
                "ssh",
                ProfileProtocol::Ssh.builtin_id().0.to_string(),
                "built-in",
            ),
            ("rdp", PROVIDED_A.to_owned(), "already uses this id"),
            ("telnet", PROVIDED_C.to_owned(), "the name is empty"),
            ("gopher", PROVIDED_C.to_owned(), "unknown protocol `gopher`"),
            ("vnc", PROVIDED_C.to_owned(), "the port must not be 0"),
        ]
    }

    #[test]
    fn toml_protocol_profiles_round_trip_every_unit_and_refuse_bad_entries_one_by_one() {
        use crate::model::{RdpProtocolProfile, SshProtocolProfile};

        let mut ssh = SshProtocolProfile::empty("Jump".to_owned());
        ssh.id = ProtocolProfileId(Uuid::parse_str(PROVIDED_A).expect("uuid"));
        ssh.endpoint.port = Some(2222);
        ssh.login.user_name = Some("ops".to_owned());
        ssh.terminal.cursor_blink = Some(false);
        ssh.terminal.scrollback_lines = Some(20_000);
        let mut rdp = RdpProtocolProfile::empty("Desktops".to_owned());
        rdp.id = ProtocolProfileId(Uuid::parse_str(PROVIDED_B).expect("uuid"));
        rdp.endpoint.port = Some(3390);
        rdp.connect.attempts = Some(3);
        let valid = [ProvidedProfile::Ssh(ssh), ProvidedProfile::Rdp(rdp)];
        #[derive(Serialize)]
        struct File<'a> {
            protocol_profiles: &'a [ProvidedProfile],
        }
        let mut body = toml::to_string(&File {
            protocol_profiles: &valid,
        })
        .expect("serialize");
        for (protocol, id, _) in refused_entries() {
            let name = if protocol == "telnet" { "" } else { "Refused" };
            body.push_str(&provided_entry(protocol, &id, name));
            if protocol == "vnc" {
                body.push_str("endpoint = { port = 0 }\n");
            }
        }

        let (policy, issues) = parse_policy_toml(&body, "10-profiles.toml").expect("toml");

        assert_eq!(
            policy.protocol_profiles.iter().collect::<Vec<_>>(),
            valid.iter().collect::<Vec<_>>()
        );
        let reasons = provided_reasons(&issues);
        assert_eq!(reasons.len(), 5, "{issues:#?}");
        for (_, _, needle) in refused_entries() {
            assert!(
                reasons.iter().any(|reason| reason.contains(needle)),
                "{needle}: {reasons:?}"
            );
        }
        assert!(
            issues
                .iter()
                .all(|issue| issue.source == "10-profiles.toml")
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.key == "protocol_profiles #3")
        );
    }

    #[test]
    fn a_protocol_profiles_key_that_is_not_an_array_of_tables_is_reported() {
        let (policy, issues) =
            parse_policy_toml("protocol_profiles = \"ssh\"\n", "test.toml").expect("toml");
        assert!(policy.protocol_profiles.is_empty());
        assert_eq!(issues.len(), 1);
        assert!(issues[0].reason.contains("array of tables"));
        let (policy, issues) =
            parse_policy_toml("protocol_profiles = [1]\n", "test.toml").expect("toml");
        assert!(policy.protocol_profiles.is_empty());
        assert_eq!(issues[0].key, "protocol_profiles #1");
    }

    #[test]
    fn a_repeated_provided_id_across_files_keeps_the_first_sorted_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("20-second.toml"),
            format!(
                "{}{}",
                provided_entry("ssh", PROVIDED_A, "Second"),
                provided_entry("telnet", PROVIDED_B, "Lab")
            ),
        )
        .expect("write");
        std::fs::write(
            dir.path().join("10-first.toml"),
            provided_entry("ssh", PROVIDED_A, "First"),
        )
        .expect("write");

        let (policy, issues) = merge_policy_files(dir.path());

        assert_eq!(provided_names(&policy), ["First", "Lab"]);
        assert_eq!(issues.len(), 1, "{issues:#?}");
        assert!(issues[0].source.ends_with("20-second.toml"));
        assert_eq!(issues[0].key, "protocol_profiles");
        assert!(issues[0].reason.contains("already uses this id"));
        assert!(issues[0].value.starts_with("Second"));
    }

    #[test]
    fn a_profile_in_an_untrusted_policy_file_is_not_provided() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-trusted.toml"),
            provided_entry("ssh", PROVIDED_A, "Trusted"),
        )
        .expect("write");
        std::fs::write(
            dir.path().join("20-writable.toml"),
            provided_entry("ssh", PROVIDED_B, "Untrusted"),
        )
        .expect("write");

        let (policy, issues) = merge_policy_files_checked(dir.path(), &|path| {
            path.ends_with("20-writable.toml")
                .then(|| "writable by group or others".to_owned())
        });

        assert_eq!(provided_names(&policy), ["Trusted"]);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "policy file");
    }

    /// A registry source with only the `ProtocolProfiles` subkey.
    struct ProfileValues(Result<Vec<SubkeyValue>, String>);

    impl PolicySource for ProfileValues {
        fn kind(&self, _: &str) -> ValueKind {
            ValueKind::Missing
        }

        fn string(&self, _: &str) -> Option<String> {
            None
        }

        fn dword(&self, _: &str) -> Option<u32> {
            None
        }

        fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
            if name == PROTOCOL_PROFILES_SUBKEY {
                self.0.clone()
            } else {
                Ok(Vec::new())
            }
        }
    }

    /// A registry source with only the `SshKnownHostsFiles` subkey.
    struct KnownHostsValues(Result<Vec<SubkeyValue>, String>);

    impl PolicySource for KnownHostsValues {
        fn kind(&self, _: &str) -> ValueKind {
            ValueKind::Missing
        }

        fn string(&self, _: &str) -> Option<String> {
            None
        }

        fn dword(&self, _: &str) -> Option<u32> {
            None
        }

        fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
            if name == SSH_KNOWN_HOSTS_SUBKEY {
                self.0.clone()
            } else {
                Ok(Vec::new())
            }
        }
    }

    #[test]
    fn known_hosts_files_need_absolute_paths_and_add_up_across_policy_files() {
        let absolute = if cfg!(windows) {
            [r"C:\ssh\revoked", r"C:\ssh\cas"]
        } else {
            ["/srv/ssh/revoked", "/srv/ssh/cas"]
        };
        let values: Vec<SubkeyValue> = vec![
            ("2".to_owned(), Ok(absolute[1].to_owned())),
            ("1".to_owned(), Ok(absolute[0].to_owned())),
            ("3".to_owned(), Ok("relative/known_hosts".to_owned())),
            ("4".to_owned(), Err(ValueKind::Dword)),
            ("5".to_owned(), Ok("  ".to_owned())),
            ("6".to_owned(), Ok(absolute[0].to_owned())),
        ];
        let (policy, issues) = map_registry_policy(&KnownHostsValues(Ok(values)));
        assert_eq!(
            policy.ssh_known_hosts_files,
            [PathBuf::from(absolute[0]), PathBuf::from(absolute[1])]
        );
        let keys: Vec<&str> = issues.iter().map(|issue| issue.key.as_str()).collect();
        assert_eq!(keys, [r"SshKnownHostsFiles\3", r"SshKnownHostsFiles\4"]);

        let (unreadable, issues) =
            map_registry_policy(&KnownHostsValues(Err("access denied".to_owned())));
        assert!(unreadable.ssh_known_hosts_files.is_empty());
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, SSH_KNOWN_HOSTS_SUBKEY);

        let toml = |paths: &[&str]| {
            let quoted: Vec<String> = paths.iter().map(|path| format!("{path:?}")).collect();
            parse_policy_toml(
                &format!("ssh_known_hosts_files = [{}]\n", quoted.join(", ")),
                "test.toml",
            )
            .expect("toml")
        };
        let (first, issues) = toml(&[absolute[0], "relative"]);
        assert_eq!(first.ssh_known_hosts_files, [PathBuf::from(absolute[0])]);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ssh_known_hosts_files");
        let (second, issues) = toml(&[absolute[1], absolute[0]]);
        assert!(issues.is_empty(), "{issues:#?}");
        let merged = merge_admin_policy(first, second, "test.toml", &mut Vec::new());
        assert_eq!(
            merged.ssh_known_hosts_files,
            [PathBuf::from(absolute[0]), PathBuf::from(absolute[1])]
        );
        assert!(AdminPolicy::default().ssh_known_hosts_files.is_empty());
    }

    #[test]
    fn registry_protocol_profiles_are_read_in_value_name_order_and_refused_one_by_one() {
        let text = |protocol: &str, id: &str, name: &str, extra: &str| {
            format!("{{ protocol = \"{protocol}\", id = \"{id}\", name = \"{name}\"{extra} }}")
        };
        let mut values: Vec<SubkeyValue> = vec![
            (
                "b".to_owned(),
                Ok(text(
                    "telnet",
                    PROVIDED_B,
                    "Lab",
                    ", endpoint = { port = 2323 }",
                )),
            ),
            (
                "a".to_owned(),
                Ok(format!(
                    "protocol = \"ssh\"\nid = \"{PROVIDED_A}\"\nname = \"Jump\"\n"
                )),
            ),
            ("z-dword".to_owned(), Err(ValueKind::Dword)),
        ];
        for (index, (protocol, id, _)) in refused_entries().into_iter().enumerate() {
            let name = if protocol == "telnet" { "" } else { "Refused" };
            let extra = if protocol == "vnc" {
                ", endpoint = { port = 0 }"
            } else {
                ""
            };
            values.push((format!("r{index}"), Ok(text(protocol, &id, name, extra))));
        }

        let (policy, issues) = map_registry_policy(&ProfileValues(Ok(values)));

        assert_eq!(provided_names(&policy), ["Jump", "Lab"]);
        let reasons = provided_reasons(&issues);
        assert_eq!(reasons.len(), 6, "{issues:#?}");
        for (_, _, needle) in refused_entries() {
            assert!(
                reasons.iter().any(|reason| reason.contains(needle)),
                "{needle}: {reasons:?}"
            );
        }
        let dword = issues
            .iter()
            .find(|issue| issue.key == r"ProtocolProfiles\z-dword")
            .expect("the DWORD value is reported");
        assert!(dword.reason.contains("expected REG_SZ, found REG_DWORD"));
        assert!(issues.iter().all(|issue| issue.source == "registry"));
    }

    #[test]
    fn an_unreadable_protocol_profiles_subkey_is_reported() {
        let (policy, issues) = map_registry_policy(&ProfileValues(Err(
            "the subkey cannot be opened: denied".to_owned(),
        )));
        assert!(policy.protocol_profiles.is_empty());
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, PROTOCOL_PROFILES_SUBKEY);
        assert!(issues[0].reason.contains("denied"));
    }
}

/// Keeps `policy.rs`, the ADMX/ADML templates and the admin reference naming the same values.
#[cfg(test)]
mod templates_in_step {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    const ADMX: &str = include_str!("../../../../docs/admin/templates/transitus.admx");
    const ADML: &str = include_str!("../../../../docs/admin/templates/en-US/transitus.adml");
    const REFERENCE: &str = include_str!("../../../../docs/admin/policy-reference.md");
    const PROFILES_PAGE: &str = include_str!("../../../../docs/admin/protocol-profiles-policy.md");

    /// The bodies of the fenced blocks tagged `lang` in `text`.
    fn fenced<'a>(text: &'a str, lang: &str) -> Vec<&'a str> {
        let marker = format!("```{lang}\n");
        text.split(marker.as_str())
            .skip(1)
            .filter_map(|rest| rest.split("```").next())
            .collect()
    }

    #[test]
    fn the_protocol_profile_examples_of_the_admin_page_are_provided_without_problems() {
        let files = fenced(PROFILES_PAGE, "toml");
        assert_eq!(files.len(), 1);
        let (policy, issues) = parse_policy_toml(files[0], "example.toml").expect("toml");
        assert!(issues.is_empty(), "{issues:#?}");
        let protocols: BTreeSet<&str> = policy
            .protocol_profiles
            .iter()
            .map(|profile| profile.protocol().slug())
            .collect();
        assert_eq!(protocols.len(), crate::model::ProfileProtocol::ALL.len());

        let values = fenced(PROFILES_PAGE, "text");
        assert_eq!(values.len(), 1);
        let (profile, unknown) = ProvidedProfile::from_text(values[0]).expect("registry example");
        assert!(unknown.is_empty());
        let mut provided = ProvidedProfiles::default();
        provided
            .admit(profile)
            .expect("the registry example is admitted");
    }

    /// Every value of `attr="..."` in `text`, in document order.
    fn attribute_values<'a>(text: &'a str, attr: &str) -> Vec<&'a str> {
        let marker = format!(" {attr}=\"");
        text.split(marker.as_str())
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect()
    }

    /// The `id` of every `<element ...>` in `text`.
    fn element_ids<'a>(text: &'a str, element: &str) -> BTreeSet<&'a str> {
        let marker = format!("<{element}");
        text.split(marker.as_str())
            .skip(1)
            .filter_map(|rest| attribute_values(rest.split('>').next()?, "id").pop())
            .collect()
    }

    /// Every `X` of a `$(prefix.X)` reference in `text`.
    fn references<'a>(text: &'a str, prefix: &str) -> BTreeSet<&'a str> {
        let marker = format!("$({prefix}.");
        text.split(marker.as_str())
            .skip(1)
            .filter_map(|rest| rest.split(')').next())
            .collect()
    }

    /// Answers the values that unlock dependent reads (a custom proxy, an automatic update
    /// window) and records every name `map_registry_policy` asks about.
    #[derive(Default)]
    struct Recorder {
        asked: RefCell<BTreeSet<String>>,
        subkeys: RefCell<BTreeSet<String>>,
    }

    impl PolicySource for Recorder {
        fn kind(&self, name: &str) -> ValueKind {
            self.asked.borrow_mut().insert(name.to_string());
            match name {
                "ProxyMode" | "ProxyHost" | "UpdateMode" => ValueKind::String,
                "ProxyPort" => ValueKind::Dword,
                _ => ValueKind::Missing,
            }
        }

        fn string(&self, name: &str) -> Option<String> {
            match name {
                "ProxyMode" => Some("Custom".to_string()),
                "ProxyHost" => Some("proxy.example".to_string()),
                "UpdateMode" => Some("Auto".to_string()),
                _ => None,
            }
        }

        fn dword(&self, _name: &str) -> Option<u32> {
            Some(3128)
        }

        fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
            self.subkeys.borrow_mut().insert(name.to_string());
            Ok(Vec::new())
        }
    }

    fn registry_value_names() -> BTreeSet<String> {
        let recorder = Recorder::default();
        map_registry_policy(&recorder);
        recorder.asked.into_inner()
    }

    fn registry_subkey_names() -> BTreeSet<String> {
        let recorder = Recorder::default();
        map_registry_policy(&recorder);
        recorder.subkeys.into_inner()
    }

    #[test]
    fn the_admx_lists_write_exactly_the_subkeys_policy_rs_reads() {
        let declared: BTreeSet<String> = attribute_values(ADMX, "key")
            .into_iter()
            .filter_map(|key| key.strip_prefix(r"Software\Policies\Transitus\"))
            .map(str::to_string)
            .collect();
        assert_eq!(declared, registry_subkey_names());
        assert!(!declared.is_empty());
    }

    #[test]
    fn the_admx_declares_exactly_the_registry_values_policy_rs_reads() {
        let declared: BTreeSet<String> = attribute_values(ADMX, "valueName")
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(declared, registry_value_names());
    }

    #[test]
    fn every_admx_string_and_presentation_reference_resolves_in_the_adml() {
        for prefix in ["string", "presentation"] {
            let defined = element_ids(ADML, prefix);
            let referenced = references(ADMX, prefix);
            assert!(!referenced.is_empty(), "no $({prefix}.*) references found");
            for id in referenced {
                assert!(
                    defined.contains(id),
                    "the ADMX references $({prefix}.{id}) but the ADML does not define it"
                );
            }
        }
    }

    #[test]
    fn the_admin_reference_names_every_toml_key_and_registry_value() {
        for key in KNOWN_TOML_KEYS {
            assert!(
                REFERENCE.contains(&format!("`{key}`")),
                "policy-reference.md does not mention the TOML key `{key}`"
            );
        }
        for name in registry_value_names()
            .into_iter()
            .chain(registry_subkey_names())
        {
            assert!(
                REFERENCE.contains(&format!("`{name}`")),
                "policy-reference.md does not mention the registry value `{name}`"
            );
        }
    }
}
