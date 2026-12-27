//! Admin policy overlay: a separate, non-user-writable settings source the
//! app only ever reads - Windows `HKLM\Software\Policies\Transitus`
//! (machine-wide registry) and Linux `/etc/transitus/policy.d/*.toml`
//! (root-owned directory). Per `docs/dev/security-model.md` (Admin policy and enterprise),
//! "Policy overrides user config and locks UI": any field present here is
//! authoritative and marked locked by [`crate::settings::resolve_settings`].
//!
//! Value-mapping (registry values / TOML fields -> [`AdminPolicy`]) is kept
//! separate from I/O (`registry::map_registry_policy`, `toml::parse_policy_toml`) so it
//! is unit-testable on any host OS without touching the real registry or
//! filesystem locations; only the real I/O entry points
//! (`registry::windows_io::load_from_registry`, `toml::load_from_directory`) are
//! OS-specific. The value checks both sources share live in `validate`.

#[cfg(any(windows, test))]
mod registry;
#[cfg(test)]
mod tests;
mod toml;
mod validate;

pub use self::toml::merge_policy_files;

use std::path::PathBuf;

use serde::Serialize;

use super::provided_profiles::{ParsedProfile, ProvidedProfiles};
use super::types::{
    GraphicsBackend, LogLevel, Osc52Policy, ProxyMode, SshHostKeySettings, ThemeChoice, UpdateMode,
    WindowMode,
};
use crate::model::SshConfigProfileId;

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
/// Not serialisable: the TOML keys are defined only by `toml::KNOWN_TOML_KEYS` and
/// `toml::build_admin_policy_from_toml` (for example the SSH host key settings are flat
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
    /// [`SiteAllowlist`](crate::settings::SiteAllowlist). An empty list or one with no valid
    /// entry allows none; absent leaves every site allowed.
    pub rdp_webauthn_allowed_sites: Option<Vec<String>>,
    /// RDP audio output (remote sound played on this computer), with the same meaning as
    /// `rdp_clipboard`. Each session has it off until the user turns it on.
    pub rdp_audio_output: Option<bool>,
    /// The RDP graphics pipeline with H.264, with the same meaning as `rdp_clipboard`. Each
    /// session has it off until the user turns it on.
    pub rdp_h264: Option<bool>,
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

    /// The most history lines any terminal keeps, within
    /// 0..=[`SCROLLBACK_MAX_LINES`](crate::model::SCROLLBACK_MAX_LINES) (0 keeps none): a
    /// session's own or inherited value above it is used up to it. Absent leaves the history to
    /// each session.
    pub terminal_scrollback_max_lines: Option<u32>,

    /// Sessions a multi-connect may open before it asks first, within
    /// 0..=[`MAX_CONNECT_CONFIRM_ABOVE`](crate::settings::MAX_CONNECT_CONFIRM_ABOVE) (0 never
    /// asks). Absent leaves it to the user.
    pub connect_confirm_above: Option<u32>,

    /// Whether session tabs close once their session was connected and then disconnected. Absent
    /// leaves it to the user.
    pub close_tab_on_disconnect: Option<bool>,

    /// Whether one action that would disconnect two or more sessions asks first. Absent
    /// leaves it to the user.
    pub confirm_close_live_sessions: Option<bool>,

    /// Whether opening a session from the session list slides an unpinned list away. Absent
    /// leaves it to the user.
    pub collapse_session_list_on_open: Option<bool>,

    /// Whether editor sections other than General start collapsed. Absent leaves it to the user.
    pub editor_collapse_sections: Option<bool>,

    /// Whether an editor search expands the sections that match it. Absent leaves it to the
    /// user.
    pub editor_expand_on_search: Option<bool>,

    /// Whether a reconnect of an existing terminal tab clears its scrollback history. Absent
    /// leaves it to the user.
    pub clear_scrollback_on_reconnect: Option<bool>,

    /// SSH host key checking, each field managed on its own: `tofu = Some(false)` refuses unknown
    /// hosts instead of asking, `strict_kex_required = Some(true)` refuses servers without strict
    /// KEX, `allow_legacy_hostkey_algos = Some(false)` forbids legacy host key algorithms. A set
    /// field wins over the user's value and locks it; an unset one is left to the user.
    pub ssh_host_key: SshHostKeySettings,
    /// More known_hosts files (absolute paths) every SSH host key check reads, never writes,
    /// next to the user's and the system-wide OpenSSH files: host CAs (`@cert-authority`),
    /// revocations (`@revoked`) and pinned keys. Empty when unmanaged; policy files add to the
    /// list, each path once.
    pub ssh_known_hosts_files: Vec<PathBuf>,
    /// SSH hosts a trusted host CA (`@cert-authority`) covers: `Some(true)` refuses such a host
    /// when it presents a plain key or a certificate from another CA, instead of asking with the
    /// danger prompt; `Some(false)` or absent keeps the prompt.
    pub ssh_ca_hosts_require_certificate: Option<bool>,

    /// Protocol profiles the administrator provides, read-only for users; each was admitted by
    /// [`ProvidedProfiles::admit`]. Empty when unmanaged. Policy files add to the list instead of
    /// replacing it, and a repeated id keeps the first file's profile.
    pub protocol_profiles: ProvidedProfiles,
}

/// Shortest update check interval an admin policy may set (hours).
pub const MIN_UPDATE_CHECK_INTERVAL_HOURS: u32 = 1;
/// Longest update check interval an admin policy may set (hours; 30 days).
pub const MAX_UPDATE_CHECK_INTERVAL_HOURS: u32 = 720;

impl AdminPolicy {
    /// Loads the platform admin policy: the registry on Windows, `/etc`
    /// policy files on unix. Never an error - a missing/unreadable source
    /// is "no policy", not a failure. Any present-but-invalid value is
    /// rejected (the field stays unmanaged) and reported in the returned
    /// [`PolicyIssue`] list rather than silently dropped.
    #[cfg(windows)]
    pub fn load() -> (Self, Vec<PolicyIssue>) {
        registry::windows_io::load_from_registry(DEFAULT_WINDOWS_POLICY_KEY)
    }

    /// Loads the platform admin policy: the registry on Windows, `/etc`
    /// policy files on unix. Never an error - a missing/unreadable source
    /// is "no policy", not a failure. Any present-but-invalid value is
    /// rejected (the field stays unmanaged) and reported in the returned
    /// [`PolicyIssue`] list rather than silently dropped.
    #[cfg(unix)]
    pub fn load() -> (Self, Vec<PolicyIssue>) {
        self::toml::load_from_directory(std::path::Path::new(DEFAULT_LINUX_POLICY_DIR))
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
        confirm_close_live_sessions: merge_field(
            base.confirm_close_live_sessions,
            overlay.confirm_close_live_sessions,
        ),
        collapse_session_list_on_open: merge_field(
            base.collapse_session_list_on_open,
            overlay.collapse_session_list_on_open,
        ),
        editor_collapse_sections: merge_field(
            base.editor_collapse_sections,
            overlay.editor_collapse_sections,
        ),
        editor_expand_on_search: merge_field(
            base.editor_expand_on_search,
            overlay.editor_expand_on_search,
        ),
        clear_scrollback_on_reconnect: merge_field(
            base.clear_scrollback_on_reconnect,
            overlay.clear_scrollback_on_reconnect,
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

/// `base` followed by the paths of `overlay` it does not list yet.
fn with_new_paths(mut base: Vec<PathBuf>, overlay: Vec<PathBuf>) -> Vec<PathBuf> {
    for path in overlay {
        if !base.contains(&path) {
            base.push(path);
        }
    }
    base
}
