//! Precedence resolution: `policy > user > default`, plus per-field locked
//! metadata the UI uses to disable editing on any field an admin
//! policy manages.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::model::{RdpChannelGate, SshConfigProfileId, SshForwardingGate};
use crate::paths::AppPaths;

use super::mouse::MouseSettings;
use super::pkcs11_module::Pkcs11ModuleSetting;
use super::policy::AdminPolicy;
use super::provided_profiles::ProvidedProfiles;
use super::script_library::ScriptLibrarySetting;
use super::site_allowlist::SiteAllowlist;
use super::types::{
    ConnectBarChord, GraphicsBackend, LogLevel, Osc52Policy, ProxyMode, ResultWindowSetting,
    SshHostKeySettings, ThemeChoice, TitleBarStyle, UpdateMode, WindowMode,
};
use super::typography::TypographySettings;
use super::user_settings::UserSettings;

/// Update check interval used when no admin policy sets one.
pub const DEFAULT_UPDATE_CHECK_INTERVAL_HOURS: u32 = 24;

/// The range the vault idle lock is clamped to, in minutes; an admin maximum must lie in it.
pub(crate) const VAULT_IDLE_LOCK_MINUTES: (u32, u32) = (1, 10_080);

/// The longest tooltip delay, in milliseconds.
pub const MAX_TOOLTIP_DELAY_MS: u32 = 5_000;

/// The most sessions a multi-connect may open before it asks, the top of the setting's range.
pub const MAX_CONNECT_CONFIRM_ABOVE: u32 = 1_000;

/// The most unanswered keepalive probes in a row the setting may allow, the top of its range.
pub const MAX_KEEPALIVE_MISS_LIMIT: u32 = 100;

/// The most sessions the session list's history may keep, the top of the setting's range.
pub const MAX_HISTORY_MAX: u16 = 100;

/// The longest session or application log retention, in days.
pub const MAX_SESSION_LOG_RETENTION_DAYS: u16 = 3650;

/// Resolves one field's effective value and lock state against
/// `policy > user > default` precedence: `policy`'s value wins and marks
/// the field locked when present; otherwise `user`'s value applies when
/// available, falling back to `default` when no user settings were loaded
/// at all (first launch, or a missing/corrupt settings file the caller
/// chose not to treat as fatal). The one generic helper every field of
/// [`resolve_settings`] goes through, rather than one copy-pasted
/// resolution per field.
fn resolve_field<T: Clone>(policy: Option<&T>, user: Option<&T>, default: &T) -> (T, bool) {
    match policy {
        Some(value) => (value.clone(), true),
        None => (user.unwrap_or(default).clone(), false),
    }
}

/// The admin restrictions on SSH algorithm profiles; the default restricts nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshAlgorithmPolicy {
    /// Every profile that enables legacy algorithms is refused.
    pub forbid_legacy: bool,
    /// When `Some`, only these profiles may be used; an empty list allows none.
    pub allowed_profiles: Option<Vec<SshConfigProfileId>>,
}

/// The resolved value of every settings field after applying
/// `policy > user > default` precedence - what the UI and every
/// consumer of a single setting (e.g. the settings layer reading `pkcs11_module_path`)
/// reads.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveSettings {
    pub theme: ThemeChoice,
    /// Id of the custom theme the user picked; `None` when unset or when an admin policy locks
    /// the theme.
    pub custom_theme: Option<String>,
    pub window_mode: WindowMode,
    /// Who draws the window title bars; only the user sets it.
    pub title_bar: TitleBarStyle,
    /// The keys that focus the connect bar; only the user sets it.
    pub connect_bar_chord: ConnectBarChord,
    /// Milliseconds before a tooltip shows (`0` at once), clamped to 0-[`MAX_TOOLTIP_DELAY_MS`];
    /// only the user sets it.
    pub tooltip_delay_ms: u32,
    /// Sessions a multi-connect may open before it asks first (`0` never asks): the policy value
    /// when set, else the user's, clamped to 0-[`MAX_CONNECT_CONFIRM_ABOVE`].
    pub connect_confirm_above: u32,
    /// Unanswered protocol keepalive probes in a row after which an SSH or Telnet session ends
    /// (`0` never), clamped to 0-[`MAX_KEEPALIVE_MISS_LIMIT`]; only the user sets it. A keepalive
    /// profile's own limit wins over it.
    pub keepalive_miss_limit: u32,
    pub update_mode: UpdateMode,
    /// Log terminal sessions: the policy value when it manages it (the resolver's policy baseline,
    /// [`crate::profiles::PolicyBaseline`]), else the user's older Settings value, which the
    /// protocol default profiles took over and nothing reads any more.
    pub session_logging_default: bool,
    /// Days after which start-up deletes old session logs, clamped to 1-[`MAX_SESSION_LOG_RETENTION_DAYS`];
    /// `None` (a stored `0` too) keeps them. Only the user sets it.
    pub session_log_retention_days: Option<u16>,
    /// Days after which start-up deletes old application logs, clamped to 1-[`MAX_SESSION_LOG_RETENTION_DAYS`];
    /// `None` (a stored `0` too) keeps them. Only the user sets it.
    pub app_log_retention_days: Option<u16>,
    /// The session log file name format, trimmed; `None` (an empty one too) is the default. Only
    /// the user sets it.
    pub session_log_name_format: Option<String>,
    pub osc52_policy: Osc52Policy,
    pub local_api_enabled: bool,
    /// Owner connections of the local API may act as a script: the user's switch, no admin
    /// policy sets it.
    pub local_api_script_identities: bool,
    pub proxy: ProxyMode,
    pub log_level: LogLevel,
    pub pkcs11_module_path: Option<PathBuf>,
    /// The script library folder as the user typed it; resolve it with
    /// [`super::ScriptLibrarySetting`]. Only the user sets it.
    pub script_library_dir: Option<PathBuf>,
    /// Whether the result window of a finished script run opens by itself. Only the user sets it.
    pub script_result_window: ResultWindowSetting,
    /// Whether the built-in scripts are listed. Only the user sets it.
    pub enable_builtin_scripts: bool,
    /// Whether the user paused every script trigger. Only the user sets it; the admin policy
    /// that forbids triggers wins over it.
    pub pause_script_triggers: bool,
    /// Which RDP virtual channels sessions may use; only an admin policy restricts it.
    pub rdp_channels: RdpChannelGate,
    /// The sites RDP WebAuthn requests may name; `None` (no administrator list) allows every
    /// site, a list with no valid entry allows none.
    pub rdp_webauthn_sites: Option<SiteAllowlist>,
    /// What SSH sessions may forward (port forwarding, binds beyond loopback, agent, X11); only
    /// an admin policy restricts it.
    pub ssh_forwarding_gate: SshForwardingGate,
    /// Local shell sessions may be created, opened and driven; `false` only when the admin
    /// policy forbids them.
    pub local_shells_allowed: bool,
    /// SSH port knocking may be sent and stored on sessions; `false` only when the admin policy
    /// forbids it.
    pub ssh_port_knocking: bool,

    /// The admin policy forbids accepting a changed server identity; `false` when
    /// unmanaged, so users may update as before.
    pub forbid_changed_identity_update: bool,

    /// The admin policy forbids unattended vault unlock; `false` when unmanaged. Read by the CLI
    /// before it enables or uses an unattended key.
    pub forbid_unattended_vault_unlock: bool,

    /// The admin policy forbids scripts to read or write script secrets; `false` when
    /// unmanaged. Read by the app and the CLI when they build the automation API.
    pub forbid_script_secrets: bool,

    /// The admin policy stops every script from running on its own in the app; `false` when
    /// unmanaged. Manual runs, button bars and the command line are unaffected.
    pub forbid_script_triggers: bool,

    /// The admin policy forbids KeePass credential sources; `false` when unmanaged.
    pub forbid_keepass_sources: bool,

    /// The admin policy forbids the Bitwarden CLI credential source; `false` when unmanaged.
    pub forbid_bitwarden_cli_source: bool,

    /// The Bitwarden CLI executable the administrator points every Bitwarden source to; `None`
    /// leaves it to each source. Only an admin policy sets it.
    pub bitwarden_cli_path: Option<PathBuf>,

    /// The admin policy stops unattended unlocks of external credential sources; `false` when
    /// unmanaged.
    pub forbid_unattended_external_sources: bool,

    /// Which SSH algorithm profiles sessions may use; unrestricted when unmanaged.
    pub ssh_algorithm_policy: SshAlgorithmPolicy,

    /// Update checks are allowed; `false` only when the admin policy turned them off.
    pub updates_enabled: bool,
    /// Update checks run by themselves on a schedule: the policy `updates_enabled` value
    /// when set (it wins either way), else the user's `update_checks`. A manual check does not
    /// depend on it; only `updates_enabled` stops that.
    pub background_checks: bool,
    /// Hours between background update checks: the policy value, else
    /// [`DEFAULT_UPDATE_CHECK_INTERVAL_HOURS`].
    pub update_check_interval_hours: u32,
    /// Minutes without user input before the vault locks, the user's value clamped to 1-10080 (7 days)
    /// and held to the admin policy maximum when one is set; `None` never locks on idle, which
    /// a maximum rules out.
    pub vault_idle_lock_minutes: Option<u32>,
    /// The vault locks when the OS reports a screen lock or suspend: the policy value when set
    /// (it wins either way), else the user's switch.
    pub lock_vault_on_screen_lock: bool,
    /// Session tabs close once their session was connected and then disconnected: the policy
    /// value when set (it wins either way), else the user's switch.
    pub close_tab_on_disconnect: bool,
    /// One action that would disconnect two or more sessions asks first: the policy value
    /// when set (it wins either way), else the user's switch.
    pub confirm_close_live_sessions: bool,
    /// Opening a session from the session list slides an unpinned list away: the policy value
    /// when set (it wins either way), else the user's switch.
    pub collapse_session_list_on_open: bool,
    /// Editor sections other than General start collapsed: the policy value when set (it wins
    /// either way), else the user's switch.
    pub editor_collapse_sections: bool,
    /// An editor search expands the sections that match it: the policy value when set (it wins
    /// either way), else the user's switch.
    pub editor_expand_on_search: bool,
    /// A reconnect of an existing terminal tab clears its scrollback history first: the policy
    /// value when set (it wins either way), else the user's switch.
    pub clear_scrollback_on_reconnect: bool,
    /// How many sessions the session list's history keeps, the user's value clamped to
    /// 1-[`MAX_HISTORY_MAX`]; no admin policy sets it.
    pub history_max: u16,
    /// The session list's history is emptied at exit: the user's switch, no admin policy sets it.
    pub history_clear_on_exit: bool,
    /// Files downloaded into a folder of the user's choice get the Windows Mark of the Web: the
    /// user's switch, no admin policy sets it.
    pub mark_downloads: bool,
    /// Terminal escape-sequence strict mode is on; `false` when unmanaged, so terminals keep the
    /// validated defaults.
    pub escape_strict_mode: bool,
    /// The most history lines any terminal keeps, as the admin policy sets it (0 keeps none);
    /// `None` when unmanaged, so each session's own limit stands.
    pub terminal_scrollback_cap: Option<u32>,
    /// The user's SSH host key choices and the admin policy's, kept apart: the verifier layers
    /// them itself (admin over user over its defaults) and the UI needs to know which layer set
    /// a value.
    pub ssh_host_key_user: SshHostKeySettings,
    pub ssh_host_key_admin: SshHostKeySettings,
    /// The known_hosts files the admin policy adds to every SSH host key check, read-only next
    /// to the OpenSSH files; empty when unmanaged.
    pub ssh_known_hosts_files: Vec<PathBuf>,
    /// The admin policy refuses an SSH host a trusted CA covers when it comes without a valid
    /// certificate from that CA; `false` when unmanaged, so the user is asked with a danger prompt.
    pub ssh_ca_hosts_require_certificate: bool,
    /// The protocol profiles the admin policy provides: listed and resolved next to the stored
    /// ones and read-only. Empty when unmanaged.
    pub provided_protocol_profiles: ProvidedProfiles,
    /// The dialog window kinds whose size and position are not remembered; the user's list, no
    /// admin policy sets it.
    pub windows_not_remembered: BTreeSet<String>,
    /// Whether button bar buttons and the command line may run a built-in script. Only the user
    /// sets it.
    pub allow_builtin_script_runs: bool,
    /// The graphics backend the renderer tries first, from the next start.
    pub graphics_backend: GraphicsBackend,
    /// Whether the window connects to X11 on Linux, from the next start; only the user sets it.
    pub use_x11: bool,
    /// The typography values, clamped to their ranges; only the user sets them.
    pub typography: TypographySettings,
    /// The mouse and scrolling values, clamped to their ranges; only the user sets them.
    pub mouse: MouseSettings,
}

impl EffectiveSettings {
    /// The script library folder: the user's absolute `script_library_dir`, else
    /// `<data dir>/scripts`. Everything that lists, resolves or scans library scripts uses it.
    pub fn script_library_root(&self, paths: &AppPaths) -> PathBuf {
        ScriptLibrarySetting::new(self.script_library_dir.as_deref()).root_or(paths.scripts_dir())
    }
}

/// Per-field `true` when an admin policy locked that field (i.e. the
/// corresponding [`AdminPolicy`] field was present), so the UI
/// can disable editing without needing to re-derive precedence itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockedFields {
    pub theme: bool,
    pub window_mode: bool,
    pub update_mode: bool,
    pub session_logging_default: bool,
    pub osc52_policy: bool,
    pub local_api_enabled: bool,
    pub proxy: bool,
    pub log_level: bool,
    pub graphics_backend: bool,
    pub pkcs11_module_path: bool,
    /// The admin policy turned RDP clipboard off: the per-session choice is locked off.
    pub rdp_clipboard: bool,
    /// The admin policy turned RDP drive redirection off, likewise.
    pub rdp_drive_redirection: bool,
    /// The admin policy turned RDP smart card redirection off, likewise.
    pub rdp_smartcard_redirection: bool,
    /// The admin policy forbids smart card sign-in without NLA, likewise.
    pub rdp_smartcard_nla_fallback: bool,
    /// The admin policy turned RDP WebAuthn redirection off, likewise.
    pub rdp_webauthn_redirection: bool,
    /// The admin policy forces the WebAuthn request prompt on, likewise.
    pub rdp_webauthn_prompt: bool,
    /// The admin policy forbids RDP sessions without NLA, likewise.
    pub rdp_allow_tls_only: bool,
    /// The admin policy turned RDP audio output off, likewise.
    pub rdp_audio_output: bool,
    /// The admin policy turned the RDP graphics pipeline with H.264 off, likewise.
    pub rdp_h264: bool,
    /// The admin policy locks the RD Gateway host and port of sessions, likewise.
    pub rdp_gateway_host: bool,
    /// The admin policy forbids SSH port forwarding, likewise.
    pub ssh_port_forwarding: bool,
    /// The admin policy forbids SSH forwards beyond loopback, likewise.
    pub ssh_non_loopback_binds: bool,
    /// The admin policy forbids SSH agent forwarding, likewise.
    pub ssh_agent_forwarding: bool,
    /// The admin policy forbids SSH X11 forwarding, likewise.
    pub ssh_x11_forwarding: bool,
    /// The admin policy forbids local shell sessions, likewise.
    pub local_shell_sessions: bool,
    /// The admin policy forbids SSH port knocking, likewise.
    pub ssh_port_knocking: bool,

    /// The admin policy manages `forbid_changed_identity_update`.
    pub forbid_changed_identity_update: bool,

    /// The admin policy manages `forbid_unattended_vault_unlock`.
    pub forbid_unattended_vault_unlock: bool,
    /// The admin policy sets a maximum vault idle lock (`vault_idle_lock_max_minutes`).
    pub vault_idle_lock_minutes: bool,
    /// The admin policy manages `lock_vault_on_screen_lock`.
    pub lock_vault_on_screen_lock: bool,

    /// The admin policy manages `forbid_script_secrets`.
    pub forbid_script_secrets: bool,

    /// The admin policy manages `forbid_script_triggers`.
    pub forbid_script_triggers: bool,

    /// The admin policy manages `ssh_forbid_legacy_algorithms` or `ssh_allowed_profiles`.
    pub ssh_algorithms: bool,

    /// The admin policy manages `updates_enabled`.
    pub updates_enabled: bool,
    /// The admin policy sets whether background checks run: its `updates_enabled` value.
    pub background_checks: bool,
    /// The admin policy manages `update_check_interval_hours`.
    pub update_check_interval_hours: bool,
    /// The admin policy manages `escape_strict_mode`.
    pub escape_strict_mode: bool,
    /// The admin policy manages `terminal_scrollback_max_lines`.
    pub terminal_scrollback_max_lines: bool,
    /// The admin policy manages `connect_confirm_above`.
    pub connect_confirm_above: bool,
    /// The admin policy manages `close_tab_on_disconnect`.
    pub close_tab_on_disconnect: bool,
    /// The admin policy manages `confirm_close_live_sessions`.
    pub confirm_close_live_sessions: bool,
    /// The admin policy manages `collapse_session_list_on_open`.
    pub collapse_session_list_on_open: bool,
    /// The admin policy manages `editor_collapse_sections`.
    pub editor_collapse_sections: bool,
    /// The admin policy manages `editor_expand_on_search`.
    pub editor_expand_on_search: bool,
    /// The admin policy manages `clear_scrollback_on_reconnect`.
    pub clear_scrollback_on_reconnect: bool,
    /// The admin policy manages whether unknown SSH hosts prompt (`ssh_host_key_tofu`).
    pub ssh_host_key_tofu: bool,
    /// The admin policy manages whether servers without strict KEX are refused.
    pub ssh_host_key_strict_kex: bool,
    /// The admin policy manages whether legacy SSH host key algorithms are accepted.
    pub ssh_host_key_legacy: bool,
    /// The admin policy provides at least one protocol profile.
    pub protocol_profiles: bool,
}

/// Resolves `policy > user > default` precedence for every settings field.
///
/// `user` is `None` when no user settings file has been loaded yet (first
/// launch, or a load failure the caller decided not to propagate);
/// `default` is the schema default ([`UserSettings::default`]).
pub fn resolve_settings(
    policy: &AdminPolicy,
    user: Option<&UserSettings>,
    default: &UserSettings,
) -> (EffectiveSettings, LockedFields) {
    let (theme, theme_locked) = resolve_field(
        policy.theme.as_ref(),
        user.map(|u| &u.theme),
        &default.theme,
    );
    let custom_theme = if theme_locked {
        None
    } else {
        user.unwrap_or(default).custom_theme.clone()
    };
    let (window_mode, window_mode_locked) = resolve_field(
        policy.window_mode.as_ref(),
        user.map(|u| &u.window_mode),
        &default.window_mode,
    );
    let (update_mode, update_mode_locked) = resolve_field(
        policy.update_mode.as_ref(),
        user.map(|u| &u.update_mode),
        &default.update_mode,
    );
    let (session_logging_default, session_logging_default_locked) = resolve_field(
        policy.session_logging_default.as_ref(),
        user.map(|u| &u.session_logging_default),
        &default.session_logging_default,
    );
    let (osc52_policy, osc52_policy_locked) = resolve_field(
        policy.osc52_policy.as_ref(),
        user.map(|u| &u.osc52_policy),
        &default.osc52_policy,
    );
    let (local_api_enabled, local_api_enabled_locked) = resolve_field(
        policy.local_api_enabled.as_ref(),
        user.map(|u| &u.local_api_enabled),
        &default.local_api_enabled,
    );
    // An invalid custom proxy is not used; `load_effective` reports it.
    let user_proxy = user
        .map(|u| &u.proxy)
        .filter(|proxy| proxy.validate().is_ok());
    let (proxy, proxy_locked) = resolve_field(policy.proxy.as_ref(), user_proxy, &default.proxy);
    let (log_level, log_level_locked) = resolve_field(
        policy.log_level.as_ref(),
        user.map(|u| &u.log_level),
        &default.log_level,
    );
    let (graphics_backend, graphics_backend_locked) = resolve_field(
        policy.graphics_backend.as_ref(),
        user.map(|u| &u.graphics_backend),
        &default.graphics_backend,
    );
    let (connect_confirm_above, connect_confirm_above_locked) = resolve_field(
        policy.connect_confirm_above.as_ref(),
        user.map(|u| &u.connect_confirm_above),
        &default.connect_confirm_above,
    );
    let (close_tab_on_disconnect, close_tab_on_disconnect_locked) = resolve_field(
        policy.close_tab_on_disconnect.as_ref(),
        user.map(|u| &u.close_tab_on_disconnect),
        &default.close_tab_on_disconnect,
    );
    let (confirm_close_live_sessions, confirm_close_live_sessions_locked) = resolve_field(
        policy.confirm_close_live_sessions.as_ref(),
        user.map(|u| &u.confirm_close_live_sessions),
        &default.confirm_close_live_sessions,
    );
    let (collapse_session_list_on_open, collapse_session_list_on_open_locked) = resolve_field(
        policy.collapse_session_list_on_open.as_ref(),
        user.map(|u| &u.collapse_session_list_on_open),
        &default.collapse_session_list_on_open,
    );
    let (editor_collapse_sections, editor_collapse_sections_locked) = resolve_field(
        policy.editor_collapse_sections.as_ref(),
        user.map(|u| &u.editor_collapse_sections),
        &default.editor_collapse_sections,
    );
    let (editor_expand_on_search, editor_expand_on_search_locked) = resolve_field(
        policy.editor_expand_on_search.as_ref(),
        user.map(|u| &u.editor_expand_on_search),
        &default.editor_expand_on_search,
    );
    let (clear_scrollback_on_reconnect, clear_scrollback_on_reconnect_locked) = resolve_field(
        policy.clear_scrollback_on_reconnect.as_ref(),
        user.map(|u| &u.clear_scrollback_on_reconnect),
        &default.clear_scrollback_on_reconnect,
    );
    // A user path the loader would look up in its search order is not used; `load_effective`
    // reports it.
    let user_pkcs11_module_path = user.map(|u| {
        Pkcs11ModuleSetting::new(u.pkcs11_module_path.as_deref())
            .usable()
            .map(Path::to_path_buf)
    });
    let (pkcs11_module_path, pkcs11_module_path_locked) = resolve_field(
        policy.pkcs11_module_path.as_ref(),
        user_pkcs11_module_path.as_ref(),
        &default.pkcs11_module_path,
    );
    // An allow switch, not a user setting - only a policy that turns a channel off
    // changes anything, and that locks the channel's per-session choice.
    let rdp_clipboard_off = policy.rdp_clipboard == Some(false);
    let rdp_drive_off = policy.rdp_drive_redirection == Some(false);
    let rdp_smartcard_off = policy.rdp_smartcard_redirection == Some(false);
    let rdp_smartcard_nla_fallback_off = policy.rdp_smartcard_nla_fallback == Some(false);
    let rdp_webauthn_off = policy.rdp_webauthn_redirection == Some(false);
    let rdp_webauthn_prompt_forced = policy.rdp_webauthn_prompt == Some(true);
    let rdp_tls_only_off = policy.rdp_allow_tls_only == Some(false);
    let rdp_audio_off = policy.rdp_audio_output == Some(false);
    let rdp_h264_off = policy.rdp_h264 == Some(false);
    let rdp_gateway_required = policy.rdp_gateway_required == Some(true);
    let rdp_gateway_host_locked = policy.rdp_gateway_host_locked == Some(true);
    let rdp_channels = RdpChannelGate {
        clipboard: !rdp_clipboard_off,
        drive_redirection: !rdp_drive_off,
        smartcard_redirection: !rdp_smartcard_off,
        smartcard_nla_fallback: !rdp_smartcard_nla_fallback_off,
        webauthn_redirection: !rdp_webauthn_off,
        webauthn_prompt_forced: rdp_webauthn_prompt_forced,
        tls_only: !rdp_tls_only_off,
        audio_output: !rdp_audio_off,
        h264: !rdp_h264_off,
        gateway_required: rdp_gateway_required,
    };

    // Allow switches likewise: only a policy that turns a forwarding feature off changes anything.
    let ssh_port_forwarding_off = policy.ssh_port_forwarding == Some(false);
    let ssh_non_loopback_binds_off = policy.ssh_non_loopback_binds == Some(false);
    let ssh_agent_forwarding_off = policy.ssh_agent_forwarding == Some(false);
    let ssh_x11_forwarding_off = policy.ssh_x11_forwarding == Some(false);
    let local_shells_off = policy.local_shell_sessions == Some(false);
    let ssh_port_knocking_off = policy.ssh_port_knocking == Some(false);
    let ssh_forwarding_gate = SshForwardingGate {
        port_forwarding: !ssh_port_forwarding_off,
        non_loopback_binds: !ssh_non_loopback_binds_off,
        agent: !ssh_agent_forwarding_off,
        x11: !ssh_x11_forwarding_off,
    };

    // Only an explicit `true` restricts anything; the switch is not a user setting.
    let forbid_changed_identity_update = policy.forbid_changed_identity_update == Some(true);
    let forbid_unattended_vault_unlock = policy.forbid_unattended_vault_unlock == Some(true);
    let forbid_script_secrets = policy.forbid_script_secrets == Some(true);
    let forbid_script_triggers = policy.forbid_script_triggers == Some(true);
    let forbid_keepass_sources = policy.forbid_keepass_sources == Some(true);
    let forbid_bitwarden_cli_source = policy.forbid_bitwarden_cli_source == Some(true);
    let forbid_unattended_external_sources =
        policy.forbid_unattended_external_sources == Some(true);

    // Not a user setting: only a forbid switch set to `true` or an allow list restricts anything.
    let ssh_algorithm_policy = SshAlgorithmPolicy {
        forbid_legacy: policy.ssh_forbid_legacy_algorithms == Some(true),
        allowed_profiles: policy.ssh_allowed_profiles.clone(),
    };
    let ssh_algorithms_locked =
        policy.ssh_forbid_legacy_algorithms.is_some() || policy.ssh_allowed_profiles.is_some();

    // A policy `updates_enabled` value decides background checks too, true or false; with
    // none the user's switch does.
    let (background_checks, background_checks_locked) = resolve_field(
        policy.updates_enabled.as_ref(),
        user.map(|u| &u.update_checks),
        &default.update_checks,
    );
    // Not a user setting; only an explicit `false` stops checks.
    let updates_enabled = policy.updates_enabled != Some(false);
    let update_check_interval_hours = policy
        .update_check_interval_hours
        .unwrap_or(DEFAULT_UPDATE_CHECK_INTERVAL_HOURS);
    let session_log_retention_days = user
        .unwrap_or(default)
        .session_log_retention_days
        .filter(|days| *days != 0)
        .map(|days| days.min(MAX_SESSION_LOG_RETENTION_DAYS));
    let app_log_retention_days = Some(user.unwrap_or(default).app_log_retention_days)
        .filter(|days| *days != 0)
        .map(|days| days.min(MAX_SESSION_LOG_RETENTION_DAYS));
    let (min_idle, max_idle) = VAULT_IDLE_LOCK_MINUTES;
    let user_idle_lock_minutes = user
        .unwrap_or(default)
        .vault_idle_lock_minutes
        .map(|minutes| minutes.clamp(min_idle, max_idle));
    // An admin maximum holds a longer user value to it, and "never" becomes the maximum.
    let vault_idle_lock_minutes = match policy.vault_idle_lock_max_minutes {
        Some(cap) => Some(user_idle_lock_minutes.map_or(cap, |minutes| minutes.min(cap))),
        None => user_idle_lock_minutes,
    };
    let (lock_vault_on_screen_lock, lock_vault_on_screen_lock_locked) = resolve_field(
        policy.lock_vault_on_screen_lock.as_ref(),
        user.map(|u| &u.lock_vault_on_screen_lock),
        &default.lock_vault_on_screen_lock,
    );

    (
        EffectiveSettings {
            theme,
            custom_theme,
            window_mode,
            title_bar: user.unwrap_or(default).title_bar,
            connect_bar_chord: user.unwrap_or(default).connect_bar_chord,
            tooltip_delay_ms: user
                .unwrap_or(default)
                .tooltip_delay_ms
                .min(MAX_TOOLTIP_DELAY_MS),
            connect_confirm_above: connect_confirm_above.min(MAX_CONNECT_CONFIRM_ABOVE),
            keepalive_miss_limit: user
                .unwrap_or(default)
                .keepalive_miss_limit
                .min(MAX_KEEPALIVE_MISS_LIMIT),
            update_mode,
            session_logging_default,
            session_log_retention_days,
            app_log_retention_days,
            session_log_name_format: user
                .and_then(|u| u.session_log_name_format.as_deref())
                .map(str::trim)
                .filter(|format| !format.is_empty())
                .map(str::to_owned),
            osc52_policy,
            local_api_enabled,
            local_api_script_identities: user.unwrap_or(default).local_api_script_identities,
            proxy,
            log_level,
            pkcs11_module_path,
            script_library_dir: user.and_then(|u| u.script_library_dir.clone()),
            script_result_window: user.unwrap_or(default).script_result_window,
            enable_builtin_scripts: user.unwrap_or(default).enable_builtin_scripts,
            pause_script_triggers: user.unwrap_or(default).pause_script_triggers,
            rdp_channels,
            rdp_webauthn_sites: policy
                .rdp_webauthn_allowed_sites
                .as_deref()
                .map(|entries| SiteAllowlist::parse(entries).0),
            ssh_forwarding_gate,
            local_shells_allowed: !local_shells_off,
            ssh_port_knocking: !ssh_port_knocking_off,

            forbid_changed_identity_update,
            forbid_unattended_vault_unlock,
            forbid_script_secrets,
            forbid_script_triggers,
            forbid_keepass_sources,
            forbid_bitwarden_cli_source,
            bitwarden_cli_path: policy.bitwarden_cli_path.clone(),
            forbid_unattended_external_sources,
            ssh_algorithm_policy,
            updates_enabled,
            background_checks,
            update_check_interval_hours,
            vault_idle_lock_minutes,
            lock_vault_on_screen_lock,
            close_tab_on_disconnect,
            confirm_close_live_sessions,
            collapse_session_list_on_open,
            editor_collapse_sections,
            editor_expand_on_search,
            clear_scrollback_on_reconnect,
            history_max: user
                .unwrap_or(default)
                .history_max
                .clamp(1, MAX_HISTORY_MAX),
            history_clear_on_exit: user.unwrap_or(default).history_clear_on_exit,
            mark_downloads: user.unwrap_or(default).mark_downloads,
            escape_strict_mode: policy.escape_strict_mode == Some(true),
            terminal_scrollback_cap: policy.terminal_scrollback_max_lines,
            ssh_host_key_user: user.unwrap_or(default).ssh_host_key,
            ssh_host_key_admin: policy.ssh_host_key,
            ssh_known_hosts_files: policy.ssh_known_hosts_files.clone(),
            ssh_ca_hosts_require_certificate: policy.ssh_ca_hosts_require_certificate == Some(true),
            provided_protocol_profiles: policy.protocol_profiles.clone(),
            windows_not_remembered: user.unwrap_or(default).windows_not_remembered.clone(),
            allow_builtin_script_runs: user.unwrap_or(default).allow_builtin_script_runs,
            graphics_backend,
            use_x11: user.unwrap_or(default).use_x11,
            typography: user.unwrap_or(default).typography.clamped(),
            mouse: user.unwrap_or(default).mouse.clamped(),
        },
        LockedFields {
            theme: theme_locked,
            window_mode: window_mode_locked,
            update_mode: update_mode_locked,
            session_logging_default: session_logging_default_locked,
            osc52_policy: osc52_policy_locked,
            local_api_enabled: local_api_enabled_locked,
            proxy: proxy_locked,
            log_level: log_level_locked,
            graphics_backend: graphics_backend_locked,
            pkcs11_module_path: pkcs11_module_path_locked,
            rdp_clipboard: rdp_clipboard_off,
            rdp_drive_redirection: rdp_drive_off,
            rdp_smartcard_redirection: rdp_smartcard_off,
            rdp_smartcard_nla_fallback: rdp_smartcard_nla_fallback_off,
            rdp_webauthn_redirection: rdp_webauthn_off,
            rdp_webauthn_prompt: rdp_webauthn_prompt_forced,
            rdp_allow_tls_only: rdp_tls_only_off,
            rdp_audio_output: rdp_audio_off,
            rdp_h264: rdp_h264_off,
            rdp_gateway_host: rdp_gateway_host_locked,
            ssh_port_forwarding: ssh_port_forwarding_off,
            ssh_non_loopback_binds: ssh_non_loopback_binds_off,
            ssh_agent_forwarding: ssh_agent_forwarding_off,
            ssh_x11_forwarding: ssh_x11_forwarding_off,
            local_shell_sessions: local_shells_off,
            ssh_port_knocking: ssh_port_knocking_off,

            forbid_changed_identity_update: policy.forbid_changed_identity_update.is_some(),
            forbid_unattended_vault_unlock: policy.forbid_unattended_vault_unlock.is_some(),
            vault_idle_lock_minutes: policy.vault_idle_lock_max_minutes.is_some(),
            lock_vault_on_screen_lock: lock_vault_on_screen_lock_locked,
            forbid_script_secrets: policy.forbid_script_secrets.is_some(),
            forbid_script_triggers: policy.forbid_script_triggers.is_some(),
            ssh_algorithms: ssh_algorithms_locked,
            updates_enabled: policy.updates_enabled.is_some(),
            background_checks: background_checks_locked,
            update_check_interval_hours: policy.update_check_interval_hours.is_some(),
            escape_strict_mode: policy.escape_strict_mode.is_some(),
            terminal_scrollback_max_lines: policy.terminal_scrollback_max_lines.is_some(),
            connect_confirm_above: connect_confirm_above_locked,
            close_tab_on_disconnect: close_tab_on_disconnect_locked,
            confirm_close_live_sessions: confirm_close_live_sessions_locked,
            collapse_session_list_on_open: collapse_session_list_on_open_locked,
            editor_collapse_sections: editor_collapse_sections_locked,
            editor_expand_on_search: editor_expand_on_search_locked,
            clear_scrollback_on_reconnect: clear_scrollback_on_reconnect_locked,
            ssh_host_key_tofu: policy.ssh_host_key.tofu.is_some(),
            ssh_host_key_strict_kex: policy.ssh_host_key.strict_kex_required.is_some(),
            ssh_host_key_legacy: policy.ssh_host_key.allow_legacy_hostkey_algos.is_some(),
            protocol_profiles: !policy.protocol_profiles.is_empty(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SocksVersion;
    use crate::settings::TerminalInputSettings;
    use crate::settings::types::{ProxyConfig, ProxyKind};
    use crate::tab_title::{TabTitle, TabTitleMode};

    fn conflicting_user_settings() -> UserSettings {
        UserSettings {
            theme: ThemeChoice::Light,
            custom_theme: None,
            window_mode: WindowMode::SessionList,
            title_bar: TitleBarStyle::Native,
            connect_bar_chord: ConnectBarChord::Off,
            tooltip_delay_ms: UserSettings::DEFAULT_TOOLTIP_DELAY_MS,
            connect_confirm_above: UserSettings::DEFAULT_CONNECT_CONFIRM_ABOVE,
            keepalive_miss_limit: 9,
            update_mode: UpdateMode::Notify,
            update_checks: false,
            vault_idle_lock_minutes: Some(30),
            lock_vault_on_screen_lock: false,
            close_tab_on_disconnect: false,
            confirm_close_live_sessions: true,
            collapse_session_list_on_open: true,
            editor_collapse_sections: true,
            editor_expand_on_search: true,
            clear_scrollback_on_reconnect: false,
            history_max: 7,
            history_clear_on_exit: false,
            mark_downloads: false,
            session_logging_default: true,
            session_log_retention_days: None,
            app_log_retention_days: UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS,
            session_log_name_format: None,
            osc52_policy: Osc52Policy::Allow,
            local_api_enabled: true,
            local_api_script_identities: true,
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "user-proxy.example".into(),
                port: 3128,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            }),
            log_level: LogLevel::Trace,
            pkcs11_module_path: Some(PathBuf::from(if cfg!(windows) {
                r"C:\user\module.dll"
            } else {
                "/user/module.so"
            })),
            script_library_dir: None,
            script_result_window: ResultWindowSetting::Always,
            enable_builtin_scripts: false,
            pause_script_triggers: true,
            terminal_input: TerminalInputSettings {
                copy_on_select: false,
                confirm_multiline_paste: false,
                alternate_scroll: false,
            },
            remote_action_bar: false,
            tab_title: TabTitle {
                mode: TabTitleMode::Template,
                template: "{host}".to_owned(),
            },
            ssh_host_key: SshHostKeySettings::default(),
            windows_not_remembered: BTreeSet::from(["profiles".to_owned()]),
            allow_builtin_script_runs: false,
            graphics_backend: GraphicsBackend::Vulkan,
            use_x11: true,
            typography: TypographySettings::default(),
            mouse: MouseSettings::default(),
            schema_version: UserSettings::SCHEMA_VERSION,
        }
    }

    #[test]
    fn an_invalid_user_proxy_is_not_used_but_a_valid_socks4a_one_is() {
        let with = |version, credential| UserSettings {
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "proxy.example".into(),
                port: 1080,
                credential,
                username: Some("bob".into()),
                socks_version: version,
            }),
            ..UserSettings::default()
        };
        let proxy = |user: &UserSettings| {
            resolve_settings(
                &AdminPolicy::default(),
                Some(user),
                &UserSettings::default(),
            )
            .0
            .proxy
        };

        let valid = with(SocksVersion::V4a, None);
        assert_eq!(proxy(&valid), valid.proxy);
        let invalid = with(
            SocksVersion::V4a,
            Some(crate::model::CredentialRef::random()),
        );
        assert_eq!(proxy(&invalid), ProxyMode::System);
    }

    #[test]
    fn the_session_log_retention_is_off_by_default_and_clamped_to_1_to_3650_days() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let resolve = |days| {
            let user = UserSettings {
                session_log_retention_days: days,
                ..UserSettings::default()
            };
            resolve_settings(&policy, Some(&user), &default)
                .0
                .session_log_retention_days
        };

        assert_eq!(resolve(None), None);
        assert_eq!(resolve(Some(0)), None, "a stored 0 is off");
        assert_eq!(resolve(Some(1)), Some(1));
        assert_eq!(resolve(Some(90)), Some(90));
        assert_eq!(resolve(Some(3650)), Some(3650));
        assert_eq!(resolve(Some(3651)), Some(3650));
        assert_eq!(resolve(Some(u16::MAX)), Some(3650));
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .session_log_retention_days,
            None
        );
    }

    #[test]
    fn the_app_log_retention_defaults_to_14_days_and_is_clamped_to_1_to_3650_days() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let resolve = |days| {
            let user = UserSettings {
                app_log_retention_days: days,
                ..UserSettings::default()
            };
            resolve_settings(&policy, Some(&user), &default)
                .0
                .app_log_retention_days
        };

        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .app_log_retention_days,
            Some(14)
        );
        assert_eq!(resolve(0), None, "0 keeps every log");
        assert_eq!(resolve(1), Some(1));
        assert_eq!(resolve(3650), Some(3650));
        assert_eq!(resolve(3651), Some(3650));
        assert_eq!(resolve(u16::MAX), Some(3650));
    }

    #[test]
    fn the_session_log_name_format_is_trimmed_and_an_empty_one_is_the_default() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let resolve = |format: Option<&str>| {
            let user = UserSettings {
                session_log_name_format: format.map(str::to_owned),
                ..UserSettings::default()
            };
            resolve_settings(&policy, Some(&user), &default)
                .0
                .session_log_name_format
        };

        assert_eq!(resolve(None), None);
        assert_eq!(resolve(Some("")), None);
        assert_eq!(resolve(Some("   ")), None);
        assert_eq!(
            resolve(Some(" {date}_{host}.log ")).as_deref(),
            Some("{date}_{host}.log")
        );
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .session_log_name_format,
            None
        );
    }

    #[test]
    fn the_vault_idle_lock_follows_the_user_clamped_to_1_to_10080_minutes() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let resolve = |minutes| {
            let user = UserSettings {
                vault_idle_lock_minutes: minutes,
                ..UserSettings::default()
            };
            resolve_settings(&policy, Some(&user), &default)
                .0
                .vault_idle_lock_minutes
        };

        assert_eq!(resolve(Some(30)), Some(30));
        assert_eq!(resolve(None), None, "never stays never");
        assert_eq!(resolve(Some(999)), Some(999));
        assert_eq!(resolve(Some(10_080)), Some(10_080));
        assert_eq!(resolve(Some(20_000)), Some(10_080));
        assert_eq!(resolve(Some(u32::MAX)), Some(10_080));
        assert_eq!(resolve(Some(1)), Some(1));
        assert_eq!(resolve(Some(240)), Some(240));
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .vault_idle_lock_minutes,
            Some(1_440)
        );
    }

    #[test]
    fn a_policy_maximum_holds_a_longer_or_never_idle_lock_to_it_and_locks_the_setting() {
        let policy = AdminPolicy {
            vault_idle_lock_max_minutes: Some(60),
            ..AdminPolicy::default()
        };
        let default = UserSettings::default();
        let resolve = |minutes| {
            let user = UserSettings {
                vault_idle_lock_minutes: minutes,
                ..UserSettings::default()
            };
            resolve_settings(&policy, Some(&user), &default)
        };

        assert_eq!(resolve(Some(1_440)).0.vault_idle_lock_minutes, Some(60));
        assert_eq!(resolve(None).0.vault_idle_lock_minutes, Some(60), "never");
        assert_eq!(resolve(Some(20_000)).0.vault_idle_lock_minutes, Some(60));
        assert_eq!(
            resolve(Some(15)).0.vault_idle_lock_minutes,
            Some(15),
            "shorter stays"
        );
        assert!(resolve(Some(15)).1.vault_idle_lock_minutes);
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert_eq!(
            effective.vault_idle_lock_minutes,
            Some(60),
            "the 1-day default"
        );
        assert!(locked.vault_idle_lock_minutes);

        let (_, unmanaged) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(!unmanaged.vault_idle_lock_minutes);
    }

    #[test]
    fn built_in_scripts_follow_the_user_and_are_listed_without_a_file() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        for on in [false, true] {
            let user = UserSettings {
                enable_builtin_scripts: on,
                ..UserSettings::default()
            };
            let (effective, _) = resolve_settings(&policy, Some(&user), &default);
            assert_eq!(effective.enable_builtin_scripts, on);
        }
        assert!(
            resolve_settings(&policy, None, &default)
                .0
                .enable_builtin_scripts
        );
    }

    #[test]
    fn pausing_script_triggers_follows_the_user_and_is_off_without_a_file() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        for on in [false, true] {
            let user = UserSettings {
                pause_script_triggers: on,
                ..UserSettings::default()
            };
            let (effective, _) = resolve_settings(&policy, Some(&user), &default);
            assert_eq!(effective.pause_script_triggers, on);
        }
        assert!(
            !resolve_settings(&policy, None, &default)
                .0
                .pause_script_triggers
        );
    }

    #[test]
    fn built_in_script_runs_follow_the_user_and_are_allowed_without_a_file() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        for on in [false, true] {
            let user = UserSettings {
                allow_builtin_script_runs: on,
                ..UserSettings::default()
            };
            let (effective, _) = resolve_settings(&policy, Some(&user), &default);
            assert_eq!(effective.allow_builtin_script_runs, on);
        }
        assert!(
            resolve_settings(&policy, None, &default)
                .0
                .allow_builtin_script_runs
        );
    }

    #[test]
    fn the_result_window_setting_is_the_users_and_the_script_default_without_a_file() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        for choice in [
            ResultWindowSetting::ScriptDefault,
            ResultWindowSetting::Always,
            ResultWindowSetting::Never,
        ] {
            let user = UserSettings {
                script_result_window: choice,
                ..UserSettings::default()
            };
            let (effective, _) = resolve_settings(&policy, Some(&user), &default);
            assert_eq!(effective.script_result_window, choice);
        }
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .script_result_window,
            ResultWindowSetting::ScriptDefault
        );
    }

    #[test]
    fn the_close_tab_switch_follows_the_user_and_the_policy_wins_and_locks_it() {
        let default = UserSettings::default();
        for user_value in [false, true] {
            let user = UserSettings {
                close_tab_on_disconnect: user_value,
                ..UserSettings::default()
            };
            let (effective, locked) =
                resolve_settings(&AdminPolicy::default(), Some(&user), &default);
            assert_eq!(effective.close_tab_on_disconnect, user_value);
            assert!(!locked.close_tab_on_disconnect);

            for policy_value in [false, true] {
                let policy = AdminPolicy {
                    close_tab_on_disconnect: Some(policy_value),
                    ..AdminPolicy::default()
                };
                let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
                assert_eq!(effective.close_tab_on_disconnect, policy_value);
                assert!(locked.close_tab_on_disconnect);
            }
        }
        assert!(
            !resolve_settings(&AdminPolicy::default(), None, &default)
                .0
                .close_tab_on_disconnect
        );
    }

    #[test]
    fn the_collapse_switch_follows_the_user_and_the_policy_wins_and_locks_it() {
        let default = UserSettings::default();
        for user_value in [false, true] {
            let user = UserSettings {
                collapse_session_list_on_open: user_value,
                ..UserSettings::default()
            };
            let (effective, locked) =
                resolve_settings(&AdminPolicy::default(), Some(&user), &default);
            assert_eq!(effective.collapse_session_list_on_open, user_value);
            assert!(!locked.collapse_session_list_on_open);

            for policy_value in [false, true] {
                let policy = AdminPolicy {
                    collapse_session_list_on_open: Some(policy_value),
                    ..AdminPolicy::default()
                };
                let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
                assert_eq!(effective.collapse_session_list_on_open, policy_value);
                assert!(locked.collapse_session_list_on_open);
            }
        }
        assert!(
            resolve_settings(&AdminPolicy::default(), None, &default)
                .0
                .collapse_session_list_on_open
        );
    }

    #[test]
    fn the_editor_section_switches_follow_the_user_and_the_policy_wins_and_locks_them() {
        let default = UserSettings::default();
        for user_value in [false, true] {
            let user = UserSettings {
                editor_collapse_sections: user_value,
                editor_expand_on_search: user_value,
                ..UserSettings::default()
            };
            let (effective, locked) =
                resolve_settings(&AdminPolicy::default(), Some(&user), &default);
            assert_eq!(effective.editor_collapse_sections, user_value);
            assert_eq!(effective.editor_expand_on_search, user_value);
            assert!(!locked.editor_collapse_sections);
            assert!(!locked.editor_expand_on_search);

            for policy_value in [false, true] {
                let policy = AdminPolicy {
                    editor_collapse_sections: Some(policy_value),
                    editor_expand_on_search: Some(policy_value),
                    ..AdminPolicy::default()
                };
                let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
                assert_eq!(effective.editor_collapse_sections, policy_value);
                assert_eq!(effective.editor_expand_on_search, policy_value);
                assert!(locked.editor_collapse_sections);
                assert!(locked.editor_expand_on_search);
            }
        }
        let (effective, _) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.editor_collapse_sections);
        assert!(effective.editor_expand_on_search);
    }

    #[test]
    fn the_clear_scrollback_switch_follows_the_user_and_the_policy_wins_and_locks_it() {
        let default = UserSettings::default();
        for user_value in [false, true] {
            let user = UserSettings {
                clear_scrollback_on_reconnect: user_value,
                ..UserSettings::default()
            };
            let (effective, locked) =
                resolve_settings(&AdminPolicy::default(), Some(&user), &default);
            assert_eq!(effective.clear_scrollback_on_reconnect, user_value);
            assert!(!locked.clear_scrollback_on_reconnect);

            for policy_value in [false, true] {
                let policy = AdminPolicy {
                    clear_scrollback_on_reconnect: Some(policy_value),
                    ..AdminPolicy::default()
                };
                let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
                assert_eq!(effective.clear_scrollback_on_reconnect, policy_value);
                assert!(locked.clear_scrollback_on_reconnect);
            }
        }
        let (effective, _) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(!effective.clear_scrollback_on_reconnect);
    }

    #[test]
    fn the_screen_lock_switch_follows_the_user_and_defaults_off() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        for on in [false, true] {
            let user = UserSettings {
                lock_vault_on_screen_lock: on,
                ..UserSettings::default()
            };
            let (effective, _) = resolve_settings(&policy, Some(&user), &default);
            assert_eq!(effective.lock_vault_on_screen_lock, on);
        }
        assert!(
            !resolve_settings(&policy, None, &default)
                .0
                .lock_vault_on_screen_lock
        );
        assert!(
            !resolve_settings(&policy, None, &default)
                .1
                .lock_vault_on_screen_lock
        );
    }

    #[test]
    fn a_policy_screen_lock_switch_wins_over_the_user_either_way_and_locks_it() {
        let default = UserSettings::default();
        for forced in [false, true] {
            let policy = AdminPolicy {
                lock_vault_on_screen_lock: Some(forced),
                ..AdminPolicy::default()
            };
            for on in [false, true] {
                let user = UserSettings {
                    lock_vault_on_screen_lock: on,
                    ..UserSettings::default()
                };
                let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
                assert_eq!(effective.lock_vault_on_screen_lock, forced, "user {on}");
                assert!(locked.lock_vault_on_screen_lock);
            }
        }
    }

    #[test]
    fn the_unremembered_windows_follow_the_user_and_default_to_none() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let user = UserSettings {
            windows_not_remembered: BTreeSet::from(["settings".to_owned()]),
            ..UserSettings::default()
        };
        assert_eq!(
            resolve_settings(&policy, Some(&user), &default)
                .0
                .windows_not_remembered,
            user.windows_not_remembered
        );
        assert!(
            resolve_settings(&policy, None, &default)
                .0
                .windows_not_remembered
                .is_empty()
        );
    }

    /// Acceptance criterion: `resolve_settings` returns the policy value
    /// and `locked = true` for any field present in a synthetic
    /// `AdminPolicy`, regardless of what the user settings file contains
    /// for that field.
    #[test]
    fn policy_field_overrides_conflicting_user_value_and_locks_it() {
        let policy = AdminPolicy {
            theme: Some(ThemeChoice::Dark),
            osc52_policy: Some(Osc52Policy::Deny),
            ..AdminPolicy::default()
        };
        let user = conflicting_user_settings();
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&policy, Some(&user), &default);

        assert_eq!(effective.theme, ThemeChoice::Dark);
        assert!(locked.theme);
        assert_eq!(effective.osc52_policy, Osc52Policy::Deny);
        assert!(locked.osc52_policy);
    }

    #[test]
    fn a_locked_theme_drops_the_custom_theme_and_an_unlocked_one_keeps_it() {
        let user = UserSettings {
            custom_theme: Some("sunset".to_owned()),
            ..conflicting_user_settings()
        };
        let default = UserSettings::default();
        let locked_policy = AdminPolicy {
            theme: Some(ThemeChoice::Dark),
            ..AdminPolicy::default()
        };

        let (locked, flags) = resolve_settings(&locked_policy, Some(&user), &default);
        let (open, _) = resolve_settings(&AdminPolicy::default(), Some(&user), &default);
        let (unset, _) = resolve_settings(&AdminPolicy::default(), None, &default);

        assert!(flags.theme);
        assert_eq!(locked.custom_theme, None);
        assert_eq!(open.custom_theme.as_deref(), Some("sunset"));
        assert_eq!(unset.custom_theme, None);
    }

    #[test]
    fn a_managed_logging_default_wins_and_locks_and_an_unmanaged_one_is_the_users() {
        let user = conflicting_user_settings();
        let policy = AdminPolicy {
            session_logging_default: Some(false),
            ..AdminPolicy::default()
        };

        let (managed, locked) = resolve_settings(&policy, Some(&user), &UserSettings::default());
        let (open, unlocked) = resolve_settings(
            &AdminPolicy::default(),
            Some(&user),
            &UserSettings::default(),
        );

        assert!(!managed.session_logging_default);
        assert!(locked.session_logging_default);
        assert!(open.session_logging_default);
        assert!(!unlocked.session_logging_default);
    }

    #[test]
    fn a_policy_graphics_backend_wins_over_the_user_choice_and_locks_it() {
        let user = conflicting_user_settings();
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&AdminPolicy::default(), Some(&user), &default);
        assert_eq!(effective.graphics_backend, GraphicsBackend::Vulkan);
        assert!(!locked.graphics_backend);

        let policy = AdminPolicy {
            graphics_backend: Some(GraphicsBackend::Software),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
        assert_eq!(effective.graphics_backend, GraphicsBackend::Software);
        assert!(locked.graphics_backend);
    }

    /// Acceptance criterion: `resolve_settings` returns the user value and
    /// `locked = false` for fields absent from policy.
    #[test]
    fn fields_absent_from_policy_use_the_user_value_and_are_unlocked() {
        let policy = AdminPolicy {
            theme: Some(ThemeChoice::Dark),
            ..AdminPolicy::default()
        };
        let user = conflicting_user_settings();
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&policy, Some(&user), &default);

        assert_eq!(effective.window_mode, user.window_mode);
        assert!(!locked.window_mode);
        assert_eq!(effective.local_api_enabled, user.local_api_enabled);
        assert!(!locked.local_api_enabled);
        assert!(effective.local_api_script_identities);
        assert_eq!(effective.pkcs11_module_path, user.pkcs11_module_path);
        assert!(!locked.pkcs11_module_path);
        assert_eq!(effective.title_bar, TitleBarStyle::Native);
        let (effective, _) = resolve_settings(&policy, None, &default);
        assert_eq!(effective.title_bar, TitleBarStyle::Custom, "the default");
    }

    #[test]
    fn a_relative_user_pkcs11_module_path_falls_back_to_auto_discovery() {
        let default = UserSettings::default();
        for path in ["opensc-pkcs11.dll", "lib/x.so"] {
            let user = UserSettings {
                pkcs11_module_path: Some(PathBuf::from(path)),
                ..UserSettings::default()
            };
            let (effective, _) = resolve_settings(&AdminPolicy::default(), Some(&user), &default);
            assert_eq!(effective.pkcs11_module_path, None, "{path}");
        }
    }

    /// Acceptance criterion: no policy source present at all resolves to
    /// user settings, with nothing locked.
    #[test]
    fn no_policy_resolves_to_user_settings_with_nothing_locked() {
        let policy = AdminPolicy::default();
        let user = conflicting_user_settings();
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&policy, Some(&user), &default);

        assert_eq!(effective.theme, user.theme);
        assert_eq!(effective.proxy, user.proxy);
        assert_eq!(effective.pkcs11_module_path, user.pkcs11_module_path);
        assert_eq!(locked, LockedFields::default());
    }

    #[test]
    fn the_keepalive_miss_limit_is_the_users_clamped_and_no_policy_locks_it() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let limit = |user: &UserSettings| {
            resolve_settings(&policy, Some(user), &default)
                .0
                .keepalive_miss_limit
        };
        let with = |keepalive_miss_limit| UserSettings {
            keepalive_miss_limit,
            ..UserSettings::default()
        };

        assert_eq!(limit(&with(0)), 0);
        assert_eq!(limit(&with(7)), 7);
        assert_eq!(limit(&with(u32::MAX)), MAX_KEEPALIVE_MISS_LIMIT);
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .keepalive_miss_limit,
            UserSettings::DEFAULT_KEEPALIVE_MISS_LIMIT
        );
    }

    #[test]
    fn the_history_settings_are_the_users_with_the_size_clamped_to_1_through_100() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let with = |history_max, history_clear_on_exit| UserSettings {
            history_max,
            history_clear_on_exit,
            ..UserSettings::default()
        };
        let resolve = |user: &UserSettings| resolve_settings(&policy, Some(user), &default).0;

        assert_eq!(resolve(&with(0, true)).history_max, 1);
        assert_eq!(resolve(&with(1, true)).history_max, 1);
        assert_eq!(resolve(&with(37, true)).history_max, 37);
        assert_eq!(resolve(&with(100, true)).history_max, 100);
        assert_eq!(resolve(&with(101, true)).history_max, MAX_HISTORY_MAX);
        assert_eq!(resolve(&with(u16::MAX, true)).history_max, 100);
        assert!(!resolve(&with(20, false)).history_clear_on_exit);
        assert!(resolve(&with(20, true)).history_clear_on_exit);
        let unset = resolve_settings(&policy, None, &default).0;
        assert_eq!(unset.history_max, UserSettings::DEFAULT_HISTORY_MAX);
        assert!(unset.history_clear_on_exit);
    }

    #[test]
    fn the_typography_is_the_users_clamped_and_the_default_without_a_user_file() {
        use super::super::typography::{MAX_FONT_SIZE, TypographySettings};
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let user = UserSettings {
            typography: TypographySettings {
                terminal_font_size: 500.0,
                terminal_line_height: f32::NAN,
                ..TypographySettings::default()
            },
            ..UserSettings::default()
        };

        let typography = resolve_settings(&policy, Some(&user), &default)
            .0
            .typography;

        assert_eq!(typography.terminal_font_size, MAX_FONT_SIZE);
        assert_eq!(
            typography.terminal_line_height,
            TypographySettings::default().terminal_line_height
        );
        assert_eq!(
            resolve_settings(&policy, None, &default).0.typography,
            TypographySettings::default()
        );
    }

    #[test]
    fn the_mouse_settings_are_the_users_clamped_and_the_default_without_a_user_file() {
        use super::super::mouse::{MAX_ZOOM_PX, MouseSettings};
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let user = UserSettings {
            mouse: MouseSettings {
                zoom_min_px: 30.0,
                zoom_max_px: 10.0,
                zoom_percent_per_notch: f32::NAN,
                zoom_reset_shortcut: false,
            },
            ..UserSettings::default()
        };

        let mouse = resolve_settings(&policy, Some(&user), &default).0.mouse;

        assert_eq!((mouse.zoom_min_px, mouse.zoom_max_px), (10.0, 30.0));
        assert_eq!(
            mouse.zoom_percent_per_notch,
            MouseSettings::default().zoom_percent_per_notch
        );
        assert!(!mouse.zoom_reset_shortcut);
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .mouse
                .zoom_max_px,
            MAX_ZOOM_PX
        );
    }

    #[test]
    fn the_tooltip_delay_is_the_users_clamped_and_no_policy_locks_it() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let with_delay = |tooltip_delay_ms| UserSettings {
            tooltip_delay_ms,
            ..UserSettings::default()
        };

        let delay = |user: &UserSettings| {
            resolve_settings(&policy, Some(user), &default)
                .0
                .tooltip_delay_ms
        };

        assert_eq!(delay(&with_delay(0)), 0);
        assert_eq!(delay(&with_delay(2500)), 2500);
        assert_eq!(delay(&with_delay(u32::MAX)), MAX_TOOLTIP_DELAY_MS);
        assert_eq!(delay(&with_delay(10_000)), MAX_TOOLTIP_DELAY_MS);
        assert_eq!(MAX_TOOLTIP_DELAY_MS, 5000);
        assert_eq!(
            resolve_settings(&policy, None, &default).0.tooltip_delay_ms,
            UserSettings::DEFAULT_TOOLTIP_DELAY_MS
        );
    }

    #[test]
    fn the_connect_confirm_threshold_is_the_users_clamped_and_unlocked_without_a_policy() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let resolve = |value: u32| {
            let user = UserSettings {
                connect_confirm_above: value,
                ..UserSettings::default()
            };
            resolve_settings(&policy, Some(&user), &default)
        };

        for (stored, expected) in [
            (0, 0),
            (10, 10),
            (1000, 1000),
            (1001, 1000),
            (u32::MAX, 1000),
        ] {
            let (effective, locked) = resolve(stored);
            assert_eq!(effective.connect_confirm_above, expected, "{stored}");
            assert!(!locked.connect_confirm_above, "{stored}");
        }
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert_eq!(effective.connect_confirm_above, 5);
        assert!(!locked.connect_confirm_above);
    }

    #[test]
    fn a_connect_confirm_policy_wins_over_the_user_and_locks_only_itself() {
        let default = UserSettings::default();
        let user = UserSettings {
            connect_confirm_above: 10,
            ..UserSettings::default()
        };
        for policy_value in [3, 0] {
            let policy = AdminPolicy {
                connect_confirm_above: Some(policy_value),
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
            assert_eq!(effective.connect_confirm_above, policy_value);
            assert_eq!(
                locked,
                LockedFields {
                    connect_confirm_above: true,
                    ..LockedFields::default()
                },
                "{policy_value}"
            );
        }

        let others = AdminPolicy {
            terminal_scrollback_max_lines: Some(500),
            update_check_interval_hours: Some(6),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&others, Some(&user), &default);
        assert_eq!(effective.connect_confirm_above, 10);
        assert!(!locked.connect_confirm_above);
    }

    #[test]
    fn the_connect_bar_chord_is_the_users_and_alt_r_without_a_settings_file() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let user = UserSettings {
            connect_bar_chord: ConnectBarChord::CtrlShift,
            ..UserSettings::default()
        };
        assert_eq!(
            resolve_settings(&policy, Some(&user), &default)
                .0
                .connect_bar_chord,
            ConnectBarChord::CtrlShift
        );
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .connect_bar_chord,
            ConnectBarChord::AltR
        );
    }

    #[test]
    fn the_script_library_dir_is_the_users_and_unset_without_a_settings_file() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();
        let user = UserSettings {
            script_library_dir: Some(PathBuf::from("/srv/scripts")),
            ..UserSettings::default()
        };
        assert_eq!(
            resolve_settings(&policy, Some(&user), &default)
                .0
                .script_library_dir,
            Some(PathBuf::from("/srv/scripts"))
        );
        assert_eq!(
            resolve_settings(&policy, None, &default)
                .0
                .script_library_dir,
            None
        );
    }

    /// Acceptance criterion: no policy source and no user settings file at
    /// all resolves to defaults, with nothing locked.
    #[test]
    fn no_policy_and_no_user_settings_resolves_to_defaults_with_nothing_locked() {
        let policy = AdminPolicy::default();
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&policy, None, &default);

        assert_eq!(effective.theme, default.theme);
        assert_eq!(effective.proxy, default.proxy);
        assert_eq!(effective.pkcs11_module_path, default.pkcs11_module_path);
        assert_eq!(locked, LockedFields::default());
    }

    /// Only a policy that turns an RDP channel off restricts it, and it locks that
    /// channel's per-session choice; allowing it explicitly locks nothing.
    #[test]
    fn a_policy_turning_an_rdp_channel_off_gates_and_locks_only_that_channel() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert_eq!(effective.rdp_channels, RdpChannelGate::default());
        assert!(!locked.rdp_clipboard && !locked.rdp_drive_redirection);

        let policy = AdminPolicy {
            rdp_clipboard: Some(true),
            rdp_drive_redirection: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(effective.rdp_channels.clipboard);
        assert!(!effective.rdp_channels.drive_redirection);
        assert!(!locked.rdp_clipboard);
        assert!(locked.rdp_drive_redirection);
        assert!(effective.rdp_channels.smartcard_redirection && !locked.rdp_smartcard_redirection);

        // The smart card switch likewise.
        let policy = AdminPolicy {
            rdp_smartcard_redirection: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.smartcard_redirection);
        assert!(locked.rdp_smartcard_redirection);
        assert!(effective.rdp_channels.drive_redirection && !locked.rdp_drive_redirection);
        assert!(
            effective.rdp_channels.smartcard_nla_fallback && !locked.rdp_smartcard_nla_fallback
        );

        // The smart card NLA fallback switch likewise, and only that.
        let policy = AdminPolicy {
            rdp_smartcard_nla_fallback: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.smartcard_nla_fallback);
        assert!(locked.rdp_smartcard_nla_fallback);
        assert!(effective.rdp_channels.smartcard_redirection && !locked.rdp_smartcard_redirection);
        assert!(effective.rdp_channels.tls_only && !locked.rdp_allow_tls_only);

        // WebAuthn redirection: `false` forbids and locks, `true` or absent allows.
        let policy = AdminPolicy {
            rdp_webauthn_redirection: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.webauthn_redirection);
        assert!(locked.rdp_webauthn_redirection);
        assert!(!effective.rdp_channels.webauthn_prompt_forced && !locked.rdp_webauthn_prompt);
        let policy = AdminPolicy {
            rdp_webauthn_redirection: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(effective.rdp_channels.webauthn_redirection && !locked.rdp_webauthn_redirection);

        // The prompt switch is the other way round: only `true` forces and locks it.
        let policy = AdminPolicy {
            rdp_webauthn_prompt: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(effective.rdp_channels.webauthn_prompt_forced);
        assert!(locked.rdp_webauthn_prompt);
        assert!(effective.rdp_channels.webauthn_redirection && !locked.rdp_webauthn_redirection);
        let policy = AdminPolicy {
            rdp_webauthn_prompt: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.webauthn_prompt_forced && !locked.rdp_webauthn_prompt);

        // The TLS-only switch likewise: `true` allows and locks nothing, `false` forbids.
        let policy = AdminPolicy {
            rdp_allow_tls_only: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(effective.rdp_channels.tls_only && !locked.rdp_allow_tls_only);
        let policy = AdminPolicy {
            rdp_allow_tls_only: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.tls_only);
        assert!(locked.rdp_allow_tls_only);
        assert!(
            effective.rdp_channels.smartcard_nla_fallback && !locked.rdp_smartcard_nla_fallback
        );

        // Audio output: `false` forbids and locks only it, `true` or absent allows.
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.rdp_channels.audio_output && !locked.rdp_audio_output);
        let policy = AdminPolicy {
            rdp_audio_output: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.audio_output);
        assert!(locked.rdp_audio_output);
        assert_eq!(
            RdpChannelGate {
                audio_output: true,
                ..effective.rdp_channels
            },
            RdpChannelGate::default(),
            "the other channels stay allowed"
        );
        let policy = AdminPolicy {
            rdp_audio_output: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(effective.rdp_channels.audio_output && !locked.rdp_audio_output);

        // H.264: `false` forbids and locks only it.
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.rdp_channels.h264 && !locked.rdp_h264);
        let policy = AdminPolicy {
            rdp_h264: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.rdp_channels.h264 && locked.rdp_h264);
        assert_eq!(
            RdpChannelGate {
                h264: true,
                ..effective.rdp_channels
            },
            RdpChannelGate::default(),
            "the other channels stay allowed"
        );
    }

    /// The gateway switches act only when `true`: required gates every session, the host lock
    /// locks only the host and port.
    #[test]
    fn the_gateway_switches_gate_and_lock_only_when_true() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(!effective.rdp_channels.gateway_required && !locked.rdp_gateway_host);
        let required = AdminPolicy {
            rdp_gateway_required: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&required, None, &default);
        assert!(effective.rdp_channels.gateway_required);
        assert!(!locked.rdp_gateway_host, "required locks nothing by itself");
        let host = AdminPolicy {
            rdp_gateway_host_locked: Some(true),
            rdp_gateway_required: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&host, None, &default);
        assert!(!effective.rdp_channels.gateway_required && locked.rdp_gateway_host);
    }

    /// Each SSH forwarding switch gates and locks only itself; `true` allows and locks nothing.
    #[test]
    fn a_policy_turning_an_ssh_forwarding_feature_off_gates_and_locks_only_that_feature() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert_eq!(effective.ssh_forwarding_gate, SshForwardingGate::default());

        let allowed = AdminPolicy {
            ssh_port_forwarding: Some(true),
            ssh_non_loopback_binds: Some(true),
            ssh_agent_forwarding: Some(true),
            ssh_x11_forwarding: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, allowed_locks) = resolve_settings(&allowed, None, &default);
        assert_eq!(effective.ssh_forwarding_gate, SshForwardingGate::default());
        assert_eq!(allowed_locks, locked, "allowing locks nothing");

        type Forbid = fn(&mut AdminPolicy);
        type Gate = fn(&SshForwardingGate) -> bool;
        type Lock = fn(&LockedFields) -> bool;
        let switches: [(Forbid, Gate, Lock); 4] = [
            (
                |policy| policy.ssh_port_forwarding = Some(false),
                |gate| gate.port_forwarding,
                |locked| locked.ssh_port_forwarding,
            ),
            (
                |policy| policy.ssh_non_loopback_binds = Some(false),
                |gate| gate.non_loopback_binds,
                |locked| locked.ssh_non_loopback_binds,
            ),
            (
                |policy| policy.ssh_agent_forwarding = Some(false),
                |gate| gate.agent,
                |locked| locked.ssh_agent_forwarding,
            ),
            (
                |policy| policy.ssh_x11_forwarding = Some(false),
                |gate| gate.x11,
                |locked| locked.ssh_x11_forwarding,
            ),
        ];
        for (index, (forbid, _, _)) in switches.iter().enumerate() {
            let mut policy = AdminPolicy::default();
            forbid(&mut policy);
            let (effective, locked) = resolve_settings(&policy, None, &default);
            for (other, (_, gate, lock)) in switches.iter().enumerate() {
                let off = other == index;
                assert_eq!(gate(&effective.ssh_forwarding_gate), !off, "gate {other}");
                assert_eq!(lock(&locked), off, "lock {other}");
            }
        }
    }

    /// The local shell switch gates only local shells and locks only when it forbids.
    #[test]
    fn a_policy_forbidding_local_shells_clears_the_gate_and_locks_only_that() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.local_shells_allowed && !locked.local_shell_sessions);

        let allowed = AdminPolicy {
            local_shell_sessions: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, allowed_locks) = resolve_settings(&allowed, None, &default);
        assert!(effective.local_shells_allowed);
        assert_eq!(allowed_locks, locked, "allowing locks nothing");

        let forbidden = AdminPolicy {
            local_shell_sessions: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, forbidden_locks) = resolve_settings(&forbidden, None, &default);
        assert!(!effective.local_shells_allowed);
        assert_eq!(
            forbidden_locks,
            LockedFields {
                local_shell_sessions: true,
                ..LockedFields::default()
            }
        );
    }

    #[test]
    fn a_policy_forbidding_port_knocking_clears_the_flag_and_locks_only_that() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.ssh_port_knocking && !locked.ssh_port_knocking);

        let allowed = AdminPolicy {
            ssh_port_knocking: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, allowed_locks) = resolve_settings(&allowed, None, &default);
        assert!(effective.ssh_port_knocking);
        assert_eq!(allowed_locks, locked, "allowing locks nothing");

        let forbidden = AdminPolicy {
            ssh_port_knocking: Some(false),
            ..AdminPolicy::default()
        };
        let (effective, forbidden_locks) = resolve_settings(&forbidden, None, &default);
        assert!(!effective.ssh_port_knocking);
        assert!(effective.local_shells_allowed && effective.ssh_forwarding_gate.port_forwarding);
        assert_eq!(
            forbidden_locks,
            LockedFields {
                ssh_port_knocking: true,
                ..LockedFields::default()
            }
        );
    }

    #[test]
    fn provided_protocol_profiles_reach_the_effective_settings_and_lock_only_their_flag() {
        use crate::settings::{ProvidedProfile, ProvidedProfiles};

        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.provided_protocol_profiles.is_empty());
        assert!(!locked.protocol_profiles);

        let (profile, _) = ProvidedProfile::from_text(
            "{ protocol = \"ssh\", id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\", name = \"Jump\" }",
        )
        .expect("parses");
        let mut provided = ProvidedProfiles::default();
        provided.admit(profile).expect("admitted");
        let policy = AdminPolicy {
            protocol_profiles: provided.clone(),
            ..AdminPolicy::default()
        };
        let (effective, locks) = resolve_settings(&policy, None, &default);
        assert_eq!(effective.provided_protocol_profiles, provided);
        assert_eq!(
            locks,
            LockedFields {
                protocol_profiles: true,
                ..LockedFields::default()
            }
        );
    }

    /// A policy turning the local API off wins over a user who turned it on, and locks it.
    #[test]
    fn a_policy_turning_the_local_api_off_overrides_the_user_and_locks_it() {
        let policy = AdminPolicy {
            local_api_enabled: Some(false),
            ..AdminPolicy::default()
        };
        let user = conflicting_user_settings();
        assert!(user.local_api_enabled);

        let (effective, locked) = resolve_settings(&policy, Some(&user), &UserSettings::default());

        assert!(!effective.local_api_enabled);
        assert!(locked.local_api_enabled);
    }

    /// Off unless the policy says `true`; `false` is managed but restricts nothing.
    #[test]
    fn the_changed_identity_switch_is_off_unless_the_policy_forbids() {
        let default = UserSettings::default();
        for (value, forbidden, managed) in [
            (None, false, false),
            (Some(false), false, true),
            (Some(true), true, true),
        ] {
            let policy = AdminPolicy {
                forbid_changed_identity_update: value,
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(effective.forbid_changed_identity_update, forbidden);
            assert_eq!(locked.forbid_changed_identity_update, managed);
        }
    }

    #[test]
    fn the_unattended_vault_unlock_switch_is_off_unless_the_policy_forbids() {
        let default = UserSettings::default();
        for (value, forbidden, managed) in [
            (None, false, false),
            (Some(false), false, true),
            (Some(true), true, true),
        ] {
            let policy = AdminPolicy {
                forbid_unattended_vault_unlock: value,
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(effective.forbid_unattended_vault_unlock, forbidden);
            assert_eq!(locked.forbid_unattended_vault_unlock, managed);
        }
    }

    #[test]
    fn the_script_secrets_switch_is_off_unless_the_policy_forbids() {
        let default = UserSettings::default();
        for (value, forbidden, managed) in [
            (None, false, false),
            (Some(false), false, true),
            (Some(true), true, true),
        ] {
            let policy = AdminPolicy {
                forbid_script_secrets: value,
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(effective.forbid_script_secrets, forbidden);
            assert_eq!(locked.forbid_script_secrets, managed);
        }
    }

    #[test]
    fn the_webauthn_site_list_restricts_only_when_the_policy_sets_one() {
        let default = UserSettings::default();
        let (effective, _) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert_eq!(
            effective.rdp_webauthn_sites, None,
            "no list, no restriction"
        );

        let sites = |entries: &[&str]| {
            let policy = AdminPolicy {
                rdp_webauthn_allowed_sites: Some(
                    entries.iter().map(|entry| (*entry).to_owned()).collect(),
                ),
                ..AdminPolicy::default()
            };
            resolve_settings(&policy, None, &default)
                .0
                .rdp_webauthn_sites
                .expect("a list")
        };
        let list = sites(&["login.example.com", "*.corp.example", "https://bad.example"]);
        assert!(list.allows("login.example.com") && list.allows("a.corp.example"));
        assert!(!list.allows("bad.example") && !list.allows("corp.example"));
        for none in [sites(&[]), sites(&["*", "*.com"])] {
            assert!(!none.allows("login.example.com"), "fail closed");
        }
    }

    #[test]
    fn the_external_source_switches_are_off_unless_the_policy_sets_them() {
        let default = UserSettings::default();
        let (effective, _) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(!effective.forbid_keepass_sources);
        assert!(!effective.forbid_bitwarden_cli_source);
        assert!(!effective.forbid_unattended_external_sources);
        assert_eq!(effective.bitwarden_cli_path, None);

        let path = std::env::temp_dir().join("bw");
        let policy = AdminPolicy {
            forbid_keepass_sources: Some(true),
            forbid_bitwarden_cli_source: Some(false),
            forbid_unattended_external_sources: Some(true),
            bitwarden_cli_path: Some(path.clone()),
            ..AdminPolicy::default()
        };
        let (effective, _) = resolve_settings(&policy, None, &default);
        assert!(effective.forbid_keepass_sources);
        assert!(!effective.forbid_bitwarden_cli_source);
        assert!(effective.forbid_unattended_external_sources);
        assert_eq!(effective.bitwarden_cli_path, Some(path));
    }

    #[test]
    fn the_script_triggers_switch_is_off_unless_the_policy_forbids() {
        let default = UserSettings::default();
        for (value, forbidden, managed) in [
            (None, false, false),
            (Some(false), false, true),
            (Some(true), true, true),
        ] {
            let policy = AdminPolicy {
                forbid_script_triggers: value,
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(effective.forbid_script_triggers, forbidden);
            assert_eq!(locked.forbid_script_triggers, managed);
        }
    }

    #[test]
    fn the_ssh_algorithm_policy_restricts_only_what_the_policy_sets() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert_eq!(
            effective.ssh_algorithm_policy,
            SshAlgorithmPolicy::default()
        );
        assert!(!locked.ssh_algorithms);

        let id = SshConfigProfileId::random();
        for (forbid, allowed) in [
            (Some(true), None),
            (Some(false), None),
            (None, Some(vec![id])),
            (None, Some(Vec::new())),
        ] {
            let policy = AdminPolicy {
                ssh_forbid_legacy_algorithms: forbid,
                ssh_allowed_profiles: allowed.clone(),
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(
                effective.ssh_algorithm_policy,
                SshAlgorithmPolicy {
                    forbid_legacy: forbid == Some(true),
                    allowed_profiles: allowed,
                }
            );
            assert!(locked.ssh_algorithms);
        }
    }

    /// Strict mode is off unless the policy says `true`; `false` is managed (locked) but strict
    /// nowhere, and the lock covers no other field.
    #[test]
    fn escape_strict_mode_is_off_unless_the_policy_turns_it_on() {
        let default = UserSettings::default();
        for (value, strict, managed) in [
            (None, false, false),
            (Some(false), false, true),
            (Some(true), true, true),
        ] {
            let policy = AdminPolicy {
                escape_strict_mode: value,
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(effective.escape_strict_mode, strict, "{value:?}");
            assert_eq!(
                locked,
                LockedFields {
                    escape_strict_mode: managed,
                    ..LockedFields::default()
                },
                "{value:?}"
            );
        }
    }

    /// The cap reaches the effective settings as set, 0 included, and locks only its own flag.
    #[test]
    fn the_scrollback_cap_is_the_policy_value_and_absent_when_unmanaged() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert_eq!(effective.terminal_scrollback_cap, None);
        assert!(!locked.terminal_scrollback_max_lines);

        for lines in [0, 10_000, 100_000] {
            let policy = AdminPolicy {
                terminal_scrollback_max_lines: Some(lines),
                ..AdminPolicy::default()
            };
            let (effective, locked) = resolve_settings(&policy, None, &default);
            assert_eq!(effective.terminal_scrollback_cap, Some(lines));
            assert_eq!(
                locked,
                LockedFields {
                    terminal_scrollback_max_lines: true,
                    ..LockedFields::default()
                },
                "{lines}"
            );
        }
    }

    /// Both host key layers reach the verifier unmerged: a user value shows with no lock, a
    /// policy value is exposed beside it and locks only its own field.
    #[test]
    fn host_key_layers_stay_apart_and_the_policy_locks_only_the_fields_it_sets() {
        let user = UserSettings {
            ssh_host_key: SshHostKeySettings {
                tofu: Some(true),
                strict_kex_required: Some(true),
                allow_legacy_hostkey_algos: Some(true),
            },
            ..UserSettings::default()
        };
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&AdminPolicy::default(), Some(&user), &default);
        assert_eq!(effective.ssh_host_key_user, user.ssh_host_key);
        assert_eq!(effective.ssh_host_key_admin, SshHostKeySettings::default());
        assert_eq!(locked, LockedFields::default());

        let admin = SshHostKeySettings {
            tofu: Some(false),
            strict_kex_required: None,
            allow_legacy_hostkey_algos: Some(false),
        };
        let policy = AdminPolicy {
            ssh_host_key: admin,
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, Some(&user), &default);
        assert_eq!(effective.ssh_host_key_user, user.ssh_host_key);
        assert_eq!(effective.ssh_host_key_admin, admin);
        assert_eq!(
            locked,
            LockedFields {
                ssh_host_key_tofu: true,
                ssh_host_key_legacy: true,
                ..LockedFields::default()
            }
        );

        let (effective, _) = resolve_settings(&policy, None, &default);
        assert_eq!(effective.ssh_host_key_user, SshHostKeySettings::default());
    }

    /// Checks are on every 24 hours unless the policy turns them off or sets an interval.
    #[test]
    fn update_checks_default_on_and_the_policy_can_stop_or_retime_them() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);
        assert!(effective.updates_enabled);
        assert_eq!(
            effective.update_check_interval_hours,
            DEFAULT_UPDATE_CHECK_INTERVAL_HOURS
        );
        assert!(!locked.updates_enabled && !locked.update_check_interval_hours);

        let policy = AdminPolicy {
            updates_enabled: Some(false),
            update_check_interval_hours: Some(6),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(!effective.updates_enabled);
        assert_eq!(effective.update_check_interval_hours, 6);
        assert!(locked.updates_enabled && locked.update_check_interval_hours);

        let policy = AdminPolicy {
            updates_enabled: Some(true),
            ..AdminPolicy::default()
        };
        let (effective, locked) = resolve_settings(&policy, None, &default);
        assert!(effective.updates_enabled);
        assert!(locked.updates_enabled);
    }

    /// The full precedence table of background checks. A policy `updates_enabled` value
    /// wins over the user's switch and locks it, true or false; with none, the user decides (or
    /// the default, on, when there is no settings file). The kill switch itself is separate.
    #[test]
    fn background_checks_follow_policy_over_the_user_switch() {
        let default = UserSettings::default();
        // (policy, user switch, effective, locked)
        let table = [
            (None, Some(true), true, false),
            (None, Some(false), false, false),
            (None, None, true, false),
            (Some(true), Some(true), true, true),
            (Some(true), Some(false), true, true),
            (Some(true), None, true, true),
            (Some(false), Some(true), false, true),
            (Some(false), Some(false), false, true),
            (Some(false), None, false, true),
        ];
        for (policy_value, user_value, background, locked_expected) in table {
            let policy = AdminPolicy {
                updates_enabled: policy_value,
                ..AdminPolicy::default()
            };
            let user = user_value.map(|update_checks| UserSettings {
                update_checks,
                ..UserSettings::default()
            });

            let (effective, locked) = resolve_settings(&policy, user.as_ref(), &default);

            let case = format!("policy {policy_value:?}, user {user_value:?}");
            assert_eq!(effective.background_checks, background, "{case}");
            assert_eq!(locked.background_checks, locked_expected, "{case}");
            // The kill switch keeps its own meaning: only an explicit policy `false` stops checks.
            assert_eq!(
                effective.updates_enabled,
                policy_value != Some(false),
                "{case}"
            );
            assert_eq!(locked.updates_enabled, policy_value.is_some(), "{case}");
        }
    }

    /// Acceptance criterion: an admin policy `Osc52Policy::Deny` overrides
    /// the schema default (`Allow`, per the human decision recorded on
    /// [`Osc52Policy`]) even with no user settings file present at all, and
    /// locks the field so the UI cannot edit it back to `Allow`.
    #[test]
    fn policy_deny_overrides_the_allow_default_and_locks_the_field() {
        let policy = AdminPolicy {
            osc52_policy: Some(Osc52Policy::Deny),
            ..AdminPolicy::default()
        };
        let default = UserSettings::default();
        assert_eq!(default.osc52_policy, Osc52Policy::Allow);

        let (effective, locked) = resolve_settings(&policy, None, &default);

        assert_eq!(effective.osc52_policy, Osc52Policy::Deny);
        assert!(locked.osc52_policy);
    }
}
