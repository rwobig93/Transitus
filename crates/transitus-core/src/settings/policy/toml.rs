//! The Linux policy source: `*.toml` files read in name order, merged into one
//! [`AdminPolicy`], and the root-ownership and mode checks a policy directory and its files
//! must pass.

use std::path::{Path, PathBuf};

use super::validate::{
    absolute_library, absolute_paths, dedup_profile_ids, record_rejected_sites,
    validate_check_interval_hours, validate_connect_confirm_above, validate_port,
    validate_scrollback_cap, validate_vault_idle_lock_max,
};
use super::{AdminPolicy, PolicyIssue, admit_provided, merge_admin_policy};
use crate::model::SshConfigProfileId;
use crate::settings::provided_profiles::{ProvidedProfile, ProvidedProfiles};
use crate::settings::types::{
    GraphicsBackend, LogLevel, Osc52Policy, ProxyConfig, ProxyMode, SshHostKeySettings,
    ThemeChoice, TimeWindow, UpdateMode, WindowMode,
};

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
            value.type_str(),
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
                other.type_str().to_owned(),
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
pub(super) const KNOWN_TOML_KEYS: &[&str] = &[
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
    "confirm_close_live_sessions",
    "collapse_session_list_on_open",
    "editor_collapse_sections",
    "editor_expand_on_search",
    "clear_scrollback_on_reconnect",
    "ssh_host_key_tofu",
    "ssh_strict_kex_required",
    "ssh_allow_legacy_host_key_algorithms",
    "ssh_known_hosts_files",
    "ssh_ca_hosts_require_certificate",
    "protocol_profiles",
];

/// Keys earlier versions read that no longer do anything, each with why. A file that still sets
/// one loads as before; the key is reported as a [`PolicyIssue`] so the administrator can drop
/// it, without calling it a typo.
pub(super) const RETIRED_TOML_KEYS: &[(&str, &str)] = &[(
    "rdp_h264_library",
    "no longer used: H.264 needs no library file any more; remove the key",
)];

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

    for (key, reason) in RETIRED_TOML_KEYS {
        if let Some(value) = table.remove(*key) {
            PolicyIssue::record(
                &mut issues,
                source,
                *key,
                toml_value_display(&value),
                *reason,
            );
        }
    }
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
    let confirm_close_live_sessions = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "confirm_close_live_sessions",
    );
    let collapse_session_list_on_open = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "collapse_session_list_on_open",
    );
    let editor_collapse_sections =
        toml_field::<bool>(&mut table, &mut issues, source, "editor_collapse_sections");
    let editor_expand_on_search =
        toml_field::<bool>(&mut table, &mut issues, source, "editor_expand_on_search");
    let clear_scrollback_on_reconnect = toml_field::<bool>(
        &mut table,
        &mut issues,
        source,
        "clear_scrollback_on_reconnect",
    );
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

/// Parses one policy TOML file's contents into an [`AdminPolicy`] plus any
/// [`PolicyIssue`]s found along the way. Every field is independently
/// optional (missing key -> `None`, not an error), matching the "absent
/// means unmanaged" convention. Only returns `Err` when `raw` is not valid
/// TOML at all (structural parse failure) - a present-but-invalid value for
/// a known key is instead reported as a [`PolicyIssue`] so the rest of the
/// file's valid keys still apply. `source` (the file path, as displayed)
/// identifies the file in each [`PolicyIssue`].
pub(super) fn parse_policy_toml(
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
/// pointing it at a tempdir on any host OS.
pub fn merge_policy_files(dir: &Path) -> (AdminPolicy, Vec<PolicyIssue>) {
    merge_policy_files_checked(dir, &|_| None)
}

/// [`merge_policy_files`] with a per-file trust gate: `untrusted` returns
/// `Some(reason)` for a file that must not be honored, which is then skipped
/// and reported as a [`PolicyIssue`] (and a warning) naming the file, while
/// the remaining files still apply.
pub(super) fn merge_policy_files_checked(
    dir: &Path,
    untrusted: &dyn Fn(&Path) -> Option<String>,
) -> (AdminPolicy, Vec<PolicyIssue>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => return (AdminPolicy::default(), directory_issues(dir, &err)),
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

/// The issue for a policy directory that cannot be looked into; none when there is no
/// directory, which means no policy.
fn directory_issues(dir: &Path, err: &std::io::Error) -> Vec<PolicyIssue> {
    let mut issues = Vec::new();
    if err.kind() != std::io::ErrorKind::NotFound {
        PolicyIssue::record_unusable(
            &mut issues,
            dir.display().to_string(),
            "policy directory",
            format!("cannot be read: {err}"),
        );
    }
    issues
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
    // `metadata` follows symlinks, so this checks the directory that is
    // actually read, not a link to it.
    let meta = match std::fs::metadata(dir) {
        Ok(meta) => meta,
        Err(err) => return (AdminPolicy::default(), directory_issues(dir, &err)),
    };
    if let Some(reason) = untrusted_reason(&meta, meta.is_dir(), "a directory") {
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
