//! Value checks the registry and TOML policy sources share: range checks that reject instead of
//! clamping, absolute path checks and list clean-up, each reporting a [`PolicyIssue`].

use std::path::PathBuf;

use super::{MAX_UPDATE_CHECK_INTERVAL_HOURS, MIN_UPDATE_CHECK_INTERVAL_HOURS, PolicyIssue};
use crate::model::{SCROLLBACK_MAX_LINES, SshConfigProfileId};
use crate::settings::merge::{MAX_CONNECT_CONFIRM_ABOVE, VAULT_IDLE_LOCK_MINUTES};
use crate::settings::site_allowlist::SiteAllowlist;

/// Validates a port DWORD/integer without truncating it: `0` and anything
/// above `u16::MAX` are rejected rather than wrapped. Shared by the
/// registry (`ProxyPort` DWORD) and TOML (`proxy.port`) admin policy paths.
pub(super) fn validate_port(raw: u32) -> Result<u16, String> {
    if raw == 0 {
        return Err("port must be 1-65535, got 0".to_string());
    }
    u16::try_from(raw).map_err(|_| format!("port must be 1-65535, got {raw}"))
}

/// Validates an update check interval without clamping it: out-of-range values are rejected so
/// a typo cannot silently become a different schedule.
pub(super) fn validate_check_interval_hours(raw: u32) -> Result<u32, String> {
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
pub(super) fn validate_scrollback_cap(raw: u32) -> Result<u32, String> {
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
pub(super) fn validate_vault_idle_lock_max(raw: u32) -> Result<u32, String> {
    let (min, max) = VAULT_IDLE_LOCK_MINUTES;
    if (min..=max).contains(&raw) {
        Ok(raw)
    } else {
        Err(format!("must be {min}-{max} minutes, got {raw}"))
    }
}

/// Validates a connect confirmation threshold without clamping it: a value above
/// [`MAX_CONNECT_CONFIRM_ABOVE`] is rejected so a typo cannot silently become another limit.
pub(super) fn validate_connect_confirm_above(raw: u32) -> Result<u32, String> {
    if raw <= MAX_CONNECT_CONFIRM_ABOVE {
        Ok(raw)
    } else {
        Err(format!(
            "must be 0-{MAX_CONNECT_CONFIRM_ABOVE} sessions, got {raw}"
        ))
    }
}

/// Drops repeated ids, keeping the first occurrence of each.
pub(super) fn dedup_profile_ids(ids: Vec<SshConfigProfileId>) -> Vec<SshConfigProfileId> {
    let mut seen = Vec::with_capacity(ids.len());
    for id in ids {
        if !seen.contains(&id) {
            seen.push(id);
        }
    }
    seen
}

/// `path` when it is absolute; a relative path would depend on the working directory of the
/// process loading the library, so it is reported and left unmanaged.
pub(super) fn absolute_library(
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
pub(super) fn absolute_paths(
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

/// Reports every entry of a site list that [`SiteAllowlist`] drops, so the administrator sees
/// why a site is refused. The list itself stays as written; the effective settings re-validate it.
pub(super) fn record_rejected_sites(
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
