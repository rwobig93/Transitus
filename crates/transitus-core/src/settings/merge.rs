//! Precedence resolution: `policy > user > default`, plus per-field locked
//! metadata the UI (phase 4) uses to disable editing on any field an admin
//! policy manages.

use std::path::PathBuf;

use super::policy::AdminPolicy;
use super::user_settings::{
    LogLevel, Osc52Policy, ProxyMode, ThemeChoice, UpdateMode, UserSettings, WindowMode,
};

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

/// The resolved value of every settings field after applying
/// `policy > user > default` precedence - what the UI (phase 4) and every
/// consumer of a single setting (e.g. 2-7 reading `pkcs11_module_path`)
/// reads.
#[derive(Clone, Debug, PartialEq)]
pub struct EffectiveSettings {
    pub theme: ThemeChoice,
    pub window_mode: WindowMode,
    pub update_mode: UpdateMode,
    pub session_logging_default: bool,
    pub osc52_policy: Osc52Policy,
    pub local_api_enabled: bool,
    pub proxy: ProxyMode,
    pub log_level: LogLevel,
    pub pkcs11_module_path: Option<PathBuf>,
}

/// Per-field `true` when an admin policy locked that field (i.e. the
/// corresponding [`AdminPolicy`] field was present), so the UI (phase 4)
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
    pub pkcs11_module_path: bool,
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
    let (proxy, proxy_locked) = resolve_field(
        policy.proxy.as_ref(),
        user.map(|u| &u.proxy),
        &default.proxy,
    );
    let (log_level, log_level_locked) = resolve_field(
        policy.log_level.as_ref(),
        user.map(|u| &u.log_level),
        &default.log_level,
    );
    let (pkcs11_module_path, pkcs11_module_path_locked) = resolve_field(
        policy.pkcs11_module_path.as_ref(),
        user.map(|u| &u.pkcs11_module_path),
        &default.pkcs11_module_path,
    );

    (
        EffectiveSettings {
            theme,
            window_mode,
            update_mode,
            session_logging_default,
            osc52_policy,
            local_api_enabled,
            proxy,
            log_level,
            pkcs11_module_path,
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
            pkcs11_module_path: pkcs11_module_path_locked,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::user_settings::{ProxyConfig, ProxyKind};

    fn conflicting_user_settings() -> UserSettings {
        UserSettings {
            theme: ThemeChoice::Light,
            window_mode: WindowMode::SessionList,
            update_mode: UpdateMode::Notify,
            session_logging_default: true,
            osc52_policy: Osc52Policy::Allow,
            local_api_enabled: true,
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "user-proxy.example".into(),
                port: 3128,
                credential: None,
            }),
            log_level: LogLevel::Trace,
            pkcs11_module_path: Some(PathBuf::from("/user/module.so")),
            schema_version: UserSettings::SCHEMA_VERSION,
        }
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
        assert_eq!(effective.pkcs11_module_path, user.pkcs11_module_path);
        assert!(!locked.pkcs11_module_path);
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
