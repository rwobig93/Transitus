use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::CredentialRef;
use crate::storage::Versioned;

/// UI color theme. `System` follows the OS light/dark preference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeChoice {
    #[default]
    Dark,
    Light,
    System,
}

/// Whether the app shell opens to a single central workspace or a
/// session-list-first layout (consumed by 4-7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowMode {
    #[default]
    Central,
    SessionList,
}

/// A daily wall-clock window (inclusive start, exclusive end), used to
/// restrict automatic update installs to an off-hours period (consumed by
/// 10-1/10-2). `24:00` is out of range; an `Auto` update mode with an
/// all-day window uses `start == end == 00:00`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub start_hour: u8,
    pub start_minute: u8,
    pub end_hour: u8,
    pub end_minute: u8,
}

/// Why [`TimeWindow::try_new`] rejected a set of wall-clock components.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimeWindowError {
    #[error("hour {0} is out of range 0-23")]
    HourOutOfRange(u32),
    #[error("minute {0} is out of range 0-59")]
    MinuteOutOfRange(u32),
}

impl TimeWindow {
    /// Validates and constructs a [`TimeWindow`] from wall-clock components,
    /// rejecting anything outside `0-23` (hour) or `0-59` (minute) instead
    /// of truncating or wrapping. The single shared validator the registry
    /// and TOML admin policy sources both go through (`policy::map_registry_policy`,
    /// `policy::parse_policy_toml`) so an out-of-range value (e.g. a
    /// registry DWORD hour of `300`) is rejected rather than silently cast
    /// down to a smaller integer type.
    pub fn try_new(
        start_hour: u32,
        start_minute: u32,
        end_hour: u32,
        end_minute: u32,
    ) -> Result<Self, TimeWindowError> {
        fn hour(value: u32) -> Result<u8, TimeWindowError> {
            u8::try_from(value)
                .ok()
                .filter(|&h| h <= 23)
                .ok_or(TimeWindowError::HourOutOfRange(value))
        }
        fn minute(value: u32) -> Result<u8, TimeWindowError> {
            u8::try_from(value)
                .ok()
                .filter(|&m| m <= 59)
                .ok_or(TimeWindowError::MinuteOutOfRange(value))
        }

        Ok(Self {
            start_hour: hour(start_hour)?,
            start_minute: minute(start_minute)?,
            end_hour: hour(end_hour)?,
            end_minute: minute(end_minute)?,
        })
    }
}

/// Update delivery mode (consumed by 10-1/10-2). `Auto` restricts installs
/// to `install_window`; enforcement itself is 10-2's concern.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode")]
pub enum UpdateMode {
    #[default]
    Notify,
    Auto {
        install_window: TimeWindow,
    },
}

/// OSC 52 clipboard-write gating policy (consumed by 3-3's escape-sequence
/// gating). Default `Allow`: a deliberate human decision overriding the
/// write-gated, fail-closed `Deny`/`Prompt` default `temp/research/security.md`
/// section 7 recommends. OSC 52 *read* is out of scope entirely (always
/// disabled, not a setting). Still fully configurable via the user
/// `osc52_policy` setting and lockable by admin policy (`Osc52Policy`
/// registry value / `osc52_policy` TOML key).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Osc52Policy {
    Deny,
    Prompt,
    #[default]
    Allow,
}

/// Diagnostic log verbosity (consumed by 2-5's `LogHandle::set_level`; see
/// [`LogLevel::to_tracing_level`]). A dedicated enum rather than
/// `tracing::Level` directly, so it derives `Serialize`/`Deserialize`
/// without depending on `tracing`'s own (de)serialization support.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn to_tracing_level(self) -> tracing::Level {
        match self {
            LogLevel::Error => tracing::Level::ERROR,
            LogLevel::Warn => tracing::Level::WARN,
            LogLevel::Info => tracing::Level::INFO,
            LogLevel::Debug => tracing::Level::DEBUG,
            LogLevel::Trace => tracing::Level::TRACE,
        }
    }
}

/// Which proxy protocol a [`ProxyConfig`] speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyKind {
    Http,
    Socks,
}

/// A standalone proxy the app connects through by default. Distinct from
/// [`crate::model::ProxyRef`] (2-1), which is a per-session proxy hop that
/// may also chain through another session; this is the single app-wide
/// default. `credential` is an opaque reference into the vault (2-4) -
/// never resolved or stored here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub credential: Option<CredentialRef>,
}

/// The app's default outbound proxy behavior (consumed by 5-4/9-x
/// proxy-aware transports).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyMode {
    #[default]
    System,
    Custom(ProxyConfig),
}

/// User-editable application settings, persisted as a single file through
/// [`crate::storage::SingletonStore`]. See [`crate::settings::resolve_settings`]
/// for how these are overlaid with [`crate::settings::AdminPolicy`] into an
/// [`crate::settings::EffectiveSettings`] view for the UI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UserSettings {
    pub theme: ThemeChoice,
    pub window_mode: WindowMode,
    pub update_mode: UpdateMode,
    /// Default value of the per-session "log this session's transcript"
    /// toggle (consumed by 3-6); `false` per the security research default
    /// of session logging being opt-in.
    pub session_logging_default: bool,
    pub osc52_policy: Osc52Policy,
    /// Whether the local automation JSON-RPC API (8-3) runs at all: on by default (decision D7,
    /// it is local-only and token-protected), and an admin policy can force it off.
    pub local_api_enabled: bool,
    pub proxy: ProxyMode,
    pub log_level: LogLevel,
    /// Override path to a PKCS#11 module for smart-card auth (2-7). `None`
    /// means auto-discovery of the platform's default module.
    pub pkcs11_module_path: Option<PathBuf>,
    pub schema_version: u32,
}

impl UserSettings {
    /// Current schema version for [`UserSettings`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            theme: ThemeChoice::default(),
            window_mode: WindowMode::default(),
            update_mode: UpdateMode::default(),
            session_logging_default: false,
            osc52_policy: Osc52Policy::default(),
            local_api_enabled: true,
            proxy: ProxyMode::default(),
            log_level: LogLevel::default(),
            pkcs11_module_path: None,
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl Versioned for UserSettings {
    const SCHEMA_VERSION: u32 = UserSettings::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{LoadError, SingletonStore};

    /// Acceptance criterion: `Osc52Policy::default()` (and therefore
    /// `UserSettings::default().osc52_policy`) is `Allow` - a deliberate
    /// human decision overriding the fail-closed `Deny` default this crate
    /// shipped with earlier. Guards against silent regression back to
    /// `Deny`/`Prompt`.
    #[test]
    fn osc52_policy_default_is_allow() {
        assert_eq!(Osc52Policy::default(), Osc52Policy::Allow);
        assert_eq!(UserSettings::default().osc52_policy, Osc52Policy::Allow);
    }

    /// Decision D7: the local API is on unless the user or an admin policy turns it off.
    #[test]
    fn local_api_is_enabled_by_default() {
        assert!(UserSettings::default().local_api_enabled);
    }

    #[test]
    fn time_window_try_new_accepts_in_range_components() {
        let window = TimeWindow::try_new(1, 30, 23, 59).expect("in-range window");
        assert_eq!(
            window,
            TimeWindow {
                start_hour: 1,
                start_minute: 30,
                end_hour: 23,
                end_minute: 59,
            }
        );
    }

    #[test]
    fn time_window_try_new_rejects_out_of_range_hour() {
        assert_eq!(
            TimeWindow::try_new(300, 0, 3, 0),
            Err(TimeWindowError::HourOutOfRange(300))
        );
    }

    #[test]
    fn time_window_try_new_rejects_out_of_range_minute() {
        assert_eq!(
            TimeWindow::try_new(1, 0, 3, 75),
            Err(TimeWindowError::MinuteOutOfRange(75))
        );
    }

    #[test]
    fn round_trips_through_json() {
        let original = UserSettings {
            theme: ThemeChoice::Light,
            window_mode: WindowMode::SessionList,
            update_mode: UpdateMode::Auto {
                install_window: TimeWindow {
                    start_hour: 1,
                    start_minute: 30,
                    end_hour: 3,
                    end_minute: 0,
                },
            },
            session_logging_default: true,
            osc52_policy: Osc52Policy::Prompt,
            local_api_enabled: true,
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "proxy.example".into(),
                port: 1080,
                credential: Some(CredentialRef::random()),
            }),
            log_level: LogLevel::Debug,
            pkcs11_module_path: Some(PathBuf::from("/usr/lib/opensc-pkcs11.so")),
            schema_version: UserSettings::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: UserSettings = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    /// Acceptance criterion: `UserSettings` persists and reloads through
    /// 2-2's `SingletonStore` with every field round-tripping correctly.
    #[test]
    fn persists_and_reloads_through_the_singleton_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");

        assert!(matches!(store.load(), Err(LoadError::NotFound(_))));

        let settings = UserSettings {
            theme: ThemeChoice::Light,
            window_mode: WindowMode::SessionList,
            update_mode: UpdateMode::Auto {
                install_window: TimeWindow {
                    start_hour: 2,
                    start_minute: 0,
                    end_hour: 4,
                    end_minute: 15,
                },
            },
            session_logging_default: true,
            osc52_policy: Osc52Policy::Allow,
            local_api_enabled: true,
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.internal".into(),
                port: 8080,
                credential: None,
            }),
            log_level: LogLevel::Trace,
            pkcs11_module_path: Some(PathBuf::from(r"C:\pkcs11\module.dll")),
            schema_version: UserSettings::SCHEMA_VERSION,
        };
        store.save(&settings).expect("save");

        let loaded = store.load().expect("load").into_value();
        assert_eq!(loaded, settings);
    }
}
