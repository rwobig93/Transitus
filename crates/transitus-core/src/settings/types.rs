use serde::{Deserialize, Serialize};

use crate::model::{CredentialRef, ProxyRefError, SocksVersion};

/// UI color theme. `System` follows the OS light/dark preference only; `SystemHighContrast` is the
/// opt-in that also follows the OS high-contrast setting (high-contrast dark or light while it is
/// on, `System` otherwise).
///
/// The serialized names are the variant names and are part of the settings file and admin policy
/// formats. A user settings file that names a theme this build does not know loads with the
/// default theme (see [`UserSettings::theme`]); admin policy stays strict and reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeChoice {
    #[default]
    Dark,
    Light,
    System,
    HighContrastDark,
    HighContrastLight,
    SystemHighContrast,
}

impl ThemeChoice {
    /// Every choice, in the order the settings screen lists them.
    pub const ALL: [Self; 6] = [
        Self::Dark,
        Self::Light,
        Self::HighContrastDark,
        Self::HighContrastLight,
        Self::System,
        Self::SystemHighContrast,
    ];
}

/// Reads a [`ThemeChoice`] but maps a value this build does not know (a file written by a newer
/// version, or edited by hand) to the default instead of failing the whole settings load.
pub(super) fn lenient_theme<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<ThemeChoice, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Known(ThemeChoice),
        Unknown(serde::de::IgnoredAny),
    }
    Ok(match Stored::deserialize(deserializer)? {
        Stored::Known(choice) => choice,
        Stored::Unknown(_) => ThemeChoice::default(),
    })
}

/// Whether the app shell opens to a single central workspace or a
/// session-list-first layout (consumed by window handling).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WindowMode {
    #[default]
    Central,
    SessionList,
}

/// Who draws the title bar of the main, workspace and session properties windows: the app, in
/// the theme's colors (the default), or the desktop environment. No admin policy governs it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TitleBarStyle {
    #[default]
    Custom,
    Native,
}

/// The keys that focus the connect bar: Alt+R, one Ctrl+Shift chord, or none. Alt+R is also a
/// terminal and remote desktop key (nano M-R, readline M-r), so `Off` gives it back to them and
/// `CtrlShift` moves the app's chord into the Ctrl+Shift family the terminal never sends. No admin
/// policy governs it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectBarChord {
    #[default]
    AltR,
    CtrlShift,
    Off,
}

/// Which graphics backend the renderer tries: the platform's automatic order, one backend, or
/// a software adapter only. A value this build does not know loads as [`Self::Auto`], so a file
/// written by a newer build still opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GraphicsBackend {
    Direct3D12,
    Vulkan,
    OpenGl,
    Software,
    #[default]
    #[serde(other)]
    Auto,
}

impl GraphicsBackend {
    /// The backend an administrator policy value names; the names are case-sensitive and an
    /// unknown one is `None` rather than [`Self::Auto`].
    pub fn from_policy_name(name: &str) -> Option<Self> {
        match name {
            "Auto" => Some(Self::Auto),
            "Direct3D12" => Some(Self::Direct3D12),
            "Vulkan" => Some(Self::Vulkan),
            "OpenGl" => Some(Self::OpenGl),
            "Software" => Some(Self::Software),
            _ => None,
        }
    }
}

/// Whether the result window of a finished script run opens by itself: as the script says (the
/// default), always, or never. No admin policy governs it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultWindowSetting {
    #[default]
    ScriptDefault,
    Always,
    Never,
}

impl ResultWindowSetting {
    /// Whether the window opens, given whether the script asks for it (`result_window = "auto"`).
    pub fn opens(self, script_asks: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::ScriptDefault => script_asks,
        }
    }
}

/// A day of the week, Monday first. Our own type, so the settings model carries no time crate; the
/// serialized names (`mon` to `sun`) are part of the settings file and admin policy formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Weekday {
    #[serde(rename = "mon")]
    Monday,
    #[serde(rename = "tue")]
    Tuesday,
    #[serde(rename = "wed")]
    Wednesday,
    #[serde(rename = "thu")]
    Thursday,
    #[serde(rename = "fri")]
    Friday,
    #[serde(rename = "sat")]
    Saturday,
    #[serde(rename = "sun")]
    Sunday,
}

impl Weekday {
    /// Every day, Monday first (bit 0 of a [`Weekdays`] mask is Monday).
    pub const ALL: [Self; 7] = [
        Self::Monday,
        Self::Tuesday,
        Self::Wednesday,
        Self::Thursday,
        Self::Friday,
        Self::Saturday,
        Self::Sunday,
    ];

    /// The day before this one (Sunday before Monday).
    pub fn previous(self) -> Self {
        Self::ALL[(self as usize + 6) % 7]
    }

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A non-empty set of weekdays. Absent from a settings file or admin policy it means every day;
/// an explicit empty list is rejected, since a window without days would never open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Weekdays(u8);

impl Weekdays {
    pub const ALL: Self = Self(0x7F);

    /// The days named by `days`, or [`TimeWindowError::NoDays`] when there are none.
    pub fn try_from_days(days: impl IntoIterator<Item = Weekday>) -> Result<Self, TimeWindowError> {
        match days.into_iter().fold(0, |mask, day| mask | day.bit()) {
            0 => Err(TimeWindowError::NoDays),
            mask => Ok(Self(mask)),
        }
    }

    /// Reads a mask with bit 0 = Monday to bit 6 = Sunday; `0` and bits above 6 are rejected.
    pub fn from_mask(mask: u32) -> Result<Self, TimeWindowError> {
        match u8::try_from(mask) {
            Ok(bits @ 1..=0x7F) => Ok(Self(bits)),
            _ => Err(TimeWindowError::MaskOutOfRange(mask)),
        }
    }

    pub fn contains(self, day: Weekday) -> bool {
        self.0 & day.bit() != 0
    }

    pub fn is_all(&self) -> bool {
        *self == Self::ALL
    }

    pub fn iter(self) -> impl Iterator<Item = Weekday> {
        Weekday::ALL
            .into_iter()
            .filter(move |&day| self.contains(day))
    }

    /// This set with `day` added or removed; `None` when that would leave no day.
    pub fn toggled(self, day: Weekday) -> Option<Self> {
        let flipped = Weekday::ALL
            .into_iter()
            .filter(|&other| self.contains(other) != (other == day));
        Self::try_from_days(flipped).ok()
    }
}

impl Default for Weekdays {
    fn default() -> Self {
        Self::ALL
    }
}

impl Serialize for Weekdays {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for Weekdays {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let days = Vec::<Weekday>::deserialize(deserializer)?;
        Self::try_from_days(days).map_err(serde::de::Error::custom)
    }
}

/// A daily wall-clock window (inclusive start, exclusive end) on chosen weekdays, used to
/// restrict automatic update installs to an off-hours period (consumed by
/// the update client). `24:00` is out of range; an `Auto` update mode with an
/// all-day window uses `start == end == 00:00`. A window that runs over midnight
/// belongs to the weekday it starts on. A file without `days` means every day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindow {
    pub start_hour: u8,
    pub start_minute: u8,
    pub end_hour: u8,
    pub end_minute: u8,
    #[serde(default, skip_serializing_if = "Weekdays::is_all")]
    pub days: Weekdays,
}

/// Why a [`TimeWindow`] or its [`Weekdays`] were rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimeWindowError {
    #[error("hour {0} is out of range 0-23")]
    HourOutOfRange(u32),
    #[error("minute {0} is out of range 0-59")]
    MinuteOutOfRange(u32),
    #[error("weekday mask {0} is out of range 1-127 (bit 0 = Monday to bit 6 = Sunday)")]
    MaskOutOfRange(u32),
    #[error("at least one weekday is required")]
    NoDays,
}

impl TimeWindow {
    /// This window limited to `days`.
    pub fn with_days(self, days: Weekdays) -> Self {
        Self { days, ..self }
    }

    /// Validates and constructs a [`TimeWindow`] on every day from wall-clock components,
    /// rejecting anything outside `0-23` (hour) or `0-59` (minute) instead
    /// of truncating or wrapping. The single shared validator the registry
    /// and TOML admin policy sources both go through (`policy::registry::map_registry_policy`,
    /// `policy::toml::parse_policy_toml`) so an out-of-range value (e.g. a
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
            days: Weekdays::ALL,
        })
    }
}

/// Update delivery mode (consumed by the update client). `Auto` restricts installs
/// to `install_window`; enforcement itself is the concern.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode")]
pub enum UpdateMode {
    #[default]
    Notify,
    Auto {
        install_window: TimeWindow,
    },
}

/// OSC 52 clipboard-write gating policy (consumed by the escape-sequence
/// gating). Default `Allow`: a deliberate human decision overriding the
/// write-gated, fail-closed `Deny`/`Prompt` default `docs/dev/security-model.md`
/// (Terminal escape sequences) recommends. OSC 52 *read* is out of scope entirely (always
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

/// Diagnostic log verbosity (consumed by the `LogHandle::set_level`; see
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
/// [`crate::model::ProxyRef`], which is a per-session proxy hop that
/// may also chain through another session; this is the single app-wide
/// default. `credential` is an opaque reference into the vault -
/// never resolved or stored here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub credential: Option<CredentialRef>,
    /// Proxy user name (HTTP, SOCKS5) or user id (SOCKS4/4a); the vault entry in `credential`
    /// holds the password. Without it the vault entry's own user name is used where one is
    /// needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The SOCKS version of a [`ProxyKind::Socks`] proxy; ignored for HTTP.
    #[serde(default, skip_serializing_if = "SocksVersion::is_default")]
    pub socks_version: SocksVersion,
}

impl ProxyConfig {
    /// Checks the user name (at most 255 bytes, no control characters) and that a SOCKS4/4a
    /// proxy has no credential, with the rules of [`crate::model::ProxyRef::validate`].
    pub fn validate(&self) -> Result<(), ProxyRefError> {
        if let Some(name) = &self.username {
            ProxyRefError::check_username(name)?;
        }
        match self.kind {
            ProxyKind::Socks => self
                .socks_version
                .check_credential(self.credential.is_some()),
            ProxyKind::Http => Ok(()),
        }
    }
}

/// The app's default outbound proxy behavior (consumed by proxy chaining/9-x
/// proxy-aware transports).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyMode {
    #[default]
    System,
    Custom(ProxyConfig),
}

impl ProxyMode {
    /// `System` is always valid; a custom proxy follows [`ProxyConfig::validate`].
    pub fn validate(&self) -> Result<(), ProxyRefError> {
        match self {
            Self::System => Ok(()),
            Self::Custom(config) => config.validate(),
        }
    }
}

/// One layer of the SSH host key policy (a user's choices or the admin policy); `None` leaves a
/// field to the layer below. `transitus-ssh` turns each layer into its verifier's overlay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshHostKeySettings {
    /// Prompt for unknown hosts; `false` refuses them (OpenSSH `StrictHostKeyChecking=yes`).
    pub tofu: Option<bool>,
    /// Refuse servers that do not support strict KEX instead of only warning.
    pub strict_kex_required: Option<bool>,
    /// Accept DSA / short RSA host keys and SHA-1 `ssh-rsa` host key signatures.
    pub allow_legacy_hostkey_algos: Option<bool>,
}

/// How terminals took input before protocol profiles: read only by the migration that moved it
/// into the protocol default profiles ([`UserSettings::terminal_input`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalInputSettings {
    /// Copy a selection to the clipboard as soon as it is made.
    pub copy_on_select: bool,
    /// Ask before pasting text that contains a line break.
    pub confirm_multiline_paste: bool,
    /// On a full-screen program without mouse reporting, the wheel sends cursor up/down keys
    /// unless the program chose otherwise.
    pub alternate_scroll: bool,
}

impl Default for TerminalInputSettings {
    fn default() -> Self {
        Self {
            copy_on_select: true,
            confirm_multiline_paste: true,
            alternate_scroll: true,
        }
    }
}

#[cfg(test)]
mod tests;
