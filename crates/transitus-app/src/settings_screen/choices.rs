//! The values the pick lists of the settings screen offer.

use super::*;

/// An idle time offered by the vault lock select; `None` is never.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleLockChoice(pub(super) Option<u32>);

impl IdleLockChoice {
    pub(super) const OFFERED: [Option<u32>; 13] = [
        None,
        Some(5),
        Some(15),
        Some(30),
        Some(Self::HOUR),
        Some(2 * Self::HOUR),
        Some(4 * Self::HOUR),
        Some(8 * Self::HOUR),
        Some(12 * Self::HOUR),
        Some(Self::DAY),
        Some(2 * Self::DAY),
        Some(3 * Self::DAY),
        Some(7 * Self::DAY),
    ];
    pub(super) const HOUR: u32 = 60;
    pub(super) const DAY: u32 = 24 * Self::HOUR;

    /// The offered times, plus `current` when it is not one of them (a value written by hand
    /// into the settings file stays selectable).
    pub(super) fn options_with(current: Self) -> Vec<Self> {
        let mut options: Vec<Self> = Self::OFFERED.into_iter().map(Self).collect();
        if !options.contains(&current) {
            options.push(current);
            options.sort_by_key(|choice| choice.0.unwrap_or(0));
        }
        options
    }
}

impl std::fmt::Display for IdleLockChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&strings::vault_idle_lock_label(self.0))
    }
}

/// A time of day offered by the install window selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockChoice {
    pub(super) hour: u8,
    pub(super) minute: u8,
}

impl ClockChoice {
    /// Minutes between the offered times.
    pub(super) const STEP_MINUTES: u8 = 30;

    pub(super) fn start_of(window: &TimeWindow) -> Self {
        Self {
            hour: window.start_hour,
            minute: window.start_minute,
        }
    }

    pub(super) fn end_of(window: &TimeWindow) -> Self {
        Self {
            hour: window.end_hour,
            minute: window.end_minute,
        }
    }

    /// Every offered time of the day, plus `current` when it is not one of them (a window
    /// written by hand into the settings file stays selectable).
    pub(super) fn options_with(current: Self) -> Vec<Self> {
        let mut options: Vec<Self> = (0..24u8)
            .flat_map(|hour| {
                (0..60u8)
                    .step_by(usize::from(Self::STEP_MINUTES))
                    .map(move |minute| Self { hour, minute })
            })
            .collect();
        if !options.contains(&current) {
            options.push(current);
            options.sort_by_key(|c| (c.hour, c.minute));
        }
        options
    }
}

impl std::fmt::Display for ClockChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// A host key option: Default leaves the value to the layer below, Yes and No set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostKeyChoice(pub(super) Option<bool>);

impl HostKeyChoice {
    pub(super) const ALL: [Self; 3] = [Self(None), Self(Some(true)), Self(Some(false))];
}

impl std::fmt::Display for HostKeyChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(strings::host_key_choice_label(self.0))
    }
}

/// System or Custom, the choice of the proxy mode row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyModeChoice {
    System,
    Custom,
}

impl ProxyModeChoice {
    pub(super) const ALL: [Self; 2] = [Self::System, Self::Custom];

    pub(super) fn of(custom: bool) -> Self {
        if custom { Self::Custom } else { Self::System }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::System => strings::PROXY_MODE_SYSTEM,
            Self::Custom => strings::PROXY_MODE_CUSTOM,
        }
    }
}

/// A pick-list option: a value with the label shown for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Choice<T> {
    pub(super) value: T,
    pub(super) label: &'static str,
}

impl<T> std::fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label)
    }
}

/// An entry of the Theme list: a built-in choice or a loaded custom theme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ThemeOption {
    Builtin(ThemeChoice),
    Custom { id: String, name: String },
}

impl ThemeOption {
    pub(super) fn custom((id, name): &(String, String)) -> Self {
        Self::Custom {
            id: id.clone(),
            name: name.clone(),
        }
    }
}

impl std::fmt::Display for ThemeOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThemeOption::Builtin(choice) => f.write_str(strings::theme_choice_label(*choice)),
            ThemeOption::Custom { name, .. } => f.write_str(&strings::custom_theme_option(name)),
        }
    }
}
