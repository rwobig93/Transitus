//! The sections of the settings screen and what each card of a page holds.

use super::*;

/// Declares [`SettingsSection`]: one line per section, in the order the list shows them. A new
/// section also needs its arm in [`SettingsModel::card`].
macro_rules! settings_sections {
    ($($variant:ident => $title:expr,)+) => {
        /// One entry of the section list on the left of the screen; the selected one fills the
        /// right side.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum SettingsSection {
            $($variant),+
        }

        impl SettingsSection {
            /// Every section in list order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The entry in the list and the title of the card.
            pub const fn title(self) -> &'static str {
                match self {
                    $(Self::$variant => $title),+
                }
            }
        }
    };
}

settings_sections! {
    PolicyIssues => strings::SECTION_POLICY_ISSUES,
    SettingsIssues => strings::SECTION_SETTINGS_ISSUES,
    Appearance => strings::SECTION_APPEARANCE,
    Automation => strings::SECTION_AUTOMATION,
    Vault => strings::SECTION_VAULT,
    FileSystem => strings::SECTION_FILE_SYSTEM,
    ImportExport => strings::SECTION_IMPORT_EXPORT,
    Logging => strings::SECTION_LOGGING,
    Network => strings::SECTION_NETWORK,
    Panels => strings::SECTION_PANELS,
    Protocols => strings::SECTION_PROTOCOLS,
    Updates => strings::SECTION_UPDATES,
    About => strings::SECTION_ABOUT,
}

/// What one card of a page holds, for the search: its setting rows, and words that stand for
/// the rest of its content (a card without rows has nothing else to match on).
#[derive(Clone, Copy)]
pub(super) struct CardScope {
    pub(super) rows: &'static [RowId],
    pub(super) keywords: &'static str,
}

impl SettingsSection {
    /// The cards of the page in display order. The first one is [`SettingsModel::card`], the
    /// rest [`SettingsModel::more_cards`]. The problem sections list issues, not rows.
    pub(super) fn scopes(self) -> &'static [CardScope] {
        match self {
            Self::PolicyIssues | Self::SettingsIssues => &[],
            Self::Appearance => &[
                CardScope {
                    rows: &[
                        RowId::Theme,
                        RowId::WindowMode,
                        RowId::TitleBar,
                        RowId::TooltipDelay,
                        RowId::ConnectBarChord,
                        RowId::GraphicsBackend,
                        RowId::UseX11,
                    ],
                    keywords: "",
                },
                CardScope {
                    rows: &[RowId::WindowMemory],
                    keywords: strings::KEYWORDS_WINDOWS,
                },
                CardScope {
                    rows: &RowId::TYPOGRAPHY,
                    keywords: strings::KEYWORDS_TYPOGRAPHY,
                },
                CardScope {
                    rows: &[],
                    keywords: strings::KEYWORDS_CUSTOM_THEMES,
                },
            ],
            Self::Automation => &[
                CardScope {
                    rows: &[
                        RowId::LocalApi,
                        RowId::LocalApiScriptIdentities,
                        RowId::ScriptLibraryDir,
                        RowId::ResultWindow,
                        RowId::BuiltinScripts,
                        RowId::BuiltinScriptRuns,
                    ],
                    keywords: "",
                },
                CardScope {
                    rows: &[RowId::PauseScriptTriggers],
                    keywords: strings::KEYWORDS_SCHEDULED,
                },
                CardScope {
                    rows: &[],
                    keywords: strings::KEYWORDS_ALLOWED_SCRIPTS,
                },
            ],
            Self::Protocols => &[
                CardScope {
                    rows: &[],
                    keywords: strings::KEYWORDS_PROTOCOL_DEFAULTS,
                },
                CardScope {
                    rows: &RowId::HOST_KEYS,
                    keywords: "",
                },
                CardScope {
                    rows: &[RowId::Pkcs11Module],
                    keywords: "",
                },
                CardScope {
                    rows: &[
                        RowId::Osc52Write,
                        RowId::Osc52Read,
                        RowId::TitleReport,
                        RowId::TerminalReplies,
                        RowId::EscapeStrict,
                        RowId::Hyperlinks,
                    ],
                    keywords: "",
                },
            ],
            Self::Updates => &[CardScope {
                rows: &RowId::UPDATES,
                keywords: "",
            }],
            Self::Network => &[CardScope {
                rows: &RowId::NETWORK,
                keywords: "",
            }],
            Self::Vault => &[CardScope {
                rows: &[RowId::VaultIdleLock, RowId::VaultScreenLock],
                keywords: "",
            }],
            Self::Panels => &[
                CardScope {
                    rows: &RowId::PANELS,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::SEND,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::TABS,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::HISTORY,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::DOWNLOADS,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::MOUSE,
                    keywords: strings::KEYWORDS_MOUSE_AND_SCROLLING,
                },
            ],
            Self::FileSystem => &[CardScope {
                rows: &[],
                keywords: strings::KEYWORDS_FILE_SYSTEM,
            }],
            Self::Logging => &[CardScope {
                rows: &[
                    RowId::LogLevel,
                    RowId::SessionLogRetention,
                    RowId::AppLogRetention,
                    RowId::SessionLogNameFormat,
                ],
                keywords: strings::KEYWORDS_LOGGING,
            }],
            Self::ImportExport => &[CardScope {
                rows: &[],
                keywords: strings::KEYWORDS_IMPORT_EXPORT,
            }],
            Self::About => &[CardScope {
                rows: &[],
                keywords: strings::KEYWORDS_ABOUT,
            }],
        }
    }

    /// The section whose cards list `row`.
    pub(super) fn of(row: RowId) -> Option<Self> {
        Self::ALL.iter().copied().find(|section| {
            section
                .scopes()
                .iter()
                .any(|scope| scope.rows.contains(&row))
        })
    }

    /// The widget id of the entry in the section list, so the keyboard focus can follow the
    /// selection.
    pub(super) fn id(self) -> Id {
        Id::from(format!("settings-section-{}", self.title()))
    }

    /// The section shown first: the policy problems when there are any, since an administrator
    /// value that was ignored is worth seeing before anything else, then the user's own.
    pub(super) fn first(has_policy_issues: bool, has_settings_issues: bool) -> Self {
        if has_policy_issues {
            Self::PolicyIssues
        } else if has_settings_issues {
            Self::SettingsIssues
        } else {
            Self::Appearance
        }
    }
}
