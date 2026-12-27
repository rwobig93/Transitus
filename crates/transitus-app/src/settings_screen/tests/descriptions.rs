//! Every settings row explains itself with a description, or is listed here with the reason it
//! needs none.

use super::*;

/// Rows without a description, each with why none is needed.
const NO_DESCRIPTION: [(RowId, &str); 6] = [
    (
        RowId::ProxyApply,
        "an Apply button under the proxy fields, which describe themselves",
    ),
    (
        RowId::UpdatesOff,
        "a status line shown while an administrator turned updates off",
    ),
    (RowId::UpdateVersion, "a fact: the running version"),
    (
        RowId::UpdateLastCheck,
        "a fact: when the last check ran and its result",
    ),
    (
        RowId::UpdateCheckNow,
        "a button whose label says what it does",
    ),
    (RowId::UpdateNow, "a button that opens the update window"),
];

/// Every row, in declaration order.
const ALL: [RowId; 80] = [
    RowId::Theme,
    RowId::WindowMode,
    RowId::TitleBar,
    RowId::TooltipDelay,
    RowId::ConnectBarChord,
    RowId::WindowMemory,
    RowId::Osc52Write,
    RowId::Osc52Read,
    RowId::TitleReport,
    RowId::TerminalReplies,
    RowId::EscapeStrict,
    RowId::Hyperlinks,
    RowId::Pkcs11Module,
    RowId::LocalApi,
    RowId::LocalApiScriptIdentities,
    RowId::ScriptLibraryDir,
    RowId::UpdatesOff,
    RowId::UpdateVersion,
    RowId::UpdateChecks,
    RowId::UpdateInstallType,
    RowId::UpdateMode,
    RowId::UpdateWindowStart,
    RowId::UpdateWindowEnd,
    RowId::UpdateWindowDays,
    RowId::UpdateInterval,
    RowId::UpdateLastCheck,
    RowId::UpdateCheckNow,
    RowId::UpdateNow,
    RowId::UpdateReleases,
    RowId::VaultIdleLock,
    RowId::VaultScreenLock,
    RowId::SendLineEnding,
    RowId::SendConfirmThreshold,
    RowId::ConnectConfirm,
    RowId::KeepaliveMissLimit,
    RowId::SessionListOpenOn,
    RowId::DrawerOpenOn,
    RowId::FolderState,
    RowId::CloseTabOnDisconnect,
    RowId::ConfirmCloseLiveSessions,
    RowId::HistoryMax,
    RowId::HistoryClearOnExit,
    RowId::MarkDownloads,
    RowId::HostKeyTofu,
    RowId::HostKeyStrictKex,
    RowId::HostKeyLegacy,
    RowId::SessionLogRetention,
    RowId::ProxyMode,
    RowId::ProxyKind,
    RowId::ProxyVersion,
    RowId::ProxyHost,
    RowId::ProxyPort,
    RowId::ProxyUser,
    RowId::ProxyCredential,
    RowId::ProxyApply,
    RowId::ResultWindow,
    RowId::BuiltinScripts,
    RowId::SessionLogNameFormat,
    RowId::BuiltinScriptRuns,
    RowId::GraphicsBackend,
    RowId::LogLevel,
    RowId::PauseScriptTriggers,
    RowId::UiFontFamily,
    RowId::UiFontSize,
    RowId::TerminalFontFamily,
    RowId::TerminalFontSize,
    RowId::LineHeight,
    RowId::LetterSpacing,
    RowId::BoldIsBright,
    RowId::BoldWeight,
    RowId::ZoomResetShortcut,
    RowId::ZoomMinPx,
    RowId::ZoomMaxPx,
    RowId::ZoomPercentPerNotch,
    RowId::CollapseSessionListOnOpen,
    RowId::AppLogRetention,
    RowId::UseX11,
    RowId::EditorCollapseSections,
    RowId::EditorExpandOnSearch,
    RowId::ClearScrollbackOnReconnect,
];

/// The position of a row in [`ALL`]. The match has no wildcard, so a new row fails to compile
/// here until it is given the next number, and `every_row_is_in_the_all_list` then fails until
/// [`ALL`] has it.
fn position(id: RowId) -> usize {
    match id {
        RowId::Theme => 0,
        RowId::WindowMode => 1,
        RowId::TitleBar => 2,
        RowId::TooltipDelay => 3,
        RowId::ConnectBarChord => 4,
        RowId::WindowMemory => 5,
        RowId::Osc52Write => 6,
        RowId::Osc52Read => 7,
        RowId::TitleReport => 8,
        RowId::TerminalReplies => 9,
        RowId::EscapeStrict => 10,
        RowId::Hyperlinks => 11,
        RowId::Pkcs11Module => 12,
        RowId::LocalApi => 13,
        RowId::LocalApiScriptIdentities => 14,
        RowId::ScriptLibraryDir => 15,
        RowId::UpdatesOff => 16,
        RowId::UpdateVersion => 17,
        RowId::UpdateChecks => 18,
        RowId::UpdateInstallType => 19,
        RowId::UpdateMode => 20,
        RowId::UpdateWindowStart => 21,
        RowId::UpdateWindowEnd => 22,
        RowId::UpdateWindowDays => 23,
        RowId::UpdateInterval => 24,
        RowId::UpdateLastCheck => 25,
        RowId::UpdateCheckNow => 26,
        RowId::UpdateNow => 27,
        RowId::UpdateReleases => 28,
        RowId::VaultIdleLock => 29,
        RowId::VaultScreenLock => 30,
        RowId::SendLineEnding => 31,
        RowId::SendConfirmThreshold => 32,
        RowId::ConnectConfirm => 33,
        RowId::KeepaliveMissLimit => 34,
        RowId::SessionListOpenOn => 35,
        RowId::DrawerOpenOn => 36,
        RowId::FolderState => 37,
        RowId::CloseTabOnDisconnect => 38,
        RowId::ConfirmCloseLiveSessions => 39,
        RowId::HistoryMax => 40,
        RowId::HistoryClearOnExit => 41,
        RowId::MarkDownloads => 42,
        RowId::HostKeyTofu => 43,
        RowId::HostKeyStrictKex => 44,
        RowId::HostKeyLegacy => 45,
        RowId::SessionLogRetention => 46,
        RowId::ProxyMode => 47,
        RowId::ProxyKind => 48,
        RowId::ProxyVersion => 49,
        RowId::ProxyHost => 50,
        RowId::ProxyPort => 51,
        RowId::ProxyUser => 52,
        RowId::ProxyCredential => 53,
        RowId::ProxyApply => 54,
        RowId::ResultWindow => 55,
        RowId::BuiltinScripts => 56,
        RowId::SessionLogNameFormat => 57,
        RowId::BuiltinScriptRuns => 58,
        RowId::GraphicsBackend => 59,
        RowId::LogLevel => 60,
        RowId::PauseScriptTriggers => 61,
        RowId::UiFontFamily => 62,
        RowId::UiFontSize => 63,
        RowId::TerminalFontFamily => 64,
        RowId::TerminalFontSize => 65,
        RowId::LineHeight => 66,
        RowId::LetterSpacing => 67,
        RowId::BoldIsBright => 68,
        RowId::BoldWeight => 69,
        RowId::ZoomResetShortcut => 70,
        RowId::ZoomMinPx => 71,
        RowId::ZoomMaxPx => 72,
        RowId::ZoomPercentPerNotch => 73,
        RowId::CollapseSessionListOnOpen => 74,
        RowId::AppLogRetention => 75,
        RowId::UseX11 => 76,
        RowId::EditorCollapseSections => 77,
        RowId::EditorExpandOnSearch => 78,
        RowId::ClearScrollbackOnReconnect => 79,
    }
}

#[test]
fn every_row_is_in_the_all_list() {
    for (index, id) in ALL.into_iter().enumerate() {
        assert_eq!(position(id), index, "{id:?} is out of place in ALL");
    }
    let mut numbers: Vec<usize> = ALL.into_iter().map(position).collect();
    numbers.sort_unstable();
    numbers.dedup();
    assert_eq!(numbers.len(), ALL.len(), "ALL repeats a row");
}

#[test]
fn every_row_has_a_description_or_a_reason_for_none() {
    for id in ALL {
        let reason = NO_DESCRIPTION.iter().find(|(row, _)| *row == id);
        match (id.description(), reason) {
            (Some(text), None) => {
                assert!(!text.trim().is_empty(), "{id:?} has an empty description")
            }
            (None, Some((_, why))) => assert!(!why.is_empty(), "{id:?} lists no reason"),
            (None, None) => panic!(
                "{id:?} has no description: add a DESC_ constant in strings/ and wire it in \
                 RowId::description, or list the row in NO_DESCRIPTION with the reason"
            ),
            (Some(_), Some(_)) => panic!("{id:?} has a description and is also in NO_DESCRIPTION"),
        }
    }
}
