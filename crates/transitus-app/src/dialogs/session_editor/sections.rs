//! The collapsible sections of the editor's tabs: which exist, what they are called and which
//! a protocol's tab holds. The open ones are view state of the editor ([`super::state`]).

use std::collections::HashSet;

use super::protocol_tabs::ProtocolKind;
use crate::strings;

/// One collapsible section of a tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionId {
    General,
    /// Connecting through a jump host or proxy.
    Jump,
    Appearance,
    Notes,
    Scripts,
    /// Connect attempts and timeouts.
    Attempts,
    Authentication,
    Algorithms,
    Kerberos,
    PortKnocking,
    Forwarding,
    FileTransfer,
    Terminal,
    Security,
    Display,
    Redirection,
    SmartCard,
    Performance,
    ActionBar,
    Gateway,
    Clipboard,
    Port,
    SecurityTransfer,
    Tags,
}

impl SectionId {
    pub const ALL: [Self; 24] = [
        Self::General,
        Self::Jump,
        Self::Appearance,
        Self::Notes,
        Self::Scripts,
        Self::Attempts,
        Self::Authentication,
        Self::Algorithms,
        Self::Kerberos,
        Self::PortKnocking,
        Self::Forwarding,
        Self::FileTransfer,
        Self::Terminal,
        Self::Security,
        Self::Display,
        Self::Redirection,
        Self::SmartCard,
        Self::Performance,
        Self::ActionBar,
        Self::Gateway,
        Self::Clipboard,
        Self::Port,
        Self::SecurityTransfer,
        Self::Tags,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::General => strings::EDITOR_SECTION_GENERAL,
            Self::Jump => strings::EDITOR_SECTION_JUMP,
            Self::Appearance => strings::EDITOR_SECTION_APPEARANCE,
            Self::Notes => strings::EDITOR_SECTION_NOTES,
            Self::Scripts => strings::EDITOR_SECTION_SCRIPTS,
            Self::Attempts => strings::EDITOR_SECTION_ATTEMPTS,
            Self::Authentication => strings::EDITOR_SECTION_AUTHENTICATION,
            Self::Algorithms => strings::EDITOR_SECTION_ALGORITHMS,
            Self::Kerberos => strings::EDITOR_SECTION_KERBEROS,
            Self::PortKnocking => strings::EDITOR_SECTION_PORT_KNOCKING,
            Self::Forwarding => strings::EDITOR_SECTION_FORWARDING,
            Self::FileTransfer => strings::EDITOR_SECTION_FILE_TRANSFER,
            Self::Terminal => strings::EDITOR_SECTION_TERMINAL,
            Self::Security => strings::EDITOR_SECTION_SECURITY,
            Self::Display => strings::EDITOR_SECTION_DISPLAY,
            Self::Redirection => strings::EDITOR_SECTION_REDIRECTION,
            Self::SmartCard => strings::EDITOR_SECTION_SMART_CARD,
            Self::Performance => strings::EDITOR_SECTION_PERFORMANCE,
            Self::ActionBar => strings::EDITOR_SECTION_ACTION_BAR,
            Self::Gateway => strings::EDITOR_SECTION_GATEWAY,
            Self::Clipboard => strings::EDITOR_SECTION_CLIPBOARD,
            Self::Port => strings::EDITOR_SECTION_PORT,
            Self::SecurityTransfer => strings::EDITOR_SECTION_SECURITY_TRANSFER,
            Self::Tags => strings::EDITOR_SECTION_TAGS,
        }
    }

    /// The sections open when an editor opens: only General when `collapse_by_default`, else
    /// every one.
    pub fn initially_open(collapse_by_default: bool) -> HashSet<Self> {
        if collapse_by_default {
            HashSet::from([Self::General])
        } else {
            Self::ALL.into_iter().collect()
        }
    }
}

/// The sections of an editor for a session of `kind`, in the order they are shown: the General
/// tab's, then those of the protocol's tab, then Tags.
pub fn sections(kind: ProtocolKind) -> &'static [SectionId] {
    use SectionId::*;
    match kind {
        ProtocolKind::Ssh => &[
            General,
            Jump,
            Appearance,
            Notes,
            Scripts,
            Attempts,
            Authentication,
            Algorithms,
            Kerberos,
            PortKnocking,
            Forwarding,
            FileTransfer,
            Terminal,
            Tags,
        ],
        ProtocolKind::Sftp | ProtocolKind::Scp => &[
            General,
            Jump,
            Appearance,
            Notes,
            Scripts,
            Attempts,
            Authentication,
            Algorithms,
            Kerberos,
            PortKnocking,
            Forwarding,
            FileTransfer,
            Tags,
        ],
        ProtocolKind::Rdp => &[
            General,
            Jump,
            Appearance,
            Notes,
            Scripts,
            Attempts,
            Security,
            Display,
            Redirection,
            SmartCard,
            Performance,
            ActionBar,
            Gateway,
            Tags,
        ],
        ProtocolKind::Vnc => &[
            General, Jump, Appearance, Notes, Scripts, Attempts, Security, Display, Clipboard,
            ActionBar, Tags,
        ],
        ProtocolKind::Telnet => &[
            General, Jump, Appearance, Notes, Scripts, Attempts, Terminal, Tags,
        ],
        ProtocolKind::Serial => &[General, Jump, Appearance, Notes, Scripts, Port, Tags],
        ProtocolKind::Ftp => &[
            General,
            Jump,
            Appearance,
            Notes,
            Scripts,
            Attempts,
            SecurityTransfer,
            Tags,
        ],
        ProtocolKind::LocalShell => &[General, Appearance, Notes, Scripts, Tags],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_registry_starts_with_general_ends_with_tags_and_repeats_nothing() {
        for kind in ProtocolKind::ALL {
            let list = sections(kind);
            assert_eq!(list.first(), Some(&SectionId::General), "{kind:?}");
            assert_eq!(list.last(), Some(&SectionId::Tags), "{kind:?}");
            let unique: HashSet<_> = list.iter().collect();
            assert_eq!(unique.len(), list.len(), "{kind:?}");
        }
    }

    #[test]
    fn every_section_is_titled_and_in_some_registry() {
        for id in SectionId::ALL {
            assert!(!id.title().is_empty(), "{id:?}");
            assert!(
                ProtocolKind::ALL
                    .into_iter()
                    .any(|kind| sections(kind).contains(&id)),
                "{id:?}"
            );
        }
    }

    #[test]
    fn the_initial_set_is_general_alone_or_everything() {
        assert_eq!(
            SectionId::initially_open(true),
            HashSet::from([SectionId::General])
        );
        assert_eq!(SectionId::initially_open(false).len(), SectionId::ALL.len());
    }
}
