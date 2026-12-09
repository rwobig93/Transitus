//! The collapsible sections of the editor's tabs: which exist, what they are called, which a
//! protocol's tabs hold and which section draws each field's row. The open ones are view state
//! of the editor ([`super::chrome`]).

use std::collections::HashSet;

use super::form::FieldId;
use super::protocol_tabs::ProtocolKind;
use super::state::Tab;
use crate::strings;

/// The settings that decide how an editor's sections open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionSettings {
    /// Start with only General open; otherwise every section is open.
    pub collapse: bool,
    /// A search opens the sections that have a hit.
    pub expand_on_search: bool,
}

impl Default for SectionSettings {
    fn default() -> Self {
        Self {
            collapse: true,
            expand_on_search: true,
        }
    }
}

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

    /// The tab the section is on for a session of `kind`.
    pub fn tab(self, kind: ProtocolKind) -> Tab {
        match self {
            Self::General
            | Self::Jump
            | Self::Appearance
            | Self::Terminal
            | Self::Notes
            | Self::Scripts => Tab::General,
            Self::Tags => Tab::Tags,
            _ => Tab::protocol(kind).unwrap_or(Tab::General),
        }
    }

    /// The section that draws the row of `field`, whatever the protocol: a protocol has the
    /// field only when its registry ([`sections`]) lists that section.
    pub const fn of_field(field: FieldId) -> Self {
        match field {
            FieldId::Name
            | FieldId::Description
            | FieldId::Accent
            | FieldId::Folder
            | FieldId::Protocol
            | FieldId::ProtocolProfile
            | FieldId::Host
            | FieldId::Port
            | FieldId::Credential
            | FieldId::CleartextCredential => Self::General,
            FieldId::Jump
            | FieldId::JumpSession
            | FieldId::ProxyHost
            | FieldId::ProxyPort
            | FieldId::ProxyUser
            | FieldId::ProxyCredential
            | FieldId::ProxyVersion => Self::Jump,
            FieldId::TerminalColor
            | FieldId::TerminalHighlight
            | FieldId::TerminalFontFamily
            | FieldId::TerminalFontSize
            | FieldId::TerminalLineHeight
            | FieldId::TerminalLetterSpacing
            | FieldId::TerminalBoldIsBright
            | FieldId::TerminalBoldWeight
            | FieldId::TabTitle
            | FieldId::TabTitleTemplate => Self::Appearance,
            FieldId::TerminalKeepalive
            | FieldId::TerminalKeyMapping
            | FieldId::SessionLogging
            | FieldId::TerminalCursorBlink
            | FieldId::TerminalScrollback
            | FieldId::TerminalTextBlink
            | FieldId::TerminalCopyOnSelect
            | FieldId::TerminalConfirmPaste
            | FieldId::TerminalAlternateScroll
            | FieldId::TerminalWordDelimiters
            | FieldId::TerminalScriptsRead
            | FieldId::TelnetTerminalType => Self::Terminal,
            FieldId::Notes => Self::Notes,
            FieldId::Tags => Self::Tags,
            FieldId::ConnectTimeout | FieldId::ConnectAttempts => Self::Attempts,
            FieldId::SshUsername | FieldId::SshAuthMethod | FieldId::SshSmartCardKey => {
                Self::Authentication
            }
            FieldId::SshProfile | FieldId::SshAlgorithms => Self::Algorithms,
            FieldId::SshDelegation => Self::Kerberos,
            FieldId::SshPortKnock => Self::PortKnocking,
            FieldId::Forwarding
            | FieldId::ForwardBinds
            | FieldId::AgentForwarding
            | FieldId::X11 => Self::Forwarding,
            FieldId::SshTransferMode => Self::FileTransfer,
            FieldId::SerialDevice
            | FieldId::SerialBaudRate
            | FieldId::SerialDataBits
            | FieldId::SerialParity
            | FieldId::SerialStopBits
            | FieldId::SerialFlowControl => Self::Port,
            FieldId::VncSecurity
            | FieldId::VncUsername
            | FieldId::VncPlaintext
            | FieldId::RdpNla => Self::Security,
            FieldId::VncViewOnly | FieldId::VncScale | FieldId::RdpScale | FieldId::RdpMonitors => {
                Self::Display
            }
            FieldId::VncClipboard => Self::Clipboard,
            FieldId::VncActionBar | FieldId::RdpActionBar | FieldId::RdpActionBarPosition => {
                Self::ActionBar
            }
            FieldId::RdpClipboard
            | FieldId::RdpDrive
            | FieldId::RdpDriveReadOnly
            | FieldId::RdpAudioOutput => Self::Redirection,
            FieldId::RdpSmartCard
            | FieldId::RdpSmartCardSignIn
            | FieldId::RdpWebAuthn
            | FieldId::RdpWebAuthnPrompt => Self::SmartCard,
            FieldId::RdpH264 | FieldId::RdpGraphicsPipeline => Self::Performance,
            FieldId::RdpGateway
            | FieldId::RdpGatewayHost
            | FieldId::RdpGatewayPort
            | FieldId::RdpGatewaySignIn
            | FieldId::RdpGatewayUsage
            | FieldId::RdpGatewayTransport
            | FieldId::RdpGatewayVault => Self::Gateway,
            FieldId::FtpSecurity | FieldId::FtpUsername | FieldId::FtpPassive => {
                Self::SecurityTransfer
            }
        }
    }
}

/// The sections of an editor for a session of `kind`, in the order they are shown: the General
/// tab's, then those of the protocol's tab, then Tags. A section none of whose rows apply (the
/// notes of a bulk edit, the scripts while none are offered) is left out of the view.
#[cfg(test)]
pub fn sections(kind: ProtocolKind) -> &'static [SectionId] {
    use SectionId::*;
    match kind {
        ProtocolKind::Ssh => &[
            General,
            Jump,
            Appearance,
            Terminal,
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
            General, Jump, Appearance, Terminal, Notes, Scripts, Attempts, Tags,
        ],
        ProtocolKind::Serial => &[General, Appearance, Terminal, Notes, Scripts, Port, Tags],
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
        ProtocolKind::LocalShell => &[General, Appearance, Terminal, Notes, Scripts, Tags],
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

#[cfg(test)]
mod layout_tests;
