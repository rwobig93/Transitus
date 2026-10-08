//! The session fields an admin policy locks: one rule for the session editor, the automation
//! API and the connect path, so they cannot drift apart.

use super::LockedFields;
use crate::model::{ProtocolConfig, RdpChannelSettings, Session};

/// A per-session field the admin policy can lock. A locked field keeps its stored value (its
/// default for a new session); adding a variant makes every `match` on it fail to compile until
/// each consumer handles it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockedSessionField {
    /// The session's own jump host or proxy.
    Proxy,
    RdpClipboard,
    RdpDrive,
    RdpSmartCard,
    RdpSmartCardSignIn,
}

impl LockedSessionField {
    const ALL: [Self; 5] = [
        Self::Proxy,
        Self::RdpClipboard,
        Self::RdpDrive,
        Self::RdpSmartCard,
        Self::RdpSmartCardSignIn,
    ];

    fn is_locked(self, locked: &LockedFields) -> bool {
        match self {
            Self::Proxy => locked.proxy,
            Self::RdpClipboard => locked.rdp_clipboard,
            Self::RdpDrive => locked.rdp_drive_redirection,
            Self::RdpSmartCard => locked.rdp_smartcard_redirection,
            Self::RdpSmartCardSignIn => locked.rdp_smartcard_nla_fallback,
        }
    }
}

/// The session fields `locked` locks.
pub fn locked_fields(locked: &LockedFields) -> Vec<LockedSessionField> {
    LockedSessionField::ALL
        .into_iter()
        .filter(|field| field.is_locked(locked))
        .collect()
}

/// The locked fields that `next` changes against `previous` (`None` when creating, where a
/// locked field must keep its default), in a fixed order.
pub fn changed_locked_fields(
    locked: &LockedFields,
    previous: Option<&Session>,
    next: &Session,
) -> Vec<LockedSessionField> {
    let edit = Edit::of(previous, next);
    LockedSessionField::ALL
        .into_iter()
        .filter(|field| field.is_locked(locked) && edit.changes(*field))
        .collect()
}

/// A session before and after an edit.
struct Edit<'a> {
    before: Option<&'a ProtocolConfig>,
    after: &'a ProtocolConfig,
    old: RdpChannelSettings,
    new: RdpChannelSettings,
}

impl<'a> Edit<'a> {
    fn of(previous: Option<&'a Session>, next: &'a Session) -> Self {
        let before = previous.map(|session| &session.protocol);
        Self {
            before,
            after: &next.protocol,
            old: channels(before),
            new: channels(Some(&next.protocol)),
        }
    }

    fn changes(&self, field: LockedSessionField) -> bool {
        match field {
            LockedSessionField::Proxy => {
                self.before.and_then(ProtocolConfig::proxy) != self.after.proxy()
            }
            LockedSessionField::RdpClipboard => self.old.clipboard != self.new.clipboard,
            LockedSessionField::RdpDrive => self.old.drive != self.new.drive,
            LockedSessionField::RdpSmartCard => reader(&self.old) != reader(&self.new),
            LockedSessionField::RdpSmartCardSignIn => sign_in(&self.old) != sign_in(&self.new),
        }
    }
}

fn channels(protocol: Option<&ProtocolConfig>) -> RdpChannelSettings {
    match protocol {
        Some(ProtocolConfig::Rdp(rdp)) => rdp.channels.clone(),
        _ => RdpChannelSettings::default(),
    }
}

fn reader(channels: &RdpChannelSettings) -> Option<String> {
    channels.smartcard.as_ref().map(|card| card.reader.clone())
}

fn sign_in(channels: &RdpChannelSettings) -> bool {
    channels
        .smartcard
        .as_ref()
        .is_some_and(|card| card.sign_in_without_nla)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ClipboardSharing, FolderId, ProxyRef, RdpDisplaySettings, RdpDriveShare, RdpSecurity,
        RdpSessionConfig, RdpSmartCardShare, SessionId, TerminalSettings,
    };

    fn rdp(channels: RdpChannelSettings, proxy: Option<ProxyRef>) -> Session {
        Session {
            id: SessionId::random(),
            name: "desk".into(),
            folder: FolderId::random(),
            tags: Vec::new(),
            protocol: ProtocolConfig::Rdp(RdpSessionConfig {
                host: "desk.example".into(),
                port: 3389,
                display: RdpDisplaySettings::default(),
                credential: None,
                proxy,
                security: RdpSecurity::Nla,
                reconnect_attempts: 5,
                channels,
            }),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn all_locked() -> LockedFields {
        LockedFields {
            proxy: true,
            rdp_clipboard: true,
            rdp_drive_redirection: true,
            rdp_smartcard_redirection: true,
            rdp_smartcard_nla_fallback: true,
            ..LockedFields::default()
        }
    }

    fn card(sign_in_without_nla: bool) -> Option<RdpSmartCardShare> {
        Some(RdpSmartCardShare {
            reader: "Reader 0".into(),
            sign_in_without_nla,
        })
    }

    fn channels_with(edit: impl FnOnce(&mut RdpChannelSettings)) -> RdpChannelSettings {
        let mut channels = RdpChannelSettings::default();
        edit(&mut channels);
        channels
    }

    #[test]
    fn each_policy_lock_names_its_field() {
        assert!(locked_fields(&LockedFields::default()).is_empty());
        let single = [
            (
                LockedFields {
                    proxy: true,
                    ..LockedFields::default()
                },
                LockedSessionField::Proxy,
            ),
            (
                LockedFields {
                    rdp_clipboard: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpClipboard,
            ),
            (
                LockedFields {
                    rdp_drive_redirection: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpDrive,
            ),
            (
                LockedFields {
                    rdp_smartcard_redirection: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpSmartCard,
            ),
            (
                LockedFields {
                    rdp_smartcard_nla_fallback: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpSmartCardSignIn,
            ),
        ];
        for (locked, field) in single {
            assert_eq!(locked_fields(&locked), [field]);
        }
        assert_eq!(locked_fields(&all_locked()), LockedSessionField::ALL);
    }

    #[test]
    fn every_locked_field_alone_reports_only_its_change() {
        let stored = rdp(RdpChannelSettings::default(), None);
        let edits = [
            (
                LockedSessionField::Proxy,
                rdp(
                    RdpChannelSettings::default(),
                    Some(ProxyRef::Session(SessionId::random())),
                ),
            ),
            (
                LockedSessionField::RdpClipboard,
                rdp(
                    channels_with(|c| c.clipboard = ClipboardSharing::Both),
                    None,
                ),
            ),
            (
                LockedSessionField::RdpDrive,
                rdp(
                    channels_with(|c| c.drive = Some(RdpDriveShare::new("/share"))),
                    None,
                ),
            ),
            (
                LockedSessionField::RdpSmartCard,
                rdp(channels_with(|c| c.smartcard = card(false)), None),
            ),
        ];
        for (field, next) in &edits {
            assert_eq!(
                changed_locked_fields(&all_locked(), Some(&stored), next),
                [*field]
            );
        }

        let with_card = rdp(channels_with(|c| c.smartcard = card(false)), None);
        let signing_in = rdp(channels_with(|c| c.smartcard = card(true)), None);
        assert_eq!(
            changed_locked_fields(&all_locked(), Some(&with_card), &signing_in),
            [LockedSessionField::RdpSmartCardSignIn]
        );
    }

    #[test]
    fn an_unlocked_field_may_change() {
        let stored = rdp(RdpChannelSettings::default(), None);
        let next = rdp(
            channels_with(|c| c.clipboard = ClipboardSharing::Both),
            Some(ProxyRef::Session(SessionId::random())),
        );
        let only_drive = LockedFields {
            rdp_drive_redirection: true,
            ..LockedFields::default()
        };

        assert!(changed_locked_fields(&only_drive, Some(&stored), &next).is_empty());
        assert!(changed_locked_fields(&LockedFields::default(), Some(&stored), &next).is_empty());
    }

    #[test]
    fn creating_a_session_must_keep_the_defaults_of_locked_fields() {
        let defaults = rdp(RdpChannelSettings::default(), None);
        let set = rdp(
            channels_with(|c| c.clipboard = ClipboardSharing::Both),
            Some(ProxyRef::Session(SessionId::random())),
        );

        assert!(changed_locked_fields(&all_locked(), None, &defaults).is_empty());
        assert_eq!(
            changed_locked_fields(&all_locked(), None, &set),
            [LockedSessionField::Proxy, LockedSessionField::RdpClipboard]
        );
    }

    #[test]
    fn a_locked_field_left_as_stored_does_not_block_other_edits() {
        let stored = rdp(
            channels_with(|c| c.clipboard = ClipboardSharing::Both),
            Some(ProxyRef::Session(SessionId::random())),
        );
        let mut renamed = stored.clone();
        renamed.name = "renamed".into();

        assert!(changed_locked_fields(&all_locked(), Some(&stored), &renamed).is_empty());
    }
}
