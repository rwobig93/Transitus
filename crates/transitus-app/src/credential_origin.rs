//! Whether a login a session inherits from a protocol profile may be used on a connection.
//!
//! A credential or user name set on the session is the user's choice for that server and is
//! used as before. One that comes from a protocol profile (the session's own, one its tags apply
//! or the protocol default) or a vault credential its tags apply was chosen for many servers, so
//! it is only used where the server proves its identity before anything is sent
//! ([`InheritedCredentialPolicy`]): SSH, SFTP, SCP and their
//! jump hosts check the host key in the key exchange, RDP and FTPS check the certificate in the
//! TLS handshake, VNC only when every security type it may negotiate checks the server. Plain FTP
//! and VNC that may negotiate an unauthenticated type withhold it, unless the session or its
//! profile turns on "Allow sending this credential over an unencrypted connection"; that opt-in
//! never relaxes the rule where the server can be checked. The Telnet path reads no credential
//! at all (the login happens in the terminal) and serial lines are local, so neither is a
//! [`Transport`] here.
//!
//! A target records what it does with an inherited login ([`InheritedUse`]): a connection that
//! uses it names it in its trust question ([`InheritedUse::sign_in_note`]), and a withheld or
//! unencrypted one shows one notice per connect ([`LoginNotice`]).

use transitus_core::model::{FtpSecurity, ProfileProtocol, Source};
use transitus_core::profiles::protocol::{Effective, FieldSource};

use crate::strings;

/// The parts of a connection's login that came from a protocol profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InheritedLogin {
    /// The profile they came from (the session's own or the protocol default).
    pub from: FieldSource,
    /// The credential is the profile's.
    pub credential: bool,
    /// The user name is the profile's.
    pub user_name: bool,
    /// Where "Allow sending this credential over an unencrypted connection" was turned on;
    /// `None` while it is off.
    pub cleartext_allowed_by: Option<FieldSource>,
}

impl InheritedLogin {
    /// What of `effective`'s login a profile gave; `None` when the session set its own login or
    /// nothing gave one. `effective` must be resolved from the session as stored (a
    /// materialised session reports every unit as its own).
    pub fn of(effective: &Effective<'_>) -> Option<Self> {
        let login = &effective.login;
        let credential =
            from_profile(login.sources.credential) && login.settings.credential.id().is_some();
        let user_name = has_user_name(effective.protocol)
            && from_profile(login.sources.user_name)
            && login.settings.name().is_some();
        let source = match (credential, user_name) {
            (true, _) => login.sources.credential,
            (false, true) => login.sources.user_name,
            (false, false) => return None,
        };
        Some(Self {
            from: effective.source(source),
            credential,
            user_name,
            cleartext_allowed_by: effective
                .cleartext
                .as_ref()
                .filter(|cleartext| cleartext.settings.allow_cleartext_credential)
                .map(|cleartext| effective.source(cleartext.sources.allow_cleartext_credential)),
        })
    }

    /// The vault entry a protocol profile chose to sign in to the RDP session's RD Gateway;
    /// `None` when the session set its own gateway, or the gateway signs in with the session's
    /// credential or asks. `effective` must be resolved from the session as stored.
    pub fn of_gateway(effective: &Effective<'_>) -> Option<Self> {
        let rdp = effective.rdp.as_ref()?;
        let gateway = rdp.settings.gateway.via()?;
        (from_profile(rdp.sources.gateway) && gateway.credential.id().is_some()).then(|| Self {
            from: effective.source(rdp.sources.gateway),
            credential: true,
            user_name: false,
            cleartext_allowed_by: None,
        })
    }

    /// The line a trust question adds for a connection that signs in with this login.
    pub fn sign_in_note(&self) -> String {
        strings::inherited_sign_in_note(
            self.credential,
            &strings::editor_inherited_source(&self.from),
        )
    }
}

/// Whether a profile, not the session, the policy or the built-in baseline, decided a unit. A
/// profile or a vault credential a session tag applies serves many servers like any profile.
fn from_profile(source: Source) -> bool {
    matches!(
        source,
        Source::Profile | Source::TagProfile | Source::TagCredential | Source::DefaultProfile
    )
}

/// Whether the protocol's sessions store a user name of their own.
fn has_user_name(protocol: ProfileProtocol) -> bool {
    matches!(
        protocol,
        ProfileProtocol::Ssh
            | ProfileProtocol::Sftp
            | ProfileProtocol::Scp
            | ProfileProtocol::Vnc
            | ProfileProtocol::Ftp
    )
}

/// The connection an inherited login would be sent over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// SSH, SFTP, SCP and SSH jump hosts: the host key is checked in the key exchange.
    Ssh,
    /// RDP: the certificate is checked in the TLS handshake, before CredSSP or the logon.
    Rdp,
    Ftp(FtpSecurity),
    /// VNC; `authenticates_server` when every security type the session may negotiate checks
    /// the server's identity before credentials cross.
    Vnc {
        authenticates_server: bool,
    },
}

impl Transport {
    /// Whether the server's identity is checked before anything is sent.
    fn checks_server(self) -> bool {
        match self {
            Self::Ssh | Self::Rdp => true,
            Self::Ftp(security) => security.is_tls(),
            Self::Vnc {
                authenticates_server,
            } => authenticates_server,
        }
    }
}

/// What a connection does with an inherited login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The server is checked first: use it.
    Use,
    /// The server is not checked, and the opt-in from `allowed_by` sends it anyway.
    UseUnencrypted { allowed_by: FieldSource },
    /// The server is not checked: connect as if the session had no such login.
    Withhold,
}

/// The rule of the module docs. Session-set logins never reach it.
pub struct InheritedCredentialPolicy;

impl InheritedCredentialPolicy {
    pub fn verdict(transport: Transport, login: &InheritedLogin) -> Verdict {
        if transport.checks_server() {
            return Verdict::Use;
        }
        match &login.cleartext_allowed_by {
            Some(allowed_by) => Verdict::UseUnencrypted {
                allowed_by: allowed_by.clone(),
            },
            None => Verdict::Withhold,
        }
    }

    /// What a connection over `transport` does with `login`; `None` when nothing is inherited.
    pub fn decide(transport: Transport, login: Option<InheritedLogin>) -> Option<InheritedUse> {
        let login = login?;
        let verdict = Self::verdict(transport, &login);
        Some(InheritedUse { login, verdict })
    }
}

/// An inherited login and what one connection does with it. A target that withholds it holds
/// neither its credential nor its user name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InheritedUse {
    pub login: InheritedLogin,
    pub verdict: Verdict,
}

impl InheritedUse {
    /// Whether the connection goes on as if the session had no such login.
    pub fn withheld(&self) -> bool {
        self.verdict == Verdict::Withhold
    }

    /// The line of the trust question; `None` when the login is withheld.
    pub fn sign_in_note(&self) -> Option<String> {
        (!self.withheld()).then(|| self.login.sign_in_note())
    }

    /// What each connect says about the login: why it was withheld, or that it is sent
    /// unencrypted; `None` when the server is checked first.
    pub fn notice(&self) -> Option<LoginNotice> {
        let from = self.login.from.clone();
        match &self.verdict {
            Verdict::Use => None,
            Verdict::UseUnencrypted { allowed_by } => Some(LoginNotice::Unencrypted {
                from,
                allowed_by: allowed_by.clone(),
            }),
            Verdict::Withhold => Some(LoginNotice::Withheld { from }),
        }
    }

    /// The trust question line of `inherited`, if a login is inherited and used.
    pub fn note_of(inherited: Option<&Self>) -> Option<String> {
        inherited.and_then(Self::sign_in_note)
    }

    /// The notice text of `inherited`, if it has one.
    pub fn notice_of(inherited: Option<&Self>) -> Option<String> {
        inherited.and_then(Self::notice).map(|notice| notice.text())
    }
}

/// What a connect tells the user about an inherited login, once per connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginNotice {
    /// It was not used: the connection does not check the server.
    Withheld { from: FieldSource },
    /// It is sent over a connection that does not check the server, as `allowed_by` opted in.
    Unencrypted {
        from: FieldSource,
        allowed_by: FieldSource,
    },
}

impl LoginNotice {
    pub fn text(&self) -> String {
        match self {
            Self::Withheld { from } => {
                strings::inherited_login_withheld(&strings::editor_inherited_source(from))
            }
            Self::Unencrypted { from, allowed_by } => strings::inherited_login_unencrypted(
                &strings::editor_inherited_source(from),
                &strings::inherited_login_allowed_by(allowed_by),
            ),
        }
    }
}

/// Tests: the text a view shows, to check that a question names an inherited login.
#[cfg(test)]
pub(crate) mod probe {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Element, Rectangle};

    use crate::panels::focus_probe::Probe;

    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    /// Every text `view` shows, in order.
    pub fn texts<M>(view: Element<'_, M>) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(view).operate(&mut texts);
        texts.0
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::ProtocolProfileId;

    use super::*;

    fn profile() -> FieldSource {
        FieldSource::Profile {
            id: ProtocolProfileId::random(),
            name: "Ops".into(),
        }
    }

    fn login(cleartext_allowed_by: Option<FieldSource>) -> InheritedLogin {
        InheritedLogin {
            from: profile(),
            credential: true,
            user_name: false,
            cleartext_allowed_by,
        }
    }

    const CHECKED: [Transport; 5] = [
        Transport::Ssh,
        Transport::Rdp,
        Transport::Ftp(FtpSecurity::ExplicitTls),
        Transport::Ftp(FtpSecurity::ImplicitTls),
        Transport::Vnc {
            authenticates_server: true,
        },
    ];

    const UNCHECKED: [Transport; 2] = [
        Transport::Ftp(FtpSecurity::Plain),
        Transport::Vnc {
            authenticates_server: false,
        },
    ];

    #[test]
    fn a_transport_that_checks_the_server_uses_the_login_whatever_the_opt_in_says() {
        for transport in CHECKED {
            for opt_in in [None, Some(FieldSource::Session)] {
                assert_eq!(
                    InheritedCredentialPolicy::verdict(transport, &login(opt_in)),
                    Verdict::Use,
                    "{transport:?}"
                );
            }
        }
    }

    #[test]
    fn a_transport_that_does_not_check_the_server_withholds_unless_opted_in() {
        for transport in UNCHECKED {
            assert_eq!(
                InheritedCredentialPolicy::verdict(transport, &login(None)),
                Verdict::Withhold,
                "{transport:?}"
            );
            let by = profile();
            assert_eq!(
                InheritedCredentialPolicy::verdict(transport, &login(Some(by.clone()))),
                Verdict::UseUnencrypted { allowed_by: by },
                "{transport:?}"
            );
        }
    }

    #[test]
    fn a_withheld_login_has_no_trust_line_and_a_notice_naming_why() {
        let withheld = InheritedCredentialPolicy::decide(
            Transport::Ftp(FtpSecurity::Plain),
            Some(login(None)),
        )
        .expect("inherited");
        assert!(withheld.withheld());
        assert_eq!(withheld.sign_in_note(), None);
        let notice = withheld.notice().expect("a notice");
        assert!(matches!(notice, LoginNotice::Withheld { .. }));
        let text = notice.text();
        assert!(text.contains("Ops"), "{text}");
        assert!(
            text.contains("Allow sending this credential over an unencrypted connection"),
            "{text}"
        );

        let unencrypted = InheritedCredentialPolicy::decide(
            Transport::Ftp(FtpSecurity::Plain),
            Some(login(Some(FieldSource::Session))),
        )
        .expect("inherited");
        assert!(!unencrypted.withheld());
        assert!(unencrypted.sign_in_note().is_some());
        let text = InheritedUse::notice_of(Some(&unencrypted)).expect("a notice");
        assert!(text.contains("unencrypted"), "{text}");
        assert!(text.contains("this session"), "{text}");

        let checked = InheritedCredentialPolicy::decide(Transport::Ssh, Some(login(None)))
            .expect("inherited");
        assert_eq!(checked.notice(), None);
        assert!(InheritedUse::note_of(Some(&checked)).is_some());
        assert_eq!(
            InheritedCredentialPolicy::decide(Transport::Rdp, None),
            None
        );
    }

    #[test]
    fn the_sign_in_note_names_the_profile_and_what_it_gives() {
        let note = login(None).sign_in_note();
        assert!(note.contains("a stored credential"), "{note}");
        assert!(note.contains("Ops"), "{note}");
        let name_only = InheritedLogin {
            credential: false,
            user_name: true,
            from: FieldSource::DefaultProfile {
                id: ProtocolProfileId::random(),
                name: "Lab".into(),
            },
            cleartext_allowed_by: None,
        };
        let note = name_only.sign_in_note();
        assert!(note.contains("user name"), "{note}");
        assert!(note.contains("Default (Lab)"), "{note}");
    }
}
