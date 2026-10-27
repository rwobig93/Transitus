//! [`ProfileKind`] for the nine protocol profile structs.
//!
//! A session names a profile through `Session::protocol_profile`; the kind is implied by the
//! session's protocol, so a session of another protocol never counts as a user.

use super::defaults::ProtocolDefaultsStore;
use crate::model::{
    FtpProtocolProfile, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfileId,
    RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, Session, SftpProtocolProfile,
    SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use crate::profiles::kind::ProfileKind;
use crate::profiles::usage::SessionUsage;
use crate::settings::ProvidedProfiles;

/// A profile kind that serves one protocol; its default pointer is that protocol's field of
/// [`ProtocolDefaults`](super::ProtocolDefaults).
pub trait ProtocolKind: ProfileKind<Id = ProtocolProfileId> {
    const PROTOCOL: ProfileProtocol;
}

macro_rules! protocol_kind {
    ($($ty:ident, $protocol:ident;)*) => {
        $(
            impl ProtocolKind for $ty {
                const PROTOCOL: ProfileProtocol = ProfileProtocol::$protocol;
            }

            impl ProfileKind for $ty {
                type Defaults = ProtocolDefaultsStore;
                type Usage = SessionUsage<Self>;

                const DUPLICABLE: bool = true;

                fn name(&self) -> &str {
                    &self.name
                }

                fn set_name(&mut self, name: String) {
                    self.name = name;
                }

                fn blank(name: String) -> Self {
                    Self::empty(name)
                }

                fn duplicate(&self, name: String) -> Self {
                    self.copy_named(name)
                }

                fn builtins() -> Vec<Self> {
                    vec![Self::builtin_profile()]
                }

                fn builtin(id: Self::Id) -> Option<Self> {
                    Self::is_builtin(id).then(Self::builtin_profile)
                }

                fn is_builtin(id: Self::Id) -> bool {
                    id == ProfileProtocol::$protocol.builtin_id()
                }

                fn provided(provided: &ProvidedProfiles) -> Vec<Self> {
                    provided.of::<Self>()
                }

                fn referenced_by(session: &Session) -> Option<Self::Id> {
                    if ProfileProtocol::of(&session.protocol) == ProfileProtocol::$protocol {
                        session.protocol_profile
                    } else {
                        None
                    }
                }

                fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
                    if ProfileProtocol::of(&session.protocol) != ProfileProtocol::$protocol {
                        return false;
                    }
                    let changed = session.protocol_profile != to;
                    session.protocol_profile = to;
                    changed
                }
            }
        )*
    };
}

protocol_kind! {
    SshProtocolProfile, Ssh;
    SftpProtocolProfile, Sftp;
    ScpProtocolProfile, Scp;
    TelnetProtocolProfile, Telnet;
    SerialProtocolProfile, Serial;
    RdpProtocolProfile, Rdp;
    VncProtocolProfile, Vnc;
    FtpProtocolProfile, Ftp;
    LocalShellProtocolProfile, LocalShell;
}
