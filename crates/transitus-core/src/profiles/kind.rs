//! What a profile editor or the API needs to know about a profile type ([`ProfileKind`]).
//!
//! Every profile type is one `TypedStore` of 2-2 (the terminal and algorithm profiles under
//! `profiles/<kind>`, button bars under `button-bars`).

use std::fmt::Debug;

use super::builtin;
use super::defaults::{BarDefaults, DefaultFor, FileDefaults, ProfileDefaults};
use super::usage::{BarUsage, ProtocolReferences, ReferencedUsage, Usage};
use crate::model::{
    AlgorithmChoice, ButtonBar, ButtonBarId, ColorProfile, ColorProfileId, HighlightProfile,
    HighlightProfileId, KeepaliveProfile, KeepaliveProfileId, ProfileChoice, ProtocolProfile, Rgb,
    Session, SshConfigProfile, SshConfigProfileId,
};
use crate::storage::StoredEntity;

/// A profile type that can be listed, created, renamed, deleted and made the default.
pub trait ProfileKind: StoredEntity<Id: Debug + Send + Sync> + 'static {
    /// Where the default of this kind is kept.
    type Defaults: DefaultFor<Self>;

    /// Who uses profiles of this kind, which the delete guard follows.
    type Usage: Usage<Self>;

    /// Whether an editor offers "Duplicate" (the kind then implements [`Self::duplicate`]).
    const DUPLICABLE: bool = false;

    /// The name shown in lists.
    fn name(&self) -> &str;

    fn set_name(&mut self, name: String);

    /// A new profile with a fresh id, `name`, and starting values that work as they are.
    fn blank(name: String) -> Self;

    /// The profile of this kind that `session` uses, when it can use one. A kind no session
    /// field points at keeps this default.
    fn referenced_by(session: &Session) -> Option<Self::Id> {
        let _ = session;
        None
    }

    /// Points `session` at `to` (`None` is "use default") instead of the profile it uses now;
    /// returns whether anything changed.
    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let _ = (session, to);
        false
    }

    /// A copy of this profile named `name` with fresh ids; only asked of a [`Self::DUPLICABLE`]
    /// kind.
    fn duplicate(&self, name: String) -> Self {
        Self::blank(name)
    }

    /// The profiles that ship with the app, read-only and listed next to the stored ones. A
    /// kind without any keeps this answer.
    fn builtins() -> Vec<Self> {
        Vec::new()
    }

    /// The built-in profile `id`, if it is one.
    fn builtin(id: Self::Id) -> Option<Self> {
        let _ = id;
        None
    }

    /// Whether `id` is a built-in profile.
    fn is_builtin(id: Self::Id) -> bool {
        Self::builtin(id).is_some()
    }

    /// The default of this kind in `defaults.toml`. A kind whose [`Self::Defaults`] is not
    /// [`FileDefaults`] keeps this answer.
    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        let _ = defaults;
        None
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        let _ = (defaults, id);
    }
}

impl ProfileKind for ColorProfile {
    type Defaults = FileDefaults;
    type Usage = ReferencedUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        // Starts from the terminal's own default look (xterm colors, light grey on black).
        const ANSI: [(u8, u8, u8); 16] = [
            (0x00, 0x00, 0x00),
            (0xcd, 0x00, 0x00),
            (0x00, 0xcd, 0x00),
            (0xcd, 0xcd, 0x00),
            (0x00, 0x00, 0xee),
            (0xcd, 0x00, 0xcd),
            (0x00, 0xcd, 0xcd),
            (0xe5, 0xe5, 0xe5),
            (0x7f, 0x7f, 0x7f),
            (0xff, 0x00, 0x00),
            (0x00, 0xff, 0x00),
            (0xff, 0xff, 0x00),
            (0x5c, 0x5c, 0xff),
            (0xff, 0x00, 0xff),
            (0x00, 0xff, 0xff),
            (0xff, 0xff, 0xff),
        ];
        let palette = ANSI.map(|(r, g, b)| Rgb { r, g, b });
        Self {
            id: ColorProfileId::random(),
            name,
            palette,
            background: palette[0],
            foreground: palette[7],
            cursor: palette[7],
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session.terminal.color_profile.and_then(ProfileChoice::id)
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let to = to.map(ProfileChoice::Use);
        let changed = session.terminal.color_profile != to;
        session.terminal.color_profile = to;
        changed
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.color
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.color = id;
    }
}

impl ProfileKind for HighlightProfile {
    type Defaults = FileDefaults;
    type Usage = ReferencedUsage<Self>;

    const DUPLICABLE: bool = true;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        Self {
            id: HighlightProfileId::random(),
            name,
            rules: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn duplicate(&self, name: String) -> Self {
        Self {
            id: HighlightProfileId::random(),
            name,
            ..self.clone()
        }
    }

    fn builtins() -> Vec<Self> {
        builtin::all().iter().map(|b| b.profile.clone()).collect()
    }

    fn builtin(id: Self::Id) -> Option<Self> {
        builtin::get(id).map(|b| b.profile.clone())
    }

    fn is_builtin(id: Self::Id) -> bool {
        builtin::is_builtin(id)
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session
            .terminal
            .highlight_profile
            .and_then(ProfileChoice::id)
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let to = to.map(ProfileChoice::Use);
        let changed = session.terminal.highlight_profile != to;
        session.terminal.highlight_profile = to;
        changed
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.highlight
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.highlight = id;
    }
}

impl ProfileKind for KeepaliveProfile {
    type Defaults = FileDefaults;
    type Usage = ReferencedUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        Self {
            id: KeepaliveProfileId::random(),
            name,
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: None,
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session
            .terminal
            .keepalive_profile
            .and_then(ProfileChoice::id)
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        let to = to.map(ProfileChoice::Use);
        let changed = session.terminal.keepalive_profile != to;
        session.terminal.keepalive_profile = to;
        changed
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.keepalive
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.keepalive = id;
    }
}

/// The algorithm lists of the built-in "Modern" SSH profile, in preference order.
pub struct ModernAlgorithms {
    pub kex: &'static [&'static str],
    pub host_key_algorithms: &'static [&'static str],
    pub ciphers: &'static [&'static str],
    pub macs: &'static [&'static str],
}

pub const MODERN: ModernAlgorithms = ModernAlgorithms {
    kex: &[
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group14-sha256",
    ],
    host_key_algorithms: &[
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ],
    ciphers: &[
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
    ],
    macs: &[
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512",
        "hmac-sha2-256",
    ],
};

/// The SSH algorithm profile is the one profile a session references today
/// (`SshSessionConfig::algorithm_profile`), which is what the delete guard follows. A new one
/// starts from the built-in "Modern" lists ([`MODERN`], which a test in `transitus-ssh` pins
/// against its catalog), so it validates as it is.
impl ProfileKind for SshConfigProfile {
    type Defaults = FileDefaults;
    type Usage = ReferencedUsage<Self>;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        fn owned(names: &[&str]) -> Vec<String> {
            names.iter().map(|name| (*name).to_owned()).collect()
        }
        Self {
            id: SshConfigProfileId::random(),
            name,
            kex: owned(MODERN.kex),
            host_key_algorithms: owned(MODERN.host_key_algorithms),
            ciphers: owned(MODERN.ciphers),
            macs: owned(MODERN.macs),
            compression: Self::compression_for(false),
            allow_legacy: false,
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn referenced_by(session: &Session) -> Option<Self::Id> {
        session.protocol.ssh()?.algorithm_profile
    }

    fn reassign(session: &mut Session, to: Option<Self::Id>) -> bool {
        match session.protocol.ssh_mut() {
            Some(config) if config.algorithm_profile != to => {
                config.algorithm_profile = to;
                true
            }
            _ => false,
        }
    }

    fn default_of(defaults: &ProfileDefaults) -> Option<Self::Id> {
        defaults.ssh_config
    }

    fn set_default_of(defaults: &mut ProfileDefaults, id: Option<Self::Id>) {
        defaults.ssh_config = id;
    }
}

/// A button bar. No session field points at one: the sessions that use a bar are the ones with
/// it as their override in the bar assignments (see [`BarUsage`]), and the default bar is kept
/// there too ([`BarDefaults`]).
impl ProfileKind for ButtonBar {
    type Defaults = BarDefaults;
    type Usage = BarUsage;

    const DUPLICABLE: bool = true;

    fn name(&self) -> &str {
        &self.name
    }

    fn set_name(&mut self, name: String) {
        self.name = name;
    }

    fn blank(name: String) -> Self {
        Self {
            id: ButtonBarId::random(),
            name,
            buttons: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }

    fn duplicate(&self, name: String) -> Self {
        Self {
            id: ButtonBarId::random(),
            name,
            ..self.clone()
        }
    }
}

/// A unit of a protocol profile that holds a [`ProfileChoice`] of this kind; unset (`to` of
/// `None`) inherits.
macro_rules! profile_choice_reference {
    ($ty:ty, $group:ident, $group_mut:ident, $unit:ident) => {
        impl ProtocolReferences for $ty {
            fn referenced_in(profile: &dyn ProtocolProfile) -> Option<Self::Id> {
                match profile.$group()?.$unit {
                    Some(ProfileChoice::Use(id)) => Some(id),
                    _ => None,
                }
            }

            fn reassign_in(profile: &mut dyn ProtocolProfile, to: Option<Self::Id>) -> bool {
                let Some(group) = profile.$group_mut() else {
                    return false;
                };
                let next = to.map(ProfileChoice::Use);
                let changed = group.$unit != next;
                group.$unit = next;
                changed
            }
        }
    };
}

profile_choice_reference!(ColorProfile, terminal, terminal_mut, color_profile);
profile_choice_reference!(HighlightProfile, terminal, terminal_mut, highlight_profile);
profile_choice_reference!(KeepaliveProfile, keepalive, keepalive_mut, keepalive);

impl ProtocolReferences for SshConfigProfile {
    fn referenced_in(profile: &dyn ProtocolProfile) -> Option<Self::Id> {
        match profile.ssh()?.algorithms {
            Some(AlgorithmChoice::Profile(id)) => Some(id),
            _ => None,
        }
    }

    fn reassign_in(profile: &mut dyn ProtocolProfile, to: Option<Self::Id>) -> bool {
        let Some(group) = profile.ssh_mut() else {
            return false;
        };
        let next = to.map(AlgorithmChoice::Profile);
        let changed = group.algorithms != next;
        group.algorithms = next;
        changed
    }
}
