//! Protocol profiles an administrator provides through policy ([`ProvidedProfiles`]).
//!
//! A provided profile is written like a stored profile file plus a `protocol` slug: a
//! `[[protocol_profiles]]` table of a Linux policy file, or the TOML text of one value of the
//! Windows `ProtocolProfiles` subkey. Each one is admitted on its own, so a bad profile is
//! refused with a reason and the others still apply.

use std::sync::{Arc, PoisonError, RwLock};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

use crate::model::{
    FtpProtocolProfile, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfile,
    ProtocolProfileId, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile,
    SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
    adopt_legacy_reconnect_attempts,
};
use crate::profiles::{MAX_NAME_CHARS, NameProblem, ProfileEntry, ProfileLayer, check_name};
use crate::storage::TomlProblem;

/// The provided profiles of this process ([`ProvidedProfiles::install`]).
static INSTALLED: RwLock<Option<Arc<ProvidedProfiles>>> = RwLock::new(None);

/// A protocol profile kind an administrator can provide.
pub trait ProvidedKind: Sized {
    /// The profile of this kind inside `provided`, if it is one.
    fn from_provided(provided: &ProvidedProfile) -> Option<&Self>;
}

macro_rules! provided_profiles {
    ($($variant:ident($ty:ident) = $slug:literal),* $(,)?) => {
        /// One protocol profile an administrator provides, of any kind; serialized like the
        /// policy file table, with the protocol slug in `protocol`.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(tag = "protocol")]
        #[allow(
            clippy::large_enum_variant,
            reason = "a handful loaded once from policy; boxing would only complicate serde and matching"
        )]
        pub enum ProvidedProfile {
            $(#[serde(rename = $slug)] $variant($ty),)*
        }

        impl ProvidedProfile {
            pub fn as_profile(&self) -> &dyn ProtocolProfile {
                match self {
                    $(Self::$variant(profile) => profile,)*
                }
            }

            /// The profile as the resolver reads it.
            pub fn layer(&self) -> ProfileLayer {
                match self {
                    $(Self::$variant(profile) => ProfileLayer::from(profile),)*
                }
            }

            /// `table` read as a profile of `protocol`, with the keys the kind does not know.
            fn of_kind(
                protocol: ProfileProtocol,
                mut table: toml::Table,
            ) -> Result<(Self, Vec<String>), String> {
                if protocol == ProfileProtocol::Rdp {
                    adopt_legacy_reconnect_attempts(&mut table);
                }
                match protocol {
                    $(ProfileProtocol::$variant => {
                        let version = table
                            .entry("schema_version")
                            .or_insert($ty::SCHEMA_VERSION.into());
                        // A version 1 profile reads as it is; only `tags` came with version 2.
                        if !version
                            .as_integer()
                            .is_some_and(|v| (1..=i64::from($ty::SCHEMA_VERSION)).contains(&v))
                        {
                            return Err(format!(
                                "schema_version must be 1 to {}, got {version}",
                                $ty::SCHEMA_VERSION
                            ));
                        }
                        let unknown = unknown_keys(&table, field_names::<$ty>());
                        let profile = toml::Value::Table(table)
                            .try_into::<$ty>()
                            .map_err(|err| TomlProblem::mismatch(&err).to_string())?;
                        Ok((Self::$variant(profile), unknown))
                    })*
                }
            }
        }

        $(
            impl ProvidedKind for $ty {
                fn from_provided(provided: &ProvidedProfile) -> Option<&Self> {
                    match provided {
                        ProvidedProfile::$variant(profile) => Some(profile),
                        _ => None,
                    }
                }
            }
        )*
    };
}

provided_profiles! {
    Ssh(SshProtocolProfile) = "ssh",
    Sftp(SftpProtocolProfile) = "sftp",
    Scp(ScpProtocolProfile) = "scp",
    Telnet(TelnetProtocolProfile) = "telnet",
    Serial(SerialProtocolProfile) = "serial",
    Rdp(RdpProtocolProfile) = "rdp",
    Vnc(VncProtocolProfile) = "vnc",
    Ftp(FtpProtocolProfile) = "ftp",
    LocalShell(LocalShellProtocolProfile) = "local-shell",
}

/// A profile that parsed, and the keys of its table that no unit of its kind knows (reported,
/// not fatal).
pub type ParsedProfile = (ProvidedProfile, Vec<String>);

impl ProvidedProfile {
    /// Reads one policy table: `protocol` (a [`ProfileProtocol::slug`]) and the fields of a stored
    /// profile of that kind; `schema_version` may be left out.
    pub fn from_table(mut table: toml::Table) -> Result<ParsedProfile, String> {
        let slugs = || ProfileProtocol::ALL.map(ProfileProtocol::slug).join(", ");
        let protocol = match table.remove("protocol") {
            Some(toml::Value::String(slug)) => ProfileProtocol::ALL
                .into_iter()
                .find(|protocol| protocol.slug() == slug)
                .ok_or_else(|| {
                    format!("unknown protocol `{slug}` (expected one of {})", slugs())
                })?,
            Some(other) => return Err(format!("protocol must be a string, got {other}")),
            None => return Err(format!("protocol is missing (one of {})", slugs())),
        };
        Self::of_kind(protocol, table)
    }

    /// Reads the text of one registry value: TOML lines, or one inline table `{ ... }` (what a
    /// Group Policy list entry holds).
    pub fn from_text(text: &str) -> Result<ParsedProfile, String> {
        let table = if text.trim_start().starts_with('{') {
            const PREFIX: &str = "profile = ";
            let wrapped = format!("{PREFIX}{text}");
            let mut wrapped: toml::Table = toml::from_str(&wrapped).map_err(|err| {
                TomlProblem::syntax(&err, &wrapped)
                    .without_prefix(PREFIX.len())
                    .to_string()
            })?;
            match wrapped.remove("profile") {
                Some(toml::Value::Table(table)) => table,
                _ => return Err("expected one inline table".to_owned()),
            }
        } else {
            toml::from_str(text).map_err(|err| TomlProblem::syntax(&err, text).to_string())?
        };
        Self::from_table(table)
    }

    pub fn protocol(&self) -> ProfileProtocol {
        self.as_profile().protocol()
    }

    pub fn id(&self) -> ProtocolProfileId {
        self.as_profile().profile_id()
    }

    pub fn name(&self) -> &str {
        self.as_profile().profile_name()
    }
}

/// The keys of `table` that are not among `fields`.
fn unknown_keys(table: &toml::Table, fields: &[&str]) -> Vec<String> {
    table
        .keys()
        .filter(|key| !fields.contains(&key.as_str()))
        .cloned()
        .collect()
}

/// The field names a struct deserializes, as serde's derive lists them.
fn field_names<'de, T: Deserialize<'de>>() -> &'static [&'static str] {
    let mut fields: &'static [&'static str] = &[];
    // The deserializer only records the list it is handed and fails, so nothing is built.
    let _ = T::deserialize(FieldNames(&mut fields));
    fields
}

struct FieldNames<'a>(&'a mut &'static [&'static str]);

impl<'de> de::Deserializer<'de> for FieldNames<'_> {
    type Error = de::value::Error;

    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(de::Error::custom("not a struct"))
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        *self.0 = fields;
        Err(de::Error::custom("fields recorded"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map enum identifier
        ignored_any
    }
}

/// The protocol profiles an administrator provides, in the order they were admitted.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProvidedProfiles(Vec<ProvidedProfile>);

impl ProvidedProfiles {
    /// Makes these the profiles the admin policy of this process provides: every profile store
    /// and resolver opened from now on lists and resolves them (the policy is machine-wide, so
    /// the app and the CLI install it once they have read the effective settings). Stores and
    /// resolvers already open keep what they read.
    pub fn install(self) {
        *INSTALLED.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(self));
    }

    /// The profiles last [`install`](Self::install)ed; none before.
    pub fn installed() -> Arc<Self> {
        INSTALLED
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &ProvidedProfile> {
        self.0.iter()
    }

    /// Whether a provided profile has `id`.
    pub fn contains(&self, id: ProtocolProfileId) -> bool {
        self.0.iter().any(|profile| profile.id() == id)
    }

    /// The provided profiles of kind `P`.
    pub fn of<P: ProvidedKind + Clone>(&self) -> Vec<P> {
        self.0
            .iter()
            .filter_map(P::from_provided)
            .cloned()
            .collect()
    }

    /// Adds `profile`, or says why it is refused: its id is a built-in's or already provided,
    /// its name is empty, too long or taken by another provided profile of its protocol
    /// (ignoring case), it names vault entries, or the profile validator finds a problem.
    pub fn admit(&mut self, profile: ProvidedProfile) -> Result<(), String> {
        let id = profile.id();
        let protocol = profile.protocol();
        if ProfileProtocol::of_builtin(id).is_some() {
            return Err("the id belongs to a built-in profile".to_owned());
        }
        if self.contains(id) {
            return Err("another provided profile already uses this id".to_owned());
        }
        let same_protocol: Vec<ProfileEntry<ProtocolProfileId>> = self
            .0
            .iter()
            .filter(|other| other.protocol() == protocol)
            .map(|other| ProfileEntry {
                id: other.id(),
                name: other.name().to_owned(),
                builtin: false,
                managed: false,
            })
            .collect();
        check_name(profile.name(), id, &same_protocol).map_err(|problem| match problem {
            NameProblem::Empty => "the name is empty".to_owned(),
            NameProblem::TooLong => format!("the name is longer than {MAX_NAME_CHARS} characters"),
            NameProblem::Taken => format!(
                "another provided {} profile already has this name",
                protocol.label()
            ),
        })?;
        if !profile.as_profile().credentials().is_empty() {
            return Err("a provided profile cannot name vault entries".to_owned());
        }
        // The check the protocol profile validator makes before a save.
        let problems = profile.as_profile().problems();
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        self.0.push(profile);
        Ok(())
    }
}

impl IntoIterator for ProvidedProfiles {
    type Item = ProvidedProfile;
    type IntoIter = std::vec::IntoIter<ProvidedProfile>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSH_ID: &str = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01";

    fn table(text: &str) -> toml::Table {
        toml::from_str(text).expect("valid TOML")
    }

    fn parsed(text: &str) -> ProvidedProfile {
        let (profile, unknown) = ProvidedProfile::from_table(table(text)).expect("parses");
        assert!(unknown.is_empty(), "unexpected unknown keys {unknown:?}");
        profile
    }

    #[test]
    fn the_serde_tag_of_every_kind_is_its_protocol_slug() {
        for protocol in ProfileProtocol::ALL {
            let text = format!(
                "protocol = \"{}\"\nid = \"{SSH_ID}\"\nname = \"Managed\"\n",
                protocol.slug()
            );
            let profile = parsed(&text);
            assert_eq!(profile.protocol(), protocol);
            let value = toml::Value::try_from(&profile).expect("serializes");
            assert_eq!(value["protocol"].as_str(), Some(protocol.slug()));
        }
    }

    #[test]
    fn a_provided_rdp_profile_with_the_old_reconnect_attempts_reads_them_as_connect_attempts() {
        let rdp = |rdp: &str| {
            let text = format!(
                "protocol = \"rdp\"\nid = \"{SSH_ID}\"\nname = \"Managed\"\nrdp = {{ {rdp} }}\n"
            );
            let ProvidedProfile::Rdp(profile) = parsed(&text) else {
                panic!("an RDP profile");
            };
            profile
        };

        let old = rdp("reconnect_attempts = 3, security = \"TlsOnly\"");
        assert_eq!(old.connect.attempts, Some(3));
        assert_eq!(old.rdp.security, Some(crate::model::RdpSecurity::TlsOnly));
        assert_eq!(rdp("reconnect_attempts = 0").connect.attempts, Some(1));
        assert_eq!(rdp("reconnect_attempts = 50").connect.attempts, Some(20));
        assert_eq!(rdp("security = \"Nla\"").connect.attempts, None);

        let text = format!(
            "protocol = \"rdp\"\nid = \"{SSH_ID}\"\nname = \"Managed\"\nrdp = {{ reconnect_attempts = 3 }}\nconnect = {{ attempts = 9 }}\n"
        );
        let ProvidedProfile::Rdp(both) = parsed(&text) else {
            panic!("an RDP profile");
        };
        assert_eq!(both.connect.attempts, Some(9));
    }

    #[test]
    fn a_table_without_a_known_protocol_or_an_id_is_refused() {
        for (text, needle) in [
            (
                "id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\"\nname = \"A\"",
                "missing",
            ),
            (
                "protocol = \"gopher\"\nname = \"A\"",
                "unknown protocol `gopher`",
            ),
            ("protocol = 3\nname = \"A\"", "must be a string"),
            ("protocol = \"ssh\"\nname = \"A\"", "id"),
            (
                "protocol = \"ssh\"\nid = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\"\nname = \"A\"\nschema_version = 3",
                "schema_version must be 1 to 2, got 3",
            ),
        ] {
            let err = ProvidedProfile::from_table(table(text)).expect_err(text);
            assert!(err.contains(needle), "{err:?} lacks {needle:?}");
        }
    }

    #[test]
    fn keys_no_unit_knows_are_listed_and_the_profile_still_parses() {
        let (profile, unknown) = ProvidedProfile::from_table(table(&format!(
            "protocol = \"ssh\"\nid = \"{SSH_ID}\"\nname = \"A\"\nendpoint = {{ port = 2222 }}\nendpiont = {{ port = 1 }}\n"
        )))
        .expect("parses");
        assert_eq!(unknown, ["endpiont"]);
        let ProvidedProfile::Ssh(ssh) = profile else {
            panic!("an SSH profile");
        };
        assert_eq!(ssh.endpoint.port, Some(2222));
    }

    #[test]
    fn registry_text_may_be_toml_lines_or_one_inline_table() {
        let lines = ProvidedProfile::from_text(&format!(
            "protocol = \"telnet\"\nid = \"{SSH_ID}\"\nname = \"Lab\"\n[endpoint]\nport = 2323\n"
        ))
        .expect("lines")
        .0;
        let inline = ProvidedProfile::from_text(&format!(
            " {{ protocol = \"telnet\", id = \"{SSH_ID}\", name = \"Lab\", endpoint = {{ port = 2323 }} }}"
        ))
        .expect("inline")
        .0;
        assert_eq!(lines, inline);
        assert!(ProvidedProfile::from_text("{ protocol = ").is_err());
    }

    #[test]
    fn admit_refuses_built_in_and_repeated_ids_names_credentials_and_invalid_units() {
        let mut provided = ProvidedProfiles::default();
        provided
            .admit(parsed(&format!(
                "protocol = \"ssh\"\nid = \"{SSH_ID}\"\nname = \"Jump\"\n"
            )))
            .expect("first is admitted");
        let other = "5d2f0c11-8c0a-4f55-8a43-7d6e3c2b1a00";
        for (text, needle) in [
            (
                format!(
                    "protocol = \"ssh\"\nid = \"{}\"\nname = \"X\"\n",
                    ProfileProtocol::Ssh.builtin_id().0
                ),
                "built-in",
            ),
            (
                format!("protocol = \"rdp\"\nid = \"{SSH_ID}\"\nname = \"Other\"\n"),
                "already uses this id",
            ),
            (
                format!("protocol = \"ssh\"\nid = \"{other}\"\nname = \"  jump \"\n"),
                "already has this name",
            ),
            (
                format!("protocol = \"ssh\"\nid = \"{other}\"\nname = \" \"\n"),
                "name is empty",
            ),
            (
                format!(
                    "protocol = \"ssh\"\nid = \"{other}\"\nname = \"{}\"\n",
                    "n".repeat(MAX_NAME_CHARS + 1)
                ),
                "longer than",
            ),
            (
                format!(
                    "protocol = \"ssh\"\nid = \"{other}\"\nname = \"Zero\"\nendpoint = {{ port = 0 }}\n"
                ),
                "port must not be 0",
            ),
            (
                format!(
                    "protocol = \"ssh\"\nid = \"{other}\"\nname = \"Vault\"\nlogin = {{ credential = \"{other}\" }}\n"
                ),
                "vault entries",
            ),
        ] {
            let err = provided.admit(parsed(&text)).expect_err(&text);
            assert!(err.contains(needle), "{err:?} lacks {needle:?}");
        }
        provided
            .admit(parsed(&format!(
                "protocol = \"telnet\"\nid = \"{other}\"\nname = \"Jump\"\n"
            )))
            .expect("the same name under another protocol is fine");
        assert_eq!(provided.iter().count(), 2);
        assert_eq!(provided.of::<SshProtocolProfile>().len(), 1);
        assert_eq!(provided.of::<TelnetProtocolProfile>()[0].name, "Jump");
        assert!(provided.of::<RdpProtocolProfile>().is_empty());
    }
}
