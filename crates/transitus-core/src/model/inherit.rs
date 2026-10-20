//! Field-level inheritance: the values that say "explicitly nothing" or "this value" inside an
//! inheritable unit, and the [`inheritable!`] macro that turns one field list into a sparse
//! overlay (`XOverrides`), its resolved values (`XSettings`) and where each value came from
//! (`XSources`).
//!
//! A unit left unset in an overlay inherits from the next layer (session, then protocol profile,
//! then the built-in baseline); [`Source`] names the layer that supplied a resolved value. A unit
//! whose value can itself be "nothing" uses an inner enum with a keyword (`"off"`, `"none"`,
//! `"direct"`, ...) instead of `Option<Option<T>>`, because TOML has no null.

use std::{fmt, marker::PhantomData};

use serde::de::{IntoDeserializer, MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::model::{
    CredentialRef, InlineAlgorithms, SessionLogging, SmartCardKeyChoice, SshConfigProfileId,
    TabTitle, TabTitleMode,
};

/// The layer that supplied a resolved value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The session itself.
    Session,
    /// The protocol profile the session names.
    Profile,
    /// The protocol's default profile.
    DefaultProfile,
    /// A setting kept from before protocol profiles existed.
    Legacy,
    /// An admin policy default.
    Policy,
    /// The built-in baseline.
    BuiltIn,
}

/// How an overlay field says "not set here, ask the next layer": `None` for an `Option` unit,
/// the `Inherit` value for a sentinel unit ([`SessionLogging`], [`TabTitle`]).
pub trait InheritUnit {
    /// Whether the next layer decides this unit.
    fn is_unset(&self) -> bool;

    /// Whether serialisation leaves the key out.
    fn skip_on_write(&self) -> bool {
        self.is_unset()
    }
}

impl<T> InheritUnit for Option<T> {
    fn is_unset(&self) -> bool {
        self.is_none()
    }
}

impl InheritUnit for SessionLogging {
    fn is_unset(&self) -> bool {
        *self == Self::Inherit
    }

    // Sessions have always written `logging = "inherit"`; keeping it keeps re-saves byte-identical.
    fn skip_on_write(&self) -> bool {
        false
    }
}

impl InheritUnit for TabTitle {
    fn is_unset(&self) -> bool {
        self.mode == TabTitleMode::Inherit
    }

    // An inheriting title keeps its template (`mode = "inherit"` beside it), as sessions store it.
    fn skip_on_write(&self) -> bool {
        self.is_default()
    }
}

/// Emits the three structs of one overlay group from a single field list:
///
/// - `$overrides`: the sparse overlay sessions and protocol profiles store. Every field defaults
///   to unset and an unset field is not written.
/// - `$settings`: the resolved plain values.
/// - `$sources`: the [`Source`] of each resolved value.
///
/// Each field names its shape:
///
/// - `plain T`: stored as `Option<T>`, resolved to `T`.
/// - `optional T`: stored as `Option<T>`, resolved to `Option<T>` (a baseline may hold nothing,
///   such as "no algorithm choice, the engine picks").
/// - `sentinel T`: stored as `T` itself, whose [`InheritUnit::is_unset`] value means unset;
///   resolved to `T`.
///
/// Field attributes (docs, `#[serde(rename = "...")]` for a wire key that differs from the field
/// name) apply to all three structs.
macro_rules! inheritable {
    (
        $(#[$meta:meta])*
        pub struct $overrides:ident, $settings:ident, $sources:ident {
            $(
                $(#[$field_meta:meta])*
                $field:ident : $shape:ident $ty:ty
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
        #[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
        pub struct $overrides {
            $(
                $(#[$field_meta])*
                #[serde(default, skip_serializing_if = "crate::model::InheritUnit::skip_on_write")]
                pub $field: $crate::model::inheritable!(@stored $shape $ty),
            )*
        }

        #[doc = concat!("The resolved values of [`", stringify!($overrides), "`].")]
        #[derive(Clone, Debug, PartialEq, ::serde::Serialize, ::serde::Deserialize)]
        #[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
        pub struct $settings {
            $(
                $(#[$field_meta])*
                pub $field: $crate::model::inheritable!(@resolved $shape $ty),
            )*
        }

        #[doc = concat!("The layer each value of [`", stringify!($settings), "`] came from.")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize)]
        #[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
        pub struct $sources {
            $(
                $(#[$field_meta])*
                pub $field: $crate::model::Source,
            )*
        }

        impl $overrides {
            /// Resolves `layers` (highest priority first) over `baseline`: per unit, the first
            /// layer that sets it wins; a unit no layer sets takes the baseline value with
            /// [`Source::BuiltIn`](crate::model::Source::BuiltIn).
            pub fn fold(
                layers: &[($crate::model::Source, &Self)],
                baseline: &$settings,
            ) -> ($settings, $sources) {
                $(
                    let $field = layers
                        .iter()
                        .find_map(|(source, layer)| {
                            $crate::model::inheritable!(@pick $shape layer.$field)
                                .map(|value| (value, *source))
                        })
                        .unwrap_or_else(|| {
                            (baseline.$field.clone(), $crate::model::Source::BuiltIn)
                        });
                )*
                (
                    $settings { $($field: $field.0,)* },
                    $sources { $($field: $field.1,)* },
                )
            }

            /// An overlay that sets every unit to `settings` (an `optional` unit that resolved to
            /// nothing stays unset), so folding it alone gives `settings` back.
            pub fn complete(settings: &$settings) -> Self {
                Self {
                    $($field: $crate::model::inheritable!(@complete $shape settings.$field),)*
                }
            }
        }
    };

    (@stored plain $ty:ty) => { Option<$ty> };
    (@stored optional $ty:ty) => { Option<$ty> };
    (@stored sentinel $ty:ty) => { $ty };

    (@resolved plain $ty:ty) => { $ty };
    (@resolved optional $ty:ty) => { Option<$ty> };
    (@resolved sentinel $ty:ty) => { $ty };

    (@pick plain $unit:expr) => { $unit.clone() };
    (@pick optional $unit:expr) => { $unit.clone().map(Some) };
    (@pick sentinel $unit:expr) => {
        (!$crate::model::InheritUnit::is_unset(&$unit)).then(|| $unit.clone())
    };

    (@complete plain $value:expr) => { Some($value.clone()) };
    (@complete optional $value:expr) => { $value.clone() };
    (@complete sentinel $value:expr) => { $value.clone() };
}
pub(crate) use inheritable;

/// How a unit value appears on the wire: its keyword string, a scalar (string or integer) or a
/// table.
pub(crate) enum Wire<S, T> {
    Keyword,
    Scalar(S),
    Table(T),
}

impl<'de, S: Deserialize<'de>, T: Deserialize<'de>> Wire<S, T> {
    /// Reads a keyword (when the type has one), a scalar as `S` or a table as `T`.
    pub(crate) fn read<D: Deserializer<'de>>(
        deserializer: D,
        keyword: Option<&'static str>,
        expecting: &'static str,
    ) -> Result<Self, D::Error> {
        deserializer.deserialize_any(WireVisitor {
            keyword,
            expecting,
            marker: PhantomData,
        })
    }
}

struct WireVisitor<S, T> {
    keyword: Option<&'static str>,
    expecting: &'static str,
    marker: PhantomData<(S, T)>,
}

impl<'de, S: Deserialize<'de>, T: Deserialize<'de>> Visitor<'de> for WireVisitor<S, T> {
    type Value = Wire<S, T>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(self.expecting)
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        if self.keyword == Some(value) {
            return Ok(Wire::Keyword);
        }
        S::deserialize(value.into_deserializer()).map(Wire::Scalar)
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        S::deserialize(value.into_deserializer()).map(Wire::Scalar)
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        S::deserialize(value.into_deserializer()).map(Wire::Scalar)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(Wire::Table)
    }
}

/// The schema of a unit value: the keyword string or one of `values`.
#[cfg(feature = "jsonschema")]
pub(crate) fn wire_schema(
    keyword: Option<&str>,
    values: impl IntoIterator<Item = schemars::Schema>,
) -> schemars::Schema {
    let keyword =
        keyword.map(|keyword| schemars::json_schema!({ "type": "string", "const": keyword }));
    let members: Vec<schemars::Schema> = keyword.into_iter().chain(values).collect();
    schemars::json_schema!({ "anyOf": members })
}

/// Implements `JsonSchema` for a non-generic unit value type from its keyword and value types.
macro_rules! wire_json_schema {
    ($name:ident, $keyword:expr, $($value:ty),+) => {
        #[cfg(feature = "jsonschema")]
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }

            fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                $crate::model::inherit::wire_schema(
                    $keyword,
                    [$(generator.subschema_for::<$value>()),+],
                )
            }
        }
    };
}
pub(crate) use wire_json_schema;

/// A profile unit (colour, highlight, keepalive): no profile, or the profile with this id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProfileChoice<Id> {
    /// No profile: the app theme, no highlighting, no keepalive.
    Off,
    Use(Id),
}

impl<Id: Copy> ProfileChoice<Id> {
    /// The profile chosen; `None` for no profile.
    pub fn id(self) -> Option<Id> {
        match self {
            Self::Off => None,
            Self::Use(id) => Some(id),
        }
    }
}

// Wire: "off" or the id string; a v1 session stores a bare id here, which reads as `Use`. A
// session file written before protocol profiles must stay readable by the previous build.
impl<Id: Serialize> Serialize for ProfileChoice<Id> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Off => serializer.serialize_str("off"),
            Self::Use(id) => id.serialize(serializer),
        }
    }
}

impl<'de, Id: Deserialize<'de>> Deserialize<'de> for ProfileChoice<Id> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<Id, Id>::read(deserializer, Some("off"), "\"off\" or a profile id")? {
                Wire::Keyword => Self::Off,
                Wire::Scalar(id) | Wire::Table(id) => Self::Use(id),
            },
        )
    }
}

#[cfg(feature = "jsonschema")]
impl<Id: schemars::JsonSchema> schemars::JsonSchema for ProfileChoice<Id> {
    // `ColorProfileId` -> `ColorProfileChoice`: one readable name per instantiation.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("{}Choice", Id::schema_name().trim_end_matches("Id")).into()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        format!("transitus_core::model::ProfileChoice<{}>", Id::schema_id()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        wire_schema(Some("off"), [generator.subschema_for::<Id>()])
    }
}

/// The RDP desktop scale: the OS scale of the window, or a fixed percentage (100-500).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RdpScale {
    FollowOs,
    Percent(u32),
}

// Wire: "follow_os" or the integer; v1 stores the integer as `display.scale_percent`. A session
// file written before protocol profiles must stay readable by the previous build.
impl Serialize for RdpScale {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::FollowOs => serializer.serialize_str("follow_os"),
            Self::Percent(percent) => serializer.serialize_u32(*percent),
        }
    }
}

impl<'de> Deserialize<'de> for RdpScale {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<u32, u32>::read(
                deserializer,
                Some("follow_os"),
                "\"follow_os\" or a percentage",
            )? {
                Wire::Keyword => Self::FollowOs,
                Wire::Scalar(percent) | Wire::Table(percent) => Self::Percent(percent),
            },
        )
    }
}

wire_json_schema!(RdpScale, Some("follow_os"), u32);

impl RdpScale {
    /// The fixed percentage; `None` follows the OS scale.
    pub fn percent(self) -> Option<u32> {
        match self {
            Self::FollowOs => None,
            Self::Percent(percent) => Some(percent),
        }
    }
}

/// An RDP share (drive, smart card reader): nothing shared, or this share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RdpShare<T> {
    Off,
    On(T),
}

impl<T> RdpShare<T> {
    /// The share; `None` shares nothing.
    pub fn into_option(self) -> Option<T> {
        match self {
            Self::Off => None,
            Self::On(share) => Some(share),
        }
    }
}

impl<T> From<Option<T>> for RdpShare<T> {
    fn from(share: Option<T>) -> Self {
        share.map_or(Self::Off, Self::On)
    }
}

// Wire: "off" or the share's table; v1 stores the table, or no key for "nothing shared". A
// session file written before protocol profiles must stay readable by the previous build.
impl<T: Serialize> Serialize for RdpShare<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Off => serializer.serialize_str("off"),
            Self::On(share) => share.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for RdpShare<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<T, T>::read(deserializer, Some("off"), "\"off\" or a share table")? {
                Wire::Keyword => Self::Off,
                Wire::Scalar(share) | Wire::Table(share) => Self::On(share),
            },
        )
    }
}

#[cfg(feature = "jsonschema")]
impl<T: schemars::JsonSchema> schemars::JsonSchema for RdpShare<T> {
    // `RdpDriveShare` -> `RdpDriveShareChoice`: one readable name per instantiation.
    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("{}Choice", T::schema_name()).into()
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        format!("transitus_core::model::RdpShare<{}>", T::schema_id()).into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        wire_schema(Some("off"), [generator.subschema_for::<T>()])
    }
}

/// The credential unit: explicitly no stored credential (asked for at connect), or this vault
/// entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CredentialChoice {
    None,
    Use(CredentialRef),
}

// Wire: "none" or the vault id; v1 stores a bare id, or no key for "none". A session file written
// before protocol profiles must stay readable by the previous build.
impl Serialize for CredentialChoice {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::None => serializer.serialize_str("none"),
            Self::Use(credential) => credential.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for CredentialChoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<CredentialRef, CredentialRef>::read(
                deserializer,
                Some("none"),
                "\"none\" or a credential id",
            )? {
                Wire::Keyword => Self::None,
                Wire::Scalar(credential) | Wire::Table(credential) => Self::Use(credential),
            },
        )
    }
}

wire_json_schema!(CredentialChoice, Some("none"), CredentialRef);

impl From<CredentialRef> for CredentialChoice {
    fn from(credential: CredentialRef) -> Self {
        Self::Use(credential)
    }
}

impl From<SmartCardKeyChoice> for SmartCardKey {
    fn from(choice: SmartCardKeyChoice) -> Self {
        Self::Key(choice)
    }
}

impl CredentialChoice {
    /// The vault entry chosen; `None` for no stored credential.
    pub fn id(self) -> Option<CredentialRef> {
        match self {
            Self::None => None,
            Self::Use(credential) => Some(credential),
        }
    }
}

impl SmartCardKey {
    /// The key filters chosen; `None` leaves the choice to the signer.
    pub fn choice(&self) -> Option<&SmartCardKeyChoice> {
        match self {
            Self::Auto => None,
            Self::Key(choice) => Some(choice),
        }
    }
}

/// The SSH smart card key unit: the signer chooses, or the key these filters pick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmartCardKey {
    Auto,
    Key(SmartCardKeyChoice),
}

// Wire: "auto" or the filter table; v1 stores the table, or no key for "auto". A session file
// written before protocol profiles must stay readable by the previous build.
impl Serialize for SmartCardKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Key(choice) => choice.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for SmartCardKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<SmartCardKeyChoice, SmartCardKeyChoice>::read(
                deserializer,
                Some("auto"),
                "\"auto\" or a key table",
            )? {
                Wire::Keyword => Self::Auto,
                Wire::Scalar(choice) | Wire::Table(choice) => Self::Key(choice),
            },
        )
    }
}

wire_json_schema!(SmartCardKey, Some("auto"), SmartCardKeyChoice);

/// The SSH algorithm unit: a saved algorithm profile, or algorithm lists of its own. One unit over
/// the two keys a session stores, so the first layer that sets either decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlgorithmChoice {
    Profile(SshConfigProfileId),
    Inline(InlineAlgorithms),
}

impl AlgorithmChoice {
    /// The unit of one layer that stores a profile id and inline lists side by side: the inline
    /// lists win, as they always have.
    pub fn from_parts(
        profile: Option<SshConfigProfileId>,
        inline: Option<InlineAlgorithms>,
    ) -> Option<Self> {
        inline.map(Self::Inline).or(profile.map(Self::Profile))
    }
}

// Wire: the profile id or the inline table; v1 stores them under `algorithm_profile` and
// `options.algorithm_override`. A session file written before protocol profiles must stay
// readable by the previous build.
impl Serialize for AlgorithmChoice {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Profile(id) => id.serialize(serializer),
            Self::Inline(algorithms) => algorithms.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for AlgorithmChoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(
            match Wire::<SshConfigProfileId, InlineAlgorithms>::read(
                deserializer,
                None,
                "a profile id or an algorithm table",
            )? {
                Wire::Keyword => unreachable!("no keyword"),
                Wire::Scalar(id) => Self::Profile(id),
                Wire::Table(algorithms) => Self::Inline(algorithms),
            },
        )
    }
}

wire_json_schema!(AlgorithmChoice, None, SshConfigProfileId, InlineAlgorithms);

/// The session serialisers that keep every file this build writes readable by the build before
/// field-level inheritance ("v1"): a unit v1 requires is written as its built-in baseline while
/// unset, and a value v1 has no form for is written as v1's equivalent. They go when sessions
/// move to schema 2.
pub(crate) mod v1_wire {
    use serde::{Serialize, Serializer};

    use crate::model::{
        CredentialChoice, DataBits, FlowControl, FtpSecurity, FtpSessionConfig, Parity,
        ProfileChoice, ProxyChoice, RDP_PORT, RdpScale, RdpShare, SSH_PORT, SerialLineSettings,
        SmartCardKey, SshAuthMethod, SshConnectionSettings, StopBits, TELNET_PORT, TelnetSettings,
        VNC_PORT,
    };

    /// `unit`, or `baseline` while it is unset.
    fn required<T: Serialize, S: Serializer>(
        unit: &Option<T>,
        baseline: impl FnOnce() -> T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(value) => value.serialize(serializer),
            None => baseline().serialize(serializer),
        }
    }

    pub(crate) fn auth_method<S: Serializer>(
        unit: &Option<SshAuthMethod>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(
            unit,
            || SshConnectionSettings::builtin().auth_method,
            serializer,
        )
    }

    pub(crate) fn terminal_type<S: Serializer>(
        unit: &Option<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || TelnetSettings::builtin().terminal_type, serializer)
    }

    pub(crate) fn baud_rate<S: Serializer>(
        unit: &Option<u32>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || SerialLineSettings::builtin().baud_rate, serializer)
    }

    pub(crate) fn data_bits<S: Serializer>(
        unit: &Option<DataBits>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || SerialLineSettings::builtin().data_bits, serializer)
    }

    pub(crate) fn parity<S: Serializer>(
        unit: &Option<Parity>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || SerialLineSettings::builtin().parity, serializer)
    }

    pub(crate) fn stop_bits<S: Serializer>(
        unit: &Option<StopBits>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || SerialLineSettings::builtin().stop_bits, serializer)
    }

    pub(crate) fn flow_control<S: Serializer>(
        unit: &Option<FlowControl>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(
            unit,
            || SerialLineSettings::builtin().flow_control,
            serializer,
        )
    }

    /// The RDP scale: v1 stores the percentage, or nothing for "follow the OS scale".
    pub(crate) fn rdp_scale<S: Serializer>(
        unit: &Option<RdpScale>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(RdpScale::Percent(percent)) => serializer.serialize_some(percent),
            Some(RdpScale::FollowOs) | None => serializer.serialize_none(),
        }
    }

    /// An RDP share: v1 stores the share's table, or nothing for "nothing shared".
    pub(crate) fn rdp_share<T: Serialize, S: Serializer>(
        unit: &Option<RdpShare<T>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(RdpShare::On(share)) => serializer.serialize_some(share),
            Some(RdpShare::Off) | None => serializer.serialize_none(),
        }
    }

    /// The port of an SSH, SFTP or SCP session, required by v1.
    pub(crate) fn ssh_port<S: Serializer>(
        unit: &Option<u16>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || SSH_PORT, serializer)
    }

    pub(crate) fn telnet_port<S: Serializer>(
        unit: &Option<u16>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || TELNET_PORT, serializer)
    }

    pub(crate) fn rdp_port<S: Serializer>(
        unit: &Option<u16>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || RDP_PORT, serializer)
    }

    pub(crate) fn vnc_port<S: Serializer>(
        unit: &Option<u16>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        required(unit, || VNC_PORT, serializer)
    }

    /// An FTP session as v1 writes it: the required port is the session's own, else the default
    /// port of its resolved security.
    #[derive(Serialize)]
    pub(crate) struct FtpSessionWire {
        host: String,
        port: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        security: Option<FtpSecurity>,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(serialize_with = "credential")]
        credential: Option<CredentialChoice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        passive: Option<bool>,
        #[serde(serialize_with = "proxy")]
        proxy: Option<ProxyChoice>,
        #[serde(skip_serializing_if = "Option::is_none")]
        allow_cleartext_credential: Option<bool>,
    }

    impl From<&FtpSessionConfig> for FtpSessionWire {
        fn from(config: &FtpSessionConfig) -> Self {
            Self {
                host: config.host.clone(),
                port: config.dial_port(),
                security: config.security,
                username: config.username.clone(),
                credential: config.credential,
                passive: config.passive,
                proxy: config.proxy.clone(),
                allow_cleartext_credential: config.allow_cleartext_credential,
            }
        }
    }

    /// The credential: v1 stores the vault id, or nothing for "no stored credential".
    pub(crate) fn credential<S: Serializer>(
        unit: &Option<CredentialChoice>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(CredentialChoice::Use(credential)) => serializer.serialize_some(credential),
            Some(CredentialChoice::None) | None => serializer.serialize_none(),
        }
    }

    /// The connect-through hop: v1 stores the proxy table, or nothing for "direct".
    pub(crate) fn proxy<S: Serializer>(
        unit: &Option<ProxyChoice>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(ProxyChoice::Via(proxy)) => serializer.serialize_some(proxy),
            Some(ProxyChoice::Direct) | None => serializer.serialize_none(),
        }
    }

    /// The SSH smart card key: v1 stores the filter table, or nothing for "the signer chooses".
    pub(crate) fn smartcard_key<S: Serializer>(
        unit: &Option<SmartCardKey>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(SmartCardKey::Key(choice)) => serializer.serialize_some(choice),
            Some(SmartCardKey::Auto) | None => serializer.serialize_none(),
        }
    }

    /// A profile unit: v1 stores the id, or nothing for "the default profile". "No profile" has
    /// no v1 form and is written as nothing.
    pub(crate) fn profile<Id: Serialize, S: Serializer>(
        unit: &Option<ProfileChoice<Id>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match unit {
            Some(ProfileChoice::Use(id)) => serializer.serialize_some(id),
            Some(ProfileChoice::Off) | None => serializer.serialize_none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use serde::de::DeserializeOwned;

    use super::*;
    use crate::model::{ColorProfileId, RdpDriveShare};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(bound(deserialize = "T: Deserialize<'de>"))]
    struct Holder<T> {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<T>,
    }

    /// Round-trips `value` through TOML and JSON and checks both texts.
    fn round_trip<T>(value: T, toml_text: &str, json_text: &str)
    where
        T: Debug + PartialEq + Serialize + DeserializeOwned,
    {
        let holder = Holder { value: Some(value) };
        let toml = toml::to_string(&holder).expect("toml");
        assert_eq!(toml, toml_text);
        assert_eq!(
            toml::from_str::<Holder<T>>(&toml).expect("toml back"),
            holder
        );
        let json = serde_json::to_string(&holder).expect("json");
        assert_eq!(json, json_text);
        assert_eq!(
            serde_json::from_str::<Holder<T>>(&json).expect("json back"),
            holder
        );
    }

    fn id() -> uuid::Uuid {
        uuid::Uuid::parse_str("0b5e1b51-7f0c-4c2a-9a55-3d1f3f2b8c11").expect("uuid")
    }

    const ID: &str = "0b5e1b51-7f0c-4c2a-9a55-3d1f3f2b8c11";

    #[test]
    fn keywords_and_ids_have_their_exact_text() {
        round_trip(
            ProfileChoice::<ColorProfileId>::Off,
            "value = \"off\"\n",
            r#"{"value":"off"}"#,
        );
        round_trip(
            ProfileChoice::Use(ColorProfileId(id())),
            &format!("value = \"{ID}\"\n"),
            &format!(r#"{{"value":"{ID}"}}"#),
        );
        round_trip(
            CredentialChoice::None,
            "value = \"none\"\n",
            r#"{"value":"none"}"#,
        );
        round_trip(
            CredentialChoice::Use(CredentialRef(id())),
            &format!("value = \"{ID}\"\n"),
            &format!(r#"{{"value":"{ID}"}}"#),
        );
        round_trip(
            RdpScale::FollowOs,
            "value = \"follow_os\"\n",
            r#"{"value":"follow_os"}"#,
        );
        round_trip(RdpScale::Percent(150), "value = 150\n", r#"{"value":150}"#);
        round_trip(
            SmartCardKey::Auto,
            "value = \"auto\"\n",
            r#"{"value":"auto"}"#,
        );
        round_trip(
            AlgorithmChoice::Profile(SshConfigProfileId(id())),
            &format!("value = \"{ID}\"\n"),
            &format!(r#"{{"value":"{ID}"}}"#),
        );
    }

    #[test]
    fn table_values_round_trip_as_tables() {
        round_trip(
            RdpShare::<RdpDriveShare>::Off,
            "value = \"off\"\n",
            r#"{"value":"off"}"#,
        );
        round_trip(
            RdpShare::On(RdpDriveShare::new("C:/share")),
            "[value]\npath = \"C:/share\"\n",
            r#"{"value":{"path":"C:/share"}}"#,
        );
        round_trip(
            SmartCardKey::Key(SmartCardKeyChoice {
                key_id: Some("a1".into()),
                ..SmartCardKeyChoice::default()
            }),
            "[value]\nkey_id = \"a1\"\n",
            r#"{"value":{"token_label":null,"key_label":null,"key_id":"a1","fingerprint":null}}"#,
        );
        round_trip(
            AlgorithmChoice::Inline(InlineAlgorithms {
                kex: vec!["curve25519-sha256".into()],
                ..InlineAlgorithms::default()
            }),
            "[value]\nkex = [\"curve25519-sha256\"]\nhost_key_algorithms = []\nciphers = []\nmacs = []\ncompression = false\nallow_legacy = false\n",
            r#"{"value":{"kex":["curve25519-sha256"],"host_key_algorithms":[],"ciphers":[],"macs":[],"compression":false,"allow_legacy":false}}"#,
        );
    }

    #[test]
    fn legacy_forms_read_as_set_values_and_a_missing_key_as_unset() {
        let bare = format!("value = \"{ID}\"\n");
        assert_eq!(
            toml::from_str::<Holder<ProfileChoice<ColorProfileId>>>(&bare)
                .expect("bare id")
                .value,
            Some(ProfileChoice::Use(ColorProfileId(id())))
        );
        assert_eq!(
            toml::from_str::<Holder<CredentialChoice>>(&bare)
                .expect("bare id")
                .value,
            Some(CredentialChoice::Use(CredentialRef(id())))
        );
        let missing = toml::from_str::<Holder<CredentialChoice>>("").expect("missing key");
        assert_eq!(missing.value, None);
        assert_eq!(toml::to_string(&missing).expect("toml"), "");
        assert_eq!(serde_json::to_string(&missing).expect("json"), "{}");
    }

    #[test]
    fn values_outside_the_wire_form_are_refused() {
        for text in ["value = \"Off\"", "value = \"default\"", "value = 3"] {
            assert!(
                toml::from_str::<Holder<ProfileChoice<ColorProfileId>>>(text).is_err(),
                "{text}"
            );
        }
        for text in ["value = \"auto\"", "value = -1", "value = 4294967296"] {
            assert!(toml::from_str::<Holder<RdpScale>>(text).is_err(), "{text}");
        }
        assert!(toml::from_str::<Holder<RdpShare<RdpDriveShare>>>("value = \"on\"").is_err());
        assert!(toml::from_str::<Holder<AlgorithmChoice>>("value = \"modern\"").is_err());
    }

    #[test]
    fn inline_algorithms_win_over_a_profile_within_one_layer() {
        let profile = SshConfigProfileId(id());
        let inline = InlineAlgorithms::default();
        assert_eq!(
            AlgorithmChoice::from_parts(Some(profile), Some(inline.clone())),
            Some(AlgorithmChoice::Inline(inline))
        );
        assert_eq!(
            AlgorithmChoice::from_parts(Some(profile), None),
            Some(AlgorithmChoice::Profile(profile))
        );
        assert_eq!(AlgorithmChoice::from_parts(None, None), None);
    }

    #[test]
    fn sentinel_units_are_unset_only_when_inheriting() {
        assert!(SessionLogging::Inherit.is_unset());
        assert!(!SessionLogging::Off.is_unset() && !SessionLogging::On.is_unset());
        assert!(!SessionLogging::Inherit.skip_on_write());

        let kept = TabTitle {
            mode: TabTitleMode::Inherit,
            template: "{host}".into(),
        };
        assert!(kept.is_unset() && !kept.skip_on_write());
        assert!(TabTitle::default().skip_on_write());
        assert!(!TabTitle::app_default().is_unset());
    }
}
