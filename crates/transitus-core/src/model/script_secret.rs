//! Shared, secret-free types of script secrets: the name a script asks for and the identity of
//! the script asking. The vault stores the secrets; the script host derives identities and
//! checks manifests. Neither type ever holds a secret value.

use std::fmt;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

/// Why a script secret name, value or script identity is refused. The text never repeats the
/// refused input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScriptSecretError {
    #[error("the script secret name is empty")]
    EmptyName,
    #[error("the script secret name is longer than 64 characters")]
    NameTooLong,
    #[error("the script secret name must start with a lowercase letter or a digit")]
    NameStart,
    #[error("the script secret name may contain only a-z, 0-9, `.`, `_` and `-`")]
    NameCharacter,
    #[error("the script secret value is empty")]
    EmptyValue,
    #[error("the script secret value is longer than 4096 bytes")]
    ValueTooLong,
    #[error("the script secret value contains a NUL character")]
    ValueNul,
    #[error("the script identity is empty")]
    EmptyIdentity,
    #[error("the script identity is longer than 1024 characters")]
    IdentityTooLong,
    #[error("the script identity contains a control character")]
    IdentityControl,
    #[error(
        "the script identity is not a library path, `builtin:<path>` or `file:<absolute path>`"
    )]
    IdentityShape,
}

/// The name of a script secret: `[a-z0-9][a-z0-9._-]{0,63}`. Lowercase only, so `NetBox` and
/// `netbox` cannot both exist and a manifest names a secret exactly. Not trimmed.
///
/// `Debug` does not print the name; [`Display`](fmt::Display) and [`Self::as_str`] do.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScriptSecretName(String);

impl ScriptSecretName {
    pub const MAX_CHARS: usize = 64;

    pub fn parse(text: &str) -> Result<Self, ScriptSecretError> {
        let mut chars = text.chars();
        let first = chars.next().ok_or(ScriptSecretError::EmptyName)?;
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(if Self::allowed(first) {
                ScriptSecretError::NameStart
            } else {
                ScriptSecretError::NameCharacter
            });
        }
        if !chars.all(Self::allowed) {
            return Err(ScriptSecretError::NameCharacter);
        }
        // Every allowed character is one byte, so the byte length is the character count.
        if text.len() > Self::MAX_CHARS {
            return Err(ScriptSecretError::NameTooLong);
        }
        Ok(Self(text.to_owned()))
    }

    fn allowed(c: char) -> bool {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScriptSecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ScriptSecretName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScriptSecretName(..)")
    }
}

impl TryFrom<String> for ScriptSecretName {
    type Error = ScriptSecretError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<ScriptSecretName> for String {
    fn from(name: ScriptSecretName) -> Self {
        name.0
    }
}

#[cfg(feature = "jsonschema")]
impl schemars::JsonSchema for ScriptSecretName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ScriptSecretName".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Name of a script secret: lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit.",
            "type": "string",
            "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$"
        })
    }
}

/// The rules for a script secret value: 1 to [`Self::MAX_BYTES`] bytes of UTF-8 without NUL,
/// taken as given (not trimmed). Holds nothing; the value itself stays in a redacting
/// [`Secret`](crate::logging::Secret).
pub struct ScriptSecretValueRule;

impl ScriptSecretValueRule {
    pub const MAX_BYTES: usize = 4096;

    pub fn check(value: &str) -> Result<(), ScriptSecretError> {
        if value.is_empty() {
            Err(ScriptSecretError::EmptyValue)
        } else if value.len() > Self::MAX_BYTES {
            Err(ScriptSecretError::ValueTooLong)
        } else if value.contains('\0') {
            Err(ScriptSecretError::ValueNul)
        } else {
            Ok(())
        }
    }
}

/// Who runs a script, as a script secret's allowed list names it. Derived by the host from
/// the file it runs, never from what the script says, in one of three shapes:
///
/// - `network/netbox_sync.py` - a file in the script library, by its `/`-separated path below
///   the library root;
/// - `builtin:sysadmin/disk.lua` - a built-in script, by its path below the built-in root;
/// - `file:/home/me/x.py` or `file:C:\Users\me\x.py` - any other file, by its canonical
///   absolute path (no Windows `\\?\` prefix).
///
/// At most [`Self::MAX_CHARS`] characters, no control characters. Library and built-in paths
/// use `/` only and have no empty, `.` or `..` parts. Compared exactly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ScriptIdentity(String);

impl ScriptIdentity {
    pub const MAX_CHARS: usize = 1024;
    pub const BUILTIN_PREFIX: &'static str = "builtin:";
    pub const FILE_PREFIX: &'static str = "file:";

    pub fn parse(text: &str) -> Result<Self, ScriptSecretError> {
        if text.is_empty() {
            return Err(ScriptSecretError::EmptyIdentity);
        }
        if text.chars().count() > Self::MAX_CHARS {
            return Err(ScriptSecretError::IdentityTooLong);
        }
        if text.chars().any(char::is_control) {
            return Err(ScriptSecretError::IdentityControl);
        }
        let valid = if let Some(path) = text.strip_prefix(Self::BUILTIN_PREFIX) {
            Self::relative_ok(path)
        } else if let Some(path) = text.strip_prefix(Self::FILE_PREFIX) {
            Self::absolute_ok(path)
        } else {
            Self::relative_ok(text)
        };
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(ScriptSecretError::IdentityShape)
        }
    }

    /// A library script by its path below the library root.
    pub fn library(relative: &Path) -> Result<Self, ScriptSecretError> {
        Self::parse(&Self::join_relative(relative)?)
    }

    /// A built-in script by its path below the built-in root.
    pub fn builtin(relative: &Path) -> Result<Self, ScriptSecretError> {
        Self::parse(&format!(
            "{}{}",
            Self::BUILTIN_PREFIX,
            Self::join_relative(relative)?
        ))
    }

    /// Any other script by its canonical absolute path; a Windows verbatim prefix (`\\?\`,
    /// `\\?\UNC\`) is removed.
    pub fn file(absolute: &Path) -> Result<Self, ScriptSecretError> {
        let text = absolute.to_str().ok_or(ScriptSecretError::IdentityShape)?;
        let text = match text.strip_prefix(r"\\?\UNC\") {
            Some(share) => format!(r"\\{share}"),
            None => text.strip_prefix(r"\\?\").unwrap_or(text).to_owned(),
        };
        Self::parse(&format!("{}{text}", Self::FILE_PREFIX))
    }

    pub fn is_library(&self) -> bool {
        !self.is_builtin() && !self.is_file()
    }

    pub fn is_builtin(&self) -> bool {
        self.0.starts_with(Self::BUILTIN_PREFIX)
    }

    pub fn is_file(&self) -> bool {
        self.0.starts_with(Self::FILE_PREFIX)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `relative`'s parts joined with `/`; only plain names are accepted.
    fn join_relative(relative: &Path) -> Result<String, ScriptSecretError> {
        let parts = relative
            .components()
            .map(|component| match component {
                Component::Normal(part) => part.to_str().ok_or(ScriptSecretError::IdentityShape),
                _ => Err(ScriptSecretError::IdentityShape),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(parts.join("/"))
    }

    /// A `/`-separated path of plain names. A first part that looks like another shape's
    /// prefix is refused, so a library identity never reads as a built-in or file one.
    fn relative_ok(path: &str) -> bool {
        !path.is_empty()
            && !path.contains('\\')
            && !path.starts_with(Self::BUILTIN_PREFIX)
            && !path.starts_with(Self::FILE_PREFIX)
            && path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
    }

    /// A Unix absolute path, a Windows drive path (`C:\`, `C:/`) or a UNC path (`\\server\`),
    /// never a verbatim or device path.
    fn absolute_ok(path: &str) -> bool {
        let bytes = path.as_bytes();
        let drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/');
        let unc = path.starts_with(r"\\")
            && !path.starts_with(r"\\?\")
            && !path.starts_with(r"\\.\")
            && path.len() > 2;
        let unix = path.starts_with('/') && !path.starts_with("//");
        drive || unc || unix
    }
}

impl fmt::Display for ScriptIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ScriptIdentity {
    type Error = ScriptSecretError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<ScriptIdentity> for String {
    fn from(identity: ScriptIdentity) -> Self {
        identity.0
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn names_follow_the_lowercase_rule() {
        for good in [
            "netbox",
            "0",
            "a.b_c-d",
            "nautobot-token.v2",
            &"a".repeat(64),
        ] {
            assert_eq!(ScriptSecretName::parse(good).expect(good).as_str(), good);
        }
        let cases = [
            ("", ScriptSecretError::EmptyName),
            ("NetBox", ScriptSecretError::NameCharacter),
            ("netBox", ScriptSecretError::NameCharacter),
            ("Netbox", ScriptSecretError::NameCharacter),
            (".hidden", ScriptSecretError::NameStart),
            ("-x", ScriptSecretError::NameStart),
            ("_x", ScriptSecretError::NameStart),
            (" netbox", ScriptSecretError::NameCharacter),
            ("netbox ", ScriptSecretError::NameCharacter),
            ("net box", ScriptSecretError::NameCharacter),
            ("net/box", ScriptSecretError::NameCharacter),
            ("nétbox", ScriptSecretError::NameCharacter),
        ];
        for (bad, error) in cases {
            assert_eq!(ScriptSecretName::parse(bad).unwrap_err(), error, "{bad:?}");
        }
        assert_eq!(
            ScriptSecretName::parse(&"a".repeat(65)).unwrap_err(),
            ScriptSecretError::NameTooLong
        );
    }

    #[test]
    fn a_name_is_not_shown_by_debug_or_repeated_by_errors() {
        let name = ScriptSecretName::parse("netbox").expect("name");
        assert!(!format!("{name:?}").contains("netbox"));
        assert_eq!(name.to_string(), "netbox");
        let error = ScriptSecretName::parse("Secret-Name").unwrap_err();
        assert!(!error.to_string().contains("Secret-Name"));
    }

    #[test]
    fn names_round_trip_through_serde_and_refuse_bad_text() {
        let name = ScriptSecretName::parse("netbox").expect("name");
        let json = serde_json::to_string(&name).expect("serialize");
        assert_eq!(json, "\"netbox\"");
        assert_eq!(
            serde_json::from_str::<ScriptSecretName>(&json).expect("deserialize"),
            name
        );
        assert!(serde_json::from_str::<ScriptSecretName>("\"NetBox\"").is_err());
    }

    #[test]
    fn values_follow_the_byte_rule() {
        assert_eq!(ScriptSecretValueRule::check("x"), Ok(()));
        assert_eq!(ScriptSecretValueRule::check(" spaced token "), Ok(()));
        assert_eq!(ScriptSecretValueRule::check(&"é".repeat(2048)), Ok(()));
        assert_eq!(
            ScriptSecretValueRule::check(""),
            Err(ScriptSecretError::EmptyValue)
        );
        assert_eq!(
            ScriptSecretValueRule::check(&"x".repeat(4097)),
            Err(ScriptSecretError::ValueTooLong)
        );
        assert_eq!(
            ScriptSecretValueRule::check(&format!("{}x", "é".repeat(2048))),
            Err(ScriptSecretError::ValueTooLong)
        );
        assert_eq!(
            ScriptSecretValueRule::check("a\0b"),
            Err(ScriptSecretError::ValueNul)
        );
    }

    #[test]
    fn identities_parse_the_three_shapes() {
        let library = ScriptIdentity::parse("network/netbox_sync.py").expect("library");
        assert!(library.is_library() && !library.is_builtin() && !library.is_file());
        let builtin = ScriptIdentity::parse("builtin:sysadmin/disk.lua").expect("builtin");
        assert!(builtin.is_builtin() && !builtin.is_library() && !builtin.is_file());
        for file in [
            "file:/home/me/x.py",
            r"file:C:\Users\me\x.py",
            "file:C:/Users/me/x.py",
            r"file:\\server\share\x.py",
        ] {
            let identity = ScriptIdentity::parse(file).expect(file);
            assert!(identity.is_file() && !identity.is_library() && !identity.is_builtin());
        }
    }

    #[test]
    fn identities_refuse_other_shapes() {
        let shape = [
            "/abs/x.py",
            "a//b.py",
            "./x.py",
            "a/../x.py",
            "a/",
            r"a\b.py",
            "builtin:",
            "builtin:/x.lua",
            "builtin:../x.lua",
            "builtin:file:/x",
            "file:",
            "file:relative/x.py",
            r"file:\\?\C:\x.py",
            r"file:\\.\pipe\x",
            "file://server/x",
            "file:C:x.py",
        ];
        for bad in shape {
            assert_eq!(
                ScriptIdentity::parse(bad).unwrap_err(),
                ScriptSecretError::IdentityShape,
                "{bad:?}"
            );
        }
        assert_eq!(
            ScriptIdentity::parse("").unwrap_err(),
            ScriptSecretError::EmptyIdentity
        );
        assert_eq!(
            ScriptIdentity::parse("a/b\n.py").unwrap_err(),
            ScriptSecretError::IdentityControl
        );
        assert_eq!(
            ScriptIdentity::parse("file:/x\u{7f}").unwrap_err(),
            ScriptSecretError::IdentityControl
        );
        let longest = format!("/{}", "é".repeat(ScriptIdentity::MAX_CHARS - 6));
        assert!(ScriptIdentity::parse(&format!("file:{longest}")).is_ok());
        assert_eq!(
            ScriptIdentity::parse(&format!("file:{longest}é")).unwrap_err(),
            ScriptSecretError::IdentityTooLong
        );
    }

    #[test]
    fn constructors_build_each_shape() {
        let nested: PathBuf = ["network", "netbox_sync.py"].iter().collect();
        assert_eq!(
            ScriptIdentity::library(&nested).expect("library").as_str(),
            "network/netbox_sync.py"
        );
        assert_eq!(
            ScriptIdentity::builtin(&nested).expect("builtin").as_str(),
            "builtin:network/netbox_sync.py"
        );
        for bad in ["", "../x.py", "/x.py", "file:x.py"] {
            assert!(ScriptIdentity::library(Path::new(bad)).is_err(), "{bad:?}");
        }
        assert_eq!(
            ScriptIdentity::file(Path::new("/home/me/x.py"))
                .expect("file")
                .as_str(),
            "file:/home/me/x.py"
        );
        assert_eq!(
            ScriptIdentity::file(Path::new(r"\\?\C:\Users\me\x.py"))
                .expect("verbatim")
                .as_str(),
            r"file:C:\Users\me\x.py"
        );
        assert_eq!(
            ScriptIdentity::file(Path::new(r"\\?\UNC\server\share\x.py"))
                .expect("verbatim UNC")
                .as_str(),
            r"file:\\server\share\x.py"
        );
        assert!(ScriptIdentity::file(Path::new("relative.py")).is_err());
    }

    #[test]
    fn identities_round_trip_through_serde() {
        for text in ["a/b.py", "builtin:x.lua", "file:/x.py"] {
            let identity = ScriptIdentity::parse(text).expect(text);
            let json = serde_json::to_string(&identity).expect("serialize");
            assert_eq!(
                serde_json::from_str::<ScriptIdentity>(&json).expect("deserialize"),
                identity
            );
        }
        assert!(serde_json::from_str::<ScriptIdentity>("\"file:x\"").is_err());
        assert!(serde_json::from_str::<ScriptIdentity>("\"../x\"").is_err());
    }
}
