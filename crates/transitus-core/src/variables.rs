//! Variable substitution for button bar strings (6-2).
//!
//! A [`Variable`] is parsed once, when a button's string is saved (see
//! [`crate::button_bar::EscapedString`]); at send time a [`VariableResolver`] turns the parsed
//! segments into a [`ResolvedString`].
//!
//! # Secrets
//!
//! A vault reference (`{vault:<credential id>}`, or `{vault-user:<credential id>}` for the
//! username) resolves to the credential's password or username. That plaintext is held only
//! inside a [`ResolvedString`], which
//!
//! - keeps the bytes to write in a [`Secret`], so `Debug` and `Serialize` show `[REDACTED]`;
//! - has no getter for them: the only way out is [`ResolvedString::write_with`], the final
//!   write to the transport;
//! - carries a separate, already redacted [`ResolvedString::log_text`] (`***` in place of the
//!   secret) that is the only text session and diagnostic logs may see.
//!
//! Vault references are fetched last, after every other variable resolved, so a failure never
//! decrypts anything, and only for the segments about to be written (a later chunk after a
//! delay is resolved when it is sent, not up front). Prompted values are typed by the user and
//! may be passwords, so the log text redacts them like vault values. Values substituted for
//! variables are
//! inserted literally: an answer such as `{vault:...}` typed into a prompt is text, not a
//! reference.

use std::collections::HashMap;
use std::fmt;

use zeroize::Zeroizing;

use crate::button_bar::{KeyToken, Piece, Segment};
use crate::logging::Secret;
use crate::model::CredentialRef;

/// What a logged line shows in place of a vault-derived value.
pub const REDACTED: &str = "***";

/// A variable resolved from the session and the clock, no user input needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Builtin {
    /// The session's name (tab title).
    Session,
    Host,
    Port,
    User,
    /// `YYYY-MM-DD`, UTC.
    Date,
    /// `HH:MM:SS`, UTC.
    Time,
}

impl Builtin {
    pub const ALL: [Builtin; 6] = [
        Builtin::Session,
        Builtin::Host,
        Builtin::Port,
        Builtin::User,
        Builtin::Date,
        Builtin::Time,
    ];

    /// The name used in a token, e.g. `host` in `{host}`.
    pub const fn name(self) -> &'static str {
        match self {
            Builtin::Session => "session",
            Builtin::Host => "host",
            Builtin::Port => "port",
            Builtin::User => "user",
            Builtin::Date => "date",
            Builtin::Time => "time",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|builtin| builtin.name() == name)
    }
}

/// A question asked once per send: a label and the value offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptSpec {
    pub label: String,
    pub default: String,
}

/// One substitution in a button string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Variable {
    Builtin(Builtin),
    Prompt(PromptSpec),
    /// The password of a vault credential.
    Vault(CredentialRef),
    /// The username of a vault credential.
    VaultUser(CredentialRef),
}

/// Why a variable token is not valid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VariableError {
    #[error("unknown variable `{0}`")]
    Unknown(String),
    #[error("a prompt needs a label")]
    EmptyPromptLabel,
    #[error("`{0}` is not a vault credential id")]
    BadCredential(String),
}

impl Variable {
    /// Parses the text between the braces of a variable token: `host`, `prompt:Label|default`
    /// `vault:<uuid>` or `vault-user:<uuid>`. (`key` and `delay` tokens are not variables.)
    pub fn parse(token: &str) -> Result<Self, VariableError> {
        let credential = |id: &str| {
            id.parse::<uuid::Uuid>()
                .map(CredentialRef)
                .map_err(|_| VariableError::BadCredential(id.to_owned()))
        };
        if let Some(builtin) = Builtin::from_name(token) {
            return Ok(Self::Builtin(builtin));
        }
        match token.split_once(':') {
            Some(("prompt", rest)) => {
                let (label, default) = rest.split_once('|').unwrap_or((rest, ""));
                if label.trim().is_empty() {
                    return Err(VariableError::EmptyPromptLabel);
                }
                Ok(Self::Prompt(PromptSpec {
                    label: label.to_owned(),
                    default: default.to_owned(),
                }))
            }
            Some(("vault", id)) => credential(id).map(Self::Vault),
            Some(("vault-user", id)) => credential(id).map(Self::VaultUser),
            _ => Err(VariableError::Unknown(token.to_owned())),
        }
    }
}

/// A UTC date and time, supplied by the caller so resolution is deterministic in tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateTime {
    pub year: i64,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl DateTime {
    /// The civil date and time of `secs` seconds after the Unix epoch.
    pub fn from_unix(secs: i64) -> Self {
        let days = secs.div_euclid(86_400);
        let rest = secs.rem_euclid(86_400);
        // Howard Hinnant's `civil_from_days`.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let day_of_era = z.rem_euclid(146_097);
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = year_of_era + era * 400 + i64::from(month <= 2);
        // Every value below is bounded by construction (month 1-12, day 1-31, time of day).
        let small = |value: i64| u8::try_from(value).unwrap_or(0);
        Self {
            year,
            month: small(month),
            day: small(day),
            hour: small(rest / 3_600),
            minute: small(rest % 3_600 / 60),
            second: small(rest % 60),
        }
    }

    /// The current time.
    pub fn now() -> Self {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0));
        Self::from_unix(secs)
    }

    fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    fn time(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }
}

/// What built-in variables resolve against: the session a button is sent to. Fields that do
/// not apply (a serial session has no host) are `None`, and a button using them fails to
/// resolve instead of sending an empty string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionContext {
    pub session: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub now: DateTime,
}

impl SessionContext {
    fn value(&self, builtin: Builtin) -> Option<String> {
        match builtin {
            Builtin::Session => Some(self.session.clone()),
            Builtin::Host => self.host.clone(),
            Builtin::Port => self.port.map(|port| port.to_string()),
            Builtin::User => self.user.clone(),
            Builtin::Date => Some(self.now.date()),
            Builtin::Time => Some(self.now.time()),
        }
    }
}

/// The answers to a button's prompts for one send, by label; a label asked twice in one
/// string is asked once.
///
/// Answers are typed by the user and may be passwords, so `Debug` lists only the labels,
/// each with [`REDACTED`] in place of its value (11-1). The values are wiped when dropped
/// (12-4).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PromptAnswers {
    answers: HashMap<String, Zeroizing<String>>,
}

impl fmt::Debug for PromptAnswers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut labels: Vec<&str> = self.answers.keys().map(String::as_str).collect();
        labels.sort_unstable();
        f.debug_map()
            .entries(labels.into_iter().map(|label| (label, REDACTED)))
            .finish()
    }
}

impl PromptAnswers {
    /// Every prompt answered with its default value.
    pub fn defaults(prompts: &[PromptSpec]) -> Self {
        let mut answers = Self::default();
        for prompt in prompts {
            answers.set(&prompt.label, &prompt.default);
        }
        answers
    }

    pub fn set(&mut self, label: &str, value: &str) {
        self.answers
            .insert(label.to_owned(), Zeroizing::new(value.to_owned()));
    }

    pub fn get(&self, label: &str) -> Option<&str> {
        self.answers.get(label).map(|value| value.as_str())
    }
}

/// Why a credential's password or username could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    /// No vault, or it cannot be read.
    #[error("the vault is not available")]
    Unavailable,
    /// The vault exists but is locked; unlocking it may let a retry succeed.
    #[error("the vault is locked")]
    Locked,
    #[error("the credential does not exist")]
    NotFound,
    #[error("the credential has no password")]
    NoPassword,
    #[error("the credential has no username")]
    NoUsername,
}

/// Where vault references get their password and username; implemented over the real vault by
/// the app.
pub trait SecretSource {
    fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError>;

    fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError>;

    /// Whether the vault holds the credential: `None` when that cannot be told (no vault).
    fn exists(&self, _credential: CredentialRef) -> Option<bool> {
        None
    }
}

/// Why a string could not be resolved. Never carries a value, only names and ids.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    #[error("`{}` is not available for this session", .0.name())]
    Unavailable(Builtin),
    #[error("the prompt `{0}` was not answered")]
    Unanswered(String),
    #[error("vault credential {credential:?}: {source}")]
    Secret {
        credential: CredentialRef,
        source: SecretError,
    },
}

/// The result of resolving: the bytes to write, and the text that may be logged.
///
/// See the module docs. `Debug` prints the redacted log text and `[REDACTED]` for the bytes.
pub struct ResolvedString {
    wire: Secret<Vec<u8>>,
    log: String,
    /// Where each key token sits in `wire` (the rest of `wire` is typed text).
    keys: Vec<(usize, KeyToken)>,
}

impl ResolvedString {
    /// The text safe for session and diagnostic logs: vault values are [`REDACTED`].
    pub fn log_text(&self) -> &str {
        &self.log
    }

    pub fn is_empty(&self) -> bool {
        self.wire.expose_secret().is_empty()
    }

    /// Hands the bytes to `write`, the final call to the transport. The bytes are wiped when
    /// this value drops.
    pub fn write_with<R>(&self, write: impl FnOnce(&[u8]) -> R) -> R {
        write(self.wire.expose_secret())
    }

    /// Like [`Self::write_with`], for a session that takes keys rather than bytes: the typed
    /// text and the key tokens in order. The text borrows the protected bytes.
    pub fn write_pieces_with<R>(&self, write: impl FnOnce(&[Piece<'_>]) -> R) -> R {
        let wire = self.wire.expose_secret();
        let text = |range: std::ops::Range<usize>| {
            // Text runs end where a part ends, so they are whole characters.
            std::str::from_utf8(&wire[range])
                .ok()
                .filter(|text| !text.is_empty())
                .map(|text| Piece::Text(text.into()))
        };
        let mut pieces = Vec::new();
        let mut at = 0;
        for (offset, key) in &self.keys {
            pieces.extend(text(at..*offset));
            pieces.push(Piece::Key(*key));
            at = offset + key.bytes().len();
        }
        pieces.extend(text(at..wire.len()));
        write(&pieces)
    }
}

impl fmt::Debug for ResolvedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedString")
            .field("wire", &self.wire)
            .field("log", &self.log)
            .finish()
    }
}

/// One piece of a resolved string before the secrets are filled in. The bytes may hold a
/// prompted answer, so they are wiped when dropped (12-4).
enum Part {
    Plain {
        wire: Zeroizing<Vec<u8>>,
        log: String,
        /// Set when the bytes are this key token's.
        key: Option<KeyToken>,
    },
    Vault(CredentialRef, VaultField),
}

/// Which part of a vault credential a reference reads.
#[derive(Clone, Copy)]
enum VaultField {
    Password,
    Username,
}

/// Resolves parsed segments for one session. See the module docs.
pub struct VariableResolver<'a> {
    pub context: &'a SessionContext,
    pub secrets: &'a dyn SecretSource,
    pub answers: &'a PromptAnswers,
}

impl VariableResolver<'_> {
    /// Resolves `segments` (`Delay` segments are the sender's concern and are skipped).
    pub fn resolve(&self, segments: &[Segment]) -> Result<ResolvedString, ResolveError> {
        // Everything that is not a vault reference first, so a missing prompt answer or host
        // fails before any secret is decrypted.
        let mut parts = Vec::with_capacity(segments.len());
        for segment in segments {
            match segment {
                Segment::Text(text) => parts.push(Part::Plain {
                    wire: Zeroizing::new(text.as_bytes().to_vec()),
                    log: text.clone(),
                    key: None,
                }),
                Segment::Key(key) => parts.push(Part::Plain {
                    wire: Zeroizing::new(key.bytes()),
                    log: format!("{{key:{key}}}"),
                    key: Some(*key),
                }),
                Segment::Delay(_) => {}
                Segment::Variable(Variable::Builtin(builtin)) => {
                    let value = self
                        .context
                        .value(*builtin)
                        .ok_or(ResolveError::Unavailable(*builtin))?;
                    parts.push(Part::Plain {
                        wire: Zeroizing::new(value.clone().into_bytes()),
                        log: value,
                        key: None,
                    });
                }
                Segment::Variable(Variable::Prompt(prompt)) => {
                    let value = self
                        .answers
                        .get(&prompt.label)
                        .ok_or_else(|| ResolveError::Unanswered(prompt.label.clone()))?;
                    parts.push(Part::Plain {
                        wire: Zeroizing::new(value.as_bytes().to_vec()),
                        // Typed by the user, and may well be a password: never logged either.
                        log: REDACTED.to_owned(),
                        key: None,
                    });
                }
                Segment::Variable(Variable::Vault(credential)) => {
                    parts.push(Part::Vault(*credential, VaultField::Password));
                }
                Segment::Variable(Variable::VaultUser(credential)) => {
                    parts.push(Part::Vault(*credential, VaultField::Username));
                }
            }
        }
        // Fetch the vault values before the output buffer exists, then size it exactly: a
        // growing `Vec` would leave unwiped copies of the secret behind in its old allocations
        // (12-4).
        let mut fetched = Vec::new();
        for part in &parts {
            if let Part::Vault(credential, field) = part {
                let value = match field {
                    VaultField::Password => self.secrets.password(*credential),
                    VaultField::Username => self.secrets.username(*credential),
                };
                fetched.push(value.map_err(|source| ResolveError::Secret {
                    credential: *credential,
                    source,
                })?);
            }
        }
        let size = parts
            .iter()
            .map(|part| match part {
                Part::Plain { wire, .. } => wire.len(),
                Part::Vault(..) => 0,
            })
            .sum::<usize>()
            + fetched
                .iter()
                .map(|value| value.expose_secret().len())
                .sum::<usize>();
        let mut wire = Vec::with_capacity(size);
        let mut log = String::new();
        let mut keys = Vec::new();
        let mut fetched = fetched.iter();
        for part in &parts {
            match part {
                Part::Plain {
                    wire: bytes,
                    log: text,
                    key,
                } => {
                    keys.extend(key.map(|key| (wire.len(), key)));
                    wire.extend_from_slice(bytes);
                    log.push_str(text);
                }
                Part::Vault(..) => {
                    if let Some(value) = fetched.next() {
                        wire.extend_from_slice(value.expose_secret().as_bytes());
                    }
                    log.push_str(REDACTED);
                }
            }
        }
        Ok(ResolvedString {
            wire: Secret::new(wire),
            log,
            keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::button_bar::EscapedString;

    const PASSWORD: &str = "hunter2-very-secret";
    const USERNAME: &str = "svc-backup";

    struct Vault {
        credential: CredentialRef,
        username: Option<&'static str>,
        reads: Mutex<u32>,
    }

    impl Vault {
        fn new(credential: CredentialRef) -> Self {
            Self {
                credential,
                username: Some(USERNAME),
                reads: Mutex::new(0),
            }
        }

        fn without_username(credential: CredentialRef) -> Self {
            Self {
                username: None,
                ..Self::new(credential)
            }
        }

        fn reads(&self) -> u32 {
            *self.reads.lock().expect("lock")
        }
    }

    impl SecretSource for Vault {
        fn password(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
            *self.reads.lock().expect("lock") += 1;
            if credential == self.credential {
                Ok(Secret::new(PASSWORD.to_owned()))
            } else {
                Err(SecretError::NotFound)
            }
        }

        fn username(&self, credential: CredentialRef) -> Result<Secret<String>, SecretError> {
            *self.reads.lock().expect("lock") += 1;
            if credential != self.credential {
                return Err(SecretError::NotFound);
            }
            self.username
                .map(|name| Secret::new(name.to_owned()))
                .ok_or(SecretError::NoUsername)
        }
    }

    fn context() -> SessionContext {
        SessionContext {
            session: "core-sw1".into(),
            host: Some("10.0.0.1".into()),
            port: Some(22),
            user: Some("admin".into()),
            // 2026-09-29 13:05:09 UTC
            now: DateTime::from_unix(1_790_687_109),
        }
    }

    fn resolve_with(
        text: &str,
        context: &SessionContext,
        vault: &Vault,
        answers: &PromptAnswers,
    ) -> Result<ResolvedString, ResolveError> {
        let parsed = EscapedString::parse(text).expect("parses");
        VariableResolver {
            context,
            secrets: vault,
            answers,
        }
        .resolve(parsed.segments())
    }

    fn wire(resolved: &ResolvedString) -> Vec<u8> {
        resolved.write_with(<[u8]>::to_vec)
    }

    #[test]
    fn unix_time_converts_to_the_civil_date() {
        let now = DateTime::from_unix(1_790_687_109);
        assert_eq!((now.year, now.month, now.day), (2026, 9, 29));
        assert_eq!((now.hour, now.minute, now.second), (13, 5, 9));
        let epoch = DateTime::from_unix(0);
        assert_eq!((epoch.year, epoch.month, epoch.day), (1970, 1, 1));
        let leap = DateTime::from_unix(951_782_400);
        assert_eq!((leap.year, leap.month, leap.day), (2000, 2, 29));
    }

    #[test]
    fn built_ins_resolve_from_the_session() {
        let vault = Vault::new(CredentialRef::random());
        let resolved = resolve_with(
            "ssh {user}@{host} -p {port} # {session} {date} {time}\\r",
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect("resolves");

        assert_eq!(
            String::from_utf8(wire(&resolved)).expect("utf8"),
            "ssh admin@10.0.0.1 -p 22 # core-sw1 2026-09-29 13:05:09\r"
        );
        assert_eq!(vault.reads(), 0);
    }

    #[test]
    fn an_unavailable_built_in_fails_instead_of_sending_nothing() {
        let vault = Vault::new(CredentialRef::random());
        let serial = SessionContext {
            host: None,
            ..context()
        };

        let err = resolve_with("ping {host}", &serial, &vault, &PromptAnswers::default())
            .expect_err("no host");

        assert_eq!(err, ResolveError::Unavailable(Builtin::Host));
    }

    #[test]
    fn an_unknown_variable_is_rejected_when_the_string_is_saved() {
        assert_eq!(
            EscapedString::parse("echo {hostname}").expect_err("unknown"),
            crate::button_bar::ParseError::Variable(VariableError::Unknown("hostname".into()))
        );
        assert!(matches!(
            EscapedString::parse("{vault:not-a-uuid}"),
            Err(crate::button_bar::ParseError::Variable(
                VariableError::BadCredential(_)
            ))
        ));
    }

    #[test]
    fn prompted_values_are_inserted_literally_never_re_parsed() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);
        let mut answers = PromptAnswers::default();
        answers.set("Name", &format!("{{vault:{}}} {{host}}\\n", credential.0));

        let resolved =
            resolve_with("echo {prompt:Name}", &context(), &vault, &answers).expect("resolves");

        assert_eq!(
            String::from_utf8(wire(&resolved)).expect("utf8"),
            format!("echo {{vault:{}}} {{host}}\\n", credential.0)
        );
        assert_eq!(
            vault.reads(),
            0,
            "an answer must never trigger a vault read"
        );
    }

    #[test]
    fn a_prompt_answer_reaches_the_wire_but_is_redacted_in_the_log_text() {
        let vault = Vault::new(CredentialRef::random());
        let mut answers = PromptAnswers::default();
        answers.set("Enable", "topsecret");

        let resolved =
            resolve_with("enable {prompt:Enable}", &context(), &vault, &answers).expect("resolves");

        assert_eq!(wire(&resolved), b"enable topsecret");
        assert_eq!(resolved.log_text(), "enable ***");
    }

    #[test]
    fn prompt_answers_debug_shows_labels_but_never_values() {
        let mut answers = PromptAnswers::default();
        answers.set("Enable", "topsecret");
        answers.set("VLAN", "10");

        let debug = format!("{answers:?}");

        assert_eq!(debug, r#"{"Enable": "***", "VLAN": "***"}"#);
        assert!(!debug.contains("topsecret"), "debug output: {debug}");
    }

    /// 12-4: the answers are held in wiping types (a plain `String` here stops compiling).
    #[test]
    fn prompt_answers_are_held_in_zeroizing_buffers() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let mut answers = PromptAnswers::default();
        answers.set("Enable", "topsecret");
        let stored = answers.answers.get("Enable").expect("stored");
        assert_zeroize_on_drop(stored);
        assert_eq!(stored.as_str(), "topsecret");
        // Replacing an answer drops (and so wipes) the previous value.
        answers.set("Enable", "other");
        assert_eq!(answers.get("Enable"), Some("other"));
    }

    #[test]
    fn several_vault_references_and_text_resolve_in_order_into_one_buffer() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);
        let text = format!("a{{vault:{0}}}-{{host}}-{{vault:{0}}}z", credential.0);

        let resolved =
            resolve_with(&text, &context(), &vault, &PromptAnswers::default()).expect("resolves");

        assert_eq!(
            String::from_utf8(wire(&resolved)).expect("utf8"),
            format!("a{PASSWORD}-10.0.0.1-{PASSWORD}z")
        );
        assert_eq!(resolved.log_text(), "a***-10.0.0.1-***z");
        assert_eq!(vault.reads(), 2);
    }

    #[test]
    fn a_resolved_string_reads_as_text_and_key_pieces_with_secrets_as_text() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);
        let text = format!(
            "ls {{host}}{{key:ctrl-c}}{{key:f5}}{{vault:{}}}\\r{{key:enter}}",
            credential.0
        );

        let resolved =
            resolve_with(&text, &context(), &vault, &PromptAnswers::default()).expect("resolves");

        resolved.write_pieces_with(|pieces| {
            assert_eq!(
                pieces,
                [
                    Piece::Text("ls 10.0.0.1".into()),
                    Piece::Key(KeyToken::Ctrl('c')),
                    Piece::Key(KeyToken::Function(5)),
                    Piece::Text(format!("{PASSWORD}\r").into()),
                    Piece::Key(KeyToken::Enter),
                ]
            );
        });
        assert_eq!(
            resolved.log_text(),
            "ls 10.0.0.1{key:ctrl-c}{key:f5}***\r{key:enter}"
        );
        let empty = resolve_with("", &context(), &vault, &PromptAnswers::default()).expect("ok");
        empty.write_pieces_with(|pieces| assert!(pieces.is_empty()));
    }

    #[test]
    fn an_unanswered_prompt_fails_before_any_secret_is_read() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);

        let err = resolve_with(
            &format!("{{vault:{}}}{{prompt:Extra}}", credential.0),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect_err("unanswered");

        assert_eq!(err, ResolveError::Unanswered("Extra".into()));
        assert_eq!(vault.reads(), 0, "vault references resolve last");
    }

    #[test]
    fn a_vault_reference_reaches_the_wire_but_never_the_log_text() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);

        let resolved = resolve_with(
            &format!("{{vault:{}}}\\r", credential.0),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect("resolves");

        assert_eq!(wire(&resolved), format!("{PASSWORD}\r").into_bytes());
        assert_eq!(resolved.log_text(), "***\r");
        let debug = format!("{resolved:?}");
        assert!(!debug.contains(PASSWORD), "debug output: {debug}");
    }

    #[test]
    fn the_secret_never_appears_in_tracing_output() {
        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("lock").extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = Capture;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        let credential = CredentialRef::random();
        let vault = Vault::new(credential);
        let resolved = resolve_with(
            &format!("login {{vault:{}}}", credential.0),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect("resolves");
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(sent = resolved.log_text(), ?resolved, "button sent");
        });

        let logged = String::from_utf8(capture.0.lock().expect("lock").clone()).expect("utf8");
        assert!(logged.contains("login ***"), "logged: {logged}");
        assert!(!logged.contains(PASSWORD), "logged: {logged}");
    }

    #[test]
    fn a_missing_credential_reports_its_id_and_no_value() {
        let vault = Vault::new(CredentialRef::random());
        let other = CredentialRef::random();

        let err = resolve_with(
            &format!("{{vault:{}}}", other.0),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect_err("not found");

        assert_eq!(
            err,
            ResolveError::Secret {
                credential: other,
                source: SecretError::NotFound
            }
        );
    }

    #[test]
    fn a_vault_user_reference_resolves_the_username_and_is_redacted_in_the_log() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);

        let resolved = resolve_with(
            &format!(
                "{{vault-user:{0}}}\\r{{delay:10ms}}{{vault:{0}}}\\r",
                credential.0
            ),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect("resolves");

        // The delay is the sender's concern; both values land in one exactly sized buffer.
        assert_eq!(
            wire(&resolved),
            format!("{USERNAME}\r{PASSWORD}\r").into_bytes()
        );
        assert_eq!(resolved.log_text(), "***\r***\r");
        let debug = format!("{resolved:?}");
        assert!(!debug.contains(USERNAME), "debug output: {debug}");
        assert!(!debug.contains(PASSWORD), "debug output: {debug}");
    }

    #[test]
    fn the_buffer_is_sized_exactly_for_both_vault_fields() {
        let credential = CredentialRef::random();
        let vault = Vault::new(credential);

        let resolved = resolve_with(
            &format!("{{vault-user:{0}}}:{{vault:{0}}}", credential.0),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect("resolves");

        assert_eq!(
            resolved.wire.expose_secret().capacity(),
            wire(&resolved).len()
        );
    }

    #[test]
    fn a_vault_user_token_needs_a_credential_id() {
        assert!(matches!(
            EscapedString::parse("{vault-user:not-a-uuid}"),
            Err(crate::button_bar::ParseError::Variable(
                VariableError::BadCredential(_)
            ))
        ));
        assert!(matches!(
            EscapedString::parse("{vault-user}"),
            Err(crate::button_bar::ParseError::Variable(
                VariableError::Unknown(_)
            ))
        ));
    }

    #[test]
    fn a_credential_without_a_username_reports_no_username() {
        let credential = CredentialRef::random();
        let vault = Vault::without_username(credential);

        let err = resolve_with(
            &format!("{{vault-user:{}}}", credential.0),
            &context(),
            &vault,
            &PromptAnswers::default(),
        )
        .expect_err("no username");

        assert_eq!(
            err,
            ResolveError::Secret {
                credential,
                source: SecretError::NoUsername
            }
        );
    }

    #[test]
    fn prompt_defaults_answer_every_prompt() {
        let parsed = EscapedString::parse("{prompt:Port|2222} {prompt:Port|1}").expect("parses");
        let answers = PromptAnswers::defaults(&parsed.prompts());
        assert_eq!(answers.get("Port"), Some("2222"));
    }
}
