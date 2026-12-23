//! Private key and certificate loading.
//!
//! Format reconciliation (the SSH client Context): PuTTY PPK is parsed by the `ssh-key` crate's `ppk`
//! feature (PPK v2 and v3, unencrypted and `aes256-cbc`, Argon2i/d/id), which russh's
//! `key-encryption` feature enables and dispatches to from [`russh::keys::decode_secret_key`]
//! when the text starts with
//! `PuTTY-User-Key-File-`. The same function handles OpenSSH (`openssh-key-v1`, incl.
//! bcrypt-pbkdf encryption), PKCS#1 RSA PEM, PKCS#8 (plain and encrypted) and legacy PEM with
//! `DEK-Info: AES-128-CBC`. This module adds format/encryption detection so an encrypted key
//! prompts for its passphrase through the same [`AuthPrompter`] callback keyboard-interactive
//! uses, and maps failures onto [`KeyError`] without ever including key text.
//!
//! Memory: key text and passphrases are held in [`Secret`] (zeroized on drop) and decoded keys
//! are `ssh-key` types that zeroize their private halves on drop. russh/ssh-key copy the text
//! into internal buffers while decoding (base64 scratch strings, the decrypted PPK blob); those
//! intermediate copies are freed but not zeroized by the upstream crates - a residual risk
//! recorded for the hardening pass rather than worked around with a parser fork.

use std::borrow::Cow;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use russh::keys::{Algorithm, Certificate, PrivateKey};
use transitus_core::logging::Secret;

use crate::prompt::{AuthPrompter, PromptField, PromptKind, PromptRequest, PromptResponse};

/// Passphrase prompts allowed per key before giving up with [`KeyError::WrongPassphrase`].
pub const MAX_PASSPHRASE_ATTEMPTS: u32 = 3;

/// Private key container formats recognised by [`detect_format`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFormat {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` (`openssh-key-v1`).
    OpenSsh,
    /// `PuTTY-User-Key-File-2`.
    PuttyV2,
    /// `PuTTY-User-Key-File-3`.
    PuttyV3,
    /// `-----BEGIN RSA PRIVATE KEY-----`; encrypted when it carries `Proc-Type: 4,ENCRYPTED`.
    Pkcs1Rsa,
    /// `-----BEGIN PRIVATE KEY-----` or `-----BEGIN EC PRIVATE KEY-----`.
    Pkcs8,
    /// `-----BEGIN ENCRYPTED PRIVATE KEY-----`.
    Pkcs8Encrypted,
    Unknown,
}

/// Why a key could not be loaded. Never includes key text or passphrases.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("unrecognised private key format")]
    UnknownFormat,
    #[error("private key data is not text")]
    NotText,
    #[error("the private key is encrypted and no passphrase was supplied")]
    PassphraseRequired,
    #[error("wrong passphrase for the private key")]
    WrongPassphrase,
    #[error("passphrase entry was cancelled")]
    Cancelled,
    #[error("the private key is encrypted and no interactive prompt is available")]
    PromptUnavailable,
    #[error("could not decode the private key: {0}")]
    Decode(String),
    #[error("could not decode the certificate: {0}")]
    Certificate(String),
    #[error("could not read the key file: {0}")]
    Io(#[from] std::io::Error),
    #[error("the key file path starts with ~ but the home directory is unknown")]
    NoHomeDirectory,
}

/// Detects the container format of private key `text` (leading whitespace ignored).
pub fn detect_format(text: &str) -> KeyFormat {
    let text = text.trim_start();
    if text.starts_with("PuTTY-User-Key-File-2:") {
        KeyFormat::PuttyV2
    } else if text.starts_with("PuTTY-User-Key-File-3:") {
        KeyFormat::PuttyV3
    } else if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        KeyFormat::OpenSsh
    } else if text.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
        KeyFormat::Pkcs1Rsa
    } else if text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        KeyFormat::Pkcs8Encrypted
    } else if text.starts_with("-----BEGIN PRIVATE KEY-----")
        || text.starts_with("-----BEGIN EC PRIVATE KEY-----")
    {
        KeyFormat::Pkcs8
    } else {
        KeyFormat::Unknown
    }
}

/// Whether private key `text` is passphrase-protected.
pub fn is_encrypted(text: &str) -> Result<bool, KeyError> {
    match detect_format(text) {
        KeyFormat::OpenSsh => PrivateKey::from_openssh(text.trim())
            .map(|key| key.is_encrypted())
            .map_err(|err| KeyError::Decode(err.to_string())),
        KeyFormat::PuttyV2 | KeyFormat::PuttyV3 => Ok(text
            .lines()
            .find_map(|line| line.strip_prefix("Encryption: "))
            .is_some_and(|value| value.trim() != "none")),
        KeyFormat::Pkcs1Rsa => Ok(text.contains("Proc-Type: 4,ENCRYPTED")),
        KeyFormat::Pkcs8Encrypted => Ok(true),
        KeyFormat::Pkcs8 => Ok(false),
        KeyFormat::Unknown => Err(KeyError::UnknownFormat),
    }
}

/// Whether `text` is an OpenSSH `sk-*` security key stub. The public key of an encrypted
/// OpenSSH key is stored in clear, so this never decrypts and needs no passphrase.
pub fn is_security_key(text: &str) -> bool {
    detect_format(text) == KeyFormat::OpenSsh
        && PrivateKey::from_openssh(text.trim()).is_ok_and(|key| {
            matches!(
                key.algorithm(),
                Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
            )
        })
}

/// Decodes private key `text`, decrypting it with `passphrase` when encrypted.
pub fn decode_private_key(
    text: &str,
    passphrase: Option<&Secret<String>>,
) -> Result<PrivateKey, KeyError> {
    let encrypted = is_encrypted(text)?;
    if encrypted && passphrase.is_none() {
        return Err(KeyError::PassphraseRequired);
    }
    let passphrase = passphrase.map(|p| p.expose_secret().as_str());
    // An unencrypted key ignores any supplied passphrase, matching OpenSSH.
    let passphrase = if encrypted { passphrase } else { None };
    russh::keys::decode_secret_key(text, passphrase).map_err(|err| {
        if encrypted {
            // Every decryption failure of a well-formed encrypted key (bad padding, MAC or
            // check-int mismatch) means the passphrase was wrong; the upstream error text is
            // not specific enough to tell those apart from corruption reliably.
            KeyError::WrongPassphrase
        } else {
            KeyError::Decode(err.to_string())
        }
    })
}

/// Parses an OpenSSH user certificate (`*-cert.pub` contents).
pub fn parse_certificate(text: &str) -> Result<Certificate, KeyError> {
    Certificate::from_openssh(text.trim()).map_err(|err| KeyError::Certificate(err.to_string()))
}

/// `path` with a leading `~` (alone, or followed by `/`, or `\` on Windows) replaced by the
/// current user's home directory; any other path, including `~user/...`, is returned as is.
pub fn expand_home(path: &Path) -> Result<Cow<'_, Path>, KeyError> {
    expand_home_in(path, std::env::home_dir().as_deref())
}

fn expand_home_in<'a>(path: &'a Path, home: Option<&Path>) -> Result<Cow<'a, Path>, KeyError> {
    let Some(text) = path.to_str() else {
        return Ok(Cow::Borrowed(path));
    };
    let rest = match text.strip_prefix('~') {
        Some("") => "",
        Some(rest) if rest.starts_with('/') || (cfg!(windows) && rest.starts_with('\\')) => {
            &rest[1..]
        }
        _ => return Ok(Cow::Borrowed(path)),
    };
    let home = home
        .filter(|home| !home.as_os_str().is_empty())
        .ok_or(KeyError::NoHomeDirectory)?;
    Ok(Cow::Owned(home.join(rest)))
}

/// Reads a key or certificate file into zeroize-on-drop memory, pre-sizing the buffer so the
/// read does not leave reallocated, unzeroized copies behind. A leading `~` is the home
/// directory.
pub fn read_key_file(path: &Path) -> Result<Secret<Vec<u8>>, KeyError> {
    let mut file = std::fs::File::open(expand_home(path)?)?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let capacity = usize::try_from(len).unwrap_or(0).saturating_add(1);
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    file.read_to_end(&mut bytes)?;
    // Moving the vector out keeps its single heap allocation; the emptied `Zeroizing` shell
    // has nothing left to wipe.
    Ok(Secret::new(std::mem::take(&mut *bytes)))
}

/// Views key bytes as UTF-8 text without copying them.
pub fn key_text(bytes: &Secret<Vec<u8>>) -> Result<&str, KeyError> {
    std::str::from_utf8(bytes.expose_secret()).map_err(|_| KeyError::NotText)
}

/// Where a passphrase prompt should appear.
pub struct PassphrasePrompt<'a> {
    pub prompter: &'a dyn AuthPrompter,
    pub host: &'a str,
    pub username: &'a str,
}

/// Decodes `text`, trying `stored_passphrase` first (for example the vault entry's) and then
/// prompting through `prompt` up to [`MAX_PASSPHRASE_ATTEMPTS`] times. `label` names the key in
/// the prompt (file name or vault entry name - never key material).
pub async fn load_private_key(
    text: &str,
    label: &str,
    stored_passphrase: Option<&Secret<String>>,
    prompt: Option<&PassphrasePrompt<'_>>,
) -> Result<PrivateKey, KeyError> {
    if !is_encrypted(text)? {
        return decode_private_key(text, None);
    }
    if let Some(passphrase) = stored_passphrase {
        match decode_private_key(text, Some(passphrase)) {
            Err(KeyError::WrongPassphrase) => {
                tracing::warn!(key = label, "stored passphrase did not decrypt the key");
            }
            other => return other,
        }
    }
    let Some(prompt) = prompt else {
        return Err(if stored_passphrase.is_some() {
            KeyError::WrongPassphrase
        } else {
            KeyError::PromptUnavailable
        });
    };
    for attempt in 1..=MAX_PASSPHRASE_ATTEMPTS {
        let request = PromptRequest {
            kind: PromptKind::KeyPassphrase {
                key_label: label.to_owned(),
            },
            host: prompt.host.to_owned(),
            username: prompt.username.to_owned(),
            name: "Private key passphrase".into(),
            instructions: format!("Enter the passphrase for key {label}"),
            fields: vec![PromptField {
                text: "Passphrase: ".into(),
                echo: false,
            }],
            attempt,
        };
        let passphrase = match prompt.prompter.prompt(&request).await {
            PromptResponse::Answers(mut answers) if answers.len() == 1 => answers.remove(0),
            PromptResponse::Answers(_)
            | PromptResponse::KeyFile(_)
            | PromptResponse::Credential(_)
            | PromptResponse::Cancelled => {
                return Err(KeyError::Cancelled);
            }
            PromptResponse::Unavailable => return Err(KeyError::PromptUnavailable),
        };
        match decode_private_key(text, Some(&passphrase)) {
            Err(KeyError::WrongPassphrase) => continue,
            other => return other,
        }
    }
    Err(KeyError::WrongPassphrase)
}

/// A decoded private key, optionally paired with an OpenSSH user certificate for it.
#[derive(Clone)]
pub struct LoadedKey {
    pub key: Arc<PrivateKey>,
    pub certificate: Option<Certificate>,
    /// Display label (file name or vault entry name), never key material.
    pub label: String,
}

impl LoadedKey {
    pub fn new(key: PrivateKey, label: impl Into<String>) -> Self {
        Self {
            key: Arc::new(key),
            certificate: None,
            label: label.into(),
        }
    }

    pub fn with_certificate(mut self, certificate: Certificate) -> Self {
        self.certificate = Some(certificate);
        self
    }
}

impl std::fmt::Debug for LoadedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedKey")
            .field("label", &self.label)
            .field("algorithm", &self.key.algorithm())
            .field("certificate", &self.certificate.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leading_tilde_is_the_home_directory_and_nothing_else_is_touched() {
        let home = Path::new("/h");
        let expand = |path: &str| {
            expand_home_in(Path::new(path), Some(home))
                .expect("expands")
                .into_owned()
        };

        assert_eq!(expand("~/x"), Path::new("/h/x"));
        assert_eq!(expand("~/.ssh/id"), Path::new("/h/.ssh/id"));
        assert_eq!(expand("~"), Path::new("/h"));
        for unchanged in ["~user/x", "x~/y", "/abs/x", "rel/x", "", "~~/x"] {
            assert_eq!(expand(unchanged), Path::new(unchanged), "{unchanged}");
        }
        if cfg!(windows) {
            assert_eq!(expand("~\\x"), Path::new("/h").join("x"));
        } else {
            assert_eq!(expand("~\\x"), Path::new("~\\x"));
        }
    }

    #[test]
    fn a_tilde_path_without_a_home_directory_is_an_error_and_other_paths_do_not_need_one() {
        for home in [None, Some(Path::new(""))] {
            assert!(matches!(
                expand_home_in(Path::new("~/x"), home),
                Err(KeyError::NoHomeDirectory)
            ));
            assert!(expand_home_in(Path::new("/abs/x"), home).is_ok());
        }
    }

    #[test]
    fn detects_formats_by_header() {
        assert_eq!(
            detect_format("PuTTY-User-Key-File-3: ssh-ed25519\n"),
            KeyFormat::PuttyV3
        );
        assert_eq!(
            detect_format("PuTTY-User-Key-File-2: ssh-rsa\n"),
            KeyFormat::PuttyV2
        );
        assert_eq!(
            detect_format("\n-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            KeyFormat::OpenSsh
        );
        assert_eq!(
            detect_format("-----BEGIN RSA PRIVATE KEY-----\n"),
            KeyFormat::Pkcs1Rsa
        );
        assert_eq!(
            detect_format("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"),
            KeyFormat::Pkcs8Encrypted
        );
        assert_eq!(
            detect_format("-----BEGIN EC PRIVATE KEY-----\n"),
            KeyFormat::Pkcs8
        );
        assert_eq!(detect_format("ssh-ed25519 AAAA"), KeyFormat::Unknown);
    }

    #[test]
    fn ppk_and_pem_encryption_is_read_from_headers() {
        let plain = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n";
        let encrypted = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n";
        assert!(!is_encrypted(plain).unwrap());
        assert!(is_encrypted(encrypted).unwrap());
        let legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n";
        assert!(is_encrypted(legacy).unwrap());
        assert!(!is_encrypted("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n").unwrap());
        assert!(matches!(
            is_encrypted("not a key"),
            Err(KeyError::UnknownFormat)
        ));
    }

    #[test]
    fn key_errors_never_echo_input() {
        let secret_text = "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0LWtleS1tYXRlcmlhbA==\n-----END OPENSSH PRIVATE KEY-----\n";
        let err = decode_private_key(secret_text, None).unwrap_err();
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("c2VjcmV0"), "{rendered}");
    }
}
