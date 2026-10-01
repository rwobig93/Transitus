use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::{ImportError, Result};

use super::hostkey::PuttyHostKey;
use super::records::{
    MAX_HOST_KEYS, MAX_REG_EXPORT_BYTES, MAX_SESSION_FILE_BYTES, MAX_SESSIONS, PuttyRecords,
    RawSession, SessionName,
};

/// Where PuTTY's sessions and host keys are read from. Every source produces the same
/// [`PuttyRecords`], so what is done with them is shared and independent of the storage.
pub trait PuttySource {
    fn records(&self) -> Result<PuttyRecords>;
}

/// PuTTY's data directory on Linux (`~/.putty`, or `~/.config/putty` when XDG is in use):
/// session files in `sessions/` and host keys in `sshhostkeys`. Read-only.
pub struct PuttyDir {
    root: PathBuf,
}

impl PuttyDir {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `$HOME/.putty`, or `None` when `HOME` is not set.
    pub fn home() -> Option<Self> {
        let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
        Some(Self::new(Path::new(&home).join(".putty")))
    }

    fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(path)?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(ImportError::TooLarge { limit });
        }
        Ok(bytes)
    }
}

impl PuttySource for PuttyDir {
    fn records(&self) -> Result<PuttyRecords> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(self.root.join("sessions"))? {
            let entry = entry?;
            // Links and directories are not session files.
            if !entry.file_type()?.is_file() {
                continue;
            }
            if files.len() >= MAX_SESSIONS {
                return Err(ImportError::Malformed("too many PuTTY sessions"));
            }
            let file_name = entry
                .file_name()
                .into_string()
                .map_err(|_| ImportError::Malformed("PuTTY session file name is not UTF-8"))?;
            files.push((SessionName::decode(&file_name)?, entry.path()));
        }
        files.sort();
        let mut records = PuttyRecords::default();
        for (name, path) in files {
            let bytes = Self::read_limited(&path, MAX_SESSION_FILE_BYTES)?;
            records
                .sessions
                .push(RawSession::from_session_file(&name, &bytes)?);
        }
        match Self::read_limited(&self.root.join("sshhostkeys"), MAX_REG_EXPORT_BYTES) {
            Ok(bytes) => records.host_keys = PuttyHostKey::parse_file(&bytes, MAX_HOST_KEYS)?,
            Err(ImportError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(records)
    }
}

/// The Windows registry store, `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY`. Read-only.
#[cfg(windows)]
pub struct PuttyRegistry {
    root: String,
}

#[cfg(windows)]
impl PuttyRegistry {
    pub fn new() -> Self {
        Self::at("Software\\SimonTatham\\PuTTY")
    }

    /// A store under another `HKEY_CURRENT_USER` key, for tests.
    pub fn at(root: impl Into<String>) -> Self {
        Self { root: root.into() }
    }

    /// REG_SZ as is, REG_DWORD in decimal; PuTTY writes no other type.
    fn read_values(key: &winreg::RegKey) -> Result<Vec<(String, String)>> {
        use winreg::types::FromRegValue;

        let mut values = Vec::new();
        for value in key.enum_values() {
            let (name, value) = value?;
            let text = match value.vtype {
                winreg::enums::RegType::REG_SZ => String::from_reg_value(&value)?,
                winreg::enums::RegType::REG_DWORD => u32::from_reg_value(&value)?.to_string(),
                _ => continue,
            };
            values.push((name, text));
        }
        Ok(values)
    }

    fn open(&self, subkey: &str) -> Result<Option<winreg::RegKey>> {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let path = format!("{}\\{subkey}", self.root);
        match RegKey::predef(HKEY_CURRENT_USER).open_subkey(path) {
            Ok(key) => Ok(Some(key)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(windows)]
impl Default for PuttyRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl PuttySource for PuttyRegistry {
    fn records(&self) -> Result<PuttyRecords> {
        let mut records = PuttyRecords::default();
        if let Some(sessions) = self.open("Sessions")? {
            for encoded in sessions.enum_keys() {
                if records.sessions.len() >= MAX_SESSIONS {
                    return Err(ImportError::Malformed("too many PuTTY sessions"));
                }
                let encoded = encoded?;
                let mut session = RawSession::new(SessionName::decode(&encoded)?);
                for (key, value) in Self::read_values(&sessions.open_subkey(&encoded)?)? {
                    session.insert(&key, value)?;
                }
                records.sessions.push(session);
            }
        }
        if let Some(keys) = self.open("SshHostKeys")? {
            for (name, key) in Self::read_values(&keys)? {
                if records.host_keys.len() >= MAX_HOST_KEYS {
                    return Err(ImportError::Malformed("too many PuTTY host keys"));
                }
                records
                    .host_keys
                    .push(PuttyHostKey::from_entry(&name, &key)?);
            }
        }
        Ok(records)
    }
}
