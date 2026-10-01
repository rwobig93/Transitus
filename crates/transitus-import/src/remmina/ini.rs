use crate::error::{ImportError, Result};

/// Largest profile file; real ones are a few KiB.
pub(super) const MAX_FILE_LEN: usize = 256 * 1024;
const MAX_KEYS: usize = 1000;
const MAX_KEY_LEN: usize = 128;
const MAX_VALUE_LEN: usize = 64 * 1024;
const GROUP: &str = "remmina";

fn invalid(message: impl Into<String>) -> ImportError {
    ImportError::Invalid(message.into())
}

/// The `[remmina]` section of one profile: keys in file order, no key twice. Values are kept
/// as written (GLib key-file escapes such as `\s` are not decoded). Fields are taken out as
/// they are mapped, so what is left is exactly what had no Transitus equivalent.
pub(super) struct ProfileFile {
    entries: Vec<(String, String)>,
}

impl ProfileFile {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FILE_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_FILE_LEN,
            });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("not valid UTF-8 text"))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut file = Self {
            entries: Vec::new(),
        };
        let mut in_group = false;
        for (index, line) in text.lines().enumerate() {
            file.line(line.trim(), &mut in_group)
                .map_err(|reason| invalid(format!("line {}: {reason}", index + 1)))?;
        }
        if !in_group {
            return Err(invalid("not a Remmina profile: no `[remmina]` section"));
        }
        Ok(file)
    }

    fn line(&mut self, line: &str, in_group: &mut bool) -> Result<(), String> {
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some(name) = line.strip_prefix('[') {
            if name.strip_suffix(']') != Some(GROUP) || *in_group {
                return Err("unexpected section header".to_owned());
            }
            *in_group = true;
            return Ok(());
        }
        if !*in_group {
            return Err("a key before the `[remmina]` section".to_owned());
        }
        let (key, value) = line.split_once('=').ok_or("not a `key=value` line")?;
        let (key, value) = (key.trim_end(), value.trim_start());
        if key.is_empty()
            || key.len() > MAX_KEY_LEN
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.[]@".contains(c))
        {
            return Err("invalid key name".to_owned());
        }
        if value.len() > MAX_VALUE_LEN || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!(
                "the value of `{key}` is too long or has control characters"
            ));
        }
        if self.entries.len() >= MAX_KEYS {
            return Err("too many keys".to_owned());
        }
        if self.entries.iter().any(|(existing, _)| existing == key) {
            return Err(format!("key `{key}` appears twice"));
        }
        self.entries.push((key.to_owned(), value.to_owned()));
        Ok(())
    }

    /// Removes `key` and returns its value; `None` when it is absent or empty (an empty value
    /// carries nothing to map or report).
    pub(super) fn take(&mut self, key: &str) -> Option<String> {
        let at = self.entries.iter().position(|(name, _)| name == key)?;
        let (_, value) = self.entries.remove(at);
        (!value.is_empty()).then_some(value)
    }

    /// A 0/1 switch (`true`/`false` also read); absent or empty is off.
    pub(super) fn take_flag(&mut self, key: &str) -> Result<bool> {
        match self.take(key).as_deref() {
            None | Some("0" | "false") => Ok(false),
            Some("1" | "true") => Ok(true),
            Some(_) => Err(invalid(format!("`{key}` is not 0 or 1"))),
        }
    }

    /// Names of the keys nothing took that carry a value, in file order.
    pub(super) fn leftover(self) -> Vec<String> {
        self.entries
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, _)| key)
            .collect()
    }
}
