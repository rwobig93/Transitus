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

/// Decodes the escapes GLib's key-file writer produces: `\s` (space), `\n`, `\t`, `\r` and
/// `\\`. Any other escape, and a backslash that ends the value, is kept as written.
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.clone().next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            _ => {
                out.push('\\');
                continue;
            }
        }
        chars.next();
    }
    out
}

/// The `[remmina]` section of one profile: keys in file order, no key twice. Values are
/// decoded like GLib reads them (see [`unescape`]). Fields are taken out as they are mapped,
/// so what is left is exactly what had no Transitus equivalent.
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
        // Control characters are refused as written; a decoded `\n` or `\r` is legitimate
        // (multi-line notes), so the length bound is the one checked after decoding.
        if value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!("the value of `{key}` has control characters"));
        }
        let value = unescape(value);
        if value.len() > MAX_VALUE_LEN {
            return Err(format!("the value of `{key}` is too long"));
        }
        if self.entries.len() >= MAX_KEYS {
            return Err("too many keys".to_owned());
        }
        if self.entries.iter().any(|(existing, _)| existing == key) {
            return Err(format!("key `{key}` appears twice"));
        }
        self.entries.push((key.to_owned(), value));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_glib_escape_is_decoded() {
        for (written, decoded) in [
            (r"\s", " "),
            (r"\n", "\n"),
            (r"\t", "\t"),
            (r"\r", "\r"),
            (r"\\", "\\"),
        ] {
            assert_eq!(unescape(written), decoded, "{written}");
        }
    }

    #[test]
    fn escapes_sit_inside_text_and_a_value_may_be_only_escapes() {
        assert_eq!(unescape(r"\sa\sb\s"), " a b ");
        assert_eq!(unescape(r"\s\n\t\r\\"), " \n\t\r\\");
        assert_eq!(unescape(r"C:\\keys\\id"), r"C:\keys\id");
    }

    #[test]
    fn an_escaped_backslash_does_not_start_another_escape() {
        assert_eq!(unescape(r"\\s"), r"\s");
        assert_eq!(unescape(r"\\\s"), r"\ ");
    }

    #[test]
    fn unknown_escapes_and_a_trailing_backslash_are_kept() {
        assert_eq!(unescape(r"\x"), r"\x");
        assert_eq!(unescape(r"a\;b"), r"a\;b");
        assert_eq!(unescape("end\\"), "end\\");
        assert_eq!(unescape("\\"), "\\");
        assert_eq!(unescape("\\é"), "\\é");
    }

    #[test]
    fn text_without_escapes_is_unchanged() {
        assert_eq!(unescape("plain value =/:"), "plain value =/:");
        assert_eq!(unescape(""), "");
    }

    fn value_of(text: &str) -> Result<Option<String>> {
        let mut file = ProfileFile::parse(format!("[remmina]\nk={text}\n").as_bytes())?;
        Ok(file.take("k"))
    }

    #[test]
    fn the_length_bound_counts_the_decoded_value() {
        let count = MAX_VALUE_LEN / 2 + 1000;
        let fits = r"\s".repeat(count);
        assert!(fits.len() > MAX_VALUE_LEN);
        assert_eq!(value_of(&fits).unwrap().unwrap().len(), count);

        assert!(value_of(&r"\s".repeat(MAX_VALUE_LEN + 1)).is_err());
        assert!(value_of(&"x".repeat(MAX_VALUE_LEN + 1)).is_err());
        assert!(value_of(&"x".repeat(MAX_VALUE_LEN)).is_ok());
    }

    #[test]
    fn a_decoded_line_break_is_a_value_but_a_written_control_character_is_refused() {
        assert_eq!(value_of(r"one\ntwo").unwrap().unwrap(), "one\ntwo");
        assert!(value_of("one\u{1}two").is_err());
    }
}
