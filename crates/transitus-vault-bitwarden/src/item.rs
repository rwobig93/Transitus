//! The parts of the CLI's JSON this source reads, and checks on what goes into argv.
//!
//! `bw get item` and `bw list items` print whole items, secrets included. Only the fields
//! named here are deserialized; serde skips the rest without keeping them.

use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroize;

/// Item `type` of a login (username and password).
const LOGIN: u8 = 1;
/// Longest search text passed to `bw list items --search`, in characters.
pub const MAX_SEARCH_CHARS: usize = 128;

/// One item from `bw get item <id>`.
#[derive(Deserialize)]
pub(crate) struct FetchedItem {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub login: Option<FetchedLogin>,
}

impl FetchedItem {
    pub fn is_login(&self) -> bool {
        self.kind == LOGIN
    }
}

#[derive(Deserialize)]
pub(crate) struct FetchedLogin {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

/// Whatever is not moved out before the drop is zeroized.
impl Drop for FetchedLogin {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

/// One element of the `bw list items` array: never its secrets.
#[derive(Deserialize)]
pub(crate) struct ListedItem {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub kind: u8,
    #[serde(default)]
    pub login: Option<ListedLogin>,
}

impl ListedItem {
    pub fn is_login(&self) -> bool {
        self.kind == LOGIN
    }

    pub fn uuid(&self) -> Option<Uuid> {
        Uuid::try_parse(&self.id).ok()
    }
}

#[derive(Deserialize)]
pub(crate) struct ListedLogin {
    #[serde(default)]
    pub username: Option<String>,
}

/// `bw status`.
#[derive(Deserialize)]
pub(crate) struct Status {
    pub status: String,
}

/// Why a search text is refused before any `bw` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SearchRefusal {
    TooLong,
    ControlCharacter,
    LeadingDash,
}

/// The trimmed search text, `None` when nothing is left. A leading `-` would read as an
/// option, so it is refused rather than escaped.
pub(crate) fn search_term(query: &str) -> Result<Option<&str>, SearchRefusal> {
    let term = query.trim();
    if term.is_empty() {
        return Ok(None);
    }
    if term.chars().count() > MAX_SEARCH_CHARS {
        return Err(SearchRefusal::TooLong);
    }
    if term.chars().any(char::is_control) {
        return Err(SearchRefusal::ControlCharacter);
    }
    if term.starts_with('-') {
        return Err(SearchRefusal::LeadingDash);
    }
    Ok(Some(term))
}

/// A session key as `bw unlock --raw` prints it: visible ASCII, no whitespace inside.
pub(crate) fn session_key(stdout: &[u8]) -> Option<String> {
    let key = stdout.trim_ascii();
    let valid =
        !key.is_empty() && key.len() <= 4096 && key.iter().all(|byte| (0x21..=0x7e).contains(byte));
    valid.then(|| String::from_utf8_lossy(key).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_terms_are_trimmed_and_checked() {
        assert_eq!(search_term("  git hub "), Ok(Some("git hub")));
        assert_eq!(search_term("   "), Ok(None));
        assert_eq!(search_term("-prod"), Err(SearchRefusal::LeadingDash));
        assert_eq!(search_term("a\u{7}b"), Err(SearchRefusal::ControlCharacter));
        assert_eq!(
            search_term(&"é".repeat(MAX_SEARCH_CHARS)),
            Ok(Some("é".repeat(MAX_SEARCH_CHARS).as_str()))
        );
        assert_eq!(
            search_term(&"a".repeat(MAX_SEARCH_CHARS + 1)),
            Err(SearchRefusal::TooLong)
        );
    }

    #[test]
    fn a_session_key_is_one_visible_word() {
        assert_eq!(
            session_key(b"5PBYGU+5yt3RHcCjoeJKx/wByU34vokGRZjXpSH7Ylo8w==\n").as_deref(),
            Some("5PBYGU+5yt3RHcCjoeJKx/wByU34vokGRZjXpSH7Ylo8w==")
        );
        assert_eq!(session_key(b""), None);
        assert_eq!(session_key(b"two words"), None);
        assert_eq!(session_key("ключ".as_bytes()), None);
    }

    #[test]
    fn a_listed_item_never_reads_the_password() {
        let json = br#"[{"id":"0b6a2a8e-3d0f-4b0e-9a55-1c2d3e4f5a6b","type":1,"name":"Git",
            "login":{"username":"me","password":"hunter2","totp":null},"notes":"x"}]"#;
        let items: Vec<ListedItem> = serde_json::from_slice(json).expect("parse");
        assert_eq!(items[0].name.as_deref(), Some("Git"));
        assert!(items[0].uuid().is_some());
        assert_eq!(
            items[0]
                .login
                .as_ref()
                .and_then(|login| login.username.as_deref()),
            Some("me")
        );
    }
}
