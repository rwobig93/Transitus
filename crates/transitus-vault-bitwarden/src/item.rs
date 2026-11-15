//! The parts of the CLI's JSON this source reads, and checks on what goes into argv.
//!
//! `bw get item` and `bw list items` print whole items, secrets included. Only the fields
//! named here are deserialized; serde skips the rest without keeping them.

use serde::{Deserialize, Deserializer};
use transitus_vault::{CustomField, ExternalDetails};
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
    #[serde(default, deserialize_with = "text_fields")]
    pub fields: Vec<CustomField>,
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
    #[serde(default)]
    pub uris: Option<Vec<LoginUri>>,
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
    #[serde(default, deserialize_with = "text_fields")]
    pub fields: Vec<CustomField>,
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
    #[serde(default)]
    pub uris: Option<Vec<LoginUri>>,
}

/// One entry of a login's `uris`.
#[derive(Deserialize)]
pub(crate) struct LoginUri {
    #[serde(default)]
    pub uri: Option<String>,
}

/// Item field `type` of a plain text field. Hidden (1), boolean (2) and linked (3) fields
/// are never kept.
const TEXT_FIELD: u8 = 0;

/// A field value as the CLI prints it; zeroized on drop so a hidden field's value, which
/// serde has to read before the field's type is known when `value` comes first, does not
/// stay in memory.
struct FieldValue(String);

impl Drop for FieldValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'de> Deserialize<'de> for FieldValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

#[derive(Deserialize)]
struct RawField {
    #[serde(rename = "type", default)]
    kind: Option<u8>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<FieldValue>,
}

/// The text fields of an item; every other type is dropped, value included.
fn text_fields<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<CustomField>, D::Error> {
    let raw = Option::<Vec<RawField>>::deserialize(deserializer)?.unwrap_or_default();
    Ok(raw
        .into_iter()
        .filter(|field| field.kind == Some(TEXT_FIELD))
        .filter_map(|field| {
            let name = field.name?;
            let value = field.value.as_ref()?.0.clone();
            Some(CustomField::new(name, value))
        })
        .collect())
}

/// The host (first non-empty URI) and text fields of an item.
pub(crate) fn details(uris: Option<Vec<LoginUri>>, fields: Vec<CustomField>) -> ExternalDetails {
    let uri = uris
        .into_iter()
        .flatten()
        .filter_map(|login_uri| login_uri.uri)
        .find(|uri| !uri.trim().is_empty());
    ExternalDetails::collect(uri.as_deref(), fields)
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
    #[test]
    fn only_text_fields_and_the_first_uri_are_kept() {
        let json = br#"{"id":"0b6a2a8e-3d0f-4b0e-9a55-1c2d3e4f5a6b","type":1,
            "login":{"username":"me","password":"pw","uris":[{"uri":" "},{"uri":"https://a.example"},{"uri":"https://b.example"}]},
            "fields":[
              {"name":"env","value":"prod","type":0},
              {"value":"HIDDEN-SENTINEL","name":"token","type":1},
              {"name":"flag","value":"true","type":2},
              {"name":"linked","value":null,"type":3},
              {"name":"untyped","value":"x"}]}"#;
        let mut fetched: FetchedItem = serde_json::from_slice(json).expect("parse");
        assert_eq!(fetched.fields.len(), 1);
        assert_eq!(fetched.fields[0].name, "env");
        assert_eq!(fetched.fields[0].value, "prod");
        assert!(!format!("{:?}", fetched.fields).contains("HIDDEN-SENTINEL"));
        assert!(
            fetched
                .fields
                .iter()
                .all(|field| field.value != "HIDDEN-SENTINEL" && field.name != "token")
        );
        let uris = fetched.login.as_mut().expect("login").uris.take();
        let details = details(uris, fetched.fields.clone());
        assert_eq!(details.host.as_deref(), Some("https://a.example"));
    }

    #[test]
    fn missing_fields_and_uris_are_fine() {
        let json = br#"{"id":"0b6a2a8e-3d0f-4b0e-9a55-1c2d3e4f5a6b","type":1,
            "login":{"username":"me","password":"pw"},"fields":null}"#;
        let fetched: FetchedItem = serde_json::from_slice(json).expect("parse");
        assert!(fetched.fields.is_empty());
        let bare = br#"[{"id":"0b6a2a8e-3d0f-4b0e-9a55-1c2d3e4f5a6b","type":1}]"#;
        let listed: Vec<ListedItem> = serde_json::from_slice(bare).expect("parse");
        assert!(listed[0].fields.is_empty());
        assert_eq!(details(None, Vec::new()), ExternalDetails::default());
    }
}
