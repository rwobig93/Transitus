//! Entry point of the `bitwarden_items` fuzz target: the CLI output and search text this source
//! parses, and what it derives from them.
//!
//! Input: one mode byte (modulo the number of readers) and the bytes the chosen reader gets.
//! None of the readers may panic, whatever a CLI (or something posing as one) prints.

use uuid::Uuid;

use crate::item::{self, FetchedItem, ListedItem, Status};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 5 {
        0 => {
            if let Ok(mut fetched) = serde_json::from_slice::<FetchedItem>(rest) {
                let _ = Uuid::try_parse(&fetched.id);
                let _ = fetched.is_login();
                if let Some(login) = fetched.login.as_mut() {
                    let _ = item::details(login.uris.take(), std::mem::take(&mut fetched.fields));
                }
            }
        }
        1 => {
            if let Ok(listed) = serde_json::from_slice::<Vec<ListedItem>>(rest) {
                for item in listed.into_iter().filter(ListedItem::is_login) {
                    let _ = item.uuid();
                    let uris = item.login.and_then(|login| login.uris);
                    let _ = item::details(uris, item.fields);
                }
            }
        }
        2 => drop(serde_json::from_slice::<Status>(rest)),
        3 => drop(item::session_key(rest)),
        _ => {
            if let Ok(query) = std::str::from_utf8(rest)
                && let Ok(Some(term)) = item::search_term(query)
            {
                assert!(!term.is_empty() && !term.starts_with('-'));
                assert!(term.chars().count() <= item::MAX_SEARCH_CHARS);
                assert!(!term.chars().any(char::is_control));
            }
        }
    }
}
