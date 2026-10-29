//! Keeps a connection's own bearer token out of what a run reports. A script that holds its
//! token could print it into a progress message or a result, and a result is shown and stored;
//! the server masks it in the params of `run.*` calls before they are parsed.

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::api::ui::MASKED;

/// Masks the token one connection authenticated with. The whole token is matched; a partial
/// copy is not detected.
pub(super) struct TokenRedactor {
    token: Zeroizing<String>,
}

impl TokenRedactor {
    /// `None` for an empty token, which would match everywhere.
    pub(super) fn new(token: Zeroizing<String>) -> Option<Self> {
        (!token.is_empty()).then_some(Self { token })
    }

    /// Replaces every occurrence of the token inside the string values of `params`, at any
    /// depth. Object keys are left alone.
    pub(super) fn scrub(&self, params: &mut Value) {
        match params {
            Value::String(text) if text.contains(self.token.as_str()) => {
                let masked = text.replace(self.token.as_str(), MASKED);
                // The copy that held the token is wiped.
                std::mem::replace(text, masked).zeroize();
            }
            Value::Array(items) => items.iter_mut().for_each(|item| self.scrub(item)),
            Value::Object(fields) => fields.values_mut().for_each(|field| self.scrub(field)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const TOKEN: &str = "tok-0123456789abcdef";

    fn redactor() -> TokenRedactor {
        TokenRedactor::new(Zeroizing::new(TOKEN.to_owned())).expect("a redactor")
    }

    #[test]
    fn the_token_inside_every_text_of_a_result_and_a_progress_is_masked() {
        let mut result = json!({
            "summary": format!("key {TOKEN}"),
            "rows": [{ "label": format!("{TOKEN} label"), "value": format!("v {TOKEN}") }],
            "sections": [{
                "title": format!("t {TOKEN}"),
                "text": format!("a {TOKEN}\nb {TOKEN}"),
                "rows": [{ "label": TOKEN, "value": format!("{TOKEN}{TOKEN}") }],
                "monospace": true,
            }],
        });
        let mut progress = json!({ "fraction": 0.5, "message": format!("x{TOKEN}y") });

        redactor().scrub(&mut result);
        redactor().scrub(&mut progress);

        assert_eq!(
            result,
            json!({
                "summary": "key <secret>",
                "rows": [{ "label": "<secret> label", "value": "v <secret>" }],
                "sections": [{
                    "title": "t <secret>",
                    "text": "a <secret>\nb <secret>",
                    "rows": [{ "label": "<secret>", "value": "<secret><secret>" }],
                    "monospace": true,
                }],
            })
        );
        assert_eq!(
            progress,
            json!({ "fraction": 0.5, "message": "x<secret>y" })
        );
    }

    #[test]
    fn numbers_flags_and_object_keys_are_untouched() {
        let mut params = json!({ TOKEN: 1, "flag": true, "none": null, "n": 2.5 });
        let before = params.clone();

        redactor().scrub(&mut params);

        assert_eq!(params, before);
    }

    #[test]
    fn text_without_the_token_and_a_partial_copy_stay_as_they_are() {
        let mut params = json!({ "a": "no secret here", "b": &TOKEN[..10] });
        let before = params.clone();

        redactor().scrub(&mut params);

        assert_eq!(params, before);
    }

    #[test]
    fn an_empty_token_gives_no_redactor() {
        assert!(TokenRedactor::new(Zeroizing::new(String::new())).is_none());
    }
}
