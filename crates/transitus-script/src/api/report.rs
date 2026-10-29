//! `run.set_progress` and `run.set_result`: how far a run is and what it found. The requests
//! are what a script sends; [`RunProgress`] and [`RunResult`] are the same data after cleaning,
//! masking and the limits, which is all a [`super::Host`] ever receives ([`RunUpdate`]).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::ApiError;
use super::ui::{MAX_MESSAGE, MAX_TITLE, PlainText};

/// The longest progress message, in characters.
pub const MAX_PROGRESS_MESSAGE: usize = 200;
/// The longest result summary, in characters.
pub const MAX_SUMMARY: usize = MAX_MESSAGE;
/// The most rows in a result, and the most rows in one section.
pub const MAX_ROWS: usize = 40;
/// The longest row label, in characters.
pub const MAX_ROW_LABEL: usize = 80;
/// The longest row value, in characters.
pub const MAX_ROW_VALUE: usize = 1000;
/// The most sections in a result.
pub const MAX_SECTIONS: usize = 16;
/// The longest section title, in characters.
pub const MAX_SECTION_TITLE: usize = MAX_TITLE;
/// The longest section text, in characters.
pub const MAX_SECTION_TEXT: usize = 65_536;
/// The most characters all the texts of one result may hold together.
pub const MAX_RESULT_CHARS: usize = 262_144;

/// How far the calling run is. Needs no scope. Each call replaces the previous one; a caller
/// that is not a Transitus run is accepted and nothing is shown.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetProgressRequest {
    /// How much of the work is done, from 0.0 to 1.0; absent when the run cannot tell, which
    /// shows it as working.
    #[serde(default)]
    pub fraction: Option<f64>,
    /// What the run is doing now, on one line of at most 200 characters; line breaks and
    /// control characters are removed.
    #[serde(default)]
    pub message: Option<String>,
}

/// What the calling run found. Needs no scope. Each call replaces the previous one; a caller
/// that is not a Transitus run is accepted and nothing is shown.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetResultRequest {
    /// How the run went; absent leaves it to the outcome of the run.
    #[serde(default)]
    pub status: Option<ResultStatus>,
    /// A short account of the result, up to 4000 characters; line breaks are kept.
    #[serde(default)]
    pub summary: Option<String>,
    /// Label and value pairs shown as a table, up to 40.
    #[serde(default)]
    pub rows: Vec<ResultRow>,
    /// Titled blocks of text or rows shown below the table, up to 16.
    #[serde(default)]
    pub sections: Vec<ResultSection>,
}

/// How a run went, as the result shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Success,
    Warning,
    Error,
    Info,
}

/// One line of a result table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultRow {
    /// Up to 80 characters on one line.
    pub label: String,
    /// Up to 1000 characters on one line.
    pub value: String,
}

/// A titled block of a result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultSection {
    /// Up to 120 characters on one line.
    pub title: String,
    /// Free text, up to 65536 characters; line breaks and tabs are kept.
    #[serde(default)]
    pub text: Option<String>,
    /// Label and value pairs, up to 40.
    #[serde(default)]
    pub rows: Vec<ResultRow>,
    /// True to show the text in a fixed-width font, for command output.
    #[serde(default)]
    pub monospace: bool,
}

/// A [`SetProgressRequest`] that passed the rules.
#[derive(Clone, Debug, PartialEq)]
pub struct RunProgress {
    pub fraction: Option<f32>,
    pub message: Option<String>,
}

impl RunProgress {
    /// Validates `request`; `mask` hides what must not be shown, like a secret.
    pub fn from_request(
        request: SetProgressRequest,
        mask: impl Fn(&str) -> String,
    ) -> Result<Self, ApiError> {
        let fraction = match request.fraction {
            Some(fraction) if !(0.0..=1.0).contains(&fraction) => {
                return Err(ApiError::invalid(
                    "fraction must be a number from 0.0 to 1.0",
                ));
            }
            Some(fraction) => Some(fraction as f32),
            None => None,
        };
        let message = request
            .message
            .map(|text| {
                let text = mask(&PlainText::clean(&text, false));
                PlainText::check_len("message", &text, MAX_PROGRESS_MESSAGE).map(|()| text)
            })
            .transpose()?;
        Ok(Self { fraction, message })
    }
}

/// A [`SetResultRequest`] that passed the rules.
#[derive(Clone, Debug, PartialEq)]
pub struct RunResult {
    pub status: Option<ResultStatus>,
    pub summary: Option<String>,
    pub rows: Vec<ResultRow>,
    pub sections: Vec<ResultSection>,
}

impl RunResult {
    /// Validates `request`; `mask` hides what must not be shown, like a secret.
    pub fn from_request(
        request: SetResultRequest,
        mask: impl Fn(&str) -> String,
    ) -> Result<Self, ApiError> {
        let mut texts = ResultTexts {
            mask: &mask,
            chars: 0,
        };
        let summary = request
            .summary
            .map(|text| texts.take("summary", &text, true, MAX_SUMMARY))
            .transpose()?;
        let rows = texts.rows("rows", request.rows)?;
        if request.sections.len() > MAX_SECTIONS {
            return Err(ApiError::invalid(format!(
                "sections holds more than {MAX_SECTIONS} sections"
            )));
        }
        let sections = request
            .sections
            .into_iter()
            .map(|section| {
                Ok(ResultSection {
                    title: texts.take("section title", &section.title, false, MAX_SECTION_TITLE)?,
                    text: section
                        .text
                        .map(|text| texts.take("section text", &text, true, MAX_SECTION_TEXT))
                        .transpose()?,
                    rows: texts.rows("section rows", section.rows)?,
                    monospace: section.monospace,
                })
            })
            .collect::<Result<_, ApiError>>()?;
        Ok(Self {
            status: request.status,
            summary,
            rows,
            sections,
        })
    }
}

/// What a run reported, handed to [`super::Host::run_update`].
#[derive(Clone, Debug, PartialEq)]
pub enum RunUpdate {
    Progress(RunProgress),
    Result(RunResult),
}

/// Cleans, masks and counts the texts of one result.
struct ResultTexts<'a> {
    mask: &'a dyn Fn(&str) -> String,
    chars: usize,
}

impl ResultTexts<'_> {
    /// `raw` cleaned, masked and checked against `max` and the total.
    fn take(
        &mut self,
        what: &str,
        raw: &str,
        multiline: bool,
        max: usize,
    ) -> Result<String, ApiError> {
        let text = (self.mask)(&PlainText::clean(raw, multiline));
        PlainText::check_len(what, &text, max)?;
        self.chars += text.chars().count();
        if self.chars > MAX_RESULT_CHARS {
            return Err(ApiError::invalid(format!(
                "the result holds more than {MAX_RESULT_CHARS} characters"
            )));
        }
        Ok(text)
    }

    fn rows(&mut self, what: &str, rows: Vec<ResultRow>) -> Result<Vec<ResultRow>, ApiError> {
        if rows.len() > MAX_ROWS {
            return Err(ApiError::invalid(format!(
                "{what} holds more than {MAX_ROWS} rows"
            )));
        }
        rows.into_iter()
            .map(|row| {
                Ok(ResultRow {
                    label: self.take("row label", &row.label, false, MAX_ROW_LABEL)?,
                    value: self.take("row value", &row.value, false, MAX_ROW_VALUE)?,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::api::{ErrorKind, Request, SecretHandle};

    fn identity(text: &str) -> String {
        text.to_owned()
    }

    fn progress(params: Value) -> Result<RunProgress, ApiError> {
        RunProgress::from_request(serde_json::from_value(params).expect("params"), identity)
    }

    fn result(params: Value) -> Result<RunResult, ApiError> {
        RunResult::from_request(serde_json::from_value(params).expect("params"), identity)
    }

    fn refused(outcome: Result<impl std::fmt::Debug, ApiError>, field: &str, limit: usize) {
        let err = outcome.expect_err("refused");
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
        assert!(err.message.contains(field), "{err}");
        assert!(err.message.contains(&limit.to_string()), "{err}");
    }

    fn row(label: &str, value: &str) -> Value {
        json!({ "label": label, "value": value })
    }

    #[test]
    fn the_fraction_is_a_finite_number_from_0_to_1_or_absent() {
        for good in [0.0, 1.0, 0.25] {
            let shown = progress(json!({ "fraction": good })).expect("accepted");
            assert_eq!(shown.fraction, Some(good as f32));
        }
        assert_eq!(progress(json!({})).expect("none").fraction, None);
        for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let request = SetProgressRequest {
                fraction: Some(bad),
                message: None,
            };
            let err = RunProgress::from_request(request, identity).expect_err("refused");
            assert!(err.message.contains("fraction"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_progress_message_is_one_line_of_at_most_200_characters() {
        let at_limit = "m".repeat(MAX_PROGRESS_MESSAGE);
        let shown = progress(json!({ "message": at_limit })).expect("at the limit");
        assert_eq!(shown.message.as_deref(), Some(at_limit.as_str()));

        refused(
            progress(json!({ "message": "m".repeat(MAX_PROGRESS_MESSAGE + 1) })),
            "message",
            MAX_PROGRESS_MESSAGE,
        );
        let cleaned = progress(json!({ "message": "a\nb\u{7}c\u{202e}d\te" })).expect("cleaned");
        assert_eq!(cleaned.message.as_deref(), Some("abcde"));
    }

    #[test]
    fn each_text_accepts_exactly_its_limit_and_refuses_one_more() {
        let limits = [
            ("summary", MAX_SUMMARY),
            ("row label", MAX_ROW_LABEL),
            ("row value", MAX_ROW_VALUE),
            ("section title", MAX_SECTION_TITLE),
            ("section text", MAX_SECTION_TEXT),
        ];
        let build = |what: &str, length: usize| {
            let text = "x".repeat(length);
            match what {
                "summary" => json!({ "summary": text }),
                "row label" => json!({ "rows": [row(&text, "v")] }),
                "row value" => json!({ "rows": [row("l", &text)] }),
                "section title" => json!({ "sections": [{ "title": text }] }),
                _ => json!({ "sections": [{ "title": "t", "text": text }] }),
            }
        };
        for (what, limit) in limits {
            result(build(what, limit)).unwrap_or_else(|err| panic!("{what} at the limit: {err}"));
            refused(result(build(what, limit + 1)), what, limit);
        }
    }

    #[test]
    fn rows_and_sections_are_counted_and_a_section_holds_its_own_rows() {
        let rows = |count: usize| vec![row("l", "v"); count];
        result(json!({ "rows": rows(MAX_ROWS) })).expect("rows at the limit");
        refused(
            result(json!({ "rows": rows(MAX_ROWS + 1) })),
            "rows",
            MAX_ROWS,
        );
        let section = |count: usize| json!({ "title": "t", "rows": rows(count) });
        result(json!({ "rows": rows(MAX_ROWS), "sections": [section(MAX_ROWS)] }))
            .expect("each list has its own count");
        refused(
            result(json!({ "sections": [section(MAX_ROWS + 1)] })),
            "section rows",
            MAX_ROWS,
        );
        let sections = vec![json!({ "title": "t" }); MAX_SECTIONS];
        result(json!({ "sections": sections })).expect("sections at the limit");
        let one_more = vec![json!({ "title": "t" }); MAX_SECTIONS + 1];
        refused(
            result(json!({ "sections": one_more })),
            "sections",
            MAX_SECTIONS,
        );
    }

    #[test]
    fn the_total_counts_every_text_of_the_result() {
        let section = json!({ "title": "t", "text": "x".repeat(MAX_SECTION_TEXT) });
        result(json!({ "sections": vec![section.clone(); 3] })).expect("under the total");
        let over = json!({ "summary": "s", "sections": vec![section; 4] });

        let err = result(over).expect_err("over the total");

        assert!(err.message.contains(&MAX_RESULT_CHARS.to_string()), "{err}");
    }

    #[test]
    fn controls_and_bidi_characters_go_and_only_multiline_text_keeps_line_breaks() {
        let shown = result(json!({
            "summary": "a\r\nb\u{7}\tc\u{202e}",
            "rows": [row("la\nbel", "va\u{85}lue")],
            "sections": [{ "title": "ti\ntle", "text": "x\ny\u{1b}z", "rows": [row("a\tb", "c")] }],
        }))
        .expect("cleaned");

        assert_eq!(shown.summary.as_deref(), Some("a\nb\tc"));
        assert_eq!(shown.rows[0].label, "label");
        assert_eq!(shown.rows[0].value, "value");
        assert_eq!(shown.sections[0].title, "title");
        assert_eq!(shown.sections[0].text.as_deref(), Some("x\nyz"));
        assert_eq!(shown.sections[0].rows[0].label, "ab");
    }

    #[test]
    fn the_mask_applies_to_every_text_and_the_limit_counts_the_masked_text() {
        let mask = |text: &str| text.replace("SECRET", "<secret>");
        let request: SetResultRequest = serde_json::from_value(json!({
            "summary": "SECRET",
            "rows": [row("SECRET", "SECRET")],
            "sections": [{ "title": "SECRET", "text": "SECRET", "rows": [row("SECRET", "SECRET")] }],
        }))
        .expect("params");

        let shown = RunResult::from_request(request, mask).expect("masked");

        let text = format!("{shown:?}");
        assert!(!text.contains("SECRET"), "{text}");
        assert_eq!(shown.summary.as_deref(), Some("<secret>"));

        // 1000 characters before the mask, 1002 after it.
        let value = format!("{}SECRET", "x".repeat(MAX_ROW_VALUE - 6));
        let request = SetResultRequest {
            rows: vec![ResultRow {
                label: "l".into(),
                value,
            }],
            ..SetResultRequest::default()
        };
        let err = RunResult::from_request(request, mask).expect_err("masked text is longer");
        assert!(err.message.contains("row value"), "{err}");
    }

    #[test]
    fn a_handle_shaped_text_is_masked_by_the_handle_mask() {
        let handle = format!("sec_{}", "ab".repeat(16));
        let request = SetResultRequest {
            summary: Some(format!("key {handle}")),
            rows: vec![ResultRow {
                label: handle.clone(),
                value: format!("v {handle}"),
            }],
            ..SetResultRequest::default()
        };

        let shown = RunResult::from_request(request, SecretHandle::mask_in).expect("masked");

        assert_eq!(shown.summary.as_deref(), Some("key <secret>"));
        assert_eq!(shown.rows[0].label, "<secret>");
        assert_eq!(shown.rows[0].value, "v <secret>");
    }

    #[test]
    fn unknown_fields_and_a_bad_status_are_refused() {
        for (method, params) in [
            ("run.set_progress", json!({ "fraction": 0.5, "extra": 1 })),
            ("run.set_result", json!({ "summary": "x", "extra": 1 })),
            (
                "run.set_result",
                json!({ "rows": [{ "label": "a", "value": "b", "x": 1 }] }),
            ),
            (
                "run.set_result",
                json!({ "sections": [{ "title": "a", "x": 1 }] }),
            ),
            ("run.set_result", json!({ "status": "great" })),
            ("run.set_result", json!({ "rows": [{ "label": "a" }] })),
        ] {
            assert!(
                Request::from_json(method, params.clone()).is_err(),
                "{params}"
            );
        }
        for status in ["success", "warning", "error", "info"] {
            let params = json!({ "status": status });
            assert!(
                Request::from_json("run.set_result", params).is_ok(),
                "{status}"
            );
        }
        assert!(Request::from_json("run.set_result", Value::Null).is_ok());
        assert!(Request::from_json("run.set_progress", Value::Null).is_ok());
    }

    #[test]
    fn both_methods_run_alone_so_calls_apply_in_order() {
        for method in ["run.set_progress", "run.set_result"] {
            let info = Request::method_info(method).expect(method);
            assert!(info.serial, "{method}");
        }
    }
}
