//! What is wrong with a TOML file, without its content. The errors of the `toml` crate quote the
//! offending line and value, which may hold something that must not reach a log, such as a port
//! knock sequence.

use std::fmt;

const EXPECTED: &str = ", expected ";

/// How serde names the kind of a value it did not expect.
const VALUE_KINDS: &[&str] = &[
    "boolean",
    "integer",
    "floating point",
    "character",
    "string",
    "byte array",
    "unit value",
    "Option value",
    "newtype struct",
    "sequence",
    "map",
    "enum",
    "unit variant",
    "newtype variant",
    "tuple variant",
    "struct variant",
];

/// The place and the reason of a [`toml::de::Error`]. Of the text of the file it holds field names
/// only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TomlProblem {
    /// Line and column, both one-based.
    place: Option<(usize, usize)>,
    reason: String,
}

impl TomlProblem {
    /// For `text` that does not parse as an untyped value or table. The parser words these errors
    /// from fixed grammar terms, so the reason is kept.
    pub(crate) fn syntax(err: &toml::de::Error, text: &str) -> Self {
        Self {
            place: err.span().map(|span| place_of(text, span.start)),
            reason: err.message().to_owned(),
        }
    }

    /// For a parsed value that does not match its type.
    pub(crate) fn mismatch(err: &toml::de::Error) -> Self {
        Self {
            place: None,
            reason: safe_reason(err.message()),
        }
    }

    /// The same problem in a text that was parsed with `chars` more characters in front of its
    /// first line.
    pub(crate) fn without_prefix(mut self, chars: usize) -> Self {
        if let Some((1, column)) = &mut self.place {
            *column = column.saturating_sub(chars).max(1);
        }
        self
    }
}

impl fmt::Display for TomlProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some((line, column)) = self.place {
            write!(f, "line {line}, column {column}: ")?;
        }
        f.write_str(&self.reason)
    }
}

fn place_of(text: &str, offset: usize) -> (usize, usize) {
    let before = String::from_utf8_lossy(&text.as_bytes()[..offset.min(text.len())]);
    let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
    (
        before.matches('\n').count() + 1,
        before[line_start..].chars().count() + 1,
    )
}

/// `message` without the value it is about.
fn safe_reason(message: &str) -> String {
    for problem in ["invalid type", "invalid value"] {
        if let Some(rest) = message
            .strip_prefix(problem)
            .and_then(|rest| rest.strip_prefix(": "))
        {
            // The last separator is the real one: the value comes first and may contain it too.
            return rest
                .rsplit_once(EXPECTED)
                .and_then(|(value, expected)| {
                    let kind = value.split(['`', '"']).next()?.trim_end();
                    VALUE_KINDS
                        .contains(&kind)
                        .then(|| format!("{problem}: {kind}{EXPECTED}{}", first_line(expected)))
                })
                .unwrap_or_else(|| "invalid value".to_owned());
        }
    }
    if message.starts_with("unknown variant ") {
        return match message.rsplit_once(EXPECTED) {
            Some((_, expected)) => format!("unknown variant{EXPECTED}{}", first_line(expected)),
            None => "invalid value".to_owned(),
        };
    }
    if ["missing field ", "unknown field ", "duplicate field "]
        .iter()
        .any(|start| message.starts_with(start))
    {
        return first_line(message).to_owned();
    }
    // The checks of the stored types quote what they refuse.
    let quote = ['`', '"'];
    match (message.find(quote), message.rfind(quote)) {
        (Some(start), Some(end)) => {
            first_line(&format!("{}...{}", &message[..start], &message[end + 1..])).to_owned()
        }
        _ => first_line(message).to_owned(),
    }
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[test]
    fn a_value_is_reduced_to_its_kind() {
        for (message, reason) in [
            (
                "invalid type: integer `7000`, expected a string",
                "invalid type: integer, expected a string",
            ),
            (
                "invalid type: string \"7000, expected `7001`\", expected u16",
                "invalid type: string, expected u16",
            ),
            (
                "invalid value: integer `70000`, expected u16",
                "invalid value: integer, expected u16",
            ),
            (
                "invalid type: sequence, expected a map",
                "invalid type: sequence, expected a map",
            ),
            (
                "invalid type: 7000 of something, expected u16",
                "invalid value",
            ),
            ("invalid value: integer `7000`", "invalid value"),
            (
                "unknown variant `7000, expected 7001\n7002`, expected `tcp` or `udp`",
                "unknown variant, expected `tcp` or `udp`",
            ),
            (
                "unknown variant `7000`, there are no variants",
                "invalid value",
            ),
            ("missing field `port`", "missing field `port`"),
            (
                "unknown field `prot`, expected `port`",
                "unknown field `prot`, expected `port`",
            ),
            (
                "unknown session color `70`00`: expected red or blue",
                "unknown session color ...: expected red or blue",
            ),
            ("the port is 0\nand more", "the port is 0"),
        ] {
            assert_eq!(safe_reason(message), reason, "{message}");
        }
    }

    #[test]
    fn the_messages_of_serde_have_the_expected_shape() {
        #[derive(Debug, Deserialize)]
        enum Kind {
            Tcp,
            Udp,
        }
        #[derive(Debug, Deserialize)]
        struct Step {
            #[serde(rename = "port")]
            _port: u16,
            #[serde(rename = "kind")]
            _kind: Kind,
        }
        assert_eq!(format!("{:?}{:?}", Kind::Tcp, Kind::Udp), "TcpUdp");
        for (text, reason) in [
            (
                "port = \"7000\"\nkind = \"Tcp\"",
                "invalid type: string, expected u16",
            ),
            (
                "port = 70000\nkind = \"Tcp\"",
                "invalid value: integer, expected u16",
            ),
            (
                "port = 1\nkind = \"7000\"",
                "unknown variant, expected `Tcp` or `Udp`",
            ),
            ("port = 1", "missing field `kind`"),
        ] {
            let value: toml::Value = toml::from_str(text).expect("toml");
            let err = value.try_into::<Step>().expect_err("does not fit");
            assert_eq!(TomlProblem::mismatch(&err).to_string(), reason);
        }
    }

    #[test]
    fn the_place_is_counted_in_lines_and_characters() {
        for (text, place) in [
            ("a = 1\nb = \"é\" x\n", "line 2, column 9: "),
            ("a = ", "line 1, column 5: "),
        ] {
            let err = toml::from_str::<toml::Value>(text).expect_err("broken");
            let shown = TomlProblem::syntax(&err, text).to_string();
            assert!(shown.starts_with(place), "{shown}");
        }
        assert_eq!(place_of("", 3), (1, 1));
    }

    #[test]
    fn a_prefix_moves_only_the_first_line() {
        let problem = |line| TomlProblem {
            place: Some((line, 15)),
            reason: "broken".to_owned(),
        };
        assert_eq!(
            problem(1).without_prefix(10).to_string(),
            "line 1, column 5: broken"
        );
        assert_eq!(
            problem(2).without_prefix(10).to_string(),
            "line 2, column 15: broken"
        );
    }
}
