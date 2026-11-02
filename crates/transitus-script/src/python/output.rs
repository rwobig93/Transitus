use std::io::{BufRead, BufReader, ErrorKind, Read};

/// The longest line kept from the child's output; the rest of a longer line is dropped.
pub(super) const MAX_LINE_BYTES: usize = 16 * 1024;

/// What ends a line cut at [`MAX_LINE_BYTES`].
const TRUNCATED: &str = " [line truncated]";

/// The lines of a child's stdout or stderr, each at most [`MAX_LINE_BYTES`] (plus a marker),
/// decoded lossily, without the line break. A read error ends the stream.
pub(super) struct Lines<R> {
    reader: BufReader<R>,
}

impl<R: Read> Lines<R> {
    pub(super) fn new(stream: R) -> Self {
        Self {
            reader: BufReader::new(stream),
        }
    }
}

impl<R: Read> Iterator for Lines<R> {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let mut line = Vec::new();
        let mut truncated = false;
        loop {
            let buffer = match self.reader.fill_buf() {
                Ok(buffer) => buffer,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => &[],
            };
            if buffer.is_empty() {
                return (!line.is_empty() || truncated).then(|| finish(line, truncated));
            }
            let end = buffer.iter().position(|&b| b == b'\n');
            let chunk = &buffer[..end.unwrap_or(buffer.len())];
            let room = MAX_LINE_BYTES - line.len();
            truncated |= chunk.len() > room;
            line.extend_from_slice(&chunk[..chunk.len().min(room)]);
            let used = chunk.len() + usize::from(end.is_some());
            self.reader.consume(used);
            if end.is_some() {
                return Some(finish(line, truncated));
            }
        }
    }
}

fn finish(mut line: Vec<u8>, truncated: bool) -> String {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let mut text = String::from_utf8_lossy(&line).into_owned();
    if truncated {
        text.push_str(TRUNCATED);
    }
    text
}

/// What else a [`Redactor`] hides: the run's own mask, such as the script secrets the run read
/// or wrote through an API in this process.
pub(super) type LineMask<'a> = Box<dyn Fn(&str) -> String + 'a>;

/// Blanks the run's token out of output lines, in case a script prints it, and applies the
/// run's mask.
pub(super) struct Redactor<'a> {
    secrets: Vec<String>,
    mask: Option<LineMask<'a>>,
}

impl<'a> Redactor<'a> {
    pub(super) const MARK: &'static str = "[redacted]";

    /// Redacts `token` (`<id>.<secret>`) and its secret half on its own; nothing for `None`.
    pub(super) fn new(token: Option<&str>) -> Self {
        let secrets = token
            .into_iter()
            .flat_map(|token| [Some(token), token.split_once('.').map(|(_, secret)| secret)])
            .flatten()
            .filter(|secret| !secret.is_empty())
            .map(str::to_owned)
            .collect();
        Self {
            secrets,
            mask: None,
        }
    }

    /// The same redactor passing every line through `mask` after the token is blanked.
    #[must_use]
    pub(super) fn with_mask(mut self, mask: LineMask<'a>) -> Self {
        self.mask = Some(mask);
        self
    }

    pub(super) fn apply(&self, line: String) -> String {
        let line = self.secrets.iter().fold(line, |line, secret| {
            if line.contains(secret.as_str()) {
                line.replace(secret.as_str(), Self::MARK)
            } else {
                line
            }
        });
        match &self.mask {
            Some(mask) => mask(&line),
            None => line,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8]) -> Vec<String> {
        Lines::new(input).collect()
    }

    #[test]
    fn lines_split_on_newlines_and_drop_carriage_returns() {
        assert_eq!(lines(b"one\r\ntwo\n\nthree"), ["one", "two", "", "three"]);
        assert_eq!(lines(b""), Vec::<String>::new());
        assert_eq!(lines(b"bad \xff byte\n"), ["bad \u{fffd} byte"]);
    }

    #[test]
    fn a_long_line_is_cut_and_the_next_line_is_intact() {
        let mut input = vec![b'x'; MAX_LINE_BYTES * 3];
        input.extend_from_slice(b"\nnext\n");

        let out = lines(&input);

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), MAX_LINE_BYTES + TRUNCATED.len());
        assert!(out[0].ends_with(TRUNCATED));
        assert_eq!(out[1], "next");
    }

    #[test]
    fn the_token_and_its_secret_half_are_redacted() {
        let redactor = Redactor::new(Some("abcd.0123456789"));

        assert_eq!(
            redactor.apply("token=abcd.0123456789 secret=0123456789".into()),
            "token=[redacted] secret=[redacted]"
        );
        assert_eq!(redactor.apply("abcd".into()), "abcd");
        assert_eq!(Redactor::new(None).apply("x".into()), "x");
    }

    #[test]
    fn a_watched_script_secret_is_masked_in_stdout_and_stderr_lines() {
        let secrets = crate::host::RunSecrets::new();
        let run = crate::api::RunKey::generate();
        let value = crate::api::SecretValue::new(transitus_core::logging::Secret::new(
            "nbt_fixture".to_owned(),
        ));
        secrets.watch(&run, &value).expect("watched");
        let redactor = Redactor::new(Some("abcd.0123456789"))
            .with_mask(Box::new(|line| secrets.mask(&run, line)));

        assert_eq!(
            redactor.apply("Authorization: Bearer nbt_fixture".into()),
            "Authorization: Bearer <secret>"
        );
        assert_eq!(
            redactor.apply("Traceback: bad token 'nbt_fixture' (abcd.0123456789)".into()),
            "Traceback: bad token '<secret>' ([redacted])"
        );
    }
}
