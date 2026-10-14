//! The control-connection reply grammar (RFC 959 section 4.2) and the reply texts the client
//! reads numbers or paths from (`PASV`, `EPSV`, `PWD`/`MKD`, `SIZE`).
//!
//! Every reply comes from the server and is untrusted: lines, replies and the number of lines
//! are bounded, and a malformed reply is an error rather than a guess. Self-contained (std
//! only), so the fuzz crate compiles it in by `#[path]`.

use std::fmt;

/// Longest reply line, in bytes (without the line end).
pub const MAX_LINE_BYTES: usize = 8 * 1024;
/// Largest reply (all lines together).
pub const MAX_REPLY_BYTES: usize = 64 * 1024;
/// Most lines in one multi-line reply.
pub const MAX_REPLY_LINES: usize = 1024;

/// One complete reply: the three-digit code and the text of each line without it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    /// The first line's text after the code, then the inner lines as sent, then the last
    /// line's text after the code (for a multi-line reply).
    pub lines: Vec<String>,
}

impl Reply {
    /// `1xx`: more replies follow (a transfer is starting).
    pub fn is_preliminary(&self) -> bool {
        self.code / 100 == 1
    }

    /// `2xx`: done.
    pub fn is_positive(&self) -> bool {
        self.code / 100 == 2
    }

    /// The text of the first line.
    pub fn first(&self) -> &str {
        self.lines.first().map_or("", String::as_str)
    }

    /// Every line joined by spaces, with control characters replaced, safe to show.
    pub fn text(&self) -> String {
        self.lines
            .iter()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .map(|c| if c.is_control() { '\u{fffd}' } else { c })
            .collect()
    }
}

/// Why the reply stream cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyError {
    LineTooLong,
    TooLarge,
    /// A line that should start a reply does not start with a reply code.
    Malformed,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LineTooLong => "a reply line is too long",
            Self::TooLarge => "a reply is too large",
            Self::Malformed => "a reply does not start with a reply code",
        })
    }
}

impl std::error::Error for ReplyError {}

struct Partial {
    code: u16,
    lines: Vec<String>,
    bytes: usize,
}

/// Splits the control connection's bytes into replies. Feed received bytes with
/// [`extend`](Self::extend) and take replies with [`next_reply`](Self::next_reply); after an
/// error it stays failed.
#[derive(Default)]
pub struct ReplyDecoder {
    buf: Vec<u8>,
    partial: Option<Partial>,
    failed: Option<ReplyError>,
}

impl ReplyDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds received bytes. Fails when an unterminated line grows past [`MAX_LINE_BYTES`].
    pub fn extend(&mut self, bytes: &[u8]) -> Result<(), ReplyError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        self.buf.extend_from_slice(bytes);
        let tail = self
            .buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(self.buf.len(), |at| self.buf.len() - at - 1);
        if tail > MAX_LINE_BYTES {
            return Err(self.fail(ReplyError::LineTooLong));
        }
        Ok(())
    }

    /// Whether no received byte is waiting (a TLS handshake may only start then).
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty() && self.partial.is_none()
    }

    /// The next complete reply, `None` until enough bytes arrived.
    pub fn next_reply(&mut self) -> Result<Option<Reply>, ReplyError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        while let Some(at) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = self.buf.drain(..=at).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.len() > MAX_LINE_BYTES {
                return Err(self.fail(ReplyError::LineTooLong));
            }
            let line = String::from_utf8_lossy(&line).into_owned();
            match self.line(line) {
                Ok(Some(reply)) => return Ok(Some(reply)),
                Ok(None) => {}
                Err(err) => return Err(self.fail(err)),
            }
        }
        Ok(None)
    }

    fn fail(&mut self, err: ReplyError) -> ReplyError {
        self.failed = Some(err);
        self.buf.clear();
        self.partial = None;
        err
    }

    fn line(&mut self, line: String) -> Result<Option<Reply>, ReplyError> {
        let Some(partial) = &mut self.partial else {
            let (code, separator) = reply_code(&line).ok_or(ReplyError::Malformed)?;
            let text = line.get(4..).unwrap_or("").to_owned();
            if separator == b'-' {
                self.partial = Some(Partial {
                    code,
                    bytes: text.len(),
                    lines: vec![text],
                });
                return Ok(None);
            }
            return Ok(Some(Reply {
                code,
                lines: vec![text],
            }));
        };
        partial.bytes += line.len();
        if partial.bytes > MAX_REPLY_BYTES {
            return Err(ReplyError::TooLarge);
        }
        if partial.lines.len() >= MAX_REPLY_LINES {
            return Err(ReplyError::TooLarge);
        }
        let ends = matches!(reply_code(&line), Some((code, b' ')) if code == partial.code);
        if !ends {
            partial.lines.push(line);
            return Ok(None);
        }
        let text = line.get(4..).unwrap_or("").to_owned();
        let Partial {
            code, mut lines, ..
        } = self.partial.take().ok_or(ReplyError::Malformed)?;
        lines.push(text);
        Ok(Some(Reply { code, lines }))
    }
}

/// The code of a line that starts a reply (`ddd ` or `ddd-`, or just `ddd`) and its
/// separator (a space for a single-line or last line, `-` for the first of several).
fn reply_code(line: &str) -> Option<(u16, u8)> {
    let bytes = line.as_bytes();
    let digits = bytes.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) || !(b'1'..=b'5').contains(&digits[0]) {
        return None;
    }
    let separator = match bytes.get(3) {
        None => b' ',
        Some(&b' ') => b' ',
        Some(&b'-') => b'-',
        Some(_) => return None,
    };
    let code = digits
        .iter()
        .fold(0u16, |code, digit| code * 10 + u16::from(digit - b'0'));
    Some((code, separator))
}

/// The port of a `229 Entering Extended Passive Mode (|||port|)` reply (RFC 2428).
pub fn parse_epsv(text: &str) -> Option<u16> {
    let open = text.find('(')?;
    let inner = &text[open + 1..];
    let delimiter = inner.chars().next()?;
    if !('!'..='~').contains(&delimiter) || delimiter.is_ascii_digit() {
        return None;
    }
    let rest = inner.strip_prefix(delimiter)?;
    let rest = rest.strip_prefix(delimiter)?;
    let rest = rest.strip_prefix(delimiter)?;
    let end = rest.find(delimiter)?;
    let port = &rest[..end];
    if !rest[end + delimiter.len_utf8()..].starts_with(')') {
        return None;
    }
    parse_port(port)
}

/// The address and port of a `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)` reply.
pub fn parse_pasv(text: &str) -> Option<([u8; 4], u16)> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let numbers: &str = text[start..]
        .split(|c: char| !(c.is_ascii_digit() || c == ','))
        .next()?;
    let mut values = [0u8; 6];
    let mut parts = numbers.split(',');
    for value in &mut values {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        *value = part.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    let port = (u16::from(values[4]) << 8) | u16::from(values[5]);
    (port != 0).then_some(([values[0], values[1], values[2], values[3]], port))
}

/// The path of a `257 "path" created` reply (`""` inside it is one quote).
pub fn parse_quoted_path(text: &str) -> Option<String> {
    let rest = text.trim_start().strip_prefix('"')?;
    let mut path = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if chars.peek() == Some(&'"') {
                chars.next();
                path.push('"');
            } else {
                return (!path.is_empty()).then_some(path);
            }
        } else {
            path.push(c);
        }
    }
    None
}

/// The byte count of a `213 size` reply.
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(input: &[u8]) -> Result<Vec<Reply>, ReplyError> {
        let mut decoder = ReplyDecoder::new();
        decoder.extend(input)?;
        let mut replies = Vec::new();
        while let Some(reply) = decoder.next_reply()? {
            replies.push(reply);
        }
        Ok(replies)
    }

    #[test]
    fn single_and_multi_line_replies_are_split_whatever_the_chunking() {
        let input = b"220 Welcome\r\n211-Features:\r\n MLST type*;size*;\r\n211 End\r\n200\n";
        let whole = decode(input).expect("decodes");
        assert_eq!(
            whole,
            vec![
                Reply {
                    code: 220,
                    lines: vec!["Welcome".into()]
                },
                Reply {
                    code: 211,
                    lines: vec![
                        "Features:".into(),
                        " MLST type*;size*;".into(),
                        "End".into()
                    ]
                },
                Reply {
                    code: 200,
                    lines: vec![String::new()]
                },
            ]
        );
        let mut decoder = ReplyDecoder::new();
        let mut bytewise = Vec::new();
        for byte in input {
            decoder.extend(&[*byte]).expect("extend");
            while let Some(reply) = decoder.next_reply().expect("reply") {
                bytewise.push(reply);
            }
        }
        assert_eq!(bytewise, whole);
        assert!(decoder.is_empty());
    }

    #[test]
    fn an_inner_line_with_another_code_does_not_end_a_multi_line_reply() {
        let replies =
            decode(b"230-Hello\r\n230-still\r\n200 not the end\r\n230 Done\r\n").expect("ok");
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0].code, 230);
        assert_eq!(replies[0].text(), "Hello 230-still 200 not the end Done");
    }

    #[test]
    fn malformed_and_oversized_input_fails_and_stays_failed() {
        assert_eq!(decode(b"hello\r\n"), Err(ReplyError::Malformed));
        assert_eq!(decode(b"600 nope\r\n"), Err(ReplyError::Malformed));
        assert_eq!(decode(b"2000 nope\r\n"), Err(ReplyError::Malformed));
        let long = vec![b'a'; MAX_LINE_BYTES + 1];
        let mut decoder = ReplyDecoder::new();
        assert_eq!(decoder.extend(&long), Err(ReplyError::LineTooLong));
        assert_eq!(decoder.next_reply(), Err(ReplyError::LineTooLong));

        let mut many = b"211-start\r\n".to_vec();
        for _ in 0..MAX_REPLY_LINES {
            many.extend_from_slice(b" x\r\n");
        }
        assert_eq!(decode(&many), Err(ReplyError::TooLarge));
    }

    #[test]
    fn reply_texts_are_parsed_strictly() {
        assert_eq!(
            parse_epsv("Entering Extended Passive Mode (|||6446|)"),
            Some(6446)
        );
        assert_eq!(parse_epsv("ok (!!!21!)"), Some(21));
        assert_eq!(parse_epsv("(|||0|)"), None);
        assert_eq!(parse_epsv("(|||70000|)"), None);
        assert_eq!(parse_epsv("(||6446|)"), None);
        assert_eq!(parse_epsv("(|||6446|"), None);

        assert_eq!(
            parse_pasv("Entering Passive Mode (192,168,1,2,195,80)."),
            Some(([192, 168, 1, 2], 195 * 256 + 80))
        );
        assert_eq!(parse_pasv("=127,0,0,1,4,1"), Some(([127, 0, 0, 1], 1025)));
        assert_eq!(parse_pasv("(1,2,3,4,5)"), None);
        assert_eq!(parse_pasv("(1,2,3,4,5,6,7)"), None);
        assert_eq!(parse_pasv("(256,2,3,4,5,6)"), None);
        assert_eq!(parse_pasv("(1,2,3,4,0,0)"), None);

        assert_eq!(
            parse_quoted_path("\"/home/a\" is current"),
            Some("/home/a".into())
        );
        assert_eq!(
            parse_quoted_path("\"/x\"\"y\" created"),
            Some("/x\"y".into())
        );
        assert_eq!(parse_quoted_path("\"unterminated"), None);
        assert_eq!(parse_quoted_path("no quotes"), None);

        assert_eq!(parse_size(" 1234 "), Some(1234));
        assert_eq!(parse_size("-1"), None);
        assert_eq!(parse_size("99999999999999999999999"), None);
    }

    #[test]
    fn reply_text_is_safe_to_show() {
        let reply = Reply {
            code: 550,
            lines: vec!["bad\u{1b}[2Jname".into()],
        };
        assert!(!reply.text().chars().any(char::is_control));
    }
}
