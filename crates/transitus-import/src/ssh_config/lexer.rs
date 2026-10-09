use crate::error::{ImportError, Result};

/// Longest line read, in bytes. `ssh` itself stops far below this on real configs.
pub(super) const MAX_LINE_LEN: usize = 16 * 1024;
const MAX_KEYWORD_LEN: usize = 64;

fn invalid(line: usize, why: &str) -> ImportError {
    ImportError::Invalid(format!("line {line}: {why}"))
}

fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r')
}

/// One configuration line: a keyword and its arguments.
#[derive(Clone, Debug)]
pub(super) struct Directive {
    /// The keyword as typed, which is all a report may say about a setting.
    pub(super) name: String,
    /// The keyword in lower case; `ssh_config` keywords ignore case.
    pub(super) keyword: String,
    pub(super) args: Vec<String>,
}

impl Directive {
    /// The only argument, or `None` when there are none or several.
    pub(super) fn single(&self) -> Option<&str> {
        match self.args.as_slice() {
            [only] => Some(only),
            _ => None,
        }
    }
}

/// Reads the lines of `ssh_config` text, the way `ssh` splits them: a keyword, then `=` or
/// blanks, then arguments that may be quoted and may carry backslash escapes. A `#` at the
/// start of a line or of an argument starts a comment.
pub(super) struct Lexer;

impl Lexer {
    /// Every directive of `bytes`. `remaining` is how many more directives the import may
    /// read, shared across included files; reading one more than that fails.
    pub(super) fn directives(bytes: &[u8], remaining: &mut usize) -> Result<Vec<Directive>> {
        if bytes.contains(&0) {
            return Err(ImportError::Invalid(
                "the file is not a text file".to_owned(),
            ));
        }
        let mut directives = Vec::new();
        for (index, raw) in bytes.split(|&b| b == b'\n').enumerate() {
            let number = index + 1;
            if raw.len() > MAX_LINE_LEN {
                return Err(invalid(
                    number,
                    &format!("is longer than {MAX_LINE_LEN} bytes"),
                ));
            }
            let line = match std::str::from_utf8(raw) {
                Ok(line) => line,
                // Old comments are often Latin-1; code is not.
                Err(_) if Self::is_comment_bytes(raw) => continue,
                Err(_) => return Err(invalid(number, "is not valid UTF-8")),
            };
            let Some(directive) = Self::line(number, line)? else {
                continue;
            };
            *remaining = remaining.checked_sub(1).ok_or_else(|| {
                ImportError::Invalid("the file has too many directives".to_owned())
            })?;
            directives.push(directive);
        }
        Ok(directives)
    }

    fn is_comment_bytes(raw: &[u8]) -> bool {
        raw.iter()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\r'))
            .is_none_or(|&b| b == b'#')
    }

    fn line(number: usize, line: &str) -> Result<Option<Directive>> {
        let line = line.trim_start_matches(is_blank);
        if line.is_empty() || line.starts_with('#') {
            return Ok(None);
        }
        let end = line.find(|c| is_blank(c) || c == '=').unwrap_or(line.len());
        let name = &line[..end];
        if name.len() > MAX_KEYWORD_LEN || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(invalid(number, "does not start with a keyword"));
        }
        let rest = line[end..].trim_start_matches(is_blank);
        let rest = rest.strip_prefix('=').unwrap_or(rest);
        let args = Self::arguments(rest).map_err(|why| invalid(number, why))?;
        Ok(Some(Directive {
            name: name.to_owned(),
            keyword: name.to_ascii_lowercase(),
            args,
        }))
    }

    /// Splits arguments on blanks. Single or double quotes group blanks into an argument and
    /// may start in the middle of one; `\` before a quote, a backslash (or a blank outside
    /// quotes) stands for that character, and before anything else it is kept.
    fn arguments(text: &str) -> std::result::Result<Vec<String>, &'static str> {
        let mut args = Vec::new();
        let mut current = String::new();
        let mut started = false;
        let mut quote: Option<char> = None;
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    match chars.peek() {
                        Some(&next)
                            if matches!(next, '\'' | '"' | '\\')
                                || (quote.is_none() && next == ' ') =>
                        {
                            current.push(next);
                            chars.next();
                        }
                        _ => current.push('\\'),
                    }
                    started = true;
                }
                '"' | '\'' => {
                    started = true;
                    match quote {
                        None => quote = Some(c),
                        Some(open) if open == c => quote = None,
                        Some(_) => current.push(c),
                    }
                }
                c if is_blank(c) && quote.is_none() => {
                    if started {
                        args.push(std::mem::take(&mut current));
                        started = false;
                    }
                }
                '#' if quote.is_none() && !started => break,
                c => {
                    current.push(c);
                    started = true;
                }
            }
        }
        if quote.is_some() {
            return Err("has a quote that is never closed");
        }
        if started {
            args.push(current);
        }
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Vec<Directive>> {
        Lexer::directives(text.as_bytes(), &mut 1000)
    }

    fn one(text: &str) -> (String, Vec<String>) {
        let mut all = read(text).expect("lexes");
        assert_eq!(all.len(), 1, "{text:?}");
        let directive = all.remove(0);
        (directive.keyword, directive.args)
    }

    #[test]
    fn keywords_ignore_case_and_take_blanks_or_an_equals_sign() {
        for text in ["Port 22", "port\t22", "PORT=22", "  Port = 22", "port =22"] {
            assert_eq!(
                one(text),
                ("port".to_owned(), vec!["22".to_owned()]),
                "{text}"
            );
        }
        let directive = &read("HostName x").unwrap()[0];
        assert_eq!(
            directive.name, "HostName",
            "the report keeps the typed name"
        );
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        assert!(read("# one\n\n   \t\n  # two\r\n").unwrap().is_empty());
        assert_eq!(one("Host a # trailing comment").1, ["a"]);
        assert_eq!(
            one("Host a#b").1,
            ["a#b"],
            "a hash inside an argument is text"
        );
    }

    #[test]
    fn quotes_and_escapes_group_arguments() {
        assert_eq!(one(r#"Host "a b" 'c d' e"#).1, ["a b", "c d", "e"]);
        assert_eq!(one(r#"Host a"b c"d"#).1, ["ab cd"]);
        assert_eq!(one(r#"Host a\ b"#).1, ["a b"]);
        assert_eq!(one(r#"Host "it's""#).1, ["it's"]);
        assert_eq!(one(r#"Host "say \"hi\"""#).1, [r#"say "hi""#]);
        assert_eq!(one(r"IdentityFile C:\Users\me\id").1, [r"C:\Users\me\id"]);
        assert_eq!(
            one(r#"Host "" x"#).1,
            ["", "x"],
            "an empty quoted argument counts"
        );
        assert_eq!(one("Host \"# not a comment\"").1, ["# not a comment"]);
    }

    #[test]
    fn an_unterminated_quote_names_the_line() {
        let error = read("Host a\nHostName \"b").unwrap_err().to_string();
        assert!(error.contains("line 2"), "{error}");
    }

    #[test]
    fn crlf_line_endings_read_like_lf() {
        let all = read("Host a\r\n  Port 2222\r\n").unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].args, ["2222"]);
    }

    #[test]
    fn text_that_is_not_a_config_is_refused() {
        assert!(read("keyword!! 1").is_err());
        assert!(read("{\"json\": 1}").is_err());
        assert!(read("a\0b").is_err());
        assert!(Lexer::directives(&[0xff, 0xfe, b'\n'], &mut 10).is_err());
        assert!(
            Lexer::directives(b"# caf\xe9\nPort 22\n", &mut 10).is_ok(),
            "a Latin-1 comment is fine"
        );
        assert!(read(&format!("{} 1", "k".repeat(65))).is_err());
    }

    #[test]
    fn lines_and_directive_counts_are_bounded() {
        let long = format!("# {}", "x".repeat(MAX_LINE_LEN));
        assert!(read(&long).is_err());
        let ok = format!("# {}", "x".repeat(MAX_LINE_LEN - 2));
        assert!(read(&ok).is_ok());
        let mut remaining = 2;
        assert!(Lexer::directives(b"A 1\nB 2\nC 3\n", &mut remaining).is_err());
        let mut remaining = 3;
        assert_eq!(
            Lexer::directives(b"A 1\nB 2\nC 3\n", &mut remaining)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(remaining, 0);
    }
}
