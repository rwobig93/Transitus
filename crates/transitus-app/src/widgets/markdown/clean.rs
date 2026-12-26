//! Making text from outside safe to draw.

/// Text from outside, made safe to draw as it is: line breaks kept, tabs widened, every other
/// control character and every character that reorders text (bidirectional controls) dropped,
/// and cut to a size.
pub struct CleanText;

impl CleanText {
    /// Spaces a tab becomes.
    const TAB: &'static str = "    ";

    /// `raw` as plain text of at most `max_bytes` bytes, without space around it.
    pub fn clean(raw: &str, max_bytes: usize) -> String {
        Self::filter(raw, max_bytes).trim().to_owned()
    }

    /// Like [`Self::clean`], keeping the space around the text (a piece of a longer text).
    pub fn filter(raw: &str, max_bytes: usize) -> String {
        let mut out = String::with_capacity(raw.len().min(max_bytes));
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            let piece = match c {
                '\r' if chars.peek() == Some(&'\n') => continue,
                '\r' | '\n' => "\n",
                '\t' => Self::TAB,
                c if c.is_control() || Self::reorders(c) => continue,
                _ => {
                    if out.len() + c.len_utf8() > max_bytes {
                        break;
                    }
                    out.push(c);
                    continue;
                }
            };
            if out.len() + piece.len() > max_bytes {
                break;
            }
            out.push_str(piece);
        }
        out
    }

    /// Characters that change how the text around them is ordered or joined.
    fn reorders(c: char) -> bool {
        matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
    }
}
