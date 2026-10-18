use crate::error::{ImportError, Result};

/// Most forwards one session may list.
const MAX_FORWARDS: usize = 1024;
const MAX_ADDRESS_BYTES: usize = 255;
const MAX_SERVICE_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    /// Listen locally, connect to the destination from the server.
    Local,
    /// Listen on the server, connect to the destination from here.
    Remote,
    /// Local SOCKS proxy; has no destination.
    Dynamic,
}

/// A port as PuTTY writes it: a number, or (destinations only) a service name such as `http`
/// that PuTTY resolves when it connects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardPort {
    Number(u16),
    Service(String),
}

impl ForwardPort {
    fn parse(text: &str, allow_service: bool) -> Option<Self> {
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
            return text
                .parse()
                .ok()
                .filter(|port| *port != 0)
                .map(Self::Number);
        }
        let mut bytes = text.bytes();
        let service = allow_service
            && text.len() <= MAX_SERVICE_BYTES
            && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        service.then(|| Self::Service(text.to_owned()))
    }
}

/// One entry of PuTTY's `PortForwardings` setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortForward {
    pub kind: ForwardKind,
    /// The interface to listen on; `None` is PuTTY's default.
    pub bind_address: Option<String>,
    pub source_port: u16,
    /// Host and port to connect to; `None` for [`ForwardKind::Dynamic`].
    pub destination: Option<(String, ForwardPort)>,
}

impl PortForward {
    /// Parses the `PortForwardings` value of a session.
    ///
    /// Grammar (PuTTY `settings.c`, `wmap`/`gppmap`): comma-separated `key=value` entries;
    /// `\` escapes the next character, which is how `=`, `,` and `\` appear inside a part.
    /// - `L[bind:]port=host:port` local forward, `R[bind:]port=host:port` remote forward;
    /// - `D[bind:]port` dynamic forward, written with no value (older files and PuTTY's
    ///   in-memory form also use `L[bind:]port=D`);
    /// - any key may start with the address family `A`, `4` or `6`, which is read and ignored;
    /// - a destination port may be a service name, kept as [`ForwardPort::Service`].
    ///
    /// Any entry that does not fit is an error naming the problem, never silently dropped.
    pub fn parse_list(text: &str) -> Result<Vec<Self>> {
        let mut forwards = Vec::new();
        for entry in EntryReader::new(text) {
            if forwards.len() >= MAX_FORWARDS {
                return Err(bad("too many port forwards"));
            }
            forwards.push(Self::from_entry(&entry?)?);
        }
        Ok(forwards)
    }

    fn from_entry(entry: &Entry) -> Result<Self> {
        let key = entry
            .key
            .strip_prefix(['A', '4', '6'])
            .unwrap_or(&entry.key);
        let mut key = key.chars();
        let letter = key.next();
        let (bind_address, source_port) = split_endpoint(key.as_str(), "source", false)?;
        let ForwardPort::Number(source_port) = source_port else {
            return Err(bad("a forward source port is not valid"));
        };
        let value = entry.value.as_deref().unwrap_or("");
        let (kind, destination) = match (letter, value) {
            (Some('D'), "") | (Some('L'), "D") => (ForwardKind::Dynamic, None),
            (Some('D'), _) => return Err(bad("a dynamic forward has a destination")),
            (Some(letter @ ('L' | 'R')), value) => {
                let (host, port) = split_endpoint(value, "destination", true)?;
                let host = host.ok_or_else(|| bad("a forward has no destination host"))?;
                let kind = if letter == 'L' {
                    ForwardKind::Local
                } else {
                    ForwardKind::Remote
                };
                (kind, Some((host, port)))
            }
            _ => return Err(bad("a forward is not local, remote or dynamic")),
        };
        Ok(Self {
            kind,
            bind_address,
            source_port,
            destination,
        })
    }
}

fn bad(reason: &str) -> ImportError {
    ImportError::Invalid(format!("PortForwardings: {reason}"))
}

/// `[address:]port`, the address optionally in `[]` (IPv6). The port is 1-65535, or a service
/// name where `allow_service` is set.
fn split_endpoint(
    text: &str,
    what: &str,
    allow_service: bool,
) -> Result<(Option<String>, ForwardPort)> {
    let (address, port) = match text.rsplit_once(':') {
        Some((address, port)) => (Some(address), port),
        None => (None, text),
    };
    let port = ForwardPort::parse(port, allow_service)
        .ok_or_else(|| bad(&format!("a forward {what} port is not valid")))?;
    let address = address
        .map(|address| {
            let address = address
                .strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(address);
            let valid = !address.is_empty()
                && address.len() <= MAX_ADDRESS_BYTES
                && !address.chars().any(|c| c.is_whitespace() || c.is_control());
            valid
                .then(|| address.to_owned())
                .ok_or_else(|| bad(&format!("a forward {what} address is not valid")))
        })
        .transpose()?;
    Ok((address, port))
}

struct Entry {
    key: String,
    value: Option<String>,
}

/// Splits the list on unescaped commas and each entry on its first unescaped `=`.
struct EntryReader<'a> {
    chars: std::str::Chars<'a>,
    done: bool,
}

impl<'a> EntryReader<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            chars: text.chars(),
            done: text.is_empty(),
        }
    }
}

impl Iterator for EntryReader<'_> {
    type Item = Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut key = String::new();
        let mut value: Option<String> = None;
        loop {
            let c = match self.chars.next() {
                None => {
                    self.done = true;
                    // A trailing comma ends the list; it is not an empty entry.
                    if key.is_empty() && value.is_none() {
                        return None;
                    }
                    break;
                }
                Some(',') => break,
                Some('\\') => match self.chars.next() {
                    Some(escaped) => Some(escaped),
                    None => {
                        self.done = true;
                        return Some(Err(bad("an entry ends in a lone backslash")));
                    }
                },
                Some('=') if value.is_none() => {
                    value = Some(String::new());
                    None
                }
                Some(c) => Some(c),
            };
            if let Some(c) = c {
                value.as_mut().unwrap_or(&mut key).push(c);
            }
        }
        Some(Ok(Entry { key, value }))
    }
}
