//! Reader for the XML file of SecureCRT's "Export Settings" (Tools menu, SecureCRT 7.3 and newer;
//! 9.6 can export chosen folders and sessions and leave out passwords and user names).
//!
//! Sources, none of them an export captured from a real installation (no sample could be found
//! online): the XML that the public `moba2secure` generator writes for SecureCRT to import, the
//! `SCRT_2_SPUTTY.py` converter that reads real exports, and the sample in the Netcatty
//! SecureCRT reader's tests. Vendor pages only say that the export is one XML file.
//!
//! Grammar used: a root `<VanDyke>` (its `version` attribute is not checked) holds
//! `<key name="Sessions">`. Below it every `<key name="...">` is a folder, or a session when it
//! has a `Protocol Name` value. A key holds `<string name="...">text</string>` and
//! `<dword name="...">number</dword>` values with the same names as the `.ini` files, so the
//! entries feed the same mapping and unmapped report. A dword is plain decimal (the converter
//! reads ports with `int()` and compares `Is Session` with `"1"`); text with a leading zero is
//! refused, because the `.ini` files write eight hex digits and `00000016` must not be read as 16.
//!
//! Unverified: the element names of multi-string and binary values (any other named element is
//! kept as an opaque value and reported as unmapped), whether sessions ever hold nested keys
//! (refused), the names of the special keys (`__FolderData__` and `Default` are skipped like the
//! `.ini` files of those names), the dword encoding of values above the port range, and the
//! encoding declaration (UTF-8 is assumed).
//!
//! The parser is a pull parser (quick-xml), so nesting never recurses and nothing but the open
//! keys is held. A DTD is refused, so no entity beyond the five predefined ones and character
//! references can exist. Input size, element count, nesting, key count, values per key and text
//! length are all capped.

use std::collections::HashSet;

use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::reader::Reader;

use super::{
    Collector, DESCRIPTION_KEY, IniFile, MAX_DEPTH, MAX_KEYS, MAX_MULTI_ENTRIES, MAX_NAME_LEN,
    Value, invalid,
};
use crate::error::{ImportError, Result};

/// An export holds every session, so it is allowed to be larger than one session file.
pub(super) const MAX_XML_LEN: usize = 32 * 1024 * 1024;
const MAX_XML_ELEMENTS: usize = 2_000_000;
/// Root, `Sessions`, the folders, a session, a value and what an opaque value holds.
const MAX_XML_DEPTH: usize = MAX_DEPTH + 8;
const MAX_XML_TEXT_LEN: usize = 64 * 1024;
const ROOT_ELEMENT: &str = "VanDyke";
const KEY_ELEMENT: &str = "key";
const SESSIONS_KEY: &str = "Sessions";
const FOLDER_DATA_KEY: &str = "__FolderData__";
const DEFAULT_SESSION_KEY: &str = "Default";
const BOM: &str = "\u{feff}";

/// True when the bytes start (after a BOM and blanks) like an XML document; a session `.ini`
/// file always starts with a `T:"Name"=` line.
pub(super) fn looks_like_xml(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(BOM.as_bytes()).unwrap_or(bytes);
    bytes.trim_ascii_start().starts_with(b"<")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    Text,
    Dword,
    Binary,
    Multi,
}

impl ValueKind {
    fn of(element: &str) -> Self {
        match element {
            "string" => Self::Text,
            "dword" => Self::Dword,
            "binary" => Self::Binary,
            _ => Self::Multi,
        }
    }

    /// Whether the character data is read (the rest is validated and dropped).
    fn keeps_text(self) -> bool {
        matches!(self, Self::Text | Self::Dword)
    }
}

/// A `<key>` still open: its values so far and the names of the keys inside it.
struct KeyFrame {
    name: String,
    values: IniFile,
    children: HashSet<String>,
}

struct ValueFrame {
    kind: ValueKind,
    name: String,
    text: String,
    /// The lines of the description's multi-string; the others are validated and dropped.
    lines: Vec<String>,
}

/// An open element.
enum Open {
    Root,
    Key(KeyFrame),
    Value(ValueFrame),
    /// A `<string>` line of the description's multi-string.
    Line(String),
    /// Anything that is not imported: other top-level keys, special keys, what an opaque value
    /// holds. Only its nesting is tracked.
    Skipped,
}

/// Reads an export and adds every session to a [`Collector`].
pub(super) struct XmlExport<'a> {
    collector: &'a mut Collector,
    max_entries: usize,
    entries: usize,
    elements: usize,
    stack: Vec<Open>,
    sessions_seen: bool,
    finished: bool,
}

impl<'a> XmlExport<'a> {
    pub(super) fn new(collector: &'a mut Collector, max_entries: usize) -> Self {
        Self {
            collector,
            max_entries,
            entries: 0,
            elements: 0,
            stack: Vec::new(),
            sessions_seen: false,
            finished: false,
        }
    }

    pub(super) fn read(mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_XML_LEN {
            return Err(ImportError::TooLarge { limit: MAX_XML_LEN });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("not valid UTF-8 text"))?;
        let text = text.strip_prefix(BOM).unwrap_or(text);
        let mut reader = Reader::from_str(text);
        loop {
            // The parser's own message can quote input, so only the position is reported.
            let event = reader.read_event().map_err(|_| {
                invalid(format!(
                    "not well-formed XML near byte {}",
                    reader.error_position()
                ))
            })?;
            match event {
                Event::Start(element) => self.start(&element)?,
                Event::Empty(element) => {
                    self.start(&element)?;
                    self.end()?;
                }
                Event::End(_) => self.end()?,
                Event::Text(part) => self.text(&part.xml10_content())?,
                Event::CData(part) => self.text(&part.xml10_content())?,
                Event::GeneralRef(reference) => self.reference(&reference)?,
                Event::DocType(_) => return Err(invalid("a document type declaration")),
                Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
                Event::Eof => break,
            }
        }
        if !self.stack.is_empty() {
            return Err(invalid("the document ends inside an element (truncated)"));
        }
        if !self.sessions_seen {
            return Err(invalid(format!("no `{SESSIONS_KEY}` key in the export")));
        }
        Ok(())
    }

    fn start(&mut self, element: &BytesStart<'_>) -> Result<()> {
        self.elements += 1;
        if self.elements > MAX_XML_ELEMENTS {
            return Err(invalid("too many XML elements"));
        }
        if self.stack.len() >= MAX_XML_DEPTH {
            return Err(invalid("elements are nested too deeply"));
        }
        let tag = element.name();
        let tag = tag.as_ref();
        let open = match self.stack.last_mut() {
            None if self.finished => return Err(invalid("more than one root element")),
            None if tag != ROOT_ELEMENT => {
                return Err(invalid(format!(
                    "not a SecureCRT export: the root element is not `{ROOT_ELEMENT}`"
                )));
            }
            None => Open::Root,
            Some(Open::Root) => {
                if tag == KEY_ELEMENT && attribute(element)?.as_deref() == Some(SESSIONS_KEY) {
                    if self.sessions_seen {
                        return Err(invalid(format!("`{SESSIONS_KEY}` appears twice")));
                    }
                    self.sessions_seen = true;
                    Open::Key(KeyFrame::new(SESSIONS_KEY.to_owned()))
                } else {
                    Open::Skipped
                }
            }
            Some(Open::Key(parent)) => {
                let name = name(element)?;
                if tag != KEY_ELEMENT {
                    if parent.values.entries.len() >= MAX_KEYS {
                        return Err(invalid("too many keys"));
                    }
                    Open::Value(ValueFrame {
                        kind: ValueKind::of(tag),
                        name,
                        text: String::new(),
                        lines: Vec::new(),
                    })
                } else {
                    self.entries += 1;
                    if self.entries > self.max_entries {
                        return Err(invalid(format!(
                            "more than {} session keys and folders",
                            self.max_entries
                        )));
                    }
                    if !parent.children.insert(name.clone()) {
                        return Err(invalid(format!("`{name}` appears twice in one folder")));
                    }
                    if name == FOLDER_DATA_KEY || name == DEFAULT_SESSION_KEY {
                        Open::Skipped
                    } else {
                        Open::Key(KeyFrame::new(name))
                    }
                }
            }
            Some(Open::Value(value)) if value.kind.keeps_text() => {
                return Err(invalid("a value holds an element"));
            }
            Some(Open::Value(value))
                if value.kind == ValueKind::Multi
                    && value.name == DESCRIPTION_KEY
                    && tag == "string"
                    && value.lines.len() < MAX_MULTI_ENTRIES =>
            {
                Open::Line(String::new())
            }
            Some(Open::Value(_) | Open::Line(_) | Open::Skipped) => Open::Skipped,
        };
        self.stack.push(open);
        if self.key_depth() > MAX_DEPTH + 2 {
            return Err(invalid("folders are nested too deeply"));
        }
        Ok(())
    }

    fn end(&mut self) -> Result<()> {
        match self.stack.pop() {
            None => Err(invalid("an end tag without a start tag")),
            Some(Open::Root) => {
                self.finished = true;
                Ok(())
            }
            Some(Open::Skipped) => Ok(()),
            Some(Open::Value(value)) => self.finish_value(value),
            Some(Open::Line(line)) => {
                if let Some(Open::Value(value)) = self.stack.last_mut() {
                    value.lines.push(line);
                }
                Ok(())
            }
            Some(Open::Key(key)) => self.finish_key(key),
        }
    }

    fn finish_value(&mut self, frame: ValueFrame) -> Result<()> {
        let value = match frame.kind {
            ValueKind::Text => Value::Text(frame.text),
            ValueKind::Dword => Value::Dword(decimal_dword(&frame.name, &frame.text)?),
            ValueKind::Binary => Value::Binary,
            ValueKind::Multi => Value::Multi(frame.lines),
        };
        let Some(Open::Key(parent)) = self.stack.last_mut() else {
            return Err(invalid("a value outside a key"));
        };
        parent.values.push(frame.name, value);
        Ok(())
    }

    /// A key with a `Protocol Name` is a session; any other key is a folder and has nothing to add.
    fn finish_key(&mut self, key: KeyFrame) -> Result<()> {
        let is_sessions_key = matches!(self.stack.as_slice(), [Open::Root]);
        if is_sessions_key || key.values.get("Protocol Name").is_none() {
            return Ok(());
        }
        let path = self.folder_path();
        if !key.children.is_empty() {
            return Err(invalid(format!(
                "{}: a session holds another key",
                Collector::label(&path, &key.name)
            )));
        }
        key.values.check_unique()?;
        self.collector
            .add_ini(&path, Some(&key.name), &key.values)
            .map_err(|error| Collector::labelled(error, &path, &key.name))
    }

    /// Names of the open keys between `Sessions` and the one being closed.
    fn folder_path(&self) -> Vec<String> {
        self.stack
            .iter()
            .filter_map(|open| match open {
                Open::Key(key) => Some(key.name.clone()),
                _ => None,
            })
            .skip(1)
            .collect()
    }

    fn key_depth(&self) -> usize {
        self.stack
            .iter()
            .filter(|open| matches!(open, Open::Key(_)))
            .count()
    }

    fn text(&mut self, part: &str) -> Result<()> {
        match self.stack.last_mut() {
            Some(Open::Value(value)) if value.kind.keeps_text() => {
                if value.text.len() + part.len() > MAX_XML_TEXT_LEN {
                    return Err(invalid("a value is too long"));
                }
                value.text.push_str(part);
            }
            Some(Open::Line(line)) => {
                if line.len() + part.len() > MAX_XML_TEXT_LEN {
                    return Err(invalid("a value is too long"));
                }
                line.push_str(part);
            }
            None if !part.trim().is_empty() => return Err(invalid("text outside the root")),
            _ => {}
        }
        Ok(())
    }

    fn reference(&mut self, reference: &BytesRef<'_>) -> Result<()> {
        let character = reference
            .resolve_char_ref()
            .map_err(|_| invalid("an invalid character reference"))?;
        match character {
            Some(character) => self.text(character.encode_utf8(&mut [0; 4])),
            None => match resolve_predefined_entity(reference) {
                Some(replacement) => self.text(replacement),
                None => Err(invalid("an entity that is not predefined")),
            },
        }
    }
}

impl KeyFrame {
    fn new(name: String) -> Self {
        Self {
            name,
            values: IniFile {
                entries: Vec::new(),
            },
            children: HashSet::new(),
        }
    }
}

/// The `name` attribute, if the element has one.
fn attribute(element: &BytesStart<'_>) -> Result<Option<String>> {
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|_| invalid("an invalid attribute"))?;
        if attribute.key.as_ref() == "name" {
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|_| invalid("an invalid attribute value"))?;
            return Ok(Some(value.into_owned()));
        }
    }
    Ok(None)
}

/// The `name` attribute of a key or value, which must be a usable name.
fn name(element: &BytesStart<'_>) -> Result<String> {
    attribute(element)?
        .filter(|name| {
            !name.is_empty() && name.len() <= MAX_NAME_LEN && !name.chars().any(char::is_control)
        })
        .ok_or_else(|| invalid("a key or value without a valid name"))
}

fn decimal_dword(name: &str, text: &str) -> Result<u32> {
    let digits = text.trim();
    let plain = digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.is_empty()
        && (digits == "0" || !digits.starts_with('0'));
    if plain && let Ok(number) = digits.parse() {
        return Ok(number);
    }
    Err(invalid(format!("`{name}` is not a decimal DWORD")))
}
