//! The security gate: the only path from host output to an action with
//! security consequences.
//!
//! The parser parses OSC 52 (clipboard write and read), title reports,
//! DECRQSS and color queries, and OSC 8 hyperlinks, but never acts on them by
//! itself. Each goes through one [`SecurityGate`] method first:
//!
//! | Host sequence | Gate method | On allow |
//! |---|---|---|
//! | `OSC 52 ; Pc ; <base64>` | [`SecurityGate::clipboard_write`] | queues [`crate::parser::TermEvent::ClipboardWrite`] for the UI |
//! | `OSC 52 ; Pc ; ?` | [`SecurityGate::clipboard_read`] | queues [`crate::parser::TermEvent::ClipboardRead`]; the UI answers via [`crate::parser::TermParser::answer_clipboard_read`] |
//! | `CSI 20/21 t`, `DCS $ q`, `OSC 4/10/11/12 ; ?` | [`SecurityGate::reply`] | sends the composed reply |
//! | user activates an OSC 8 link | [`SecurityGate::hyperlink_activate`] | returns the link and verdict to the UI |
//!
//! [`Verdict::Confirm`] means the UI must ask the user first; the parser
//! carries the flag on the event and never auto-completes it. Replies are
//! synchronous, so [`SecurityGate::reply`] is a plain yes/no.
//!
//! The concrete policy (defaults, admin overrides, per-action settings such
//! as `Osc52Policy`) is [`crate::security_gate::EscapePolicy`]; the trait
//! assumes no default in either direction. Oversized OSC/DCS payloads never reach the
//! gate at all (see [`crate::parser::MAX_SEQUENCE_BYTES`]).

use crate::osc::{ColorSlot, Hyperlink};

/// A gate decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Allowed only after the user confirms in the UI.
    Confirm,
    Deny,
}

/// An OSC 52 clipboard write request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardWrite {
    /// Selection targets from `Pc` (subset of `cpqs01234567`), `s0` when the
    /// host sent none.
    pub targets: String,
    /// Base64-decoded payload; empty when the host sent invalid base64
    /// (xterm treats that as a request to clear the selection).
    pub data: Vec<u8>,
}

/// An OSC 52 clipboard read request (`Pd` is `?`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardRead {
    /// Selection targets as in [`ClipboardWrite::targets`].
    pub targets: String,
}

/// Which title a title report asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TitleKind {
    /// `CSI 21 t`: window title, answered as `OSC l <title> ST`.
    Window,
    /// `CSI 20 t`: icon label, answered as `OSC L <label> ST`.
    Icon,
}

/// A host query whose reply needs gate approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query<'a> {
    TitleReport(TitleKind),
    /// DECRQSS (`DCS $ q <request> ST`). The reply is composed only from
    /// terminal state; the request text is never echoed back.
    Decrqss {
        request: &'a str,
    },
    /// OSC 4/10/11/12 color query.
    Color(ColorSlot),
}

/// Policy hook for security-sensitive escape sequences. Implementations
/// must not block: prompts are the UI's job (see [`Verdict::Confirm`]).
pub trait SecurityGate: Send {
    fn clipboard_write(&mut self, request: &ClipboardWrite) -> Verdict;

    fn clipboard_read(&mut self, request: &ClipboardRead) -> Verdict;

    /// Whether to send `reply` (the exact bytes the parser composed) in
    /// answer to `query`.
    fn reply(&mut self, query: &Query<'_>, reply: &[u8]) -> bool;

    /// Whether the user may open `link`; the UI must show `link.uri` (the
    /// real target) when confirming.
    fn hyperlink_activate(&mut self, link: &Hyperlink) -> Verdict;
}

/// Denies everything. For fuzzing, tests and headless parsing where no UI
/// can act on a request.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAll;

impl SecurityGate for DenyAll {
    fn clipboard_write(&mut self, _request: &ClipboardWrite) -> Verdict {
        Verdict::Deny
    }

    fn clipboard_read(&mut self, _request: &ClipboardRead) -> Verdict {
        Verdict::Deny
    }

    fn reply(&mut self, _query: &Query<'_>, _reply: &[u8]) -> bool {
        false
    }

    fn hyperlink_activate(&mut self, _link: &Hyperlink) -> Verdict {
        Verdict::Deny
    }
}
