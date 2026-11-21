//! The concrete escape-sequence policy behind [`crate::gate::SecurityGate`]:
//! [`EscapePolicy`] (a plain value) and [`SharedEscapePolicy`] (the same
//! policy behind a handle, so a settings change reaches open terminals), plus
//! the length bounds every host string is held to.
//!
//! # Default policy
//!
//! | Action | Default | Configurable | Strict mode |
//! |---|---|---|---|
//! | OSC 52 clipboard write | the effective `Osc52Policy` setting, default `Allow` (scope decision N8): `Allow` -> [`Verdict::Allow`], `Prompt` -> [`Verdict::Confirm`], `Deny` -> [`Verdict::Deny`]. An `Allow` is raised to `Confirm` when the payload is not UTF-8, holds a line break (CR or LF), a control character other than tab, or an [`is_invisible`] character, so pasting it cannot run a hidden second line or show different text than it holds | user setting `osc52_policy`, lockable by admin policy | `Deny` |
//! | OSC 52 clipboard read | `Deny` | no | `Deny` |
//! | Title report (`CSI 20 t`, `CSI 21 t`) | `Deny` (CVE-2024-38396) | no | `Deny` |
//! | DECRQSS (`DCS $ q`) | reply sent only if it is a state report of at most [`MAX_REPLY_BYTES`]: `DCS 1 $ r <digits ; :> <selector> ST` whose selector is the request, or exactly `DCS 0 $ r ST` (CVE-2022-45872) | no | `Deny` |
//! | Color query (`OSC 4/10/11/12 ; ?`) | reply sent only if it is `OSC <slot> ; rgb:h/h/h` for the queried slot, at most [`MAX_REPLY_BYTES`] | no | `Deny` |
//! | OSC 8 hyperlink activation | [`Verdict::Confirm`]; the UI shows [`crate::osc::Hyperlink::uri`] | no | `Confirm` |
//!
//! Status reports that carry only numbers (DA1/DA2, DSR, CPR, DECRQM) are not
//! gated; see [`crate::reply`].
//!
//! # Strict mode
//!
//! Strict mode is an input from the admin policy ([`EscapePolicy::from_settings`]
//! takes it as `admin_strict`). When set, every host-initiated action above
//! is denied whatever the user chose; hyperlink activation stays `Confirm`,
//! since the user starts it and the dialog shows the real target. An
//! admin-locked `osc52_policy = Deny` enforces the same for OSC 52 alone.
//!
//! # Length bounds
//!
//! - [`MAX_SEQUENCE_BYTES`] (64 KiB): OSC and DCS payloads, enforced by the
//!   parser before any handler or gate runs. `vte` keeps this buffer inline
//!   per terminal. 64 KiB is well above xterm's note that OSC strings reach
//!   about 10 KB, and carries about 48 KiB of OSC 52 clipboard text (kitty
//!   once capped at about 6 KB, tabby at 1 KB; xterm allows 100,000 decoded
//!   bytes). Larger copies are dropped whole, never truncated.
//! - [`MAX_TITLE_BYTES`] (4096): window and icon titles, truncated at a
//!   character boundary; `PATH_MAX` on Linux, so a title holding a full path
//!   still fits.
//! - [`MAX_REPLY_BYTES`] (128): gated replies. The largest reply the parser
//!   composes (DECRQSS `m` with every attribute and two true colors) is 59
//!   bytes.

use std::sync::{Arc, PoisonError, RwLock};

use transitus_core::settings::{EffectiveSettings, LockedFields, Osc52Policy};

use crate::gate::{ClipboardRead, ClipboardWrite, Query, SecurityGate, Verdict};
use crate::osc::{ColorSlot, Hyperlink};

/// Largest OSC or DCS payload accepted, in bytes (OSC `;` separators not
/// counted). Anything longer is rejected whole, before any handler or gate
/// sees it. `vte` stores the OSC buffer inline, so the parser is boxed and
/// values much above a few hundred KiB cost that much memory per terminal.
pub const MAX_SEQUENCE_BYTES: usize = 64 * 1024;

/// Longest window or icon title kept, in UTF-8 bytes; longer titles are cut
/// at the last character boundary that fits.
pub const MAX_TITLE_BYTES: usize = 4096;

/// Longest gated reply sent back to the host, in bytes.
pub const MAX_REPLY_BYTES: usize = 128;

/// Cuts `title` to at most [`MAX_TITLE_BYTES`] without splitting a character.
pub(crate) fn truncate_title(title: &mut String) {
    if title.len() > MAX_TITLE_BYTES {
        let end = title.floor_char_boundary(MAX_TITLE_BYTES);
        title.truncate(end);
    }
}

/// Decisions for every [`SecurityGate`] call; see the module docs for the
/// defaults. `Default` is the policy with no user or admin settings applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscapePolicy {
    osc52_write: Osc52Policy,
    osc52_locked: bool,
    strict: bool,
}

impl Default for EscapePolicy {
    fn default() -> Self {
        Self::new(Osc52Policy::default())
    }
}

impl EscapePolicy {
    /// A non-strict policy with `osc52_write` as the OSC 52 write setting.
    pub const fn new(osc52_write: Osc52Policy) -> Self {
        Self {
            osc52_write,
            osc52_locked: false,
            strict: false,
        }
    }

    /// Strict mode: every host-initiated action denied.
    pub const fn strict() -> Self {
        Self {
            osc52_write: Osc52Policy::Deny,
            osc52_locked: true,
            strict: true,
        }
    }

    /// Builds the policy from resolved settings. `admin_strict` is the admin
    /// policy's strict-mode switch; an admin-locked `osc52_policy` of `Deny`
    /// is treated as strict for OSC 52.
    pub fn from_settings(
        effective: &EffectiveSettings,
        locked: &LockedFields,
        admin_strict: bool,
    ) -> Self {
        Self {
            osc52_write: effective.osc52_policy,
            osc52_locked: locked.osc52_policy,
            strict: admin_strict,
        }
    }

    pub const fn is_strict(&self) -> bool {
        self.strict
    }

    /// Whether OSC 52 writes are denied by admin decision (strict mode or a
    /// locked `Deny`) rather than by user choice.
    pub fn is_osc52_enforced_deny(&self) -> bool {
        self.strict || (self.osc52_locked && self.osc52_write == Osc52Policy::Deny)
    }

    /// The OSC 52 write setting that applies after strict mode.
    pub fn osc52_write_policy(&self) -> Osc52Policy {
        if self.is_osc52_enforced_deny() {
            Osc52Policy::Deny
        } else {
            self.osc52_write
        }
    }

    pub fn clipboard_write_verdict(&self, request: &ClipboardWrite) -> Verdict {
        match self.osc52_write_policy() {
            Osc52Policy::Deny => Verdict::Deny,
            Osc52Policy::Prompt => Verdict::Confirm,
            Osc52Policy::Allow if is_single_visible_line(&request.data) => Verdict::Allow,
            Osc52Policy::Allow => Verdict::Confirm,
        }
    }

    /// Always [`Verdict::Deny`]: the host never reads the clipboard.
    pub const fn clipboard_read_verdict(&self, _request: &ClipboardRead) -> Verdict {
        Verdict::Deny
    }

    /// Whether `reply` may be sent in answer to `query`.
    pub fn reply_allowed(&self, query: &Query<'_>, reply: &[u8]) -> bool {
        if self.strict || reply.len() > MAX_REPLY_BYTES {
            return false;
        }
        match *query {
            Query::TitleReport(_) => false,
            Query::Decrqss { request } => is_decrqss_reply(request, reply),
            Query::Color(slot) => is_color_reply(slot, reply),
        }
    }

    /// Always [`Verdict::Confirm`]: links never open without the user
    /// seeing `link.uri`.
    pub const fn hyperlink_verdict(&self, _link: &Hyperlink) -> Verdict {
        Verdict::Confirm
    }
}

impl SecurityGate for EscapePolicy {
    fn clipboard_write(&mut self, request: &ClipboardWrite) -> Verdict {
        self.clipboard_write_verdict(request)
    }

    fn clipboard_read(&mut self, request: &ClipboardRead) -> Verdict {
        self.clipboard_read_verdict(request)
    }

    fn reply(&mut self, query: &Query<'_>, reply: &[u8]) -> bool {
        self.reply_allowed(query, reply)
    }

    fn hyperlink_activate(&mut self, link: &Hyperlink) -> Verdict {
        self.hyperlink_verdict(link)
    }
}

/// An [`EscapePolicy`] shared between the settings owner and any number of
/// terminals: clone it into each `TermParser`, then [`Self::set`] applies a
/// settings change to all of them from the next gated sequence on.
#[derive(Clone, Debug, Default)]
pub struct SharedEscapePolicy(Arc<RwLock<EscapePolicy>>);

impl SharedEscapePolicy {
    pub fn new(policy: EscapePolicy) -> Self {
        Self(Arc::new(RwLock::new(policy)))
    }

    pub fn get(&self) -> EscapePolicy {
        // The policy is `Copy`; a panicking writer cannot leave it torn.
        *self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, policy: EscapePolicy) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = policy;
    }
}

impl SecurityGate for SharedEscapePolicy {
    fn clipboard_write(&mut self, request: &ClipboardWrite) -> Verdict {
        self.get().clipboard_write_verdict(request)
    }

    fn clipboard_read(&mut self, request: &ClipboardRead) -> Verdict {
        self.get().clipboard_read_verdict(request)
    }

    fn reply(&mut self, query: &Query<'_>, reply: &[u8]) -> bool {
        self.get().reply_allowed(query, reply)
    }

    fn hyperlink_activate(&mut self, link: &Hyperlink) -> Verdict {
        self.get().hyperlink_verdict(link)
    }
}

/// Zero-width, bidirectional and other format characters that draw nothing yet
/// change how text reads or what it contains. Control characters are not part
/// of the set; U+2028 and U+2029 (line and paragraph separators) are.
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
}

/// UTF-8 text on one line that shows every character it holds: no control
/// character but tab, and nothing [`is_invisible`]. A line break would run
/// what follows it on paste; escape sequences, C1 controls and binary could
/// act on paste; invisible or bidirectional characters hide what is pasted.
fn is_single_visible_line(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_ok_and(|text| {
        text.chars()
            .all(|c| (!c.is_control() || c == '\t') && !is_invisible(c))
    })
}

/// A DECRQSS selector: up to two intermediates (0x20-0x2F) and a final
/// byte (0x40-0x7E), such as `m`, `r` or ` q`.
fn is_decrqss_selector(selector: &[u8]) -> bool {
    match selector.split_last() {
        Some((last, intermediates)) => {
            (0x40..=0x7e).contains(last)
                && intermediates.len() <= 2
                && intermediates.iter().all(|b| (0x20..=0x2f).contains(b))
        }
        None => false,
    }
}

/// `DCS 0 $ r ST`, or `DCS 1 $ r <params> <request> ST` with numeric
/// parameters and a well-formed selector: no host text beyond the selector
/// can ride back.
fn is_decrqss_reply(request: &str, reply: &[u8]) -> bool {
    if reply == b"\x1bP0$r\x1b\\" {
        return true;
    }
    let selector = request.as_bytes();
    if !is_decrqss_selector(selector) {
        return false;
    }
    reply
        .strip_prefix(b"\x1bP1$r")
        .and_then(|rest| rest.strip_suffix(b"\x1b\\"))
        .and_then(|body| body.strip_suffix(selector))
        .is_some_and(|params| {
            params
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(b, b';' | b':'))
        })
}

/// `OSC <slot> ; rgb:R/G/B` (1-4 hex digits per channel), BEL or ST
/// terminated, for exactly the queried slot.
fn is_color_reply(slot: ColorSlot, reply: &[u8]) -> bool {
    let prefix = match slot {
        ColorSlot::Indexed(i) => format!("4;{i};rgb:"),
        ColorSlot::Foreground => String::from("10;rgb:"),
        ColorSlot::Background => String::from("11;rgb:"),
        ColorSlot::Cursor => String::from("12;rgb:"),
    };
    let Some(body) = reply.strip_prefix(b"\x1b]") else {
        return false;
    };
    let Some(body) = body
        .strip_suffix(b"\x07")
        .or_else(|| body.strip_suffix(b"\x1b\\"))
    else {
        return false;
    };
    let Some(spec) = body.strip_prefix(prefix.as_bytes()) else {
        return false;
    };
    let channels: Vec<&[u8]> = spec.split(|&b| b == b'/').collect();
    channels.len() == 3
        && channels
            .iter()
            .all(|c| (1..=4).contains(&c.len()) && c.iter().all(u8::is_ascii_hexdigit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_are_short_and_well_formed() {
        for good in [&b"m"[..], b"r", b" q", b"\"p", b"$}", b"*|"] {
            assert!(is_decrqss_selector(good), "{good:?}");
        }
        for bad in [&b""[..], b"q ", b"   q", b"\rm", b";m", b"m\x1b", b"0m"] {
            assert!(!is_decrqss_selector(bad), "{bad:?}");
        }
    }

    #[test]
    fn title_truncates_on_a_char_boundary() {
        let mut title = "a".repeat(MAX_TITLE_BYTES - 1) + "\u{e9}";
        assert_eq!(title.len(), MAX_TITLE_BYTES + 1);
        truncate_title(&mut title);
        assert_eq!(title.len(), MAX_TITLE_BYTES - 1);

        let mut exact = "b".repeat(MAX_TITLE_BYTES);
        truncate_title(&mut exact);
        assert_eq!(exact.len(), MAX_TITLE_BYTES);
    }

    #[test]
    fn color_reply_must_match_slot_and_shape() {
        let fg = ColorSlot::Foreground;
        assert!(is_color_reply(fg, b"\x1b]10;rgb:ffff/0000/8080\x07"));
        assert!(is_color_reply(fg, b"\x1b]10;rgb:f/0/8\x1b\\"));
        assert!(!is_color_reply(fg, b"\x1b]11;rgb:ffff/0000/8080\x07"));
        assert!(!is_color_reply(fg, b"\x1b]10;rgb:ffff/0000\x07"));
        assert!(!is_color_reply(fg, b"\x1b]10;rgb:fffff/0/0\x07"));
        assert!(!is_color_reply(fg, b"\x1b]10;rgb:ff/00/00;x\x07"));
        assert!(!is_color_reply(fg, b"\x1b]10;rgb:ff/00/00"));
        assert!(is_color_reply(
            ColorSlot::Indexed(7),
            b"\x1b]4;7;rgb:e5e5/e5e5/e5e5\x07"
        ));
        assert!(!is_color_reply(
            ColorSlot::Indexed(7),
            b"\x1b]4;70;rgb:e5e5/e5e5/e5e5\x07"
        ));
    }
}
