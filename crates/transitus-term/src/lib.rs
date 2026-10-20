//! Terminal grid, scrollback, reflow, selection anchors and the VT parser.
//!
//! The VT parser ([`parser::TermParser`]) writes into a [`grid::Grid`]
//! (printing, cursor movement, scrolling into a [`scrollback::Scrollback`]);
//! renderers read rows back through the same types. Security-sensitive
//! sequences go through [`gate::SecurityGate`], replies through
//! [`reply::ReplyChannel`].
//!
//! # Unicode data
//!
//! Verified 2026-09-28: crates.io's latest releases, `unicode-width` 0.2.2
//! and `unicode-segmentation` 1.13.3, still ship UCD 17.0.0 tables
//! (`UNICODE_VERSION = (17, 0, 0)` in each); neither has cut a release with
//! Unicode 18.0.0 (2026-09-16) data. Both are pinned in `Cargo.toml` as git
//! dependencies at the commit on each repo's `master` that carries UCD 18.0.0
//! (`unicode-rs/unicode-width` rev `5180748ec0cacabfad0478996e9a89a612274e8f`,
//! `unicode-rs/unicode-segmentation` rev
//! `346f36a42592047c3f3f324141554f05ac0b5908`); both report
//! `UNICODE_VERSION = (18, 0, 0)` at those revs. `deny.toml`'s `[sources]`
//! carries a matching temporary `allow-git` entry for the two repos. Switch
//! both dependencies back to crates.io versions once each crate publishes a
//! release with `UNICODE_VERSION = (18, 0, 0)`, and drop the `allow-git`
//! entry at the same time. Characters new in 18.0, such as its nine new
//! emoji (for example U+1FADD PICKLE), now measure width 2. Unassigned code
//! points in the East Asian wide ranges (for example the plane 3 Seal script
//! block) already default to width 2. Bump both crates together; a unit test
//! fails if their UCD versions diverge, and another fails if the shared
//! version drops below (18, 0, 0).
//!
//! # Width rule
//!
//! Each cell holds one extended grapheme cluster (UAX #29, via
//! `unicode-segmentation`). Its width is the `unicode-width` string width of
//! the whole cluster, clamped to 2 ([`cell::cluster_width`]). `unicode-width`
//! 0.2 already measures fully-qualified emoji ZWJ sequences, emoji modifier
//! sequences, emoji presentation (VS16) sequences and regional-indicator flag
//! pairs as 2, and standardized text presentation (VS15) sequences of
//! emoji-default characters as 1. Spacing marks (gc=Mc, e.g. Devanagari
//! vowel signs) are not grapheme extenders and add their own width. Summing per-character widths instead would give 6 for a
//! family emoji and 4 for a flag, so the grid never sums across a cluster.
//! Characters arriving one at a time join the previous cell while the result
//! stays a single cluster; if the joined width changes, the cluster is
//! re-placed (wrapping if it no longer fits). A zero-width cluster that
//! cannot join (for example U+200B) is stored with the previous cell, or
//! dropped when there is none. Control characters are never stored. A cell's
//! cluster stops growing at [`grid::MAX_CLUSTER_BYTES`]; characters that
//! would extend it further are not stored.
//!
//! East Asian Ambiguous characters (for example U+00B1 or U+03B1) are one cell
//! wide. The crate uses the non-CJK `unicode-width` rule because a terminal
//! cannot know the user's font; a wide mode would be a separate setting.

pub mod cell;
pub mod grid;
pub mod highlight;
pub mod reflow;
mod row_links;
pub mod scrollback;
pub mod selection;
pub mod shell_capture;

pub mod charset;
pub mod csi;
#[doc(hidden)]
pub mod cve_payloads;
pub mod gate;
#[cfg(test)]
mod link_tests;
pub mod osc;
pub mod parser;
pub mod plain_text;
pub mod reply;
pub mod security_gate;
pub mod session_log;
pub mod stored_rules;
mod work;
