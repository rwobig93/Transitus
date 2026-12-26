//! Shared harness code for the terminal fuzz targets (`fuzz_targets/vt_parser.rs` and
//! `fuzz_targets/grid_ops.rs` only call into this crate, so the same code also replays the
//! seed corpus and saved reproducers as plain tests).
//!
//! A panic or failed assertion inside a harness is a defect in the code under test
//! (transitus-term); it must be fixed there, never caught or suppressed here.

pub mod bitwarden_items;
pub mod bundle_check;
pub mod grid_ops;
pub mod reader;
pub mod scp_ls;
pub mod scp_parser;
pub mod vt_parser;

/// The SCP wire codec from transitus-ssh, compiled in by path so the fuzz build needs none
/// of transitus-ssh's dependencies (russh, tokio, pcsc, hidapi). The module is self-contained by
/// rule; its `wire_sources_are_self_contained` test keeps it that way in `cargo xtask ci`.
#[path = "../../crates/transitus-ssh/src/scp/wire/mod.rs"]
pub mod scp_wire;

/// The `ls` output reader of transitus-ssh's SCP shell file system, compiled in by path. It is
/// std only by rule; its `parse_sources_are_self_contained` test keeps it so in `cargo xtask ci`.
#[path = "../../crates/transitus-ssh/src/scp/shellfs/parse.rs"]
pub mod scp_ls_parser;

pub mod ftp_listing;
/// The FTP listing and reply readers of transitus-ftp, compiled in by path. Both files are std
/// only by rule; their `listing_sources_are_self_contained` test keeps them so in `cargo xtask ci`.
#[path = "../../crates/transitus-ftp/src/listing.rs"]
pub mod ftp_listing_parser;
#[path = "../../crates/transitus-ftp/src/reply.rs"]
pub mod ftp_reply;
pub mod import_native;
pub mod import_putty;
pub mod import_remmina;
pub mod import_securecrt;
pub mod import_securecrt_xml;
pub mod import_ssh_config;
pub mod keepass_open;
pub mod rdp_smartcard_decode;
pub mod rfb_cut_text;
pub mod script_manifest;
pub mod script_rpc;
pub mod ssh_known_hosts;
pub mod ssh_proxy;
pub mod ssh_socks;
pub mod ssh_x11;
pub mod storage_load;
pub mod telnet_session;
pub mod transfer_names;

// The sans-IO parsers of transitus-ssh that read remote or local-client bytes, compiled in
// by path under the same module names transitus-ssh uses (`crate::proxy`, `crate::credentials`,
// `crate::x11::...`), so the files build unmodified and the fuzz crate needs neither the SSH
// session code (russh client, FIDO, smart card, GSSAPI) nor its system libraries. A file that
// gains a `use crate::...` outside this list stops compiling here: add its module below, or move
// the parser into a self-contained file like `scp/wire/`.

/// `crate::BoxFuture` as in `transitus-ssh/src/lib.rs`, which `credentials.rs` names.
pub use transitus_proto::BoxFuture;

#[path = "../../crates/transitus-ssh/src/credentials.rs"]
#[allow(dead_code)]
pub mod credentials;
#[path = "../../crates/transitus-ssh/src/known_hosts.rs"]
#[allow(dead_code)]
pub mod known_hosts;
#[path = "../../crates/transitus-ssh/src/proxy.rs"]
#[allow(dead_code)]
pub mod proxy;
#[path = "../../crates/transitus-ssh/src/socks5_wire.rs"]
pub mod socks5_wire;

// The reduced modules are small files next to this one that point at the owning crate's sources
// (the `#[path]` of a module in an inline `mod { }` here would name directories that do not exist).
/// `transitus_ssh::forward`, reduced to the SOCKS5 server parser.
pub mod forward;
/// The smart card IOCTL decoder of transitus-rdp.
pub mod rdp_smartcard;
/// The WebAuthn request guard of transitus-rdp and the `rdp_webauthn_decode` harness.
pub mod rdp_webauthn;
/// `transitus_ssh::transfer`, reduced to the remote-name sanitizer.
pub mod transfer;
/// `transitus_ssh::x11`, reduced to the wire format, display discovery and error type.
pub mod x11;

#[cfg(test)]
mod seeds;
#[cfg(test)]
mod seeds_protocols;
#[cfg(test)]
mod seeds_vault;

use transitus_term::gate::{ClipboardRead, ClipboardWrite, DenyAll, Query, SecurityGate, Verdict};
use transitus_term::grid::Grid;
use transitus_term::osc::Hyperlink;
use transitus_term::reply::ReplyChannel;
use transitus_term::scrollback::ScrollbackConfig;

/// Gate policy selected by the input, so the reply / clipboard / DECRQSS / hyperlink paths
/// that a deny-all gate never reaches are exercised too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatePolicy {
    DenyAll,
    AllowAll,
    ConfirmAll,
    /// Allows clipboard and hyperlink requests but drops every gated reply.
    AllowNoReplies,
}

impl GatePolicy {
    pub fn from_bits(bits: u8) -> Self {
        match bits & 3 {
            0 => Self::DenyAll,
            1 => Self::AllowAll,
            2 => Self::ConfirmAll,
            _ => Self::AllowNoReplies,
        }
    }

    pub fn into_gate(self) -> Box<dyn SecurityGate> {
        match self {
            Self::DenyAll => Box::new(DenyAll),
            Self::AllowAll => Box::new(FixedGate::new(Verdict::Allow, true)),
            Self::ConfirmAll => Box::new(FixedGate::new(Verdict::Confirm, true)),
            Self::AllowNoReplies => Box::new(FixedGate::new(Verdict::Allow, false)),
        }
    }
}

/// Gate that answers every request with fixed decisions.
#[derive(Clone, Copy, Debug)]
pub struct FixedGate {
    verdict: Verdict,
    replies: bool,
}

impl FixedGate {
    pub fn new(verdict: Verdict, replies: bool) -> Self {
        Self { verdict, replies }
    }
}

impl SecurityGate for FixedGate {
    fn clipboard_write(&mut self, _request: &ClipboardWrite) -> Verdict {
        self.verdict
    }

    fn clipboard_read(&mut self, _request: &ClipboardRead) -> Verdict {
        self.verdict
    }

    fn reply(&mut self, _query: &Query<'_>, _reply: &[u8]) -> bool {
        self.replies
    }

    fn hyperlink_activate(&mut self, _link: &Hyperlink) -> Verdict {
        self.verdict
    }
}

/// Reply channel that only counts bytes (touching every byte so the reply buffer is read).
#[derive(Debug, Default)]
pub struct CountingReply {
    bytes: usize,
    checksum: u8,
}

impl ReplyChannel for CountingReply {
    fn send(&mut self, bytes: &[u8]) {
        self.bytes += bytes.len();
        self.checksum = bytes.iter().fold(self.checksum, |acc, b| acc ^ b);
    }
}

/// Scrollback limits selected by the input: tiny limits reach the eviction paths quickly,
/// zero lines disables history.
pub fn scrollback_config(selector: u8) -> ScrollbackConfig {
    match selector & 3 {
        0 => ScrollbackConfig::default(),
        1 => ScrollbackConfig {
            max_lines: 32,
            max_bytes: 64 * 1024,
        },
        2 => ScrollbackConfig {
            max_lines: 0,
            max_bytes: 0,
        },
        _ => ScrollbackConfig {
            max_lines: 100_000,
            max_bytes: 4 * 1024 * 1024,
        },
    }
}

/// Structural invariants that must hold after every operation (the same set the term
/// conformance tests use as `assert_consistent`).
pub fn assert_grid_consistent(grid: &Grid) {
    assert_grid_cursor_consistent(grid);
    assert_eq!(grid.visible_rows().count(), grid.rows());
}

/// The constant-time part of [`assert_grid_consistent`] (cursor and scroll region in bounds):
/// `grid_ops` runs it after every operation and the full check, which walks every visible row,
/// only every few operations, so a window of thousands of rows does not dominate the cost.
pub fn assert_grid_cursor_consistent(grid: &Grid) {
    let cursor = grid.cursor();
    assert!(
        cursor.row < grid.rows() && cursor.col < grid.cols(),
        "cursor {cursor:?} outside {}x{}",
        grid.rows(),
        grid.cols()
    );
    let (top, bottom) = grid.scroll_region();
    assert!(
        top <= bottom && bottom < grid.rows(),
        "bad scroll region {top}..={bottom} for {} rows",
        grid.rows()
    );
}
