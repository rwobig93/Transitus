//! A sans-IO codec for the legacy SCP wire protocol (the `scp -t` sink and `scp -f` source that
//! OpenSSH and network devices still speak over a plain SSH exec channel).
//!
//! There is no RFC; the reference is OpenSSH's `scp.c`. A transfer is a stream of one-line
//! control records (`C<mode> <size> <name>`, `D<mode> 0 <name>`, `E`, `T<times>`), file bytes and
//! single-byte acknowledgements (`0x00` ok, `0x01 <text>\n` warning, `0x02 <text>\n` fatal).
//!
//! This module only turns bytes into events and events into bytes; it does no I/O, so it can be
//! fuzzed cheaply and driven by any transport. It treats everything the peer sends as hostile:
//!
//! - [`SinkDecoder`] decodes a `scp -f` server's output with bounded buffers, validated names,
//!   the requested top-level name enforced and caps on sizes, counts and depth;
//! - [`AckDecoder`] decodes the acknowledgements a `scp -t` server sends;
//! - [`Record`] parses and encodes single control records;
//! - [`sink_command`] and [`source_command`] build the exec command lines with the remote path
//!   quoted for the remote shell, and [`RemoteShell`] tells whether that shell is POSIX;
//! - [`display_safe`] makes server text safe to show.
//!
//! # Self-contained on purpose
//!
//! The `scp_parser` fuzz target (`fuzz/fuzz_targets/scp_parser.rs`) compiles this directory
//! into the fuzz crate with `#[path]`, so the sanitizer build does not pull in russh, tokio or
//! the smart card and FIDO system libraries the rest of this crate needs. Files in here may only
//! import from `std` and from each other through `super::`, and the only external crate they may
//! name is `thiserror`; `wire_sources_are_self_contained` below enforces that in `cargo xtask ci`.

mod ack;
mod command;
mod error;
mod name;
mod record;
mod sink;

pub use ack::{Ack, AckDecoder};
pub use command::{CommandFlags, MAX_REMOTE_PATH_BYTES, RemoteShell, sink_command, source_command};
pub use error::ProtocolError;
pub use name::{
    MAX_NAME_BYTES, NameError, display_safe, display_safe_bytes, validate_name, validate_name_bytes,
};
pub use record::{Record, Times};
pub use sink::{SinkDecoder, SinkEvent, SinkLimits, SinkRequest};

/// Longest control line or message accepted, newline excluded. A record with a maximal name is
/// under 300 bytes; OpenSSH itself reads into a 2048 byte buffer.
pub const MAX_LINE_BYTES: usize = 1024;

#[cfg(test)]
mod tests {
    /// Every source file of this module, checked by [`wire_sources_are_self_contained`].
    const SOURCES: [(&str, &str); 7] = [
        ("mod.rs", include_str!("mod.rs")),
        ("ack.rs", include_str!("ack.rs")),
        ("command.rs", include_str!("command.rs")),
        ("error.rs", include_str!("error.rs")),
        ("name.rs", include_str!("name.rs")),
        ("record.rs", include_str!("record.rs")),
        ("sink.rs", include_str!("sink.rs")),
    ];

    /// The fuzz crate includes these files by path; a `crate::` path or an import from another
    /// crate would build here but break the fuzz build, which `cargo xtask ci` does not run.
    #[test]
    fn wire_sources_are_self_contained() {
        let crate_path = concat!("crate", "::");
        for (file, text) in SOURCES {
            for (number, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                assert!(
                    !code.contains(crate_path),
                    "{file}:{}: a crate-rooted path breaks the fuzz build: {line}",
                    number + 1
                );
                if let Some(path) = code.strip_prefix("use ") {
                    assert!(
                        ["super::", "std::", "core::", "alloc::"]
                            .iter()
                            .any(|allowed| path.starts_with(allowed)),
                        "{file}:{}: only std and sibling imports are allowed: {line}",
                        number + 1
                    );
                }
            }
        }
        // The list above must cover every file in the directory.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scp/wire");
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut on_disk: Vec<String> = entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|name| name.ends_with(".rs"))
                .collect();
            on_disk.sort();
            let mut listed: Vec<String> = SOURCES.iter().map(|(file, _)| (*file).into()).collect();
            listed.sort();
            assert_eq!(on_disk, listed, "add new wire files to SOURCES");
        }
    }
}
