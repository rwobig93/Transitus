//! Escape-injection payloads of published advisories. `tests/security_gating.rs` asserts the
//! gate behaviour for each, and the `vt_parser` fuzz corpus seeds are generated from the same
//! list, so the regression test and the fuzzer cannot drift apart.

/// `(advisory id, host byte stream)`. The id is the CVE number without its prefix, or the
/// GHSA id in lowercase; it names the fuzz seed.
pub const REGRESSIONS: &[(&str, &[u8])] = &[
    // CVE-2022-45872: iTerm2 echoed the DECRQSS request back, so the `\r` in the request ran
    // the rest as a shell command (dgl.cx PoC shape).
    (
        "2022-45872",
        b"\x1bP$q;open -a Calculator\r\x1b\\\x1bP$q\x1b\\",
    ),
    // CVE-2024-38396: set the title to a command, ask for a title report, and let tmux
    // integration mode interpret the reply as input. The published PoC leaves the DCS open;
    // ST and an icon report are appended here.
    (
        "2024-38396",
        b"\x1b]2;s&open -aCalculator&\x07\x1b[21t \x1bP1000p%session-changed s\x1b\\\x1b[20t",
    ),
    // GHSA-fwjx-9p69-h25h: a git commit subject rendered in a prompt carried a title change
    // and an OSC 52 clipboard write.
    (
        "ghsa-fwjx-9p69-h25h",
        b"feat: \x1b]0;HACKED\x07\x1b]52;c;ZWNobyBQV05FRA==\x07 update",
    ),
];

/// The payload registered under `id`.
///
/// # Panics
///
/// When `id` is not in [`REGRESSIONS`].
pub fn payload(id: &str) -> &'static [u8] {
    REGRESSIONS
        .iter()
        .find(|(known, _)| *known == id)
        .unwrap_or_else(|| panic!("no regression payload {id}"))
        .1
}
