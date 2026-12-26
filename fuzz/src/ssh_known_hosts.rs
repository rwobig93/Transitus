//! `ssh_known_hosts` target: a known_hosts file as a hostile or damaged disk (or an import) might
//! present it, through `transitus_ssh::known_hosts` (compiled in as
//! [`crate::known_hosts`]): `parse_known_hosts`, host pattern matching, hashed hosts and the
//! entry formatter the TOFU path writes with.
//!
//! Input layout: byte 0 selects the mode (modulo 3), the rest is the payload.
//!
//! | mode | payload | checks |
//! |------|---------|--------|
//! | 0 | the file bytes | parse bounds and line numbers; every key re-encodes to a line that parses back to the same key; pattern matching agrees with a reference glob |
//! | 1 | 2 bytes port + a host name | a name [`HostName::new`] accepts, written with `format_entry` (any marker), parses back as exactly one entry for exactly that name |
//! | 2 | 2 bytes port + a host name | the hashed form of the name matches that name and not its neighbour on another port |
//!
//! A failed assertion is a defect in `transitus-ssh/src/known_hosts.rs` (or `russh` key
//! parsing), never in the harness. Seeds in `fuzz/corpus/ssh_known_hosts/` come from
//! `seeds_protocols.rs`.

use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};

use crate::known_hosts::{
    HostName, HostSpec, KnownHostsFile, MAX_HOST_PATTERNS, MAX_PATTERN_BYTES, Marker, format_entry,
    format_key, parse_known_hosts,
};

/// The OpenSSH test key used where the harness needs a valid key of its own.
pub const SEED_KEY_LINE: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

/// Entries whose patterns are compared with the reference matcher per input.
const MAX_CHECKED_ENTRIES: usize = 16;
/// Patterns per entry compared with the reference matcher (it is quadratic per pattern).
const MAX_CHECKED_PATTERNS: usize = 8;
/// Longest pattern compared with the reference matcher.
const MAX_CHECKED_PATTERN_BYTES: usize = 96;

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => check_file(rest),
        1 => check_written_entry(rest),
        _ => check_hashed_entry(rest),
    }
}

fn seed_key() -> russh::keys::ssh_key::public::KeyData {
    let file = parse_known_hosts(format!("h {SEED_KEY_LINE}\n").as_bytes());
    assert_eq!(file.entries().len(), 1, "the harness key must parse");
    file.entries()[0].key.key_data().clone()
}

fn check_file(input: &[u8]) {
    let file = parse_known_hosts(input);
    let lines = input.split(|&b| b == b'\n').count() - usize::from(input.ends_with(b"\n"));
    let lines = if input.is_empty() { 0 } else { lines };
    assert!(
        file.entries().len() + file.issues().len() <= 2 * lines + 1,
        "more results than an entry or issue and a damaged host field per line"
    );
    assert!(
        !file.is_truncated(),
        "inputs this small are never truncated"
    );

    let mut previous = 0;
    for entry in file.entries() {
        assert!(
            entry.line > previous && entry.line <= lines,
            "entry line {} outside 1..={lines} or not increasing",
            entry.line
        );
        previous = entry.line;
        assert!(
            !entry.key.key_data().is_certificate(),
            "a certificate was accepted as a known_hosts key"
        );
        match &entry.hosts {
            HostSpec::Patterns(patterns) => {
                assert!(!patterns.is_empty() && patterns.len() <= MAX_HOST_PATTERNS);
                for pattern in patterns {
                    assert!(
                        !pattern.pattern.is_empty() && pattern.pattern.len() <= MAX_PATTERN_BYTES,
                        "pattern length {} out of bounds",
                        pattern.pattern.len()
                    );
                    // Fields are split on space and tab only (as OpenSSH does), so other
                    // whitespace may appear inside a pattern.
                    assert!(
                        !pattern.pattern.contains([' ', '\t', ',']),
                        "a pattern spans fields"
                    );
                }
            }
            HostSpec::Hashed { salt, .. } => assert_eq!(salt.len(), 20),
        }
    }
    let mut previous = 0;
    for issue in file.issues() {
        assert!(issue.line >= 1 && issue.line <= lines + 1, "issue line");
        assert!(issue.line >= previous, "issues out of order");
        previous = issue.line;
        assert!(
            !issue.to_string().contains(char::is_control),
            "an issue text carries a control character"
        );
    }

    check_key_round_trips(&file);
    check_matching(&file);
}

/// Each key (up to four) re-encodes to a line that parses back to the same key.
fn check_key_round_trips(file: &KnownHostsFile) {
    for entry in file.entries().iter().take(4) {
        let text = format_key(entry.key.key_data()).expect("a parsed key encodes");
        let again = parse_known_hosts(format!("host {text}\n").as_bytes());
        assert!(again.issues().is_empty(), "re-encoded key refused: {text}");
        assert_eq!(again.entries().len(), 1);
        assert_eq!(again.entries()[0].key.key_data(), entry.key.key_data());
    }
}

/// Lookup names tried against every checked entry: fixed ones, plus ones built from the
/// entry's own patterns so wildcards actually hit.
fn candidate_names(patterns: &[crate::known_hosts::HostPattern]) -> Vec<HostName> {
    let mut texts: Vec<String> = ["example.com", "host", "a.b.c", "10.0.0.1", "::1", "x"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for pattern in patterns {
        texts.push(
            pattern
                .pattern
                .replace('*', "xy")
                .replace('?', "z")
                .chars()
                .take(80)
                .collect(),
        );
    }
    let mut names = Vec::new();
    for text in texts {
        for port in [22, 2222] {
            if let Ok(name) = HostName::new(&text, port) {
                names.push(name);
            }
        }
    }
    names
}

fn check_matching(file: &KnownHostsFile) {
    for entry in file.entries().iter().take(MAX_CHECKED_ENTRIES) {
        let HostSpec::Patterns(patterns) = &entry.hosts else {
            for name in candidate_names(&[]) {
                // Hashed fields must at least be computable for any name.
                let _ = entry.hosts.matches(&name);
            }
            continue;
        };
        if patterns.len() > MAX_CHECKED_PATTERNS
            || patterns
                .iter()
                .any(|p| p.pattern.len() > MAX_CHECKED_PATTERN_BYTES)
        {
            for name in candidate_names(patterns) {
                let _ = entry.hosts.matches(&name);
            }
            continue;
        }
        for name in candidate_names(patterns) {
            let expected = reference_match(patterns, name.lookup().as_bytes());
            assert_eq!(
                entry.hosts.matches(&name),
                expected,
                "matching `{}` against {patterns:?} disagrees with the reference",
                name.lookup()
            );
            assert_eq!(
                file.matching(&name).any(|other| other.line == entry.line),
                expected
            );
        }
    }
}

/// OpenSSH `match_hostname`: no match when a negated pattern matches, otherwise a match when a
/// positive one does.
fn reference_match(patterns: &[crate::known_hosts::HostPattern], text: &[u8]) -> bool {
    let mut positive = false;
    for pattern in patterns {
        if reference_glob(pattern.pattern.as_bytes(), text) {
            if pattern.negated {
                return false;
            }
            positive = true;
        }
    }
    positive
}

/// `*` matches any run of bytes, `?` exactly one; dynamic programming over (pattern, text).
fn reference_glob(pattern: &[u8], text: &[u8]) -> bool {
    let mut row = vec![false; text.len() + 1];
    row[0] = true;
    for &p in pattern {
        let mut next = vec![false; text.len() + 1];
        if p == b'*' {
            let mut any = false;
            for i in 0..=text.len() {
                any |= row[i];
                next[i] = any;
            }
        } else {
            for i in 1..=text.len() {
                next[i] = row[i - 1] && (p == b'?' || p == text[i - 1]);
            }
        }
        row = next;
    }
    row[text.len()]
}

/// A host name and port from the payload: 2 bytes of port, then the name (lossy UTF-8).
fn host_and_port(payload: &[u8]) -> Option<(String, u16)> {
    let (port, host) = payload.split_first_chunk::<2>()?;
    Some((
        String::from_utf8_lossy(host).into_owned(),
        u16::from_be_bytes(*port),
    ))
}

fn check_written_entry(payload: &[u8]) {
    let Some((host, port)) = host_and_port(payload) else {
        return;
    };
    let Ok(name) = HostName::new(&host, port) else {
        return;
    };
    let key = seed_key();
    for marker in [None, Some(Marker::CertAuthority), Some(Marker::Revoked)] {
        let line = format_entry(marker, &name, &key).expect("a valid name and key format");
        assert!(
            !line.contains(['\n', '\r']),
            "a formatted entry spans lines: {line:?}"
        );
        let file = parse_known_hosts(format!("{line}\n").as_bytes());
        assert!(file.issues().is_empty(), "own line refused: {line:?}");
        assert_eq!(
            file.entries().len(),
            1,
            "own line is not one entry: {line:?}"
        );
        let entry = &file.entries()[0];
        assert_eq!(entry.line, 1);
        assert_eq!(entry.marker, marker);
        assert_eq!(entry.key.key_data(), &key);
        let HostSpec::Patterns(patterns) = &entry.hosts else {
            panic!("a plain entry parsed as hashed: {line:?}");
        };
        assert_eq!(
            patterns.len(),
            1,
            "a name injected a second pattern: {line:?}"
        );
        assert!(!patterns[0].negated);
        assert_eq!(patterns[0].pattern, name.lookup());
        assert!(entry.hosts.matches(&name));
    }
}

fn check_hashed_entry(payload: &[u8]) {
    let Some((host, port)) = host_and_port(payload) else {
        return;
    };
    let Ok(name) = HostName::new(&host, port) else {
        return;
    };
    let mut salt = [0u8; 20];
    for (slot, byte) in salt.iter_mut().zip(payload.iter().cycle()) {
        *slot = *byte;
    }
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(&salt).expect("HMAC takes any key");
    mac.update(name.lookup().as_bytes());
    let field = format!(
        "|1|{}|{}",
        Base64::encode_string(&salt),
        Base64::encode_string(&mac.finalize().into_bytes())
    );
    let file = parse_known_hosts(format!("{field} {SEED_KEY_LINE}\n").as_bytes());
    assert!(file.issues().is_empty(), "hashed field refused: {field}");
    assert_eq!(file.entries().len(), 1);
    let entry = &file.entries()[0];
    assert!(matches!(entry.hosts, HostSpec::Hashed { .. }));
    assert!(
        entry.hosts.matches(&name),
        "a hashed host lost its own name"
    );
    if let Some(neighbour) = port
        .checked_add(1)
        .and_then(|port| HostName::new(&host, port).ok())
    {
        assert_ne!(neighbour.lookup(), name.lookup());
        assert!(
            !entry.hosts.matches(&neighbour),
            "a hashed host matched another name"
        );
    }
}
