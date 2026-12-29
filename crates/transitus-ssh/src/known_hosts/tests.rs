use russh::keys::PrivateKey;
use russh::keys::ssh_key::Algorithm;

use super::*;

fn key() -> PublicKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .unwrap()
        .public_key()
        .clone()
}

fn line(hosts: &str, key: &PublicKey) -> String {
    format!("{hosts} {}", format_key(key.key_data()).unwrap())
}

fn name(host: &str, port: u16) -> HostName {
    HostName::new(host, port).unwrap()
}

fn hashed(salt: &[u8; 20], lookup: &str) -> String {
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(salt).unwrap();
    mac.update(lookup.as_bytes());
    format!(
        "|1|{}|{}",
        Base64::encode_string(salt),
        Base64::encode_string(&mac.finalize().into_bytes())
    )
}

#[test]
fn lookup_names_follow_openssh() {
    assert_eq!(name("Example.COM", 22).lookup(), "example.com");
    assert_eq!(name("example.com", 2222).lookup(), "[example.com]:2222");
    assert_eq!(name("::1", 22).lookup(), "::1");
    assert_eq!(name("::1", 2200).lookup(), "[::1]:2200");
    assert_eq!(name("Example.com", 2222).host(), "example.com");
}

#[test]
fn host_names_that_could_inject_patterns_or_lines_are_refused() {
    for bad in [
        "", "*", "a*", "h?st", "!host", "a,b", "a b", "a\tb", "a\nb", "[a]", "|1|x|y", "@revoked",
        "#x",
    ] {
        assert!(HostName::new(bad, 22).is_err(), "{bad:?}");
    }
    assert!(HostName::new(&"a".repeat(256), 22).is_err());
    assert!(HostName::new("fe80::1%eth0", 22).is_ok());
}

#[test]
fn glob_semantics_match_openssh_match_pattern() {
    let cases = [
        ("*", "anything", true),
        ("*", "", true),
        ("*.example.com", "a.example.com", true),
        ("*.example.com", "example.com", false),
        ("h?st", "host", true),
        ("h?st", "hst", false),
        ("a*b*c", "aXXbYYc", true),
        ("a*b*c", "aXXbYY", false),
        ("[*]:2222", "[a.b]:2222", true),
        ("[*]:2222", "[a.b]:22", false),
        ("abc", "abcd", false),
        ("**", "x", true),
    ];
    for (pattern, text, expected) in cases {
        assert_eq!(
            glob_match(pattern.as_bytes(), text.as_bytes()),
            expected,
            "{pattern} vs {text}"
        );
    }
}

#[test]
fn pattern_lists_honour_negation_and_case() {
    let k = key();
    let file = parse_known_hosts(line("*.Corp.example,!Bastion.corp.example", &k).as_bytes());
    assert!(file.issues().is_empty());
    let spec = &file.entries()[0].hosts;
    assert!(spec.matches(&name("web.corp.example", 22)));
    assert!(!spec.matches(&name("bastion.corp.example", 22)));
    assert!(!spec.matches(&name("web.corp.example", 2222)));
    assert!(!spec.matches(&name("other.example", 22)));
}

#[test]
fn hashed_hosts_match_by_hmac_sha1() {
    let k = key();
    let salt = [7u8; 20];
    let text = format!(
        "{}\n{}\n",
        line(&hashed(&salt, "example.com"), &k),
        line(&hashed(&salt, "[example.com]:2222"), &k)
    );
    let file = parse_known_hosts(text.as_bytes());
    assert!(file.issues().is_empty(), "{:?}", file.issues());
    assert_eq!(file.matching(&name("example.com", 22)).count(), 1);
    assert_eq!(file.matching(&name("EXAMPLE.com", 2222)).count(), 1);
    assert_eq!(file.matching(&name("example.org", 22)).count(), 0);
    assert_eq!(file.matching(&name("example.com", 2223)).count(), 0);
}

#[test]
fn markers_comments_and_crlf_parse() {
    let (ca, revoked, plain) = (key(), key(), key());
    let text = format!(
        "# comment\r\n\r\n@cert-authority *.example.com {}\r\n@revoked * {}\r\n  {}  trailing comment\r\n",
        format_key(ca.key_data()).unwrap(),
        format_key(revoked.key_data()).unwrap(),
        line("host", &plain),
    );
    let file = parse_known_hosts(text.as_bytes());
    assert!(file.issues().is_empty(), "{:?}", file.issues());
    let markers: Vec<_> = file.entries().iter().map(|e| e.marker).collect();
    assert_eq!(
        markers,
        [Some(Marker::CertAuthority), Some(Marker::Revoked), None]
    );
    assert_eq!(file.entries()[2].line, 5);
    assert_eq!(file.entries()[2].key.key_data(), plain.key_data());
}

#[test]
fn malformed_lines_are_skipped_and_reported() {
    let good = key();
    let text = [
        b"host ssh-ed25519".to_vec(),
        b"@bogus host ssh-ed25519 AAAA".to_vec(),
        b"host ssh-ed25519 !!notbase64!!".to_vec(),
        b"|1|short|AAAA ssh-ed25519 AAAA".to_vec(),
        b"|2|x|y ssh-ed25519 AAAA".to_vec(),
        vec![0xff, 0xfe, b' ', b'x'],
        b"a,!,b ssh-ed25519 AAAA".to_vec(),
        // Key type disagrees with the blob.
        format!(
            "host ssh-rsa {}",
            format_key(good.key_data())
                .unwrap()
                .split(' ')
                .nth(1)
                .unwrap()
        )
        .into_bytes(),
        line("ok", &good).into_bytes(),
    ]
    .join(&b'\n');
    let file = parse_known_hosts(&text);
    let kinds: Vec<_> = file.issues().iter().map(|i| (i.line, &i.kind)).collect();
    assert_eq!(file.entries().len(), 1, "{kinds:?}");
    assert_eq!(file.entries()[0].line, 9);
    assert_eq!(file.issues().len(), 8, "{kinds:?}");
    assert!(matches!(
        file.issues()[0].kind,
        ParseIssueKind::MissingFields
    ));
    assert!(matches!(
        file.issues()[1].kind,
        ParseIssueKind::UnknownMarker(_)
    ));
    assert!(matches!(
        file.issues()[2].kind,
        ParseIssueKind::InvalidKey(_)
    ));
    assert!(matches!(
        file.issues()[3].kind,
        ParseIssueKind::InvalidHashedHost
    ));
    assert!(matches!(
        file.issues()[5].kind,
        ParseIssueKind::MissingFields
    ));
    assert!(matches!(
        file.issues()[7].kind,
        ParseIssueKind::InvalidKey(_)
    ));
    // The damaged entry for `host` is attributable to it.
    assert_eq!(file.malformed_lines_for(&name("host", 22)), vec![1, 3, 8]);
}

/// Found by the `ssh_known_hosts` fuzz target: the key parser quotes the algorithm
/// name spelled in the blob (here `ssh-ed2551` plus a backspace), and an unknown marker is
/// shown as written, so both put file bytes into the issue text.
#[test]
fn issue_texts_never_carry_control_characters() {
    let text = "host ssh-ed25519 AAAAC3NzaC1lZDI1NTEIAAAA5MOqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n\
                @\u{1b}[2J\u{202e}x host ssh-ed25519 AAAA\n";
    let file = parse_known_hosts(text.as_bytes());
    assert_eq!(file.issues().len(), 2, "{:?}", file.issues());
    for issue in file.issues() {
        let shown = issue.to_string();
        assert!(
            !shown.contains(|c: char| c.is_control() || c == '\u{202e}'),
            "{shown:?}"
        );
    }
    assert!(matches!(
        file.issues()[1].kind,
        ParseIssueKind::UnknownMarker(ref marker) if marker == "@?[2J?x"
    ));
}

#[test]
fn oversized_input_is_truncated_not_panicking() {
    let long_line = vec![b'a'; MAX_LINE_BYTES + 10];
    let file = parse_known_hosts(&long_line);
    assert_eq!(file.issues()[0].kind, ParseIssueKind::LineTooLong);

    let many = "\n".repeat(MAX_LINES + 5);
    let file = parse_known_hosts(many.as_bytes());
    assert!(file.is_truncated());
    assert_eq!(file.issues().len(), 1);

    let pats = vec!["h"; MAX_HOST_PATTERNS + 1].join(",");
    let file = parse_known_hosts(format!("{pats} ssh-ed25519 AAAA").as_bytes());
    assert!(matches!(
        file.issues()[0].kind,
        ParseIssueKind::InvalidHostPattern(_)
    ));
}

/// Deterministic pseudo-random and mutated inputs: parsing must never panic.
#[test]
fn parser_survives_arbitrary_bytes() {
    let k = key();
    let seed_lines = [
        line("host,[h]:22,!x,*.y", &k),
        format!("@cert-authority * {}", format_key(k.key_data()).unwrap()),
        line(&hashed(&[1; 20], "host"), &k),
    ]
    .join("\n");
    let seed = seed_lines.as_bytes();
    const SPICE: &[u8] = b"|,!*?@#\n\r\t []";
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..3000 {
        let mut input = seed.to_vec();
        for _ in 0..(next() % 8) {
            let at = (next() as usize) % (input.len() + 1);
            match next() % 3 {
                0 if at < input.len() => input[at] = next() as u8,
                1 => input.insert(at, SPICE[(next() as usize) % SPICE.len()]),
                _ if at < input.len() => {
                    input.remove(at);
                }
                _ => {}
            }
        }
        let file = parse_known_hosts(&input);
        let _ = file.matching(&name("host", 22)).count();
        let _ = file.malformed_lines_for(&name("host", 22));
    }
    for _ in 0..500 {
        let bytes: Vec<u8> = (0..(next() % 512)).map(|_| next() as u8).collect();
        let _ = parse_known_hosts(&bytes);
    }
}

#[test]
fn store_adds_replaces_and_preserves_unrelated_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = KnownHostsStore::default_path(dir.path());
    let (old, new, other) = (key(), key(), key());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = format!(
        "# keep me\n{}\n{}\n{}\n@bogus marker line\n{}\n",
        line("host", &old),
        line("host,alias", &old),
        line("*.wild", &old),
        line("other", &other),
    );
    std::fs::write(&path, &original).unwrap();
    let store = KnownHostsStore::new(&path);

    let host = name("host", 22);
    assert!(!store.add_host_key(&host, old.key_data()).unwrap());
    let wild = name("x.wild", 22);
    let outcome = store.replace_host_key(&host, new.key_data()).unwrap();
    assert_eq!(outcome.removed, 2);
    assert!(outcome.appended);
    assert!(outcome.retained_wildcard_lines.is_empty());

    let text = std::fs::read_to_string(&path).unwrap();
    let expected = format!(
        "# keep me\n{}\n{}\n@bogus marker line\n{}\n{}\n",
        line("alias", &old),
        line("*.wild", &old),
        line("other", &other),
        line("host", &new),
    );
    assert_eq!(text, expected);

    let file = store.load().unwrap();
    let keys: Vec<_> = file.matching(&host).map(|e| e.key.clone()).collect();
    assert_eq!(keys, vec![new.clone()]);
    assert_eq!(file.matching(&wild).count(), 1);
    assert_eq!(file.issues().len(), 1, "unknown marker line kept");
}

#[test]
fn store_refuses_to_rewrite_an_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_hosts");
    let big = "#\n".repeat(MAX_LINES + 1);
    std::fs::write(&path, &big).unwrap();
    let store = KnownHostsStore::new(&path);
    let err = store
        .add_host_key(&name("h", 22), key().key_data())
        .unwrap_err();
    assert!(matches!(err, KnownHostsError::TooLarge(_)), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), big);
}

#[test]
fn add_marker_rejects_injection() {
    let dir = tempfile::tempdir().unwrap();
    let store = KnownHostsStore::new(dir.path().join("known_hosts"));
    let k = key();
    for bad in ["a b", "a\nb", "", "a,!"] {
        assert!(
            store
                .add_marker(Marker::CertAuthority, bad, k.key_data())
                .is_err(),
            "{bad:?}"
        );
    }
    store
        .add_marker(Marker::CertAuthority, "*.example.com", k.key_data())
        .unwrap();
    let file = store.load().unwrap();
    assert_eq!(file.entries()[0].marker, Some(Marker::CertAuthority));
}

#[test]
fn import_copies_missing_entries_verbatim() {
    let dir = tempfile::tempdir().unwrap();
    let store = KnownHostsStore::new(dir.path().join("known_hosts"));
    let (a, b) = (key(), key());
    store.add_host_key(&name("a", 22), a.key_data()).unwrap();
    let hashed_line = line(&hashed(&[3; 20], "b"), &b);
    let foreign = parse_known_hosts(
        format!("{}\r\n{hashed_line}\r\nbroken line\r\n", line("a", &a)).as_bytes(),
    );
    let report = store.import(&foreign).unwrap();
    assert_eq!(
        report,
        ImportReport {
            added: 1,
            already_present: 1,
            skipped: 1
        }
    );
    let text = std::fs::read_to_string(store.path()).unwrap();
    assert!(text.ends_with(&format!("{hashed_line}\n")), "{text}");
    assert_eq!(store.load().unwrap().matching(&name("b", 22)).count(), 1);
}

#[test]
fn remove_host_drops_only_the_names_of_that_host() {
    let dir = tempfile::tempdir().unwrap();
    let path = KnownHostsStore::default_path(dir.path());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let (a, b, c) = (key(), key(), key());
    let salt = [7; 20];
    let original = format!(
        "# keep me\n{}\r\n{}\n{}\n{}\n{}\n{}\n{}\nnot a known hosts line\n@revoked host {}\n",
        line("host", &a),
        line("host,alias", &b),
        line("[host]:2222", &c),
        line(&hashed(&salt, "host"), &c),
        line(&hashed(&salt, "elsewhere"), &c),
        line("*.wild,host.wild", &a),
        line("*", &a),
        format_key(c.key_data()).unwrap(),
    );
    std::fs::write(&path, &original).unwrap();
    let store = KnownHostsStore::new(&path);
    let host = name("HOST", 22);

    let preview = store.preview_remove_host(&host).unwrap();
    assert_eq!(preview.removed_lines, [2, 3, 5]);
    assert_eq!(preview.retained_wildcard_lines, [8]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    let outcome = store.remove_host(&host).unwrap();
    assert_eq!(outcome, preview);
    let expected = format!(
        "# keep me\n{}\n{}\n{}\n{}\n{}\nnot a known hosts line\n@revoked host {}\n",
        line("alias", &b),
        line("[host]:2222", &c),
        line(&hashed(&salt, "elsewhere"), &c),
        line("*.wild,host.wild", &a),
        line("*", &a),
        format_key(c.key_data()).unwrap(),
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);

    let other_port = store.remove_host(&name("host", 2222)).unwrap();
    assert_eq!(other_port.removed_lines, [3]);
    assert!(
        !std::fs::read_to_string(&path)
            .unwrap()
            .contains("[host]:2222")
    );
}

#[test]
fn remove_host_writes_nothing_without_a_match_and_creates_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = KnownHostsStore::default_path(dir.path());
    let store = KnownHostsStore::new(&path);
    let host = name("host", 22);

    assert_eq!(store.remove_host(&host).unwrap(), RemoveOutcome::default());
    assert!(!path.parent().unwrap().exists(), "no directory either");
    assert_eq!(
        store.preview_remove_host(&host).unwrap(),
        RemoveOutcome::default()
    );

    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = format!("{}\r\n# c\n", line("other", &key()));
    std::fs::write(&path, &original).unwrap();
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert_eq!(store.remove_host(&host).unwrap(), RemoveOutcome::default());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        before
    );
}

#[test]
fn remove_host_reports_a_busy_store_and_refuses_an_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = KnownHostsStore::default_path(dir.path());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = format!("{}\n", line("host", &key()));
    std::fs::write(&path, &original).unwrap();
    let store = KnownHostsStore::new(&path).with_lock_timeout(Duration::ZERO);

    let held = FileLock::try_acquire(path.parent().unwrap()).unwrap();
    let err = store.remove_host(&name("host", 22)).unwrap_err();
    assert!(
        matches!(err, KnownHostsError::Lock(LockError::TimedOut(..))),
        "{err}"
    );
    drop(held);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    let big = "#\n".repeat(MAX_LINES + 1);
    std::fs::write(&path, &big).unwrap();
    let err = store.remove_host(&name("host", 22)).unwrap_err();
    assert!(matches!(err, KnownHostsError::TooLarge(_)), "{err}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), big);
}

#[test]
fn the_system_openssh_files_include_the_global_file() {
    let global = OpenSshKnownHosts::global_file().expect("a global known_hosts path");
    #[cfg(not(windows))]
    assert_eq!(global, Path::new("/etc/ssh/ssh_known_hosts"));
    #[cfg(windows)]
    assert!(
        global.ends_with(Path::new("ssh").join("ssh_known_hosts")),
        "{global:?}"
    );
    assert_eq!(OpenSshKnownHosts::system().global, Some(global));
}

#[test]
fn openssh_sources_list_user_global_and_extra_files_once_in_order() {
    let files = OpenSshKnownHosts {
        user: Some(PathBuf::from("/u/known_hosts")),
        global: Some(PathBuf::from("/etc/ssh/ssh_known_hosts")),
    };
    let extra = [
        PathBuf::from("/srv/revoked"),
        PathBuf::from("/u/known_hosts"),
    ];
    let paths: Vec<PathBuf> = files
        .sources(&extra)
        .iter()
        .map(|source| source.path().to_path_buf())
        .collect();
    assert_eq!(
        paths,
        [
            PathBuf::from("/u/known_hosts"),
            PathBuf::from("/etc/ssh/ssh_known_hosts"),
            PathBuf::from("/srv/revoked"),
        ]
    );
    assert!(OpenSshKnownHosts::default().sources(&[]).is_empty());
}

/// `text` followed by a comment in Latin-1.
fn with_latin1_comment(text: &str) -> Vec<u8> {
    let mut line = format!("{text} caf").into_bytes();
    line.extend_from_slice(b"\xe9\n");
    line
}

#[test]
fn a_revocation_with_a_latin1_comment_still_revokes() {
    let revoked = key();
    let file = parse_known_hosts(&with_latin1_comment(&format!(
        "@revoked {}",
        line("host", &revoked)
    )));

    assert!(file.issues().is_empty(), "{:?}", file.issues());
    let host = name("host", 22);
    let entry = file.matching(&host).next().expect("an entry");
    assert_eq!(entry.marker, Some(Marker::Revoked));
    assert_eq!(entry.key.key_data(), revoked.key_data());
}

#[test]
fn a_trusted_line_with_a_latin1_comment_matches() {
    let trusted = key();
    let file = parse_known_hosts(&with_latin1_comment(&line("host", &trusted)));

    let host = name("host", 22);
    let entry = file.matching(&host).next().expect("an entry");
    assert_eq!(entry.marker, None);
    assert_eq!(entry.key.key_data(), trusted.key_data());
}

#[test]
fn removing_a_name_keeps_the_comment_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_hosts");
    let trusted = key();
    std::fs::write(&path, with_latin1_comment(&line("host,alias", &trusted))).unwrap();

    KnownHostsStore::new(&path)
        .remove_host(&name("host", 22))
        .unwrap();

    assert_eq!(
        std::fs::read(&path).unwrap(),
        with_latin1_comment(&line("alias", &trusted))
    );
}

#[test]
fn a_non_utf8_key_field_is_still_an_issue() {
    let mut text = line("host", &key()).into_bytes();
    text.push(0xe9);
    let file = parse_known_hosts(&text);

    assert!(file.entries().is_empty());
    assert!(matches!(
        file.issues()[0].kind,
        ParseIssueKind::InvalidKey(_)
    ));
    assert_eq!(file.malformed_lines_for(&name("host", 22)), [1]);
}

#[test]
fn a_stray_byte_in_a_host_name_or_marker_never_opens_a_host_up() {
    let rest = line("", &key());
    let mut text = b"server.lan\xa0,other".to_vec();
    text.extend_from_slice(rest.as_bytes());
    text.extend_from_slice(b"\n@revoked\xa0 gone.lan");
    text.extend_from_slice(rest.as_bytes());
    text.extend_from_slice(b"\n# caf\xe9\n");
    let file = parse_known_hosts(&text);

    // Not trusted under the damaged name, and not asked about as a new host either.
    assert_eq!(file.matching(&name("server.lan", 22)).count(), 0);
    assert_eq!(file.malformed_lines_for(&name("server.lan", 22)), [1]);
    assert_eq!(file.matching(&name("other", 22)).count(), 1);
    let gone = name("gone.lan", 22);
    let revocation = file.matching(&gone).next().expect("an entry");
    assert_eq!(revocation.marker, Some(Marker::Revoked));
    assert_eq!(file.issues().len(), 1, "{:?}", file.issues());
}

/// One line `<field> <key>`, where `field` can hold any bytes.
fn raw_line(field: &[u8], key: &PublicKey) -> Vec<u8> {
    [field, line("", key).as_bytes()].concat()
}

#[test]
fn a_damaged_exclusion_still_excludes_its_host() {
    // The byte came on top of the name, replaced a letter, the `!` or the comma before it.
    let fields: [&[u8]; 5] = [
        b"*.lan,!bad\xe9.lan",
        b"*.lan,!b\xe9d.lan",
        b"*.lan,\xe9bad.lan",
        b"*.lan,!bad.lan\xe9!worse.lan",
        b"*.lan,other.lan\xe9!bad.lan",
    ];
    for marker in [&b""[..], b"@cert-authority "] {
        for field in fields {
            let file = parse_known_hosts(&raw_line(&[marker, field].concat(), &key()));
            let shown = String::from_utf8_lossy(field);

            assert_eq!(file.entries().len(), 1, "{shown}");
            assert_eq!(file.matching(&name("bad.lan", 22)).count(), 0, "{shown}");
            assert_eq!(file.matching(&name("good.lan", 22)).count(), 1, "{shown}");
        }
    }
}

#[test]
fn a_damaged_name_next_to_intact_ones_changes_nothing_for_them() {
    let file = parse_known_hosts(&raw_line(b"*.lan,serv\xe9r.net,\xe9", &key()));

    assert_eq!(file.matching(&name("good.lan", 22)).count(), 1);
    assert_eq!(file.matching(&name("server.net", 22)).count(), 0);
}

#[test]
fn unreadable_revocations_are_reported_for_the_hosts_they_may_name() {
    let unread = |text: &str, host: &str| {
        parse_known_hosts(text.as_bytes()).unread_revocations_for(&name(host, 22))
    };
    for text in ["@revoked host ssh-ed25519 not-base64", "@revoked host"] {
        assert_eq!(unread(text, "host"), [1], "{text}");
        assert!(unread(text, "other").is_empty(), "{text}");
    }
    for text in [
        "@revoked * junk",
        "@revoked |1|bad ssh-ed25519 AAAA",
        "@revoked",
    ] {
        assert_eq!(unread(text, "host"), [1], "{text}");
        assert_eq!(unread(text, "other"), [1], "{text}");
    }
    assert!(unread("host ssh-ed25519 not-base64", "host").is_empty());
    assert!(unread("@cert-authority host ssh-ed25519 not-base64", "host").is_empty());

    // What is reported for `host` and `other`, and whether first use of each is blocked.
    let report = |text: &[u8]| {
        let file = parse_known_hosts(text);
        ["host", "other"].map(|host| {
            let host = name(host, 22);
            let unread = !file.unread_revocations_for(&host).is_empty();
            (unread, !file.malformed_lines_for(&host).is_empty())
        })
    };
    let named = [(true, true), (false, false)];
    let everywhere = [(true, false), (true, false)];
    let silent = [(false, false), (false, false)];

    let entry = line("host", &key());
    let comment = "c".repeat(MAX_LINE_BYTES);
    let long = |start: &str| format!("{start} {comment}").into_bytes();
    assert_eq!(report(&long(&format!("@revoked {entry}"))), named);
    assert_eq!(report(&long(&format!("\u{a0} @revoked {entry}"))), named);
    assert_eq!(report(&long(&format!("@revoked\u{a0}{entry}"))), everywhere);
    let long_host = format!("@revoked {comment} {}", line("", &key()));
    assert_eq!(report(long_host.as_bytes()), everywhere);
    assert_eq!(report(&long(&entry)), silent);

    for text in [
        &b"@revoked\xa0host junk"[..],
        "@revoked\u{a0}host junk".as_bytes(),
        b"@revoked ho\xe9st junk",
        b"@revoked \xa0 host junk",
    ] {
        let shown = String::from_utf8_lossy(text);
        let file = parse_known_hosts(text);
        for host in ["host", "other"] {
            assert_eq!(file.unread_revocations_for(&name(host, 22)), [1], "{shown}");
        }
        assert!(
            file.malformed_lines_for(&name("other", 22)).is_empty(),
            "{shown}"
        );
    }

    for marker in [
        &b"\xef\xbb\xbf@revoked host"[..],
        b"\xa0@revoked host",
        b"\xa0 @revoked host",
        b"\xffrevoked host",
    ] {
        let shown = String::from_utf8_lossy(marker);
        let good = raw_line(marker, &key());
        assert_eq!(report(&good), named, "{shown}");
        assert!(parse_known_hosts(&good).entries().is_empty(), "{shown}");
        assert_eq!(report(&[marker, b" junk"].concat()), named, "{shown}");
    }

    for field in [&b"\xff"[..], b"\xffed"] {
        assert_eq!(
            report(&raw_line(field, &key())).map(|(unread, _)| unread),
            [false, false]
        );
    }

    let listed = parse_known_hosts("@revoked good,bad\u{e9} junk".as_bytes());
    assert_eq!(listed.malformed_lines_for(&name("good", 22)), [1]);
    // A damaged exclusion behind junk still keeps first use of its host open.
    let excluded = parse_known_hosts(b"\xa0@revoked *,!host\xe9 junk");
    assert!(excluded.malformed_lines_for(&name("host", 22)).is_empty());
}

#[test]
fn a_damaged_revocation_revokes_its_key_for_every_host() {
    let hashed = b"@revoked |1|F1E1KeoE/eEWhi10WpGv4\xe9OdiO6Y=|3988QV0VE8wmZL7suNrYQLITLCg=";
    let fields: [&[u8]; 7] = [
        b"@revoked host\xe9",
        b"@revoked h\xe9st",
        b"@revoked host\xe9other",
        b"@revoked *,!host\xe9",
        b"@rev\xe9ked h\xe9st",
        b"@revoked\xa0host",
        hashed,
    ];
    for field in fields {
        let revoked = key();
        let file = parse_known_hosts(&raw_line(field, &revoked));
        let shown = String::from_utf8_lossy(field);

        let host = name("host", 22);
        let entry = file.matching(&host).next().expect(&shown);
        assert_eq!(entry.marker, Some(Marker::Revoked), "{shown}");
        assert_eq!(entry.key.key_data(), revoked.key_data(), "{shown}");
    }

    // The byte stands for the space before the key.
    let revoked = key();
    let mut text = b"@revoked host\xa0".to_vec();
    text.extend_from_slice(line("", &revoked).trim_start().as_bytes());
    let file = parse_known_hosts(&text);
    assert_eq!(file.matching(&name("host", 22)).count(), 1);
}
