use super::*;

fn provided_names(policy: &AdminPolicy) -> Vec<&str> {
    policy
        .protocol_profiles
        .iter()
        .map(ProvidedProfile::name)
        .collect()
}

/// The issue reasons, sorted, of the provided profile issues.
fn provided_reasons(issues: &[PolicyIssue]) -> Vec<String> {
    let mut reasons: Vec<String> = issues
        .iter()
        .filter(|issue| {
            issue.key.starts_with("protocol_profiles") || issue.key.starts_with("ProtocolProfiles")
        })
        .map(|issue| issue.reason.clone())
        .collect();
    reasons.sort();
    reasons
}

/// The five refused entries of the plan, each the only problem of its entry.
fn refused_entries() -> [(&'static str, String, &'static str); 5] {
    [
        (
            "ssh",
            ProfileProtocol::Ssh.builtin_id().0.to_string(),
            "built-in",
        ),
        ("rdp", PROVIDED_A.to_owned(), "already uses this id"),
        ("telnet", PROVIDED_C.to_owned(), "the name is empty"),
        ("gopher", PROVIDED_C.to_owned(), "unknown protocol `gopher`"),
        ("vnc", PROVIDED_C.to_owned(), "the port must not be 0"),
    ]
}

#[test]
fn toml_protocol_profiles_round_trip_every_unit_and_refuse_bad_entries_one_by_one() {
    use crate::model::{RdpProtocolProfile, SshProtocolProfile};

    let mut ssh = SshProtocolProfile::empty("Jump".to_owned());
    ssh.id = ProtocolProfileId(Uuid::parse_str(PROVIDED_A).expect("uuid"));
    ssh.endpoint.port = Some(2222);
    ssh.login.user_name = Some("ops".to_owned());
    ssh.terminal.cursor_blink = Some(false);
    ssh.terminal.scrollback_lines = Some(20_000);
    let mut rdp = RdpProtocolProfile::empty("Desktops".to_owned());
    rdp.id = ProtocolProfileId(Uuid::parse_str(PROVIDED_B).expect("uuid"));
    rdp.endpoint.port = Some(3390);
    rdp.connect.attempts = Some(3);
    let valid = [ProvidedProfile::Ssh(ssh), ProvidedProfile::Rdp(rdp)];
    #[derive(Serialize)]
    struct File<'a> {
        protocol_profiles: &'a [ProvidedProfile],
    }
    let mut body = ::toml::to_string(&File {
        protocol_profiles: &valid,
    })
    .expect("serialize");
    for (protocol, id, _) in refused_entries() {
        let name = if protocol == "telnet" { "" } else { "Refused" };
        body.push_str(&provided_entry(protocol, &id, name));
        if protocol == "vnc" {
            body.push_str("endpoint = { port = 0 }\n");
        }
    }

    let (policy, issues) = parse_policy_toml(&body, "10-profiles.toml").expect("toml");

    assert_eq!(
        policy.protocol_profiles.iter().collect::<Vec<_>>(),
        valid.iter().collect::<Vec<_>>()
    );
    let reasons = provided_reasons(&issues);
    assert_eq!(reasons.len(), 5, "{issues:#?}");
    for (_, _, needle) in refused_entries() {
        assert!(
            reasons.iter().any(|reason| reason.contains(needle)),
            "{needle}: {reasons:?}"
        );
    }
    assert!(
        issues
            .iter()
            .all(|issue| issue.source == "10-profiles.toml")
    );
    assert!(
        issues
            .iter()
            .any(|issue| issue.key == "protocol_profiles #3")
    );
}

#[test]
fn a_protocol_profiles_key_that_is_not_an_array_of_tables_is_reported() {
    let (policy, issues) =
        parse_policy_toml("protocol_profiles = \"ssh\"\n", "test.toml").expect("toml");
    assert!(policy.protocol_profiles.is_empty());
    assert_eq!(issues.len(), 1);
    assert!(issues[0].reason.contains("array of tables"));
    let (policy, issues) =
        parse_policy_toml("protocol_profiles = [1]\n", "test.toml").expect("toml");
    assert!(policy.protocol_profiles.is_empty());
    assert_eq!(issues[0].key, "protocol_profiles #1");
}

#[test]
fn a_repeated_provided_id_across_files_keeps_the_first_sorted_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("20-second.toml"),
        format!(
            "{}{}",
            provided_entry("ssh", PROVIDED_A, "Second"),
            provided_entry("telnet", PROVIDED_B, "Lab")
        ),
    )
    .expect("write");
    std::fs::write(
        dir.path().join("10-first.toml"),
        provided_entry("ssh", PROVIDED_A, "First"),
    )
    .expect("write");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(provided_names(&policy), ["First", "Lab"]);
    assert_eq!(issues.len(), 1, "{issues:#?}");
    assert!(issues[0].source.ends_with("20-second.toml"));
    assert_eq!(issues[0].key, "protocol_profiles");
    assert!(issues[0].reason.contains("already uses this id"));
    assert!(issues[0].value.starts_with("Second"));
}

#[test]
fn a_profile_in_an_untrusted_policy_file_is_not_provided() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-trusted.toml"),
        provided_entry("ssh", PROVIDED_A, "Trusted"),
    )
    .expect("write");
    std::fs::write(
        dir.path().join("20-writable.toml"),
        provided_entry("ssh", PROVIDED_B, "Untrusted"),
    )
    .expect("write");

    let (policy, issues) = merge_policy_files_checked(dir.path(), &|path| {
        path.ends_with("20-writable.toml")
            .then(|| "writable by group or others".to_owned())
    });

    assert_eq!(provided_names(&policy), ["Trusted"]);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "policy file");
}

/// A registry source with only the `ProtocolProfiles` subkey.
struct ProfileValues(Result<Vec<SubkeyValue>, String>);

impl PolicySource for ProfileValues {
    fn kind(&self, _: &str) -> ValueKind {
        ValueKind::Missing
    }

    fn string(&self, _: &str) -> Option<String> {
        None
    }

    fn dword(&self, _: &str) -> Option<u32> {
        None
    }

    fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
        if name == PROTOCOL_PROFILES_SUBKEY {
            self.0.clone()
        } else {
            Ok(Vec::new())
        }
    }
}

/// A registry source with only the `SshKnownHostsFiles` subkey.
struct KnownHostsValues(Result<Vec<SubkeyValue>, String>);

impl PolicySource for KnownHostsValues {
    fn kind(&self, _: &str) -> ValueKind {
        ValueKind::Missing
    }

    fn string(&self, _: &str) -> Option<String> {
        None
    }

    fn dword(&self, _: &str) -> Option<u32> {
        None
    }

    fn subkey_strings(&self, name: &str) -> Result<Vec<SubkeyValue>, String> {
        if name == SSH_KNOWN_HOSTS_SUBKEY {
            self.0.clone()
        } else {
            Ok(Vec::new())
        }
    }
}

#[test]
fn known_hosts_files_need_absolute_paths_and_add_up_across_policy_files() {
    let absolute = if cfg!(windows) {
        [r"C:\ssh\revoked", r"C:\ssh\cas"]
    } else {
        ["/srv/ssh/revoked", "/srv/ssh/cas"]
    };
    let values: Vec<SubkeyValue> = vec![
        ("2".to_owned(), Ok(absolute[1].to_owned())),
        ("1".to_owned(), Ok(absolute[0].to_owned())),
        ("3".to_owned(), Ok("relative/known_hosts".to_owned())),
        ("4".to_owned(), Err(ValueKind::Dword)),
        ("5".to_owned(), Ok("  ".to_owned())),
        ("6".to_owned(), Ok(absolute[0].to_owned())),
    ];
    let (policy, issues) = map_registry_policy(&KnownHostsValues(Ok(values)));
    assert_eq!(
        policy.ssh_known_hosts_files,
        [PathBuf::from(absolute[0]), PathBuf::from(absolute[1])]
    );
    let keys: Vec<&str> = issues.iter().map(|issue| issue.key.as_str()).collect();
    assert_eq!(keys, [r"SshKnownHostsFiles\3", r"SshKnownHostsFiles\4"]);

    let (unreadable, issues) =
        map_registry_policy(&KnownHostsValues(Err("access denied".to_owned())));
    assert!(unreadable.ssh_known_hosts_files.is_empty());
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, SSH_KNOWN_HOSTS_SUBKEY);

    let toml = |paths: &[&str]| {
        let quoted: Vec<String> = paths.iter().map(|path| format!("{path:?}")).collect();
        parse_policy_toml(
            &format!("ssh_known_hosts_files = [{}]\n", quoted.join(", ")),
            "test.toml",
        )
        .expect("toml")
    };
    let (first, issues) = toml(&[absolute[0], "relative"]);
    assert_eq!(first.ssh_known_hosts_files, [PathBuf::from(absolute[0])]);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ssh_known_hosts_files");
    let (second, issues) = toml(&[absolute[1], absolute[0]]);
    assert!(issues.is_empty(), "{issues:#?}");
    let merged = merge_admin_policy(first, second, "test.toml", &mut Vec::new());
    assert_eq!(
        merged.ssh_known_hosts_files,
        [PathBuf::from(absolute[0]), PathBuf::from(absolute[1])]
    );
    assert!(AdminPolicy::default().ssh_known_hosts_files.is_empty());
}

#[test]
fn registry_protocol_profiles_are_read_in_value_name_order_and_refused_one_by_one() {
    let text = |protocol: &str, id: &str, name: &str, extra: &str| {
        format!("{{ protocol = \"{protocol}\", id = \"{id}\", name = \"{name}\"{extra} }}")
    };
    let mut values: Vec<SubkeyValue> = vec![
        (
            "b".to_owned(),
            Ok(text(
                "telnet",
                PROVIDED_B,
                "Lab",
                ", endpoint = { port = 2323 }",
            )),
        ),
        (
            "a".to_owned(),
            Ok(format!(
                "protocol = \"ssh\"\nid = \"{PROVIDED_A}\"\nname = \"Jump\"\n"
            )),
        ),
        ("z-dword".to_owned(), Err(ValueKind::Dword)),
    ];
    for (index, (protocol, id, _)) in refused_entries().into_iter().enumerate() {
        let name = if protocol == "telnet" { "" } else { "Refused" };
        let extra = if protocol == "vnc" {
            ", endpoint = { port = 0 }"
        } else {
            ""
        };
        values.push((format!("r{index}"), Ok(text(protocol, &id, name, extra))));
    }

    let (policy, issues) = map_registry_policy(&ProfileValues(Ok(values)));

    assert_eq!(provided_names(&policy), ["Jump", "Lab"]);
    let reasons = provided_reasons(&issues);
    assert_eq!(reasons.len(), 6, "{issues:#?}");
    for (_, _, needle) in refused_entries() {
        assert!(
            reasons.iter().any(|reason| reason.contains(needle)),
            "{needle}: {reasons:?}"
        );
    }
    let dword = issues
        .iter()
        .find(|issue| issue.key == r"ProtocolProfiles\z-dword")
        .expect("the DWORD value is reported");
    assert!(dword.reason.contains("expected REG_SZ, found REG_DWORD"));
    assert!(issues.iter().all(|issue| issue.source == "registry"));
}

#[test]
fn an_unreadable_protocol_profiles_subkey_is_reported() {
    let (policy, issues) = map_registry_policy(&ProfileValues(Err(
        "the subkey cannot be opened: denied".to_owned(),
    )));
    assert!(policy.protocol_profiles.is_empty());
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, PROTOCOL_PROFILES_SUBKEY);
    assert!(issues[0].reason.contains("denied"));
}

#[test]
fn a_provided_profile_that_does_not_parse_is_reported_without_its_port_knock() {
    let profile = |knock: &str| {
        format!(
            "protocol = \"ssh\"\nid = \"5d2e3f9a-69b7-4c9f-8e1d-3c7a2b4f8d01\"\nname = \"A\"\n{knock}\n"
        )
    };
    let assert_hidden = |text: &str| assert!(!text.contains("47001"), "{text}");
    for (knock, reason) in [
        (
            "[ssh]\nknock = [{ port = \"47001\" }]",
            "invalid type: string",
        ),
        ("[ssh]\nknock = [{ port = 47001 47001 }]", "line 5, column "),
    ] {
        let err = ProvidedProfile::from_text(&profile(knock)).expect_err("refused");
        assert!(err.contains(reason), "{err}");
        assert_hidden(&err);
    }
    let err = ProvidedProfile::from_text("{ knock = 47001 47001 }").expect_err("refused");
    assert!(err.starts_with("line 1, column 11: "), "{err}");
    assert_hidden(&err);

    // One pair of brackets instead of two.
    let file = format!(
        "[protocol_profiles]\n{}",
        profile("ssh.knock = [{ port = 47001 }]")
    );
    for file in [file, "protocol_profiles = [[47001]]\n".to_owned()] {
        let (_, issues) = parse_policy_toml(&file, "test.toml").expect("toml");
        assert_eq!(issues.len(), 1);
        assert_hidden(&format!("{issues:?}"));
    }
}
