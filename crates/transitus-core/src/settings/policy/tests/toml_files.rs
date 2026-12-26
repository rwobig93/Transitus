use super::*;

/// Acceptance criterion: the Linux reader returns an empty/no-op
/// `AdminPolicy` (not an error) when `/etc/transitus/policy.d/` (or any
/// directory) does not exist. Cross-platform: this exercises the pure
/// I/O helper directly, not the unix-gated ownership-checked entry
/// point, so it runs on this Windows host too.
#[test]
fn merge_policy_files_returns_empty_policy_when_directory_is_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("does-not-exist");

    let (policy, issues) = merge_policy_files(&missing);

    assert_eq!(policy, AdminPolicy::default());
    assert!(issues.is_empty());
}

#[test]
fn a_policy_directory_that_cannot_be_listed_is_reported() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Listing a file fails for every user, root included.
    let unlistable = dir.path().join("policy.d");
    std::fs::write(&unlistable, "").expect("write");

    let (policy, issues) = merge_policy_files(&unlistable);

    assert_eq!(policy, AdminPolicy::default());
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert!(!issues[0].is_user_setting());
}

#[test]
fn merge_policy_files_merges_files_in_lexicographic_order_later_wins() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-base.toml"),
        "theme = \"Dark\"\nlocal_api_enabled = false\n",
    )
    .expect("write base");
    std::fs::write(dir.path().join("20-override.toml"), "theme = \"Light\"\n")
        .expect("write override");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(policy.theme, Some(ThemeChoice::Light));
    assert_eq!(policy.local_api_enabled, Some(false));
    assert!(issues.is_empty());
}

#[test]
fn merge_policy_files_skips_unparsable_files_without_failing() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("10-bad.toml"), "not = = valid toml").expect("write bad");
    std::fs::write(
        dir.path().join("20-good.toml"),
        "local_api_enabled = true\n",
    )
    .expect("write good");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(policy.local_api_enabled, Some(true));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].key, "policy file");
    assert!(issues[0].source.ends_with("10-bad.toml"), "{issues:?}");
    assert!(issues[0].reason.starts_with("not valid TOML"), "{issues:?}");
}

#[test]
fn merge_policy_files_reports_an_unreadable_policy_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join("x.toml")).expect("mkdir");
    std::fs::write(dir.path().join("y.toml"), "local_api_enabled = true\n").expect("write good");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(policy.local_api_enabled, Some(true));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].key, "policy file");
    assert!(issues[0].source.ends_with("x.toml"), "{issues:?}");
    assert!(issues[0].reason.starts_with("cannot be read"), "{issues:?}");
}

#[test]
fn merge_policy_files_issue_never_contains_file_content() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-bad.toml"),
        "theme = \"Light\"\nsecret_marker_value = = oops\n",
    )
    .expect("write bad");

    let (_, issues) = merge_policy_files(dir.path());

    assert_eq!(issues.len(), 1, "{issues:?}");
    let issue = &issues[0];
    for text in [&issue.key, &issue.value, &issue.reason] {
        assert!(!text.contains("secret_marker_value"), "{issue:?}");
        assert!(!text.contains("oops"), "{issue:?}");
    }
}

/// Acceptance criterion: a misspelled top-level TOML key (`osc52_polcy`)
/// is reported as an issue rather than silently ignored by serde, while
/// the file's other, correctly-spelled keys still apply. Covers problem
/// 3's unknown-key check.
#[test]
fn merge_policy_files_warns_on_misspelled_key_but_still_applies_other_keys_in_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-policy.toml"),
        "osc52_polcy = \"Deny\"\ntheme = \"Dark\"\n",
    )
    .expect("write policy file");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(policy.osc52_policy, None);
    assert_eq!(policy.theme, Some(ThemeChoice::Dark));
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "osc52_polcy");
    assert_eq!(issues[0].reason, "unknown admin policy key");
}

/// Acceptance criterion: an in-range-for-`u8` but semantically invalid
/// hour (`30`) in a TOML `update_mode.install_window` is rejected
/// rather than accepted as-is. Covers problem 3's range check.
#[test]
fn merge_policy_files_rejects_toml_install_window_hour_out_of_range() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-policy.toml"),
        concat!(
            "[update_mode]\n",
            "mode = \"Auto\"\n",
            "[update_mode.install_window]\n",
            "start_hour = 30\n",
            "start_minute = 0\n",
            "end_hour = 3\n",
            "end_minute = 0\n",
        ),
    )
    .expect("write policy file");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(policy.update_mode, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "update_mode.install_window");
    assert_eq!(issues[0].reason, "hour 30 is out of range 0-23");
}

/// `days` in a TOML `install_window` lists weekday names; none means every day, and an empty
/// list or an unknown name is reported and leaves the update mode unmanaged.
#[test]
fn merge_policy_files_reads_the_install_window_weekday_names() {
    let window = |days: &str| {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-policy.toml"),
            format!(
                "[update_mode]\nmode = \"Auto\"\n[update_mode.install_window]\nstart_hour = 22\nstart_minute = 0\nend_hour = 2\nend_minute = 0\n{days}"
            ),
        )
        .expect("write policy file");
        merge_policy_files(dir.path())
    };

    let (policy, issues) = window("");
    assert!(issues.is_empty(), "{issues:?}");
    let Some(UpdateMode::Auto { install_window }) = policy.update_mode else {
        panic!("Auto expected");
    };
    assert_eq!(install_window.days, Weekdays::ALL);

    let (policy, issues) = window("days = [\"sat\", \"sun\"]\n");
    assert!(issues.is_empty(), "{issues:?}");
    let Some(UpdateMode::Auto { install_window }) = policy.update_mode else {
        panic!("Auto expected");
    };
    assert_eq!(
        install_window.days.iter().collect::<Vec<_>>(),
        [Weekday::Saturday, Weekday::Sunday]
    );

    for bad in ["days = []\n", "days = [\"saturday\"]\n", "days = \"sat\"\n"] {
        let (policy, issues) = window(bad);
        assert_eq!(policy.update_mode, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "update_mode", "{bad}");
    }
}

/// Acceptance criterion: a TOML `proxy.port` of `0` is rejected the same
/// way an out-of-range registry `ProxyPort` DWORD is.
#[test]
fn merge_policy_files_rejects_toml_proxy_port_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-policy.toml"),
        concat!(
            "[proxy]\n",
            "Custom = { kind = \"Http\", host = \"proxy.example\", port = 0 }\n",
        ),
    )
    .expect("write policy file");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(policy.proxy, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "proxy.port");
}

fn toml_proxy(custom: &str) -> (Option<ProxyMode>, Vec<PolicyIssue>) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-policy.toml"),
        format!("[proxy]\nCustom = {custom}\n"),
    )
    .expect("write policy file");
    let (policy, issues) = merge_policy_files(dir.path());
    (policy.proxy, issues)
}

#[test]
fn a_toml_policy_proxy_carries_a_user_name_and_socks_version() {
    let (proxy, issues) = toml_proxy(
        r#"{ kind = "Socks", host = "p", port = 1080, username = "bob", socks_version = "v4a" }"#,
    );

    assert!(issues.is_empty(), "{issues:?}");
    let Some(ProxyMode::Custom(config)) = proxy else {
        panic!("custom proxy expected: {proxy:?}");
    };
    assert_eq!(config.username.as_deref(), Some("bob"));
    assert_eq!(config.socks_version, SocksVersion::V4a);
}

#[test]
fn an_invalid_toml_policy_proxy_is_reported_not_applied() {
    let with_credential = format!(
        r#"{{ kind = "Socks", host = "p", port = 1, socks_version = "v4", credential = {} }}"#,
        serde_json::to_string(&crate::model::CredentialRef::random()).expect("json")
    );
    for custom in [
        with_credential.as_str(),
        r#"{ kind = "Socks", host = "p", port = 1, username = "a\nb" }"#,
    ] {
        let (proxy, issues) = toml_proxy(custom);

        assert_eq!(proxy, None, "{custom}");
        assert_eq!(issues.len(), 1, "{custom}: {issues:?}");
        assert_eq!(issues[0].key, "proxy", "{custom}");
    }
}
