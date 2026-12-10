use super::*;

#[test]
fn unreadable_value_is_reported_and_not_mapped() {
    struct Denied;
    impl PolicySource for Denied {
        fn kind(&self, name: &str) -> ValueKind {
            match name {
                "LocalApiEnabled" => ValueKind::Unreadable,
                "Theme" => ValueKind::String,
                _ => ValueKind::Missing,
            }
        }
        fn string(&self, _: &str) -> Option<String> {
            Some("Dark".to_string())
        }
        fn dword(&self, _: &str) -> Option<u32> {
            Some(1)
        }
    }

    let (policy, issues) = map_registry_policy(&Denied);

    assert_eq!(policy.theme, Some(ThemeChoice::Dark));
    assert_eq!(policy.local_api_enabled, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].source, "registry");
    assert_eq!(issues[0].key, "LocalApiEnabled");
    assert!(issues[0].reason.contains("could not be read"));
}

#[test]
fn value_read_errors_classify_only_not_found_as_missing() {
    use std::io::{Error, ErrorKind};

    assert_eq!(
        ValueKind::from_read_error(&Error::from(ErrorKind::NotFound)),
        ValueKind::Missing
    );
    for kind in [ErrorKind::PermissionDenied, ErrorKind::Other] {
        assert_eq!(
            ValueKind::from_read_error(&Error::from(kind)),
            ValueKind::Unreadable
        );
    }
}

#[test]
fn key_open_errors_report_everything_but_not_found() {
    use std::io::{Error, ErrorKind};

    let key = r"Software\Policies\Transitus";
    assert!(registry_open_issues(key, &Error::from(ErrorKind::NotFound)).is_empty());

    let issues = registry_open_issues(key, &Error::from(ErrorKind::PermissionDenied));
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].source, "registry");
    assert_eq!(issues[0].key, key);
    assert!(issues[0].reason.starts_with("policy key cannot be opened"));
}

#[test]
fn map_registry_policy_reads_only_present_values() {
    let source = MockSource {
        strings: HashMap::from([("Theme", "Dark".to_string())]),
        dwords: HashMap::new(),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.theme, Some(ThemeChoice::Dark));
    assert_eq!(policy.window_mode, None);
    assert_eq!(policy.local_api_enabled, None);
    assert!(issues.is_empty());
}

#[test]
fn map_registry_policy_maps_every_field() {
    let module = if cfg!(windows) {
        r"C:\OpenSC\opensc-pkcs11.dll"
    } else {
        "/usr/lib/opensc-pkcs11.so"
    };
    let source = MockSource {
        strings: HashMap::from([
            ("Theme", "Light".to_string()),
            ("WindowMode", "SessionList".to_string()),
            ("UpdateMode", "Auto".to_string()),
            ("Osc52Policy", "Allow".to_string()),
            ("ProxyMode", "Custom".to_string()),
            ("ProxyKind", "Socks".to_string()),
            ("ProxyHost", "proxy.example".to_string()),
            ("LogLevel", "Trace".to_string()),
            ("GraphicsBackend", "Vulkan".to_string()),
            ("Pkcs11ModulePath", module.to_string()),
        ]),
        dwords: HashMap::from([
            ("UpdateInstallWindowStartHour", 1),
            ("UpdateInstallWindowStartMinute", 30),
            ("UpdateInstallWindowEndHour", 3),
            ("UpdateInstallWindowEndMinute", 0),
            ("SessionLoggingDefault", 1),
            ("LocalApiEnabled", 1),
            ("ProxyPort", 1080),
        ]),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.theme, Some(ThemeChoice::Light));
    assert_eq!(policy.window_mode, Some(WindowMode::SessionList));
    assert_eq!(
        policy.update_mode,
        Some(UpdateMode::Auto {
            install_window: TimeWindow {
                start_hour: 1,
                start_minute: 30,
                end_hour: 3,
                end_minute: 0,
                days: Weekdays::ALL,
            }
        })
    );
    assert_eq!(policy.session_logging_default, Some(true));
    assert_eq!(policy.osc52_policy, Some(Osc52Policy::Allow));
    assert_eq!(policy.local_api_enabled, Some(true));
    assert_eq!(
        policy.proxy,
        Some(ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "proxy.example".into(),
            port: 1080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        }))
    );
    assert_eq!(policy.log_level, Some(LogLevel::Trace));
    assert_eq!(policy.graphics_backend, Some(GraphicsBackend::Vulkan));
    assert_eq!(policy.pkcs11_module_path, Some(Some(PathBuf::from(module))));
    assert!(issues.is_empty());
}

#[test]
fn rdp_switches_accept_only_0_or_1_from_the_registry() {
    type Field = fn(&AdminPolicy) -> Option<bool>;
    let switches: [(&str, Field); 11] = [
        ("RdpClipboard", |policy| policy.rdp_clipboard),
        ("RdpDriveRedirection", |policy| policy.rdp_drive_redirection),
        ("RdpSmartCardRedirection", |policy| {
            policy.rdp_smartcard_redirection
        }),
        ("RdpSmartCardNlaFallback", |policy| {
            policy.rdp_smartcard_nla_fallback
        }),
        ("RdpWebAuthnRedirection", |policy| {
            policy.rdp_webauthn_redirection
        }),
        ("RdpWebAuthnPrompt", |policy| policy.rdp_webauthn_prompt),
        ("RdpAudioOutput", |policy| policy.rdp_audio_output),
        ("RdpH264", |policy| policy.rdp_h264),
        ("RdpGatewayRequired", |policy| policy.rdp_gateway_required),
        ("RdpGatewayHostLocked", |policy| {
            policy.rdp_gateway_host_locked
        }),
        ("RdpAllowTlsOnly", |policy| policy.rdp_allow_tls_only),
    ];
    for (name, field) in switches {
        for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([(name, value)]),
            });
            assert_eq!(field(&policy), expected, "{name} = {value}");
            assert_eq!(issues.len(), usize::from(expected.is_none()), "{name}");
            if expected.is_none() {
                assert_eq!(issues[0].key, name);
                assert_eq!(issues[0].value, value.to_string());
            }
        }
    }
}

#[test]
fn a_value_of_the_wrong_registry_type_is_reported_and_leaves_the_field_unmanaged() {
    let wrong_dword = |name: &'static str| MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([(name, 1)]),
    };
    let wrong_string = |name: &'static str| MockSource {
        strings: HashMap::from([(name, "1".to_string())]),
        dwords: HashMap::new(),
    };
    let expect_one_issue = |source: MockSource, key: &str, reason: &str| {
        let (policy, issues) = map_registry_policy(&source);
        assert_eq!(policy, AdminPolicy::default(), "{key} stays unmanaged");
        assert_eq!(issues.len(), 1, "{key}: {issues:?}");
        assert_eq!(issues[0].key, key);
        assert_eq!(issues[0].reason, reason);
    };

    for key in [
        "Theme",
        "WindowMode",
        "Osc52Policy",
        "LogLevel",
        "GraphicsBackend",
        "Pkcs11ModulePath",
        "ProxyMode",
        "UpdateMode",
    ] {
        expect_one_issue(wrong_dword(key), key, "expected REG_SZ, found REG_DWORD");
    }
    for key in [
        "SessionLoggingDefault",
        "LocalApiEnabled",
        "RdpClipboard",
        "RdpDriveRedirection",
        "RdpSmartCardRedirection",
        "RdpSmartCardNlaFallback",
        "RdpWebAuthnRedirection",
        "RdpWebAuthnPrompt",
        "RdpAudioOutput",
        "RdpH264",
        "RdpGatewayRequired",
        "RdpGatewayHostLocked",
        "RdpAllowTlsOnly",
        "SshPortForwarding",
        "SshNonLoopbackBinds",
        "SshAgentForwarding",
        "SshX11Forwarding",
        "LocalShellSessions",
        "SshPortKnocking",
        "ForbidChangedIdentityUpdate",
        "ForbidUnattendedVaultUnlock",
        "VaultIdleLockMaxMinutes",
        "LockVaultOnScreenLock",
        "ForbidScriptSecrets",
        "ForbidScriptTriggers",
        "ForbidKeePassSources",
        "ForbidBitwardenCliSource",
        "ForbidUnattendedExternalSources",
        "UpdatesEnabled",
        "UpdateCheckIntervalHours",
        "TerminalScrollbackMaxLines",
        "ConnectConfirmAbove",
        "CloseTabOnDisconnect",
        "CollapseSessionListOnOpen",
        "EditorCollapseSections",
        "EditorExpandOnSearch",
        "ClearScrollbackOnReconnect",
    ] {
        expect_one_issue(wrong_string(key), key, "expected REG_DWORD, found REG_SZ");
    }
}

#[test]
fn a_wrong_typed_dependent_value_rejects_the_proxy_and_the_update_window() {
    let proxy = |extra_strings: &[(&'static str, &str)], extra_dwords: &[(&'static str, u32)]| {
        let mut strings = HashMap::from([
            ("ProxyMode", "Custom".to_string()),
            ("ProxyHost", "proxy.example".to_string()),
        ]);
        strings.extend(extra_strings.iter().map(|(k, v)| (*k, v.to_string())));
        let mut dwords = HashMap::from([("ProxyPort", 3128)]);
        dwords.extend(extra_dwords.iter().copied());
        map_registry_policy(&MockSource { strings, dwords })
    };
    let (policy, issues) = proxy(&[], &[]);
    assert!(policy.proxy.is_some());
    assert!(issues.is_empty());

    let (policy, issues) = proxy(&[], &[("ProxyKind", 1)]);
    assert_eq!(
        policy.proxy, None,
        "a mistyped ProxyKind must not default to Http"
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ProxyKind");
    let (policy, _) = proxy(&[("ProxyPort", "3128")], &[]);
    assert_eq!(policy.proxy, None);

    let window = |extra_strings: &[(&'static str, &str)]| {
        let mut strings = HashMap::from([("UpdateMode", "Auto".to_string())]);
        strings.extend(extra_strings.iter().map(|(k, v)| (*k, v.to_string())));
        map_registry_policy(&MockSource {
            strings,
            dwords: HashMap::from([("UpdateInstallWindowEndHour", 3)]),
        })
    };
    assert!(window(&[]).0.update_mode.is_some());
    let (policy, issues) = window(&[("UpdateInstallWindowStartHour", "1")]);
    assert_eq!(
        policy.update_mode, None,
        "a mistyped window value must not widen the window"
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "UpdateInstallWindowStartHour");
}

#[test]
fn a_value_of_an_unsupported_registry_type_is_reported() {
    struct Binary;
    impl PolicySource for Binary {
        fn kind(&self, name: &str) -> ValueKind {
            if name == "Theme" {
                ValueKind::Other
            } else {
                ValueKind::Missing
            }
        }
        fn string(&self, _name: &str) -> Option<String> {
            None
        }
        fn dword(&self, _name: &str) -> Option<u32> {
            None
        }
    }

    let (policy, issues) = map_registry_policy(&Binary);
    assert_eq!(policy.theme, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(
        issues[0].reason,
        "expected REG_SZ, found an unsupported registry type"
    );
}

/// DWORD 0 turns the local API off; a mistyped value is reported and stays unmanaged.
#[test]
fn local_api_enabled_maps_from_a_dword_of_0_or_1_only() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("LocalApiEnabled", value)]),
        })
    };

    assert_eq!(registry(0).0.local_api_enabled, Some(false));
    assert_eq!(registry(1).0.local_api_enabled, Some(true));
    let (policy, issues) = registry(2);
    assert_eq!(policy.local_api_enabled, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "LocalApiEnabled");
}

#[test]
fn map_registry_policy_empty_pkcs11_path_locks_to_auto_discovery() {
    let source = MockSource {
        strings: HashMap::from([("Pkcs11ModulePath", String::new())]),
        dwords: HashMap::new(),
    };

    let (policy, _issues) = map_registry_policy(&source);

    assert_eq!(policy.pkcs11_module_path, Some(None));
}

#[test]
fn a_policy_pkcs11_module_path_must_be_absolute_and_may_be_a_network_path() {
    let registry = |value: &str| {
        map_registry_policy(&MockSource {
            strings: HashMap::from([("Pkcs11ModulePath", value.to_string())]),
            dwords: HashMap::new(),
        })
    };
    for relative in ["opensc-pkcs11.dll", "lib/x.so"] {
        let (policy, issues) = registry(relative);
        assert_eq!(policy.pkcs11_module_path, None, "{relative}");
        assert_eq!(issues.len(), 1, "{relative}");
        let (policy, issues) =
            parse_policy_toml(&format!("pkcs11_module_path = {relative:?}\n"), "test.toml")
                .expect("toml");
        assert_eq!(policy.pkcs11_module_path, None, "{relative}");
        assert_eq!(issues.len(), 1, "{relative}");
    }
    let network = if cfg!(windows) {
        r"\\files\pkcs11\module.dll"
    } else {
        "/mnt/files/pkcs11/module.so"
    };
    let (policy, issues) = registry(network);
    assert_eq!(
        policy.pkcs11_module_path,
        Some(Some(PathBuf::from(network)))
    );
    assert!(issues.is_empty(), "{issues:?}");
}

/// Acceptance criterion: an unrecognized (including merely lowercase)
/// enum string is rejected rather than silently mapped to `None` - the
/// field stays unmanaged *and* a `PolicyIssue` naming the registry value
/// and the bad value is recorded. Covers problem 1 (`Osc52Policy =
/// "deny"`, a lowercase variant of a valid name).
#[test]
fn map_registry_policy_rejects_unrecognized_enum_string_and_records_an_issue() {
    let source = MockSource {
        strings: HashMap::from([("Osc52Policy", "deny".to_string())]),
        dwords: HashMap::new(),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.osc52_policy, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].source, "registry");
    assert_eq!(issues[0].key, "Osc52Policy");
    assert_eq!(issues[0].value, "deny");
}

/// Acceptance criterion: an out-of-range install-window DWORD (hour
/// `300`) is rejected outright, not truncated (`300 as u8 == 44`).
/// Covers problem 2's install-window truncation.
#[test]
fn map_registry_policy_rejects_out_of_range_install_window_hour_instead_of_truncating() {
    let source = MockSource {
        strings: HashMap::from([("UpdateMode", "Auto".to_string())]),
        dwords: HashMap::from([("UpdateInstallWindowStartHour", 300)]),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.update_mode, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].reason, "hour 300 is out of range 0-23");
}

/// `UpdateInstallWindowDays` is a mask (bit 0 = Monday ... bit 6 = Sunday): absent means every
/// day, `0` and bits above 6 are rejected and reported, and a wrong registry type is too.
#[test]
fn map_registry_policy_reads_the_install_window_weekday_mask() {
    let days = |mask: Option<u32>| {
        let mut dwords = HashMap::new();
        dwords.extend(mask.map(|mask| ("UpdateInstallWindowDays", mask)));
        map_registry_policy(&MockSource {
            strings: HashMap::from([("UpdateMode", "Auto".to_string())]),
            dwords,
        })
    };
    let window_days = |policy: AdminPolicy| match policy.update_mode {
        Some(UpdateMode::Auto { install_window }) => Some(install_window.days),
        _ => None,
    };

    let (policy, issues) = days(None);
    assert_eq!(window_days(policy), Some(Weekdays::ALL));
    assert!(issues.is_empty());

    let (policy, issues) = days(Some(0x7F));
    assert_eq!(window_days(policy), Some(Weekdays::ALL));
    assert!(issues.is_empty());

    let (policy, issues) = days(Some(0b001_0001));
    let weekdays = window_days(policy).expect("Auto");
    assert!(weekdays.contains(Weekday::Monday) && weekdays.contains(Weekday::Friday));
    assert_eq!(weekdays.iter().count(), 2);
    assert!(issues.is_empty());

    for bad in [0, 0x80, 0xFF] {
        let (policy, issues) = days(Some(bad));
        assert_eq!(policy.update_mode, None, "mask {bad}");
        assert_eq!(issues.len(), 1, "mask {bad}");
        assert_eq!(issues[0].key, "UpdateInstallWindowDays");
        assert_eq!(issues[0].value, bad.to_string());
    }

    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([
            ("UpdateMode", "Auto".to_string()),
            ("UpdateInstallWindowDays", "mon".to_string()),
        ]),
        dwords: HashMap::new(),
    });
    assert_eq!(policy.update_mode, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "UpdateInstallWindowDays");
}

/// Acceptance criterion: an out-of-range `ProxyPort` DWORD (`70000`,
/// above `u16::MAX`) is rejected outright, not truncated
/// (`70000 as u16 == 4464`). Covers problem 2's port truncation.
#[test]
fn map_registry_policy_rejects_out_of_range_proxy_port_instead_of_truncating() {
    let source = MockSource {
        strings: HashMap::from([
            ("ProxyMode", "Custom".to_string()),
            ("ProxyHost", "proxy.example".to_string()),
        ]),
        dwords: HashMap::from([("ProxyPort", 70_000)]),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.proxy, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ProxyPort");
    assert_eq!(issues[0].value, "70000");
}

/// Acceptance criterion: an unknown `ProxyKind` is rejected, not
/// defaulted to `Http`. Covers problem 2's silent `ProxyKind` fallback.
#[test]
fn map_registry_policy_rejects_unknown_proxy_kind_instead_of_defaulting_to_http() {
    let source = MockSource {
        strings: HashMap::from([
            ("ProxyMode", "Custom".to_string()),
            ("ProxyHost", "proxy.example".to_string()),
            ("ProxyKind", "Wireguard".to_string()),
        ]),
        dwords: HashMap::from([("ProxyPort", 1080)]),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.proxy, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ProxyKind");
    assert_eq!(issues[0].value, "Wireguard");
}

/// Acceptance criterion: `ProxyMode = Custom` with no `ProxyHost` is
/// rejected with a recorded issue, not silently mapped to `None`.
#[test]
fn map_registry_policy_rejects_custom_proxy_missing_host() {
    let source = MockSource {
        strings: HashMap::from([("ProxyMode", "Custom".to_string())]),
        dwords: HashMap::from([("ProxyPort", 1080)]),
    };

    let (policy, issues) = map_registry_policy(&source);

    assert_eq!(policy.proxy, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ProxyHost");
}

/// Acceptance criterion: the Windows policy reader returns an
/// empty/no-op `AdminPolicy` (not an error) when the registry key does
/// not exist. Runs for real against `HKEY_LOCAL_MACHINE` with a bogus
/// subkey path - no write, no dependency on an actual policy key.
#[test]
#[cfg(windows)]
fn windows_reader_returns_empty_policy_when_key_is_missing() {
    let (policy, issues) =
        windows_io::load_from_registry(r"Software\Policies\TransitusDoesNotExist-2-3-test");

    assert_eq!(policy, AdminPolicy::default());
    assert!(issues.is_empty());
}

fn registry_proxy_with(strings: &[(&'static str, &str)]) -> (Option<ProxyMode>, Vec<PolicyIssue>) {
    let mut all = HashMap::from([
        ("ProxyMode", "Custom".to_string()),
        ("ProxyHost", "proxy.example".to_string()),
        ("ProxyKind", "Socks".to_string()),
    ]);
    all.extend(strings.iter().map(|(k, v)| (*k, v.to_string())));
    let source = MockSource {
        strings: all,
        dwords: HashMap::from([("ProxyPort", 1080)]),
    };
    let (policy, issues) = map_registry_policy(&source);
    (policy.proxy, issues)
}

#[test]
fn the_registry_reads_the_proxy_user_and_socks_version() {
    for (name, version) in [
        ("V5", SocksVersion::V5),
        ("V4", SocksVersion::V4),
        ("V4a", SocksVersion::V4a),
    ] {
        let (proxy, issues) =
            registry_proxy_with(&[("ProxyUser", "bob"), ("ProxySocksVersion", name)]);

        assert!(issues.is_empty(), "{issues:?}");
        let Some(ProxyMode::Custom(config)) = proxy else {
            panic!("custom proxy expected for {name}");
        };
        assert_eq!(config.username.as_deref(), Some("bob"), "{name}");
        assert_eq!(config.socks_version, version, "{name}");
    }
    let Some(ProxyMode::Custom(plain)) = registry_proxy_with(&[]).0 else {
        panic!("custom proxy expected");
    };
    assert_eq!(
        (plain.username, plain.socks_version),
        (None, SocksVersion::V5)
    );
}

#[test]
fn a_bad_registry_proxy_user_or_socks_version_rejects_the_proxy() {
    for (key, value) in [
        ("ProxySocksVersion", "v4"),
        ("ProxySocksVersion", "Socks4"),
        ("ProxyUser", "bo\nb"),
    ] {
        let (proxy, issues) = registry_proxy_with(&[(key, value)]);

        assert_eq!(proxy, None, "{key}={value}");
        assert_eq!(issues.len(), 1, "{key}={value}");
        assert_eq!(issues[0].key, key);
    }
}
