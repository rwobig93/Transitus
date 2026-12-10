use super::*;

#[test]
fn rdp_channel_switches_map_from_registry_dwords_and_toml_booleans() {
    let source = MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpClipboard", 0), ("RdpDriveRedirection", 1)]),
    };
    let (policy, issues) = map_registry_policy(&source);
    assert_eq!(policy.rdp_clipboard, Some(false));
    assert_eq!(policy.rdp_drive_redirection, Some(true));
    assert!(issues.is_empty());
    let (absent, _) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::new(),
    });
    assert_eq!(
        (absent.rdp_clipboard, absent.rdp_drive_redirection),
        (None, None)
    );

    let (policy, issues) = parse_policy_toml(
        "rdp_drive_redirection = false\nrdp_clipboard = \"no\"\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.rdp_drive_redirection, Some(false));
    assert_eq!(
        policy.rdp_clipboard, None,
        "an invalid value stays unmanaged"
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "rdp_clipboard");
}

/// The smart card switch maps like the other RDP channel switches.
#[test]
fn rdp_smartcard_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpSmartCardRedirection", 0)]),
    });
    assert_eq!(policy.rdp_smartcard_redirection, Some(false));
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("rdp_smartcard_redirection = false\n", "test.toml").expect("toml");
    assert_eq!(policy.rdp_smartcard_redirection, Some(false));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(
        policy,
        AdminPolicy {
            rdp_smartcard_redirection: Some(true),
            ..AdminPolicy::default()
        },
        "test.toml",
        &mut Vec::new(),
    );
    assert_eq!(merged.rdp_smartcard_redirection, Some(true));
}

#[test]
fn rdp_webauthn_switches_map_from_a_registry_dword_and_a_toml_boolean() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpWebAuthnRedirection", 0), ("RdpWebAuthnPrompt", 1)]),
    });
    assert_eq!(policy.rdp_webauthn_redirection, Some(false));
    assert_eq!(policy.rdp_webauthn_prompt, Some(true));
    assert_eq!(policy.rdp_smartcard_redirection, None);
    assert!(issues.is_empty());
    let (policy, issues) = parse_policy_toml(
        "rdp_webauthn_redirection = false\nrdp_webauthn_prompt = true\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.rdp_webauthn_redirection, Some(false));
    assert_eq!(policy.rdp_webauthn_prompt, Some(true));
    assert!(issues.is_empty(), "known keys");
}

/// The smart card NLA fallback switch maps like the RDP channel switches and is its
/// own field (turning it off leaves smart card redirection alone).
#[test]
fn rdp_smartcard_nla_fallback_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpSmartCardNlaFallback", 0)]),
    });
    assert_eq!(policy.rdp_smartcard_nla_fallback, Some(false));
    assert_eq!(policy.rdp_smartcard_redirection, None);
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("rdp_smartcard_nla_fallback = false\n", "test.toml").expect("toml");
    assert_eq!(policy.rdp_smartcard_nla_fallback, Some(false));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    assert_eq!(merged.rdp_smartcard_nla_fallback, Some(false));
}

#[test]
fn rdp_audio_output_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpAudioOutput", 0)]),
    });
    assert_eq!(policy.rdp_audio_output, Some(false));
    assert_eq!(policy.rdp_clipboard, None);
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("rdp_audio_output = false\n", "test.toml").expect("toml");
    assert_eq!(policy.rdp_audio_output, Some(false));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    assert_eq!(merged.rdp_audio_output, Some(false));
    let merged = merge_admin_policy(
        merged,
        AdminPolicy {
            rdp_audio_output: Some(true),
            ..AdminPolicy::default()
        },
        "test.toml",
        &mut Vec::new(),
    );
    assert_eq!(merged.rdp_audio_output, Some(true), "the later file wins");

    let (policy, issues) = parse_policy_toml("rdp_audio_output = 0\n", "test.toml").expect("toml");
    assert_eq!(policy.rdp_audio_output, None, "an integer is not a boolean");
    assert_eq!(issues.len(), 1);
}

#[test]
fn the_external_source_keys_map_from_the_registry_and_toml() {
    let absolute = if cfg!(windows) {
        r"C:\Tools\bw.exe"
    } else {
        "/usr/local/bin/bw"
    };
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([("BitwardenCliPath", absolute.to_string())]),
        dwords: HashMap::from([
            ("ForbidKeePassSources", 1),
            ("ForbidBitwardenCliSource", 0),
            ("ForbidUnattendedExternalSources", 1),
        ]),
    });
    assert_eq!(policy.forbid_keepass_sources, Some(true));
    assert_eq!(policy.forbid_bitwarden_cli_source, Some(false));
    assert_eq!(policy.forbid_unattended_external_sources, Some(true));
    assert_eq!(policy.bitwarden_cli_path, Some(PathBuf::from(absolute)));
    assert!(issues.is_empty(), "{issues:?}");

    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([("BitwardenCliPath", "bw".to_string())]),
        dwords: HashMap::from([("ForbidKeePassSources", 2)]),
    });
    assert_eq!(policy.forbid_keepass_sources, None);
    assert_eq!(policy.bitwarden_cli_path, None);
    assert_eq!(issues.len(), 2, "{issues:?}");

    let text = format!(
        "forbid_keepass_sources = true\nforbid_bitwarden_cli_source = false\n\
         forbid_unattended_external_sources = true\nbitwarden_cli_path = {absolute:?}\n"
    );
    let (policy, issues) = parse_policy_toml(&text, "test.toml").expect("toml");
    assert_eq!(policy.forbid_keepass_sources, Some(true));
    assert_eq!(policy.forbid_bitwarden_cli_source, Some(false));
    assert_eq!(policy.forbid_unattended_external_sources, Some(true));
    assert_eq!(policy.bitwarden_cli_path, Some(PathBuf::from(absolute)));
    assert!(issues.is_empty(), "{issues:?}");

    let (policy, issues) = parse_policy_toml(
        "forbid_keepass_sources = 1\nbitwarden_cli_path = \"bw\"\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.forbid_keepass_sources, None);
    assert_eq!(policy.bitwarden_cli_path, None);
    assert_eq!(issues.len(), 2, "{issues:?}");
}

#[test]
fn rdp_h264_switch_maps_from_the_registry_and_toml_and_merges_by_file() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpH264", 0)]),
    });
    assert_eq!(policy.rdp_h264, Some(false));
    assert_eq!(policy.rdp_audio_output, None);
    assert!(issues.is_empty(), "{issues:?}");

    let (policy, issues) = parse_policy_toml("rdp_h264 = true\n", "test.toml").expect("toml");
    assert_eq!(policy.rdp_h264, Some(true));
    assert!(issues.is_empty(), "{issues:?}");
    let merged = merge_admin_policy(
        policy,
        AdminPolicy {
            rdp_h264: Some(false),
            ..AdminPolicy::default()
        },
        "test.toml",
        &mut Vec::new(),
    );
    assert_eq!(merged.rdp_h264, Some(false), "the later file wins");
}

/// A policy written for the library path earlier versions loaded H.264 from still loads: the
/// key is reported as no longer used, not as a typo, and the rest of the file applies. The
/// registry value is no longer read at all.
#[test]
fn the_retired_h264_library_key_is_reported_and_the_rest_of_the_policy_applies() {
    let text = "rdp_h264 = false\nrdp_h264_library = \"/opt/h264/libh264.so\"\n";
    let (policy, issues) = parse_policy_toml(text, "old.toml").expect("toml");

    assert_eq!(policy.rdp_h264, Some(false));
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!(issues[0].key, "rdp_h264_library");
    assert_eq!(issues[0].source, "old.toml");
    assert!(issues[0].reason.starts_with("no longer used"), "{issues:?}");

    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([("RdpH264Library", "/opt/h264/libh264.so".to_string())]),
        dwords: HashMap::new(),
    });
    assert_eq!(policy, AdminPolicy::default());
    assert!(issues.is_empty(), "{issues:?}");
}

#[test]
fn rdp_gateway_switches_map_from_registry_dwords_and_toml_booleans_and_merge_by_file() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpGatewayRequired", 1), ("RdpGatewayHostLocked", 0)]),
    });
    assert_eq!(policy.rdp_gateway_required, Some(true));
    assert_eq!(policy.rdp_gateway_host_locked, Some(false));
    assert!(issues.is_empty());
    let (policy, issues) = parse_policy_toml(
        "rdp_gateway_required = true
rdp_gateway_host_locked = true
",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.rdp_gateway_required, Some(true));
    assert_eq!(policy.rdp_gateway_host_locked, Some(true));
    assert!(issues.is_empty(), "known keys");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    let merged = merge_admin_policy(
        merged,
        AdminPolicy {
            rdp_gateway_required: Some(false),
            ..AdminPolicy::default()
        },
        "test.toml",
        &mut Vec::new(),
    );
    assert_eq!(
        merged.rdp_gateway_required,
        Some(false),
        "the later file wins"
    );
    assert_eq!(merged.rdp_gateway_host_locked, Some(true));

    let (policy, issues) = parse_policy_toml(
        "rdp_gateway_required = 1
",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(
        policy.rdp_gateway_required, None,
        "an integer is not a boolean"
    );
    assert_eq!(issues.len(), 1);
}

#[test]
fn rdp_allow_tls_only_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpAllowTlsOnly", 0)]),
    });
    assert_eq!(policy.rdp_allow_tls_only, Some(false));
    assert_eq!(policy.rdp_smartcard_nla_fallback, None);
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("rdp_allow_tls_only = false\n", "test.toml").expect("toml");
    assert_eq!(policy.rdp_allow_tls_only, Some(false));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    assert_eq!(merged.rdp_allow_tls_only, Some(false));

    let (policy, issues) =
        parse_policy_toml("rdp_allow_tls_only = 0\n", "test.toml").expect("toml");
    assert_eq!(
        policy.rdp_allow_tls_only, None,
        "an integer is not a boolean"
    );
    assert_eq!(issues.len(), 1);
}

#[test]
fn local_shell_sessions_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
    for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("LocalShellSessions", value)]),
        });
        assert_eq!(policy.local_shell_sessions, expected, "DWORD {value}");
        assert_eq!(issues.len(), usize::from(expected.is_none()));
    }
    let (policy, issues) =
        parse_policy_toml("local_shell_sessions = false\n", "test.toml").expect("toml");
    assert_eq!(policy.local_shell_sessions, Some(false));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    assert_eq!(merged.local_shell_sessions, Some(false));

    let (policy, issues) =
        parse_policy_toml("local_shell_sessions = 0\n", "test.toml").expect("toml");
    assert_eq!(
        policy.local_shell_sessions, None,
        "an integer is not a boolean"
    );
    assert_eq!(issues.len(), 1);
}

#[test]
fn ca_hosts_require_certificate_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("SshCaHostsRequireCertificate", value)]),
        });
        assert_eq!(
            policy.ssh_ca_hosts_require_certificate, expected,
            "DWORD {value}"
        );
        assert_eq!(issues.len(), usize::from(expected.is_none()));
    }
    let (policy, issues) =
        parse_policy_toml("ssh_ca_hosts_require_certificate = true\n", "test.toml").expect("toml");
    assert_eq!(policy.ssh_ca_hosts_require_certificate, Some(true));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    assert_eq!(merged.ssh_ca_hosts_require_certificate, Some(true));
}

#[test]
fn ssh_port_knocking_switch_maps_from_a_registry_dword_and_a_toml_boolean() {
    for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("SshPortKnocking", value)]),
        });
        assert_eq!(policy.ssh_port_knocking, expected, "DWORD {value}");
        assert_eq!(issues.len(), usize::from(expected.is_none()));
        assert_eq!(policy.ssh_port_forwarding, None, "its own field");
    }
    let (policy, issues) =
        parse_policy_toml("ssh_port_knocking = false\n", "test.toml").expect("toml");
    assert_eq!(policy.ssh_port_knocking, Some(false));
    assert!(issues.is_empty(), "a known key");
    let merged = merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
    assert_eq!(merged.ssh_port_knocking, Some(false));

    let (policy, issues) = parse_policy_toml("ssh_port_knocking = 0\n", "test.toml").expect("toml");
    assert_eq!(
        policy.ssh_port_knocking, None,
        "an integer is not a boolean"
    );
    assert_eq!(issues.len(), 1);
}

#[test]
fn each_ssh_forwarding_switch_is_its_own_field_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    type Field = fn(&AdminPolicy) -> Option<bool>;
    let switches: [(&str, &str, Field); 4] = [
        ("SshPortForwarding", "ssh_port_forwarding", |policy| {
            policy.ssh_port_forwarding
        }),
        ("SshNonLoopbackBinds", "ssh_non_loopback_binds", |policy| {
            policy.ssh_non_loopback_binds
        }),
        ("SshAgentForwarding", "ssh_agent_forwarding", |policy| {
            policy.ssh_agent_forwarding
        }),
        ("SshX11Forwarding", "ssh_x11_forwarding", |policy| {
            policy.ssh_x11_forwarding
        }),
    ];
    for (name, key, field) in switches {
        for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([(name, value)]),
            });
            assert_eq!(field(&policy), expected, "{name} = {value}");
            assert_eq!(issues.len(), usize::from(expected.is_none()), "{name}");
            for (other, _, other_field) in switches {
                if other != name {
                    assert_eq!(other_field(&policy), None, "{name} leaves {other} alone");
                }
            }
        }

        let (policy, issues) =
            parse_policy_toml(&format!("{key} = false\n"), "test.toml").expect("toml");
        assert_eq!(field(&policy), Some(false), "{key}");
        assert!(issues.is_empty(), "{key} is a known key");
        let merged =
            merge_admin_policy(AdminPolicy::default(), policy, "test.toml", &mut Vec::new());
        assert_eq!(field(&merged), Some(false), "{key} survives the merge");

        let (policy, issues) =
            parse_policy_toml(&format!("{key} = 0\n"), "test.toml").expect("toml");
        assert_eq!(field(&policy), None, "{key}: an integer is not a boolean");
        assert_eq!(issues.len(), 1);
    }
}

#[test]
fn forbid_changed_identity_update_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("ForbidChangedIdentityUpdate", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(
        registry(Some(1)).0.forbid_changed_identity_update,
        Some(true)
    );
    assert_eq!(
        registry(Some(0)).0.forbid_changed_identity_update,
        Some(false)
    );
    let (absent, issues) = registry(None);
    assert_eq!(absent.forbid_changed_identity_update, None);
    assert!(issues.is_empty());
    let (policy, issues) = registry(Some(2));
    assert_eq!(
        policy.forbid_changed_identity_update, None,
        "an invalid value stays unmanaged"
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ForbidChangedIdentityUpdate");

    let (policy, issues) =
        parse_policy_toml("forbid_changed_identity_update = true\n", "test.toml").expect("toml");
    assert_eq!(policy.forbid_changed_identity_update, Some(true));
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("forbid_changed_identity_update = 1\n", "test.toml").expect("toml");
    assert_eq!(policy.forbid_changed_identity_update, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "forbid_changed_identity_update");
}

#[test]
fn forbid_unattended_vault_unlock_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("ForbidUnattendedVaultUnlock", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(
        registry(Some(1)).0.forbid_unattended_vault_unlock,
        Some(true)
    );
    assert_eq!(
        registry(Some(0)).0.forbid_unattended_vault_unlock,
        Some(false)
    );
    let (absent, issues) = registry(None);
    assert_eq!(absent.forbid_unattended_vault_unlock, None);
    assert!(issues.is_empty());
    for invalid in [2, 3, u32::MAX] {
        let (policy, issues) = registry(Some(invalid));
        assert_eq!(
            policy.forbid_unattended_vault_unlock, None,
            "an invalid value stays unmanaged"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ForbidUnattendedVaultUnlock");
    }

    for (text, expected) in [
        ("forbid_unattended_vault_unlock = true\n", true),
        ("forbid_unattended_vault_unlock = false\n", false),
    ] {
        let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_unattended_vault_unlock, Some(expected));
        assert!(issues.is_empty());
    }
    for text in [
        "forbid_unattended_vault_unlock = 1\n",
        "forbid_unattended_vault_unlock = \"true\"\n",
    ] {
        let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_unattended_vault_unlock, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "forbid_unattended_vault_unlock");
    }
}

/// The maximum is accepted within 1-10080 minutes, never clamped; 0 (never) is no maximum.
#[test]
fn vault_idle_lock_max_minutes_is_range_checked_in_registry_and_toml() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("VaultIdleLockMaxMinutes", value)]),
        })
    };
    for good in [1, 30, 10_080] {
        let (policy, issues) = registry(good);
        assert_eq!(policy.vault_idle_lock_max_minutes, Some(good));
        assert!(issues.is_empty(), "{good}");
    }
    for bad in [0, 10_081, u32::MAX] {
        let (policy, issues) = registry(bad);
        assert_eq!(policy.vault_idle_lock_max_minutes, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "VaultIdleLockMaxMinutes");
        assert_eq!(
            issues[0].reason,
            format!("must be 1-10080 minutes, got {bad}")
        );
    }

    let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
    let (policy, issues) = toml("vault_idle_lock_max_minutes = 60\n");
    assert_eq!(policy.vault_idle_lock_max_minutes, Some(60));
    assert!(issues.is_empty());
    for bad in ["0", "10081", "-1", "true", "\"60\""] {
        let (policy, issues) = toml(&format!("vault_idle_lock_max_minutes = {bad}\n"));
        assert_eq!(policy.vault_idle_lock_max_minutes, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "vault_idle_lock_max_minutes");
    }
    let merged = merge_admin_policy(
        toml("vault_idle_lock_max_minutes = 120\n").0,
        toml("vault_idle_lock_max_minutes = 15\n").0,
        "test.toml",
        &mut Vec::new(),
    );
    assert_eq!(
        merged.vault_idle_lock_max_minutes,
        Some(15),
        "a later file wins"
    );
}

#[test]
fn lock_vault_on_screen_lock_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    for (value, expected) in [(0, Some(false)), (1, Some(true)), (2, None)] {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("LockVaultOnScreenLock", value)]),
        });
        assert_eq!(policy.lock_vault_on_screen_lock, expected, "DWORD {value}");
        assert_eq!(issues.len(), usize::from(expected.is_none()));
    }
    let (policy, issues) =
        parse_policy_toml("lock_vault_on_screen_lock = true\n", "test.toml").expect("toml");
    assert_eq!(policy.lock_vault_on_screen_lock, Some(true));
    assert!(issues.is_empty(), "a known key");
    let (policy, issues) =
        parse_policy_toml("lock_vault_on_screen_lock = 1\n", "test.toml").expect("toml");
    assert_eq!(policy.lock_vault_on_screen_lock, None);
    assert_eq!(issues.len(), 1);
}

#[test]
fn forbid_script_secrets_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("ForbidScriptSecrets", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(registry(Some(1)).0.forbid_script_secrets, Some(true));
    assert_eq!(registry(Some(0)).0.forbid_script_secrets, Some(false));
    let (absent, issues) = registry(None);
    assert_eq!(absent.forbid_script_secrets, None);
    assert!(issues.is_empty());
    for invalid in [2, 3, u32::MAX] {
        let (policy, issues) = registry(Some(invalid));
        assert_eq!(
            policy.forbid_script_secrets, None,
            "an invalid value stays unmanaged"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ForbidScriptSecrets");
    }

    for (text, expected) in [
        ("forbid_script_secrets = true\n", true),
        ("forbid_script_secrets = false\n", false),
    ] {
        let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_script_secrets, Some(expected));
        assert!(issues.is_empty());
    }
    for text in [
        "forbid_script_secrets = 1\n",
        "forbid_script_secrets = \"true\"\n",
    ] {
        let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_script_secrets, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "forbid_script_secrets");
    }
}

#[test]
fn forbid_script_triggers_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("ForbidScriptTriggers", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(registry(Some(1)).0.forbid_script_triggers, Some(true));
    assert_eq!(registry(Some(0)).0.forbid_script_triggers, Some(false));
    let (absent, issues) = registry(None);
    assert_eq!(absent.forbid_script_triggers, None);
    assert!(issues.is_empty());
    for invalid in [2, 3, u32::MAX] {
        let (policy, issues) = registry(Some(invalid));
        assert_eq!(
            policy.forbid_script_triggers, None,
            "an invalid value stays unmanaged"
        );
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "ForbidScriptTriggers");
    }

    for (text, expected) in [
        ("forbid_script_triggers = true\n", true),
        ("forbid_script_triggers = false\n", false),
    ] {
        let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_script_triggers, Some(expected));
        assert!(issues.is_empty());
    }
    for text in [
        "forbid_script_triggers = 1\n",
        "forbid_script_triggers = \"true\"\n",
    ] {
        let (policy, issues) = parse_policy_toml(text, "test.toml").expect("toml");
        assert_eq!(policy.forbid_script_triggers, None);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, "forbid_script_triggers");
    }
}

#[test]
fn ssh_forbid_legacy_algorithms_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("SshForbidLegacyAlgorithms", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(registry(Some(1)).0.ssh_forbid_legacy_algorithms, Some(true));
    assert_eq!(
        registry(Some(0)).0.ssh_forbid_legacy_algorithms,
        Some(false)
    );
    assert_eq!(registry(None).0.ssh_forbid_legacy_algorithms, None);
    let (policy, issues) = registry(Some(2));
    assert_eq!(policy.ssh_forbid_legacy_algorithms, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "SshForbidLegacyAlgorithms");

    let (policy, issues) =
        parse_policy_toml("ssh_forbid_legacy_algorithms = true\n", "test.toml").expect("toml");
    assert_eq!(policy.ssh_forbid_legacy_algorithms, Some(true));
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("ssh_forbid_legacy_algorithms = 1\n", "test.toml").expect("toml");
    assert_eq!(policy.ssh_forbid_legacy_algorithms, None);
    assert_eq!(issues[0].key, "ssh_forbid_legacy_algorithms");
}

const PROFILE_A: &str = "7f2da8c1-5b3e-4c6a-9d10-000000000001";
const PROFILE_B: &str = "7f2da8c1-5b3e-4c6a-9d10-000000000002";

fn profile_id(raw: &str) -> SshConfigProfileId {
    SshConfigProfileId(Uuid::parse_str(raw).expect("uuid"))
}

fn allowed_from_registry(value: &str) -> (Option<Vec<SshConfigProfileId>>, Vec<PolicyIssue>) {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([("SshAllowedProfiles", value.to_string())]),
        dwords: HashMap::new(),
    });
    (policy.ssh_allowed_profiles, issues)
}

fn allowed_from_toml(body: &str) -> (Option<Vec<SshConfigProfileId>>, Vec<PolicyIssue>) {
    let (policy, issues) = parse_policy_toml(body, "test.toml").expect("toml");
    (policy.ssh_allowed_profiles, issues)
}

#[test]
fn ssh_allowed_profiles_parse_from_a_registry_string_and_a_toml_array() {
    let (ids, issues) = allowed_from_registry(&format!("{PROFILE_A}, {PROFILE_B}"));
    assert_eq!(
        ids,
        Some(vec![profile_id(PROFILE_A), profile_id(PROFILE_B)])
    );
    assert!(issues.is_empty());

    let (ids, issues) = allowed_from_toml(&format!("ssh_allowed_profiles = [\"{PROFILE_B}\"]\n"));
    assert_eq!(ids, Some(vec![profile_id(PROFILE_B)]));
    assert!(issues.is_empty());

    let (absent, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::new(),
    });
    assert_eq!(absent.ssh_allowed_profiles, None);
    assert!(issues.is_empty());
}

#[test]
fn one_invalid_profile_id_leaves_the_allowed_list_unmanaged() {
    let (ids, issues) = allowed_from_registry(&format!("{PROFILE_A},not-an-id"));
    assert_eq!(ids, None, "no partial list");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "SshAllowedProfiles");

    let (ids, issues) = allowed_from_registry(&format!("{PROFILE_A},,{PROFILE_B}"));
    assert_eq!(ids, None, "an empty entry is invalid");
    assert_eq!(issues.len(), 1);

    let (ids, issues) = allowed_from_toml(&format!(
        "ssh_allowed_profiles = [\"{PROFILE_A}\", \"not-an-id\"]\n"
    ));
    assert_eq!(ids, None, "no partial list");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ssh_allowed_profiles");

    let (_, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("SshAllowedProfiles", 1)]),
    });
    assert_eq!(issues.len(), 1, "a DWORD is the wrong registry type");
}

#[test]
fn an_empty_allowed_list_is_managed_and_allows_no_profile() {
    assert_eq!(allowed_from_registry("").0, Some(Vec::new()));
    assert_eq!(allowed_from_registry("  ").0, Some(Vec::new()));
    assert_eq!(
        allowed_from_toml("ssh_allowed_profiles = []\n").0,
        Some(Vec::new())
    );
}

#[test]
fn duplicate_allowed_profile_ids_collapse_keeping_the_first() {
    let doubled = format!("{PROFILE_B},{PROFILE_A},{PROFILE_B}");
    let expected = Some(vec![profile_id(PROFILE_B), profile_id(PROFILE_A)]);
    assert_eq!(allowed_from_registry(&doubled).0, expected);
    let array =
        format!("ssh_allowed_profiles = [\"{PROFILE_B}\", \"{PROFILE_A}\", \"{PROFILE_B}\"]\n");
    assert_eq!(allowed_from_toml(&array).0, expected);
}

fn sites_from_registry(value: &str) -> (Option<Vec<String>>, Vec<PolicyIssue>) {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([("RdpWebAuthnAllowedSites", value.to_string())]),
        dwords: HashMap::new(),
    });
    (policy.rdp_webauthn_allowed_sites, issues)
}

#[test]
fn webauthn_sites_read_the_same_from_a_registry_string_and_a_toml_array() {
    let expected = Some(vec![
        "login.example.com".to_owned(),
        "*.corp.example".to_owned(),
    ]);
    let (from_registry, issues) = sites_from_registry(" login.example.com, ,*.corp.example ");
    assert_eq!(from_registry, expected);
    assert!(issues.is_empty());

    let (policy, issues) = parse_policy_toml(
        "rdp_webauthn_allowed_sites = [\"login.example.com\", \"*.corp.example\"]\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.rdp_webauthn_allowed_sites, expected);
    assert!(issues.is_empty());

    let (absent, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::new(),
    });
    assert_eq!(absent.rdp_webauthn_allowed_sites, None);
    assert!(issues.is_empty());
    assert_eq!(sites_from_registry("").0, Some(Vec::new()));
}

#[test]
fn invalid_webauthn_sites_are_reported_and_a_wrong_registry_type_is_too() {
    let (sites, issues) = sites_from_registry("https://a.example.com,ok.example.com,*.com");
    assert_eq!(
        sites.map(|sites| sites.len()),
        Some(3),
        "entries are kept as written"
    );
    assert_eq!(issues.len(), 2);
    assert!(
        issues
            .iter()
            .all(|issue| issue.key == "RdpWebAuthnAllowedSites")
    );

    let (_, issues) = parse_policy_toml(
        "rdp_webauthn_allowed_sites = [\"ok.example.com\", \"*\"]\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "rdp_webauthn_allowed_sites");
    assert_eq!(issues[0].value, "*");

    let (policy, issues) = parse_policy_toml(
        "rdp_webauthn_allowed_sites = \"a.example.com\"\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.rdp_webauthn_allowed_sites, None);
    assert_eq!(issues.len(), 1, "a string is not an array");

    let (_, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::from([("RdpWebAuthnAllowedSites", 1)]),
    });
    assert_eq!(issues.len(), 1, "a DWORD is the wrong registry type");
}
#[test]
fn escape_strict_mode_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("EscapeStrictMode", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(registry(Some(1)).0.escape_strict_mode, Some(true));
    assert_eq!(registry(Some(0)).0.escape_strict_mode, Some(false));
    let (absent, issues) = registry(None);
    assert_eq!(absent.escape_strict_mode, None);
    assert!(issues.is_empty());
    let (policy, issues) = registry(Some(2));
    assert_eq!(
        policy.escape_strict_mode, None,
        "an invalid value stays unmanaged"
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "EscapeStrictMode");

    let (policy, issues) =
        parse_policy_toml("escape_strict_mode = true\n", "test.toml").expect("toml");
    assert_eq!(policy.escape_strict_mode, Some(true));
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("escape_strict_mode = 1\n", "test.toml").expect("toml");
    assert_eq!(policy.escape_strict_mode, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "escape_strict_mode");
}

#[test]
fn a_registry_string_for_escape_strict_mode_is_rejected() {
    let (policy, issues) = map_registry_policy(&MockSource {
        strings: HashMap::from([("EscapeStrictMode", "1".to_string())]),
        dwords: HashMap::new(),
    });
    assert_eq!(policy.escape_strict_mode, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "EscapeStrictMode");
}

#[test]
fn a_later_policy_file_overrides_escape_strict_mode() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-base.toml"),
        "escape_strict_mode = true\n",
    )
    .expect("write base");
    let (policy, _) = merge_policy_files(dir.path());
    assert_eq!(policy.escape_strict_mode, Some(true));

    std::fs::write(
        dir.path().join("20-override.toml"),
        "escape_strict_mode = false\n",
    )
    .expect("write override");
    let (policy, issues) = merge_policy_files(dir.path());
    assert_eq!(policy.escape_strict_mode, Some(false));
    assert!(issues.is_empty());

    std::fs::write(dir.path().join("30-other.toml"), "theme = \"Dark\"\n").expect("write");
    let (policy, _) = merge_policy_files(dir.path());
    assert_eq!(
        policy.escape_strict_mode,
        Some(false),
        "a file that leaves the key out does not unset it"
    );
}

#[test]
fn close_tab_on_disconnect_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("CloseTabOnDisconnect", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(registry(Some(1)).0.close_tab_on_disconnect, Some(true));
    assert_eq!(registry(Some(0)).0.close_tab_on_disconnect, Some(false));
    let (absent, issues) = registry(None);
    assert_eq!(absent.close_tab_on_disconnect, None);
    assert!(issues.is_empty());
    let (policy, issues) = registry(Some(2));
    assert_eq!(policy.close_tab_on_disconnect, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "CloseTabOnDisconnect");

    let (policy, issues) =
        parse_policy_toml("close_tab_on_disconnect = true\n", "test.toml").expect("toml");
    assert_eq!(policy.close_tab_on_disconnect, Some(true));
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("close_tab_on_disconnect = 1\n", "test.toml").expect("toml");
    assert_eq!(policy.close_tab_on_disconnect, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "close_tab_on_disconnect");
}

#[test]
fn a_later_policy_file_overrides_close_tab_on_disconnect() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-base.toml"),
        "close_tab_on_disconnect = true\n",
    )
    .expect("write base");
    let (policy, _) = merge_policy_files(dir.path());
    assert_eq!(policy.close_tab_on_disconnect, Some(true));

    std::fs::write(
        dir.path().join("20-override.toml"),
        "close_tab_on_disconnect = false\n",
    )
    .expect("write override");
    let (policy, issues) = merge_policy_files(dir.path());
    assert_eq!(policy.close_tab_on_disconnect, Some(false));
    assert!(issues.is_empty());
}

const SSH_HOST_KEY_KEYS: [(&str, &str); 3] = [
    ("SshHostKeyTofu", "ssh_host_key_tofu"),
    ("SshStrictKexRequired", "ssh_strict_kex_required"),
    (
        "SshAllowLegacyHostKeyAlgorithms",
        "ssh_allow_legacy_host_key_algorithms",
    ),
];

fn host_key_fields(policy: &AdminPolicy) -> [Option<bool>; 3] {
    [
        policy.ssh_host_key.tofu,
        policy.ssh_host_key.strict_kex_required,
        policy.ssh_host_key.allow_legacy_hostkey_algos,
    ]
}

/// Each host key switch maps from its own DWORD of 0 or 1 and its own TOML boolean, and
/// setting one leaves the other two unmanaged.
#[test]
fn ssh_host_key_switches_map_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    for (position, (value, key)) in SSH_HOST_KEY_KEYS.into_iter().enumerate() {
        for (dword, expected) in [(0, Some(false)), (1, Some(true))] {
            let (policy, issues) = map_registry_policy(&MockSource {
                strings: HashMap::new(),
                dwords: HashMap::from([(value, dword)]),
            });
            let mut want = [None; 3];
            want[position] = expected;
            assert_eq!(host_key_fields(&policy), want, "{value}={dword}");
            assert!(issues.is_empty());
        }
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([(value, 2)]),
        });
        assert_eq!(host_key_fields(&policy), [None; 3], "{value}=2 is rejected");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, value);

        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([(value, "1".to_string())]),
            dwords: HashMap::new(),
        });
        assert_eq!(host_key_fields(&policy), [None; 3]);
        assert_eq!(issues[0].key, value);

        let (policy, issues) =
            parse_policy_toml(&format!("{key} = false\n"), "test.toml").expect("toml");
        let mut want = [None; 3];
        want[position] = Some(false);
        assert_eq!(host_key_fields(&policy), want, "{key}");
        assert!(issues.is_empty(), "a known key");
        let (policy, issues) =
            parse_policy_toml(&format!("{key} = 1\n"), "test.toml").expect("toml");
        assert_eq!(host_key_fields(&policy), [None; 3]);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].key, key);
    }
}

/// A later policy file overrides a host key key it sets, per key, and never unsets one it
/// leaves out.
#[test]
fn a_later_policy_file_overrides_the_ssh_host_key_keys_one_by_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-base.toml"),
        "ssh_host_key_tofu = false\nssh_strict_kex_required = true\n",
    )
    .expect("write base");
    std::fs::write(
        dir.path().join("20-override.toml"),
        "ssh_host_key_tofu = true\nssh_allow_legacy_host_key_algorithms = false\n",
    )
    .expect("write override");

    let (policy, issues) = merge_policy_files(dir.path());

    assert_eq!(
        policy.ssh_host_key,
        SshHostKeySettings {
            tofu: Some(true),
            strict_kex_required: Some(true),
            allow_legacy_hostkey_algos: Some(false),
        }
    );
    assert!(issues.is_empty());
}

/// `UpdatesEnabled` is a strict 0/1 DWORD and a TOML boolean, like `LocalApiEnabled`.
#[test]
fn updates_enabled_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("UpdatesEnabled", value)]),
        })
    };
    assert_eq!(registry(0).0.updates_enabled, Some(false));
    assert_eq!(registry(1).0.updates_enabled, Some(true));
    let (policy, issues) = registry(2);
    assert_eq!(policy.updates_enabled, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "UpdatesEnabled");

    let (policy, issues) =
        parse_policy_toml("updates_enabled = false\n", "test.toml").expect("toml");
    assert_eq!(policy.updates_enabled, Some(false));
    assert!(issues.is_empty());
    let (policy, issues) = parse_policy_toml("updates_enabled = 0\n", "test.toml").expect("toml");
    assert_eq!(policy.updates_enabled, None);
    assert_eq!(issues[0].key, "updates_enabled");
}

/// The interval is accepted only within 1-720 hours, never clamped.
#[test]
fn update_check_interval_is_range_checked_in_registry_and_toml() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("UpdateCheckIntervalHours", value)]),
        })
    };
    assert_eq!(registry(1).0.update_check_interval_hours, Some(1));
    assert_eq!(registry(720).0.update_check_interval_hours, Some(720));
    for bad in [0, 721, u32::MAX] {
        let (policy, issues) = registry(bad);
        assert_eq!(policy.update_check_interval_hours, None, "{bad}");
        assert_eq!(issues[0].key, "UpdateCheckIntervalHours");
    }

    let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
    assert_eq!(
        toml("update_check_interval_hours = 6\n")
            .0
            .update_check_interval_hours,
        Some(6)
    );
    for bad in ["0", "721", "-3", "\"daily\""] {
        let (policy, issues) = toml(&format!("update_check_interval_hours = {bad}\n"));
        assert_eq!(policy.update_check_interval_hours, None, "{bad}");
        assert_eq!(issues[0].key, "update_check_interval_hours");
    }
}

/// The cap is accepted within 0-100000 lines (0 keeps no history), never clamped.
#[test]
fn terminal_scrollback_cap_is_range_checked_in_registry_and_toml() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("TerminalScrollbackMaxLines", value)]),
        })
    };
    for good in [0, 20_000, SCROLLBACK_MAX_LINES] {
        let (policy, issues) = registry(good);
        assert_eq!(policy.terminal_scrollback_max_lines, Some(good));
        assert!(issues.is_empty(), "{good}");
    }
    for bad in [SCROLLBACK_MAX_LINES + 1, u32::MAX] {
        let (policy, issues) = registry(bad);
        assert_eq!(policy.terminal_scrollback_max_lines, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "TerminalScrollbackMaxLines");
        assert_eq!(issues[0].value, bad.to_string());
    }
    let (unmanaged, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::new(),
    });
    assert_eq!(unmanaged.terminal_scrollback_max_lines, None);
    assert!(issues.is_empty());

    let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
    for (raw, expected) in [("0", 0), ("20000", 20_000), ("100000", 100_000)] {
        let (policy, issues) = toml(&format!("terminal_scrollback_max_lines = {raw}\n"));
        assert_eq!(policy.terminal_scrollback_max_lines, Some(expected));
        assert!(issues.is_empty(), "{raw}");
    }
    for bad in ["100001", "-1", "\"many\"", "true", "1.5"] {
        let (policy, issues) = toml(&format!("terminal_scrollback_max_lines = {bad}\n"));
        assert_eq!(policy.terminal_scrollback_max_lines, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "terminal_scrollback_max_lines");
    }
    let merged = merge_admin_policy(
        toml("terminal_scrollback_max_lines = 5000\n").0,
        toml("terminal_scrollback_max_lines = 0\n").0,
        "second.toml",
        &mut Vec::new(),
    );
    assert_eq!(
        merged.terminal_scrollback_max_lines,
        Some(0),
        "a later file wins, 0 included"
    );
}

#[test]
fn graphics_backend_maps_from_exact_names_in_registry_and_toml() {
    for (name, expected) in [
        ("Auto", GraphicsBackend::Auto),
        ("Direct3D12", GraphicsBackend::Direct3D12),
        ("Vulkan", GraphicsBackend::Vulkan),
        ("OpenGl", GraphicsBackend::OpenGl),
        ("Software", GraphicsBackend::Software),
    ] {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("GraphicsBackend", name.to_string())]),
            dwords: HashMap::new(),
        });
        assert_eq!(policy.graphics_backend, Some(expected), "{name}");
        assert!(issues.is_empty(), "{name}");

        let (policy, issues) = parse_policy_toml(
            &format!(
                "graphics_backend = \"{name}\"
"
            ),
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.graphics_backend, Some(expected), "{name}");
        assert!(issues.is_empty(), "{name}");
    }

    for bad in ["vulkan", "Metal", ""] {
        let (policy, issues) = map_registry_policy(&MockSource {
            strings: HashMap::from([("GraphicsBackend", bad.to_string())]),
            dwords: HashMap::new(),
        });
        assert_eq!(policy.graphics_backend, None, "{bad:?}");
        assert_eq!(issues.len(), 1, "{bad:?}");

        let (policy, issues) = parse_policy_toml(
            &format!(
                "graphics_backend = \"{bad}\"
"
            ),
            "test.toml",
        )
        .expect("toml");
        assert_eq!(policy.graphics_backend, None, "{bad:?}");
        assert_eq!(issues.len(), 1, "{bad:?}");
        assert_eq!(issues[0].key, "graphics_backend");
        assert_eq!(issues[0].value, bad);
    }
}

/// The threshold is accepted within 0-1000 sessions (0 never asks), never clamped.
#[test]
fn connect_confirm_above_is_range_checked_in_registry_and_toml() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("ConnectConfirmAbove", value)]),
        })
    };
    for good in [0, 5, 1000] {
        let (policy, issues) = registry(good);
        assert_eq!(policy.connect_confirm_above, Some(good));
        assert!(issues.is_empty(), "{good}");
    }
    for bad in [1001, u32::MAX] {
        let (policy, issues) = registry(bad);
        assert_eq!(policy.connect_confirm_above, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "ConnectConfirmAbove");
        assert_eq!(issues[0].value, bad.to_string());
        assert_eq!(
            issues[0].reason,
            format!("must be 0-1000 sessions, got {bad}")
        );
    }
    let (unmanaged, issues) = map_registry_policy(&MockSource {
        strings: HashMap::new(),
        dwords: HashMap::new(),
    });
    assert_eq!(unmanaged.connect_confirm_above, None);
    assert!(issues.is_empty());

    let toml = |raw: &str| parse_policy_toml(raw, "test.toml").expect("toml");
    for (raw, expected) in [("0", 0), ("5", 5), ("1000", 1000)] {
        let (policy, issues) = toml(&format!(
            "connect_confirm_above = {raw}
"
        ));
        assert_eq!(policy.connect_confirm_above, Some(expected));
        assert!(issues.is_empty(), "{raw}");
    }
    for bad in ["1001", "-1", "\"many\"", "true", "1.5"] {
        let (policy, issues) = toml(&format!(
            "connect_confirm_above = {bad}
"
        ));
        assert_eq!(policy.connect_confirm_above, None, "{bad}");
        assert_eq!(issues.len(), 1, "{bad}");
        assert_eq!(issues[0].key, "connect_confirm_above");
    }
    let merged = merge_admin_policy(
        toml(
            "connect_confirm_above = 20
",
        )
        .0,
        toml(
            "connect_confirm_above = 0
",
        )
        .0,
        "second.toml",
        &mut Vec::new(),
    );
    assert_eq!(
        merged.connect_confirm_above,
        Some(0),
        "a later file wins, 0 included"
    );
}

/// The high-contrast theme names are accepted from both admin sources, and a name this build
/// does not know is still reported rather than falling back to a theme (policy is strict,
/// unlike the user settings file).
#[test]
fn admin_policy_accepts_the_high_contrast_themes_and_still_rejects_unknown_names() {
    let cases = [
        ("HighContrastDark", ThemeChoice::HighContrastDark),
        ("HighContrastLight", ThemeChoice::HighContrastLight),
        ("SystemHighContrast", ThemeChoice::SystemHighContrast),
    ];
    for (name, expected) in cases {
        let source = MockSource {
            strings: HashMap::from([("Theme", name.to_string())]),
            dwords: HashMap::new(),
        };
        let (policy, issues) = map_registry_policy(&source);
        assert_eq!(policy.theme, Some(expected), "registry {name}");
        assert!(issues.is_empty());

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("10-theme.toml"),
            format!("theme = \"{name}\"\n"),
        )
        .expect("write");
        let (policy, issues) = merge_policy_files(dir.path());
        assert_eq!(policy.theme, Some(expected), "toml {name}");
        assert!(issues.is_empty(), "{issues:?}");
    }

    let source = MockSource {
        strings: HashMap::from([("Theme", "HighContrast".to_string())]),
        dwords: HashMap::new(),
    };
    let (policy, issues) = map_registry_policy(&source);
    assert_eq!(policy.theme, None);
    assert_eq!(issues.len(), 1);
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-theme.toml"),
        "theme = \"HighContrast\"\n",
    )
    .expect("write");
    let (policy, issues) = merge_policy_files(dir.path());
    assert_eq!(policy.theme, None);
    assert_eq!(issues.len(), 1);
}

#[test]
fn collapse_session_list_on_open_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: Option<u32>| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: value
                .map(|v| HashMap::from([("CollapseSessionListOnOpen", v)]))
                .unwrap_or_default(),
        })
    };
    assert_eq!(
        registry(Some(1)).0.collapse_session_list_on_open,
        Some(true)
    );
    assert_eq!(
        registry(Some(0)).0.collapse_session_list_on_open,
        Some(false)
    );
    let (absent, issues) = registry(None);
    assert_eq!(absent.collapse_session_list_on_open, None);
    assert!(issues.is_empty());
    let (policy, issues) = registry(Some(2));
    assert_eq!(policy.collapse_session_list_on_open, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "CollapseSessionListOnOpen");

    let (policy, issues) =
        parse_policy_toml("collapse_session_list_on_open = false\n", "test.toml").expect("toml");
    assert_eq!(policy.collapse_session_list_on_open, Some(false));
    assert!(issues.is_empty());
    let (policy, issues) =
        parse_policy_toml("collapse_session_list_on_open = 1\n", "test.toml").expect("toml");
    assert_eq!(policy.collapse_session_list_on_open, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "collapse_session_list_on_open");
}

#[test]
fn editor_section_switches_map_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |name: &'static str, value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([(name, value)]),
        })
    };
    assert_eq!(
        registry("EditorCollapseSections", 1)
            .0
            .editor_collapse_sections,
        Some(true)
    );
    assert_eq!(
        registry("EditorCollapseSections", 0)
            .0
            .editor_collapse_sections,
        Some(false)
    );
    assert_eq!(
        registry("EditorExpandOnSearch", 0)
            .0
            .editor_expand_on_search,
        Some(false)
    );
    let (policy, issues) = registry("EditorExpandOnSearch", 2);
    assert_eq!(policy.editor_expand_on_search, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "EditorExpandOnSearch");

    let (policy, issues) = parse_policy_toml(
        "editor_collapse_sections = false\neditor_expand_on_search = true\n",
        "test.toml",
    )
    .expect("toml");
    assert_eq!(policy.editor_collapse_sections, Some(false));
    assert_eq!(policy.editor_expand_on_search, Some(true));
    assert!(issues.is_empty());
}

#[test]
fn clear_scrollback_on_reconnect_maps_from_a_dword_of_0_or_1_and_a_toml_boolean() {
    let registry = |value: u32| {
        map_registry_policy(&MockSource {
            strings: HashMap::new(),
            dwords: HashMap::from([("ClearScrollbackOnReconnect", value)]),
        })
    };
    assert_eq!(registry(1).0.clear_scrollback_on_reconnect, Some(true));
    assert_eq!(registry(0).0.clear_scrollback_on_reconnect, Some(false));
    let (policy, issues) = registry(2);
    assert_eq!(policy.clear_scrollback_on_reconnect, None);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key, "ClearScrollbackOnReconnect");

    let (policy, issues) =
        parse_policy_toml("clear_scrollback_on_reconnect = true\n", "test.toml").expect("toml");
    assert_eq!(policy.clear_scrollback_on_reconnect, Some(true));
    assert!(issues.is_empty());
}

#[test]
fn a_later_policy_file_overrides_collapse_session_list_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("10-base.toml"),
        "collapse_session_list_on_open = true\n",
    )
    .expect("write base");
    let (policy, _) = merge_policy_files(dir.path());
    assert_eq!(policy.collapse_session_list_on_open, Some(true));

    std::fs::write(
        dir.path().join("20-override.toml"),
        "collapse_session_list_on_open = false\n",
    )
    .expect("write override");
    let (policy, issues) = merge_policy_files(dir.path());
    assert_eq!(policy.collapse_session_list_on_open, Some(false));
    assert!(issues.is_empty());
}
