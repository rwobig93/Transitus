use std::path::Path;

use transitus_core::model::ProtocolConfig;
use transitus_core::settings::{Osc52Policy, PolicyIssue, ThemeChoice, WindowMode};
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_ssh::events::SshWarning;
use transitus_term::gate::Verdict;

use super::*;
use crate::chrome_keys::Chord;
use crate::layout::Region;
use crate::session::spec::SpecError;
use crate::session::status_bar::Warning as SessionWarning;
use crate::theme::ThemeError;
use crate::theme_store::ThemeStoreError;

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

#[test]
fn an_imported_script_says_how_many_sessions_and_profiles_get_defaults() {
    use transitus_import::{ScriptChange, ScriptState};

    let change = |scopes_added| ScriptChange {
        id: transitus_core::model::ScriptIdentity::parse("backup.lua").expect("identity"),
        state: ScriptState::Changed,
        triggers_dropped: false,
        scopes_added,
        vault_unmatched: Vec::new(),
    };

    assert_eq!(
        import_script_change(&change(0)),
        "backup.lua: choices change"
    );
    assert_eq!(
        import_script_change(&change(1)),
        "backup.lua: choices change; defaults for 1 more session or protocol profile"
    );
    assert_eq!(
        import_script_change(&change(3)),
        "backup.lua: choices change; defaults for 3 more sessions or protocol profiles"
    );
    let unmatched = ScriptChange {
        vault_unmatched: vec!["server".to_owned(), "user".to_owned()],
        ..change(0)
    };
    assert_eq!(
        import_script_change(&unmatched),
        "backup.lua: choices change; the vault entry is not found here for `server`, \
         `user`, which use their next default"
    );
}

#[test]
fn a_restriction_names_its_setting_as_the_screen_labels_it_and_its_layer() {
    let settings = [
        RestrictedSetting::LegacyHostKeys,
        RestrictedSetting::ConfirmNewHosts,
        RestrictedSetting::StrictKex,
        RestrictedSetting::AlgorithmProfiles,
        RestrictedSetting::AgentForwarding,
    ];
    for setting in settings {
        // The protocol crates word their error text with the same name.
        assert_eq!(restricted_setting_label(setting), setting.name());
        let label = restricted_setting_label(setting);
        let user = restriction_sentence(&Restriction::user(setting));
        assert!(
            user.contains(&format!("the global setting {label}")),
            "{user}"
        );
        assert!(!user.contains(LOCKED_BY_POLICY), "{user}");
        let admin = restriction_sentence(&Restriction::admin(setting));
        assert!(admin.contains("the administrator policy"), "{admin}");
        assert!(
            admin.ends_with(&format!("{label}: {LOCKED_BY_POLICY}")),
            "{admin}"
        );
        assert!(!admin.contains("global setting"), "{admin}");
    }
    assert_eq!(
        restriction_sentence(&Restriction::user(RestrictedSetting::LegacyHostKeys)),
        "The server only offers legacy host keys, which the global setting Accept legacy host keys \
         (Settings > Protocols > SSH host keys) blocks"
    );
}

#[test]
fn a_refusal_with_two_layers_names_both() {
    let agent = RestrictedSetting::AgentForwarding;
    assert_eq!(
        agent_channel_refused(Some(&Restriction::session(agent))),
        "Warning: the server tried to use agent forwarding, which this session's setting \
         Forward the SSH agent turns off; refused"
    );
    assert!(
        agent_channel_refused(Some(&Restriction::admin(agent)))
            .contains("which the administrator policy turns off")
    );
    assert!(agent_channel_refused(None).contains("which is off"));

    let tls_only = rdp_security_label(transitus_core::model::RdpSecurity::TlsOnly);
    assert!(RDP_TLS_ONLY_FORBIDDEN.contains(tls_only));
    assert!(RDP_TLS_ONLY_FORBIDDEN.contains("the administrator policy requires NLA"));
}

#[test]
fn the_protocol_tag_abbreviates_telnet_serial_and_the_local_shell_only() {
    use crate::panels::session_tree::test_support::root_session;
    use transitus_core::model::{
        DataBits, FlowControl, Parity, SerialSessionConfig, StopBits, TelnetSessionConfig,
    };

    let ssh = root_session("a", "h", &[]).protocol;
    let ProtocolConfig::Ssh(config) = ssh.clone() else {
        panic!("the helper makes SSH sessions");
    };
    let telnet = ProtocolConfig::Telnet(TelnetSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: "h".to_owned(),
        port: Some(23),
        terminal_type: None,
        credential: None,
        proxy: None,
        allow_cleartext_credential: None,
    });
    let serial = ProtocolConfig::Serial(SerialSessionConfig {
        port: "/dev/ttyS0".to_owned(),
        baud_rate: Some(9600),
        data_bits: Some(DataBits::Eight),
        parity: Some(Parity::None),
        stop_bits: Some(StopBits::One),
        flow_control: Some(FlowControl::None),
        credential: None,
    });
    let shell = ProtocolConfig::LocalShell(Default::default());

    assert_eq!(protocol_tag(&ssh), "SSH");
    assert_eq!(protocol_tag(&ProtocolConfig::Sftp(config.clone())), "SFTP");
    assert_eq!(protocol_tag(&ProtocolConfig::Scp(config)), "SCP");
    assert_eq!(protocol_tag(&telnet), "TELNT");
    assert_eq!(protocol_tag(&serial), "SERL");
    assert_eq!(protocol_tag(&shell), "SHELL");
    // The prose label other messages use is unchanged.
    assert_eq!(telnet.kind_label(), "Telnet");
    assert_eq!(serial.kind_label(), "Serial");
    assert_eq!(shell.kind_label(), "Local shell");
    for protocol in [&ssh, &telnet, &serial, &shell] {
        let spoken = protocol_tag_spoken(protocol_tag(protocol));
        assert_eq!(spoken, protocol.kind_label());
    }
}

#[test]
fn the_elapsed_time_of_a_run_reads_as_minutes_and_seconds_then_hours() {
    let read = |secs: f64| scripts_elapsed(std::time::Duration::from_secs_f64(secs));

    assert_eq!(read(0.0), "0:00");
    assert_eq!(read(0.9), "0:00", "sub-second rounds down");
    assert_eq!(read(59.0), "0:59");
    assert_eq!(read(61.0), "1:01");
    assert_eq!(read(3599.0), "59:59");
    assert_eq!(read(3600.0), "1:00:00");
    assert_eq!(read(3661.0), "1:01:01");
}

#[test]
fn the_question_before_closing_held_tabs_names_each_script_once_and_cuts_a_long_list() {
    let held = |scripts: &[&str]| -> Vec<String> {
        scripts.iter().map(|script| (*script).to_owned()).collect()
    };

    assert_eq!(
        close_held_confirm(&held(&["lvm.py"])),
        "lvm.py is running in this tab. Closing the tab cancels it."
    );
    assert_eq!(
        close_held_confirm(&held(&["lvm.py", "lvm.py"])),
        "2 tabs have a running script (lvm.py). Closing them cancels the scripts."
    );
    assert_eq!(
        close_held_confirm(&held(&["a.py", "b.py", "c.py"])),
        "3 tabs have a running script (a.py, b.py, c.py). Closing them cancels the scripts."
    );
    assert_eq!(
        close_held_confirm(&held(&["a.py", "b.py", "c.py", "d.py", "e.py"])),
        "5 tabs have a running script (a.py, b.py, c.py and 2 more). Closing them cancels the scripts."
    );
}

#[test]
fn a_script_progress_reads_as_percent_and_message_or_either_alone() {
    assert_eq!(
        script_result_progress(Some(0.4), Some("copying")).as_deref(),
        Some("40% - copying")
    );
    assert_eq!(
        script_result_progress(Some(0.999), None).as_deref(),
        Some("99%")
    );
    assert_eq!(
        script_result_progress(None, Some("copying")).as_deref(),
        Some("copying")
    );
    assert_eq!(script_result_progress(None, None), None);
}

#[test]
fn the_size_of_a_text_is_counted_in_lines() {
    assert_eq!(script_result_lines(0), "0 lines");
    assert_eq!(script_result_lines(1), "1 line");
    assert_eq!(script_result_lines(12), "12 lines");
}

#[test]
fn a_running_run_shows_the_percent_rounded_down_before_the_time() {
    let read = |fraction| scripts_running_trailing(fraction, std::time::Duration::from_secs(12));

    assert_eq!(read(None), "0:12");
    assert_eq!(read(Some(0.0)), "0% 0:12");
    assert_eq!(read(Some(0.004)), "0% 0:12");
    assert_eq!(read(Some(0.29)), "29% 0:12");
    assert_eq!(read(Some(0.999)), "99% 0:12");
    assert_eq!(read(Some(1.0)), "100% 0:12");
}

#[test]
fn a_connect_match_prefix_names_the_folder_or_the_root_and_cuts_a_long_name() {
    assert_eq!(connect_match_prefix(None), "/");
    assert_eq!(connect_match_prefix(Some("prod")), "prod/");
    let exact = "x".repeat(CONNECT_MATCH_FOLDER_MAX);
    assert_eq!(connect_match_prefix(Some(&exact)), format!("{exact}/"));
    let long = "y".repeat(40);
    assert_eq!(
        connect_match_prefix(Some(&long)),
        format!("{}…/", "y".repeat(CONNECT_MATCH_FOLDER_MAX))
    );
    let wide = "日本語".repeat(10);
    let cut = connect_match_prefix(Some(&wide));
    assert_eq!(cut.chars().count(), CONNECT_MATCH_FOLDER_MAX + 2);
    assert!(cut.ends_with("…/"));
}

#[test]
fn a_connect_match_name_reads_protocol_name_place_and_host() {
    assert_eq!(
        connect_match_name("SSH", Some("prod"), "web", "10.0.0.1"),
        "SSH, web, in folder prod, host 10.0.0.1"
    );
    assert_eq!(
        connect_match_name("RDP", None, "web", "10.0.0.1"),
        "RDP, web, at the top level, host 10.0.0.1"
    );
    assert_eq!(
        connect_match_name("Local shell", None, "here", ""),
        "Local shell, here, at the top level"
    );
}

#[test]
fn an_unset_algorithm_unit_reads_as_the_builtin_modern_set() {
    assert_eq!(editor_algorithms_value(None), "Built-in (Modern)");
}

#[test]
fn the_menu_count_label_shows_the_count_only_above_one() {
    assert_eq!(sftp_menu_count_label(SFTP_DELETE, 0), "Delete");
    assert_eq!(sftp_menu_count_label(SFTP_DELETE, 1), "Delete");
    assert_eq!(
        sftp_menu_count_label(SFTP_MENU_DOWNLOAD, 3),
        "Download 3 items"
    );
    assert_eq!(
        sftp_delete_many_question(2, 1, 0, false),
        "Delete 2 items (1 file)?"
    );
    assert_eq!(
        sftp_delete_many_question(2, 0, 2, true),
        "Delete 2 items (2 folders)? Links in them are removed, not what they point to"
    );
}
#[test]
fn sftp_column_headers_do_not_name_utc() {
    assert_eq!(SFTP_COLUMN_MODIFIED, "Modified");
    for header in [
        SFTP_COLUMN_NAME,
        SFTP_COLUMN_SIZE,
        SFTP_COLUMN_PERMISSIONS,
        SFTP_COLUMN_MODIFIED,
    ] {
        assert!(!header.contains("UTC"), "{header}");
    }
}

#[test]
fn an_unsupported_protocol_says_it_cannot_be_opened_from_here() {
    let error = SpecError::Unsupported("RDP");
    assert_eq!(spec_error(&error), "RDP cannot be opened from here");
}

#[test]
fn the_trusted_x11_note_names_the_wait_the_engine_applies() {
    let seconds = transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT.as_secs();
    let note = trusted_x11_timeout_note(seconds);
    assert!(note.contains(&format!("{seconds} seconds")), "{note}");
    assert_ne!(trusted_x11_timeout_note(seconds + 1), note);
}

#[test]
fn host_key_store_warnings_name_the_reason_on_one_line() {
    let reason = "could not read `/home/a/.ssh/known_hosts`: Permission denied";
    for (warning, needle) in [
        (
            SshWarning::HostKeyNotStored(reason.into()),
            "asked again next time",
        ),
        (
            SshWarning::KnownHostsUnreadable(reason.into()),
            "a revoked key listed there would not be noticed",
        ),
    ] {
        let text = session_warning(&SessionWarning::Ssh(warning));
        assert!(text.starts_with("Warning: "), "{text}");
        assert!(text.contains(reason), "{text}");
        assert!(text.contains(needle), "{text}");
        assert!(!text.contains(char::is_control), "{text:?}");
    }
}

#[test]
fn the_bulk_notice_for_vanished_sessions_counts_them() {
    assert_eq!(
        bulk_sessions_gone(1),
        "1 session was deleted and left the selection"
    );
    assert_eq!(
        bulk_sessions_gone(2),
        "2 sessions were deleted and left the selection"
    );
}

#[test]
fn the_exit_question_names_the_sessions_and_the_unsaved_editors_that_are_not_zero() {
    assert_eq!(
        exit_confirm(1, 0),
        "1 session is still active. Closing Transitus disconnects it."
    );
    assert_eq!(
        exit_confirm(3, 0),
        "3 sessions are still active. Closing Transitus disconnects them."
    );
    assert_eq!(
        exit_confirm(0, 1),
        "1 properties window has unsaved changes. Closing Transitus discards the changes."
    );
    assert_eq!(
        exit_confirm(0, 2),
        "2 properties windows have unsaved changes. Closing Transitus discards the changes."
    );
    assert_eq!(
        exit_confirm(1, 1),
        "1 session is still active and 1 properties window has unsaved changes. Closing \
         Transitus disconnects it and discards the changes."
    );
    assert_eq!(
        exit_confirm(2, 3),
        "2 sessions are still active and 3 properties windows have unsaved changes. Closing \
         Transitus disconnects them and discards the changes."
    );
}

#[test]
fn the_idle_lock_label_uses_the_largest_whole_unit() {
    let label = |minutes| vault_idle_lock_label(Some(minutes));
    assert_eq!(vault_idle_lock_label(None), "Never");
    assert_eq!(label(1), "1 minute");
    assert_eq!(label(5), "5 minutes");
    assert_eq!(label(59), "59 minutes");
    assert_eq!(label(60), "1 hour");
    assert_eq!(label(90), "90 minutes");
    assert_eq!(label(120), "2 hours");
    assert_eq!(label(720), "12 hours");
    assert_eq!(label(1_440), "1 day");
    assert_eq!(label(1_500), "25 hours");
    assert_eq!(label(1_501), "1501 minutes");
    assert_eq!(label(2_880), "2 days");
    assert_eq!(label(10_080), "7 days");
}

#[test]
fn the_connect_bar_texts_name_the_chord() {
    use transitus_core::settings::ConnectBarChord;

    use crate::chrome_keys::ConnectBarChordSetting;

    let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
    assert_eq!(connect_bar_name(), "Connect bar (Alt+R)");
    assert_eq!(
        connect_bar_placeholder(),
        "Search sessions or [protocol>][user@]host[:port] (Alt+R)"
    );
    assert_eq!(
        connect_bar_field_tip(),
        "Focus this field from anywhere: Alt+R. Start with a protocol and > to pick it, like rdp>host"
    );
    for (choice, name, tip, placeholder) in [
        (
            ConnectBarChord::CtrlShift,
            "Connect bar (Ctrl+Shift+G)",
            "Focus this field from anywhere: Ctrl+Shift+G. Start with a protocol and > to pick it, like rdp>host",
            "Search sessions or [protocol>][user@]host[:port] (Ctrl+Shift+G)",
        ),
        (
            ConnectBarChord::Off,
            "Connect bar",
            "Search saved sessions or enter a host. Start with a protocol and > to pick it, like rdp>host",
            "Search sessions or [protocol>][user@]host[:port]",
        ),
    ] {
        let label = Chord::ConnectBar.label_with(choice);
        assert_eq!(connect_bar_name_for(label), name);
        assert_eq!(connect_bar_field_tip_for(label), tip);
        assert_eq!(connect_bar_placeholder_for(label), placeholder);
        ConnectBarChordSetting::set_global(choice);
        assert_eq!(connect_bar_name(), name, "the live setting is read");
        assert_eq!(connect_bar_field_tip(), tip);
        assert_eq!(connect_bar_placeholder(), placeholder);
    }
    assert_eq!(connect_bar_chord_label(ConnectBarChord::AltR), "Alt+R");
    assert_eq!(
        connect_bar_chord_label(ConnectBarChord::CtrlShift),
        "Ctrl+Shift+G"
    );
    assert_eq!(connect_bar_chord_label(ConnectBarChord::Off), "Off");
}

#[test]
fn a_folder_path_starts_at_the_root_and_joins_names_with_slashes() {
    assert_eq!(folder_path(["Lab"]), "/Lab");
    assert_eq!(folder_path(["Lab", "Core", "Rack 1"]), "/Lab/Core/Rack 1");
    assert_eq!(
        folder_path(["a/b", "c"]),
        "/a/b/c",
        "a name keeps its slash"
    );
}

#[test]
fn enum_labels_are_non_empty_and_distinct() {
    let themes = ThemeChoice::ALL;
    let policies = [Osc52Policy::Allow, Osc52Policy::Prompt, Osc52Policy::Deny];
    let verdicts = [Verdict::Allow, Verdict::Confirm, Verdict::Deny];
    let regions = Region::ALL;
    let modes = [WindowMode::Central, WindowMode::SessionList];

    let sets: [Vec<&str>; 5] = [
        themes.iter().map(|c| theme_choice_label(*c)).collect(),
        policies.iter().map(|p| osc52_policy_label(*p)).collect(),
        verdicts.iter().map(|v| verdict_label(*v)).collect(),
        regions.iter().map(|r| region_label(*r)).collect(),
        modes.iter().map(|m| window_mode_label(*m)).collect(),
    ];
    for labels in sets {
        assert!(labels.iter().all(|l| !l.trim().is_empty()));
        let distinct: HashSet<_> = labels.iter().collect();
        assert_eq!(
            distinct.len(),
            labels.len(),
            "duplicate label in {labels:?}"
        );
    }
}

#[test]
fn theme_errors_name_the_problem_and_the_offending_value() {
    let text = theme_error(&ThemeError::InvalidColor {
        field: "background",
        value: "red".to_owned(),
    });
    assert!(text.contains("background") && text.contains("red"));

    let text = theme_load_failed(
        Path::new("themes/broken.toml"),
        &ThemeError::DuplicateId("solar".to_owned()),
    );
    assert!(text.contains("broken.toml") && text.contains("solar"));
}

#[test]
fn theme_store_errors_name_the_problem_and_the_offending_value() {
    let text = theme_store_error(&ThemeStoreError::IdInUse("solar".to_owned()));
    assert!(text.contains("solar"));
    let text = theme_store_error(&ThemeStoreError::OutsideThemesDir("a/b.toml".into()));
    assert!(text.contains("b.toml"));
    let text = theme_store_error(&ThemeStoreError::Invalid(ThemeError::EmptyName));
    assert_eq!(text, theme_error(&ThemeError::EmptyName));
    let text = theme_store_error(&ThemeStoreError::ChangedOnDisk);
    assert!(text.contains("changed outside Transitus"));
    assert!(!text.contains(char::is_control));
    assert_eq!(custom_theme_option("Sunset"), "Sunset (custom)");
}

#[test]
fn keyboard_hints_name_their_keys_and_chord() {
    assert_eq!(
        terminal_prompt_keys_hint("Ctrl+Shift+Enter", Some("Allow"), "Esc", "Deny"),
        "Ctrl+Shift+Enter: Allow   Esc: Deny"
    );
    assert_eq!(
        terminal_prompt_keys_hint("Ctrl+Shift+Enter", None, "Esc", "OK"),
        "Esc: OK"
    );
    assert_eq!(
        remote_display_input_captured_tip("Ctrl+Shift+K"),
        "Your keys go to the remote desktop. App shortcuts still work and are not sent to it. Click here or press Ctrl+Shift+K to release the keyboard"
    );
    assert_eq!(
        remote_display_input_ignored_tip("Ctrl+Shift+K"),
        "Your keys stay on this computer until you click the display. Click here or press Ctrl+Shift+K to take the keyboard"
    );
}

#[test]
fn policy_issue_text_carries_key_value_source_and_reason() {
    let issue = PolicyIssue {
        source: "registry".to_owned(),
        key: "Theme".to_owned(),
        value: "Neon".to_owned(),
        reason: "not one of dark, light, system".to_owned(),
    };

    let text = policy_issue(&issue);

    for part in ["Theme", "Neon", "registry", "not one of"] {
        assert!(text.contains(part), "`{text}` is missing `{part}`");
    }
}

/// Widget constructors that take user-visible text. A string literal as their first argument
/// means the text bypassed this catalog.
const TEXT_CONSTRUCTORS: [&str; 7] = [
    "text(\"",
    "button(\"",
    "checkbox(\"",
    "toggler(\"",
    "text_input(\"",
    "Text::new(\"",
    "tooltip(\"",
];

/// True when `ctor` starts at an identifier boundary, so `named_button("` does not count as `button("`.
fn calls_constructor(code: &str, ctor: &str) -> bool {
    code.match_indices(ctor).any(|(at, _)| {
        code[..at]
            .chars()
            .next_back()
            .is_none_or(|prev| !(prev.is_ascii_alphanumeric() || prev == '_'))
    })
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_source_file_passes_a_string_literal_to_a_text_widget() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() >= 6, "the source scan found too few files");

    let mut offenders = Vec::new();
    for file in files.iter().filter(|f| {
        !f.starts_with(src.join("strings")) && !f.to_string_lossy().ends_with("tests.rs")
    }) {
        let source = fs::read_to_string(file).expect("read source");
        // The trailing test module may use literals freely.
        let production = source
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or_default();
        for (number, line) in production.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if TEXT_CONSTRUCTORS
                .iter()
                .any(|ctor| calls_constructor(code, ctor))
            {
                offenders.push(format!("{}:{}", file.display(), number + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "user-facing text must come from the strings module: {offenders:#?}"
    );
}

#[test]
fn the_source_scan_recognises_an_inline_literal() {
    // Guards the scanner itself: if the constructor list stopped matching, the scan above
    // would pass vacuously.
    let flagged = |line: &str| {
        TEXT_CONSTRUCTORS
            .iter()
            .any(|ctor| calls_constructor(line, ctor))
    };
    for line in [
        r#"let label = text("Inline");"#,
        r#"let name = iced::widget::Text::new("x");"#,
        r#"column![button("x")]"#,
    ] {
        assert!(flagged(line), "`{line}` should be flagged");
    }
    for line in [r#"named_button("x")"#, r#"my_text("x")"#, r#"context("x")"#] {
        assert!(!flagged(line), "`{line}` should not be flagged");
    }
}

/// Words that keep their capital inside a label: proper nouns, products and acronyms.
const LABEL_CAPITALISED_WORDS: &[&str] = &[
    "Transitus",
    "NetBox",
    "RDP",
    "VNC",
    "SSH",
    "SFTP",
    "FTP",
    "FTPS",
    "GPU",
    "KeePass",
    "Bitwarden",
    "Windows",
    "Linux",
    "Lua",
    "Python",
    "Docker",
    "TLS",
    "URL",
    "UTC",
    "API",
    "HTTP",
    "HTTPS",
    "RPC",
    "JSON",
    "TOML",
    "OSC",
    "PEM",
    "PuTTY",
    "SecureCRT",
    "MobaXterm",
    "PowerShell",
    "View",
    "RD",
    "PIN",
    "Gateway",
    "X11",
    "ID",
    "IP",
    "DNS",
    "CPU",
    "RAM",
    "OK",
    "GitHub",
    "GitLab",
];

/// Constants whose text is deliberately in capitals: a security alert that must stand out.
const LABEL_ALLOWED_SHOUTING: &[&str] = &["HOSTKEY_CHANGED_TITLE"];

/// Whether a constant holds a short label (a menu entry, button, title, tab or section name)
/// rather than a sentence.
fn is_label_constant(name: &str) -> bool {
    ["LABEL", "BUTTON", "SECTION", "MENU", "TAB_", "TITLE"]
        .iter()
        .any(|part| name.contains(part))
}

/// The constants of one strings source whose text is a label in Title Case.
fn title_case_labels(source: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for line in source.lines() {
        let Some(rest) = line.trim_start().strip_prefix("pub const ") else {
            continue;
        };
        let Some((name, value)) = rest.split_once(": &str = \"") else {
            continue;
        };
        let Some(text) = value.strip_suffix("\";") else {
            continue;
        };
        if LABEL_ALLOWED_SHOUTING.contains(&name) {
            continue;
        }
        if !is_label_constant(name) || text.contains(['.', ':', ',', '{', '(']) {
            continue;
        }
        let words: Vec<&str> = text.split(' ').collect();
        let shouting = words.iter().skip(1).any(|word| {
            word.starts_with(|c: char| c.is_uppercase()) && !LABEL_CAPITALISED_WORDS.contains(word)
        });
        if words.len() >= 2 && shouting {
            found.push((name.to_owned(), text.to_owned()));
        }
    }
    found
}

#[test]
fn labels_are_in_sentence_case() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/strings");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&dir).expect("strings directory") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|ext| ext != "rs") || path.ends_with("tests.rs") {
            continue;
        }
        let source = fs::read_to_string(&path).expect("strings source");
        for (name, text) in title_case_labels(&source) {
            offenders.push(format!("{}: {name} = {text:?}", path.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "labels use sentence case (only the first word and proper nouns or acronyms are \
         capitalised); fix the text or add the word to LABEL_CAPITALISED_WORDS: {offenders:#?}"
    );
}

#[test]
fn the_sentence_case_scan_flags_a_title_case_label_only() {
    let flagged = |line: &str| !title_case_labels(line).is_empty();
    assert!(flagged(r#"pub const BUTTON_RUN_ALL: &str = "Run All";"#));
    assert!(flagged(
        r#"pub const MENU_OPEN_THE_Thing: &str = "Open The Thing";"#
    ));
    assert!(!flagged(r#"pub const BUTTON_RUN_ALL: &str = "Run all";"#));
    assert!(!flagged(
        r#"pub const BUTTON_CLOSE: &str = "Close Transitus";"#
    ));
    assert!(!flagged(r#"pub const NOTE_RUN: &str = "Run All";"#));
}

#[test]
fn a_realvnc_security_reads_by_its_protocol_name() {
    use transitus_rfb::security::{NegotiatedSecurity, Ra2Variant};

    assert_eq!(
        vnc_negotiated(NegotiatedSecurity::Ra2(Ra2Variant::Ra2ne256)),
        "RealVNC RA2ne_256"
    );
    assert_eq!(
        vnc_negotiated(NegotiatedSecurity::Ra2(Ra2Variant::Ra2)),
        "RealVNC RA2"
    );
}

#[test]
fn the_connect_bar_names_the_protocol_prefix_and_explains_a_refused_one() {
    use crate::panels::session_tree::QuickConnectError;

    for text in [
        connect_bar_placeholder_for(None),
        connect_bar_field_tip_for(None),
        connect_bar_placeholder_for(Some("Alt+R")),
        connect_bar_field_tip_for(Some("Alt+R")),
    ] {
        assert!(text.contains('>'), "{text}");
    }
    let unknown = quick_connect_error(QuickConnectError::UnknownProtocol);
    for protocol in [
        "ssh", "telnet", "rdp", "vnc", "sftp", "ftp", "ftps", "local",
    ] {
        assert!(unknown.contains(protocol), "{unknown}");
    }
    assert_eq!(
        quick_connect_error(QuickConnectError::LocalShellsOff),
        LOCAL_SHELLS_OFF
    );
}
