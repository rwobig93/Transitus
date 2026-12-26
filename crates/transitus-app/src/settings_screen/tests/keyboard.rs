//! The keyboard traversal of the screen: Tab reaches the section list first, then
//! every editable control of the selected section in visual order, and each answers its own
//! keys. A control that is not focusable lowers the count and shifts every later position,
//! so this fails for it.

use iced::keyboard::key::Named;

use super::*;
use crate::panels::focus_probe::Probe;

/// The Tab stops after the section list, per section, with every control usable and
/// the Updates section in Notify mode.
const CONTROLS: [(SettingsSection, usize); 11] = [
    // Theme, window mode and title bar lists, the tooltip delay field with its Apply button,
    // the connect bar shortcut list, the graphics backend list, the Use X11 switch and the switch of every kind
    // of dialog window, then the interface and terminal font lists, the four size, line
    // height and spacing fields with their Apply buttons and the two bold switches, then the New custom theme button.
    // Disable all precedes the window switches; Enable all joins it once a switch is off.
    (SettingsSection::Appearance, 22 + ChildKind::ALL.len()),
    // The local API and forwarded script secrets switches, the script folder field with its
    // Browse and Apply buttons, the result window list and the built-in scripts, built-in
    // script runs and pause switches.
    (SettingsSection::Automation, 9),
    // The idle lock list and the screen lock switch.
    (SettingsSection::Vault, 2),
    // No folders are listed until the app hands them over, so no Open buttons.
    (SettingsSection::FileSystem, 0),
    // The Export and Import buttons.
    (SettingsSection::ImportExport, 2),
    // The log level list, the session and app log retention fields each with an Apply button,
    // then the log file name format field with its Apply and format help buttons.
    (SettingsSection::Logging, 8),
    // The proxy mode list (System) and the keepalive miss limit field with its Apply button;
    // a custom proxy adds its own fields.
    (SettingsSection::Network, 3),
    // The session list trigger list, the collapse on open switch, the drawer trigger list, the
    // two editor section switches and
    // the folder state list, then the send
    // line ending list and the send and connect confirmation threshold fields, each with
    // its Apply button, then the close tab on disconnect and clear scrollback on reconnect
    // switches, then the session history
    // size field with its Apply button and the clear on exit switch, then the mark
    // downloads switch, then the zoom reset switch and the minimum, maximum and percent
    // fields with their Apply buttons.
    (SettingsSection::Panels, 24),
    // The Open protocol profiles button, the three host key lists, the PKCS#11 field and its
    // Apply button, then the OSC 52 list.
    (SettingsSection::Protocols, 7),
    // The checks switch, the mode list, the Check now button and the Release notes link.
    (SettingsSection::Updates, 4),
    // The Repository, License, Release notes and Report an issue buttons.
    (SettingsSection::About, 4),
];

/// The search box is the first Tab stop of the view and belongs to no section.
const SEARCH_STOPS: usize = 1;

/// In Automatic mode the install window's two lists and seven weekday boxes join them.
const AUTO_EXTRA: usize = 2 + 7;

fn count(section: SettingsSection) -> usize {
    CONTROLS
        .iter()
        .find(|(s, _)| *s == section)
        .expect("a counted section")
        .1
}

/// A model whose lists start on their first option, so Down always has a target, and
/// whose update service is idle, so Check now is usable.
fn first_options() -> (SettingsModel, tempfile::TempDir) {
    let (mut model, dir) = model_with(LockedFields::default());
    model.effective.theme = ThemeChoice::ALL[0];
    model.effective.window_mode = WindowMode::Central;
    model.effective.osc52_policy = Osc52Policy::Allow;
    model.set_updates(idle_info());
    (model, dir)
}

fn automatic(mut model: SettingsModel) -> SettingsModel {
    model.effective.update_mode = UpdateMode::Auto {
        install_window: DEFAULT_INSTALL_WINDOW,
    };
    model
}

/// The Tab stops of the section list.
fn list_stops(model: &SettingsModel) -> usize {
    model.sections().len()
}

/// Selects `section`, checks the Tab stops are the list plus `controls`, and returns
/// what tapping `key` on each control of the section sends (the list is skipped).
fn tap_section(
    model: &mut SettingsModel,
    section: SettingsSection,
    key: Named,
    controls: usize,
) -> Vec<Vec<Message>> {
    model.selected = section;
    let list = list_stops(model);
    let sent = tap_controls(model, key);
    assert_eq!(
        sent.len(),
        list + controls,
        "{section:?}: the list and every control take focus"
    );
    sent.into_iter().skip(list).collect()
}

/// What tapping `key` on every Tab stop of the view sends, leaving out the info icons.
fn tap_controls(model: &SettingsModel, key: Named) -> Vec<Vec<Message>> {
    let themes = ThemeCatalog::builtin();
    let info = info_flags(model);
    Probe::new(model.view(&themes))
        .activate_each(key)
        .into_iter()
        .zip(info)
        .skip(SEARCH_STOPS)
        .filter_map(|(sent, is_info)| (!is_info).then_some(sent))
        .collect()
}

/// Per Tab stop of the view, whether it is an info icon: Space on one sends
/// `DescriptionPressed`.
fn info_flags(model: &SettingsModel) -> Vec<bool> {
    let themes = ThemeCatalog::builtin();
    Probe::new(model.view(&themes))
        .activate_each(Named::Space)
        .iter()
        .map(|sent| matches!(sent[..], [Message::DescriptionPressed]))
        .collect()
}

/// The controls of `section` that take focus, not counting info icons.
fn stops(model: &mut SettingsModel, section: SettingsSection) -> usize {
    model.selected = section;
    let list = list_stops(model);
    tap_controls(model, Named::Space).len() - list
}

#[test]
fn each_section_has_its_own_tab_stops_after_the_list() {
    let (mut model, _dir) = first_options();

    let counted: Vec<_> = CONTROLS.iter().map(|(section, _)| *section).collect();
    assert_eq!(counted, model.sections(), "every section is counted");
    for (section, controls) in CONTROLS {
        assert_eq!(stops(&mut model, section), controls, "{section:?}");
    }
}

#[test]
fn tab_reaches_every_proxy_control_in_the_system_and_the_custom_states() {
    let (mut model, _dir) = first_options();
    let network = SettingsSection::Network;

    // System: the mode list alone, and Down chooses Custom.
    let sent = tap_section(&mut model, network, Named::ArrowDown, count(network));
    assert!(
        matches!(
            sent[0][..],
            [Message::ProxyModeSelected(ProxyModeChoice::Custom)]
        ),
        "{:?}",
        sent[0]
    );

    // Custom HTTP: mode, type, host, port, user name, credential, Apply, then the keepalive
    // miss limit field and its Apply.
    model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
    assert_eq!(stops(&mut model, network), 9);
    let sent = tap_section(&mut model, network, Named::Space, 9);
    assert!(
        matches!(sent[6][..], [Message::ProxyApplied]),
        "the proxy Apply follows the credential: {:?}",
        sent[6]
    );
    assert!(
        matches!(sent[8][..], [Message::KeepaliveMissLimitSubmitted]),
        "the keepalive Apply is the last stop: {:?}",
        sent[8]
    );

    // Custom SOCKS 5 adds the version list; SOCKS 4a drops the credential list again.
    model.update(Message::ProxyKindSelected(ProxyKind::Socks));
    assert_eq!(stops(&mut model, network), 10);
    model.update(Message::ProxyVersionSelected(SocksVersion::V4a));
    assert_eq!(stops(&mut model, network), 9);
}

#[test]
fn a_locked_proxy_has_no_tab_stop_in_the_network_card() {
    let (mut model, _dir) = model_with(LockedFields {
        proxy: true,
        ..LockedFields::default()
    });

    // Only the keepalive miss limit field and its Apply remain; no policy locks them.
    assert_eq!(stops(&mut model, SettingsSection::Network), 2);
}

#[test]
fn the_export_and_import_buttons_ask_for_the_window_in_their_mode() {
    let (mut model, _dir) = first_options();
    let sent = tap_section(&mut model, SettingsSection::ImportExport, Named::Space, 2);
    assert!(
        matches!(&sent[..], [export, import] if matches!(
            (&export[..], &import[..]),
            (
                [Message::OpenImportExport(Direction::Export)],
                [Message::OpenImportExport(Direction::Import)]
            )
        )),
        "{sent:?}"
    );
    for message in sent.into_iter().flatten() {
        model.update(message);
    }
    assert_eq!(
        model.take_requests(),
        [
            SettingsRequest::OpenImportExport(Direction::Export),
            SettingsRequest::OpenImportExport(Direction::Import)
        ]
    );
}

#[test]
fn tab_reaches_the_section_list_first_and_each_entry_selects_or_steps() {
    let (model, _dir) = first_options();
    let sections = model.sections();
    let total = sections.len() + count(SettingsSection::Appearance);

    let chosen = tap_controls(&model, Named::Space);
    assert_eq!(chosen.len(), total);
    for (section, sent) in sections.iter().zip(&chosen) {
        assert!(
            matches!(&sent[..], [Message::SectionSelected(s)] if s == section),
            "{section:?}: {sent:?}"
        );
    }
    let stepped = tap_controls(&model, Named::ArrowDown);
    let up = tap_controls(&model, Named::ArrowUp);
    for (at, (down, up)) in stepped.iter().zip(&up).take(sections.len()).enumerate() {
        assert!(
            matches!(&down[..], [Message::SectionStepped(ArrowKey::Down)]),
            "entry {at}: {down:?}"
        );
        assert!(
            matches!(&up[..], [Message::SectionStepped(ArrowKey::Up)]),
            "entry {at}: {up:?}"
        );
    }
    assert!(
        matches!(stepped[sections.len()][..], [Message::ThemeSelected(_)]),
        "the first control of the section follows the list: {:?}",
        stepped[sections.len()]
    );
}

#[test]
fn the_about_buttons_are_tab_stops_in_order_and_each_opens_its_page() {
    let (mut model, _dir) = first_options();

    let sent = tap_section(
        &mut model,
        SettingsSection::About,
        Named::Space,
        count(SettingsSection::About),
    );

    let pages: Vec<_> = sent
        .iter()
        .map(|messages| match &messages[..] {
            [Message::OpenLink(page)] => *page,
            other => panic!("not a link: {other:?}"),
        })
        .collect();
    assert_eq!(
        pages,
        [
            ProjectLink::Repository,
            ProjectLink::License,
            ProjectLink::Releases,
            ProjectLink::Issues
        ]
    );
}

#[test]
fn the_policy_problems_entry_is_a_tab_stop_only_while_there_are_problems() {
    let (mut model, _dir) = first_options();
    let before = list_stops(&model);

    model.policy_issues.push(issue());

    assert_eq!(list_stops(&model), before + 1);
    let sent = tap_section(&mut model, SettingsSection::PolicyIssues, Named::Space, 0);
    assert!(sent.is_empty(), "the card has no control");
}

#[test]
fn tab_reaches_every_control_of_a_section_in_order_and_each_list_steps_with_down() {
    let (mut model, _dir) = first_options();
    let down = |model: &mut SettingsModel, section| {
        tap_section(model, section, Named::ArrowDown, count(section))
    };

    let appearance = down(&mut model, SettingsSection::Appearance);
    assert!(
        matches!(appearance[0][..], [Message::ThemeSelected(_)]),
        "{:?}",
        appearance[0]
    );
    assert!(
        matches!(
            appearance[1][..],
            [Message::WindowModeSelected(WindowMode::SessionList)]
        ),
        "{:?}",
        appearance[1]
    );
    assert!(
        matches!(
            appearance[2][..],
            [Message::TitleBarSelected(TitleBarStyle::Native)]
        ),
        "{:?}",
        appearance[2]
    );
    assert!(
        appearance[3].is_empty() && appearance[4].is_empty(),
        "Down does nothing on the tooltip delay field and Apply: {:?}",
        &appearance[3..5]
    );
    assert!(
        matches!(
            appearance[5][..],
            [Message::ConnectBarChordSelected(ConnectBarChord::CtrlShift)]
        ),
        "{:?}",
        appearance[5]
    );

    let protocols = down(&mut model, SettingsSection::Protocols);
    // The Open protocol profiles button, the PKCS#11 field and its button do nothing on
    // Down.
    for at in [0, 4, 5] {
        assert!(
            protocols[at].is_empty(),
            "Protocols {at}: {:?}",
            protocols[at]
        );
    }
    assert!(
        matches!(
            protocols[6][..],
            [Message::Osc52Selected(Osc52Policy::Prompt)]
        ),
        "{:?}",
        protocols[6]
    );

    // Automation: the two switches, the script folder field with Browse and Apply do
    // nothing on Down; the result window list steps to its next choice.
    let automation = down(&mut model, SettingsSection::Automation);
    for (at, sent) in automation[..5].iter().enumerate() {
        assert!(sent.is_empty(), "Automation {at}: {sent:?}");
    }
    assert!(
        matches!(
            automation[5][..],
            [Message::ResultWindowSelected(ResultWindowSetting::Always)]
        ),
        "{:?}",
        automation[5]
    );
    for (at, sent) in automation[6..].iter().enumerate() {
        assert!(
            sent.is_empty(),
            "Down does nothing on the built-in scripts switches {at}: {sent:?}"
        );
    }

    let updates = down(&mut model, SettingsSection::Updates);
    assert!(
        updates[0].is_empty(),
        "Down does nothing on the checks switch: {:?}",
        updates[0]
    );
    assert!(
        matches!(
            updates[1][..],
            [Message::UpdateModeSelected(UpdateModeKind::Automatic)]
        ),
        "{:?}",
        updates[1]
    );
    assert!(
        updates[2].is_empty(),
        "Down does nothing on Check now: {:?}",
        updates[2]
    );

    let vault = down(&mut model, SettingsSection::Vault);
    assert!(
        matches!(
            vault[0][..],
            [Message::VaultIdleLockSelected(IdleLockChoice(Some(2_880)))]
        ),
        "{:?}",
        vault[0]
    );
    assert!(
        vault[1].is_empty(),
        "Down does nothing on the screen lock switch: {:?}",
        vault[1]
    );

    let panels = down(&mut model, SettingsSection::Panels);
    assert!(
        matches!(
            panels[0][..],
            [Message::SessionListOpenOnSelected(OpenOn::Click)]
        ),
        "Down moves the session list from Hover to Click: {:?}",
        panels[0]
    );
    assert!(
        matches!(
            panels[3][..],
            [Message::FolderModeSelected(FolderMode::Expanded)]
        ),
        "Down moves the folder state from Remember to Expanded: {:?}",
        panels[3]
    );
    assert!(
        panels[2].is_empty(),
        "Down does nothing on the last list: {:?}",
        panels[2]
    );
    assert!(
        matches!(
            panels[6][..],
            [Message::SendLineEndingSelected(LineEnding::Lf)]
        ),
        "{:?}",
        panels[6]
    );
    for at in [7, 8] {
        assert!(
            panels[at].is_empty(),
            "Down does nothing on send control {at}: {:?}",
            panels[at]
        );
    }

    let keys = down(&mut model, SettingsSection::Protocols);
    for (at, expected) in ["Tofu", "StrictKex", "Legacy"].into_iter().enumerate() {
        let ok = match (&keys[at + 1][..], at) {
            ([Message::HostKeyTofuSelected(c)], 0)
            | ([Message::HostKeyStrictKexSelected(c)], 1)
            | ([Message::HostKeyLegacySelected(c)], 2) => c.0 == Some(true),
            _ => false,
        };
        assert!(
            ok,
            "Down picks Yes on the {expected} list: {:?}",
            keys[at + 1]
        );
    }
}

#[test]
fn space_applies_the_fields_flips_the_switches_and_checks_now() {
    let (mut model, _dir) = first_options();
    let space = |model: &mut SettingsModel, section| {
        tap_section(model, section, Named::Space, count(section))
    };

    let protocols = space(&mut model, SettingsSection::Protocols);
    assert!(
        matches!(protocols[0][..], [Message::OpenProtocolProfiles]),
        "{:?}",
        protocols[0]
    );
    assert!(
        matches!(protocols[5][..], [Message::Pkcs11Submitted]),
        "{:?}",
        protocols[5]
    );
    let automation = space(&mut model, SettingsSection::Automation);
    assert!(
        matches!(automation[0][..], [Message::LocalApiToggled(false)]),
        "{:?}",
        automation[0]
    );
    assert!(
        matches!(
            automation[1][..],
            [Message::LocalApiScriptIdentitiesToggled(true)]
        ),
        "{:?}",
        automation[1]
    );
    assert!(
        matches!(
            automation[7][..],
            [Message::BuiltinScriptRunsToggled(false)]
        ),
        "{:?}",
        automation[7]
    );
    assert!(
        matches!(
            automation[8][..],
            [Message::PauseScriptTriggersToggled(true)]
        ),
        "{:?}",
        automation[8]
    );
    let updates = space(&mut model, SettingsSection::Updates);
    assert!(
        matches!(updates[0][..], [Message::UpdateChecksToggled(false)]),
        "{:?}",
        updates[0]
    );
    assert!(
        matches!(updates[2][..], [Message::CheckForUpdates]),
        "{:?}",
        updates[2]
    );
    assert!(
        matches!(updates[3][..], [Message::OpenLink(ProjectLink::Releases)]),
        "{:?}",
        updates[3]
    );
    let panels = space(&mut model, SettingsSection::Panels);
    assert!(
        matches!(panels[8][..], [Message::SendThresholdSubmitted]),
        "{:?}",
        panels[8]
    );
    let appearance = space(&mut model, SettingsSection::Appearance);
    let new_theme = appearance.last().expect("the New custom theme button");
    assert!(
        matches!(new_theme[..], [Message::NewCustomTheme]),
        "{new_theme:?}"
    );
}

#[test]
fn tab_reaches_the_install_window_lists_in_automatic_mode() {
    let (model, _dir) = first_options();
    let mut model = automatic(model);
    let updates = SettingsSection::Updates;
    let controls = count(updates) + AUTO_EXTRA;

    let down = tap_section(&mut model, updates, Named::ArrowDown, controls);

    assert!(
        matches!(&down[2][..], [Message::UpdateWindowStartSelected(c)] if c.to_string() == "02:30"),
        "{:?}",
        down[2]
    );
    assert!(
        matches!(&down[3][..], [Message::UpdateWindowEndSelected(c)] if c.to_string() == "04:30"),
        "{:?}",
        down[3]
    );
    for (at, sent) in down.iter().enumerate().take(11).skip(4) {
        assert!(
            sent.is_empty(),
            "Down does nothing on a weekday box {at}: {sent:?}"
        );
    }
    assert!(down[11].is_empty(), "Check now: {:?}", down[11]);
}

#[test]
fn space_toggles_each_weekday_box_in_monday_to_sunday_order() {
    let (model, _dir) = first_options();
    let mut model = automatic(model);
    let updates = SettingsSection::Updates;
    let controls = count(updates) + AUTO_EXTRA;

    let space = tap_section(&mut model, updates, Named::Space, controls);

    for (at, day) in Weekday::ALL.into_iter().enumerate() {
        assert!(
            matches!(&space[4 + at][..], [Message::UpdateWindowDayToggled(d)] if *d == day),
            "box {at}: {:?}",
            space[4 + at]
        );
    }
    assert!(
        matches!(space[11][..], [Message::CheckForUpdates]),
        "{:?}",
        space[11]
    );
}

#[test]
fn a_policy_locked_install_window_leaves_no_weekday_tab_stop() {
    let (mut model, _dir) = model_with(LockedFields {
        update_mode: true,
        ..LockedFields::default()
    });
    model.set_updates(idle_info());
    let mut model = automatic(model);

    assert_eq!(
        stops(&mut model, SettingsSection::Updates),
        count(SettingsSection::Updates) - 1,
        "no mode list, window or days"
    );
}

#[test]
fn a_policy_locked_control_is_not_a_tab_stop() {
    let (mut model, _dir) = model_with(LockedFields {
        theme: true,
        local_api_enabled: true,
        background_checks: true,
        update_mode: true,
        ..LockedFields::default()
    });
    model.set_updates(idle_info());

    for (section, locked) in [
        (SettingsSection::Appearance, 1),
        (SettingsSection::Automation, 1),
        (SettingsSection::Updates, 2),
    ] {
        assert_eq!(
            stops(&mut model, section),
            count(section) - locked,
            "{section:?}"
        );
    }
}

#[test]
fn a_row_switched_off_or_a_busy_check_is_not_a_tab_stop() {
    let updates = SettingsSection::Updates;
    let (mut model, _dir) = first_options();
    model.effective.background_checks = false;
    assert_eq!(
        stops(&mut model, updates),
        count(updates) - 1,
        "the mode list is off"
    );

    let (mut model, _dir) = first_options();
    model.set_updates(UpdateInfo::new(
        "1.0.0".to_owned(),
        None,
        None,
        &UpdateStatus::Checking,
    ));
    assert_eq!(
        stops(&mut model, updates),
        count(updates) - 1,
        "Check now is off"
    );

    // No service at all: the same.
    model.set_updates(UpdateInfo::unavailable());
    assert_eq!(stops(&mut model, updates), count(updates) - 1);
}

#[test]
fn a_policy_turning_updates_off_leaves_no_update_control() {
    let (mut model, _dir) = first_options();
    model.effective.updates_enabled = false;
    model.effective.background_checks = false;

    assert_eq!(
        stops(&mut model, SettingsSection::Updates),
        1,
        "only the Release notes link remains"
    );
}

#[test]
fn a_policy_locked_host_key_list_is_not_a_tab_stop() {
    let (mut model, _dir) = first_options();
    model.locked.ssh_host_key_strict_kex = true;
    model.locked.ssh_host_key_legacy = true;
    let protocols = SettingsSection::Protocols;

    assert_eq!(stops(&mut model, protocols), count(protocols) - 2);
}

#[test]
fn enable_all_is_a_tab_stop_once_a_window_switch_is_off() {
    let (mut model, _dir) = first_options();
    model.update(Message::WindowMemoryToggled(ChildKind::Profiles, false));

    // Enable all, and the Reset the changed row now offers.
    assert_eq!(
        stops(&mut model, SettingsSection::Appearance),
        count(SettingsSection::Appearance) + 2
    );
}

#[test]
fn each_allowed_script_adds_one_revoke_tab_stop_in_list_order() {
    let (mut model, _dir) = first_options();
    let automation = SettingsSection::Automation;
    let base = stops(&mut model, automation);

    model.set_allowed_scripts(Ok(allowed(&["a.lua", "builtin:b.lua", "c.lua"])));
    assert_eq!(stops(&mut model, automation), base + 3);

    let sent = tap_section(&mut model, automation, Named::Space, base + 3);
    let revoked: Vec<_> = sent[base..]
        .iter()
        .map(|messages| match &messages[..] {
            [Message::RevokeAllowedScript(identity)] => identity.as_str().to_owned(),
            other => panic!("not a revoke: {other:?}"),
        })
        .collect();
    assert_eq!(revoked, ["a.lua", "builtin:b.lua", "c.lua"]);
}
