use super::*;
use crate::settings_screen::row_view::WindowGrid;

#[test]
fn the_panels_section_has_a_panels_card_and_a_send_to_sessions_card() {
    let (model, _dir) = saving_model();
    let titles: Vec<&str> = SettingsSection::ALL.iter().map(|s| s.title()).collect();

    assert!(model.sections().contains(&SettingsSection::Panels));
    assert!(!titles.contains(&"Panels and sending"));
    assert!(!titles.contains(&"Panel opening"));
    assert_eq!(
        titles
            .iter()
            .filter(|t| **t == strings::SECTION_PANELS)
            .count(),
        1
    );
    let first = model.card(SettingsSection::Panels).expect("card");
    assert_eq!(first.title(), strings::SECTION_PANELS);
    assert_eq!(strings::SECTION_PANELS, "Panels & tabs");
    assert_eq!(strings::KEYMAP_GROUP_PANELS, "Panels");
    let themes = ThemeCatalog::builtin();
    let more = model.more_cards(SettingsSection::Panels, &themes);
    assert_eq!(
        more.iter().map(SectionCard::title).collect::<Vec<_>>(),
        [
            strings::SECTION_SEND_TO_SESSIONS,
            strings::SECTION_TABS,
            strings::SECTION_SESSION_HISTORY,
            strings::SECTION_DOWNLOADS,
            strings::SECTION_MOUSE_AND_SCROLLING
        ]
    );
    assert_eq!(strings::SECTION_SEND_TO_SESSIONS, "Send to sessions");
    assert_eq!(
        RowId::PANELS,
        [
            RowId::SessionListOpenOn,
            RowId::CollapseSessionListOnOpen,
            RowId::DrawerOpenOn,
            RowId::FolderState,
            RowId::EditorCollapseSections,
            RowId::EditorExpandOnSearch
        ]
    );
    assert_eq!(
        RowId::SEND,
        [
            RowId::SendLineEnding,
            RowId::SendConfirmThreshold,
            RowId::ConnectConfirm
        ]
    );
    let listed: Vec<RowId> = model.rows().iter().map(|row| row.id).collect();
    for row in RowId::PANELS.iter().chain(&RowId::SEND) {
        assert!(listed.contains(row), "{row:?}");
    }
    assert!(!RowId::SEND.iter().any(|row| RowId::PANELS.contains(row)));
    assert_eq!(
        RowId::TABS,
        [
            RowId::CloseTabOnDisconnect,
            RowId::ConfirmCloseLiveSessions,
            RowId::ClearScrollbackOnReconnect
        ]
    );
    assert!(listed.contains(&RowId::CloseTabOnDisconnect));
    assert!(listed.contains(&RowId::ClearScrollbackOnReconnect));
    assert_eq!(
        RowId::HISTORY,
        [RowId::HistoryMax, RowId::HistoryClearOnExit]
    );
    for row in RowId::HISTORY {
        assert!(listed.contains(&row), "{row:?}");
    }
}

#[test]
fn the_collapse_row_is_on_by_default_and_persists_off_and_on() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::CollapseSessionListOnOpen);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "On");
    assert!(row.description.is_some());

    model.update(Message::CollapseSessionListOnOpenToggled(false));
    assert!(!model.effective().collapse_session_list_on_open);
    let reloaded = SettingsModel::load(dir.path());
    assert!(
        !reloaded.effective().collapse_session_list_on_open,
        "reached the disk"
    );
    assert_eq!(
        find(&reloaded, RowId::CollapseSessionListOnOpen).value,
        "Off"
    );

    model.update(Message::CollapseSessionListOnOpenToggled(true));
    assert!(
        SettingsModel::load(dir.path())
            .effective()
            .collapse_session_list_on_open
    );
}

#[test]
fn a_policy_locks_the_collapse_row_and_its_value_wins() {
    let (mut model, _dir) = saving_model();
    model.effective.collapse_session_list_on_open = false;
    model.locked = LockedFields {
        collapse_session_list_on_open: true,
        ..LockedFields::default()
    };
    let row = find(&model, RowId::CollapseSessionListOnOpen);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.value, "Off");
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

    model.update(Message::CollapseSessionListOnOpenToggled(true));
    assert!(
        !model.effective().collapse_session_list_on_open,
        "a locked row does not take the edit"
    );
}

#[test]
fn the_editor_section_rows_are_on_by_default_persist_and_honour_a_policy_lock() {
    let (mut model, dir) = saving_model();
    for id in [RowId::EditorCollapseSections, RowId::EditorExpandOnSearch] {
        let row = find(&model, id);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "On");
        assert!(row.description.is_some());
    }

    model.update(Message::EditorCollapseSectionsToggled(false));
    model.update(Message::EditorExpandOnSearchToggled(false));
    let reloaded = SettingsModel::load(dir.path());
    assert!(!reloaded.effective().editor_collapse_sections);
    assert!(!reloaded.effective().editor_expand_on_search);
    assert_eq!(find(&reloaded, RowId::EditorExpandOnSearch).value, "Off");

    model.locked = LockedFields {
        editor_collapse_sections: true,
        editor_expand_on_search: true,
        ..LockedFields::default()
    };
    let row = find(&model, RowId::EditorCollapseSections);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
    model.update(Message::EditorCollapseSectionsToggled(true));
    assert!(
        !model.effective().editor_collapse_sections,
        "a locked row does not take the edit"
    );
}

#[test]
fn the_close_tab_row_is_off_by_default_and_persists_on_and_off() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::CloseTabOnDisconnect);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Off");
    assert!(row.description.is_some());

    model.update(Message::CloseTabOnDisconnectToggled(true));
    assert!(model.effective().close_tab_on_disconnect);
    let reloaded = SettingsModel::load(dir.path());
    assert!(
        reloaded.effective().close_tab_on_disconnect,
        "reached the disk"
    );
    assert_eq!(find(&reloaded, RowId::CloseTabOnDisconnect).value, "On");

    model.update(Message::CloseTabOnDisconnectToggled(false));
    assert!(
        !SettingsModel::load(dir.path())
            .effective()
            .close_tab_on_disconnect
    );
}

#[test]
fn the_clear_scrollback_row_is_off_by_default_persists_and_honours_a_policy_lock() {
    let (mut model, dir) = saving_model();
    assert_eq!(strings::SECTION_TABS, "Session tab");
    let row = find(&model, RowId::ClearScrollbackOnReconnect);
    assert_eq!(row.label, "Clear session scrollback on reconnect");
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Off");
    assert!(row.description.is_some());

    model.update(Message::ClearScrollbackOnReconnectToggled(true));
    let reloaded = SettingsModel::load(dir.path());
    assert!(reloaded.effective().clear_scrollback_on_reconnect);
    assert_eq!(
        find(&reloaded, RowId::ClearScrollbackOnReconnect).value,
        "On"
    );

    model.locked = LockedFields {
        clear_scrollback_on_reconnect: true,
        ..LockedFields::default()
    };
    let row = find(&model, RowId::ClearScrollbackOnReconnect);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
    model.update(Message::ClearScrollbackOnReconnectToggled(false));
    assert!(
        model.effective().clear_scrollback_on_reconnect,
        "a locked row does not take the edit"
    );
}

#[test]
fn a_policy_locks_the_close_tab_row_and_its_value_wins() {
    let (mut model, _dir) = saving_model();
    model.update(Message::CloseTabOnDisconnectToggled(true));
    model.effective.close_tab_on_disconnect = false;
    model.locked = LockedFields {
        close_tab_on_disconnect: true,
        ..LockedFields::default()
    };
    let row = find(&model, RowId::CloseTabOnDisconnect);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.value, "Off");
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

    model.update(Message::CloseTabOnDisconnectToggled(true));
    assert!(
        !model.effective().close_tab_on_disconnect,
        "a locked row does not take the edit"
    );
}

#[test]
fn only_the_panels_appearance_automation_and_protocols_pages_have_more_than_one_card() {
    let (model, _dir) = saving_model();

    for section in SettingsSection::ALL.iter().copied() {
        assert_eq!(
            !model
                .more_cards(section, &ThemeCatalog::builtin())
                .is_empty(),
            matches!(
                section,
                SettingsSection::Panels
                    | SettingsSection::Appearance
                    | SettingsSection::Automation
                    | SettingsSection::Protocols
            ),
            "{section:?}"
        );
    }
}

#[test]
fn a_window_switch_saves_its_kind_and_the_row_is_never_locked() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::WindowMemory);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "All remembered");
    assert!(row.description.is_some());
    let stored = |dir: &tempfile::TempDir| {
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).unwrap_or_default()
    };
    assert!(!stored(&dir).contains("windows_not_remembered"));

    model.update(Message::WindowMemoryToggled(ChildKind::Profiles, false));
    model.update(Message::WindowMemoryToggled(ChildKind::ScriptRun, false));

    assert!(
        stored(&dir).contains("windows_not_remembered"),
        "{}",
        stored(&dir)
    );
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(
        reloaded.effective().windows_not_remembered,
        ["profiles".to_owned(), "script-run".to_owned()].into()
    );
    assert_eq!(
        find(&reloaded, RowId::WindowMemory).value,
        "2 not remembered"
    );

    model.update(Message::WindowMemoryToggled(ChildKind::Profiles, true));
    model.update(Message::WindowMemoryToggled(ChildKind::ScriptRun, true));
    assert!(
        !stored(&dir).contains("windows_not_remembered"),
        "{}",
        stored(&dir)
    );

    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::WindowMemory).state,
        RowState::Editable
    );
}

#[test]
fn enable_all_and_disable_all_set_every_window_switch_and_persist() {
    let (mut model, dir) = saving_model();
    let stored = || {
        SettingsModel::load(dir.path())
            .effective()
            .windows_not_remembered
            .clone()
    };

    model.update(Message::WindowMemoryAll(false));
    let every: std::collections::BTreeSet<String> = ChildKind::ALL
        .iter()
        .map(|kind| kind.key().name().to_owned())
        .collect();
    assert_eq!(stored(), every);
    assert_eq!(model.unremembered_windows(), ChildKind::ALL.len());
    assert!(!model.window_memory_all_changes(false));
    assert!(model.window_memory_all_changes(true));

    model.update(Message::WindowMemoryAll(true));
    assert!(stored().is_empty());
    assert!(model.window_memory_all_changes(false));
    assert!(!model.window_memory_all_changes(true));
}

#[test]
fn the_window_switches_are_listed_by_label() {
    let (mut model, _dir) = saving_model();
    model.selected = SettingsSection::Appearance;
    let shown = view_texts(model.view(&ThemeCatalog::builtin()));
    let card = shown
        .iter()
        .position(|t| t == strings::SECTION_WINDOWS)
        .expect("the Windows card");
    let kinds = ChildKind::sorted_by_label();
    let labels: Vec<&str> = kinds.iter().map(|kind| kind.label()).collect();
    let rendered: Vec<&str> = shown[card..]
        .iter()
        .map(String::as_str)
        .filter(|t| labels.contains(t))
        .collect();
    assert_eq!(rendered.len(), labels.len(), "{rendered:?}");

    // The rows are rendered one after another, so the text order is the row-major reading of a
    // grid whose columns each run A to Z.
    let fills: Vec<usize> = (1..=WindowGrid::MAX_COLUMNS)
        .filter(|&columns| {
            let lines = WindowGrid::with_columns(columns, kinds.len()).lines(&labels);
            lines.concat() == rendered
        })
        .collect();
    assert_eq!(fills.len(), 1, "{rendered:?}");
    assert!(
        shown
            .iter()
            .any(|t| t == strings::BUTTON_WINDOWS_ENABLE_ALL)
    );
    assert!(
        shown
            .iter()
            .any(|t| t == strings::BUTTON_WINDOWS_DISABLE_ALL)
    );
}

#[test]
fn the_appearance_page_renders_a_windows_card_with_one_switch_per_kind() {
    let (mut model, _dir) = saving_model();
    model.selected = SettingsSection::Appearance;
    let themes = ThemeCatalog::builtin();
    let more = model.more_cards(SettingsSection::Appearance, &themes);
    assert_eq!(
        more.iter().map(SectionCard::title).collect::<Vec<_>>(),
        [
            strings::SECTION_WINDOWS,
            strings::SECTION_TYPOGRAPHY,
            strings::SECTION_CUSTOM_THEMES
        ]
    );
    assert_eq!(strings::SECTION_WINDOWS, "Windows");

    let shown = view_texts(model.view(&ThemeCatalog::builtin()));

    let appearance = shown
        .iter()
        .rposition(|t| t == strings::SECTION_APPEARANCE)
        .expect("the Appearance card");
    let windows = shown
        .iter()
        .position(|t| t == strings::SECTION_WINDOWS)
        .expect("the Windows card");
    assert!(appearance < windows, "below the Appearance card");
    for kind in ChildKind::ALL {
        assert!(shown.iter().any(|t| t == kind.label()), "{kind:?}");
    }
}

#[test]
fn the_panels_page_renders_both_card_titles_in_order() {
    let (mut model, _dir) = saving_model();
    model.selected = SettingsSection::Panels;

    let shown = view_texts(model.view(&ThemeCatalog::builtin()));

    // The section list entry comes first, then the card title.
    let panels: Vec<usize> = (0..shown.len())
        .filter(|at| shown[*at] == strings::SECTION_PANELS)
        .collect();
    let send = shown
        .iter()
        .position(|t| t == strings::SECTION_SEND_TO_SESSIONS);
    assert_eq!(panels.len(), 2, "{shown:?}");
    assert!(send.is_some_and(|send| panels[1] < send), "{shown:?}");
}

#[test]
fn the_session_log_retention_row_parses_days_shows_empty_as_off_and_refuses_the_rest() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::SessionLogRetention);
    assert_eq!(row.value, "Off");
    assert_eq!(row.state, RowState::Editable);
    assert!(row.description.is_some());

    model.update(Message::SessionLogRetentionEdited(" 30 ".to_owned()));
    model.update(Message::SessionLogRetentionSubmitted);
    assert_eq!(find(&model, RowId::SessionLogRetention).value, "30 days");
    assert_eq!(model.effective().session_log_retention_days, Some(30));
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .session_log_retention_days,
        Some(30),
        "the value is saved"
    );

    for bad in ["many", "-1", "2.5", "3651", "70000", "1 day"] {
        model.update(Message::SessionLogRetentionEdited(bad.to_owned()));
        model.update(Message::SessionLogRetentionSubmitted);
        let row = find(&model, RowId::SessionLogRetention);
        assert_eq!(row.value, "30 days", "{bad:?} changes nothing");
        assert_eq!(
            row.status,
            Some(strings::NOTE_SESSION_LOG_RETENTION_INVALID),
            "{bad:?}"
        );
    }
    model.update(Message::SessionLogRetentionEdited("1".to_owned()));
    assert_eq!(
        find(&model, RowId::SessionLogRetention).status,
        None,
        "typing again clears the message"
    );
    model.update(Message::SessionLogRetentionSubmitted);
    assert_eq!(find(&model, RowId::SessionLogRetention).value, "1 day");

    for off in ["", "  ", "0"] {
        model.update(Message::SessionLogRetentionEdited("30".to_owned()));
        model.update(Message::SessionLogRetentionSubmitted);
        model.update(Message::SessionLogRetentionEdited(off.to_owned()));
        model.update(Message::SessionLogRetentionSubmitted);
        assert_eq!(
            model.effective().session_log_retention_days,
            None,
            "{off:?}"
        );
        assert_eq!(find(&model, RowId::SessionLogRetention).value, "Off");
    }
}

#[test]
fn the_log_name_row_saves_a_valid_format_refuses_the_rest_and_empty_is_the_default() {
    let (mut model, dir) = saving_model();
    let default = strings::session_log_name_label(None);
    let row = find(&model, RowId::SessionLogNameFormat);
    assert_eq!(row.value, default);
    assert_eq!(row.state, RowState::Editable);
    assert!(row.description.is_some());

    model.update(Message::SessionLogNameFormatEdited(
        " {date}_{host}_{user}_{port}.log ".to_owned(),
    ));
    model.update(Message::SessionLogNameFormatSubmitted);
    let saved = "{date}_{host}_{user}_{port}.log";
    assert_eq!(find(&model, RowId::SessionLogNameFormat).value, saved);
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .session_log_name_format
            .as_deref(),
        Some(saved),
        "the value is saved"
    );

    for bad in ["{nope}.log", "logs/{session}.log", "..", "a:{session}"] {
        model.update(Message::SessionLogNameFormatEdited(bad.to_owned()));
        model.update(Message::SessionLogNameFormatSubmitted);
        let row = find(&model, RowId::SessionLogNameFormat);
        assert_eq!(row.value, saved, "{bad:?} changes nothing");
        assert_eq!(
            row.status,
            Some(strings::NOTE_SESSION_LOG_NAME_INVALID),
            "{bad:?}"
        );
        assert!(model.name_format_error.is_some(), "{bad:?}");
    }
    assert!(
        model
            .name_format_error
            .as_deref()
            .is_some_and(|error| error.contains(':')),
        "the reason is kept for the field"
    );
    model.update(Message::SessionLogNameFormatEdited("{session}".to_owned()));
    assert_eq!(find(&model, RowId::SessionLogNameFormat).status, None);

    model.update(Message::SessionLogNameFormatEdited("  ".to_owned()));
    model.update(Message::SessionLogNameFormatSubmitted);
    assert_eq!(model.effective().session_log_name_format, None);
    assert_eq!(find(&model, RowId::SessionLogNameFormat).value, default);

    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        session_logging_default: true,
        local_api_enabled: true,
        log_level: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::SessionLogNameFormat).state,
        RowState::Editable,
        "no policy governs it"
    );
}

#[test]
fn the_log_name_help_button_asks_the_app_for_the_window() {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let (mut model, _dir) = saving_model();
    model.selected = SettingsSection::Logging;
    let catalog = ThemeCatalog::builtin();
    let opened = {
        let mut probe = Probe::new(model.view(&catalog));
        assert!(
            probe
                .texts()
                .iter()
                .any(|text| text == strings::BUTTON_OPTIONS),
            "the row has an Options text button"
        );
        probe
            .activate_each(Named::Space)
            .into_iter()
            .flatten()
            .find(|message| matches!(message, Message::OpenLogFormatHelp))
            .expect("one button opens the format help")
    };

    model.update(opened);
    assert_eq!(model.take_requests(), [SettingsRequest::OpenLogFormatHelp]);
}

#[test]
fn a_threshold_outside_0_to_1000_is_refused_with_a_message_until_it_is_fixed() {
    let (mut model, _dir) = saving_model();
    model.sync_panels(sent_by(LineEnding::Cr, 5));

    for bad in ["1001", "many", "", "2.5", "-1"] {
        model.update(Message::SendThresholdEdited(bad.to_owned()));
        model.update(Message::SendThresholdSubmitted);

        let row = find(&model, RowId::SendConfirmThreshold);
        assert_eq!(row.value, "5", "{bad:?} changes nothing");
        assert_eq!(
            row.status,
            Some(strings::NOTE_SEND_CONFIRM_THRESHOLD_INVALID),
            "{bad:?}"
        );
        assert!(model.take_requests().is_empty(), "{bad:?}");
    }

    model.update(Message::SendThresholdEdited("1000".to_owned()));
    assert_eq!(
        find(&model, RowId::SendConfirmThreshold).status,
        None,
        "typing again clears the message"
    );
    model.update(Message::SendThresholdSubmitted);
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::SendDefaults(sent_by(LineEnding::Cr, 1000))]
    );

    model.update(Message::SendThresholdEdited("0".to_owned()));
    model.update(Message::SendThresholdSubmitted);
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::SendDefaults(sent_by(LineEnding::Cr, 0))],
        "0 is accepted: it never asks"
    );
    assert_eq!(find(&model, RowId::SendConfirmThreshold).value, "0");
    assert_eq!(find(&model, RowId::SendConfirmThreshold).status, None);
}

#[test]
fn a_threshold_being_typed_survives_a_refresh_from_the_panel() {
    let (mut model, _dir) = saving_model();
    model.sync_panels(sent_by(LineEnding::Cr, 5));
    model.update(Message::SendThresholdEdited("7".to_owned()));

    model.sync_panels(sent_by(LineEnding::Cr, 5));
    model.update(Message::SendThresholdSubmitted);

    assert_eq!(
        model.take_requests(),
        [SettingsRequest::SendDefaults(sent_by(LineEnding::Cr, 7))]
    );

    // A change made in the panel itself replaces the draft.
    model.sync_panels(sent_by(LineEnding::Lf, 20));
    model.update(Message::SendThresholdSubmitted);
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::SendDefaults(sent_by(LineEnding::Lf, 20))]
    );
}

#[test]
fn the_host_key_rows_start_on_default_and_each_choice_is_saved_and_reloaded() {
    let (mut model, dir) = saving_model();
    for id in RowId::HOST_KEYS {
        let row = find(&model, id);
        assert_eq!(
            (row.value.as_str(), row.state),
            ("Default", RowState::Editable)
        );
    }

    model.update(Message::HostKeyTofuSelected(HostKeyChoice(Some(false))));
    model.update(Message::HostKeyStrictKexSelected(HostKeyChoice(Some(true))));
    model.update(Message::HostKeyLegacySelected(HostKeyChoice(Some(true))));

    let expected = SshHostKeySettings {
        tofu: Some(false),
        strict_kex_required: Some(true),
        allow_legacy_hostkey_algos: Some(true),
    };
    assert_eq!(model.effective().ssh_host_key_user, expected);
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(reloaded.effective().ssh_host_key_user, expected);
    assert_eq!(find(&reloaded, RowId::HostKeyTofu).value, "No");
    assert_eq!(find(&reloaded, RowId::HostKeyStrictKex).value, "Yes");

    model.update(Message::HostKeyTofuSelected(HostKeyChoice(None)));
    assert_eq!(model.effective().ssh_host_key_user.tofu, None);
    assert_eq!(find(&model, RowId::HostKeyTofu).value, "Default");
    assert!(model.take_requests().is_empty(), "no panel is involved");
}

#[test]
fn a_policy_locked_host_key_row_shows_the_policy_value_and_ignores_edits() {
    let user = SshHostKeySettings {
        tofu: Some(false),
        strict_kex_required: Some(false),
        allow_legacy_hostkey_algos: Some(true),
    };
    let admin = SshHostKeySettings {
        tofu: Some(true),
        strict_kex_required: Some(true),
        allow_legacy_hostkey_algos: Some(false),
    };
    let none = HostKeyChoice(None);
    for (locked_row, edit, policy_value) in [
        (
            RowId::HostKeyTofu,
            Message::HostKeyTofuSelected(none),
            "Yes",
        ),
        (
            RowId::HostKeyStrictKex,
            Message::HostKeyStrictKexSelected(none),
            "Yes",
        ),
        (
            RowId::HostKeyLegacy,
            Message::HostKeyLegacySelected(none),
            "No",
        ),
    ] {
        let (mut model, dir) = model_with(LockedFields {
            ssh_host_key_tofu: locked_row == RowId::HostKeyTofu,
            ssh_host_key_strict_kex: locked_row == RowId::HostKeyStrictKex,
            ssh_host_key_legacy: locked_row == RowId::HostKeyLegacy,
            ..LockedFields::default()
        });
        model.effective.ssh_host_key_user = user;
        model.effective.ssh_host_key_admin = admin;

        model.update(edit);

        assert_eq!(model.effective().ssh_host_key_user, user, "{locked_row:?}");
        assert!(!settings_file_exists(&dir), "{locked_row:?} wrote the file");
        for id in RowId::HOST_KEYS {
            let row = find(&model, id);
            if id == locked_row {
                assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
                assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{id:?}");
                assert_eq!(row.value, policy_value, "{id:?} shows the policy value");
            } else {
                assert_eq!(row.state, RowState::Editable, "{id:?}");
            }
        }
    }
}

#[test]
fn the_host_key_rows_cannot_be_edited_when_the_settings_failed_to_load() {
    let (mut model, dir) = saving_model();
    model.load_error = Some("unreadable".to_owned());

    model.update(Message::HostKeyLegacySelected(HostKeyChoice(Some(true))));

    assert_eq!(find(&model, RowId::HostKeyLegacy).state, RowState::Fixed);
    assert_eq!(
        model
            .effective()
            .ssh_host_key_user
            .allow_legacy_hostkey_algos,
        None
    );
    assert!(!settings_file_exists(&dir));
}

#[test]
fn with_checks_off_the_mode_rows_are_disabled_with_a_reason_and_check_now_still_works() {
    let (mut model, dir) = saving_model();
    model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
    model.update(Message::UpdateChecksToggled(false));

    for id in [
        RowId::UpdateMode,
        RowId::UpdateWindowStart,
        RowId::UpdateWindowEnd,
        RowId::UpdateWindowDays,
    ] {
        let row = find(&model, id);
        assert_eq!(row.state, RowState::Disabled, "{id:?}");
        assert_eq!(
            row.status,
            Some(strings::UPDATE_BACKGROUND_CHECKS_OFF),
            "{id:?}"
        );
        assert!(!model.is_editable(id));
    }
    let before =
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read");
    model.update(Message::UpdateModeSelected(UpdateModeKind::Notify));
    model.update(Message::UpdateWindowStartSelected(ClockChoice {
        hour: 1,
        minute: 0,
    }));
    assert_eq!(
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
        before,
        "a disabled row ignores edits"
    );
    assert!(matches!(
        model.effective().update_mode,
        UpdateMode::Auto { .. }
    ));
    // A manual check is not a background check.
    assert_eq!(
        find(&model, RowId::UpdateCheckNow).state,
        RowState::Editable
    );
    model.update(Message::CheckForUpdates);
    assert!(model.take_check_request());
}

#[test]
fn a_policy_value_for_background_checks_locks_the_row_whatever_the_user_chose() {
    for policy_value in [true, false] {
        let (mut model, dir) = model_with(LockedFields {
            updates_enabled: true,
            background_checks: true,
            ..LockedFields::default()
        });
        model.effective.updates_enabled = policy_value;
        model.effective.background_checks = policy_value;
        model.set_updates(idle_info());

        assert_eq!(
            model.row_state(RowId::UpdateChecks),
            RowState::AdminLocked,
            "policy {policy_value}"
        );
        model.update(Message::UpdateChecksToggled(!policy_value));
        model.update(Message::UpdateChecksToggled(policy_value));

        assert_eq!(model.effective().background_checks, policy_value);
        assert!(!settings_file_exists(&dir), "a locked row never saves");
    }
}

#[test]
fn a_policy_that_allows_updates_shows_the_checks_row_locked_on() {
    let (mut model, _dir) = model_with(LockedFields {
        updates_enabled: true,
        background_checks: true,
        ..LockedFields::default()
    });
    model.set_updates(idle_info());

    let row = find(&model, RowId::UpdateChecks);

    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
    assert_eq!(row.value, "On");
    assert_eq!(find(&model, RowId::UpdateMode).state, RowState::Editable);
}

#[test]
fn a_policy_that_turns_updates_off_leaves_one_line_and_only_the_link() {
    let (mut model, dir) = model_with(LockedFields {
        updates_enabled: true,
        background_checks: true,
        ..LockedFields::default()
    });
    model.effective.updates_enabled = false;
    model.effective.background_checks = false;
    model.set_updates(idle_info());

    assert_eq!(
        update_ids(&model),
        [RowId::UpdatesOff, RowId::UpdateReleases]
    );
    let row = find(&model, RowId::UpdatesOff);
    assert_eq!(row.value, strings::UPDATES_OFF_BY_ADMIN);
    assert_eq!(row.state, RowState::AdminLocked);

    model.update(Message::UpdateChecksToggled(true));
    model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
    model.update(Message::CheckForUpdates);
    assert!(!model.take_check_request(), "no manual check either");
    assert!(!settings_file_exists(&dir));
}

#[test]
fn a_policy_locked_mode_shows_the_badge_on_the_mode_and_its_window() {
    let (mut model, dir) = model_with(LockedFields {
        update_mode: true,
        ..LockedFields::default()
    });
    model.effective.update_mode = UpdateMode::Auto {
        install_window: DEFAULT_INSTALL_WINDOW,
    };
    model.set_updates(idle_info());

    for id in [
        RowId::UpdateMode,
        RowId::UpdateWindowStart,
        RowId::UpdateWindowEnd,
        RowId::UpdateWindowDays,
    ] {
        let row = find(&model, id);
        assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{id:?}");
    }
    assert_eq!(find(&model, RowId::UpdateChecks).state, RowState::Editable);

    model.update(Message::UpdateModeSelected(UpdateModeKind::Notify));
    model.update(Message::UpdateWindowEndSelected(ClockChoice {
        hour: 6,
        minute: 0,
    }));
    model.update(Message::UpdateWindowDayToggled(Weekday::Sunday));

    assert_eq!(
        model.effective().update_mode,
        UpdateMode::Auto {
            install_window: DEFAULT_INSTALL_WINDOW
        }
    );
    assert!(!settings_file_exists(&dir));
}

#[test]
fn automatic_mode_offers_a_window_that_is_saved_and_reloaded() {
    let (mut model, dir) = saving_model();

    model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));

    assert_eq!(
        find(&model, RowId::UpdateMode).value,
        "Automatic: install in a daily window"
    );
    assert_eq!(find(&model, RowId::UpdateWindowStart).value, "02:00");
    assert_eq!(find(&model, RowId::UpdateWindowEnd).value, "04:00");

    model.update(Message::UpdateWindowStartSelected(ClockChoice {
        hour: 1,
        minute: 30,
    }));
    model.update(Message::UpdateWindowEndSelected(ClockChoice {
        hour: 5,
        minute: 0,
    }));

    let expected = UpdateMode::Auto {
        install_window: TimeWindow::try_new(1, 30, 5, 0).expect("valid"),
    };
    assert_eq!(model.effective().update_mode, expected);
    assert_eq!(
        SettingsModel::load(dir.path()).effective().update_mode,
        expected,
        "reached the disk"
    );

    model.update(Message::UpdateModeSelected(UpdateModeKind::Notify));

    assert_eq!(model.effective().update_mode, UpdateMode::Notify);
    assert_eq!(
        update_ids(&model)
            .iter()
            .filter(|id| **id == RowId::UpdateWindowStart)
            .count(),
        0,
        "the window rows go with Automatic"
    );
}

#[test]
fn the_install_window_days_default_to_every_day_and_are_saved_and_reloaded() {
    let (mut model, dir) = saving_model();
    model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
    assert_eq!(find(&model, RowId::UpdateWindowDays).value, "Every day");
    assert_eq!(find(&model, RowId::UpdateWindowDays).status, None);

    model.update(Message::UpdateWindowDayToggled(Weekday::Saturday));
    model.update(Message::UpdateWindowDayToggled(Weekday::Sunday));

    let weekdays = |model: &SettingsModel| match &model.effective().update_mode {
        UpdateMode::Auto { install_window } => install_window.days,
        other => panic!("{other:?}"),
    };
    assert!(!weekdays(&model).contains(Weekday::Saturday));
    assert!(!weekdays(&model).contains(Weekday::Sunday));
    assert_eq!(
        find(&model, RowId::UpdateWindowDays).value,
        "Mon, Tue, Wed, Thu, Fri"
    );
    assert_eq!(
        weekdays(&SettingsModel::load(dir.path())),
        weekdays(&model),
        "reached the disk"
    );

    // Changing the times keeps the chosen days.
    model.update(Message::UpdateWindowStartSelected(ClockChoice {
        hour: 1,
        minute: 0,
    }));
    assert_eq!(
        find(&model, RowId::UpdateWindowDays).value,
        "Mon, Tue, Wed, Thu, Fri"
    );

    model.update(Message::UpdateWindowDayToggled(Weekday::Sunday));
    assert!(weekdays(&model).contains(Weekday::Sunday));
}

#[test]
fn the_last_install_window_day_cannot_be_cleared() {
    let (mut model, dir) = saving_model();
    model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
    for day in &Weekday::ALL[1..] {
        model.update(Message::UpdateWindowDayToggled(*day));
    }
    assert_eq!(find(&model, RowId::UpdateWindowDays).value, "Mon");
    assert_eq!(
        find(&model, RowId::UpdateWindowDays).status,
        Some(strings::NOTE_UPDATE_WINDOW_LAST_DAY)
    );
    let before =
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read");

    model.update(Message::UpdateWindowDayToggled(Weekday::Monday));

    assert_eq!(find(&model, RowId::UpdateWindowDays).value, "Mon");
    assert_eq!(
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
        before
    );
}

#[test]
fn a_window_that_cannot_be_built_is_not_saved() {
    let (mut model, dir) = saving_model();
    model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
    let before =
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read");

    model.update(Message::UpdateWindowStartSelected(ClockChoice {
        hour: 24,
        minute: 0,
    }));
    model.update(Message::UpdateWindowEndSelected(ClockChoice {
        hour: 3,
        minute: 60,
    }));

    assert_eq!(
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
        before
    );
    assert_eq!(find(&model, RowId::UpdateWindowStart).value, "02:00");
    assert_eq!(find(&model, RowId::UpdateWindowEnd).value, "04:00");
}

#[test]
fn the_window_lists_offer_half_hours_and_keep_a_hand_written_time() {
    let grid = ClockChoice::options_with(ClockChoice {
        hour: 2,
        minute: 30,
    });
    assert_eq!(grid.len(), 48);
    assert_eq!(grid[0].to_string(), "00:00");
    assert_eq!(grid[47].to_string(), "23:30");

    let odd = ClockChoice::options_with(ClockChoice {
        hour: 1,
        minute: 15,
    });
    assert_eq!(odd.len(), 49);
    let times: Vec<String> = odd.iter().take(4).map(ToString::to_string).collect();
    assert_eq!(times, ["00:00", "00:30", "01:00", "01:15"]);
}

#[test]
fn the_check_interval_is_text_and_a_policy_value_shows_the_badge() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.set_updates(idle_info());
    model.effective.update_check_interval_hours = 1;
    assert_eq!(find(&model, RowId::UpdateInterval).value, "Every hour");

    model.effective.update_check_interval_hours = 6;
    model.locked.update_check_interval_hours = true;
    let row = find(&model, RowId::UpdateInterval);

    assert_eq!(row.value, "Every 6 hours");
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
}

#[test]
fn check_now_makes_exactly_one_request_per_press() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.set_updates(idle_info());
    assert!(!model.take_check_request(), "nothing before a press");

    model.update(Message::CheckForUpdates);

    assert!(model.take_check_request());
    assert!(!model.take_check_request(), "taken once");
}

#[test]
fn check_now_is_disabled_with_a_reason_while_busy_or_refused() {
    let busy = [
        UpdateStatus::Checking,
        UpdateStatus::Downloading { done: 1, total: 2 },
        UpdateStatus::Applying,
    ];
    for status in busy {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.set_updates(UpdateInfo::new("1.0.0".to_owned(), None, None, &status));

        let row = find(&model, RowId::UpdateCheckNow);
        assert_eq!(row.state, RowState::Disabled, "{status:?}");
        assert_eq!(row.status, Some(strings::UPDATE_CHECK_BUSY), "{status:?}");
        model.update(Message::CheckForUpdates);
        assert!(!model.take_check_request(), "{status:?}");
    }

    // The service refuses a check when the policy turned updates off.
    let (mut model, _dir) = model_with(LockedFields::default());
    model.set_updates(UpdateInfo::new(
        "1.0.0".to_owned(),
        None,
        None,
        &UpdateStatus::Disabled,
    ));
    let row = find(&model, RowId::UpdateCheckNow);
    assert_eq!(row.state, RowState::Disabled);
    assert_eq!(row.status, Some(strings::UPDATES_OFF_BY_ADMIN));
    model.update(Message::CheckForUpdates);
    assert!(!model.take_check_request());

    // No service in this process.
    let (mut model, _dir) = model_with(LockedFields::default());
    let row = find(&model, RowId::UpdateCheckNow);
    assert_eq!(row.state, RowState::Disabled);
    assert_eq!(row.status, Some(strings::UPDATE_SERVICE_UNAVAILABLE));
    model.update(Message::CheckForUpdates);
    assert!(!model.take_check_request());
}

#[test]
fn check_now_is_disabled_with_a_note_during_the_cooldown() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let info = UpdateInfo::new("1.0.0".to_owned(), None, None, &UpdateStatus::UpToDate);
    model.set_updates(info.clone().with_cooldown(true));

    let row = find(&model, RowId::UpdateCheckNow);
    assert_eq!(row.state, RowState::Disabled);
    assert_eq!(row.status, Some(strings::UPDATE_CHECK_COOLDOWN));
    model.update(Message::CheckForUpdates);
    assert!(!model.take_check_request());

    model.set_updates(info.with_cooldown(false));
    assert_eq!(
        find(&model, RowId::UpdateCheckNow).state,
        RowState::Editable
    );

    // A busy or refusing service keeps its own reason.
    let busy = UpdateInfo::new("1.0.0".to_owned(), None, None, &UpdateStatus::Checking);
    model.set_updates(busy.with_cooldown(true));
    assert_eq!(
        find(&model, RowId::UpdateCheckNow).status,
        Some(strings::UPDATE_CHECK_BUSY)
    );
}

#[test]
fn the_cooldown_note_goes_when_the_synced_clock_passes_the_deadline() {
    use crate::updates::{CHECK_COOLDOWN, Updates};

    let (mut model, dir) = model_with(LockedFields::default());
    let data = dir.path().join("update-data");
    std::fs::create_dir_all(&data).expect("data dir");
    let mut updates = Updates::faked(
        UpdateStatus::UpToDate,
        crate::test_support::PortableDir::paths_in(&data),
    );
    let start = std::time::Instant::now();
    updates.request_check(start);

    model.sync_updates_at(&updates, start);
    let row = find(&model, RowId::UpdateCheckNow);
    assert_eq!(row.state, RowState::Disabled);
    assert_eq!(row.status, Some(strings::UPDATE_CHECK_COOLDOWN));

    model.sync_updates_at(&updates, start + CHECK_COOLDOWN);
    let row = find(&model, RowId::UpdateCheckNow);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.status, None);
}

#[test]
fn a_finished_check_leaves_the_button_usable_again() {
    for status in [
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::UpToDate,
        UpdateStatus::Ready,
    ] {
        let info = UpdateInfo::new("1.0.0".to_owned(), None, None, &status);
        assert_eq!(info.check_now, CheckNow::Ready, "{status:?}");
    }
}

#[test]
fn update_now_is_listed_only_while_an_update_is_on_offer_and_opens_the_update_window() {
    let available = UpdateStatus::Available {
        info: Box::new(transitus_update::UpdateInfo {
            version: semver::Version::new(1, 3, 0),
            running: semver::Version::new(1, 0, 0),
            download_size: None,
            release_notes: None,
            release_notes_markdown: None,
            release_page: None,
            remembered: true,
        }),
        decision: transitus_update::InstallDecision::NotifyOnly,
    };
    let (mut model, _dir) = model_with(LockedFields::default());
    for status in [
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::Checking,
        UpdateStatus::UpToDate,
        UpdateStatus::Downloading { done: 1, total: 2 },
        UpdateStatus::RestartRequired {
            version: semver::Version::new(1, 3, 0),
        },
    ] {
        model.set_updates(UpdateInfo::new("1.0.0".to_owned(), None, None, &status));
        assert!(
            !model.rows().iter().any(|row| row.id == RowId::UpdateNow),
            "{status:?}"
        );
        model.update(Message::UpdateNow);
        assert!(model.take_requests().is_empty(), "{status:?}");
    }

    model.set_updates(UpdateInfo::new("1.0.0".to_owned(), None, None, &available));
    let rows = model.rows();
    let last = rows
        .iter()
        .rfind(|row| RowId::UPDATES.contains(&row.id) && row.id != RowId::UpdateReleases)
        .expect("update rows");
    assert_eq!(
        (last.id, last.label, last.value.as_str(), last.state),
        (
            RowId::UpdateNow,
            strings::LABEL_UPDATE_NOW,
            "1.3.0",
            RowState::Editable
        ),
        "listed after Check for updates"
    );
    model.update(Message::UpdateNow);
    assert_eq!(model.take_requests(), [SettingsRequest::OpenUpdateWindow]);

    model.set_updates(UpdateInfo::new(
        "1.0.0".to_owned(),
        None,
        None,
        &UpdateStatus::Disabled,
    ));
    assert!(!model.rows().iter().any(|row| row.id == RowId::UpdateNow));
}

#[test]
fn the_last_check_row_shows_when_and_what_it_found() {
    use transitus_update::{CheckErrorClass, CheckSummary};
    let when = at(1_700_000_000);
    let shown = LocalTime::format(when);
    let cases = [
        (Some(CheckSummary::UpToDate), "up to date"),
        (
            Some(CheckSummary::UpToDateStale),
            "up to date, but the newest signed release is more than 12 months old",
        ),
        (
            Some(CheckSummary::UpToDateUnverified),
            "up to date, but the release signature could not be checked",
        ),
        (
            Some(CheckSummary::Available {
                version: semver::Version::new(1, 3, 0),
            }),
            "version 1.3.0 is available",
        ),
        (Some(CheckSummary::NoRelease), "no release published yet"),
        (
            Some(CheckSummary::Failed {
                error: CheckErrorClass::Network,
            }),
            "failed (network)",
        ),
        (None, "result not recorded"),
    ];
    let (mut model, _dir) = model_with(LockedFields::default());
    for (result, text) in cases {
        model.set_updates(UpdateInfo::new(
            "1.0.0".to_owned(),
            None,
            Some(LastCheck { at: when, result }),
            &UpdateStatus::UpToDate,
        ));
        assert_eq!(
            find(&model, RowId::UpdateLastCheck).value,
            format!("{shown} - {text}")
        );
    }
}

#[test]
fn the_last_check_row_shows_the_time_in_the_given_zone_not_utc() {
    // 1_709_164_800 is 2024-02-29 00:00:00 UTC.
    let info = UpdateInfo::new(
        "1.0.0".to_owned(),
        None,
        Some(LastCheck {
            at: at(1_709_164_800),
            result: None,
        }),
        &UpdateStatus::UpToDate,
    );
    let india = jiff::tz::Offset::from_seconds(5 * 3600 + 1800)
        .expect("offset")
        .to_time_zone();
    let text = info.last_check_text_with(|at| LocalTime::format_in(at, &india));
    assert!(text.starts_with("2024-02-29 05:30 - "), "{text}");
    assert!(!text.contains("00:00") && !text.contains("UTC"), "{text}");
}

#[test]
fn without_an_update_service_the_section_shows_the_build_version() {
    let (mut model, _dir) = model_with(LockedFields::default());

    model.sync_updates(&Updates::default());

    assert_eq!(
        find(&model, RowId::UpdateVersion).value,
        transitus_core::build_info::release_version().to_string()
    );
    assert_eq!(
        find(&model, RowId::UpdateCheckNow).state,
        RowState::Disabled
    );
}

#[test]
fn an_unreadable_settings_file_keeps_check_now_but_freezes_the_settings() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join(settings::SETTINGS_FILE_NAME),
        "not toml = = =",
    )
    .expect("write");
    let mut model = SettingsModel::load(dir.path());
    model.set_updates(idle_info());

    assert_eq!(find(&model, RowId::UpdateChecks).state, RowState::Fixed);
    assert_eq!(find(&model, RowId::UpdateMode).state, RowState::Fixed);
    assert_eq!(
        find(&model, RowId::UpdateCheckNow).state,
        RowState::Editable
    );
}

#[test]
fn the_view_builds_for_every_updates_state() {
    let themes = ThemeCatalog::builtin();
    let (mut model, _dir) = model_with(LockedFields::default());
    drop(model.view(&themes));

    model.set_updates(idle_info());
    model.effective.update_mode = UpdateMode::Auto {
        install_window: DEFAULT_INSTALL_WINDOW,
    };
    drop(model.view(&themes));

    model.effective.background_checks = false;
    model.locked.update_mode = true;
    drop(model.view(&themes));

    model.effective.updates_enabled = false;
    drop(model.view(&themes));
}

#[test]
fn the_view_builds_for_locked_issue_and_error_states() {
    let (mut model, _dir) = model_with(LockedFields {
        theme: true,
        osc52_policy: true,
        pkcs11_module_path: true,
        ..LockedFields::default()
    });
    model.policy_issues.push(PolicyIssue {
        source: "registry".to_owned(),
        key: "Theme".to_owned(),
        value: "Neon".to_owned(),
        reason: "unknown".to_owned(),
    });
    model.save_error = Some("disk full".to_owned());
    let themes = ThemeCatalog::builtin();

    let view = model.view(&themes);

    drop(view);
}

fn automation_texts(model: &mut SettingsModel) -> Vec<String> {
    model.selected = SettingsSection::Automation;
    view_texts(model.view(&ThemeCatalog::builtin()))
}

#[test]
fn the_automation_page_lists_every_allowed_script_or_says_there_are_none() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::SECTION_ALLOWED_SCRIPTS.to_owned()));
    assert!(texts.contains(&strings::NO_ALLOWED_SCRIPTS.to_owned()));
    assert!(!texts.contains(&strings::BUTTON_REVOKE_SCRIPT.to_owned()));

    model.set_allowed_scripts(Ok(allowed(&["sync.lua", "builtin:disk.lua"])));
    let texts = automation_texts(&mut model);
    assert!(!texts.contains(&strings::NO_ALLOWED_SCRIPTS.to_owned()));
    for name in ["sync.lua", "builtin:disk.lua"] {
        assert!(texts.contains(&name.to_owned()), "{name}");
    }
    let revokes = texts
        .iter()
        .filter(|text| text.as_str() == strings::BUTTON_REVOKE_SCRIPT)
        .count();
    assert_eq!(revokes, 2);
}

#[test]
fn a_script_whose_file_is_gone_is_listed_by_its_identity_and_marked() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.set_allowed_scripts(Ok(vec![AllowedScript {
        identity: ScriptIdentity::parse("old/removed.lua").expect("identity"),
        found: false,
    }]));

    let texts = automation_texts(&mut model);
    assert!(texts.contains(&"old/removed.lua".to_owned()));
    assert!(texts.contains(&strings::ALLOWED_SCRIPT_NOT_FOUND.to_owned()));
}

#[test]
fn revoke_asks_the_app_only_for_a_listed_script_and_a_failure_shows_inline() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.set_allowed_scripts(Ok(allowed(&["sync.lua"])));
    let listed = ScriptIdentity::parse("sync.lua").expect("identity");
    let stranger = ScriptIdentity::parse("other.lua").expect("identity");

    model.update(Message::RevokeAllowedScript(stranger));
    assert!(model.take_requests().is_empty(), "not on the list");
    model.update(Message::RevokeAllowedScript(listed.clone()));
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::RevokeAllowedScript(listed)]
    );

    model.set_allowed_scripts_error("the consent file is locked".to_owned());
    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::allowed_scripts_failed(
        "the consent file is locked"
    )));

    model.set_allowed_scripts(Ok(allowed(&[])));
    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::NO_ALLOWED_SCRIPTS.to_owned()));
    assert!(
        !texts.contains(&strings::allowed_scripts_failed(
            "the consent file is locked"
        )),
        "a read that worked clears the failure"
    );
}

fn scheduled(script: &str, index: usize, kind: TriggerKind) -> ScheduledTrigger {
    ScheduledTrigger {
        identity: ScriptIdentity::parse(script).expect("identity"),
        index,
        spec: TriggerSpec::new(kind),
    }
}

#[test]
fn the_scheduled_card_holds_the_pause_row_and_lists_each_trigger_or_says_there_are_none() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::SECTION_SCHEDULED.to_owned()));
    assert!(texts.contains(&strings::LABEL_PAUSE_TRIGGERS.to_owned()));
    assert!(texts.contains(&strings::NO_SCHEDULED.to_owned()));
    assert!(!texts.contains(&strings::BUTTON_REMOVE_SCHEDULED.to_owned()));

    let scope = &SettingsSection::Automation.scopes()[1];
    assert_eq!(scope.rows, [RowId::PauseScriptTriggers]);
    assert!(
        !SettingsSection::Automation.scopes()[0]
            .rows
            .contains(&RowId::PauseScriptTriggers)
    );

    model.set_scheduled(Ok(vec![
        scheduled("sync.lua", 0, TriggerKind::DailyAt { hour: 8, minute: 0 }),
        scheduled("sync.lua", 1, TriggerKind::Every { minutes: 30 }),
        scheduled("builtin:disk.lua", 0, TriggerKind::FirstUnlockOfDay),
    ]));
    let texts = automation_texts(&mut model);
    assert!(!texts.contains(&strings::NO_SCHEDULED.to_owned()));
    let removes = texts
        .iter()
        .filter(|text| text.as_str() == strings::BUTTON_REMOVE_SCHEDULED)
        .count();
    assert_eq!(removes, 3, "one row per script and trigger");
}

#[test]
fn a_policy_locked_pause_row_leaves_the_scheduled_list_showing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut effective = resolve_defaults();
    effective.forbid_script_triggers = true;
    let mut model = SettingsModel::from_resolved(
        dir.path().to_owned(),
        effective,
        LockedFields::default(),
        Vec::new(),
    );
    model.set_scheduled(Ok(vec![scheduled("a.lua", 0, TriggerKind::Cron)]));

    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::LABEL_PAUSE_TRIGGERS.to_owned()));
    assert!(texts.contains(&strings::BUTTON_REMOVE_SCHEDULED.to_owned()));
}

#[test]
fn switching_or_removing_a_scheduled_trigger_asks_the_app_at_once_and_only_for_a_listed_one() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let listed = scheduled("a.lua", 0, TriggerKind::Every { minutes: 10 });
    let stranger = scheduled("b.lua", 0, TriggerKind::Every { minutes: 10 });
    model.set_scheduled(Ok(vec![listed.clone()]));

    model.update(Message::RemoveScheduled(stranger.clone()));
    model.update(Message::ScheduledToggled(stranger, false));
    assert!(model.take_requests().is_empty(), "not on the list");

    model.update(Message::ScheduledToggled(listed.clone(), false));
    model.update(Message::RemoveScheduled(listed.clone()));
    assert_eq!(
        model.take_requests(),
        [
            SettingsRequest::SetScheduledEnabled(listed.clone(), false),
            SettingsRequest::RemoveScheduled(listed)
        ],
        "no confirmation popup between the press and the request"
    );

    model.set_scheduled_error("locked".to_owned());
    assert!(automation_texts(&mut model).contains(&strings::scheduled_failed("locked")));
    model.set_scheduled(Ok(Vec::new()));
    assert!(!automation_texts(&mut model).contains(&strings::scheduled_failed("locked")));
}

#[test]
fn the_search_reaches_the_scheduled_card_by_its_keywords() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SearchChanged("cron".to_owned()));
    assert!(model.sections().contains(&SettingsSection::Automation));
    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::SECTION_SCHEDULED.to_owned()));
}

#[test]
fn the_search_reaches_the_allowed_scripts_card_by_its_keywords() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SearchChanged("revoke".to_owned()));
    assert!(model.sections().contains(&SettingsSection::Automation));
    let texts = automation_texts(&mut model);
    assert!(texts.contains(&strings::SECTION_ALLOWED_SCRIPTS.to_owned()));
}

#[test]
fn the_app_log_retention_row_defaults_to_14_days_parses_days_and_keeps_all_when_empty() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::AppLogRetention);
    assert_eq!(row.value, "14 days");
    assert_eq!(row.state, RowState::Editable);
    assert!(row.description.is_some());

    model.update(Message::AppLogRetentionEdited(" 30 ".to_owned()));
    model.update(Message::AppLogRetentionSubmitted);
    assert_eq!(find(&model, RowId::AppLogRetention).value, "30 days");
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .app_log_retention_days,
        Some(30),
        "the value is saved"
    );

    for bad in ["many", "-1", "2.5", "3651", "1 day"] {
        model.update(Message::AppLogRetentionEdited(bad.to_owned()));
        model.update(Message::AppLogRetentionSubmitted);
        let row = find(&model, RowId::AppLogRetention);
        assert_eq!(row.value, "30 days", "{bad:?} changes nothing");
        assert_eq!(
            row.status,
            Some(strings::NOTE_SESSION_LOG_RETENTION_INVALID),
            "{bad:?}"
        );
    }

    for off in ["", "0"] {
        model.update(Message::AppLogRetentionEdited(off.to_owned()));
        model.update(Message::AppLogRetentionSubmitted);
        assert_eq!(model.effective().app_log_retention_days, None, "{off:?}");
        assert_eq!(find(&model, RowId::AppLogRetention).value, "Keep all");
        model.update(Message::AppLogRetentionEdited("5".to_owned()));
        model.update(Message::AppLogRetentionSubmitted);
    }
}

#[test]
fn the_live_close_question_is_on_by_default_toggles_persists_and_is_left_alone_when_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load_with(dir.path(), || (AdminPolicy::default(), Vec::new()));
    assert!(model.effective().confirm_close_live_sessions);

    model.update(Message::ConfirmCloseLiveSessionsToggled(false));

    assert!(!model.effective().confirm_close_live_sessions);
    let reloaded = SettingsModel::load_with(dir.path(), || (AdminPolicy::default(), Vec::new()));
    assert!(!reloaded.effective().confirm_close_live_sessions);

    let policy = AdminPolicy {
        confirm_close_live_sessions: Some(true),
        ..AdminPolicy::default()
    };
    let mut locked = SettingsModel::load_with(dir.path(), || (policy.clone(), Vec::new()));
    assert_eq!(
        find(&locked, RowId::ConfirmCloseLiveSessions).state,
        RowState::AdminLocked
    );
    locked.update(Message::ConfirmCloseLiveSessionsToggled(false));
    assert!(locked.effective().confirm_close_live_sessions);
}
