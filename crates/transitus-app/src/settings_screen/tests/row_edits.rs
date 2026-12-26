use super::*;
use transitus_core::storage::FileLock;

#[test]
fn the_connect_bar_chord_row_saves_each_value_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::ConnectBarChord);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Alt+R", "the default");
    assert!(
        RowId::ConnectBarChord
            .description()
            .is_some_and(|text| text.contains("Off leaves Alt+R to the terminal")),
        "the row explains what Off does"
    );

    for (choice, shown) in [
        (ConnectBarChord::CtrlShift, "Ctrl+Shift+G"),
        (ConnectBarChord::Off, "Off"),
        (ConnectBarChord::AltR, "Alt+R"),
    ] {
        model.update(Message::ConnectBarChordSelected(choice));

        assert_eq!(model.effective().connect_bar_chord, choice);
        assert_eq!(find(&model, RowId::ConnectBarChord).value, shown);
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .connect_bar_chord,
            choice,
            "reached the disk"
        );
    }
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::ConnectBarChord).state,
        RowState::Editable
    );
}

#[test]
fn the_result_window_row_is_in_the_automation_card_and_saves_each_choice() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::ResultWindow);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Use the script's setting", "the default");
    assert!(RowId::ResultWindow.description().is_some());

    for (choice, shown) in [
        (ResultWindowSetting::Always, "Always open"),
        (ResultWindowSetting::Never, "Never open"),
        (
            ResultWindowSetting::ScriptDefault,
            "Use the script's setting",
        ),
    ] {
        model.update(Message::ResultWindowSelected(choice));

        assert_eq!(model.effective().script_result_window, choice);
        assert_eq!(find(&model, RowId::ResultWindow).value, shown);
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .script_result_window,
            choice,
            "reached the disk"
        );
    }
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        local_api_enabled: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::ResultWindow).state,
        RowState::Editable,
        "no policy governs it"
    );
}

#[test]
fn the_graphics_row_saves_each_backend_until_a_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::GraphicsBackend);
    assert_eq!(row.label, strings::LABEL_GRAPHICS_BACKEND);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Automatic", "the default");
    assert!(RowId::GraphicsBackend.description().is_some());

    for choice in GRAPHICS_BACKENDS {
        model.update(Message::GraphicsBackendSelected(choice));

        assert_eq!(model.effective().graphics_backend, choice);
        assert_eq!(
            find(&model, RowId::GraphicsBackend).value,
            strings::graphics_backend_label(choice)
        );
        assert_eq!(
            SettingsModel::load(dir.path()).effective().graphics_backend,
            choice,
            "reached the disk"
        );
    }
    let (mut locked, _dir) = model_with(LockedFields {
        graphics_backend: true,
        ..LockedFields::default()
    });
    let row = find(&locked, RowId::GraphicsBackend);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
    locked.update(Message::GraphicsBackendSelected(GraphicsBackend::Software));
    assert_eq!(
        locked.effective().graphics_backend,
        GraphicsBackend::Auto,
        "a locked row ignores the choice"
    );
}

#[test]
fn the_log_level_row_offers_all_levels_and_asks_the_app_to_apply_each() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::LogLevel);
    assert_eq!(row.label, strings::LABEL_LOG_LEVEL);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, strings::log_level_label(LogLevel::Info));
    assert!(RowId::LogLevel.description().is_some());
    assert_eq!(LOG_LEVELS.len(), 5);

    for level in LOG_LEVELS {
        model.update(Message::LogLevelSelected(level));
        assert_eq!(model.effective().log_level, level);
        assert_eq!(
            find(&model, RowId::LogLevel).value,
            strings::log_level_label(level)
        );
        assert_eq!(
            SettingsModel::load(dir.path()).effective().log_level,
            level,
            "reached the disk"
        );
        assert_eq!(model.take_requests(), [SettingsRequest::LogLevel(level)]);
    }
}

#[test]
fn a_policy_locked_log_level_is_disabled_and_makes_no_request() {
    let (mut locked, _dir) = model_with(LockedFields {
        log_level: true,
        ..LockedFields::default()
    });
    let row = find(&locked, RowId::LogLevel);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

    locked.update(Message::LogLevelSelected(LogLevel::Trace));

    assert_eq!(locked.effective().log_level, LogLevel::Info);
    assert!(locked.take_requests().is_empty());
}

#[test]
fn the_logging_page_holds_the_level_and_the_log_rows() {
    let rows = SettingsSection::Logging.scopes()[0].rows;
    assert_eq!(
        rows,
        [
            RowId::LogLevel,
            RowId::SessionLogRetention,
            RowId::AppLogRetention,
            RowId::SessionLogNameFormat
        ]
    );
    assert!(SettingsSection::FileSystem.scopes()[0].rows.is_empty());
    assert_eq!(
        SettingsSection::of(RowId::SessionLogRetention),
        Some(SettingsSection::Logging)
    );
}

#[test]
fn the_log_level_select_offers_the_five_levels_in_order() {
    let labels = LOG_LEVELS.map(strings::log_level_label);
    assert_eq!(labels, ["Error", "Warning", "Info", "Debug", "Trace"]);
}

#[test]
fn showing_a_row_scrolls_to_it_and_focuses_its_own_control() {
    use crate::panels::focus_probe::Probe;

    let (mut model, _dir) = model_with(LockedFields::default());
    model.reveal(RowId::HostKeyLegacy);
    let themes = ThemeCatalog::builtin();
    let size = iced::Size::new(1000.0, 260.0);
    let at = |row: RowId| {
        let mut probe = Probe::sized(model.view(&themes), size);
        assert_eq!(probe.apply(SettingsModel::show_row::<Message>(row)), 1);
        probe.focused_position().expect("a focused control")
    };

    let tofu = at(RowId::HostKeyTofu);
    let strict = at(RowId::HostKeyStrictKex);
    let legacy = at(RowId::HostKeyLegacy);

    assert!(tofu < strict && strict < legacy, "{tofu} {strict} {legacy}");
}
#[test]
fn the_search_finds_the_log_level() {
    let (mut model, _dir) = model_with(LockedFields::default());
    search(&mut model, "log level");
    assert_eq!(model.sections(), [SettingsSection::Logging]);
}

#[test]
fn the_built_in_scripts_row_writes_the_setting_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::BuiltinScripts);
    assert_eq!(row.label, strings::SCRIPTS_ENABLE_BUILTIN);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "On", "the default");
    assert!(RowId::BuiltinScripts.description().is_some());

    model.update(Message::BuiltinScriptsToggled(false));

    assert!(!model.effective().enable_builtin_scripts);
    assert_eq!(find(&model, RowId::BuiltinScripts).value, "Off");
    assert!(
        !SettingsModel::load(dir.path())
            .effective()
            .enable_builtin_scripts,
        "reached the disk"
    );
    assert!(
        model.save_builtin_scripts(true),
        "the drawer's switch saves too"
    );
    assert_eq!(find(&model, RowId::BuiltinScripts).value, "On");
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        local_api_enabled: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::BuiltinScripts).state,
        RowState::Editable
    );
}

#[test]
fn the_pause_triggers_row_follows_the_built_in_runs_row_and_writes_the_setting() {
    let (mut model, dir) = saving_model();
    let rows: Vec<RowId> = model
        .rows()
        .iter()
        .map(|row| row.id)
        .skip_while(|id| *id != RowId::BuiltinScriptRuns)
        .take(2)
        .collect();
    assert_eq!(rows, [RowId::BuiltinScriptRuns, RowId::PauseScriptTriggers]);
    let row = find(&model, RowId::PauseScriptTriggers);
    assert_eq!(row.label, strings::LABEL_PAUSE_TRIGGERS);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Off", "the default");
    assert!(RowId::PauseScriptTriggers.description().is_some());

    model.update(Message::PauseScriptTriggersToggled(true));

    assert!(model.effective().pause_script_triggers);
    assert_eq!(find(&model, RowId::PauseScriptTriggers).value, "On");
    assert!(
        SettingsModel::load(dir.path())
            .effective()
            .pause_script_triggers,
        "reached the disk"
    );
    assert!(
        model.save_pause_script_triggers(false),
        "the drawer's check box saves too"
    );
    assert_eq!(find(&model, RowId::PauseScriptTriggers).value, "Off");
}

#[test]
fn an_administrator_policy_against_triggers_locks_the_pause_row_and_ignores_edits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut effective = resolve_defaults();
    effective.forbid_script_triggers = true;
    let mut model = SettingsModel::from_resolved(
        dir.path().to_owned(),
        effective,
        LockedFields::default(),
        Vec::new(),
    );

    let row = find(&model, RowId::PauseScriptTriggers);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.value, "On", "triggers are off whatever the user chose");
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

    assert!(
        !model.save_pause_script_triggers(true),
        "an edit of a locked row is ignored"
    );
    assert!(!model.effective().pause_script_triggers);
    assert!(!settings_file_exists(&dir), "nothing was written");
}

#[test]
fn the_built_in_script_runs_row_follows_the_scripts_row_and_writes_the_setting() {
    let (mut model, dir) = saving_model();
    let rows: Vec<RowId> = model
        .rows()
        .iter()
        .map(|row| row.id)
        .skip_while(|id| *id != RowId::BuiltinScripts)
        .take(2)
        .collect();
    assert_eq!(rows, [RowId::BuiltinScripts, RowId::BuiltinScriptRuns]);
    let row = find(&model, RowId::BuiltinScriptRuns);
    assert_eq!(row.label, strings::LABEL_BUILTIN_RUNS);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "On", "the default");
    assert!(RowId::BuiltinScriptRuns.description().is_some());

    model.update(Message::BuiltinScriptRunsToggled(false));

    assert!(!model.effective().allow_builtin_script_runs);
    assert_eq!(find(&model, RowId::BuiltinScriptRuns).value, "Off");
    assert!(
        !SettingsModel::load(dir.path())
            .effective()
            .allow_builtin_script_runs,
        "reached the disk"
    );
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        local_api_enabled: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::BuiltinScriptRuns).state,
        RowState::Editable
    );
}

#[test]
fn the_tooltip_delay_is_a_whole_number_of_milliseconds_from_0_to_5000() {
    for (text, expected) in [
        ("0", Some(0)),
        ("5000", Some(5000)),
        (" 250 ", Some(250)),
        ("", None),
        ("-1", None),
        ("5001", None),
        ("1.5", None),
        ("abc", None),
    ] {
        assert_eq!(TooltipDelayMs::parse(text), expected, "{text:?}");
    }
}

#[test]
fn the_tooltip_delay_row_saves_the_typed_delay_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::TooltipDelay);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "500 ms", "the default");

    model.update(Message::TooltipDelayEdited(" 0 ".to_owned()));
    model.update(Message::TooltipDelaySubmitted);

    assert_eq!(model.effective().tooltip_delay_ms, 0);
    assert_eq!(find(&model, RowId::TooltipDelay).value, "Instant");
    assert_eq!(find(&model, RowId::TooltipDelay).status, None);
    assert_eq!(
        SettingsModel::load(dir.path()).effective().tooltip_delay_ms,
        0,
        "reached the disk"
    );
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::TooltipDelay).state,
        RowState::Editable
    );
}

#[test]
fn the_keepalive_miss_limit_is_a_whole_number_of_probes_from_0_to_100() {
    for (text, expected) in [
        ("0", Some(0)),
        ("100", Some(100)),
        (" 3 ", Some(3)),
        ("", None),
        ("-1", None),
        ("101", None),
        ("1.5", None),
        ("abc", None),
    ] {
        assert_eq!(KeepaliveMissLimit::parse(text), expected, "{text:?}");
    }
}

#[test]
fn the_keepalive_miss_limit_row_saves_the_typed_limit_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::KeepaliveMissLimit);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "3 probes", "the default");

    model.update(Message::KeepaliveMissLimitEdited(" 0 ".to_owned()));
    model.update(Message::KeepaliveMissLimitSubmitted);

    assert_eq!(model.effective().keepalive_miss_limit, 0);
    assert_eq!(
        find(&model, RowId::KeepaliveMissLimit).value,
        "Never ends the session"
    );
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .keepalive_miss_limit,
        0,
        "reached the disk"
    );

    for bad in ["", "-1", "101", "abc"] {
        model.update(Message::KeepaliveMissLimitEdited(bad.to_owned()));
        model.update(Message::KeepaliveMissLimitSubmitted);
        assert_eq!(
            find(&model, RowId::KeepaliveMissLimit).status,
            Some(strings::NOTE_KEEPALIVE_MISS_LIMIT_INVALID),
            "{bad:?}"
        );
        assert_eq!(model.effective().keepalive_miss_limit, 0, "{bad:?}");
    }

    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::KeepaliveMissLimit).state,
        RowState::Editable
    );
}

#[test]
fn the_history_size_takes_1_to_100_sessions_and_refuses_the_rest() {
    for (text, expected) in [
        ("1", Some(1)),
        (" 20 ", Some(20)),
        ("100", Some(100)),
        ("0", None),
        ("101", None),
        ("-1", None),
        ("", None),
        ("ten", None),
    ] {
        assert_eq!(HistoryMax::parse(text), expected, "{text:?}");
    }
}

#[test]
fn the_mark_downloads_row_is_on_by_default_saves_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    assert_eq!(find(&model, RowId::MarkDownloads).value, "On");
    assert_eq!(find(&model, RowId::MarkDownloads).state, RowState::Editable);
    assert!(find(&model, RowId::MarkDownloads).description.is_some());

    model.update(Message::MarkDownloadsToggled(false));

    assert!(!model.effective().mark_downloads);
    assert_eq!(find(&model, RowId::MarkDownloads).value, "Off");
    let reloaded = SettingsModel::load(dir.path());
    assert!(!reloaded.effective().mark_downloads, "reached the disk");
}

#[test]
fn the_use_x11_row_is_off_by_default_saves_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    assert_eq!(find(&model, RowId::UseX11).value, "Off");
    assert_eq!(find(&model, RowId::UseX11).state, RowState::Editable);
    assert!(find(&model, RowId::UseX11).description.is_some());

    model.update(Message::UseX11Toggled(true));

    assert!(model.effective().use_x11);
    assert_eq!(find(&model, RowId::UseX11).value, "On");
    assert!(
        SettingsModel::load(dir.path()).effective().use_x11,
        "reached the disk"
    );
}

#[test]
fn the_history_rows_save_the_size_and_the_switch_and_no_policy_locks_them() {
    let (mut model, dir) = saving_model();
    assert_eq!(find(&model, RowId::HistoryMax).value, "20 sessions");
    assert_eq!(find(&model, RowId::HistoryClearOnExit).value, "On");
    for row in RowId::HISTORY {
        assert_eq!(find(&model, row).state, RowState::Editable, "{row:?}");
        assert!(find(&model, row).description.is_some(), "{row:?}");
    }

    model.update(Message::HistoryMaxEdited(" 1 ".to_owned()));
    model.update(Message::HistoryMaxSubmitted);
    model.update(Message::HistoryClearOnExitToggled(false));
    assert_eq!(model.effective().history_max, 1);
    assert_eq!(find(&model, RowId::HistoryMax).value, "1 session");
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(reloaded.effective().history_max, 1, "reached the disk");
    assert!(!reloaded.effective().history_clear_on_exit);

    for bad in ["0", "101", "x"] {
        model.update(Message::HistoryMaxEdited(bad.to_owned()));
        model.update(Message::HistoryMaxSubmitted);
        assert_eq!(
            find(&model, RowId::HistoryMax).status,
            Some(strings::NOTE_HISTORY_MAX_INVALID),
            "{bad:?}"
        );
        assert_eq!(model.effective().history_max, 1, "{bad:?}");
    }
    model.update(Message::HistoryMaxEdited("100".to_owned()));
    assert_eq!(
        find(&model, RowId::HistoryMax).status,
        None,
        "typing clears it"
    );

    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        close_tab_on_disconnect: true,
        connect_confirm_above: true,
        collapse_session_list_on_open: true,
        ..LockedFields::default()
    });
    for row in RowId::HISTORY {
        assert_eq!(find(&all_locked, row).state, RowState::Editable, "{row:?}");
    }
}

#[test]
fn a_tooltip_delay_out_of_range_is_refused_with_a_message_until_it_is_fixed() {
    let (mut model, dir) = saving_model();

    for bad in ["", "-1", "5001", "1.5", "abc"] {
        model.update(Message::TooltipDelayEdited(bad.to_owned()));
        model.update(Message::TooltipDelaySubmitted);

        let row = find(&model, RowId::TooltipDelay);
        assert_eq!(row.value, "500 ms", "{bad:?} changes nothing");
        assert_eq!(
            row.status,
            Some(strings::NOTE_TOOLTIP_DELAY_INVALID),
            "{bad:?}"
        );
    }
    assert!(!settings_file_exists(&dir), "nothing was saved");

    model.update(Message::TooltipDelayEdited("5000".to_owned()));
    assert_eq!(
        find(&model, RowId::TooltipDelay).status,
        None,
        "typing again clears the message"
    );
    model.update(Message::TooltipDelaySubmitted);
    assert_eq!(model.effective().tooltip_delay_ms, 5000);
}

#[test]
fn the_tooltip_delay_draft_follows_the_file_on_reload() {
    let (mut model, dir) = saving_model();
    model.update(Message::TooltipDelayEdited("12".to_owned()));
    settings::open_store(dir.path())
        .expect("store")
        .save(&UserSettings {
            tooltip_delay_ms: 400,
            ..UserSettings::default()
        })
        .expect("save");

    model.update(Message::Reload);

    assert_eq!(model.tooltip.text, "400");
    assert!(!model.tooltip.invalid);
}

#[test]
fn the_connect_confirm_threshold_is_a_whole_number_of_sessions_from_0_to_1000() {
    for (text, expected) in [
        ("5", Some(5)),
        (" 0 ", Some(0)),
        ("1000", Some(1000)),
        ("", None),
        ("-1", None),
        ("1001", None),
        ("3.5", None),
        ("abc", None),
    ] {
        assert_eq!(ConnectConfirmAbove::parse(text), expected, "{text:?}");
    }
}

#[test]
fn the_connect_confirm_row_saves_the_typed_number_and_zero_never_asks() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::ConnectConfirm);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "5", "the default");

    model.update(Message::ConnectConfirmEdited(" 0 ".to_owned()));
    model.update(Message::ConnectConfirmSubmitted);

    assert_eq!(model.effective().connect_confirm_above, 0);
    let row = find(&model, RowId::ConnectConfirm);
    assert_eq!(
        (row.value.as_str(), row.status),
        (strings::CONNECT_CONFIRM_NEVER, None)
    );
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .connect_confirm_above,
        0,
        "reached the disk"
    );
}

#[test]
fn a_connect_confirm_number_out_of_range_is_refused_with_a_message_until_it_is_fixed() {
    let (mut model, dir) = saving_model();

    for bad in ["", "-1", "1001", "3.5", "abc"] {
        model.update(Message::ConnectConfirmEdited(bad.to_owned()));
        model.update(Message::ConnectConfirmSubmitted);

        let row = find(&model, RowId::ConnectConfirm);
        assert_eq!(row.value, "5", "{bad:?} changes nothing");
        assert_eq!(
            row.status,
            Some(strings::NOTE_CONNECT_CONFIRM_INVALID),
            "{bad:?}"
        );
    }
    assert!(!settings_file_exists(&dir), "nothing was saved");

    model.update(Message::ConnectConfirmEdited("1000".to_owned()));
    assert_eq!(
        find(&model, RowId::ConnectConfirm).status,
        None,
        "typing again clears the message"
    );
    model.update(Message::ConnectConfirmSubmitted);
    assert_eq!(model.effective().connect_confirm_above, 1000);
}

#[test]
fn the_connect_confirm_draft_follows_the_file_on_reload() {
    let (mut model, dir) = saving_model();
    model.update(Message::ConnectConfirmEdited("12".to_owned()));
    settings::open_store(dir.path())
        .expect("store")
        .save(&UserSettings {
            connect_confirm_above: 40,
            ..UserSettings::default()
        })
        .expect("save");

    model.update(Message::Reload);

    assert_eq!(model.connect_confirm.text, "40");
    assert!(!model.connect_confirm.invalid);
}

#[test]
fn an_administrator_policy_locks_the_connect_confirm_row_to_its_value() {
    let user = UserSettings {
        connect_confirm_above: 20,
        ..UserSettings::default()
    };
    let policy = AdminPolicy {
        connect_confirm_above: Some(3),
        ..AdminPolicy::default()
    };
    let (effective, locked) =
        settings::resolve_settings(&policy, Some(&user), &UserSettings::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model =
        SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());

    let row = find(&model, RowId::ConnectConfirm);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(
        (row.value.as_str(), row.status),
        ("3", Some(strings::LOCKED_BY_POLICY))
    );
    assert!(!model.is_editable(RowId::ConnectConfirm));
    assert_eq!(
        model.connect_confirm.text, "3",
        "the draft shows the policy value"
    );

    model.update(Message::ConnectConfirmEdited("9".to_owned()));
    model.update(Message::ConnectConfirmSubmitted);
    model.apply(Edit::ConnectConfirm(9));

    assert_eq!(model.connect_confirm.text, "3");
    assert!(!model.connect_confirm.invalid);
    assert!(!settings_file_exists(&dir), "nothing was saved");
}

#[test]
fn only_a_connect_confirm_policy_locks_the_connect_confirm_row() {
    let (model, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&model, RowId::ConnectConfirm).state,
        RowState::Editable
    );

    let (model, _dir) = model_with(LockedFields {
        connect_confirm_above: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&model, RowId::ConnectConfirm).state,
        RowState::AdminLocked
    );
    assert_eq!(find(&model, RowId::Theme).state, RowState::Editable);
}

#[test]
fn labels_are_the_short_approved_ones() {
    let (model, _dir) = model_with(LockedFields {
        escape_strict_mode: true,
        ..LockedFields::default()
    });
    let labels: Vec<_> = model.rows().into_iter().map(|r| r.label).collect();

    for label in [
        "Clipboard write",
        "Clipboard read",
        "Terminal replies",
        "Hyperlinks",
        "Strict terminal escapes",
        "Automation API",
        "Send line ending",
        "Ask before sending to more than",
        "Confirm new hosts",
        "Strict key exchange",
        "Accept legacy host keys",
        "Lock vault when idle",
        "Delete session logs over",
        "Delete app logs over",
    ] {
        assert!(labels.contains(&label), "{label}");
    }
    for label in &labels {
        assert!(label.chars().count() <= 37, "{label} is too long");
        assert!(!label.contains('('), "{label}");
    }
    assert_eq!(
        strings::theme_choice_label(ThemeChoice::SystemHighContrast),
        "System + contrast"
    );
    assert_eq!(strings::window_mode_label(WindowMode::Central), "Central");
    assert_eq!(strings::title_bar_label(TitleBarStyle::Custom), "Themed");
    assert_eq!(strings::osc52_policy_label(Osc52Policy::Prompt), "Ask");
    assert_eq!(strings::verdict_label(Verdict::Confirm), "Confirm");
}

#[test]
fn a_lock_or_fixed_text_stays_inline_and_the_description_stays_with_it() {
    let (model, _dir) = model_with(LockedFields {
        ssh_host_key_tofu: true,
        local_api_enabled: true,
        ..LockedFields::default()
    });

    for row in model.rows() {
        assert!(
            row.status.is_none() || row.status != row.description,
            "{:?}",
            row.id
        );
    }
    let tofu = find(&model, RowId::HostKeyTofu);
    assert_eq!(tofu.state, RowState::AdminLocked);
    assert_eq!(tofu.status, Some(strings::LOCKED_BY_POLICY));
    assert_eq!(tofu.description, Some(strings::DESC_HOST_KEY_TOFU));
    let api = find(&model, RowId::LocalApi);
    assert_eq!(api.status, Some(strings::LOCKED_BY_POLICY));
    assert_eq!(api.description, Some(strings::DESC_LOCAL_API));
    let read = find(&model, RowId::Osc52Read);
    assert_eq!(read.status, Some(strings::NOTE_FIXED));
    assert_eq!(read.description, Some(strings::DESC_OSC52_READ));
    let free = find(&model, RowId::HostKeyStrictKex);
    assert_eq!(free.status, None);
    assert_eq!(free.description, Some(strings::DESC_HOST_KEY_STRICT_KEX));
}

#[test]
fn the_protocol_defaults_button_asks_for_the_protocol_profiles_and_saves_nothing() {
    let (mut model, dir) = saving_model();
    model.update(Message::OpenProtocolProfiles);

    assert_eq!(
        model.take_requests(),
        [SettingsRequest::OpenProtocolProfiles]
    );
    assert!(model.save_error.is_none());
    assert!(
        !dir.path()
            .join(transitus_core::settings::SETTINGS_FILE_NAME)
            .exists(),
        "nothing is saved"
    );
}

/// The names of the info icons of the selected section, in tree order.
fn info_tips(model: &SettingsModel) -> Vec<String> {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    let glyph = Icon::Info.glyph().to_string();
    collect::<ControlName, Message>(model.view(&ThemeCatalog::builtin()))
        .into_iter()
        .filter(|name| name.glyph == glyph)
        .map(|name| name.name)
        .collect()
}

#[test]
fn each_info_icon_is_named_by_its_rows_description() {
    let (mut model, _dir) = model_with(LockedFields::default());

    model.selected = SettingsSection::Protocols;
    assert_eq!(
        info_tips(&model),
        [
            strings::DESC_HOST_KEY_TOFU,
            strings::DESC_HOST_KEY_STRICT_KEX,
            strings::DESC_HOST_KEY_LEGACY,
            strings::DESC_PKCS11_MODULE,
            strings::DESC_OSC52_WRITE,
            strings::DESC_OSC52_READ,
            strings::DESC_TITLE_REPORT,
            strings::DESC_TERMINAL_REPLIES,
            strings::DESC_HYPERLINKS,
        ]
    );
    model.selected = SettingsSection::Appearance;
    assert_eq!(
        info_tips(&model),
        [
            strings::DESC_THEME,
            strings::DESC_WINDOW_MODE,
            strings::DESC_TITLE_BAR,
            strings::DESC_TOOLTIP_DELAY,
            strings::DESC_CONNECT_BAR_CHORD,
            strings::DESC_GRAPHICS_BACKEND,
            strings::DESC_USE_X11,
            strings::DESC_WINDOW_MEMORY,
            strings::DESC_UI_FONT_FAMILY,
            strings::DESC_UI_FONT_SIZE,
            strings::DESC_TERMINAL_FONT_FAMILY,
            strings::DESC_TERMINAL_FONT_SIZE,
            strings::DESC_LINE_HEIGHT,
            strings::DESC_LETTER_SPACING,
            strings::DESC_BOLD_IS_BRIGHT,
            strings::DESC_BOLD_WEIGHT,
        ]
    );
}

#[test]
fn a_row_without_a_description_has_no_info_icon() {
    let (model, _dir) = model_with(LockedFields::default());
    assert_eq!(find(&model, RowId::UpdateVersion).description, None);
}

#[test]
fn pressing_an_info_icon_changes_nothing() {
    let (mut model, dir) = saving_model();
    let before = model.rows();

    model.update(Message::DescriptionPressed);

    assert_eq!(model.rows(), before);
    assert!(model.take_requests().is_empty());
    assert!(!settings_file_exists(&dir));
}

#[test]
fn a_settings_file_without_update_checks_loads_with_the_switch_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = settings::open_store(dir.path()).expect("open");
    store
        .save(&UserSettings {
            theme: ThemeChoice::Light,
            update_checks: false,
            ..UserSettings::default()
        })
        .expect("save");
    let path = dir.path().join(settings::SETTINGS_FILE_NAME);
    let old: String = std::fs::read_to_string(&path)
        .expect("read")
        .lines()
        .filter(|line| !line.starts_with("update_checks"))
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&path, old).expect("write");

    let model = SettingsModel::load(dir.path());

    assert!(model.load_error.is_none());
    assert_eq!(model.effective().theme, ThemeChoice::Light);
    assert!(model.effective().background_checks);
    assert_eq!(find(&model, RowId::UpdateChecks).value, "On");
}

#[test]
fn the_screen_lock_switch_is_off_by_default_and_persists_on_and_off() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::VaultScreenLock);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Off");
    assert!(row.description.is_some());

    model.update(Message::VaultScreenLockToggled(true));
    assert!(model.effective().lock_vault_on_screen_lock);
    let reloaded = SettingsModel::load(dir.path());
    assert!(
        reloaded.effective().lock_vault_on_screen_lock,
        "reached the disk"
    );
    assert_eq!(find(&reloaded, RowId::VaultScreenLock).value, "On");

    model.update(Message::VaultScreenLockToggled(false));
    assert!(
        !SettingsModel::load(dir.path())
            .effective()
            .lock_vault_on_screen_lock
    );
}

#[test]
fn the_vault_idle_lock_row_saves_never_and_shows_a_hand_written_value_clamped() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::VaultIdleLock);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "1 day");

    model.update(Message::VaultIdleLockSelected(IdleLockChoice(None)));
    assert_eq!(model.effective().vault_idle_lock_minutes, None);
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(reloaded.effective().vault_idle_lock_minutes, None);
    assert_eq!(find(&reloaded, RowId::VaultIdleLock).value, "Never");

    model.update(Message::VaultIdleLockSelected(IdleLockChoice(Some(60))));
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .vault_idle_lock_minutes,
        Some(60)
    );

    let path = dir.path().join(settings::SETTINGS_FILE_NAME);
    let text = std::fs::read_to_string(&path).expect("read");
    std::fs::write(
        &path,
        text.replace(
            "vault_idle_lock_minutes = 60",
            "vault_idle_lock_minutes = 99999",
        ),
    )
    .expect("write");
    let clamped = SettingsModel::load(dir.path());
    assert_eq!(clamped.effective().vault_idle_lock_minutes, Some(10_080));
    assert_eq!(find(&clamped, RowId::VaultIdleLock).value, "7 days");

    let odd = IdleLockChoice(Some(90));
    assert!(
        IdleLockChoice::options_with(odd).contains(&odd),
        "an unoffered value stays selectable"
    );
}

#[test]
fn every_offered_idle_lock_value_saves_and_reloads() {
    assert_eq!(IdleLockChoice::OFFERED.len(), 13);
    let (mut model, dir) = saving_model();
    for minutes in IdleLockChoice::OFFERED {
        model.update(Message::VaultIdleLockSelected(IdleLockChoice(minutes)));
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().vault_idle_lock_minutes, minutes);
        assert_eq!(
            find(&reloaded, RowId::VaultIdleLock).value,
            strings::vault_idle_lock_label(minutes)
        );
    }

    let mut value_of = |minutes| {
        model.update(Message::VaultIdleLockSelected(IdleLockChoice(Some(
            minutes,
        ))));
        find(&SettingsModel::load(dir.path()), RowId::VaultIdleLock).value
    };
    assert_eq!(value_of(60), "1 hour");
    assert_eq!(value_of(120), "2 hours");
    assert_eq!(value_of(1_440), "1 day");
    assert_eq!(value_of(10_080), "7 days");
}

#[test]
fn the_offered_idle_lock_values_are_in_ascending_order() {
    let offered: Vec<u32> = IdleLockChoice::OFFERED
        .iter()
        .map(|minutes| minutes.unwrap_or(0))
        .collect();
    assert!(
        offered.windows(2).all(|pair| pair[0] < pair[1]),
        "{offered:?}"
    );
}

#[test]
fn the_vault_idle_lock_cannot_be_edited_when_the_settings_failed_to_load() {
    let (mut model, dir) = saving_model();
    model.load_error = Some("unreadable".into());

    model.update(Message::VaultIdleLockSelected(IdleLockChoice(None)));

    assert_eq!(find(&model, RowId::VaultIdleLock).state, RowState::Fixed);
    assert_eq!(model.effective().vault_idle_lock_minutes, Some(1_440));
    assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
}

#[test]
fn a_policy_locks_the_vault_lock_rows_and_they_do_not_take_edits() {
    let (mut model, _dir) = saving_model();
    model.locked = LockedFields {
        vault_idle_lock_minutes: true,
        lock_vault_on_screen_lock: true,
        ..LockedFields::default()
    };
    for id in [RowId::VaultIdleLock, RowId::VaultScreenLock] {
        let row = find(&model, id);
        assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{id:?}");
    }

    model.update(Message::VaultIdleLockSelected(IdleLockChoice(None)));
    model.update(Message::VaultScreenLockToggled(true));
    assert_eq!(model.effective().vault_idle_lock_minutes, Some(1_440));
    assert!(!model.effective().lock_vault_on_screen_lock);
}

#[test]
fn the_panel_rows_show_what_the_panels_use() {
    let (mut model, _dir) = saving_model();
    for (id, value) in [
        (RowId::SendLineEnding, "CR"),
        (RowId::SendConfirmThreshold, "1"),
    ] {
        let row = find(&model, id);
        assert_eq!((row.value.as_str(), row.state), (value, RowState::Editable));
    }

    model.sync_panels(sent_by(LineEnding::CrLf, 12));

    assert_eq!(find(&model, RowId::SendLineEnding).value, "CR+LF");
    assert_eq!(find(&model, RowId::SendConfirmThreshold).value, "12");
}

#[test]
fn each_panel_edit_makes_one_request_and_writes_no_settings_file() {
    let (mut model, dir) = saving_model();
    model.sync_panels(sent_by(LineEnding::Cr, 5));

    model.update(Message::SendLineEndingSelected(LineEnding::Lf));
    model.update(Message::SendThresholdEdited(" 40 ".to_owned()));
    model.update(Message::SendThresholdSubmitted);

    assert_eq!(
        model.take_requests(),
        [
            SettingsRequest::SendDefaults(sent_by(LineEnding::Lf, 5)),
            SettingsRequest::SendDefaults(sent_by(LineEnding::Lf, 40)),
        ]
    );
    assert!(model.take_requests().is_empty(), "a request is taken once");
    assert_eq!(find(&model, RowId::SendLineEnding).value, "LF");
    assert_eq!(find(&model, RowId::SendConfirmThreshold).value, "40");
    assert!(!settings_file_exists(&dir));
}

#[test]
fn the_panel_opening_rows_start_at_the_defaults_and_show_what_the_panels_use() {
    let (mut model, _dir) = saving_model();
    for (id, value, description) in [
        (
            RowId::SessionListOpenOn,
            "Hover",
            strings::DESC_SESSION_LIST_OPEN_ON,
        ),
        (RowId::DrawerOpenOn, "Click", strings::DESC_DRAWER_OPEN_ON),
        (RowId::FolderState, "Remember", strings::DESC_FOLDER_STATE),
    ] {
        let row = find(&model, id);
        assert_eq!((row.value.as_str(), row.state), (value, RowState::Editable));
        assert_eq!(row.description, Some(description));
    }

    model.sync_panel_opening(OpenOn::Click, OpenOn::Hover, FolderMode::Collapsed);

    assert_eq!(find(&model, RowId::SessionListOpenOn).value, "Click");
    assert_eq!(find(&model, RowId::DrawerOpenOn).value, "Hover");
    assert_eq!(find(&model, RowId::FolderState).value, "Collapsed");
}

#[test]
fn each_panel_opening_edit_makes_one_request_and_writes_no_settings_file() {
    let (mut model, dir) = saving_model();

    model.update(Message::SessionListOpenOnSelected(OpenOn::Click));
    model.update(Message::DrawerOpenOnSelected(OpenOn::Hover));
    model.update(Message::FolderModeSelected(FolderMode::Collapsed));

    assert_eq!(
        model.take_requests(),
        [
            SettingsRequest::PanelOpenOn(Slot::Left, OpenOn::Click),
            SettingsRequest::PanelOpenOn(Slot::Bottom, OpenOn::Hover),
            SettingsRequest::FolderMode(FolderMode::Collapsed),
        ]
    );
    assert_eq!(find(&model, RowId::SessionListOpenOn).value, "Click");
    assert_eq!(find(&model, RowId::DrawerOpenOn).value, "Hover");
    assert_eq!(find(&model, RowId::FolderState).value, "Collapsed");
    assert!(!settings_file_exists(&dir));
}

#[test]
fn row_descriptions_stay_short_enough_for_a_tooltip() {
    let (mut model, _dir) = model_with(LockedFields::default());
    for section in SettingsSection::ALL {
        model.selected = *section;
        for row in model.rows() {
            if let Some(description) = row.description {
                assert!(
                    description.chars().count() <= 250,
                    "{}: {description}",
                    row.label
                );
            }
        }
    }
    for description in [
        strings::DESC_PAUSE_TRIGGERS,
        strings::DESC_LOCAL_API_SCRIPT_IDENTITIES,
        strings::DESC_MARK_DOWNLOADS,
        strings::DESC_GRAPHICS_BACKEND,
        strings::DESC_KEEPALIVE_MISS_LIMIT,
        strings::DESC_CONNECT_CONFIRM,
        strings::DESC_CLOSE_TAB_ON_DISCONNECT,
        strings::DESC_LOG_LEVEL,
        strings::DESC_BUILTIN_SCRIPTS,
        strings::DESC_PROXY_MODE,
    ] {
        assert!(description.chars().count() <= 150, "{description}");
    }
}

#[test]
fn background_checks_row_has_a_description() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.selected = SettingsSection::Updates;
    let row = find(&model, RowId::UpdateChecks);
    assert_eq!(row.description, Some(strings::DESC_UPDATE_CHECKS));
}

#[test]
fn renamed_rows_show_their_new_labels() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let mut labels = Vec::new();
    for section in SettingsSection::ALL {
        model.selected = *section;
        labels.extend(model.rows().into_iter().map(|row| row.label));
    }
    for label in [
        "Graphics backend",
        "Sessions to keep",
        "Clear history on exit",
        "Allow running built-in scripts",
        "Script secrets for forwarded runs",
        "Disconnect after missed keepalives",
        "Application log level",
        "Session log file name",
        "Terminal line height",
        "Use bold font face",
        "Release notes",
        "Lock vault on screen lock or sleep",
    ] {
        assert!(labels.contains(&label), "{label}");
    }
}

#[test]
fn a_settings_edit_while_the_lock_is_held_says_so_and_keeps_the_old_value() {
    let (mut model, dir) = saving_model();
    model.lock_wait = Duration::ZERO;
    let host = model.effective().clone();
    model.update(Message::TooltipDelayEdited("400".to_owned()));
    let held = FileLock::try_acquire(dir.path()).expect("lock");

    for message in [
        Message::UpdateChecksToggled(!host.updates_enabled),
        Message::LogLevelSelected(LogLevel::Trace),
        Message::TooltipDelaySubmitted,
    ] {
        model.save_error = None;
        model.update(message);
        assert_eq!(model.save_error.as_deref(), Some(strings::SETTINGS_IN_USE));
    }
    drop(held);

    let shown = view_texts(model.view(&ThemeCatalog::builtin()));
    assert!(
        shown.iter().any(|text| text == strings::SETTINGS_IN_USE),
        "{shown:?}"
    );
    assert_eq!(model.effective(), &host);
    assert_eq!(model.tooltip.text, "400", "the draft keeps what was typed");
    assert!(!settings_file_exists(&dir), "nothing was saved");
}

#[test]
fn a_proxy_mode_that_was_not_saved_goes_back_to_custom() {
    let (mut model, dir) = saving_model();
    model.lock_wait = Duration::ZERO;
    settings::open_store(dir.path())
        .expect("store")
        .save(&UserSettings {
            proxy: ProxyMode::Custom(settings::ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.corp".into(),
                port: 8080,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            }),
            ..UserSettings::default()
        })
        .expect("save");
    model.update(Message::Reload);
    assert!(model.proxy.is_custom());
    let held = FileLock::try_acquire(dir.path()).expect("lock");

    model.update(Message::ProxyModeSelected(ProxyModeChoice::System));

    assert_eq!(model.save_error.as_deref(), Some(strings::SETTINGS_IN_USE));
    assert!(model.proxy.is_custom());
    drop(held);
    model.update(Message::ProxyModeSelected(ProxyModeChoice::System));
    assert!(!model.proxy.is_custom());
    assert_eq!(model.effective().proxy, ProxyMode::System);
}

#[test]
fn the_next_edit_after_the_lock_is_free_saves_and_clears_the_error() {
    let (mut model, dir) = saving_model();
    model.lock_wait = Duration::ZERO;
    let held = FileLock::try_acquire(dir.path()).expect("lock");
    model.update(Message::LogLevelSelected(LogLevel::Trace));
    assert!(model.save_error.is_some());
    drop(held);

    model.update(Message::LogLevelSelected(LogLevel::Trace));

    assert_eq!(model.save_error, None);
    assert_eq!(model.effective().log_level, LogLevel::Trace);
    assert!(settings_file_exists(&dir));
}

#[test]
fn the_ui_font_field_refuses_sizes_outside_its_range() {
    let (mut model, dir) = saving_model();
    for bad in ["25", "8"] {
        model.update(Message::NumberEdited(
            NumberField::UiFontSize,
            bad.to_owned(),
        ));
        model.update(Message::NumberSubmitted(NumberField::UiFontSize));

        let row = find(&model, RowId::UiFontSize);
        assert_eq!(
            row.status,
            Some(strings::NOTE_UI_FONT_SIZE_INVALID),
            "{bad}"
        );
        assert!(!settings_file_exists(&dir), "{bad}");
    }
}
