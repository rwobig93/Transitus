use super::*;

#[test]
fn only_a_user_setting_has_a_row_that_lifts_it() {
    let cases = [
        (RestrictedSetting::LegacyHostKeys, RowId::HostKeyLegacy),
        (RestrictedSetting::ConfirmNewHosts, RowId::HostKeyTofu),
        (RestrictedSetting::StrictKex, RowId::HostKeyStrictKex),
    ];
    for (setting, row) in cases {
        assert_eq!(RowId::lifting(&Restriction::user(setting)), Some(row));
        assert_eq!(RowId::lifting(&Restriction::admin(setting)), None);
        assert_eq!(RowId::lifting(&Restriction::session(setting)), None);
    }
    assert_eq!(
        RowId::lifting(&Restriction::user(RestrictedSetting::AlgorithmProfiles)),
        None
    );
}

#[test]
fn revealing_a_row_selects_its_section_and_clears_a_search_that_hides_it() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SearchChanged("theme".to_owned()));
    assert!(!model.sections().contains(&SettingsSection::Protocols));

    model.reveal(RowId::HostKeyLegacy);
    assert_eq!(model.selected, SettingsSection::Protocols);
    assert!(!model.filter.is_active());

    model.update(Message::SearchChanged("legacy".to_owned()));
    model.reveal(RowId::HostKeyLegacy);
    assert!(
        model.filter.is_active(),
        "a search that lists the row stays"
    );
}

#[test]
fn a_reload_that_forbids_more_reports_the_tightened_gates_once() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let mut stricter = resolve_defaults();
    stricter.rdp_channels.drive_redirection = false;
    stricter.ssh_forwarding_gate.agent = false;

    model.note_tightened(&stricter);
    model.note_tightened(&stricter);

    assert_eq!(
        model.take_tightened(),
        [Tightened::RdpDrive, Tightened::SshAgentForwarding]
    );
    assert!(model.take_tightened().is_empty(), "taken once");

    model.effective = stricter;
    model.note_tightened(&resolve_defaults());
    assert!(
        model.take_tightened().is_empty(),
        "loosening reports nothing"
    );
}

#[test]
fn unlocked_editable_rows_have_no_lock_note() {
    let (model, _dir) = model_with(LockedFields::default());

    for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
        let row = find(&model, id);
        assert_eq!(row.state, RowState::Editable, "{id:?}");
        assert_eq!(row.status, None, "{id:?}");
    }
}

#[test]
fn each_locked_field_makes_only_its_own_row_read_only() {
    let cases = [
        (
            LockedFields {
                theme: true,
                ..LockedFields::default()
            },
            RowId::Theme,
            strings::LOCKED_BY_POLICY,
        ),
        (
            LockedFields {
                pkcs11_module_path: true,
                ..LockedFields::default()
            },
            RowId::Pkcs11Module,
            strings::LOCKED_BY_POLICY,
        ),
        (
            LockedFields {
                osc52_policy: true,
                ..LockedFields::default()
            },
            RowId::Osc52Write,
            strings::ENFORCED_BY_ADMINISTRATOR,
        ),
    ];
    for (locked, locked_row, note) in cases {
        let (model, _dir) = model_with(locked);

        for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
            let row = find(&model, id);
            if id == locked_row {
                assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
                assert_eq!(row.status, Some(note), "{id:?}");
            } else {
                assert_eq!(row.state, RowState::Editable, "{id:?}");
            }
        }
    }
}

#[test]
fn the_local_api_row_is_a_toggle_that_the_policy_lock_freezes() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert_eq!(find(&model, RowId::LocalApi).state, RowState::Editable);
    assert!(model.effective().local_api_enabled);

    model.update(Message::LocalApiToggled(false));

    assert!(!model.effective().local_api_enabled);
    let (mut locked, _dir) = model_with(LockedFields {
        local_api_enabled: true,
        ..LockedFields::default()
    });
    let row = find(&locked, RowId::LocalApi);
    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

    locked.update(Message::LocalApiToggled(false));

    assert!(locked.effective().local_api_enabled);
}

#[test]
fn the_forwarded_script_secrets_row_is_off_by_default_saves_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::LocalApiScriptIdentities);
    assert_eq!(row.value, "Off");
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(
        row.description,
        Some(strings::DESC_LOCAL_API_SCRIPT_IDENTITIES)
    );

    model.update(Message::LocalApiScriptIdentitiesToggled(true));

    assert!(model.effective().local_api_script_identities);
    assert_eq!(find(&model, RowId::LocalApiScriptIdentities).value, "On");
    let reloaded = SettingsModel::load(dir.path());
    assert!(
        reloaded.effective().local_api_script_identities,
        "reached the disk"
    );
}

#[test]
fn a_locked_field_ignores_edits_and_keeps_its_file_untouched() {
    let (mut model, dir) = model_with(LockedFields {
        theme: true,
        ..LockedFields::default()
    });

    model.update(Message::ThemeSelected(ThemeChoice::Light));

    assert_eq!(model.effective().theme, ThemeChoice::Dark);
    assert!(
        !dir.path().join(settings::SETTINGS_FILE_NAME).exists(),
        "a rejected edit must not create a settings file"
    );
}

#[test]
fn osc52_shows_enforced_by_administrator_for_an_enforced_deny() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.effective.osc52_policy = Osc52Policy::Deny;
    assert_eq!(
        find(&model, RowId::Osc52Write).state,
        RowState::Editable,
        "a user's own Deny is not an administrator decision"
    );

    model.locked.osc52_policy = true;
    let row = find(&model, RowId::Osc52Write);

    assert_eq!(row.state, RowState::AdminLocked);
    assert_eq!(row.status, Some(strings::ENFORCED_BY_ADMINISTRATOR));
    assert_eq!(row.value, strings::osc52_policy_label(Osc52Policy::Deny));
}

#[test]
fn fixed_escape_rows_reflect_the_gate_and_are_never_editable() {
    let (model, _dir) = model_with(LockedFields::default());

    let expect = [
        (RowId::Osc52Read, strings::verdict_label(Verdict::Deny)),
        (RowId::TitleReport, strings::verdict_label(Verdict::Deny)),
        (RowId::TerminalReplies, strings::REPLIES_VALIDATED),
        (RowId::Hyperlinks, strings::verdict_label(Verdict::Confirm)),
    ];
    for (id, value) in expect {
        let row = find(&model, id);
        assert_eq!(row.state, RowState::Fixed, "{id:?}");
        assert_eq!(row.value, value, "{id:?}");
        assert!(!model.is_editable(id));
    }
}

#[test]
fn the_escape_policy_follows_the_effective_settings() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert_eq!(
        model.escape_policy().osc52_write_policy(),
        Osc52Policy::Allow
    );

    model.effective.osc52_policy = Osc52Policy::Prompt;
    assert_eq!(
        model.escape_policy().osc52_write_policy(),
        Osc52Policy::Prompt
    );
    assert!(!model.escape_policy().is_osc52_enforced_deny());

    model.effective.osc52_policy = Osc52Policy::Deny;
    model.locked.osc52_policy = true;
    assert!(model.escape_policy().is_osc52_enforced_deny());
}

#[test]
fn the_strict_mode_row_shows_only_while_the_administrator_manages_it() {
    let (model, _dir) = model_with(LockedFields::default());
    assert!(
        model.rows().iter().all(|row| row.id != RowId::EscapeStrict),
        "an unmanaged setting has no row"
    );
    assert!(!model.escape_policy().is_strict());

    for strict in [true, false] {
        let (mut model, _dir) = model_with(LockedFields {
            escape_strict_mode: true,
            ..LockedFields::default()
        });
        model.effective.escape_strict_mode = strict;

        let row = find(&model, RowId::EscapeStrict);

        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.label, strings::LABEL_ESCAPE_STRICT);
        assert_eq!(row.value, strings::on_off_label(strict));
        assert_eq!(row.status, Some(strings::MANAGED_BY_ADMINISTRATOR));
        assert!(!model.is_editable(RowId::EscapeStrict));
        assert_eq!(model.escape_policy().is_strict(), strict);
    }
}

#[test]
fn strict_mode_shows_the_terminal_replies_denied_and_osc52_enforced() {
    let (mut model, _dir) = model_with(LockedFields {
        escape_strict_mode: true,
        ..LockedFields::default()
    });
    model.effective.escape_strict_mode = true;

    assert_eq!(
        find(&model, RowId::TerminalReplies).value,
        strings::verdict_label(Verdict::Deny)
    );
    let osc52 = find(&model, RowId::Osc52Write);
    assert_eq!(osc52.state, RowState::AdminLocked);
    assert_eq!(osc52.value, strings::osc52_policy_label(Osc52Policy::Deny));
}

#[test]
fn an_unreadable_settings_file_disables_every_field_and_reports_why() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join(settings::SETTINGS_FILE_NAME),
        "not toml = = =",
    )
    .expect("write");

    let model = SettingsModel::load_with(dir.path(), light_theme_policy);

    assert!(model.load_error.is_some());
    for id in [RowId::Osc52Write, RowId::Pkcs11Module] {
        assert_eq!(find(&model, id).state, RowState::Fixed, "{id:?}");
    }
    assert_eq!(find(&model, RowId::Theme).state, RowState::AdminLocked);
    assert_eq!(model.effective().theme, ThemeChoice::Light);
    assert!(model.locked().theme);
}

fn light_theme_policy() -> (AdminPolicy, Vec<PolicyIssue>) {
    let policy = AdminPolicy {
        theme: Some(ThemeChoice::Light),
        ..AdminPolicy::default()
    };
    (policy, Vec::new())
}

fn break_settings_file(dir: &Path) -> &'static str {
    let text = "not toml = = =";
    std::fs::write(dir.join(settings::SETTINGS_FILE_NAME), text).expect("write");
    text
}

#[test]
fn a_reload_of_a_broken_file_keeps_policy_values() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load_with(dir.path(), light_theme_policy);
    break_settings_file(dir.path());

    model.update(Message::Reload);

    assert!(model.load_error.is_some());
    assert_eq!(model.effective().theme, ThemeChoice::Light);
    assert!(model.locked().theme);
}

#[test]
fn an_edit_while_the_file_is_broken_writes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let text = break_settings_file(dir.path());
    let mut model = SettingsModel::load_with(dir.path(), light_theme_policy);

    model.update(Message::Pkcs11Edited(MODULE.to_owned()));
    model.update(Message::Pkcs11Submitted);

    assert_eq!(
        std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
        text
    );
}

#[test]
fn a_newer_settings_file_keeps_the_admin_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join(settings::SETTINGS_FILE_NAME),
        "schema_version = 99\n",
    )
    .expect("write");

    let model = SettingsModel::load_with(dir.path(), light_theme_policy);

    assert!(model.load_error.is_some());
    assert_eq!(model.effective().theme, ThemeChoice::Light);
    assert!(model.locked().theme);
}

#[test]
fn an_edit_is_saved_and_reflected_in_the_effective_settings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    assert_eq!(model.effective().theme, ThemeChoice::Dark);

    model.update(Message::ThemeSelected(ThemeChoice::Light));
    model.update(Message::Pkcs11Edited(MODULE.to_owned()));
    model.update(Message::Pkcs11Submitted);

    assert!(model.save_error.is_none());
    assert_eq!(model.effective().theme, ThemeChoice::Light);
    assert_eq!(
        model.effective().pkcs11_module_path,
        Some(PathBuf::from(MODULE))
    );
    // A fresh load sees the same values, so they reached the disk.
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(reloaded.effective().theme, ThemeChoice::Light);
}

#[test]
fn a_settings_file_changed_from_outside_is_read_again_on_reload() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    assert_eq!(model.effective().theme, ThemeChoice::Dark);

    settings::open_store(dir.path())
        .expect("store")
        .save(&UserSettings {
            theme: ThemeChoice::Light,
            tooltip_delay_ms: 400,
            ..UserSettings::default()
        })
        .expect("save");
    assert_eq!(model.effective().theme, ThemeChoice::Dark, "not before");
    model.update(Message::Reload);

    assert_eq!(model.effective().theme, ThemeChoice::Light);
    assert_eq!(model.effective().tooltip_delay_ms, 400);
    assert!(model.load_error.is_none());
}

#[test]
fn every_theme_choice_is_offered_saved_and_reloaded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());

    for choice in ThemeChoice::ALL {
        model.update(Message::ThemeSelected(choice));

        assert!(model.save_error.is_none(), "{choice:?}");
        assert_eq!(model.effective().theme, choice);
        assert_eq!(
            SettingsModel::load(dir.path()).effective().theme,
            choice,
            "{choice:?} reached the disk"
        );
    }
}

fn model_with_custom_theme() -> (SettingsModel, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    model.set_custom_themes(vec![("sunset".to_owned(), "Sunset".to_owned())]);
    (model, dir)
}

#[test]
fn a_custom_theme_can_be_selected_and_survives_a_restart() {
    let (mut model, dir) = model_with_custom_theme();
    let offered: Vec<String> = model
        .theme_options()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(offered.len(), ThemeChoice::ALL.len() + 1);
    assert_eq!(offered.last().map(String::as_str), Some("Sunset (custom)"));

    model.update(Message::ThemeSelected(ThemeChoice::Light));
    model.update(Message::CustomThemeSelected("sunset".to_owned()));

    assert!(model.save_error.is_none());
    assert_eq!(model.effective().custom_theme.as_deref(), Some("sunset"));
    assert_eq!(
        model.effective().theme,
        ThemeChoice::Light,
        "the fallback stays"
    );
    assert_eq!(find(&model, RowId::Theme).value, "Sunset (custom)");
    assert_eq!(
        model.selected_theme_option(),
        ThemeOption::Custom {
            id: "sunset".to_owned(),
            name: "Sunset".to_owned()
        }
    );

    let mut restarted = SettingsModel::load(dir.path());
    restarted.set_custom_themes(vec![("sunset".to_owned(), "Sunset".to_owned())]);
    assert_eq!(
        restarted.effective().custom_theme.as_deref(),
        Some("sunset")
    );
    assert_eq!(find(&restarted, RowId::Theme).value, "Sunset (custom)");
    drop(restarted.view(&ThemeCatalog::builtin()));
}

#[test]
fn choosing_a_builtin_clears_the_custom_theme() {
    let (mut model, dir) = model_with_custom_theme();
    model.update(Message::CustomThemeSelected("sunset".to_owned()));

    model.update(Message::ThemeSelected(ThemeChoice::HighContrastDark));

    assert_eq!(model.effective().custom_theme, None);
    assert_eq!(model.effective().theme, ThemeChoice::HighContrastDark);
    assert_eq!(find(&model, RowId::Theme).value, "High contrast dark");
    assert_eq!(
        SettingsModel::load(dir.path()).effective().custom_theme,
        None
    );
}

#[test]
fn a_missing_custom_theme_falls_back_to_the_chosen_builtin() {
    let (mut model, dir) = model_with_custom_theme();
    model.update(Message::ThemeSelected(ThemeChoice::Light));
    model.update(Message::CustomThemeSelected("sunset".to_owned()));

    // The theme file is gone after a reload: the id stays saved but nothing offers it.
    model.set_custom_themes(Vec::new());
    assert_eq!(find(&model, RowId::Theme).value, "Light");
    assert_eq!(
        model.selected_theme_option(),
        ThemeOption::Builtin(ThemeChoice::Light)
    );
    assert_eq!(model.theme_options().len(), ThemeChoice::ALL.len());
    drop(model.view(&ThemeCatalog::builtin()));

    let restarted = SettingsModel::load(dir.path());
    assert_eq!(find(&restarted, RowId::Theme).value, "Light");
}

#[test]
fn a_locked_theme_ignores_a_custom_theme() {
    let (mut model, _dir) = model_with(LockedFields {
        theme: true,
        ..LockedFields::default()
    });
    model.set_custom_themes(vec![("sunset".to_owned(), "Sunset".to_owned())]);

    model.update(Message::CustomThemeSelected("sunset".to_owned()));

    assert_eq!(model.effective().custom_theme, None);
    assert_eq!(find(&model, RowId::Theme).value, "Dark");
}

/// A catalog with the custom themes `dusk` and `sunset` (loaded in that order) saved in
/// `dir`, and a model that offers them.
fn model_and_catalog_with_two_themes(
    locked: LockedFields,
) -> (SettingsModel, ThemeCatalog, tempfile::TempDir) {
    use crate::theme::ThemeSpec;
    use crate::theme_store::ThemeStore;

    let (mut model, dir) = model_with(locked);
    let store = ThemeStore::new(dir.path());
    let mut catalog = ThemeCatalog::load(dir.path());
    let light = catalog.get("light").expect("light").spec();
    for (id, name) in [("sunset", "Sunset"), ("dusk", "Dusk")] {
        let spec = ThemeSpec {
            id: id.to_owned(),
            name: name.to_owned(),
            ..light.clone()
        };
        store.save(&spec, None, None, &catalog).expect("save");
        catalog.reload(dir.path());
    }
    model.set_custom_themes(catalog.custom_names());
    (model, catalog, dir)
}

#[test]
fn an_unknown_custom_theme_cannot_be_selected_edited_or_deleted() {
    let (mut model, _dir) = model_with_custom_theme();

    model.update(Message::CustomThemeSelected("ghost".to_owned()));
    model.update(Message::EditCustomTheme("ghost".to_owned()));
    model.update(Message::DeleteCustomTheme("ghost".to_owned()));
    model.update(Message::DeleteThemeConfirmed);

    assert_eq!(model.effective().custom_theme, None, "nothing was saved");
    assert!(!model.is_asking_theme_delete());
    assert!(model.take_requests().is_empty());
}

#[test]
fn new_and_edit_record_a_request_for_the_app() {
    let (mut model, _dir) = model_with_custom_theme();

    model.update(Message::NewCustomTheme);
    model.update(Message::EditCustomTheme("sunset".to_owned()));

    assert_eq!(
        model.take_requests(),
        [
            SettingsRequest::OpenThemeEditor(None),
            SettingsRequest::OpenThemeEditor(Some("sunset".to_owned())),
        ]
    );
}

#[test]
fn deleting_a_theme_asks_first_and_records_the_request_only_when_confirmed() {
    let (mut model, _dir) = model_with_custom_theme();

    model.update(Message::DeleteCustomTheme("sunset".to_owned()));
    assert!(model.is_asking_theme_delete());
    assert!(model.take_requests().is_empty(), "the question comes first");

    model.update(Message::DeleteThemeCancelled);
    assert!(!model.is_asking_theme_delete());
    model.update(Message::DeleteThemeConfirmed);
    assert!(
        model.take_requests().is_empty(),
        "nothing is pending any more"
    );

    model.update(Message::DeleteCustomTheme("sunset".to_owned()));
    model.update(Message::DeleteThemeConfirmed);
    assert!(!model.is_asking_theme_delete());
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::DeleteTheme("sunset".to_owned())]
    );
}

#[test]
fn the_delete_question_names_the_theme_and_escape_answers_it_with_cancel() {
    use crate::dialogs::keys::harness::{Ui, press};

    let (mut model, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields::default());
    model.update(Message::DeleteCustomTheme("sunset".to_owned()));

    let question = model.theme_delete_question().expect("asking");
    drop(question);
    assert!(strings::theme_delete_prompt("Sunset").contains("\"Sunset\""));
    let mut ui = Ui::new(model.view(&catalog));
    let sent = ui.send(&[press(iced::keyboard::key::Named::Escape, false)], None);
    assert!(
        matches!(sent[..], [Message::DeleteThemeCancelled]),
        "{sent:?}"
    );
}

fn broken_theme() -> PathBuf {
    PathBuf::from("themes").join("broken.toml")
}

fn model_and_catalog_with_a_broken_theme() -> (SettingsModel, ThemeCatalog, tempfile::TempDir) {
    let (mut model, dir) = model_with(LockedFields::default());
    let mut catalog = ThemeCatalog::builtin();
    catalog.errors.push(crate::theme::ThemeLoadError {
        path: broken_theme(),
        error: crate::theme::ThemeError::EmptyName,
    });
    model.set_broken_themes(catalog.error_paths());
    model.selected = SettingsSection::Appearance;
    (model, catalog, dir)
}

#[test]
fn a_theme_file_that_failed_to_load_has_a_delete_button() {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let (model, catalog, _dir) = model_and_catalog_with_a_broken_theme();
    let before_card = Probe::new(model.view(&ThemeCatalog::builtin())).focusable_count() - 1;

    let mut probe = Probe::new(model.view(&catalog));
    assert_eq!(probe.focusable_count(), before_card + 2, "New, then Delete");
    let messages = probe.activate_each(Named::Space);
    assert!(
        matches!(&messages[before_card + 1][..], [Message::DeleteBrokenTheme(path)] if *path == broken_theme()),
        "{:?}",
        messages[before_card + 1]
    );
}

#[test]
fn deleting_a_broken_theme_file_asks_first_and_records_the_request_only_when_confirmed() {
    let (mut model, _catalog, _dir) = model_and_catalog_with_a_broken_theme();

    model.update(Message::DeleteBrokenTheme(broken_theme()));
    assert!(model.is_asking_theme_delete());
    assert!(model.take_requests().is_empty(), "the question comes first");

    model.update(Message::DeleteThemeCancelled);
    model.update(Message::DeleteThemeConfirmed);
    assert!(!model.is_asking_theme_delete());
    assert!(model.take_requests().is_empty(), "cancelling records none");

    model.update(Message::DeleteBrokenTheme(broken_theme()));
    model.update(Message::DeleteThemeConfirmed);
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::DeleteThemeFile(broken_theme())]
    );
}

#[test]
fn a_theme_file_the_model_does_not_know_cannot_be_deleted() {
    let (mut model, _catalog, _dir) = model_and_catalog_with_a_broken_theme();

    model.update(Message::DeleteBrokenTheme(PathBuf::from("ghost.toml")));
    model.update(Message::DeleteThemeConfirmed);

    assert!(!model.is_asking_theme_delete());
    assert!(model.take_requests().is_empty());
}

#[test]
fn forgetting_a_deleted_theme_clears_only_its_own_selection() {
    let (mut model, dir) = model_with_custom_theme();
    model.update(Message::CustomThemeSelected("sunset".to_owned()));

    model.forget_custom_theme("dusk");
    assert_eq!(model.effective().custom_theme.as_deref(), Some("sunset"));

    model.forget_custom_theme("sunset");
    assert_eq!(model.effective().custom_theme, None);
    assert_eq!(
        SettingsModel::load(dir.path()).effective().custom_theme,
        None,
        "the saved choice is gone too"
    );
    assert!(model.save_error.is_none());
}

#[test]
fn the_custom_themes_card_lists_each_theme_with_use_edit_and_delete() {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let (mut model, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields::default());
    model.selected = SettingsSection::Appearance;
    let none = ThemeCatalog::builtin();
    // Everything up to the New custom theme button, which is last without custom themes.
    let before_card = Probe::new(model.view(&none)).focusable_count() - 1;

    let mut probe = Probe::new(model.view(&catalog));
    assert_eq!(
        probe.focusable_count(),
        before_card + 1 + 2 * 3,
        "the New button, then Use, Edit and Delete for each theme"
    );
    let messages = probe.activate_each(Named::Space);
    let card = &messages[before_card..];
    assert!(matches!(card[0][..], [Message::NewCustomTheme]), "{card:?}");
    for (at, id) in [(1, "dusk"), (4, "sunset")] {
        assert!(
            matches!(&card[at][..], [Message::CustomThemeSelected(found)] if found == id),
            "Use {id}: {:?}",
            card[at]
        );
        assert!(
            matches!(&card[at + 1][..], [Message::EditCustomTheme(found)] if found == id),
            "Edit {id}: {:?}",
            card[at + 1]
        );
        assert!(
            matches!(&card[at + 2][..], [Message::DeleteCustomTheme(found)] if found == id),
            "Delete {id}: {:?}",
            card[at + 2]
        );
    }
    assert!(
        model
            .more_cards(SettingsSection::Appearance, &catalog)
            .last()
            .is_some_and(|card| card.title() == strings::SECTION_CUSTOM_THEMES),
        "the card is there"
    );
}

#[test]
fn use_is_unavailable_for_the_theme_in_use_and_while_the_theme_is_locked() {
    use crate::panels::focus_probe::Probe;

    let (mut model, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields::default());
    model.selected = SettingsSection::Appearance;
    let all_enabled = Probe::new(model.view(&catalog)).focusable_count();

    model.update(Message::CustomThemeSelected("sunset".to_owned()));
    assert_eq!(
        Probe::new(model.view(&catalog)).focusable_count(),
        all_enabled,
        "the theme in use has no Use button to press; the Theme row gained its Reset"
    );

    let (mut locked, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields {
        theme: true,
        ..LockedFields::default()
    });
    locked.selected = SettingsSection::Appearance;
    assert_eq!(
        Probe::new(locked.view(&catalog)).focusable_count(),
        all_enabled - 3,
        "a locked theme leaves no Use button and no Theme list on the page"
    );
}

#[test]
fn a_locked_theme_rejects_the_high_contrast_choices() {
    let (mut model, _dir) = model_with(LockedFields {
        theme: true,
        ..LockedFields::default()
    });

    for choice in ThemeChoice::ALL {
        model.update(Message::ThemeSelected(choice));
    }

    assert_eq!(model.effective().theme, ThemeChoice::Dark);
}

#[test]
fn submitting_an_empty_path_clears_the_override() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    model.update(Message::Pkcs11Edited(MODULE.to_owned()));
    model.update(Message::Pkcs11Submitted);

    model.update(Message::Pkcs11Edited("  ".to_owned()));
    model.update(Message::Pkcs11Submitted);

    assert_eq!(model.effective().pkcs11_module_path, None);
    assert_eq!(
        find(&model, RowId::Pkcs11Module).value,
        strings::PKCS11_PLACEHOLDER
    );
}

#[test]
fn a_relative_or_network_module_path_is_not_saved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    model.update(Message::Pkcs11Edited(MODULE.to_owned()));
    model.update(Message::Pkcs11Submitted);

    let mut refused = vec![
        ("opensc-pkcs11.dll", strings::NOTE_PKCS11_NOT_ABSOLUTE),
        ("lib/x.so", strings::NOTE_PKCS11_NOT_ABSOLUTE),
    ];
    if cfg!(windows) {
        refused.push((r"\\server\share\x.dll", strings::NOTE_PKCS11_NETWORK));
    }
    for (path, note) in refused {
        model.update(Message::Pkcs11Edited(path.to_owned()));
        model.update(Message::Pkcs11Submitted);
        assert_eq!(
            find(&model, RowId::Pkcs11Module).status,
            Some(note),
            "{path}"
        );
        assert_eq!(
            model.effective().pkcs11_module_path,
            Some(PathBuf::from(MODULE)),
            "{path}"
        );
        model.update(Message::Pkcs11Edited(String::new()));
        assert_eq!(find(&model, RowId::Pkcs11Module).status, None, "{path}");
    }
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(
        reloaded.effective().pkcs11_module_path,
        Some(PathBuf::from(MODULE))
    );
}

#[test]
fn picking_a_window_mode_requests_it_without_saving() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());

    model.update(Message::WindowModeSelected(WindowMode::Central));
    assert_eq!(model.take_window_mode_request(), None, "unchanged");

    model.update(Message::WindowModeSelected(WindowMode::SessionList));
    assert_eq!(model.effective().window_mode, WindowMode::Central);
    assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
    assert_eq!(
        model.take_window_mode_request(),
        Some(WindowMode::SessionList)
    );
    assert_eq!(model.take_window_mode_request(), None, "taken once");

    assert!(model.save_window_mode(WindowMode::SessionList));
    let reloaded = SettingsModel::load(dir.path());
    assert_eq!(reloaded.effective().window_mode, WindowMode::SessionList);
}

#[test]
fn a_locked_window_mode_is_neither_requested_nor_saved() {
    let (mut model, dir) = model_with(LockedFields {
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(find(&model, RowId::WindowMode).state, RowState::AdminLocked);

    model.update(Message::WindowModeSelected(WindowMode::SessionList));
    assert_eq!(model.take_window_mode_request(), None);
    assert!(!model.save_window_mode(WindowMode::SessionList));
    assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
}

#[test]
fn an_unmanaged_updates_section_lists_its_rows_and_defaults() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.set_updates(idle_info());

    assert_eq!(
        update_ids(&model),
        [
            RowId::UpdateVersion,
            RowId::UpdateChecks,
            RowId::UpdateInstallType,
            RowId::UpdateMode,
            RowId::UpdateInterval,
            RowId::UpdateLastCheck,
            RowId::UpdateCheckNow,
            RowId::UpdateReleases,
        ],
        "no install window row in Notify mode"
    );
    let expect = [
        (RowId::UpdateVersion, "1.2.3", RowState::Fixed),
        (RowId::UpdateChecks, "On", RowState::Editable),
        (RowId::UpdateInstallType, "Portable", RowState::Fixed),
        (RowId::UpdateMode, "Notify only", RowState::Editable),
        (RowId::UpdateInterval, "Every 24 hours", RowState::Fixed),
        (RowId::UpdateLastCheck, "Never checked", RowState::Fixed),
        (RowId::UpdateCheckNow, "", RowState::Editable),
    ];
    for (id, value, state) in expect {
        let row = find(&model, id);
        assert_eq!(row.value, value, "{id:?}");
        assert_eq!(row.state, state, "{id:?}");
        assert_eq!(row.status, None, "{id:?}");
    }
}

#[test]
fn every_install_kind_has_its_own_words() {
    use transitus_update::MsiScope;
    let kinds = [
        (
            InstallKind::Msi {
                scope: MsiScope::PerUser,
            },
            "Per-user MSI install",
        ),
        (
            InstallKind::Msi {
                scope: MsiScope::PerMachine,
            },
            "Per-machine MSI install",
        ),
        (InstallKind::PortableZip, "Portable"),
        (InstallKind::PortableTarball, "Portable"),
        (
            InstallKind::AppImage {
                image: PathBuf::from("/opt/Transitus.AppImage"),
            },
            "AppImage",
        ),
        (InstallKind::Deb, "Debian package"),
        (InstallKind::Flatpak, "Flatpak"),
        (InstallKind::Unknown, "Not updatable"),
    ];
    let (mut model, _dir) = model_with(LockedFields::default());
    for (kind, words) in kinds {
        model.set_updates(UpdateInfo::new(
            "1.0.0".to_owned(),
            Some(kind.clone()),
            None,
            &UpdateStatus::UpToDate,
        ));
        assert_eq!(
            find(&model, RowId::UpdateInstallType).value,
            words,
            "{kind:?}"
        );
    }
    model.set_updates(UpdateInfo::unavailable());
    assert_eq!(
        find(&model, RowId::UpdateInstallType).value,
        "Not updatable",
        "no service, no install type"
    );
}

#[test]
fn the_user_can_switch_background_checks_off_and_on_and_it_persists() {
    let (mut model, dir) = saving_model();

    model.update(Message::UpdateChecksToggled(false));

    assert!(model.save_error.is_none());
    assert!(!model.effective().background_checks);
    assert_eq!(find(&model, RowId::UpdateChecks).value, "Off");
    let reloaded = SettingsModel::load(dir.path());
    assert!(!reloaded.effective().background_checks, "reached the disk");
    assert!(reloaded.effective().updates_enabled, "not the kill switch");

    model.update(Message::UpdateChecksToggled(true));

    assert!(
        SettingsModel::load(dir.path())
            .effective()
            .background_checks
    );
}

#[test]
fn the_title_bar_row_saves_the_choice_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::TitleBar);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(
        row.value,
        strings::title_bar_label(TitleBarStyle::Custom),
        "the default"
    );

    model.update(Message::TitleBarSelected(TitleBarStyle::Native));

    assert_eq!(model.effective().title_bar, TitleBarStyle::Native);
    assert_eq!(
        find(&model, RowId::TitleBar).value,
        strings::title_bar_label(TitleBarStyle::Native)
    );
    assert_eq!(
        SettingsModel::load(dir.path()).effective().title_bar,
        TitleBarStyle::Native,
        "reached the disk"
    );
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(find(&all_locked, RowId::TitleBar).state, RowState::Editable);
}

#[test]
fn the_script_folder_row_saves_the_typed_path_and_empty_or_default_restores_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::ScriptLibraryDir);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Default");
    assert_eq!(model.effective().script_library_dir, None);
    let library = dir.path().join("my scripts");

    model.update(Message::ScriptLibraryEdited(format!(
        "  {}  ",
        library.display()
    )));
    model.update(Message::ScriptLibrarySubmitted);

    assert_eq!(model.effective().script_library_dir, Some(library.clone()));
    assert_eq!(
        find(&model, RowId::ScriptLibraryDir).value,
        library.display().to_string()
    );
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .script_library_dir,
        Some(library.clone()),
        "reached the disk"
    );

    for restore in ["", "  ", "Default", "default"] {
        model.update(Message::ScriptLibraryEdited(library.display().to_string()));
        model.update(Message::ScriptLibrarySubmitted);
        assert!(model.effective().script_library_dir.is_some());
        model.update(Message::ScriptLibraryEdited(restore.to_owned()));
        model.update(Message::ScriptLibrarySubmitted);
        assert_eq!(model.effective().script_library_dir, None, "{restore:?}");
        assert_eq!(find(&model, RowId::ScriptLibraryDir).value, "Default");
    }
    let (all_locked, _dir) = model_with(LockedFields {
        theme: true,
        window_mode: true,
        ..LockedFields::default()
    });
    assert_eq!(
        find(&all_locked, RowId::ScriptLibraryDir).state,
        RowState::Editable,
        "no policy governs it"
    );
}

#[test]
fn a_relative_script_folder_is_reported_in_the_issues_line_and_not_used() {
    let (mut model, _dir) = saving_model();

    model.update(Message::ScriptLibraryEdited("scripts/mine".to_owned()));
    model.update(Message::ScriptLibrarySubmitted);

    let ours: Vec<_> = model
        .settings_issues()
        .filter(|issue| issue.key == "script_library_dir")
        .collect();
    assert_eq!(ours.len(), 1, "{:?}", model.policy_issues);
    assert!(ours[0].reason.contains("not an absolute path"));
    assert!(model.is_shown(SettingsSection::SettingsIssues));
    let paths = portable_library_paths();
    assert_eq!(
        model.effective().script_library_root(&paths),
        paths.scripts_dir(),
        "the default folder is used"
    );
}

fn portable_library_paths() -> AppPaths {
    crate::test_support::PortableDir::new().paths()
}

#[test]
fn browsing_asks_the_app_for_the_folder_dialog_and_the_answer_sets_the_path() {
    let (mut model, dir) = saving_model();
    let library = dir.path().join("picked");

    model.update(Message::ScriptLibraryBrowse);
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::PickScriptLibrary(None)]
    );

    model.update(Message::ScriptLibraryEdited(library.display().to_string()));
    model.update(Message::ScriptLibraryBrowse);
    assert_eq!(
        model.take_requests(),
        [SettingsRequest::PickScriptLibrary(Some(library.clone()))],
        "the dialog starts at the typed folder"
    );
    assert_eq!(
        model.effective().script_library_dir,
        None,
        "browsing alone saves nothing"
    );

    model.update(Message::ScriptLibraryPicked(None));
    assert_eq!(model.effective().script_library_dir, None, "cancelled");

    let chosen = dir.path().join("chosen");
    model.update(Message::ScriptLibraryPicked(Some(chosen.clone())));
    assert_eq!(model.effective().script_library_dir, Some(chosen.clone()));
    assert_eq!(model.script_library_draft, chosen.display().to_string());
    assert_eq!(
        SettingsModel::load(dir.path())
            .effective()
            .script_library_dir,
        Some(chosen)
    );
}
