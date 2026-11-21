use super::*;
use crate::widgets::icon::Icon;
use transitus_core::settings::SshHostKeySettings;

/// An absolute PKCS#11 module path on this platform.
const MODULE: &str = if cfg!(windows) {
    r"C:\OpenSC\opensc-pkcs11.dll"
} else {
    "/opt/module.so"
};

fn model_with(locked: LockedFields) -> (SettingsModel, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let model = SettingsModel::from_resolved(
        dir.path().to_owned(),
        resolve_defaults(),
        locked,
        Vec::new(),
    );
    (model, dir)
}

fn find(model: &SettingsModel, id: RowId) -> Row {
    model.rows().into_iter().find(|r| r.id == id).expect("row")
}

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

    let model = SettingsModel::load(dir.path());

    assert!(model.load_error.is_some());
    for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
        assert_eq!(find(&model, id).state, RowState::Fixed, "{id:?}");
    }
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
        all_enabled - 1,
        "the theme in use has no Use button to press"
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

// ---- Updates section ----

fn idle_info() -> UpdateInfo {
    UpdateInfo::new(
        "1.2.3".to_owned(),
        Some(InstallKind::PortableZip),
        None,
        &UpdateStatus::Idle { last_check: None },
    )
}

/// A model that saves into a fresh directory, with an idle update service.
fn saving_model() -> (SettingsModel, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut model = SettingsModel::load(dir.path());
    model.set_updates(idle_info());
    (model, dir)
}

fn update_ids(model: &SettingsModel) -> Vec<RowId> {
    model
        .rows()
        .into_iter()
        .map(|r| r.id)
        .filter(|id| RowId::UPDATES.contains(id))
        .collect()
}

fn settings_file_exists(dir: &tempfile::TempDir) -> bool {
    dir.path().join(settings::SETTINGS_FILE_NAME).exists()
}

fn at(secs: u64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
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
    let exe = tempfile::tempdir().expect("tempdir");
    std::fs::write(exe.path().join("portable"), b"").expect("marker");
    AppPaths::resolve_from(exe.path()).expect("paths")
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

#[test]
fn the_connect_bar_chord_row_saves_each_value_and_no_policy_locks_it() {
    let (mut model, dir) = saving_model();
    let row = find(&model, RowId::ConnectBarChord);
    assert_eq!(row.state, RowState::Editable);
    assert_eq!(row.value, "Alt+R", "the default");
    assert!(
        RowId::ConnectBarChord
            .description()
            .is_some_and(|text| text.contains("Off gives Alt+R to terminals and remote tabs")),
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
fn the_logging_page_holds_the_level_and_the_session_log_rows() {
    let rows = SettingsSection::Logging.scopes()[0].rows;
    assert_eq!(
        rows,
        [
            RowId::LogLevel,
            RowId::SessionLogRetention,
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

    assert_eq!(model.tooltip_draft, "400");
    assert!(!model.tooltip_invalid);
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

    assert_eq!(model.connect_confirm_draft, "40");
    assert!(!model.connect_confirm_invalid);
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
        model.connect_confirm_draft, "3",
        "the draft shows the policy value"
    );

    model.update(Message::ConnectConfirmEdited("9".to_owned()));
    model.update(Message::ConnectConfirmSubmitted);
    model.apply(Edit::ConnectConfirm(9));

    assert_eq!(model.connect_confirm_draft, "3");
    assert!(!model.connect_confirm_invalid);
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
        "Strict escapes",
        "Automation API",
        "Send line ending",
        "Confirm send above",
        "Confirm new hosts",
        "Strict KEX",
        "Legacy host keys",
        "Vault idle lock",
        "Delete logs older than",
    ] {
        assert!(labels.contains(&label), "{label}");
    }
    for label in &labels {
        assert!(label.chars().count() <= 24, "{label} is too long");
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
            strings::DESC_WINDOW_MODE,
            strings::DESC_TITLE_BAR,
            strings::DESC_TOOLTIP_DELAY,
            strings::DESC_CONNECT_BAR_CHORD,
            strings::DESC_GRAPHICS_BACKEND,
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
    assert_eq!(find(&model, RowId::Pkcs11Module).description, None);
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

fn sent_by(ending: LineEnding, threshold: usize) -> SendDefaults {
    SendDefaults { ending, threshold }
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
            RowId::DrawerOpenOn,
            RowId::FolderState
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
    assert_eq!(RowId::TABS, [RowId::CloseTabOnDisconnect]);
    assert!(listed.contains(&RowId::CloseTabOnDisconnect));
    assert_eq!(
        RowId::HISTORY,
        [RowId::HistoryMax, RowId::HistoryClearOnExit]
    );
    for row in RowId::HISTORY {
        assert!(listed.contains(&row), "{row:?}");
    }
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
fn only_the_panels_appearance_and_protocols_pages_have_more_than_one_card() {
    let (model, _dir) = saving_model();

    for section in SettingsSection::ALL.iter().copied() {
        assert_eq!(
            !model
                .more_cards(section, &ThemeCatalog::builtin())
                .is_empty(),
            matches!(
                section,
                SettingsSection::Panels | SettingsSection::Appearance | SettingsSection::Protocols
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
    use chrono::FixedOffset;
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
    let india = FixedOffset::east_opt(5 * 3600 + 1800).expect("offset");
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

fn issue() -> PolicyIssue {
    PolicyIssue {
        source: "registry".to_owned(),
        key: "Theme".to_owned(),
        value: "Neon".to_owned(),
        reason: "unknown".to_owned(),
    }
}

/// The section titles of the list, in order.
fn listed(model: &SettingsModel) -> Vec<&'static str> {
    model.sections().iter().map(|s| s.title()).collect()
}

const LISTED_TITLES: [&str; 11] = [
    strings::SECTION_APPEARANCE,
    strings::SECTION_AUTOMATION,
    strings::SECTION_VAULT,
    strings::SECTION_FILE_SYSTEM,
    strings::SECTION_IMPORT_EXPORT,
    strings::SECTION_LOGGING,
    strings::SECTION_NETWORK,
    strings::SECTION_PANELS,
    strings::SECTION_PROTOCOLS,
    strings::SECTION_UPDATES,
    strings::SECTION_ABOUT,
];

#[test]
fn the_sections_after_the_problem_entries_are_alphabetical_and_about_is_last() {
    let titles: Vec<String> = SettingsSection::ALL
        .iter()
        .filter(|section| {
            !matches!(
                section,
                SettingsSection::PolicyIssues
                    | SettingsSection::SettingsIssues
                    | SettingsSection::About
            )
        })
        .map(|section| section.title().to_lowercase())
        .collect();
    let mut sorted = titles.clone();
    sorted.sort();

    assert_eq!(titles, sorted);
    assert_eq!(
        &SettingsSection::ALL[..2],
        [
            SettingsSection::PolicyIssues,
            SettingsSection::SettingsIssues
        ],
        "the problem entries stay on top"
    );
    assert_eq!(SettingsSection::ALL.last(), Some(&SettingsSection::About));
    assert_eq!(
        SettingsSection::first(false, false),
        SettingsSection::Appearance,
        "About is not the page the screen opens on"
    );
}

#[test]
fn the_list_names_the_sections_in_order_and_shows_policy_problems_first_only_when_present() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert_eq!(listed(&model), LISTED_TITLES);

    model.policy_issues.push(issue());

    let mut expected = vec![strings::SECTION_POLICY_ISSUES];
    expected.extend(LISTED_TITLES);
    assert_eq!(listed(&model), expected);
}

/// Every text the section list shows, in tree order.
fn list_texts(model: &SettingsModel) -> Vec<String> {
    view_texts(model.section_list())
}

/// Every text `view` shows, in tree order.
fn view_texts(view: Element<'_, Message>) -> Vec<String> {
    use crate::panels::focus_probe::Probe;
    use iced::Rectangle;
    use iced::advanced::widget::Operation;

    #[derive(Default)]
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    let mut shown = Texts::default();
    Probe::new(view).operate(&mut shown);
    shown.0
}

#[test]
fn the_policy_problems_entry_leads_with_the_warning_icon_and_not_the_text_character() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let glyph = Icon::TriangleAlert.glyph().to_string();

    let quiet = list_texts(&model);
    assert!(!quiet.contains(&glyph));
    assert!(
        !quiet
            .iter()
            .any(|t| t.contains(strings::SECTION_POLICY_ISSUES))
    );

    model.policy_issues.push(issue());

    let shown = list_texts(&model);
    let title = shown
        .iter()
        .position(|t| t == strings::SECTION_POLICY_ISSUES)
        .expect("the entry's title");
    assert_eq!(shown[title - 1], glyph, "the icon leads the title");
    assert_eq!(shown.iter().filter(|t| **t == glyph).count(), 1);
    assert!(!shown.iter().any(|t| t.contains('\u{26A0}')));
}

#[test]
fn every_section_renders_exactly_its_own_card() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());
    let mut themes = ThemeCatalog::builtin();
    themes.errors.push(crate::theme::ThemeLoadError {
        path: PathBuf::from("broken.toml"),
        error: crate::theme::ThemeError::EmptyName,
    });

    for section in model.sections() {
        let card = model.card(section).expect("a listed section");
        let expected = match section {
            SettingsSection::Protocols => strings::SECTION_PROTOCOL_DEFAULTS,
            other => other.title(),
        };
        assert_eq!(card.title(), expected);
    }
    let titles: std::collections::HashSet<_> =
        SettingsSection::ALL.iter().map(|s| s.title()).collect();
    assert_eq!(titles.len(), SettingsSection::ALL.len(), "titles differ");
}

#[test]
fn the_policy_problems_card_exists_only_while_there_are_problems() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert!(model.card(SettingsSection::PolicyIssues).is_none());

    model.policy_issues.push(issue());

    assert!(model.card(SettingsSection::PolicyIssues).is_some());
}

#[test]
fn the_screen_opens_on_appearance_or_on_the_policy_problems() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert_eq!(model.selected, SettingsSection::Appearance);

    let with_issues = SettingsModel::from_resolved(
        model.config_dir.clone(),
        resolve_defaults(),
        LockedFields::default(),
        vec![issue()],
    );
    assert_eq!(with_issues.selected, SettingsSection::PolicyIssues);

    // The problems go away on a reload: the list no longer offers the selected section.
    model.policy_issues.push(issue());
    model.update(Message::SectionSelected(SettingsSection::PolicyIssues));
    assert_eq!(model.selected, SettingsSection::PolicyIssues);
    model.update(Message::ThemeSelected(ThemeChoice::Light));
    assert_eq!(model.selected, SettingsSection::Appearance);
}

#[test]
fn choosing_a_section_selects_it_and_a_hidden_section_cannot_be_chosen() {
    let (mut model, _dir) = model_with(LockedFields::default());

    model.update(Message::SectionSelected(SettingsSection::Updates));
    assert_eq!(model.selected, SettingsSection::Updates);

    model.update(Message::SectionSelected(SettingsSection::PolicyIssues));
    assert_eq!(model.selected, SettingsSection::Updates, "no problems");
}

#[test]
fn up_and_down_move_one_entry_and_stop_at_the_ends() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let shown = model.sections();

    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, shown[0], "the top does not wrap");

    for section in &shown[1..] {
        model.update(Message::SectionStepped(ArrowKey::Down));
        assert_eq!(model.selected, *section);
    }
    model.update(Message::SectionStepped(ArrowKey::Down));
    assert_eq!(model.selected, *shown.last().expect("sections"));
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, shown[shown.len() - 2]);
}

fn search(model: &mut SettingsModel, text: &str) {
    model.update(Message::SearchChanged(text.to_owned()));
}

#[test]
fn a_search_hides_the_sections_without_a_match_and_clearing_restores_them() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let all = model.sections();

    search(&mut model, "tooltip");
    assert_eq!(model.sections(), [SettingsSection::Appearance]);
    let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [RowId::TooltipDelay],
        "the card keeps only the matching row"
    );

    search(&mut model, "no such setting anywhere");
    assert!(model.sections().is_empty());

    model.update(Message::SearchCleared);
    assert_eq!(model.sections(), all);
    assert!(!model.filter.is_active());
    assert_eq!(
        model
            .scope_rows(&SettingsSection::Appearance.scopes()[0])
            .len(),
        SettingsSection::Appearance.scopes()[0].rows.len()
    );
}

#[test]
fn a_search_moves_the_selection_to_the_first_listed_section() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SectionSelected(SettingsSection::Updates));

    search(&mut model, "idle");
    assert_eq!(model.sections(), [SettingsSection::Vault]);
    assert_eq!(model.selected, SettingsSection::Vault);

    search(&mut model, "no such setting anywhere");
    assert_eq!(model.selected, SettingsSection::Vault, "nothing to move to");
    model.update(Message::SectionStepped(ArrowKey::Down));
    assert_eq!(
        model.selected,
        SettingsSection::Vault,
        "stepping an empty list"
    );
}

#[test]
fn arrow_keys_step_through_the_filtered_list_only() {
    let (mut model, _dir) = model_with(LockedFields::default());
    search(&mut model, "window");
    let listed = model.sections();
    assert!(listed.len() >= 2 && listed.len() < SettingsSection::ALL.len());
    assert_eq!(model.selected, listed[0]);

    model.update(Message::SearchStepped(ArrowKey::Down));
    assert_eq!(model.selected, listed[1]);
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, listed[0]);
    for _ in 0..listed.len() + 2 {
        model.update(Message::SectionStepped(ArrowKey::Down));
    }
    assert_eq!(model.selected, *listed.last().expect("listed"));
}

#[test]
fn a_search_matches_the_value_a_row_shows() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.effective.tooltip_delay_ms = 4321;
    let row = find(&model, RowId::TooltipDelay);
    assert!(row.value.contains("4321"));
    assert!(!row.label.contains("4321") && !row.description.unwrap_or_default().contains("4321"));

    search(&mut model, "4321");

    assert_eq!(model.sections(), [SettingsSection::Appearance]);
    let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, RowId::TooltipDelay);
}

#[test]
fn the_graphics_backend_row_is_found_by_the_backend_name() {
    let (mut model, _dir) = model_with(LockedFields::default());

    search(&mut model, "direct3d");

    assert!(model.sections().contains(&SettingsSection::Appearance));
    let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
    assert!(rows.iter().any(|row| row.id == RowId::GraphicsBackend));
}

#[test]
fn cards_without_rows_match_their_keywords() {
    let (mut model, _dir) = model_with(LockedFields::default());
    for (query, section) in [
        ("palette", SettingsSection::Appearance),
        ("backup", SettingsSection::ImportExport),
        ("licence", SettingsSection::About),
        ("telnet", SettingsSection::Protocols),
        ("portable", SettingsSection::FileSystem),
    ] {
        search(&mut model, query);
        assert!(
            model.sections().contains(&section),
            "{query} should list {section:?}"
        );
    }
    search(&mut model, "reopen");
    assert!(model.sections().contains(&SettingsSection::Appearance));
    assert_eq!(
        model
            .more_cards(SettingsSection::Appearance, &ThemeCatalog::builtin())
            .len(),
        1
    );
    assert!(
        model.card(SettingsSection::Appearance).is_none(),
        "the first card has no match of its own"
    );
}

#[test]
fn a_search_for_a_row_of_the_protocols_page_shows_only_its_card() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let themes = ThemeCatalog::builtin();
    for (query, title) in [
        ("legacy host", strings::SECTION_SSH_HOST_KEYS),
        ("pkcs", strings::SECTION_SMART_CARD),
        ("hyperlinks", strings::SECTION_SECURITY),
    ] {
        search(&mut model, query);
        assert!(
            model.sections().contains(&SettingsSection::Protocols),
            "{query}"
        );
        assert!(
            model.card(SettingsSection::Protocols).is_none(),
            "{query}: the Protocol defaults card has no match"
        );
        let cards = model.more_cards(SettingsSection::Protocols, &themes);
        assert_eq!(
            cards.iter().map(SectionCard::title).collect::<Vec<_>>(),
            [title],
            "{query}"
        );
    }
}

#[test]
fn every_row_belongs_to_a_section_and_the_search_is_not_a_setting() {
    let (model, _dir) = model_with(LockedFields::default());
    for row in model.rows() {
        assert!(
            SettingsSection::of(row.id).is_some(),
            "{:?} is on no page",
            row.id
        );
    }
    assert_eq!(
        SettingsSection::of(RowId::GraphicsBackend),
        Some(SettingsSection::Appearance)
    );
    assert_eq!(
        SettingsSection::of(RowId::SendLineEnding),
        Some(SettingsSection::Panels)
    );
}

#[test]
fn the_problem_sections_are_searched_by_their_text() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());

    search(&mut model, "neon");
    assert_eq!(model.sections(), [SettingsSection::PolicyIssues]);

    search(&mut model, "no such setting anywhere");
    assert!(!model.sections().contains(&SettingsSection::PolicyIssues));
}

#[test]
fn stepping_up_from_appearance_stays_put_when_problems_are_hidden_and_reaches_them_when_shown() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, SettingsSection::Appearance);

    model.policy_issues.push(issue());
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, SettingsSection::PolicyIssues);
}

#[test]
fn the_view_builds_for_every_section_with_errors_and_problems() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());
    model.load_error = Some("unreadable".to_owned());
    model.save_error = Some("disk full".to_owned());
    let themes = ThemeCatalog::builtin();

    for section in model.sections() {
        model.selected = section;
        drop(model.view(&themes));
    }
}

#[test]
fn the_selected_entry_alone_carries_the_marker_and_the_list_has_one_entry_per_section() {
    use crate::widgets::selection_cue::{Shape, probe::flags};

    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());
    let themes = ThemeCatalog::builtin();

    for section in model.sections() {
        model.selected = section;
        let marks = flags(model.view(&themes), Shape::Marker);
        assert_eq!(marks.len(), model.sections().len(), "{section:?}");
        let at = model.sections().iter().position(|s| *s == section);
        assert_eq!(
            marks.iter().position(|selected| *selected),
            at,
            "{section:?}"
        );
        assert_eq!(marks.iter().filter(|selected| **selected).count(), 1);
    }
}

#[test]
fn a_card_is_a_raised_bordered_block_whose_secondary_text_keeps_its_contrast_floor() {
    use crate::contrast::Floors;
    use crate::theme::Derived;

    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let card = style::card(&theme);
        assert_eq!(card.border.width, style::BORDER, "{}", app_theme.id);
        assert_eq!(
            card.border.color,
            Derived::border(&theme),
            "{}",
            app_theme.id
        );
        assert_eq!(
            card.border.radius,
            style::RADIUS_MD.into(),
            "{}",
            app_theme.id
        );

        let fill = match card.background {
            Some(iced::Background::Color(color)) => color,
            Some(other) => panic!("{}: unexpected fill {other:?}", app_theme.id),
            None => theme.palette().background,
        };
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };
        let ratio = Derived::secondary_text(&theme).relative_contrast(fill);
        assert!(
            ratio >= floors.text,
            "{}: secondary text on the card is {ratio:.2} < {:.2}",
            app_theme.id,
            floors.text
        );
    }
}

#[test]
fn a_section_title_bar_keeps_body_text_above_the_text_floor() {
    use crate::contrast::Floors;
    use crate::theme::Derived;

    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };
        let bar = Derived::section_title(&theme);
        let ratio = bar.weakest_ratio();
        assert!(
            ratio >= floors.text,
            "{}: text on the title bar is {ratio:.2} < {:.2}",
            app_theme.id,
            floors.text
        );
        assert_ne!(
            bar.effective()[0],
            Derived::raised_fill(&theme),
            "{}: the title bar is not colored",
            app_theme.id
        );
    }
}

/// A rendered section card with nothing in it, 400 px wide.
fn rendered_card(theme: &iced::Theme) -> crate::panels::row_cues::paint::Image {
    crate::panels::row_cues::paint::render(
        SectionCard::<Message>::new(strings::SECTION_UPDATES).into_element(),
        theme,
        iced::Size::new(400, 120),
        theme.palette().background,
    )
}

/// The row of the divider under the title bar: the first row at x = 20 in the border color.
fn title_bar_end(image: &crate::panels::row_cues::paint::Image, theme: &iced::Theme) -> u32 {
    use crate::panels::row_cues::paint::rgb8;
    use crate::theme::Derived;

    (4..60)
        .find(|&y| image.rgb(20, y) == rgb8(Derived::border(theme)))
        .expect("the bar ends")
}

fn builtin_theme(id: &str) -> iced::Theme {
    ThemeCatalog::builtin()
        .themes()
        .iter()
        .find(|t| t.id == id)
        .expect("the theme")
        .iced()
}

#[test]
fn a_section_title_is_centered_in_its_bar() {
    let theme = builtin_theme("dark");
    let image = rendered_card(&theme);
    let (mut left, mut right) = (u32::MAX, 0);
    // A vertical gradient is constant along a row, so ink is whatever differs from the
    // pixel at the left edge of the same row.
    for y in 4..title_bar_end(&image, &theme) {
        for x in 4..396 {
            if image.rgb(x, y) != image.rgb(6, y) {
                left = left.min(x);
                right = right.max(x);
            }
        }
    }
    assert!(left < right, "the title was not drawn");
    let (margin_left, margin_right) = (left, 399 - right);
    assert!(
        margin_left.abs_diff(margin_right) <= 2,
        "title margins {margin_left} and {margin_right}"
    );
}

#[test]
fn a_section_title_bar_is_closed_by_a_divider_in_the_border_color() {
    use crate::panels::row_cues::paint::rgb8;
    use crate::theme::Derived;

    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let image = rendered_card(&theme);
        let end = title_bar_end(&image, &theme);
        assert_ne!(
            image.rgb(20, end - 1),
            rgb8(Derived::border(&theme)),
            "{}: the row above the divider is not the bar",
            app_theme.id
        );
        assert_ne!(
            image.rgb(20, end + 1),
            rgb8(Derived::border(&theme)),
            "{}: the divider is thicker than one row",
            app_theme.id
        );
    }
}

#[test]
fn a_section_title_bar_fades_from_the_start_glass_at_the_top_to_the_end_glass_at_the_bottom() {
    use crate::panels::row_cues::paint::rgb8;
    use crate::theme::Derived;

    for id in ["dark", "light", "high-contrast-dark", "high-contrast-light"] {
        let theme = builtin_theme(id);
        let image = rendered_card(&theme);
        let [top, _, bottom] = Derived::section_title(&theme).effective().map(rgb8);
        let first = image.rgb(6, 1);
        let last = image.rgb(6, title_bar_end(&image, &theme) - 1);
        let near = |a: [u8; 3], b: [u8; 3]| a.iter().zip(b).all(|(a, b)| a.abs_diff(b) <= 6);
        assert_ne!(first, last, "{id}: the bar is flat");
        assert!(near(first, top), "{id}: top row {first:?} is not {top:?}");
        assert!(
            near(last, bottom),
            "{id}: bottom row {last:?} is not {bottom:?}"
        );
    }
}

/// The Network section: the app-wide proxy rows, their validation and the admin lock.
mod network {
    use transitus_core::settings::ProxyConfig;

    use super::*;
    use crate::dialogs::session_editor::ErrorKind;

    fn proxy_ids(model: &SettingsModel) -> Vec<RowId> {
        model
            .rows()
            .into_iter()
            .map(|r| r.id)
            .filter(|id| RowId::PROXY.contains(id))
            .collect()
    }

    fn proxy_row(model: &SettingsModel, id: RowId) -> Row {
        find(model, id)
    }

    fn type_into(model: &mut SettingsModel, host: &str, port: &str, user: &str) {
        model.update(Message::ProxyHostEdited(host.to_owned()));
        model.update(Message::ProxyPortEdited(port.to_owned()));
        model.update(Message::ProxyUserEdited(user.to_owned()));
    }

    fn vault_entry(label: &str) -> (CredentialRef, CredentialName) {
        let id = CredentialRef::random();
        (id, CredentialName::new(id, Some(label.to_owned())))
    }

    fn locked_with(proxy: ProxyMode) -> (SettingsModel, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut effective = resolve_defaults();
        effective.proxy = proxy;
        let model = SettingsModel::from_resolved(
            dir.path().to_owned(),
            effective,
            LockedFields {
                proxy: true,
                ..LockedFields::default()
            },
            Vec::new(),
        );
        (model, dir)
    }

    #[test]
    fn the_card_lists_only_the_mode_while_the_proxy_is_the_system_one() {
        let (model, _dir) = model_with(LockedFields::default());

        assert_eq!(proxy_ids(&model), [RowId::ProxyMode]);
        let mode = proxy_row(&model, RowId::ProxyMode);
        assert_eq!(mode.value, strings::PROXY_MODE_SYSTEM);
        assert_eq!(mode.state, RowState::Editable);
        assert!(mode.description.is_some());
    }

    #[test]
    fn choosing_custom_lists_the_fields_and_saves_nothing_until_applied() {
        let (mut model, dir) = model_with(LockedFields::default());

        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));

        assert_eq!(
            proxy_ids(&model),
            [
                RowId::ProxyMode,
                RowId::ProxyKind,
                RowId::ProxyHost,
                RowId::ProxyPort,
                RowId::ProxyUser,
                RowId::ProxyCredential,
                RowId::ProxyApply,
            ]
        );
        assert_eq!(
            proxy_row(&model, RowId::ProxyPort).value,
            "8080",
            "the HTTP default"
        );
        assert_eq!(model.effective().proxy, ProxyMode::System);
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn applying_a_custom_http_proxy_saves_it_and_it_reaches_the_effective_settings() {
        let (mut model, dir) = model_with(LockedFields::default());
        let (credential, entry) = vault_entry("proxy login");
        model.set_credentials(vec![entry]);
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        type_into(&mut model, " proxy.corp ", "3128", "svc");
        model.update(Message::ProxyCredentialSelected(Some(credential)));

        model.update(Message::ProxyApplied);

        assert_eq!(
            model.effective().proxy,
            ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.corp".into(),
                port: 3128,
                credential: Some(credential),
                username: Some("svc".into()),
                socks_version: SocksVersion::V5,
            })
        );
        assert!(settings_file_exists(&dir));
        assert_eq!(
            proxy_row(&model, RowId::ProxyCredential).value,
            "proxy login"
        );
        // The saved file loads back to the same proxy.
        let (reloaded, _, issues) = settings::load_effective(dir.path()).expect("load");
        assert_eq!(reloaded.proxy, model.effective().proxy);
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn a_socks5_proxy_takes_a_version_and_socks4_has_no_credential() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let (credential, entry) = vault_entry("proxy login");
        model.set_credentials(vec![entry]);
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        model.update(Message::ProxyKindSelected(ProxyKind::Socks));

        assert!(proxy_ids(&model).contains(&RowId::ProxyVersion));
        assert_eq!(
            proxy_row(&model, RowId::ProxyPort).value,
            "1080",
            "the port follows the SOCKS default"
        );
        assert_eq!(
            proxy_row(&model, RowId::ProxyVersion).value,
            strings::socks_version_label(SocksVersion::V5)
        );

        type_into(&mut model, "gate.corp", "1080", "");
        model.update(Message::ProxyCredentialSelected(Some(credential)));
        model.update(Message::ProxyApplied);
        let ProxyMode::Custom(saved) = model.effective().proxy.clone() else {
            panic!("a custom proxy: {:?}", model.effective().proxy);
        };
        assert_eq!(
            (saved.kind, saved.socks_version, saved.credential),
            (ProxyKind::Socks, SocksVersion::V5, Some(credential))
        );

        for version in [SocksVersion::V4a, SocksVersion::V4] {
            model.update(Message::ProxyVersionSelected(version));
            assert!(!proxy_ids(&model).contains(&RowId::ProxyCredential));
            // A credential cannot be added back to a proxy that sends no password.
            model.update(Message::ProxyCredentialSelected(Some(credential)));
            type_into(&mut model, "gate.corp", "1080", "svc");
            model.update(Message::ProxyApplied);
            let ProxyMode::Custom(saved) = model.effective().proxy.clone() else {
                panic!("a custom proxy");
            };
            assert_eq!(
                (
                    saved.socks_version,
                    saved.credential,
                    saved.username.as_deref()
                ),
                (version, None, Some("svc")),
                "{version:?}"
            );
        }
    }

    #[test]
    fn each_validation_error_shows_on_its_row_and_nothing_is_saved() {
        let (mut model, dir) = model_with(LockedFields::default());
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        let status = |model: &SettingsModel, id| proxy_row(model, id).status;
        let cases = [
            ("", "8080", "", RowId::ProxyHost, ErrorKind::ProxyHostEmpty),
            (
                "a b",
                "8080",
                "",
                RowId::ProxyHost,
                ErrorKind::ProxyHostInvalid,
            ),
            (
                "p.corp",
                "0",
                "",
                RowId::ProxyPort,
                ErrorKind::ProxyPortInvalid,
            ),
            (
                "p.corp",
                "x",
                "",
                RowId::ProxyPort,
                ErrorKind::ProxyPortInvalid,
            ),
            (
                "p.corp",
                "65536",
                "",
                RowId::ProxyPort,
                ErrorKind::ProxyPortInvalid,
            ),
            (
                "p.corp",
                "",
                "",
                RowId::ProxyPort,
                ErrorKind::ProxyPortInvalid,
            ),
            (
                "p.corp",
                "8080",
                &"a".repeat(256),
                RowId::ProxyUser,
                ErrorKind::ProxyUserInvalid,
            ),
            (
                "p.corp",
                "8080",
                "bad\nname",
                RowId::ProxyUser,
                ErrorKind::ProxyUserInvalid,
            ),
        ];
        for (host, port, user, row, kind) in cases {
            type_into(&mut model, host, port, user);

            model.update(Message::ProxyApplied);

            assert_eq!(
                status(&model, row),
                Some(strings::form_error(kind)),
                "{host:?} {port:?} {user:?}"
            );
            assert_eq!(model.effective().proxy, ProxyMode::System);
            assert!(!settings_file_exists(&dir));
        }

        // Fixing the field clears its message at once.
        type_into(&mut model, "p.corp", "8080", "svc");
        assert_eq!(status(&model, RowId::ProxyUser), None);
        assert_eq!(status(&model, RowId::ProxyHost), None);
        model.update(Message::ProxyApplied);
        assert!(matches!(model.effective().proxy, ProxyMode::Custom(_)));
    }

    #[test]
    fn system_is_saved_at_once_and_the_typed_fields_come_back_with_custom() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        type_into(&mut model, "proxy.corp", "3128", "svc");
        model.update(Message::ProxyApplied);
        assert!(matches!(model.effective().proxy, ProxyMode::Custom(_)));

        model.update(Message::ProxyModeSelected(ProxyModeChoice::System));

        assert_eq!(model.effective().proxy, ProxyMode::System);
        assert_eq!(proxy_ids(&model), [RowId::ProxyMode]);
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        assert_eq!(proxy_row(&model, RowId::ProxyHost).value, "proxy.corp");
        assert_eq!(proxy_row(&model, RowId::ProxyUser).value, "svc");
    }

    #[test]
    fn a_proxy_being_typed_survives_an_unrelated_save() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        type_into(&mut model, "typed.corp", "3128", "");

        model.update(Message::ThemeSelected(ThemeChoice::Light));

        assert_eq!(proxy_row(&model, RowId::ProxyHost).value, "typed.corp");
        assert_eq!(model.effective().proxy, ProxyMode::System);
    }

    #[test]
    fn a_credential_the_vault_does_not_list_stays_selected() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        let gone = CredentialRef::random();
        model.update(Message::ProxyCredentialSelected(Some(gone)));

        assert_eq!(
            proxy_row(&model, RowId::ProxyCredential).value,
            strings::credential_unavailable_label(gone)
        );
    }

    #[test]
    fn a_locked_proxy_locks_every_row_and_ignores_every_edit() {
        let custom = ProxyConfig {
            kind: ProxyKind::Socks,
            host: "policy.corp".into(),
            port: 1080,
            credential: None,
            username: Some("svc".into()),
            socks_version: SocksVersion::V4a,
        };
        for start in [ProxyMode::System, ProxyMode::Custom(custom)] {
            let (mut model, dir) = locked_with(start.clone());
            let rows: Vec<_> = model
                .rows()
                .into_iter()
                .filter(|r| RowId::PROXY.contains(&r.id))
                .collect();
            assert!(!rows.is_empty());
            for row in &rows {
                assert_eq!(row.state, RowState::AdminLocked, "{:?}", row.id);
                assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{:?}", row.id);
            }
            let before = proxy_ids(&model);

            for message in [
                Message::ProxyModeSelected(ProxyModeChoice::System),
                Message::ProxyModeSelected(ProxyModeChoice::Custom),
                Message::ProxyKindSelected(ProxyKind::Http),
                Message::ProxyVersionSelected(SocksVersion::V5),
                Message::ProxyHostEdited("other.corp".into()),
                Message::ProxyPortEdited("1".into()),
                Message::ProxyUserEdited("other".into()),
                Message::ProxyCredentialSelected(Some(CredentialRef::random())),
                Message::ProxyApplied,
            ] {
                model.update(message);
            }

            assert_eq!(model.effective().proxy, start);
            assert_eq!(proxy_ids(&model), before);
            assert!(!settings_file_exists(&dir));
            let _ = model.view(&ThemeCatalog::builtin());
        }
    }

    #[test]
    fn the_section_is_listed_once_in_its_alphabetical_place() {
        let (model, _dir) = model_with(LockedFields::default());

        let titles = listed(&model);

        let at = titles
            .iter()
            .position(|t| *t == strings::SECTION_NETWORK)
            .expect("listed");
        assert_eq!(titles[at - 1], strings::SECTION_LOGGING);
        assert_eq!(
            titles
                .iter()
                .filter(|t| **t == strings::SECTION_NETWORK)
                .count(),
            1
        );
    }

    fn invalid_user_proxy(dir: &Path) {
        let settings = UserSettings {
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.corp".into(),
                port: 8080,
                credential: None,
                username: Some("bad\nname".into()),
                socks_version: SocksVersion::V5,
            }),
            ..UserSettings::default()
        };
        settings::open_store(dir)
            .expect("store")
            .save(&settings)
            .expect("save");
    }

    #[test]
    fn a_bad_proxy_in_the_users_file_is_a_settings_problem_not_a_policy_problem() {
        let dir = tempfile::tempdir().expect("tempdir");
        invalid_user_proxy(dir.path());

        let mut model = SettingsModel::load(dir.path());

        let sections = listed(&model);
        assert!(
            sections.contains(&strings::SECTION_SETTINGS_ISSUES),
            "{sections:?}"
        );
        assert!(
            !sections.contains(&strings::SECTION_POLICY_ISSUES),
            "{sections:?}"
        );
        assert_eq!(model.selected, SettingsSection::SettingsIssues);
        assert!(model.card(SettingsSection::SettingsIssues).is_some());
        assert!(model.card(SettingsSection::PolicyIssues).is_none());

        // An administrator problem gets its own, earlier entry.
        model.policy_issues.push(issue());
        assert_eq!(
            listed(&model)[..2],
            [
                strings::SECTION_POLICY_ISSUES,
                strings::SECTION_SETTINGS_ISSUES
            ]
        );

        // Fixing the proxy removes the settings problem.
        model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
        type_into(&mut model, "proxy.corp", "8080", "svc");
        model.update(Message::ProxyApplied);
        assert!(!listed(&model).contains(&strings::SECTION_SETTINGS_ISSUES));
    }

    #[test]
    fn the_screen_opens_on_the_settings_problems_when_only_those_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        invalid_user_proxy(dir.path());

        let model = SettingsModel::load(dir.path());

        assert_eq!(model.selected, SettingsSection::SettingsIssues);
        assert_eq!(
            SettingsSection::first(true, true),
            SettingsSection::PolicyIssues
        );
        assert_eq!(
            SettingsSection::first(false, false),
            SettingsSection::Appearance
        );
    }
}

/// The keyboard traversal of the screen: Tab reaches the section list first, then
/// every editable control of the selected section in visual order, and each answers its own
/// keys. A control that is not focusable lowers the count and shifts every later position,
/// so this fails for it.
mod keyboard {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::panels::focus_probe::Probe;

    /// The Tab stops after the section list, per section, with every control usable and
    /// the Updates section in Notify mode.
    const CONTROLS: [(SettingsSection, usize); 11] = [
        // Theme, window mode and title bar lists, the tooltip delay field with its Apply button,
        // the connect bar shortcut list, the graphics backend list and the switch of every kind
        // of dialog window, then the interface and terminal font lists, the four size, line
        // height and spacing fields with their Apply buttons and the two bold switches, then the New custom theme button.
        (SettingsSection::Appearance, 20 + ChildKind::ALL.len()),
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
        // The log level list, the session log retention field and its Apply button, then the
        // log file name format field with its Apply and format help buttons.
        (SettingsSection::Logging, 6),
        // The proxy mode list (System) and the keepalive miss limit field with its Apply button;
        // a custom proxy adds its own fields.
        (SettingsSection::Network, 3),
        // The session list and drawer trigger lists and the folder state list, then the send
        // line ending list and the send and connect confirmation threshold fields, each with
        // its Apply button, then the close tab on disconnect switch, then the session history
        // size field with its Apply button and the clear on exit switch, then the mark
        // downloads switch, then the zoom reset switch and the minimum, maximum and percent
        // fields with their Apply buttons.
        (SettingsSection::Panels, 20),
        // The Open protocol profiles button, the three host key lists, the PKCS#11 field and its
        // Apply button, then the OSC 52 list.
        (SettingsSection::Protocols, 7),
        // The checks switch, the mode list, the Check now button and the Release notes link.
        (SettingsSection::Updates, 4),
        // The Repository, License and Release notes buttons.
        (SettingsSection::About, 3),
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
                ProjectLink::Releases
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
                panels[2][..],
                [Message::FolderModeSelected(FolderMode::Expanded)]
            ),
            "Down moves the folder state from Remember to Expanded: {:?}",
            panels[2]
        );
        assert!(
            panels[1].is_empty(),
            "Down does nothing on the last list: {:?}",
            panels[1]
        );
        assert!(
            matches!(
                panels[3][..],
                [Message::SendLineEndingSelected(LineEnding::Lf)]
            ),
            "{:?}",
            panels[3]
        );
        for at in [4, 5] {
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
            matches!(panels[5][..], [Message::SendThresholdSubmitted]),
            "{:?}",
            panels[5]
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
}

mod file_system {
    use std::io;
    use std::sync::{Arc, Mutex};

    use iced::keyboard::key::Named;

    use super::*;
    use crate::panels::focus_probe::{Probe, named};

    /// The tab stop of the search box, ahead of the Open buttons.
    const SEARCH_STOPS: usize = 1;

    /// Records the folders it is asked to open, or fails every time.
    #[derive(Clone, Default)]
    struct FolderLog {
        opened: Arc<Mutex<Vec<PathBuf>>>,
        fail: bool,
    }

    impl FolderLog {
        fn opened(&self) -> Vec<PathBuf> {
            self.opened.lock().expect("lock").clone()
        }
    }

    impl Opener for FolderLog {
        fn open_url(&mut self, _: &str) -> io::Result<()> {
            Ok(())
        }

        fn open_folder(&mut self, dir: &Path) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::other("no file manager"));
            }
            self.opened.lock().expect("lock").push(dir.to_path_buf());
            Ok(())
        }
    }

    /// Portable paths below a temp dir.
    fn portable_paths() -> (AppPaths, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("portable"), b"").expect("marker");
        (AppPaths::resolve_from(dir.path()).expect("paths"), dir)
    }

    fn create_all(paths: &AppPaths) {
        for kind in FolderKind::ALL {
            std::fs::create_dir_all(kind.path(paths, &resolve_defaults())).expect("folder");
        }
    }

    fn model_for(paths: &AppPaths, log: &FolderLog) -> (SettingsModel, tempfile::TempDir) {
        let (model, dir) = model_with(LockedFields::default());
        let mut model = model.with_opener(log.clone());
        model.set_paths(paths.clone());
        model.selected = SettingsSection::FileSystem;
        (model, dir)
    }

    #[test]
    fn the_section_lists_every_app_paths_folder() {
        let (paths, _exe) = portable_paths();
        let (model, _dir) = model_for(&paths, &FolderLog::default());

        let listed: Vec<_> = model.folders().into_iter().map(|f| f.path).collect();

        assert_eq!(
            listed,
            [
                paths.app_dir().to_path_buf(),
                paths.config_dir().to_path_buf(),
                paths.data_dir().to_path_buf(),
                paths.log_dir().to_path_buf(),
                paths.backup_dir().to_path_buf(),
                paths.vault_dir(),
                paths.scripts_dir(),
                paths.session_log_dir(),
                paths.themes_dir(),
            ]
        );
        let (bare, _dir) = model_with(LockedFields::default());
        assert!(
            bare.folders().is_empty(),
            "nothing before the app sets paths"
        );
    }

    #[test]
    fn the_page_shows_only_the_intro_and_the_folders() {
        let (paths, _exe) = portable_paths();
        create_all(&paths);
        let (model, _dir) = model_for(&paths, &FolderLog::default());
        let themes = ThemeCatalog::builtin();

        let shown = view_texts(model.view(&themes));
        let list = view_texts(model.section_list()).len();

        let mut expected = vec![
            strings::SECTION_FILE_SYSTEM.to_owned(),
            strings::FILE_SYSTEM_INTRO.to_owned(),
            strings::FILE_SYSTEM_PORTABLE.to_owned(),
        ];
        for folder in model.folders() {
            expected.push(folder.kind.label().to_owned());
            expected.push(folder.path.display().to_string());
            expected.push(strings::BUTTON_OPEN_FOLDER.to_owned());
        }
        assert_eq!(shown[list..], expected[..]);
    }
    #[test]
    fn the_scripts_folder_is_the_configured_script_library() {
        let (paths, exe) = portable_paths();
        let log = FolderLog::default();
        let (mut model, _dir) = model_for(&paths, &log);
        let scripts = |model: &SettingsModel| {
            model
                .folders()
                .into_iter()
                .find(|f| f.kind == FolderKind::Scripts)
                .expect("scripts folder")
        };
        assert_eq!(
            scripts(&model).path,
            paths.scripts_dir(),
            "unset: unchanged"
        );

        let library = exe.path().join("elsewhere");
        std::fs::create_dir_all(&library).expect("folder");
        model.update(Message::ScriptLibraryPicked(Some(library.clone())));

        let row = scripts(&model);
        assert_eq!(row.path, library);
        assert!(row.exists);
        model.update(Message::OpenFolder(FolderKind::Scripts));
        assert_eq!(log.opened(), [library], "Open shows the configured folder");

        model.update(Message::ScriptLibraryPicked(None));
        model.update(Message::ScriptLibraryEdited(String::new()));
        model.update(Message::ScriptLibrarySubmitted);
        assert_eq!(scripts(&model).path, paths.scripts_dir());
    }

    #[test]
    fn each_open_button_opens_its_own_folder() {
        let (paths, _exe) = portable_paths();
        create_all(&paths);
        let log = FolderLog::default();
        let (mut model, _dir) = model_for(&paths, &log);
        let list = model.sections().len();
        let themes = ThemeCatalog::builtin();

        let sent = Probe::new(model.view(&themes))
            .activate_each(Named::Space)
            .split_off(list + SEARCH_STOPS);

        assert_eq!(sent.len(), FolderKind::ALL.len(), "one button per folder");
        for (kind, messages) in FolderKind::ALL.into_iter().zip(sent) {
            assert!(
                matches!(messages[..], [Message::OpenFolder(k)] if k == kind),
                "{kind:?}: {messages:?}"
            );
            model.update(Message::OpenFolder(kind));
        }
        let expected: Vec<_> = FolderKind::ALL
            .iter()
            .map(|k| k.path(&paths, &resolve_defaults()))
            .collect();
        assert_eq!(log.opened(), expected);
        assert!(model.open_error.is_none());
    }

    #[test]
    fn a_missing_folder_has_no_usable_button_and_nothing_creates_it() {
        let (paths, _exe) = portable_paths();
        let log = FolderLog::default();
        let (model, _dir) = model_for(&paths, &log);
        let list = model.sections().len();
        let themes = ThemeCatalog::builtin();

        let existing: Vec<_> = model
            .folders()
            .iter()
            .filter(|f| f.exists)
            .map(|f| f.kind)
            .collect();
        let sent = Probe::new(model.view(&themes))
            .activate_each(Named::Space)
            .split_off(list + SEARCH_STOPS);

        // The program's own folder is the only one that exists.
        assert_eq!(existing, [FolderKind::Application]);
        assert_eq!(
            sent.len(),
            1,
            "only the existing folder has a usable button"
        );
        assert!(matches!(
            sent[0][..],
            [Message::OpenFolder(FolderKind::Application)]
        ));
        assert!(log.opened().is_empty());
        assert!(!paths.data_dir().exists(), "viewing creates nothing");
    }

    #[test]
    fn an_open_failure_shows_in_the_error_line_until_the_next_success() {
        let (paths, _exe) = portable_paths();
        create_all(&paths);
        let failing = FolderLog {
            fail: true,
            ..FolderLog::default()
        };
        let (mut model, _dir) = model_for(&paths, &failing);

        model.update(Message::OpenFolder(FolderKind::Data));

        assert_eq!(model.open_error.as_deref(), Some("no file manager"));
        let _ = model.view(&ThemeCatalog::builtin());

        let working = FolderLog::default();
        model.opener = Box::new(working.clone());
        model.update(Message::OpenFolder(FolderKind::Data));
        assert!(model.open_error.is_none());
        assert_eq!(working.opened(), [paths.data_dir().to_path_buf()]);
    }

    #[test]
    fn focus_follows_the_selection_after_up_and_down_in_the_section_list() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let themes = ThemeCatalog::builtin();
        assert_eq!(model.selected, SettingsSection::Appearance);

        let focused_after = |model: &SettingsModel| {
            let mut probe = Probe::new(model.view(&themes));
            let ran = probe.apply(model.focus_selected_section::<Message>());
            assert_eq!(ran, 1);
            probe.focused()
        };

        model.update(Message::SectionStepped(ArrowKey::Down));
        assert_eq!(model.selected, SettingsSection::Automation);
        assert_eq!(
            focused_after(&model),
            Some(named(SettingsSection::Automation.id()))
        );

        model.update(Message::SectionStepped(ArrowKey::Up));
        assert_eq!(
            focused_after(&model),
            Some(named(SettingsSection::Appearance.id()))
        );
    }
}

/// The buttons that open a project page in the web browser.
mod links {
    use std::io;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Records the links it is asked to open, or fails every time.
    #[derive(Clone, Default)]
    struct LinkLog {
        urls: Arc<Mutex<Vec<String>>>,
        folders: Arc<Mutex<usize>>,
        fail: bool,
    }

    impl LinkLog {
        fn urls(&self) -> Vec<String> {
            self.urls.lock().expect("lock").clone()
        }
    }

    impl Opener for LinkLog {
        fn open_url(&mut self, url: &str) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::other("no browser"));
            }
            self.urls.lock().expect("lock").push(url.to_owned());
            Ok(())
        }

        fn open_folder(&mut self, _: &Path) -> io::Result<()> {
            *self.folders.lock().expect("lock") += 1;
            Ok(())
        }
    }

    fn model_for(log: &LinkLog, locked: LockedFields) -> (SettingsModel, tempfile::TempDir) {
        let (model, dir) = model_with(locked);
        (model.with_opener(log.clone()), dir)
    }

    #[test]
    fn the_release_notes_button_opens_the_releases_page_once_and_no_folder() {
        let log = LinkLog::default();
        let (mut model, _dir) = model_for(&log, LockedFields::default());

        model.update(Message::OpenLink(ProjectLink::Releases));

        assert_eq!(log.urls(), [ProjectLink::Releases.url()]);
        assert_eq!(*log.folders.lock().expect("lock"), 0);
        assert!(model.link_error.is_none());
        assert!(model.open_error.is_none());
    }

    #[test]
    fn a_link_failure_shows_in_the_error_line_until_the_next_success() {
        let failing = LinkLog {
            fail: true,
            ..LinkLog::default()
        };
        let (mut model, _dir) = model_for(&failing, LockedFields::default());

        model.update(Message::OpenLink(ProjectLink::Releases));

        assert_eq!(model.link_error.as_deref(), Some("no browser"));
        assert!(
            view_texts(model.view(&ThemeCatalog::builtin()))
                .contains(&strings::link_open_failed("no browser"))
        );

        let working = LinkLog::default();
        model.opener = Box::new(working.clone());
        model.update(Message::OpenLink(ProjectLink::Releases));
        assert!(model.link_error.is_none());
        assert_eq!(working.urls().len(), 1);
    }

    #[test]
    fn each_about_button_opens_its_page_once_and_the_pages_share_the_repository() {
        let log = LinkLog::default();
        let (mut model, _dir) = model_for(&log, LockedFields::default());
        let pages = [
            ProjectLink::Repository,
            ProjectLink::License,
            ProjectLink::Releases,
        ];

        for page in pages {
            model.update(Message::OpenLink(page));
        }

        let urls = log.urls();
        assert_eq!(urls, pages.map(ProjectLink::url));
        let base = env!("CARGO_PKG_REPOSITORY");
        assert_eq!(urls[0], base);
        assert!(urls[1].starts_with(base) && urls[1].ends_with("/LICENSE"));
        assert!(urls[2].starts_with(base));
        assert!(urls.iter().all(|url| url.starts_with("https://")));
    }

    #[test]
    fn the_about_card_names_the_program_its_version_license_and_platform() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.selected = SettingsSection::About;

        let shown = view_texts(model.view(&ThemeCatalog::builtin()));

        let version = strings::about_version(
            transitus_core::build_info::RELEASE_VERSION_TEXT,
            transitus_core::build_info::is_release_build(),
        );
        for expected in [
            strings::SECTION_ABOUT.to_owned(),
            strings::APP_NAME.to_owned(),
            version,
            env!("CARGO_PKG_DESCRIPTION").to_owned(),
            strings::about_license(env!("CARGO_PKG_LICENSE")),
            strings::about_platform(std::env::consts::OS, std::env::consts::ARCH),
            strings::BUTTON_ABOUT_REPOSITORY.to_owned(),
            strings::BUTTON_ABOUT_LICENSE.to_owned(),
            strings::BUTTON_ABOUT_RELEASES.to_owned(),
            strings::ABOUT_THIRD_PARTY_NOTE.to_owned(),
        ] {
            assert!(shown.contains(&expected), "{expected}: {shown:?}");
        }
        assert_eq!(
            strings::about_version("1.2.3", true),
            "1.2.3",
            "a release shows the plain version"
        );
        assert_eq!(
            strings::about_version("0.0.0-dev", false),
            "0.0.0-dev (development build)"
        );
        assert_eq!(strings::about_license("MIT"), "MIT License");
    }

    #[test]
    fn the_updates_page_always_lists_the_release_notes_button() {
        assert_eq!(RowId::UPDATES.last(), Some(&RowId::UpdateReleases));
        let themes = ThemeCatalog::builtin();
        let policy = LockedFields {
            background_checks: true,
            update_mode: true,
            update_check_interval_hours: true,
            updates_enabled: true,
            ..LockedFields::default()
        };
        for (updates_enabled, locked) in [
            (true, LockedFields::default()),
            (true, policy),
            (false, policy),
        ] {
            let (mut model, _dir) = model_with(locked);
            model.effective.updates_enabled = updates_enabled;
            model.selected = SettingsSection::Updates;

            let row = find(&model, RowId::UpdateReleases);
            assert_eq!(row.state, RowState::Editable, "{updates_enabled}");
            assert_eq!(row.label, strings::LABEL_UPDATE_RELEASES);
            assert!(row.description.is_some());
            let shown = view_texts(model.view(&themes));
            assert!(
                shown.contains(&strings::BUTTON_UPDATE_RELEASES.to_owned()),
                "{updates_enabled}: {shown:?}"
            );
        }
    }
}
