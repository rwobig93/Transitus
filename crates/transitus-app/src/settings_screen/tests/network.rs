//! The Network section: the app-wide proxy rows, their validation and the admin lock.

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
fn an_unopened_vault_is_named_on_the_proxy_credential_which_is_kept() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let (credential, _) = vault_entry("proxy login");
    model.set_vault_unopened(true);
    model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
    model.update(Message::ProxyCredentialSelected(Some(credential)));

    let row = proxy_row(&model, RowId::ProxyCredential);

    assert_eq!(row.value, strings::credential_unopened_label(credential));
    assert_eq!(row.status, Some(strings::EDITOR_VAULT_UNOPENED));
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
