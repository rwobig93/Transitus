use iced::advanced::widget::Operation;
use iced::{Rectangle, Size};

use super::*;
use crate::dialogs::keys::harness::Ui;
use crate::widgets::annotated::probe::collect;
use crate::widgets::named_button::ControlName;
use transitus_core::settings::{
    GraphicsBackend, LogLevel, Osc52Policy, ResultWindowSetting, TitleBarStyle,
};

/// The names of the Reset buttons of the section shown.
fn reset_names(model: &SettingsModel) -> Vec<String> {
    let catalog = ThemeCatalog::builtin();
    collect::<ControlName, Message>(model.view(&catalog))
        .into_iter()
        .filter(|control| control.glyph == strings::BUTTON_RESET)
        .map(|control| control.name)
        .collect()
}

/// Every setting a row can reset, away from its default.
fn changed_settings() -> UserSettings {
    let default = UserSettings::default();
    let mut user = UserSettings {
        theme: ThemeChoice::Light,
        window_mode: WindowMode::SessionList,
        title_bar: TitleBarStyle::Native,
        connect_bar_chord: ConnectBarChord::Off,
        tooltip_delay_ms: 0,
        connect_confirm_above: 9,
        keepalive_miss_limit: 9,
        update_checks: false,
        update_mode: UpdateMode::Auto {
            install_window: TimeWindow::try_new(1, 0, 2, 0).expect("window"),
        },
        vault_idle_lock_minutes: None,
        lock_vault_on_screen_lock: !default.lock_vault_on_screen_lock,
        close_tab_on_disconnect: !default.close_tab_on_disconnect,
        confirm_close_live_sessions: !default.confirm_close_live_sessions,
        collapse_session_list_on_open: !default.collapse_session_list_on_open,
        editor_collapse_sections: !default.editor_collapse_sections,
        editor_expand_on_search: !default.editor_expand_on_search,
        clear_scrollback_on_reconnect: !default.clear_scrollback_on_reconnect,
        history_max: 7,
        history_clear_on_exit: !default.history_clear_on_exit,
        mark_downloads: !default.mark_downloads,
        session_log_retention_days: Some(5),
        app_log_retention_days: 5,
        session_log_name_format: Some("{session}.log".to_owned()),
        osc52_policy: Osc52Policy::Deny,
        local_api_enabled: !default.local_api_enabled,
        local_api_script_identities: !default.local_api_script_identities,
        log_level: LogLevel::Trace,
        pkcs11_module_path: Some(PathBuf::from(MODULE)),
        script_library_dir: Some(PathBuf::from(MODULE)),
        script_result_window: ResultWindowSetting::Never,
        enable_builtin_scripts: !default.enable_builtin_scripts,
        pause_script_triggers: !default.pause_script_triggers,
        allow_builtin_script_runs: !default.allow_builtin_script_runs,
        graphics_backend: GraphicsBackend::Software,
        use_x11: !default.use_x11,
        ..default
    };
    user.windows_not_remembered
        .insert(ChildKind::Settings.key().name().to_owned());
    user.typography.ui_font_family = "Inter".to_owned();
    user.typography.ui_font_size = 15.0;
    user.typography.terminal_font_family = "Fira Code".to_owned();
    user.typography.terminal_font_size = 18.0;
    user.typography.terminal_line_height = 1.5;
    user.typography.terminal_letter_spacing = 1.0;
    user.typography.bold_is_bright = !user.typography.bold_is_bright;
    user.typography.bold_uses_bold_weight = !user.typography.bold_uses_bold_weight;
    user.mouse.zoom_reset_shortcut = !user.mouse.zoom_reset_shortcut;
    user.mouse.zoom_min_px = 10.0;
    user.mouse.zoom_max_px = 40.0;
    user.mouse.zoom_percent_per_notch = 20.0;
    user
}

/// A model over a settings file holding `user`.
fn model_over(user: &UserSettings) -> (SettingsModel, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    settings::open_store(dir.path())
        .expect("store")
        .save(user)
        .expect("save");
    let mut model = SettingsModel::load_with(dir.path(), || (AdminPolicy::default(), Vec::new()));
    model.set_updates(idle_info());
    (model, dir)
}

fn stored(dir: &tempfile::TempDir) -> UserSettings {
    settings::open_store(dir.path())
        .expect("store")
        .load()
        .expect("load")
        .into_value()
}

#[test]
fn a_changed_setting_offers_reset_and_reset_restores_the_default() {
    let (mut model, _dir) = model_over(&changed_settings());
    let default = resolve_defaults();
    for (section, row, label) in [
        (
            SettingsSection::Appearance,
            RowId::TooltipDelay,
            strings::LABEL_TOOLTIP_DELAY,
        ),
        (
            SettingsSection::Appearance,
            RowId::Theme,
            strings::LABEL_THEME,
        ),
        (
            SettingsSection::Appearance,
            RowId::TitleBar,
            strings::LABEL_TITLE_BAR,
        ),
        (
            SettingsSection::Appearance,
            RowId::BoldIsBright,
            strings::LABEL_BOLD_IS_BRIGHT,
        ),
    ] {
        model.update(Message::SectionSelected(section));
        let name = strings::reset_setting_name(label);
        assert!(reset_names(&model).contains(&name), "{row:?}");

        model.update(Message::ResetRow(row));

        assert!(!reset_names(&model).contains(&name), "{row:?}");
    }
    let effective = model.effective();
    assert_eq!(effective.tooltip_delay_ms, default.tooltip_delay_ms);
    assert_eq!(effective.theme, default.theme);
    assert_eq!(effective.title_bar, default.title_bar);
    assert_eq!(
        effective.typography.bold_is_bright,
        default.typography.bold_is_bright
    );
}

#[test]
fn a_default_or_locked_row_offers_no_reset() {
    let (mut model, _dir) = saving_model();
    for section in model.sections() {
        model.update(Message::SectionSelected(section));
        assert_eq!(reset_names(&model), Vec::<String>::new(), "{section:?}");
    }

    let (changed, dir) = model_over(&changed_settings());
    drop(changed);
    let mut locked = SettingsModel::load_with(dir.path(), || {
        let policy = AdminPolicy {
            theme: Some(ThemeChoice::Dark),
            ..AdminPolicy::default()
        };
        (policy, Vec::new())
    });
    locked.update(Message::SectionSelected(SettingsSection::Appearance));
    assert!(
        !reset_names(&locked).contains(&strings::reset_setting_name(strings::LABEL_THEME)),
        "locked"
    );

    locked.update(Message::ResetRow(RowId::Theme));

    assert_eq!(stored(&dir).theme, ThemeChoice::Light);
}

#[test]
fn every_resettable_row_is_at_its_default_after_reset() {
    let (mut model, dir) = model_over(&changed_settings());
    let rows: Vec<RowId> = model.rows().into_iter().map(|row| row.id).collect();

    for row in rows {
        if !model.offers_reset(row) {
            continue;
        }
        model.update(Message::ResetRow(row));
        if row == RowId::WindowMode {
            assert_eq!(
                model.take_window_mode_request(),
                Some(WindowMode::default())
            );
            assert!(model.save_window_mode(WindowMode::default()));
        }
        assert!(!model.offers_reset(row), "{row:?}");
    }

    assert_eq!(stored(&dir), UserSettings::default());
}

/// Where each Reset button was laid out.
#[derive(Default)]
struct ResetBounds(Vec<Rectangle>);

impl Operation for ResetBounds {
    fn custom(
        &mut self,
        _: Option<&iced::advanced::widget::Id>,
        bounds: Rectangle,
        state: &mut dyn std::any::Any,
    ) {
        if state
            .downcast_ref::<ControlName>()
            .is_some_and(|control| control.glyph == strings::BUTTON_RESET)
        {
            self.0.push(bounds);
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

#[test]
fn reset_does_not_wrap_the_row_at_the_minimum_window_width() {
    let window = Size::new(720.0, 4000.0);
    let catalog = ThemeCatalog::builtin();
    let (mut model, _dir) = model_over(&changed_settings());
    let changed = model.user.clone();
    for section in model.sections() {
        model.update(Message::SectionSelected(section));
        let rows: Vec<RowId> = model
            .rows()
            .into_iter()
            .map(|row| row.id)
            .filter(|row| model.offers_reset(*row))
            .collect();
        let measure = |model: &SettingsModel| {
            let mut ui = Ui::sized(model.view(&catalog), window);
            let mut buttons = ResetBounds::default();
            ui.operate(&mut buttons);
            (
                rows.iter()
                    .filter_map(|row| {
                        let bounds = ui.focusable_bounds(row.widget_id())?;
                        Some((*row, bounds.height))
                    })
                    .collect::<Vec<_>>(),
                buttons.0,
            )
        };
        let (with, buttons) = measure(&model);
        model.user = UserSettings::default();
        let (without, _) = measure(&model);
        model.user = changed.clone();

        // Under the name, Reset takes no width from the control: a row grows by at most the
        // button, and no control wraps further.
        for ((row, with), (_, without)) in with.iter().zip(&without) {
            assert!(with - without < 32.0, "{row:?} {with} {without}");
        }
        for button in buttons {
            assert!(
                button.width >= 40.0
                    && button.height < 32.0
                    && button.x + button.width <= window.width,
                "{section:?} {button:?}"
            );
        }
    }
}
