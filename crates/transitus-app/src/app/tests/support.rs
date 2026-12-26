use super::*;

pub(in crate::app) fn app_in(dir: &tempfile::TempDir, locked: LockedFields) -> App {
    let loaded = SettingsModel::load(dir.path());
    let settings = SettingsModel::from_resolved(
        dir.path().to_owned(),
        loaded.effective().clone(),
        locked,
        Vec::new(),
    );
    let mut app = App::with_parts(
        settings,
        ThemeCatalog::builtin(),
        VaultAtStart::default(),
        ChildWindows::default(),
    )
    .0;
    // The main workspace starts empty; most tests need a terminal that holds the keyboard.
    let main = app.windows.main_window();
    let terminal = crate::widgets::terminal::Terminal::interim(app.escape_policy.clone());
    app.windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_terminal("Terminal 1", None, terminal);
    app
}
