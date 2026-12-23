//! The buttons that open a project page in the web browser.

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
fn each_about_button_opens_its_page_once_code_on_the_repository_and_the_rest_on_github() {
    let log = LinkLog::default();
    let (mut model, _dir) = model_for(&log, LockedFields::default());
    let pages = [
        ProjectLink::Repository,
        ProjectLink::License,
        ProjectLink::Releases,
        ProjectLink::Issues,
    ];

    for page in pages {
        model.update(Message::OpenLink(page));
    }

    let urls = log.urls();
    assert_eq!(urls, pages.map(ProjectLink::url));
    let base = env!("CARGO_PKG_REPOSITORY");
    assert_eq!(urls[0], base);
    assert!(urls[1].starts_with(base) && urls[1].ends_with("/LICENSE"));
    assert!(urls[2].ends_with("/releases") && urls[3].ends_with("/issues"));
    assert!(
        urls[2..]
            .iter()
            .all(|url| url.starts_with("https://github.com/"))
    );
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
        strings::BUTTON_ABOUT_ISSUES.to_owned(),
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
