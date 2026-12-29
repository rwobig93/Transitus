//! Tests of the update dialog: what each status shows and which buttons it offers, that every
//! button asks the service for exactly one thing (a recording fake of the service), and the keys
//! of the dialog on a real `view()` (Escape, Enter on release, Tab reaching every button).

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use iced::keyboard::key::Named;
use semver::Version;
use transitus_core::paths::AppPaths;
use transitus_core::settings::{UpdateMode, WindowMode};
use transitus_update::install::MsiExitStatus;
use transitus_update::{
    Activity, InstallDecision, InstallError, InstallerHandoff, LastCheck, LinkState,
    MAX_RELEASE_NOTES_BYTES, SessionProtocol, UpdateCheckError, UpdateEvent, UpdateSettings,
};

use super::*;
use crate::dialogs::keys::harness::{Ui, press, release};
use crate::session::test_support::policy;
use crate::updates::exit::ExitSlot;
use crate::window_modes::WindowModes;

const RELEASE_PAGE: &str = "https://github.com/rwobig93/Transitus/releases/tag/v1.2.0";

/// One command the app sent the service.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    CheckNow,
    Install,
    ConfirmInstall,
    InstallOnNextStart,
    Cancel,
    RemindLater(Duration),
    Skip(Version),
}

/// A service that answers what it is told to and records what it is asked.
struct Recorder {
    kind: Mutex<InstallKind>,
    running: Version,
    calls: Mutex<Vec<Call>>,
    install: Mutex<CommandOutcome>,
    confirm_install: Mutex<CommandOutcome>,
    next_start: Mutex<CommandOutcome>,
}

impl Recorder {
    fn new(kind: InstallKind) -> Arc<Self> {
        Arc::new(Self {
            kind: Mutex::new(kind),
            running: Version::new(1, 1, 0),
            calls: Mutex::default(),
            install: Mutex::new(CommandOutcome::Accepted),
            confirm_install: Mutex::new(CommandOutcome::Accepted),
            next_start: Mutex::new(CommandOutcome::Accepted),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("lock").clone()
    }

    fn record(&self, call: Call) {
        self.calls.lock().expect("lock").push(call);
    }

    fn answer(&self, call: Call, outcome: &Mutex<CommandOutcome>) -> CommandOutcome {
        self.record(call);
        outcome.lock().expect("lock").clone()
    }
}

impl UpdateControl for Recorder {
    fn status(&self) -> UpdateStatus {
        UpdateStatus::Idle { last_check: None }
    }

    fn install_kind(&self) -> InstallKind {
        self.kind.lock().expect("lock").clone()
    }

    fn running_version(&self) -> Version {
        self.running.clone()
    }

    fn last_check(&self) -> Option<LastCheck> {
        None
    }

    fn check_now(&self) -> CommandOutcome {
        self.record(Call::CheckNow);
        CommandOutcome::Accepted
    }

    fn install(&self) -> CommandOutcome {
        self.answer(Call::Install, &self.install)
    }

    fn confirm_install(&self) -> CommandOutcome {
        self.answer(Call::ConfirmInstall, &self.confirm_install)
    }

    fn install_on_next_start(&self) -> CommandOutcome {
        self.answer(Call::InstallOnNextStart, &self.next_start)
    }

    fn cancel(&self) -> CommandOutcome {
        self.record(Call::Cancel);
        CommandOutcome::Accepted
    }

    fn remind_later(&self, delay: Duration) -> CommandOutcome {
        self.record(Call::RemindLater(delay));
        CommandOutcome::Accepted
    }

    fn skip_version(&self, version: &Version) -> CommandOutcome {
        self.record(Call::Skip(version.clone()));
        CommandOutcome::Accepted
    }

    fn sessions_changed(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn settings_changed(&self, _: UpdateSettings, _: UpdateMode) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn take_installer_handoff(&self) -> Option<InstallerHandoff> {
        None
    }

    fn shutdown(&self) {}
}

/// What the opener was asked to open.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Opened {
    Url(String),
    Folder(PathBuf),
}

#[derive(Clone, Default)]
struct OpenerLog(Arc<Mutex<Vec<Opened>>>);

impl OpenerLog {
    fn opened(&self) -> Vec<Opened> {
        self.0.lock().expect("lock").clone()
    }
}

impl Opener for OpenerLog {
    fn open_url(&mut self, url: &str) -> io::Result<()> {
        self.0
            .lock()
            .expect("lock")
            .push(Opened::Url(url.to_owned()));
        Ok(())
    }

    fn open_folder(&mut self, dir: &Path) -> io::Result<()> {
        self.0
            .lock()
            .expect("lock")
            .push(Opened::Folder(dir.to_path_buf()));
        Ok(())
    }
}

/// The update state of the app on a recording service.
struct Rig {
    updates: Updates,
    service: Arc<Recorder>,
    opened: OpenerLog,
    windows: WindowModes,
    paths: AppPaths,
    _dir: crate::test_support::PortableDir,
}

impl Rig {
    fn new(kind: InstallKind) -> Self {
        let dir = crate::test_support::PortableDir::new();
        let paths = dir.paths();
        let service = Recorder::new(kind);
        let opened = OpenerLog::default();
        let mut updates = Updates {
            ui: UpdateUi::default().with_opener(opened.clone()),
            ..Updates::default()
        };
        updates.attach(service.clone(), paths.clone(), ExitSlot::default());
        let (windows, _open) = WindowModes::new(WindowMode::Central, policy());
        Self {
            updates,
            service,
            opened,
            windows,
            paths,
            _dir: dir,
        }
    }

    fn event(&mut self, status: UpdateStatus) -> Task<Message> {
        self.updates.update(
            Message::Event(UpdateEvent::StateChanged(status)),
            &self.windows,
        )
    }

    fn send(&mut self, message: Message) -> Task<Message> {
        self.updates.update(message, &self.windows)
    }

    fn model(&self) -> Model {
        Model::build(&self.updates).expect("a dialog")
    }

    fn open(&mut self, status: UpdateStatus) {
        let _ = self.event(status);
        let _ = self.send(Message::Open);
    }

    fn open_sessions(&mut self, count: usize) {
        self.updates.activity.refresh(vec![
            Activity::Session {
                protocol: SessionProtocol::Ssh,
                link: LinkState::Connected,
            };
            count
        ]);
    }
}

fn v(major: u64, minor: u64) -> Version {
    Version::new(major, minor, 0)
}

fn info(notes: Option<&str>, page: Option<&str>) -> UpdateInfo {
    UpdateInfo {
        version: v(1, 2),
        running: v(1, 1),
        download_size: Some(3 * 1024 * 1024),
        release_notes: notes.map(str::to_owned),
        release_notes_markdown: None,
        release_page: page.map(|page| page.parse().expect("url")),
        remembered: false,
    }
}

fn available_with(notes: Option<&str>, page: Option<&str>) -> UpdateStatus {
    UpdateStatus::Available {
        info: Box::new(info(notes, page)),
        decision: InstallDecision::NotifyOnly,
    }
}

fn available() -> UpdateStatus {
    available_with(Some("Faster startup"), Some(RELEASE_PAGE))
}

fn failed(error: UpdateFailure, retryable: bool) -> UpdateStatus {
    UpdateStatus::Failed { error, retryable }
}

fn install_failed(error: InstallError) -> UpdateStatus {
    let failure = UpdateFailure::Install(error);
    let retryable = failure.is_retryable();
    failed(failure, retryable)
}

fn msi(scope: MsiScope) -> InstallKind {
    InstallKind::Msi { scope }
}

fn portable() -> InstallKind {
    InstallKind::PortableZip
}

fn restart_required() -> UpdateStatus {
    UpdateStatus::RestartRequired { version: v(1, 2) }
}

fn rejected() -> UpdateStatus {
    install_failed(InstallError::BadPackage("hash".to_owned()))
}

/// The plain text the changelog shows.
fn plain(model: &Model) -> &str {
    match &model.notes {
        Some(Notes::Plain(notes)) => notes,
        other => panic!("not plain notes: {other:?}"),
    }
}

/// The headings and texts of `sections`, in order.
fn headed(sections: &[Section]) -> Vec<(&'static str, &str)> {
    sections
        .iter()
        .map(|section| match &section.body {
            Body::Text(body) => (section.heading, body.as_str()),
            Body::Steps(_) => panic!("{} is a list", section.heading),
        })
        .collect()
}

/// The steps of a list section.
fn steps_of(section: &Section) -> Vec<&str> {
    match &section.body {
        Body::Steps(steps) => steps.iter().map(String::as_str).collect(),
        Body::Text(_) => panic!("{} is not a list", section.heading),
    }
}

fn remembered() -> UpdateStatus {
    UpdateStatus::Available {
        info: Box::new(UpdateInfo {
            download_size: None,
            release_notes: None,
            release_notes_markdown: None,
            release_page: None,
            remembered: true,
            ..info(None, None)
        }),
        decision: InstallDecision::NotifyOnly,
    }
}

#[test]
fn an_available_update_shows_versions_size_install_type_and_notes() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available());
    let model = rig.model();
    assert_eq!(model.title, "Update available");
    assert!(model.lines.is_empty(), "{:?}", model.lines);
    assert_eq!(
        headed(&model.facts),
        [
            ("Current version", "1.1.0"),
            ("Available version", "1.2.0"),
            ("Download size", "3.0 MiB"),
        ]
    );
    let [what] = &model.sections[..] else {
        panic!("{:?}", model.sections)
    };
    assert_eq!(what.heading, "What will happen");
    assert_eq!(steps_of(what).len(), 3, "a portable install");
    assert_eq!(plain(&model), "Faster startup");
    assert!(!model.notes_link, "the notes are there");
    assert_eq!(
        model.labels(),
        [
            "Install now",
            "Remind me tomorrow",
            "Skip this version",
            "Release page",
            "Close"
        ]
    );
    assert_eq!(model.default, Some(Message::Install));
    assert_eq!(model.cancel, Message::Close);
}

#[test]
fn the_install_steps_follow_the_install_type() {
    const SWAP: [&str; 3] = [
        "The update is installed now",
        "It takes effect when you restart Transitus",
        "The previous version is kept so it can be restored",
    ];
    let cases: [(InstallKind, &[&str]); 8] = [
        (
            msi(MsiScope::PerUser),
            &[
                "Transitus closes",
                "Windows Installer installs the update (no administrator approval is needed)",
                "Transitus starts again",
            ],
        ),
        (
            msi(MsiScope::PerMachine),
            &[
                "Windows asks for administrator approval",
                "Transitus closes",
                "Windows Installer installs the update",
            ],
        ),
        (InstallKind::PortableZip, &SWAP),
        (InstallKind::PortableTarball, &SWAP),
        (
            InstallKind::AppImage {
                image: PathBuf::from("Transitus.AppImage"),
            },
            &SWAP,
        ),
        (
            InstallKind::Deb,
            &[
                "Transitus downloads and verifies the package",
                "You install it with administrator rights using the command shown afterwards",
                "Transitus closes once the install finishes, which ends open sessions",
            ],
        ),
        (
            InstallKind::Flatpak,
            &[
                "Transitus cannot update itself in a Flatpak",
                "Installed from a downloaded file: get the new .flatpak file from the release page and install it the same way",
                "Installed from a Flatpak repository: run flatpak update, or use your software center",
            ],
        ),
        (
            InstallKind::Unknown,
            &[
                "This copy of Transitus cannot update itself",
                "Download the new version from the release page",
            ],
        ),
    ];
    for (kind, expected) in cases {
        let mut rig = Rig::new(kind.clone());
        let _ = rig.event(available());
        let model = rig.model();
        let [section] = &model.sections[..] else {
            panic!("{kind:?}: {:?}", model.sections)
        };
        assert_eq!(section.heading, "What will happen", "{kind:?}");
        let steps = steps_of(section);
        assert_eq!(steps, expected, "{kind:?}");
        assert!(
            steps
                .iter()
                .all(|step| !step.is_empty() && !step.contains('\n')),
            "{kind:?}: one line per step"
        );
    }
}

#[test]
fn the_steps_are_drawn_one_per_line_numbered_from_one() {
    let mut rig = Rig::new(msi(MsiScope::PerMachine));
    let _ = rig.event(available());
    let model = rig.model();
    let shown = crate::credential_origin::probe::texts(model.sections[0].clone().view());
    assert_eq!(
        shown,
        [
            "What will happen",
            "1.",
            "Windows asks for administrator approval",
            "2.",
            "Transitus closes",
            "3.",
            "Windows Installer installs the update",
        ]
    );
}

#[test]
fn a_deb_downloads_and_an_unknown_install_cannot_install() {
    let mut rig = Rig::new(InstallKind::Deb);
    let _ = rig.event(available());
    assert_eq!(rig.model().labels()[0], "Download now");

    let mut rig = Rig::new(InstallKind::Unknown);
    let _ = rig.event(available());
    let model = rig.model();
    assert!(!model.labels().contains(&"Install now"));
    assert!(!model.labels().contains(&"Download now"));
    assert_eq!(model.default, None, "Enter has nothing to install");
    assert!(model.labels().contains(&"Release page"));
}

#[test]
fn the_release_page_button_needs_a_link_on_the_release_origin() {
    for page in [
        None,
        Some("https://evil.example/releases"),
        Some("http://gitlab.wobig.tech/x"),
        Some("http://github.com/rwobig93/Transitus/releases/tag/v1.2.0"),
        Some("https://github.com/evil/Transitus/releases/tag/v1.2.0"),
    ] {
        let mut rig = Rig::new(portable());
        let _ = rig.event(available_with(None, page));
        assert!(!rig.model().labels().contains(&"Release page"), "{page:?}");
    }
}

#[test]
fn the_release_page_button_is_offered_for_a_release_page_of_either_source() {
    for page in [
        RELEASE_PAGE,
        "https://gitlab.wobig.tech/applications/transitus/-/releases/v1.2.0",
    ] {
        let mut rig = Rig::new(portable());
        let _ = rig.event(available_with(None, Some(page)));
        assert!(rig.model().labels().contains(&"Release page"), "{page}");
    }
}

#[test]
fn missing_notes_say_so() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available_with(None, None));
    assert_eq!(plain(&rig.model()), strings::UPDATE_NO_NOTES);
    assert!(!rig.model().notes_link, "no page to link to");
    let _ = rig.event(available_with(Some("\x1b\x00"), None));
    assert_eq!(plain(&rig.model()), strings::UPDATE_NO_NOTES);
}

#[test]
fn the_window_is_headed_by_the_models_title() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let mut rig = Rig::new(portable());
    rig.open(available());
    let model = rig.model();
    let title = model.title.clone();

    assert_eq!(
        collect::<Part, _>(model.into_view()),
        [Part::WindowTitle(title)]
    );
}

#[test]
fn missing_notes_link_to_a_valid_release_page_from_the_changelog() {
    let mut rig = Rig::new(portable());
    rig.open(available_with(None, Some(RELEASE_PAGE)));
    let model = rig.model();
    assert!(model.notes_link);
    let mut keys = Ui::new(model.into_view());
    keys.focus(ids::NOTES_RELEASE);
    assert_eq!(keys.tap(Named::Enter), vec![Message::ReleasePage]);

    let _ = rig.event(available_with(None, Some("https://evil.example/releases")));
    assert!(!rig.model().notes_link, "only the release origin is linked");
}

#[test]
fn a_missing_download_size_says_it_is_not_published() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(UpdateStatus::Available {
        info: Box::new(UpdateInfo {
            download_size: None,
            ..info(Some("Faster startup"), None)
        }),
        decision: InstallDecision::NotifyOnly,
    });
    let model = rig.model();
    assert_eq!(
        headed(&model.facts)[2],
        ("Download size", strings::UPDATE_SIZE_UNKNOWN)
    );
    assert_eq!(
        model.default,
        Some(Message::Install),
        "a full offer installs"
    );
}

#[test]
fn an_update_remembered_from_the_last_run_waits_for_the_check_before_installing() {
    let mut rig = Rig::new(portable());
    rig.open(remembered());
    let model = rig.model();
    assert_eq!(model.lines, [strings::UPDATE_DETAILS_PENDING]);
    assert_eq!(
        headed(&model.facts),
        [
            ("Current version", "1.1.0"),
            ("Available version", "1.2.0"),
            ("Download size", strings::UPDATE_SIZE_PENDING),
        ]
    );
    assert_eq!(plain(&model), strings::UPDATE_NOTES_PENDING);
    assert!(!model.notes_link);
    assert_eq!(
        model.labels(),
        [
            "Install now",
            "Check now",
            "Remind me tomorrow",
            "Skip this version",
            "Close"
        ]
    );
    assert!(
        !model.buttons[0].enabled,
        "installing is refused until then"
    );
    assert!(model.buttons[1..].iter().all(|button| button.enabled));
    assert_eq!(model.default, None, "Enter installs nothing");

    let mut keys = ui(&rig);
    assert!(
        keys.send(&[press(Named::Enter, false), release(Named::Enter)], None)
            .is_empty()
    );
    keys.focus(ids::INSTALL);
    assert_ne!(
        keys.focused(),
        Some(Ui::<Message>::named(ids::INSTALL)),
        "a disabled button takes no focus"
    );

    let _ = rig.send(Message::CheckNow);
    assert_eq!(rig.service.calls(), [Call::CheckNow]);
    let _ = rig.event(available());
    let model = rig.model();
    assert!(model.buttons[0].enabled, "the check filled in the offer");
    assert_eq!(model.default, Some(Message::Install));
    assert!(!model.labels().contains(&"Check now"));
}

#[test]
fn a_check_started_from_the_window_shows_in_it_until_the_result() {
    let mut rig = Rig::new(portable());
    rig.open(remembered());
    let _ = rig.send(Message::CheckNow);
    let checking = rig.event(UpdateStatus::Checking);
    assert!(rig.updates.window_open(), "the window stays for the check");
    assert_eq!(rig.model().title, strings::UPDATE_CHECKING_TITLE);
    assert_eq!(rig.model().labels(), ["Close"]);
    assert_eq!(
        checking.units(),
        1,
        "the new content asks for its own focus"
    );
    let _ = rig.event(available());
    assert_eq!(rig.model().title, "Update available");

    let _ = rig.event(UpdateStatus::Checking);
    let _ = rig.event(UpdateStatus::UpToDate);
    assert!(!rig.updates.window_open(), "nothing new: the window closes");
}

#[test]
fn notes_with_control_characters_or_markup_are_plain_text_in_the_dialog() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available_with(
        Some("<b>x</b>\x1b[2J [a](https://evil.example)\u{202e}"),
        None,
    ));
    assert_eq!(plain(&rig.model()), "<b>x</b>[2J [a](https://evil.example)");
}

#[test]
fn maximum_size_notes_render_in_the_dialog() {
    let long = "line of release notes\n".repeat(2 * MAX_RELEASE_NOTES_BYTES / 22);
    let mut rig = Rig::new(portable());
    let _ = rig.event(available_with(Some(&long), Some(RELEASE_PAGE)));
    let model = rig.model();
    let notes = plain(&model).to_owned();
    assert!(notes.len() <= MAX_RELEASE_NOTES_BYTES);
    let started = std::time::Instant::now();
    let mut ui = Ui::new(model.into_view());
    assert!(ui.focusables().len() >= 4);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "building the dialog took {:?}",
        started.elapsed()
    );
}

#[test]
fn a_download_shows_progress_with_cancel() {
    let mut rig = Rig::new(portable());
    rig.open(UpdateStatus::Downloading {
        done: 1024 * 1024,
        total: 4 * 1024 * 1024,
    });
    let model = rig.model();
    assert_eq!(model.title, "Downloading update");
    assert_eq!(model.lines[0], "1.0 MiB of 4.0 MiB (25 percent)");
    assert_eq!(model.progress, Some((1024 * 1024, 4 * 1024 * 1024)));
    assert_eq!(model.labels(), ["Cancel download", "Close"]);
    assert_eq!(model.focus, ids::CLOSE, "focus starts on the safe button");
}

#[test]
fn a_cancelled_install_shows_download_paused_with_resume() {
    let mut rig = Rig::new(portable());
    rig.open(install_failed(InstallError::Cancelled));
    let model = rig.model();
    assert_eq!(model.title, "Download paused");
    assert_eq!(model.labels(), ["Resume", "Close"]);
    let indicator = rig.updates.indicator().expect("indicator");
    assert_eq!(indicator.text, "Download paused");
}

#[test]
fn restart_required_offers_restart_now_and_later() {
    let mut rig = Rig::new(portable());
    rig.open(restart_required());
    let model = rig.model();
    assert_eq!(model.labels(), ["Restart now", "Later"]);
    assert_eq!(model.focus, ids::LATER, "focus starts on Later");
    assert_eq!(model.default, Some(Message::RestartNow), "nothing is lost");
    assert_eq!(model.cancel, Message::Close, "Escape is Later");

    rig.open_sessions(2);
    let model = rig.model();
    assert!(
        model
            .lines
            .contains(&"2 sessions open. Restarting closes them".to_owned())
    );
    assert_eq!(model.default, None, "Enter never closes sessions");
}

#[test]
fn a_downloaded_deb_shows_the_verified_package_and_its_command() {
    let package = PathBuf::from("/home/user/.local/share/transitus/updates/transitus-1.2.0.deb");
    let mut rig = Rig::new(InstallKind::Deb);
    rig.open(UpdateStatus::ManualInstall {
        version: v(1, 2),
        package: package.clone(),
    });
    let model = rig.model();
    assert_eq!(model.labels(), ["Copy command", "Close"]);
    assert_eq!(
        model.command.as_deref(),
        Some(
            "sudo apt install /home/user/.local/share/transitus/updates/transitus-1.2.0.deb && pkill -x 'transitus(-cli)?'"
        )
    );
    assert!(model.lines[0].contains("transitus-1.2.0.deb"));
}

#[test]
fn the_deb_command_quotes_what_a_shell_would_misread() {
    assert_eq!(
        install_command(Path::new("/tmp/a b/it's.deb")),
        "sudo apt install '/tmp/a b/it'\\''s.deb' && pkill -x 'transitus(-cli)?'"
    );
    assert_eq!(
        install_command(Path::new("/tmp/x;rm -rf ~.deb")),
        "sudo apt install '/tmp/x;rm -rf ~.deb' && pkill -x 'transitus(-cli)?'"
    );
    assert_eq!(
        install_command(Path::new("/tmp/transitus-1.2.0_amd64.deb")),
        "sudo apt install /tmp/transitus-1.2.0_amd64.deb && pkill -x 'transitus(-cli)?'"
    );
}

#[test]
fn a_waiting_install_says_when_it_happens() {
    let mut rig = Rig::new(portable());
    rig.open(UpdateStatus::Deferred {
        version: v(1, 2),
        until: DeferredUntil::NextStart,
    });
    let model = rig.model();
    assert_eq!(model.title, "Update 1.2.0 is waiting");
    assert_eq!(model.lines, [strings::UPDATE_WAITING_NEXT_START]);
    assert_eq!(model.labels(), ["Install now", "Close"]);
}

#[test]
fn installing_statuses_show_a_dialog_with_close_only() {
    for status in [
        UpdateStatus::Ready,
        UpdateStatus::Applying,
        UpdateStatus::InstallerLaunched { version: v(1, 2) },
    ] {
        let mut rig = Rig::new(portable());
        rig.open(status.clone());
        let model = rig.model();
        assert_eq!(model.title, "Installing update", "{status:?}");
        assert_eq!(model.labels(), ["Close"], "{status:?}");
    }
}

#[test]
fn statuses_without_news_have_no_dialog_and_never_open_one() {
    for status in [
        UpdateStatus::Disabled,
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::Checking,
        UpdateStatus::UpToDate,
    ] {
        let mut rig = Rig::new(portable());
        let _ = rig.event(status.clone());
        assert!(Model::build(&rig.updates).is_none(), "{status:?}");
        assert!(rig.updates.indicator().is_none(), "{status:?}");
        let _ = rig.send(Message::Open);
        assert!(!rig.updates.window_open(), "{status:?}");
    }
}

#[test]
fn the_dialog_exists_exactly_when_a_model_can_be_built() {
    let statuses = [
        UpdateStatus::Disabled,
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::Checking,
        UpdateStatus::UpToDate,
        available(),
        UpdateStatus::Downloading { done: 1, total: 2 },
        UpdateStatus::Ready,
        UpdateStatus::Applying,
        restart_required(),
        UpdateStatus::InstallerLaunched { version: v(1, 2) },
        UpdateStatus::ManualInstall {
            version: v(1, 2),
            package: PathBuf::from("a.deb"),
        },
        UpdateStatus::Deferred {
            version: v(1, 2),
            until: DeferredUntil::SessionsClose,
        },
        rejected(),
        install_failed(InstallError::Cancelled),
        failed(
            UpdateFailure::Check(UpdateCheckError::HttpStatus(500)),
            true,
        ),
    ];
    for status in statuses {
        let mut rig = Rig::new(portable());
        let _ = rig.event(status.clone());
        let built = Model::build(&rig.updates).is_some();
        assert_eq!(Model::exists(&rig.updates), built, "{status:?}");
        assert_eq!(rig.updates.indicator().is_some(), built, "{status:?}");
    }
}

#[test]
fn a_retryable_failure_offers_retry_and_a_policy_failure_only_close() {
    let mut rig = Rig::new(portable());
    rig.open(failed(
        UpdateFailure::Check(UpdateCheckError::Network("down".to_owned())),
        true,
    ));
    let model = rig.model();
    assert_eq!(model.title, "Update check failed");
    assert_eq!(model.labels(), ["Retry", "Close"]);
    assert_eq!(model.focus, ids::CLOSE);

    let _ = rig.event(install_failed(InstallError::Disabled));
    assert_eq!(rig.model().labels(), ["Close"]);
}

#[test]
fn storage_failures_offer_the_log_folder() {
    let mut rig = Rig::new(portable());
    rig.open(install_failed(InstallError::Io {
        context: "write",
        message: "disk".to_owned(),
    }));
    assert_eq!(rig.model().labels(), ["Retry", "Open log folder", "Close"]);
}

#[test]
fn a_rejected_download_says_so_offers_one_retry_and_never_install_anyway() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.event(rejected());
    let model = rig.model();
    assert!(model.lines[0].contains("rejected"), "{:?}", model.lines);
    assert!(model.lines[0].contains("Nothing was changed"));
    assert_eq!(model.labels(), ["Retry", "Release page", "Close"]);

    // The one manual retry asks the service to download again ...
    let _ = rig.send(Message::Retry);
    assert_eq!(rig.service.calls(), [Call::Install]);
    // ... and a second rejection offers no retry loop.
    let _ = rig.event(UpdateStatus::Downloading { done: 1, total: 2 });
    let _ = rig.event(rejected());
    let model = rig.model();
    assert_eq!(model.labels(), ["Release page", "Close"]);

    // No status ever offers a way past a failed verification.
    for status in [
        available(),
        rejected(),
        install_failed(InstallError::Cancelled),
    ] {
        let _ = rig.event(status);
        let model = rig.model();
        assert!(
            model
                .labels()
                .iter()
                .all(|label| !label.to_lowercase().contains("anyway")),
            "{:?}",
            model.labels()
        );
    }
}

#[test]
fn a_new_offer_gives_a_later_rejection_its_retry_back() {
    let mut rig = Rig::new(portable());
    rig.open(rejected());
    let _ = rig.send(Message::Retry);
    let _ = rig.event(rejected());
    assert!(!rig.model().labels().contains(&"Retry"));
    let _ = rig.event(available());
    let _ = rig.event(rejected());
    assert!(rig.model().labels().contains(&"Retry"));
}

#[test]
fn an_installer_result_is_a_one_time_notice_with_the_next_step() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    let log = PathBuf::from("updates").join("msi-1.2.0.log");
    let _ = rig.send(Message::Event(UpdateEvent::MsiInstallResult(
        MsiInstallResult::Failed {
            version: v(1, 2),
            status: MsiExitStatus::RebootRequired,
            log: log.clone(),
        },
    )));
    assert_eq!(
        rig.updates.indicator().expect("indicator").text,
        "Update 1.2.0 was not installed"
    );
    let _ = rig.send(Message::Open);
    let model = rig.model();
    assert_eq!(model.title, "Update 1.2.0 was not installed");
    assert!(
        model
            .lines
            .contains(&strings::UPDATE_NOTICE_NEXT_REBOOT.to_owned())
    );
    assert_eq!(model.labels(), ["Open log folder", "Close"]);
    assert_eq!(model.cancel, Message::DismissNotice);

    let _ = rig.send(Message::OpenLogFolder);
    assert_eq!(
        rig.opened.opened(),
        [Opened::Folder(PathBuf::from("updates"))]
    );

    let _ = rig.send(Message::DismissNotice);
    assert!(!rig.updates.window_open());
    assert_eq!(rig.updates.indicator(), None, "shown once");
    assert!(rig.updates.take_msi_result().is_none());
}

#[test]
fn install_now_asks_to_install() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert_eq!(rig.service.calls(), [Call::Install]);
    assert!(
        rig.updates.window_open(),
        "the dialog stays to show the progress"
    );
}

#[test]
fn remind_me_tomorrow_asks_for_a_day_and_closes() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.send(Message::RemindTomorrow);
    assert_eq!(
        rig.service.calls(),
        [Call::RemindLater(Duration::from_secs(24 * 60 * 60))]
    );
    assert!(!rig.updates.window_open());
}

#[test]
fn skip_this_version_skips_the_offered_version_and_closes() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.send(Message::Skip);
    assert_eq!(rig.service.calls(), [Call::Skip(v(1, 2))]);
    assert!(!rig.updates.window_open());
}

#[test]
fn cancel_download_cancels_and_resume_installs() {
    let mut rig = Rig::new(portable());
    rig.open(UpdateStatus::Downloading { done: 1, total: 2 });
    let _ = rig.send(Message::CancelDownload);
    assert_eq!(rig.service.calls(), [Call::Cancel]);

    let _ = rig.event(install_failed(InstallError::Cancelled));
    assert_eq!(rig.model().labels()[0], "Resume");
    let _ = rig.send(Message::Install);
    assert_eq!(rig.service.calls(), [Call::Cancel, Call::Install]);
}

#[test]
fn retry_checks_again_after_a_failed_check_and_installs_again_after_a_failed_install() {
    let mut rig = Rig::new(portable());
    rig.open(failed(
        UpdateFailure::Check(UpdateCheckError::Network("down".to_owned())),
        true,
    ));
    let _ = rig.send(Message::Retry);
    assert_eq!(rig.service.calls(), [Call::CheckNow]);

    let _ = rig.event(install_failed(InstallError::ApplyFailed("x".to_owned())));
    let _ = rig.send(Message::Retry);
    assert_eq!(rig.service.calls(), [Call::CheckNow, Call::Install]);
}

#[test]
fn restart_now_is_the_existing_message_and_later_closes() {
    let mut rig = Rig::new(portable());
    rig.open(restart_required());
    let model = rig.model();
    assert_eq!(model.buttons[0].message, Message::RestartNow);
    assert_eq!(model.buttons[1].message, Message::Close);
    let _ = rig.send(Message::Close);
    assert!(!rig.updates.window_open());
    assert!(
        rig.updates.indicator().is_some(),
        "Later keeps the indicator"
    );
}

#[test]
fn copy_command_copies_only_for_a_downloaded_package() {
    let mut rig = Rig::new(InstallKind::Deb);
    let _ = rig.event(available());
    assert_eq!(rig.send(Message::CopyCommand).units(), 0);
    let _ = rig.event(UpdateStatus::ManualInstall {
        version: v(1, 2),
        package: PathBuf::from("/tmp/transitus.deb"),
    });
    assert_eq!(rig.send(Message::CopyCommand).units(), 1);
}

#[test]
fn the_release_page_opens_only_the_validated_link() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.send(Message::ReleasePage);
    assert_eq!(rig.opened.opened(), [Opened::Url(RELEASE_PAGE.to_owned())]);

    let mut rig = Rig::new(portable());
    rig.open(available_with(None, Some("https://evil.example/x")));
    let _ = rig.send(Message::ReleasePage);
    assert_eq!(rig.opened.opened(), [], "a foreign link is never opened");
}

#[test]
fn the_release_page_stays_reachable_after_a_failure() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.event(rejected());
    let _ = rig.send(Message::ReleasePage);
    assert_eq!(rig.opened.opened(), [Opened::Url(RELEASE_PAGE.to_owned())]);
}

#[test]
fn the_log_folder_of_a_failure_is_the_app_log_folder() {
    let mut rig = Rig::new(portable());
    rig.open(install_failed(InstallError::ApplyFailed("x".to_owned())));
    let _ = rig.send(Message::OpenLogFolder);
    assert_eq!(
        rig.opened.opened(),
        [Opened::Folder(rig.paths.log_dir().to_path_buf())]
    );
}

#[test]
fn sessions_open_ask_to_close_them_and_declining_installs_on_next_start() {
    let mut rig = Rig::new(portable());
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 2 };
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert_eq!(
        rig.service.calls(),
        [Call::Install],
        "nothing is installed yet"
    );

    let model = rig.model();
    assert_eq!(model.title, "Install the update?");
    assert_eq!(model.lines[0], "2 sessions are open");
    assert_eq!(
        model.labels(),
        [
            "Close 2 sessions and install",
            "Install on next start",
            "Cancel"
        ]
    );
    assert_eq!(model.focus, ids::BACK, "focus starts on Cancel");
    assert_eq!(model.default, None, "Enter never closes sessions");
    assert_eq!(model.cancel, Message::Back);

    let _ = rig.send(Message::InstallNextStart);
    assert_eq!(
        rig.service.calls(),
        [Call::Install, Call::InstallOnNextStart]
    );
    assert!(!rig.updates.window_open(), "declining closes the dialog");
}

#[test]
fn closing_the_sessions_confirms_the_install() {
    let mut rig = Rig::new(portable());
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 1 };
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert_eq!(rig.model().labels()[0], "Close 1 session and install");
    let _ = rig.send(Message::Proceed);
    assert_eq!(rig.service.calls(), [Call::Install, Call::ConfirmInstall]);
}

#[test]
fn cancelling_the_confirmation_goes_back_to_the_details() {
    let mut rig = Rig::new(portable());
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 3 };
    rig.open(available());
    let _ = rig.send(Message::Install);
    let _ = rig.send(Message::Back);
    assert_eq!(rig.model().title, "Update available");
    assert_eq!(
        rig.service.calls(),
        [Call::Install],
        "nothing else was asked"
    );
}

#[test]
fn next_start_is_hidden_when_the_service_refuses_it() {
    let mut rig = Rig::new(portable());
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 2 };
    *rig.service.next_start.lock().expect("lock") = CommandOutcome::Refused(Refusal::NotAutomatic);
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert!(rig.model().labels().contains(&"Install on next start"));

    let _ = rig.send(Message::InstallNextStart);
    let model = rig.model();
    assert_eq!(model.labels(), ["Close 2 sessions and install", "Cancel"]);
    assert_eq!(
        model.feedback.as_deref(),
        Some(strings::UPDATE_FEEDBACK_NOT_AUTOMATIC)
    );
    assert!(rig.updates.window_open(), "the question stays");
}

#[test]
fn next_start_is_never_offered_where_the_install_cannot_run_unattended() {
    for kind in [
        msi(MsiScope::PerMachine),
        InstallKind::Deb,
        InstallKind::Unknown,
    ] {
        let mut rig = Rig::new(kind.clone());
        *rig.service.install.lock().expect("lock") =
            CommandOutcome::NeedsConfirmation { sessions: 2 };
        rig.open(available());
        let _ = rig.send(Message::Install);
        if matches!(kind, InstallKind::Deb) {
            continue; // a deb is not asked at all, see the next test
        }
        if matches!(kind, InstallKind::Msi { .. }) {
            // An MSI asks about closing Transitus first, then about the sessions.
            let _ = rig.send(Message::Proceed);
        }
        let model = rig.model();
        assert_eq!(model.title, "Install the update?", "{kind:?}");
        assert_eq!(model.lines[0], "2 sessions are open", "{kind:?}");
        assert!(
            !model.labels().contains(&"Install on next start"),
            "{kind:?}"
        );
    }
}

#[test]
fn a_deb_download_closes_nothing_so_it_is_not_asked_about_sessions() {
    let mut rig = Rig::new(InstallKind::Deb);
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 2 };
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert_eq!(rig.service.calls(), [Call::Install, Call::ConfirmInstall]);
    assert_eq!(
        rig.model().title,
        "Update available",
        "no question was shown"
    );
}

#[test]
fn an_msi_install_says_transitus_will_close_before_it_asks_the_service() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert_eq!(
        rig.service.calls(),
        [],
        "nothing is asked before the user agrees"
    );
    let model = rig.model();
    assert_eq!(model.title, "Install the update?");
    assert!(
        model
            .lines
            .contains(&strings::UPDATE_CONFIRM_MSI.to_owned())
    );
    assert!(model.lines[0].contains("close to install"));
    assert_eq!(model.labels(), ["Close Transitus and install", "Cancel"]);
    assert_eq!(model.default, None);
    assert_eq!(model.focus, ids::BACK);

    let _ = rig.send(Message::Proceed);
    assert_eq!(rig.service.calls(), [Call::Install]);
}

#[test]
fn a_per_machine_msi_confirmation_mentions_administrator_approval() {
    let mut rig = Rig::new(msi(MsiScope::PerMachine));
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert!(
        rig.model()
            .lines
            .contains(&strings::UPDATE_KIND_MSI_MACHINE.to_owned())
    );
}

#[test]
fn an_msi_install_with_sessions_open_asks_once_and_closes_them_on_confirm() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    rig.open_sessions(2);
    rig.open(available());
    let _ = rig.send(Message::Install);
    let model = rig.model();
    assert_eq!(
        model.labels(),
        [
            "Close 2 sessions and install",
            "Install on next start",
            "Cancel"
        ]
    );
    assert!(
        model
            .lines
            .contains(&strings::UPDATE_CONFIRM_MSI.to_owned())
    );
    let _ = rig.send(Message::Proceed);
    assert_eq!(rig.service.calls(), [Call::ConfirmInstall]);
}

#[test]
fn sessions_that_opened_meanwhile_are_asked_about_after_the_msi_question() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 4 };
    rig.open(available());
    let _ = rig.send(Message::Install);
    let _ = rig.send(Message::Proceed);
    assert_eq!(rig.service.calls(), [Call::Install]);
    assert_eq!(rig.model().labels()[0], "Close 4 sessions and install");
    let _ = rig.send(Message::Proceed);
    assert_eq!(rig.service.calls(), [Call::Install, Call::ConfirmInstall]);
}

#[test]
fn next_start_is_offered_by_install_type_and_release_builds_only() {
    let release = Recorder::new(portable());
    assert_eq!(
        next_start_for(release.as_ref(), &portable()),
        NextStart::Offered
    );
    assert_eq!(
        next_start_for(release.as_ref(), &msi(MsiScope::PerUser)),
        NextStart::Offered
    );
    for kind in [
        msi(MsiScope::PerMachine),
        InstallKind::Deb,
        InstallKind::Unknown,
    ] {
        assert_eq!(
            next_start_for(release.as_ref(), &kind),
            NextStart::Hidden,
            "{kind:?}"
        );
    }
}

#[test]
fn a_busy_or_refused_command_says_why_and_keeps_the_dialog() {
    let cases = [
        (CommandOutcome::Busy, strings::UPDATE_FEEDBACK_BUSY),
        (
            CommandOutcome::Refused(Refusal::NoUpdate),
            strings::UPDATE_FEEDBACK_NO_UPDATE,
        ),
        (
            CommandOutcome::Refused(Refusal::Disabled),
            strings::UPDATE_FEEDBACK_DISABLED,
        ),
        (
            CommandOutcome::Refused(Refusal::RestartPending),
            strings::UPDATE_FEEDBACK_RESTART_PENDING,
        ),
    ];
    for (outcome, text) in cases {
        let mut rig = Rig::new(portable());
        *rig.service.install.lock().expect("lock") = outcome;
        rig.open(available());
        let _ = rig.send(Message::Install);
        assert_eq!(rig.model().feedback.as_deref(), Some(text));
        assert!(rig.updates.window_open());
    }
}

#[test]
fn the_indicator_opens_the_dialog_and_close_closes_it() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available());
    assert!(!rig.updates.window_open(), "never opens by itself");
    let opened = rig.send(Message::Open);
    assert!(rig.updates.window_open());
    assert_eq!(
        opened.units(),
        2,
        "asks what has focus, then focuses the safe button"
    );
    let again = rig.send(Message::Open);
    assert_eq!(again.units(), 1, "a reopen keeps the first focus answer");
    let closed = rig.send(Message::Close);
    assert!(!rig.updates.window_open());
    assert_eq!(closed.units(), 0, "nothing was remembered to restore");
}

#[test]
fn a_remembered_focus_is_given_back_on_close() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let _ = rig.send(Message::Remembered(Id::new(
        crate::updates::view::INDICATOR_ID,
    )));
    let closed = rig.send(Message::Close);
    assert_eq!(closed.units(), 1);
}

#[test]
fn opening_the_open_window_again_keeps_its_question() {
    let mut rig = Rig::new(portable());
    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 2 };
    rig.open(available());
    let _ = rig.send(Message::Install);
    let again = rig.send(Message::Open);
    assert_eq!(rig.model().title, "Install the update?");
    assert_eq!(again.units(), 1, "focus goes to the question's safe button");
}

#[test]
fn a_window_the_os_closed_closes_the_update_ui_and_gives_focus_back() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    rig.open(available());
    let _ = rig.send(Message::Remembered(Id::new(
        crate::updates::view::INDICATOR_ID,
    )));
    let _ = rig.send(Message::Install);
    let closed = rig.updates.window_closed();
    assert!(!rig.updates.window_open());
    assert_eq!(closed.units(), 1, "the remembered focus is restored");
    let _ = rig.send(Message::Open);
    assert_eq!(
        rig.model().title,
        "Update available",
        "the question was dropped with the window"
    );
    assert_eq!(rig.service.calls(), [], "closing asked the service nothing");
}

#[test]
fn an_open_dialog_closes_when_nothing_is_left_to_show() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    assert!(rig.updates.window_open());
    let _ = rig.event(UpdateStatus::UpToDate);
    assert!(!rig.updates.window_open());
    let _ = rig.event(available());
    assert!(
        !rig.updates.window_open(),
        "it does not come back by itself"
    );
}

#[test]
fn the_dialog_follows_the_status_while_it_is_open() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let progress = rig.event(UpdateStatus::Downloading { done: 1, total: 2 });
    assert_eq!(rig.model().title, "Downloading update");
    assert_eq!(progress.units(), 1, "the new dialog asks for its own focus");
    let _ = rig.event(restart_required());
    assert_eq!(rig.model().title, "Restart to finish the update");
}

#[test]
fn a_status_event_ends_a_confirmation() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    rig.open(available());
    let _ = rig.send(Message::Install);
    assert_eq!(rig.model().title, "Install the update?");
    let _ = rig.event(UpdateStatus::Downloading { done: 0, total: 10 });
    assert_eq!(rig.model().title, "Downloading update");
}

#[test]
fn without_a_service_there_is_nothing_to_show() {
    let mut updates = Updates::default();
    let (windows, _open) = WindowModes::new(WindowMode::Central, policy());
    assert!(updates.indicator().is_none());
    assert!(!updates.window_open());
    let _ = updates.update(Message::Open, &windows);
    let _ = updates.update(Message::Install, &windows);
    assert!(!updates.window_open());
}

/// The dialog on screen, as a headless user interface.
fn ui(rig: &Rig) -> Ui<'static, Message> {
    Ui::new(rig.model().into_view())
}

#[test]
fn escape_closes_the_dialog_and_backs_out_of_a_confirmation() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let mut keys = ui(&rig);
    assert_eq!(
        keys.send(&[press(Named::Escape, false)], None),
        vec![Message::Close]
    );
    assert!(
        keys.send(&[press(Named::Escape, true)], None).is_empty(),
        "a held Escape does not repeat"
    );

    *rig.service.install.lock().expect("lock") = CommandOutcome::NeedsConfirmation { sessions: 2 };
    let _ = rig.send(Message::Install);
    let mut keys = ui(&rig);
    assert_eq!(
        keys.send(&[press(Named::Escape, false)], None),
        vec![Message::Back]
    );
}

#[test]
fn escape_on_the_installer_notice_dismisses_it() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    let _ = rig.send(Message::Event(UpdateEvent::MsiInstallResult(
        failed_install(),
    )));
    let _ = rig.send(Message::Open);
    let mut keys = ui(&rig);
    assert_eq!(
        keys.send(&[press(Named::Escape, false)], None),
        vec![Message::DismissNotice]
    );
}

#[test]
fn enter_installs_only_on_release_and_only_when_nothing_else_took_it() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let mut keys = ui(&rig);
    // Nothing focused: the press only arms the default ...
    assert!(keys.send(&[press(Named::Enter, false)], None).is_empty());
    // ... a repeat does not fire it ...
    assert!(keys.send(&[press(Named::Enter, true)], None).is_empty());
    // ... and the release does.
    assert_eq!(
        keys.send(&[release(Named::Enter)], None),
        vec![Message::Install]
    );

    // An Enter that went down before the dialog existed is not an install.
    let mut keys = ui(&rig);
    assert!(keys.send(&[release(Named::Enter)], None).is_empty());
}

#[test]
fn enter_on_the_focused_close_button_closes_instead_of_installing() {
    let mut rig = Rig::new(portable());
    rig.open(available());
    let mut keys = ui(&rig);
    keys.focus(rig.model().focus);
    assert_eq!(keys.focused(), Some(Ui::<Message>::named(ids::CLOSE)));
    assert_eq!(keys.tap(Named::Enter), vec![Message::Close]);
}

#[test]
fn enter_never_confirms_closing_sessions_or_transitus() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    rig.open_sessions(2);
    rig.open(available());
    let _ = rig.send(Message::Install);
    let mut keys = ui(&rig);
    assert!(
        keys.send(&[press(Named::Enter, false), release(Named::Enter)], None)
            .is_empty(),
        "no default on a confirmation"
    );
    keys.focus(rig.model().focus);
    assert_eq!(
        keys.tap(Named::Enter),
        vec![Message::Back],
        "the focused button is Cancel"
    );
}

#[test]
fn enter_restarts_only_when_no_session_would_close() {
    let mut rig = Rig::new(portable());
    rig.open(restart_required());
    let mut keys = ui(&rig);
    keys.focus(rig.model().focus);
    assert_eq!(
        keys.tap(Named::Enter),
        vec![Message::Close],
        "focus starts on Later"
    );
    let mut keys = ui(&rig);
    assert_eq!(
        keys.send(&[press(Named::Enter, false), release(Named::Enter)], None),
        vec![Message::RestartNow]
    );

    rig.open_sessions(1);
    let mut keys = ui(&rig);
    assert!(
        keys.send(&[press(Named::Enter, false), release(Named::Enter)], None)
            .is_empty()
    );
}

#[test]
fn tab_reaches_every_button_of_every_dialog() {
    let mut rigs = Vec::new();
    for (kind, status) in [
        (portable(), available()),
        (portable(), remembered()),
        (portable(), UpdateStatus::Downloading { done: 1, total: 2 }),
        (portable(), install_failed(InstallError::Cancelled)),
        (portable(), restart_required()),
        (portable(), rejected()),
        (
            InstallKind::Deb,
            UpdateStatus::ManualInstall {
                version: v(1, 2),
                package: PathBuf::from("/tmp/a.deb"),
            },
        ),
        (
            portable(),
            UpdateStatus::Deferred {
                version: v(1, 2),
                until: DeferredUntil::SessionsClose,
            },
        ),
    ] {
        let mut rig = Rig::new(kind);
        rig.open(status);
        rigs.push(rig);
    }
    let mut confirm = Rig::new(portable());
    *confirm.service.install.lock().expect("lock") =
        CommandOutcome::NeedsConfirmation { sessions: 2 };
    confirm.open(available());
    let _ = confirm.send(Message::Install);
    rigs.push(confirm);

    for rig in rigs {
        let model = rig.model();
        let mut keys = ui(&rig);
        let mut reached = Vec::new();
        let enabled: Vec<&Button> = model
            .buttons
            .iter()
            .filter(|button| button.enabled)
            .collect();
        for _ in 0..enabled.len() {
            keys.tab();
            reached.push(keys.focused().expect("a button has focus"));
        }
        let expected: Vec<String> = enabled
            .iter()
            .map(|button| Ui::<Message>::named(button.id))
            .collect();
        assert_eq!(reached, expected, "{}", model.title);
    }
}

#[test]
fn every_dialog_starts_on_a_button_that_does_not_install() {
    let mut safe = Vec::new();
    for (kind, status) in [
        (portable(), available()),
        (portable(), remembered()),
        (portable(), UpdateStatus::Downloading { done: 1, total: 2 }),
        (portable(), install_failed(InstallError::Cancelled)),
        (portable(), restart_required()),
        (portable(), rejected()),
        (
            portable(),
            UpdateStatus::Deferred {
                version: v(1, 2),
                until: DeferredUntil::NextStart,
            },
        ),
    ] {
        let mut rig = Rig::new(kind);
        rig.open(status);
        safe.push(rig.model());
    }
    for model in safe {
        let focused = model
            .buttons
            .iter()
            .find(|button| button.id == model.focus)
            .unwrap_or_else(|| panic!("{} has its focus button", model.title));
        assert!(
            !matches!(
                focused.message,
                Message::Install | Message::Proceed | Message::RestartNow | Message::Retry
            ),
            "{}: focus starts on {}",
            model.title,
            focused.label
        );
    }
}

fn base() -> Element<'static, Message> {
    iced::widget::space().into()
}

#[test]
fn the_status_bar_gets_the_update_pill_only_when_there_is_news() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(UpdateStatus::UpToDate);
    assert!(rig.updates.status_pill(|message| message).is_none());

    let _ = rig.event(available());
    let pill = rig.updates.status_pill(|message| message).expect("a pill");
    let mut ui = Ui::new(iced::widget::row![base(), pill].into());
    ui.tab();
    assert_eq!(ui.focused(), Some(Ui::<Message>::named(view::INDICATOR_ID)));
    assert_eq!(ui.tap(Named::Enter), vec![Message::Open]);
}

#[test]
fn the_window_has_content_only_while_it_is_open() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available());
    assert!(
        rig.updates.window_view().is_none(),
        "closed: nothing is drawn"
    );

    let _ = rig.send(Message::Open);
    let buttons = rig.model().buttons.len();
    let mut ui = Ui::new(rig.updates.window_view().expect("open"));
    assert_eq!(ui.focusables().len(), buttons, "every button is on screen");
}

#[test]
fn the_window_content_fills_the_window_with_the_buttons_at_the_bottom() {
    // The harness lays views out in a 900x700 window; the content has 16 px of padding.
    for status in [available(), UpdateStatus::Downloading { done: 1, total: 2 }] {
        let mut rig = Rig::new(portable());
        rig.open(status.clone());
        let mut ui = Ui::new(rig.model().into_view());
        let buttons = ui.bounds_of(ids::BUTTONS).expect("the button row");
        assert!(
            (buttons.y + buttons.height - (700.0 - 16.0)).abs() < 1.0,
            "{status:?}: {buttons:?}"
        );
        assert!(
            (buttons.width - (900.0 - 32.0)).abs() < 1.0,
            "{status:?}: {buttons:?}"
        );
    }
}

/// Where the changelog scroll area and the full-width button row end.
#[derive(Default)]
struct Edges {
    scroll_right: Option<f32>,
    buttons_right: Option<f32>,
}

impl iced::advanced::widget::Operation for Edges {
    fn container(&mut self, id: Option<&iced::advanced::widget::Id>, bounds: iced::Rectangle) {
        if id == Some(&iced::advanced::widget::Id::new(ids::BUTTONS)) {
            self.buttons_right = Some(bounds.x + bounds.width);
        }
    }

    fn scrollable(
        &mut self,
        _: Option<&iced::advanced::widget::Id>,
        bounds: iced::Rectangle,
        _: iced::Rectangle,
        _: iced::Vector,
        _: &mut dyn iced::advanced::widget::operation::Scrollable,
    ) {
        self.scroll_right = Some(bounds.x + bounds.width);
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

#[test]
fn the_changelog_scroll_area_spans_the_section_whatever_the_notes_say() {
    let tall = "A line of release notes\n".repeat(60);
    let long = "Words that run on and on. ".repeat(80);
    for (notes, formatted) in [
        ("Fixes\nMore fixes", false),
        (long.as_str(), false),
        (tall.as_str(), false),
        (MARKDOWN, true),
        (long.as_str(), true),
    ] {
        let mut rig = Rig::new(portable());
        let _ = rig.event(if formatted {
            available_markdown(notes, None)
        } else {
            available_with(Some(notes), None)
        });
        let mut probe = crate::panels::focus_probe::Probe::sized(
            rig.model().into_view(),
            iced::Size::new(900.0, 700.0),
        );
        let mut edges = Edges::default();
        probe.operate(&mut edges);

        let card_inner_right = edges.buttons_right.expect("the button row")
            - crate::style::BORDER
            - crate::style::SPACE_MD;
        let scroll_right = edges.scroll_right.expect("the changelog scroll area");
        assert!(
            (scroll_right - card_inner_right).abs() < 0.5,
            "{scroll_right} against {card_inner_right} for {:?}",
            notes.lines().next()
        );
    }
}

const MARKDOWN: &str = "## Fixes\n\n- **ssh:** keeps the connection";

fn available_markdown(markdown: &str, plain: Option<&str>) -> UpdateStatus {
    UpdateStatus::Available {
        info: Box::new(UpdateInfo {
            release_notes_markdown: Some(markdown.to_owned()),
            ..info(plain, Some(RELEASE_PAGE))
        }),
        decision: InstallDecision::NotifyOnly,
    }
}

/// The formatted document the changelog shows.
fn document(model: &Model) -> &MarkdownDoc {
    match &model.notes {
        Some(Notes::Markdown(doc)) => doc,
        other => panic!("not formatted notes: {other:?}"),
    }
}

/// How far down the changelog is scrolled.
fn scrolled(ui: &mut Ui<'_, Message>) -> f32 {
    struct Translation(Arc<Mutex<f32>>);

    impl iced::advanced::widget::Operation for Translation {
        fn scrollable(
            &mut self,
            _: Option<&Id>,
            _: iced::Rectangle,
            _: iced::Rectangle,
            translation: iced::Vector,
            _: &mut dyn iced::advanced::widget::operation::Scrollable,
        ) {
            *self.0.lock().expect("lock") = translation.y;
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    let found = Arc::new(Mutex::new(0.0));
    ui.run(Box::new(Translation(Arc::clone(&found))));
    *found.lock().expect("lock")
}

#[test]
fn markdown_notes_are_drawn_without_their_markup() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available_markdown(MARKDOWN, Some("Fixes plain")));
    let model = rig.model();
    assert_eq!(document(&model).text(), "Fixes\nssh: keeps the connection");
    assert!(!model.notes_link);
    let _ = Ui::new(model.into_view());

    // A new offer is parsed again, the same one is kept.
    let _ = rig.event(available_markdown("Other", None));
    assert_eq!(document(&rig.model()).text(), "Other");
    let first = rig.updates.ui.markdown.clone().expect("parsed");
    let _ = rig.event(available_markdown("Other", None));
    let second = rig.updates.ui.markdown.clone().expect("parsed");
    assert!(Arc::ptr_eq(&first, &second));
}

#[test]
fn without_markdown_the_plain_notes_show_as_before() {
    let mut rig = Rig::new(portable());
    let _ = rig.event(available_with(Some("## not a heading **here**"), None));
    assert_eq!(plain(&rig.model()), "## not a heading **here**");
}

#[test]
fn markdown_that_cannot_be_shown_falls_back_to_the_plain_notes() {
    let over = "a".repeat(MAX_RELEASE_NOTES_BYTES + 1);
    for markdown in [over.as_str(), "<!-- nothing -->", " \n\n "] {
        let mut rig = Rig::new(portable());
        let _ = rig.event(available_markdown(markdown, Some("Plain notes")));
        assert_eq!(plain(&rig.model()), "Plain notes", "{markdown:.20}");
        let _ = rig.event(available_markdown(markdown, None));
        assert_eq!(plain(&rig.model()), strings::UPDATE_NO_NOTES);
        assert!(rig.model().notes_link);
    }
}

#[test]
fn hostile_markdown_opens_nothing() {
    let pages = [
        "https://evil.example/applications/transitus/-/releases/v1.2.0",
        "http://github.com/rwobig93/Transitus/releases/tag/v1.2.0",
        "javascript:alert(1)",
        "https://github.com.evil.example/rwobig93/Transitus/releases/tag/v1.2.0",
        "https://gitlab.wobig.tech/applications/other/-/releases/v1.2.0",
        "https://gitlab.wobig.tech/applications/transitus/-/issues/1",
        "https://gitlab.wobig.tech/applications/transitus/-/releases/../issues/1",
    ];
    let markdown: String = pages.map(|page| format!("- [x]({page})\n")).concat();
    let mut rig = Rig::new(portable());
    rig.open(available_markdown(&markdown, None));
    assert!(document(&rig.model()).links().is_empty());
    assert_eq!(ui(&rig).focusables().len(), rig.model().buttons.len());
    for page in pages {
        let _ = rig.send(Message::NotesLink(page.to_owned()));
    }
    assert_eq!(rig.opened.opened(), []);
}

#[test]
fn an_allowed_release_link_opens_once() {
    let mut rig = Rig::new(portable());
    rig.open(available_markdown(
        &format!("See [the notes]({RELEASE_PAGE})"),
        None,
    ));
    let mut keys = ui(&rig);
    keys.tab();
    let messages = keys.tap(Named::Enter);
    assert_eq!(messages, [Message::NotesLink(RELEASE_PAGE.to_owned())]);
    for message in messages {
        let _ = rig.send(message);
    }
    assert_eq!(rig.opened.opened(), [Opened::Url(RELEASE_PAGE.to_owned())]);
}

#[test]
fn page_keys_scroll_the_changelog() {
    let tall = "A line of release notes\n\n".repeat(60);
    for status in [
        available_markdown(&tall, None),
        available_with(Some(&tall), None),
    ] {
        let mut rig = Rig::new(portable());
        rig.open(status);
        let mut shown = ui(&rig);
        let mut press_and_scroll = |key| {
            let messages = shown.send(&[press(key, false)], None);
            let [Message::NotesScroll(scroll)] = messages[..] else {
                panic!("{key:?}: {messages:?}");
            };
            assert_eq!(rig.send(Message::NotesScroll(scroll)).units(), 1);
            shown.run(Box::new(scroll.operation(Id::new(ids::NOTES_SCROLL))));
            scrolled(&mut shown)
        };
        let page = press_and_scroll(Named::PageDown);
        assert!(page > 0.0, "{page}");
        let end = press_and_scroll(Named::End);
        assert!(end > page, "{end}");
        let back = press_and_scroll(Named::PageUp);
        assert!(back < end, "{back}");
        assert_eq!(press_and_scroll(Named::Home), 0.0);
    }
}

#[test]
fn tab_scrolls_a_focused_link_into_view() {
    let markdown = format!(
        "{}[the notes]({RELEASE_PAGE})",
        "A line of release notes\n\n".repeat(60)
    );
    let mut rig = Rig::new(portable());
    rig.open(available_markdown(&markdown, None));
    let mut shown = ui(&rig);
    assert_eq!(scrolled(&mut shown), 0.0);
    shown.send(&[press(Named::Tab, false)], None);
    let at = scrolled(&mut shown);
    assert!(at > 0.0, "{at}");

    // The footer is outside the scroll area: focusing it moves nothing.
    shown.send(&[press(Named::Tab, false)], None);
    assert_eq!(scrolled(&mut shown), at);
}

fn failed_install() -> MsiInstallResult {
    MsiInstallResult::Failed {
        version: v(1, 2),
        status: MsiExitStatus::Failure,
        log: PathBuf::from("updates").join("install.log"),
    }
}

/// A rig whose start followed an update to 1.2.0, with `notes` as its changelog.
fn updated_rig(from: Option<Version>, notes: &str) -> Rig {
    let mut rig = Rig::new(portable());
    notes.clone_into(&mut rig.updates.installed_notes);
    let _ = rig.send(Message::Event(UpdateEvent::VersionChanged {
        from,
        to: v(1, 2),
    }));
    rig
}

#[test]
fn the_notice_names_both_versions_and_draws_the_notes() {
    let mut rig = updated_rig(Some(v(1, 1)), MARKDOWN);
    let indicator = rig.updates.indicator().expect("a pill");
    assert_eq!(indicator.text, "Update 1.2.0 installed");
    // A notice: a right click dismisses it for good.
    assert_eq!(
        indicator,
        Indicator::of_notice(&MsiInstallResult::Succeeded { version: v(1, 2) })
    );

    let _ = rig.send(Message::Open);
    let model = rig.model();
    assert_eq!(model.title, "Transitus updated to 1.2.0");
    assert_eq!(
        model.lines,
        ["Transitus was updated from version 1.1.0 to version 1.2.0"]
    );
    assert_eq!(document(&model).text(), "Fixes\nssh: keeps the connection");
    assert_eq!(model.labels(), ["Release page", "Close"]);
    assert_eq!(model.focus, ids::CLOSE);
    assert_eq!(model.cancel, Message::DismissNotice);
    assert_eq!(model.default, None);
}

#[test]
fn without_notes_there_is_the_sentence_and_the_release_page() {
    let mut rig = updated_rig(None, "");
    let _ = rig.send(Message::Open);
    let model = rig.model();
    assert_eq!(model.lines, ["Transitus was updated to version 1.2.0"]);
    assert_eq!(model.notes, None);
    assert!(!model.notes_link);

    let _ = rig.send(Message::ReleasePage);
    assert_eq!(
        rig.opened.opened(),
        [Opened::Url(
            "https://github.com/rwobig93/Transitus/releases/tag/v1.2.0".to_owned()
        )]
    );
}

#[test]
fn close_and_dismiss_clear_the_notice_for_good() {
    let mut rig = updated_rig(Some(v(1, 1)), MARKDOWN);
    let _ = rig.send(Message::Open);
    // Closing the window through the OS keeps the notice.
    let _ = rig.updates.window_closed();
    assert!(rig.updates.indicator().is_some());

    let _ = rig.send(Message::Open);
    let _ = rig.send(Message::DismissNotice);
    assert!(!rig.updates.window_open());
    assert_eq!(rig.updates.indicator(), None);
    let _ = rig.send(Message::Open);
    assert!(!rig.updates.window_open());
}

#[test]
fn a_failed_installer_result_comes_first_and_an_offer_after_the_notice() {
    let mut rig = updated_rig(Some(v(1, 1)), MARKDOWN);
    let _ = rig.send(Message::Event(UpdateEvent::MsiInstallResult(
        failed_install(),
    )));
    let _ = rig.event(available());
    let _ = rig.send(Message::Open);
    assert_eq!(rig.model().title, "Update 1.2.0 was not installed");

    let _ = rig.send(Message::DismissNotice);
    let _ = rig.send(Message::Open);
    assert_eq!(rig.model().title, "Transitus updated to 1.2.0");
    assert!(
        rig.updates.offer().is_some(),
        "the title bar still shows it"
    );

    let _ = rig.send(Message::DismissNotice);
    let _ = rig.send(Message::Open);
    assert_eq!(rig.model().title, strings::UPDATE_DETAILS_TITLE);
}

#[test]
fn a_succeeded_installer_result_adds_no_second_notice() {
    let mut rig = Rig::new(msi(MsiScope::PerUser));
    let _ = rig.send(Message::Event(UpdateEvent::MsiInstallResult(
        MsiInstallResult::Succeeded { version: v(1, 2) },
    )));
    assert_eq!(rig.updates.indicator(), None);
    assert!(rig.updates.take_msi_result().is_none());
}

#[test]
fn page_keys_scroll_the_installed_changelog() {
    let mut rig = updated_rig(Some(v(1, 1)), &"A line of release notes\n\n".repeat(60));
    let _ = rig.send(Message::Open);
    let mut shown = ui(&rig);
    let messages = shown.send(&[press(Named::PageDown, false)], None);
    let [Message::NotesScroll(scroll)] = messages[..] else {
        panic!("{messages:?}");
    };
    shown.run(Box::new(scroll.operation(Id::new(ids::NOTES_SCROLL))));
    assert!(scrolled(&mut shown) > 0.0);
}

#[test]
fn embedded_notes_are_empty_or_parse_as_markdown() {
    let notes = Updates::default().installed_notes;
    assert!(notes.is_empty() || Notes::markdown(&notes).is_some());
}
