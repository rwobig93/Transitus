//! Test doubles shared by the health and relaunch tests: a recording [`Spawner`] with scripted
//! children, a fixed [`ElevationProbe`], a platform whose "running executable" swap is a copy,
//! and a portable install laid out the way an applied update leaves it.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use semver::Version;

use super::{
    ChildExit, ElevationProbe, LaunchSpec, LaunchedProcess, Relauncher, Spawner, WhenElevated,
};
use crate::health::{PendingStart, SwapLayout, UpdateHealth};
use crate::install::{
    InstallPlatform, MsiLaunch, MsiRegistration, MsiScope, SwapRecord, executable_name,
};

pub(crate) fn v(text: &str) -> Version {
    Version::parse(text).expect("version")
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("lock")
}

/// How a spawn was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Detached,
    Shell,
}

/// What one detached child does: `effect` runs when it is spawned (standing in for what the
/// real program does at start), then it exits with `exit` (`None`: runs on).
pub(crate) struct ChildScript {
    pub exit: Option<ChildExit>,
    pub effect: Box<dyn FnOnce() + Send>,
}

impl ChildScript {
    pub fn exits(exit: ChildExit) -> Self {
        Self {
            exit: Some(exit),
            effect: Box::new(|| {}),
        }
    }

    pub fn runs() -> Self {
        Self {
            exit: None,
            effect: Box::new(|| {}),
        }
    }

    pub fn with_effect(mut self, effect: impl FnOnce() + Send + 'static) -> Self {
        self.effect = Box::new(effect);
        self
    }
}

struct FakeChild {
    exit: Option<ChildExit>,
}

impl LaunchedProcess for FakeChild {
    fn id(&self) -> u32 {
        4711
    }

    fn try_exit(&mut self) -> io::Result<Option<ChildExit>> {
        Ok(self.exit)
    }
}

/// Records every spawn; detached children follow the queued scripts (then run on).
#[derive(Default)]
pub(crate) struct FakeSpawner {
    pub calls: Mutex<Vec<(Route, LaunchSpec)>>,
    pub children: Mutex<VecDeque<ChildScript>>,
    pub detached_error: Option<io::ErrorKind>,
    pub shell_error: Option<io::ErrorKind>,
}

impl FakeSpawner {
    pub fn with_children(children: impl IntoIterator<Item = ChildScript>) -> Self {
        Self {
            children: Mutex::new(children.into_iter().collect()),
            ..Self::default()
        }
    }

    pub fn calls(&self) -> Vec<(Route, LaunchSpec)> {
        lock(&self.calls).clone()
    }

    pub fn routes(&self) -> Vec<Route> {
        self.calls().into_iter().map(|(route, _)| route).collect()
    }
}

impl Spawner for FakeSpawner {
    fn spawn_detached(&self, spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
        lock(&self.calls).push((Route::Detached, spec.clone()));
        if let Some(kind) = self.detached_error {
            return Err(io::Error::new(kind, "simulated spawn failure"));
        }
        let script = lock(&self.children)
            .pop_front()
            .unwrap_or_else(ChildScript::runs);
        (script.effect)();
        Ok(Box::new(FakeChild { exit: script.exit }))
    }

    fn spawn_through_shell(&self, spec: &LaunchSpec) -> io::Result<()> {
        lock(&self.calls).push((Route::Shell, spec.clone()));
        match self.shell_error {
            Some(kind) => Err(io::Error::new(kind, "simulated shell failure")),
            None => Ok(()),
        }
    }
}

/// A fixed elevation answer, or an error.
pub(crate) struct FixedElevation(pub Option<bool>);

impl ElevationProbe for FixedElevation {
    fn is_elevated(&self) -> io::Result<bool> {
        self.0
            .ok_or_else(|| io::Error::other("simulated token query failure"))
    }
}

/// A relauncher over `spawner` that is (or is not) elevated, with `policy`.
pub(crate) fn relauncher(
    spawner: &Arc<FakeSpawner>,
    elevated: Option<bool>,
    policy: WhenElevated,
) -> Relauncher {
    Relauncher::new(
        Arc::clone(spawner) as Arc<dyn Spawner>,
        Arc::new(FixedElevation(elevated)),
    )
    .when_elevated(policy)
}

/// An unelevated relauncher over `spawner`.
pub(crate) fn unelevated(spawner: &Arc<FakeSpawner>) -> Relauncher {
    relauncher(spawner, Some(false), WhenElevated::DoNotRelaunch)
}

/// Stands in for `self_replace`: the target is not really running, so a copy has the same
/// effect. Also answers detection queries for the MSI helper tests.
#[derive(Default)]
pub(crate) struct CopyPlatform {
    pub replace_error: Option<io::ErrorKind>,
    /// Replacing the executable panics: the process ends in the middle of a rollback.
    pub crash_on_replace: bool,
    pub msi: Vec<MsiRegistration>,
    pub replaced: Mutex<usize>,
    /// Whether the swap record exists, at each flush of a swap.
    pub recorded_at_flush: Mutex<Vec<bool>>,
}

impl InstallPlatform for CopyPlatform {
    fn current_exe(&self) -> io::Result<PathBuf> {
        Err(io::Error::other("not used"))
    }

    fn env_var(&self, _name: &str) -> Option<OsString> {
        None
    }

    fn msi_registrations(&self) -> Vec<MsiRegistration> {
        self.msi.clone()
    }

    fn msi_default_folder(&self, _scope: MsiScope) -> Option<PathBuf> {
        None
    }

    fn deb_package_installed(&self) -> bool {
        false
    }

    fn replace_running_exe(&self, current_exe: &Path, new_exe: &Path) -> io::Result<()> {
        assert!(!self.crash_on_replace, "simulated crash");
        if let Some(kind) = self.replace_error {
            return Err(io::Error::new(kind, "simulated swap failure"));
        }
        fs::copy(new_exe, current_exe)?;
        *lock(&self.replaced) += 1;
        Ok(())
    }

    fn launch_msiexec(&self, _launch: &MsiLaunch) -> io::Result<Option<u32>> {
        Err(io::Error::other("not used"))
    }

    fn flush_swapped(&self, install_dir: &Path, _executable: &Path) -> io::Result<()> {
        let work = install_dir.join(crate::install::UPDATE_DIR_NAME);
        lock(&self.recorded_at_flush).push(SwapRecord::is_present(&work));
        Ok(())
    }
}

pub(crate) const FROM: &str = "1.0.0";
pub(crate) const TO: &str = "1.1.0";

/// A portable install right after an update from [`FROM`] to [`TO`]: the new files live, the
/// previous ones in `.transitus-update/rollback-1.0.0`, user data in `data/`, and the marker.
pub(crate) struct PortableInstall {
    pub temp: tempfile::TempDir,
    pub app: PathBuf,
    pub downloads: PathBuf,
    pub platform: Arc<CopyPlatform>,
}

impl PortableInstall {
    pub fn new() -> Self {
        Self::with_platform(CopyPlatform::default())
    }

    pub fn with_platform(platform: CopyPlatform) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let app = temp.path().join("app");
        let rollback = app
            .join(crate::install::UPDATE_DIR_NAME)
            .join(format!("rollback-{FROM}"));
        fs::create_dir_all(app.join("data")).expect("data");
        fs::create_dir_all(&rollback).expect("rollback");
        fs::write(app.join(executable_name()), b"new gui").expect("exe");
        fs::write(app.join("portable"), b"new marker").expect("marker");
        fs::write(app.join("lib.txt"), b"new lib").expect("lib");
        fs::write(app.join("added.txt"), b"only in the new version").expect("added");
        fs::write(app.join("data").join("settings.toml"), b"user data").expect("settings");
        fs::write(rollback.join(executable_name()), b"old gui").expect("old exe");
        fs::write(rollback.join("portable"), b"old marker").expect("old marker");
        fs::write(rollback.join("lib.txt"), b"old lib").expect("old lib");
        let install = Self {
            downloads: temp.path().join("updates"),
            temp,
            app,
            platform: Arc::new(platform),
        };
        install
            .health()
            .record_applied(&v(FROM), &v(TO), &install.rollback())
            .expect("marker");
        install
    }

    pub fn layout(&self) -> SwapLayout {
        SwapLayout::Portable {
            install_dir: self.app.clone(),
        }
    }

    pub fn health(&self) -> UpdateHealth {
        UpdateHealth::new(self.layout(), &self.downloads)
            .with_log_dir(self.temp.path().join("logs"))
            .with_platform(Arc::clone(&self.platform) as Arc<dyn InstallPlatform>)
    }

    pub fn exe(&self) -> PathBuf {
        self.app.join(executable_name())
    }

    pub fn rollback(&self) -> PathBuf {
        self.layout().rollback_for(&v(FROM))
    }

    /// The record of a swap in progress.
    pub fn swap_record(&self) -> PathBuf {
        self.app
            .join(crate::install::UPDATE_DIR_NAME)
            .join("applying.json")
    }

    pub fn failed_dir(&self) -> PathBuf {
        self.app
            .join(crate::install::UPDATE_DIR_NAME)
            .join(format!("failed-{TO}"))
    }

    pub fn read(&self, relative: &str) -> Vec<u8> {
        fs::read(self.app.join(relative)).expect(relative)
    }

    pub fn marker(&self) -> Option<PendingStart> {
        PendingStart::load(&self.layout().marker_path()).expect("marker")
    }

    pub fn failed_versions(&self) -> Vec<Version> {
        crate::state::UpdateStateStore::open(&self.downloads)
            .expect("store")
            .load()
            .failed_versions
    }

    /// Every file under the install, with its bytes, for "nothing moved" checks.
    pub fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
            let mut entries: Vec<_> = fs::read_dir(dir)
                .expect("read dir")
                .map(|entry| entry.expect("entry").path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    walk(&path, root, out);
                } else {
                    let relative = path.strip_prefix(root).expect("relative").to_path_buf();
                    // The marker changes with every counted start; the lock file stays behind.
                    let ignored = ["pending.json", ".lock"].map(std::ffi::OsStr::new);
                    if !relative
                        .file_name()
                        .is_some_and(|name| ignored.contains(&name))
                    {
                        out.push((relative, fs::read(&path).expect("file")));
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.app, &self.app, &mut out);
        out
    }

    /// Adds one counted start to the marker (what a start of the new version does).
    pub fn count_start(marker: &Path) {
        let mut pending = PendingStart::load(marker)
            .expect("marker")
            .expect("present");
        pending.attempts += 1;
        pending.save(marker).expect("save");
    }
}
