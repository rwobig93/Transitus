//! The install pipeline end to end against the in-process release server, with throwaway
//! signing keys and a fake platform (no msiexec, no self_replace on the test binary).

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::json;

use super::zip_appimage::{extract_tar_gz, extract_zip};
use super::*;
use crate::check::{ReleaseSource, RetryPolicy, UpdateCheckResult, UpdateSettings};
use crate::proxy::ProxyPlan;
use crate::test_server::{MockResponse, MockServer};
use crate::test_sign::TestKey;

const RUNNING: &str = "1.0.0";
const NEW: &str = "1.1.0";

fn v(text: &str) -> Version {
    Version::parse(text).expect("test version")
}

fn exe_name() -> String {
    format!("transitus{}", std::env::consts::EXE_SUFFIX)
}

fn cli_name() -> String {
    format!("transitus-cli{}", std::env::consts::EXE_SUFFIX)
}

struct ReleaseAsset {
    name: String,
    kind: &'static str,
    os: &'static str,
    arch: &'static str,
    bytes: Vec<u8>,
}

fn asset(kind: &'static str, os: &'static str, ext: &str, bytes: Vec<u8>) -> ReleaseAsset {
    ReleaseAsset {
        name: format!("transitus-{NEW}-{os}-x86_64.{ext}"),
        kind,
        os,
        arch: "x86_64",
        bytes,
    }
}

/// How the server answers an asset download, given the request, the file and how many asset
/// requests came before this one.
type AssetResponder = dyn Fn(&RecordedRequest, &[u8], usize) -> MockResponse + Send + Sync;

/// What the release server publishes: signed manifest, signature, and the asset files (which
/// a test may swap after signing to simulate tampering). Assets are served like a static file
/// server (honoring `Range`) unless `assets` says otherwise.
struct Release {
    version: String,
    manifest: Vec<u8>,
    signature: String,
    files: BTreeMap<String, Vec<u8>>,
    assets: Arc<AssetResponder>,
}

impl Release {
    fn signed(version: &str, assets: Vec<ReleaseAsset>, key: &TestKey) -> Self {
        let manifest = manifest_for(version, &assets);
        Self {
            version: version.to_string(),
            signature: key.sign(&manifest),
            manifest,
            files: assets.into_iter().map(|a| (a.name, a.bytes)).collect(),
            assets: Arc::new(|request, bytes, _| MockResponse::file(request, bytes)),
        }
    }

    fn with_assets(
        mut self,
        responder: impl Fn(&RecordedRequest, &[u8], usize) -> MockResponse + Send + Sync + 'static,
    ) -> Self {
        self.assets = Arc::new(responder);
        self
    }

    fn serve(self) -> MockServer {
        let asset_calls = std::sync::atomic::AtomicUsize::new(0);
        MockServer::start(move |request| {
            let host = request.header("host").unwrap_or("missing-host").to_string();
            let target = request.target.as_str();
            if target.ends_with("/latest") {
                let mut names = vec![
                    MANIFEST_ASSET_NAME.to_string(),
                    SIGNATURE_ASSET_NAME.to_string(),
                ];
                names.extend(self.files.keys().cloned());
                let links: Vec<_> = names
                    .iter()
                    .map(|name| json!({"name": name, "url": format!("http://{host}/dl/{name}")}))
                    .collect();
                return MockResponse::json(
                    &json!({"tag_name": format!("v{}", self.version), "assets": {"links": links}}),
                );
            }
            let Some(name) = target.strip_prefix("/dl/") else {
                return MockResponse::status(404);
            };
            if name == MANIFEST_ASSET_NAME {
                MockResponse::bytes(self.manifest.clone())
            } else if name == SIGNATURE_ASSET_NAME {
                MockResponse::bytes(self.signature.clone().into_bytes())
            } else if let Some(bytes) = self.files.get(name) {
                let call = asset_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                (self.assets)(request, bytes, call)
            } else {
                MockResponse::status(404)
            }
        })
    }
}

use crate::manifest::{MANIFEST_ASSET_NAME, SIGNATURE_ASSET_NAME};
use crate::test_server::RecordedRequest;

fn manifest_for(version: &str, assets: &[ReleaseAsset]) -> Vec<u8> {
    let assets: Vec<_> = assets
        .iter()
        .map(|a| {
            json!({
                "name": a.name, "kind": a.kind, "os": a.os, "arch": a.arch,
                "size": a.bytes.len(),
                "sha256": crate::verify::sha256_hex(&mut &a.bytes[..]).expect("hash"),
            })
        })
        .collect();
    json!({
        "schema_version": 1, "name": "transitus", "version": version,
        "tag": format!("v{version}"), "assets": assets,
    })
    .to_string()
    .into_bytes()
}

fn checker(server: &MockServer, running: &str, enabled: bool) -> Arc<UpdateChecker> {
    let settings = UpdateSettings {
        enabled,
        interval: Duration::from_secs(3600),
        proxy: ProxyPlan::default(),
        background_checks: true,
    };
    Arc::new(
        UpdateChecker::new(v(running), settings)
            .with_source(ReleaseSource::insecure_for_tests(&format!(
                "{}/api/latest",
                server.base_url()
            )))
            .with_retry_policy(RetryPolicy {
                max_attempts: 1,
                base_delay: Duration::from_millis(1),
                max_delay: Duration::from_millis(1),
            })
            // The same throwaway keys the installers below trust (TestKey 1 and 2).
            .with_trusted_keys(TrustedKeys::for_tests(
                &TestKey::new(1).public_key_file(),
                &TestKey::new(2).public_key_file(),
            )),
    )
}

fn available(checker: &UpdateChecker) -> AvailableUpdate {
    match checker.check_now() {
        UpdateCheckResult::Available(update) => *update,
        other => panic!("expected an available update, got {other:?}"),
    }
}

/// Asset downloads the server saw (anything under /dl/ but the manifest and signature).
fn asset_requests(server: &MockServer) -> Vec<String> {
    server
        .requests()
        .into_iter()
        .map(|r| r.target)
        .filter(|t| {
            t.starts_with("/dl/") && !t.ends_with(MANIFEST_ASSET_NAME) && !t.ends_with(".minisig")
        })
        .collect()
}

#[derive(Default)]
struct FakePlatform {
    exe: PathBuf,
    env: HashMap<&'static str, OsString>,
    msi: Vec<MsiRegistration>,
    deb_installed: bool,
    flatpak_info: bool,
    replace_error: Option<io::ErrorKind>,
    /// Replacing the executable panics: the process ends in the middle of a swap.
    crash_on_replace: bool,
    launch_os_error: Option<i32>,
    replaced: Mutex<Vec<(PathBuf, PathBuf)>>,
    launched: Mutex<Vec<MsiLaunch>>,
    /// The default MSI folder per scope; a scope not listed has none.
    msi_folders: Vec<(MsiScope, PathBuf)>,
    /// The process id a successful msiexec launch reports.
    launch_pid: Option<u32>,
    /// When set, each msiexec launch reads the install record here first, into `record_seen`.
    record_at_launch: Option<PathBuf>,
    record_seen: Mutex<Vec<Option<MsiInstallRecord>>>,
    /// Free bytes every volume reports; `None` asks the real file system.
    free_space: Option<u64>,
    /// Every writability probe fails; `false` runs the real probe.
    unwritable: bool,
    /// Flushing the extracted files or the finished swap fails; `false` really flushes.
    flush_tree_fails: bool,
    flush_swapped_fails: bool,
    /// The installed `LICENSE` at each flush of extracted files.
    license_at_flush: Mutex<Vec<Vec<u8>>>,
    /// The executable's content and whether the swap record exists, at each flush of a swap.
    swap_at_flush: Mutex<Vec<(Vec<u8>, bool)>>,
}

impl InstallPlatform for FakePlatform {
    fn current_exe(&self) -> io::Result<PathBuf> {
        Ok(self.exe.clone())
    }

    fn env_var(&self, name: &str) -> Option<OsString> {
        self.env.get(name).cloned()
    }

    fn msi_registrations(&self) -> Vec<MsiRegistration> {
        self.msi.clone()
    }

    fn deb_package_installed(&self) -> bool {
        self.deb_installed
    }

    fn flatpak_info_present(&self) -> bool {
        self.flatpak_info
    }

    /// Stands in for self_replace: the target is not running, so a plain copy is the same effect.
    fn replace_running_exe(&self, current_exe: &Path, new_exe: &Path) -> io::Result<()> {
        assert!(!self.crash_on_replace, "simulated crash");
        if let Some(kind) = self.replace_error {
            return Err(io::Error::new(kind, "simulated swap failure"));
        }
        fs::copy(new_exe, current_exe)?;
        self.replaced
            .lock()
            .expect("lock")
            .push((current_exe.to_path_buf(), new_exe.to_path_buf()));
        Ok(())
    }

    fn msi_default_folder(&self, scope: MsiScope) -> Option<PathBuf> {
        self.msi_folders
            .iter()
            .find(|(listed, _)| *listed == scope)
            .map(|(_, dir)| dir.clone())
    }

    fn launch_msiexec(&self, launch: &MsiLaunch) -> io::Result<Option<u32>> {
        if let Some(path) = &self.record_at_launch {
            let record = MsiInstallRecord::load(path).expect("readable record");
            self.record_seen.lock().expect("lock").push(record);
        }
        if let Some(code) = self.launch_os_error {
            return Err(io::Error::from_raw_os_error(code));
        }
        self.launched.lock().expect("lock").push(launch.clone());
        Ok(self.launch_pid)
    }

    fn available_space(&self, dir: &Path) -> io::Result<u64> {
        match self.free_space {
            Some(free) => Ok(free),
            None => preflight::available_space(dir),
        }
    }

    fn probe_writable(&self, dir: &Path) -> io::Result<()> {
        if self.unwritable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated read-only directory",
            ));
        }
        preflight::probe_writable(dir)
    }

    fn flush_tree(&self, root: &Path) -> io::Result<()> {
        let license = self.exe.with_file_name("LICENSE");
        self.license_at_flush
            .lock()
            .expect("lock")
            .push(fs::read(license)?);
        if self.flush_tree_fails {
            return Err(io::Error::other("simulated flush failure"));
        }
        Durability::flush_tree(root)
    }

    fn flush_swapped(&self, install_dir: &Path, executable: &Path) -> io::Result<()> {
        let seen = (fs::read(executable)?, swap_record(install_dir).exists());
        self.swap_at_flush.lock().expect("lock").push(seen);
        if self.flush_swapped_fails {
            return Err(io::Error::other("simulated flush failure"));
        }
        Durability::flush_swapped(install_dir, executable)
    }
}

fn installer(
    checker: Arc<UpdateChecker>,
    downloads: &Path,
    platform: Arc<FakePlatform>,
    kind: InstallKind,
    os: &'static str,
    keys: (&TestKey, &TestKey),
) -> UpdateInstaller {
    let target = InstallTarget {
        kind,
        executable: platform.exe.clone(),
        os,
        arch: "x86_64",
    };
    UpdateInstaller::with_target(checker, downloads, platform, target).with_trusted_keys(
        TrustedKeys::for_tests(&keys.0.public_key_file(), &keys.1.public_key_file()),
    )
}

fn zip_package(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, bytes) in files {
        writer.start_file(*name, options).expect("zip entry");
        writer.write_all(bytes).expect("zip write");
    }
    writer.finish().expect("zip finish").into_inner()
}

fn tar_gz_package(files: &[(&str, &[u8])]) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    for (name, bytes) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_entry_type(tar::EntryType::Regular);
        builder
            .append_data(&mut header, format!("./{name}"), *bytes)
            .expect("tar entry");
    }
    builder
        .into_inner()
        .and_then(|encoder| encoder.finish())
        .expect("tar finish")
}

fn new_portable_files() -> Vec<(String, Vec<u8>)> {
    vec![
        (exe_name(), b"new gui".to_vec()),
        (cli_name(), b"new cli".to_vec()),
        ("portable".into(), Vec::new()),
        ("LICENSE".into(), b"new license".to_vec()),
        ("python-runtime/lib/site.py".into(), b"new runtime".to_vec()),
    ]
}

fn as_refs(files: &[(String, Vec<u8>)]) -> Vec<(&str, &[u8])> {
    files
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect()
}

/// A portable install of the running version, with user data and a version marker file.
fn portable_install(root: &Path) -> PathBuf {
    let app = root.join("app");
    fs::create_dir_all(app.join("data/config")).expect("dirs");
    fs::create_dir_all(app.join("python-runtime/lib")).expect("dirs");
    fs::write(app.join(exe_name()), b"old gui").expect("write");
    fs::write(app.join(cli_name()), b"old cli").expect("write");
    fs::write(app.join("portable"), b"").expect("write");
    fs::write(app.join("LICENSE"), b"old license").expect("write");
    fs::write(app.join("VERSION"), RUNNING).expect("write");
    fs::write(app.join("python-runtime/lib/site.py"), b"old runtime").expect("write");
    fs::write(app.join("data/config/settings.toml"), b"user settings").expect("write");
    app.join(exe_name())
}

/// Every file and directory under `dir` with file contents, to compare before and after.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(dir).expect("read dir").flatten() {
            let path = entry.path();
            let relative = path.strip_prefix(root).expect("under root").to_path_buf();
            if path.is_dir() {
                out.insert(relative, None);
                walk(root, &path, out);
            } else {
                out.insert(relative, Some(fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// `before` plus the lock file an attempt leaves in the update folder.
fn with_lock_file(
    mut before: BTreeMap<PathBuf, Option<Vec<u8>>>,
) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    before.insert(PathBuf::from(UPDATE_DIR_NAME), None);
    before.insert(Path::new(UPDATE_DIR_NAME).join(".lock"), Some(Vec::new()));
    before
}

struct Portable {
    _temp: tempfile::TempDir,
    exe: PathBuf,
    app: PathBuf,
    downloads: PathBuf,
}

fn portable_fixture() -> Portable {
    let temp = tempfile::tempdir().expect("tempdir");
    let exe = portable_install(temp.path());
    let app = exe.parent().expect("app dir").to_path_buf();
    let downloads = temp.path().join("downloads");
    Portable {
        _temp: temp,
        exe,
        app,
        downloads,
    }
}

fn platform_for(exe: &Path) -> FakePlatform {
    FakePlatform {
        exe: exe.to_path_buf(),
        ..FakePlatform::default()
    }
}

#[test]
fn a_portable_zip_update_is_verified_downloaded_and_swapped_keeping_the_previous_version() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let fixture = portable_fixture();
    let platform = Arc::new(platform_for(&fixture.exe));
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        Arc::clone(&platform),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::Automatic)
        .expect("installed");

    let ApplyOutcome::RestartToFinish { version, previous } = outcome else {
        panic!("expected swap-on-restart, got {outcome:?}");
    };
    assert_eq!(version, v(NEW));
    let app = &fixture.app;
    assert_eq!(fs::read(&fixture.exe).unwrap(), b"new gui");
    assert_eq!(fs::read(app.join(cli_name())).unwrap(), b"new cli");
    assert_eq!(fs::read(app.join("LICENSE")).unwrap(), b"new license");
    assert_eq!(
        fs::read(app.join("python-runtime/lib/site.py")).unwrap(),
        b"new runtime"
    );
    assert_eq!(
        fs::read(app.join("data/config/settings.toml")).unwrap(),
        b"user settings",
        "user data is never touched"
    );

    assert_eq!(
        previous,
        app.join(UPDATE_DIR_NAME)
            .join(format!("rollback-{RUNNING}"))
    );
    assert_eq!(fs::read(previous.join(exe_name())).unwrap(), b"old gui");
    assert_eq!(fs::read(previous.join(cli_name())).unwrap(), b"old cli");
    assert_eq!(
        fs::read(previous.join("python-runtime/lib/site.py")).unwrap(),
        b"old runtime"
    );
    let mut work_entries: Vec<_> = fs::read_dir(app.join(UPDATE_DIR_NAME))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    work_entries.sort();
    assert_eq!(
        work_entries,
        [".lock", "installed.json", &format!("rollback-{RUNNING}")].map(OsString::from)
    );
    assert_eq!(platform.replaced.lock().unwrap().len(), 1);

    assert!(installer.restart_pending());
    assert_eq!(
        installer.prepare(&available(&checker)).map(|_| ()),
        Err(InstallError::RestartPending)
    );
}

#[test]
fn a_portable_tarball_update_is_applied_the_same_way() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = tar_gz_package(&as_refs(&new_portable_files()));
    let server = Release::signed(
        NEW,
        vec![asset("tarball", "linux", "tar.gz", package)],
        &primary,
    )
    .serve();
    let fixture = portable_fixture();
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::PortableTarball,
        "linux",
        (&primary, &next),
    );

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::Automatic)
        .expect("installed");

    assert!(matches!(outcome, ApplyOutcome::RestartToFinish { .. }));
    assert_eq!(fs::read(&fixture.exe).unwrap(), b"new gui");
    assert_eq!(fs::read(fixture.app.join(cli_name())).unwrap(), b"new cli");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(fixture.app.join(cli_name()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "executables stay executable");
    }
}

#[test]
fn a_release_signed_only_with_the_next_key_installs() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let server = Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &next).serve();
    let fixture = portable_fixture();
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    let prepared = installer.prepare(&available(&checker)).expect("prepared");
    assert_eq!(prepared.manifest().key(), crate::verify::KeySlot::Next);
}

#[test]
fn a_verification_failure_leaves_the_binary_and_version_marker_unchanged() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let stranger = TestKey::new(7);
    let package = zip_package(&as_refs(&new_portable_files()));
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    // The check already refuses such releases, so the update comes from a genuine release and
    // only the signature `prepare` fetches is bad: `prepare` must verify on its own.
    let genuine = Release::signed(
        NEW,
        vec![asset("zip", "windows", "zip", package.clone())],
        &primary,
    )
    .serve();
    let update = available(&checker(&genuine, RUNNING, true));

    for signer in [&stranger, &primary] {
        let mut release = Release::signed(
            NEW,
            vec![asset("zip", "windows", "zip", package.clone())],
            signer,
        );
        if std::ptr::eq(signer, &primary) {
            // A genuine signature over different bytes: the manifest was altered in transit.
            release.signature = primary.sign(b"some other manifest");
        }
        let server = release.serve();
        let mut update = update.clone();
        update.signature_url = format!("{}/dl/{SIGNATURE_ASSET_NAME}", server.base_url())
            .parse()
            .unwrap();
        for url in update.asset_urls.values_mut() {
            *url = format!("{}{}", server.base_url(), url.path())
                .parse()
                .unwrap();
        }
        let platform = Arc::new(platform_for(&fixture.exe));
        let installer = installer(
            checker(&server, RUNNING, true),
            &fixture.downloads,
            Arc::clone(&platform),
            InstallKind::PortableZip,
            "windows",
            (&primary, &next),
        );

        let result = installer.install(&update, ApplyTrigger::User);

        assert!(
            matches!(result, Err(InstallError::Untrusted(_))),
            "{result:?}"
        );
        assert_eq!(
            server.requests().len(),
            1,
            "only the signature was fetched, nothing downloaded"
        );
        assert!(asset_requests(&genuine).is_empty(), "nothing downloaded");
        assert!(platform.replaced.lock().unwrap().is_empty());
        assert_eq!(
            snapshot(&fixture.app),
            before,
            "install directory unchanged"
        );
        assert!(!installer.restart_pending());
    }
}

#[test]
fn a_tampered_package_is_rejected_deleted_and_never_applied() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let mut release = Release::signed(
        NEW,
        vec![asset("zip", "windows", "zip", package.clone())],
        &primary,
    );
    let name = release.files.keys().next().unwrap().clone();
    let mut tampered = package;
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    release.files.insert(name.clone(), tampered);
    let server = release.serve();
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    let platform = Arc::new(platform_for(&fixture.exe));
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        Arc::clone(&platform),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    let result = installer.install(&available(&checker), ApplyTrigger::User);

    assert_eq!(
        result.map(|_| ()),
        Err(InstallError::Integrity(AssetError::DigestMismatch))
    );
    assert!(
        !fixture.downloads.join(&name).exists(),
        "bad download removed"
    );
    assert!(!fixture.downloads.join(format!("{name}.part")).exists());
    assert!(platform.replaced.lock().unwrap().is_empty());
    assert_eq!(snapshot(&fixture.app), before);
}

#[test]
fn an_oversized_package_download_is_cut_off() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let mut release = Release::signed(
        NEW,
        vec![asset("zip", "windows", "zip", package.clone())],
        &primary,
    );
    let name = release.files.keys().next().unwrap().clone();
    let mut longer = package;
    longer.extend_from_slice(&[0u8; 4096]);
    release.files.insert(name, longer);
    let server = release.serve();
    let fixture = portable_fixture();
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    assert_eq!(
        installer.prepare(&available(&checker)).map(|_| ()),
        Err(InstallError::Download(UpdateCheckError::ResponseTooLarge))
    );
}

#[test]
fn an_equal_or_lower_version_is_refused_before_any_download() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let fixture = portable_fixture();
    // The check only reports newer releases, so the replayed candidates are built by hand.
    let template = available(&checker(&server, RUNNING, true));
    let requests_before = server.request_count();

    for candidate in ["1.0.0", "0.9.0", "1.0.0+rebuild", "1.1.0-rc.1"] {
        let checker = checker(&server, RUNNING, true);
        let installer = installer(
            Arc::clone(&checker),
            &fixture.downloads,
            Arc::new(platform_for(&fixture.exe)),
            InstallKind::PortableZip,
            "windows",
            (&primary, &next),
        );
        let mut replayed = template.clone();
        replayed.version = v(candidate);

        let result = installer.install(&replayed, ApplyTrigger::User);

        assert!(
            matches!(
                result,
                Err(InstallError::Rollback(RollbackError::NotNewer { .. }))
            ),
            "{candidate}: {result:?}"
        );
    }
    assert_eq!(
        server.request_count(),
        requests_before,
        "no signature or package request"
    );
    assert!(!fixture.downloads.exists());
}

#[test]
fn a_signed_manifest_older_than_the_running_version_is_refused_before_the_package_download() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    // A genuine old release, replayed under a newer-looking release tag.
    let old = Release::signed(
        "0.9.0",
        vec![asset("zip", "windows", "zip", package)],
        &primary,
    );
    let server = old.serve();
    let mut replayed = available(&checker(&server, "0.5.0", true));
    replayed.version = v("2.0.0");
    let fixture = portable_fixture();
    let installer = installer(
        checker(&server, RUNNING, true),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    let result = installer.prepare(&replayed);

    assert_eq!(
        result.map(|_| ()),
        Err(InstallError::Rollback(RollbackError::NotNewer {
            running: v(RUNNING),
            candidate: v("0.9.0"),
        }))
    );
    assert!(asset_requests(&server).is_empty());
}

#[test]
fn a_failed_swap_undoes_every_step() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    let platform = Arc::new(FakePlatform {
        replace_error: Some(io::ErrorKind::PermissionDenied),
        ..platform_for(&fixture.exe)
    });
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        platform,
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    let result = installer.install(&available(&checker), ApplyTrigger::User);

    assert!(
        matches!(result, Err(InstallError::ApplyFailed(_))),
        "{result:?}"
    );
    assert_eq!(
        snapshot(&fixture.app),
        with_lock_file(before),
        "every moved entry is back"
    );
    assert!(!installer.restart_pending());
}

#[test]
fn a_package_without_the_app_or_touching_user_data_is_refused_untouched() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let missing_exe: &[(&str, &[u8])] = &[("portable", b""), ("LICENSE", b"x")];
    let exe = exe_name();
    let data_entry: &[(&str, &[u8])] = &[
        (exe.as_str(), b"new gui"),
        ("portable", b""),
        ("data/config/settings.toml", b"overwritten"),
    ];
    for files in [missing_exe, data_entry] {
        let server = Release::signed(
            NEW,
            vec![asset("zip", "windows", "zip", zip_package(files))],
            &primary,
        )
        .serve();
        let fixture = portable_fixture();
        let before = snapshot(&fixture.app);
        let checker = checker(&server, RUNNING, true);
        let installer = installer(
            Arc::clone(&checker),
            &fixture.downloads,
            Arc::new(platform_for(&fixture.exe)),
            InstallKind::PortableZip,
            "windows",
            (&primary, &next),
        );

        let result = installer.install(&available(&checker), ApplyTrigger::User);

        assert!(
            matches!(result, Err(InstallError::BadPackage(_))),
            "{result:?}"
        );
        assert_eq!(snapshot(&fixture.app), with_lock_file(before));
    }
}

#[test]
fn the_extracted_files_are_flushed_before_a_live_file_changes() {
    let fixture = portable_fixture();
    let shared = Shared::portable(&fixture);

    shared.install().expect("installed");

    let seen = shared.platform.license_at_flush.lock().unwrap();
    assert_eq!(*seen, [b"old license".to_vec()]);
}

#[test]
fn a_failed_flush_of_the_extracted_files_leaves_the_install_untouched() {
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    let mut shared = Shared::portable(&fixture);
    shared.platform = Arc::new(FakePlatform {
        flush_tree_fails: true,
        ..platform_for(&fixture.exe)
    });

    let result = shared.install();

    assert!(matches!(result, Err(InstallError::Io { .. })), "{result:?}");
    assert_eq!(snapshot(&fixture.app), with_lock_file(before));
}

#[test]
fn the_finished_swap_is_flushed_while_its_record_still_exists() {
    let fixture = portable_fixture();
    let shared = Shared::portable(&fixture);

    shared.install().expect("installed");

    let seen = shared.platform.swap_at_flush.lock().unwrap();
    assert_eq!(*seen, [(b"new gui".to_vec(), true)]);
    assert!(!swap_record(&fixture.app).exists());
}

#[test]
fn a_failed_flush_of_the_finished_swap_does_not_fail_the_update() {
    let fixture = portable_fixture();
    let mut shared = Shared::portable(&fixture);
    shared.platform = Arc::new(FakePlatform {
        flush_swapped_fails: true,
        ..platform_for(&fixture.exe)
    });

    shared.install().expect("the files are in place");

    assert_eq!(fs::read(&fixture.exe).unwrap(), b"new gui");
    assert!(!swap_record(&fixture.app).exists());
}

/// A tree with folders in folders and more files than there are flush workers.
fn file_tree(root: &Path) -> PathBuf {
    let deep = root.join("a/b");
    fs::create_dir_all(&deep).unwrap();
    for index in 0..20 {
        fs::write(root.join(format!("top-{index}")), b"x").unwrap();
        fs::write(deep.join(format!("deep-{index}")), b"x").unwrap();
    }
    deep.join("deep-19")
}

#[test]
fn flushing_a_tree_succeeds_and_a_missing_one_is_an_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    file_tree(temp.path());

    Durability::flush_tree(temp.path()).expect("flushed");
    assert!(Durability::flush_tree(&temp.path().join("missing")).is_err());
}

/// A read-only file cannot be opened for the flush, which shows that nested files are reached.
#[cfg(windows)]
#[test]
fn a_nested_file_that_cannot_be_flushed_is_an_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let file = file_tree(temp.path());
    let writable = fs::metadata(&file).unwrap().permissions();
    let mut read_only = writable.clone();
    read_only.set_readonly(true);
    fs::set_permissions(&file, read_only).unwrap();

    let result = Durability::flush_tree(temp.path());

    fs::set_permissions(&file, writable).unwrap();
    assert!(result.is_err(), "{result:?}");
}

/// A release server offering one package, and installers of it that share one install the way
/// several open copies of the running version do.
struct Shared {
    server: MockServer,
    platform: Arc<FakePlatform>,
    downloads: PathBuf,
    kind: InstallKind,
    os: &'static str,
}

impl Shared {
    fn portable(fixture: &Portable) -> Self {
        let package = zip_package(&as_refs(&new_portable_files()));
        Self {
            server: Release::signed(
                NEW,
                vec![asset("zip", "windows", "zip", package)],
                &TestKey::new(1),
            )
            .serve(),
            platform: Arc::new(platform_for(&fixture.exe)),
            downloads: fixture.downloads.clone(),
            kind: InstallKind::PortableZip,
            os: "windows",
        }
    }

    fn appimage(root: &Path) -> (Self, PathBuf) {
        let image = root.join("Transitus.AppImage");
        fs::write(&image, b"old appimage").unwrap();
        let package = b"new appimage".to_vec();
        let shared = Self {
            server: Release::signed(
                NEW,
                vec![asset("appimage", "linux", "AppImage", package)],
                &TestKey::new(1),
            )
            .serve(),
            platform: Arc::new(platform_for(Path::new("/tmp/.mount_x/usr/bin/transitus"))),
            downloads: root.join("downloads"),
            kind: InstallKind::AppImage {
                image: image.clone(),
            },
            os: "linux",
        };
        (shared, image)
    }

    fn installer(&self) -> UpdateInstaller {
        installer(
            checker(&self.server, RUNNING, true),
            &self.downloads,
            Arc::clone(&self.platform),
            self.kind.clone(),
            self.os,
            (&TestKey::new(1), &TestKey::new(2)),
        )
    }

    fn install(&self) -> Result<ApplyOutcome, InstallError> {
        let update = available(&checker(&self.server, RUNNING, true));
        self.installer().install(&update, ApplyTrigger::User)
    }

    fn apply_dir(&self) -> PathBuf {
        SwapLayout::of_target(self.installer().target())
            .expect("a swapped install")
            .apply_dir(&self.downloads)
    }
}

#[test]
fn a_second_installer_cannot_apply_while_the_lock_is_held() {
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    let shared = Shared::portable(&fixture);
    let lock = ApplyGuard::acquire(&shared.apply_dir()).expect("lock");

    assert_eq!(
        shared.install().map(|_| ()),
        Err(InstallError::ApplyInProgress)
    );
    assert!(shared.platform.replaced.lock().unwrap().is_empty());
    drop(lock);
    assert_eq!(snapshot(&fixture.app), with_lock_file(before));

    shared.install().expect("the leftover lock file is no lock");
}

#[test]
fn a_second_installer_running_the_old_version_gets_restart_pending_and_the_rollback_copy_is_unchanged()
 {
    let fixture = portable_fixture();
    let shared = Shared::portable(&fixture);
    shared.install().expect("installed");
    let after_first = snapshot(&fixture.app);
    let rollback = Path::new(UPDATE_DIR_NAME).join(format!("rollback-{RUNNING}"));
    assert_eq!(
        after_first[&rollback.join(exe_name())],
        Some(b"old gui".to_vec())
    );

    assert_eq!(
        shared.install().map(|_| ()),
        Err(InstallError::RestartPending)
    );

    assert_eq!(snapshot(&fixture.app), after_first);
    assert_eq!(shared.platform.replaced.lock().unwrap().len(), 1);
}

#[test]
fn a_second_appimage_installer_running_the_old_version_keeps_the_previous_file() {
    let temp = tempfile::tempdir().unwrap();
    let (shared, image) = Shared::appimage(temp.path());
    shared.install().expect("installed");

    assert_eq!(
        shared.install().map(|_| ()),
        Err(InstallError::RestartPending)
    );

    assert_eq!(fs::read(&image).unwrap(), b"new appimage");
    assert_eq!(
        fs::read(temp.path().join("Transitus.AppImage.previous")).unwrap(),
        b"old appimage"
    );
}

#[test]
fn a_stale_record_after_a_hand_downgrade_does_not_block_an_update() {
    let fixture = portable_fixture();
    let shared = Shared::portable(&fixture);
    shared.install().expect("installed");
    fs::write(&fixture.exe, b"old gui").unwrap();

    shared.install().expect("the record is for another file");
    assert_eq!(fs::read(&fixture.exe).unwrap(), b"new gui");
}

#[test]
fn an_unusable_installed_record_does_not_block_an_update() {
    let hash = crate::verify::sha256_hex(&mut &b"old gui"[..]).expect("hash");
    let not_newer = json!({"version": RUNNING, "sha256": hash}).to_string();
    let too_large = json!({"version": NEW, "sha256": hash, "pad": "x".repeat(5000)}).to_string();
    for record in ["not json".to_string(), not_newer, too_large] {
        let fixture = portable_fixture();
        let shared = Shared::portable(&fixture);
        fs::create_dir_all(shared.apply_dir()).unwrap();
        fs::write(shared.apply_dir().join("installed.json"), &record).unwrap();

        assert!(shared.install().is_ok(), "{record:.60}");
    }
}

#[test]
fn rolling_back_removes_the_installed_record() {
    use crate::health::{PendingStart, UpdateHealth};

    let fixture = portable_fixture();
    let portable = Shared::portable(&fixture);
    let temp = tempfile::tempdir().unwrap();
    let (appimage, _) = Shared::appimage(temp.path());
    for shared in [portable, appimage] {
        shared.install().expect("installed");
        let record = shared.apply_dir().join("installed.json");
        assert!(record.is_file());
        let layout = SwapLayout::of_target(shared.installer().target()).unwrap();
        let pending = PendingStart::new(v(RUNNING), v(NEW), layout.rollback_for(&v(RUNNING)));
        let health = UpdateHealth::new(layout, &shared.downloads)
            .with_platform(Arc::clone(&shared.platform) as Arc<dyn InstallPlatform>);

        let lock = ApplyGuard::acquire(&shared.apply_dir()).expect("lock");
        assert!(
            matches!(
                health.revert(&pending, ExeState::Running),
                Err(RestoreError::Refused(_))
            ),
            "not while another process installs"
        );
        assert!(record.is_file());
        drop(lock);

        health
            .revert(&pending, ExeState::Running)
            .expect("reverted");
        assert!(!record.exists());
    }
}

#[test]
fn a_state_save_succeeds_while_an_appimage_apply_holds_its_lock() {
    let temp = tempfile::tempdir().unwrap();
    let (shared, _) = Shared::appimage(temp.path());
    let _lock = ApplyGuard::acquire(&shared.apply_dir()).expect("lock");

    crate::state::UpdateStateStore::open(&shared.downloads)
        .expect("store")
        .record_failed_version(&v(NEW))
        .expect("saved");
}

/// A portable install whose update to [`NEW`] stopped after `moves` renames of the swap: the
/// staged package, the rollback folder and the record are as the installer leaves them.
/// Returns how many renames the whole swap has.
fn interrupt_swap(app: &Path, moves: usize) -> usize {
    let work = app.join(UPDATE_DIR_NAME);
    let staging = work.join(format!("staging-{NEW}"));
    let rollback = work.join(format!("rollback-{RUNNING}"));
    fs::create_dir_all(&rollback).unwrap();
    for (name, bytes) in new_portable_files() {
        let path = staging.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
    fs::create_dir_all(staging.join("added")).unwrap();
    fs::write(staging.join("added/new.txt"), b"only in the new version").unwrap();
    let names = ["LICENSE", "added", "portable", "python-runtime"].map(OsString::from);
    let mut names = Vec::from(names);
    names.extend([cli_name(), exe_name()].map(OsString::from));
    SwapRecord::begin(app, &v(RUNNING), &v(NEW), &names).expect("record");

    let mut renames = Vec::new();
    for name in &names[..names.len() - 1] {
        let (live, saved) = (app.join(name), rollback.join(name));
        if name == "portable" {
            zip_appimage::save_marker(&staging, &live, &saved).expect("marker");
        } else if live.exists() {
            renames.push((live.clone(), saved));
        }
        renames.push((staging.join(name), live));
    }
    for (from, to) in renames.iter().take(moves) {
        fs::rename(from, to).expect("rename");
    }
    renames.len()
}

/// `before` as a finished recovery leaves it: only the record's folder is still there.
fn recovered(mut before: BTreeMap<PathBuf, Option<Vec<u8>>>) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    before.insert(PathBuf::from(UPDATE_DIR_NAME), None);
    before
}

fn swap_record(app: &Path) -> PathBuf {
    app.join(UPDATE_DIR_NAME).join("applying.json")
}

#[test]
fn an_interrupted_swap_is_restored_on_the_next_start() {
    let total = interrupt_swap(&portable_fixture().app, 0);
    assert_eq!(total, 8, "three replaced entries, one added, the marker");
    for moves in 0..=total {
        let fixture = portable_fixture();
        let before = snapshot(&fixture.app);
        interrupt_swap(&fixture.app, moves);
        assert!(
            AppPaths::resolve_from(&fixture.app).is_ok_and(|paths| paths.is_portable()),
            "the next start is still a portable one after {moves} renames"
        );

        let undone = SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");

        assert_eq!(undone.expect("a record").not_installed, v(NEW));
        assert_eq!(snapshot(&fixture.app), recovered(before), "{moves} renames");
        assert_eq!(SwapRecovery::run(&fixture.app, &v(RUNNING)), Ok(None));
    }
}

/// The installer itself is cut off right before the executable is replaced.
#[test]
fn a_crash_of_the_installer_is_undone_by_the_startup_check() {
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    let mut shared = Shared::portable(&fixture);
    let working = Arc::clone(&shared.platform);
    shared.platform = Arc::new(FakePlatform {
        crash_on_replace: true,
        ..platform_for(&fixture.exe)
    });
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| shared.install()));
    assert!(crashed.is_err());
    assert_eq!(
        fs::read(fixture.app.join("LICENSE")).unwrap(),
        b"new license",
        "files of two versions"
    );
    let layout = SwapLayout::of_target(shared.installer().target()).unwrap();
    let health = crate::health::UpdateHealth::new(layout, &shared.downloads);

    let lock = ApplyGuard::acquire(&shared.apply_dir()).expect("lock");
    health.recover_interrupted_swap(&v(RUNNING));
    assert!(
        swap_record(&fixture.app).exists(),
        "not while another process is still installing"
    );
    drop(lock);

    health.recover_interrupted_swap(&v(RUNNING));
    assert_eq!(snapshot(&fixture.app), with_lock_file(before));

    shared.platform = working;
    shared.install().expect("a later update installs");
    assert!(!swap_record(&fixture.app).exists());
}

#[test]
fn a_finished_swap_with_a_leftover_record_keeps_the_new_files() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, usize::MAX);
    fs::write(&fixture.exe, b"new gui").unwrap();
    let mut finished = snapshot(&fixture.app);

    assert_eq!(SwapRecovery::run(&fixture.app, &v(NEW)), Ok(None));

    finished.remove(&Path::new(UPDATE_DIR_NAME).join("applying.json"));
    assert_eq!(snapshot(&fixture.app), finished);
}

#[test]
fn an_added_entry_is_removed_by_recovery() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, usize::MAX);
    assert!(fixture.app.join("added/new.txt").is_file());

    SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");

    assert!(!fixture.app.join("added").exists());
}

#[test]
fn an_entry_made_after_an_interrupted_update_is_set_aside_and_outlives_a_later_update() {
    let fixture = portable_fixture();
    // The old license is saved and the new one is still staged.
    interrupt_swap(&fixture.app, 1);
    let mine = b"made after the crash";
    fs::write(fixture.app.join("LICENSE"), mine).unwrap();
    fs::create_dir(fixture.app.join("added")).unwrap();
    fs::write(fixture.app.join("added/new.txt"), mine).unwrap();

    SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");

    assert_eq!(
        fs::read(fixture.app.join("LICENSE")).unwrap(),
        b"old license"
    );
    assert!(!fixture.app.join("added").exists());
    Shared::portable(&fixture)
        .install()
        .expect("a later update installs");
    assert_eq!(
        fs::read(fixture.app.join("LICENSE")).unwrap(),
        b"new license"
    );
    for kept in ["LICENSE.set-aside", "added.set-aside/new.txt"] {
        assert_eq!(fs::read(fixture.app.join(kept)).unwrap(), mine, "{kept}");
    }
}

#[test]
fn a_record_naming_a_path_outside_the_install_moves_nothing() {
    let disguised = format!("TRANSITUS{}", std::env::consts::EXE_SUFFIX);
    let names = [
        "../outside",
        "sub/dir",
        "./LICENSE",
        "/etc",
        "",
        "..",
        "data",
        "DATA",
        UPDATE_DIR_NAME,
        disguised.as_str(),
    ];
    let record = |from: &str, to: &str, entries: serde_json::Value| {
        json!({"from": from, "to": to, "entries": entries}).to_string()
    };
    let mut records: Vec<_> = names
        .iter()
        .map(|name| record(RUNNING, NEW, json!([{"name": name, "existed": false}])))
        .collect();
    let license = json!({"name": "LICENSE", "existed": false});
    records.push(record(RUNNING, NEW, json!([license, license])));
    records.push(record(NEW, RUNNING, json!([license])));
    records.push(record("1.0.0/../x", NEW, json!([license])));
    records.push("not json".to_string());
    records.push(record(RUNNING, NEW, json!(["x".repeat(70_000)])));
    for text in records {
        let fixture = portable_fixture();
        let before = snapshot(&fixture.app);
        let outside = fixture.app.parent().unwrap().join("outside");
        fs::write(&outside, b"not ours").unwrap();
        fs::create_dir_all(fixture.app.join(UPDATE_DIR_NAME)).unwrap();
        fs::write(swap_record(&fixture.app), &text).unwrap();

        let result = SwapRecovery::run(&fixture.app, &v(RUNNING));

        assert_eq!(result, Ok(None), "{text:.80}");
        assert_eq!(snapshot(&fixture.app), recovered(before), "{text:.80}");
        assert_eq!(fs::read(&outside).unwrap(), b"not ours");
    }
}

#[test]
fn apply_keeps_the_rollback_copy_while_a_record_exists() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, usize::MAX);
    let before = snapshot(&fixture.app);
    let shared = Shared::portable(&fixture);

    let result = shared.install();

    assert!(
        matches!(result, Err(InstallError::RollbackIncomplete { .. })),
        "{result:?}"
    );
    let mut after = snapshot(&fixture.app);
    after.remove(&Path::new(UPDATE_DIR_NAME).join(".lock"));
    assert_eq!(after, before);
}

#[test]
fn a_truncated_saved_executable_never_replaces_the_running_one() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, usize::MAX);
    let saved = fixture
        .app
        .join(UPDATE_DIR_NAME)
        .join(format!("rollback-{RUNNING}"))
        .join(exe_name());
    fs::write(&saved, b"old").unwrap();

    SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");

    assert_eq!(fs::read(&fixture.exe).unwrap(), b"old gui");
    assert!(!saved.exists(), "not left for a later rollback");
}

#[test]
fn recovery_leaves_the_running_executable_alone() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, usize::MAX);
    // An executable recorded as new would be removed if it were treated like any other entry.
    let text = fs::read_to_string(swap_record(&fixture.app)).unwrap();
    let exe_entry = |existed| format!("{{\"name\":\"{}\",\"existed\":{existed}}}", exe_name());
    assert!(text.contains(&exe_entry(true)), "{text}");
    let text = text.replace(&exe_entry(true), &exe_entry(false));
    fs::write(swap_record(&fixture.app), text).unwrap();
    let modified = fs::metadata(&fixture.exe).unwrap().modified().unwrap();

    SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");

    assert_eq!(fs::read(&fixture.exe).unwrap(), b"old gui");
    assert_eq!(
        fs::metadata(&fixture.exe).unwrap().modified().unwrap(),
        modified
    );
}

#[test]
fn a_record_for_another_version_is_dropped_without_moving_anything() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, 3);
    let mut before = snapshot(&fixture.app);

    assert_eq!(SwapRecovery::run(&fixture.app, &v("1.0.5")), Ok(None));

    before.remove(&Path::new(UPDATE_DIR_NAME).join("applying.json"));
    assert_eq!(snapshot(&fixture.app), before);
}

#[test]
fn a_recovery_without_a_rollback_folder_still_finishes() {
    let fixture = portable_fixture();
    interrupt_swap(&fixture.app, 0);
    fs::remove_dir_all(
        fixture
            .app
            .join(UPDATE_DIR_NAME)
            .join(format!("rollback-{RUNNING}")),
    )
    .unwrap();

    SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");

    assert!(!swap_record(&fixture.app).exists());
    assert_eq!(
        fs::read(fixture.app.join("LICENSE")).unwrap(),
        b"old license"
    );
}

#[test]
fn a_recovery_that_fails_keeps_the_record_and_the_next_one_finishes() {
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    interrupt_swap(&fixture.app, usize::MAX);
    // A file where the folder for the discarded files has to go.
    let staging = fixture
        .app
        .join(UPDATE_DIR_NAME)
        .join(format!("staging-{NEW}"));
    fs::remove_dir_all(&staging).unwrap();
    fs::write(&staging, b"in the way").unwrap();

    let result = SwapRecovery::run(&fixture.app, &v(RUNNING));

    assert!(result.is_err(), "{result:?}");
    assert!(swap_record(&fixture.app).exists());
    fs::remove_file(&staging).unwrap();
    SwapRecovery::run(&fixture.app, &v(RUNNING)).expect("recovered");
    assert_eq!(snapshot(&fixture.app), recovered(before));
}

#[test]
fn an_appimage_is_replaced_atomically_keeping_the_previous_file() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let server = Release::signed(
        NEW,
        vec![asset(
            "appimage",
            "linux",
            "AppImage",
            b"new appimage".to_vec(),
        )],
        &primary,
    )
    .serve();
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("Transitus.AppImage");
    fs::write(&image, b"old appimage").unwrap();
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &temp.path().join("downloads"),
        Arc::new(platform_for(Path::new("/tmp/.mount_x/usr/bin/transitus"))),
        InstallKind::AppImage {
            image: image.clone(),
        },
        "linux",
        (&primary, &next),
    );

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::Automatic)
        .expect("installed");

    let ApplyOutcome::RestartToFinish { previous, .. } = outcome else {
        panic!("expected swap-on-restart, got {outcome:?}");
    };
    assert_eq!(fs::read(&image).unwrap(), b"new appimage");
    assert_eq!(previous, temp.path().join("Transitus.AppImage.previous"));
    assert_eq!(fs::read(&previous).unwrap(), b"old appimage");
    assert!(!temp.path().join(".Transitus.AppImage.update.part").exists());
}

fn msi_installer(
    scope: MsiScope,
    platform: FakePlatform,
) -> (
    MockServer,
    Arc<UpdateChecker>,
    UpdateInstaller,
    Arc<FakePlatform>,
    tempfile::TempDir,
) {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let server = Release::signed(
        NEW,
        vec![asset("msi", "windows", "msi", b"msi package".to_vec())],
        &primary,
    )
    .serve();
    let temp = tempfile::tempdir().unwrap();
    let mut platform = platform;
    if platform.exe.as_os_str().is_empty() {
        platform.exe = temp.path().join("Transitus").join(exe_name());
    }
    platform.record_at_launch = Some(MsiInstallRecord::path_in(&temp.path().join("downloads")));
    let platform = Arc::new(platform);
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &temp.path().join("downloads"),
        Arc::clone(&platform),
        InstallKind::Msi { scope },
        "windows",
        (&primary, &next),
    );
    (server, checker, installer, platform, temp)
}

#[test]
fn a_launched_msi_install_is_recorded_before_msiexec_and_carries_its_pid() {
    let (_server, checker, installer, platform, temp) = msi_installer(
        MsiScope::PerUser,
        FakePlatform {
            launch_pid: Some(4242),
            ..FakePlatform::default()
        },
    );
    let downloads = temp.path().join("downloads");
    let record_path = downloads.join(MSI_PENDING_FILE);
    let log = downloads.join(format!("transitus-{NEW}-windows-x86_64.msi.log"));
    // A log left by an earlier attempt at the same version must not become this run's result.
    fs::create_dir_all(&downloads).unwrap();
    fs::write(
        &log,
        "MSI (c) (1:2) [0]: MainEngineThread is returning 0\r\n",
    )
    .unwrap();

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::Automatic)
        .expect("launched");

    let ApplyOutcome::InstallerLaunched {
        version,
        log: outcome_log,
        record,
        ..
    } = outcome
    else {
        panic!("expected msiexec, got {outcome:?}");
    };
    assert_eq!(version, v(NEW));
    assert_eq!(outcome_log, log);
    assert_eq!(record.from, v(RUNNING));
    assert_eq!(record.to, v(NEW));
    assert_eq!(record.log, log);
    assert_eq!(record.scope, MsiScope::PerUser);
    assert_eq!(
        record.installed_exe, platform.exe,
        "the detected install exe"
    );
    assert_eq!(record.msiexec_pid, Some(4242));
    assert_eq!(
        fs::read(&log).unwrap(),
        b"",
        "the stale log was replaced by an empty one before msiexec started"
    );

    let at_launch = platform.record_seen.lock().unwrap().clone();
    assert_eq!(
        at_launch,
        vec![Some(MsiInstallRecord {
            msiexec_pid: None,
            ..(*record).clone()
        })],
        "the record is on disk before msiexec starts"
    );
    assert_eq!(
        MsiInstallRecord::load(&record_path).unwrap(),
        Some((*record).clone()),
        "and is rewritten with the pid after"
    );

    // The next start, still on the old version and with no log: failed, result unknown.
    assert_eq!(
        MsiInstallRecord::take_result(&record_path, &v(RUNNING)),
        Some(MsiInstallResult::Failed {
            version: v(NEW),
            status: MsiExitStatus::Unknown,
            log,
        })
    );
    assert!(!record_path.exists(), "reported once");
}

#[test]
fn an_msi_launch_without_a_known_pid_keeps_the_record_without_one() {
    let (_server, checker, installer, _platform, temp) =
        msi_installer(MsiScope::PerMachine, FakePlatform::default());

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::User)
        .expect("launched");

    let ApplyOutcome::InstallerLaunched { record, .. } = outcome else {
        panic!("expected msiexec, got {outcome:?}");
    };
    assert_eq!(record.msiexec_pid, None);
    assert_eq!(record.scope, MsiScope::PerMachine);
    let path = MsiInstallRecord::path_in(&temp.path().join("downloads"));
    assert_eq!(MsiInstallRecord::load(&path).unwrap(), Some(*record));
}

#[test]
fn an_install_record_that_cannot_be_written_stops_the_launch() {
    let (_server, checker, installer, platform, temp) =
        msi_installer(MsiScope::PerUser, FakePlatform::default());
    // A directory where the record goes: the record cannot be written.
    fs::create_dir_all(temp.path().join("downloads").join(MSI_PENDING_FILE)).unwrap();

    let result = installer.install(&available(&checker), ApplyTrigger::Automatic);

    assert!(matches!(result, Err(InstallError::Io { .. })), "{result:?}");
    assert!(
        platform.launched.lock().unwrap().is_empty(),
        "no record, no msiexec"
    );
    assert!(!installer.restart_pending());
}

#[test]
fn a_per_user_msi_is_handed_to_msiexec_without_elevation() {
    let (_server, checker, installer, platform, temp) =
        msi_installer(MsiScope::PerUser, FakePlatform::default());

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::Automatic)
        .expect("launched");

    let ApplyOutcome::InstallerLaunched { log, .. } = outcome else {
        panic!("expected msiexec, got {outcome:?}");
    };
    let launched = platform.launched.lock().unwrap().clone();
    assert_eq!(launched.len(), 1);
    assert_eq!(launched[0].scope, MsiScope::PerUser);
    assert!(!launched[0].elevate());
    let msi = temp
        .path()
        .join("downloads")
        .join(format!("transitus-{NEW}-windows-x86_64.msi"));
    assert_eq!(launched[0].msi, real(&msi));
    assert_eq!(launched[0].log, real(&log));
    let arguments = launched[0].arguments().unwrap();
    assert!(
        arguments.contains("ALLUSERS=2 MSIINSTALLPERUSER=1"),
        "{arguments}"
    );
}

/// `path` as msiexec is given it: every link resolved on Windows, as it is elsewhere.
fn real(path: &Path) -> PathBuf {
    if cfg!(windows) {
        msi::without_verbatim_prefix(fs::canonicalize(path).expect("canonical path"))
    } else {
        path.to_path_buf()
    }
}

#[cfg(windows)]
#[test]
fn msiexec_never_goes_through_a_junction_and_its_files_stay_held() {
    let (_server, checker, installer, platform, temp) =
        msi_installer(MsiScope::PerMachine, FakePlatform::default());
    let real_downloads = temp.path().join("real-downloads");
    fs::create_dir_all(&real_downloads).unwrap();
    // A junction needs no privilege, unlike a symbolic link.
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(temp.path().join("downloads"))
        .arg(&real_downloads)
        .output()
        .expect("mklink");
    assert!(made.status.success(), "mklink /J failed: {made:?}");

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::User)
        .expect("launched");

    let launched = platform.launched.lock().unwrap().clone();
    let name = format!("transitus-{NEW}-windows-x86_64.msi");
    let package = real(&real_downloads.join(&name));
    let log = real(&real_downloads.join(format!("{name}.log")));
    assert_eq!(launched[0].msi, package, "the junction is resolved");
    assert_eq!(launched[0].log, log);
    let ApplyOutcome::InstallerLaunched {
        record, handoff, ..
    } = outcome
    else {
        panic!("expected msiexec, got {outcome:?}");
    };
    assert_eq!(record.package.as_ref(), Some(&package));
    assert_eq!(record.held_log(), Some(log.clone()));
    assert!(fs::remove_file(&log).is_err(), "the log cannot be swapped");
    assert!(fs::remove_file(&package).is_err(), "nor the package");

    drop(handoff);
    fs::remove_file(&log).expect("released with the handoff");
}

#[test]
fn the_handoff_waits_for_the_relaunch_helper_to_hold_the_files() {
    let (_server, checker, installer, _platform, temp) =
        msi_installer(MsiScope::PerUser, FakePlatform::default());
    let outcome = installer
        .install(&available(&checker), ApplyTrigger::Automatic)
        .expect("launched");
    let ApplyOutcome::InstallerLaunched { handoff, .. } = outcome else {
        panic!("expected msiexec, got {outcome:?}");
    };
    assert!(
        !handoff.wait_for_helper(Duration::from_millis(50)),
        "no helper was started"
    );

    let helper_dir = temp.path().join("helper");
    fs::create_dir_all(&helper_dir).unwrap();
    let handoff = handoff.with_helper(helper_dir.clone());
    assert!(!handoff.wait_for_helper(Duration::from_millis(50)));
    fs::write(helper_dir.join(HELPER_HOLDS_FILE), b"").unwrap();
    assert!(handoff.wait_for_helper(Duration::from_secs(5)));
}

#[test]
fn a_per_machine_msi_needs_a_user_started_install_and_then_elevates() {
    let (_server, checker, installer, platform, _temp) =
        msi_installer(MsiScope::PerMachine, FakePlatform::default());
    let update = available(&checker);

    assert_eq!(
        installer
            .install(&update, ApplyTrigger::Automatic)
            .map(|_| ()),
        Err(InstallError::ElevationNeedsUser)
    );
    assert!(platform.launched.lock().unwrap().is_empty(), "never silent");

    installer
        .install(&update, ApplyTrigger::User)
        .expect("launched");
    let launched = platform.launched.lock().unwrap().clone();
    assert_eq!(launched.len(), 1);
    assert!(launched[0].elevate());
    assert!(
        launched[0]
            .arguments()
            .unwrap()
            .contains("ALLUSERS=1 MSIINSTALLPERUSER=\"\"")
    );
}

#[test]
fn a_declined_elevation_prompt_is_reported_as_such() {
    let (_server, checker, installer, platform, temp) = msi_installer(
        MsiScope::PerMachine,
        FakePlatform {
            launch_os_error: Some(1223),
            ..FakePlatform::default()
        },
    );

    assert_eq!(
        installer
            .install(&available(&checker), ApplyTrigger::User)
            .map(|_| ()),
        Err(InstallError::ElevationDeclined)
    );
    assert!(!installer.restart_pending());
    assert_eq!(platform.record_seen.lock().unwrap().len(), 1);
    assert!(
        !MsiInstallRecord::path_in(&temp.path().join("downloads")).exists(),
        "nothing was installed, so nothing is reported on the next start"
    );
}

#[test]
fn a_deb_install_only_downloads_the_verified_package() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let server = Release::signed(
        NEW,
        vec![asset("deb", "linux", "deb", b"deb package".to_vec())],
        &primary,
    )
    .serve();
    let temp = tempfile::tempdir().unwrap();
    let platform = Arc::new(platform_for(Path::new(DEB_EXECUTABLE)));
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &temp.path().join("downloads"),
        Arc::clone(&platform),
        InstallKind::Deb,
        "linux",
        (&primary, &next),
    );

    let outcome = installer
        .install(&available(&checker), ApplyTrigger::User)
        .expect("downloaded");

    let ApplyOutcome::ManualInstall { package, .. } = outcome else {
        panic!("expected a manual install, got {outcome:?}");
    };
    assert_eq!(fs::read(&package).unwrap(), b"deb package");
    assert!(platform.replaced.lock().unwrap().is_empty());
    assert!(platform.launched.lock().unwrap().is_empty());
    assert!(!installer.restart_pending());
}

#[test]
fn unknown_installs_and_disabled_updates_make_no_request() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let update = available(&checker(&server, RUNNING, true));
    let before = server.request_count();
    let fixture = portable_fixture();

    let unknown = installer(
        checker(&server, RUNNING, true),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::Unknown,
        "windows",
        (&primary, &next),
    );
    assert!(matches!(
        unknown.install(&update, ApplyTrigger::User),
        Err(InstallError::NotInstallable(_))
    ));

    let disabled = installer(
        checker(&server, RUNNING, false),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );
    assert_eq!(
        disabled.install(&update, ApplyTrigger::User).map(|_| ()),
        Err(InstallError::Disabled)
    );
    assert_eq!(server.request_count(), before);
}

#[test]
fn a_matching_earlier_download_is_reused() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let server = Release::signed(
        NEW,
        vec![asset("deb", "linux", "deb", b"deb package".to_vec())],
        &primary,
    )
    .serve();
    let temp = tempfile::tempdir().unwrap();
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &temp.path().join("downloads"),
        Arc::new(platform_for(Path::new(DEB_EXECUTABLE))),
        InstallKind::Deb,
        "linux",
        (&primary, &next),
    );
    let update = available(&checker);

    drop(installer.prepare(&update).expect("first"));
    drop(installer.prepare(&update).expect("second"));

    assert_eq!(asset_requests(&server).len(), 1);
}

#[test]
fn the_portable_marker_makes_a_portable_install_and_wins_over_an_msi_registration() {
    let fixture = portable_fixture();
    let platform = FakePlatform {
        msi: vec![MsiRegistration {
            scope: MsiScope::PerUser,
            install_location: Some(fixture.app.clone()),
        }],
        ..platform_for(&fixture.exe)
    };

    let windows = InstallTarget::detect_for(&platform, "windows", "x86_64");
    assert_eq!(windows.kind(), &InstallKind::PortableZip);
    assert_eq!(windows.executable(), fixture.exe);
    assert_eq!(
        InstallTarget::detect_for(&platform, "linux", "x86_64").kind(),
        &InstallKind::PortableTarball
    );

    fs::remove_file(fixture.app.join("portable")).unwrap();
    assert_eq!(
        InstallTarget::detect_for(&platform, "windows", "x86_64").kind(),
        &InstallKind::Msi {
            scope: MsiScope::PerUser
        }
    );
}

/// A machine layout for MSI detection: the per-user and per-machine default folders, a custom
/// install folder and a development build, each with a `transitus.exe` in it.
struct MsiMachine {
    _temp: tempfile::TempDir,
    per_user: PathBuf,
    per_machine: PathBuf,
    custom: PathBuf,
    dev_build: PathBuf,
}

impl MsiMachine {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let machine = Self {
            per_user: root.join("LocalAppData/Programs").join(INSTALL_DIR_NAME),
            per_machine: root.join("Program Files").join(INSTALL_DIR_NAME),
            custom: root.join("Apps/Transitus"),
            dev_build: root.join("src/transitus/target/debug"),
            _temp: temp,
        };
        for dir in [
            &machine.per_user,
            &machine.per_machine,
            &machine.custom,
            &machine.dev_build,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(exe_name()), b"exe").unwrap();
        }
        machine
    }

    fn exe(dir: &Path) -> PathBuf {
        dir.join(exe_name())
    }

    /// The kind detected for `exe` on Windows with these registrations and the default folders.
    fn detect(&self, exe: &Path, msi: Vec<MsiRegistration>) -> InstallKind {
        self.detect_with(exe, msi, true)
    }

    fn detect_with(
        &self,
        exe: &Path,
        msi: Vec<MsiRegistration>,
        default_folders: bool,
    ) -> InstallKind {
        let platform = FakePlatform {
            msi,
            msi_folders: if default_folders {
                vec![
                    (MsiScope::PerUser, self.per_user.clone()),
                    (MsiScope::PerMachine, self.per_machine.clone()),
                ]
            } else {
                Vec::new()
            },
            ..platform_for(exe)
        };
        InstallTarget::detect_for(&platform, "windows", "x86_64")
            .kind()
            .clone()
    }
}

fn registration(scope: MsiScope, location: Option<&Path>) -> MsiRegistration {
    MsiRegistration {
        scope,
        install_location: location.map(Path::to_path_buf),
    }
}

const PER_USER_MSI: InstallKind = InstallKind::Msi {
    scope: MsiScope::PerUser,
};
const PER_MACHINE_MSI: InstallKind = InstallKind::Msi {
    scope: MsiScope::PerMachine,
};

#[test]
fn msi_detection_by_install_location_needs_the_exe_in_that_folder() {
    let m = MsiMachine::new();
    let per_user = || registration(MsiScope::PerUser, Some(&m.per_user));
    let per_machine = || registration(MsiScope::PerMachine, Some(&m.per_machine));

    assert_eq!(
        m.detect(&MsiMachine::exe(&m.per_user), Vec::new()),
        InstallKind::Unknown
    );
    assert_eq!(
        m.detect(&MsiMachine::exe(&m.per_user), vec![per_user()]),
        PER_USER_MSI
    );
    assert_eq!(
        m.detect(&MsiMachine::exe(&m.per_machine), vec![per_machine()]),
        PER_MACHINE_MSI
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_machine),
            vec![per_user(), per_machine()]
        ),
        PER_MACHINE_MSI,
        "the location tells two installs apart"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.custom),
            vec![registration(MsiScope::PerMachine, Some(&m.custom))]
        ),
        PER_MACHINE_MSI,
        "a custom install folder works through its recorded location"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.dev_build),
            vec![per_user(), per_machine()]
        ),
        InstallKind::Unknown,
        "a development build on a machine with the MSI installed never runs msiexec"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_user),
            vec![registration(MsiScope::PerUser, Some(&m.custom))]
        ),
        InstallKind::Unknown,
        "a recorded location elsewhere wins over the default folder"
    );
    let nested = m.per_user.join("target/debug");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join(exe_name()), b"exe").unwrap();
    assert_eq!(
        m.detect(&MsiMachine::exe(&nested), vec![per_user()]),
        InstallKind::Unknown,
        "the package installs the exe directly in its folder, not below it"
    );
    assert_eq!(
        m.detect(
            &m.per_user.join("missing").join(exe_name()),
            vec![registration(
                MsiScope::PerUser,
                Some(&m.per_user.join("missing"))
            )]
        ),
        InstallKind::Unknown,
        "a path that does not resolve never matches"
    );
    let on_linux = FakePlatform {
        msi: vec![per_user()],
        ..platform_for(&MsiMachine::exe(&m.per_user))
    };
    assert_eq!(
        InstallTarget::detect_for(&on_linux, "linux", "x86_64").kind(),
        &InstallKind::Unknown
    );
}

#[test]
fn msi_detection_without_a_location_needs_the_default_folder_of_the_scope() {
    let m = MsiMachine::new();
    let legacy = |scope| registration(scope, None);

    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_user),
            vec![legacy(MsiScope::PerUser)]
        ),
        PER_USER_MSI
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_machine),
            vec![legacy(MsiScope::PerMachine)]
        ),
        PER_MACHINE_MSI
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_user),
            vec![legacy(MsiScope::PerUser), legacy(MsiScope::PerMachine)]
        ),
        PER_USER_MSI,
        "the default folders tell two older installs apart"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.dev_build),
            vec![legacy(MsiScope::PerUser)]
        ),
        InstallKind::Unknown,
        "a development build is not an older install"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.custom),
            vec![legacy(MsiScope::PerMachine)]
        ),
        InstallKind::Unknown,
        "an older install in a custom folder cannot be confirmed"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_machine),
            vec![legacy(MsiScope::PerUser)]
        ),
        InstallKind::Unknown,
        "the per-machine folder is not the default of a per-user install"
    );
    assert_eq!(
        m.detect_with(
            &MsiMachine::exe(&m.per_user),
            vec![legacy(MsiScope::PerUser)],
            false
        ),
        InstallKind::Unknown,
        "no known default folder, no match"
    );
    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_user),
            vec![
                legacy(MsiScope::PerUser),
                registration(MsiScope::PerUser, Some(&m.per_user)),
            ]
        ),
        InstallKind::Unknown,
        "two registrations holding the exe are ambiguous"
    );
}

/// Windows paths are case-insensitive; the comparison must follow the file system.
#[cfg(windows)]
#[test]
fn msi_detection_ignores_the_case_of_the_recorded_location() {
    let m = MsiMachine::new();
    let shouted = PathBuf::from(m.per_user.to_string_lossy().to_uppercase());

    assert_eq!(
        m.detect(
            &MsiMachine::exe(&m.per_user),
            vec![registration(MsiScope::PerUser, Some(&shouted))]
        ),
        PER_USER_MSI
    );
}

#[test]
fn the_wix_package_registers_its_install_location_in_the_detected_folder() {
    let wxs = include_str!("../../../../packaging/wix/main.wxs");
    assert!(
        wxs.contains(
            r#"<SetProperty Id="ARPINSTALLLOCATION" Value="[APPLICATIONFOLDER]" After="CostFinalize" />"#
        ),
        "main.wxs sets ARPINSTALLLOCATION from APPLICATIONFOLDER after CostFinalize"
    );
    let folder = wxs
        .split(r#"<StandardDirectory Id="ProgramFiles6432Folder">"#)
        .nth(1)
        .expect("the install folder is under ProgramFiles6432Folder");
    assert!(
        folder.trim_start().starts_with(&format!(
            r#"<Directory Id="APPLICATIONFOLDER" Name="{INSTALL_DIR_NAME}">"#
        )),
        "the default folder name matches main.wxs"
    );
    assert!(folder.contains(r#"<File Id="AppExe" Name="transitus.exe""#));
}

#[test]
fn the_wix_package_keeps_a_custom_folder_because_the_updater_passes_none() {
    let wxs = include_str!("../../../../packaging/wix/main.wxs");
    for hive in ["HKCU", "HKLM"] {
        assert!(
            wxs.contains(&format!(
                r#"<RegistrySearch Id="RememberedFolder{}" Root="{hive}""#,
                if hive == "HKCU" { "User" } else { "Machine" }
            )),
            "main.wxs searches {hive} for the folder of the previous install"
        );
    }
    assert!(
        wxs.contains(r#"<RegistryValue Root="HKMU""#) && wxs.contains(r#"Name="InstallFolder""#),
        "main.wxs records the folder in use"
    );
}

#[test]
fn appimage_detection_needs_the_image_file_and_the_exe_inside_the_mount() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("Transitus.AppImage");
    fs::write(&image, b"appimage").unwrap();
    let mount = temp.path().join(".mount_abc");
    let inside = mount.join("usr/bin/transitus");
    let detect = |exe: &Path, appimage: &Path| {
        let platform = FakePlatform {
            env: HashMap::from([
                ("APPIMAGE", appimage.as_os_str().to_owned()),
                ("APPDIR", mount.as_os_str().to_owned()),
            ]),
            ..platform_for(exe)
        };
        InstallTarget::detect_for(&platform, "linux", "x86_64")
            .kind()
            .clone()
    };

    assert_eq!(
        detect(&inside, &image),
        InstallKind::AppImage {
            image: image.clone()
        }
    );
    assert_eq!(
        detect(&temp.path().join("other/transitus"), &image),
        InstallKind::Unknown,
        "an APPIMAGE inherited by an unrelated binary does not count"
    );
    assert_eq!(
        detect(&inside, &temp.path().join("missing.AppImage")),
        InstallKind::Unknown
    );
}

#[test]
fn deb_detection_needs_the_packaged_path_and_dpkg() {
    let detect = |exe: &str, installed: bool| {
        let platform = FakePlatform {
            deb_installed: installed,
            ..platform_for(Path::new(exe))
        };
        InstallTarget::detect_for(&platform, "linux", "x86_64")
            .kind()
            .clone()
    };

    assert_eq!(detect(DEB_EXECUTABLE, true), InstallKind::Deb);
    assert_eq!(detect(DEB_EXECUTABLE, false), InstallKind::Unknown);
    assert_eq!(
        detect("/opt/transitus/transitus", true),
        InstallKind::Unknown
    );
}

#[test]
fn flatpak_detection_needs_the_app_id_or_the_sandbox_file_on_linux_and_wins_over_the_other_kinds() {
    let temp = tempfile::tempdir().unwrap();
    let exe = temp.path().join("app/bin/transitus");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"exe").unwrap();
    fs::write(temp.path().join("app/bin/portable"), b"").unwrap();
    let detect = |flatpak_id: Option<&str>, info: bool, os: &'static str| {
        let platform = FakePlatform {
            flatpak_info: info,
            env: flatpak_id
                .map(|id| HashMap::from([("FLATPAK_ID", OsString::from(id))]))
                .unwrap_or_default(),
            deb_installed: true,
            ..platform_for(&exe)
        };
        InstallTarget::detect_for(&platform, os, "x86_64")
            .kind()
            .clone()
    };

    assert_eq!(
        detect(Some("tech.wobig.Transitus"), false, "linux"),
        InstallKind::Flatpak
    );
    assert_eq!(detect(None, true, "linux"), InstallKind::Flatpak);
    assert_eq!(
        detect(Some(""), false, "linux"),
        InstallKind::PortableTarball
    );
    assert_eq!(detect(None, false, "linux"), InstallKind::PortableTarball);
    assert_eq!(detect(Some("x"), true, "windows"), InstallKind::PortableZip);
    assert_eq!(InstallKind::Flatpak.asset_kind(), None);
    assert!(!InstallKind::Flatpak.supports_automatic_install());
}

#[test]
fn the_upgrade_code_matches_the_wix_package() {
    let wxs = include_str!("../../../../packaging/wix/main.wxs");
    let declared = wxs
        .split("UpgradeCode=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("main.wxs declares an UpgradeCode");
    assert_eq!(
        format!("{{{}}}", declared.to_ascii_uppercase()),
        UPGRADE_CODE
    );
    assert!(wxs.contains("Scope=\"perUserOrMachine\""));
}

#[test]
fn the_deb_executable_matches_the_package_metadata() {
    let manifest = include_str!("../../../transitus-app/Cargo.toml");
    assert!(manifest.contains("\"usr/bin/transitus\""));
    assert_eq!(DEB_EXECUTABLE, "/usr/bin/transitus");
}

fn extract_err(format: &str, bytes: Vec<u8>) -> InstallError {
    let temp = tempfile::tempdir().unwrap();
    let archive = temp.path().join("archive");
    fs::write(&archive, bytes).unwrap();
    let dest = temp.path().join("out");
    fs::create_dir(&dest).unwrap();
    let mut file = File::open(&archive).unwrap();
    let result = match format {
        "zip" => extract_zip(&mut file, &dest),
        _ => extract_tar_gz(&mut file, &dest),
    };
    let err = result.expect_err("must be refused");
    assert!(
        snapshot(&dest).keys().all(|p| !p.starts_with("..")),
        "nothing written outside"
    );
    err
}

#[test]
fn archives_with_escaping_paths_links_or_reserved_names_are_refused() {
    assert!(matches!(
        extract_err("zip", zip_package(&[("../escape", b"x")])),
        InstallError::BadPackage(_)
    ));
    assert!(matches!(
        extract_err("zip", zip_package(&[(".transitus-update/x", b"x")])),
        InstallError::BadPackage(_)
    ));
    assert!(matches!(
        extract_err("tar", tar_gz_package(&[("DATA/x", b"x")])),
        InstallError::BadPackage(_)
    ));

    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_size(0);
    builder
        .append_link(&mut header, "transitus", "/etc/passwd")
        .unwrap();
    let with_link = builder.into_inner().unwrap().finish().unwrap();
    assert!(matches!(
        extract_err("tar", with_link),
        InstallError::BadPackage(_)
    ));
}

/// Incompressible bytes (a fixed LCG), so packages stay large inside a zip.
fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect()
}

const BIG: usize = 1024 * 1024;

/// The `Range` header of each asset request `server` saw, in order.
fn asset_ranges(server: &MockServer) -> Vec<Option<String>> {
    server
        .requests()
        .into_iter()
        .filter(|r| {
            r.target.starts_with("/dl/")
                && !r.target.ends_with(MANIFEST_ASSET_NAME)
                && !r.target.ends_with(".minisig")
        })
        .map(|r| r.header("range").map(str::to_string))
        .collect()
}

/// A deb release of `bytes` (no extraction step, so the download is all that runs) and its
/// installer; asset requests are answered by `responder`.
struct DebDownload {
    server: MockServer,
    checker: Arc<UpdateChecker>,
    installer: UpdateInstaller,
    downloads: PathBuf,
    name: String,
    _temp: tempfile::TempDir,
}

impl DebDownload {
    fn new(
        bytes: Vec<u8>,
        responder: impl Fn(&RecordedRequest, &[u8], usize) -> MockResponse + Send + Sync + 'static,
    ) -> Self {
        let (primary, next) = (TestKey::new(1), TestKey::new(2));
        let release_asset = asset("deb", "linux", "deb", bytes);
        let name = release_asset.name.clone();
        let server = Release::signed(NEW, vec![release_asset], &primary)
            .with_assets(responder)
            .serve();
        let temp = tempfile::tempdir().unwrap();
        let downloads = temp.path().join("downloads");
        let checker = checker(&server, RUNNING, true);
        let installer = installer(
            Arc::clone(&checker),
            &downloads,
            Arc::new(platform_for(Path::new(DEB_EXECUTABLE))),
            InstallKind::Deb,
            "linux",
            (&primary, &next),
        );
        Self {
            server,
            checker,
            installer,
            downloads,
            name,
            _temp: temp,
        }
    }

    fn part(&self) -> PathBuf {
        self.downloads.join(format!("{}.part", self.name))
    }

    fn package(&self) -> PathBuf {
        self.downloads.join(&self.name)
    }

    fn seed_part(&self, bytes: &[u8]) {
        fs::create_dir_all(&self.downloads).unwrap();
        fs::write(self.part(), bytes).unwrap();
    }

    fn ranges(&self) -> Vec<Option<String>> {
        asset_ranges(&self.server)
    }
}

#[test]
fn an_interrupted_download_resumes_with_a_range_request_and_verifies() {
    let content = noise(BIG);
    let half = BIG / 2;
    let download = DebDownload::new(content.clone(), move |request, bytes, call| {
        let response = MockResponse::file(request, bytes);
        if call == 0 {
            response.cut_after(half)
        } else {
            response
        }
    });
    let update = available(&download.checker);

    let first = download.installer.prepare(&update);

    assert!(
        matches!(first, Err(InstallError::Download(_))),
        "{:?}",
        first.map(|_| ())
    );
    assert_eq!(
        fs::metadata(download.part()).unwrap().len(),
        half as u64,
        "the bytes received are kept for the resume"
    );
    assert!(!download.package().exists());

    let prepared = download.installer.prepare(&update).expect("resumed");

    assert_eq!(fs::read(prepared.package_path()).unwrap(), content);
    assert!(!download.part().exists());
    assert_eq!(
        download.ranges(),
        vec![None, Some(format!("bytes={half}-"))]
    );
}

#[test]
fn a_server_ignoring_the_range_restarts_the_download_from_zero() {
    let content = noise(BIG);
    let download = DebDownload::new(content.clone(), |_, bytes, _| {
        MockResponse::bytes(bytes.to_vec())
    });
    // Wrong bytes on disk: only a restart from zero can produce the signed file.
    download.seed_part(&vec![0xAA; BIG / 2]);
    let update = available(&download.checker);

    let prepared = download.installer.prepare(&update).expect("downloaded");

    assert_eq!(fs::read(prepared.package_path()).unwrap(), content);
    assert_eq!(download.ranges(), vec![Some(format!("bytes={}-", BIG / 2))]);
}

#[test]
fn a_bad_content_range_or_416_discards_the_part_and_restarts_once() {
    let half = BIG / 2;
    let size = BIG;
    let bad_answers: Vec<(&str, Arc<AssetResponder>)> = vec![
        (
            "a range starting elsewhere",
            Arc::new(move |_: &RecordedRequest, bytes: &[u8], _: usize| {
                MockResponse {
                    status: 206,
                    ..MockResponse::bytes(bytes.to_vec())
                }
                .with_header("Content-Range", &format!("bytes 0-{}/{size}", size - 1))
            }),
        ),
        (
            "a total larger than signed",
            Arc::new(move |_: &RecordedRequest, bytes: &[u8], _: usize| {
                MockResponse {
                    status: 206,
                    ..MockResponse::bytes(bytes[half..].to_vec())
                }
                .with_header(
                    "Content-Range",
                    &format!("bytes {half}-{}/{}", 2 * size - 1, 2 * size),
                )
            }),
        ),
        (
            "416",
            Arc::new(|_: &RecordedRequest, _: &[u8], _: usize| MockResponse::status(416)),
        ),
    ];
    for (case, bad) in bad_answers {
        let content = noise(BIG);
        let download = DebDownload::new(content.clone(), move |request, bytes, call| {
            if request.header("range").is_some() {
                bad(request, bytes, call)
            } else {
                MockResponse::file(request, bytes)
            }
        });
        download.seed_part(&content[..half]);
        let update = available(&download.checker);

        let prepared = download.installer.prepare(&update).expect(case);

        assert_eq!(
            fs::read(prepared.package_path()).unwrap(),
            content,
            "{case}"
        );
        assert_eq!(
            download.ranges(),
            vec![Some(format!("bytes={half}-")), None],
            "{case}: one ranged request, then one from zero"
        );
    }
}

#[test]
fn a_resumed_file_with_a_flipped_byte_fails_the_digest_check_and_is_deleted() {
    let content = noise(BIG);
    let download = DebDownload::new(content.clone(), |request, bytes, _| {
        MockResponse::file(request, bytes)
    });
    let mut kept = content[..BIG / 2].to_vec();
    kept[1234] ^= 0x01;
    download.seed_part(&kept);
    let update = available(&download.checker);

    let result = download.installer.prepare(&update);

    assert_eq!(
        result.map(|_| ()),
        Err(InstallError::Integrity(AssetError::DigestMismatch))
    );
    assert_eq!(
        download.ranges(),
        vec![Some(format!("bytes={}-", BIG / 2))],
        "only the missing half was fetched"
    );
    assert!(!download.package().exists(), "the bad file is deleted");
    assert!(!download.part().exists());
}

#[test]
fn a_complete_or_oversized_part_is_never_trusted_without_the_hash_check() {
    let content = noise(BIG);
    let download = DebDownload::new(content.clone(), |request, bytes, _| {
        MockResponse::file(request, bytes)
    });
    let update = available(&download.checker);

    // Full length but wrong bytes: nothing is left to fetch, and the hash check still runs.
    download.seed_part(&vec![0x55; BIG]);
    assert_eq!(
        download.installer.prepare(&update).map(|_| ()),
        Err(InstallError::Integrity(AssetError::DigestMismatch))
    );
    assert!(download.ranges().is_empty());
    assert!(!download.package().exists() && !download.part().exists());

    // Longer than signed: discarded and downloaded from zero, without a Range.
    download.seed_part(&vec![0x55; BIG + 10]);
    let prepared = download.installer.prepare(&update).expect("downloaded");
    assert_eq!(fs::read(prepared.package_path()).unwrap(), content);
    assert_eq!(download.ranges(), vec![None]);
}

#[test]
fn progress_reports_are_monotonic_and_end_at_the_signed_size() {
    let download = DebDownload::new(noise(BIG), |request, bytes, _| {
        MockResponse::file(request, bytes)
    });
    let update = available(&download.checker);
    let reports = Arc::new(Mutex::new(Vec::new()));
    let observer = DownloadObserver::new().on_progress({
        let reports = Arc::clone(&reports);
        move |progress| reports.lock().unwrap().push(progress)
    });

    download
        .installer
        .prepare_with(&update, &observer)
        .expect("downloaded");

    let reports = reports.lock().unwrap().clone();
    assert!(reports.len() >= 3, "{reports:?}");
    assert!(reports.iter().all(|p| p.total == BIG as u64));
    assert_eq!(reports.first().unwrap().done, 0);
    assert_eq!(reports.last().unwrap().done, BIG as u64);
    assert!(
        reports.windows(2).all(|pair| pair[0].done < pair[1].done),
        "strictly increasing: {reports:?}"
    );
    assert!(
        reports.len() < BIG / (64 * 1024),
        "throttled, not one per read: {}",
        reports.len()
    );
}

#[test]
fn cancelling_mid_download_keeps_the_part_installs_nothing_and_a_retry_resumes() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let mut files = new_portable_files();
    files.push(("python-runtime/lib/big.bin".into(), noise(BIG)));
    let package = zip_package(&as_refs(&files));
    let size = package.len() as u64;
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let fixture = portable_fixture();
    let before = snapshot(&fixture.app);
    let platform = Arc::new(platform_for(&fixture.exe));
    let checker = checker(&server, RUNNING, true);
    let installer = installer(
        Arc::clone(&checker),
        &fixture.downloads,
        Arc::clone(&platform),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );
    let update = available(&checker);
    let cancel = Arc::new(AtomicBool::new(false));
    let observer = DownloadObserver::new()
        .with_cancel_flag(Arc::clone(&cancel))
        .on_progress({
            let cancel = Arc::clone(&cancel);
            move |progress| {
                if progress.done >= 256 * 1024 {
                    cancel.store(true, Ordering::SeqCst);
                }
            }
        });

    let result = installer.prepare_with(&update, &observer);

    assert_eq!(result.map(|_| ()), Err(InstallError::Cancelled));
    assert!(observer.is_cancelled());
    let name = format!("transitus-{NEW}-windows-x86_64.zip");
    let part = fixture.downloads.join(format!("{name}.part"));
    let kept = fs::metadata(&part).expect("the .part is kept").len();
    assert!(kept >= 256 * 1024 && kept < size, "{kept} of {size}");
    assert!(!fixture.downloads.join(&name).exists());
    assert_eq!(snapshot(&fixture.app), before, "nothing installed");
    assert!(platform.replaced.lock().unwrap().is_empty());
    assert!(!installer.restart_pending());

    // A fresh attempt resumes where the cancelled one stopped, and installs.
    installer
        .install(&update, ApplyTrigger::User)
        .expect("installed after resuming");
    assert_eq!(fs::read(&fixture.exe).unwrap(), b"new gui");
    assert_eq!(
        asset_ranges(&server),
        vec![None, Some(format!("bytes={kept}-"))]
    );
}

#[test]
fn preflight_failures_stop_before_any_request() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let size = package.len() as u64;
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let update = available(&checker(&server, RUNNING, true));
    let after_check = server.request_count();

    let full_disk = portable_fixture();
    let installer_on_full_disk = installer(
        checker(&server, RUNNING, true),
        &full_disk.downloads,
        Arc::new(FakePlatform {
            free_space: Some(size),
            ..platform_for(&full_disk.exe)
        }),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );
    assert_eq!(
        installer_on_full_disk.prepare(&update).map(|_| ()),
        Err(InstallError::InsufficientSpace {
            path: full_disk.downloads.clone(),
            needed: 2 * size,
            available: size,
        })
    );
    assert!(
        !full_disk
            .downloads
            .join(format!("transitus-{NEW}-windows-x86_64.zip.part"))
            .exists()
    );

    let read_only = portable_fixture();
    let before = snapshot(&read_only.app);
    let installer_on_read_only = installer(
        checker(&server, RUNNING, true),
        &read_only.downloads,
        Arc::new(FakePlatform {
            unwritable: true,
            ..platform_for(&read_only.exe)
        }),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );
    let result = installer_on_read_only.install(&update, ApplyTrigger::User);
    assert!(
        matches!(&result, Err(InstallError::NotWritable { path, .. }) if path == &read_only.app),
        "{:?}",
        result.map(|_| ())
    );
    assert_eq!(snapshot(&read_only.app), before);

    assert_eq!(
        server.request_count(),
        after_check,
        "no signature and no package request"
    );
}

#[test]
fn bytes_already_downloaded_count_towards_the_free_space() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = noise(BIG);
    let size = package.len() as u64;
    let name = format!("transitus-{NEW}-windows-x86_64.msi");
    let server = Release::signed(
        NEW,
        vec![asset("msi", "windows", "msi", package.clone())],
        &primary,
    )
    .serve();
    let update = available(&checker(&server, RUNNING, true));
    let temp = tempfile::tempdir().unwrap();
    let downloads = temp.path().join("downloads");
    fs::create_dir_all(&downloads).unwrap();
    let half = package.len() / 2;
    fs::write(downloads.join(format!("{name}.part")), &package[..half]).unwrap();
    // Two package sizes minus the half already there (an MSI install stages nothing itself).
    let needed = 2 * size - half as u64;
    let installer_with = |free: u64| {
        installer(
            checker(&server, RUNNING, true),
            &downloads,
            Arc::new(FakePlatform {
                free_space: Some(free),
                ..FakePlatform::default()
            }),
            InstallKind::Msi {
                scope: MsiScope::PerUser,
            },
            "windows",
            (&primary, &next),
        )
    };
    assert_eq!(
        installer_with(needed - 1).prepare(&update).map(|_| ()),
        Err(InstallError::InsufficientSpace {
            path: downloads.clone(),
            needed,
            available: needed - 1,
        })
    );

    let prepared = installer_with(needed)
        .prepare(&update)
        .expect("enough room with the part counted");

    assert_eq!(fs::read(prepared.package_path()).unwrap(), package);
    assert_eq!(asset_ranges(&server), vec![Some(format!("bytes={half}-"))]);
}

#[test]
fn the_real_writability_probe_refuses_a_blocked_update_directory_and_cleans_up() {
    let (primary, next) = (TestKey::new(1), TestKey::new(2));
    let package = zip_package(&as_refs(&new_portable_files()));
    let server =
        Release::signed(NEW, vec![asset("zip", "windows", "zip", package)], &primary).serve();
    let update = available(&checker(&server, RUNNING, true));
    let after_check = server.request_count();
    let fixture = portable_fixture();
    // A file where the update work directory has to go: nothing can be staged there.
    let work = fixture.app.join(UPDATE_DIR_NAME);
    fs::write(&work, b"in the way").unwrap();
    let installer = installer(
        checker(&server, RUNNING, true),
        &fixture.downloads,
        Arc::new(platform_for(&fixture.exe)),
        InstallKind::PortableZip,
        "windows",
        (&primary, &next),
    );

    let result = installer.prepare(&update);

    assert!(
        matches!(&result, Err(InstallError::NotWritable { .. })),
        "{:?}",
        result.map(|_| ())
    );
    assert_eq!(server.request_count(), after_check);

    // A passing probe leaves nothing behind, not even the directory it had to create.
    fs::remove_file(&work).unwrap();
    preflight::probe_writable(&work).expect("writable");
    assert!(!work.exists());
    fs::create_dir(&work).unwrap();
    fs::write(work.join("keep"), b"x").unwrap();
    preflight::probe_writable(&work).expect("writable");
    assert_eq!(
        fs::read_dir(&work).unwrap().count(),
        1,
        "an existing directory keeps its files and loses the probe"
    );
}

#[test]
fn the_free_space_query_reads_the_real_volume() {
    let temp = tempfile::tempdir().unwrap();
    assert!(preflight::available_space(temp.path()).expect("free space") > 0);
    assert!(preflight::available_space(&temp.path().join("missing")).is_err());
}

#[test]
fn prune_downloads_keeps_the_package_its_log_and_foreign_files() {
    let temp = tempfile::tempdir().unwrap();
    let downloads = temp.path().join("downloads");
    fs::create_dir_all(downloads.join("transitus-directory")).unwrap();
    let keep = format!("transitus-{NEW}-windows-x86_64.msi");
    for name in [
        keep.clone(),
        format!("{keep}.log"),
        "transitus-1.0.0-windows-x86_64.msi".into(),
        "transitus-1.0.0-windows-x86_64.msi.log".into(),
        format!("transitus-{NEW}-windows-x86_64.zip.part"),
        "state.toml".into(),
        "msi-pending.json".into(),
    ] {
        fs::write(downloads.join(name), b"x").unwrap();
    }
    let checker = Arc::new(UpdateChecker::new(
        v(RUNNING),
        UpdateSettings {
            enabled: true,
            interval: Duration::from_secs(3600),
            proxy: ProxyPlan::default(),
            background_checks: true,
        },
    ));
    let target = |kind| InstallTarget {
        kind,
        executable: PathBuf::new(),
        os: "windows",
        arch: "x86_64",
    };
    let installer = UpdateInstaller::with_target(
        Arc::clone(&checker),
        &downloads,
        Arc::new(FakePlatform::default()),
        target(InstallKind::Msi {
            scope: MsiScope::PerUser,
        }),
    );

    assert_eq!(installer.prune_downloads(&keep), 3);

    let mut left: Vec<_> = fs::read_dir(&downloads)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    let mut expected = vec![
        keep.clone(),
        format!("{keep}.log"),
        "msi-pending.json".to_string(),
        "state.toml".to_string(),
        "transitus-directory".to_string(),
    ];
    expected.sort();
    assert_eq!(left, expected);

    let nowhere = UpdateInstaller::with_target(
        checker,
        temp.path().join("missing"),
        Arc::new(FakePlatform::default()),
        target(InstallKind::Unknown),
    );
    assert_eq!(nowhere.prune_downloads(&keep), 0);
}

#[test]
fn a_successful_apply_prunes_older_downloads_and_keeps_the_package() {
    let download = DebDownload::new(b"deb package".to_vec(), |request, bytes, _| {
        MockResponse::file(request, bytes)
    });
    fs::create_dir_all(&download.downloads).unwrap();
    let old = download.downloads.join("transitus-1.0.0-linux-x86_64.deb");
    let stale_part = download
        .downloads
        .join("transitus-1.0.5-linux-x86_64.deb.part");
    fs::write(&old, b"old").unwrap();
    fs::write(&stale_part, b"old").unwrap();

    let outcome = download
        .installer
        .install(&available(&download.checker), ApplyTrigger::User)
        .expect("downloaded");

    let ApplyOutcome::ManualInstall { package, .. } = outcome else {
        panic!("expected a manual install, got {outcome:?}");
    };
    assert_eq!(fs::read(&package).unwrap(), b"deb package");
    assert!(!old.exists() && !stale_part.exists());
}
