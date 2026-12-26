//! Opening a link, a folder or a file with the platform's handler.
//!
//! The only links the update UI ever opens are release pages of the project ([`is_release_link`]):
//! the release page of the signed release ([`release_page`]; the engine checks its source when it
//! reads the release, this is the second look at the moment of use) and such a link in its
//! formatted release notes. Nothing is run through a shell: the handler is started with the link
//! or the folder as one plain argument.
//!
//! The file browser opens files through [`FileOpener`]: the default application, the platform's
//! "Open with" chooser (the Windows dialog, the XDG desktop portal on Linux) or a program the
//! user picked. The default application is never asked to open a program or script
//! ([`runs_code`]), so a file from a server cannot start by being opened. On Windows the open
//! goes through the system's attachment policy, which reads the file's zone and decides whether
//! to open, ask or refuse; elsewhere the browser confirms any type that is not plain data
//! ([`is_known_data`]) first.

use std::io;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use semver::Version;
use transitus_ssh::BoxFuture;
use transitus_update::{GitHubReleases, UpdateInfo};
use url::Url;

#[cfg(all(unix, not(target_os = "macos")))]
mod portal;
#[cfg(windows)]
mod windows;

/// What the update UI asks the desktop to open. Tests substitute a recorder.
pub trait Opener: Send {
    /// Opens an https link.
    fn open_url(&mut self, url: &str) -> io::Result<()>;
    /// Shows a folder in the file manager.
    fn open_folder(&mut self, dir: &Path) -> io::Result<()>;
}

/// The project's own pages the settings open in the browser. The code pages are built from the
/// repository in the package metadata; releases and issues live on the GitHub project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectLink {
    Repository,
    License,
    Releases,
    Issues,
}

impl ProjectLink {
    const GITHUB_PROJECT: &str = "https://github.com/rwobig93/Transitus";

    /// The https address of the release page of `version`.
    pub fn release_tag_url(version: &Version) -> String {
        format!("{}/releases/tag/v{version}", Self::GITHUB_PROJECT)
    }

    /// The https address of the page.
    pub fn url(self) -> String {
        let base = env!("CARGO_PKG_REPOSITORY").trim_end_matches('/');
        match self {
            Self::Repository => base.to_owned(),
            Self::License => format!("{base}/-/blob/main/LICENSE"),
            Self::Releases => format!("{}/releases", Self::GITHUB_PROJECT),
            Self::Issues => format!("{}/issues", Self::GITHUB_PROJECT),
        }
    }
}

/// How asking the desktop for an application to open a file ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenWith {
    /// The desktop showed its chooser; the chosen application was started, or the user cancelled.
    Chosen,
    /// The desktop has no chooser here: the caller asks for a program itself.
    #[cfg_attr(
        windows,
        allow(dead_code, reason = "Windows always has its Open with dialog")
    )]
    Unavailable,
}

/// What the file browser asks the desktop to do with a file. Tests substitute a recorder.
pub trait FileOpener: Send + Sync {
    /// Opens `path` with its default application.
    fn open_file(&self, path: &Path) -> io::Result<()>;
    /// Lets the user choose the application that opens `path` and opens it with that one.
    fn open_with(&self, path: &Path) -> BoxFuture<'static, io::Result<OpenWith>>;
    /// Opens `path` with `program`.
    fn run_with(&self, program: &Path, path: &Path) -> io::Result<()>;
}

/// File types the desktop starts as programs or scripts when they are opened.
const CODE_EXTENSIONS: &[&str] = &[
    "exe",
    "com",
    "bat",
    "cmd",
    "msi",
    "msp",
    "scr",
    "pif",
    "lnk",
    "url",
    "cpl",
    "hta",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "ps1",
    "psm1",
    "reg",
    "jar",
    "desktop",
    "appimage",
    "run",
    "application",
    "msc",
    "chm",
    "py",
    "pyw",
    "pyz",
    "wsc",
    "sct",
    "ws",
    "vb",
    "inf",
    "ins",
    "isp",
    "mst",
    "ps1xml",
    "psc1",
    "appref-ms",
    "settingcontent-ms",
    "appx",
    "msix",
    "appinstaller",
    "diagcab",
    "xll",
    "theme",
    "themepack",
    "library-ms",
    "searchconnector-ms",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "terminal",
    "webloc",
    "fileloc",
];

/// File types that are plain data to every desktop: opening one cannot start code. Any other
/// type from a server is confirmed before the default application gets it where the system has
/// no attachment policy.
const DATA_EXTENSIONS: &[&str] = &[
    "txt", "md", "log", "csv", "tsv", "json", "xml", "yaml", "yml", "toml", "ini", "pdf", "png",
    "jpg", "jpeg", "gif", "bmp", "webp", "tif", "tiff", "svg", "ico", "mp3", "flac", "ogg", "wav",
    "m4a", "mp4", "mkv", "webm", "avi", "mov", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt",
    "ods", "odp", "rtf",
];

/// Whether the type of `path` is one of the plain data types, going by the name as Windows reads
/// it.
pub fn is_known_data(path: &Path) -> bool {
    extension_of(path).is_some_and(|extension| {
        DATA_EXTENSIONS
            .iter()
            .any(|data| data.eq_ignore_ascii_case(extension))
    })
}

/// The extension of the last component of `path` as Windows reads it (trailing dots and spaces
/// dropped).
fn extension_of(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    name.trim_end_matches(['.', ' '])
        .rsplit_once('.')
        .map(|(_, extension)| extension)
}

/// Whether opening `path` with its default application would run it as code, going by the name
/// as Windows reads it (trailing dots and spaces dropped, any case).
pub fn runs_code(path: &Path) -> bool {
    extension_of(path).is_some_and(|extension| {
        CODE_EXTENSIONS
            .iter()
            .any(|code| code.eq_ignore_ascii_case(extension))
    })
}

/// The GitLab project's host and the path its release pages are under.
const GITLAB_HOST: &str = "gitlab.wobig.tech";
const GITLAB_RELEASES_PATH: &str = "/applications/transitus/-/releases/";

/// `url` as it is opened, only when it is a release page of the project: https without port or
/// credentials, on the GitHub project's releases or the GitLab project's releases. Parsing
/// resolves `..` first, so the path cannot climb out of them.
pub fn release_link(url: &str) -> Option<String> {
    let url = Url::parse(url).ok()?;
    let gitlab = url.scheme() == "https"
        && url.host_str() == Some(GITLAB_HOST)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path().starts_with(GITLAB_RELEASES_PATH);
    (gitlab || GitHubReleases::accepts_release_page(&url)).then(|| url.into())
}

/// Whether [`release_link`] accepts `url`.
pub fn is_release_link(url: &str) -> bool {
    release_link(url).is_some()
}

/// The link of the release page of `info`, only when it is a release page of the project.
pub fn release_page(info: &UpdateInfo) -> Option<String> {
    release_link(info.release_page.as_ref()?.as_str())
}

/// Whether `url` may be handed to the desktop: https, printable ASCII, no quotes, so it passes as
/// one plain argument.
fn is_plain_https(url: &str) -> bool {
    url.len() > "https://".len()
        && url
            .get(.."https://".len())
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
        && url.chars().all(|c| c.is_ascii_graphic() && c != '"')
}

/// Keeps a child from getting a console of its own. The app is a Windows GUI program, so a console
/// child it starts would otherwise open a visible console window.
///
/// Audit of the app's and the updater's Windows spawn sites: `rundll32`, `explorer` and `msiexec`
/// are GUI programs and create no console; the program the user picks in "Open with"
/// ([`FileOpener::run_with`]) may be a console program, so every launch here sets the flag.
pub trait HideConsole {
    /// Starts the child without a console window; a no-op outside Windows.
    fn hide_console(&mut self) -> &mut Self;
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

impl HideConsole for Command {
    fn hide_console(&mut self) -> &mut Self {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            self.creation_flags(CREATE_NO_WINDOW);
        }
        self
    }
}

/// Opens with the desktop's handler: `rundll32 url.dll,FileProtocolHandler` and `explorer` on
/// Windows, `open` on macOS, `xdg-open` elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemOpener;

impl SystemOpener {
    fn start(mut command: Command) -> io::Result<Child> {
        command
            .hide_console()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
    }

    fn spawn(command: Command) -> io::Result<()> {
        let mut child = Self::start(command)?;
        // Reap the helper so it does not linger as a zombie.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

impl Opener for SystemOpener {
    fn open_url(&mut self, url: &str) -> io::Result<()> {
        if !is_plain_https(url) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only https links are opened",
            ));
        }
        #[cfg(windows)]
        let mut command = {
            let mut command = Command::new(system32("rundll32.exe"));
            command.arg("url.dll,FileProtocolHandler");
            command
        };
        #[cfg(target_os = "macos")]
        let mut command = Command::new("open");
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = Command::new("xdg-open");
        command.arg(url);
        Self::spawn(command)
    }

    fn open_folder(&mut self, dir: &Path) -> io::Result<()> {
        if !dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the folder does not exist",
            ));
        }
        let mut command = Self::path_handler();
        command.arg(dir);
        Self::spawn(command)
    }
}

impl SystemOpener {
    /// The command that opens the one path it is given: `explorer` on Windows, `open` on macOS,
    /// `xdg-open` elsewhere.
    fn path_handler() -> Command {
        #[cfg(windows)]
        let command = {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            Command::new(Path::new(&root).join("explorer.exe"))
        };
        #[cfg(target_os = "macos")]
        let command = Command::new("open");
        #[cfg(all(unix, not(target_os = "macos")))]
        let command = Command::new("xdg-open");
        command
    }

    /// `path` as an absolute path to an existing file, or the reason it is not one.
    fn require_file(path: &Path) -> io::Result<()> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the file path is not absolute",
            ));
        }
        if !path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the file does not exist",
            ));
        }
        Ok(())
    }
}

impl FileOpener for SystemOpener {
    fn open_file(&self, path: &Path) -> io::Result<()> {
        Self::require_file(path)?;
        if runs_code(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "programs and scripts are not run from here",
            ));
        }
        #[cfg(windows)]
        {
            windows::open_attachment(path)
        }
        #[cfg(not(windows))]
        {
            let mut command = Self::path_handler();
            command.arg(path);
            Self::spawn(command)
        }
    }

    fn open_with(&self, path: &Path) -> BoxFuture<'static, io::Result<OpenWith>> {
        let path = path.to_owned();
        Box::pin(async move {
            Self::require_file(&path)?;
            choose_application(path).await
        })
    }

    fn run_with(&self, program: &Path, path: &Path) -> io::Result<()> {
        Self::require_file(path)?;
        if !program.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the program does not exist",
            ));
        }
        let mut command = Command::new(program);
        command.arg(path);
        Self::spawn(command)
    }
}

#[cfg(windows)]
async fn choose_application(path: std::path::PathBuf) -> io::Result<OpenWith> {
    tokio::task::spawn_blocking(move || windows::choose_application(&path))
        .await
        .map_err(io::Error::other)?
        .map(|()| OpenWith::Chosen)
}

#[cfg(all(unix, not(target_os = "macos")))]
async fn choose_application(path: std::path::PathBuf) -> io::Result<OpenWith> {
    portal::choose_application(&path).await
}

#[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
async fn choose_application(_path: std::path::PathBuf) -> io::Result<OpenWith> {
    Ok(OpenWith::Unavailable)
}

#[cfg(windows)]
fn system32(program: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Path::new(&root).join("System32").join(program)
}

#[cfg(test)]
pub mod test_support {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// What a [`RecordingOpener`] was asked to do.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Call {
        Open(PathBuf),
        OpenWith(PathBuf),
        Run { program: PathBuf, path: PathBuf },
    }

    /// Records every request and starts nothing.
    #[derive(Clone)]
    pub struct RecordingOpener {
        calls: Arc<Mutex<Vec<Call>>>,
        chooser: OpenWith,
        failure: Option<&'static str>,
    }

    impl Default for RecordingOpener {
        fn default() -> Self {
            Self {
                calls: Arc::default(),
                chooser: OpenWith::Chosen,
                failure: None,
            }
        }
    }

    impl RecordingOpener {
        /// A desktop with no application chooser.
        pub fn without_chooser() -> Self {
            Self {
                chooser: OpenWith::Unavailable,
                ..Self::default()
            }
        }

        /// A desktop on which every request fails with `reason`.
        pub fn failing(reason: &'static str) -> Self {
            Self {
                failure: Some(reason),
                ..Self::default()
            }
        }

        pub fn calls(&self) -> Vec<Call> {
            self.calls.lock().expect("calls").clone()
        }

        fn record(&self, call: Call) -> io::Result<()> {
            self.calls.lock().expect("calls").push(call);
            self.failure
                .map_or(Ok(()), |reason| Err(io::Error::other(reason)))
        }
    }

    impl FileOpener for RecordingOpener {
        fn open_file(&self, path: &Path) -> io::Result<()> {
            self.record(Call::Open(path.to_owned()))
        }

        fn open_with(&self, path: &Path) -> BoxFuture<'static, io::Result<OpenWith>> {
            let outcome = self
                .record(Call::OpenWith(path.to_owned()))
                .map(|()| self.chooser);
            Box::pin(std::future::ready(outcome))
        }

        fn run_with(&self, program: &Path, path: &Path) -> io::Result<()> {
            self.record(Call::Run {
                program: program.to_owned(),
                path: path.to_owned(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use semver::Version;

    use super::*;

    fn info(page: Option<&str>) -> UpdateInfo {
        UpdateInfo {
            version: Version::new(1, 1, 0),
            running: Version::new(1, 0, 0),
            download_size: None,
            release_notes: None,
            release_notes_markdown: None,
            release_page: page.map(|page| page.parse().expect("url")),
            remembered: false,
        }
    }

    const OFFICIAL: &str = "https://gitlab.wobig.tech/applications/transitus/-/releases/v1.1.0";
    const GITHUB_PAGE: &str = "https://github.com/rwobig93/Transitus/releases/tag/v1.1.0";

    #[test]
    fn project_links_are_plain_https_pages_code_on_gitlab_releases_and_issues_on_github() {
        let repository = env!("CARGO_PKG_REPOSITORY").trim_end_matches('/');
        assert_eq!(ProjectLink::Repository.url(), repository);
        assert_eq!(
            ProjectLink::Releases.url(),
            "https://github.com/rwobig93/Transitus/releases"
        );
        assert_eq!(
            ProjectLink::Issues.url(),
            "https://github.com/rwobig93/Transitus/issues"
        );
        assert_eq!(
            ProjectLink::License.url(),
            format!("{repository}/-/blob/main/LICENSE")
        );
        for link in [ProjectLink::Releases, ProjectLink::Issues] {
            assert!(is_plain_https(&link.url()), "{link:?}");
        }
        for link in [ProjectLink::Repository, ProjectLink::License] {
            let url = link.url();
            assert!(is_plain_https(&url), "{url}");
        }
    }

    #[test]
    fn only_release_pages_are_release_links() {
        for accepted in [OFFICIAL, GITHUB_PAGE] {
            assert!(is_release_link(accepted), "{accepted}");
        }
        for refused in [
            "https://gitlab.wobig.tech/applications/other/-/releases/v1.1.0",
            "https://gitlab.wobig.tech/applications/transitus/-/issues/1",
            "https://gitlab.wobig.tech/applications/transitus/-/releases/../issues/1",
            "https://gitlab.wobig.tech/applications/transitus/-/releases/%2e%2e/issues/1",
            "https://gitlab.wobig.tech/applications/transitus/-/releases",
            "https://user@gitlab.wobig.tech/applications/transitus/-/releases/v1.1.0",
            "http://gitlab.wobig.tech/applications/transitus/-/releases/v1.1.0",
            "https://github.com/rwobig93/Transitus/releases/../issues/1",
            "/applications/transitus/-/releases/v1.1.0",
        ] {
            assert!(!is_release_link(refused), "{refused}");
        }
    }

    #[test]
    fn only_an_https_page_on_a_release_source_is_openable() {
        for accepted in [OFFICIAL, GITHUB_PAGE] {
            assert_eq!(
                release_page(&info(Some(accepted))).as_deref(),
                Some(accepted)
            );
        }
        for refused in [
            "http://gitlab.wobig.tech/applications/transitus/-/releases/v1.1.0",
            "https://evil.example/applications/transitus/-/releases/v1.1.0",
            "https://gitlab.wobig.tech:8443/releases",
            "https://gitlab.wobig.tech.evil.example/releases",
            "http://github.com/rwobig93/Transitus/releases/tag/v1.1.0",
            "https://github.com/evil/Transitus/releases/tag/v1.1.0",
            "https://github.com/rwobig93/Transitus-fork/releases/tag/v1.1.0",
            "https://github.com/rwobig93/Transitus/issues/1",
            "https://github.com:8443/rwobig93/Transitus/releases/tag/v1.1.0",
            "https://github.com.evil.example/rwobig93/Transitus/releases/tag/v1.1.0",
            "file:///C:/Windows/System32/calc.exe",
            "javascript:alert(1)",
        ] {
            assert_eq!(release_page(&info(Some(refused))), None, "{refused}");
        }
        assert_eq!(release_page(&info(None)), None);
    }

    #[test]
    fn the_system_opener_refuses_anything_but_a_plain_https_link() {
        let mut opener = SystemOpener;
        for refused in [
            "http://gitlab.wobig.tech/",
            "file:///etc/passwd",
            "https://",
            "https://example.org/a b",
            "https://example.org/\"quoted\"",
            "https://example.org/\nline",
            "",
        ] {
            let err = opener.open_url(refused).expect_err(refused);
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{refused:?}");
        }
    }

    #[test]
    fn programs_and_scripts_are_recognised_by_the_name_windows_reads() {
        for code in [
            "setup.exe",
            "SETUP.EXE",
            "run.bat",
            "x.cmd",
            "a.ps1",
            "evil.exe.",
            "evil.exe ",
            "evil.exe. .",
            "link.LNK",
            "dir/app.desktop",
            "notes.txt.vbs",
        ] {
            assert!(runs_code(Path::new(code)), "{code}");
        }
        for data in [
            "notes.txt",
            "photo.png",
            "exe",
            "archive.exe.txt",
            "Makefile",
            "readme.",
            "",
            "folder/",
        ] {
            assert!(!runs_code(Path::new(data)), "{data}");
        }
    }

    #[test]
    fn every_type_the_desktop_starts_or_mounts_is_refused_in_any_case() {
        for extension in [
            "msc",
            "chm",
            "py",
            "pyw",
            "pyz",
            "wsc",
            "sct",
            "ws",
            "vb",
            "inf",
            "ins",
            "isp",
            "mst",
            "ps1xml",
            "psc1",
            "appref-ms",
            "settingcontent-ms",
            "appx",
            "msix",
            "appinstaller",
            "diagcab",
            "xll",
            "theme",
            "themepack",
            "library-ms",
            "searchConnector-ms",
            "iso",
            "img",
            "vhd",
            "vhdx",
            "terminal",
            "webloc",
            "fileloc",
        ] {
            let name = format!("a.{extension}");
            assert!(runs_code(Path::new(&name)), "{name}");
            let upper = name.to_ascii_uppercase();
            assert!(runs_code(Path::new(&upper)), "{upper}");
        }
        assert!(runs_code(Path::new("A.CHM")));
        assert!(
            !runs_code(Path::new("a.chm.txt")),
            "the last extension counts"
        );
        assert!(!runs_code(Path::new("a,b.txt")));
    }

    #[test]
    fn only_plain_data_types_are_known_data() {
        for known in ["notes.txt", "SCAN.PDF", "photo.JPG", "a.b.png", "movie.mp4"] {
            assert!(is_known_data(Path::new(known)), "{known}");
        }
        for unknown in [
            "tool.sh",
            "archive.zip",
            "Makefile",
            "x.",
            "x.txt.sh",
            "a.exe",
        ] {
            assert!(!is_known_data(Path::new(unknown)), "{unknown}");
        }
    }

    #[test]
    fn the_system_opener_refuses_code_relative_and_missing_files_before_starting_anything() {
        let dir = tempfile::tempdir().expect("tempdir");
        let program = dir.path().join("tool.exe");
        std::fs::write(&program, b"x").expect("write");
        let notes = dir.path().join("notes.txt");
        std::fs::write(&notes, b"x").expect("write");
        let opener = SystemOpener;

        let refused = opener.open_file(&program).expect_err("code");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        let relative = opener
            .open_file(Path::new("notes.txt"))
            .expect_err("relative");
        assert_eq!(relative.kind(), io::ErrorKind::InvalidInput);
        let missing = opener
            .open_file(&dir.path().join("gone.txt"))
            .expect_err("missing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let no_program = opener
            .run_with(&dir.path().join("no-such-program"), &notes)
            .expect_err("program");
        assert_eq!(no_program.kind(), io::ErrorKind::NotFound);
        let no_file = opener
            .run_with(&program, &dir.path().join("gone.txt"))
            .expect_err("file");
        assert_eq!(no_file.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_missing_folder_is_not_opened() {
        let mut opener = SystemOpener;
        let err = opener
            .open_folder(Path::new("definitely/not/a/folder"))
            .expect_err("missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[cfg(windows)]
    #[test]
    fn the_console_flag_is_create_no_window() {
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
    }

    #[cfg(windows)]
    #[test]
    fn a_console_program_starts_and_exits_with_the_console_hidden() {
        let mut command = Command::new(system32("cmd.exe"));
        command.args(["/c", "exit", "0"]);
        let status = SystemOpener::start(command)
            .expect("start")
            .wait()
            .expect("wait");
        assert!(status.success());
    }
}
