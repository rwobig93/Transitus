//! Opening the release page and a folder with the platform's handler (15-7).
//!
//! The only link the update UI ever opens is the release page of the signed release, and only
//! when it is an https link on the release server's origin ([`release_page`]; the engine checks
//! the same when it reads the release, this is the second look at the moment of use). Release
//! notes are never links. Nothing is run through a shell: the handler is started with the link or
//! the folder as one plain argument.

use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

use transitus_update::{ReleaseSource, UpdateInfo};

/// What the update UI asks the desktop to open. Tests substitute a recorder.
pub trait Opener: Send {
    /// Opens an https link.
    fn open_url(&mut self, url: &str) -> io::Result<()>;
    /// Shows a folder in the file manager.
    fn open_folder(&mut self, dir: &Path) -> io::Result<()>;
}

/// The link of the release page of `info`, only when it is https on the release origin.
pub fn release_page(info: &UpdateInfo) -> Option<String> {
    let page = info.release_page.as_ref()?;
    let official = ReleaseSource::official();
    let allowed = page.scheme() == "https"
        && page.host_str().is_some()
        && page.origin() == official.latest_release_url().origin();
    allowed.then(|| page.as_str().to_owned())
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

/// Opens with the desktop's handler: `rundll32 url.dll,FileProtocolHandler` and `explorer` on
/// Windows, `open` on macOS, `xdg-open` elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemOpener;

impl SystemOpener {
    fn spawn(mut command: Command) -> io::Result<()> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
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
        #[cfg(windows)]
        let mut command = {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            Command::new(Path::new(&root).join("explorer.exe"))
        };
        #[cfg(target_os = "macos")]
        let mut command = Command::new("open");
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = Command::new("xdg-open");
        command.arg(dir);
        Self::spawn(command)
    }
}

#[cfg(windows)]
fn system32(program: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Path::new(&root).join("System32").join(program)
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
            release_page: page.map(|page| page.parse().expect("url")),
        }
    }

    const OFFICIAL: &str = "https://gitlab.wobig.tech/applications/transitus/-/releases/v1.1.0";

    #[test]
    fn only_an_https_page_on_the_release_origin_is_openable() {
        assert_eq!(
            release_page(&info(Some(OFFICIAL))).as_deref(),
            Some(OFFICIAL)
        );
        for refused in [
            "http://gitlab.wobig.tech/applications/transitus/-/releases/v1.1.0",
            "https://evil.example/applications/transitus/-/releases/v1.1.0",
            "https://gitlab.wobig.tech:8443/releases",
            "https://gitlab.wobig.tech.evil.example/releases",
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
    fn a_missing_folder_is_not_opened() {
        let mut opener = SystemOpener;
        let err = opener
            .open_folder(Path::new("definitely/not/a/folder"))
            .expect_err("missing");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
