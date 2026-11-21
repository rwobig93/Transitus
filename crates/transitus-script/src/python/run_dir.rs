use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// A fresh directory only the current user can enter, holding one run's files (arguments,
/// token, result); deleted with everything in it when dropped.
pub(super) struct RunDir {
    path: PathBuf,
}

impl RunDir {
    /// The largest file read back from the directory.
    const MAX_READ_BYTES: u64 = 64 * 1024;

    /// Creates the directory under the per-user runtime directory (`$XDG_RUNTIME_DIR` on Linux)
    /// or the temp directory. Creation fails rather than reuse an existing path.
    pub(super) fn create() -> io::Result<Self> {
        let mut name = [0u8; 16];
        getrandom::fill(&mut name).map_err(io::Error::other)?;
        let name: String = name.iter().map(|b| format!("{b:02x}")).collect();
        let path = Self::parent().join(format!("transitus-py-{name}"));
        create_private_dir(&path)?;
        Ok(Self { path })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a new owner-only file `name` and returns its path.
    pub(super) fn write(&self, name: &str, contents: &[u8]) -> io::Result<PathBuf> {
        let path = self.path.join(name);
        let mut file = new_private_file(&path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(path)
    }

    /// The text of file `name`, if it exists (at most 64 KiB of it).
    pub(super) fn read(&self, name: &str) -> Option<String> {
        let mut text = String::new();
        File::open(self.path.join(name))
            .and_then(|file| file.take(Self::MAX_READ_BYTES).read_to_string(&mut text))
            .ok()?;
        Some(text)
    }

    fn parent() -> PathBuf {
        #[cfg(target_os = "linux")]
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute() && dir.is_dir())
        {
            return runtime;
        }
        std::env::temp_dir()
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_dir_all(&self.path) {
            tracing::warn!(error = %err, dir = %self.path.display(), "Python runner: the run directory could not be removed");
        }
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(unix)]
fn new_private_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// A protected DACL granting only the current user, so files created in it inherit owner-only
/// access whatever the parent's ACL is.
#[cfg(windows)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    transitus_core::storage::windows_acl::ProtectedDescriptor::current_user()?.create_dir(path)
}

/// Inherits the directory's owner-only DACL.
#[cfg(windows)]
fn new_private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_round_trip_and_the_directory_goes_away_when_dropped() {
        let dir = RunDir::create().expect("create");
        let path = dir.path().to_owned();

        let file = dir.write("token", b"abc").expect("write");
        assert!(
            dir.write("token", b"again").is_err(),
            "files are never reused"
        );
        assert_eq!(dir.read("token").as_deref(), Some("abc"));
        assert_eq!(dir.read("missing"), None);
        assert!(file.starts_with(&path));
        drop(dir);

        assert!(!path.exists());
    }

    /// One inherited ACE for the current user: no SYSTEM, Administrators or Users entries.
    #[cfg(windows)]
    #[test]
    fn the_directory_and_its_files_are_owner_only() {
        let dir = RunDir::create().expect("create");
        let file = dir.write("token", b"abc").expect("write");
        // icacls and whoami both print the domain-qualified account; %USERNAME% differs under SYSTEM.
        let whoami = std::process::Command::new("whoami")
            .output()
            .expect("whoami");
        let user = String::from_utf8_lossy(&whoami.stdout)
            .trim()
            .to_lowercase();

        for path in [dir.path(), file.as_path()] {
            let output = std::process::Command::new("icacls")
                .arg(path)
                .output()
                .expect("icacls");
            let text = String::from_utf8_lossy(&output.stdout).to_lowercase();
            let aces: Vec<&str> = text.lines().filter(|line| line.contains(":(")).collect();
            assert_eq!(aces.len(), 1, "{text}");
            assert!(aces[0].contains(&user), "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_and_its_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = RunDir::create().expect("create");
        let file = dir.write("token", b"abc").expect("write");

        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;

        assert_eq!(mode(dir.path()), 0o700);
        assert_eq!(mode(&file), 0o600);
    }
}
