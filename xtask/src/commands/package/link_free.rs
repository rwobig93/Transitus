//! `LinkFreeTree`: a staged package rewritten without symlinks, keeping the Python runtime
//! working.

use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Component, Path, PathBuf};
use walkdir::WalkDir;

/// Stands in for the other interpreter names. Python's own scripts find their interpreter
/// with the same `realpath` form, so the runtime stays relocatable.
const WRAPPER: &str =
    "#!/bin/sh\nexec \"$(dirname -- \"$(realpath -- \"$0\")\")/python3\" \"$@\"\n";

/// The largest link target that may be stored a second time. A runtime update that links
/// something bigger must be looked at instead of silently growing the package.
const MAX_COPY_BYTES: u64 = 64 * 1024;

pub struct LinkFreeTree<'a> {
    root: &'a Path,
}

impl<'a> LinkFreeTree<'a> {
    pub fn new(root: &'a Path) -> Self {
        Self { root }
    }

    /// Replaces every symlink below the root with a file, or drops it.
    pub fn flatten(&self) -> Result<()> {
        self.flatten_interpreter()?;
        // Every link is resolved before the first one changes, so chains stay intact.
        for (link, target) in self.links()? {
            if self.is_linker_name(&link)? {
                fs::remove_file(&link)
                    .with_context(|| format!("failed to remove `{}`", link.display()))?;
                continue;
            }
            let size = fs::metadata(&target)
                .with_context(|| format!("failed to inspect `{}`", target.display()))?
                .len();
            if size > MAX_COPY_BYTES {
                bail!(
                    "`{}` links to {size} bytes, more than the {MAX_COPY_BYTES} that are copied",
                    link.display()
                );
            }
            fs::remove_file(&link)
                .and_then(|()| fs::copy(&target, &link))
                .with_context(|| format!("failed to replace the link `{}`", link.display()))?;
        }
        Ok(())
    }

    /// Moves the interpreter to `python3`, the name the script runner starts, and puts
    /// wrappers under its other names.
    fn flatten_interpreter(&self) -> Result<()> {
        let bin = self.root.join("python-runtime/bin");
        let python3 = bin.join("python3");
        let versioned = fs::read_link(&python3)
            .with_context(|| format!("`{}` is not a symlink", python3.display()))?;
        let mut components = versioned.components();
        let beside = matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        );
        let interpreter = bin.join(&versioned);
        if !beside || !fs::symlink_metadata(&interpreter).is_ok_and(|meta| meta.is_file()) {
            bail!(
                "`{}` does not link to a file beside it: `{}`",
                python3.display(),
                versioned.display()
            );
        }
        fs::remove_file(&python3)
            .and_then(|()| fs::rename(&interpreter, &python3))
            .with_context(|| format!("failed to move `{}`", interpreter.display()))?;

        for wrapper in [bin.join("python"), interpreter] {
            Self::write_wrapper(&wrapper)
                .with_context(|| format!("failed to write `{}`", wrapper.display()))?;
        }
        Ok(())
    }

    fn write_wrapper(path: &Path) -> std::io::Result<()> {
        // Writing over a link would write into its target.
        if fs::symlink_metadata(path).is_ok() {
            fs::remove_file(path)?;
        }
        fs::write(path, WRAPPER)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    }

    /// Every symlink with the file it resolves to, which must be inside the root.
    fn links(&self) -> Result<Vec<(PathBuf, PathBuf)>> {
        let root = fs::canonicalize(self.root)
            .with_context(|| format!("failed to resolve `{}`", self.root.display()))?;
        let mut links = Vec::new();
        for entry in WalkDir::new(self.root).sort_by_file_name() {
            let entry =
                entry.with_context(|| format!("failed to walk `{}`", self.root.display()))?;
            if !entry.path_is_symlink() {
                continue;
            }
            let link = entry.into_path();
            let written = fs::read_link(&link)
                .with_context(|| format!("failed to read the link `{}`", link.display()))?;
            let target = fs::canonicalize(&link)
                .with_context(|| format!("the link `{}` is dangling", link.display()))?;
            if written.is_absolute() || !target.starts_with(&root) || !target.is_file() {
                bail!(
                    "`{}` must link to a file inside the package by a relative path, not `{}`",
                    link.display(),
                    written.display()
                );
            }
            links.push((link, target));
        }
        Ok(links)
    }

    /// Whether `link` is a `libpython*.so` development name, which only a linker reads.
    fn is_linker_name(&self, link: &Path) -> Result<bool> {
        let name = link.file_name().unwrap_or_default().to_string_lossy();
        if link.parent() != Some(&self.root.join("python-runtime/lib"))
            || !(name.starts_with("libpython") && name.ends_with(".so"))
        {
            return Ok(false);
        }
        let target = fs::read_link(link)
            .with_context(|| format!("failed to read the link `{}`", link.display()))?;
        Ok(target
            .file_name()
            .is_some_and(|target| target.to_string_lossy().starts_with(&format!("{name}."))))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::process::Command;

    /// Stands in for the interpreter: prints its arguments, one per line.
    const INTERPRETER: &str = "#!/bin/sh\nprintf '%s\\n' \"$@\"\n";

    fn write(path: &Path, content: &[u8], mode: u32) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn fake_runtime(root: &Path, versioned: &str) -> PathBuf {
        let bin = root.join("python-runtime/bin");
        write(&bin.join(versioned), INTERPRETER.as_bytes(), 0o755);
        symlink(versioned, bin.join("python3")).unwrap();
        symlink(versioned, bin.join("python")).unwrap();
        bin
    }

    fn assert_no_links(root: &Path) {
        for entry in WalkDir::new(root) {
            let entry = entry.unwrap();
            assert!(!entry.path_is_symlink(), "{}", entry.path().display());
        }
    }

    #[test]
    fn python3_is_the_interpreter_and_the_other_names_are_wrappers() {
        for versioned in ["python3.12", "python3.14"] {
            let dir = tempfile::tempdir().unwrap();
            let bin = fake_runtime(dir.path(), versioned);

            LinkFreeTree::new(dir.path()).flatten().unwrap();

            assert_no_links(dir.path());
            assert_eq!(
                fs::read_to_string(bin.join("python3")).unwrap(),
                INTERPRETER
            );
            for name in ["python", versioned] {
                assert_eq!(fs::read_to_string(bin.join(name)).unwrap(), WRAPPER);
                let mode = fs::metadata(bin.join(name)).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o755, "{name}");
            }
        }
    }

    #[test]
    fn a_wrapper_passes_arguments_on_after_the_folder_moved() {
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        fake_runtime(&stage, "python3.12");
        LinkFreeTree::new(&stage).flatten().unwrap();
        let moved = dir.path().join("moved here");
        fs::rename(&stage, &moved).unwrap();

        // Through `sh`, so another test thread's open write handle cannot make it busy.
        let output = Command::new("sh")
            .arg(moved.join("python-runtime/bin/python3.12"))
            .args(["a b", "c"])
            .output()
            .unwrap();

        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "a b\nc\n");
    }

    #[test]
    fn the_linker_name_of_libpython_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        fake_runtime(dir.path(), "python3.12");
        let lib = dir.path().join("python-runtime/lib");
        write(
            &lib.join("libpython3.12.so.1.0"),
            &vec![0; MAX_COPY_BYTES as usize + 1],
            0o755,
        );
        symlink("libpython3.12.so.1.0", lib.join("libpython3.12.so")).unwrap();

        LinkFreeTree::new(dir.path()).flatten().unwrap();

        assert!(fs::symlink_metadata(lib.join("libpython3.12.so")).is_err());
        assert!(lib.join("libpython3.12.so.1.0").is_file());
    }

    #[test]
    fn a_small_link_becomes_a_copy_with_the_same_content_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let bin = fake_runtime(dir.path(), "python3.12");
        write(&bin.join("2to3-3.12"), b"tool", 0o750);
        symlink("2to3-3.12", bin.join("2to3")).unwrap();

        LinkFreeTree::new(dir.path()).flatten().unwrap();

        assert_no_links(dir.path());
        assert_eq!(fs::read(bin.join("2to3")).unwrap(), b"tool");
        let mode = fs::metadata(bin.join("2to3")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o750);
    }

    #[test]
    fn links_that_cannot_be_copied_fail_and_are_named() {
        for case in ["dangling", "absolute", "outside", "directory", "large"] {
            let dir = tempfile::tempdir().unwrap();
            let stage = dir.path().join("stage");
            let bin = fake_runtime(&stage, "python3.12");
            write(&dir.path().join("secret"), b"x", 0o644);
            write(&bin.join("small"), b"x", 0o644);
            write(
                &bin.join("big"),
                &vec![0; MAX_COPY_BYTES as usize + 1],
                0o644,
            );
            let target = match case {
                "dangling" => PathBuf::from("missing"),
                "absolute" => fs::canonicalize(bin.join("small")).unwrap(),
                "outside" => PathBuf::from("../../../secret"),
                "directory" => PathBuf::from("."),
                _ => PathBuf::from("big"),
            };
            symlink(target, bin.join("bad-link")).unwrap();

            let error = LinkFreeTree::new(&stage).flatten().unwrap_err();

            assert!(
                format!("{error:#}").contains("bad-link"),
                "{case}: {error:#}"
            );
        }
    }
}
