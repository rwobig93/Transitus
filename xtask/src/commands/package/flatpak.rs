//! `FlatpakPackager`: the single-file Flatpak bundle.
//!
//! Packs the same release build as the other Linux packages. `flatpak-builder` is not used: it
//! runs every build step in bubblewrap, which needs user namespaces the CI runners refuse.
//! `packaging/flatpak/tech.wobig.Transitus.yml` stays the only place that names the runtime and
//! the sandbox permissions; [`FlatpakManifest`] reads them from there.

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use super::stage_tree::{Links, copy_tree};
use crate::commands::{Git, Tool, workspace_root};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

const MANIFEST: &str = "packaging/flatpak/tech.wobig.Transitus.yml";

/// Where a system without remotes gets the runtime from when it installs the bundle.
const RUNTIME_REPO: &str = "https://dl.flathub.org/repo/flathub.flatpakrepo";

/// The PC/SC client library, which the runtime lacks. The first file loads the second with
/// `dlopen`, so a bundle without the second starts but finds no smart card.
const PCSC_LITE_DIR: &str = "/opt/pcsc-lite/lib";
const PCSC_LITE_LIBS: [&str; 2] = ["libpcsclite.so.1", "libpcsclite_real.so.1"];

const FLATPAK_HINT: &str = "is it installed and on PATH? The Linux CI image has it";

pub struct FlatpakPackager;

impl FlatpakPackager {
    pub fn build(version: &str, flavor: BuildFlavor) -> Result<PathBuf> {
        // Before the release build, so a wrong host or manifest fails at once.
        let manifest = FlatpakManifest::load(&workspace_root())?;
        let pcsc_libs = pcsc_lite_libs(Path::new(PCSC_LITE_DIR))?;

        let layout = PackageLayout::stage("flatpak", version, TargetOs::Linux, flavor)?;
        layout.assert_binaries_present()?;

        let package_dir = layout.workspace_root.join("target").join("package");
        let build_dir = package_dir.join("stage").join("flatpak-build");
        let repo = package_dir.join("stage").join("flatpak-repo");
        clear(&build_dir)?;
        clear(&repo)?;

        let metainfo = metainfo(&layout.workspace_root, &manifest.app_id, version)?;
        stage_app(&layout, &manifest, &pcsc_libs, &metainfo, &build_dir)?;

        let dist_dir = package_dir.join("dist");
        fs::create_dir_all(&dist_dir)
            .with_context(|| format!("failed to create `{}`", dist_dir.display()))?;
        let out_path = dist_dir.join(artifact_name(version, "linux", host_arch(), "flatpak"));
        bundle(&manifest, &build_dir, &repo, &out_path)?;

        clear(&build_dir)?;
        clear(&repo)?;
        Ok(out_path)
    }
}

fn clear(dir: &Path) -> Result<()> {
    if dir.exists() {
        fs::remove_dir_all(dir).with_context(|| format!("failed to clear `{}`", dir.display()))?;
    }
    Ok(())
}

fn pcsc_lite_libs(dir: &Path) -> Result<Vec<PathBuf>> {
    PCSC_LITE_LIBS
        .iter()
        .map(|name| {
            let path = dir.join(name);
            if !path.is_file() {
                bail!(
                    "`{}` is missing; package the Flatpak in the Linux CI image \
                     (ci/linux/Dockerfile), which builds it",
                    path.display()
                );
            }
            Ok(path)
        })
        .collect()
}

/// The committed metainfo with a release entry for `version`.
fn metainfo(workspace_root: &Path, app_id: &str, version: &str) -> Result<String> {
    let date = match std::env::var("TRANSITUS_RELEASE_DATE") {
        Ok(date) if !date.is_empty() => date,
        _ => Git::in_repo(workspace_root).run(["log", "-1", "--format=%cs"])?,
    };
    Tool::new("bash")
        .dir(workspace_root)
        .arg("scripts/flatpak/add-release.sh")
        .arg(format!("packaging/flatpak/{app_id}.metainfo.xml"))
        .args([version, &date])
        .capture()
}

/// Writes the build folder `flatpak build-init` would make, which fails without an installed
/// SDK, and fills it with the app.
fn stage_app(
    layout: &PackageLayout,
    manifest: &FlatpakManifest,
    pcsc_libs: &[PathBuf],
    metainfo: &str,
    build_dir: &Path,
) -> Result<()> {
    let id = &manifest.app_id;
    let files = build_dir.join("files");
    let bin = files.join("bin");
    let lib = files.join("lib");
    let transitus = lib.join("transitus");
    let share = files.join("share");
    let applications = share.join("applications");
    let icons = share.join("icons/hicolor/256x256/apps");
    let metainfo_dir = share.join("metainfo");
    let licenses = share.join("licenses").join(id);
    for dir in [
        &build_dir.join("var/tmp"),
        &bin,
        &transitus,
        &applications,
        &icons,
        &metainfo_dir,
        &licenses,
    ] {
        fs::create_dir_all(dir).with_context(|| format!("failed to create `{}`", dir.display()))?;
    }
    write(&build_dir.join("metadata"), &manifest.metadata(host_arch()))?;

    for name in [
        PackageLayout::app_binary_name(layout.os),
        PackageLayout::cli_binary_name(layout.os),
    ] {
        copy(&layout.dir.join(&name), &bin.join(&name))?;
    }
    for name in ["LICENSE", "THIRD-PARTY-NOTICES"] {
        copy(&layout.dir.join(name), &licenses.join(name))?;
    }
    for source in pcsc_libs {
        let name = source.file_name().context("a library has a file name")?;
        copy(source, &lib.join(name))?;
    }
    for source in [
        layout.python_runtime_dir(),
        layout.python_client_dir(),
        layout.builtin_scripts_dir(),
    ] {
        let name = source.file_name().context("a staged folder has a name")?;
        copy_tree(&source, &transitus.join(name), Links::Keep)?;
    }

    let appimage = layout.workspace_root.join("packaging/appimage");
    let desktop_src = appimage.join("transitus.desktop");
    let desktop = fs::read_to_string(&desktop_src)
        .with_context(|| format!("failed to read `{}`", desktop_src.display()))?;
    write(
        &applications.join(format!("{id}.desktop")),
        &desktop_entry(&desktop, id)?,
    )?;
    copy(
        &appimage.join("transitus.png"),
        &icons.join(format!("{id}.png")),
    )?;
    write(&metainfo_dir.join(format!("{id}.metainfo.xml")), metainfo)
}

fn copy(source: &Path, target: &Path) -> Result<()> {
    fs::copy(source, target)
        .with_context(|| format!("failed to copy `{}`", source.display()))
        .map(drop)
}

fn write(path: &Path, content: &str) -> Result<()> {
    fs::write(path, content).with_context(|| format!("failed to write `{}`", path.display()))
}

/// The AppImage's desktop entry with the app id as its icon, the only icon name Flatpak exports.
fn desktop_entry(source: &str, app_id: &str) -> Result<String> {
    if !source.lines().any(|line| line.starts_with("Icon=")) {
        bail!("the desktop entry has no `Icon=` line");
    }
    Ok(source
        .lines()
        .map(|line| match line.strip_prefix("Icon=") {
            Some(_) => format!("Icon={app_id}\n"),
            None => format!("{line}\n"),
        })
        .collect())
}

/// Turns the filled build folder into the single-file bundle `out_path`.
fn bundle(
    manifest: &FlatpakManifest,
    build_dir: &Path,
    repo: &Path,
    out_path: &Path,
) -> Result<()> {
    let id = manifest.app_id.as_str();
    let files = build_dir.join("files");

    Tool::new("flatpak")
        .arg("build-finish")
        .arg(build_dir)
        .arg(format!("--command={}", manifest.command))
        .args(&manifest.finish_args)
        .hint(FLATPAK_HINT)
        .stream()?;

    // `build-bundle` takes the name and icon that software centers show from these folders.
    let app_info = files.join("share/app-info");
    Tool::new("appstreamcli")
        .args(["compose", "--prefix=/"])
        .arg(format!("--origin={id}"))
        .arg(format!("--result-root={}", files.display()))
        .arg(format!("--data-dir={}", app_info.join("xmls").display()))
        .arg(format!(
            "--icons-dir={}",
            app_info.join("icons/flatpak").display()
        ))
        .arg(format!("--components={id}"))
        .arg(&files)
        .hint("is appstream-compose installed? The Linux CI image has it")
        .stream()?;

    // The option only turns off the bubblewrap sandbox around the check of our own icon, which
    // cannot start without user namespaces. The app's own sandbox is not affected.
    Tool::new("flatpak")
        .args(["build-export", "--disable-sandbox"])
        .arg(repo)
        .arg(build_dir)
        .arg(&manifest.default_branch)
        .hint(FLATPAK_HINT)
        .stream()?;

    Tool::new("flatpak")
        .arg("build-bundle")
        .arg(format!("--runtime-repo={RUNTIME_REPO}"))
        .arg(repo)
        .arg(out_path)
        .args([id, &manifest.default_branch])
        .hint(FLATPAK_HINT)
        .stream()
}

/// The fields of the `flatpak-builder` manifest that also describe the release bundle.
#[derive(Debug, PartialEq, Eq)]
struct FlatpakManifest {
    app_id: String,
    runtime: String,
    runtime_version: String,
    sdk: String,
    command: String,
    default_branch: String,
    finish_args: Vec<String>,
}

impl FlatpakManifest {
    fn load(workspace_root: &Path) -> Result<Self> {
        let path = workspace_root.join(MANIFEST);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("failed to read `{}`", path.display()))?;
        Self::parse(&text).with_context(|| format!("failed to parse `{}`", path.display()))
    }

    /// Reads the flat keys and the one list the bundle needs. Anything in them that this is not
    /// sure to read like a YAML parser is an error: a permission must never be dropped silently.
    fn parse(text: &str) -> Result<Self> {
        let scalar = |key: &str| -> Result<String> {
            let value = Self::value(text, key)?;
            let unquoted = ['\'', '"']
                .iter()
                .find_map(|&quote| value.strip_prefix(quote)?.strip_suffix(quote))
                .unwrap_or(value);
            if unquoted.is_empty() || !is_plain(unquoted) {
                bail!("`{key}` is not a plain value: `{value}`");
            }
            Ok(unquoted.to_string())
        };
        Ok(Self {
            app_id: scalar("app-id")?,
            runtime: scalar("runtime")?,
            runtime_version: scalar("runtime-version")?,
            sdk: scalar("sdk")?,
            command: scalar("command")?,
            default_branch: scalar("default-branch")?,
            finish_args: Self::finish_args(text)?,
        })
    }

    /// The text after the top-level `key:`.
    fn value<'a>(text: &'a str, key: &str) -> Result<&'a str> {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
            .with_context(|| format!("the key `{key}` is missing"))
    }

    fn finish_args(text: &str) -> Result<Vec<String>> {
        const KEY: &str = "finish-args";
        if !Self::value(text, KEY)?.is_empty() {
            bail!("`{KEY}` must be a list with one option per line");
        }
        let block = text
            .lines()
            .skip_while(|line| !line.starts_with(&format!("{KEY}:")))
            .skip(1);
        let mut args = Vec::new();
        for line in block {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            if !line.starts_with([' ', '-']) {
                break;
            }
            match entry.strip_prefix("- ").map(str::trim) {
                Some(arg) if arg.starts_with("--") && is_plain(arg) => {
                    args.push(arg.to_string());
                }
                _ => bail!("`{KEY}` has a line that is not `- --option`: `{entry}`"),
            }
        }
        if args.is_empty() {
            bail!("`{KEY}` is empty");
        }
        Ok(args)
    }

    /// The `metadata` file; `flatpak build-finish` adds the command and the permissions.
    fn metadata(&self, arch: &str) -> String {
        let Self {
            app_id,
            runtime,
            runtime_version,
            sdk,
            ..
        } = self;
        format!(
            "[Application]\nname={app_id}\nruntime={runtime}/{arch}/{runtime_version}\n\
             sdk={sdk}/{arch}/{runtime_version}\n"
        )
    }
}

/// Whether YAML reads `value` as the same text: no quotes, and no space before a comment.
fn is_plain(value: &str) -> bool {
    !value.contains(|c: char| c.is_whitespace() || matches!(c, '\'' | '"'))
}

#[cfg(test)]
mod tests;
