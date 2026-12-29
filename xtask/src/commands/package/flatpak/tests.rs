use super::*;

fn repository_text(path: &str) -> String {
    fs::read_to_string(workspace_root().join(path)).unwrap()
}

/// A small manifest with everything the bundle needs.
const SMALL: &str = "\
app-id: org.example.App
default-branch: stable
runtime: org.example.Platform
runtime-version: '26.08'
sdk: org.example.Sdk
sdk-extensions:
  - org.example.Sdk.Extension.rust
command: app

finish-args:
  # Why.
  - --share=network

  - --socket=wayland
  # The last word.

build-options:
  append-path: /bin
modules:
  - --not-a-permission
";

#[test]
fn the_repository_manifest_is_read_with_every_permission() {
    let manifest = FlatpakManifest::load(&workspace_root()).unwrap();

    assert_eq!(manifest.app_id, "tech.wobig.Transitus");
    assert_eq!(manifest.command, "transitus");
    assert_eq!(manifest.default_branch, "stable");
    let text = repository_text(MANIFEST);
    let options: Vec<&str> = text
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("- --"))
        .collect();
    let read: Vec<&str> = manifest
        .finish_args
        .iter()
        .map(|arg| arg.strip_prefix("--").unwrap())
        .collect();
    assert_eq!(read, options);
    assert!(read.contains(&"share=network"), "{read:?}");
}

#[test]
fn a_manifest_is_read_up_to_the_end_of_its_permissions() {
    let manifest = FlatpakManifest::parse(SMALL).unwrap();
    assert_eq!(
        manifest,
        FlatpakManifest {
            app_id: "org.example.App".to_string(),
            runtime: "org.example.Platform".to_string(),
            runtime_version: "26.08".to_string(),
            sdk: "org.example.Sdk".to_string(),
            command: "app".to_string(),
            default_branch: "stable".to_string(),
            finish_args: vec![
                "--share=network".to_string(),
                "--socket=wayland".to_string()
            ],
        }
    );
    assert_eq!(
        manifest.metadata("x86_64"),
        "[Application]\n\
         name=org.example.App\n\
         runtime=org.example.Platform/x86_64/26.08\n\
         sdk=org.example.Sdk/x86_64/26.08\n"
    );
}

#[test]
fn a_manifest_without_a_needed_key_is_refused() {
    for key in [
        "app-id",
        "default-branch",
        "runtime",
        "runtime-version",
        "sdk",
        "command",
        "finish-args",
    ] {
        let text = SMALL.replacen(&format!("\n{key}:"), "\nother:", 1);
        let text = match text.strip_prefix("app-id:") {
            Some(rest) if key == "app-id" => format!("other:{rest}"),
            _ => text,
        };
        assert_ne!(text, SMALL);
        let error = FlatpakManifest::parse(&text).unwrap_err().to_string();
        assert!(error.contains(&format!("`{key}`")), "{key}: {error}");
    }
}

#[test]
fn permissions_that_could_be_misread_are_refused() {
    for (from, to) in [
        ("  - --share=network\n", "  - share=network\n"),
        ("  - --share=network\n", "  - \"--share=network\"\n"),
        ("  - --share=network\n", "  - --share=network # why\n"),
        ("  - --share=network\n", "  - --share=network\n    --x\n"),
        ("finish-args:\n", "finish-args: [--share=network]\n"),
        ("  - --share=network\n\n  - --socket=wayland\n", ""),
    ] {
        let text = SMALL.replacen(from, to, 1);
        assert_ne!(text, SMALL);
        let error = FlatpakManifest::parse(&text).unwrap_err().to_string();
        assert!(error.contains("finish-args"), "{to}: {error}");
    }
    let commented = SMALL.replacen("command: app\n", "command: app # why\n", 1);
    assert!(FlatpakManifest::parse(&commented).is_err());
}

/// The library packed from the CI image is the one a build from source gets.
#[test]
fn the_ci_image_builds_the_pcsc_lite_release_of_the_manifest() {
    let manifest = repository_text(MANIFEST);
    let source = manifest
        .split_once("url: https://pcsclite.apdu.fr/files/pcsc-lite-")
        .expect("the pcsc-lite module")
        .1;
    let (version, rest) = source.split_once(".tar.xz").unwrap();
    let hash = rest
        .lines()
        .find_map(|line| line.trim().strip_prefix("sha256: "))
        .unwrap();

    let dockerfile = repository_text("ci/linux/Dockerfile");
    for pin in [
        format!("ARG PCSC_LITE_VERSION={version}"),
        format!("ARG PCSC_LITE_SHA256={hash}"),
    ] {
        assert!(
            dockerfile.lines().any(|line| line == pin),
            "ci/linux/Dockerfile has no line `{pin}`"
        );
    }
}

#[test]
fn a_missing_pcsc_library_names_the_ci_image() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("libpcsclite.so.1"), "").unwrap();
    let error = pcsc_lite_libs(dir.path()).unwrap_err().to_string();
    assert!(error.contains("libpcsclite_real.so.1"), "{error}");
    assert!(error.contains("ci/linux/Dockerfile"), "{error}");

    fs::write(dir.path().join("libpcsclite_real.so.1"), "").unwrap();
    assert_eq!(pcsc_lite_libs(dir.path()).unwrap().len(), 2);
}

#[test]
fn the_desktop_entry_shows_the_icon_flatpak_exports() {
    let entry = desktop_entry(
        &repository_text("packaging/appimage/transitus.desktop"),
        "org.example.App",
    )
    .unwrap();
    assert!(entry.contains("\nIcon=org.example.App\n"), "{entry}");
    assert!(!entry.contains("Icon=transitus"), "{entry}");
    assert!(entry.contains("\nExec=transitus\n"), "{entry}");
    assert!(desktop_entry("[Desktop Entry]\nExec=x\n", "a").is_err());
}

#[test]
fn the_app_is_laid_out_as_flatpak_and_the_app_expect_it() {
    let stage = tempfile::tempdir().unwrap();
    let staged = [
        "transitus",
        "transitus-cli",
        "LICENSE",
        "THIRD-PARTY-NOTICES",
        "python-runtime/bin/python3.12",
        "python-client/transitus/__init__.py",
        "builtin-scripts/linux/a.py",
        "pcsc/libpcsclite.so.1",
        "pcsc/libpcsclite_real.so.1",
    ];
    for name in staged {
        let path = stage.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, name).unwrap();
    }
    let layout = PackageLayout {
        dir: stage.path().to_path_buf(),
        workspace_root: workspace_root(),
        os: TargetOs::Linux,
    };
    let manifest = FlatpakManifest::parse(SMALL).unwrap();
    let libs = pcsc_lite_libs(&stage.path().join("pcsc")).unwrap();
    let build = tempfile::tempdir().unwrap();

    stage_app(&layout, &manifest, &libs, "<component/>", build.path()).unwrap();

    assert!(build.path().join("var/tmp").is_dir());
    assert_eq!(
        fs::read_to_string(build.path().join("metadata")).unwrap(),
        manifest.metadata(host_arch())
    );
    let files = build.path().join("files");
    for (target, source) in [
        ("bin/transitus", staged[0]),
        ("bin/transitus-cli", staged[1]),
        ("share/licenses/org.example.App/LICENSE", staged[2]),
        (
            "share/licenses/org.example.App/THIRD-PARTY-NOTICES",
            staged[3],
        ),
        ("lib/transitus/python-runtime/bin/python3.12", staged[4]),
        (
            "lib/transitus/python-client/transitus/__init__.py",
            staged[5],
        ),
        ("lib/transitus/builtin-scripts/linux/a.py", staged[6]),
        ("lib/libpcsclite.so.1", staged[7]),
        ("lib/libpcsclite_real.so.1", staged[8]),
        (
            "share/metainfo/org.example.App.metainfo.xml",
            "<component/>",
        ),
    ] {
        assert_eq!(
            fs::read_to_string(files.join(target)).unwrap(),
            source,
            "{target}"
        );
    }
    for exported in [
        "share/applications/org.example.App.desktop",
        "share/icons/hicolor/256x256/apps/org.example.App.png",
    ] {
        assert!(files.join(exported).is_file(), "{exported}");
    }
}
