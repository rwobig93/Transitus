use super::*;
use crate::api::CancelToken;
use crate::host::{Budget, Limits, System};
use transitus_core::model::RdpDriveShare;

#[test]
fn a_script_without_a_manifest_is_granted_nothing() {
    let manifest =
        Manifest::parse("print('hi')\n-- transitus:capabilities\n", "--").expect("parsed");

    assert_eq!(manifest, Manifest::default());
    let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");
    assert_eq!(
        caps.path("x").expect_err("denied").kind,
        ErrorKind::PermissionDenied
    );
    assert!(caps.check_exec("ls").is_err());
    assert!(caps.check_network("example.com", 80).is_err());
    assert!(!caps.allows(CredentialRef::random()));
    assert!(caps.scopes().is_empty());
    let version = Request::from_json("api.version", serde_json::Value::Null).expect("req");
    let list = Request::from_json("tabs.list", serde_json::Value::Null).expect("req");
    assert!(caps.check_request(&version).is_ok());
    let err = caps.check_request(&list).expect_err("no scope");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("tabs:read"), "{err}");
}

#[test]
fn running_a_command_is_denied_with_tabs_write_and_allowed_with_tabs_exec() {
    let run = Request::from_json(
        "tabs.run_command",
        serde_json::json!({ "tab": 1, "command": "uptime", "timeout_ms": 1000 }),
    )
    .expect("request");
    let caps = |api: &str| {
        let source = format!("-- {MANIFEST_MARKER}\n-- api = [{api}]\n");
        let manifest = Manifest::parse(&source, "--").expect("parsed");
        Capabilities::grant(&manifest, Path::new(".")).expect("granted")
    };

    let err = caps("\"tabs:write\", \"tabs:read\"")
        .check_request(&run)
        .expect_err("tabs:write is not enough");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("tabs:exec"), "{err}");
    assert!(caps("\"tabs:exec\"").check_request(&run).is_ok());
}

#[test]
fn parse_if_present_tells_no_block_from_an_empty_block() {
    assert_eq!(Manifest::parse_if_present("print('hi')\n", "--"), Ok(None));
    assert_eq!(
        Manifest::parse_if_present("-- transitus:capabilities\nprint('hi')\n", "--"),
        Ok(Some(Manifest::default()))
    );
    assert!(Manifest::parse_if_present("-- transitus:capabilities\n-- apy = []\n", "--").is_err());
}

#[test]
fn api_scopes_are_read_ordered_and_an_unknown_scope_is_an_error() {
    let source = "-- transitus:capabilities\n\
                      -- api = [\"tabs:local\", \"tabs:write\", \"sessions:read\", \"tabs:write\"]\n";

    let manifest = Manifest::parse(source, "--").expect("parsed");
    let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");

    assert_eq!(
        caps.scopes(),
        [Scope::SessionsRead, Scope::TabsWrite, Scope::TabsLocal]
    );
    for entry in [
        "api = [\"vault:read\"]",
        "api = \"sessions:read\"",
        "apis = []",
    ] {
        let source = format!("-- {MANIFEST_MARKER}\n-- {entry}\n");
        let err = Manifest::parse(&source, "--").expect_err(entry);
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{entry}: {err}");
    }
}

#[test]
fn the_manifest_is_the_comment_block_after_the_marker() {
    let id = CredentialRef::random();
    let source = format!(
        "#!/usr/bin/env transitus\n\n-- deploy helper\n-- {MANIFEST_MARKER}\n\
             -- exec = [\"ping\"]\n-- network = [\"Intranet.Example:8080\", \"[::1]:22\"]\n\
             -- vault = [\"{}\"]\nlocal x = 1\n-- exec = [\"rm\"]\n",
        id.0
    );

    let manifest = Manifest::parse(&source, "--").expect("parsed");

    assert_eq!(manifest.exec, ["ping"]);
    let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");
    assert!(caps.check_exec("ping").is_ok());
    assert!(caps.check_exec("rm").is_err());
    assert!(caps.check_network("intranet.example", 8080).is_ok());
    assert!(caps.check_network("::1", 22).is_ok());
    assert!(caps.check_network("intranet.example", 8081).is_err());
    assert!(caps.allows(id));
}

#[test]
fn script_secret_names_are_read_as_written_and_a_bad_name_is_an_error() {
    let source = format!(
        "-- {MANIFEST_MARKER}\n-- api = [\"secrets:read\", \"secrets:write\"]\n\
             -- secrets = [\"netbox\", \"nautobot.v2\"]\n"
    );

    let manifest = Manifest::parse(&source, "--").expect("parsed");
    let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");

    assert_eq!(caps.scopes(), [Scope::SecretsRead, Scope::SecretsWrite]);
    let names: Vec<&str> = caps
        .script_secrets()
        .iter()
        .map(ScriptSecretName::as_str)
        .collect();
    assert_eq!(names, ["netbox", "nautobot.v2"]);
    for entry in [
        "secrets = [\"NetBox\"]",
        "secrets = [\"\"]",
        "secrets = [\"-x\"]",
        "secrets = \"netbox\"",
        "secret = [\"netbox\"]",
    ] {
        let source = format!("-- {MANIFEST_MARKER}\n-- {entry}\n");
        let err = Manifest::parse(&source, "--").expect_err(entry);
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{entry}: {err}");
    }
    let too_many = Manifest {
        secrets: (0..=CallOrigin::MAX_SCRIPT_SECRETS)
            .map(|n| ScriptSecretName::parse(&format!("s{n}")).expect("name"))
            .collect(),
        ..Manifest::default()
    };
    assert!(Capabilities::grant(&too_many, Path::new(".")).is_err());
}

#[test]
fn a_marker_after_code_is_not_a_manifest() {
    let source = "local x = 1\n-- transitus:capabilities\n-- exec = [\"ping\"]\n";

    assert_eq!(Manifest::parse(source, "--"), Ok(Manifest::default()));
}

#[test]
fn unknown_keys_bad_entries_and_two_manifests_are_errors() {
    let typo = "-- transitus:capabilities\n-- filesytem = [\"x\"]\n";
    let twice = "-- transitus:capabilities\n-- exec = []\n\n-- transitus:capabilities\n";
    let bad_port = Manifest {
        network: vec!["example.com:http".into()],
        ..Manifest::default()
    };
    let missing_dir = Manifest {
        filesystem: vec!["does/not/exist".into()],
        ..Manifest::default()
    };
    let dir = tempfile::tempdir().expect("tempdir");

    for err in [
        Manifest::parse(typo, "--").expect_err("typo"),
        Manifest::parse(twice, "--").expect_err("twice"),
        Capabilities::grant(&bad_port, dir.path()).expect_err("port"),
        Capabilities::grant(&missing_dir, dir.path()).expect_err("missing"),
    ] {
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{err}");
    }
}

/// The acceptance case: granted only one folder, a script cannot leave it by `..`, by an
/// absolute path or through a symlink, but can create files inside it.
#[test]
fn a_filesystem_grant_cannot_be_escaped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let allowed = dir.path().join("allowed");
    let secret = dir.path().join("secret");
    fs::create_dir_all(allowed.join("sub")).expect("allowed");
    fs::create_dir_all(&secret).expect("secret");
    fs::write(secret.join("key.txt"), "x").expect("key");
    let manifest = Manifest {
        filesystem: vec!["allowed".into()],
        ..Manifest::default()
    };
    let caps = Capabilities::grant(&manifest, dir.path()).expect("granted");

    let inside = caps.path("allowed/sub/../new.txt").expect("inside");
    assert!(inside.ends_with("new.txt"));
    assert!(caps.path("allowed/sub").is_ok());
    let escapes = [
        "allowed/../secret/key.txt".to_owned(),
        "allowed/sub/../../secret".to_owned(),
        "secret/key.txt".to_owned(),
        secret.join("key.txt").display().to_string(),
        "allowed/..".to_owned(),
    ];
    for path in &escapes {
        let err = caps.path(path).expect_err(path);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
    }

    link_dir(&secret, &allowed.join("link"));
    for path in ["allowed/link/key.txt", "allowed/link"] {
        let err = caps.path(path).expect_err(path);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
    }
    if link_file(&secret.join("gone.txt"), &allowed.join("dangling")) {
        let err = caps.path("allowed/dangling").expect_err("dangling");
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    }
}

/// An export is written by Transitus to an absolute path, so a script's `filesystem` grant is
/// checked on top of its scope.
#[test]
fn an_export_must_land_inside_the_filesystem_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let allowed = dir.path().join("allowed");
    fs::create_dir_all(&allowed).expect("allowed");
    fs::create_dir_all(dir.path().join("other")).expect("other");
    let export = |path: &Path| {
        Request::from_json(
            "export.write",
            serde_json::json!({
                "path": path,
                "passphrase": "sec_00000000000000000000000000000000",
            }),
        )
        .expect("request")
    };
    let grant = |api: &[Scope], filesystem: &[&str]| {
        let manifest = Manifest {
            api: api.to_vec(),
            filesystem: filesystem.iter().map(|path| (*path).to_owned()).collect(),
            ..Manifest::default()
        };
        Capabilities::grant(&manifest, dir.path()).expect("granted")
    };
    let full = grant(&[Scope::ExportWrite], &["allowed"]);

    assert!(
        full.check_request(&export(&allowed.join("new.txexport")))
            .is_ok()
    );
    for outside in [
        dir.path().join("other").join("new.txexport"),
        allowed.join("..").join("other").join("new.txexport"),
    ] {
        let err = full.check_request(&export(&outside)).expect_err("outside");
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    }
    let no_scope = grant(&[], &["allowed"]).check_request(&export(&allowed.join("a")));
    assert!(
        no_scope
            .expect_err("no scope")
            .message
            .contains("`export:write`")
    );
    let no_grant = grant(&[Scope::ExportWrite], &[]).check_request(&export(&allowed.join("a")));
    let err = no_grant.expect_err("no filesystem capability");
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
}

/// An import reads a file of the user's, so its path needs the `filesystem` grant on top of
/// the scope, in preview mode as well.
#[test]
fn an_import_must_read_from_inside_the_filesystem_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let allowed = dir.path().join("allowed");
    fs::create_dir_all(&allowed).expect("allowed");
    fs::create_dir_all(dir.path().join("other")).expect("other");
    let import = |path: &Path| {
        Request::from_json(
            "import.apply",
            serde_json::json!({
                "path": path,
                "passphrase": "sec_00000000000000000000000000000000",
            }),
        )
        .expect("request")
    };
    let grant = |api: &[Scope], filesystem: &[&str]| {
        let manifest = Manifest {
            api: api.to_vec(),
            filesystem: filesystem.iter().map(|path| (*path).to_owned()).collect(),
            ..Manifest::default()
        };
        Capabilities::grant(&manifest, dir.path()).expect("granted")
    };
    let full = grant(&[Scope::ImportWrite], &["allowed"]);

    assert!(
        full.check_request(&import(&allowed.join("backup.txexport")))
            .is_ok()
    );
    for outside in [
        dir.path().join("other").join("backup.txexport"),
        allowed.join("..").join("other").join("backup.txexport"),
    ] {
        let err = full.check_request(&import(&outside)).expect_err("outside");
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    }
    let export_only = grant(&[Scope::ExportWrite], &["allowed"])
        .check_request(&import(&allowed.join("backup.txexport")));
    assert!(
        export_only
            .expect_err("no scope")
            .message
            .contains("`import:write`")
    );
    let no_grant = grant(&[Scope::ImportWrite], &[]).check_request(&import(&allowed.join("a")));
    let err = no_grant.expect_err("no filesystem capability");
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
}

/// Tag writes need `credentials:write` itself: neither an empty manifest, `vault:list`, a
/// `vault` entry nor every other scope grants it.
#[test]
fn changing_vault_entry_tags_needs_the_credentials_write_scope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id = CredentialRef::random();
    let calls = [
        Request::from_json(
            "vault.set_tags",
            serde_json::json!({ "id": id, "tags": ["core"] }),
        )
        .expect("set"),
        Request::from_json("vault.clear_tags", serde_json::json!({ "id": id })).expect("clear"),
    ];
    let grant = |api: Vec<Scope>| {
        let manifest = Manifest {
            api,
            vault: vec![id],
            ..Manifest::default()
        };
        Capabilities::grant(&manifest, dir.path()).expect("granted")
    };
    let others = Scope::ALL
        .into_iter()
        .filter(|scope| *scope != Scope::CredentialsWrite)
        .collect();

    for denied in [
        grant(Vec::new()),
        grant(vec![Scope::VaultList]),
        grant(others),
    ] {
        for call in &calls {
            let err = denied.check_request(call).expect_err(call.method());
            assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
            assert!(err.message.contains("`credentials:write`"), "{err}");
        }
    }
    let granted = grant(vec![Scope::CredentialsWrite]);
    for call in &calls {
        assert!(granted.check_request(call).is_ok(), "{}", call.method());
    }
}

/// A temp folder holding a script folder `tools`, a `library` and a folder `outside` both, with
/// the capabilities of a script in `tools` granted `filesystem`.
fn script_folders(filesystem: &[&str]) -> (tempfile::TempDir, Capabilities) {
    let dir = tempfile::tempdir().expect("tempdir");
    for folder in ["tools", "library", "outside"] {
        fs::create_dir(dir.path().join(folder)).expect("folder");
    }
    let manifest = Manifest {
        api: vec![Scope::ExportWrite],
        filesystem: filesystem.iter().map(|path| (*path).to_owned()).collect(),
        ..Manifest::default()
    };
    let capabilities = Capabilities::grant(&manifest, &dir.path().join("tools"))
        .expect("granted")
        .with_protected([dir.path().join("library")], &["lua"]);
    (dir, capabilities)
}

fn assert_refused(capabilities: &Capabilities, path: &str) {
    let err = capabilities.writable_path(path).expect_err(path);
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{path}: {err}");
}

#[test]
fn script_extensions_are_matched_ignoring_case_trailing_dots_and_spaces() {
    let (_dir, caps) = script_folders(&["."]);

    for name in [
        "a.lua", "a.LUA", "a.Luau", "a.js", "a.mjs", "a.py", "a.PYW", "a.pyc", "a.pyd", "a.so",
        "a.py.", "a.py ", "a.lua. .", ".py", "a.txt.py",
    ] {
        assert_refused(&caps, name);
    }
    for name in ["a.txt", "a.py.txt", "py", "a.lua.bak", "a.json"] {
        assert!(caps.writable_path(name).is_ok(), "{name}");
    }
}

#[test]
fn an_export_cannot_be_written_over_a_script() {
    let (dir, caps) = script_folders(&["."]);
    let export = |name: &str| {
        Request::from_json(
            "export.write",
            serde_json::json!({
                "path": dir.path().join("tools").join(name),
                "passphrase": "sec_00000000000000000000000000000000",
            }),
        )
        .expect("request")
    };

    let err = caps.check_request(&export("job.lua")).expect_err("script");
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    assert!(caps.check_request(&export("backup.txexport")).is_ok());
}

#[test]
fn a_link_with_a_harmless_name_to_a_script_is_refused() {
    let (dir, caps) = script_folders(&["."]);
    let tools = dir.path().join("tools");
    fs::write(tools.join("job.lua"), "").expect("script");
    if link_file(&tools.join("job.lua"), &tools.join("notes.txt")) {
        assert_refused(&caps, "notes.txt");
    }
}

#[cfg(windows)]
#[test]
fn alternate_data_streams_are_refused() {
    let (dir, caps) = script_folders(&[".", "../outside"]);
    fs::write(dir.path().join("tools").join("tool.py"), "").expect("script");
    fs::write(dir.path().join("outside").join("notes.txt"), "").expect("data");
    let absolute = dir.path().join("outside").join("notes.txt:hidden");

    for path in [
        "tool.py::$DATA",
        "tool.py:stream",
        "new.txt:stream",
        absolute.to_str().expect("utf-8"),
    ] {
        assert_refused(&caps, path);
    }
}

#[test]
fn a_consented_folder_outside_the_library_may_hold_scripts() {
    let (dir, caps) = script_folders(&["../outside", "../library"]);
    let path = |relative: &str| dir.path().join(relative).to_string_lossy().into_owned();

    assert!(caps.writable_path(&path("outside/job.lua")).is_ok());
    assert_refused(&caps, &path("library/job.lua"));
    assert!(caps.writable_path(&path("library/report.txt")).is_ok());
}

#[test]
fn a_text_file_in_the_script_folder_is_still_written() {
    let (dir, caps) = script_folders(&["."]);
    let budget = Budget::start(Limits::default(), CancelToken::new());
    System::new(&caps, &budget)
        .call(
            "fs.write",
            serde_json::json!({ "path": "report.txt", "text": "done" }),
        )
        .expect("written");

    let report = fs::read_to_string(dir.path().join("tools").join("report.txt")).expect("report");
    assert_eq!(report, "done");
}

fn drive_share(path: &Path, read_only: bool) -> RdpDriveShare {
    let mut drive = RdpDriveShare::new(path);
    drive.read_only = read_only;
    drive
}

#[test]
fn a_writable_share_of_or_around_the_script_folder_is_refused_and_a_read_only_one_is_not() {
    let (dir, caps) = script_folders(&["."]);
    let tools = dir.path().join("tools");
    fs::create_dir(tools.join("sub")).expect("folder");
    let (_dir_around, around) = script_folders(&[".."]);
    let around_root = _dir_around.path();

    for (caps, folder) in [
        (&caps, tools.clone()),
        (&caps, tools.join("sub")),
        (&around, around_root.to_owned()),
        (&around, around_root.join("library")),
    ] {
        let err = caps
            .check_drive_share(&drive_share(&folder, false))
            .expect_err("writable");
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        assert!(err.message.contains("read-only"), "{err}");
        assert!(caps.check_drive_share(&drive_share(&folder, true)).is_ok());
    }
}

#[test]
fn a_profile_without_a_share_needs_no_filesystem_grant() {
    let manifest = Manifest {
        api: vec![Scope::ProfilesWrite],
        ..Manifest::default()
    };
    let caps = Capabilities::grant(&manifest, Path::new(".")).expect("granted");
    let create = Request::from_json(
        "profiles.create",
        serde_json::json!({
            "kind": "protocol_rdp",
            "profile": { "kind": "protocol_rdp", "name": "plain" },
        }),
    )
    .expect("request");

    assert!(caps.check_request(&create).is_ok());
}

#[test]
fn a_writable_share_outside_the_script_folders_is_accepted() {
    let (dir, caps) = script_folders(&["../outside"]);
    let drive = drive_share(&dir.path().join("outside"), false);

    assert!(caps.check_drive_share(&drive).is_ok());
}

#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("symlink");
}

/// A junction: unlike a symlink it needs no privilege on Windows.
#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) {
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("mklink");
    assert!(status.success(), "mklink /J failed");
}

#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).expect("symlink");
    true
}

/// False when Windows refuses symlinks (no developer mode or privilege).
#[cfg(windows)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}
