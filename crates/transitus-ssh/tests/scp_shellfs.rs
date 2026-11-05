//! The shell file system of an SCP session ([`ScpShellFs`]) against the in-process server
//! fixture, whose fake POSIX shell (`common::scp_server`, [`FakeTools`]) runs the commands on a
//! temporary folder: real exec channels, real quoting, the client's own parser. Interop with a
//! real shell and coreutils is `scripts/scp-e2e.sh`.

mod common;

use std::path::Path;
use std::sync::Arc;

use common::scp_server::{FakeShell, FakeTools, ScpServer, gnu_escape};
use common::{Behavior, TestServer, connect_with_password, password_behavior};
use transitus_core::model::TransferMode;
use transitus_ssh::client::SshClient;
use transitus_ssh::scp::wire::RemoteShell;
use transitus_ssh::scp::{ScpOptions, ScpShellFs, ShellFsUnavailable, prepare_transfers};
use transitus_ssh::sftp::{EntryKind, FsAbilities, RemoteFs, SftpError};
use transitus_ssh::transfer::TransferQueue;

struct Rig {
    server: TestServer,
    remote: tempfile::TempDir,
    fs: Arc<ScpShellFs>,
    _client: SshClient,
}

impl Rig {
    async fn start(configure: impl FnOnce(ScpServer) -> ScpServer) -> Self {
        let remote = tempfile::tempdir().unwrap();
        let server = TestServer::start(Behavior {
            scp: Some(configure(ScpServer::new(remote.path()))),
            ..password_behavior()
        })
        .await;
        let client = connect_with_password(&server, server.config("alice")).await;
        let queue = TransferQueue::current();
        let setup = prepare_transfers(&client, TransferMode::Scp, &queue, ScpOptions::default())
            .await
            .unwrap();
        Self {
            server,
            remote,
            fs: setup.shell_fs.expect("a shell file system with SCP"),
            _client: client,
        }
    }

    fn local(&self, remote: &str) -> std::path::PathBuf {
        self.remote.path().join(remote.trim_start_matches('/'))
    }

    /// The commands the server was asked to run.
    fn commands(&self) -> Vec<String> {
        self.server
            .log_with("exec:")
            .into_iter()
            .map(|entry| entry["exec:".len()..].to_owned())
            .collect()
    }

    async fn names(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .fs
            .list(dir)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        names.sort();
        names
    }
}

/// Names a third party could choose that Windows (where these tests also run) allows.
const HOSTILE: [&str; 5] = [
    "it's $(touch pwned) a",
    "-rf",
    "semi; touch pwned",
    "`touch pwned`",
    "[g] ~ & x",
];

#[tokio::test]
async fn a_server_without_sftp_is_listed_and_changed_over_its_posix_shell() {
    let rig = Rig::start(|server| server.with_tools(FakeTools::GNU)).await;
    std::fs::create_dir(rig.local("/srv")).unwrap();
    std::fs::write(rig.local("/srv/a b.txt"), b"hello").unwrap();

    assert_eq!(rig.fs.check().await, Ok(FsAbilities::ALL));
    assert_eq!(rig.fs.abilities(), FsAbilities::ALL);
    assert_eq!(rig.fs.canonicalize(".").await.unwrap(), "/");
    assert_eq!(rig.fs.canonicalize("/srv/").await.unwrap(), "/srv");

    let entries = rig.fs.list("/srv").await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "a b.txt");
    assert_eq!(
        (entries[0].kind, entries[0].size, entries[0].mode),
        (EntryKind::File, Some(5), Some(0o644))
    );

    for name in HOSTILE {
        let path = format!("/srv/{name}");
        rig.fs.create_dir(&path).await.unwrap();
        assert!(rig.local(&path).is_dir(), "{name}");
        let moved = format!("/srv/{name} moved");
        rig.fs.rename(&path, &moved).await.unwrap();
        assert!(rig.local(&moved).is_dir() && !rig.local(&path).exists());
        rig.fs.set_permissions(&moved, 0o2750).await.unwrap();
        let stat = rig.fs.stat(&moved).await.unwrap().unwrap();
        assert_eq!(stat.name, format!("{name} moved"));
        assert_eq!((stat.kind, stat.mode), (EntryKind::Dir, Some(0o2750)));
        assert!(rig.names("/srv").await.contains(&format!("{name} moved")));
        rig.fs.remove_dir(&moved).await.unwrap();
        assert!(!rig.local(&moved).exists());
    }
    std::fs::write(rig.local("/-rf"), b"x").unwrap();
    rig.fs.remove_file("-rf").await.unwrap();
    assert!(!rig.local("/-rf").exists());
    rig.fs.remove_file("/srv/a b.txt").await.unwrap();
    assert!(rig.names("/srv").await.is_empty());
    assert!(!rig.local("/pwned").exists() && !rig.local("/srv/pwned").exists());

    // One shell check for the connection, shared with the SCP backend.
    let probes = rig
        .commands()
        .iter()
        .filter(|command| *command == RemoteShell::PROBE)
        .count();
    assert_eq!(probes, 1);
}

#[tokio::test]
async fn a_path_that_cannot_be_one_word_is_never_sent() {
    let rig = Rig::start(|server| server.with_tools(FakeTools::GNU)).await;
    rig.fs.check().await.unwrap();
    let before = rig.commands().len();
    for path in ["/new\nline", "/nul\0", "/esc\u{1b}[2J"] {
        assert!(rig.fs.create_dir(path).await.is_err(), "{path:?}");
        assert!(rig.fs.rename("/x", path).await.is_err(), "{path:?}");
    }
    assert_eq!(rig.commands().len(), before);
}

#[tokio::test]
async fn a_rename_onto_an_existing_name_fails_and_leaves_both() {
    let rig = Rig::start(|server| server.with_tools(FakeTools::GNU)).await;
    std::fs::write(rig.local("/a"), b"first").unwrap();
    std::fs::write(rig.local("/b"), b"second").unwrap();
    std::fs::create_dir(rig.local("/dir")).unwrap();

    let err = rig.fs.rename("/a", "/b").await.unwrap_err();
    assert!(
        matches!(&err, SftpError::Exists(name) if name == "/b"),
        "{err}"
    );
    let err = rig.fs.rename("/a", "/dir").await.unwrap_err();
    assert!(matches!(err, SftpError::Exists(_)), "{err}");

    assert_eq!(std::fs::read(rig.local("/a")).unwrap(), b"first");
    assert_eq!(std::fs::read(rig.local("/b")).unwrap(), b"second");
    assert!(!rig.local("/dir/a").exists(), "not moved into the folder");
}

#[tokio::test]
async fn removing_never_recurses_and_errors_name_the_problem() {
    let rig = Rig::start(|server| server.with_tools(FakeTools::GNU)).await;
    std::fs::create_dir_all(rig.local("/full/inner")).unwrap();

    let err = rig.fs.remove_dir("/full").await.unwrap_err();
    assert!(err.to_string().contains("Directory not empty"), "{err}");
    let err = rig.fs.remove_file("/full").await.unwrap_err();
    assert!(err.to_string().contains("Is a directory"), "{err}");
    assert!(rig.local("/full/inner").is_dir());

    assert!(matches!(
        rig.fs.create_dir("/full").await,
        Err(SftpError::Exists(_))
    ));
    assert!(matches!(
        rig.fs.remove_file("/gone").await,
        Err(SftpError::NotFound(_))
    ));
    assert!(matches!(
        rig.fs.list("/gone").await,
        Err(SftpError::NotFound(_))
    ));
    assert_eq!(rig.fs.stat("/gone").await.unwrap(), None);
    std::fs::write(rig.local("/file"), b"x").unwrap();
    assert!(
        rig.fs.list("/file").await.is_err(),
        "a file is not listed as a folder"
    );
}

#[tokio::test]
async fn a_busybox_ls_is_read_in_its_plain_form_after_one_search() {
    let rig = Rig::start(|server| server.with_tools(FakeTools::BUSYBOX)).await;
    std::fs::create_dir(rig.local("/d")).unwrap();
    std::fs::write(rig.local("/d/two  spaces"), b"12").unwrap();
    std::fs::create_dir(rig.local("/d/sub")).unwrap();

    assert_eq!(rig.fs.check().await, Ok(FsAbilities::ALL));
    let entries = rig.fs.list("/d").await.unwrap();
    let mut names: Vec<(&str, EntryKind)> = entries
        .iter()
        .map(|entry| (entry.name.as_str(), entry.kind))
        .collect();
    names.sort_by_key(|(name, _)| *name);
    assert_eq!(
        names,
        [("sub", EntryKind::Dir), ("two  spaces", EntryKind::File)]
    );
    let file = entries.iter().find(|e| e.kind == EntryKind::File).unwrap();
    assert_eq!(file.size, Some(2));
    assert!(file.modified.is_some());

    let ls: Vec<String> = rig
        .commands()
        .into_iter()
        .filter(|command| command.contains("TZ=UTC0 ls "))
        .collect();
    // The check's listing tried GNU, BSD and then the plain form; later ones use only that.
    assert_eq!(ls.len(), 4, "{ls:?}");
    assert!(ls[3].contains(" ls -lAn -- "), "{ls:?}");
}

#[tokio::test]
async fn hostile_listing_lines_are_left_out() {
    let mut listing = b"total 0\n".to_vec();
    for name in [
        "ok",
        "new\nline",
        "\u{1b}[2Jclear",
        "..",
        "a/b",
        "-dash",
        "\u{e9}",
    ] {
        listing
            .extend_from_slice(format!("-rw-r--r-- 1 0 0 1 1 {}\n", gnu_escape(name)).as_bytes());
    }
    listing.extend_from_slice(b"-rw-r--r-- 1 0 0 1 1 raw\nnewline\n");
    listing.extend(std::iter::repeat_n(b'x', 64 * 1024));
    listing.extend_from_slice(b"\n");
    let rig = Rig::start(|server| {
        server
            .with_tools(FakeTools::GNU)
            .hostile_listing(listing.clone())
    })
    .await;
    let mut names = rig.names("/").await;
    names.sort();
    assert_eq!(names, ["-dash", "ok", "raw", "\u{e9}"]);
}

#[tokio::test]
async fn a_shell_that_is_not_posix_gets_only_the_probe() {
    for shell in [FakeShell::Cmd, FakeShell::PowerShell, FakeShell::NoShell] {
        let rig = Rig::start(|server| server.with_tools(FakeTools::GNU).with_shell(shell)).await;
        assert_eq!(rig.fs.check().await, Err(ShellFsUnavailable::NotPosix));
        assert!(rig.fs.list("/").await.is_err());
        assert!(rig.fs.create_dir("/plain").await.is_err());
        assert!(rig.fs.rename("/a", "/b").await.is_err());
        assert_eq!(rig.commands(), [RemoteShell::PROBE], "{shell:?}");
        assert!(!Path::new(&rig.local("/plain")).exists());
    }
}

#[tokio::test]
async fn missing_commands_are_reported_by_the_check() {
    let rig = Rig::start(|server| {
        server.with_tools(FakeTools {
            chmod: false,
            ..FakeTools::GNU
        })
    })
    .await;
    let abilities = rig.fs.check().await.unwrap();
    assert!(!abilities.set_permissions && abilities.create_dir && abilities.remove);

    let no_ls = Rig::start(|server| {
        server.with_tools(FakeTools {
            ls: None,
            chmod: true,
        })
    })
    .await;
    assert_eq!(no_ls.fs.check().await, Err(ShellFsUnavailable::NoLs));

    let no_shell_commands = Rig::start(|server| server).await;
    assert!(matches!(
        no_shell_commands.fs.check().await,
        Err(ShellFsUnavailable::CheckFailed(_))
    ));
}
