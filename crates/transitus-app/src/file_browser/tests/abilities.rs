//! A server file system that cannot make every change (an SCP server browsed over a shell that
//! lacks a command): the server pane offers only what it can, and refuses the rest unsent.

use transitus_ssh::sftp::{FsAbilities, RemoteRead, RemoteWrite, SftpError, WriteMode};

use super::*;

/// [`MemoryFs`] that reports `abilities` and counts the changes that reach it.
struct Limited {
    inner: MemoryFs,
    abilities: FsAbilities,
    changes: Arc<std::sync::atomic::AtomicUsize>,
}

impl Limited {
    fn changed(&self) {
        self.changes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl RemoteFs for Limited {
    fn abilities(&self) -> FsAbilities {
        self.abilities
    }

    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>> {
        self.inner.canonicalize(path)
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        self.inner.list(path)
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        self.inner.stat(path)
    }

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        self.inner.open_read(path, offset)
    }

    fn open_write<'a>(
        &'a self,
        path: &'a str,
        mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>> {
        self.inner.open_write(path, mode)
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        self.changed();
        self.inner.create_dir(path)
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        self.changed();
        self.inner.remove_file(path)
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        self.changed();
        self.inner.remove_dir(path)
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        self.changed();
        self.inner.rename(from, to)
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        bits: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        self.changed();
        self.inner.set_permissions(path, bits)
    }
}

/// A browser over `/srv` (a file and a folder) of a file system with `abilities`, and the count
/// of changes that reached it.
async fn limited_rig(abilities: FsAbilities) -> (Rig, Arc<std::sync::atomic::AtomicUsize>) {
    let fs = MemoryFs::new();
    fs.add_file("/srv/docs/inner.txt", b"i");
    fs.add_file("/srv/zed.txt", b"z");
    let changes = Arc::default();
    let remote: Arc<dyn RemoteFs> = Arc::new(Limited {
        inner: fs.clone(),
        abilities,
        changes: Arc::clone(&changes),
    });
    let dir = tempfile::tempdir().unwrap();
    let (browser, effects) = FileBrowser::start(BrowserSpec {
        scope: "limited".to_owned(),
        remote: RemoteSide::Browse {
            fs: remote,
            protocol: TransferProtocol::Scp,
        },
        queue: TransferQueue::current(),
        local: Arc::new(OsFs),
        local_start: Some(dir.path().to_owned()),
    });
    let mut rig = Rig { browser, fs, dir };
    rig.run(effects).await;
    rig.open_remote("/srv").await;
    (rig, changes)
}

#[tokio::test]
async fn changes_the_server_cannot_make_are_greyed_out_with_the_reason() {
    let (mut rig, _) = limited_rig(FsAbilities::NONE).await;
    let press = right_click_row(&rig.browser, Side::Remote, "zed.txt");
    rig.send(press).await;
    let reason = strings::SFTP_MENU_NOT_ON_SERVER;
    assert_eq!(
        menu_items(&rig.browser),
        [
            on("Open"),
            on("Open with..."),
            on("View"),
            on("Download"),
            off("Rename", reason),
            off("Delete", reason),
            off("New folder", reason),
            off("Permissions", reason),
        ]
    );

    let (mut rig, _) = limited_rig(FsAbilities {
        rename: false,
        ..FsAbilities::ALL
    })
    .await;
    let press = right_click_row(&rig.browser, Side::Remote, "zed.txt");
    rig.send(press).await;
    let items = menu_items(&rig.browser);
    assert!(items.contains(&off("Rename", reason)), "{items:?}");
    assert!(items.contains(&on("Delete")) && items.contains(&on("Permissions")));
}

#[tokio::test]
async fn a_change_the_server_cannot_make_is_refused_without_reaching_it() {
    let (mut rig, changes) = limited_rig(FsAbilities::NONE).await;
    rig.send(Message::Pressed(Side::Remote, "zed.txt".to_owned()))
        .await;
    for start in [
        Message::NewFolderStart(Side::Remote),
        Message::RenameStart(Side::Remote),
        Message::DeleteStart(Side::Remote),
        Message::ChmodFocus,
        Message::ChmodEdited("600".to_owned()),
        Message::ChmodApply,
    ] {
        let shown = format!("{start:?}");
        assert!(rig.browser.step(start).is_empty(), "{shown}");
        assert_eq!(
            rig.browser.notice(),
            Some(strings::SFTP_MENU_NOT_ON_SERVER),
            "{shown}"
        );
        assert!(rig.browser.edit.is_none() && rig.browser.delete.is_none());
    }
    assert_eq!(changes.load(std::sync::atomic::Ordering::SeqCst), 0);

    // This computer's pane is not limited by the server.
    rig.send(Message::NewFolderStart(Side::Local)).await;
    assert!(rig.browser.edit.is_some());
}

#[tokio::test]
async fn a_server_that_can_make_every_change_is_not_limited() {
    let (mut rig, changes) = limited_rig(FsAbilities::ALL).await;
    rig.name_it(Message::NewFolderStart(Side::Remote), "made")
        .await;
    assert_eq!(changes.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(rig.names(Side::Remote).contains(&"made".to_owned()));
}
