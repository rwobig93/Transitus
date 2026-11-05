//! SCP file tabs on servers without SFTP: browsed over the server's POSIX shell when it has one
//! (the fixture's fake shell runs the commands on its SCP root), typed paths when it has not.

use super::*;
use crate::session::test_support::{FakeShell, FakeTools};

/// The shell file system's commands the server ran, without the shell check.
fn shell_commands(server: &SshServer) -> Vec<String> {
    server
        .log()
        .into_iter()
        .filter_map(|entry| {
            entry
                .strip_prefix("exec:export LC_ALL=C; ")
                .map(str::to_owned)
        })
        .collect()
}

impl Rig {
    /// Types `name` into the name row opened by `start` and applies it.
    async fn name_it(&mut self, tab: TabId, start: Browser, name: &str) {
        self.send(tab, start).await;
        self.send(tab, Browser::EditEdited(name.to_owned())).await;
        self.send(tab, Browser::EditApply).await;
    }

    fn remote_entry(&mut self, tab: TabId, name: &str) -> Option<transitus_ssh::sftp::FileEntry> {
        self.browser(tab).pane(Side::Remote).entry(name).cloned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_scp_tab_on_a_posix_server_browses_and_changes_files_over_its_shell() {
    let server = SshServer::start_with_scp(|scp| scp.with_tools(FakeTools::GNU)).await;
    let root = server.scp_root().to_owned();
    std::fs::create_dir_all(root.join("tree/inner")).unwrap();
    std::fs::write(root.join("tree/a.txt"), b"alpha").unwrap();
    std::fs::write(root.join("tree/inner/b.txt"), b"beta").unwrap();
    std::fs::write(root.join("down.txt"), b"over scp").unwrap();
    let mut rig = Rig::new(&server);

    let tab = rig.open(scp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert!(!rig.browser(tab).is_typed(), "browsed over the shell");
    rig.load(tab).await;
    let mut names = rig.names(tab, Side::Remote);
    names.sort();
    assert_eq!(names, ["down.txt", "tree"]);

    rig.name_it(tab, Browser::NewFolderStart(Side::Remote), "new 'dir'")
        .await;
    assert!(
        root.join("new 'dir'").is_dir(),
        "{:?}",
        rig.browser(tab).notice()
    );

    rig.send(tab, Browser::Pressed(Side::Remote, "new 'dir'".to_owned()))
        .await;
    rig.name_it(tab, Browser::RenameStart(Side::Remote), "renamed $(x)")
        .await;
    assert!(root.join("renamed $(x)").is_dir() && !root.join("new 'dir'").exists());

    rig.send(
        tab,
        Browser::Pressed(Side::Remote, "renamed $(x)".to_owned()),
    )
    .await;
    rig.send(tab, Browser::ChmodEdited("750".to_owned())).await;
    rig.send(tab, Browser::ChmodApply).await;
    assert_eq!(
        rig.remote_entry(tab, "renamed $(x)")
            .and_then(|entry| entry.mode),
        Some(0o750),
        "{:?}",
        rig.browser(tab).notice()
    );

    rig.send(tab, Browser::Pressed(Side::Remote, "tree".to_owned()))
        .await;
    rig.send(tab, Browser::DeleteStart(Side::Remote)).await;
    rig.send(tab, Browser::DeleteConfirm).await;
    assert!(
        !root.join("tree").exists(),
        "{:?}",
        rig.browser(tab).notice()
    );
    let removals: Vec<String> = shell_commands(&server)
        .into_iter()
        .filter(|command| command.starts_with("rm") || command.contains(" rm"))
        .collect();
    assert_eq!(removals.len(), 4, "one command per entry: {removals:?}");
    for command in &removals {
        assert!(
            command.starts_with("rm -- ") || command.starts_with("rmdir -- "),
            "never recursive or forced: {command}"
        );
    }

    rig.download(tab, "down.txt").await;
    let job = rig
        .jobs(tab)
        .first()
        .cloned()
        .expect("a download is queued");
    assert_eq!(job.protocol, TransferProtocol::Scp, "the bytes go over SCP");
    let queue = rig
        .tab(tab)
        .and_then(FilesTab::queue)
        .expect("queue")
        .clone();
    assert_eq!(
        bounded(queue.wait(job.id)).await.map(|job| job.state),
        Some(TransferState::Completed)
    );
    assert_eq!(
        std::fs::read(rig.local.path().join("down.txt")).unwrap(),
        b"over scp"
    );
    assert!(
        !server.log().iter().any(|entry| entry == "subsystem:sftp"),
        "the sftp subsystem is never asked for"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_scp_tab_whose_shell_is_not_posix_takes_typed_paths_and_says_why() {
    let server =
        SshServer::start_with_scp(|scp| scp.with_tools(FakeTools::GNU).with_shell(FakeShell::Cmd))
            .await;
    let mut rig = Rig::new(&server);
    let tab = rig.open(scp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert!(rig.browser(tab).is_typed());
    assert_eq!(
        rig.browser(tab).notice(),
        Some(strings::sftp_typed_notice_because(strings::SCP_BROWSE_NOT_POSIX).as_str())
    );
    for start in [
        Browser::NewFolderStart(Side::Remote),
        Browser::RenameStart(Side::Remote),
        Browser::DeleteStart(Side::Remote),
        Browser::ChmodFocus,
    ] {
        assert!(rig.browser(tab).step(start).is_empty());
    }
    assert!(
        shell_commands(&server).is_empty(),
        "nothing but the shell check was sent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_chmod_is_browsed_with_permissions_off() {
    let server = SshServer::start_with_scp(|scp| {
        scp.with_tools(FakeTools {
            chmod: false,
            ..FakeTools::BUSYBOX
        })
    })
    .await;
    std::fs::write(server.scp_root().join("f.txt"), b"x").unwrap();
    let mut rig = Rig::new(&server);
    let tab = rig.open(scp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    rig.load(tab).await;
    assert_eq!(rig.names(tab, Side::Remote), ["f.txt"]);

    rig.send(tab, Browser::Pressed(Side::Remote, "f.txt".to_owned()))
        .await;
    assert!(rig.browser(tab).step(Browser::ChmodApply).is_empty());
    assert_eq!(
        rig.browser(tab).notice(),
        Some(strings::SFTP_MENU_NOT_ON_SERVER)
    );
    assert!(
        !shell_commands(&server)
            .iter()
            .any(|command| command.starts_with("chmod")),
        "chmod is never sent"
    );
}
