use super::*;

/// An app whose drawers and file tabs share the sizes saved in `dir`, as after boot.
fn app_sharing_file_splits(dir: &tempfile::TempDir) -> (App, crate::file_browser::FileSplits) {
    let mut app = app_in(dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let splits = crate::file_browser::FileSplits::new(app.panels.files_split());
    app.files.use_splits(splits.clone());
    app.sftp.use_splits(splits.clone());
    (app, splits)
}

/// A connected file tab on an in-memory server, drawn with `splits`.
fn open_connected_file_tab(
    app: &mut App,
    splits: &crate::file_browser::FileSplits,
    local: &std::path::Path,
) -> (workspace::TabId, u64) {
    use transitus_ssh::sftp::{MemoryFs, RemoteFs};
    use transitus_ssh::transfer::TransferProtocol;

    let fs = MemoryFs::new();
    let queue = crate::file_browser::tests::sftp_queue(&fs);
    let mut files = crate::files::FilesTab::new(
        "alice@files:22",
        "SFTP",
        std::sync::Arc::new(crate::file_browser::OsFs),
        Some(local.to_owned()),
    )
    .with_splits(splits.clone());
    let remote: std::sync::Arc<dyn RemoteFs> = std::sync::Arc::new(fs);
    drop(files.connected(crate::files::Link {
        queue,
        remote: crate::file_browser::RemoteSide::Browse {
            fs: remote,
            protocol: TransferProtocol::Sftp,
        },
        warnings: Vec::new(),
        identity: None,
        ended: Box::pin(std::future::pending()),
        connection: Box::new(()),
    }));
    let id = files.id();
    let (placement, _) = app.windows.open_session(
        "files",
        None,
        crate::workspace::Content::Files(Box::new(files)),
    );
    (placement.tab, id)
}

fn resize_file_tab(
    app: &mut App,
    tab: workspace::TabId,
    id: u64,
    handle: crate::file_browser::SplitHandle,
    fraction: f32,
    finished: bool,
) {
    let window = app.windows.find_tab(tab).expect("the tab's window");
    let change = crate::widgets::split::SplitChange { fraction, finished };
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        window,
        workspace::Message::Files(crate::files::TabMessage::browser(
            id,
            crate::file_browser::Message::Resized(handle, change),
        )),
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_has_session_details() {
    let dir = tempfile::tempdir().expect("tempdir");
    let local = tempfile::tempdir().expect("local folder");
    let (mut app, splits) = app_sharing_file_splits(&dir);
    let (tab, _) = open_connected_file_tab(&mut app, &splits, local.path());

    let details = app.session_details_of(tab).expect("details of a file tab");

    assert!(
        details
            .lines_of(strings::SESSION_DETAILS_CONNECTION)
            .expect("connection rows")
            .contains(&strings::session_detail_row(
                strings::SESSION_DETAIL_PROTOCOL,
                "SFTP"
            ))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finished_file_tab_resize_is_saved_shared_and_kept_apart_from_the_drawer() {
    use crate::file_browser::{Arrangement, SplitHandle};
    use crate::panels::state::FileSplitPrefs;

    let dir = tempfile::tempdir().expect("tempdir");
    let local = tempfile::tempdir().expect("local folder");
    let (mut app, splits) = app_sharing_file_splits(&dir);
    let (first, first_id) = open_connected_file_tab(&mut app, &splits, local.path());
    let (second, _) = open_connected_file_tab(&mut app, &splits, local.path());
    let tab_sizes = |app: &App, tab| app.windows.files_tab(tab).expect("tab").splits().get();

    let tabs = Arrangement::Stacked.resized(FileSplitPrefs::default(), SplitHandle::Transfers, 0.6);
    resize_file_tab(
        &mut app,
        first,
        first_id,
        SplitHandle::Transfers,
        0.6,
        false,
    );
    assert_eq!(
        tab_sizes(&app, second),
        tabs,
        "the other tab follows at once"
    );
    assert_eq!(
        app.panels.files_split(),
        FileSplitPrefs::default(),
        "nothing is saved mid-drag"
    );

    resize_file_tab(&mut app, first, first_id, SplitHandle::Transfers, 0.6, true);
    assert_eq!(app.panels.files_split(), tabs, "the saved layout keeps it");
    let mut restarted = Panels::<Message>::default();
    restarted.load_persisted(dir.path());
    assert_eq!(restarted.files_split(), tabs, "the next run starts there");

    let fs = transitus_ssh::sftp::MemoryFs::new();
    let queue = crate::file_browser::tests::sftp_queue(&fs);
    let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> = std::sync::Arc::new(fs);
    let key = crate::panels::sftp_panel::SftpKey::new("drawer");
    let _ = app
        .sftp
        .open_for_session(
            &mut app.panels,
            crate::panels::sftp_panel::OpenSpec {
                key: key.clone(),
                tab: workspace::TabId::test(1),
                session_name: "test server".to_owned(),
                remote,
                queue,
                protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
                local_start: Some(local.path().to_owned()),
            },
        )
        .expect("the drawer opens");
    let finished = crate::widgets::split::SplitChange {
        fraction: 0.25,
        finished: true,
    };
    let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(
        key.panel_id(),
        crate::file_browser::Message::Resized(SplitHandle::Panes, finished),
    )));

    let both = Arrangement::Columns.resized(tabs, SplitHandle::Panes, 0.25);
    assert_eq!(app.panels.files_split(), both);
    assert_eq!(both.tab, tabs.tab, "the drawer leaves the tabs' sizes");
    assert_ne!(both.drawer, tabs.drawer);
    assert_eq!(
        tab_sizes(&app, first),
        both,
        "a tab draws the drawer's new sizes too"
    );
}
