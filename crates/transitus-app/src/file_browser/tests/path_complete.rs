//! The folder completion of the two path boxes: when a listing is asked for, what the drop-down
//! offers, and that Enter still opens exactly what was typed.

use std::path::MAIN_SEPARATOR;

use iced::keyboard::key::{Named, NativeCode, Physical};
use iced::{Event, keyboard};

use super::*;
use crate::file_browser::complete::PathStyle;
use crate::file_browser::local_fs::MemoryLocalFs;
use crate::panels::focus_probe::Probe;

fn offered(browser: &FileBrowser, side: Side) -> Vec<String> {
    browser
        .pane(side)
        .offers(PathStyle::of(side))
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The completion listings among `effects`, as the pane and the folder; anything else fails.
fn listings(effects: &[Effect]) -> Vec<(Side, String)> {
    effects
        .iter()
        .map(|effect| match effect {
            Effect::ListForCompletion { side, dir, .. } => (*side, dir.clone()),
            other => panic!("not a completion listing: {other:?}"),
        })
        .collect()
}

fn ticket_of(effect: &Effect) -> u64 {
    match effect {
        Effect::ListForCompletion { ticket, .. } => *ticket,
        other => panic!("not a completion listing: {other:?}"),
    }
}

/// Runs one effect and feeds its answer back; returns the effects that causes.
async fn deliver(browser: &mut FileBrowser, effect: Effect) -> Vec<Effect> {
    let answer = browser.filesystems().run(effect).await;
    browser.step(answer)
}

fn typed(side: Side, text: &str) -> Message {
    Message::PathEdited(side, text.to_owned())
}

fn key(key: keyboard::Key, text: Option<&str>) -> Event {
    Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: Physical::Unidentified(NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::empty(),
        text: text.map(Into::into),
        repeat: false,
    })
}

/// The server has `/home/{alice,bob,carol/x}` and a file `/home/note`.
async fn server_rig() -> Rig {
    let rig = Rig::new().await;
    for dir in ["/home/alice", "/home/bob", "/home/carol/x"] {
        rig.fs.add_dir(dir);
    }
    rig.fs.add_file("/home/note", b"n");
    rig
}

#[tokio::test]
async fn typing_in_the_server_box_lists_the_parent_once_and_offers_only_folders() {
    let mut rig = server_rig().await;

    let effects = rig.browser.step(typed(Side::Remote, "/home/a"));
    assert_eq!(listings(&effects), [(Side::Remote, "/home".to_owned())]);
    assert!(
        offered(&rig.browser, Side::Remote).is_empty(),
        "not listed yet"
    );
    let [effect] = effects.try_into().unwrap();
    assert!(deliver(&mut rig.browser, effect).await.is_empty());

    assert_eq!(offered(&rig.browser, Side::Remote), ["alice/"]);
    assert!(
        rig.browser.step(typed(Side::Remote, "/home/al")).is_empty(),
        "the same folder is not listed again"
    );
    assert!(rig.browser.step(typed(Side::Remote, "/home/n")).is_empty());
    assert!(
        offered(&rig.browser, Side::Remote).is_empty(),
        "a file is not offered"
    );
    rig.browser.step(typed(Side::Remote, "/home/"));
    assert_eq!(
        offered(&rig.browser, Side::Remote),
        ["alice/", "bob/", "carol/"]
    );
}

#[tokio::test]
async fn the_folder_the_pane_shows_needs_no_listing() {
    let mut rig = server_rig().await;
    rig.send(Message::Refresh(Side::Remote)).await;
    assert_eq!(rig.browser.remote_path(), "/");

    let effects = rig.browser.step(typed(Side::Remote, "/h"));

    assert!(effects.is_empty());
    assert_eq!(offered(&rig.browser, Side::Remote), ["home/"]);
}

#[tokio::test]
async fn an_answer_for_another_ticket_is_ignored() {
    let mut rig = server_rig().await;
    let effects = rig.browser.step(typed(Side::Remote, "/home/a"));
    let ticket = ticket_of(&effects[0]);

    let stale = Message::Completions {
        side: Side::Remote,
        ticket: ticket + 1,
        dir: "/home".to_owned(),
        result: Ok(vec!["bogus".to_owned()]),
    };
    assert!(rig.browser.step(stale).is_empty());
    assert!(offered(&rig.browser, Side::Remote).is_empty());

    let [effect] = effects.try_into().unwrap();
    deliver(&mut rig.browser, effect).await;
    assert_eq!(offered(&rig.browser, Side::Remote), ["alice/"]);
}

#[tokio::test]
async fn a_second_edit_waits_for_the_listing_under_way_and_then_asks_for_the_latest_folder() {
    let mut rig = server_rig().await;
    rig.fs.add_dir("/var/log");
    let first = rig.browser.step(typed(Side::Remote, "/home/a"));
    assert_eq!(first.len(), 1);

    assert!(rig.browser.step(typed(Side::Remote, "/etc/x")).is_empty());
    assert!(rig.browser.step(typed(Side::Remote, "/var/l")).is_empty());
    let [effect] = first.try_into().unwrap();
    let next = deliver(&mut rig.browser, effect).await;

    assert_eq!(listings(&next), [(Side::Remote, "/var".to_owned())]);
    let [effect] = next.try_into().unwrap();
    assert!(deliver(&mut rig.browser, effect).await.is_empty());
    assert_eq!(offered(&rig.browser, Side::Remote), ["log/"]);
}

#[tokio::test]
async fn a_failed_listing_offers_nothing_and_is_not_asked_for_again() {
    let mut rig = server_rig().await;
    let effects = rig.browser.step(typed(Side::Remote, "/nowhere/a"));
    let [effect] = effects.try_into().unwrap();

    assert!(deliver(&mut rig.browser, effect).await.is_empty());

    assert!(offered(&rig.browser, Side::Remote).is_empty());
    assert!(
        rig.browser
            .step(typed(Side::Remote, "/nowhere/ab"))
            .is_empty()
    );
    assert!(rig.browser.notice().is_none(), "the failure is not shown");
}

#[tokio::test]
async fn picking_fills_the_next_level_and_offers_it_without_opening_the_folder() {
    let mut rig = server_rig().await;

    let effects = rig.browser.step(Message::CompletionChosen(
        Side::Remote,
        "/home/carol/".to_owned(),
    ));

    assert_eq!(rig.browser.pane(Side::Remote).input(), "/home/carol/");
    assert_eq!(
        listings(&effects),
        [(Side::Remote, "/home/carol".to_owned())]
    );
    assert_eq!(rig.browser.remote_path(), "/", "nothing was opened");
    let [effect] = effects.try_into().unwrap();
    deliver(&mut rig.browser, effect).await;
    assert_eq!(offered(&rig.browser, Side::Remote), ["x/"]);
}

#[tokio::test]
async fn opening_a_folder_forgets_what_was_listed() {
    let mut rig = server_rig().await;
    let effects = rig.browser.step(typed(Side::Remote, "/home/a"));
    let [effect] = effects.try_into().unwrap();
    deliver(&mut rig.browser, effect).await;
    rig.fs.add_dir("/home/anna");

    rig.send(Message::Refresh(Side::Remote)).await;
    rig.send(typed(Side::Remote, "/home/a")).await;

    assert_eq!(offered(&rig.browser, Side::Remote), ["alice/", "anna/"]);
}

#[tokio::test]
async fn enter_opens_exactly_what_was_typed_even_with_options_on_both_sides() {
    for side in [Side::Local, Side::Remote] {
        let mut rig = server_rig().await;
        std::fs::create_dir(rig.local_file("srv")).unwrap();
        rig.send(Message::Refresh(Side::Local)).await;
        let text = match side {
            Side::Local => "s",
            Side::Remote => "/s",
        };
        rig.send(typed(side, text)).await;
        assert!(
            !offered(&rig.browser, side).is_empty(),
            "{side:?} has options"
        );

        let id = rig.browser.path_input_id(side);
        let mut probe = Probe::new(rig.browser.path_field(side));
        assert_eq!(probe.apply(iced::widget::operation::focus::<()>(id)), 1);
        let typing = probe.send(&[key(keyboard::Key::Character("x".into()), Some("x"))]);
        assert!(
            matches!(typing.as_slice(), [Message::PathEdited(s, _)] if *s == side),
            "{typing:?}"
        );
        let enter = probe.send(&[key(keyboard::Key::Named(Named::Enter), None)]);

        assert!(
            matches!(enter.as_slice(), [Message::PathSubmitted(s)] if *s == side),
            "{side:?}: {enter:?}"
        );
    }
}

/// A browser whose local pane shows `/work` of an in-memory file system.
struct LocalBars {
    browser: FileBrowser,
    local: MemoryLocalFs,
}

impl LocalBars {
    /// `typed` opens it without SFTP.
    async fn new(typed: bool) -> Self {
        let local = MemoryLocalFs::new();
        local.add_dir("/work");
        local.add_file("/work/f.txt");
        let fs = MemoryFs::new();
        fs.add_dir("/srv");
        let queue = sftp_queue(&fs);
        let remote = if typed {
            RemoteSide::Typed {
                probe: None,
                reason: None,
            }
        } else {
            RemoteSide::Browse {
                fs: Arc::new(fs.clone()),
                protocol: TransferProtocol::Sftp,
            }
        };
        let (browser, effects) = FileBrowser::start(BrowserSpec {
            scope: "bars".to_owned(),
            remote,
            queue,
            local: Arc::new(local.clone()),
            local_start: Some(PathBuf::from("/work")),
        });
        let mut rig = Self { browser, local };
        let mut pending = effects;
        while let Some(effect) = pending.pop() {
            pending.extend(deliver(&mut rig.browser, effect).await);
        }
        rig
    }
}

fn sep(names: &[&str]) -> Vec<String> {
    names
        .iter()
        .map(|name| format!("{name}{MAIN_SEPARATOR}"))
        .collect()
}

#[tokio::test]
async fn the_local_box_lists_the_folders_of_the_typed_folder_and_no_files() {
    let mut rig = LocalBars::new(false).await;
    for dir in ["/work/sub/docs", "/work/sub/data"] {
        rig.local.add_dir(dir);
    }
    rig.local.add_file("/work/sub/dull.txt");

    let effects = rig.browser.step(typed(Side::Local, "sub/d"));

    let listed = listings(&effects);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, Side::Local);
    assert_eq!(Path::new(&listed[0].1), Path::new("/work/sub"));
    assert!(
        rig.browser.step(typed(Side::Local, "sub/da")).is_empty(),
        "the same folder is not listed again"
    );
    let [effect] = effects.try_into().unwrap();
    deliver(&mut rig.browser, effect).await;
    assert_eq!(offered(&rig.browser, Side::Local), sep(&["data"]));
    rig.browser.step(typed(Side::Local, "sub/d"));
    assert_eq!(offered(&rig.browser, Side::Local), sep(&["data", "docs"]));
}

#[tokio::test]
async fn the_local_box_uses_the_shown_folder_without_a_listing_and_lists_one_folder_at_a_time() {
    let mut rig = LocalBars::new(false).await;
    rig.local.add_dir("/work/docs");
    rig.local.add_dir("/work/a/zed");
    rig.local.add_dir("/work/b/quiet");
    let reload = rig.browser.reload(Side::Local);
    deliver(&mut rig.browser, reload).await;

    assert!(rig.browser.step(typed(Side::Local, "do")).is_empty());
    assert_eq!(offered(&rig.browser, Side::Local), sep(&["docs"]));

    let first = rig.browser.step(typed(Side::Local, "a/z"));
    assert_eq!(first.len(), 1);
    assert!(rig.browser.step(typed(Side::Local, "b/q")).is_empty());
    let [effect] = first.try_into().unwrap();
    let next = deliver(&mut rig.browser, effect).await;
    assert_eq!(listings(&next).len(), 1, "then the latest folder");
    let [effect] = next.try_into().unwrap();
    assert!(deliver(&mut rig.browser, effect).await.is_empty());
    assert_eq!(offered(&rig.browser, Side::Local), sep(&["quiet"]));
}

#[tokio::test]
async fn a_browser_without_sftp_offers_nothing_for_the_server_box_but_completes_the_local_one() {
    let mut rig = LocalBars::new(true).await;
    rig.local.add_dir("/work/sub/inner");

    assert!(rig.browser.step(typed(Side::Remote, "/flash/c")).is_empty());
    assert!(rig.browser.step(typed(Side::Remote, "c")).is_empty());
    let effects = rig.browser.step(typed(Side::Local, "sub/i"));

    assert_eq!(effects.len(), 1);
    assert_eq!(listings(&effects)[0].0, Side::Local);
    let [effect] = effects.try_into().unwrap();
    deliver(&mut rig.browser, effect).await;
    assert_eq!(offered(&rig.browser, Side::Local), sep(&["inner"]));
}

#[tokio::test]
async fn nothing_is_listed_for_an_empty_or_over_long_box_or_while_the_pane_loads() {
    let mut rig = server_rig().await;
    assert!(rig.browser.step(typed(Side::Remote, "")).is_empty());
    assert!(rig.browser.step(typed(Side::Remote, "   ")).is_empty());
    let long = format!("/home/{}", "a".repeat(5000));
    assert!(rig.browser.step(typed(Side::Remote, &long)).is_empty());

    let _load = rig.browser.reload(Side::Remote);
    assert!(rig.browser.step(typed(Side::Remote, "/home/a")).is_empty());
}
