use iced::keyboard::key::Named;
use iced::widget::text_editor::{Action, Edit};

use super::load::Picture;
use super::*;
use crate::dialogs::keys::harness::Ui;

fn document(mode: Mode) -> Document {
    Document {
        size: 40,
        mode,
        text: Some("alpha beta\nBeta gamma beta\n".to_owned()),
        image: Some(Picture {
            width: 2,
            height: 2,
            rgba: vec![255; 16],
        }),
        head: (0..40).collect(),
        notice: None,
    }
}

fn viewer_with(document: Document) -> FileViewer {
    let mut viewer = FileViewer::new("notes.txt".to_owned());
    let update = viewer.update(Message::Loaded(Arc::new(Ok(document))));
    assert!(!update.closed);
    viewer
}

fn ready(viewer: &mut FileViewer) -> &mut Ready {
    match &mut viewer.state {
        State::Ready(ready) => ready,
        _ => panic!("the viewer is not ready"),
    }
}

fn text_of(viewer: &mut FileViewer) -> String {
    ready(viewer).text.as_ref().expect("text").text()
}

fn selection(viewer: &mut FileViewer) -> (usize, usize, usize) {
    let cursor = ready(viewer).text.as_ref().expect("text").cursor();
    let start = cursor.selection.expect("a selection");
    (cursor.position.line, start.column, cursor.position.column)
}

#[test]
fn a_viewer_waits_for_its_file_then_shows_it_in_the_view_that_suits_it() {
    let mut viewer = FileViewer::new("notes.txt".to_owned());
    assert!(matches!(viewer.state, State::Loading));

    viewer.update(Message::Loaded(Arc::new(Ok(document(Mode::Text)))));
    let ready = ready(&mut viewer);
    assert_eq!(ready.mode, Mode::Text);
    assert_eq!(ready.modes, [Mode::Text, Mode::Image, Mode::Hex]);
}

#[test]
fn a_file_that_cannot_be_read_shows_the_reason() {
    let mut viewer = FileViewer::new("gone.txt".to_owned());
    viewer.update(Message::Loaded(Arc::new(Err("no such file".to_owned()))));
    assert!(matches!(&viewer.state, State::Failed(reason) if reason == "no such file"));
    assert!(!viewer.update(Message::FindOpen).closed);
}

#[test]
fn only_the_views_the_file_has_can_be_chosen() {
    let mut text_only = document(Mode::Text);
    text_only.image = None;
    let mut viewer = viewer_with(text_only);
    viewer.update(Message::Mode(Mode::Image));
    assert_eq!(ready(&mut viewer).mode, Mode::Text);
    viewer.update(Message::Mode(Mode::Hex));
    assert_eq!(ready(&mut viewer).mode, Mode::Hex);
}

#[test]
fn the_text_cannot_be_edited_but_can_be_selected() {
    let mut viewer = viewer_with(document(Mode::Text));
    let before = text_of(&mut viewer);
    for edit in [
        Edit::Insert('x'),
        Edit::Enter,
        Edit::Backspace,
        Edit::Delete,
    ] {
        viewer.update(Message::Edit(Action::Edit(edit)));
    }
    assert_eq!(text_of(&mut viewer), before);

    viewer.update(Message::Edit(Action::SelectAll));
    let selected = ready(&mut viewer)
        .text
        .as_ref()
        .and_then(|content| content.selection());
    assert_eq!(
        selected.as_deref().map(|text| text.trim_end_matches('\n')),
        Some(before.trim_end_matches('\n'))
    );
}

#[test]
fn find_selects_each_match_in_turn_and_wraps() {
    let mut viewer = viewer_with(document(Mode::Text));
    viewer.update(Message::FindOpen);
    assert!(ready(&mut viewer).find.is_open());

    viewer.update(Message::FindChanged("beta".to_owned()));
    assert_eq!(selection(&mut viewer), (0, 6, 10));
    viewer.update(Message::FindNext);
    assert_eq!(selection(&mut viewer), (1, 0, 4));
    viewer.update(Message::FindNext);
    assert_eq!(selection(&mut viewer), (1, 11, 15));
    viewer.update(Message::FindNext);
    assert_eq!(selection(&mut viewer), (0, 6, 10), "wrapped to the first");
    viewer.update(Message::FindPrevious);
    assert_eq!(selection(&mut viewer), (1, 11, 15), "wrapped to the last");
}

#[test]
fn find_from_another_view_goes_to_the_text() {
    let mut viewer = viewer_with(document(Mode::Image));
    viewer.update(Message::FindOpen);
    assert_eq!(ready(&mut viewer).mode, Mode::Text);

    let mut binary = document(Mode::Hex);
    binary.text = None;
    let mut viewer = viewer_with(binary);
    viewer.update(Message::FindOpen);
    let ready = ready(&mut viewer);
    assert!(
        !ready.find.is_open() && ready.mode == Mode::Hex,
        "nothing to search"
    );
}

#[test]
fn escape_closes_the_find_bar_first_and_then_the_window() {
    let mut viewer = viewer_with(document(Mode::Text));
    viewer.update(Message::FindOpen);
    assert!(!viewer.update(Message::Cancel).closed);
    assert!(!ready(&mut viewer).find.is_open());
    assert!(viewer.update(Message::Cancel).closed);
    assert!(viewer.update(Message::Close).closed);

    let mut loading = FileViewer::new("slow".to_owned());
    assert!(loading.update(Message::Cancel).closed, "also while loading");
}

#[test]
fn the_wrap_fit_and_hex_position_are_remembered() {
    let mut viewer = viewer_with(document(Mode::Text));
    viewer.update(Message::WrapToggled);
    viewer.update(Message::FitToggled);
    viewer.update(Message::HexScrolled(HexScroll::new(360.0, 700.0)));
    let ready = ready(&mut viewer);
    assert!(!ready.wrap && !ready.fit);
    assert_eq!(ready.hex, HexScroll::new(360.0, 700.0));
}

#[test]
fn escape_in_every_view_asks_to_cancel() {
    for (mode, wrap) in [
        (Mode::Text, true),
        (Mode::Text, false),
        (Mode::Image, true),
        (Mode::Hex, true),
    ] {
        let mut viewer = viewer_with(document(mode));
        if !wrap {
            viewer.update(Message::WrapToggled);
        }
        let mut ui = Ui::new(viewer.view());
        let messages = ui.tap(Named::Escape);
        assert!(
            matches!(messages.as_slice(), [Message::Cancel]),
            "{mode:?} wrap {wrap}: {messages:?}"
        );
    }
}

#[test]
fn the_image_view_has_both_sizes() {
    let mut viewer = viewer_with(document(Mode::Image));
    for fit in [true, false] {
        if ready(&mut viewer).fit != fit {
            viewer.update(Message::FitToggled);
        }
        let _ = Ui::new(viewer.view());
    }
}

#[test]
fn a_notice_and_a_truncated_hex_dump_are_explained() {
    let mut big = document(Mode::Hex);
    big.size = 5 * 1024 * 1024;
    big.notice = Some(Notice::TextTooLarge { limit: 1024 });
    let mut viewer = viewer_with(big);
    let ready = ready(&mut viewer);
    assert!(
        ready
            .notice_text()
            .is_some_and(|text| text.contains("1.0 KiB"))
    );
    assert!(ready.status_text().contains("first 40 bytes of 5.0 MiB"));
}

#[test]
fn viewers_are_kept_per_window_and_dropped_when_their_window_is_gone() {
    let mut viewers = Viewers::default();
    let (first, second) = (window::Id::unique(), window::Id::unique());
    for (window, name) in [(first, "a.txt"), (second, "b.png")] {
        let _ = viewers.open(
            window,
            ViewerRequest::Open {
                path: PathBuf::from(name),
                title: name.to_owned(),
            },
        );
    }
    assert_eq!(viewers.title(first), "a.txt - Transitus");
    assert_eq!(viewers.title(second), "b.png - Transitus");

    viewers.retain_open(|window| window == second);
    assert_eq!(viewers.title(first), "Transitus");
    assert!(!viewers.update(first, Message::Close).closed);
    assert!(viewers.update(second, Message::Close).closed);
}
