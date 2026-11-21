use iced::advanced::widget::{Id, Operation};
use iced::keyboard::key::Named;
use iced::widget::text_editor::{Action, Edit};

use super::load::Picture;
use super::*;
use crate::dialogs::keys::harness::Ui;
use crate::panels::focus_probe::Probe;

fn document(mode: Mode) -> Document {
    Document {
        size: 40,
        mode,
        text: Some("alpha beta\nBeta gamma beta\n".to_owned()),
        widest: 15,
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
    for (mode, wrap, numbers) in [
        (Mode::Text, true, false),
        (Mode::Text, false, false),
        (Mode::Text, true, true),
        (Mode::Text, false, true),
        (Mode::Image, true, false),
        (Mode::Hex, true, false),
    ] {
        let mut viewer = viewer_with(document(mode));
        if !wrap {
            viewer.update(Message::WrapToggled);
        }
        if numbers {
            viewer.update(Message::LineNumbersToggled);
        }
        let mut ui = Ui::new(viewer.view());
        let messages = ui.tap(Named::Escape);
        assert!(
            matches!(messages.as_slice(), [Message::Cancel]),
            "{mode:?} wrap {wrap} numbers {numbers}: {messages:?}"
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

/// Every text the view of `viewer` shows, in tree order.
fn shown(viewer: &FileViewer) -> Vec<String> {
    shown_at(viewer).into_iter().map(|(_, text)| text).collect()
}

/// Every text the view of `viewer` shows with where it is laid out, in tree order.
fn shown_at(viewer: &FileViewer) -> Vec<(iced::Rectangle, String)> {
    struct Texts(Vec<(iced::Rectangle, String)>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, bounds: iced::Rectangle, text: &str) {
            self.0.push((bounds, text.to_owned()));
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    let mut texts = Texts(Vec::new());
    Probe::new(viewer.view()).operate(&mut texts);
    texts.0
}

fn lines_document(text: String) -> Document {
    let mut document = document(Mode::Text);
    document.widest = text
        .lines()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0);
    document.text = Some(text);
    document
}

#[test]
fn line_numbers_start_off_and_each_press_flips_them() {
    let mut viewer = viewer_with(document(Mode::Text));
    assert!(!ready(&mut viewer).line_numbers, "off by default");
    viewer.update(Message::LineNumbersToggled);
    assert!(ready(&mut viewer).line_numbers);
    viewer.update(Message::LineNumbersToggled);
    assert!(!ready(&mut viewer).line_numbers);
}

#[test]
fn the_gutter_numbers_the_lines_and_pads_to_the_last_number() {
    let mut viewer = viewer_with(lines_document("one\ntwo\nthree".to_owned()));
    assert!(
        !shown(&viewer).contains(&"1\n2\n3".to_owned()),
        "off: no gutter"
    );
    viewer.update(Message::LineNumbersToggled);
    assert!(shown(&viewer).contains(&"1\n2\n3".to_owned()));

    let thousand = (1..=1000)
        .map(|n| format!("line {n}\n"))
        .collect::<String>();
    let mut viewer = viewer_with(lines_document(thousand));
    viewer.update(Message::LineNumbersToggled);
    let gutter = shown(&viewer)
        .into_iter()
        .find(|text| text.starts_with("   1\n   2\n"))
        .expect("a gutter padded to four digits");
    assert!(gutter.lines().all(|line| line.len() == 4));
}

#[test]
fn a_wrapped_long_line_keeps_one_number_because_numbered_text_does_not_wrap() {
    let long = "word ".repeat(400);
    let mut viewer = viewer_with(lines_document(format!("{long}\nshort")));
    assert!(ready(&mut viewer).wraps());
    viewer.update(Message::LineNumbersToggled);
    let ready_state = ready(&mut viewer);
    assert!(ready_state.wrap, "the wrap choice is kept");
    assert!(!ready_state.wraps(), "but not applied under numbers");
    assert!(shown(&viewer).contains(&"1\n2".to_owned()));
    viewer.update(Message::LineNumbersToggled);
    assert!(ready(&mut viewer).wraps(), "wrapping comes back");
}

#[test]
fn copying_a_match_in_the_numbered_view_carries_no_numbers() {
    let mut viewer = viewer_with(document(Mode::Text));
    viewer.update(Message::LineNumbersToggled);
    viewer.update(Message::FindOpen);
    viewer.update(Message::FindChanged("beta".to_owned()));
    let content = ready(&mut viewer).text.as_ref().expect("text");
    assert_eq!(content.selection().as_deref(), Some("beta"));
    assert_eq!(content.text(), "alpha beta\nBeta gamma beta\n");
}

#[test]
fn find_scrolls_the_numbered_view_to_the_match_only() {
    let mut lines: Vec<String> = (0..1000).map(|n| format!("line {n}")).collect();
    lines[700] = "a needle here".to_owned();
    let text = lines.join("\n");

    let mut plain = viewer_with(lines_document(text.clone()));
    plain.update(Message::FindChanged("needle".to_owned()));
    assert_eq!(ready(&mut plain).text_scroll, TextScroll::default());

    let mut viewer = viewer_with(lines_document(text));
    viewer.update(Message::LineNumbersToggled);
    viewer.update(Message::FindChanged("needle".to_owned()));
    assert_eq!(ready(&mut viewer).text_scroll.rows_above(), 700);

    viewer.update(Message::FindChanged("absent".to_owned()));
    assert_eq!(
        ready(&mut viewer).text_scroll.rows_above(),
        700,
        "no match, no scrolling"
    );
}

#[test]
fn the_cursor_keys_scroll_the_numbered_view_after_them() {
    let text = (0..1000).map(|n| format!("line {n}\n")).collect::<String>();
    let mut viewer = viewer_with(lines_document(text));
    viewer.update(Message::LineNumbersToggled);
    viewer.update(Message::TextScrolled(TextScroll::new(0.0, 400.0)));
    viewer.update(Message::Edit(Action::Move(
        text_editor::Motion::DocumentEnd,
    )));
    assert!(ready(&mut viewer).text_scroll.rows_above() > 900);
    viewer.update(Message::Edit(Action::Move(
        text_editor::Motion::DocumentStart,
    )));
    assert_eq!(ready(&mut viewer).text_scroll.rows_above(), 0);
}

#[test]
fn only_the_text_toolbar_has_the_line_numbers_button() {
    let label = strings::VIEWER_LINE_NUMBERS.to_owned();
    for (mode, has) in [(Mode::Text, true), (Mode::Image, false), (Mode::Hex, false)] {
        let viewer = viewer_with(document(mode));
        assert_eq!(shown(&viewer).contains(&label), has, "{mode:?}");
    }
}

#[test]
fn page_keys_move_by_the_rows_in_view_in_the_numbered_view() {
    let text = (0..1000).map(|n| format!("line {n}\n")).collect::<String>();
    let mut viewer = viewer_with(lines_document(text));
    viewer.update(Message::LineNumbersToggled);
    viewer.update(Message::TextScrolled(TextScroll::new(
        0.0,
        gutter::row_height() * 21.0,
    )));
    // Moving down by lines needs the text laid out, which drawing does.
    drop(Ui::new(viewer.view()));
    let line = |viewer: &mut FileViewer| {
        ready(viewer)
            .text
            .as_ref()
            .expect("text")
            .cursor()
            .position
            .line
    };

    viewer.update(Message::Edit(Action::Move(text_editor::Motion::PageDown)));
    assert_eq!(line(&mut viewer), 20);
    viewer.update(Message::Edit(Action::Move(text_editor::Motion::PageDown)));
    assert_eq!(line(&mut viewer), 40);
    viewer.update(Message::Edit(Action::Move(text_editor::Motion::PageUp)));
    assert_eq!(line(&mut viewer), 20);
    viewer.update(Message::Edit(Action::Select(text_editor::Motion::PageDown)));
    assert_eq!(line(&mut viewer), 40);
    let cursor = ready(&mut viewer).text.as_ref().expect("text").cursor();
    assert_eq!(cursor.selection.map(|from| from.line), Some(20));
}

#[test]
fn line_numbers_are_refused_above_the_line_cap() {
    let lines = |count: usize| lines_document("\n".repeat(count - 1));

    let mut viewer = viewer_with(lines(gutter::MAX_NUMBERED_LINES));
    assert!(ready(&mut viewer).can_number());
    viewer.update(Message::LineNumbersToggled);
    assert!(ready(&mut viewer).line_numbers, "at the cap");

    let mut viewer = viewer_with(lines(gutter::MAX_NUMBERED_LINES + 1));
    assert!(!ready(&mut viewer).can_number());
    viewer.update(Message::LineNumbersToggled);
    assert!(!ready(&mut viewer).line_numbers, "one above the cap");
}

/// The clipboard writes a task starts.
fn clipboard_writes(task: Task<Message>) -> Vec<String> {
    use iced::futures::StreamExt;
    use std::task::{Context, Poll, Waker};

    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut found = Vec::new();
    loop {
        let next = std::pin::pin!(stream.next());
        match std::future::Future::poll(next, &mut context) {
            Poll::Ready(Some(iced_runtime::Action::Clipboard(
                iced_runtime::clipboard::Action::Write { contents, .. },
            ))) => found.push(contents),
            Poll::Ready(Some(_)) => {}
            Poll::Ready(None) | Poll::Pending => return found,
        }
    }
}

#[tokio::test]
async fn copy_puts_the_whole_text_on_the_clipboard_exactly() {
    for text in [
        "alpha beta\nBeta gamma beta\n",
        "one\r\ntwo\r\n\r\nthree",
        "caf\u{e9} \u{1f600} \u{65e5}\u{672c}\u{8a9e}\nline two",
        "",
    ] {
        let mut viewer = viewer_with(lines_document(text.to_owned()));
        let update = viewer.update(Message::CopyText);
        assert_eq!(clipboard_writes(update.task), [text], "{text:?}");
    }
}

#[tokio::test]
async fn the_copy_button_reads_copied_until_its_own_mark_ends() {
    let mut viewer = viewer_with(document(Mode::Text));
    let label = |viewer: &FileViewer| {
        let texts = shown(viewer);
        (
            texts.contains(&strings::VIEWER_COPY.to_owned()),
            texts.contains(&strings::VIEWER_COPIED.to_owned()),
        )
    };
    assert_eq!(label(&viewer), (true, false));

    let _ = viewer.update(Message::CopyText);
    assert_eq!(label(&viewer), (false, true));

    let _ = viewer.update(Message::CopyText);
    viewer.update(Message::CopyEnded(1));
    assert_eq!(
        label(&viewer),
        (false, true),
        "the first copy's mark is stale"
    );
    viewer.update(Message::CopyEnded(2));
    assert_eq!(label(&viewer), (true, false));
}

#[test]
fn only_the_text_toolbar_has_the_copy_button() {
    for (mode, has) in [(Mode::Text, true), (Mode::Image, false), (Mode::Hex, false)] {
        let viewer = viewer_with(document(mode));
        assert_eq!(
            shown(&viewer).contains(&strings::VIEWER_COPY.to_owned()),
            has,
            "{mode:?}"
        );
    }
}

#[test]
fn a_file_without_text_copies_nothing() {
    let mut binary = document(Mode::Hex);
    binary.text = None;
    let mut viewer = viewer_with(binary);
    let update = viewer.update(Message::CopyText);
    assert!(clipboard_writes(update.task).is_empty());
    assert!(!ready(&mut viewer).copy.showing());
}

#[test]
fn the_gutter_is_still_drawn_when_the_view_is_scrolled_sideways() {
    let wide = format!("{}\nshort\n", "x".repeat(400));
    let mut viewer = viewer_with(lines_document(wide));
    viewer.update(Message::LineNumbersToggled);
    viewer.update(Message::TextScrolled(
        TextScroll::new(0.0, 400.0).scrolled_right(900.0),
    ));
    assert_eq!(
        ready(&mut viewer).text_scroll,
        TextScroll::new(0.0, 400.0).scrolled_right(900.0)
    );
    let gutter_x = |viewer: &FileViewer| {
        shown_at(viewer)
            .into_iter()
            .find_map(|(bounds, text)| (text == "1\n2\n3").then_some(bounds.x))
            .expect("the gutter is drawn")
    };
    let pinned = gutter_x(&viewer);

    viewer.update(Message::TextScrolled(TextScroll::new(0.0, 400.0)));
    let home = gutter_x(&viewer);
    assert!(
        (pinned - home - 900.0).abs() < 0.5,
        "the gutter follows the horizontal offset: {pinned} against {home}"
    );
    drop(Ui::new(viewer.view()));
}
