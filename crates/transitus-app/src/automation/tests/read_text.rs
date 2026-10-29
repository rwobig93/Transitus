//! `tabs.read_text` through [`GuiHost`] over a real terminal's history and screen.

use transitus_script::api::{ReadTextRequest, TextPage};
use transitus_term::scrollback::ScrollbackConfig;

use super::*;

/// The screen height of the harness terminals.
fn screen_rows(h: &mut Harness, tab: TabId) -> usize {
    h.windows
        .terminal_mut(tab)
        .expect("terminal")
        .parser()
        .grid()
        .rows()
}

/// Prints `L00`, `L01`, ... for `range` in the tab's terminal, one per row.
fn print_lines(h: &mut Harness, tab: TabId, range: std::ops::Range<usize>) {
    let terminal = h.windows.terminal_mut(tab).expect("terminal");
    for index in range {
        terminal.feed(format!("L{index:02}\r\n").as_bytes());
    }
}

fn ring(h: &mut Harness, tab: TabId, max_lines: usize) {
    h.windows
        .terminal_mut(tab)
        .expect("terminal")
        .set_scrollback(ScrollbackConfig {
            max_lines,
            max_bytes: 1 << 20,
        });
}

fn read(
    h: &mut Harness,
    tab: TabId,
    edit: impl FnOnce(&mut ReadTextRequest),
) -> Result<TextPage, ApiError> {
    let mut request = ReadTextRequest::new(api::TabId(tab.get()));
    edit(&mut request);
    let spec = request.spec()?;
    let mut rdp = RdpSessions::default();
    let mut live = Live {
        sessions: &mut h.sessions,
        rdp: &mut rdp,
        windows: &mut h.windows,
        data_dir: None,
        holds: TabHolds::default(),
    };
    ask(
        |reply| HostCall::ReadText(request.tab, spec, reply),
        &mut live,
    )
}

fn page(h: &mut Harness, tab: TabId, edit: impl FnOnce(&mut ReadTextRequest)) -> TextPage {
    read(h, tab, edit).expect("page")
}

fn names(range: std::ops::RangeInclusive<usize>) -> Vec<String> {
    range.map(|index| format!("L{index:02}")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_newest_rows_are_read_and_a_second_read_continues_at_next_line() {
    let (mut h, tab, _transport) = connected().await;
    let rows = screen_rows(&mut h, tab);
    let count = rows + 12;
    print_lines(&mut h, tab, 0..count);
    // The cursor sits on the row after the last line, so L00..=L{count - rows} scrolled out.
    let newest = count - rows;

    let tail = page(&mut h, tab, |r| r.max_lines = 3);
    let all = page(&mut h, tab, |_| {});

    assert_eq!(tail.lines, names(newest - 2..=newest));
    assert_eq!(all.lines, names(0..=newest));
    assert_eq!((all.first_line, all.next_line), (0, newest as u64 + 1));
    assert_eq!(tail.next_line, all.next_line);
    assert_eq!(
        (all.oldest_line, all.lost_lines, all.truncated),
        (0, 0, false)
    );

    print_lines(&mut h, tab, count..count + 4);
    let more = page(&mut h, tab, |r| r.from_line = Some(all.next_line));
    let none = page(&mut h, tab, |r| r.from_line = Some(more.next_line));

    assert_eq!(more.lines, names(newest + 1..=newest + 4));
    assert_eq!(more.first_line, all.next_line);
    assert_eq!(more.next_line, all.next_line + 4);
    assert!(none.lines.is_empty());
    assert_eq!(none.next_line, more.next_line);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rows_evicted_between_two_reads_are_counted_as_lost() {
    let (mut h, tab, _transport) = connected().await;
    let rows = screen_rows(&mut h, tab);
    ring(&mut h, tab, 5);
    print_lines(&mut h, tab, 0..rows + 20);
    let first = page(&mut h, tab, |r| r.from_line = Some(0));

    print_lines(&mut h, tab, 0..10);
    let second = page(&mut h, tab, |r| r.from_line = Some(first.next_line));

    assert_eq!(first.lines.len(), 5);
    assert_eq!(
        first.lost_lines, first.oldest_line,
        "row 0 was asked for, the ring starts later"
    );
    assert_eq!(first.first_line, first.oldest_line);
    assert_eq!(
        second.lost_lines, 5,
        "the five rows the ring pushed out unread"
    );
    assert_eq!(second.first_line, second.oldest_line);
    assert_eq!(second.oldest_line, first.next_line + 5);
    assert_eq!(second.lines.len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shrinking_the_history_limit_moves_the_oldest_line() {
    let (mut h, tab, _transport) = connected().await;
    let rows = screen_rows(&mut h, tab);
    print_lines(&mut h, tab, 0..rows + 20);
    let before = page(&mut h, tab, |r| r.from_line = Some(0));
    assert_eq!(before.oldest_line, 0);

    ring(&mut h, tab, 4);
    let after = page(&mut h, tab, |r| r.from_line = Some(0));

    assert_eq!(after.lines.len(), 4);
    assert_eq!(after.next_line, before.next_line, "the end does not move");
    assert_eq!(after.oldest_line, before.lines.len() as u64 - 4);
    assert_eq!(after.lost_lines, after.oldest_line);
    assert_eq!(after.lines, before.lines[before.lines.len() - 4..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrapped_rows_join_into_one_line_while_the_indices_count_rows() {
    let (mut h, tab, _transport) = connected().await;
    let rows = screen_rows(&mut h, tab);
    let terminal = h.windows.terminal_mut(tab).expect("terminal");
    terminal.parser_mut().resize(rows, 10);
    terminal.feed(b"0123456789ABCDEFGHIJ0123\r\n");
    print_lines(&mut h, tab, 0..rows);

    let separate = page(&mut h, tab, |r| r.from_line = Some(0));
    let joined = page(&mut h, tab, |r| {
        r.from_line = Some(0);
        r.join_wrapped = true;
    });
    let newest = page(&mut h, tab, |r| r.join_wrapped = true);

    assert_eq!(separate.lines[..3], ["0123456789", "ABCDEFGHIJ", "0123"]);
    assert_eq!(joined.lines[0], "0123456789ABCDEFGHIJ0123");
    assert_eq!(joined.lines[1..], separate.lines[3..]);
    assert_eq!(
        joined.next_line - joined.first_line,
        separate.lines.len() as u64,
        "the indices still count rows"
    );
    assert_eq!(newest.lines, joined.lines);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_screen_follows_the_history_and_the_byte_limit_resumes() {
    let (mut h, tab, _transport) = connected().await;
    let rows = screen_rows(&mut h, tab);
    print_lines(&mut h, tab, 0..rows + 3);

    let history = page(&mut h, tab, |_| {});
    let with_screen = page(&mut h, tab, |r| {
        r.include_screen = true;
        r.from_line = Some(history.next_line - 1);
    });
    let capped = page(&mut h, tab, |r| {
        r.from_line = Some(0);
        r.max_bytes = 7;
    });
    let rest = page(&mut h, tab, |r| r.from_line = Some(capped.next_line));

    assert_eq!(with_screen.lines.len(), rows + 1);
    assert_eq!(with_screen.lines[0], history.lines[history.lines.len() - 1]);
    assert_eq!(with_screen.lines[1], format!("L{:02}", history.lines.len()));
    assert_eq!(with_screen.next_line, history.next_line + rows as u64);
    assert_eq!(
        capped.lines,
        ["L00", "L01"],
        "a third row would pass 7 bytes"
    );
    assert!(capped.truncated);
    assert_eq!(capped.next_line, 2);
    assert_eq!(rest.first_line, 2);
    assert_eq!(rest.lines[0], "L02");
    assert!(!rest.truncated);
}

/// Pins what a reflow does to the numbering: the oldest line keeps its index (rows are never
/// evicted by a resize) but narrower rows are more rows, so an index saved before the resize
/// points at different text afterwards. Callers treat indices across a resize as best effort.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resize_keeps_the_oldest_line_and_renumbers_the_rows_after_it() {
    let (mut h, tab, _transport) = connected().await;
    let rows = screen_rows(&mut h, tab);
    let terminal = h.windows.terminal_mut(tab).expect("terminal");
    terminal.parser_mut().resize(rows, 40);
    for n in 0..rows + 10 {
        terminal.feed(format!("{n:02}{}\r\n", "x".repeat(28)).as_bytes());
    }
    let before = page(&mut h, tab, |r| r.from_line = Some(0));
    let mark = before.next_line;

    let terminal = h.windows.terminal_mut(tab).expect("terminal");
    let mut status = terminal.parser_mut().resize(rows, 20);
    while status.is_pending() {
        status = terminal.parser_mut().reflow_step(usize::MAX);
    }
    let after = page(&mut h, tab, |r| r.from_line = Some(0));
    let continued = page(&mut h, tab, |r| r.from_line = Some(mark));

    assert_eq!(before.oldest_line, 0);
    assert_eq!(after.oldest_line, 0, "a resize evicts nothing");
    assert_eq!(after.lost_lines, 0);
    assert!(
        after.next_line > before.next_line,
        "narrower rows are more rows: {} then {}",
        before.next_line,
        after.next_line
    );
    assert_eq!(after.lines[0], format!("00{}", "x".repeat(18)));
    assert_eq!(continued.first_line, mark);
    assert_eq!(continued.next_line, after.next_line);
    assert!(
        continued.lines.len() < after.lines.len(),
        "the saved index now points inside the text, not at its end"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_and_remote_display_tabs_are_refused_by_kind() {
    let (mut h, _tab, _transport) = connected().await;
    let main = h.windows.main_window();
    let workspace = h.windows.workspace_mut(main).expect("main workspace");
    let display = workspace.open_content(
        "desk",
        None,
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    let files = workspace.open_content(
        "files",
        None,
        Content::Files(Box::new(crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            Arc::new(crate::file_browser::OsFs),
            None,
        ))),
    );

    for tab in [display, files] {
        let refused = read(&mut h, tab, |_| {}).expect_err("not a terminal");
        assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    }
    let missing = read(&mut h, TabId::test(u64::MAX), |_| {}).expect_err("no tab");
    assert_eq!(missing.kind, ErrorKind::NotFound);
}
