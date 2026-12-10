use std::sync::Arc;

use transitus_term::cell::Color;
use transitus_term::grid::Grapheme;
use transitus_term::highlight::HighlightProfile;
use transitus_term::security_gate::EscapePolicy;
use transitus_term::selection::{Anchor, Selection};

use super::cell_pipeline::{CellUpload, Globals, SyncState};
use super::frame::CellInstance;
use super::*;

/// Takes the wall clock out of frame building: unlimited highlighting and a synchronized
/// update that never times out, so a stalled test thread cannot change what a test sees.
fn deterministic(mut terminal: Terminal) -> Terminal {
    terminal.timing = FrameTiming {
        highlight_budget: None,
        sync_hold: Duration::from_secs(3600),
    };
    terminal
}

fn terminal(rows: usize, cols: usize) -> Terminal {
    deterministic(Terminal::with_fonts(
        TerminalConfig {
            rows,
            cols,
            ..TerminalConfig::default()
        },
        Box::new(EscapePolicy::default()),
        Box::new(NullReply),
        Fonts::embedded(),
    ))
}

fn globals(terminal: &Terminal) -> Globals {
    let shared = terminal.lock_shared();
    Globals::new(
        Rectangle::new(Point::ORIGIN, Size::new(800.0, 600.0)),
        terminal.scale,
        &shared.metrics.expect("built"),
        shared.padding,
        shared.atlas.size,
        false,
    )
}

/// Stands in for iced's `prepare`: plans the GPU writes for `primitive`.
fn plan(
    sync: &mut SyncState,
    terminal: &Terminal,
    primitive: &TerminalPrimitive,
) -> cell_pipeline::UploadPlan {
    let globals = Globals {
        blink_off: primitive.blink_off,
        ..globals(terminal)
    };
    let mut shared = primitive.shared.lock().expect("lock");
    sync.plan(&mut shared, primitive.overlay.key, globals)
}

#[test]
fn a_rep_flood_is_parsed_in_bounded_steps() {
    use transitus_term::parser::FEED_WORK_BUDGET;
    let mut flood = b"X".to_vec();
    while flood.len() < 24 * 1024 {
        flood.extend_from_slice(b"\x1b[65535b");
    }
    flood.extend_from_slice(b"\r\nend");
    let mut whole = terminal(50, 200);
    whole.feed(&flood);

    let mut stepped = terminal(50, 200);
    let mut rest = &flood[..];
    let mut steps = 0;
    while !rest.is_empty() {
        let consumed = stepped.feed_step(rest);
        assert!(consumed > 0, "every step makes progress");
        let work = stepped.parser().feed_work();
        assert!(
            work <= FEED_WORK_BUDGET + 200 * 4,
            "step {steps} spent {work} units"
        );
        rest = &rest[consumed..];
        steps += 1;
    }
    assert!(steps > 1, "the flood is split over several UI messages");
    let text = |t: &Terminal| -> Vec<String> {
        (0..50)
            .map(|r| t.parser().grid().row(r).expect("row").text())
            .collect()
    };
    assert_eq!(text(&whole), text(&stepped));
    assert_eq!(
        whole.parser().scrollback().len(),
        stepped.parser().scrollback().len()
    );
    assert_eq!(stepped.parser().grid().row(49).expect("row").text(), "end");
}

#[test]
fn a_static_frame_triggers_zero_rebuilds_and_zero_uploads() {
    let mut terminal = terminal(4, 20);
    terminal.feed(b"hello\r\nworld");
    let mut sync = SyncState::default();

    let first = terminal.primitive(true);
    assert_eq!(terminal.render_stats().builds, 1);
    let initial = plan(&mut sync, &terminal, &first);
    assert_eq!(initial.cells, CellUpload::Full);
    assert!(!initial.atlas_uploads.is_empty());

    // Ten redraws with no grid change: no rebuild, no rasterization, no upload of any kind.
    let rasterized = terminal.render.borrow().atlas.rasterized();
    for _ in 0..10 {
        let again = terminal.primitive(true);
        let writes = plan(&mut sync, &terminal, &again);
        assert!(writes.is_empty(), "static frame planned {writes:?}");
    }
    assert_eq!(terminal.render_stats().builds, 1);
    assert_eq!(terminal.render.borrow().atlas.rasterized(), rasterized);

    // One changed row uploads one row.
    terminal.feed(b"\x1b[1;1HJ");
    let changed = terminal.primitive(true);
    let writes = plan(&mut sync, &terminal, &changed);
    assert_eq!(
        writes.cells,
        CellUpload::Rows(std::iter::once(0..1).collect())
    );
    assert_eq!(terminal.render_stats().builds, 2);

    // A blinking cursor's hidden phase changes only the overlay.
    let blink = terminal.primitive(false);
    let writes = plan(&mut sync, &terminal, &blink);
    assert!(writes.overlay);
    assert_eq!(writes.cells, CellUpload::None);
    assert!(writes.atlas_uploads.is_empty());
    assert_eq!(terminal.render_stats().builds, 2);
}

/// The mechanism behind the flake this module's timing fields prevent: a spent highlight
/// budget defers rows, leaves the frame unmarked as built, and the next draw rebuilds.
#[test]
fn a_spent_highlight_budget_defers_rows_and_forces_a_rebuild() {
    let mut terminal = terminal(4, 20);
    terminal.timing.highlight_budget = Some(Duration::ZERO);
    terminal.feed(b"hello\r\nworld");

    let _ = terminal.primitive(true);
    assert!(terminal.wants_redraw(), "rows were deferred");
    let _ = terminal.primitive(true);
    assert!(
        terminal.render_stats().builds > 1,
        "a deferred frame is rebuilt on the next draw"
    );

    terminal.timing.highlight_budget = None;
    while terminal.wants_redraw() {
        let _ = terminal.primitive(true);
    }
    let builds = terminal.render_stats().builds;
    let _ = terminal.primitive(true);
    assert_eq!(terminal.render_stats().builds, builds, "settled");
}

/// Clusters from transitus-term's width corpus (tests/width_corpus.rs) plus plain text.
const CORPUS: &[(&str, usize)] = &[
    ("a", 1),
    ("W", 1),
    ("中", 2),
    ("가", 2),
    ("あ", 2),
    ("Ａ", 2),
    ("ｱ", 1),
    ("e\u{301}", 1),
    ("a\u{308}\u{304}", 1),
    ("中\u{301}", 2),
    ("😀", 2),
    ("\u{2764}", 1),
    ("\u{2764}\u{FE0F}", 2),
    ("👍🏽", 2),
    ("👨\u{200D}👩\u{200D}👧\u{200D}👦", 2),
    ("🇺🇸", 2),
    ("#\u{FE0F}\u{20E3}", 2),
    ("\u{915}\u{93F}", 2),
];

#[test]
fn corpus_glyphs_stay_aligned_to_their_cells() {
    assert_corpus_aligned(&Fonts::embedded());
}

/// The same corpus with this host's fallback fonts (CJK, color emoji). Host dependent, so
/// run explicitly: `cargo test -p transitus-app -- --ignored host_fonts`.
#[test]
#[ignore = "depends on the host's installed fonts"]
fn corpus_glyphs_stay_aligned_with_host_fonts() {
    assert_corpus_aligned(&Fonts::shared());
}

fn assert_corpus_aligned(fonts: &Fonts) {
    for scale in [1.0, 1.25, 1.5] {
        let mut terminal = deterministic(Terminal::with_fonts(
            TerminalConfig {
                rows: CORPUS.len(),
                cols: 12,
                ..TerminalConfig::default()
            },
            Box::new(EscapePolicy::default()),
            Box::new(NullReply),
            fonts.clone(),
        ));
        terminal.scale = scale;
        for (i, (text, _)) in CORPUS.iter().enumerate() {
            terminal.feed(format!("\x1b[{};1H<{text}>", i + 1).as_bytes());
        }
        terminal.ensure_frame();
        let shared = terminal.lock_shared();
        let m = shared.metrics.expect("built");
        let (cw, ch) = (i32::from(m.width), i32::from(m.height));
        let frame = &shared.frame;

        for (r, (text, width)) in CORPUS.iter().enumerate() {
            let row = terminal.parser.grid().row(r).expect("row");
            assert_eq!(
                row.grapheme(1),
                Some(to_grapheme(text)),
                "{text:?} in column 1"
            );
            let closing = 1 + width;
            assert_eq!(
                row.grapheme(closing),
                Some(Grapheme::Char('>')),
                "{text:?} width"
            );

            for col in 0..frame.cols {
                let cell = frame.cell(r, col).expect("cell");
                assert_eq!((usize::from(cell.row), usize::from(cell.col)), (r, col));
                if cell.glyph.is_empty() {
                    continue;
                }
                let span = if cell.flags & CellInstance::WIDE != 0 {
                    2
                } else {
                    1
                };
                let left = i32::from(cell.glyph.left);
                let right = left + i32::from(cell.glyph.width);
                let top = i32::from(cell.glyph.top);
                let bottom = top + i32::from(cell.glyph.height);
                // Glyphs may overhang by a pixel (antialiasing), never into the next cell.
                assert!(
                    left >= -1 && right <= span * cw + 1,
                    "{text:?} col {col} at {scale}: {left}..{right}"
                );
                assert!(
                    top >= -1 && bottom <= ch + 1,
                    "{text:?} col {col} at {scale}: {top}..{bottom}"
                );
            }
            assert_eq!(
                frame.cell(r, 1).expect("cluster").flags & CellInstance::WIDE != 0,
                *width == 2
            );
            if *width == 2 {
                assert!(frame.cell(r, 2).expect("spacer").glyph.is_empty());
            }
        }
    }
}

fn to_grapheme(text: &str) -> Grapheme<'_> {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Grapheme::Char(c),
        _ => Grapheme::Cluster(text),
    }
}

#[test]
fn stored_rules_color_the_matching_cells_of_the_built_frame() {
    use super::rules::CompiledRules;
    use transitus_core::model::{HighlightColor, HighlightRule, Rgb, TextStyle};

    let rule = |regex: &str, fg: Option<HighlightColor>| HighlightRule {
        regex: regex.to_owned(),
        enabled: true,
        fg,
        bg: None,
        style: TextStyle::empty(),
        group: None,
    };
    let red = Some(Rgb { r: 255, g: 0, b: 0 }.into());
    let rules = [rule("(unclosed", red), rule("ERROR", red)];
    let compiled = CompiledRules::new("t", &rules)
        .compiled
        .expect("valid rule kept");
    let mut terminal = terminal(2, 16);
    terminal
        .highlight_mut()
        .set_session_override(Some(Arc::new(compiled)));
    terminal.feed(b"ok ERROR here");

    terminal.primitive(false);
    let shared = terminal.lock_shared();
    let fg = |col| shared.frame.cell(0, col).expect("cell").fg;

    assert_eq!(
        fg(0),
        [0xe5, 0xe5, 0xe5, 0xff],
        "plain text keeps the theme color"
    );
    assert!(
        (3..8).all(|col| fg(col) == [0xff, 0, 0, 0xff]),
        "ERROR is red"
    );
    assert_eq!(fg(8), [0xe5, 0xe5, 0xe5, 0xff]);
}

#[test]
fn a_role_colour_follows_the_colour_profile_and_the_high_contrast_palette() {
    use super::rules::CompiledRules;
    use transitus_core::model::{HighlightColor, HighlightRole, HighlightRule, TextStyle};

    let danger = HighlightRule {
        regex: "ERROR".to_owned(),
        enabled: true,
        fg: Some(HighlightColor::Role(HighlightRole::Danger)),
        bg: Some(HighlightColor::Palette(4)),
        style: TextStyle::empty(),
        group: None,
    };
    let compiled = CompiledRules::new("t", &[danger])
        .compiled
        .expect("compiles");
    let mut terminal = terminal(2, 16);
    terminal
        .highlight_mut()
        .set_session_override(Some(Arc::new(compiled)));
    terminal.feed(b"ok ERROR");
    let mut ansi = [Rgb::new(9, 8, 7); 16];
    ansi[1] = Rgb::new(200, 10, 20);
    ansi[4] = Rgb::new(1, 2, 250);
    let profile = TerminalTheme {
        ansi: Some(ansi),
        ..TerminalTheme::default()
    };
    let high = TerminalTheme {
        ansi: Some([Rgb::new(255, 255, 0); 16]),
        high_contrast: true,
        ..TerminalTheme::default()
    };
    let painted = |terminal: &mut Terminal| {
        terminal.primitive(false);
        let shared = terminal.lock_shared();
        let cell = shared.frame.cell(0, 3).expect("E");
        (cell.fg, cell.bg)
    };

    let xterm = transitus_term::osc::Palette::default();
    let rgba = |slot| {
        let Rgb { r, g, b } = xterm.get(ColorSlot::Indexed(slot));
        [r, g, b, 0xff]
    };
    assert_eq!(
        painted(&mut terminal),
        (rgba(1), rgba(4)),
        "xterm red on blue"
    );

    terminal.set_theme_override(Some(profile));
    assert_eq!(
        painted(&mut terminal),
        ([200, 10, 20, 0xff], [1, 2, 250, 0xff]),
        "the colour profile's slots, with no change to the rule"
    );

    // A high-contrast app theme wins over the colour profile.
    let theme = terminal.effective_theme(high);
    let widget = TerminalWidget {
        terminal: &terminal,
        theme,
    };
    let message = widget.message(Kind::Sync(
        widget.sync_request(Rectangle::with_size(Size::ZERO), None),
    ));
    terminal.update(message);
    assert_eq!(
        painted(&mut terminal),
        ([255, 255, 0, 0xff], [255, 255, 0, 0xff])
    );
}

#[test]
fn highlight_and_selection_composite_over_unchanged_cells() {
    let mut terminal = terminal(2, 16);
    let profile = HighlightProfile::from_toml(
            "name = \"t\"\n[[rules]]\nname = \"err\"\npattern = 'ERROR'\nfg = \"#ff0000\"\nbg = \"#202020\"\n",
        )
        .expect("toml")
        .compile()
        .expect("compiles");
    terminal
        .highlight_mut()
        .set_default_profile(Some(Arc::new(profile)));
    terminal.feed(b"ok ERROR here");
    let before_text = terminal.parser.grid().row(0).expect("row").text();
    let before_attrs: Vec<_> = (0..16)
        .map(|c| terminal.parser.grid().row(0).expect("row").cell(c).attr())
        .collect();
    // Select "ERROR h" (columns 3..10), overlapping the highlight.
    terminal
        .parser_mut()
        .grid_mut()
        .set_selection(Some(Selection::new(Anchor::new(0, 3), Anchor::new(0, 10))));

    let primitive = terminal.primitive(false);
    let shared = terminal.lock_shared();
    let frame = &shared.frame;
    let m = shared.metrics.expect("built");
    let hex = |c: [u8; 4]| format!("{:02x}{:02x}{:02x}{:02x}", c[0], c[1], c[2], c[3]);
    let snapshot: Vec<String> = (0..9)
        .map(|col| {
            let cell = frame.cell(0, col).expect("cell");
            let ch = terminal.parser.grid().row(0).expect("row").grapheme(col);
            format!(
                "{}:{}/{}",
                ch.map_or(String::new(), |g| g.to_string()),
                hex(cell.fg),
                hex(cell.bg)
            )
        })
        .collect();
    assert_eq!(
        snapshot,
        [
            "o:e5e5e5ff/00000000",
            "k:e5e5e5ff/00000000",
            " :e5e5e5ff/00000000",
            "E:ff0000ff/202020ff",
            "R:ff0000ff/202020ff",
            "R:ff0000ff/202020ff",
            "O:ff0000ff/202020ff",
            "R:ff0000ff/202020ff",
            " :e5e5e5ff/00000000",
        ]
    );
    // The selection is one translucent quad over columns 3..10 of row 0, drawn after the
    // (highlighted) cells, then its opaque outline (left, right, top and bottom edges);
    // with the cursor hidden these are the only top quads.
    let (x, w) = (3.0 * f32::from(m.width), 7.0 * f32::from(m.width));
    let (h, t) = (
        f32::from(m.height),
        f32::from(m.underline_thickness).max(1.0),
    );
    let outline =
        overlay::selection_outline_color([0, 0, 0, 255], TerminalTheme::default().selection);
    let expected = [
        overlay::OverlayInstance::solid(x, 0.0, w, h, TerminalTheme::default().selection),
        overlay::OverlayInstance::solid(x, 0.0, t, h, outline),
        overlay::OverlayInstance::solid(x + w - t, 0.0, t, h, outline),
        overlay::OverlayInstance::solid(x, 0.0, w, t, outline),
        overlay::OverlayInstance::solid(x, h - t, w, t, outline),
    ];
    let mut packed = Vec::new();
    for quad in expected {
        quad.pack(&mut packed);
    }
    let underlay_bytes = overlay::OverlayInstance::STRIDE;
    assert_eq!(primitive.overlay.top, 5);
    assert_eq!(&primitive.overlay.bytes[underlay_bytes..], &packed[..]);

    // Neither overlay touched the grid.
    let row = terminal.parser.grid().row(0).expect("row");
    assert_eq!(row.text(), before_text);
    let after_attrs: Vec<_> = (0..16).map(|c| row.cell(c).attr()).collect();
    assert_eq!(after_attrs, before_attrs);
    assert_eq!(
        terminal.parser.grid().attrs().get(before_attrs[3]).fg,
        Color::Default
    );
}

#[test]
fn widget_sync_resizes_the_grid_and_reports_it() {
    let mut terminal = terminal(24, 80);
    let widget = TerminalWidget {
        terminal: &terminal,
        theme: TerminalTheme::default(),
    };
    let bounds = Rectangle::new(Point::new(10.0, 20.0), Size::new(400.0, 300.0));
    let request = widget.sync_request(bounds, Some(1.5));
    assert_eq!(request.scale, Some(1.5));
    assert_eq!(request.theme, Some(TerminalTheme::default()));
    let (rows, cols) = request.grid.expect("a new size");
    let message = widget.message(Kind::Sync(request));

    let event = terminal.update(message);
    assert_eq!(event, Some(Event::Resized { rows, cols }));
    assert_eq!(terminal.grid_size(), (rows, cols));
    assert_eq!(terminal.scale, 1.5);

    // Once adopted, the same bounds ask for nothing.
    let widget = TerminalWidget {
        terminal: &terminal,
        theme: TerminalTheme::default(),
    };
    assert!(widget.sync_request(bounds, Some(1.5)).is_empty());
}

#[test]
fn messages_for_another_terminal_are_ignored() {
    let mut a = terminal(4, 10);
    let b = terminal(4, 10);
    let widget = TerminalWidget {
        terminal: &b,
        theme: TerminalTheme::default(),
    };
    let message = widget.message(Kind::Sync(SyncRequest {
        grid: Some((2, 2)),
        ..SyncRequest::default()
    }));
    assert_eq!(a.update(message), None);
    assert_eq!(a.grid_size(), (4, 10));
}

#[test]
fn grid_fit_uses_whole_physical_cells_and_skips_minimized_widgets() {
    let fonts = Fonts::embedded();
    for scale in [1.0, 1.25, 1.5] {
        let m = fonts.with(|f| f.metrics(&TerminalFont::default(), scale));
        let pad = padding_px(scale);
        let gutter = gutter_px(scale);
        let (rows, cols) = fit_grid(Size::new(801.0, 403.0), scale, &m, pad, gutter).expect("fits");
        let used_w = cols as f32 * f32::from(m.width) + 2.0 * f32::from(pad) + f32::from(gutter);
        let used_h = rows as f32 * f32::from(m.height) + 2.0 * f32::from(pad);
        assert!(used_w <= 801.0 * scale && used_w + f32::from(m.width) > 801.0 * scale);
        assert!(used_h <= 403.0 * scale && used_h + f32::from(m.height) > 403.0 * scale);
    }
    let m = fonts.with(|f| f.metrics(&TerminalFont::default(), 1.0));
    assert_eq!(fit_grid(Size::new(0.0, 0.0), 1.0, &m, 4, 10), None);
    assert_eq!(fit_grid(Size::new(800.0, 5.0), 1.0, &m, 4, 10), None);
    assert_eq!(fit_grid(Size::new(f32::NAN, 100.0), 1.0, &m, 4, 10), None);
    // One cell wide still clamps to the grid minimum instead of looping on resize.
    let one_cell = Size::new(18.0 + f32::from(m.width) + 1.0, 100.0);
    let narrow = fit_grid(one_cell, 1.0, &m, 4, 10).expect("one column");
    assert_eq!(narrow.1, transitus_term::grid::MIN_COLS);
}

fn lines(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|n| format!("line {n}\r\n").into_bytes())
        .collect()
}

#[test]
fn scroll_metrics_follow_the_viewport_and_hide_without_history() {
    let mut terminal = terminal(10, 20);
    assert_eq!(terminal.scroll_metrics(), None, "no history yet");

    terminal.feed(&lines(50));
    let history = terminal.parser.scrollback().len() as u64;
    assert!(history > 0);
    assert_eq!(
        terminal.scroll_metrics(),
        Some(ScrollMetrics {
            history,
            rows: 10,
            top: history
        }),
        "following output the top is the live row"
    );

    terminal.scroll_display(-5);
    assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(history - 5));
    terminal.scroll_display(isize::MIN / 2);
    assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));

    terminal.feed(b"\x1b[?1049h");
    assert_eq!(terminal.scroll_metrics(), None, "hidden on the alt screen");
    terminal.feed(b"\x1b[?1049l");
    assert!(terminal.scroll_metrics().is_some());
}

#[test]
fn clearing_the_scrollback_drops_history_keeps_the_screen_and_follows_the_output() {
    let mut terminal = terminal(10, 20);
    terminal.feed(&lines(50));
    terminal.scroll_display(-5);
    let screen = |terminal: &Terminal| -> Vec<String> {
        (0..10)
            .map(|r| terminal.parser.grid().row(r).expect("row").text())
            .collect()
    };
    let before = screen(&terminal);
    assert!(terminal.scroll_metrics().is_some());

    terminal.clear_scrollback();
    assert!(terminal.parser.scrollback().is_empty());
    assert_eq!(terminal.scroll_metrics(), None, "no history to scroll");
    assert_eq!(screen(&terminal), before, "the visible screen stays");
    assert_eq!(terminal.scroll_anchor, None);
}

#[test]
fn scroll_metrics_keep_the_top_inside_the_history_while_old_rows_are_evicted() {
    let mut terminal = terminal(10, 20);
    terminal.set_scrollback(ScrollbackConfig::for_lines(20));
    terminal.feed(&lines(100));
    let metrics = terminal.scroll_metrics().expect("history");
    assert_eq!(metrics.history, 20);
    assert_eq!(metrics.top, 20);

    terminal.scroll_display(-8);
    let first = terminal.parser.scrollback().first_abs();
    let before = terminal.scroll_metrics().expect("history");
    assert_eq!(before.top, 12);

    terminal.feed(&lines(3));
    let evicted = terminal.parser.scrollback().first_abs() - first;
    assert_eq!(evicted, 3);
    let after = terminal.scroll_metrics().expect("history");
    assert!(after.top <= after.history);
    assert_eq!(after.top, before.top - evicted, "the anchored row moves up");

    terminal.feed(&lines(500));
    let evicted_all = terminal.scroll_metrics().expect("history");
    assert_eq!(
        evicted_all.top, 0,
        "an evicted anchor stays at the oldest row"
    );
}

#[test]
fn the_thumb_is_proportional_never_tiny_and_runs_the_whole_track() {
    let at = |top| ScrollMetrics {
        history: 90,
        rows: 10,
        top,
    };
    let (offset, len) = at(0).thumb(200.0, 24.0);
    assert_eq!(
        (offset, len),
        (0.0, 24.0),
        "10% of 200 is below the minimum"
    );
    let (offset, len) = at(90).thumb(1000.0, 24.0);
    assert_eq!((offset, len), (900.0, 100.0), "live sits at the end");
    assert_eq!(at(45).thumb(1000.0, 24.0), (450.0, 100.0));
    assert_eq!(at(0).thumb(1000.0, 24.0).0, 0.0);
    let (offset, len) = at(90).thumb(200.0, 24.0);
    assert_eq!(
        offset + len,
        200.0,
        "the minimum thumb still ends at the track end"
    );

    let tiny = at(45);
    assert_eq!(
        tiny.thumb(0.0, 24.0),
        (0.0, 0.0),
        "no track, no divide by zero"
    );
    assert_eq!(
        tiny.thumb(10.0, 24.0),
        (0.0, 10.0),
        "a thumb never exceeds the track"
    );
    assert_eq!(tiny.top_for(5.0, 0.0, 24.0), 0);
    assert_eq!(tiny.top_for(5.0, 10.0, 24.0), 0, "no room to travel");
}

#[test]
fn the_thumb_offset_maps_back_to_the_row_and_clamps_past_the_ends() {
    for (history, track) in [(1, 300.0), (90, 600.0), (100_000, 600.0), (3, 100.0)] {
        let metrics = |top| ScrollMetrics {
            history,
            rows: 10,
            top,
        };
        for top in [0, history / 3, history / 2, history - history / 7, history] {
            let (offset, _) = metrics(top).thumb(track, 24.0);
            let back = metrics(top).top_for(offset, track, 24.0);
            assert!(
                back.abs_diff(top) <= 1,
                "{history}: {top} came back as {back}"
            );
        }
        let any = metrics(0);
        assert_eq!(any.top_for(-50.0, track, 24.0), 0);
        assert_eq!(any.top_for(track * 2.0, track, 24.0), history);
    }

    let huge = ScrollMetrics {
        history: u64::from(u32::MAX),
        rows: u64::from(u32::MAX),
        top: u64::from(u32::MAX),
    };
    let (offset, len) = huge.thumb(600.0, 24.0);
    assert!(offset >= 0.0 && offset + len <= 600.0 + 1e-3);
    assert_eq!(huge.top_for(f32::MAX, 600.0, 24.0), u64::from(u32::MAX));
    let enormous = ScrollMetrics {
        history: u64::MAX,
        rows: u64::MAX,
        top: u64::MAX,
    };
    assert!(enormous.thumb(600.0, 24.0).1 <= 600.0);
}

#[test]
fn scroll_to_sets_the_anchor_follows_at_the_end_and_clamps() {
    let mut terminal = terminal(10, 20);
    terminal.feed(&lines(100));
    let history = terminal.parser.scrollback().len() as u64;
    let first = terminal.parser.scrollback().first_abs();

    terminal.scroll_to(0);
    assert_eq!(terminal.top_abs(), first);
    assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));
    terminal.scroll_to(7);
    assert_eq!(terminal.scroll_anchor, Some(first + 7));

    terminal.scroll_to(history);
    assert_eq!(terminal.scroll_anchor, None, "the live row follows output");
    terminal.scroll_to(3);
    terminal.scroll_to(u64::MAX);
    assert_eq!(terminal.scroll_anchor, None, "out of range clamps to live");
    terminal.scroll_to(0);
    terminal.scroll_to(history + 10);
    assert_eq!(terminal.top_abs(), terminal.live_abs());

    terminal.feed(b"\x1b[?1049h");
    let generation = terminal.generation;
    terminal.scroll_to(0);
    assert_eq!(
        terminal.generation, generation,
        "no history on the alt screen"
    );
}

#[test]
fn a_scroll_to_message_moves_the_viewport_and_redraws() {
    let mut terminal = terminal(10, 20);
    terminal.feed(&lines(100));
    let generation = terminal.generation;

    send(&mut terminal, Kind::ScrollTo(0));
    assert!(terminal.generation > generation);
    assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));
    let generation = terminal.generation;
    send(&mut terminal, Kind::ScrollTo(0));
    assert_eq!(terminal.generation, generation, "already there");
}

#[test]
fn scroll_to_shows_the_first_history_row_follows_live_and_clearing_hides_the_bar() {
    let mut terminal = terminal(10, 20);
    terminal.feed(&lines(100));
    let history = terminal.parser.scrollback().len() as u64;
    let first = terminal.parser.scrollback().first_abs();

    send(&mut terminal, Kind::ScrollTo(0));
    terminal.ensure_frame();
    assert_eq!(terminal.lock_shared().frame.top_abs, first);
    assert_eq!(terminal.scroll_metrics().map(|m| m.top), Some(0));

    send(&mut terminal, Kind::ScrollTo(history));
    terminal.ensure_frame();
    assert_eq!(terminal.lock_shared().frame.top_abs, terminal.live_abs());
    assert_eq!(terminal.scroll_anchor, None);

    send(&mut terminal, Kind::ScrollTo(3));
    send(&mut terminal, Kind::ClearScrollback);
    assert_eq!(terminal.scroll_metrics(), None);
}

#[test]
fn the_scrollbar_gutter_is_taken_from_the_width_before_whole_cells_are_counted() {
    let fonts = Fonts::embedded();
    for scale in [1.0, 1.25, 1.5] {
        let m = fonts.with(|f| f.metrics(&TerminalFont::default(), scale));
        let (pad, gutter) = (padding_px(scale), gutter_px(scale));
        assert_eq!(gutter, (SCROLLBAR_GUTTER * scale).round() as u16);
        let cells = 40.0 * f32::from(m.width);
        let exact = (cells + 2.0 * f32::from(pad) + f32::from(gutter)) / scale;
        let cols = |width: f32| fit_grid(Size::new(width, 400.0), scale, &m, pad, gutter);
        assert_eq!(cols(exact).map(|dims| dims.1), Some(40), "{scale}");
        assert_eq!(
            cols(exact - 1.0 / scale).map(|dims| dims.1),
            Some(39),
            "one pixel less loses a column at {scale}"
        );
        let without = fit_grid(Size::new(exact, 400.0), scale, &m, pad, 0).expect("fits");
        assert!(without.1 >= 40, "{scale}");
    }
}

#[test]
fn hover_reports_the_stored_uri_not_the_link_text() {
    let mut terminal = terminal(2, 40);
    terminal.feed(b"\x1b]8;;https://evil.example/\x1b\\https://good.example\x1b]8;;\x1b\\");
    terminal.ensure_frame();
    let m = terminal.lock_shared().metrics.expect("built");
    let pad = f32::from(padding_px(1.0));
    let inside = Point::new(
        pad + 3.5 * f32::from(m.width),
        pad + 0.5 * f32::from(m.height),
    );

    let link = terminal.link_at(inside).expect("a link");
    assert_eq!(link.uri, "https://evil.example/");
    let outside = Point::new(
        pad + 30.5 * f32::from(m.width),
        pad + 0.5 * f32::from(m.height),
    );
    assert_eq!(terminal.link_at(outside), None);

    let widget = TerminalWidget {
        terminal: &terminal,
        theme: TerminalTheme::default(),
    };
    let message = widget.message(Kind::Hover(Some(link)));
    terminal.update(message);
    assert_eq!(
        terminal.hovered_link().map(|l| l.uri.as_str()),
        Some("https://evil.example/")
    );
    let label = strings::terminal_link_target(&overlay::display_uri(
        &terminal.hovered_link().expect("hovered").uri,
    ));
    assert!(label.contains("https://evil.example/") && !label.contains("good"));
    drop(terminal.view(TerminalTheme::default()));
}

#[test]
fn hidden_cursor_draws_no_cursor_quads() {
    let mut terminal = terminal(2, 10);
    terminal.feed(b"ab");
    let visible = terminal.primitive(true);
    assert_eq!(
        visible.overlay.top, 1,
        "steady block cursor over an empty cell"
    );
    terminal.feed(b"\x1b[?25l");
    let hidden = terminal.primitive(true);
    assert_eq!(hidden.overlay.top, 0);
}

#[test]
fn synchronized_output_holds_the_previous_frame() {
    let mut terminal = terminal(2, 10);
    terminal.feed(b"one");
    terminal.ensure_frame();
    terminal.feed(b"\x1b[?2026h two");
    terminal.ensure_frame();
    assert_eq!(
        terminal.render_stats().builds,
        1,
        "held while the host is mid-update"
    );
    assert!(terminal.wants_redraw());
    terminal.feed(b"\x1b[?2026l");
    terminal.ensure_frame();
    assert_eq!(terminal.render_stats().builds, 2);
}

#[test]
fn scrolling_back_renders_history_rows() {
    let mut terminal = terminal(2, 10);
    terminal.feed(b"l1\r\nl2\r\nl3\r\nl4");
    terminal.scroll_display(-2);
    terminal.ensure_frame();
    {
        let shared = terminal.lock_shared();
        assert!(!shared.frame.cell(0, 1).expect("cell").glyph.is_empty());
        assert_eq!(shared.frame.top_abs, 0);
    }
    terminal.scroll_display(5);
    assert_eq!(
        terminal.top_abs(),
        2,
        "scrolling past the end follows the output again"
    );
}

#[test]
fn a_scale_change_resets_the_atlas_and_rebuilds() {
    let mut terminal = terminal(2, 10);
    terminal.feed(b"abc");
    terminal.ensure_frame();
    let epoch = terminal.render.borrow().atlas.epoch();
    let before = terminal.lock_shared().metrics.expect("built");

    terminal.scale = 1.5;
    terminal.ensure_frame();
    let after = terminal.lock_shared().metrics.expect("rebuilt");
    assert!(after.height > before.height);
    assert!(terminal.render.borrow().atlas.epoch() > epoch);
    assert_eq!(
        terminal.lock_shared().atlas.epoch,
        terminal.render.borrow().atlas.epoch()
    );
}

#[test]
fn a_family_change_resets_the_atlas_and_rebuilds() {
    let mut terminal = terminal(2, 10);
    terminal
        .fonts
        .with(|f| f.add_alias_family("Test Mono", true));
    terminal.feed(b"abc");
    terminal.ensure_frame();
    let epoch = terminal.render.borrow().atlas.epoch();
    let before = terminal.lock_shared().metrics.expect("built");

    terminal.set_font(TerminalFont {
        family: "Test Mono".to_owned(),
        ..TerminalFont::default()
    });
    terminal.ensure_frame();
    let after = terminal.lock_shared().metrics.expect("rebuilt");
    assert_ne!(after.family, before.family);
    assert_eq!((after.width, after.height), (before.width, before.height));
    assert!(terminal.render.borrow().atlas.epoch() > epoch);
    assert_eq!(
        terminal.lock_shared().atlas.epoch,
        terminal.render.borrow().atlas.epoch()
    );
}

#[test]
fn set_font_changes_the_cell_size_and_the_grid_refits_without_losing_scrollback() {
    let mut terminal = terminal(10, 40);
    for n in 0..30 {
        terminal.feed(format!("line {n}\r\n").as_bytes());
    }
    let window = Size::new(400.0, 300.0);
    let (rows, cols) = terminal.fit(window, 1.0).expect("fits");
    terminal.resize(rows, cols);
    let history = terminal.scroll_metrics().expect("history").history;
    let before = terminal.measure(1.0);

    terminal.set_font(TerminalFont {
        size: 20.0,
        line_height: 1.2,
        letter_spacing: 1.0,
        ..TerminalFont::default()
    });
    let after = terminal.measure(1.0);
    assert!(after.width > before.width && after.height > before.height);
    let (new_rows, new_cols) = terminal.fit(window, 1.0).expect("fits");
    assert!(new_rows < rows && new_cols < cols, "fewer, larger cells");
    terminal.resize(new_rows, new_cols);
    assert_eq!(terminal.grid_size(), (new_rows, new_cols));
    let kept = terminal.scroll_metrics().map_or(0, |m| m.history);
    assert!(
        kept + new_rows as u64 >= history + rows as u64,
        "every row is still held, as history or on screen"
    );
}

fn zooming(percent: f32, min: f32, max: f32) -> Terminal {
    let mut terminal = terminal(10, 40);
    terminal.set_mouse_settings(&MouseSettings {
        zoom_percent_per_notch: percent,
        zoom_min_px: min,
        zoom_max_px: max,
        ..MouseSettings::default()
    });
    terminal
}

#[test]
fn a_zoom_notch_is_the_configured_percent_of_the_size_and_at_least_a_pixel() {
    let mut terminal = zooming(50.0, 6.0, 72.0);
    assert_eq!(terminal.font().size, 14.0);
    send(&mut terminal, Kind::Zoom { steps: 1 });
    assert_eq!(terminal.font().size, 21.0);
    send(&mut terminal, Kind::Zoom { steps: -2 });
    assert_eq!(
        terminal.font().size,
        6.0,
        "21 - 11, then 10 - 5 held at the minimum"
    );

    let mut small = zooming(1.0, 6.0, 72.0);
    send(&mut small, Kind::Zoom { steps: 1 });
    assert_eq!(
        small.font().size,
        15.0,
        "one percent of 14 px is still a pixel"
    );
}

#[test]
fn the_zoom_stops_at_the_configured_limits() {
    let mut terminal = zooming(10.0, 10.0, 18.0);
    send(&mut terminal, Kind::Zoom { steps: 50 });
    assert_eq!(terminal.font().size, 18.0);
    send(&mut terminal, Kind::Zoom { steps: -50 });
    assert_eq!(terminal.font().size, 10.0);
}

#[test]
fn a_zoom_changes_the_cell_size_and_the_grid_refits() {
    let mut terminal = zooming(10.0, 6.0, 72.0);
    let window = Size::new(400.0, 300.0);
    let (rows, cols) = terminal.fit(window, 1.0).expect("fits");
    send(&mut terminal, Kind::Zoom { steps: 3 });
    let (zoomed_rows, zoomed_cols) = terminal.fit(window, 1.0).expect("fits");
    assert!(
        zoomed_rows < rows && zoomed_cols < cols,
        "fewer, larger cells"
    );
}

#[test]
fn a_zoom_reset_returns_to_the_configured_size_and_a_new_configured_size_keeps_the_zoom() {
    let mut terminal = zooming(10.0, 6.0, 72.0);
    send(&mut terminal, Kind::Zoom { steps: 2 });
    assert_eq!(terminal.zoom(), Some(terminal.font().size));

    terminal.set_font(TerminalFont {
        size: 20.0,
        ..TerminalFont::default()
    });
    assert_eq!(
        terminal.font().size,
        17.0,
        "the zoom stays over a new configured size"
    );

    send(&mut terminal, Kind::ZoomReset);
    assert_eq!((terminal.font().size, terminal.zoom()), (20.0, None));
}

#[test]
fn a_font_equal_to_the_current_one_changes_nothing() {
    let mut terminal = terminal(2, 10);
    terminal.ensure_frame();
    let generation = terminal.generation;
    terminal.set_font(TerminalFont::default());
    assert_eq!(terminal.generation, generation);
}

#[test]
fn bold_is_bright_maps_ansi_colors_and_the_weight_switch_drops_the_bold_glyphs() {
    let build = |font: TerminalFont| {
        let mut terminal = terminal(1, 10);
        terminal.set_font(font);
        terminal.feed(b"\x1b[1;31mA\x1b[0m\x1b[1;38;5;1mB\x1b[0m\x1b[1;91mC");
        terminal.ensure_frame();
        let shared = terminal.lock_shared();
        shared.frame.cells[..3].to_vec()
    };
    let plain = build(TerminalFont::default());
    let bright = build(TerminalFont {
        bold_is_bright: true,
        ..TerminalFont::default()
    });
    assert_ne!(plain[0].fg, bright[0].fg, "bold red takes bright red");
    assert_eq!(bright[0].fg, bright[2].fg, "and equals SGR 91");
    assert_eq!(bright[1].fg, bright[2].fg, "also through an indexed color");
    assert_eq!(plain[2].fg, bright[2].fg, "already bright colors stay");

    let glyphs = |font: TerminalFont| {
        let mut terminal = terminal(1, 10);
        terminal.set_font(font);
        terminal.feed(b"A\x1b[1mA");
        terminal.ensure_frame();
        let shared = terminal.lock_shared();
        (shared.frame.cells[0].glyph, shared.frame.cells[1].glyph)
    };
    let (regular, bold) = glyphs(TerminalFont::default());
    assert_ne!(regular, bold, "bold text has its own glyph");
    let (regular, bold) = glyphs(TerminalFont {
        bold_uses_bold_weight: false,
        ..TerminalFont::default()
    });
    assert_eq!(regular, bold, "bold text shares the regular glyph");
}

#[test]
fn dropping_a_terminal_releases_its_gpu_token() {
    let terminal = terminal(2, 10);
    let primitive = terminal.primitive(true);
    assert!(primitive.token.upgrade().is_some());
    drop(terminal);
    assert!(
        primitive.token.upgrade().is_none(),
        "pipeline trim frees its GPU resources"
    );
}

#[test]
fn theme_changes_reach_the_palette_base() {
    let mut terminal = terminal(2, 10);
    let theme = TerminalTheme {
        background: Rgb::new(1, 2, 3),
        ..TerminalTheme::default()
    };
    let widget = TerminalWidget {
        terminal: &terminal,
        theme,
    };
    let message = widget.message(Kind::Sync(SyncRequest {
        theme: Some(theme),
        ..SyncRequest::default()
    }));
    terminal.update(message);
    assert_eq!(
        terminal.parser.palette().get(ColorSlot::Background),
        Rgb::new(1, 2, 3)
    );
    terminal.ensure_frame();
    assert_eq!(terminal.lock_shared().underlay, [1, 2, 3, 255]);
}

#[test]
fn a_theme_override_survives_app_theme_syncs_except_a_high_contrast_one() {
    let mut terminal = terminal(2, 10);
    let profile = TerminalTheme {
        background: Rgb::new(1, 2, 3),
        ansi: Some([Rgb::new(9, 8, 7); 16]),
        ..TerminalTheme::default()
    };
    let app = TerminalTheme {
        background: Rgb::new(40, 40, 40),
        ..TerminalTheme::default()
    };
    let high = TerminalTheme {
        background: Rgb::new(0, 0, 0),
        ansi: Some([Rgb::new(255, 255, 255); 16]),
        high_contrast: true,
        ..TerminalTheme::default()
    };
    terminal.set_theme_override(Some(profile));
    let sync = |terminal: &mut Terminal, app: TerminalTheme| {
        let theme = terminal.effective_theme(app);
        let widget = TerminalWidget {
            terminal: &*terminal,
            theme,
        };
        let request = widget.sync_request(Rectangle::with_size(Size::ZERO), None);
        let message = widget.message(Kind::Sync(request));
        terminal.update(message);
    };
    let seen = |terminal: &Terminal| {
        let palette = terminal.parser.palette();
        (
            palette.get(ColorSlot::Background),
            palette.get(ColorSlot::Indexed(1)),
        )
    };

    sync(&mut terminal, app);
    assert_eq!(seen(&terminal), (Rgb::new(1, 2, 3), Rgb::new(9, 8, 7)));

    sync(&mut terminal, high);
    assert_eq!(
        seen(&terminal),
        (Rgb::new(0, 0, 0), Rgb::new(255, 255, 255))
    );

    sync(&mut terminal, app);
    assert_eq!(seen(&terminal), (Rgb::new(1, 2, 3), Rgb::new(9, 8, 7)));

    terminal.set_theme_override(None);
    sync(&mut terminal, app);
    assert_eq!(seen(&terminal).0, Rgb::new(40, 40, 40));
}

#[test]
fn a_theme_with_ansi_colors_reaches_the_palette_and_leaving_it_restores_xterm() {
    let mut terminal = terminal(2, 10);
    let sync = |terminal: &mut Terminal, theme: TerminalTheme| {
        let widget = TerminalWidget {
            terminal: &*terminal,
            theme,
        };
        let message = widget.message(Kind::Sync(SyncRequest {
            theme: Some(theme),
            ..SyncRequest::default()
        }));
        terminal.update(message);
    };
    let ansi = |terminal: &Terminal, n: u8| terminal.parser.palette().get(ColorSlot::Indexed(n));
    let xterm_red = ansi(&terminal, 1);
    let custom = TerminalTheme {
        ansi: Some([Rgb::new(9, 8, 7); 16]),
        ..TerminalTheme::default()
    };

    sync(&mut terminal, custom);
    assert!((0..16).all(|n| ansi(&terminal, n) == Rgb::new(9, 8, 7)));
    assert_eq!(
        ansi(&terminal, 16),
        Rgb::new(0, 0, 0),
        "the cube is not touched"
    );

    sync(&mut terminal, TerminalTheme::default());
    assert_eq!(ansi(&terminal, 1), xterm_red);
    assert_eq!(ansi(&terminal, 15), Rgb::new(255, 255, 255));
}

#[test]
fn the_shader_is_valid_wgsl() {
    use iced::wgpu::naga;
    let module = naga::front::wgsl::parse_str(include_str!("shader.wgsl")).expect("parses");
    naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::empty(),
    )
    .validate(&module)
    .expect("validates");
}

#[test]
fn the_demo_stream_renders() {
    let mut terminal = terminal(24, 80);
    terminal.feed(&demo::stream());
    terminal.ensure_frame();
    assert!(!terminal.lock_shared().frame.link_table.is_empty());
    assert_eq!(terminal.render_stats().glyphs_dropped, 0);
}

use super::clipboard::{PASTE_CHUNK_BYTES, PASTE_END, PASTE_START};
use super::input::PointerInput;
use transitus_term::gate::{ClipboardRead, ClipboardWrite, Query};
use transitus_term::osc::Hyperlink as Link;

/// Records what the terminal sends to the host; `room` caps what one chunk may take.
#[derive(Clone, Default)]
struct Recorder {
    bytes: Arc<Mutex<Vec<u8>>>,
    room: Option<usize>,
}

impl Recorder {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes.lock().expect("lock"))
    }
}

impl InputSink for Recorder {
    fn send(&mut self, bytes: &[u8]) {
        self.bytes.lock().expect("lock").extend_from_slice(bytes);
    }

    fn room(&self) -> usize {
        self.room.unwrap_or(usize::MAX)
    }
}

impl ReplyChannel for Recorder {
    fn send(&mut self, bytes: &[u8]) {
        self.bytes.lock().expect("lock").extend_from_slice(bytes);
    }
}

#[derive(Clone, Default)]
struct Opened(Arc<Mutex<Vec<String>>>);

impl LinkOpener for Opened {
    fn open(&mut self, uri: &str) -> std::io::Result<()> {
        self.0.lock().expect("lock").push(uri.to_owned());
        Ok(())
    }
}

fn wired(rows: usize, cols: usize, gate: Box<dyn SecurityGate>) -> (Terminal, Recorder) {
    let mut terminal = deterministic(Terminal::with_fonts(
        TerminalConfig {
            rows,
            cols,
            ..TerminalConfig::default()
        },
        gate,
        Box::new(NullReply),
        Fonts::embedded(),
    ));
    let sink = Recorder::default();
    terminal.set_input_sink(Box::new(sink.clone()));
    (terminal, sink)
}

fn send(terminal: &mut Terminal, kind: Kind) -> Option<Event> {
    let message = Message {
        id: terminal.id,
        kind,
    };
    terminal.update(message)
}

fn click(terminal: &mut Terminal, action: MouseAction, row: usize, col: usize, clicks: u8) {
    click_with(terminal, action, row, col, clicks, Mods::NONE);
}

fn click_with(
    terminal: &mut Terminal,
    action: MouseAction,
    row: usize,
    col: usize,
    clicks: u8,
    mods: Mods,
) {
    let input = PointerInput {
        action,
        clicks,
        cell: PointerCell {
            row,
            col,
            boundary: col,
        },
        mods,
    };
    send(terminal, Kind::Pointer(input));
}

#[test]
fn a_word_selection_survives_resize_and_reflow() {
    let (mut terminal, _) = wired(4, 20, Box::new(EscapePolicy::default()));
    // "target" wraps across rows 0 and 1 at 20 columns.
    terminal.feed(b"alpha beta gamma tar");
    terminal.feed(b"get delta");

    // A triple click takes the whole soft-wrapped line; copy-on-select also fills the
    // clipboard.
    terminal.set_input_config(InputConfig {
        copy_on_select: true,
        ..InputConfig::default()
    });
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        1,
        1,
        3,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        1,
        1,
        1,
    );
    let kinds: Vec<_> = terminal
        .take_clipboard_writes()
        .into_iter()
        .map(|w| (w.kind, w.text))
        .collect();
    let line = "alpha beta gamma target delta".to_owned();
    assert_eq!(
        kinds,
        [
            (ClipboardKind::Standard, line.clone()),
            (ClipboardKind::Primary, line)
        ]
    );
    terminal.set_input_config(InputConfig {
        copy_on_select: false,
        ..InputConfig::default()
    });

    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        18,
        2,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        0,
        18,
        1,
    );
    assert_eq!(terminal.selection_text().as_deref(), Some("target"));
    let writes = terminal.take_clipboard_writes();
    assert_eq!(
        writes,
        [PendingWrite {
            kind: ClipboardKind::Primary,
            text: "target".to_owned()
        }],
        "a finished selection becomes the primary selection only"
    );

    // Narrower, then wider: the anchors follow the text through both reflows.
    for cols in [7, 33] {
        send(
            &mut terminal,
            Kind::Sync(SyncRequest {
                grid: Some((4, cols)),
                ..SyncRequest::default()
            }),
        );
        while terminal.reflow_pending() {
            terminal.parser.reflow_step(REFLOW_STEP_ROWS);
        }
        assert_eq!(
            terminal.selection_text().as_deref(),
            Some("target"),
            "at {cols} columns"
        );
    }
}

#[test]
fn a_block_selection_copies_columns_and_is_cleared_by_a_resize() {
    let (mut terminal, _) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"abcdef\r\n123456\r\nABCDEF");
    let alt = Mods {
        alt: true,
        ..Mods::NONE
    };
    click_with(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        1,
        1,
        alt,
    );
    click_with(
        &mut terminal,
        MouseAction::Motion(Some(MouseButton::Left)),
        2,
        4,
        1,
        alt,
    );
    click_with(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        2,
        4,
        1,
        alt,
    );
    assert_eq!(terminal.selection_text().as_deref(), Some("bcd\n234\nBCD"));
    send(&mut terminal, Kind::Copy);
    let texts: Vec<_> = terminal
        .take_clipboard_writes()
        .into_iter()
        .map(|w| (w.kind, w.text))
        .collect();
    assert_eq!(
        texts.last(),
        Some(&(ClipboardKind::Standard, "bcd\n234\nBCD".to_owned()))
    );
    send(
        &mut terminal,
        Kind::Sync(SyncRequest {
            grid: Some((4, 10)),
            ..SyncRequest::default()
        }),
    );
    assert_eq!(terminal.selection_text(), None);
}

const REVIEWED: &str = "echo a\necho b\x1b[201~; rm -rf ~\n";

#[test]
fn a_multiline_paste_waits_for_review_and_sends_nothing() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?2004h");
    send(&mut terminal, Kind::Paste(REVIEWED.to_owned()));

    assert!(sink.take().is_empty(), "nothing is sent before the review");
    let paste = terminal.pending_paste().expect("waiting for review");
    assert!(paste.is_bracketed());
    assert_eq!(paste.lines(), 2);
    assert!(
        terminal.prompt().is_none(),
        "the app asks, not the terminal"
    );

    // One review at a time: a second paste does not replace the first.
    send(&mut terminal, Kind::Paste("other\nlines".to_owned()));
    assert_eq!(
        terminal.pending_paste().map(PreparedPaste::text),
        Some("echo a\recho b[201~; rm -rf ~\r")
    );
    assert!(sink.take().is_empty());
}

#[test]
fn resolving_with_the_original_text_sends_exactly_what_was_pasted() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?2004h");
    send(&mut terminal, Kind::Paste(REVIEWED.to_owned()));
    let original = terminal
        .pending_paste()
        .map(|paste| paste.text().to_owned());

    terminal.resolve_paste(original);

    assert_eq!(
        sink.take(),
        b"\x1b[200~echo a\recho b[201~; rm -rf ~\r\x1b[201~".to_vec()
    );
    assert!(terminal.pending_paste().is_none());
}

#[test]
fn resolving_with_edited_text_sends_the_edit_sanitised() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?2004h");
    send(&mut terminal, Kind::Paste("one\ntwo\n".to_owned()));

    terminal.resolve_paste(Some("ls\r\n\x1b[201~echo\t\u{7}ok\x1b".to_owned()));

    assert_eq!(
        sink.take(),
        b"\x1b[200~ls\r[201~echo\tok\x1b[201~".to_vec(),
        "line breaks are CR, ESC and controls are gone, the markers are ours"
    );

    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
    terminal.resolve_paste(Some(String::new()));
    assert!(sink.take().is_empty(), "an emptied edit sends nothing");
    assert!(terminal.pending_paste().is_none());
}

#[test]
fn an_edit_over_the_size_limit_is_refused_with_a_notice() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));

    terminal.resolve_paste(Some("x".repeat(clipboard::MAX_PASTE_BYTES + 1)));

    assert!(sink.take().is_empty());
    assert!(matches!(
        terminal.prompt(),
        Some(Prompt::PasteTooLarge { .. })
    ));
}

#[test]
fn resolving_none_sends_nothing() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));

    terminal.resolve_paste(None);

    assert!(sink.take().is_empty());
    assert!(terminal.pending_paste().is_none());
    terminal.resolve_paste(Some("late".to_owned()));
    assert!(sink.take().is_empty(), "nothing is waiting any more");
}

#[test]
fn a_single_line_paste_and_a_disabled_setting_send_at_once() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));

    // A single line goes straight out; without DECSET 2004 it is not wrapped.
    send(&mut terminal, Kind::Paste("uname -a".to_owned()));
    assert_eq!(sink.take(), b"uname -a".to_vec());
    assert!(terminal.pending_paste().is_none());

    terminal.set_input_config(InputConfig {
        confirm_multiline_paste: false,
        ..InputConfig::default()
    });
    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
    assert_eq!(sink.take(), b"one\rtwo".to_vec());
    assert!(terminal.pending_paste().is_none());
}

#[test]
fn a_review_resolved_after_bracketed_mode_changed_uses_the_mode_now() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?2004h");
    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
    assert!(
        terminal
            .pending_paste()
            .is_some_and(PreparedPaste::is_bracketed)
    );

    terminal.feed(b"\x1b[?2004l");
    terminal.resolve_paste(Some("one\ntwo".to_owned()));
    assert_eq!(sink.take(), b"one\rtwo".to_vec(), "not wrapped any more");

    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
    assert!(
        terminal
            .pending_paste()
            .is_some_and(|paste| !paste.is_bracketed())
    );
    terminal.feed(b"\x1b[?2004h");
    terminal.resolve_paste(Some("one\ntwo".to_owned()));
    assert_eq!(sink.take(), b"\x1b[200~one\rtwo\x1b[201~".to_vec());
}

#[test]
fn cancelling_a_large_paste_stops_it_and_ends_bracketed_mode() {
    let (mut terminal, mut sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    sink.room = Some(PASTE_CHUNK_BYTES);
    terminal.set_input_sink(Box::new(sink.clone()));
    terminal.feed(b"\x1b[?2004h");
    let text = "x".repeat(20 * PASTE_CHUNK_BYTES);
    send(&mut terminal, Kind::Paste(text.clone()));
    let first = sink.take();
    assert_eq!(first.len(), PASTE_CHUNK_BYTES, "one chunk right away");
    assert!(first.starts_with(PASTE_START));
    send(&mut terminal, Kind::PasteTick);
    assert_eq!(sink.take().len(), PASTE_CHUNK_BYTES);
    assert_eq!(
        terminal.paste_progress(),
        Some((2 * PASTE_CHUNK_BYTES, text.len() + 12))
    );
    drop(terminal.view(TerminalTheme::default()));

    // Typed during the paste: held back, not interleaved.
    send(&mut terminal, Kind::Input(b"q".to_vec()));
    assert!(sink.take().is_empty());

    send(&mut terminal, Kind::CancelPaste);
    assert_eq!(
        sink.take(),
        [PASTE_END, b"q"].concat(),
        "the end marker, then the held-back key"
    );
    assert_eq!(terminal.paste_progress(), None);
    send(&mut terminal, Kind::PasteTick);
    assert!(sink.take().is_empty(), "no bytes after the cancel");
    send(&mut terminal, Kind::Input(b"ls\r".to_vec()));
    assert_eq!(sink.take(), b"ls\r".to_vec(), "the session is usable again");

    // A paste that runs to the end sends every byte exactly once.
    send(&mut terminal, Kind::Paste(text.clone()));
    let mut all = sink.take();
    while terminal.paste_progress().is_some() {
        send(&mut terminal, Kind::PasteTick);
        all.extend(sink.take());
    }
    assert_eq!(all, [PASTE_START, text.as_bytes(), PASTE_END].concat());
}

#[test]
fn a_paste_pauses_behind_a_modal_dialog_and_resumes_with_identical_bytes() {
    let (mut terminal, mut sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    sink.room = Some(PASTE_CHUNK_BYTES);
    terminal.set_input_sink(Box::new(sink.clone()));
    terminal.feed(b"\x1b[?2004h");
    let text = "x".repeat(5 * PASTE_CHUNK_BYTES);
    send(&mut terminal, Kind::Paste(text.clone()));
    let mut all = sink.take();
    assert_eq!(all.len(), PASTE_CHUNK_BYTES);

    terminal.set_modal(true);
    for _ in 0..3 {
        send(&mut terminal, Kind::PasteTick);
    }
    assert!(sink.take().is_empty(), "nothing is typed behind the dialog");
    assert_eq!(
        terminal.paste_progress().map(|(sent, _)| sent),
        Some(PASTE_CHUNK_BYTES)
    );
    drop(terminal.view(TerminalTheme::default()));
    // Typed meanwhile (by a sender, not the keyboard) still waits behind the paste.
    send(&mut terminal, Kind::Input(b"q".to_vec()));
    assert!(sink.take().is_empty());

    terminal.set_modal(false);
    all.extend(sink.take());
    while terminal.paste_progress().is_some() {
        send(&mut terminal, Kind::PasteTick);
        all.extend(sink.take());
    }
    assert_eq!(
        all,
        [PASTE_START, text.as_bytes(), PASTE_END, b"q"].concat(),
        "every byte once, in order, the held key last"
    );
}

#[test]
fn a_paste_started_under_a_modal_dialog_waits_for_it() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.set_input_sink(Box::new(sink.clone()));
    terminal.set_modal(true);
    terminal.paste("one line");
    assert!(sink.take().is_empty());
    assert!(terminal.paste_progress().is_some());

    terminal.set_modal(false);
    assert_eq!(sink.take(), b"one line".to_vec());
    assert_eq!(terminal.paste_progress(), None);
}

#[test]
fn osc52_writes_follow_the_gate_verdict_and_confirm_shows_the_data() {
    use transitus_core::settings::Osc52Policy;

    let (mut prompt, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Prompt)));
    // "hello" in base64, clipboard and primary targets.
    prompt.feed(b"\x1b]52;cp;aGVsbG8=\x07");
    assert!(
        prompt.take_clipboard_writes().is_empty(),
        "not before the user accepts"
    );
    assert_eq!(
        prompt.prompt(),
        Some(&Prompt::ClipboardWrite {
            kinds: vec![ClipboardKind::Standard, ClipboardKind::Primary],
            targets: "cp".to_owned(),
            text: "hello".to_owned(),
        })
    );
    drop(prompt.view(TerminalTheme::default()));
    send(&mut prompt, Kind::Prompt(true));
    let written: Vec<_> = prompt
        .take_clipboard_writes()
        .into_iter()
        .map(|w| (w.kind, w.text))
        .collect();
    assert_eq!(
        written,
        [
            (ClipboardKind::Standard, "hello".to_owned()),
            (ClipboardKind::Primary, "hello".to_owned())
        ]
    );
    prompt.feed(b"\x1b]52;c;aGVsbG8=\x07");
    send(&mut prompt, Kind::Prompt(false));
    assert!(prompt.take_clipboard_writes().is_empty(), "declined");

    let (mut allow, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Allow)));
    allow.feed(b"\x1b]52;c;aGVsbG8=\x07\x07");
    assert!(allow.prompt().is_none());
    assert_eq!(
        allow.take_clipboard_writes(),
        [PendingWrite {
            kind: ClipboardKind::Standard,
            text: "hello".to_owned()
        }]
    );
    assert_eq!(allow.drain_events().collect::<Vec<_>>(), [TermEvent::Bell]);

    let (mut deny, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Deny)));
    deny.feed(b"\x1b]52;c;aGVsbG8=\x07");
    assert!(deny.prompt().is_none() && deny.take_clipboard_writes().is_empty());
}

#[test]
fn osc52_allow_confirms_a_multi_line_write() {
    use transitus_core::settings::Osc52Policy;

    let (mut terminal, _) = wired(2, 20, Box::new(EscapePolicy::new(Osc52Policy::Allow)));
    // "a\nb" in base64.
    terminal.feed(b"\x1b]52;c;YQpi\x07");
    assert!(terminal.take_clipboard_writes().is_empty());
    assert!(matches!(
        terminal.prompt(),
        Some(Prompt::ClipboardWrite { text, .. }) if text == "a\nb"
    ));
}

#[test]
fn osc52_writes_from_an_unfocused_terminal_are_dropped() {
    use transitus_core::settings::Osc52Policy;

    for policy in [Osc52Policy::Allow, Osc52Policy::Prompt] {
        let (mut terminal, _) = wired(2, 20, Box::new(EscapePolicy::new(policy)));
        terminal.set_focused(false);
        terminal.feed(b"\x1b]52;c;aGVsbG8=\x07");
        assert!(terminal.prompt().is_none(), "{policy:?}");
        assert!(terminal.take_clipboard_writes().is_empty(), "{policy:?}");

        terminal.set_focused(true);
        terminal.feed(b"\x1b]52;c;aGVsbG8=\x07");
        assert!(
            terminal.prompt().is_some() || !terminal.take_clipboard_writes().is_empty(),
            "{policy:?}: focused again"
        );
    }
}

/// A gate that allows everything, to prove the terminal itself never answers a clipboard
/// read (the real policy already denies them).
struct AllowAll;

impl SecurityGate for AllowAll {
    fn clipboard_write(&mut self, _: &ClipboardWrite) -> Verdict {
        Verdict::Allow
    }
    fn clipboard_read(&mut self, _: &ClipboardRead) -> Verdict {
        Verdict::Allow
    }
    fn reply(&mut self, _: &Query<'_>, _: &[u8]) -> bool {
        true
    }
    fn hyperlink_activate(&mut self, _: &Link) -> Verdict {
        Verdict::Allow
    }
}

#[test]
fn clipboard_reads_are_never_answered() {
    let replies = Recorder::default();
    let mut terminal = Terminal::with_fonts(
        TerminalConfig::default(),
        Box::new(AllowAll),
        Box::new(replies.clone()),
        Fonts::embedded(),
    );
    let sink = Recorder::default();
    terminal.set_input_sink(Box::new(sink.clone()));
    terminal.feed(b"\x1b]52;c;?\x07");
    assert!(replies.take().is_empty(), "no reply to the host");
    assert!(sink.take().is_empty());
    assert!(terminal.prompt().is_none() && terminal.take_clipboard_writes().is_empty());
    assert_eq!(terminal.drain_events().count(), 0);
}

#[test]
fn ctrl_click_on_a_link_confirms_with_the_stored_uri() {
    let (mut terminal, _) = wired(2, 40, Box::new(EscapePolicy::default()));
    let opened = Opened::default();
    terminal.set_link_opener(Box::new(opened.clone()));
    terminal.feed(b"\x1b]8;;https://evil.example/\x1b\\https://good.example\x1b]8;;\x1b\\ ");
    terminal.feed(b"\x1b]8;;file:///etc/passwd\x1b\\notes\x1b]8;;\x1b\\");
    let ctrl = Mods {
        ctrl: true,
        ..Mods::NONE
    };
    // A plain click selects; only Ctrl+click activates.
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        3,
        1,
    );
    assert!(terminal.prompt().is_none());
    click_with(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        3,
        1,
        ctrl,
    );
    assert_eq!(
        terminal.prompt(),
        Some(&Prompt::OpenLink {
            uri: "https://evil.example/".to_owned()
        })
    );
    assert!(
        opened.0.lock().expect("lock").is_empty(),
        "not before the user accepts"
    );
    send(&mut terminal, Kind::Prompt(true));
    assert_eq!(*opened.0.lock().expect("lock"), ["https://evil.example/"]);

    click_with(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        22,
        1,
        ctrl,
    );
    assert_eq!(
        terminal.prompt(),
        Some(&Prompt::LinkRefused {
            uri: "file:///etc/passwd".to_owned()
        })
    );
    drop(terminal.view(TerminalTheme::default()));
    send(&mut terminal, Kind::Prompt(true));
    assert_eq!(opened.0.lock().expect("lock").len(), 1, "never opened");
}

#[test]
fn without_shaders_the_terminal_says_it_waits_for_the_graphics_device() {
    use crate::panels::focus_probe::Probe;

    let terminal = terminal(3, 20);
    let waiting = |shaders| {
        Probe::new(terminal.view_with(TerminalTheme::default(), shaders))
            .texts()
            .contains(&strings::WAITING_FOR_GRAPHICS_DEVICE.to_owned())
    };
    assert!(waiting(false));
    assert!(!waiting(true), "with shaders the view is unchanged");
}

use crate::widgets::annotated::probe::collect;
use crate::widgets::context_menu::MenuNode;

/// The open menu's items as its view reports them: label, enabled and the reason.
fn menu_items(terminal: &Terminal) -> Vec<(String, bool, Option<String>)> {
    collect::<MenuNode, Message>(terminal.view(TerminalTheme::default()))
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item {
                label,
                enabled,
                reason,
                ..
            } => Some((label, enabled, reason)),
            MenuNode::Menu { .. } => None,
        })
        .collect()
}

fn labels(items: &[(String, bool, Option<String>)]) -> Vec<&str> {
    items.iter().map(|(label, ..)| label.as_str()).collect()
}

/// The middle of the cell at (`row`, `col`), relative to the widget.
fn cell_point(terminal: &Terminal, row: usize, col: usize) -> Point {
    terminal.ensure_frame();
    let geometry = terminal.geometry().expect("the frame is built");
    geometry.cell_rect(row, col, 1).center()
}

#[test]
fn the_menu_enables_copy_with_a_selection_and_clear_with_history() {
    let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"one two\r\n");
    send(&mut terminal, Kind::MenuOpen(Point::new(10.0, 10.0)));

    let reason = |text: &str| Some(text.to_owned());
    assert_eq!(
        menu_items(&terminal),
        [
            (
                "Copy".to_owned(),
                false,
                reason(strings::TERMINAL_MENU_NO_SELECTION)
            ),
            ("Paste".to_owned(), true, None),
            ("Select all".to_owned(), true, None),
            (
                "Clear scrollback".to_owned(),
                false,
                reason(strings::TERMINAL_MENU_NO_SCROLLBACK)
            ),
        ]
    );

    send(&mut terminal, Kind::MenuClose);
    assert!(menu_items(&terminal).is_empty(), "closed: no items");
    terminal.feed(b"three\r\nfour\r\nfive\r\n");
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        1,
        2,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        0,
        1,
        1,
    );
    send(&mut terminal, Kind::MenuOpen(Point::new(10.0, 10.0)));
    let items = menu_items(&terminal);
    assert!(items[0].1, "Copy has a selection to copy: {items:?}");
    assert!(items[3].1, "Clear scrollback has history to clear");
}

#[test]
fn open_link_is_offered_over_a_link_only_and_asks_the_gate() {
    let (mut terminal, _) = wired(2, 40, Box::new(EscapePolicy::default()));
    let opened = Opened::default();
    terminal.set_link_opener(Box::new(opened.clone()));
    terminal.feed(b"\x1b]8;;https://evil.example/\x1b\\https://good.example\x1b]8;;\x1b\\ plain");

    let beside = cell_point(&terminal, 0, 30);
    send(&mut terminal, Kind::MenuOpen(beside));
    assert_eq!(
        labels(&menu_items(&terminal)),
        ["Copy", "Paste", "Select all", "Clear scrollback"]
    );
    send(&mut terminal, Kind::MenuClose);

    let on_link = cell_point(&terminal, 0, 3);
    send(&mut terminal, Kind::MenuOpen(on_link));
    let items = menu_items(&terminal);
    assert_eq!(labels(&items).last(), Some(&"Open link"));
    assert!(items.last().is_some_and(|item| item.1));

    send(&mut terminal, Kind::MenuOpenLink);
    send(&mut terminal, Kind::MenuClose);
    assert_eq!(
        terminal.prompt(),
        Some(&Prompt::OpenLink {
            uri: "https://evil.example/".to_owned()
        }),
        "the gate's confirmation shows the stored uri"
    );
    assert!(opened.0.lock().expect("lock").is_empty());
    assert_eq!(terminal.menu.link(), None, "closing forgets the link");
}

#[test]
fn the_menu_opens_at_the_cursor_cell_and_not_over_a_confirmation() {
    let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b]8;;https://example.org/\x1b\\ab\x1b]8;;\x1b\\");
    terminal.ensure_frame();
    terminal.feed(b"\x1b[1;2H");
    send(&mut terminal, Kind::MenuOpenAtCursor);
    assert!(terminal.menu.is_open());
    assert!(
        terminal.menu.link().is_some(),
        "the cursor is on the link's cell"
    );
    send(&mut terminal, Kind::MenuClose);

    terminal.push_prompt(Prompt::PasteTooLarge { bytes: 1 });
    send(&mut terminal, Kind::MenuOpenAtCursor);
    send(&mut terminal, Kind::MenuOpen(Point::new(10.0, 10.0)));
    assert!(
        !terminal.menu.is_open(),
        "a confirmation waits for its answer"
    );
}

#[test]
fn select_all_covers_history_and_screen_up_to_the_last_text() {
    let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
    send(&mut terminal, Kind::SelectAll);
    assert_eq!(terminal.selection_text(), None, "nothing to select");

    terminal.feed(b"one\r\ntwo\r\nthree\r\nfour\r\nfive");
    assert!(!terminal.parser.scrollback().is_empty());
    send(&mut terminal, Kind::SelectAll);
    assert_eq!(
        terminal.selection_text().as_deref(),
        Some("one\ntwo\nthree\nfour\nfive")
    );

    send(&mut terminal, Kind::Copy);
    let writes = terminal.take_clipboard_writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].text, "one\ntwo\nthree\nfour\nfive");
}

#[test]
fn clear_scrollback_keeps_the_screen_and_returns_to_the_live_view() {
    let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"one\r\ntwo\r\nthree\r\nfour\r\nfive");
    terminal.scroll_display(-2);
    assert_ne!(terminal.top_abs(), terminal.live_abs());
    send(&mut terminal, Kind::SelectAll);

    send(&mut terminal, Kind::ClearScrollback);

    assert!(terminal.parser.scrollback().is_empty());
    assert_eq!(
        terminal.top_abs(),
        terminal.live_abs(),
        "follows the output"
    );
    assert_eq!(terminal.selection_text(), None);
    let screen: Vec<String> = terminal
        .parser
        .grid()
        .visible_rows()
        .map(|row| row.text().trim_end().to_owned())
        .collect();
    assert_eq!(screen, ["three", "four", "five"]);
    send(&mut terminal, Kind::SelectAll);
    assert_eq!(
        terminal.selection_text().as_deref(),
        Some("three\nfour\nfive"),
        "history gone, abs rows still consistent"
    );
}

/// Runs the widget's redraw handling at `now` and returns the time it asked to be redrawn
/// at, if it asked for a timer.
fn blink_timer(terminal: &mut Terminal, state: &mut WidgetState, now: Instant) -> Option<Instant> {
    if terminal.theme.is_none() {
        terminal.apply_theme(TerminalTheme::default());
    }
    terminal.ensure_frame();
    let size = {
        let mut shared = terminal.lock_shared();
        shared.observed_scale = Some(terminal.scale);
        let metrics = shared.metrics.expect("built");
        let pad = 2.0 * f32::from(shared.padding);
        let (rows, cols) = terminal.grid_size();
        Size::new(
            cols as f32 * f32::from(metrics.width) + pad + f32::from(gutter_px(terminal.scale)),
            rows as f32 * f32::from(metrics.height) + pad,
        )
    };
    let widget = TerminalWidget {
        terminal,
        theme: TerminalTheme::default(),
    };
    let action = widget.on_redraw(state, now, Rectangle::new(Point::ORIGIN, size));
    match action.map(shader::Action::into_inner) {
        Some((None, window::RedrawRequest::At(at), _)) => Some(at),
        Some((message, request, _)) => panic!("unexpected {message:?} {request:?}"),
        None => None,
    }
}

#[test]
fn blink_redraws_run_only_while_a_blinking_cell_is_visible() {
    let mut terminal = terminal(4, 20);
    let mut state = WidgetState::default();
    let start = Instant::now();

    terminal.feed(b"plain text");
    assert_eq!(
        blink_timer(&mut terminal, &mut state, start),
        None,
        "nothing blinks: no timer"
    );

    terminal.feed(b"\r\n\x1b[5mblink\x1b[0m");
    assert_eq!(
        blink_timer(&mut terminal, &mut state, start),
        Some(start + BLINK_INTERVAL)
    );
    assert!(!state.text_hidden, "output restarts the blink shown");

    let off = start + BLINK_INTERVAL;
    assert_eq!(
        blink_timer(&mut terminal, &mut state, off),
        Some(off + BLINK_INTERVAL)
    );
    assert!(state.text_hidden);
    let on = off + BLINK_INTERVAL;
    assert_eq!(
        blink_timer(&mut terminal, &mut state, on),
        Some(on + BLINK_INTERVAL)
    );
    assert!(!state.text_hidden);

    terminal.feed(b"\x1b[2J\x1b[Hplain");
    assert_eq!(
        blink_timer(&mut terminal, &mut state, on),
        None,
        "the blinking cell was erased: the timer stops"
    );
}

#[test]
fn blinking_text_stays_drawn_when_the_unit_is_off_or_the_os_asks_for_reduced_motion() {
    let mut terminal = terminal(4, 20);
    terminal.feed(b"\x1b[5mblink");
    let mut state = WidgetState::default();
    let start = Instant::now();
    let off = start + BLINK_INTERVAL;
    blink_timer(&mut terminal, &mut state, start);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    assert!(state.text_hidden);

    terminal.set_text_blink(false);
    assert_eq!(blink_timer(&mut terminal, &mut state, off), None);
    assert!(!state.text_hidden, "steady");
    terminal.set_text_blink(true);

    terminal.set_reduced_motion(true);
    let mut state = WidgetState::default();
    assert_eq!(blink_timer(&mut terminal, &mut state, off), None);
    assert!(!state.text_hidden);
    let widget = TerminalWidget {
        terminal: &terminal,
        theme: TerminalTheme::default(),
    };
    let drawn = shader::Program::draw(
        &widget,
        &state,
        mouse::Cursor::Unavailable,
        Rectangle::default(),
    );
    assert!(!drawn.blink_off);

    terminal.set_reduced_motion(false);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
}

#[test]
fn the_cursor_and_the_text_blink_together_and_independently() {
    let mut terminal = terminal(4, 20);
    terminal.set_focused(true);
    terminal.set_default_cursor_blink(true);
    terminal.feed(b"plain");
    let mut state = WidgetState::default();
    let start = Instant::now();
    let off = start + BLINK_INTERVAL;

    blink_timer(&mut terminal, &mut state, start);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    assert!(state.cursor_hidden, "the cursor blinks");
    assert!(!state.text_hidden, "no blinking text on screen");

    terminal.set_reduced_motion(true);
    terminal.feed(b" \x1b[5mblink");
    let mut state = WidgetState::default();
    blink_timer(&mut terminal, &mut state, start);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    assert!(
        state.cursor_hidden,
        "reduced motion leaves the cursor blink alone"
    );
    assert!(!state.text_hidden);

    terminal.set_reduced_motion(false);
    terminal.set_default_cursor_blink(false);
    let mut state = WidgetState::default();
    blink_timer(&mut terminal, &mut state, start);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    assert!(!state.cursor_hidden, "the cursor stays steady");
    assert!(state.text_hidden);
}

#[test]
fn a_disconnected_session_stops_the_cursor_blink_until_it_reconnects() {
    let mut terminal = terminal(4, 20);
    terminal.set_focused(true);
    terminal.set_default_cursor_blink(true);
    terminal.feed(b"plain");
    let start = Instant::now();
    let off = start + BLINK_INTERVAL;

    let mut state = WidgetState::default();
    blink_timer(&mut terminal, &mut state, start);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    assert!(state.cursor_hidden);

    let before = terminal.generation;
    terminal.set_session_ended(true);
    assert_eq!(terminal.generation, before + 1, "the look changes");
    terminal.set_session_ended(true);
    assert_eq!(terminal.generation, before + 1, "no change, no redraw");
    assert!(terminal.is_session_ended());

    let mut state = WidgetState::default();
    blink_timer(&mut terminal, &mut state, start);
    assert_eq!(blink_timer(&mut terminal, &mut state, off), None);
    assert!(!state.cursor_hidden, "a disconnected cursor stays shown");

    terminal.feed(b"\x1b[1 q");
    let mut state = WidgetState::default();
    blink_timer(&mut terminal, &mut state, start);
    assert_eq!(
        blink_timer(&mut terminal, &mut state, off),
        None,
        "a host-set blinking shape stays steady too"
    );
    assert!(!state.cursor_hidden);

    terminal.set_session_ended(false);
    let mut state = WidgetState::default();
    blink_timer(&mut terminal, &mut state, start);
    assert!(blink_timer(&mut terminal, &mut state, off).is_some());
    assert!(state.cursor_hidden, "a reconnect restores the blink");
}

#[test]
fn a_disconnected_session_draws_the_hollow_cursor_and_keeps_keyboard_focus() {
    let mut terminal = terminal(4, 20);
    terminal.set_focused(true);
    for shape in [&b"\x1b[2 q"[..], b"\x1b[4 q", b"\x1b[6 q"] {
        terminal.feed(shape);
        terminal.set_session_ended(false);
        assert_eq!(terminal.primitive(true).overlay.top, 1, "{shape:?} solid");

        terminal.set_session_ended(true);
        assert_eq!(terminal.primitive(true).overlay.top, 4, "{shape:?} hollow");
        assert!(terminal.is_focused(), "the tab keeps keyboard focus");
        assert!(terminal.has_focus());

        terminal.set_session_ended(false);
        assert_eq!(terminal.primitive(true).overlay.top, 1, "{shape:?} again");
    }
}

#[test]
fn output_restarts_the_text_phase_at_the_next_boundary() {
    let mut terminal = terminal(4, 20);
    terminal.feed(b"\x1b[5mblink");
    let mut state = WidgetState::default();
    let start = Instant::now();
    blink_timer(&mut terminal, &mut state, start);
    let off = start + BLINK_INTERVAL;
    blink_timer(&mut terminal, &mut state, off);
    assert!(state.text_hidden);

    terminal.feed(b"!");
    let later = off + Duration::from_millis(100);
    assert_eq!(
        blink_timer(&mut terminal, &mut state, later),
        Some(later + BLINK_INTERVAL),
        "the next redraw is a full interval after the output"
    );
    assert!(!state.text_hidden, "output shows the text again");
}

#[test]
fn the_off_phase_changes_only_the_uniforms() {
    let mut terminal = terminal(4, 20);
    terminal.feed(b"a\x1b[5mb");
    let mut sync = SyncState::default();

    let shown = terminal.primitive_at(true, true);
    let first = plan(&mut sync, &terminal, &shown);
    assert_eq!(first.cells, CellUpload::Full);
    assert!(!shown.blink_off);
    assert!(
        terminal
            .lock_shared()
            .frame
            .cell(0, 1)
            .is_some_and(|cell| cell.flags & CellInstance::BLINK != 0 && !cell.glyph.is_empty()),
        "the instance keeps its glyph; the shader skips it"
    );

    let hidden = terminal.primitive_at(true, false);
    assert!(hidden.blink_off);
    let writes = plan(&mut sync, &terminal, &hidden);
    assert_eq!(writes.cells, CellUpload::None);
    assert!(!writes.overlay && writes.atlas_uploads.is_empty());
    let globals = writes.globals.expect("the phase is a uniform");
    assert!(globals.blink_off);
    assert_eq!(&globals.pack()[52..56], &1_u32.to_le_bytes());
    assert_eq!(terminal.render_stats().builds, 1, "no rebuild");

    let shown_again = terminal.primitive_at(true, true);
    let again = plan(&mut sync, &terminal, &shown_again);
    assert!(again.globals.is_some_and(|g| !g.blink_off));
    assert_eq!(again.cells, CellUpload::None);
}

#[test]
fn a_highlight_rule_with_the_blink_style_blinks_and_follows_the_switch() {
    let mut terminal = terminal(2, 20);
    let profile = HighlightProfile::from_toml(
        "name = \"t\"\n[[rules]]\nname = \"warn\"\npattern = 'WARN'\nblink = true\n",
    )
    .expect("toml")
    .compile()
    .expect("compiles");
    terminal
        .highlight_mut()
        .set_default_profile(Some(Arc::new(profile)));
    terminal.feed(b"ok WARN ok");
    let mut state = WidgetState::default();
    let start = Instant::now();

    assert!(blink_timer(&mut terminal, &mut state, start).is_some());
    {
        let shared = terminal.lock_shared();
        let flagged: Vec<usize> = (0..10)
            .filter(|&col| {
                shared
                    .frame
                    .cell(0, col)
                    .is_some_and(|cell| cell.flags & CellInstance::BLINK != 0)
            })
            .collect();
        assert_eq!(flagged, [3, 4, 5, 6], "only the matched text blinks");
    }

    terminal.set_text_blink(false);
    assert_eq!(blink_timer(&mut terminal, &mut state, start), None);
}

#[test]
fn a_default_blink_makes_the_focused_cursor_blink_until_the_host_sets_a_shape() {
    let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
    assert!(!terminal.cursor_blinks(), "a plain terminal stays steady");

    terminal.set_default_cursor_blink(true);
    assert!(terminal.cursor_blinks());
    terminal.set_focused(false);
    assert!(
        !terminal.cursor_blinks(),
        "only the focused terminal blinks"
    );
    terminal.set_focused(true);

    terminal.feed(b"\x1b[2 q");
    assert!(!terminal.cursor_blinks(), "a program's steady shape wins");
    terminal.feed(b"\x1b[5 q");
    assert!(terminal.cursor_blinks());
    terminal.feed(b"\x1b[2 q");

    terminal.feed(b"\x1b[0 q");
    assert!(
        terminal.parser.modes().cursor_style.is_none(),
        "DECRQSS reports 0"
    );
    assert!(terminal.cursor_blinks(), "back to the setting");
    terminal.set_default_cursor_blink(false);
    assert!(!terminal.cursor_blinks());
}

#[test]
fn a_scrollback_limit_caps_the_history_and_a_smaller_one_evicts_at_once() {
    let (mut terminal, _) = wired(3, 20, Box::new(EscapePolicy::default()));
    terminal.set_scrollback(ScrollbackConfig::for_lines(50));
    let lines: String = (0..500).map(|n| format!("line {n}\r\n")).collect();
    terminal.feed(lines.as_bytes());
    assert_eq!(terminal.parser.scrollback().line_count(), 50);

    terminal.scroll_display(-10);
    send(&mut terminal, Kind::SelectAll);
    terminal.set_scrollback(ScrollbackConfig::for_lines(20));

    assert_eq!(terminal.parser.scrollback().line_count(), 20);
    assert_eq!(
        terminal.top_abs(),
        terminal.live_abs(),
        "follows the output"
    );
    assert_eq!(terminal.selection_text(), None);
    let first = terminal.parser.scrollback().first_abs();
    assert!(terminal.top_abs() >= first);
    let screen: Vec<String> = terminal
        .parser
        .grid()
        .visible_rows()
        .map(|row| row.text().trim_end().to_owned())
        .collect();
    assert_eq!(
        screen,
        ["line 498", "line 499", ""],
        "the screen is untouched"
    );
    terminal.feed(b"more\r\n");
    assert_eq!(terminal.parser.scrollback().line_count(), 20);

    terminal.set_scrollback(ScrollbackConfig::for_lines(200));
    assert_eq!(
        terminal.parser.scrollback().line_count(),
        20,
        "growing keeps it"
    );
}

#[test]
fn paste_in_the_menu_asks_the_widget_to_read_the_clipboard_once() {
    let (mut terminal, sink) = wired(3, 20, Box::new(EscapePolicy::default()));
    assert!(!terminal.take_paste_request());
    send(&mut terminal, Kind::MenuPaste);
    assert!(terminal.take_paste_request());
    assert!(!terminal.take_paste_request(), "once per choice");
    assert!(
        sink.take().is_empty(),
        "nothing is sent before the text arrives"
    );
    assert!(
        !Message {
            id: terminal.id,
            kind: Kind::MenuPaste
        }
        .carries_user_input()
    );
}

const SHIFT: Mods = Mods {
    shift: true,
    ..Mods::NONE
};

fn scrolled_back_with_tracking() -> (Terminal, Recorder) {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?1000h\x1b[?1006h");
    terminal.feed(b"aaaa\r\nbbbb\r\ncccc\r\ndddd\r\neeee\r\nffff\r\nllll");
    terminal.scroll_display(-2);
    assert_ne!(terminal.top_abs(), terminal.live_abs());
    (terminal, sink)
}

fn autoscroll_to_live(terminal: &mut Terminal, row: usize, col: usize) {
    let cell = PointerCell {
        row,
        col,
        boundary: col,
    };
    send(terminal, Kind::Autoscroll { rows: 2, cell });
    assert_eq!(terminal.top_abs(), terminal.live_abs());
}

#[test]
fn a_shift_drag_autoscrolled_to_the_live_screen_stays_a_local_selection() {
    let (mut terminal, sink) = scrolled_back_with_tracking();
    click_with(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        0,
        1,
        SHIFT,
    );
    autoscroll_to_live(&mut terminal, 0, 2);
    click(
        &mut terminal,
        MouseAction::Motion(Some(MouseButton::Left)),
        1,
        2,
        1,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        1,
        2,
        1,
    );
    assert!(sink.take().is_empty(), "the drag never reached the host");
    assert_eq!(
        terminal.selection_text().as_deref(),
        Some("bbbb\ncccc\ndddd\nee")
    );
    assert!(terminal.gesture.is_none());
}

#[test]
fn a_right_release_after_a_lost_left_release_ends_the_gesture() {
    let (mut terminal, _) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"abcdef\r\nghijkl");
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        1,
        1,
    );
    click(
        &mut terminal,
        MouseAction::Motion(Some(MouseButton::Left)),
        0,
        3,
        1,
    );
    let held = terminal.selection_text();
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Right),
        0,
        3,
        1,
    );
    assert!(terminal.gesture.is_none());
    click(
        &mut terminal,
        MouseAction::Motion(Some(MouseButton::Left)),
        1,
        4,
        1,
    );
    assert_eq!(terminal.selection_text(), held, "the old drag is over");
}

#[test]
fn a_press_ends_the_gesture_whose_release_was_lost() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"abcdef\r\nghijkl");
    terminal.set_input_config(InputConfig {
        copy_on_select: true,
        ..InputConfig::default()
    });
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        1,
        1,
    );
    click(
        &mut terminal,
        MouseAction::Motion(Some(MouseButton::Left)),
        0,
        3,
        1,
    );
    terminal.take_clipboard_writes();
    terminal.feed(b"\x1b[?1000h\x1b[?1006h");
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        1,
        0,
        1,
    );
    let writes: Vec<_> = terminal
        .take_clipboard_writes()
        .into_iter()
        .map(|w| (w.kind, w.text))
        .collect();
    assert_eq!(
        writes,
        [
            (ClipboardKind::Standard, "bc".to_owned()),
            (ClipboardKind::Primary, "bc".to_owned()),
        ]
    );
    assert!(terminal.gesture.is_none());
    assert_eq!(
        sink.take(),
        b"\x1b[<0;1;2M".to_vec(),
        "the press is the host's"
    );
}

#[test]
fn a_motion_without_a_button_ends_the_gesture_and_reaches_the_host() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"abcdef\r\nghijkl\x1b[?1003h\x1b[?1006h");
    click_with(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        1,
        1,
        SHIFT,
    );
    assert!(terminal.gesture.is_some());
    click(&mut terminal, MouseAction::Motion(None), 1, 2, 1);
    assert!(terminal.gesture.is_none());
    assert_eq!(sink.take(), b"\x1b[<35;3;2M".to_vec());
}

fn at(row: usize, col: usize) -> PointerCell {
    PointerCell {
        row,
        col,
        boundary: col,
    }
}

/// Every user input message a terminal can get, each of which would reach the host of an
/// unlocked one tracking the mouse (`menu` opens the menu, whose paste is then chosen).
fn user_inputs(terminal: &mut Terminal) {
    send(terminal, Kind::Input(b"x".to_vec()));
    send(terminal, Kind::Paste("pasted".to_owned()));
    send(terminal, Kind::Ime(ImeEvent::Preedit("k".to_owned(), None)));
    send(terminal, Kind::Ime(ImeEvent::Commit("ime".to_owned())));
    click(terminal, MouseAction::Press(MouseButton::Left), 1, 2, 1);
    click(terminal, MouseAction::Release(MouseButton::Left), 1, 2, 1);
    click(terminal, MouseAction::Press(MouseButton::Right), 1, 2, 1);
    send(
        terminal,
        Kind::Wheel {
            rows: 3,
            cell: at(0, 0),
            mods: Mods::NONE,
        },
    );
    send(
        terminal,
        Kind::SideWheel {
            columns: 3,
            cell: at(0, 0),
            mods: Mods::NONE,
        },
    );
    send(terminal, Kind::MenuOpen(Point::new(4.0, 4.0)));
    send(terminal, Kind::MenuOpenAtCursor);
    send(terminal, Kind::MenuPaste);
}

#[test]
fn a_locked_terminal_sends_no_user_input_and_code_still_reaches_the_host() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    // Mouse tracking (SGR), focus reports and bracketed paste, as vim or htop ask.
    terminal.feed(b"\x1b[?1002h\x1b[?1006h\x1b[?1004h\x1b[?2004h");
    user_inputs(&mut terminal);
    send(&mut terminal, Kind::MenuClose);
    terminal.set_focused(false);
    assert!(!sink.take().is_empty(), "the inputs reach an unlocked host");

    terminal.set_input_locked(true);
    assert!(terminal.input_locked());
    user_inputs(&mut terminal);
    send(&mut terminal, Kind::Focus(true));
    assert!(!terminal.is_focused(), "a click does not focus it");
    assert!(!terminal.menu.is_open(), "the menu does not open");
    assert!(
        !terminal.take_paste_request(),
        "the menu's paste is not asked for"
    );
    assert!(!terminal.ime.is_composing(), "no composition shows");
    // The alternate screen's wheel keys too.
    terminal.feed(b"\x1b[?1002l\x1b[?1049h");
    send(
        &mut terminal,
        Kind::Wheel {
            rows: -3,
            cell: at(0, 0),
            mods: Mods::NONE,
        },
    );
    terminal.feed(b"\x1b[?1049l\x1b[?1002h");
    assert_eq!(sink.take(), b"", "nothing the user did reached the host");

    terminal.send_input(b"run\r");
    assert_eq!(sink.take(), b"run\r", "code still writes");

    terminal.set_input_locked(false);
    send(&mut terminal, Kind::Input(b"x".to_vec()));
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        0,
        1,
    );
    assert_eq!(sink.take(), b"x\x1b[<0;1;1M", "input flows again");
}

#[test]
fn a_locked_terminal_still_selects_copies_and_scrolls_back() {
    let (mut terminal, sink) = wired(3, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"1\r\n2\r\n3\r\n4\r\n5\r\nalpha beta");
    terminal.feed(b"\x1b[?1000h\x1b[?1006h");
    terminal.set_input_locked(true);

    // The host tracks the mouse, but a locked terminal's pointer selects locally.
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        2,
        1,
        2,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        2,
        1,
        2,
    );
    assert_eq!(terminal.selection_text().as_deref(), Some("alpha"));
    send(&mut terminal, Kind::Copy);
    assert!(
        terminal
            .take_clipboard_writes()
            .iter()
            .any(|write| write.kind == ClipboardKind::Standard && write.text == "alpha")
    );

    let live = terminal.top_abs();
    send(
        &mut terminal,
        Kind::Wheel {
            rows: 2,
            cell: at(0, 0),
            mods: Mods::NONE,
        },
    );
    assert_eq!(terminal.top_abs(), live - 2, "the wheel scrolls history");
    send(&mut terminal, Kind::ScrollPage(1));
    assert_eq!(terminal.top_abs(), live);
    assert_eq!(sink.take(), b"");
}

#[test]
fn locking_stops_a_paste_in_flight_and_drops_what_waits_behind_it() {
    let (mut terminal, mut sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    sink.room = Some(PASTE_CHUNK_BYTES);
    terminal.set_input_sink(Box::new(sink.clone()));
    terminal.feed(b"\x1b[?2004h");
    send(
        &mut terminal,
        Kind::Paste("x".repeat(10 * PASTE_CHUNK_BYTES)),
    );
    assert_eq!(sink.take().len(), PASTE_CHUNK_BYTES);
    send(&mut terminal, Kind::Input(b"q".to_vec()));

    terminal.set_input_locked(true);
    assert_eq!(
        sink.take(),
        PASTE_END,
        "the end marker leaves paste mode; the key typed behind the paste is dropped"
    );
    assert_eq!(terminal.paste_progress(), None);
    send(&mut terminal, Kind::PasteTick);
    terminal.set_input_locked(false);
    send(&mut terminal, Kind::PasteTick);
    assert_eq!(sink.take(), b"", "neither the paste nor the key comes back");

    // A multi-line paste waiting for review is dropped, so a late answer sends nothing.
    send(&mut terminal, Kind::Paste("one\ntwo".to_owned()));
    assert!(terminal.pending_paste().is_some());
    terminal.set_input_locked(true);
    assert!(terminal.pending_paste().is_none());
    terminal.resolve_paste(Some("one\ntwo".to_owned()));
    assert_eq!(sink.take(), b"");
}

#[test]
fn a_locked_terminal_sends_no_focus_reports() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?1004h");
    terminal.set_focused(false);
    terminal.set_focused(true);
    assert_eq!(sink.take(), [FOCUS_OUT, FOCUS_IN].concat());

    terminal.set_input_locked(true);
    terminal.set_focused(false);
    send(&mut terminal, Kind::WindowFocus(false));
    send(&mut terminal, Kind::WindowFocus(true));
    assert_eq!(sink.take(), b"");

    terminal.set_input_locked(false);
    terminal.set_focused(true);
    assert_eq!(sink.take(), FOCUS_IN, "focus comes back with the lock gone");
}

#[test]
fn mouse_reports_and_wheel_follow_the_host_modes() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?1002h\x1b[?1006h");
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        1,
        4,
        1,
    );
    click(
        &mut terminal,
        MouseAction::Motion(Some(MouseButton::Left)),
        1,
        5,
        1,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        1,
        5,
        1,
    );
    assert_eq!(
        sink.take(),
        b"\x1b[<0;5;2M\x1b[<32;6;2M\x1b[<0;6;2m".to_vec()
    );
    let wheel = |terminal: &mut Terminal, rows, mods| {
        send(
            terminal,
            Kind::Wheel {
                rows,
                cell: PointerCell {
                    row: 0,
                    col: 0,
                    boundary: 0,
                },
                mods,
            },
        )
    };
    wheel(&mut terminal, 3, Mods::NONE);
    assert_eq!(
        sink.take(),
        b"\x1b[<64;1;1M".to_vec(),
        "one report per notch"
    );

    // Shift keeps selection local even while the application tracks the mouse.
    let shift = Mods {
        shift: true,
        ..Mods::NONE
    };
    click_with(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        0,
        1,
        shift,
    );
    assert!(sink.take().is_empty());

    // Alternate screen without tracking: the wheel sends cursor keys (DECCKM aware).
    terminal.feed(b"\x1b[?1002l\x1b[?1049h\x1b[?1h");
    wheel(&mut terminal, -2, Mods::NONE);
    assert_eq!(sink.take(), b"\x1bOB\x1bOB".to_vec());

    // Primary screen: the wheel scrolls history and sends nothing.
    terminal.feed(b"\x1b[?1049l");
    terminal.feed(b"1\r\n2\r\n3\r\n4\r\n5\r\n6\r\n7\r\n8");
    let live = terminal.top_abs();
    wheel(&mut terminal, 3, Mods::NONE);
    assert_eq!(terminal.top_abs(), live - 3);
    assert!(sink.take().is_empty());
    // Typing returns to the live screen.
    send(&mut terminal, Kind::Input(b"x".to_vec()));
    assert_eq!(terminal.top_abs(), live);
}

fn wheel_at_origin(terminal: &mut Terminal, rows: i32) {
    send(
        terminal,
        Kind::Wheel {
            rows,
            cell: PointerCell {
                row: 0,
                col: 0,
                boundary: 0,
            },
            mods: Mods::NONE,
        },
    );
}

#[test]
fn the_host_decides_alternate_scroll_and_the_config_is_the_default() {
    let down = b"\x1b[B".to_vec();
    for (config, host, sends) in [
        (true, "", true),
        (false, "", false),
        (true, "\x1b[?1007l", false),
        (false, "\x1b[?1007h", true),
    ] {
        let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
        terminal.set_input_config(InputConfig {
            alternate_scroll: config,
            ..InputConfig::default()
        });
        terminal.feed(format!("\x1b[?1049h{host}").as_bytes());
        wheel_at_origin(&mut terminal, -1);
        let expected = if sends { down.clone() } else { Vec::new() };
        assert_eq!(sink.take(), expected, "config {config}, host {host:?}");
    }
}

#[test]
fn an_input_config_change_reaches_a_terminal_that_is_already_open() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    terminal.feed(b"\x1b[?1049h");
    terminal.feed(b"hello");

    wheel_at_origin(&mut terminal, -1);
    assert_eq!(
        sink.take(),
        b"\x1b[B".to_vec(),
        "alternate scroll is on by default"
    );
    terminal.set_input_config(InputConfig {
        alternate_scroll: false,
        ..InputConfig::default()
    });
    wheel_at_origin(&mut terminal, -1);
    assert!(sink.take().is_empty(), "alternate scroll switched off");

    terminal.paste("a\nb");
    assert!(
        terminal.pending_paste().is_some(),
        "several lines ask first"
    );
    terminal.resolve_paste(None);
    assert!(sink.take().is_empty());
    terminal.set_input_config(InputConfig {
        confirm_multiline_paste: false,
        ..InputConfig::default()
    });
    terminal.paste("a\nb");
    assert!(
        terminal.pending_paste().is_none(),
        "no question once it is switched off"
    );
    assert_eq!(sink.take(), b"a\rb".to_vec());

    terminal.set_input_config(InputConfig {
        copy_on_select: false,
        confirm_multiline_paste: false,
        ..InputConfig::default()
    });
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        0,
        2,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        0,
        4,
        1,
    );
    let kinds: Vec<_> = terminal
        .take_clipboard_writes()
        .into_iter()
        .map(|write| write.kind)
        .collect();
    assert_eq!(kinds, [ClipboardKind::Primary], "no copy on select yet");
    terminal.set_input_config(InputConfig {
        copy_on_select: true,
        ..InputConfig::default()
    });
    click(
        &mut terminal,
        MouseAction::Press(MouseButton::Left),
        0,
        0,
        2,
    );
    click(
        &mut terminal,
        MouseAction::Release(MouseButton::Left),
        0,
        4,
        1,
    );
    let kinds: Vec<_> = terminal
        .take_clipboard_writes()
        .into_iter()
        .map(|write| write.kind)
        .collect();
    assert_eq!(kinds, [ClipboardKind::Standard, ClipboardKind::Primary]);
}

#[test]
fn the_horizontal_wheel_reaches_only_a_host_tracking_the_mouse() {
    let (mut terminal, sink) = wired(4, 20, Box::new(EscapePolicy::default()));
    let side = |terminal: &mut Terminal, columns| {
        send(
            terminal,
            Kind::SideWheel {
                columns,
                cell: PointerCell {
                    row: 1,
                    col: 2,
                    boundary: 2,
                },
                mods: Mods::NONE,
            },
        )
    };
    side(&mut terminal, 3);
    assert!(sink.take().is_empty(), "no tracking, no local scrollback");

    terminal.feed(b"\x1b[?1000h\x1b[?1006h");
    side(&mut terminal, 3);
    side(&mut terminal, -3);
    assert_eq!(sink.take(), b"\x1b[<66;3;2M\x1b[<67;3;2M".to_vec());

    terminal.feed(b"\x1b[?1006l");
    side(&mut terminal, 3);
    assert_eq!(sink.take(), b"\x1b[Mb#\"".to_vec(), "legacy encoding");

    terminal.feed(b"\x1b[?1000l");
    side(&mut terminal, 3);
    assert!(sink.take().is_empty());
}

#[test]
fn focus_changes_are_reported_when_asked_for() {
    let (mut terminal, sink) = wired(2, 20, Box::new(EscapePolicy::default()));
    send(&mut terminal, Kind::Focus(false));
    assert!(sink.take().is_empty(), "not reported without DECSET 1004");
    terminal.feed(b"\x1b[?1004h");
    send(&mut terminal, Kind::Focus(true));
    send(&mut terminal, Kind::WindowFocus(false));
    send(&mut terminal, Kind::WindowFocus(false));
    send(&mut terminal, Kind::WindowFocus(true));
    assert_eq!(sink.take(), b"\x1b[I\x1b[O\x1b[I".to_vec());
}

fn compose(terminal: &mut Terminal, text: &str) {
    send(
        terminal,
        Kind::Ime(ImeEvent::Preedit(text.to_owned(), None)),
    );
    assert!(terminal.ime.is_composing());
}

#[test]
fn a_focus_move_mid_composition_discards_it_and_hands_the_ime_reset_on() {
    let (mut a, sink_a) = wired(2, 20, Box::new(EscapePolicy::default()));
    let (mut b, sink_b) = wired(2, 20, Box::new(EscapePolicy::default()));
    b.set_focused(false);
    compose(&mut a, "\u{65e5}\u{672c}");

    // What the workspace does when the user clicks pane B (settle()).
    a.set_focused(false);
    b.set_focused(true);
    assert!(!a.ime.is_composing(), "the composition is discarded");
    assert!(a.ime_abandoned);
    Terminal::hand_over_ime([&mut a, &mut b]);
    assert!(!a.ime_abandoned, "handed over once");
    assert_eq!(
        b.ime_reset.get(),
        ImeReset::Armed,
        "B resets the platform IME"
    );
    assert_eq!(a.ime_reset.get(), ImeReset::Idle);
    assert!(
        sink_a.take().is_empty() && sink_b.take().is_empty(),
        "nothing committed"
    );

    // The reset survives a further move before B ever redrew: C takes it over.
    let (mut c, _) = wired(2, 20, Box::new(EscapePolicy::default()));
    c.set_focused(false);
    b.set_focused(false);
    c.set_focused(true);
    Terminal::hand_over_ime([&mut a, &mut b, &mut c]);
    assert_eq!(b.ime_reset.get(), ImeReset::Idle);
    assert_eq!(c.ime_reset.get(), ImeReset::Armed);
}

#[test]
fn only_a_composition_abandoned_by_a_focus_move_resets_the_ime() {
    let (mut a, _) = wired(2, 20, Box::new(EscapePolicy::default()));
    let (mut b, _) = wired(2, 20, Box::new(EscapePolicy::default()));
    b.set_focused(false);

    // Moving focus without a composition: no reset.
    a.set_focused(false);
    b.set_focused(true);
    Terminal::hand_over_ime([&mut a, &mut b]);
    assert_eq!(b.ime_reset.get(), ImeReset::Idle);

    // The window losing focus mid-composition clears the preedit but hands nothing over:
    // single-pane focus out and back in keeps working as before.
    compose(&mut b, "\u{3042}");
    send(&mut b, Kind::WindowFocus(false));
    assert!(!b.ime.is_composing());
    send(&mut b, Kind::WindowFocus(true));
    Terminal::hand_over_ime([&mut a, &mut b]);
    assert!(!b.ime_abandoned);
    assert_eq!(b.ime_reset.get(), ImeReset::Idle);

    // Focus going to a panel (no terminal focused): nothing to hand over to, and the flag
    // does not linger to reset a later, unrelated focus change.
    compose(&mut b, "\u{3042}");
    b.set_focused(false);
    Terminal::hand_over_ime([&mut a, &mut b]);
    assert_eq!(
        (a.ime_reset.get(), b.ime_reset.get()),
        (ImeReset::Idle, ImeReset::Idle)
    );
    a.set_focused(true);
    Terminal::hand_over_ime([&mut a, &mut b]);
    assert_eq!(a.ime_reset.get(), ImeReset::Idle);
}

#[test]
fn the_workspace_hands_the_ime_reset_to_the_tab_it_switches_to() {
    use crate::workspace::{self, Action, Workspace};

    let policy = SharedEscapePolicy::new(EscapePolicy::default());
    let mut workspace = Workspace::new(policy.clone());
    let a = workspace.open_terminal("a", None, Terminal::interim(policy.clone()));
    let b = workspace.open_terminal("b", None, Terminal::interim(policy));
    let _ = workspace.update(workspace::Message::Action(Action::PreviousTab));
    let terminal = workspace.terminal_mut(a).expect("terminal a");
    assert!(terminal.is_focused());
    let message = Message {
        id: terminal.id,
        kind: Kind::Ime(ImeEvent::Preedit("\u{65e5}".to_owned(), None)),
    };
    let _ = workspace.update(workspace::Message::Terminal(message));

    let _ = workspace.update(workspace::Message::Action(Action::NextTab));
    let b = workspace.terminal_mut(b).expect("terminal b");
    assert!(b.is_focused());
    assert_eq!(b.ime_reset.get(), ImeReset::Armed);
    let a = workspace.terminal_mut(a).expect("terminal a");
    assert!(!a.ime.is_composing() && !a.ime_abandoned);
}

#[test]
fn the_ime_candidate_area_follows_the_cursor_in_a_scrolled_offset_pane() {
    let (mut terminal, sink) = wired(5, 30, Box::new(EscapePolicy::default()));
    terminal.scale = 1.25;
    for i in 0..20 {
        terminal.feed(format!("line {i}\r\n").as_bytes());
    }
    terminal.feed(b"$ ");
    terminal.ensure_frame();
    terminal.scroll_display(-6);
    assert_ne!(terminal.top_abs(), terminal.live_abs());

    send(
        &mut terminal,
        Kind::Ime(ImeEvent::Preedit("\u{65e5}\u{672c}".to_owned(), Some(3..3))),
    );
    // Composing snaps the view back so the preedit is at the real cursor.
    assert_eq!(terminal.top_abs(), terminal.live_abs());
    let primitive = terminal.primitive(true);
    let geometry = terminal.geometry().expect("drawn");
    let cursor = terminal.parser.grid().cursor();
    let area = terminal.cursor_rect().expect("area");
    assert_eq!(area, geometry.cell_rect(cursor.row, cursor.col, 4));
    assert_eq!((cursor.row, cursor.col), (4, 2));
    // In a pane at (300, 200) the IME gets window coordinates.
    let pane = Rectangle::new(Point::new(300.0, 200.0), Size::new(400.0, 200.0));
    let on_screen = area + iced::Vector::new(pane.x, pane.y);
    let pad = f32::from(padding_px(1.25)) / 1.25;
    let cw = geometry.cell_width / 1.25;
    let ch = geometry.cell_height / 1.25;
    let close = |a: f32, b: f32| (a - b).abs() < 1e-3;
    assert!(close(on_screen.x, 300.0 + pad + 2.0 * cw), "{on_screen:?}");
    assert!(close(on_screen.y, 200.0 + pad + 4.0 * ch), "{on_screen:?}");
    assert!(close(on_screen.width, 4.0 * cw) && close(on_screen.height, ch));

    // Drawn on the spot: background, the glyphs the font has, underline and caret; no
    // cursor block.
    let glyphs = terminal.render.borrow().preedit.clone();
    assert_eq!(
        glyphs
            .iter()
            .map(|g| (g.offset, g.wide))
            .collect::<Vec<_>>(),
        [(0, true), (2, true)]
    );
    let inked = glyphs.iter().filter(|g| !g.slot.is_empty()).count() as u32;
    assert_eq!(primitive.overlay.top, 3 + inked);
    assert!(sink.take().is_empty(), "a preedit is not input");

    send(
        &mut terminal,
        Kind::Ime(ImeEvent::Commit("\u{65e5}\u{672c}".to_owned())),
    );
    assert_eq!(sink.take(), "\u{65e5}\u{672c}".as_bytes().to_vec());
    assert!(!terminal.ime.is_composing());
    assert_eq!(
        terminal.primitive(true).overlay.top,
        1,
        "the cursor is back"
    );
}

#[test]
fn the_alternate_screen_has_no_scrollback_view() {
    let (mut terminal, _) = wired(2, 10, Box::new(EscapePolicy::default()));
    terminal.feed(b"1\r\n2\r\n3\r\n4");
    terminal.scroll_display(-2);
    terminal.feed(b"\x1b[?1049h");
    assert_eq!(terminal.top_abs(), terminal.live_abs());
    terminal.scroll_display(-1);
    assert_eq!(terminal.top_abs(), terminal.live_abs());
}

#[test]
fn message_debug_output_hides_typed_and_pasted_text() {
    let kinds = [
        Kind::Input(b"hunter2".to_vec()),
        Kind::Paste("hunter2".to_owned()),
        Kind::Ime(ImeEvent::Commit("hunter2".to_owned())),
        Kind::Ime(ImeEvent::Preedit("hunter2".to_owned(), None)),
    ];
    for kind in kinds {
        let shown = format!("{kind:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(value) = future.as_mut().poll(&mut context) {
            return value;
        }
        std::thread::yield_now();
    }
}

/// Renders through the real wgpu pipeline into an offscreen texture, the way iced does
/// (viewport = widget bounds times scale, at a fractional position), and checks that every
/// pixel of a glyph equals its atlas bitmap tinted by the cell color: texels map 1:1 to
/// framebuffer pixels at 1x, 1.25x and 1.5x, so nothing is resampled or blurred.
///
/// Needs a wgpu adapter (a software one such as WARP or llvmpipe is fine); run with
/// `cargo test -p transitus-app -- --ignored gpu_render`.
#[test]
#[ignore = "needs a GPU adapter"]
fn gpu_render_is_pixel_exact_at_fractional_scales() {
    use iced::wgpu;
    use iced::widget::shader::{Pipeline as _, Primitive as _, Viewport};

    use super::glyph_atlas::{GlyphStyle, Rasterizer as _};

    const W: u32 = 256;
    const H: u32 = 128;
    let instance = wgpu::Instance::new(&wgpu::InstanceDescriptor::default());
    let Ok(adapter) = block_on(instance.request_adapter(&wgpu::RequestAdapterOptions::default()))
    else {
        eprintln!("no wgpu adapter available; skipped");
        return;
    };
    eprintln!("adapter: {:?}", adapter.get_info());
    let (device, queue) =
        block_on(adapter.request_device(&wgpu::DeviceDescriptor::default())).expect("device");
    let format = wgpu::TextureFormat::Rgba8Unorm;
    let mut pipeline = cell_pipeline::Pipeline::new(&device, &queue, format);

    for scale in [1.0_f32, 1.25, 1.5] {
        let fonts = Fonts::embedded();
        let mut terminal = terminal(2, 8);
        terminal.scale = scale;
        terminal.feed(b"\x1b[31mH\x1b[0mx");
        let primitive = terminal.primitive(false);
        let bounds = Rectangle::new(Point::new(3.3, 2.7), Size::new(100.0, 60.0));
        let viewport = Viewport::with_physical_size(Size::new(W, H), scale);
        primitive.prepare(&mut pipeline, &device, &queue, &bounds, &viewport);

        let target = device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size: wgpu::Extent3d {
                width: W,
                height: H,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = target.create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        let physical = bounds * scale;
        let clip = physical.snap().expect("visible");
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: None,
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    depth_slice: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color {
                            r: 1.0,
                            g: 0.0,
                            b: 1.0,
                            a: 1.0,
                        }),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
            });
            // What iced does before `Primitive::draw`.
            pass.set_viewport(
                physical.x,
                physical.y,
                physical.width,
                physical.height,
                0.0,
                1.0,
            );

            pass.set_scissor_rect(clip.x, clip.y, clip.width, clip.height);
            assert!(primitive.draw(&pipeline, &mut pass));
        }
        let readback = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: u64::from(W * H * 4),
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &target,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &readback,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(W * 4),
                    rows_per_image: Some(H),
                },
            },
            wgpu::Extent3d {
                width: W,
                height: H,
                depth_or_array_layers: 1,
            },
        );
        queue.submit([encoder.finish()]);
        readback
            .slice(..)
            .map_async(wgpu::MapMode::Read, |result| result.expect("map"));
        device
            .poll(wgpu::PollType::wait_indefinitely())
            .expect("poll");
        let pixels = readback.slice(..).get_mapped_range().to_vec();
        let at = |x: u32, y: u32| {
            let i = ((y * W + x) * 4) as usize;
            [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
        };

        // Outside the widget: untouched. Inside the padding: the terminal background.
        assert_eq!(at(0, 0), [255, 0, 255, 255], "scale {scale}");
        assert_eq!(at(clip.x + 1, clip.y + 1), [0, 0, 0, 255], "scale {scale}");

        // The red `H`: every framebuffer pixel equals the atlas coverage times red.
        let (metrics, glyph) = {
            let shared = terminal.lock_shared();
            (
                shared.metrics.expect("built"),
                shared.frame.cell(0, 0).expect("H").glyph,
            )
        };
        let bitmap = fonts
            .with(|f| f.rasterize("H", GlyphStyle::default(), &metrics))
            .expect("ink");
        let globals = Globals::new(
            bounds,
            scale,
            &metrics,
            padding_px(scale),
            (512, 512),
            false,
        );
        let x0 = physical.x + globals.origin[0] + f32::from(glyph.left);
        let y0 = physical.y + globals.origin[1] + f32::from(glyph.top);
        assert_eq!(
            (x0.fract(), y0.fract()),
            (0.0, 0.0),
            "glyph on whole pixels at {scale}"
        );
        let red = f32::from(terminal.parser.palette().get(ColorSlot::Indexed(1)).r);
        let mut inked = 0;
        for gy in 0..u32::from(bitmap.height) {
            for gx in 0..u32::from(bitmap.width) {
                let coverage =
                    bitmap.pixels[((gy * u32::from(bitmap.width) + gx) * 4 + 3) as usize];
                let expected = (red * f32::from(coverage) / 255.0).round() as i32;
                let actual = at(x0 as u32 + gx, y0 as u32 + gy);
                assert!(
                    (i32::from(actual[0]) - expected).abs() <= 1
                        && actual[1] == 0
                        && actual[2] == 0,
                    "scale {scale}: pixel ({gx},{gy}) is {actual:?}, expected red {expected}"
                );
                inked += usize::from(coverage > 0);
            }
        }
        assert!(inked > 10, "the glyph has ink at {scale}");
    }
}
