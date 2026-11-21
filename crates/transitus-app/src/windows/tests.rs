use super::*;

fn registry_with(roles: &[WindowRole]) -> (WindowRegistry, Vec<window::Id>) {
    let mut registry = WindowRegistry::default();
    let ids = roles
        .iter()
        .map(|role| {
            let id = window::Id::unique();
            registry.insert(id, *role);
            registry.opened(id);
            id
        })
        .collect();
    (registry, ids)
}

fn event(registry: &mut WindowRegistry, id: window::Id, event: window::Event) -> Update<Message> {
    registry.update(Message::Event(id, event), std::convert::identity)
}

#[test]
fn the_launcher_entry_matches_the_window_class() {
    let desktop = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/appimage/transitus.desktop");
    let text = std::fs::read_to_string(desktop).unwrap();

    let class = text
        .lines()
        .find_map(|line| line.strip_prefix("StartupWMClass="));

    assert_eq!(class, Some(APPLICATION_ID));
}

#[cfg(target_os = "linux")]
#[test]
fn every_window_carries_the_application_id() {
    let request = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));

    assert_eq!(
        request.settings().platform_specific.application_id,
        APPLICATION_ID
    );
}

#[test]
fn opening_registers_the_window_until_it_closes() {
    let mut registry = WindowRegistry::default();
    let (id, _task) = registry.open(
        WindowRole::Workspace,
        &WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0)),
    );
    assert_eq!(registry.role(id), Some(WindowRole::Workspace));
    assert_eq!(
        registry.info(id).map(|i| i.lifecycle),
        Some(Lifecycle::Opening)
    );

    let _ = event(
        &mut registry,
        id,
        window::Event::Opened {
            position: None,
            size: Size::new(800.0, 600.0),
        },
    );
    assert_eq!(
        registry.info(id).map(|i| i.lifecycle),
        Some(Lifecycle::Open)
    );

    let _: Task<()> = registry.close(id);
    assert_eq!(
        registry.info(id).map(|i| i.lifecycle),
        Some(Lifecycle::Closing)
    );
    assert!(registry.contains(id), "gone only once iced reports it");

    let update = event(&mut registry, id, window::Event::Closed);
    assert_eq!(
        update.closed.map(|c| (c.id, c.role)),
        Some((id, WindowRole::Workspace))
    );
    assert!(registry.is_empty());
    assert!(
        event(&mut registry, id, window::Event::Closed)
            .closed
            .is_none()
    );
}

/// A registry of open windows, each placed at (x, y) with `size` on a monitor of `scale`.
fn placed(placements: &[(WindowRole, Point, Size, f32)]) -> (WindowRegistry, Vec<window::Id>) {
    let roles: Vec<_> = placements.iter().map(|p| p.0).collect();
    let (mut registry, ids) = registry_with(&roles);
    for (id, (_, position, size, scale)) in ids.iter().zip(placements) {
        assert!(registry.set_scale_factor(*id, *scale));
        let _ = event(&mut registry, *id, window::Event::Resized(*size));
        let _ = event(&mut registry, *id, window::Event::Moved(*position));
    }
    (registry, ids)
}

fn any_role(_: WindowRole) -> bool {
    true
}

#[test]
fn a_cursor_over_another_window_resolves_to_it_and_between_windows_to_none() {
    let size = Size::new(800.0, 600.0);
    let (registry, ids) = placed(&[
        (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
        (WindowRole::Workspace, Point::new(1000.0, 0.0), size, 1.0),
    ]);

    // The second window starts at x 1000 of the desktop, which is 1000 in the main
    // window's coordinates.
    let over = registry.window_at(ids[0], Point::new(1100.0, 100.0), any_role);
    let gap = registry.window_at(ids[0], Point::new(900.0, 100.0), any_role);
    let below = registry.window_at(ids[0], Point::new(1100.0, 700.0), any_role);

    assert_eq!(over, Some(ids[1]));
    assert_eq!(gap, None);
    assert_eq!(below, None);
}

#[test]
fn the_source_window_and_unaccepted_roles_never_resolve() {
    let size = Size::new(800.0, 600.0);
    let (registry, ids) = placed(&[
        (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
        (WindowRole::Settings, Point::new(100.0, 100.0), size, 1.0),
    ]);

    let inside_source = Point::new(10.0, 10.0);
    let over_settings = Point::new(300.0, 300.0);

    assert_eq!(registry.window_at(ids[0], inside_source, any_role), None);
    assert_eq!(
        registry.window_at(ids[0], over_settings, any_role),
        Some(ids[1])
    );
    assert_eq!(
        registry.window_at(ids[0], over_settings, |role| matches!(
            role,
            WindowRole::Main | WindowRole::Workspace
        )),
        None
    );
}

#[test]
fn a_monitor_left_of_the_primary_resolves_through_negative_coordinates() {
    let size = Size::new(800.0, 600.0);
    let (registry, ids) = placed(&[
        (WindowRole::Main, Point::new(100.0, 100.0), size, 1.0),
        (WindowRole::Workspace, Point::new(-900.0, 100.0), size, 1.0),
    ]);

    let over = registry.window_at(ids[0], Point::new(-500.0, 50.0), any_role);

    assert_eq!(over, Some(ids[1]));
}

#[test]
fn windows_on_monitors_of_different_scale_compare_in_physical_pixels() {
    // The main window sits at 100% from x 0. The second is on a 150% monitor that starts at
    // physical x 2000, so its logical position is 2000 / 1.5.
    let (registry, ids) = placed(&[
        (
            WindowRole::Main,
            Point::new(0.0, 0.0),
            Size::new(1000.0, 700.0),
            1.0,
        ),
        (
            WindowRole::Workspace,
            Point::new(2000.0 / 1.5, 0.0),
            Size::new(400.0, 300.0),
            1.5,
        ),
    ]);

    // Physical x 2300 is inside the second window (2000..2600) but logical 2300 is not.
    let inside = registry.window_at(ids[0], Point::new(2300.0, 100.0), any_role);
    let past = registry.window_at(ids[0], Point::new(2700.0, 100.0), any_role);
    // From the second window (scale 1.5) back into the first: logical (-1000, 50) is
    // physical (2000 - 1500, 75), inside the main window.
    let back = registry.window_at(ids[1], Point::new(-1000.0, 50.0), any_role);

    assert_eq!(inside, Some(ids[1]));
    assert_eq!(past, None);
    assert_eq!(back, Some(ids[0]));
}

#[test]
fn overlapping_windows_resolve_to_the_most_recently_focused() {
    let size = Size::new(800.0, 600.0);
    let (mut registry, ids) = placed(&[
        (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
        (WindowRole::Workspace, Point::new(1000.0, 0.0), size, 1.0),
        (WindowRole::Workspace, Point::new(1100.0, 0.0), size, 1.0),
    ]);
    let cursor = Point::new(1300.0, 100.0);

    let _ = event(&mut registry, ids[1], window::Event::Focused);
    assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[1]));

    let _ = event(&mut registry, ids[2], window::Event::Focused);
    assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[2]));
}

#[test]
fn an_unknown_position_or_a_minimized_window_resolves_to_none() {
    let size = Size::new(800.0, 600.0);
    let (mut registry, ids) = placed(&[
        (WindowRole::Main, Point::new(0.0, 0.0), size, 1.0),
        (WindowRole::Workspace, Point::new(1000.0, 0.0), size, 1.0),
    ]);
    let cursor = Point::new(1100.0, 100.0);
    assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[1]));

    let _ = event(&mut registry, ids[1], window::Event::Resized(Size::ZERO));
    assert_eq!(registry.window_at(ids[0], cursor, any_role), None);

    let _ = event(&mut registry, ids[1], window::Event::Resized(size));
    assert_eq!(registry.window_at(ids[0], cursor, any_role), Some(ids[1]));
    registry.windows.get_mut(&ids[0]).expect("source").position = None;
    assert_eq!(
        registry.window_at(ids[0], cursor, any_role),
        None,
        "the source position is unknown"
    );
    registry.windows.get_mut(&ids[0]).expect("source").position = Some(Point::ORIGIN);
    registry.windows.get_mut(&ids[1]).expect("target").position = None;
    assert_eq!(
        registry.window_at(ids[0], cursor, any_role),
        None,
        "the target position is unknown"
    );
}

#[test]
fn a_window_point_maps_to_the_desktop_and_inside_tests_the_content_area() {
    let (mut registry, ids) = placed(&[(
        WindowRole::Main,
        Point::new(200.0, 50.0),
        Size::new(800.0, 600.0),
        1.5,
    )]);
    let main = ids[0];

    assert_eq!(
        registry.desktop_point(main, Point::new(-30.0, 10.0)),
        Some(Point::new(170.0, 60.0))
    );
    assert!(registry.contains_point(main, Point::new(799.0, 0.0)));
    assert!(!registry.contains_point(main, Point::new(800.0, 10.0)));
    assert!(!registry.contains_point(main, Point::new(10.0, -1.0)));

    registry.windows.get_mut(&main).expect("main").position = None;
    assert_eq!(registry.desktop_point(main, Point::ORIGIN), None);
}

#[test]
fn each_window_keeps_its_own_scale_factor() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
    let (main, other) = (ids[0], ids[1]);
    assert_eq!(registry.scale_factor(main), None, "unknown until reported");

    let _ = registry.update(Message::ScaleFactor(main, 1.0), std::convert::identity);
    let _ = registry.update(Message::ScaleFactor(other, 1.5), std::convert::identity);
    assert_eq!(registry.scale_factor(main), Some(1.0));
    assert_eq!(registry.scale_factor(other), Some(1.5));

    // The second window moves to a 200% monitor; the first is unaffected.
    let _ = event(&mut registry, other, window::Event::Rescaled(2.0));
    assert_eq!(registry.scale_factor(main), Some(1.0));
    assert_eq!(registry.scale_factor(other), Some(2.0));
}

#[test]
fn implausible_scale_factors_are_ignored() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main]);
    assert!(registry.set_scale_factor(ids[0], 1.25));
    for bogus in [0.0, -1.0, f32::NAN, f32::INFINITY, 100.0] {
        assert!(!registry.set_scale_factor(ids[0], bogus), "{bogus}");
    }
    assert_eq!(registry.scale_factor(ids[0]), Some(1.25));
    assert!(!registry.set_scale_factor(window::Id::unique(), 1.0));
}

#[test]
fn monitor_sizes_are_recorded_per_window() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
    let size = Size::new(2560.0, 1440.0);
    let _ = registry.update(
        Message::MonitorSize(ids[1], Some(size)),
        std::convert::identity,
    );
    assert_eq!(registry.monitor_size(ids[1]), Some(size));
    assert_eq!(registry.monitor_size(ids[0]), None);
}

fn small_request() -> WindowRequest {
    WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0))
}

/// A registry whose main window has focus and that then opens a window returning focus.
fn returning_focus() -> (WindowRegistry, window::Id, window::Id) {
    let (mut registry, ids) = registry_with(&[WindowRole::Main]);
    let _ = event(&mut registry, ids[0], window::Event::Focused);
    let (opened, _task) = registry.open_returning_focus(WindowRole::ScriptRun, &small_request());
    (registry, ids[0], opened)
}

#[test]
fn a_window_opened_returning_focus_hands_focus_back_once_it_has_taken_it() {
    let (mut registry, main, opened) = returning_focus();

    let _ = event(&mut registry, main, window::Event::Unfocused);
    let first = event(&mut registry, opened, window::Event::Focused);
    let again = event(&mut registry, opened, window::Event::Focused);

    assert_eq!(
        first.task.units(),
        1,
        "one gain_focus for the window it came from"
    );
    assert_eq!(again.task.units(), 0, "only once");
}

#[test]
fn nothing_is_handed_back_before_the_new_window_has_focus_or_for_another_window() {
    let (mut registry, main, opened) = returning_focus();

    let other = event(&mut registry, main, window::Event::Focused);

    assert_eq!(other.task.units(), 0);
    assert_eq!(
        event(&mut registry, opened, window::Event::Focused)
            .task
            .units(),
        1,
        "the pending hand-back survived the other window's event"
    );
}

#[test]
fn no_focus_is_handed_back_when_no_window_of_the_app_had_it() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main]);
    let _ = event(&mut registry, ids[0], window::Event::Unfocused);
    let (opened, _task) = registry.open_returning_focus(WindowRole::ScriptRun, &small_request());

    let update = event(&mut registry, opened, window::Event::Focused);

    assert_eq!(update.task.units(), 0);
}

#[test]
fn a_plain_open_hands_nothing_back() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main]);
    let _ = event(&mut registry, ids[0], window::Event::Focused);
    let (opened, _task) = registry.open(WindowRole::ScriptRun, &small_request());

    let update = event(&mut registry, opened, window::Event::Focused);

    assert_eq!(update.task.units(), 0);
}

#[test]
fn closing_either_window_forgets_the_hand_back() {
    for close_first in [true, false] {
        let (mut registry, main, opened) = returning_focus();
        let gone = if close_first { main } else { opened };
        let _ = event(&mut registry, gone, window::Event::Closed);

        let update = event(&mut registry, opened, window::Event::Focused);

        assert_eq!(update.task.units(), 0, "closed the first: {close_first}");
    }
}

#[test]
fn a_window_that_is_closing_is_not_given_focus_back() {
    let (mut registry, main, opened) = returning_focus();
    let _: Task<()> = registry.close(main);

    let update = event(&mut registry, opened, window::Event::Focused);

    assert_eq!(update.task.units(), 0);
}

#[test]
fn closing_the_focused_window_focuses_the_most_recently_used_one() {
    let (mut registry, ids) = registry_with(&[
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::Workspace,
    ]);
    let (main, a, b) = (ids[0], ids[1], ids[2]);
    for id in [a, main, b] {
        let _ = event(&mut registry, id, window::Event::Focused);
    }
    assert_eq!(registry.focused(), Some(b));

    let closed = event(&mut registry, b, window::Event::Closed).closed;
    assert_eq!(
        closed.and_then(|c| c.refocus),
        Some(main),
        "main was used last"
    );
    assert_eq!(registry.focused(), Some(main));

    // Now `a` is used, then closed: focus goes back to main, not to the oldest window.
    let _ = event(&mut registry, a, window::Event::Focused);
    let closed = event(&mut registry, a, window::Event::Closed).closed;
    assert_eq!(closed.and_then(|c| c.refocus), Some(main));
}

#[test]
fn windows_are_listed_by_recent_focus_then_opening_order() {
    let (mut registry, ids) = registry_with(&[
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::Workspace,
        WindowRole::Workspace,
    ]);
    for id in [ids[2], ids[1]] {
        let _ = event(&mut registry, id, window::Event::Focused);
    }
    assert_eq!(
        registry.recent_first(),
        [ids[1], ids[2], ids[0], ids[3]],
        "never-focused windows keep their opening order"
    );

    let _ = event(&mut registry, ids[1], window::Event::Closed);
    let _ = event(&mut registry, ids[3], window::Event::Focused);
    assert_eq!(registry.recent_first(), [ids[3], ids[2], ids[0]]);
}

#[test]
fn with_no_focus_history_the_main_window_gets_focus() {
    let (mut registry, ids) = registry_with(&[
        WindowRole::Workspace,
        WindowRole::Main,
        WindowRole::Workspace,
    ]);
    let _ = event(&mut registry, ids[2], window::Event::Focused);

    let closed = event(&mut registry, ids[2], window::Event::Closed).closed;

    assert_eq!(closed.and_then(|c| c.refocus), Some(ids[1]));
}

#[test]
fn a_window_that_is_closing_is_never_chosen() {
    let (mut registry, ids) = registry_with(&[
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::Workspace,
    ]);
    for id in [ids[0], ids[1], ids[2]] {
        let _ = event(&mut registry, id, window::Event::Focused);
    }
    let _: Task<()> = registry.close(ids[1]);

    let closed = event(&mut registry, ids[2], window::Event::Closed).closed;

    assert_eq!(closed.and_then(|c| c.refocus), Some(ids[0]));
}

#[test]
fn focus_is_not_moved_when_the_closed_window_did_not_have_it() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
    let (main, other) = (ids[0], ids[1]);
    let _ = event(&mut registry, other, window::Event::Focused);
    let _ = event(&mut registry, main, window::Event::Focused);

    // A background window closes: the focused window keeps focus.
    let closed = event(&mut registry, other, window::Event::Closed).closed;
    assert_eq!(closed.and_then(|c| c.refocus), None);
    assert_eq!(registry.focused(), Some(main));

    // Another application has focus: closing ours never steals it back.
    let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::Workspace]);
    let _ = event(&mut registry, ids[1], window::Event::Focused);
    let _ = event(&mut registry, ids[1], window::Event::Unfocused);
    let closed = event(&mut registry, ids[1], window::Event::Closed).closed;
    assert_eq!(closed.and_then(|c| c.refocus), None);
    assert_eq!(registry.focused(), None);
}

#[test]
fn events_for_unknown_windows_change_nothing() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main]);
    let stranger = window::Id::unique();
    let _ = event(&mut registry, stranger, window::Event::Focused);
    let _ = event(&mut registry, stranger, window::Event::Rescaled(2.0));
    assert_eq!(registry.focused(), None);
    assert_eq!(registry.ids().collect::<Vec<_>>(), ids);
}

#[test]
fn roles_are_listed_oldest_first() {
    let (registry, ids) = registry_with(&[
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::Workspace,
    ]);
    assert_eq!(
        registry
            .ids_with_role(WindowRole::Workspace)
            .collect::<Vec<_>>(),
        [ids[1], ids[2]]
    );
}

#[test]
fn only_lifecycle_events_are_subscribed() {
    let id = window::Id::unique();
    let status = event::Status::Ignored;
    let window_event = |e| iced::Event::Window(e);
    assert!(lifecycle_event(window_event(window::Event::Focused), status, id).is_some());
    assert!(lifecycle_event(window_event(window::Event::Rescaled(1.5)), status, id).is_some());
    assert!(
        lifecycle_event(window_event(window::Event::Resized(Size::ZERO)), status, id).is_some(),
        "a resize may be a maximize or restore"
    );
    assert!(
        lifecycle_event(
            window_event(window::Event::Moved(Point::ORIGIN)),
            status,
            id
        )
        .is_some(),
        "dialogs open over the main window's position"
    );
    assert!(lifecycle_event(window_event(window::Event::CloseRequested), status, id).is_none());
}

#[test]
fn opening_and_moving_keep_the_windows_position_and_size() {
    let mut registry = WindowRegistry::default();
    let id = window::Id::unique();
    registry.insert(id, WindowRole::Main);
    assert_eq!(registry.geometry(id), None, "nothing reported yet");

    let _ = event(
        &mut registry,
        id,
        window::Event::Opened {
            position: Some(Point::new(10.0, 20.0)),
            size: Size::new(800.0, 600.0),
        },
    );
    let _ = event(
        &mut registry,
        id,
        window::Event::Moved(Point::new(-1500.0, 40.0)),
    );
    let _ = event(
        &mut registry,
        id,
        window::Event::Resized(Size::new(900.0, 700.0)),
    );

    assert_eq!(
        registry.geometry(id),
        Some(Geometry {
            size: Size::new(900.0, 700.0),
            position: Some(Point::new(-1500.0, 40.0)),
            maximized: false,
            scale: None,
        })
    );
    assert_eq!(registry.geometry(window::Id::unique()), None);
}

fn restored(registry: &WindowRegistry, id: window::Id) -> Option<Geometry> {
    registry.info(id).and_then(|info| info.restored)
}

/// Reports a move and a resize, then the answer to the maximized query they trigger.
fn settle(registry: &mut WindowRegistry, id: window::Id, bounds: (Point, Size), maximized: bool) {
    let _ = event(registry, id, window::Event::Moved(bounds.0));
    let _ = event(registry, id, window::Event::Resized(bounds.1));
    let _ = registry.update(Message::Maximized(id, maximized), std::convert::identity);
}

#[test]
fn only_bounds_confirmed_not_maximized_become_the_restored_bounds() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main]);
    let id = ids[0];
    let normal = (Point::new(120.0, 80.0), Size::new(900.0, 700.0));
    let expected = Geometry {
        size: normal.1,
        position: Some(normal.0),
        maximized: false,
        scale: None,
    };
    let maximized = (Point::new(-8.0, -8.0), Size::new(1936.0, 1048.0));

    settle(&mut registry, id, normal, false);
    assert_eq!(restored(&registry, id), Some(expected));

    settle(&mut registry, id, maximized, true);
    assert_eq!(
        restored(&registry, id),
        Some(expected),
        "the maximized rectangle is not remembered"
    );

    let minimized = (Point::new(-32_000.0, -32_000.0), Size::ZERO);
    settle(&mut registry, id, minimized, false);
    assert_eq!(
        restored(&registry, id),
        Some(expected),
        "nor a minimized one"
    );

    let parked_with_old_size = (Point::new(-32_000.0, -32_000.0), normal.1);
    settle(&mut registry, id, parked_with_old_size, false);
    assert_eq!(
        restored(&registry, id),
        Some(expected),
        "the parked corner alone is enough to ignore it"
    );

    let moved = (Point::new(300.0, 200.0), Size::new(1000.0, 800.0));
    settle(&mut registry, id, moved, false);
    assert_eq!(
        restored(&registry, id).map(|g| (g.position, g.size)),
        Some((Some(moved.0), moved.1)),
        "a move or resize in the normal state replaces them"
    );

    settle(&mut registry, id, maximized, true);
    let closed = event(&mut registry, id, window::Event::Closed).closed;
    assert_eq!(
        closed.and_then(|c| c.restored),
        Some(Geometry {
            size: moved.1,
            position: Some(moved.0),
            maximized: true,
            scale: None,
        }),
        "closed while maximized: the bounds it restores to"
    );
}

#[test]
fn a_move_asks_whether_the_window_is_maximized_and_the_restored_bounds_carry_the_scale() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::RemoteMonitor]);
    assert!(registry.moved(ids[0], Some(Point::ORIGIN)), "titled");
    assert!(!registry.moved(ids[1], Some(Point::ORIGIN)), "no title bar");
    assert!(!registry.moved(window::Id::unique(), None), "unknown");

    assert!(registry.set_scale_factor(ids[0], 1.5));
    settle(
        &mut registry,
        ids[0],
        (Point::new(10.0, 20.0), Size::new(800.0, 600.0)),
        false,
    );
    assert_eq!(
        registry.restored_geometry(ids[0]).and_then(|g| g.scale),
        Some(1.5)
    );
}

#[test]
fn a_window_never_resized_closes_with_no_restored_size() {
    let (mut registry, ids) = registry_with(&[WindowRole::Settings]);
    let _ = event(
        &mut registry,
        ids[0],
        window::Event::Opened {
            position: None,
            size: Size::new(720.0, 640.0),
        },
    );
    let closed = event(&mut registry, ids[0], window::Event::Closed).closed;
    assert_eq!(closed.map(|c| c.restored), Some(None));
}

#[test]
fn scoping_keeps_own_and_windowless_messages_only() {
    let (mine, other) = (window::Id::unique(), window::Id::unique());
    assert!(belongs_to(mine, Some(mine)));
    assert!(belongs_to(mine, None));
    assert!(!belongs_to(mine, Some(other)));
}

#[test]
fn requests_carry_their_settings() {
    let request = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0))
        .at(Point::new(10.0, 20.0));
    assert_eq!(request.settings().size, Size::new(800.0, 600.0));
    assert!(matches!(
        request.settings().position,
        Position::Specific(p) if p == Point::new(10.0, 20.0)
    ));

    let fullscreen = WindowRequest::borderless_fullscreen_at(Point::new(1920.0, 0.0));
    assert!(fullscreen.settings().fullscreen && !fullscreen.settings().decorations);
}

#[test]
fn every_request_constructor_sets_the_application_icon() {
    let sized = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));
    let fullscreen = WindowRequest::borderless_fullscreen_at(Point::ORIGIN);
    assert!(sized.settings().icon.is_some());
    assert!(fullscreen.settings().icon.is_some());
}

#[test]
fn only_a_window_that_asks_before_closing_keeps_its_close_button_from_closing_it() {
    let sized = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));
    let fullscreen = WindowRequest::borderless_fullscreen_at(Point::ORIGIN);
    assert!(sized.settings().exit_on_close_request);
    assert!(fullscreen.settings().exit_on_close_request);

    let asking = sized.asking_before_close();
    assert!(!asking.settings().exit_on_close_request);
    assert!(
        asking.settings().icon.is_some(),
        "the base settings are kept"
    );
}

#[test]
fn decorations_follow_the_role_and_the_title_bar_style() {
    let request = WindowRequest::sized(Size::new(800.0, 600.0), Size::new(400.0, 300.0));
    let titled = [
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::SessionProperties,
        WindowRole::Settings,
        WindowRole::ImportExport,
        WindowRole::Credentials,
        WindowRole::Profiles,
        WindowRole::BulkProperties,
        WindowRole::ThemeEditor,
        WindowRole::FileViewer,
        WindowRole::Update,
        WindowRole::FailureDetail,
        WindowRole::ScriptProperties,
        WindowRole::ScriptRun,
        WindowRole::ScriptBulk,
        WindowRole::SessionWarnings,
        WindowRole::SessionDetails,
        WindowRole::LiveForwards,
        WindowRole::LogFormatHelp,
        WindowRole::Keymaps,
        WindowRole::SendOptions,
        WindowRole::TriggerFailures,
    ];
    for role in titled {
        assert!(
            !request
                .settings_for(role, TitleBarStyle::Custom)
                .decorations
        );
        assert!(
            request
                .settings_for(role, TitleBarStyle::Native)
                .decorations
        );
    }
    for style in [TitleBarStyle::Custom, TitleBarStyle::Native] {
        assert!(
            request
                .settings_for(WindowRole::RemoteMonitor, style)
                .decorations,
            "an ordinary monitor window keeps the OS bar"
        );
        let fullscreen = WindowRequest::borderless_fullscreen_at(Point::ORIGIN)
            .settings_for(WindowRole::RemoteMonitor, style);
        assert!(fullscreen.fullscreen && !fullscreen.decorations);
    }
    let asking = request
        .clone()
        .asking_before_close()
        .settings_for(WindowRole::SessionProperties, TitleBarStyle::Custom);
    assert!(!asking.exit_on_close_request && asking.icon.is_some());
}

#[test]
fn switching_the_style_flips_the_decorations_of_titled_windows_only() {
    let (mut registry, ids) = registry_with(&[
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::RemoteMonitor,
        WindowRole::SessionProperties,
        WindowRole::Workspace,
    ]);
    let _: Task<()> = registry.close(ids[4]);
    assert_eq!(registry.title_bar(), TitleBarStyle::Custom);
    assert!(registry.draws_title_bar(ids[0]));
    assert!(!registry.draws_title_bar(ids[2]));

    let task: Task<()> = registry.set_title_bar(TitleBarStyle::Native);
    assert_eq!(
        task.units(),
        3,
        "main, workspace and properties; not closing"
    );
    assert!(!registry.draws_title_bar(ids[0]));
    let again: Task<()> = registry.set_title_bar(TitleBarStyle::Native);
    assert_eq!(again.units(), 0, "already native");
    let back: Task<()> = registry.set_title_bar(TitleBarStyle::Custom);
    assert_eq!(back.units(), 3);
}

#[test]
fn snap_layouts_follow_the_scale_factor_and_the_title_bar_style() {
    let (mut registry, ids) = registry_with(&[
        WindowRole::Main,
        WindowRole::Workspace,
        WindowRole::RemoteMonitor,
    ]);
    let (main, other, monitor) = (ids[0], ids[1], ids[2]);
    assert_eq!(registry.snap_layouts(main), None, "no scale factor yet");

    for id in ids.iter().copied() {
        let _ = registry.update(Message::ScaleFactor(id, 1.5), std::convert::identity);
    }
    let attached = |role| {
        Some(Hookup::Attach(HitArea::new(
            title_bar::maximize_button(role),
            1.5,
        )))
    };
    assert_eq!(registry.snap_layouts(main), attached(WindowRole::Main));
    assert_eq!(
        registry.snap_layouts(other),
        attached(WindowRole::Workspace)
    );
    assert_eq!(registry.snap_layouts(monitor), None, "no title bar");
    assert_eq!(registry.snap_layouts(window::Id::unique()), None);

    let _ = event(&mut registry, main, window::Event::Rescaled(2.0));
    assert_eq!(
        registry.snap_layouts(main),
        Some(Hookup::Attach(HitArea::new(
            title_bar::maximize_button(WindowRole::Main),
            2.0
        )))
    );

    let _: Task<()> = registry.set_title_bar(TitleBarStyle::Native);
    assert_eq!(registry.snap_layouts(main), Some(Hookup::Detach));
    assert_eq!(registry.snap_layouts(monitor), None);
}

#[test]
fn a_resize_asks_whether_a_titled_window_is_maximized() {
    let (mut registry, ids) = registry_with(&[WindowRole::Main, WindowRole::RemoteMonitor]);
    let resized = |registry: &mut WindowRegistry, id| {
        event(registry, id, window::Event::Resized(Size::new(1.0, 1.0)))
            .task
            .units()
    };
    assert_eq!(resized(&mut registry, ids[0]), 1);
    assert_eq!(resized(&mut registry, ids[1]), 0, "no title bar to update");
    assert!(!registry.is_maximized(ids[0]));

    let _ = registry.update(Message::Maximized(ids[0], true), std::convert::identity);
    assert!(registry.is_maximized(ids[0]));
    let _ = registry.update(Message::Maximized(ids[0], false), std::convert::identity);
    assert!(!registry.is_maximized(ids[0]));
}

#[test]
fn a_broken_icon_is_reported_not_unwrapped() {
    assert!(decode_icon(b"not a png").is_err());
}
