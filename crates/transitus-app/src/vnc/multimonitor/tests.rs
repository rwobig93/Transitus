use transitus_core::settings::WindowMode;
use transitus_display::{LocalInput, Placement, RemoteInputEvent};

use super::*;
use crate::session::test_support::policy;
use crate::windows::WindowRole;

fn screen(id: u32, x: u16, y: u16, width: u16, height: u16) -> Screen {
    Screen {
        id,
        x,
        y,
        width,
        height,
        flags: 0,
    }
}

fn shared(width: u32, height: u32) -> SharedFramebuffer {
    SharedFramebuffer::new(Framebuffer::new(width, height).unwrap())
}

/// A pixel whose bytes encode its desktop position.
fn pixel(x: u32, y: u32) -> [u8; 4] {
    [x as u8, y as u8, 7, 255]
}

fn pixels(rect: Rect) -> Vec<u8> {
    let mut out = Vec::new();
    for y in rect.y..rect.y + rect.height {
        for x in rect.x..rect.x + rect.width {
            out.extend_from_slice(&pixel(x, y));
        }
    }
    out
}

fn draw(x: u16, y: u16, width: u16, height: u16) -> DrawOp {
    DrawOp::Pixels {
        x,
        y,
        width,
        height,
        encoding: 0,
        rgba: pixels(Rect::new(x.into(), y.into(), width.into(), height.into())),
    }
}

/// Whether `target` shows exactly `master`'s pixels of its screen.
fn shows_its_crop(master: &SharedFramebuffer, target: &MonitorTarget) -> bool {
    let master = master.lock();
    let crop = crop(
        &master,
        target.area().intersection(&master.bounds()).unwrap(),
    );
    target.framebuffer.lock().pixels() == crop.as_slice()
}

/// Two screens of a 20x10 desktop, the second one 2 rows lower and 4 short (offset).
fn split_of_two() -> (
    SharedFramebuffer,
    MonitorSplit,
    Vec<MonitorTarget>,
    SplitSink,
) {
    let master = shared(20, 10);
    let split = MonitorSplit::default();
    let targets = vec![
        MonitorTarget {
            screen: screen(1, 0, 0, 12, 10),
            framebuffer: shared(1, 1),
        },
        MonitorTarget {
            screen: screen(2, 12, 2, 8, 6),
            framebuffer: shared(1, 1),
        },
    ];
    let sink = SplitSink::new(master.clone(), split.clone());
    (master, split, targets, sink)
}

#[test]
fn a_rectangle_spanning_two_screens_lands_in_both_crops_and_nowhere_else() {
    let (master, split, targets, mut sink) = split_of_two();
    split.set(&master, targets.clone());
    assert_eq!(
        targets[1].framebuffer.lock().width(),
        8,
        "sized to its screen"
    );
    for target in &targets {
        target.framebuffer.lock().take_dirty();
    }

    // Columns 10..14 of rows 1..9 cross the boundary at x=12 and the second screen's top.
    sink.apply(&[draw(10, 1, 4, 8)]).unwrap();
    for target in &targets {
        assert!(shows_its_crop(&master, target));
    }
    assert_eq!(
        targets[0].framebuffer.lock().take_dirty(),
        [Rect::new(10, 1, 2, 8)]
    );
    assert_eq!(
        targets[1].framebuffer.lock().take_dirty(),
        [Rect::new(0, 0, 2, 6)],
        "only the rows inside the offset screen, in its own coordinates"
    );
    let second = targets[1].framebuffer.lock();
    assert_eq!(
        &second.pixels()[..4],
        &pixel(12, 2),
        "origin maps to (12, 2)"
    );
    drop(second);

    // Rows 0..2 right of x=12 are in no screen: nothing is copied.
    sink.apply(&[draw(14, 0, 6, 2)]).unwrap();
    assert!(targets[1].framebuffer.lock().take_dirty().is_empty());
}

#[test]
fn copies_across_screens_and_resizes_reach_every_crop() {
    let (master, split, targets, mut sink) = split_of_two();
    sink.apply(&[draw(0, 0, 20, 10)]).unwrap();
    split.set(&master, targets.clone());
    // CopyRect from the first screen into the second one.
    sink.apply(&[DrawOp::Copy {
        src_x: 0,
        src_y: 0,
        x: 14,
        y: 4,
        width: 3,
        height: 3,
    }])
    .unwrap();
    assert!(shows_its_crop(&master, &targets[1]));
    assert_eq!(
        &targets[1].framebuffer.lock().pixels()[(2 * 8 + 2) * 4..][..4],
        &pixel(0, 0),
        "the copied block came from the other screen"
    );
    // A resize reset the master; every crop follows (black), and later draws still land.
    sink.apply(&[
        DrawOp::Resize {
            width: 20,
            height: 10,
        },
        draw(19, 9, 1, 1),
    ])
    .unwrap();
    sink.apply(&[DrawOp::Resize {
        width: 24,
        height: 12,
    }])
    .unwrap();
    for target in &targets {
        assert!(shows_its_crop(&master, target));
    }
    // Back to spanning: the monitors are left alone.
    split.clear();
    sink.apply(&[draw(0, 0, 2, 2)]).unwrap();
    assert!(!shows_its_crop(&master, &targets[0]));
}

#[test]
fn a_split_uses_server_heads_when_reported_and_inferred_columns_otherwise() {
    let heads = ScreenLayout::new(
        3200,
        1080,
        vec![screen(7, 0, 0, 1920, 1080), screen(9, 1920, 56, 1280, 1024)],
    )
    .unwrap();
    let plan = SplitPlan::new(Some(&heads), (3200, 1080)).unwrap();
    assert_eq!(plan.source, SplitSource::ServerReported);
    assert_eq!(plan.screens, heads.screens());

    // One head, no layout at all, or a layout for another size: inferred.
    let single = ScreenLayout::single(3840, 1080);
    for server in [Some(&single), None, Some(&heads)] {
        let plan = SplitPlan::new(server, (3840, 1080)).unwrap();
        assert_eq!(plan.source, SplitSource::Inferred);
        assert_eq!(
            plan.screens,
            [screen(0, 0, 0, 1920, 1080), screen(1, 1920, 0, 1920, 1080)]
        );
    }
    assert!(SplitPlan::new(None, (0, 10)).is_none());

    // Hostile layouts are not trusted with windows: too many heads, or full-size heads
    // stacked on each other.
    let many = (0..17).map(|i| screen(i, i as u16, 0, 1, 1)).collect();
    let many = ScreenLayout::new(100, 10, many).unwrap();
    let stacked = (0..3).map(|i| screen(i, 0, 0, 100, 10)).collect();
    let stacked = ScreenLayout::new(100, 10, stacked).unwrap();
    for server in [&many, &stacked] {
        let plan = SplitPlan::new(Some(server), (100, 10)).unwrap();
        assert_eq!(plan.source, SplitSource::Inferred);
    }
}

#[test]
fn fitting_mixed_dpi_monitors_asks_for_physical_sizes_side_by_side_within_the_ceiling() {
    // A 100% 1080p monitor and a 200% 4K monitor, as enumerated (physical pixels).
    let physical = |m: Monitor| Some((m.width, m.height));
    let hd = physical(monitor(0, 1920, 1080, true));
    let uhd = physical(Monitor {
        scale: 2.0,
        ..monitor(1920, 3840, 2160, false)
    });
    assert_eq!((hd, uhd), (Some((1920, 1080)), Some((3840, 2160))));

    // Listed right screen first: the order follows the desktop, ids stay.
    let request = fit_to_monitors(&[
        (screen(9, 1920, 56, 1280, 1024), uhd),
        (screen(7, 0, 0, 1920, 1080), hd),
        (screen(4, 3200, 0, 640, 480), None),
    ])
    .unwrap();
    let layout = request.layout();
    assert_eq!((layout.width(), layout.height()), (6400, 2160));
    assert_eq!(
        layout.screens(),
        [
            screen(7, 0, 0, 1920, 1080),
            screen(9, 1920, 0, 3840, 2160),
            screen(4, 5760, 0, 640, 480),
        ]
    );

    // Each fitted screen is drawn 1:1 on its own monitor, whatever that monitor's scale:
    // no resampling, so no blur (TigerVNC #1617/#870 pattern).
    for (screen, monitor, scale) in [(0, hd, 1.0), (1, uhd, 2.0)] {
        let (w, h) = monitor.unwrap();
        let s = layout.screens()[screen];
        let placement = Placement::new(
            ScaleMode::Smart,
            (w as f32, h as f32),
            (s.width.into(), s.height.into()),
            scale,
            1.0,
        );
        assert!(placement.is_pixel_exact());
        assert_eq!(placement.scale, 1.0);
    }
    // Unfitted, the local scale still picks a whole factor per window: a 1920x1080 screen on
    // the 200% monitor is doubled, on the 100% monitor drawn 1:1.
    let doubled = Placement::new(ScaleMode::Smart, (3840.0, 2160.0), (1920, 1080), 2.0, 1.0);
    assert_eq!((doubled.scale, doubled.is_pixel_exact()), (2.0, true));

    // Three 4K monitors are 11520 wide: refused before sending, with the reason.
    let error = fit_to_monitors(&[
        (screen(1, 0, 0, 10, 10), uhd),
        (screen(2, 10, 0, 10, 10), uhd),
        (screen(3, 20, 0, 10, 10), uhd),
    ])
    .unwrap_err();
    assert_eq!(
        error,
        LayoutError::TooLarge {
            width: 11_520,
            height: 2160
        }
    );
}

fn windows() -> WindowModes {
    let (mut windows, _) = WindowModes::new(WindowMode::Central, policy());
    windows.take_events();
    windows
}

fn monitor(x: i32, width: u32, height: u32, primary: bool) -> Monitor {
    Monitor {
        name: String::new(),
        x,
        y: 0,
        width,
        height,
        scale: 1.0,
        primary,
    }
}

/// A 1920x1080 primary with a 1280x1024 monitor to its right.
fn two_monitors() -> Vec<Monitor> {
    vec![
        monitor(0, 1920, 1080, true),
        monitor(1920, 1280, 1024, false),
    ]
}

#[test]
fn screens_open_on_the_enumerated_monitors_in_order_and_extra_screens_have_none() {
    let mut windows = windows();
    let mut splits = VncSplits::default();
    let parent = TabId::test(902);
    let plan = SplitPlan::inferred((48, 16), 3).unwrap();
    let (targets, _task) = splits.open::<()>(
        parent,
        &plan,
        (48, 16),
        ScaleMode::Smart,
        &two_monitors(),
        &mut windows,
    );
    assert_eq!(targets.len(), 3);
    assert_eq!(
        windows
            .registry()
            .ids_with_role(WindowRole::RemoteMonitor)
            .count(),
        3,
        "one monitor window per screen, all through MonitorWindows"
    );
    assert_eq!(
        splits
            .monitor_sizes(parent)
            .iter()
            .map(|(_, m)| *m)
            .collect::<Vec<_>>(),
        [Some((1920, 1080)), Some((1280, 1024)), None],
        "the third screen has no monitor left"
    );

    // Without enumeration (or with no monitors) every screen is a plain window.
    let (_, _task) =
        splits.open::<()>(parent, &plan, (48, 16), ScaleMode::Smart, &[], &mut windows);
    assert_eq!(splits.monitor_sizes(parent).len(), 3);
    assert!(
        splits
            .monitor_sizes(parent)
            .iter()
            .all(|(_, m)| m.is_none())
    );
}

#[test]
fn split_windows_offset_the_pointer_follow_layouts_and_end_with_their_group() {
    let mut windows = windows();
    let mut splits = VncSplits::default();
    let parent = TabId::test(900);
    let plan = SplitPlan {
        source: SplitSource::ServerReported,
        screens: vec![screen(7, 0, 0, 16, 16), screen(9, 16, 4, 8, 8)],
    };
    let (targets, _task) = splits.open::<()>(
        parent,
        &plan,
        (24, 16),
        ScaleMode::Smart,
        &two_monitors(),
        &mut windows,
    );
    assert_eq!(targets.len(), 2);
    assert_eq!(splits.screen_count(parent), 2);
    assert_eq!(
        windows.registry().len(),
        3,
        "the main window and one per screen"
    );
    let group = splits.group_of(parent).expect("a group");

    // The second screen's window maps its pointer into the desktop at (16, 4).
    let point = |windows: &mut WindowModes, screen: usize, x, y| {
        let mut displays = windows.monitor_displays_mut(group);
        let input = displays[screen].input_mut();
        input.map(LocalInput::FocusGained(
            transitus_display::Modifiers::default(),
        ));
        input.map(LocalInput::PointerMoved { x, y })
    };
    assert_eq!(
        point(&mut windows, 1, 3, 5),
        vec![RemoteInputEvent::PointerMove { x: 19, y: 9 }]
    );

    // The server moved screen 9: same ids, updated in place with a new origin.
    let moved = SplitPlan {
        screens: vec![screen(7, 0, 0, 16, 16), screen(9, 16, 0, 8, 8)],
        ..plan.clone()
    };
    let (resync, _) = splits.resync::<()>(parent, Some(moved), (24, 16), &mut windows);
    assert!(matches!(resync, Resync::Updated(ref t) if t[1].screen.y == 0));
    assert_eq!(
        point(&mut windows, 1, 1, 1),
        vec![RemoteInputEvent::PointerMove { x: 17, y: 1 }]
    );

    // A new screen set ends the split and closes its group.
    let (resync, _) = splits.resync::<()>(
        parent,
        SplitPlan::inferred((24, 16), 2),
        (24, 16),
        &mut windows,
    );
    assert!(matches!(resync, Resync::Ended));
    assert_eq!(splits.screen_count(parent), 0);

    // The group closing (a window closed, or Ctrl+Alt+Enter) ends the split, once.
    let (targets, _) = splits.open::<()>(
        parent,
        &plan,
        (24, 16),
        ScaleMode::Smart,
        &two_monitors(),
        &mut windows,
    );
    assert_eq!(targets.len(), 2);
    let reopened = splits.group_of(parent).unwrap();
    assert_ne!(
        reopened, group,
        "the old group's report does not end the new split"
    );
    assert!(splits.groups_closed(&[group]).is_empty());
    assert_eq!(splits.groups_closed(&[reopened]), [parent]);
    assert_eq!(splits.screen_count(parent), 0);
}

#[test]
fn an_inferred_split_the_server_adopts_stays_open_with_the_server_rectangles() {
    let mut windows = windows();
    let mut splits = VncSplits::default();
    let parent = TabId::test(901);
    let inferred = SplitPlan::inferred((40, 10), 2).unwrap();
    let _ = splits.open::<()>(
        parent,
        &inferred,
        (40, 10),
        ScaleMode::Smart,
        &two_monitors(),
        &mut windows,
    );
    // "Fit remote to monitors" kept ids 0 and 1; the server now reports unequal heads.
    let fitted = SplitPlan {
        source: SplitSource::ServerReported,
        screens: vec![screen(0, 0, 0, 30, 20), screen(1, 30, 0, 60, 40)],
    };
    let (resync, _) = splits.resync::<()>(parent, Some(fitted), (90, 40), &mut windows);
    let Resync::Updated(targets) = resync else {
        panic!("updated in place");
    };
    assert_eq!(targets[1].screen, screen(1, 30, 0, 60, 40));
    assert_eq!(splits.splits[&parent].source, SplitSource::ServerReported);
    assert_eq!(splits.planned_size(parent), Some((90, 40)));
}

/// Against a real server, configured like `transitus-rfb`'s live test (the
/// `ci/vnc-interop.yml` environment contract; `none` and `vncauth` cases only), run by
/// `scripts/vnc-e2e.sh`. TigerVNC is first given two heads (the second one offset) with
/// SetDesktopSize and split along the server-reported screens; other servers are split into
/// inferred columns. Either way every monitor framebuffer must equal its crop of the
/// desktop after a full refresh. TigerVNC's layout is restored afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a live VNC server; see scripts/vnc-e2e.sh"]
async fn vnc_e2e_split_crops_a_live_desktop() {
    use std::time::Duration;

    use transitus_rfb::multimonitor::{ExtendedDesktopSize, LayoutReason};
    use transitus_rfb::security::{
        Credentials, MemoryPinStore, NoIdentityPrompter, NoneSecurity, SecurityNegotiator,
        SecurityRegistry, ServerTrust, VncAuthSecurity,
    };
    use transitus_rfb::session::{
        LinkState, ReconnectPolicy, RfbConnection, SessionEvent, SessionOptions,
    };

    let var = |name: &str| std::env::var(name).unwrap_or_default();
    assert_eq!(var("TRANSITUS_VNC_E2E"), "1", "see scripts/vnc-e2e.sh");
    let (server, host) = (var("TRANSITUS_VNC_SERVER"), var("TRANSITUS_VNC_HOST"));
    let port: u16 = var("TRANSITUS_VNC_PORT").parse().expect("numeric port");
    let mut registry = SecurityRegistry::new();
    let mut credentials = Credentials::new();
    match var("TRANSITUS_VNC_SECURITY").as_str() {
        "none" => {
            registry.register(Arc::new(NoneSecurity));
        }
        "vncauth" => {
            registry.register(Arc::new(VncAuthSecurity));
            credentials = credentials.with_password(var("TRANSITUS_VNC_PASSWORD"));
        }
        other => panic!("the split e2e runs the none and vncauth cases, not {other}"),
    }
    let negotiator = SecurityNegotiator::new(host.clone(), port)
        .with_registry(registry)
        .with_credentials(credentials)
        .with_trust(ServerTrust::new(
            Arc::new(MemoryPinStore::new()),
            Arc::new(NoIdentityPrompter),
        ));
    let master = shared(1, 1);
    let split = MonitorSplit::default();
    let address = (host.clone(), port);
    let mut connection = RfbConnection::spawn(
        move || {
            let address = address.clone();
            async move { tokio::net::TcpStream::connect(address).await }
        },
        negotiator,
        SessionOptions::default(),
        ReconnectPolicy {
            max_attempts: 0,
            ..ReconnectPolicy::default()
        },
        Box::new(SplitSink::new(master.clone(), split.clone())),
    );

    // Handles events for `time`, keeping the layouts.
    async fn settle(
        connection: &mut RfbConnection,
        layouts: &mut Vec<ExtendedDesktopSize>,
        time: Duration,
    ) {
        let deadline = tokio::time::Instant::now() + time;
        while let Ok(event) = tokio::time::timeout_at(deadline, connection.events.recv()).await {
            match event.expect("the connection task is alive") {
                SessionEvent::Redraw => connection.handle.redraw_taken(),
                SessionEvent::DesktopLayout => layouts.extend(connection.handle.take_layouts()),
                SessionEvent::Link(LinkState::Closed { error }) => {
                    panic!("{error:?}")
                }
                _ => {}
            }
        }
    }
    let size = |master: &SharedFramebuffer| {
        let framebuffer = master.lock();
        (framebuffer.width() as u16, framebuffer.height() as u16)
    };

    let mut layouts = Vec::new();
    settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
    let original = size(&master);
    let initial = layouts.last().map(|layout| layout.layout.clone());
    if server == "tigervnc" {
        let first = initial
            .as_ref()
            .and_then(|layout| layout.screens().first())
            .map_or(0, |screen| screen.id);
        let request = SetDesktopSize::enclosing(vec![
            screen(first, 0, 0, 800, 600),
            screen(first.wrapping_add(1), 800, 64, 640, 480),
        ])
        .unwrap();
        assert!(connection.handle.set_desktop_size(request));
        settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
    }
    let layout = layouts
        .iter()
        .rev()
        .find(|layout| !layout.is_refusal())
        .map(|layout| layout.layout.clone());
    let plan = SplitPlan::new(layout.as_ref(), size(&master)).expect("a desktop");
    eprintln!(
        "{server}:{port}: {:?} split of {:?}: {:?}",
        plan.source,
        size(&master),
        plan.screens
    );
    let expected = if server == "tigervnc" {
        SplitSource::ServerReported
    } else {
        SplitSource::Inferred
    };
    assert_eq!(plan.source, expected);

    let targets: Vec<_> = plan
        .screens
        .iter()
        .map(|screen| MonitorTarget {
            screen: *screen,
            framebuffer: shared(1, 1),
        })
        .collect();
    split.set(&master, targets.clone());
    assert!(connection.handle.refresh());
    settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
    for target in &targets {
        assert!(
            shows_its_crop(&master, target),
            "{server}: screen {} shows its crop",
            target.screen.id
        );
    }
    // How telling the comparison is: a uniform desktop would match trivially.
    let colours = master
        .lock()
        .pixels()
        .as_chunks::<4>()
        .0
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len();
    eprintln!(
        "{server}:{port}: {} screen crops match ({colours} distinct colours on the desktop)",
        targets.len()
    );

    if server == "tigervnc"
        && let Some(initial) = initial
    {
        let original = ScreenLayout::new(original.0, original.1, initial.screens().to_vec())
            .unwrap_or_else(|_| ScreenLayout::single(original.0, original.1));
        layouts.clear();
        assert!(
            connection
                .handle
                .set_desktop_size(SetDesktopSize::new(original).unwrap())
        );
        settle(&mut connection, &mut layouts, Duration::from_secs(3)).await;
        assert!(
            layouts
                .iter()
                .any(|l| l.reason == LayoutReason::ThisClient && !l.is_refusal()),
            "restored"
        );
    }
    assert!(connection.handle.close());
}
