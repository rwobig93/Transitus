use super::*;
use crate::panels::state::ViewItem;

fn id(name: &str) -> PanelId {
    PanelId::new(name)
}

fn dock_with(panels: &[(&str, Slot)]) -> Dock {
    let mut dock = Dock::default();
    for (name, slot) in panels {
        dock.register(id(name), *slot, name.to_string())
            .expect("register");
    }
    dock
}

#[test]
fn a_registered_panel_is_docked_in_its_slot_and_can_collapse() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    assert!(dock.is_docked(&id("tree")));
    assert_eq!(dock.plan(Slot::Left).docked, vec![id("tree")]);
    assert!(dock.plan(Slot::Bottom).is_empty());

    dock.toggle_collapsed(&id("tree"));

    let plan = dock.plan(Slot::Left);
    assert!(plan.docked.is_empty());
    assert_eq!(
        plan.tabs,
        vec![Tab {
            id: id("tree"),
            kind: TabKind::Collapsed,
            open: false,
            active: false,
        }]
    );
    assert_eq!(
        plan.extent(),
        STRIP_THICKNESS,
        "only the thin strip remains"
    );

    dock.toggle_collapsed(&id("tree"));
    assert!(dock.is_docked(&id("tree")));
}

#[test]
fn a_duplicate_id_is_refused() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    assert_eq!(
        dock.register(id("tree"), Slot::Bottom, "tree".to_owned()),
        Err(DockError::Duplicate(id("tree")))
    );
    assert_eq!(dock.slot_of(&id("tree")), Some(Slot::Left));
}

#[test]
fn unpinning_then_moving_focus_away_hides_the_panel_without_moving_the_workspace() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    dock.set_focus(Some(&id("tree")));
    let docked_extent = dock.plan(Slot::Left).extent();

    dock.set_pinned(&id("tree"), false);

    // Unpinning the focused panel keeps it visible, as an overlay.
    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert!(dock.visible_panels().contains(&id("tree")));
    let overlaid = dock.plan(Slot::Left);
    assert_eq!(overlaid.overlay, Some(id("tree")));
    assert_eq!(overlaid.extent(), RAIL_THICKNESS);
    assert!(overlaid.extent() < docked_extent);

    dock.set_focus(None);

    let hidden = dock.plan(Slot::Left);
    assert_eq!(dock.overlay(), None);
    assert!(!dock.visible_panels().contains(&id("tree")));
    assert_eq!(hidden.overlay, None);
    assert_eq!(
        hidden.extent(),
        overlaid.extent(),
        "showing or hiding the overlay never changes the space the slot takes"
    );
    assert_eq!(hidden.tabs[0].kind, TabKind::AutoHide);
}

#[test]
fn an_auto_hide_tab_toggles_the_overlay_and_moving_focus_closes_it() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("hosts", Slot::Left)]);
    dock.set_pinned(&id("tree"), false);
    dock.set_pinned(&id("hosts"), false);
    assert_eq!(dock.overlay(), None);

    dock.tab_clicked(&id("tree"));
    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert_eq!(dock.focus(), Some(&id("tree")));

    // Opening another one replaces the overlay.
    dock.tab_clicked(&id("hosts"));
    assert_eq!(dock.overlay(), Some(&id("hosts")));

    // Clicking the open tab again closes it and drops focus.
    dock.tab_clicked(&id("hosts"));
    assert_eq!(dock.overlay(), None);
    assert_eq!(dock.focus(), None);
}

#[test]
fn clicking_a_collapsed_pinned_tab_docks_and_focuses_it() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    dock.toggle_collapsed(&id("tree"));

    dock.tab_clicked(&id("tree"));

    assert!(dock.is_docked(&id("tree")));
    assert_eq!(dock.focus(), Some(&id("tree")));
    assert_eq!(dock.overlay(), None);
}

#[test]
fn pinning_a_panel_docks_it_and_reveals_a_hidden_slot() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    dock.set_pinned(&id("tree"), false);
    dock.toggle_slot(Slot::Left);
    assert!(!dock.is_slot_visible(Slot::Left));

    dock.set_pinned(&id("tree"), true);

    assert!(dock.is_slot_visible(Slot::Left));
    assert!(dock.is_docked(&id("tree")));
}

#[test]
fn hiding_a_slot_leaves_only_the_strip_and_toggling_restores_it() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("bar", Slot::Left)]);
    let shown = dock.plan(Slot::Left);
    assert_eq!(shown.docked.len(), 2);
    assert_eq!(shown.extent(), shown.size);

    dock.toggle_slot(Slot::Left);
    let hidden = dock.plan(Slot::Left);
    assert!(hidden.docked.is_empty());
    assert_eq!(hidden.tabs.len(), 2);
    assert_eq!(hidden.extent(), STRIP_THICKNESS);

    dock.toggle_slot(Slot::Left);
    assert_eq!(dock.plan(Slot::Left).docked.len(), 2);
}

#[test]
fn hiding_a_slot_closes_its_overlay_and_drops_focus_from_its_docked_panels() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("hosts", Slot::Left)]);
    dock.set_pinned(&id("hosts"), false);
    dock.tab_clicked(&id("hosts"));
    dock.toggle_slot(Slot::Left);
    assert_eq!(dock.overlay(), None);
    assert_eq!(dock.focus(), None);

    dock.toggle_slot(Slot::Left);
    dock.set_focus(Some(&id("tree")));
    dock.toggle_slot(Slot::Left);
    assert_eq!(dock.focus(), None);
}

#[test]
fn focus_cycles_through_visible_panels_and_the_workspace() {
    let mut dock = dock_with(&[
        ("tree", Slot::Left),
        ("hosts", Slot::Left),
        ("notes", Slot::Left),
    ]);
    dock.toggle_collapsed(&id("hosts"));
    dock.set_pinned(&id("notes"), false);

    let mut seen = Vec::new();
    for _ in 0..3 {
        dock.cycle_focus(false);
        seen.push(dock.focus().cloned());
    }
    // The collapsed pinned panel is skipped; the auto-hidden one is reachable and opens.
    assert_eq!(seen, vec![Some(id("tree")), Some(id("notes")), None]);
    assert_eq!(
        dock.overlay(),
        None,
        "leaving the auto-hidden panel closes it"
    );

    dock.cycle_focus(true);
    assert_eq!(dock.focus(), Some(&id("notes")));
    assert_eq!(dock.overlay(), Some(&id("notes")));
    dock.cycle_focus(true);
    assert_eq!(dock.focus(), Some(&id("tree")));
}

#[test]
fn cycling_with_no_panels_keeps_focus_on_the_workspace() {
    let mut dock = Dock::default();
    dock.cycle_focus(false);
    dock.cycle_focus(true);
    assert_eq!(dock.focus(), None);
}

#[test]
fn resizing_follows_the_pointer_and_stays_in_bounds() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
    let start = dock.layout().left.size;

    dock.begin_resize(Slot::Left);
    assert_eq!(dock.resizing(), Some(Slot::Left));
    dock.resize_to(100.0);
    dock.resize_to(160.0);
    assert_eq!(dock.layout().left.size, start + 60.0);

    dock.resize_to(-1.0e6);
    assert_eq!(dock.layout().left.size, Slot::Left.min_size());
    dock.resize_to(1.0e6);
    assert_eq!(dock.layout().left.size, Slot::Left.max_size());
    assert!(dock.end_resize());
    assert!(!dock.end_resize());

    // The bottom edge grows when dragged up, and NaN input is ignored.
    let bottom = dock.layout().bottom.size;
    dock.begin_resize(Slot::Bottom);
    dock.resize_to(500.0);
    dock.resize_to(f32::NAN);
    dock.resize_to(470.0);
    assert_eq!(dock.plan(Slot::Bottom).size, bottom + 30.0);
}

#[test]
fn resizing_without_a_drag_does_nothing() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    let before = dock.layout().clone();
    dock.resize_to(300.0);
    assert_eq!(dock.layout(), &before);
}

#[test]
fn preferences_apply_to_registered_and_later_registered_panels() {
    let mut saved = PanelLayout::default();
    saved.panel_mut(&id("tree")).pinned = false;
    saved.panel_mut(&id("late")).collapsed = true;
    saved.left.size = 333.0;

    let mut dock = dock_with(&[("tree", Slot::Left)]);
    dock.apply_layout(saved);
    dock.register(id("late"), Slot::Left, "late".to_owned())
        .expect("register");

    assert!(!dock.is_pinned(&id("tree")));
    assert!(dock.is_collapsed(&id("late")));
    assert_eq!(dock.plan(Slot::Left).size, 333.0);
}

#[test]
fn the_layout_snapshot_round_trips_through_a_fresh_dock() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("cmd", Slot::Bottom)]);
    dock.set_pinned(&id("tree"), false);
    dock.open_drawer(&id("cmd"));
    dock.toggle_slot(Slot::Left);
    dock.begin_resize(Slot::Left);
    dock.resize_to(10.0);
    dock.resize_to(50.0);
    dock.end_resize();

    let mut restored = Dock::new(dock.layout().clone());
    restored
        .register(id("tree"), Slot::Left, "tree".to_owned())
        .expect("register");
    restored
        .register(id("cmd"), Slot::Bottom, "cmd".to_owned())
        .expect("register");

    assert_eq!(restored.plan(Slot::Left), dock.plan(Slot::Left));
    assert_eq!(restored.drawer(), None, "an open drawer is transient");
    assert_eq!(dock.drawer(), Some(&id("cmd")));
    assert!(!restored.is_slot_visible(Slot::Left));
    assert_eq!(restored.layout(), dock.layout());
}

#[test]
fn unregistering_clears_overlay_and_focus_but_keeps_preferences() {
    let mut dock = dock_with(&[("tree", Slot::Left)]);
    dock.set_pinned(&id("tree"), false);
    dock.tab_clicked(&id("tree"));

    dock.unregister(&id("tree"));

    assert_eq!(dock.overlay(), None);
    assert_eq!(dock.focus(), None);
    assert!(!dock.is_pinned(&id("tree")));
}

fn drawer_tabs(dock: &Dock) -> Vec<(String, bool)> {
    dock.plan(Slot::Bottom)
        .tabs
        .iter()
        .inspect(|tab| assert_eq!(tab.kind, TabKind::Drawer))
        .map(|tab| (tab.id.to_string(), tab.open))
        .collect()
}

fn tabs(open: Option<&str>) -> Vec<(String, bool)> {
    ["cmd", "bars", "scripts"]
        .into_iter()
        .map(|name| (name.to_owned(), Some(name) == open))
        .collect()
}

/// A dock whose drawer opens on hover, as most of these tests exercise; the default is a
/// click.
fn drawer_dock() -> Dock {
    let mut dock = click_drawer_dock();
    dock.set_open_on(Slot::Bottom, OpenOn::Hover);
    dock
}

fn click_drawer_dock() -> Dock {
    dock_with(&[
        ("tree", Slot::Left),
        ("cmd", Slot::Bottom),
        ("bars", Slot::Bottom),
        ("scripts", Slot::Bottom),
    ])
}

#[test]
fn the_drawer_opens_on_a_click_by_default_and_the_session_list_on_hover() {
    let mut dock = click_drawer_dock();

    dock.hover_open(&id("cmd"));
    assert_eq!(
        dock.drawer(),
        None,
        "pointing at a drawer tab opens nothing"
    );

    dock.tab_clicked(&id("cmd"));
    assert_eq!(dock.drawer(), Some(&id("cmd")));
    assert_eq!(dock.focus(), Some(&id("cmd")), "a click opens and focuses");
    dock.hover_close();
    assert_eq!(dock.drawer(), Some(&id("cmd")), "leaving does not close it");
    dock.dismiss_overlay();

    dock.set_pinned(&id("tree"), false);
    dock.hover_open(&id("tree"));
    assert_eq!(
        dock.overlay(),
        Some(&id("tree")),
        "the session list opens on hover"
    );
}

#[test]
fn a_slot_set_to_click_ignores_the_pointer_and_one_set_to_hover_follows_it() {
    let mut dock = click_drawer_dock();
    dock.set_pinned(&id("tree"), false);
    dock.set_open_on(Slot::Left, OpenOn::Click);

    dock.hover_open(&id("tree"));
    assert_eq!(dock.overlay(), None, "the left slot waits for a click");
    dock.tab_clicked(&id("tree"));
    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert_eq!(dock.focus(), Some(&id("tree")));
    dock.tab_clicked(&id("tree"));
    assert_eq!(dock.overlay(), None, "a second click closes it");

    dock.set_open_on(Slot::Bottom, OpenOn::Hover);
    dock.hover_open(&id("bars"));
    assert_eq!(dock.drawer(), Some(&id("bars")));
}

#[test]
fn a_blur_closes_by_its_rule_and_quiets_the_tabs_until_one_is_used() {
    let mut dock = click_drawer_dock();
    dock.tab_clicked(&id("cmd"));
    assert!(!dock.plan(Slot::Bottom).quiet);

    dock.blur(CloseOverlay::Hovered, false);
    assert_eq!(
        dock.drawer(),
        Some(&id("cmd")),
        "opened by a click, it stays"
    );
    assert_eq!(dock.focus(), None);
    assert!(dock.plan(Slot::Bottom).quiet);

    dock.tab_clicked(&id("bars"));
    assert!(!dock.plan(Slot::Bottom).quiet, "a tab was used");

    dock.blur(CloseOverlay::Never, true);
    assert_eq!(dock.drawer(), Some(&id("bars")));
    assert_eq!(dock.focus(), Some(&id("bars")), "focus kept on request");

    dock.blur(CloseOverlay::Any, true);
    assert_eq!(dock.drawer(), None);
    assert_eq!(dock.focus(), None, "focus does not stay on a closed drawer");

    dock.hover_open(&id("tree"));
    assert!(
        dock.plan(Slot::Left).quiet,
        "hovering a tab that opens nothing"
    );
}

#[test]
fn bottom_panels_are_closed_drawer_tabs_that_open_switch_and_close_on_click() {
    let mut dock = drawer_dock();
    let closed = dock.plan(Slot::Bottom);
    assert!(closed.docked.is_empty());
    assert_eq!(drawer_tabs(&dock), tabs(None));
    assert_eq!(closed.extent(), STRIP_THICKNESS, "only the strip");

    dock.tab_clicked(&id("bars"));
    let open = dock.plan(Slot::Bottom);
    assert!(open.docked.is_empty(), "a drawer is never docked");
    assert_eq!(open.overlay, Some(id("bars")));
    assert_eq!(drawer_tabs(&dock), tabs(Some("bars")));
    assert_eq!(dock.overlay(), Some(&id("bars")));
    assert_eq!(dock.drawer(), Some(&id("bars")));
    assert_eq!(
        dock.focus(),
        Some(&id("bars")),
        "an opened panel takes focus"
    );

    dock.tab_clicked(&id("scripts"));
    assert_eq!(dock.drawer(), Some(&id("scripts")));
    assert_eq!(drawer_tabs(&dock), tabs(Some("scripts")));
    assert_eq!(dock.focus(), Some(&id("scripts")));

    dock.tab_clicked(&id("scripts"));
    assert_eq!(dock.drawer(), None);
    assert_eq!(drawer_tabs(&dock), tabs(None));
    assert_eq!(dock.focus(), None, "closing the drawer returns focus");
}

#[test]
fn an_open_drawer_never_takes_space_from_the_workspace() {
    let strip = STRIP_THICKNESS;
    for how in ["click", "code", "hover", "focus"] {
        let mut dock = drawer_dock();
        match how {
            "click" => dock.tab_clicked(&id("cmd")),
            "code" => dock.open_drawer(&id("cmd")),
            "hover" => dock.hover_open(&id("cmd")),
            _ => dock.set_focus(Some(&id("cmd"))),
        }

        let plan = dock.plan(Slot::Bottom);
        assert_eq!(dock.drawer(), Some(&id("cmd")), "{how}");
        assert_eq!(
            plan.extent(),
            strip,
            "{how}: the workspace keeps its height"
        );
        assert!(plan.docked.is_empty(), "{how}");
        assert!(!dock.is_docked(&id("cmd")), "{how}");
        assert!(dock.visible_panels().contains(&id("cmd")), "{how}");
    }
}

#[test]
fn hovering_a_drawer_tab_opens_it_without_focus_and_leaving_closes_it() {
    let mut dock = drawer_dock();

    dock.hover_open(&id("bars"));

    assert_eq!(dock.drawer(), Some(&id("bars")));
    assert_eq!(dock.focus(), None, "hover never takes the keys");
    assert_eq!(drawer_tabs(&dock), tabs(Some("bars")));

    dock.hover_close();

    assert_eq!(dock.drawer(), None);
    assert_eq!(dock.focus(), None);
}

#[test]
fn pointing_at_another_drawer_tab_replaces_a_hover_opened_drawer_only() {
    let mut dock = drawer_dock();
    dock.hover_open(&id("cmd"));
    dock.hover_open(&id("bars"));
    assert_eq!(
        dock.drawer(),
        Some(&id("bars")),
        "hover moves along the strip"
    );
    dock.hover_close();
    assert_eq!(dock.drawer(), None, "and still counts as hover opened");

    dock.tab_clicked(&id("cmd"));
    dock.hover_open(&id("bars"));
    assert_eq!(dock.drawer(), Some(&id("cmd")), "a clicked drawer stays");

    let mut dock = drawer_dock();
    dock.open_drawer(&id("cmd"));
    dock.hover_open(&id("bars"));
    assert_eq!(
        dock.drawer(),
        Some(&id("cmd")),
        "so does one opened by code"
    );
}

#[test]
fn a_drawer_never_replaces_the_overlay_of_a_left_panel_by_hover() {
    let mut dock = drawer_dock();
    dock.set_pinned(&id("tree"), false);
    dock.hover_open(&id("tree"));

    dock.hover_open(&id("cmd"));

    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert_eq!(dock.drawer(), None);
}

#[test]
fn focusing_a_hover_opened_drawer_keeps_it_and_escape_or_focus_elsewhere_closes_it() {
    let mut dock = drawer_dock();
    dock.hover_open(&id("cmd"));

    // A press inside the drawer focuses it.
    dock.set_focus(Some(&id("cmd")));
    dock.hover_close();
    assert_eq!(dock.drawer(), Some(&id("cmd")), "a press inside keeps it");
    assert_eq!(dock.focus(), Some(&id("cmd")));

    // Escape and a click on the backdrop dismiss the overlay.
    dock.dismiss_overlay();
    assert_eq!(dock.drawer(), None);
    assert_eq!(dock.focus(), None, "focus returns to the workspace");

    // F6 into the drawer keeps it as well; focus on the docked tree then closes it.
    dock.cycle_focus(false);
    dock.cycle_focus(false);
    assert_eq!(dock.focus(), Some(&id("cmd")));
    dock.hover_close();
    assert_eq!(dock.drawer(), Some(&id("cmd")), "F6 keeps it");
    dock.set_focus(Some(&id("tree")));
    assert_eq!(dock.drawer(), None, "focus moving on closes it");
    assert_eq!(dock.focus(), Some(&id("tree")));
}

#[test]
fn focusing_a_docked_panel_can_leave_the_overlay_open_and_keeps_how_it_was_opened() {
    let mut dock = drawer_dock();
    dock.hover_open(&id("cmd"));

    dock.set_focus_keeping_overlay(Some(&id("tree")));

    assert_eq!(dock.drawer(), Some(&id("cmd")), "the drawer stays");
    assert_eq!(dock.focus(), Some(&id("tree")), "focus still moves");
    dock.hover_close();
    assert_eq!(dock.drawer(), None, "still the pointer's drawer");

    dock.open_drawer(&id("cmd"));
    dock.set_focus_keeping_overlay(Some(&id("tree")));
    dock.hover_close();
    assert_eq!(dock.drawer(), Some(&id("cmd")), "a drawer opened by code");

    dock.set_focus(Some(&id("tree")));
    assert_eq!(dock.drawer(), None, "plain set_focus closes it");
}

#[test]
fn keeping_the_overlay_is_for_a_docked_target_only() {
    let mut dock = drawer_dock();
    dock.open_drawer(&id("cmd"));

    dock.set_focus_keeping_overlay(Some(&id("bars")));
    assert_eq!(
        dock.drawer(),
        Some(&id("bars")),
        "another drawer takes over"
    );

    dock.set_focus_keeping_overlay(None);
    assert_eq!(dock.drawer(), None, "the workspace closes it");
}

#[test]
fn a_panel_is_visible_when_docked_or_the_overlay() {
    let mut dock = drawer_dock();
    assert!(dock.is_visible(&id("tree")));
    assert!(!dock.is_visible(&id("cmd")));

    dock.open_drawer(&id("cmd"));
    assert!(dock.is_visible(&id("cmd")));
    assert!(!dock.is_visible(&id("bars")));

    dock.toggle_collapsed(&id("tree"));
    assert!(!dock.is_visible(&id("tree")));
}

#[test]
fn a_drawer_opened_from_code_keeps_focus_and_stays_until_dismissed() {
    let mut dock = drawer_dock();
    dock.set_focus(Some(&id("tree")));

    dock.open_drawer(&id("cmd"));
    assert_eq!(dock.drawer(), Some(&id("cmd")));
    assert_eq!(
        dock.focus(),
        Some(&id("tree")),
        "the docked tree keeps focus"
    );
    dock.open_drawer(&id("tree"));
    assert_eq!(dock.drawer(), Some(&id("cmd")), "a left panel is no drawer");

    dock.hover_close();
    assert_eq!(dock.drawer(), Some(&id("cmd")), "leaving does not close it");

    dock.close_drawer();
    assert_eq!(dock.drawer(), None);
    assert!(dock.is_docked(&id("tree")), "the left slot is untouched");
    assert_eq!(dock.focus(), Some(&id("tree")));

    dock.open_drawer(&id("scripts"));
    dock.dismiss_overlay();
    assert_eq!(dock.drawer(), None, "Escape or a click outside closes it");

    dock.open_drawer(&id("scripts"));
    dock.tab_clicked(&id("scripts"));
    assert_eq!(dock.drawer(), None, "its tab closes it");

    dock.set_pinned(&id("tree"), false);
    dock.set_focus(Some(&id("tree")));
    dock.close_drawer();
    assert_eq!(dock.overlay(), Some(&id("tree")), "no drawer to close");
}

#[test]
fn unregistering_the_drawer_panel_closes_the_drawer() {
    let mut dock = drawer_dock();
    dock.tab_clicked(&id("cmd"));
    dock.unregister(&id("bars"));
    assert_eq!(
        dock.drawer(),
        Some(&id("cmd")),
        "another panel leaving keeps it"
    );

    dock.unregister(&id("cmd"));

    assert_eq!(dock.drawer(), None);
    assert_eq!(dock.focus(), None);
    dock.register(id("cmd"), Slot::Bottom, "cmd".to_owned())
        .expect("register");
    assert_eq!(dock.drawer(), None, "a returning panel does not reopen");
}

fn active_tabs(dock: &Dock) -> Vec<String> {
    dock.plan(Slot::Bottom)
        .tabs
        .into_iter()
        .filter(|tab| tab.active)
        .map(|tab| tab.id.as_str().to_owned())
        .collect()
}

#[test]
fn right_clicking_a_drawer_tab_activates_it_without_opening_the_drawer() {
    let mut dock = click_drawer_dock();
    assert_eq!(
        dock.active_drawer(),
        Some(&id("cmd")),
        "the first by default"
    );
    assert_eq!(active_tabs(&dock), ["cmd"]);

    dock.activate_drawer(&id("bars"));

    assert_eq!(dock.active_drawer(), Some(&id("bars")));
    assert_eq!(active_tabs(&dock), ["bars"]);
    assert_eq!(dock.drawer(), None, "the drawer stays closed");
    assert_eq!(dock.focus(), None, "focus does not move");

    dock.toggle_slot(Slot::Bottom);
    assert_eq!(
        dock.drawer(),
        Some(&id("bars")),
        "the shortcut opens the active one"
    );
}

#[test]
fn right_clicking_a_drawer_tab_switches_an_open_drawer_and_keeps_it_open() {
    let mut dock = click_drawer_dock();
    dock.tab_clicked(&id("cmd"));

    dock.activate_drawer(&id("bars"));

    assert_eq!(dock.drawer(), Some(&id("bars")));
    assert_eq!(active_tabs(&dock), ["bars"]);

    dock.activate_drawer(&id("tree"));
    assert_eq!(dock.drawer(), Some(&id("bars")), "a left panel is ignored");
}

#[test]
fn the_active_drawer_follows_clicks_and_hovers_and_falls_back_when_it_goes() {
    let mut dock = drawer_dock();

    dock.tab_clicked(&id("scripts"));
    dock.close_drawer();
    assert_eq!(active_tabs(&dock), ["scripts"], "a click");

    dock.hover_open(&id("bars"));
    dock.hover_close();
    assert_eq!(active_tabs(&dock), ["bars"], "a hover-open");

    dock.unregister(&id("bars"));
    assert_eq!(active_tabs(&dock), ["cmd"], "the first bottom panel");
    assert!(dock.plan(Slot::Left).tabs.iter().all(|tab| !tab.active));

    dock.unregister(&id("cmd"));
    dock.unregister(&id("scripts"));
    assert_eq!(dock.active_drawer(), None);
}

#[test]
fn the_bottom_slot_shortcut_closes_the_drawer_and_reopens_the_last_one() {
    let mut dock = drawer_dock();

    dock.toggle_slot(Slot::Bottom);
    assert_eq!(
        dock.drawer(),
        Some(&id("cmd")),
        "the first when none was used"
    );
    assert_eq!(dock.focus(), Some(&id("cmd")), "the keys go to the panel");

    dock.toggle_slot(Slot::Bottom);
    assert_eq!(dock.drawer(), None);

    dock.hover_open(&id("scripts"));
    dock.hover_close();
    dock.toggle_slot(Slot::Bottom);
    assert_eq!(dock.drawer(), Some(&id("scripts")), "the last one shown");
    dock.toggle_slot(Slot::Bottom);

    dock.unregister(&id("scripts"));
    dock.toggle_slot(Slot::Bottom);
    assert_eq!(dock.drawer(), Some(&id("cmd")), "a gone panel is forgotten");

    assert!(
        dock.is_slot_visible(Slot::Left),
        "the left slot is untouched"
    );
    assert!(dock.is_docked(&id("tree")));
}

#[test]
fn toggling_the_expanded_drawer_twice_leaves_its_saved_size_untouched() {
    let mut dock = drawer_dock();
    dock.tab_clicked(&id("cmd"));
    assert!(dock.resize_by(Slot::Bottom, 24.0));
    let saved = dock.drawer_size(&id("cmd"));
    assert!(!dock.plan(Slot::Bottom).expanded);

    dock.toggle_expanded(&id("cmd"));
    assert!(dock.is_expanded(&id("cmd")));
    assert!(dock.plan(Slot::Bottom).expanded);
    assert_eq!(dock.drawer_size(&id("cmd")), saved);

    dock.toggle_expanded(&id("cmd"));
    assert!(!dock.is_expanded(&id("cmd")));
    assert!(!dock.plan(Slot::Bottom).expanded);
    assert_eq!(dock.plan(Slot::Bottom).size, saved);
}

#[test]
fn only_the_open_drawer_expands_and_the_flag_ends_with_the_drawer() {
    let mut dock = drawer_dock();
    dock.toggle_expanded(&id("cmd"));
    assert!(!dock.is_expanded(&id("cmd")), "a closed drawer");

    dock.tab_clicked(&id("cmd"));
    dock.toggle_expanded(&id("bars"));
    assert!(!dock.is_expanded(&id("bars")), "not the open one");

    dock.toggle_expanded(&id("cmd"));
    dock.close_drawer();
    dock.tab_clicked(&id("cmd"));
    assert!(!dock.is_expanded(&id("cmd")), "closing collapses it");

    dock.toggle_expanded(&id("cmd"));
    dock.tab_clicked(&id("bars"));
    assert!(!dock.is_expanded(&id("cmd")), "another drawer replaces it");
    assert!(!dock.plan(Slot::Bottom).expanded);

    dock.toggle_expanded(&id("bars"));
    dock.unregister(&id("bars"));
    assert!(!dock.is_expanded(&id("bars")), "unregistering drops it");
}

#[test]
fn an_expanded_drawer_has_no_divider_for_the_keyboard() {
    let mut dock = drawer_dock();
    dock.tab_clicked(&id("cmd"));
    dock.toggle_expanded(&id("cmd"));
    let saved = dock.drawer_size(&id("cmd"));

    assert!(!dock.resize_by(Slot::Bottom, 24.0));
    assert_eq!(dock.drawer_size(&id("cmd")), saved);

    dock.toggle_expanded(&id("cmd"));
    assert!(dock.resize_by(Slot::Bottom, 24.0));
}

#[test]
fn the_drawer_height_resizes_within_bounds_and_is_remembered() {
    let mut dock = drawer_dock();
    let start = dock.layout().bottom.size;
    assert!(
        !dock.resize_by(Slot::Bottom, 24.0),
        "a closed drawer has no divider"
    );

    dock.tab_clicked(&id("cmd"));
    assert!(dock.resize_by(Slot::Bottom, 24.0));
    assert_eq!(dock.drawer_size(&id("cmd")), start + 24.0);
    dock.begin_resize(Slot::Bottom);
    dock.resize_to(0.0);
    dock.resize_to(-1.0e6);
    dock.end_resize();
    assert_eq!(dock.drawer_size(&id("cmd")), Slot::Bottom.max_size());

    let mut restored = Dock::new(dock.layout().clone());
    for (name, slot) in [("cmd", Slot::Bottom), ("bars", Slot::Bottom)] {
        restored
            .register(id(name), slot, name.to_string())
            .expect("register");
    }
    assert_eq!(restored.drawer(), None, "an open drawer is not restored");
    assert_eq!(restored.plan(Slot::Bottom).size, Slot::Bottom.max_size());
    assert_eq!(
        restored.drawer_size(&id("bars")),
        start,
        "another drawer keeps the starting height"
    );
}

#[test]
fn each_drawer_remembers_its_own_height_by_drag_and_by_keyboard() {
    let mut dock = drawer_dock();
    let start = Slot::Bottom.default_size();
    assert_eq!(dock.plan(Slot::Bottom).size, start);

    dock.tab_clicked(&id("cmd"));
    dock.begin_resize(Slot::Bottom);
    dock.resize_to(300.0);
    dock.resize_to(250.0);
    dock.end_resize();
    let cmd = start + 50.0;
    assert_eq!(dock.plan(Slot::Bottom).size, cmd);

    dock.tab_clicked(&id("bars"));
    assert_eq!(
        dock.plan(Slot::Bottom).size,
        start,
        "bars still has the default"
    );
    assert!(dock.resize_by(Slot::Bottom, -20.0));
    let bars = start - 20.0;
    assert_eq!(dock.plan(Slot::Bottom).size, bars);

    dock.tab_clicked(&id("cmd"));
    assert_eq!(dock.plan(Slot::Bottom).size, cmd);
    dock.tab_clicked(&id("bars"));
    assert_eq!(dock.plan(Slot::Bottom).size, bars);
    assert_eq!(dock.drawer_size(&id("scripts")), start);

    // A closed drawer's strip keeps the size of the tab that is active.
    dock.close_drawer();
    assert_eq!(dock.plan(Slot::Bottom).size, bars);
    dock.activate_drawer(&id("cmd"));
    assert_eq!(dock.plan(Slot::Bottom).size, cmd);
}

#[test]
fn a_resized_drawer_does_not_change_the_legacy_height_other_drawers_start_from() {
    let mut saved = PanelLayout::default();
    saved.bottom.size = 200.0;
    let mut dock = Dock::new(saved);
    for name in ["cmd", "bars"] {
        dock.register(id(name), Slot::Bottom, name.to_owned())
            .expect("register");
    }
    assert_eq!(dock.drawer_size(&id("cmd")), 200.0);
    assert_eq!(dock.drawer_size(&id("bars")), 200.0);

    dock.open_drawer(&id("cmd"));
    assert!(dock.resize_by(Slot::Bottom, 30.0));
    assert_eq!(dock.drawer_size(&id("cmd")), 230.0);
    assert_eq!(dock.drawer_size(&id("bars")), 200.0);
    assert_eq!(dock.layout().bottom.size, 200.0);
}

#[test]
fn drawers_that_share_a_size_key_share_one_height() {
    let mut dock = Dock::default();
    for name in ["sftp:a", "sftp:b"] {
        dock.register(id(name), Slot::Bottom, "sftp".to_owned())
            .expect("register");
    }
    dock.register(id("cmd"), Slot::Bottom, "cmd".to_owned())
        .expect("register");

    dock.open_drawer(&id("sftp:a"));
    assert!(dock.resize_by(Slot::Bottom, 40.0));
    let tall = Slot::Bottom.default_size() + 40.0;
    dock.open_drawer(&id("sftp:b"));
    assert_eq!(dock.plan(Slot::Bottom).size, tall);
    dock.open_drawer(&id("cmd"));
    assert_eq!(dock.plan(Slot::Bottom).size, Slot::Bottom.default_size());
    assert_eq!(dock.layout().drawer_sizes.len(), 1);
}

#[test]
fn f6_reaches_the_tree_then_every_bottom_panel_and_escape_or_focus_elsewhere_closes_it() {
    let mut dock = drawer_dock();

    let mut seen = Vec::new();
    for _ in 0..5 {
        dock.cycle_focus(false);
        seen.push((dock.focus().cloned(), dock.drawer().cloned()));
    }
    assert_eq!(
        seen,
        vec![
            (Some(id("tree")), None),
            (Some(id("cmd")), Some(id("cmd"))),
            (Some(id("bars")), Some(id("bars"))),
            (Some(id("scripts")), Some(id("scripts"))),
            (None, None),
        ],
        "each stop opens its drawer and leaving it closes it"
    );
    dock.cycle_focus(true);
    assert_eq!(dock.focus(), Some(&id("scripts")));

    // Escape from the drawer closes it and goes back to the workspace.
    dock.dismiss_overlay();
    assert_eq!(dock.focus(), None);
    assert_eq!(dock.drawer(), None);
    // Escape from a docked left panel keeps its focus, as before.
    dock.set_focus(Some(&id("tree")));
    dock.dismiss_overlay();
    assert_eq!(dock.focus(), Some(&id("tree")));
}

#[test]
fn pin_and_collapse_flags_play_no_part_for_bottom_panels() {
    let mut saved = PanelLayout::default();
    *saved.panel_mut(&id("cmd")) = crate::panels::state::PanelPref {
        pinned: false,
        collapsed: true,
        ..Default::default()
    };
    let mut dock = Dock::new(saved);
    dock.register(id("cmd"), Slot::Bottom, "cmd".to_owned())
        .expect("register");
    assert_eq!(drawer_tabs(&dock), [("cmd".to_owned(), false)]);

    dock.tab_clicked(&id("cmd"));
    assert_eq!(dock.drawer(), Some(&id("cmd")));
    assert!(!dock.is_docked(&id("cmd")));
    dock.set_pinned(&id("cmd"), true);
    assert!(!dock.is_pinned(&id("cmd")), "bottom panels have no pin");

    dock.toggle_collapsed(&id("cmd"));
    assert_eq!(dock.drawer(), None);
    assert_eq!(dock.focus(), None);
    dock.toggle_collapsed(&id("cmd"));
    assert_eq!(dock.drawer(), Some(&id("cmd")));
    assert_eq!(dock.focus(), None, "only a tab click or F6 takes focus");
}

/// `tree` and `hosts` unpinned (edge tabs), `log` in the bottom slot.
fn auto_hide_dock() -> Dock {
    let mut dock = dock_with(&[
        ("tree", Slot::Left),
        ("hosts", Slot::Left),
        ("log", Slot::Bottom),
    ]);
    dock.set_pinned(&id("tree"), false);
    dock.set_pinned(&id("hosts"), false);
    dock
}

#[test]
fn hovering_an_auto_hide_tab_opens_the_overlay_without_taking_focus() {
    let mut dock = auto_hide_dock();

    dock.hover_open(&id("tree"));

    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert_eq!(dock.focus(), None);
    assert!(dock.plan(Slot::Left).tabs[0].open);
    assert_eq!(
        dock.plan(Slot::Left).extent(),
        STRIP_THICKNESS,
        "the workspace does not move"
    );
}

#[test]
fn only_the_bottom_strip_shows_titles_and_every_strip_has_the_icon_thickness() {
    let dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);

    assert!(!dock.plan(Slot::Left).labelled());
    assert!(dock.plan(Slot::Bottom).labelled());
    assert_eq!(dock.plan(Slot::Left).strip_thickness(), STRIP_THICKNESS);
    assert_eq!(dock.plan(Slot::Bottom).strip_thickness(), STRIP_THICKNESS);
}

#[test]
fn only_a_lone_unpinned_left_panel_without_titles_makes_the_strip_a_hover_rail() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
    assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "docked");

    dock.toggle_collapsed(&id("tree"));
    assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None, "collapsed");

    dock.toggle_collapsed(&id("tree"));
    dock.set_pinned(&id("tree"), false);
    assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), Some(&id("tree")));
    assert_eq!(dock.plan(Slot::Bottom).rail_hover_panel(), None, "bottom");
}

#[test]
fn the_unpinned_hover_rail_is_half_as_thick_as_every_other_strip() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
    dock.set_pinned(&id("tree"), false);

    let rail = dock.plan(Slot::Left);
    assert!(rail.rail_hover_panel().is_some());
    assert_eq!(rail.strip_thickness() * 2.0, STRIP_THICKNESS);
    assert_eq!(
        rail.extent(),
        RAIL_THICKNESS,
        "also what the workspace gives up"
    );
    assert_eq!(dock.plan(Slot::Bottom).strip_thickness(), STRIP_THICKNESS);

    dock.set_pinned(&id("tree"), true);
    dock.toggle_collapsed(&id("tree"));
    assert_eq!(dock.plan(Slot::Left).strip_thickness(), STRIP_THICKNESS);
    assert_eq!(
        auto_hide_dock().plan(Slot::Left).strip_thickness(),
        STRIP_THICKNESS
    );
}

#[test]
fn a_left_strip_of_several_tabs_is_not_a_hover_rail() {
    let dock = auto_hide_dock();

    assert_eq!(dock.plan(Slot::Left).tabs.len(), 2);
    assert_eq!(dock.plan(Slot::Left).rail_hover_panel(), None);
}

#[test]
fn hovering_a_pinned_collapsed_or_unknown_tab_opens_nothing() {
    let mut dock = dock_with(&[("tree", Slot::Left), ("log", Slot::Bottom)]);
    dock.hover_open(&id("tree"));
    assert_eq!(dock.overlay(), None, "pinned and docked");

    dock.toggle_collapsed(&id("tree"));
    dock.hover_open(&id("tree"));
    assert_eq!(dock.overlay(), None, "pinned and collapsed");

    dock.hover_open(&id("missing"));
    assert_eq!(dock.overlay(), None);
    assert_eq!(dock.drawer(), None);
}

#[test]
fn leaving_the_overlay_closes_one_the_pointer_opened() {
    let mut dock = auto_hide_dock();
    dock.hover_open(&id("tree"));

    dock.hover_close();

    assert_eq!(dock.overlay(), None);
}

#[test]
fn leaving_the_overlay_keeps_one_opened_by_click_or_f6() {
    let mut dock = auto_hide_dock();
    dock.tab_clicked(&id("tree"));
    dock.hover_close();
    assert_eq!(dock.overlay(), Some(&id("tree")), "opened by click");

    dock.set_focus(None);
    dock.cycle_focus(false);
    dock.hover_close();
    assert_eq!(dock.overlay(), Some(&id("tree")), "opened by F6");
}

#[test]
fn focusing_a_hover_opened_overlay_makes_it_stay() {
    let mut dock = auto_hide_dock();
    dock.hover_open(&id("tree"));

    dock.set_focus(Some(&id("tree")));
    dock.hover_close();

    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert_eq!(dock.focus(), Some(&id("tree")));
}

#[test]
fn clicking_the_tab_of_a_hover_opened_overlay_keeps_it_open_and_a_second_click_closes_it() {
    let mut dock = auto_hide_dock();
    dock.hover_open(&id("tree"));

    dock.tab_clicked(&id("tree"));
    assert_eq!(dock.overlay(), Some(&id("tree")));
    assert_eq!(dock.focus(), Some(&id("tree")));

    dock.tab_clicked(&id("tree"));
    assert_eq!(dock.overlay(), None);
}

#[test]
fn a_second_tab_does_not_replace_an_open_overlay_by_hover() {
    let mut dock = auto_hide_dock();
    dock.hover_open(&id("tree"));

    dock.hover_open(&id("hosts"));
    assert_eq!(dock.overlay(), Some(&id("tree")));

    dock.tab_clicked(&id("tree"));
    dock.hover_open(&id("hosts"));
    assert_eq!(dock.overlay(), Some(&id("tree")), "also while click-opened");
}

#[test]
fn after_hover_closed_an_overlay_another_tab_can_open_by_hover() {
    let mut dock = auto_hide_dock();
    dock.hover_open(&id("tree"));
    dock.hover_close();

    dock.hover_open(&id("hosts"));

    assert_eq!(dock.overlay(), Some(&id("hosts")));
    dock.hover_close();
    assert_eq!(dock.overlay(), None);
}

#[test]
fn forgetting_a_panel_drops_only_its_prefs() {
    let mut dock = dock_with(&[
        ("tree", Slot::Left),
        ("list", Slot::Left),
        ("gone", Slot::Left),
    ]);
    dock.set_pinned(&id("gone"), false);
    dock.set_pinned(&id("list"), false);
    dock.toggle_collapsed(&id("tree"));
    dock.set_focus(Some(&id("list")));
    assert_eq!(dock.overlay(), Some(&id("list")));

    dock.forget(&id("gone"));

    assert!(!dock.layout().panels.contains_key("gone"));
    assert!(!dock.is_pinned(&id("list")));
    assert!(dock.is_collapsed(&id("tree")));
    assert_eq!(dock.focus(), Some(&id("list")));
    assert_eq!(dock.overlay(), Some(&id("list")));
}
fn view_without(item: ViewItem) -> ViewPrefs {
    ViewPrefs::default().toggled(item)
}

fn three_panels() -> Dock {
    dock_with(&[
        ("tree", Slot::Left),
        ("scripts", Slot::Bottom),
        ("sftp", Slot::Bottom),
    ])
}

#[test]
fn a_hidden_slot_plans_nothing_and_a_shown_one_comes_back_as_it_was() {
    for (item, slot, other) in [
        (ViewItem::SessionList, Slot::Left, Slot::Bottom),
        (ViewItem::Drawer, Slot::Bottom, Slot::Left),
    ] {
        let mut dock = three_panels();
        dock.set_pinned(&id("tree"), false);
        dock.activate_drawer(&id("sftp"));
        let before = (dock.plan(slot), dock.plan(other));
        assert!(!before.0.is_empty());

        dock.set_view(view_without(item));
        assert!(!dock.slot_shown(slot) && dock.slot_shown(other), "{item:?}");
        assert!(dock.plan(slot).is_empty(), "{item:?}");
        assert_eq!(dock.plan(slot).extent(), 0.0, "{item:?}");
        assert_eq!(dock.plan(other), before.1, "{item:?}: the other slot stays");
        assert!(
            dock.visible_panels()
                .iter()
                .all(|panel| dock.slot_of(panel) != Some(slot)),
            "{item:?}"
        );

        dock.set_view(ViewPrefs::default());
        assert_eq!(
            dock.plan(slot),
            before.0,
            "{item:?}: pinned flags and tab kept"
        );
    }
}

#[test]
fn nothing_opens_or_takes_focus_in_a_hidden_slot() {
    let mut dock = three_panels();
    dock.set_view(view_without(ViewItem::SessionList).toggled(ViewItem::Drawer));
    let focus_before = dock.focus().cloned();

    dock.tab_clicked(&id("scripts"));
    dock.hover_open(&id("scripts"));
    dock.open_drawer(&id("scripts"));
    dock.activate_drawer(&id("sftp"));
    dock.set_focus(Some(&id("scripts")));
    dock.set_focus(Some(&id("tree")));
    dock.set_focus_keeping_overlay(Some(&id("tree")));
    dock.toggle_slot(Slot::Bottom);
    dock.toggle_slot(Slot::Left);
    dock.toggle_collapsed(&id("tree"));
    dock.toggle_collapsed(&id("scripts"));

    assert_eq!(dock.overlay(), None);
    assert_eq!(dock.focus().cloned(), focus_before);
    assert!(dock.visible_panels().is_empty());
    assert!(
        dock.layout().slot(Slot::Left).visible,
        "the saved flags are untouched"
    );
    assert!(!dock.is_collapsed(&id("tree")));
    assert_eq!(
        dock.active_drawer(),
        Some(&id("scripts")),
        "the active tab is untouched"
    );
    assert!(!dock.resize_by(Slot::Left, 10.0));
    assert!(!dock.resize_by(Slot::Bottom, 10.0));
}

#[test]
fn focus_cycles_only_through_shown_panels_and_the_workspace() {
    let mut dock = three_panels();
    dock.set_view(view_without(ViewItem::Drawer));

    let mut seen = Vec::new();
    for _ in 0..3 {
        dock.cycle_focus(false);
        seen.push(dock.focus().cloned());
    }
    assert_eq!(seen, [Some(id("tree")), None, Some(id("tree"))]);
}

#[test]
fn hiding_a_slot_closes_its_open_drawer_and_returns_its_focus_to_the_workspace() {
    let mut dock = three_panels();
    dock.set_focus(Some(&id("sftp")));
    assert_eq!(dock.drawer(), Some(&id("sftp")));
    assert_eq!(dock.focus(), Some(&id("sftp")));

    dock.set_view(view_without(ViewItem::Drawer));
    assert_eq!(dock.drawer(), None);
    assert_eq!(dock.focus(), None);

    dock.set_view(ViewPrefs::default());
    assert_eq!(dock.drawer(), None, "an overlay is not restored");
    assert_eq!(dock.active_drawer(), Some(&id("sftp")), "the active tab is");

    dock.set_focus(Some(&id("tree")));
    dock.set_view(view_without(ViewItem::SessionList));
    assert_eq!(dock.focus(), None);
}
