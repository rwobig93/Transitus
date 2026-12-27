use iced::keyboard::key::Named;
use iced::{Event, Point, mouse};

use super::*;
use crate::widgets::test_support::focus_probe::Probe;

const CHACHA: &str = "chacha20-poly1305@openssh.com";
const AES256: &str = "aes256-gcm@openssh.com";
const AES128: &str = "aes128-gcm@openssh.com";
const CTR: &str = "aes256-ctr";
const CBC: &str = "aes128-cbc";
const TRIPLE_DES: &str = "3des-cbc";

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn ciphers(names: &[&str]) -> AlgorithmChecklist {
    AlgorithmChecklist::new(AlgorithmKind::Cipher, &owned(names))
}

fn toggle(name: &str, on: bool) -> ChecklistEdit {
    ChecklistEdit::Toggle(name.to_owned(), on)
}

fn rows_in(list: &AlgorithmChecklist, place: Place, allow_legacy: bool) -> Vec<ChecklistRow> {
    list.rows(allow_legacy)
        .into_iter()
        .filter(|row| row.place == place)
        .collect()
}

fn names_in(list: &AlgorithmChecklist, place: Place) -> Vec<String> {
    rows_in(list, place, true)
        .into_iter()
        .map(|row| row.name)
        .collect()
}

#[test]
fn the_stored_order_is_kept_and_saved_as_it_was() {
    // Not catalog order: the preference order is the user's.
    let list = ciphers(&[CTR, AES128, CHACHA]);

    assert_eq!(list.ticked(), [CTR, AES128, CHACHA]);
    assert_eq!(list.names(), owned(&[CTR, AES128, CHACHA]));
    assert_eq!(names_in(&list, Place::Ticked), [CTR, AES128, CHACHA]);
}

#[test]
fn every_catalog_name_is_a_row_ticked_first_then_the_rest_in_catalog_order() {
    let list = ciphers(&[CTR, AES128]);
    let catalog: Vec<&str> = AlgorithmCatalog::of_kind(AlgorithmKind::Cipher)
        .iter()
        .map(|info| info.name)
        .collect();

    let rows = list.rows(true);

    assert_eq!(rows.len(), catalog.len(), "each name once, nothing flagged");
    let unticked: Vec<&str> = catalog
        .iter()
        .copied()
        .filter(|name| ![CTR, AES128].contains(name))
        .collect();
    assert_eq!(names_in(&list, Place::Unticked), unticked);
    assert!(
        rows.iter()
            .position(|row| row.place == Place::Unticked)
            .is_some_and(|first| first == 2),
        "the ticked rows come first"
    );
}

#[test]
fn ticking_appends_and_unticking_removes() {
    let mut list = ciphers(&[AES256, CTR]);

    list.edit(toggle(CHACHA, true), false);
    assert_eq!(list.names(), owned(&[AES256, CTR, CHACHA]), "appended last");

    list.edit(toggle(AES256, false), false);
    assert_eq!(list.names(), owned(&[CTR, CHACHA]));
    assert!(names_in(&list, Place::Unticked).contains(&AES256.to_owned()));

    list.edit(toggle(AES256, true), false);
    assert_eq!(
        list.names(),
        owned(&[CTR, CHACHA, AES256]),
        "ticked again, it goes to the end, not back to where it was"
    );
}

#[test]
fn ticking_twice_or_a_name_outside_the_catalog_changes_nothing() {
    let mut list = ciphers(&[AES256]);

    list.edit(toggle(AES256, true), true);
    list.edit(toggle("rot13", true), true);
    list.edit(toggle("hmac-sha1", true), true);
    list.edit(toggle("rot13", false), true);

    assert_eq!(list.names(), owned(&[AES256]));
}

#[test]
fn up_and_down_swap_neighbours_and_stop_at_the_ends() {
    let mut list = ciphers(&[CHACHA, AES256, AES128]);

    list.edit(ChecklistEdit::Move(AES128.into(), Step::Up), false);
    assert_eq!(list.ticked(), [CHACHA, AES128, AES256]);
    list.edit(ChecklistEdit::Move(CHACHA.into(), Step::Down), false);
    assert_eq!(list.ticked(), [AES128, CHACHA, AES256]);

    list.edit(ChecklistEdit::Move(AES128.into(), Step::Up), false);
    list.edit(ChecklistEdit::Move(AES256.into(), Step::Down), false);
    list.edit(ChecklistEdit::Move(CTR.into(), Step::Up), false);
    assert_eq!(
        list.ticked(),
        [AES128, CHACHA, AES256],
        "nothing past an end"
    );
}

#[test]
fn a_drag_moves_one_place_per_row_height_rounded_from_where_it_began() {
    let mut list = ciphers(&[CHACHA, AES256, AES128, CTR]);
    let drag = |distance: f32| ChecklistEdit::Drag(CHACHA.into(), distance);

    list.edit(drag(ROW_HEIGHT * 0.4), false);
    assert_eq!(list.ticked()[0], CHACHA, "less than half a row stays");
    list.edit(drag(ROW_HEIGHT * 0.6), false);
    assert_eq!(list.ticked(), [AES256, CHACHA, AES128, CTR]);
    list.edit(drag(ROW_HEIGHT * 2.2), false);
    assert_eq!(list.ticked(), [AES256, AES128, CHACHA, CTR]);
    list.edit(drag(ROW_HEIGHT * 9.0), false);
    assert_eq!(
        list.ticked(),
        [AES256, AES128, CTR, CHACHA],
        "held at the end"
    );
    list.edit(drag(-ROW_HEIGHT * 9.0), false);
    assert_eq!(
        list.ticked(),
        [CHACHA, AES256, AES128, CTR],
        "and at the top"
    );
    list.edit(drag(ROW_HEIGHT), false);
    assert_eq!(
        list.ticked(),
        [AES256, CHACHA, AES128, CTR],
        "measured from the start of the drag, not the last step"
    );

    list.edit(ChecklistEdit::Drag(CTR.into(), ROW_HEIGHT * -3.0), false);
    assert_eq!(
        list.ticked(),
        [AES256, CHACHA, AES128, CTR],
        "another row's drag waits for this one to end"
    );

    list.edit(ChecklistEdit::DragEnd, false);
    list.edit(ChecklistEdit::Drag(CTR.into(), ROW_HEIGHT * -3.0), false);
    assert_eq!(list.ticked(), [CTR, AES256, CHACHA, AES128]);
}

#[test]
fn a_drag_does_not_make_the_draft_differ() {
    let mut list = ciphers(&[CHACHA, AES256]);
    list.edit(ChecklistEdit::Drag(CHACHA.into(), 1.0), false);

    assert_eq!(list, ciphers(&[CHACHA, AES256]));
}

#[test]
fn unknown_and_repeated_names_are_flagged_last_kept_in_place_and_removable() {
    let mut list = ciphers(&[AES256, "rot13", CTR, AES256, "rot13"]);

    assert_eq!(list.ticked(), [AES256, CTR]);
    assert_eq!(names_in(&list, Place::Flagged), ["rot13", AES256]);
    let rows = list.rows(false);
    assert_eq!(
        rows.iter()
            .rev()
            .take(2)
            .map(|row| row.place)
            .collect::<Vec<_>>(),
        [Place::Flagged, Place::Flagged],
        "after the catalog"
    );
    assert!(
        !names_in(&list, Place::Unticked).contains(&AES256.to_owned()),
        "a repeated name is still ticked once"
    );
    assert_eq!(
        list.names(),
        owned(&[AES256, "rot13", CTR, AES256, "rot13"]),
        "saved as stored until removed, so validation still refuses it"
    );

    list.edit(ChecklistEdit::Move(CTR.into(), Step::Up), false);
    assert_eq!(
        list.names(),
        owned(&[CTR, "rot13", AES256, AES256, "rot13"]),
        "reordering the ticked names leaves the flagged ones where they were"
    );

    list.edit(ChecklistEdit::RemoveUnknown("rot13".into()), false);
    list.edit(ChecklistEdit::RemoveUnknown(AES256.into()), false);

    assert_eq!(
        list.names(),
        owned(&[CTR, AES256]),
        "the ticked entry stays"
    );
    assert!(names_in(&list, Place::Flagged).is_empty());
}

#[test]
fn a_legacy_box_cannot_be_ticked_while_legacy_algorithms_are_not_allowed() {
    let mut list = ciphers(&[AES256]);

    let cbc = rows_in(&list, Place::Unticked, false)
        .into_iter()
        .find(|row| row.name == CBC)
        .expect("offered");
    assert!(cbc.legacy.is_some() && !cbc.enabled);
    list.edit(toggle(CBC, true), false);
    assert_eq!(list.names(), owned(&[AES256]), "refused");

    assert!(
        rows_in(&list, Place::Unticked, true)
            .iter()
            .all(|row| row.enabled)
    );
    list.edit(toggle(CBC, true), true);
    assert_eq!(list.names(), owned(&[AES256, CBC]));
}

#[test]
fn a_stored_legacy_name_without_the_opt_in_stays_ticked_and_can_be_unticked() {
    let mut list = ciphers(&[CBC, AES256]);

    let row = &list.rows(false)[0];
    assert_eq!((row.name.as_str(), row.place), (CBC, Place::Ticked));
    assert!(row.enabled && row.legacy.is_some());
    assert_eq!(list.legacy_count(), 1);

    list.edit(toggle(CBC, false), false);
    assert_eq!(list.names(), owned(&[AES256]));
}

#[test]
fn turning_legacy_off_unticks_legacy_names_and_turning_it_on_puts_them_back() {
    let stored = [CBC, CHACHA, TRIPLE_DES, AES256];
    let mut list = ciphers(&stored);

    list.set_legacy_allowed(false);
    assert_eq!(list.names(), owned(&[CHACHA, AES256]));
    assert_eq!(list.legacy_count(), 0);

    list.set_legacy_allowed(true);
    assert_eq!(list.names(), owned(&stored), "back where they were");
}

#[test]
fn legacy_names_put_aside_come_back_around_later_edits() {
    let mut list = ciphers(&[CHACHA, CBC, AES256]);
    list.set_legacy_allowed(false);
    list.edit(toggle(CTR, true), false);
    list.edit(toggle(CHACHA, false), false);

    list.set_legacy_allowed(true);

    assert_eq!(list.names(), owned(&[AES256, CBC, CTR]));
    assert_eq!(list.legacy_count(), 1);
}

#[test]
fn the_search_text_holds_every_name_shown() {
    let list = ciphers(&[AES256, "rot13"]);
    let text = list.search_text();

    for name in [AES256, CHACHA, TRIPLE_DES, "rot13"] {
        assert!(text.contains(name), "{name} in {text}");
    }
}

fn look(allow_legacy: bool, locked: bool) -> ChecklistLook<'static> {
    ChecklistLook {
        allow_legacy,
        locked,
        owner: "profile",
        issues: &[],
    }
}

#[test]
fn the_legacy_lockout_reason_names_the_switch_the_owner_and_the_legacy_reason() {
    let text = strings::ssh_legacy_locked_out("session", "weak cipher");

    assert!(text.contains(strings::SSH_ALLOW_LEGACY), "{text}");
    assert!(text.contains("this session"), "{text}");
    assert!(text.contains("weak cipher"), "{text}");
}

/// How many pixels below the row of `name` change when the pointer rests on its label, which
/// only a tip opened by that row can do.
fn tip_pixels(list: &AlgorithmChecklist, look: ChecklistLook<'_>, name: &str) -> usize {
    use crate::theme::ThemeCatalog;
    use crate::widgets::test_support::paint::render_with_pointer;

    crate::widgets::named_button::TipDelay::instant_on_this_thread();
    let catalog = ThemeCatalog::builtin();
    let theme = catalog.themes().first().expect("a theme").iced();
    let background = theme.palette().background;
    let index = list
        .rows(look.allow_legacy)
        .iter()
        .position(|row| row.name == name)
        .expect("a row");
    let (width, height) = (700, 600);
    let below = (index as f32 + 1.0) * ROW_HEIGHT;
    let pointer = Point::new(HANDLE_WIDTH + 50.0, below - ROW_HEIGHT / 2.0);
    let size = iced::Size::new(width, height);
    let draw = |pointer| {
        render_with_pointer(
            list.view(look, |edit| edit),
            &theme,
            size,
            1.0,
            background,
            pointer,
        )
    };
    let (hovered, idle) = (draw(Some(pointer)), draw(None));
    (below as u32 + 1..height)
        .flat_map(|y| (0..width).map(move |x| (x, y)))
        .filter(|&(x, y)| hovered.rgb(x, y) != idle.rgb(x, y))
        .count()
}

#[test]
fn hovering_a_legacy_row_that_cannot_be_ticked_shows_why_but_not_when_allowed_or_locked() {
    let list = ciphers(&[CHACHA]);

    assert!(
        tip_pixels(&list, look(false, false), CBC) > 0,
        "a gated legacy row"
    );
    assert_eq!(
        tip_pixels(&list, look(true, false), CBC),
        0,
        "legacy allowed"
    );
    assert_eq!(
        tip_pixels(&list, look(false, true), CBC),
        0,
        "a locked list"
    );
    assert_eq!(
        tip_pixels(&list, look(false, false), AES128),
        0,
        "a modern row"
    );
}

#[test]
fn the_keyboard_reaches_each_usable_box_move_and_remove_and_nothing_when_locked() {
    let list = ciphers(&[CHACHA, AES256, CTR, "rot13"]);
    // Three ticked boxes with four moves, three modern unticked boxes and one Remove.
    assert_eq!(list.keyboard_stops(false), 3 + 4 + 3 + 1);
    assert_eq!(
        list.keyboard_stops(true),
        list.keyboard_stops(false) + 4,
        "the four legacy boxes join"
    );
    for allow_legacy in [false, true] {
        let mut probe = Probe::new(list.view(look(allow_legacy, false), |edit| edit));
        assert_eq!(
            probe.focusable_count(),
            list.keyboard_stops(allow_legacy),
            "allow legacy {allow_legacy}"
        );
    }

    let mut locked = Probe::new(list.view(look(true, true), |edit| edit));
    assert_eq!(locked.focusable_count(), 0);
}

#[test]
fn space_on_a_box_toggles_it_and_the_move_buttons_move_their_row() {
    let list = ciphers(&[CHACHA, AES256]);
    let mut probe = Probe::new(list.view(look(false, false), |edit| edit));

    let taps = probe.activate_each(Named::Space);

    assert_eq!(taps[0], [toggle(CHACHA, false)]);
    assert_eq!(taps[1], [ChecklistEdit::Move(CHACHA.into(), Step::Down)]);
    assert_eq!(taps[2], [toggle(AES256, false)]);
    assert_eq!(taps[3], [ChecklistEdit::Move(AES256.into(), Step::Up)]);
    assert_eq!(taps[4], [toggle(AES128, true)], "the first unticked box");
}

#[test]
fn focus_follows_a_row_moved_with_its_down_button() {
    let mut list = ciphers(&[CHACHA, AES256, AES128]);
    let mut probe = Probe::new(list.view(look(false, false), |edit| edit));
    // Box, Down of the first row.
    probe.apply(iced::widget::operation::focus_next::<()>());
    probe.apply(iced::widget::operation::focus_next::<()>());
    let edits = probe.tap(Named::Space);
    assert_eq!(edits, [ChecklistEdit::Move(CHACHA.into(), Step::Down)]);
    let cache = probe.into_cache();

    for edit in edits {
        list.edit(edit, false);
    }
    let mut probe = Probe::with_cache(list.view(look(false, false), |edit| edit), cache);

    assert_eq!(
        probe.tap(Named::Space),
        [ChecklistEdit::Move(CHACHA.into(), Step::Down)],
        "the same row's Down again, now one place lower"
    );
}

fn moved(to: Point) -> Event {
    Event::Mouse(mouse::Event::CursorMoved { position: to })
}

fn button(pressed: bool) -> Event {
    Event::Mouse(if pressed {
        mouse::Event::ButtonPressed(mouse::Button::Left)
    } else {
        mouse::Event::ButtonReleased(mouse::Button::Left)
    })
}

#[test]
fn dragging_a_handle_moves_its_row_and_keeps_hold_of_it_as_the_rows_change() {
    let mut list = ciphers(&[CHACHA, AES256, AES128]);
    let handle = Point::new(HANDLE_WIDTH / 2.0, ROW_HEIGHT / 2.0);
    let mut probe = Probe::new(list.view(look(false, false), |edit| edit));
    assert_eq!(probe.interaction_at(handle), mouse::Interaction::Grab);
    let _ = probe.send_at(&[moved(handle)], handle);
    let _ = probe.send_at(&[button(true)], handle);

    let one_down = Point::new(handle.x, handle.y + ROW_HEIGHT);
    let edits = probe.send_at(&[moved(one_down)], one_down);
    assert_eq!(edits, [ChecklistEdit::Drag(CHACHA.into(), ROW_HEIGHT)]);
    let cache = probe.into_cache();
    for edit in edits {
        list.edit(edit, false);
    }
    assert_eq!(list.ticked(), [AES256, CHACHA, AES128]);

    let mut probe = Probe::with_cache(list.view(look(false, false), |edit| edit), cache);
    let two_down = Point::new(handle.x, handle.y + 2.0 * ROW_HEIGHT);
    let edits = probe.send_at(&[moved(two_down)], two_down);
    assert_eq!(
        edits,
        [ChecklistEdit::Drag(CHACHA.into(), 2.0 * ROW_HEIGHT)],
        "the moved row still holds the drag"
    );
    assert_eq!(
        probe.send_at(&[button(false)], two_down),
        [ChecklistEdit::DragEnd]
    );
    for edit in edits {
        list.edit(edit, false);
    }
    list.edit(ChecklistEdit::DragEnd, false);
    assert_eq!(list.ticked(), [AES256, AES128, CHACHA]);
}

#[test]
fn a_flagged_row_says_what_is_wrong_and_an_empty_list_says_to_tick_one() {
    let list = ciphers(&["rot13"]);
    let issues = [
        ProfileIssue {
            kind: AlgorithmKind::Cipher,
            name: "rot13".into(),
            problem: IssueKind::Unknown,
        },
        ProfileIssue {
            kind: AlgorithmKind::Cipher,
            name: String::new(),
            problem: IssueKind::Empty,
        },
    ];
    let view = list.view(
        ChecklistLook {
            allow_legacy: false,
            locked: false,
            owner: "profile",
            issues: &issues,
        },
        |edit| edit,
    );
    let texts = Probe::new(view).texts();

    assert!(texts.contains(&strings::ssh_issue_note(&IssueKind::Unknown)));
    assert!(texts.contains(&strings::SSH_NONE_TICKED.to_owned()));
    let mut probe = Probe::new(list.view(look(false, false), |edit| edit));
    let remove = probe
        .activate_each(Named::Space)
        .pop()
        .expect("a Remove button");
    assert_eq!(remove, [ChecklistEdit::RemoveUnknown("rot13".into())]);
}
