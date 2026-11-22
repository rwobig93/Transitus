use super::*;

#[test]
fn time_window_try_new_accepts_in_range_components() {
    let window = TimeWindow::try_new(1, 30, 23, 59).expect("in-range window");
    assert_eq!(
        window,
        TimeWindow {
            start_hour: 1,
            start_minute: 30,
            end_hour: 23,
            end_minute: 59,
            days: Weekdays::ALL,
        }
    );
}

#[test]
fn time_window_try_new_rejects_out_of_range_hour() {
    assert_eq!(
        TimeWindow::try_new(300, 0, 3, 0),
        Err(TimeWindowError::HourOutOfRange(300))
    );
}

#[test]
fn time_window_try_new_rejects_out_of_range_minute() {
    assert_eq!(
        TimeWindow::try_new(1, 0, 3, 75),
        Err(TimeWindowError::MinuteOutOfRange(75))
    );
}

fn days(days: &[Weekday]) -> Weekdays {
    Weekdays::try_from_days(days.iter().copied()).expect("at least one day")
}

#[test]
fn weekdays_default_to_every_day_and_hold_the_chosen_ones() {
    assert_eq!(Weekdays::default(), Weekdays::ALL);
    let weekend = days(&[Weekday::Saturday, Weekday::Sunday, Weekday::Saturday]);
    assert!(weekend.contains(Weekday::Sunday));
    assert!(!weekend.contains(Weekday::Friday));
    assert!(Weekday::ALL.into_iter().all(|d| Weekdays::ALL.contains(d)));
    assert_eq!(
        weekend.iter().collect::<Vec<_>>(),
        [Weekday::Saturday, Weekday::Sunday]
    );
}

#[test]
fn weekdays_reject_an_empty_selection_and_bad_masks() {
    assert_eq!(Weekdays::try_from_days([]), Err(TimeWindowError::NoDays));
    assert_eq!(
        Weekdays::from_mask(0),
        Err(TimeWindowError::MaskOutOfRange(0))
    );
    assert_eq!(
        Weekdays::from_mask(0x80),
        Err(TimeWindowError::MaskOutOfRange(0x80))
    );
    assert_eq!(
        Weekdays::from_mask(0x1_0001),
        Err(TimeWindowError::MaskOutOfRange(0x1_0001))
    );
    assert_eq!(Weekdays::from_mask(0x7F), Ok(Weekdays::ALL));
    assert_eq!(
        Weekdays::from_mask(0b100_0001),
        Ok(days(&[Weekday::Monday, Weekday::Sunday]))
    );
}

#[test]
fn toggling_never_removes_the_last_day() {
    let only_friday = days(&[Weekday::Friday]);
    assert_eq!(only_friday.toggled(Weekday::Friday), None);
    assert_eq!(
        only_friday.toggled(Weekday::Monday),
        Some(days(&[Weekday::Monday, Weekday::Friday]))
    );
    assert_eq!(
        Weekdays::ALL.toggled(Weekday::Sunday),
        Some(days(&Weekday::ALL[..6]))
    );
}

#[test]
fn previous_day_wraps_from_monday_to_sunday() {
    assert_eq!(Weekday::Monday.previous(), Weekday::Sunday);
    assert_eq!(Weekday::Sunday.previous(), Weekday::Saturday);
    assert_eq!(Weekday::Thursday.previous(), Weekday::Wednesday);
}

#[test]
fn a_window_serializes_days_as_names_and_omits_every_day() {
    let window = TimeWindow::try_new(1, 0, 3, 0)
        .expect("window")
        .with_days(days(&[Weekday::Monday, Weekday::Sunday]));
    let text = toml::to_string(&window).expect("toml");
    assert!(text.contains(r#"days = ["mon", "sun"]"#), "{text}");
    assert_eq!(toml::from_str::<TimeWindow>(&text), Ok(window));
    assert_eq!(
        serde_json::to_string(&window).expect("json"),
        r#"{"start_hour":1,"start_minute":0,"end_hour":3,"end_minute":0,"days":["mon","sun"]}"#
    );

    let every_day = TimeWindow::try_new(1, 0, 3, 0).expect("window");
    assert!(!toml::to_string(&every_day).expect("toml").contains("days"));
}

#[test]
fn a_window_without_days_means_every_day_and_an_empty_list_is_rejected() {
    let old = "start_hour = 1\nstart_minute = 0\nend_hour = 3\nend_minute = 0\n";
    assert_eq!(
        toml::from_str::<TimeWindow>(old).expect("old format").days,
        Weekdays::ALL
    );
    let empty = toml::from_str::<TimeWindow>(&format!("{old}days = []\n"));
    assert!(empty.is_err(), "{empty:?}");
    let unknown = toml::from_str::<TimeWindow>(&format!("{old}days = [\"monday\"]\n"));
    assert!(unknown.is_err(), "{unknown:?}");
}

/// Fails to compile when a variant is added without being handled here, which is the cue to
/// extend `ThemeChoice::ALL` (and the settings screen, labels and admin templates with it).
#[test]
fn all_lists_every_theme_choice_once() {
    let position = |choice: ThemeChoice| match choice {
        ThemeChoice::Dark => 0,
        ThemeChoice::Light => 1,
        ThemeChoice::HighContrastDark => 2,
        ThemeChoice::HighContrastLight => 3,
        ThemeChoice::System => 4,
        ThemeChoice::SystemHighContrast => 5,
    };
    let mut seen = [false; 6];
    for choice in ThemeChoice::ALL {
        assert!(!seen[position(choice)], "{choice:?} listed twice");
        seen[position(choice)] = true;
    }
    assert!(seen.iter().all(|listed| *listed));
}
