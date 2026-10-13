//! Wall-clock text for a point in time, in the user's time zone.

use std::fmt::Display;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Datelike, Local, TimeZone, Utc};

/// Shown when a time cannot be converted.
const UNKNOWN: &str = "-";

/// Formats times as `YYYY-MM-DD HH:MM` with no zone suffix.
pub struct LocalTime;

impl LocalTime {
    /// `at` in the time zone of this machine.
    pub fn format(at: SystemTime) -> String {
        Self::format_in(at, &Local)
    }

    /// `at` in `zone`; `-` for a time before 1970 or after year 9999, which the OS zone
    /// lookups do not all support.
    pub fn format_in<Tz>(at: SystemTime, zone: &Tz) -> String
    where
        Tz: TimeZone,
        Tz::Offset: Display,
    {
        at.duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
            .and_then(|secs| DateTime::<Utc>::from_timestamp(secs, 0))
            .filter(|utc| utc.year() <= 9999)
            .map_or_else(
                || UNKNOWN.to_owned(),
                |utc| utc.with_timezone(zone).format("%Y-%m-%d %H:%M").to_string(),
            )
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chrono::FixedOffset;

    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn zone(hours: i32, minutes: i32) -> FixedOffset {
        FixedOffset::east_opt(hours * 3600 + minutes * 60).expect("offset in range")
    }

    #[test]
    fn times_are_shown_in_the_given_zone() {
        let midnight = at(1_709_164_800);
        assert_eq!(
            LocalTime::format_in(midnight, &zone(0, 0)),
            "2024-02-29 00:00"
        );
        assert_eq!(
            LocalTime::format_in(midnight, &zone(5, 30)),
            "2024-02-29 05:30"
        );
        assert_eq!(
            LocalTime::format_in(midnight, &zone(-8, 0)),
            "2024-02-28 16:00"
        );
    }

    #[test]
    fn a_zone_that_crosses_midnight_changes_the_date() {
        let late = at(1_709_164_800 + 86_399);
        assert_eq!(LocalTime::format_in(late, &zone(0, 0)), "2024-02-29 23:59");
        assert_eq!(LocalTime::format_in(late, &zone(1, 0)), "2024-03-01 00:59");
    }

    #[test]
    fn the_epoch_and_the_day_after_a_leap_day_are_exact() {
        assert_eq!(
            LocalTime::format_in(UNIX_EPOCH, &zone(0, 0)),
            "1970-01-01 00:00"
        );
        assert_eq!(
            LocalTime::format_in(at(1_709_164_800 + 86_400), &zone(0, 0)),
            "2024-03-01 00:00"
        );
    }

    #[test]
    fn times_that_cannot_be_converted_show_a_dash() {
        assert_eq!(
            LocalTime::format_in(UNIX_EPOCH - Duration::from_secs(1), &zone(0, 0)),
            "-"
        );
        // 10000-01-01 00:00 UTC.
        assert_eq!(LocalTime::format_in(at(253_402_300_800), &zone(0, 0)), "-");
        assert_eq!(
            LocalTime::format_in(at(253_402_300_799), &zone(0, 0)),
            "9999-12-31 23:59"
        );
    }

    #[test]
    fn format_uses_the_machine_zone() {
        let when = at(1_700_000_000);
        assert_eq!(LocalTime::format(when), LocalTime::format_in(when, &Local));
    }
}
