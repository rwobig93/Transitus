//! Wall-clock text for a point in time, in the user's time zone.

use std::time::{SystemTime, UNIX_EPOCH};

use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};
use transitus_update::SystemLocalClock;

/// Shown when a time cannot be converted.
const UNKNOWN: &str = "-";

/// Formats times as `YYYY-MM-DD HH:MM` with no zone suffix.
pub struct LocalTime;

impl LocalTime {
    const EPOCH: DateTime = DateTime::constant(1970, 1, 1, 0, 0, 0, 0);

    /// The time zone of this machine.
    pub fn zone() -> TimeZone {
        SystemLocalClock::zone()
    }

    /// The current time in the time zone of this machine.
    pub fn now() -> ZonedDateTime {
        SystemLocalClock::zoned_now()
    }

    /// `at` in the time zone of this machine.
    pub fn format(at: SystemTime) -> String {
        Self::format_in(at, &Self::zone())
    }

    /// `at` in `zone`; `-` for a time before 1970 or after year 9999.
    pub fn format_in(at: SystemTime, zone: &TimeZone) -> String {
        Self::wall_clock(at, zone).map_or_else(
            || UNKNOWN.to_owned(),
            |local| local.strftime("%Y-%m-%d %H:%M").to_string(),
        )
    }

    /// `at` as the clock in `zone` shows it. `Timestamp` ends more than a day before year 9999
    /// does, so this adds the offset to the UTC wall clock instead of converting a timestamp.
    fn wall_clock(at: SystemTime, zone: &TimeZone) -> Option<DateTime> {
        let secs = i64::try_from(at.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
        let utc = Self::EPOCH
            .checked_add(SignedDuration::from_secs(secs))
            .ok()?;
        let offset = zone.to_offset(Timestamp::from_second(secs).unwrap_or(Timestamp::MAX));
        utc.checked_add(SignedDuration::from_secs(offset.seconds().into()))
            .ok()
    }

    /// How many seconds the time zone of this machine is ahead of UTC now.
    pub fn utc_offset_seconds() -> i32 {
        Self::utc_offset_seconds_in(&Self::zone())
    }

    fn utc_offset_seconds_in(zone: &TimeZone) -> i32 {
        zone.to_offset(Timestamp::now()).seconds()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use jiff::tz::Offset;

    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn zone(hours: i32, minutes: i32) -> TimeZone {
        Offset::from_seconds(hours * 3600 + minutes * 60)
            .expect("offset in range")
            .to_time_zone()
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
    fn the_limits_are_those_of_the_utc_time() {
        assert_eq!(
            LocalTime::format_in(UNIX_EPOCH, &zone(-8, 0)),
            "1969-12-31 16:00"
        );
        assert_eq!(
            LocalTime::format_in(at(253_402_300_799), &zone(-8, 0)),
            "9999-12-31 15:59"
        );
        assert_eq!(LocalTime::format_in(at(253_402_300_800), &zone(-8, 0)), "-");
        assert_eq!(
            LocalTime::format_in(at(253_402_300_799 - 6 * 3600), &zone(5, 30)),
            "9999-12-31 23:29"
        );
    }

    #[test]
    fn the_utc_offset_is_positive_east_of_greenwich() {
        assert_eq!(LocalTime::utc_offset_seconds_in(&zone(5, 30)), 19_800);
        assert_eq!(LocalTime::utc_offset_seconds_in(&zone(-8, 0)), -28_800);
    }

    #[test]
    fn the_utc_offset_of_the_machine_zone_leads_to_its_local_time() {
        let now = SystemTime::now();
        let offset = LocalTime::utc_offset_seconds();
        let shift = Duration::from_secs(u64::from(offset.unsigned_abs()));
        let shifted = if offset < 0 { now - shift } else { now + shift };
        assert_eq!(
            LocalTime::format(now),
            LocalTime::format_in(shifted, &zone(0, 0))
        );
    }

    #[test]
    fn format_uses_the_machine_zone() {
        let when = at(1_700_000_000);
        assert_eq!(
            LocalTime::format(when),
            LocalTime::format_in(when, &LocalTime::zone())
        );
    }
}
