//! When a schedule trigger starts its script next.

use std::time::SystemTime;

use jiff::civil::{Date, Time};
use jiff::tz::AmbiguousOffset;
use jiff::{SignedDuration, Timestamp, ToSpan, ZonedDateTime};
use transitus_core::model::{CronSchedule, TriggerKind, TriggerSpec};
use transitus_core::settings::Weekday;

use super::planner::DAILY_GRACE_MINUTES;

/// What the next start of a trigger depends on besides its kind.
#[derive(Clone, Copy, Debug)]
pub struct NextRun {
    /// The trigger already started on the local day of `now`.
    pub ran_today: bool,
    /// When an interval counts from: the last start, or the start of the app.
    pub since: SystemTime,
}

impl NextRun {
    /// The next time `spec` starts its script as seen from `now`; `now` itself when it is due
    /// at the next tick. `None` when the trigger is off or only fires on an event (app start,
    /// unlock, lock), which has no time.
    pub fn of(&self, spec: &TriggerSpec, now: &ZonedDateTime) -> Option<ZonedDateTime> {
        if !spec.enabled {
            return None;
        }
        match spec.kind {
            TriggerKind::DailyAt { hour, minute } => {
                let today = Self::at(now, hour, minute, 0)?;
                if !self.ran_today && spec.days.contains(Self::weekday_of(now.date())) {
                    if *now < today {
                        return Some(today);
                    }
                    let late = now.duration_since(&today).as_mins();
                    if spec.catch_up || late < DAILY_GRACE_MINUTES {
                        return Some(now.clone());
                    }
                }
                let ahead = (1..=7).find(|&days| {
                    now.date()
                        .checked_add(days.days())
                        .is_ok_and(|day| spec.days.contains(Self::weekday_of(day)))
                })?;
                Self::at(now, hour, minute, ahead)
            }
            TriggerKind::Every { minutes } => {
                let due = Timestamp::try_from(self.since)
                    .and_then(|since| since.checked_add(SignedDuration::from_mins(minutes.into())))
                    .ok()?
                    .to_zoned_datetime(now.time_zone().clone());
                Some(due.max(now.clone()))
            }
            TriggerKind::Cron => CronSchedule::parse(&spec.cron).ok()?.next_after(now),
            TriggerKind::AppStart
            | TriggerKind::FirstUnlockOfDay
            | TriggerKind::EveryUnlock
            | TriggerKind::OnVaultLock
            | TriggerKind::SessionConnected
            | TriggerKind::SessionDisconnected
            | TriggerKind::NetworkChange
            | TriggerKind::AppExit => None,
        }
    }

    /// Whether a time of the cron `expression` lies after `since` and not after `now`. An
    /// expression that cannot be read is never due. The times are those of the zone of `now`, also
    /// when the time zone changed after `since`.
    pub fn cron_due(expression: &str, since: &ZonedDateTime, now: &ZonedDateTime) -> bool {
        let since = since.with_time_zone(now.time_zone().clone());
        CronSchedule::parse(expression)
            .ok()
            .and_then(|schedule| schedule.next_after(&since))
            .is_some_and(|next| next <= *now)
    }

    /// The day of the week of a local calendar day.
    pub fn weekday_of(day: Date) -> Weekday {
        Weekday::ALL[day.weekday().to_monday_zero_offset() as usize]
    }

    /// `hour:minute` on the day `days` after the day of `now`: the first of the two when the clock
    /// goes back over it, `None` when the clock skips it.
    fn at(now: &ZonedDateTime, hour: u8, minute: u8, days: i64) -> Option<ZonedDateTime> {
        let time = Time::new(hour.try_into().ok()?, minute.try_into().ok()?, 0, 0).ok()?;
        let day = now.date().checked_add(days.days()).ok()?;
        let local = now
            .time_zone()
            .to_ambiguous_zoned_datetime(day.to_datetime(time));
        match local.offset() {
            AmbiguousOffset::Gap { .. } => None,
            AmbiguousOffset::Unambiguous { .. } | AmbiguousOffset::Fold { .. } => {
                local.earlier().ok()
            }
        }
    }
}

#[cfg(test)]
mod next_run {
    use jiff::civil::date;
    use jiff::tz::{Offset, offset};

    use super::*;

    const ZONE: Offset = offset(2);

    fn at(day: i8, hour: i8, minute: i8) -> ZonedDateTime {
        date(2026, 3, day)
            .at(hour, minute, 0, 0)
            .to_zoned_datetime(ZONE.to_time_zone())
            .expect("time")
    }

    fn daily(ran_today: bool) -> NextRun {
        NextRun {
            ran_today,
            since: SystemTime::UNIX_EPOCH,
        }
    }

    const EIGHT_THIRTY: TriggerKind = TriggerKind::DailyAt {
        hour: 8,
        minute: 30,
    };

    #[test]
    fn a_daily_time_still_ahead_is_today_and_one_that_ran_or_passed_unmissed_is_tomorrow() {
        let spec = TriggerSpec {
            catch_up: false,
            ..TriggerSpec::new(EIGHT_THIRTY)
        };
        assert_eq!(daily(false).of(&spec, &at(5, 7, 0)), Some(at(5, 8, 30)));
        assert_eq!(daily(true).of(&spec, &at(5, 7, 0)), Some(at(6, 8, 30)));
        assert_eq!(
            daily(true).of(&spec, &at(5, 9, 0)),
            Some(at(6, 8, 30)),
            "already ran today"
        );
        assert_eq!(
            daily(false).of(&spec, &at(5, 12, 0)),
            Some(at(6, 8, 30)),
            "past the grace and no catch up"
        );
    }

    #[test]
    fn a_daily_time_with_weekdays_skips_the_days_it_does_not_run_on() {
        use transitus_core::settings::{Weekday, Weekdays};

        // 2026-03-05 is a Thursday.
        let on = |days: &[Weekday]| TriggerSpec {
            days: Weekdays::try_from_days(days.iter().copied()).expect("days"),
            catch_up: false,
            ..TriggerSpec::new(EIGHT_THIRTY)
        };
        let mon_fri = on(&[Weekday::Monday, Weekday::Friday]);
        assert_eq!(
            daily(false).of(&mon_fri, &at(5, 7, 0)),
            Some(at(6, 8, 30)),
            "Thursday is not a day, Friday is"
        );
        assert_eq!(daily(false).of(&mon_fri, &at(6, 7, 0)), Some(at(6, 8, 30)));
        assert_eq!(
            daily(true).of(&mon_fri, &at(6, 9, 0)),
            Some(at(9, 8, 30)),
            "after Friday comes Monday"
        );
        let weekend = on(&[Weekday::Saturday, Weekday::Sunday]);
        let now = at(5, 12, 0);
        assert_eq!(daily(false).of(&weekend, &now), Some(at(7, 8, 30)));
        let thursday = on(&[Weekday::Thursday]);
        assert_eq!(
            daily(true).of(&thursday, &at(5, 9, 0)),
            Some(at(12, 8, 30)),
            "the same day next week"
        );
        let missed = TriggerSpec {
            catch_up: true,
            ..on(&[Weekday::Friday])
        };
        assert_eq!(
            daily(false).of(&missed, &now),
            Some(at(6, 8, 30)),
            "a missed time is not made up on a day outside the set"
        );
    }

    #[test]
    fn a_missed_daily_time_that_may_still_run_is_due_now() {
        let now = at(5, 12, 0);
        assert_eq!(
            daily(false).of(&TriggerSpec::new(EIGHT_THIRTY), &now),
            Some(now)
        );
        let no_catch_up = TriggerSpec {
            catch_up: false,
            ..TriggerSpec::new(EIGHT_THIRTY)
        };
        let soon_after = at(5, 8, 40);
        assert_eq!(
            daily(false).of(&no_catch_up, &soon_after),
            Some(soon_after),
            "within the grace"
        );
    }

    #[test]
    fn an_interval_counts_from_its_last_start_and_never_lies_in_the_past() {
        let every = TriggerSpec::new(TriggerKind::Every { minutes: 30 });
        let run = NextRun {
            ran_today: true,
            since: at(5, 9, 0).try_into().expect("time"),
        };
        let next = run.of(&every, &at(5, 9, 10)).expect("next");
        assert_eq!(next, at(5, 9, 30));
        assert_eq!(next.offset(), ZONE, "in the zone of now");
        let late = at(5, 11, 0);
        assert_eq!(run.of(&every, &late), Some(late), "overdue is due now");
    }

    #[test]
    fn a_disabled_trigger_and_an_event_trigger_have_no_next_time() {
        for kind in [EIGHT_THIRTY, TriggerKind::Every { minutes: 5 }] {
            let off = TriggerSpec {
                enabled: false,
                ..TriggerSpec::new(kind)
            };
            assert_eq!(daily(false).of(&off, &at(5, 7, 0)), None, "{kind:?}");
        }
        for kind in [
            TriggerKind::AppStart,
            TriggerKind::FirstUnlockOfDay,
            TriggerKind::EveryUnlock,
            TriggerKind::OnVaultLock,
        ] {
            let spec = TriggerSpec::new(kind);
            assert_eq!(daily(false).of(&spec, &at(5, 7, 0)), None, "{kind:?}");
        }
    }
}

#[cfg(test)]
mod cron_next_run {
    use jiff::civil::date;
    use jiff::tz::{Offset, TimeZone, offset};

    use super::*;

    const STANDARD: Offset = offset(1);
    const SUMMER: Offset = offset(2);

    /// The rules of central Europe, whatever the test machine's own zone is: one hour ahead of
    /// UTC, forward an hour at 2026-03-29 01:00 UTC and back at 2026-10-25 01:00 UTC.
    fn europe() -> TimeZone {
        TimeZone::posix("CET-1CEST,M3.5.0,M10.5.0/3").expect("zone")
    }

    /// A wall clock time of 2026, the first of the two when it occurs twice.
    fn at(month: i8, day: i8, hour: i8, minute: i8) -> ZonedDateTime {
        europe()
            .to_ambiguous_zoned_datetime(date(2026, month, day).at(hour, minute, 0, 0))
            .earlier()
            .expect("time")
    }

    fn next(expression: &str, after: &ZonedDateTime) -> Option<ZonedDateTime> {
        let spec = TriggerSpec {
            cron: expression.to_owned(),
            ..TriggerSpec::new(TriggerKind::Cron)
        };
        NextRun {
            ran_today: false,
            since: SystemTime::UNIX_EPOCH,
        }
        .of(&spec, after)
    }

    #[test]
    fn a_wall_clock_time_keeps_its_hour_across_the_change_to_summer_time() {
        let before = at(3, 28, 12, 30);
        let found = next("0 12 * * *", &before).expect("next");
        assert_eq!(found, at(3, 29, 12, 0));
        assert_eq!(found.offset(), SUMMER);
        assert_eq!(
            found.duration_since(&before).as_mins(),
            23 * 60 + 30 - 60,
            "the day is an hour shorter"
        );
    }

    #[test]
    fn a_wall_clock_time_keeps_its_hour_across_the_change_back_to_winter_time() {
        let found = next("0 12 * * *", &at(10, 24, 12, 30)).expect("next");
        assert_eq!(found, at(10, 25, 12, 0));
        assert_eq!(found.offset(), STANDARD);
        assert_eq!(
            found.duration_since(&at(10, 24, 12, 30)).as_mins(),
            24 * 60 - 30 + 60,
            "the day is an hour longer"
        );
    }

    #[test]
    fn a_time_inside_the_skipped_hour_runs_when_the_hour_ends() {
        // 02:30 does not exist on 2026-03-29: the clock goes from 02:00 to 03:00.
        let found = next("30 2 * * *", &at(3, 28, 3, 0)).expect("next");
        assert_eq!(found, at(3, 29, 3, 0));
        let day_after = next("30 2 * * *", &found).expect("next");
        assert_eq!(day_after, at(3, 30, 2, 30));
    }

    #[test]
    fn a_time_inside_the_repeated_hour_runs_once() {
        // 02:30 happens twice on 2026-10-25; the first one counts.
        let first = next("30 2 * * *", &at(10, 24, 12, 0)).expect("next");
        assert_eq!(first, at(10, 25, 2, 30));
        assert_eq!(first.offset(), SUMMER);
        let after = next("30 2 * * *", &first).expect("next");
        assert_eq!(after, at(10, 26, 2, 30), "not the second 02:30");
    }

    #[test]
    fn an_hourly_expression_runs_every_real_hour_through_the_change() {
        let mut time = at(10, 25, 0, 30);
        let mut hours = Vec::new();
        for _ in 0..4 {
            time = next("0 * * * *", &time).expect("next");
            hours.push(time.duration_since(&at(10, 24, 23, 0)).as_mins());
        }
        assert_eq!(hours.windows(2).map(|w| w[1] - w[0]).max(), Some(60));
    }

    #[test]
    fn a_tick_window_that_spans_a_cron_time_is_due_once_and_a_later_one_is_not() {
        let due = |since: &ZonedDateTime, now: &ZonedDateTime| {
            NextRun::cron_due("0 12 * * *", since, now)
        };
        assert!(due(&at(3, 29, 11, 59), &at(3, 29, 12, 0)));
        assert!(!due(&at(3, 29, 12, 0), &at(3, 29, 12, 1)), "already past");
        assert!(
            due(&at(3, 28, 13, 0), &at(3, 29, 12, 30)),
            "after a long gap"
        );
        assert!(!NextRun::cron_due(
            "soon",
            &at(3, 28, 0, 0),
            &at(3, 30, 0, 0)
        ));
    }

    #[test]
    fn a_cron_time_is_read_in_the_zone_of_now_after_the_zone_changed() {
        // 20:00 UTC in Europe, then 12:00 UTC five hours behind UTC, where it is 07:00.
        let since = at(1, 10, 21, 0);
        let now = date(2026, 1, 11)
            .at(7, 0, 0, 0)
            .to_zoned_datetime(offset(-5).to_time_zone())
            .expect("time");
        assert!(NextRun::cron_due("0 7 * * *", &since, &now));
        assert!(
            !NextRun::cron_due("0 10 * * *", &since, &now),
            "10:00 passed in the old zone only"
        );
    }

    fn daily(hour: u8, minute: u8, catch_up: bool, now: &ZonedDateTime) -> Option<ZonedDateTime> {
        let spec = TriggerSpec {
            catch_up,
            ..TriggerSpec::new(TriggerKind::DailyAt { hour, minute })
        };
        NextRun {
            ran_today: false,
            since: SystemTime::UNIX_EPOCH,
        }
        .of(&spec, now)
    }

    #[test]
    fn a_daily_time_inside_the_skipped_hour_has_no_run_on_that_day() {
        assert_eq!(
            daily(2, 30, true, &at(3, 28, 1, 0)),
            Some(at(3, 28, 2, 30)),
            "the day before has it"
        );
        for now in [at(3, 28, 12, 0), at(3, 29, 0, 30), at(3, 29, 12, 0)] {
            assert_eq!(daily(2, 30, false, &now), None, "{now:?}");
        }
        assert_eq!(
            daily(3, 0, true, &at(3, 29, 0, 30)),
            Some(at(3, 29, 3, 0)),
            "the hour after the gap exists"
        );
    }

    #[test]
    fn a_daily_time_inside_the_repeated_hour_is_the_first_of_the_two() {
        let found = daily(2, 30, false, &at(10, 24, 12, 0)).expect("next");
        assert_eq!(found, at(10, 25, 2, 30));
        assert_eq!(found.offset(), SUMMER);
        assert_eq!(
            found.duration_since(&at(10, 24, 12, 0)).as_mins(),
            14 * 60 + 30
        );
    }

    #[test]
    fn the_grace_after_a_daily_time_is_real_time_across_the_change() {
        // 03:04 is 14 minutes after 01:50 on the day without 02:00 to 03:00.
        let within = at(3, 29, 3, 4);
        assert_eq!(daily(1, 50, false, &within), Some(within));
        assert_eq!(
            daily(1, 50, false, &at(3, 29, 3, 5)),
            Some(at(3, 30, 1, 50)),
            "past the grace"
        );
    }

    #[test]
    fn an_interval_is_real_time_across_both_changes() {
        let every = TriggerSpec::new(TriggerKind::Every { minutes: 60 });
        let after = |since: &ZonedDateTime| {
            let run = NextRun {
                ran_today: true,
                since: since.try_into().expect("time"),
            };
            run.of(&every, since).expect("next")
        };
        let spring = after(&at(3, 29, 1, 30));
        assert_eq!(spring, at(3, 29, 3, 30));
        assert_eq!(spring.offset(), SUMMER);

        let first = at(10, 25, 2, 30);
        let autumn = after(&first);
        assert_eq!(autumn.duration_since(&first).as_mins(), 60);
        assert_eq!(autumn.strftime("%H:%M").to_string(), "02:30");
        assert_eq!(autumn.offset(), STANDARD);
    }
}
