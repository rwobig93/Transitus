//! When a schedule trigger starts its script next.

use std::time::SystemTime;

use chrono::{DateTime, Datelike, Days, Duration, NaiveDate, TimeZone, Utc};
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
    pub fn of<Tz: TimeZone>(&self, spec: &TriggerSpec, now: &DateTime<Tz>) -> Option<DateTime<Tz>> {
        if !spec.enabled {
            return None;
        }
        match spec.kind {
            TriggerKind::DailyAt { hour, minute } => {
                let today = Self::at(now, hour, minute, 0)?;
                if !self.ran_today && spec.days.contains(Self::weekday_of(now.date_naive())) {
                    if *now < today {
                        return Some(today);
                    }
                    let late = now.clone().signed_duration_since(today).num_minutes();
                    if spec.catch_up || late < i64::from(DAILY_GRACE_MINUTES) {
                        return Some(now.clone());
                    }
                }
                let ahead = (1..=7).find(|&days| {
                    now.date_naive()
                        .checked_add_days(Days::new(days))
                        .is_some_and(|day| spec.days.contains(Self::weekday_of(day)))
                })?;
                Self::at(now, hour, minute, ahead)
            }
            TriggerKind::Every { minutes } => {
                let due = DateTime::<Utc>::from(self.since) + Duration::minutes(i64::from(minutes));
                Some(due.with_timezone(&now.timezone()).max(now.clone()))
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
    /// expression that cannot be read is never due.
    pub fn cron_due<Tz: TimeZone>(
        expression: &str,
        since: &DateTime<Tz>,
        now: &DateTime<Tz>,
    ) -> bool {
        CronSchedule::parse(expression)
            .ok()
            .and_then(|schedule| schedule.next_after(since))
            .is_some_and(|next| next <= *now)
    }

    /// The day of the week of a local calendar day.
    pub fn weekday_of(day: NaiveDate) -> Weekday {
        Weekday::ALL[day.weekday().num_days_from_monday() as usize]
    }

    /// `hour:minute` on the day `days` after the day of `now`.
    fn at<Tz: TimeZone>(
        now: &DateTime<Tz>,
        hour: u8,
        minute: u8,
        days: u64,
    ) -> Option<DateTime<Tz>> {
        let day = now.date_naive().checked_add_days(Days::new(days))?;
        let naive = day.and_hms_opt(u32::from(hour), u32::from(minute), 0)?;
        now.timezone().from_local_datetime(&naive).earliest()
    }
}

#[cfg(test)]
mod next_run {
    use chrono::FixedOffset;

    use super::*;

    fn zone() -> FixedOffset {
        FixedOffset::east_opt(2 * 3600).expect("offset")
    }

    fn at(day: u32, hour: u32, minute: u32) -> DateTime<FixedOffset> {
        zone()
            .with_ymd_and_hms(2026, 3, day, hour, minute, 0)
            .single()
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
            since: at(5, 9, 0).into(),
        };
        let next = run.of(&every, &at(5, 9, 10)).expect("next");
        assert_eq!(next, at(5, 9, 30));
        assert_eq!(next.offset(), &zone(), "in the zone of now");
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
    use std::fmt;

    use chrono::{FixedOffset, LocalResult, NaiveDate, NaiveDateTime, Offset};

    use super::*;

    const STANDARD: i32 = 3600;
    const SUMMER: i32 = 7200;

    /// A zone one hour ahead of UTC that moves forward an hour at 2026-03-29 01:00 UTC and back
    /// at 2026-10-25 01:00 UTC, like central Europe: the same rules whatever the test machine's
    /// own zone is.
    #[derive(Clone, Copy, Debug)]
    struct Europe;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Shift(i32);

    impl fmt::Display for Shift {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "+{:02}:00", self.0 / 3600)
        }
    }

    impl Offset for Shift {
        fn fix(&self) -> FixedOffset {
            FixedOffset::east_opt(self.0).expect("offset")
        }
    }

    impl Europe {
        fn shift_at(utc: &NaiveDateTime) -> Shift {
            let day = |month, day| {
                NaiveDate::from_ymd_opt(2026, month, day)
                    .and_then(|date| date.and_hms_opt(1, 0, 0))
                    .expect("date")
            };
            let summer = *utc >= day(3, 29) && *utc < day(10, 25);
            Shift(if summer { SUMMER } else { STANDARD })
        }
    }

    impl TimeZone for Europe {
        type Offset = Shift;

        fn from_offset(_: &Shift) -> Self {
            Self
        }

        fn offset_from_local_date(&self, local: &NaiveDate) -> LocalResult<Shift> {
            self.offset_from_local_datetime(&local.and_hms_opt(12, 0, 0).expect("noon"))
        }

        fn offset_from_local_datetime(&self, local: &NaiveDateTime) -> LocalResult<Shift> {
            let fits: Vec<Shift> = [SUMMER, STANDARD]
                .into_iter()
                .map(Shift)
                .filter(|shift| {
                    let utc = *local - Duration::seconds(i64::from(shift.0));
                    Self::shift_at(&utc) == *shift
                })
                .collect();
            match fits.as_slice() {
                [] => LocalResult::None,
                [only] => LocalResult::Single(*only),
                [first, second] => LocalResult::Ambiguous(*first, *second),
                _ => LocalResult::None,
            }
        }

        fn offset_from_utc_date(&self, utc: &NaiveDate) -> Shift {
            self.offset_from_utc_datetime(&utc.and_hms_opt(12, 0, 0).expect("noon"))
        }

        fn offset_from_utc_datetime(&self, utc: &NaiveDateTime) -> Shift {
            Self::shift_at(utc)
        }
    }

    fn at(month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Europe> {
        Europe
            .with_ymd_and_hms(2026, month, day, hour, minute, 0)
            .earliest()
            .expect("time")
    }

    fn next(expression: &str, after: &DateTime<Europe>) -> Option<DateTime<Europe>> {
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
        assert_eq!(found.offset(), &Shift(SUMMER));
        assert_eq!(
            found.signed_duration_since(before.clone()).num_minutes(),
            23 * 60 + 30 - 60,
            "the day is an hour shorter"
        );
    }

    #[test]
    fn a_wall_clock_time_keeps_its_hour_across_the_change_back_to_winter_time() {
        let found = next("0 12 * * *", &at(10, 24, 12, 30)).expect("next");
        assert_eq!(found, at(10, 25, 12, 0));
        assert_eq!(found.offset(), &Shift(STANDARD));
        assert_eq!(
            found
                .signed_duration_since(at(10, 24, 12, 30))
                .num_minutes(),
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
        assert_eq!(first.offset(), &Shift(SUMMER));
        let after = next("30 2 * * *", &first).expect("next");
        assert_eq!(after, at(10, 26, 2, 30), "not the second 02:30");
    }

    #[test]
    fn an_hourly_expression_runs_every_real_hour_through_the_change() {
        let mut time = at(10, 25, 0, 30);
        let mut hours = Vec::new();
        for _ in 0..4 {
            time = next("0 * * * *", &time).expect("next");
            hours.push(time.signed_duration_since(at(10, 24, 23, 0)).num_minutes());
        }
        assert_eq!(hours.windows(2).map(|w| w[1] - w[0]).max(), Some(60));
    }

    #[test]
    fn a_tick_window_that_spans_a_cron_time_is_due_once_and_a_later_one_is_not() {
        let due = |since: &DateTime<Europe>, now: &DateTime<Europe>| {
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
}
