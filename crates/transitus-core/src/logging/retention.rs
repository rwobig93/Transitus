use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use jiff::civil::Date;

use super::init::{LOG_FILE_EXTENSION, LOG_FILE_PREFIX};

/// Deletes application log files older than a number of days, judged by the date in the file
/// name (`transitus.YYYY-MM-DD.log`, or `transitus.YYYY-MM-DD` as older builds wrote it), so a
/// copied or touched file keeps its age. Anything else in the folder is left alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppLogRetention {
    max_age_days: u16,
}

impl AppLogRetention {
    const UNIX_EPOCH_DAY: Date = Date::constant(1970, 1, 1);
    const SECONDS_PER_DAY: u64 = 86_400;

    /// Keeps the logs of the last `max_age_days` days; `0` keeps every log.
    pub fn new(max_age_days: u16) -> Self {
        Self { max_age_days }
    }

    /// Deletes the old logs in `log_dir` as of the current UTC day and returns how many went.
    pub fn sweep_now(&self, log_dir: &Path) -> io::Result<usize> {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.sweep(log_dir, seconds)
    }

    /// Deletes the logs in `log_dir` dated more than the retention before the day of
    /// `unix_seconds` and returns how many went. A log that cannot be deleted is skipped.
    pub fn sweep(&self, log_dir: &Path, unix_seconds: u64) -> io::Result<usize> {
        if self.max_age_days == 0 {
            return Ok(0);
        }
        let today = i64::try_from(unix_seconds / Self::SECONDS_PER_DAY).unwrap_or(i64::MAX);
        let mut deleted = 0;
        for entry in fs::read_dir(log_dir)? {
            let Ok(entry) = entry else { continue };
            let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
            let name = entry.file_name();
            let Some(day) = name.to_str().and_then(Self::file_day) else {
                continue;
            };
            if is_file
                && today.saturating_sub(day) > i64::from(self.max_age_days)
                && fs::remove_file(entry.path()).is_ok()
            {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    /// The day count since the Unix epoch of a log file name, `None` for any other name.
    fn file_day(name: &str) -> Option<i64> {
        let rest = name.strip_prefix(LOG_FILE_PREFIX)?.strip_prefix('.')?;
        let stamp = match rest.split_once('.') {
            None => rest,
            Some((stamp, extension)) if extension == LOG_FILE_EXTENSION => stamp,
            Some(_) => return None,
        };
        let mut parts = stamp.split('-');
        let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
        let digits = |text: &str, len: usize| {
            (text.len() == len && text.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| text.parse::<i16>().ok())
                .flatten()
        };
        if parts.next().is_some() {
            return None;
        }
        let date = Date::new(
            digits(year, 4)?,
            i8::try_from(digits(month, 2)?).ok()?,
            i8::try_from(digits(day, 2)?).ok()?,
        )
        .ok()?;
        Some(date.duration_since(Self::UNIX_EPOCH_DAY).as_hours() / 24)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-03-15 00:00 UTC plus 12 hours.
    const NOW: u64 = 1_773_532_800 + 43_200;

    fn dir_with(names: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in names {
            fs::write(dir.path().join(name), "x").expect("write");
        }
        dir
    }

    fn remaining(dir: &tempfile::TempDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_day_of_now_matches_its_file_name() {
        assert_eq!(
            AppLogRetention::file_day("transitus.2026-03-15.log"),
            Some(i64::try_from(NOW / 86_400).unwrap())
        );
    }

    #[test]
    fn a_file_name_gives_its_days_since_the_unix_epoch() {
        for (stamp, days) in [
            ("1970-01-01", Some(0)),
            ("1970-01-02", Some(1)),
            ("1969-12-31", Some(-1)),
            ("2000-02-29", Some(11_016)),
            ("0001-01-01", Some(-719_162)),
            ("9999-12-31", Some(2_932_896)),
            ("2026-02-29", None),
            ("2026-00-10", None),
            ("2026-10-00", None),
        ] {
            assert_eq!(
                AppLogRetention::file_day(&format!("transitus.{stamp}.log")),
                days,
                "{stamp}"
            );
        }
    }

    #[test]
    fn old_logs_of_both_names_go_and_recent_and_todays_stay() {
        let dir = dir_with(&[
            "transitus.2026-03-01.log",
            "transitus.2026-02-20",
            "transitus.2026-03-01.log.old",
            "transitus.2026-03-01.txt",
            "transitus.2026-03-10.log",
            "transitus.2026-03-15.log",
            "transitus.2026-03-16.log",
            "transitus.log",
            "transitus.2026-13-01.log",
            "transitus.2026-3-01.log",
            "notes.txt",
            "transitus-2026-03-01.log",
        ]);
        let deleted = AppLogRetention::new(13)
            .sweep(dir.path(), NOW)
            .expect("sweep");
        assert_eq!(deleted, 2);
        assert_eq!(
            remaining(&dir),
            [
                "notes.txt",
                "transitus-2026-03-01.log",
                "transitus.2026-03-01.log.old",
                "transitus.2026-03-01.txt",
                "transitus.2026-03-10.log",
                "transitus.2026-03-15.log",
                "transitus.2026-03-16.log",
                "transitus.2026-13-01.log",
                "transitus.2026-3-01.log",
                "transitus.log",
            ]
        );
    }

    #[test]
    fn a_log_exactly_at_the_limit_stays() {
        let dir = dir_with(&["transitus.2026-03-01.log", "transitus.2026-02-28.log"]);
        let deleted = AppLogRetention::new(14)
            .sweep(dir.path(), NOW)
            .expect("sweep");
        assert_eq!(deleted, 1);
        assert_eq!(remaining(&dir), ["transitus.2026-03-01.log"]);
    }

    #[test]
    fn zero_days_keeps_every_log() {
        let dir = dir_with(&["transitus.2001-01-01.log", "transitus.2026-03-15.log"]);
        let deleted = AppLogRetention::new(0)
            .sweep(dir.path(), NOW)
            .expect("sweep");
        assert_eq!(deleted, 0);
        assert_eq!(remaining(&dir).len(), 2);
    }

    #[test]
    fn a_folder_named_like_a_log_is_left_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("transitus.2001-01-01.log")).expect("mkdir");
        let deleted = AppLogRetention::new(1)
            .sweep(dir.path(), NOW)
            .expect("sweep");
        assert_eq!(deleted, 0);
        assert_eq!(remaining(&dir).len(), 1);
    }

    #[test]
    fn a_missing_folder_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            AppLogRetention::new(1)
                .sweep(&dir.path().join("absent"), NOW)
                .is_err()
        );
    }
}
