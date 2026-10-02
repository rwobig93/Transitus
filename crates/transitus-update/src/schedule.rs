//! Background checks on the configured interval.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::check::{UpdateCheckResult, UpdateChecker};

/// Stop flag a sleeping scheduler thread can be woken from.
#[derive(Default)]
struct StopSignal {
    stopped: Mutex<bool>,
    wake: Condvar,
}

impl StopSignal {
    fn stop(&self) {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.wake.notify_all();
    }

    /// Sleeps for `duration`; `true` if the signal was stopped instead (or before).
    fn sleep_or_stopped(&self, duration: Duration) -> bool {
        let guard = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = self
            .wake
            .wait_timeout_while(guard, duration, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }
}

/// Runs [`UpdateChecker::check_now`] on a worker thread: once after `initial_delay`, then every
/// `settings().interval`, handing each result to a callback. A failed check waits for the next
/// interval like any other. When updates are disabled by policy the callback receives
/// [`UpdateCheckResult::Disabled`] once and the thread ends.
///
/// Dropping the scheduler asks the thread to stop; [`UpdateScheduler::stop`] also waits for it
/// (which can take as long as a check in flight).
pub struct UpdateScheduler {
    signal: Arc<StopSignal>,
    thread: Option<JoinHandle<()>>,
}

impl UpdateScheduler {
    pub fn start<F>(checker: Arc<UpdateChecker>, initial_delay: Duration, on_result: F) -> Self
    where
        F: Fn(UpdateCheckResult) + Send + 'static,
    {
        let signal = Arc::new(StopSignal::default());
        let thread_signal = Arc::clone(&signal);
        let thread = thread::Builder::new()
            .name("update-check".into())
            .spawn(move || {
                if thread_signal.sleep_or_stopped(initial_delay) {
                    return;
                }
                loop {
                    let result = checker.check_now();
                    let disabled = result == UpdateCheckResult::Disabled;
                    on_result(result);
                    if disabled || thread_signal.sleep_or_stopped(checker.settings().interval) {
                        return;
                    }
                }
            })
            .expect("spawning the update check thread");
        Self {
            signal,
            thread: Some(thread),
        }
    }

    /// Stops the schedule and waits for the worker to finish.
    pub fn stop(mut self) {
        self.signal.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for UpdateScheduler {
    fn drop(&mut self) {
        self.signal.stop();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Instant;

    use semver::Version;
    use serde_json::json;

    use super::*;
    use crate::check::{ReleaseSource, UpdateSettings};
    use crate::proxy::ProxyPlan;
    use crate::test_server::{MockResponse, MockServer};

    fn checker(server: &MockServer, enabled: bool, interval: Duration) -> Arc<UpdateChecker> {
        let settings = UpdateSettings {
            enabled,
            interval,
            proxy: ProxyPlan::default(),
        };
        Arc::new(
            UpdateChecker::new(Version::new(1, 0, 0), settings).with_source(
                ReleaseSource::insecure_for_tests(&format!("{}/latest", server.base_url())),
            ),
        )
    }

    fn up_to_date_server() -> MockServer {
        MockServer::start(|_| MockResponse::json(&json!({"tag_name": "v1.0.0"})))
    }

    #[test]
    fn checks_repeat_on_the_interval_until_stopped() {
        let server = up_to_date_server();
        let (sender, receiver) = mpsc::channel();
        let scheduler = UpdateScheduler::start(
            checker(&server, true, Duration::from_millis(20)),
            Duration::ZERO,
            move |result| {
                let _ = sender.send(result);
            },
        );

        for _ in 0..3 {
            let result = receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("a scheduled result");
            assert!(
                matches!(result, UpdateCheckResult::UpToDate { .. }),
                "{result:?}"
            );
        }
        scheduler.stop();

        let after_stop = server.request_count();
        assert!(after_stop >= 3);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(server.request_count(), after_stop, "no checks after stop");
    }

    #[test]
    fn a_disabled_schedule_reports_once_and_makes_no_request() {
        let server = up_to_date_server();
        let (sender, receiver) = mpsc::channel();
        let scheduler = UpdateScheduler::start(
            checker(&server, false, Duration::from_millis(10)),
            Duration::ZERO,
            move |result| {
                let _ = sender.send(result);
            },
        );

        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(10)),
            Ok(UpdateCheckResult::Disabled)
        );
        scheduler.stop();
        assert!(receiver.try_recv().is_err(), "reported only once");
        assert_eq!(server.request_count(), 0);
    }

    #[test]
    fn stopping_during_the_initial_delay_returns_promptly_without_a_check() {
        let server = up_to_date_server();
        let scheduler = UpdateScheduler::start(
            checker(&server, true, Duration::from_secs(3600)),
            Duration::from_secs(3600),
            |_| panic!("no check may run"),
        );

        let started = Instant::now();
        scheduler.stop();

        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(server.request_count(), 0);
    }
}
