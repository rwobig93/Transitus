//! A timeout whose budget stops elapsing while the caller says it is paused.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;

/// Runs `future` with a `budget` that only elapses while `paused` is `false`. Returns `None`
/// when the budget runs out. Used so a connect timeout bounds network and protocol time but not
/// a verifier waiting on the user. A closed `paused` channel counts as not paused from then on.
pub async fn pausable_timeout<F: Future>(
    budget: Duration,
    mut paused: watch::Receiver<bool>,
    future: F,
) -> Option<F::Output> {
    tokio::pin!(future);
    let mut remaining = budget;
    let mut pause_open = true;
    loop {
        if pause_open && *paused.borrow_and_update() {
            tokio::select! {
                output = &mut future => return Some(output),
                changed = paused.changed() => pause_open = changed.is_ok(),
            }
            continue;
        }
        let started = tokio::time::Instant::now();
        tokio::select! {
            output = &mut future => return Some(output),
            () = tokio::time::sleep(remaining) => return None,
            changed = paused.changed(), if pause_open => {
                pause_open = changed.is_ok();
                remaining = remaining.saturating_sub(started.elapsed());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: Duration = Duration::from_secs(10);

    #[tokio::test(start_paused = true)]
    async fn an_unpaused_budget_elapses() {
        let (_tx, rx) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let out = pausable_timeout(BUDGET, rx, std::future::pending::<()>()).await;
        assert!(out.is_none());
        assert_eq!(started.elapsed(), BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn a_paused_budget_does_not_elapse() {
        let (tx, rx) = watch::channel(false);
        let started = tokio::time::Instant::now();
        let pauser = async {
            tokio::time::sleep(BUDGET / 2).await;
            tx.send_replace(true);
            tokio::time::sleep(BUDGET * 5).await;
            tx.send_replace(false);
        };
        let waiter = pausable_timeout(BUDGET, rx, std::future::pending::<()>());
        let (out, ()) = tokio::join!(waiter, pauser);
        assert!(out.is_none());
        assert_eq!(started.elapsed(), BUDGET / 2 + BUDGET * 5 + BUDGET / 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_future_finishing_while_paused_returns_its_value() {
        let (_tx, rx) = watch::channel(true);
        let work = async {
            tokio::time::sleep(BUDGET * 3).await;
            7
        };
        assert_eq!(pausable_timeout(BUDGET, rx, work).await, Some(7));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_sender_behaves_as_unpaused() {
        let (tx, rx) = watch::channel(false);
        drop(tx);
        let started = tokio::time::Instant::now();
        let out = pausable_timeout(BUDGET, rx, std::future::pending::<()>()).await;
        assert!(out.is_none());
        assert_eq!(started.elapsed(), BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn a_sender_dropped_while_paused_stops_pausing() {
        let (tx, rx) = watch::channel(true);
        let dropper = async {
            tokio::time::sleep(BUDGET * 2).await;
            drop(tx);
        };
        let started = tokio::time::Instant::now();
        let waiter = pausable_timeout(BUDGET, rx, std::future::pending::<()>());
        let (out, ()) = tokio::join!(waiter, dropper);
        assert!(out.is_none());
        assert_eq!(started.elapsed(), BUDGET * 3);
    }
}
