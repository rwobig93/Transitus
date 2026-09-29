//! Locks the credential vault when the machine suspends.
//!
//! `Vault::lock` is meant to be called from the OS suspend / screen-lock handlers, because
//! `Instant` does not advance during suspend on Linux, so the vault's idle auto-lock alone
//! never fires after a resume.
//!
//! # Gap: no OS event is available
//!
//! iced 0.14 and winit 0.30 expose no suspend, resume or session-lock event on desktop
//! (winit's `Suspended`/`Resumed` are mobile app lifecycle events and iced does not forward
//! them). Listening for them means talking to the OS directly: `WM_POWERBROADCAST` and
//! `WM_WTSSESSION_CHANGE` on Windows (needs a hidden window or a window subclass, which is
//! `unsafe`), and logind's `PrepareForSleep` and `Lock` D-Bus signals on Linux (needs a D-Bus
//! client). Neither is wired here.
//!
//! What this module does instead is detect a *resume*: a periodic tick that arrives much later
//! than scheduled, on either the monotonic or the wall clock, means the process was frozen (in
//! practice, suspended). [`ResumeDetector`] reports that and the vault locks. Screen lock
//! without a suspend (Win+L, logind `Lock`) is not detected.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use transitus_core::model::CredentialRef;
use transitus_vault::Vault;

/// How often the app checks for a resume.
pub const TICK_INTERVAL: Duration = Duration::from_secs(2);

/// A tick arriving more than this after the previous one counts as a resume. Well above
/// [`TICK_INTERVAL`] so a busy UI thread does not trip it, well below any real suspend.
const RESUME_GAP: Duration = Duration::from_secs(15);

/// Decides whether the time between two ticks is long enough to mean the machine was suspended.
#[derive(Debug)]
pub struct ResumeDetector {
    last_monotonic: Instant,
    last_wall: SystemTime,
}

impl ResumeDetector {
    pub fn new(monotonic: Instant, wall: SystemTime) -> Self {
        Self {
            last_monotonic: monotonic,
            last_wall: wall,
        }
    }

    /// Records a tick and returns whether a resume happened since the previous one. Uses the
    /// larger of the two clock deltas: the monotonic clock misses suspend time on Linux, the
    /// wall clock misses nothing but can be stepped, and a backwards step counts as no time.
    pub fn observe(&mut self, monotonic: Instant, wall: SystemTime) -> bool {
        let monotonic_gap = monotonic.saturating_duration_since(self.last_monotonic);
        let wall_gap = wall
            .duration_since(self.last_wall)
            .unwrap_or(Duration::ZERO);
        self.last_monotonic = monotonic;
        self.last_wall = wall;
        monotonic_gap.max(wall_gap) > RESUME_GAP
    }
}

/// Messages of the session-lock module.
#[derive(Debug, Clone, Copy)]
pub enum Message {
    /// Periodic check, sent every [`TICK_INTERVAL`].
    Tick,
}

/// Owns the vault handle the app locks on suspend; `None` until a vault is attached. The handle
/// is shared with the session integration (5-11), which reads credentials through it.
pub struct SessionLock {
    vault: Option<Arc<Mutex<Vault>>>,
    detector: ResumeDetector,
}

fn guard(vault: &Mutex<Vault>) -> MutexGuard<'_, Vault> {
    vault.lock().unwrap_or_else(PoisonError::into_inner)
}

impl SessionLock {
    pub fn new(vault: Option<Vault>) -> Self {
        Self {
            vault: vault.map(|vault| Arc::new(Mutex::new(vault))),
            detector: ResumeDetector::new(Instant::now(), SystemTime::now()),
        }
    }

    /// The shared vault handle for credential lookups, if a vault is attached.
    pub fn vault(&self) -> Option<Arc<Mutex<Vault>>> {
        self.vault.clone()
    }

    pub fn update(&mut self, message: Message) {
        match message {
            Message::Tick => {
                if self.detector.observe(Instant::now(), SystemTime::now()) {
                    tracing::info!("resume detected, locking the vault");
                    self.lock();
                }
            }
        }
    }

    /// Locks the vault if one is attached; locking an already locked vault is a no-op.
    pub fn lock(&mut self) {
        if let Some(vault) = self.vault.as_ref() {
            guard(vault).lock();
        }
    }

    /// The ids of the credentials in the vault, for pickers. Only ids: the listing reads file
    /// names, decrypts nothing and works while the vault is locked. Empty without a vault.
    pub fn credential_refs(&self) -> Vec<CredentialRef> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        guard(vault).list_entries().unwrap_or_else(|err| {
            tracing::warn!(error = %err, "the vault's credentials could not be listed");
            Vec::new()
        })
    }

    #[cfg(test)]
    pub fn vault_is_unlocked(&self) -> bool {
        self.vault
            .as_ref()
            .is_some_and(|vault| guard(vault).is_unlocked())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::logging::Secret;
    use transitus_vault::MasterPasswordKek;

    fn detector() -> (ResumeDetector, Instant, SystemTime) {
        let (mono, wall) = (Instant::now(), SystemTime::now());
        (ResumeDetector::new(mono, wall), mono, wall)
    }

    #[test]
    fn regular_ticks_are_not_a_resume() {
        let (mut detector, mono, wall) = detector();

        for i in 1..=10u32 {
            let step = TICK_INTERVAL * i;
            assert!(!detector.observe(mono + step, wall + step));
        }
    }

    #[test]
    fn a_stalled_monotonic_clock_with_a_wall_clock_jump_is_a_resume() {
        // Linux suspend: CLOCK_MONOTONIC barely moves, the wall clock jumps.
        let (mut detector, mono, wall) = detector();

        assert!(detector.observe(mono + TICK_INTERVAL, wall + Duration::from_secs(3600)));
    }

    #[test]
    fn a_long_gap_on_the_monotonic_clock_alone_is_a_resume() {
        let (mut detector, mono, wall) = detector();

        assert!(detector.observe(mono + Duration::from_secs(3600), wall + TICK_INTERVAL));
    }

    #[test]
    fn a_backwards_wall_clock_step_is_not_a_resume() {
        let (mut detector, mono, wall) = detector();

        assert!(!detector.observe(mono + TICK_INTERVAL, wall - Duration::from_secs(3600)));
    }

    #[test]
    fn detection_resets_after_reporting() {
        let (mut detector, mono, wall) = detector();
        let after = Duration::from_secs(3600);
        assert!(detector.observe(mono + after, wall + after));

        assert!(!detector.observe(mono + after + TICK_INTERVAL, wall + after + TICK_INTERVAL));
    }

    #[test]
    fn locking_drops_the_vault_key_and_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::new(Secret::new("correct horse".to_owned())).expect("kek");
        let vault = Vault::create(dir.path(), &kek).expect("create vault");
        let mut lock = SessionLock::new(Some(vault));
        assert!(lock.vault_is_unlocked());

        lock.lock();
        assert!(!lock.vault_is_unlocked());
        lock.lock();
        assert!(!lock.vault_is_unlocked());
    }

    #[test]
    fn the_credential_ids_are_listed_without_unlocking_and_empty_without_a_vault() {
        use transitus_vault::{EntryKind, VaultEntry};

        assert!(SessionLock::new(None).credential_refs().is_empty());

        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::new(Secret::new("correct horse".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("create vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
        let id = entry.id;
        vault.put_entry(&entry).expect("put");
        let mut lock = SessionLock::new(Some(vault));
        lock.lock();

        assert_eq!(lock.credential_refs(), vec![id]);
    }

    #[test]
    fn locking_without_a_vault_does_nothing() {
        let mut lock = SessionLock::new(None);

        lock.lock();
        lock.update(Message::Tick);

        assert!(!lock.vault_is_unlocked());
    }
}
