//! PKCS#11 module loading, auto-discovery, slot/token/object enumeration and
//! session lifecycle, built on the `cryptoki` crate.
//!
//! Module path resolution is a pure function of an already-resolved
//! override, not something this crate reads from settings itself: the
//! caller passes `transitus_core::settings::load_effective(data_root)?.0.
//! pkcs11_module_path` (`None` for auto-discovery, `Some(path)` for a
//! user/policy override) into [`discover_module_path`]. Keeping this crate
//! decoupled from `transitus-core` settings means it stays usable without
//! pulling in the whole settings/policy stack.

use std::path::{Path, PathBuf};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;

use crate::pin::{PinOutcome, PinPrompt, PinRequest};

/// Common install locations probed by [`discover_module_path`] when no
/// override is configured: OpenSC's PKCS#11 module first (the common smart
/// card middleware per `temp/research/own-ssh-auth.md`), then SoftHSM2's
/// (used by this crate's own CI tests and by anyone testing without
/// hardware).
#[cfg(target_os = "linux")]
const CANDIDATE_MODULE_PATHS: &[&str] = &[
    "/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so",
    "/usr/lib/aarch64-linux-gnu/pkcs11/opensc-pkcs11.so",
    "/usr/lib/pkcs11/opensc-pkcs11.so",
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/local/lib/softhsm/libsofthsm2.so",
];

#[cfg(target_os = "windows")]
const CANDIDATE_MODULE_PATHS: &[&str] = &[
    r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
    r"C:\Program Files (x86)\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
];

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
const CANDIDATE_MODULE_PATHS: &[&str] = &[];

/// Resolves the PKCS#11 module to load. `override_path` is the caller's
/// already-resolved effective setting (see the module docs above) - `Some`
/// always wins outright, even if the path does not exist, since loading it
/// (and reporting a clear load error) is [`Pkcs11Module::load`]'s job, not
/// discovery's. `None` falls back to the first existing path in
/// [`CANDIDATE_MODULE_PATHS`] for the current OS.
pub fn discover_module_path(override_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = override_path {
        return Some(path.to_path_buf());
    }
    CANDIDATE_MODULE_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

#[derive(Debug, thiserror::Error)]
pub enum Pkcs11Error {
    #[error(transparent)]
    Cryptoki(#[from] cryptoki::error::Error),
    #[error("PIN entry was cancelled")]
    PinCancelled,
}

/// A loaded and initialized PKCS#11 module.
pub struct Pkcs11Module {
    context: Pkcs11,
}

impl Pkcs11Module {
    /// Loads the module at `path` and calls `C_Initialize`.
    pub fn load(path: &Path) -> Result<Self, Pkcs11Error> {
        let context = Pkcs11::new(path)?;
        context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        Ok(Self { context })
    }

    /// Slots that currently have a token present (initialized or not).
    pub fn slots_with_token(&self) -> Result<Vec<Slot>, Pkcs11Error> {
        Ok(self.context.get_slots_with_token()?)
    }

    /// Slots with an initialized token, ready to log into.
    pub fn slots_with_initialized_token(&self) -> Result<Vec<Slot>, Pkcs11Error> {
        Ok(self.context.get_slots_with_initialized_token()?)
    }

    /// Info about the token in `slot` (label, serial, whether it is
    /// initialized, PIN retry state, ...).
    pub fn token_info(&self, slot: Slot) -> Result<TokenInfo, Pkcs11Error> {
        Ok(self.context.get_token_info(slot)?)
    }

    /// Initializes a blank token in `slot` with the given security-officer
    /// PIN and label. Administrative setup, not part of the auth flow this
    /// crate's own consumers (5-14, RDP redirection) use - it exists so
    /// this crate's SoftHSM2 test harness can provision a throwaway token
    /// without shelling out to `softhsm2-util`.
    pub fn init_token(&self, slot: Slot, so_pin: &AuthPin, label: &str) -> Result<(), Pkcs11Error> {
        Ok(self.context.init_token(slot, so_pin, label)?)
    }

    /// Logs into `slot` as the security officer and sets the token's user
    /// PIN. See [`init_token`](Self::init_token)'s docs - same rationale.
    pub fn init_user_pin(
        &self,
        slot: Slot,
        so_pin: &AuthPin,
        user_pin: &AuthPin,
    ) -> Result<(), Pkcs11Error> {
        let session = self.context.open_rw_session_no_drop(slot)?;
        session.login(UserType::So, Some(so_pin))?;
        let result = session.init_pin(user_pin);
        let _ = session.logout();
        let _ = session.close();
        result?;
        Ok(())
    }

    /// Opens a read/write session against `slot` and logs the PKCS#11 user
    /// in, prompting for a PIN via `prompt`. On [`PinOutcome::Cancelled`]
    /// the half-open session is closed and [`Pkcs11Error::PinCancelled`] is
    /// returned rather than leaving an unauthenticated session behind.
    pub async fn open_session(
        &self,
        slot: Slot,
        prompt: &impl PinPrompt,
        request: PinRequest,
    ) -> Result<Pkcs11Session, Pkcs11Error> {
        let session = self.context.open_rw_session_no_drop(slot)?;
        match prompt.prompt(&request).await {
            PinOutcome::Pin(pin) => match session.login(UserType::User, Some(&pin)) {
                Ok(()) => Ok(Pkcs11Session::new(session)),
                Err(err) => {
                    let _ = session.close();
                    Err(err.into())
                }
            },
            PinOutcome::Cancelled => {
                let _ = session.close();
                Err(Pkcs11Error::PinCancelled)
            }
        }
    }
}

/// An authenticated PKCS#11 session. Logs out and closes on drop, so an
/// authenticated session can never outlive its owner (dropping a
/// half-authenticated connection between reconnects would otherwise leak an
/// authenticated session on the token).
pub struct Pkcs11Session {
    session: Option<Session>,
}

impl Pkcs11Session {
    fn new(session: Session) -> Self {
        Self {
            session: Some(session),
        }
    }

    /// The underlying `cryptoki` session, for callers (5-14's signer) that
    /// need to issue `C_Sign`/object-lookup calls this crate does not
    /// itself wrap.
    pub fn inner(&self) -> &Session {
        self.session.as_ref().expect("session dropped")
    }

    /// Logs out and closes the session explicitly. Idempotent: calling this
    /// and then letting the value drop is safe, `Drop` becomes a no-op.
    pub fn close(mut self) {
        self.close_inner();
    }

    fn close_inner(&mut self) {
        if let Some(session) = self.session.take() {
            let _ = session.logout();
            let _ = session.close();
        }
    }
}

impl Drop for Pkcs11Session {
    fn drop(&mut self) {
        self.close_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_path_wins_even_when_the_file_does_not_exist() {
        let fake = Path::new("/definitely/not/a/real/pkcs11/module.so");
        assert_eq!(discover_module_path(Some(fake)), Some(fake.to_path_buf()));
    }

    #[test]
    fn no_override_falls_back_to_auto_discovery() {
        // Without hardware or an installed OpenSC/SoftHSM2 module, this
        // environment's candidate paths do not exist - auto-discovery
        // correctly reports "nothing found" rather than panicking or
        // inventing a path.
        if CANDIDATE_MODULE_PATHS
            .iter()
            .any(|candidate| Path::new(candidate).is_file())
        {
            eprintln!("a real PKCS#11 module is installed; skipping the negative-path assertion");
            return;
        }
        assert_eq!(discover_module_path(None), None);
    }
}
