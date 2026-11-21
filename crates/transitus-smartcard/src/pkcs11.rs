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
use std::sync::{Arc, Mutex, PoisonError, Weak};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::RvError;
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;

use crate::pin::{PinOutcome, PinPrompt, PinRequest};

/// Common install locations probed by [`discover_module_path`] when no
/// override is configured: OpenSC's PKCS#11 module first (the common smart
/// card middleware per `docs/dev/design-notes.md`), then SoftHSM2's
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
    /// The module path is not absolute, so the OS loader would look the name up in its search
    /// order (the working folder, `PATH`), where a planted library could stand in.
    #[error("the PKCS#11 module path `{}` is not absolute", .0.display())]
    NotAbsolute(PathBuf),
}

/// A loaded and initialized PKCS#11 module.
pub struct Pkcs11Module {
    context: Pkcs11,
}

impl Pkcs11Module {
    /// Loads the module at `path`, which must be absolute, and calls `C_Initialize`.
    pub fn load(path: &Path) -> Result<Self, Pkcs11Error> {
        if !path.is_absolute() {
            return Err(Pkcs11Error::NotAbsolute(path.to_path_buf()));
        }
        let context = Pkcs11::new(path)?;
        context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        Ok(Self { context })
    }

    /// Loads the module at `path` once per process and hands out shared references to it.
    ///
    /// A PKCS#11 module can be `C_Initialize`d only once per process, so two consumers (for
    /// example two concurrent SSH connections) must not each call [`load`](Self::load) for the
    /// same library. The module is finalized when the last returned `Arc` (and every session
    /// opened from it) is dropped; a later call loads it afresh.
    pub fn load_shared(path: &Path) -> Result<Arc<Self>, Pkcs11Error> {
        static LOADED: Mutex<Vec<(PathBuf, Weak<Pkcs11Module>)>> = Mutex::new(Vec::new());
        let mut loaded = LOADED.lock().unwrap_or_else(PoisonError::into_inner);
        loaded.retain(|(_, module)| module.strong_count() > 0);
        if let Some(module) = loaded
            .iter()
            .find(|(loaded_path, _)| loaded_path == path)
            .and_then(|(_, module)| module.upgrade())
        {
            return Ok(module);
        }
        let module = Arc::new(Self::load(path)?);
        loaded.push((path.to_path_buf(), Arc::downgrade(&module)));
        Ok(module)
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
    /// crate's own consumers (RDP redirection) use - it exists so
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

    /// Opens a read-only session against `slot` without logging in: enough to enumerate the
    /// public objects (public keys, certificates) a token exposes before any PIN is asked
    /// for. Closes on drop like an authenticated [`Pkcs11Session`].
    pub fn open_public_session(&self, slot: Slot) -> Result<Pkcs11Session, Pkcs11Error> {
        let session = self.context.open_ro_session_no_drop(slot)?;
        Ok(Pkcs11Session::new(session))
    }

    /// Opens a read/write session against `slot` and logs the PKCS#11 user
    /// in, prompting for a PIN via `prompt`. On [`PinOutcome::Cancelled`]
    /// the half-open session is closed and [`Pkcs11Error::PinCancelled`] is
    /// returned rather than leaving an unauthenticated session behind.
    ///
    /// When the token reports a protected authentication path (a PIN pad on the reader), the
    /// PIN is entered on the reader: `prompt` is not called and no PIN reaches the host.
    /// `CKR_USER_ALREADY_LOGGED_IN` (another consumer in this process already authenticated
    /// the token) counts as success.
    pub async fn open_session(
        &self,
        slot: Slot,
        prompt: &impl PinPrompt,
        request: PinRequest,
    ) -> Result<Pkcs11Session, Pkcs11Error> {
        let session = self.context.open_rw_session_no_drop(slot)?;
        let pin = if self.token_info(slot)?.protected_authentication_path() {
            None
        } else {
            match prompt.prompt(&request).await {
                PinOutcome::Pin(pin) => Some(pin),
                PinOutcome::Cancelled => {
                    let _ = session.close();
                    return Err(Pkcs11Error::PinCancelled);
                }
            }
        };
        match session.login(UserType::User, pin.as_ref()) {
            Ok(()) => Ok(Pkcs11Session::new(session)),
            Err(err) if is_already_logged_in(&err) => Ok(Pkcs11Session::new(session)),
            Err(err) => {
                let _ = session.close();
                Err(err.into())
            }
        }
    }
}

fn is_already_logged_in(err: &cryptoki::error::Error) -> bool {
    matches!(
        err,
        cryptoki::error::Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)
    )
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

    /// The underlying `cryptoki` session, for callers (the signer) that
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

    #[test]
    fn only_an_absolute_module_path_is_loaded() {
        for relative in ["opensc-pkcs11.dll", "lib/x.so", r".\x.dll"] {
            let refused = Pkcs11Module::load(Path::new(relative)).err();
            assert!(
                matches!(refused, Some(Pkcs11Error::NotAbsolute(_))),
                "{relative}: {refused:?}"
            );
            let refused = Pkcs11Module::load_shared(Path::new(relative)).err();
            assert!(
                matches!(refused, Some(Pkcs11Error::NotAbsolute(_))),
                "{relative}: {refused:?}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("module.so");
        let error = Pkcs11Module::load(&missing).err();
        assert!(
            matches!(error, Some(Pkcs11Error::Cryptoki(_))),
            "an absolute path reaches the loader: {error:?}"
        );
    }
}
