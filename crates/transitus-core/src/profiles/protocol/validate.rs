//! The check made before a protocol profile is saved: every unit the profile sets must hold
//! something its protocol can use. The rules live with the overlay groups
//! (`model::protocol_profile::OverlayCheck`), which reuse the validators the session editors use.

use crate::model::ProtocolProfile;
use crate::profiles::store::ProfileValidator;

/// [`ProfileValidator`] for every protocol profile kind.
pub struct ProtocolProfileValidator;

impl<P: ProtocolProfile> ProfileValidator<P> for ProtocolProfileValidator {
    fn validate(&self, profile: &P) -> Result<(), Vec<String>> {
        let problems = profile.problems();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }
}
