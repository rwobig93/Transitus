//! What the settings allow the port forwards of SSH sessions.

use transitus_core::settings::EffectiveSettings;
use transitus_ssh::forward::ForwardPolicy;

/// The forwarding policy SSH sessions connect under. The admin policy has no forwarding fields
/// yet, so forwarding is allowed; a bind beyond loopback still needs the forward's own opt-in,
/// which the engine checks for every forward.
pub fn forward_policy(_effective: &EffectiveSettings) -> ForwardPolicy {
    ForwardPolicy::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarding_is_on_and_beyond_loopback_only_with_the_forwards_own_opt_in() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (effective, _, _) =
            transitus_core::settings::load_effective(dir.path()).expect("default settings");

        let policy = forward_policy(&effective);

        assert!(policy.enabled);
        assert_eq!(policy, ForwardPolicy::default());
    }
}
