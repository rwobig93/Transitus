//! What the settings allow the port forwards of SSH sessions.

use transitus_core::settings::EffectiveSettings;
use transitus_ssh::forward::ForwardPolicy;

/// The forwarding policy SSH sessions connect under. Forwarding is allowed unless the admin
/// policy turns it off or forbids binds beyond loopback; a bind beyond loopback also needs the
/// forward's own opt-in, which the engine checks for every forward.
pub fn forward_policy(effective: &EffectiveSettings) -> ForwardPolicy {
    let gate = effective.ssh_forwarding_gate;
    ForwardPolicy {
        enabled: gate.port_forwarding,
        allow_non_loopback_bind: gate.non_loopback_binds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::model::SshForwardingGate;

    fn effective(gate: SshForwardingGate) -> EffectiveSettings {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut effective, _, _) =
            transitus_core::settings::load_effective(dir.path()).expect("default settings");
        effective.ssh_forwarding_gate = gate;
        effective
    }

    #[test]
    fn forwarding_is_on_and_beyond_loopback_only_with_the_forwards_own_opt_in() {
        let policy = forward_policy(&effective(SshForwardingGate::default()));

        assert!(policy.enabled);
        assert_eq!(policy, ForwardPolicy::default());
    }

    #[test]
    fn each_switch_of_the_gate_maps_to_its_own_part_of_the_policy() {
        let no_forwarding = SshForwardingGate {
            port_forwarding: false,
            ..SshForwardingGate::default()
        };
        assert!(!forward_policy(&effective(no_forwarding)).enabled);

        let loopback_only = SshForwardingGate {
            non_loopback_binds: false,
            ..SshForwardingGate::default()
        };
        assert_eq!(
            forward_policy(&effective(loopback_only)),
            ForwardPolicy::LOOPBACK_ONLY
        );

        let others_off = SshForwardingGate {
            agent: false,
            x11: false,
            ..SshForwardingGate::default()
        };
        assert_eq!(
            forward_policy(&effective(others_off)),
            ForwardPolicy::default(),
            "agent and X11 are not port forwarding"
        );
    }
}
