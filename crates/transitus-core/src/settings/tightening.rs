//! What a policy reload made stricter: the gates that went from allowed to forbidden between
//! two [`EffectiveSettings`]. Sessions already open keep what they connected with, so this tells
//! the app which of them hold something the policy now forbids.

use super::{EffectiveSettings, SiteAllowlist};

/// One gate that became stricter. The declaration order is the order [`PolicyTightening`]
/// reports them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tightened {
    RdpClipboard,
    RdpDrive,
    RdpSmartCard,
    RdpSmartCardSignIn,
    RdpWebAuthn,
    RdpWebAuthnPrompt,
    RdpAudioOutput,
    RdpH264,
    RdpGatewayRequired,
    RdpTlsOnly,
    SshPortForwarding,
    SshNonLoopbackBinds,
    SshAgentForwarding,
    SshX11Forwarding,
    SshLegacyAlgorithms,
    /// The allowed profile list now excludes a profile the old list allowed.
    SshProfileNotAllowed,
    /// The WebAuthn site list is new or no longer covers a site the old one allowed.
    RdpWebAuthnSites,
    /// Scripts may no longer run on their own in the app.
    ScriptTriggers,
}

impl Tightened {
    /// A stable name for tests and logs.
    pub fn key(self) -> &'static str {
        match self {
            Self::RdpClipboard => "rdp-clipboard",
            Self::RdpDrive => "rdp-drive",
            Self::RdpSmartCard => "rdp-smart-card",
            Self::RdpSmartCardSignIn => "rdp-smart-card-sign-in",
            Self::RdpWebAuthn => "rdp-webauthn",
            Self::RdpWebAuthnPrompt => "rdp-webauthn-prompt",
            Self::RdpAudioOutput => "rdp-audio-output",
            Self::RdpH264 => "rdp-h264",
            Self::RdpGatewayRequired => "rdp-gateway-required",
            Self::RdpTlsOnly => "rdp-tls-only",
            Self::SshPortForwarding => "ssh-port-forwarding",
            Self::SshNonLoopbackBinds => "ssh-non-loopback-binds",
            Self::SshAgentForwarding => "ssh-agent-forwarding",
            Self::SshX11Forwarding => "ssh-x11-forwarding",
            Self::SshLegacyAlgorithms => "ssh-legacy-algorithms",
            Self::SshProfileNotAllowed => "ssh-profile-not-allowed",
            Self::RdpWebAuthnSites => "rdp-webauthn-sites",
            Self::ScriptTriggers => "script-triggers",
        }
    }
}

/// The comparison of two effective settings.
pub struct PolicyTightening;

impl PolicyTightening {
    /// Every gate that is stricter in `new` than in `old`, in a fixed order; a gate that stayed
    /// or got looser yields nothing.
    pub fn between(old: &EffectiveSettings, new: &EffectiveSettings) -> Vec<Tightened> {
        let (old_rdp, new_rdp) = (&old.rdp_channels, &new.rdp_channels);
        let (old_ssh, new_ssh) = (&old.ssh_forwarding_gate, &new.ssh_forwarding_gate);
        let (old_alg, new_alg) = (&old.ssh_algorithm_policy, &new.ssh_algorithm_policy);
        [
            (
                Tightened::RdpClipboard,
                old_rdp.clipboard,
                new_rdp.clipboard,
            ),
            (
                Tightened::RdpDrive,
                old_rdp.drive_redirection,
                new_rdp.drive_redirection,
            ),
            (
                Tightened::RdpSmartCard,
                old_rdp.smartcard_redirection,
                new_rdp.smartcard_redirection,
            ),
            (
                Tightened::RdpSmartCardSignIn,
                old_rdp.smartcard_nla_fallback,
                new_rdp.smartcard_nla_fallback,
            ),
            (
                Tightened::RdpWebAuthn,
                old_rdp.webauthn_redirection,
                new_rdp.webauthn_redirection,
            ),
            (
                Tightened::RdpWebAuthnPrompt,
                !old_rdp.webauthn_prompt_forced,
                !new_rdp.webauthn_prompt_forced,
            ),
            (
                Tightened::RdpAudioOutput,
                old_rdp.audio_output,
                new_rdp.audio_output,
            ),
            (Tightened::RdpH264, old_rdp.h264, new_rdp.h264),
            (
                Tightened::RdpGatewayRequired,
                !old_rdp.gateway_required,
                !new_rdp.gateway_required,
            ),
            (Tightened::RdpTlsOnly, old_rdp.tls_only, new_rdp.tls_only),
            (
                Tightened::SshPortForwarding,
                old_ssh.port_forwarding,
                new_ssh.port_forwarding,
            ),
            (
                Tightened::SshNonLoopbackBinds,
                old_ssh.non_loopback_binds,
                new_ssh.non_loopback_binds,
            ),
            (Tightened::SshAgentForwarding, old_ssh.agent, new_ssh.agent),
            (Tightened::SshX11Forwarding, old_ssh.x11, new_ssh.x11),
            (
                Tightened::SshLegacyAlgorithms,
                !old_alg.forbid_legacy,
                !new_alg.forbid_legacy,
            ),
        ]
        .into_iter()
        .filter(|&(_, was_allowed, is_allowed)| was_allowed && !is_allowed)
        .map(|(tightened, _, _)| tightened)
        .chain(
            Self::drops_a_profile(&old_alg.allowed_profiles, &new_alg.allowed_profiles)
                .then_some(Tightened::SshProfileNotAllowed),
        )
        .chain(
            Self::drops_a_site(&old.rdp_webauthn_sites, &new.rdp_webauthn_sites)
                .then_some(Tightened::RdpWebAuthnSites),
        )
        .chain(
            (!old.forbid_script_triggers && new.forbid_script_triggers)
                .then_some(Tightened::ScriptTriggers),
        )
        .collect()
    }

    /// Whether the new site list allows less than the old one (`None` allows all).
    fn drops_a_site(old: &Option<SiteAllowlist>, new: &Option<SiteAllowlist>) -> bool {
        match (old, new) {
            (None, Some(_)) => true,
            (Some(old), Some(new)) => !new.covers(old),
            (_, None) => false,
        }
    }

    /// Whether the new allowed list excludes a profile the old one allowed (`None` allows all).
    fn drops_a_profile<T: PartialEq>(old: &Option<Vec<T>>, new: &Option<Vec<T>>) -> bool {
        match (old, new) {
            (None, Some(_)) => true,
            (Some(old), Some(new)) => old.iter().any(|id| !new.contains(id)),
            (_, None) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SshConfigProfileId;
    use crate::settings::{AdminPolicy, UserSettings, resolve_settings};

    type Forbid = fn(&mut EffectiveSettings);

    fn open() -> EffectiveSettings {
        resolve_settings(&AdminPolicy::default(), None, &UserSettings::default()).0
    }

    fn keys(old: &EffectiveSettings, new: &EffectiveSettings) -> Vec<&'static str> {
        PolicyTightening::between(old, new)
            .into_iter()
            .map(Tightened::key)
            .collect()
    }

    /// Each gate with the way to forbid it on a settings value.
    fn forbidders() -> Vec<(Tightened, Forbid)> {
        vec![
            (Tightened::RdpClipboard, |s| {
                s.rdp_channels.clipboard = false
            }),
            (Tightened::RdpDrive, |s| {
                s.rdp_channels.drive_redirection = false;
            }),
            (Tightened::RdpSmartCard, |s| {
                s.rdp_channels.smartcard_redirection = false;
            }),
            (Tightened::RdpSmartCardSignIn, |s| {
                s.rdp_channels.smartcard_nla_fallback = false;
            }),
            (Tightened::RdpWebAuthn, |s| {
                s.rdp_channels.webauthn_redirection = false;
            }),
            (Tightened::RdpWebAuthnPrompt, |s| {
                s.rdp_channels.webauthn_prompt_forced = true;
            }),
            (Tightened::RdpAudioOutput, |s| {
                s.rdp_channels.audio_output = false;
            }),
            (Tightened::RdpH264, |s| s.rdp_channels.h264 = false),
            (Tightened::RdpGatewayRequired, |s| {
                s.rdp_channels.gateway_required = true;
            }),
            (Tightened::RdpTlsOnly, |s| s.rdp_channels.tls_only = false),
            (Tightened::SshPortForwarding, |s| {
                s.ssh_forwarding_gate.port_forwarding = false;
            }),
            (Tightened::SshNonLoopbackBinds, |s| {
                s.ssh_forwarding_gate.non_loopback_binds = false;
            }),
            (Tightened::SshAgentForwarding, |s| {
                s.ssh_forwarding_gate.agent = false;
            }),
            (Tightened::SshX11Forwarding, |s| {
                s.ssh_forwarding_gate.x11 = false;
            }),
            (Tightened::SshLegacyAlgorithms, |s| {
                s.ssh_algorithm_policy.forbid_legacy = true;
            }),
            (Tightened::ScriptTriggers, |s| {
                s.forbid_script_triggers = true
            }),
        ]
    }

    #[test]
    fn each_gate_flipping_to_forbidden_gives_exactly_its_variant_and_back_gives_none() {
        for (expected, forbid) in forbidders() {
            let mut stricter = open();
            forbid(&mut stricter);

            assert_eq!(
                PolicyTightening::between(&open(), &stricter),
                [expected],
                "{expected:?}"
            );
            assert!(
                PolicyTightening::between(&stricter, &open()).is_empty(),
                "{expected:?} loosened"
            );
        }
    }

    #[test]
    fn no_change_gives_none_even_when_everything_is_forbidden() {
        let mut locked = open();
        for (_, forbid) in forbidders() {
            forbid(&mut locked);
        }

        assert!(PolicyTightening::between(&open(), &open()).is_empty());
        assert!(PolicyTightening::between(&locked, &locked).is_empty());
    }

    #[test]
    fn several_at_once_keep_the_fixed_order() {
        let mut stricter = open();
        for (_, forbid) in forbidders().into_iter().rev() {
            forbid(&mut stricter);
        }
        stricter.ssh_algorithm_policy.allowed_profiles = Some(Vec::new());
        stricter.rdp_webauthn_sites = Some(SiteAllowlist::default());

        assert_eq!(
            keys(&open(), &stricter),
            [
                "rdp-clipboard",
                "rdp-drive",
                "rdp-smart-card",
                "rdp-smart-card-sign-in",
                "rdp-webauthn",
                "rdp-webauthn-prompt",
                "rdp-audio-output",
                "rdp-h264",
                "rdp-gateway-required",
                "rdp-tls-only",
                "ssh-port-forwarding",
                "ssh-non-loopback-binds",
                "ssh-agent-forwarding",
                "ssh-x11-forwarding",
                "ssh-legacy-algorithms",
                "ssh-profile-not-allowed",
                "rdp-webauthn-sites",
                "script-triggers",
            ]
        );
    }

    fn allowing(list: Option<Vec<SshConfigProfileId>>) -> EffectiveSettings {
        let mut settings = open();
        settings.ssh_algorithm_policy.allowed_profiles = list;
        settings
    }

    #[test]
    fn allowed_profiles_tighten_when_a_profile_is_dropped_and_not_otherwise() {
        let (a, b) = (SshConfigProfileId::random(), SshConfigProfileId::random());
        let tightened = vec![Tightened::SshProfileNotAllowed];

        assert_eq!(
            PolicyTightening::between(&allowing(None), &allowing(Some(vec![a]))),
            tightened,
            "none to a list"
        );
        assert_eq!(
            PolicyTightening::between(&allowing(Some(vec![a, b])), &allowing(Some(vec![a]))),
            tightened,
            "removing an id"
        );
        assert_eq!(
            PolicyTightening::between(&allowing(Some(vec![a])), &allowing(Some(vec![b]))),
            tightened,
            "replacing an id"
        );
        assert!(
            PolicyTightening::between(&allowing(Some(vec![a])), &allowing(Some(vec![a, b])))
                .is_empty(),
            "adding an id loosens"
        );
        assert!(
            PolicyTightening::between(&allowing(Some(vec![a, b])), &allowing(Some(vec![b, a])))
                .is_empty(),
            "the same list in another order"
        );
        assert!(
            PolicyTightening::between(&allowing(Some(vec![a])), &allowing(None)).is_empty(),
            "a list to none loosens"
        );
    }

    fn sites(entries: Option<&[&str]>) -> EffectiveSettings {
        let mut settings = open();
        settings.rdp_webauthn_sites = entries.map(|entries| {
            let owned: Vec<String> = entries.iter().map(|entry| (*entry).to_owned()).collect();
            SiteAllowlist::parse(&owned).0
        });
        settings
    }

    #[test]
    fn the_webauthn_site_list_tightens_when_it_appears_or_stops_covering_an_old_rule() {
        let tightened = vec![Tightened::RdpWebAuthnSites];
        let between = |old: Option<&[&str]>, new: Option<&[&str]>| {
            PolicyTightening::between(&sites(old), &sites(new))
        };

        assert_eq!(between(None, Some(&["a.example.com"])), tightened);
        assert_eq!(between(Some(&["a.example.com"]), Some(&[])), tightened);
        assert_eq!(
            between(
                Some(&["a.example.com", "b.example.com"]),
                Some(&["a.example.com"])
            ),
            tightened
        );
        assert_eq!(
            between(Some(&["*.example.com"]), Some(&["a.example.com"])),
            tightened
        );
        assert_eq!(
            between(Some(&["*.a.example.com"]), Some(&["*.b.example.com"])),
            tightened
        );
        assert!(between(Some(&["a.example.com"]), Some(&["*.example.com"])).is_empty());
        assert!(between(Some(&["*.a.example.com"]), Some(&["*.example.com"])).is_empty());
        assert!(
            between(
                Some(&["a.example.com"]),
                Some(&["b.example.com", "a.example.com"])
            )
            .is_empty()
        );
        assert!(between(Some(&["a.example.com"]), None).is_empty());
        assert!(between(None, None).is_empty());
    }
}
