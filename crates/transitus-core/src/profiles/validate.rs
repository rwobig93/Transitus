//! The checks of what a profile holds that need nothing but the core model: the keepalive limits
//! the keepalive editor shows as the user types and the automation API applies to a whole
//! profile ([`KeepaliveValidator`]), and the key mapping limits ([`KeyMappingValidator`]).

use std::collections::HashSet;
use std::time::Duration;

use super::store::ProfileValidator;
use crate::model::{KeepaliveProfile, KeepaliveSequence, KeyAction, KeyMappingProfile};

/// The shortest interval a probe may have.
pub const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// The longest interval or idle time (a day).
pub const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// The most missed probes that may be tolerated.
pub const MAX_PROBES: u32 = 100;
/// The longest literal payload.
pub const MAX_PAYLOAD_BYTES: usize = 256;
/// The most keys in a key sequence.
pub const MAX_KEYS: usize = 16;
/// The longest key name.
pub const MAX_KEY_CHARS: usize = 32;

/// Whether `key` is a key name a keepalive may carry: letters, digits and `+ - _` only, so a
/// profile cannot hold something the terminal side would have to interpret.
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.chars().count() <= MAX_KEY_CHARS
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_'))
}

/// The limits of the keepalive editor, applied to a finished [`KeepaliveProfile`].
pub struct KeepaliveValidator;

impl KeepaliveValidator {
    fn interval(problems: &mut Vec<String>, what: &str, value: Duration) {
        if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&value) {
            problems.push(format!(
                "{what} must be between {} second and {} seconds",
                MIN_INTERVAL.as_secs(),
                MAX_INTERVAL.as_secs()
            ));
        }
    }

    fn payload(problems: &mut Vec<String>, payload: &KeepaliveSequence) {
        match payload {
            KeepaliveSequence::Text(text) if text.is_empty() => {
                problems.push("the custom keepalive text is empty".to_owned());
            }
            KeepaliveSequence::Text(text) if text.len() > MAX_PAYLOAD_BYTES => {
                problems.push(format!(
                    "the custom keepalive text is longer than {MAX_PAYLOAD_BYTES} bytes"
                ));
            }
            KeepaliveSequence::Text(_) => {}
            KeepaliveSequence::Keys(keys) if keys.is_empty() => {
                problems.push("the custom keepalive has no keys".to_owned());
            }
            KeepaliveSequence::Keys(keys) if keys.len() > MAX_KEYS => {
                problems.push(format!(
                    "the custom keepalive has more than {MAX_KEYS} keys"
                ));
            }
            KeepaliveSequence::Keys(keys) if !keys.iter().all(|key| valid_key(key)) => {
                problems.push(format!(
                    "custom keepalive key names are 1 to {MAX_KEY_CHARS} letters, digits, `+`, `-` or `_`"
                ));
            }
            KeepaliveSequence::Keys(_) => {
                if let Err(err) = payload.to_bytes() {
                    problems.push(err.to_string());
                }
            }
        }
    }
}

impl ProfileValidator<KeepaliveProfile> for KeepaliveValidator {
    fn validate(&self, profile: &KeepaliveProfile) -> Result<(), Vec<String>> {
        let mut problems = Vec::new();
        if let Some(interval) = profile.protocol_keepalive {
            Self::interval(&mut problems, "the protocol keepalive interval", interval);
        }
        if let Some(count) = profile.protocol_keepalive_count_max {
            if profile.protocol_keepalive.is_none() {
                problems.push("the probe count needs a protocol keepalive interval".to_owned());
            }
            if count > MAX_PROBES {
                problems.push(format!(
                    "the probe count must be between 0 and {MAX_PROBES}"
                ));
            }
        }
        if let Some(interval) = profile.tcp_keepalive {
            Self::interval(&mut problems, "the TCP keepalive interval", interval);
        }
        if let Some(custom) = &profile.custom {
            Self::payload(&mut problems, &custom.payload);
            Self::interval(
                &mut problems,
                "the custom keepalive interval",
                custom.interval,
            );
            if custom.idle_threshold > MAX_INTERVAL {
                problems.push(format!(
                    "the custom keepalive idle time must be at most {} seconds",
                    MAX_INTERVAL.as_secs()
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }
}

/// The most bindings a key mapping profile may hold.
pub const MAX_BINDINGS: usize = 128;
/// The most bytes one binding may send.
pub const MAX_SEND_BYTES: usize = 64;

/// The limits of a [`KeyMappingProfile`]: bounded size, no chord bound twice and every send
/// spec readable, non-empty and short.
pub struct KeyMappingValidator;

impl ProfileValidator<KeyMappingProfile> for KeyMappingValidator {
    fn validate(&self, profile: &KeyMappingProfile) -> Result<(), Vec<String>> {
        let mut problems = Vec::new();
        if profile.bindings.len() > MAX_BINDINGS {
            problems.push(format!("a key mapping has at most {MAX_BINDINGS} bindings"));
        }
        let mut seen = HashSet::new();
        for binding in &profile.bindings {
            let chord = binding.chord;
            if !seen.insert(chord) {
                problems.push(format!("{chord} is bound more than once"));
            }
            if let KeyAction::Send(_) = &binding.action {
                match binding.action.bytes() {
                    Err(err) => problems.push(format!("{chord}: {err}")),
                    Ok(Some(bytes)) if bytes.is_empty() => {
                        problems.push(format!("{chord} sends nothing (use Ignore instead)"));
                    }
                    Ok(Some(bytes)) if bytes.len() > MAX_SEND_BYTES => {
                        problems.push(format!("{chord} sends more than {MAX_SEND_BYTES} bytes"))
                    }
                    Ok(_) => {}
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }
}

#[cfg(test)]
mod key_mapping_tests {
    use super::*;
    use crate::model::{ChordKey, KeyBinding, KeyChord};
    use crate::profiles::ProfileKind;

    fn with(bindings: Vec<KeyBinding>) -> KeyMappingProfile {
        KeyMappingProfile {
            bindings,
            ..KeyMappingProfile::blank("k".to_owned())
        }
    }

    fn send(spec: &str) -> KeyBinding {
        KeyBinding::send(KeyChord::plain(ChordKey::Home), spec)
    }

    #[test]
    fn a_profile_within_the_limits_is_accepted() {
        assert_eq!(KeyMappingValidator.validate(&with(vec![])), Ok(()));
        assert_eq!(
            KeyMappingValidator.validate(&with(vec![send("{key:ctrl-a}")])),
            Ok(())
        );
        let ignore = KeyBinding {
            action: KeyAction::Ignore,
            ..send("")
        };
        assert_eq!(KeyMappingValidator.validate(&with(vec![ignore])), Ok(()));
    }

    #[test]
    fn unreadable_empty_and_long_sends_are_refused() {
        for spec in ["{key:nope}", "{", "", &"x".repeat(MAX_SEND_BYTES + 1)] {
            let problems = KeyMappingValidator
                .validate(&with(vec![send(spec)]))
                .expect_err(spec);
            assert_eq!(problems.len(), 1, "{spec:?}");
        }
        let longest = "x".repeat(MAX_SEND_BYTES);
        assert_eq!(
            KeyMappingValidator.validate(&with(vec![send(&longest)])),
            Ok(())
        );
    }

    #[test]
    fn a_chord_bound_twice_and_too_many_bindings_are_refused() {
        let twice = with(vec![send("a"), send("b")]);
        assert_eq!(KeyMappingValidator.validate(&twice).unwrap_err().len(), 1);

        let over = vec![send("a"); MAX_BINDINGS + 1];
        let problems = KeyMappingValidator.validate(&with(over)).unwrap_err();
        assert!(
            problems.iter().any(|p| p.contains("at most")),
            "{problems:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CustomKeepalive;
    use crate::profiles::ProfileKind;

    fn blank() -> KeepaliveProfile {
        KeepaliveProfile::blank("keepalive".to_owned())
    }

    fn custom(payload: KeepaliveSequence) -> KeepaliveProfile {
        KeepaliveProfile {
            custom: Some(CustomKeepalive {
                payload,
                interval: Duration::from_secs(300),
                idle_threshold: Duration::from_secs(120),
            }),
            ..blank()
        }
    }

    fn problems(profile: &KeepaliveProfile) -> Vec<String> {
        KeepaliveValidator.validate(profile).expect_err("invalid")
    }

    #[test]
    fn a_profile_within_the_limits_is_accepted() {
        let profile = KeepaliveProfile {
            protocol_keepalive: Some(Duration::from_secs(30)),
            protocol_keepalive_count_max: Some(3),
            tcp_keepalive: Some(MAX_INTERVAL),
            ..custom(KeepaliveSequence::Keys(vec!["ctrl-c".into(), "x".into()]))
        };

        assert_eq!(KeepaliveValidator.validate(&profile), Ok(()));
        assert_eq!(KeepaliveValidator.validate(&blank()), Ok(()));
    }

    #[test]
    fn intervals_outside_one_second_to_a_day_are_refused() {
        for interval in [Duration::ZERO, MAX_INTERVAL + Duration::from_secs(1)] {
            let profile = KeepaliveProfile {
                protocol_keepalive: Some(interval),
                tcp_keepalive: Some(interval),
                ..blank()
            };

            assert_eq!(problems(&profile).len(), 2, "{interval:?}");
        }
    }

    #[test]
    fn the_probe_count_needs_an_interval_and_a_value_in_range() {
        let counted = |interval, count| KeepaliveProfile {
            protocol_keepalive: interval,
            protocol_keepalive_count_max: Some(count),
            ..blank()
        };

        assert_eq!(problems(&counted(None, 3)).len(), 1);
        assert!(
            KeepaliveValidator
                .validate(&counted(Some(MIN_INTERVAL), 0))
                .is_ok(),
            "0 never ends the session"
        );
        assert_eq!(
            problems(&counted(Some(MIN_INTERVAL), MAX_PROBES + 1)).len(),
            1
        );
        assert!(
            KeepaliveValidator
                .validate(&counted(Some(MIN_INTERVAL), MAX_PROBES))
                .is_ok()
        );
    }

    #[test]
    fn a_custom_payload_must_be_non_empty_bounded_and_made_of_known_keys() {
        let text = |text: &str| custom(KeepaliveSequence::Text(text.to_owned()));
        let keys = |names: &[&str]| {
            custom(KeepaliveSequence::Keys(
                names.iter().map(|name| (*name).to_owned()).collect(),
            ))
        };

        assert_eq!(problems(&text("")).len(), 1);
        assert_eq!(problems(&text(&"x".repeat(MAX_PAYLOAD_BYTES + 1))).len(), 1);
        assert!(
            KeepaliveValidator
                .validate(&text(&"x".repeat(MAX_PAYLOAD_BYTES)))
                .is_ok()
        );
        assert_eq!(problems(&keys(&[])).len(), 1);
        assert_eq!(problems(&keys(&["a"; MAX_KEYS + 1])).len(), 1);
        assert_eq!(
            problems(&keys(&["a b"])).len(),
            1,
            "a space is not a key name"
        );
        assert_eq!(problems(&keys(&["nosuchkey"])).len(), 1, "unknown key");
    }

    #[test]
    fn the_custom_interval_and_idle_time_are_bounded() {
        let mut profile = custom(KeepaliveSequence::Text("x".into()));
        let custom = profile.custom.as_mut().expect("custom");
        custom.interval = Duration::ZERO;
        custom.idle_threshold = MAX_INTERVAL + Duration::from_secs(1);

        assert_eq!(problems(&profile).len(), 2);
    }
}
