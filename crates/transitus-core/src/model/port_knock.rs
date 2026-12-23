//! The port knock sequence an SSH, SFTP or SCP connection sends before it dials the server.
//!
//! The sequence is one inheritable unit: absent inherits, an empty sequence is "explicitly no
//! knock" and a list replaces the inherited one entirely. The ports are plain stored values; the
//! `Debug` output of every type here hides them so they never reach a log.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Most steps one sequence may hold.
pub const MAX_KNOCK_STEPS: usize = 16;
/// Longest pause after one step, in milliseconds.
pub const MAX_KNOCK_DELAY_MS: u32 = 10_000;
/// Longest sum of the pauses of one sequence, in milliseconds.
pub const MAX_KNOCK_TOTAL_DELAY_MS: u32 = 60_000;
/// How long a TCP knock waits for the refusal or timeout before it moves on.
pub const KNOCK_TCP_WAIT: Duration = Duration::from_millis(250);

/// How one knock reaches the server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum KnockProtocol {
    /// A connection attempt, abandoned after [`KNOCK_TCP_WAIT`].
    #[default]
    Tcp,
    /// One empty datagram.
    Udp,
}

/// One knock: a port, how to reach it and the pause before the next step.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct KnockStep {
    pub port: u16,
    #[serde(default)]
    pub protocol: KnockProtocol,
    /// The pause after this step, in milliseconds.
    #[serde(default)]
    pub delay_ms: u32,
}

impl fmt::Debug for KnockStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KnockStep(..)")
    }
}

/// Why a [`KnockSequence`] is refused. Names the step and the limit, never a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KnockError {
    #[error("a knock sequence has at most {max} steps")]
    TooManySteps { max: usize },
    #[error("knock step {step}: the port must be between 1 and 65535")]
    ZeroPort { step: usize },
    #[error("knock step {step}: the delay must be at most {max} ms")]
    StepDelay { step: usize, max: u32 },
    #[error("the knock delays must add up to at most {max} ms")]
    TotalDelay { max: u32 },
}

/// The ordered knocks of one connection; empty sends none.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct KnockSequence(pub Vec<KnockStep>);

impl fmt::Debug for KnockSequence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KnockSequence({} steps)", self.0.len())
    }
}

impl KnockSequence {
    pub fn steps(&self) -> &[KnockStep] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks the step count, the ports and the delays. An empty sequence is valid.
    pub fn validate(&self) -> Result<(), KnockError> {
        if self.0.len() > MAX_KNOCK_STEPS {
            return Err(KnockError::TooManySteps {
                max: MAX_KNOCK_STEPS,
            });
        }
        let mut total = 0u64;
        for (index, step) in self.0.iter().enumerate() {
            let number = index + 1;
            if step.port == 0 {
                return Err(KnockError::ZeroPort { step: number });
            }
            if step.delay_ms > MAX_KNOCK_DELAY_MS {
                return Err(KnockError::StepDelay {
                    step: number,
                    max: MAX_KNOCK_DELAY_MS,
                });
            }
            total += u64::from(step.delay_ms);
        }
        if total > u64::from(MAX_KNOCK_TOTAL_DELAY_MS) {
            return Err(KnockError::TotalDelay {
                max: MAX_KNOCK_TOTAL_DELAY_MS,
            });
        }
        Ok(())
    }

    /// The longest the sequence can take: every pause plus one TCP wait per step.
    pub fn budget(&self) -> Duration {
        let delays: u64 = self.0.iter().map(|step| u64::from(step.delay_ms)).sum();
        let waits = KNOCK_TCP_WAIT.saturating_mul(u32::try_from(self.0.len()).unwrap_or(u32::MAX));
        Duration::from_millis(delays).saturating_add(waits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(port: u16, delay_ms: u32) -> KnockStep {
        KnockStep {
            port,
            protocol: KnockProtocol::Tcp,
            delay_ms,
        }
    }

    fn sequence(steps: Vec<KnockStep>) -> KnockSequence {
        KnockSequence(steps)
    }

    #[test]
    fn an_empty_sequence_is_valid() {
        assert_eq!(KnockSequence::default().validate(), Ok(()));
        assert!(KnockSequence::default().is_empty());
    }

    #[test]
    fn sixteen_steps_at_the_limits_are_valid() {
        // 16 steps of 3750 ms add up to exactly 60,000 ms.
        let full = sequence((0..16).map(|_| step(65_535, 3_750)).collect());
        assert_eq!(full.validate(), Ok(()));
        let single = sequence(vec![step(1, MAX_KNOCK_DELAY_MS)]);
        assert_eq!(single.validate(), Ok(()));
    }

    #[test]
    fn seventeen_steps_are_refused() {
        let long = sequence((0..17).map(|_| step(7000, 0)).collect());
        assert_eq!(long.validate(), Err(KnockError::TooManySteps { max: 16 }));
    }

    #[test]
    fn port_zero_is_refused() {
        let bad = sequence(vec![step(7000, 0), step(0, 0)]);
        assert_eq!(bad.validate(), Err(KnockError::ZeroPort { step: 2 }));
    }

    #[test]
    fn a_step_delay_over_the_limit_is_refused() {
        let bad = sequence(vec![step(7000, 10_001)]);
        assert_eq!(
            bad.validate(),
            Err(KnockError::StepDelay {
                step: 1,
                max: 10_000
            })
        );
    }

    #[test]
    fn a_total_delay_over_the_limit_is_refused() {
        let mut steps: Vec<KnockStep> = (0..6).map(|_| step(7000, 10_000)).collect();
        steps.push(step(7001, 1));
        assert_eq!(
            sequence(steps).validate(),
            Err(KnockError::TotalDelay { max: 60_000 })
        );
    }

    #[test]
    fn errors_name_the_step_and_never_the_port() {
        let text = sequence(vec![step(7000, 0), step(0, 0)])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(text.contains('2'), "{text}");
        let text = sequence(vec![step(48_213, 10_001)])
            .validate()
            .unwrap_err()
            .to_string();
        assert!(text.contains("10000"), "{text}");
        assert!(!text.contains("48213"), "{text}");
    }

    #[test]
    fn the_budget_adds_the_delays_and_one_tcp_wait_per_step() {
        let seq = sequence(vec![step(7000, 100), step(8000, 400), step(9000, 0)]);
        assert_eq!(seq.budget(), Duration::from_millis(100 + 400 + 3 * 250));
        assert_eq!(KnockSequence::default().budget(), Duration::ZERO);
    }

    #[test]
    fn the_longest_valid_budget_is_sixty_four_seconds() {
        let full = sequence((0..16).map(|_| step(1, 3_750)).collect());
        assert_eq!(full.budget(), Duration::from_secs(64));
    }

    #[test]
    fn debug_hides_ports_and_delays() {
        let seq = sequence(vec![step(7123, 4567)]);
        let text = format!("{seq:?} {:?}", seq.steps()[0]);
        assert!(!text.contains("7123") && !text.contains("4567"), "{text}");
        assert!(text.contains("1 steps"), "{text}");
    }

    #[test]
    fn a_step_reads_with_defaults_and_lowercase_protocols() {
        let seq: KnockSequence = serde_json::from_str(
            r#"[{"port": 7000}, {"port": 8000, "protocol": "udp", "delay_ms": 50}]"#,
        )
        .unwrap();
        assert_eq!(seq.steps()[0], step(7000, 0));
        assert_eq!(seq.steps()[1].protocol, KnockProtocol::Udp);
        assert_eq!(seq.steps()[1].delay_ms, 50);
        let json = serde_json::to_string(&seq).unwrap();
        assert!(json.contains(r#""protocol":"udp""#), "{json}");
    }
}

#[cfg(test)]
mod stored_tests {
    use super::*;
    use crate::model::{
        ProtocolConfig, ProtocolProfile, ScpProtocolProfile, Session, SessionId,
        SftpProtocolProfile, SshProtocolProfile, SshSessionConfig, TerminalSettings,
    };

    fn custom() -> KnockSequence {
        KnockSequence(vec![
            KnockStep {
                port: 7123,
                protocol: KnockProtocol::Tcp,
                delay_ms: 4567,
            },
            KnockStep {
                port: 8123,
                protocol: KnockProtocol::Udp,
                delay_ms: 0,
            },
        ])
    }

    fn session(
        kind: fn(SshSessionConfig) -> ProtocolConfig,
        knock: Option<KnockSequence>,
    ) -> Session {
        let mut config = SshSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".into(),
            port: None,
            auth_method: None,
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: None,
            transfer_limit: None,
            options: Default::default(),
        };
        config.options.knock = knock;
        Session {
            accent: None,
            id: SessionId(uuid::Uuid::from_u128(7)),
            name: "s".into(),
            folder: None,
            tags: Vec::new(),
            protocol: kind(config),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
        }
    }

    const KINDS: [fn(SshSessionConfig) -> ProtocolConfig; 3] = [
        ProtocolConfig::Ssh,
        ProtocolConfig::Sftp,
        ProtocolConfig::Scp,
    ];

    fn knock_of(session: &Session) -> Option<KnockSequence> {
        session.protocol.ssh().expect("ssh").options.knock.clone()
    }

    #[test]
    fn a_session_round_trips_absent_empty_and_custom_sequences() {
        for kind in KINDS {
            for knock in [None, Some(KnockSequence::default()), Some(custom())] {
                let original = session(kind, knock.clone());
                let text = toml::to_string(&original).expect("serialize");
                assert_eq!(text.contains("knock"), knock.is_some(), "{text}");
                let back: Session = toml::from_str(&text).expect("toml");
                assert_eq!(knock_of(&back), knock, "{text}");
                assert_eq!(toml::to_string(&back).expect("serialize"), text);

                let json = serde_json::to_string(&original).expect("serialize");
                assert_eq!(json.contains("knock"), knock.is_some(), "{json}");
                let back: Session = serde_json::from_str(&json).expect("json");
                assert_eq!(knock_of(&back), knock, "{json}");
            }
        }
    }

    #[test]
    fn a_session_without_the_key_saves_back_unchanged() {
        for kind in KINDS {
            let text = toml::to_string(&session(kind, None)).expect("serialize");
            let loaded: Session = toml::from_str(&text).expect("toml");
            assert_eq!(knock_of(&loaded), None);
            assert_eq!(toml::to_string(&loaded).expect("serialize"), text);
        }
    }

    #[test]
    fn an_explicit_empty_sequence_is_written_as_an_empty_list() {
        let text = toml::to_string(&session(
            ProtocolConfig::Ssh,
            Some(KnockSequence::default()),
        ))
        .expect("serialize");
        assert!(text.contains("knock = []"), "{text}");
    }

    #[test]
    fn debug_of_a_session_hides_the_ports_and_delays() {
        let text = format!("{:?}", session(ProtocolConfig::Ssh, Some(custom())));
        for hidden in ["7123", "8123", "4567"] {
            assert!(!text.contains(hidden), "{text}");
        }
    }

    macro_rules! profile_round_trip {
        ($name:ident, $profile:ident) => {
            #[test]
            fn $name() {
                for knock in [None, Some(KnockSequence::default()), Some(custom())] {
                    let mut original = $profile::empty("p".to_owned());
                    original.ssh.knock = knock.clone();
                    let text = toml::to_string(&original).expect("serialize");
                    assert_eq!(text.contains("knock"), knock.is_some(), "{text}");
                    let back: $profile = toml::from_str(&text).expect("toml");
                    assert_eq!(back.ssh.knock, knock);
                    let json = serde_json::to_string(&original).expect("serialize");
                    let back: $profile = serde_json::from_str(&json).expect("json");
                    assert_eq!(back.ssh.knock, knock);
                }
            }
        };
    }

    profile_round_trip!(an_ssh_profile_round_trips_the_sequence, SshProtocolProfile);
    profile_round_trip!(
        an_sftp_profile_round_trips_the_sequence,
        SftpProtocolProfile
    );
    profile_round_trip!(an_scp_profile_round_trips_the_sequence, ScpProtocolProfile);

    #[test]
    fn the_baseline_sequence_is_empty() {
        let settings = crate::model::SshConnectionSettings::builtin();
        assert!(settings.knock.is_empty());
        assert_eq!(
            session(ProtocolConfig::Ssh, None)
                .protocol
                .ssh()
                .expect("ssh")
                .options
                .effective()
                .knock,
            KnockSequence::default()
        );
    }

    #[test]
    fn every_profile_kind_refuses_an_invalid_sequence_and_accepts_an_empty_one() {
        fn problems<P: ProtocolProfile>(
            mut profile: P,
            set: impl Fn(&mut P, Option<KnockSequence>),
        ) {
            set(&mut profile, Some(KnockSequence::default()));
            assert!(profile.problems().is_empty());
            set(&mut profile, Some(custom()));
            assert!(profile.problems().is_empty());
            set(
                &mut profile,
                Some(KnockSequence(vec![KnockStep {
                    port: 0,
                    protocol: KnockProtocol::Tcp,
                    delay_ms: 0,
                }])),
            );
            let found = profile.problems();
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(found[0].contains("knock step 1"), "{found:?}");
        }
        problems(SshProtocolProfile::empty("p".to_owned()), |p, k| {
            p.ssh.knock = k;
        });
        problems(SftpProtocolProfile::empty("p".to_owned()), |p, k| {
            p.ssh.knock = k;
        });
        problems(ScpProtocolProfile::empty("p".to_owned()), |p, k| {
            p.ssh.knock = k;
        });
    }
}
