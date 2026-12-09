//! The keepalive profile editor: the three probe methods of `KeepaliveProfile` - protocol
//! keepalive (with how many missed probes end the connection), TCP keepalive, and a custom
//! text or key sequence sent when the connection has been idle.
//!
//! Intervals are typed in seconds (a decimal such as `1.5` is fine) and must lie between
//! [`MIN_INTERVAL`] and [`MAX_INTERVAL`]: a zero interval would make the custom sender loop
//! without pause. The custom payload is bounded ([`MAX_PAYLOAD_BYTES`], [`MAX_KEYS`]) and key
//! names are restricted to letters, digits and `+ - _`, so a profile cannot carry something the
//! terminal side would have to interpret. Problems are listed as the user types.

use std::time::Duration;

use iced::widget::{column, text};
use iced::{Element, Length};
use transitus_core::model::{CustomKeepalive, KeepaliveProfile, KeepaliveSequence};
// The limits are the core validator's, which the automation API applies to the same profiles.
use transitus_core::profiles::{
    KeepaliveValidator, MAX_INTERVAL, MAX_KEYS, MAX_PAYLOAD_BYTES, MAX_PROBES, MIN_INTERVAL,
    ProfileValidator, valid_key,
};

use super::shell::ProfileEditor;
use crate::dialogs::form_rows;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;

/// What the custom keepalive sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    Text,
    Keys,
}

impl PayloadKind {
    pub const ALL: [PayloadKind; 2] = [PayloadKind::Text, PayloadKind::Keys];
}

impl std::fmt::Display for PayloadKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(strings::keepalive_payload_label(*self))
    }
}

/// One change made in the editor.
#[derive(Clone, Debug)]
pub enum Edit {
    Protocol(bool),
    ProtocolSeconds(String),
    ProbeCount(String),
    Tcp(bool),
    TcpSeconds(String),
    Custom(bool),
    CustomKind(PayloadKind),
    CustomPayload(String),
    CustomInterval(String),
    CustomIdle(String),
}

/// Why a field cannot be saved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    ProtocolInterval,
    ProbeCount,
    TcpInterval,
    PayloadEmpty,
    PayloadTooLong,
    TooManyKeys,
    KeyInvalid,
    KeyUnknown,
    CustomInterval,
    CustomIdle,
}

/// The fields as text.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Draft {
    protocol_on: bool,
    protocol_seconds: String,
    probe_count: String,
    tcp_on: bool,
    tcp_seconds: String,
    custom_on: bool,
    kind: PayloadKind,
    payload: String,
    custom_interval: String,
    custom_idle: String,
}

/// `text` as a duration in whole or decimal seconds (up to milliseconds).
fn parse_seconds(text: &str) -> Option<Duration> {
    let text = text.trim();
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let digits = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(fraction) || fraction.len() > 3 {
        return None;
    }
    let secs: u64 = whole.parse().ok()?;
    let millis: u64 = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<3}").parse().ok()?
    };
    Duration::from_secs(secs).checked_add(Duration::from_millis(millis))
}

fn format_seconds(duration: Duration) -> String {
    let millis = duration.subsec_millis();
    if millis == 0 {
        duration.as_secs().to_string()
    } else {
        let fraction = format!("{millis:03}");
        format!("{}.{}", duration.as_secs(), fraction.trim_end_matches('0'))
    }
}

/// The custom payload as one line of text.
fn payload_text(payload: &KeepaliveSequence) -> (PayloadKind, String) {
    match payload {
        KeepaliveSequence::Text(text) => (PayloadKind::Text, text.clone()),
        KeepaliveSequence::Keys(keys) => (PayloadKind::Keys, keys.join(" ")),
    }
}

/// Key names typed separated by spaces or commas.
fn split_keys(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|key| !key.is_empty())
        .collect()
}

impl Draft {
    fn of(profile: &KeepaliveProfile) -> Self {
        let custom = profile.custom.as_ref();
        let (kind, payload) = custom.map_or((PayloadKind::Text, String::new()), |c| {
            payload_text(&c.payload)
        });
        Self {
            protocol_on: profile.protocol_keepalive.is_some(),
            protocol_seconds: profile
                .protocol_keepalive
                .map_or_else(|| "30".to_owned(), format_seconds),
            probe_count: profile
                .protocol_keepalive_count_max
                .map(|n| n.to_string())
                .unwrap_or_default(),
            tcp_on: profile.tcp_keepalive.is_some(),
            tcp_seconds: profile
                .tcp_keepalive
                .map_or_else(|| "60".to_owned(), format_seconds),
            custom_on: custom.is_some(),
            kind,
            payload,
            custom_interval: custom
                .map_or_else(|| "300".to_owned(), |c| format_seconds(c.interval)),
            custom_idle: custom
                .map_or_else(|| "120".to_owned(), |c| format_seconds(c.idle_threshold)),
        }
    }

    /// The typed key names as a payload.
    fn key_sequence(&self) -> KeepaliveSequence {
        KeepaliveSequence::Keys(
            split_keys(&self.payload)
                .into_iter()
                .map(str::to_owned)
                .collect(),
        )
    }

    fn interval(text: &str) -> Option<Duration> {
        parse_seconds(text).filter(|d| (MIN_INTERVAL..=MAX_INTERVAL).contains(d))
    }

    /// Everything wrong with the sections that are switched on.
    fn problems(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        if self.protocol_on {
            if Self::interval(&self.protocol_seconds).is_none() {
                problems.push(Problem::ProtocolInterval);
            }
            let count = self.probe_count.trim();
            if !count.is_empty() && !count.parse::<u32>().is_ok_and(|n| n <= MAX_PROBES) {
                problems.push(Problem::ProbeCount);
            }
        }
        if self.tcp_on && Self::interval(&self.tcp_seconds).is_none() {
            problems.push(Problem::TcpInterval);
        }
        if self.custom_on {
            match self.kind {
                PayloadKind::Text => {
                    if self.payload.is_empty() {
                        problems.push(Problem::PayloadEmpty);
                    } else if self.payload.len() > MAX_PAYLOAD_BYTES {
                        problems.push(Problem::PayloadTooLong);
                    }
                }
                PayloadKind::Keys => {
                    let keys = split_keys(&self.payload);
                    if keys.is_empty() {
                        problems.push(Problem::PayloadEmpty);
                    } else if keys.len() > MAX_KEYS {
                        problems.push(Problem::TooManyKeys);
                    } else if !keys.iter().all(|key| valid_key(key)) {
                        problems.push(Problem::KeyInvalid);
                    } else if self.key_sequence().to_bytes().is_err() {
                        problems.push(Problem::KeyUnknown);
                    }
                }
            }
            if Self::interval(&self.custom_interval).is_none() {
                problems.push(Problem::CustomInterval);
            }
            if !parse_seconds(&self.custom_idle).is_some_and(|d| d <= MAX_INTERVAL) {
                problems.push(Problem::CustomIdle);
            }
        }
        problems
    }

    /// The profile fields, `None` while the draft has problems.
    fn apply_to(&self, profile: &mut KeepaliveProfile) -> Option<()> {
        if !self.problems().is_empty() {
            return None;
        }
        profile.protocol_keepalive = if self.protocol_on {
            Some(Self::interval(&self.protocol_seconds)?)
        } else {
            None
        };
        profile.protocol_keepalive_count_max = if self.protocol_on {
            self.probe_count.trim().parse().ok()
        } else {
            None
        };
        profile.tcp_keepalive = if self.tcp_on {
            Some(Self::interval(&self.tcp_seconds)?)
        } else {
            None
        };
        profile.custom = if self.custom_on {
            let payload = match self.kind {
                PayloadKind::Text => KeepaliveSequence::Text(self.payload.clone()),
                PayloadKind::Keys => self.key_sequence(),
            };
            Some(CustomKeepalive {
                payload,
                interval: Self::interval(&self.custom_interval)?,
                idle_threshold: parse_seconds(&self.custom_idle)?,
            })
        } else {
            None
        };
        Some(())
    }
}

/// Width of the label column of a [`field`] row.
const FIELD_LABEL_WIDTH: f32 = 200.0;

/// A labelled input row.
fn field<'a>(label: &'static str, input: Element<'a, Edit>) -> Element<'a, Edit> {
    form_rows::labelled_in(FIELD_LABEL_WIDTH, label, input)
}

pub struct KeepaliveEditor {
    saved: Draft,
    draft: Draft,
    read_only: bool,
}

impl KeepaliveEditor {
    #[cfg(test)]
    pub fn problems(&self) -> Vec<Problem> {
        self.draft.problems()
    }
}

impl ProfileEditor for KeepaliveEditor {
    type Profile = KeepaliveProfile;
    type Edit = Edit;

    fn new_profile_name() -> &'static str {
        strings::KEEPALIVE_NEW_NAME
    }

    fn open(profile: &KeepaliveProfile) -> Self {
        let draft = Draft::of(profile);
        Self {
            saved: draft.clone(),
            draft,
            read_only: false,
        }
    }

    fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    fn edit(&mut self, edit: Edit) {
        let draft = &mut self.draft;
        match edit {
            Edit::Protocol(on) => draft.protocol_on = on,
            Edit::ProtocolSeconds(text) => draft.protocol_seconds = text,
            Edit::ProbeCount(text) => draft.probe_count = text,
            Edit::Tcp(on) => draft.tcp_on = on,
            Edit::TcpSeconds(text) => draft.tcp_seconds = text,
            Edit::Custom(on) => draft.custom_on = on,
            Edit::CustomKind(kind) => draft.kind = kind,
            Edit::CustomPayload(text) => draft.payload = text,
            Edit::CustomInterval(text) => draft.custom_interval = text,
            Edit::CustomIdle(text) => draft.custom_idle = text,
        }
    }

    fn build(&self, base: &KeepaliveProfile) -> Result<KeepaliveProfile, Vec<String>> {
        let mut profile = base.clone();
        match self.draft.apply_to(&mut profile) {
            Some(()) => Ok(profile),
            None => Err(self
                .draft
                .problems()
                .into_iter()
                .map(|problem| strings::keepalive_problem(problem).to_owned())
                .collect()),
        }
    }

    fn validator() -> &'static dyn ProfileValidator<Self::Profile> {
        &KeepaliveValidator
    }

    fn is_dirty(&self) -> bool {
        self.draft != self.saved
    }

    fn mark_saved(&mut self, saved: &KeepaliveProfile) {
        // Typed text is normalised (`30.0` becomes `30`) so the saved profile reads as clean.
        self.saved = Draft::of(saved);
        self.draft = self.saved.clone();
    }

    fn view(&self) -> Element<'_, Edit> {
        let draft = &self.draft;
        let editable = !self.read_only;
        let seconds = |value: &str, on_input: fn(String) -> Edit| {
            style::text_field(strings::KEEPALIVE_PLACEHOLDER_SECONDS, value)
                .on_input_maybe(editable.then_some(on_input))
                .width(100)
        };

        let protocol = column![
            key_check(draft.protocol_on)
                .label(strings::KEEPALIVE_PROTOCOL)
                .on_toggle_maybe(editable.then_some(Edit::Protocol)),
            text(strings::KEEPALIVE_PROTOCOL_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        ]
        .spacing(2);
        let mut protocol_fields = column![].spacing(6);
        if draft.protocol_on {
            protocol_fields = protocol_fields
                .push(field(
                    strings::KEEPALIVE_INTERVAL,
                    seconds(&draft.protocol_seconds, Edit::ProtocolSeconds).into(),
                ))
                .push(field(
                    strings::KEEPALIVE_PROBE_COUNT,
                    style::text_field(strings::KEEPALIVE_PLACEHOLDER_PROBES, &draft.probe_count)
                        .on_input_maybe(editable.then_some(Edit::ProbeCount))
                        .width(100)
                        .into(),
                ));
        }

        let tcp = column![
            key_check(draft.tcp_on)
                .label(strings::KEEPALIVE_TCP)
                .on_toggle_maybe(editable.then_some(Edit::Tcp)),
            text(strings::KEEPALIVE_TCP_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        ]
        .spacing(2);
        let mut tcp_fields = column![].spacing(6);
        if draft.tcp_on {
            tcp_fields = tcp_fields.push(field(
                strings::KEEPALIVE_IDLE_TIME,
                seconds(&draft.tcp_seconds, Edit::TcpSeconds).into(),
            ));
        }

        let custom = column![
            key_check(draft.custom_on)
                .label(strings::KEEPALIVE_CUSTOM)
                .on_toggle_maybe(editable.then_some(Edit::Custom)),
            text(strings::KEEPALIVE_CUSTOM_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        ]
        .spacing(2);
        let mut custom_fields = column![].spacing(6);
        if draft.custom_on {
            custom_fields = custom_fields
                .push(field(
                    strings::KEEPALIVE_PAYLOAD_KIND,
                    if editable {
                        key_select(PayloadKind::ALL, Some(draft.kind), Edit::CustomKind)
                            .width(Length::Fill)
                            .into()
                    } else {
                        text(draft.kind.to_string()).into()
                    },
                ))
                .push(field(
                    strings::KEEPALIVE_PAYLOAD,
                    style::text_field(
                        match draft.kind {
                            PayloadKind::Text => strings::KEEPALIVE_PLACEHOLDER_TEXT,
                            PayloadKind::Keys => strings::KEEPALIVE_PLACEHOLDER_KEYS,
                        },
                        &draft.payload,
                    )
                    .on_input_maybe(editable.then_some(Edit::CustomPayload))
                    .into(),
                ))
                .push(field(
                    strings::KEEPALIVE_SEND_EVERY,
                    seconds(&draft.custom_interval, Edit::CustomInterval).into(),
                ))
                .push(field(
                    strings::KEEPALIVE_AFTER_IDLE,
                    seconds(&draft.custom_idle, Edit::CustomIdle).into(),
                ));
        }

        let mut content = column![
            protocol,
            protocol_fields,
            tcp,
            tcp_fields,
            custom,
            custom_fields
        ]
        .spacing(12);
        for problem in draft.problems() {
            content = content.push(
                text(strings::keepalive_problem(problem))
                    .size(style::TEXT_SM)
                    .style(text::danger),
            );
        }
        content.into()
    }
}

#[cfg(test)]
mod tests {
    use super::super::kind::ProfileKind;
    use super::super::shell::{Problem as ShellProblem, save_new_after};
    use super::*;
    use transitus_core::profiles::MAX_KEY_CHARS;

    fn base() -> KeepaliveProfile {
        KeepaliveProfile::blank("Test".to_owned())
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn seconds_parse_whole_and_decimal_and_format_back() {
        assert_eq!(parse_seconds("30"), Some(secs(30)));
        assert_eq!(parse_seconds(" 1.5 "), Some(Duration::from_millis(1500)));
        assert_eq!(parse_seconds("0.25"), Some(Duration::from_millis(250)));
        for bad in [
            "",
            ".",
            "-1",
            "1e3",
            "1.2345",
            "abc",
            "1,5",
            "+3",
            "99999999999999999999",
        ] {
            assert_eq!(parse_seconds(bad), None, "{bad:?}");
        }
        assert_eq!(format_seconds(secs(30)), "30");
        assert_eq!(format_seconds(Duration::from_millis(1500)), "1.5");
        assert_eq!(format_seconds(Duration::from_millis(1050)), "1.05");
    }

    #[test]
    fn saving_an_interval_out_of_range_is_refused_like_the_api_refuses_it() {
        let (problems, stored) = save_new_after::<KeepaliveEditor>(vec![
            Edit::Protocol(true),
            Edit::ProtocolSeconds("0".to_owned()),
        ]);

        assert_eq!(
            problems,
            [ShellProblem::Editor(
                strings::keepalive_problem(Problem::ProtocolInterval).to_owned()
            )]
        );
        assert_eq!(stored, 0);
        let mut profile = base();
        profile.protocol_keepalive = Some(secs(0));
        assert!(KeepaliveEditor::validator().validate(&profile).is_err());
    }

    #[test]
    fn a_blank_profile_has_every_method_off_and_is_valid() {
        let base = base();
        let editor = KeepaliveEditor::open(&base);

        assert!(!editor.is_dirty());
        assert!(editor.problems().is_empty());
        let built = editor.build(&base).expect("valid");
        assert_eq!(built, base);
    }

    #[test]
    fn switching_methods_on_builds_the_matching_profile() {
        let base = base();
        let mut editor = KeepaliveEditor::open(&base);

        editor.edit(Edit::Protocol(true));
        editor.edit(Edit::ProtocolSeconds("15".to_owned()));
        editor.edit(Edit::ProbeCount("4".to_owned()));
        editor.edit(Edit::Tcp(true));
        editor.edit(Edit::TcpSeconds("45.5".to_owned()));
        editor.edit(Edit::Custom(true));
        editor.edit(Edit::CustomKind(PayloadKind::Keys));
        editor.edit(Edit::CustomPayload("Enter, Ctrl+C  Space".to_owned()));
        editor.edit(Edit::CustomInterval("300".to_owned()));
        editor.edit(Edit::CustomIdle("0".to_owned()));

        let built = editor.build(&base).expect("valid");

        assert_eq!(built.protocol_keepalive, Some(secs(15)));
        assert_eq!(built.protocol_keepalive_count_max, Some(4));
        assert_eq!(built.tcp_keepalive, Some(Duration::from_millis(45_500)));
        assert_eq!(
            built.custom,
            Some(CustomKeepalive {
                payload: KeepaliveSequence::Keys(vec![
                    "Enter".to_owned(),
                    "Ctrl+C".to_owned(),
                    "Space".to_owned()
                ]),
                interval: secs(300),
                idle_threshold: secs(0),
            })
        );
        assert_eq!(built.id, base.id, "the id is the base's");
    }

    #[test]
    fn a_stored_profile_round_trips_through_the_editor_unchanged() {
        let mut profile = base();
        profile.protocol_keepalive = Some(Duration::from_millis(2500));
        profile.protocol_keepalive_count_max = Some(3);
        profile.tcp_keepalive = Some(secs(60));
        profile.custom = Some(CustomKeepalive {
            payload: KeepaliveSequence::Text("echo".to_owned()),
            interval: secs(120),
            idle_threshold: secs(30),
        });

        let editor = KeepaliveEditor::open(&profile);

        assert!(!editor.is_dirty());
        assert_eq!(editor.build(&profile).expect("valid"), profile);
    }

    #[test]
    fn methods_that_are_off_are_not_validated_or_stored() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::ProtocolSeconds("junk".to_owned()));
        editor.edit(Edit::CustomPayload(String::new()));

        assert!(editor.problems().is_empty());
        assert_eq!(
            editor.build(&base()).expect("valid").protocol_keepalive,
            None
        );
    }

    #[test]
    fn intervals_outside_the_bounds_are_refused() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::Protocol(true));
        editor.edit(Edit::Tcp(true));
        editor.edit(Edit::Custom(true));
        editor.edit(Edit::CustomPayload("x".to_owned()));

        for bad in ["0", "0.5", "86401", "-3", "x"] {
            editor.edit(Edit::ProtocolSeconds(bad.to_owned()));
            editor.edit(Edit::TcpSeconds(bad.to_owned()));
            editor.edit(Edit::CustomInterval(bad.to_owned()));
            let problems = editor.problems();
            for expected in [
                Problem::ProtocolInterval,
                Problem::TcpInterval,
                Problem::CustomInterval,
            ] {
                assert!(problems.contains(&expected), "{bad:?} {problems:?}");
            }
            assert_eq!(
                editor.build(&base()).expect_err("blocked").len(),
                problems.len()
            );
        }
        for good in ["1", "86400"] {
            editor.edit(Edit::ProtocolSeconds(good.to_owned()));
            assert!(
                !editor.problems().contains(&Problem::ProtocolInterval),
                "{good}"
            );
        }
    }

    #[test]
    fn the_idle_time_may_be_zero_but_not_over_a_day() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::Custom(true));
        editor.edit(Edit::CustomPayload("x".to_owned()));

        editor.edit(Edit::CustomIdle("0".to_owned()));
        assert!(editor.problems().is_empty());
        editor.edit(Edit::CustomIdle("86401".to_owned()));
        assert_eq!(editor.problems(), [Problem::CustomIdle]);
    }

    #[test]
    fn the_probe_count_is_optional_and_bounded() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::Protocol(true));
        assert!(editor.problems().is_empty(), "empty follows Settings");

        for bad in ["101", "-1", "two"] {
            editor.edit(Edit::ProbeCount(bad.to_owned()));
            assert_eq!(editor.problems(), [Problem::ProbeCount], "{bad}");
        }
        editor.edit(Edit::ProbeCount("0".to_owned()));
        assert!(editor.problems().is_empty(), "0 never ends the session");
        editor.edit(Edit::ProbeCount("100".to_owned()));
        assert!(editor.problems().is_empty());
    }

    #[test]
    fn the_custom_payload_is_checked_by_kind() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::Custom(true));

        assert_eq!(editor.problems(), [Problem::PayloadEmpty]);
        editor.edit(Edit::CustomPayload("x".repeat(MAX_PAYLOAD_BYTES + 1)));
        assert_eq!(editor.problems(), [Problem::PayloadTooLong]);
        editor.edit(Edit::CustomPayload("x".repeat(MAX_PAYLOAD_BYTES)));
        assert!(editor.problems().is_empty());

        editor.edit(Edit::CustomKind(PayloadKind::Keys));
        editor.edit(Edit::CustomPayload("  ,  ".to_owned()));
        assert_eq!(editor.problems(), [Problem::PayloadEmpty]);
        editor.edit(Edit::CustomPayload("Enter \u{1b}[A".to_owned()));
        assert_eq!(
            editor.problems(),
            [Problem::KeyInvalid],
            "no raw escapes as key names"
        );
        editor.edit(Edit::CustomPayload("k ".repeat(MAX_KEYS + 1)));
        assert_eq!(editor.problems(), [Problem::TooManyKeys]);
        editor.edit(Edit::CustomPayload("a".repeat(MAX_KEY_CHARS + 1)));
        assert_eq!(editor.problems(), [Problem::KeyInvalid]);
        editor.edit(Edit::CustomPayload("Enter Hyper".to_owned()));
        assert_eq!(editor.problems(), [Problem::KeyUnknown]);
        editor.edit(Edit::CustomPayload("Return F5 Up x".to_owned()));
        assert!(editor.problems().is_empty());
    }

    #[test]
    fn dirtiness_follows_the_saved_profile() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::Tcp(true));
        assert!(editor.is_dirty());
        editor.edit(Edit::Tcp(false));
        assert!(!editor.is_dirty());

        editor.edit(Edit::Tcp(true));
        editor.edit(Edit::TcpSeconds("60.0".to_owned()));
        let built = editor.build(&base()).expect("valid");
        editor.mark_saved(&built);
        assert!(!editor.is_dirty(), "normalised text reads as clean");
    }

    #[test]
    fn the_view_builds_with_every_section_open_and_with_problems() {
        let mut editor = KeepaliveEditor::open(&base());
        editor.edit(Edit::Protocol(true));
        editor.edit(Edit::Tcp(true));
        editor.edit(Edit::Custom(true));
        editor.edit(Edit::TcpSeconds("x".to_owned()));
        drop(editor.view());
        editor.edit(Edit::CustomKind(PayloadKind::Keys));
        drop(editor.view());
    }
}
