//! The Schedule section of a Properties window: when the script runs by itself.
//!
//! The triggers are edited in a [`ScheduleDraft`] that lives inside the window's
//! [`SettingsDraft`](super::draft::SettingsDraft), so one Save writes the whole entry and the
//! triggers are never overwritten by an edit of the Behaviors. A trigger the section does not
//! show differently (its start delay, a switched-off trigger) is written back as it was.

use std::time::SystemTime;

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length};
use transitus_core::model::{
    CronSchedule, FolderId, ScriptTriggers, SessionId, SessionScope, TriggerKind, TriggerSpec,
};
use transitus_core::settings::{Weekday, Weekdays};

use super::properties::Message;
use super::text::ScriptText;
use crate::automation::triggers::state::Outcome;
use crate::local_time::LocalTime;
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::ButtonKind;

/// The time a new daily row starts with.
const NEW_DAILY_TIME: &str = "08:00";
/// The interval a new "every" row starts with, in minutes.
const NEW_EVERY_MINUTES: u32 = 60;
/// The expression a new cron row starts with: every day at 08:00.
const NEW_CRON_EXPRESSION: &str = "0 8 * * *";

/// A trigger kind that is a plain switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FixedKind {
    AppStart,
    FirstUnlockOfDay,
    EveryUnlock,
    OnVaultLock,
    SessionConnected,
    SessionDisconnected,
    NetworkChange,
    AppExit,
}

impl FixedKind {
    pub const ALL: [Self; 8] = [
        Self::AppStart,
        Self::FirstUnlockOfDay,
        Self::EveryUnlock,
        Self::OnVaultLock,
        Self::SessionConnected,
        Self::SessionDisconnected,
        Self::NetworkChange,
        Self::AppExit,
    ];

    fn kind(self) -> TriggerKind {
        match self {
            Self::AppStart => TriggerKind::AppStart,
            Self::FirstUnlockOfDay => TriggerKind::FirstUnlockOfDay,
            Self::EveryUnlock => TriggerKind::EveryUnlock,
            Self::OnVaultLock => TriggerKind::OnVaultLock,
            Self::SessionConnected => TriggerKind::SessionConnected,
            Self::SessionDisconnected => TriggerKind::SessionDisconnected,
            Self::NetworkChange => TriggerKind::NetworkChange,
            Self::AppExit => TriggerKind::AppExit,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::AppStart => strings::SCHEDULE_APP_START,
            Self::FirstUnlockOfDay => strings::SCHEDULE_FIRST_UNLOCK,
            Self::EveryUnlock => strings::SCHEDULE_EVERY_UNLOCK,
            Self::OnVaultLock => strings::SCHEDULE_VAULT_LOCK,
            Self::SessionConnected => strings::SCHEDULE_SESSION_CONNECTED,
            Self::SessionDisconnected => strings::SCHEDULE_SESSION_DISCONNECTED,
            Self::NetworkChange => strings::SCHEDULE_NETWORK_CHANGE,
            Self::AppExit => strings::SCHEDULE_APP_EXIT,
        }
    }

    fn has_scope(self) -> bool {
        self.kind().is_session()
    }
}

/// One entry of the list that picks which sessions a session trigger reacts to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeChoice {
    pub scope: SessionScope,
    pub label: String,
}

impl ScopeChoice {
    pub fn any() -> Self {
        Self {
            scope: SessionScope::Any,
            label: strings::SCHEDULE_SCOPE_ANY.to_owned(),
        }
    }
}

impl ScopeChoice {
    /// The choices for the saved `folders` (with their paths) and `sessions`: folders first,
    /// then sessions by name.
    pub fn list(
        folders: &[(FolderId, String)],
        sessions: impl IntoIterator<Item = (SessionId, String)>,
    ) -> Vec<Self> {
        let mut sessions: Vec<_> = sessions.into_iter().collect();
        sessions.sort_by_cached_key(|(_, name)| name.to_lowercase());
        let folders = folders.iter().map(|(id, path)| Self {
            scope: SessionScope::Folder(*id),
            label: strings::schedule_scope_folder(path),
        });
        let sessions = sessions.into_iter().map(|(id, name)| Self {
            scope: SessionScope::Sessions(vec![id]),
            label: strings::schedule_scope_session(&name),
        });
        folders.chain(sessions).collect()
    }
}

impl std::fmt::Display for ScopeChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// An edit of the Schedule section.
#[derive(Clone, Debug)]
pub enum ScheduleEdit {
    Fixed(FixedKind, bool),
    /// The sessions a session trigger reacts to.
    Scope(FixedKind, SessionScope),
    /// A daily time row is switched on or off.
    DailyOn(usize, bool),
    DailyTime(usize, String),
    DailyCatchUp(usize, bool),
    DailyDay(usize, Weekday),
    DailyRemove(usize),
    AddDaily,
    EveryOn(bool),
    EveryMinutes(String),
    CronOn(bool),
    CronExpression(String),
    /// Every trigger runs only on AC power, or not.
    AcPowerOnly(bool),
    /// Every trigger gets this many seconds of random spread.
    Jitter(String),
}

#[derive(Clone, Debug)]
struct FixedRow {
    kind: FixedKind,
    on: bool,
    /// The trigger as saved, so its other choices come back unchanged.
    saved: Option<TriggerSpec>,
    /// Only used by the session kinds.
    scope: SessionScope,
}

/// A "daily at" row.
#[derive(Clone, Debug)]
pub struct DailyRow {
    on: bool,
    time: String,
    catch_up: bool,
    after_secs: u32,
    days: Weekdays,
    saved: TriggerSpec,
}

impl DailyRow {
    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn time(&self) -> &str {
        &self.time
    }

    pub fn catch_up(&self) -> bool {
        self.catch_up
    }

    pub fn days(&self) -> Weekdays {
        self.days
    }
}

/// The "every N minutes" row.
#[derive(Clone, Debug)]
pub struct EveryRow {
    on: bool,
    minutes: String,
    saved: Option<TriggerSpec>,
}

impl EveryRow {
    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn minutes(&self) -> &str {
        &self.minutes
    }
}

/// The "cron expression" row.
#[derive(Clone, Debug)]
pub struct CronRow {
    on: bool,
    expression: String,
    saved: Option<TriggerSpec>,
}

impl CronRow {
    pub fn is_on(&self) -> bool {
        self.on
    }

    pub fn expression(&self) -> &str {
        &self.expression
    }
}

/// The triggers of one script being edited.
#[derive(Clone, Debug)]
pub struct ScheduleDraft {
    fixed: Vec<FixedRow>,
    daily: Vec<DailyRow>,
    every: EveryRow,
    cron: CronRow,
    /// `None` leaves the AC power choice of each saved trigger as it is.
    ac_power_only: Option<bool>,
    /// `None` leaves the random spread of each saved trigger as it is.
    jitter: Option<String>,
    saved: ScriptTriggers,
    /// The triggers as the rows first wrote them back, to tell a change from none.
    baseline: Option<ScriptTriggers>,
}

impl ScheduleDraft {
    /// A draft showing `saved`.
    pub fn of(saved: &ScriptTriggers) -> Self {
        let find = |kind: TriggerKind| {
            saved
                .specs()
                .iter()
                .find(|spec| spec.kind.id() == kind.id())
                .cloned()
        };
        let fixed = FixedKind::ALL
            .into_iter()
            .map(|kind| {
                let spec = find(kind.kind());
                FixedRow {
                    kind,
                    on: spec.as_ref().is_some_and(|spec| spec.enabled),
                    scope: spec
                        .as_ref()
                        .map(|spec| spec.scope.clone())
                        .unwrap_or_default(),
                    saved: spec,
                }
            })
            .collect();
        let daily = saved
            .specs()
            .iter()
            .filter_map(|spec| match spec.kind {
                TriggerKind::DailyAt { hour, minute } => Some(DailyRow {
                    on: spec.enabled,
                    time: format!("{hour:02}:{minute:02}"),
                    catch_up: spec.catch_up,
                    after_secs: spec.after_secs,
                    days: spec.days,
                    saved: spec.clone(),
                }),
                _ => None,
            })
            .collect();
        let every_spec = saved
            .specs()
            .iter()
            .find(|spec| matches!(spec.kind, TriggerKind::Every { .. }))
            .cloned();
        let every = EveryRow {
            on: every_spec.as_ref().is_some_and(|spec| spec.enabled),
            minutes: match every_spec.as_ref().map(|spec| spec.kind) {
                Some(TriggerKind::Every { minutes }) => minutes.to_string(),
                _ => NEW_EVERY_MINUTES.to_string(),
            },
            saved: every_spec,
        };
        let cron_spec = find(TriggerKind::Cron);
        let cron = CronRow {
            on: cron_spec.as_ref().is_some_and(|spec| spec.enabled),
            expression: cron_spec
                .as_ref()
                .map_or_else(|| NEW_CRON_EXPRESSION.to_owned(), |spec| spec.cron.clone()),
            saved: cron_spec,
        };
        let mut draft = Self {
            fixed,
            daily,
            every,
            cron,
            ac_power_only: None,
            jitter: None,
            saved: saved.clone(),
            baseline: None,
        };
        draft.baseline = draft.described().ok();
        draft
    }

    pub fn is_fixed_on(&self, kind: FixedKind) -> bool {
        self.fixed.iter().any(|row| row.kind == kind && row.on)
    }

    /// The sessions the session trigger `kind` reacts to.
    pub fn scope(&self, kind: FixedKind) -> &SessionScope {
        self.fixed
            .iter()
            .find(|row| row.kind == kind)
            .map_or(&SessionScope::Any, |row| &row.scope)
    }

    pub fn daily(&self) -> &[DailyRow] {
        &self.daily
    }

    pub fn every(&self) -> &EveryRow {
        &self.every
    }

    pub fn cron(&self) -> &CronRow {
        &self.cron
    }

    /// Whether another daily time can be added.
    pub fn can_add_daily(&self) -> bool {
        self.daily.len() < ScriptTriggers::MAX_DAILY
    }

    pub fn apply(&mut self, edit: ScheduleEdit) {
        match edit {
            ScheduleEdit::Fixed(kind, on) => {
                if let Some(row) = self.fixed.iter_mut().find(|row| row.kind == kind) {
                    row.on = on;
                }
            }
            ScheduleEdit::Scope(kind, scope) => {
                if let Some(row) = self.fixed.iter_mut().find(|row| row.kind == kind) {
                    row.scope = scope;
                }
            }
            ScheduleEdit::DailyOn(at, on) => {
                if let Some(row) = self.daily.get_mut(at) {
                    row.on = on;
                }
            }
            ScheduleEdit::DailyTime(at, time) => {
                if let Some(row) = self.daily.get_mut(at) {
                    row.time = time;
                }
            }
            ScheduleEdit::DailyCatchUp(at, catch_up) => {
                if let Some(row) = self.daily.get_mut(at) {
                    row.catch_up = catch_up;
                }
            }
            ScheduleEdit::DailyDay(at, day) => {
                if let Some(row) = self.daily.get_mut(at) {
                    row.days = row.days.toggled(day).unwrap_or(row.days);
                }
            }
            ScheduleEdit::DailyRemove(at) => {
                if at < self.daily.len() {
                    self.daily.remove(at);
                }
            }
            ScheduleEdit::AddDaily => {
                if self.can_add_daily() {
                    let new = TriggerSpec::new(TriggerKind::DailyAt { hour: 8, minute: 0 });
                    self.daily.push(DailyRow {
                        on: true,
                        time: NEW_DAILY_TIME.to_owned(),
                        catch_up: new.catch_up,
                        after_secs: new.after_secs,
                        days: new.days,
                        saved: new,
                    });
                }
            }
            ScheduleEdit::EveryOn(on) => self.every.on = on,
            ScheduleEdit::EveryMinutes(minutes) => self.every.minutes = minutes,
            ScheduleEdit::CronOn(on) => self.cron.on = on,
            ScheduleEdit::CronExpression(expression) => self.cron.expression = expression,
            ScheduleEdit::AcPowerOnly(on) => self.ac_power_only = Some(on),
            ScheduleEdit::Jitter(secs) => self.jitter = Some(secs),
        }
    }

    /// The triggers the rows describe, or the plain-words reason they cannot be saved. Rows that
    /// only switch saved triggers can be saved even when one of them breaks a limit.
    pub fn triggers(&self) -> Result<ScriptTriggers, String> {
        let triggers = self.described()?;
        triggers
            .validate_change(&self.saved)
            .map_err(|err| strings::schedule_error(err).to_owned())?;
        Ok(triggers)
    }

    /// The triggers the rows describe, which may break a limit of [`ScriptTriggers::validate`].
    fn described(&self) -> Result<ScriptTriggers, String> {
        let mut specs = Vec::new();
        for row in &self.fixed {
            let scope = if row.kind.has_scope() {
                row.scope.clone()
            } else {
                SessionScope::Any
            };
            match (&row.saved, row.on) {
                (Some(saved), on) => specs.push(TriggerSpec {
                    enabled: on,
                    scope,
                    ..saved.clone()
                }),
                (None, true) => specs.push(TriggerSpec {
                    scope,
                    ..TriggerSpec::new(row.kind.kind())
                }),
                (None, false) => {}
            }
        }
        for row in &self.daily {
            let (hour, minute) = TriggerSpec::parse_time(row.time.trim())
                .ok_or_else(|| strings::SCHEDULE_ERR_TIME.to_owned())?;
            specs.push(TriggerSpec {
                enabled: row.on,
                catch_up: row.catch_up,
                after_secs: row.after_secs,
                days: row.days,
                ..TriggerSpec {
                    kind: TriggerKind::DailyAt { hour, minute },
                    ..row.saved.clone()
                }
            });
        }
        match (&self.every.saved, self.every.on) {
            (_, true) => {
                let minutes = self.every_minutes()?;
                let base = self
                    .every
                    .saved
                    .clone()
                    .unwrap_or_else(|| TriggerSpec::new(TriggerKind::Every { minutes }));
                specs.push(TriggerSpec {
                    kind: TriggerKind::Every { minutes },
                    enabled: true,
                    ..base
                });
            }
            (Some(saved), false) => specs.push(TriggerSpec {
                enabled: false,
                ..saved.clone()
            }),
            (None, false) => {}
        }
        // An expression nobody edited stays word for word, so unticking is a pure switch
        let typed = self.cron.expression.trim();
        let expression = match &self.cron.saved {
            Some(saved) if saved.cron.trim() == typed => saved.cron.clone(),
            _ => typed.to_owned(),
        };
        match (&self.cron.saved, self.cron.on) {
            (_, true) => {
                let base = self
                    .cron
                    .saved
                    .clone()
                    .unwrap_or_else(|| TriggerSpec::new(TriggerKind::Cron));
                specs.push(TriggerSpec {
                    enabled: true,
                    cron: expression,
                    ..base
                });
            }
            (Some(saved), false) => specs.push(TriggerSpec {
                enabled: false,
                cron: expression,
                ..saved.clone()
            }),
            (None, false) => {}
        }
        let jitter = self.jitter_secs()?;
        for spec in &mut specs {
            if let Some(on) = self.ac_power_only {
                spec.ac_power_only = on;
            }
            if let Some(secs) = jitter {
                spec.jitter_secs = secs;
            }
        }
        // The row shows the first cron trigger only; others that cannot be read are not deleted
        let unshown = self.saved.specs().iter();
        specs.extend(
            unshown
                .filter(|spec| spec.kind == TriggerKind::Cron)
                .skip(1)
                .filter(|spec| CronSchedule::parse(&spec.cron).is_err())
                .cloned(),
        );
        Ok(self.saved.with_specs(specs))
    }

    /// The random spread typed in, `None` while it is untouched.
    fn jitter_secs(&self) -> Result<Option<u32>, String> {
        let Some(text) = &self.jitter else {
            return Ok(None);
        };
        let text = text.trim();
        if text.is_empty() {
            return Ok(Some(0));
        }
        match text.parse::<u32>() {
            Ok(secs) if secs <= TriggerSpec::MAX_JITTER_SECS => Ok(Some(secs)),
            _ => Err(strings::SCHEDULE_ERR_JITTER.to_owned()),
        }
    }

    /// Whether the AC power choice shows as ticked: the typed choice, else every saved trigger has it.
    pub fn is_ac_power_only(&self) -> bool {
        self.ac_power_only.unwrap_or_else(|| {
            !self.saved.specs().is_empty()
                && self.saved.specs().iter().all(|spec| spec.ac_power_only)
        })
    }

    /// The random spread shown: the typed text, else the largest saved one.
    pub fn jitter_text(&self) -> String {
        self.jitter.clone().unwrap_or_else(|| {
            let most = self.saved.specs().iter().map(|spec| spec.jitter_secs).max();
            most.unwrap_or(0).to_string()
        })
    }

    fn every_minutes(&self) -> Result<u32, String> {
        let minutes: u32 = self
            .every
            .minutes
            .trim()
            .parse()
            .map_err(|_| strings::SCHEDULE_ERR_INTERVAL_NUMBER.to_owned())?;
        if minutes < *ScriptTriggers::EVERY_MINUTES.start() {
            Err(strings::SCHEDULE_ERR_INTERVAL_LOW.to_owned())
        } else if minutes > *ScriptTriggers::EVERY_MINUTES.end() {
            Err(strings::SCHEDULE_ERR_INTERVAL_HIGH.to_owned())
        } else {
            Ok(minutes)
        }
    }

    /// Why the rows cannot be saved; also of rows nobody changed, so a saved trigger that never
    /// runs is explained.
    pub fn error(&self) -> Option<String> {
        let triggers = match self.described() {
            Ok(triggers) => triggers,
            Err(reason) => return Some(reason),
        };
        let refused = triggers.validate().err();
        refused.map(|err| strings::schedule_error(err).to_owned())
    }

    /// Whether the rows hold back a save: they were changed and cannot be saved. Unchanged rows
    /// are not written, so the script's other choices can be saved next to them.
    pub fn blocks_save(&self) -> bool {
        self.is_dirty() && self.triggers().is_err()
    }

    /// Whether the rows differ from the triggers they started from; rows that cannot be read
    /// count as changed.
    pub fn is_dirty(&self) -> bool {
        self.described().ok() != self.baseline
    }

    /// The kinds that are switched on; none while the rows cannot be saved.
    pub fn enabled_kinds(&self) -> Vec<TriggerKind> {
        self.triggers()
            .map(|triggers| triggers.enabled().map(|spec| spec.kind).collect())
            .unwrap_or_default()
    }
}

/// What the Schedule section needs of the app that the script's details do not carry.
#[derive(Clone, Debug)]
pub struct ScheduleContext {
    /// An administrator policy turns every trigger off.
    pub forbidden: bool,
    /// The user paused every trigger.
    pub paused: bool,
    /// Button bars and triggers may run built-in scripts.
    pub builtin_runs: bool,
    /// When each trigger of the script last started or was skipped, and how it ended.
    pub last: Vec<(TriggerKind, LastRun)>,
    /// When the script starts next by itself; `None` shows `-`.
    pub next: Option<SystemTime>,
    /// The folders and sessions a session trigger can be limited to, besides any session.
    pub scopes: Vec<ScopeChoice>,
}

impl Default for ScheduleContext {
    fn default() -> Self {
        Self {
            forbidden: false,
            paused: false,
            builtin_runs: true,
            last: Vec::new(),
            next: None,
            scopes: Vec::new(),
        }
    }
}

/// The last start of a trigger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastRun {
    pub at: SystemTime,
    pub outcome: Option<Outcome>,
}

/// The section's rows as the window draws them.
pub struct ScheduleView<'a> {
    pub draft: &'a ScheduleDraft,
    /// The rows take edits.
    pub editable: bool,
    pub context: &'a ScheduleContext,
    pub warnings: Vec<String>,
}

impl<'a> ScheduleView<'a> {
    /// The trigger controls in two columns inside a thin border: the fixed triggers on the
    /// left, the timed ones and the options on the right.
    pub fn controls(&self) -> Element<'a, Message> {
        let on = self.editable && !self.context.forbidden;
        let mut body = column![].spacing(style::SPACE_SM);
        if self.context.forbidden {
            body = body.push(ScriptText::note(strings::SCHEDULE_LOCKED.to_owned()));
        }
        body = body.push(
            row![self.fixed_column(on), self.timed_column(on)]
                .spacing(style::SPACE_MD)
                .width(Length::Fill),
        );
        container(body)
            .padding(style::SPACE_SM)
            .width(Length::Fill)
            .style(style::outlined_box)
            .into()
    }

    /// The draft's error, the last and next runs and the warnings, which belong under the
    /// section's controls wherever those are placed.
    pub fn footer(self) -> Element<'a, Message> {
        let mut body = column![].spacing(style::SPACE_SM);
        if let Some(error) = self.draft.error() {
            body = body.push(ScriptText::warning(error));
        }
        let unread = self.draft.saved.unread_count();
        if unread > 0 {
            body = body.push(ScriptText::warning(strings::schedule_unread(unread)));
        }
        body = body.push(ScriptText::note(self.last_runs()));
        body = body.push(ScriptText::note(self.next_run()));
        for warning_text in self.warnings {
            body = body.push(ScriptText::warning(warning_text));
        }
        body.into()
    }

    fn fixed_column(&self, on: bool) -> Element<'a, Message> {
        let mut body = column![]
            .spacing(style::SPACE_SM)
            .width(Length::FillPortion(1));
        for kind in FixedKind::ALL {
            let check = key_check(self.draft.is_fixed_on(kind))
                .label(kind.label())
                .on_toggle_maybe(on.then_some(move |checked| {
                    Message::Schedule(ScheduleEdit::Fixed(kind, checked))
                }));
            body = body.push(if kind.has_scope() {
                Element::from(
                    row![check, self.scope_list(kind, on)]
                        .spacing(style::SPACE_SM)
                        .align_y(Alignment::Center),
                )
            } else {
                Element::from(check)
            });
        }
        body.into()
    }

    fn timed_column(&self, on: bool) -> Element<'a, Message> {
        let edit = |e: ScheduleEdit| Message::Schedule(e);
        let mut body = column![]
            .spacing(style::SPACE_SM)
            .width(Length::FillPortion(1));
        for (at, daily) in self.draft.daily().iter().enumerate() {
            let time = style::text_field(strings::SCHEDULE_TIME_HINT, daily.time())
                .width(Length::Fixed(80.0))
                .on_input_maybe(
                    on.then_some(move |time| Message::Schedule(ScheduleEdit::DailyTime(at, time))),
                );
            body = body.push(
                row![
                    key_check(daily.is_on())
                        .label(strings::SCHEDULE_DAILY)
                        .on_toggle_maybe(on.then_some(move |checked| {
                            Message::Schedule(ScheduleEdit::DailyOn(at, checked))
                        })),
                    time,
                    key_check(daily.catch_up())
                        .label(strings::SCHEDULE_CATCH_UP)
                        .on_toggle_maybe(on.then_some(move |checked| {
                            Message::Schedule(ScheduleEdit::DailyCatchUp(at, checked))
                        })),
                    ButtonKind::Secondary
                        .compact(strings::SCHEDULE_REMOVE)
                        .on_press_maybe(on.then_some(edit(ScheduleEdit::DailyRemove(at)))),
                ]
                .spacing(style::SPACE_SM)
                .align_y(Alignment::Center)
                .wrap(),
            );
            let days = Weekday::ALL.map(|day| {
                Element::from(
                    key_check(daily.days().contains(day))
                        .label(strings::weekday_short(day))
                        .on_toggle_maybe(on.then_some(move |_| {
                            Message::Schedule(ScheduleEdit::DailyDay(at, day))
                        })),
                )
            });
            body = body.push(
                iced::widget::Row::with_children(days)
                    .spacing(style::SPACE_SM)
                    .wrap(),
            );
        }
        let every = self.draft.every();
        body = body.push(
            row![
                key_check(every.is_on())
                    .label(strings::SCHEDULE_EVERY)
                    .on_toggle_maybe(on.then_some(|checked| {
                        Message::Schedule(ScheduleEdit::EveryOn(checked))
                    })),
                style::text_field(strings::SCHEDULE_MINUTES_HINT, every.minutes())
                    .width(Length::Fixed(80.0))
                    .on_input_maybe(on.then_some(|minutes| {
                        Message::Schedule(ScheduleEdit::EveryMinutes(minutes))
                    })),
                text(strings::SCHEDULE_EVERY_UNIT).size(style::TEXT_BASE),
            ]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center)
            .wrap(),
        );
        let cron = self.draft.cron();
        body =
            body.push(
                row![
                    key_check(cron.is_on())
                        .label(strings::SCHEDULE_CRON)
                        .on_toggle_maybe(on.then_some(|checked| {
                            Message::Schedule(ScheduleEdit::CronOn(checked))
                        })),
                    style::text_field(strings::SCHEDULE_CRON_HINT, cron.expression())
                        .width(Length::Fill)
                        .on_input_maybe(on.then_some(|expression| {
                            Message::Schedule(ScheduleEdit::CronExpression(expression))
                        })),
                ]
                .spacing(style::SPACE_SM)
                .align_y(Alignment::Center),
            );
        body = body.push(
            ButtonKind::Secondary
                .compact(strings::SCHEDULE_ADD)
                .on_press_maybe(
                    (on && self.draft.can_add_daily()).then_some(edit(ScheduleEdit::AddDaily)),
                ),
        );
        body = body.push(
            key_check(self.draft.is_ac_power_only())
                .label(strings::SCHEDULE_AC_ONLY)
                .on_toggle_maybe(
                    on.then_some(|checked| Message::Schedule(ScheduleEdit::AcPowerOnly(checked))),
                ),
        );
        body = body.push(
            row![
                text(strings::SCHEDULE_JITTER).size(style::TEXT_BASE),
                style::text_field(strings::SCHEDULE_JITTER_HINT, &self.draft.jitter_text())
                    .width(Length::Fixed(80.0))
                    .on_input_maybe(
                        on.then_some(|secs| { Message::Schedule(ScheduleEdit::Jitter(secs)) })
                    ),
                text(strings::SCHEDULE_JITTER_UNIT).size(style::TEXT_BASE),
            ]
            .spacing(style::SPACE_SM)
            .align_y(Alignment::Center)
            .wrap(),
        );
        body.into()
    }

    /// The list that limits the session trigger `kind` to some sessions. A saved choice the list
    /// does not hold (several sessions, a session that is gone) is listed too, so it is shown
    /// and kept until another is picked.
    fn scope_list(&self, kind: FixedKind, editable: bool) -> Element<'a, Message> {
        let current = self.draft.scope(kind).clone();
        let mut choices = vec![ScopeChoice::any()];
        choices.extend(self.context.scopes.iter().cloned());
        let selected = match choices.iter().find(|choice| choice.scope == current) {
            Some(choice) => choice.clone(),
            None => {
                let choice = ScopeChoice {
                    label: strings::schedule_scope_other(&current),
                    scope: current,
                };
                choices.push(choice.clone());
                choice
            }
        };
        // A list with nothing to pick shows the choice and offers no change.
        let options = if editable { choices } else { Vec::new() };
        key_select(options, Some(selected), move |choice: ScopeChoice| {
            Message::Schedule(ScheduleEdit::Scope(kind, choice.scope))
        })
        .width(Length::Fill)
        .into()
    }

    /// The next automatic start of the script in words, `-` when it has none.
    fn next_run(&self) -> String {
        let when = self.context.next.map(LocalTime::format);
        strings::schedule_next_run(when.as_deref())
    }

    /// The last automatic start of each trigger the script has, in words.
    fn last_runs(&self) -> String {
        if self.context.last.is_empty() {
            return strings::SCHEDULE_NO_RUN.to_owned();
        }
        self.context
            .last
            .iter()
            .map(|(kind, last)| {
                strings::schedule_last_run(
                    &strings::trigger_phrase(kind),
                    &LocalTime::format(last.at),
                    &strings::schedule_outcome(last.outcome.as_ref()),
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

#[cfg(test)]
mod schedule_draft {
    use super::*;

    fn saved(kinds: &[TriggerKind]) -> ScriptTriggers {
        ScriptTriggers::new(kinds.iter().map(|kind| TriggerSpec::new(*kind)).collect())
    }

    #[test]
    fn an_untouched_draft_is_clean_and_writes_back_what_it_read() {
        let triggers = ScriptTriggers::new(vec![
            TriggerSpec::new(TriggerKind::Every { minutes: 30 }),
            TriggerSpec {
                after_secs: 40,
                ..TriggerSpec::new(TriggerKind::AppStart)
            },
            TriggerSpec {
                enabled: false,
                ..TriggerSpec::new(TriggerKind::OnVaultLock)
            },
            TriggerSpec {
                catch_up: false,
                ..TriggerSpec::new(TriggerKind::DailyAt {
                    hour: 8,
                    minute: 30,
                })
            },
        ]);
        let draft = ScheduleDraft::of(&triggers);

        assert!(!draft.is_dirty());
        let written = draft.triggers().expect("valid");
        assert_eq!(written.specs().len(), 4);
        for spec in triggers.specs() {
            assert!(
                written.specs().contains(spec),
                "{spec:?} comes back unchanged"
            );
        }
        assert!(!draft.is_fixed_on(FixedKind::OnVaultLock), "switched off");
    }

    #[test]
    fn ticking_a_kind_adds_it_and_unticking_a_new_one_leaves_no_trace() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        draft.apply(ScheduleEdit::Fixed(FixedKind::FirstUnlockOfDay, true));
        assert!(draft.is_dirty());
        assert_eq!(
            draft.triggers().expect("valid"),
            saved(&[TriggerKind::FirstUnlockOfDay])
        );

        draft.apply(ScheduleEdit::Fixed(FixedKind::FirstUnlockOfDay, false));
        assert!(!draft.is_dirty(), "back to nothing");
        assert!(draft.triggers().expect("valid").is_empty());
    }

    #[test]
    fn unticking_a_saved_kind_keeps_it_switched_off() {
        let mut draft = ScheduleDraft::of(&saved(&[TriggerKind::EveryUnlock]));
        draft.apply(ScheduleEdit::Fixed(FixedKind::EveryUnlock, false));

        let written = draft.triggers().expect("valid");
        assert_eq!(written.specs().len(), 1);
        assert!(!written.specs()[0].enabled);
        assert!(!written.has_enabled());
        assert!(draft.is_dirty());
    }

    #[test]
    fn a_bad_time_or_interval_gives_the_words_and_blocks_saving() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        draft.apply(ScheduleEdit::AddDaily);
        draft.apply(ScheduleEdit::DailyTime(0, "25:00".to_owned()));
        assert_eq!(draft.error().as_deref(), Some(strings::SCHEDULE_ERR_TIME));
        assert!(
            draft.is_dirty(),
            "a draft that cannot be saved counts as changed"
        );

        draft.apply(ScheduleEdit::DailyTime(0, "08:30".to_owned()));
        assert_eq!(draft.error(), None);

        draft.apply(ScheduleEdit::EveryOn(true));
        draft.apply(ScheduleEdit::EveryMinutes("4".to_owned()));
        assert_eq!(
            draft.error().as_deref(),
            Some("Run every needs 5 minutes or more")
        );
        draft.apply(ScheduleEdit::EveryMinutes("1441".to_owned()));
        assert!(draft.error().is_some());
        draft.apply(ScheduleEdit::EveryMinutes("soon".to_owned()));
        assert!(draft.error().is_some());
        draft.apply(ScheduleEdit::EveryMinutes("5".to_owned()));
        assert_eq!(draft.error(), None);
        draft.apply(ScheduleEdit::EveryMinutes("1440".to_owned()));
        assert_eq!(draft.error(), None);
    }

    #[test]
    fn a_daily_time_may_be_used_once_and_at_most_three_rows_exist() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        for _ in 0..5 {
            draft.apply(ScheduleEdit::AddDaily);
        }
        assert_eq!(draft.daily().len(), ScriptTriggers::MAX_DAILY);
        assert!(draft.error().is_some(), "three rows at the same time");

        draft.apply(ScheduleEdit::DailyTime(1, "09:00".to_owned()));
        draft.apply(ScheduleEdit::DailyTime(2, "10:00".to_owned()));
        assert_eq!(draft.error(), None);
        draft.apply(ScheduleEdit::DailyRemove(0));
        assert_eq!(draft.daily().len(), 2);
        assert!(draft.can_add_daily());
    }

    #[test]
    fn the_catch_up_choice_of_a_daily_row_is_written() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        draft.apply(ScheduleEdit::AddDaily);
        draft.apply(ScheduleEdit::DailyCatchUp(0, false));

        let written = draft.triggers().expect("valid");
        assert_eq!(written.specs().len(), 1);
        assert!(!written.specs()[0].catch_up);
        assert_eq!(
            written.specs()[0].kind,
            TriggerKind::DailyAt { hour: 8, minute: 0 }
        );
    }

    #[test]
    fn weekdays_power_and_jitter_are_written_and_untouched_ones_come_back_unchanged() {
        let odd = TriggerSpec {
            days: Weekdays::try_from_days([Weekday::Monday, Weekday::Friday]).expect("days"),
            jitter_secs: 45,
            ac_power_only: true,
            ..TriggerSpec::new(TriggerKind::DailyAt { hour: 6, minute: 0 })
        };
        let other = TriggerSpec {
            jitter_secs: 10,
            ..TriggerSpec::new(TriggerKind::EveryUnlock)
        };
        let saved = ScriptTriggers::new(vec![other, odd]);
        let mut draft = ScheduleDraft::of(&saved);
        assert!(!draft.is_dirty());
        assert_eq!(draft.triggers().expect("valid"), saved);
        assert!(!draft.is_ac_power_only(), "not every trigger has it");
        assert_eq!(draft.jitter_text(), "45");

        draft.apply(ScheduleEdit::DailyDay(0, Weekday::Wednesday));
        draft.apply(ScheduleEdit::AcPowerOnly(true));
        draft.apply(ScheduleEdit::Jitter("120".to_owned()));
        let written = draft.triggers().expect("valid");
        assert!(written.specs().iter().all(|s| s.ac_power_only));
        assert!(written.specs().iter().all(|s| s.jitter_secs == 120));
        let daily = written.specs().iter().find(|s| s.days != Weekdays::ALL);
        assert!(daily.expect("daily").days.contains(Weekday::Wednesday));

        draft.apply(ScheduleEdit::Jitter("soon".to_owned()));
        assert_eq!(draft.error().as_deref(), Some(strings::SCHEDULE_ERR_JITTER));
        draft.apply(ScheduleEdit::Jitter("3601".to_owned()));
        assert!(draft.error().is_some());
    }

    #[test]
    fn a_session_trigger_keeps_its_scope_and_takes_a_picked_one() {
        let (a, b) = (SessionId::random(), SessionId::random());
        let two = SessionScope::Sessions(vec![a, b]);
        let saved = ScriptTriggers::new(vec![TriggerSpec {
            scope: two.clone(),
            ..TriggerSpec::new(TriggerKind::SessionConnected)
        }]);
        let mut draft = ScheduleDraft::of(&saved);
        assert!(!draft.is_dirty());
        assert_eq!(draft.triggers().expect("valid"), saved);
        assert_eq!(draft.scope(FixedKind::SessionConnected), &two);

        let folder = SessionScope::Folder(FolderId::random());
        draft.apply(ScheduleEdit::Scope(
            FixedKind::SessionConnected,
            folder.clone(),
        ));
        assert!(draft.is_dirty());
        assert_eq!(draft.triggers().expect("valid").specs()[0].scope, folder);

        draft.apply(ScheduleEdit::Fixed(FixedKind::SessionDisconnected, true));
        let written = draft.triggers().expect("valid");
        assert_eq!(written.specs().len(), 2);
        assert_eq!(written.specs()[1].scope, SessionScope::Any);
    }

    #[test]
    fn the_scope_list_offers_folders_then_sessions_by_name() {
        let folder = FolderId::random();
        let (zed, abe) = (SessionId::random(), SessionId::random());
        let choices = ScopeChoice::list(
            &[(folder, "/Lab".to_owned())],
            [(zed, "zed".to_owned()), (abe, "Abe".to_owned())],
        );
        let labels: Vec<_> = choices.iter().map(|choice| choice.label.as_str()).collect();
        assert_eq!(labels, ["Folder /Lab", "Session Abe", "Session zed"]);
        assert_eq!(choices[0].scope, SessionScope::Folder(folder));
        assert_eq!(choices[1].scope, SessionScope::Sessions(vec![abe]));
    }

    #[test]
    fn the_last_weekday_cannot_be_unticked() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        draft.apply(ScheduleEdit::AddDaily);
        for day in &Weekday::ALL[1..] {
            draft.apply(ScheduleEdit::DailyDay(0, *day));
        }
        draft.apply(ScheduleEdit::DailyDay(0, Weekday::Monday));
        assert!(draft.daily()[0].days().contains(Weekday::Monday));
    }
}

#[cfg(test)]
mod schedule_draft_cron_and_network {
    use transitus_core::model::{ScriptEntry, ScriptIdentity, ScriptSettings};

    use super::super::draft::SettingsDraft;
    use super::*;
    use crate::credential_origin::probe::texts;

    #[test]
    fn ticking_the_network_change_adds_it_like_any_switch() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        draft.apply(ScheduleEdit::Fixed(FixedKind::NetworkChange, true));
        assert_eq!(
            draft.triggers().expect("valid"),
            ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::NetworkChange)])
        );
    }

    #[test]
    fn a_cron_row_writes_its_expression_and_refuses_one_that_is_not_five_fields() {
        let mut draft = ScheduleDraft::of(&ScriptTriggers::default());
        assert!(!draft.cron().is_on());
        assert!(
            !draft.is_dirty(),
            "an unticked row with the sample leaves no trace"
        );

        draft.apply(ScheduleEdit::CronOn(true));
        draft.apply(ScheduleEdit::CronExpression(
            " */15 8-18 * * mon-fri ".to_owned(),
        ));
        let written = draft.triggers().expect("valid");
        assert_eq!(written.specs()[0].kind, TriggerKind::Cron);
        assert_eq!(written.specs()[0].cron, "*/15 8-18 * * mon-fri");
        assert!(draft.is_dirty());

        for bad in ["", "0 0 * * * *", "every day"] {
            draft.apply(ScheduleEdit::CronExpression(bad.to_owned()));
            assert_eq!(
                draft.error().as_deref(),
                Some(strings::schedule_error(
                    transitus_core::model::TriggersError::BadCron
                )),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_saved_expression_that_cannot_be_read_is_shown_with_its_error_until_it_is_corrected() {
        let saved = ScriptTriggers::new(vec![TriggerSpec {
            cron: "0 0 5, * *".to_owned(),
            ..TriggerSpec::new(TriggerKind::Cron)
        }]);
        let bad = strings::schedule_error(transitus_core::model::TriggersError::BadCron);
        let mut draft = ScheduleDraft::of(&saved);
        assert!(draft.cron().is_on() && draft.cron().expression() == "0 0 5, * *");
        assert_eq!(draft.error().as_deref(), Some(bad));
        assert!(!draft.is_dirty() && !draft.blocks_save());

        draft.apply(ScheduleEdit::Fixed(FixedKind::AppStart, true));
        assert!(draft.is_dirty() && draft.blocks_save());
        draft.apply(ScheduleEdit::CronExpression("0 0 5 * *".to_owned()));
        assert_eq!(draft.error(), None);
        assert!(draft.is_dirty() && !draft.blocks_save());
        let written = draft.triggers().expect("valid");
        assert!(written.specs().iter().any(|spec| spec.cron == "0 0 5 * *"));
    }

    #[test]
    fn a_saved_cron_trigger_comes_back_unchanged_and_unticking_keeps_it_switched_off() {
        let saved = ScriptTriggers::new(vec![TriggerSpec {
            cron: "0 3 * * 1".to_owned(),
            ..TriggerSpec::new(TriggerKind::Cron)
        }]);
        let mut draft = ScheduleDraft::of(&saved);
        assert!(draft.cron().is_on() && draft.cron().expression() == "0 3 * * 1");
        assert!(!draft.is_dirty());
        assert_eq!(draft.triggers().expect("valid"), saved);

        draft.apply(ScheduleEdit::CronOn(false));
        let off = draft.triggers().expect("valid");
        assert!(!off.specs()[0].enabled && off.specs()[0].cron == "0 3 * * 1");
    }

    fn unreadable(expression: &str) -> TriggerSpec {
        TriggerSpec {
            cron: expression.to_owned(),
            ..TriggerSpec::new(TriggerKind::Cron)
        }
    }

    #[test]
    fn unticking_a_cron_row_that_cannot_be_read_saves_the_text_as_it_is() {
        let saved = ScriptTriggers::new(vec![unreadable(" 0 0 5, * *")]);
        let mut draft = ScheduleDraft::of(&saved);
        draft.apply(ScheduleEdit::CronOn(false));

        assert!(draft.is_dirty() && !draft.blocks_save());
        let written = draft.triggers().expect("a pure switch");
        assert_eq!(written.specs()[0].cron, " 0 0 5, * *");
        assert!(!written.specs()[0].enabled);
        assert!(draft.error().is_some(), "it is still explained");
    }

    #[test]
    fn the_window_saves_an_unticked_cron_trigger_that_cannot_be_read() {
        let cron = unreadable("0 0 5, * *");
        let loaded = ScriptEntry {
            triggers: ScriptTriggers::new(vec![cron.clone()]),
            ..ScriptEntry::default()
        };
        let identity = ScriptIdentity::parse("a.lua").expect("identity");
        let mut draft = SettingsDraft::new(identity, loaded, Vec::new());
        draft.edit_schedule(ScheduleEdit::CronOn(false));

        assert!(draft.is_valid());
        let saved = draft.to_entry().expect("saved");
        assert_eq!(
            saved.triggers.specs(),
            [TriggerSpec {
                enabled: false,
                ..cron
            }]
        );
    }

    #[test]
    fn a_second_cron_trigger_that_cannot_be_read_survives_a_switched_row() {
        let second = unreadable("0 0 6, * *");
        let saved = ScriptTriggers::new(vec![
            unreadable("0 0 5, * *"),
            second.clone(),
            TriggerSpec::new(TriggerKind::AppStart),
        ]);
        let mut draft = ScheduleDraft::of(&saved);
        draft.apply(ScheduleEdit::Fixed(FixedKind::AppStart, false));

        let written = draft.triggers().expect("a pure switch");
        assert_eq!(written.specs().len(), 3);
        assert!(written.specs().contains(&second), "{written:?}");

        draft.apply(ScheduleEdit::AcPowerOnly(true));
        assert!(draft.blocks_save(), "more than a switch");
    }

    #[test]
    fn saving_the_window_keeps_a_trigger_that_cannot_be_read_and_says_it_is_there() {
        let dir = tempfile::tempdir().expect("dir");
        let settings = ScriptSettings::in_config_dir(dir.path());
        std::fs::write(
            settings.file(),
            "version = 1\n[[script]]\nid = \"a.lua\"\n\
             [[script.trigger]]\nkind = \"on_full_moon\"\nphase = 3\n",
        )
        .expect("write");
        let identity = ScriptIdentity::parse("a.lua").expect("identity");
        let loaded = settings.load().for_script(&identity);
        let kept = loaded.triggers.clone();
        let mut draft = SettingsDraft::new(identity.clone(), loaded, Vec::new());
        assert!(!draft.schedule().is_dirty());

        for on in [true, false] {
            draft.edit_schedule(ScheduleEdit::Fixed(FixedKind::AppStart, on));
            let entry = draft.to_entry().expect("saved");
            settings
                .update(&identity, |stored| *stored = entry.clone())
                .expect("save");
            draft.saved(entry);
            let stored = settings.load().triggers(&identity);
            assert_eq!(stored.specs().len(), 1);
            assert_eq!(stored.with_specs(Vec::new()), kept);
        }

        let context = ScheduleContext::default();
        let footer = |draft: &ScheduleDraft| {
            let view = ScheduleView {
                draft,
                editable: true,
                context: &context,
                warnings: Vec::new(),
            };
            texts(view.footer())
        };
        let note = strings::schedule_unread(1);
        assert!(footer(draft.schedule()).contains(&note));
        assert!(!footer(&ScheduleDraft::of(&ScriptTriggers::default())).contains(&note));
    }
}
