//! The Protocols tab: the protocol profiles of SSH, SFTP, SCP, Telnet, Serial, RDP, VNC and
//! FTP/FTPS, one protocol at a time.
//!
//! - [`ProtocolPane`] is the tab: a protocol selector above the standard shell ([`Pane`]) of
//!   the chosen kind, with its list, built-in, default marker, New, Duplicate, rename, Delete
//!   and Make/Remove default. Switching the protocol asks first when the open profile has
//!   unsaved changes, as switching a tab does.
//! - [`ProtocolEditor`] is the shell's editor for every kind: the session editor's General and
//!   protocol tabs in profile mode ([`ProfileForm`]), the banner of a default profile, and the
//!   checks a save and a change of the default make: the administrator's locks, connect-through
//!   loops (with "Set S to connect directly" for a looping session that inherits its hop), and a
//!   question before a change of a port, credential, cleartext opt-in, connect through, forwards
//!   or knock reaches the sessions that inherit it.
//! - [`Census`] is who uses a profile, and which of them inherit each of those units.
//!
//! Until sessions are stored with schema 2, "connect directly" is written as an unset unit and
//! reads back as inherited: the checks of this tab read the sessions it changed as it changed
//! them, so the save it unblocked passes, but the stored session loops again.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::{column, row, text};
use iced::{Element, Length, Task, window};
use transitus_core::model::{
    CredentialChoice, FtpProtocolProfile, LocalShellProtocolProfile, ProfileProtocol,
    ProtocolProfileId, ProxyChoice, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile,
    Session, SessionId, SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile,
    VncProtocolProfile,
};
use transitus_core::profiles::protocol::{
    ChainStep, Parent, ProtocolKind, ProtocolProfileValidator,
};
use transitus_core::profiles::{
    ConnectChange, ConnectLoop, PolicyBaseline, ProfileLayer, ProfileValidator, ProtocolProfileSet,
    SessionSnapshot, check_connect_through_in,
};
use transitus_core::settings::changed_locked_overrides;
use transitus_core::storage::{Loaded, TypedStore};

use super::shell::{
    Gate, MessageOf, Outcome, Pane, PaneOffers, ProfileEditor, QUESTION_POPUP, ShellMessage,
    StoredChange, TabPane,
};
use crate::dialogs::popup::Popup;
use crate::dialogs::session_editor::{
    self, EditorContext, EditorStore, FieldId, FieldPolicy, FormTask, HostChoices, HostProbe,
    ProfileForm, ProfileUnits,
};
use crate::import_export::picker::FilePicker;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::ButtonKind;

/// Rotating backups kept per session, the same as the other stores.
const MAX_BACKUPS: usize = 5;

/// The width of the protocol selector.
const SELECTOR_WIDTH: f32 = 200.0;

/// The protocols whose quick connects use the default profile's credential over a connection
/// that may be unencrypted once the cleartext opt-in is on.
const QUICK_CONNECT_CLEARTEXT: [ProfileProtocol; 3] = [
    ProfileProtocol::Telnet,
    ProfileProtocol::Ftp,
    ProfileProtocol::Vnc,
];

/// A protocol profile kind the tab edits: the units its form rows edit and its resolver layer.
pub trait EditedKind: ProtocolKind + ProfileUnits + Clone {
    fn layer(&self) -> ProfileLayer;
}

macro_rules! edited_kinds {
    ($($kind:ty),+ $(,)?) => {
        $(impl EditedKind for $kind {
            fn layer(&self) -> ProfileLayer {
                ProfileLayer::from(self)
            }
        })+
    };
}

edited_kinds!(
    SshProtocolProfile,
    SftpProtocolProfile,
    ScpProtocolProfile,
    TelnetProtocolProfile,
    SerialProtocolProfile,
    RdpProtocolProfile,
    VncProtocolProfile,
    FtpProtocolProfile,
    LocalShellProtocolProfile,
);

/// A write of the Protocols tab, for the open tabs to apply the profiles again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolChange {
    pub protocol: ProfileProtocol,
    pub change: StoredChange<ProtocolProfileId>,
}

/// A unit whose change reaches the sessions that inherit it in a way they notice: a save that
/// changes one asks first, and a default profile that sets one says so in its banner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiskUnit {
    /// Host keys and certificate pins are keyed by the port.
    Port,
    Credential,
    /// The opt-in that lets an inherited credential cross an unencrypted connection.
    Cleartext,
    ConnectThrough,
    /// Two sessions open at once listen on the same ports.
    Forwards,
    Knock,
}

impl RiskUnit {
    pub const ALL: [Self; 6] = [
        Self::Port,
        Self::Credential,
        Self::Cleartext,
        Self::ConnectThrough,
        Self::Forwards,
        Self::Knock,
    ];

    /// The units the banner of a default profile warns about (the cleartext opt-in has a line
    /// of its own).
    const WARNED: [Self; 5] = [
        Self::Port,
        Self::Credential,
        Self::ConnectThrough,
        Self::Forwards,
        Self::Knock,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    /// Whether `session` sets this unit itself, so it does not inherit it.
    fn set_by(self, session: &Session) -> bool {
        let config = &session.protocol;
        match self {
            Self::Port => config
                .endpoint_overrides()
                .is_some_and(|units| units.port.is_some()),
            Self::Credential => config.credential_unit().is_some(),
            Self::Cleartext => config
                .cleartext_overrides()
                .is_some_and(|units| units.allow_cleartext_credential.is_some()),
            Self::ConnectThrough => config.proxy_unit().is_some_and(Option::is_some),
            Self::Forwards => config
                .ssh()
                .is_some_and(|ssh| ssh.options.forwards.is_some()),
            Self::Knock => config.ssh().is_some_and(|ssh| ssh.options.knock.is_some()),
        }
    }

    /// Whether `profile` sets this unit to something that reaches its sessions: a port, a
    /// credential, the opt-in on, a hop, forwards or a knock (not "none", direct or empty).
    fn reaches<K: EditedKind>(self, profile: &K) -> bool {
        match self {
            Self::Port => profile
                .endpoint_unit()
                .is_some_and(|units| units.port.is_some()),
            Self::Credential => profile
                .login_unit()
                .is_some_and(|units| matches!(units.credential, Some(CredentialChoice::Use(_)))),
            Self::Cleartext => profile
                .cleartext_unit()
                .is_some_and(|units| units.allow_cleartext_credential == Some(true)),
            Self::ConnectThrough => profile
                .connect_through_unit()
                .is_some_and(|units| matches!(units.connect_through, Some(ProxyChoice::Via(_)))),
            Self::Forwards => profile.ssh_extras_unit().is_some_and(|units| {
                units
                    .forwards
                    .as_ref()
                    .is_some_and(|forwards| !forwards.is_empty())
            }),
            Self::Knock => profile
                .ssh()
                .is_some_and(|units| units.knock.as_ref().is_some_and(|knock| !knock.is_empty())),
        }
    }

    /// Whether this unit differs between `a` and `b`.
    fn differs<K: EditedKind>(self, a: &K, b: &K) -> bool {
        match self {
            Self::Port => {
                a.endpoint_unit().map(|units| units.port)
                    != b.endpoint_unit().map(|units| units.port)
            }
            Self::Credential => {
                a.login_unit().map(|units| units.credential)
                    != b.login_unit().map(|units| units.credential)
            }
            Self::Cleartext => {
                a.cleartext_unit()
                    .map(|units| units.allow_cleartext_credential)
                    != b.cleartext_unit()
                        .map(|units| units.allow_cleartext_credential)
            }
            Self::ConnectThrough => {
                a.connect_through_unit().map(|units| &units.connect_through)
                    != b.connect_through_unit().map(|units| &units.connect_through)
            }
            Self::Forwards => {
                a.ssh_extras_unit().map(|units| &units.forwards)
                    != b.ssh_extras_unit().map(|units| &units.forwards)
            }
            Self::Knock => a.ssh().map(|units| &units.knock) != b.ssh().map(|units| &units.knock),
        }
    }
}

/// Who uses a profile: for each session that uses it, the [`RiskUnit`]s it inherits (a bit
/// each).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Census {
    /// The sessions that name the profile or reach it through one of their tags.
    named: Vec<u8>,
    /// The sessions of the protocol that name no profile (or one that is gone): they use the
    /// profile while it is the default.
    default_path: Vec<u8>,
}

impl Census {
    /// Reads the sessions under `data_root` that use profile `id` of `protocol`; `changed` are
    /// sessions as this tab wrote them, read instead of the stored ones.
    fn read(
        data_root: &Path,
        protocol: ProfileProtocol,
        id: ProtocolProfileId,
        changed: &[Session],
    ) -> Self {
        let profiles = ProtocolProfileSet::load(data_root, &PolicyBaseline::default());
        let mut census = Self::default();
        for stored in read_sessions(data_root) {
            let session = changed
                .iter()
                .find(|session| session.id == stored.id)
                .unwrap_or(&stored);
            if ProfileProtocol::of(&session.protocol) != protocol {
                continue;
            }
            let inherits = RiskUnit::ALL
                .into_iter()
                .filter(|unit| !unit.set_by(session))
                .fold(0, |bits, unit| bits | unit.bit());
            match profiles.resolve(session).parent {
                Parent::Configured { id: named, .. } | Parent::Tagged { id: named, .. }
                    if named == id =>
                {
                    census.named.push(inherits);
                }
                Parent::Configured { .. } | Parent::Tagged { .. } => {}
                Parent::Default { .. } | Parent::None => census.default_path.push(inherits),
            }
        }
        census
    }

    fn users(&self, is_default: bool) -> impl Iterator<Item = u8> + '_ {
        let default_path = if is_default {
            self.default_path.as_slice()
        } else {
            &[]
        };
        self.named.iter().chain(default_path).copied()
    }

    /// How many sessions use the profile; while it `is_default`, the sessions on the default
    /// path too.
    pub fn count(&self, is_default: bool) -> usize {
        self.users(is_default).count()
    }

    /// How many of those inherit at least one of `units`.
    pub fn inheriting(&self, units: &[RiskUnit], is_default: bool) -> usize {
        let mask = units.iter().fold(0, |bits, unit| bits | unit.bit());
        self.users(is_default)
            .filter(|bits| bits & mask != 0)
            .count()
    }
}

/// Every readable session under `data_root`; a file that cannot be read is left out.
fn read_sessions(data_root: &Path) -> Vec<Session> {
    let store = match TypedStore::<Session>::open(data_root, MAX_BACKUPS) {
        Ok(store) => store,
        Err(err) => {
            tracing::warn!(error = %err, "the sessions could not be read for the profile editor");
            return Vec::new();
        }
    };
    store
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|id| store.load(id).ok().map(Loaded::into_value))
        .collect()
}

/// One line above a protocol profile's form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BannerLine {
    /// What the default profile is for.
    Default(String),
    Warning(String),
    /// Who uses the profile.
    Usage(String),
}

/// The banner of `draft`: for a default profile what it applies to and a warning per unit that
/// reaches its sessions; then who uses it (not for a profile that is not saved yet).
pub fn banner<K: EditedKind>(
    draft: &K,
    is_default: bool,
    is_new: bool,
    census: &Census,
) -> Vec<BannerLine> {
    let mut lines = Vec::new();
    if is_default {
        lines.push(BannerLine::Default(strings::protocol_profile_applies(
            K::PROTOCOL,
        )));
        lines.extend(
            RiskUnit::WARNED
                .into_iter()
                .filter(|unit| unit.reaches(draft))
                .map(|unit| {
                    BannerLine::Warning(strings::protocol_profile_unit_warning(
                        unit,
                        census.inheriting(&[unit], true),
                    ))
                }),
        );
        if QUICK_CONNECT_CLEARTEXT.contains(&K::PROTOCOL)
            && RiskUnit::Credential.reaches(draft)
            && RiskUnit::Cleartext.reaches(draft)
        {
            lines.push(BannerLine::Warning(
                strings::protocol_profile_quick_connect_warning(K::PROTOCOL),
            ));
        }
    }
    if !is_new {
        lines.push(BannerLine::Usage(strings::protocol_profile_used_by(
            census.count(is_default),
        )));
    }
    lines
}

/// What the editors of one Protocols tab share: where the stores are, the locks, and what the
/// pickers offer. The monitors and smart card readers are not read here: the tab lists them
/// off the UI thread once an RDP profile is shown ([`ProtocolPane::task`]).
#[derive(Clone)]
pub struct Setup {
    data_root: PathBuf,
    policy: FieldPolicy,
    context: EditorContext,
}

/// What reading a tab's [`Setup`] off the UI thread answered.
#[derive(Clone)]
pub struct SetupRead(Arc<Result<Setup, String>>);

impl std::fmt::Debug for SetupRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_ok() {
            "SetupRead(Ok)"
        } else {
            "SetupRead(Err)"
        })
    }
}

impl Setup {
    /// The setup before the stores are read: the locks, and nothing for the pickers to offer.
    fn unread(data_root: &Path, policy: FieldPolicy) -> Self {
        Self {
            data_root: data_root.to_owned(),
            policy,
            context: {
                let mut context = EditorContext::default();
                context.listing_hosts = true;
                context
            },
        }
    }

    /// Reads the stores on a blocking thread.
    async fn read_blocking(data_root: PathBuf, policy: FieldPolicy) -> SetupRead {
        let read = tokio::task::spawn_blocking(move || {
            Self::read(&data_root, policy).map_err(|err| err.to_string())
        })
        .await
        .unwrap_or_else(|err| Err(err.to_string()));
        SetupRead(Arc::new(read))
    }

    fn read(data_root: &Path, policy: FieldPolicy) -> io::Result<Self> {
        let data = EditorStore::open(data_root)?
            .load_data(None, None)
            .map_err(|err| io::Error::other(strings::editor_error(&err)))?;
        Ok(Self {
            data_root: data_root.to_owned(),
            policy,
            context: data.context,
        })
    }
}

/// One change made in a protocol profile's editor.
#[derive(Clone, Debug)]
pub enum FormEdit {
    /// A message of the form's rows.
    Form(session_editor::Message),
    /// Set the session to connect directly, which takes it out of the loop the last check found.
    ConnectDirectly(SessionId),
}

/// The editor of one protocol profile of kind `K`.
pub struct ProtocolEditor<K: EditedKind> {
    /// The profile as opened or last saved; the form is built from it.
    opened: K,
    form: ProfileForm,
    /// Handed over by the pane right after the shell opens the editor; until then the form has
    /// no choices and no locks.
    setup: Option<Arc<Setup>>,
    credentials: Arc<[CredentialName]>,
    is_default: bool,
    is_new: bool,
    /// The profile is a built-in: every row is shown and none can change.
    read_only: bool,
    census: Census,
    /// The sessions "connect directly" takes out of the loop the last check found.
    loop_fixes: Vec<ChainStep>,
    /// Sessions this editor set to connect directly, as written.
    fixed: Vec<Session>,
    fix_error: Option<String>,
    /// Work the last edit asked for, run by the pane.
    task: Option<FormTask>,
    /// "Manage credentials..." was pressed; the app opens the credential manager.
    credentials_requested: bool,
}

impl<K: EditedKind> ProtocolEditor<K> {
    /// Takes the tab's setup (the form is built from the first one) and whether the profile is
    /// the default and not saved yet, after every message.
    fn attach(&mut self, setup: &Arc<Setup>, is_default: bool, is_new: bool) {
        self.is_default = is_default;
        self.is_new = is_new;
        let attached = self.setup.is_some();
        self.setup = Some(Arc::clone(setup));
        if attached {
            return;
        }
        self.form = self.form_of(&self.opened);
        self.read_census();
    }

    /// Offers the form the stores' read, keeping what was edited.
    fn reload(&mut self, setup: &Arc<Setup>) {
        self.setup = Some(Arc::clone(setup));
        self.form
            .set_context(setup.context.clone(), self.credentials.to_vec());
    }

    fn form_of(&self, profile: &K) -> ProfileForm {
        let (mut policy, context) = self.setup.as_ref().map_or_else(
            || (FieldPolicy::default(), EditorContext::default()),
            |setup| (setup.policy.clone(), setup.context.clone()),
        );
        if self.read_only {
            policy = policy.frozen();
        }
        let mut form = ProfileForm::new(profile, policy, context);
        form.set_credentials(self.credentials.to_vec());
        form
    }

    fn read_census(&mut self) {
        self.census = match &self.setup {
            Some(setup) if !self.is_new => Census::read(
                &setup.data_root,
                K::PROTOCOL,
                self.opened.profile_id(),
                &self.fixed,
            ),
            _ => Census::default(),
        };
    }

    /// Shows the monitors and readers the form's RDP rows offer, keeping what was edited.
    fn show_host(&mut self, choices: &Arc<HostChoices>) {
        let _ = self.form.update(session_editor::Message::HostListed {
            generation: 0,
            choices: Arc::clone(choices),
        });
    }

    /// Whether the credential manager was asked for since the last call.
    fn take_credential_request(&mut self) -> bool {
        std::mem::take(&mut self.credentials_requested)
    }

    /// The work the last edit asked for, once.
    fn take_task(&mut self) -> Option<FormTask> {
        self.task.take()
    }

    /// The profile as the form describes it now.
    fn draft(&self) -> K {
        let mut draft = self.opened.clone();
        self.form.write(&mut draft);
        draft
    }

    /// Refuses `change` when it would make sessions connect through each other, and offers
    /// "connect directly" for the looping sessions that inherit their hop.
    fn check_loop(&mut self, setup: &Setup, change: ConnectChange<'_>) -> Gate {
        self.loop_fixes.clear();
        self.fix_error = None;
        let profiles = ProtocolProfileSet::load(&setup.data_root, &PolicyBaseline::default());
        let mut snapshot = match TypedStore::<Session>::open(&setup.data_root, MAX_BACKUPS) {
            Ok(store) => SessionSnapshot::read(&store),
            Err(err) => return Gate::Refuse(vec![strings::profile_store_error(&err)]),
        };
        for session in &self.fixed {
            snapshot.record(session);
        }
        match check_connect_through_in(&profiles, &snapshot, change) {
            Ok(()) => Gate::Pass,
            Err(found) => {
                if setup.policy.allows(FieldId::Jump) {
                    self.loop_fixes = self.fixable(&setup.data_root, &found);
                }
                Gate::Refuse(vec![strings::editor_connect_loop(&found)])
            }
        }
    }

    /// The sessions of the loop in `found` that inherit their connect through: setting one to
    /// connect directly ends the loop. A session that sets its own hop is left to its editor.
    fn fixable(&self, data_root: &Path, found: &ConnectLoop) -> Vec<ChainStep> {
        let ConnectLoop::Cycle { path, .. } = found else {
            return Vec::new();
        };
        let Some(last) = path.last() else {
            return Vec::new();
        };
        let start = path.iter().position(|step| step.id == last.id).unwrap_or(0);
        let store = TypedStore::<Session>::open(data_root, MAX_BACKUPS).ok();
        path[start..path.len() - 1]
            .iter()
            .filter(|step| {
                let session = self
                    .fixed
                    .iter()
                    .find(|session| session.id == step.id)
                    .cloned()
                    .or_else(|| {
                        let loaded = store.as_ref()?.load(step.id).ok()?;
                        Some(loaded.into_value())
                    });
                session.is_some_and(|session| session.protocol.proxy_unit() == Some(&None))
            })
            .cloned()
            .collect()
    }

    /// Sets session `id` of the last loop to connect directly and writes it.
    fn connect_directly(&mut self, id: SessionId) {
        let Some(setup) = self.setup.clone() else {
            return;
        };
        if !self.loop_fixes.iter().any(|step| step.id == id) {
            return;
        }
        match write_direct(&setup.data_root, id) {
            Ok(session) => {
                self.fixed.retain(|fixed| fixed.id != id);
                self.fixed.push(session);
                self.loop_fixes.retain(|step| step.id != id);
                self.fix_error = None;
                self.read_census();
            }
            Err(reason) => self.fix_error = Some(strings::protocol_profile_fix_failed(&reason)),
        }
    }

    /// The banner of the open profile; a built-in sets nothing a default could reach, so it keeps
    /// only who uses it.
    fn banner_lines(&self) -> Vec<BannerLine> {
        let mut lines = banner(&self.draft(), self.is_default, self.is_new, &self.census);
        if self.read_only {
            lines.retain(|line| matches!(line, BannerLine::Usage(_)));
        }
        lines
    }

    fn view_banner(&self) -> Element<'_, FormEdit> {
        let mut content = column![].spacing(style::SPACE_XS);
        if self.is_new {
            content = content
                .push(text(strings::PROTOCOL_PROFILE_NEW_NOTE).style(crate::theme::secondary_text));
        }
        for line in self.banner_lines() {
            content = content.push(match line {
                BannerLine::Default(line) => text(line),
                BannerLine::Warning(line) => text(line).style(text::warning),
                BannerLine::Usage(line) => text(line).style(crate::theme::secondary_text),
            });
        }
        for step in &self.loop_fixes {
            content = content.push(
                ButtonKind::Secondary
                    .button(strings::editor_connect_directly(&step.name))
                    .on_press(FormEdit::ConnectDirectly(step.id)),
            );
        }
        if let Some(error) = &self.fix_error {
            content = content.push(text(error.clone()).style(text::danger));
        }
        content.into()
    }

    #[cfg(test)]
    pub fn form(&self) -> &ProfileForm {
        &self.form
    }

    #[cfg(test)]
    pub fn loop_fixes(&self) -> &[ChainStep] {
        &self.loop_fixes
    }

    #[cfg(test)]
    pub fn census(&self) -> &Census {
        &self.census
    }
}

/// Reads session `id`, sets it to connect directly and writes it.
fn write_direct(data_root: &Path, id: SessionId) -> Result<Session, String> {
    let store =
        TypedStore::<Session>::open(data_root, MAX_BACKUPS).map_err(|err| err.to_string())?;
    let mut session = store.load(id).map_err(|err| err.to_string())?.into_value();
    if let Some(proxy) = session.protocol.proxy_mut() {
        *proxy = Some(ProxyChoice::Direct);
    }
    store.save(&session).map_err(|err| err.to_string())?;
    Ok(session)
}

impl<K: EditedKind> ProfileEditor for ProtocolEditor<K> {
    type Profile = K;
    type Edit = FormEdit;

    fn new_profile_name() -> &'static str {
        strings::PROTOCOL_PROFILE_NEW_NAME
    }

    fn open(profile: &K) -> Self {
        Self {
            opened: profile.clone(),
            form: ProfileForm::new(profile, FieldPolicy::default(), EditorContext::default()),
            setup: None,
            credentials: Arc::default(),
            is_default: false,
            is_new: false,
            read_only: false,
            census: Census::default(),
            loop_fixes: Vec::new(),
            fixed: Vec::new(),
            fix_error: None,
            task: None,
            credentials_requested: false,
        }
    }

    fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
        self.form = self.form_of(&self.opened);
    }

    // The rows refuse their own edits while frozen; only the write to other sessions is stopped.
    fn edits_when_read_only(edit: &FormEdit) -> bool {
        matches!(edit, FormEdit::Form(_))
    }

    fn edit(&mut self, edit: FormEdit) {
        match edit {
            FormEdit::Form(session_editor::Message::ManageCredentials) => {
                self.credentials_requested = true;
            }
            FormEdit::Form(message) => {
                // A row changed: the last check's answer no longer applies.
                self.loop_fixes.clear();
                self.fix_error = None;
                if let Some(task) = self.form.update(message) {
                    self.task = Some(task);
                }
            }
            FormEdit::ConnectDirectly(id) => self.connect_directly(id),
        }
    }

    fn build(&self, base: &K) -> Result<K, Vec<String>> {
        let problems = self.form.problems();
        if !problems.is_empty() {
            return Err(problems);
        }
        let mut profile = base.clone();
        self.form.write(&mut profile);
        Ok(profile)
    }

    fn validator() -> &'static dyn ProfileValidator<K> {
        &ProtocolProfileValidator
    }

    fn is_dirty(&self) -> bool {
        self.form.is_dirty()
    }

    fn mark_saved(&mut self, saved: &K) {
        self.opened = saved.clone();
        let scripts = self.form.save_scripts();
        let mut form = self.form_of(saved);
        form.keep_view_of(&self.form);
        if let Err(reason) = scripts {
            // What was typed stays, to be saved again.
            form.take_scripts_of(&mut self.form);
            self.fix_error = Some(reason);
        }
        self.form = form;
        self.loop_fixes.clear();
    }

    fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
        self.form.set_credentials(credentials.to_vec());
        self.credentials = credentials;
    }

    fn check_save(&mut self, previous: Option<&K>, next: &K) -> Gate {
        let Some(setup) = self.setup.clone() else {
            return Gate::Pass;
        };
        let layer = next.layer();
        let before = previous.map(EditedKind::layer);
        let locked = changed_locked_overrides(setup.policy.locks(), before.as_ref(), &layer);
        if !locked.is_empty() {
            return Gate::Refuse(
                locked
                    .into_iter()
                    .map(strings::editor_locked_change)
                    .collect(),
            );
        }
        if let Gate::Refuse(lines) = self.check_loop(&setup, ConnectChange::Profile(&layer)) {
            return Gate::Refuse(lines);
        }
        let Some(previous) = previous else {
            // Nothing uses a profile that is not saved yet.
            return Gate::Pass;
        };
        let reached: Vec<RiskUnit> = RiskUnit::ALL
            .into_iter()
            .filter(|unit| {
                unit.differs(previous, next)
                    && self.census.inheriting(&[*unit], self.is_default) > 0
            })
            .collect();
        match self.census.inheriting(&reached, self.is_default) {
            0 => Gate::Pass,
            inheriting => Gate::Ask(strings::protocol_profile_save_question(
                &reached, inheriting,
            )),
        }
    }

    fn check_default(&mut self, profile: &K, make: bool) -> Gate {
        // Removing the default only makes sessions fall back to the built-in values.
        let Some(setup) = self.setup.clone().filter(|_| make) else {
            return Gate::Pass;
        };
        self.check_loop(
            &setup,
            ConnectChange::Default {
                protocol: K::PROTOCOL,
                profile: Some(profile.profile_id()),
            },
        )
    }

    fn delete_note(users: usize, is_default: bool) -> Option<String> {
        Some(strings::protocol_profile_delete_note(users, is_default))
    }

    fn question(&self) -> Option<Popup<'_, FormEdit>> {
        self.form
            .question(QUESTION_POPUP)
            .map(|popup| popup.map(FormEdit::Form))
    }

    fn cancel_question(&self) -> Option<FormEdit> {
        self.form.cancel_question().map(FormEdit::Form)
    }

    fn clear_search(&self) -> Option<FormEdit> {
        self.form.clear_search_message().map(FormEdit::Form)
    }

    fn view(&self) -> Element<'_, FormEdit> {
        column![self.view_banner(), self.form.view().map(FormEdit::Form)]
            .spacing(style::SPACE_MD)
            .into()
    }
}

/// Hands the open editor of `pane` the setup and its state, and takes what the shell wrote.
fn attach<K: EditedKind>(
    pane: &mut Pane<ProtocolEditor<K>>,
    setup: &Arc<Setup>,
) -> Vec<ProtocolChange> {
    let shell = &mut pane.shell;
    let default = shell.default_id();
    let is_new = shell.is_new();
    let current = shell.current_id();
    if let Some(editor) = shell.editor_mut() {
        editor.attach(setup, default.is_some() && default == current, is_new);
    }
    shell
        .take_changes()
        .into_iter()
        .map(|change| ProtocolChange {
            protocol: K::PROTOCOL,
            change,
        })
        .collect()
}

/// Whether the open editor of `pane` asked for the credential manager.
fn credential_request<K: EditedKind>(pane: &mut Pane<ProtocolEditor<K>>) -> bool {
    pane.shell
        .editor_mut()
        .is_some_and(ProtocolEditor::take_credential_request)
}

/// The work the open editor of `pane` asked for, as a task whose answer is `wrap`ped.
fn editor_task<K: EditedKind>(
    pane: &mut Pane<ProtocolEditor<K>>,
    wrap: fn(MessageOf<ProtocolEditor<K>>) -> ProtocolMessage,
) -> Task<ProtocolMessage> {
    match pane.shell.editor_mut().and_then(ProtocolEditor::take_task) {
        Some(task) => ProfileForm::run(task)
            .map(move |message| wrap(ShellMessage::Edit(FormEdit::Form(message)))),
        None => Task::none(),
    }
}

/// Declares the protocol profile kinds of the tab: each line is a kind's message variant, its
/// profile type and its protocol. It generates [`ProtocolMessage`] and [`Panes`], the shell of
/// the chosen kind.
macro_rules! protocol_panes {
    ($($variant:ident: $kind:ty => $protocol:ident),+ $(,)?) => {
        /// Messages of the Protocols tab.
        #[derive(Clone, Debug)]
        pub enum ProtocolMessage {
            /// The protocol selector (asks first when the open profile has unsaved changes).
            Protocol(ProfileProtocol),
            /// The monitors and smart card readers found for the RDP profiles.
            Host(Arc<HostChoices>),
            /// The profile stores the pickers offer were read.
            Setup(SetupRead),
            $($variant(MessageOf<ProtocolEditor<$kind>>),)+
        }

        /// The shell of the chosen protocol's kind, with its stores.
        enum Panes {
            $($variant(Box<Pane<ProtocolEditor<$kind>>>),)+
        }

        impl Panes {
            fn open(protocol: ProfileProtocol, data_root: &Path, offers: &PaneOffers) -> io::Result<Self> {
                Ok(match protocol {
                    $(ProfileProtocol::$protocol => Self::$variant(Box::new(
                        <Pane<ProtocolEditor<$kind>> as TabPane>::open(data_root, offers)?,
                    )),)+
                })
            }

            fn protocol(&self) -> ProfileProtocol {
                match self {
                    $(Self::$variant(_) => ProfileProtocol::$protocol,)+
                }
            }

            fn attach(&mut self, setup: &Arc<Setup>) -> Vec<ProtocolChange> {
                match self {
                    $(Self::$variant(pane) => attach(pane, setup),)+
                }
            }

            fn show_host(&mut self, choices: &Arc<HostChoices>) {
                match self {
                    $(Self::$variant(pane) => {
                        if let Some(editor) = pane.shell.editor_mut() {
                            editor.show_host(choices);
                        }
                    })+
                }
            }

            fn reload(&mut self, setup: &Arc<Setup>) {
                match self {
                    $(Self::$variant(pane) => {
                        if let Some(editor) = pane.shell.editor_mut() {
                            editor.reload(setup);
                        }
                    })+
                }
            }

            fn set_scripts(&mut self, scripts: Option<Arc<[String]>>) {
                match self {
                    $(Self::$variant(pane) => TabPane::set_scripts(pane.as_mut(), scripts),)+
                }
            }

            fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
                match self {
                    $(Self::$variant(pane) => TabPane::set_credentials(pane.as_mut(), credentials),)+
                }
            }

            fn take_focus(&mut self) -> Option<Id> {
                match self {
                    $(Self::$variant(pane) => TabPane::take_focus(pane.as_mut()),)+
                }
            }

            fn take_list_split(&mut self) -> Option<f32> {
                match self {
                    $(Self::$variant(pane) => TabPane::take_list_split(pane.as_mut()),)+
                }
            }

            fn take_credential_request(&mut self) -> bool {
                match self {
                    $(Self::$variant(pane) => credential_request(pane),)+
                }
            }

            fn task(&mut self) -> Task<ProtocolMessage> {
                match self {
                    $(Self::$variant(pane) => editor_task(pane, ProtocolMessage::$variant),)+
                }
            }

            fn view(&self) -> Element<'_, ProtocolMessage> {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::view(pane.as_ref()).map(ProtocolMessage::$variant)
                    })+
                }
            }

            fn question(&self) -> Option<Popup<'_, ProtocolMessage>> {
                match self {
                    $(Self::$variant(pane) => TabPane::question(pane.as_ref())
                        .map(|popup| popup.map(ProtocolMessage::$variant)),)+
                }
            }

            /// Applies `message` if it is for this kind (a late message of another is dropped).
            fn update(&mut self, message: ProtocolMessage) -> Outcome {
                match (self, message) {
                    $((Self::$variant(pane), ProtocolMessage::$variant(message)) => {
                        TabPane::update(pane.as_mut(), message)
                    })+
                    _ => Outcome::Stay,
                }
            }

            fn request_leave(&mut self) -> Outcome {
                match self {
                    $(Self::$variant(pane) => TabPane::request_leave(pane.as_mut()),)+
                }
            }

            fn is_dirty(&self) -> bool {
                match self {
                    $(Self::$variant(pane) => TabPane::is_dirty(pane.as_ref()),)+
                }
            }

            fn is_confirming(&self) -> bool {
                match self {
                    $(Self::$variant(pane) => TabPane::is_confirming(pane.as_ref()),)+
                }
            }

            fn escape_message(&self) -> Option<ProtocolMessage> {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::escape_message(pane.as_ref()).map(ProtocolMessage::$variant)
                    })+
                }
            }

            fn default_message(&self) -> Option<ProtocolMessage> {
                match self {
                    $(Self::$variant(pane) => {
                        TabPane::default_message(pane.as_ref()).map(ProtocolMessage::$variant)
                    })+
                }
            }

            fn is_discard(message: &ProtocolMessage) -> bool {
                match message {
                    $(ProtocolMessage::$variant(message) => {
                        <Pane<ProtocolEditor<$kind>> as TabPane>::is_discard(message)
                    })+
                    ProtocolMessage::Protocol(_)
                    | ProtocolMessage::Host(_)
                    | ProtocolMessage::Setup(_) => false,
                }
            }
        }
    };
}

protocol_panes! {
    Ssh: SshProtocolProfile => Ssh,
    Sftp: SftpProtocolProfile => Sftp,
    Scp: ScpProtocolProfile => Scp,
    Telnet: TelnetProtocolProfile => Telnet,
    Serial: SerialProtocolProfile => Serial,
    Rdp: RdpProtocolProfile => Rdp,
    Vnc: VncProtocolProfile => Vnc,
    Ftp: FtpProtocolProfile => Ftp,
    LocalShell: LocalShellProtocolProfile => LocalShell,
}

/// A protocol in the selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProtocolChoice(ProfileProtocol);

impl std::fmt::Display for ProtocolChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(strings::profile_protocol_label(self.0))
    }
}

/// The Protocols tab: the protocol selector and the shell of the chosen protocol's kind.
pub struct ProtocolPane {
    pane: Panes,
    /// The protocol picked while the open profile had unsaved changes; shown once they are
    /// discarded.
    pending: Option<ProfileProtocol>,
    setup: Arc<Setup>,
    data_root: PathBuf,
    /// What a kind opened later gets.
    offers: PaneOffers,
    /// What the shells wrote since the last [`Self::take_changes`].
    changes: Vec<ProtocolChange>,
    /// Why the protocol picked last could not be shown.
    error: Option<String>,
    probe: HostProbe,
    /// The monitors and readers were asked for.
    hosts_asked: bool,
    /// What the monitors and readers listing found, once it did.
    hosts: Option<Arc<HostChoices>>,
    setup_state: SetupState,
}

/// Where reading the profile stores for the pickers stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupState {
    /// Not asked for yet: the tab asks on its first task.
    Unread,
    Reading,
    Done,
}

impl ProtocolPane {
    /// Reads the profile stores the pickers offer, once, off the UI thread.
    fn read_setup(&mut self) -> Task<ProtocolMessage> {
        if self.setup_state != SetupState::Unread {
            return Task::none();
        }
        self.setup_state = SetupState::Reading;
        let policy = self.setup.policy.clone();
        Task::perform(
            Setup::read_blocking(self.data_root.clone(), policy),
            ProtocolMessage::Setup,
        )
    }

    /// Answers the read of the stores the way the task does, on the calling thread.
    #[cfg(test)]
    pub(crate) fn read_now(&mut self) {
        let read =
            Setup::read(&self.data_root, self.setup.policy.clone()).map_err(|e| e.to_string());
        self.setup_read(&SetupRead(Arc::new(read)));
    }

    /// Hands the editors what the stores read, keeping what they hold; a failed read is shown.
    fn setup_read(&mut self, read: &SetupRead) {
        self.setup_state = SetupState::Done;
        match read.0.as_ref() {
            Ok(read) => {
                let mut setup = read.clone();
                setup
                    .context
                    .scripts
                    .clone_from(&self.offers.scoped_scripts);
                setup.context.vault_unopened = self.offers.vault_unopened;
                if let Some(choices) = &self.hosts {
                    setup.context.set_host(choices);
                }
                self.setup = Arc::new(setup);
                self.pane.reload(&self.setup);
            }
            Err(reason) => self.error = Some(strings::profile_store_unavailable(reason)),
        }
        self.after_message();
    }

    /// Lists the monitors and smart card readers, once, when the RDP profiles are shown; no
    /// other protocol asks the PC/SC service.
    fn list_hosts(&mut self) -> Task<ProtocolMessage> {
        if self.hosts_asked || self.protocol() != ProfileProtocol::Rdp {
            return Task::none();
        }
        self.hosts_asked = true;
        Task::perform(self.probe.clone().list(), ProtocolMessage::Host)
    }

    /// Hands the editors the monitors and readers found.
    fn host_listed(&mut self, choices: &Arc<HostChoices>) {
        self.hosts = Some(Arc::clone(choices));
        Arc::make_mut(&mut self.setup).context.set_host(choices);
        self.pane.show_host(choices);
        self.after_message();
    }

    /// Whether the open profile asked for the credential manager since the last call.
    pub fn take_credential_request(&mut self) -> bool {
        self.pane.take_credential_request()
    }

    /// What the shells wrote since the last call, oldest first.
    pub fn take_changes(&mut self) -> Vec<ProtocolChange> {
        std::mem::take(&mut self.changes)
    }

    /// The protocol shown.
    pub fn protocol(&self) -> ProfileProtocol {
        self.pane.protocol()
    }

    fn after_message(&mut self) {
        let changes = self.pane.attach(&self.setup);
        self.changes.extend(changes);
    }

    /// Shows `protocol`, asking first when the open profile has unsaved changes.
    fn select(&mut self, protocol: ProfileProtocol) {
        if protocol == self.pane.protocol() {
            self.pending = None;
            return;
        }
        self.pending = Some(protocol);
        if self.pane.request_leave() == Outcome::Leave {
            self.pending = None;
            self.switch(protocol);
        }
    }

    fn switch(&mut self, protocol: ProfileProtocol) {
        match Panes::open(protocol, &self.data_root, &self.offers) {
            Ok(pane) => {
                self.pane = pane;
                self.error = None;
            }
            Err(err) => self.error = Some(strings::profile_store_unavailable(&err.to_string())),
        }
        self.after_message();
    }

    fn selector(&self) -> Element<'_, ProtocolMessage> {
        let choices: Vec<ProtocolChoice> = ProfileProtocol::ALL.map(ProtocolChoice).to_vec();
        let mut content = column![
            row![
                text(strings::PROTOCOL_PROFILE_SELECTOR),
                key_select(choices, Some(ProtocolChoice(self.protocol())), |choice| {
                    ProtocolMessage::Protocol(choice.0)
                })
                .width(SELECTOR_WIDTH),
            ]
            .spacing(style::SPACE_MD)
            .align_y(iced::Alignment::Center),
        ]
        .spacing(style::SPACE_XS);
        if self.setup_state != SetupState::Done && self.error.is_none() {
            content = content.push(text(strings::EDITOR_LOADING));
        }
        if let Some(error) = &self.error {
            content = content.push(text(error.clone()).style(text::danger));
        }
        content.into()
    }

    #[cfg(test)]
    fn pane(&self) -> &Panes {
        &self.pane
    }
}

impl TabPane for ProtocolPane {
    type Message = ProtocolMessage;

    fn open(data_root: &Path, offers: &PaneOffers) -> io::Result<Self> {
        let mut unread = Setup::unread(data_root, offers.policy.clone());
        unread.context.scripts.clone_from(&offers.scoped_scripts);
        unread.context.vault_unopened = offers.vault_unopened;
        let setup = Arc::new(unread);
        let pane = Panes::open(ProfileProtocol::Ssh, data_root, offers)?;
        Ok(Self {
            pane,
            pending: None,
            setup,
            data_root: data_root.to_owned(),
            offers: offers.clone(),
            changes: Vec::new(),
            error: None,
            probe: HostProbe::default(),
            hosts_asked: false,
            hosts: None,
            setup_state: SetupState::Unread,
        })
    }

    fn set_scripts(&mut self, scripts: Option<Arc<[String]>>) {
        self.offers.scripts.clone_from(&scripts);
        self.pane.set_scripts(scripts);
    }

    fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
        self.offers.credentials = Arc::clone(&credentials);
        self.pane.set_credentials(credentials);
    }

    fn take_focus(&mut self) -> Option<Id> {
        self.pane.take_focus()
    }

    fn task(
        &mut self,
        _picker: &dyn FilePicker,
        _parent: Option<window::Id>,
    ) -> Task<ProtocolMessage> {
        Task::batch([self.pane.task(), self.read_setup(), self.list_hosts()])
    }

    fn take_stored_change(&mut self) -> bool {
        !self.changes.is_empty()
    }

    fn take_list_split(&mut self) -> Option<f32> {
        let share = self.pane.take_list_split()?;
        self.offers.list_split = Some(share);
        Some(share)
    }

    fn view(&self) -> Element<'_, ProtocolMessage> {
        column![self.selector(), self.pane.view()]
            .spacing(style::SPACE_MD)
            .height(Length::Fill)
            .into()
    }

    fn question(&self) -> Option<Popup<'_, ProtocolMessage>> {
        self.pane.question()
    }

    fn update(&mut self, message: ProtocolMessage) -> Outcome {
        if let ProtocolMessage::Protocol(protocol) = message {
            self.select(protocol);
            return Outcome::Stay;
        }
        if let ProtocolMessage::Host(choices) = &message {
            self.host_listed(choices);
            return Outcome::Stay;
        }
        if let ProtocolMessage::Setup(read) = &message {
            self.setup_read(read);
            return Outcome::Stay;
        }
        if !Panes::is_discard(&message) {
            // Any other answer (keep editing, another list click) drops the protocol switch.
            self.pending = None;
        }
        let outcome = self.pane.update(message);
        self.after_message();
        match (outcome, self.pending.take()) {
            (Outcome::Leave, Some(protocol)) => {
                self.switch(protocol);
                Outcome::Stay
            }
            (Outcome::Leave, None) => Outcome::Leave,
            (Outcome::Stay, pending) => {
                self.pending = pending;
                Outcome::Stay
            }
        }
    }

    fn request_leave(&mut self) -> Outcome {
        self.pending = None;
        self.pane.request_leave()
    }

    fn is_dirty(&self) -> bool {
        self.pane.is_dirty()
    }

    fn is_confirming(&self) -> bool {
        self.pane.is_confirming()
    }

    fn escape_message(&self) -> Option<ProtocolMessage> {
        self.pane.escape_message()
    }

    fn default_message(&self) -> Option<ProtocolMessage> {
        self.pane.default_message()
    }

    fn is_discard(message: &ProtocolMessage) -> bool {
        Panes::is_discard(message)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod host_tests;

#[cfg(test)]
mod load_tests;
