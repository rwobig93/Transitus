//! The Forwarding group of the SSH tab: port forwards, agent forwarding and the X11 mode.
//!
//! [`ForwardingForm`] is the draft of `SshSessionConfig::options.forwards`, `agent_forwarding`
//! and `x11`. Ports and addresses are kept as typed text so a half-typed value survives until
//! it is fixed; [`PortForwardSpec::validate`] decides what a row may store. Saving writes only
//! these three options, so the algorithm override, Kerberos delegation and smart card choice of
//! the stored config stay as they are. Choosing a mode here stores nothing beyond the choice:
//! the trusted X11 confirmation happens when a connection uses it.
//!
//! Each of the three is a unit the session may leave to its protocol profile. The forwards are
//! one unit, the whole list: while the session has none its row shows the inherited list
//! read-only, "Override" copies it into a list of the session's own, and "Reset to inherited"
//! drops that list again. An empty list of its own is "explicitly no forwards".

use std::net::IpAddr;

use iced::widget::{column, container, row, space, text};
use iced::{Element, Length};
use transitus_core::model::{
    CredentialRef, PortForwardSpec, SpecError, SshExtrasSettings, SshSessionOptions, X11Mode,
    X11Settings,
};
use transitus_core::profiles::protocol::FieldSource;

use super::Message;
use super::fields::{Choice, FieldView, ROW_GAP, UnitState, check_line, choice_list, note};
use super::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError};
use super::general::credential_choices;
use super::inherit::Inherited;
use super::protocol_tabs::{ProtocolEdit, SshEdit};
use super::store::EditorContext;
use super::unit::{Unit, UnitRows};
use crate::session_lock::CredentialName;
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::ui::ButtonKind;

pub use crate::session::forwards::MAX_FORWARDS;

/// The kinds of port forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

impl ForwardKind {
    const ALL: [Self; 3] = [Self::Local, Self::Remote, Self::Dynamic];

    /// The listen address a new forward of this kind starts with.
    const fn default_bind(self) -> &'static str {
        match self {
            Self::Remote => "localhost",
            Self::Local | Self::Dynamic => "127.0.0.1",
        }
    }

    /// Whether the forward connects onward to a host and port (a dynamic one does not).
    const fn has_target(self) -> bool {
        !matches!(self, Self::Dynamic)
    }
}

/// What is wrong with one forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardProblem {
    BindAddress,
    BindPort,
    TargetHost,
    TargetPort,
    /// The listen address is reachable from other machines and that is not allowed.
    NeedsAllow,
    /// The listen address is reachable from other machines and the administrator forbids that.
    NonLoopbackForbidden,
    /// An earlier forward listens on the same address and port.
    Duplicate,
}

/// A problem and the (zero-based) row it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowError {
    pub row: usize,
    pub problem: ForwardProblem,
}

/// One forward as typed. The listen side is the bind address of a local or dynamic forward and
/// the server-side address of a remote one; the target is where connections go.
#[derive(Clone, Debug, PartialEq)]
pub struct ForwardRow {
    pub kind: ForwardKind,
    pub bind_addr: String,
    pub bind_port: String,
    pub target_host: String,
    pub target_port: String,
    pub allow_non_loopback: bool,
    pub socks_auth: bool,
    /// The vault password entry behind the SOCKS login; kept while the option is off so turning
    /// it back on finds it, written only while the option is on.
    pub credential: Option<CredentialRef>,
}

impl ForwardRow {
    pub fn new(kind: ForwardKind) -> Self {
        Self {
            kind,
            bind_addr: kind.default_bind().to_owned(),
            bind_port: String::new(),
            target_host: String::new(),
            target_port: String::new(),
            allow_non_loopback: false,
            socks_auth: false,
            credential: None,
        }
    }

    /// The typed addresses and ports, for the field search.
    fn searchable(&self) -> String {
        format!(
            "{} {} {} {}",
            self.bind_addr, self.bind_port, self.target_host, self.target_port
        )
    }

    fn from_spec(spec: &PortForwardSpec) -> Self {
        let port = |port: u16| {
            if port == 0 {
                String::new()
            } else {
                port.to_string()
            }
        };
        match spec {
            PortForwardSpec::Local {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
                allow_non_loopback_bind,
            } => Self {
                kind: ForwardKind::Local,
                bind_addr: bind_addr.clone(),
                bind_port: port(*bind_port),
                target_host: remote_host.clone(),
                target_port: port(*remote_port),
                allow_non_loopback: *allow_non_loopback_bind,
                socks_auth: false,
                credential: None,
            },
            PortForwardSpec::Remote {
                remote_bind_addr,
                remote_bind_port,
                local_host,
                local_port,
                allow_non_loopback_bind,
            } => Self {
                kind: ForwardKind::Remote,
                bind_addr: remote_bind_addr.clone(),
                bind_port: port(*remote_bind_port),
                target_host: local_host.clone(),
                target_port: port(*local_port),
                allow_non_loopback: *allow_non_loopback_bind,
                socks_auth: false,
                credential: None,
            },
            PortForwardSpec::Dynamic {
                bind_addr,
                bind_port,
                allow_non_loopback_bind,
                socks_auth_required,
                credential,
            } => Self {
                bind_addr: bind_addr.clone(),
                bind_port: port(*bind_port),
                allow_non_loopback: *allow_non_loopback_bind,
                socks_auth: *socks_auth_required,
                credential: *credential,
                ..Self::new(ForwardKind::Dynamic)
            },
        }
    }

    /// Whether the listen address is reachable beyond this machine (or, for a remote forward,
    /// beyond the server's loopback). An empty remote address means every interface.
    pub fn exposed(&self) -> bool {
        PortForwardSpec::bind_is_exposed(&self.bind_addr, self.kind == ForwardKind::Remote)
    }

    /// The forward to store, or the first thing wrong with the row.
    pub fn spec(&self) -> Result<PortForwardSpec, ForwardProblem> {
        let bind_port = match self.bind_port.trim() {
            "" => 0,
            text => text.parse().map_err(|_| ForwardProblem::BindPort)?,
        };
        let bind_addr = self.bind_addr.trim().to_owned();
        let target_host = self.target_host.trim().to_owned();
        let target_port = self.target_port.trim().parse().unwrap_or(0);
        let allow = self.allow_non_loopback;
        let spec = match self.kind {
            ForwardKind::Local => PortForwardSpec::Local {
                bind_addr,
                bind_port,
                remote_host: target_host,
                remote_port: target_port,
                allow_non_loopback_bind: allow,
            },
            ForwardKind::Remote => PortForwardSpec::Remote {
                remote_bind_addr: bind_addr,
                remote_bind_port: bind_port,
                local_host: target_host,
                local_port: target_port,
                allow_non_loopback_bind: allow,
            },
            ForwardKind::Dynamic => PortForwardSpec::Dynamic {
                bind_addr,
                bind_port,
                allow_non_loopback_bind: allow,
                socks_auth_required: self.socks_auth,
                credential: self.credential.filter(|_| self.socks_auth),
            },
        };
        spec.validate().map_err(|error| match error {
            SpecError::Address(_) => ForwardProblem::BindAddress,
            SpecError::Host(_) => ForwardProblem::TargetHost,
            SpecError::Port(_) => ForwardProblem::TargetPort,
        })?;
        if self.exposed() && !allow {
            return Err(ForwardProblem::NeedsAllow);
        }
        Ok(spec)
    }

    /// The forward to start, or the first thing wrong with the row; `loopback_only` is the
    /// administrator's ban on listening beyond this machine.
    pub fn check(&self, loopback_only: bool) -> Result<PortForwardSpec, ForwardProblem> {
        if loopback_only && self.exposed() {
            return Err(ForwardProblem::NonLoopbackForbidden);
        }
        self.spec()
    }

    pub fn apply(&mut self, edit: RowEdit) {
        match edit {
            RowEdit::Kind(kind) => self.set_kind(kind),
            RowEdit::BindAddr(value) => self.bind_addr = value,
            RowEdit::BindPort(value) => self.bind_port = value,
            RowEdit::TargetHost(value) => self.target_host = value,
            RowEdit::TargetPort(value) => self.target_port = value,
            RowEdit::AllowNonLoopback(on) => self.allow_non_loopback = on,
            RowEdit::SocksAuth(on) => self.socks_auth = on,
            RowEdit::SocksCredential(credential) => self.credential = credential,
        }
    }

    fn set_kind(&mut self, kind: ForwardKind) {
        if self.bind_addr.trim() == self.kind.default_bind() {
            self.bind_addr = kind.default_bind().to_owned();
        }
        self.kind = kind;
    }
}

/// Where a spec listens: which side, the address and the port.
fn listener(spec: &PortForwardSpec) -> (bool, &str, u16) {
    match spec {
        PortForwardSpec::Local {
            bind_addr,
            bind_port,
            ..
        }
        | PortForwardSpec::Dynamic {
            bind_addr,
            bind_port,
            ..
        } => (false, bind_addr, *bind_port),
        PortForwardSpec::Remote {
            remote_bind_addr,
            remote_bind_port,
            ..
        } => (true, remote_bind_addr, *remote_bind_port),
    }
}

/// Whether two specs would listen on the same address and port. Port 0 picks a free port, so
/// it never collides; a wildcard address collides with every address on its port.
fn collide(a: &PortForwardSpec, b: &PortForwardSpec) -> bool {
    let (side_a, addr_a, port_a) = listener(a);
    let (side_b, addr_b, port_b) = listener(b);
    let wildcard =
        |addr: &str| addr.is_empty() || addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified());
    let same_address = match (addr_a.parse::<IpAddr>(), addr_b.parse::<IpAddr>()) {
        (Ok(ip_a), Ok(ip_b)) => ip_a == ip_b,
        _ => addr_a.eq_ignore_ascii_case(addr_b),
    };
    side_a == side_b
        && port_a != 0
        && port_a == port_b
        && (same_address || wildcard(addr_a) || wildcard(addr_b))
}

/// The X11 choice as typed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct X11Draft {
    pub mode: X11Mode,
    pub screen: String,
    pub display: String,
}

impl X11Draft {
    fn from_settings(settings: &X11Settings) -> Self {
        Self {
            mode: settings.mode,
            screen: settings.screen.to_string(),
            display: settings.display_override.clone().unwrap_or_default(),
        }
    }

    /// The settings to store; `None` when the screen is not a number.
    fn settings(&self) -> Option<X11Settings> {
        let screen = match self.screen.trim() {
            "" => 0,
            text => text.parse().ok()?,
        };
        let display = self.display.trim();
        Some(X11Settings {
            mode: self.mode,
            screen,
            display_override: (!display.is_empty()).then(|| display.to_owned()),
        })
    }

    /// The warning to show next to the chosen `mode`.
    pub const fn warning_for(mode: X11Mode) -> Option<&'static str> {
        match mode {
            X11Mode::Trusted => Some(strings::EDITOR_X11_TRUSTED_WARNING),
            X11Mode::Off | X11Mode::Untrusted => None,
        }
    }
}

/// An edit of one forward row.
#[derive(Clone, Debug, PartialEq)]
pub enum RowEdit {
    Kind(ForwardKind),
    BindAddr(String),
    BindPort(String),
    TargetHost(String),
    TargetPort(String),
    AllowNonLoopback(bool),
    SocksAuth(bool),
    SocksCredential(Option<CredentialRef>),
}

/// One edit of the Forwarding group.
#[derive(Clone, Debug, PartialEq)]
pub enum ForwardingEdit {
    /// Adds a forward; an inherited list starts the session's own, empty one first.
    Add,
    Remove(usize),
    Row(usize, RowEdit),
    /// Makes a copy of the inherited list the session's own list, to edit.
    Override(Vec<PortForwardSpec>),
    Agent(bool),
    X11Mode(X11Mode),
    /// Sets the whole X11 unit: an inherited one becomes the session's own with these settings.
    X11Override(X11Settings),
    X11Screen(String),
    X11Display(String),
}

impl ForwardingEdit {
    pub fn field(&self) -> FieldId {
        match self {
            Self::Add | Self::Remove(_) | Self::Row(..) | Self::Override(_) => FieldId::Forwarding,
            Self::Agent(_) => FieldId::AgentForwarding,
            Self::X11Mode(_) | Self::X11Override(_) | Self::X11Screen(_) | Self::X11Display(_) => {
                FieldId::X11
            }
        }
    }
}

/// The draft of a session's forwarding options. Each is a unit the session may leave to its
/// protocol profile (unset); the forwards are one unit, the whole list, so a list set here
/// (an empty one included) replaces the inherited one and nothing is merged.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ForwardingForm {
    /// The session's own forward list; `None` inherits the whole list.
    pub forwards: Option<Vec<ForwardRow>>,
    /// Agent forwarding, an on/off unit like the other flags of the SSH tab.
    pub agent: Unit<bool>,
    pub x11: Option<X11Draft>,
}

impl ForwardingForm {
    pub fn from_options(options: &SshSessionOptions) -> Self {
        Self {
            forwards: options
                .forwards
                .as_ref()
                .map(|forwards| forwards.iter().map(ForwardRow::from_spec).collect()),
            agent: Unit::new(options.agent_forwarding),
            x11: options.x11.as_ref().map(X11Draft::from_settings),
        }
    }

    /// The session's own forwards; none while the list is inherited.
    pub fn rows(&self) -> &[ForwardRow] {
        self.forwards.as_deref().unwrap_or_default()
    }

    pub fn can_add(&self) -> bool {
        self.rows().len() < MAX_FORWARDS
    }

    pub fn edit(&mut self, edit: ForwardingEdit) {
        match edit {
            ForwardingEdit::Add => {
                if self.can_add() {
                    self.forwards
                        .get_or_insert_with(Vec::new)
                        .push(ForwardRow::new(ForwardKind::Local));
                }
            }
            ForwardingEdit::Remove(index) => {
                if let Some(rows) = &mut self.forwards
                    && index < rows.len()
                {
                    rows.remove(index);
                }
            }
            ForwardingEdit::Row(index, edit) => {
                if let Some(row) = self.forwards.as_mut().and_then(|rows| rows.get_mut(index)) {
                    row.apply(edit);
                }
            }
            ForwardingEdit::Override(inherited) => {
                self.forwards = Some(inherited.iter().map(ForwardRow::from_spec).collect());
            }
            ForwardingEdit::Agent(on) => self.agent.set(on),
            ForwardingEdit::X11Mode(mode) => {
                self.x11.get_or_insert_with(X11Draft::default).mode = mode
            }
            ForwardingEdit::X11Override(settings) => {
                self.x11 = Some(X11Draft::from_settings(&settings));
            }
            ForwardingEdit::X11Screen(value) => {
                if let Some(x11) = &mut self.x11 {
                    x11.screen = value;
                }
            }
            ForwardingEdit::X11Display(value) => {
                if let Some(x11) = &mut self.x11 {
                    x11.display = value;
                }
            }
        }
    }

    /// Unsets the unit of `field`, so it inherits.
    pub fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::Forwarding => self.forwards = None,
            FieldId::AgentForwarding => self.agent.reset(),
            FieldId::X11 => self.x11 = None,
            _ => {}
        }
    }

    /// Everything wrong with the forwards, in row order. A row is reported once, with the
    /// first thing wrong with it; a duplicate is reported on the later row. The policy may
    /// forbid forwards that listen beyond loopback.
    pub fn row_errors(&self, policy: &FieldPolicy) -> Vec<RowError> {
        let loopback_only = !policy.allows(FieldId::ForwardBinds);
        let mut errors = Vec::new();
        let mut accepted: Vec<PortForwardSpec> = Vec::new();
        for (row, draft) in self.rows().iter().enumerate() {
            let problem = match draft.check(loopback_only) {
                Err(problem) => Some(problem),
                Ok(spec) if accepted.iter().any(|earlier| collide(earlier, &spec)) => {
                    Some(ForwardProblem::Duplicate)
                }
                Ok(spec) => {
                    accepted.push(spec);
                    None
                }
            };
            errors.extend(problem.map(|problem| RowError { row, problem }));
        }
        errors
    }

    pub fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::Forwarding) {
            errors.extend(
                self.row_errors(policy)
                    .into_iter()
                    .map(|error| FormError::new(FieldId::Forwarding, ErrorKind::Forward(error))),
            );
        }
        if policy.allows(FieldId::X11)
            && self
                .x11
                .as_ref()
                .is_some_and(|x11| x11.settings().is_none())
        {
            errors.push(FormError::new(FieldId::X11, ErrorKind::X11ScreenInvalid));
        }
    }

    /// Writes the editable, valid choices into `options`; the other options stay as they are,
    /// and so does a unit the draft holds as stored.
    pub fn apply(&self, options: &mut SshSessionOptions, policy: &FieldPolicy) {
        let stored = Self::from_options(options);
        if policy.allows(FieldId::Forwarding)
            && self.forwards != stored.forwards
            && self.row_errors(policy).is_empty()
        {
            options.forwards = self
                .forwards
                .as_ref()
                .map(|rows| rows.iter().filter_map(|row| row.spec().ok()).collect());
        }
        if policy.allows(FieldId::AgentForwarding) {
            options.agent_forwarding = self.agent.stored();
        }
        if policy.allows(FieldId::X11) && self.x11 != stored.x11 {
            match &self.x11 {
                None => options.x11 = None,
                Some(draft) => {
                    if let Some(settings) = draft.settings() {
                        options.x11 = Some(settings);
                    }
                }
            }
        }
    }
}

fn message(edit: ForwardingEdit) -> Message {
    Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(edit))))
}

/// The edit of a forward row that `message` (a message of [`forward_view`]) carries.
pub fn row_edit_of(message: Message) -> Option<RowEdit> {
    match message {
        Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(
            ForwardingEdit::Row(_, edit),
        )))) => Some(edit),
        _ => None,
    }
}

/// `inherited`, or `value` from the built-in baseline for a form that resolves no SSH extras.
fn inherited_or<T>(inherited: Option<Inherited<T>>, value: T) -> Inherited<T> {
    inherited.unwrap_or(Inherited {
        value,
        source: FieldSource::BuiltIn,
    })
}

pub fn view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    form: &ForwardingForm,
) -> Element<'a, Message> {
    // The forwards draw their own errors beside the row they belong to.
    let quiet = fields.without_errors();
    let resolution = fields.form.resolution();
    let builtin = SshExtrasSettings::builtin();

    let agent = inherited_or(resolution.agent_forwarding(), builtin.agent_forwarding);
    let agent_row = UnitRows::new(fields).flag(
        FieldId::AgentForwarding,
        strings::EDITOR_AGENT_FORWARDING_CHECK,
        &[strings::EDITOR_AGENT_FORWARDING_NOTE],
        &form.agent,
        &agent,
        strings::on_off_label,
        |on| ProtocolEdit::Ssh(SshEdit::Forwarding(ForwardingEdit::Agent(on))),
    );

    column![
        forwards_row(
            fields,
            &quiet,
            context,
            form,
            inherited_or(resolution.forwards(), builtin.forwards),
        ),
        agent_row,
        x11_view(
            fields,
            &quiet,
            form.x11.as_ref(),
            inherited_or(resolution.x11(), builtin.x11),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

/// The port forwards: while inherited, the inherited list read-only with "Override"; once the
/// session has its own list, that list to edit. A bulk edit always edits a list of its own.
fn forwards_row<'a>(
    fields: &FieldView<'_>,
    quiet: &FieldView<'_>,
    context: &EditorContext,
    form: &ForwardingForm,
    inherited: Inherited<Vec<PortForwardSpec>>,
) -> Element<'a, Message> {
    let (state, shown) = match &form.forwards {
        None => {
            let count = inherited.value.len();
            (
                UnitState::Inherited(strings::editor_inherited_caption(
                    &strings::editor_forward_summary(count),
                    &inherited.source,
                )),
                strings::editor_forwards_inherited(count),
            )
        }
        Some(rows) if rows.is_empty() => (
            UnitState::Set,
            strings::EDITOR_FORWARDS_OVERRIDDEN_NONE.to_owned(),
        ),
        Some(rows) => (
            UnitState::Set,
            format!(
                "{} - {}",
                strings::EDITOR_FORWARDS_OVERRIDDEN,
                strings::editor_forward_summary(rows.len())
            ),
        ),
    };
    let header = shown.clone();
    // The search looks into the forwards themselves, so it is settled here for the whole group.
    let details = match &form.forwards {
        None => inherited
            .value
            .iter()
            .map(strings::editor_forward_line)
            .collect::<Vec<_>>()
            .join(" "),
        Some(rows) => rows
            .iter()
            .map(ForwardRow::searchable)
            .collect::<Vec<_>>()
            .join(" "),
    };
    if quiet.applies(FieldId::Forwarding)
        && !quiet.admits(
            strings::EDITOR_LABEL_FORWARDS,
            &[],
            &format!("{shown} {details}"),
        )
    {
        return space().into();
    }
    let quiet = quiet.unfiltered();
    quiet.unit_row(
        FieldId::Forwarding,
        strings::EDITOR_LABEL_FORWARDS,
        &state,
        shown,
        || {
            if fields.is_bulk() {
                return forwards_view(fields, context, form);
            }
            let body = match &form.forwards {
                None => inherited_view(inherited.value),
                Some(_) => forwards_view(fields, context, form),
            };
            column![text(header).size(style::TEXT_SM), body]
                .spacing(4)
                .into()
        },
    )
}

/// The inherited forwards, one line each, and the button that copies them to edit.
fn inherited_view<'a>(inherited: Vec<PortForwardSpec>) -> Element<'a, Message> {
    let mut list = column![].spacing(4);
    for spec in &inherited {
        list = list.push(note(strings::editor_forward_line(spec)));
    }
    list.push(
        ButtonKind::Secondary
            .button(strings::EDITOR_FORWARDS_OVERRIDE)
            .on_press(message(ForwardingEdit::Override(inherited))),
    )
    .into()
}

fn forwards_view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    form: &ForwardingForm,
) -> Element<'a, Message> {
    let mut list = column![].spacing(10);
    if fields.form.field_state(FieldId::ForwardBinds) == RowState::AdminLocked {
        list = list.push(note(strings::EDITOR_FORWARD_BINDS_LOCKED));
    }
    for (index, draft) in form.rows().iter().enumerate() {
        let problems: Vec<ForwardProblem> = fields
            .errors
            .iter()
            .filter_map(|error| match error.kind {
                ErrorKind::Forward(found) if found.row == index => Some(found.problem),
                _ => None,
            })
            .collect();
        list = list.push(forward_view(
            index,
            &context.credentials,
            context.vault_unopened,
            draft,
            &problems,
            true,
        ));
    }
    let add = ButtonKind::Secondary
        .button(strings::EDITOR_FORWARD_ADD)
        .on_press_maybe(form.can_add().then(|| message(ForwardingEdit::Add)));
    let mut footer = column![add].spacing(4);
    if !form.can_add() {
        footer = footer.push(note(strings::editor_forward_limit(MAX_FORWARDS)));
    }
    list.push(footer).into()
}

/// A forward row to fill in outside a session form (the live forwards window): the same fields
/// and messages as the session editor's rows, without the button that drops the row.
pub fn forward_row_view<'a>(
    credentials: &[CredentialName],
    vault_unopened: bool,
    draft: &ForwardRow,
    problems: &[ForwardProblem],
) -> Element<'a, Option<RowEdit>> {
    forward_view(0, credentials, vault_unopened, draft, problems, false).map(row_edit_of)
}

/// One forward row as a card of fields. `removable` adds the button that drops the row from the
/// list; the live forwards window edits a single row that is not part of a list.
pub fn forward_view<'a>(
    index: usize,
    credentials: &[CredentialName],
    vault_unopened: bool,
    draft: &ForwardRow,
    problems: &[ForwardProblem],
    removable: bool,
) -> Element<'a, Message> {
    let edit = move |edit: RowEdit| message(ForwardingEdit::Row(index, edit));
    let kind = draft.kind;
    let kinds = ForwardKind::ALL
        .map(|value| Choice {
            value,
            label: strings::forward_kind_label(value).to_owned(),
        })
        .to_vec();
    let (listen, target) = match kind {
        ForwardKind::Remote => (
            strings::EDITOR_FORWARD_LISTEN_REMOTE,
            strings::EDITOR_FORWARD_TARGET_REMOTE,
        ),
        ForwardKind::Local | ForwardKind::Dynamic => (
            strings::EDITOR_FORWARD_LISTEN_LOCAL,
            strings::EDITOR_FORWARD_TARGET_LOCAL,
        ),
    };

    let mut block = column![
        choice_list(kinds, Some(&kind), move |value| edit(RowEdit::Kind(value))),
        text(listen).size(style::TEXT_SM),
        row![
            style::text_field(
                strings::EDITOR_FORWARD_ADDRESS_PLACEHOLDER,
                &draft.bind_addr
            )
            .on_input(move |value| edit(RowEdit::BindAddr(value))),
            style::text_field(
                strings::EDITOR_FORWARD_LISTEN_PORT_PLACEHOLDER,
                &draft.bind_port
            )
            .on_input(move |value| edit(RowEdit::BindPort(value)))
            .width(170),
        ]
        .spacing(8),
    ]
    .spacing(4);
    if kind.has_target() {
        block = block.push(text(target).size(style::TEXT_SM)).push(
            row![
                style::text_field(strings::EDITOR_FORWARD_HOST_PLACEHOLDER, &draft.target_host)
                    .on_input(move |value| edit(RowEdit::TargetHost(value))),
                style::text_field(
                    strings::EDITOR_FORWARD_TARGET_PORT_PLACEHOLDER,
                    &draft.target_port
                )
                .on_input(move |value| edit(RowEdit::TargetPort(value)))
                .width(110),
            ]
            .spacing(8),
        );
    }
    block = block.push(check_line(
        strings::EDITOR_FORWARD_ALLOW_OTHERS,
        draft.allow_non_loopback,
        move |on| edit(RowEdit::AllowNonLoopback(on)),
    ));
    if draft.exposed() {
        block = block.push(text(strings::EDITOR_FORWARD_EXPOSED).style(text::danger));
    }
    if kind == ForwardKind::Dynamic {
        block = block.push(check_line(
            strings::EDITOR_FORWARD_SOCKS_AUTH,
            draft.socks_auth,
            move |on| edit(RowEdit::SocksAuth(on)),
        ));
        if draft.socks_auth {
            block = block
                .push(text(strings::EDITOR_FORWARD_SOCKS_CREDENTIAL).size(style::TEXT_SM))
                .push(choice_list(
                    credential_choices(credentials, draft.credential, vault_unopened),
                    Some(&draft.credential),
                    move |value| edit(RowEdit::SocksCredential(value)),
                ))
                .push(note(strings::EDITOR_FORWARD_SOCKS_CREDENTIAL_NOTE));
        }
    }
    for problem in problems {
        block = block.push(
            text(strings::forward_problem(*problem))
                .size(style::TEXT_SM)
                .style(text::danger),
        );
    }
    if removable {
        block = block.push(
            ButtonKind::Secondary
                .button(strings::EDITOR_FORWARD_REMOVE)
                .on_press(message(ForwardingEdit::Remove(index))),
        );
    }
    container(block)
        .padding(8)
        .width(Length::Fill)
        .style(style::card)
        .into()
}

/// The X11 mode and, for a mode the session sets that is not off, its screen and X server. An
/// inherited mode shows where it comes from; choosing a mode starts the session's own unit from
/// the inherited settings.
fn x11_view<'a>(
    fields: &FieldView<'_>,
    quiet: &FieldView<'_>,
    x11: Option<&X11Draft>,
    inherited: Inherited<X11Settings>,
) -> Element<'a, Message> {
    let set = x11.is_some();
    let mode = x11.map_or(inherited.value.mode, |draft| draft.mode);
    let modes = [X11Mode::Off, X11Mode::Untrusted, X11Mode::Trusted]
        .map(|value| Choice {
            value,
            label: strings::x11_mode_label(value).to_owned(),
        })
        .to_vec();
    let unit = UnitState::new(set, || {
        strings::editor_inherited_caption(
            strings::x11_mode_label(inherited.value.mode),
            &inherited.source,
        )
    });
    let start = inherited.value;
    let mut content = column![quiet.unit_row(
        FieldId::X11,
        strings::EDITOR_LABEL_X11,
        &unit,
        strings::x11_mode_label(mode).to_owned(),
        move || quiet.choice(FieldId::X11, modes, Some(&mode), move |value| {
            if set {
                message(ForwardingEdit::X11Mode(value))
            } else {
                message(ForwardingEdit::X11Override(X11Settings {
                    mode: value,
                    ..start.clone()
                }))
            }
        }),
    )]
    .spacing(ROW_GAP);
    let shown = !fields.unchanged(FieldId::X11);
    if shown
        && quiet.row_shown()
        && let Some(warning) = X11Draft::warning_for(mode)
    {
        content = content.push(text(warning).style(text::danger));
    }
    if shown
        && let Some(x11) = x11
        && mode != X11Mode::Off
    {
        let (fields, quiet) = (fields.dependent(), quiet.dependent());
        let (screen, display) = (x11.screen.clone(), x11.display.clone());
        content = content
            .push(fields.row(
                FieldId::X11,
                strings::EDITOR_LABEL_X11_SCREEN,
                screen.clone(),
                move || {
                    style::text_field(strings::EDITOR_X11_SCREEN_PLACEHOLDER, &screen)
                        .on_input(|value| message(ForwardingEdit::X11Screen(value)))
                        .into()
                },
            ))
            .push(quiet.noted_row(
                FieldId::X11,
                strings::EDITOR_LABEL_X11_DISPLAY,
                display.clone(),
                &[strings::EDITOR_X11_DISPLAY_HINT],
                move || {
                    style::text_field(strings::EDITOR_X11_DISPLAY_PLACEHOLDER, &display)
                        .on_input(|value| message(ForwardingEdit::X11Display(value)))
                        .into()
                },
            ));
    }
    content.into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        FolderId, InlineAlgorithms, ProtocolConfig, Session, SessionId, SessionLogging,
        SshSessionConfig, TerminalSettings,
    };

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::dialogs::session_editor::form::SessionForm;

    fn local(bind_addr: &str, bind_port: u16, host: &str, port: u16) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: bind_addr.into(),
            bind_port,
            remote_host: host.into(),
            remote_port: port,
            allow_non_loopback_bind: false,
        }
    }

    fn populated() -> SshSessionOptions {
        SshSessionOptions {
            forwards: Some(vec![
                local("127.0.0.1", 15432, "db.internal", 5432),
                PortForwardSpec::Local {
                    bind_addr: "0.0.0.0".into(),
                    bind_port: 0,
                    remote_host: "web".into(),
                    remote_port: 80,
                    allow_non_loopback_bind: true,
                },
                PortForwardSpec::Remote {
                    remote_bind_addr: String::new(),
                    remote_bind_port: 8080,
                    local_host: "localhost".into(),
                    local_port: 3000,
                    allow_non_loopback_bind: true,
                },
                PortForwardSpec::Dynamic {
                    bind_addr: "::1".into(),
                    bind_port: 1080,
                    allow_non_loopback_bind: false,
                    socks_auth_required: true,
                    credential: Some(CredentialRef::random()),
                },
            ]),
            agent_forwarding: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Trusted,
                screen: 2,
                display_override: Some("localhost:0".into()),
            }),
            ..Default::default()
        }
    }

    fn form_with(rows: &[ForwardRow]) -> ForwardingForm {
        ForwardingForm {
            forwards: Some(rows.to_vec()),
            ..Default::default()
        }
    }

    fn filled(kind: ForwardKind) -> ForwardRow {
        ForwardRow {
            target_host: "db".into(),
            target_port: "5432".into(),
            ..ForwardRow::new(kind)
        }
    }

    fn problems(form: &ForwardingForm) -> Vec<(usize, ForwardProblem)> {
        form.row_errors(&FieldPolicy::default())
            .into_iter()
            .map(|error| (error.row, error.problem))
            .collect()
    }

    #[test]
    fn a_populated_set_of_options_round_trips_through_the_draft() {
        let options = populated();
        let form = ForwardingForm::from_options(&options);
        let mut saved = SshSessionOptions::default();

        form.apply(&mut saved, &FieldPolicy::default());

        assert_eq!(saved, options);
    }

    #[test]
    fn saving_changes_only_the_forwarding_options() {
        let mut stored = SshSessionOptions {
            algorithm_override: Some(InlineAlgorithms {
                ciphers: vec!["aes256-gcm@openssh.com".into()],
                ..Default::default()
            }),
            delegate_credentials: Some(true),
            ..Default::default()
        };
        let mut form = ForwardingForm::from_options(&stored);
        form.edit(ForwardingEdit::Agent(true));
        form.edit(ForwardingEdit::Add);
        form.edit(ForwardingEdit::Row(0, RowEdit::TargetHost("db".to_owned())));
        form.edit(ForwardingEdit::Row(0, RowEdit::TargetPort("22".to_owned())));

        form.apply(&mut stored, &FieldPolicy::default());

        assert!(stored.effective().agent_forwarding);
        assert_eq!(stored.effective().forwards.len(), 1);
        assert!(stored.effective().delegate_credentials);
        assert!(stored.algorithm_override.is_some());
    }

    #[test]
    fn a_session_saved_through_the_form_keeps_its_terminal_order_and_other_options() {
        let mut ssh = SshSessionConfig {
            host: "h".to_owned(),
            ..Default::default()
        };
        ssh.options.delegate_credentials = Some(true);
        let mut stored = Session {
            accent: None,
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: vec!["lab".to_owned()],
            protocol: ProtocolConfig::Ssh(ssh),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings {
                logging: SessionLogging::On,
                ..Default::default()
            },
            order: Some(7),
        };
        let before = stored.clone();
        let mut form = SessionForm::from_session(&stored, FieldPolicy::default());

        // Untouched, the stored session is unchanged by a save.
        form.apply_to(&mut stored);
        assert_eq!(stored, before);

        for edit in [
            ForwardingEdit::Add,
            ForwardingEdit::Row(0, RowEdit::TargetHost("db".to_owned())),
            ForwardingEdit::Row(0, RowEdit::TargetPort("5432".to_owned())),
            ForwardingEdit::Agent(true),
            ForwardingEdit::X11Mode(X11Mode::Untrusted),
        ] {
            form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(edit))))
                .expect("editable");
        }
        form.apply_to(&mut stored);

        let ProtocolConfig::Ssh(saved) = &stored.protocol else {
            panic!("ssh config");
        };
        assert_eq!(saved.options.effective().forwards.len(), 1);
        assert!(saved.options.effective().agent_forwarding);
        assert_eq!(saved.options.effective().x11.mode, X11Mode::Untrusted);
        assert!(saved.options.effective().delegate_credentials);
        assert_eq!(stored.terminal, before.terminal);
        assert_eq!(stored.order, Some(7));
        assert_eq!(stored.tags, before.tags);
    }

    #[test]
    fn an_old_session_opens_empty_and_a_default_draft_writes_the_default_options() {
        let form = ForwardingForm::from_options(&SshSessionOptions::default());
        let mut saved = SshSessionOptions::default();

        form.apply(&mut saved, &FieldPolicy::default());

        assert!(form.rows().is_empty());
        assert!(!form.agent.is_set());
        assert!(
            saved.is_default(),
            "nothing is written for untouched options"
        );
    }

    #[test]
    fn each_problem_is_reported_against_its_own_row() {
        let mut bad_bind = filled(ForwardKind::Local);
        bad_bind.bind_addr = "localhost".into();
        let mut bad_port = filled(ForwardKind::Local);
        bad_port.bind_port = "70000".into();
        let mut no_host = filled(ForwardKind::Local);
        no_host.target_host.clear();
        let mut zero_target = filled(ForwardKind::Remote);
        zero_target.target_port = "0".into();
        let mut open = filled(ForwardKind::Local);
        open.bind_addr = "0.0.0.0".into();
        let form = form_with(&[
            filled(ForwardKind::Local),
            bad_bind,
            bad_port,
            no_host,
            zero_target,
            open,
        ]);

        assert_eq!(
            problems(&form),
            [
                (1, ForwardProblem::BindAddress),
                (2, ForwardProblem::BindPort),
                (3, ForwardProblem::TargetHost),
                (4, ForwardProblem::TargetPort),
                (5, ForwardProblem::NeedsAllow),
            ]
        );
    }

    #[test]
    fn a_second_listener_on_the_same_port_is_a_duplicate_on_the_later_row() {
        let mut first = filled(ForwardKind::Local);
        first.bind_port = "8080".into();
        let mut second = filled(ForwardKind::Dynamic);
        second.bind_port = "8080".into();
        let mut elsewhere = filled(ForwardKind::Local);
        elsewhere.bind_addr = "127.0.0.2".into();
        elsewhere.bind_port = "8080".into();
        let mut remote = filled(ForwardKind::Remote);
        remote.bind_port = "8080".into();
        let mut any_a = filled(ForwardKind::Local);
        any_a.bind_port = "0".into();
        let any_b = any_a.clone();

        let form = form_with(&[first, second, elsewhere, remote, any_a, any_b]);

        assert_eq!(problems(&form), [(1, ForwardProblem::Duplicate)]);
    }

    #[test]
    fn listeners_collide_by_parsed_address_not_by_spelling() {
        let on = |addr: &str, port: u16| local(addr, port, "db", 1);
        for (a, b) in [
            ("::1", "0:0:0:0:0:0:0:1"),
            ("::ffff:1.2.3.4", "0:0:0:0:0:ffff:102:304"),
            ("LOCALHOST", "localhost"),
        ] {
            assert!(collide(&on(a, 80), &on(b, 80)), "{a} and {b}");
            assert!(!collide(&on(a, 0), &on(b, 0)), "port 0 never collides");
            assert!(!collide(&on(a, 80), &on(b, 81)), "different ports");
        }
        assert!(!collide(&on("::1", 80), &on("::2", 80)));
    }

    #[test]
    fn a_forward_error_names_its_one_based_row() {
        let error = |row| {
            strings::editor_error(&crate::dialogs::session_editor::EditorError::Invalid(
                FormError::new(
                    FieldId::Forwarding,
                    ErrorKind::Forward(RowError {
                        row,
                        problem: ForwardProblem::Duplicate,
                    }),
                ),
            ))
        };
        let text = error(1);
        assert!(text.starts_with("Forward 2: "), "{text}");
        assert!(text.ends_with(strings::forward_problem(ForwardProblem::Duplicate)));
        assert!(error(0).starts_with("Forward 1: "));
    }

    #[test]
    fn the_row_and_the_stored_spec_agree_on_what_is_exposed() {
        for kind in ForwardKind::ALL {
            for addr in [
                "",
                "  ",
                " 127.0.0.1 ",
                "127.0.0.1",
                "::1",
                "0:0:0:0:0:0:0:1",
                "0.0.0.0",
                "::",
                "10.0.0.5",
                " 10.0.0.5",
                "localhost",
                " LocalHost ",
                "garbage",
            ] {
                let row = ForwardRow {
                    bind_addr: addr.into(),
                    bind_port: "80".into(),
                    allow_non_loopback: true,
                    ..filled(kind)
                };
                let exposed = PortForwardSpec::bind_is_exposed(addr, kind == ForwardKind::Remote);
                assert_eq!(row.exposed(), exposed, "{kind:?} {addr:?}");
                if let Ok(spec) = row.spec() {
                    assert_eq!(spec.is_exposed(), row.exposed(), "{kind:?} {addr:?}");
                }
            }
        }
        assert!(!filled(ForwardKind::Remote).exposed(), "remote localhost");
        let mut every_interface = filled(ForwardKind::Remote);
        every_interface.bind_addr.clear();
        assert!(every_interface.exposed());
    }

    #[test]
    fn a_wildcard_listener_collides_with_every_address_on_its_port() {
        let mut open = filled(ForwardKind::Local);
        open.bind_addr = "0.0.0.0".into();
        open.bind_port = "9000".into();
        open.allow_non_loopback = true;
        let mut loopback = filled(ForwardKind::Local);
        loopback.bind_port = "9000".into();

        let form = form_with(&[open, loopback]);

        assert_eq!(problems(&form), [(1, ForwardProblem::Duplicate)]);
    }

    #[test]
    fn invalid_rows_block_the_write_and_valid_ones_save() {
        let mut stored = SshSessionOptions {
            forwards: Some(vec![local("127.0.0.1", 1, "keep", 1)]),
            ..Default::default()
        };
        let mut form = form_with(&[filled(ForwardKind::Local)]);
        form.edit(ForwardingEdit::Row(0, RowEdit::TargetPort(String::new())));

        form.apply(&mut stored, &FieldPolicy::default());
        assert_eq!(
            stored.effective().forwards[0],
            local("127.0.0.1", 1, "keep", 1)
        );

        form.edit(ForwardingEdit::Row(0, RowEdit::TargetPort("5432".into())));
        form.apply(&mut stored, &FieldPolicy::default());
        assert_eq!(
            stored.forwards,
            Some(vec![local("127.0.0.1", 0, "db", 5432)])
        );
    }

    #[test]
    fn rows_are_added_and_removed_and_the_33rd_is_refused() {
        let mut form = ForwardingForm::default();
        for _ in 0..MAX_FORWARDS {
            assert!(form.can_add());
            form.edit(ForwardingEdit::Add);
        }
        assert_eq!(form.rows().len(), MAX_FORWARDS);
        assert!(!form.can_add());

        form.edit(ForwardingEdit::Add);
        assert_eq!(form.rows().len(), MAX_FORWARDS, "the 33rd is refused");

        form.forwards.as_mut().expect("own list")[1].target_host = "second".into();
        form.edit(ForwardingEdit::Remove(0));
        assert_eq!(form.rows().len(), MAX_FORWARDS - 1);
        assert_eq!(form.rows()[0].target_host, "second");
        assert!(form.can_add());

        form.edit(ForwardingEdit::Remove(99));
        assert_eq!(
            form.rows().len(),
            MAX_FORWARDS - 1,
            "no such row, no change"
        );
    }

    #[test]
    fn changing_the_kind_swaps_only_an_untouched_default_address() {
        let mut row = ForwardRow::new(ForwardKind::Local);
        row.set_kind(ForwardKind::Remote);
        assert_eq!(row.bind_addr, "localhost");
        row.set_kind(ForwardKind::Dynamic);
        assert_eq!(row.bind_addr, "127.0.0.1");

        row.bind_addr = "::1".into();
        row.set_kind(ForwardKind::Remote);
        assert_eq!(row.bind_addr, "::1");
    }

    #[test]
    fn a_non_loopback_listener_is_flagged_and_saves_once_allowed() {
        let mut row = filled(ForwardKind::Local);
        row.bind_addr = "192.168.1.5".into();
        assert!(row.exposed());
        assert!(!filled(ForwardKind::Local).exposed());
        assert!(!filled(ForwardKind::Remote).exposed());
        let mut every_interface = filled(ForwardKind::Remote);
        every_interface.bind_addr.clear();
        assert!(every_interface.exposed());

        row.allow_non_loopback = true;
        let form = form_with(&[row]);
        let mut saved = SshSessionOptions::default();
        form.apply(&mut saved, &FieldPolicy::default());

        assert!(form.row_errors(&FieldPolicy::default()).is_empty());
        assert!(matches!(
            saved.effective().forwards[0],
            PortForwardSpec::Local {
                allow_non_loopback_bind: true,
                ..
            }
        ));
    }

    #[test]
    fn the_trusted_mode_carries_the_warning_the_connection_shows() {
        assert_eq!(X11Draft::warning_for(X11Mode::Off), None);
        assert_eq!(X11Draft::warning_for(X11Mode::Untrusted), None);
        assert_eq!(
            X11Draft::warning_for(X11Mode::Trusted),
            Some(transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING)
        );
    }

    #[test]
    fn a_bad_screen_is_an_error_and_an_empty_display_stores_none() {
        let mut form = ForwardingForm::default();
        form.edit(ForwardingEdit::X11Screen("ignored".to_owned()));
        assert_eq!(form.x11, None, "no screen without a unit of its own");
        form.edit(ForwardingEdit::X11Mode(X11Mode::Untrusted));
        form.edit(ForwardingEdit::X11Screen("two".to_owned()));
        let mut errors = Vec::new();
        form.validate(&FieldPolicy::default(), &mut errors);
        assert_eq!(
            errors,
            [FormError::new(FieldId::X11, ErrorKind::X11ScreenInvalid)]
        );

        form.edit(ForwardingEdit::X11Screen(String::new()));
        form.edit(ForwardingEdit::X11Display("  ".to_owned()));
        let settings = form
            .x11
            .as_ref()
            .and_then(X11Draft::settings)
            .expect("an empty screen is screen 0");
        assert_eq!(settings.screen, 0);
        assert_eq!(settings.display_override, None);
    }

    #[test]
    fn locked_fields_refuse_edits_and_keep_the_stored_values() {
        let mut ssh = SshSessionConfig::default();
        ssh.options.forwards = Some(vec![local("127.0.0.1", 1, "keep", 1)]);
        ssh.options.agent_forwarding = Some(true);
        let mut stored = Session {
            accent: None,
            id: SessionId::random(),
            name: "sw".to_owned(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(ssh),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        let policy = FieldPolicy::locking([FieldId::Forwarding, FieldId::AgentForwarding]);
        let mut form = SessionForm::from_session(&stored, policy);
        let edit = |edit| Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(edit)));

        assert!(form.edit(edit(ForwardingEdit::Add)).is_err());
        assert!(form.edit(edit(ForwardingEdit::Agent(false))).is_err());
        form.edit(edit(ForwardingEdit::X11Mode(X11Mode::Untrusted)))
            .expect("x11 stays editable");
        form.apply_to(&mut stored);

        let ProtocolConfig::Ssh(saved) = &stored.protocol else {
            panic!("ssh config");
        };
        assert_eq!(saved.options.effective().forwards.len(), 1);
        assert!(saved.options.effective().agent_forwarding);
        assert_eq!(saved.options.effective().x11.mode, X11Mode::Untrusted);
    }

    /// The policy forbidding listeners beyond loopback: every exposed row is refused (even one
    /// opted in), loopback rows stay valid, and an exposed forward is not written.
    #[test]
    fn forbidding_binds_beyond_loopback_refuses_each_exposed_row_and_saves_nothing_new() {
        let policy = FieldPolicy::from_settings(
            &transitus_core::settings::LockedFields {
                ssh_non_loopback_binds: true,
                ..Default::default()
            },
            transitus_term::session_log::SessionLogPolicy::unrestricted(),
        );
        let loopback = filled(ForwardKind::Local);
        let mut every_interface = filled(ForwardKind::Remote);
        every_interface.bind_addr.clear();
        every_interface.allow_non_loopback = true;
        let mut lan = filled(ForwardKind::Dynamic);
        lan.bind_addr = "192.168.1.5".into();
        lan.allow_non_loopback = true;
        let form = form_with(&[loopback.clone(), every_interface, lan]);

        let mut errors = Vec::new();
        form.validate(&policy, &mut errors);
        assert_eq!(
            errors,
            [
                FormError::new(
                    FieldId::Forwarding,
                    ErrorKind::Forward(RowError {
                        row: 1,
                        problem: ForwardProblem::NonLoopbackForbidden
                    })
                ),
                FormError::new(
                    FieldId::Forwarding,
                    ErrorKind::Forward(RowError {
                        row: 2,
                        problem: ForwardProblem::NonLoopbackForbidden
                    })
                ),
            ]
        );
        let mut stored = SshSessionOptions::default();
        form.apply(&mut stored, &policy);
        assert!(
            stored.effective().forwards.is_empty(),
            "a refused set is not written"
        );

        let only_loopback = form_with(&[loopback]);
        let mut errors = Vec::new();
        only_loopback.validate(&policy, &mut errors);
        assert!(errors.is_empty());
        only_loopback.apply(&mut stored, &policy);
        assert_eq!(stored.effective().forwards.len(), 1);

        let mut errors = Vec::new();
        form.validate(&FieldPolicy::default(), &mut errors);
        assert!(errors.is_empty(), "without the policy they are valid");
    }

    #[test]
    fn locked_forwarding_policies_keep_the_stored_forwards_agent_and_x11() {
        let locked = transitus_core::settings::LockedFields {
            ssh_port_forwarding: true,
            ssh_agent_forwarding: true,
            ssh_x11_forwarding: true,
            ..Default::default()
        };
        let policy = FieldPolicy::from_settings(
            &locked,
            transitus_term::session_log::SessionLogPolicy::unrestricted(),
        );
        let stored = populated();
        let mut form = ForwardingForm::from_options(&stored);
        // The form itself is not the boundary: even a mutated draft writes nothing.
        form.edit(ForwardingEdit::Agent(false));
        form.edit(ForwardingEdit::X11Mode(X11Mode::Off));
        form.edit(ForwardingEdit::Remove(0));

        let mut saved = stored.clone();
        form.apply(&mut saved, &policy);

        assert_eq!(saved, stored);
        for field in [FieldId::Forwarding, FieldId::AgentForwarding, FieldId::X11] {
            assert!(!policy.allows(field), "{field:?} is locked");
        }
        assert!(policy.allows(FieldId::ForwardBinds));
    }

    /// How many controls the group should offer Tab. An inherited list offers Override; a list of
    /// the session's own offers per forward the kind list, the listen address and port, the
    /// target host and port (not for a dynamic one), the allow check, the SOCKS check (dynamic
    /// only) and Remove, then Add and Reset. Then the agent check, the X11 mode and, with X11 set
    /// and on, the screen and the server; each set unit adds its Reset.
    fn expected_stops(form: &ForwardingForm) -> usize {
        let forwards = match &form.forwards {
            None => 1,
            Some(rows) => {
                rows.iter()
                    .map(|row| match row.kind {
                        ForwardKind::Dynamic => 3 + 1 + 1 + 1 + usize::from(row.socks_auth),
                        ForwardKind::Local | ForwardKind::Remote => 3 + 2 + 1 + 1,
                    })
                    .sum::<usize>()
                    + usize::from(form.can_add())
                    + 1
            }
        };
        let agent = 1 + usize::from(form.agent.is_set());
        let x11 = match &form.x11 {
            None => 1,
            Some(x11) if x11.mode == X11Mode::Off => 2,
            Some(_) => 4,
        };
        forwards + agent + x11
    }

    #[test]
    fn tab_reaches_every_control_of_the_group_in_order() {
        let session_form = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&session_form, &[]);
        let forwarding = ForwardingForm::from_options(&populated());
        let mut ui = Ui::new(view(&fields, &EditorContext::default(), &forwarding));

        let stops = ui.focusables().len();
        assert_eq!(stops, expected_stops(&forwarding));
        let mut seen = Vec::new();
        for _ in 0..stops {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(seen, (0..stops).collect::<Vec<_>>());
    }

    #[test]
    fn an_inherited_group_offers_override_the_agent_check_and_the_x11_mode() {
        let session_form = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&session_form, &[]);
        let forwarding = ForwardingForm::default();

        let stops = Ui::new(view(&fields, &EditorContext::default(), &forwarding))
            .focusables()
            .len();

        assert_eq!(stops, 3);
        assert_eq!(stops, expected_stops(&forwarding));
    }

    #[test]
    fn a_full_group_offers_no_add_button() {
        let session_form = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&session_form, &[]);
        let mut forwarding = ForwardingForm::default();
        for _ in 0..MAX_FORWARDS {
            forwarding.edit(ForwardingEdit::Add);
        }

        let stops = Ui::new(view(&fields, &EditorContext::default(), &forwarding))
            .focusables()
            .len();

        assert_eq!(stops, expected_stops(&forwarding));
        assert_eq!(stops, MAX_FORWARDS * 7 + 1 + 1 + 1, "Reset, agent, X11");
    }

    fn socks_row(auth: bool, credential: Option<CredentialRef>) -> ForwardRow {
        ForwardRow {
            socks_auth: auth,
            credential,
            ..ForwardRow::new(ForwardKind::Dynamic)
        }
    }

    #[test]
    fn the_socks_credential_is_stored_only_while_the_login_is_required() {
        let credential = CredentialRef::random();
        let stored = |row: ForwardRow| match row.spec().expect("valid") {
            PortForwardSpec::Dynamic { credential, .. } => credential,
            other => panic!("{other:?}"),
        };

        assert_eq!(stored(socks_row(true, Some(credential))), Some(credential));
        assert_eq!(stored(socks_row(true, None)), None, "allowed without one");
        assert_eq!(stored(socks_row(false, Some(credential))), None);

        let mut form = form_with(&[socks_row(true, Some(credential))]);
        form.edit(ForwardingEdit::Row(0, RowEdit::SocksAuth(false)));
        form.edit(ForwardingEdit::Row(0, RowEdit::SocksAuth(true)));
        assert_eq!(
            form.rows()[0].credential,
            Some(credential),
            "kept while off"
        );
        let other = CredentialRef::random();
        form.edit(ForwardingEdit::Row(
            0,
            RowEdit::SocksCredential(Some(other)),
        ));
        let mut saved = SshSessionOptions::default();
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(
            saved.effective().forwards[0].socks_credential(),
            Some(other)
        );
    }

    #[test]
    fn the_credential_picker_shows_only_while_a_dynamic_forward_requires_a_login() {
        let session_form = SessionForm::new_session(None, FieldPolicy::default());
        let fields = FieldView::new(&session_form, &[]);
        let stops = |row: ForwardRow| {
            let form = form_with(&[row]);
            Ui::new(view(&fields, &EditorContext::default(), &form))
                .focusables()
                .len()
        };

        let open = stops(socks_row(false, None));
        assert_eq!(stops(socks_row(true, None)), open + 1);
    }

    #[test]
    fn the_trusted_warning_text_is_the_connection_warning() {
        assert_eq!(
            strings::EDITOR_X11_TRUSTED_WARNING,
            transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING
        );
    }

    #[test]
    fn an_untouched_forward_list_keeps_its_unit_and_an_edited_one_is_stored_whole() {
        for forwards in [None, Some(Vec::new())] {
            let mut stored = SshSessionOptions {
                forwards: forwards.clone(),
                agent_forwarding: Some(true),
                ..SshSessionOptions::default()
            };
            let form = ForwardingForm::from_options(&stored);
            form.apply(&mut stored, &FieldPolicy::default());
            assert_eq!(stored.forwards, forwards, "untouched");

            let mut form = ForwardingForm::from_options(&stored);
            form.edit(ForwardingEdit::Add);
            form.edit(ForwardingEdit::Row(0, RowEdit::TargetHost("db".to_owned())));
            form.edit(ForwardingEdit::Row(
                0,
                RowEdit::TargetPort("5432".to_owned()),
            ));
            form.apply(&mut stored, &FieldPolicy::default());
            assert_eq!(stored.forwards.as_ref().map(Vec::len), Some(1));
        }
    }
}

#[cfg(test)]
mod inherit_tests {
    use iced::advanced::widget::{Id, Operation};
    use iced::{Element, Rectangle};
    use transitus_core::model::{Session, SshExtrasOverrides, SshProtocolProfile};
    use transitus_core::profiles::{ProfileStore, Profiles};

    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::dialogs::session_editor::form::SessionForm;
    use crate::dialogs::session_editor::store::EditorStore;
    use crate::dialogs::session_editor::store::test_support::{folder, ssh_session, store_with};
    use crate::panels::focus_probe::Probe;

    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn group<'a>(form: &SessionForm, context: &EditorContext) -> Element<'a, Message> {
        view(
            &FieldView::new(form, &[]),
            context,
            &form.protocols().ssh.forwarding,
        )
    }

    fn texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(group(form, context)).operate(&mut texts);
        texts.0
    }

    fn forward(port: u16) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: "127.0.0.1".into(),
            bind_port: port,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: false,
        }
    }

    /// A store whose default SSH profile forwards two ports, turns the agent on and asks for
    /// untrusted X11 on screen 1; and the context read from it.
    fn lab() -> (tempfile::TempDir, EditorContext) {
        let (dir, _store) = store_with(&[], &[]);
        let profile = SshProtocolProfile {
            ssh_extras: SshExtrasOverrides {
                forwards: Some(vec![forward(15432), forward(15433)]),
                agent_forwarding: Some(true),
                x11: Some(X11Settings {
                    mode: X11Mode::Untrusted,
                    screen: 1,
                    display_override: None,
                }),
                ..SshExtrasOverrides::default()
            },
            ..SshProtocolProfile::empty("Lab".to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        Profiles::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .set_default(Some(profile.id))
            .expect("default");
        let context = EditorStore::open(dir.path())
            .expect("open")
            .load_data(None, None)
            .expect("load")
            .context;
        (dir, context)
    }

    fn opened(session: &Session, context: &EditorContext, policy: FieldPolicy) -> SessionForm {
        let mut form = SessionForm::from_session(session, policy);
        form.set_parents(context.parents.clone());
        form
    }

    fn edit(form: &mut SessionForm, edit: ForwardingEdit) {
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(edit))))
            .expect("editable");
    }

    fn options(form: &SessionForm) -> SshSessionOptions {
        form.new_session_record()
            .protocol
            .ssh()
            .expect("ssh")
            .options
            .clone()
    }

    fn inherited_list(form: &SessionForm) -> Vec<PortForwardSpec> {
        form.resolution().forwards().expect("ssh extras").value
    }

    fn source(form: &SessionForm) -> FieldSource {
        form.resolution().forwards().expect("ssh extras").source
    }

    #[test]
    fn the_forwards_row_says_inherited_overridden_or_overridden_none() {
        let (_dir, context) = lab();
        let session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        let mut form = opened(&session, &context, FieldPolicy::default());
        let shows =
            |form: &SessionForm, text: &str| texts(form, &context).contains(&text.to_owned());

        assert!(
            shows(&form, "inherited (2)"),
            "{:?}",
            texts(&form, &context)
        );
        let caption = strings::editor_inherited_caption("2 port forwards", &source(&form));
        assert!(shows(&form, &caption));
        assert_eq!(options(&form).forwards, None);

        let list = inherited_list(&form);
        edit(&mut form, ForwardingEdit::Override(list));
        edit(&mut form, ForwardingEdit::Add);
        edit(
            &mut form,
            ForwardingEdit::Row(2, RowEdit::TargetHost("web".to_owned())),
        );
        edit(
            &mut form,
            ForwardingEdit::Row(2, RowEdit::TargetPort("80".to_owned())),
        );
        assert_eq!(options(&form).forwards.map(|list| list.len()), Some(3));
        assert!(shows(&form, "overridden - 3 port forwards"));

        for _ in 0..3 {
            edit(&mut form, ForwardingEdit::Remove(0));
        }
        assert_eq!(options(&form).forwards, Some(Vec::new()));
        assert!(shows(&form, strings::EDITOR_FORWARDS_OVERRIDDEN_NONE));

        form.edit(Edit::Inherit(FieldId::Forwarding))
            .expect("reset");
        assert_eq!(options(&form).forwards, None);
        assert!(shows(&form, "inherited (2)"));
    }

    #[test]
    fn override_then_reset_drops_the_list_and_an_empty_list_survives_a_save() {
        let (_dir, context) = lab();
        let session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        let mut form = opened(&session, &context, FieldPolicy::default());

        let list = inherited_list(&form);
        edit(&mut form, ForwardingEdit::Override(list));
        assert_eq!(options(&form).forwards.map(|list| list.len()), Some(2));
        form.edit(Edit::Inherit(FieldId::Forwarding))
            .expect("reset");
        assert_eq!(options(&form).forwards, None);

        edit(&mut form, ForwardingEdit::Override(Vec::new()));
        let saved = form.new_session_record();
        let file = toml::to_string_pretty(&saved).expect("toml");
        let back: Session = toml::from_str(&file).expect("read back");
        assert_eq!(
            back.protocol.ssh().expect("ssh").options.forwards,
            Some(Vec::new()),
            "explicitly no forwards"
        );
        let reopened = opened(&back, &context, FieldPolicy::default());
        assert_eq!(
            reopened.protocols().ssh.forwarding.forwards,
            Some(Vec::new())
        );
    }

    #[test]
    fn agent_and_x11_inherit_until_set_and_a_reset_unsets_them() {
        let (_dir, context) = lab();
        let session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        let mut form = opened(&session, &context, FieldPolicy::default());
        let from = source(&form);
        let shown = texts(&form, &context);
        assert!(shown.contains(&strings::editor_inherited_caption("On", &from)));
        assert!(shown.contains(&strings::editor_inherited_caption("Untrusted", &from)));
        assert_eq!(
            (options(&form).agent_forwarding, options(&form).x11),
            (None, None)
        );

        edit(&mut form, ForwardingEdit::Agent(false));
        let inherited = form.resolution().x11().expect("x11").value;
        edit(
            &mut form,
            ForwardingEdit::X11Override(X11Settings {
                mode: X11Mode::Trusted,
                ..inherited
            }),
        );
        let set = options(&form);
        assert_eq!(set.agent_forwarding, Some(false));
        assert_eq!(
            set.x11.map(|x11| (x11.mode, x11.screen)),
            Some((X11Mode::Trusted, 1)),
            "the override starts from the inherited screen"
        );

        form.edit(Edit::Inherit(FieldId::AgentForwarding))
            .expect("reset");
        form.edit(Edit::Inherit(FieldId::X11)).expect("reset");
        assert_eq!(
            (options(&form).agent_forwarding, options(&form).x11),
            (None, None)
        );
    }

    #[test]
    fn locked_forwarding_rows_stay_locked_in_session_and_profile_mode() {
        let (_dir, context) = lab();
        let locked =
            || FieldPolicy::locking([FieldId::Forwarding, FieldId::AgentForwarding, FieldId::X11]);
        let session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
        let forms = [
            opened(&session, &context, locked()),
            SessionForm::for_profile(&SshProtocolProfile::empty("P".to_owned()), locked()),
        ];
        for mut form in forms {
            for field in [FieldId::Forwarding, FieldId::AgentForwarding, FieldId::X11] {
                assert!(form.edit(Edit::Inherit(field)).is_err(), "{field:?}");
            }
            let refused = form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(
                ForwardingEdit::Override(Vec::new()),
            ))));
            assert!(refused.is_err());
            assert!(
                Ui::new(group(&form, &context)).focusables().is_empty(),
                "nothing to press"
            );
            let badges = texts(&form, &context)
                .iter()
                .filter(|text| *text == strings::LOCKED_BADGE)
                .count();
            assert_eq!(badges, 3, "{:?}", form.mode());
        }
    }
}
