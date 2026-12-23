//! The SSH tab: its draft, edits and view.

use iced::widget::column;

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum SshEdit {
    /// The saved login name; blank is "explicitly none".
    Username(String),
    Auth(SshAuthMethod),
    /// `None` is "use default".
    Profile(Option<SshConfigProfileId>),
    /// The custom algorithm set that wins over the profile.
    Algorithms(AlgorithmsEdit),
    /// Delegate the Kerberos ticket to the server.
    Delegate(bool),
    /// The smart card key to sign in with; `None` is any key.
    SmartCardKey(Option<SmartCardKeyChoice>),
    /// The typed smart card token label; empty clears it.
    SmartCardToken(String),
    /// The typed smart card key id (hex); empty clears it.
    SmartCardKeyId(String),
    /// The typed smart card key label; empty clears it.
    SmartCardKeyLabel(String),
    Transfer(TransferMode),
    Forwarding(ForwardingEdit),
    Knock(KnockEdit),
}

impl SshEdit {
    pub(super) fn field(&self) -> FieldId {
        match self {
            Self::Username(_) => FieldId::SshUsername,
            Self::Auth(_) => FieldId::SshAuthMethod,
            Self::Profile(_) => FieldId::SshProfile,
            Self::Algorithms(_) => FieldId::SshAlgorithms,
            Self::Delegate(_) => FieldId::SshDelegation,
            Self::SmartCardKey(_)
            | Self::SmartCardToken(_)
            | Self::SmartCardKeyId(_)
            | Self::SmartCardKeyLabel(_) => FieldId::SshSmartCardKey,
            Self::Transfer(_) => FieldId::SshTransferMode,
            Self::Forwarding(edit) => edit.field(),
            Self::Knock(edit) => edit.field(),
        }
    }
}

/// The SSH tab. The ordered list of authentication methods is not part of `SshSessionConfig`
/// yet, so it is not editable here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SshForm {
    /// The login name as typed; an empty one is "explicitly none".
    pub username: Unit<String>,
    pub auth_method: Unit<SshAuthMethod>,
    /// The SSH algorithm profile; `None` (use default) stores no override.
    pub algorithm_profile: Option<SshConfigProfileId>,
    /// The algorithm set stored on the session, which wins over the profile.
    pub algorithms: AlgorithmsForm,
    pub delegate_credentials: Unit<bool>,
    /// The smart card key to sign in with; unset inherits, and `Auto` ("Any key") offers every
    /// key on the cards.
    pub smartcard_key: Unit<SmartCardKey>,
    pub transfer_mode: Unit<TransferMode>,
    /// Port forwards, agent forwarding and X11.
    pub forwarding: ForwardingForm,
    /// The port knock sent before the server is dialled.
    pub knock: KnockForm,
}

impl SshForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::SshUsername => self.username.clone_from(&from.username),
            FieldId::SshAuthMethod => self.auth_method.clone_from(&from.auth_method),
            FieldId::SshProfile => self.algorithm_profile = from.algorithm_profile,
            FieldId::SshAlgorithms => self.algorithms.clone_from(&from.algorithms),
            FieldId::SshDelegation => self.delegate_credentials = from.delegate_credentials,
            FieldId::SshSmartCardKey => self.smartcard_key.clone_from(&from.smartcard_key),
            FieldId::SshTransferMode => self.transfer_mode = from.transfer_mode,
            // A changed sequence is the session's own, "no knock" included.
            FieldId::SshPortKnock => self.knock = from.knock.own(),
            // A changed list is the session's own, an empty one included.
            FieldId::Forwarding => self.forwarding.forwards = Some(from.forwarding.rows().to_vec()),
            FieldId::AgentForwarding => self.forwarding.agent = from.forwarding.agent,
            FieldId::X11 => self.forwarding.x11.clone_from(&from.forwarding.x11),
            _ => return false,
        }
        true
    }

    pub(super) fn from_config(config: &SshSessionConfig) -> Self {
        Self {
            username: Unit::new(config.username.clone()),
            auth_method: Unit::new(config.auth_method.clone()),
            algorithm_profile: config.algorithm_profile,
            algorithms: AlgorithmsForm::from_options(&config.options),
            delegate_credentials: Unit::new(config.options.delegate_credentials),
            smartcard_key: Unit::new(Self::stored_smartcard_key(config)),
            transfer_mode: Unit::new(config.transfer_mode),
            forwarding: ForwardingForm::from_options(&config.options),
            knock: KnockForm::from_stored(config.options.knock.as_ref()),
        }
    }

    /// The smart card key the session stores, as the form holds it: a choice that restricts
    /// nothing is "any key", and a blank key id no id.
    pub(super) fn stored_smartcard_key(config: &SshSessionConfig) -> Option<SmartCardKey> {
        let key = config.options.smartcard_key.clone()?;
        let choice = key.choice().cloned().map(|mut choice| {
            choice.key_id = choice.key_id.and_then(typed);
            choice
        });
        Some(any_key_or(choice))
    }

    pub(super) fn edit(&mut self, edit: SshEdit) {
        match edit {
            SshEdit::Username(name) => self.username.set(name),
            SshEdit::Auth(method) => self.auth_method.set(method),
            SshEdit::Profile(profile) => self.algorithm_profile = profile,
            SshEdit::Algorithms(edit) => self.algorithms.edit(edit),
            SshEdit::Delegate(on) => self.delegate_credentials.set(on),
            SshEdit::SmartCardKey(choice) => self.smartcard_key.set(any_key_or(choice)),
            SshEdit::SmartCardToken(token) => {
                self.type_smartcard_key(|choice| choice.token_label = typed(token));
            }
            SshEdit::SmartCardKeyId(id) => {
                self.type_smartcard_key(|choice| choice.key_id = typed(id));
            }
            SshEdit::SmartCardKeyLabel(label) => {
                self.type_smartcard_key(|choice| choice.key_label = typed(label));
            }
            SshEdit::Transfer(mode) => self.transfer_mode.set(mode),
            SshEdit::Forwarding(edit) => self.forwarding.edit(edit),
            SshEdit::Knock(edit) => self.knock.edit(edit),
        }
    }

    pub(super) fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::SshUsername => self.username.reset(),
            FieldId::SshAuthMethod => self.auth_method.reset(),
            FieldId::SshDelegation => self.delegate_credentials.reset(),
            FieldId::SshTransferMode => self.transfer_mode.reset(),
            FieldId::Forwarding | FieldId::AgentForwarding | FieldId::X11 => {
                self.forwarding.reset(field);
            }
            FieldId::SshSmartCardKey => self.smartcard_key.reset(),
            FieldId::SshPortKnock => self.knock.reset(),
            // The profile id and the inline set are one unit.
            FieldId::SshProfile | FieldId::SshAlgorithms => {
                self.algorithms.reset();
                self.algorithm_profile = None;
            }
            _ => {}
        }
    }

    /// Edits the token, key id or key label of the smart card choice. A typed key may be one the PIN-free
    /// listing does not show, so a picked key's fingerprint goes: it would keep that key out.
    pub(super) fn type_smartcard_key(&mut self, edit: impl FnOnce(&mut SmartCardKeyChoice)) {
        let mut choice = self.smartcard_choice().cloned().unwrap_or_default();
        edit(&mut choice);
        choice.fingerprint = None;
        self.smartcard_key.set(any_key_or(Some(choice)));
    }

    /// The key filters the session sets; `None` while it inherits or takes any key.
    pub fn smartcard_choice(&self) -> Option<&SmartCardKeyChoice> {
        self.smartcard_key.get().and_then(SmartCardKey::choice)
    }

    pub(super) fn apply(&self, config: &mut SshSessionConfig, policy: &FieldPolicy) {
        self.apply_connection(config, policy);
        if policy.allows(FieldId::SshTransferMode) {
            config.transfer_mode = self.transfer_mode.stored();
        }
        self.forwarding.apply(&mut config.options, policy);
    }

    /// Writes how the session connects and signs in: everything an SFTP or SCP session uses.
    /// The port knock goes with the connection; the transfer mode and the forwarding stay as
    /// stored.
    pub(super) fn apply_connection(&self, config: &mut SshSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::SshUsername) {
            match self.username.get() {
                None => config.username = None,
                Some(name) => {
                    let name = name.trim();
                    if SshSessionConfig::validate_username(name).is_ok() {
                        config.username = Some(name.to_owned());
                    }
                }
            }
        }
        if policy.allows(FieldId::SshAuthMethod) {
            config.auth_method = self.auth_method.stored();
        }
        if policy.allows(FieldId::SshProfile) {
            config.algorithm_profile = self.algorithm_profile;
        }
        self.algorithms.apply(&mut config.options, policy);
        if policy.allows(FieldId::SshDelegation) {
            config.options.delegate_credentials = self.delegate_credentials.stored();
        }
        if policy.allows(FieldId::SshSmartCardKey)
            && self.smartcard_key.get() != Self::stored_smartcard_key(config).as_ref()
        {
            config.options.smartcard_key = self.smartcard_key.stored();
        }
        self.knock.apply(&mut config.options, policy);
    }

    /// `terminal` is false for SFTP and SCP sessions, which have no forwarding rows.
    pub(super) fn validate(
        &self,
        terminal: bool,
        policy: &FieldPolicy,
        errors: &mut Vec<FormError>,
    ) {
        if policy.allows(FieldId::SshUsername)
            && self
                .username
                .get()
                .is_some_and(|name| SshSessionConfig::validate_username(name.trim()).is_err())
        {
            errors.push(FormError::new(
                FieldId::SshUsername,
                ErrorKind::SshUsernameInvalid,
            ));
        }
        self.algorithms.validate(policy, errors);
        if policy.allows(FieldId::SshSmartCardKey)
            && let Some(problem) = ssh_smartcard::key_id_problem(self.smartcard_choice())
        {
            errors.push(FormError::new(
                FieldId::SshSmartCardKey,
                ErrorKind::SmartCardKeyId(problem),
            ));
        }
        self.knock.validate(policy, errors);
        if terminal {
            self.forwarding.validate(policy, errors);
        }
    }
}

/// A typed text field value: `None` when there is nothing but whitespace.
pub(super) fn typed(text: String) -> Option<String> {
    Some(text).filter(|text| !text.trim().is_empty())
}

/// The key `choice` picks; "any key" when it is none or restricts nothing.
pub(super) fn any_key_or(choice: Option<SmartCardKeyChoice>) -> SmartCardKey {
    choice
        .filter(|choice| *choice != SmartCardKeyChoice::default())
        .map_or(SmartCardKey::Auto, SmartCardKey::Key)
}

/// Whether the assigned credential decides the authentication method, which shows the
/// Authentication row inactive like a fixed row. A bulk edit keeps the row editable.
pub(super) fn credential_decides_auth(fields: &FieldView<'_>) -> bool {
    !fields.is_bulk() && fields.form.general().credential.is_some()
}

/// The sections of the SSH tab; without `terminal` (SFTP and SCP sessions) only those of the
/// connection and the transfers at once, no Forwarding or transfer mode.
pub(super) fn ssh_view<'a>(
    fields: &FieldView<'_>,
    context: &EditorContext,
    form: &'a SshForm,
    transfer: &TransferForm,
    terminal: bool,
) -> Element<'a, Message> {
    let ssh = |edit: SshEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(edit)));
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let connection = effective.ssh.as_ref();
    let delegation = rows.inherited(
        connection,
        SshConnectionSettings::builtin,
        |s| &s.delegate_credentials,
        |r| r.delegate_credentials,
    );
    let username = login_name(&rows, fields);

    let profiles = profile_options(&context.ssh_profiles, form.algorithm_profile);
    let shown_profile = profiles
        .iter()
        .find(|choice| choice.value == form.algorithm_profile)
        .map(|choice| choice.label.clone())
        .unwrap_or_default();
    let current_profile = form.algorithm_profile;
    let start = if form.algorithms.needs_start() {
        let inherited = connection.and_then(|c| match &c.settings.algorithms {
            Some(AlgorithmChoice::Profile(id)) => Some(*id),
            _ => None,
        });
        context.start_algorithms(form.algorithm_profile.or(inherited))
    } else {
        InlineAlgorithms::default()
    };
    let authentication = fields.section(SectionId::Authentication, || {
        column![
            rows.text(
                FieldId::SshUsername,
                strings::EDITOR_LABEL_SSH_USERNAME,
                strings::EDITOR_PLACEHOLDER_SSH_USERNAME,
                &form.username,
                &username,
                strings::EDITOR_INHERIT_NONE,
                |name| ProtocolEdit::Ssh(SshEdit::Username(name)),
            ),
            ssh_auth_row(fields, form),
            ssh_smartcard::view(fields, &form.smartcard_key, &context.smartcard_keys),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let algorithms = fields.section(SectionId::Algorithms, || {
        column![
            fields.row(
                FieldId::SshProfile,
                strings::EDITOR_LABEL_SSH_PROFILE,
                shown_profile,
                move || fields.choice(
                    FieldId::SshProfile,
                    profiles,
                    Some(&current_profile),
                    move |profile| ssh(SshEdit::Profile(profile))
                ),
            ),
            ssh_algorithms::view(fields, &form.algorithms, start),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let kerberos = fields.section(SectionId::Kerberos, || {
        rows.flag(
            FieldId::SshDelegation,
            strings::EDITOR_SSH_DELEGATION_CHECK,
            &[strings::EDITOR_SSH_DELEGATION_NOTE],
            &form.delegate_credentials,
            &delegation,
            strings::on_off_label,
            |on| ProtocolEdit::Ssh(SshEdit::Delegate(on)),
        )
    });
    let knocking = fields.section(SectionId::PortKnocking, || {
        port_knock::view(fields, &form.knock)
    });
    let mut content = column![authentication, algorithms, kerberos, knocking].spacing(ROW_GAP);
    if terminal {
        content = content.push(fields.section(SectionId::Forwarding, || {
            ssh_forwarding::view(fields, context, &form.forwarding)
        }));
    }
    content
        .push(fields.section(SectionId::FileTransfer, || {
            let limit = transfer_limit::row(fields, transfer);
            if terminal {
                column![ssh_transfer_row(fields, form), limit]
                    .spacing(ROW_GAP)
                    .into()
            } else {
                limit
            }
        }))
        .into()
}

/// The authentication method row, fixed while the assigned credential decides it.
fn ssh_auth_row<'a>(fields: &FieldView<'_>, form: &SshForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let auth = rows.inherited(
        effective.ssh.as_ref(),
        SshConnectionSettings::builtin,
        |s| &s.auth_method,
        |r| r.auth_method,
    );
    let methods = [
        SshAuthMethod::Password,
        SshAuthMethod::PublicKey,
        SshAuthMethod::Agent,
        SshAuthMethod::KeyboardInteractive,
    ];
    if credential_decides_auth(fields) {
        let shown = strings::ssh_auth_label(form.auth_method.shown(&auth.value)).to_owned();
        let unit = state(
            form.auth_method.is_set(),
            strings::ssh_auth_label(&auth.value),
            &auth.source,
        );
        fields.noted_unit_row(
            FieldId::SshAuthMethod,
            strings::EDITOR_LABEL_SSH_AUTH,
            &[strings::EDITOR_SSH_AUTH_BY_CREDENTIAL],
            &unit,
            shown.clone(),
            move || text(shown).into(),
        )
    } else {
        rows.pick(
            FieldId::SshAuthMethod,
            strings::EDITOR_LABEL_SSH_AUTH,
            &[],
            &form.auth_method,
            &auth,
            methods,
            |method| strings::ssh_auth_label(method).to_owned(),
            |method| ProtocolEdit::Ssh(SshEdit::Auth(method)),
        )
    }
}

/// The transfer mode row of a file transfer over SSH, with a note for the mode's fallback.
fn ssh_transfer_row<'a>(fields: &FieldView<'_>, form: &SshForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let transfer = rows.inherited(
        fields.form.resolution().effective().ssh_extras.as_ref(),
        SshExtrasSettings::builtin,
        |s| &s.transfer_mode,
        |r| r.transfer_mode,
    );
    let shown_transfer = *form.transfer_mode.shown(&transfer.value);
    let transfer_notes = [
        strings::transfer_mode_note(shown_transfer),
        strings::EDITOR_SSH_TRANSFER_SCP_NOTE,
    ];
    let shown_notes = if fields.unchanged(FieldId::SshTransferMode) {
        0
    } else if shown_transfer == TransferMode::Scp {
        2
    } else {
        1
    };
    rows.pick(
        FieldId::SshTransferMode,
        strings::EDITOR_LABEL_SSH_TRANSFER,
        &transfer_notes[..shown_notes],
        &form.transfer_mode,
        &transfer,
        [
            TransferMode::Sftp,
            TransferMode::Scp,
            TransferMode::SftpWithScpFallback,
        ],
        |mode| strings::transfer_mode_label(*mode).to_owned(),
        |mode| ProtocolEdit::Ssh(SshEdit::Transfer(mode)),
    )
}
