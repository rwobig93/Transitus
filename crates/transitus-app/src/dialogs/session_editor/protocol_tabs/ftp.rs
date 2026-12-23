//! The FTP tab: its draft, edits and view.

use iced::widget::column;

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum FtpEdit {
    Security(FtpSecurity),
    Username(String),
    Passive(bool),
}

impl FtpEdit {
    pub(super) fn field(&self) -> FieldId {
        match self {
            Self::Security(_) => FieldId::FtpSecurity,
            Self::Username(_) => FieldId::FtpUsername,
            Self::Passive(_) => FieldId::FtpPassive,
        }
    }
}

/// The FTP tab. Host, port, credential and proxy are on the General tab; the password comes
/// from the vault credential.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FtpForm {
    pub security: Unit<FtpSecurity>,
    /// Empty is "explicitly none": the user name of the credential.
    pub username: Unit<String>,
    pub passive: Unit<bool>,
}

impl FtpForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::FtpSecurity => self.security = from.security,
            FieldId::FtpUsername => self.username.clone_from(&from.username),
            FieldId::FtpPassive => self.passive = from.passive,
            _ => return false,
        }
        true
    }

    pub(super) fn from_config(config: &FtpSessionConfig) -> Self {
        Self {
            security: Unit::new(config.security),
            username: Unit::new(config.username.clone()),
            passive: Unit::new(config.passive),
        }
    }

    pub(super) fn edit(&mut self, edit: FtpEdit) {
        match edit {
            FtpEdit::Security(value) => self.security.set(value),
            FtpEdit::Username(value) => self.username.set(value),
            FtpEdit::Passive(value) => self.passive.set(value),
        }
    }

    pub(super) fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::FtpSecurity => self.security.reset(),
            FieldId::FtpUsername => self.username.reset(),
            FieldId::FtpPassive => self.passive.reset(),
            _ => {}
        }
    }

    pub(super) fn apply(&self, config: &mut FtpSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::FtpSecurity) {
            config.security = self.security.stored();
        }
        if policy.allows(FieldId::FtpUsername) {
            match self.username.get() {
                None => config.username = None,
                Some(name) => {
                    let name = name.trim();
                    if FtpSessionConfig::validate_username(name).is_ok() {
                        config.username = Some(name.to_owned());
                    }
                }
            }
        }
        if policy.allows(FieldId::FtpPassive) {
            config.passive = self.passive.stored();
        }
    }

    pub(super) fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::FtpUsername)
            && self
                .username
                .get()
                .is_some_and(|name| FtpSessionConfig::validate_username(name.trim()).is_err())
        {
            errors.push(FormError::new(
                FieldId::FtpUsername,
                ErrorKind::FtpUsernameInvalid,
            ));
        }
    }
}

/// Whether the FTP session connects without TLS, by its own security or the one it inherits.
pub(super) fn ftp_is_plain(fields: &FieldView<'_>, form: &FtpForm) -> bool {
    let security = UnitRows::new(fields).inherited(
        fields.form.resolution().effective().ftp.as_ref(),
        FtpSettings::builtin,
        |s| &s.security,
        |r| r.security,
    );
    !form.security.shown(&security.value).is_tls()
}

/// The FTP tab's own section.
pub(super) fn ftp_view<'a>(
    fields: &FieldView<'_>,
    form: &FtpForm,
    transfer: &TransferForm,
) -> Element<'a, Message> {
    column![
        fields.section(SectionId::SecurityTransfer, || ftp_rows(fields, form)),
        fields.section(SectionId::FileTransfer, || transfer_limit::row(
            fields, transfer
        )),
    ]
    .spacing(ROW_GAP)
    .into()
}

fn ftp_rows<'a>(fields: &FieldView<'_>, form: &FtpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let group = effective.ftp.as_ref();
    let security = rows.inherited(group, FtpSettings::builtin, |s| &s.security, |r| r.security);
    let passive = rows.inherited(group, FtpSettings::builtin, |s| &s.passive, |r| r.passive);
    let username = login_name(&rows, fields);

    column![]
        .spacing(ROW_GAP)
        .push(rows.pick(
            FieldId::FtpSecurity,
            strings::EDITOR_LABEL_FTP_SECURITY,
            &[],
            &form.security,
            &security,
            [
                FtpSecurity::ExplicitTls,
                FtpSecurity::ImplicitTls,
                FtpSecurity::Plain,
            ],
            |value| strings::ftp_security_label(*value).to_owned(),
            |value| ProtocolEdit::Ftp(FtpEdit::Security(value)),
        ))
        .push(rows.text(
            FieldId::FtpUsername,
            strings::EDITOR_LABEL_FTP_USERNAME,
            strings::EDITOR_PLACEHOLDER_FTP_USERNAME,
            &form.username,
            &username,
            strings::EDITOR_INHERIT_NONE,
            |value| ProtocolEdit::Ftp(FtpEdit::Username(value)),
        ))
        .push(rows.flag(
            FieldId::FtpPassive,
            strings::EDITOR_FTP_PASSIVE,
            &[strings::EDITOR_FTP_PASSIVE_NOTE],
            &form.passive,
            &passive,
            strings::on_off_label,
            |on| ProtocolEdit::Ftp(FtpEdit::Passive(on)),
        ))
        .into()
}
