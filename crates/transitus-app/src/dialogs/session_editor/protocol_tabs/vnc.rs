//! The VNC tab: its draft, edits and sections.

use iced::widget::column;

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum VncEdit {
    Security(VncSecurityPreference),
    Username(String),
    Plaintext(bool),
    ViewOnly(bool),
    Scale(VncScaleMode),
    Clipboard(VncClipboard),
    /// Show the action bar over the remote desktop.
    ActionBar(bool),
}

impl VncEdit {
    pub(super) fn field(&self) -> FieldId {
        match self {
            Self::Security(_) => FieldId::VncSecurity,
            Self::Username(_) => FieldId::VncUsername,
            Self::Plaintext(_) => FieldId::VncPlaintext,
            Self::ViewOnly(_) => FieldId::VncViewOnly,
            Self::Scale(_) => FieldId::VncScale,
            Self::Clipboard(_) => FieldId::VncClipboard,
            Self::ActionBar(_) => FieldId::VncActionBar,
        }
    }
}

/// The VNC tab. Host, port, credential and jump host (the SSH tunnel) are on the General
/// tab; the password comes from the vault credential.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct VncForm {
    pub security: Unit<VncSecurityPreference>,
    /// The user name as typed; an empty one is "explicitly none".
    pub username: Unit<String>,
    pub allow_plaintext_credentials: Unit<bool>,
    pub view_only: Unit<bool>,
    pub scale: Unit<VncScaleMode>,
    pub clipboard: Unit<VncClipboard>,
    /// The action bar over the remote desktop.
    pub action_bar: Unit<bool>,
}

impl VncForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::VncSecurity => self.security = from.security,
            FieldId::VncUsername => self.username.clone_from(&from.username),
            FieldId::VncPlaintext => {
                self.allow_plaintext_credentials = from.allow_plaintext_credentials;
            }
            FieldId::VncViewOnly => self.view_only = from.view_only,
            FieldId::VncScale => self.scale = from.scale,
            FieldId::VncClipboard => self.clipboard = from.clipboard,
            FieldId::VncActionBar => self.action_bar = from.action_bar,
            _ => return false,
        }
        true
    }

    pub(super) fn from_config(config: &VncSessionConfig) -> Self {
        let display = &config.display;
        Self {
            security: Unit::new(display.security),
            username: Unit::new(display.username.clone()),
            allow_plaintext_credentials: Unit::new(display.allow_plaintext_credentials),
            view_only: Unit::new(display.view_only),
            scale: Unit::new(display.scale),
            clipboard: Unit::new(display.clipboard),
            action_bar: Unit::new(config.action_bar),
        }
    }

    pub(super) fn edit(&mut self, edit: VncEdit) {
        match edit {
            VncEdit::Security(value) => self.security.set(value),
            VncEdit::Username(value) => self.username.set(value),
            VncEdit::Plaintext(value) => self.allow_plaintext_credentials.set(value),
            VncEdit::ViewOnly(value) => self.view_only.set(value),
            VncEdit::Scale(value) => self.scale.set(value),
            VncEdit::Clipboard(value) => self.clipboard.set(value),
            VncEdit::ActionBar(value) => self.action_bar.set(value),
        }
    }

    pub(super) fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::VncSecurity => self.security.reset(),
            FieldId::VncUsername => self.username.reset(),
            FieldId::VncPlaintext => self.allow_plaintext_credentials.reset(),
            FieldId::VncViewOnly => self.view_only.reset(),
            FieldId::VncScale => self.scale.reset(),
            FieldId::VncClipboard => self.clipboard.reset(),
            FieldId::VncActionBar => self.action_bar.reset(),
            _ => {}
        }
    }

    pub(super) fn apply(&self, config: &mut VncSessionConfig, policy: &FieldPolicy) {
        let display = &mut config.display;
        if policy.allows(FieldId::VncSecurity) {
            display.security = self.security.stored();
        }
        if policy.allows(FieldId::VncUsername) {
            // Control characters never reach the server; an empty name is "explicitly none".
            display.username = self.username.get().map(|name| {
                name.trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect::<String>()
            });
        }
        if policy.allows(FieldId::VncPlaintext) {
            display.allow_plaintext_credentials = self.allow_plaintext_credentials.stored();
        }
        if policy.allows(FieldId::VncViewOnly) {
            display.view_only = self.view_only.stored();
        }
        if policy.allows(FieldId::VncScale) {
            display.scale = self.scale.stored();
        }
        if policy.allows(FieldId::VncClipboard) {
            display.clipboard = self.clipboard.stored();
        }
        if policy.allows(FieldId::VncActionBar) {
            config.action_bar = self.action_bar.stored();
        }
    }
}

pub(super) fn vnc_view<'a>(fields: &FieldView<'_>, form: &VncForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let group = effective.vnc.as_ref();
    let security = rows.inherited(group, VncSettings::builtin, |s| &s.security, |r| r.security);
    let plaintext = rows.inherited(
        group,
        VncSettings::builtin,
        |s| &s.allow_plaintext_credentials,
        |r| r.allow_plaintext_credentials,
    );
    let view_only = rows.inherited(
        group,
        VncSettings::builtin,
        |s| &s.view_only,
        |r| r.view_only,
    );
    let scale = rows.inherited(group, VncSettings::builtin, |s| &s.scale, |r| r.scale);
    let clipboard = rows.inherited(
        group,
        VncSettings::builtin,
        |s| &s.clipboard,
        |r| r.clipboard,
    );
    let username = login_name(&rows, fields);

    let security_section = fields.section(SectionId::Security, || {
        column![
            rows.pick(
                FieldId::VncSecurity,
                strings::EDITOR_LABEL_VNC_SECURITY,
                &[],
                &form.security,
                &security,
                [
                    VncSecurityPreference::Auto,
                    VncSecurityPreference::VeNCrypt,
                    VncSecurityPreference::Ra2,
                    VncSecurityPreference::Ard,
                    VncSecurityPreference::MsLogonIi,
                    VncSecurityPreference::VncAuth,
                    VncSecurityPreference::Tight,
                    VncSecurityPreference::None,
                ],
                |value| strings::vnc_security_label(*value).to_owned(),
                |value| ProtocolEdit::Vnc(VncEdit::Security(value)),
            ),
            rows.text(
                FieldId::VncUsername,
                strings::EDITOR_LABEL_VNC_USERNAME,
                strings::EDITOR_PLACEHOLDER_VNC_USERNAME,
                &form.username,
                &username,
                strings::EDITOR_INHERIT_NONE,
                |value| ProtocolEdit::Vnc(VncEdit::Username(value)),
            ),
            rows.pick(
                FieldId::VncPlaintext,
                strings::EDITOR_LABEL_VNC_PLAINTEXT,
                &[],
                &form.allow_plaintext_credentials,
                &plaintext,
                [false, true],
                |value| strings::vnc_allow_label(*value).to_owned(),
                |value| ProtocolEdit::Vnc(VncEdit::Plaintext(value)),
            ),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let display_section = fields.section(SectionId::Display, || {
        column![
            rows.pick(
                FieldId::VncViewOnly,
                strings::EDITOR_LABEL_VNC_VIEW_ONLY,
                &[],
                &form.view_only,
                &view_only,
                [false, true],
                |value| strings::vnc_yes_no(*value).to_owned(),
                |value| ProtocolEdit::Vnc(VncEdit::ViewOnly(value)),
            ),
            rows.pick(
                FieldId::VncScale,
                strings::EDITOR_LABEL_VNC_SCALE,
                &[],
                &form.scale,
                &scale,
                [VncScaleMode::Smart, VncScaleMode::Fit, VncScaleMode::Actual],
                |value| strings::vnc_scale_label(*value).to_owned(),
                |value| ProtocolEdit::Vnc(VncEdit::Scale(value)),
            ),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let clipboard_section = fields.section(SectionId::Clipboard, || {
        rows.pick(
            FieldId::VncClipboard,
            strings::EDITOR_LABEL_VNC_CLIPBOARD,
            &[],
            &form.clipboard,
            &clipboard,
            [
                VncClipboard::Off,
                VncClipboard::ToRemote,
                VncClipboard::FromRemote,
                VncClipboard::Both,
            ],
            |value| strings::vnc_clipboard_label(*value).to_owned(),
            |value| ProtocolEdit::Vnc(VncEdit::Clipboard(value)),
        )
    });
    let action_bar_section = fields.section(SectionId::ActionBar, || {
        action_bar_row(fields, FieldId::VncActionBar, &form.action_bar, |on| {
            ProtocolEdit::Vnc(VncEdit::ActionBar(on))
        })
    });
    column![
        security_section,
        display_section,
        clipboard_section,
        action_bar_section
    ]
    .spacing(ROW_GAP)
    .into()
}
