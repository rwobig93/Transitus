//! The RDP tab's view.

use iced::widget::{Column, column, row};

use super::*;

/// The words for what an RDP security choice means in a caption or a locked row.
pub(super) fn nla_label(nla: bool) -> &'static str {
    strings::rdp_security_label(if nla {
        RdpSecurity::Nla
    } else {
        RdpSecurity::TlsOnly
    })
}

pub(super) fn rdp_view<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let effective = fields.form.resolution().effective();
    let group = effective.rdp.as_ref();
    let inherited_security =
        rows.inherited(group, RdpSettings::builtin, |s| &s.security, |r| r.security);
    let inherited_nla = Inherited {
        value: inherited_security.value == RdpSecurity::Nla,
        source: inherited_security.source,
    };
    let scale = rows.inherited(group, RdpSettings::builtin, |s| &s.scale, |r| r.scale);
    let inherited_scale = Inherited {
        value: scale
            .value
            .percent()
            .map(|percent| percent.to_string())
            .unwrap_or_default(),
        source: scale.source,
    };
    let nla = *form.nla.shown(&inherited_nla.value);
    let security = fields.section(SectionId::Security, || {
        let mut content = column![rows.flag(
            FieldId::RdpNla,
            strings::EDITOR_RDP_NLA,
            &[],
            &form.nla,
            &inherited_nla,
            nla_label,
            |on| ProtocolEdit::Rdp(RdpEdit::Nla(on)),
        )]
        .spacing(ROW_GAP);
        // The notices belong to the NLA row and go with it.
        if fields.row_shown() {
            if fields.form.field_state(FieldId::RdpNla) == RowState::AdminLocked {
                let notice = if nla {
                    strings::EDITOR_RDP_NLA_REQUIRED
                } else {
                    strings::EDITOR_RDP_NLA_STORED_OFF
                };
                content = content.push(framed(text(notice).style(text::danger)));
            } else if !nla && !fields.unchanged(FieldId::RdpNla) {
                content = content.push(framed(
                    text(strings::EDITOR_RDP_NLA_OFF).style(text::danger),
                ));
            }
        }
        content.into()
    });
    let display = fields.section(SectionId::Display, || {
        column![
            rows.text(
                FieldId::RdpScale,
                strings::EDITOR_RDP_SCALE,
                strings::EDITOR_RDP_SCALE_PLACEHOLDER,
                &form.scale,
                &inherited_scale,
                strings::EDITOR_INHERIT_FOLLOW_SCREEN,
                |value| ProtocolEdit::Rdp(RdpEdit::Scale(value)),
            ),
            rdp_monitor_rows(fields, form, &context.monitors, context.listing_hosts),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let redirection = fields.section(SectionId::Redirection, || {
        column![rdp_channel_rows(fields, form), rdp_audio_row(fields, form)]
            .spacing(ROW_GAP)
            .into()
    });
    let smartcard = fields.section(SectionId::SmartCard, || {
        column![
            rdp_smartcard_rows(
                fields,
                form,
                &context.smartcard_readers,
                context.listing_hosts,
            ),
            rdp_smartcard_sign_in_rows(fields, form),
            rdp_webauthn_rows(fields, form),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let performance = fields.section(SectionId::Performance, || {
        column![
            rdp_h264_row(fields, form),
            rdp_graphics_pipeline_row(fields, form)
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let action_bar = fields.section(SectionId::ActionBar, || {
        column![
            action_bar_row(fields, FieldId::RdpActionBar, &form.action_bar, |on| {
                ProtocolEdit::Rdp(RdpEdit::ActionBar(on))
            }),
            rdp_bar_position_row(fields, form),
        ]
        .spacing(ROW_GAP)
        .into()
    });
    let gateway = fields.section(SectionId::Gateway, || {
        rdp_gateway_rows(fields, form, context)
    });
    column![
        security,
        display,
        redirection,
        smartcard,
        performance,
        action_bar,
        gateway
    ]
    .spacing(ROW_GAP)
    .into()
}

pub(super) const fn usage_label(usage: RdpGatewayUsage) -> &'static str {
    match usage {
        RdpGatewayUsage::Always => strings::EDITOR_RDP_GATEWAY_USAGE_ALWAYS,
        RdpGatewayUsage::WhenDirectFails => strings::EDITOR_RDP_GATEWAY_USAGE_WHEN_DIRECT_FAILS,
        RdpGatewayUsage::BypassLocal => strings::EDITOR_RDP_GATEWAY_USAGE_BYPASS_LOCAL,
    }
}

pub(super) const fn transport_label(transport: RdpGatewayTransport) -> &'static str {
    match transport {
        RdpGatewayTransport::Http => strings::EDITOR_RDP_GATEWAY_TRANSPORT_HTTP,
        RdpGatewayTransport::RpcOverHttp => strings::EDITOR_RDP_GATEWAY_TRANSPORT_RPC,
    }
}

/// The RD Gateway group of the RDP tab: the unit's pick (inherit, none or custom) and, once the
/// session sets a custom gateway, its host, port, sign-in, usage and transport.
pub(super) fn rdp_gateway_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    context: &EditorContext,
) -> Element<'a, Message> {
    let gateway = &form.gateway;
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.gateway,
        |r| r.gateway,
    );
    let edit = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let mode = *gateway.mode.shown(&GatewayMode::of(&inherited.value));
    let state = state(
        gateway.mode.is_set(),
        &strings::rdp_gateway_words(&inherited.value),
        &inherited.source,
    );
    let modes: Vec<Choice<GatewayMode>> = GatewayMode::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: value.label().to_owned(),
        })
        .collect();
    let group = column![fields.unit_row(
        FieldId::RdpGateway,
        strings::EDITOR_RDP_GATEWAY,
        &state,
        mode.label().to_owned(),
        move || fields.choice(FieldId::RdpGateway, modes, Some(&mode), move |value| {
            edit(RdpEdit::GatewayMode(value))
        }),
    )]
    .spacing(ROW_GAP);
    if !gateway.is_custom() || !fields.applies(FieldId::RdpGateway) {
        return group.into();
    }
    rdp_gateway_custom_rows(fields, gateway, context, group).into()
}

/// The rows that belong to a custom gateway, added below its pick.
fn rdp_gateway_custom_rows<'a>(
    fields: &FieldView<'_>,
    gateway: &GatewayForm,
    context: &EditorContext,
    mut group: Column<'a, Message>,
) -> Column<'a, Message> {
    let edit = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    // The rows below belong to the unit, so they are drawn as typed even in a bulk edit.
    let below = fields.dependent();
    let (host, port) = (gateway.host.clone(), gateway.port.clone());
    group = group
        .push(below.row(
            FieldId::RdpGatewayHost,
            strings::EDITOR_RDP_GATEWAY_HOST,
            gateway.host.clone(),
            move || {
                below
                    .input(
                        FieldId::RdpGatewayHost,
                        strings::EDITOR_PLACEHOLDER_HOST,
                        &host,
                    )
                    .on_input(move |value| edit(RdpEdit::GatewayHost(value)))
                    .into()
            },
        ))
        .push(below.row(
            FieldId::RdpGatewayPort,
            strings::EDITOR_RDP_GATEWAY_PORT,
            gateway.port.clone(),
            move || {
                below
                    .input(
                        FieldId::RdpGatewayPort,
                        strings::EDITOR_RDP_GATEWAY_PORT_PLACEHOLDER,
                        &port,
                    )
                    .on_input(move |value| edit(RdpEdit::GatewayPort(value)))
                    .into()
            },
        ));
    let sign_ins: Vec<Choice<GatewaySignIn>> = GatewaySignIn::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: value.label().to_owned(),
        })
        .collect();
    let sign_in = gateway.sign_in;
    group = group.push(below.row(
        FieldId::RdpGatewaySignIn,
        strings::EDITOR_RDP_GATEWAY_SIGN_IN,
        sign_in.label().to_owned(),
        move || {
            below.choice(
                FieldId::RdpGatewaySignIn,
                sign_ins,
                Some(&sign_in),
                move |value| edit(RdpEdit::GatewaySignIn(value)),
            )
        },
    ));
    if sign_in == GatewaySignIn::Vault {
        let vault = gateway.vault;
        let credentials = credential_options(context, vault);
        let shown = credentials
            .iter()
            .find(|choice| choice.value == vault)
            .map(|choice| choice.label.clone())
            .unwrap_or_default();
        group = group.push(below.row(
            FieldId::RdpGatewayVault,
            strings::EDITOR_RDP_GATEWAY_VAULT,
            shown,
            move || {
                below.choice(
                    FieldId::RdpGatewayVault,
                    credentials,
                    Some(&vault),
                    move |value| edit(RdpEdit::GatewayVault(value)),
                )
            },
        ));
    }
    let usages: Vec<Choice<RdpGatewayUsage>> = RdpGatewayUsage::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: usage_label(value).to_owned(),
        })
        .collect();
    let usage = gateway.usage;
    group = group.push(below.row(
        FieldId::RdpGatewayUsage,
        strings::EDITOR_RDP_GATEWAY_USAGE,
        usage_label(usage).to_owned(),
        move || {
            below.choice(
                FieldId::RdpGatewayUsage,
                usages,
                Some(&usage),
                move |value| edit(RdpEdit::GatewayUsage(value)),
            )
        },
    ));
    let transports: Vec<Choice<RdpGatewayTransport>> = RdpGatewayTransport::ALL
        .into_iter()
        .map(|value| Choice {
            value,
            label: transport_label(value).to_owned(),
        })
        .collect();
    let transport = gateway.transport;
    group = group.push(below.row(
        FieldId::RdpGatewayTransport,
        strings::EDITOR_RDP_GATEWAY_TRANSPORT,
        transport_label(transport).to_owned(),
        move || {
            below.choice(
                FieldId::RdpGatewayTransport,
                transports,
                Some(&transport),
                move |value| edit(RdpEdit::GatewayTransport(value)),
            )
        },
    ));
    group
}

/// The edge the remote action bar sits on, on the RDP tab only (the VNC bar has one place).
pub(super) fn rdp_bar_position_row<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.action_bar_position,
        |r| r.action_bar_position,
    );
    rows.pick(
        FieldId::RdpActionBarPosition,
        strings::EDITOR_RDP_ACTION_BAR_POSITION,
        &[],
        &form.action_bar_position,
        &inherited,
        RdpBarPosition::ALL,
        |value| strings::rdp_bar_position_label(*value).to_owned(),
        |value| ProtocolEdit::Rdp(RdpEdit::ActionBarPosition(value)),
    )
}

/// The remote action bar row, which the RDP and VNC tabs share.
pub(super) fn action_bar_row<'a>(
    fields: &FieldView<'_>,
    field: FieldId,
    unit: &Unit<bool>,
    edit: fn(bool) -> ProtocolEdit,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().remote_desktop.as_ref(),
        RemoteDesktopUiSettings::builtin,
        |s| &s.action_bar,
        |r| r.action_bar,
    );
    rows.flag(
        field,
        strings::EDITOR_LABEL_REMOTE_ACTION_BAR,
        &[],
        unit,
        &inherited,
        strings::on_off_label,
        edit,
    )
}

/// The display row of the RDP tab: the tab or the local monitors, as the account dialog offers
/// them. Hidden when the platform lists no monitors and the session shows the default choice.
pub(super) fn rdp_monitor_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    monitors: &[Monitor],
    listing: bool,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let inherited = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.monitors,
        |r| r.monitors,
    );
    let own = form.monitors.is_set();
    let choice = form.monitors.shown(&inherited.value).clone();
    if monitors.is_empty() && choice.is_default() && !own && !listing {
        return column![].into();
    }
    let words = |choice: &RdpMonitorChoice| {
        if choice.on_monitors {
            strings::RDP_DISPLAY_ON_MONITORS
        } else {
            strings::RDP_DISPLAY_IN_TAB
        }
    };
    let state = state(own, words(&inherited.value), &inherited.source);
    let shown = words(&choice).to_owned();
    // A change to a choice the session inherits starts from that choice.
    let base = (!own && !fields.is_bulk()).then(|| inherited.value.clone());
    let monitors = monitors.to_vec();
    fields.unit_row(
        FieldId::RdpMonitors,
        strings::EDITOR_RDP_DISPLAY,
        &state,
        shown,
        move || {
            if listing {
                return text(strings::EDITOR_RDP_HOSTS_LISTING).into();
            }
            monitor_picker::choice_view(&monitors, &choice, true, move |change| {
                let edit = match &base {
                    Some(base) => RdpEdit::MonitorsOver(base.clone(), change),
                    None => RdpEdit::Monitors(change),
                };
                Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)))
            })
        },
    )
}

/// What an inherited drive share reads as in a caption and the folder field.
pub(super) fn drive_words(share: &RdpShare<RdpDriveShare>) -> String {
    match share {
        RdpShare::Off => strings::EDITOR_RDP_DRIVE_NONE.to_owned(),
        RdpShare::On(share) => {
            strings::editor_inherited_share(&share.path.display().to_string(), share.read_only)
        }
    }
}

/// The clipboard and drive rows of the RDP tab. A folder that is not shared yet shows
/// the warning and needs it accepted before the session can be saved.
pub(super) fn rdp_channel_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let clipboard = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.clipboard,
        |r| r.clipboard,
    );
    let clipboard_row = rows.pick(
        FieldId::RdpClipboard,
        strings::EDITOR_RDP_CLIPBOARD,
        &[],
        &form.clipboard,
        &clipboard,
        [
            ClipboardSharing::Off,
            ClipboardSharing::ToRemote,
            ClipboardSharing::FromRemote,
            ClipboardSharing::Both,
        ],
        |value| strings::vnc_clipboard_label(*value).to_owned(),
        |value| ProtocolEdit::Rdp(RdpEdit::Clipboard(value)),
    );
    column![clipboard_row]
        .extend(rdp_drive_rows(fields, form))
        .spacing(ROW_GAP)
        .into()
}

/// The shared drive: its folder, its access and, while the folder is new, the warning that
/// has to be accepted.
fn rdp_drive_rows<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Vec<Element<'a, Message>> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let drive = rows.inherited(group, RdpSettings::builtin, |s| &s.drive, |r| r.drive);
    let inherited_folder = match &drive.value {
        RdpShare::Off => String::new(),
        RdpShare::On(share) => share.path.display().to_string(),
    };
    let own = form.drive.folder.is_set();
    let folder = form
        .drive
        .folder
        .get()
        .cloned()
        .unwrap_or_else(|| inherited_folder.clone());
    let shown_folder = if folder.trim().is_empty() {
        strings::EDITOR_RDP_DRIVE_NONE.to_owned()
    } else {
        folder.clone()
    };
    let drive_state = state(own, &drive_words(&drive.value), &drive.source);
    let mut shown = vec![fields.unit_row(
        FieldId::RdpDrive,
        strings::EDITOR_RDP_DRIVE,
        &drive_state,
        shown_folder,
        move || {
            fields
                .input(
                    FieldId::RdpDrive,
                    strings::EDITOR_RDP_DRIVE_PLACEHOLDER,
                    &folder,
                )
                .on_input(move |v| rdp(RdpEdit::DriveFolder(v)))
                .into()
        },
    )];
    let editable = fields.form.field_state(FieldId::RdpDrive) == RowState::Editable;
    let inherited_read_only = match &drive.value {
        RdpShare::Off => false,
        RdpShare::On(share) => share.read_only,
    };
    let read_only = if own || fields.is_bulk() {
        form.drive.read_only
    } else {
        inherited_read_only
    };
    // A bulk edit can change the access of folders it does not show; a session changes the access
    // of the folder it shares itself.
    let has_folder = !form.drive.path().is_empty() || fields.is_bulk();
    let needs_acceptance = if fields.is_bulk() {
        (!fields.unchanged(FieldId::RdpDrive) && form.drive.needs_acceptance())
            || (!fields.unchanged(FieldId::RdpDriveReadOnly) && !read_only)
    } else {
        form.drive.needs_acceptance()
    };
    let inherited_folder_shown = !own && !inherited_folder.is_empty();
    let notes: &[&'static str] = if inherited_folder_shown {
        &[strings::EDITOR_INHERIT_SET_ABOVE]
    } else {
        &[]
    };
    shown.push(fields.toggle_row(
        FieldId::RdpDriveReadOnly,
        strings::EDITOR_RDP_DRIVE_READ_ONLY,
        notes,
        strings::editor_rdp_drive_access(read_only).to_owned(),
        read_only,
        has_folder.then_some(move |on| rdp(RdpEdit::DriveReadOnly(on))),
    ));
    if editable && needs_acceptance && fields.row_shown() {
        let warning = if read_only {
            strings::EDITOR_RDP_DRIVE_WARNING_READ_ONLY
        } else {
            strings::EDITOR_RDP_DRIVE_WARNING
        };
        shown.push(framed(
            column![
                text(warning).style(text::danger),
                check_line(
                    strings::EDITOR_RDP_DRIVE_ACCEPT,
                    form.drive.accepted,
                    move |on| { rdp(RdpEdit::DriveAccepted(on)) }
                ),
            ]
            .spacing(2),
        ));
    }
    shown
}

/// The reader choices of the smart card row: none, the local readers, and the stored
/// reader when it is not attached now.
pub(super) fn smartcard_choices(
    readers: &[String],
    current: Option<&str>,
) -> Vec<Choice<Option<String>>> {
    let mut choices = vec![Choice {
        label: strings::EDITOR_RDP_SMARTCARD_NONE.to_owned(),
        value: None,
    }];
    choices.extend(readers.iter().map(|reader| Choice {
        label: reader.clone(),
        value: Some(reader.clone()),
    }));
    if let Some(current) = current.filter(|current| !readers.iter().any(|r| r == current)) {
        choices.push(Choice {
            label: strings::editor_rdp_smartcard_missing(current),
            value: Some(current.to_owned()),
        });
    }
    choices
}

/// The smart card share the session inherits: the reader (none when nothing is redirected) and
/// whether it signs in without NLA.
pub(super) fn inherited_smartcard(fields: &FieldView<'_>) -> Inherited<(Option<String>, bool)> {
    let rows = UnitRows::new(fields);
    let share = rows.inherited(
        fields.form.resolution().effective().rdp.as_ref(),
        RdpSettings::builtin,
        |s| &s.smartcard,
        |r| r.smartcard,
    );
    Inherited {
        value: match share.value {
            RdpShare::Off => (None, false),
            RdpShare::On(share) => (Some(share.reader), share.sign_in_without_nla),
        },
        source: share.source,
    }
}

/// The smart card row of the RDP tab: one local reader, picked from the attached ones.
pub(super) fn rdp_smartcard_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
    readers: &[String],
    listing: bool,
) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let inherited = inherited_smartcard(fields);
    let words = |reader: &Option<String>| {
        reader
            .clone()
            .unwrap_or_else(|| strings::EDITOR_RDP_SMARTCARD_NONE.to_owned())
    };
    let own = form.smartcard.is_set();
    let current = form.smartcard.shown(&inherited.value.0).clone();
    let shown = words(&current);
    let choices = smartcard_choices(readers, current.as_deref());
    let unit = state(own, &words(&inherited.value.0), &inherited.source);
    let mut rows = column![fields.unit_row(
        FieldId::RdpSmartCard,
        strings::EDITOR_RDP_SMARTCARD,
        &unit,
        shown,
        {
            let current = current.clone();
            move || {
                if listing {
                    return text(strings::EDITOR_RDP_HOSTS_LISTING).into();
                }
                row![
                    fields.choice(
                        FieldId::RdpSmartCard,
                        choices,
                        Some(&current),
                        move |v| rdp(RdpEdit::SmartCardReader(v))
                    ),
                    ButtonKind::Secondary
                        .button(strings::EDITOR_RDP_SMARTCARD_REFRESH)
                        .on_press(Message::RefreshReaders)
                ]
                .spacing(8)
                .into()
            }
        },
    )]
    .spacing(ROW_GAP);
    let editable = fields.form.field_state(FieldId::RdpSmartCard) == RowState::Editable;
    if editable
        && current.is_some()
        && !fields.unchanged(FieldId::RdpSmartCard)
        && fields.row_shown()
    {
        rows = rows.push(framed(
            text(strings::EDITOR_RDP_SMARTCARD_WARNING).style(text::danger),
        ));
    }
    rows.into()
}

/// The smart card sign-in row of the RDP tab, under the reader: only with a reader
/// picked. Turning it on turns NLA off for this session and shows why that is a risk; an admin
/// policy that forbids it locks the row off. While the session inherits the reader, the choice
/// is shown and set together with the reader.
pub(super) fn rdp_smartcard_sign_in_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
) -> Element<'a, Message> {
    let inherited = inherited_smartcard(fields);
    if form.smartcard.shown(&inherited.value.0).is_none() && !fields.is_bulk() {
        return column![].into();
    }
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let own = form.smartcard.is_set() || fields.is_bulk();
    let editable = fields.form.field_state(FieldId::RdpSmartCardSignIn) == RowState::Editable;
    let sign_in = if own {
        form.smartcard_sign_in
    } else {
        inherited.value.1
    };
    let on = sign_in && editable;
    let notes: &[&'static str] = if own {
        &[]
    } else {
        &[strings::EDITOR_INHERIT_SET_ABOVE]
    };
    let mut rows = column![fields.toggle_row(
        FieldId::RdpSmartCardSignIn,
        strings::EDITOR_RDP_SMARTCARD_SIGN_IN,
        notes,
        strings::vnc_yes_no(on).to_owned(),
        on,
        own.then_some(move |on| rdp(RdpEdit::SmartCardSignIn(on))),
    )]
    .spacing(ROW_GAP);
    if on && !fields.unchanged(FieldId::RdpSmartCardSignIn) && fields.row_shown() {
        rows = rows.push(framed(
            text(strings::EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING).style(text::danger),
        ));
    }
    rows.into()
}

/// The WebAuthn rows of the RDP tab: redirection, and under it the request prompt, which only
/// matters while redirection is on. An administrator who forbids redirection locks the first row
/// off, and one who requires the prompt locks the second on.
pub(super) fn rdp_webauthn_rows<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
) -> Element<'a, Message> {
    let rdp = |edit: RdpEdit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited_redirect =
        rows.inherited(group, RdpSettings::builtin, |s| &s.webauthn, |r| r.webauthn);
    let inherited_prompt = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.webauthn_prompt,
        |r| r.webauthn_prompt,
    );
    let redirect_locked = fields.form.field_state(FieldId::RdpWebAuthn) == RowState::AdminLocked;
    let prompt_locked =
        fields.form.field_state(FieldId::RdpWebAuthnPrompt) == RowState::AdminLocked;
    let redirect_on = !redirect_locked && *form.webauthn.shown(&inherited_redirect.value);
    let prompt_on = prompt_locked || *form.webauthn_prompt.shown(&inherited_prompt.value);

    let mut redirect_notes = vec![strings::EDITOR_RDP_WEBAUTHN_HELP];
    if cfg!(target_os = "linux") {
        redirect_notes.push(strings::EDITOR_RDP_WEBAUTHN_LINUX);
    }
    if redirect_locked {
        redirect_notes.push(strings::EDITOR_RDP_WEBAUTHN_LOCKED);
    }
    let redirect_state = state(
        form.webauthn.is_set(),
        strings::vnc_yes_no(inherited_redirect.value),
        &inherited_redirect.source,
    );
    let mut column = column![fields.noted_unit_toggle_row(
        FieldId::RdpWebAuthn,
        strings::EDITOR_RDP_WEBAUTHN,
        &redirect_notes,
        &redirect_state,
        strings::vnc_yes_no(redirect_on).to_owned(),
        redirect_on,
        move |on| rdp(RdpEdit::WebAuthn(on)),
    )]
    .spacing(ROW_GAP);

    let mut prompt_notes = vec![strings::EDITOR_RDP_WEBAUTHN_PROMPT_HELP];
    if prompt_locked {
        prompt_notes.push(strings::EDITOR_RDP_WEBAUTHN_PROMPT_LOCKED);
    }
    let prompt_state = state(
        form.webauthn_prompt.is_set(),
        strings::vnc_yes_no(inherited_prompt.value),
        &inherited_prompt.source,
    );
    // A bulk edit cannot know whether each session redirects, so it keeps the row usable.
    let prompt_usable = redirect_on || fields.is_bulk();
    let prompt_shown = strings::vnc_yes_no(prompt_on).to_owned();
    column = column.push(if prompt_usable {
        fields.noted_unit_toggle_row(
            FieldId::RdpWebAuthnPrompt,
            strings::EDITOR_RDP_WEBAUTHN_PROMPT,
            &prompt_notes,
            &prompt_state,
            prompt_shown,
            prompt_on,
            move |on| rdp(RdpEdit::WebAuthnPrompt(on)),
        )
    } else {
        fields.toggle_row(
            FieldId::RdpWebAuthnPrompt,
            strings::EDITOR_RDP_WEBAUTHN_PROMPT,
            &prompt_notes,
            prompt_shown,
            prompt_on,
            None::<fn(bool) -> Message>,
        )
    });
    let editable = fields.form.field_state(FieldId::RdpWebAuthnPrompt) == RowState::Editable;
    if editable
        && prompt_usable
        && !prompt_on
        && !fields.unchanged(FieldId::RdpWebAuthnPrompt)
        && fields.row_shown()
    {
        column = column.push(framed(
            text(strings::EDITOR_RDP_WEBAUTHN_PROMPT_OFF_WARNING).style(text::danger),
        ));
    }
    column.into()
}

/// The audio output row of the RDP tab: off unless the session turns it on, and locked off by
/// an administrator who forbids it.
pub(super) fn rdp_audio_row<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.audio_output,
        |r| r.audio_output,
    );
    let locked = fields.form.field_state(FieldId::RdpAudioOutput) == RowState::AdminLocked;
    let on = !locked && *form.audio_output.shown(&inherited.value);
    let mut notes = vec![strings::EDITOR_RDP_AUDIO_OUTPUT_HELP];
    if locked {
        notes.push(strings::EDITOR_RDP_AUDIO_OUTPUT_LOCKED);
    }
    let unit_state = state(
        form.audio_output.is_set(),
        strings::vnc_yes_no(inherited.value),
        &inherited.source,
    );
    fields.noted_unit_toggle_row(
        FieldId::RdpAudioOutput,
        strings::EDITOR_RDP_AUDIO_OUTPUT,
        &notes,
        &unit_state,
        strings::vnc_yes_no(on).to_owned(),
        on,
        |on| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::AudioOutput(on)))),
    )
}

/// The notes under the H.264 row.
pub(super) fn rdp_h264_notes(locked: bool) -> Vec<&'static str> {
    let mut notes = vec![strings::EDITOR_RDP_H264_HELP];
    if locked {
        notes.push(strings::EDITOR_RDP_H264_LOCKED);
    }
    notes
}

/// The graphics pipeline row of the RDP tab: off unless the session turns it on.
pub(super) fn rdp_graphics_pipeline_row<'a>(
    fields: &FieldView<'_>,
    form: &RdpForm,
) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited = rows.inherited(
        group,
        RdpSettings::builtin,
        |s| &s.graphics_pipeline,
        |r| r.graphics_pipeline,
    );
    let on = *form.graphics_pipeline.shown(&inherited.value);
    let unit_state = state(
        form.graphics_pipeline.is_set(),
        strings::vnc_yes_no(inherited.value),
        &inherited.source,
    );
    fields.noted_unit_toggle_row(
        FieldId::RdpGraphicsPipeline,
        strings::EDITOR_RDP_GRAPHICS_PIPELINE,
        &[strings::EDITOR_RDP_GRAPHICS_PIPELINE_HELP],
        &unit_state,
        strings::vnc_yes_no(on).to_owned(),
        on,
        |on| {
            Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(
                RdpEdit::GraphicsPipeline(on),
            )))
        },
    )
}

/// The H.264 graphics row of the RDP tab: off unless the session turns it on, and locked off by
/// an administrator who forbids it.
pub(super) fn rdp_h264_row<'a>(fields: &FieldView<'_>, form: &RdpForm) -> Element<'a, Message> {
    let rows = UnitRows::new(fields);
    let group = fields.form.resolution().effective().rdp.as_ref();
    let inherited = rows.inherited(group, RdpSettings::builtin, |s| &s.h264, |r| r.h264);
    let locked = fields.form.field_state(FieldId::RdpH264) == RowState::AdminLocked;
    let on = !locked && *form.h264.shown(&inherited.value);
    let notes = rdp_h264_notes(locked);
    let unit_state = state(
        form.h264.is_set(),
        strings::vnc_yes_no(inherited.value),
        &inherited.source,
    );
    fields.noted_unit_toggle_row(
        FieldId::RdpH264,
        strings::EDITOR_RDP_H264,
        &notes,
        &unit_state,
        strings::vnc_yes_no(on).to_owned(),
        on,
        |on| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::H264(on)))),
    )
}
