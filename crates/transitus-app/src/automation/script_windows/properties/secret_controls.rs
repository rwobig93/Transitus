//! The vault and script secret controls of a parameter.

use iced::widget::column;

use super::*;

impl PropertiesWindow {
    /// The vault entry and field a parameter reads its default from: pick lists of the entries
    /// and of their non-secret fields while the vault is open, Unlock while it is locked. Only
    /// names are shown, never a value, and no password field is offered.
    pub(super) fn vault_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
    ) -> Element<'a, Message> {
        let editable = self.editable();
        let pick = param.vault();
        let mut body = column![].spacing(style::SPACE_XS);
        match &self.entries {
            Some(EntryListing::Locked) => {
                body = body.push(
                    ButtonKind::Secondary
                        .compact(strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE)
                        .on_press_maybe((!self.unlocking).then_some(Message::Unlock)),
                );
            }
            Some(EntryListing::NoVault) => {
                body = body.push(ScriptText::note(
                    strings::SCRIPT_PROPS_VAULT_NO_VAULT.to_owned(),
                ));
            }
            Some(EntryListing::Unopened) => {
                body = body.push(ScriptText::note(strings::EDITOR_VAULT_UNOPENED.to_owned()));
            }
            Some(EntryListing::Failed(error)) => {
                body = body.push(ScriptText::warning(
                    strings::script_props_vault_entries_failed(error),
                ));
            }
            Some(EntryListing::Open(_)) | None => {}
        }
        let listing = self.entries.as_ref();
        let names = listing.map(EntryListing::names).unwrap_or_default();
        let unopened = matches!(listing, Some(EntryListing::Unopened));
        let entries = credential_choices(&names, pick.entry, unopened);
        let entry = entries
            .iter()
            .find(|choice| choice.value == pick.entry)
            .cloned();
        let entries = if editable { entries } else { Vec::new() };
        let name = parameter.name.clone();
        body = body
            .push(ScriptText::note(
                strings::SCRIPT_PROPS_VAULT_ENTRY.to_owned(),
            ))
            .push(key_select(
                entries,
                entry,
                move |choice: Choice<Option<CredentialRef>>| {
                    Message::VaultEntry(name.clone(), choice.value)
                },
            ));
        let custom = pick
            .entry
            .zip(listing)
            .map_or(&[][..], |(entry, listing)| listing.fields_of(entry));
        let fields = FieldChoice::offered(custom, pick.field.as_ref());
        let field = pick
            .field
            .as_ref()
            .and_then(|picked| fields.iter().find(|choice| &choice.field == picked))
            .cloned();
        let fields = if editable { fields } else { Vec::new() };
        let name = parameter.name.clone();
        body = body
            .push(ScriptText::note(
                strings::SCRIPT_PROPS_VAULT_FIELD.to_owned(),
            ))
            .push(key_select(fields, field, move |choice: FieldChoice| {
                Message::VaultField(name.clone(), choice.field)
            }));
        if let Some(error) = param.error() {
            body = body.push(ScriptText::warning(error));
        }
        body.push(ScriptText::note(
            strings::SCRIPT_PROPS_VAULT_HELP.to_owned(),
        ))
        .into()
    }

    /// The Vault secret control of a secret parameter: a pick list of the script secret names
    /// while the vault is open, Unlock while it is locked, and the name typed by hand. Only a
    /// name is ever shown.
    pub(super) fn secret_control<'a>(
        &'a self,
        parameter: &'a ParamSummary,
        param: &'a ParamDraft,
    ) -> Element<'a, Message> {
        let mut body = column![ScriptText::note(
            strings::SCRIPT_PROPS_VAULT_SECRET.to_owned()
        )]
        .spacing(style::SPACE_XS);
        let typed = param.secret_text().unwrap_or_default();
        if self.secrets_forbidden() {
            body = body
                .push(ScriptText::warning(
                    strings::SCRIPT_PROPS_SECRETS_FORBIDDEN.to_owned(),
                ))
                .push(style::text_field(strings::SCRIPT_PROPS_SECRET_NAME, typed));
            return body.into();
        }
        let editable = self.editable();
        let binding = param.binding();
        match &self.listing {
            Some(listing @ SecretListing::Open { .. }) => {
                let name = parameter.name.clone();
                let names: &[ScriptSecretName] = if editable { listing.names() } else { &[] };
                body = body.push(key_select(names, binding.clone(), move |secret| {
                    Message::PickSecret(name.clone(), secret)
                }));
            }
            Some(SecretListing::Locked) => {
                body = body.push(
                    ButtonKind::Secondary
                        .compact(strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE)
                        .id(UNLOCK_ID)
                        .on_press_maybe((!self.unlocking).then_some(Message::Unlock)),
                );
            }
            Some(SecretListing::NoVault) => {
                body = body.push(ScriptText::note(strings::SCRIPT_PROPS_NO_VAULT.to_owned()));
            }
            Some(SecretListing::Unopened) => {
                body = body.push(ScriptText::note(strings::EDITOR_VAULT_UNOPENED.to_owned()));
            }
            Some(SecretListing::Failed(error)) => {
                body = body.push(ScriptText::warning(strings::script_props_secrets_failed(
                    error,
                )));
            }
            None => {}
        }
        let name = parameter.name.clone();
        body = body.push(
            style::text_field(strings::SCRIPT_PROPS_SECRET_NAME, typed).on_input_maybe(
                editable.then_some(move |text| Message::SecretName(name.clone(), text)),
            ),
        );
        if let Some(error) = param.error() {
            body = body.push(ScriptText::warning(
                strings::script_props_secret_name_invalid(&error),
            ));
        }
        if let Some(secret) = &binding {
            let standing = self
                .listing
                .as_ref()
                .and_then(|listing| listing.standing(secret));
            match standing {
                Some(SecretStanding::Missing) => {
                    body = body.push(ScriptText::warning(strings::script_props_secret_missing(
                        secret.as_str(),
                    )));
                }
                Some(SecretStanding::NotListed) => {
                    body = body.push(ScriptText::warning(
                        strings::script_props_secret_not_allowed(secret.as_str()),
                    ));
                    if self.offers_allow(secret) {
                        body = body.push(
                            ButtonKind::Secondary
                                .compact(strings::script_props_allow(secret.as_str()))
                                .on_press(Message::Allow(secret.clone())),
                        );
                    }
                }
                Some(SecretStanding::Allowed) | None => {}
            }
            if let Some((failed, error)) = &self.grant_error
                && failed == secret
            {
                body = body.push(ScriptText::warning(error.clone()));
            }
        }
        body.push(ScriptText::note(
            strings::SCRIPT_PROPS_SECRET_HELP.to_owned(),
        ))
        .into()
    }
}
