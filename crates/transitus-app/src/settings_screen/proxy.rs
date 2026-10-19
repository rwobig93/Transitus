//! The draft behind the proxy rows of the Network section.
//!
//! [`ProxyForm`] holds what was typed or picked; nothing is saved until [`ProxyForm::config`]
//! accepts it. The host, port, user name and credential reuse the session editor's
//! [`ProxyDraft`], so the app-wide proxy and a session's proxy hop follow the same rules.

use transitus_core::model::{CredentialRef, ProxyRef, SocksVersion};
use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};

use crate::dialogs::session_editor::{FieldId, FormError, JumpKind, ProxyDraft, ProxyEdit};
use crate::strings;

pub(super) struct ProxyForm {
    /// Custom is chosen; a custom proxy takes effect only once it is applied.
    custom: bool,
    kind: ProxyKind,
    version: SocksVersion,
    draft: ProxyDraft,
    /// What was wrong the last time the draft was applied; an edit clears its own field's.
    errors: Vec<FormError>,
}

impl ProxyForm {
    /// The form showing `mode`; System leaves the custom fields blank.
    pub fn of(mode: &ProxyMode) -> Self {
        let mut form = Self {
            custom: false,
            kind: ProxyKind::Http,
            version: SocksVersion::default(),
            draft: ProxyDraft::blank(Self::jump_kind(ProxyKind::Http)),
            errors: Vec::new(),
        };
        form.follow(mode);
        form
    }

    /// Follows the saved `mode`: a custom proxy replaces every field, System only leaves custom
    /// mode so the fields keep what was typed.
    pub fn follow(&mut self, mode: &ProxyMode) {
        match mode {
            ProxyMode::System => self.custom = false,
            ProxyMode::Custom(config) => {
                self.custom = true;
                self.kind = config.kind;
                self.version = config.socks_version;
                self.draft = ProxyDraft::stored(
                    &config.host,
                    config.port,
                    config.username.as_deref(),
                    config.credential,
                );
                self.errors.clear();
            }
        }
    }

    const fn jump_kind(kind: ProxyKind) -> JumpKind {
        match kind {
            ProxyKind::Http => JumpKind::Http,
            ProxyKind::Socks => JumpKind::Socks,
        }
    }

    pub fn is_custom(&self) -> bool {
        self.custom
    }

    pub fn set_custom(&mut self, custom: bool) {
        self.custom = custom;
    }

    pub fn kind(&self) -> ProxyKind {
        self.kind
    }

    pub fn version(&self) -> SocksVersion {
        self.version
    }

    pub fn draft(&self) -> &ProxyDraft {
        &self.draft
    }

    /// The version a SOCKS proxy speaks; `None` for HTTP.
    fn socks_version(&self) -> Option<SocksVersion> {
        (self.kind == ProxyKind::Socks).then_some(self.version)
    }

    pub fn shows_version(&self) -> bool {
        self.kind == ProxyKind::Socks
    }

    /// SOCKS 4 and 4a carry no password, so they have no credential to pick.
    pub fn shows_credential(&self) -> bool {
        self.socks_version().is_none_or(SocksVersion::has_password)
    }

    pub fn set_kind(&mut self, kind: ProxyKind) {
        self.draft
            .follow_port(Self::jump_kind(self.kind), Self::jump_kind(kind));
        self.kind = kind;
        self.settle_credential();
        self.errors.clear();
    }

    pub fn set_version(&mut self, version: SocksVersion) {
        self.version = version;
        self.settle_credential();
        self.errors.clear();
    }

    /// Drops a credential the proxy cannot send.
    fn settle_credential(&mut self) {
        if !self.shows_credential() {
            self.draft.credential = None;
        }
    }

    pub fn edit(&mut self, edit: ProxyEdit) {
        self.errors.retain(|error| error.field != edit.field());
        self.draft.edit(edit);
    }

    pub fn credential(&self) -> Option<CredentialRef> {
        self.draft.credential
    }

    /// What is wrong with `field` after the last apply.
    pub fn error(&self, field: FieldId) -> Option<&'static str> {
        self.errors
            .iter()
            .find(|error| error.field == field)
            .map(|error| strings::form_error(error.kind))
    }

    /// The proxy the form describes, or `None` after recording what is wrong with it.
    pub fn config(&mut self) -> Option<ProxyConfig> {
        let version = self.socks_version();
        self.errors = self.draft.errors(version);
        if !self.errors.is_empty() {
            return None;
        }
        Some(match self.draft.to_ref(version)? {
            ProxyRef::Http {
                host,
                port,
                credential,
                username,
            } => ProxyConfig {
                kind: ProxyKind::Http,
                host,
                port,
                credential,
                username,
                socks_version: SocksVersion::default(),
            },
            ProxyRef::Socks {
                host,
                port,
                credential,
                username,
                version,
            } => ProxyConfig {
                kind: ProxyKind::Socks,
                host,
                port,
                credential,
                username,
                socks_version: version,
            },
            ProxyRef::Session(_) => return None,
        })
    }
}
