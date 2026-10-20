use transitus_core::model::SshSessionConfig;

/// The SSH login names of a source, kept only when the caller opted in and the name is one a
/// session accepts; anything else stays unmapped and is reported by the importer.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LoginNames {
    enabled: bool,
}

impl LoginNames {
    pub(crate) fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub(crate) fn accept(self, raw: &str) -> Option<String> {
        let name = raw.trim();
        (self.enabled && !name.is_empty() && SshSessionConfig::validate_username(name).is_ok())
            .then(|| name.to_owned())
    }
}
