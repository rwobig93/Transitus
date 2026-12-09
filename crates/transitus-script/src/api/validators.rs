use std::sync::Arc;

use transitus_core::model::{
    ButtonBar, ColorProfile, HighlightProfile, KeepaliveProfile, KeyMappingProfile,
    SshConfigProfile,
};
use transitus_core::profiles::{
    AcceptAll, KeepaliveValidator, KeyMappingValidator, ProfileValidator,
};

/// A validator the API can share between threads.
pub type SharedValidator<P> = Arc<dyn ProfileValidator<P> + Send + Sync>;

/// The check of what a profile holds, per kind, that a profile write makes before it is stored.
///
/// The default is what `transitus-core` can check alone: the keepalive and key mapping limits. The checks that
/// need other crates (highlight regexes, SSH algorithm names) are supplied by the [`Host`]
/// ([`Host::profile_validators`](super::Host::profile_validators)), which is the GUI or the
/// headless runner and has them linked in; they are the checks the profile editors apply.
///
/// [`Host`]: super::Host
#[derive(Clone)]
pub struct ProfileValidators {
    pub color: SharedValidator<ColorProfile>,
    pub highlight: SharedValidator<HighlightProfile>,
    pub keepalive: SharedValidator<KeepaliveProfile>,
    pub key_mapping: SharedValidator<KeyMappingProfile>,
    pub ssh_config: SharedValidator<SshConfigProfile>,
    pub button_bar: SharedValidator<ButtonBar>,
}

impl Default for ProfileValidators {
    fn default() -> Self {
        Self {
            color: Arc::new(AcceptAll),
            highlight: Arc::new(AcceptAll),
            keepalive: Arc::new(KeepaliveValidator),
            key_mapping: Arc::new(KeyMappingValidator),
            ssh_config: Arc::new(AcceptAll),
            button_bar: Arc::new(AcceptAll),
        }
    }
}

impl ProfileValidators {
    pub fn with_highlight(
        mut self,
        validator: impl ProfileValidator<HighlightProfile> + Send + Sync + 'static,
    ) -> Self {
        self.highlight = Arc::new(validator);
        self
    }

    pub fn with_ssh_config(
        mut self,
        validator: impl ProfileValidator<SshConfigProfile> + Send + Sync + 'static,
    ) -> Self {
        self.ssh_config = Arc::new(validator);
        self
    }
}
