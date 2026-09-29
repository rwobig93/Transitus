/// Resolves a per-session override against an app-level default: the
/// override wins wholesale when set, otherwise the default applies.
///
/// Used identically for every "profile" type in the model (color,
/// highlight, ssh-config, keepalive, button-bar) instead of one-off
/// resolution logic per type. Partial-field merging is explicitly out of
/// scope unless a later item requires it.
pub fn resolve<T: Clone>(default: &T, override_: &Option<T>) -> T {
    override_.clone().unwrap_or_else(|| default.clone())
}

/// Pairs an app-level default profile with an optional per-session
/// override of the same type, and resolves them via [`resolve`].
#[derive(Clone, Debug, PartialEq)]
pub struct ProfileResolver<T> {
    pub default: T,
    pub override_: Option<T>,
}

impl<T: Clone> ProfileResolver<T> {
    pub fn new(default: T, override_: Option<T>) -> Self {
        Self { default, override_ }
    }

    /// The effective profile: `override_` if set, otherwise `default`.
    pub fn resolve(&self) -> T {
        resolve(&self.default, &self.override_)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        color_profile::{ColorProfile, ColorProfileId, Rgb},
        keepalive_profile::{KeepaliveProfile, KeepaliveProfileId},
    };

    fn default_color() -> ColorProfile {
        ColorProfile {
            id: ColorProfileId::random(),
            name: "App default".into(),
            palette: [Rgb::default(); 16],
            background: Rgb { r: 0, g: 0, b: 0 },
            foreground: Rgb {
                r: 255,
                g: 255,
                b: 255,
            },
            cursor: Rgb {
                r: 255,
                g: 255,
                b: 255,
            },
            schema_version: ColorProfile::SCHEMA_VERSION,
        }
    }

    fn default_keepalive() -> KeepaliveProfile {
        KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "App default".into(),
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        }
    }

    #[test]
    fn returns_default_color_profile_when_no_override_is_set() {
        let default = default_color();
        let resolver = ProfileResolver::new(default.clone(), None);

        assert_eq!(resolver.resolve(), default);
    }

    #[test]
    fn returns_override_color_profile_wholesale_when_set() {
        let default = default_color();
        let mut override_profile = default_color();
        override_profile.name = "Per-session override".into();
        let resolver = ProfileResolver::new(default, Some(override_profile.clone()));

        assert_eq!(resolver.resolve(), override_profile);
    }

    #[test]
    fn returns_default_keepalive_profile_when_no_override_is_set() {
        let default = default_keepalive();
        let resolver = ProfileResolver::new(default.clone(), None);

        assert_eq!(resolver.resolve(), default);
    }

    #[test]
    fn returns_override_keepalive_profile_wholesale_when_set() {
        let default = default_keepalive();
        let mut override_profile = default_keepalive();
        override_profile.name = "Per-session override".into();
        let resolver = ProfileResolver::new(default, Some(override_profile.clone()));

        assert_eq!(resolver.resolve(), override_profile);
    }
}
