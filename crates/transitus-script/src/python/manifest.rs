use crate::api::ApiError;
use crate::host::{GrantLookup, Manifest, manifest_block};
use crate::rpc::Scope;

/// The in-process capability keys of 8-2's manifest, which nothing can enforce on a Python
/// process.
const IN_PROCESS_KEYS: [&str; 4] = ["filesystem", "exec", "network", "vault"];

/// What a Python script asks for: the local API scopes its run token gets, from the same
/// `transitus:capabilities` comment block Lua and JavaScript scripts use, with `#` comments.
///
/// ```python
/// # transitus:capabilities
/// # api = ["sessions:read", "tabs:write"]
/// ```
///
/// No manifest, or no `api` key, grants nothing: the run gets no token at all, since the token
/// is the only thing that bounds what an unsandboxed Python process can do in Transitus. The
/// in-process keys (`filesystem`, `exec`, `network`, `vault`) are rejected rather than ignored:
/// a Python script already has all of that as the OS user, and accepting them would suggest
/// otherwise. A script without a manifest takes the `api` scopes of a matching grant in the
/// grants file ([`crate::host::ScriptGrants`]) instead, under the same rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PythonManifest {
    /// Each scope once, in [`Scope::ALL`] order.
    pub scopes: Vec<Scope>,
}

impl PythonManifest {
    /// The manifest of a Python script `source`; an empty one when it has none.
    pub fn parse(source: &str) -> Result<Self, ApiError> {
        Ok(Self::parse_if_present(source)?.unwrap_or_default())
    }

    /// The manifest of a Python script `source`, or `None` when it has no manifest block.
    pub fn parse_if_present(source: &str) -> Result<Option<Self>, ApiError> {
        let Some(body) = manifest_block(source, "#")? else {
            return Ok(None);
        };
        let mut table: toml::Table = toml::from_str(&body).map_err(|err| invalid(err.message()))?;
        let api = table.remove("api");
        if let Some(key) = table.keys().next() {
            return Err(invalid(if IN_PROCESS_KEYS.contains(&key.as_str()) {
                not_for_python(key)
            } else {
                format!("unknown key `{key}`; Python scripts only declare `api` scopes")
            }));
        }
        let requested: Vec<Scope> = match api {
            Some(value) => value
                .try_into()
                .map_err(|err: toml::de::Error| invalid(format!("`api`: {}", err.message())))?,
            None => Vec::new(),
        };
        Ok(Some(Self::of_scopes(&requested)))
    }

    /// The scopes a grants file entry gives a Python script without a manifest: its `api`
    /// scopes. An entry that also lists in-process keys is refused like such a manifest.
    pub fn from_grant(lookup: &GrantLookup) -> Result<Self, ApiError> {
        let GrantLookup::Granted(manifest) = lookup else {
            return Ok(Self::default());
        };
        let Manifest {
            api,
            filesystem,
            exec,
            network,
            vault,
        } = manifest;
        let listed = [
            !filesystem.is_empty(),
            !exec.is_empty(),
            !network.is_empty(),
            !vault.is_empty(),
        ];
        match IN_PROCESS_KEYS
            .into_iter()
            .zip(listed)
            .find(|(_, listed)| *listed)
        {
            Some((key, _)) => Err(ApiError::invalid(format!(
                "invalid capability grant: {}",
                not_for_python(key)
            ))),
            None => Ok(Self::of_scopes(api)),
        }
    }

    fn of_scopes(requested: &[Scope]) -> Self {
        Self {
            scopes: Scope::ALL
                .into_iter()
                .filter(|scope| requested.contains(scope))
                .collect(),
        }
    }
}

fn not_for_python(key: &str) -> String {
    format!(
        "`{key}` does not apply to Python scripts: they run unsandboxed as the current user, \
         and only `api` scopes limit what they can do in Transitus"
    )
}

fn invalid(detail: impl std::fmt::Display) -> ApiError {
    ApiError::invalid(format!("invalid capability manifest: {detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ErrorKind;

    #[test]
    fn no_manifest_or_no_api_key_grants_no_scope() {
        let plain = "import transitus\nprint('hi')\n";
        let empty = "# transitus:capabilities\nprint('hi')\n";
        let after_code = "print('hi')\n# transitus:capabilities\n# api = [\"tabs:write\"]\n";

        for source in [plain, empty, after_code] {
            assert_eq!(PythonManifest::parse(source), Ok(PythonManifest::default()));
        }
    }

    #[test]
    fn api_scopes_are_read_deduplicated_and_ordered() {
        let source = "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\n\n# transitus:capabilities\n\
                      # api = [\"tabs:write\", \"sessions:read\", \"tabs:write\"]\nimport transitus\n";

        let manifest = PythonManifest::parse(source).expect("parsed");

        assert_eq!(manifest.scopes, [Scope::SessionsRead, Scope::TabsWrite]);
    }

    #[test]
    fn the_local_shell_scope_is_accepted() {
        let source = "# transitus:capabilities\n# api = [\"tabs:local\", \"tabs:write\"]\nimport transitus\n";

        assert_eq!(
            PythonManifest::parse(source).expect("manifest").scopes,
            [Scope::TabsWrite, Scope::TabsLocal]
        );
    }

    #[test]
    fn the_ui_prompt_scope_is_accepted() {
        let source = "# transitus:capabilities\n# api = [\"ui:prompt\"]\nimport transitus\n";

        assert_eq!(
            PythonManifest::parse(source).expect("manifest").scopes,
            [Scope::UiPrompt]
        );
    }

    #[test]
    fn a_grant_supplies_api_scopes_and_refuses_in_process_keys() {
        let granted =
            |manifest: Manifest| PythonManifest::from_grant(&GrantLookup::Granted(manifest));

        let scopes = granted(Manifest {
            api: vec![Scope::TabsWrite, Scope::SessionsRead],
            ..Manifest::default()
        });
        let filesystem = granted(Manifest {
            api: vec![Scope::SessionsRead],
            filesystem: vec!["reports".to_owned()],
            ..Manifest::default()
        })
        .expect_err("filesystem");

        assert_eq!(
            scopes.expect("scopes").scopes,
            [Scope::SessionsRead, Scope::TabsWrite]
        );
        assert_eq!(filesystem.kind, ErrorKind::InvalidRequest);
        assert!(filesystem.message.contains("`filesystem`"), "{filesystem}");
        for lookup in [
            GrantLookup::NoEntry,
            GrantLookup::Void,
            GrantLookup::FileInvalid("x".into()),
        ] {
            assert_eq!(
                PythonManifest::from_grant(&lookup),
                Ok(PythonManifest::default())
            );
        }
    }

    #[test]
    fn in_process_keys_unknown_keys_and_unknown_scopes_are_errors() {
        let cases = [
            (
                "# transitus:capabilities\n# exec = [\"ping\"]\n",
                "unsandboxed",
            ),
            ("# transitus:capabilities\n# vault = []\n", "unsandboxed"),
            ("# transitus:capabilities\n# apis = []\n", "unknown key"),
            (
                "# transitus:capabilities\n# api = [\"vault:read\"]\n",
                "`api`",
            ),
            (
                "# transitus:capabilities\n# api = \"sessions:read\"\n",
                "`api`",
            ),
            (
                "# transitus:capabilities\n# api = []\n\n# transitus:capabilities\n",
                "more than one",
            ),
        ];

        for (source, expected) in cases {
            let err = PythonManifest::parse(source).expect_err(source);
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{source}");
            assert!(err.message.contains(expected), "{source}: {err}");
        }
    }
}
