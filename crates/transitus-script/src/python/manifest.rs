use crate::api::ApiError;
use crate::host::MANIFEST_MARKER;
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
/// otherwise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PythonManifest {
    /// Each scope once, in [`Scope::ALL`] order.
    pub scopes: Vec<Scope>,
}

impl PythonManifest {
    /// The manifest of a Python script `source`; an empty one when it has none.
    pub fn parse(source: &str) -> Result<Self, ApiError> {
        let Some(body) = manifest_block(source, "#")? else {
            return Ok(Self::default());
        };
        let mut table: toml::Table = toml::from_str(&body).map_err(|err| invalid(err.message()))?;
        let api = table.remove("api");
        if let Some(key) = table.keys().next() {
            return Err(invalid(if IN_PROCESS_KEYS.contains(&key.as_str()) {
                format!(
                    "`{key}` does not apply to Python scripts: they run unsandboxed as the \
                     current user, and only `api` scopes limit what they can do in Transitus"
                )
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
        let scopes = Scope::ALL
            .into_iter()
            .filter(|scope| requested.contains(scope))
            .collect();
        Ok(Self { scopes })
    }
}

/// The TOML text of the manifest block, read by the rules of 8-2's `Manifest::parse`: comment
/// lines right after the marker line, in the comment header before any code (a shebang and
/// blank lines allowed).
fn manifest_block(source: &str, comment: &str) -> Result<Option<String>, ApiError> {
    let mut lines = source.lines().enumerate().peekable();
    let mut body = None;
    while let Some((index, line)) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (index == 0 && trimmed.starts_with("#!")) {
            continue;
        }
        let Some(text) = trimmed.strip_prefix(comment) else {
            break;
        };
        if text.trim() != MANIFEST_MARKER {
            continue;
        }
        if body.is_some() {
            return Err(invalid("the script has more than one capability manifest"));
        }
        let mut toml = String::new();
        while let Some(text) = lines
            .peek()
            .and_then(|(_, line)| line.trim().strip_prefix(comment))
        {
            toml.push_str(text);
            toml.push('\n');
            lines.next();
        }
        body = Some(toml);
    }
    Ok(body)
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
