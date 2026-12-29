//! `xtask third-party-notices`: generates `THIRD-PARTY-NOTICES`.
//!
//! Combines `cargo about`'s view of the workspace's Rust dependency tree
//! (satisfying the license policy in `deny.toml`) with a hand-maintained
//! notice for the bundled python-build-standalone runtime,
//! which is not a Rust crate and so `cargo-about` cannot see it, one for the
//! pcsc-lite client library in the Flatpak, and the SIL
//! OFL text for the bundled JetBrains Mono fonts and the ISC/MIT text for the bundled Lucide
//! icon font.
//!
//! Exposed as a standalone `xtask` subcommand *and* as a reusable
//! [`ThirdPartyNoticesCommand::generate`] associated function, so
//! [`super::package`]'s [`super::package::layout::PackageLayout`] and the tag job's
//! release manifest can both produce the same file without duplicating the
//! `cargo about` invocation or the rendering logic.

use super::{Tool, XtaskCommand, workspace_root};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// The pinned python-build-standalone interpreter's license. CPython itself,
/// and python-build-standalone's own build scripts, are licensed under the
/// PSF License Agreement; see `packaging/python-runtime/manifest.toml` for
/// the pinned release this notice covers.
const PYTHON_RUNTIME_NOTICE: &str = "\
Python Standard Library / CPython runtime (bundled, not a Rust crate)
Source: https://github.com/astral-sh/python-build-standalone
License: PSF License Agreement - https://docs.python.org/3/license.html

Copyright (c) 2001-2026 Python Software Foundation. All Rights Reserved.

This distribution bundles a redistributable CPython runtime built by the
python-build-standalone project (itself PSF-licensed, plus the licenses of
the third-party libraries it statically links; see that project's own
`LICENSE.rst` for the full list) for use by Transitus's Python script runner.
See `packaging/python-runtime/manifest.toml` for the exact pinned release,
per-platform asset name and sha256 this build was staged from.
";

/// The PC/SC client library the Flatpak carries, from the `COPYING` of pcsc-lite: the BSD terms
/// and those of the `simclist.c` compiled into it. The other terms in that file cover the daemon
/// and tools, which are not shipped.
const PCSC_LITE_NOTICE: &str = "\
pcsc-lite client library (bundled in the Flatpak, not a Rust crate)
Source: https://pcsclite.apdu.fr/
License: BSD 3-Clause License, plus ISC License for simclist

Copyright (c) 1999-2003 David Corcoran <corcoran@musclecard.com>
Copyright (c) 2001-2011 Ludovic Rousseau <ludovic.rousseau@free.fr>
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. The name of the author may not be used to endorse or promote products
   derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

simclist:

Copyright (c) 2007,2008,2009,2010,2011 Mij <mij@bitchx.it>

Permission to use, copy, modify, and distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
";

/// The bundled JetBrains Mono fonts' license. The SIL OFL requires its text to
/// travel with every redistributed copy of the font, so it is embedded from the
/// same file the fonts ship next to and cannot drift from it.
const BUNDLED_FONT_NOTICE: &str = concat!(
    "JetBrains Mono fonts (bundled, not a Rust crate)\n",
    "Source: https://github.com/JetBrains/JetBrainsMono\n",
    "License: SIL Open Font License, Version 1.1\n\n",
    include_str!("../../../crates/transitus-app/assets/fonts/OFL.txt"),
);

/// The bundled Lucide icon font's license (ISC, plus MIT for the icons derived from Feather).
/// Embedded from the file the font ships next to, like [`BUNDLED_FONT_NOTICE`].
const LUCIDE_FONT_NOTICE: &str = concat!(
    "Lucide icon font (bundled, not a Rust crate)\n",
    "Source: https://github.com/lucide-icons/lucide\n",
    "License: ISC License, plus MIT License for the icons derived from Feather\n\n",
    include_str!("../../../crates/transitus-app/assets/fonts/LUCIDE-LICENSE.txt"),
);

/// A single license grouping from `cargo about generate --format json`
/// (only the fields this renderer needs; the full schema has many more).
#[derive(Debug, Deserialize)]
struct AboutOutput {
    licenses: Vec<LicenseGroup>,
}

#[derive(Debug, Deserialize)]
struct LicenseGroup {
    name: String,
    id: String,
    text: String,
    used_by: Vec<UsedBy>,
}

#[derive(Debug, Deserialize)]
struct UsedBy {
    #[serde(rename = "crate")]
    krate: CrateInfo,
}

#[derive(Debug, Deserialize)]
struct CrateInfo {
    name: String,
    version: String,
}

/// Generates `THIRD-PARTY-NOTICES` from the workspace's Rust dependency
/// tree, `about.toml`, plus the notices of the bundled components that are not crates.
pub struct ThirdPartyNoticesCommand {
    /// Where to write the generated file. Defaults to
    /// `target/package/THIRD-PARTY-NOTICES` under the workspace root.
    pub output: Option<PathBuf>,
}

impl ThirdPartyNoticesCommand {
    /// Runs `cargo about generate --format json`, renders the result plus
    /// the other bundled components' notices as plain text, and writes it to `output`.
    /// Returns `output` unchanged, for chaining into a staging directory.
    pub fn generate(workspace_root: &Path, output: &Path) -> Result<PathBuf> {
        let about_toml = workspace_root.join("about.toml");
        if !about_toml.exists() {
            bail!(
                "`{}` not found; `cargo about` needs it to know the accepted license list",
                about_toml.display()
            );
        }

        let json_path = workspace_root
            .join("target")
            .join("package")
            .join("about.json");
        if let Some(parent) = json_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create `{}`", parent.display()))?;
        }

        Tool::new("cargo")
            .dir(workspace_root)
            .args([
                "about",
                "generate",
                "--workspace",
                "--locked",
                "--format",
                "json",
                "-c",
                "about.toml",
                "-o",
            ])
            .arg(&json_path)
            .hint("is cargo-about installed?")
            .stream()?;

        let json = fs::read_to_string(&json_path)
            .with_context(|| format!("failed to read `{}`", json_path.display()))?;
        let parsed: AboutOutput = serde_json::from_str(&json).with_context(|| {
            format!(
                "failed to parse `{}` as cargo-about JSON",
                json_path.display()
            )
        })?;

        let rendered = Self::render(&parsed);

        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create `{}`", parent.display()))?;
        }
        fs::write(output, rendered)
            .with_context(|| format!("failed to write `{}`", output.display()))?;

        Ok(output.to_path_buf())
    }

    /// Renders the parsed `cargo about` output plus the Python runtime,
    /// pcsc-lite and bundled font notices as a single plain-text `THIRD-PARTY-NOTICES` document, one
    /// license per section, crates listed alphabetically within a section.
    fn render(parsed: &AboutOutput) -> String {
        let mut out = String::new();
        out.push_str("Transitus Third-Party Notices\n");
        out.push_str("==============================\n\n");
        out.push_str(
            "Transitus is Copyright (c) 2026 Rick Wobig and Transitus Contributors, released \
             under the MIT License (see LICENSE).\n\n",
        );
        out.push_str(
            "This product bundles the third-party components listed below, each under its \
             own license. Full license texts follow each component list.\n\n",
        );

        let mut groups: Vec<&LicenseGroup> = parsed.licenses.iter().collect();
        groups.sort_by(|a, b| a.id.cmp(&b.id));

        for group in groups {
            let mut crates: Vec<String> = group
                .used_by
                .iter()
                .map(|u| format!("{} {}", u.krate.name, u.krate.version))
                .collect();
            crates.sort();
            crates.dedup();

            out.push_str(&"-".repeat(70));
            out.push('\n');
            out.push_str(&format!("{} ({})\n", group.name, group.id));
            out.push_str(&format!("Used by: {}\n\n", crates.join(", ")));
            out.push_str(group.text.trim_end());
            out.push_str("\n\n");
        }

        out.push_str(&"-".repeat(70));
        out.push('\n');
        out.push_str(PYTHON_RUNTIME_NOTICE);
        out.push('\n');

        out.push_str(&"-".repeat(70));
        out.push('\n');
        out.push_str(PCSC_LITE_NOTICE);
        out.push('\n');

        out.push_str(&"-".repeat(70));
        out.push('\n');
        out.push_str(BUNDLED_FONT_NOTICE.trim_end());
        out.push('\n');

        out.push_str(&"-".repeat(70));
        out.push('\n');
        out.push_str(LUCIDE_FONT_NOTICE.trim_end());
        out.push('\n');

        out
    }
}

impl XtaskCommand for ThirdPartyNoticesCommand {
    fn name(&self) -> &'static str {
        "third-party-notices"
    }

    fn run(&self) -> Result<()> {
        let workspace_root = workspace_root();
        let output = self
            .output
            .clone()
            .unwrap_or_else(|| workspace_root.join("target/package/THIRD-PARTY-NOTICES"));
        let written = Self::generate(&workspace_root, &output)?;
        println!("wrote {}", written.display());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_third_party_notices_variant() {
        let command = dispatch(&Command::ThirdPartyNotices { output: None });
        assert_eq!(command.name(), "third-party-notices");
    }

    #[test]
    fn render_groups_by_license_and_includes_python_runtime_notice() {
        let parsed = AboutOutput {
            licenses: vec![LicenseGroup {
                name: "MIT License".to_string(),
                id: "MIT".to_string(),
                text: "MIT license text".to_string(),
                used_by: vec![
                    UsedBy {
                        krate: CrateInfo {
                            name: "b-crate".to_string(),
                            version: "1.0.0".to_string(),
                        },
                    },
                    UsedBy {
                        krate: CrateInfo {
                            name: "a-crate".to_string(),
                            version: "2.0.0".to_string(),
                        },
                    },
                ],
            }],
        };

        let rendered = ThirdPartyNoticesCommand::render(&parsed);

        assert!(rendered.contains("MIT License (MIT)"));
        assert!(rendered.contains("Used by: a-crate 2.0.0, b-crate 1.0.0"));
        assert!(rendered.contains("MIT license text"));
        assert!(rendered.contains("PSF License Agreement"));
    }

    fn mpl_group() -> AboutOutput {
        AboutOutput {
            licenses: vec![LicenseGroup {
                name: "Mozilla Public License 2.0".to_string(),
                id: "MPL-2.0".to_string(),
                text: "MPL license text".to_string(),
                used_by: vec![UsedBy {
                    krate: CrateInfo {
                        name: "serialport".to_string(),
                        version: "4.10.1".to_string(),
                    },
                }],
            }],
        }
    }

    #[test]
    fn render_includes_mpl_notice_for_serialport() {
        let rendered = ThirdPartyNoticesCommand::render(&mpl_group());

        assert!(rendered.contains("Mozilla Public License 2.0 (MPL-2.0)"));
        assert!(rendered.contains("Used by: serialport 4.10.1"));
        assert!(rendered.contains("MPL license text"));
    }

    #[test]
    fn render_includes_both_licenses_of_the_pcsc_lite_client() {
        let rendered = ThirdPartyNoticesCommand::render(&mpl_group());

        assert!(rendered.contains("David Corcoran"));
        assert!(rendered.contains("Ludovic Rousseau"));
        assert!(rendered.contains("The name of the author may not be used to endorse"));
        assert!(rendered.contains("Mij <mij@bitchx.it>"));
        assert!(rendered.contains("Permission to use, copy, modify, and distribute"));
    }

    #[test]
    fn render_includes_bundled_font_license() {
        let rendered = ThirdPartyNoticesCommand::render(&mpl_group());

        assert!(rendered.contains("JetBrains Mono"));
        assert!(rendered.contains("SIL OPEN FONT LICENSE Version 1.1"));
        assert!(rendered.contains("JetBrains Mono Project Authors"));
    }

    #[test]
    fn render_includes_lucide_font_license() {
        let rendered = ThirdPartyNoticesCommand::render(&mpl_group());

        assert!(rendered.contains("Lucide icon font"));
        assert!(rendered.contains("ISC License"));
        assert!(rendered.contains("Cole Bemis"));
    }

    #[test]
    fn render_names_the_project_license_holder() {
        let rendered = ThirdPartyNoticesCommand::render(&mpl_group());

        assert!(rendered.contains("Rick Wobig and Transitus Contributors"));
    }

    #[test]
    fn python_sdk_license_is_a_byte_copy_of_the_root_license() {
        let root = workspace_root();
        let read = |path: &str| {
            fs::read(root.join(path)).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
        };

        assert!(
            read("LICENSE") == read("sdk/python/LICENSE"),
            "sdk/python/LICENSE must stay byte-identical to LICENSE; copy it after editing the root file"
        );
    }

    #[test]
    fn serialport_is_locked_and_is_the_only_mpl_exception_in_deny_toml() {
        let root = workspace_root();
        let read = |name: &str| -> toml::Table {
            fs::read_to_string(root.join(name))
                .unwrap_or_else(|e| panic!("failed to read {name}: {e}"))
                .parse()
                .unwrap_or_else(|e| panic!("failed to parse {name}: {e}"))
        };

        let lock = read("Cargo.lock");
        let locked = lock["package"].as_array().expect("Cargo.lock packages");
        assert!(
            locked
                .iter()
                .any(|p| p["name"].as_str() == Some("serialport")),
            "serialport is no longer in Cargo.lock; revisit the MPL-2.0 entry in about.toml and deny.toml"
        );

        let deny = read("deny.toml");
        let mpl_crates: Vec<&str> = deny["licenses"]["exceptions"]
            .as_array()
            .expect("deny.toml license exceptions")
            .iter()
            .filter(|e| {
                e["allow"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|l| l.as_str() == Some("MPL-2.0")))
            })
            .filter_map(|e| e["crate"].as_str())
            .collect();
        assert_eq!(mpl_crates, ["serialport"]);
    }
}
