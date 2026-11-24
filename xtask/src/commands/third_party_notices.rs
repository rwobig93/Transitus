//! `xtask third-party-notices`: generates `THIRD-PARTY-NOTICES`.
//!
//! Combines `cargo about`'s view of the workspace's Rust dependency tree
//! (satisfying the license policy in `deny.toml`) with a hand-maintained
//! notice for the bundled python-build-standalone runtime,
//! which is not a Rust crate and so `cargo-about` cannot see it, and the SIL
//! OFL text for the bundled JetBrains Mono fonts and the ISC/MIT text for the bundled Lucide
//! icon font, and Cisco's binary licence for the OpenH264 library users download for H.264.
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

/// Cisco's OpenH264 binary, which the RDP H.264 graphics load at run time. It is never bundled:
/// Cisco's patent licence covers it only when it is downloaded separately to the end user's
/// device, and condition 4 of that licence asks for its text wherever licensing information is
/// presented, so it is embedded verbatim from Cisco's `BINARY_LICENSE.txt` (v1.0).
const OPENH264_NOTICE: &str = concat!(
    "OpenH264 Video Codec provided by Cisco Systems, Inc.\n",
    "(downloaded separately by the user or administrator, not bundled; not a Rust crate)\n",
    "Source: https://www.openh264.org/\n",
    "License: BSD-2-Clause, and Cisco's AVC/H.264 Patent Portfolio License conditions below\n\n",
    include_str!("../../../packaging/openh264/BINARY_LICENSE.txt"),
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
/// tree, `about.toml`, plus the bundled Python runtime's PSF notice.
pub struct ThirdPartyNoticesCommand {
    /// Where to write the generated file. Defaults to
    /// `target/package/THIRD-PARTY-NOTICES` under the workspace root.
    pub output: Option<PathBuf>,
}

impl ThirdPartyNoticesCommand {
    /// Runs `cargo about generate --format json`, renders the result plus
    /// the Python runtime notice as plain text, and writes it to `output`.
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

    /// Renders the parsed `cargo about` output plus the Python runtime and
    /// bundled font notices as a single plain-text `THIRD-PARTY-NOTICES` document, one
    /// license per section, crates listed alphabetically within a section.
    fn render(parsed: &AboutOutput) -> String {
        let mut out = String::new();
        out.push_str("Transitus Third-Party Notices\n");
        out.push_str("==============================\n\n");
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
        out.push_str(BUNDLED_FONT_NOTICE.trim_end());
        out.push('\n');

        out.push_str(&"-".repeat(70));
        out.push('\n');
        out.push_str(LUCIDE_FONT_NOTICE.trim_end());
        out.push('\n');

        out.push_str(&"-".repeat(70));
        out.push('\n');
        out.push_str(OPENH264_NOTICE.trim_end());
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

    /// Cisco's binary licence asks for its whole text, its last condition included, wherever
    /// licensing information reaches the user.
    #[test]
    fn render_includes_the_cisco_openh264_binary_licence() {
        let rendered = ThirdPartyNoticesCommand::render(&mpl_group());

        assert!(rendered.contains("OpenH264 Video Codec provided by Cisco Systems, Inc."));
        assert!(rendered.contains("About The Cisco-Provided Binary of OpenH264 Video Codec"));
        assert!(rendered.contains("AVC/H.264 Patent Portfolio License Conditions"));
        assert!(rendered.contains(
            "The end user must have the ability to control (e.g., to enable, disable, or \
             re-enable) the use of the Cisco-provided binary;"
        ));
        assert!(rendered.contains("4.  Any third-party software that makes use of the"));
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
