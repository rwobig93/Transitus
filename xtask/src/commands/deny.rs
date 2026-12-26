//! `xtask deny`: runs the `cargo-deny` checks, all at once or one section at a time.

use super::vendor_advisories::VendorAdvisories;
use super::{XtaskCommand, run_streaming_in, workspace_root};
use crate::cli::DenySection;
use anyhow::Result;

/// Runs `cargo deny` on the workspace, then the checks that apply to the separate `fuzz/`
/// workspace. `only` narrows the run to one [`DenySection`] so the merge request pipeline can run
/// the fast policy checks and the network-bound advisory checks as separate jobs. The advisory run
/// also checks the vendored crates ([`VendorAdvisories`]), which cargo-deny skips.
pub struct DenyCommand {
    pub only: Option<DenySection>,
}

impl DenyCommand {
    /// No `--only`: every check of the workspace in one pass, then the fuzz workspace without
    /// `licenses` (libfuzzer-sys is `(MIT OR Apache-2.0) AND NCSA`).
    const ALL: &'static [&'static [&'static str]] = &[
        &["deny", "check"],
        &[
            "deny",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--config",
            "fuzz/deny.toml",
            "check",
            "advisories",
            "sources",
            "bans",
        ],
    ];

    /// `--only policy`: bans, licenses and sources; needs no advisory database.
    const POLICY: &'static [&'static [&'static str]] = &[
        &["deny", "check", "bans", "licenses", "sources"],
        &[
            "deny",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--config",
            "fuzz/deny.toml",
            "check",
            "sources",
            "bans",
        ],
    ];

    /// `--only advisories`: the RustSec checks of both lockfiles; fetches the advisory database.
    const ADVISORIES: &'static [&'static [&'static str]] = &[
        &["deny", "check", "advisories"],
        &[
            "deny",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--config",
            "fuzz/deny.toml",
            "check",
            "advisories",
        ],
    ];

    /// Each entry is the argument list of one `cargo` invocation, run from the workspace root.
    fn passes(only: Option<DenySection>) -> &'static [&'static [&'static str]] {
        match only {
            None => Self::ALL,
            Some(DenySection::Policy) => Self::POLICY,
            Some(DenySection::Advisories) => Self::ADVISORIES,
        }
    }
}

impl XtaskCommand for DenyCommand {
    fn name(&self) -> &'static str {
        "deny"
    }

    fn run(&self) -> Result<()> {
        let root = workspace_root();
        for args in Self::passes(self.only) {
            run_streaming_in(Some(&root), "cargo", args)?;
        }
        if self.only != Some(DenySection::Policy) {
            VendorAdvisories::for_workspace(&root)?.run()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::DenyCommand;
    use crate::cli::{Command, DenySection};
    use crate::commands::dispatch;

    /// The `check` sections named by one pass, after the `check` word.
    fn sections(pass: &[&str]) -> Vec<String> {
        let start = pass.iter().position(|arg| *arg == "check").unwrap() + 1;
        pass[start..].iter().map(|s| s.to_string()).collect()
    }

    fn is_fuzz(pass: &[&str]) -> bool {
        pass.contains(&"fuzz/Cargo.toml") && pass.contains(&"fuzz/deny.toml")
    }

    #[test]
    fn dispatch_maps_deny_variant_to_deny_command() {
        for only in [
            None,
            Some(DenySection::Policy),
            Some(DenySection::Advisories),
        ] {
            let command = dispatch(&Command::Deny { only });
            assert_eq!(command.name(), "deny");
        }
    }

    #[test]
    fn no_flag_checks_everything_and_the_fuzz_workspace_without_licenses() {
        let passes = DenyCommand::passes(None);
        assert_eq!(passes.len(), 2);
        assert_eq!(passes[0], ["deny", "check"]);
        assert!(is_fuzz(passes[1]));
        assert_eq!(sections(passes[1]), ["advisories", "sources", "bans"]);
    }

    #[test]
    fn policy_has_no_advisories_and_no_fuzz_licenses() {
        let passes = DenyCommand::passes(Some(DenySection::Policy));
        assert_eq!(passes.len(), 2);
        assert_eq!(sections(passes[0]), ["bans", "licenses", "sources"]);
        assert!(!is_fuzz(passes[0]));
        assert!(is_fuzz(passes[1]));
        assert_eq!(sections(passes[1]), ["sources", "bans"]);
    }

    #[test]
    fn advisories_cover_both_lockfiles_and_nothing_else() {
        let passes = DenyCommand::passes(Some(DenySection::Advisories));
        assert_eq!(passes.len(), 2);
        assert_eq!(sections(passes[0]), ["advisories"]);
        assert!(!is_fuzz(passes[0]));
        assert!(is_fuzz(passes[1]));
        assert_eq!(sections(passes[1]), ["advisories"]);
    }

    #[test]
    fn policy_and_advisories_together_cover_the_unfiltered_run() {
        let mut split: Vec<(bool, String)> = Vec::new();
        for only in [DenySection::Policy, DenySection::Advisories] {
            for pass in DenyCommand::passes(Some(only)) {
                split.extend(sections(pass).into_iter().map(|s| (is_fuzz(pass), s)));
            }
        }
        split.sort();
        // The unfiltered main pass names no sections, which means all four.
        let mut whole: Vec<(bool, String)> = ["advisories", "bans", "licenses", "sources"]
            .map(|s| (false, s.to_string()))
            .into();
        whole.extend(
            sections(DenyCommand::passes(None)[1])
                .into_iter()
                .map(|s| (true, s)),
        );
        whole.sort();
        assert_eq!(split, whole);
    }
}
