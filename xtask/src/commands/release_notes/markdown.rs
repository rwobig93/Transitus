//! The drawings of a [`ReleaseDocument`]: the release page, the two signed bodies and the
//! changelog.

use super::document::{Entry, ReleaseDocument};

/// Said instead of the sections when a release has nothing to list.
const MAINTENANCE: &str = "Maintenance release with internal improvements";
/// Longest app body, in bytes: the release manifest refuses a longer one.
const MAX_APP_NOTES_BYTES: usize = 16 * 1024;
/// Where the app sends a reader when its copy of the notes is incomplete.
const PUBLIC_RELEASES: &str = "https://github.com/rwobig93/Transitus/releases/tag";

/// Renders one release's sections.
pub(crate) struct NotesRenderer<'a> {
    document: &'a ReleaseDocument,
}

impl<'a> NotesRenderer<'a> {
    pub(crate) fn new(document: &'a ReleaseDocument) -> Self {
        Self { document }
    }

    /// The Markdown body of a release page, ending with the Install and Verify blocks.
    pub(crate) fn release_page(&self, version: &str, project_url: &str) -> String {
        format!(
            "{}\n{}",
            self.linked("##", project_url),
            install_and_verify(version, project_url)
        )
    }

    /// Markdown sections under `heading` marks, each entry linking its commit.
    pub(crate) fn linked(&self, heading: &str, project_url: &str) -> String {
        self.sections(
            |title| format!("{heading} {title}\n\n"),
            |entry| {
                format!(
                    "{} ([{}]({project_url}/-/commit/{}))\n",
                    markdown_entry(entry),
                    entry.short,
                    entry.sha
                )
            },
        )
    }

    /// The signed plain text, for clients that draw the notes as they are.
    pub(crate) fn plain(&self) -> String {
        self.sections(
            |title| format!("{title}\n\n"),
            |entry| match &entry.scope {
                Some(scope) => format!("- {scope}: {}\n", entry.text),
                None => format!("- {}\n", entry.text),
            },
        )
    }

    /// The signed Markdown the app draws: no links to commits and nothing that differs between
    /// two runs for one tag. Over 16 KiB, whole entries are left off the end.
    pub(crate) fn app(&self, tag: &str) -> String {
        let full = self.sections(
            |title| format!("## {title}\n\n"),
            |entry| format!("{}\n", markdown_entry(entry)),
        );
        if full.len() <= MAX_APP_NOTES_BYTES {
            return full;
        }
        let more = format!("\n[Read the full release notes]({PUBLIC_RELEASES}/{tag})\n");
        let mut kept: Vec<&str> = full.lines().collect();
        let mut length = full.len();
        while length + more.len() > MAX_APP_NOTES_BYTES
            || kept.last().is_some_and(|line| !line.starts_with("- "))
        {
            let Some(line) = kept.pop() else { break };
            length -= line.len() + 1;
        }
        format!("{}\n{more}", kept.join("\n"))
    }

    fn sections(
        &self,
        heading: impl Fn(&str) -> String,
        line: impl Fn(&Entry) -> String,
    ) -> String {
        if self.document.sections.is_empty() {
            return format!("{MAINTENANCE}\n");
        }
        let blocks: Vec<String> = self
            .document
            .sections
            .iter()
            .map(|(section, entries)| {
                let lines: String = entries.iter().map(&line).collect();
                format!("{}{lines}", heading(section.title()))
            })
            .collect();
        blocks.join("\n")
    }
}

fn markdown_entry(entry: &Entry) -> String {
    match &entry.scope {
        Some(scope) => format!("- **{}:** {}", escape(scope), escape(&entry.text)),
        None => format!("- {}", escape(&entry.text)),
    }
}

/// Backslash-escapes what Markdown would read as markup, except inside backtick code spans.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if c == '`' {
            let ticks = rest.len() - rest.trim_start_matches('`').len();
            let span = closing_backticks(&rest[ticks..], ticks).map_or(ticks, |end| ticks + end);
            escaped.push_str(&rest[..span]);
            rest = &rest[span..];
            continue;
        }
        if matches!(c, '\\' | '*' | '_' | '[' | ']' | '<' | '&') {
            escaped.push('\\');
        }
        escaped.push(c);
        rest = &rest[c.len_utf8()..];
    }
    escaped
}

/// The end of the first run of exactly `ticks` backticks in `text`.
fn closing_backticks(text: &str, ticks: usize) -> Option<usize> {
    let mut from = 0;
    while let Some(start) = text[from..].find('`').map(|at| from + at) {
        let run = text[start..].len() - text[start..].trim_start_matches('`').len();
        if run == ticks {
            return Some(start + run);
        }
        from = start + run;
    }
    None
}

fn install_and_verify(version: &str, project_url: &str) -> String {
    let file = |suffix: &str| format!("transitus-{version}-{suffix}");
    let msi = file("windows-x86_64.msi");
    let zip = file("windows-x86_64.zip");
    let deb = file("linux-x86_64.deb");
    let appimage = file("linux-x86_64.AppImage");
    let tarball = file("linux-x86_64.tar.gz");
    let flatpak = file("linux-x86_64.flatpak");
    let sbom = format!("transitus-{version}.cdx.json");
    let blob = format!("{project_url}/-/blob/v{version}");
    format!(
        "## Install

- **Windows:** double-click `{msi}`, or extract `{zip}` and run `transitus.exe`
- **Debian and Ubuntu:** `sudo apt install ./{deb}`
- **Other Linux:** `chmod +x {appimage}` and run it, or extract `{tarball}` and run `transitus`
- **Linux with Flatpak:** `flatpak install --user ./{flatpak}`; update by installing the next file

Packages are for x86_64, on Linux with glibc 2.39 or newer; the Flatpak brings its own runtime. An installed copy can use **Check now** under Updates in Settings. More in [Install]({blob}/README.md#install)

## Verify

Save [transitus.pub]({blob}/packaging/keys/transitus.pub) (key id `23E96C26D7128E8C`) next to the downloaded files, then check the signed manifest, that `SHA256SUMS` matches it, and the files:

```bash
minisign -V -p transitus.pub -m release-manifest.json
jq -r '.assets[] | \"\\(.sha256)  \\(.name)\"' release-manifest.json | sort -k2 | diff - <(sort -k2 SHA256SUMS)
sha256sum -c --ignore-missing SHA256SUMS
```

On Windows, compare `Get-FileHash <file> -Algorithm SHA256` with the file's line in `SHA256SUMS`

`{sbom}` is the CycloneDX SBOM; list its components with `jq -r '.components[] | \"\\(.name) \\(.version)\"' {sbom}`
"
    )
}
