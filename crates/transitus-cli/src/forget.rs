//! `transitus-cli forget-host`: clears the stored identity of one server - an SSH known_hosts
//! entry, or an RDP (server or RD Gateway), FTPS or VNC pin - so the next connection asks about the identity again.
//!
//! Without `--yes` it only lists what it would remove. Removal goes through the same
//! lock-and-atomic-rewrite paths the GUI's stores write with ([`KnownHostsStore`],
//! [`PinFile`]), so it is safe while Transitus runs; the GUI re-reads the files on its next
//! connect. `~/.ssh/known_hosts` belongs to OpenSSH: matches there are reported, never edited.

use std::path::{Path, PathBuf};
use std::time::Duration;

use transitus_core::storage::{EndpointPinFile, LockError, PinFile, PinFileError, ServerPinLine};
use transitus_ssh::known_hosts::{
    HostName, KnownHostsError, KnownHostsStore, ReadOnlyKnownHosts, RemoveOutcome,
};

use crate::args::{ForgetHostArgs, Protocol};
use crate::exit::{Exit, Failure};

/// What a `forget-host` run found, and whether it removed it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    applied: bool,
    /// One description per entry removed (or that would be).
    entries: Vec<String>,
    /// Matches that are left alone, with the reason.
    notes: Vec<String>,
}

impl Report {
    /// The lines to print: one per entry, the notes, and the count.
    pub fn lines(&self) -> Vec<String> {
        let verb = if self.applied {
            "removed"
        } else {
            "would remove"
        };
        let mut lines: Vec<String> = self
            .entries
            .iter()
            .map(|entry| format!("{verb} {entry}"))
            .collect();
        lines.extend(self.notes.iter().cloned());
        lines.push(match (self.entries.len(), self.applied) {
            (0, _) => "nothing to remove".to_owned(),
            (count, true) => format!("removed {count} {}", Self::noun(count)),
            (count, false) => format!(
                "{count} {} would be removed; run again with --yes to remove {}",
                Self::noun(count),
                if count == 1 { "it" } else { "them" }
            ),
        });
        lines
    }

    pub fn removed_count(&self) -> usize {
        self.entries.len()
    }

    fn noun(count: usize) -> &'static str {
        if count == 1 { "entry" } else { "entries" }
    }
}

/// One `forget-host` run on a data directory.
pub struct ForgetHost<'a> {
    args: &'a ForgetHostArgs,
    data: PathBuf,
    user_known_hosts: Option<ReadOnlyKnownHosts>,
}

impl<'a> ForgetHost<'a> {
    /// A run on the data directory `data`; the user's `~/.ssh/known_hosts` is looked at for
    /// SSH.
    pub fn new(args: &'a ForgetHostArgs, data: PathBuf) -> Self {
        Self {
            args,
            data,
            user_known_hosts: ReadOnlyKnownHosts::openssh_user(),
        }
    }

    /// Looks at `file` instead of the user's `~/.ssh/known_hosts`.
    #[must_use]
    pub fn with_user_known_hosts(mut self, file: Option<ReadOnlyKnownHosts>) -> Self {
        self.user_known_hosts = file;
        self
    }

    pub fn run(&self) -> Result<Report, Failure> {
        let host = self.args.host.as_str();
        let port = self.args.port();
        let mut report = Report {
            applied: self.args.yes,
            ..Report::default()
        };
        match self.args.protocol {
            Protocol::Ssh => self.ssh(host, port, &mut report)?,
            Protocol::Rdp | Protocol::Ftps => self.endpoint_pins(host, port, &mut report)?,
            Protocol::Vnc => self.vnc_pins(host, port, &mut report)?,
        }
        Ok(report)
    }

    fn lock_wait(&self) -> Duration {
        Duration::from_secs(self.args.lock_wait)
    }

    fn ssh(&self, host: &str, port: u16, report: &mut Report) -> Result<(), Failure> {
        let name = HostName::new(host, port).map_err(|err| Failure::usage(err.to_string()))?;
        let store = KnownHostsStore::new(self.args.protocol.store_path(&self.data))
            .with_lock_timeout(self.lock_wait());
        let outcome = if self.args.yes {
            store.remove_host(&name)
        } else {
            store.preview_remove_host(&name)
        }
        .map_err(Self::known_hosts_failure)?;
        Self::describe_ssh(store.path(), &outcome, report);
        if let Some(user) = &self.user_known_hosts {
            self.note_user_file(user, &name, report);
        }
        Ok(())
    }

    fn describe_ssh(path: &Path, outcome: &RemoveOutcome, report: &mut Report) {
        for line in &outcome.removed_lines {
            report
                .entries
                .push(format!("{} line {line}", path.display()));
        }
        for line in &outcome.retained_wildcard_lines {
            report.notes.push(format!(
                "kept {} line {line}: it matches through a wildcard pattern that also covers \
                 other hosts; edit it by hand if it should go",
                path.display()
            ));
        }
    }

    /// Matches in the user's OpenSSH file still make the host known after the Transitus
    /// entries are gone.
    fn note_user_file(&self, user: &ReadOnlyKnownHosts, name: &HostName, report: &mut Report) {
        let path = user.path().display();
        match user.load() {
            Ok(file) => {
                for entry in file.matching(name).filter(|entry| entry.marker.is_none()) {
                    report.notes.push(format!(
                        "found in {path} line {}: Transitus never edits that file, so the host \
                         stays known while it is there; remove it with `ssh-keygen -R {}`",
                        entry.line,
                        name.lookup()
                    ));
                }
            }
            Err(err) => report
                .notes
                .push(format!("{path} could not be read: {err}")),
        }
    }

    fn endpoint_pins(&self, host: &str, port: u16, report: &mut Report) -> Result<(), Failure> {
        Self::check_pin_host(host)?;
        let stores = std::iter::once(self.args.protocol.store_path(&self.data))
            .chain(self.args.protocol.gateway_store_path(&self.data));
        for path in stores {
            let pins = EndpointPinFile::from_file(self.pin_file(path));
            let endpoint = EndpointPinFile::endpoint(host, port);
            let lines = if self.args.yes {
                pins.take(&endpoint)
            } else {
                pins.lines_of(&endpoint)
            }
            .map_err(Self::pin_failure)?;
            Self::describe_pins(pins.path(), lines, report);
        }
        Ok(())
    }

    fn vnc_pins(&self, host: &str, port: u16, report: &mut Report) -> Result<(), Failure> {
        Self::check_pin_host(host)?;
        let file = self.pin_file(self.args.protocol.store_path(&self.data));
        let names = |line: &str| ServerPinLine::names(line, host, port);
        let lines = if self.args.yes {
            file.take(names)
        } else {
            file.matching(names)
        }
        .map_err(Self::pin_failure)?;
        Self::describe_pins(file.path(), lines, report);
        Ok(())
    }

    fn pin_file(&self, path: PathBuf) -> PinFile {
        PinFile::new(path).with_lock_timeout(self.lock_wait())
    }

    fn describe_pins(path: &Path, lines: Vec<String>, report: &mut Report) {
        report.entries.extend(
            lines
                .iter()
                .map(|line| format!("{}: {}", path.display(), line.trim())),
        );
    }

    /// The pin stores key on the host text, so one that could not be a pin key is a typo.
    fn check_pin_host(host: &str) -> Result<(), Failure> {
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(Failure::usage(format!(
                "`{host}` is not a host name or address"
            )));
        }
        Ok(())
    }

    fn pin_failure(err: PinFileError) -> Failure {
        match err {
            PinFileError::Lock(lock) => Self::lock_failure(lock),
            other => Failure::internal(other.to_string()),
        }
    }

    fn known_hosts_failure(err: KnownHostsError) -> Failure {
        match err {
            KnownHostsError::Lock(lock) => Self::lock_failure(lock),
            other => Failure::internal(other.to_string()),
        }
    }

    fn lock_failure(err: LockError) -> Failure {
        match err {
            LockError::TimedOut(..) => Failure::new(
                Exit::StoreBusy,
                format!(
                    "{err}; another process is writing the store, raise --lock-wait to wait longer"
                ),
            ),
            other @ LockError::Io { .. } => Failure::internal(other.to_string()),
        }
    }
}
