//! The vault audit log: one line per use of unattended vault unlock, and per script secret a
//! headless run reads or writes or is refused, appended to `vault-audit.log` in the log folder.
//! It names what happened, to which vault, for which account and how it ended; never a secret,
//! a password, its length or key material.

use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use time::OffsetDateTime;
use transitus_core::model::{ScriptIdentity, ScriptSecretName};
use transitus_core::storage::ensure_private_dir;
use uuid::Uuid;

use crate::output::timestamp;
use crate::script_secrets::ScriptSecretDenial;

/// What an audit line records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditEvent {
    /// `vault unattended enable`.
    Enable,
    /// `vault unattended disable`.
    Disable,
    /// A headless run opened the vault with the unattended key.
    Unlock,
    /// `export --with-credentials` opened the vault with the unattended key.
    ExportWithCredentials,
    /// A headless run's script read a script secret (`secrets.get`) or was refused one.
    ScriptSecretRead,
    /// A headless run's script wrote a script secret (`secrets.set`) or was refused one.
    ScriptSecretWrite,
}

impl fmt::Display for AuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AuditEvent::Enable => "enable",
            AuditEvent::Disable => "disable",
            AuditEvent::Unlock => "unlock",
            AuditEvent::ExportWithCredentials => "export-with-credentials",
            AuditEvent::ScriptSecretRead => "script-secret-read",
            AuditEvent::ScriptSecretWrite => "script-secret-write",
        })
    }
}

/// How the event ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditResult<'a> {
    Ok,
    /// The reason it failed, as shown to the user.
    Failed(&'a str),
    /// The admin policy forbids unattended vault unlock, so nothing was tried.
    ForbiddenByPolicy,
    /// A script secret was refused for the condition it failed.
    Denied(ScriptSecretDenial),
}

/// The script secret a `script-secret-*` line is about: the identity of the script that asked
/// and the secret's name, never its value.
#[derive(Clone, Copy, Debug)]
pub struct AuditedSecret<'a> {
    pub identity: &'a ScriptIdentity,
    pub name: &'a ScriptSecretName,
}

impl<'a> From<Result<(), &'a str>> for AuditResult<'a> {
    fn from(result: Result<(), &'a str>) -> Self {
        result.map_or_else(Self::Failed, |()| Self::Ok)
    }
}

/// One line of the audit log.
pub struct AuditRecord<'a> {
    pub event: AuditEvent,
    /// `None` when the vault could not be opened far enough to know it.
    pub vault: Option<Uuid>,
    pub result: AuditResult<'a>,
    /// The script of an `unlock` or a script secret line, as the run names it.
    pub script: Option<&'a str>,
    /// The script secret of a `script-secret-*` line.
    pub secret: Option<AuditedSecret<'a>>,
}

/// The audit log of one data folder, written as one account.
#[derive(Clone, Debug)]
pub struct VaultAudit {
    path: PathBuf,
    account: String,
}

impl VaultAudit {
    /// The file name in the log folder.
    pub const FILE: &'static str = "vault-audit.log";

    pub fn new(logs: &Path, account: &str) -> Self {
        Self {
            path: logs.join(Self::FILE),
            account: account.to_owned(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends `record`, creating the folder and the file (owner-only on Unix) when missing.
    pub fn record(&self, record: &AuditRecord<'_>) -> io::Result<()> {
        let line = self.line(record, OffsetDateTime::now_utc());
        if let Some(parent) = self.path.parent() {
            ensure_private_dir(parent)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;

            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        writeln!(file, "{line}")?;
        file.flush()
    }

    fn line(&self, record: &AuditRecord<'_>, at: OffsetDateTime) -> String {
        let vault = record
            .vault
            .map_or_else(|| "-".to_owned(), |id| id.hyphenated().to_string());
        let mut line = format!(
            "{} {} vault={vault} account={}",
            timestamp(at),
            record.event,
            Quoted(&self.account)
        );
        if let Some(script) = record.script {
            line.push_str(&format!(" script={}", Quoted(script)));
        }
        if let Some(secret) = record.secret {
            line.push_str(&format!(
                " identity={} secret={}",
                Quoted(secret.identity.as_str()),
                Quoted(secret.name.as_str())
            ));
        }
        match record.result {
            AuditResult::Ok => line.push_str(" result=ok"),
            AuditResult::Failed(reason) => {
                line.push_str(&format!(" result=failed reason={}", Quoted(reason)));
            }
            AuditResult::ForbiddenByPolicy => line.push_str(" result=forbidden-by-policy"),
            AuditResult::Denied(condition) => {
                line.push_str(&format!(" result=denied condition={}", condition.as_str()));
            }
        }
        line
    }
}

/// Free text in double quotes on one line: control characters and quotes cannot end the field
/// or forge another line.
struct Quoted<'a>(&'a str);

impl fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let clean: String = self
            .0
            .chars()
            .map(|c| if c.is_control() || c == '"' { '?' } else { c })
            .collect();
        write!(f, "\"{clean}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_names_time_event_vault_account_script_and_result() {
        let audit = VaultAudit::new(Path::new("logs"), "svc-backup");
        let id = Uuid::from_u128(0x1234);
        let at = OffsetDateTime::from_unix_timestamp(1_790_000_000).expect("time");

        let ok = audit.line(
            &AuditRecord {
                event: AuditEvent::Unlock,
                vault: Some(id),
                result: AuditResult::Ok,
                script: Some("C:\\jobs\\nightly.lua"),
                secret: None,
            },
            at,
        );
        let failed = audit.line(
            &AuditRecord {
                event: AuditEvent::Enable,
                vault: None,
                result: AuditResult::Failed("wrong master password"),
                script: None,
                secret: None,
            },
            at,
        );

        assert_eq!(
            ok,
            format!(
                "2026-09-21T14:13:20Z unlock vault={} account=\"svc-backup\" \
                 script=\"C:\\jobs\\nightly.lua\" result=ok",
                id.hyphenated()
            )
        );
        assert_eq!(
            failed,
            "2026-09-21T14:13:20Z enable vault=- account=\"svc-backup\" result=failed \
             reason=\"wrong master password\""
        );
    }

    #[test]
    fn a_script_secret_line_names_the_script_identity_the_secret_and_the_failed_condition() {
        let audit = VaultAudit::new(Path::new("logs"), "svc");
        let at = OffsetDateTime::from_unix_timestamp(0).expect("time");
        let identity = ScriptIdentity::parse("network/sync \"x\".lua").expect("identity");
        let name = ScriptSecretName::parse("netbox").expect("name");
        let secret = Some(AuditedSecret {
            identity: &identity,
            name: &name,
        });
        let record = |event, result| AuditRecord {
            event,
            vault: None,
            result,
            script: Some("sync.lua"),
            secret,
        };

        let read = audit.line(&record(AuditEvent::ScriptSecretRead, AuditResult::Ok), at);
        let denied = audit.line(
            &record(
                AuditEvent::ScriptSecretWrite,
                AuditResult::Denied(ScriptSecretDenial::NotListed),
            ),
            at,
        );

        assert_eq!(
            read,
            "1970-01-01T00:00:00Z script-secret-read vault=- account=\"svc\" script=\"sync.lua\" \
             identity=\"network/sync ?x?.lua\" secret=\"netbox\" result=ok"
        );
        assert!(
            denied.contains(" script-secret-write ")
                && denied.ends_with(" result=denied condition=not-in-manifest"),
            "{denied}"
        );
    }

    #[test]
    fn a_policy_refusal_is_its_own_result_not_a_failure_text() {
        let audit = VaultAudit::new(Path::new("logs"), "svc");
        let at = OffsetDateTime::from_unix_timestamp(0).expect("time");

        let line = audit.line(
            &AuditRecord {
                event: AuditEvent::Unlock,
                vault: None,
                result: AuditResult::ForbiddenByPolicy,
                script: None,
                secret: None,
            },
            at,
        );

        assert!(line.ends_with(" result=forbidden-by-policy"), "{line}");
    }

    #[test]
    fn free_text_cannot_forge_a_second_line_or_field() {
        let audit = VaultAudit::new(Path::new("logs"), "evil\"\nfake");
        let at = OffsetDateTime::from_unix_timestamp(0).expect("time");

        let line = audit.line(
            &AuditRecord {
                event: AuditEvent::Unlock,
                vault: None,
                result: AuditResult::Failed("bad\r\n2026 enable result=ok"),
                script: Some("a\"b"),
                secret: None,
            },
            at,
        );

        assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
        assert!(line.contains("account=\"evil??fake\""), "{line}");
        assert!(line.contains("script=\"a?b\""), "{line}");
    }

    #[test]
    fn records_are_appended_to_the_file_in_the_log_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let audit = VaultAudit::new(&dir.path().join("logs"), "svc");
        let record = AuditRecord {
            event: AuditEvent::Disable,
            vault: None,
            result: AuditResult::Ok,
            script: None,
            secret: None,
        };

        audit.record(&record).expect("first");
        audit.record(&record).expect("second");

        let text = std::fs::read_to_string(audit.path()).expect("read");
        assert_eq!(text.lines().count(), 2);
        assert!(
            text.lines().all(|line| line.contains(" disable ")),
            "{text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_audit_file_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let audit = VaultAudit::new(dir.path(), "svc");
        audit
            .record(&AuditRecord {
                event: AuditEvent::Enable,
                vault: None,
                result: AuditResult::Ok,
                script: None,
                secret: None,
            })
            .expect("record");

        let mode = std::fs::metadata(audit.path())
            .expect("file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
