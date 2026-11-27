//! Allowing a script's risky grants ahead of a run: what the user reviews and the one way the
//! app records the answer.
//!
//! # Security
//!
//! A review holds the [`ConsentSubject`] as the script file was read when the review was built,
//! and Allow records exactly that subject through [`ConsentSubject::approve`], the same write a
//! Yes in the run-time question makes (one record per script identity, private folder, file lock,
//! atomic write). What the popup shows and what Allow records therefore never differ: when the
//! manifest changed since, the recorded digest no longer matches and the script asks again. A
//! script without an identity gets no review. Nothing here reads or changes an administrator
//! policy; a policy that refuses a run still refuses it.

use std::fmt;
use std::sync::Arc;

use transitus_script::host::{ConsentSubject, ScriptConsents};

use crate::dialogs::popup::Popup;
use crate::strings;

/// The question before a script's risky grants are allowed without running it.
#[derive(Clone)]
pub struct ConsentReview {
    /// The script's file name, as the run-time question names it.
    name: String,
    subject: Arc<ConsentSubject>,
    consents: ScriptConsents,
}

impl ConsentReview {
    /// The review of `subject`, recorded in `consents`; `None` when it needs no consent, has it
    /// already or has no identity a consent can be recorded for.
    pub fn of(name: String, subject: ConsentSubject, consents: &ScriptConsents) -> Option<Self> {
        Self::of_shared(name, Arc::new(subject), consents)
    }

    fn of_shared(
        name: String,
        subject: Arc<ConsentSubject>,
        consents: &ScriptConsents,
    ) -> Option<Self> {
        (subject.is_required() && subject.is_identified() && !subject.is_given(consents)).then(
            || Self {
                name,
                subject,
                consents: consents.clone(),
            },
        )
    }

    /// The script, then one line per kind of grant, as the run-time question lists them.
    pub fn question(&self) -> Vec<String> {
        self.subject.question()
    }

    /// What takes the consent just recorded back, for the subject this review recorded.
    pub fn revoker(&self) -> ConsentRevoke {
        ConsentRevoke {
            name: self.name.clone(),
            subject: Arc::clone(&self.subject),
            consents: self.consents.clone(),
        }
    }

    /// Records the consent to the reviewed subject. Blocks while another writer holds the
    /// config folder's lock.
    pub fn allow(&self) -> Result<(), String> {
        self.subject
            .approve(&self.consents)
            .map_err(|err| err.message)
    }

    /// [`Self::allow`] off the UI thread.
    pub async fn allow_off_thread(self) -> Result<(), String> {
        tokio::task::spawn_blocking(move || self.allow())
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    /// The popup of kind `scope` asking the question; Cancel is the safe answer and has the
    /// focus, Allow records the consent.
    pub fn popup<'a, M: Clone + 'a>(
        &self,
        scope: &'static str,
        on_allow: M,
        on_cancel: M,
    ) -> Popup<'a, M> {
        Popup::confirm(
            scope,
            strings::script_consent_review_title(&self.name),
            strings::script_consent_review_question(&self.question()),
            strings::SCRIPT_CONSENT_REVIEW_ALLOW,
            on_allow,
            on_cancel,
        )
    }
}

/// The way back from an allowed script: takes its consent out of the consent file through
/// [`ConsentSubject::revoke`], the same lock and atomic write Allow uses, so no other script's
/// consent is touched.
#[derive(Clone)]
pub struct ConsentRevoke {
    name: String,
    subject: Arc<ConsentSubject>,
    consents: ScriptConsents,
}

impl ConsentRevoke {
    /// The revoke of `subject`, whose consent `consents` hold; `None` when they do not.
    pub fn of(name: String, subject: ConsentSubject, consents: &ScriptConsents) -> Option<Self> {
        (subject.is_required() && subject.is_identified() && subject.is_given(consents)).then(
            || Self {
                name,
                subject: Arc::new(subject),
                consents: consents.clone(),
            },
        )
    }

    /// Takes the consent back. Blocks while another writer holds the config folder's lock.
    pub fn revoke(&self) -> Result<(), String> {
        self.subject
            .revoke(&self.consents)
            .map(|_| ())
            .map_err(|err| err.message)
    }

    /// [`Self::revoke`] off the UI thread.
    pub async fn revoke_off_thread(self) -> Result<(), String> {
        tokio::task::spawn_blocking(move || self.revoke())
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    /// The review that allows the same subject again, which a revoked consent needs; `None`
    /// while the consent still holds.
    pub fn review(&self) -> Option<ConsentReview> {
        ConsentReview::of_shared(self.name.clone(), Arc::clone(&self.subject), &self.consents)
    }
}

impl fmt::Debug for ConsentRevoke {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentRevoke")
            .field("name", &self.name)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ConsentRevoke {
    /// Equal when they would take the same consent out of the same file.
    fn eq(&self, other: &Self) -> bool {
        self.consents.file() == other.consents.file()
            && (Arc::ptr_eq(&self.subject, &other.subject)
                || format!("{:?}", self.subject) == format!("{:?}", other.subject))
    }
}

impl fmt::Debug for ConsentReview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentReview")
            .field("name", &self.name)
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ConsentReview {
    /// Equal when they would record the same consent in the same file.
    fn eq(&self, other: &Self) -> bool {
        self.consents.file() == other.consents.file()
            && (Arc::ptr_eq(&self.subject, &other.subject)
                || format!("{:?}", self.subject) == format!("{:?}", other.subject))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use transitus_script::host::{Script, ScriptIdentities};

    use super::*;

    const EXEC: &str = "-- transitus:capabilities\n-- exec = [\"ping\"]\nprint('ran')\n";

    struct Lab {
        dir: tempfile::TempDir,
    }

    impl Lab {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("dir");
            std::fs::create_dir(dir.path().join("library")).expect("library");
            Self { dir }
        }

        fn consents(&self) -> ScriptConsents {
            ScriptConsents::in_config_dir(&self.dir.path().join("config"))
        }

        fn write(&self, folder: &Path, source: &str) -> Script {
            std::fs::create_dir_all(folder).expect("folder");
            let path = folder.join("exec.lua");
            std::fs::write(&path, source).expect("script");
            Script::load(&path).expect("script")
        }

        fn subject(&self, script: &Script) -> ConsentSubject {
            let identities = ScriptIdentities::new(self.dir.path().join("library"));
            ConsentSubject::of(script, "--", None, Some(&identities)).expect("subject")
        }

        fn review(&self, script: &Script) -> Option<ConsentReview> {
            ConsentReview::of(script.name(), self.subject(script), &self.consents())
        }
    }

    #[test]
    fn allow_records_the_reviewed_manifest_and_a_changed_one_asks_again() {
        let lab = Lab::new();
        let library = lab.dir.path().join("library");
        let script = lab.write(&library, EXEC);
        let review = lab.review(&script).expect("a review");
        assert!(review.question()[0].contains("exec.lua"));

        review.allow().expect("allowed");

        assert!(lab.subject(&script).is_given(&lab.consents()));
        assert!(lab.review(&script).is_none(), "nothing left to review");
        let changed = lab.write(&library, &EXEC.replace("\"ping\"", "\"ping\", \"ssh\""));
        assert!(!lab.subject(&changed).is_given(&lab.consents()));
        assert!(lab.review(&changed).is_some());
    }

    #[test]
    fn a_review_of_an_older_manifest_never_allows_the_newer_one() {
        let lab = Lab::new();
        let library = lab.dir.path().join("library");
        let reviewed = lab.write(&library, EXEC);
        let review = lab.review(&reviewed).expect("a review");
        let changed = lab.write(&library, &EXEC.replace("\"ping\"", "\"powershell\""));

        review.allow().expect("allowed");

        assert!(!lab.subject(&changed).is_given(&lab.consents()));
    }

    #[test]
    fn cancel_records_nothing() {
        let lab = Lab::new();
        let script = lab.write(&lab.dir.path().join("library"), EXEC);
        let review = lab.review(&script).expect("a review");

        drop(review);

        assert!(!lab.consents().file().exists());
        assert!(lab.review(&script).is_some(), "still needed");
    }

    #[test]
    fn a_script_without_an_identity_or_risky_grants_gets_no_review() {
        let lab = Lab::new();
        let script = lab.write(&lab.dir.path().join("library"), EXEC);
        let unnamed = || ConsentSubject::of(&script, "--", None, None).expect("subject");
        assert!(unnamed().is_required() && !unnamed().is_identified());
        assert!(ConsentReview::of(script.name(), unnamed(), &lab.consents()).is_none());
        assert!(unnamed().approve(&lab.consents()).is_err());

        let safe = lab.write(
            &lab.dir.path().join("library"),
            "-- transitus:capabilities\n-- api = [\"tabs:read\"]\n",
        );
        assert!(lab.review(&safe).is_none());
        assert!(!lab.consents().file().exists());
    }

    #[test]
    fn the_popup_asks_with_the_run_time_wording() {
        let lab = Lab::new();
        let script = lab.write(&lab.dir.path().join("library"), EXEC);
        let review = lab.review(&script).expect("a review");
        let question = strings::script_consent_review_question(&review.question());

        assert_eq!(
            strings::script_consent_review_title("exec.lua"),
            "Allow the script exec.lua?"
        );
        assert!(question.starts_with("exec.lua asks for permissions a script cannot give itself:"));
        assert!(question.contains("- runs these programs with your rights: ping"));
        assert!(question.ends_with(
            "Transitus asks once for this manifest and again whenever it changes. Allow only a \
             script you trust."
        ));
    }
}
