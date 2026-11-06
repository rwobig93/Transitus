//! Script secrets: their own encrypted store, reached by name and only by the scripts on each
//! secret's allowed list.

use transitus_core::model::{ScriptIdentity, ScriptSecretName};

use super::*;
use crate::rotate::PendingRotation;
use crate::{LabelOutcome, MAX_ALLOWED_SCRIPTS, MAX_SCRIPT_SECRETS};

const VALUE_SENTINEL: &str = "SCRIPT-SECRET-VALUE-SENTINEL-51c2";
const NAME_SENTINEL: &str = "name-sentinel-3b9e";
const SCRIPT_SENTINEL: &str = "scripts/identity-sentinel-8d4a.py";

fn name(text: &str) -> ScriptSecretName {
    ScriptSecretName::parse(text).expect("name")
}

fn script(text: &str) -> ScriptIdentity {
    ScriptIdentity::parse(text).expect("identity")
}

fn secret(text: &str) -> Secret<String> {
    Secret::new(text.to_owned())
}

fn value_for(vault: &Vault, secret_name: &str, by: &str) -> String {
    vault
        .get_script_secret_for(&name(secret_name), &script(by))
        .expect("get")
        .expose_secret()
        .clone()
}

fn fresh(dir: &Path) -> Vault {
    Vault::create(dir, &password_kek("master")).expect("create")
}

fn store_dir(dir: &Path) -> PathBuf {
    dir.join("script-secrets")
}

fn record_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(store_dir(dir))
        .expect("read_dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect()
}

fn backups(dir: &Path) -> usize {
    fs::read_dir(store_dir(dir).join(".backups")).map_or(0, |files| files.count())
}

fn flag_set(dir: &Path) -> bool {
    fs::read_to_string(dir.join(crate::VAULT_FILE))
        .expect("read")
        .contains("script_secrets = true")
}

#[test]
fn a_saved_secret_reads_back_for_an_allowed_script() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let created = vault
        .save_script_secret(
            &name("netbox"),
            Some(secret("token-1")),
            vec![script("network/netbox_sync.py"), script("builtin:inv.lua")],
        )
        .expect("save");
    assert!(created);

    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened.unlock(&password_kek("master")).expect("unlock");
    assert_eq!(
        value_for(&reopened, "netbox", "network/netbox_sync.py"),
        "token-1"
    );
    assert_eq!(value_for(&reopened, "netbox", "builtin:inv.lua"), "token-1");
    assert_eq!(
        reopened.script_secret_names().expect("names"),
        [name("netbox")]
    );
    assert_eq!(
        reopened
            .script_secret_allowed(&name("netbox"))
            .expect("allowed"),
        [script("network/netbox_sync.py"), script("builtin:inv.lua")]
    );
}

#[test]
fn the_batch_listing_returns_every_name_sorted_with_the_same_allowed_lists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    vault
        .save_script_secret(&name("netbox"), Some(secret("a")), vec![script("a.py")])
        .expect("save");
    vault
        .save_script_secret(
            &name("grafana"),
            Some(secret("b")),
            vec![script("b.py"), script("builtin:c.lua")],
        )
        .expect("save");

    let listing: Vec<_> = vault
        .script_secrets_with_allowed()
        .expect("listing")
        .into_iter()
        .map(|(name, allowed)| (name, allowed.expect("allowed")))
        .collect();
    assert_eq!(
        listing,
        [
            (
                name("grafana"),
                vec![script("b.py"), script("builtin:c.lua")]
            ),
            (name("netbox"), vec![script("a.py")]),
        ]
    );
    for (listed, allowed) in &listing {
        assert_eq!(
            &vault.script_secret_allowed(listed).expect("single"),
            allowed
        );
    }
}

#[test]
fn a_script_not_on_the_allowed_list_is_refused_and_a_missing_secret_is_not_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    vault
        .save_script_secret(&name("netbox"), Some(secret("t")), vec![script("a.py")])
        .expect("save");

    for other in ["b.py", "builtin:a.py", "file:/lib/a.py", "sub/a.py"] {
        assert!(
            matches!(
                vault.get_script_secret_for(&name("netbox"), &script(other)),
                Err(VaultError::ScriptNotAllowed)
            ),
            "{other}"
        );
    }
    assert!(matches!(
        vault.get_script_secret_for(&name("nautobot"), &script("a.py")),
        Err(VaultError::ScriptSecretNotFound)
    ));
    assert!(matches!(
        vault.script_secret_allowed(&name("nautobot")),
        Err(VaultError::ScriptSecretNotFound)
    ));
}

#[test]
fn replacing_keeps_one_record_and_none_keeps_the_value_while_the_list_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let netbox = name("netbox");
    assert!(
        vault
            .save_script_secret(&netbox, Some(secret("v1")), vec![script("a.py")])
            .expect("create")
    );
    assert!(
        !vault
            .save_script_secret(&netbox, Some(secret("v2")), vec![script("a.py")])
            .expect("replace")
    );
    assert_eq!(record_files(dir.path()).len(), 1);
    assert_eq!(value_for(&vault, "netbox", "a.py"), "v2");

    assert!(
        !vault
            .save_script_secret(&netbox, None, vec![script("b.py"), script("b.py")])
            .expect("relist")
    );
    assert_eq!(record_files(dir.path()).len(), 1);
    assert_eq!(value_for(&vault, "netbox", "b.py"), "v2");
    assert_eq!(
        vault.script_secret_allowed(&netbox).expect("allowed"),
        [script("b.py")]
    );
    assert!(matches!(
        vault.get_script_secret_for(&netbox, &script("a.py")),
        Err(VaultError::ScriptNotAllowed)
    ));

    assert!(matches!(
        vault.save_script_secret(&name("absent"), None, vec![script("a.py")]),
        Err(VaultError::ScriptSecretNotFound)
    ));
}

#[test]
fn rename_moves_the_secret_and_refuses_a_taken_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    for (secret_name, value) in [("old", "v-old"), ("other", "v-other")] {
        vault
            .save_script_secret(
                &name(secret_name),
                Some(secret(value)),
                vec![script("a.py")],
            )
            .expect("save");
    }

    assert!(matches!(
        vault.rename_script_secret(&name("old"), &name("other")),
        Err(VaultError::ScriptSecretNameTaken)
    ));
    vault
        .rename_script_secret(&name("old"), &name("new"))
        .expect("rename");
    vault
        .rename_script_secret(&name("new"), &name("new"))
        .expect("same name");

    assert_eq!(
        vault.script_secret_names().expect("names"),
        [name("new"), name("other")]
    );
    assert_eq!(value_for(&vault, "new", "a.py"), "v-old");
    assert_eq!(value_for(&vault, "other", "a.py"), "v-other");
    assert!(matches!(
        vault.get_script_secret_for(&name("old"), &script("a.py")),
        Err(VaultError::ScriptSecretNotFound)
    ));
    assert!(matches!(
        vault.rename_script_secret(&name("old"), &name("x")),
        Err(VaultError::ScriptSecretNotFound)
    ));
}

#[test]
fn delete_purges_backups_and_temp_files_and_clears_the_flag_with_the_last_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    assert!(!flag_set(dir.path()));
    for value in ["v1", "v2", "v3"] {
        vault
            .save_script_secret(&name("gone"), Some(secret(value)), vec![script("a.py")])
            .expect("save");
    }
    vault
        .save_script_secret(&name("kept"), Some(secret("k")), vec![script("a.py")])
        .expect("save");
    assert!(flag_set(dir.path()));
    assert_eq!(backups(dir.path()), 2, "re-saves created backups");
    let mentions = |stem: &str| {
        files_under(&store_dir(dir.path()))
            .iter()
            .filter(|file| file.to_string_lossy().contains(stem))
            .count()
    };
    let stems: Vec<String> = record_files(dir.path())
        .iter()
        .map(|path| {
            path.file_stem()
                .expect("stem")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let (gone, kept): (Vec<_>, Vec<_>) = stems.iter().partition(|stem| mentions(stem) > 1);
    let (gone, kept) = (gone[0], kept[0]);
    let record = store_dir(dir.path()).join(format!("{gone}.toml"));
    for stem in [gone, kept] {
        let leftover = store_dir(dir.path()).join(format!(".{stem}.toml.tmp-Ab12Cd"));
        fs::copy(&record, leftover).expect("leftover temp file");
    }

    vault.delete_script_secret(&name("gone")).expect("delete");

    assert_eq!(mentions(gone), 0, "file, backups and temp file are gone");
    assert_eq!(mentions(kept), 2, "another secret's files are left alone");
    assert!(flag_set(dir.path()), "another secret is left");
    assert_eq!(vault.script_secret_names().expect("names"), [name("kept")]);

    vault.delete_script_secret(&name("kept")).expect("delete");
    assert!(!flag_set(dir.path()));
    assert!(record_files(dir.path()).is_empty());
    assert!(matches!(
        vault.delete_script_secret(&name("kept")),
        Err(VaultError::ScriptSecretNotFound)
    ));
}

#[test]
fn every_operation_needs_the_vault_unlocked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    vault
        .save_script_secret(&name("netbox"), Some(secret("t")), vec![script("a.py")])
        .expect("save");
    vault.lock();

    let netbox = name("netbox");
    let a = script("a.py");
    assert!(matches!(
        vault.script_secret_names(),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        vault.script_secret_allowed(&netbox),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        vault.get_script_secret_for(&netbox, &a),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        vault.set_script_secret_for(&netbox, secret("t2"), &a),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        vault.save_script_secret(&netbox, Some(secret("t2")), vec![a.clone()]),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        vault.rename_script_secret(&netbox, &name("x")),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        vault.delete_script_secret(&netbox),
        Err(VaultError::Locked)
    ));
}

#[test]
fn a_script_write_creates_with_itself_listed_and_replaces_only_when_listed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let token = name("token");
    assert!(
        vault
            .set_script_secret_for(&token, secret("v1"), &script("writer.py"))
            .expect("create")
    );
    assert_eq!(
        vault.script_secret_allowed(&token).expect("allowed"),
        [script("writer.py")]
    );
    assert_eq!(value_for(&vault, "token", "writer.py"), "v1");

    assert!(matches!(
        vault.set_script_secret_for(&token, secret("swapped"), &script("other.py")),
        Err(VaultError::ScriptNotAllowed)
    ));
    assert_eq!(value_for(&vault, "token", "writer.py"), "v1");

    vault
        .save_script_secret(&token, None, vec![script("writer.py"), script("reader.py")])
        .expect("relist");
    assert!(
        !vault
            .set_script_secret_for(&token, secret("v2"), &script("writer.py"))
            .expect("replace")
    );
    assert_eq!(value_for(&vault, "token", "reader.py"), "v2");
    assert_eq!(
        vault.script_secret_allowed(&token).expect("allowed"),
        [script("writer.py"), script("reader.py")],
        "a script write never changes the list"
    );
    assert_eq!(record_files(dir.path()).len(), 1);
}

#[test]
fn values_lists_and_counts_are_bounded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let many = |n: usize| {
        (0..n)
            .map(|i| script(&format!("s{i}.py")))
            .collect::<Vec<_>>()
    };
    vault
        .save_script_secret(&name("wide"), Some(secret("t")), many(MAX_ALLOWED_SCRIPTS))
        .expect("64 scripts");
    assert!(matches!(
        vault.save_script_secret(&name("wide"), None, many(MAX_ALLOWED_SCRIPTS + 1)),
        Err(VaultError::TooManyAllowedScripts)
    ));
    assert_eq!(
        vault
            .script_secret_allowed(&name("wide"))
            .expect("allowed")
            .len(),
        MAX_ALLOWED_SCRIPTS
    );

    for bad in ["", "a\0b"] {
        assert!(matches!(
            vault.set_script_secret_for(&name("wide"), secret(bad), &script("s0.py")),
            Err(VaultError::InvalidScriptSecret(_))
        ));
    }
    assert!(matches!(
        vault.save_script_secret(&name("big"), Some(secret(&"x".repeat(4097))), vec![]),
        Err(VaultError::InvalidScriptSecret(_))
    ));

    // Copies bound to the original id cannot be read but still count towards the limit.
    let original = record_files(dir.path()).remove(0);
    for _ in 1..MAX_SCRIPT_SECRETS {
        let copy = store_dir(dir.path()).join(format!("{}.toml", Uuid::new_v4()));
        fs::copy(&original, copy).expect("copy");
    }
    assert!(matches!(
        vault.set_script_secret_for(&name("one-more"), secret("t"), &script("a.py")),
        Err(VaultError::TooManyScriptSecrets)
    ));
    assert!(
        !vault
            .set_script_secret_for(&name("wide"), secret("t2"), &script("s0.py"))
            .expect("replacing needs no room")
    );
}

#[test]
fn credential_listings_never_show_a_script_secret_and_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = password_entry("pw").with_label("netbox").expect("label");
    vault.put_entry(&entry).expect("put");
    vault
        .save_script_secret(&name("netbox"), Some(secret("t")), vec![script("a.py")])
        .expect("save");
    vault
        .save_script_secret(&name("other"), Some(secret("t")), vec![script("a.py")])
        .expect("save");

    assert_eq!(vault.list_entries().expect("entries"), [entry.id]);
    assert_eq!(
        vault.list_labels().expect("labels"),
        [(entry.id, Some("netbox".to_owned()))]
    );
    let summaries = vault.list_summaries().expect("summaries");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].id, entry.id);
    let found = vault
        .find_labels(&["netbox".to_owned(), "other".to_owned()])
        .expect("find");
    assert_eq!(found[0].outcome, LabelOutcome::Found(entry.id));
    assert_eq!(found[1].outcome, LabelOutcome::Missing);
    assert_eq!(
        vault.script_secret_names().expect("names"),
        [name("netbox"), name("other")]
    );
    for file in record_files(dir.path()) {
        let id = Uuid::parse_str(&file.file_stem().expect("stem").to_string_lossy()).expect("uuid");
        assert!(matches!(
            vault.get_entry(CredentialRef(id)),
            Err(VaultError::EntryNotFound(_))
        ));
    }
}

#[test]
fn nothing_about_a_script_secret_is_plaintext_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    for value in ["earlier", VALUE_SENTINEL] {
        vault
            .save_script_secret(
                &name(NAME_SENTINEL),
                Some(secret(value)),
                vec![script(SCRIPT_SENTINEL)],
            )
            .expect("save");
    }
    vault
        .rename_script_secret(&name(NAME_SENTINEL), &name("renamed"))
        .expect("rename");

    for file in files_under(dir.path()) {
        let bytes = fs::read(&file).expect("read");
        for sentinel in [VALUE_SENTINEL, NAME_SENTINEL, SCRIPT_SENTINEL] {
            assert!(
                !bytes
                    .windows(sentinel.len())
                    .any(|window| window == sentinel.as_bytes()),
                "{sentinel} in {file:?}"
            );
        }
    }
}

/// Rewrites one `ciphertext = "..."` line of a record file: `index` 0 is the name, 1 the
/// value, 2 the allowed list.
fn flip_ciphertext(path: &Path, index: usize) {
    let text = fs::read_to_string(path).expect("read");
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let line = lines
        .iter_mut()
        .filter(|line| line.starts_with("ciphertext = \""))
        .nth(index)
        .expect("ciphertext line");
    let at = "ciphertext = \"".len();
    let flipped = if line[at..].starts_with('A') {
        "B"
    } else {
        "A"
    };
    line.replace_range(at..=at, flipped);
    fs::write(path, lines.join("\n")).expect("write");
}

fn single_record(dir: &Path) -> PathBuf {
    let files = record_files(dir);
    assert_eq!(files.len(), 1);
    files.into_iter().next().expect("record")
}

#[test]
fn tampered_swapped_or_moved_blobs_fail_to_open() {
    let a = script("a.py");
    let netbox = name("netbox");
    let setup = || {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut vault = fresh(dir.path());
        vault
            .save_script_secret(&netbox, Some(secret("t")), vec![a.clone()])
            .expect("save");
        (dir, vault)
    };

    // A damaged name hides the record; a damaged list or value fails the read.
    let (dir, vault) = setup();
    flip_ciphertext(&single_record(dir.path()), 0);
    assert!(vault.script_secret_names().expect("names").is_empty());
    for (index, error) in [(1, "value"), (2, "allowed")] {
        let (dir, vault) = setup();
        flip_ciphertext(&single_record(dir.path()), index);
        assert!(
            matches!(
                vault.get_script_secret_for(&netbox, &a),
                Err(VaultError::Decrypt)
            ),
            "{error}"
        );
    }

    // The value blob in the allowed list's place (and back) is refused by purpose.
    let (dir, vault) = setup();
    let path = single_record(dir.path());
    let text = fs::read_to_string(&path).expect("read");
    let swapped = text
        .replace("[value]", "[swap]")
        .replace("[allowed]", "[value]")
        .replace("[swap]", "[allowed]");
    fs::write(&path, swapped).expect("write");
    assert!(matches!(
        vault.get_script_secret_for(&netbox, &a),
        Err(VaultError::MalformedHeader(_))
    ));

    // A record moved to another id is not read under it.
    let (dir, vault) = setup();
    let path = single_record(dir.path());
    let text = fs::read_to_string(&path).expect("read");
    let old_id = path
        .file_stem()
        .expect("stem")
        .to_string_lossy()
        .into_owned();
    let new_id = Uuid::new_v4().to_string();
    fs::write(
        store_dir(dir.path()).join(format!("{new_id}.toml")),
        text.replace(&old_id, &new_id),
    )
    .expect("write");
    fs::remove_file(&path).expect("remove");
    assert!(vault.script_secret_names().expect("names").is_empty());
    assert!(matches!(
        vault.get_script_secret_for(&netbox, &a),
        Err(VaultError::ScriptSecretNotFound)
    ));
}

/// A two-slot vault with entries (see [`two_slot_vault`]) and two script secrets, each saved
/// twice so its backup holds an earlier value.
fn vault_with_script_secrets(
    dir: &Path,
) -> (
    Vault,
    MasterPasswordKek,
    UnattendedKeyringKek,
    Vec<(CredentialRef, String)>,
) {
    let (mut vault, password, unattended, entries) = two_slot_vault(dir, 3);
    for secret_name in ["netbox", "nautobot"] {
        for value in ["earlier", secret_name] {
            vault
                .save_script_secret(
                    &name(secret_name),
                    Some(secret(&format!("value of {value}"))),
                    vec![script(&format!("{secret_name}.py"))],
                )
                .expect("save");
        }
    }
    (vault, password, unattended, entries)
}

/// Opens `dir` from disk and checks both script secrets and their lists.
fn assert_script_secrets_readable(dir: &Path, provider: &dyn KekProvider) {
    let mut vault = Vault::open(dir).expect("open");
    vault.unlock(provider).expect("unlock");
    assert_eq!(
        vault.script_secret_names().expect("names"),
        [name("nautobot"), name("netbox")]
    );
    for secret_name in ["netbox", "nautobot"] {
        let by = format!("{secret_name}.py");
        assert_eq!(
            value_for(&vault, secret_name, &by),
            format!("value of {secret_name}")
        );
        assert_eq!(
            vault
                .script_secret_allowed(&name(secret_name))
                .expect("allowed"),
            [script(&by)]
        );
    }
}

/// How many script secrets an earlier `vault.toml` next to the current script secret files
/// still opens with a secret that was valid for it.
fn script_secrets_opened_by_old_copy(dir: &Path, old_vault_file: &[u8]) -> usize {
    let copy = tempfile::tempdir().expect("tempdir");
    fs::write(copy.path().join(crate::VAULT_FILE), old_vault_file).expect("write");
    fs::create_dir_all(store_dir(copy.path())).expect("mkdir");
    for file in record_files(dir) {
        fs::copy(
            &file,
            store_dir(copy.path()).join(file.file_name().expect("name")),
        )
        .expect("copy");
    }
    let mut vault = Vault::open(copy.path()).expect("open the old copy");
    vault.unlock(&password_kek("master")).expect("unlock");
    vault.script_secret_names().expect("names").len()
}

#[test]
fn rotation_re_encrypts_script_secrets_and_purges_their_old_ciphertexts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = vault_with_script_secrets(dir.path());
    let old_vault_file = fs::read(dir.path().join(crate::VAULT_FILE)).expect("read");
    let old_ciphertexts = ciphertexts_under(dir.path());
    assert_eq!(backups(dir.path()), 2);
    assert_eq!(
        script_secrets_opened_by_old_copy(dir.path(), &old_vault_file),
        2
    );

    vault.rotate_dek(&[&password, &unattended]).expect("rotate");

    for provider in [&password as &dyn KekProvider, &unattended] {
        assert_script_secrets_readable(dir.path(), provider);
        assert_all_readable(dir.path(), provider, &expected);
    }
    assert_eq!(backups(dir.path()), 0, "old-DEK backups are purged");
    let current = ciphertexts_under(dir.path());
    assert!(old_ciphertexts.iter().all(|old| !current.contains(old)));
    assert_eq!(
        script_secrets_opened_by_old_copy(dir.path(), &old_vault_file),
        0
    );
}

/// Fault injection after every step, including after each script secret: nothing is lost,
/// script secret writes wait for the rotation, and a retry finishes it.
#[test]
fn a_crash_during_rotation_keeps_script_secrets_readable_and_a_retry_finishes() {
    let crash_points = [
        Step::Prepared,
        Step::Reencrypted(3),
        Step::Reencrypted(4),
        Step::Reencrypted(5),
        Step::Purged,
        Step::Committed,
    ];
    for crash_at in crash_points {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, password, unattended, expected) = vault_with_script_secrets(dir.path());
        let old_vault_file = fs::read(dir.path().join(crate::VAULT_FILE)).expect("read");

        let result = vault.rotate_dek_with(&[&password, &unattended], &mut |step| {
            if step == crash_at {
                Err(io::Error::other("simulated crash").into())
            } else {
                Ok(())
            }
        });

        assert!(result.is_err(), "{crash_at:?}");
        assert_eq!(value_for(&vault, "netbox", "netbox.py"), "value of netbox");
        drop(vault);
        for provider in [&password as &dyn KekProvider, &unattended] {
            assert_script_secrets_readable(dir.path(), provider);
        }
        let mut reopened = Vault::open(dir.path()).expect("open");
        reopened.unlock(&unattended).expect("unlock");
        let pending = crash_at != Step::Committed;
        assert_eq!(reopened.rotation_pending().expect("pending"), pending);
        let write = reopened.set_script_secret_for(
            &name("netbox"),
            secret("value of netbox"),
            &script("netbox.py"),
        );
        assert_eq!(
            matches!(write, Err(VaultError::RotationPending)),
            pending,
            "{crash_at:?}"
        );
        assert_eq!(
            matches!(
                reopened.delete_script_secret(&name("absent")),
                Err(VaultError::RotationPending)
            ),
            pending,
            "{crash_at:?}"
        );

        reopened
            .rotate_dek(&[&password, &unattended])
            .expect("a retry finishes");

        for provider in [&password as &dyn KekProvider, &unattended] {
            assert_script_secrets_readable(dir.path(), provider);
            assert_all_readable(dir.path(), provider, &expected);
        }
        assert_eq!(backups(dir.path()), 0, "{crash_at:?}");
        assert_eq!(
            script_secrets_opened_by_old_copy(dir.path(), &old_vault_file),
            0,
            "{crash_at:?}"
        );
    }
}

/// A process that unlocked before another one rotated holds a retired DEK and must not
/// write script secrets under it.
#[test]
fn a_process_unlocked_before_a_rotation_cannot_write_script_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut first = fresh(dir.path());
    first
        .save_script_secret(&name("netbox"), Some(secret("t")), vec![script("a.py")])
        .expect("save");
    let password = password_kek("master");
    let mut stale = Vault::open(dir.path()).expect("open");
    stale.unlock(&password).expect("unlock");

    first.rotate_dek(&[&password]).expect("rotate");

    assert!(matches!(
        stale.set_script_secret_for(&name("netbox"), secret("x"), &script("a.py")),
        Err(VaultError::KeyChanged)
    ));
    assert!(matches!(
        stale.get_script_secret_for(&name("netbox"), &script("a.py")),
        Err(VaultError::KeyChanged)
    ));
    assert_eq!(value_for(&first, "netbox", "a.py"), "t");
}

/// The `vault.toml` shape of builds with key rotation but without script secrets.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreScriptSecretsVaultFile {
    schema_version: u32,
    vault_id: Uuid,
    #[serde(default)]
    dek_id: Option<Uuid>,
    slots: Vec<LegacySlot>,
    #[serde(default)]
    rotation: Option<PendingRotation>,
}

impl Versioned for PreScriptSecretsVaultFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

fn loads_in_a_build_without_script_secrets(dir: &Path) -> bool {
    let store =
        SingletonStore::<PreScriptSecretsVaultFile>::open(dir, crate::VAULT_FILE, 0).expect("open");
    match store.load() {
        Ok(_) => true,
        Err(LoadError::CorruptNoBackup { .. }) => false,
        Err(err) => panic!("unexpected error {err}"),
    }
}

/// While any script secret exists, builds that do not know them refuse the whole vault
/// rather than rotating the DEK and leaving the script secrets undecryptable.
#[test]
fn older_builds_refuse_the_vault_while_a_script_secret_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, _) = two_slot_vault(dir.path(), 1);
    vault.rotate_dek(&[&password, &unattended]).expect("rotate");
    assert!(loads_in_a_build_without_script_secrets(dir.path()));

    assert!(matches!(
        vault.save_script_secret(&name("netbox"), None, vec![]),
        Err(VaultError::ScriptSecretNotFound)
    ));
    assert!(
        loads_in_a_build_without_script_secrets(dir.path()),
        "a failed first write leaves no flag behind"
    );

    vault
        .set_script_secret_for(&name("netbox"), secret("t"), &script("a.py"))
        .expect("create");
    assert!(!loads_in_a_build_without_script_secrets(dir.path()));
    vault
        .rotate_dek(&[&password, &unattended])
        .expect("rotate with a script secret");
    assert!(!loads_in_a_build_without_script_secrets(dir.path()));

    vault.delete_script_secret(&name("netbox")).expect("delete");
    assert!(loads_in_a_build_without_script_secrets(dir.path()));
}
