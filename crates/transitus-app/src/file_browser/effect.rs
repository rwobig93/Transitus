//! Running the browser's effects against the two file systems.

use std::path::Path;
use std::sync::Arc;

use transitus_ssh::sftp::mode;
use transitus_ssh::sftp::{
    DeleteLimits, DeletePlan, EntryKind, PlanSkip, RemoteFs, plan_delete, plan_download,
    plan_download_to, plan_upload, plan_upload_to,
};
use transitus_ssh::transfer::CancelToken;
use transitus_ssh::transfer::paths::{display_safe, remote_join, remote_parent};

use super::browser::{Listing, Side};
use super::complete::MAX_NAMES;
use super::local_fs::{LocalDeletePlan, LocalFs, io_message};
use super::mark::MarkOfTheWeb;
use super::message::{Effect, Message, Planned};
use super::{DROP_BATCH_DELAY, PlannedDelete, valid_name};
use crate::strings;

/// What the effects of one browser run against: this computer and, unless the server has no
/// SFTP, the server's file system.
#[derive(Clone)]
pub struct Filesystems {
    local: Arc<dyn LocalFs>,
    remote: Option<Arc<dyn RemoteFs>>,
}

impl Filesystems {
    pub fn new(local: Arc<dyn LocalFs>, remote: Option<Arc<dyn RemoteFs>>) -> Self {
        Self { local, remote }
    }

    /// Runs one effect and returns the message that reports it. Without a server file system an
    /// effect that needs one is refused (the browser never asks for one then).
    pub async fn run(self, effect: Effect) -> Message {
        match effect {
            Effect::ListLocal { path, ticket } => Message::Listed(
                Side::Local,
                ticket,
                self.local
                    .list(Path::new(&path))
                    .await
                    .map_err(|err| io_message(&err)),
            ),
            Effect::ListForCompletion {
                side: Side::Local,
                dir,
                ticket,
            } => Message::Completions {
                side: Side::Local,
                ticket,
                result: self
                    .local
                    .folders(Path::new(&dir), MAX_NAMES)
                    .await
                    .map_err(|err| io_message(&err)),
                dir,
            },
            Effect::PlanTypedUpload { items, remote_dir } => {
                Message::Planned(Ok(remote_dir.upload(items).await))
            }
            Effect::CheckDestinations {
                ticket,
                targets,
                lookup,
            } => Message::DestinationsChecked {
                ticket,
                found: lookup.check(targets).await,
            },
            Effect::ResolveRenames {
                ticket,
                folder,
                wanted,
                claimed,
                lookup,
            } => Message::RenamesResolved {
                ticket,
                names: lookup.free_names(&folder, wanted, claimed).await,
            },
            Effect::CollectDrops => {
                tokio::time::sleep(DROP_BATCH_DELAY).await;
                Message::DropBatchReady
            }
            Effect::CreateDir {
                side: Side::Local,
                path,
                name,
            } => Message::NewFolderDone(
                Side::Local,
                self.create_local_dir(Path::new(&path), &name)
                    .await
                    .map(|()| name),
            ),
            Effect::Rename {
                side: Side::Local,
                from,
                to,
                old,
                name,
            } => Message::RenameDone(
                Side::Local,
                self.rename_local(Path::new(&from), Path::new(&to), &old, &name)
                    .await
                    .map(|()| (old, name)),
            ),
            Effect::PlanDelete {
                side: Side::Local,
                folder,
                names,
                ticket,
                cancel,
            } => Message::DeletePlanned(
                ticket,
                LocalDeletePlan::plan_many(
                    &*self.local,
                    Path::new(&folder),
                    &names,
                    DeleteLimits::default(),
                    &cancel,
                )
                .await
                .map(PlannedDelete::Local),
            ),
            Effect::Delete {
                plan: PlannedDelete::Local(plan),
                cancel,
            } => Message::Deleted(plan.execute(&*self.local, &cancel).await),
            Effect::MarkDownloads { paths } => {
                MarkOfTheWeb::mark_all(paths).await;
                Message::DownloadsMarked
            }
            Effect::DiscardScpParts { jobs, queue } => {
                for job in jobs {
                    queue.discard_part(job).await;
                }
                Message::PartsDiscarded
            }
            effect => match self.remote {
                Some(remote) => run_remote_effect(effect, remote).await,
                None => Message::Planned(Err(strings::SFTP_TYPED_DISABLED.to_owned())),
            },
        }
    }

    /// Fails with "already exists" when something is at `path`, so nothing is ever replaced.
    async fn ensure_local_free(&self, path: &Path, name: &str) -> Result<(), String> {
        match self.local.kind(path).await {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(strings::sftp_already_exists(&display_safe(name))),
            Err(err) => Err(io_message(&err)),
        }
    }

    async fn create_local_dir(&self, path: &Path, name: &str) -> Result<(), String> {
        check_name(Side::Local, name)?;
        self.ensure_local_free(path, name).await?;
        self.local
            .create_dir(path)
            .await
            .map_err(|err| io_message(&err))
    }

    async fn rename_local(
        &self,
        from: &Path,
        to: &Path,
        old: &str,
        name: &str,
    ) -> Result<(), String> {
        check_name(Side::Local, name)?;
        // On a file system that ignores case, a new case of the same name is the same entry.
        let same_entry = old.to_lowercase() == name.to_lowercase()
            && matches!(
                (self.local.canonicalize(from).await, self.local.canonicalize(to).await),
                (Ok(a), Ok(b)) if a == b
            );
        if !same_entry {
            self.ensure_local_free(to, name).await?;
        }
        self.local
            .rename(from, to)
            .await
            .map_err(|err| io_message(&err))
    }
}

/// [`Filesystems::run`] for the effects that need the server's file system.
async fn run_remote_effect(effect: Effect, remote: Arc<dyn RemoteFs>) -> Message {
    match effect {
        // Handled by `Filesystems::run`, which never passes them on.
        Effect::ListLocal { .. }
        | Effect::ListForCompletion {
            side: Side::Local, ..
        }
        | Effect::PlanTypedUpload { .. }
        | Effect::CheckDestinations { .. }
        | Effect::ResolveRenames { .. }
        | Effect::CollectDrops
        | Effect::MarkDownloads { .. }
        | Effect::DiscardScpParts { .. }
        | Effect::CreateDir {
            side: Side::Local, ..
        }
        | Effect::Rename {
            side: Side::Local, ..
        }
        | Effect::PlanDelete {
            side: Side::Local, ..
        }
        | Effect::Delete {
            plan: PlannedDelete::Local(_),
            ..
        } => Message::Planned(Err(strings::SFTP_TYPED_DISABLED.to_owned())),
        Effect::ResolveHome => Message::HomeResolved(
            remote
                .canonicalize(".")
                .await
                .map_err(|err| display_safe(&err.to_string())),
        ),
        Effect::ListRemote { path, ticket } => {
            Message::Listed(Side::Remote, ticket, list_remote(&*remote, &path).await)
        }
        Effect::ListForCompletion {
            side: Side::Remote,
            dir,
            ticket,
        } => Message::Completions {
            side: Side::Remote,
            ticket,
            result: remote_folders(&*remote, &dir).await,
            dir,
        },
        Effect::PlanUpload { items, remote_dir } => {
            let mut planned = Planned::default();
            for item in items {
                let options = item.options();
                let plan = match &item.target_name {
                    Some(name) => {
                        let target = remote_join(&remote_dir, name);
                        plan_upload_to(&*remote, &item.source, &target, options).await
                    }
                    None => plan_upload(&*remote, &item.source, &remote_dir, options).await,
                };
                match plan {
                    Ok(plan) => {
                        planned.requests.extend(plan.requests);
                        planned.skipped.extend(plan.skipped);
                    }
                    Err(err) => planned.skipped.push(PlanSkip {
                        name: display_safe(&item.source.to_string_lossy()),
                        reason: err.to_string(),
                    }),
                }
            }
            Message::Planned(Ok(planned))
        }
        Effect::PlanDownload { items, local_dir } => {
            let mut planned = Planned::default();
            for item in items {
                let options = item.options();
                let plan = match &item.target_name {
                    Some(name) => {
                        plan_download_to(&*remote, &item.source, &local_dir.join(name), options)
                            .await
                    }
                    None => plan_download(&*remote, &item.source, &local_dir, options).await,
                };
                match plan {
                    Ok(plan) => {
                        planned.requests.extend(plan.requests);
                        planned.skipped.extend(plan.skipped);
                    }
                    Err(err) => planned.skipped.push(PlanSkip {
                        name: display_safe(&item.source),
                        reason: err.to_string(),
                    }),
                }
            }
            Message::Planned(Ok(planned))
        }
        Effect::Chmod { path, name, bits } => Message::Chmodded(
            remote
                .set_permissions(&path, bits)
                .await
                .map(|()| (name, mode::octal(bits)))
                .map_err(|err| display_safe(&err.to_string())),
        ),
        Effect::CreateDir {
            side: Side::Remote,
            path,
            name,
        } => Message::NewFolderDone(
            Side::Remote,
            create_dir(&*remote, &path, &name).await.map(|()| name),
        ),
        Effect::Rename {
            side: Side::Remote,
            from,
            to,
            old,
            name,
        } => Message::RenameDone(
            Side::Remote,
            rename(&*remote, &from, &to, &name)
                .await
                .map(|()| (old, name)),
        ),
        Effect::PlanDelete {
            side: Side::Remote,
            folder,
            names,
            ticket,
            cancel,
        } => Message::DeletePlanned(
            ticket,
            plan_delete_many(&*remote, &folder, &names, &cancel)
                .await
                .map(PlannedDelete::Remote),
        ),
        Effect::Delete {
            plan: PlannedDelete::Remote(plan),
            cancel,
        } => Message::Deleted(plan.execute(&*remote, &cancel).await),
        Effect::DiscardParts {
            local,
            remote: parts,
        } => {
            for part in local {
                let _ = tokio::fs::remove_file(part).await;
            }
            for part in parts {
                let _ = remote.remove_file(&part).await;
            }
            Message::PartsDiscarded
        }
    }
}

/// Fails with "already exists" when something is at `path`: SFTP v3 only answers a bare failure
/// then, and a rename must never replace what is there. `stat` follows links, so a link to a
/// missing target reads as free: the folder's listing is checked for the name too.
async fn ensure_free(remote: &dyn RemoteFs, path: &str, name: &str) -> Result<(), String> {
    let taken = || Err(strings::sftp_already_exists(&display_safe(name)));
    match remote.stat(path).await {
        Ok(None) => {}
        Ok(Some(_)) => return taken(),
        Err(err) => return Err(display_safe(&err.to_string())),
    }
    // A listing that fails is left to the server's own answer to the change.
    let Some(parent) = remote_parent(path) else {
        return Ok(());
    };
    match remote.list(&parent).await {
        Ok(entries) if entries.iter().any(|entry| entry.name == name) => taken(),
        _ => Ok(()),
    }
}

/// Plans deleting every entry of `names` in `folder`, each walked on its own with the default
/// limits and merged into one plan. The first entry that cannot be planned ends it with its
/// error.
async fn plan_delete_many(
    remote: &dyn RemoteFs,
    folder: &str,
    names: &[String],
    cancel: &CancelToken,
) -> Result<DeletePlan, String> {
    let mut merged = DeletePlan::default();
    for name in names {
        let plan = plan_delete(remote, folder, name, DeleteLimits::default(), cancel)
            .await
            .map_err(|err| display_safe(&err.to_string()))?;
        merged.merge(plan);
    }
    Ok(merged)
}

fn check_name(side: Side, name: &str) -> Result<(), String> {
    valid_name(side, name).map_err(|problem| strings::sftp_name_problem(problem).to_owned())
}

async fn create_dir(remote: &dyn RemoteFs, path: &str, name: &str) -> Result<(), String> {
    check_name(Side::Remote, name)?;
    ensure_free(remote, path, name).await?;
    remote
        .create_dir(path)
        .await
        .map_err(|err| display_safe(&err.to_string()))
}

async fn rename(remote: &dyn RemoteFs, from: &str, to: &str, name: &str) -> Result<(), String> {
    check_name(Side::Remote, name)?;
    ensure_free(remote, to, name).await?;
    remote
        .rename(from, to)
        .await
        .map_err(|err| display_safe(&err.to_string()))
}

/// The names of the folders in `dir`, for the path box's drop-down. A link is not followed, so
/// a link to a folder is not offered.
async fn remote_folders(remote: &dyn RemoteFs, dir: &str) -> Result<Vec<String>, String> {
    let entries = remote
        .list(dir)
        .await
        .map_err(|err| display_safe(&err.to_string()))?;
    Ok(entries
        .into_iter()
        .filter(|entry| entry.kind == EntryKind::Dir)
        .map(|entry| entry.name)
        .take(MAX_NAMES)
        .collect())
}

async fn list_remote(remote: &dyn RemoteFs, path: &str) -> Result<Listing, String> {
    let fail = |err: transitus_ssh::sftp::SftpError| display_safe(&err.to_string());
    let path = remote.canonicalize(path).await.map_err(fail)?;
    let entries = remote.list(&path).await.map_err(fail)?;
    Ok(Listing { path, entries })
}
