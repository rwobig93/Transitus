# Compatibility promise

Audience: developers, maintainers

From 1.0, what you saved, what your scripts call and what your automation parses keep working across every 1.x release. This page lists what the promise covers, how a change that would break it is made, and what it does not cover. The version bump that a break causes is in [Release process](release-process.md#versions)

## What is covered

| Surface | The promise |
| --- | --- |
| Persisted settings, session and profile files | A file written by any 1.x build loads in every later 1.x build with the same meaning. Keys are not renamed or removed within 1.x |
| Script API and RPC names | Method names, parameters and result fields of the [scripting API](../user/scripting-api.md), in Lua, JavaScript and Python, keep their meaning. A method or field can be added in a minor release |
| Command-line client | The commands, options and [exit codes](../user/cli-reference.md#exit-codes) of `transitus-cli` keep their meaning |
| Machine-readable output | The fields of the `--json` output of `transitus --check-for-updates`, see [update check policy](../admin/update-check-policy.md#check-from-a-script). A field can be added in a minor release |

The human-readable text of the command line client, and the wording of every message, label and log line, is not covered. Scripts must read exit codes and structured output, never text meant for people

## How a breaking change is made

A change that the promise forbids is made in this order:

1. Rename a persisted key with a serde alias, so the old name still reads. The new name is written
2. Change the shape of a stored type with a schema bump and a migrator: raise `SCHEMA_VERSION` of the [`Versioned`](../../crates/transitus-core/src/storage/store.rs) type and register the step in its `migrator()`, so an older file is upgraded as it loads. A downgrade is not supported, and the store keeps a backup of the older file
3. Deprecate a script method, option or command across at least one minor release: it keeps working, and the docs and release notes name its replacement
4. Remove it only in a major release, in a commit with `!` and a `BREAKING CHANGE:` footer that says how to upgrade. The release notes print the footer under the entry

## How the promise is tested

- [`crates/transitus-core/tests/session_wire_v1.rs`](../../crates/transitus-core/tests/session_wire_v1.rs) loads frozen session files from [`tests/fixtures/sessions_v1/`](../../crates/transitus-core/tests/fixtures/sessions_v1) and checks that they still read and migrate to the same values
- A test fails when the generated API schema, typings or Python stubs drift from the API model, see [Architecture, extension seams](architecture.md#extension-seams)

A change to a persisted type adds or extends a frozen file of this kind in the same merge request

## Files written by a newer build

A build never reads a file whose `schema_version` is higher than the one it knows, and never loads an older backup in its place:

- Settings, sessions, folders, profiles, protocol defaults, button bars and their assignments, send groups and preferences, credential sources, the migration record and vault files are not written over. The user is asked to update Transitus, and a connect that depends on a newer protocol profile or defaults file is refused. Deleting such a file still works
- State the app can make again (panel layout, window state, workspace files, folder state, session history, key file history, trigger state and update state) starts from the defaults and is written again, keeping the newer file as a backup where that store keeps backups
- A new field on a type with `deny_unknown_fields` needs a version step: without one an older build takes the file for a damaged one and may load a backup or overwrite it

A vault entry that only listed scripts may read is the exception that keeps its version: its secret is sealed for a purpose that releases up to 1.8.0 do not know, so they list the entry, refuse its secret and keep the list when they save a new secret. With a higher version they would take the file for a damaged one and save the new secret without the list

Releases up to 1.7.0 do not do this: they load an older backup and can save over the newer file. Raise a `SCHEMA_VERSION` with that in mind

## What is not covered

- Features documented as experimental, for example RPC over HTTP for legacy RD Gateways in [Remote desktop](../user/remote-desktop.md)
- Vendored crates under `vendor/` and every Rust API inside the workspace crates: they are internals, not libraries
- The layout of the install folders and the contents of a package, apart from the file names of the release assets
- Downgrading to an older build after a newer one has migrated your files
- Behaviour that a security fix has to change. The release notes say when it does
