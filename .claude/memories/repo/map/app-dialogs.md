# transitus-app dialogs

- crates/transitus-app/src/dialogs - in-window dialogs and the editor windows (session, bulk, profiles, credentials, theme are windows, not modals)
- crates/transitus-app/src/dialogs/profile_editors - profile editor window; mod.rs registers types (profile_types!), shell.rs is the generic list/save/delete shell, kind/defaults re-export core
- crates/transitus-app/src/dialogs/profile_editors/button_bar.rs - button bar tab; hooks to hidden built-ins validate but are not offered
- crates/transitus-app/src/dialogs/profile_editors/protocol.rs - Protocols tab: session form in profile mode with lock/loop/confirm gates; built-ins frozen
- crates/transitus-app/src/dialogs/session_editor - session editor: draft and lock policy (form.rs), row builders (fields.rs), store, one window per session, blocking loads off-thread; saving keeps an unedited paste-review answer (form.rs)
- crates/transitus-app/src/dialogs/session_editor/protocol_tabs - protocol registry (ProtocolKind) plus one module per protocol tab
- crates/transitus-app/src/dialogs/session_editor/sections.rs - collapsible sections; FieldId to section map is checked against the drawn rows
- crates/transitus-app/src/dialogs/session_editor/{bulk_editor,bulk_state,bulk}.rs - bulk properties: only touched fields are copied; rows opt in through FieldView.bulk
- crates/transitus-app/src/dialogs/session_editor/{inherit,unit,profile_mode,protocol_units}.rs - inheritance: Unit<T> draft (None = inherits), resolved value with its source, profile mode form
- crates/transitus-app/src/dialogs/theme_editor - custom theme editor window
- crates/transitus-app/src/dialogs/vault_manager - Credentials window tabs: references before delete, script secrets, password change and key rotation (off the UI thread), sources, link picker
- crates/transitus-app/src/dialogs/{close_confirm,home,one_time_connect,folder_picker,live_forwards}.rs - close confirmation for held or several live tabs, which window draws a prompt, one-time connect, folder picker, Forwards window
- crates/transitus-app/src/dialogs/{keymaps,log_format_help,paste_review}.rs - shortcut list window, log name help, multi-line paste review
- crates/transitus-app/src/dialogs/{vault_unlock,vault_setup,vault_manager,secret_field,source_unlock}.rs - vault and source unlock dialogs and the Credentials window, hosted by session_lock
