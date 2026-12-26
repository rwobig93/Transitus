//! The versioned automation API: one object model over sessions, folders, profiles, tabs,
//! broadcast, button bars, vault references and events. Lua and JavaScript bind it
//! in-process, and the JSON-RPC server exposes it to out-of-process clients such as the
//! Python runner; none defines operations of its own.
//!
//! - [`Request`] is every method with its params; [`Request::from_json`] parses the JSON-RPC
//!   form, [`Request::METHODS`] lists the names to register.
//! - [`Api::call`] runs a request: store operations through [`ApiStore`] (the GUI's own store layer
//!   stores), live ones through the GUI's [`Host`], bounded by a [`CancelToken`].
//! - `ui.*` requests become a validated [`UiPrompt`] the [`Host`] shows; the caller's
//!   [`CallOrigin`] ([`Api::call_as`]) decides whether a dialog may appear at all.
//! - A script run acts only on the tab it is bound to ([`TabAccess`]) unless it holds the
//!   `tabs:any` scope; [`Request::tab_targets`] classifies every method for that check. Opening,
//!   saving or typing into a local shell also needs `tabs:local` ([`LocalShellAccess`]).
//! - Credentials never travel through a request: [`Api::resolve_secret`] needs a
//!   [`SecretGrant`], and what a user types into `ui.secret` or a `secret` form field stays in
//!   the API's [`crate::host::RunSecrets`]; the script gets a [`SecretHandle`] it can only pass
//!   as the `secret_input` of `tabs.run_command`. Script secrets are the one exception:
//!   `secrets.get` returns a value and `secrets.set` takes one, for a script run that holds the
//!   scope, lists the name in its manifest and is on the secret's allowed list, and the run's
//!   [`crate::host::RunSecrets`] masks the value wherever the run's output goes.
//! - [`ApiSchema`] and [`Typings`] generate the checked-in `schema/` and `typings/` files;
//!   regenerate them with `scripts/regenerate-api.sh` after changing the model.

mod cancel;
mod effective;
mod engine_surface;
mod error;
mod events;
mod export;
mod forwards;
mod host;
mod import;
mod model;
mod policy;
mod prompt;
mod report;
mod request;
mod schema;
mod service;
mod store;
mod text;
mod typings;
pub mod ui;
mod validators;
mod version;

pub use cancel::CancelToken;
pub use effective::{EffectiveParent, EffectiveSession, EffectiveSettings, ValueSource};
pub(crate) use engine_surface::EngineSurface;
pub use error::{ApiError, EngineId, ErrorKind, Frame, ScriptError};
pub use events::Events;
pub use export::{ExportCategory, ExportCount, ExportJob, ExportWriteRequest, ExportWritten};
pub use forwards::{AddForwardRequest, ForwardInfo, ForwardType, RemoveForwardRequest};
pub use host::{
    BroadcastCaller, CallOrigin, CredentialAccess, Host, HostFuture, LocalShellAccess, RunKey,
    ScriptSecretAccess, SecretGrant, TabAccess, TabHolder, VaultAccess,
};
pub use import::{
    ImportApplyRequest, ImportConflicts, ImportCount, ImportItem, ImportJob, ImportMode,
    ImportReport, ImportScriptChange, ImportScriptState,
};
pub use model::{
    BroadcastResult, BroadcastTarget, ButtonBarSummary, CommandMode, CommandOutput, CompletedBy,
    Event, FindVaultRequest, Folder, GetScriptSecretRequest, LineEnding, NewProfile, Profile,
    ProfileDeleted, ProfileKind, ProfileSummary, RunInfo, ScreenText, ScriptSecretAnswer,
    ScriptSecretSaved, ScriptSecretValue, SendResult, Session, SetScriptSecretRequest,
    SetVaultTagsRequest, TabId, TabInfo, TabKind, TabState, VaultEntryRequest, VaultMatch,
    VaultMatchReason, VaultMatches, VaultRef, VaultTags, WaitMatch,
};
pub use policy::SessionPolicy;
pub use prompt::{SecretKeeper, UiAnswer, UiPrompt};
pub use report::{
    MAX_PROGRESS_MESSAGE, MAX_RESULT_CHARS, MAX_ROW_LABEL, MAX_ROW_VALUE, MAX_ROWS,
    MAX_SECTION_TEXT, MAX_SECTION_TITLE, MAX_SECTIONS, MAX_SUMMARY, ResultRow, ResultSection,
    ResultStatus, RunProgress, RunResult, RunUpdate, SetProgressRequest, SetResultRequest,
};
pub use request::{
    BroadcastRequest, ButtonAnswers, Checked, ChecklistRequest, ChooseRequest, ConfirmRequest,
    Confirmed, CreateFolderRequest, CreateProfileRequest, CreateSessionRequest,
    DeleteProfileRequest, FolderRequest, FormAnswer, FormRequest, GetDefaultProfileRequest,
    InputRequest, InvokeButtonRequest, ListProfilesRequest, ListSessionsRequest,
    MAX_SCROLLBACK_LINES, MAX_WAIT, MethodInfo, MoveFolderRequest, MoveSessionRequest, NoParams,
    Picked, ProfileRequest, ReadScrollbackRequest, RenameFolderRequest, Request, RunCommandParams,
    RunCommandRequest, RunCommandSpec, RunMode, SecretAnswer, SecretInput, SecretRequest,
    SecretTyping, SelectRequest, SendKeysRequest, SendTextRequest, SessionRequest,
    SetDefaultProfileRequest, ShellCompletion, ShellOptions, TabRequest, TabTargets,
    UpdateProfileRequest, UpdateSessionRequest, WaitForRequest, WaitPattern,
};
pub use schema::ApiSchema;
pub use service::Api;
pub use store::ApiStore;
pub use text::{MAX_TEXT_BYTES, MAX_TEXT_LINES, ReadTextRequest, ReadTextSpec, TextPage, TextRows};
pub use typings::{Typings, TypingsError, TypingsTarget};
pub use ui::{
    CheckOption, ChoiceOption, ChooseButton, DEFAULT_SECRET_LENGTH, FormChoice, FormField,
    FormFieldType, FormValue, MAX_ANSWER_BYTES, MAX_BUTTONS, MAX_FORM_FIELDS, MAX_LABEL,
    MAX_MESSAGE, MAX_OPTIONS, MAX_SECRET_BYTES, MAX_TIMEOUT_MS, MAX_TITLE, MIN_BUTTONS, PlainText,
    SecretHandle, SecretRules, SecretValue, UiOption,
};
pub use validators::{ProfileValidators, SharedValidator};
pub use version::ApiVersion;
