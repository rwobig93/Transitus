//! The custom theme editor: create a theme or edit one, with a live preview, in a window of its
//! own (`child_window::ChildKind::ThemeEditor`, at most one).
//!
//! # Layout of the code
//!
//! - [`form`] is the draft: name, eight palette colors and the optional ANSI colors as typed text,
//!   with validation ([`ThemeForm::build`] ends in `ThemeSpec::validate`, the loader's own check);
//! - `view` draws the window: the fields, a sample of the draft drawn in the draft's own theme and
//!   the terminal preview;
//! - this file is the shell: [`ThemeEditor`] is one open editor, [`ThemeEditors`] the owner the
//!   app keeps.
//!
//! # How the app uses it
//!
//! The Custom themes card on the Appearance page in the settings asks the app to open the editor
//! ([`ThemeEditors::show`]); the app opens the window or, when it is already open, focuses it.
//! Asking for a different theme while edits are unsaved asks first. The editor's messages come back
//! through `Message::ThemeEditor`; [`ThemeEditors::update`] saves through the app's `ThemeStore`
//! and reports the saved theme, after which the app reloads its themes. The window's close button
//! asks first when there are unsaved edits, and the app keeps the window and the editor in step
//! (`App::sync_theme_editor_window`).
//!
//! The window itself keeps the app's theme: a half-typed palette never makes the editor
//! unreadable. Only the sample and the terminal preview use the draft.
//!
//! # Advice, not rules
//!
//! Contrast is measured with `contrast::advice` and shown under the preview. It never blocks a
//! save; an invalid color or a blank name does.
//!
//! # Keyboard
//!
//! The usual contract of `dialogs`: the name field takes focus on open, Tab walks the controls
//! inside the window, Escape cancels (asking first when there are unsaved edits), Enter saves,
//! and the discard question answers Enter and Escape with "keep editing".

mod form;
mod view;

use std::path::PathBuf;

use iced::advanced::widget::Id;
use iced::{Element, Task};

use self::form::ThemeForm;
pub use self::form::{Field, Key};
use super::ModalKeys;
use super::popup::{self, Popup, PopupButton};
use crate::contrast;
use crate::strings;
use crate::theme::{ThemeCatalog, ThemeSpec};
use crate::theme_store::{ThemeFileStamp, ThemeStore};
use crate::widgets::terminal::{self, Terminal, TerminalConfig, TerminalTheme};

/// The widget id of the name field, focused when the editor opens.
const NAME_ID: &str = "theme-editor-name";
/// The widget id of Save, which regains focus when the discard question is answered "keep editing".
const SAVE_ID: &str = "theme-editor-save";
/// The kind of the discard question popup.
const QUESTION_POPUP: &str = "theme-editor-question";

/// Rows and columns of the preview terminal before the widget resizes it to its space.
const PREVIEW_ROWS: usize = 9;
const PREVIEW_COLS: usize = 60;

/// One change to the draft.
#[derive(Clone, Debug)]
pub enum Edit {
    Name(String),
    /// The text of a color's field. It reaches the preview as soon as it is a valid color.
    Hex(Field, String),
    AnsiToggled(bool),
    /// Select the new theme once it is saved.
    UseToggled(bool),
    /// A control of the sample was pressed; the sample does nothing.
    Sample,
    /// A message of the preview terminal (it reports its size and theme through these).
    Preview(terminal::Message),
}

/// Messages of the theme editor.
#[derive(Clone, Debug)]
pub enum Message {
    Edit(Edit),
    Save,
    /// Cancel or close; asks first when there are unsaved edits.
    Cancel,
    /// Leave despite unsaved edits, or open the other theme that was asked for.
    Discard,
    /// Answer "no" to the question.
    KeepEditing,
    /// The window's close button: closes like Cancel, but while the question is showing it keeps
    /// asking.
    CloseRequested,
}

/// What an editor is opened for.
#[derive(Clone, Debug)]
pub enum Subject {
    /// A new theme that starts as a copy of `base`, the theme in use.
    New { base: ThemeSpec },
    /// A stored theme and the file it is in.
    Edit { spec: ThemeSpec, path: PathBuf },
}

/// A question the editor waits on.
enum Question {
    /// Close despite unsaved edits.
    Discard,
    /// Open this other theme despite unsaved edits.
    Switch(Box<Subject>, bool),
}

/// The draft as the preview shows it. Rebuilt after every edit; a draft that cannot be built
/// (it always can) leaves the previous one.
struct Preview {
    terminal: Terminal,
    theme: iced::Theme,
    terminal_theme: TerminalTheme,
    /// Contrast problems of the draft, one line each.
    advice: Vec<String>,
}

impl Preview {
    fn new(form: &ThemeForm) -> Self {
        let mut terminal = Terminal::new(
            TerminalConfig {
                rows: PREVIEW_ROWS,
                cols: PREVIEW_COLS,
                ..TerminalConfig::default()
            },
            Box::new(transitus_term::gate::DenyAll),
            Box::new(transitus_term::reply::NullReply),
        );
        terminal.set_focused(false);
        terminal.feed(strings::COLOR_PREVIEW_SAMPLE.as_bytes());
        let mut preview = Self {
            terminal,
            theme: iced::Theme::Dark,
            terminal_theme: TerminalTheme::default(),
            advice: Vec::new(),
        };
        preview.refresh(form);
        preview
    }

    fn refresh(&mut self, form: &ThemeForm) {
        if let Ok(theme) = form.preview_spec().validate() {
            self.theme = theme.iced();
            self.terminal_theme = theme.terminal_theme();
            self.advice = contrast::advice(&theme);
        }
    }
}

/// One open editor.
pub struct ThemeEditor {
    form: ThemeForm,
    /// The file of the theme being edited.
    path: Option<PathBuf>,
    /// That file as it was when the editor opened, to refuse overwriting a later hand edit.
    opened: Option<ThemeFileStamp>,
    /// Whether the app can select a theme for the user (it cannot when the administrator
    /// locks the theme).
    can_use: bool,
    /// Select the new theme once it is saved.
    use_it: bool,
    /// Why the last save did not happen.
    errors: Vec<String>,
    preview: Preview,
    question: Option<Question>,
}

impl ThemeEditor {
    fn open(subject: Subject, can_use: bool) -> Self {
        let (form, path) = match subject {
            Subject::New { base } => (ThemeForm::new(&base), None),
            Subject::Edit { spec, path } => (ThemeForm::edit(&spec), Some(path)),
        };
        let opened = path.as_deref().and_then(ThemeFileStamp::read);
        Self {
            preview: Preview::new(&form),
            form,
            path,
            opened,
            can_use,
            use_it: false,
            errors: Vec::new(),
            question: None,
        }
    }

    /// Whether the editor is on the theme `subject` asks for (any two new themes count as the
    /// same).
    fn is_for(&self, subject: &Subject) -> bool {
        match subject {
            Subject::New { .. } => self.form.is_new(),
            Subject::Edit { spec, .. } => self.form.id() == Some(spec.id.as_str()),
        }
    }

    fn apply(&mut self, edit: Edit) {
        match edit {
            Edit::Name(name) => self.form.set_name(name),
            Edit::Hex(field, typed) => self.form.set_text(field, typed),
            Edit::AnsiToggled(on) => self.form.set_ansi_enabled(on),
            Edit::UseToggled(on) => {
                self.use_it = on;
                return;
            }
            Edit::Sample => return,
            Edit::Preview(message) => {
                // The terminal only reports a resize to its host, and this host has no remote
                // side to tell.
                let _ = self.preview.terminal.update(message);
                return;
            }
        }
        self.errors.clear();
        self.preview.refresh(&self.form);
    }

    /// Writes the theme. `Some` when it was saved, `None` with the reasons in `errors` when not.
    fn save(&mut self, env: &Env<'_>) -> Option<Saved> {
        let spec = match self.form.build(env.catalog) {
            Ok(spec) => spec,
            Err(problems) => {
                self.errors = problems;
                return None;
            }
        };
        let result = env.store.save(
            &spec,
            self.path.as_deref(),
            self.opened.as_ref(),
            env.catalog,
        );
        match result {
            Ok(_) => Some(Saved {
                select: self.use_it && self.can_use && self.form.is_new(),
                id: spec.id,
            }),
            Err(error) => {
                self.errors = vec![strings::theme_not_saved(&strings::theme_store_error(
                    &error,
                ))];
                None
            }
        }
    }

    /// What Escape and Enter do now: Escape always backs out, Enter saves, and neither ever
    /// discards (on the question both keep editing).
    fn keys(&self) -> ModalKeys<Message> {
        let keys = ModalKeys::new("theme-editor").with_tab_traversal();
        if self.question.is_some() {
            keys.cancel(Message::KeepEditing)
                .default_action(Message::KeepEditing)
        } else {
            keys.cancel(Message::Cancel).default_action(Message::Save)
        }
    }

    /// The question over the form, with "keep editing" as its safe answer.
    fn question_popup(&self) -> Option<Popup<'_, Message>> {
        let prompt = match self.question.as_ref()? {
            Question::Discard => strings::EDITOR_DISCARD_PROMPT,
            Question::Switch(..) => strings::THEME_EDITOR_SWITCH_PROMPT,
        };
        Some(
            Popup::new(
                QUESTION_POPUP,
                strings::EDITOR_DISCARD_TITLE,
                Message::KeepEditing,
            )
            .text(prompt)
            .button(PopupButton::new(strings::EDITOR_KEEP_EDITING, Message::KeepEditing).safe())
            .button(PopupButton::new(strings::EDITOR_DISCARD, Message::Discard).danger()),
        )
    }
}

/// What saving needs from the app.
pub struct Env<'a> {
    pub store: &'a ThemeStore,
    pub catalog: &'a ThemeCatalog,
}

/// A theme that was written.
#[derive(Debug, PartialEq, Eq)]
pub struct Saved {
    pub id: String,
    /// The user ticked "Use this theme" on a new theme.
    pub select: bool,
}

/// What [`ThemeEditors::update`] did.
pub struct Update {
    pub task: Task<Message>,
    pub saved: Option<Saved>,
}

impl Update {
    fn task(task: Task<Message>) -> Self {
        Self { task, saved: None }
    }
}

/// Owns the open editor, if any. There is at most one: a second request for the same theme
/// leaves it alone, one for another theme replaces it (asking first when it has unsaved edits).
#[derive(Default)]
pub struct ThemeEditors {
    editor: Option<ThemeEditor>,
}

impl ThemeEditors {
    pub fn is_open(&self) -> bool {
        self.editor.is_some()
    }

    /// How many open editors (zero or one) hold edits that are not saved.
    pub fn dirty_count(&self) -> usize {
        usize::from(self.editor.as_ref().is_some_and(|e| e.form.is_dirty()))
    }

    /// Whether a question waits for an answer.
    #[cfg(test)]
    pub fn is_asking(&self) -> bool {
        self.editor.as_ref().is_some_and(|e| e.question.is_some())
    }

    /// The id of the theme being edited; `None` for a new theme or no editor.
    pub fn edited_id(&self) -> Option<&str> {
        self.editor.as_ref()?.form.id()
    }

    /// Opens an editor for `subject`. `can_use` is whether a new theme can be selected for the
    /// user. The task focuses the first control (the name, or the question).
    pub fn show(&mut self, subject: Subject, can_use: bool) -> Task<Message> {
        let focus_name = || iced::widget::operation::focus(Id::new(NAME_ID));
        match self.editor.as_mut() {
            None => {
                self.editor = Some(ThemeEditor::open(subject, can_use));
                focus_name()
            }
            Some(editor) if editor.is_for(&subject) => Task::none(),
            Some(editor) if editor.form.is_dirty() => {
                editor.question = Some(Question::Switch(Box::new(subject), can_use));
                popup::focus(QUESTION_POPUP)
            }
            Some(_) => {
                self.editor = Some(ThemeEditor::open(subject, can_use));
                focus_name()
            }
        }
    }

    pub fn update(&mut self, message: Message, env: &Env<'_>) -> Update {
        let Some(editor) = self.editor.as_mut() else {
            return Update::task(Task::none());
        };
        match message {
            Message::Edit(edit) => editor.apply(edit),
            Message::Save => {
                if let Some(saved) = editor.save(env) {
                    self.editor = None;
                    return Update {
                        task: Task::none(),
                        saved: Some(saved),
                    };
                }
            }
            Message::Cancel | Message::CloseRequested => {
                if editor.question.is_some() || editor.form.is_dirty() {
                    editor.question.get_or_insert(Question::Discard);
                    return Update::task(popup::focus(QUESTION_POPUP));
                }
                self.editor = None;
            }
            Message::Discard => match editor.question.take() {
                Some(Question::Discard) => self.editor = None,
                Some(Question::Switch(subject, can_use)) => {
                    self.editor = Some(ThemeEditor::open(*subject, can_use));
                    return Update::task(iced::widget::operation::focus(Id::new(NAME_ID)));
                }
                None => {}
            },
            Message::KeepEditing => {
                if editor.question.take().is_some() {
                    return Update::task(iced::widget::operation::focus(Id::new(SAVE_ID)));
                }
            }
        }
        Update::task(Task::none())
    }

    /// The editor filling its window; `None` once it closed.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        self.editor.as_ref().map(ThemeEditor::view)
    }

    /// The window title.
    pub fn title(&self) -> String {
        match &self.editor {
            Some(editor) => strings::theme_editor_title(editor.form.name(), editor.form.is_new()),
            None => strings::theme_editor_title("", true),
        }
    }

    /// Drops the editor, because its window is gone.
    pub fn close(&mut self) {
        self.editor = None;
    }

    /// Closes the editor when it edits the theme `id`, which was deleted.
    pub fn theme_deleted(&mut self, id: &str) {
        if self.edited_id() == Some(id) {
            self.editor = None;
        }
    }
}

#[cfg(test)]
mod tests;
