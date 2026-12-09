//! The Tags tab: the list editor over the tags of a session (or of a protocol profile, the session
//! tags it is applied by), and in a bulk edit the two lists of tags to add and to remove.

use std::cmp::Ordering;

use iced::Element;
use iced::widget::column;
use transitus_core::model::{TagError, Tags};

use super::Message;
use super::bulk::BulkForm;
use super::fields::{FieldRow, FieldView, ROW_GAP, framed, note};
use super::form::{Edit, EditorMode, FieldId, SessionForm};
use crate::strings;
use crate::widgets::annotated::annotate;
use crate::widgets::list_editor::{EntryRules, ListEdit, ListLabels};
use crate::widgets::ui::SectionHeader;

/// What a tag may be: the rules of [`Tags`], and no exact repeat in the list.
#[derive(Clone, Copy, Debug)]
pub struct TagRules;

impl EntryRules for TagRules {
    fn check(
        &self,
        entries: &[String],
        replacing: Option<usize>,
        text: &str,
    ) -> Result<String, &'static str> {
        let tag = Tags::normalize([text])
            .map_err(strings::tag_error)?
            .pop()
            .ok_or(strings::tag_error(TagError::Empty))?;
        if replacing.is_none() && entries.len() >= Tags::MAX_COUNT {
            return Err(strings::tag_error(TagError::TooMany));
        }
        let repeated = entries
            .iter()
            .enumerate()
            .any(|(at, entry)| Some(at) != replacing && *entry == tag);
        if repeated {
            return Err(strings::EDITOR_TAGS_DUPLICATE);
        }
        Ok(tag)
    }

    fn order(&self, a: &str, b: &str) -> Ordering {
        Tags::order(a, b)
    }
}

/// The texts of every list of tags: a session's, a protocol profile's and a vault entry's.
pub const TAG_LABELS: ListLabels = ListLabels {
    placeholder: strings::EDITOR_PLACEHOLDER_TAGS,
    add: strings::EDITOR_TAGS_ADD,
    update: strings::EDITOR_TAGS_UPDATE,
    remove: strings::EDITOR_TAGS_REMOVE,
    empty: strings::EDITOR_TAGS_EMPTY,
};

/// The tags of the edited session, or of a protocol profile the session tags it is applied by; a
/// search lists the tags it finds in their text.
pub fn view<'a>(
    fields: &FieldView<'_>,
    form: &'a SessionForm,
    known: &[String],
) -> Element<'a, Message> {
    let explained = match form.mode() {
        EditorMode::Session => strings::EDITOR_TAGS_NOTE,
        EditorMode::Profile => strings::PROFILE_TAGS_NOTE,
    };
    column![
        note(explained),
        annotate(
            framed(form.general().tags.view_matching(
                TAG_LABELS,
                |edit| Message::Edit(Edit::Tags(edit)),
                |tag| fields.admits_any(&[tag]),
                known,
            )),
            FieldRow(FieldId::Tags),
        ),
    ]
    .spacing(ROW_GAP)
    .into()
}

/// The tags to add to and to remove from every selected session.
pub fn bulk_view<'a>(
    fields: &FieldView<'_>,
    bulk: &'a BulkForm,
    known: &[String],
) -> Element<'a, Message> {
    column![
        note(strings::EDITOR_TAGS_BULK_NOTE),
        SectionHeader::new(strings::EDITOR_TAGS_BULK_ADD),
        framed(bulk.scratch().general().tags.view_matching(
            TAG_LABELS,
            |edit| Message::Edit(Edit::Tags(edit)),
            |tag| fields.admits_any(&[tag]),
            known,
        )),
        SectionHeader::new(strings::EDITOR_TAGS_BULK_REMOVE),
        framed(bulk.tags_to_remove().view_matching(
            TAG_LABELS,
            |edit: ListEdit| Message::Edit(Edit::TagsRemove(edit)),
            |tag| fields.admits_any(&[tag]),
            known,
        )),
    ]
    .spacing(ROW_GAP)
    .into()
}
