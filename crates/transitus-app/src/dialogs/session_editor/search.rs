//! The field search of the properties windows (session, bulk and protocol profile): a query
//! over the labels, descriptions and values of the rows, shown above the tab strip.
//!
//! The query is view-only: it lives next to the form, is never saved and never marks it
//! changed. [`Hits`] filters while a tab is drawn and counts what it let through, so the same
//! row builders that draw a tab also tell how many fields of it match; [`TabCounts`] runs that
//! for every tab, which gives the count in each tab label and the tab to switch to when the
//! current one has no match.

use std::cell::Cell;

use iced::widget::{container, row};
use iced::{Element, Length};

use super::Message;
use super::state::Tab;
use crate::strings;
use crate::style;
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::icon::Icon;
use crate::widgets::ui::ButtonKind;

/// The rows of one tab, filtered by a query, and how many of them matched.
pub struct Hits {
    filter: FieldFilter,
    count: Cell<usize>,
    last: Cell<bool>,
}

impl Hits {
    /// A filter over `filter`'s query; `None` without a query, which shows every row.
    pub fn of(filter: &FieldFilter) -> Option<Self> {
        filter.is_active().then(|| Self::new(filter))
    }

    fn new(filter: &FieldFilter) -> Self {
        Self {
            filter: filter.clone(),
            count: Cell::new(0),
            last: Cell::new(false),
        }
    }

    /// Whether a field passes when any of `texts` (its label, descriptions and value) holds the
    /// words of the query; counts it when it does.
    pub fn admits_any(&self, texts: &[&str]) -> bool {
        let admitted = self.filter.admits_any(texts);
        self.last.set(admitted);
        if admitted {
            self.count.set(self.count.get() + 1);
        }
        admitted
    }

    /// How many fields passed so far.
    pub fn count(&self) -> usize {
        self.count.get()
    }

    /// Whether the field asked about last passed.
    pub fn last_admitted(&self) -> bool {
        self.last.get()
    }
}

/// How many fields of each tab match the query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabCounts(Vec<(Tab, usize)>);

impl TabCounts {
    /// Counts the matches of each of `tabs`: `draw` builds the tab with the filter it is given.
    /// `None` without a query.
    pub fn scan(
        tabs: &[Tab],
        filter: &FieldFilter,
        mut draw: impl FnMut(Tab, &Hits),
    ) -> Option<Self> {
        if !filter.is_active() {
            return None;
        }
        let counts = tabs
            .iter()
            .map(|&tab| {
                let hits = Hits::new(filter);
                draw(tab, &hits);
                (tab, hits.count())
            })
            .collect();
        Some(Self(counts))
    }

    /// The matches in `tab`.
    pub fn of(&self, tab: Tab) -> usize {
        self.0
            .iter()
            .find(|(counted, _)| *counted == tab)
            .map_or(0, |(_, count)| *count)
    }

    /// The tab to show: `current` while it has a match, else the first tab that has one, else
    /// `current` again.
    pub fn landing(&self, current: Tab) -> Tab {
        if self.of(current) > 0 {
            return current;
        }
        self.0
            .iter()
            .find(|(_, count)| *count > 0)
            .map_or(current, |(tab, _)| *tab)
    }
}

/// The tab strip entries for `tabs`, each labelled with its match count while there is a query
/// and with its error count while it has errors; `errors` names the tab of each error.
pub fn tab_items(tabs: Vec<Tab>, counts: Option<&TabCounts>, errors: &[Tab]) -> Vec<(Tab, String)> {
    tabs.into_iter()
        .map(|tab| {
            let label = match tab {
                Tab::General => strings::EDITOR_TAB_GENERAL,
                Tab::Protocol(kind) => strings::protocol_kind_label(kind),
                Tab::Tags => strings::EDITOR_TAB_TAGS,
            };
            let label = match counts {
                Some(counts) => strings::editor_tab_with_matches(label, counts.of(tab)),
                None => label.to_owned(),
            };
            let label = match errors.iter().filter(|of| **of == tab).count() {
                0 => label,
                count => strings::editor_tab_with_errors(&label, count),
            };
            (tab, label)
        })
        .collect()
}

/// The search box above the tab strip, with the buttons that collapse and expand every section.
pub fn bar<'a>(filter: &FieldFilter, id: iced::widget::Id) -> Element<'a, Message> {
    let button = |icon, name, message| {
        ButtonKind::Secondary
            .icon(icon, name, Some(message))
            .padding([3.0, 6.0])
    };
    row![
        container(search_bar(
            strings::EDITOR_SEARCH_PLACEHOLDER,
            filter.query(),
            id,
            strings::EDITOR_SEARCH_CLEAR,
            Message::FieldSearch,
            Message::FieldSearchCleared,
        ))
        .width(Length::Fill),
        button(
            Icon::ChevronsUp,
            strings::EDITOR_COLLAPSE_SECTIONS,
            Message::CollapseAll
        ),
        button(
            Icon::ChevronsDown,
            strings::EDITOR_EXPAND_SECTIONS,
            Message::ExpandAll
        ),
    ]
    .spacing(style::SPACE_XS)
    .align_y(iced::Alignment::Center)
    .into()
}

#[cfg(test)]
mod tests {
    use iced::Rectangle;
    use iced::advanced::widget::{Id, Operation};
    use transitus_core::model::SshProtocolProfile;

    use super::*;
    use crate::dialogs::session_editor::FormTask;
    use crate::dialogs::session_editor::ProfileForm;
    use crate::dialogs::session_editor::form::FieldPolicy;
    use crate::dialogs::session_editor::protocol_tabs::ProtocolKind;
    use crate::dialogs::session_editor::store::EditorContext;
    use crate::panels::focus_probe::Probe;

    fn filter(query: &str) -> FieldFilter {
        let mut filter = FieldFilter::default();
        filter.set(query);
        filter
    }

    /// Every text a view shows.
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn texts(view: Element<'_, Message>) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(view).operate(&mut texts);
        texts.0
    }

    /// A profile form with every section expanded, so each row is drawn.
    fn profile_form() -> ProfileForm {
        let mut form = ProfileForm::new(
            &SshProtocolProfile::empty("Lab".to_owned()),
            FieldPolicy::default(),
            EditorContext::default(),
        );
        let _ = form.update(Message::ExpandAll);
        form
    }

    #[test]
    fn the_profile_editor_search_finds_the_keepalive_rows_and_counts_the_tabs() {
        let mut form = profile_form();
        let everything = texts(form.view());
        let color = strings::EDITOR_LABEL_COLOR_PROFILE.to_owned();
        let keepalive = strings::EDITOR_LABEL_KEEPALIVE_PROFILE.to_owned();
        assert!(everything.contains(&color) && everything.contains(&keepalive));
        assert!(form.clear_search_message().is_none());

        form.update(Message::FieldSearch("keepalive".to_owned()));

        let shown = texts(form.view());
        assert!(shown.contains(&keepalive));
        assert!(!shown.contains(&color));
        assert!(shown.iter().any(|text| text.starts_with("General (")));
        assert!(matches!(
            form.clear_search_message(),
            Some(Message::FieldSearchCleared)
        ));

        form.update(Message::FieldSearchCleared);
        assert_eq!(texts(form.view()), everything);
    }

    #[test]
    fn the_profile_editor_asks_to_focus_its_search_box() {
        let mut form = profile_form();
        assert_eq!(
            form.update(Message::FocusFieldSearch),
            Some(FormTask::FocusSearch)
        );
    }

    #[test]
    fn the_profile_editor_search_survives_a_save() {
        let mut shown = profile_form();
        shown.update(Message::FieldSearch("agent".to_owned()));
        let mut reopened = profile_form();

        reopened.keep_view_of(&shown);

        assert!(reopened.clear_search_message().is_some());
    }

    #[test]
    fn no_query_means_no_filter_and_no_counts() {
        let none = filter("  ");
        assert!(Hits::of(&none).is_none());
        assert!(TabCounts::scan(&[Tab::General], &none, |_, _| {}).is_none());
    }

    #[test]
    fn hits_count_only_what_passes() {
        let hits = Hits::of(&filter("keep")).expect("active");
        assert!(hits.admits_any(&["Keepalive", "", "30"]));
        assert!(hits.last_admitted());
        assert!(!hits.admits_any(&["Port", "", "22"]));
        assert!(!hits.last_admitted());
        assert!(hits.admits_any(&["Name", "", "keeper"]));
        assert_eq!(hits.count(), 2);
    }

    #[test]
    fn counts_stay_per_tab_and_the_view_lands_on_the_first_tab_with_a_match() {
        let ssh = Tab::Protocol(ProtocolKind::Ssh);
        let tabs = [Tab::General, ssh, Tab::Tags];
        let counts = TabCounts::scan(&tabs, &filter("keep"), |tab, hits| {
            if tab == ssh {
                hits.admits_any(&["Keepalive"]);
                hits.admits_any(&["Keepalive count"]);
            }
            if tab == Tab::Tags {
                hits.admits_any(&["keeper"]);
            }
        })
        .expect("active");

        assert_eq!(counts.of(Tab::General), 0);
        assert_eq!(counts.of(ssh), 2);
        assert_eq!(counts.of(Tab::Tags), 1);
        assert_eq!(counts.landing(Tab::General), ssh);
        assert_eq!(counts.landing(Tab::Tags), Tab::Tags);
    }

    #[test]
    fn the_view_stays_put_when_no_tab_matches() {
        let counts =
            TabCounts::scan(&[Tab::General, Tab::Tags], &filter("zzz"), |_, _| {}).expect("active");
        assert_eq!(counts.landing(Tab::Tags), Tab::Tags);
    }

    #[test]
    fn tab_labels_carry_their_count_only_while_searching() {
        let tabs = vec![Tab::General, Tab::Tags];
        let plain = tab_items(tabs.clone(), None, &[]);
        assert_eq!(plain[0].1, strings::EDITOR_TAB_GENERAL);

        let counts = TabCounts::scan(&tabs, &filter("a"), |tab, hits| {
            if tab == Tab::General {
                hits.admits_any(&["a"]);
            }
        })
        .expect("active");
        let counted = tab_items(tabs, Some(&counts), &[]);
        assert_eq!(counted[0].1, "General (1)");
        assert_eq!(counted[1].1, "Tags (0)");
    }

    #[test]
    fn the_bar_has_a_collapse_all_and_an_expand_all_button_beside_the_search_box() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let names: Vec<(String, String)> = collect::<ControlName, Message>(bar(
            &FieldFilter::default(),
            iced::widget::Id::new("s"),
        ))
        .into_iter()
        .map(|name| (name.glyph, name.name))
        .collect();
        assert_eq!(
            names,
            [
                (
                    Icon::ChevronsUp.glyph().to_string(),
                    strings::EDITOR_COLLAPSE_SECTIONS.to_owned()
                ),
                (
                    Icon::ChevronsDown.glyph().to_string(),
                    strings::EDITOR_EXPAND_SECTIONS.to_owned()
                ),
            ]
        );
    }
}
