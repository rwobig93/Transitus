//! A small filled label that states a status, or a clickable one that selects.

use iced::widget::{container, row, text};
use iced::{Alignment, Element, Theme, widget};

use super::Part;
use crate::style::{self, PillKind};
use crate::widgets::annotated::annotate;
use crate::widgets::key_button::key_button;

/// A pill of one [`PillKind`]. Without a press message it is plain, not focusable.
pub struct Pill<'a, M> {
    kind: PillKind,
    label: String,
    trailing: Option<String>,
    clickable: bool,
    on_press: Option<M>,
    id: Option<widget::Id>,
    content: std::marker::PhantomData<&'a ()>,
}

impl<'a, M: Clone + 'a> Pill<'a, M> {
    pub fn new(kind: PillKind, label: impl Into<String>) -> Self {
        Self {
            kind,
            label: label.into(),
            trailing: None,
            clickable: false,
            on_press: None,
            id: None,
            content: std::marker::PhantomData,
        }
    }

    /// A second text after the label, in the same color: an elapsed time, a count.
    #[must_use]
    pub fn trailing(mut self, text: impl Into<String>) -> Self {
        self.trailing = Some(text.into());
        self
    }

    /// Makes the pill a focusable button that publishes `message`.
    #[must_use]
    pub fn on_press(self, message: M) -> Self {
        self.on_press_maybe(Some(message))
    }

    /// Like [`Self::on_press`]; `None` leaves a disabled button.
    #[must_use]
    pub fn on_press_maybe(mut self, message: Option<M>) -> Self {
        self.clickable = true;
        self.on_press = message;
        self
    }

    #[must_use]
    pub fn id(mut self, id: impl Into<widget::Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let kind = self.kind;
        let label = text(self.label.clone()).size(style::TEXT_SM);
        let face: Element<'a, M> = match self.trailing {
            Some(trailing) => row![label, text(trailing).size(style::TEXT_SM)]
                .spacing(style::SPACE_XS)
                .align_y(Alignment::Center)
                .into(),
            None => label.into(),
        };
        let pill: Element<'a, M> = if self.clickable {
            let mut button = key_button(face)
                .padding(style::PILL_PADDING)
                .style(move |theme: &Theme, status| style::pill_button(theme, status, kind))
                .on_press_maybe(self.on_press);
            if let Some(id) = self.id {
                button = button.id(id);
            }
            button.into()
        } else {
            let mut pill = container(face)
                .padding(style::PILL_PADDING)
                .style(move |theme: &Theme| style::pill(theme, kind));
            if let Some(id) = self.id {
                pill = pill.id(id);
            }
            pill.into()
        };
        annotate(pill, Part::Pill(kind, self.label))
    }
}

impl<'a, M: Clone + 'a> From<Pill<'a, M>> for Element<'a, M> {
    fn from(pill: Pill<'a, M>) -> Self {
        pill.view()
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::widget::button;
    use iced::{Background, Point, Rectangle};

    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::theme::{Derived, ThemeCatalog};
    use crate::widgets::annotated::probe::collect;

    const KINDS: [PillKind; 6] = [
        PillKind::Success,
        PillKind::Danger,
        PillKind::Warning,
        PillKind::Running,
        PillKind::Active,
        PillKind::Inactive,
    ];

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn fill_of(background: Option<Background>) -> iced::Color {
        match background {
            Some(Background::Color(color)) => color,
            other => panic!("expected a color fill, got {other:?}"),
        }
    }

    #[test]
    fn each_kind_is_filled_as_the_contract_says_in_every_theme() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let extended = theme.extended_palette();
            for (kind, pair) in [
                (PillKind::Success, extended.success.base),
                (PillKind::Danger, extended.danger.base),
                (PillKind::Warning, extended.warning.base),
                (PillKind::Active, extended.primary.base),
                (PillKind::Running, Derived::running(&theme, false)),
                (PillKind::Inactive, Derived::inactive(&theme, false)),
            ] {
                let style = style::pill(&theme, kind);
                assert_eq!(
                    fill_of(style.background),
                    pair.color,
                    "{} {kind:?}",
                    app_theme.id
                );
                assert_eq!(
                    style.text_color,
                    Some(pair.text),
                    "{} {kind:?}",
                    app_theme.id
                );
            }
        }
    }

    #[test]
    fn a_hovered_clickable_pill_takes_the_strong_pair() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let extended = theme.extended_palette();
            for (kind, pair) in [
                (
                    PillKind::Success,
                    Derived::readable_pill(extended.success.strong),
                ),
                (
                    PillKind::Danger,
                    Derived::readable_pill(extended.danger.strong),
                ),
                (
                    PillKind::Warning,
                    Derived::readable_pill(extended.warning.strong),
                ),
                (
                    PillKind::Active,
                    Derived::readable_pill(extended.primary.strong),
                ),
                (PillKind::Running, Derived::running(&theme, true)),
                (PillKind::Inactive, Derived::inactive(&theme, true)),
            ] {
                for status in [button::Status::Hovered, button::Status::Pressed] {
                    let style = style::pill_button(&theme, status, kind);
                    assert_eq!(
                        fill_of(style.background),
                        pair.color,
                        "{} {kind:?}",
                        app_theme.id
                    );
                    assert_eq!(style.text_color, pair.text, "{} {kind:?}", app_theme.id);
                }
                let rest = style::pill_button(&theme, button::Status::Active, kind);
                assert_eq!(
                    rest.background,
                    style::pill(&theme, kind).background,
                    "a button at rest is the plain pill"
                );
                assert_ne!(
                    rest.background,
                    style::pill_button(&theme, button::Status::Hovered, kind).background,
                    "{} {kind:?}",
                    app_theme.id
                );
            }
            let at_rest = style::pill_button(&theme, button::Status::Active, PillKind::Active);
            let disabled = style::pill_button(&theme, button::Status::Disabled, PillKind::Active);
            assert_ne!(disabled.background, at_rest.background);
        }
    }

    #[test]
    fn running_is_told_from_active_in_every_theme() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            assert_ne!(
                style::pill(&theme, PillKind::Running).background,
                style::pill(&theme, PillKind::Active).background,
                "{}",
                app_theme.id
            );
        }
    }

    #[test]
    fn only_the_inactive_pill_has_an_outline_and_every_kind_has_small_corners() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            for kind in KINDS {
                for border in [
                    style::pill(&theme, kind).border,
                    style::pill_button(&theme, button::Status::Active, kind).border,
                ] {
                    let outlined = kind == PillKind::Inactive;
                    let width = if outlined { style::BORDER } else { 0.0 };
                    assert_eq!(border.width, width, "{kind:?}");
                    assert_eq!(border.radius, style::RADIUS_SM.into(), "{kind:?}");
                    if outlined {
                        assert_eq!(border.color, Derived::border(&theme));
                    }
                }
            }
        }
    }

    #[test]
    fn a_plain_pill_is_not_focusable_and_a_clickable_one_is() {
        for kind in KINDS {
            let plain = Pill::<&str>::new(kind, "Label");
            assert_eq!(Probe::new(plain.view()).focusable_count(), 0, "{kind:?}");

            let clickable = Pill::new(kind, "Label").on_press("pressed");
            assert_eq!(
                Probe::new(clickable.view()).focusable_count(),
                1,
                "{kind:?}"
            );

            let disabled = Pill::<&str>::new(kind, "Label").on_press_maybe(None);
            assert_eq!(Probe::new(disabled.view()).focusable_count(), 0, "{kind:?}");
        }
    }

    #[test]
    fn a_clickable_pill_emits_on_click_and_on_enter() {
        let pill = || Pill::new(PillKind::Inactive, "Label").on_press("pressed");
        let press =
            iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left));
        let release = iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
            iced::mouse::Button::Left,
        ));

        let mut probe = Probe::new(pill().view());
        assert_eq!(
            probe.send_at(&[press, release], Point::new(8.0, 8.0)),
            ["pressed"]
        );

        let mut probe = Probe::new(pill().view());
        assert_eq!(probe.activate_each(Named::Enter), [["pressed"]]);
    }

    #[test]
    fn the_trailing_text_follows_the_label() {
        let mut texts = Texts(Vec::new());
        let pill = Pill::<&str>::new(PillKind::Running, "Running").trailing("1:05");

        Probe::new(pill.view()).operate(&mut texts);

        assert_eq!(texts.0, ["Running", "1:05"]);
    }

    #[test]
    fn a_pill_reports_its_kind_and_label() {
        for kind in KINDS {
            assert_eq!(
                collect::<Part, &str>(Pill::new(kind, "Label").view()),
                [Part::Pill(kind, "Label".to_owned())]
            );
        }
    }
}
