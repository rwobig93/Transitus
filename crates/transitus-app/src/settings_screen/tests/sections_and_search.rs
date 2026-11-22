use super::*;

#[test]
fn the_sections_after_the_problem_entries_are_alphabetical_and_about_is_last() {
    let titles: Vec<String> = SettingsSection::ALL
        .iter()
        .filter(|section| {
            !matches!(
                section,
                SettingsSection::PolicyIssues
                    | SettingsSection::SettingsIssues
                    | SettingsSection::About
            )
        })
        .map(|section| section.title().to_lowercase())
        .collect();
    let mut sorted = titles.clone();
    sorted.sort();

    assert_eq!(titles, sorted);
    assert_eq!(
        &SettingsSection::ALL[..2],
        [
            SettingsSection::PolicyIssues,
            SettingsSection::SettingsIssues
        ],
        "the problem entries stay on top"
    );
    assert_eq!(SettingsSection::ALL.last(), Some(&SettingsSection::About));
    assert_eq!(
        SettingsSection::first(false, false),
        SettingsSection::Appearance,
        "About is not the page the screen opens on"
    );
}

#[test]
fn the_list_names_the_sections_in_order_and_shows_policy_problems_first_only_when_present() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert_eq!(listed(&model), LISTED_TITLES);

    model.policy_issues.push(issue());

    let mut expected = vec![strings::SECTION_POLICY_ISSUES];
    expected.extend(LISTED_TITLES);
    assert_eq!(listed(&model), expected);
}

/// Every text the section list shows, in tree order.
fn list_texts(model: &SettingsModel) -> Vec<String> {
    view_texts(model.section_list())
}

#[test]
fn the_policy_problems_entry_leads_with_the_warning_icon_and_not_the_text_character() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let glyph = Icon::TriangleAlert.glyph().to_string();

    let quiet = list_texts(&model);
    assert!(!quiet.contains(&glyph));
    assert!(
        !quiet
            .iter()
            .any(|t| t.contains(strings::SECTION_POLICY_ISSUES))
    );

    model.policy_issues.push(issue());

    let shown = list_texts(&model);
    let title = shown
        .iter()
        .position(|t| t == strings::SECTION_POLICY_ISSUES)
        .expect("the entry's title");
    assert_eq!(shown[title - 1], glyph, "the icon leads the title");
    assert_eq!(shown.iter().filter(|t| **t == glyph).count(), 1);
    assert!(!shown.iter().any(|t| t.contains('\u{26A0}')));
}

#[test]
fn every_section_renders_exactly_its_own_card() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());
    let mut themes = ThemeCatalog::builtin();
    themes.errors.push(crate::theme::ThemeLoadError {
        path: PathBuf::from("broken.toml"),
        error: crate::theme::ThemeError::EmptyName,
    });

    for section in model.sections() {
        let card = model.card(section).expect("a listed section");
        let expected = match section {
            SettingsSection::Protocols => strings::SECTION_PROTOCOL_DEFAULTS,
            other => other.title(),
        };
        assert_eq!(card.title(), expected);
    }
    let titles: std::collections::HashSet<_> =
        SettingsSection::ALL.iter().map(|s| s.title()).collect();
    assert_eq!(titles.len(), SettingsSection::ALL.len(), "titles differ");
}

#[test]
fn the_policy_problems_card_exists_only_while_there_are_problems() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert!(model.card(SettingsSection::PolicyIssues).is_none());

    model.policy_issues.push(issue());

    assert!(model.card(SettingsSection::PolicyIssues).is_some());
}

#[test]
fn the_screen_opens_on_appearance_or_on_the_policy_problems() {
    let (mut model, _dir) = model_with(LockedFields::default());
    assert_eq!(model.selected, SettingsSection::Appearance);

    let with_issues = SettingsModel::from_resolved(
        model.config_dir.clone(),
        resolve_defaults(),
        LockedFields::default(),
        vec![issue()],
    );
    assert_eq!(with_issues.selected, SettingsSection::PolicyIssues);

    // The problems go away on a reload: the list no longer offers the selected section.
    model.policy_issues.push(issue());
    model.update(Message::SectionSelected(SettingsSection::PolicyIssues));
    assert_eq!(model.selected, SettingsSection::PolicyIssues);
    model.update(Message::ThemeSelected(ThemeChoice::Light));
    assert_eq!(model.selected, SettingsSection::Appearance);
}

#[test]
fn choosing_a_section_selects_it_and_a_hidden_section_cannot_be_chosen() {
    let (mut model, _dir) = model_with(LockedFields::default());

    model.update(Message::SectionSelected(SettingsSection::Updates));
    assert_eq!(model.selected, SettingsSection::Updates);

    model.update(Message::SectionSelected(SettingsSection::PolicyIssues));
    assert_eq!(model.selected, SettingsSection::Updates, "no problems");
}

#[test]
fn up_and_down_move_one_entry_and_stop_at_the_ends() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let shown = model.sections();

    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, shown[0], "the top does not wrap");

    for section in &shown[1..] {
        model.update(Message::SectionStepped(ArrowKey::Down));
        assert_eq!(model.selected, *section);
    }
    model.update(Message::SectionStepped(ArrowKey::Down));
    assert_eq!(model.selected, *shown.last().expect("sections"));
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, shown[shown.len() - 2]);
}

#[test]
fn a_search_hides_the_sections_without_a_match_and_clearing_restores_them() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let all = model.sections();

    search(&mut model, "tooltip");
    assert_eq!(model.sections(), [SettingsSection::Appearance]);
    let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [RowId::TooltipDelay],
        "the card keeps only the matching row"
    );

    search(&mut model, "no such setting anywhere");
    assert!(model.sections().is_empty());

    model.update(Message::SearchCleared);
    assert_eq!(model.sections(), all);
    assert!(!model.filter.is_active());
    assert_eq!(
        model
            .scope_rows(&SettingsSection::Appearance.scopes()[0])
            .len(),
        SettingsSection::Appearance.scopes()[0].rows.len()
    );
}

#[test]
fn a_search_moves_the_selection_to_the_first_listed_section() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SectionSelected(SettingsSection::Updates));

    search(&mut model, "idle");
    assert_eq!(model.sections(), [SettingsSection::Vault]);
    assert_eq!(model.selected, SettingsSection::Vault);

    search(&mut model, "no such setting anywhere");
    assert_eq!(model.selected, SettingsSection::Vault, "nothing to move to");
    model.update(Message::SectionStepped(ArrowKey::Down));
    assert_eq!(
        model.selected,
        SettingsSection::Vault,
        "stepping an empty list"
    );
}

#[test]
fn arrow_keys_step_through_the_filtered_list_only() {
    let (mut model, _dir) = model_with(LockedFields::default());
    search(&mut model, "window");
    let listed = model.sections();
    assert!(listed.len() >= 2 && listed.len() < SettingsSection::ALL.len());
    assert_eq!(model.selected, listed[0]);

    model.update(Message::SearchStepped(ArrowKey::Down));
    assert_eq!(model.selected, listed[1]);
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, listed[0]);
    for _ in 0..listed.len() + 2 {
        model.update(Message::SectionStepped(ArrowKey::Down));
    }
    assert_eq!(model.selected, *listed.last().expect("listed"));
}

#[test]
fn a_search_matches_the_value_a_row_shows() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.effective.tooltip_delay_ms = 4321;
    let row = find(&model, RowId::TooltipDelay);
    assert!(row.value.contains("4321"));
    assert!(!row.label.contains("4321") && !row.description.unwrap_or_default().contains("4321"));

    search(&mut model, "4321");

    assert_eq!(model.sections(), [SettingsSection::Appearance]);
    let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, RowId::TooltipDelay);
}

#[test]
fn the_graphics_backend_row_is_found_by_the_backend_name() {
    let (mut model, _dir) = model_with(LockedFields::default());

    search(&mut model, "direct3d");

    assert!(model.sections().contains(&SettingsSection::Appearance));
    let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
    assert!(rows.iter().any(|row| row.id == RowId::GraphicsBackend));
}

#[test]
fn cards_without_rows_match_their_keywords() {
    let (mut model, _dir) = model_with(LockedFields::default());
    for (query, section) in [
        ("palette", SettingsSection::Appearance),
        ("backup", SettingsSection::ImportExport),
        ("licence", SettingsSection::About),
        ("telnet", SettingsSection::Protocols),
        ("portable", SettingsSection::FileSystem),
    ] {
        search(&mut model, query);
        assert!(
            model.sections().contains(&section),
            "{query} should list {section:?}"
        );
    }
    search(&mut model, "reopen");
    assert!(model.sections().contains(&SettingsSection::Appearance));
    assert_eq!(
        model
            .more_cards(SettingsSection::Appearance, &ThemeCatalog::builtin())
            .len(),
        1
    );
    assert!(
        model.card(SettingsSection::Appearance).is_none(),
        "the first card has no match of its own"
    );
}

#[test]
fn a_search_for_a_row_of_the_protocols_page_shows_only_its_card() {
    let (mut model, _dir) = model_with(LockedFields::default());
    let themes = ThemeCatalog::builtin();
    for (query, title) in [
        ("legacy host", strings::SECTION_SSH_HOST_KEYS),
        ("pkcs", strings::SECTION_SMART_CARD),
        ("hyperlinks", strings::SECTION_SECURITY),
    ] {
        search(&mut model, query);
        assert!(
            model.sections().contains(&SettingsSection::Protocols),
            "{query}"
        );
        assert!(
            model.card(SettingsSection::Protocols).is_none(),
            "{query}: the Protocol defaults card has no match"
        );
        let cards = model.more_cards(SettingsSection::Protocols, &themes);
        assert_eq!(
            cards.iter().map(SectionCard::title).collect::<Vec<_>>(),
            [title],
            "{query}"
        );
    }
}

#[test]
fn every_row_belongs_to_a_section_and_the_search_is_not_a_setting() {
    let (model, _dir) = model_with(LockedFields::default());
    for row in model.rows() {
        assert!(
            SettingsSection::of(row.id).is_some(),
            "{:?} is on no page",
            row.id
        );
    }
    assert_eq!(
        SettingsSection::of(RowId::GraphicsBackend),
        Some(SettingsSection::Appearance)
    );
    assert_eq!(
        SettingsSection::of(RowId::SendLineEnding),
        Some(SettingsSection::Panels)
    );
}

#[test]
fn the_problem_sections_are_searched_by_their_text() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());

    search(&mut model, "neon");
    assert_eq!(model.sections(), [SettingsSection::PolicyIssues]);

    search(&mut model, "no such setting anywhere");
    assert!(!model.sections().contains(&SettingsSection::PolicyIssues));
}

#[test]
fn stepping_up_from_appearance_stays_put_when_problems_are_hidden_and_reaches_them_when_shown() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, SettingsSection::Appearance);

    model.policy_issues.push(issue());
    model.update(Message::SectionStepped(ArrowKey::Up));
    assert_eq!(model.selected, SettingsSection::PolicyIssues);
}

#[test]
fn the_view_builds_for_every_section_with_errors_and_problems() {
    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());
    model.load_error = Some("unreadable".to_owned());
    model.save_error = Some("disk full".to_owned());
    let themes = ThemeCatalog::builtin();

    for section in model.sections() {
        model.selected = section;
        drop(model.view(&themes));
    }
}

#[test]
fn the_selected_entry_alone_carries_the_marker_and_the_list_has_one_entry_per_section() {
    use crate::widgets::selection_cue::{Shape, probe::flags};

    let (mut model, _dir) = model_with(LockedFields::default());
    model.policy_issues.push(issue());
    let themes = ThemeCatalog::builtin();

    for section in model.sections() {
        model.selected = section;
        let marks = flags(model.view(&themes), Shape::Marker);
        assert_eq!(marks.len(), model.sections().len(), "{section:?}");
        let at = model.sections().iter().position(|s| *s == section);
        assert_eq!(
            marks.iter().position(|selected| *selected),
            at,
            "{section:?}"
        );
        assert_eq!(marks.iter().filter(|selected| **selected).count(), 1);
    }
}

#[test]
fn a_card_is_a_raised_bordered_block_whose_secondary_text_keeps_its_contrast_floor() {
    use crate::contrast::Floors;
    use crate::theme::Derived;

    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let card = style::card(&theme);
        assert_eq!(card.border.width, style::BORDER, "{}", app_theme.id);
        assert_eq!(
            card.border.color,
            Derived::border(&theme),
            "{}",
            app_theme.id
        );
        assert_eq!(
            card.border.radius,
            style::RADIUS_MD.into(),
            "{}",
            app_theme.id
        );

        let fill = match card.background {
            Some(iced::Background::Color(color)) => color,
            Some(other) => panic!("{}: unexpected fill {other:?}", app_theme.id),
            None => theme.palette().background,
        };
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };
        let ratio = Derived::secondary_text(&theme).relative_contrast(fill);
        assert!(
            ratio >= floors.text,
            "{}: secondary text on the card is {ratio:.2} < {:.2}",
            app_theme.id,
            floors.text
        );
    }
}

#[test]
fn a_section_title_bar_keeps_body_text_above_the_text_floor() {
    use crate::contrast::Floors;
    use crate::theme::Derived;

    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };
        let bar = Derived::section_title(&theme);
        let ratio = bar.weakest_ratio();
        assert!(
            ratio >= floors.text,
            "{}: text on the title bar is {ratio:.2} < {:.2}",
            app_theme.id,
            floors.text
        );
        assert_ne!(
            bar.effective()[0],
            Derived::raised_fill(&theme),
            "{}: the title bar is not colored",
            app_theme.id
        );
    }
}

/// A rendered section card with nothing in it, 400 px wide.
fn rendered_card(theme: &iced::Theme) -> crate::panels::row_cues::paint::Image {
    crate::panels::row_cues::paint::render(
        SectionCard::<Message>::new(strings::SECTION_UPDATES).into_element(),
        theme,
        iced::Size::new(400, 120),
        theme.palette().background,
    )
}

/// The row of the divider under the title bar: the first row at x = 20 in the border color.
fn title_bar_end(image: &crate::panels::row_cues::paint::Image, theme: &iced::Theme) -> u32 {
    use crate::panels::row_cues::paint::rgb8;
    use crate::theme::Derived;

    (4..60)
        .find(|&y| image.rgb(20, y) == rgb8(Derived::border(theme)))
        .expect("the bar ends")
}

fn builtin_theme(id: &str) -> iced::Theme {
    ThemeCatalog::builtin()
        .themes()
        .iter()
        .find(|t| t.id == id)
        .expect("the theme")
        .iced()
}

#[test]
fn a_section_title_is_centered_in_its_bar() {
    let theme = builtin_theme("dark");
    let image = rendered_card(&theme);
    let (mut left, mut right) = (u32::MAX, 0);
    // A vertical gradient is constant along a row, so ink is whatever differs from the
    // pixel at the left edge of the same row.
    for y in 4..title_bar_end(&image, &theme) {
        for x in 4..396 {
            if image.rgb(x, y) != image.rgb(6, y) {
                left = left.min(x);
                right = right.max(x);
            }
        }
    }
    assert!(left < right, "the title was not drawn");
    let (margin_left, margin_right) = (left, 399 - right);
    assert!(
        margin_left.abs_diff(margin_right) <= 2,
        "title margins {margin_left} and {margin_right}"
    );
}

#[test]
fn a_section_title_bar_is_closed_by_a_divider_in_the_border_color() {
    use crate::panels::row_cues::paint::rgb8;
    use crate::theme::Derived;

    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let image = rendered_card(&theme);
        let end = title_bar_end(&image, &theme);
        assert_ne!(
            image.rgb(20, end - 1),
            rgb8(Derived::border(&theme)),
            "{}: the row above the divider is not the bar",
            app_theme.id
        );
        assert_ne!(
            image.rgb(20, end + 1),
            rgb8(Derived::border(&theme)),
            "{}: the divider is thicker than one row",
            app_theme.id
        );
    }
}

#[test]
fn a_section_title_bar_fades_from_the_start_glass_at_the_top_to_the_end_glass_at_the_bottom() {
    use crate::panels::row_cues::paint::rgb8;
    use crate::theme::Derived;

    for id in ["dark", "light", "high-contrast-dark", "high-contrast-light"] {
        let theme = builtin_theme(id);
        let image = rendered_card(&theme);
        let [top, _, bottom] = Derived::section_title(&theme).effective().map(rgb8);
        let first = image.rgb(6, 1);
        let last = image.rgb(6, title_bar_end(&image, &theme) - 1);
        let near = |a: [u8; 3], b: [u8; 3]| a.iter().zip(b).all(|(a, b)| a.abs_diff(b) <= 6);
        assert_ne!(first, last, "{id}: the bar is flat");
        assert!(near(first, top), "{id}: top row {first:?} is not {top:?}");
        assert!(
            near(last, bottom),
            "{id}: bottom row {last:?} is not {bottom:?}"
        );
    }
}
