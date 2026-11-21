use super::*;
use crate::model::{
    FolderId, SerialSessionConfig, SessionId, SshSessionConfig, TelnetSessionConfig,
    TerminalSettings,
};

fn context() -> TitleContext {
    TitleContext {
        session: "core-sw".to_owned(),
        host: Some("10.0.0.1".to_owned()),
        port: Some(2222),
        user: Some("admin".to_owned()),
        protocol: "ssh",
        folder: Some("Lab".to_owned()),
        title: Some("admin@core:~".to_owned()),
    }
}

fn template(source: &str) -> TabTitleTemplate {
    TabTitleTemplate::parse(source).expect("a valid template")
}

fn choice(mode: TabTitleMode, template: &str) -> TabTitle {
    TabTitle {
        mode,
        template: template.to_owned(),
    }
}

#[test]
fn every_placeholder_parses_and_renders_its_value() {
    let expected = [
        ("session", "core-sw"),
        ("host", "10.0.0.1"),
        ("port", "2222"),
        ("user", "admin"),
        ("protocol", "ssh"),
        ("folder", "Lab"),
        ("title", "admin@core:~"),
    ];
    assert_eq!(expected.len(), Placeholder::ALL.len());
    for (name, value) in expected {
        let parsed = template(&format!("{{{name}}}"));
        assert_eq!(parsed.render(&context()), value, "{name}");
        assert!(parsed.uses(Placeholder::from_name(name).expect("known")));
    }
}

#[test]
fn doubled_braces_are_literal_braces() {
    assert_eq!(template("{{x}}").render(&context()), "{x}");
    assert_eq!(template("{{{host}}}").render(&context()), "{10.0.0.1}");
    assert_eq!(
        template("{user}@{host}:{port}").render(&context()),
        "admin@10.0.0.1:2222"
    );
}

#[test]
fn a_substituted_value_is_never_parsed_again() {
    let mut context = context();
    context.title = Some("{vault:x} {host}".to_owned());

    assert_eq!(template("{title}").render(&context), "{vault:x} {host}");
}

#[test]
fn names_a_title_must_never_resolve_are_refused() {
    for source in [
        "{vault:00000000-0000-0000-0000-000000000000}",
        "{prompt:A}",
        "{key:enter}",
        "{delay500ms}",
        "{date}",
        "{time}",
        "{}",
        "{Host}",
        "{ host }",
    ] {
        assert!(
            matches!(
                TabTitleTemplate::parse(source),
                Err(TemplateError::Unknown { .. })
            ),
            "{source}"
        );
    }
}

#[test]
fn an_unknown_name_is_reported_with_its_position() {
    let error = TabTitleTemplate::parse("ab {date}").expect_err("unknown");

    assert_eq!(
        error,
        TemplateError::Unknown {
            name: "date".to_owned(),
            position: 4
        }
    );
    assert_eq!(
        error.to_string(),
        "`{date}` at position 4 is not available in a tab title"
    );
}

#[test]
fn unbalanced_braces_are_errors() {
    assert_eq!(
        TabTitleTemplate::parse("a {host"),
        Err(TemplateError::Unclosed { position: 3 })
    );
    assert_eq!(
        TabTitleTemplate::parse("{"),
        Err(TemplateError::Unclosed { position: 1 })
    );
    assert_eq!(
        TabTitleTemplate::parse("ab}"),
        Err(TemplateError::Stray { position: 3 })
    );
    assert_eq!(
        TabTitleTemplate::parse("}"),
        Err(TemplateError::Stray { position: 1 })
    );
}

#[test]
fn an_empty_template_and_one_over_the_limit_are_errors() {
    assert_eq!(TabTitleTemplate::parse(""), Err(TemplateError::Empty));
    assert_eq!(TabTitleTemplate::parse("  "), Err(TemplateError::Empty));
    assert!(TabTitleTemplate::parse(&"a".repeat(MAX_TEMPLATE_CHARS)).is_ok());
    assert_eq!(
        TabTitleTemplate::parse(&"a".repeat(MAX_TEMPLATE_CHARS + 1)),
        Err(TemplateError::TooLong)
    );
}

#[test]
fn a_missing_value_renders_empty_and_nothing_left_shows_the_session_name() {
    let bare = TitleContext {
        session: "core-sw".to_owned(),
        protocol: "serial",
        ..TitleContext::default()
    };

    assert_eq!(template("[{user}@{host}:{port}]").render(&bare), "[@:]");
    assert_eq!(template("{user}{host}{title}").render(&bare), "core-sw");
    assert_eq!(template("{folder}  ").render(&bare), "core-sw");
}

#[test]
fn control_and_bidirectional_characters_are_removed_from_values_and_result() {
    let mut context = context();
    context.title = Some("ev\u{202E}il\u{1b}[31m\n\u{2066}x\u{200F}\u{061C}\u{7}".to_owned());

    assert_eq!(template("{title}").render(&context), "evil[31mx");
    assert_eq!(
        template("a\u{202E}b{title}").render(&context),
        "abevil[31mx"
    );
}

#[test]
fn a_long_result_is_cut_to_the_title_limit() {
    let mut context = context();
    context.title = Some("t".repeat(500));

    let rendered = template("{title}").render(&context);

    assert_eq!(rendered.chars().count(), MAX_TITLE_CHARS);
    let label = choice(TabTitleMode::Host, "").label(&TabTitle::default(), &context);
    assert_eq!(label.text.chars().count(), MAX_TITLE_CHARS);
}

#[test]
fn resolve_follows_the_app_choice_only_for_inherit() {
    let app = choice(TabTitleMode::Host, "");
    for mode in [
        TabTitleMode::Name,
        TabTitleMode::NameAndHost,
        TabTitleMode::Host,
    ] {
        assert_eq!(choice(mode, "").resolve(&app).mode, mode);
    }
    assert_eq!(
        choice(TabTitleMode::Inherit, "").resolve(&app).mode,
        TabTitleMode::Host
    );
    assert_eq!(
        choice(TabTitleMode::Template, "{host}").resolve(&app),
        choice(TabTitleMode::Template, "{host}")
    );
}

#[test]
fn resolve_takes_the_app_template_for_inherit_and_its_own_for_template() {
    let app = choice(TabTitleMode::Template, "{user}");

    assert_eq!(
        choice(TabTitleMode::Inherit, "{host}").resolve(&app),
        choice(TabTitleMode::Template, "{user}")
    );
    assert_eq!(
        choice(TabTitleMode::Template, "{host}").resolve(&app),
        choice(TabTitleMode::Template, "{host}")
    );
}

#[test]
fn an_app_choice_of_inherit_resolves_to_the_name_and_host_title() {
    let app = TabTitle::default();

    assert_eq!(app.mode, TabTitleMode::Inherit);
    assert_eq!(app.resolve(&app).mode, TabTitleMode::NameAndHost);
}

#[test]
fn an_invalid_or_empty_template_resolves_to_the_name() {
    let app = TabTitle::app_default();
    for source in ["", "{date}", "{host", "a}"] {
        let own = choice(TabTitleMode::Template, source);
        assert_eq!(own.resolve(&app).mode, TabTitleMode::Name, "{source}");

        let inherited = TabTitle::default().resolve(&own);
        assert_eq!(inherited.mode, TabTitleMode::Name, "{source}");
        assert_eq!(own.label(&app, &context()).text, "core-sw", "{source}");
    }
}

#[test]
fn a_label_follows_the_resolved_mode() {
    let app = TabTitle::app_default();
    let context = context();

    let name = choice(TabTitleMode::Name, "").label(&app, &context);
    assert_eq!((name.text.as_str(), name.host_title), ("core-sw", None));

    let both = choice(TabTitleMode::NameAndHost, "").label(&app, &context);
    assert_eq!(both.text, "core-sw");
    assert_eq!(both.host_title.as_deref(), Some("admin@core:~"));

    let host = choice(TabTitleMode::Host, "").label(&app, &context);
    assert_eq!(
        (host.text.as_str(), host.host_title),
        ("admin@core:~", None)
    );

    let templated = choice(TabTitleMode::Template, "{session} ({title})").label(&app, &context);
    assert_eq!(templated.text, "core-sw (admin@core:~)");

    let inherited = TabTitle::default().label(&app, &context);
    assert_eq!(inherited.text, "core-sw");
    assert_eq!(inherited.host_title, None);
}

#[test]
fn the_host_title_modes_fall_back_to_the_name_until_the_host_sets_a_title() {
    let app = TabTitle::app_default();
    let mut context = context();
    context.title = None;

    let host = choice(TabTitleMode::Host, "").label(&app, &context);
    let both = choice(TabTitleMode::NameAndHost, "").label(&app, &context);

    assert_eq!(host.text, "core-sw");
    assert_eq!(both.host_title, None);

    context.title = Some(" \u{202E} ".to_owned());
    assert_eq!(
        choice(TabTitleMode::Host, "").label(&app, &context).text,
        "core-sw"
    );
}

#[test]
fn uses_tells_whether_a_resolved_choice_needs_a_value() {
    let app = TabTitle::app_default();
    let templated = choice(TabTitleMode::Template, "{user}@{host}").resolve(&app);
    let invalid = choice(TabTitleMode::Template, "{date}").resolve(&app);

    assert!(templated.uses(Placeholder::User));
    assert!(!templated.uses(Placeholder::Folder));
    assert!(!templated.uses(Placeholder::Title));
    assert!(!invalid.uses(Placeholder::Host));
    assert!(!app.uses(Placeholder::Title));
    assert!(choice(TabTitleMode::NameAndHost, "").uses(Placeholder::Title));
    assert!(!app.uses(Placeholder::Folder));
}

#[test]
fn the_context_of_a_session_reads_its_endpoint_and_protocol() {
    let session = |protocol| Session {
        accent: None,
        id: SessionId::random(),
        name: "s".to_owned(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let ssh = TitleContext::of(
        &session(ProtocolConfig::Ssh(SshSessionConfig {
            host: "h".to_owned(),
            ..Default::default()
        })),
        Some("root"),
        Some("Lab"),
        Some("t"),
    );
    let telnet = TitleContext::of(
        &session(ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "t".to_owned(),
            port: Some(23),
            terminal_type: Some("xterm".to_owned()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        })),
        None,
        None,
        None,
    );
    let serial = TitleContext::of(
        &session(ProtocolConfig::Serial(SerialSessionConfig {
            port: "COM3".to_owned(),
            baud_rate: Some(9600),
            data_bits: Some(crate::model::DataBits::Eight),
            parity: Some(crate::model::Parity::None),
            stop_bits: Some(crate::model::StopBits::One),
            flow_control: Some(crate::model::FlowControl::None),
            credential: None,
        })),
        None,
        None,
        None,
    );

    assert_eq!(
        (
            ssh.protocol,
            ssh.host.as_deref(),
            ssh.port,
            ssh.user.as_deref()
        ),
        ("ssh", Some("h"), Some(22), Some("root"))
    );
    assert_eq!(
        (ssh.folder.as_deref(), ssh.title.as_deref()),
        (Some("Lab"), Some("t"))
    );
    assert_eq!((telnet.protocol, telnet.port), ("telnet", Some(23)));
    assert_eq!(
        (serial.protocol, serial.host.as_deref(), serial.port),
        ("serial", Some("COM3"), None)
    );

    let ssh_config = SshSessionConfig {
        host: "f".to_owned(),
        ..Default::default()
    };
    let ftp = |security| {
        ProtocolConfig::Ftp(crate::model::FtpSessionConfig {
            host: "f".to_owned(),
            security,
            ..Default::default()
        })
    };
    for (protocol, name, port) in [
        (ProtocolConfig::Sftp(ssh_config.clone()), "sftp", 22),
        (ProtocolConfig::Scp(ssh_config), "scp", 22),
        (ftp(Some(crate::model::FtpSecurity::Plain)), "ftp", 21),
        (
            ftp(Some(crate::model::FtpSecurity::ExplicitTls)),
            "ftps",
            21,
        ),
    ] {
        let context = TitleContext::of(&session(protocol), None, None, None);
        assert_eq!(
            (context.protocol, context.host.as_deref(), context.port),
            (name, Some("f"), Some(port))
        );
    }
}

#[test]
fn mode_names_are_a_stable_file_format() {
    for (mode, name) in [
        (TabTitleMode::Inherit, "inherit"),
        (TabTitleMode::Name, "name"),
        (TabTitleMode::NameAndHost, "name_and_host"),
        (TabTitleMode::Host, "host"),
        (TabTitleMode::Template, "template"),
    ] {
        let toml = toml::to_string(&choice(mode, "")).expect("serialize");
        assert!(toml.contains(&format!("mode = \"{name}\"")), "{toml}");
        assert!(TabTitleMode::ALL.contains(&mode));
    }
}

#[test]
fn a_tab_title_round_trips_and_keeps_its_template_when_the_mode_changes() {
    let original = choice(TabTitleMode::Name, "{user}@{host}:{port}");

    let toml = toml::to_string(&original).expect("serialize");
    let back: TabTitle = toml::from_str(&toml).expect("deserialize");
    let json = serde_json::to_string(&original).expect("json");

    assert_eq!(back, original);
    assert_eq!(
        serde_json::from_str::<TabTitle>(&json).expect("json"),
        original
    );
    assert_eq!(back.template, "{user}@{host}:{port}");
}

#[test]
fn terminal_settings_without_a_tab_title_load_inherit_and_store_nothing_for_it() {
    let old: TerminalSettings = toml::from_str("logging = \"on\"\n").expect("an old table loads");

    assert_eq!(old.tab_title, TabTitle::default());
    assert_eq!(old.tab_title.mode, TabTitleMode::Inherit);
    let written = toml::to_string(&old).expect("serialize");
    assert!(!written.contains("tab_title"), "{written}");

    let chosen = TerminalSettings {
        tab_title: choice(TabTitleMode::Host, ""),
        ..TerminalSettings::default()
    };
    let written = toml::to_string(&chosen).expect("serialize");
    assert!(written.contains("tab_title"), "{written}");
    assert_eq!(
        toml::from_str::<TerminalSettings>(&written).expect("load"),
        chosen
    );
}

#[test]
fn an_error_reduces_to_its_problem() {
    let too_long = "a".repeat(MAX_TEMPLATE_CHARS + 1);
    for (source, problem) in [
        ("", TemplateProblem::Empty),
        ("{date}", TemplateProblem::Unknown),
        ("{host", TemplateProblem::Braces),
        ("}", TemplateProblem::Braces),
        (too_long.as_str(), TemplateProblem::TooLong),
    ] {
        let error = TabTitleTemplate::parse(source).expect_err("invalid");
        assert_eq!(error.problem(), problem, "{source}");
    }
}
