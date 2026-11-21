use super::*;

fn lua(body: &str) -> String {
    format!(
        "-- transitus:parameters\n{}print('x')\n",
        body.lines()
            .map(|line| format!("-- {line}\n"))
            .collect::<String>()
    )
}

fn parse(body: &str) -> Result<Parameters, ApiError> {
    Parameters::parse(&lua(body), "--")
}

fn params(body: &str) -> Parameters {
    parse(body).expect("parameters")
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn rejected(body: &str) -> String {
    parse(body).expect_err("rejected").message
}

const ALL_TYPES: &str = r#"
[[parameter]]
name = "folder"
type = "string"
label = "Folder"
description = "Where to look"
required = true
pattern = "^/"
max_length = 40
multiline = false
[[parameter]]
name = "count"
type = "integer"
default = 3
min = 1
max = 9
[[parameter]]
name = "ratio"
type = "number"
default = 0.5
[[parameter]]
name = "dry"
type = "boolean"
default = false
[[parameter]]
name = "mode"
type = "choice"
choices = ["fast", { value = "safe", label = "Safe" }]
default = "safe"
[[parameter]]
name = "tags"
type = "multichoice"
choices = ["a", "b", "c"]
default = ["a", "c"]
"#;

#[test]
fn a_block_description_is_trimmed_and_a_block_without_one_has_none() {
    assert_eq!(
        params("description = \"  Rotates the logs \"\n").description(),
        Some("Rotates the logs")
    );
    assert_eq!(params("ask = \"never\"\n").description(), None);
}

#[test]
fn a_block_description_that_is_empty_multiline_or_too_long_is_rejected() {
    assert!(rejected("description = \"  \"\n").contains("empty"));
    assert!(rejected("description = \"one\\ntwo\"\n").contains("single line"));
    let long = "d".repeat(MAX_LABEL + 1);
    assert!(rejected(&format!("description = \"{long}\"\n")).contains("longer than"));
    assert!(
        params(&format!("description = \"{}\"\n", "d".repeat(MAX_LABEL)))
            .description()
            .is_some()
    );
}

#[test]
fn an_unknown_block_key_is_still_rejected() {
    assert!(parse("descripton = \"typo\"\n").is_err());
}

#[test]
fn every_type_parses_from_each_comment_style() {
    for comment in ["--", "//", "#"] {
        let source = format!(
            "{comment} transitus:parameters\n{}x()\n",
            ALL_TYPES
                .lines()
                .map(|line| format!("{comment} {line}\n"))
                .collect::<String>()
        );

        let parameters = Parameters::parse(&source, comment).expect(comment);

        assert_eq!(
            parameters.names().collect::<Vec<_>>(),
            ["folder", "count", "ratio", "dry", "mode", "tags"],
            "{comment}"
        );
    }
}

#[test]
fn declarations_become_form_fields() {
    let fields = params(ALL_TYPES).fields();

    assert_eq!(fields[0].label.as_deref(), Some("Folder"));
    assert_eq!(fields[0].required, Some(true));
    assert_eq!(fields[1].field_type, FormFieldType::Integer);
    assert_eq!(fields[1].default, Some(FormValue::Integer(3)));
    assert_eq!(fields[2].default, Some(FormValue::Number(0.5)));
    assert_eq!(
        fields[4].choices,
        Some(vec![
            FormChoice {
                value: "fast".into(),
                label: None
            },
            FormChoice {
                value: "safe".into(),
                label: Some("Safe".into())
            },
        ])
    );
    assert_eq!(
        fields[5].default,
        Some(FormValue::List(vec!["a".into(), "c".into()]))
    );
}

#[test]
fn a_script_may_carry_either_block_both_or_neither() {
    let caps = "-- transitus:capabilities\n-- api = [\"tabs:read\"]\n";
    let declared =
        "-- transitus:parameters\n-- [[parameter]]\n-- name = \"a\"\n-- type = \"string\"\n";

    let only_caps = Parameters::parse(caps, "--").expect("caps only");
    let only_params = Parameters::parse(declared, "--").expect("params only");
    let neither = Parameters::parse("print('x')\n", "--").expect("neither");
    let both = format!("{caps}{declared}print('x')\n");
    let both_manifest = crate::host::Manifest::parse(&both, "--").expect("manifest");
    let both_params = Parameters::parse(&both, "--").expect("params");
    let reversed = format!("{declared}{caps}print('x')\n");
    let reversed_manifest = crate::host::Manifest::parse(&reversed, "--").expect("manifest");

    assert!(only_caps.is_empty() && neither.is_empty());
    assert_eq!(only_params.names().collect::<Vec<_>>(), ["a"]);
    assert_eq!(both_params.names().collect::<Vec<_>>(), ["a"]);
    assert_eq!(both_manifest.api.len(), 1);
    assert_eq!(reversed_manifest.api.len(), 1);
    assert_eq!(
        Parameters::parse(&reversed, "--")
            .expect("params")
            .names()
            .count(),
        1
    );
}

#[test]
fn a_python_header_after_a_shebang_and_the_capabilities_parses() {
    let source = "#!/usr/bin/env python3\n# transitus:capabilities\n# api = [\"tabs:read\"]\n\
                      # transitus:parameters\n# [[parameter]]\n# name = \"n\"\n# type = \"integer\"\n\nimport x\n";

    assert_eq!(
        Parameters::parse(source, "#")
            .expect("parameters")
            .names()
            .collect::<Vec<_>>(),
        ["n"]
    );
    assert!(crate::python::PythonManifest::parse(source).is_ok());
}

#[test]
fn every_built_in_script_opens_its_result_window() {
    let folder =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../builtin-scripts/linux");
    let mut checked = 0;
    for entry in std::fs::read_dir(&folder).expect("built-in scripts folder") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|extension| extension != "py") {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("script");
        let parameters = Parameters::parse(&source, "#").expect("parameters");
        assert_eq!(
            parameters.result_window(),
            ResultWindow::Auto,
            "{}",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked > 0,
        "no built-in script found in {}",
        folder.display()
    );
}

#[test]
fn result_window_defaults_to_never_and_takes_auto_and_never() {
    assert_eq!(params("").result_window(), ResultWindow::Never);
    assert_eq!(
        params("ask = \"never\"").result_window(),
        ResultWindow::Never
    );
    for (text, value) in [("auto", ResultWindow::Auto), ("never", ResultWindow::Never)] {
        assert_eq!(
            params(&format!("result_window = \"{text}\"")).result_window(),
            value
        );
    }
    assert!(rejected("result_window = \"sometimes\"").contains("sometimes"));
    assert!(rejected("result_windows = \"auto\"").contains("result_windows"));
}

#[test]
fn ask_defaults_to_missing_and_takes_the_three_modes() {
    assert_eq!(params("").ask(), AskMode::Missing);
    for (text, mode) in [
        ("missing", AskMode::Missing),
        ("always", AskMode::Always),
        ("never", AskMode::Never),
    ] {
        assert_eq!(params(&format!("ask = \"{text}\"")).ask(), mode);
    }
    assert!(rejected("ask = \"sometimes\"").contains("sometimes"));
}

#[test]
fn duplicate_names_are_rejected() {
    let message = rejected(
        "[[parameter]]\nname = \"a\"\ntype = \"string\"\n[[parameter]]\nname = \"a\"\ntype = \"string\"\n",
    );

    assert!(message.contains("`a` appears twice"), "{message}");
}

#[test]
fn unknown_keys_and_types_are_rejected() {
    assert!(
        rejected("[[parameter]]\nname = \"a\"\ntype = \"string\"\nlable = \"x\"\n")
            .contains("lable")
    );
    assert!(rejected("colour = 1\n").contains("colour"));
    assert!(rejected("[[parameter]]\nname = \"a\"\ntype = \"date\"\n").contains("unknown type"));
}

#[test]
fn bad_defaults_are_rejected() {
    let not_a_choice = rejected(
        "[[parameter]]\nname = \"m\"\ntype = \"choice\"\nchoices = [\"a\"]\ndefault = \"z\"\n",
    );
    let out_of_range =
        rejected("[[parameter]]\nname = \"n\"\ntype = \"integer\"\nmax = 5\ndefault = 6\n");
    let wrong_type = rejected("[[parameter]]\nname = \"n\"\ntype = \"string\"\ndefault = 6\n");

    assert!(
        not_a_choice.contains("not one of the choices"),
        "{not_a_choice}"
    );
    assert!(out_of_range.contains("out of range"), "{out_of_range}");
    assert!(wrong_type.contains("expected a string"), "{wrong_type}");
}

#[test]
fn a_choice_table_with_an_unknown_key_names_the_key() {
    let message = rejected(
        "[[parameter]]\nname = \"m\"\ntype = \"choice\"\n\
             choices = [{ value = \"a\", lable = \"A\" }]\n",
    );

    assert!(
        message.contains("`lable`") && message.contains("`label`"),
        "{message}"
    );
}

#[test]
fn a_choice_of_the_wrong_type_names_the_expected_shape() {
    let message = rejected("[[parameter]]\nname = \"m\"\ntype = \"choice\"\nchoices = [1]\n");

    assert!(
        message.contains("a string or a table with `value` and `label`"),
        "{message}"
    );
}

#[test]
fn a_choice_value_with_a_comma_is_rejected() {
    let message = rejected(
        "[[parameter]]\nname = \"t\"\ntype = \"multichoice\"\nchoices = [\"a,b\", \"c\"]\n",
    );

    assert!(message.contains("contains a comma"), "{message}");
}

#[test]
fn more_than_32_parameters_are_rejected() {
    let many = |count: usize| {
        (0..count)
            .map(|n| format!("[[parameter]]\nname = \"p{n}\"\ntype = \"string\"\n"))
            .collect::<String>()
    };

    assert_eq!(params(&many(32)).names().count(), 32);
    assert!(rejected(&many(33)).contains("1 to 32"));
}

const SECRET: &str = "[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n\
                          max_length = 64\nlabel = \"sudo password\"\n";
const HANDLE: &str = "sec_0123456789abcdef0123456789abcdef";

#[test]
fn a_secret_parameter_may_have_a_credential_name_and_only_its_own_keys() {
    let declared = params(SECRET);

    let field = &declared.fields()[0];
    assert_eq!(field.field_type, FormFieldType::Secret);
    assert_eq!(field.max_length, Some(64));
    let by_flag = rejected("[[parameter]]\nname = \"key\"\ntype = \"string\"\nsecret = true\n");
    assert!(by_flag.contains("type = \"secret\""), "{by_flag}");
    for extra in [
        "default = \"x\"",
        "pattern = \"^a\"",
        "multiline = true",
        "max_length = 1025",
        "min = 1",
        "choices = [\"a\"]",
    ] {
        assert!(
            parse(&format!(
                "[[parameter]]\nname = \"pw\"\ntype = \"secret\"\n{extra}\n"
            ))
            .is_err(),
            "{extra}"
        );
    }
}

#[test]
fn a_secret_parameter_reaches_args_as_a_handle_and_is_never_passed_as_an_argument() {
    let declared = params(SECRET);
    let answered = BTreeMap::from([("password".to_owned(), FormValue::Text(HANDLE.into()))]);
    let plaintext = BTreeMap::from([("password".to_owned(), FormValue::Text("hunter2".into()))]);

    let resolved = declared
        .resolve(&BTreeMap::new(), Some(&answered))
        .expect("handle");
    let given = declared
        .resolve(&map(&[("password", "hunter2")]), None)
        .expect_err("an argument");
    let typed = declared
        .resolve(&BTreeMap::new(), Some(&plaintext))
        .expect_err("not a handle");

    assert_eq!(resolved.args, map(&[("password", HANDLE)]));
    for err in [given, typed] {
        let message = err.to_string();
        assert!(!message.contains("hunter2"), "{message}");
        assert!(message.contains("`password`"), "{message}");
    }
}

#[test]
fn a_missing_secret_says_it_needs_a_window() {
    let declared = params(&format!("ask = \"never\"\n{SECRET}"));

    let message = declared
        .resolve(&BTreeMap::new(), None)
        .expect_err("never asks")
        .to_string();

    assert!(message.contains("--ask"), "{message}");
    assert!(!message.contains("--arg"), "{message}");
    assert!(matches!(
        params(SECRET).missing("password"),
        ParamError::MissingSecret { .. }
    ));
    assert!(params(SECRET).needs_form(&BTreeMap::new()));
}

#[test]
fn a_second_parameters_marker_is_rejected() {
    let source = "-- transitus:parameters\n-- ask = \"never\"\n\n-- transitus:parameters\n-- ask = \"always\"\n";

    let message = Parameters::parse(source, "--").expect_err("twice").message;

    assert!(message.contains("more than one"), "{message}");
}

#[test]
fn provided_beats_answers_and_answers_beat_defaults() {
    let parameters = params(
        "[[parameter]]\nname = \"n\"\ntype = \"integer\"\ndefault = 1\n\
             [[parameter]]\nname = \"m\"\ntype = \"integer\"\ndefault = 1\n\
             [[parameter]]\nname = \"k\"\ntype = \"integer\"\ndefault = 1\n",
    );
    let answers = BTreeMap::from([
        ("n".to_owned(), FormValue::Integer(2)),
        ("m".to_owned(), FormValue::Integer(2)),
    ]);

    let resolved = parameters
        .resolve(&map(&[("n", "3")]), Some(&answers))
        .expect("resolved");

    assert_eq!(resolved.args, map(&[("n", "3"), ("m", "2"), ("k", "1")]));
    assert!(resolved.missing.is_empty());
}

#[test]
fn every_type_is_written_in_its_canonical_form() {
    let parameters = params(
        "[[parameter]]\nname = \"s\"\ntype = \"string\"\n\
             [[parameter]]\nname = \"i\"\ntype = \"integer\"\n\
             [[parameter]]\nname = \"x\"\ntype = \"number\"\n\
             [[parameter]]\nname = \"b\"\ntype = \"boolean\"\n\
             [[parameter]]\nname = \"c\"\ntype = \"choice\"\nchoices = [\"p\", \"q\"]\n\
             [[parameter]]\nname = \"t\"\ntype = \"multichoice\"\nchoices = [\"p\", \"q\"]\n",
    );
    let answers = BTreeMap::from([
        ("s".to_owned(), FormValue::Text("hi there".into())),
        ("i".to_owned(), FormValue::Number(7.0)),
        ("x".to_owned(), FormValue::Integer(2)),
        ("b".to_owned(), FormValue::Bool(true)),
        ("c".to_owned(), FormValue::Text("q".into())),
        (
            "t".to_owned(),
            FormValue::List(vec!["p".into(), "q".into()]),
        ),
    ]);

    let from_answers = parameters
        .resolve(&BTreeMap::new(), Some(&answers))
        .expect("answers");
    let from_text = parameters
        .resolve(
            &map(&[
                ("s", "hi there"),
                ("i", "007"),
                ("x", "2.50"),
                ("b", "false"),
                ("c", "q"),
                ("t", "p,q"),
            ]),
            None,
        )
        .expect("text");

    assert_eq!(
        from_answers.args,
        map(&[
            ("s", "hi there"),
            ("i", "7"),
            ("x", "2"),
            ("b", "true"),
            ("c", "q"),
            ("t", "p,q"),
        ])
    );
    assert_eq!(
        from_text.args,
        map(&[
            ("s", "hi there"),
            ("i", "7"),
            ("x", "2.5"),
            ("b", "false"),
            ("c", "q"),
            ("t", "p,q"),
        ])
    );
}

#[test]
fn unknown_names_pass_through_unchanged() {
    let parameters = params("[[parameter]]\nname = \"a\"\ntype = \"string\"\n");

    let resolved = parameters
        .resolve(&map(&[("other", " 007 ")]), None)
        .expect("resolved");

    assert_eq!(resolved.args, map(&[("other", " 007 ")]));
}

#[test]
fn a_bad_provided_value_names_the_parameter() {
    let parameters = params(
        "[[parameter]]\nname = \"n\"\ntype = \"integer\"\nmax = 5\n\
             [[parameter]]\nname = \"flag\"\ntype = \"boolean\"\n\
             [[parameter]]\nname = \"m\"\ntype = \"choice\"\nchoices = [\"a\"]\n\
             [[parameter]]\nname = \"s\"\ntype = \"string\"\nmax_length = 3\npattern = \"^a\"\n",
    );

    for (name, value, detail) in [
        ("n", "x", "whole number"),
        ("n", "9", "out of range"),
        ("flag", "yes", "true or false"),
        ("m", "z", "not one of the choices"),
        ("s", "abcd", "too long"),
        ("s", "bcd", "pattern"),
    ] {
        let err = parameters
            .resolve(&map(&[(name, value)]), None)
            .expect_err(value);

        let message = err.to_string();
        assert!(
            message.contains(&format!("`{name}`")) && message.contains(detail),
            "{message}"
        );
    }
}

#[test]
fn given_values_become_the_defaults_of_the_form_fields() {
    let parameters = params(
        "[[parameter]]\nname = \"n\"\ntype = \"integer\"\ndefault = 1\nmax = 5\n\
             [[parameter]]\nname = \"s\"\ntype = \"string\"\nrequired = true\n\
             [[parameter]]\nname = \"pw\"\ntype = \"secret\"\n",
    );

    let fields = parameters
        .fields_with(&map(&[("n", "4"), ("extra", "x")]))
        .expect("fields");

    assert_eq!(fields.len(), 3, "undeclared names are no fields");
    assert_eq!(fields[0].default, Some(FormValue::Integer(4)));
    assert_eq!(fields[1].default, None, "no value, no default");
    for (name, value, detail) in [
        ("n", "9", "out of range"),
        ("n", "x", "whole number"),
        ("pw", "hunter2", "secret"),
    ] {
        let message = parameters
            .fields_with(&map(&[(name, value)]))
            .expect_err(value)
            .to_string();
        assert!(
            message.contains(&format!("`{name}`")) && message.contains(detail),
            "{message}"
        );
        assert!(!message.contains("hunter2"), "{message}");
    }
}

#[test]
fn needs_form_follows_the_ask_mode() {
    let block = |ask: &str| {
        params(&format!(
            "ask = \"{ask}\"\n[[parameter]]\nname = \"a\"\ntype = \"string\"\nrequired = true\n\
                 [[parameter]]\nname = \"b\"\ntype = \"string\"\nrequired = true\ndefault = \"x\"\n"
        ))
    };
    let nothing = BTreeMap::new();
    let given = map(&[("a", "1")]);

    assert!(block("missing").needs_form(&nothing));
    assert!(!block("missing").needs_form(&given));
    assert!(block("always").needs_form(&given));
    assert!(!block("never").needs_form(&nothing));
    assert!(!params("ask = \"always\"").needs_form(&nothing));
}

#[test]
fn missing_required_values_are_listed_unless_the_script_never_asks() {
    let body = "[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n";
    let asking = params(body);
    let never = params(&format!("ask = \"never\"\n{body}"));

    let listed = asking.resolve(&BTreeMap::new(), None).expect("resolved");
    let err = never.resolve(&BTreeMap::new(), None).expect_err("never");

    assert_eq!(listed.missing, ["folder"]);
    assert!(listed.args.is_empty());
    let message = err.to_string();
    assert!(
        message.contains("`folder`") && message.contains("--arg folder=value"),
        "{message}"
    );
}

#[test]
fn an_optional_parameter_without_a_value_is_left_out() {
    let parameters = params("[[parameter]]\nname = \"a\"\ntype = \"string\"\n");

    let resolved = parameters
        .resolve(&BTreeMap::new(), None)
        .expect("resolved");

    assert!(resolved.args.is_empty() && resolved.missing.is_empty());
}

#[test]
fn credential_looking_names_are_rejected_like_script_arguments() {
    for name in [
        "password",
        "api_key",
        "my-token",
        "pin",
        "db_pwd",
        "Passphrase",
    ] {
        let message = rejected(&format!(
            "[[parameter]]\nname = \"{name}\"\ntype = \"string\"\n"
        ));

        assert!(
            message.contains("looks like a credential"),
            "{name}: {message}"
        );
    }
}

#[test]
fn the_name_rules_match_the_button_arguments() {
    let declares = |name: &str| {
        parse(&format!(
            "[[parameter]]\nname = \"{name}\"\ntype = \"string\"\n"
        ))
        .is_ok()
    };
    let long = "a".repeat(HookArg::MAX_NAME_CHARS);
    let too_long = "a".repeat(HookArg::MAX_NAME_CHARS + 1);
    let names = [
        "folder",
        "a-b",
        "a_b",
        "x1",
        "password",
        "token",
        "has space",
        "a.b",
        "pin",
        "mode2",
        "pass",
        "my_pwd",
        &long,
        &too_long,
    ];

    for name in names {
        assert_eq!(
            declares(name),
            HookArg::new(name, "v").is_ok(),
            "`{name}` differs from a button argument name"
        );
    }
}

mod settings {
    use super::*;
    use transitus_core::model::ParamOverride;

    const DECLARED: &str = r#"
[[parameter]]
name = "folder"
type = "string"
required = true
pattern = "^/"
max_length = 8
[[parameter]]
name = "count"
type = "integer"
default = 3
min = 1
max = 9
[[parameter]]
name = "mode"
type = "choice"
choices = ["fast", "safe"]
default = "safe"
[[parameter]]
name = "token"
type = "secret"
"#;

    fn entry(name: &str, default: DefaultValue) -> ScriptEntry {
        ScriptEntry {
            parameters: vec![ParamOverride {
                name: name.into(),
                default: Some(default),
                secret: None,
                vault: None,
            }],
            ..ScriptEntry::default()
        }
    }

    fn text(value: &str) -> DefaultValue {
        DefaultValue::Text(value.into())
    }

    fn stale_names(applied: &AppliedSettings) -> Vec<&str> {
        applied.stale.iter().map(|s| s.name.as_str()).collect()
    }

    #[test]
    fn every_form_value_is_stored_as_the_default_value_it_reads_back_as() {
        for value in [
            FormValue::Bool(true),
            FormValue::Integer(-4),
            FormValue::Number(2.5),
            FormValue::Text("/srv".into()),
            FormValue::List(vec!["a".into(), "b".into()]),
        ] {
            let stored = DefaultValue::from(&value);
            assert_eq!(FormValue::from(&stored), value, "{stored:?}");
        }
        assert_eq!(
            DefaultValue::from(&FormValue::Number(3.0)),
            DefaultValue::Float(3.0),
            "a number stays a number"
        );
    }

    #[test]
    fn a_user_default_replaces_the_declared_one_below_arguments_and_answers() {
        let declared = params(DECLARED);
        let applied = declared.with_settings(
            &entry("count", DefaultValue::Integer(7)),
            &RunScope::default(),
        );
        assert!(applied.stale.is_empty());
        let effective = applied.parameters;

        let none = BTreeMap::new();
        let args = |resolved: Resolved| resolved.args.get("count").cloned();
        let base = map(&[("folder", "/x")]);
        assert_eq!(
            args(effective.resolve(&base, None).unwrap()).as_deref(),
            Some("7")
        );
        assert_eq!(
            args(declared.resolve(&base, None).unwrap()).as_deref(),
            Some("3")
        );

        let provided = map(&[("folder", "/x"), ("count", "5")]);
        assert_eq!(
            args(effective.resolve(&provided, None).unwrap()).as_deref(),
            Some("5")
        );

        let answers = BTreeMap::from([
            ("folder".to_owned(), FormValue::Text("/x".into())),
            ("count".to_owned(), FormValue::Integer(2)),
        ]);
        assert_eq!(
            args(effective.resolve(&none, Some(&answers)).unwrap()).as_deref(),
            Some("2")
        );
    }

    #[test]
    fn a_default_the_declaration_refuses_is_stale_and_the_declared_default_stays() {
        let declared = params(DECLARED);
        let refused = [
            ("count", DefaultValue::Integer(10)),
            ("count", DefaultValue::Integer(0)),
            ("count", text("3")),
            ("mode", text("slow")),
            ("folder", text("no-slash")),
            ("folder", text("/too-long-for-it")),
            ("ghost", text("x")),
            ("token", text("hunter2")),
        ];
        for (name, value) in refused {
            let applied = declared.with_settings(&entry(name, value.clone()), &RunScope::default());
            assert_eq!(stale_names(&applied), [name], "{name} {value:?}");
            assert_eq!(applied.parameters, declared, "{name} {value:?}");
        }
    }

    #[test]
    fn a_float_default_fits_a_number_and_an_integer_field() {
        let declared = params(
            "[[parameter]]\nname = \"ratio\"\ntype = \"number\"\n\
                 [[parameter]]\nname = \"n\"\ntype = \"integer\"\n",
        );
        let applied = declared.with_settings(
            &entry("ratio", DefaultValue::Integer(2)),
            &RunScope::default(),
        );
        assert!(applied.stale.is_empty());
        assert_eq!(
            applied.parameters.field("ratio").unwrap().default,
            Some(FormValue::Number(2.0))
        );
        let applied =
            declared.with_settings(&entry("n", DefaultValue::Float(2.5)), &RunScope::default());
        assert_eq!(stale_names(&applied), ["n"]);
    }

    #[test]
    fn a_user_default_satisfies_a_required_parameter_for_needs_form() {
        let declared = params(
            "ask = \"missing\"\n[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n",
        );
        let none = BTreeMap::new();
        assert!(declared.needs_form(&none));

        let applied = declared.with_settings(&entry("folder", text("/srv")), &RunScope::default());
        assert!(!applied.parameters.needs_form(&none));
        let resolved = applied.parameters.resolve(&none, None).unwrap();
        assert!(resolved.missing.is_empty());
        assert_eq!(resolved.args["folder"], "/srv");

        let stale = declared.with_settings(&entry("folder", text("")), &RunScope::default());
        assert_eq!(stale_names(&stale), ["folder"]);
        assert!(stale.parameters.needs_form(&none));
    }

    #[test]
    fn ask_and_result_window_overrides_apply() {
        let declared = params(DECLARED);
        assert_eq!(declared.ask(), AskMode::Missing);
        assert_eq!(declared.result_window(), ResultWindow::Never);

        let applied = declared.with_settings(
            &ScriptEntry {
                ask: Some(AskSetting::Always),
                result_window: Some(ScriptResultWindow::Auto),
                ..ScriptEntry::default()
            },
            &RunScope::default(),
        );
        assert_eq!(applied.parameters.ask(), AskMode::Always);
        assert_eq!(applied.parameters.result_window(), ResultWindow::Auto);
        assert!(applied.parameters.needs_form(&BTreeMap::new()));
    }

    #[test]
    fn a_required_parameter_without_a_value_still_fails_under_ask_never() {
        let declared =
            params("[[parameter]]\nname = \"folder\"\ntype = \"string\"\nrequired = true\n");
        let applied = declared.with_settings(
            &ScriptEntry {
                ask: Some(AskSetting::Never),
                ..ScriptEntry::default()
            },
            &RunScope::default(),
        );
        assert!(matches!(
            applied.parameters.resolve(&BTreeMap::new(), None),
            Err(ParamError::Missing { .. })
        ));
    }

    #[test]
    fn an_empty_entry_changes_nothing() {
        let declared = params(DECLARED);
        let applied = declared.with_settings(&ScriptEntry::default(), &RunScope::default());
        assert_eq!(applied.parameters, declared);
        assert!(applied.stale.is_empty());
    }

    #[test]
    fn field_and_secret_names_describe_the_declarations() {
        let declared = params(DECLARED);
        assert_eq!(declared.secret_names().collect::<Vec<_>>(), ["token"]);
        assert_eq!(declared.field("count").unwrap().name, "count");
        assert!(declared.field("ghost").is_none());
    }

    fn bound(name: &str, secret: &str) -> ScriptEntry {
        ScriptEntry {
            parameters: vec![ParamOverride {
                name: name.into(),
                default: None,
                secret: Some(ScriptSecretName::parse(secret).unwrap()),
                vault: None,
            }],
            ..ScriptEntry::default()
        }
    }

    const REQUIRED_TOKEN: &str =
        "[[parameter]]\nname = \"token\"\ntype = \"secret\"\nrequired = true\n";

    #[test]
    fn a_binding_on_a_parameter_that_is_not_a_secret_is_stale_and_ignored() {
        let declared = params(DECLARED);
        for name in ["folder", "count", "ghost"] {
            let applied = declared.with_settings(&bound(name, "netbox"), &RunScope::default());
            assert_eq!(stale_names(&applied), [name]);
            assert_eq!(applied.parameters, declared, "{name}");
            assert!(applied.parameters.binding(name).is_none());
        }
        let applied = declared.with_settings(&bound("folder", "netbox"), &RunScope::default());
        assert!(
            applied.stale[0].reason.contains("only a secret parameter"),
            "{:?}",
            applied.stale
        );
        assert_eq!(applied.stale[0].part, StalePart::Binding);
        let gone = declared.with_settings(&bound("ghost", "netbox"), &RunScope::default());
        assert_eq!(gone.stale[0].part, StalePart::Parameter);
        let refused = declared.with_settings(
            &entry("count", DefaultValue::Integer(10)),
            &RunScope::default(),
        );
        assert_eq!(refused.stale[0].part, StalePart::Default);
    }

    #[test]
    fn a_bound_secret_counts_as_a_value_but_is_left_out_of_args() {
        let none = BTreeMap::new();
        for ask in ["missing", "never"] {
            let declared = params(&format!("ask = \"{ask}\"\n{REQUIRED_TOKEN}"));
            let applied = declared.with_settings(&bound("token", "netbox"), &RunScope::default());
            assert!(applied.stale.is_empty());
            let effective = applied.parameters;

            assert!(!effective.needs_form(&none), "{ask}");
            let resolved = effective.resolve(&none, None).expect(ask);
            assert!(resolved.missing.is_empty(), "{ask}");
            assert!(!resolved.args.contains_key("token"), "{ask}");
            assert_eq!(
                effective.binding("token").map(ScriptSecretName::as_str),
                Some("netbox")
            );
            let unbound = declared.resolve(&none, None);
            assert!(
                unbound.is_err() || unbound.unwrap().missing == ["token"],
                "without the binding the value is missing ({ask})"
            );
        }
    }

    #[test]
    fn an_answer_for_a_bound_secret_wins_for_that_run() {
        let applied =
            params(REQUIRED_TOKEN).with_settings(&bound("token", "netbox"), &RunScope::default());
        let answered = BTreeMap::from([("token".to_owned(), FormValue::Text(HANDLE.into()))]);

        let resolved = applied
            .parameters
            .resolve(&BTreeMap::new(), Some(&answered))
            .expect("answered");

        assert_eq!(resolved.args, map(&[("token", HANDLE)]));
    }

    mod scoped {
        use transitus_core::model::{ProtocolProfileId, SessionId};

        use super::*;

        struct Scoped {
            session: SessionId,
            profile: ProtocolProfileId,
        }

        impl Scoped {
            fn new() -> Self {
                Self {
                    session: SessionId::random(),
                    profile: ProtocolProfileId::random(),
                }
            }

            fn both(&self) -> RunScope {
                RunScope {
                    session: Some(self.session),
                    profile: Some(self.profile),
                }
            }

            fn on_session(&self) -> ScopeTarget {
                ScopeTarget::Session(self.session)
            }

            fn on_profile(&self) -> ScopeTarget {
                ScopeTarget::Profile(self.profile)
            }

            /// `count`: the user's 4, the profile's 5 and the session's 6; `mode`: the
            /// user's `fast` and nothing scoped; `folder`: the profile's `/p` only.
            fn entry(&self) -> ScriptEntry {
                let mut entry = entry("count", DefaultValue::Integer(4));
                entry.parameter_mut("mode").default = Some(text("fast"));
                let profile = entry.scope_mut(self.on_profile());
                profile.parameters = vec![
                    with_default("count", DefaultValue::Integer(5)),
                    with_default("folder", text("/p")),
                ];
                entry.scope_mut(self.on_session()).parameters =
                    vec![with_default("count", DefaultValue::Integer(6))];
                entry
            }

            fn args(&self, entry: &ScriptEntry, scope: RunScope) -> BTreeMap<String, String> {
                let applied = params(DECLARED).with_settings(entry, &scope);
                assert!(applied.stale.is_empty(), "{:?}", applied.stale);
                applied
                    .parameters
                    .resolve(&BTreeMap::new(), None)
                    .expect("resolve")
                    .args
            }
        }

        fn with_default(name: &str, value: DefaultValue) -> ParamOverride {
            ParamOverride {
                name: name.into(),
                default: Some(value),
                secret: None,
                vault: None,
            }
        }

        #[test]
        fn the_session_beats_the_profile_beats_the_user_beats_the_declared_default() {
            let scoped = Scoped::new();
            let entry = scoped.entry();

            let args = scoped.args(&entry, scoped.both());
            assert_eq!(args["count"], "6", "the session's default");
            assert_eq!(args["mode"], "fast", "nothing scoped: the user's default");
            assert_eq!(args["folder"], "/p", "only the profile sets it");

            let profile_only = RunScope {
                session: None,
                profile: Some(scoped.profile),
            };
            assert_eq!(scoped.args(&entry, profile_only)["count"], "5");
            let elsewhere = RunScope {
                session: Some(SessionId::random()),
                profile: None,
            };
            assert_eq!(scoped.args(&entry, elsewhere)["count"], "4");
            assert_eq!(scoped.args(&entry, RunScope::default())["count"], "4");
            assert_eq!(
                scoped.args(&ScriptEntry::default(), scoped.both())["count"],
                "3",
                "the declared default"
            );
        }

        #[test]
        fn arguments_and_answers_beat_a_session_default() {
            let scoped = Scoped::new();
            let applied = params(DECLARED).with_settings(&scoped.entry(), &scoped.both());
            let effective = applied.parameters;

            let provided = map(&[("folder", "/x"), ("count", "8")]);
            let resolved = effective.resolve(&provided, None).expect("provided");
            assert_eq!(resolved.args["count"], "8");

            let answers = BTreeMap::from([
                ("folder".to_owned(), FormValue::Text("/x".into())),
                ("count".to_owned(), FormValue::Integer(2)),
            ]);
            let resolved = effective
                .resolve(&BTreeMap::new(), Some(&answers))
                .expect("answers");
            assert_eq!(resolved.args["count"], "2");
        }

        #[test]
        fn a_scoped_default_the_declaration_refuses_is_stale_and_the_next_one_applies() {
            let scoped = Scoped::new();
            let mut entry = scoped.entry();
            entry.scope_mut(scoped.on_session()).parameters =
                vec![with_default("count", DefaultValue::Integer(10))];

            let applied = params(DECLARED).with_settings(&entry, &scoped.both());
            let unscoped = params(DECLARED).with_settings(
                &super::entry("count", DefaultValue::Integer(10)),
                &RunScope::default(),
            );
            assert_eq!(
                applied.stale,
                [StaleOverride {
                    target: Some(scoped.on_session()),
                    ..unscoped.stale[0].clone()
                }],
                "the same report, naming the session"
            );
            assert_eq!(unscoped.stale[0].target, None);
            assert_eq!(
                applied.parameters.field("count").unwrap().default,
                Some(FormValue::Integer(5)),
                "the profile's default applies"
            );
        }

        #[test]
        fn a_secret_parameter_takes_no_scoped_default_or_binding() {
            let scoped = Scoped::new();
            let mut entry = bound("token", "netbox");
            entry.scope_mut(scoped.on_profile()).parameters = vec![
                with_default("token", text("hunter2")),
                ParamOverride {
                    name: "token".into(),
                    default: None,
                    secret: Some(ScriptSecretName::parse("other").unwrap()),
                    vault: None,
                },
            ];

            let applied = params(DECLARED).with_settings(&entry, &scoped.both());
            let parts: Vec<_> = applied
                .stale
                .iter()
                .map(|stale| (stale.part, stale.target))
                .collect();
            assert_eq!(
                parts,
                [
                    (StalePart::Default, Some(scoped.on_profile())),
                    (StalePart::Binding, Some(scoped.on_profile())),
                ]
            );
            assert_eq!(
                applied
                    .parameters
                    .binding("token")
                    .map(ScriptSecretName::as_str),
                Some("netbox"),
                "the script's own binding stays"
            );
            assert_eq!(applied.parameters.field("token").unwrap().default, None);
        }

        mod vault_bound {
            use transitus_core::model::{CredentialRef, VaultField, VaultRef};

            use super::*;
            use crate::host::{VaultFields, VaultRequest, VaultValues};

            fn on(entry: CredentialRef, field: VaultField) -> ParamOverride {
                ParamOverride {
                    name: "count".into(),
                    default: None,
                    secret: None,
                    vault: Some(VaultRef { entry, field }),
                }
            }

            fn holding(entry: CredentialRef, fields: VaultFields) -> VaultValues {
                let mut values = VaultValues::default();
                values.insert(entry, Ok(fields));
                values
            }

            fn site(value: &str) -> VaultFields {
                VaultFields {
                    custom: vec![("Count".into(), value.into())],
                    ..VaultFields::default()
                }
            }

            fn count(applied: &AppliedSettings) -> String {
                applied
                    .parameters
                    .resolve(&BTreeMap::new(), None)
                    .expect("resolve")
                    .args["count"]
                    .clone()
            }

            #[test]
            fn a_vault_field_beats_the_user_default_and_loses_to_scopes_and_arguments() {
                let scoped = Scoped::new();
                let id = CredentialRef::random();
                let mut entry = ScriptEntry::default();
                entry
                    .parameters
                    .push(on(id, VaultField::Custom("Count".into())));
                entry.scope_mut(scoped.on_profile()).parameters =
                    vec![with_default("count", DefaultValue::Integer(5))];
                let declared = params(DECLARED);
                let values = holding(id, site("7"));

                let unscoped = declared.with_settings(&entry, &RunScope::default());
                let requests = unscoped.parameters.vault_requests(&BTreeMap::new());
                let read = unscoped.parameters.with_vault(&values);
                let profiled = declared.with_settings(&entry, &scoped.both());
                let given = BTreeMap::from([("count".to_owned(), "2".to_owned())]);

                assert_eq!(
                    requests,
                    [VaultRequest {
                        parameter: "count".into(),
                        vault: VaultRef {
                            entry: id,
                            field: VaultField::Custom("Count".into()),
                        },
                    }]
                );
                assert_eq!(count(&read), "7", "the vault field beats the declared 3");
                assert!(read.stale.is_empty(), "{:?}", read.stale);
                assert!(read.parameters.vault_requests(&BTreeMap::new()).is_empty());
                assert!(
                    profiled
                        .parameters
                        .vault_requests(&BTreeMap::new())
                        .is_empty(),
                    "the profile's default ranks above the script's vault field"
                );
                assert_eq!(count(&profiled.parameters.with_vault(&values)), "5");
                assert!(
                    unscoped.parameters.vault_requests(&given).is_empty(),
                    "a given value wins, so the vault is not read"
                );
                let resolved = read.parameters.resolve(&given, None).expect("resolve");
                assert_eq!(resolved.args["count"], "2");
            }

            #[test]
            fn a_vault_field_on_the_session_beats_the_user_default_of_the_script() {
                let scoped = Scoped::new();
                let id = CredentialRef::random();
                let mut entry = entry("count", DefaultValue::Integer(4));
                entry.scope_mut(scoped.on_session()).parameters =
                    vec![on(id, VaultField::Custom("Count".into()))];

                let applied = params(DECLARED)
                    .with_settings(&entry, &scoped.both())
                    .parameters;

                assert_eq!(count(&applied.with_vault(&holding(id, site("8")))), "8");
                let missing = applied.with_vault(&VaultValues::default());
                assert_eq!(count(&missing), "4", "falls through to the user default");
                assert_eq!(
                    missing
                        .stale
                        .iter()
                        .map(|stale| (stale.part, stale.target))
                        .collect::<Vec<_>>(),
                    [(StalePart::Vault, Some(scoped.on_session()))]
                );
            }

            #[test]
            fn a_missing_entry_or_field_or_a_value_that_does_not_fit_is_stale() {
                let id = CredentialRef::random();
                let mut entry = ScriptEntry::default();
                entry
                    .parameters
                    .push(on(id, VaultField::Custom("Count".into())));
                let applied = params(DECLARED).with_settings(&entry, &RunScope::default());
                let mut gone = VaultValues::default();
                gone.insert(id, Err("the vault entry no longer exists".into()));

                for (case, values, reason) in [
                    ("gone", gone, "no longer exists"),
                    (
                        "no field",
                        holding(id, VaultFields::default()),
                        "has no custom field",
                    ),
                    ("empty", holding(id, site(" ")), "has no custom field"),
                    ("not a number", holding(id, site("many")), "does not fit"),
                    ("out of range", holding(id, site("12")), "out of range"),
                ] {
                    let read = applied.parameters.with_vault(&values);

                    assert_eq!(count(&read), "3", "{case}: the declared default");
                    assert_eq!(read.stale.len(), 1, "{case}");
                    assert_eq!(read.stale[0].part, StalePart::Vault, "{case}");
                    assert!(
                        read.stale[0].reason.contains(reason),
                        "{case}: {}",
                        read.stale[0].reason
                    );
                    assert!(!read.stale[0].reason.contains("many"), "{case}");
                }
            }

            #[test]
            fn a_secret_parameter_never_reads_a_vault_field() {
                let id = CredentialRef::random();
                let mut entry = ScriptEntry::default();
                entry.parameters.push(ParamOverride {
                    name: "token".into(),
                    ..on(id, VaultField::Username)
                });

                let applied = params(DECLARED).with_settings(&entry, &RunScope::default());

                assert!(
                    applied
                        .parameters
                        .vault_requests(&BTreeMap::new())
                        .is_empty()
                );
                assert_eq!(applied.stale[0].part, StalePart::Vault);
            }
        }
    }
}
