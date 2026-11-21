use super::*;

fn field(name: &str, field_type: FormFieldType) -> FormField {
    FormField {
        name: name.into(),
        field_type,
        label: None,
        description: None,
        default: None,
        required: None,
        choices: None,
        min: None,
        max: None,
        pattern: None,
        max_length: None,
        multiline: None,
    }
}

fn choices(values: &[&str]) -> Option<Vec<FormChoice>> {
    Some(
        values
            .iter()
            .map(|value| FormChoice {
                value: (*value).into(),
                label: None,
            })
            .collect(),
    )
}

fn text(value: &str) -> FormValue {
    FormValue::Text(value.into())
}

fn option(value: &str) -> ChoiceOption {
    ChoiceOption {
        value: value.into(),
        label: None,
        description: None,
        disabled: None,
    }
}

fn button(value: &str) -> ChooseButton {
    ChooseButton {
        value: value.into(),
        label: None,
        danger: None,
    }
}

#[test]
fn field_name_rule() {
    let long = "a".repeat(65);
    for bad in ["1a", "a b", "", "-a", long.as_str()] {
        assert!(
            field(bad, FormFieldType::String).validate().is_err(),
            "{bad}"
        );
    }
    let longest = "a".repeat(64);
    for good in ["_x", "a-b", "A9", longest.as_str()] {
        assert!(
            field(good, FormFieldType::String).validate().is_ok(),
            "{good}"
        );
    }
}

#[test]
fn choices_are_required_only_for_choice_fields() {
    assert!(field("a", FormFieldType::Choice).validate().is_err());
    assert!(field("a", FormFieldType::Multichoice).validate().is_err());
    let mut string = field("a", FormFieldType::String);
    string.choices = choices(&["x"]);
    assert!(string.validate().is_err());
    let mut choice = field("a", FormFieldType::Choice);
    choice.choices = choices(&["x"]);
    assert!(choice.validate().is_ok());
    choice.choices = Some(Vec::new());
    assert!(choice.validate().is_err());
}

#[test]
fn choice_values_are_unique_and_comma_free() {
    let mut multi = field("a", FormFieldType::Multichoice);
    multi.choices = choices(&["x", "y,z"]);
    assert!(multi.validate().unwrap_err().message.contains("comma"));
    multi.choices = choices(&["x", "x"]);
    assert!(multi.validate().is_err());
}

#[test]
fn bounds_and_string_rules_apply_to_their_types_only() {
    let mut string = field("a", FormFieldType::String);
    string.min = Some(1.0);
    assert!(string.validate().is_err());
    let mut integer = field("a", FormFieldType::Integer);
    integer.pattern = Some("x".into());
    assert!(integer.validate().is_err());
    integer.pattern = None;
    integer.max_length = Some(3);
    assert!(integer.validate().is_err());
    integer.max_length = None;
    integer.multiline = Some(true);
    assert!(integer.validate().is_err());
    integer.multiline = None;
    integer.min = Some(5.0);
    integer.max = Some(4.0);
    assert!(integer.validate().unwrap_err().message.contains("min"));
    integer.max = Some(5.0);
    assert!(integer.validate().is_ok());
    integer.max = Some(f64::INFINITY);
    assert!(integer.validate().is_err());
}

#[test]
fn string_limits_and_pattern_are_validated() {
    let mut string = field("a", FormFieldType::String);
    string.pattern = Some("(".into());
    assert!(string.validate().is_err());
    string.pattern = Some("^[a-z]+$".into());
    assert!(string.validate().is_ok());
    string.max_length = Some(0);
    assert!(string.validate().is_err());
    string.max_length = Some(MAX_ANSWER_BYTES + 1);
    assert!(string.validate().is_err());
}

#[test]
fn boolean_cannot_be_required() {
    let mut boolean = field("a", FormFieldType::Boolean);
    assert!(boolean.validate().is_ok());
    boolean.required = Some(false);
    assert!(boolean.validate().is_err());
}

#[test]
fn defaults_are_checked_against_the_field() {
    let mut choice = field("a", FormFieldType::Choice);
    choice.choices = choices(&["x", "y"]);
    choice.default = Some(text("z"));
    assert!(choice.validate().unwrap_err().message.contains("default"));
    choice.default = Some(text("y"));
    assert!(choice.validate().is_ok());
    choice.default = Some(FormValue::Bool(true));
    assert!(choice.validate().is_err());

    let mut multi = field("a", FormFieldType::Multichoice);
    multi.choices = choices(&["x", "y"]);
    multi.default = Some(FormValue::List(vec!["x".into(), "q".into()]));
    assert!(multi.validate().is_err());
    multi.default = Some(FormValue::List(vec!["x".into()]));
    assert!(multi.validate().is_ok());

    let mut integer = field("a", FormFieldType::Integer);
    integer.min = Some(1.0);
    integer.max = Some(3.0);
    integer.default = Some(FormValue::Integer(4));
    assert!(integer.validate().is_err());
    integer.default = Some(FormValue::Integer(2));
    assert!(integer.validate().is_ok());

    let mut string = field("a", FormFieldType::String);
    string.max_length = Some(3);
    string.pattern = Some("^[a-z]+$".into());
    string.default = Some(text("abcd"));
    assert!(string.validate().is_err());
    string.default = Some(text("ab1"));
    assert!(string.validate().is_err());
    string.default = Some(text("abc"));
    assert!(string.validate().is_ok());
}

#[test]
fn option_lists_are_bounded_and_unique() {
    let many: Vec<_> = (0..=MAX_OPTIONS).map(|i| option(&i.to_string())).collect();
    assert_eq!(many.len(), 201);
    assert!(ChoiceOption::validate_list(&many).is_err());
    assert!(ChoiceOption::validate_list(&many[..MAX_OPTIONS]).is_ok());
    assert!(ChoiceOption::validate_list(&[]).is_err());
    let dup = [option("a"), option("a")];
    assert!(ChoiceOption::validate_list(&dup).is_err());
    assert!(ChoiceOption::validate_list(&[option("")]).is_err());
    let long = ChoiceOption {
        description: Some("d".repeat(MAX_LABEL + 1)),
        ..option("a")
    };
    assert!(long.validate().is_err());
}

#[test]
fn button_count_is_two_to_six() {
    let buttons = |n: usize| (0..n).map(|i| button(&i.to_string())).collect::<Vec<_>>();
    assert!(ChooseButton::validate_list(&buttons(1)).is_err());
    assert!(ChooseButton::validate_list(&buttons(2)).is_ok());
    assert!(ChooseButton::validate_list(&buttons(6)).is_ok());
    assert!(ChooseButton::validate_list(&buttons(7)).is_err());
}

#[test]
fn form_holds_up_to_32_unique_fields() {
    let fields = |n: usize| {
        (0..n)
            .map(|i| field(&format!("f{i}"), FormFieldType::String))
            .collect::<Vec<_>>()
    };
    assert!(FormField::validate_form(&fields(32)).is_ok());
    assert!(FormField::validate_form(&fields(33)).is_err());
    assert!(FormField::validate_form(&[]).is_err());
    let dup = [
        field("a", FormFieldType::String),
        field("a", FormFieldType::Boolean),
    ];
    assert!(FormField::validate_form(&dup).is_err());
}

#[test]
fn clean_strips_controls_and_keeps_newlines_only_when_multiline() {
    let input = "a\u{0}b\u{7}c\u{7f}d\u{85}e\u{9f}f\u{202e}g\u{2066}h\u{200f}i\rj\nk\tl";
    assert_eq!(PlainText::clean(input, false), "abcdefghijkl");
    assert_eq!(PlainText::clean(input, true), "abcdefghij\nk\tl");
    assert_eq!(PlainText::clean("<b>héllo</b>", false), "<b>héllo</b>");
}

#[test]
fn check_answer_enforces_required() {
    let mut string = field("a", FormFieldType::String);
    assert_eq!(string.check_answer(&text("")).unwrap(), text(""));
    string.required = Some(true);
    assert!(string.check_answer(&text("")).is_err());
    assert_eq!(string.check_answer(&text("x")).unwrap(), text("x"));

    let mut multi = field("m", FormFieldType::Multichoice);
    multi.choices = choices(&["x"]);
    multi.required = Some(true);
    assert!(multi.check_answer(&FormValue::List(Vec::new())).is_err());
}

#[test]
fn check_answer_coerces_and_range_checks_numbers() {
    let mut number = field("n", FormFieldType::Number);
    number.max = Some(10.0);
    assert_eq!(
        number.check_answer(&FormValue::Integer(3)).unwrap(),
        FormValue::Number(3.0)
    );
    assert!(number.check_answer(&FormValue::Integer(11)).is_err());
    assert!(number.check_answer(&FormValue::Number(f64::NAN)).is_err());
    assert!(
        number
            .check_answer(&FormValue::Number(f64::INFINITY))
            .is_err()
    );
    assert!(number.check_answer(&text("3")).is_err());

    let integer = field("i", FormFieldType::Integer);
    assert_eq!(
        integer.check_answer(&FormValue::Number(3.0)).unwrap(),
        FormValue::Integer(3)
    );
    assert!(integer.check_answer(&FormValue::Number(3.5)).is_err());
    assert!(integer.check_answer(&FormValue::Number(1e300)).is_err());
}

#[test]
fn check_answer_enforces_text_and_choice_rules() {
    let mut string = field("a", FormFieldType::String);
    string.max_length = Some(3);
    string.pattern = Some("^[a-z]+$".into());
    assert!(string.check_answer(&text("abc")).is_ok());
    assert!(string.check_answer(&text("abcd")).is_err());
    assert!(string.check_answer(&text("a1")).is_err());
    assert!(string.check_answer(&text("")).is_ok());

    let big = field("b", FormFieldType::String);
    assert!(
        big.check_answer(&text(&"x".repeat(MAX_ANSWER_BYTES + 1)))
            .is_err()
    );
    assert!(
        big.check_answer(&text(&"x".repeat(MAX_ANSWER_BYTES)))
            .is_ok()
    );

    let mut multi = field("m", FormFieldType::Multichoice);
    multi.choices = choices(&["x", "y"]);
    assert!(
        multi
            .check_answer(&FormValue::List(vec!["x".into(), "y".into()]))
            .is_ok()
    );
    assert!(
        multi
            .check_answer(&FormValue::List(vec!["z".into()]))
            .is_err()
    );
    assert!(
        multi
            .check_answer(&FormValue::List(vec!["x".into(), "x".into()]))
            .is_err()
    );
    assert!(multi.check_answer(&text("x")).is_err());

    let boolean = field("b", FormFieldType::Boolean);
    assert!(boolean.check_answer(&FormValue::Bool(false)).is_ok());
    assert!(boolean.check_answer(&text("true")).is_err());
}

#[test]
fn to_arg_covers_every_variant() {
    assert_eq!(FormValue::Bool(true).to_arg(), "true");
    assert_eq!(FormValue::Bool(false).to_arg(), "false");
    assert_eq!(FormValue::Integer(-42).to_arg(), "-42");
    assert_eq!(FormValue::Number(3.5).to_arg(), "3.5");
    assert_eq!(FormValue::Number(3.0).to_arg(), "3");
    assert_eq!(text("a b").to_arg(), "a b");
    assert_eq!(
        FormValue::List(vec!["a".into(), "b".into()]).to_arg(),
        "a,b"
    );
    assert_eq!(FormValue::List(Vec::new()).to_arg(), "");
}

#[test]
fn form_value_json_picks_the_narrowest_variant() {
    let parse = |json: &str| serde_json::from_str::<FormValue>(json).unwrap();
    assert_eq!(parse("3"), FormValue::Integer(3));
    assert_eq!(parse("3.5"), FormValue::Number(3.5));
    assert_eq!(parse("true"), FormValue::Bool(true));
    assert_eq!(parse("\"x\""), text("x"));
    assert_eq!(parse("[\"x\"]"), FormValue::List(vec!["x".into()]));
    for value in [
        FormValue::Integer(3),
        FormValue::Number(3.5),
        FormValue::Bool(false),
        text("x"),
    ] {
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(parse(&json), value);
    }
}

#[test]
fn form_field_json_uses_type_and_rejects_unknown_keys() {
    let field: FormField =
        serde_json::from_str(r#"{"name":"a","type":"multichoice","choices":[{"value":"x"}]}"#)
            .unwrap();
    assert_eq!(field.field_type, FormFieldType::Multichoice);
    assert!(serde_json::from_str::<FormField>(r#"{"name":"a","type":"string","x":1}"#).is_err());
}

const HEX: &str = "00112233445566778899aabbccddeeff";

#[test]
fn secret_handle_parse_rejects_bad_shapes() {
    assert!(SecretHandle::parse(&format!("sec_{HEX}")).is_ok());
    assert!(SecretHandle::parse(&format!("tok_{HEX}")).is_err());
    assert!(SecretHandle::parse(HEX).is_err());
    assert!(SecretHandle::parse(&format!("sec_{}", HEX.to_uppercase())).is_err());
    assert!(SecretHandle::parse(&format!("sec_{}", &HEX[1..])).is_err());
    assert!(SecretHandle::parse(&format!("sec_{HEX}0")).is_err());
    assert!(SecretHandle::parse(&format!("sec_{}g", &HEX[1..])).is_err());
}

#[test]
fn mask_in_replaces_every_handle_shaped_text_and_nothing_else() {
    let short = &HEX[1..];
    let text = format!("é sec_{HEX} b sec_{HEX}sec_{HEX} sec_{short} sec_ é");

    assert_eq!(
        SecretHandle::mask_in(&text),
        format!("é <secret> b <secret><secret> sec_{short} sec_ é")
    );
    assert_eq!(SecretHandle::mask_in("no handle"), "no handle");
    let upper = format!("sec_{}", HEX.to_uppercase());
    assert_eq!(
        SecretHandle::mask_in(&upper),
        upper,
        "upper case is no handle"
    );
}

#[test]
fn secret_handle_never_prints_its_digits() {
    let handle = SecretHandle::parse(&format!("sec_{HEX}")).unwrap();
    assert_eq!(format!("{handle:?}"), "SecretHandle(<secret>)");
    assert_eq!(format!("{handle}"), "<secret>");
    let rejected = format!("sec_{}", HEX.to_uppercase());
    let message = SecretHandle::parse(&rejected).unwrap_err().to_string();
    assert!(!message.contains(&HEX[..8]) && !message.contains(&HEX[..8].to_uppercase()));
    let message = serde_json::from_str::<SecretHandle>(&format!("\"sec_{}\"", &HEX[1..]))
        .unwrap_err()
        .to_string();
    assert!(!message.contains(&HEX[..8]));
}

#[test]
fn secret_handle_from_bytes_and_serde_round_trip() {
    let handle = SecretHandle::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]);
    assert_eq!(handle.expose_id(), format!("sec_{HEX}"));
    let json = serde_json::to_string(&handle).unwrap();
    assert_eq!(json, format!("\"sec_{HEX}\""));
    let back: SecretHandle = serde_json::from_str(&json).unwrap();
    assert_eq!(back, handle);
    assert!(serde_json::from_str::<SecretHandle>("\"nope\"").is_err());
}

#[test]
fn secret_handle_schema_is_a_patterned_string() {
    let schema = SchemaGenerator::default().into_root_schema_for::<SecretHandle>();
    let json = serde_json::to_value(&schema).unwrap();
    assert_eq!(json["type"], "string");
    assert_eq!(json["pattern"], "^sec_[0-9a-f]{32}$");
}
