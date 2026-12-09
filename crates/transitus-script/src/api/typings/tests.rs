use super::*;

fn typings() -> Typings {
    Typings::from_schema(&ApiSchema::generate()).expect("supported schema")
}

#[test]
fn every_target_renders_every_method() {
    let typings = typings();

    for target in TypingsTarget::ALL {
        let text = typings.render(target).expect("render");
        for info in super::super::request::Request::METHODS {
            assert!(
                text.contains(info.function()),
                "{target:?} lacks {}",
                info.name
            );
        }
    }
}

#[test]
fn typescript_and_luals_describe_the_engine_operations_and_their_grants() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    for method in crate::host::System::METHODS
        .iter()
        .chain([&crate::host::RunContext::RESOLVE_SECRET])
    {
        let function = method.split_once('.').expect("namespaced").1;
        assert!(
            ts.contains(&format!("\t\t{function}(")),
            "ts lacks {method}"
        );
        assert!(
            lua.contains(&format!("---@field {function} fun(")),
            "lua lacks {method}"
        );
    }
    assert!(ts.contains("\tfs: {\n"), "{ts}");
    assert!(
        ts.contains("exec(params: ExecParams): Promise<ExecResult>;"),
        "{ts}"
    );
    assert!(ts.contains("export interface ExecParams {"), "{ts}");
    assert!(
        block(&ts, "export interface ExecResult {").contains("\tstatus: number | null;"),
        "{ts}"
    );
    assert!(
        block(&lua, "---@class ExecResult").contains("---@field status integer|nil"),
        "{lua}"
    );
    assert!(lua.contains("---@class TransitusFs"), "{lua}");
    assert!(
        lua.contains("---@field exec fun(params: ExecParams): ExecResult"),
        "{lua}"
    );
    for method in &typings.engine_methods {
        let key = method
            .requires
            .expect("engine operations are gated")
            .manifest_key();
        let needs = format!("Needs a matching `{key}` entry");
        assert!(ts.contains(&needs), "ts: {} is not documented", method.name);
        assert!(
            lua.contains(&needs),
            "lua: {} is not documented",
            method.name
        );
    }
}

#[test]
fn vault_resolve_joins_the_vault_namespace_and_returns_an_opaque_secret() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    let vault = ts.find("\tvault: {").expect("vault namespace");
    let resolve = ts.find("resolve(params: ResolveParams): Promise<Secret>;");
    assert!(resolve.is_some_and(|at| at > vault), "{ts}");
    assert_eq!(ts.matches("\tvault: {").count(), 1, "{ts}");
    assert!(ts.contains("export interface Secret {"), "{ts}");
    assert!(lua.contains("---@field resolve fun(params: ResolveParams): Secret"));
    assert!(lua.contains("---@class Secret"));
    assert!(ts.contains("\tid: VaultId;"), "{ts}");
    assert_eq!(ts.matches("export type VaultId =").count(), 1, "{ts}");
    assert!(
        ts.contains("export type CredentialChoice = \"none\" | VaultId;"),
        "{ts}"
    );
    assert!(
        ts.contains("kind: \"dynamic\"") && ts.contains("credential?: VaultId | null;"),
        "{ts}"
    );
    assert!(
        lua.contains("---@alias CredentialChoice \"none\"|VaultId"),
        "{lua}"
    );
    assert_eq!(lua.matches("---@alias VaultId ").count(), 1, "{lua}");
}

#[test]
fn args_and_the_output_globals_are_typed_for_the_engines_that_have_them() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    assert!(ts.contains("\targs: Record<string, string>;"), "{ts}");
    assert!(ts.contains("\tvar console: Console;"), "{ts}");
    for name in EngineSurface::CONSOLE {
        assert!(ts.contains(&format!("\t\t{name}(...values: unknown[]): void;")));
    }
    assert!(
        lua.contains("---@field args table<string, string>"),
        "{lua}"
    );
    assert!(lua.contains("function print(...) end"), "{lua}");
    assert!(!lua.contains("console"), "{lua}");
}

#[test]
fn python_stubs_do_not_get_the_engine_only_surface() {
    let typings = typings();

    let py = typings.render(TypingsTarget::Python).expect("py");
    for absent in ["ExecParams", "tcp_exchange", "def resolve(", "console"] {
        assert!(!py.contains(absent), "api.pyi mentions {absent}");
    }
    let secret = regex::Regex::new(r"\bSecret\b").expect("regex");
    assert!(
        !secret.is_match(&py),
        "api.pyi mentions the engine-only Secret"
    );
}

#[test]
fn a_namespace_named_after_a_python_keyword_gets_a_trailing_underscore_in_the_stubs() {
    let typings = typings();

    let py = typings.render(TypingsTarget::Python).expect("py");
    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");

    assert!(py.contains("\timport_: TransitusImport\n"), "{py}");
    assert!(!py.contains("\timport: "));
    assert!(py.contains("\texport: TransitusExport\n"));
    assert!(ts.contains("\timport: {"), "{ts}");
}

#[test]
fn an_unsupported_schema_keyword_is_an_error_not_a_guess() {
    let schema = serde_json::json!({ "type": "string", "minLength": 2 });

    let err = Ty::parse("X", &schema).expect_err("unsupported");

    assert!(err.to_string().contains("minLength"), "{err}");
}

#[test]
fn tagged_unions_name_their_variants_after_the_tag() {
    let typings = typings();

    let Some(Def {
        body: Body::Tagged(variants),
        ..
    }) = typings.def("TabState")
    else {
        panic!("TabState is not a tagged union");
    };
    let names: Vec<&str> = variants.iter().map(|v| v.suffix.as_str()).collect();
    assert_eq!(
        names,
        ["Connecting", "Connected", "Reconnecting", "Disconnected"]
    );
}

#[test]
fn a_tagged_union_of_structs_carries_each_structs_fields_after_the_tag() {
    let typings = typings();

    let Some(Def {
        body: Body::Tagged(variants),
        ..
    }) = typings.def("Profile")
    else {
        panic!("Profile is not a tagged union");
    };
    let keepalive = variants
        .iter()
        .find(|variant| variant.suffix == "Keepalive")
        .expect("keepalive variant");
    let fields: Vec<&str> = keepalive
        .object
        .fields
        .iter()
        .map(|field| field.name.as_str())
        .collect();
    assert_eq!(fields.first(), Some(&"kind"));
    for own in [
        "id",
        "name",
        "protocol_keepalive",
        "tcp_keepalive",
        "custom",
    ] {
        assert!(fields.contains(&own), "{own} is missing from {fields:?}");
    }
    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    assert!(ts.contains("{ kind: \"keepalive\"; custom?:"), "{ts}");
    assert!(
        ts.contains("kind: \"key_mapping\"; bindings: KeyBinding[]"),
        "{ts}"
    );
}

#[test]
fn a_struct_inside_a_tagged_variant_becomes_a_named_type() {
    let document = serde_json::json!({
        "$defs": {
            "Hop": {
                "oneOf": [
                    { "properties": {
                        "kind": { "const": "Direct", "type": "string" },
                        "value": { "type": "string" }
                    }, "required": ["kind", "value"], "type": "object" },
                    { "properties": {
                        "kind": { "const": "Via", "type": "string" },
                        "value": {
                            "description": "Where to go.",
                            "properties": { "host": { "type": "string" } },
                            "required": ["host"],
                            "type": "object"
                        }
                    }, "required": ["kind", "value"], "type": "object" }
                ]
            }
        }
    });

    let defs = Def::parse_all(&document).expect("supported");

    let names: Vec<&str> = defs.iter().map(|def| def.name.as_str()).collect();
    assert_eq!(names, ["Hop", "HopViaValue"]);
    let Body::Tagged(variants) = &defs[0].body else {
        panic!("Hop is not a tagged union");
    };
    assert_eq!(
        variants[1].object.fields[1].ty,
        Ty::Ref("HopViaValue".into())
    );
    assert_eq!(variants[0].object.fields[1].ty, Ty::String);
    assert!(matches!(&defs[1].body, Body::Object(object) if object.fields.len() == 1));
    assert_eq!(defs[1].doc.as_deref(), Some("Where to go."));
}

#[test]
fn a_hoisted_struct_may_not_take_the_name_of_an_existing_type() {
    let variant = serde_json::json!({
        "properties": {
            "kind": { "const": "Via", "type": "string" },
            "value": { "properties": { "host": { "type": "string" } }, "type": "object" }
        },
        "type": "object"
    });
    let document = serde_json::json!({
        "$defs": {
            "Hop": { "oneOf": [variant] },
            "HopViaValue": { "type": "string" }
        }
    });

    let err = Def::parse_all(&document).expect_err("clash");

    assert!(err.to_string().contains("HopViaValue"), "{err}");
}

#[test]
fn set_valued_fields_are_plain_arrays() {
    let schema = serde_json::json!({
        "type": "array", "items": { "type": "string" }, "uniqueItems": true
    });

    assert_eq!(
        Ty::parse("X", &schema).expect("supported"),
        Ty::Array(Box::new(Ty::String))
    );
}

#[test]
fn session_settings_are_typed_per_protocol_with_optional_markers_for_defaulted_fields() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    for shape in [
        // SSH: required connection fields; inheritable and defaulted settings optional.
        "{ protocol: \"Ssh\"; algorithm_profile?: string | null; auth_method?: SshAuthMethod | null;",
        "options?: SshSessionOptions;",
        "transfer_mode?: TransferMode | null; username?: string | null }",
        "\tdelegate_credentials?: boolean | null;",
        "\tforwards?: PortForwardSpec[] | null;",
        "{ allow_non_loopback_bind?: boolean; bind_addr?: string; bind_port?: number; kind: \"local\"; remote_host: string; remote_port: number }",
        "export interface InlineAlgorithms {",
        "export type TransferMode =\n\t/** SFTP only.",
        // Proxies: the user name and SOCKS version.
        "| { kind: \"Socks\"; value: ProxyRefSocksValue };",
        "\tusername?: string | null;",
        "\tversion?: SocksVersion;",
        "export type SocksVersion =\n\t| \"v5\"\n\t/** IPv4 targets only, a user id but no password. */\n\t| \"v4\"\n",
        // RDP: security, monitor choice and the read-only drive share.
        "security?: RdpSecurity | null }",
        "scale_percent?: RdpScale | null;",
        "drive?: RdpDriveShareChoice | null;",
        "export type RdpSecurity =\n\t/** Network Level Authentication",
        "export interface RdpMonitorChoice {",
        "\tleft_out?: string[];",
        "\tread_only?: boolean;",
        // VNC and the other protocols.
        "{ protocol: \"Vnc\"; action_bar?: boolean | null; allow_cleartext_credential?: boolean | null; connect_attempts?: number | null; connect_timeout_secs?: number | null; credential?: CredentialChoice | null; display?: VncDisplayOverrides;",
        "\tview_only?: boolean | null;",
        "export type VncSecurityPreference =",
        "{ protocol: \"Serial\"; baud_rate?: number | null;",
        "{ protocol: \"Telnet\";",
        "terminal_type?: string | null }",
    ] {
        assert!(ts.contains(shape), "typescript lacks `{shape}`");
    }
    assert!(!ts.contains("interface ProtocolConfig"), "{ts}");

    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    assert!(lua.contains("---@class ProtocolConfigRdp\n---@field protocol \"Rdp\""));
    assert!(lua.contains("---@field read_only? boolean"), "{lua}");
    assert!(lua.contains("---@field version? SocksVersion"), "{lua}");

    let py = typings.render(TypingsTarget::Python).expect("py");
    assert!(py.contains("class ProtocolConfigSsh(TypedDict):"), "{py}");
    assert!(
        py.contains("\tdelegate_credentials: NotRequired[bool | None]"),
        "{py}"
    );
    assert!(py.contains("\thost: str\n"), "{py}");
    assert!(
        py.contains("ProxyRef: TypeAlias = ProxyRefSession | ProxyRefHttp | ProxyRefSocks"),
        "{py}"
    );
}

#[test]
fn the_wait_for_timeout_is_a_required_parameter_in_every_language() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    let py = typings.render(TypingsTarget::Python).expect("py");
    assert!(ts.contains("\ttimeout_ms: number;"), "{ts}");
    assert!(lua.contains("---@field timeout_ms integer"), "{lua}");
    assert!(
        py.contains("timeout_ms: int,") || py.contains("timeout_ms: int)"),
        "{py}"
    );
}

#[test]
fn run_command_is_typed_with_a_required_timeout_in_every_language() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    let py = typings.render(TypingsTarget::Python).expect("py");
    assert!(
        ts.contains("\t\trun_command(params: RunCommandRequest): Promise<CommandOutput>;"),
        "{ts}"
    );
    assert!(
        block(&ts, "export interface RunCommandRequest {").contains("\ttimeout_ms: number;"),
        "{ts}"
    );
    assert!(
        lua.contains("---@field run_command fun(params: RunCommandRequest): CommandOutput"),
        "{lua}"
    );
    assert!(
        block(&lua, "---@class RunCommandRequest").contains("---@field timeout_ms integer #"),
        "{lua}"
    );
    assert!(py.contains("\tdef run_command(self, *,"), "{py}");
    assert!(py.contains("timeout_ms: int"), "{py}");
    assert!(py.contains(") -> CommandOutput:"), "{py}");
}

#[test]
fn the_ui_namespace_and_the_form_value_union_are_typed_in_every_language() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    let py = typings.render(TypingsTarget::Python).expect("py");
    assert!(ts.contains("\tui: {"), "{ts}");
    assert!(
        ts.contains("export type FormValue = boolean | number | string | string[];"),
        "{ts}"
    );
    assert!(lua.contains("---@class TransitusUi"), "{lua}");
    assert!(
        lua.contains("---@alias FormValue boolean|integer|number|string|string[]"),
        "{lua}"
    );
    assert!(py.contains("class TransitusUi:"), "{py}");
    assert!(
        py.contains("FormValue: TypeAlias = bool | int | float | str | list[str]"),
        "{py}"
    );
}

/// The text from `start` to the next blank line: one generated interface or class.
fn block<'a>(text: &'a str, start: &str) -> &'a str {
    let from = text.find(start).unwrap_or_else(|| panic!("no `{start}`"));
    let rest = &text[from..];
    &rest[..rest.find("\n\n").unwrap_or(rest.len())]
}

#[test]
fn send_text_accepts_a_secret_in_the_engine_typings_only() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    let py = typings.render(TypingsTarget::Python).expect("py");
    assert!(
        block(&ts, "export interface SendTextRequest {").contains("\ttext: string | Secret;"),
        "{ts}"
    );
    assert!(
        block(&lua, "---@class SendTextRequest").contains("---@field text string|Secret"),
        "{lua}"
    );
    assert!(py.contains("text: str)"), "{py}");
    assert!(
        regex::Regex::new(r"\| Secret\b")
            .expect("regex")
            .find_iter(&ts)
            .count()
            == 1,
        "no other field takes a Secret"
    );
}

#[test]
fn a_field_override_that_names_nothing_is_an_error() {
    let mut typings = typings();
    typings.defs.clear();
    typings.engine_defs.clear();

    let err = typings
        .apply_field_overrides()
        .expect_err("nothing to adjust");

    assert!(err.to_string().contains("no field"), "{err}");
}

#[test]
fn tagged_variants_keep_their_descriptions_in_schema_order() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    let target = block(&ts, "export type BroadcastTarget =");
    let lines: Vec<&str> = target.lines().skip(1).collect();
    assert_eq!(
        lines,
        [
            "\t/** The active tab of the focused tile. */",
            "\t| { kind: \"current_tab\" }",
            "\t/** Every session tab of the focused window. */",
            "\t| { kind: \"all_tabs_in_window\" }",
            "\t/** The tab showing in each tile. */",
            "\t| { kind: \"all_tiles_in_view\" }",
            "\t/** These tabs. */",
            "\t| { kind: \"tabs\"; tabs: TabId[] }",
            "\t/** The tabs of a saved broadcast group's sessions. */",
            "\t| { group: BroadcastGroupId; kind: \"group\" };",
        ]
    );
    let classes: Vec<&str> = lua
        .lines()
        .filter(|line| line.starts_with("---@class BroadcastTarget"))
        .collect();
    assert_eq!(
        classes,
        [
            "---@class BroadcastTargetCurrentTab",
            "---@class BroadcastTargetAllTabsInWindow",
            "---@class BroadcastTargetAllTilesInView",
            "---@class BroadcastTargetTabs",
            "---@class BroadcastTargetGroup",
        ]
    );
}

#[test]
fn string_enum_values_keep_their_descriptions_in_schema_order() {
    let typings = typings();

    let ts = typings.render(TypingsTarget::TypeScript).expect("ts");
    let lua = typings.render(TypingsTarget::LuaLs).expect("lua");
    assert!(
        block(&ts, "export type TabKind =").contains(
            "\t/** SSH, Telnet, serial or local shell terminal. */\n\t| \"terminal\"\n\t/** RDP or VNC desktop;"
        ),
        "{ts}"
    );
    let scale = block(&lua, "---@alias VncScaleMode");
    let values: Vec<&str> = scale.lines().skip(1).collect();
    assert_eq!(
        values,
        [
            "---| \"Fit\"",
            "---| \"Smart\" # Blur-free whole factors, falling back to fit.",
            "---| \"Actual\" # One remote pixel per screen pixel.",
        ]
    );
    assert!(
        ts.contains("export type SshAuthMethod = \"Password\""),
        "an enum without descriptions stays on one line"
    );
}
