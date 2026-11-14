use super::{Body, Lines, Object, ROOT, Ty, Typings, TypingsError, namespace_type, quote};

/// Python keywords, which cannot be field or parameter names.
const KEYWORDS: [&str; 35] = [
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

/// The client wraps every handle a result holds in this `str` subclass.
const HANDLE_DOC: &str = "A secret the user typed, held by Transitus for this run only: a string that prints as `<secret>`; pass it as the `secret_input` handle of `tabs.run_command` or the `passphrase` of `export.write` and `import.apply`.";

pub(super) fn render(typings: &Typings) -> Result<String, TypingsError> {
    let mut out = Lines::default();
    out.line(format!("# {}", typings.header()));
    out.blank();
    out.line("import builtins");
    out.line("from typing import Any, Literal, NotRequired, TypeAlias, TypedDict");
    let handle = typings
        .defs
        .iter()
        .find(|def| matches!(def.body, Body::Handle));
    if let Some(handle) = handle {
        out.blank();
        comment(&mut out, Some(HANDLE_DOC));
        out.line(format!("from .handles import {}", handle.name));
    }
    for def in &typings.defs {
        if matches!(def.body, Body::Handle) {
            continue;
        }
        out.blank();
        match &def.body {
            Body::Object(object) if object.open => {
                comment(&mut out, def.doc.as_deref());
                out.line(format!("{}: TypeAlias = dict[str, Any]", def.name));
            }
            Body::Object(object) => class(&mut out, &def.name, def.doc.as_deref(), object)?,
            Body::Tagged(variants) => {
                let mut names = Vec::new();
                for variant in variants {
                    let name = format!("{}{}", def.name, variant.suffix);
                    class(&mut out, &name, variant.doc.as_deref(), &variant.object)?;
                    out.blank();
                    names.push(name);
                }
                comment(&mut out, def.doc.as_deref());
                out.line(format!("{}: TypeAlias = {}", def.name, names.join(" | ")));
            }
            Body::Alias(ty) => {
                comment(&mut out, def.doc.as_deref());
                out.line(format!("{}: TypeAlias = {}", def.name, expr(ty, "list")));
            }
            Body::Handle => {}
        }
    }
    let namespaces = typings.namespaces();
    for (namespace, methods) in &namespaces {
        out.blank();
        out.line(format!("class {}:", namespace_type(namespace)));
        for method in methods {
            let mut params = vec!["self".to_owned()];
            let fields = typings.params_fields(method)?;
            if !fields.is_empty() {
                params.push("*".to_owned());
            }
            for field in fields {
                identifier(&method.name, &field.name)?;
                // Inside these classes `list` is a method name, so the builtin is spelled out.
                let ty = expr(&field.ty, "builtins.list");
                let default = if field.optional { " = ..." } else { "" };
                params.push(format!("{}: {ty}{default}", field.name));
            }
            let result = match &method.result {
                Ty::Null => "None".to_owned(),
                other => expr(other, "builtins.list"),
            };
            out.line(format!(
                "\tdef {}({}) -> {result}:",
                method.function,
                params.join(", ")
            ));
            match &method.doc {
                Some(text) => out.line(format!("\t\t{}", docstring(text))),
                None => out.line("\t\t..."),
            }
        }
    }
    out.blank();
    out.line(format!("class {ROOT}:"));
    out.line("\t\"\"\"The client object scripts call; one attribute per namespace.\"\"\"");
    out.blank();
    for (namespace, _) in &namespaces {
        out.line(format!(
            "\t{}: {}",
            attribute(namespace),
            namespace_type(namespace)
        ));
    }
    Ok(out.finish())
}

/// A namespace as an attribute of the client: one named after a keyword (`import`) takes a
/// trailing underscore, which the client strips again.
fn attribute(namespace: &str) -> String {
    if KEYWORDS.contains(&namespace) {
        format!("{namespace}_")
    } else {
        namespace.to_owned()
    }
}

fn class(
    out: &mut Lines,
    name: &str,
    text: Option<&str>,
    object: &Object,
) -> Result<(), TypingsError> {
    out.line(format!("class {name}(TypedDict):"));
    if let Some(text) = text {
        out.line(format!("\t{}", docstring(text)));
        if !object.fields.is_empty() {
            out.blank();
        }
    } else if object.fields.is_empty() {
        out.line("\t...");
    }
    for field in &object.fields {
        identifier(name, &field.name)?;
        let ty = expr(&field.ty, "list");
        let ty = if field.optional {
            format!("NotRequired[{ty}]")
        } else {
            ty
        };
        out.line(format!("\t{}: {ty}", field.name));
        if let Some(text) = &field.doc {
            out.line(format!("\t{}", docstring(text)));
        }
    }
    Ok(())
}

fn identifier(at: &str, name: &str) -> Result<(), TypingsError> {
    if KEYWORDS.contains(&name) {
        return Err(TypingsError::new(
            at,
            format!("`{name}` is a Python keyword"),
        ));
    }
    Ok(())
}

fn comment(out: &mut Lines, text: Option<&str>) {
    if let Some(text) = text {
        out.line(format!("# {text}"));
    }
}

fn docstring(text: &str) -> String {
    format!(
        "\"\"\"{}\"\"\"",
        text.replace('\\', "\\\\").replace("\"\"\"", "\\\"\\\"\\\"")
    )
}

fn expr(ty: &Ty, list: &str) -> String {
    match ty {
        Ty::Ref(name) => name.clone(),
        Ty::String => "str".to_owned(),
        Ty::Integer => "int".to_owned(),
        Ty::Number => "float".to_owned(),
        Ty::Boolean => "bool".to_owned(),
        Ty::Null => "None".to_owned(),
        Ty::Literal(text) => format!("Literal[{}]", quote(text)),
        Ty::Array(item) => format!("{list}[{}]", expr(item, list)),
        Ty::Union(members) if members.iter().all(|m| matches!(m, Ty::Literal(_))) => {
            let values: Vec<String> = members
                .iter()
                .filter_map(|m| match m {
                    Ty::Literal(text) => Some(quote(text)),
                    _ => None,
                })
                .collect();
            format!("Literal[{}]", values.join(", "))
        }
        Ty::Union(members) => members
            .iter()
            .map(|m| expr(m, list))
            .collect::<Vec<_>>()
            .join(" | "),
        Ty::Map(value) => format!("dict[str, {}]", expr(value, list)),
        Ty::Unknown => "Any".to_owned(),
    }
}
