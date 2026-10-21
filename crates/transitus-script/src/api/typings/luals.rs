use super::{
    Arity, Body, EngineSurface, Lines, Object, ROOT, Ty, Typings, TypingsError, namespace_type,
    quote,
};

pub(super) fn render(typings: &Typings) -> Result<String, TypingsError> {
    let mut out = Lines::default();
    out.line("---@meta");
    out.line(format!("-- {}", typings.header()));
    for def in typings.defs.iter().chain(&typings.engine_defs) {
        out.blank();
        match &def.body {
            Body::Object(object) => class(&mut out, &def.name, def.doc.as_deref(), object),
            Body::Tagged(variants) => {
                let mut names = Vec::new();
                for variant in variants {
                    let name = format!("{}{}", def.name, variant.suffix);
                    class(&mut out, &name, variant.doc.as_deref(), &variant.object);
                    out.blank();
                    names.push(name);
                }
                doc(&mut out, def.doc.as_deref());
                out.line(format!("---@alias {} {}", def.name, names.join("|")));
            }
            Body::Alias(_) if !def.choices.is_empty() => {
                doc(&mut out, def.doc.as_deref());
                out.line(format!("---@alias {}", def.name));
                for choice in &def.choices {
                    out.line(format!(
                        "---| {}{}",
                        quote(&choice.value),
                        describe(choice.doc.as_deref())
                    ));
                }
            }
            Body::Alias(ty) => {
                doc(&mut out, def.doc.as_deref());
                out.line(format!("---@alias {} {}", def.name, expr(ty)));
            }
            Body::Handle => {
                doc(&mut out, def.doc.as_deref());
                out.line(format!("---@class {}", def.name));
            }
        }
    }
    out.blank();
    doc(&mut out, Some(EngineSurface::SECRET_DOC));
    out.line("---@class Secret");
    let namespaces = typings.surface_namespaces();
    for (namespace, methods) in &namespaces {
        out.blank();
        out.line(format!("---@class {}", namespace_type(namespace)));
        for method in methods {
            let params = match typings.params_arity(method)? {
                Arity::None => String::new(),
                Arity::Optional => format!("params?: {}", expr(&method.params)),
                Arity::Required => format!("params: {}", expr(&method.params)),
            };
            let result = match &method.result {
                Ty::Null => String::new(),
                other => format!(": {}", expr(other)),
            };
            out.line(format!(
                "---@field {} fun({params}){result}{}",
                method.function,
                describe(method.full_doc().as_deref())
            ));
        }
    }
    out.blank();
    out.line("--- The global `transitus` object scripts call.");
    out.line(format!("---@class {ROOT}"));
    out.line(format!(
        "---@field args table<string, string>{}",
        describe(Some(EngineSurface::ARGS_DOC))
    ));
    for (namespace, _) in &namespaces {
        out.line(format!(
            "---@field {namespace} {}",
            namespace_type(namespace)
        ));
    }
    out.blank();
    out.line(format!("---@type {ROOT}"));
    out.line("transitus = {}");
    out.blank();
    doc(&mut out, Some(EngineSurface::PRINT_DOC));
    out.line("---@param ... any");
    out.line("function print(...) end");
    Ok(out.finish())
}

fn class(out: &mut Lines, name: &str, text: Option<&str>, object: &Object) {
    doc(out, text);
    out.line(format!("---@class {name}"));
    for field in &object.fields {
        // Lua has no null distinct from absent, so an optional nullable field is just optional.
        let (ty, nullable) = field.ty.strip_null();
        let (marker, ty) = match (field.optional, nullable) {
            (true, _) => ("?", expr(&ty)),
            (false, true) => ("", format!("{}|nil", expr(&ty))),
            (false, false) => ("", expr(&ty)),
        };
        let ty = if field.accepts_secret {
            format!("{ty}|Secret")
        } else {
            ty
        };
        out.line(format!(
            "---@field {}{marker} {ty}{}",
            field.name,
            describe(field.doc.as_deref())
        ));
    }
    if object.open {
        out.line("---@field [string] any");
    }
}

fn doc(out: &mut Lines, text: Option<&str>) {
    if let Some(text) = text {
        out.line(format!("--- {text}"));
    }
}

fn describe(text: Option<&str>) -> String {
    text.map(|text| format!(" # {text}")).unwrap_or_default()
}

fn expr(ty: &Ty) -> String {
    match ty {
        Ty::Ref(name) => name.clone(),
        Ty::String => "string".to_owned(),
        Ty::Integer => "integer".to_owned(),
        Ty::Number => "number".to_owned(),
        Ty::Boolean => "boolean".to_owned(),
        Ty::Null => "nil".to_owned(),
        Ty::Literal(text) => quote(text),
        Ty::Array(item) => match item.as_ref() {
            Ty::Union(_) => format!("({})[]", expr(item)),
            _ => format!("{}[]", expr(item)),
        },
        Ty::Union(members) => members.iter().map(expr).collect::<Vec<_>>().join("|"),
        Ty::Map(value) => format!("table<string, {}>", expr(value)),
        Ty::Unknown => "any".to_owned(),
    }
}
