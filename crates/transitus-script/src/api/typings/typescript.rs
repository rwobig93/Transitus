use super::{
    Arity, Body, EngineSurface, Field, Lines, Object, ROOT, Ty, Typings, TypingsError, quote,
};

/// Unions with more members than this get one member per line.
const LONG_UNION: usize = 4;

pub(super) fn render(typings: &Typings) -> Result<String, TypingsError> {
    let mut out = Lines::default();
    out.line(format!("// {}", typings.header()));
    for def in typings.defs.iter().chain(&typings.engine_defs) {
        out.blank();
        doc(&mut out, "", def.doc.as_deref());
        match &def.body {
            Body::Object(object) => {
                out.line(format!("export interface {} {{", def.name));
                fields(&mut out, object);
                out.line("}");
            }
            Body::Tagged(variants) => {
                out.line(format!("export type {} =", def.name));
                let last = variants.len().saturating_sub(1);
                for (index, variant) in variants.iter().enumerate() {
                    let end = if index == last { ";" } else { "" };
                    doc(&mut out, "\t", variant.doc.as_deref());
                    out.line(format!("\t| {}{end}", inline(&variant.object)));
                }
            }
            Body::Alias(_) if !def.choices.is_empty() => {
                out.line(format!("export type {} =", def.name));
                let last = def.choices.len() - 1;
                for (index, choice) in def.choices.iter().enumerate() {
                    let end = if index == last { ";" } else { "" };
                    doc(&mut out, "\t", choice.doc.as_deref());
                    out.line(format!("\t| {}{end}", quote(&choice.value)));
                }
            }
            Body::Alias(Ty::Union(members)) if union_members(members).len() > LONG_UNION => {
                out.line(format!("export type {} =", def.name));
                let members = union_members(members);
                let last = members.len() - 1;
                for (index, member) in members.iter().enumerate() {
                    let end = if index == last { ";" } else { "" };
                    out.line(format!("\t| {member}{end}"));
                }
            }
            Body::Alias(ty) => out.line(format!("export type {} = {};", def.name, expr(ty))),
            Body::Handle => {
                out.line(format!("export interface {} {{", def.name));
                out.line("\ttoString(): \"<secret>\";");
                out.line("\ttoJSON(): \"<secret>\";");
                out.line("}");
            }
        }
    }
    out.blank();
    doc(&mut out, "", Some(EngineSurface::SECRET_DOC));
    out.line("export interface Secret {");
    out.line("\ttoString(): \"<secret>\";");
    out.line("}");
    out.blank();
    out.line("/** The global `transitus` object scripts call; every method returns a Promise. */");
    out.line(format!("export interface {ROOT} {{"));
    doc(&mut out, "\t", Some(EngineSurface::ARGS_DOC));
    out.line("\targs: Record<string, string>;");
    for (namespace, methods) in typings.surface_namespaces() {
        out.line(format!("\t{namespace}: {{"));
        for method in methods {
            doc(&mut out, "\t\t", method.full_doc().as_deref());
            let params = match typings.params_arity(method)? {
                Arity::None => String::new(),
                Arity::Optional => format!("params?: {}", expr(&method.params)),
                Arity::Required => format!("params: {}", expr(&method.params)),
            };
            let result = match &method.result {
                Ty::Null => "void".to_owned(),
                other => expr(other),
            };
            out.line(format!(
                "\t\t{}({params}): Promise<{result}>;",
                method.function
            ));
        }
        out.line("\t};");
    }
    out.line("}");
    out.blank();
    out.line("declare global {");
    out.line(format!("\tconst transitus: {ROOT};"));
    out.blank();
    out.line(
        "\t// Merges with the Console type of the DOM or Node libraries when a project has one.",
    );
    out.line("\tinterface Console {");
    for name in EngineSurface::CONSOLE {
        doc(&mut out, "\t\t", Some(EngineSurface::CONSOLE_DOC));
        out.line(format!("\t\t{name}(...values: unknown[]): void;"));
    }
    out.line("\t}");
    out.line("\tvar console: Console;");
    out.line("}");
    Ok(out.finish())
}

fn fields(out: &mut Lines, object: &Object) {
    for field in &object.fields {
        doc(out, "\t", field.doc.as_deref());
        out.line(format!("\t{};", member(field)));
    }
    if object.open {
        out.line("\t[key: string]: unknown;");
    }
}

fn inline(object: &Object) -> String {
    let mut members: Vec<String> = object.fields.iter().map(member).collect();
    if object.open {
        members.push("[key: string]: unknown".to_owned());
    }
    format!("{{ {} }}", members.join("; "))
}

fn member(field: &Field) -> String {
    let optional = if field.optional { "?" } else { "" };
    let secret = if field.accepts_secret {
        " | Secret"
    } else {
        ""
    };
    format!("{}{optional}: {}{secret}", field.name, expr(&field.ty))
}

fn doc(out: &mut Lines, indent: &str, text: Option<&str>) {
    if let Some(text) = text {
        out.line(format!("{indent}/** {} */", text.replace("*/", "*\\/")));
    }
}

fn expr(ty: &Ty) -> String {
    match ty {
        Ty::Ref(name) => name.clone(),
        Ty::String => "string".to_owned(),
        Ty::Integer | Ty::Number => "number".to_owned(),
        Ty::Boolean => "boolean".to_owned(),
        Ty::Null => "null".to_owned(),
        Ty::Literal(text) => quote(text),
        Ty::Array(item) => match item.as_ref() {
            Ty::Union(_) => format!("({})[]", expr(item)),
            _ => format!("{}[]", expr(item)),
        },
        Ty::Union(members) => union_members(members).join(" | "),
        Ty::Map(value) => format!("Record<string, {}>", expr(value)),
        Ty::Unknown => "unknown".to_owned(),
    }
}

/// The members of a union as TypeScript prints them, each once: `integer` and `number` are
/// both `number`.
fn union_members(members: &[Ty]) -> Vec<String> {
    let mut printed: Vec<String> = Vec::with_capacity(members.len());
    for member in members.iter().map(expr) {
        if !printed.contains(&member) {
            printed.push(member);
        }
    }
    printed
}
