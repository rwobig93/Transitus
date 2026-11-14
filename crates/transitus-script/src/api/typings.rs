//! Editor typings generated from the [`ApiSchema`]: TypeScript `.d.ts` (JavaScript scripts),
//! LuaLS annotations (Lua scripts) and a Python `.pyi` stub (the `transitus` client package).
//! No existing generator covers all three (or LuaLS at all), so this reads the small subset of
//! JSON Schema the model produces into a [`Ty`] tree and renders it per language; any other
//! schema construct is an error, so a model change cannot silently produce wrong typings.
//!
//! Binding convention every adapter follows: a global `transitus` object with one namespace per
//! method prefix (`transitus.sessions.create(params)`), taking the params object (keyword
//! arguments in Python) and returning the result (a `Promise` in JavaScript).
//!
//! The TypeScript and LuaLS files also describe what the in-process engines add
//! ([`EngineSurface`]): gated operations in their own namespaces (or next to `vault.list`),
//! `transitus.args` and the output globals. Python scripts do not get these.
//!
//! A secret handle (the schema's `SecretHandle` string) is an opaque object in every language:
//! an engine class in TypeScript and LuaLS, and the `transitus.handles.SecretHandle` string
//! subclass in Python.

mod luals;
mod python;
mod typescript;

use serde_json::{Map, Value};

use super::engine_surface::{Capability, EngineSurface, FieldAdjust};
use super::schema::ApiSchema;
use super::version::ApiVersion;

/// Type name of the global object; its namespaces are `Transitus<Namespace>`.
const ROOT: &str = "Transitus";

/// The schema type each language renders as its own opaque secret handle.
const HANDLE: &str = "SecretHandle";

fn namespace_type(namespace: &str) -> String {
    format!("{ROOT}{}", pascal_case(namespace))
}

/// A schema construct the generator does not handle.
#[derive(Debug, thiserror::Error)]
#[error("unsupported schema at `{at}`: {reason}")]
pub struct TypingsError {
    at: String,
    reason: String,
}

impl TypingsError {
    fn new(at: &str, reason: impl Into<String>) -> Self {
        Self {
            at: at.to_owned(),
            reason: reason.into(),
        }
    }
}

/// One generated typings file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypingsTarget {
    TypeScript,
    LuaLs,
    Python,
}

impl TypingsTarget {
    pub const ALL: [Self; 3] = [Self::TypeScript, Self::LuaLs, Self::Python];

    /// File name under the crate's `typings/` directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::TypeScript => "api.d.ts",
            Self::LuaLs => "api.luals.lua",
            Self::Python => "api.pyi",
        }
    }
}

/// The API read from its schema, ready to render.
#[derive(Debug)]
pub struct Typings {
    version: ApiVersion,
    defs: Vec<Def>,
    methods: Vec<Method>,
    /// The types and operations only the Lua and JavaScript engines provide.
    engine_defs: Vec<Def>,
    engine_methods: Vec<Method>,
}

impl Typings {
    pub fn from_schema(schema: &ApiSchema) -> Result<Self, TypingsError> {
        let document = schema.document();
        let version = serde_json::from_value(document["x-api-version"].clone())
            .map_err(|err| TypingsError::new("x-api-version", err.to_string()))?;
        let mut defs = Def::parse_all(document)?;
        Def::inline_bases(&mut defs)?;
        for def in defs.iter_mut().filter(|def| def.name == HANDLE) {
            def.body = Body::Handle;
            def.doc = Some(EngineSurface::HANDLE_DOC.to_owned());
        }
        let methods = Method::parse_all(document)?;
        let engine = EngineSurface::schema();
        let engine_defs = Def::parse_all(&engine)?
            .into_iter()
            .filter(|def| !defs.iter().any(|known| known.name == def.name))
            .collect();
        let mut typings = Self {
            version,
            defs,
            methods,
            engine_defs,
            engine_methods: Method::parse_all(&engine)?,
        };
        typings.apply_field_overrides()?;
        for (namespace, _) in typings.surface_namespaces() {
            let name = namespace_type(namespace);
            if typings.def(&name).is_some() || typings.def(ROOT).is_some() {
                return Err(TypingsError::new(
                    namespace,
                    format!("`{name}` clashes with a type"),
                ));
            }
        }
        Ok(typings)
    }

    /// Applies [`EngineSurface::FIELD_OVERRIDES`]; one that names no field is an error, so a
    /// rename cannot silently drop it.
    fn apply_field_overrides(&mut self) -> Result<(), TypingsError> {
        for adjust in EngineSurface::FIELD_OVERRIDES {
            let field = self
                .defs
                .iter_mut()
                .chain(&mut self.engine_defs)
                .filter(|def| def.name == adjust.def)
                .find_map(|def| match &mut def.body {
                    Body::Object(object) => object
                        .fields
                        .iter_mut()
                        .find(|field| field.name == adjust.field),
                    _ => None,
                })
                .ok_or_else(|| {
                    TypingsError::new(adjust.def, format!("no field `{}` to adjust", adjust.field))
                })?;
            match adjust.adjust {
                FieldAdjust::AcceptsSecret => field.accepts_secret = true,
                FieldAdjust::AlwaysPresent => field.optional = false,
                FieldAdjust::AlsoText => {
                    field.ty = Ty::Union(vec![field.ty.clone(), Ty::String]);
                }
                FieldAdjust::ValuesAlsoHandle => {
                    let map = match &mut field.ty {
                        Ty::Union(members) => members.iter_mut().find_map(|member| match member {
                            Ty::Map(value) => Some(value),
                            _ => None,
                        }),
                        Ty::Map(value) => Some(value),
                        _ => None,
                    };
                    let Some(value) = map else {
                        return Err(TypingsError::new(
                            adjust.def,
                            format!("`{}` is not a map", adjust.field),
                        ));
                    };
                    **value = Ty::Union(vec![(**value).clone(), Ty::Ref(HANDLE.to_owned())]);
                }
            }
        }
        Ok(())
    }

    pub fn render(&self, target: TypingsTarget) -> Result<String, TypingsError> {
        match target {
            TypingsTarget::TypeScript => typescript::render(self),
            TypingsTarget::LuaLs => luals::render(self),
            TypingsTarget::Python => python::render(self),
        }
    }

    fn header(&self) -> String {
        format!(
            "Transitus automation API {} - generated from schema/{} by transitus-script; do not edit, run scripts/regenerate-api.sh.",
            self.version,
            self.version.schema_file_name()
        )
    }

    fn def(&self, name: &str) -> Option<&Def> {
        self.defs
            .iter()
            .chain(&self.engine_defs)
            .find(|def| def.name == name)
    }

    /// The fields of a method's params type; empty for a method without params.
    fn params_fields(&self, method: &Method) -> Result<&[Field], TypingsError> {
        let Ty::Ref(name) = &method.params else {
            return Err(TypingsError::new(&method.name, "params must name a type"));
        };
        match self.def(name).map(|def| &def.body) {
            Some(Body::Object(object)) if !object.open => Ok(&object.fields),
            _ => Err(TypingsError::new(
                &method.name,
                "params must be a closed object",
            )),
        }
    }

    /// How a method takes its params: not at all, optionally (every field is optional) or required.
    fn params_arity(&self, method: &Method) -> Result<Arity, TypingsError> {
        let fields = self.params_fields(method)?;
        Ok(if fields.is_empty() {
            Arity::None
        } else if fields.iter().all(|field| field.optional) {
            Arity::Optional
        } else {
            Arity::Required
        })
    }

    /// The API methods grouped by namespace, in first-seen order.
    fn namespaces(&self) -> Vec<(&str, Vec<&Method>)> {
        Self::group(&self.methods)
    }

    /// Like [`Typings::namespaces`], with the engine operations added to the end of their
    /// namespace (`vault.resolve` joins `vault.list`).
    fn surface_namespaces(&self) -> Vec<(&str, Vec<&Method>)> {
        Self::group(self.methods.iter().chain(&self.engine_methods))
    }

    fn group<'a>(methods: impl IntoIterator<Item = &'a Method>) -> Vec<(&'a str, Vec<&'a Method>)> {
        let mut groups: Vec<(&str, Vec<&Method>)> = Vec::new();
        for method in methods {
            match groups.iter_mut().find(|(ns, _)| *ns == method.namespace) {
                Some((_, methods)) => methods.push(method),
                None => groups.push((&method.namespace, vec![method])),
            }
        }
        groups
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arity {
    None,
    Optional,
    Required,
}

/// A named type from `$defs`.
#[derive(Debug)]
struct Def {
    name: String,
    doc: Option<String>,
    body: Body,
    /// The values of a string enum with their descriptions, when any value has one.
    choices: Vec<Choice>,
}

/// One value of a string enum.
#[derive(Debug)]
struct Choice {
    value: String,
    doc: Option<String>,
}

#[derive(Debug)]
enum Body {
    Object(Object),
    /// A union of objects told apart by a constant tag field (a Rust enum with data).
    Tagged(Vec<Variant>),
    Alias(Ty),
    /// The opaque secret handle, which each language renders as its own type.
    Handle,
}

#[derive(Debug)]
struct Variant {
    /// The tag value in PascalCase, used to name the variant where a language needs names.
    suffix: String,
    doc: Option<String>,
    object: Object,
    /// The struct whose fields sit next to the tag (an enum variant holding a struct); they are
    /// copied into `object` by [`Def::inline_bases`].
    base: Option<String>,
}

#[derive(Debug)]
struct Object {
    fields: Vec<Field>,
    /// Extra properties are allowed (the pass-through protocol settings).
    open: bool,
}

#[derive(Clone, Debug)]
struct Field {
    name: String,
    ty: Ty,
    optional: bool,
    doc: Option<String>,
    /// Typed `T | Secret` where the engines accept a vault secret (TypeScript and LuaLS only).
    accepts_secret: bool,
}

#[derive(Clone, Debug, PartialEq)]
enum Ty {
    Ref(String),
    String,
    Integer,
    Number,
    Boolean,
    Null,
    Literal(String),
    Array(Box<Ty>),
    Union(Vec<Ty>),
    Map(Box<Ty>),
    Unknown,
}

impl Ty {
    /// The type without `null`, and whether `null` was part of it.
    fn strip_null(&self) -> (Ty, bool) {
        match self {
            Ty::Union(members) if members.contains(&Ty::Null) => {
                let rest: Vec<Ty> = members
                    .iter()
                    .filter(|m| **m != Ty::Null)
                    .cloned()
                    .collect();
                let ty = match <[Ty; 1]>::try_from(rest) {
                    Ok([single]) => single,
                    Err(rest) => Ty::Union(rest),
                };
                (ty, true)
            }
            other => (other.clone(), false),
        }
    }
}

#[derive(Debug)]
struct Method {
    name: String,
    namespace: String,
    function: String,
    doc: Option<String>,
    params: Ty,
    result: Ty,
    /// The manifest grant an engine operation needs; none for the API methods.
    requires: Option<Capability>,
}

impl Method {
    fn parse_all(document: &Value) -> Result<Vec<Self>, TypingsError> {
        document["x-methods"]
            .as_array()
            .ok_or_else(|| TypingsError::new("x-methods", "missing"))?
            .iter()
            .map(Self::parse)
            .collect()
    }

    /// The description, with what an engine operation needs from the manifest.
    fn full_doc(&self) -> Option<String> {
        let Some(capability) = self.requires else {
            return self.doc.clone();
        };
        let needs = format!(
            "Needs a matching `{}` entry in the script's manifest; fails with `permission_denied` without one.",
            capability.manifest_key()
        );
        Some(match &self.doc {
            Some(doc) => format!("{doc} {needs}"),
            None => needs,
        })
    }

    fn parse(value: &Value) -> Result<Self, TypingsError> {
        let name = value["name"]
            .as_str()
            .ok_or_else(|| TypingsError::new("x-methods", "a method has no name"))?;
        let (namespace, function) = name
            .split_once('.')
            .ok_or_else(|| TypingsError::new(name, "method names are `namespace.function`"))?;
        let requires = match value["x-requires"].as_str() {
            None => None,
            Some(key) => Some(
                Capability::from_manifest_key(key)
                    .ok_or_else(|| TypingsError::new(name, format!("capability `{key}`")))?,
            ),
        };
        Ok(Self {
            name: name.to_owned(),
            namespace: namespace.to_owned(),
            function: function.to_owned(),
            doc: doc(value),
            params: Ty::parse(name, &value["params"])?,
            result: Ty::parse(name, &value["result"])?,
            requires,
        })
    }
}

/// `minItems`, `maxItems` and `uniqueItems` are accepted but not rendered: no target language
/// has a cheap fixed-length or duplicate-free array, so the typing is a plain array and the API
/// enforces the rest. `pattern` (only on [`HANDLE`]) is not rendered either: the handle is an
/// opaque type of its own in every language.
const KNOWN_KEYWORDS: [&str; 20] = [
    "minItems",
    "maxItems",
    "uniqueItems",
    "pattern",
    "$ref",
    "const",
    "enum",
    "oneOf",
    "anyOf",
    "type",
    "items",
    "properties",
    "required",
    "additionalProperties",
    "description",
    "format",
    "minimum",
    "maximum",
    "title",
    "default",
];

impl Def {
    fn parse_all(document: &Value) -> Result<Vec<Self>, TypingsError> {
        let mut defs = document["$defs"]
            .as_object()
            .ok_or_else(|| TypingsError::new("$defs", "missing"))?
            .clone();
        Self::hoist_variant_structs(&mut defs)?;
        defs.iter()
            .map(|(name, schema)| Self::parse(name, schema))
            .collect()
    }

    /// Moves a struct nested in a tagged variant's field (an adjacently tagged enum keeps its
    /// payload in one) into a `$defs` entry named after the union, the tag and the field, so
    /// no language needs an anonymous struct type.
    fn hoist_variant_structs(defs: &mut Map<String, Value>) -> Result<(), TypingsError> {
        let mut hoisted = Vec::new();
        for (name, schema) in defs.iter_mut() {
            let Some(variants) = schema.get_mut("oneOf").and_then(Value::as_array_mut) else {
                continue;
            };
            for variant in variants {
                let tag = variant
                    .get("properties")
                    .and_then(Value::as_object)
                    .and_then(|properties| {
                        properties
                            .values()
                            .find_map(|property| property.get("const")?.as_str())
                    })
                    .map(pascal_case);
                let (Some(tag), Some(properties)) = (
                    tag,
                    variant.get_mut("properties").and_then(Value::as_object_mut),
                ) else {
                    continue;
                };
                for (field, property) in properties.iter_mut() {
                    if property.get("properties").is_none() {
                        continue;
                    }
                    let hoisted_name = format!("{name}{tag}{}", pascal_case(field));
                    let reference =
                        serde_json::json!({ "$ref": format!("#/$defs/{hoisted_name}") });
                    hoisted.push((hoisted_name, std::mem::replace(property, reference)));
                }
            }
        }
        for (name, schema) in hoisted {
            if defs.insert(name.clone(), schema).is_some() {
                return Err(TypingsError::new(&name, "clashes with a type"));
            }
        }
        Ok(())
    }

    /// Copies the fields of each variant's base struct into the variant, after the tag, so a
    /// tagged union of structs reads as one object per variant in every language.
    fn inline_bases(defs: &mut [Self]) -> Result<(), TypingsError> {
        let structs: Vec<(String, Vec<Field>)> = defs
            .iter()
            .filter_map(|def| match &def.body {
                Body::Object(object) if !object.open => {
                    Some((def.name.clone(), object.fields.clone()))
                }
                _ => None,
            })
            .collect();
        for def in defs {
            let Body::Tagged(variants) = &mut def.body else {
                continue;
            };
            for variant in variants {
                let Some(base) = variant.base.take() else {
                    continue;
                };
                let (_, fields) =
                    structs
                        .iter()
                        .find(|(name, _)| *name == base)
                        .ok_or_else(|| {
                            TypingsError::new(&def.name, format!("`{base}` is not a closed struct"))
                        })?;
                if let Some(clash) = fields.iter().find(|field| {
                    variant
                        .object
                        .fields
                        .iter()
                        .any(|own| own.name == field.name)
                }) {
                    return Err(TypingsError::new(
                        &def.name,
                        format!("`{base}` has the tag field `{}`", clash.name),
                    ));
                }
                variant.object.fields.extend(fields.iter().cloned());
            }
        }
        Ok(())
    }

    fn parse(name: &str, schema: &Value) -> Result<Self, TypingsError> {
        check_keywords(name, schema)?;
        let doc = doc(schema);
        let body = if schema.get("properties").is_some() || is_empty_object(schema) {
            Body::Object(Object::parse(name, schema)?)
        } else if let Some(variants) = schema.get("oneOf").and_then(Value::as_array)
            && variants.iter().all(|v| v.get("properties").is_some())
        {
            Body::Tagged(
                variants
                    .iter()
                    .map(|variant| Variant::parse(name, variant))
                    .collect::<Result<_, _>>()?,
            )
        } else {
            Body::Alias(Ty::parse(name, schema)?)
        };
        Ok(Self {
            name: name.to_owned(),
            doc,
            body,
            choices: Choice::parse_all(schema),
        })
    }
}

impl Choice {
    /// The values of a `oneOf` made only of string constants, when any carries a description.
    fn parse_all(schema: &Value) -> Vec<Self> {
        let Some(branches) = schema.get("oneOf").and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut choices = Vec::new();
        for branch in branches {
            if let Some(value) = branch.get("const").and_then(Value::as_str) {
                choices.push(Self {
                    value: value.to_owned(),
                    doc: doc(branch),
                });
            } else if let Some(values) = branch.get("enum").and_then(Value::as_array) {
                let names = values.iter().filter_map(Value::as_str);
                choices.extend(names.map(|value| Self {
                    value: value.to_owned(),
                    doc: None,
                }));
            } else {
                return Vec::new();
            }
        }
        if choices.iter().any(|choice| choice.doc.is_some()) {
            choices
        } else {
            Vec::new()
        }
    }
}

impl Variant {
    fn parse(at: &str, schema: &Value) -> Result<Self, TypingsError> {
        let object = Object::parse(at, schema)?;
        let tag = object
            .fields
            .iter()
            .find_map(|field| match &field.ty {
                Ty::Literal(tag) => Some(tag.clone()),
                _ => None,
            })
            .ok_or_else(|| TypingsError::new(at, "a union variant has no constant tag field"))?;
        let base = match schema.get("$ref").and_then(Value::as_str) {
            None => None,
            Some(reference) => Some(
                reference
                    .strip_prefix("#/$defs/")
                    .ok_or_else(|| TypingsError::new(at, format!("external $ref `{reference}`")))?
                    .to_owned(),
            ),
        };
        Ok(Self {
            suffix: pascal_case(&tag),
            doc: doc(schema),
            object,
            base,
        })
    }
}

impl Object {
    fn parse(at: &str, schema: &Value) -> Result<Self, TypingsError> {
        check_keywords(at, schema)?;
        let required: Vec<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|names| names.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let empty = Map::new();
        let properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let fields = properties
            .iter()
            .map(|(name, property)| {
                let at = format!("{at}.{name}");
                Ok(Field {
                    name: name.clone(),
                    ty: Ty::parse(&at, property)?,
                    optional: !required.contains(&name.as_str()),
                    doc: doc(property),
                    accepts_secret: false,
                })
            })
            .collect::<Result<_, TypingsError>>()?;
        let open = match schema.get("additionalProperties") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            Some(_) => {
                return Err(TypingsError::new(
                    at,
                    "typed additionalProperties on a struct",
                ));
            }
        };
        Ok(Self { fields, open })
    }
}

impl Ty {
    fn parse(at: &str, schema: &Value) -> Result<Self, TypingsError> {
        if schema == &Value::Bool(true) {
            return Ok(Ty::Unknown);
        }
        check_keywords(at, schema)?;
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let name = reference
                .strip_prefix("#/$defs/")
                .ok_or_else(|| TypingsError::new(at, format!("external $ref `{reference}`")))?;
            return Ok(Ty::Ref(name.to_owned()));
        }
        if let Some(constant) = schema.get("const") {
            return literal(at, constant);
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            return union(
                values
                    .iter()
                    .map(|value| literal(at, value))
                    .collect::<Result<_, _>>()?,
            );
        }
        for keyword in ["oneOf", "anyOf"] {
            if let Some(members) = schema.get(keyword).and_then(Value::as_array) {
                return union(
                    members
                        .iter()
                        .map(|m| Ty::parse(at, m))
                        .collect::<Result<_, _>>()?,
                );
            }
        }
        match schema.get("type") {
            Some(Value::String(name)) => Ty::named(at, name, schema),
            Some(Value::Array(names)) => union(
                names
                    .iter()
                    .map(|name| Ty::named(at, name.as_str().unwrap_or_default(), schema))
                    .collect::<Result<_, _>>()?,
            ),
            None if schema.as_object().is_some_and(Map::is_empty) => Ok(Ty::Unknown),
            _ => Err(TypingsError::new(at, "no type")),
        }
    }

    fn named(at: &str, name: &str, schema: &Value) -> Result<Self, TypingsError> {
        Ok(match name {
            "string" => Ty::String,
            "integer" => Ty::Integer,
            "number" => Ty::Number,
            "boolean" => Ty::Boolean,
            "null" => Ty::Null,
            "array" => Ty::Array(Box::new(match schema.get("items") {
                Some(items) => Ty::parse(at, items)?,
                None => Ty::Unknown,
            })),
            "object" if schema.get("properties").is_none() => {
                Ty::Map(Box::new(match schema.get("additionalProperties") {
                    Some(Value::Bool(true)) | None => Ty::Unknown,
                    Some(items) => Ty::parse(at, items)?,
                }))
            }
            "object" => {
                return Err(TypingsError::new(
                    at,
                    "an inline struct needs a $defs entry",
                ));
            }
            other => return Err(TypingsError::new(at, format!("type `{other}`"))),
        })
    }
}

fn check_keywords(at: &str, schema: &Value) -> Result<(), TypingsError> {
    let object = schema
        .as_object()
        .ok_or_else(|| TypingsError::new(at, "a schema must be an object"))?;
    match object
        .keys()
        .find(|key| !KNOWN_KEYWORDS.contains(&key.as_str()))
    {
        Some(key) => Err(TypingsError::new(at, format!("keyword `{key}`"))),
        None => Ok(()),
    }
}

fn is_empty_object(schema: &Value) -> bool {
    schema.get("type") == Some(&Value::String("object".into()))
        && schema.get("additionalProperties") == Some(&Value::Bool(false))
}

fn literal(at: &str, value: &Value) -> Result<Ty, TypingsError> {
    match value {
        Value::String(text) => Ok(Ty::Literal(text.clone())),
        Value::Null => Ok(Ty::Null),
        other => Err(TypingsError::new(
            at,
            format!("non-string constant {other}"),
        )),
    }
}

fn union(members: Vec<Ty>) -> Result<Ty, TypingsError> {
    Ok(match <[Ty; 1]>::try_from(members) {
        Ok([single]) => single,
        Err(members) => Ty::Union(members),
    })
}

/// The description collapsed to one line.
fn doc(schema: &Value) -> Option<String> {
    schema
        .get("description")
        .and_then(Value::as_str)
        .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Accumulates generated lines.
#[derive(Default)]
struct Lines(String);

impl Lines {
    fn line(&mut self, text: impl AsRef<str>) {
        self.0.push_str(text.as_ref());
        self.0.push('\n');
    }

    fn blank(&mut self) {
        self.0.push('\n');
    }

    fn finish(self) -> String {
        self.0
    }
}

/// A double-quoted string literal, valid in TypeScript, Lua and Python alike.
fn quote(text: &str) -> String {
    Value::String(text.to_owned()).to_string()
}

fn pascal_case(text: &str) -> String {
    text.split('_')
        .map(|word| {
            let mut chars = word.chars();
            chars
                .next()
                .map(|first| first.to_ascii_uppercase().to_string() + chars.as_str())
                .unwrap_or_default()
        })
        .collect()
}

#[cfg(test)]
mod tests {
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
}
