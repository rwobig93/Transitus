//! JavaScript values to and from the JSON the API speaks, and the opaque secret value.

use rquickjs::atom::PredefinedAtom;
use rquickjs::class::Trace;
use rquickjs::{CaughtError, Class, Ctx, Exception, JsLifetime, Object, Type, Value};
use serde_json::{Map, Number, Value as Json};
use transitus_core::logging::Secret;

use crate::api::ApiError;

/// Deeper params are refused rather than walked.
const MAX_DEPTH: usize = 64;
/// The only method a secret may be passed to, and the field it goes in.
const SECRET_METHOD: &str = "tabs.send_text";
const SECRET_FIELD: &str = "text";
const PLACEHOLDER: &str = "<secret>";

/// A vault secret inside a script: it prints as `<secret>`, has no fields, cannot be turned
/// into other text, and is accepted only as the `text` of `tabs.send_text`.
#[derive(Trace, JsLifetime)]
#[rquickjs::class(rename = "Secret")]
pub struct JsSecret {
    #[qjs(skip_trace)]
    secret: Secret<String>,
}

#[rquickjs::methods]
impl JsSecret {
    #[qjs(rename = "toString")]
    pub fn to_text(&self) -> &'static str {
        PLACEHOLDER
    }

    // Template strings and `String(secret)` print the placeholder; `secret + ""` and the like
    // fail, as concatenation does for a Lua secret.
    #[qjs(rename = PredefinedAtom::SymbolToPrimitive)]
    pub fn to_primitive<'js>(&self, ctx: Ctx<'js>, hint: String) -> rquickjs::Result<&'static str> {
        if hint == "string" {
            Ok(PLACEHOLDER)
        } else {
            Err(Exception::throw_type(
                &ctx,
                "a vault secret cannot be used as text, only passed as the text of tabs.send_text",
            ))
        }
    }
}

impl JsSecret {
    pub fn new(secret: Secret<String>) -> Self {
        Self { secret }
    }

    pub fn is_secret(value: &Value<'_>) -> bool {
        Class::<Self>::from_value(value).is_ok()
    }
}

/// The JSON params of `method` from a script's argument.
pub fn params<'js>(
    ctx: &Ctx<'js>,
    method: &str,
    value: Option<Value<'js>>,
) -> Result<Json, ApiError> {
    let value = value.unwrap_or_else(|| Value::new_undefined(ctx.clone()));
    if method == SECRET_METHOD
        && let Some(object) = value.as_object()
        && let Ok(text) = object.get::<_, Value>(SECRET_FIELD)
        && let Ok(secret) = Class::<JsSecret>::from_value(&text)
    {
        let mut map = Map::new();
        for prop in object.props::<String, Value>() {
            let (key, value) = prop.map_err(|err| read_error(ctx, err))?;
            if key != SECRET_FIELD && !value.is_undefined() {
                map.insert(key, to_json(ctx, &value, 1)?);
            }
        }
        let text = secret.borrow().secret.expose_secret().clone();
        map.insert(SECRET_FIELD.to_owned(), Json::String(text));
        return Ok(Json::Object(map));
    }
    to_json(ctx, &value, 0)
}

/// A JSON result as a JavaScript value: objects, arrays and null as JSON has them.
pub fn to_js<'js>(ctx: &Ctx<'js>, value: &Json) -> rquickjs::Result<Value<'js>> {
    ctx.json_parse(value.to_string())
}

fn to_json(ctx: &Ctx<'_>, value: &Value<'_>, depth: usize) -> Result<Json, ApiError> {
    if depth > MAX_DEPTH {
        return Err(ApiError::invalid("the params are nested too deeply"));
    }
    Ok(match value.type_of() {
        Type::Undefined | Type::Uninitialized | Type::Null => Json::Null,
        Type::Bool => Json::Bool(value.as_bool().unwrap_or_default()),
        Type::Int => Json::from(value.as_int().unwrap_or_default()),
        Type::Float => number_to_json(value.as_float().unwrap_or_default())?,
        Type::String => match value.as_string().map(|text| text.to_string()) {
            Some(Ok(text)) => Json::String(text),
            _ => return Err(ApiError::invalid("a string could not be read")),
        },
        Type::Array => {
            let array = value.as_array().ok_or_else(|| unsupported("array"))?;
            let mut items = Vec::with_capacity(array.len());
            for item in array.iter::<Value>() {
                let item = item.map_err(|err| read_error(ctx, err))?;
                items.push(to_json(ctx, &item, depth + 1)?);
            }
            Json::Array(items)
        }
        Type::Object => {
            let object = value.as_object().ok_or_else(|| unsupported("object"))?;
            if JsSecret::is_secret(value) {
                return Err(ApiError::invalid(format!(
                    "a vault secret can only be the `{SECRET_FIELD}` of {SECRET_METHOD}"
                )));
            }
            object_to_json(ctx, object, depth)?
        }
        other => return Err(unsupported(other.as_str())),
    })
}

fn object_to_json(ctx: &Ctx<'_>, object: &Object<'_>, depth: usize) -> Result<Json, ApiError> {
    let mut map = Map::new();
    for prop in object.props::<String, Value>() {
        let (key, value) = prop.map_err(|err| read_error(ctx, err))?;
        // As JSON does, leave out what is `undefined`.
        if !value.is_undefined() {
            map.insert(key, to_json(ctx, &value, depth + 1)?);
        }
    }
    Ok(Json::Object(map))
}

/// Whole numbers become JSON integers so ids and counts deserialize.
fn number_to_json(number: f64) -> Result<Json, ApiError> {
    const EXACT: f64 = 9_007_199_254_740_992.0;
    if number.fract() == 0.0 && number.abs() <= EXACT {
        #[allow(clippy::cast_possible_truncation, reason = "whole and within 2^53")]
        return Ok(Json::from(number as i64));
    }
    Number::from_f64(number)
        .map(Json::Number)
        .ok_or_else(|| ApiError::invalid("NaN and infinity cannot be passed to the API"))
}

fn unsupported(kind: &str) -> ApiError {
    ApiError::invalid(format!(
        "a value of type {kind} cannot be passed to the API"
    ))
}

fn read_error(ctx: &Ctx<'_>, err: rquickjs::Error) -> ApiError {
    ApiError::invalid(format!(
        "the params could not be read: {}",
        CaughtError::from_error(ctx, err)
    ))
}
