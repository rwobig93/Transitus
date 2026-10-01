//! Lua values to and from the JSON the API speaks, and the opaque secret value.

use mlua::serde::SerializeOptions;
use mlua::{Lua, LuaSerdeExt, MetaMethod, Table, UserData, UserDataMethods, Value};
use serde_json::{Map, Number, Value as Json};
use transitus_core::logging::Secret;

use crate::api::ApiError;

/// Deeper params are refused rather than walked.
const MAX_DEPTH: usize = 64;
/// The only method a secret may be passed to, and the field it goes in.
const SECRET_METHOD: &str = "tabs.send_text";
const SECRET_FIELD: &str = "text";

/// A vault secret inside a script: it prints as `<secret>`, has no fields or methods, and is
/// accepted only as the `text` of `tabs.send_text`.
pub struct LuaSecret(pub Secret<String>);

impl UserData for LuaSecret {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, _, ()| Ok("<secret>"));
    }
}

/// The JSON params of `method` from a script's argument.
pub fn params(lua: &Lua, method: &str, value: Value) -> mlua::Result<Json> {
    if method == SECRET_METHOD
        && let Value::Table(table) = &value
        && let Value::UserData(text) = table.raw_get::<Value>(SECRET_FIELD)?
        && let Ok(secret) = text.borrow::<LuaSecret>()
    {
        let mut object = Map::new();
        for pair in table.pairs::<Value, Value>() {
            let (key, value) = pair?;
            let key = key_string(&key)?;
            if key != SECRET_FIELD {
                object.insert(key, to_json(lua, value, 1)?);
            }
        }
        object.insert(
            SECRET_FIELD.to_owned(),
            Json::String(secret.0.expose_secret().clone()),
        );
        return Ok(Json::Object(object));
    }
    to_json(lua, value, 0)
}

/// A JSON result as a Lua value: objects become tables, arrays tables that convert back to
/// arrays, null becomes nil.
pub fn to_lua(lua: &Lua, value: &Json) -> mlua::Result<Value> {
    lua.to_value_with(
        value,
        SerializeOptions::new()
            .serialize_none_to_null(false)
            .serialize_unit_to_null(false),
    )
}

fn to_json(lua: &Lua, value: Value, depth: usize) -> mlua::Result<Json> {
    if depth > MAX_DEPTH {
        return Err(invalid("the params are nested too deeply"));
    }
    Ok(match value {
        Value::Nil => Json::Null,
        Value::Boolean(flag) => Json::Bool(flag),
        Value::Integer(int) => Json::from(int),
        Value::Number(number) => number_to_json(number)?,
        Value::String(text) => Json::String((*text.to_str()?).to_owned()),
        Value::Table(table) => table_to_json(lua, &table, depth)?,
        Value::UserData(data) if data.is::<LuaSecret>() => {
            return Err(invalid(format!(
                "a vault secret can only be the `{SECRET_FIELD}` of {SECRET_METHOD}"
            )));
        }
        other => {
            return Err(invalid(format!(
                "a {} cannot be passed to the API",
                other.type_name()
            )));
        }
    })
}

/// Luau numbers are doubles: whole ones become JSON integers so ids and counts deserialize.
fn number_to_json(number: f64) -> mlua::Result<Json> {
    const EXACT: f64 = 9_007_199_254_740_992.0;
    if number.fract() == 0.0 && number.abs() <= EXACT {
        #[allow(clippy::cast_possible_truncation, reason = "whole and within 2^53")]
        return Ok(Json::from(number as i64));
    }
    Number::from_f64(number)
        .map(Json::Number)
        .ok_or_else(|| invalid("NaN and infinity cannot be passed to the API"))
}

fn table_to_json(lua: &Lua, table: &Table, depth: usize) -> mlua::Result<Json> {
    let pairs = table
        .pairs::<Value, Value>()
        .collect::<mlua::Result<Vec<_>>>()?;
    if pairs.is_empty() {
        let is_array = table.metatable() == Some(lua.array_metatable());
        return Ok(if is_array {
            Json::Array(Vec::new())
        } else {
            Json::Object(Map::new())
        });
    }
    let sequence = table
        .sequence_values::<Value>()
        .collect::<mlua::Result<Vec<_>>>()?;
    if sequence.len() == pairs.len() {
        return sequence
            .into_iter()
            .map(|item| to_json(lua, item, depth + 1))
            .collect::<mlua::Result<_>>()
            .map(Json::Array);
    }
    let mut object = Map::new();
    for (key, value) in pairs {
        object.insert(key_string(&key)?, to_json(lua, value, depth + 1)?);
    }
    Ok(Json::Object(object))
}

fn key_string(key: &Value) -> mlua::Result<String> {
    match key {
        Value::String(text) => Ok((*text.to_str()?).to_owned()),
        _ => Err(invalid(
            "a table passed to the API is either a list or has only string keys",
        )),
    }
}

fn invalid(message: impl Into<String>) -> mlua::Error {
    mlua::Error::external(ApiError::invalid(message))
}
