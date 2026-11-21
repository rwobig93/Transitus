//! The wire format: JSON-RPC 2.0, one JSON object per line (UTF-8, `\n`-terminated; JSON text
//! never contains a raw newline), no batches. Error codes and the shared [`ErrorKind`] every
//! error carries in `error.data.kind`.

use std::io;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

use crate::api::{ApiError, ErrorKind};

/// Authenticates the connection: params `{"token": "..."}`, result `{"scopes": [...]}`. Must be
/// the first request; anything else first, or a wrong token, closes the connection.
pub const AUTHENTICATE: &str = "rpc.authenticate";
/// Instead of [`AUTHENTICATE`]: makes the connection an owner one without a token when the
/// connecting process may take owner rights (`RpcServer::with_owner_handoff`); no params,
/// result `{"scopes": [...]}`. A process that may not is refused and the connection closed.
pub const OWNER_HANDOFF: &str = "rpc.owner_handoff";
/// Owner only: params `{"scopes": [...], "ttl_secs": n}` and optionally `"label"` (the script's
/// name, plain text of up to 120 characters), `"attended"` (default true) and `"run"` (32 hex
/// digits, generated when absent) that every call of the token is made as, and `"tab"` (the tab
/// id the run is bound to; without it the run is bound to no tab unless `scopes` holds
/// `tabs:any`), kept on the server side, never in the token text; result
/// `{"id": "...", "token": "...", "expires_in_secs": n}`.
pub const ISSUE_TOKEN: &str = "rpc.issue_token";
/// Owner only: params `{"id": "..."}`.
pub const REVOKE_TOKEN: &str = "rpc.revoke_token";
/// Owner only: params `{"label": "...", "attended": bool}` and optionally `"run"` and either
/// `"tab"` (the tab id the run is bound to) or `"any_tab": true` (its manifest holds
/// `tabs:any`); without either the run is bound to no tab. `"local_shells": true` lets it reach
/// local shells (its manifest holds `tabs:local`); without it no call reaches one. The later
/// calls of this connection are made as that caller (a script run, attended or not) instead of
/// the nameless, attended, unrestricted one every connection starts as. A scoped token cannot
/// change its origin.
pub const SET_ORIGIN: &str = "rpc.set_origin";

const VERSION: &str = "2.0";

/// Every error code the server sends: the JSON-RPC 2.0 standard codes, then one per
/// [`ErrorKind`] and the server's own conditions in the implementation-defined range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcErrorCode {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    /// No, a wrong, an expired or a revoked token; the connection is closed.
    Unauthorized,
    PermissionDenied,
    NotFound,
    Timeout,
    Cancelled,
    ResourceLimit,
    Unavailable,
    Storage,
    Script,
    /// The connection exceeded its request rate; it stays open.
    RateLimited,
    /// The request line exceeded the size limit; the connection is closed.
    RequestTooLarge,
    /// The server is at its connection limit; the connection is closed.
    ServerBusy,
    TabNotBound,
    TabOutOfScope,
    TabGone,
    TabBusy,
}

impl RpcErrorCode {
    const ALL: [RpcErrorCode; 21] = [
        Self::ParseError,
        Self::InvalidRequest,
        Self::MethodNotFound,
        Self::InvalidParams,
        Self::InternalError,
        Self::Unauthorized,
        Self::PermissionDenied,
        Self::NotFound,
        Self::Timeout,
        Self::Cancelled,
        Self::ResourceLimit,
        Self::Unavailable,
        Self::Storage,
        Self::Script,
        Self::RateLimited,
        Self::RequestTooLarge,
        Self::ServerBusy,
        Self::TabNotBound,
        Self::TabOutOfScope,
        Self::TabGone,
        Self::TabBusy,
    ];

    pub const fn code(self) -> i64 {
        match self {
            Self::ParseError => -32700,
            Self::InvalidRequest => -32600,
            Self::MethodNotFound => -32601,
            Self::InvalidParams => -32602,
            Self::InternalError => -32603,
            Self::Unauthorized => -32001,
            Self::PermissionDenied => -32002,
            Self::NotFound => -32003,
            Self::Timeout => -32004,
            Self::Cancelled => -32005,
            Self::ResourceLimit => -32006,
            Self::Unavailable => -32007,
            Self::Storage => -32008,
            Self::Script => -32009,
            Self::RateLimited => -32010,
            Self::RequestTooLarge => -32011,
            Self::ServerBusy => -32012,
            Self::TabNotBound => -32013,
            Self::TabOutOfScope => -32014,
            Self::TabGone => -32015,
            Self::TabBusy => -32016,
        }
    }

    pub fn from_code(code: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.code() == code)
    }

    /// The code an API error is sent with.
    pub fn for_kind(kind: ErrorKind) -> Self {
        match kind {
            ErrorKind::InvalidRequest => Self::InvalidParams,
            ErrorKind::UnknownMethod => Self::MethodNotFound,
            ErrorKind::NotFound => Self::NotFound,
            ErrorKind::PermissionDenied => Self::PermissionDenied,
            ErrorKind::Timeout => Self::Timeout,
            ErrorKind::Cancelled => Self::Cancelled,
            ErrorKind::ResourceLimit => Self::ResourceLimit,
            ErrorKind::Unavailable => Self::Unavailable,
            ErrorKind::Storage => Self::Storage,
            ErrorKind::Script => Self::Script,
            ErrorKind::TabNotBound => Self::TabNotBound,
            ErrorKind::TabOutOfScope => Self::TabOutOfScope,
            ErrorKind::TabGone => Self::TabGone,
            ErrorKind::TabBusy => Self::TabBusy,
        }
    }

    /// The shared kind reported with this code, so clients (and the `ScriptError`) branch on
    /// one set of kinds whatever the transport.
    pub fn kind(self) -> ErrorKind {
        match self {
            Self::ParseError | Self::InvalidRequest | Self::InvalidParams => {
                ErrorKind::InvalidRequest
            }
            Self::RequestTooLarge => ErrorKind::InvalidRequest,
            Self::MethodNotFound => ErrorKind::UnknownMethod,
            Self::Unauthorized | Self::PermissionDenied => ErrorKind::PermissionDenied,
            Self::NotFound => ErrorKind::NotFound,
            Self::Timeout => ErrorKind::Timeout,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::ResourceLimit | Self::RateLimited => ErrorKind::ResourceLimit,
            Self::InternalError | Self::Unavailable | Self::ServerBusy => ErrorKind::Unavailable,
            Self::Storage => ErrorKind::Storage,
            Self::Script => ErrorKind::Script,
            Self::TabNotBound => ErrorKind::TabNotBound,
            Self::TabOutOfScope => ErrorKind::TabOutOfScope,
            Self::TabGone => ErrorKind::TabGone,
            Self::TabBusy => ErrorKind::TabBusy,
        }
    }
}

/// A JSON-RPC error object as sent on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message} (code {code})")]
pub struct RpcFault {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<FaultData>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultData {
    pub kind: ErrorKind,
}

impl RpcFault {
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: code.code(),
            message: message.into(),
            data: Some(FaultData { kind: code.kind() }),
        }
    }

    pub fn error_code(&self) -> Option<RpcErrorCode> {
        RpcErrorCode::from_code(self.code)
    }

    pub fn kind(&self) -> Option<ErrorKind> {
        self.data.as_ref().map(|data| data.kind)
    }
}

impl From<ApiError> for RpcFault {
    fn from(err: ApiError) -> Self {
        Self::new(RpcErrorCode::for_kind(err.kind), err.message)
    }
}

/// A well-formed request. `id` is `None` for a notification, which gets no response.
#[derive(Debug)]
pub(crate) struct Incoming {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

/// Parses one request line; on failure returns the id to answer with (`null` when it could not
/// be read) and the fault.
pub(crate) fn parse(line: &[u8]) -> Result<Incoming, (Value, RpcFault)> {
    let invalid = |id: Value, why: &str| (id, RpcFault::new(RpcErrorCode::InvalidRequest, why));
    let value: Value = serde_json::from_slice(line).map_err(|_| {
        (
            Value::Null,
            RpcFault::new(RpcErrorCode::ParseError, "the request is not valid JSON"),
        )
    })?;
    let Value::Object(mut object) = value else {
        let why = if value.is_array() {
            "batch requests are not supported"
        } else {
            "the request must be a JSON object"
        };
        return Err(invalid(Value::Null, why));
    };
    let id = match object.remove("id") {
        None => None,
        Some(id @ (Value::Null | Value::String(_) | Value::Number(_))) => Some(id),
        Some(_) => return Err(invalid(Value::Null, "id must be a string, number or null")),
    };
    let answer_id = id.clone().unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some(VERSION) {
        return Err(invalid(answer_id, "jsonrpc must be \"2.0\""));
    }
    let Some(Value::String(method)) = object.remove("method") else {
        return Err(invalid(answer_id, "method must be a string"));
    };
    let params = match object.remove("params") {
        None => Value::Null,
        Some(params @ (Value::Object(_) | Value::Array(_) | Value::Null)) => params,
        Some(_) => return Err(invalid(answer_id, "params must be an object or array")),
    };
    Ok(Incoming { id, method, params })
}

pub(crate) fn request(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": VERSION, "id": id, "method": method, "params": params })
}

pub(crate) fn response(id: Value, outcome: Result<Value, RpcFault>) -> Value {
    match outcome {
        Ok(result) => json!({ "jsonrpc": VERSION, "id": id, "result": result }),
        Err(fault) => json!({ "jsonrpc": VERSION, "id": id, "error": fault }),
    }
}

/// One read from a line-framed stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    /// Wiped on drop: the line may carry the bearer token (`rpc.authenticate`).
    Line(Zeroizing<Vec<u8>>),
    /// More than the limit arrived without a newline; the rest is left unread.
    TooLarge,
    Closed,
}

/// The bytes of one frame. It grows by copying into a larger buffer and wiping the old one, so
/// a reallocation never leaves an earlier copy of the line in freed memory.
struct FrameBuf {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
    #[cfg(test)]
    retired: Vec<Zeroizing<Vec<u8>>>,
}

impl FrameBuf {
    /// A request is usually far smaller than the limit, so start small and double.
    const INITIAL_CAPACITY: usize = 4096;

    fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(limit.min(Self::INITIAL_CAPACITY))),
            limit,
            #[cfg(test)]
            retired: Vec::new(),
        }
    }

    /// Appends one line (or the limit's worth of it) from `reader`; returns the bytes read.
    async fn read_line<R>(&mut self, reader: &mut R) -> io::Result<usize>
    where
        R: AsyncBufRead + Unpin,
    {
        let mut total = 0;
        while self.bytes.len() < self.limit {
            let available = reader.fill_buf().await?;
            let room = self.limit - self.bytes.len();
            let window = &available[..available.len().min(room)];
            let end = window.iter().position(|&byte| byte == b'\n');
            let taken = end.map_or(window.len(), |at| at + 1);
            if taken == 0 {
                break;
            }
            self.push(&window[..taken]);
            reader.consume(taken);
            total += taken;
            if end.is_some() {
                break;
            }
        }
        Ok(total)
    }

    fn push(&mut self, chunk: &[u8]) {
        let needed = self.bytes.len() + chunk.len();
        if needed > self.bytes.capacity() {
            let capacity = (self.bytes.capacity() * 2).max(needed).min(self.limit);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.bytes);
            let mut old = std::mem::replace(&mut self.bytes, grown);
            old.as_mut_slice().zeroize();
            #[cfg(test)]
            self.retired.push(old);
        }
        self.bytes.extend_from_slice(chunk);
    }
}

/// Reads one line of at most `max` bytes (not counting the newline) without buffering more
/// than `max + 1` bytes of it.
pub(crate) async fn read_frame<R>(reader: &mut R, max: usize) -> io::Result<Frame>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = FrameBuf::new(max.saturating_add(1));
    if line.read_line(reader).await? == 0 {
        return Ok(Frame::Closed);
    }
    let mut bytes = line.bytes;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    } else if bytes.len() > max {
        return Ok(Frame::TooLarge);
    }
    Ok(Frame::Line(bytes))
}

pub(crate) async fn write_frame<W>(writer: &mut W, message: &Value) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[test]
    fn every_code_round_trips_and_api_kinds_keep_their_kind() {
        for code in RpcErrorCode::ALL {
            assert_eq!(RpcErrorCode::from_code(code.code()), Some(code));
        }
        let fault = RpcFault::from(ApiError::not_found("no session"));
        assert_eq!(fault.code, -32003);
        assert_eq!(fault.kind(), Some(ErrorKind::NotFound));
        assert_eq!(
            serde_json::to_value(&fault).expect("json"),
            json!({ "code": -32003, "message": "no session", "data": { "kind": "not_found" } })
        );
        let unknown = RpcFault::from(ApiError::new(ErrorKind::UnknownMethod, "no method"));
        assert_eq!(unknown.code, -32601);
    }

    #[test]
    fn the_tab_binding_kinds_travel_with_their_own_codes() {
        for (kind, code, wire) in [
            (ErrorKind::TabNotBound, -32013, "tab_not_bound"),
            (ErrorKind::TabOutOfScope, -32014, "tab_out_of_scope"),
            (ErrorKind::TabGone, -32015, "tab_gone"),
        ] {
            let fault = RpcFault::from(ApiError::new(kind, "bound"));
            assert_eq!(fault.code, code);
            assert_eq!(fault.kind(), Some(kind));
            assert_eq!(fault.error_code().map(RpcErrorCode::kind), Some(kind));
            assert_eq!(
                serde_json::to_value(&fault).expect("json")["data"]["kind"],
                wire
            );
        }
    }

    #[test]
    fn a_request_parses_with_or_without_id_and_params() {
        let call = parse(br#"{"jsonrpc":"2.0","id":7,"method":"api.version"}"#).expect("call");
        let note = parse(br#"{"jsonrpc":"2.0","method":"m","params":{"a":1}}"#).expect("note");

        assert_eq!(call.id, Some(json!(7)));
        assert_eq!(call.params, Value::Null);
        assert_eq!(note.id, None);
        assert_eq!(note.params, json!({ "a": 1 }));
    }

    #[test]
    fn malformed_requests_get_the_matching_standard_code() {
        let code = |line: &[u8]| parse(line).expect_err("invalid").1.code;

        assert_eq!(code(b"{not json"), -32700);
        assert_eq!(code(br#"[{"jsonrpc":"2.0","id":1,"method":"m"}]"#), -32600);
        assert_eq!(code(br#"{"jsonrpc":"1.0","id":1,"method":"m"}"#), -32600);
        assert_eq!(code(br#"{"jsonrpc":"2.0","id":{},"method":"m"}"#), -32600);
        assert_eq!(code(br#"{"jsonrpc":"2.0","id":1,"method":3}"#), -32600);
        let (id, _) = parse(br#"{"jsonrpc":"2.0","id":"a","params":1,"method":"m"}"#)
            .expect_err("invalid params");
        assert_eq!(id, json!("a"));
    }

    #[tokio::test]
    async fn frames_split_on_newlines_and_stop_at_the_limit() {
        let data = b"{\"a\":1}\n0123456789ABC\nlast".to_vec();
        let mut reader = BufReader::new(&data[..]);

        assert_eq!(
            read_frame(&mut reader, 10).await.expect("read"),
            Frame::Line(Zeroizing::new(b"{\"a\":1}".to_vec()))
        );
        assert_eq!(
            read_frame(&mut reader, 10).await.expect("read"),
            Frame::TooLarge
        );
        let mut exact = BufReader::new(&b"0123456789\n"[..]);
        assert_eq!(
            read_frame(&mut exact, 10).await.expect("read"),
            Frame::Line(Zeroizing::new(b"0123456789".to_vec()))
        );
        assert_eq!(
            read_frame(&mut exact, 10).await.expect("read"),
            Frame::Closed
        );
    }

    #[tokio::test]
    async fn a_growing_frame_wipes_every_superseded_buffer() {
        let secret = b"x".repeat(FrameBuf::INITIAL_CAPACITY * 3 + 5);
        let mut data = secret.clone();
        data.push(b'\n');
        let mut reader = BufReader::with_capacity(512, &data[..]);
        let mut line = FrameBuf::new(secret.len() + 1);

        let read = line.read_line(&mut reader).await.expect("read");

        assert_eq!(read, data.len());
        assert_eq!(line.bytes.as_slice(), &data[..]);
        assert!(
            line.retired.len() >= 2,
            "the line outgrew its first buffers"
        );
        for old in &line.retired {
            assert!(!old.is_empty());
            assert!(
                old.iter().all(|&byte| byte == 0),
                "a superseded buffer kept the line"
            );
        }
    }

    #[tokio::test]
    async fn a_small_frame_never_reallocates() {
        let mut reader = BufReader::with_capacity(1, &b"{\"a\":1}\n"[..]);
        let mut line = FrameBuf::new(64 * 1024 * 1024);

        line.read_line(&mut reader).await.expect("read");

        assert!(line.retired.is_empty());
        assert_eq!(line.bytes.capacity(), FrameBuf::INITIAL_CAPACITY);
    }
}
