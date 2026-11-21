//! A minimal client for the local API, for the CLI and tests. It refuses to talk to an
//! endpoint the current user does not own, so the token is never sent to a squatter.

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{BufReader, ReadHalf, WriteHalf};

use super::auth::Scope;
use super::protocol::{self, Frame, RpcFault};
use super::{Endpoint, RpcError, connect};

#[cfg(unix)]
type Stream = tokio::net::UnixStream;
#[cfg(windows)]
type Stream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Largest response accepted (a long scrollback read fits easily).
const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// One connection to the local API; requests run one at a time.
pub struct RpcClient {
    reader: BufReader<ReadHalf<Stream>>,
    writer: WriteHalf<Stream>,
    next_id: u64,
}

impl RpcClient {
    /// Connects and authenticates with a bearer or scoped token.
    pub async fn connect(endpoint: &Endpoint, token: &str) -> Result<Self, RpcError> {
        let mut client = Self::open(endpoint).await?;
        client.authenticate(token).await?;
        Ok(client)
    }

    /// Connects without authenticating, after checking the endpoint belongs to the current user.
    pub async fn open(endpoint: &Endpoint) -> Result<Self, RpcError> {
        let (read, writer) = tokio::io::split(connect(endpoint).await?);
        Ok(Self {
            reader: BufReader::new(read),
            writer,
            next_id: 0,
        })
    }

    /// Sends [`protocol::AUTHENTICATE`] and returns the scopes the token holds.
    pub async fn authenticate(&mut self, token: &str) -> Result<Vec<Scope>, RpcError> {
        let result = self
            .call(protocol::AUTHENTICATE, json!({ "token": token }))
            .await?;
        serde_json::from_value(result["scopes"].clone())
            .map_err(|err| RpcError::Protocol(err.to_string()))
    }

    /// Sends [`protocol::OWNER_HANDOFF`]: the server makes this connection an owner one if this
    /// process may take owner rights, and refuses it otherwise.
    pub async fn take_owner(&mut self) -> Result<(), RpcError> {
        self.call(protocol::OWNER_HANDOFF, json!({}))
            .await
            .map(drop)
    }

    /// Calls `method` and returns its result, or [`RpcError::Remote`] with the server's error.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, RpcError> {
        #[derive(Deserialize)]
        struct Response {
            #[serde(default)]
            id: Value,
            #[serde(default)]
            result: Option<Value>,
            #[serde(default)]
            error: Option<RpcFault>,
        }

        self.next_id += 1;
        let id = self.next_id;
        let request = protocol::request(id, method, params);
        protocol::write_frame(&mut self.writer, &request).await?;
        let line = match protocol::read_frame(&mut self.reader, MAX_RESPONSE_BYTES).await? {
            Frame::Line(line) => line,
            Frame::Closed => return Err(RpcError::Closed),
            Frame::TooLarge => return Err(RpcError::Protocol("the response is too large".into())),
        };
        let response: Response =
            serde_json::from_slice(&line).map_err(|err| RpcError::Protocol(err.to_string()))?;
        if let Some(fault) = response.error {
            return Err(RpcError::Remote(fault));
        }
        if response.id != json!(id) {
            return Err(RpcError::Protocol(
                "the response is for another request".into(),
            ));
        }
        Ok(response.result.unwrap_or(Value::Null))
    }
}
