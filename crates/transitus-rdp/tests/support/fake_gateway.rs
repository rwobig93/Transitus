//! A fake RD Gateway: TLS, HTTP/1.1 with Basic sign-in, a WebSocket tunnel and the server side
//! of the MS-TSGU packet exchange, relaying the tunnelled bytes to a TCP backend. Section
//! numbers are those of [MS-TSGU].
//!
//! It offers Basic sign-in and the WebSocket transport only. NTLM, Negotiate, the dual HTTP
//! fallback, reauthentication, consent and service messages need a real gateway.
//!
//! RPC over HTTP (MS-RPCH) is spoken only as far as its HTTP layer: the `RPC_IN_DATA` and
//! `RPC_OUT_DATA` channel requests are recorded and signed in with Basic, then answered with
//! [`GatewayOptions::rpch_status`]. The RPC exchange inside the channels (NTLM-signed calls)
//! needs a real gateway.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use base64ct::{Base64, Encoding as _};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, Role};
use transitus_proto::certificate_trust::ring_provider;
use transitus_rdp::GatewayEndpoint;

/// The address the fake listens on and its certificate names.
const HOST: &str = "127.0.0.1";

/// `HTTP_PACKET_TYPE` (2.2.5.3.3).
const HANDSHAKE_REQUEST: u16 = 0x01;
const HANDSHAKE_RESPONSE: u16 = 0x02;
const TUNNEL_CREATE: u16 = 0x04;
const TUNNEL_RESPONSE: u16 = 0x05;
const TUNNEL_AUTH: u16 = 0x06;
const TUNNEL_AUTH_RESPONSE: u16 = 0x07;
const CHANNEL_CREATE: u16 = 0x08;
const CHANNEL_RESPONSE: u16 = 0x09;
const DATA: u16 = 0x0A;
const KEEPALIVE: u16 = 0x0D;
const CHANNEL_CLOSE: u16 = 0x10;
const CHANNEL_CLOSE_RESPONSE: u16 = 0x11;

/// `HTTP_TUNNEL_RESPONSE_FIELDS_PRESENT_FLAGS`: tunnel id and capabilities (2.2.5.3.8).
const TUNNEL_ID_AND_CAPS: u16 = 0x1 | 0x2;
/// `HTTP_TUNNEL_AUTH_RESPONSE_FIELDS_PRESENT_FLAGS`: redirection flags (2.2.5.3.5).
const REDIRECTION_FLAGS_PRESENT: u16 = 0x1;
/// `HTTP_CHANNEL_RESPONSE_FIELDS_PRESENT_FLAGS`: channel id.
const CHANNEL_ID_PRESENT: u16 = 0x1;
/// The id the fake gives its tunnel and channel.
const TUNNEL_ID: u32 = 7;
const CHANNEL_ID: u32 = 1;
/// Largest payload of one `HTTP_DATA_PACKET` the fake sends.
const DATA_CHUNK: usize = 4096;

/// `HTTP_TUNNEL_REDIR_*` device redirection flags of the tunnel authorization response.
pub const REDIR_ENABLE_ALL: u32 = 0x8000_0000;
pub const REDIR_DISABLE_ALL: u32 = 0x4000_0000;
pub const REDIR_DISABLE_DRIVE: u32 = 0x1;
pub const REDIR_DISABLE_CLIPBOARD: u32 = 0x8;

/// E_PROXY_NAP_ACCESSDENIED: the gateway's connection authorization policy refused the user.
pub const E_PROXY_NAP_ACCESSDENIED: u32 = 0x8007_59DB;
/// ERROR_GRACEFUL_DISCONNECT.
pub const ERROR_GRACEFUL_DISCONNECT: u32 = 0x04CA;
/// E_PROXY_TS_CONNECTFAILED: the gateway could not reach the server.
const E_PROXY_TS_CONNECTFAILED: u32 = 0x8007_59DD;

/// How the fake behaves.
pub struct GatewayOptions {
    /// The gateway account the Basic sign-in accepts.
    pub account: String,
    pub password: String,
    /// `redirFlags` of the tunnel authorization response; none leaves the field out.
    pub redirection_flags: Option<u32>,
    /// Where the channel's bytes go, whatever server the channel asked for.
    pub backend: SocketAddr,
    /// Refuses the tunnel authorization with this HRESULT (a connection authorization policy).
    pub refuse_tunnel_auth: Option<u32>,
    /// The status line an RPC over HTTP channel request gets once signed in.
    pub rpch_status: &'static str,
}

impl GatewayOptions {
    /// An account of the test and a gateway that relays to `backend` and limits nothing.
    pub fn relaying_to(backend: SocketAddr) -> Self {
        Self {
            account: "CORP\\alice".to_owned(),
            password: "gateway-secret".to_owned(),
            redirection_flags: None,
            backend,
            refuse_tunnel_auth: None,
            rpch_status: "503 Service Unavailable",
        }
    }
}

/// The server a channel was requested for (2.2.10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedChannel {
    pub server: String,
    pub port: u16,
}

#[derive(Default)]
struct Seen {
    channels: Vec<RequestedChannel>,
    client_names: Vec<String>,
    requests: Vec<String>,
}

struct Shared {
    options: GatewayOptions,
    seen: Mutex<Seen>,
    close: watch::Sender<Option<u32>>,
}

/// A running fake gateway; dropping it stops it accepting connections.
pub struct FakeGateway {
    certificate: Vec<u8>,
    shared: Arc<Shared>,
    accepting: JoinHandle<()>,
}

impl FakeGateway {
    /// Starts the fake on a free loopback port and returns the endpoint to dial.
    pub async fn start(options: GatewayOptions) -> (GatewayEndpoint, Self) {
        let key = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).expect("certificate");
        let certificate = key.cert.der().to_vec();
        let config = ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate.clone())],
                PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
            )
            .expect("server config");
        let listener = TcpListener::bind((HOST, 0)).await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        let endpoint = GatewayEndpoint::new(HOST, Some(port)).expect("endpoint");
        let shared = Arc::new(Shared {
            options,
            seen: Mutex::default(),
            close: watch::channel(None).0,
        });
        let accepting = tokio::spawn(
            shared
                .clone()
                .accept(listener, TlsAcceptor::from(Arc::new(config))),
        );
        (
            endpoint,
            Self {
                certificate,
                shared,
                accepting,
            },
        )
    }

    /// The DER of the certificate the fake presents (self-signed, unknown to any trust store).
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The channels clients asked for, in order.
    pub fn channels(&self) -> Vec<RequestedChannel> {
        self.shared.seen().channels.clone()
    }

    /// The client names of the tunnel authorizations, in order.
    pub fn client_names(&self) -> Vec<String> {
        self.shared.seen().client_names.clone()
    }

    /// The method and path of every HTTP request, in order.
    pub fn requests(&self) -> Vec<String> {
        self.shared.seen().requests.clone()
    }

    /// Closes the open channels with `status` (2.2.10.23), as a gateway does when its policy
    /// ends a connection.
    pub fn close_channels(&self, status: u32) {
        self.shared.close.send_replace(Some(status));
    }
}

impl Drop for FakeGateway {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Shared {
    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn accept(self: Arc<Self>, listener: TcpListener, acceptor: TlsAcceptor) {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(self.clone().serve(acceptor.clone(), tcp));
        }
    }

    /// One client connection: the sign-in requests (`RDG_OUT_DATA`) on a kept-alive HTTP/1.1
    /// connection, then, once signed in, the WebSocket tunnel. An RPC over HTTP channel request
    /// is signed in the same way and then answered with `rpch_status`.
    async fn serve(self: Arc<Self>, acceptor: TlsAcceptor, tcp: TcpStream) {
        // A client that distrusts the certificate ends the handshake itself.
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            return;
        };
        let mut closed = self.close.subscribe();
        while let Some(request) = Request::read(&mut tls).await {
            self.seen()
                .requests
                .push(format!("{} {}", request.method, request.path));
            let rpch = matches!(request.method.as_str(), "RPC_IN_DATA" | "RPC_OUT_DATA");
            if !rpch && request.method != "RDG_OUT_DATA" {
                let _ = tls
                    .write_all(&Reply::empty("405 Method Not Allowed", ""))
                    .await;
                return;
            }
            if rpch && self.signed_in(&request) {
                let _ = tls
                    .write_all(&Reply::empty(self.options.rpch_status, ""))
                    .await;
                return;
            }
            if !self.signed_in(&request) {
                // 401 with the Basic challenge, on the connection the client signs in on next.
                let challenge = Reply::empty(
                    "401 Unauthorized",
                    "WWW-Authenticate: Basic realm=\"fake gateway\"\r\n",
                );
                if tls.write_all(&challenge).await.is_err() {
                    return;
                }
                continue;
            }
            let Some(key) = request.header("Sec-WebSocket-Key") else {
                let _ = tls.write_all(&Reply::empty("400 Bad Request", "")).await;
                return;
            };
            let accept = derive_accept_key(key.as_bytes());
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if tls.write_all(upgrade.as_bytes()).await.is_err() {
                return;
            }
            let socket = WebSocketStream::from_raw_socket(tls, Role::Server, None).await;
            let mut wire = Wire(socket);
            if let Some(backend) = self.negotiate(&mut wire).await {
                self.relay(&mut wire, backend, &mut closed).await;
            }
            return;
        }
    }

    /// Whether `request` carries the Basic sign-in of the gateway account.
    fn signed_in(&self, request: &Request) -> bool {
        let token = Base64::encode_string(
            format!("{}:{}", self.options.account, self.options.password).as_bytes(),
        );
        request.header("Authorization") == Some(&format!("Basic {token}"))
    }

    /// The packets from the handshake to the channel; the backend connection when the channel
    /// opened.
    async fn negotiate(&self, wire: &mut Wire) -> Option<TcpStream> {
        wire.expect(HANDSHAKE_REQUEST).await?;
        // HTTP_HANDSHAKE_RESPONSE_PACKET (2.2.10.11): success, version 1.0, no extended auth.
        wire.send(
            Packet::new()
                .u32(0)
                .u8(1)
                .u8(0)
                .u16(0)
                .u16(0)
                .of(HANDSHAKE_RESPONSE),
        )
        .await?;

        // HTTP_TUNNEL_PACKET (2.2.10.18): the capabilities come back as granted.
        let caps = In(&wire.expect(TUNNEL_CREATE).await?).u32()?;
        // HTTP_TUNNEL_RESPONSE (2.2.10.20).
        wire.send(
            Packet::new()
                .u16(0)
                .u32(0)
                .u16(TUNNEL_ID_AND_CAPS)
                .u16(0)
                .u32(TUNNEL_ID)
                .u32(caps)
                .of(TUNNEL_RESPONSE),
        )
        .await?;

        // HTTP_TUNNEL_AUTH_PACKET (2.2.10.14).
        let auth = wire.expect(TUNNEL_AUTH).await?;
        let mut auth = In(&auth);
        auth.u16()?;
        let name_len = usize::from(auth.u16()?);
        self.seen().client_names.push(auth.text(name_len)?);
        // HTTP_TUNNEL_AUTH_RESPONSE (2.2.10.16).
        if let Some(code) = self.options.refuse_tunnel_auth {
            wire.send(
                Packet::new()
                    .u32(code)
                    .u16(0)
                    .u16(0)
                    .of(TUNNEL_AUTH_RESPONSE),
            )
            .await?;
            return None;
        }
        let mut response = Packet::new().u32(0);
        response = match self.options.redirection_flags {
            Some(flags) => response.u16(REDIRECTION_FLAGS_PRESENT).u16(0).u32(flags),
            None => response.u16(0).u16(0),
        };
        wire.send(response.of(TUNNEL_AUTH_RESPONSE)).await?;

        // HTTP_CHANNEL_PACKET (2.2.10.2): one resource, its port, the protocol.
        let channel = wire.expect(CHANNEL_CREATE).await?;
        let mut channel = In(&channel);
        let resources = channel.u8()?;
        channel.u8()?;
        let port = channel.u16()?;
        channel.u16()?;
        for _ in 0..resources {
            let len = usize::from(channel.u16()?);
            let server = channel.text(len)?;
            self.seen().channels.push(RequestedChannel { server, port });
        }
        // HTTP_CHANNEL_RESPONSE (2.2.10.4).
        match TcpStream::connect(self.options.backend).await {
            Ok(backend) => {
                wire.send(
                    Packet::new()
                        .u32(0)
                        .u16(CHANNEL_ID_PRESENT)
                        .u16(0)
                        .u32(CHANNEL_ID)
                        .of(CHANNEL_RESPONSE),
                )
                .await?;
                Some(backend)
            }
            Err(_) => {
                wire.send(
                    Packet::new()
                        .u32(E_PROXY_TS_CONNECTFAILED)
                        .u16(0)
                        .u16(0)
                        .of(CHANNEL_RESPONSE),
                )
                .await?;
                None
            }
        }
    }

    /// Carries `HTTP_DATA_PACKET`s (2.2.10.6) to the backend and back until either side, or
    /// `closed`, ends the channel.
    async fn relay(
        &self,
        wire: &mut Wire,
        mut backend: TcpStream,
        closed: &mut watch::Receiver<Option<u32>>,
    ) {
        let mut buffer = [0u8; DATA_CHUNK];
        loop {
            let status = tokio::select! {
                packet = wire.read() => {
                    let Some(packet) = packet else { return };
                    match packet.ty {
                        DATA => {
                            let mut body = In(&packet.body);
                            let len = body.u16().map(usize::from);
                            let Some(payload) = len.and_then(|len| body.take(len)) else {
                                return;
                            };
                            if backend.write_all(payload).await.is_err() {
                                0
                            } else {
                                continue;
                            }
                        }
                        KEEPALIVE => {
                            if wire.send(Packet::new().of(KEEPALIVE)).await.is_none() {
                                return;
                            }
                            continue;
                        }
                        CHANNEL_CLOSE => {
                            let _ = wire
                                .send(Packet::new().u32(0).of(CHANNEL_CLOSE_RESPONSE))
                                .await;
                            return;
                        }
                        _ => return,
                    }
                }
                read = backend.read(&mut buffer) => match read {
                    Ok(len) if len > 0 => {
                        let data = Packet::new().u16(u16::try_from(len).expect("chunk")).bytes(&buffer[..len]);
                        if wire.send(data.of(DATA)).await.is_none() {
                            return;
                        }
                        continue;
                    }
                    _ => 0,
                },
                _ = closed.changed() => (*closed.borrow()).unwrap_or(0),
            };
            // HTTP_CLOSE_PACKET (2.2.10.23); the client answers with a close response.
            if wire
                .send(Packet::new().u32(status).of(CHANNEL_CLOSE))
                .await
                .is_none()
            {
                return;
            }
            while let Some(packet) = wire.read().await {
                if packet.ty == CHANNEL_CLOSE_RESPONSE {
                    return;
                }
            }
            return;
        }
    }
}

/// One MS-TSGU packet: `HTTP_PACKET_HEADER` (2.2.10.9) type and the body after it.
struct Received {
    ty: u16,
    body: Vec<u8>,
}

/// The WebSocket that carries one packet per binary message.
struct Wire(WebSocketStream<TlsStream<TcpStream>>);

impl Wire {
    async fn read(&mut self) -> Option<Received> {
        loop {
            match self.0.next().await?.ok()? {
                Message::Binary(bytes) => {
                    let mut header = In(&bytes);
                    let ty = header.u16()?;
                    header.u16()?;
                    let len = usize::try_from(header.u32()?).ok()?;
                    return (len == bytes.len()).then(|| Received {
                        ty,
                        body: header.0.to_vec(),
                    });
                }
                Message::Close(_) => return None,
                _ => {}
            }
        }
    }

    /// The body of the next packet when it is a `ty`.
    async fn expect(&mut self, ty: u16) -> Option<Vec<u8>> {
        let packet = self.read().await?;
        (packet.ty == ty).then_some(packet.body)
    }

    async fn send(&mut self, packet: Vec<u8>) -> Option<()> {
        self.0.send(Message::binary(packet)).await.ok()
    }
}

/// A packet body under construction; all fields are little endian.
struct Packet(Vec<u8>);

impl Packet {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn u8(mut self, value: u8) -> Self {
        self.0.push(value);
        self
    }

    fn u16(mut self, value: u16) -> Self {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn u32(mut self, value: u32) -> Self {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    fn bytes(mut self, value: &[u8]) -> Self {
        self.0.extend_from_slice(value);
        self
    }

    /// The packet of type `ty`: the header, whose length counts itself, and the body.
    fn of(self, ty: u16) -> Vec<u8> {
        let len = u32::try_from(8 + self.0.len()).expect("packet length");
        Self::new().u16(ty).u16(0).u32(len).bytes(&self.0).0
    }
}

/// A reader over a packet body.
struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// `len` bytes of null-terminated UTF-16.
    fn text(&mut self, len: usize) -> Option<String> {
        let units: Vec<u16> = self
            .take(len)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16(&units)
            .ok()
            .map(|text| text.trim_end_matches('\0').to_owned())
    }
}

/// A TCP server that sends back what it receives.
pub struct EchoBackend;

impl EchoBackend {
    /// Starts the server on a free loopback port.
    pub async fn start() -> SocketAddr {
        let listener = TcpListener::bind((HOST, 0)).await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    while let Ok(len) = tcp.read(&mut buffer).await {
                        if len == 0 || tcp.write_all(&buffer[..len]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        address
    }
}

/// The head of an HTTP/1.1 request, read a byte at a time so nothing after it (the first
/// WebSocket frame) is consumed. The clients here send no body (an RPC over HTTP channel
/// holds its body back until the gateway accepts the request, which the fake never does).
struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    /// The longest head accepted.
    const MAX_HEAD: usize = 16 * 1024;

    async fn read(stream: &mut TlsStream<TcpStream>) -> Option<Self> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > Self::MAX_HEAD {
                return None;
            }
            head.push(stream.read_u8().await.ok()?);
        }
        let head = String::from_utf8(head).ok()?;
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next()?.split(' ');
        let method = request_line.next()?.to_owned();
        let path = request_line.next()?.to_owned();
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
            .collect();
        Some(Self {
            method,
            path,
            headers,
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(have, _)| have.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// An HTTP/1.1 response without a body.
struct Reply;

impl Reply {
    /// `status` (code and reason) with `headers` (each ending in CRLF).
    fn empty(status: &str, headers: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\n\r\n").into_bytes()
    }
}
