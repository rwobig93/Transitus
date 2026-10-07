//! X11 wire formats the forwarder speaks.
//!
//! Two peers, two trust levels:
//! - the **remote X client** (reached through a forwarded `x11` channel) is untrusted: its
//!   connection setup is parsed by [`parse_setup_request`] / [`read_setup_request`] with hard
//!   size limits, and anything malformed fails closed;
//! - the **local X server** is the user's own: [`generate_untrusted_authorization`] talks to it
//!   with the X SECURITY extension to mint the restricted cookie used for untrusted relaying.
//!
//! No function here logs, and no error carries cookie bytes.

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use super::error::X11Error;

/// The only authorization protocol supported (and advertised to the remote host).
pub const MIT_MAGIC_COOKIE: &[u8] = b"MIT-MAGIC-COOKIE-1";
/// Length of the cookies this crate generates (same as `xauth` and OpenSSH).
pub const COOKIE_LEN: usize = 16;
/// Bytes in the fixed part of an X connection setup request.
pub const SETUP_HEADER_LEN: usize = 12;
/// Longest authorization protocol name accepted from a remote client.
pub const MAX_AUTH_NAME_LEN: usize = 64;
/// Longest authorization data accepted from a remote client.
pub const MAX_AUTH_DATA_LEN: usize = 256;
/// Upper bound on a setup request (header plus padded name and data); the read buffer never
/// grows past this.
pub const MAX_SETUP_LEN: usize =
    SETUP_HEADER_LEN + pad4(MAX_AUTH_NAME_LEN) + pad4(MAX_AUTH_DATA_LEN);

/// Rounds `len` up to the next multiple of four (X11 pads variable fields this way).
pub const fn pad4(len: usize) -> usize {
    (len + 3) & !3
}

/// Byte order announced by an X client in the first byte of its setup request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    fn from_marker(byte: u8) -> Option<Self> {
        match byte {
            b'B' => Some(Self::Big),
            b'l' => Some(Self::Little),
            _ => None,
        }
    }

    fn marker(self) -> u8 {
        match self {
            Self::Big => b'B',
            Self::Little => b'l',
        }
    }

    fn read_u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes(bytes),
            Self::Little => u16::from_le_bytes(bytes),
        }
    }

    fn write_u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }
}

/// A parsed X connection setup request (the first bytes an X client sends).
#[derive(Clone, PartialEq, Eq)]
pub struct SetupRequest {
    pub byte_order: ByteOrder,
    pub protocol_major: u16,
    pub protocol_minor: u16,
    /// Authorization protocol name, unpadded.
    pub auth_name: Vec<u8>,
    /// Authorization data (the cookie), unpadded.
    pub auth_data: Vec<u8>,
    /// Bytes of input this request occupied, padding included.
    pub consumed: usize,
}

impl fmt::Debug for SetupRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupRequest")
            .field("byte_order", &self.byte_order)
            .field("protocol", &(self.protocol_major, self.protocol_minor))
            .field("auth_name_len", &self.auth_name.len())
            .field("auth_data_len", &self.auth_data.len())
            .finish()
    }
}

impl SetupRequest {
    /// Re-encodes the request with `cookie` in place of the client's authorization data.
    /// `None` sends no authorization (for a local server that does not require one). The
    /// byte order and protocol version are preserved.
    pub fn rewrite(&self, cookie: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
        let (name, data): (&[u8], &[u8]) = match cookie {
            Some(cookie) => (MIT_MAGIC_COOKIE, cookie),
            None => (&[], &[]),
        };
        let order = self.byte_order;
        let mut out = Zeroizing::new(Vec::with_capacity(
            SETUP_HEADER_LEN + pad4(name.len()) + pad4(data.len()),
        ));
        out.push(order.marker());
        out.push(0);
        out.extend_from_slice(&order.write_u16(self.protocol_major));
        out.extend_from_slice(&order.write_u16(self.protocol_minor));
        out.extend_from_slice(&order.write_u16(u16::try_from(name.len()).unwrap_or(u16::MAX)));
        out.extend_from_slice(&order.write_u16(u16::try_from(data.len()).unwrap_or(u16::MAX)));
        out.extend_from_slice(&[0, 0]);
        append_padded(&mut out, name);
        append_padded(&mut out, data);
        out
    }
}

fn append_padded(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(field);
    out.resize(out.len() + pad4(field.len()) - field.len(), 0);
}

/// Result of feeding bytes to [`parse_setup_request`].
#[derive(Debug, PartialEq, Eq)]
pub enum SetupParse {
    /// The input is a valid prefix; at least this many bytes in total are needed.
    NeedMore(usize),
    Complete(SetupRequest),
}

/// Parses the X connection setup request at the start of `input`, which comes from the
/// untrusted remote X client.
///
/// Fails closed: an unknown byte order or an authorization name/data longer than
/// [`MAX_AUTH_NAME_LEN`]/[`MAX_AUTH_DATA_LEN`] is an error the moment it is visible, so a
/// caller never buffers more than [`MAX_SETUP_LEN`] bytes. Never panics; this is the entry
/// point for fuzzing.
pub fn parse_setup_request(input: &[u8]) -> Result<SetupParse, X11Error> {
    let Some(&marker) = input.first() else {
        return Ok(SetupParse::NeedMore(SETUP_HEADER_LEN));
    };
    let order =
        ByteOrder::from_marker(marker).ok_or(X11Error::MalformedSetup("unknown byte order"))?;
    let Some(header) = input.get(..SETUP_HEADER_LEN) else {
        return Ok(SetupParse::NeedMore(SETUP_HEADER_LEN));
    };
    let field = |at: usize| order.read_u16([header[at], header[at + 1]]);
    let name_len = usize::from(field(6));
    let data_len = usize::from(field(8));
    if name_len > MAX_AUTH_NAME_LEN || data_len > MAX_AUTH_DATA_LEN {
        return Err(X11Error::MalformedSetup("authorization field too long"));
    }
    let name_end = SETUP_HEADER_LEN + name_len;
    let data_start = SETUP_HEADER_LEN + pad4(name_len);
    let data_end = data_start + data_len;
    let total = data_start + pad4(data_len);
    if input.len() < total {
        return Ok(SetupParse::NeedMore(total));
    }
    Ok(SetupParse::Complete(SetupRequest {
        byte_order: order,
        protocol_major: field(2),
        protocol_minor: field(4),
        auth_name: input[SETUP_HEADER_LEN..name_end].to_vec(),
        auth_data: input[data_start..data_end].to_vec(),
        consumed: total,
    }))
}

/// Reads exactly one setup request from the remote client's stream. Reads never go past the
/// end of the request, so nothing after it is consumed, and the buffer is bounded by
/// [`MAX_SETUP_LEN`]. An early EOF is an error.
pub async fn read_setup_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<SetupRequest, X11Error> {
    let mut buffer = Vec::with_capacity(SETUP_HEADER_LEN);
    loop {
        let need = match parse_setup_request(&buffer)? {
            SetupParse::Complete(request) => return Ok(request),
            SetupParse::NeedMore(total) => total,
        };
        let start = buffer.len();
        buffer.resize(need, 0);
        let read = reader
            .read(&mut buffer[start..])
            .await
            .map_err(|_| X11Error::MalformedSetup("read failed"))?;
        buffer.truncate(start + read);
        if read == 0 {
            return Err(X11Error::MalformedSetup("connection closed during setup"));
        }
    }
}

/// Whether `actual` equals `expected`, comparing every byte of equal-length inputs.
pub fn cookies_match(expected: &[u8], actual: &[u8]) -> bool {
    if expected.len() != actual.len() {
        return false;
    }
    expected
        .iter()
        .zip(actual)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

// ---------------------------------------------------------------------------------------
// Local X server client (little-endian): setup, QueryExtension, SECURITY.
// ---------------------------------------------------------------------------------------

const X_PROTOCOL_MAJOR: u16 = 11;
const OP_QUERY_EXTENSION: u8 = 98;
const SECURITY_GENERATE_AUTHORIZATION: u8 = 1;
const SECURITY_REVOKE_AUTHORIZATION: u8 = 2;
const SECURITY_TIMEOUT_MASK: u32 = 1 << 0;
const SECURITY_TRUST_LEVEL_MASK: u32 = 1 << 1;
const TRUST_LEVEL_UNTRUSTED: u32 = 1;
/// Longest setup reply body or extra reply data read from the local server.
const MAX_REPLY_EXTRA: usize = 1 << 20;
/// Server messages skipped while waiting for a reply (events are not requested, but a server
/// may still send some).
const MAX_SKIPPED_MESSAGES: usize = 16;

fn local_protocol(message: &str) -> X11Error {
    X11Error::LocalProtocol(message.to_owned())
}

fn io_error(err: io::Error) -> X11Error {
    X11Error::LocalProtocol(format!("i/o error: {err}"))
}

async fn discard<R: AsyncRead + Unpin>(reader: &mut R, len: usize) -> Result<(), X11Error> {
    if len > MAX_REPLY_EXTRA {
        return Err(local_protocol("reply too large"));
    }
    let copied = tokio::io::copy(&mut reader.take(len as u64), &mut tokio::io::sink())
        .await
        .map_err(io_error)?;
    if copied == len as u64 {
        Ok(())
    } else {
        Err(local_protocol("connection closed mid-reply"))
    }
}

/// Performs the X connection setup with the local server, authenticating with `cookie` (or
/// without authorization when `None`).
pub async fn connect_setup<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cookie: Option<&[u8]>,
) -> Result<(), X11Error> {
    let request = SetupRequest {
        byte_order: ByteOrder::Little,
        protocol_major: X_PROTOCOL_MAJOR,
        protocol_minor: 0,
        auth_name: Vec::new(),
        auth_data: Vec::new(),
        consumed: 0,
    }
    .rewrite(cookie);
    stream.write_all(&request).await.map_err(io_error)?;
    stream.flush().await.map_err(io_error)?;

    let mut head = [0u8; 8];
    stream.read_exact(&mut head).await.map_err(io_error)?;
    let reason_len = usize::from(head[1]);
    let extra = usize::from(u16::from_le_bytes([head[6], head[7]])) * 4;
    match head[0] {
        1 => discard(stream, extra).await,
        0 => {
            let mut reason = vec![0u8; reason_len.min(extra)];
            stream.read_exact(&mut reason).await.map_err(io_error)?;
            let reason: String = String::from_utf8_lossy(&reason)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            Err(X11Error::LocalServerRefused(reason))
        }
        _ => Err(X11Error::LocalServerRefused(
            "the server asked for further authentication".into(),
        )),
    }
}

/// Reads the next reply (skipping events), returning the 32-byte header and any extra data.
async fn read_reply<S: AsyncRead + Unpin>(
    stream: &mut S,
    sequence: u16,
) -> Result<([u8; 32], Vec<u8>), X11Error> {
    for _ in 0..MAX_SKIPPED_MESSAGES {
        let mut header = [0u8; 32];
        stream.read_exact(&mut header).await.map_err(io_error)?;
        match header[0] {
            1 => {
                if u16::from_le_bytes([header[2], header[3]]) != sequence {
                    return Err(local_protocol("reply out of sequence"));
                }
                let extra =
                    u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
                let extra = extra
                    .checked_mul(4)
                    .filter(|extra| *extra <= MAX_REPLY_EXTRA)
                    .ok_or_else(|| local_protocol("reply too large"))?;
                let mut data = vec![0u8; extra];
                stream.read_exact(&mut data).await.map_err(io_error)?;
                return Ok((header, data));
            }
            0 => {
                return Err(X11Error::LocalProtocol(format!(
                    "request failed (error code {})",
                    header[1]
                )));
            }
            _ => {}
        }
    }
    Err(local_protocol("no reply from the server"))
}

/// An authorization minted through the SECURITY extension.
pub struct GeneratedAuthorization {
    /// The untrusted cookie; only ever sent to the local server.
    pub cookie: Zeroizing<Vec<u8>>,
    pub id: u32,
    /// Major opcode of the SECURITY extension on this server (needed to revoke).
    pub major_opcode: u8,
}

impl fmt::Debug for GeneratedAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedAuthorization")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Asks an already set-up connection for a fresh **untrusted** `MIT-MAGIC-COOKIE-1` through the
/// X SECURITY extension (what `xauth generate ... untrusted` does). Clients that authenticate
/// with it are restricted by the server. Fails with [`X11Error::UntrustedUnsupported`] when the
/// server lacks the extension.
pub async fn generate_untrusted_authorization<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<GeneratedAuthorization, X11Error> {
    const EXTENSION: &[u8] = b"SECURITY";
    let mut query = Vec::new();
    query.push(OP_QUERY_EXTENSION);
    query.push(0);
    query.extend_from_slice(&length_words(8 + pad4(EXTENSION.len())));
    query.extend_from_slice(&(EXTENSION.len() as u16).to_le_bytes());
    query.extend_from_slice(&[0, 0]);
    append_padded(&mut query, EXTENSION);
    stream.write_all(&query).await.map_err(io_error)?;
    let (header, _) = read_reply(stream, 1).await?;
    if header[8] == 0 {
        return Err(X11Error::UntrustedUnsupported);
    }
    let major_opcode = header[9];

    let mut generate = Vec::new();
    generate.push(major_opcode);
    generate.push(SECURITY_GENERATE_AUTHORIZATION);
    // Header (12) + padded protocol name + two values (timeout, trust level).
    generate.extend_from_slice(&length_words(12 + pad4(MIT_MAGIC_COOKIE.len()) + 2 * 4));
    generate.extend_from_slice(&(MIT_MAGIC_COOKIE.len() as u16).to_le_bytes());
    generate.extend_from_slice(&0u16.to_le_bytes());
    generate.extend_from_slice(&(SECURITY_TIMEOUT_MASK | SECURITY_TRUST_LEVEL_MASK).to_le_bytes());
    append_padded(&mut generate, MIT_MAGIC_COOKIE);
    // Timeout 0: never expires on its own; the forwarder revokes it on close.
    generate.extend_from_slice(&0u32.to_le_bytes());
    generate.extend_from_slice(&TRUST_LEVEL_UNTRUSTED.to_le_bytes());
    stream.write_all(&generate).await.map_err(io_error)?;
    stream.flush().await.map_err(io_error)?;
    let (header, data) = read_reply(stream, 2).await?;
    let id = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let cookie_len = usize::from(u16::from_le_bytes([header[12], header[13]]));
    if cookie_len == 0 || cookie_len > MAX_AUTH_DATA_LEN || cookie_len > data.len() {
        return Err(local_protocol("malformed SECURITY reply"));
    }
    let cookie = Zeroizing::new(data[..cookie_len].to_vec());
    Ok(GeneratedAuthorization {
        cookie,
        id,
        major_opcode,
    })
}

/// Revokes `id` on a connection that was used to generate it. The request has no reply.
pub async fn revoke_authorization<S: AsyncWrite + Unpin>(
    stream: &mut S,
    major_opcode: u8,
    id: u32,
) -> Result<(), X11Error> {
    let mut request = vec![major_opcode, SECURITY_REVOKE_AUTHORIZATION];
    request.extend_from_slice(&length_words(8));
    request.extend_from_slice(&id.to_le_bytes());
    stream.write_all(&request).await.map_err(io_error)?;
    stream.flush().await.map_err(io_error)
}

fn length_words(bytes: usize) -> [u8; 2] {
    u16::try_from(bytes / 4).unwrap_or(u16::MAX).to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_setup(order: ByteOrder, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = vec![order.marker(), 0];
        out.extend_from_slice(&order.write_u16(11));
        out.extend_from_slice(&order.write_u16(0));
        out.extend_from_slice(&order.write_u16(name.len() as u16));
        out.extend_from_slice(&order.write_u16(data.len() as u16));
        out.extend_from_slice(&[0, 0]);
        append_padded(&mut out, name);
        append_padded(&mut out, data);
        out
    }

    #[test]
    fn parses_both_byte_orders() {
        for order in [ByteOrder::Big, ByteOrder::Little] {
            let bytes = raw_setup(order, MIT_MAGIC_COOKIE, &[7; COOKIE_LEN]);
            let SetupParse::Complete(request) = parse_setup_request(&bytes).unwrap() else {
                panic!("complete setup expected");
            };
            assert_eq!(request.byte_order, order);
            assert_eq!(request.auth_name, MIT_MAGIC_COOKIE);
            assert_eq!(request.auth_data, [7; COOKIE_LEN]);
            assert_eq!(request.consumed, bytes.len());
            assert_eq!(request.protocol_major, 11);
        }
    }

    #[test]
    fn reports_how_many_bytes_are_needed() {
        let bytes = raw_setup(ByteOrder::Little, MIT_MAGIC_COOKIE, &[7; COOKIE_LEN]);
        assert_eq!(
            parse_setup_request(&[]).unwrap(),
            SetupParse::NeedMore(SETUP_HEADER_LEN)
        );
        assert_eq!(
            parse_setup_request(&bytes[..5]).unwrap(),
            SetupParse::NeedMore(SETUP_HEADER_LEN)
        );
        assert_eq!(
            parse_setup_request(&bytes[..SETUP_HEADER_LEN]).unwrap(),
            SetupParse::NeedMore(bytes.len())
        );
        assert_eq!(
            parse_setup_request(&bytes[..bytes.len() - 1]).unwrap(),
            SetupParse::NeedMore(bytes.len())
        );
    }

    #[test]
    fn rejects_unknown_byte_order_and_oversized_fields_immediately() {
        assert!(matches!(
            parse_setup_request(b"X"),
            Err(X11Error::MalformedSetup(_))
        ));
        // Only the 12-byte header is present, yet the oversized field is already an error.
        let mut header = raw_setup(ByteOrder::Big, b"", b"");
        header[8..10].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(
            parse_setup_request(&header),
            Err(X11Error::MalformedSetup(_))
        ));
        let mut header = raw_setup(ByteOrder::Little, b"", b"");
        header[6..8].copy_from_slice(&((MAX_AUTH_NAME_LEN + 1) as u16).to_le_bytes());
        assert!(parse_setup_request(&header).is_err());
    }

    #[test]
    fn accepts_the_largest_permitted_setup_and_no_more() {
        let bytes = raw_setup(
            ByteOrder::Little,
            &[b'n'; MAX_AUTH_NAME_LEN],
            &[1; MAX_AUTH_DATA_LEN],
        );
        assert_eq!(bytes.len(), MAX_SETUP_LEN);
        assert!(matches!(
            parse_setup_request(&bytes).unwrap(),
            SetupParse::Complete(_)
        ));
    }

    #[test]
    fn unpadded_lengths_round_up_to_four() {
        let bytes = raw_setup(ByteOrder::Big, b"abcde", &[9; 5]);
        assert_eq!(bytes.len(), SETUP_HEADER_LEN + 8 + 8);
        let SetupParse::Complete(request) = parse_setup_request(&bytes).unwrap() else {
            panic!("complete setup expected");
        };
        assert_eq!(request.auth_name, b"abcde");
        assert_eq!(request.auth_data, [9; 5]);
    }

    #[test]
    fn rewrite_replaces_authorization_and_keeps_framing() {
        let original = raw_setup(ByteOrder::Big, MIT_MAGIC_COOKIE, &[1; COOKIE_LEN]);
        let SetupParse::Complete(request) = parse_setup_request(&original).unwrap() else {
            panic!("complete setup expected");
        };
        let rewritten = request.rewrite(Some(&[2; COOKIE_LEN]));
        let SetupParse::Complete(parsed) = parse_setup_request(&rewritten).unwrap() else {
            panic!("rewritten setup must parse");
        };
        assert_eq!(parsed.byte_order, ByteOrder::Big);
        assert_eq!(parsed.auth_name, MIT_MAGIC_COOKIE);
        assert_eq!(parsed.auth_data, [2; COOKIE_LEN]);
        assert_eq!(parsed.consumed, rewritten.len());

        let bare = request.rewrite(None);
        assert_eq!(bare.len(), SETUP_HEADER_LEN);
        let SetupParse::Complete(parsed) = parse_setup_request(&bare).unwrap() else {
            panic!("bare setup must parse");
        };
        assert!(parsed.auth_name.is_empty() && parsed.auth_data.is_empty());
    }

    #[test]
    fn debug_output_hides_the_cookie() {
        let bytes = raw_setup(ByteOrder::Little, MIT_MAGIC_COOKIE, &[0xAB; COOKIE_LEN]);
        let SetupParse::Complete(request) = parse_setup_request(&bytes).unwrap() else {
            panic!("complete setup expected");
        };
        let shown = format!("{request:?}");
        assert!(!shown.contains("171"));
    }

    #[test]
    fn cookie_comparison_requires_equal_length_and_bytes() {
        assert!(cookies_match(&[1, 2, 3], &[1, 2, 3]));
        assert!(!cookies_match(&[1, 2, 3], &[1, 2, 4]));
        assert!(!cookies_match(&[1, 2, 3], &[1, 2]));
        assert!(cookies_match(&[], &[]));
    }

    #[tokio::test]
    async fn reads_a_setup_split_across_many_small_reads_without_overreading() {
        let mut bytes = raw_setup(ByteOrder::Little, MIT_MAGIC_COOKIE, &[3; COOKIE_LEN]);
        let request_len = bytes.len();
        // Fits the 8-byte pipe once the setup has been consumed.
        bytes.extend_from_slice(b"unread!");
        let (mut client, mut server) = tokio::io::duplex(8);
        let writer = tokio::spawn(async move {
            client.write_all(&bytes).await.unwrap();
            client
        });
        let request = read_setup_request(&mut server).await.unwrap();
        assert_eq!(request.consumed, request_len);
        let mut client = writer.await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        server.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"unread!");
    }

    #[tokio::test]
    async fn early_eof_during_setup_is_an_error() {
        let bytes = raw_setup(ByteOrder::Little, MIT_MAGIC_COOKIE, &[3; COOKIE_LEN]);
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&bytes[..15]).await.unwrap();
        drop(client);
        assert!(matches!(
            read_setup_request(&mut server).await,
            Err(X11Error::MalformedSetup(_))
        ));
    }

    #[test]
    fn arbitrary_short_inputs_never_panic() {
        // A cheap stand-in for the fuzz target: every prefix of every 3-byte-seeded pattern.
        for seed in 0..=255u8 {
            let input: Vec<u8> = (0..MAX_SETUP_LEN + 8)
                .map(|i| seed.wrapping_mul(i as u8).wrapping_add(i as u8))
                .collect();
            for end in 0..input.len() {
                let _ = parse_setup_request(&input[..end]);
            }
        }
    }
}
